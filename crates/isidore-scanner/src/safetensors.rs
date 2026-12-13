#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Structural validation for `.safetensors` weight artifacts.
//!
//! The format is an 8-byte little-endian header length, a UTF-8 JSON header,
//! and a raw tensor payload. Payloads are routinely many gigabytes, so the
//! header length prefix and the JSON header are read through a streaming
//! [`File`]; the payload itself is never loaded into memory. Only the declared
//! header (hard-capped at 16 MiB) and a small probe at the start of any
//! unreferenced payload gap or trailing bytes are ever buffered.

use crate::magic::{scan_text_for_ssti, FORBIDDEN_EXECUTABLE_MAGICS};
use serde_json::Value;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;

/// Hard ceiling for the JSON header (16 MiB); guards against overflow and
/// memory-exhaustion attacks that declare an enormous header.
pub const MAX_SAFETENSORS_HEADER_BYTES: u64 = 16 * 1024 * 1024;

/// Size of the little-endian `u64` header-length prefix.
const HEADER_LEN_PREFIX_BYTES: u64 = 8;

/// Number of trailing bytes inspected for hidden executable/pickle magic.
const TRAILING_MAGIC_PROBE_BYTES: usize = 64;

/// Upper bound on individually reported payload gaps. A hostile header can
/// declare hundreds of thousands of one-byte tensors; after this many gap
/// findings (and gap magic probes) the remainder is summarized in one finding
/// so the report itself cannot become a memory/CPU amplifier.
const MAX_GAP_FINDINGS: usize = 64;

/// Reserved header key that holds free-form string metadata, not a tensor.
const METADATA_KEY: &str = "__metadata__";

/// Validate the structure of a `.safetensors` artifact.
///
/// Returns `(findings, warnings)`; a non-empty `findings` list means the file
/// is unsafe. The tensor payload is never read: checks are done against the
/// declared `data_offsets` and `file_size`.
pub fn validate_safetensors_structure(
    file_path: &Path,
    file_size: u64,
) -> (Vec<String>, Vec<String>) {
    let mut findings: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if file_size < HEADER_LEN_PREFIX_BYTES {
        findings.push(
            "Invalid .safetensors file: smaller than 8-byte header length prefix.".to_string(),
        );
        return (findings, warnings);
    }

    let mut file = match File::open(file_path) {
        Ok(handle) => handle,
        Err(error) => {
            findings.push(format!("Cannot open .safetensors file: {error}"));
            return (findings, warnings);
        }
    };

    let header_len = match read_header_len(&mut file) {
        Ok(len) => len,
        Err(error) => {
            findings.push(format!(
                "Cannot read .safetensors header length prefix: {error}"
            ));
            return (findings, warnings);
        }
    };

    let header_end = HEADER_LEN_PREFIX_BYTES.checked_add(header_len);
    let header_overruns_file = match header_end {
        Some(end) => end > file_size,
        None => true,
    };
    if header_len == 0 || header_len > MAX_SAFETENSORS_HEADER_BYTES || header_overruns_file {
        findings.push(format!(
            "Invalid .safetensors header length ({header_len} bytes for file size {file_size}): possible overflow or truncation."
        ));
        return (findings, warnings);
    }
    // `header_len <= MAX_SAFETENSORS_HEADER_BYTES` and the checked add above
    // both succeeded, so this is exact.
    let header_end = header_end.unwrap_or(HEADER_LEN_PREFIX_BYTES);

    let header_len_usize = match usize::try_from(header_len) {
        Ok(len) => len,
        Err(_) => {
            findings.push(format!(
                "Invalid .safetensors header length ({header_len} bytes): not addressable on this platform."
            ));
            return (findings, warnings);
        }
    };

    let mut header_bytes = vec![0u8; header_len_usize];
    if let Err(error) = file.read_exact(&mut header_bytes) {
        findings.push(format!(
            "Invalid .safetensors header: cannot read {header_len} declared bytes: {error}"
        ));
        return (findings, warnings);
    }

    let header_text = match std::str::from_utf8(&header_bytes) {
        Ok(text) => text,
        Err(error) => {
            findings.push(format!("Invalid .safetensors UTF-8 JSON header: {error}"));
            return (findings, warnings);
        }
    };

    let header: Value = match serde_json::from_str(header_text) {
        Ok(value) => value,
        Err(error) => {
            findings.push(format!("Invalid .safetensors UTF-8 JSON header: {error}"));
            return (findings, warnings);
        }
    };

    let header_object = match header.as_object() {
        Some(object) => object,
        None => {
            findings.push("Invalid .safetensors header: root must be a JSON object.".to_string());
            return (findings, warnings);
        }
    };

    if let Some(metadata) = header_object.get(METADATA_KEY) {
        let metadata_json = metadata.to_string();
        findings.extend(scan_text_for_ssti(
            &metadata_json,
            ".safetensors __metadata__",
        ));
    }

    let data_region_len = file_size - header_end;
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(header_object.len());

    for (key, value) in header_object {
        if key == METADATA_KEY {
            continue;
        }

        let entry = match value.as_object() {
            Some(entry) => entry,
            None => {
                findings.push(format!(
                    "Malformed tensor entry '{key}' in .safetensors header."
                ));
                continue;
            }
        };

        let dtype = match entry.get("dtype").and_then(Value::as_str) {
            Some(dtype) => dtype,
            None => {
                findings.push(format!(
                    "Malformed tensor entry '{key}' in .safetensors header: missing or non-string dtype."
                ));
                continue;
            }
        };
        let bits_per_element = match dtype_bits_per_element(dtype) {
            Some(bits) => bits,
            None => {
                findings.push(format!(
                    "Invalid dtype '{dtype}' for tensor '{key}' in .safetensors header."
                ));
                continue;
            }
        };

        let shape = match entry.get("shape").and_then(Value::as_array) {
            Some(shape) => shape,
            None => {
                findings.push(format!(
                    "Malformed shape for tensor '{key}' in .safetensors header."
                ));
                continue;
            }
        };
        let element_count = match shape_element_count(shape) {
            Some(count) => count,
            None => {
                findings.push(format!(
                    "Invalid shape for tensor '{key}' in .safetensors header: dimensions must be non-negative integers that do not overflow."
                ));
                continue;
            }
        };
        let expected_bytes = match expected_tensor_bytes(element_count, bits_per_element) {
            Some(bytes) => bytes,
            None => {
                findings.push(format!(
                    "Tensor '{key}' declares a shape whose byte length overflows the .safetensors offset space."
                ));
                continue;
            }
        };

        let offsets = match entry.get("data_offsets").and_then(Value::as_array) {
            Some(offsets) if offsets.len() == 2 => offsets,
            _ => {
                findings.push(format!(
                    "Malformed data_offsets for tensor '{key}' in .safetensors header."
                ));
                continue;
            }
        };
        let start = match offsets[0].as_u64() {
            Some(start) => start,
            None => {
                findings.push(format!(
                    "Malformed data_offsets for tensor '{key}' in .safetensors header."
                ));
                continue;
            }
        };
        let end = match offsets[1].as_u64() {
            Some(end) => end,
            None => {
                findings.push(format!(
                    "Malformed data_offsets for tensor '{key}' in .safetensors header."
                ));
                continue;
            }
        };

        if start > end || end > data_region_len {
            findings.push(format!(
                "Out-of-bounds tensor offsets [{start}, {end}] for '{key}' (data region={data_region_len})."
            ));
            continue;
        }

        let declared_bytes = end - start;
        if declared_bytes != expected_bytes {
            findings.push(format!(
                "Tensor byte-length mismatch for '{key}': offsets declare {declared_bytes} bytes but dtype '{dtype}' with {element_count} elements requires {expected_bytes} bytes."
            ));
            continue;
        }

        intervals.push((start, end));
    }

    intervals.sort_unstable();
    // Tensor data must cover the payload contiguously from offset 0 and with
    // no overlaps. Any byte a tensor does not reference is an unreferenced
    // gap that can smuggle an executable or pickle payload the offset
    // declarations never mention, so each gap is reported and probed.
    let mut expected_offset: u64 = 0;
    let mut gaps_total: u64 = 0;
    let mut gaps_reported: usize = 0;
    for (start, end) in intervals {
        if start < expected_offset {
            findings.push(format!(
                "Overlapping tensor data ranges in .safetensors header: a range ending at {expected_offset} overlaps one starting at {start}."
            ));
        } else if start > expected_offset {
            let gap = start - expected_offset;
            gaps_total += 1;
            if gaps_reported < MAX_GAP_FINDINGS {
                gaps_reported += 1;
                findings.push(format!(
                    "Unreferenced inter-tensor payload gap ({gap} bytes) at offset {expected_offset} in .safetensors tensor data."
                ));
                let gap_probe_offset = header_end + expected_offset;
                match inspect_trailing_magic(&mut file, gap_probe_offset) {
                    Ok(Some(label)) => findings.push(format!(
                        "Embedded {label} hidden in .safetensors inter-tensor payload gap at offset {expected_offset}."
                    )),
                    Ok(None) => {}
                    Err(error) => warnings.push(format!(
                        "Could not inspect .safetensors inter-tensor payload gap at offset {gap_probe_offset}: {error}"
                    )),
                }
            }
        }
        if end > expected_offset {
            expected_offset = end;
        }
    }
    if gaps_total > gaps_reported as u64 {
        findings.push(format!(
            "{} additional unreferenced inter-tensor payload gaps were withheld after the report cap.",
            gaps_total - gaps_reported as u64
        ));
    }

    if expected_offset < data_region_len {
        let trailing = data_region_len - expected_offset;
        findings.push(format!(
            "Unreferenced trailing payload ({trailing} bytes) appended after declared .safetensors tensor data."
        ));
        let trailing_offset = header_end + expected_offset;
        match inspect_trailing_magic(&mut file, trailing_offset) {
            Ok(Some(label)) => findings.push(format!(
                "Embedded {label} hidden in .safetensors trailing bytes."
            )),
            Ok(None) => {}
            Err(error) => warnings.push(format!(
                "Could not inspect .safetensors trailing bytes at offset {trailing_offset}: {error}"
            )),
        }
    }

    (findings, warnings)
}

/// Read the 8-byte little-endian header-length prefix.
fn read_header_len(file: &mut File) -> io::Result<u64> {
    let mut raw = [0u8; HEADER_LEN_PREFIX_BYTES as usize];
    file.read_exact(&mut raw)?;
    Ok(u64::from_le_bytes(raw))
}

/// Bits occupied by one element of a valid safetensors dtype.
fn dtype_bits_per_element(dtype: &str) -> Option<u32> {
    match dtype {
        "BOOL" | "U8" | "I8" | "F8_E4M3" | "F8_E5M2" | "F8_E8M0" => Some(8),
        "U16" | "I16" | "F16" | "BF16" => Some(16),
        "U32" | "I32" | "F32" => Some(32),
        "U64" | "I64" | "F64" => Some(64),
        "I4" | "U4" => Some(4),
        _ => None,
    }
}

/// Element count implied by a shape: the product of its non-negative integer
/// dimensions, with an empty shape denoting a scalar (one element).
fn shape_element_count(shape: &[Value]) -> Option<u64> {
    let mut count: u64 = 1;
    for dimension in shape {
        let dimension = dimension.as_u64()?;
        count = count.checked_mul(dimension)?;
    }
    Some(count)
}

/// Exact payload bytes required for `element_count` elements of a dtype.
fn expected_tensor_bytes(element_count: u64, bits_per_element: u32) -> Option<u64> {
    let total_bits = element_count.checked_mul(u64::from(bits_per_element))?;
    Some(total_bits.div_ceil(8))
}

/// Seek to `offset` and report the label of any forbidden magic at that point,
/// reading only a small probe rather than the trailing payload.
fn inspect_trailing_magic(file: &mut File, offset: u64) -> io::Result<Option<&'static str>> {
    file.seek(SeekFrom::Start(offset))?;

    let mut probe = [0u8; TRAILING_MAGIC_PROBE_BYTES];
    let mut filled = 0;
    while filled < probe.len() {
        match file.read(&mut probe[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }

    let head = &probe[..filled];
    for &(magic, label) in FORBIDDEN_EXECUTABLE_MAGICS {
        if head.starts_with(magic) {
            return Ok(Some(label));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use tempfile::NamedTempFile;

    fn artifact(header: &Value, payload: &[u8]) -> Vec<u8> {
        let header_bytes = serde_json::to_vec(header).expect("serialize header");
        let mut out = Vec::with_capacity(8 + header_bytes.len() + payload.len());
        out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(payload);
        out
    }

    fn scan(bytes: &[u8]) -> (Vec<String>, Vec<String>) {
        let file = NamedTempFile::new().expect("create temp file");
        fs::write(file.path(), bytes).expect("write artifact");
        validate_safetensors_structure(file.path(), bytes.len() as u64)
    }

    #[test]
    fn accepts_valid_safetensors() {
        let header = json!({
            "__metadata__": {"format": "pt"},
            "weight": {"dtype": "F32", "shape": [2, 3], "data_offsets": [0, 24]}
        });
        let (findings, warnings) = scan(&artifact(&header, &[0u8; 24]));
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }

    #[test]
    fn accepts_empty_header_and_payload() {
        let (findings, warnings) = scan(&artifact(&json!({}), &[]));
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }

    #[test]
    fn accepts_multiple_tensors_with_adjacent_offsets() {
        let header = json!({
            "a": {"dtype": "BF16", "shape": [2], "data_offsets": [0, 4]},
            "b": {"dtype": "U8", "shape": [4, 1], "data_offsets": [4, 8]},
            "scalar": {"dtype": "F64", "shape": [], "data_offsets": [8, 16]}
        });
        let (findings, _warnings) = scan(&artifact(&header, &[0u8; 16]));
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn rejects_file_smaller_than_prefix() {
        let (findings, _warnings) = scan(&[0u8; 7]);
        assert!(
            findings.iter().any(|f| f.contains("smaller than")),
            "expected size finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_zero_header_length() {
        let (findings, _warnings) = scan(&0u64.to_le_bytes());
        assert!(
            findings.iter().any(|f| f.contains("header length")),
            "expected header-length finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_header_length_overflow() {
        let (findings, _warnings) = scan(&u64::MAX.to_le_bytes());
        assert!(
            findings
                .iter()
                .any(|f| f.contains("overflow or truncation")),
            "expected overflow finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_header_length_above_cap() {
        let file = NamedTempFile::new().expect("create temp file");
        fs::write(
            file.path(),
            (MAX_SAFETENSORS_HEADER_BYTES + 1).to_le_bytes(),
        )
        .expect("write prefix");
        let declared_size = MAX_SAFETENSORS_HEADER_BYTES + 9;
        let (findings, _warnings) = validate_safetensors_structure(file.path(), declared_size);
        assert!(
            findings.iter().any(|f| f.contains("header length")),
            "expected header-length finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_truncated_header() {
        let mut bytes = 100u64.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[b'{'; 10]);
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings.iter().any(|f| f.contains("header length")),
            "expected truncation finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_invalid_utf8_header() {
        let mut bytes = 2u64.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings.iter().any(|f| f.contains("UTF-8")),
            "expected UTF-8 finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_non_object_header() {
        let (findings, _warnings) = scan(&artifact(&json!([1, 2, 3]), &[]));
        assert!(
            findings
                .iter()
                .any(|f| f.contains("root must be a JSON object")),
            "expected root-object finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_invalid_dtype() {
        let header = json!({
            "weight": {"dtype": "FLOAT32", "shape": [1], "data_offsets": [0, 4]}
        });
        let (findings, _warnings) = scan(&artifact(&header, &[0u8; 4]));
        assert!(
            findings.iter().any(|f| f.contains("Invalid dtype")),
            "expected dtype finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_negative_shape_dimension() {
        let header = json!({
            "weight": {"dtype": "F32", "shape": [-1], "data_offsets": [0, 4]}
        });
        let (findings, _warnings) = scan(&artifact(&header, &[0u8; 4]));
        assert!(
            findings.iter().any(|f| f.contains("Invalid shape")),
            "expected shape finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_overflowing_shape_product() {
        let header = json!({
            "weight": {
                "dtype": "U8",
                "shape": [u64::MAX, 2],
                "data_offsets": [0, 0]
            }
        });
        let (findings, _warnings) = scan(&artifact(&header, &[]));
        assert!(
            findings
                .iter()
                .any(|f| f.contains("shape") && f.contains("overflow")),
            "expected shape-overflow finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_shape_byte_length_mismatch() {
        let header = json!({
            "weight": {"dtype": "F32", "shape": [2], "data_offsets": [0, 4]}
        });
        let (findings, _warnings) = scan(&artifact(&header, &[0u8; 4]));
        assert!(
            findings.iter().any(|f| f.contains("byte-length mismatch")),
            "expected byte-length finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_malformed_data_offsets() {
        for offsets in [json!([0]), json!([0, 1, 2]), json!([-1, 0]), json!("0..4")] {
            let header = json!({
                "weight": {"dtype": "F32", "shape": [1], "data_offsets": offsets}
            });
            let (findings, _warnings) = scan(&artifact(&header, &[0u8; 4]));
            assert!(
                findings.iter().any(|f| f.contains("data_offsets")),
                "expected data_offsets finding for {offsets}: {findings:?}"
            );
        }
    }

    #[test]
    fn rejects_offsets_beyond_data_region() {
        let header = json!({
            "weight": {"dtype": "F32", "shape": [1], "data_offsets": [0, 8]}
        });
        let (findings, _warnings) = scan(&artifact(&header, &[0u8; 4]));
        assert!(
            findings.iter().any(|f| f.contains("Out-of-bounds")),
            "expected out-of-bounds finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_overlapping_tensor_ranges() {
        let header = json!({
            "a": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            "b": {"dtype": "F32", "shape": [1], "data_offsets": [2, 6]}
        });
        let (findings, _warnings) = scan(&artifact(&header, &[0u8; 6]));
        assert!(
            findings.iter().any(|f| f.contains("Overlapping")),
            "expected overlap finding: {findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.contains("trailing payload")),
            "overlap test should not leave trailing bytes: {findings:?}"
        );
    }

    #[test]
    fn accepts_tensors_in_non_monotonic_header_order() {
        let header = json!({
            "later": {"dtype": "F32", "shape": [1], "data_offsets": [4, 8]},
            "earlier": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}
        });
        let (findings, _warnings) = scan(&artifact(&header, &[0u8; 8]));
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn rejects_unreferenced_trailing_payload() {
        let header = json!({
            "weight": {"dtype": "U8", "shape": [4], "data_offsets": [0, 4]}
        });
        let (findings, _warnings) = scan(&artifact(&header, &[0u8; 8]));
        assert!(
            findings.iter().any(|f| f.contains("trailing payload")),
            "expected trailing finding: {findings:?}"
        );
    }

    #[test]
    fn detects_elf_hidden_in_trailing_bytes() {
        let header = json!({
            "weight": {"dtype": "U8", "shape": [4], "data_offsets": [0, 4]}
        });
        let mut payload = vec![0u8; 4];
        payload.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
        let (findings, _warnings) = scan(&artifact(&header, &payload));
        assert!(
            findings.iter().any(|f| f.contains("trailing payload")),
            "expected trailing finding: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.contains("Linux ELF executable") && f.contains("trailing bytes")),
            "expected hidden ELF finding: {findings:?}"
        );
    }

    #[test]
    fn rejects_inter_tensor_gap_hiding_elf_payload() {
        let header = json!({
            "first": {"dtype": "U8", "shape": [4], "data_offsets": [0, 4]},
            "second": {"dtype": "U8", "shape": [4], "data_offsets": [1004, 1008]}
        });
        let mut payload = vec![0u8; 1008];
        payload[4..12].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");

        let (findings, warnings) = scan(&artifact(&header, &payload));
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("inter-tensor payload gap") && f.contains("1000 bytes")),
            "expected unreferenced gap finding: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.contains("Linux ELF executable")
                    && f.contains("inter-tensor payload gap")),
            "expected hidden ELF-in-gap finding: {findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.contains("trailing payload")),
            "gap test should not also report trailing bytes: {findings:?}"
        );
    }

    #[test]
    fn rejects_leading_gap_before_first_tensor() {
        let header = json!({
            "weight": {"dtype": "U8", "shape": [4], "data_offsets": [64, 68]}
        });
        let mut payload = vec![0u8; 68];
        payload[..9].copy_from_slice(b"\x80\x04payload");

        let (findings, _warnings) = scan(&artifact(&header, &payload));
        assert!(
            findings
                .iter()
                .any(|f| f.contains("inter-tensor payload gap") && f.contains("64 bytes")),
            "expected leading gap finding: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.to_lowercase().contains("pickle protocol 4")),
            "expected hidden pickle-in-gap finding: {findings:?}"
        );
    }

    #[test]
    fn detects_pickle_hidden_in_trailing_bytes() {
        let header = json!({
            "weight": {"dtype": "U8", "shape": [0], "data_offsets": [0, 0]}
        });
        let payload = b"\x80\x04pickle-payload";
        let (findings, _warnings) = scan(&artifact(&header, payload));
        assert!(
            findings.iter().any(|f| f.contains("trailing payload")),
            "expected trailing finding: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.to_lowercase().contains("pickle protocol 4")),
            "expected hidden pickle finding: {findings:?}"
        );
    }

    #[test]
    fn detects_ssti_in_metadata() {
        let header = json!({
            "__metadata__": {
                "chat_template": "{{ cycler.__init__.__globals__.os.system('id') }}"
            }
        });
        let (findings, _warnings) = scan(&artifact(&header, &[]));
        assert!(
            findings
                .iter()
                .any(|f| f.contains(".safetensors __metadata__")),
            "expected metadata SSTI finding: {findings:?}"
        );
    }

    #[test]
    fn does_not_treat_metadata_as_tensor() {
        let header = json!({
            "__metadata__": {"format": "pt", "note": "clean"},
        });
        let (findings, _warnings) = scan(&artifact(&header, &[]));
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }
}
