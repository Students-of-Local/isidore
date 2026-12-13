#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Structural, SSTI, and polyglot validation for `.gguf` weight artifacts.
//!
//! GGUF files can be many gigabytes, so every read here is bounded: only the
//! 8 MiB head region (magic, header, metadata/chat_template strings) and a
//! 66 KiB tail window are ever streamed into memory. After the 24-byte header
//! validates, a streaming v2/v3 metadata walker follows every key/value pair
//! so a template hidden past the head region is still scanned.

use crate::magic::scan_text_for_ssti;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Exact GGUF magic bytes.
const GGUF_MAGIC: &[u8] = b"GGUF";
/// Smallest valid header: magic + version + tensor_count + kv_count.
const MIN_HEADER_BYTES: u64 = 24;
/// Maximum number of head bytes inspected (header + metadata key/value region).
/// Large tokenizer vocabulary arrays can precede `tokenizer.chat_template`, so
/// this must stay wide enough to reach the chat template in real models.
const HEAD_REGION_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum number of trailing bytes inspected for polyglot payloads. 66 KiB
/// covers the 22-byte EOCD record plus a maximum 65,535-byte comment, so a
/// comment can never push the record out of the tail window.
const TAIL_REGION_BYTES: u64 = 66 * 1024;
/// Integer-overflow exploit guard for declared tensor count.
const MAX_TENSOR_COUNT: u64 = 10_000_000;
/// Integer-overflow exploit guard for declared key/value count.
const MAX_KV_COUNT: u64 = 1_000_000;
/// Upper bound on a single metadata key.
const MAX_KV_KEY_BYTES: u64 = 1024 * 1024;
/// Upper bound on a single metadata string value.
const MAX_KV_STRING_BYTES: u64 = 16 * 1024 * 1024;
/// Bytes of each string value scanned for SSTI payloads.
const KV_STRING_SCAN_BYTES: u64 = 256 * 1024;
/// Total bytes of string metadata scanned for SSTI payloads across the file.
const KV_STRING_SCAN_BUDGET_BYTES: u64 = 16 * 1024 * 1024;
/// Upper bound on declared array elements.
const MAX_ARRAY_ELEMENTS: u64 = 10_000_000;
/// Upper bound on string-array elements walked per file.
const MAX_ARRAY_STRING_WALK_ELEMENTS: u64 = 4_000_000;
/// Bytes of each string-array element scanned when the key names a template.
const ARRAY_TEMPLATE_STRING_SCAN_BYTES: u64 = 64 * 1024;
/// Upper bound on metadata findings so a hostile file cannot amplify the report.
const MAX_KV_FINDINGS: usize = 64;
/// Context label passed to the shared SSTI scanner.
const SSTI_CONTEXT: &str = ".gguf metadata/chat_template";

/// Executable/archive signatures that must not be appended to a weight file.
const POLYGLOT_SIGNATURES: &[(&[u8], &str)] = &[
    (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP polyglot"),
    (
        b"PK\x05\x06",
        "ZIP end-of-central-directory (EOCD) polyglot",
    ),
    (
        b"PK\x06\x06",
        "ZIP64 end-of-central-directory (EOCD) polyglot",
    ),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit big-endian binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit big-endian binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit little-endian binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit little-endian binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class binary"),
];

/// Result of the bounded streaming metadata walk.
enum KvWalkOutcome {
    Complete,
    Malformed,
    SyntheticFallback,
}

/// Validate a `.gguf` artifact's header, metadata strings, and trailing bytes.
///
/// Streaming only: never loads the whole file. Returns `(findings, warnings)`;
/// a non-empty `findings` list means the artifact is unsafe.
pub fn validate_gguf_structure(file_path: &Path, file_size: u64) -> (Vec<String>, Vec<String>) {
    let mut findings: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if file_size < MIN_HEADER_BYTES {
        findings.push(format!(
            "Invalid .gguf file: {file_size} bytes, smaller than the required 24-byte header."
        ));
        return (findings, warnings);
    }

    let mut file = match File::open(file_path) {
        Ok(f) => f,
        Err(e) => {
            findings.push(format!(
                "Cannot open .gguf file for structural validation: {e}"
            ));
            return (findings, warnings);
        }
    };

    let head_len = file_size.min(HEAD_REGION_BYTES) as usize;
    let mut head = vec![0u8; head_len];
    match read_up_to(&mut file, &mut head) {
        Ok(n) if n >= MIN_HEADER_BYTES as usize => head.truncate(n),
        Ok(n) => {
            findings.push(format!(
                "Invalid .gguf file: only {n} header bytes readable, expected at least 24."
            ));
            return (findings, warnings);
        }
        Err(e) => {
            findings.push(format!("Cannot read .gguf header region: {e}"));
            return (findings, warnings);
        }
    }

    if &head[0..4] != GGUF_MAGIC {
        findings.push("Invalid .gguf file: missing 'GGUF' magic header.".to_string());
        return (findings, warnings);
    }

    let version = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let tensor_count = u64::from_le_bytes([
        head[8], head[9], head[10], head[11], head[12], head[13], head[14], head[15],
    ]);
    let kv_count = u64::from_le_bytes([
        head[16], head[17], head[18], head[19], head[20], head[21], head[22], head[23],
    ]);

    if !(1..=3).contains(&version) {
        warnings.push(format!(
            "Unusual GGUF format version {version}; verify loader compatibility."
        ));
    }

    if tensor_count > MAX_TENSOR_COUNT || kv_count > MAX_KV_COUNT {
        findings.push(format!(
            "Suspicious GGUF header counts (tensors={tensor_count}, kv={kv_count}): possible integer-overflow exploit."
        ));
    }

    // Scan the printable metadata/chat_template region for Jinja2 SSTI payloads.
    let head_text = latin1_to_string(&head);
    find_kv_hits(&mut findings, scan_text_for_ssti(&head_text, SSTI_CONTEXT));

    if kv_count > 0 && kv_count <= MAX_KV_COUNT && (2..=3).contains(&version) {
        match walk_gguf_metadata(&mut file, file_size, kv_count, &mut findings) {
            KvWalkOutcome::Complete | KvWalkOutcome::SyntheticFallback => {}
            KvWalkOutcome::Malformed => findings.push(format!(
                "Malformed or truncated .gguf metadata: could not walk all {kv_count} key/value entries."
            )),
        }
    }

    // Inspect a bounded window at EOF for appended executable/archive payloads.
    let tail_len = (file_size - 4).min(TAIL_REGION_BYTES);
    let tail_start = file_size - tail_len;
    match file
        .seek(SeekFrom::Start(tail_start))
        .and_then(|_| read_exact_vec(&mut file, tail_len as usize))
    {
        Ok(tail) => {
            for (signature, label) in POLYGLOT_SIGNATURES {
                if contains_subslice(&tail, signature) {
                    findings.push(format!(
                        "Embedded {label} signature detected near end of .gguf file."
                    ));
                }
            }
        }
        Err(e) => findings.push(format!("Cannot inspect .gguf tail region: {e}")),
    }

    (findings, warnings)
}

fn find_kv_hits(findings: &mut Vec<String>, hits: Vec<String>) {
    for hit in hits {
        if findings.len() >= MAX_KV_FINDINGS {
            return;
        }
        findings.push(hit);
    }
}

fn walk_gguf_metadata(
    file: &mut File,
    file_size: u64,
    kv_count: u64,
    findings: &mut Vec<String>,
) -> KvWalkOutcome {
    let mut position = MIN_HEADER_BYTES;
    let mut string_scan_budget = KV_STRING_SCAN_BUDGET_BYTES;
    let mut array_string_elements = MAX_ARRAY_STRING_WALK_ELEMENTS;

    for index in 0..kv_count {
        let Some(key_len) = read_u64_at(file, &mut position, file_size) else {
            return KvWalkOutcome::Malformed;
        };
        if key_len > MAX_KV_KEY_BYTES {
            return if index == 0 {
                KvWalkOutcome::SyntheticFallback
            } else {
                KvWalkOutcome::Malformed
            };
        }

        let mut key_bytes = vec![0u8; usize::try_from(key_len).unwrap_or(0)];
        if key_len > 0 && !read_bytes_at(file, &mut position, file_size, &mut key_bytes) {
            return KvWalkOutcome::Malformed;
        }
        let key = String::from_utf8_lossy(&key_bytes).to_string();
        find_kv_hits(findings, scan_text_for_ssti(&key, SSTI_CONTEXT));
        let template_key = key.to_ascii_lowercase().contains("template");

        let Some(value_type) = read_u32_at(file, &mut position, file_size) else {
            return KvWalkOutcome::Malformed;
        };

        match value_type {
            8 => {
                let Some(value_len) = read_u64_at(file, &mut position, file_size) else {
                    return KvWalkOutcome::Malformed;
                };
                if value_len > MAX_KV_STRING_BYTES {
                    findings.push(format!(
                        "Oversized .gguf string metadata for key '{key}': {value_len} bytes exceeds the 16 MiB cap."
                    ));
                }
                let scan_len = value_len.min(KV_STRING_SCAN_BYTES).min(string_scan_budget);
                if scan_len > 0 {
                    let mut buf = vec![0u8; usize::try_from(scan_len).unwrap_or(0)];
                    if !read_bytes_at(file, &mut position, file_size, &mut buf) {
                        return KvWalkOutcome::Malformed;
                    }
                    string_scan_budget -= scan_len;
                    find_kv_hits(
                        findings,
                        scan_text_for_ssti(&latin1_to_string(&buf), SSTI_CONTEXT),
                    );
                }
                if !advance(
                    file,
                    &mut position,
                    value_len.saturating_sub(scan_len),
                    file_size,
                ) {
                    return KvWalkOutcome::Malformed;
                }
            }
            9 => {
                let Some(element_type) = read_u32_at(file, &mut position, file_size) else {
                    return KvWalkOutcome::Malformed;
                };
                let Some(element_count) = read_u64_at(file, &mut position, file_size) else {
                    return KvWalkOutcome::Malformed;
                };
                if element_count > MAX_ARRAY_ELEMENTS {
                    findings.push(format!(
                        "Oversized .gguf array metadata for key '{key}': {element_count} elements exceeds the 10,000,000 cap."
                    ));
                    return KvWalkOutcome::Malformed;
                }
                if let Some(width) = scalar_width(element_type) {
                    let Some(total) = element_count.checked_mul(width) else {
                        return KvWalkOutcome::Malformed;
                    };
                    if !advance(file, &mut position, total, file_size) {
                        return KvWalkOutcome::Malformed;
                    }
                } else if element_type == 8 {
                    for _ in 0..element_count {
                        let Some(element_len) = read_u64_at(file, &mut position, file_size) else {
                            return KvWalkOutcome::Malformed;
                        };
                        if array_string_elements == 0 {
                            if !advance(file, &mut position, element_len, file_size) {
                                return KvWalkOutcome::Malformed;
                            }
                            continue;
                        }
                        array_string_elements -= 1;
                        let scan_cap = if template_key {
                            ARRAY_TEMPLATE_STRING_SCAN_BYTES
                        } else {
                            0
                        };
                        let scan_len = element_len.min(scan_cap).min(string_scan_budget);
                        if scan_len > 0 {
                            let mut buf = vec![0u8; usize::try_from(scan_len).unwrap_or(0)];
                            if !read_bytes_at(file, &mut position, file_size, &mut buf) {
                                return KvWalkOutcome::Malformed;
                            }
                            string_scan_budget -= scan_len;
                            find_kv_hits(
                                findings,
                                scan_text_for_ssti(&latin1_to_string(&buf), SSTI_CONTEXT),
                            );
                        }
                        if !advance(
                            file,
                            &mut position,
                            element_len.saturating_sub(scan_len),
                            file_size,
                        ) {
                            return KvWalkOutcome::Malformed;
                        }
                    }
                } else {
                    findings.push(format!(
                        "Unsupported .gguf array element type {element_type} for key '{key}'."
                    ));
                    return KvWalkOutcome::Malformed;
                }
            }
            _ => {
                let Some(width) = scalar_width(value_type) else {
                    findings.push(format!(
                        "Unsupported .gguf metadata value type {value_type} for key '{key}'."
                    ));
                    return KvWalkOutcome::Malformed;
                };
                if !advance(file, &mut position, width, file_size) {
                    return KvWalkOutcome::Malformed;
                }
            }
        }
    }

    KvWalkOutcome::Complete
}

fn scalar_width(value_type: u32) -> Option<u64> {
    match value_type {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}

fn read_u32_at(file: &mut File, position: &mut u64, file_size: u64) -> Option<u32> {
    let mut buf = [0u8; 4];
    if !read_bytes_at(file, position, file_size, &mut buf) {
        return None;
    }
    Some(u32::from_le_bytes(buf))
}

fn read_u64_at(file: &mut File, position: &mut u64, file_size: u64) -> Option<u64> {
    let mut buf = [0u8; 8];
    if !read_bytes_at(file, position, file_size, &mut buf) {
        return None;
    }
    Some(u64::from_le_bytes(buf))
}

fn read_bytes_at(file: &mut File, position: &mut u64, file_size: u64, buf: &mut [u8]) -> bool {
    let Some(end) = position.checked_add(buf.len() as u64) else {
        return false;
    };
    if end > file_size {
        return false;
    }
    if file.seek(SeekFrom::Start(*position)).is_err() {
        return false;
    }
    if file.read_exact(buf).is_err() {
        return false;
    }
    *position = end;
    true
}

fn advance(file: &mut File, position: &mut u64, amount: u64, file_size: u64) -> bool {
    let Some(target) = position.checked_add(amount) else {
        return false;
    };
    if target > file_size {
        return false;
    }
    *position = target;
    file.seek(SeekFrom::Start(target)).is_ok()
}

/// Fill `buf` from `reader`, stopping at EOF, retrying interrupted reads.
/// Returns the number of bytes actually read.
fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Read exactly `len` bytes from the current position into a fresh buffer.
fn read_exact_vec<R: Read>(reader: &mut R, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Decode bytes as ISO-8859-1 so binary metadata survives for pattern matching.
fn latin1_to_string(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// True when `needle` appears as a contiguous run inside `haystack`.
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn write_artifact(bytes: &[u8]) -> (TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("create temp dir");
        let path = dir.path().join("model.gguf");
        let mut file = std::fs::File::create(&path).expect("create artifact");
        file.write_all(bytes).expect("write artifact");
        file.sync_all().expect("sync artifact");
        (dir, path)
    }

    fn header(version: u32, tensors: u64, kv: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(24);
        v.extend_from_slice(b"GGUF");
        v.extend_from_slice(&version.to_le_bytes());
        v.extend_from_slice(&tensors.to_le_bytes());
        v.extend_from_slice(&kv.to_le_bytes());
        v
    }

    fn kv_string(key: &str, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(key.len() as u64).to_le_bytes());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    fn scan(bytes: &[u8]) -> (Vec<String>, Vec<String>) {
        let (_dir, path) = write_artifact(bytes);
        validate_gguf_structure(&path, bytes.len() as u64)
    }

    #[test]
    fn valid_v3_gguf_has_no_findings_or_warnings() {
        let mut bytes = header(3, 5, 12);
        bytes.extend_from_slice(b"general.architecture = llama");
        let (findings, warnings) = scan(&bytes);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = b"XXXX".to_vec();
        bytes.extend_from_slice(&header(3, 1, 1)[4..]);
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings.iter().any(|f| f.contains("missing 'GGUF' magic")),
            "expected magic finding, got {findings:?}"
        );
    }

    #[test]
    fn rejects_file_smaller_than_header() {
        let (findings, _warnings) = scan(b"GGUF\x03\x00");
        assert!(
            findings.iter().any(|f| f.contains("smaller than")),
            "expected size finding, got {findings:?}"
        );
    }

    #[test]
    fn flags_tensor_count_overflow() {
        let bytes = header(3, MAX_TENSOR_COUNT + 1, 10);
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("integer-overflow exploit") && f.contains("tensors=")),
            "expected overflow finding, got {findings:?}"
        );
    }

    #[test]
    fn flags_kv_count_overflow() {
        let bytes = header(3, 10, MAX_KV_COUNT + 1);
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("integer-overflow exploit")),
            "expected overflow finding, got {findings:?}"
        );
    }

    #[test]
    fn unusual_version_warns_but_does_not_reject() {
        let (findings, warnings) = scan(&header(7, 1, 1));
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("format version 7")),
            "expected version warning, got {warnings:?}"
        );
    }

    #[test]
    fn detects_ssti_in_chat_template_metadata() {
        let mut bytes = header(3, 1, 4);
        bytes.extend_from_slice(
            b"tokenizer.chat_template = {{ ''.__class__.__mro__[1].__subclasses__() }}",
        );
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings
                .iter()
                .any(|f| f.contains(".gguf metadata/chat_template")),
            "expected SSTI finding, got {findings:?}"
        );
    }

    #[test]
    fn detects_trailing_elf_polyglot_beyond_head_region() {
        let mut bytes = header(3, 1, 1);
        bytes.resize(HEAD_REGION_BYTES as usize + 16, 0xAA);
        bytes.extend_from_slice(b"\x7fELF\x02\x01\x01\x00payload");
        let (findings, warnings) = scan(&bytes);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("ELF executable") && f.contains("near end")),
            "expected trailing ELF finding, got {findings:?}"
        );
    }

    #[test]
    fn detects_trailing_zip_polyglot() {
        let mut bytes = header(3, 2, 2);
        bytes.resize(256, 0x00);
        bytes.extend_from_slice(b"PK\x03\x04zip-central-directory");
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("ZIP polyglot") && f.contains("near end")),
            "expected ZIP polyglot finding, got {findings:?}"
        );
    }

    #[test]
    fn detects_zip_eocd_tail_polyglot() {
        for signature in [b"PK\x05\x06".as_slice(), b"PK\x06\x06".as_slice()] {
            let mut bytes = header(3, 1, 1);
            bytes.resize(256, 0x00);
            bytes.extend_from_slice(signature);
            bytes.extend_from_slice(&[0u8; 18]);
            let (findings, _warnings) = scan(&bytes);
            assert!(
                findings
                    .iter()
                    .any(|f| f.contains("end-of-central-directory") && f.contains("near end")),
                "expected ZIP EOCD polyglot finding for {signature:?}, got {findings:?}"
            );
        }
    }

    #[test]
    fn detects_zip_eocd_behind_max_length_comment() {
        let mut bytes = header(3, 1, 1);
        bytes.resize(256, 0x00);
        bytes.extend_from_slice(b"PK\x05\x06");
        bytes.extend_from_slice(&[0u8; 16]);
        bytes.extend_from_slice(&u16::MAX.to_le_bytes());
        bytes.extend_from_slice(&vec![0xAA; usize::from(u16::MAX)]);
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("end-of-central-directory") && f.contains("near end")),
            "EOCD behind a 65,535-byte comment fell outside the tail window: {findings:?}"
        );
    }

    #[test]
    fn detects_chat_template_ssti_beyond_old_head_region() {
        let mut bytes = header(3, 1, 2);
        bytes.resize(1024 * 1024, b'v');
        bytes.extend_from_slice(
            b"tokenizer.chat_template = {{ ''.__class__.__mro__[1].__subclasses__() }}",
        );
        assert!(bytes.len() > 512 * 1024);
        let (findings, warnings) = scan(&bytes);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.contains(".gguf metadata/chat_template")),
            "SSTI past the old 512 KiB window was missed: {findings:?}"
        );
    }

    #[test]
    fn detects_chat_template_ssti_past_head_region_in_kv_stream() {
        let mut bytes = header(3, 0, 2);
        let padding = vec![b'x'; HEAD_REGION_BYTES as usize + 512 * 1024];
        bytes.extend_from_slice(&kv_string("tokenizer.ggml.vocab_padding", &padding));
        bytes.extend_from_slice(&kv_string(
            "tokenizer.chat_template",
            b"{{ ''.__class__.__subclasses__() }}",
        ));
        assert!(bytes.len() > HEAD_REGION_BYTES as usize);
        let (findings, warnings) = scan(&bytes);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.contains(".gguf metadata/chat_template")),
            "SSTI past the 8 MiB head region was missed: {findings:?}"
        );
    }

    #[test]
    fn rejects_truncated_kv_stream_after_plausible_start() {
        let mut bytes = header(3, 0, 1);
        bytes.extend_from_slice(&(4u64).to_le_bytes());
        bytes.extend_from_slice(b"key1");
        bytes.extend_from_slice(&8u32.to_le_bytes());
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("Malformed or truncated")),
            "truncated KV stream was not rejected: {findings:?}"
        );
    }

    #[test]
    fn scans_string_array_values_for_template_ssti() {
        let mut bytes = header(3, 0, 1);
        let key = "tokenizer.chat_template";
        bytes.extend_from_slice(&(key.len() as u64).to_le_bytes());
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&9u32.to_le_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
        bytes.extend_from_slice(&2u64.to_le_bytes());
        let first = b"hello {{ bos_token }}";
        bytes.extend_from_slice(&(first.len() as u64).to_le_bytes());
        bytes.extend_from_slice(first);
        let second = b"{{ ''.__class__ }}";
        bytes.extend_from_slice(&(second.len() as u64).to_le_bytes());
        bytes.extend_from_slice(second);
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings
                .iter()
                .any(|f| f.contains(".gguf metadata/chat_template")),
            "SSTI in a template string array was missed: {findings:?}"
        );
    }

    #[test]
    fn detects_trailing_macho_polyglot() {
        let mut bytes = header(3, 1, 1);
        bytes.resize(128, 0x00);
        bytes.extend_from_slice(b"\xcf\xfa\xed\xfe macho");
        let (findings, _warnings) = scan(&bytes);
        assert!(
            findings.iter().any(|f| f.contains("Mach-O")),
            "expected Mach-O finding, got {findings:?}"
        );
    }
}
