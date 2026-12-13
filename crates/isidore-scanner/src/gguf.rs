#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Structural, SSTI, and polyglot validation for `.gguf` weight artifacts.
//!
//! GGUF files can be many gigabytes, so every read here is bounded: only the
//! 8 MiB head region (magic, header, metadata/chat_template strings) and a
//! 64 KiB tail window are ever streamed into memory. The larger head region
//! keeps tokenizer metadata (large vocabulary arrays precede
//! `tokenizer.chat_template`) inside the SSTI scan window.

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
/// Maximum number of trailing bytes inspected for polyglot payloads. 64 KiB
/// covers a complete ZIP end-of-central-directory record.
const TAIL_REGION_BYTES: u64 = 64 * 1024;
/// Integer-overflow exploit guard for declared tensor count.
const MAX_TENSOR_COUNT: u64 = 10_000_000;
/// Integer-overflow exploit guard for declared key/value count.
const MAX_KV_COUNT: u64 = 1_000_000;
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
    findings.extend(scan_text_for_ssti(&head_text, SSTI_CONTEXT));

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
    fn detects_chat_template_ssti_beyond_old_head_region() {
        // Real tokenizers can put large vocabulary arrays before
        // `tokenizer.chat_template`; it must remain inside the scan window.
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
