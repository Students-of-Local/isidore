#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Binary magic, archive polyglot, and Jinja2 SSTI inspection.
//!
//! Mirrors the Python reference scanner (`isidore/scanner.py`): rejected
//! executable prefixes, pickle protocols, polyglot ZIP members, TAR/compressed
//! containers, and template-injection payloads.

use regex::Regex;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

/// Executable / bytecode / script / compressed-container magic prefixes
/// forbidden inside weight artifacts.
pub const FORBIDDEN_EXECUTABLE_MAGICS: &[(&[u8], &str)] = &[
    (b"\x7fELF", "Linux ELF executable"),
    (b"MZ", "Windows PE/MZ executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit little-endian binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit little-endian binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal or Java class binary"),
    (b"\x00asm", "WebAssembly executable module"),
    (b"#!", "Executable shell/interpreter shebang script"),
    (b"\x80\x02", "Python pickle protocol 2 payload"),
    (b"\x80\x03", "Python pickle protocol 3 payload"),
    (b"\x80\x04", "Python pickle protocol 4 payload"),
    (b"\x80\x05", "Python pickle protocol 5 payload"),
    (b"\x1f\x8b", "GZIP compressed archive"),
    (b"BZh", "BZIP2 compressed archive"),
    (b"\xfd7zXZ\x00", "XZ compressed archive"),
    (b"\x28\xb5\x2f\xfd", "ZSTD compressed archive"),
];

/// Member extensions that turn a weight archive into a code-distribution vector.
const DANGEROUS_ARCHIVE_EXTS: &[&str] = &[
    ".pkl", ".pickle", ".py", ".pyc", ".sh", ".bash", ".exe", ".dll", ".so", ".dylib", ".bat",
    ".ps1",
];

/// Maximum ZIP entries inspected. A hostile archive can declare millions of
/// members (or trigger expensive per-member work), so oversized archives are
/// rejected as a denial-of-service vector instead of being enumerated.
const MAX_ZIP_ENTRIES: usize = 4_096;

/// Bytes probed at the start of each ZIP member's decompressed content.
const ZIP_MEMBER_PROBE_BYTES: usize = 16;

/// Executable/pickle magic prefixes rejected even inside a benign-named ZIP
/// member (`archive/data`, `weights.bin`, ...). Compressed-container magic is
/// omitted: nesting a GZIP blob in a ZIP is not itself executable.
const ZIP_MEMBER_FORBIDDEN_MAGICS: &[(&[u8], &str)] = &[
    (b"\x7fELF", "Linux ELF executable"),
    (b"MZ", "Windows PE/MZ executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit little-endian binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit little-endian binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal or Java class binary"),
    (b"\x00asm", "WebAssembly executable module"),
    (b"\x80\x02", "Python pickle protocol 2 payload"),
    (b"\x80\x03", "Python pickle protocol 3 payload"),
    (b"\x80\x04", "Python pickle protocol 4 payload"),
    (b"\x80\x05", "Python pickle protocol 5 payload"),
];

/// Offset of the POSIX TAR `ustar` magic inside a 512-byte header block.
const USTAR_OFFSET: usize = 257;

static SSTI_PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();

fn ssti_patterns() -> &'static Vec<(Regex, &'static str)> {
    SSTI_PATTERNS.get_or_init(|| {
        let defs: &[(&str, &str)] = &[
            (r"(?i)__class__", "__class__"),
            (r"(?i)__mro__", "__mro__"),
            (r"(?i)__subclasses__", "__subclasses__"),
            (r"(?i)__globals__", "__globals__"),
            (r"(?i)__builtins__", "__builtins__"),
            (r"(?i)__import__", "__import__"),
            (
                r"(?i)\b(?:os\.system|subprocess|popen|importlib|ctypes)\b",
                "os.system/subprocess/popen/importlib/ctypes",
            ),
            (r"(?i)\b(?:eval|exec)\s*\(", "eval/exec invocation"),
            (
                r"(?i)cycler\.__init__|joiner\.__init__|lipsum\.__globals__",
                "Jinja2 gadget chain",
            ),
        ];
        defs.iter()
            .map(|(pat, label)| {
                (
                    Regex::new(pat).expect("static SSTI regex must compile"),
                    *label,
                )
            })
            .collect()
    })
}

/// True when `head` begins with a pickle protocol 2..5 opcode prefix.
pub fn has_pickle_magic(head: &[u8]) -> bool {
    matches!(head.first(), Some(0x80))
        && head
            .get(1)
            .is_some_and(|protocol| (2..=5).contains(protocol))
}

/// Scan free text (chat templates, tokenizer configs, metadata) for Jinja2 /
/// Python SSTI and code-execution gadget patterns.
pub fn scan_text_for_ssti(text: &str, context: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for (pattern, label) in ssti_patterns() {
        if pattern.is_match(text) {
            hits.push(format!(
                "Potential Jinja2/code-execution payload ({label}) detected in {context}."
            ));
        }
    }
    hits
}

fn has_traversal_or_absolute(name: &str) -> bool {
    if name.starts_with('/') || name.starts_with('\\') {
        return true;
    }
    // Windows drive-absolute path (e.g. `C:\...`).
    if name.len() >= 2 && name.as_bytes()[1] == b':' {
        return true;
    }
    name.split(['/', '\\']).any(|component| component == "..")
}

fn inspect_zip(file_path: &Path, display_name: &str, findings: &mut Vec<String>) {
    let file = match std::fs::File::open(file_path) {
        Ok(file) => file,
        Err(err) => {
            findings.push(format!("Cannot open ZIP archive '{display_name}': {err}"));
            return;
        }
    };
    let mut archive = match zip::ZipArchive::new(file) {
        Ok(archive) => archive,
        Err(err) => {
            findings.push(format!(
                "Corrupt ZIP signature inside '{display_name}': {err}"
            ));
            return;
        }
    };

    let entry_count = archive.len();
    if entry_count > MAX_ZIP_ENTRIES {
        findings.push(format!(
            "ZIP archive '{display_name}' declares {entry_count} members, exceeding the {MAX_ZIP_ENTRIES}-member safety cap."
        ));
        return;
    }

    for index in 0..entry_count {
        let mut member = match archive.by_index(index) {
            Ok(member) => member,
            Err(err) => {
                findings.push(format!(
                    "Corrupt ZIP member #{index} inside '{display_name}': {err}"
                ));
                continue;
            }
        };
        let name = member.name().to_string();
        let lowered = name.to_ascii_lowercase();
        let dangerous_ext = DANGEROUS_ARCHIVE_EXTS
            .iter()
            .any(|ext| lowered.ends_with(*ext));
        if dangerous_ext || has_traversal_or_absolute(&name) {
            findings.push(format!(
                "ZIP polyglot '{display_name}' contains dangerous member '{name}'."
            ));
        }

        if member.is_dir() {
            continue;
        }

        // Probe the first bytes of the decompressed member so a pickle or
        // executable hidden under a benign name is still caught. The read is
        // capped, so decompression cost stays bounded too.
        let mut probe = [0u8; ZIP_MEMBER_PROBE_BYTES];
        let mut filled = 0;
        let mut read_error = None;
        while filled < probe.len() {
            match member.read(&mut probe[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    read_error = Some(err);
                    break;
                }
            }
        }
        if let Some(err) = read_error {
            findings.push(format!(
                "Cannot read ZIP member '{name}' inside '{display_name}': {err}"
            ));
            continue;
        }

        let head = &probe[..filled];
        if let Some((_, label)) = ZIP_MEMBER_FORBIDDEN_MAGICS
            .iter()
            .find(|(magic, _)| head.starts_with(magic))
        {
            findings.push(format!(
                "ZIP polyglot '{display_name}' member '{name}' begins with embedded {label} magic bytes."
            ));
        }
    }
}

/// Inspect the first 512 bytes for forbidden executable, pickle, compressed,
/// and TAR magic, then validate ZIP member names for code payloads and path
/// traversal. Returns human-readable findings; an empty vector means clean.
pub fn scan_magic_and_archives(file_path: &Path, display_name: &str) -> Vec<String> {
    let mut findings = Vec::new();

    let mut head = Vec::with_capacity(512);
    match std::fs::File::open(file_path) {
        Ok(file) => {
            if let Err(err) = file.take(512).read_to_end(&mut head) {
                findings.push(format!(
                    "Cannot read header bytes of '{display_name}': {err}"
                ));
                return findings;
            }
        }
        Err(err) => {
            findings.push(format!(
                "Cannot open '{display_name}' for inspection: {err}"
            ));
            return findings;
        }
    }

    for (magic, label) in FORBIDDEN_EXECUTABLE_MAGICS {
        if head.starts_with(magic) {
            findings.push(format!(
                "File '{display_name}' starts with {label} magic bytes."
            ));
        }
    }

    // TAR magic lives at offset 257, not at the start of the file.
    if head.len() >= USTAR_OFFSET + 5 && head[USTAR_OFFSET..USTAR_OFFSET + 5] == *b"ustar" {
        findings.push(format!(
            "TAR archive '{display_name}' is rejected as an unsafe model weight container."
        ));
    }

    if head.starts_with(b"PK\x03\x04") {
        inspect_zip(file_path, display_name, &mut findings);
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_file(name: &str, bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).expect("write temp file");
        (dir, path)
    }

    /// CRC-32/IEEE, as ZIP stores it; the scanner now reads member contents
    /// through the decompressing reader, which verifies it.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn build_stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in members {
            let name_bytes = name.as_bytes();
            let offset = out.len() as u32;
            let checksum = crc32(data);

            // Local file header.
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&checksum.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory record.
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&checksum.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let central_offset = out.len() as u32;
        let central_size = central.len() as u32;
        out.extend_from_slice(&central);

        // End of central directory.
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&central_size.to_le_bytes());
        out.extend_from_slice(&central_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn detects_elf_magic() {
        let (_dir, path) = temp_file("weights.bin", b"\x7fELF\x02\x01\x01\x00rest");
        let findings = scan_magic_and_archives(&path, "weights.bin");
        assert!(
            findings.iter().any(|f| f.contains("Linux ELF executable")),
            "{findings:?}"
        );
    }

    #[test]
    fn detects_pe_magic() {
        let (_dir, path) = temp_file("weights.bin", b"MZ\x90\x00payload");
        let findings = scan_magic_and_archives(&path, "weights.bin");
        assert!(
            findings.iter().any(|f| f.contains("PE/MZ executable")),
            "{findings:?}"
        );
    }

    #[test]
    fn detects_macho_wasm_shebang() {
        for (bytes, label) in [
            (b"\xfe\xed\xfa\xcebin".as_slice(), "Mach-O 32-bit"),
            (
                b"\xcf\xfa\xed\xfebin".as_slice(),
                "Mach-O 64-bit little-endian",
            ),
            (b"\xca\xfe\xba\xbebin".as_slice(), "Mach-O universal"),
            (b"\x00asm\x01\x00\x00\x00".as_slice(), "WebAssembly"),
            (b"#!/bin/sh\nrm -rf /".as_slice(), "shebang"),
        ] {
            let (_dir, path) = temp_file("weights.bin", bytes);
            let findings = scan_magic_and_archives(&path, "weights.bin");
            assert!(
                findings
                    .iter()
                    .any(|f| f.to_lowercase().contains(&label.to_lowercase())),
                "missing {label}: {findings:?}"
            );
        }
    }

    #[test]
    fn pickle_magic_protocols_two_through_five() {
        for protocol in 2u8..=5 {
            let head = [0x80u8, protocol, 0x00];
            assert!(has_pickle_magic(&head), "protocol {protocol}");
            let (_dir, path) = temp_file("weights.bin", &head);
            let findings = scan_magic_and_archives(&path, "weights.bin");
            assert!(
                findings
                    .iter()
                    .any(|f| f.contains(&format!("pickle protocol {protocol}"))),
                "protocol {protocol}: {findings:?}"
            );
        }
        assert!(!has_pickle_magic(b"\x80\x00"));
        assert!(!has_pickle_magic(b"\x80\x01payload"));
        assert!(!has_pickle_magic(b"plain text"));
        assert!(!has_pickle_magic(b""));
        let (_dir, path) = temp_file("protocol_one.bin", b"\x80\x01payload");
        assert!(scan_magic_and_archives(&path, "protocol_one.bin").is_empty());
    }

    #[test]
    fn rejects_zip_with_pickle_polyglot() {
        let zip = build_stored_zip(&[
            ("model.json", b"{\"arch\":\"llama\"}"),
            ("weights/data.pkl", b"\x80\x04payload"),
        ]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("dangerous member") && f.contains("weights/data.pkl")),
            "{findings:?}"
        );
    }

    #[test]
    fn rejects_zip_with_pickle_magic_under_benign_member_name() {
        let zip = build_stored_zip(&[
            ("config.json", b"{\"arch\":\"llama\"}"),
            ("archive/data", b"\x80\x04pickle-stream"),
        ]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("archive/data")
                    && f.to_lowercase().contains("pickle protocol 4")),
            "benign-named pickle member was missed: {findings:?}"
        );
    }

    #[test]
    fn rejects_zip_with_elf_magic_under_benign_member_name() {
        let zip = build_stored_zip(&[("archive/data", b"\x7fELF\x02\x01\x01\x00payload")]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("archive/data") && f.contains("Linux ELF executable")),
            "benign-named ELF member was missed: {findings:?}"
        );
    }

    #[test]
    fn rejects_zip_above_entry_cap() {
        let names: Vec<String> = (0..=MAX_ZIP_ENTRIES).map(|i| format!("f{i}")).collect();
        let members: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &[][..])).collect();
        let zip = build_stored_zip(&members);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings.iter().any(
                |f| f.contains("safety cap") && f.contains(&format!("{}", MAX_ZIP_ENTRIES + 1))
            ),
            "oversized ZIP was not rejected: {findings:?}"
        );
    }

    #[test]
    fn rejects_zip_path_traversal_and_absolute_members() {
        for member in [
            "../evil.py",
            "nested/../../evil.sh",
            "/etc/cron.d/payload",
            "C:\\boot.ini",
        ] {
            let zip = build_stored_zip(&[(member, b"x")]);
            let (_dir, path) = temp_file("weights.zip", &zip);
            let findings = scan_magic_and_archives(&path, "weights.zip");
            assert!(
                findings
                    .iter()
                    .any(|f| f.contains("dangerous member") && f.contains(member)),
                "{member}: {findings:?}"
            );
        }
    }

    #[test]
    fn allows_zip_with_benign_members() {
        let zip = build_stored_zip(&[("config.json", b"{}"), ("model.safetensors", b"\x00\x00")]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        assert!(scan_magic_and_archives(&path, "weights.zip").is_empty());
    }

    #[test]
    fn rejects_corrupt_zip() {
        let (_dir, path) = temp_file("weights.zip", b"PK\x03\x04not a real zip payload");
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings.iter().any(|f| f.contains("Corrupt ZIP")),
            "{findings:?}"
        );
    }

    #[test]
    fn rejects_tar_by_ustar_magic_at_offset_257() {
        let mut tar = vec![0u8; 1024];
        tar[..8].copy_from_slice(b"evil.txt");
        tar[USTAR_OFFSET..USTAR_OFFSET + 6].copy_from_slice(b"ustar\x00");
        let (_dir, path) = temp_file("weights.bin", &tar);
        let findings = scan_magic_and_archives(&path, "weights.bin");
        assert!(
            findings.iter().any(|f| f.contains("TAR archive")),
            "{findings:?}"
        );
    }

    #[test]
    fn rejects_gzip_bzip2_xz_zstd_containers() {
        for (bytes, label) in [
            (b"\x1f\x8b\x08\x00payload".as_slice(), "GZIP"),
            (b"BZh91AY&SY".as_slice(), "BZIP2"),
            (b"\xfd7zXZ\x00\x00payload".as_slice(), "XZ"),
            (b"\x28\xb5\x2f\xfd\x00payload".as_slice(), "ZSTD"),
        ] {
            let (_dir, path) = temp_file("weights.bin", bytes);
            let findings = scan_magic_and_archives(&path, "weights.bin");
            assert!(
                findings.iter().any(|f| f.contains(label)),
                "{label}: {findings:?}"
            );
        }
    }

    #[test]
    fn ssti_core_patterns_detected() {
        let payload = "{{ config.__class__.__init__.__globals__['os'].popen('id').read() }}";
        let hits = scan_text_for_ssti(payload, "chat_template");
        assert!(hits.iter().any(|h| h.contains("__class__")), "{hits:?}");
        assert!(hits.iter().any(|h| h.contains("__globals__")), "{hits:?}");
        assert!(hits.iter().any(|h| h.contains("popen")), "{hits:?}");
        assert!(hits.iter().all(|h| h.contains("chat_template")));
    }

    #[test]
    fn ssti_obfuscation_and_gadget_chains_detected() {
        for payload in [
            "{{ ''.__CLASS__.__MRO__ }}",
            "{{ ().__subclasses__() }}",
            "{{ cycler.__init__.__globals__.os.system('id') }}",
            "{{ joiner.__init__ }}",
            "{{ lipsum.__globals__ }}",
            "{% set x = __import__('os') %}",
            "{{ __builtins__ }}",
            "{{ self.__init__.__globals__['subprocess'] }}",
            "{{ ''.__class__.__mro__[1].__subclasses__() }}",
        ] {
            assert!(
                !scan_text_for_ssti(payload, "cfg").is_empty(),
                "missed: {payload}"
            );
        }
    }

    #[test]
    fn ssti_eval_exec_whitespace_detected() {
        assert!(!scan_text_for_ssti("{{ eval ('1+1') }}", "cfg").is_empty());
        assert!(!scan_text_for_ssti("{% exec('x') %}", "cfg").is_empty());
        assert!(!scan_text_for_ssti("import importlib", "cfg").is_empty());
        assert!(!scan_text_for_ssti("import ctypes", "cfg").is_empty());
    }

    #[test]
    fn ssti_clean_text_has_no_hits() {
        let clean = r#"{"chat_template": "{{ message }}{{ bos_token }}"}"#;
        assert!(scan_text_for_ssti(clean, "tokenizer_config").is_empty());
    }

    #[test]
    fn clean_weight_file_has_no_findings() {
        let (_dir, path) = temp_file("config.json", br#"{"hidden_size": 4096}"#);
        assert!(scan_magic_and_archives(&path, "config.json").is_empty());
    }
}
