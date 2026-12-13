#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Binary magic, archive polyglot, and Jinja2 SSTI inspection.
//!
//! Mirrors the Python reference scanner (`isidore/scanner.py`): rejected
//! executable prefixes, pickle protocols, polyglot ZIP members, TAR/compressed
//! containers, and template-injection payloads.

use regex::Regex;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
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
    (b"\x80\x00", "Python pickle protocol 0 payload"),
    (b"\x80\x01", "Python pickle protocol 1 payload"),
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
    ".ps1", ".pt", ".pth", ".ckpt", ".bin", ".joblib", ".dill",
];

/// Maximum ZIP entries inspected. A hostile archive can declare millions of
/// members (or trigger expensive per-member work), so oversized archives are
/// rejected as a denial-of-service vector instead of being enumerated.
const MAX_ZIP_ENTRIES: usize = 4_096;

/// Maximum central-directory size accepted before the ZIP archive is opened.
/// The EOCD record is parsed first so a crafted archive cannot make the `zip`
/// crate allocate hundreds of megabytes ahead of the entry-count check.
const MAX_ZIP_CENTRAL_DIRECTORY_BYTES: u64 = 2 * 1024 * 1024;

/// Total compressed bytes a ZIP reader may consume. Deflate can expand tiny
/// blocks without bound; the budget stops a 256 GiB zero-length-block loop.
const ZIP_READ_BUDGET_BYTES: u64 = 16 * 1024 * 1024;

/// Bytes at EOF always searched for a ZIP end-of-central-directory record.
/// 66 KiB covers the 22-byte EOCD record plus a maximum 65,535-byte comment.
const ZIP_TAIL_BYTES: u64 = 66 * 1024;

/// Bytes probed at the start of each ZIP member's decompressed content.
const ZIP_MEMBER_PROBE_BYTES: usize = 64;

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
    (b"#!", "Executable shell/interpreter shebang script"),
    (b"\x80\x00", "Python pickle protocol 0 payload"),
    (b"\x80\x01", "Python pickle protocol 1 payload"),
    (b"\x80\x02", "Python pickle protocol 2 payload"),
    (b"\x80\x03", "Python pickle protocol 3 payload"),
    (b"\x80\x04", "Python pickle protocol 4 payload"),
    (b"\x80\x05", "Python pickle protocol 5 payload"),
];

/// Pickle protocol 0 `GLOBAL`/`INST` module names that grant code execution.
const PICKLE_DANGEROUS_MODULES: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "builtins",
    "__builtin__",
    "sys",
    "importlib",
    "codecs",
    "pty",
    "shutil",
    "socket",
    "http",
    "urllib",
    "eval",
    "exec",
];

/// ZIP end-of-central-directory signatures probed in the tail window.
const ZIP_EOCD_SIGNATURES: &[(&[u8], &str)] = &[
    (b"PK\x05\x06", "ZIP end-of-central-directory (EOCD)"),
    (b"PK\x06\x06", "ZIP64 end-of-central-directory (EOCD)"),
    (b"PK\x06\x07", "ZIP64 end-of-central-directory locator"),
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
            (r"(?i)\|\s*attr\s*\(", "Jinja2 |attr filter gadget"),
            (
                r"(?i)namespace\.__init__",
                "namespace.__init__ gadget chain",
            ),
            (r"\\x5f\\x5f", "hex-escaped dunder (\\x5f\\x5f)"),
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

/// Detect pickle protocol 0/1 and no-op-prefixed protocol streams in an
/// opening byte window.
///
/// Catches a protocol 2..5 `PROTO` opcode hidden behind pickle no-ops
/// (`N`, `0`, `(`, `)`, `]`, `}`) as well as protocol 0 ASCII `GLOBAL`/`INST`
/// opcodes that name a code-execution module.
pub fn detect_pickle_stream_probe(buf: &[u8]) -> Option<&'static str> {
    for index in 0..buf.len() {
        if buf[index] != 0x80 {
            continue;
        }
        let Some(&protocol) = buf.get(index + 1) else {
            continue;
        };
        if protocol > 5 {
            continue;
        }
        if index == 0 || is_pickle_noop(buf[index - 1]) {
            return Some(if protocol <= 1 {
                "pickle protocol 0/1 opcode stream"
            } else {
                "pickle protocol 2-5 opcode stream"
            });
        }
    }

    let mut search_from = 0usize;
    while let Some(relative) = buf[search_from..]
        .iter()
        .position(|&byte| byte == b'c' || byte == b'i')
    {
        let start = search_from + relative;
        search_from = start + 1;
        let mut cursor = start + 1;
        let module_start = cursor;
        while cursor < buf.len()
            && (buf[cursor].is_ascii_alphanumeric() || matches!(buf[cursor], b'_' | b'.'))
        {
            cursor += 1;
        }
        if cursor >= buf.len() || buf[cursor] != b'\n' {
            continue;
        }
        let module = &buf[module_start..cursor];
        if !pickle_module_is_dangerous(module) {
            continue;
        }
        let attr_start = cursor + 1;
        let Some(attribute_len) = buf[attr_start..].iter().position(|&byte| byte == b'\n') else {
            continue;
        };
        if attribute_len == 0 {
            continue;
        }
        return Some("pickle GLOBAL/INST opcode targeting a dangerous module");
    }

    None
}

fn is_pickle_noop(byte: u8) -> bool {
    matches!(byte, b'N' | b'0' | b'(' | b')' | b']' | b'}')
}

fn pickle_module_is_dangerous(module: &[u8]) -> bool {
    PICKLE_DANGEROUS_MODULES.iter().any(|dangerous| {
        let dangerous = dangerous.as_bytes();
        module == dangerous
            || (module.len() > dangerous.len()
                && module.starts_with(dangerous)
                && module[dangerous.len()] == b'.')
    })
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn read_tail_window(file: &mut File, file_size: u64, window: u64) -> std::io::Result<Vec<u8>> {
    let len = file_size.min(window);
    let back = i64::try_from(len).map_err(|_| std::io::Error::other("tail window too large"))?;
    file.seek(SeekFrom::End(-back))?;
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    Read::take(&mut *file, len).read_to_end(&mut buf)?;
    Ok(buf)
}

fn find_embedded_zip_eocd(tail: &[u8]) -> Option<&'static str> {
    ZIP_EOCD_SIGNATURES
        .iter()
        .find(|(signature, _)| contains_subslice(tail, signature))
        .map(|(_, label)| *label)
}

fn zip64_eocd_counts(tail: &[u8], eocd_offset: usize) -> Option<(u64, u64)> {
    let locator = rfind_subslice(&tail[..eocd_offset], b"PK\x06\x07")?;
    let record = rfind_subslice(&tail[..locator], b"PK\x06\x06")?;
    let record = tail.get(record..)?;
    if record.len() < 56 {
        return None;
    }
    let entries = u64::from_le_bytes(record[32..40].try_into().ok()?);
    let central_size = u64::from_le_bytes(record[40..48].try_into().ok()?);
    Some((entries, central_size))
}

fn zip_eocd_offsets(tail: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut from = 0usize;
    while let Some(rest) = tail.get(from..) {
        let Some(relative) = rest.windows(4).position(|window| window == b"PK\x05\x06") else {
            break;
        };
        let offset = from + relative;
        offsets.push(offset);
        from = offset + 4;
    }
    offsets
}

fn zip_eocd_preflight(tail: &[u8], display_name: &str, findings: &mut Vec<String>) -> bool {
    let candidates = zip_eocd_offsets(tail);
    if candidates.is_empty() {
        findings.push(format!(
            "Corrupt ZIP signature inside '{display_name}': no end-of-central-directory record within the final {} KiB.",
            ZIP_TAIL_BYTES / 1024
        ));
        return false;
    }

    for eocd_offset in candidates {
        let record = &tail[eocd_offset..];
        if record.len() < 22 {
            continue;
        }
        let mut total_entries = u64::from(u16::from_le_bytes([record[10], record[11]]));
        let mut central_size = u64::from(u32::from_le_bytes([
            record[12], record[13], record[14], record[15],
        ]));

        if total_entries == u64::from(u16::MAX) || central_size == u64::from(u32::MAX) {
            if let Some((entries, size)) = zip64_eocd_counts(tail, eocd_offset) {
                total_entries = entries;
                central_size = size;
            }
        }

        if total_entries > MAX_ZIP_ENTRIES as u64 {
            findings.push(format!(
                "ZIP archive '{display_name}' declares {total_entries} members, exceeding the {MAX_ZIP_ENTRIES}-member safety cap."
            ));
            return false;
        }
        if central_size > MAX_ZIP_CENTRAL_DIRECTORY_BYTES {
            findings.push(format!(
                "ZIP archive '{display_name}' declares a {central_size}-byte central directory, exceeding the {} MiB safety cap.",
                MAX_ZIP_CENTRAL_DIRECTORY_BYTES / (1024 * 1024)
            ));
            return false;
        }
    }
    true
}

struct BoundedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, remaining: u64) -> Self {
        Self { inner, remaining }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Err(std::io::Error::other(
                "ZIP compressed-read budget exceeded (possible deflate bomb)",
            ));
        }
        let allowed = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buf[..allowed])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

impl<R: Seek> Seek for BoundedReader<R> {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(position)
    }
}

fn inspect_zip(file: &mut File, display_name: &str, tail: &[u8], findings: &mut Vec<String>) {
    if !zip_eocd_preflight(tail, display_name, findings) {
        return;
    }

    if let Err(err) = file.seek(SeekFrom::Start(0)) {
        findings.push(format!("Cannot rewind ZIP archive '{display_name}': {err}"));
        return;
    }

    let reader = BoundedReader::new(&mut *file, ZIP_READ_BUDGET_BYTES);
    let mut archive = match zip::ZipArchive::new(reader) {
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

    let mut seen_ranges: Vec<(u64, u64)> = Vec::with_capacity(entry_count);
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

        let range = (member.header_start(), member.data_start());
        let overlaps = range.0 > range.1
            || seen_ranges.iter().any(|&(start, end)| {
                range.0 == start || range.1 == end || (range.0 < end && start < range.1)
            });
        if overlaps {
            findings.push(format!(
                "ZIP polyglot '{display_name}' member '{name}' reuses or overlaps another member's local header/data offsets (zip-bomb overlap)."
            ));
        } else {
            seen_ranges.push(range);
        }

        if member.is_symlink() {
            findings.push(format!(
                "ZIP polyglot '{display_name}' member '{name}' is a symbolic link (archive symlink escape)."
            ));
            continue;
        }

        if member.is_dir() {
            if member.size() > 0 {
                findings.push(format!(
                    "ZIP polyglot '{display_name}' directory member '{name}' declares {} bytes of data (non-empty directory).",
                    member.size()
                ));
            }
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
        } else if let Some(label) = detect_pickle_stream_probe(head) {
            findings.push(format!(
                "ZIP polyglot '{display_name}' member '{name}' contains a {label} (pickle deserialization vector)."
            ));
        }
    }
}

fn looks_like_safetensors_head(head: &[u8]) -> bool {
    if head.len() < 9 {
        return false;
    }
    let Ok(prefix) = <[u8; 8]>::try_from(&head[..8]) else {
        return false;
    };
    let declared = u64::from_le_bytes(prefix);
    declared > 0 && declared <= 16 * 1024 * 1024 && head[8] == b'{'
}

fn should_probe_pickle_stream(display_name: &str) -> bool {
    let extension = Path::new(display_name)
        .extension()
        .map(|ext| ext.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    !matches!(
        extension.as_str(),
        "txt"
            | "md"
            | "markdown"
            | "rst"
            | "json"
            | "jsonl"
            | "yaml"
            | "yml"
            | "toml"
            | "csv"
            | "tsv"
            | "xml"
            | "html"
            | "htm"
            | "css"
            | "js"
            | "ts"
            | "py"
            | "rs"
            | "go"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "java"
            | "sh"
            | "bash"
            | "zsh"
            | "log"
    )
}

/// Inspect the first 512 bytes for forbidden executable, pickle, compressed,
/// and TAR magic, then validate ZIP member names for code payloads and path
/// traversal. Always probes the final 66 KiB for a ZIP end-of-central-directory
/// record so a ZIP/PyTorch payload appended to any weight format (including
/// bytes prepended to a ZIP, or a ZIP hidden inside a `U8` tensor) is rejected.
/// Returns human-readable findings; an empty vector means clean.
pub fn scan_magic_and_archives(file_path: &Path, display_name: &str) -> Vec<String> {
    let mut findings = Vec::new();

    let mut file = match File::open(file_path) {
        Ok(file) => file,
        Err(err) => {
            findings.push(format!(
                "Cannot open '{display_name}' for inspection: {err}"
            ));
            return findings;
        }
    };

    let file_size = match file.metadata() {
        Ok(metadata) => metadata.len(),
        Err(err) => {
            findings.push(format!("Cannot inspect target '{display_name}': {err}"));
            return findings;
        }
    };

    let mut head = Vec::with_capacity(512);
    if let Err(err) = Read::take(&mut file, 512).read_to_end(&mut head) {
        findings.push(format!(
            "Cannot read header bytes of '{display_name}': {err}"
        ));
        return findings;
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

    let head_is_zip = head.starts_with(b"PK\x03\x04");
    let tail = match read_tail_window(&mut file, file_size, ZIP_TAIL_BYTES) {
        Ok(tail) => tail,
        Err(err) => {
            findings.push(format!("Cannot inspect tail of '{display_name}': {err}"));
            Vec::new()
        }
    };

    if head_is_zip {
        inspect_zip(&mut file, display_name, &tail, &mut findings);
    } else if let Some(label) = find_embedded_zip_eocd(&tail) {
        findings.push(format!(
            "File '{display_name}' contains a {label} record after non-ZIP content: embedded ZIP/PyTorch polyglot rejected."
        ));
    }

    if !head_is_zip
        && !head.starts_with(b"GGUF")
        && !looks_like_safetensors_head(&head)
        && should_probe_pickle_stream(display_name)
    {
        if let Some(label) = detect_pickle_stream_probe(&head) {
            findings.push(format!("File '{display_name}' contains a {label}."));
        }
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

    /// CRC-32/IEEE, as ZIP stores it; the scanner reads member contents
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

    #[derive(Clone, Copy)]
    struct RawZipMember<'a> {
        name: &'a str,
        data: &'a [u8],
        version_made_by: u16,
        external_attributes: u32,
        local_offset_override: Option<u32>,
    }

    impl<'a> RawZipMember<'a> {
        fn new(name: &'a str, data: &'a [u8]) -> Self {
            Self {
                name,
                data,
                version_made_by: 20,
                external_attributes: 0,
                local_offset_override: None,
            }
        }
    }

    fn build_zip_raw(members: &[RawZipMember<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        let mut offsets = Vec::new();

        for member in members {
            let name_bytes = member.name.as_bytes();
            offsets.push(out.len() as u32);
            let checksum = crc32(member.data);

            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&checksum.to_le_bytes());
            out.extend_from_slice(&(member.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(member.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(member.data);
        }

        for (member, offset) in members.iter().zip(offsets) {
            let name_bytes = member.name.as_bytes();
            let checksum = crc32(member.data);
            let local_offset = member.local_offset_override.unwrap_or(offset);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&member.version_made_by.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&checksum.to_le_bytes());
            central.extend_from_slice(&(member.data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(member.data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&member.external_attributes.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let central_offset = out.len() as u32;
        let central_size = central.len() as u32;
        out.extend_from_slice(&central);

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

    fn build_stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
        let specs: Vec<RawZipMember<'_>> = members
            .iter()
            .map(|(name, data)| RawZipMember::new(name, data))
            .collect();
        build_zip_raw(&specs)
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
    }

    #[test]
    fn pickle_protocol_zero_and_one_are_rejected() {
        for protocol in 0u8..=1 {
            let head = [0x80u8, protocol, 0x00];
            let (_dir, path) = temp_file("protocol_low.bin", &head);
            let findings = scan_magic_and_archives(&path, "protocol_low.bin");
            assert!(
                findings
                    .iter()
                    .any(|f| f.contains(&format!("pickle protocol {protocol}"))),
                "protocol {protocol}: {findings:?}"
            );
        }
    }

    #[test]
    fn detects_protocol_zero_global_os_system_pickle() {
        for (payload, label) in [
            (b"cos\nsystem\n(S'id'\ntR.".as_slice(), "GLOBAL"),
            (b"c__builtin__\neval\n(S'1'\ntR.".as_slice(), "GLOBAL"),
            (b"iurllib.request\nurlopen\n.".as_slice(), "INST"),
        ] {
            let (_dir, path) = temp_file("checkpoint.bin", payload);
            let findings = scan_magic_and_archives(&path, "checkpoint.bin");
            assert!(
                findings
                    .iter()
                    .any(|f| f.contains("pickle") && f.contains(label)),
                "{label} payload was missed: {findings:?}"
            );
        }
    }

    #[test]
    fn detects_noop_prefixed_pickle_protocol_four() {
        let (_dir, path) = temp_file("checkpoint.pt", b"N0\x80\x04payload");
        let findings = scan_magic_and_archives(&path, "checkpoint.pt");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("pickle") && f.contains("opcode stream")),
            "no-op-prefixed protocol 4 was missed: {findings:?}"
        );
    }

    #[test]
    fn detects_pickle_global_inside_zip_member_probe() {
        let zip = build_stored_zip(&[("archive/data", b"cos\nsystem\n(S'id'\ntR.")]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("archive/data") && f.contains("pickle")),
            "ZIP member pickle GLOBAL was missed: {findings:?}"
        );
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
    fn rejects_zip_with_pytorch_member_extensions() {
        for member in [
            "model.pt",
            "model.pth",
            "model.ckpt",
            "model.bin",
            "model.joblib",
            "model.dill",
        ] {
            let zip = build_stored_zip(&[("config.json", b"{}"), (member, b"data")]);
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
    fn rejects_zip_with_symlink_member() {
        let mut symlink = RawZipMember::new("escape", b"/etc/passwd");
        symlink.version_made_by = 0x0314;
        symlink.external_attributes = 0o120_777 << 16;
        let zip = build_zip_raw(&[symlink]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("escape") && f.contains("symbolic link")),
            "symlink member was missed: {findings:?}"
        );
    }

    #[test]
    fn rejects_zip_with_non_empty_directory_member() {
        let zip = build_stored_zip(&[("payload/", b"hidden-data")]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("payload/") && f.contains("non-empty directory")),
            "non-empty directory was missed: {findings:?}"
        );
    }

    #[test]
    fn rejects_zip_with_overlapping_member_offsets() {
        let mut first = RawZipMember::new("weights.bin", b"aaaa");
        first.local_offset_override = None;
        let mut second = RawZipMember::new("second.bin", b"bbbb");
        second.local_offset_override = Some(0);
        let zip = build_zip_raw(&[first, second]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("overlap") && f.contains("zip-bomb")),
            "overlapping member offsets were missed: {findings:?}"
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

    fn over_cap_zip_with_fake_eocd_comment() -> Vec<u8> {
        let names: Vec<String> = (0..=MAX_ZIP_ENTRIES).map(|i| format!("f{i}")).collect();
        let members: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &[][..])).collect();
        let mut zip = build_stored_zip(&members);

        let real_eocd = zip.len() - 22;
        zip[real_eocd + 20..real_eocd + 22].copy_from_slice(&22u16.to_le_bytes());
        let mut fake = Vec::new();
        fake.extend_from_slice(b"PK\x05\x06");
        fake.extend_from_slice(&[0u8; 4]);
        fake.extend_from_slice(&1u16.to_le_bytes());
        fake.extend_from_slice(&1u16.to_le_bytes());
        fake.extend_from_slice(&1u32.to_le_bytes());
        fake.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        fake.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&fake);
        zip
    }

    #[test]
    fn rejects_entry_cap_hidden_behind_fake_eocd_in_comment() {
        let zip = over_cap_zip_with_fake_eocd_comment();
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings.iter().any(|f| f.contains("safety cap")),
            "a fake EOCD in the comment hid the real over-cap directory: {findings:?}"
        );
    }

    #[test]
    fn rejects_zip_without_eocd_in_tail() {
        let mut zip = build_stored_zip(&[("config.json", b"{}")]);
        zip.extend_from_slice(&vec![0xAA; 70 * 1024]);
        let (_dir, path) = temp_file("weights.zip", &zip);
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("Corrupt ZIP") && f.contains("end-of-central-directory")),
            "ZIP whose EOCD sits outside the tail was not rejected: {findings:?}"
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
        let findings = scan_magic_and_archives(&path, "weights.zip");
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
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
    fn rejects_zip_polyglot_appended_after_safetensors_tensor() {
        let header = br#"{"w":{"dtype":"U8","shape":[4],"data_offsets":[0,4]}}"#;
        let mut polyglot = Vec::new();
        polyglot.extend_from_slice(&(header.len() as u64).to_le_bytes());
        polyglot.extend_from_slice(header);
        polyglot.extend_from_slice(&[0u8; 4]);
        polyglot.extend_from_slice(&build_stored_zip(&[("config.json", b"{}")]));

        let (_dir, path) = temp_file("model.safetensors", &polyglot);
        let findings = scan_magic_and_archives(&path, "model.safetensors");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("end-of-central-directory") && f.contains("polyglot")),
            "ZIP hidden inside a U8 tensor was missed: {findings:?}"
        );
    }

    #[test]
    fn rejects_zip_polyglot_with_prepended_bytes() {
        let mut polyglot = b"PREFIX-BYTES-BEFORE-ZIP".to_vec();
        polyglot.extend_from_slice(&build_stored_zip(&[("payload.pt", b"data")]));
        let (_dir, path) = temp_file("weights.bin", &polyglot);
        let findings = scan_magic_and_archives(&path, "weights.bin");
        assert!(
            findings
                .iter()
                .any(|f| f.contains("end-of-central-directory") && f.contains("polyglot")),
            "prepended-byte ZIP polyglot was missed: {findings:?}"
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
            "{{ ''.__class__|attr('__mro__') }}",
            "{{ namespace.__init__ }}",
            "{{ ''.__class__.__mro__[1]['\\x5f\\x5fsubclasses\\x5f\\x5f'] }}",
        ] {
            assert!(
                !scan_text_for_ssti(payload, "cfg").is_empty(),
                "missed: {payload}"
            );
        }
    }

    #[test]
    fn ssti_attr_filter_and_hex_dunders_are_labeled() {
        let attr = scan_text_for_ssti("{{ x|attr('__class__') }}", "cfg");
        assert!(attr.iter().any(|hit| hit.contains("|attr")), "{attr:?}");
        let namespace = scan_text_for_ssti("{{ namespace.__init__ }}", "cfg");
        assert!(
            namespace
                .iter()
                .any(|hit| hit.contains("namespace.__init__")),
            "{namespace:?}"
        );
        let hex = scan_text_for_ssti("payload \\x5f\\x5fclass\\x5f\\x5f", "cfg");
        assert!(
            hex.iter().any(|hit| hit.contains("hex-escaped dunder")),
            "{hex:?}"
        );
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
