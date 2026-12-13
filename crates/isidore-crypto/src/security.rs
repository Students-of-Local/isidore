#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Fail-closed security boundary validators matching the Python `isidore.security`
//! and `isidore.payments` guards: schema versions, model identifiers, digests,
//! manifest-relative paths, symlink-safe resolution, and EVM identifiers.

use std::path::{Path, PathBuf};

/// Raised when an input violates a security boundary. Every validator in this
/// module fails closed by returning this error instead of a best-effort value.
#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    #[error("{0}")]
    Rejected(String),
}

/// Validate a schema version against the single supported major version.
///
/// Accepts `MAJOR` or `MAJOR.MINOR`, where both segments are ASCII digits and
/// the major matches [`crate::SUPPORTED_SCHEMA_MAJOR`]. The trimmed input is
/// returned unchanged on success.
pub fn validate_schema_version(schema_version: &str) -> Result<String, SecurityError> {
    let cleaned = schema_version.trim();
    let parts: Vec<&str> = cleaned.split('.').collect();
    let first_is_digits = !parts[0].is_empty() && parts[0].chars().all(|c| c.is_ascii_digit());
    if parts.len() > 2 || !first_is_digits {
        return Err(SecurityError::Rejected(format!(
            "Malformed schema_version '{schema_version}'."
        )));
    }
    let major: u32 = parts[0].parse().map_err(|_| {
        SecurityError::Rejected(format!("Malformed schema_version '{schema_version}'."))
    })?;
    if major != crate::SUPPORTED_SCHEMA_MAJOR {
        return Err(SecurityError::Rejected(format!(
            "Unsupported schema_version '{schema_version}': supported major version is {}.",
            crate::SUPPORTED_SCHEMA_MAJOR
        )));
    }
    if parts.len() == 2 {
        let minor_is_digits = !parts[1].is_empty() && parts[1].chars().all(|c| c.is_ascii_digit());
        if !minor_is_digits {
            return Err(SecurityError::Rejected(format!(
                "Malformed schema_version '{schema_version}'."
            )));
        }
    }
    Ok(cleaned.to_string())
}

/// Validate a model identifier of the form `name` or `owner/name`.
///
/// Each segment must start with an ASCII alphanumeric, contain at most 64
/// characters drawn from ASCII alphanumerics, `.`, `_`, or `-`, and no segment
/// may contain `..`. A single-segment 64- or 128-character hex digest is
/// rejected so a bare digest can never be confused with a model id (the same
/// shape as a Merkle root). The trimmed input is returned on success.
pub fn validate_model_id(model_id: &str) -> Result<String, SecurityError> {
    let cleaned = model_id.trim();
    if cleaned.is_empty() || cleaned.contains("..") {
        return Err(SecurityError::Rejected(format!(
            "Model identifier rejected: '{model_id}'."
        )));
    }
    let digest_shaped = !cleaned.contains('/')
        && (cleaned.len() == 64 || cleaned.len() == 128)
        && cleaned.bytes().all(|b| b.is_ascii_hexdigit());
    if digest_shaped {
        return Err(SecurityError::Rejected(format!(
            "Model identifier rejected: '{model_id}' is a bare digest, not a model identifier."
        )));
    }
    let segs: Vec<&str> = cleaned.split('/').collect();
    if segs.len() > 2 {
        return Err(SecurityError::Rejected(format!(
            "Model identifier rejected: '{model_id}'."
        )));
    }
    for seg in segs {
        if seg.is_empty() || seg.len() > 64 {
            return Err(SecurityError::Rejected(format!(
                "Model identifier rejected: '{model_id}'."
            )));
        }
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return Err(SecurityError::Rejected(format!(
                "Model identifier rejected: '{model_id}'."
            )));
        };
        if !first.is_ascii_alphanumeric() {
            return Err(SecurityError::Rejected(format!(
                "Model identifier rejected: '{model_id}'."
            )));
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            return Err(SecurityError::Rejected(format!(
                "Model identifier rejected: '{model_id}'."
            )));
        }
    }
    Ok(cleaned.to_string())
}

/// Validate a 256-bit (64-char) or 512-bit post-quantum (128-char) hex digest.
///
/// The input is trimmed and lowercased before the length and character checks,
/// so uppercase hex is accepted and normalized.
pub fn validate_digest_hex(digest: &str) -> Result<String, SecurityError> {
    let cleaned = digest.trim().to_ascii_lowercase();
    let valid_len = cleaned.len() == 64 || cleaned.len() == 128;
    let all_hex = cleaned.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if !valid_len || !all_hex {
        return Err(SecurityError::Rejected(
            "Digest rejected: expected 64 (256-bit) or 128 (512-bit) lowercase hex characters."
                .into(),
        ));
    }
    Ok(cleaned)
}

/// Validate a strict SHA-256 digest: exactly 64 lowercase hex characters.
///
/// Unlike [`validate_digest_hex`], uppercase hex is rejected rather than
/// normalized, and only the 64-character form is accepted.
pub fn validate_sha256_hex(digest: &str) -> Result<String, SecurityError> {
    let cleaned = digest.trim();
    let lower_hex = cleaned.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if cleaned.len() != 64 || !lower_hex {
        return Err(SecurityError::Rejected(
            "SHA-256 digest rejected: expected 64 lowercase hexadecimal characters.".into(),
        ));
    }
    Ok(cleaned.to_string())
}

/// Validate and normalize a manifest file path to prevent path traversal.
///
/// Rejects empty input, null bytes, backslashes, absolute paths (leading `/`),
/// `.` and `..` components, empty components, and colon characters (Windows
/// drive prefixes such as `C:`). Returns the normalized `/`-joined path.
pub fn sanitize_relative_path(raw: &str) -> Result<String, SecurityError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(SecurityError::Rejected(format!(
            "Manifest path rejected: '{raw}' is absolute or contains forbidden characters."
        )));
    }
    let parts: Vec<&str> = raw.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(SecurityError::Rejected(format!(
            "Manifest path rejected: path traversal component in '{raw}'."
        )));
    }
    if parts.iter().any(|p| p.contains(':')) {
        return Err(SecurityError::Rejected(format!(
            "Manifest path rejected: Windows drive prefix in '{raw}'."
        )));
    }
    Ok(parts.join("/"))
}

/// Resolve a sanitized relative path strictly inside `base_dir`, rejecting any
/// symlink escape.
///
/// Canonicalizes `base_dir`, sanitizes `relative_path`, then walks every path
/// component checking `symlink_metadata` so that no existing ancestor or leaf is
/// a symlink. Finally it verifies the resolved target stays strictly inside the
/// canonical base directory.
pub fn safe_resolve_under(base_dir: &Path, relative_path: &str) -> Result<PathBuf, SecurityError> {
    let base_resolved = std::fs::canonicalize(base_dir).map_err(|e| {
        SecurityError::Rejected(format!(
            "Base directory rejected: cannot canonicalize '{}': {e}.",
            base_dir.display()
        ))
    })?;
    let clean_rel = sanitize_relative_path(relative_path)?;

    let mut cursor = base_resolved.clone();
    for part in clean_rel.split('/') {
        cursor.push(part);
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SecurityError::Rejected(format!(
                    "Destination path rejected: symlink component at '{part}' in '{relative_path}'."
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SecurityError::Rejected(format!(
                    "Destination path rejected: cannot inspect '{}': {e}.",
                    cursor.display()
                )));
            }
        }
    }

    let target = cursor;
    if target == base_resolved || !target.starts_with(&base_resolved) {
        return Err(SecurityError::Rejected(format!(
            "Destination path rejected: '{relative_path}' escapes root directory."
        )));
    }

    if target.exists() {
        let canonical = std::fs::canonicalize(&target).map_err(|e| {
            SecurityError::Rejected(format!(
                "Destination path rejected: cannot resolve '{}': {e}.",
                target.display()
            ))
        })?;
        if canonical == base_resolved || !canonical.starts_with(&base_resolved) {
            return Err(SecurityError::Rejected(format!(
                "Destination path rejected: '{relative_path}' escapes root directory."
            )));
        }
    }

    Ok(target)
}

/// Validate an EVM account address: `0x` followed by exactly 40 hex characters.
///
/// Hex case is preserved (checksum encoding is not enforced), matching the
/// Python `EVM_ADDRESS_RE` guard.
pub fn validate_evm_address(address: &str) -> Result<String, SecurityError> {
    let cleaned = address.trim();
    let Some(rest) = cleaned.strip_prefix("0x") else {
        return Err(SecurityError::Rejected(format!(
            "EVM address rejected: '{address}' must be 0x followed by 40 hex characters."
        )));
    };
    let is_hex = rest.chars().all(|c| c.is_ascii_hexdigit());
    if rest.len() != 40 || !is_hex {
        return Err(SecurityError::Rejected(format!(
            "EVM address rejected: '{address}' must be 0x followed by 40 hex characters."
        )));
    }
    Ok(cleaned.to_string())
}

/// Validate a transaction hash: `0x` followed by exactly 64 hex characters.
///
/// The input is trimmed and lowercased before validation, so uppercase hex is
/// accepted and normalized.
pub fn validate_tx_hash(tx_hash: &str) -> Result<String, SecurityError> {
    let cleaned = tx_hash.trim().to_ascii_lowercase();
    let Some(rest) = cleaned.strip_prefix("0x") else {
        return Err(SecurityError::Rejected(
            "Transaction hash rejected: expected 0x followed by 64 hex characters.".into(),
        ));
    };
    let is_hex = rest.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if rest.len() != 64 || !is_hex {
        return Err(SecurityError::Rejected(
            "Transaction hash rejected: expected 0x followed by 64 hex characters.".into(),
        ));
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_version_accepts_supported_major() {
        assert_eq!(validate_schema_version("1").unwrap(), "1");
        assert_eq!(validate_schema_version("1.0").unwrap(), "1.0");
        assert_eq!(validate_schema_version(" 1.42 ").unwrap(), "1.42");
    }

    #[test]
    fn schema_version_rejects_bad_forms() {
        for bad in ["", "1.", ".1", "1.2.3", "1.x", "x", "2", "0", "1..0"] {
            assert!(
                validate_schema_version(bad).is_err(),
                "expected schema_version '{bad}' to be rejected"
            );
        }
        assert!(validate_schema_version("01").is_ok());
    }

    #[test]
    fn model_id_accepts_owner_name_and_name() {
        assert_eq!(validate_model_id("tiny").unwrap(), "tiny");
        assert_eq!(validate_model_id("owner/name").unwrap(), "owner/name");
        assert_eq!(
            validate_model_id("Meta-Llama_3.1/7B-instruct").unwrap(),
            "Meta-Llama_3.1/7B-instruct"
        );
        assert_eq!(validate_model_id("  tiny  ").unwrap(), "tiny");
    }

    #[test]
    fn model_id_rejects_bare_digest_shaped_names() {
        let sha256 = "a".repeat(64);
        let sha512 = "0".repeat(128);
        let uppercase = "A1B2C3D4".repeat(8);
        assert_eq!(uppercase.len(), 64);
        for bad in [sha256.as_str(), sha512.as_str(), uppercase.as_str()] {
            assert!(
                validate_model_id(bad).is_err(),
                "expected bare digest '{bad}' to be rejected as a model_id"
            );
        }

        let owner_qualified = format!("owner/{sha256}");
        assert_eq!(
            validate_model_id(&owner_qualified).unwrap(),
            owner_qualified,
            "an owner-qualified 64-hex name is still a valid model id"
        );
        assert_eq!(validate_model_id("model-name").unwrap(), "model-name");

        let not_hex = format!("{}z", "a".repeat(63));
        assert_eq!(not_hex.len(), 64);
        assert!(
            validate_model_id(&not_hex).is_ok(),
            "a 64-character name that is not hex is not digest-shaped"
        );
    }

    #[test]
    fn model_id_rejects_traversal_and_bad_chars() {
        for bad in [
            "",
            "../evil",
            "a/b/c",
            "/leading",
            "has space",
            "owner/",
            "/name",
            "..",
            "a..b",
            "-leading",
            "a/b c",
            "a\\b",
        ] {
            assert!(
                validate_model_id(bad).is_err(),
                "expected model_id '{bad}' to be rejected"
            );
        }
        let too_long = "a".repeat(65);
        assert!(validate_model_id(&too_long).is_err());
    }

    #[test]
    fn digest_hex_accepts_256_and_512_bit() {
        let d256 = "a".repeat(64);
        let d512 = "0".repeat(128);
        assert_eq!(validate_digest_hex(&d256).unwrap(), d256);
        assert_eq!(validate_digest_hex(&d512).unwrap(), d512);
        let upper = "A".repeat(64);
        assert_eq!(validate_digest_hex(&upper).unwrap(), "a".repeat(64));
    }

    #[test]
    fn digest_hex_rejects_bad_length_or_chars() {
        let cases: [String; 5] = [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
            "a".repeat(127),
        ];
        for bad in cases {
            assert!(
                validate_digest_hex(&bad).is_err(),
                "expected digest of len {} to be rejected",
                bad.len()
            );
        }
    }

    #[test]
    fn sha256_hex_is_strict() {
        let good = "f".repeat(64);
        assert_eq!(validate_sha256_hex(&good).unwrap(), good);
        assert!(validate_sha256_hex(&"F".repeat(64)).is_err());
        assert!(validate_sha256_hex(&"f".repeat(63)).is_err());
        assert!(validate_sha256_hex(&"f".repeat(128)).is_err());
        assert!(validate_sha256_hex("z".repeat(64).as_str()).is_err());
    }

    #[test]
    fn relative_path_accepts_nested() {
        assert_eq!(sanitize_relative_path("a/b/c.gguf").unwrap(), "a/b/c.gguf");
        assert_eq!(sanitize_relative_path("model.gguf").unwrap(), "model.gguf");
    }

    #[test]
    fn relative_path_rejects_traversal_and_absolute() {
        for bad in [
            "",
            "../escape.gguf",
            "subdir/../../escape.gguf",
            "/etc/passwd",
            "weights\\evil.gguf",
            "bad\0name.gguf",
            ".",
            "..",
            "a//b",
            "a/./b",
            "a/b/",
            "C:/windows/system32",
            "C:evil",
            "a:b",
        ] {
            assert!(
                sanitize_relative_path(bad).is_err(),
                "expected relative path '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn safe_resolve_allows_plain_relative_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let resolved = safe_resolve_under(&root, "a/b/c.gguf").unwrap();
        let canonical_root = std::fs::canonicalize(&root).unwrap();
        assert!(resolved.starts_with(&canonical_root));
        assert_eq!(resolved, canonical_root.join("a/b/c.gguf"));
    }

    #[test]
    fn safe_resolve_allows_existing_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("weights.gguf"), b"GGUF").unwrap();
        let resolved = safe_resolve_under(&root, "weights.gguf").unwrap();
        assert!(resolved.is_file());
    }

    #[test]
    fn safe_resolve_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        assert!(safe_resolve_under(&root, "../escape.gguf").is_err());
        assert!(safe_resolve_under(&root, "/etc/passwd").is_err());
    }

    #[test]
    fn safe_resolve_rejects_missing_base() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        assert!(safe_resolve_under(&missing, "file.gguf").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn safe_resolve_rejects_symlink_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        assert!(safe_resolve_under(&root, "link").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn safe_resolve_rejects_symlink_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir(&outside_dir).unwrap();
        std::fs::write(outside_dir.join("weights.gguf"), b"GGUF").unwrap();
        std::os::unix::fs::symlink(&outside_dir, root.join("linked")).unwrap();
        assert!(safe_resolve_under(&root, "linked/weights.gguf").is_err());
    }

    #[test]
    fn evm_address_accepts_valid() {
        let valid = format!("0x{}", "a".repeat(40));
        assert_eq!(validate_evm_address(&valid).unwrap(), valid);
        assert!(validate_evm_address(crate::DONATION_EVM_ADDRESS).is_ok());
        let mixed = format!("0x{}", "AbCdEf0123".repeat(4));
        assert!(validate_evm_address(&mixed).is_ok());
    }

    #[test]
    fn evm_address_rejects_invalid() {
        for bad in [
            String::new(),
            "243eeB1ae280044bcAA675185f1907477dfFd6a5".to_string(),
            format!("0x{}", "a".repeat(39)),
            format!("0x{}", "a".repeat(41)),
            format!("0x{}", "g".repeat(40)),
            "0x".to_string(),
        ] {
            assert!(
                validate_evm_address(&bad).is_err(),
                "expected EVM address '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn tx_hash_accepts_valid_and_normalizes() {
        let valid = format!("0x{}", "a".repeat(64));
        assert_eq!(validate_tx_hash(&valid).unwrap(), valid);
        let upper = format!("0x{}", "A".repeat(64));
        assert_eq!(validate_tx_hash(&upper).unwrap(), valid);
    }

    #[test]
    fn tx_hash_rejects_invalid() {
        for bad in [
            String::new(),
            "0x".to_string(),
            format!("0x{}", "a".repeat(63)),
            format!("0x{}", "a".repeat(65)),
            format!("0x{}", "g".repeat(64)),
            "a".repeat(64),
        ] {
            assert!(
                validate_tx_hash(&bad).is_err(),
                "expected tx hash '{bad}' to be rejected"
            );
        }
    }
}
