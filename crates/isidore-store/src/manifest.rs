#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Signed Isidore v1/v3 model manifests.
//!
//! The wire format is byte-compatible with the Python `isidore.types`
//! `ModelManifest`: `ChunkRef` keeps the historical `sha256` field name even
//! when `manifest.hash_alg` names a different algorithm (for example `blake3`),
//! and [`ModelManifest::signable_payload`] omits the publisher `signature` while
//! only emitting `hash_alg`/`sig_alg` when they are non-default.

use isidore_crypto::hash::{compute_merkle_root, DEFAULT_HASH_ALG, FAST_HASH_ALG};
use isidore_crypto::security::{
    sanitize_relative_path, validate_digest_hex, validate_model_id, validate_schema_version,
};
use isidore_crypto::sign::{public_key_fingerprint, verify_payload, DEFAULT_SIG_ALG};
use isidore_policy::attestation::RevocationList;
use isidore_policy::rulepack::ModelMetadata;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

/// Fail-closed error type for the manifest layer and its SQLite index.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Security(String),
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Db(String),
}

/// Alias for the canonical BLAKE3-accelerated manifest hashing algorithm.
pub const FAST_MANIFEST_HASH_ALG: &str = FAST_HASH_ALG;

/// Hard ceiling on the number of files a single manifest may declare.
pub const MAX_MANIFEST_FILES: usize = 10_000;

/// Hard ceiling on chunk references across every file in one manifest.
pub const MAX_MANIFEST_CHUNKS: usize = 200_000;

fn default_true() -> bool {
    true
}

fn default_hash_alg() -> String {
    DEFAULT_HASH_ALG.to_string()
}

fn default_sig_alg() -> String {
    DEFAULT_SIG_ALG.to_string()
}

/// One content-addressed chunk within a file.
///
/// The `sha256` field name is preserved for Isidore v1 wire compatibility even
/// though it stores the digest produced by `manifest.hash_alg` (the digest must
/// be 64 lowercase hex characters for both `sha256` and `blake3`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkRef {
    pub index: usize,
    pub sha256: String,
    pub size: u64,
}

/// One file declared by a manifest, composed of ordered [`ChunkRef`]s.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub chunks: Vec<ChunkRef>,
    #[serde(default = "default_true")]
    pub format_safe: bool,
}

fn file_entry_payload(entry: &FileEntry) -> Value {
    let chunks: Vec<Value> = entry
        .chunks
        .iter()
        .map(|chunk| {
            json!({
                "index": chunk.index,
                "sha256": chunk.sha256,
                "size": chunk.size,
            })
        })
        .collect();
    json!({
        "path": entry.path,
        "size": entry.size,
        "sha256": entry.sha256,
        "format_safe": entry.format_safe,
        "chunks": chunks,
    })
}

fn short_hex(hex: &str) -> String {
    hex.chars().take(12).collect()
}

/// A complete, signable model manifest mirroring the Isidore v1 `ModelManifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelManifest {
    pub schema_version: String,
    pub metadata: ModelMetadata,
    pub chunk_size: usize,
    pub merkle_root: String,
    pub files: Vec<FileEntry>,
    pub created_at: i64,
    #[serde(default)]
    pub publisher_public_key: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default = "default_hash_alg")]
    pub hash_alg: String,
    #[serde(default = "default_sig_alg")]
    pub sig_alg: String,
}

impl ModelManifest {
    /// Sum of declared file sizes in bytes, saturating at [`u64::MAX`] instead
    /// of panicking on an attacker-controlled overflow.
    pub fn total_bytes(&self) -> u64 {
        self.files
            .iter()
            .try_fold(0u64, |total, file| total.checked_add(file.size))
            .unwrap_or(u64::MAX)
    }

    /// Total number of chunks declared across every file.
    pub fn total_chunks(&self) -> usize {
        self.files.iter().map(|file| file.chunks.len()).sum()
    }

    /// Every chunk digest in file and chunk order, as fed to the Merkle tree.
    pub fn all_chunk_digests(&self) -> Vec<String> {
        let mut digests = Vec::with_capacity(self.total_chunks());
        for file in &self.files {
            for chunk in &file.chunks {
                digests.push(chunk.sha256.clone());
            }
        }
        digests
    }

    /// Paths of files whose `format_safe` flag is false.
    pub fn unsafe_files(&self) -> Vec<String> {
        self.files
            .iter()
            .filter(|file| !file.format_safe)
            .map(|file| file.path.clone())
            .collect()
    }

    /// Canonical, order-independent payload that the publisher signs.
    ///
    /// It omits `signature` and only includes `hash_alg`/`sig_alg` when they
    /// differ from the v1 defaults, matching the Python reference exactly.
    pub fn signable_payload(&self) -> Value {
        let metadata = json!({
            "model_id": self.metadata.model_id,
            "version": self.metadata.version,
            "license": self.metadata.license,
            "origin_country": self.metadata.origin_country.to_ascii_uppercase(),
            "parameters_billions": self.metadata.parameters_billions,
            "training_flops_exponent": self.metadata.training_flops_exponent,
            "categories": self.metadata.categories,
            "description": self.metadata.description,
            "publisher_fingerprint": self.metadata.publisher_fingerprint,
        });

        let files: Vec<Value> = self.files.iter().map(file_entry_payload).collect();

        let mut payload = json!({
            "schema_version": self.schema_version,
            "metadata": metadata,
            "chunk_size": self.chunk_size,
            "merkle_root": self.merkle_root,
            "files": files,
            "created_at": self.created_at,
            "publisher_public_key": self.publisher_public_key,
        });

        if let Value::Object(map) = &mut payload {
            if self.hash_alg != DEFAULT_HASH_ALG {
                map.insert("hash_alg".to_string(), Value::String(self.hash_alg.clone()));
            }
            if self.sig_alg != DEFAULT_SIG_ALG {
                map.insert("sig_alg".to_string(), Value::String(self.sig_alg.clone()));
            }
        }

        payload
    }

    /// Validate schema, identity, publisher revocation, signature, paths, chunk
    /// digests, and the recomputed Merkle root. Returns every failure rather
    /// than stopping at the first so callers can surface a full diagnosis.
    pub fn verify_structure_and_signature(
        &self,
        revocations: Option<&RevocationList>,
    ) -> Result<(), Vec<String>> {
        let mut errors: Vec<String> = Vec::new();

        if let Err(error) = validate_schema_version(&self.schema_version) {
            errors.push(error.to_string());
        }
        if let Err(error) = validate_model_id(&self.metadata.model_id) {
            errors.push(error.to_string());
        }

        if !(crate::blobs::MIN_CHUNK_SIZE..=crate::blobs::MAX_CHUNK_SIZE).contains(&self.chunk_size)
        {
            errors.push(format!(
                "Manifest chunk_size {} is outside the supported range {}..={} bytes.",
                self.chunk_size,
                crate::blobs::MIN_CHUNK_SIZE,
                crate::blobs::MAX_CHUNK_SIZE
            ));
        }

        if self.files.len() > MAX_MANIFEST_FILES {
            errors.push(format!(
                "Manifest declares {} files, above the {MAX_MANIFEST_FILES} file ceiling.",
                self.files.len()
            ));
        }

        match self
            .files
            .iter()
            .try_fold(0usize, |total, file| total.checked_add(file.chunks.len()))
        {
            Some(total) if total <= MAX_MANIFEST_CHUNKS => {}
            Some(total) => errors.push(format!(
                "Manifest declares {total} chunk references, above the {MAX_MANIFEST_CHUNKS} ceiling."
            )),
            None => errors.push(format!(
                "Manifest chunk reference count overflows usize (ceiling {MAX_MANIFEST_CHUNKS})."
            )),
        }

        let expected_digest_chars = match self.hash_alg.trim().to_ascii_lowercase().as_str() {
            "sha512" | "sha3_512" => Some(128usize),
            "sha256" | "sha3_256" | "blake2b" | "blake3" => Some(64usize),
            _ => None,
        };
        if expected_digest_chars.is_none() {
            errors.push(format!(
                "Unsupported manifest hash_alg '{}'.",
                self.hash_alg
            ));
        }

        if self
            .files
            .iter()
            .try_fold(0u64, |total, file| total.checked_add(file.size))
            .is_none()
        {
            errors.push("Manifest total declared file size overflows u64.".to_string());
        }

        let mut seen_paths: HashSet<&str> = HashSet::with_capacity(self.files.len());
        for entry in &self.files {
            match sanitize_relative_path(&entry.path) {
                Ok(_) => {
                    if !seen_paths.insert(entry.path.as_str()) {
                        errors.push(format!(
                            "Manifest declares duplicate file path '{}'.",
                            entry.path
                        ));
                    }
                }
                Err(error) => errors.push(error.to_string()),
            }
            if let Err(error) = validate_digest_hex(&entry.sha256) {
                errors.push(format!(
                    "File '{}' full-file digest rejected: {error}",
                    entry.path
                ));
            }
            if let Some(expected) = expected_digest_chars {
                let actual = entry.sha256.trim().len();
                if actual != expected {
                    errors.push(format!(
                        "File '{}' full-file digest must be {expected} hex characters for hash_alg '{}', got {actual}.",
                        entry.path, self.hash_alg
                    ));
                }
            }

            let mut chunk_total: u64 = 0;
            let mut chunk_overflow = false;
            for (idx, chunk) in entry.chunks.iter().enumerate() {
                if let Err(error) = validate_digest_hex(&chunk.sha256) {
                    errors.push(error.to_string());
                }
                if let Some(expected) = expected_digest_chars {
                    let actual = chunk.sha256.trim().len();
                    if actual != expected {
                        errors.push(format!(
                            "File '{}' chunk {idx} digest must be {expected} hex characters for hash_alg '{}', got {actual}.",
                            entry.path, self.hash_alg
                        ));
                    }
                }
                if chunk.index != idx {
                    errors.push(format!(
                        "File '{}' chunk {idx} declares out-of-order index {}.",
                        entry.path, chunk.index
                    ));
                }
                if chunk.size > self.chunk_size as u64 {
                    errors.push(format!(
                        "File '{}' chunk {idx} declares {} bytes, above the manifest chunk_size of {} bytes.",
                        entry.path, chunk.size, self.chunk_size
                    ));
                }
                chunk_total = match chunk_total.checked_add(chunk.size) {
                    Some(total) => total,
                    None => {
                        chunk_overflow = true;
                        break;
                    }
                };
            }
            if chunk_overflow {
                errors.push(format!("File '{}' chunk sizes overflow u64.", entry.path));
            } else if chunk_total != entry.size {
                errors.push(format!(
                    "File '{}' size mismatch: manifest declares {} bytes, chunks sum to {} bytes.",
                    entry.path, entry.size, chunk_total
                ));
            }
        }

        let publisher_key = self.publisher_public_key.trim();
        let declared_fingerprint = self.metadata.publisher_fingerprint.trim();
        if !declared_fingerprint.is_empty() {
            if publisher_key.is_empty() {
                errors.push(
                    "Manifest declares a publisher_fingerprint without a publisher_public_key."
                        .to_string(),
                );
            } else {
                match public_key_fingerprint(&self.publisher_public_key) {
                    Ok(actual) => {
                        if !declared_fingerprint.eq_ignore_ascii_case(&actual) {
                            errors.push(format!(
                                "Manifest publisher_fingerprint '{declared_fingerprint}' does not match publisher_public_key fingerprint '{actual}'."
                            ));
                        }
                    }
                    Err(error) => {
                        errors.push(format!("Manifest publisher_public_key rejected: {error}"))
                    }
                }
            }
        }

        if let Some(revocations) = revocations {
            if !self.publisher_public_key.is_empty()
                && revocations.is_publisher_revoked(&self.publisher_public_key)
            {
                errors.push("Manifest publisher public key has been revoked.".to_string());
            }
        }

        if !self.publisher_public_key.is_empty() || !self.signature.is_empty() {
            match verify_payload(
                &self.signable_payload(),
                &self.signature,
                &self.publisher_public_key,
                &self.sig_alg,
            ) {
                Ok(true) => {}
                Ok(false) => errors.push(format!(
                    "Manifest '{}' publisher signature verification failed.",
                    self.sig_alg
                )),
                Err(error) => errors.push(error.to_string()),
            }
        }

        match compute_merkle_root(&self.all_chunk_digests(), &self.hash_alg) {
            Ok(computed) => {
                if computed != self.merkle_root {
                    errors.push(format!(
                        "Merkle root mismatch: manifest claims {}..., computed {}...",
                        short_hex(&self.merkle_root),
                        short_hex(&computed)
                    ));
                }
            }
            Err(error) => errors.push(error.to_string()),
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Verify the manifest structurally and prove it is actually signed.
    ///
    /// Unlike [`Self::verify_structure_and_signature`], which accepts local
    /// unsigned manifests for development, this entry point requires a
    /// non-empty publisher key and signature in addition to every structural,
    /// revocation, fingerprint, and Merkle-root check.
    pub fn verify_signed(&self, revocations: Option<&RevocationList>) -> Result<(), Vec<String>> {
        let mut errors = match self.verify_structure_and_signature(revocations) {
            Ok(()) => Vec::new(),
            Err(errors) => errors,
        };
        if self.publisher_public_key.trim().is_empty() {
            errors.push("Manifest is unsigned: publisher_public_key is empty.".to_string());
        }
        if self.signature.trim().is_empty() {
            errors.push("Manifest is unsigned: publisher signature is empty.".to_string());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use isidore_crypto::hash::sha256_hex;
    use isidore_crypto::sign::{sign_payload, KeyPair, HYBRID_PQ_SIG_ALG};

    fn sample_metadata(model_id: &str) -> ModelMetadata {
        ModelMetadata {
            model_id: model_id.to_string(),
            version: "1.0.0".to_string(),
            license: "Apache-2.0".to_string(),
            origin_country: "us".to_string(),
            parameters_billions: Some(7.0),
            training_flops_exponent: Some(23.0),
            categories: vec!["general".to_string()],
            description: "unit-test model".to_string(),
            publisher_fingerprint: String::new(),
        }
    }

    fn chunk_digests(count: usize) -> Vec<String> {
        (0..count)
            .map(|i| sha256_hex(format!("chunk-{i}").as_bytes()))
            .collect()
    }

    fn manifest_with(
        model_id: &str,
        digests: &[String],
        hash_alg: &str,
        sig_alg: &str,
        publisher: &str,
    ) -> ModelManifest {
        let merkle_root = compute_merkle_root(digests, hash_alg).expect("merkle root");
        let chunks: Vec<ChunkRef> = digests
            .iter()
            .enumerate()
            .map(|(index, digest)| ChunkRef {
                index,
                sha256: digest.clone(),
                size: 16,
            })
            .collect();
        let file = FileEntry {
            path: "weights/model.gguf".to_string(),
            size: 16 * digests.len() as u64,
            sha256: sha256_hex(b"file-body"),
            chunks,
            format_safe: true,
        };
        ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: sample_metadata(model_id),
            chunk_size: 1024,
            merkle_root,
            files: vec![file],
            created_at: 1_700_000_000,
            publisher_public_key: publisher.to_string(),
            signature: String::new(),
            hash_alg: hash_alg.to_string(),
            sig_alg: sig_alg.to_string(),
        }
    }

    fn sign(manifest: &mut ModelManifest, keypair: &KeyPair) {
        let signature = sign_payload(
            &manifest.signable_payload(),
            keypair.private_key_b64(),
            &keypair.sig_alg,
        )
        .expect("sign payload");
        manifest.signature = signature;
    }

    #[test]
    fn hybrid_pq_signed_manifest_verifies() {
        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let digests = chunk_digests(3);
        let mut manifest = manifest_with(
            "local/hybrid-model",
            &digests,
            DEFAULT_HASH_ALG,
            HYBRID_PQ_SIG_ALG,
            &keypair.public_key_b64,
        );
        sign(&mut manifest, &keypair);

        assert!(manifest.verify_structure_and_signature(None).is_ok());
        assert_eq!(manifest.total_chunks(), 3);
        assert_eq!(manifest.total_bytes(), 48);
        assert_eq!(manifest.all_chunk_digests(), digests);
        assert!(manifest.unsafe_files().is_empty());
    }

    #[test]
    fn default_algorithms_are_omitted_from_payload() {
        let digests = chunk_digests(1);
        let manifest = manifest_with(
            "local/defaults",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        let payload = manifest.signable_payload();
        assert!(payload.get("hash_alg").is_none());
        assert!(payload.get("sig_alg").is_none());
        assert!(payload.get("signature").is_none());

        let fast = manifest_with("local/fast", &digests, FAST_HASH_ALG, HYBRID_PQ_SIG_ALG, "");
        let fast_payload = fast.signable_payload();
        assert_eq!(
            fast_payload.get("hash_alg").and_then(Value::as_str),
            Some(FAST_HASH_ALG)
        );
        assert_eq!(
            fast_payload.get("sig_alg").and_then(Value::as_str),
            Some(HYBRID_PQ_SIG_ALG)
        );
        // Metadata origin_country is normalized to uppercase in the payload.
        assert_eq!(
            fast_payload["metadata"]
                .get("origin_country")
                .and_then(Value::as_str),
            Some("US")
        );
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let digests = chunk_digests(2);
        let mut manifest = manifest_with(
            "local/tamper",
            &digests,
            DEFAULT_HASH_ALG,
            HYBRID_PQ_SIG_ALG,
            &keypair.public_key_b64,
        );
        sign(&mut manifest, &keypair);
        manifest.signature = "AAAA".to_string();

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("tampered signature must fail");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("signature verification failed")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn revoked_publisher_is_rejected() {
        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let digests = chunk_digests(2);
        let mut manifest = manifest_with(
            "local/revoked",
            &digests,
            DEFAULT_HASH_ALG,
            HYBRID_PQ_SIG_ALG,
            &keypair.public_key_b64,
        );
        sign(&mut manifest, &keypair);

        let mut revocations = RevocationList::default();
        revocations.revoke_publisher(&keypair.public_key_b64);

        let errors = manifest
            .verify_structure_and_signature(Some(&revocations))
            .expect_err("revoked publisher must fail");
        assert!(
            errors.iter().any(|e| e.contains("revoked")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn merkle_mismatch_is_rejected() {
        let digests = chunk_digests(3);
        let mut manifest = manifest_with(
            "local/merkle",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        manifest.merkle_root = sha256_hex(b"not-the-real-root");

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("merkle mismatch must fail");
        assert!(
            errors.iter().any(|e| e.contains("Merkle root mismatch")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn traversal_path_is_rejected() {
        let digests = chunk_digests(1);
        let mut manifest = manifest_with(
            "local/traversal",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        manifest.files[0].path = "../escape.gguf".to_string();

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("traversal path must fail");
        assert!(
            errors.iter().any(|e| e.contains("path traversal")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn invalid_chunk_digest_is_rejected() {
        let digests = chunk_digests(1);
        let mut manifest = manifest_with(
            "local/digest",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        manifest.files[0].chunks[0].sha256 = "zz".to_string();

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("invalid digest must fail");
        assert!(
            errors.iter().any(|e| e.contains("Digest rejected")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn unsupported_schema_and_model_id_are_rejected() {
        let digests = chunk_digests(1);
        let mut manifest = manifest_with(
            "local/schema",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        manifest.schema_version = "2.0".to_string();
        manifest.metadata.model_id = "../bad".to_string();

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("bad schema/model_id must fail");
        assert!(errors.iter().any(|e| e.contains("schema_version")));
        assert!(errors.iter().any(|e| e.contains("identifier")));
    }

    #[test]
    fn fast_hash_manifest_roundtrips_through_json() {
        let digests = chunk_digests(4);
        let manifest = manifest_with(
            "local/fast-roundtrip",
            &digests,
            FAST_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        assert!(manifest.verify_structure_and_signature(None).is_ok());

        let json = serde_json::to_string(&manifest).expect("serialize manifest");
        let restored: ModelManifest = serde_json::from_str(&json).expect("deserialize manifest");
        assert_eq!(restored.hash_alg, FAST_HASH_ALG);
        assert_eq!(restored.merkle_root, manifest.merkle_root);
        assert!(restored.verify_structure_and_signature(None).is_ok());
    }

    #[test]
    fn duplicate_file_paths_are_rejected() {
        let digests = chunk_digests(2);
        let mut manifest = manifest_with(
            "local/duplicate",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        manifest.files.push(manifest.files[0].clone());

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("duplicate file path must fail");
        assert!(
            errors.iter().any(|e| e.contains("duplicate file path")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn chunk_size_sum_mismatch_is_rejected() {
        let digests = chunk_digests(2);
        let mut manifest = manifest_with(
            "local/chunk-sum",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        manifest.files[0].size += 1;

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("chunk size sum mismatch must fail");
        assert!(
            errors.iter().any(|e| e.contains("size mismatch")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn invalid_full_file_digest_is_rejected() {
        let digests = chunk_digests(1);
        let mut manifest = manifest_with(
            "local/file-digest",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        manifest.files[0].sha256 = "not-a-digest".to_string();

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("invalid file digest must fail");
        assert!(
            errors.iter().any(|e| e.contains("full-file digest")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn total_bytes_saturates_and_overflow_is_flagged() {
        let digests = chunk_digests(1);
        let mut manifest = manifest_with(
            "local/overflow",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        manifest.files[0].size = u64::MAX;
        let mut second = manifest.files[0].clone();
        second.path = "weights/second.gguf".to_string();
        second.size = 1;
        manifest.files.push(second);

        assert_eq!(manifest.total_bytes(), u64::MAX);
        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("total size overflow must fail");
        assert!(
            errors.iter().any(|e| e.contains("overflows u64")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn verify_signed_rejects_unsigned_manifests() {
        let digests = chunk_digests(2);
        let manifest = manifest_with(
            "local/unsigned",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );

        let errors = manifest
            .verify_signed(None)
            .expect_err("verify_signed must reject an unsigned manifest");
        assert!(
            errors.iter().any(|e| e.contains("unsigned")),
            "unexpected errors: {errors:?}"
        );

        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let mut signed = manifest_with(
            "local/signed",
            &digests,
            DEFAULT_HASH_ALG,
            HYBRID_PQ_SIG_ALG,
            &keypair.public_key_b64,
        );
        sign(&mut signed, &keypair);
        signed
            .verify_signed(None)
            .expect("signed manifest must verify");
    }

    #[test]
    fn publisher_fingerprint_must_match_public_key() {
        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let digests = chunk_digests(2);
        let mut manifest = manifest_with(
            "local/fingerprint",
            &digests,
            DEFAULT_HASH_ALG,
            HYBRID_PQ_SIG_ALG,
            &keypair.public_key_b64,
        );
        manifest.metadata.publisher_fingerprint = "0000000000000000".to_string();
        sign(&mut manifest, &keypair);

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("mismatched publisher_fingerprint must fail");
        assert!(
            errors.iter().any(|e| e.contains("publisher_fingerprint")),
            "unexpected errors: {errors:?}"
        );

        manifest.metadata.publisher_fingerprint = keypair
            .fingerprint()
            .expect("fingerprint")
            .to_ascii_uppercase();
        sign(&mut manifest, &keypair);
        manifest
            .verify_structure_and_signature(None)
            .expect("fingerprint comparison is ASCII case-insensitive");

        let mut orphan = manifest_with(
            "local/orphan",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        orphan.metadata.publisher_fingerprint = keypair.fingerprint().expect("fingerprint");
        let errors = orphan
            .verify_structure_and_signature(None)
            .expect_err("fingerprint without a publisher key must fail");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("without a publisher_public_key")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn unicode_dotless_i_in_origin_country_breaks_signature() {
        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let digests = chunk_digests(2);
        let mut manifest = manifest_with(
            "local/country",
            &digests,
            DEFAULT_HASH_ALG,
            HYBRID_PQ_SIG_ALG,
            &keypair.public_key_b64,
        );
        manifest.metadata.origin_country = "IR".to_string();
        sign(&mut manifest, &keypair);
        manifest
            .verify_structure_and_signature(None)
            .expect("original IR signature verifies");

        // U+0131 LATIN SMALL LETTER DOTLESS I uppercases to ASCII 'I' under
        // Unicode `to_uppercase`, so the old payload normalization let an
        // attacker substitute the country without breaking the signature.
        // ASCII normalization must treat the bytes as different.
        manifest.metadata.origin_country = "\u{0131}R".to_string();
        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("dotless-i substitution must break the signature");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("signature verification failed")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn chunk_size_bounds_and_chunk_ref_shape_are_enforced() {
        let digests = chunk_digests(2);

        let mut too_small = manifest_with(
            "local/chunk-small",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        too_small.chunk_size = crate::blobs::MIN_CHUNK_SIZE - 1;
        let errors = too_small
            .verify_structure_and_signature(None)
            .expect_err("chunk_size below the floor must fail");
        assert!(
            errors.iter().any(|e| e.contains("chunk_size")),
            "unexpected errors: {errors:?}"
        );

        let mut too_large = manifest_with(
            "local/chunk-large",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        too_large.chunk_size = crate::blobs::MAX_CHUNK_SIZE + 1;
        let errors = too_large
            .verify_structure_and_signature(None)
            .expect_err("chunk_size above the ceiling must fail");
        assert!(
            errors.iter().any(|e| e.contains("chunk_size")),
            "unexpected errors: {errors:?}"
        );

        let mut oversized_ref = manifest_with(
            "local/chunk-ref",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        oversized_ref.files[0].chunks[0].size = oversized_ref.chunk_size as u64 + 1;
        oversized_ref.files[0].size += 1;
        let errors = oversized_ref
            .verify_structure_and_signature(None)
            .expect_err("chunk larger than chunk_size must fail");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("above the manifest chunk_size")),
            "unexpected errors: {errors:?}"
        );

        let mut bad_index = manifest_with(
            "local/chunk-index",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        bad_index.files[0].chunks[1].index = 9;
        let errors = bad_index
            .verify_structure_and_signature(None)
            .expect_err("non-sequential chunk index must fail");
        assert!(
            errors.iter().any(|e| e.contains("out-of-order index")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn digest_length_must_match_hash_alg() {
        let digests = chunk_digests(2);
        let mut manifest = manifest_with(
            "local/digest-len",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        let long_digest = format!("{}{}", digests[0], digests[0]);
        manifest.files[0].chunks[0].sha256 = long_digest.clone();
        manifest.merkle_root =
            compute_merkle_root(&[long_digest, digests[1].clone()], DEFAULT_HASH_ALG)
                .expect("merkle root");

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("128-char digest on sha256 must fail");
        assert!(
            errors.iter().any(|e| e.contains("hex characters")),
            "unexpected errors: {errors:?}"
        );

        let mut sha512 = manifest_with(
            "local/sha512-short",
            &digests,
            "sha512",
            DEFAULT_SIG_ALG,
            "",
        );
        let errors = sha512
            .verify_structure_and_signature(None)
            .expect_err("64-char digest on sha512 must fail");
        assert!(
            errors.iter().any(|e| e.contains("hex characters")),
            "unexpected errors: {errors:?}"
        );

        let wide: Vec<String> = digests.iter().map(|d| format!("{d}{d}")).collect();
        sha512.merkle_root = compute_merkle_root(&wide, "sha512").expect("sha512 merkle root");
        for (chunk, digest) in sha512.files[0].chunks.iter_mut().zip(wide.iter()) {
            chunk.sha256 = digest.clone();
        }
        sha512.files[0].sha256 = wide[0].clone();
        sha512
            .verify_structure_and_signature(None)
            .expect("128-char digests match sha512");
    }

    #[test]
    fn manifest_file_ceiling_is_enforced() {
        let digests = chunk_digests(1);
        let mut manifest = manifest_with(
            "local/files-cap",
            &digests,
            DEFAULT_HASH_ALG,
            DEFAULT_SIG_ALG,
            "",
        );
        let empty_digest = sha256_hex(b"empty-file");
        manifest.files = (0..=MAX_MANIFEST_FILES)
            .map(|index| FileEntry {
                path: format!("weights/empty-{index}.bin"),
                size: 0,
                sha256: empty_digest.clone(),
                chunks: Vec::new(),
                format_safe: true,
            })
            .collect();
        manifest.merkle_root =
            compute_merkle_root(&[], DEFAULT_HASH_ALG).expect("empty merkle root");

        let errors = manifest
            .verify_structure_and_signature(None)
            .expect_err("file ceiling must fail");
        assert!(
            errors.iter().any(|e| e.contains("file ceiling")),
            "unexpected errors: {errors:?}"
        );
    }
}
