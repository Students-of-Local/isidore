#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! SQLite WAL-mode manifest index.
//!
//! [`ManifestDb`] stores serialized [`ModelManifest`] rows keyed by their Merkle
//! root and indexed by `(model_id, created_at DESC)` so lookups by exact root or
//! by "latest version of a model" are both fast. Every write validates the
//! model identifier, the Merkle root, and each relative file path before it is
//! persisted, so a malformed manifest can never poison the index.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use isidore_crypto::security::{sanitize_relative_path, validate_digest_hex, validate_model_id};
use rusqlite::{params, Connection};

use crate::manifest::{ModelManifest, StoreError};

const MANIFEST_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS manifests (
    merkle_root TEXT PRIMARY KEY,
    model_id TEXT NOT NULL,
    version TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    hash_alg TEXT NOT NULL,
    total_bytes INTEGER NOT NULL,
    total_chunks INTEGER NOT NULL,
    manifest_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_manifests_model_id
    ON manifests (model_id, created_at DESC);
";

fn db_error(error: rusqlite::Error) -> StoreError {
    StoreError::Db(format!("SQLite manifest index error: {error}"))
}

fn deserialize_manifest(json: &str) -> Result<ModelManifest, StoreError> {
    serde_json::from_str(json)
        .map_err(|error| StoreError::Db(format!("Corrupt manifest row: {error}")))
}

fn configure(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
    )
    .map_err(db_error)?;
    conn.execute_batch(MANIFEST_SCHEMA).map_err(db_error)?;
    Ok(())
}

/// Thread-safe, WAL-mode SQLite index of signed model manifests.
#[derive(Debug)]
pub struct ManifestDb {
    conn: Mutex<Connection>,
}

impl ManifestDb {
    /// Open (or create) a durable SQLite WAL-mode manifest index at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    StoreError::Io(format!(
                        "Cannot create manifest index directory '{}': {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        let conn = Connection::open(path).map_err(db_error)?;
        configure(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Open a transient in-memory manifest index (useful for tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().map_err(db_error)?;
        configure(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Db("SQLite manifest index lock poisoned.".to_string()))
    }

    /// Insert or replace a manifest after validating its identity and paths.
    pub fn save_manifest(&self, manifest: &ModelManifest) -> Result<(), StoreError> {
        let model_id = validate_model_id(&manifest.metadata.model_id)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        let merkle_root = validate_digest_hex(&manifest.merkle_root)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        for entry in &manifest.files {
            sanitize_relative_path(&entry.path)
                .map_err(|error| StoreError::Security(error.to_string()))?;
        }

        let manifest_json = serde_json::to_string(manifest)
            .map_err(|error| StoreError::Db(format!("Failed to serialize manifest: {error}")))?;
        let total_bytes = i64::try_from(manifest.total_bytes()).map_err(|_| {
            StoreError::Invalid(
                "Manifest total_bytes exceeds the SQLite INTEGER range.".to_string(),
            )
        })?;
        let total_chunks = manifest.total_chunks() as i64;

        let conn = self.lock()?;

        // Signature stripping and publisher swap guard: a root already signed
        // by a publisher may only be replaced by a manifest signed by that same
        // publisher. Local unsigned manifests cannot clobber signed rows.
        {
            let mut stmt = conn
                .prepare("SELECT manifest_json FROM manifests WHERE merkle_root = ?1")
                .map_err(db_error)?;
            let mut rows = stmt.query(params![merkle_root]).map_err(db_error)?;
            if let Some(row) = rows.next().map_err(db_error)? {
                let existing_json: String = row.get(0).map_err(db_error)?;
                let existing = deserialize_manifest(&existing_json)?;
                if !existing.signature.trim().is_empty() {
                    if manifest.signature.trim().is_empty() {
                        return Err(StoreError::Security(format!(
                            "Refusing to overwrite signed manifest {merkle_root} with an unsigned manifest."
                        )));
                    }
                    if existing.publisher_public_key.trim() != manifest.publisher_public_key.trim()
                    {
                        return Err(StoreError::Security(format!(
                            "Refusing to overwrite manifest {merkle_root} signed by a different publisher_public_key."
                        )));
                    }
                }
            }
        }

        conn.execute(
            "INSERT INTO manifests
                (merkle_root, model_id, version, created_at, hash_alg, total_bytes, total_chunks, manifest_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(merkle_root) DO UPDATE SET
                model_id=excluded.model_id,
                version=excluded.version,
                created_at=excluded.created_at,
                hash_alg=excluded.hash_alg,
                total_bytes=excluded.total_bytes,
                total_chunks=excluded.total_chunks,
                manifest_json=excluded.manifest_json",
            params![
                merkle_root,
                model_id,
                manifest.metadata.version,
                manifest.created_at,
                manifest.hash_alg,
                total_bytes,
                total_chunks,
                manifest_json,
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Load a manifest by exact Merkle root (64/128 hex chars) or, otherwise,
    /// the most recent manifest for the given `model_id`.
    pub fn get_manifest(&self, ref_str: &str) -> Result<ModelManifest, StoreError> {
        let cleaned = ref_str.trim();
        if cleaned.is_empty() {
            return Err(StoreError::Invalid(
                "Manifest reference must not be empty.".to_string(),
            ));
        }

        // A valid digest reference can never fall back to a model identifier:
        // otherwise a hash-shaped `model_id` would let a missing root silently
        // resolve to an unrelated manifest (Core-H14).
        if let Ok(digest) = validate_digest_hex(cleaned) {
            return self.get_by_merkle_root(&digest)?.ok_or_else(|| {
                StoreError::NotFound(format!("Model manifest '{ref_str}' not found."))
            });
        }

        if let Some(manifest) = self.latest_by_model_id(cleaned)? {
            return Ok(manifest);
        }

        Err(StoreError::NotFound(format!(
            "Model manifest '{ref_str}' not found."
        )))
    }

    /// All manifests ordered by `model_id`, newest first per model.
    pub fn list_manifests(&self) -> Result<Vec<ModelManifest>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT manifest_json FROM manifests
                 ORDER BY model_id ASC, created_at DESC, merkle_root ASC",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db_error)?;

        let mut manifests = Vec::new();
        for row in rows {
            let json = row.map_err(db_error)?;
            manifests.push(deserialize_manifest(&json)?);
        }
        Ok(manifests)
    }

    /// Delete a manifest by exact Merkle root, returning whether a row matched.
    pub fn delete_manifest(&self, merkle_root: &str) -> Result<bool, StoreError> {
        let merkle_root = validate_digest_hex(merkle_root)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        let conn = self.lock()?;
        let affected = conn
            .execute(
                "DELETE FROM manifests WHERE merkle_root = ?1",
                params![merkle_root],
            )
            .map_err(db_error)?;
        Ok(affected > 0)
    }

    /// Return the manifest pinned by `merkle_root` only if it declares
    /// `chunk_digest` among its chunks; otherwise `None`.
    pub fn find_manifest_containing_chunk(
        &self,
        merkle_root: &str,
        chunk_digest: &str,
    ) -> Result<Option<ModelManifest>, StoreError> {
        let root = validate_digest_hex(merkle_root)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        let digest = validate_digest_hex(chunk_digest)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;

        let Some(manifest) = self.get_by_merkle_root(&root)? else {
            return Ok(None);
        };
        let contains = manifest
            .files
            .iter()
            .flat_map(|file| file.chunks.iter())
            .any(|chunk| chunk.sha256.eq_ignore_ascii_case(&digest));
        Ok(if contains { Some(manifest) } else { None })
    }

    fn get_by_merkle_root(&self, merkle_root: &str) -> Result<Option<ModelManifest>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT manifest_json FROM manifests WHERE merkle_root = ?1")
            .map_err(db_error)?;
        let mut rows = stmt.query(params![merkle_root]).map_err(db_error)?;
        match rows.next().map_err(db_error)? {
            Some(row) => {
                let json: String = row.get(0).map_err(db_error)?;
                Ok(Some(deserialize_manifest(&json)?))
            }
            None => Ok(None),
        }
    }

    fn latest_by_model_id(&self, model_id: &str) -> Result<Option<ModelManifest>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT manifest_json FROM manifests
                 WHERE model_id = ?1
                 ORDER BY created_at DESC, merkle_root ASC
                 LIMIT 1",
            )
            .map_err(db_error)?;
        let mut rows = stmt.query(params![model_id]).map_err(db_error)?;
        match rows.next().map_err(db_error)? {
            Some(row) => {
                let json: String = row.get(0).map_err(db_error)?;
                Ok(Some(deserialize_manifest(&json)?))
            }
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ChunkRef, FileEntry};
    use isidore_crypto::hash::{compute_merkle_root, sha256_hex, DEFAULT_HASH_ALG};
    use isidore_crypto::sign::DEFAULT_SIG_ALG;
    use isidore_policy::rulepack::ModelMetadata;

    fn sample_manifest(model_id: &str, seed: &str, created_at: i64) -> ModelManifest {
        let digest = sha256_hex(seed.as_bytes());
        let merkle_root = compute_merkle_root(std::slice::from_ref(&digest), DEFAULT_HASH_ALG)
            .expect("merkle root");
        let file = FileEntry {
            path: "weights/model.gguf".to_string(),
            size: 16,
            sha256: digest.clone(),
            chunks: vec![ChunkRef {
                index: 0,
                sha256: digest.clone(),
                size: 16,
            }],
            format_safe: true,
        };
        ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: ModelMetadata {
                model_id: model_id.to_string(),
                version: "1.0.0".to_string(),
                license: "MIT".to_string(),
                origin_country: "US".to_string(),
                parameters_billions: Some(7.0),
                training_flops_exponent: Some(22.0),
                categories: Vec::new(),
                description: String::new(),
                publisher_fingerprint: String::new(),
            },
            chunk_size: 1024,
            merkle_root,
            files: vec![file],
            created_at,
            publisher_public_key: String::new(),
            signature: String::new(),
            hash_alg: DEFAULT_HASH_ALG.to_string(),
            sig_alg: DEFAULT_SIG_ALG.to_string(),
        }
    }

    #[test]
    fn wal_mode_is_enabled_on_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("manifests.db");
        let db = ManifestDb::open(&path).expect("open db");
        let conn = db.conn.lock().expect("lock");
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .expect("journal mode");
        assert_eq!(mode.to_ascii_lowercase(), "wal");
    }

    #[test]
    fn in_memory_open_and_empty_list() {
        let db = ManifestDb::open_in_memory().expect("memory db");
        assert!(db.list_manifests().expect("list").is_empty());
    }

    #[test]
    fn crud_and_lookup() {
        let db = ManifestDb::open_in_memory().expect("db");

        let older = sample_manifest("local/model", "v1", 1_700_000_000);
        let newer = sample_manifest("local/model", "v2", 1_700_000_900);
        let other = sample_manifest("other/model", "x", 1_700_000_500);

        db.save_manifest(&older).expect("save older");
        db.save_manifest(&newer).expect("save newer");
        db.save_manifest(&other).expect("save other");

        // Exact Merkle-root lookup.
        let by_root = db.get_manifest(&newer.merkle_root).expect("by root");
        assert_eq!(by_root.merkle_root, newer.merkle_root);

        // Latest-by-model_id lookup picks the newest created_at.
        let latest = db.get_manifest("local/model").expect("latest");
        assert_eq!(latest.merkle_root, newer.merkle_root);

        // List returns all three.
        let all = db.list_manifests().expect("list");
        assert_eq!(all.len(), 3);
        assert!(all.iter().any(|m| m.merkle_root == older.merkle_root));
        assert!(all.iter().any(|m| m.merkle_root == other.merkle_root));

        // Chunk membership is scoped to a pinned root.
        let chunk = &newer.files[0].chunks[0].sha256;
        let found = db
            .find_manifest_containing_chunk(&newer.merkle_root, chunk)
            .expect("find chunk");
        assert!(found.is_some());
        let missing = db
            .find_manifest_containing_chunk(&newer.merkle_root, &sha256_hex(b"absent"))
            .expect("find absent chunk");
        assert!(missing.is_none());
        let unknown_root = db
            .find_manifest_containing_chunk(&sha256_hex(b"unknown-root"), chunk)
            .expect("find unknown root");
        assert!(unknown_root.is_none());

        // Delete is idempotent and reports whether a row matched.
        assert!(db.delete_manifest(&newer.merkle_root).expect("delete"));
        assert!(!db
            .delete_manifest(&newer.merkle_root)
            .expect("delete again"));
        assert!(matches!(
            db.get_manifest(&newer.merkle_root),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn upsert_replaces_existing_root() {
        let db = ManifestDb::open_in_memory().expect("db");
        let mut manifest = sample_manifest("local/upsert", "same", 1_700_000_000);
        db.save_manifest(&manifest).expect("first save");

        manifest.metadata.description = "updated".to_string();
        db.save_manifest(&manifest).expect("upsert save");

        let stored = db.get_manifest(&manifest.merkle_root).expect("get");
        assert_eq!(stored.metadata.description, "updated");
        assert_eq!(db.list_manifests().expect("list").len(), 1);
    }

    #[test]
    fn save_validates_model_id_root_and_paths() {
        let db = ManifestDb::open_in_memory().expect("db");

        let mut bad_model = sample_manifest("local/ok", "a", 0);
        bad_model.metadata.model_id = "../escape".to_string();
        assert!(matches!(
            db.save_manifest(&bad_model),
            Err(StoreError::Invalid(_))
        ));

        let mut bad_root = sample_manifest("local/ok", "b", 0);
        bad_root.merkle_root = "not-hex".to_string();
        assert!(matches!(
            db.save_manifest(&bad_root),
            Err(StoreError::Invalid(_))
        ));

        let mut bad_path = sample_manifest("local/ok", "c", 0);
        bad_path.files[0].path = "../evil.gguf".to_string();
        assert!(matches!(
            db.save_manifest(&bad_path),
            Err(StoreError::Security(_))
        ));
    }

    #[test]
    fn persists_across_reopen_in_wal_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("persist.db");
        let manifest = sample_manifest("local/persist", "seed", 1_700_000_000);

        {
            let db = ManifestDb::open(&path).expect("open");
            db.save_manifest(&manifest).expect("save");
        }

        let reopened = ManifestDb::open(&path).expect("reopen");
        let stored = reopened
            .get_manifest(&manifest.merkle_root)
            .expect("get after reopen");
        assert_eq!(stored.merkle_root, manifest.merkle_root);
        assert_eq!(stored.metadata.model_id, "local/persist");
    }

    #[test]
    fn get_manifest_rejects_empty_reference() {
        let db = ManifestDb::open_in_memory().expect("db");
        assert!(matches!(
            db.get_manifest("   "),
            Err(StoreError::Invalid(_))
        ));
    }

    #[test]
    fn save_manifest_refuses_to_strip_or_swap_a_signature() {
        let db = ManifestDb::open_in_memory().expect("db");
        let mut signed = sample_manifest("local/signed", "signed", 1_700_000_000);
        signed.publisher_public_key = "publisher-key-a".to_string();
        signed.signature = "signature-a".to_string();
        db.save_manifest(&signed).expect("save signed manifest");

        let mut unsigned = signed.clone();
        unsigned.signature = String::new();
        let error = db
            .save_manifest(&unsigned)
            .expect_err("unsigned overwrite must be refused");
        assert!(matches!(error, StoreError::Security(_)), "{error:?}");
        assert_eq!(
            db.get_manifest(&signed.merkle_root)
                .expect("stored manifest")
                .signature,
            "signature-a",
            "refused write must not mutate the signed row"
        );

        let mut swapped = signed.clone();
        swapped.publisher_public_key = "publisher-key-b".to_string();
        swapped.signature = "signature-b".to_string();
        let error = db
            .save_manifest(&swapped)
            .expect_err("publisher swap must be refused");
        assert!(matches!(error, StoreError::Security(_)), "{error:?}");

        let mut resigned = signed.clone();
        resigned.signature = "signature-a2".to_string();
        db.save_manifest(&resigned)
            .expect("the same publisher may re-sign a root");
        assert_eq!(
            db.get_manifest(&signed.merkle_root)
                .expect("stored manifest")
                .signature,
            "signature-a2"
        );

        let mut local = sample_manifest("local/local", "local", 1_700_000_000);
        db.save_manifest(&local).expect("save unsigned manifest");
        local.publisher_public_key = "publisher-key-a".to_string();
        local.signature = "signature-local".to_string();
        db.save_manifest(&local)
            .expect("an unsigned root may be signed later");
    }

    #[test]
    fn digest_lookup_never_falls_back_to_model_id() {
        let db = ManifestDb::open_in_memory().expect("db");
        let hash_like_model_id = sha256_hex(b"hash-shaped-model-id");
        assert_eq!(hash_like_model_id.len(), 64);
        let manifest = sample_manifest(&hash_like_model_id, "different-seed", 1_700_000_000);
        assert_ne!(manifest.merkle_root, hash_like_model_id);

        // Layer 1: save_manifest itself rejects a bare 64-hex model_id.
        assert!(matches!(
            db.save_manifest(&manifest),
            Err(StoreError::Invalid(_))
        ));

        // Layer 2: even if a legacy SQLite row already stored a 64-hex model_id,
        // a digest lookup misses the Merkle index and must NEVER fall through to
        // `latest_by_model_id`.
        let manifest_json = serde_json::to_string(&manifest).expect("json");
        db.conn
            .lock()
            .expect("lock")
            .execute(
                "INSERT INTO manifests (
                    merkle_root, model_id, version, created_at, hash_alg, total_bytes, total_chunks, manifest_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    &manifest.merkle_root,
                    &hash_like_model_id,
                    &manifest.metadata.version,
                    manifest.created_at,
                    &manifest.hash_alg,
                    manifest.total_bytes() as i64,
                    manifest.total_chunks() as i64,
                    manifest_json,
                ],
            )
            .expect("insert legacy row");

        assert!(matches!(
            db.get_manifest(&hash_like_model_id),
            Err(StoreError::NotFound(_))
        ));

        // The row itself stays reachable at its true Merkle root.
        let stored = db
            .get_manifest(&manifest.merkle_root)
            .expect("by merkle root");
        assert_eq!(stored.merkle_root, manifest.merkle_root);
    }
}
