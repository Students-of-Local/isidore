#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Content-addressed chunk store, parallel pack/verify/assemble pipeline, and
//! SQLite-backed manifest helpers.
//!
//! Chunks are immutable files under `chunks/<first-two-hex>/<digest>` and are
//! written through unique temporary files so readers never observe a partial
//! blob. Packing streams a source file or directory in bounded batches, hashes
//! and stores chunks across a Rayon pool, and signs the resulting Merkle
//! manifest. Assembly re-verifies every manifest, resolves every destination
//! with [`safe_resolve_under`], streams chunks into a temporary file, checks the
//! full-file digest, and atomically renames the result into place.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use blake2::digest::consts::U32;
use blake2::Blake2b;
use isidore_crypto::hash::{
    blake3_hash_parallel, compute_merkle_root, generate_merkle_proof, hash_hex, FAST_HASH_ALG,
};
use isidore_crypto::security::{
    safe_resolve_under, sanitize_relative_path, validate_digest_hex, validate_model_id,
};
use isidore_crypto::sign::{sign_payload, KeyPair, DEFAULT_SIG_ALG};
use isidore_policy::attestation::RevocationList;
use isidore_policy::rulepack::{ModelMetadata, PolicyRulepack};
use isidore_scanner::{scan_artifact_deep, scan_artifact_deep_as};
use rayon::prelude::*;
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};

use crate::db::ManifestDb;
use crate::manifest::{ChunkRef, FileEntry, ModelManifest, StoreError};

/// Default chunk size: 4 MiB.
pub const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Smallest accepted chunk size: 1 KiB.
pub const MIN_CHUNK_SIZE: usize = 1024;

/// Largest accepted chunk size: 64 MiB.
pub const MAX_CHUNK_SIZE: usize = 64 * 1024 * 1024;

const PARALLEL_WORKER_CAP: usize = 8;
const PACK_BATCH_BYTES: usize = 64 * 1024 * 1024;
const SHORT_HEX_CHARS: usize = 12;
const TMP_ATTEMPTS: usize = 32;

/// Dangerous weight extensions blocked when no policy overrides the defaults.
const DEFAULT_BLOCKED_EXTENSIONS: &[&str] = &[
    ".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib", ".dill", ".exe", ".sh", ".so",
    ".dll",
];

static TMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Tuning knobs for [`ModelStore::pack_model`].
#[derive(Debug, Clone)]
pub struct PackOptions {
    /// Chunk size in bytes, between [`MIN_CHUNK_SIZE`] and [`MAX_CHUNK_SIZE`].
    pub chunk_size: usize,
    /// Hash algorithm for chunk digests, file digests, and the Merkle tree.
    pub hash_alg: String,
    /// Explicitly accept files that fail extension or deep-content screening.
    pub allow_unsafe_formats: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            hash_alg: FAST_HASH_ALG.to_string(),
            allow_unsafe_formats: false,
        }
    }
}

/// Sibling steps of a Merkle inclusion proof: `("left" | "right", sibling_hex)`.
pub type MerkleProof = Vec<(String, String)>;

/// Streaming file digest supporting every hash algorithm manifests accept.
enum FileDigestHasher {
    Sha256(Sha256),
    Sha512(Sha512),
    Sha3_256(Sha3_256),
    Sha3_512(Sha3_512),
    Blake2b(Blake2b256),
    Blake3(Box<blake3::Hasher>),
}

type Blake2b256 = Blake2b<U32>;

impl FileDigestHasher {
    fn for_algorithm(hash_alg: &str) -> Result<Self, StoreError> {
        let normalized = hash_alg.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "sha256" => Ok(Self::Sha256(Sha256::new())),
            "sha512" => Ok(Self::Sha512(Sha512::new())),
            "sha3_256" => Ok(Self::Sha3_256(Sha3_256::new())),
            "sha3_512" => Ok(Self::Sha3_512(Sha3_512::new())),
            "blake2b" => Ok(Self::Blake2b(Blake2b256::new())),
            "blake3" => Ok(Self::Blake3(Box::new(blake3::Hasher::new()))),
            other => Err(StoreError::Invalid(format!(
                "Unsupported file digest algorithm '{other}': streaming pack supports sha256, sha512, sha3_256, sha3_512, blake2b, and blake3."
            ))),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(hasher) => hasher.update(data),
            Self::Sha512(hasher) => hasher.update(data),
            Self::Sha3_256(hasher) => hasher.update(data),
            Self::Sha3_512(hasher) => hasher.update(data),
            Self::Blake2b(hasher) => hasher.update(data),
            Self::Blake3(hasher) => {
                hasher.update(data);
            }
        }
    }

    fn finalize(self) -> String {
        match self {
            Self::Sha256(hasher) => hex::encode(hasher.finalize()),
            Self::Sha512(hasher) => hex::encode(hasher.finalize()),
            Self::Sha3_256(hasher) => hex::encode(hasher.finalize()),
            Self::Sha3_512(hasher) => hex::encode(hasher.finalize()),
            Self::Blake2b(hasher) => hex::encode(hasher.finalize()),
            Self::Blake3(hasher) => hasher.finalize().to_hex().to_string(),
        }
    }
}

/// Hash an in-memory chunk, using the parallel BLAKE3 path for large buffers so
/// 4 MiB chunks spread across every CPU core.
fn hash_bytes(data: &[u8], hash_alg: &str) -> Result<String, StoreError> {
    let normalized = hash_alg.trim().to_ascii_lowercase();
    if normalized == FAST_HASH_ALG {
        return Ok(blake3_hash_parallel(data));
    }
    hash_hex(data, &normalized).map_err(|error| StoreError::Invalid(error.to_string()))
}

/// Fail closed when `path` is a symbolic link, without following it.
fn ensure_not_symlink(path: &Path, action: &str) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(StoreError::Security(format!(
            "Refusing to {action} '{}': the path is a symbolic link.",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(StoreError::Io(format!(
            "Cannot inspect '{}': {error}",
            path.display()
        ))),
    }
}

fn short_hash(digest: &str) -> String {
    digest.chars().take(SHORT_HEX_CHARS).collect()
}

fn unique_tmp_path(destination: &Path) -> PathBuf {
    let sequence = TMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let name = destination
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "artifact".to_string());
    let tmp_name = format!(".{name}.{}.{sequence}.tmp", std::process::id());
    match destination.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    }
}

fn create_unique_tmp(destination: &Path) -> Result<(PathBuf, File), StoreError> {
    for _ in 0..TMP_ATTEMPTS {
        let tmp_path = unique_tmp_path(destination);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(StoreError::Io(format!(
                    "Cannot create temporary file '{}': {error}",
                    tmp_path.display()
                )))
            }
        }
    }
    Err(StoreError::Io(format!(
        "Cannot allocate a unique temporary file next to '{}'.",
        destination.display()
    )))
}

fn read_into(reader: &mut impl Read, buffer: &mut [u8]) -> Result<usize, StoreError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(StoreError::Io(format!(
                    "Failed to read model file: {error}"
                )))
            }
        }
    }
    Ok(filled)
}

fn parallel_workers() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(4)
        .clamp(1, PARALLEL_WORKER_CAP)
}

fn pack_batch_limit(chunk_size: usize) -> usize {
    let by_memory = (PACK_BATCH_BYTES / chunk_size).max(1);
    (parallel_workers() * 2).min(by_memory).max(1)
}

fn relative_posix(root: &Path, path: &Path) -> Result<String, StoreError> {
    let relative = path.strip_prefix(root).map_err(|_| {
        StoreError::Invalid(format!(
            "Path '{}' is outside source root '{}'.",
            path.display(),
            root.display()
        ))
    })?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().to_string()),
            _ => {
                return Err(StoreError::Security(format!(
                    "Path '{}' contains a non-regular filesystem component.",
                    path.display()
                )))
            }
        }
    }
    if parts.is_empty() {
        return Err(StoreError::Invalid(format!(
            "Path '{}' has no relative components.",
            path.display()
        )));
    }
    Ok(parts.join("/"))
}

fn source_files(source: &Path) -> Result<Vec<(String, PathBuf)>, StoreError> {
    let source_metadata = match std::fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(StoreError::NotFound(format!(
                "Model source path '{}' does not exist.",
                source.display()
            )))
        }
        Err(error) => {
            return Err(StoreError::Io(format!(
                "Cannot inspect model source '{}': {error}",
                source.display()
            )))
        }
    };
    if source_metadata.file_type().is_symlink() {
        return Err(StoreError::Security(format!(
            "Refusing to pack '{}': symbolic links are never followed during pack.",
            source.display()
        )));
    }
    if source_metadata.is_file() {
        let name = source
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .ok_or_else(|| {
                StoreError::Invalid(format!(
                    "Model source '{}' has no file name.",
                    source.display()
                ))
            })?;
        return Ok(vec![(name, source.to_path_buf())]);
    }
    if !source_metadata.is_dir() {
        return Err(StoreError::Invalid(format!(
            "Model source '{}' is not a regular file or directory.",
            source.display()
        )));
    }

    let mut files = Vec::new();
    let mut pending = vec![source.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory).map_err(|error| {
            StoreError::Io(format!(
                "Cannot read directory '{}': {error}",
                directory.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                StoreError::Io(format!(
                    "Cannot read directory '{}': {error}",
                    directory.display()
                ))
            })?;
            let file_type = entry.file_type().map_err(|error| {
                StoreError::Io(format!(
                    "Cannot inspect directory entry '{}': {error}",
                    entry.path().display()
                ))
            })?;
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if file_type.is_file() {
                files.push(entry.path());
            } else if file_type.is_symlink() {
                return Err(StoreError::Security(format!(
                    "Refusing to pack '{}': symbolic links are never followed during pack.",
                    entry.path().display()
                )));
            } else {
                return Err(StoreError::Security(format!(
                    "Unsupported filesystem entry '{}'.",
                    entry.path().display()
                )));
            }
        }
    }
    files.sort();

    let mut pairs = Vec::with_capacity(files.len());
    for file in files {
        pairs.push((relative_posix(source, &file)?, file));
    }
    Ok(pairs)
}

fn extent_of(file_path: &Path) -> String {
    file_path
        .extension()
        .map(|extension| format!(".{}", extension.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default()
}

fn inspect_source_file(
    file_path: &Path,
    policy: Option<&PolicyRulepack>,
) -> (bool, Option<String>) {
    let mut reasons: Vec<String> = Vec::new();
    let extension = extent_of(file_path);

    if let Some(policy) = policy {
        if policy
            .blocked_weight_extensions
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(&extension))
        {
            reasons.push(format!(
                "unsafe weight format '{extension}' is blocked by the active policy"
            ));
        }
        if !policy.allowed_weight_extensions.is_empty()
            && !policy
                .allowed_weight_extensions
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&extension))
        {
            let shown = if extension.is_empty() {
                "<none>".to_string()
            } else {
                extension.clone()
            };
            reasons.push(format!(
                "extension '{shown}' is not in the active policy allowlist"
            ));
        }
    } else if DEFAULT_BLOCKED_EXTENSIONS
        .iter()
        .any(|blocked| blocked.eq_ignore_ascii_case(&extension))
    {
        reasons.push(format!(
            "unsafe weight format '{extension}' is blocked by default"
        ));
    }

    let report = scan_artifact_deep(file_path);
    if !report.safe {
        reasons.extend(report.findings);
    }

    if reasons.is_empty() {
        (true, None)
    } else {
        (false, Some(reasons.join("; ")))
    }
}

/// Content-addressed chunk store, SQLite manifest index, and verified model cache.
pub struct ModelStore {
    root: PathBuf,
    chunks_dir: PathBuf,
    models_dir: PathBuf,
    state_dir: PathBuf,
    db: ManifestDb,
}

impl ModelStore {
    /// Open (or create) a store rooted at `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let requested = root.as_ref();
        std::fs::create_dir_all(requested).map_err(|error| {
            StoreError::Io(format!(
                "Cannot create store root '{}': {error}",
                requested.display()
            ))
        })?;
        let root = std::fs::canonicalize(requested).map_err(|error| {
            StoreError::Io(format!(
                "Cannot resolve store root '{}': {error}",
                requested.display()
            ))
        })?;

        let chunks_dir = root.join("chunks");
        let models_dir = root.join("models");
        let state_dir = root.join("state");
        for directory in [&chunks_dir, &models_dir, &state_dir] {
            std::fs::create_dir_all(directory).map_err(|error| {
                StoreError::Io(format!(
                    "Cannot create store directory '{}': {error}",
                    directory.display()
                ))
            })?;
        }

        let db = ManifestDb::open(state_dir.join("manifests.sqlite3"))?;
        Ok(Self {
            root,
            chunks_dir,
            models_dir,
            state_dir,
            db,
        })
    }

    /// Canonical store root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Directory holding the SQLite manifest index.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Directory holding assembled models.
    pub fn models_dir(&self) -> &Path {
        &self.models_dir
    }

    /// Directory holding content-addressed chunks.
    pub fn chunks_dir(&self) -> &Path {
        &self.chunks_dir
    }

    /// The SQLite manifest index.
    pub fn db(&self) -> &ManifestDb {
        &self.db
    }

    /// Verify the digest format and return `chunks/<first-two>/<digest>`.
    pub fn chunk_path(&self, digest: &str) -> Result<PathBuf, StoreError> {
        let digest =
            validate_digest_hex(digest).map_err(|error| StoreError::Security(error.to_string()))?;
        let prefix = &digest[..2];
        Ok(self.chunks_dir.join(prefix).join(digest))
    }

    /// Whether a chunk blob exists locally (fail-closed on invalid digests).
    pub fn has_chunk(&self, digest: &str) -> bool {
        match self.chunk_path(digest) {
            Ok(path) => path.is_file(),
            Err(_) => false,
        }
    }

    /// Verify that the stored chunk for `digest` exists as a regular file, is
    /// exactly `expected_size` bytes, and re-hashes to `digest` under
    /// `hash_alg`. Any unreadable, symlinked, truncated, or corrupted chunk
    /// returns `false`, so callers can trust a cached chunk instead of merely
    /// trusting that a file exists at the content address.
    pub fn has_valid_chunk(&self, digest: &str, hash_alg: &str, expected_size: u64) -> bool {
        let Ok(path) = self.chunk_path(digest) else {
            return false;
        };
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            return false;
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() != expected_size
        {
            return false;
        }
        let Ok(data) = std::fs::read(&path) else {
            return false;
        };
        match hash_bytes(&data, hash_alg) {
            Ok(actual) => actual.eq_ignore_ascii_case(digest.trim()),
            Err(_) => false,
        }
    }

    /// Hash `data`, verify `expected_digest` when supplied, and store the chunk
    /// atomically. Returns the lowercase hex digest.
    pub fn put_chunk(
        &self,
        data: &[u8],
        expected_digest: Option<&str>,
        hash_alg: &str,
    ) -> Result<String, StoreError> {
        let digest = hash_bytes(data, hash_alg)?;

        if let Some(expected) = expected_digest {
            let expected = validate_digest_hex(expected)
                .map_err(|error| StoreError::Security(error.to_string()))?;
            if digest != expected {
                return Err(StoreError::Security(format!(
                    "Chunk integrity failure: expected {}..., got {}...",
                    short_hash(&expected),
                    short_hash(&digest)
                )));
            }
        }

        let destination = self.chunk_path(&digest)?;
        match std::fs::symlink_metadata(&destination) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(StoreError::Security(format!(
                        "Chunk path '{}' is a symbolic link; refusing to trust or overwrite it.",
                        destination.display()
                    )));
                }
                if metadata.is_file() && metadata.len() == data.len() as u64 {
                    let existing = std::fs::read(&destination).map_err(|error| {
                        StoreError::Io(format!(
                            "Cannot read existing chunk '{}': {error}",
                            destination.display()
                        ))
                    })?;
                    if hash_bytes(&existing, hash_alg)?.eq_ignore_ascii_case(&digest) {
                        return Ok(digest);
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(StoreError::Io(format!(
                    "Cannot inspect chunk '{}': {error}",
                    destination.display()
                )))
            }
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                StoreError::Io(format!(
                    "Cannot create chunk directory '{}': {error}",
                    parent.display()
                ))
            })?;
        }

        let (tmp_path, mut writer) = create_unique_tmp(&destination)?;
        let write_result = writer.write_all(data);
        let write_result = write_result.and_then(|()| writer.sync_data());
        drop(writer);
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(StoreError::Io(format!(
                "Cannot write chunk '{}': {error}",
                tmp_path.display()
            )));
        }
        std::fs::rename(&tmp_path, &destination).map_err(|error| {
            let _ = std::fs::remove_file(&tmp_path);
            StoreError::Io(format!(
                "Cannot publish chunk '{}': {error}",
                destination.display()
            ))
        })?;
        Ok(digest)
    }

    /// Read a chunk, optionally re-hashing the stored bytes against `digest`.
    ///
    /// The stored blob is inspected with [`std::fs::symlink_metadata`] first so
    /// a symlink or special file planted at the content address is rejected,
    /// and blobs larger than [`MAX_CHUNK_SIZE`] are refused before they can be
    /// read into memory.
    pub fn get_chunk(
        &self,
        digest: &str,
        hash_alg: &str,
        verify: bool,
    ) -> Result<Vec<u8>, StoreError> {
        let digest =
            validate_digest_hex(digest).map_err(|error| StoreError::Security(error.to_string()))?;
        let path = self.chunk_path(&digest)?;
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| match error.kind() {
            ErrorKind::NotFound => StoreError::NotFound(format!(
                "Chunk {}... not found in local store.",
                short_hash(&digest)
            )),
            _ => StoreError::Io(format!(
                "Cannot inspect chunk '{}': {error}",
                path.display()
            )),
        })?;
        if metadata.file_type().is_symlink() {
            return Err(StoreError::Security(format!(
                "Refusing to read chunk '{}': the path is a symbolic link.",
                path.display()
            )));
        }
        if !metadata.is_file() {
            return Err(StoreError::Security(format!(
                "Refusing to read chunk '{}': the path is not a regular file.",
                path.display()
            )));
        }
        if metadata.len() > MAX_CHUNK_SIZE as u64 {
            return Err(StoreError::Security(format!(
                "Refusing to read chunk '{}': stored blob is {} bytes, above the {MAX_CHUNK_SIZE} byte chunk ceiling.",
                path.display(),
                metadata.len()
            )));
        }
        let data = std::fs::read(&path).map_err(|error| match error.kind() {
            ErrorKind::NotFound => StoreError::NotFound(format!(
                "Chunk {}... not found in local store.",
                short_hash(&digest)
            )),
            _ => StoreError::Io(format!("Cannot read chunk '{}': {error}", path.display())),
        })?;

        if verify {
            let actual = hash_bytes(&data, hash_alg)?;
            if !actual.eq_ignore_ascii_case(&digest) {
                return Err(StoreError::Security(format!(
                    "Stored chunk {}... failed integrity verification: computed {}....",
                    short_hash(&digest),
                    short_hash(&actual)
                )));
            }
        }
        Ok(data)
    }

    /// Read a chunk plus its Merkle inclusion proof within `manifest`.
    pub fn get_chunk_with_proof(
        &self,
        manifest: &ModelManifest,
        chunk_digest: &str,
    ) -> Result<(Vec<u8>, MerkleProof), StoreError> {
        let digest = validate_digest_hex(chunk_digest)
            .map_err(|error| StoreError::Security(error.to_string()))?;
        let digests = manifest.all_chunk_digests();
        let index = digests
            .iter()
            .position(|candidate| candidate.eq_ignore_ascii_case(&digest))
            .ok_or_else(|| {
                StoreError::NotFound(format!(
                    "Chunk {}... is not declared by manifest {}.",
                    short_hash(&digest),
                    manifest.merkle_root
                ))
            })?;
        let proof = generate_merkle_proof(&digests, index, &manifest.hash_alg)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        let data = self.get_chunk(&digest, &manifest.hash_alg, true)?;
        Ok((data, proof))
    }

    /// Persist a manifest via the SQLite index.
    pub fn save_manifest(&self, manifest: &ModelManifest) -> Result<(), StoreError> {
        self.db.save_manifest(manifest)
    }

    /// Load a manifest by exact Merkle root or latest model identifier.
    pub fn get_manifest(&self, ref_str: &str) -> Result<ModelManifest, StoreError> {
        self.db.get_manifest(ref_str)
    }

    /// Every stored manifest.
    pub fn list_manifests(&self) -> Result<Vec<ModelManifest>, StoreError> {
        self.db.list_manifests()
    }

    /// Delete a manifest by exact Merkle root.
    pub fn delete_manifest(&self, merkle_root: &str) -> Result<bool, StoreError> {
        self.db.delete_manifest(merkle_root)
    }

    /// Find a manifest pinned by `merkle_root` that declares `chunk_digest`.
    pub fn find_manifest_containing_chunk(
        &self,
        merkle_root: &str,
        chunk_digest: &str,
    ) -> Result<Option<ModelManifest>, StoreError> {
        self.db
            .find_manifest_containing_chunk(merkle_root, chunk_digest)
    }

    /// Chunk, screen, content-address, and (optionally) sign a model source.
    ///
    /// Every file is deep-scanned and checked against the policy extension
    /// allow/block lists; unsafe files fail closed unless
    /// [`PackOptions::allow_unsafe_formats`] is set, in which case they are
    /// recorded with `format_safe = false`. Chunks are read in bounded batches
    /// and hashed/stored in parallel through Rayon.
    pub fn pack_model(
        &self,
        source_path: &Path,
        mut metadata: ModelMetadata,
        policy: Option<&PolicyRulepack>,
        signing_key: Option<&KeyPair>,
        opts: &PackOptions,
    ) -> Result<ModelManifest, StoreError> {
        let model_id = validate_model_id(&metadata.model_id)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&opts.chunk_size) {
            return Err(StoreError::Invalid(format!(
                "chunk_size must be between {MIN_CHUNK_SIZE} bytes (1 KiB) and {MAX_CHUNK_SIZE} bytes (64 MiB)."
            )));
        }
        let hash_alg = opts.hash_alg.trim().to_ascii_lowercase();
        FileDigestHasher::for_algorithm(&hash_alg)?;

        let files = source_files(source_path)?;
        if files.is_empty() {
            return Err(StoreError::Invalid(format!(
                "Source directory '{}' contains no files to pack.",
                source_path.display()
            )));
        }
        let batch_limit = pack_batch_limit(opts.chunk_size);

        let mut entries: Vec<FileEntry> = Vec::with_capacity(files.len());
        let mut all_chunk_hashes: Vec<String> = Vec::new();

        for (raw_path, absolute_path) in &files {
            let relative_path = sanitize_relative_path(raw_path)
                .map_err(|error| StoreError::Security(error.to_string()))?;
            let (format_safe, unsafe_reason) = inspect_source_file(absolute_path, policy);
            if !format_safe && !opts.allow_unsafe_formats {
                return Err(StoreError::Security(format!(
                    "Refusing to pack '{relative_path}': {}",
                    unsafe_reason.unwrap_or_default()
                )));
            }

            ensure_not_symlink(absolute_path, "pack")?;
            if !std::fs::metadata(absolute_path)
                .map_err(|error| {
                    StoreError::Io(format!(
                        "Cannot inspect model file '{}': {error}",
                        absolute_path.display()
                    ))
                })?
                .is_file()
            {
                return Err(StoreError::Security(format!(
                    "Refusing to pack '{}': the path is not a regular file.",
                    absolute_path.display()
                )));
            }
            let mut reader = File::open(absolute_path).map_err(|error| {
                StoreError::Io(format!(
                    "Cannot open model file '{}': {error}",
                    absolute_path.display()
                ))
            })?;
            let mut hasher: Option<FileDigestHasher> = None;
            let mut chunks: Vec<ChunkRef> = Vec::new();
            let mut file_size: u64 = 0;
            let mut batch: Vec<Vec<u8>> = Vec::with_capacity(batch_limit);
            let mut eof = false;

            loop {
                batch.clear();
                while batch.len() < batch_limit && !eof {
                    let mut buffer = vec![0u8; opts.chunk_size];
                    let read = read_into(&mut reader, &mut buffer)?;
                    if read == 0 {
                        eof = true;
                        break;
                    }
                    buffer.truncate(read);
                    batch.push(buffer);
                }
                if batch.is_empty() {
                    break;
                }

                let digests: Result<Vec<String>, StoreError> = batch
                    .par_iter()
                    .map(|chunk| self.put_chunk(chunk, None, &hash_alg))
                    .collect();
                let digests = digests?;

                // A file that is exactly one chunk long already has its full
                // digest in the chunk list, so skip a second full-file pass.
                let single_chunk_file = eof && chunks.is_empty() && batch.len() == 1;
                if !single_chunk_file && hasher.is_none() {
                    hasher = Some(FileDigestHasher::for_algorithm(&hash_alg)?);
                }
                if let Some(hasher) = hasher.as_mut() {
                    for buffer in &batch {
                        hasher.update(buffer);
                    }
                }

                for (buffer, digest) in batch.drain(..).zip(digests) {
                    file_size += buffer.len() as u64;
                    all_chunk_hashes.push(digest.clone());
                    chunks.push(ChunkRef {
                        index: chunks.len(),
                        sha256: digest,
                        size: buffer.len() as u64,
                    });
                }
            }

            let file_digest = match (hasher, chunks.len()) {
                (Some(hasher), _) => hasher.finalize(),
                (None, 1) => chunks[0].sha256.clone(),
                (None, _) => FileDigestHasher::for_algorithm(&hash_alg)?.finalize(),
            };

            entries.push(FileEntry {
                path: relative_path,
                size: file_size,
                sha256: file_digest,
                chunks,
                format_safe,
            });
        }

        let merkle_root = compute_merkle_root(&all_chunk_hashes, &hash_alg)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;

        metadata.model_id = model_id;
        metadata.origin_country = metadata.origin_country.trim().to_ascii_uppercase();
        if let Some(key) = signing_key {
            metadata.publisher_fingerprint = key
                .fingerprint()
                .map_err(|error| StoreError::Invalid(error.to_string()))?;
        }

        let publisher_public_key = signing_key
            .map(|key| key.public_key_b64.clone())
            .unwrap_or_default();
        let sig_alg = signing_key
            .map(|key| key.sig_alg.clone())
            .unwrap_or_else(|| DEFAULT_SIG_ALG.to_string());
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or(0);

        let mut manifest = ModelManifest {
            schema_version: "1.0".to_string(),
            metadata,
            chunk_size: opts.chunk_size,
            merkle_root,
            files: entries,
            created_at,
            publisher_public_key,
            signature: String::new(),
            hash_alg,
            sig_alg,
        };

        if let Some(key) = signing_key {
            let signature = sign_payload(
                &manifest.signable_payload(),
                key.private_key_b64(),
                &key.sig_alg,
            )
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
            manifest.signature = signature;
        }

        self.db.save_manifest(&manifest)?;
        Ok(manifest)
    }

    /// Verify structure, signature, revocations, Merkle root, and (optionally)
    /// every stored chunk (presence, declared size, and digest) in parallel.
    pub fn verify_manifest(
        &self,
        manifest: &ModelManifest,
        check_chunks_present: bool,
        revocations: Option<&RevocationList>,
    ) -> Result<(), Vec<String>> {
        let mut errors = match manifest.verify_structure_and_signature(revocations) {
            Ok(()) => Vec::new(),
            Err(errors) => errors,
        };

        if check_chunks_present {
            // Deduplicate by digest first so a manifest that references the
            // same blob many times is read and hashed from disk exactly once;
            // every declared `ChunkRef::size` is still checked against the
            // verified blob length in memory (Core-H13).
            let mut declared_sizes: BTreeMap<String, Vec<u64>> = BTreeMap::new();
            for chunk in manifest.files.iter().flat_map(|file| file.chunks.iter()) {
                if let Ok(digest) = validate_digest_hex(&chunk.sha256) {
                    declared_sizes.entry(digest).or_default().push(chunk.size);
                }
            }

            let chunk_errors: Vec<String> = declared_sizes
                .par_iter()
                .flat_map_iter(|(digest, sizes)| {
                    let mut failures: Vec<String> = Vec::new();
                    match self.get_chunk(digest, &manifest.hash_alg, true) {
                        Ok(data) => {
                            for size in sizes {
                                if data.len() as u64 != *size {
                                    failures.push(format!(
                                        "Chunk {}... size mismatch: manifest declares {} bytes, stored chunk has {} bytes.",
                                        short_hash(digest),
                                        size,
                                        data.len()
                                    ));
                                }
                            }
                        }
                        Err(error) => failures.push(format!(
                            "Chunk {}... failed verification: {error}",
                            short_hash(digest)
                        )),
                    }
                    failures
                })
                .collect();
            errors.extend(chunk_errors);
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Fully verify `manifest` and atomically assemble its files byte-for-byte.
    ///
    /// Fails closed on any file the manifest marks `format_safe: false`; use
    /// [`Self::assemble_model_with_unsafe`] for an explicit local opt-in. Every
    /// assembled file is deep-scanned before it is renamed into place.
    pub fn assemble_model(
        &self,
        manifest: &ModelManifest,
        output_dir: Option<&Path>,
        revocations: Option<&RevocationList>,
    ) -> Result<PathBuf, StoreError> {
        self.assemble_model_with_unsafe(manifest, output_dir, revocations, false)
    }

    /// Like [`Self::assemble_model`], but `allow_unsafe_formats` controls only
    /// the manifest's own `format_safe` declaration. The deep artifact scan
    /// still runs unconditionally before any file is published.
    pub fn assemble_model_with_unsafe(
        &self,
        manifest: &ModelManifest,
        output_dir: Option<&Path>,
        revocations: Option<&RevocationList>,
        allow_unsafe_formats: bool,
    ) -> Result<PathBuf, StoreError> {
        if let Err(errors) = self.verify_manifest(manifest, true, revocations) {
            return Err(StoreError::Security(format!(
                "Cannot assemble unverified model: {}",
                errors.join("; ")
            )));
        }

        if !allow_unsafe_formats {
            let unsafe_files = manifest.unsafe_files();
            if !unsafe_files.is_empty() {
                return Err(StoreError::Security(format!(
                    "Refusing to assemble model {}: manifest marks files unsafe ({}).",
                    short_hash(&manifest.merkle_root),
                    unsafe_files.join(", ")
                )));
            }
        }

        let target_root = match output_dir {
            Some(directory) => directory.to_path_buf(),
            None => self.model_output_dir(&manifest.metadata.model_id)?,
        };
        std::fs::create_dir_all(&target_root).map_err(|error| {
            StoreError::Io(format!(
                "Cannot create output directory '{}': {error}",
                target_root.display()
            ))
        })?;
        let target_root = std::fs::canonicalize(&target_root).map_err(|error| {
            StoreError::Io(format!(
                "Cannot resolve output directory '{}': {error}",
                target_root.display()
            ))
        })?;

        for entry in &manifest.files {
            let destination = safe_resolve_under(&target_root, &entry.path)
                .map_err(|error| StoreError::Security(error.to_string()))?;
            if let Some(parent) = destination.parent() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    StoreError::Io(format!(
                        "Cannot create directory '{}': {error}",
                        parent.display()
                    ))
                })?;
            }
            self.assemble_file(manifest, entry, &target_root)?;
        }

        Ok(target_root)
    }

    fn model_output_dir(&self, model_id: &str) -> Result<PathBuf, StoreError> {
        let clean_id =
            validate_model_id(model_id).map_err(|error| StoreError::Security(error.to_string()))?;
        safe_resolve_under(&self.models_dir, &clean_id)
            .map_err(|error| StoreError::Security(error.to_string()))
    }

    fn assemble_file(
        &self,
        manifest: &ModelManifest,
        entry: &FileEntry,
        target_root: &Path,
    ) -> Result<(), StoreError> {
        // Re-resolve immediately before writing so a symlink planted after the
        // caller's first check cannot redirect the temporary or final file.
        let destination = safe_resolve_under(target_root, &entry.path)
            .map_err(|error| StoreError::Security(error.to_string()))?;
        ensure_not_symlink(&destination, "write")?;

        let (tmp_path, mut writer) = create_unique_tmp(&destination)?;
        let outcome = self.stream_chunks_to(manifest, entry, &tmp_path, &mut writer);

        if let Err(error) = outcome {
            drop(writer);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error);
        }

        if let Err(error) = writer.sync_data() {
            drop(writer);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(StoreError::Io(format!(
                "Cannot sync temporary file '{}': {error}",
                tmp_path.display()
            )));
        }
        drop(writer);

        // Fail-closed deep scan of the assembled file before promoting it into
        // place. The scan is unconditional: an untrusted manifest cannot skip
        // it by claiming `format_safe: false`. Dispatch format checks by the
        // logical manifest path, not the `.tmp` staging suffix, so
        // `.safetensors`/`.gguf`/`.json`/`.onnx` scanners run.
        let report = scan_artifact_deep_as(&tmp_path, &entry.path);
        if !report.safe {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(StoreError::Security(format!(
                "Refusing to assemble unsafe artifact '{}': {}",
                entry.path,
                report.findings.join("; ")
            )));
        }

        // Re-verify the destination is still a plain path right before rename.
        let destination = match safe_resolve_under(target_root, &entry.path) {
            Ok(destination) => destination,
            Err(error) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(StoreError::Security(error.to_string()));
            }
        };
        if let Err(error) = ensure_not_symlink(&destination, "publish") {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error);
        }

        std::fs::rename(&tmp_path, &destination).map_err(|error| {
            let _ = std::fs::remove_file(&tmp_path);
            StoreError::Io(format!(
                "Cannot publish assembled file '{}': {error}",
                destination.display()
            ))
        })
    }

    fn stream_chunks_to(
        &self,
        manifest: &ModelManifest,
        entry: &FileEntry,
        tmp_path: &Path,
        writer: &mut File,
    ) -> Result<(), StoreError> {
        let mut hasher = FileDigestHasher::for_algorithm(&manifest.hash_alg)?;
        let mut written: u64 = 0;

        for chunk in &entry.chunks {
            let data = self.get_chunk(&chunk.sha256, &manifest.hash_alg, true)?;
            if data.len() as u64 != chunk.size {
                return Err(StoreError::Security(format!(
                    "Chunk {}... size mismatch while assembling '{}': manifest declares {} bytes, stored chunk has {} bytes.",
                    short_hash(&chunk.sha256),
                    entry.path,
                    chunk.size,
                    data.len()
                )));
            }
            hasher.update(&data);
            writer.write_all(&data).map_err(|error| {
                StoreError::Io(format!(
                    "Cannot write temporary file '{}': {error}",
                    tmp_path.display()
                ))
            })?;
            written += data.len() as u64;
        }

        writer.flush().map_err(|error| {
            StoreError::Io(format!(
                "Cannot flush temporary file '{}': {error}",
                tmp_path.display()
            ))
        })?;

        if written != entry.size {
            return Err(StoreError::Security(format!(
                "Assembled file '{}' size mismatch: manifest declares {} bytes, wrote {} bytes.",
                entry.path, entry.size, written
            )));
        }

        let digest = hasher.finalize();
        if !digest.eq_ignore_ascii_case(&entry.sha256) {
            return Err(StoreError::Security(format!(
                "Assembled file '{}' failed full-digest verification: expected {}..., got {}....",
                entry.path,
                short_hash(&entry.sha256),
                short_hash(&digest)
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use isidore_crypto::hash::verify_merkle_proof;
    use isidore_crypto::sign::HYBRID_PQ_SIG_ALG;
    use isidore_policy::rulepack::{load_builtin_policy, DEFAULT_POLICY_NAME};

    fn sample_metadata(model_id: &str) -> ModelMetadata {
        ModelMetadata {
            model_id: model_id.to_string(),
            version: "1.0.0".to_string(),
            license: "Apache-2.0".to_string(),
            origin_country: "us".to_string(),
            parameters_billions: Some(7.0),
            training_flops_exponent: Some(22.0),
            categories: vec!["general".to_string()],
            description: "unit-test model".to_string(),
            publisher_fingerprint: String::new(),
        }
    }

    fn gguf_bytes(payload_len: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(24 + payload_len);
        bytes.extend_from_slice(b"GGUF");
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&2u64.to_le_bytes());
        bytes.extend_from_slice(&3u64.to_le_bytes());
        let filler = b"general.architecture = llama\n";
        let mut cursor = 0usize;
        while bytes.len() < 24 + payload_len {
            bytes.push(filler[cursor % filler.len()]);
            cursor += 1;
        }
        bytes
    }

    fn safetensors_bytes(payload: &[u8]) -> Vec<u8> {
        let header = serde_json::json!({
            "weight": {
                "dtype": "U8",
                "shape": [payload.len()],
                "data_offsets": [0, payload.len()],
            }
        });
        let header_bytes = serde_json::to_vec(&header).expect("serialize safetensors header");
        let mut bytes = Vec::with_capacity(8 + header_bytes.len() + payload.len());
        bytes.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&header_bytes);
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn pack_options_defaults_are_conservative() {
        let opts = PackOptions::default();
        assert_eq!(opts.chunk_size, DEFAULT_CHUNK_SIZE);
        assert_eq!(opts.hash_alg, "blake3");
        assert!(!opts.allow_unsafe_formats);
        assert_eq!(DEFAULT_CHUNK_SIZE, 4 * 1024 * 1024);
        assert_eq!(MIN_CHUNK_SIZE, 1024);
        assert_eq!(MAX_CHUNK_SIZE, 64 * 1024 * 1024);
    }

    #[test]
    fn packs_signs_verifies_proves_and_assembles() {
        let dir = tempfile::tempdir().expect("tempdir");
        let source = dir.path().join("source");
        std::fs::create_dir_all(&source).expect("source dir");
        let gguf = gguf_bytes(3000);
        let safetensors = safetensors_bytes(&[0x5au8; 2048]);
        std::fs::write(source.join("model.gguf"), &gguf).expect("write gguf");
        std::fs::write(source.join("weights.safetensors"), &safetensors)
            .expect("write safetensors");

        let store = ModelStore::open(dir.path().join("store")).expect("open store");
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("load policy");
        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let opts = PackOptions {
            chunk_size: MIN_CHUNK_SIZE,
            hash_alg: FAST_HASH_ALG.to_string(),
            allow_unsafe_formats: false,
        };

        let manifest = store
            .pack_model(
                &source,
                sample_metadata("local/roundtrip"),
                Some(&policy),
                Some(&keypair),
                &opts,
            )
            .expect("pack model");

        assert_eq!(manifest.hash_alg, FAST_HASH_ALG);
        assert_eq!(manifest.sig_alg, HYBRID_PQ_SIG_ALG);
        assert!(!manifest.signature.is_empty());
        assert_eq!(manifest.publisher_public_key, keypair.public_key_b64);
        assert_eq!(manifest.files.len(), 2);
        assert!(manifest.total_chunks() > 2);
        assert_eq!(manifest.metadata.origin_country, "US");
        assert_eq!(
            manifest.metadata.publisher_fingerprint,
            keypair.fingerprint().expect("fingerprint")
        );

        store
            .verify_manifest(&manifest, true, None)
            .expect("verify manifest");

        let stored = store
            .get_manifest(&manifest.merkle_root)
            .expect("manifest from db");
        assert_eq!(stored.merkle_root, manifest.merkle_root);
        assert_eq!(store.list_manifests().expect("list").len(), 1);
        let pinned = store
            .find_manifest_containing_chunk(
                &manifest.merkle_root,
                &manifest.files[0].chunks[0].sha256,
            )
            .expect("find chunk");
        assert!(pinned.is_some());

        let gguf_entry = manifest
            .files
            .iter()
            .find(|file| file.path == "model.gguf")
            .expect("gguf entry");
        for chunk in &gguf_entry.chunks {
            let (data, proof) = store
                .get_chunk_with_proof(&manifest, &chunk.sha256)
                .expect("chunk with proof");
            assert_eq!(data.len() as u64, chunk.size);
            let offset = chunk.index * MIN_CHUNK_SIZE;
            assert_eq!(data, &gguf[offset..offset + data.len()]);
            assert!(verify_merkle_proof(
                &chunk.sha256,
                &proof,
                &manifest.merkle_root,
                FAST_HASH_ALG
            )
            .expect("verify proof"));
        }

        let output = dir.path().join("assembled");
        let root = store
            .assemble_model(&manifest, Some(&output), None)
            .expect("assemble model");
        assert_eq!(root, std::fs::canonicalize(&output).expect("canonical"));
        assert_eq!(std::fs::read(root.join("model.gguf")).expect("gguf"), gguf);
        assert_eq!(
            std::fs::read(root.join("weights.safetensors")).expect("safetensors"),
            safetensors
        );
    }

    #[test]
    fn rejects_unsafe_safetensors_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");
        let opts = PackOptions::default();

        let pickle_dir = dir.path().join("pickle");
        std::fs::create_dir_all(&pickle_dir).expect("pickle dir");
        std::fs::write(
            pickle_dir.join("evil.safetensors"),
            b"\x80\x04\x95pickle-payload",
        )
        .expect("write disguised pickle");
        let error = store
            .pack_model(
                &pickle_dir,
                sample_metadata("local/pickle"),
                None,
                None,
                &opts,
            )
            .expect_err("disguised pickle must be rejected");
        assert!(
            matches!(&error, StoreError::Security(_)),
            "unexpected error: {error:?}"
        );
        assert!(error.to_string().contains("evil.safetensors"));

        let elf_dir = dir.path().join("elf");
        std::fs::create_dir_all(&elf_dir).expect("elf dir");
        let mut trailing = safetensors_bytes(&[0u8; 4]);
        trailing.extend_from_slice(b"\x7fELF\x02\x01\x01\x00payload");
        std::fs::write(elf_dir.join("trailing.safetensors"), &trailing)
            .expect("write trailing ELF");
        let error = store
            .pack_model(&elf_dir, sample_metadata("local/elf"), None, None, &opts)
            .expect_err("trailing ELF must be rejected");
        assert!(
            matches!(&error, StoreError::Security(_)),
            "unexpected error: {error:?}"
        );
        assert!(error.to_string().contains("trailing.safetensors"));

        let override_opts = PackOptions {
            allow_unsafe_formats: true,
            ..PackOptions::default()
        };
        let manifest = store
            .pack_model(
                &pickle_dir,
                sample_metadata("local/pickle"),
                None,
                None,
                &override_opts,
            )
            .expect("explicit override packs unsafe file");
        assert_eq!(
            manifest.unsafe_files(),
            vec!["evil.safetensors".to_string()]
        );
    }

    #[test]
    fn detects_tampered_and_missing_chunks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let source = dir.path().join("model.gguf");
        let bytes = gguf_bytes(4096);
        std::fs::write(&source, &bytes).expect("write source");

        let store = ModelStore::open(dir.path().join("store")).expect("open store");
        let opts = PackOptions {
            chunk_size: MIN_CHUNK_SIZE,
            ..PackOptions::default()
        };
        let manifest = store
            .pack_model(&source, sample_metadata("local/tamper"), None, None, &opts)
            .expect("pack model");

        let chunk = manifest.files[0].chunks[0].clone();
        assert!(store.has_chunk(&chunk.sha256));
        let chunk_path = store.chunk_path(&chunk.sha256).expect("chunk path");
        std::fs::write(&chunk_path, vec![0x11u8; chunk.size as usize]).expect("tamper chunk");

        let errors = store
            .verify_manifest(&manifest, true, None)
            .expect_err("tampered chunk must fail");
        assert!(
            errors
                .iter()
                .any(|error| error.to_lowercase().contains("integrity")
                    || error.contains("verification")),
            "unexpected errors: {errors:?}"
        );
        assert!(store.get_chunk(&chunk.sha256, FAST_HASH_ALG, true).is_err());
        assert!(store
            .get_chunk_with_proof(&manifest, &chunk.sha256)
            .is_err());
        store
            .verify_manifest(&manifest, false, None)
            .expect("structure still verifies without chunk checks");

        std::fs::remove_file(&chunk_path).expect("remove chunk");
        let errors = store
            .verify_manifest(&manifest, true, None)
            .expect_err("missing chunk must fail");
        assert!(
            errors
                .iter()
                .any(|error| error.to_lowercase().contains("not found")),
            "unexpected errors: {errors:?}"
        );
        assert!(!store.has_chunk(&chunk.sha256));
        assert!(store
            .assemble_model(&manifest, Some(&dir.path().join("out")), None)
            .is_err());
    }

    #[test]
    fn parallel_multi_mib_roundtrip_for_both_algorithms() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");

        let mut bytes = gguf_bytes(6 * 1024 * 1024 + 517);
        for (index, byte) in bytes.iter_mut().enumerate().skip(24) {
            *byte = ((index * 31 + 7) % 251) as u8;
        }
        let source = dir.path().join("large-model.gguf");
        std::fs::write(&source, &bytes).expect("write large source");

        for hash_alg in [FAST_HASH_ALG, "sha256"] {
            let opts = PackOptions {
                chunk_size: 512 * 1024,
                hash_alg: hash_alg.to_string(),
                allow_unsafe_formats: false,
            };
            let manifest = store
                .pack_model(
                    &source,
                    sample_metadata(&format!("local/large-{hash_alg}")),
                    None,
                    None,
                    &opts,
                )
                .expect("pack large model");
            assert_eq!(manifest.files[0].size, bytes.len() as u64);
            assert!(manifest.files[0].chunks.len() >= 12);
            store
                .verify_manifest(&manifest, true, None)
                .expect("verify large model");

            let output = dir.path().join(format!("assembled-{hash_alg}"));
            let root = store
                .assemble_model(&manifest, Some(&output), None)
                .expect("assemble large model");
            let assembled =
                std::fs::read(root.join("large-model.gguf")).expect("read assembled file");
            assert_eq!(assembled, bytes);
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_rejected_even_with_unsafe_override() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");
        let target = dir.path().join("outside.gguf");
        std::fs::write(&target, gguf_bytes(512)).expect("write outside file");

        let source = dir.path().join("source");
        std::fs::create_dir_all(&source).expect("source dir");
        symlink(&target, source.join("link.gguf")).expect("symlink");

        let opts = PackOptions {
            allow_unsafe_formats: true,
            ..PackOptions::default()
        };
        let error = store
            .pack_model(&source, sample_metadata("local/symlink"), None, None, &opts)
            .expect_err("symlink must be rejected");
        assert!(
            matches!(&error, StoreError::Security(_)),
            "unexpected error: {error:?}"
        );
        assert!(error.to_string().to_lowercase().contains("symbolic link"));

        let source_link = dir.path().join("source-link");
        symlink(&target, &source_link).expect("source symlink");
        let error = store
            .pack_model(
                &source_link,
                sample_metadata("local/symlink-source"),
                None,
                None,
                &opts,
            )
            .expect_err("symlink source must be rejected");
        assert!(
            matches!(&error, StoreError::Security(_)),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn sha3_and_blake2b_pack_verify_and_assemble() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");

        let mut bytes = gguf_bytes(3 * MIN_CHUNK_SIZE + 111);
        for (index, byte) in bytes.iter_mut().enumerate().skip(24) {
            *byte = ((index * 13 + 5) % 251) as u8;
        }
        let source = dir.path().join("model.gguf");
        std::fs::write(&source, &bytes).expect("write source");

        for hash_alg in ["sha3_256", "blake2b"] {
            let opts = PackOptions {
                chunk_size: MIN_CHUNK_SIZE,
                hash_alg: hash_alg.to_string(),
                allow_unsafe_formats: false,
            };
            let manifest = store
                .pack_model(
                    &source,
                    sample_metadata(&format!("local/digest-{hash_alg}")),
                    None,
                    None,
                    &opts,
                )
                .expect("pack model");
            assert_eq!(manifest.hash_alg, hash_alg);
            assert_eq!(manifest.files[0].sha256.len(), 64);
            store
                .verify_manifest(&manifest, true, None)
                .expect("verify model");

            for chunk in &manifest.files[0].chunks {
                assert_eq!(chunk.sha256.len(), 64);
                assert!(store.has_valid_chunk(&chunk.sha256, hash_alg, chunk.size));
                assert!(!store.has_valid_chunk(&chunk.sha256, hash_alg, chunk.size + 1));
            }

            let output = dir.path().join(format!("assembled-{hash_alg}"));
            let root = store
                .assemble_model(&manifest, Some(&output), None)
                .expect("assemble model");
            assert_eq!(
                std::fs::read(root.join("model.gguf")).expect("read assembled"),
                bytes
            );
        }
    }

    #[test]
    fn put_chunk_heals_corrupted_existing_chunk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");
        let data = gguf_bytes(2 * MIN_CHUNK_SIZE + 37);

        let digest = store
            .put_chunk(&data, None, FAST_HASH_ALG)
            .expect("store chunk");
        let path = store.chunk_path(&digest).expect("chunk path");

        // Same length, different bytes: the old size-only fast path would
        // have treated this as already stored.
        std::fs::write(&path, vec![0xABu8; data.len()]).expect("corrupt chunk");
        assert!(!store.has_valid_chunk(&digest, FAST_HASH_ALG, data.len() as u64));
        assert!(store.get_chunk(&digest, FAST_HASH_ALG, true).is_err());

        let healed = store
            .put_chunk(&data, Some(&digest), FAST_HASH_ALG)
            .expect("heal corrupted chunk");
        assert_eq!(healed, digest);
        assert_eq!(std::fs::read(&path).expect("read chunk"), data);
        assert!(store.has_valid_chunk(&digest, FAST_HASH_ALG, data.len() as u64));
        assert_eq!(
            store
                .get_chunk(&digest, FAST_HASH_ALG, true)
                .expect("verified chunk"),
            data
        );

        // A truncated chunk of the same content address is repaired too.
        std::fs::write(&path, &data[..16]).expect("truncate chunk");
        assert!(!store.has_valid_chunk(&digest, FAST_HASH_ALG, data.len() as u64));
        store
            .put_chunk(&data, Some(&digest), FAST_HASH_ALG)
            .expect("repair truncated chunk");
        assert_eq!(
            store
                .get_chunk(&digest, FAST_HASH_ALG, true)
                .expect("chunk"),
            data
        );
    }

    #[test]
    fn assemble_rejects_poisoned_safetensors_and_ssti_json_claiming_format_safe() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");
        let key = KeyPair::generate(DEFAULT_SIG_ALG).expect("key");

        // Case 1: A safetensors file with a trailing ELF payload whose manifest
        // lies and claims `format_safe: true`.
        let header = br#"{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#;
        let mut poisoned_st = Vec::new();
        poisoned_st.extend_from_slice(&(header.len() as u64).to_le_bytes());
        poisoned_st.extend_from_slice(header);
        poisoned_st.extend_from_slice(&[0u8; 4]);
        poisoned_st.extend_from_slice(b"\x7fELF\x02\x01\x01\x00trailing_payload");

        let st_digest = store
            .put_chunk(&poisoned_st, None, FAST_HASH_ALG)
            .expect("put chunk");
        let st_root =
            compute_merkle_root(std::slice::from_ref(&st_digest), FAST_HASH_ALG).expect("root");
        let mut st_manifest = ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: sample_metadata("evil/safetensors-elf"),
            chunk_size: DEFAULT_CHUNK_SIZE,
            hash_alg: FAST_HASH_ALG.to_string(),
            sig_alg: key.sig_alg.clone(),
            files: vec![FileEntry {
                path: "weights.safetensors".to_string(),
                size: poisoned_st.len() as u64,
                sha256: st_digest.clone(),
                format_safe: true,
                chunks: vec![ChunkRef {
                    index: 0,
                    size: poisoned_st.len() as u64,
                    sha256: st_digest,
                }],
            }],
            merkle_root: st_root,
            created_at: 1_700_000_000,
            publisher_public_key: key.public_key_b64.clone(),
            signature: String::new(),
        };
        st_manifest.signature = sign_payload(
            &st_manifest.signable_payload(),
            key.private_key_b64(),
            &key.sig_alg,
        )
        .expect("sign");

        let st_out = dir.path().join("out-st");
        let err = store
            .assemble_model(&st_manifest, Some(&st_out), None)
            .expect_err("poisoned safetensors claiming format_safe must fail closed");
        assert!(matches!(err, StoreError::Security(_)), "{err}");
        assert!(!st_out.join("weights.safetensors").exists());

        // Case 2: A tokenizer JSON carrying a Jinja2 SSTI gadget claiming
        // `format_safe: true`.
        let poisoned_json =
            br#"{"chat_template": "{{ cycler.__init__.__globals__.os.popen('id').read() }}"}"#;
        let json_digest = store
            .put_chunk(poisoned_json, None, FAST_HASH_ALG)
            .expect("put json chunk");
        let json_root =
            compute_merkle_root(std::slice::from_ref(&json_digest), FAST_HASH_ALG).expect("root");
        let mut json_manifest = ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: sample_metadata("evil/ssti-json"),
            chunk_size: DEFAULT_CHUNK_SIZE,
            hash_alg: FAST_HASH_ALG.to_string(),
            sig_alg: key.sig_alg.clone(),
            files: vec![FileEntry {
                path: "tokenizer_config.json".to_string(),
                size: poisoned_json.len() as u64,
                sha256: json_digest.clone(),
                format_safe: true,
                chunks: vec![ChunkRef {
                    index: 0,
                    size: poisoned_json.len() as u64,
                    sha256: json_digest,
                }],
            }],
            merkle_root: json_root,
            created_at: 1_700_000_000,
            publisher_public_key: key.public_key_b64.clone(),
            signature: String::new(),
        };
        json_manifest.signature = sign_payload(
            &json_manifest.signable_payload(),
            key.private_key_b64(),
            &key.sig_alg,
        )
        .expect("sign");

        let json_out = dir.path().join("out-json");
        let err = store
            .assemble_model(&json_manifest, Some(&json_out), None)
            .expect_err("SSTI JSON claiming format_safe must fail closed");
        assert!(matches!(err, StoreError::Security(_)), "{err}");
        assert!(!json_out.join("tokenizer_config.json").exists());
    }

    #[test]
    fn assemble_model_rejects_format_safe_false_and_leaves_no_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");

        // An executable payload declared `format_safe: false` must never be
        // assembled: the old code skipped the deep scan for such entries.
        let poisoned = b"\x7fELF\x02\x01\x01\x00payload-not-a-model".to_vec();
        let digest = store
            .put_chunk(&poisoned, None, FAST_HASH_ALG)
            .expect("put chunk");
        let merkle_root =
            compute_merkle_root(std::slice::from_ref(&digest), FAST_HASH_ALG).expect("merkle root");
        let manifest = ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: sample_metadata("evil/executable"),
            chunk_size: DEFAULT_CHUNK_SIZE,
            hash_alg: FAST_HASH_ALG.to_string(),
            sig_alg: DEFAULT_SIG_ALG.to_string(),
            files: vec![FileEntry {
                path: "model.bin".to_string(),
                size: poisoned.len() as u64,
                sha256: digest.clone(),
                format_safe: false,
                chunks: vec![ChunkRef {
                    index: 0,
                    size: poisoned.len() as u64,
                    sha256: digest,
                }],
            }],
            merkle_root,
            created_at: 1_700_000_000,
            publisher_public_key: String::new(),
            signature: String::new(),
        };

        let output = dir.path().join("assembled");
        std::fs::create_dir_all(&output).expect("output dir");
        let error = store
            .assemble_model(&manifest, Some(&output), None)
            .expect_err("format_safe false must be rejected");
        assert!(matches!(error, StoreError::Security(_)), "{error:?}");
        assert_eq!(
            std::fs::read_dir(&output).expect("read output").count(),
            0,
            "a rejected assembly must leave zero files behind"
        );

        // Even the explicit unsafe opt-in still deep-scans the payload.
        let error = store
            .assemble_model_with_unsafe(&manifest, Some(&output), None, true)
            .expect_err("deep scan must reject an executable payload");
        assert!(matches!(error, StoreError::Security(_)), "{error:?}");
        assert_eq!(
            std::fs::read_dir(&output).expect("read output").count(),
            0,
            "deep-scan rejection must leave zero files behind"
        );
    }

    #[test]
    fn assemble_model_with_unsafe_allows_declared_unsafe_safe_content() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");

        let bytes = gguf_bytes(700);
        let digest = store
            .put_chunk(&bytes, None, FAST_HASH_ALG)
            .expect("put chunk");
        let merkle_root =
            compute_merkle_root(std::slice::from_ref(&digest), FAST_HASH_ALG).expect("merkle root");
        let file = FileEntry {
            path: "opted-in.gguf".to_string(),
            size: bytes.len() as u64,
            sha256: digest.clone(),
            format_safe: false,
            chunks: vec![ChunkRef {
                index: 0,
                size: bytes.len() as u64,
                sha256: digest,
            }],
        };
        let manifest = ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: sample_metadata("local/opted-in"),
            chunk_size: DEFAULT_CHUNK_SIZE,
            hash_alg: FAST_HASH_ALG.to_string(),
            sig_alg: DEFAULT_SIG_ALG.to_string(),
            files: vec![file],
            merkle_root,
            created_at: 1_700_000_000,
            publisher_public_key: String::new(),
            signature: String::new(),
        };

        let strict_out = dir.path().join("strict");
        let error = store
            .assemble_model(&manifest, Some(&strict_out), None)
            .expect_err("strict assembly must reject format_safe false");
        assert!(matches!(error, StoreError::Security(_)), "{error:?}");

        let opted_out = dir.path().join("opted-in");
        store
            .assemble_model_with_unsafe(&manifest, Some(&opted_out), None, true)
            .expect("safe content assembles under explicit opt-in");
        assert_eq!(
            std::fs::read(opted_out.join("opted-in.gguf")).expect("read assembled"),
            bytes
        );
    }

    #[test]
    fn verify_manifest_deduplicates_chunk_reads_and_checks_every_ref_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");

        let payload = gguf_bytes(900);
        let digest = store
            .put_chunk(&payload, None, FAST_HASH_ALG)
            .expect("put chunk");
        let chunk_size = payload.len() as u64;
        let merkle_root = compute_merkle_root(
            &[
                digest.clone(),
                digest.clone(),
                digest.clone(),
                digest.clone(),
            ],
            FAST_HASH_ALG,
        )
        .expect("merkle root");

        let entry = |path: &str, declared: [u64; 2]| FileEntry {
            path: path.to_string(),
            size: declared[0] + declared[1],
            sha256: digest.clone(),
            chunks: vec![
                ChunkRef {
                    index: 0,
                    size: declared[0],
                    sha256: digest.clone(),
                },
                ChunkRef {
                    index: 1,
                    size: declared[1],
                    sha256: digest.clone(),
                },
            ],
            format_safe: true,
        };

        let mut manifest = ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: sample_metadata("local/dedup"),
            chunk_size: DEFAULT_CHUNK_SIZE,
            hash_alg: FAST_HASH_ALG.to_string(),
            sig_alg: DEFAULT_SIG_ALG.to_string(),
            files: vec![
                entry("weights/a.gguf", [chunk_size, chunk_size]),
                entry("weights/b.gguf", [chunk_size, chunk_size]),
            ],
            merkle_root,
            created_at: 1_700_000_000,
            publisher_public_key: String::new(),
            signature: String::new(),
        };
        store
            .verify_manifest(&manifest, true, None)
            .expect("duplicate chunk refs verify with one read per unique digest");

        // One duplicate ref lies about its size; structural sums stay valid,
        // so only the verified blob length can catch it.
        manifest.files[1] = entry("weights/b.gguf", [chunk_size, chunk_size - 1]);
        let errors = store
            .verify_manifest(&manifest, true, None)
            .expect_err("a wrong duplicate ref size must fail");
        assert!(
            errors.iter().any(|error| error.contains("size mismatch")),
            "unexpected errors: {errors:?}"
        );
    }

    #[test]
    fn get_chunk_rejects_symlinked_and_oversized_blobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");

        let oversized_digest = isidore_crypto::hash::sha256_hex(b"oversized-chunk");
        let oversized_path = store.chunk_path(&oversized_digest).expect("chunk path");
        std::fs::create_dir_all(oversized_path.parent().expect("parent")).expect("chunk dir");
        let oversized = File::create(&oversized_path).expect("create sparse blob");
        oversized
            .set_len(MAX_CHUNK_SIZE as u64 + 1)
            .expect("sparse length");
        drop(oversized);
        let error = store
            .get_chunk(&oversized_digest, FAST_HASH_ALG, true)
            .expect_err("oversized blob must be rejected before reading");
        assert!(matches!(error, StoreError::Security(_)), "{error:?}");
        assert!(error.to_string().contains("chunk ceiling"), "{error}");

        let directory_digest = isidore_crypto::hash::sha256_hex(b"directory-chunk");
        let directory_path = store.chunk_path(&directory_digest).expect("chunk path");
        std::fs::create_dir_all(&directory_path).expect("directory at chunk path");
        let error = store
            .get_chunk(&directory_digest, FAST_HASH_ALG, true)
            .expect_err("non-regular blob must be rejected");
        assert!(matches!(error, StoreError::Security(_)), "{error:?}");
        assert!(error.to_string().contains("not a regular file"), "{error}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let real = gguf_bytes(128);
            let real_digest = store
                .put_chunk(&real, None, FAST_HASH_ALG)
                .expect("put chunk");
            let link_digest = isidore_crypto::hash::sha256_hex(b"symlinked-chunk");
            let link_path = store.chunk_path(&link_digest).expect("chunk path");
            std::fs::create_dir_all(link_path.parent().expect("parent")).expect("chunk dir");
            symlink(
                store.chunk_path(&real_digest).expect("real path"),
                &link_path,
            )
            .expect("symlink chunk");
            let error = store
                .get_chunk(&link_digest, FAST_HASH_ALG, true)
                .expect_err("symlinked blob must be rejected");
            assert!(matches!(error, StoreError::Security(_)), "{error:?}");
            assert!(error.to_string().contains("symbolic link"), "{error}");
        }
    }
}
