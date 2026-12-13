#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Encrypted-at-rest vault (v3).
//!
//! Replaces the v2 layout that wrote `vault_master.key` in plaintext beside the
//! ciphertext. A passphrase-derived vault stores only a random Argon2id salt,
//! the KDF parameters, and an AEAD key-check tag in `vault_meta.json`. The
//! 32-byte master key lives in RAM and is zeroized on drop; it is never written
//! to disk.
//!
//! Every record is `AES-256-GCM` with a fresh 96-bit `OsRng` nonce and an AAD
//! binding of `isidore:vault:v3:<kind>:<record_id>`, written atomically.

use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CryptoError;

const META_FILE_NAME: &str = "vault_meta.json";
const RECORDS_DIR_NAME: &str = "records";

const META_SCHEMA_VERSION: u32 = 3;
const RECORD_SCHEMA_VERSION: u32 = 3;

/// Hard caps enforced from metadata before any vault file is buffered in RAM.
const MAX_META_FILE_BYTES: u64 = 64 * 1024;
const MAX_VAULT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Bounded wait for a concurrent first opener that has created
/// `vault_meta.json` but has not finished writing it yet.
const META_RACE_RETRIES: u32 = 200;
const META_RACE_RETRY_DELAY_MS: u64 = 5;

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// Hard resource bounds on Argon2id parameters (KiB, passes, lanes).
const MIN_M_COST: u32 = 8;
const MAX_M_COST: u32 = 1_048_576;
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 32;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 16;

/// Strong Argon2id baseline required of the [`EncryptedVault::open_with_passphrase`] defaults.
const STRONG_M_COST: u32 = 65_536;
const STRONG_T_COST: u32 = 3;

/// Default Argon2id parameters, used when the caller does not override them.
const DEFAULT_M_COST: u32 = STRONG_M_COST;
const DEFAULT_T_COST: u32 = STRONG_T_COST;
const DEFAULT_P_COST: u32 = 1;

const _: () = assert!(
    DEFAULT_M_COST >= STRONG_M_COST
        && DEFAULT_T_COST >= STRONG_T_COST
        && DEFAULT_M_COST >= MIN_M_COST
        && DEFAULT_M_COST <= MAX_M_COST
        && DEFAULT_T_COST >= MIN_T_COST
        && DEFAULT_T_COST <= MAX_T_COST
        && DEFAULT_P_COST >= MIN_P_COST
        && DEFAULT_P_COST <= MAX_P_COST
);

const KEYCHECK_PLAINTEXT: &[u8] = b"isidore vault v3 key check";

/// An authenticated, at-rest encrypted vault rooted at a directory.
///
/// Holds the records directory and the RAM-only master key. Dropping the vault
/// zeroizes the key; the key is never serialized.
pub struct EncryptedVault {
    root: PathBuf,
    records_dir: PathBuf,
    master_key: Zeroizing<[u8; KEY_LEN]>,
}

impl Drop for EncryptedVault {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl ZeroizeOnDrop for EncryptedVault {}

impl fmt::Debug for EncryptedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedVault")
            .field("root", &self.root)
            .field("records_dir", &self.records_dir)
            .field("master_key", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct VaultMeta {
    version: u32,
    kdf: KdfMeta,
    key_check_nonce_b64: String,
    key_check_tag_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct KdfMeta {
    algorithm: String,
    salt_b64: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct RecordEnvelope {
    version: u32,
    record_id: String,
    kind: String,
    created_at: u64,
    nonce_b64: String,
    ciphertext_b64: String,
}

impl EncryptedVault {
    /// Open (or create) a vault whose master key is derived from `passphrase`
    /// using the default Argon2id parameters.
    pub fn open_with_passphrase(
        root: impl AsRef<Path>,
        passphrase: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::open_with_passphrase_params(
            root,
            passphrase,
            DEFAULT_M_COST,
            DEFAULT_T_COST,
            DEFAULT_P_COST,
        )
    }

    /// Open (or create) a passphrase vault with explicit Argon2id parameters.
    ///
    /// Only the salt, the KDF parameters and the AEAD key-check tag are stored.
    /// On reopen the derived key is checked against the tag, so a wrong
    /// passphrase fails closed before any record is touched.
    pub fn open_with_passphrase_params(
        root: impl AsRef<Path>,
        passphrase: &[u8],
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<Self, CryptoError> {
        let root = root.as_ref().to_path_buf();
        let records_dir = ensure_vault_dirs(&root)?;
        let meta_path = root.join(META_FILE_NAME);

        match std::fs::symlink_metadata(&meta_path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(CryptoError::Vault(format!(
                        "vault metadata rejected: {meta_path:?} is a symlink"
                    )));
                }
                if !metadata.file_type().is_file() {
                    return Err(CryptoError::Vault(format!(
                        "vault metadata rejected: {meta_path:?} is not a regular file"
                    )));
                }
                let meta = read_meta_settled(&meta_path)?;
                Self::unlock(root, records_dir, meta, passphrase)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::create_vault_meta(
                root,
                records_dir,
                &meta_path,
                passphrase,
                m_cost,
                t_cost,
                p_cost,
            ),
            Err(error) => Err(CryptoError::Vault(format!(
                "failed to inspect vault metadata {meta_path:?}: {error}"
            ))),
        }
    }

    fn create_vault_meta(
        root: PathBuf,
        records_dir: PathBuf,
        meta_path: &Path,
        passphrase: &[u8],
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<Self, CryptoError> {
        validate_kdf_params(m_cost, t_cost, p_cost)?;
        let salt = random_bytes::<SALT_LEN>();
        let key = derive_key(passphrase, &salt, m_cost, t_cost, p_cost)?;
        let (nonce, tag) = make_keycheck(&key, m_cost, t_cost, p_cost)?;
        let meta = VaultMeta {
            version: META_SCHEMA_VERSION,
            kdf: KdfMeta {
                algorithm: "argon2id".to_string(),
                salt_b64: STANDARD.encode(salt),
                m_cost,
                t_cost,
                p_cost,
            },
            key_check_nonce_b64: STANDARD.encode(nonce),
            key_check_tag_b64: STANDARD.encode(tag),
        };
        let json = serde_json::to_vec_pretty(&meta)
            .map_err(|e| CryptoError::Vault(format!("failed to serialize vault metadata: {e}")))?;
        match create_new_meta(meta_path, &json) {
            Ok(()) => Ok(Self {
                root,
                records_dir,
                master_key: key,
            }),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                // Another opener won the race. Adopt the salt it wrote and run
                // the normal reopen key-check instead of replacing its metadata.
                let meta = read_meta_settled(meta_path)?;
                Self::unlock(root, records_dir, meta, passphrase)
            }
            Err(error) => Err(CryptoError::Vault(format!(
                "failed to create vault metadata {meta_path:?}: {error}"
            ))),
        }
    }

    fn unlock(
        root: PathBuf,
        records_dir: PathBuf,
        meta: VaultMeta,
        passphrase: &[u8],
    ) -> Result<Self, CryptoError> {
        if meta.version != META_SCHEMA_VERSION {
            return Err(CryptoError::Vault(format!(
                "unsupported vault metadata version {}",
                meta.version
            )));
        }
        if meta.kdf.algorithm != "argon2id" {
            return Err(CryptoError::Vault(format!(
                "unsupported vault KDF '{}'",
                meta.kdf.algorithm
            )));
        }
        let salt = b64_decode("kdf.salt_b64", &meta.kdf.salt_b64)?;
        if salt.len() != SALT_LEN {
            return Err(CryptoError::Vault(
                "vault metadata salt has the wrong length".to_string(),
            ));
        }
        validate_kdf_params(meta.kdf.m_cost, meta.kdf.t_cost, meta.kdf.p_cost)?;
        let key = derive_key(
            passphrase,
            &salt,
            meta.kdf.m_cost,
            meta.kdf.t_cost,
            meta.kdf.p_cost,
        )?;
        verify_keycheck(&key, &meta)?;
        Ok(Self {
            root,
            records_dir,
            master_key: key,
        })
    }

    /// Open (or create) a vault backed by an externally supplied 32-byte key
    /// (for example one injected from the OS keyring or the environment).
    ///
    /// Nothing key-related is persisted: only the records directory is ensured.
    pub fn open_with_key(
        root: impl AsRef<Path>,
        master_key: [u8; KEY_LEN],
    ) -> Result<Self, CryptoError> {
        let root = root.as_ref().to_path_buf();
        let records_dir = ensure_vault_dirs(&root)?;
        Ok(Self {
            root,
            records_dir,
            master_key: Zeroizing::new(master_key),
        })
    }

    /// Encrypt and atomically store a record, returning its record id.
    ///
    /// `record_id` must match `[a-zA-Z0-9_-]{1,64}` so it can never escape the
    /// records directory; when omitted a random `vrec_<24 hex>` id is used.
    pub fn put_record(
        &self,
        kind: &str,
        plaintext: &[u8],
        record_id: Option<&str>,
    ) -> Result<String, CryptoError> {
        validate_kind(kind)?;
        let rid = match record_id {
            Some(id) => {
                validate_record_id(id)?;
                id.to_string()
            }
            None => format!("vrec_{}", hex::encode(random_bytes::<12>())),
        };

        let cipher = self.cipher()?;
        let nonce_bytes = random_bytes::<NONCE_LEN>();
        let aad = record_aad(kind, &rid);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| {
                CryptoError::Encryption(format!("failed to encrypt record '{rid}': {e}"))
            })?;

        let envelope = RecordEnvelope {
            version: RECORD_SCHEMA_VERSION,
            record_id: rid.clone(),
            kind: kind.to_string(),
            created_at: now_unix(),
            nonce_b64: STANDARD.encode(nonce_bytes),
            ciphertext_b64: STANDARD.encode(ciphertext),
        };
        let json = serde_json::to_vec(&envelope)
            .map_err(|e| CryptoError::Vault(format!("failed to serialize record '{rid}': {e}")))?;
        atomic_write(&self.record_path(&rid), &json)?;
        Ok(rid)
    }

    /// Authenticate and decrypt a record, failing closed on any mismatch.
    pub fn get_record(&self, record_id: &str) -> Result<(String, Vec<u8>), CryptoError> {
        validate_record_id(record_id)?;
        let path = self.record_path(record_id);
        let raw = match read_capped_file(&path, MAX_VAULT_FILE_BYTES, "vault record") {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CryptoError::Vault(format!(
                    "vault record '{record_id}' not found"
                )));
            }
            Err(e) => {
                return Err(CryptoError::Vault(format!(
                    "failed to read vault record '{record_id}': {e}"
                )));
            }
        };

        let envelope: RecordEnvelope = serde_json::from_slice(&raw).map_err(|e| {
            CryptoError::Vault(format!(
                "vault record '{record_id}' envelope is corrupt: {e}"
            ))
        })?;
        if envelope.version != RECORD_SCHEMA_VERSION {
            return Err(CryptoError::Vault(format!(
                "vault record '{record_id}' has unsupported version {}",
                envelope.version
            )));
        }
        if envelope.record_id != record_id {
            return Err(CryptoError::Vault(format!(
                "vault record '{record_id}' id does not match its envelope"
            )));
        }

        let nonce_bytes = b64_decode("nonce_b64", &envelope.nonce_b64)?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(CryptoError::Vault(format!(
                "vault record '{record_id}' nonce is malformed"
            )));
        }
        let ciphertext = b64_decode("ciphertext_b64", &envelope.ciphertext_b64)?;
        let cipher = self.cipher()?;
        let aad = record_aad(&envelope.kind, record_id);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                CryptoError::Encryption(format!(
                    "vault record '{record_id}' failed AES-256-GCM authentication"
                ))
            })?;
        Ok((envelope.kind, plaintext))
    }

    /// Delete a record. Returns `false` when it was already absent.
    pub fn delete_record(&self, record_id: &str) -> Result<bool, CryptoError> {
        validate_record_id(record_id)?;
        match std::fs::remove_file(self.record_path(record_id)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(CryptoError::Vault(format!(
                "failed to delete vault record '{record_id}': {e}"
            ))),
        }
    }

    /// Sorted list of stored record ids.
    pub fn list_record_ids(&self) -> Result<Vec<String>, CryptoError> {
        let entries = match std::fs::read_dir(&self.records_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(CryptoError::Vault(format!(
                    "failed to list vault records: {e}"
                )));
            }
        };

        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry
                .map_err(|e| CryptoError::Vault(format!("failed to read vault entry: {e}")))?;
            let file_type = entry
                .file_type()
                .map_err(|e| CryptoError::Vault(format!("failed to stat vault entry: {e}")))?;
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(rid) = name.strip_suffix(".enc.json") else {
                continue;
            };
            if validate_record_id(rid).is_ok() {
                ids.push(rid.to_string());
            }
        }
        ids.sort();
        Ok(ids)
    }

    fn cipher(&self) -> Result<Aes256Gcm, CryptoError> {
        Aes256Gcm::new_from_slice(&self.master_key[..])
            .map_err(|e| CryptoError::Encryption(format!("invalid vault key length: {e}")))
    }

    fn record_path(&self, record_id: &str) -> PathBuf {
        self.records_dir.join(format!("{record_id}.enc.json"))
    }
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::Vault(format!("invalid Argon2id parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase, salt, &mut key[..])
        .map_err(|e| CryptoError::Vault(format!("Argon2id key derivation failed: {e}")))?;
    Ok(key)
}

fn keycheck_aad(m_cost: u32, t_cost: u32, p_cost: u32) -> Vec<u8> {
    format!("isidore:vault:v3:keycheck:m_cost={m_cost}:t_cost={t_cost}:p_cost={p_cost}")
        .into_bytes()
}

fn make_keycheck(
    key: &[u8; KEY_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(&key[..])
        .map_err(|e| CryptoError::Encryption(format!("invalid vault key length: {e}")))?;
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let aad = keycheck_aad(m_cost, t_cost, p_cost);
    let tag = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: KEYCHECK_PLAINTEXT,
                aad: &aad,
            },
        )
        .map_err(|e| CryptoError::Encryption(format!("failed to build key-check tag: {e}")))?;
    Ok((nonce_bytes.to_vec(), tag))
}

fn verify_keycheck(key: &[u8; KEY_LEN], meta: &VaultMeta) -> Result<(), CryptoError> {
    let nonce_bytes = b64_decode("key_check_nonce_b64", &meta.key_check_nonce_b64)?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(CryptoError::Vault(
            "vault metadata key-check nonce is malformed".to_string(),
        ));
    }
    let tag = b64_decode("key_check_tag_b64", &meta.key_check_tag_b64)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..])
        .map_err(|e| CryptoError::Encryption(format!("invalid vault key length: {e}")))?;
    let aad = keycheck_aad(meta.kdf.m_cost, meta.kdf.t_cost, meta.kdf.p_cost);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &tag,
                aad: &aad,
            },
        )
        .map_err(|_| {
            CryptoError::Vault(
                "vault passphrase rejected: key-check authentication failed".to_string(),
            )
        })?;
    if !bool::from(plaintext.as_slice().ct_eq(KEYCHECK_PLAINTEXT)) {
        return Err(CryptoError::Vault(
            "vault passphrase rejected: key-check mismatch".to_string(),
        ));
    }
    Ok(())
}

fn record_aad(kind: &str, record_id: &str) -> String {
    format!("isidore:vault:v3:{kind}:{record_id}")
}

fn validate_record_id(record_id: &str) -> Result<(), CryptoError> {
    let valid = !record_id.is_empty()
        && record_id.len() <= 64
        && record_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(CryptoError::Vault(format!(
            "invalid record id '{record_id}': must match [a-zA-Z0-9_-]{{1,64}}"
        )))
    }
}

fn validate_kind(kind: &str) -> Result<(), CryptoError> {
    let valid = !kind.is_empty()
        && kind.len() <= 64
        && kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(CryptoError::Vault(format!(
            "invalid record kind '{kind}': must match [a-zA-Z0-9_-]{{1,64}}"
        )))
    }
}

fn validate_kdf_params(m_cost: u32, t_cost: u32, p_cost: u32) -> Result<(), CryptoError> {
    if !(MIN_M_COST..=MAX_M_COST).contains(&m_cost) {
        return Err(CryptoError::Vault(format!(
            "vault KDF m_cost {m_cost} is outside {MIN_M_COST}..={MAX_M_COST} KiB"
        )));
    }
    if !(MIN_T_COST..=MAX_T_COST).contains(&t_cost) {
        return Err(CryptoError::Vault(format!(
            "vault KDF t_cost {t_cost} is outside {MIN_T_COST}..={MAX_T_COST} passes"
        )));
    }
    if !(MIN_P_COST..=MAX_P_COST).contains(&p_cost) {
        return Err(CryptoError::Vault(format!(
            "vault KDF p_cost {p_cost} is outside {MIN_P_COST}..={MAX_P_COST} lanes"
        )));
    }
    Ok(())
}

fn ensure_vault_dirs(root: &Path) -> Result<PathBuf, CryptoError> {
    create_private_dir(root)?;
    let records_dir = root.join(RECORDS_DIR_NAME);
    create_private_dir(&records_dir)?;
    Ok(records_dir)
}

/// Create a vault directory owner-only from the start (no chmod window).
fn create_private_dir(dir: &Path) -> Result<(), CryptoError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| CryptoError::Vault(format!("failed to create vault directory {dir:?}: {e}")))
}

/// Read metadata that a concurrent first opener may still be writing.
///
/// Reads that already failed on a hard boundary (symlink, wrong file type, or
/// the size cap) are returned at once; only a missing or not-yet-complete file
/// is retried for a bounded time.
fn read_meta_settled(path: &Path) -> Result<VaultMeta, CryptoError> {
    let mut last_error = None;
    for _ in 0..META_RACE_RETRIES {
        match read_capped_file(path, MAX_META_FILE_BYTES, "vault metadata") {
            Ok(raw) => match serde_json::from_slice(&raw) {
                Ok(meta) => return Ok(meta),
                Err(error) => {
                    last_error = Some(CryptoError::Vault(format!(
                        "vault metadata is corrupt: {error}"
                    )));
                }
            },
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::InvalidData
                        | std::io::ErrorKind::InvalidInput
                        | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                return Err(CryptoError::Vault(format!(
                    "failed to read vault metadata: {error}"
                )));
            }
            Err(error) => {
                last_error = Some(CryptoError::Vault(format!(
                    "failed to read vault metadata: {error}"
                )));
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(META_RACE_RETRY_DELAY_MS));
    }
    Err(last_error.unwrap_or_else(|| {
        CryptoError::Vault("vault metadata vanished during concurrent creation".to_string())
    }))
}

/// Create `vault_meta.json` exclusively so concurrent first opens cannot
/// overwrite each other's salt. Returns `AlreadyExists` to the loser.
fn create_new_meta(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(data).and_then(|()| file.sync_data()) {
        drop(file);
        drop(std::fs::remove_file(path));
        return Err(error);
    }
    Ok(())
}

/// Read a regular vault file after rejecting symlinks and enforcing a hard
/// size cap, then read through a bounded handle in case it grows mid-read.
fn read_capped_file(path: &Path, max_bytes: u64, what: &str) -> std::io::Result<Vec<u8>> {
    let pre = std::fs::symlink_metadata(path)?;
    if pre.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{what} rejected: '{}' is a symlink", path.display()),
        ));
    }
    if !pre.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{what} rejected: '{}' is not a regular file",
                path.display()
            ),
        ));
    }
    if pre.len() > max_bytes {
        return Err(file_too_large(what, path, max_bytes));
    }
    let file = std::fs::File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{what} rejected: '{}' is not a regular file",
                path.display()
            ),
        ));
    }
    if opened.len() > max_bytes {
        return Err(file_too_large(what, path, max_bytes));
    }
    let mut raw = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > max_bytes {
        return Err(file_too_large(what, path, max_bytes));
    }
    Ok(raw)
}

fn file_too_large(what: &str, path: &Path, max_bytes: u64) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "{what} rejected: '{}' exceeds the {max_bytes}-byte cap",
            path.display()
        ),
    )
}

fn b64_decode(field: &str, value: &str) -> Result<Vec<u8>, CryptoError> {
    STANDARD
        .decode(value)
        .map_err(|e| CryptoError::Vault(format!("invalid base64 in {field}: {e}")))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), CryptoError> {
    let parent = path.parent().ok_or_else(|| {
        CryptoError::Vault("vault target path has no parent directory".to_string())
    })?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CryptoError::Vault("vault target path has no file name".to_string()))?;
    let tmp = parent.join(format!(
        ".{file_name}.{}.tmp",
        hex::encode(random_bytes::<8>())
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| {
        CryptoError::Vault(format!(
            "failed to create temporary vault file {tmp:?}: {e}"
        ))
    })?;
    let written = file.write_all(data);
    let synced = written.and_then(|()| file.sync_data());
    drop(file);
    synced.map_err(|e| {
        drop(std::fs::remove_file(&tmp));
        CryptoError::Vault(format!("failed to write temporary vault file {tmp:?}: {e}"))
    })?;
    restrict_permissions(&tmp)?;
    std::fs::rename(&tmp, path).map_err(|e| {
        drop(std::fs::remove_file(&tmp));
        CryptoError::Vault(format!(
            "failed to atomically rename vault file into {path:?}: {e}"
        ))
    })
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<(), CryptoError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| CryptoError::Vault(format!("failed to restrict permissions on {path:?}: {e}")))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<(), CryptoError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const FAST_M: u32 = 64;
    const FAST_T: u32 = 1;
    const FAST_P: u32 = 1;

    fn open_fast(root: &Path, passphrase: &[u8]) -> EncryptedVault {
        EncryptedVault::open_with_passphrase_params(root, passphrase, FAST_M, FAST_T, FAST_P)
            .expect("vault should open")
    }

    fn all_files(root: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("read_dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && needle.len() <= haystack.len()
            && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn never_writes_the_master_key_to_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"correct horse battery staple");
        let rid = vault
            .put_record("trace", b"the launch code is 0000", None)
            .expect("put");

        let key = vault.master_key.to_vec();
        assert_eq!(key.len(), KEY_LEN);

        assert!(
            !dir.path().join("vault_master.key").exists(),
            "v3 must not write a plaintext key file"
        );
        for file in all_files(dir.path()) {
            let bytes = fs::read(&file).expect("read file");
            assert!(
                !contains_subslice(&bytes, &key),
                "master key leaked into {file:?}"
            );
            if let Ok(text) = std::str::from_utf8(&bytes) {
                assert!(
                    !text.contains("vault_master"),
                    "no vault_master reference expected in {file:?}"
                );
            }
        }
        assert_eq!(
            vault.get_record(&rid).expect("get").1,
            b"the launch code is 0000"
        );
    }

    #[test]
    fn metadata_stores_only_salt_params_and_keycheck() {
        let dir = tempfile::tempdir().expect("tempdir");
        open_fast(dir.path(), b"pw");
        let meta_path = dir.path().join(META_FILE_NAME);
        let meta: VaultMeta =
            serde_json::from_slice(&fs::read(&meta_path).expect("meta read")).expect("meta parse");
        assert_eq!(meta.version, META_SCHEMA_VERSION);
        assert_eq!(meta.kdf.algorithm, "argon2id");
        assert_eq!(meta.kdf.m_cost, FAST_M);
        assert_eq!(meta.kdf.t_cost, FAST_T);
        assert_eq!(meta.kdf.p_cost, FAST_P);
        assert_eq!(
            STANDARD.decode(meta.kdf.salt_b64).expect("salt b64").len(),
            SALT_LEN
        );
        let raw = fs::read_to_string(&meta_path).expect("meta text");
        assert!(
            !raw.contains("master_key"),
            "metadata must not hold the key"
        );
        assert!(!raw.contains("private"), "metadata must not hold secrets");
    }

    #[test]
    fn passphrase_round_trip_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rid = {
            let vault = open_fast(dir.path(), b"hunter2-hunter2");
            vault
                .put_record("message", b"top secret payload", None)
                .expect("put")
        };
        let reopened = open_fast(dir.path(), b"hunter2-hunter2");
        let (kind, plaintext) = reopened.get_record(&rid).expect("get after reopen");
        assert_eq!(kind, "message");
        assert_eq!(plaintext, b"top secret payload");
        assert_eq!(reopened.list_record_ids().expect("list"), vec![rid]);
    }

    #[test]
    fn explicit_record_id_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"pw");
        let rid = vault
            .put_record("file", b"\x00\x01\x02", Some("rec_known-1"))
            .expect("put");
        assert_eq!(rid, "rec_known-1");
        assert_eq!(
            vault.get_record("rec_known-1").expect("get").1,
            b"\x00\x01\x02"
        );
    }

    #[test]
    fn wrong_passphrase_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"the-right-one");
        vault
            .put_record("message", b"classified", Some("rec-1"))
            .expect("put");

        let err = EncryptedVault::open_with_passphrase_params(
            dir.path(),
            b"the-wrong-one",
            FAST_M,
            FAST_T,
            FAST_P,
        );
        assert!(
            matches!(err, Err(CryptoError::Vault(_))),
            "wrong passphrase must fail closed"
        );
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"pw");
        let rid = vault
            .put_record("trace", b"integrity matters", Some("rec-tamper"))
            .expect("put");

        let path = dir
            .path()
            .join(RECORDS_DIR_NAME)
            .join(format!("{rid}.enc.json"));
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("read")).expect("parse");
        let ct_b64 = envelope["ciphertext_b64"]
            .as_str()
            .expect("ciphertext field")
            .to_string();
        let mut ciphertext = STANDARD.decode(ct_b64).expect("decode");
        ciphertext[0] ^= 0x01;
        envelope["ciphertext_b64"] = serde_json::Value::String(STANDARD.encode(ciphertext));
        fs::write(&path, serde_json::to_vec(&envelope).expect("reserialize")).expect("write");

        let err = vault.get_record(&rid).expect_err("tamper must fail");
        assert!(matches!(err, CryptoError::Encryption(_)));
    }

    #[test]
    fn path_traversal_record_ids_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"pw");

        for bad in ["../escape", "a/b", "..", "", "has space", ".hidden"] {
            assert!(
                vault.put_record("trace", b"x", Some(bad)).is_err(),
                "put_record accepted {bad:?}"
            );
            assert!(
                vault.get_record(bad).is_err(),
                "get_record accepted {bad:?}"
            );
            assert!(
                vault.delete_record(bad).is_err(),
                "delete_record accepted {bad:?}"
            );
        }

        let long = "x".repeat(65);
        assert!(
            vault.put_record("trace", b"x", Some(&long)).is_err(),
            "put_record accepted a 65-char id"
        );
        assert!(vault.list_record_ids().expect("list").is_empty());
    }

    #[test]
    fn key_mode_round_trip_and_isolation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = [7u8; KEY_LEN];
        let rid = {
            let vault = EncryptedVault::open_with_key(dir.path(), key).expect("open");
            vault
                .put_record("file", b"\x00\x01\x02", None)
                .expect("put")
        };

        let reopened = EncryptedVault::open_with_key(dir.path(), key).expect("reopen");
        assert_eq!(reopened.get_record(&rid).expect("get").1, b"\x00\x01\x02");

        let other = EncryptedVault::open_with_key(dir.path(), [8u8; KEY_LEN]).expect("open");
        assert!(
            other.get_record(&rid).is_err(),
            "wrong key must fail closed"
        );

        assert!(!dir.path().join("vault_master.key").exists());
        assert!(
            !dir.path().join(META_FILE_NAME).exists(),
            "key mode must not persist KDF metadata"
        );
    }

    #[test]
    fn delete_reports_presence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"pw");
        let rid = vault.put_record("trace", b"bye", None).expect("put");
        assert!(vault.delete_record(&rid).expect("delete"));
        assert!(!vault.delete_record(&rid).expect("delete again"));
        assert!(vault.get_record(&rid).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"pw");
        let rendered = format!("{vault:?}");
        assert!(rendered.contains("redacted"), "debug: {rendered}");
        assert!(!rendered.contains("master_key: ["), "debug: {rendered}");
    }

    #[test]
    fn default_params_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rid = {
            let vault = EncryptedVault::open_with_passphrase(dir.path(), b"pw").expect("open");
            vault.put_record("k", b"v", None).expect("put")
        };
        let vault = EncryptedVault::open_with_passphrase(dir.path(), b"pw").expect("reopen");
        assert_eq!(vault.get_record(&rid).expect("get").1, b"v");

        let meta: VaultMeta =
            serde_json::from_slice(&fs::read(dir.path().join(META_FILE_NAME)).expect("meta read"))
                .expect("meta parse");
        assert_eq!(meta.kdf.m_cost, DEFAULT_M_COST);
        assert_eq!(meta.kdf.t_cost, DEFAULT_T_COST);
        assert_eq!(meta.kdf.p_cost, DEFAULT_P_COST);
    }

    fn write_kdf_field(meta: &serde_json::Value, meta_path: &Path, field: &str, value: u32) {
        let mut tampered = meta.clone();
        tampered["kdf"][field] = serde_json::json!(value);
        fs::write(
            meta_path,
            serde_json::to_vec(&tampered).expect("meta serialize"),
        )
        .expect("meta write");
    }

    #[test]
    fn tampered_meta_kdf_params_are_rejected_before_kdf_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        open_fast(dir.path(), b"pw");
        let meta_path = dir.path().join(META_FILE_NAME);
        let pristine: serde_json::Value =
            serde_json::from_slice(&fs::read(&meta_path).expect("meta read")).expect("meta parse");

        for (field, value) in [
            ("m_cost", 4_000_000u32),
            ("m_cost", MAX_M_COST + 1),
            ("m_cost", MIN_M_COST - 1),
            ("t_cost", MAX_T_COST + 1),
            ("t_cost", 0),
            ("p_cost", MAX_P_COST + 1),
            ("p_cost", 0),
        ] {
            write_kdf_field(&pristine, &meta_path, field, value);
            let attempt = EncryptedVault::open_with_passphrase_params(
                dir.path(),
                b"pw",
                FAST_M,
                FAST_T,
                FAST_P,
            );
            assert!(
                matches!(attempt, Err(CryptoError::Vault(_))),
                "tampered kdf {field}={value} must be rejected"
            );
        }
    }

    #[test]
    fn kdf_params_are_bound_into_the_keycheck_aad() {
        let dir = tempfile::tempdir().expect("tempdir");
        open_fast(dir.path(), b"pw");
        let meta_path = dir.path().join(META_FILE_NAME);
        let pristine: serde_json::Value =
            serde_json::from_slice(&fs::read(&meta_path).expect("meta read")).expect("meta parse");
        write_kdf_field(&pristine, &meta_path, "t_cost", FAST_T + 1);
        let attempt =
            EncryptedVault::open_with_passphrase_params(dir.path(), b"pw", FAST_M, FAST_T, FAST_P);
        assert!(
            matches!(attempt, Err(CryptoError::Vault(_))),
            "in-bounds KDF parameter tampering must fail key-check authentication"
        );
        assert_ne!(
            keycheck_aad(FAST_M, FAST_T, FAST_P),
            keycheck_aad(FAST_M, FAST_T + 1, FAST_P)
        );
    }

    #[cfg(unix)]
    #[test]
    fn vault_dirs_and_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        fn mode(path: &Path) -> u32 {
            fs::metadata(path).expect("metadata").permissions().mode() & 0o777
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("vault");
        let vault = open_fast(&root, b"pw");
        let rid = vault.put_record("trace", b"x", None).expect("put");
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&root.join(RECORDS_DIR_NAME)), 0o700);
        assert_eq!(mode(&root.join(META_FILE_NAME)), 0o600);
        assert_eq!(
            mode(&root.join(RECORDS_DIR_NAME).join(format!("{rid}.enc.json"))),
            0o600
        );
    }

    #[test]
    fn initial_meta_creation_never_clobbers_an_existing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let meta_path = dir.path().join(META_FILE_NAME);
        create_new_meta(&meta_path, b"{\"winner\":true}").expect("first metadata create");
        let error = create_new_meta(&meta_path, b"{\"loser\":true}")
            .expect_err("second create must not clobber the winner");
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(&meta_path).expect("metadata read"),
            b"{\"winner\":true}"
        );
    }

    #[test]
    fn concurrent_first_open_never_clobbers_metadata() {
        use std::sync::{Arc, Barrier};

        fn concurrent_opens(root: &Path, passphrase: &'static [u8]) -> Vec<Vec<u8>> {
            let threads = 8usize;
            let barrier = Arc::new(Barrier::new(threads));
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    let root = root.to_path_buf();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        EncryptedVault::open_with_passphrase_params(
                            &root, passphrase, FAST_M, FAST_T, FAST_P,
                        )
                        .expect("concurrent open")
                        .master_key
                        .to_vec()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("join"))
                .collect()
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("vault");
        let keys = concurrent_opens(&root, b"shared passphrase");
        let reference = keys.first().expect("at least one key").clone();
        assert!(
            keys.iter().all(|key| key == &reference),
            "every concurrent first opener must derive the winning vault key"
        );

        let meta_path = root.join(META_FILE_NAME);
        let meta_after_create = fs::read(&meta_path).expect("metadata read");
        let vault = open_fast(&root, b"shared passphrase");
        assert_eq!(vault.master_key.to_vec(), reference);
        assert_eq!(
            fs::read(&meta_path).expect("metadata read"),
            meta_after_create,
            "reopening must not rewrite the winning metadata"
        );
        let rid = vault.put_record("message", b"raced", None).expect("put");
        assert_eq!(vault.get_record(&rid).expect("get").1, b"raced");

        let keys = concurrent_opens(&root, b"shared passphrase");
        assert!(
            keys.iter().all(|key| key == &reference),
            "concurrent reopeners must keep using the winning vault key"
        );
        assert_eq!(
            fs::read(&meta_path).expect("metadata read"),
            meta_after_create,
            "a reopen wave must not rewrite vault metadata"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_vault_files_are_rejected() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"pw");
        vault
            .put_record("trace", b"secret", Some("rec-link"))
            .expect("put");

        let record_path = dir.path().join(RECORDS_DIR_NAME).join("rec-link.enc.json");
        let moved_record = dir.path().join("moved-record.json");
        fs::rename(&record_path, &moved_record).expect("move record");
        symlink(&moved_record, &record_path).expect("link record");
        let error = vault
            .get_record("rec-link")
            .expect_err("a symlinked record must be rejected");
        assert!(matches!(error, CryptoError::Vault(_)));
        assert!(format!("{error}").contains("symlink"));

        let meta_path = dir.path().join(META_FILE_NAME);
        let moved_meta = dir.path().join("moved-meta.json");
        fs::rename(&meta_path, &moved_meta).expect("move metadata");
        symlink(&moved_meta, &meta_path).expect("link metadata");
        let error =
            EncryptedVault::open_with_passphrase_params(dir.path(), b"pw", FAST_M, FAST_T, FAST_P)
                .expect_err("symlinked metadata must be rejected");
        assert!(matches!(error, CryptoError::Vault(_)));
        assert!(format!("{error}").contains("symlink"));
    }

    #[test]
    fn oversized_vault_files_are_rejected_before_reading() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = open_fast(dir.path(), b"pw");
        vault
            .put_record("trace", b"x", Some("rec-big"))
            .expect("put");

        let record_path = dir.path().join(RECORDS_DIR_NAME).join("rec-big.enc.json");
        let record_file = fs::File::create(&record_path).expect("create record");
        record_file
            .set_len(MAX_VAULT_FILE_BYTES + 1)
            .expect("grow record");
        drop(record_file);
        let error = vault
            .get_record("rec-big")
            .expect_err("an oversized record must be rejected");
        assert!(format!("{error}").contains("exceeds"), "error: {error}");

        let meta_path = dir.path().join(META_FILE_NAME);
        let meta_file = fs::File::create(&meta_path).expect("create metadata");
        meta_file
            .set_len(MAX_META_FILE_BYTES + 1)
            .expect("grow metadata");
        drop(meta_file);
        let error =
            EncryptedVault::open_with_passphrase_params(dir.path(), b"pw", FAST_M, FAST_T, FAST_P)
                .expect_err("oversized metadata must be rejected");
        assert!(format!("{error}").contains("exceeds"), "error: {error}");
    }
}
