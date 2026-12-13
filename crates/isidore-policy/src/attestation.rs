#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Zero-PII Compliance Attestation Tokens (CATs).
//!
//! An off-network Identity Attestation Provider (IAP) verifies identity and
//! issues a short-lived, Ed25519/ML-DSA-65/hybrid-signed token carrying only a
//! salted, unlinkable `subject_commitment`. Peers verify the token offline with
//! zero knowledge of the real person. The boundary rejects every forbidden PII
//! key recursively, so a poisoned token can never smuggle personal data in a
//! nested object or array. Revocations are persisted in SQLite WAL mode and
//! fail closed.

use crate::rulepack::{AssuranceLevel, TransferAction};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use isidore_crypto::hash::{canonical_json_bytes, sha256_hex};
use isidore_crypto::security::validate_digest_hex;
use isidore_crypto::sign::{sign_payload, verify_payload, KeyPair, DEFAULT_SIG_ALG};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use thiserror::Error;

/// Tolerated clock skew for `issued_at` timestamps, in seconds.
pub const MAX_CLOCK_SKEW_SECONDS: i64 = 120;

/// Maximum decoded size of a URL-safe base64 `X-Isidore-Attestation` header.
pub const MAX_TOKEN_HEADER_BYTES: usize = 16 * 1024;

/// Maximum encoded size of the `X-Isidore-Attestation` header string. Rejecting
/// oversized input before base64 decoding prevents a giant-allocation DoS. Base64
/// expands by 4/3, so 24 KiB of input can never decode to the 16 KiB ceiling.
pub const MAX_TOKEN_HEADER_ENCODED_BYTES: usize = 24 * 1024;

/// Personal-data keys that are rejected anywhere inside a token payload.
const FORBIDDEN_PII_KEYS: &[&str] = &[
    "name",
    "full_name",
    "first_name",
    "last_name",
    "email",
    "phone",
    "ssn",
    "passport",
    "address",
    "dob",
    "date_of_birth",
    "ip",
    "ip_address",
    "government_id",
];

/// Fail-closed attestation error. Every rejected token maps to this type.
#[derive(Debug, Error)]
pub enum AttestationError {
    #[error("{0}")]
    Rejected(String),
}

fn default_sig_alg() -> String {
    DEFAULT_SIG_ALG.to_string()
}

/// A zero-PII compliance attestation token. It never carries a real name,
/// email, phone number, IP address, or government identifier. Unknown fields
/// are rejected outright so nothing can ride alongside the known schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplianceAttestationToken {
    pub token_id: String,
    pub issuer_id: String,
    pub key_id: String,
    pub assurance_level: AssuranceLevel,
    pub jurisdiction_cleared: bool,
    pub subject_commitment: String,
    pub scopes: Vec<TransferAction>,
    pub issued_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub signature: String,
    #[serde(default = "default_sig_alg")]
    pub sig_alg: String,
}

impl ComplianceAttestationToken {
    /// Parse a token from JSON while strictly rejecting any PII field, at any
    /// depth, before deserialization. `subject_commitment` and `sig_alg` are
    /// normalized exactly like the Python reference parser.
    pub fn from_json_strict(value: &Value) -> Result<Self, AttestationError> {
        reject_forbidden_pii(value)?;
        let mut token: Self = serde_json::from_value(value.clone())
            .map_err(|e| AttestationError::Rejected(format!("Malformed attestation token: {e}")))?;
        token.subject_commitment = token.subject_commitment.trim().to_ascii_lowercase();
        token.sig_alg = token.sig_alg.trim().to_ascii_lowercase();
        Ok(token)
    }

    /// Canonical, order-independent payload that the issuer signs. The
    /// `sig_alg` field is omitted for the default Ed25519 algorithm to match the
    /// Python reference byte-for-byte.
    pub fn signable_payload(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("token_id".to_string(), json!(self.token_id));
        obj.insert("issuer_id".to_string(), json!(self.issuer_id));
        obj.insert("key_id".to_string(), json!(self.key_id));
        obj.insert("assurance_level".to_string(), json!(self.assurance_level));
        obj.insert(
            "jurisdiction_cleared".to_string(),
            json!(self.jurisdiction_cleared),
        );
        obj.insert(
            "subject_commitment".to_string(),
            json!(self.subject_commitment),
        );
        obj.insert("scopes".to_string(), json!(self.scopes));
        obj.insert("issued_at".to_string(), json!(self.issued_at));
        obj.insert("expires_at".to_string(), json!(self.expires_at));
        let sig_alg = self.sig_alg.trim().to_ascii_lowercase();
        if sig_alg != DEFAULT_SIG_ALG {
            obj.insert("sig_alg".to_string(), json!(sig_alg));
        }
        Value::Object(obj)
    }
}

/// Recursively reject a forbidden PII key in any object, at any depth, including
/// objects nested inside arrays.
fn reject_forbidden_pii(value: &Value) -> Result<(), AttestationError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let lower = key.trim().to_ascii_lowercase();
                if FORBIDDEN_PII_KEYS.contains(&lower.as_str()) {
                    return Err(AttestationError::Rejected(format!(
                        "Attestation token rejected: forbidden PII field '{lower}' present."
                    )));
                }
                reject_forbidden_pii(child)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                reject_forbidden_pii(child)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Issue a new, signed attestation token from a pre-blinded subject commitment.
///
/// `subject_commitment` must already be a salted, unlinkable digest (see
/// `isidore_crypto::hash::create_blinded_commitment`); this function never sees
/// or stores a real identifier.
#[allow(clippy::too_many_arguments)]
pub fn issue_attestation_token(
    issuer_id: &str,
    key_id: &str,
    keypair: &KeyPair,
    subject_commitment: &str,
    scopes: Vec<TransferAction>,
    assurance_level: AssuranceLevel,
    jurisdiction_cleared: bool,
    ttl_seconds: i64,
    now: i64,
) -> Result<ComplianceAttestationToken, AttestationError> {
    let issuer_id = issuer_id.trim();
    let key_id = key_id.trim();
    if issuer_id.is_empty() {
        return Err(AttestationError::Rejected(
            "Attestation issuer_id must not be empty.".into(),
        ));
    }
    if key_id.is_empty() {
        return Err(AttestationError::Rejected(
            "Attestation key_id must not be empty.".into(),
        ));
    }
    if ttl_seconds <= 0 {
        return Err(AttestationError::Rejected(
            "Attestation TTL must be positive.".into(),
        ));
    }
    let subject_commitment = validate_digest_hex(subject_commitment)
        .map_err(|e| AttestationError::Rejected(e.to_string()))?;
    if scopes.is_empty() {
        return Err(AttestationError::Rejected(
            "Attestation token must grant at least one scope.".into(),
        ));
    }

    let sig_alg = keypair.sig_alg.trim().to_ascii_lowercase();
    let sig_alg = if sig_alg.is_empty() {
        DEFAULT_SIG_ALG.to_string()
    } else {
        sig_alg
    };

    let issued_at = now;
    let expires_at = now.saturating_add(ttl_seconds);
    let seed = format!(
        "{issuer_id}\u{0}{key_id}\u{0}{subject_commitment}\u{0}{issued_at}\u{0}{expires_at}"
    );
    let identifier = format!("cat_{}", &sha256_hex(seed.as_bytes())[..32]);

    let mut token = ComplianceAttestationToken {
        token_id: identifier,
        issuer_id: issuer_id.to_string(),
        key_id: key_id.to_string(),
        assurance_level,
        jurisdiction_cleared,
        subject_commitment,
        scopes,
        issued_at,
        expires_at,
        signature: String::new(),
        sig_alg: sig_alg.clone(),
    };
    let signature = sign_payload(
        &token.signable_payload(),
        keypair.private_key_b64(),
        &sig_alg,
    )
    .map_err(|e| AttestationError::Rejected(e.to_string()))?;
    token.signature = signature;
    Ok(token)
}

/// Encode a token as the URL-safe base64 canonical JSON carried in the
/// `X-Isidore-Attestation` header. The result always includes the signature and
/// omits `sig_alg` for the default Ed25519 algorithm, matching the reference.
pub fn encode_token_header(token: &ComplianceAttestationToken) -> String {
    let mut payload = token.signable_payload();
    if let Value::Object(map) = &mut payload {
        map.insert(
            "signature".to_string(),
            Value::String(token.signature.clone()),
        );
    }
    URL_SAFE.encode(canonical_json_bytes(&payload))
}

/// Decode and strictly parse an `X-Isidore-Attestation` header, enforcing the
/// 16 KiB decoded-size ceiling before JSON parsing.
pub fn decode_token_header(header: &str) -> Result<ComplianceAttestationToken, AttestationError> {
    let cleaned = header.trim();
    if cleaned.len() > MAX_TOKEN_HEADER_ENCODED_BYTES {
        return Err(AttestationError::Rejected(format!(
            "Attestation header exceeds {} byte encoded limit.",
            MAX_TOKEN_HEADER_ENCODED_BYTES
        )));
    }
    let raw = URL_SAFE
        .decode(cleaned)
        .or_else(|_| URL_SAFE_NO_PAD.decode(cleaned))
        .map_err(|e| {
            AttestationError::Rejected(format!("Malformed attestation token header: {e}"))
        })?;
    if raw.len() > MAX_TOKEN_HEADER_BYTES {
        return Err(AttestationError::Rejected(format!(
            "Attestation header exceeds {} byte limit.",
            MAX_TOKEN_HEADER_BYTES
        )));
    }
    let value: Value = serde_json::from_slice(&raw).map_err(|e| {
        AttestationError::Rejected(format!("Malformed attestation token header: {e}"))
    })?;
    ComplianceAttestationToken::from_json_strict(&value)
}

/// Registry of trusted Identity Attestation Provider public keys.
#[derive(Debug, Default, Clone)]
pub struct TrustedIssuerRegistry {
    keys: BTreeMap<(String, String), String>,
}

impl TrustedIssuerRegistry {
    /// Register the public key for an `(issuer_id, key_id)` pair.
    pub fn add_key(&mut self, issuer_id: &str, key_id: &str, public_key_b64: &str) {
        self.keys.insert(
            (issuer_id.trim().to_string(), key_id.trim().to_string()),
            public_key_b64.to_string(),
        );
    }

    /// Remove a previously trusted key, returning whether it was present.
    pub fn remove_key(&mut self, issuer_id: &str, key_id: &str) -> bool {
        self.keys
            .remove(&(issuer_id.trim().to_string(), key_id.trim().to_string()))
            .is_some()
    }

    /// Look up a trusted public key by issuer and key identifier.
    pub fn get_public_key(&self, issuer_id: &str, key_id: &str) -> Option<&str> {
        self.keys
            .get(&(issuer_id.trim().to_string(), key_id.trim().to_string()))
            .map(String::as_str)
    }
}

/// Durable, fail-closed revocation list for tokens, IAP keys, and publishers.
#[derive(Debug, Default, Clone)]
pub struct RevocationList {
    pub revoked_tokens: BTreeSet<String>,
    pub revoked_issuers: BTreeSet<(String, String)>,
    pub revoked_publishers: BTreeSet<String>,
}

impl RevocationList {
    /// Revoke a single token identifier.
    pub fn revoke_token(&mut self, token_id: &str) {
        let cleaned = token_id.trim();
        if !cleaned.is_empty() {
            self.revoked_tokens.insert(cleaned.to_string());
        }
    }

    /// Revoke an issuer key. An empty `key_id` revokes every key for the issuer.
    pub fn revoke_issuer_key(&mut self, issuer_id: &str, key_id: &str) {
        let iid = issuer_id.trim().to_string();
        let kid = key_id.trim();
        let kid = if kid.is_empty() { "*" } else { kid };
        self.revoked_issuers.insert((iid, kid.to_string()));
    }

    /// Revoke a publisher by raw base64 public key or by its 16-hex fingerprint.
    /// Hex fingerprints are canonicalized to lowercase, and a raw key also
    /// records its derived fingerprint so either form matches later.
    pub fn revoke_publisher(&mut self, key_or_fp: &str) {
        let cleaned = key_or_fp.trim();
        if cleaned.is_empty() {
            return;
        }
        if is_hex_fingerprint(cleaned) {
            self.revoked_publishers.insert(cleaned.to_ascii_lowercase());
            return;
        }
        if let Ok(raw) = STANDARD.decode(cleaned) {
            self.revoked_publishers.insert(cleaned.to_string());
            self.revoked_publishers
                .insert(sha256_hex(&raw)[..16].to_string());
            return;
        }
        self.revoked_publishers.insert(cleaned.to_string());
    }

    /// Whether a token identifier is revoked.
    pub fn is_token_revoked(&self, token_id: &str) -> bool {
        self.revoked_tokens.contains(token_id.trim())
    }

    /// Whether an issuer key (or its wildcard `*`) is revoked.
    pub fn is_issuer_revoked(&self, issuer_id: &str, key_id: &str) -> bool {
        let iid = issuer_id.trim().to_string();
        let kid = key_id.trim().to_string();
        self.revoked_issuers.contains(&(iid.clone(), kid))
            || self.revoked_issuers.contains(&(iid, "*".to_string()))
    }

    /// Whether a publisher is revoked, by full key or by fingerprint. Hex
    /// fingerprint queries match regardless of letter case.
    pub fn is_publisher_revoked(&self, public_key_b64: &str) -> bool {
        let cleaned = public_key_b64.trim();
        if cleaned.is_empty() {
            return false;
        }
        if self.revoked_publishers.contains(cleaned) {
            return true;
        }
        if is_hex_fingerprint(cleaned)
            && self
                .revoked_publishers
                .contains(&cleaned.to_ascii_lowercase())
        {
            return true;
        }
        if let Ok(raw) = STANDARD.decode(cleaned) {
            let fingerprint = &sha256_hex(&raw)[..16];
            return self.revoked_publishers.contains(fingerprint);
        }
        false
    }
}

/// Whether a trimmed value is a canonical 16-character ASCII hex fingerprint.
fn is_hex_fingerprint(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Fail-closed verification of a zero-PII attestation token.
#[allow(clippy::too_many_arguments)]
pub fn verify_attestation_token(
    token: &ComplianceAttestationToken,
    registry: &TrustedIssuerRegistry,
    required_action: TransferAction,
    minimum_assurance: AssuranceLevel,
    max_ttl_seconds: i64,
    now: i64,
    revocations: Option<&RevocationList>,
) -> Result<(), AttestationError> {
    if let Some(revocations) = revocations {
        if revocations.is_token_revoked(&token.token_id) {
            return Err(AttestationError::Rejected(format!(
                "Attestation token '{}' has been revoked.",
                token.token_id
            )));
        }
        if revocations.is_issuer_revoked(&token.issuer_id, &token.key_id) {
            return Err(AttestationError::Rejected(format!(
                "Attestation issuer '{}' (key '{}') has been revoked.",
                token.issuer_id, token.key_id
            )));
        }
    }

    let Some(public_key) = registry.get_public_key(&token.issuer_id, &token.key_id) else {
        return Err(AttestationError::Rejected(format!(
            "Attestation issuer '{}' (key '{}') is not in the trusted issuer registry.",
            token.issuer_id, token.key_id
        )));
    };

    let signature_ok = verify_payload(
        &token.signable_payload(),
        &token.signature,
        public_key,
        &token.sig_alg,
    )
    .map_err(|e| AttestationError::Rejected(e.to_string()))?;
    if !signature_ok {
        return Err(AttestationError::Rejected(format!(
            "Attestation '{}' signature verification failed.",
            token.sig_alg
        )));
    }

    if !token.jurisdiction_cleared {
        return Err(AttestationError::Rejected(
            "Attestation token indicates jurisdiction clearance was not granted.".into(),
        ));
    }
    if !token.scopes.contains(&required_action) {
        return Err(AttestationError::Rejected(
            "Token scope does not cover required action.".into(),
        ));
    }
    if token.assurance_level.rank() < minimum_assurance.rank() {
        return Err(AttestationError::Rejected(
            "Token assurance level below minimum.".into(),
        ));
    }
    if token.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECONDS) {
        return Err(AttestationError::Rejected(
            "Token issued_at is in the future.".into(),
        ));
    }
    if token.expires_at <= token.issued_at {
        return Err(AttestationError::Rejected(
            "Token expires_at must be strictly after issued_at.".into(),
        ));
    }
    if token.expires_at <= now {
        return Err(AttestationError::Rejected("Token has expired.".into()));
    }
    if token.expires_at.saturating_sub(token.issued_at) > max_ttl_seconds {
        return Err(AttestationError::Rejected(
            "Token lifetime exceeds policy maximum.".into(),
        ));
    }
    validate_digest_hex(&token.subject_commitment)
        .map_err(|e| AttestationError::Rejected(e.to_string()))?;
    Ok(())
}

/// SQLite-backed, WAL-mode revocation store. Thread-safe through a guarded
/// single connection so all readers and writers serialize on one lock.
#[derive(Debug)]
pub struct SqliteRevocationStore {
    conn: Mutex<Connection>,
}

const REVOCATION_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS revoked_tokens (
    token_id TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS revoked_issuers (
    issuer_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    PRIMARY KEY (issuer_id, key_id)
);
CREATE TABLE IF NOT EXISTS revoked_publishers (
    publisher TEXT PRIMARY KEY
);
";

fn db_error(error: rusqlite::Error) -> AttestationError {
    AttestationError::Rejected(format!("SQLite revocation store error: {error}"))
}

fn configure_revocation_connection(conn: &Connection) -> Result<(), AttestationError> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout = 5000;",
    )
    .map_err(db_error)?;
    conn.execute_batch(REVOCATION_SCHEMA).map_err(db_error)?;
    Ok(())
}

/// Open (or create) a durable SQLite WAL-mode revocation store at `path`.
pub fn open_sqlite(path: impl AsRef<Path>) -> Result<SqliteRevocationStore, AttestationError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AttestationError::Rejected(format!(
                    "SQLite revocation store error: cannot create '{}': {e}.",
                    parent.display()
                ))
            })?;
        }
    }
    let conn = Connection::open(path).map_err(db_error)?;
    configure_revocation_connection(&conn)?;
    Ok(SqliteRevocationStore {
        conn: Mutex::new(conn),
    })
}

impl SqliteRevocationStore {
    /// Open a transient in-memory revocation store (useful for tests).
    pub fn open_in_memory() -> Result<Self, AttestationError> {
        let conn = Connection::open_in_memory().map_err(db_error)?;
        configure_revocation_connection(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, AttestationError> {
        self.conn.lock().map_err(|_| {
            AttestationError::Rejected("SQLite revocation store lock poisoned.".into())
        })
    }

    /// Persistently revoke a token identifier.
    pub fn revoke_token(&self, token_id: &str) -> Result<(), AttestationError> {
        let cleaned = token_id.trim();
        if cleaned.is_empty() {
            return Ok(());
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO revoked_tokens (token_id) VALUES (?1)",
            params![cleaned],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Persistently revoke an issuer key (empty `key_id` becomes wildcard `*`).
    pub fn revoke_issuer_key(&self, issuer_id: &str, key_id: &str) -> Result<(), AttestationError> {
        let iid = issuer_id.trim();
        let kid = key_id.trim();
        let kid = if kid.is_empty() { "*" } else { kid };
        if iid.is_empty() {
            return Ok(());
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO revoked_issuers (issuer_id, key_id) VALUES (?1, ?2)",
            params![iid, kid],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Persistently revoke a publisher by raw key or fingerprint. Hex
    /// fingerprints are canonicalized to lowercase, and a raw key also records
    /// its derived fingerprint so either form matches later.
    pub fn revoke_publisher(&self, key_or_fp: &str) -> Result<(), AttestationError> {
        let cleaned = key_or_fp.trim();
        if cleaned.is_empty() {
            return Ok(());
        }
        let mut rows: Vec<String> = Vec::new();
        if is_hex_fingerprint(cleaned) {
            rows.push(cleaned.to_ascii_lowercase());
        } else if let Ok(raw) = STANDARD.decode(cleaned) {
            rows.push(cleaned.to_string());
            rows.push(sha256_hex(&raw)[..16].to_string());
        } else {
            rows.push(cleaned.to_string());
        }
        let conn = self.lock()?;
        for row in rows {
            conn.execute(
                "INSERT OR IGNORE INTO revoked_publishers (publisher) VALUES (?1)",
                params![row],
            )
            .map_err(db_error)?;
        }
        Ok(())
    }

    /// Read the full revocation state as an in-memory `RevocationList`.
    pub fn snapshot(&self) -> Result<RevocationList, AttestationError> {
        let conn = self.lock()?;
        let mut tokens_stmt = conn
            .prepare("SELECT token_id FROM revoked_tokens")
            .map_err(db_error)?;
        let revoked_tokens = tokens_stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db_error)?
            .collect::<rusqlite::Result<BTreeSet<String>>>()
            .map_err(db_error)?;

        let mut issuers_stmt = conn
            .prepare("SELECT issuer_id, key_id FROM revoked_issuers")
            .map_err(db_error)?;
        let revoked_issuers = issuers_stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(db_error)?
            .collect::<rusqlite::Result<BTreeSet<(String, String)>>>()
            .map_err(db_error)?;

        let mut publishers_stmt = conn
            .prepare("SELECT publisher FROM revoked_publishers")
            .map_err(db_error)?;
        let revoked_publishers = publishers_stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db_error)?
            .collect::<rusqlite::Result<BTreeSet<String>>>()
            .map_err(db_error)?;

        Ok(RevocationList {
            revoked_tokens,
            revoked_issuers,
            revoked_publishers,
        })
    }

    /// O(1) indexed lookup: whether a single token identifier is revoked. This
    /// hits the `revoked_tokens` primary-key index instead of materializing the
    /// whole table on every request.
    pub fn is_token_revoked(&self, token_id: &str) -> Result<bool, AttestationError> {
        let cleaned = token_id.trim();
        if cleaned.is_empty() {
            return Ok(false);
        }
        let conn = self.lock()?;
        let exists: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_tokens WHERE token_id = ?1)",
                params![cleaned],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        Ok(exists != 0)
    }

    /// O(1) indexed lookup: whether an issuer key is revoked. Matches both the
    /// exact `(issuer_id, key_id)` composite primary key and the wildcard
    /// `(issuer_id, "*")` row in a single indexed query.
    pub fn is_issuer_revoked(
        &self,
        issuer_id: &str,
        key_id: &str,
    ) -> Result<bool, AttestationError> {
        let iid = issuer_id.trim();
        if iid.is_empty() {
            return Ok(false);
        }
        let kid = key_id.trim();
        let conn = self.lock()?;
        let exists: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM revoked_issuers WHERE issuer_id = ?1 AND (key_id = ?2 OR key_id = '*'))",
                params![iid, kid],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        Ok(exists != 0)
    }

    /// O(1) indexed lookup: whether a publisher is revoked by exact base64 key or
    /// by its 16-hex-character sha256 fingerprint. Hex fingerprint queries are
    /// normalized to lowercase, matching the canonical stored form.
    pub fn is_publisher_revoked(&self, public_key_b64: &str) -> Result<bool, AttestationError> {
        let cleaned = public_key_b64.trim();
        if cleaned.is_empty() {
            return Ok(false);
        }
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        candidates.insert(cleaned.to_string());
        if is_hex_fingerprint(cleaned) {
            candidates.insert(cleaned.to_ascii_lowercase());
        }
        if let Ok(raw) = STANDARD.decode(cleaned) {
            candidates.insert(sha256_hex(&raw)[..16].to_string());
        }
        let conn = self.lock()?;
        for candidate in &candidates {
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM revoked_publishers WHERE publisher = ?1)",
                    params![candidate],
                    |row| row.get(0),
                )
                .map_err(db_error)?;
            if exists != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Fail-closed check that a token and its issuer key are not revoked, using
    /// O(1) indexed point lookups instead of a full-table snapshot.
    pub fn check_token_not_revoked(
        &self,
        attestation: &ComplianceAttestationToken,
    ) -> Result<(), AttestationError> {
        if self.is_token_revoked(&attestation.token_id)? {
            return Err(AttestationError::Rejected(format!(
                "Attestation token '{}' has been revoked.",
                attestation.token_id
            )));
        }
        if self.is_issuer_revoked(&attestation.issuer_id, &attestation.key_id)? {
            return Err(AttestationError::Rejected(format!(
                "Attestation issuer '{}' (key '{}') has been revoked.",
                attestation.issuer_id, attestation.key_id
            )));
        }
        Ok(())
    }
}

/// Fail-closed verification of a token against a durable revocation store using
/// O(1) indexed lookups. Equivalent to `verify_attestation_token` with a store
/// snapshot, but never loads the revocation tables into memory.
#[allow(clippy::too_many_arguments)]
pub fn verify_attestation_token_with_store(
    attestation: &ComplianceAttestationToken,
    registry: &TrustedIssuerRegistry,
    store: &SqliteRevocationStore,
    required_action: TransferAction,
    minimum_assurance: AssuranceLevel,
    max_ttl_seconds: i64,
    now: i64,
) -> Result<(), AttestationError> {
    store.check_token_not_revoked(attestation)?;
    verify_attestation_token(
        attestation,
        registry,
        required_action,
        minimum_assurance,
        max_ttl_seconds,
        now,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use isidore_crypto::hash::sha256_hex;
    use isidore_crypto::sign::HYBRID_PQ_SIG_ALG;

    fn clean_token_value() -> Value {
        json!({
            "token_id": "cat_test_1",
            "issuer_id": "iap.example",
            "key_id": "k1",
            "assurance_level": "kyc_l1",
            "jurisdiction_cleared": true,
            "subject_commitment": "a".repeat(64),
            "scopes": ["download"],
            "issued_at": 1_800_000_000i64,
            "expires_at": 1_800_003_600i64,
        })
    }

    #[test]
    fn strict_parser_rejects_top_level_nested_and_array_pii() {
        let clean = clean_token_value();
        assert!(ComplianceAttestationToken::from_json_strict(&clean).is_ok());

        let mut top_level = clean.clone();
        top_level["email"] = json!("alice@example.com");
        assert!(ComplianceAttestationToken::from_json_strict(&top_level).is_err());

        let mut nested_object = clean.clone();
        nested_object["metadata"] = json!({"profile": {"ip_address": "203.0.113.7"}});
        assert!(ComplianceAttestationToken::from_json_strict(&nested_object).is_err());

        let mut nested_array = clean.clone();
        nested_array["contacts"] = json!([{"phone": "+15555550100"}]);
        assert!(ComplianceAttestationToken::from_json_strict(&nested_array).is_err());

        let mut upper_case_key = clean.clone();
        upper_case_key["SSN"] = json!("000-00-0000");
        assert!(ComplianceAttestationToken::from_json_strict(&upper_case_key).is_err());
    }

    #[test]
    fn strict_parser_requires_object_root() {
        assert!(ComplianceAttestationToken::from_json_strict(&json!("nope")).is_err());
        assert!(ComplianceAttestationToken::from_json_strict(&json!([1, 2, 3])).is_err());
    }

    #[test]
    fn strict_parser_rejects_whitespace_padded_and_unknown_fields() {
        let mut padded = clean_token_value();
        padded[" email "] = json!("alice@example.com");
        assert!(ComplianceAttestationToken::from_json_strict(&padded).is_err());

        let mut unknown = clean_token_value();
        unknown["nickname"] = json!("alice");
        assert!(ComplianceAttestationToken::from_json_strict(&unknown).is_err());
    }

    #[test]
    fn header_roundtrip_preserves_hybrid_pq_token() {
        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let commitment = sha256_hex(b"roundtrip-subject");
        let token = issue_attestation_token(
            "iap-pq.example",
            "pq-k1",
            &keypair,
            &commitment,
            vec![TransferAction::Download, TransferAction::Upload],
            AssuranceLevel::KycL2,
            true,
            3_600,
            1_800_000_000,
        )
        .expect("issue hybrid token");
        assert_eq!(token.sig_alg, HYBRID_PQ_SIG_ALG);
        assert_eq!(token.subject_commitment, commitment);
        assert_eq!(
            token.scopes,
            vec![TransferAction::Download, TransferAction::Upload]
        );

        let header = encode_token_header(&token);
        let decoded = decode_token_header(&header).expect("decode header");
        assert_eq!(decoded.token_id, token.token_id);
        assert_eq!(decoded.issuer_id, token.issuer_id);
        assert_eq!(decoded.key_id, token.key_id);
        assert_eq!(decoded.assurance_level, token.assurance_level);
        assert_eq!(decoded.subject_commitment, commitment);
        assert_eq!(decoded.scopes, token.scopes);
        assert_eq!(decoded.signature, token.signature);
        assert_eq!(decoded.sig_alg, HYBRID_PQ_SIG_ALG);

        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key(&token.issuer_id, &token.key_id, &keypair.public_key_b64);
        verify_attestation_token(
            &decoded,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
            None,
        )
        .expect("hybrid token verifies");

        let mut tampered = decoded.clone();
        tampered.scopes = vec![TransferAction::Upload];
        assert!(verify_attestation_token(
            &tampered,
            &registry,
            TransferAction::Upload,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
            None,
        )
        .is_err());
    }

    #[test]
    fn decode_rejects_oversized_header() {
        let oversized = URL_SAFE.encode(vec![b' '; MAX_TOKEN_HEADER_BYTES + 1]);
        assert!(decode_token_header(&oversized).is_err());
    }

    #[test]
    fn decode_rejects_malformed_header() {
        assert!(decode_token_header("not base64!!").is_err());
        let garbage = URL_SAFE.encode(b"{not json");
        assert!(decode_token_header(&garbage).is_err());
    }

    #[test]
    fn verify_fails_closed_on_every_guard() {
        let keypair = KeyPair::generate(DEFAULT_SIG_ALG).expect("ed25519 keypair");
        let commitment = sha256_hex(b"guarded-subject");
        let token = issue_attestation_token(
            "iap.example",
            "k1",
            &keypair,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            1_800,
            1_800_000_000,
        )
        .expect("issue token");

        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key(&token.issuer_id, &token.key_id, &keypair.public_key_b64);

        // Wrong scope.
        assert!(verify_attestation_token(
            &token,
            &registry,
            TransferAction::Upload,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
            None,
        )
        .is_err());

        // Insufficient assurance.
        assert!(verify_attestation_token(
            &token,
            &registry,
            TransferAction::Download,
            AssuranceLevel::Institutional,
            86_400,
            1_800_000_060,
            None,
        )
        .is_err());

        // Untrusted issuer.
        let empty = TrustedIssuerRegistry::default();
        assert!(verify_attestation_token(
            &token,
            &empty,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
            None,
        )
        .is_err());

        // Expired.
        assert!(verify_attestation_token(
            &token,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_001_801,
            None,
        )
        .is_err());

        // Issued in the future beyond skew.
        assert!(verify_attestation_token(
            &token,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_000 - MAX_CLOCK_SKEW_SECONDS - 1,
            None,
        )
        .is_err());

        // TTL exceeds policy maximum.
        assert!(verify_attestation_token(
            &token,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            60,
            1_800_000_060,
            None,
        )
        .is_err());

        // Happy path.
        verify_attestation_token(
            &token,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
            None,
        )
        .expect("valid token verifies");
    }

    #[test]
    fn issue_rejects_bad_inputs() {
        let keypair = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let commitment = sha256_hex(b"subject");

        assert!(issue_attestation_token(
            "",
            "k1",
            &keypair,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            60,
            0,
        )
        .is_err());
        assert!(issue_attestation_token(
            "iap",
            "",
            &keypair,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            60,
            0,
        )
        .is_err());
        assert!(issue_attestation_token(
            "iap",
            "k1",
            &keypair,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            0,
            0,
        )
        .is_err());
        assert!(issue_attestation_token(
            "iap",
            "k1",
            &keypair,
            "not-a-digest",
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            60,
            0,
        )
        .is_err());
        assert!(issue_attestation_token(
            "iap",
            "k1",
            &keypair,
            &commitment,
            Vec::new(),
            AssuranceLevel::KycL1,
            true,
            60,
            0,
        )
        .is_err());
    }

    #[test]
    fn publisher_revocation_normalizes_hex_case_and_raw_keys() {
        let keypair = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let public_key = keypair.public_key_b64.clone();
        let raw = STANDARD.decode(public_key.trim()).expect("decode key");
        let fingerprint = sha256_hex(&raw)[..16].to_string();
        let uppercase = fingerprint.to_ascii_uppercase();

        // In-memory list: uppercase fingerprint revocation matches the key and
        // the lowercase fingerprint.
        let mut revocations = RevocationList::default();
        revocations.revoke_publisher(&uppercase);
        assert!(revocations.is_publisher_revoked(&public_key));
        assert!(revocations.is_publisher_revoked(&fingerprint));
        assert!(revocations.is_publisher_revoked(&uppercase));

        // In-memory list: raw key revocation also covers fingerprint lookups.
        let mut revocations = RevocationList::default();
        revocations.revoke_publisher(&public_key);
        assert!(revocations.is_publisher_revoked(&fingerprint));

        // SQLite store: uppercase fingerprint revocation matches both forms.
        let store = SqliteRevocationStore::open_in_memory().expect("store");
        store.revoke_publisher(&uppercase).expect("revoke");
        assert!(store.is_publisher_revoked(&public_key).expect("lookup"));
        assert!(store.is_publisher_revoked(&fingerprint).expect("lookup"));
        assert!(store.is_publisher_revoked(&uppercase).expect("lookup"));

        // SQLite store: raw key revocation persists the derived fingerprint.
        let store = SqliteRevocationStore::open_in_memory().expect("store");
        store.revoke_publisher(&public_key).expect("revoke");
        assert!(store.is_publisher_revoked(&fingerprint).expect("lookup"));
        let snapshot = store.snapshot().expect("snapshot");
        assert!(snapshot.is_publisher_revoked(&fingerprint));
        assert_eq!(snapshot.revoked_publishers.len(), 2);
    }

    #[test]
    fn verify_rejects_inverted_attestation_window() {
        let keypair = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let commitment = sha256_hex(b"inverted-subject");
        let token = issue_attestation_token(
            "iap.example",
            "k1",
            &keypair,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            1_800,
            1_800_000_000,
        )
        .expect("issue token");
        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key(&token.issuer_id, &token.key_id, &keypair.public_key_b64);

        for expires_at in [token.issued_at, token.issued_at - 60] {
            let mut inverted = token.clone();
            inverted.expires_at = expires_at;
            inverted.signature = sign_payload(
                &inverted.signable_payload(),
                keypair.private_key_b64(),
                &inverted.sig_alg,
            )
            .expect("re-sign inverted token");
            let result = verify_attestation_token(
                &inverted,
                &registry,
                TransferAction::Download,
                AssuranceLevel::KycL1,
                86_400,
                1_800_000_060,
                None,
            );
            assert!(
                result.is_err(),
                "inverted window expires_at={expires_at} must be rejected"
            );
        }
    }

    #[test]
    fn sqlite_revocation_store_persists_and_snapshots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("revocations.db");

        {
            let store = open_sqlite(&path).expect("open store");
            store.revoke_token("cat_1").expect("revoke token");
            store
                .revoke_issuer_key("iap.example", "k1")
                .expect("revoke key");
            store
                .revoke_issuer_key("iap.example", "")
                .expect("revoke wildcard");
            store
                .revoke_publisher("publisher-fp-1")
                .expect("revoke publisher");
            store.revoke_token("   ").expect("blank token is a no-op");

            let snapshot = store.snapshot().expect("snapshot");
            assert!(snapshot.is_token_revoked("cat_1"));
            assert!(snapshot.is_issuer_revoked("iap.example", "k1"));
            assert!(snapshot.is_issuer_revoked("iap.example", "any-other-key"));
            assert!(snapshot.is_publisher_revoked("publisher-fp-1"));
        }

        // Reopen to prove WAL persistence.
        let reopened = open_sqlite(&path).expect("reopen store");
        let snapshot = reopened.snapshot().expect("snapshot after reopen");
        assert!(snapshot.is_token_revoked("cat_1"));
        assert!(snapshot.is_issuer_revoked("iap.example", "k1"));
        assert!(snapshot.is_publisher_revoked("publisher-fp-1"));
    }

    #[test]
    fn sqlite_revocation_store_blocks_verification() {
        let keypair = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let commitment = sha256_hex(b"revoked-subject");
        let token = issue_attestation_token(
            "iap.example",
            "k1",
            &keypair,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            1_800,
            1_800_000_000,
        )
        .expect("issue token");

        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key(&token.issuer_id, &token.key_id, &keypair.public_key_b64);

        let store = SqliteRevocationStore::open_in_memory().expect("memory store");
        verify_attestation_token(
            &token,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
            Some(&store.snapshot().expect("empty snapshot")),
        )
        .expect("unrevoked token verifies");

        store.revoke_token(&token.token_id).expect("revoke token");
        let snapshot = store.snapshot().expect("snapshot");
        assert!(verify_attestation_token(
            &token,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
            Some(&snapshot),
        )
        .is_err());
    }

    #[test]
    fn sqlite_point_lookups_match_snapshot_semantics() {
        let store = SqliteRevocationStore::open_in_memory().expect("store");
        assert!(!store.is_token_revoked("cat_1").expect("lookup"));
        store.revoke_token("cat_1").expect("revoke token");
        assert!(store.is_token_revoked("cat_1").expect("lookup"));
        assert!(!store.is_token_revoked("cat_2").expect("lookup"));

        assert!(!store
            .is_issuer_revoked("iap.example", "k1")
            .expect("lookup"));
        store
            .revoke_issuer_key("iap.example", "k1")
            .expect("revoke key");
        assert!(store.is_issuer_revoked("iap.example", "k1").expect("exact"));
        assert!(!store
            .is_issuer_revoked("iap.example", "k2")
            .expect("other key"));

        store
            .revoke_issuer_key("iap.wild", "")
            .expect("revoke wildcard");
        assert!(store
            .is_issuer_revoked("iap.wild", "any")
            .expect("wildcard match"));
        assert!(store
            .is_issuer_revoked("iap.wild", "another")
            .expect("wildcard match"));

        let keypair = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let public_key = keypair.public_key_b64.clone();
        assert!(!store.is_publisher_revoked(&public_key).expect("lookup"));
        let raw = base64::engine::general_purpose::STANDARD
            .decode(public_key.trim())
            .expect("decode key");
        let fingerprint = sha256_hex(&raw)[..16].to_string();
        store
            .revoke_publisher(&fingerprint)
            .expect("revoke fingerprint");
        assert!(store
            .is_publisher_revoked(&public_key)
            .expect("fingerprint match"));
        assert!(store
            .is_publisher_revoked(&fingerprint)
            .expect("exact fingerprint"));

        store.revoke_publisher("exact-key").expect("revoke exact");
        assert!(store
            .is_publisher_revoked("exact-key")
            .expect("exact match"));
        assert!(!store.is_publisher_revoked("").expect("empty is false"));
    }

    #[test]
    fn verify_with_store_blocks_revoked_token_via_index() {
        let keypair = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let commitment = sha256_hex(b"store-subject");
        let token = issue_attestation_token(
            "iap.example",
            "k1",
            &keypair,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            1_800,
            1_800_000_000,
        )
        .expect("issue token");
        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key(&token.issuer_id, &token.key_id, &keypair.public_key_b64);
        let store = SqliteRevocationStore::open_in_memory().expect("store");

        verify_attestation_token_with_store(
            &token,
            &registry,
            &store,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
        )
        .expect("unrevoked token verifies");

        store.revoke_token(&token.token_id).expect("revoke token");
        assert!(verify_attestation_token_with_store(
            &token,
            &registry,
            &store,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
        )
        .is_err());

        // An issuer wildcard revocation also blocks through the indexed lookup.
        let wildcard_store = SqliteRevocationStore::open_in_memory().expect("store");
        wildcard_store
            .revoke_issuer_key(&token.issuer_id, "")
            .expect("revoke wildcard");
        assert!(verify_attestation_token_with_store(
            &token,
            &registry,
            &wildcard_store,
            TransferAction::Download,
            AssuranceLevel::KycL1,
            86_400,
            1_800_000_060,
        )
        .is_err());
    }

    #[test]
    fn decode_rejects_oversized_encoded_header_before_decode() {
        // One byte over the pre-decode ceiling must be rejected even though its
        // base64 body could be enormous; we never reach the decoder.
        let oversized = "A".repeat(MAX_TOKEN_HEADER_ENCODED_BYTES + 1);
        assert!(decode_token_header(&oversized).is_err());
    }

    #[test]
    fn verifies_hybrid_pq_conformance_vector_when_present() {
        let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.pop();
        path.pop();
        path.push("spec");
        path.push("conformance_v1.json");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return;
        };
        let vectors: Value = serde_json::from_str(&raw).expect("valid conformance JSON");
        let block = &vectors["hybrid_pq_attestation"];
        let token =
            ComplianceAttestationToken::from_json_strict(&block["token"]).expect("spec token");
        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key(
            &token.issuer_id,
            &token.key_id,
            block["issuer_public_key_b64"].as_str().expect("issuer key"),
        );
        let now = block["now"].as_i64().expect("now");
        verify_attestation_token(
            &token,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL2,
            86_400,
            now,
            None,
        )
        .expect("Python-signed hybrid PQ token must verify byte-for-byte");

        let header = encode_token_header(&token);
        let decoded = decode_token_header(&header).expect("decoded header");
        verify_attestation_token(
            &decoded,
            &registry,
            TransferAction::Download,
            AssuranceLevel::KycL2,
            86_400,
            now,
            None,
        )
        .expect("re-encoded hybrid PQ token must verify");
    }
}
