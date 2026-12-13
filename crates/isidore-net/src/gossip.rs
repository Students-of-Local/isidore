#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Decentralized signed peer & service gossip.
//!
//! Every peer signs its own [`SignedPeerAnnouncement`] (Ed25519, ML-DSA-65 or
//! the hybrid `ed25519+ml-dsa-65` construction) advertising its endpoint,
//! roles, monotonic sequence number and TTL. Peers exchange and merge those
//! signed records into a durable, bounded SQLite WAL table. Tampered, expired,
//! SSRF-invalid or replayed records are rejected fail-closed.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine as _;
use isidore_crypto::kem::XWING_KEM_ALG;
use isidore_crypto::sign::{
    public_key_fingerprint, sign_payload, verify_payload, KeyPair, DEFAULT_SIG_ALG,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ssrf::{validate_peer_url, NetError};

/// Service roles a peer may advertise. Anything else is rejected.
pub const ALLOWED_GOSSIP_SERVICES: &[&str] = &["models", "inference", "gossip"];

/// Hard cap on the number of retained peer records.
pub const MAX_GOSSIP_TABLE_SIZE: usize = 1024;

/// Maximum live peers stored per normalized endpoint host.
///
/// `peer_id` is self-minted, so without a per-host cap one operator can fill
/// the whole directory with fresh identities and lock every other peer out for
/// the full seven-day TTL.
pub const MAX_PEERS_PER_HOST: usize = 4;

/// Maximum accepted announcement TTL: seven days.
pub const MAX_GOSSIP_TTL_SECONDS: i64 = 7 * 86_400;

/// Maximum accepted endpoint URL length in bytes.
const MAX_GOSSIP_ENDPOINT_URL_LEN: usize = 512;

/// Maximum accepted base64 KEM public key length in bytes.
const MAX_GOSSIP_KEM_KEY_B64_LEN: usize = 4096;

/// X-Wing public key length (32-byte X25519 + 1184-byte ML-KEM-768).
const XWING_PUBLIC_KEY_LEN: usize = 32 + 1184;

/// Minimum accepted announcement TTL.
const MIN_GOSSIP_TTL_SECONDS: i64 = 30;

/// Allowed clock skew for announcements claiming a future timestamp.
const MAX_CLOCK_SKEW_SECONDS: i64 = 300;

fn default_sig_alg() -> String {
    DEFAULT_SIG_ALG.to_string()
}

fn map_sql(err: rusqlite::Error) -> NetError {
    NetError::Gossip(format!("gossip storage error: {err}"))
}

fn map_serde(err: serde_json::Error) -> NetError {
    NetError::Gossip(format!("gossip serialization error: {err}"))
}

/// The normalized host of a peer endpoint URL, used for the per-host Sybil cap.
fn endpoint_host(endpoint_url: &str) -> Option<String> {
    let url = url::Url::parse(endpoint_url).ok()?;
    url.host_str()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
}

/// A self-certified, monotonic peer and capability record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPeerAnnouncement {
    pub peer_id: String,
    pub endpoint_url: String,
    pub services: Vec<String>,
    pub seq: u64,
    pub timestamp: i64,
    pub ttl_seconds: i64,
    pub public_key_b64: String,
    #[serde(default = "default_sig_alg")]
    pub sig_alg: String,
    #[serde(default)]
    pub kem_public_key_b64: String,
    #[serde(default)]
    pub kem_alg: String,
    #[serde(default)]
    pub signature: String,
}

impl SignedPeerAnnouncement {
    /// Canonical payload covered by the signature.
    pub fn signable_payload(&self) -> Value {
        let mut payload = json!({
            "peer_id": &self.peer_id,
            "endpoint_url": &self.endpoint_url,
            "services": &self.services,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "ttl_seconds": self.ttl_seconds,
            "public_key_b64": &self.public_key_b64,
            "sig_alg": &self.sig_alg,
        });
        if !self.kem_public_key_b64.is_empty() {
            if let Some(object) = payload.as_object_mut() {
                object.insert(
                    "kem_public_key_b64".to_string(),
                    Value::String(self.kem_public_key_b64.clone()),
                );
                object.insert("kem_alg".to_string(), Value::String(self.kem_alg.clone()));
            }
        }
        payload
    }
}

fn normalize_services(services: &[&str]) -> Result<Vec<String>, NetError> {
    let mut cleaned: BTreeSet<String> = BTreeSet::new();
    for service in services {
        let candidate = service.trim().to_ascii_lowercase();
        if candidate.is_empty() {
            continue;
        }
        if !ALLOWED_GOSSIP_SERVICES.contains(&candidate.as_str()) {
            return Err(NetError::Gossip(format!(
                "unsupported gossip service: {candidate}"
            )));
        }
        cleaned.insert(candidate);
    }
    if cleaned.is_empty() {
        return Err(NetError::Gossip(
            "announcement must advertise at least one service".to_string(),
        ));
    }
    Ok(cleaned.into_iter().collect())
}

/// Reject oversized or malformed KEM advertisements.
///
/// `kem_public_key_b64` and `kem_alg` must either both be empty (the peer does
/// not advertise a KEM) or both be present, with the only supported algorithm
/// and an X-Wing public key of the exact expected length.
fn validate_kem_fields(kem_public_key_b64: &str, kem_alg: &str) -> Result<(), NetError> {
    if kem_public_key_b64.len() > MAX_GOSSIP_KEM_KEY_B64_LEN {
        return Err(NetError::Gossip(format!(
            "KEM public key exceeds {MAX_GOSSIP_KEM_KEY_B64_LEN} bytes"
        )));
    }
    let has_key = !kem_public_key_b64.is_empty();
    let has_alg = !kem_alg.is_empty();
    if !has_key && !has_alg {
        return Ok(());
    }
    if !has_key || !has_alg {
        return Err(NetError::Gossip(
            "kem_public_key_b64 and kem_alg must be provided together".to_string(),
        ));
    }
    if kem_alg != XWING_KEM_ALG {
        return Err(NetError::Gossip(format!(
            "unsupported KEM algorithm: {kem_alg}"
        )));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(kem_public_key_b64)
        .map_err(|e| NetError::Gossip(format!("invalid KEM public key base64: {e}")))?;
    if raw.len() != XWING_PUBLIC_KEY_LEN {
        return Err(NetError::Gossip(format!(
            "KEM public key must be {XWING_PUBLIC_KEY_LEN} bytes, got {}",
            raw.len()
        )));
    }
    Ok(())
}

/// Build and sign a fresh peer announcement.
#[allow(clippy::too_many_arguments)]
pub fn sign_peer_announcement(
    endpoint_url: &str,
    services: &[&str],
    keypair: &KeyPair,
    seq: u64,
    ttl_seconds: i64,
    kem_public_key_b64: &str,
    kem_alg: &str,
    now: i64,
) -> Result<SignedPeerAnnouncement, NetError> {
    let clean_url = validate_peer_url(endpoint_url)?;
    if clean_url.len() > MAX_GOSSIP_ENDPOINT_URL_LEN {
        return Err(NetError::Gossip(format!(
            "endpoint_url exceeds {MAX_GOSSIP_ENDPOINT_URL_LEN} bytes"
        )));
    }
    validate_kem_fields(kem_public_key_b64, kem_alg)?;
    let clean_services = normalize_services(services)?;
    if seq == 0 {
        return Err(NetError::Gossip("seq must be >= 1".to_string()));
    }
    if !(MIN_GOSSIP_TTL_SECONDS..=MAX_GOSSIP_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(NetError::Gossip(format!(
            "ttl_seconds must be between {MIN_GOSSIP_TTL_SECONDS} and {MAX_GOSSIP_TTL_SECONDS}"
        )));
    }
    let peer_id = public_key_fingerprint(&keypair.public_key_b64)
        .map_err(|e| NetError::Gossip(format!("invalid public key: {e}")))?;

    let unsigned = SignedPeerAnnouncement {
        peer_id,
        endpoint_url: clean_url,
        services: clean_services,
        seq,
        timestamp: now,
        ttl_seconds,
        public_key_b64: keypair.public_key_b64.clone(),
        sig_alg: keypair.sig_alg.clone(),
        kem_public_key_b64: kem_public_key_b64.to_string(),
        kem_alg: kem_alg.to_string(),
        signature: String::new(),
    };

    let signature = sign_payload(
        &unsigned.signable_payload(),
        keypair.private_key_b64(),
        &keypair.sig_alg,
    )
    .map_err(|e| NetError::Gossip(format!("signing failed: {e}")))?;

    Ok(SignedPeerAnnouncement {
        signature,
        ..unsigned
    })
}

/// Fail-closed verification of URL safety, fingerprint binding, TTL and signature.
pub fn verify_peer_announcement(ann: &SignedPeerAnnouncement, now: i64) -> Result<(), NetError> {
    validate_peer_url(&ann.endpoint_url)?;
    if ann.endpoint_url.len() > MAX_GOSSIP_ENDPOINT_URL_LEN {
        return Err(NetError::Gossip(format!(
            "endpoint_url exceeds {MAX_GOSSIP_ENDPOINT_URL_LEN} bytes"
        )));
    }

    if ann.services.is_empty()
        || ann.services.len() > ALLOWED_GOSSIP_SERVICES.len()
        || ann
            .services
            .iter()
            .any(|s| !ALLOWED_GOSSIP_SERVICES.contains(&s.as_str()))
    {
        return Err(NetError::Gossip(
            "announcement contains invalid or empty services".to_string(),
        ));
    }
    let unique_services: BTreeSet<&str> = ann.services.iter().map(String::as_str).collect();
    if unique_services.len() != ann.services.len() {
        return Err(NetError::Gossip(
            "announcement contains duplicate services".to_string(),
        ));
    }
    validate_kem_fields(&ann.kem_public_key_b64, &ann.kem_alg)?;
    if ann.seq == 0 {
        return Err(NetError::Gossip(
            "announcement seq must be >= 1".to_string(),
        ));
    }
    if ann.seq > i64::MAX as u64 {
        return Err(NetError::Gossip(
            "announcement seq exceeds supported range".to_string(),
        ));
    }
    if !(MIN_GOSSIP_TTL_SECONDS..=MAX_GOSSIP_TTL_SECONDS).contains(&ann.ttl_seconds) {
        return Err(NetError::Gossip(
            "announcement ttl_seconds out of bounds".to_string(),
        ));
    }

    let expected_fp = public_key_fingerprint(&ann.public_key_b64)
        .map_err(|e| NetError::Gossip(format!("invalid public key: {e}")))?;
    if ann.peer_id != expected_fp {
        return Err(NetError::Gossip(
            "announcement peer_id does not match public_key_b64 fingerprint".to_string(),
        ));
    }

    if ann.timestamp > now.saturating_add(MAX_CLOCK_SKEW_SECONDS) {
        return Err(NetError::Gossip(
            "announcement timestamp is too far in the future".to_string(),
        ));
    }
    if ann.timestamp.saturating_add(ann.ttl_seconds) < now {
        return Err(NetError::Gossip("announcement TTL has expired".to_string()));
    }

    let verified = verify_payload(
        &ann.signable_payload(),
        &ann.signature,
        &ann.public_key_b64,
        &ann.sig_alg,
    )
    .map_err(|e| NetError::Gossip(format!("signature verification error: {e}")))?;
    if !verified {
        return Err(NetError::Gossip(format!(
            "announcement signature verification failed for peer '{}'",
            ann.peer_id
        )));
    }
    Ok(())
}

/// Durable, cryptographically verified, bounded peer gossip directory.
pub struct PeerGossipTable {
    conn: Mutex<Connection>,
}

impl PeerGossipTable {
    /// Open (or create) a WAL-mode gossip database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, NetError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    NetError::Gossip(format!(
                        "could not create gossip directory {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let conn = Connection::open(path).map_err(map_sql)?;
        Self::from_connection(conn)
    }

    /// Open a transient in-memory gossip database.
    pub fn open_in_memory() -> Result<Self, NetError> {
        let conn = Connection::open_in_memory().map_err(map_sql)?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> Result<Self, NetError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(map_sql)?;
        let _journal_mode: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .map_err(map_sql)?;
        conn.execute_batch(
            "PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS peer_gossip (
                 peer_id      TEXT PRIMARY KEY,
                 seq          INTEGER NOT NULL,
                 timestamp    INTEGER NOT NULL,
                 expires_at   INTEGER NOT NULL,
                 announcement TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_peer_gossip_expires
                 ON peer_gossip (expires_at);
             CREATE INDEX IF NOT EXISTS idx_peer_gossip_timestamp
                 ON peer_gossip (timestamp);",
        )
        .map_err(map_sql)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Verify and merge incoming signed records, rejecting forged, expired and
    /// stale-sequence entries. Returns the number of records accepted.
    pub fn merge(
        &self,
        announcements: &[SignedPeerAnnouncement],
        now: i64,
    ) -> Result<usize, NetError> {
        // Verify every announcement BEFORE acquiring the connection mutex.
        // ML-DSA-65 verification is expensive; performing it while holding the
        // SQLite lock would let a single hostile batch stall every other gossip
        // reader and writer (head-of-line lock contention). Only the cheap
        // transactional bookkeeping below needs the lock.
        let verified: Vec<&SignedPeerAnnouncement> = announcements
            .iter()
            .filter(|ann| verify_peer_announcement(ann, now).is_ok())
            .collect();

        let mut guard = self.lock();
        let tx = guard.transaction().map_err(map_sql)?;

        tx.execute("DELETE FROM peer_gossip WHERE expires_at < ?1", [now])
            .map_err(map_sql)?;
        let mut current: i64 = tx
            .query_row("SELECT COUNT(*) FROM peer_gossip", [], |row| row.get(0))
            .map_err(map_sql)?;
        let cap = i64::try_from(MAX_GOSSIP_TABLE_SIZE).unwrap_or(i64::MAX);

        // Live peers per normalized endpoint host, so a Sybil flood of fresh
        // peer_ids from one operator cannot take over the directory.
        let mut host_counts: HashMap<String, usize> = HashMap::new();
        {
            let mut stmt = tx
                .prepare("SELECT announcement FROM peer_gossip")
                .map_err(map_sql)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(map_sql)?;
            for row in rows {
                let raw = row.map_err(map_sql)?;
                if let Ok(stored) = serde_json::from_str::<SignedPeerAnnouncement>(&raw) {
                    if let Some(host) = endpoint_host(&stored.endpoint_url) {
                        *host_counts.entry(host).or_insert(0) += 1;
                    }
                }
            }
        }

        let mut accepted: usize = 0;
        for ann in verified {
            let existing: Option<(i64, String)> = tx
                .query_row(
                    "SELECT seq, announcement FROM peer_gossip WHERE peer_id = ?1",
                    [&ann.peer_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(map_sql)?;
            if let Some((existing_seq, stored_raw)) = &existing {
                if i64::try_from(ann.seq).unwrap_or(i64::MAX) <= *existing_seq {
                    continue;
                }
                let stored_public_key = serde_json::from_str::<SignedPeerAnnouncement>(stored_raw)
                    .map(|stored| stored.public_key_b64)
                    .unwrap_or_default();
                if stored_public_key != ann.public_key_b64 {
                    continue;
                }
            } else if current >= cap {
                // The table is full of live, verified peers. Refuse unknown
                // arrivals instead of evicting an established peer; otherwise
                // a Sybil flood of fresh peer_ids with future timestamps could
                // eclipse the honest view (peer_id is a self-minted key).
                continue;
            } else if endpoint_host(&ann.endpoint_url).is_some_and(|host| {
                host_counts.get(&host).copied().unwrap_or(0) >= MAX_PEERS_PER_HOST
            }) {
                // One host already holds its share of the directory. Refuse
                // further unknown peers from it so a 16-request Sybil burst
                // cannot lock honest peers out for seven days.
                continue;
            }

            let announcement_json = serde_json::to_string(ann).map_err(map_serde)?;
            // Clamp future-dated timestamps so a peer cannot order itself
            // ahead of honest records via a skewed clock.
            let effective_timestamp = ann.timestamp.min(now);
            let expires_at = effective_timestamp.saturating_add(ann.ttl_seconds);
            let seq = i64::try_from(ann.seq).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO peer_gossip (peer_id, seq, timestamp, expires_at, announcement)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(peer_id) DO UPDATE SET
                     seq = excluded.seq,
                     timestamp = excluded.timestamp,
                     expires_at = excluded.expires_at,
                     announcement = excluded.announcement",
                params![
                    ann.peer_id,
                    seq,
                    effective_timestamp,
                    expires_at,
                    announcement_json
                ],
            )
            .map_err(map_sql)?;

            match &existing {
                None => {
                    current += 1;
                    if let Some(host) = endpoint_host(&ann.endpoint_url) {
                        *host_counts.entry(host).or_insert(0) += 1;
                    }
                }
                Some((_, stored_raw)) => {
                    let old_host = serde_json::from_str::<SignedPeerAnnouncement>(stored_raw)
                        .ok()
                        .and_then(|stored| endpoint_host(&stored.endpoint_url));
                    let new_host = endpoint_host(&ann.endpoint_url);
                    if old_host != new_host {
                        if let Some(old) = old_host {
                            if let Some(count) = host_counts.get_mut(&old) {
                                *count = count.saturating_sub(1);
                            }
                        }
                        if let Some(new) = new_host {
                            *host_counts.entry(new).or_insert(0) += 1;
                        }
                    }
                }
            }
            accepted += 1;
        }

        tx.commit().map_err(map_sql)?;
        Ok(accepted)
    }

    /// Return all live, verified peers, optionally filtered by service role.
    pub fn discover(
        &self,
        service: Option<&str>,
        now: i64,
    ) -> Result<Vec<SignedPeerAnnouncement>, NetError> {
        let target = service.map(|s| s.trim().to_ascii_lowercase());
        let guard = self.lock();
        let mut stmt = guard
            .prepare("SELECT announcement, timestamp FROM peer_gossip WHERE expires_at >= ?1")
            .map_err(map_sql)?;
        let rows = stmt
            .query_map([now], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(map_sql)?;

        let mut live: Vec<(i64, SignedPeerAnnouncement)> = Vec::new();
        for row in rows {
            let (raw, stored_timestamp) = row.map_err(map_sql)?;
            let ann: SignedPeerAnnouncement = serde_json::from_str(&raw).map_err(map_serde)?;
            if let Some(ref wanted) = target {
                if !ann.services.iter().any(|s| s == wanted) {
                    continue;
                }
            }
            live.push((stored_timestamp, ann));
        }
        drop(stmt);

        // Sort by the stored (clamped) timestamp, not the self-reported JSON
        // timestamp, so a peer claiming a future clock cannot sort ahead of
        // honest records.
        live.sort_by(|(a_timestamp, a), (b_timestamp, b)| {
            b_timestamp
                .cmp(a_timestamp)
                .then_with(|| a.peer_id.cmp(&b.peer_id))
        });
        Ok(live.into_iter().map(|(_, ann)| ann).collect())
    }

    /// Fetch a single live peer record, or `None` when unknown or expired.
    pub fn get_peer(
        &self,
        peer_id: &str,
        now: i64,
    ) -> Result<Option<SignedPeerAnnouncement>, NetError> {
        let guard = self.lock();
        let raw: Option<String> = guard
            .query_row(
                "SELECT announcement FROM peer_gossip
                 WHERE peer_id = ?1 AND expires_at >= ?2",
                params![peer_id, now],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sql)?;
        match raw {
            Some(text) => Ok(Some(serde_json::from_str(&text).map_err(map_serde)?)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use isidore_crypto::kem::HybridKemKeyPair;
    use isidore_crypto::sign::HYBRID_PQ_SIG_ALG;

    const PEER_URL: &str = "https://peer.example.com/";
    const ONION_URL: &str =
        "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/";

    fn ed25519_keypair() -> KeyPair {
        KeyPair::generate(DEFAULT_SIG_ALG).expect("ed25519 keypair")
    }

    #[test]
    fn signs_and_verifies_hybrid_pq_announcement() {
        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let kem = HybridKemKeyPair::generate().expect("X-Wing keypair");
        let now = 1_700_000_000;
        let ann = sign_peer_announcement(
            PEER_URL,
            &["models", "inference"],
            &keypair,
            1,
            3_600,
            &kem.public_key_b64,
            &kem.kem_alg,
            now,
        )
        .expect("sign");

        assert_eq!(ann.sig_alg, HYBRID_PQ_SIG_ALG);
        assert_eq!(
            ann.peer_id,
            public_key_fingerprint(&ann.public_key_b64).unwrap()
        );
        assert_eq!(ann.services, vec!["inference", "models"]);
        assert!(!ann.signature.is_empty());
        verify_peer_announcement(&ann, now).expect("verify");
    }

    #[test]
    fn rejects_invalid_services_and_kem_advertisements() {
        let keypair = ed25519_keypair();
        let now = 1_700_000_000;
        let base = sign_peer_announcement(PEER_URL, &["models"], &keypair, 1, 3_600, "", "", now)
            .expect("sign");

        let mut duplicate = base.clone();
        duplicate.services = vec!["models".to_string(), "models".to_string()];
        assert!(verify_peer_announcement(&duplicate, now).is_err());

        let mut too_many = base.clone();
        too_many.services = vec![
            "models".to_string(),
            "inference".to_string(),
            "gossip".to_string(),
            "models".to_string(),
        ];
        assert!(verify_peer_announcement(&too_many, now).is_err());

        let mut long_url = base.clone();
        long_url.endpoint_url = format!("https://peer.example.com/{}", "a".repeat(512));
        assert!(verify_peer_announcement(&long_url, now).is_err());

        let mut key_without_alg = base.clone();
        key_without_alg.kem_public_key_b64 = "AAAA".to_string();
        assert!(verify_peer_announcement(&key_without_alg, now).is_err());

        let kem = HybridKemKeyPair::generate().expect("X-Wing keypair");
        let mut wrong_alg = base.clone();
        wrong_alg.kem_public_key_b64 = kem.public_key_b64.clone();
        wrong_alg.kem_alg = "x25519+ml-kem-768".to_string();
        assert!(verify_peer_announcement(&wrong_alg, now).is_err());

        let mut short_key = base.clone();
        short_key.kem_public_key_b64 = "a2VtLXB1YmxpYw==".to_string();
        short_key.kem_alg = XWING_KEM_ALG.to_string();
        assert!(verify_peer_announcement(&short_key, now).is_err());

        let mut oversized_key = base.clone();
        oversized_key.kem_public_key_b64 = "A".repeat(MAX_GOSSIP_KEM_KEY_B64_LEN + 4);
        oversized_key.kem_alg = XWING_KEM_ALG.to_string();
        assert!(verify_peer_announcement(&oversized_key, now).is_err());
    }

    #[test]
    fn rejects_tampered_signature() {
        let keypair = ed25519_keypair();
        let now = 1_700_000_000;
        let ann = sign_peer_announcement(PEER_URL, &["models"], &keypair, 1, 3_600, "", "", now)
            .expect("sign");

        let mut tampered = ann.clone();
        let first = tampered
            .signature
            .chars()
            .next()
            .expect("non-empty signature");
        let replacement = if first == 'A' { "B" } else { "A" };
        let mut sig = tampered.signature.clone();
        sig.replace_range(0..first.len_utf8(), replacement);
        tampered.signature = sig;

        assert!(verify_peer_announcement(&tampered, now).is_err());
    }

    #[test]
    fn rejects_stale_sequence_on_merge() {
        let table = PeerGossipTable::open_in_memory().expect("open");
        let keypair = ed25519_keypair();
        let now = 1_700_000_000;

        let newer = sign_peer_announcement(PEER_URL, &["models"], &keypair, 5, 3_600, "", "", now)
            .expect("sign newer");
        assert_eq!(table.merge(std::slice::from_ref(&newer), now).unwrap(), 1);

        let stale = sign_peer_announcement(PEER_URL, &["models"], &keypair, 3, 3_600, "", "", now)
            .expect("sign stale");
        assert_eq!(table.merge(&[stale], now).unwrap(), 0);

        let stored = table
            .get_peer(&newer.peer_id, now)
            .unwrap()
            .expect("peer retained");
        assert_eq!(stored.seq, 5);
    }

    #[test]
    fn prunes_expired_entries() {
        let table = PeerGossipTable::open_in_memory().expect("open");
        let keypair = ed25519_keypair();
        let now = 1_700_000_000;

        let ann = sign_peer_announcement(PEER_URL, &["models"], &keypair, 1, 60, "", "", now)
            .expect("sign");
        assert_eq!(table.merge(std::slice::from_ref(&ann), now).unwrap(), 1);

        let later = now + 3_600;
        assert_eq!(table.discover(None, later).unwrap().len(), 0);
        assert!(table.get_peer(&ann.peer_id, now).unwrap().is_some());
        assert_eq!(table.merge(&[], later).unwrap(), 0);
        assert!(table.get_peer(&ann.peer_id, later).unwrap().is_none());
        assert!(table.get_peer(&ann.peer_id, now).unwrap().is_none());
    }

    #[test]
    fn rejects_ssrf_metadata_endpoint() {
        let keypair = ed25519_keypair();
        let now = 1_700_000_000;
        let result = sign_peer_announcement(
            "http://169.254.169.254/latest/meta-data/",
            &["models"],
            &keypair,
            1,
            3_600,
            "",
            "",
            now,
        );
        assert!(result.is_err());
    }

    #[test]
    fn accepts_onion_peers() {
        let keypair = ed25519_keypair();
        let now = 1_700_000_000;
        let ann = sign_peer_announcement(ONION_URL, &["gossip"], &keypair, 1, 3_600, "", "", now)
            .expect("sign onion");
        assert_eq!(ann.endpoint_url, ONION_URL);
        verify_peer_announcement(&ann, now).expect("verify onion");
    }

    #[test]
    fn persists_across_connections() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("gossip.db");
        let keypair = ed25519_keypair();
        let now = 1_700_000_000;

        let ann = sign_peer_announcement(
            PEER_URL,
            &["models", "gossip"],
            &keypair,
            1,
            86_400,
            "",
            "",
            now,
        )
        .expect("sign");

        {
            let table = PeerGossipTable::open(&db_path).expect("open");
            assert_eq!(table.merge(std::slice::from_ref(&ann), now).unwrap(), 1);
        }
        assert!(db_path.is_file());

        let reopened = PeerGossipTable::open(&db_path).expect("reopen");
        let found = reopened.discover(Some("models"), now).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].peer_id, ann.peer_id);
    }

    #[test]
    fn enforces_table_cap() {
        let table = PeerGossipTable::open_in_memory().expect("open");
        let now = 1_700_000_000;

        let mut announcements = Vec::with_capacity(MAX_GOSSIP_TABLE_SIZE + 1);
        for index in 0..=MAX_GOSSIP_TABLE_SIZE {
            let keypair = ed25519_keypair();
            let url = format!("https://peer-{index}.example.com/");
            announcements.push(
                sign_peer_announcement(&url, &["models"], &keypair, 1, 86_400, "", "", now)
                    .expect("sign"),
            );
        }

        // The table fills to the cap; the one extra unknown peer is refused
        // rather than evicting an established peer.
        let accepted = table.merge(&announcements, now).unwrap();
        assert_eq!(accepted, MAX_GOSSIP_TABLE_SIZE);
        assert_eq!(
            table.discover(None, now).unwrap().len(),
            MAX_GOSSIP_TABLE_SIZE
        );
    }

    #[test]
    fn caps_unknown_peers_per_endpoint_host() {
        let table = PeerGossipTable::open_in_memory().expect("open");
        let now = 1_700_000_000;

        let mut sybils = Vec::new();
        for _ in 0..(MAX_PEERS_PER_HOST + 4) {
            let keypair = ed25519_keypair();
            sybils.push(
                sign_peer_announcement(
                    "https://sybil.example.com/",
                    &["models"],
                    &keypair,
                    1,
                    86_400,
                    "",
                    "",
                    now,
                )
                .expect("sign sybil"),
            );
        }
        assert_eq!(table.merge(&sybils, now).unwrap(), MAX_PEERS_PER_HOST);
        assert_eq!(table.discover(None, now).unwrap().len(), MAX_PEERS_PER_HOST);

        let keypair = ed25519_keypair();
        let honest = sign_peer_announcement(
            "https://honest.example.com/",
            &["models"],
            &keypair,
            1,
            86_400,
            "",
            "",
            now,
        )
        .expect("sign honest");
        assert_eq!(table.merge(&[honest], now).unwrap(), 1);
        assert_eq!(
            table.discover(None, now).unwrap().len(),
            MAX_PEERS_PER_HOST + 1
        );
    }

    #[test]
    fn per_host_cap_normalizes_case_and_trailing_dot() {
        let table = PeerGossipTable::open_in_memory().expect("open");
        let now = 1_700_000_000;

        let mut peers = Vec::new();
        for _ in 0..MAX_PEERS_PER_HOST {
            let keypair = ed25519_keypair();
            peers.push(
                sign_peer_announcement(
                    "https://capped.example.com/",
                    &["models"],
                    &keypair,
                    1,
                    86_400,
                    "",
                    "",
                    now,
                )
                .expect("sign"),
            );
        }
        assert_eq!(table.merge(&peers, now).unwrap(), MAX_PEERS_PER_HOST);

        let keypair = ed25519_keypair();
        let dotted = sign_peer_announcement(
            "https://CAPPED.example.com./",
            &["models"],
            &keypair,
            1,
            86_400,
            "",
            "",
            now,
        )
        .expect("sign");
        assert_eq!(table.merge(&[dotted], now).unwrap(), 0);
    }

    #[test]
    fn host_cap_still_allows_existing_peer_updates() {
        let table = PeerGossipTable::open_in_memory().expect("open");
        let now = 1_700_000_000;
        let url = "https://capped.example.com/";

        let mut peers = Vec::new();
        let mut first_keypair = None;
        for index in 0..MAX_PEERS_PER_HOST {
            let keypair = ed25519_keypair();
            let ann = sign_peer_announcement(url, &["models"], &keypair, 1, 86_400, "", "", now)
                .expect("sign");
            if index == 0 {
                first_keypair = Some(keypair);
            }
            peers.push(ann);
        }
        assert_eq!(table.merge(&peers, now).unwrap(), MAX_PEERS_PER_HOST);

        let keypair = first_keypair.expect("first keypair");
        let updated = sign_peer_announcement(url, &["models"], &keypair, 2, 86_400, "", "", now)
            .expect("sign update");
        assert_eq!(
            table.merge(&[updated], now).unwrap(),
            1,
            "an established peer must still be able to update at the cap"
        );
    }

    #[test]
    fn discover_sorts_by_clamped_timestamp_not_reported_clock() {
        let table = PeerGossipTable::open_in_memory().expect("open");
        let now = 1_700_000_000;

        let sybil_keypair = ed25519_keypair();
        let sybil = sign_peer_announcement(
            "https://sybil.example.com/",
            &["models"],
            &sybil_keypair,
            1,
            86_400,
            "",
            "",
            now + MAX_CLOCK_SKEW_SECONDS,
        )
        .expect("sign sybil");

        // Tie-break is by peer_id once the future timestamp is clamped to
        // `now`; pick an honest identity that sorts ahead so a raw-timestamp
        // sort (the old behavior) provably returns the sybil first.
        let mut honest = None;
        for _ in 0..64 {
            let keypair = ed25519_keypair();
            let ann = sign_peer_announcement(
                "https://honest.example.com/",
                &["models"],
                &keypair,
                1,
                86_400,
                "",
                "",
                now,
            )
            .expect("sign honest");
            if ann.peer_id < sybil.peer_id {
                honest = Some(ann);
                break;
            }
        }
        let honest = honest.expect("found an honest peer_id that sorts first");

        assert_eq!(table.merge(&[honest.clone(), sybil], now).unwrap(), 2);
        let live = table.discover(None, now).unwrap();
        assert_eq!(live.len(), 2);
        assert_eq!(
            live[0].peer_id, honest.peer_id,
            "a future-dated peer must not sort ahead of an honest peer"
        );
    }

    #[test]
    fn refuses_future_timestamp_sybil_when_table_is_full() {
        let table = PeerGossipTable::open_in_memory().expect("open");
        let now = 1_700_000_000;

        let mut honest_ids = Vec::with_capacity(MAX_GOSSIP_TABLE_SIZE);
        let mut honest = Vec::with_capacity(MAX_GOSSIP_TABLE_SIZE);
        for index in 0..MAX_GOSSIP_TABLE_SIZE {
            let keypair = ed25519_keypair();
            let url = format!("https://honest-{index}.example.com/");
            let ann = sign_peer_announcement(&url, &["models"], &keypair, 1, 86_400, "", "", now)
                .expect("sign");
            honest_ids.push(ann.peer_id.clone());
            honest.push(ann);
        }
        assert_eq!(table.merge(&honest, now).unwrap(), MAX_GOSSIP_TABLE_SIZE);

        // 1,024 fresh Sybil identities with future timestamps cannot displace
        // the live honest table.
        let mut sybils = Vec::with_capacity(64);
        for _ in 0..64 {
            let keypair = ed25519_keypair();
            sybils.push(
                sign_peer_announcement(
                    PEER_URL,
                    &["models"],
                    &keypair,
                    1,
                    86_400,
                    "",
                    "",
                    now + MAX_CLOCK_SKEW_SECONDS,
                )
                .expect("sign sybil"),
            );
        }
        assert_eq!(table.merge(&sybils, now).unwrap(), 0);

        let live = table.discover(None, now).unwrap();
        assert_eq!(live.len(), MAX_GOSSIP_TABLE_SIZE);
        for peer_id in honest_ids {
            assert!(
                table.get_peer(&peer_id, now).unwrap().is_some(),
                "honest peer was eclipsed"
            );
        }
    }
}
