#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Zero-PII, SQLite WAL-mode compliance receipt ledger.
//!
//! Each receipt records only the transfer action, model identifier, Merkle root,
//! policy identifier, compliance tier, opaque outcome code, and (when an
//! attestation was presented) the token identifier, issuer identifier, and
//! salted subject commitment. It stores no names, emails, phone numbers, IP
//! addresses, or other personal data. A guarded single connection keeps the
//! ledger thread-safe.

use crate::attestation::{AttestationError, ComplianceAttestationToken};
use crate::rulepack::{ComplianceTier, TransferAction};
use isidore_crypto::security::validate_digest_hex;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

/// An append-only, zero-PII compliance receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceReceipt {
    pub receipt_id: String,
    pub timestamp: i64,
    pub action: TransferAction,
    pub model_id: String,
    pub merkle_root: String,
    pub policy_id: String,
    pub tier: ComplianceTier,
    pub outcome: String,
    pub token_id: Option<String>,
    pub issuer_id: Option<String>,
    pub subject_commitment: Option<String>,
}

const LEDGER_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_id TEXT NOT NULL UNIQUE,
    timestamp INTEGER NOT NULL,
    action TEXT NOT NULL,
    model_id TEXT NOT NULL,
    merkle_root TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    tier TEXT NOT NULL,
    outcome TEXT NOT NULL,
    token_id TEXT,
    issuer_id TEXT,
    subject_commitment TEXT
);
";

const SELECT_COLUMNS: &str = "receipt_id, timestamp, action, model_id, merkle_root, policy_id, tier, outcome, token_id, issuer_id, subject_commitment";

fn db_error(error: rusqlite::Error) -> AttestationError {
    AttestationError::Rejected(format!("Receipt ledger SQLite error: {error}"))
}

fn configure_ledger_connection(conn: &Connection) -> Result<(), AttestationError> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout = 5000;",
    )
    .map_err(db_error)?;
    conn.execute_batch(LEDGER_SCHEMA).map_err(db_error)?;
    Ok(())
}

fn enum_to_string<T: Serialize>(value: &T) -> Result<String, AttestationError> {
    match serde_json::to_value(value)
        .map_err(|e| AttestationError::Rejected(format!("Receipt serialization error: {e}")))?
    {
        Value::String(text) => Ok(text),
        _ => Err(AttestationError::Rejected(
            "Receipt enum did not serialize to a string.".into(),
        )),
    }
}

fn enum_from_string<T: DeserializeOwned>(value: &str) -> Result<T, AttestationError> {
    serde_json::from_value(Value::String(value.to_string()))
        .map_err(|e| AttestationError::Rejected(format!("Receipt field parse error: {e}")))
}

/// A SQLite-backed, WAL-mode, zero-PII compliance receipt ledger.
#[derive(Debug)]
pub struct ReceiptLedger {
    conn: Mutex<Connection>,
}

impl ReceiptLedger {
    /// Open (or create) a durable ledger at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AttestationError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    AttestationError::Rejected(format!(
                        "Receipt ledger SQLite error: cannot create '{}': {e}.",
                        parent.display()
                    ))
                })?;
            }
        }
        let conn = Connection::open(path).map_err(db_error)?;
        configure_ledger_connection(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Open a transient in-memory ledger (useful for tests).
    pub fn open_in_memory() -> Result<Self, AttestationError> {
        let conn = Connection::open_in_memory().map_err(db_error)?;
        configure_ledger_connection(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, AttestationError> {
        self.conn
            .lock()
            .map_err(|_| AttestationError::Rejected("Receipt ledger lock poisoned.".into()))
    }

    /// Append a receipt. Never stores personal data: only opaque identifiers and
    /// digests, plus the attested subject commitment when a token is presented.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &self,
        action: TransferAction,
        model_id: &str,
        merkle_root: &str,
        policy_id: &str,
        tier: ComplianceTier,
        outcome: &str,
        token: Option<&ComplianceAttestationToken>,
        now: i64,
    ) -> Result<ComplianceReceipt, AttestationError> {
        let model_id = model_id.trim();
        if model_id.is_empty() {
            return Err(AttestationError::Rejected(
                "Receipt model_id must not be empty.".into(),
            ));
        }
        let policy_id = policy_id.trim();
        if policy_id.is_empty() {
            return Err(AttestationError::Rejected(
                "Receipt policy_id must not be empty.".into(),
            ));
        }
        let merkle_root = validate_digest_hex(merkle_root)
            .map_err(|e| AttestationError::Rejected(e.to_string()))?;
        let action_text = enum_to_string(&action)?;
        let tier_text = enum_to_string(&tier)?;
        let outcome = outcome.trim();

        let (attested_token, attested_issuer, attested_subject) = match token {
            Some(token) => {
                let commitment = validate_digest_hex(&token.subject_commitment)
                    .map_err(|e| AttestationError::Rejected(e.to_string()))?;
                (
                    Some(token.token_id.clone()),
                    Some(token.issuer_id.clone()),
                    Some(commitment),
                )
            }
            None => (None, None, None),
        };

        // O(1) collision-resistant identifier: 12 random bytes from the OS CSPRNG
        // rendered as 24 hex characters. This avoids the previous O(N)
        // `SELECT COUNT(*)` scan and its cross-process duplicate hazard.
        let mut random_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut random_bytes);
        let receipt_id = format!("rcpt_{}", hex::encode(random_bytes));

        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO receipts (receipt_id, timestamp, action, model_id, merkle_root, policy_id, tier, outcome, token_id, issuer_id, subject_commitment) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                receipt_id,
                now,
                action_text,
                model_id,
                merkle_root,
                policy_id,
                tier_text,
                outcome,
                attested_token,
                attested_issuer,
                attested_subject,
            ],
        )
        .map_err(db_error)?;

        Ok(ComplianceReceipt {
            receipt_id,
            timestamp: now,
            action,
            model_id: model_id.to_string(),
            merkle_root,
            policy_id: policy_id.to_string(),
            tier,
            outcome: outcome.to_string(),
            token_id: attested_token,
            issuer_id: attested_issuer,
            subject_commitment: attested_subject,
        })
    }

    /// Return the most recent receipts, newest first, capped at `limit`.
    pub fn list_recent(&self, limit: usize) -> Result<Vec<ComplianceReceipt>, AttestationError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = i64::try_from(limit).unwrap_or(i64::MAX);
        let conn = self.lock()?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM receipts ORDER BY seq DESC LIMIT ?1");
        let mut stmt = conn.prepare(&sql).map_err(db_error)?;
        let rows = stmt
            .query_map(params![capped], raw_receipt_row)
            .map_err(db_error)?;
        let mut receipts = Vec::new();
        for row in rows {
            receipts.push(row.map_err(db_error)?.into_receipt()?);
        }
        Ok(receipts)
    }

    /// Total number of receipts in the ledger.
    pub fn count(&self) -> Result<u64, AttestationError> {
        let conn = self.lock()?;
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM receipts", [], |row| row.get(0))
            .map_err(db_error)?;
        Ok(u64::try_from(total).unwrap_or(0))
    }
}

struct RawReceipt {
    receipt_id: String,
    timestamp: i64,
    action: String,
    model_id: String,
    merkle_root: String,
    policy_id: String,
    tier: String,
    outcome: String,
    token_id: Option<String>,
    issuer_id: Option<String>,
    subject_commitment: Option<String>,
}

impl RawReceipt {
    fn into_receipt(self) -> Result<ComplianceReceipt, AttestationError> {
        Ok(ComplianceReceipt {
            receipt_id: self.receipt_id,
            timestamp: self.timestamp,
            action: enum_from_string(&self.action)?,
            model_id: self.model_id,
            merkle_root: self.merkle_root,
            policy_id: self.policy_id,
            tier: enum_from_string(&self.tier)?,
            outcome: self.outcome,
            token_id: self.token_id,
            issuer_id: self.issuer_id,
            subject_commitment: self.subject_commitment,
        })
    }
}

fn raw_receipt_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawReceipt> {
    Ok(RawReceipt {
        receipt_id: row.get(0)?,
        timestamp: row.get(1)?,
        action: row.get(2)?,
        model_id: row.get(3)?,
        merkle_root: row.get(4)?,
        policy_id: row.get(5)?,
        tier: row.get(6)?,
        outcome: row.get(7)?,
        token_id: row.get(8)?,
        issuer_id: row.get(9)?,
        subject_commitment: row.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::issue_attestation_token;
    use crate::rulepack::AssuranceLevel;
    use isidore_crypto::hash::sha256_hex;
    use isidore_crypto::sign::KeyPair;
    use std::collections::BTreeSet;

    fn sample_token() -> ComplianceAttestationToken {
        let keypair = KeyPair::generate("ed25519").expect("keypair");
        let commitment = sha256_hex(b"opaque-subject");
        issue_attestation_token(
            "iap.example",
            "k1",
            &keypair,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            3_600,
            1_800_000_000,
        )
        .expect("issue token")
    }

    fn sample_root() -> String {
        "a".repeat(64)
    }

    #[test]
    fn append_and_count_roundtrip() {
        let ledger = ReceiptLedger::open_in_memory().expect("ledger");
        assert_eq!(ledger.count().expect("count"), 0);

        let token = sample_token();
        let receipt = ledger
            .append(
                TransferAction::Download,
                "lab/frontier-120b",
                &sample_root(),
                "trace-act-hr11301-2026-12",
                ComplianceTier::Covered,
                "allowed_attested",
                Some(&token),
                1_800_000_100,
            )
            .expect("append");

        assert_eq!(receipt.timestamp, 1_800_000_100);
        assert_eq!(receipt.action, TransferAction::Download);
        assert_eq!(receipt.tier, ComplianceTier::Covered);
        assert_eq!(receipt.model_id, "lab/frontier-120b");
        assert_eq!(receipt.token_id.as_deref(), Some(token.token_id.as_str()));
        assert_eq!(receipt.issuer_id.as_deref(), Some(token.issuer_id.as_str()));
        assert_eq!(
            receipt.subject_commitment.as_deref(),
            Some(token.subject_commitment.as_str())
        );
        assert_eq!(ledger.count().expect("count"), 1);
    }

    #[test]
    fn list_recent_returns_newest_first_and_limits() {
        let ledger = ReceiptLedger::open_in_memory().expect("ledger");
        for (index, outcome) in ["first", "second", "third"].iter().enumerate() {
            ledger
                .append(
                    TransferAction::Download,
                    "lab/model",
                    &sample_root(),
                    "policy-x",
                    ComplianceTier::Open,
                    outcome,
                    None,
                    1_800_000_000 + index as i64,
                )
                .expect("append");
        }

        let recent = ledger.list_recent(2).expect("list");
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].outcome, "third");
        assert_eq!(recent[1].outcome, "second");
        assert_eq!(ledger.list_recent(10).expect("list all").len(), 3);
        assert!(ledger.list_recent(0).expect("none").is_empty());
        assert_eq!(ledger.count().expect("count"), 3);
    }

    #[test]
    fn receipt_has_zero_pii_keys() {
        let ledger = ReceiptLedger::open_in_memory().expect("ledger");
        let token = sample_token();
        let receipt = ledger
            .append(
                TransferAction::Upload,
                "lab/model",
                &sample_root(),
                "eu-ai-act-gpai",
                ComplianceTier::Covered,
                "allowed_attested",
                Some(&token),
                1_800_000_200,
            )
            .expect("append");

        let value = serde_json::to_value(&receipt).expect("serialize receipt");
        let keys: BTreeSet<&str> = value
            .as_object()
            .expect("receipt object")
            .keys()
            .map(String::as_str)
            .collect();
        let expected: BTreeSet<&str> = [
            "receipt_id",
            "timestamp",
            "action",
            "model_id",
            "merkle_root",
            "policy_id",
            "tier",
            "outcome",
            "token_id",
            "issuer_id",
            "subject_commitment",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected);

        for forbidden in [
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
        ] {
            assert!(value.get(forbidden).is_none(), "PII key {forbidden} leaked");
        }

        let raw = serde_json::to_string(&receipt).expect("stringify");
        assert!(!raw.contains('@'), "receipt must not contain an email");
    }

    #[test]
    fn append_rejects_missing_or_invalid_fields() {
        let ledger = ReceiptLedger::open_in_memory().expect("ledger");

        assert!(ledger
            .append(
                TransferAction::Download,
                "   ",
                &sample_root(),
                "policy-x",
                ComplianceTier::Open,
                "outcome",
                None,
                0,
            )
            .is_err());
        assert!(ledger
            .append(
                TransferAction::Download,
                "lab/model",
                &sample_root(),
                "",
                ComplianceTier::Open,
                "outcome",
                None,
                0,
            )
            .is_err());
        assert!(ledger
            .append(
                TransferAction::Download,
                "lab/model",
                "not-a-digest",
                "policy-x",
                ComplianceTier::Open,
                "outcome",
                None,
                0,
            )
            .is_err());
        assert_eq!(ledger.count().expect("count"), 0);
    }

    #[test]
    fn receipt_ids_are_unique_under_rapid_appends() {
        let ledger = ReceiptLedger::open_in_memory().expect("ledger");
        let mut seen = BTreeSet::new();
        for _ in 0..64 {
            let receipt = ledger
                .append(
                    TransferAction::Download,
                    "lab/model",
                    &sample_root(),
                    "policy-x",
                    ComplianceTier::Open,
                    "allowed",
                    None,
                    1_800_000_000,
                )
                .expect("append");
            assert!(receipt.receipt_id.starts_with("rcpt_"));
            assert_eq!(receipt.receipt_id.len(), "rcpt_".len() + 24);
            assert!(
                seen.insert(receipt.receipt_id.clone()),
                "receipt_id collision on {}",
                receipt.receipt_id
            );
        }
        assert_eq!(seen.len(), 64);
        assert_eq!(ledger.count().expect("count"), 64);
    }

    #[test]
    fn concurrent_appends_produce_unique_ids() {
        use std::sync::Arc;
        let ledger = Arc::new(ReceiptLedger::open_in_memory().expect("ledger"));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let ledger = Arc::clone(&ledger);
            handles.push(std::thread::spawn(move || {
                let mut ids = Vec::new();
                for _ in 0..8 {
                    let receipt = ledger
                        .append(
                            TransferAction::Download,
                            "lab/model",
                            &sample_root(),
                            "policy-x",
                            ComplianceTier::Open,
                            "allowed",
                            None,
                            1_800_000_000,
                        )
                        .expect("append");
                    ids.push(receipt.receipt_id);
                }
                ids
            }));
        }
        let mut seen = BTreeSet::new();
        for handle in handles {
            for id in handle.join().expect("thread") {
                assert!(seen.insert(id.clone()), "receipt_id collision on {id}");
            }
        }
        assert_eq!(seen.len(), 64);
        assert_eq!(ledger.count().expect("count"), 64);
    }

    #[test]
    fn ledger_persists_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("receipts.db");

        {
            let ledger = ReceiptLedger::open(&path).expect("open");
            ledger
                .append(
                    TransferAction::Download,
                    "lab/model",
                    &sample_root(),
                    "policy-x",
                    ComplianceTier::Covered,
                    "allowed_attested",
                    Some(&sample_token()),
                    1_800_000_300,
                )
                .expect("append");
            assert_eq!(ledger.count().expect("count"), 1);
        }

        let reopened = ReceiptLedger::open(&path).expect("reopen");
        assert_eq!(reopened.count().expect("count"), 1);
        let recent = reopened.list_recent(10).expect("list");
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].model_id, "lab/model");
        assert_eq!(recent[0].tier, ComplianceTier::Covered);
    }
}
