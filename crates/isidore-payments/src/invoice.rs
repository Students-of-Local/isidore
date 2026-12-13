#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Invoice-bound, replay-proof HTTP 402 EVM payments and signed micropayment vouchers.
//!
//! A provider publishes a [`PricingSchedule`], issues a signed [`InferenceInvoice`]
//! bound to one model, one token budget, one EVM recipient, and one on-chain
//! invoice hash, and accepts either an on-chain transaction proof or an
//! off-chain [`CryptoPaymentProof`] voucher. Every proof carries a replay key
//! that is recorded in an atomic SQLite WAL [`SpentPaymentStore`], so a
//! duplicate redemption fails at the database primary key instead of racing a
//! check-then-act window.
//!
//! EVM identifiers are validated before use, signatures cover the canonical
//! JSON encoding of the signable payload, and every failure is a typed
//! [`PaymentError`]. Nothing here holds funds or private keys.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
use base64::Engine;
use isidore_crypto::hash::canonical_json_bytes;
use isidore_crypto::security::{
    validate_digest_hex, validate_evm_address, validate_tx_hash, SecurityError,
};
use isidore_crypto::sign::{sign_payload, verify_payload, KeyPair, DEFAULT_SIG_ALG};
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection, ErrorCode};
use serde_json::{Map, Value};
use sha3::{Digest, Keccak256};
use thiserror::Error;

/// `keccak256("Transfer(address,address,uint256)")`, the ERC-20 `Transfer` log topic.
pub const ERC20_TRANSFER_TOPIC: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/// `keccak256("Paid(bytes32,address,address,uint256)")`, the payment router's
/// invoice-bound settlement event topic. Tests assert this pinned value against
/// [`Keccak256`] so the constant can never drift from its preimage.
pub const PAYMENT_ROUTER_PAID_TOPIC: &str =
    "0x37db9851b6c9a32f8ddcf4734e6526de7c85268ef735f7883ea70dc8a39c9c85";

/// Payment proof method for a mined on-chain EVM transaction.
pub const ONCHAIN_TX_METHOD: &str = "onchain_tx";

/// Payment proof method for an instantly verified signed off-chain voucher.
pub const SIGNED_VOUCHER_METHOD: &str = "signed_voucher";

/// Hard limit for a decoded payment proof header, mirroring the Python guard.
pub const MAX_PAYMENT_HEADER_BYTES: usize = 16 * 1024;

const SUPPORTED_ASSETS: [&str; 2] = ["ETH", "USDC"];

/// Typed failure for invoice issuance, proof verification, and replay storage.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PaymentError {
    /// Malformed input, bad pricing configuration, or an unusable payment store.
    #[error("{0}")]
    Invalid(String),
    /// A transaction hash or voucher id was already redeemed.
    #[error("{0}")]
    Replay(String),
    /// An EVM JSON-RPC interaction failed.
    #[error("{0}")]
    Rpc(String),
    /// A signature, expiry window, or payment field failed verification.
    #[error("{0}")]
    Verification(String),
}

impl From<SecurityError> for PaymentError {
    fn from(err: SecurityError) -> Self {
        Self::Invalid(err.to_string())
    }
}

/// Canonical USDC token contracts on the major EVM networks.
pub fn default_usdc_contract(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        1 => Some("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
        8453 => Some("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        42161 => Some("0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
        10 => Some("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"),
        137 => Some("0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"),
        _ => None,
    }
}

/// On-chain invoice binding: `"0x"` followed by the lowercase hex of
/// `Keccak256(invoice_id)`.
///
/// A payment router can emit this 32-byte value in an event so a settlement is
/// cryptographically tied to exactly one invoice id.
pub fn invoice_id_hash_hex(invoice_id: &str) -> String {
    let digest = Keccak256::digest(invoice_id.as_bytes());
    format!("0x{}", hex::encode(digest))
}

/// Build a wallet-compatible EIP-681 payment URI.
///
/// ETH uses the native `value` form; ERC-20 assets use the `transfer`
/// function form with the resolved token contract (explicit contract first,
/// then the canonical USDC contract for the chain, then the native fallback).
/// The output matches `spec/conformance_v1.json` byte for byte.
pub fn build_eip681_uri(
    recipient: &str,
    asset: &str,
    chain_id: u64,
    amount_atomic: u128,
    token_contract: Option<&str>,
) -> Result<String, PaymentError> {
    let recipient = validate_evm_address(recipient)?;
    let asset = asset.trim().to_ascii_uppercase();
    if asset == "ETH" {
        return Ok(format!(
            "ethereum:{recipient}@{chain_id}?value={amount_atomic}"
        ));
    }
    let resolved = token_contract
        .map(str::trim)
        .filter(|contract| !contract.is_empty())
        .or_else(|| default_usdc_contract(chain_id));
    match resolved {
        Some(contract) => {
            let contract = validate_evm_address(contract)?;
            Ok(format!(
                "ethereum:{contract}@{chain_id}/transfer?address={recipient}&uint256={amount_atomic}"
            ))
        }
        None => Ok(format!(
            "ethereum:{recipient}@{chain_id}?value={amount_atomic}"
        )),
    }
}

/// Provider-defined crypto pricing for P2P inference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricingSchedule {
    /// Provider EVM address that receives settlement.
    pub recipient_address: String,
    /// `"ETH"` or `"USDC"`.
    pub asset: String,
    /// EVM chain id the quote is valid on.
    pub chain_id: u64,
    /// Atomic units charged per 1000 requested tokens.
    pub price_per_1k_tokens_atomic: u128,
    /// Floor applied to every quote, in atomic units.
    pub min_request_atomic: u128,
    /// Explicit ERC-20 contract; empty resolves the canonical USDC contract.
    pub token_contract: String,
    /// Lifetime of an issued invoice, in seconds.
    pub invoice_ttl_seconds: i64,
}

impl PricingSchedule {
    /// Validate and construct a schedule.
    pub fn new(
        recipient_address: impl Into<String>,
        asset: impl Into<String>,
        chain_id: u64,
        price_per_1k_tokens_atomic: u128,
        min_request_atomic: u128,
        token_contract: impl Into<String>,
        invoice_ttl_seconds: i64,
    ) -> Result<Self, PaymentError> {
        let token_contract = token_contract.into().trim().to_owned();
        let schedule = Self {
            recipient_address: recipient_address.into().trim().to_owned(),
            asset: asset.into().trim().to_ascii_uppercase(),
            chain_id,
            price_per_1k_tokens_atomic,
            min_request_atomic,
            token_contract,
            invoice_ttl_seconds,
        };
        schedule.validate()?;
        Ok(schedule)
    }

    /// Re-check every invariant. [`Self::new`] and [`issue_invoice`] both call
    /// this so a struct literal cannot smuggle an unusable schedule into a quote.
    pub fn validate(&self) -> Result<(), PaymentError> {
        validate_evm_address(&self.recipient_address)?;
        let asset = self.asset.trim().to_ascii_uppercase();
        if !SUPPORTED_ASSETS.contains(&asset.as_str()) {
            return Err(PaymentError::Invalid(format!(
                "Unsupported asset '{asset}'; supported: {SUPPORTED_ASSETS:?}."
            )));
        }
        let contract = self.token_contract.trim();
        if !contract.is_empty() {
            validate_evm_address(contract)?;
        }
        if self.invoice_ttl_seconds < 0 {
            return Err(PaymentError::Invalid(
                "invoice_ttl_seconds cannot be negative.".to_owned(),
            ));
        }
        Ok(())
    }

    /// True when the provider charges nothing at all.
    pub fn is_free(&self) -> bool {
        self.price_per_1k_tokens_atomic == 0 && self.min_request_atomic == 0
    }

    /// The ERC-20 contract used by quotes: explicit, then chain default, then
    /// empty for native asset or unsupported chain.
    pub fn resolved_token_contract(&self) -> String {
        if self.asset.trim().eq_ignore_ascii_case("ETH") {
            return String::new();
        }
        let configured = self.token_contract.trim();
        if !configured.is_empty() {
            return configured.to_owned();
        }
        default_usdc_contract(self.chain_id)
            .unwrap_or_default()
            .to_owned()
    }

    /// Ceiling-rounded price for `max_tokens`, floored at the minimum request.
    pub fn quote_amount_atomic(&self, max_tokens: u64) -> Result<u128, PaymentError> {
        if max_tokens == 0 {
            return Err(PaymentError::Invalid(
                "max_tokens must be positive.".to_owned(),
            ));
        }
        let scaled = u128::from(max_tokens)
            .checked_mul(self.price_per_1k_tokens_atomic)
            .and_then(|product| product.checked_add(999))
            .ok_or_else(|| PaymentError::Invalid("Invoice amount overflows u128.".to_owned()))?
            / 1000;
        Ok(scaled.max(self.min_request_atomic))
    }
}

/// Provider-signed HTTP 402 quote bound to one model, one token budget, one EVM
/// recipient, and one on-chain invoice hash.
///
/// The signature covers [`Self::signable_payload`], including
/// `min_block_number` whenever it is non-zero, so the historical-replay floor
/// is cryptographically bound to the quote and cannot be stripped or zeroed in
/// transit. `invoice_hash` remains a derived checkout-time field bound through
/// [`Self::invoice_id`] and the on-chain payment event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InferenceInvoice {
    /// Opaque `inv_...` identifier.
    pub invoice_id: String,
    /// Model identifier the quote is bound to.
    pub model_id: String,
    /// Lowercase hex Merkle root of the model manifest.
    pub merkle_root: String,
    /// Maximum completion tokens the quote covers.
    pub max_tokens: u64,
    /// Provider EVM address that receives settlement.
    pub recipient_address: String,
    /// `"ETH"` or `"USDC"`.
    pub asset: String,
    /// EVM chain id the payment must settle on.
    pub chain_id: u64,
    /// Exact amount due, in atomic units.
    pub amount_atomic: u128,
    /// ERC-20 contract for token settlements; empty for native ETH.
    pub token_contract: String,
    /// Unix issuance time in seconds.
    pub issued_at: i64,
    /// Unix expiry time in seconds.
    pub expires_at: i64,
    /// Provider public key that signed the invoice.
    pub provider_public_key: String,
    /// Base64 signature over [`Self::signable_payload`].
    pub signature: String,
    /// Signature algorithm for `provider_public_key`.
    pub sig_alg: String,
    /// `0x` + lowercase `keccak256(invoice_id)`.
    pub invoice_hash: String,
    /// First block that may settle this invoice; `0` allows any block.
    pub min_block_number: u64,
}

impl InferenceInvoice {
    /// Canonical payload covered by the provider signature, byte-compatible
    /// with the Python `InferenceInvoice.signable_payload` mapping.
    pub fn signable_payload(&self) -> Result<Value, PaymentError> {
        let mut payload = Map::new();
        payload.insert(
            "invoice_id".to_owned(),
            Value::String(self.invoice_id.clone()),
        );
        payload.insert("model_id".to_owned(), Value::String(self.model_id.clone()));
        payload.insert(
            "merkle_root".to_owned(),
            Value::String(self.merkle_root.clone()),
        );
        payload.insert("max_tokens".to_owned(), Value::from(self.max_tokens));
        payload.insert(
            "recipient_address".to_owned(),
            Value::String(self.recipient_address.clone()),
        );
        payload.insert("asset".to_owned(), Value::String(self.asset.clone()));
        payload.insert("chain_id".to_owned(), Value::from(self.chain_id));
        payload.insert(
            "amount_atomic".to_owned(),
            json_amount(self.amount_atomic, "amount_atomic")?,
        );
        payload.insert(
            "token_contract".to_owned(),
            Value::String(self.token_contract.clone()),
        );
        payload.insert("issued_at".to_owned(), Value::from(self.issued_at));
        payload.insert("expires_at".to_owned(), Value::from(self.expires_at));
        payload.insert(
            "provider_public_key".to_owned(),
            Value::String(self.provider_public_key.clone()),
        );
        if self.sig_alg != DEFAULT_SIG_ALG {
            payload.insert("sig_alg".to_owned(), Value::String(self.sig_alg.clone()));
        }
        // Bind the historical-replay floor into the signature whenever it is
        // set. A value of 0 is omitted so full backward compatibility with v1
        // conformance vectors (and invoices that allow any block) is kept.
        if self.min_block_number > 0 {
            payload.insert(
                "min_block_number".to_owned(),
                Value::from(self.min_block_number),
            );
        }
        Ok(Value::Object(payload))
    }

    /// Wire form: the signable payload plus `signature`, `invoice_hash` and
    /// `eip681_uri`.
    ///
    /// `invoice_hash` and `eip681_uri` are derived checkout-time fields, so
    /// adding them here never invalidates an already-signed invoice; it keeps
    /// them alive across a serialization round trip.
    pub fn to_value(&self) -> Result<Value, PaymentError> {
        let Value::Object(mut payload) = self.signable_payload()? else {
            return Err(PaymentError::Invalid(
                "Invoice payload must be a JSON object.".to_owned(),
            ));
        };
        payload.insert(
            "signature".to_owned(),
            Value::String(self.signature.clone()),
        );
        payload.insert(
            "invoice_hash".to_owned(),
            Value::String(self.invoice_hash.clone()),
        );
        if self.min_block_number > 0 {
            payload.insert(
                "min_block_number".to_owned(),
                Value::from(self.min_block_number),
            );
        }
        payload.insert("eip681_uri".to_owned(), Value::String(self.eip681_uri()?));
        Ok(Value::Object(payload))
    }

    /// Parse a wire-form invoice. `invoice_hash` is always recomputed from the
    /// invoice id so a tampered hash can never disagree with the signature
    /// payload, and `min_block_number` defaults to `0` when absent.
    pub fn from_value(data: Value) -> Result<Self, PaymentError> {
        let Value::Object(payload) = data else {
            return Err(PaymentError::Invalid(
                "Invoice payload must be a JSON object.".to_owned(),
            ));
        };
        let invoice_id = json_string(&payload, "invoice_id")?;
        let invoice_hash = invoice_id_hash_hex(&invoice_id);
        let min_block_number = if payload.contains_key("min_block_number") {
            json_u64(&payload, "min_block_number")?
        } else {
            0
        };
        let token_contract = json_optional_string(&payload, "token_contract");
        Ok(Self {
            invoice_id,
            model_id: json_string(&payload, "model_id")?,
            merkle_root: json_string(&payload, "merkle_root")?.to_ascii_lowercase(),
            max_tokens: json_u64(&payload, "max_tokens")?,
            recipient_address: validate_evm_address(&json_string(&payload, "recipient_address")?)?,
            asset: json_string(&payload, "asset")?.trim().to_ascii_uppercase(),
            chain_id: json_u64(&payload, "chain_id")?,
            amount_atomic: json_u128(&payload, "amount_atomic")?,
            token_contract,
            issued_at: json_i64(&payload, "issued_at")?,
            expires_at: json_i64(&payload, "expires_at")?,
            provider_public_key: json_string(&payload, "provider_public_key")?,
            signature: json_optional_string(&payload, "signature"),
            sig_alg: json_sig_alg(&payload),
            invoice_hash,
            min_block_number,
        })
    }

    /// Standard EIP-681 payment URI for this quote.
    pub fn eip681_uri(&self) -> Result<String, PaymentError> {
        let contract = self.token_contract.trim();
        build_eip681_uri(
            &self.recipient_address,
            &self.asset,
            self.chain_id,
            self.amount_atomic,
            if contract.is_empty() {
                None
            } else {
                Some(contract)
            },
        )
    }

    /// Bind the quote to a minimum settlement block for historical replay
    /// protection on the EVM verifier.
    pub fn with_min_block_number(mut self, min_block_number: u64) -> Self {
        self.min_block_number = min_block_number;
        self
    }
}

/// Issue a signed invoice for `max_tokens`, priced by `pricing`, with
/// `min_block_number = 0`.
///
/// `now` overrides the wall clock for deterministic tests; `None` uses the
/// current Unix time.
pub fn issue_invoice(
    model_id: &str,
    merkle_root: &str,
    max_tokens: u64,
    pricing: &PricingSchedule,
    provider_key: &KeyPair,
    now: Option<i64>,
) -> Result<InferenceInvoice, PaymentError> {
    issue_invoice_with_min_block(
        model_id,
        merkle_root,
        max_tokens,
        pricing,
        provider_key,
        0,
        now,
    )
}

/// Issue a signed invoice with `min_block_number` bound into the cryptographic
/// signature before signing.
#[allow(clippy::too_many_arguments)]
pub fn issue_invoice_with_min_block(
    model_id: &str,
    merkle_root: &str,
    max_tokens: u64,
    pricing: &PricingSchedule,
    provider_key: &KeyPair,
    min_block_number: u64,
    now: Option<i64>,
) -> Result<InferenceInvoice, PaymentError> {
    pricing.validate()?;
    let model_id = model_id.trim();
    if model_id.is_empty() {
        return Err(PaymentError::Invalid(
            "model_id must not be empty.".to_owned(),
        ));
    }
    let merkle_root = validate_digest_hex(merkle_root)?;
    let issued_at = now.unwrap_or_else(current_unix);
    let expires_at = issued_at
        .checked_add(pricing.invoice_ttl_seconds)
        .ok_or_else(|| PaymentError::Invalid("Invoice expiry overflows i64.".to_owned()))?;
    let invoice_id = format!("inv_{}", fresh_hex_id());
    let token_contract = pricing.resolved_token_contract();
    let mut invoice = InferenceInvoice {
        invoice_hash: invoice_id_hash_hex(&invoice_id),
        invoice_id,
        model_id: model_id.to_owned(),
        merkle_root,
        max_tokens,
        recipient_address: pricing.recipient_address.clone(),
        asset: pricing.asset.trim().to_ascii_uppercase(),
        chain_id: pricing.chain_id,
        amount_atomic: pricing.quote_amount_atomic(max_tokens)?,
        token_contract,
        issued_at,
        expires_at,
        provider_public_key: provider_key.public_key_b64.clone(),
        signature: String::new(),
        sig_alg: provider_key.sig_alg.clone(),
        min_block_number,
    };
    let payload = invoice.signable_payload()?;
    invoice.signature = sign_payload(&payload, provider_key.private_key_b64(), &invoice.sig_alg)
        .map_err(|err| PaymentError::Invalid(format!("Invoice signing failed: {err}.")))?;
    Ok(invoice)
}

/// Verify that `invoice` was signed by `expected_provider_pub` and has not
/// expired at `now` (or the wall clock when `now` is `None`).
pub fn verify_invoice_signature(
    invoice: &InferenceInvoice,
    expected_provider_pub: &str,
    now: Option<i64>,
) -> Result<(), PaymentError> {
    if invoice.provider_public_key != expected_provider_pub {
        return Err(PaymentError::Verification(
            "Invoice was not issued by this provider node.".to_owned(),
        ));
    }
    let payload = invoice.signable_payload()?;
    let verified = verify_payload(
        &payload,
        &invoice.signature,
        expected_provider_pub,
        &invoice.sig_alg,
    )
    .map_err(|err| PaymentError::Verification(err.to_string()))?;
    if !verified {
        return Err(PaymentError::Verification(format!(
            "Invoice '{}' signature verification failed.",
            invoice.sig_alg
        )));
    }
    let current = now.unwrap_or_else(current_unix);
    if invoice.expires_at <= current {
        return Err(PaymentError::Verification(
            "Invoice has expired; request a new quote.".to_owned(),
        ));
    }
    Ok(())
}

/// Zero-PII proof of payment sent in the `X-HF-Payment-Proof` header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CryptoPaymentProof {
    /// Invoice this proof settles.
    pub invoice_id: String,
    /// [`ONCHAIN_TX_METHOD`] or [`SIGNED_VOUCHER_METHOD`].
    pub method: String,
    /// EVM chain id the proof was created for.
    pub chain_id: u64,
    /// `"ETH"` or `"USDC"`.
    pub asset: String,
    /// Amount paid, in atomic units.
    pub amount_atomic: u128,
    /// Provider EVM address that was paid.
    pub recipient_address: String,
    /// Mined transaction hash for on-chain proofs, else empty.
    pub tx_hash: String,
    /// Unique voucher identifier for signed vouchers, else empty.
    pub voucher_id: String,
    /// Base64 payer channel public key for signed vouchers, else empty.
    pub payer_public_key: String,
    /// Base64 signature over [`Self::signable_payload`].
    pub signature: String,
    /// Signature algorithm for `payer_public_key`.
    pub sig_alg: String,
}

impl CryptoPaymentProof {
    /// Replay key recorded by [`SpentPaymentStore`]: `tx:<chain>:<hash>` for
    /// on-chain proofs or `voucher:<id>` for signed vouchers.
    pub fn replay_key(&self) -> Result<String, PaymentError> {
        match self.method.as_str() {
            ONCHAIN_TX_METHOD => Ok(format!(
                "tx:{}:{}",
                self.chain_id,
                validate_tx_hash(&self.tx_hash)?
            )),
            SIGNED_VOUCHER_METHOD => {
                let voucher_id = self.voucher_id.trim();
                if voucher_id.is_empty() {
                    return Err(PaymentError::Invalid(
                        "Signed voucher proof requires a non-empty voucher_id.".to_owned(),
                    ));
                }
                Ok(format!("voucher:{voucher_id}"))
            }
            other => Err(PaymentError::Invalid(format!(
                "Unsupported payment proof method '{other}'."
            ))),
        }
    }

    /// Canonical payload covered by the payer signature, byte-compatible with
    /// the Python `CryptoPaymentProof.signable_payload` mapping.
    pub fn signable_payload(&self) -> Result<Value, PaymentError> {
        let mut payload = Map::new();
        payload.insert(
            "invoice_id".to_owned(),
            Value::String(self.invoice_id.clone()),
        );
        payload.insert("method".to_owned(), Value::String(self.method.clone()));
        payload.insert("chain_id".to_owned(), Value::from(self.chain_id));
        payload.insert(
            "asset".to_owned(),
            Value::String(self.asset.to_ascii_uppercase()),
        );
        payload.insert(
            "amount_atomic".to_owned(),
            json_amount(self.amount_atomic, "amount_atomic")?,
        );
        payload.insert(
            "recipient_address".to_owned(),
            Value::String(self.recipient_address.clone()),
        );
        payload.insert("tx_hash".to_owned(), Value::String(self.tx_hash.clone()));
        payload.insert(
            "voucher_id".to_owned(),
            Value::String(self.voucher_id.clone()),
        );
        payload.insert(
            "payer_public_key".to_owned(),
            Value::String(self.payer_public_key.clone()),
        );
        if self.sig_alg != DEFAULT_SIG_ALG {
            payload.insert("sig_alg".to_owned(), Value::String(self.sig_alg.clone()));
        }
        Ok(Value::Object(payload))
    }

    /// Wire form: the signable payload plus `signature`.
    pub fn to_value(&self) -> Result<Value, PaymentError> {
        let Value::Object(mut payload) = self.signable_payload()? else {
            return Err(PaymentError::Invalid(
                "Payment proof payload must be a JSON object.".to_owned(),
            ));
        };
        payload.insert(
            "signature".to_owned(),
            Value::String(self.signature.clone()),
        );
        Ok(Value::Object(payload))
    }

    /// Parse a decoded payment proof object, failing closed on an unknown
    /// method or an invalid EVM recipient address.
    pub fn from_value(data: Value) -> Result<Self, PaymentError> {
        let Value::Object(payload) = data else {
            return Err(PaymentError::Invalid(
                "Payment proof must be a JSON object.".to_owned(),
            ));
        };
        let method = json_string(&payload, "method")?.trim().to_owned();
        if method != ONCHAIN_TX_METHOD && method != SIGNED_VOUCHER_METHOD {
            return Err(PaymentError::Invalid(format!(
                "Unsupported payment proof method '{method}'."
            )));
        }
        let asset = json_string(&payload, "asset")?.trim().to_ascii_uppercase();
        if asset.is_empty() {
            return Err(PaymentError::Invalid(
                "Payment proof asset must not be empty.".to_owned(),
            ));
        }
        Ok(Self {
            invoice_id: json_string(&payload, "invoice_id")?,
            method,
            chain_id: json_u64(&payload, "chain_id")?,
            asset,
            amount_atomic: json_u128(&payload, "amount_atomic")?,
            recipient_address: validate_evm_address(&json_string(&payload, "recipient_address")?)?,
            tx_hash: json_optional_string(&payload, "tx_hash"),
            voucher_id: json_optional_string(&payload, "voucher_id"),
            payer_public_key: json_optional_string(&payload, "payer_public_key"),
            signature: json_optional_string(&payload, "signature"),
            sig_alg: json_sig_alg(&payload),
        })
    }
}

/// Create an instant signed micropayment voucher bound to `invoice`.
pub fn create_signed_voucher_proof(
    invoice: &InferenceInvoice,
    payer_key: &KeyPair,
) -> Result<CryptoPaymentProof, PaymentError> {
    let mut proof = CryptoPaymentProof {
        invoice_id: invoice.invoice_id.clone(),
        method: SIGNED_VOUCHER_METHOD.to_owned(),
        chain_id: invoice.chain_id,
        asset: invoice.asset.to_ascii_uppercase(),
        amount_atomic: invoice.amount_atomic,
        recipient_address: invoice.recipient_address.clone(),
        tx_hash: String::new(),
        voucher_id: format!("vch_{}", fresh_hex_id()),
        payer_public_key: payer_key.public_key_b64.clone(),
        signature: String::new(),
        sig_alg: payer_key.sig_alg.clone(),
    };
    let payload = proof.signable_payload()?;
    proof.signature = sign_payload(&payload, payer_key.private_key_b64(), &payer_key.sig_alg)
        .map_err(|err| PaymentError::Invalid(format!("Payment voucher signing failed: {err}.")))?;
    Ok(proof)
}

/// Create an on-chain transaction proof for `invoice`.
pub fn create_onchain_tx_proof(
    invoice: &InferenceInvoice,
    tx_hash: &str,
) -> Result<CryptoPaymentProof, PaymentError> {
    Ok(CryptoPaymentProof {
        invoice_id: invoice.invoice_id.clone(),
        method: ONCHAIN_TX_METHOD.to_owned(),
        chain_id: invoice.chain_id,
        asset: invoice.asset.to_ascii_uppercase(),
        amount_atomic: invoice.amount_atomic,
        recipient_address: invoice.recipient_address.clone(),
        tx_hash: validate_tx_hash(tx_hash)?,
        voucher_id: String::new(),
        payer_public_key: String::new(),
        signature: String::new(),
        sig_alg: DEFAULT_SIG_ALG.to_owned(),
    })
}

/// Encode a payment proof as URL-safe base64 canonical JSON for the
/// `X-HF-Payment-Proof` header.
pub fn encode_payment_header(proof: &CryptoPaymentProof) -> Result<String, PaymentError> {
    let value = proof.to_value()?;
    Ok(URL_SAFE.encode(canonical_json_bytes(&value)))
}

/// Decode a payment proof header, rejecting anything over 16 KiB or malformed.
///
/// Both padded and unpadded URL-safe and standard base64 alphabets are
/// accepted so clients written against the Python implementation interoperate.
pub fn decode_payment_header(header_value: &str) -> Result<CryptoPaymentProof, PaymentError> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() {
        return Err(PaymentError::Invalid(
            "Malformed payment proof header: empty value.".to_owned(),
        ));
    }
    if trimmed.len() > MAX_PAYMENT_HEADER_BYTES.saturating_mul(2) {
        return Err(PaymentError::Invalid(
            "Payment proof header exceeds 16 KiB limit.".to_owned(),
        ));
    }
    let raw = decode_base64(trimmed)?;
    if raw.len() > MAX_PAYMENT_HEADER_BYTES {
        return Err(PaymentError::Invalid(
            "Payment proof header exceeds 16 KiB limit.".to_owned(),
        ));
    }
    let value: Value = serde_json::from_slice(&raw)
        .map_err(|err| PaymentError::Invalid(format!("Malformed payment proof header: {err}.")))?;
    CryptoPaymentProof::from_value(value)
}

/// Offline verifier for signed off-chain micropayment vouchers.
#[derive(Debug, Clone, Default)]
pub struct SignedVoucherVerifier {
    /// Payer channel public keys this provider is willing to extend credit to.
    pub trusted_payer_pubkeys: HashSet<String>,
    /// When true, any cryptographically valid payer key is accepted.
    pub allow_any_valid_key: bool,
}

impl SignedVoucherVerifier {
    /// Build a verifier over `trusted_payer_pubkeys`.
    pub fn new(trusted_payer_pubkeys: HashSet<String>, allow_any_valid_key: bool) -> Self {
        Self {
            trusted_payer_pubkeys,
            allow_any_valid_key,
        }
    }

    /// Verify a signed voucher against `invoice`, failing closed on any
    /// mismatch, an untrusted payer key, or a bad signature.
    pub fn verify_payment(
        &self,
        invoice: &InferenceInvoice,
        proof: &CryptoPaymentProof,
    ) -> Result<(), PaymentError> {
        if proof.method != SIGNED_VOUCHER_METHOD {
            return Err(PaymentError::Verification(
                "SignedVoucherVerifier only accepts 'signed_voucher' proofs.".to_owned(),
            ));
        }
        if proof.invoice_id != invoice.invoice_id {
            return Err(PaymentError::Verification(
                "Payment voucher invoice_id does not match invoice.".to_owned(),
            ));
        }
        if proof.chain_id != invoice.chain_id || !proof.asset.eq_ignore_ascii_case(&invoice.asset) {
            return Err(PaymentError::Verification(
                "Payment voucher chain or asset does not match invoice.".to_owned(),
            ));
        }
        if !proof
            .recipient_address
            .eq_ignore_ascii_case(&invoice.recipient_address)
        {
            return Err(PaymentError::Verification(
                "Payment voucher recipient does not match provider EVM address.".to_owned(),
            ));
        }
        if proof.amount_atomic < invoice.amount_atomic {
            return Err(PaymentError::Verification(format!(
                "Payment voucher underpaid: got {}, required {}.",
                proof.amount_atomic, invoice.amount_atomic
            )));
        }
        if !self.allow_any_valid_key
            && !self.trusted_payer_pubkeys.contains(&proof.payer_public_key)
        {
            return Err(PaymentError::Verification(
                "Payer channel public key is not trusted by this provider.".to_owned(),
            ));
        }
        let payload = proof.signable_payload()?;
        let verified = verify_payload(
            &payload,
            &proof.signature,
            &proof.payer_public_key,
            &proof.sig_alg,
        )
        .map_err(|err| PaymentError::Verification(err.to_string()))?;
        if !verified {
            return Err(PaymentError::Verification(format!(
                "Payment voucher '{}' signature verification failed.",
                proof.sig_alg
            )));
        }
        Ok(())
    }
}

/// Atomic SQLite WAL replay store keyed by [`CryptoPaymentProof::replay_key`].
///
/// Marking a key inserts a row whose `TEXT PRIMARY KEY` enforces uniqueness
/// inside SQLite itself, so concurrent double-spends fail atomically with
/// [`PaymentError::Replay`] instead of racing a check-then-act window.
pub struct SpentPaymentStore {
    connection: Mutex<Connection>,
}

impl SpentPaymentStore {
    /// Open (or create) a file-backed store in WAL mode.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PaymentError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    PaymentError::Invalid(format!(
                        "Payment store directory '{}' rejected: {err}.",
                        parent.display()
                    ))
                })?;
            }
        }
        let connection = Connection::open(path).map_err(|err| {
            PaymentError::Invalid(format!(
                "Payment store '{}' rejected: {err}.",
                path.display()
            ))
        })?;
        Self::from_connection(connection)
    }

    /// Open an ephemeral in-memory store, mostly for tests and short-lived nodes.
    pub fn open_in_memory() -> Result<Self, PaymentError> {
        let connection = Connection::open_in_memory()
            .map_err(|err| PaymentError::Invalid(format!("Payment store open failed: {err}.")))?;
        Self::from_connection(connection)
    }

    fn from_connection(connection: Connection) -> Result<Self, PaymentError> {
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|err| {
                PaymentError::Invalid(format!("Payment store busy timeout rejected: {err}."))
            })?;
        let _mode: String = connection
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .map_err(|err| {
                PaymentError::Invalid(format!("Payment store WAL setup failed: {err}."))
            })?;
        connection
            .execute_batch("PRAGMA synchronous=FULL;")
            .map_err(|err| {
                PaymentError::Invalid(format!("Payment store durability setup failed: {err}."))
            })?;
        connection
            .execute(
                "CREATE TABLE IF NOT EXISTS spent_payments (
                    replay_key TEXT PRIMARY KEY NOT NULL,
                    invoice_id TEXT NOT NULL,
                    redeemed_at INTEGER NOT NULL
                )",
                [],
            )
            .map_err(|err| {
                PaymentError::Invalid(format!("Payment store schema setup failed: {err}."))
            })?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, PaymentError> {
        self.connection
            .lock()
            .map_err(|_| PaymentError::Invalid("Payment store lock is poisoned.".to_owned()))
    }

    /// True when `replay_key` was already redeemed.
    pub fn is_spent(&self, replay_key: &str) -> Result<bool, PaymentError> {
        if replay_key.trim().is_empty() {
            return Err(PaymentError::Invalid(
                "Replay key must not be empty.".to_owned(),
            ));
        }
        let connection = self.lock()?;
        let count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM spent_payments WHERE replay_key = ?1",
                params![replay_key],
                |row| row.get(0),
            )
            .map_err(|err| PaymentError::Invalid(format!("Payment store lookup failed: {err}.")))?;
        Ok(count > 0)
    }

    /// Atomically redeem `replay_key`, failing with [`PaymentError::Replay`]
    /// if it was already spent.
    pub fn mark_spent_atomic(
        &self,
        replay_key: &str,
        invoice_id: &str,
    ) -> Result<(), PaymentError> {
        if replay_key.trim().is_empty() {
            return Err(PaymentError::Invalid(
                "Replay key must not be empty.".to_owned(),
            ));
        }
        let connection = self.lock()?;
        match connection.execute(
            "INSERT INTO spent_payments (replay_key, invoice_id, redeemed_at)
             VALUES (?1, ?2, ?3)",
            params![replay_key, invoice_id, current_unix()],
        ) {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == ErrorCode::ConstraintViolation =>
            {
                Err(PaymentError::Replay(format!(
                    "Payment '{replay_key}' has already been redeemed (replay rejected)."
                )))
            }
            Err(err) => Err(PaymentError::Invalid(format!(
                "Payment store write failed: {err}."
            ))),
        }
    }
}

fn current_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn fresh_hex_id() -> String {
    let mut bytes = [0u8; 12];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn json_amount(value: u128, what: &str) -> Result<Value, PaymentError> {
    serde_json::Number::from_u128(value)
        .map(Value::Number)
        .ok_or_else(|| {
            PaymentError::Invalid(format!(
                "{what} {value} exceeds the canonical JSON integer range."
            ))
        })
}

fn json_string(payload: &Map<String, Value>, key: &str) -> Result<String, PaymentError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| PaymentError::Invalid(format!("Field '{key}' must be a string.")))
}

fn json_optional_string(payload: &Map<String, Value>, key: &str) -> String {
    payload
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn json_u64(payload: &Map<String, Value>, key: &str) -> Result<u64, PaymentError> {
    match payload.get(key) {
        Some(Value::Number(number)) => number.as_u64().ok_or_else(|| {
            PaymentError::Invalid(format!("Field '{key}' must be an unsigned 64-bit integer."))
        }),
        Some(Value::String(text)) => text.trim().parse::<u64>().map_err(|_| {
            PaymentError::Invalid(format!("Field '{key}' must be an unsigned 64-bit integer."))
        }),
        _ => Err(PaymentError::Invalid(format!(
            "Field '{key}' must be an unsigned 64-bit integer."
        ))),
    }
}

fn json_i64(payload: &Map<String, Value>, key: &str) -> Result<i64, PaymentError> {
    match payload.get(key) {
        Some(Value::Number(number)) => number.as_i64().ok_or_else(|| {
            PaymentError::Invalid(format!("Field '{key}' must be a signed 64-bit integer."))
        }),
        Some(Value::String(text)) => text.trim().parse::<i64>().map_err(|_| {
            PaymentError::Invalid(format!("Field '{key}' must be a signed 64-bit integer."))
        }),
        _ => Err(PaymentError::Invalid(format!(
            "Field '{key}' must be a signed 64-bit integer."
        ))),
    }
}

fn json_u128(payload: &Map<String, Value>, key: &str) -> Result<u128, PaymentError> {
    match payload.get(key) {
        Some(Value::Number(number)) => number.as_u64().map(u128::from).ok_or_else(|| {
            PaymentError::Invalid(format!(
                "Field '{key}' must be a non-negative integer within the JSON range."
            ))
        }),
        Some(Value::String(text)) => text.trim().parse::<u128>().map_err(|_| {
            PaymentError::Invalid(format!(
                "Field '{key}' must be a non-negative integer within the JSON range."
            ))
        }),
        _ => Err(PaymentError::Invalid(format!(
            "Field '{key}' must be a non-negative integer within the JSON range."
        ))),
    }
}

fn json_sig_alg(payload: &Map<String, Value>) -> String {
    let Some(alg) = payload.get("sig_alg").and_then(Value::as_str) else {
        return DEFAULT_SIG_ALG.to_owned();
    };
    let alg = alg.trim().to_ascii_lowercase();
    if alg.is_empty() {
        DEFAULT_SIG_ALG.to_owned()
    } else {
        alg
    }
}

fn decode_base64(input: &str) -> Result<Vec<u8>, PaymentError> {
    if let Ok(raw) = URL_SAFE.decode(input) {
        return Ok(raw);
    }
    if let Ok(raw) = STANDARD.decode(input) {
        return Ok(raw);
    }
    let normalized: String = input
        .chars()
        .map(|character| match character {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    STANDARD_NO_PAD
        .decode(normalized.trim_end_matches('='))
        .map_err(|err| PaymentError::Invalid(format!("Malformed payment proof header: {err}.")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const PROVIDER: &str = "0x243eeB1ae280044bcAA675185f1907477dfFd6a5";
    const OTHER_PROVIDER: &str = "0x1111111111111111111111111111111111111111";
    const MERKLE_ROOT: &str = concat!(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    fn provider_key() -> KeyPair {
        KeyPair::generate(DEFAULT_SIG_ALG).expect("ed25519 keypair")
    }

    fn usdc_pricing() -> PricingSchedule {
        PricingSchedule::new(PROVIDER, "USDC", 8453, 40_000, 10_000, "", 300)
            .expect("valid USDC pricing")
    }

    fn sample_invoice(now: i64) -> (InferenceInvoice, KeyPair) {
        let key = provider_key();
        let pricing = usdc_pricing();
        let invoice = issue_invoice(
            "community/llama-8b",
            MERKLE_ROOT,
            500,
            &pricing,
            &key,
            Some(now),
        )
        .expect("invoice issued");
        (invoice, key)
    }

    fn assert_verification_error(result: Result<(), PaymentError>, needle: &str) {
        match result {
            Err(PaymentError::Verification(message)) => {
                assert!(
                    message.contains(needle),
                    "expected '{needle}' in '{message}'"
                );
            }
            other => panic!("expected verification error containing '{needle}', got {other:?}"),
        }
    }

    /// Sign `invoice` after pinning `min_block_number`, mirroring a provider
    /// that knows its settlement floor when it issues the quote.
    fn signed_with_min_block(
        mut invoice: InferenceInvoice,
        key: &KeyPair,
        min_block_number: u64,
    ) -> InferenceInvoice {
        invoice.min_block_number = min_block_number;
        let payload = invoice.signable_payload().expect("signable payload");
        invoice.signature = sign_payload(&payload, key.private_key_b64(), &invoice.sig_alg)
            .expect("re-sign with min_block_number");
        invoice
    }

    #[test]
    fn pinned_topics_match_their_keccak_preimages() {
        let transfer = format!(
            "0x{}",
            hex::encode(Keccak256::digest(b"Transfer(address,address,uint256)"))
        );
        let paid = format!(
            "0x{}",
            hex::encode(Keccak256::digest(b"Paid(bytes32,address,address,uint256)"))
        );
        assert_eq!(ERC20_TRANSFER_TOPIC, transfer.as_str());
        assert_eq!(PAYMENT_ROUTER_PAID_TOPIC, paid.as_str());
    }

    #[test]
    fn eip681_matches_conformance_vectors() {
        assert_eq!(
            build_eip681_uri(PROVIDER, "ETH", 8453, 500_000_000_000_000, None).expect("ETH URI"),
            "ethereum:0x243eeB1ae280044bcAA675185f1907477dfFd6a5@8453?value=500000000000000"
        );
        assert_eq!(
            build_eip681_uri(PROVIDER, "USDC", 8453, 25_000, None).expect("USDC URI"),
            "ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer?address=0x243eeB1ae280044bcAA675185f1907477dfFd6a5&uint256=25000"
        );
        let contract = "0x2222222222222222222222222222222222222222";
        assert_eq!(
            build_eip681_uri(PROVIDER, "usdc", 1, 7, Some(contract)).expect("explicit contract"),
            format!("ethereum:{contract}@1/transfer?address={PROVIDER}&uint256=7")
        );
        assert_eq!(
            build_eip681_uri(PROVIDER, "USDC", 999, 7, None).expect("native fallback"),
            format!("ethereum:{PROVIDER}@999?value=7")
        );
        assert!(build_eip681_uri("0xnot-an-address", "ETH", 1, 1, None).is_err());
    }

    #[test]
    fn default_usdc_contracts_are_canonical() {
        assert_eq!(
            default_usdc_contract(1),
            Some("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
        );
        assert_eq!(
            default_usdc_contract(8453),
            Some("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
        );
        assert_eq!(
            default_usdc_contract(42161),
            Some("0xaf88d065e77c8cC2239327C5EDb3A432268e5831")
        );
        assert_eq!(
            default_usdc_contract(10),
            Some("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85")
        );
        assert_eq!(
            default_usdc_contract(137),
            Some("0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359")
        );
        assert_eq!(default_usdc_contract(999), None);
    }

    #[test]
    fn invoice_id_hash_is_keccak_of_the_id() {
        let invoice_id = "inv_00112233445566778899aabb";
        let expected = format!(
            "0x{}",
            hex::encode(Keccak256::digest(invoice_id.as_bytes()))
        );
        assert_eq!(invoice_id_hash_hex(invoice_id), expected);
        assert_eq!(expected.len(), 66);
    }

    #[test]
    fn pricing_validates_and_quotes() {
        let schedule = usdc_pricing();
        assert_eq!(schedule.asset, "USDC");
        assert_eq!(
            schedule.resolved_token_contract(),
            default_usdc_contract(8453).expect("Base USDC")
        );
        assert!(!schedule.is_free());
        assert_eq!(schedule.quote_amount_atomic(1).expect("floor"), 10_000);
        assert_eq!(schedule.quote_amount_atomic(1_000).expect("scaled"), 40_000);
        assert_eq!(
            schedule.quote_amount_atomic(1_001).expect("rounded"),
            40_040
        );
        assert!(schedule.quote_amount_atomic(0).is_err());

        let eth = PricingSchedule::new(PROVIDER, "eth", 1, 0, 0, "", 300).expect("ETH pricing");
        assert!(eth.is_free());
        assert_eq!(eth.resolved_token_contract(), "");

        assert!(PricingSchedule::new(PROVIDER, "DOGE", 1, 0, 0, "", 300).is_err());
        assert!(PricingSchedule::new("nope", "ETH", 1, 0, 0, "", 300).is_err());
        assert!(PricingSchedule::new(PROVIDER, "ETH", 1, 0, 0, "0xbad", 300).is_err());
        assert!(PricingSchedule::new(PROVIDER, "ETH", 1, 0, 0, "", -1).is_err());
    }

    #[test]
    fn issued_invoice_is_signed_bound_and_priced() {
        let now = 1_700_000_000;
        let (invoice, key) = sample_invoice(now);
        assert!(invoice.invoice_id.starts_with("inv_"));
        assert_eq!(invoice.model_id, "community/llama-8b");
        assert_eq!(invoice.merkle_root, MERKLE_ROOT);
        assert_eq!(invoice.max_tokens, 500);
        assert_eq!(invoice.amount_atomic, 20_000);
        assert_eq!(invoice.issued_at, now);
        assert_eq!(invoice.expires_at, now + 300);
        assert_eq!(invoice.min_block_number, 0);
        assert_eq!(
            invoice.invoice_hash,
            invoice_id_hash_hex(&invoice.invoice_id)
        );
        assert_eq!(invoice.provider_public_key, key.public_key_b64);
        assert!(!invoice.signature.is_empty());
        verify_invoice_signature(&invoice, &key.public_key_b64, Some(now))
            .expect("valid signature");
        assert_eq!(
            invoice.eip681_uri().expect("EIP-681"),
            build_eip681_uri(
                PROVIDER,
                "USDC",
                8453,
                20_000,
                Some(default_usdc_contract(8453).expect("Base USDC"))
            )
            .expect("EIP-681")
        );
    }

    #[test]
    fn invoice_signature_rejects_wrong_key_tampering_and_expiry() {
        let now = 1_700_000_000;
        let (invoice, key) = sample_invoice(now);

        let stranger = provider_key();
        assert_verification_error(
            verify_invoice_signature(&invoice, &stranger.public_key_b64, Some(now)),
            "not issued by this provider",
        );

        let mut tampered = invoice.clone();
        tampered.amount_atomic += 1;
        assert_verification_error(
            verify_invoice_signature(&tampered, &key.public_key_b64, Some(now)),
            "signature verification failed",
        );

        assert_verification_error(
            verify_invoice_signature(&invoice, &key.public_key_b64, Some(now + 300)),
            "expired",
        );

        let mut unsupported = invoice.clone();
        unsupported.sig_alg = "rsa".to_owned();
        assert_verification_error(
            verify_invoice_signature(&unsupported, &key.public_key_b64, Some(now)),
            "Unsupported signature algorithm",
        );
    }

    #[test]
    fn invoice_json_round_trip_preserves_signature() {
        let (invoice, key) = sample_invoice(1_700_000_000);
        let wire = invoice.to_value().expect("wire form");
        assert_eq!(
            wire.get("signature").and_then(Value::as_str),
            Some(invoice.signature.as_str())
        );
        assert_eq!(
            wire.get("eip681_uri").and_then(Value::as_str),
            Some(invoice.eip681_uri().expect("EIP-681").as_str())
        );
        let restored = InferenceInvoice::from_value(wire).expect("parsed");
        assert_eq!(
            restored.signable_payload().expect("restored payload"),
            invoice.signable_payload().expect("original payload")
        );
        assert_eq!(restored.invoice_hash, invoice.invoice_hash);
        verify_invoice_signature(&restored, &key.public_key_b64, Some(1_700_000_001))
            .expect("round-tripped signature");
    }

    #[test]
    fn invoice_wire_preserves_checkout_fields() {
        let (invoice, key) = sample_invoice(1_700_000_000);
        let invoice = signed_with_min_block(invoice, &key, 1_234_567);
        let wire = invoice.to_value().expect("wire form");
        assert_eq!(
            wire.get("invoice_hash").and_then(Value::as_str),
            Some(invoice.invoice_hash.as_str())
        );
        assert_eq!(
            wire.get("min_block_number").and_then(Value::as_u64),
            Some(1_234_567)
        );
        let restored = InferenceInvoice::from_value(wire).expect("parsed");
        assert_eq!(restored.invoice_hash, invoice.invoice_hash);
        assert_eq!(restored.min_block_number, 1_234_567);
        verify_invoice_signature(&restored, &key.public_key_b64, Some(1_700_000_001))
            .expect("round-tripped signature");
    }

    #[test]
    fn signed_min_block_number_is_bound_into_the_signature() {
        let now = 1_700_000_000;
        let (invoice, key) = sample_invoice(now);
        let invoice = signed_with_min_block(invoice, &key, 1_234_567);

        let payload = invoice.signable_payload().expect("payload");
        assert_eq!(
            payload.get("min_block_number").and_then(Value::as_u64),
            Some(1_234_567)
        );
        verify_invoice_signature(&invoice, &key.public_key_b64, Some(now))
            .expect("valid signed min_block_number");

        // Stripping or zeroing the signed floor must break verification.
        let mut stripped = invoice.clone();
        stripped.min_block_number = 0;
        assert_verification_error(
            verify_invoice_signature(&stripped, &key.public_key_b64, Some(now)),
            "signature verification failed",
        );

        let mut zeroed = invoice.clone();
        zeroed.min_block_number = 0;
        let wire = zeroed.to_value().expect("wire form");
        assert!(wire.get("min_block_number").is_none());
        assert_verification_error(
            verify_invoice_signature(&zeroed, &key.public_key_b64, Some(now)),
            "signature verification failed",
        );

        // A post-signing floor cannot be added to an invoice signed without one.
        let (unpinned, key) = sample_invoice(now);
        let mut upgraded = unpinned.clone();
        upgraded.min_block_number = 1_234_567;
        assert_verification_error(
            verify_invoice_signature(&upgraded, &key.public_key_b64, Some(now)),
            "signature verification failed",
        );
        verify_invoice_signature(&unpinned, &key.public_key_b64, Some(now))
            .expect("v1 invoice without min_block_number still verifies");
    }

    #[test]
    fn zero_min_block_number_stays_out_of_the_signed_payload() {
        let (invoice, _key) = sample_invoice(1_700_000_000);
        assert_eq!(invoice.min_block_number, 0);
        let payload = invoice.signable_payload().expect("payload");
        assert!(payload.get("min_block_number").is_none());
        let wire = invoice.to_value().expect("wire form");
        assert!(wire.get("min_block_number").is_none());
    }

    #[test]
    fn fresh_ids_are_random_hex_not_sequential() {
        let ids: HashSet<String> = (0..32).map(|_| fresh_hex_id()).collect();
        assert_eq!(ids.len(), 32);
        for id in &ids {
            assert_eq!(id.len(), 24);
            assert!(id.chars().all(|c| c.is_ascii_hexdigit()), "{id}");
        }
    }

    #[test]
    fn invoice_supports_post_quantum_signatures() {
        let key = KeyPair::generate("ml-dsa-65").expect("ml-dsa-65 keypair");
        let pricing = usdc_pricing();
        let invoice = issue_invoice(
            "community/pq",
            MERKLE_ROOT,
            1_000,
            &pricing,
            &key,
            Some(1_700_000_000),
        )
        .expect("PQ invoice");
        assert_eq!(invoice.sig_alg, "ml-dsa-65");
        verify_invoice_signature(&invoice, &key.public_key_b64, Some(1_700_000_000))
            .expect("PQ signature");
    }

    #[test]
    fn voucher_round_trip_with_trusted_and_any_key() {
        let (invoice, _) = sample_invoice(1_700_000_000);
        let payer = provider_key();
        let proof = create_signed_voucher_proof(&invoice, &payer).expect("voucher");
        assert_eq!(proof.method, SIGNED_VOUCHER_METHOD);
        assert!(proof.voucher_id.starts_with("vch_"));
        assert_eq!(proof.invoice_id, invoice.invoice_id);
        assert_eq!(proof.amount_atomic, invoice.amount_atomic);
        assert_eq!(proof.recipient_address, invoice.recipient_address);
        assert_eq!(proof.payer_public_key, payer.public_key_b64);
        assert_eq!(
            proof.replay_key().expect("replay key"),
            format!("voucher:{}", proof.voucher_id)
        );

        let trusted =
            SignedVoucherVerifier::new(HashSet::from([payer.public_key_b64.clone()]), false);
        trusted.verify_payment(&invoice, &proof).expect("trusted");
        let open = SignedVoucherVerifier::new(HashSet::new(), true);
        open.verify_payment(&invoice, &proof).expect("any key");
    }

    #[test]
    fn voucher_rejects_untrusted_payer_and_field_mismatches() {
        let (invoice, provider) = sample_invoice(1_700_000_000);
        let payer = provider_key();
        let proof = create_signed_voucher_proof(&invoice, &payer).expect("voucher");

        let stranger =
            SignedVoucherVerifier::new(HashSet::from([provider.public_key_b64.clone()]), false);
        assert_verification_error(stranger.verify_payment(&invoice, &proof), "not trusted");

        let verifier =
            SignedVoucherVerifier::new(HashSet::from([payer.public_key_b64.clone()]), false);

        let mut wrong_invoice = proof.clone();
        wrong_invoice.invoice_id = "inv_other".to_owned();
        assert_verification_error(
            verifier.verify_payment(&invoice, &wrong_invoice),
            "invoice_id does not match",
        );

        let mut wrong_chain = proof.clone();
        wrong_chain.chain_id = 1;
        assert_verification_error(
            verifier.verify_payment(&invoice, &wrong_chain),
            "chain or asset does not match",
        );

        let mut wrong_asset = proof.clone();
        wrong_asset.asset = "ETH".to_owned();
        assert_verification_error(
            verifier.verify_payment(&invoice, &wrong_asset),
            "chain or asset does not match",
        );

        let mut wrong_recipient = proof.clone();
        wrong_recipient.recipient_address = OTHER_PROVIDER.to_owned();
        assert_verification_error(
            verifier.verify_payment(&invoice, &wrong_recipient),
            "recipient does not match",
        );

        let mut underpaid = proof.clone();
        underpaid.amount_atomic = invoice.amount_atomic - 1;
        assert_verification_error(verifier.verify_payment(&invoice, &underpaid), "underpaid");

        let onchain = create_onchain_tx_proof(&invoice, &format!("0x{}", "ab".repeat(32)))
            .expect("on-chain proof");
        assert_verification_error(
            verifier.verify_payment(&invoice, &onchain),
            "only accepts 'signed_voucher'",
        );
    }

    #[test]
    fn voucher_rejects_tampered_signature_and_unknown_algorithm() {
        let (invoice, _) = sample_invoice(1_700_000_000);
        let payer = provider_key();
        let proof = create_signed_voucher_proof(&invoice, &payer).expect("voucher");
        let verifier =
            SignedVoucherVerifier::new(HashSet::from([payer.public_key_b64.clone()]), false);

        let mut tampered = proof.clone();
        let mut bytes = tampered.signature.into_bytes();
        bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };
        tampered.signature = String::from_utf8(bytes).expect("base64 text");
        assert_verification_error(
            verifier.verify_payment(&invoice, &tampered),
            "signature verification failed",
        );

        let mut unsupported = proof;
        unsupported.sig_alg = "rsa".to_owned();
        assert_verification_error(
            verifier.verify_payment(&invoice, &unsupported),
            "Unsupported signature algorithm",
        );
    }

    #[test]
    fn onchain_proof_normalizes_hash_and_rejects_bad_hashes() {
        let (invoice, _) = sample_invoice(1_700_000_000);
        let upper = format!("0x{}", "AB".repeat(32));
        let proof = create_onchain_tx_proof(&invoice, &upper).expect("on-chain proof");
        assert_eq!(proof.method, ONCHAIN_TX_METHOD);
        assert_eq!(proof.tx_hash, format!("0x{}", "ab".repeat(32)));
        assert_eq!(
            proof.replay_key().expect("replay key"),
            format!("tx:8453:0x{}", "ab".repeat(32))
        );
        assert!(create_onchain_tx_proof(&invoice, "0x1234").is_err());

        let mut voucher = create_signed_voucher_proof(&invoice, &provider_key()).expect("voucher");
        voucher.voucher_id.clear();
        assert!(voucher.replay_key().is_err());
    }

    #[test]
    fn payment_header_round_trips_across_base64_alphabets() {
        let (invoice, _) = sample_invoice(1_700_000_000);
        let payer = provider_key();
        let proof = create_signed_voucher_proof(&invoice, &payer).expect("voucher");

        let header = encode_payment_header(&proof).expect("encoded");
        assert!(!header.contains('+'));
        assert!(!header.contains('/'));
        assert_eq!(decode_payment_header(&header).expect("decoded"), proof);

        let standard = STANDARD.encode(canonical_json_bytes(
            &proof.to_value().expect("proof value"),
        ));
        assert_eq!(decode_payment_header(&standard).expect("standard"), proof);

        let unpadded = header.trim_end_matches('=');
        assert_eq!(decode_payment_header(unpadded).expect("unpadded"), proof);
    }

    #[test]
    fn payment_header_fails_closed_on_malformed_and_oversized_input() {
        assert!(decode_payment_header("").is_err());
        assert!(decode_payment_header("   ").is_err());
        assert!(decode_payment_header("!!!not-base64!!!").is_err());

        let empty_object = URL_SAFE.encode(b"{}");
        assert!(decode_payment_header(&empty_object).is_err());

        let bad_method = URL_SAFE.encode(
            serde_json::to_vec(&serde_json::json!({
                "invoice_id": "inv_x",
                "method": "cash",
                "chain_id": 8453,
                "asset": "USDC",
                "amount_atomic": 1,
                "recipient_address": PROVIDER,
            }))
            .expect("json"),
        );
        assert!(decode_payment_header(&bad_method).is_err());

        let oversized_body = format!("{{\"pad\":\"{}\"}}", "a".repeat(20_000));
        let oversized = URL_SAFE.encode(oversized_body.as_bytes());
        assert!(decode_payment_header(&oversized).is_err());

        let huge_encoding = "A".repeat(MAX_PAYMENT_HEADER_BYTES * 3);
        assert!(decode_payment_header(&huge_encoding).is_err());
    }

    #[test]
    fn spent_store_rejects_second_redemption() {
        let store = SpentPaymentStore::open_in_memory().expect("store");
        assert!(!store.is_spent("voucher:v1").expect("fresh"));
        store
            .mark_spent_atomic("voucher:v1", "inv_1")
            .expect("first redemption");
        assert!(store.is_spent("voucher:v1").expect("spent"));
        match store.mark_spent_atomic("voucher:v1", "inv_1") {
            Err(PaymentError::Replay(message)) => {
                assert!(message.contains("already been redeemed"));
            }
            other => panic!("expected Replay, got {other:?}"),
        }
        store
            .mark_spent_atomic("voucher:v2", "inv_2")
            .expect("distinct key");
    }

    #[test]
    fn spent_store_concurrent_double_spend_is_atomic() {
        let store = Arc::new(SpentPaymentStore::open_in_memory().expect("store"));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                store.mark_spent_atomic("tx:8453:0xrace", "inv_race")
            }));
        }
        let mut accepted = 0;
        let mut replays = 0;
        for handle in handles {
            match handle.join().expect("thread") {
                Ok(()) => accepted += 1,
                Err(PaymentError::Replay(_)) => replays += 1,
                Err(other) => panic!("unexpected store error: {other:?}"),
            }
        }
        assert_eq!(accepted, 1);
        assert_eq!(replays, 7);
        assert!(store.is_spent("tx:8453:0xrace").expect("spent"));
    }

    #[test]
    fn spent_store_persists_redemptions_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("payments").join("spent.sqlite");
        {
            let store = SpentPaymentStore::open(&path).expect("store");
            store
                .mark_spent_atomic("voucher:persisted", "inv_persist")
                .expect("redemption");
            assert!(store.is_spent("voucher:persisted").expect("spent"));
        }
        let reopened = SpentPaymentStore::open(&path).expect("reopened");
        assert!(reopened.is_spent("voucher:persisted").expect("persisted"));
        assert!(matches!(
            reopened.mark_spent_atomic("voucher:persisted", "inv_persist"),
            Err(PaymentError::Replay(_))
        ));
    }

    #[test]
    fn spent_store_rejects_empty_replay_keys() {
        let store = SpentPaymentStore::open_in_memory().expect("store");
        assert!(store.is_spent("   ").is_err());
        assert!(store.mark_spent_atomic("", "inv_x").is_err());
    }

    #[test]
    fn payment_error_wraps_security_rejections() {
        let error = PaymentError::from(SecurityError::Rejected("bad address".to_owned()));
        assert_eq!(error, PaymentError::Invalid("bad address".to_owned()));
    }
}
