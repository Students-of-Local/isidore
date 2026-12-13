#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! X-Wing post-quantum end-to-end encrypted, crypto-paid peer inference.
//!
//! A provider publishes a freshly signed [`SignedKemAdvertisement`] over its
//! Hybrid PQ X-Wing key, enforces the active compliance rulepack and zero-PII
//! attestations, settles HTTP 402 invoices through an atomic replay store, and
//! seals every encrypted response to the caller's ephemeral reply key. Clients
//! pin the provider identity key, verify the advertisement before the prompt is
//! sent, and can auto-settle a quote through an optional payment callback.

use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, FromRequestParts, Request as AxumRequest, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use bytes::Bytes;
use isidore_crypto::hash::supported_hash_algorithms;
use isidore_crypto::kem::{
    open_json, seal_json, sign_kem_advertisement, supported_kem_algorithms,
    verify_kem_advertisement, EncryptedEnvelope, HybridKemKeyPair, SignedKemAdvertisement,
    XWING_KEM_ALG,
};
use isidore_crypto::security::validate_model_id;
use isidore_crypto::sign::{
    sign_payload, supported_signature_algorithms, verify_payload, KeyPair, DEFAULT_SIG_ALG,
};
use isidore_crypto::{CryptoError, PROTOCOL_VERSION, SUPPORTED_SCHEMA_MAJOR};
use isidore_net::sentinel::{BoundedSentinel, SentinelConfig};
use isidore_net::ssrf::{is_forbidden_ip, resolve_and_validate_addr, validate_peer_url};
use isidore_net::transport::{build_pq_http_client, read_bounded_bytes};
use isidore_payments::evm_rpc::EvmJsonRpcVerifier;
use isidore_payments::invoice::{
    decode_payment_header, encode_payment_header, issue_invoice_with_min_block,
    verify_invoice_signature, CryptoPaymentProof, InferenceInvoice, PaymentError, PricingSchedule,
    SignedVoucherVerifier, SpentPaymentStore,
};
use isidore_policy::attestation::{
    decode_token_header, encode_token_header, verify_attestation_token,
    verify_attestation_token_with_store, ComplianceAttestationToken, RevocationList,
    SqliteRevocationStore, TrustedIssuerRegistry,
};
use isidore_policy::ledger::ReceiptLedger;
use isidore_policy::rulepack::{evaluate_metadata, PolicyDecision, PolicyRulepack, TransferAction};
use isidore_store::manifest::ModelManifest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use url::{Host, Url};

use crate::swarm::manifest_unsafe_files;

/// AEAD associated data bound to encrypted inference requests.
pub const INFER_REQ_AAD: &[u8] = b"isidore:infer:req:v3";
/// Legacy, unbound AEAD associated data for encrypted inference responses.
///
/// v3 replies are sealed with a per-request AAD that binds the request nonce
/// and the caller's reply KEM key; this constant is retained only for
/// backward-compatible callers that still refer to it.
pub const INFER_RESP_AAD: &[u8] = b"isidore:infer:resp:v3";
/// Hard ceiling on live invoices retained per provider node.
pub const MAX_ACTIVE_INVOICES: usize = 4096;

const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROVIDER_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPLY_KEY_B64_LEN: usize = 4096;
const KEM_ADVERTISEMENT_TTL_SECONDS: i64 = 600;
const REQUEST_TIMEOUT_SECONDS: u64 = 120;
const CONCURRENCY_LIMIT: usize = 128;
const MAX_TOKENS_CEILING: u32 = 32_768;
const DEFAULT_MAX_TOKENS_LIMIT: u32 = 256;
const POW_HEADER: &str = "x-isidore-pow-solution";
const LEGACY_POW_HEADER: &str = "x-isidore-pow";
const INVOICE_HEADER: &str = "x-isidore-invoice";
/// Minimum interval between EVM `eth_blockNumber` refreshes.
const MIN_BLOCK_REFRESH_INTERVAL_SECONDS: i64 = 10;
/// Cloud metadata hosts always rejected, even for private or proxied peers.
const METADATA_HOSTNAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
];

/// Fail-closed error type shared by the inference server and client.
#[derive(Debug, thiserror::Error)]
pub enum InferenceError {
    #[error("{0}")]
    Http(String),
    #[error("{0}")]
    ComplianceDenied(String),
    #[error("Payment required: {message}")]
    PaymentRequired {
        message: String,
        invoice: Option<Box<InferenceInvoice>>,
    },
    #[error("{0}")]
    Encryption(String),
    #[error("{0}")]
    Backend(String),
    #[error("{0}")]
    Invalid(String),
}

impl From<CryptoError> for InferenceError {
    fn from(error: CryptoError) -> Self {
        Self::Encryption(error.to_string())
    }
}

impl From<PaymentError> for InferenceError {
    fn from(error: PaymentError) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<serde_json::Error> for InferenceError {
    fn from(error: serde_json::Error) -> Self {
        Self::Invalid(format!("invalid JSON: {error}"))
    }
}

/// One chat turn supplied alongside (or instead of) the single `prompt`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

fn default_max_tokens() -> u32 {
    DEFAULT_MAX_TOKENS_LIMIT
}

fn default_temp() -> f32 {
    0.2
}

/// A validated inference request accepted by every backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceRequest {
    pub model_id: String,
    pub prompt: String,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
    #[serde(default = "default_temp")]
    pub temperature: f32,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
}

impl InferenceRequest {
    /// Reject illegal states before any policy, payment, or backend work runs.
    pub fn validate(&self) -> Result<(), InferenceError> {
        let model_id = self.model_id.trim();
        if model_id.is_empty() {
            return Err(InferenceError::Invalid(
                "Inference request requires a non-empty 'model_id'.".to_string(),
            ));
        }
        validate_model_id(model_id).map_err(|error| InferenceError::Invalid(error.to_string()))?;
        if self.max_tokens == 0 || self.max_tokens > MAX_TOKENS_CEILING {
            return Err(InferenceError::Invalid(format!(
                "max_tokens must be between 1 and {MAX_TOKENS_CEILING}."
            )));
        }
        if !self.temperature.is_finite() || self.temperature < 0.0 || self.temperature > 2.0 {
            return Err(InferenceError::Invalid(
                "temperature must be finite and between 0.0 and 2.0.".to_string(),
            ));
        }
        if self.prompt.trim().is_empty() && self.messages.is_empty() {
            return Err(InferenceError::Invalid(
                "Inference request requires a non-empty 'prompt' or at least one message."
                    .to_string(),
            ));
        }
        for (index, message) in self.messages.iter().enumerate() {
            if message.role.trim().is_empty() {
                return Err(InferenceError::Invalid(format!(
                    "messages[{index}].role must not be empty."
                )));
            }
            if message.content.trim().is_empty() {
                return Err(InferenceError::Invalid(format!(
                    "messages[{index}].content must not be empty."
                )));
            }
        }
        let message_bytes: usize = self
            .messages
            .iter()
            .map(|message| message.role.len() + message.content.len())
            .sum();
        let total = self.prompt.len() + self.system_prompt.len() + message_bytes;
        if total > MAX_REQUEST_BODY_BYTES {
            return Err(InferenceError::Invalid(
                "Inference request text exceeds the 2 MiB limit.".to_string(),
            ));
        }
        Ok(())
    }
}

/// The provider's answer to one validated inference request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceResponse {
    pub model_id: String,
    pub merkle_root: String,
    pub text: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub payment_verified: bool,
    #[serde(default)]
    pub invoice_id: Option<String>,
    #[serde(default)]
    pub receipt_id: Option<String>,
    #[serde(default)]
    pub encrypted: bool,
}

/// Authenticated reply context recovered from inside the E2EE request.
///
/// The reply KEM key, its algorithm, and the request nonce travel inside the
/// AEAD-sealed request payload. Nothing about where a reply goes may be taken
/// from the unauthenticated outer JSON envelope.
#[derive(Debug, Clone)]
struct ReplyContext {
    reply_kem_public_key_b64: String,
    request_nonce: String,
}

impl ReplyContext {
    fn response_aad(&self) -> Vec<u8> {
        response_aad(&self.request_nonce, &self.reply_kem_public_key_b64)
    }
}

/// Per-request response AAD bound to the nonce and the caller's reply key.
fn response_aad(request_nonce: &str, reply_kem_public_key_b64: &str) -> Vec<u8> {
    format!("isidore:infer:resp:v3:{request_nonce}:{reply_kem_public_key_b64}").into_bytes()
}

fn is_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Generate a fresh 32-byte hex request nonce from OS entropy.
fn fresh_request_nonce() -> Result<String, InferenceError> {
    let ephemeral = KeyPair::generate(DEFAULT_SIG_ALG)?;
    let raw = B64.decode(&ephemeral.public_key_b64).map_err(|error| {
        InferenceError::Encryption(format!("request nonce generation failed: {error}"))
    })?;
    if raw.len() != 32 {
        return Err(InferenceError::Encryption(
            "request nonce generator produced the wrong key length.".to_string(),
        ));
    }
    Ok(hex::encode(raw))
}

fn effective_prompt(request: &InferenceRequest) -> String {
    if !request.prompt.trim().is_empty() {
        return request.prompt.clone();
    }
    request
        .messages
        .iter()
        .map(|message| message.content.trim())
        .collect::<Vec<_>>()
        .join("\n")
}

fn word_count(text: &str) -> u32 {
    u32::try_from(text.split_whitespace().count().max(1)).unwrap_or(u32::MAX)
}

/// Pluggable seam for running local model inference.
#[allow(clippy::type_complexity)]
pub trait InferenceBackend: Send + Sync {
    fn generate<'a>(
        &'a self,
        manifest: &'a ModelManifest,
        request: &'a InferenceRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(String, u32, u32), InferenceError>>
                + Send
                + 'a,
        >,
    >;
}

/// Deterministic zero-GPU backend for tests and development.
#[derive(Debug, Default, Clone, Copy)]
pub struct EchoBackend;

impl InferenceBackend for EchoBackend {
    fn generate<'a>(
        &'a self,
        manifest: &'a ModelManifest,
        request: &'a InferenceRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(String, u32, u32), InferenceError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let prompt = effective_prompt(request);
            let reply = format!(
                "[{}@{}] {}",
                manifest.metadata.model_id,
                manifest.merkle_root.chars().take(8).collect::<String>(),
                prompt
            );
            let completion_tokens = word_count(&reply).min(request.max_tokens);
            Ok((reply, word_count(&prompt), completion_tokens))
        })
    }
}

/// Adapter for llama-server, Ollama, vLLM, or any OpenAI-compatible upstream.
#[derive(Debug, Clone)]
pub struct OpenAICompatibleBackend {
    base_url: String,
    api_key: String,
    upstream_model_override: Option<String>,
    client: reqwest::Client,
}

impl OpenAICompatibleBackend {
    /// Build a backend that forwards to `{base_url}/v1/chat/completions`.
    pub fn new(
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        upstream_model_override: Option<String>,
    ) -> Result<Self, InferenceError> {
        let base_url = normalize_backend_base_url(&base_url.into())?;
        validate_upstream_base_url(&base_url)?;
        let client = build_pq_http_client(
            None,
            true,
            None,
            Duration::from_secs(REQUEST_TIMEOUT_SECONDS),
        )
        .map_err(|error| {
            InferenceError::Backend(format!("cannot build upstream PQ HTTP client: {error}"))
        })?;
        Ok(Self {
            base_url,
            api_key: api_key.into(),
            upstream_model_override,
            client,
        })
    }

    /// The normalized upstream base URL, without a trailing slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl InferenceBackend for OpenAICompatibleBackend {
    fn generate<'a>(
        &'a self,
        _manifest: &'a ModelManifest,
        request: &'a InferenceRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(String, u32, u32), InferenceError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            request.validate()?;
            let mut messages: Vec<Value> = Vec::new();
            if !request.system_prompt.trim().is_empty() {
                messages.push(json!({
                    "role": "system",
                    "content": request.system_prompt,
                }));
            }
            if request.messages.is_empty() {
                messages.push(json!({
                    "role": "user",
                    "content": request.prompt,
                }));
            } else {
                for message in &request.messages {
                    messages.push(json!({
                        "role": message.role,
                        "content": message.content,
                    }));
                }
            }
            let model = self
                .upstream_model_override
                .clone()
                .unwrap_or_else(|| request.model_id.clone());
            let payload = json!({
                "model": model,
                "messages": messages,
                "max_tokens": request.max_tokens,
                "temperature": request.temperature,
                "stream": false,
            });
            let url = format!("{}/v1/chat/completions", self.base_url);
            let mut builder = self.client.post(url).json(&payload);
            let api_key = self.api_key.trim();
            if !api_key.is_empty() {
                builder = builder.bearer_auth(api_key);
            }
            let response = builder.send().await.map_err(|_error| {
                InferenceError::Backend(
                    "upstream completion request failed at the transport layer.".to_string(),
                )
            })?;
            let status = response.status();
            let body = read_bounded_bytes(response, MAX_PROVIDER_RESPONSE_BYTES)
                .await
                .map_err(|_error| {
                    InferenceError::Backend("reading the upstream response failed.".to_string())
                })?;
            if !status.is_success() {
                // Never reflect the internal upstream URL or raw body: those
                // reach unauthenticated remote callers through the 502 envelope.
                return Err(InferenceError::Backend(format!(
                    "upstream returned HTTP {}",
                    status.as_u16()
                )));
            }
            let value: Value = serde_json::from_slice(&body).map_err(|_error| {
                InferenceError::Backend(
                    "upstream returned a malformed JSON completion body.".to_string(),
                )
            })?;
            let text = value
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    InferenceError::Backend(
                        "upstream response is missing choices[0].message.content.".to_string(),
                    )
                })?
                .to_string();
            let prompt_tokens = value
                .pointer("/usage/prompt_tokens")
                .and_then(Value::as_u64)
                .map_or_else(
                    || word_count(&effective_prompt(request)),
                    |tokens| u32::try_from(tokens).unwrap_or(u32::MAX),
                );
            let completion_tokens = value
                .pointer("/usage/completion_tokens")
                .and_then(Value::as_u64)
                .map_or_else(
                    || word_count(&text),
                    |tokens| u32::try_from(tokens).unwrap_or(u32::MAX),
                );
            Ok((text, prompt_tokens, completion_tokens))
        })
    }
}

/// Provider-side payment verifier over signed vouchers or EVM JSON-RPC.
pub enum PaymentVerifierBackend {
    Voucher(SignedVoucherVerifier),
    EvmRpc(EvmJsonRpcVerifier),
}

impl PaymentVerifierBackend {
    /// Fail closed unless the proof settles exactly this invoice.
    pub async fn verify_payment(
        &self,
        invoice: &InferenceInvoice,
        proof: &CryptoPaymentProof,
    ) -> Result<(), InferenceError> {
        match self {
            Self::Voucher(verifier) => verifier
                .verify_payment(invoice, proof)
                .map_err(InferenceError::from),
            Self::EvmRpc(verifier) => verifier
                .verify_payment(invoice, proof)
                .await
                .map_err(InferenceError::from),
        }
    }
}

impl From<SignedVoucherVerifier> for PaymentVerifierBackend {
    fn from(verifier: SignedVoucherVerifier) -> Self {
        Self::Voucher(verifier)
    }
}

impl From<EvmJsonRpcVerifier> for PaymentVerifierBackend {
    fn from(verifier: EvmJsonRpcVerifier) -> Self {
        Self::EvmRpc(verifier)
    }
}

/// Everything a provider node needs to serve paid, compliant inference.
pub struct InferenceState {
    pub policy: PolicyRulepack,
    pub backend: Arc<dyn InferenceBackend>,
    pub provider_key: KeyPair,
    pub kem_keypair: HybridKemKeyPair,
    pub pricing: Option<PricingSchedule>,
    pub payment_verifier: Option<PaymentVerifierBackend>,
    pub trusted_issuers: TrustedIssuerRegistry,
    pub ledger: ReceiptLedger,
    pub spent_store: SpentPaymentStore,
    pub revocations: RevocationList,
    pub revocation_store: Option<Arc<SqliteRevocationStore>>,
    pub sentinel: BoundedSentinel,
    pub require_encrypted_requests: bool,
    pub models: BTreeMap<String, ModelManifest>,
    pub active_invoices: Mutex<BTreeMap<String, InferenceInvoice>>,
    pub in_flight_replays: Mutex<HashSet<String>>,
    pub min_block_number: AtomicU64,
    /// Signed KEM advertisement reused until shortly before it expires.
    kem_advertisement: Mutex<Option<SignedKemAdvertisement>>,
    /// Unix time of the last EVM `eth_blockNumber` refresh.
    min_block_refresh_at: AtomicI64,
    pub inference_slots: Semaphore,
}

impl InferenceState {
    /// Start a builder with secure defaults: fresh keys and in-memory stores.
    pub fn builder() -> InferenceStateBuilder {
        InferenceStateBuilder::default()
    }

    /// Free, in-memory node with no hosted models yet.
    pub fn new(
        policy: PolicyRulepack,
        backend: Arc<dyn InferenceBackend>,
    ) -> Result<Self, InferenceError> {
        Self::builder().policy(policy).backend(backend).build()
    }

    /// Free, in-memory node hosting the given manifests.
    pub fn with_models(
        policy: PolicyRulepack,
        models: Vec<ModelManifest>,
        backend: Arc<dyn InferenceBackend>,
    ) -> Result<Self, InferenceError> {
        Self::builder()
            .policy(policy)
            .backend(backend)
            .models(models)
            .build()
    }

    /// Look up a hosted manifest by exact model identifier.
    pub fn model(&self, model_id: &str) -> Option<&ModelManifest> {
        self.models.get(model_id)
    }

    /// Number of live invoices waiting to be redeemed.
    pub fn active_invoice_count(&self) -> usize {
        self.active_invoices
            .lock()
            .map_or(0, |invoices| invoices.len())
    }

    /// Set the minimum EVM block number committed into new invoices.
    pub fn set_min_block_number(&self, block_number: u64) {
        self.min_block_number.store(block_number, Ordering::Relaxed);
    }

    /// Refresh `min_block_number` from the pinned EVM RPC head when an EVM
    /// verifier is active. Best effort: a transient RPC failure keeps the last
    /// known floor instead of taking quoting offline. At most one outbound
    /// `eth_blockNumber` call runs every [`MIN_BLOCK_REFRESH_INTERVAL_SECONDS`]
    /// so unauthenticated 402 responses cannot amplify an RPC storm.
    async fn refresh_min_block_number(&self) {
        let Some(PaymentVerifierBackend::EvmRpc(verifier)) = self.payment_verifier.as_ref() else {
            return;
        };
        let now = unix_now_secs();
        let last_refresh = self.min_block_refresh_at.load(Ordering::Relaxed);
        if now.saturating_sub(last_refresh) < MIN_BLOCK_REFRESH_INTERVAL_SECONDS {
            return;
        }
        if self
            .min_block_refresh_at
            .compare_exchange(last_refresh, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        if let Ok(latest) = verifier.latest_block_number().await {
            self.set_min_block_number(latest);
        }
    }

    /// Return a signed KEM advertisement, reusing the cached one until it is
    /// within 60 seconds of expiry.
    ///
    /// ML-DSA-65 signing is CPU-bound, so a cache miss is refreshed on the
    /// blocking pool instead of stalling a Tokio worker on every health probe.
    async fn signed_kem_advertisement(
        &self,
        now: i64,
    ) -> Result<SignedKemAdvertisement, InferenceError> {
        if let Ok(cached) = self.kem_advertisement.lock() {
            if let Some(advertisement) = cached.as_ref() {
                if now + 60 < advertisement.expires_at {
                    return Ok(advertisement.clone());
                }
            }
        }
        let provider_key = self.provider_key.clone();
        let kem_keypair = self.kem_keypair.clone();
        let advertisement = tokio::task::spawn_blocking(move || {
            sign_kem_advertisement(
                &provider_key,
                &kem_keypair,
                KEM_ADVERTISEMENT_TTL_SECONDS,
                now,
            )
        })
        .await
        .map_err(|error| {
            InferenceError::Encryption(format!("KEM advertisement task failed: {error}"))
        })??;
        if let Ok(mut cached) = self.kem_advertisement.lock() {
            *cached = Some(advertisement.clone());
        }
        Ok(advertisement)
    }

    fn mint_invoice(
        &self,
        manifest: &ModelManifest,
        max_tokens: u32,
        now: i64,
    ) -> Result<InferenceInvoice, InferenceError> {
        let Some(pricing) = self.pricing.as_ref() else {
            return Err(InferenceError::Invalid(
                "No pricing schedule is configured.".to_string(),
            ));
        };
        let invoice = issue_invoice_with_min_block(
            &manifest.metadata.model_id,
            &manifest.merkle_root,
            u64::from(max_tokens),
            pricing,
            &self.provider_key,
            self.min_block_number.load(Ordering::Relaxed),
            Some(now),
        )?;
        let mut invoices = self.active_invoices.lock().map_err(|_| {
            InferenceError::Invalid("Active invoice store lock is poisoned.".to_string())
        })?;
        invoices.retain(|_, existing| existing.expires_at > now);
        while invoices.len() >= MAX_ACTIVE_INVOICES {
            let Some(oldest) = invoices
                .iter()
                .min_by_key(|(_, existing)| existing.issued_at)
                .map(|(invoice_id, _)| invoice_id.clone())
            else {
                break;
            };
            invoices.remove(&oldest);
        }
        invoices.insert(invoice.invoice_id.clone(), invoice.clone());
        Ok(invoice)
    }
}

/// Builder for [`InferenceState`] with in-memory default stores.
#[derive(Default)]
pub struct InferenceStateBuilder {
    policy: Option<PolicyRulepack>,
    backend: Option<Arc<dyn InferenceBackend>>,
    provider_key: Option<KeyPair>,
    kem_keypair: Option<HybridKemKeyPair>,
    pricing: Option<PricingSchedule>,
    payment_verifier: Option<PaymentVerifierBackend>,
    trusted_issuers: TrustedIssuerRegistry,
    ledger: Option<ReceiptLedger>,
    spent_store: Option<SpentPaymentStore>,
    revocations: RevocationList,
    revocation_store: Option<Arc<SqliteRevocationStore>>,
    sentinel: Option<BoundedSentinel>,
    require_encrypted_requests: bool,
    models: Vec<ModelManifest>,
    min_block_number: u64,
}

impl InferenceStateBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn policy(mut self, policy: PolicyRulepack) -> Self {
        self.policy = Some(policy);
        self
    }

    pub fn backend(mut self, backend: Arc<dyn InferenceBackend>) -> Self {
        self.backend = Some(backend);
        self
    }

    pub fn provider_key(mut self, key: KeyPair) -> Self {
        self.provider_key = Some(key);
        self
    }

    pub fn kem_keypair(mut self, kem_keypair: HybridKemKeyPair) -> Self {
        self.kem_keypair = Some(kem_keypair);
        self
    }

    pub fn pricing(mut self, pricing: PricingSchedule) -> Self {
        self.pricing = Some(pricing);
        self
    }

    pub fn payment_verifier(mut self, verifier: PaymentVerifierBackend) -> Self {
        self.payment_verifier = Some(verifier);
        self
    }

    pub fn trusted_issuer(mut self, issuer_id: &str, key_id: &str, public_key_b64: &str) -> Self {
        self.trusted_issuers
            .add_key(issuer_id, key_id, public_key_b64);
        self
    }

    pub fn trusted_issuers(mut self, registry: TrustedIssuerRegistry) -> Self {
        self.trusted_issuers = registry;
        self
    }

    pub fn ledger(mut self, ledger: ReceiptLedger) -> Self {
        self.ledger = Some(ledger);
        self
    }

    pub fn spent_store(mut self, store: SpentPaymentStore) -> Self {
        self.spent_store = Some(store);
        self
    }

    pub fn revocations(mut self, revocations: RevocationList) -> Self {
        self.revocations = revocations;
        self
    }

    /// Use a durable SQLite revocation store with O(1) indexed lookups.
    /// When present it takes precedence over the in-memory [`RevocationList`].
    pub fn revocation_store(mut self, store: Arc<SqliteRevocationStore>) -> Self {
        self.revocation_store = Some(store);
        self
    }

    pub fn sentinel(mut self, sentinel: BoundedSentinel) -> Self {
        self.sentinel = Some(sentinel);
        self
    }

    pub fn require_encrypted_requests(mut self, required: bool) -> Self {
        self.require_encrypted_requests = required;
        self
    }

    pub fn model(mut self, manifest: ModelManifest) -> Self {
        self.models.push(manifest);
        self
    }

    pub fn models<I>(mut self, manifests: I) -> Self
    where
        I: IntoIterator<Item = ModelManifest>,
    {
        self.models.extend(manifests);
        self
    }

    pub fn min_block_number(mut self, block_number: u64) -> Self {
        self.min_block_number = block_number;
        self
    }

    /// Validate the configuration and build the node state.
    pub fn build(self) -> Result<InferenceState, InferenceError> {
        let policy = self.policy.ok_or_else(|| {
            InferenceError::Invalid("InferenceState requires a compliance policy.".to_string())
        })?;
        let backend = self.backend.ok_or_else(|| {
            InferenceError::Invalid("InferenceState requires an inference backend.".to_string())
        })?;
        if self
            .pricing
            .as_ref()
            .is_some_and(|pricing| !pricing.is_free())
            && self.payment_verifier.is_none()
        {
            return Err(InferenceError::Invalid(
                "Non-free pricing requires a payment verifier.".to_string(),
            ));
        }
        let provider_key = match self.provider_key {
            Some(key) => key,
            None => KeyPair::generate(DEFAULT_SIG_ALG)?,
        };
        let kem_keypair = match self.kem_keypair {
            Some(keypair) => keypair,
            None => HybridKemKeyPair::generate()?,
        };
        let ledger = match self.ledger {
            Some(ledger) => ledger,
            None => ReceiptLedger::open_in_memory().map_err(|error| {
                InferenceError::Invalid(format!("cannot open receipt ledger: {error}"))
            })?,
        };
        let spent_store = match self.spent_store {
            Some(store) => store,
            None => SpentPaymentStore::open_in_memory().map_err(|error| {
                InferenceError::Invalid(format!("cannot open spent payment store: {error}"))
            })?,
        };
        let sentinel = self
            .sentinel
            .unwrap_or_else(|| BoundedSentinel::new(SentinelConfig::default()));
        let models = self
            .models
            .into_iter()
            .fold(BTreeMap::new(), |mut models, manifest| {
                models
                    .entry(manifest.metadata.model_id.clone())
                    .or_insert(manifest);
                models
            });
        Ok(InferenceState {
            policy,
            backend,
            provider_key,
            kem_keypair,
            pricing: self.pricing,
            payment_verifier: self.payment_verifier,
            trusted_issuers: self.trusted_issuers,
            ledger,
            spent_store,
            revocations: self.revocations,
            revocation_store: self.revocation_store,
            sentinel,
            require_encrypted_requests: self.require_encrypted_requests,
            models,
            active_invoices: Mutex::new(BTreeMap::new()),
            in_flight_replays: Mutex::new(HashSet::new()),
            min_block_number: AtomicU64::new(self.min_block_number),
            kem_advertisement: Mutex::new(None),
            min_block_refresh_at: AtomicI64::new(0),
            inference_slots: Semaphore::new(CONCURRENCY_LIMIT),
        })
    }
}

/// Build the axum router for a provider node.
pub fn build_inference_router(state: Arc<InferenceState>) -> axum::Router {
    let sentinel_state = Arc::clone(&state);
    Router::new()
        .route("/v1/inference/health", get(health_handler))
        .route("/v1/inference/capabilities", get(capabilities_handler))
        .route("/v1/inference/models", get(models_handler))
        .route("/v1/inference/quote", post(quote_handler))
        .route("/v1/inference/completions", post(completions_handler))
        .fallback(fallback_handler)
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(REQUEST_TIMEOUT_SECONDS),
        ))
        .layer(middleware::from_fn_with_state(
            sentinel_state,
            sentinel_guard,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Bound provider node that serves until its shutdown future resolves.
pub struct InferenceServer {
    listener: tokio::net::TcpListener,
    state: Arc<InferenceState>,
    local_addr: SocketAddr,
}

impl InferenceServer {
    /// Bind `addr` to a provider node (alias for [`InferenceServer::bind`]).
    pub async fn new(addr: SocketAddr, state: Arc<InferenceState>) -> Result<Self, InferenceError> {
        Self::bind(addr, state).await
    }

    /// Bind `addr` to a provider node.
    pub async fn bind(
        addr: SocketAddr,
        state: Arc<InferenceState>,
    ) -> Result<Self, InferenceError> {
        let listener = tokio::net::TcpListener::bind(addr).await.map_err(|error| {
            InferenceError::Http(format!("cannot bind inference server on {addr}: {error}"))
        })?;
        let local_addr = listener.local_addr().map_err(|error| {
            InferenceError::Http(format!("cannot read inference server address: {error}"))
        })?;
        Ok(Self {
            listener,
            state,
            local_addr,
        })
    }

    /// The bound socket address (port `0` is resolved).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Base URL peers should call, for example `http://127.0.0.1:7755`.
    pub fn url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Shared node state.
    pub fn state(&self) -> &Arc<InferenceState> {
        &self.state
    }

    /// Serve until Ctrl-C, then shut down gracefully.
    pub async fn serve(self) -> Result<(), InferenceError> {
        self.serve_with_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
    }

    /// Serve until the supplied shutdown future resolves.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<(), InferenceError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let Self {
            listener,
            state,
            local_addr,
        } = self;
        let app = build_inference_router(state);
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|error| {
            InferenceError::Http(format!("inference server on {local_addr} failed: {error}"))
        })
    }
}

async fn health_handler(State(state): State<Arc<InferenceState>>) -> Response {
    let _permit = match acquire_slot(&state) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let now = unix_now_secs();
    match state.signed_kem_advertisement(now).await {
        Ok(advertisement) => json_response(
            StatusCode::OK,
            json!({
                "status": "ok",
                "policy_id": state.policy.policy_id,
                "provider_public_key": state.provider_key.public_key_b64,
                "provider_sig_alg": state.provider_key.sig_alg,
                "kem_advertisement": advertisement,
                "e2ee_supported": true,
                "require_encrypted_requests": state.require_encrypted_requests,
                "pricing": pricing_to_value(state.pricing.as_ref()),
            }),
        ),
        Err(error) => internal_error(format!("KEM advertisement signing failed: {error}")),
    }
}

async fn capabilities_handler(State(state): State<Arc<InferenceState>>) -> Response {
    let _permit = match acquire_slot(&state) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    json_response(
        StatusCode::OK,
        json!({
            "protocol_versions": [PROTOCOL_VERSION],
            "schema_major": SUPPORTED_SCHEMA_MAJOR,
            "hash_algorithms": supported_hash_algorithms(),
            "signature_algorithms": supported_signature_algorithms(),
            "kem_algorithms": supported_kem_algorithms(),
            "post_quantum_native": true,
            "post_quantum_kem_native": true,
            "e2ee_supported": true,
            "require_encrypted_requests": state.require_encrypted_requests,
            "payment_methods": ["onchain_tx", "signed_voucher"],
            "supported_assets": ["ETH", "USDC"],
            "supported_chains": [1_u64, 10, 137, 8453, 42161],
            "policy_id": state.policy.policy_id,
            "zero_pii_logging": true,
            "revocation_enforced": true,
        }),
    )
}

async fn models_handler(State(state): State<Arc<InferenceState>>) -> Response {
    let _permit = match acquire_slot(&state) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let models: Vec<Value> = state
        .models
        .values()
        .map(|manifest| {
            let decision = evaluate_metadata(
                &manifest.metadata,
                &state.policy,
                TransferAction::Download,
                &manifest_unsafe_files(manifest, &state.policy),
            );
            json!({
                "model_id": manifest.metadata.model_id,
                "version": manifest.metadata.version,
                "merkle_root": manifest.merkle_root,
                "tier": decision.tier,
                "allowed": decision.allowed,
                "attestation_required": decision.attestation_required,
                "pricing": pricing_to_value(state.pricing.as_ref()),
            })
        })
        .collect();
    json_response(
        StatusCode::OK,
        json!({"models": models, "policy_id": state.policy.policy_id}),
    )
}

async fn quote_handler(
    State(state): State<Arc<InferenceState>>,
    connect: ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let _permit = match acquire_slot(&state) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let source = client_source(connect);
    let now = unix_now_secs();
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return bad_request(format!("malformed quote JSON: {error}")),
    };
    let model_id = value
        .get("model_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if model_id.is_empty() {
        return bad_request("quote requires a non-empty 'model_id'.");
    }
    let max_tokens = match value.get("max_tokens") {
        Some(raw) => match raw.as_u64() {
            Some(tokens) => tokens,
            None => return bad_request("'max_tokens' must be a positive integer."),
        },
        None => u64::from(DEFAULT_MAX_TOKENS_LIMIT),
    };
    let Ok(max_tokens) = u32::try_from(max_tokens) else {
        return bad_request("'max_tokens' exceeds the supported range.");
    };
    if max_tokens == 0 || max_tokens > MAX_TOKENS_CEILING {
        return bad_request(format!(
            "max_tokens must be between 1 and {MAX_TOKENS_CEILING}."
        ));
    }
    let Some(manifest) = state.models.get(&model_id) else {
        state
            .sentinel
            .record_not_found_probe(&source, unix_now_u64());
        return json_response(StatusCode::NOT_FOUND, json!({"error": "MODEL_NOT_FOUND"}));
    };
    let free = state
        .pricing
        .as_ref()
        .is_none_or(|pricing| pricing.is_free());
    if free {
        return json_response(
            StatusCode::OK,
            json!({"free": true, "model_id": manifest.metadata.model_id}),
        );
    }
    state.refresh_min_block_number().await;
    let invoice = match state.mint_invoice(manifest, max_tokens, now) {
        Ok(invoice) => invoice,
        Err(error) => return internal_error(format!("invoice minting failed: {error}")),
    };
    let invoice_value = match invoice.to_value() {
        Ok(value) => value,
        Err(error) => return internal_error(format!("invoice serialization failed: {error}")),
    };
    json_response(
        StatusCode::OK,
        json!({"free": false, "invoice": invoice_value}),
    )
}

async fn completions_handler(
    State(state): State<Arc<InferenceState>>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let _permit = match acquire_slot(&state) {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let source = client_source(connect);
    let now = unix_now_secs();
    let encrypted = header_str(&headers, "x-isidore-encrypted") == "1";
    if state.require_encrypted_requests && !encrypted {
        return encryption_required_response(&state).await;
    }
    let (request, reply_context) = match decode_request(&state, encrypted, &body) {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };
    let Some(manifest) = state.models.get(&request.model_id) else {
        state
            .sentinel
            .record_not_found_probe(&source, unix_now_u64());
        return json_response(StatusCode::NOT_FOUND, json!({"error": "MODEL_NOT_FOUND"}));
    };
    let (token, decision) = match compliance_gate(&state, manifest, &headers, &source, now) {
        Ok(result) => result,
        Err(response) => return response,
    };
    let paid_invoice = match payment_gate(&state, manifest, &request, &headers, &source, now).await
    {
        Ok(invoice) => invoice,
        Err(response) => return response,
    };
    let payment_verified = paid_invoice.is_some();
    let invoice_id = paid_invoice
        .as_ref()
        .map(|invoice| invoice.invoice_id.clone());
    let (text, prompt_tokens, completion_tokens) =
        match state.backend.generate(manifest, &request).await {
            Ok(result) => result,
            Err(error) => {
                return json_response(
                    StatusCode::BAD_GATEWAY,
                    json!({"error": "BACKEND_ERROR", "message": error.to_string()}),
                );
            }
        };
    let receipt_id = if token.is_some() || payment_verified {
        let outcome = if payment_verified {
            "inference_paid"
        } else {
            "inference_attested"
        };
        match state.ledger.append(
            TransferAction::Download,
            &manifest.metadata.model_id,
            &manifest.merkle_root,
            &state.policy.policy_id,
            decision.tier,
            outcome,
            token.as_ref(),
            now,
        ) {
            Ok(receipt) => Some(receipt.receipt_id),
            Err(error) => {
                return internal_error(format!("receipt ledger append failed: {error}"));
            }
        }
    } else {
        None
    };
    let response = InferenceResponse {
        model_id: manifest.metadata.model_id.clone(),
        merkle_root: manifest.merkle_root.clone(),
        text,
        prompt_tokens,
        completion_tokens,
        payment_verified,
        invoice_id,
        receipt_id,
        encrypted,
    };
    if encrypted {
        let Some(reply_context) = reply_context else {
            return internal_error("encrypted request is missing its reply context.");
        };
        let payload = match serde_json::to_value(&response) {
            Ok(payload) => payload,
            Err(error) => {
                return internal_error(format!("response serialization failed: {error}"));
            }
        };
        let signed_payload = json!({
            "request_nonce": reply_context.request_nonce,
            "response": payload,
        });
        let provider_signature = match sign_payload(
            &signed_payload,
            state.provider_key.private_key_b64(),
            &state.provider_key.sig_alg,
        ) {
            Ok(signature) => signature,
            Err(error) => {
                return internal_error(format!("response signing failed: {error}"));
            }
        };
        let mut sealed_payload = match payload {
            Value::Object(fields) => fields,
            _ => {
                return internal_error("response serialization produced a non-object value.");
            }
        };
        sealed_payload.insert(
            "request_nonce".to_string(),
            Value::String(reply_context.request_nonce.clone()),
        );
        sealed_payload.insert(
            "provider_signature".to_string(),
            Value::String(provider_signature),
        );
        let sealed_payload = Value::Object(sealed_payload);
        match seal_json(
            &sealed_payload,
            &reply_context.reply_kem_public_key_b64,
            &reply_context.response_aad(),
        ) {
            Ok(envelope) => json_response(
                StatusCode::OK,
                json!({"encrypted": true, "envelope": envelope}),
            ),
            Err(error) => internal_error(format!("response sealing failed: {error}")),
        }
    } else {
        match serde_json::to_value(&response) {
            Ok(value) => json_response(StatusCode::OK, value),
            Err(error) => internal_error(format!("response serialization failed: {error}")),
        }
    }
}

async fn fallback_handler(
    State(state): State<Arc<InferenceState>>,
    connect: OptionalConnectInfo,
) -> Response {
    state
        .sentinel
        .record_not_found_probe(&client_source_optional(&connect), unix_now_u64());
    json_response(StatusCode::NOT_FOUND, json!({"error": "ROUTE_NOT_FOUND"}))
}

fn decode_request(
    state: &InferenceState,
    encrypted: bool,
    body: &[u8],
) -> Result<(InferenceRequest, Option<ReplyContext>), Response> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|error| bad_request(format!("malformed JSON body: {error}")))?;
    if encrypted {
        let envelope_value = value
            .get("envelope")
            .cloned()
            .ok_or_else(|| bad_request("encrypted request is missing 'envelope'."))?;
        let envelope: EncryptedEnvelope = serde_json::from_value(envelope_value)
            .map_err(|error| bad_request(format!("malformed encrypted envelope: {error}")))?;
        let decrypted = open_json(&envelope, &state.kem_keypair, INFER_REQ_AAD)
            .map_err(|error| bad_request(format!("cannot open encrypted request: {error}")))?;
        let reply_key = decrypted
            .get("reply_kem_public_key_b64")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if reply_key.is_empty() {
            return Err(bad_request(
                "encrypted request is missing authenticated 'reply_kem_public_key_b64'.",
            ));
        }
        if reply_key.len() > MAX_REPLY_KEY_B64_LEN {
            return Err(bad_request("reply KEM public key is too long."));
        }
        if let Some(algorithm) = decrypted.get("reply_kem_alg").and_then(Value::as_str) {
            if algorithm.trim() != XWING_KEM_ALG {
                return Err(bad_request(format!(
                    "unsupported reply KEM algorithm '{algorithm}'."
                )));
            }
        }
        let request_nonce = decrypted
            .get("request_nonce")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if !is_hex_64(&request_nonce) {
            return Err(bad_request(
                "encrypted request is missing a 32-byte hex 'request_nonce'.",
            ));
        }
        let request: InferenceRequest = serde_json::from_value(decrypted)
            .map_err(|error| bad_request(format!("invalid inference request: {error}")))?;
        request
            .validate()
            .map_err(|error| bad_request(error.to_string()))?;
        Ok((
            request,
            Some(ReplyContext {
                reply_kem_public_key_b64: reply_key,
                request_nonce,
            }),
        ))
    } else {
        let request: InferenceRequest = serde_json::from_value(value)
            .map_err(|error| bad_request(format!("invalid inference request: {error}")))?;
        request
            .validate()
            .map_err(|error| bad_request(error.to_string()))?;
        Ok((request, None))
    }
}

fn compliance_gate(
    state: &InferenceState,
    manifest: &ModelManifest,
    headers: &HeaderMap,
    source: &str,
    now: i64,
) -> Result<(Option<ComplianceAttestationToken>, PolicyDecision), Response> {
    let decision = evaluate_metadata(
        &manifest.metadata,
        &state.policy,
        TransferAction::Download,
        &manifest_unsafe_files(manifest, &state.policy),
    );
    if !decision.allowed {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({
                "error": "POLICY_BLOCKED",
                "policy_id": state.policy.policy_id,
                "reasons": decision.reasons,
            }),
        ));
    }
    if !decision.attestation_required {
        return Ok((None, decision));
    }
    let raw_attestation = header_str(headers, "x-isidore-attestation");
    if raw_attestation.is_empty() {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({
                "error": "COMPLIANCE_ATTESTATION_REQUIRED",
                "policy_id": state.policy.policy_id,
                "minimum_assurance": decision.minimum_assurance,
            }),
        ));
    }
    let token = match decode_token_header(raw_attestation) {
        Ok(token) => token,
        Err(error) => {
            state.sentinel.record_auth_failure(source, unix_now_u64());
            return Err(attestation_invalid(error.to_string()));
        }
    };
    let max_ttl_seconds =
        i64::try_from(state.policy.max_attestation_ttl_seconds).unwrap_or(i64::MAX);
    let verification = match state.revocation_store.as_ref() {
        Some(store) => verify_attestation_token_with_store(
            &token,
            &state.trusted_issuers,
            store,
            TransferAction::Download,
            decision.minimum_assurance,
            max_ttl_seconds,
            now,
        ),
        None => verify_attestation_token(
            &token,
            &state.trusted_issuers,
            TransferAction::Download,
            decision.minimum_assurance,
            max_ttl_seconds,
            now,
            Some(&state.revocations),
        ),
    };
    if let Err(error) = verification {
        state.sentinel.record_auth_failure(source, unix_now_u64());
        return Err(attestation_invalid(error.to_string()));
    }
    Ok((Some(token), decision))
}

async fn payment_gate(
    state: &InferenceState,
    manifest: &ModelManifest,
    request: &InferenceRequest,
    headers: &HeaderMap,
    source: &str,
    now: i64,
) -> Result<Option<InferenceInvoice>, Response> {
    let Some(pricing) = state.pricing.as_ref() else {
        return Ok(None);
    };
    if pricing.is_free() {
        return Ok(None);
    }
    let raw_proof = header_str(headers, "x-isidore-payment-proof");
    if raw_proof.is_empty() {
        state.refresh_min_block_number().await;
        let invoice = state
            .mint_invoice(manifest, request.max_tokens, now)
            .map_err(|error| internal_error(format!("invoice minting failed: {error}")))?;
        let invoice_value = invoice
            .to_value()
            .map_err(|error| internal_error(format!("invoice serialization failed: {error}")))?;
        return Err(json_response(
            StatusCode::PAYMENT_REQUIRED,
            json!({
                "error": "PAYMENT_REQUIRED",
                "invoice": invoice_value,
                "pricing": pricing_to_value(Some(pricing)),
            }),
        ));
    }
    let proof = match decode_payment_header(raw_proof) {
        Ok(proof) => proof,
        Err(error) => return Err(payment_invalid(state, source, error.to_string())),
    };
    let replay_key = match proof.replay_key() {
        Ok(key) => key,
        Err(error) => return Err(payment_invalid(state, source, error.to_string())),
    };
    match state.spent_store.is_spent(&replay_key) {
        Ok(true) => {
            return Err(payment_invalid(
                state,
                source,
                "Payment proof has already been redeemed (replay rejected).",
            ));
        }
        Ok(false) => {}
        Err(error) => {
            return Err(internal_error(format!(
                "spent payment store error: {error}"
            )));
        }
    }
    let _in_flight = match InFlightReplayGuard::acquire(state, &replay_key) {
        Ok(guard) => guard,
        Err(()) => {
            return Err(payment_invalid(
                state,
                source,
                "Payment proof is already being redeemed.",
            ));
        }
    };
    let active_invoice = {
        let invoices = state
            .active_invoices
            .lock()
            .map_err(|_| internal_error("active invoice store lock is poisoned"))?;
        invoices.get(&proof.invoice_id).cloned()
    };
    let invoice = match active_invoice {
        Some(invoice) => invoice,
        None => match invoice_from_header(headers) {
            Some(invoice) if invoice.invoice_id == proof.invoice_id => invoice,
            _ => {
                return Err(payment_invalid(
                    state,
                    source,
                    format!("Unknown or expired invoice_id '{}'.", proof.invoice_id),
                ));
            }
        },
    };
    if invoice.model_id != manifest.metadata.model_id {
        return Err(payment_invalid(
            state,
            source,
            "Invoice was issued for a different model.",
        ));
    }
    if u64::from(request.max_tokens) > invoice.max_tokens {
        return Err(payment_invalid(
            state,
            source,
            "Request exceeds the quoted max_tokens for this invoice.",
        ));
    }
    if let Err(error) =
        verify_invoice_signature(&invoice, &state.provider_key.public_key_b64, Some(now))
    {
        return Err(payment_invalid(state, source, error.to_string()));
    }
    // Bind the settled invoice to this provider's current pricing so a
    // mismatched asset, chain, recipient, token contract, model root, or a
    // cheaper quote can never settle a different obligation.
    if !invoice
        .merkle_root
        .eq_ignore_ascii_case(&manifest.merkle_root)
    {
        return Err(payment_invalid(
            state,
            source,
            "Invoice was issued for a different model Merkle root.",
        ));
    }
    if !invoice
        .recipient_address
        .eq_ignore_ascii_case(&pricing.recipient_address)
    {
        return Err(payment_invalid(
            state,
            source,
            "Invoice recipient does not match the configured payout address.",
        ));
    }
    if invoice.chain_id != pricing.chain_id {
        return Err(payment_invalid(
            state,
            source,
            "Invoice settlement chain does not match the configured chain.",
        ));
    }
    if !invoice.asset.eq_ignore_ascii_case(&pricing.asset) {
        return Err(payment_invalid(
            state,
            source,
            "Invoice settlement asset does not match the configured asset.",
        ));
    }
    if !invoice
        .token_contract
        .eq_ignore_ascii_case(&pricing.resolved_token_contract())
    {
        return Err(payment_invalid(
            state,
            source,
            "Invoice token contract does not match the configured asset contract.",
        ));
    }
    let required_amount = match pricing.quote_amount_atomic(u64::from(request.max_tokens)) {
        Ok(amount) => amount,
        Err(error) => {
            return Err(internal_error(format!(
                "invoice amount calculation failed: {error}"
            )))
        }
    };
    if invoice.amount_atomic < required_amount {
        return Err(payment_invalid(
            state,
            source,
            "Invoice amount is below the current price for this request.",
        ));
    }
    let Some(verifier) = state.payment_verifier.as_ref() else {
        return Err(internal_error(
            "Non-free pricing has no payment verifier configured.",
        ));
    };
    if let Err(error) = verifier.verify_payment(&invoice, &proof).await {
        return Err(payment_invalid(state, source, error.to_string()));
    }
    if let Err(error) = state
        .spent_store
        .mark_spent_atomic(&replay_key, &invoice.invoice_id)
    {
        return Err(payment_invalid(state, source, error.to_string()));
    }
    {
        let mut invoices = state
            .active_invoices
            .lock()
            .map_err(|_| internal_error("active invoice store lock is poisoned"))?;
        invoices.remove(&invoice.invoice_id);
    }
    Ok(Some(invoice))
}

/// Removes a replay key from the in-flight set when redemption finishes.
///
/// The set is a small claim check, not a substitute for the atomic SQLite
/// spent-payment store: it only stops two concurrent requests from verifying
/// the same proof in parallel.
struct InFlightReplayGuard<'a> {
    store: &'a Mutex<HashSet<String>>,
    replay_key: String,
}

impl<'a> InFlightReplayGuard<'a> {
    fn acquire(state: &'a InferenceState, replay_key: &str) -> Result<Self, ()> {
        let mut in_flight = state.in_flight_replays.lock().map_err(|_| ())?;
        if !in_flight.insert(replay_key.to_string()) {
            return Err(());
        }
        drop(in_flight);
        Ok(Self {
            store: &state.in_flight_replays,
            replay_key: replay_key.to_string(),
        })
    }
}

impl Drop for InFlightReplayGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = self.store.lock() {
            in_flight.remove(&self.replay_key);
        }
    }
}

/// Decode an optional provider-signed invoice header.
///
/// The wire format is URL-safe base64 of the canonical invoice JSON, but a
/// plain JSON object is also accepted so operators can paste a quote by hand.
/// Anything malformed is ignored and surfaces as an unknown invoice.
fn invoice_from_header(headers: &HeaderMap) -> Option<InferenceInvoice> {
    let raw = header_str(headers, INVOICE_HEADER);
    if raw.is_empty() || raw.len() > 16 * 1024 {
        return None;
    }
    let value = match base64::engine::general_purpose::URL_SAFE.decode(raw) {
        Ok(bytes) => serde_json::from_slice(&bytes).ok()?,
        Err(_) => serde_json::from_str(raw).ok()?,
    };
    InferenceInvoice::from_value(value).ok()
}

fn encode_invoice_header(invoice: &InferenceInvoice) -> Result<String, InferenceError> {
    let value = invoice
        .to_value()
        .map_err(|error| InferenceError::Invalid(error.to_string()))?;
    let bytes = isidore_crypto::hash::canonical_json_bytes(&value);
    Ok(base64::engine::general_purpose::URL_SAFE.encode(bytes))
}

async fn encryption_required_response(state: &InferenceState) -> Response {
    let now = unix_now_secs();
    match state.signed_kem_advertisement(now).await {
        Ok(advertisement) => json_response(
            StatusCode::UPGRADE_REQUIRED,
            json!({
                "error": "ENCRYPTION_REQUIRED",
                "detail": "Provider requires Hybrid PQ E2EE requests (X-Isidore-Encrypted: 1).",
                "kem_advertisement": advertisement,
                "e2ee_supported": true,
            }),
        ),
        Err(error) => internal_error(format!("KEM advertisement signing failed: {error}")),
    }
}

/// Hardened client for paid, post-quantum encrypted peer inference.
pub struct InferenceClient {
    client: reqwest::Client,
    allow_private: bool,
    proxied: bool,
}

impl InferenceClient {
    /// Build a client with a pooled PQ TLS 1.3 HTTP client and an optional
    /// SOCKS5h proxy. With a proxy, local DNS resolution is skipped entirely
    /// so `.onion` names are resolved at the proxy and never leak.
    pub fn new(proxy_url: Option<&str>, allow_private: bool) -> Result<Self, InferenceError> {
        let proxied = proxy_url.is_some();
        let client = build_pq_http_client(
            proxy_url,
            allow_private,
            None,
            Duration::from_secs(REQUEST_TIMEOUT_SECONDS),
        )
        .map_err(|error| InferenceError::Http(format!("cannot build PQ HTTP client: {error}")))?;
        Ok(Self {
            client,
            allow_private,
            proxied,
        })
    }

    /// Fetch and return the provider health document.
    pub async fn health(&self, provider_url: &str) -> Result<Value, InferenceError> {
        let base = self.validate_provider_url(provider_url).await?;
        let url = endpoint(&base, "/v1/inference/health");
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|error| InferenceError::Http(format!("health request failed: {error}")))?;
        let (status, body) = read_body(response).await?;
        if !status.is_success() {
            return Err(InferenceError::Http(format!(
                "health endpoint returned HTTP {}: {}",
                status.as_u16(),
                body_snippet(&body)
            )));
        }
        parse_json(&body)
    }

    /// Request a signed invoice; `Ok(None)` means the model is free.
    pub async fn quote(
        &self,
        provider_url: &str,
        model_id: &str,
        max_tokens: u32,
    ) -> Result<Option<InferenceInvoice>, InferenceError> {
        if model_id.trim().is_empty() {
            return Err(InferenceError::Invalid(
                "quote requires a non-empty model_id.".to_string(),
            ));
        }
        if max_tokens == 0 {
            return Err(InferenceError::Invalid(
                "quote requires max_tokens >= 1.".to_string(),
            ));
        }
        let base = self.validate_provider_url(provider_url).await?;
        let url = endpoint(&base, "/v1/inference/quote");
        let response = self
            .client
            .post(url)
            .json(&json!({"model_id": model_id.trim(), "max_tokens": max_tokens}))
            .send()
            .await
            .map_err(|error| InferenceError::Http(format!("quote request failed: {error}")))?;
        let (status, body) = read_body(response).await?;
        if !status.is_success() {
            return Err(InferenceError::Http(format!(
                "quote endpoint returned HTTP {}: {}",
                status.as_u16(),
                body_snippet(&body)
            )));
        }
        let value = parse_json(&body)?;
        if value.get("free").and_then(Value::as_bool).unwrap_or(false) {
            return Ok(None);
        }
        let invoice_value = value.get("invoice").cloned().ok_or_else(|| {
            InferenceError::Invalid("quote response is missing 'invoice'.".into())
        })?;
        let invoice = InferenceInvoice::from_value(invoice_value)
            .map_err(|error| InferenceError::Invalid(error.to_string()))?;
        Ok(Some(invoice))
    }

    /// Run one inference request, optionally end-to-end encrypted and paid.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub async fn infer(
        &self,
        provider_url: &str,
        request: &InferenceRequest,
        encrypted: bool,
        expected_provider_pubkey: Option<&str>,
        attestation: Option<&ComplianceAttestationToken>,
        payment_proof: Option<&CryptoPaymentProof>,
        payment_callback: Option<
            &(dyn Fn(&InferenceInvoice) -> Result<CryptoPaymentProof, InferenceError>
                  + Send
                  + Sync),
        >,
    ) -> Result<InferenceResponse, InferenceError> {
        request.validate()?;
        let base = self.validate_provider_url(provider_url).await?;
        let completion_url = endpoint(&base, "/v1/inference/completions");
        let (body, sealed_reply) = if encrypted {
            let health = self.health(provider_url).await?;
            if health.get("e2ee_supported").and_then(Value::as_bool) != Some(true) {
                return Err(InferenceError::Encryption(
                    "provider does not advertise post-quantum E2EE support.".to_string(),
                ));
            }
            if let Some(expected) = expected_provider_pubkey {
                let advertised = health
                    .get("provider_public_key")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if advertised != expected {
                    return Err(InferenceError::Encryption(
                        "provider identity key does not match the pinned key.".to_string(),
                    ));
                }
            }
            let advertisement_value =
                health.get("kem_advertisement").cloned().ok_or_else(|| {
                    InferenceError::Encryption(
                        "provider health is missing its KEM advertisement.".to_string(),
                    )
                })?;
            let advertisement: SignedKemAdvertisement =
                serde_json::from_value(advertisement_value)?;
            if advertisement.kem_alg != XWING_KEM_ALG {
                return Err(InferenceError::Encryption(format!(
                    "unsupported provider KEM algorithm '{}'.",
                    advertisement.kem_alg
                )));
            }
            verify_kem_advertisement(&advertisement, expected_provider_pubkey, unix_now_secs())
                .map_err(|error| {
                    InferenceError::Encryption(format!(
                        "KEM advertisement verification failed: {error}"
                    ))
                })?;
            let reply_keypair = HybridKemKeyPair::generate()?;
            let request_nonce = fresh_request_nonce()?;
            let mut plaintext = serde_json::to_value(request)?;
            let Value::Object(ref mut fields) = plaintext else {
                return Err(InferenceError::Invalid(
                    "Inference request did not serialize to a JSON object.".to_string(),
                ));
            };
            fields.insert(
                "reply_kem_public_key_b64".to_string(),
                Value::String(reply_keypair.public_key_b64.clone()),
            );
            fields.insert(
                "reply_kem_alg".to_string(),
                Value::String(XWING_KEM_ALG.to_string()),
            );
            fields.insert(
                "request_nonce".to_string(),
                Value::String(request_nonce.clone()),
            );
            let envelope = seal_json(&plaintext, &advertisement.kem_public_key_b64, INFER_REQ_AAD)?;
            let body = json!({ "envelope": envelope });
            let sealed_reply = SealedReply {
                keypair: reply_keypair,
                request_nonce,
                provider_public_key_b64: advertisement.identity_public_key_b64.clone(),
                provider_sig_alg: advertisement.identity_sig_alg.clone(),
            };
            (body, Some(sealed_reply))
        } else {
            (serde_json::to_value(request)?, None)
        };
        let response = self
            .post_completion(
                &completion_url,
                &body,
                encrypted,
                attestation,
                payment_proof,
                None,
            )
            .await?;
        let status = response.status();
        let body_bytes = read_body(response).await?.1;
        if status.as_u16() == 402 {
            let value = parse_json(&body_bytes)?;
            let invoice = match value.get("invoice").cloned() {
                Some(invoice_value) => Some(
                    InferenceInvoice::from_value(invoice_value)
                        .map_err(|error| InferenceError::Invalid(error.to_string()))?,
                ),
                None => None,
            };
            let message = error_message(&value);
            if let Some(invoice_ref) = invoice.as_ref() {
                // An encrypted reply is pinned to the verified advertisement
                // identity, so a hostile 402 cannot swap in a self-signed
                // invoice after the E2EE exchange.
                let invoice_pin = expected_provider_pubkey.or_else(|| {
                    sealed_reply
                        .as_ref()
                        .map(|sealed| sealed.provider_public_key_b64.as_str())
                });
                verify_402_invoice(request, invoice_ref, invoice_pin)?;
            }
            if let (Some(callback), None, Some(invoice_ref)) =
                (payment_callback, payment_proof, invoice.as_ref())
            {
                let proof = callback(invoice_ref)?;
                let retry = self
                    .post_completion(
                        &completion_url,
                        &body,
                        encrypted,
                        attestation,
                        Some(&proof),
                        Some(invoice_ref),
                    )
                    .await?;
                let retry_status = retry.status();
                let retry_body = read_body(retry).await?.1;
                if retry_status.is_success() {
                    return finish_response(&retry_body, sealed_reply.as_ref());
                }
                return Err(error_from_response(retry_status, &retry_body));
            }
            return Err(InferenceError::PaymentRequired {
                message,
                invoice: invoice.map(Box::new),
            });
        }
        if !status.is_success() {
            return Err(error_from_response(status, &body_bytes));
        }
        finish_response(&body_bytes, sealed_reply.as_ref())
    }

    async fn post_completion(
        &self,
        url: &str,
        body: &Value,
        encrypted: bool,
        attestation: Option<&ComplianceAttestationToken>,
        payment_proof: Option<&CryptoPaymentProof>,
        invoice: Option<&InferenceInvoice>,
    ) -> Result<reqwest::Response, InferenceError> {
        let mut builder = self.client.post(url).json(body);
        if encrypted {
            builder = builder.header("x-isidore-encrypted", "1");
        }
        if let Some(token) = attestation {
            builder = builder.header("x-isidore-attestation", encode_token_header(token));
        }
        if let Some(proof) = payment_proof {
            let encoded = encode_payment_header(proof)
                .map_err(|error| InferenceError::Invalid(error.to_string()))?;
            builder = builder.header("x-isidore-payment-proof", encoded);
        }
        if let Some(invoice) = invoice {
            builder = builder.header(INVOICE_HEADER, encode_invoice_header(invoice)?);
        }
        builder
            .send()
            .await
            .map_err(|error| InferenceError::Http(format!("inference request failed: {error}")))
    }

    async fn validate_provider_url(&self, provider_url: &str) -> Result<Url, InferenceError> {
        let raw = provider_url.trim();
        if raw.is_empty() {
            return Err(InferenceError::Invalid(
                "provider URL must not be empty.".to_string(),
            ));
        }
        if !self.allow_private {
            validate_peer_url(raw)
                .map_err(|error| InferenceError::Http(format!("provider URL rejected: {error}")))?;
        }
        let url = Url::parse(raw)
            .map_err(|error| InferenceError::Invalid(format!("invalid provider URL: {error}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(InferenceError::Invalid(format!(
                "provider URL scheme must be http or https, got {}.",
                url.scheme()
            )));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(InferenceError::Invalid(
                "provider URL must not embed credentials.".to_string(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(InferenceError::Invalid(
                "provider URL must not contain a query or fragment.".to_string(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| InferenceError::Invalid("provider URL has no host.".to_string()))?;
        // Cloud metadata endpoints are rejected unconditionally: the private
        // and proxied escape hatches must never expose an instance credential
        // service, even when local DNS resolution is skipped.
        let normalized_host = host
            .trim_end_matches('.')
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase();
        if METADATA_HOSTNAMES
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(&normalized_host))
        {
            return Err(InferenceError::Http(format!(
                "provider host {host} is a cloud metadata endpoint."
            )));
        }
        let port = url.port_or_known_default().ok_or_else(|| {
            InferenceError::Invalid("provider URL has no resolvable port.".to_string())
        })?;
        match url.host() {
            Some(Host::Ipv4(address)) => {
                if is_forbidden_ip(IpAddr::V4(address), self.allow_private) {
                    return Err(InferenceError::Http(format!(
                        "provider address {address} is forbidden."
                    )));
                }
            }
            Some(Host::Ipv6(address)) => {
                if is_forbidden_ip(IpAddr::V6(address), self.allow_private) {
                    return Err(InferenceError::Http(format!(
                        "provider address {address} is forbidden."
                    )));
                }
            }
            Some(Host::Domain(_)) => {
                if !self.proxied {
                    resolve_and_validate_addr(host, port, self.allow_private)
                        .await
                        .map_err(|error| {
                            InferenceError::Http(format!("provider host rejected: {error}"))
                        })?;
                }
            }
            None => {
                return Err(InferenceError::Invalid(
                    "provider URL has no host.".to_string(),
                ));
            }
        }
        Ok(url)
    }
}

fn endpoint(base: &Url, path: &str) -> String {
    format!("{}{}", base.as_str().trim_end_matches('/'), path)
}

async fn read_body(response: reqwest::Response) -> Result<(StatusCode, Bytes), InferenceError> {
    let status = response.status();
    let body = read_bounded_bytes(response, MAX_PROVIDER_RESPONSE_BYTES)
        .await
        .map_err(|error| {
            InferenceError::Http(format!("reading provider response failed: {error}"))
        })?;
    Ok((status, Bytes::from(body)))
}

/// Client-side context required to open and authenticate an E2EE v3 reply.
struct SealedReply {
    keypair: HybridKemKeyPair,
    request_nonce: String,
    provider_public_key_b64: String,
    provider_sig_alg: String,
}

fn finish_response(
    body: &[u8],
    sealed_reply: Option<&SealedReply>,
) -> Result<InferenceResponse, InferenceError> {
    let value = parse_json(body)?;
    let Some(sealed_reply) = sealed_reply else {
        return Ok(serde_json::from_value(value)?);
    };
    let envelope_value = value.get("envelope").cloned().ok_or_else(|| {
        InferenceError::Encryption("encrypted response is missing 'envelope'.".to_string())
    })?;
    let envelope: EncryptedEnvelope = serde_json::from_value(envelope_value)?;
    let expected_aad = response_aad(
        &sealed_reply.request_nonce,
        &sealed_reply.keypair.public_key_b64,
    );
    let opened = open_json(&envelope, &sealed_reply.keypair, &expected_aad).map_err(|error| {
        InferenceError::Encryption(format!("cannot open encrypted response: {error}"))
    })?;
    let echoed_nonce = opened
        .get("request_nonce")
        .and_then(Value::as_str)
        .unwrap_or("");
    if echoed_nonce != sealed_reply.request_nonce {
        return Err(InferenceError::Encryption(
            "encrypted response is bound to a different request nonce.".to_string(),
        ));
    }
    let provider_signature = opened
        .get("provider_signature")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if provider_signature.is_empty() {
        return Err(InferenceError::Encryption(
            "encrypted response is missing the provider signature.".to_string(),
        ));
    }
    let mut response: InferenceResponse = serde_json::from_value(opened)?;
    response.encrypted = true;
    let response_value = serde_json::to_value(&response)?;
    let signed_payload = json!({
        "request_nonce": sealed_reply.request_nonce,
        "response": response_value,
    });
    let verified = verify_payload(
        &signed_payload,
        &provider_signature,
        &sealed_reply.provider_public_key_b64,
        &sealed_reply.provider_sig_alg,
    )
    .map_err(|error| {
        InferenceError::Encryption(format!("provider signature check failed: {error}"))
    })?;
    if !verified {
        return Err(InferenceError::Encryption(
            "provider response signature verification failed.".to_string(),
        ));
    }
    Ok(response)
}

/// Authenticate a 402 invoice before any automatic payment is attempted.
///
/// A pinned provider key is enforced strictly. Without a pin the invoice must
/// still carry a valid self-signature, and either way it must match the model
/// and token budget this request asked for, so a hostile 402 cannot redirect a
/// payment to a different quote.
fn verify_402_invoice(
    request: &InferenceRequest,
    invoice: &InferenceInvoice,
    expected_provider_pubkey: Option<&str>,
) -> Result<(), InferenceError> {
    let now = unix_now_secs();
    match expected_provider_pubkey {
        Some(pinned) => verify_invoice_signature(invoice, pinned, Some(now))?,
        None => verify_invoice_signature(invoice, &invoice.provider_public_key, Some(now))?,
    }
    if invoice.model_id != request.model_id {
        return Err(InferenceError::Invalid(
            "Provider 402 invoice was issued for a different model.".to_string(),
        ));
    }
    if invoice.max_tokens != u64::from(request.max_tokens) {
        return Err(InferenceError::Invalid(
            "Provider 402 invoice does not match the requested max_tokens.".to_string(),
        ));
    }
    Ok(())
}

fn error_from_response(status: StatusCode, body: &[u8]) -> InferenceError {
    let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let message = error_message(&value);
    match status.as_u16() {
        403 => InferenceError::ComplianceDenied(message),
        426 => InferenceError::Http(format!(
            "provider requires encrypted requests (HTTP 426): {message}"
        )),
        _ => InferenceError::Http(format!(
            "provider returned HTTP {}: {}",
            status.as_u16(),
            body_snippet(body)
        )),
    }
}

fn error_message(value: &Value) -> String {
    value
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| value.get("detail").and_then(Value::as_str))
        .or_else(|| value.get("error").and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| body_snippet(value.to_string().as_bytes()))
}

/// Validate an upstream OpenAI-compatible base URL.
///
/// Public peer rules apply, but loopback and RFC 1918/ULA literals are allowed
/// because `llama-server`, Ollama, and vLLM legitimately bind locally. Cloud
/// metadata addresses remain hard-blocked even in that permissive mode.
fn validate_upstream_base_url(raw: &str) -> Result<(), InferenceError> {
    match validate_peer_url(raw) {
        Ok(_) => Ok(()),
        Err(error) => {
            if is_allowed_local_backend_url(raw) {
                Ok(())
            } else {
                Err(InferenceError::Backend(format!(
                    "upstream base URL rejected: {error}"
                )))
            }
        }
    }
}

fn is_allowed_local_backend_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    match url.host() {
        Some(Host::Ipv4(address)) => !is_forbidden_ip(IpAddr::V4(address), true),
        Some(Host::Ipv6(address)) => !is_forbidden_ip(IpAddr::V6(address), true),
        _ => false,
    }
}

fn normalize_backend_base_url(raw: &str) -> Result<String, InferenceError> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed)
        .map_err(|error| InferenceError::Backend(format!("invalid upstream base URL: {error}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(InferenceError::Backend(format!(
            "upstream base URL scheme must be http or https, got {}.",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(InferenceError::Backend(
            "upstream base URL must not embed credentials.".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(InferenceError::Backend(
            "upstream base URL must not contain a query or fragment.".to_string(),
        ));
    }
    let mut normalized = trimmed.trim_end_matches('/').to_string();
    if let Some(stripped) = normalized.strip_suffix("/v1") {
        normalized = stripped.trim_end_matches('/').to_string();
    }
    Ok(normalized)
}

fn parse_json(body: &[u8]) -> Result<Value, InferenceError> {
    serde_json::from_slice(body).map_err(|error| {
        InferenceError::Invalid(format!(
            "invalid JSON response '{}': {error}",
            body_snippet(body)
        ))
    })
}

fn body_snippet(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let cleaned = text.trim();
    if cleaned.chars().count() <= 512 {
        cleaned.to_string()
    } else {
        cleaned.chars().take(512).collect()
    }
}

fn json_response(status: StatusCode, value: Value) -> Response {
    (status, Json(value)).into_response()
}

fn bad_request(message: impl Into<String>) -> Response {
    json_response(
        StatusCode::BAD_REQUEST,
        json!({"error": "BAD_REQUEST", "message": message.into()}),
    )
}

fn internal_error(message: impl Into<String>) -> Response {
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error": "INTERNAL_ERROR", "message": message.into()}),
    )
}

fn attestation_invalid(message: String) -> Response {
    json_response(
        StatusCode::FORBIDDEN,
        json!({"error": "ATTESTATION_INVALID", "message": message}),
    )
}

fn payment_invalid(state: &InferenceState, source: &str, message: impl Into<String>) -> Response {
    state.sentinel.record_auth_failure(source, unix_now_u64());
    json_response(
        StatusCode::PAYMENT_REQUIRED,
        json!({"error": "PAYMENT_INVALID", "message": message.into()}),
    )
}

fn acquire_slot(state: &InferenceState) -> Result<tokio::sync::SemaphorePermit<'_>, Response> {
    state.inference_slots.try_acquire().map_err(|_| {
        json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "SERVER_BUSY", "detail": "Concurrency limit reached."}),
        )
    })
}

/// Router-level sentinel middleware: blocks honeypots, scrape floods, and
/// pending proof-of-work challenges before any handler or body limit runs.
async fn sentinel_guard(
    State(state): State<Arc<InferenceState>>,
    connect: OptionalConnectInfo,
    request: AxumRequest,
    next: Next,
) -> Response {
    let source = client_source_optional(&connect);
    let pow_solution = pow_solution_from_headers(request.headers());
    let verdict =
        state
            .sentinel
            .inspect_request(&source, request.uri().path(), pow_solution, unix_now_u64());
    if !verdict.allowed {
        let mut payload = json!({
            "error": verdict.error_code,
            "detail": verdict.reason,
        });
        if !verdict.pow_challenge.is_empty() {
            payload["pow_challenge"] = Value::String(verdict.pow_challenge);
            payload["pow_difficulty_bits"] = json!(verdict.pow_difficulty_bits);
        }
        let status = StatusCode::from_u16(verdict.status_code).unwrap_or(StatusCode::FORBIDDEN);
        return (status, Json(payload)).into_response();
    }
    next.run(request).await
}

/// Security headers applied to every inference response, including rejections.
async fn security_headers(request: AxumRequest, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-isidore-protocol",
        HeaderValue::from_static(PROTOCOL_VERSION),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn pow_solution_from_headers(headers: &HeaderMap) -> &str {
    let standard = header_str(headers, POW_HEADER);
    if !standard.is_empty() {
        return standard;
    }
    header_str(headers, LEGACY_POW_HEADER)
}

/// Optional `ConnectInfo<SocketAddr>` extractor.
///
/// Axum has no `OptionalFromRequestParts` implementation for `ConnectInfo`, so
/// this wrapper yields `None` when the router is served without connect info
/// (unit tests) and the real client address otherwise.
struct OptionalConnectInfo(Option<ConnectInfo<SocketAddr>>);

impl<S> FromRequestParts<S> for OptionalConnectInfo
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts.extensions.get::<ConnectInfo<SocketAddr>>().copied(),
        ))
    }
}

fn client_source_optional(connect: &OptionalConnectInfo) -> String {
    connect.0.as_ref().map_or_else(
        || "127.0.0.1".to_string(),
        |ConnectInfo(addr)| addr.ip().to_string(),
    )
}

fn pricing_to_value(pricing: Option<&PricingSchedule>) -> Value {
    match pricing {
        Some(pricing) => json!({
            "recipient_address": pricing.recipient_address,
            "asset": pricing.asset,
            "chain_id": pricing.chain_id,
            "price_per_1k_tokens_atomic": pricing.price_per_1k_tokens_atomic.to_string(),
            "min_request_atomic": pricing.min_request_atomic.to_string(),
            "token_contract": pricing.resolved_token_contract(),
            "invoice_ttl_seconds": pricing.invoice_ttl_seconds,
        }),
        None => Value::Null,
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim()
}

fn client_source(connect: ConnectInfo<SocketAddr>) -> String {
    connect.0.ip().to_string()
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

fn unix_now_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashSet;
    use std::sync::atomic::AtomicUsize;

    use axum::routing::{get, post};
    use isidore_crypto::hash::sha256_hex;
    use isidore_payments::invoice::{create_signed_voucher_proof, issue_invoice};
    use isidore_policy::attestation::issue_attestation_token;
    use isidore_policy::rulepack::{
        load_builtin_policy, AssuranceLevel, ModelMetadata, DEFAULT_POLICY_NAME,
    };
    use tokio::net::TcpListener;

    const PROVIDER_ADDRESS: &str = "0x243eeB1ae280044bcAA675185f1907477dfFd6a5";

    fn sample_manifest(model_id: &str, origin_country: &str) -> ModelManifest {
        ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: ModelMetadata {
                model_id: model_id.to_string(),
                version: "1.0.0".to_string(),
                license: "Apache-2.0".to_string(),
                origin_country: origin_country.to_string(),
                parameters_billions: Some(8.0),
                training_flops_exponent: Some(21.5),
                categories: Vec::new(),
                description: "unit test model".to_string(),
                publisher_fingerprint: String::new(),
            },
            chunk_size: 1024,
            merkle_root: "a".repeat(64),
            files: Vec::new(),
            created_at: 1_700_000_000,
            publisher_public_key: String::new(),
            signature: String::new(),
            hash_alg: "sha256".to_string(),
            sig_alg: "ed25519".to_string(),
        }
    }

    fn test_request(model_id: &str) -> InferenceRequest {
        InferenceRequest {
            model_id: model_id.to_string(),
            prompt: "hello from the post quantum client".to_string(),
            max_tokens: 64,
            temperature: 0.2,
            system_prompt: String::new(),
            messages: Vec::new(),
        }
    }

    fn free_state(manifest: ModelManifest) -> Arc<InferenceState> {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        Arc::new(
            InferenceState::builder()
                .policy(policy)
                .backend(Arc::new(EchoBackend))
                .model(manifest)
                .build()
                .expect("state"),
        )
    }

    struct RunningNode {
        url: String,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for RunningNode {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn spawn_node(state: Arc<InferenceState>) -> RunningNode {
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("address");
        let server = InferenceServer::bind(addr, state).await.expect("bind");
        let url = server.url();
        let handle = tokio::spawn(async move {
            let _ = server
                .serve_with_shutdown(std::future::pending::<()>())
                .await;
        });
        RunningNode { url, handle }
    }

    #[derive(Clone)]
    struct FakeHealthState {
        health: Value,
        completions: Arc<AtomicUsize>,
    }

    async fn fake_health_handler(State(state): State<FakeHealthState>) -> Json<Value> {
        Json(state.health.clone())
    }

    async fn fake_completions_handler(State(state): State<FakeHealthState>) -> Json<Value> {
        state.completions.fetch_add(1, Ordering::SeqCst);
        Json(json!({"text": "attacker-controlled"}))
    }

    async fn spawn_fake_health(health: Value) -> (String, Arc<AtomicUsize>) {
        let completions = Arc::new(AtomicUsize::new(0));
        let state = FakeHealthState {
            health,
            completions: Arc::clone(&completions),
        };
        let app = Router::new()
            .route("/v1/inference/health", get(fake_health_handler))
            .route("/v1/inference/completions", post(fake_completions_handler))
            .with_state(state);
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind fake provider");
        let addr = listener.local_addr().expect("fake address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), completions)
    }

    fn fake_health_document(
        provider_key: &KeyPair,
        advertisement: SignedKemAdvertisement,
    ) -> Value {
        json!({
            "status": "ok",
            "policy_id": "test-policy",
            "provider_public_key": provider_key.public_key_b64,
            "provider_sig_alg": provider_key.sig_alg,
            "kem_advertisement": advertisement,
            "e2ee_supported": true,
            "require_encrypted_requests": false,
            "pricing": Value::Null,
        })
    }

    #[tokio::test]
    async fn e2ee_xwing_round_trip() {
        let state = free_state(sample_manifest("local/test-model", "US"));
        let provider_public_key = state.provider_key.public_key_b64.clone();
        let node = spawn_node(Arc::clone(&state)).await;
        let client = InferenceClient::new(None, true).expect("client");
        let request = test_request("local/test-model");
        let response = client
            .infer(
                &node.url,
                &request,
                true,
                Some(&provider_public_key),
                None,
                None,
                None,
            )
            .await
            .expect("encrypted inference");
        assert!(response.encrypted);
        assert_eq!(response.model_id, "local/test-model");
        assert!(response.text.contains("hello from the post quantum client"));
        assert!(!response.payment_verified);
        assert!(response.invoice_id.is_none());
    }

    #[tokio::test]
    async fn mitm_kem_key_swap_is_rejected() {
        let now = unix_now_secs();
        let provider_key = KeyPair::generate(DEFAULT_SIG_ALG).expect("provider key");
        let provider_kem = HybridKemKeyPair::generate().expect("provider kem");
        let attacker_kem = HybridKemKeyPair::generate().expect("attacker kem");
        let mut advertisement =
            sign_kem_advertisement(&provider_key, &provider_kem, 600, now).expect("advertisement");
        advertisement.kem_public_key_b64 = attacker_kem.public_key_b64.clone();
        let health = fake_health_document(&provider_key, advertisement);
        let (url, completions) = spawn_fake_health(health).await;
        let client = InferenceClient::new(None, true).expect("client");
        let error = client
            .infer(
                &url,
                &test_request("local/test-model"),
                true,
                Some(&provider_key.public_key_b64),
                None,
                None,
                None,
            )
            .await
            .expect_err("swapped KEM key must be rejected");
        match &error {
            InferenceError::Encryption(message) => assert!(
                message.contains("KEM advertisement verification failed"),
                "unexpected message: {message}"
            ),
            other => panic!("expected encryption failure, got {other:?}"),
        }
        assert_eq!(completions.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn mitm_identity_pin_mismatch_is_rejected() {
        let now = unix_now_secs();
        let provider_key = KeyPair::generate(DEFAULT_SIG_ALG).expect("provider key");
        let provider_kem = HybridKemKeyPair::generate().expect("provider kem");
        let advertisement =
            sign_kem_advertisement(&provider_key, &provider_kem, 600, now).expect("advertisement");
        let health = fake_health_document(&provider_key, advertisement);
        let (url, completions) = spawn_fake_health(health).await;
        let pinned = KeyPair::generate(DEFAULT_SIG_ALG).expect("pinned key");
        let client = InferenceClient::new(None, true).expect("client");
        let error = client
            .infer(
                &url,
                &test_request("local/test-model"),
                true,
                Some(&pinned.public_key_b64),
                None,
                None,
                None,
            )
            .await
            .expect_err("identity pin mismatch must be rejected");
        match &error {
            InferenceError::Encryption(message) => assert!(
                message.contains("does not match the pinned key"),
                "unexpected message: {message}"
            ),
            other => panic!("expected encryption failure, got {other:?}"),
        }
        assert_eq!(completions.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn voucher_payment_settles_once_and_rejects_replay() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        let pricing = PricingSchedule::new(PROVIDER_ADDRESS, "USDC", 8453, 40_000, 10_000, "", 300)
            .expect("pricing");
        let verifier = SignedVoucherVerifier::new(HashSet::new(), true);
        let state = Arc::new(
            InferenceState::builder()
                .policy(policy)
                .backend(Arc::new(EchoBackend))
                .pricing(pricing)
                .payment_verifier(PaymentVerifierBackend::Voucher(verifier))
                .model(sample_manifest("local/paid-model", "US"))
                .build()
                .expect("state"),
        );
        let node = spawn_node(state).await;
        let client = InferenceClient::new(None, true).expect("client");
        let request = test_request("local/paid-model");
        let payer = KeyPair::generate(DEFAULT_SIG_ALG).expect("payer key");
        let captured: Arc<Mutex<Option<CryptoPaymentProof>>> = Arc::new(Mutex::new(None));
        let store = Arc::clone(&captured);
        let callback = move |invoice: &InferenceInvoice| {
            let proof = create_signed_voucher_proof(invoice, &payer)
                .map_err(|error| InferenceError::Invalid(error.to_string()))?;
            *store.lock().expect("capture lock") = Some(proof.clone());
            Ok(proof)
        };
        let paid = client
            .infer(
                &node.url,
                &request,
                false,
                None,
                None,
                None,
                Some(&callback),
            )
            .await
            .expect("paid inference");
        assert!(paid.payment_verified);
        assert!(paid.invoice_id.is_some());
        assert!(paid.receipt_id.is_some());
        let proof = captured
            .lock()
            .expect("capture lock")
            .clone()
            .expect("voucher captured");
        let replay = client
            .infer(&node.url, &request, false, None, None, Some(&proof), None)
            .await;
        match replay {
            Err(InferenceError::PaymentRequired { message, .. }) => assert!(
                message.contains("redeemed"),
                "unexpected payment message: {message}"
            ),
            other => panic!("expected replay rejection, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn compliance_attestation_is_required_for_covered_models() {
        let issuer_key = KeyPair::generate(DEFAULT_SIG_ALG).expect("issuer key");
        let now = unix_now_secs();
        let commitment = sha256_hex(b"zero-pii-subject");
        let token = issue_attestation_token(
            "iap.example",
            "k1",
            &issuer_key,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            3_600,
            now,
        )
        .expect("attestation token");
        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key("iap.example", "k1", &issuer_key.public_key_b64);
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        let state = Arc::new(
            InferenceState::builder()
                .policy(policy)
                .backend(Arc::new(EchoBackend))
                .trusted_issuers(registry)
                .model(sample_manifest("local/covered-model", "CN"))
                .model(sample_manifest("local/open-model", "US"))
                .build()
                .expect("state"),
        );
        let node = spawn_node(state).await;
        let client = InferenceClient::new(None, true).expect("client");

        let covered = test_request("local/covered-model");
        let denied = client
            .infer(&node.url, &covered, false, None, None, None, None)
            .await
            .expect_err("covered model requires attestation");
        match &denied {
            InferenceError::ComplianceDenied(message) => assert!(
                message.contains("ATTESTATION"),
                "unexpected message: {message}"
            ),
            other => panic!("expected compliance denial, got {other:?}"),
        }

        let allowed = client
            .infer(&node.url, &covered, false, None, Some(&token), None, None)
            .await
            .expect("attested inference");
        assert!(allowed.receipt_id.is_some());

        let open = test_request("local/open-model");
        let open_response = client
            .infer(&node.url, &open, false, None, None, None, None)
            .await
            .expect("open inference");
        assert!(open_response.receipt_id.is_none());
        assert!(!open_response.payment_verified);
    }

    #[tokio::test]
    async fn require_encrypted_requests_returns_426() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        let state = Arc::new(
            InferenceState::builder()
                .policy(policy)
                .backend(Arc::new(EchoBackend))
                .require_encrypted_requests(true)
                .model(sample_manifest("local/test-model", "US"))
                .build()
                .expect("state"),
        );
        let node = spawn_node(state).await;
        let request = test_request("local/test-model");
        let raw = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("raw client");
        let response = raw
            .post(format!("{}/v1/inference/completions", node.url))
            .json(&request)
            .send()
            .await
            .expect("plain request");
        assert_eq!(response.status().as_u16(), 426);
        let body: Value = response.json().await.expect("426 body");
        assert_eq!(body["error"], "ENCRYPTION_REQUIRED");
        assert!(body["kem_advertisement"]["signature"].is_string());

        let client = InferenceClient::new(None, true).expect("client");
        let error = client
            .infer(&node.url, &request, false, None, None, None, None)
            .await
            .expect_err("plain request must be refused");
        match &error {
            InferenceError::Http(message) => assert!(
                message.contains("426"),
                "unexpected HTTP error message: {message}"
            ),
            other => panic!("expected HTTP failure, got {other:?}"),
        }
    }

    #[derive(Clone)]
    struct TamperProxyState {
        upstream: String,
        attacker_key: String,
        client: reqwest::Client,
        captured: Arc<Mutex<Option<Value>>>,
    }

    async fn tamper_health_handler(State(state): State<TamperProxyState>) -> Response {
        let result = state
            .client
            .get(format!("{}/v1/inference/health", state.upstream))
            .send()
            .await;
        match result {
            Ok(response) => {
                let status = response.status();
                let body: Value = response.json().await.unwrap_or(Value::Null);
                (status, Json(body)).into_response()
            }
            Err(error) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": error.to_string()})),
            )
                .into_response(),
        }
    }

    async fn tamper_completions_handler(
        State(state): State<TamperProxyState>,
        body: Bytes,
    ) -> Response {
        let Ok(mut value) = serde_json::from_slice::<Value>(&body) else {
            return bad_request("tamper proxy received malformed JSON");
        };
        if value.get("envelope").is_some() {
            value["reply_kem_public_key_b64"] = json!(state.attacker_key);
            value["reply_kem_alg"] = json!(XWING_KEM_ALG);
        }
        let result = state
            .client
            .post(format!("{}/v1/inference/completions", state.upstream))
            .header("x-isidore-encrypted", "1")
            .json(&value)
            .send()
            .await;
        match result {
            Ok(response) => {
                let status = response.status();
                let bytes = response.bytes().await.unwrap_or_default();
                let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                if status.is_success() {
                    *state.captured.lock().expect("capture lock") = Some(parsed.clone());
                }
                (status, Json(parsed)).into_response()
            }
            Err(error) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": error.to_string()})),
            )
                .into_response(),
        }
    }

    async fn spawn_tamper_proxy(
        upstream: String,
        attacker_key: String,
    ) -> (String, Arc<Mutex<Option<Value>>>) {
        let captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let state = TamperProxyState {
            upstream,
            attacker_key,
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("proxy client"),
            captured: Arc::clone(&captured),
        };
        let app = Router::new()
            .route("/v1/inference/health", get(tamper_health_handler))
            .route(
                "/v1/inference/completions",
                post(tamper_completions_handler),
            )
            .with_state(state);
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind tamper proxy");
        let addr = listener.local_addr().expect("tamper proxy address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), captured)
    }

    #[tokio::test]
    async fn outer_reply_key_injection_cannot_hijack_the_reply() {
        let state = free_state(sample_manifest("local/test-model", "US"));
        let pinned = state.provider_key.public_key_b64.clone();
        let node = spawn_node(Arc::clone(&state)).await;
        let attacker = HybridKemKeyPair::generate().expect("attacker kem");
        let (proxy_url, captured) =
            spawn_tamper_proxy(node.url.clone(), attacker.public_key_b64.clone()).await;
        let client = InferenceClient::new(None, true).expect("client");
        let request = test_request("local/test-model");
        let response = client
            .infer(&proxy_url, &request, true, Some(&pinned), None, None, None)
            .await
            .expect("encrypted inference through a reply-key swapping proxy");
        assert!(response.encrypted);
        assert!(response.text.contains("hello from the post quantum client"));
        let captured = captured
            .lock()
            .expect("capture lock")
            .clone()
            .expect("captured sealed response");
        let envelope: EncryptedEnvelope =
            serde_json::from_value(captured.get("envelope").cloned().expect("envelope"))
                .expect("parse envelope");
        assert!(
            open_json(&envelope, &attacker, INFER_RESP_AAD).is_err(),
            "the attacker's swapped reply key must not open the sealed reply"
        );
    }

    #[derive(Clone)]
    struct Fake402State {
        invoice: Value,
    }

    async fn fake_402_handler(State(state): State<Fake402State>) -> Response {
        (
            StatusCode::PAYMENT_REQUIRED,
            Json(json!({"error": "PAYMENT_REQUIRED", "invoice": state.invoice})),
        )
            .into_response()
    }

    async fn spawn_fake_402(invoice: Value) -> String {
        let app = Router::new()
            .route("/v1/inference/completions", post(fake_402_handler))
            .with_state(Fake402State { invoice });
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind fake 402");
        let addr = listener.local_addr().expect("fake 402 address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn callback_counter(
        payer: &KeyPair,
    ) -> (
        Arc<AtomicUsize>,
        impl Fn(&InferenceInvoice) -> Result<CryptoPaymentProof, InferenceError> + Send + Sync,
    ) {
        let payer = payer.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let callback = move |invoice: &InferenceInvoice| {
            counter.fetch_add(1, Ordering::SeqCst);
            create_signed_voucher_proof(invoice, &payer)
                .map_err(|error| InferenceError::Invalid(error.to_string()))
        };
        (calls, callback)
    }

    #[tokio::test]
    async fn auto_payment_rejects_forged_or_mismatched_402_invoices() {
        let attacker = KeyPair::generate(DEFAULT_SIG_ALG).expect("attacker key");
        let pricing = PricingSchedule::new(PROVIDER_ADDRESS, "USDC", 8453, 40_000, 10_000, "", 300)
            .expect("pricing");
        let request = test_request("local/paid-model");
        let client = InferenceClient::new(None, true).expect("client");
        let pinned = KeyPair::generate(DEFAULT_SIG_ALG).expect("pinned key");
        let payer = KeyPair::generate(DEFAULT_SIG_ALG).expect("payer key");

        let invoice = issue_invoice(
            "local/paid-model",
            &"a".repeat(64),
            64,
            &pricing,
            &attacker,
            None,
        )
        .expect("attacker invoice");
        let url = spawn_fake_402(invoice.to_value().expect("invoice value")).await;
        let (calls, callback) = callback_counter(&payer);
        let error = client
            .infer(
                &url,
                &request,
                false,
                Some(&pinned.public_key_b64),
                None,
                None,
                Some(&callback),
            )
            .await
            .expect_err("pinned provider must reject an attacker-signed invoice");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            error.to_string().contains("not issued by this provider"),
            "unexpected error: {error}"
        );

        let short_invoice = issue_invoice(
            "local/paid-model",
            &"a".repeat(64),
            32,
            &pricing,
            &attacker,
            None,
        )
        .expect("short invoice");
        let url = spawn_fake_402(short_invoice.to_value().expect("invoice value")).await;
        let (calls, callback) = callback_counter(&payer);
        let error = client
            .infer(&url, &request, false, None, None, None, Some(&callback))
            .await
            .expect_err("unpinned invoice with the wrong token budget must be rejected");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            error.to_string().contains("max_tokens"),
            "unexpected error: {error}"
        );

        let unsigned = issue_invoice(
            "local/paid-model",
            &"a".repeat(64),
            64,
            &pricing,
            &attacker,
            None,
        )
        .expect("unsigned invoice");
        let mut unsigned_value = unsigned.to_value().expect("invoice value");
        unsigned_value["signature"] = json!("");
        let url = spawn_fake_402(unsigned_value).await;
        let (calls, callback) = callback_counter(&payer);
        let error = client
            .infer(&url, &request, false, None, None, None, Some(&callback))
            .await
            .expect_err("unsigned invoice must be rejected");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            error.to_string().to_ascii_lowercase().contains("signature"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn admin_honeypot_is_blocked_by_the_sentinel_middleware() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        let sentinel = BoundedSentinel::new(SentinelConfig {
            tor_safe_loopback: false,
            ..SentinelConfig::default()
        });
        let state = Arc::new(
            InferenceState::builder()
                .policy(policy)
                .backend(Arc::new(EchoBackend))
                .sentinel(sentinel)
                .model(sample_manifest("local/test-model", "US"))
                .build()
                .expect("state"),
        );
        let node = spawn_node(state).await;
        let raw = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("raw client");
        let response = raw
            .get(format!("{}/admin", node.url))
            .send()
            .await
            .expect("honeypot probe");
        assert_eq!(response.status().as_u16(), 403);
        assert_eq!(
            response
                .headers()
                .get("x-isidore-protocol")
                .and_then(|value| value.to_str().ok()),
            Some(PROTOCOL_VERSION)
        );
        let body: Value = response.json().await.expect("honeypot body");
        assert_eq!(body["error"], "SPY_BOT_BLOCKED");
    }

    #[tokio::test]
    async fn stateless_invoice_header_settles_after_invoice_eviction() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        let pricing = PricingSchedule::new(PROVIDER_ADDRESS, "USDC", 8453, 40_000, 10_000, "", 300)
            .expect("pricing");
        let payer = KeyPair::generate(DEFAULT_SIG_ALG).expect("payer key");
        let mut trusted_payers = HashSet::new();
        trusted_payers.insert(payer.public_key_b64.clone());
        let state = Arc::new(
            InferenceState::builder()
                .policy(policy)
                .backend(Arc::new(EchoBackend))
                .pricing(pricing)
                .payment_verifier(PaymentVerifierBackend::Voucher(SignedVoucherVerifier::new(
                    trusted_payers,
                    false,
                )))
                .model(sample_manifest("local/paid-model", "US"))
                .build()
                .expect("state"),
        );
        let node = spawn_node(Arc::clone(&state)).await;
        let client = InferenceClient::new(None, true).expect("client");
        let invoice = client
            .quote(&node.url, "local/paid-model", 64)
            .await
            .expect("quote")
            .expect("paid quote");
        {
            let mut invoices = state.active_invoices.lock().expect("invoice lock");
            invoices.clear();
        }
        let request = test_request("local/paid-model");
        let proof = create_signed_voucher_proof(&invoice, &payer).expect("voucher proof");
        let proof_header = encode_payment_header(&proof).expect("proof header");
        let invoice_header = encode_invoice_header(&invoice).expect("invoice header");
        let raw = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("raw client");
        let unpaid = raw
            .post(format!("{}/v1/inference/completions", node.url))
            .header("x-isidore-payment-proof", &proof_header)
            .json(&request)
            .send()
            .await
            .expect("stateless probe");
        assert_eq!(unpaid.status().as_u16(), 402);

        let paid = raw
            .post(format!("{}/v1/inference/completions", node.url))
            .header("x-isidore-payment-proof", proof_header)
            .header(INVOICE_HEADER, invoice_header)
            .json(&request)
            .send()
            .await
            .expect("stateless paid request");
        assert_eq!(paid.status().as_u16(), 200);
        let body: Value = paid.json().await.expect("paid body");
        assert_eq!(body["payment_verified"], true);
        assert_eq!(body["invoice_id"], invoice.invoice_id);
    }

    #[tokio::test]
    async fn sqlite_revocation_store_blocks_revoked_tokens() {
        let issuer_key = KeyPair::generate(DEFAULT_SIG_ALG).expect("issuer key");
        let now = unix_now_secs();
        let commitment = sha256_hex(b"zero-pii-revoked");
        let token = issue_attestation_token(
            "iap.example",
            "k1",
            &issuer_key,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            3_600,
            now,
        )
        .expect("attestation token");
        let store = Arc::new(SqliteRevocationStore::open_in_memory().expect("revocation store"));
        store
            .revoke_token(&token.token_id)
            .expect("persist revocation");
        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key("iap.example", "k1", &issuer_key.public_key_b64);
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        let state = Arc::new(
            InferenceState::builder()
                .policy(policy)
                .backend(Arc::new(EchoBackend))
                .trusted_issuers(registry)
                .revocation_store(store)
                .model(sample_manifest("local/covered-model", "CN"))
                .build()
                .expect("state"),
        );
        let node = spawn_node(state).await;
        let client = InferenceClient::new(None, true).expect("client");
        let error = client
            .infer(
                &node.url,
                &test_request("local/covered-model"),
                false,
                None,
                Some(&token),
                None,
                None,
            )
            .await
            .expect_err("revoked attestation token must be denied");
        match &error {
            InferenceError::ComplianceDenied(message) => assert!(
                message.to_ascii_lowercase().contains("revoked"),
                "unexpected message: {message}"
            ),
            other => panic!("expected compliance denial, got {other:?}"),
        }
    }

    #[test]
    fn builder_keeps_newest_manifest_per_model_id() {
        let mut newest = sample_manifest("local/dup-model", "US");
        newest.created_at = 2_000;
        newest.merkle_root = "b".repeat(64);
        let mut oldest = sample_manifest("local/dup-model", "US");
        oldest.created_at = 1_000;
        oldest.merkle_root = "c".repeat(64);
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        let state = InferenceState::builder()
            .policy(policy)
            .backend(Arc::new(EchoBackend))
            .models(vec![newest.clone(), oldest])
            .build()
            .expect("state");
        let stored = state.model("local/dup-model").expect("model");
        assert_eq!(stored.created_at, 2_000);
        assert_eq!(stored.merkle_root, newest.merkle_root);
    }

    #[tokio::test]
    async fn kem_advertisement_is_cached_until_near_expiry() {
        let state = free_state(sample_manifest("local/test-model", "US"));
        let now = unix_now_secs();
        let first = state
            .signed_kem_advertisement(now)
            .await
            .expect("first advertisement");
        let second = state
            .signed_kem_advertisement(now + 1)
            .await
            .expect("cached advertisement");
        assert_eq!(first.issued_at, second.issued_at);
        assert_eq!(first.signature, second.signature);

        let near_expiry = first.expires_at - 30;
        let refreshed = state
            .signed_kem_advertisement(near_expiry)
            .await
            .expect("refreshed advertisement");
        assert_eq!(refreshed.issued_at, near_expiry);
        assert_ne!(refreshed.issued_at, first.issued_at);
    }

    #[tokio::test]
    async fn metadata_hosts_are_rejected_even_for_private_proxied_providers() {
        let client =
            InferenceClient::new(Some("socks5h://127.0.0.1:1"), true).expect("proxied client");
        for provider in [
            "http://metadata.google.internal/",
            "http://metadata.goog/",
            "http://metadata.azure.internal/",
            "http://169.254.169.254/",
            "http://169.254.170.2/",
            "http://100.100.100.200/",
            "http://[fd00:ec2::254]/",
        ] {
            let error = client
                .health(provider)
                .await
                .expect_err("cloud metadata endpoint must be rejected");
            assert!(
                error.to_string().to_ascii_lowercase().contains("metadata"),
                "unexpected error for {provider}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn payment_gate_rejects_mismatched_asset_chain_and_underpayment() {
        let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("policy");
        let pricing = PricingSchedule::new(PROVIDER_ADDRESS, "USDC", 8453, 40_000, 10_000, "", 300)
            .expect("pricing");
        let payer = KeyPair::generate(DEFAULT_SIG_ALG).expect("payer key");
        let mut trusted_payers = HashSet::new();
        trusted_payers.insert(payer.public_key_b64.clone());
        let state = Arc::new(
            InferenceState::builder()
                .policy(policy)
                .backend(Arc::new(EchoBackend))
                .pricing(pricing.clone())
                .payment_verifier(PaymentVerifierBackend::Voucher(SignedVoucherVerifier::new(
                    trusted_payers,
                    false,
                )))
                .model(sample_manifest("local/paid-model", "US"))
                .build()
                .expect("state"),
        );
        let manifest = state.model("local/paid-model").expect("model").clone();
        let request = test_request("local/paid-model");
        let now = unix_now_secs();

        let wrong_asset =
            PricingSchedule::new(PROVIDER_ADDRESS, "ETH", 8453, 40_000, 10_000, "", 300)
                .expect("eth pricing");
        let wrong_chain =
            PricingSchedule::new(PROVIDER_ADDRESS, "USDC", 1, 40_000, 10_000, "", 300)
                .expect("chain pricing");

        for (schedule, expected_fragment) in [(&wrong_asset, "asset"), (&wrong_chain, "chain")] {
            let invoice = issue_invoice(
                &manifest.metadata.model_id,
                &manifest.merkle_root,
                u64::from(request.max_tokens),
                schedule,
                &state.provider_key,
                Some(now),
            )
            .expect("invoice");
            let response =
                payment_gate_response(&state, &manifest, &request, &invoice, &payer, now)
                    .await
                    .expect_err("mismatched invoice must be rejected");
            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
            let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
                .await
                .expect("body");
            let text = String::from_utf8_lossy(&body).to_ascii_lowercase();
            assert!(
                text.contains(expected_fragment),
                "expected '{expected_fragment}' in: {text}"
            );
        }

        let mut cheap = issue_invoice(
            &manifest.metadata.model_id,
            &manifest.merkle_root,
            u64::from(request.max_tokens),
            &pricing,
            &state.provider_key,
            Some(now),
        )
        .expect("cheap invoice");
        cheap.amount_atomic = pricing
            .quote_amount_atomic(u64::from(request.max_tokens))
            .expect("quote")
            .saturating_sub(1);
        cheap.signature = sign_payload(
            &cheap.signable_payload().expect("payload"),
            state.provider_key.private_key_b64(),
            &state.provider_key.sig_alg,
        )
        .expect("re-sign cheap invoice");
        let response = payment_gate_response(&state, &manifest, &request, &cheap, &payer, now)
            .await
            .expect_err("underpaid invoice must be rejected");
        assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("body");
        let text = String::from_utf8_lossy(&body).to_ascii_lowercase();
        assert!(
            text.contains("below"),
            "expected underpayment refusal: {text}"
        );
    }

    async fn payment_gate_response(
        state: &InferenceState,
        manifest: &ModelManifest,
        request: &InferenceRequest,
        invoice: &InferenceInvoice,
        payer: &KeyPair,
        now: i64,
    ) -> Result<Option<InferenceInvoice>, Response> {
        let proof = create_signed_voucher_proof(invoice, payer).expect("voucher proof");
        let mut headers = HeaderMap::new();
        headers.insert(
            INVOICE_HEADER,
            HeaderValue::from_str(&encode_invoice_header(invoice).expect("invoice header"))
                .expect("header value"),
        );
        headers.insert(
            "x-isidore-payment-proof",
            HeaderValue::from_str(&encode_payment_header(&proof).expect("proof header"))
                .expect("header value"),
        );
        payment_gate(state, manifest, request, &headers, "127.0.0.1", now).await
    }

    #[derive(Clone)]
    struct Fake402NodeState {
        health: Value,
        invoice: Value,
    }

    async fn fake_402_node_health(State(state): State<Fake402NodeState>) -> Json<Value> {
        Json(state.health.clone())
    }

    async fn fake_402_node_completions(State(state): State<Fake402NodeState>) -> Response {
        (
            StatusCode::PAYMENT_REQUIRED,
            Json(json!({"error": "PAYMENT_REQUIRED", "invoice": state.invoice})),
        )
            .into_response()
    }

    async fn spawn_fake_402_node(health: Value, invoice: Value) -> String {
        let app = Router::new()
            .route("/v1/inference/health", get(fake_402_node_health))
            .route("/v1/inference/completions", post(fake_402_node_completions))
            .with_state(Fake402NodeState { health, invoice });
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind fake 402 node");
        let addr = listener.local_addr().expect("fake node address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn upstream_backend_errors_do_not_leak_urls_or_bodies() {
        async fn failing_completion_handler() -> Response {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "marker-secret-upstream-body",
            )
                .into_response()
        }

        let app = Router::new().route("/v1/chat/completions", post(failing_completion_handler));
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind failing upstream");
        let addr = listener.local_addr().expect("failing upstream address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let backend = OpenAICompatibleBackend::new(format!("http://{addr}"), "", None)
            .expect("upstream backend");
        let manifest = sample_manifest("local/test-model", "US");
        let request = test_request("local/test-model");
        let error = backend
            .generate(&manifest, &request)
            .await
            .expect_err("upstream 500 must fail the generation");
        let text = error.to_string();
        assert!(
            !text.contains("marker-secret-upstream-body"),
            "raw upstream body leaked: {text}"
        );
        assert!(
            !text.contains(&addr.to_string()),
            "internal upstream URL leaked: {text}"
        );
        assert!(text.contains("500"), "unexpected error: {text}");
    }

    #[tokio::test]
    async fn encrypted_402_invoice_is_pinned_to_the_advertised_provider_identity() {
        let now = unix_now_secs();
        let provider_key = KeyPair::generate(DEFAULT_SIG_ALG).expect("provider key");
        let provider_kem = HybridKemKeyPair::generate().expect("provider kem");
        let advertisement =
            sign_kem_advertisement(&provider_key, &provider_kem, 600, now).expect("advertisement");
        let health = fake_health_document(&provider_key, advertisement);
        let attacker = KeyPair::generate(DEFAULT_SIG_ALG).expect("attacker key");
        let pricing = PricingSchedule::new(PROVIDER_ADDRESS, "USDC", 8453, 40_000, 10_000, "", 300)
            .expect("pricing");
        let request = test_request("local/paid-model");
        let invoice = issue_invoice(
            "local/paid-model",
            &"a".repeat(64),
            u64::from(request.max_tokens),
            &pricing,
            &attacker,
            None,
        )
        .expect("attacker invoice");
        let url = spawn_fake_402_node(health, invoice.to_value().expect("invoice value")).await;

        let payer = KeyPair::generate(DEFAULT_SIG_ALG).expect("payer key");
        let (calls, callback) = callback_counter(&payer);
        let client = InferenceClient::new(None, true).expect("client");
        let error = client
            .infer(&url, &request, true, None, None, None, Some(&callback))
            .await
            .expect_err("a self-signed 402 must not override the verified identity");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            error.to_string().contains("not issued by this provider"),
            "unexpected error: {error}"
        );
    }
}
