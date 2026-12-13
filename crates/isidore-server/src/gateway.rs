#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! OpenAI-compatible local privacy gateway.
//!
//! Any OpenAI SDK, IDE, or agent harness can point `OPENAI_BASE_URL` at this
//! axum router and transparently run prompts either through Hybrid PQ X-Wing
//! E2EE peer inference (remote provider) or through Merkle-verified local
//! models. Remote transport defaults to encrypted, so a plain-HTTP gateway on
//! loopback still keeps prompts confidential in flight, and a pinned provider
//! identity key makes the encrypted channel MITM-proof.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::ServiceBuilder;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use isidore_crypto::hash::constant_time_eq;
use isidore_crypto::sign::KeyPair;
use isidore_payments::invoice::{
    create_signed_voucher_proof, CryptoPaymentProof, InferenceInvoice,
};
use isidore_policy::attestation::{
    decode_token_header, verify_attestation_token, verify_attestation_token_with_store,
    ComplianceAttestationToken, SqliteRevocationStore, TrustedIssuerRegistry,
};
use isidore_policy::ledger::ReceiptLedger;
use isidore_policy::rulepack::{evaluate_metadata, PolicyDecision, PolicyRulepack, TransferAction};
use isidore_store::blobs::ModelStore;
use isidore_store::manifest::{ModelManifest, StoreError};

use crate::inference::{
    ChatMessage, InferenceBackend, InferenceClient, InferenceError, InferenceRequest,
    InferenceResponse,
};
use crate::swarm::manifest_unsafe_files;

/// Maximum accepted request body: 2 MiB.
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum concurrent in-flight requests.
const MAX_CONCURRENT_REQUESTS: usize = 64;
/// Per-request wall-clock budget.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Default completion budget when the client omits one.
const DEFAULT_COMPLETION_BUDGET: u32 = 256;
/// Largest completion budget accepted (mirrors the peer protocol cap).
const MAX_COMPLETION_BUDGET: u64 = 32_768;
/// Default sampling temperature when the client omits it.
const DEFAULT_TEMPERATURE: f32 = 0.2;
/// Static gateway version header value.
const GATEWAY_HEADER_VALUE: &str = "openai-compat-v3";

/// Monotonic sequence so request ids stay unique under concurrency.
static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

/// Runtime configuration for [`OpenAIGatewayServer`].
#[derive(Clone)]
pub struct GatewayConfig {
    /// Remote inference peer to route through instead of local execution.
    pub remote_provider_url: Option<String>,
    /// Pinned provider identity key, required to make remote X-Wing E2EE MITM-proof.
    pub expected_provider_pubkey: Option<String>,
    /// Encrypt remote requests with X-Wing. Defaults to `true`.
    pub encrypt_remote: bool,
    /// Optional SOCKS5h proxy for remote transport (for example Tor).
    pub proxy_url: Option<String>,
    /// Allow dialing private/loopback remote providers. Defaults to `false`.
    pub allow_private_remote: bool,
    /// Optional zero-PII attestation forwarded to covered remote providers.
    pub attestation: Option<ComplianceAttestationToken>,
    /// Optional automatic voucher signer for HTTP 402 settlement.
    pub payer_key: Option<KeyPair>,
    /// Maximum invoice amount, in atomic units, the gateway will auto-sign with
    /// `payer_key`. Defaults to `0`, which refuses every priced invoice unless
    /// the operator sets an explicit budget.
    pub max_spend_atomic: u128,
    /// Cumulative lifetime budget, in atomic units, across every auto-signed
    /// invoice. Defaults to `0`, which (while `max_spend_atomic > 0`) reuses
    /// `max_spend_atomic` as the cumulative cap unless explicitly raised.
    pub max_total_spend_atomic: u128,
    /// Settlement asset pinned for automatic voucher signing (for example
    /// `USDC`). Required with `payer_key` and a nonzero budget.
    pub allowed_asset: Option<String>,
    /// Settlement chain id pinned for automatic voucher signing. Required with
    /// `payer_key` and a nonzero budget.
    pub allowed_chain_id: Option<u64>,
    /// Optional bearer token every completion request must present. `None`
    /// keeps the gateway open on loopback.
    pub local_auth_token: Option<String>,
    /// Allow X-Wing E2EE to a remote provider without a pinned identity key.
    /// Defaults to `false`, so an unpinned encrypted remote fails closed.
    pub allow_unpinned_remote_e2ee: bool,
    /// Trusted Identity Attestation Provider keys for covered local models.
    pub trusted_issuers: TrustedIssuerRegistry,
    /// Durable revocation store consulted before accepting an attestation.
    pub revocations: Option<Arc<SqliteRevocationStore>>,
    /// Zero-PII receipt ledger recording attestation decisions.
    pub receipt_ledger: Option<Arc<ReceiptLedger>>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            remote_provider_url: None,
            expected_provider_pubkey: None,
            encrypt_remote: true,
            proxy_url: None,
            allow_private_remote: false,
            attestation: None,
            payer_key: None,
            max_spend_atomic: 0,
            max_total_spend_atomic: 0,
            allowed_asset: None,
            allowed_chain_id: None,
            local_auth_token: None,
            allow_unpinned_remote_e2ee: false,
            trusted_issuers: TrustedIssuerRegistry::default(),
            revocations: None,
            receipt_ledger: None,
        }
    }
}

impl GatewayConfig {
    /// Fail-closed startup validation for unsafe transport and payment settings.
    pub fn validate(&self) -> Result<(), String> {
        if self.remote_provider_url.is_some()
            && self.encrypt_remote
            && self.expected_provider_pubkey.is_none()
            && !self.allow_unpinned_remote_e2ee
        {
            return Err(
                "remote E2EE requires a pinned provider identity key; supply \
                 expected_provider_pubkey (--provider-pubkey) or explicitly opt into \
                 allow_unpinned_remote_e2ee."
                    .to_string(),
            );
        }
        if self.payer_key.is_some() && self.max_spend_atomic > 0 {
            let asset_pinned = self
                .allowed_asset
                .as_deref()
                .is_some_and(|asset| !asset.trim().is_empty());
            if !asset_pinned || self.allowed_chain_id.is_none() {
                return Err(
                    "automatic voucher signing requires an allowed settlement asset and chain id \
                     (--allowed-asset and --allowed-chain-id): without both pins a 10^12x ETH/USDC \
                     decimal mismatch can drain the payer budget."
                        .to_string(),
                );
            }
        }
        if let Some(token) = self.local_auth_token.as_deref() {
            if token.trim().is_empty() {
                return Err(
                    "local_auth_token must not be empty; omit it to leave the gateway open."
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

/// Shared gateway state: verified model source, policy, backend seam and config.
pub struct GatewayState {
    /// Content-addressed, Merkle-verified local model store.
    pub store: Arc<ModelStore>,
    /// Active adaptive compliance rulepack.
    pub policy: PolicyRulepack,
    /// Local inference seam (`EchoBackend` in tests, GPU runtime in production).
    pub backend: Arc<dyn InferenceBackend>,
    /// Gateway transport and trust configuration.
    pub config: GatewayConfig,
    /// Pooled HTTP client for the remote provider, built once at startup.
    inference_client: Option<InferenceClient>,
    /// Why the pooled inference client could not be built, if it could not.
    inference_client_error: Option<String>,
    /// `(merkle_root, publisher_public_key, signature)` triples already fully
    /// re-hashed and verified.
    verified_roots: Mutex<HashSet<(String, String, String)>>,
    /// Lifetime total, in atomic units, of invoices auto-signed by this gateway.
    pub cumulative_spend_atomic: Arc<Mutex<u128>>,
    /// Successful `/v1/chat/completions` responses.
    pub chat_completions: AtomicU64,
    /// Successful `/v1/completions` responses.
    pub completions: AtomicU64,
    /// Remote completions that used E2EE.
    pub encrypted_remote_calls: AtomicU64,
    /// Completions executed locally.
    pub local_calls: AtomicU64,
}

impl GatewayState {
    /// Build gateway state with zeroed statistics counters.
    ///
    /// The remote inference client is constructed exactly once here so no HTTP
    /// request ever allocates a fresh reqwest client on a Tokio worker.
    pub fn new(
        store: Arc<ModelStore>,
        policy: PolicyRulepack,
        backend: Arc<dyn InferenceBackend>,
        config: GatewayConfig,
    ) -> Self {
        let (inference_client, inference_client_error) = if config.remote_provider_url.is_some() {
            match InferenceClient::new(config.proxy_url.as_deref(), config.allow_private_remote) {
                Ok(client) => (Some(client), None),
                Err(error) => (None, Some(error.to_string())),
            }
        } else {
            (None, None)
        };
        Self {
            store,
            policy,
            backend,
            config,
            inference_client,
            inference_client_error,
            verified_roots: Mutex::new(HashSet::new()),
            cumulative_spend_atomic: Arc::new(Mutex::new(0)),
            chat_completions: AtomicU64::new(0),
            completions: AtomicU64::new(0),
            encrypted_remote_calls: AtomicU64::new(0),
            local_calls: AtomicU64::new(0),
        }
    }
}

/// A bound gateway ready to serve OpenAI-compatible requests.
pub struct OpenAIGatewayServer {
    state: Arc<GatewayState>,
    listener: tokio::net::TcpListener,
}

impl OpenAIGatewayServer {
    /// Bind the gateway to `addr` without accepting connections yet.
    pub async fn bind(
        addr: impl tokio::net::ToSocketAddrs,
        state: Arc<GatewayState>,
    ) -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        Ok(Self { state, listener })
    }

    /// Local socket address the gateway is bound to.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    /// Serve until the listener errors or the task is aborted.
    pub async fn run(self) -> std::io::Result<()> {
        let router = build_gateway_router(self.state);
        axum::serve(self.listener, router).await
    }
}

/// Build the OpenAI-compatible axum router with body, concurrency and timeout guards.
pub fn build_gateway_router(state: Arc<GatewayState>) -> Router {
    let guards = ServiceBuilder::new()
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(GlobalConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ));

    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/models", get(models_handler))
        .route("/v1/chat/completions", post(chat_completions_handler))
        .route("/v1/completions", post(completions_handler))
        .with_state(state)
        .layer(DefaultBodyLimit::disable())
        .layer(guards)
        .layer(middleware::from_fn(gateway_headers))
}

async fn gateway_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-isidore-gateway",
        HeaderValue::from_static(GATEWAY_HEADER_VALUE),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn health_handler(State(state): State<Arc<GatewayState>>) -> Response {
    let payload = json!({
        "status": "ok",
        "gateway": "isidore-openai-compat",
        "remote_provider_url": state.config.remote_provider_url,
        "e2ee_default": state.config.encrypt_remote,
        "zero_pii_logging": true,
    });
    (StatusCode::OK, Json(payload)).into_response()
}

async fn models_handler(State(state): State<Arc<GatewayState>>) -> Response {
    match state.store.list_manifests() {
        Ok(manifests) => {
            let data: Vec<Value> = manifests
                .iter()
                .map(|manifest| {
                    json!({
                        "id": &manifest.metadata.model_id,
                        "object": "model",
                        "created": manifest.created_at,
                        "owned_by": "isidore-local",
                        "merkle_root": &manifest.merkle_root,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({ "object": "list", "data": data })),
            )
                .into_response()
        }
        Err(error) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            format!("Cannot list models: {error}"),
        ),
    }
}

async fn chat_completions_handler(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(error) = authorize_request(&state, &headers) {
        return error.respond();
    }
    let value = match parse_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let model_id = match read_model(&value) {
        Ok(model_id) => model_id,
        Err(response) => return response,
    };
    let raw_messages = match value
        .get("messages")
        .and_then(Value::as_array)
        .filter(|messages| !messages.is_empty())
    {
        Some(messages) => messages,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Missing 'messages' list",
            )
        }
    };

    let mut messages: Vec<ChatMessage> = Vec::with_capacity(raw_messages.len());
    let mut system_prompt = String::new();
    let mut last_user: Option<String> = None;
    for message in raw_messages {
        let role = message
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user")
            .to_string();
        let content = message
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if role == "system" && system_prompt.is_empty() {
            system_prompt = content.clone();
        } else if role == "user" {
            last_user = Some(content.clone());
        }
        messages.push(ChatMessage { role, content });
    }
    let prompt = last_user
        .or_else(|| messages.last().map(|message| message.content.clone()))
        .unwrap_or_default();

    let completion_budget = read_completion_budget(&value);
    let temperature = read_temperature(&value);
    let request = InferenceRequest {
        model_id: model_id.clone(),
        prompt,
        max_tokens: completion_budget,
        temperature,
        system_prompt,
        messages,
    };

    match execute_inference(&state, &headers, &model_id, &request).await {
        Ok(outcome) => {
            state.chat_completions.fetch_add(1, Ordering::Relaxed);
            chat_completion_response(&model_id, outcome)
        }
        Err(error) => error.respond(),
    }
}

async fn completions_handler(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(error) = authorize_request(&state, &headers) {
        return error.respond();
    }
    let value = match parse_body(&body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let model_id = match read_model(&value) {
        Ok(model_id) => model_id,
        Err(response) => return response,
    };
    let prompt = match value
        .get("prompt")
        .and_then(Value::as_str)
        .filter(|prompt| !prompt.trim().is_empty())
    {
        Some(prompt) => prompt.to_string(),
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "Missing 'prompt' field",
            )
        }
    };

    let completion_budget = read_completion_budget(&value);
    let temperature = read_temperature(&value);
    let request = InferenceRequest {
        model_id: model_id.clone(),
        prompt,
        max_tokens: completion_budget,
        temperature,
        system_prompt: String::new(),
        messages: Vec::new(),
    };

    match execute_inference(&state, &headers, &model_id, &request).await {
        Ok(outcome) => {
            state.completions.fetch_add(1, Ordering::Relaxed);
            text_completion_response(&model_id, outcome)
        }
        Err(error) => error.respond(),
    }
}

/// CSRF and local-auth guard for both completion endpoints.
///
/// Browsers can send a zero-preflight `text/plain` POST, so requiring JSON
/// Content-Type blocks drive-by prompt injection; when a local bearer token is
/// configured, it is compared in constant time.
fn authorize_request(state: &GatewayState, headers: &HeaderMap) -> Result<(), GatewayError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !content_type
        .trim()
        .to_ascii_lowercase()
        .starts_with("application/json")
    {
        return Err(GatewayError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_request_error",
            "Content-Type must be application/json",
        ));
    }
    if let Some(expected) = state.config.local_auth_token.as_deref() {
        let presented = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let authorized = presented
            .strip_prefix("Bearer ")
            .map(str::trim)
            .is_some_and(|token| constant_time_eq(token.as_bytes(), expected.as_bytes()));
        if !authorized {
            return Err(GatewayError::new(
                StatusCode::UNAUTHORIZED,
                "authentication_error",
                "Missing or invalid bearer token",
            ));
        }
    }
    Ok(())
}

/// Result of one inference call, independent of chat/text response framing.
struct InferenceOutcome {
    text: String,
    prompt_count: u32,
    completion_count: u32,
    e2ee: bool,
}

/// Automatic HTTP 402 settlement callback used for remote inference.
type PaymentCallbackFn =
    dyn Fn(&InferenceInvoice) -> Result<CryptoPaymentProof, InferenceError> + Send + Sync;

async fn execute_inference(
    state: &GatewayState,
    headers: &HeaderMap,
    model_id: &str,
    request: &InferenceRequest,
) -> Result<InferenceOutcome, GatewayError> {
    request.validate().map_err(|error| {
        GatewayError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            error.to_string(),
        )
    })?;
    if let Some(provider_url) = state.config.remote_provider_url.as_deref() {
        state
            .config
            .validate()
            .map_err(GatewayError::configuration)?;
        let client = state.inference_client.as_ref().ok_or_else(|| {
            GatewayError::internal(format!(
                "gateway inference client unavailable: {}",
                state
                    .inference_client_error
                    .as_deref()
                    .unwrap_or("client was not initialized")
            ))
        })?;

        let callback = build_payment_callback(
            state.config.payer_key.as_ref(),
            state.config.max_spend_atomic,
            state.config.max_total_spend_atomic,
            state.config.allowed_asset.as_deref(),
            state.config.allowed_chain_id,
            &state.cumulative_spend_atomic,
        );
        let response: Result<InferenceResponse, InferenceError> = client
            .infer(
                provider_url,
                request,
                state.config.encrypt_remote,
                state.config.expected_provider_pubkey.as_deref(),
                state.config.attestation.as_ref(),
                None,
                callback.as_deref(),
            )
            .await;
        let response = response.map_err(|error| GatewayError::upstream(error.to_string()))?;
        if response.encrypted {
            state.encrypted_remote_calls.fetch_add(1, Ordering::Relaxed);
        }
        let prompt_count = response.prompt_tokens;
        let completion_count = response.completion_tokens;
        return Ok(InferenceOutcome {
            text: response.text,
            prompt_count,
            completion_count,
            e2ee: response.encrypted,
        });
    }

    let manifest = state
        .store
        .get_manifest(model_id)
        .map_err(|error| match error {
            StoreError::NotFound(message) => {
                GatewayError::not_found(format!("Model '{model_id}' not found: {message}"))
            }
            other => GatewayError::internal(format!("Cannot load model '{model_id}': {other}")),
        })?;

    let decision = evaluate_local_policy(state, &manifest);
    if !decision.allowed {
        return Err(GatewayError::forbidden(format!(
            "Model '{model_id}' blocked by policy '{}': {}",
            decision.policy_id,
            decision.reasons.join("; ")
        )));
    }
    if decision.attestation_required {
        enforce_attestation(state, headers, &manifest, &decision)?;
    }

    ensure_manifest_verified(state, &manifest).await?;

    let (text, prompt_count, completion_count) =
        state
            .backend
            .generate(&manifest, request)
            .await
            .map_err(|error| GatewayError::upstream(error.to_string()))?;
    state.local_calls.fetch_add(1, Ordering::Relaxed);
    Ok(InferenceOutcome {
        text,
        prompt_count,
        completion_count,
        e2ee: false,
    })
}

/// Evaluate the local rulepack with peer-controlled `format_safe` flags
/// hardened by the shared weight-extension check.
fn evaluate_local_policy(state: &GatewayState, manifest: &ModelManifest) -> PolicyDecision {
    evaluate_metadata(
        &manifest.metadata,
        &state.policy,
        TransferAction::Download,
        &manifest_unsafe_files(manifest, &state.policy),
    )
}

/// Fail-closed attestation gate for covered local models.
fn enforce_attestation(
    state: &GatewayState,
    headers: &HeaderMap,
    manifest: &ModelManifest,
    decision: &PolicyDecision,
) -> Result<(), GatewayError> {
    let now = unix_now();
    let presented = headers
        .get("x-isidore-attestation")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let attestation = if let Some(raw) = presented {
        match decode_token_header(raw) {
            Ok(attestation) => attestation,
            Err(error) => {
                record_attestation_receipt(
                    state,
                    manifest,
                    decision,
                    "denied_invalid_attestation",
                    None,
                );
                return Err(GatewayError::attestation(error.to_string()));
            }
        }
    } else if let Some(configured) = state.config.attestation.as_ref() {
        configured.clone()
    } else {
        record_attestation_receipt(
            state,
            manifest,
            decision,
            "denied_missing_attestation",
            None,
        );
        return Err(GatewayError::attestation(format!(
            "Model '{}' requires a compliance attestation token",
            manifest.metadata.model_id
        )));
    };

    let max_ttl_seconds =
        i64::try_from(state.policy.max_attestation_ttl_seconds).unwrap_or(i64::MAX);
    let verification = match state.config.revocations.as_deref() {
        Some(store) => verify_attestation_token_with_store(
            &attestation,
            &state.config.trusted_issuers,
            store,
            TransferAction::Download,
            decision.minimum_assurance,
            max_ttl_seconds,
            now,
        ),
        None => verify_attestation_token(
            &attestation,
            &state.config.trusted_issuers,
            TransferAction::Download,
            decision.minimum_assurance,
            max_ttl_seconds,
            now,
            None,
        ),
    };
    if let Err(error) = verification {
        record_attestation_receipt(
            state,
            manifest,
            decision,
            "denied_invalid_attestation",
            None,
        );
        return Err(GatewayError::attestation(error.to_string()));
    }

    record_attestation_receipt(
        state,
        manifest,
        decision,
        "allowed_attested",
        Some(&attestation),
    );
    Ok(())
}

fn record_attestation_receipt(
    state: &GatewayState,
    manifest: &ModelManifest,
    decision: &PolicyDecision,
    outcome: &str,
    attestation: Option<&ComplianceAttestationToken>,
) {
    if let Some(ledger) = state.config.receipt_ledger.as_deref() {
        let _ = ledger.append(
            TransferAction::Download,
            &manifest.metadata.model_id,
            &manifest.merkle_root,
            &state.policy.policy_id,
            decision.tier,
            outcome,
            attestation,
            unix_now(),
        );
    }
}

/// Verify a local model's Merkle tree once per process, off the async workers.
///
/// Publisher revocation is re-checked on every request, including cache hits,
/// and the cache key covers the Merkle root, publisher key, and signature so a
/// re-signed manifest can never inherit an earlier model's verification.
async fn ensure_manifest_verified(
    state: &GatewayState,
    manifest: &ModelManifest,
) -> Result<(), GatewayError> {
    let verification_key = (
        manifest.merkle_root.clone(),
        manifest.publisher_public_key.clone(),
        manifest.signature.clone(),
    );
    let already_verified = state
        .verified_roots
        .lock()
        .map(|roots| roots.contains(&verification_key))
        .unwrap_or(false);

    let revocation_store = state.config.revocations.clone();
    let publisher_public_key = manifest.publisher_public_key.clone();
    let (revocations, publisher_revoked) =
        tokio::task::spawn_blocking(move || match revocation_store {
            Some(store) => {
                let revoked = store
                    .is_publisher_revoked(&publisher_public_key)
                    .map_err(|error| error.to_string())?;
                let snapshot = store.snapshot().map_err(|error| error.to_string())?;
                Ok::<_, String>((Some(snapshot), revoked))
            }
            None => Ok((None, false)),
        })
        .await
        .map_err(|error| GatewayError::internal(format!("revocation check task failed: {error}")))?
        .map_err(|error| GatewayError::internal(format!("revocation lookup failed: {error}")))?;

    if publisher_revoked {
        return Err(GatewayError::forbidden(format!(
            "Publisher key for model '{}' has been revoked.",
            manifest.metadata.model_id
        )));
    }
    if already_verified {
        return Ok(());
    }

    let store = Arc::clone(&state.store);
    let manifest_clone = manifest.clone();
    let verification = tokio::task::spawn_blocking(move || {
        store.verify_manifest(&manifest_clone, true, revocations.as_ref())
    })
    .await
    .map_err(|error| GatewayError::internal(format!("model verification task failed: {error}")))?;

    if let Err(errors) = verification {
        return Err(GatewayError::internal(format!(
            "Model '{}' failed Merkle verification: {}",
            manifest.metadata.model_id,
            errors.join("; ")
        )));
    }

    if let Ok(mut roots) = state.verified_roots.lock() {
        roots.insert(verification_key);
    }
    Ok(())
}

fn build_payment_callback(
    payer_key: Option<&KeyPair>,
    max_spend_atomic: u128,
    max_total_spend_atomic: u128,
    allowed_asset: Option<&str>,
    allowed_chain_id: Option<u64>,
    cumulative_spend: &Arc<Mutex<u128>>,
) -> Option<Box<PaymentCallbackFn>> {
    let key = payer_key?.clone();
    let allowed_asset = allowed_asset.map(|asset| asset.trim().to_string());
    let cumulative_spend = Arc::clone(cumulative_spend);
    // An unset total budget reuses the per-invoice budget so auto-signing can
    // never spend without a cumulative ceiling.
    let total_cap = if max_total_spend_atomic == 0 && max_spend_atomic > 0 {
        max_spend_atomic
    } else {
        max_total_spend_atomic
    };
    let callback: Box<PaymentCallbackFn> = Box::new(move |invoice: &InferenceInvoice| {
        if let Some(allowed_asset) = allowed_asset.as_deref() {
            if !invoice.asset.eq_ignore_ascii_case(allowed_asset) {
                return Err(InferenceError::PaymentRequired {
                    message: format!(
                        "invoice '{}' settles in '{}' but the gateway is pinned to '{}'; refusing to auto-sign",
                        invoice.invoice_id, invoice.asset, allowed_asset
                    ),
                    invoice: Some(Box::new(invoice.clone())),
                });
            }
        }
        if let Some(allowed_chain_id) = allowed_chain_id {
            if invoice.chain_id != allowed_chain_id {
                return Err(InferenceError::PaymentRequired {
                    message: format!(
                        "invoice '{}' settles on chain {} but the gateway is pinned to chain {}; refusing to auto-sign",
                        invoice.invoice_id, invoice.chain_id, allowed_chain_id
                    ),
                    invoice: Some(Box::new(invoice.clone())),
                });
            }
        }
        if invoice.amount_atomic > max_spend_atomic {
            return Err(InferenceError::PaymentRequired {
                message: format!(
                    "invoice '{}' asks for {} atomic units, above max_spend_atomic {}; refusing to auto-sign",
                    invoice.invoice_id, invoice.amount_atomic, max_spend_atomic
                ),
                invoice: Some(Box::new(invoice.clone())),
            });
        }
        let mut spent = cumulative_spend
            .lock()
            .map_err(|_| InferenceError::PaymentRequired {
                message: "gateway cumulative spend ledger lock is poisoned; refusing to auto-sign"
                    .to_string(),
                invoice: Some(Box::new(invoice.clone())),
            })?;
        let projected = spent.checked_add(invoice.amount_atomic).ok_or_else(|| {
            InferenceError::PaymentRequired {
                message: "gateway cumulative spend overflows u128; refusing to auto-sign"
                    .to_string(),
                invoice: Some(Box::new(invoice.clone())),
            }
        })?;
        if projected > total_cap {
            return Err(InferenceError::PaymentRequired {
                message: format!(
                    "invoice '{}' would raise lifetime spend to {} atomic units, above the cumulative cap {}; refusing to auto-sign",
                    invoice.invoice_id, projected, total_cap
                ),
                invoice: Some(Box::new(invoice.clone())),
            });
        }
        let proof = create_signed_voucher_proof(invoice, &key).map_err(|error| {
            InferenceError::PaymentRequired {
                message: format!("automatic voucher signing failed: {error}"),
                invoice: Some(Box::new(invoice.clone())),
            }
        })?;
        *spent = projected;
        Ok(proof)
    });
    Some(callback)
}

fn chat_completion_response(model_id: &str, outcome: InferenceOutcome) -> Response {
    let InferenceOutcome {
        text,
        prompt_count,
        completion_count,
        e2ee,
    } = outcome;
    let total_count = prompt_count.saturating_add(completion_count);
    let payload = json!({
        "id": new_request_id("chatcmpl"),
        "object": "chat.completion",
        "created": unix_now(),
        "model": model_id,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": text },
            "finish_reason": "stop",
        }],
        "usage": {
            "prompt_tokens": prompt_count,
            "completion_tokens": completion_count,
            "total_tokens": total_count,
        },
        "isidore_e2ee": e2ee,
    });
    (StatusCode::OK, Json(payload)).into_response()
}

fn text_completion_response(model_id: &str, outcome: InferenceOutcome) -> Response {
    let InferenceOutcome {
        text,
        prompt_count,
        completion_count,
        e2ee,
    } = outcome;
    let total_count = prompt_count.saturating_add(completion_count);
    let payload = json!({
        "id": new_request_id("cmpl"),
        "object": "text_completion",
        "created": unix_now(),
        "model": model_id,
        "choices": [{
            "index": 0,
            "text": text,
            "finish_reason": "stop",
        }],
        "usage": {
            "prompt_tokens": prompt_count,
            "completion_tokens": completion_count,
            "total_tokens": total_count,
        },
        "isidore_e2ee": e2ee,
    });
    (StatusCode::OK, Json(payload)).into_response()
}

fn parse_body(body: &[u8]) -> Result<Value, Response> {
    serde_json::from_slice(body).map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "Invalid JSON body",
        )
    })
}

fn read_model(value: &Value) -> Result<String, Response> {
    match value.get("model").and_then(Value::as_str).map(str::trim) {
        Some(model) if !model.is_empty() => Ok(model.to_string()),
        _ => Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "Missing 'model' field",
        )),
    }
}

fn read_completion_budget(value: &Value) -> u32 {
    value
        .get("max_tokens")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_COMPLETION_BUDGET, |raw| {
            raw.clamp(1, MAX_COMPLETION_BUDGET) as u32
        })
}

fn read_temperature(value: &Value) -> f32 {
    value
        .get("temperature")
        .and_then(Value::as_f64)
        .map_or(DEFAULT_TEMPERATURE, |raw| raw as f32)
}

fn error_response(
    status: StatusCode,
    error_type: &'static str,
    message: impl Into<String>,
) -> Response {
    GatewayError {
        status,
        error_type,
        message: message.into(),
    }
    .respond()
}

/// Small, typed failure that renders into an OpenAI-style JSON error envelope.
struct GatewayError {
    status: StatusCode,
    error_type: &'static str,
    message: String,
}

impl GatewayError {
    fn new(status: StatusCode, error_type: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            error_type,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "model_not_found", message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "policy_blocked", message)
    }

    fn configuration(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "configuration_error", message)
    }

    fn attestation(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "attestation_required", message)
    }

    fn upstream(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, "upstream_error", message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", message)
    }

    fn respond(self) -> Response {
        let payload = json!({
            "error": {
                "message": self.message,
                "type": self.error_type,
            }
        });
        (self.status, Json(payload)).into_response()
    }
}

fn new_request_id(prefix: &str) -> String {
    let sequence = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    format!("{prefix}-{nanos:x}{sequence:x}")
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    use isidore_crypto::hash::sha256_hex;
    use isidore_crypto::sign::HYBRID_PQ_SIG_ALG;
    use isidore_policy::attestation::{encode_token_header, issue_attestation_token};
    use isidore_policy::rulepack::{
        load_builtin_policy, AssuranceLevel, ModelMetadata, DEFAULT_POLICY_NAME,
    };
    use isidore_store::blobs::PackOptions;
    use tempfile::TempDir;

    use crate::inference::EchoBackend;

    fn tiny_gguf() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"GGUF");
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes
    }

    fn metadata(model_id: &str) -> ModelMetadata {
        ModelMetadata {
            model_id: model_id.to_string(),
            version: "1.0.0".to_string(),
            license: "MIT".to_string(),
            origin_country: "US".to_string(),
            parameters_billions: Some(8.0),
            training_flops_exponent: Some(21.5),
            categories: Vec::new(),
            description: "gateway test model".to_string(),
            publisher_fingerprint: String::new(),
        }
    }

    fn write_file(directory: &Path, name: &str, bytes: &[u8]) {
        std::fs::create_dir_all(directory).expect("create source directory");
        std::fs::write(directory.join(name), bytes).expect("write source file");
    }

    struct Fixture {
        _dir: TempDir,
        state: Arc<GatewayState>,
    }

    fn fixture() -> Fixture {
        fixture_with_config(GatewayConfig::default())
    }

    fn fixture_with_config(config: GatewayConfig) -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");

        let good_source = dir.path().join("good");
        write_file(&good_source, "model.gguf", &tiny_gguf());
        store
            .pack_model(
                &good_source,
                metadata("local/good"),
                None,
                None,
                &PackOptions::default(),
            )
            .expect("pack good model");

        let blocked_source = dir.path().join("blocked");
        write_file(&blocked_source, "weights.pkl", b"unsafe-pickle-placeholder");
        store
            .pack_model(
                &blocked_source,
                metadata("local/blocked"),
                None,
                None,
                &PackOptions {
                    allow_unsafe_formats: true,
                    ..PackOptions::default()
                },
            )
            .expect("pack blocked model");

        let policy =
            load_builtin_policy(DEFAULT_POLICY_NAME).expect("load default compliance policy");
        let state = Arc::new(GatewayState::new(
            Arc::new(store),
            policy,
            Arc::new(EchoBackend),
            config,
        ));
        Fixture { _dir: dir, state }
    }

    async fn spawn(
        state: Arc<GatewayState>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let server = OpenAIGatewayServer::bind("127.0.0.1:0", state)
            .await
            .expect("bind gateway");
        let addr = server.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let _ = server.run().await;
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn local_models_and_completions_over_live_http() {
        let fixture = fixture();
        let (addr, handle) = spawn(fixture.state.clone()).await;
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let health = client
            .get(format!("{base}/health"))
            .send()
            .await
            .expect("health");
        assert_eq!(health.status(), reqwest::StatusCode::OK);
        assert_eq!(
            health
                .headers()
                .get("x-isidore-gateway")
                .and_then(|value| value.to_str().ok()),
            Some(GATEWAY_HEADER_VALUE)
        );

        let models = client
            .get(format!("{base}/v1/models"))
            .send()
            .await
            .expect("models");
        assert_eq!(models.status(), reqwest::StatusCode::OK);
        assert_eq!(
            models
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        let models_json: Value = models.json().await.expect("models json");
        assert_eq!(models_json["object"], "list");
        let listed = models_json["data"]
            .as_array()
            .expect("data array")
            .iter()
            .any(|model| model["id"] == "local/good");
        assert!(listed, "local/good must be listed: {models_json}");

        let chat = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({
                "model": "local/good",
                "messages": [
                    { "role": "system", "content": "be terse" },
                    { "role": "user", "content": "hello gateway" }
                ],
                "max_tokens": 32,
                "temperature": 0.0
            }))
            .send()
            .await
            .expect("chat");
        assert_eq!(chat.status(), reqwest::StatusCode::OK);
        let chat_json: Value = chat.json().await.expect("chat json");
        assert_eq!(chat_json["object"], "chat.completion");
        let content = chat_json["choices"][0]["message"]["content"]
            .as_str()
            .expect("choice content");
        assert!(
            content.contains("hello gateway"),
            "unexpected content: {content}"
        );
        assert_eq!(chat_json["isidore_e2ee"], false);
        assert!(chat_json["usage"]["total_tokens"].as_u64().unwrap_or(0) >= 1);

        let completion = client
            .post(format!("{base}/v1/completions"))
            .json(&json!({
                "model": "local/good",
                "prompt": "hello legacy endpoint",
                "max_tokens": 16
            }))
            .send()
            .await
            .expect("completions");
        assert_eq!(completion.status(), reqwest::StatusCode::OK);
        let completion_json: Value = completion.json().await.expect("completion json");
        assert_eq!(completion_json["object"], "text_completion");
        let text = completion_json["choices"][0]["text"]
            .as_str()
            .expect("completion text");
        assert!(
            text.contains("hello legacy endpoint"),
            "unexpected text: {text}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn blocked_and_missing_models_return_clean_errors() {
        let fixture = fixture();
        let (addr, handle) = spawn(fixture.state.clone()).await;
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let blocked = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({
                "model": "local/blocked",
                "messages": [{ "role": "user", "content": "should not run" }]
            }))
            .send()
            .await
            .expect("blocked request");
        assert_eq!(blocked.status(), reqwest::StatusCode::FORBIDDEN);
        let blocked_json: Value = blocked.json().await.expect("blocked json");
        assert_eq!(blocked_json["error"]["type"], "policy_blocked");

        let missing = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({
                "model": "local/missing",
                "messages": [{ "role": "user", "content": "who am i" }]
            }))
            .send()
            .await
            .expect("missing request");
        assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);
        let missing_json: Value = missing.json().await.expect("missing json");
        assert_eq!(missing_json["error"]["type"], "model_not_found");

        handle.abort();
    }

    #[tokio::test]
    async fn empty_messages_is_a_bad_request() {
        let fixture = fixture();
        let (addr, handle) = spawn(fixture.state.clone()).await;
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let response = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({ "model": "local/good", "messages": [] }))
            .send()
            .await
            .expect("empty messages");
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        let body: Value = response.json().await.expect("error json");
        assert_eq!(body["error"]["type"], "invalid_request_error");

        handle.abort();
    }

    #[test]
    fn config_fails_closed_on_unpinned_remote_e2ee() {
        let unpinned = GatewayConfig {
            remote_provider_url: Some("http://127.0.0.1:7755".to_string()),
            ..GatewayConfig::default()
        };
        assert!(
            unpinned.validate().is_err(),
            "unpinned remote E2EE must fail closed by default"
        );

        let opted_in = GatewayConfig {
            allow_unpinned_remote_e2ee: true,
            ..unpinned.clone()
        };
        assert!(opted_in.validate().is_ok());

        let pinned = GatewayConfig {
            expected_provider_pubkey: Some("provider-key".to_string()),
            ..unpinned
        };
        assert!(pinned.validate().is_ok());
    }

    fn sample_invoice(asset: &str, chain_id: u64, amount_atomic: u128) -> InferenceInvoice {
        InferenceInvoice {
            invoice_id: "inv_regression".to_string(),
            model_id: "local/good".to_string(),
            merkle_root: "a".repeat(64),
            max_tokens: 128,
            recipient_address: "0x0000000000000000000000000000000000000000".to_string(),
            asset: asset.to_string(),
            chain_id,
            amount_atomic,
            token_contract: String::new(),
            issued_at: 0,
            expires_at: 0,
            provider_public_key: String::new(),
            signature: String::new(),
            sig_alg: "ed25519".to_string(),
            invoice_hash: "0x00".to_string(),
            min_block_number: 0,
        }
    }

    #[test]
    fn payment_callback_refuses_invoice_above_max_spend_atomic() {
        let payer = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("payer key");
        let invoice = sample_invoice("USDC", 8453, 25_000);
        let spent = Arc::new(Mutex::new(0));

        let refusing =
            build_payment_callback(Some(&payer), 24_999, 0, Some("USDC"), Some(8453), &spent)
                .expect("callback");
        let error = refusing(&invoice).expect_err("invoice above budget must be refused");
        assert!(
            error.to_string().contains("max_spend_atomic"),
            "unexpected error: {error}"
        );

        let accepting =
            build_payment_callback(Some(&payer), 25_000, 0, Some("USDC"), Some(8453), &spent)
                .expect("callback");
        let proof = accepting(&invoice).expect("invoice at budget must sign");
        assert_eq!(proof.amount_atomic, invoice.amount_atomic);
        assert_eq!(*spent.lock().expect("spend"), 25_000);
    }

    #[test]
    fn payment_callback_pins_asset_and_chain_and_caps_cumulative_spend() {
        let payer = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("payer key");
        let spent = Arc::new(Mutex::new(0));
        let usdc = sample_invoice("USDC", 8453, 20_000);
        let callback = build_payment_callback(
            Some(&payer),
            1_000_000,
            30_000,
            Some("USDC"),
            Some(8453),
            &spent,
        )
        .expect("callback");

        let eth = sample_invoice("ETH", 8453, 20_000);
        let error = callback(&eth).expect_err("asset mismatch must be refused");
        assert!(
            error.to_string().contains("pinned to"),
            "unexpected error: {error}"
        );

        let wrong_chain = sample_invoice("USDC", 1, 20_000);
        let error = callback(&wrong_chain).expect_err("chain mismatch must be refused");
        assert!(
            error.to_string().contains("chain"),
            "unexpected error: {error}"
        );

        callback(&usdc).expect("first invoice signs");
        assert_eq!(*spent.lock().expect("spend"), 20_000);
        let error = callback(&usdc).expect_err("cumulative cap must refuse the second invoice");
        assert!(
            error.to_string().contains("cumulative cap"),
            "unexpected error: {error}"
        );
        assert_eq!(*spent.lock().expect("spend"), 20_000);
    }

    #[tokio::test]
    async fn text_plain_csrf_and_missing_bearer_token_are_rejected() {
        let config = GatewayConfig {
            local_auth_token: Some("gateway-secret".to_string()),
            ..GatewayConfig::default()
        };
        let fixture = fixture_with_config(config);
        let (addr, handle) = spawn(fixture.state.clone()).await;
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let csrf = client
            .post(format!("{base}/v1/chat/completions"))
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .body(r#"{"model":"local/good","messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .expect("csrf request");
        assert_eq!(csrf.status(), reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let no_token = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({
                "model": "local/good",
                "messages": [{ "role": "user", "content": "hello" }]
            }))
            .send()
            .await
            .expect("unauthenticated request");
        assert_eq!(no_token.status(), reqwest::StatusCode::UNAUTHORIZED);

        let wrong_token = client
            .post(format!("{base}/v1/chat/completions"))
            .bearer_auth("wrong-secret")
            .json(&json!({
                "model": "local/good",
                "messages": [{ "role": "user", "content": "hello" }]
            }))
            .send()
            .await
            .expect("wrong token request");
        assert_eq!(wrong_token.status(), reqwest::StatusCode::UNAUTHORIZED);

        let authorized = client
            .post(format!("{base}/v1/chat/completions"))
            .bearer_auth("gateway-secret")
            .json(&json!({
                "model": "local/good",
                "messages": [{ "role": "user", "content": "hello" }]
            }))
            .send()
            .await
            .expect("authorized request");
        assert_eq!(authorized.status(), reqwest::StatusCode::OK);

        handle.abort();
    }

    #[tokio::test]
    async fn revoked_publisher_is_blocked_even_when_verification_is_cached() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(ModelStore::open(dir.path().join("store")).expect("open store"));
        let publisher = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("publisher key");
        let source = dir.path().join("good");
        write_file(&source, "model.gguf", &tiny_gguf());
        let manifest = store
            .pack_model(
                &source,
                metadata("local/good"),
                None,
                Some(&publisher),
                &PackOptions::default(),
            )
            .expect("pack signed model");

        let revocations =
            Arc::new(SqliteRevocationStore::open_in_memory().expect("revocation store"));
        let config = GatewayConfig {
            revocations: Some(Arc::clone(&revocations)),
            ..GatewayConfig::default()
        };
        let policy =
            load_builtin_policy(DEFAULT_POLICY_NAME).expect("load default compliance policy");
        let state = Arc::new(GatewayState::new(
            Arc::clone(&store),
            policy,
            Arc::new(EchoBackend),
            config,
        ));

        assert!(
            ensure_manifest_verified(&state, &manifest).await.is_ok(),
            "first verification must succeed"
        );
        revocations
            .revoke_publisher(&publisher.public_key_b64)
            .expect("revoke publisher");
        let error = ensure_manifest_verified(&state, &manifest)
            .await
            .expect_err("a cached verification must not skip the revocation check");
        assert!(
            error.message.contains("revoked"),
            "unexpected error: {}",
            error.message
        );
    }

    #[test]
    fn evaluate_local_policy_flags_blocked_extensions_even_when_format_safe() {
        let fixture = fixture();
        let manifest = ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: metadata("local/peer-claimed-safe"),
            chunk_size: 1024,
            merkle_root: "a".repeat(64),
            files: vec![isidore_store::manifest::FileEntry {
                path: "weights.pkl".to_string(),
                size: 4,
                sha256: "b".repeat(64),
                chunks: vec![isidore_store::manifest::ChunkRef {
                    index: 0,
                    sha256: "c".repeat(64),
                    size: 4,
                }],
                format_safe: true,
            }],
            created_at: 1_700_000_000,
            publisher_public_key: String::new(),
            signature: String::new(),
            hash_alg: "blake3".to_string(),
            sig_alg: "ed25519".to_string(),
        };
        let decision = evaluate_local_policy(&fixture.state, &manifest);
        assert!(!decision.allowed, "blocked extension must fail closed");
    }

    #[tokio::test]
    async fn covered_local_model_fails_closed_without_attestation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ModelStore::open(dir.path().join("store")).expect("open store");
        let source = dir.path().join("covered");
        write_file(&source, "model.gguf", &tiny_gguf());
        let mut covered = metadata("local/covered");
        covered.parameters_billions = Some(250.0);
        covered.training_flops_exponent = Some(27.0);
        store
            .pack_model(&source, covered, None, None, &PackOptions::default())
            .expect("pack covered model");

        let issuer = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("issuer key");
        let commitment = sha256_hex(b"gateway-attested-subject");
        let attestation = issue_attestation_token(
            "iap.gateway.test",
            "k1",
            &issuer,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            3_600,
            unix_now(),
        )
        .expect("issue attestation");
        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key(
            &attestation.issuer_id,
            &attestation.key_id,
            &issuer.public_key_b64,
        );
        let ledger = Arc::new(ReceiptLedger::open_in_memory().expect("receipt ledger"));
        let config = GatewayConfig {
            trusted_issuers: registry,
            receipt_ledger: Some(Arc::clone(&ledger)),
            ..GatewayConfig::default()
        };
        let policy =
            load_builtin_policy(DEFAULT_POLICY_NAME).expect("load default compliance policy");
        let state = Arc::new(GatewayState::new(
            Arc::new(store),
            policy,
            Arc::new(EchoBackend),
            config,
        ));
        let (addr, handle) = spawn(state).await;
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let denied = client
            .post(format!("{base}/v1/chat/completions"))
            .json(&json!({
                "model": "local/covered",
                "messages": [{ "role": "user", "content": "needs attestation" }]
            }))
            .send()
            .await
            .expect("denied attestation request");
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
        let denied_json: Value = denied.json().await.expect("denied json");
        assert_eq!(denied_json["error"]["type"], "attestation_required");
        let receipts = ledger.list_recent(10).expect("receipts");
        assert_eq!(receipts[0].outcome, "denied_missing_attestation");

        let allowed = client
            .post(format!("{base}/v1/chat/completions"))
            .header("x-isidore-attestation", encode_token_header(&attestation))
            .json(&json!({
                "model": "local/covered",
                "messages": [{ "role": "user", "content": "attested prompt" }]
            }))
            .send()
            .await
            .expect("attested request");
        assert_eq!(allowed.status(), reqwest::StatusCode::OK);
        let receipts = ledger.list_recent(10).expect("receipts");
        assert_eq!(receipts[0].outcome, "allowed_attested");
        assert_eq!(
            receipts[0].token_id.as_deref(),
            Some(attestation.token_id.as_str())
        );

        handle.abort();
    }
}
