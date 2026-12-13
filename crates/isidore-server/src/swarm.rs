#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Audited axum swarm node and multi-peer pull client.
//!
//! [`build_swarm_router`] serves the v1 swarm surface behind a bounded
//! [`RequestBodyLimitLayer`], a 256-way concurrency cap, a 30 second timeout,
//! and an O(1) anti-spy [`BoundedSentinel`]. Every response carries the
//! `X-Isidore-Protocol: 1`, `X-Content-Type-Options: nosniff`, and
//! `Cache-Control: no-store` security headers.
//!
//! Chunk transfers are gated by the active [`PolicyRulepack`], verified
//! zero-PII [`ComplianceAttestationToken`]s, durable revocations, and an
//! append-only [`ReceiptLedger`]. [`SwarmClient`] stripes chunks across peers,
//! verifies every digest before storing, quarantines corrupt peers, and only
//! assembles a model after the store re-verifies every chunk.

use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, FromRequestParts, Path as AxumPath, Query, Request, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::stream::{self, StreamExt};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use isidore_crypto::hash::supported_hash_algorithms;
use isidore_crypto::kem::supported_kem_algorithms;
use isidore_crypto::security::{validate_digest_hex, validate_model_id};
use isidore_crypto::sign::supported_signature_algorithms;
use isidore_net::gossip::{PeerGossipTable, SignedPeerAnnouncement};
use isidore_net::sentinel::BoundedSentinel;
use isidore_net::ssrf::{is_forbidden_ip, resolve_and_validate_addr, validate_peer_url};
use isidore_net::transport::{build_pq_http_client, pq_tls_key_exchange_names, read_bounded_bytes};
use isidore_policy::attestation::{
    decode_token_header, encode_token_header, verify_attestation_token_with_store,
    ComplianceAttestationToken, RevocationList, SqliteRevocationStore, TrustedIssuerRegistry,
};
use isidore_policy::ledger::ReceiptLedger;
use isidore_policy::rulepack::{evaluate_metadata, ComplianceTier, PolicyRulepack, TransferAction};
use isidore_store::blobs::{ModelStore, MAX_CHUNK_SIZE};
use isidore_store::manifest::{ChunkRef, ModelManifest, StoreError};
use serde_json::{json, Value};
use thiserror::Error;
use tokio_rustls::TlsAcceptor;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::Service;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use url::Url;

/// Largest accepted request body (68 MiB), matching the v1 wire budget.
const MAX_REQUEST_BODY_BYTES: usize = 68 * 1024 * 1024;
/// Largest accepted JSON response from a peer (4 MiB).
const MAX_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum in-flight requests handled concurrently.
const MAX_CONCURRENT_REQUESTS: usize = 256;
/// Per-request deadline, including chunk streaming.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum simultaneous PQ TLS connections admitted by the accept loop.
const MAX_TLS_CONNECTIONS: usize = 512;
/// Deadline for a peer to finish the TLS handshake before it is dropped.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for a peer to send complete HTTP request headers.
const TLS_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Backoff before retrying a transient `accept()` failure.
const TRANSIENT_ACCEPT_BACKOFF: Duration = Duration::from_millis(25);
/// Largest accepted signed peer announcement batch.
const MAX_GOSSIP_BATCH: usize = 64;
/// Wire protocol version reported in headers and capabilities.
const PROTOCOL_VERSION: &str = "1";
/// Schema major version understood by this node.
const SCHEMA_MAJOR: u32 = 1;
/// Response header carrying a JSON Merkle inclusion proof.
const MERKLE_PROOF_HEADER: &str = "x-isidore-merkle-proof";
/// Request header carrying a zero-PII attestation token.
const ATTESTATION_HEADER: &str = "x-isidore-attestation";
/// Request header carrying an anti-spy PoW solution.
const POW_HEADER: &str = "x-isidore-pow-solution";

/// Fail-closed swarm error.
#[derive(Debug, Error)]
pub enum SwarmError {
    #[error("{0}")]
    Http(String),
    #[error("{0}")]
    ComplianceDenied(String),
    #[error("{0}")]
    Security(String),
    #[error("{0}")]
    Store(String),
    #[error("{0}")]
    Net(String),
}

/// Shared node state: content store, compliance policy, issuer trust,
/// revocations, receipts, anti-spy sentinel, signed gossip, and statistics.
pub struct SwarmState {
    /// Content-addressed model store served by this node.
    pub store: Arc<ModelStore>,
    /// Active compliance rulepack.
    pub policy: PolicyRulepack,
    /// Trusted Identity Attestation Provider keys.
    pub trusted_issuers: TrustedIssuerRegistry,
    /// Durable fail-closed revocation store.
    pub revocations: Arc<SqliteRevocationStore>,
    /// Append-only zero-PII receipt ledger.
    pub ledger: Arc<ReceiptLedger>,
    /// Bounded anti-spy and anti-scrape sentinel.
    pub sentinel: Arc<BoundedSentinel>,
    /// Signed peer gossip directory.
    pub gossip: Arc<PeerGossipTable>,
    /// Test-only fault hook: a chunk digest (`*` for every chunk) whose first
    /// served byte is flipped so failover and quarantine can be exercised.
    pub corrupt_chunk_digest: Option<String>,
    /// Whether this node serves the swarm surface over PQ TLS 1.3.
    tls_enabled: AtomicBool,
    /// Chunks served successfully.
    pub chunks_served: AtomicU64,
    /// Manifests served successfully.
    pub manifests_served: AtomicU64,
    /// Transfers denied by policy or attestation.
    pub compliance_denials: AtomicU64,
    /// Covered chunks served with a valid attestation.
    pub attested_transfers: AtomicU64,
    /// Gossip announcements accepted by merge.
    pub gossip_merged: AtomicU64,
    /// Requests blocked by the sentinel.
    pub sentinel_blocks: AtomicU64,
}

impl SwarmState {
    /// Build a fresh swarm node state.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<ModelStore>,
        policy: PolicyRulepack,
        trusted_issuers: TrustedIssuerRegistry,
        revocations: Arc<SqliteRevocationStore>,
        ledger: Arc<ReceiptLedger>,
        sentinel: Arc<BoundedSentinel>,
        gossip: Arc<PeerGossipTable>,
    ) -> Self {
        Self {
            store,
            policy,
            trusted_issuers,
            revocations,
            ledger,
            sentinel,
            gossip,
            corrupt_chunk_digest: None,
            tls_enabled: AtomicBool::new(false),
            chunks_served: AtomicU64::new(0),
            manifests_served: AtomicU64::new(0),
            compliance_denials: AtomicU64::new(0),
            attested_transfers: AtomicU64::new(0),
            gossip_merged: AtomicU64::new(0),
            sentinel_blocks: AtomicU64::new(0),
        }
    }

    /// Install or clear the test-only corrupt-chunk fault hook.
    pub fn with_corrupt_chunk(mut self, digest: Option<&str>) -> Self {
        self.corrupt_chunk_digest = digest.map(str::to_string);
        self
    }

    /// Whether this node is currently serving over PQ TLS 1.3.
    pub fn tls_enabled(&self) -> bool {
        self.tls_enabled.load(Ordering::Relaxed)
    }

    /// Record that this node serves the swarm surface over PQ TLS 1.3.
    pub fn mark_tls_enabled(&self) {
        self.tls_enabled.store(true, Ordering::Relaxed);
    }
}

/// Result of one verified multi-peer model pull.
#[derive(Debug, Clone)]
pub struct PullReport {
    /// Model identifier from the verified manifest.
    pub model_id: String,
    /// Merkle root of the verified manifest.
    pub merkle_root: String,
    /// Directory holding the atomically assembled model files.
    pub output_dir: PathBuf,
    /// Every chunk declared by the manifest.
    pub total_chunks: usize,
    /// Chunks fetched and verified during this pull.
    pub downloaded_chunks: usize,
    /// Chunks already present and verified in the local store.
    pub cached_chunks: usize,
    /// Peers that served at least one verified chunk.
    pub peers_used: Vec<String>,
    /// Peers quarantined for corrupted or invalid data.
    pub quarantined_peers: Vec<String>,
    /// Compliance tier assigned locally to the model.
    pub tier: ComplianceTier,
}

/// Build the complete swarm router.
pub fn build_swarm_router(state: Arc<SwarmState>) -> Router {
    let sentinel_state = Arc::clone(&state);
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/models", get(models))
        .route("/v1/manifests/{*model_ref}", get(serve_manifest))
        .route("/v1/chunks/{merkle_root}/{chunk_digest}", get(serve_chunk))
        .route("/v1/gossip/peers", get(gossip_peers).post(gossip_merge))
        .fallback(route_not_found)
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(GlobalConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(middleware::from_fn_with_state(
            sentinel_state,
            sentinel_guard,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// A bound swarm listener that has not started serving yet.
pub struct SwarmServer {
    listener: tokio::net::TcpListener,
    state: Arc<SwarmState>,
    tls: Option<Arc<rustls::ServerConfig>>,
}

impl SwarmServer {
    /// Bind a plaintext swarm listener on `addr` without serving yet.
    pub async fn bind(state: Arc<SwarmState>, addr: SocketAddr) -> Result<Self, SwarmError> {
        let listener = tokio::net::TcpListener::bind(addr).await.map_err(|error| {
            SwarmError::Http(format!("cannot bind swarm listener on {addr}: {error}"))
        })?;
        Ok(Self {
            listener,
            state,
            tls: None,
        })
    }

    /// Bind a PQ TLS 1.3 swarm listener on `addr` without serving yet.
    ///
    /// The node also advertises `"tls_enabled": true` from `/v1/capabilities`.
    pub async fn bind_tls(
        addr: SocketAddr,
        state: Arc<SwarmState>,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> Result<Self, SwarmError> {
        let listener = tokio::net::TcpListener::bind(addr).await.map_err(|error| {
            SwarmError::Http(format!("cannot bind TLS swarm listener on {addr}: {error}"))
        })?;
        state.mark_tls_enabled();
        Ok(Self {
            listener,
            state,
            tls: Some(tls_config),
        })
    }

    /// Address the listener is bound to (including the OS-assigned port).
    pub fn local_addr(&self) -> Result<SocketAddr, SwarmError> {
        self.listener.local_addr().map_err(|error| {
            SwarmError::Http(format!("cannot read swarm listener address: {error}"))
        })
    }

    /// Spawn the server on the current runtime and return its address plus a
    /// graceful shutdown handle.
    pub fn start(self) -> Result<(SocketAddr, SwarmServerHandle), SwarmError> {
        let addr = self.local_addr()?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let app = build_swarm_router(self.state);
        let join = match self.tls {
            None => tokio::spawn(async move {
                axum::serve(
                    self.listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .map_err(|error| SwarmError::Http(format!("swarm server failed: {error}")))
            }),
            Some(tls_config) => tokio::spawn(async move {
                serve_tls_listener(self.listener, app, tls_config, shutdown_rx).await
            }),
        };
        Ok((
            addr,
            SwarmServerHandle {
                addr,
                shutdown: Some(shutdown_tx),
                join,
            },
        ))
    }
}

/// Accept PQ TLS 1.3 connections and serve the swarm router over HTTP/1.1 or
/// HTTP/2 (negotiated with ALPN), injecting the peer address as `ConnectInfo`.
///
/// The loop is hardened against Slowloris and descriptor exhaustion: at most
/// [`MAX_TLS_CONNECTIONS`] connections are admitted at once, the TLS handshake
/// and HTTP/1.1 header read are both deadline-bounded, and transient
/// `accept()` failures (connection reset, `EMFILE`/`ENFILE`/`ENOBUFS`) back off
/// briefly instead of terminating the listener.
async fn serve_tls_listener(
    listener: tokio::net::TcpListener,
    router: Router,
    tls_config: Arc<rustls::ServerConfig>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<(), SwarmError> {
    let acceptor = TlsAcceptor::from(tls_config);
    let connection_slots = Arc::new(tokio::sync::Semaphore::new(MAX_TLS_CONNECTIONS));
    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            accepted = listener.accept() => {
                let (stream, remote) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) if is_transient_accept_error(&error) => {
                        tokio::time::sleep(TRANSIENT_ACCEPT_BACKOFF).await;
                        continue;
                    }
                    Err(error) => {
                        return Err(SwarmError::Http(format!(
                            "swarm TLS accept failed: {error}"
                        )));
                    }
                };
                let permit = match Arc::clone(&connection_slots).acquire_owned().await {
                    Ok(permit) => permit,
                    Err(error) => {
                        return Err(SwarmError::Http(format!(
                            "swarm TLS connection gate closed: {error}"
                        )));
                    }
                };
                let acceptor = acceptor.clone();
                let router = router.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    else {
                        return;
                    };
                    let service = tower::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let mut router = router.clone();
                            async move {
                                let mut request = request.map(axum::body::Body::new);
                                request.extensions_mut().insert(ConnectInfo(remote));
                                router.call(request).await
                            }
                        },
                    );
                    let mut builder =
                        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(TLS_HEADER_READ_TIMEOUT);
                    builder.http2().timer(TokioTimer::new());
                    let _ = builder
                        .serve_connection_with_upgrades(
                            TokioIo::new(tls_stream),
                            hyper_util::service::TowerToHyperService::new(service),
                        )
                        .await;
                });
            }
        }
    }
}

/// Whether an `accept()` failure is transient and the loop should retry.
///
/// Resource exhaustion (`EMFILE`/`ENFILE`/`ENOBUFS`) and connection teardown
/// races are expected under load; retrying after a short backoff keeps the
/// listener alive instead of taking the node offline.
fn is_transient_accept_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
    ) {
        return true;
    }
    // ENFILE (23) and EMFILE (24) share values on Linux, Android, macOS and BSD.
    if matches!(error.raw_os_error(), Some(23 | 24)) {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if error.raw_os_error() == Some(105) {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    if error.raw_os_error() == Some(55) {
        return true;
    }
    false
}

/// Handle to a spawned [`SwarmServer`].
pub struct SwarmServerHandle {
    addr: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<Result<(), SwarmError>>,
}

impl SwarmServerHandle {
    /// Address the server is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Trigger graceful shutdown and wait for the accept loop to finish.
    pub async fn shutdown(mut self) -> Result<(), SwarmError> {
        if let Some(sender) = self.shutdown.take() {
            let _ = sender.send(());
        }
        match self.join.await {
            Ok(result) => result,
            Err(error) => Err(SwarmError::Http(format!(
                "swarm server join error: {error}"
            ))),
        }
    }
}

/// Pooled multi-peer pull client with connect-time SSRF validation.
#[derive(Clone)]
pub struct SwarmClient {
    http: reqwest::Client,
    allow_private_peers: bool,
    proxy_configured: bool,
}

impl SwarmClient {
    /// Build a client. `proxy_url` may be a `socks5://` or `socks5h://` URL;
    /// `allow_private_peers` permits loopback/RFC 1918 peers for tests and
    /// LAN swarms while still rejecting metadata, link-local and unspecified
    /// addresses.
    pub fn new(proxy_url: Option<&str>, allow_private_peers: bool) -> Result<Self, SwarmError> {
        Self::build(proxy_url, allow_private_peers, None)
    }

    /// Build a client that additionally trusts the certificates in
    /// `extra_root_pem` (for example a self-signed PQ TLS node certificate).
    pub fn with_extra_root_pem(
        proxy_url: Option<&str>,
        allow_private_peers: bool,
        extra_root_pem: &[u8],
    ) -> Result<Self, SwarmError> {
        Self::build(proxy_url, allow_private_peers, Some(extra_root_pem))
    }

    fn build(
        proxy_url: Option<&str>,
        allow_private_peers: bool,
        extra_root_pem: Option<&[u8]>,
    ) -> Result<Self, SwarmError> {
        let http = build_pq_http_client(
            proxy_url,
            allow_private_peers,
            extra_root_pem,
            Duration::from_secs(30),
        )
        .map_err(|error| SwarmError::Http(format!("cannot build HTTP client: {error}")))?;
        Ok(Self {
            http,
            allow_private_peers,
            proxy_configured: proxy_url.is_some(),
        })
    }

    /// Whether private (loopback / RFC 1918 / ULA) peers are permitted.
    pub fn allow_private_peers(&self) -> bool {
        self.allow_private_peers
    }

    /// Fetch a peer's `/v1/capabilities` document.
    pub async fn capabilities(&self, peer_url: &str) -> Result<Value, SwarmError> {
        let (status, value) = self.get_json(peer_url, "/v1/capabilities").await?;
        if status != 200 {
            return Err(SwarmError::Http(format!(
                "Peer {peer_url} returned HTTP {status} for /v1/capabilities."
            )));
        }
        Ok(value)
    }

    /// Fetch the first structurally valid, signer-verified manifest served by
    /// any peer.
    ///
    /// The reference is validated before it is interpolated into the request
    /// path, so a hostile `..` reference can never traverse a peer's routes.
    /// The manifest is deliberately not persisted here: [`Self::pull_model`]
    /// saves it only after every policy, weight-format, chunk, and assembly
    /// check succeeds, so a rejected or poisoned peer manifest cannot poison
    /// the local `manifests.sqlite3` index.
    pub async fn fetch_manifest(
        &self,
        model_ref: &str,
        peers: &[String],
        revocations: Option<&RevocationList>,
    ) -> Result<ModelManifest, SwarmError> {
        if peers.is_empty() {
            return Err(SwarmError::Http(
                "At least one seed peer URL is required to fetch a manifest.".to_string(),
            ));
        }
        let reference = model_ref.trim().trim_matches('/');
        if reference.is_empty() {
            return Err(SwarmError::Security(
                "Manifest reference must not be empty.".to_string(),
            ));
        }
        let pinned_digest = validate_digest_hex(reference).is_ok();
        if !pinned_digest {
            validate_model_id(reference).map_err(|error| {
                SwarmError::Security(format!(
                    "Manifest reference '{reference}' rejected: {error}"
                ))
            })?;
        }
        let path = format!("/v1/manifests/{reference}");
        let mut last_error = "no peers responded".to_string();
        for peer in peers {
            let response = match self.request(peer, &path, &[]).await {
                Ok(response) => response,
                Err(error) => {
                    last_error = format!("peer {peer} error: {error}");
                    continue;
                }
            };
            let status = response.status().as_u16();
            let body = match read_bounded_bytes(response, MAX_JSON_RESPONSE_BYTES).await {
                Ok(body) => body,
                Err(error) => {
                    last_error = format!("peer {peer} response read failed: {error}");
                    continue;
                }
            };
            if status != 200 {
                last_error = format!("peer {peer} returned HTTP {status}");
                continue;
            }
            let manifest: ModelManifest = match serde_json::from_slice(&body) {
                Ok(manifest) => manifest,
                Err(error) => {
                    last_error = format!("peer {peer} served malformed manifest JSON: {error}");
                    continue;
                }
            };
            if let Err(errors) = manifest.verify_structure_and_signature(revocations) {
                last_error = format!("peer {peer} served invalid manifest: {}", errors.join("; "));
                continue;
            }
            if pinned_digest {
                if !manifest.merkle_root.eq_ignore_ascii_case(reference) {
                    last_error = format!(
                        "peer {peer} served manifest with merkle root {} while {reference} was pinned",
                        manifest.merkle_root
                    );
                    continue;
                }
            } else if manifest.metadata.model_id != reference {
                last_error = format!(
                    "peer {peer} served manifest for model '{}' while '{reference}' was requested",
                    manifest.metadata.model_id
                );
                continue;
            }
            return Ok(manifest);
        }
        Err(SwarmError::Http(format!(
            "Could not fetch verified manifest '{model_ref}' from swarm: {last_error}"
        )))
    }

    /// Pull a model across peers with digest verification, quarantine and
    /// automatic failover, then assemble it atomically.
    #[allow(clippy::too_many_arguments)]
    pub async fn pull_model(
        &self,
        model_ref: &str,
        peers: &[String],
        store: &ModelStore,
        policy: &PolicyRulepack,
        attestation: Option<&ComplianceAttestationToken>,
        revocations: Option<&RevocationList>,
        output_dir: Option<&Path>,
        concurrency: usize,
    ) -> Result<PullReport, SwarmError> {
        if peers.is_empty() {
            return Err(SwarmError::Http(
                "At least one seed peer URL is required to pull from the P2P swarm.".to_string(),
            ));
        }

        let manifest = self.fetch_manifest(model_ref, peers, revocations).await?;

        let decision = evaluate_metadata(
            &manifest.metadata,
            policy,
            TransferAction::Download,
            &manifest_unsafe_files(&manifest, policy),
        );
        if !decision.allowed {
            return Err(SwarmError::ComplianceDenied(format!(
                "Local policy '{}' blocks model '{}': {}",
                policy.policy_id,
                manifest.metadata.model_id,
                decision.reasons.join("; ")
            )));
        }
        if decision.attestation_required && attestation.is_none() {
            return Err(SwarmError::ComplianceDenied(format!(
                "Model '{}' is classified as '{:?}' under policy '{}' and requires a valid ComplianceAttestationToken.",
                manifest.metadata.model_id, decision.tier, policy.policy_id
            )));
        }

        let mut request_headers: Vec<(String, String)> = Vec::new();
        if let Some(token) = attestation {
            request_headers.push((ATTESTATION_HEADER.to_string(), encode_token_header(token)));
        }

        let mut unique_peers: BTreeSet<String> = BTreeSet::new();
        let mut rejected_peers: Vec<String> = Vec::new();
        for peer in peers {
            match self.validate_peer(peer).await {
                Ok(url) => {
                    unique_peers.insert(url.to_string());
                }
                Err(error) => rejected_peers.push(format!("{peer}: {error}")),
            }
        }
        if unique_peers.is_empty() {
            return Err(SwarmError::Security(format!(
                "No peer URL passed SSRF validation: {}",
                rejected_peers.join("; ")
            )));
        }
        let verified_peers: Vec<String> = unique_peers.into_iter().collect();

        let all_chunks: Vec<ChunkRef> = manifest
            .files
            .iter()
            .flat_map(|file| file.chunks.iter().cloned())
            .collect();
        let total_chunks = all_chunks.len();
        let mut cached_chunks = 0usize;
        let mut missing: Vec<ChunkRef> = Vec::new();
        for chunk in all_chunks {
            if store.has_valid_chunk(&chunk.sha256, &manifest.hash_alg, chunk.size) {
                cached_chunks += 1;
            } else {
                missing.push(chunk);
            }
        }
        let downloaded_chunks = missing.len();

        let quarantined = std::sync::Mutex::new(BTreeSet::<String>::new());
        let used = std::sync::Mutex::new(BTreeSet::<String>::new());
        {
            let fetcher = ChunkFetch {
                client: self,
                peers: &verified_peers,
                quarantined: &quarantined,
                used: &used,
                headers: &request_headers,
                store,
                merkle_root: &manifest.merkle_root,
                hash_alg: &manifest.hash_alg,
            };
            let width = concurrency.max(1);
            let semaphore = Arc::new(tokio::sync::Semaphore::new(width));
            let mut in_flight = stream::iter(missing.iter().enumerate().map(|(index, chunk)| {
                let semaphore = Arc::clone(&semaphore);
                let fetcher = &fetcher;
                async move {
                    let _permit = semaphore.acquire_owned().await.map_err(|error| {
                        SwarmError::Http(format!("chunk concurrency semaphore closed: {error}"))
                    })?;
                    fetcher.fetch(index, chunk).await
                }
            }))
            .buffer_unordered(width);
            while let Some(result) = in_flight.next().await {
                result?;
            }
        }

        let output = store
            .assemble_model(&manifest, output_dir, revocations)
            .map_err(|error| SwarmError::Store(error.to_string()))?;
        store
            .save_manifest(&manifest)
            .map_err(|error| SwarmError::Store(error.to_string()))?;

        Ok(PullReport {
            model_id: manifest.metadata.model_id.clone(),
            merkle_root: manifest.merkle_root.clone(),
            output_dir: output,
            total_chunks,
            downloaded_chunks,
            cached_chunks,
            peers_used: into_sorted_vec(used),
            quarantined_peers: into_sorted_vec(quarantined),
            tier: decision.tier,
        })
    }

    /// Validate a peer URL statically and, without a proxy, at resolution time.
    ///
    /// When a SOCKS5 proxy is configured the proxy resolves the peer name
    /// remotely (`.onion` included), so no local DNS lookup is performed and
    /// no peer hostname can leak to the local resolver.
    async fn validate_peer(&self, raw: &str) -> Result<Url, SwarmError> {
        let normalized = match validate_peer_url(raw) {
            Ok(normalized) => normalized,
            Err(public_error) => {
                if !self.allow_private_peers {
                    return Err(SwarmError::Security(format!(
                        "peer URL rejected: {public_error}"
                    )));
                }
                validate_private_peer_url(raw)?
            }
        };
        let url = Url::parse(&normalized)
            .map_err(|error| SwarmError::Security(format!("invalid peer URL: {error}")))?;
        if self.proxy_configured {
            return Ok(url);
        }
        let host = match url.host() {
            Some(url::Host::Ipv4(address)) => address.to_string(),
            Some(url::Host::Ipv6(address)) => address.to_string(),
            Some(url::Host::Domain(domain)) => domain.to_string(),
            None => return Err(SwarmError::Security("peer URL has no host".to_string())),
        };
        let port = url
            .port_or_known_default()
            .ok_or_else(|| SwarmError::Security("peer URL has no port".to_string()))?;
        resolve_and_validate_addr(&host, port, self.allow_private_peers)
            .await
            .map_err(|error| SwarmError::Net(error.to_string()))?;
        Ok(url)
    }

    async fn get_json(&self, peer_url: &str, path: &str) -> Result<(u16, Value), SwarmError> {
        let response = self.request(peer_url, path, &[]).await?;
        let status = response.status().as_u16();
        let body = read_bounded_bytes(response, MAX_JSON_RESPONSE_BYTES)
            .await
            .map_err(|error| {
                SwarmError::Http(format!("cannot read response from {peer_url}: {error}"))
            })?;
        let value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).map_err(|error| {
                SwarmError::Http(format!("peer {peer_url} served invalid JSON: {error}"))
            })?
        };
        Ok((status, value))
    }

    async fn request(
        &self,
        peer_url: &str,
        path: &str,
        headers: &[(String, String)],
    ) -> Result<reqwest::Response, SwarmError> {
        let mut url = self.validate_peer(peer_url).await?;
        let combined = format!("{}{}", url.path().trim_end_matches('/'), path);
        url.set_path(&combined);
        let mut request = self.http.get(url);
        for (name, value) in headers {
            request = request.header(name.as_str(), value.as_str());
        }
        request
            .send()
            .await
            .map_err(|error| SwarmError::Http(format!("request to {peer_url} failed: {error}")))
    }
}

/// Private-peer URL vetting used only when `allow_private_peers` is set.
/// Loopback, RFC 1918 and ULA addresses are permitted; metadata, link-local,
/// multicast, documentation and unspecified addresses remain forbidden.
fn validate_private_peer_url(raw: &str) -> Result<String, SwarmError> {
    let url = Url::parse(raw.trim())
        .map_err(|error| SwarmError::Security(format!("invalid peer URL: {error}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(SwarmError::Security(format!(
            "peer URL scheme must be http or https, got {}",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SwarmError::Security(
            "peer URL must not embed credentials".to_string(),
        ));
    }
    if url.query().is_some() {
        return Err(SwarmError::Security(
            "peer URL must not contain a query string".to_string(),
        ));
    }
    if url.fragment().is_some() {
        return Err(SwarmError::Security(
            "peer URL must not contain a fragment".to_string(),
        ));
    }
    match url.host() {
        Some(url::Host::Ipv4(address)) => {
            if is_forbidden_ip(IpAddr::V4(address), true) {
                return Err(SwarmError::Security(format!(
                    "peer host IP is forbidden: {address}"
                )));
            }
        }
        Some(url::Host::Ipv6(address)) => {
            if is_forbidden_ip(IpAddr::V6(address), true) {
                return Err(SwarmError::Security(format!(
                    "peer host IP is forbidden: {address}"
                )));
            }
        }
        Some(url::Host::Domain(domain)) => {
            let lowered = domain.trim_end_matches('.').to_ascii_lowercase();
            if matches!(
                lowered.as_str(),
                "metadata.google.internal" | "metadata.goog"
            ) {
                return Err(SwarmError::Security(format!(
                    "peer host is a cloud metadata endpoint: {domain}"
                )));
            }
        }
        None => return Err(SwarmError::Security("peer URL has no host".to_string())),
    }
    Ok(url.to_string())
}

/// Per-chunk fetch context shared across concurrent striping tasks.
struct ChunkFetch<'a> {
    client: &'a SwarmClient,
    peers: &'a [String],
    quarantined: &'a std::sync::Mutex<BTreeSet<String>>,
    used: &'a std::sync::Mutex<BTreeSet<String>>,
    headers: &'a [(String, String)],
    store: &'a ModelStore,
    merkle_root: &'a str,
    hash_alg: &'a str,
}

/// Outcome of one peer attempt for a chunk.
enum PeerFailure {
    Compliance(SwarmError),
    Quarantine(SwarmError),
    Retry(SwarmError),
}

impl ChunkFetch<'_> {
    async fn fetch(&self, index: usize, chunk: &ChunkRef) -> Result<(), SwarmError> {
        let active = self.active_peers();
        if active.is_empty() {
            return Err(SwarmError::Security(
                "All peers were quarantined after serving corrupted or invalid data.".to_string(),
            ));
        }
        let mut last_error: Option<SwarmError> = None;
        for offset in 0..active.len() {
            let peer = &active[(index + offset) % active.len()];
            if self.is_quarantined(peer) {
                continue;
            }
            match self.try_peer(peer, chunk).await {
                Ok(()) => {
                    self.mark_used(peer);
                    return Ok(());
                }
                Err(PeerFailure::Compliance(error)) => return Err(error),
                Err(PeerFailure::Quarantine(error)) => {
                    self.quarantine(peer);
                    last_error = Some(error);
                }
                Err(PeerFailure::Retry(error)) => last_error = Some(error),
            }
        }
        Err(SwarmError::Security(format!(
            "Failed to fetch verified chunk {}: {}",
            short_hex(&chunk.sha256),
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "all peers quarantined".to_string())
        )))
    }

    async fn try_peer(&self, peer: &str, chunk: &ChunkRef) -> Result<(), PeerFailure> {
        let path = format!("/v1/chunks/{}/{}", self.merkle_root, chunk.sha256);
        let response = self
            .client
            .request(peer, &path, self.headers)
            .await
            .map_err(PeerFailure::Retry)?;
        let status = response.status();
        let cap = if status == reqwest::StatusCode::OK {
            usize::try_from(chunk.size)
                .unwrap_or(usize::MAX)
                .min(MAX_CHUNK_SIZE)
        } else {
            MAX_JSON_RESPONSE_BYTES
        };
        let body = read_bounded_bytes(response, cap).await.map_err(|error| {
            PeerFailure::Retry(SwarmError::Http(format!(
                "Peer {peer} response read failed: {error}"
            )))
        })?;
        if status == reqwest::StatusCode::FORBIDDEN {
            return Err(PeerFailure::Compliance(SwarmError::ComplianceDenied(
                format!(
                    "Peer {peer} denied covered model transfer (403): {}",
                    String::from_utf8_lossy(&body)
                ),
            )));
        }
        if status != reqwest::StatusCode::OK {
            return Err(PeerFailure::Retry(SwarmError::Http(format!(
                "Peer {peer} returned HTTP {status} for chunk {}.",
                short_hex(&chunk.sha256)
            ))));
        }
        if body.len() as u64 != chunk.size {
            return Err(PeerFailure::Quarantine(SwarmError::Security(format!(
                "Peer {peer} sent wrong size for chunk {} ({} != {}).",
                short_hex(&chunk.sha256),
                body.len(),
                chunk.size
            ))));
        }
        match self
            .store
            .put_chunk(&body, Some(&chunk.sha256), self.hash_alg)
        {
            Ok(_) => Ok(()),
            Err(StoreError::Security(error)) => {
                Err(PeerFailure::Quarantine(SwarmError::Security(error)))
            }
            Err(error) => Err(PeerFailure::Retry(SwarmError::Store(error.to_string()))),
        }
    }

    fn active_peers(&self) -> Vec<String> {
        let quarantined = self
            .quarantined
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.peers
            .iter()
            .filter(|peer| !quarantined.contains(*peer))
            .cloned()
            .collect()
    }

    fn is_quarantined(&self, peer: &str) -> bool {
        self.quarantined
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(peer)
    }

    fn quarantine(&self, peer: &str) {
        self.quarantined
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer.to_string());
    }

    fn mark_used(&self, peer: &str) {
        self.used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer.to_string());
    }
}

fn into_sorted_vec(mutex: std::sync::Mutex<BTreeSet<String>>) -> Vec<String> {
    let set = mutex
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set.into_iter().collect()
}

async fn security_headers(request: Request, next: Next) -> Response {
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

async fn sentinel_guard(
    State(state): State<Arc<SwarmState>>,
    connect: OptionalConnectInfo,
    request: Request,
    next: Next,
) -> Response {
    let source = client_source(&connect);
    let pow_solution = request
        .headers()
        .get(POW_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let verdict =
        state
            .sentinel
            .inspect_request(&source, request.uri().path(), pow_solution, sentinel_now());
    if !verdict.allowed {
        state.sentinel_blocks.fetch_add(1, Ordering::Relaxed);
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

async fn health(State(state): State<Arc<SwarmState>>) -> Response {
    let models = state
        .store
        .list_manifests()
        .map(|all| all.len())
        .unwrap_or(0);
    let live_peers = state
        .gossip
        .discover(None, unix_now())
        .map(|all| all.len())
        .unwrap_or(0);
    Json(json!({
        "status": "ok",
        "protocol": PROTOCOL_VERSION,
        "policy_id": state.policy.policy_id,
        "models": models,
        "live_gossip_peers": live_peers,
        "chunks_served": state.chunks_served.load(Ordering::Relaxed),
        "manifests_served": state.manifests_served.load(Ordering::Relaxed),
        "compliance_denials": state.compliance_denials.load(Ordering::Relaxed),
        "attested_transfers": state.attested_transfers.load(Ordering::Relaxed),
        "zero_pii_logging": true,
    }))
    .into_response()
}

async fn capabilities(State(state): State<Arc<SwarmState>>) -> Response {
    Json(json!({
        "protocol_versions": [PROTOCOL_VERSION],
        "schema_major": SCHEMA_MAJOR,
        "hash_algorithms": supported_hash_algorithms(),
        "signature_algorithms": supported_signature_algorithms(),
        "kem_algorithms": supported_kem_algorithms(),
        "pq_tls_kx_groups": pq_tls_key_exchange_names(),
        "post_quantum_native": true,
        "tls_enabled": state.tls_enabled(),
        "zero_pii_logging": true,
        "policy_id": state.policy.policy_id,
        "revocation_enforced": true,
        "signed_peer_gossip": true,
    }))
    .into_response()
}

async fn models(State(state): State<Arc<SwarmState>>) -> Response {
    let store = Arc::clone(&state.store);
    let manifests = match tokio::task::spawn_blocking(move || store.list_manifests()).await {
        Ok(Ok(manifests)) => manifests,
        Ok(Err(_)) | Err(_) => {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None)
        }
    };
    let catalog: Vec<Value> = manifests
        .iter()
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
                "hash_alg": manifest.hash_alg,
                "total_bytes": manifest.total_bytes(),
                "total_chunks": manifest.total_chunks(),
                "tier": decision.tier,
                "attestation_required": decision.attestation_required,
            })
        })
        .collect();
    Json(json!({
        "policy_id": state.policy.policy_id,
        "models": catalog,
    }))
    .into_response()
}

async fn serve_manifest(
    State(state): State<Arc<SwarmState>>,
    AxumPath(model_ref): AxumPath<String>,
    connect: OptionalConnectInfo,
) -> Response {
    let reference = model_ref.trim().trim_matches('/');
    if reference.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            Some("Manifest reference must not be empty.".to_string()),
        );
    }
    let store = Arc::clone(&state.store);
    let reference_lookup = reference.to_string();
    let loaded = tokio::task::spawn_blocking(move || store.get_manifest(&reference_lookup)).await;
    match loaded {
        Ok(Ok(manifest)) => {
            state.manifests_served.fetch_add(1, Ordering::Relaxed);
            Json(manifest).into_response()
        }
        Ok(Err(StoreError::NotFound(_))) => {
            state
                .sentinel
                .record_not_found_probe(&client_source(&connect), sentinel_now());
            json_error(StatusCode::NOT_FOUND, "MANIFEST_NOT_FOUND", None)
        }
        Ok(Err(StoreError::Invalid(message))) => {
            json_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST", Some(message))
        }
        Ok(Err(_)) | Err(_) => {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None)
        }
    }
}

async fn serve_chunk(
    State(state): State<Arc<SwarmState>>,
    AxumPath((merkle_root, chunk_digest)): AxumPath<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    connect: OptionalConnectInfo,
) -> Response {
    let merkle_root = match validate_digest_hex(&merkle_root) {
        Ok(digest) => digest,
        Err(error) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                Some(error.to_string()),
            )
        }
    };
    let chunk_digest = match validate_digest_hex(&chunk_digest) {
        Ok(digest) => digest,
        Err(error) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                Some(error.to_string()),
            )
        }
    };
    let source = client_source(&connect);
    let now = unix_now();
    let now_sentinel = sentinel_now();

    let store = Arc::clone(&state.store);
    let root_lookup = merkle_root.clone();
    let digest_lookup = chunk_digest.clone();
    let manifest = match tokio::task::spawn_blocking(move || {
        store.find_manifest_containing_chunk(&root_lookup, &digest_lookup)
    })
    .await
    {
        Ok(Ok(Some(manifest))) => manifest,
        Ok(Ok(None)) => {
            state.sentinel.record_not_found_probe(&source, now_sentinel);
            return json_error(StatusCode::NOT_FOUND, "CHUNK_NOT_IN_MANIFEST", None);
        }
        Ok(Err(_)) | Err(_) => {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None)
        }
    };

    let decision = evaluate_metadata(
        &manifest.metadata,
        &state.policy,
        TransferAction::Download,
        &manifest_unsafe_files(&manifest, &state.policy),
    );
    if !decision.allowed {
        state.compliance_denials.fetch_add(1, Ordering::Relaxed);
        let _ = record_receipt(
            Arc::clone(&state.ledger),
            manifest.metadata.model_id.clone(),
            manifest.merkle_root.clone(),
            state.policy.policy_id.clone(),
            decision.tier,
            "denied_policy_blocked",
            None,
            now,
        )
        .await;
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "POLICY_BLOCKED",
                "policy_id": state.policy.policy_id,
                "reasons": decision.reasons,
            })),
        )
            .into_response();
    }

    if decision.attestation_required {
        let presented = headers
            .get(ATTESTATION_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let Some(presented) = presented else {
            state.compliance_denials.fetch_add(1, Ordering::Relaxed);
            let _ = record_receipt(
                Arc::clone(&state.ledger),
                manifest.metadata.model_id.clone(),
                manifest.merkle_root.clone(),
                state.policy.policy_id.clone(),
                decision.tier,
                "denied_missing_attestation",
                None,
                now,
            )
            .await;
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "COMPLIANCE_ATTESTATION_REQUIRED",
                    "policy_id": state.policy.policy_id,
                    "minimum_assurance": decision.minimum_assurance,
                    "reasons": decision.reasons,
                })),
            )
                .into_response();
        };

        let decoded = match decode_token_header(presented) {
            Ok(decoded) => decoded,
            Err(error) => {
                state.compliance_denials.fetch_add(1, Ordering::Relaxed);
                state.sentinel.record_auth_failure(&source, now_sentinel);
                let _ = record_receipt(
                    Arc::clone(&state.ledger),
                    manifest.metadata.model_id.clone(),
                    manifest.merkle_root.clone(),
                    state.policy.policy_id.clone(),
                    decision.tier,
                    "denied_invalid_attestation",
                    None,
                    now,
                )
                .await;
                return json_error(
                    StatusCode::FORBIDDEN,
                    "ATTESTATION_INVALID",
                    Some(error.to_string()),
                );
            }
        };

        let registry = state.trusted_issuers.clone();
        let revocations = Arc::clone(&state.revocations);
        let token_for_check = decoded.clone();
        let max_ttl = i64::try_from(state.policy.max_attestation_ttl_seconds).unwrap_or(i64::MAX);
        let minimum_assurance = decision.minimum_assurance;
        let verified = tokio::task::spawn_blocking(move || {
            verify_attestation_token_with_store(
                &token_for_check,
                &registry,
                &revocations,
                TransferAction::Download,
                minimum_assurance,
                max_ttl,
                now,
            )
        })
        .await;
        let denial = match verified {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error.to_string()),
            Err(error) => Some(format!("attestation verification task failed: {error}")),
        };
        if let Some(error) = denial {
            state.compliance_denials.fetch_add(1, Ordering::Relaxed);
            state.sentinel.record_auth_failure(&source, now_sentinel);
            let _ = record_receipt(
                Arc::clone(&state.ledger),
                manifest.metadata.model_id.clone(),
                manifest.merkle_root.clone(),
                state.policy.policy_id.clone(),
                decision.tier,
                "denied_invalid_attestation",
                None,
                now,
            )
            .await;
            return json_error(StatusCode::FORBIDDEN, "ATTESTATION_INVALID", Some(error));
        }

        state.attested_transfers.fetch_add(1, Ordering::Relaxed);
        if record_receipt(
            Arc::clone(&state.ledger),
            manifest.metadata.model_id.clone(),
            manifest.merkle_root.clone(),
            state.policy.policy_id.clone(),
            decision.tier,
            "allowed_attested",
            Some(decoded),
            now,
        )
        .await
        .is_err()
        {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None);
        }
    }

    let want_proof = params.get("proof").is_some_and(|value| value == "1");
    let store = Arc::clone(&state.store);
    let manifest_for_read = manifest.clone();
    let digest_for_read = chunk_digest.clone();
    let read = tokio::task::spawn_blocking(move || {
        if want_proof {
            store
                .get_chunk_with_proof(&manifest_for_read, &digest_for_read)
                .map(|(data, proof)| (data, Some(proof)))
        } else {
            store
                .get_chunk(&digest_for_read, &manifest_for_read.hash_alg, true)
                .map(|data| (data, None))
        }
    })
    .await;
    let (mut data, proof) = match read {
        Ok(Ok(chunk)) => chunk,
        Ok(Err(error)) => return store_chunk_error(error),
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None),
    };

    if let Some(corrupt) = state.corrupt_chunk_digest.as_deref() {
        let matches = corrupt == "*" || corrupt.eq_ignore_ascii_case(&chunk_digest);
        if matches && !data.is_empty() {
            data[0] ^= 0xff;
        }
    }

    state.chunks_served.fetch_add(1, Ordering::Relaxed);
    let mut response = (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        )],
        data,
    )
        .into_response();
    if let Some(proof) = proof {
        let encoded = match serde_json::to_string(&proof) {
            Ok(encoded) => encoded,
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None),
        };
        match HeaderValue::from_str(&encoded) {
            Ok(value) => {
                response.headers_mut().insert(MERKLE_PROOF_HEADER, value);
            }
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None),
        }
    }
    response
}

/// Append one zero-PII receipt on the blocking pool, flattening join errors.
#[allow(clippy::too_many_arguments)]
async fn record_receipt(
    ledger: Arc<ReceiptLedger>,
    model_id: String,
    merkle_root: String,
    policy_id: String,
    tier: ComplianceTier,
    outcome: &'static str,
    attestation: Option<ComplianceAttestationToken>,
    now: i64,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        ledger
            .append(
                TransferAction::Download,
                &model_id,
                &merkle_root,
                &policy_id,
                tier,
                outcome,
                attestation.as_ref(),
                now,
            )
            .map(|_| ())
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("receipt append task failed: {error}"))?
}

fn store_chunk_error(error: StoreError) -> Response {
    match error {
        StoreError::NotFound(_) => json_error(StatusCode::NOT_FOUND, "CHUNK_MISSING", None),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None),
    }
}

async fn gossip_peers(State(state): State<Arc<SwarmState>>) -> Response {
    let gossip = Arc::clone(&state.gossip);
    let now = unix_now();
    let discovered = tokio::task::spawn_blocking(move || gossip.discover(None, now)).await;
    match discovered {
        Ok(Ok(peers)) => Json(json!({
            "signed_gossip": true,
            "peers": peers,
        }))
        .into_response(),
        Ok(Err(_)) | Err(_) => {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None)
        }
    }
}

async fn gossip_merge(State(state): State<Arc<SwarmState>>, body: Bytes) -> Response {
    let document: Value = match serde_json::from_slice(&body) {
        Ok(document) => document,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "INVALID_JSON", None),
    };
    let Some(raw_peers) = document.get("peers").and_then(Value::as_array) else {
        return json_error(StatusCode::BAD_REQUEST, "INVALID_GOSSIP_BATCH", None);
    };
    if raw_peers.len() > MAX_GOSSIP_BATCH {
        return json_error(StatusCode::BAD_REQUEST, "INVALID_GOSSIP_BATCH", None);
    }
    let mut announcements: Vec<SignedPeerAnnouncement> = Vec::with_capacity(raw_peers.len());
    for item in raw_peers {
        if let Ok(announcement) = serde_json::from_value::<SignedPeerAnnouncement>(item.clone()) {
            announcements.push(announcement);
        }
    }
    let now = unix_now();
    let gossip = Arc::clone(&state.gossip);
    let merged_batch = tokio::task::spawn_blocking(move || {
        let merged = gossip.merge(&announcements, now)?;
        let total_live = gossip.discover(None, now)?.len();
        Ok::<_, isidore_net::ssrf::NetError>((merged, total_live))
    })
    .await;
    let (merged, total_live) = match merged_batch {
        Ok(Ok(values)) => values,
        Ok(Err(_)) | Err(_) => {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", None)
        }
    };
    state
        .gossip_merged
        .fetch_add(u64::try_from(merged).unwrap_or(u64::MAX), Ordering::Relaxed);
    Json(json!({
        "merged": merged,
        "total_live_peers": total_live,
        "signed_gossip": true,
    }))
    .into_response()
}

async fn route_not_found(
    State(state): State<Arc<SwarmState>>,
    connect: OptionalConnectInfo,
) -> Response {
    state
        .sentinel
        .record_not_found_probe(&client_source(&connect), sentinel_now());
    json_error(StatusCode::NOT_FOUND, "ROUTE_NOT_FOUND", None)
}

fn json_error(status: StatusCode, code: &str, detail: Option<String>) -> Response {
    let mut payload = json!({ "error": code });
    if let Some(detail) = detail {
        payload["detail"] = Value::String(detail);
    }
    (status, Json(payload)).into_response()
}

/// Optional `ConnectInfo<SocketAddr>` extractor.
///
/// `axum` has no `OptionalFromRequestParts` impl for `ConnectInfo`, so this
/// thin wrapper yields `None` when the router was served without connect info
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

fn client_source(connect: &OptionalConnectInfo) -> String {
    connect
        .0
        .as_ref()
        .map(|ConnectInfo(addr)| addr.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

fn short_hex(digest: &str) -> String {
    digest.chars().take(12).collect()
}

/// Whether `path` carries a weight extension the active policy forbids.
/// Enforced fail-closed on pull regardless of a manifest's `format_safe` flag.
fn blocked_weight_extension(policy: &PolicyRulepack, path: &str) -> bool {
    let extension = Path::new(path)
        .extension()
        .map(|value| format!(".{}", value.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    if policy
        .blocked_weight_extensions
        .iter()
        .any(|blocked| blocked.eq_ignore_ascii_case(&extension))
    {
        return true;
    }
    !policy.allowed_weight_extensions.is_empty()
        && !policy
            .allowed_weight_extensions
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&extension))
}

/// Union of manifest-declared unsafe files and policy-blocked weight formats.
///
/// `format_safe` is peer-controlled, so whenever the active policy blocks
/// unsafe weight formats a file whose extension is blocked (or absent from the
/// allowlist) is treated as unsafe even if the manifest claims it is safe.
pub(crate) fn manifest_unsafe_files(
    manifest: &ModelManifest,
    policy: &PolicyRulepack,
) -> Vec<String> {
    let mut unsafe_paths = manifest.unsafe_files();
    if policy.block_unsafe_weight_formats {
        for file in &manifest.files {
            if blocked_weight_extension(policy, &file.path) && !unsafe_paths.contains(&file.path) {
                unsafe_paths.push(file.path.clone());
            }
        }
    }
    unsafe_paths
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn sentinel_now() -> u64 {
    u64::try_from(unix_now()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use isidore_crypto::hash::{sha256_hex, FAST_HASH_ALG};
    use isidore_crypto::sign::{KeyPair, HYBRID_PQ_SIG_ALG};
    use isidore_net::gossip::sign_peer_announcement;
    use isidore_net::sentinel::SentinelConfig;
    use isidore_net::transport::build_pq_tls_server_config_self_signed;
    use isidore_policy::attestation::issue_attestation_token;
    use isidore_policy::rulepack::{load_builtin_policy, AssuranceLevel, ModelMetadata};
    use isidore_store::blobs::PackOptions;
    use isidore_store::manifest::FileEntry;
    use serde_json::json;
    use std::net::{Ipv4Addr, SocketAddr};
    use tempfile::TempDir;

    fn sample_gguf(size: usize) -> Vec<u8> {
        assert!(size >= 24, "GGUF sample must hold the v3 header");
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(b"GGUF");
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        let mut index = 0usize;
        while bytes.len() < size {
            bytes.push((index.wrapping_mul(31) % 251) as u8);
            index += 1;
        }
        bytes.truncate(size);
        bytes
    }

    fn metadata(model_id: &str, parameters_billions: f64) -> ModelMetadata {
        ModelMetadata {
            model_id: model_id.to_string(),
            version: "1.0.0".to_string(),
            license: "Apache-2.0".to_string(),
            origin_country: "US".to_string(),
            parameters_billions: Some(parameters_billions),
            training_flops_exponent: Some(21.5),
            categories: Vec::new(),
            description: "swarm unit test model".to_string(),
            publisher_fingerprint: String::new(),
        }
    }

    fn pack_options() -> PackOptions {
        PackOptions {
            chunk_size: 2048,
            hash_alg: FAST_HASH_ALG.to_string(),
            allow_unsafe_formats: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_state(
        store: Arc<ModelStore>,
        policy: &PolicyRulepack,
        trusted_issuers: TrustedIssuerRegistry,
        revocations: Arc<SqliteRevocationStore>,
        ledger: Arc<ReceiptLedger>,
        gossip: Arc<PeerGossipTable>,
        sentinel: SentinelConfig,
        corrupt: Option<&str>,
    ) -> Arc<SwarmState> {
        Arc::new(
            SwarmState::new(
                store,
                policy.clone(),
                trusted_issuers,
                revocations,
                ledger,
                Arc::new(BoundedSentinel::new(sentinel)),
                gossip,
            )
            .with_corrupt_chunk(corrupt),
        )
    }

    fn default_state(store: Arc<ModelStore>, policy: &PolicyRulepack) -> Arc<SwarmState> {
        build_state(
            store,
            policy,
            TrustedIssuerRegistry::default(),
            Arc::new(SqliteRevocationStore::open_in_memory().expect("revocation store")),
            Arc::new(ReceiptLedger::open_in_memory().expect("ledger")),
            Arc::new(PeerGossipTable::open_in_memory().expect("gossip")),
            SentinelConfig::default(),
            None,
        )
    }

    async fn start_node(state: Arc<SwarmState>) -> (SocketAddr, SwarmServerHandle) {
        let server = SwarmServer::bind(state, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind swarm server");
        server.start().expect("start swarm server")
    }

    fn loopback_url(addr: SocketAddr) -> String {
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn pull_quarantines_corrupt_peer_and_assembles_hybrid_pq_blake3_model() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let workspace = TempDir::new().expect("workspace");
        let source_bytes = sample_gguf(12_000);
        let source_path = workspace.path().join("local-7b.gguf");
        std::fs::write(&source_path, &source_bytes).expect("write source model");

        let signer = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let model_metadata = metadata("community/local-7b", 8.0);
        let honest =
            Arc::new(ModelStore::open(workspace.path().join("honest")).expect("honest store"));
        let manifest = honest
            .pack_model(
                &source_path,
                model_metadata.clone(),
                Some(&policy),
                Some(&signer),
                &pack_options(),
            )
            .expect("pack honest model");
        assert_eq!(manifest.hash_alg, FAST_HASH_ALG);
        assert_eq!(manifest.sig_alg, HYBRID_PQ_SIG_ALG);

        let corrupt =
            Arc::new(ModelStore::open(workspace.path().join("corrupt")).expect("corrupt store"));
        corrupt
            .pack_model(
                &source_path,
                model_metadata,
                Some(&policy),
                Some(&signer),
                &pack_options(),
            )
            .expect("pack corrupt model");
        corrupt.save_manifest(&manifest).expect("share manifest");

        let (honest_addr, honest_handle) = start_node(default_state(honest, &policy)).await;
        let corrupt_state = build_state(
            corrupt,
            &policy,
            TrustedIssuerRegistry::default(),
            Arc::new(SqliteRevocationStore::open_in_memory().expect("revocation store")),
            Arc::new(ReceiptLedger::open_in_memory().expect("ledger")),
            Arc::new(PeerGossipTable::open_in_memory().expect("gossip")),
            SentinelConfig::default(),
            Some("*"),
        );
        let (corrupt_addr, corrupt_handle) = start_node(corrupt_state).await;

        let honest_url = loopback_url(honest_addr);
        let corrupt_url = loopback_url(corrupt_addr);
        let client_store = ModelStore::open(workspace.path().join("client")).expect("client store");
        let client = SwarmClient::new(None, true).expect("client");
        let output_dir = workspace.path().join("assembled");

        let report = client
            .pull_model(
                &manifest.merkle_root,
                &[corrupt_url.clone(), honest_url.clone()],
                &client_store,
                &policy,
                None,
                None,
                Some(&output_dir),
                3,
            )
            .await
            .expect("pull with failover");

        assert_eq!(report.model_id, "community/local-7b");
        assert_eq!(report.merkle_root, manifest.merkle_root);
        assert_eq!(report.total_chunks, manifest.total_chunks());
        assert!(report.total_chunks >= 2);
        assert_eq!(report.downloaded_chunks, manifest.total_chunks());
        assert_eq!(report.cached_chunks, 0);
        assert_eq!(report.tier, ComplianceTier::Open);
        assert!(
            report
                .quarantined_peers
                .iter()
                .any(|peer| peer.contains(&corrupt_addr.to_string())),
            "corrupt peer was not quarantined: {:?}",
            report.quarantined_peers
        );
        assert!(
            report
                .peers_used
                .iter()
                .any(|peer| peer.contains(&honest_addr.to_string())),
            "honest peer did not serve the recovery: {:?}",
            report.peers_used
        );

        let assembled = std::fs::read(output_dir.join("local-7b.gguf")).expect("assembled model");
        assert_eq!(assembled, source_bytes);

        let second_output = workspace.path().join("assembled-again");
        let second = client
            .pull_model(
                &manifest.merkle_root,
                &[honest_url],
                &client_store,
                &policy,
                None,
                None,
                Some(&second_output),
                2,
            )
            .await
            .expect("second pull from cache");
        assert_eq!(second.downloaded_chunks, 0);
        assert_eq!(second.cached_chunks, manifest.total_chunks());
        assert_eq!(
            std::fs::read(second_output.join("local-7b.gguf")).expect("cached model"),
            source_bytes
        );

        honest_handle.shutdown().await.expect("honest shutdown");
        corrupt_handle.shutdown().await.expect("corrupt shutdown");
    }

    #[tokio::test]
    async fn covered_model_requires_hybrid_pq_attestation_and_records_zero_pii_receipts() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let workspace = TempDir::new().expect("workspace");
        let source_bytes = sample_gguf(6_000);
        let source_path = workspace.path().join("frontier-120b.gguf");
        std::fs::write(&source_path, &source_bytes).expect("write source model");

        let seed = Arc::new(ModelStore::open(workspace.path().join("seed")).expect("seed store"));
        let manifest = seed
            .pack_model(
                &source_path,
                metadata("frontier/model-120b", 120.0),
                Some(&policy),
                Some(&KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("publisher key")),
                &pack_options(),
            )
            .expect("pack covered model");

        let issuer = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("issuer key");
        let mut registry = TrustedIssuerRegistry::default();
        registry.add_key("iap.test", "k1", &issuer.public_key_b64);
        let revocations = Arc::new(SqliteRevocationStore::open_in_memory().expect("revocations"));
        let ledger = Arc::new(ReceiptLedger::open_in_memory().expect("ledger"));
        let state = build_state(
            seed,
            &policy,
            registry,
            Arc::clone(&revocations),
            Arc::clone(&ledger),
            Arc::new(PeerGossipTable::open_in_memory().expect("gossip")),
            SentinelConfig::default(),
            None,
        );
        let (addr, handle) = start_node(state).await;
        let base = loopback_url(addr);
        let chunk = manifest.files[0].chunks[0].clone();
        let chunk_url = format!("{base}/v1/chunks/{}/{}", manifest.merkle_root, chunk.sha256);
        let http = reqwest::Client::new();

        let missing = http
            .get(&chunk_url)
            .send()
            .await
            .expect("missing token request");
        assert_eq!(missing.status(), 403);
        let missing_body: Value = missing.json().await.expect("missing token body");
        assert_eq!(missing_body["error"], "COMPLIANCE_ATTESTATION_REQUIRED");

        let commitment = sha256_hex(b"verified-developer-77");
        let token = issue_attestation_token(
            "iap.test",
            "k1",
            &issuer,
            &commitment,
            vec![TransferAction::Download],
            AssuranceLevel::KycL1,
            true,
            3_600,
            unix_now(),
        )
        .expect("issue hybrid token");
        let header = encode_token_header(&token);

        let allowed = http
            .get(&chunk_url)
            .header(ATTESTATION_HEADER, &header)
            .send()
            .await
            .expect("attested request");
        assert_eq!(allowed.status(), 200);
        assert_eq!(
            allowed
                .headers()
                .get("x-isidore-protocol")
                .and_then(|value| value.to_str().ok()),
            Some(PROTOCOL_VERSION)
        );
        let chunk_bytes = allowed.bytes().await.expect("chunk bytes");
        assert_eq!(chunk_bytes.as_ref(), &source_bytes[..chunk.size as usize]);

        let client_store =
            ModelStore::open(workspace.path().join("leecher")).expect("client store");
        let client = SwarmClient::new(None, true).expect("client");
        let output_dir = workspace.path().join("covered-output");
        let report = client
            .pull_model(
                &manifest.merkle_root,
                std::slice::from_ref(&base),
                &client_store,
                &policy,
                Some(&token),
                None,
                Some(&output_dir),
                2,
            )
            .await
            .expect("attested pull");
        assert_eq!(report.tier, ComplianceTier::Covered);
        assert_eq!(
            std::fs::read(output_dir.join("frontier-120b.gguf")).expect("covered model"),
            source_bytes
        );

        let receipts = ledger.list_recent(1_000).expect("receipts");
        let allowed_receipts: Vec<_> = receipts
            .iter()
            .filter(|receipt| receipt.outcome == "allowed_attested")
            .collect();
        assert!(allowed_receipts.len() >= manifest.total_chunks());
        assert!(receipts
            .iter()
            .all(|receipt| receipt.tier == ComplianceTier::Covered));
        assert!(receipts
            .iter()
            .all(|receipt| receipt.merkle_root == manifest.merkle_root));
        assert!(receipts
            .iter()
            .any(|receipt| receipt.outcome == "denied_missing_attestation"));
        assert!(allowed_receipts
            .iter()
            .all(|receipt| receipt.token_id.as_deref() == Some(token.token_id.as_str())));
        assert!(allowed_receipts
            .iter()
            .all(|receipt| { receipt.subject_commitment.as_deref() == Some(commitment.as_str()) }));
        let raw_receipts = serde_json::to_string(&receipts).expect("receipt JSON");
        assert!(!raw_receipts.contains("verified-developer-77"));
        for forbidden in ["email", "phone", "ssn", "passport", "ip_address"] {
            assert!(!raw_receipts.contains(forbidden));
        }

        revocations
            .revoke_token(&token.token_id)
            .expect("revoke token");
        let revoked = http
            .get(&chunk_url)
            .header(ATTESTATION_HEADER, &header)
            .send()
            .await
            .expect("revoked request");
        assert_eq!(revoked.status(), 403);
        let revoked_body: Value = revoked.json().await.expect("revoked body");
        assert_eq!(revoked_body["error"], "ATTESTATION_INVALID");
        let later_receipts = ledger.list_recent(1_000).expect("receipts after revoke");
        assert!(later_receipts
            .iter()
            .any(|receipt| receipt.outcome == "denied_invalid_attestation"));

        handle.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn sentinel_blocks_honeypot_admin_probe() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let workspace = TempDir::new().expect("workspace");
        let store = Arc::new(ModelStore::open(workspace.path()).expect("store"));
        let sentinel = SentinelConfig {
            tor_safe_loopback: false,
            ..SentinelConfig::default()
        };
        let state = build_state(
            store,
            &policy,
            TrustedIssuerRegistry::default(),
            Arc::new(SqliteRevocationStore::open_in_memory().expect("revocations")),
            Arc::new(ReceiptLedger::open_in_memory().expect("ledger")),
            Arc::new(PeerGossipTable::open_in_memory().expect("gossip")),
            sentinel,
            None,
        );
        let (addr, handle) = start_node(state).await;
        let http = reqwest::Client::new();

        let honeypot = http
            .get(format!("http://{addr}/admin"))
            .send()
            .await
            .expect("admin probe");
        assert_eq!(honeypot.status(), 403);
        assert_eq!(
            honeypot
                .headers()
                .get("x-isidore-protocol")
                .and_then(|value| value.to_str().ok()),
            Some(PROTOCOL_VERSION)
        );
        assert_eq!(
            honeypot
                .headers()
                .get("x-content-type-options")
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            honeypot
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        let body: Value = honeypot.json().await.expect("honeypot body");
        assert_eq!(body["error"], "SPY_BOT_BLOCKED");

        let blocked = http
            .get(format!("http://{addr}/v1/health"))
            .send()
            .await
            .expect("blocked health");
        assert_eq!(blocked.status(), 403);

        handle.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn signed_peer_gossip_roundtrips_over_post_and_get() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let workspace = TempDir::new().expect("workspace");
        let store = Arc::new(ModelStore::open(workspace.path()).expect("store"));
        let gossip = Arc::new(PeerGossipTable::open_in_memory().expect("gossip"));
        let state = build_state(
            store,
            &policy,
            TrustedIssuerRegistry::default(),
            Arc::new(SqliteRevocationStore::open_in_memory().expect("revocations")),
            Arc::new(ReceiptLedger::open_in_memory().expect("ledger")),
            Arc::clone(&gossip),
            SentinelConfig::default(),
            None,
        );
        let (addr, handle) = start_node(state).await;
        let base = loopback_url(addr);
        let http = reqwest::Client::new();

        let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("peer keypair");
        let now = unix_now();
        let announcement = sign_peer_announcement(
            "https://peer.example.com/",
            &["models", "gossip"],
            &keypair,
            1,
            3_600,
            "",
            "",
            now,
        )
        .expect("sign announcement");

        let merged = http
            .post(format!("{base}/v1/gossip/peers"))
            .json(&json!({ "peers": [announcement] }))
            .send()
            .await
            .expect("gossip post");
        assert_eq!(merged.status(), 200);
        let merged_body: Value = merged.json().await.expect("merge body");
        assert_eq!(merged_body["merged"], 1);
        assert_eq!(merged_body["total_live_peers"], 1);

        let listed = http
            .get(format!("{base}/v1/gossip/peers"))
            .send()
            .await
            .expect("gossip get");
        assert_eq!(listed.status(), 200);
        let listed_body: Value = listed.json().await.expect("gossip body");
        assert_eq!(listed_body["signed_gossip"], true);
        let peers = listed_body["peers"].as_array().expect("peer array");
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0]["peer_id"].as_str(),
            Some(announcement.peer_id.as_str())
        );
        assert_eq!(peers[0]["endpoint_url"], "https://peer.example.com/");

        let mut forged = announcement.clone();
        let first = forged
            .signature
            .chars()
            .next()
            .expect("non-empty signature");
        let replacement = if first == 'A' { "B" } else { "A" };
        forged
            .signature
            .replace_range(0..first.len_utf8(), replacement);
        let rejected = http
            .post(format!("{base}/v1/gossip/peers"))
            .json(&json!({ "peers": [forged] }))
            .send()
            .await
            .expect("forged gossip post");
        assert_eq!(rejected.status(), 200);
        let rejected_body: Value = rejected.json().await.expect("forged body");
        assert_eq!(rejected_body["merged"], 0);

        let oversized: Vec<Value> = (0..=MAX_GOSSIP_BATCH).map(|_| json!({})).collect();
        let too_many = http
            .post(format!("{base}/v1/gossip/peers"))
            .json(&json!({ "peers": oversized }))
            .send()
            .await
            .expect("oversized gossip post");
        assert_eq!(too_many.status(), 400);
        let too_many_body: Value = too_many.json().await.expect("oversized body");
        assert_eq!(too_many_body["error"], "INVALID_GOSSIP_BATCH");

        handle.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn capabilities_report_post_quantum_algorithms_and_kx_groups() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let workspace = TempDir::new().expect("workspace");
        let store = Arc::new(ModelStore::open(workspace.path()).expect("store"));
        let (addr, handle) = start_node(default_state(store, &policy)).await;

        let client = SwarmClient::new(None, true).expect("client");
        let capabilities = client
            .capabilities(&loopback_url(addr))
            .await
            .expect("capabilities");
        assert_eq!(capabilities["post_quantum_native"], true);
        assert_eq!(capabilities["zero_pii_logging"], true);
        assert_eq!(capabilities["tls_enabled"], false);
        let hashes = capabilities["hash_algorithms"]
            .as_array()
            .expect("hash algorithms");
        assert!(hashes.iter().any(|alg| alg == FAST_HASH_ALG));
        let signatures = capabilities["signature_algorithms"]
            .as_array()
            .expect("signature algorithms");
        assert!(signatures.iter().any(|alg| alg == HYBRID_PQ_SIG_ALG));
        let kx_groups = capabilities["pq_tls_kx_groups"]
            .as_array()
            .expect("kx groups");
        assert!(kx_groups
            .iter()
            .any(|group| group.as_str().is_some_and(|name| name.contains("MLKEM"))));
        assert!(!capabilities["kem_algorithms"]
            .as_array()
            .expect("kem algorithms")
            .is_empty());

        handle.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn pinned_manifest_fetch_rejects_trojan_peer() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let workspace = TempDir::new().expect("workspace");
        let signer = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");

        let honest_store =
            Arc::new(ModelStore::open(workspace.path().join("honest")).expect("honest store"));
        let honest_path = workspace.path().join("honest-7b.gguf");
        std::fs::write(&honest_path, sample_gguf(4_000)).expect("write honest source");
        let honest_manifest = honest_store
            .pack_model(
                &honest_path,
                metadata("community/honest-7b", 8.0),
                Some(&policy),
                Some(&signer),
                &pack_options(),
            )
            .expect("pack honest model");

        let trojan_store =
            Arc::new(ModelStore::open(workspace.path().join("trojan")).expect("trojan store"));
        let trojan_path = workspace.path().join("trojan-7b.gguf");
        std::fs::write(&trojan_path, sample_gguf(5_000)).expect("write trojan source");
        let trojan_manifest = trojan_store
            .pack_model(
                &trojan_path,
                metadata("evil/trojan-7b", 8.0),
                Some(&policy),
                Some(&signer),
                &pack_options(),
            )
            .expect("pack trojan model");

        let trojan_body = serde_json::to_value(&trojan_manifest).expect("trojan JSON");
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind trojan peer");
        let trojan_addr = listener.local_addr().expect("trojan addr");
        let app = Router::new().route(
            "/v1/manifests/{*model_ref}",
            get(move || {
                let body = trojan_body.clone();
                async move { Json(body) }
            }),
        );
        let trojan_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client_store = ModelStore::open(workspace.path().join("client")).expect("client store");
        let client = SwarmClient::new(None, true).expect("client");
        let trojan_url = loopback_url(trojan_addr);

        let pinned = client
            .fetch_manifest(
                &honest_manifest.merkle_root,
                std::slice::from_ref(&trojan_url),
                None,
            )
            .await;
        assert!(pinned.is_err(), "pinned digest accepted a trojan manifest");
        assert!(
            pinned.unwrap_err().to_string().contains("pinned"),
            "expected a pin mismatch rejection"
        );

        let by_id = client
            .fetch_manifest(
                "community/honest-7b",
                std::slice::from_ref(&trojan_url),
                None,
            )
            .await;
        assert!(by_id.is_err(), "model id accepted a trojan manifest");

        assert!(client_store
            .get_manifest(&trojan_manifest.merkle_root)
            .is_err());
        assert!(client_store
            .get_manifest(&honest_manifest.merkle_root)
            .is_err());

        trojan_handle.abort();
    }

    #[tokio::test]
    async fn pq_tls_swarm_serves_capabilities_over_tls13() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let workspace = TempDir::new().expect("workspace");
        let store = Arc::new(ModelStore::open(workspace.path()).expect("store"));
        let (tls_config, cert_pem) =
            build_pq_tls_server_config_self_signed(vec!["localhost".to_owned()])
                .expect("self-signed PQ TLS config");
        let server = SwarmServer::bind_tls(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            default_state(store, &policy),
            tls_config,
        )
        .await
        .expect("bind TLS swarm");
        let (addr, handle) = server.start().expect("start TLS swarm");

        let client =
            SwarmClient::with_extra_root_pem(None, true, cert_pem.as_bytes()).expect("TLS client");
        let capabilities = client
            .capabilities(&format!("https://localhost:{}/", addr.port()))
            .await
            .expect("TLS capabilities");
        assert_eq!(capabilities["tls_enabled"], true);
        assert_eq!(capabilities["post_quantum_native"], true);
        let kx_groups = capabilities["pq_tls_kx_groups"]
            .as_array()
            .expect("kx groups");
        assert!(kx_groups
            .iter()
            .any(|group| group.as_str().is_some_and(|name| name.contains("MLKEM"))));

        handle.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn manifest_reference_traversal_is_rejected_before_any_request() {
        let workspace = TempDir::new().expect("workspace");
        let store = ModelStore::open(workspace.path()).expect("store");
        let client = SwarmClient::new(None, true).expect("client");
        let peers = vec!["http://127.0.0.1:9".to_string()];
        for reference in ["..", "../secrets", "a/../../b", "model?x=1", "%2e%2e%2f"] {
            let error = client
                .fetch_manifest(reference, &peers, None)
                .await
                .expect_err("hostile manifest reference must be rejected");
            assert!(
                matches!(error, SwarmError::Security(_)),
                "reference '{reference}' did not fail closed: {error}"
            );
        }
        assert!(store.list_manifests().expect("manifests").is_empty());
    }

    #[test]
    fn manifest_unsafe_files_flags_blocked_extensions_even_when_format_safe() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let manifest = ModelManifest {
            schema_version: "1.0".to_string(),
            metadata: metadata("community/weights-7b", 8.0),
            chunk_size: 1024,
            merkle_root: "a".repeat(64),
            files: vec![FileEntry {
                path: "weights.pkl".to_string(),
                size: 4,
                sha256: "b".repeat(64),
                chunks: vec![ChunkRef {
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
        assert!(
            manifest.unsafe_files().is_empty(),
            "the peer marked the file format_safe"
        );
        let flagged = manifest_unsafe_files(&manifest, &policy);
        assert_eq!(flagged, vec!["weights.pkl".to_string()]);
    }

    #[tokio::test]
    async fn rejected_pull_never_persists_peer_manifest() {
        let policy = load_builtin_policy("trace-act-hr11301").expect("policy");
        let workspace = TempDir::new().expect("workspace");
        let source = workspace.path().join("unsafe");
        std::fs::create_dir_all(&source).expect("create unsafe source");
        std::fs::write(source.join("weights.pkl"), b"not-a-real-pickle").expect("write weights");

        let packer = ModelStore::open(workspace.path().join("packer")).expect("packer store");
        let manifest = packer
            .pack_model(
                &source,
                metadata("community/unsafe-7b", 8.0),
                None,
                Some(&KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("publisher key")),
                &PackOptions {
                    chunk_size: 2048,
                    hash_alg: FAST_HASH_ALG.to_string(),
                    allow_unsafe_formats: true,
                },
            )
            .expect("pack unsafe model");
        assert!(!manifest.unsafe_files().is_empty());

        let (peer_url, peer_handle) = spawn_manifest_peer(&manifest).await;
        let client_store = ModelStore::open(workspace.path().join("client")).expect("client store");
        let client = SwarmClient::new(None, true).expect("client");
        let result = client
            .pull_model(
                &manifest.merkle_root,
                &[peer_url],
                &client_store,
                &policy,
                None,
                None,
                None,
                2,
            )
            .await;
        assert!(
            matches!(result, Err(SwarmError::ComplianceDenied(_))),
            "unsafe pull must be denied: {result:?}"
        );
        assert!(
            client_store.get_manifest(&manifest.merkle_root).is_err(),
            "a rejected peer manifest must never be saved"
        );
        assert!(
            client_store.list_manifests().expect("manifests").is_empty(),
            "manifests.sqlite3 must stay empty after a rejected pull"
        );
        peer_handle.abort();
    }

    #[test]
    fn transient_accept_errors_are_retried_not_fatal() {
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::WouldBlock,
        ] {
            assert!(
                is_transient_accept_error(&std::io::Error::from(kind)),
                "{kind:?} must be treated as transient"
            );
        }
        assert!(is_transient_accept_error(
            &std::io::Error::from_raw_os_error(24)
        ));
        assert!(is_transient_accept_error(
            &std::io::Error::from_raw_os_error(23)
        ));
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(is_transient_accept_error(
            &std::io::Error::from_raw_os_error(105)
        ));
        assert!(!is_transient_accept_error(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
    }

    async fn spawn_manifest_peer(
        manifest: &ModelManifest,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let body = serde_json::to_value(manifest).expect("manifest JSON");
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind manifest peer");
        let addr = listener.local_addr().expect("manifest peer addr");
        let app = Router::new().route(
            "/v1/manifests/{*model_ref}",
            get(move || {
                let body = body.clone();
                async move { Json(body) }
            }),
        );
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (loopback_url(addr), handle)
    }
}
