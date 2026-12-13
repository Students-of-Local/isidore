#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Static memory-safe `isid` CLI binary for Isidore v3.
//!
//! Wires together all seven workspace crates: post-quantum cryptography
//! (`Ed25519`, NIST FIPS 204 `ML-DSA-65`, hybrid `ed25519+ml-dsa-65`, X-Wing
//! `X25519 + ML-KEM-768`, and BLAKE3), deep artifact malware scanning,
//! multi-jurisdiction policy lattice composition, content-addressed model
//! storage, axum/hyper swarm serving and multi-peer pull, HTTP 402 crypto-paid
//! E2EE inference, and the OpenAI-compatible local privacy gateway.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use isidore_crypto::hash::{
    blake3_hex, compute_merkle_root, generate_merkle_proof, supported_hash_algorithms,
    verify_merkle_proof, FAST_HASH_ALG,
};
use isidore_crypto::kem::{
    open_json, seal_json, supported_kem_algorithms, verify_kem_advertisement, HybridKemKeyPair,
    SignedKemAdvertisement,
};
use isidore_crypto::sign::{
    sign_payload, supported_signature_algorithms, verify_bytes, verify_payload, KeyPair,
    DEFAULT_SIG_ALG, HYBRID_PQ_SIG_ALG,
};
use isidore_crypto::{DONATION_EVM_ADDRESS, PROTOCOL_VERSION, SUPPORTED_SCHEMA_MAJOR};
use isidore_net::gossip::{verify_peer_announcement, PeerGossipTable, SignedPeerAnnouncement};
use isidore_net::sentinel::{BoundedSentinel, SentinelConfig};
use isidore_net::transport::pq_tls_key_exchange_names;
use isidore_payments::evm_rpc::{EvmJsonRpcVerifier, EvmVerifierConfig};
use isidore_payments::invoice::{
    create_onchain_tx_proof, create_signed_voucher_proof, verify_invoice_signature,
    CryptoPaymentProof, InferenceInvoice, PricingSchedule, SignedVoucherVerifier,
    SpentPaymentStore,
};
use isidore_policy::attestation::{
    open_sqlite as open_revocation_store, ComplianceAttestationToken, TrustedIssuerRegistry,
};
use isidore_policy::ledger::ReceiptLedger;
use isidore_policy::rulepack::{
    compose_policies, list_builtin_policies, load_builtin_policy, load_policy_from_path_or_builtin,
    verify_policy_signature, ModelMetadata, PolicyRulepack, DEFAULT_POLICY_NAME,
};
use isidore_scanner::scan_artifact_deep;
use isidore_server::gateway::{GatewayConfig, GatewayState, OpenAIGatewayServer};
use isidore_server::inference::{
    EchoBackend, InferenceBackend, InferenceClient, InferenceError, InferenceRequest,
    InferenceServer, InferenceState, OpenAICompatibleBackend, PaymentVerifierBackend,
};
use isidore_server::swarm::{SwarmClient, SwarmServer, SwarmState};
use isidore_store::blobs::{ModelStore, PackOptions};
use isidore_store::manifest::ModelManifest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Parser)]
#[command(
    name = "isid",
    version,
    about = "Isidore v3: post-quantum P2P AI artifact verification, policy lattice, and E2EE paid inference"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KeyKind {
    Identity,
    Kem,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendKind {
    Echo,
    Openai,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ConformanceKind {
    Manifest,
    Policy,
    Attestation,
    KemAd,
    Invoice,
    PaymentProof,
    PeerAnnouncement,
}

impl ConformanceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Policy => "policy",
            Self::Attestation => "attestation",
            Self::KemAd => "kem-ad",
            Self::Invoice => "invoice",
            Self::PaymentProof => "payment-proof",
            Self::PeerAnnouncement => "peer-announcement",
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print supported post-quantum crypto, TLS key-exchange, and security capabilities as JSON.
    Capabilities,

    /// Generate an identity signing keypair or an X-Wing hybrid post-quantum KEM keypair.
    Keygen {
        /// Key type to generate: `identity` (signing) or `kem` (X-Wing encryption).
        #[arg(long, value_enum)]
        kind: KeyKind,

        /// Signature algorithm for identity keys (`ed25519`, `ml-dsa-65`, `ed25519+ml-dsa-65`).
        #[arg(long, default_value = HYBRID_PQ_SIG_ALG)]
        sig_alg: String,

        /// Optional file path to save the generated key JSON (mode 0600 on Unix).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Run deep structural malware, polyglot, SSTI, and container scanning on a file.
    Scan {
        /// Path to the model artifact file to scan.
        path: PathBuf,
    },

    /// Deep-scan, chunk, Merkle-index, and optionally sign a model into the local store.
    Publish {
        /// Path to a single model file or directory to pack.
        source: PathBuf,

        /// Model identifier (`name` or `owner/name`).
        #[arg(long = "id")]
        model_id: String,

        /// Two-letter ISO origin country code (e.g. `US`).
        #[arg(long)]
        origin: String,

        /// Model parameter count in billions (e.g. `8.0`).
        #[arg(long)]
        params: Option<f64>,

        /// Training compute exponent log10(FLOPs) (e.g. `23.5`).
        #[arg(long)]
        flops_exp: Option<f64>,

        /// Model version string.
        #[arg(long, default_value = "1.0.0")]
        version: String,

        /// Model license identifier.
        #[arg(long, default_value = "MIT")]
        license: String,

        /// Hash algorithm for chunk digests and Merkle tree (`blake3`, `sha256`, `sha512`).
        #[arg(long, default_value = FAST_HASH_ALG)]
        hash_alg: String,

        /// Optional path to an identity key JSON file (from `isid keygen --kind identity`).
        #[arg(long)]
        key: Option<PathBuf>,

        /// Optional policy name or file path to enforce during packing.
        #[arg(long)]
        policy: Option<String>,

        /// Local store data directory (defaults to `~/.isidore`).
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Verify a manifest JSON file or stored model reference (and optionally all local chunks).
    VerifyManifest {
        /// Path to a manifest JSON file, a Merkle root, or a stored model ID.
        manifest_or_ref: String,

        /// Local store data directory (defaults to `~/.isidore`).
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Also verify every chunk blob in the local store against its declared digest and size.
        #[arg(long)]
        check_chunks: bool,
    },

    /// Compose one or more compliance policies using strictest-wins lattice rules.
    PolicyCompose {
        /// Built-in policy names (`trace-act-hr11301`, `eu-ai-act-gpai`, `open-local-only`,
        /// `strict-zero-trust`) or paths to policy JSON files.
        #[arg(required = true, num_args = 1..)]
        policies: Vec<String>,
    },

    /// Run a live content-addressed P2P swarm node over HTTP/2.
    Serve {
        /// Bind address.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Bind port.
        #[arg(long, default_value_t = 7744)]
        port: u16,

        /// Active compliance policy name(s) or JSON file path(s). Repeatable for composition.
        #[arg(long = "policy")]
        policies: Vec<String>,

        /// Local store data directory (defaults to `~/.isidore`).
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Pull a verified model from one or more P2P swarm peers and assemble it atomically.
    Pull {
        /// Model ID or exact Merkle root to pull.
        #[arg(value_name = "REF")]
        model_ref: String,

        /// Seed peer URL(s) (repeatable for multi-peer striping and failover).
        #[arg(long = "peer", required = true)]
        peers: Vec<String>,

        /// Optional SOCKS5 / SOCKS5h proxy URL (e.g. `socks5h://127.0.0.1:9050`).
        #[arg(long)]
        proxy: Option<String>,

        /// Optional output directory for assembled model files.
        #[arg(long)]
        out: Option<PathBuf>,

        /// Allow private/loopback peers (still blocks cloud metadata and link-local endpoints).
        #[arg(long)]
        allow_private: bool,

        /// Active local compliance policy name or path.
        #[arg(long, default_value = DEFAULT_POLICY_NAME)]
        policy: String,

        /// Local store data directory (defaults to `~/.isidore`).
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Concurrent chunk fetch width.
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
    },

    /// Run an X-Wing post-quantum E2EE, HTTP 402 crypto-paid peer inference provider node.
    Provide {
        /// Bind address.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Bind port.
        #[arg(long, default_value_t = 7755)]
        port: u16,

        /// Local inference backend (`echo` or `openai`).
        #[arg(long, value_enum, default_value_t = BackendKind::Echo)]
        backend: BackendKind,

        /// Upstream OpenAI-compatible server base URL (used with `--backend openai`).
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        upstream_url: String,

        /// Optional API key for the upstream OpenAI-compatible server (falls back to ISIDORE_UPSTREAM_API_KEY).
        #[arg(long, default_value = "")]
        upstream_api_key: String,

        /// Require Hybrid PQ X-Wing E2EE on every incoming completion request.
        #[arg(long)]
        require_e2ee: bool,

        /// EVM address (`0x...`) to receive HTTP 402 payments. Enables paid mode when price > 0.
        #[arg(long)]
        payout_address: Option<String>,

        /// Settlement asset (`USDC` or `ETH`).
        #[arg(long, default_value = "USDC")]
        asset: String,

        /// EVM chain ID (e.g. `8453` for Base, `1` for Ethereum).
        #[arg(long, default_value_t = 8453)]
        chain_id: u64,

        /// Price per 1,000 requested tokens in atomic units (e.g. `50000` for 0.05 USDC).
        #[arg(long, default_value_t = 0)]
        price_per_1k: u128,

        /// EVM JSON-RPC endpoint URL for on-chain payment verification (omit for signed vouchers).
        #[arg(long)]
        rpc_url: Option<String>,

        /// Base64 identity public key of a payer trusted to settle with signed vouchers (repeatable).
        #[arg(long = "trusted-payer-pubkey")]
        trusted_payer_pubkeys: Vec<String>,

        /// DANGER: accept signed vouchers from any cryptographically valid payer key.
        #[arg(long)]
        insecure_allow_any_voucher_key: bool,

        /// Active compliance policy name or path.
        #[arg(long, default_value = DEFAULT_POLICY_NAME)]
        policy: String,

        /// Optional provider identity key JSON path (generated fresh if omitted).
        #[arg(long)]
        key: Option<PathBuf>,

        /// Local store data directory containing packed manifests (defaults to `~/.isidore`).
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Request a signed HTTP 402 price quote from a peer inference provider.
    Quote {
        /// Model ID to quote.
        model_id: String,

        /// Inference provider base URL.
        #[arg(long)]
        provider: String,

        /// Maximum completion tokens to quote.
        #[arg(long, default_value_t = 256)]
        max_tokens: u32,

        /// Optional SOCKS5 / SOCKS5h proxy URL.
        #[arg(long)]
        proxy: Option<String>,

        /// Allow private/loopback provider addresses.
        #[arg(long)]
        allow_private: bool,
    },

    /// Execute a peer inference request (optionally with X-Wing PQ E2EE and payment).
    Infer {
        /// Model ID to run.
        model_id: String,

        /// Inference provider base URL.
        #[arg(long)]
        provider: String,

        /// Prompt text to send.
        #[arg(long)]
        prompt: String,

        /// Encrypt request and response end-to-end using Hybrid PQ X-Wing KEM.
        #[arg(long)]
        encrypt: bool,

        /// Pinned base64 provider identity public key for MITM-proof E2EE verification.
        #[arg(long)]
        provider_pubkey: Option<String>,

        /// Optional SOCKS5 / SOCKS5h proxy URL.
        #[arg(long)]
        proxy: Option<String>,

        /// Allow private/loopback provider addresses.
        #[arg(long)]
        allow_private: bool,

        /// Maximum completion tokens.
        #[arg(long, default_value_t = 256)]
        max_tokens: u32,

        /// Sampling temperature (`0.0` to `2.0`).
        #[arg(long, default_value_t = 0.2)]
        temperature: f32,

        /// Optional system prompt.
        #[arg(long, default_value = "")]
        system_prompt: String,

        /// Optional identity key JSON path for automatic signed micropayment voucher settlement.
        #[arg(long)]
        voucher_key: Option<PathBuf>,

        /// Optional confirmed on-chain transaction hash (`0x...`) to settle an HTTP 402 invoice.
        #[arg(long)]
        tx_hash: Option<String>,

        /// Maximum invoice amount in atomic units to auto-sign with `--voucher-key`
        /// (default `0` refuses every priced invoice unless a budget is set).
        #[arg(long, default_value_t = 0)]
        max_spend_atomic: u128,

        /// Settlement asset pinned for automatic voucher settlement (e.g. `USDC`).
        #[arg(long)]
        allowed_asset: Option<String>,

        /// Settlement chain id pinned for automatic voucher settlement (e.g. `8453`).
        #[arg(long)]
        allowed_chain_id: Option<u64>,

        /// Explicitly allow remote X-Wing E2EE without a pinned `--provider-pubkey`.
        #[arg(long)]
        allow_unpinned_remote_e2ee: bool,
    },

    /// Run an OpenAI-compatible local privacy gateway (`OPENAI_BASE_URL=http://127.0.0.1:8787/v1`).
    Gateway {
        /// Bind address.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Bind port.
        #[arg(long, default_value_t = 8787)]
        port: u16,

        /// Optional remote peer inference provider URL (omit for verified local store execution).
        #[arg(long)]
        provider: Option<String>,

        /// Pinned base64 provider identity public key for MITM-proof remote E2EE.
        #[arg(long)]
        provider_pubkey: Option<String>,

        /// Enable Hybrid PQ X-Wing E2EE for remote provider calls (enabled by default).
        #[arg(long, conflicts_with = "no_encrypt")]
        encrypt: bool,

        /// Disable remote E2EE (plaintext remote transport).
        #[arg(long)]
        no_encrypt: bool,

        /// Optional SOCKS5 / SOCKS5h proxy URL for remote provider calls.
        #[arg(long)]
        proxy: Option<String>,

        /// Allow private/loopback remote provider URLs.
        #[arg(long)]
        allow_private: bool,

        /// Active compliance policy name or path.
        #[arg(long, default_value = DEFAULT_POLICY_NAME)]
        policy: String,

        /// Optional identity key JSON path for automatic HTTP 402 voucher settlement.
        #[arg(long)]
        voucher_key: Option<PathBuf>,

        /// Maximum invoice amount in atomic units to auto-sign with `--voucher-key`
        /// (default `0` refuses every priced invoice unless a budget is set).
        #[arg(long, default_value_t = 0)]
        max_spend_atomic: u128,

        /// Settlement asset pinned for automatic voucher settlement (e.g. `USDC`).
        #[arg(long)]
        allowed_asset: Option<String>,

        /// Settlement chain id pinned for automatic voucher settlement (e.g. `8453`).
        #[arg(long)]
        allowed_chain_id: Option<u64>,

        /// Lifetime cumulative auto-signed spend cap in atomic units
        /// (default `0` reuses `--max-spend-atomic` as the cumulative cap).
        #[arg(long, default_value_t = 0)]
        max_total_spend_atomic: u128,

        /// Optional bearer token required on every gateway completion request.
        #[arg(long)]
        auth_token: Option<String>,

        /// Explicitly allow remote X-Wing E2EE without a pinned `--provider-pubkey`.
        #[arg(long)]
        allow_unpinned_remote_e2ee: bool,

        /// Local store data directory (defaults to `~/.isidore`).
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Run the built-in Isidore Open Standard v1.0 live self-check, or validate
    /// an external JSON wire object against the reference parsers.
    Conformance {
        /// Path to an external JSON wire object to validate.
        #[arg(long, value_name = "PATH")]
        verify_file: Option<PathBuf>,

        /// Wire object kind to validate (required with `--verify-file`).
        #[arg(long, value_enum)]
        kind: Option<ConformanceKind>,

        /// Pinned base64 public key for signed wire objects.
        #[arg(long)]
        pubkey: Option<String>,

        /// Unix timestamp override for deterministic verification (defaults to now).
        #[arg(long)]
        now: Option<i64>,
    },

    /// Print voluntary EVM donation details for legal and open-source maintenance of Isidore.
    Donate,
}

#[derive(Debug, Serialize, Deserialize)]
struct IdentityKeyFile {
    kind: String,
    sig_alg: String,
    public_key_b64: String,
    private_key_b64: String,
    fingerprint: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct KemKeyFile {
    kind: String,
    kem_alg: String,
    public_key_b64: String,
    private_key_b64: String,
    fingerprint: String,
}

fn default_data_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".isidore");
    }
    PathBuf::from(".isidore")
}

fn resolve_data_dir(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(default_data_dir)
}

fn parse_socket_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let ip: IpAddr = host
        .trim()
        .parse()
        .map_err(|e| format!("invalid bind host IP '{host}': {e}"))?;
    Ok(SocketAddr::new(ip, port))
}

/// Best-effort zeroing buffer for private key material.
///
/// Mirrors `zeroize::Zeroizing` without adding a dependency: the bytes are
/// overwritten on drop and a compiler fence keeps the write from being elided.
struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// Open a brand-new, mode-0600 temporary file, failing if the path exists.
fn open_exclusive_secret(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn write_secret_json(path: &Path, content: &str) -> Result<(), String> {
    use std::io::Write as _;

    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("cannot create parent directory '{}': {e}", parent.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create parent directory '{}': {e}", parent.display()))?;
    }

    let secret = ZeroizingBytes(content.as_bytes().to_vec());
    let stem = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("secret");
    let mut temp_path: Option<PathBuf> = None;
    let mut file: Option<fs::File> = None;
    for attempt in 0..8u32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let candidate = parent.join(format!(
            ".{stem}.{}.{nanos}.{attempt}.tmp",
            std::process::id()
        ));
        match open_exclusive_secret(&candidate) {
            Ok(opened) => {
                temp_path = Some(candidate);
                file = Some(opened);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot create key temp file in '{}': {error}",
                    parent.display()
                ))
            }
        }
    }
    let (Some(temp_path), Some(mut file)) = (temp_path, file) else {
        return Err(format!(
            "cannot create a unique key temp file in '{}'",
            parent.display()
        ));
    };

    let write_result = file.write_all(&secret.0).and_then(|()| file.sync_data());
    if let Err(error) = write_result {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "cannot write key file '{}': {error}",
            path.display()
        ));
    }
    drop(file);
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "cannot atomically replace key file '{}': {error}",
            path.display()
        ));
    }
    Ok(())
}

fn load_identity_key(path: &Path) -> Result<KeyPair, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("cannot read identity key file '{}': {e}", path.display()))?;
    let parsed: IdentityKeyFile = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid identity key JSON in '{}': {e}", path.display()))?;
    Ok(KeyPair::from_parts(
        parsed.private_key_b64,
        parsed.public_key_b64,
        parsed.sig_alg,
    ))
}

fn load_and_compose_policies(specs: &[String]) -> Result<PolicyRulepack, String> {
    if specs.is_empty() {
        return load_policy_from_path_or_builtin(DEFAULT_POLICY_NAME).map_err(|e| e.to_string());
    }
    let mut loaded = Vec::with_capacity(specs.len());
    for spec in specs {
        let pol = load_policy_from_path_or_builtin(spec).map_err(|e| e.to_string())?;
        loaded.push(pol);
    }
    compose_policies(&loaded).map_err(|e| e.to_string())
}

fn print_json(value: &Value) -> Result<(), String> {
    let rendered = serde_json::to_string_pretty(value)
        .map_err(|e| format!("JSON serialization error: {e}"))?;
    println!("{rendered}");
    Ok(())
}

fn cmd_capabilities() -> Result<(), String> {
    let out = json!({
        "implementation": "rust-isidore-v3",
        "version": env!("CARGO_PKG_VERSION"),
        "protocol_versions": [PROTOCOL_VERSION],
        "schema_major": SUPPORTED_SCHEMA_MAJOR,
        "hash_algorithms": supported_hash_algorithms(),
        "signature_algorithms": supported_signature_algorithms(),
        "kem_algorithms": supported_kem_algorithms(),
        "pq_tls_kx_groups": pq_tls_key_exchange_names(),
        "builtin_policies": list_builtin_policies(),
        "post_quantum_native": true,
        "post_quantum_kem_native": true,
        "memory_safe_forbid_unsafe": true,
        "zero_pii_logging": true,
    });
    print_json(&out)
}

fn cmd_keygen(kind: KeyKind, sig_alg: &str, out: Option<&Path>) -> Result<(), String> {
    match kind {
        KeyKind::Identity => {
            let kp = KeyPair::generate(sig_alg).map_err(|e| e.to_string())?;
            let fingerprint = kp.fingerprint().map_err(|e| e.to_string())?;
            let record = IdentityKeyFile {
                kind: "identity".to_string(),
                sig_alg: kp.sig_alg.clone(),
                public_key_b64: kp.public_key_b64.clone(),
                private_key_b64: kp.private_key_b64().to_string(),
                fingerprint: fingerprint.clone(),
            };
            let full_json = serde_json::to_string_pretty(&record)
                .map_err(|e| format!("JSON serialization error: {e}"))?;
            if let Some(dest) = out {
                write_secret_json(dest, &full_json)?;
                print_json(&json!({
                    "kind": "identity",
                    "sig_alg": record.sig_alg,
                    "public_key_b64": record.public_key_b64,
                    "fingerprint": fingerprint,
                    "saved_to": dest.display().to_string(),
                }))
            } else {
                println!("{full_json}");
                Ok(())
            }
        }
        KeyKind::Kem => {
            let kem = HybridKemKeyPair::generate().map_err(|e| e.to_string())?;
            let fingerprint = kem.fingerprint().map_err(|e| e.to_string())?;
            let record = KemKeyFile {
                kind: "kem".to_string(),
                kem_alg: kem.kem_alg.clone(),
                public_key_b64: kem.public_key_b64.clone(),
                private_key_b64: kem.private_key_b64(),
                fingerprint: fingerprint.clone(),
            };
            let full_json = serde_json::to_string_pretty(&record)
                .map_err(|e| format!("JSON serialization error: {e}"))?;
            if let Some(dest) = out {
                write_secret_json(dest, &full_json)?;
                print_json(&json!({
                    "kind": "kem",
                    "kem_alg": record.kem_alg,
                    "public_key_b64": record.public_key_b64,
                    "fingerprint": fingerprint,
                    "saved_to": dest.display().to_string(),
                }))
            } else {
                println!("{full_json}");
                Ok(())
            }
        }
    }
}

fn cmd_scan(path: &Path) -> Result<bool, String> {
    let report = scan_artifact_deep(path);
    let value =
        serde_json::to_value(&report).map_err(|e| format!("JSON serialization error: {e}"))?;
    print_json(&value)?;
    Ok(report.safe)
}

#[allow(clippy::too_many_arguments)]
fn cmd_publish(
    source: &Path,
    model_id: String,
    origin: String,
    params: Option<f64>,
    flops_exp: Option<f64>,
    version: String,
    license: String,
    hash_alg: String,
    key_path: Option<&Path>,
    policy_spec: Option<&str>,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let store = ModelStore::open(resolve_data_dir(data_dir)).map_err(|e| e.to_string())?;
    let policy = match policy_spec {
        Some(spec) => Some(load_policy_from_path_or_builtin(spec).map_err(|e| e.to_string())?),
        None => None,
    };
    let signing_key = match key_path {
        Some(path) => Some(load_identity_key(path)?),
        None => None,
    };
    let metadata = ModelMetadata {
        model_id,
        version,
        license,
        origin_country: origin,
        parameters_billions: params,
        training_flops_exponent: flops_exp,
        categories: Vec::new(),
        description: String::new(),
        publisher_fingerprint: String::new(),
    };
    let opts = PackOptions {
        hash_alg,
        ..PackOptions::default()
    };
    let manifest = store
        .pack_model(
            source,
            metadata,
            policy.as_ref(),
            signing_key.as_ref(),
            &opts,
        )
        .map_err(|e| e.to_string())?;
    let value =
        serde_json::to_value(&manifest).map_err(|e| format!("JSON serialization error: {e}"))?;
    print_json(&value)
}

fn cmd_verify_manifest(
    manifest_or_ref: &str,
    data_dir: Option<PathBuf>,
    check_chunks: bool,
) -> Result<bool, String> {
    let candidate_path = Path::new(manifest_or_ref);
    let is_file = candidate_path.is_file();
    let data_dir_supplied = data_dir.is_some();
    let root = resolve_data_dir(data_dir);
    let revocation_path = root.join("state").join("revocations.sqlite3");
    let store = if is_file && !check_chunks {
        None
    } else {
        Some(ModelStore::open(&root).map_err(|e| e.to_string())?)
    };
    let manifest: ModelManifest = if is_file {
        let raw = fs::read_to_string(candidate_path)
            .map_err(|e| format!("cannot read manifest file '{manifest_or_ref}': {e}"))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid manifest JSON in '{manifest_or_ref}': {e}"))?
    } else {
        store
            .as_ref()
            .ok_or_else(|| {
                "internal error: store was not opened for a stored reference".to_string()
            })?
            .get_manifest(manifest_or_ref)
            .map_err(|e| e.to_string())?
    };

    // Publisher revocations must be enforced even for a bare local JSON file:
    // open the durable store when the operator supplied a data directory or a
    // revocation database already exists there.
    let revocations = if data_dir_supplied || revocation_path.is_file() {
        let revocation_store =
            open_revocation_store(&revocation_path).map_err(|e| e.to_string())?;
        Some(revocation_store.snapshot().map_err(|e| e.to_string())?)
    } else {
        None
    };
    let verification = match (check_chunks, store.as_ref()) {
        (true, Some(store)) => store.verify_manifest(&manifest, true, revocations.as_ref()),
        _ => manifest.verify_structure_and_signature(revocations.as_ref()),
    };
    let (valid, errors) = match verification {
        Ok(()) => (true, Vec::new()),
        Err(errs) => (false, errs),
    };
    let out = json!({
        "model_id": manifest.metadata.model_id,
        "merkle_root": manifest.merkle_root,
        "hash_alg": manifest.hash_alg,
        "sig_alg": manifest.sig_alg,
        "chunks_checked": check_chunks,
        "valid": valid,
        "errors": errors,
    });
    print_json(&out)?;
    Ok(valid)
}

fn cmd_policy_compose(policies: &[String]) -> Result<(), String> {
    let composed = load_and_compose_policies(policies)?;
    let value =
        serde_json::to_value(&composed).map_err(|e| format!("JSON serialization error: {e}"))?;
    print_json(&value)
}

const MAX_CONFORMANCE_VERIFY_BYTES: u64 = 16 * 1024 * 1024;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let triple = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        encoded.push(BASE64_ALPHABET[((triple >> 18) & 63) as usize] as char);
        encoded.push(BASE64_ALPHABET[((triple >> 12) & 63) as usize] as char);
        encoded.push(if chunk.len() > 1 {
            BASE64_ALPHABET[((triple >> 6) & 63) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            BASE64_ALPHABET[(triple & 63) as usize] as char
        } else {
            '='
        });
    }
    encoded
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.trim().as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err("base64 input is empty or not a multiple of four bytes".to_string());
    }
    let groups = bytes.len() / 4;
    let shifts = [18u32, 12, 6, 0];
    let mut decoded = Vec::with_capacity(groups * 3);
    for (group, chunk) in bytes.chunks(4).enumerate() {
        let mut values = [0u8; 4];
        let mut padding = 0usize;
        for (slot, &byte) in chunk.iter().enumerate() {
            values[slot] = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    padding += 1;
                    0
                }
                _ => return Err(format!("invalid base64 byte in group {group}")),
            };
        }
        let first_padding = chunk.iter().position(|byte| *byte == b'=').unwrap_or(4);
        if padding != 4 - first_padding || (padding > 0 && group + 1 != groups) {
            return Err("invalid base64 padding".to_string());
        }
        let triple = values.iter().zip(shifts).fold(0u32, |acc, (value, shift)| {
            acc | (u32::from(*value) << shift)
        });
        decoded.push((triple >> 16) as u8);
        if padding < 2 {
            decoded.push((triple >> 8) as u8);
        }
        if padding < 1 {
            decoded.push(triple as u8);
        }
    }
    Ok(decoded)
}

fn current_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn conformance_small_order() -> Result<(), String> {
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;
    let mut forged_signature = [0u8; 64];
    forged_signature[0] = 1;
    let verified = verify_bytes(
        b"isidore small-order identity probe",
        &base64_encode(&forged_signature),
        &base64_encode(&identity_point),
        DEFAULT_SIG_ALG,
    )
    .map_err(|error| format!("small-order probe failed to run: {error}"))?;
    if verified {
        Err("ed25519 verify_strict accepted a small-order identity forgery".to_string())
    } else {
        Ok(())
    }
}

fn conformance_hybrid_roundtrip() -> Result<(), String> {
    let keypair = KeyPair::generate(HYBRID_PQ_SIG_ALG).map_err(|error| error.to_string())?;
    let payload = json!({
        "probe": "isidore-hybrid-roundtrip",
        "issued_at": 0,
        "nested": [1, 2, 3],
    });
    let signature = sign_payload(&payload, keypair.private_key_b64(), &keypair.sig_alg)
        .map_err(|error| error.to_string())?;
    let verified = verify_payload(
        &payload,
        &signature,
        &keypair.public_key_b64,
        &keypair.sig_alg,
    )
    .map_err(|error| error.to_string())?;
    if verified {
        Ok(())
    } else {
        Err("hybrid ed25519+ml-dsa-65 signature did not verify".to_string())
    }
}

fn conformance_xwing() -> Result<(), String> {
    let keypair = HybridKemKeyPair::generate().map_err(|error| error.to_string())?;
    let public_key = base64_decode(&keypair.public_key_b64)?;
    if public_key.len() != 1216 {
        return Err(format!(
            "X-Wing public key is {} bytes, expected 1216",
            public_key.len()
        ));
    }
    let payload = json!({"probe": "isidore-xwing-roundtrip", "seq": 1});
    let aad = b"isidore conformance aad";
    let envelope =
        seal_json(&payload, &keypair.public_key_b64, aad).map_err(|error| error.to_string())?;
    let opened = open_json(&envelope, &keypair, aad).map_err(|error| error.to_string())?;
    if opened != payload {
        return Err("X-Wing sealed JSON did not round trip".to_string());
    }
    if open_json(&envelope, &keypair, b"wrong aad").is_ok() {
        return Err("X-Wing envelope opened under the wrong AAD".to_string());
    }
    Ok(())
}

fn conformance_merkle() -> Result<(), String> {
    let leaves: Vec<String> = (0..7u8)
        .map(|index| blake3_hex(format!("isidore-leaf-{index}").as_bytes()))
        .collect();
    let root = compute_merkle_root(&leaves, FAST_HASH_ALG).map_err(|error| error.to_string())?;
    let index = 4usize;
    let proof =
        generate_merkle_proof(&leaves, index, FAST_HASH_ALG).map_err(|error| error.to_string())?;
    let verified = verify_merkle_proof(&leaves[index], &proof, &root, FAST_HASH_ALG)
        .map_err(|error| error.to_string())?;
    if verified {
        Ok(())
    } else {
        Err("BLAKE3 Merkle inclusion proof did not verify".to_string())
    }
}

fn conformance_pq_tls() -> Result<(), String> {
    let names = pq_tls_key_exchange_names();
    if names.contains(&"X25519MLKEM768") {
        Ok(())
    } else {
        Err(format!(
            "PQ TLS 1.3 does not advertise X25519MLKEM768; groups: {names:?}"
        ))
    }
}

fn conformance_policy_lattice() -> Result<(), String> {
    let builtins = list_builtin_policies();
    if builtins.len() != 4 {
        return Err(format!(
            "expected 4 built-in policies, found {}",
            builtins.len()
        ));
    }
    for name in builtins {
        load_builtin_policy(name)
            .map_err(|error| format!("built-in policy '{name}' failed to load: {error}"))?;
    }
    let trace = load_builtin_policy("trace-act-hr11301").map_err(|error| error.to_string())?;
    let eu_ai_act = load_builtin_policy("eu-ai-act-gpai").map_err(|error| error.to_string())?;
    let composed = compose_policies(&[trace, eu_ai_act]).map_err(|error| error.to_string())?;
    if !composed.policy_id.starts_with("composed:") {
        return Err(format!(
            "composed policy id '{}' is not a lattice composition",
            composed.policy_id
        ));
    }
    Ok(())
}

fn conformance_checks() -> Vec<Value> {
    let outcomes = [
        (
            "strict_ed25519_small_order_rejection",
            conformance_small_order(),
        ),
        (
            "hybrid_ed25519_mldsa65_roundtrip",
            conformance_hybrid_roundtrip(),
        ),
        ("xwing_ietf_kem_layout_and_roundtrip", conformance_xwing()),
        ("blake3_merkle_proof_roundtrip", conformance_merkle()),
        ("pq_tls13_x25519mlkem768_advertised", conformance_pq_tls()),
        (
            "builtin_policy_lattice_composition",
            conformance_policy_lattice(),
        ),
    ];
    outcomes
        .into_iter()
        .map(|(name, outcome)| match outcome {
            Ok(()) => json!({"name": name, "ok": true}),
            Err(error) => json!({"name": name, "ok": false, "error": error}),
        })
        .collect()
}

fn cmd_conformance_builtin() -> Result<bool, String> {
    let checks = conformance_checks();
    let conformant = checks
        .iter()
        .all(|check| check.get("ok").and_then(Value::as_bool).unwrap_or(false));
    print_json(&json!({
        "standard": "isidore-v1",
        "implementation": "rust-isidore-v3",
        "version": env!("CARGO_PKG_VERSION"),
        "conformant": conformant,
        "checks": checks,
    }))?;
    Ok(conformant)
}

fn read_conformance_document(path: &Path) -> Result<Value, String> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("cannot read wire object '{}': {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "wire object '{}' is not a regular file",
            path.display()
        ));
    }
    if metadata.len() > MAX_CONFORMANCE_VERIFY_BYTES {
        return Err(format!(
            "wire object '{}' is {} bytes, above the {} byte conformance limit",
            path.display(),
            metadata.len(),
            MAX_CONFORMANCE_VERIFY_BYTES
        ));
    }
    let raw = fs::read(path)
        .map_err(|error| format!("cannot read wire object '{}': {error}", path.display()))?;
    if raw.len() as u64 > MAX_CONFORMANCE_VERIFY_BYTES {
        return Err(format!(
            "wire object '{}' grew past the {} byte conformance limit while reading",
            path.display(),
            MAX_CONFORMANCE_VERIFY_BYTES
        ));
    }
    serde_json::from_slice(&raw)
        .map_err(|error| format!("invalid JSON in '{}': {error}", path.display()))
}

fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_evm_tx_hash(value: &str) -> bool {
    value.len() == 66 && value.starts_with("0x") && is_lower_hex(&value[2..])
}

fn is_voucher_id(value: &str) -> bool {
    value.len() == 28 && value.starts_with("vch_") && is_lower_hex(&value[4..])
}

fn validate_payment_proof_structure(proof: &CryptoPaymentProof) -> Vec<String> {
    let mut errors = Vec::new();
    if proof.invoice_id.trim().is_empty() {
        errors.push("payment proof invoice_id is empty".to_string());
    }
    if proof.chain_id == 0 {
        errors.push("payment proof chain_id must be a positive EVM chain id".to_string());
    }
    if !matches!(proof.asset.as_str(), "ETH" | "USDC") {
        errors.push(format!(
            "payment proof asset '{}' is not ETH or USDC",
            proof.asset
        ));
    }
    match proof.method.as_str() {
        "onchain_tx" => {
            if !is_evm_tx_hash(&proof.tx_hash) {
                errors.push(
                    "onchain_tx payment proof requires a 0x-prefixed 32-byte lowercase tx_hash"
                        .to_string(),
                );
            }
            if !proof.voucher_id.is_empty()
                || !proof.payer_public_key.is_empty()
                || !proof.signature.is_empty()
            {
                errors.push("onchain_tx payment proof must not carry voucher fields".to_string());
            }
        }
        "signed_voucher" => {
            if !proof.tx_hash.is_empty() {
                errors.push("signed_voucher payment proof must not carry a tx_hash".to_string());
            }
            if !is_voucher_id(&proof.voucher_id) {
                errors.push("signed_voucher payment proof requires a vch_ identifier".to_string());
            }
            if proof.payer_public_key.trim().is_empty() || proof.signature.trim().is_empty() {
                errors.push(
                    "signed_voucher payment proof requires a payer public key and signature"
                        .to_string(),
                );
            }
        }
        other => errors.push(format!("unsupported payment proof method '{other}'")),
    }
    errors
}

fn conformance_verify_document(
    kind: ConformanceKind,
    value: Value,
    pubkey: Option<&str>,
    now: i64,
) -> Result<(), Vec<String>> {
    match kind {
        ConformanceKind::Manifest => {
            let manifest: ModelManifest = serde_json::from_value(value)
                .map_err(|error| vec![format!("malformed manifest JSON: {error}")])?;
            let mut errors = Vec::new();
            if let Some(pin) = pubkey {
                if manifest.publisher_public_key.trim() != pin.trim() {
                    errors.push(
                        "manifest publisher_public_key does not match the pinned --pubkey"
                            .to_string(),
                    );
                }
            }
            match manifest.verify_structure_and_signature(None) {
                Ok(()) => {}
                Err(mut failures) => errors.append(&mut failures),
            }
            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors)
            }
        }
        ConformanceKind::Policy => {
            let _policy: PolicyRulepack = serde_json::from_value(value.clone())
                .map_err(|error| vec![format!("malformed policy JSON: {error}")])?;
            let mut errors = Vec::new();
            let signed = value.get("policy_signature").is_some();
            if signed || pubkey.is_some() {
                let trusted = pubkey.map(|pin| {
                    let mut set = BTreeSet::new();
                    set.insert(pin.trim().to_string());
                    set
                });
                if let Err(error) = verify_policy_signature(&value, trusted.as_ref()) {
                    errors.push(error.to_string());
                }
            }
            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors)
            }
        }
        ConformanceKind::Attestation => {
            let token = ComplianceAttestationToken::from_json_strict(&value)
                .map_err(|error| vec![error.to_string()])?;
            let mut errors = Vec::new();
            if let Some(pin) = pubkey {
                let verified = verify_payload(
                    &token.signable_payload(),
                    &token.signature,
                    pin.trim(),
                    &token.sig_alg,
                )
                .map_err(|error| {
                    vec![format!(
                        "attestation signature check failed to run: {error}"
                    )]
                })?;
                if !verified {
                    errors.push(
                        "attestation signature failed against the pinned --pubkey".to_string(),
                    );
                }
            }
            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors)
            }
        }
        ConformanceKind::KemAd => {
            let advertisement: SignedKemAdvertisement = serde_json::from_value(value)
                .map_err(|error| vec![format!("malformed kem advertisement JSON: {error}")])?;
            verify_kem_advertisement(&advertisement, pubkey.map(str::trim), now)
                .map_err(|error| vec![error.to_string()])
        }
        ConformanceKind::Invoice => {
            let invoice = InferenceInvoice::from_value(value)
                .map_err(|error| vec![format!("malformed invoice JSON: {error}")])?;
            let expected = pubkey
                .map(str::trim)
                .unwrap_or_else(|| invoice.provider_public_key.trim())
                .to_string();
            verify_invoice_signature(&invoice, &expected, Some(now))
                .map_err(|error| vec![error.to_string()])
        }
        ConformanceKind::PaymentProof => {
            let proof = CryptoPaymentProof::from_value(value)
                .map_err(|error| vec![format!("malformed payment proof JSON: {error}")])?;
            let errors = validate_payment_proof_structure(&proof);
            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors)
            }
        }
        ConformanceKind::PeerAnnouncement => {
            let announcement: SignedPeerAnnouncement = serde_json::from_value(value)
                .map_err(|error| vec![format!("malformed peer announcement JSON: {error}")])?;
            verify_peer_announcement(&announcement, now).map_err(|error| vec![error.to_string()])
        }
    }
}

fn cmd_conformance_verify(
    path: &Path,
    kind: ConformanceKind,
    pubkey: Option<&str>,
    now: i64,
) -> Result<bool, String> {
    let outcome = read_conformance_document(path)
        .map_err(|error| vec![error])
        .and_then(|value| conformance_verify_document(kind, value, pubkey, now));
    let errors = outcome.err().unwrap_or_default();
    let valid = errors.is_empty();
    print_json(&json!({
        "kind": kind.as_str(),
        "valid": valid,
        "errors": errors,
    }))?;
    Ok(valid)
}

fn cmd_conformance(
    verify_file: Option<&Path>,
    kind: Option<ConformanceKind>,
    pubkey: Option<&str>,
    now: Option<i64>,
) -> Result<bool, String> {
    let now = now.unwrap_or_else(current_unix);
    match (verify_file, kind) {
        (None, None) => cmd_conformance_builtin(),
        (None, Some(_)) => Err("--kind requires --verify-file <PATH>".to_string()),
        (Some(_), None) => Err("--verify-file requires --kind <KIND>".to_string()),
        (Some(path), Some(kind)) => cmd_conformance_verify(path, kind, pubkey, now),
    }
}

async fn cmd_serve(
    host: &str,
    port: u16,
    policies: &[String],
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let addr = parse_socket_addr(host, port)?;
    let store = Arc::new(ModelStore::open(resolve_data_dir(data_dir)).map_err(|e| e.to_string())?);
    let policy = load_and_compose_policies(policies)?;
    let state_dir = store.state_dir();
    let revocations = Arc::new(
        open_revocation_store(state_dir.join("revocations.sqlite3")).map_err(|e| e.to_string())?,
    );
    let ledger = Arc::new(
        ReceiptLedger::open(state_dir.join("receipts.sqlite3")).map_err(|e| e.to_string())?,
    );
    let sentinel = Arc::new(BoundedSentinel::new(SentinelConfig::default()));
    let gossip = Arc::new(
        PeerGossipTable::open(state_dir.join("gossip.sqlite3")).map_err(|e| e.to_string())?,
    );
    let models_count = store.list_manifests().map_or(0, |m| m.len());
    let policy_id = policy.policy_id.clone();

    let state = Arc::new(SwarmState::new(
        store,
        policy,
        TrustedIssuerRegistry::default(),
        revocations,
        ledger,
        sentinel,
        gossip,
    ));
    let server = SwarmServer::bind(state, addr)
        .await
        .map_err(|e| e.to_string())?;
    let (bound, handle) = server.start().map_err(|e| e.to_string())?;
    print_json(&json!({
        "status": "serving",
        "service": "swarm",
        "url": format!("http://{bound}"),
        "policy_id": policy_id,
        "models_indexed": models_count,
    }))?;

    let _ = tokio::signal::ctrl_c().await;
    handle.shutdown().await.map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_pull(
    model_ref: &str,
    peers: &[String],
    proxy: Option<&str>,
    out: Option<&Path>,
    allow_private: bool,
    policy_spec: &str,
    data_dir: Option<PathBuf>,
    concurrency: usize,
) -> Result<(), String> {
    let store = ModelStore::open(resolve_data_dir(data_dir)).map_err(|e| e.to_string())?;
    let policy = load_policy_from_path_or_builtin(policy_spec).map_err(|e| e.to_string())?;
    let revocation_store = open_revocation_store(store.state_dir().join("revocations.sqlite3"))
        .map_err(|e| e.to_string())?;
    let revocations = revocation_store.snapshot().map_err(|e| e.to_string())?;
    let client = SwarmClient::new(proxy, allow_private).map_err(|e| e.to_string())?;
    let report = client
        .pull_model(
            model_ref,
            peers,
            &store,
            &policy,
            None,
            Some(&revocations),
            out,
            concurrency,
        )
        .await
        .map_err(|e| e.to_string())?;
    print_json(&json!({
        "model_id": report.model_id,
        "merkle_root": report.merkle_root,
        "output_dir": report.output_dir.display().to_string(),
        "total_chunks": report.total_chunks,
        "downloaded_chunks": report.downloaded_chunks,
        "cached_chunks": report.cached_chunks,
        "peers_used": report.peers_used,
        "quarantined_peers": report.quarantined_peers,
        "tier": report.tier,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn cmd_provide(
    host: &str,
    port: u16,
    backend_kind: BackendKind,
    upstream_url: String,
    upstream_api_key: String,
    require_e2ee: bool,
    payout_address: Option<String>,
    asset: String,
    chain_id: u64,
    price_per_1k: u128,
    rpc_url: Option<String>,
    trusted_payer_pubkeys: &[String],
    insecure_allow_any_voucher_key: bool,
    policy_spec: &str,
    key_path: Option<&Path>,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let payment_configured =
        price_per_1k > 0 || rpc_url.is_some() || !trusted_payer_pubkeys.is_empty();
    if payment_configured && payout_address.is_none() {
        return Err(
            "refusing to start a payable provider without --payout-address: payment pricing, \
             an RPC verifier, or trusted payer keys were supplied but no settlement address was."
                .to_string(),
        );
    }
    if payout_address.is_some() && price_per_1k == 0 {
        return Err(
            "refusing to start a provider with --payout-address but --price-per-1k 0: a payout \
             address only makes sense for paid inference, so set a positive price."
                .to_string(),
        );
    }
    if price_per_1k > 0
        && rpc_url.is_none()
        && trusted_payer_pubkeys.is_empty()
        && !insecure_allow_any_voucher_key
    {
        return Err(
            "refusing to start a paid voucher provider without payment verification: supply \
             --rpc-url <evm-rpc>, one or more --trusted-payer-pubkey <b64>, or explicitly \
             accept unverified payers with --insecure-allow-any-voucher-key."
                .to_string(),
        );
    }
    let addr = parse_socket_addr(host, port)?;
    let store = ModelStore::open(resolve_data_dir(data_dir)).map_err(|e| e.to_string())?;
    let manifests = store.list_manifests().map_err(|e| e.to_string())?;
    let policy = load_policy_from_path_or_builtin(policy_spec).map_err(|e| e.to_string())?;

    let resolved_api_key = if upstream_api_key.is_empty() {
        std::env::var("ISIDORE_UPSTREAM_API_KEY").unwrap_or_default()
    } else {
        upstream_api_key
    };
    let backend: Arc<dyn InferenceBackend> = match backend_kind {
        BackendKind::Echo => Arc::new(EchoBackend),
        BackendKind::Openai => Arc::new(
            OpenAICompatibleBackend::new(upstream_url, resolved_api_key, None)
                .map_err(|e| e.to_string())?,
        ),
    };
    let provider_key = match key_path {
        Some(path) => load_identity_key(path)?,
        None => KeyPair::generate(HYBRID_PQ_SIG_ALG).map_err(|e| e.to_string())?,
    };
    let kem_keypair = HybridKemKeyPair::generate().map_err(|e| e.to_string())?;

    let state_dir = store.state_dir();
    let ledger = ReceiptLedger::open(state_dir.join("inference_receipts.sqlite3"))
        .map_err(|e| e.to_string())?;
    let spent_store = SpentPaymentStore::open(state_dir.join("spent_payments.sqlite3"))
        .map_err(|e| e.to_string())?;
    let revocation_store = Arc::new(
        open_revocation_store(state_dir.join("revocations.sqlite3")).map_err(|e| e.to_string())?,
    );

    let mut builder = InferenceState::builder()
        .policy(policy.clone())
        .backend(backend)
        .provider_key(provider_key.clone())
        .kem_keypair(kem_keypair)
        .ledger(ledger)
        .spent_store(spent_store)
        .revocation_store(Arc::clone(&revocation_store))
        .require_encrypted_requests(require_e2ee)
        .models(manifests);

    if let Some(recipient) = payout_address {
        let pricing = PricingSchedule::new(recipient, asset, chain_id, price_per_1k, 0, "", 300)
            .map_err(|e| e.to_string())?;
        if !pricing.is_free() {
            let verifier = match rpc_url {
                Some(url) => PaymentVerifierBackend::EvmRpc(
                    EvmJsonRpcVerifier::new(EvmVerifierConfig {
                        rpc_url: url,
                        ..EvmVerifierConfig::default()
                    })
                    .map_err(|e| e.to_string())?,
                ),
                None => {
                    let trusted_payers: HashSet<String> = trusted_payer_pubkeys
                        .iter()
                        .map(|key| key.trim().to_string())
                        .filter(|key| !key.is_empty())
                        .collect();
                    PaymentVerifierBackend::Voucher(SignedVoucherVerifier::new(
                        trusted_payers,
                        insecure_allow_any_voucher_key,
                    ))
                }
            };
            builder = builder.payment_verifier(verifier);
        }
        builder = builder.pricing(pricing);
    }

    let state = Arc::new(builder.build().map_err(|e| e.to_string())?);
    let server = InferenceServer::bind(addr, Arc::clone(&state))
        .await
        .map_err(|e| e.to_string())?;
    print_json(&json!({
        "status": "serving",
        "service": "inference",
        "url": server.url(),
        "policy_id": policy.policy_id,
        "provider_public_key": provider_key.public_key_b64,
        "provider_sig_alg": provider_key.sig_alg,
        "require_encrypted_requests": require_e2ee,
        "models_loaded": state.models.len(),
    }))?;

    server.serve().await.map_err(|e| e.to_string())
}

async fn cmd_quote(
    model_id: &str,
    provider: &str,
    max_tokens: u32,
    proxy: Option<&str>,
    allow_private: bool,
) -> Result<(), String> {
    let client = InferenceClient::new(proxy, allow_private).map_err(|e| e.to_string())?;
    match client
        .quote(provider, model_id, max_tokens)
        .await
        .map_err(|e| e.to_string())?
    {
        None => print_json(&json!({
            "free": true,
            "model_id": model_id,
        })),
        Some(invoice) => {
            let invoice_val = invoice.to_value().map_err(|e| e.to_string())?;
            print_json(&json!({
                "free": false,
                "invoice": invoice_val,
            }))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_infer(
    model_id: String,
    provider: &str,
    prompt: String,
    encrypt: bool,
    provider_pubkey: Option<&str>,
    proxy: Option<&str>,
    allow_private: bool,
    max_tokens: u32,
    temperature: f32,
    system_prompt: String,
    voucher_key_path: Option<&Path>,
    tx_hash: Option<String>,
    max_spend_atomic: u128,
    allowed_asset: Option<&str>,
    allowed_chain_id: Option<u64>,
    allow_unpinned_remote_e2ee: bool,
) -> Result<(), String> {
    if encrypt && provider_pubkey.is_none() && !allow_unpinned_remote_e2ee {
        return Err(
            "refusing unpinned remote E2EE: --encrypt requires --provider-pubkey <b64> so the \
             KEM advertisement is bound to a known identity, or pass \
             --allow-unpinned-remote-e2ee to accept a trust-on-first-use key."
                .to_string(),
        );
    }
    if voucher_key_path.is_some() && tx_hash.is_some() {
        return Err(
            "--voucher-key and --tx-hash are mutually exclusive: a 402 invoice settles with one \
             proof method, not both."
                .to_string(),
        );
    }
    if voucher_key_path.is_some()
        && max_spend_atomic > 0
        && (allowed_asset.is_none() || allowed_chain_id.is_none())
    {
        return Err(
            "automatic voucher spending requires --allowed-asset and --allowed-chain-id so an \
             invoice cannot settle a different asset or chain than the budget was sized for."
                .to_string(),
        );
    }
    let client = InferenceClient::new(proxy, allow_private).map_err(|e| e.to_string())?;
    let request = InferenceRequest {
        model_id,
        prompt,
        max_tokens,
        temperature,
        system_prompt,
        messages: Vec::new(),
    };

    type PaymentCallback = Box<
        dyn Fn(
                &InferenceInvoice,
            ) -> Result<isidore_payments::invoice::CryptoPaymentProof, InferenceError>
            + Send
            + Sync,
    >;

    let callback: Option<PaymentCallback> = if let Some(key_path) = voucher_key_path {
        let key = load_identity_key(key_path)?;
        let asset_pin = allowed_asset.map(|asset| asset.trim().to_string());
        let chain_pin = allowed_chain_id;
        Some(Box::new(move |invoice: &InferenceInvoice| {
            if let Some(expected) = asset_pin.as_deref() {
                if !invoice.asset.eq_ignore_ascii_case(expected) {
                    return Err(InferenceError::PaymentRequired {
                        message: format!(
                            "invoice '{}' settles in '{}' but --allowed-asset is '{}'; refusing to auto-sign",
                            invoice.invoice_id, invoice.asset, expected
                        ),
                        invoice: Some(Box::new(invoice.clone())),
                    });
                }
            }
            if let Some(expected) = chain_pin {
                if invoice.chain_id != expected {
                    return Err(InferenceError::PaymentRequired {
                        message: format!(
                            "invoice '{}' settles on chain {} but --allowed-chain-id is {}; refusing to auto-sign",
                            invoice.invoice_id, invoice.chain_id, expected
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
            create_signed_voucher_proof(invoice, &key).map_err(InferenceError::from)
        }))
    } else {
        tx_hash.map(|hash| -> PaymentCallback {
            Box::new(move |invoice: &InferenceInvoice| {
                create_onchain_tx_proof(invoice, &hash).map_err(InferenceError::from)
            })
        })
    };

    let response = client
        .infer(
            provider,
            &request,
            encrypt,
            provider_pubkey,
            None,
            None,
            callback.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())?;
    let value =
        serde_json::to_value(&response).map_err(|e| format!("JSON serialization error: {e}"))?;
    print_json(&value)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_gateway(
    host: &str,
    port: u16,
    provider: Option<String>,
    provider_pubkey: Option<String>,
    no_encrypt: bool,
    proxy: Option<String>,
    allow_private: bool,
    policy_spec: &str,
    voucher_key_path: Option<&Path>,
    max_spend_atomic: u128,
    allowed_asset: Option<String>,
    allowed_chain_id: Option<u64>,
    max_total_spend_atomic: u128,
    auth_token: Option<String>,
    allow_unpinned_remote_e2ee: bool,
    data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let addr = parse_socket_addr(host, port)?;
    let store = Arc::new(ModelStore::open(resolve_data_dir(data_dir)).map_err(|e| e.to_string())?);
    let policy = load_policy_from_path_or_builtin(policy_spec).map_err(|e| e.to_string())?;
    let payer_key = match voucher_key_path {
        Some(path) => Some(load_identity_key(path)?),
        None => None,
    };
    let revocation_store = open_revocation_store(store.state_dir().join("revocations.sqlite3"))
        .map_err(|e| e.to_string())?;
    let receipt_ledger = ReceiptLedger::open(store.state_dir().join("gateway_receipts.sqlite3"))
        .map_err(|e| e.to_string())?;
    let encrypt_remote = !no_encrypt;
    let config = GatewayConfig {
        remote_provider_url: provider.clone(),
        expected_provider_pubkey: provider_pubkey,
        encrypt_remote,
        proxy_url: proxy,
        allow_private_remote: allow_private,
        attestation: None,
        payer_key,
        max_spend_atomic,
        max_total_spend_atomic,
        allowed_asset,
        allowed_chain_id,
        local_auth_token: auth_token,
        allow_unpinned_remote_e2ee,
        trusted_issuers: TrustedIssuerRegistry::default(),
        revocations: Some(Arc::new(revocation_store)),
        receipt_ledger: Some(Arc::new(receipt_ledger)),
    };
    config.validate()?;
    let state = Arc::new(GatewayState::new(
        store,
        policy,
        Arc::new(EchoBackend),
        config,
    ));
    let server = OpenAIGatewayServer::bind(addr, state)
        .await
        .map_err(|e| format!("cannot bind gateway on {addr}: {e}"))?;
    let bound = server
        .local_addr()
        .map_err(|e| format!("cannot read gateway bind address: {e}"))?;
    print_json(&json!({
        "status": "serving",
        "service": "openai-gateway",
        "base_url": format!("http://{bound}/v1"),
        "remote_provider_url": provider,
        "encrypt_remote": encrypt_remote,
    }))?;

    tokio::select! {
        result = server.run() => result.map_err(|e| format!("gateway error: {e}")),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

fn cmd_donate() -> Result<(), String> {
    let out = json!({
        "project": "Isidore",
        "version": env!("CARGO_PKG_VERSION"),
        "purpose": "Voluntary legal maintenance, compliance policy tracking, and open-source software upkeep of the Isidore framework only. No hosted models, relays, or services are sold or granted.",
        "evm_address": DONATION_EVM_ADDRESS,
        "networks": ["Ethereum", "Base", "Arbitrum", "Optimism", "Polygon"],
        "ethereum_uri": format!("ethereum:{DONATION_EVM_ADDRESS}"),
    });
    print_json(&out)
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();

    let cli = Cli::parse();
    let outcome: Result<bool, String> = match cli.command {
        Commands::Capabilities => cmd_capabilities().map(|()| true),
        Commands::Keygen { kind, sig_alg, out } => {
            cmd_keygen(kind, &sig_alg, out.as_deref()).map(|()| true)
        }
        Commands::Scan { path } => cmd_scan(&path),
        Commands::Publish {
            source,
            model_id,
            origin,
            params,
            flops_exp,
            version,
            license,
            hash_alg,
            key,
            policy,
            data_dir,
        } => cmd_publish(
            &source,
            model_id,
            origin,
            params,
            flops_exp,
            version,
            license,
            hash_alg,
            key.as_deref(),
            policy.as_deref(),
            data_dir,
        )
        .map(|()| true),
        Commands::VerifyManifest {
            manifest_or_ref,
            data_dir,
            check_chunks,
        } => cmd_verify_manifest(&manifest_or_ref, data_dir, check_chunks),
        Commands::PolicyCompose { policies } => cmd_policy_compose(&policies).map(|()| true),
        Commands::Serve {
            host,
            port,
            policies,
            data_dir,
        } => cmd_serve(&host, port, &policies, data_dir)
            .await
            .map(|()| true),
        Commands::Pull {
            model_ref,
            peers,
            proxy,
            out,
            allow_private,
            policy,
            data_dir,
            concurrency,
        } => cmd_pull(
            &model_ref,
            &peers,
            proxy.as_deref(),
            out.as_deref(),
            allow_private,
            &policy,
            data_dir,
            concurrency,
        )
        .await
        .map(|()| true),
        Commands::Provide {
            host,
            port,
            backend,
            upstream_url,
            upstream_api_key,
            require_e2ee,
            payout_address,
            asset,
            chain_id,
            price_per_1k,
            rpc_url,
            trusted_payer_pubkeys,
            insecure_allow_any_voucher_key,
            policy,
            key,
            data_dir,
        } => cmd_provide(
            &host,
            port,
            backend,
            upstream_url,
            upstream_api_key,
            require_e2ee,
            payout_address,
            asset,
            chain_id,
            price_per_1k,
            rpc_url,
            &trusted_payer_pubkeys,
            insecure_allow_any_voucher_key,
            &policy,
            key.as_deref(),
            data_dir,
        )
        .await
        .map(|()| true),
        Commands::Quote {
            model_id,
            provider,
            max_tokens,
            proxy,
            allow_private,
        } => cmd_quote(
            &model_id,
            &provider,
            max_tokens,
            proxy.as_deref(),
            allow_private,
        )
        .await
        .map(|()| true),
        Commands::Infer {
            model_id,
            provider,
            prompt,
            encrypt,
            provider_pubkey,
            proxy,
            allow_private,
            max_tokens,
            temperature,
            system_prompt,
            voucher_key,
            tx_hash,
            max_spend_atomic,
            allowed_asset,
            allowed_chain_id,
            allow_unpinned_remote_e2ee,
        } => cmd_infer(
            model_id,
            &provider,
            prompt,
            encrypt,
            provider_pubkey.as_deref(),
            proxy.as_deref(),
            allow_private,
            max_tokens,
            temperature,
            system_prompt,
            voucher_key.as_deref(),
            tx_hash,
            max_spend_atomic,
            allowed_asset.as_deref(),
            allowed_chain_id,
            allow_unpinned_remote_e2ee,
        )
        .await
        .map(|()| true),
        Commands::Gateway {
            host,
            port,
            provider,
            provider_pubkey,
            encrypt: _,
            no_encrypt,
            proxy,
            allow_private,
            policy,
            voucher_key,
            max_spend_atomic,
            allowed_asset,
            allowed_chain_id,
            max_total_spend_atomic,
            auth_token,
            allow_unpinned_remote_e2ee,
            data_dir,
        } => cmd_gateway(
            &host,
            port,
            provider,
            provider_pubkey,
            no_encrypt,
            proxy,
            allow_private,
            &policy,
            voucher_key.as_deref(),
            max_spend_atomic,
            allowed_asset,
            allowed_chain_id,
            max_total_spend_atomic,
            auth_token,
            allow_unpinned_remote_e2ee,
            data_dir,
        )
        .await
        .map(|()| true),
        Commands::Conformance {
            verify_file,
            kind,
            pubkey,
            now,
        } => cmd_conformance(verify_file.as_deref(), kind, pubkey.as_deref(), now),
        Commands::Donate => cmd_donate().map(|()| true),
    };

    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
