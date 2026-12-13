#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Full end-to-end integration tests across all 8 Isidore v3 workspace crates
//! plus CLI smoke tests against the compiled `isid` binary.

use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use isidore_crypto::hash::FAST_HASH_ALG;
use isidore_crypto::kem::HybridKemKeyPair;
use isidore_crypto::sign::{KeyPair, HYBRID_PQ_SIG_ALG};
use isidore_crypto::DONATION_EVM_ADDRESS;
use isidore_net::gossip::PeerGossipTable;
use isidore_net::sentinel::{BoundedSentinel, SentinelConfig};
use isidore_payments::invoice::{PricingSchedule, SignedVoucherVerifier};
use isidore_policy::attestation::{open_sqlite, SqliteRevocationStore, TrustedIssuerRegistry};
use isidore_policy::ledger::ReceiptLedger;
use isidore_policy::rulepack::{load_builtin_policy, ModelMetadata, DEFAULT_POLICY_NAME};
use isidore_server::gateway::{GatewayConfig, GatewayState, OpenAIGatewayServer};
use isidore_server::inference::{
    EchoBackend, InferenceClient, InferenceRequest, InferenceServer, InferenceState,
    PaymentVerifierBackend,
};
use isidore_server::swarm::{SwarmClient, SwarmServer, SwarmState};
use isidore_store::blobs::{ModelStore, PackOptions};
use serde_json::{json, Value};

fn valid_gguf_bytes(payload_len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(24 + payload_len);
    bytes.extend_from_slice(b"GGUF");
    bytes.extend_from_slice(&3u32.to_le_bytes()); // GGUF v3
    bytes.extend_from_slice(&0u64.to_le_bytes()); // tensor count
    bytes.extend_from_slice(&0u64.to_le_bytes()); // kv count
    for i in 0..payload_len {
        bytes.push(((i % 61) + 1) as u8);
    }
    bytes
}

fn open_model_metadata(model_id: &str) -> ModelMetadata {
    ModelMetadata {
        model_id: model_id.to_string(),
        version: "1.0.0".to_string(),
        license: "MIT".to_string(),
        origin_country: "US".to_string(),
        parameters_billions: Some(1.7),
        training_flops_exponent: Some(21.5),
        categories: vec!["general".to_string()],
        description: "End-to-end v3 test artifact".to_string(),
        publisher_fingerprint: String::new(),
    }
}

#[tokio::test]
async fn full_v3_pipeline_pack_swarm_pull_verify_paid_e2ee_gateway() {
    let work = tempfile::tempdir().expect("tempdir");

    // 1. Create a valid multi-chunk .gguf artifact and pack it with BLAKE3 + Hybrid PQ signature.
    let source_dir = work.path().join("src-model");
    fs::create_dir_all(&source_dir).expect("create source dir");
    let gguf_bytes = valid_gguf_bytes(4_096);
    fs::write(source_dir.join("courage-mini.gguf"), &gguf_bytes).expect("write gguf");

    let publisher_key = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid publisher key");
    let seed_store =
        Arc::new(ModelStore::open(work.path().join("seed-store")).expect("open seed store"));
    let pack_opts = PackOptions {
        chunk_size: 1_024,
        hash_alg: FAST_HASH_ALG.to_string(),
        allow_unsafe_formats: false,
    };
    let manifest = seed_store
        .pack_model(
            &source_dir,
            open_model_metadata("local/courage-e2e"),
            None,
            Some(&publisher_key),
            &pack_opts,
        )
        .expect("pack valid gguf with blake3 + hybrid PQ");
    assert_eq!(manifest.hash_alg, FAST_HASH_ALG);
    assert_eq!(manifest.sig_alg, HYBRID_PQ_SIG_ALG);
    assert!(manifest.total_chunks() >= 4);
    assert!(manifest.verify_structure_and_signature(None).is_ok());

    // 2. Serve the packed model on SwarmServer.
    let policy = load_builtin_policy(DEFAULT_POLICY_NAME).expect("load default policy");
    let swarm_state = Arc::new(SwarmState::new(
        Arc::clone(&seed_store),
        policy.clone(),
        TrustedIssuerRegistry::default(),
        Arc::new(SqliteRevocationStore::open_in_memory().expect("revocation store")),
        Arc::new(ReceiptLedger::open_in_memory().expect("receipt ledger")),
        Arc::new(BoundedSentinel::new(SentinelConfig::default())),
        Arc::new(PeerGossipTable::open_in_memory().expect("gossip table")),
    ));
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let swarm_server = SwarmServer::bind(swarm_state, bind_addr)
        .await
        .expect("bind swarm server");
    let (swarm_addr, swarm_handle) = swarm_server.start().expect("start swarm server");
    let peer_url = format!("http://{swarm_addr}");

    // 3. Pull via SwarmClient into a fresh store, verify, and assemble byte-for-byte.
    let client_store =
        Arc::new(ModelStore::open(work.path().join("client-store")).expect("open client store"));
    let assembled_dir = work.path().join("assembled");
    let swarm_client = SwarmClient::new(None, true).expect("swarm client");
    let pull_report = swarm_client
        .pull_model(
            "local/courage-e2e",
            std::slice::from_ref(&peer_url),
            &client_store,
            &policy,
            None,
            None,
            Some(&assembled_dir),
            4,
        )
        .await
        .expect("pull model from swarm");
    assert_eq!(pull_report.model_id, "local/courage-e2e");
    assert_eq!(pull_report.merkle_root, manifest.merkle_root);
    assert_eq!(pull_report.downloaded_chunks, manifest.total_chunks());
    assert!(pull_report.quarantined_peers.is_empty());

    let assembled_bytes =
        fs::read(assembled_dir.join("courage-mini.gguf")).expect("read assembled gguf");
    assert_eq!(
        assembled_bytes, gguf_bytes,
        "assembled .gguf must match original byte-for-byte"
    );

    let pulled_manifest = client_store
        .get_manifest("local/courage-e2e")
        .expect("pulled manifest in client store");
    assert!(client_store
        .verify_manifest(&pulled_manifest, true, None)
        .is_ok());

    swarm_handle.shutdown().await.expect("shutdown swarm");

    // 4. Serve the pulled manifest via InferenceServer with require_encrypted_requests + HTTP 402 voucher pricing.
    let provider_key = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("provider hybrid key");
    let provider_kem = HybridKemKeyPair::generate().expect("provider X-Wing KEM key");
    let payer_key = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("payer hybrid key");

    let mut trusted_payers = HashSet::new();
    trusted_payers.insert(payer_key.public_key_b64.clone());
    let pricing = PricingSchedule::new(DONATION_EVM_ADDRESS, "USDC", 8453, 50_000, 1_000, "", 300)
        .expect("pricing schedule");

    let inference_state = Arc::new(
        InferenceState::builder()
            .policy(policy.clone())
            .backend(Arc::new(EchoBackend))
            .provider_key(provider_key.clone())
            .kem_keypair(provider_kem)
            .pricing(pricing)
            .payment_verifier(PaymentVerifierBackend::Voucher(SignedVoucherVerifier::new(
                trusted_payers,
                false,
            )))
            .require_encrypted_requests(true)
            .model(pulled_manifest)
            .build()
            .expect("build inference state"),
    );

    let inference_server = InferenceServer::bind(bind_addr, Arc::clone(&inference_state))
        .await
        .expect("bind inference server");
    let provider_url = inference_server.url();
    let (inf_shutdown_tx, inf_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let inference_task = tokio::spawn(async move {
        inference_server
            .serve_with_shutdown(async move {
                let _ = inf_shutdown_rx.await;
            })
            .await
    });

    // Verify plaintext requests are refused fail-closed when require_encrypted_requests is true.
    let direct_client = InferenceClient::new(None, true).expect("direct inference client");
    let plaintext_req = InferenceRequest {
        model_id: "local/courage-e2e".to_string(),
        prompt: "plaintext must be rejected".to_string(),
        max_tokens: 64,
        temperature: 0.2,
        system_prompt: String::new(),
        messages: Vec::new(),
    };
    let plaintext_err = direct_client
        .infer(&provider_url, &plaintext_req, false, None, None, None, None)
        .await
        .expect_err("plaintext request must fail against require_encrypted_requests provider");
    assert!(
        plaintext_err.to_string().contains("426")
            || plaintext_err
                .to_string()
                .to_ascii_lowercase()
                .contains("encrypt"),
        "unexpected plaintext error: {plaintext_err}"
    );

    // Verify quote endpoint returns a signed invoice with EIP-681 URI.
    let invoice = direct_client
        .quote(&provider_url, "local/courage-e2e", 128)
        .await
        .expect("quote")
        .expect("paid provider returns invoice");
    assert_eq!(invoice.model_id, "local/courage-e2e");
    assert!(invoice.amount_atomic >= 1_000);
    assert!(invoice
        .eip681_uri()
        .expect("eip681 uri")
        .starts_with("ethereum:"));

    // 5. Call through OpenAIGatewayServer (/v1/chat/completions) using X-Wing PQ E2EE + pinned provider pubkey + auto voucher settlement.
    let gateway_config = GatewayConfig {
        remote_provider_url: Some(provider_url.clone()),
        expected_provider_pubkey: Some(provider_key.public_key_b64.clone()),
        encrypt_remote: true,
        proxy_url: None,
        allow_private_remote: true,
        attestation: None,
        payer_key: Some(payer_key.clone()),
        max_spend_atomic: 1_000_000,
        max_total_spend_atomic: 1_000_000,
        allowed_asset: Some("USDC".into()),
        allowed_chain_id: Some(8453),
        local_auth_token: None,
        allow_unpinned_remote_e2ee: false,
        trusted_issuers: TrustedIssuerRegistry::default(),
        revocations: None,
        receipt_ledger: None,
    };
    let gateway_state = Arc::new(GatewayState::new(
        Arc::clone(&client_store),
        policy.clone(),
        Arc::new(EchoBackend),
        gateway_config,
    ));
    let gateway_server = OpenAIGatewayServer::bind(bind_addr, Arc::clone(&gateway_state))
        .await
        .expect("bind gateway server");
    let gateway_addr = gateway_server.local_addr().expect("gateway local addr");
    let gateway_task = tokio::spawn(async move {
        let _ = gateway_server.run().await;
    });

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("http://{gateway_addr}/v1/chat/completions"))
        .json(&json!({
            "model": "local/courage-e2e",
            "messages": [
                { "role": "system", "content": "be concise" },
                { "role": "user", "content": "Hello across X-Wing PQ E2EE!" }
            ],
            "max_tokens": 64,
            "temperature": 0.1
        }))
        .send()
        .await
        .expect("gateway chat request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.expect("gateway json");
    assert_eq!(body["object"], "chat.completion");
    assert_eq!(body["isidore_e2ee"], true);
    let assistant_text = body["choices"][0]["message"]["content"]
        .as_str()
        .expect("assistant message content");
    assert!(
        assistant_text.contains("local/courage-e2e"),
        "missing model_id in reply: {assistant_text}"
    );
    assert!(
        assistant_text.contains("Hello across X-Wing PQ E2EE!"),
        "missing prompt echo in reply: {assistant_text}"
    );
    assert_eq!(
        gateway_state.encrypted_remote_calls.load(Ordering::Relaxed),
        1
    );
    assert_eq!(gateway_state.chat_completions.load(Ordering::Relaxed), 1);

    // 6. Budget gate: max_spend_atomic 0 must refuse to auto-sign a priced invoice.
    let budget_state = Arc::new(GatewayState::new(
        Arc::clone(&client_store),
        policy.clone(),
        Arc::new(EchoBackend),
        GatewayConfig {
            remote_provider_url: Some(provider_url.clone()),
            expected_provider_pubkey: Some(provider_key.public_key_b64.clone()),
            encrypt_remote: true,
            proxy_url: None,
            allow_private_remote: true,
            attestation: None,
            payer_key: Some(payer_key.clone()),
            max_spend_atomic: 0,
            max_total_spend_atomic: 1_000_000,
            allowed_asset: Some("USDC".into()),
            allowed_chain_id: Some(8453),
            local_auth_token: None,
            allow_unpinned_remote_e2ee: false,
            trusted_issuers: TrustedIssuerRegistry::default(),
            revocations: None,
            receipt_ledger: None,
        },
    ));
    let budget_server = OpenAIGatewayServer::bind(bind_addr, Arc::clone(&budget_state))
        .await
        .expect("bind budget gateway");
    let budget_addr = budget_server.local_addr().expect("budget local addr");
    let budget_task = tokio::spawn(async move {
        let _ = budget_server.run().await;
    });
    let budget_resp = http
        .post(format!("http://{budget_addr}/v1/chat/completions"))
        .json(&json!({
            "model": "local/courage-e2e",
            "messages": [{ "role": "user", "content": "must not auto-pay" }],
            "max_tokens": 64
        }))
        .send()
        .await
        .expect("budget chat request");
    assert_eq!(
        budget_resp.status(),
        reqwest::StatusCode::BAD_GATEWAY,
        "max_spend_atomic 0 must refuse to auto-sign a priced invoice"
    );
    assert_eq!(budget_state.chat_completions.load(Ordering::Relaxed), 0);
    budget_task.abort();

    // 7. MITM pin check: wrong pinned provider pubkey must fail closed.
    let wrong_key = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("wrong provider key");
    let mitm_state = Arc::new(GatewayState::new(
        Arc::clone(&client_store),
        policy.clone(),
        Arc::new(EchoBackend),
        GatewayConfig {
            remote_provider_url: Some(provider_url.clone()),
            expected_provider_pubkey: Some(wrong_key.public_key_b64),
            encrypt_remote: true,
            proxy_url: None,
            allow_private_remote: true,
            attestation: None,
            payer_key: Some(payer_key.clone()),
            max_spend_atomic: 1_000_000,
            max_total_spend_atomic: 1_000_000,
            allowed_asset: Some("USDC".into()),
            allowed_chain_id: Some(8453),
            local_auth_token: None,
            allow_unpinned_remote_e2ee: false,
            trusted_issuers: TrustedIssuerRegistry::default(),
            revocations: None,
            receipt_ledger: None,
        },
    ));
    let mitm_server = OpenAIGatewayServer::bind(bind_addr, mitm_state)
        .await
        .expect("bind mitm gateway");
    let mitm_addr = mitm_server.local_addr().expect("mitm local addr");
    let mitm_task = tokio::spawn(async move {
        let _ = mitm_server.run().await;
    });

    let mitm_resp = http
        .post(format!("http://{mitm_addr}/v1/chat/completions"))
        .json(&json!({
            "model": "local/courage-e2e",
            "messages": [{ "role": "user", "content": "must fail pin check" }]
        }))
        .send()
        .await
        .expect("mitm chat request");
    assert_eq!(mitm_resp.status(), reqwest::StatusCode::BAD_GATEWAY);

    // 8. CSRF guard: a zero-preflight text/plain POST is refused with 415.
    let csrf_resp = http
        .post(format!("http://{gateway_addr}/v1/chat/completions"))
        .header(reqwest::header::CONTENT_TYPE, "text/plain")
        .body(r#"{"model":"local/courage-e2e","messages":[{"role":"user","content":"csrf"}]}"#)
        .send()
        .await
        .expect("csrf chat request");
    assert_eq!(
        csrf_resp.status(),
        reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "text/plain browser CSRF must be refused before any inference"
    );

    // 9. Asset pin: a USDC quote is refused when the gateway is pinned to ETH.
    let asset_state = Arc::new(GatewayState::new(
        Arc::clone(&client_store),
        policy.clone(),
        Arc::new(EchoBackend),
        GatewayConfig {
            remote_provider_url: Some(provider_url.clone()),
            expected_provider_pubkey: Some(provider_key.public_key_b64.clone()),
            encrypt_remote: true,
            proxy_url: None,
            allow_private_remote: true,
            attestation: None,
            payer_key: Some(payer_key.clone()),
            max_spend_atomic: 1_000_000,
            max_total_spend_atomic: 1_000_000,
            allowed_asset: Some("ETH".into()),
            allowed_chain_id: Some(8453),
            local_auth_token: None,
            allow_unpinned_remote_e2ee: false,
            trusted_issuers: TrustedIssuerRegistry::default(),
            revocations: None,
            receipt_ledger: None,
        },
    ));
    let asset_server = OpenAIGatewayServer::bind(bind_addr, Arc::clone(&asset_state))
        .await
        .expect("bind asset gateway");
    let asset_addr = asset_server.local_addr().expect("asset local addr");
    let asset_task = tokio::spawn(async move {
        let _ = asset_server.run().await;
    });
    let asset_resp = http
        .post(format!("http://{asset_addr}/v1/chat/completions"))
        .json(&json!({
            "model": "local/courage-e2e",
            "messages": [{ "role": "user", "content": "wrong asset" }],
            "max_tokens": 64
        }))
        .send()
        .await
        .expect("asset mismatch chat request");
    assert_eq!(
        asset_resp.status(),
        reqwest::StatusCode::BAD_GATEWAY,
        "an asset-mismatched invoice must never be auto-signed"
    );
    assert_eq!(
        *asset_state.cumulative_spend_atomic.lock().expect("spend"),
        0
    );
    asset_task.abort();

    // 10. Cumulative cap: the second invoice is refused once lifetime spend would exceed the cap.
    let cap_state = Arc::new(GatewayState::new(
        Arc::clone(&client_store),
        policy.clone(),
        Arc::new(EchoBackend),
        GatewayConfig {
            remote_provider_url: Some(provider_url.clone()),
            expected_provider_pubkey: Some(provider_key.public_key_b64.clone()),
            encrypt_remote: true,
            proxy_url: None,
            allow_private_remote: true,
            attestation: None,
            payer_key: Some(payer_key.clone()),
            max_spend_atomic: 1_000_000,
            max_total_spend_atomic: 4_000,
            allowed_asset: Some("USDC".into()),
            allowed_chain_id: Some(8453),
            local_auth_token: None,
            allow_unpinned_remote_e2ee: false,
            trusted_issuers: TrustedIssuerRegistry::default(),
            revocations: None,
            receipt_ledger: None,
        },
    ));
    let cap_server = OpenAIGatewayServer::bind(bind_addr, Arc::clone(&cap_state))
        .await
        .expect("bind cap gateway");
    let cap_addr = cap_server.local_addr().expect("cap local addr");
    let cap_task = tokio::spawn(async move {
        let _ = cap_server.run().await;
    });
    let cap_body = json!({
        "model": "local/courage-e2e",
        "messages": [{ "role": "user", "content": "budgeted call" }],
        "max_tokens": 64
    });
    let first_cap = http
        .post(format!("http://{cap_addr}/v1/chat/completions"))
        .json(&cap_body)
        .send()
        .await
        .expect("first capped chat request");
    assert_eq!(first_cap.status(), reqwest::StatusCode::OK);
    let second_cap = http
        .post(format!("http://{cap_addr}/v1/chat/completions"))
        .json(&cap_body)
        .send()
        .await
        .expect("second capped chat request");
    assert_eq!(
        second_cap.status(),
        reqwest::StatusCode::BAD_GATEWAY,
        "the cumulative spend cap must refuse further auto-signing"
    );
    assert_eq!(
        *cap_state.cumulative_spend_atomic.lock().expect("spend"),
        3_200
    );
    cap_task.abort();

    gateway_task.abort();
    mitm_task.abort();
    let _ = inf_shutdown_tx.send(());
    inference_task
        .await
        .expect("join inference server")
        .expect("clean inference shutdown");
}

#[test]
fn cli_smoke_capabilities() {
    let bin = env!("CARGO_BIN_EXE_isid");
    let output = Command::new(bin)
        .arg("capabilities")
        .output()
        .expect("run isid capabilities");
    assert!(
        output.status.success(),
        "capabilities failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let val: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(val["memory_safe_forbid_unsafe"], true);
    assert_eq!(val["zero_pii_logging"], true);
    assert_eq!(val["post_quantum_native"], true);

    let kx_groups: Vec<&str> = val["pq_tls_kx_groups"]
        .as_array()
        .expect("pq_tls_kx_groups array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        kx_groups.contains(&"X25519MLKEM768"),
        "expected X25519MLKEM768 in {kx_groups:?}"
    );
    let hashes: Vec<&str> = val["hash_algorithms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(hashes.contains(&"blake3"));
    let sigs: Vec<&str> = val["signature_algorithms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(sigs.contains(&"ed25519+ml-dsa-65"));
    let kems: Vec<&str> = val["kem_algorithms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(kems.contains(&"xwing-x25519-ml-kem-768"));
}

#[test]
fn cli_smoke_scan_valid_vs_elf_disguised_gguf() {
    let bin = env!("CARGO_BIN_EXE_isid");
    let dir = tempfile::tempdir().expect("tempdir");

    let valid_path = dir.path().join("clean.gguf");
    fs::write(&valid_path, valid_gguf_bytes(128)).expect("write valid gguf");
    let valid_out = Command::new(bin)
        .args(["scan", valid_path.to_str().unwrap()])
        .output()
        .expect("run isid scan on valid gguf");
    assert!(
        valid_out.status.success(),
        "valid gguf must exit 0: {}",
        String::from_utf8_lossy(&valid_out.stderr)
    );
    let valid_json: Value = serde_json::from_slice(&valid_out.stdout).expect("scan json");
    assert_eq!(valid_json["safe"], true);
    assert_eq!(valid_json["format_checked"], "gguf");

    let elf_path = dir.path().join("trojan.gguf");
    fs::write(
        &elf_path,
        b"\x7fELF\x02\x01\x01\x00not-a-real-gguf-payload-at-all",
    )
    .expect("write elf-disguised gguf");
    let elf_out = Command::new(bin)
        .args(["scan", elf_path.to_str().unwrap()])
        .output()
        .expect("run isid scan on elf gguf");
    assert!(
        !elf_out.status.success(),
        "ELF-disguised gguf must exit non-zero"
    );
    let elf_json: Value = serde_json::from_slice(&elf_out.stdout).expect("elf scan json");
    assert_eq!(elf_json["safe"], false);
    assert!(
        elf_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_str().unwrap_or("").contains("ELF")),
        "expected ELF finding: {elf_json}"
    );
}

#[test]
fn cli_smoke_policy_compose_and_donate() {
    let bin = env!("CARGO_BIN_EXE_isid");

    let compose_out = Command::new(bin)
        .args(["policy-compose", "trace-act-hr11301", "eu-ai-act-gpai"])
        .output()
        .expect("run isid policy-compose");
    assert!(
        compose_out.status.success(),
        "policy-compose failed: {}",
        String::from_utf8_lossy(&compose_out.stderr)
    );
    let composed: Value = serde_json::from_slice(&compose_out.stdout).expect("policy json");
    assert!(composed["policy_id"]
        .as_str()
        .unwrap()
        .starts_with("composed:"));
    assert_eq!(
        composed["frontier_thresholds"]["min_training_flops_exponent"],
        25.0
    );

    let donate_out = Command::new(bin)
        .arg("donate")
        .output()
        .expect("run isid donate");
    assert!(donate_out.status.success());
    let donate_json: Value = serde_json::from_slice(&donate_out.stdout).expect("donate json");
    assert_eq!(donate_json["evm_address"], DONATION_EVM_ADDRESS);
}

#[test]
fn cli_smoke_keygen_publish_and_verify_manifest() {
    let bin = env!("CARGO_BIN_EXE_isid");
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("id.key.json");
    let data_dir = dir.path().join("store");
    let model_path = dir.path().join("tiny.gguf");
    fs::write(&model_path, valid_gguf_bytes(256)).expect("write gguf");

    let keygen_out = Command::new(bin)
        .args([
            "keygen",
            "--kind",
            "identity",
            "--sig-alg",
            HYBRID_PQ_SIG_ALG,
            "--out",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run isid keygen");
    assert!(
        keygen_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );

    let pub_out = Command::new(bin)
        .args([
            "publish",
            model_path.to_str().unwrap(),
            "--id",
            "local/cli-verified",
            "--origin",
            "US",
            "--params",
            "1.5",
            "--hash-alg",
            FAST_HASH_ALG,
            "--key",
            key_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run isid publish");
    assert!(
        pub_out.status.success(),
        "publish failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let manifest_json: Value = serde_json::from_slice(&pub_out.stdout).expect("manifest json");
    assert_eq!(manifest_json["hash_alg"], FAST_HASH_ALG);
    assert_eq!(manifest_json["sig_alg"], HYBRID_PQ_SIG_ALG);

    let verify_out = Command::new(bin)
        .args([
            "verify-manifest",
            "local/cli-verified",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--check-chunks",
        ])
        .output()
        .expect("run isid verify-manifest");
    assert!(
        verify_out.status.success(),
        "verify-manifest failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).expect("verify json");
    assert_eq!(verify_json["valid"], true);
    assert_eq!(verify_json["chunks_checked"], true);
}

#[test]
fn cli_provide_fails_closed_on_incomplete_payment_config() {
    let bin = env!("CARGO_BIN_EXE_isid");

    let unpaid = Command::new(bin)
        .args(["provide", "--price-per-1k", "1000"])
        .output()
        .expect("run isid provide without payout");
    assert!(
        !unpaid.status.success(),
        "paid provider without a payout address must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&unpaid.stderr).contains("payout-address"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&unpaid.stderr)
    );

    let free_with_payout = Command::new(bin)
        .args([
            "provide",
            "--payout-address",
            DONATION_EVM_ADDRESS,
            "--price-per-1k",
            "0",
        ])
        .output()
        .expect("run isid provide with free price");
    assert!(
        !free_with_payout.status.success(),
        "a payout address with a zero price must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&free_with_payout.stderr).contains("price-per-1k"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&free_with_payout.stderr)
    );
}

#[test]
fn cli_infer_rejects_unpinned_encrypt_and_conflicting_payment_modes() {
    let bin = env!("CARGO_BIN_EXE_isid");
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("payer.key.json");

    let unpinned = Command::new(bin)
        .args([
            "infer",
            "local/model",
            "--provider",
            "http://127.0.0.1:1",
            "--prompt",
            "hello",
            "--encrypt",
        ])
        .output()
        .expect("run isid infer without a pinned key");
    assert!(!unpinned.status.success());
    assert!(
        String::from_utf8_lossy(&unpinned.stderr).contains("provider-pubkey"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&unpinned.stderr)
    );

    let conflicting = Command::new(bin)
        .args([
            "infer",
            "local/model",
            "--provider",
            "http://127.0.0.1:1",
            "--prompt",
            "hello",
            "--voucher-key",
            key_path.to_str().unwrap(),
            "--tx-hash",
            "0xabc",
        ])
        .output()
        .expect("run isid infer with conflicting payment modes");
    assert!(!conflicting.status.success());
    assert!(
        String::from_utf8_lossy(&conflicting.stderr).contains("mutually exclusive"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&conflicting.stderr)
    );

    let unpinned_budget = Command::new(bin)
        .args([
            "infer",
            "local/model",
            "--provider",
            "http://127.0.0.1:1",
            "--prompt",
            "hello",
            "--voucher-key",
            key_path.to_str().unwrap(),
            "--max-spend-atomic",
            "500",
        ])
        .output()
        .expect("run isid infer with an unpinned voucher budget");
    assert!(!unpinned_budget.status.success());
    assert!(
        String::from_utf8_lossy(&unpinned_budget.stderr).contains("allowed-asset"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&unpinned_budget.stderr)
    );
}

#[test]
fn cli_verify_manifest_honors_publisher_revocation_from_data_dir() {
    let bin = env!("CARGO_BIN_EXE_isid");
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("id.key.json");
    let data_dir = dir.path().join("store");
    let model_path = dir.path().join("tiny.gguf");
    let manifest_path = dir.path().join("manifest.json");
    fs::write(&model_path, valid_gguf_bytes(256)).expect("write gguf");

    let keygen_out = Command::new(bin)
        .args([
            "keygen",
            "--kind",
            "identity",
            "--sig-alg",
            HYBRID_PQ_SIG_ALG,
            "--out",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run isid keygen");
    assert!(keygen_out.status.success());

    let publish_out = Command::new(bin)
        .args([
            "publish",
            model_path.to_str().unwrap(),
            "--id",
            "local/e2e-revoked",
            "--origin",
            "US",
            "--params",
            "1.5",
            "--hash-alg",
            FAST_HASH_ALG,
            "--key",
            key_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run isid publish");
    assert!(
        publish_out.status.success(),
        "publish failed: {}",
        String::from_utf8_lossy(&publish_out.stderr)
    );
    fs::write(&manifest_path, &publish_out.stdout).expect("write manifest file");

    let key_json: Value =
        serde_json::from_slice(&fs::read(&key_path).expect("read key")).expect("key json");
    let public_key = key_json["public_key_b64"]
        .as_str()
        .expect("public key")
        .to_string();

    let verify_args = [
        "verify-manifest",
        manifest_path.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
    ];
    let before = Command::new(bin)
        .args(verify_args)
        .output()
        .expect("verify manifest before revocation");
    assert!(
        before.status.success(),
        "manifest must verify before revocation: {}",
        String::from_utf8_lossy(&before.stderr)
    );
    let before_json: Value = serde_json::from_slice(&before.stdout).expect("verify json");
    assert_eq!(before_json["valid"], true);
    assert_eq!(before_json["chunks_checked"], false);

    let revocation_store = open_sqlite(data_dir.join("state").join("revocations.sqlite3"))
        .expect("open revocation store");
    revocation_store
        .revoke_publisher(&public_key)
        .expect("revoke publisher");

    let after = Command::new(bin)
        .args(verify_args)
        .output()
        .expect("verify manifest after revocation");
    assert!(
        !after.status.success(),
        "a revoked publisher must fail local-file verification"
    );
    let after_json: Value = serde_json::from_slice(&after.stdout).expect("verify json");
    assert_eq!(after_json["valid"], false);
    assert!(
        after_json["errors"]
            .as_array()
            .expect("errors")
            .iter()
            .any(|error| error
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("revoked")),
        "expected a revocation error: {after_json}"
    );
}
