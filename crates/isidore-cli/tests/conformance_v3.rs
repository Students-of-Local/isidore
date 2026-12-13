#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Automated Isidore Open Standard v1.0 / v3.1 conformance test suite.
//!
//! Enforces that all seven Draft 2020-12 JSON Schemas in `spec/schemas/` match
//! live serialized Rust wire objects, that built-in policy packs conform to
//! `policy-rulepack.schema.json`, and that mandatory post-quantum and
//! fail-closed standard invariants hold end to end.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fips203::traits::SerDes;
use isidore_crypto::hash::{compute_merkle_root, sha256_hex, FAST_HASH_ALG};
use isidore_crypto::kem::{
    open_json, seal_json, sign_kem_advertisement, verify_kem_advertisement, HybridKemKeyPair,
    XWING_KEM_ALG,
};
use isidore_crypto::security::validate_model_id;
use isidore_crypto::sign::{
    sign_payload, verify_bytes, KeyPair, DEFAULT_SIG_ALG, HYBRID_PQ_SIG_ALG,
};
use isidore_net::gossip::sign_peer_announcement;
use isidore_payments::invoice::{
    create_signed_voucher_proof, issue_invoice_with_min_block, verify_invoice_signature,
    PricingSchedule,
};
use isidore_policy::attestation::issue_attestation_token;
use isidore_policy::rulepack::{
    compose_policies, evaluate_metadata, list_builtin_policies, load_builtin_policy,
    AssuranceLevel, ComplianceTier, ModelMetadata, PolicyRulepack, TransferAction,
};
use isidore_scanner::scan_artifact_deep;
use isidore_store::blobs::{ModelStore, DEFAULT_CHUNK_SIZE};
use isidore_store::manifest::{ChunkRef, FileEntry, ModelManifest, StoreError};
use serde_json::{json, Value};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn load_schema(filename: &str) -> Value {
    let path = repo_root().join("spec").join("schemas").join(filename);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read schema {}: {e}", path.display()));
    let schema: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("invalid JSON in schema {}: {e}", path.display()));
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some("https://json-schema.org/draft/2020-12/schema"),
        "schema {filename} must declare Draft 2020-12"
    );
    schema
}

/// Assert that `instance` is a JSON object containing every required key
/// declared in `schema`, and that every key present in `instance` is declared
/// in `schema.properties` when `additionalProperties` is `false`.
fn assert_matches_object_schema(schema: &Value, instance: &Value, label: &str) {
    let obj = instance
        .as_object()
        .unwrap_or_else(|| panic!("{label}: expected JSON object"));
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{label}: schema missing properties"));
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for req in required {
            let key = req.as_str().expect("required key string");
            assert!(
                obj.contains_key(key),
                "{label}: serialized object missing required schema field '{key}'"
            );
        }
    }
    if schema.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
        for key in obj.keys() {
            assert!(
                properties.contains_key(key),
                "{label}: serialized object has undeclared field '{key}'"
            );
        }
    }
    for (key, val) in obj {
        if let Some(prop_schema) = properties.get(key) {
            if let Some(expected_type) = prop_schema.get("type").and_then(Value::as_str) {
                let ok = match expected_type {
                    "string" => val.is_string(),
                    "boolean" => val.is_boolean(),
                    "integer" => val.is_i64() || val.is_u64(),
                    "number" => val.is_number(),
                    "array" => val.is_array(),
                    "object" => val.is_object(),
                    _ => true,
                };
                assert!(
                    ok,
                    "{label}: field '{key}' expected JSON type '{expected_type}', got {val}"
                );
            }
        }
    }
}

#[test]
fn specification_documents_and_all_seven_schemas_exist_and_parse() {
    let root = repo_root();
    for doc in ["spec/ISIDORE-SPEC-v1.md", "spec/CONFORMANCE.md"] {
        let content = fs::read_to_string(root.join(doc)).expect("read spec doc");
        assert!(content.len() > 2_000, "{doc} must be substantive");
        assert!(
            content.contains("MUST") && content.contains("MUST NOT"),
            "{doc} must include RFC 2119 normative keywords"
        );
        assert!(
            !content.contains('\u{2014}') && !content.contains('\u{2013}'),
            "{doc} must not contain Unicode em/en dashes"
        );
    }

    for schema_name in [
        "manifest.schema.json",
        "policy-rulepack.schema.json",
        "attestation-token.schema.json",
        "kem-advertisement.schema.json",
        "invoice.schema.json",
        "payment-proof.schema.json",
        "peer-announcement.schema.json",
    ] {
        let _ = load_schema(schema_name);
    }
}

#[test]
fn live_rust_wire_objects_conform_to_all_seven_json_schemas() {
    let now = 1_765_300_100i64;
    let id_key = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid key");
    let payer_key = KeyPair::generate(DEFAULT_SIG_ALG).expect("payer key");
    let kem_key = HybridKemKeyPair::generate().expect("xwing key");

    // 1. PolicyRulepack schema vs all 4 built-in policies.
    let policy_schema = load_schema("policy-rulepack.schema.json");
    for name in list_builtin_policies() {
        let pack = load_builtin_policy(name).expect("load builtin");
        let val = serde_json::to_value(&pack).expect("serialize policy");
        assert_matches_object_schema(&policy_schema, &val, name);
    }

    // 2. ComplianceAttestationToken schema.
    let token_schema = load_schema("attestation-token.schema.json");
    let token = issue_attestation_token(
        "conformance-iap.example",
        "pq-k1",
        &id_key,
        &sha256_hex(b"std-subject-01"),
        vec![TransferAction::Download],
        AssuranceLevel::KycL2,
        true,
        3600,
        now,
    )
    .expect("issue token");
    assert_matches_object_schema(
        &token_schema,
        &serde_json::to_value(&token).expect("serialize token"),
        "ComplianceAttestationToken",
    );

    // 3. SignedKemAdvertisement schema.
    let kem_schema = load_schema("kem-advertisement.schema.json");
    let ad = sign_kem_advertisement(&id_key, &kem_key, 600, now).expect("sign kem ad");
    verify_kem_advertisement(&ad, Some(&id_key.public_key_b64), now).expect("verify kem ad");
    assert_matches_object_schema(
        &kem_schema,
        &serde_json::to_value(&ad).expect("serialize kem ad"),
        "SignedKemAdvertisement",
    );

    // 4. ModelManifest schema.
    let manifest_schema = load_schema("manifest.schema.json");
    let chunk_digest = sha256_hex(b"standard-chunk");
    let root = compute_merkle_root(std::slice::from_ref(&chunk_digest), FAST_HASH_ALG)
        .expect("merkle root");
    let mut manifest = ModelManifest {
        schema_version: "1.0".to_string(),
        metadata: ModelMetadata {
            model_id: "standard/conformance-8b".to_string(),
            version: "1.0.0".to_string(),
            license: "MIT".to_string(),
            origin_country: "US".to_string(),
            parameters_billions: Some(8.0),
            training_flops_exponent: Some(22.0),
            categories: Vec::new(),
            description: String::new(),
            publisher_fingerprint: id_key.fingerprint().expect("fp"),
        },
        chunk_size: DEFAULT_CHUNK_SIZE,
        hash_alg: FAST_HASH_ALG.to_string(),
        sig_alg: HYBRID_PQ_SIG_ALG.to_string(),
        files: vec![FileEntry {
            path: "weights.gguf".to_string(),
            size: 14,
            sha256: chunk_digest.clone(),
            format_safe: true,
            chunks: vec![ChunkRef {
                index: 0,
                size: 14,
                sha256: chunk_digest,
            }],
        }],
        merkle_root: root.clone(),
        created_at: now,
        publisher_public_key: id_key.public_key_b64.clone(),
        signature: String::new(),
    };
    manifest.signature = sign_payload(
        &manifest.signable_payload(),
        id_key.private_key_b64(),
        &id_key.sig_alg,
    )
    .expect("sign manifest");
    assert_matches_object_schema(
        &manifest_schema,
        &serde_json::to_value(&manifest).expect("serialize manifest"),
        "ModelManifest",
    );

    // 5. InferenceInvoice schema (including signed min_block_number).
    let invoice_schema = load_schema("invoice.schema.json");
    let schedule = PricingSchedule::new(
        "0x243eeB1ae280044bcAA675185f1907477dfFd6a5",
        "USDC",
        8453,
        50_000,
        10_000,
        "",
        300,
    )
    .expect("schedule");
    let signed_invoice = issue_invoice_with_min_block(
        "standard/conformance-8b",
        &root,
        256,
        &schedule,
        &id_key,
        25_000_000,
        Some(now),
    )
    .expect("invoice");
    verify_invoice_signature(&signed_invoice, &id_key.public_key_b64, Some(now))
        .expect("verify signed invoice");
    let mut stripped = signed_invoice.clone();
    stripped.min_block_number = 0;
    assert!(
        verify_invoice_signature(&stripped, &id_key.public_key_b64, Some(now)).is_err(),
        "stripping min_block_number must invalidate invoice signature"
    );
    assert_matches_object_schema(
        &invoice_schema,
        &signed_invoice.to_value().expect("invoice to_value"),
        "InferenceInvoice",
    );

    // 6. CryptoPaymentProof schema.
    let proof_schema = load_schema("payment-proof.schema.json");
    let proof = create_signed_voucher_proof(&signed_invoice, &payer_key).expect("voucher");
    assert_matches_object_schema(
        &proof_schema,
        &proof.to_value().expect("serialize proof"),
        "CryptoPaymentProof",
    );

    // 7. SignedPeerAnnouncement schema.
    let gossip_schema = load_schema("peer-announcement.schema.json");
    let ann = sign_peer_announcement(
        "https://peer.example.org:7744",
        &["models", "inference"],
        &id_key,
        1,
        3600,
        &kem_key.public_key_b64,
        XWING_KEM_ALG,
        now,
    )
    .expect("sign announcement");
    assert_matches_object_schema(
        &gossip_schema,
        &serde_json::to_value(&ann).expect("serialize announcement"),
        "SignedPeerAnnouncement",
    );
}

#[test]
fn mandatory_standard_security_invariants_hold_end_to_end() {
    // 1. IETF draft-connolly-cfrg-xwing-kem key layout: ek_M (1184 B) || ek_X (32 B).
    let kem = HybridKemKeyPair::generate().expect("xwing");
    let pk = STANDARD.decode(&kem.public_key_b64).expect("decode pk");
    assert_eq!(pk.len(), 1216);
    let mlkem_bytes: [u8; 1184] = pk[..1184].try_into().expect("ek_M slice");
    assert!(
        fips203::ml_kem_768::EncapsKey::try_from_bytes(mlkem_bytes).is_ok(),
        "first 1184 bytes must be valid ML-KEM-768 ek_M per draft-connolly-cfrg-xwing-kem"
    );
    let env =
        seal_json(&json!({"msg": "standard"}), &kem.public_key_b64, b"aad-std").expect("seal");
    let opened = open_json(&env, &kem, b"aad-std").expect("open");
    assert_eq!(opened["msg"], "standard");

    // 2. Strict Ed25519 rejects small-order identity forgery.
    let small_pk = STANDARD.encode([
        1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ]);
    let mut forged_sig = [0u8; 64];
    forged_sig[0] = 1;
    assert!(
        !verify_bytes(
            b"any",
            &STANDARD.encode(forged_sig),
            &small_pk,
            DEFAULT_SIG_ALG
        )
        .expect("verify_bytes"),
        "small-order Ed25519 forgery must fail closed"
    );

    // 3. Bare 64-hex digest rejected as model_id (disjoint namespaces).
    assert!(validate_model_id(&sha256_hex(b"not-a-model-id")).is_err());

    // 4. Unicode dotless-i origin_country fails closed to Covered.
    let policy = load_builtin_policy("trace-act-hr11301").expect("trace");
    let meta = ModelMetadata {
        model_id: "standard/unicode-origin".to_string(),
        version: "1.0".to_string(),
        license: "MIT".to_string(),
        origin_country: "\u{0131}R".to_string(),
        parameters_billions: Some(7.0),
        training_flops_exponent: Some(21.0),
        categories: Vec::new(),
        description: String::new(),
        publisher_fingerprint: String::new(),
    };
    let decision = evaluate_metadata(&meta, &policy, TransferAction::Download, &[]);
    assert_eq!(decision.tier, ComplianceTier::Covered);

    // 5. Disjoint policy allowlists fail closed instead of disabling allowlist.
    let mut p1: PolicyRulepack = load_builtin_policy("trace-act-hr11301").expect("p1");
    let mut p2: PolicyRulepack = load_builtin_policy("eu-ai-act-gpai").expect("p2");
    p1.allowed_weight_extensions = BTreeSet::from([".gguf".to_string()]);
    p2.allowed_weight_extensions = BTreeSet::from([".safetensors".to_string()]);
    assert!(compose_policies(&[p1, p2]).is_err());

    // 6. Safetensors-embedded ZIP polyglot is caught fail-closed.
    let dir = tempfile::tempdir().expect("tempdir");
    let poly_path = dir.path().join("poly.safetensors");
    let header = br#"{"z":{"dtype":"U8","shape":[22],"data_offsets":[0,22]}}"#;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(header.len() as u64).to_le_bytes());
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(
        b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    );
    fs::write(&poly_path, &bytes).expect("write poly");
    let report = scan_artifact_deep(&poly_path);
    assert!(
        !report.safe,
        "ZIP EOCD inside safetensors U8 tensor must be rejected"
    );

    // 7. assemble_model rejects format_safe: false unconditionally.
    let store = ModelStore::open(dir.path().join("store")).expect("store");
    let digest = store.put_chunk(&bytes, None, FAST_HASH_ALG).expect("chunk");
    let root = compute_merkle_root(std::slice::from_ref(&digest), FAST_HASH_ALG).expect("root");
    let key = KeyPair::generate(DEFAULT_SIG_ALG).expect("key");
    let mut bad_manifest = ModelManifest {
        schema_version: "1.0".to_string(),
        metadata: ModelMetadata {
            model_id: "standard/unsafe-flag".to_string(),
            version: "1.0".to_string(),
            license: "MIT".to_string(),
            origin_country: "US".to_string(),
            parameters_billions: Some(7.0),
            training_flops_exponent: Some(21.0),
            categories: Vec::new(),
            description: String::new(),
            publisher_fingerprint: String::new(),
        },
        chunk_size: DEFAULT_CHUNK_SIZE,
        hash_alg: FAST_HASH_ALG.to_string(),
        sig_alg: key.sig_alg.clone(),
        files: vec![FileEntry {
            path: "poly.safetensors".to_string(),
            size: bytes.len() as u64,
            sha256: digest.clone(),
            format_safe: false,
            chunks: vec![ChunkRef {
                index: 0,
                size: bytes.len() as u64,
                sha256: digest,
            }],
        }],
        merkle_root: root,
        created_at: 1_765_300_100,
        publisher_public_key: key.public_key_b64.clone(),
        signature: String::new(),
    };
    bad_manifest.signature = sign_payload(
        &bad_manifest.signable_payload(),
        key.private_key_b64(),
        &key.sig_alg,
    )
    .expect("sign");
    let err = store
        .assemble_model(&bad_manifest, Some(&dir.path().join("out")), None)
        .expect_err("format_safe: false must be rejected by assemble_model");
    assert!(matches!(err, StoreError::Security(_)), "{err}");
}
