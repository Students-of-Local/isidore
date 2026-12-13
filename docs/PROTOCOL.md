# Isidore Wire Protocol Specification (v1 / v3 Rust Implementation)

This specification defines the HTTP/2 and HTTP/1.1, cryptographic, post-quantum,
and JSON wire contracts for **Isidore Protocol v1**, implemented in the pure-Rust
v3 workspace (`crates/`).

Cross-language conformance vectors live in
[spec/conformance_v1.json](../spec/conformance_v1.json) and are verified in CI
by `cargo test --workspace` (`crates/isidore-cli/tests/conformance_v1.rs`).

## 1. Transport, Privacy, and Versioning

- **Transport:** HTTP/2 and HTTP/1.1 over TCP or PQ TLS 1.3 (`rustls` +
  `aws-lc-rs`, preferring `X25519MLKEM768` with `webpki-roots`), directly or
  tunneled over RFC 1928 SOCKS5h (`ATYP=0x03` remote DNS resolution, compatible
  with Tor `.onion` services). Outbound clients normalize `socks5://` to
  `socks5h://`, disable HTTP redirects, bound streaming response bodies, and
  enforce connect-time `SsrfSafeResolver` checks when direct.
- **Zero-PII responses:** Servers log zero client IPs and zero prompts, and
  return sanitized error codes with zero stack or filesystem path leakage.
- **Standard response headers:**
  - `X-Isidore-Protocol: 1` (swarm) or `X-Isidore-Gateway: openai-compat-v3` (gateway)
  - `X-Content-Type-Options: nosniff`
  - `Cache-Control: no-store`
- **Schema compatibility:** Manifests carry `schema_version` (`"<major>.<minor>"`).
  Protocol v1 implementations MUST accept `1.x` minor updates (ignoring
  unknown non-PII fields) and MUST fail closed on any major version != `1`.

## 2. Canonical Serialization and Crypto-Agility

- **Canonical JSON:** UTF-8 JSON with sorted object keys, zero whitespace
  separators (`","`, `":"`), and ASCII escaping (`ensure_ascii=true`).
- **Hash Algorithms (`hash_alg`):**
  - Default for v3 packing: `blake3` (256-bit / 64 hex chars, parallelized)
  - Wire v1 default when omitted: `sha256` (64 hex chars)
  - Additional agile / PQ options: `sha3_256` (64 hex), `blake2b` (64 hex),
    `sha512` (128 hex), `sha3_512` (128 hex; 256-bit PQ preimage security).
  - Unknown `hash_alg` MUST fail closed (`UNSUPPORTED_ALGORITHM`).
- **Signature Algorithms (`sig_alg`):**
  - `ed25519`: raw 32-byte private key, 32-byte public key, 64-byte signature,
    base64-encoded, verified with `verify_strict` (rejecting small-order keys).
  - `ml-dsa-65` (NIST FIPS 204 ML-DSA-65, empty context `""`): raw 32-byte
    seed, 1,952-byte public key, 3,309-byte signature, base64-encoded.
  - `ed25519+ml-dsa-65` (Hybrid classical + post-quantum): fixed-width
    concatenation `ed25519 || ml-dsa-65` (64-byte private seed pair, 1,984-byte
    public key, 3,373-byte signature). Both halves MUST verify strictly.
  - Non-default `hash_alg` and `sig_alg` are bound inside `signable_payload()`
    to prevent algorithm-downgrade stripping. Unknown `sig_alg` MUST fail closed.
- **Hybrid Post-Quantum KEM (`kem_alg`):**
  - `xwing-x25519-ml-kem-768`: X-Wing (`X25519 + NIST FIPS 203 ML-KEM-768`)
    with `HKDF-SHA3-256` and `AES-256-GCM`.
  - Providers publish signed `SignedKemAdvertisement` records capped at
    `MAX_KEM_ADVERTISEMENT_TTL_SECONDS = 86_400`.
  - Encrypted inference requests place `reply_kem_public_key_b64`,
    `reply_kem_alg`, and a 32-byte hex `request_nonce` inside the AEAD request
    payload (`isidore:infer:req:v3`). Responses are signed over
    `(request_nonce, response)` by the provider identity key and sealed under
    `isidore:infer:resp:v3:{request_nonce}:{reply_kem_public_key_b64}`.
- **Domain-Separated Binary Merkle Tree:**
  - Leaf hash: `H(0x00 || raw_chunk_digest_bytes)`
  - Interior node: `H(0x01 || left_bytes || right_bytes)` (odd tail duplicated)
  - Empty tree: `H("isidore:merkle:empty")`
- **Blinded Subject Commitment:**
  `H("isidore:subject:v1:" || 32_random_salt_bytes || ":" || subject_handle)`.

## 3. Headers

| Header | Encoding | Purpose |
| --- | --- | --- |
| `X-Isidore-Protocol` | ASCII `1` | Wire protocol version |
| `X-Isidore-Attestation` | URL-safe base64 canonical JSON (24 KiB pre-decode cap) | Zero-PII `ComplianceAttestationToken` |
| `X-Isidore-Payment-Proof` | URL-safe base64 canonical JSON | `CryptoPaymentProof` (`onchain_tx` or `signed_voucher`) for HTTP 402 inference |
| `X-Isidore-Invoice` | URL-safe base64 canonical JSON (or JSON) | Provider-signed `InferenceInvoice` enabling stateless HTTP 402 settlement after cache eviction |
| `X-Isidore-PoW-Solution` | ASCII hex nonce | BLAKE3 PoW solution answering `429 POW_CHALLENGE_REQUIRED` |
| `X-Isidore-Encrypted` | ASCII `1` | Marks inference request/response as X-Wing + `AES-256-GCM` E2EE envelope |
| `X-Isidore-Merkle-Proof` | JSON array of `[side, sibling_hex]` | Returned on chunk responses when `?proof=1` is requested |

## 4. Swarm Endpoints (`crates/isidore-server/src/swarm.rs`)

| Method | Route | Response |
| --- | --- | --- |
| `GET` | `/v1/health` | `200` node status, `policy_id`, counters, `zero_pii_logging: true` |
| `GET` | `/v1/capabilities` | `200` `protocol_versions`, `schema_major`, `hash_algorithms`, `signature_algorithms`, `kem_algorithms`, `pq_tls_kx_groups`, `tls_enabled`, `post_quantum_native`, `policy_id`, `revocation_enforced` |
| `GET` | `/v1/models` | `200` catalog with `merkle_root`, `tier`, `attestation_required` |
| `GET` | `/v1/manifests/{ref}` | `200` signed manifest JSON by `merkle_root` or `model_id` |
| `GET` | `/v1/chunks/{merkle_root}/{chunk_digest}` | `200` raw chunk bytes (optional `?proof=1`, `403` if `covered` without valid non-revoked CAT) |
| `GET` | `/v1/gossip/peers` | `200` live cryptographically signed `SignedPeerAnnouncement` records |
| `POST` | `/v1/gossip/peers` | `200` verify and merge signed peer announcements (lock-free verify, monotonic `seq`, Sybil cap) |

## 5. P2P Inference Endpoints (`crates/isidore-server/src/inference.rs`)

| Method | Route | Response |
| --- | --- | --- |
| `GET` | `/v1/inference/health` | `200` status, `provider_public_key`, freshly signed `SignedKemAdvertisement`, `e2ee_supported`, pricing |
| `GET` | `/v1/inference/capabilities` | `200` protocol/schema versions, hash/signature/KEM algorithms, payment methods, assets, chains, `revocation_enforced` |
| `GET` | `/v1/inference/models` | `200` hosted models with `merkle_root`, tier, pricing |
| `POST` | `/v1/inference/quote` | `200` signed `InferenceInvoice` with `eip681_uri`, `min_block_number`, and `invoice_hash` |
| `POST` | `/v1/inference/completions` | `200` completion (`426` if E2EE required, `403` on missing/invalid/revoked CAT, `402` on missing/invalid/replayed payment) |

## 6. OpenAI Privacy Gateway Endpoints (`crates/isidore-server/src/gateway.rs`)

| Method | Route | Response |
| --- | --- | --- |
| `GET` | `/health` | `200` gateway status, remote E2EE state, counters |
| `GET` | `/v1/models` | `200` OpenAI-formatted model list |
| `POST` | `/v1/chat/completions` | `200` OpenAI chat completion via pinned X-Wing remote provider or verified local store |
| `POST` | `/v1/completions` | `200` OpenAI legacy text completion |

## 7. Stable Error Codes

Non-200 JSON responses return `{"error": "<CODE>", ...}` using stable
identifiers including:

`COMPLIANCE_ATTESTATION_REQUIRED`, `ATTESTATION_INVALID`,
`POLICY_BLOCKED`, `PAYMENT_REQUIRED`, `PAYMENT_INVALID`,
`MANIFEST_NOT_FOUND`, `MODEL_NOT_FOUND`, `CHUNK_NOT_IN_MANIFEST`,
`CHUNK_MISSING`, `BAD_REQUEST`, `PAYLOAD_TOO_LARGE`,
`ENCRYPTION_REQUIRED`, `POW_CHALLENGE_REQUIRED`, `SPY_BOT_BLOCKED`,
`SERVER_BUSY`, `ROUTE_NOT_FOUND`, `INTERNAL_ERROR`.
