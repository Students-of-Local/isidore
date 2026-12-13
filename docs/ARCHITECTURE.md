# Architecture

Isidore v3 separates AI artifact distribution, compliance enforcement, and
encrypted inference into eight pure-Rust crates (`#![forbid(unsafe_code)]`,
`#![deny(clippy::all)]`) compiled into a single static `isid` binary. Identity
verification never touches model weights or peer logs.

## 1. Post-Quantum Cryptography (`crates/isidore-crypto`)

- **Signatures:** Strict Ed25519 (`verify_strict`), NIST FIPS 204 `ml-dsa-65`,
  and Hybrid `ed25519+ml-dsa-65`.
- **Hybrid KEM:** X-Wing (`X25519 + NIST FIPS 203 ML-KEM-768`) combined with
  `HKDF-SHA3-256` and `AES-256-GCM`, with signed, TTL-capped KEM advertisements.
- **Hashing and Merkle trees:** Parallel `blake3` (default for v3) plus
  agile `sha256`, `sha3_256`, `blake2b`, `sha512`, and `sha3_512`. Domain-separated
  binary Merkle trees (`0x00 || leaf`, `0x01 || left || right`) and canonical JSON
  interoperate byte-for-byte with [spec/conformance_v1.json](../spec/conformance_v1.json).
- **Secret hygiene:** Private keys live in `zeroize::Zeroizing` buffers; the
  local encrypted vault derives RAM-only keys with bounded Argon2id
  (`m_cost=65536`, `t_cost=3`) authenticated via AAD and writes mode `0600`
  files with `sync_data()`.

## 2. Deep Structural Malware Scanner (`crates/isidore-scanner`)

Every packed or assembled artifact is scanned fail-closed:

- Rejects symlinks, non-regular files, executable magics (ELF, PE/MZ, Mach-O,
  WASM, shebang), Python pickle protocols 2 through 5, compressed containers
  (GZIP, BZIP2, XZ, ZSTD, TAR), and unsafe weight extensions.
- Validates `.safetensors` headers (16 MiB cap, contiguous offset coverage from
  0, inter-tensor and trailing gap magic probes), `.gguf` headers (8 MiB head
  plus 64 KiB tail including ZIP EOCD polyglots), `.onnx` external-data paths,
  `.json` configs (recursive decoded string SSTI and markdown beacon checks),
  and ZIP archives (4096-entry cap with 16-byte decompressed member probes).
- `scan_artifact_deep_as` dispatches format checks by logical manifest path
  even when inspecting `.tmp` staging files before atomic rename.

## 3. Adaptive Policy Lattice, Attestations, and Ledger (`crates/isidore-policy`)

- **Policy lattice (`rulepack.rs`):** Composes embedded or custom JSON rulepacks
  (`trace-act-hr11301`, `eu-ai-act-gpai`, `open-local-only`, `strict-zero-trust`)
  using commutative strictest-wins rules and classifies models into `open`,
  `covered`, or `blocked` (failing closed on missing or non-finite metadata).
- **Zero-PII attestations (`attestation.rs`):** Off-band Identity Attestation
  Providers sign short-lived `ComplianceAttestationToken` payloads carrying only
  opaque IDs and salted `subject_commitment` digests. Forbidden PII keys are
  rejected recursively at any depth.
- **Durable WAL state (`attestation.rs`, `ledger.rs`):** `SqliteRevocationStore`
  enforces O(1) indexed point lookups for revoked tokens, issuers, and
  publishers. `ReceiptLedger` records hash-chained zero-PII compliance receipts
  using `OsRng` IDs in SQLite WAL mode.

## 4. Parallel Content-Addressed Store (`crates/isidore-store`)

- Streams source files in bounded batches, hashes chunks across a Rayon pool
  (4 MiB default chunks, `blake3` default), writes chunks atomically with
  `sync_data()` to `chunks/<digest[:2]>/<digest>`, and indexes manifests in
  SQLite WAL (`state/manifests.sqlite3`).
- `put_chunk` heals corrupted or truncated blobs; `assemble_model` re-verifies
  signatures, revocations, chunk hashes, full-file digests, and runs
  `scan_artifact_deep_as` before atomic rename via `safe_resolve_under`.

## 5. Hardened Transport, SSRF Defense, and Sentinel (`crates/isidore-net`)

- Outbound clients use `build_pq_http_client`: TLS 1.3 preferring
  `X25519MLKEM768` (`rustls` + `aws-lc-rs`) with `webpki-roots`, redirects
  disabled, streaming `read_bounded_bytes` caps, and connect-time
  `SsrfSafeResolver` blocking private, loopback, link-local, metadata, and
  special-use IPv4/IPv6 ranges (including NAT64).
- `--proxy socks5://...` is normalized to `socks5h://...` so `.onion` and peer
  hostnames always resolve remotely (`ATYP=0x03`) with zero local DNS leaks.
- `BoundedSentinel` caps per-source memory in an O(1) LRU cache keyed by
  rotating BLAKE3 hashes in RAM only and issues BLAKE3 PoW challenges on
  Tor-safe loopback.
- `PeerGossipTable` verifies signatures lock-free before acquiring the SQLite
  mutex, pins existing peer keys, and blocks future-timestamp Sybil eviction.

## 6. Audited Servers, Payments, and CLI (`crates/isidore-payments`, `crates/isidore-server`, `crates/isidore-cli`)

- **Swarm node and client (`swarm.rs`):** `axum`/`hyper` HTTP/2 server (with
  optional PQ TLS 1.3 via `bind_tls`), `GlobalConcurrencyLimitLayer`, bounded
  bodies/timeouts, `spawn_blocking` isolation, pinned manifest fetch, corrupt
  peer quarantine, and multi-peer chunk striping.
- **Encrypted paid inference (`inference.rs`, `isidore-payments`):** Signed
  HTTP 402 quotes with EIP-681 URIs, chain-pinned EVM JSON-RPC verification
  (router `Paid` events and byte-aligned calldata binding), atomic SQLite
  replay protection, and authenticated X-Wing E2EE (reply KEM key and 32-byte
  nonce inside AEAD, bound response AAD, and provider response signature).
- **OpenAI privacy gateway (`gateway.rs`):** Local `OPENAI_BASE_URL` proxy with
  fail-closed `max_spend_atomic = 0` default, pinned remote E2EE by default,
  and local attestation enforcement.
