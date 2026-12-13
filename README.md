<p align="center">
  <img src="assets/brand/primary.svg" width="128" height="128" alt="Isidore logo: circular liturgical navy seal featuring St. Isidore golden halo, vellum bishop miter with inlaid Latin cross, and open codex">
</p>

<h1 align="center">Isidore v3</h1>

<p align="center">
  <a href="https://github.com/Students-of-Local/isidore/actions/workflows/ci.yml"><img src="https://github.com/Students-of-Local/isidore/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-141C2E.svg" alt="MIT License"></a>
  <a href="#support-isidore"><img src="https://img.shields.io/badge/donate-crypto-EAB338.svg" alt="Donate with crypto"></a>
</p>

Isidore (`isid`), named after **St. Isidore of Seville** (Archbishop, author of the *Etymologiae*, and patron saint of the Internet, programmers, and open knowledge), is a memory-safe, post-quantum Rust framework for peer-to-peer AI artifact verification, adaptive multi-jurisdiction compliance policy enforcement, and end-to-end encrypted, crypto-paid peer inference. Every workspace crate compiles with `#![forbid(unsafe_code)]` and `#![deny(clippy::all)]` into a single static `isid` binary with zero runtime dependencies.

**This repository publishes software only: neither the authors nor Students of Local operate any central hub, seed node, tracker, relay, or inference server, host zero models, and collect zero user data. Anyone can build and run their own independent nodes or networks.**

## Why Isidore v3 exists

On December 9, 2026, U.S. Reps. Josh Gottheimer (D-NJ) and John Moolenaar (R-MI) introduced the **TRACE Act (H.R. 11301)**, proposing KYC identity checks on centralized repository platforms for covered AI models. Similar compute-threshold regimes (such as **EU AI Act Art. 51 GPAI** at `10^25` FLOPs) are emerging globally.

Isidore v3 replaces the legacy v1/v2 Python prototype with an audited, pure-Rust workspace built for speed, security, and longevity:

1. **Zero hosted models or PII:** This repository ships MIT-licensed Rust source code, declarative JSON policy packs, cross-language conformance vectors, and original vector art. Operators run their own nodes on their own hardware with zero central servers, zero accounts, and zero telemetry.
2. **Post-quantum cryptography end to end (`isidore-crypto`):** Classical **Ed25519**, native **NIST FIPS 204 ML-DSA-65**, and **Hybrid `ed25519+ml-dsa-65`** signatures; **X-Wing (`X25519 + NIST FIPS 203 ML-KEM-768`)** hybrid post-quantum KEM with `HKDF-SHA3-256 + AES-256-GCM` for end-to-end encrypted inference; parallel **BLAKE3** plus agile hashes (`sha256`, `sha3_256`, `blake2b`, `sha512`, `sha3_512`) verified byte-for-byte against [spec/conformance_v1.json](spec/conformance_v1.json). All secret buffers are wiped on drop via `zeroize`.
3. **Deep artifact malware screening (`isidore-scanner`):** Streaming structural validation for `.gguf`, `.safetensors`, `.onnx`, and `.json` configs. Rejects ELF/PE/Mach-O/WASM/shebang headers, Python pickle protocols 2 through 5, compressed container traps (GZIP/BZIP2/XZ/ZSTD/TAR), polyglot ZIP members, symlinks, and Jinja2 template-injection (SSTI) gadget chains before any weight file is packed.
4. **Adaptive multi-jurisdiction policy lattice (`isidore-policy`):** Compose any number of built-in or custom JSON rulepacks (`trace-act-hr11301`, `eu-ai-act-gpai`, `open-local-only`, `strict-zero-trust`) using commutative strictest-wins lattice rules, verify signed policy updates, enforce recursive zero-PII Compliance Attestation Tokens, and persist revocations and zero-PII receipts in SQLite WAL mode.
5. **Hardened PQ transport and SSRF defense (`isidore-net`):** TLS 1.3 with `X25519MLKEM768` post-quantum key exchange (`rustls` + `aws-lc-rs`), resolve-once DNS-rebinding-proof SSRF blocking (including cloud metadata hosts and obfuscated decimal/hex/octal/IPv4-mapped IPv6 literals), RFC 1928 `socks5h://` remote-DNS connector for `.onion` routing, an O(1)-bounded RAM-only `BoundedSentinel` with BLAKE3 PoW challenges, and SQLite-backed signed peer gossip.
6. **Invoice-bound, replay-proof HTTP 402 payments (`isidore-payments`):** Signed inference quotes with EIP-681 wallet URIs (ETH and USDC on Base, Ethereum, Arbitrum, Optimism, and Polygon), atomic SQLite primary-key replay protection, signed off-chain micropayment vouchers, and hardened EVM JSON-RPC verification that pins `eth_chainId`, checks `min_block_number` and block timestamp, and enforces on-chain `keccak256(invoice_id)` binding.
7. **Parallel content-addressed store (`isidore-store`):** Constant-memory batched Rayon packing with BLAKE3 Merkle trees, atomic temp-file writes, SQLite WAL manifest indexing, and symlink-safe atomic reassembly.
8. **Audited axum/hyper servers and OpenAI gateway (`isidore-server`, `isidore-cli`):** HTTP/2 swarm node and multi-peer striping client with automatic corrupt-peer quarantine, X-Wing E2EE paid inference provider with pinned provider identity verification, and a drop-in OpenAI-compatible local privacy gateway (`OPENAI_BASE_URL=http://127.0.0.1:8787/v1`).

## Workspace architecture

| Crate | Purpose | Key primitives |
| --- | --- | --- |
| `crates/isidore-crypto` | PQ signatures, X-Wing KEM, Merkle hashing, fail-closed validators | `ed25519-dalek`, `fips204`, `fips203`, `x25519-dalek`, `aes-gcm`, `blake3`, `zeroize` |
| `crates/isidore-scanner` | Deep structural malware, polyglot, and SSTI screening | Streaming `.gguf`, `.safetensors`, `.onnx`, `.json`, ZIP/TAR/magic checks |
| `crates/isidore-policy` | Compliance lattice, zero-PII attestations, revocations, receipt ledger | Embedded rulepacks, SQLite WAL `SqliteRevocationStore` and `ReceiptLedger` |
| `crates/isidore-net` | DNS-rebinding-proof SSRF guard, PQ TLS 1.3, SOCKS5h, Sentinel, gossip | `rustls` (`X25519MLKEM768`), RFC 1928 SOCKS5h, `lru` O(1) Sentinel, SQLite gossip |
| `crates/isidore-payments` | HTTP 402 quotes, EIP-681 URIs, vouchers, EVM JSON-RPC verifier | `Keccak256` invoice binding, chain-pinned RPC verifier, atomic `SpentPaymentStore` |
| `crates/isidore-store` | Parallel content-addressed blob store and SQLite WAL manifest index | Rayon BLAKE3 chunking, Merkle proofs, atomic symlink-safe assembly |
| `crates/isidore-server` | Swarm node/client, E2EE paid inference server/client, OpenAI gateway | `axum`/`hyper` HTTP/2, body/concurrency/timeout guards, X-Wing E2EE |
| `crates/isidore-cli` | Single static `isid` binary wiring all 7 library crates | `clap` derive CLI, zero external runtime dependencies |

## Quick start

Requires Rust 1.82 or newer (`cargo` + `rustc`).

```sh
git clone https://github.com/Students-of-Local/isidore.git
cd isidore
cargo build --release --bin isid
```

The static binary is at `./target/release/isid`.

### 1. Inspect post-quantum capabilities and generate keys

```sh
# Print supported hash, signature, KEM, and PQ TLS 1.3 key-exchange groups
./target/release/isid capabilities

# Generate a Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 signing identity (saved mode 0600)
./target/release/isid keygen --kind identity --sig-alg ed25519+ml-dsa-65 --out ~/.isidore/id.key.json

# Generate an X-Wing (X25519 + NIST FIPS 203 ML-KEM-768) encryption keypair
./target/release/isid keygen --kind kem --out ~/.isidore/kem.key.json
```

### 2. Deep-scan, publish, verify, and serve a local model

```sh
# Deep-scan a model artifact before publishing (exits non-zero if unsafe)
./target/release/isid scan ./my-model.gguf

# Pack with BLAKE3 + Hybrid PQ signature into the local content-addressed store
./target/release/isid publish ./my-model.gguf \
  --id local/my-model-8b \
  --origin US \
  --params 8.0 \
  --hash-alg blake3 \
  --key ~/.isidore/id.key.json

# Verify manifest structure, publisher signature, Merkle root, and every local chunk
./target/release/isid verify-manifest local/my-model-8b --check-chunks

# Compose U.S. TRACE Act + EU AI Act GPAI policies using strictest-wins lattice rules
./target/release/isid policy-compose trace-act-hr11301 eu-ai-act-gpai

# Serve verified chunks over HTTP/2 with composed policies active
./target/release/isid serve \
  --host 127.0.0.1 \
  --port 7744 \
  --policy trace-act-hr11301 \
  --policy eu-ai-act-gpai

# Pull and atomically reassemble from one or more peers (add --proxy socks5h://127.0.0.1:9050 for Tor)
./target/release/isid pull local/my-model-8b \
  --peer http://127.0.0.1:7744 \
  --allow-private \
  --out ./verified-model
```

### 3. Run X-Wing PQ E2EE, HTTP 402 crypto-paid peer inference

```sh
# Provider: wrap a local llama-server/Ollama/vLLM upstream, require X-Wing E2EE, accept USDC on Base
./target/release/isid provide \
  --host 127.0.0.1 \
  --port 7755 \
  --backend openai \
  --upstream-url http://127.0.0.1:8080 \
  --require-e2ee \
  --payout-address 0xYourProviderAddressHere \
  --asset USDC \
  --chain-id 8453 \
  --price-per-1k 50000 \
  --rpc-url https://mainnet.base.org

# Requester: fetch a signed HTTP 402 quote containing an EIP-681 payment URI
./target/release/isid quote local/my-model-8b \
  --provider http://127.0.0.1:7755 \
  --max-tokens 256 \
  --allow-private

# Requester: send an X-Wing PQ E2EE inference call with pinned provider identity key
./target/release/isid infer local/my-model-8b \
  --provider http://127.0.0.1:7755 \
  --prompt "Explain content-addressed Merkle trees." \
  --encrypt \
  --provider-pubkey <PROVIDER_PUBLIC_KEY_B64> \
  --allow-private
```

### 4. Drop-in OpenAI-compatible privacy gateway

```sh
# Point any OpenAI SDK, IDE, or agent at http://127.0.0.1:8787/v1 (X-Wing E2EE on by default)
./target/release/isid gateway \
  --host 127.0.0.1 \
  --port 8787 \
  --provider http://127.0.0.1:7755 \
  --provider-pubkey <PROVIDER_PUBLIC_KEY_B64> \
  --encrypt \
  --allow-private
```

## Running tests and verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Open Standard Specification

Isidore is designed as an open, language-neutral standard so independent teams can build interoperable implementations in Rust, Go, TypeScript, Python, Swift, or Zig:

- [Isidore Open Standard Specification (RFC 2119)](spec/ISIDORE-SPEC-v1.md): Normative wire, cryptographic (`ed25519` `verify_strict`, FIPS 204 `ml-dsa-65`, hybrid `ed25519+ml-dsa-65`, IETF `draft-connolly-cfrg-xwing-kem` `ek_M || ek_X` E2EE, PQ TLS 1.3 `X25519MLKEM768`, parallel `blake3` Merkle trees), compliance lattice, and HTTP 402 + EIP-681 requirements.
- [Conformance & Certification Guide](spec/CONFORMANCE.md): Three-level certification matrix and mandatory negative/fail-closed test suite for independent implementations.
- [Machine-Readable JSON Schemas (Draft 2020-12)](spec/schemas/): Formal schemas for manifests, policy rulepacks, zero-PII attestation tokens, signed KEM advertisements, HTTP 402 invoices, payment proofs, and signed peer announcements.
- [Cross-Language Conformance Vectors](spec/conformance_v1.json): Byte-for-byte test vectors enforced in CI.
- [Open Standard v3.1 Conformance Vectors](spec/conformance_v3.json): Signed invoices, KEM advertisements, peer announcements, and mandatory negative vectors enforced in CI.

```sh
./target/release/isid conformance
./target/release/isid conformance --kind manifest --verify-file ./manifest.json
```

## Documentation

- [Wire Protocol Overview](docs/PROTOCOL.md): Versioned HTTP routes, `/v1/capabilities`, post-quantum `ml-dsa-65` and hybrid `ed25519+ml-dsa-65` encoding, Merkle math, EIP-681 invoices, and error codes.
- [Security Policy](SECURITY.md): Vulnerability reporting, v3 security invariants, and honest threat-model limits.
- [Architecture](docs/ARCHITECTURE.md): Merkle chunking, wire protocol, and zero-PII attestation flow.
- [P2P Inference and Crypto Payments](docs/INFERENCE.md): HTTP 402 settlement, EIP-681 URIs, ETH/USDC JSON-RPC verification, and replay defense.
- [Compliance Model](docs/COMPLIANCE.md): Proposed TRACE Act (H.R. 11301) scope, EU AI Act GPAI composition, and adaptive JSON policy packs.
- [Legal, Constitutional, Caselaw, and Relay Notes](docs/LEGAL-AND-RELAYS.md): Verified U.S. caselaw engineering table, pending and international laws, and relay boundaries.
- [Decentralization](docs/DECENTRALIZATION.md): Peer discovery, Tor/SOCKS5h routing, and multi-forge git mirroring via `scripts/mirror_repo.sh`.

## Support Isidore

Voluntary crypto donations to the address below are used **solely for the legal maintenance, compliance policy tracking, and open-source software upkeep of the Isidore framework**. Donations do not purchase hosted models, relay capacity, inference compute, or special access, and Isidore operates no hosted infrastructure.

Accepted on Ethereum and EVM-compatible networks (ETH, USDC, Base, Arbitrum, Optimism, Polygon; compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet):

```text
0x243eeB1ae280044bcAA675185f1907477dfFd6a5
```

- Verify on [Etherscan](https://etherscan.io/address/0x243eeB1ae280044bcAA675185f1907477dfFd6a5)
- Print from the CLI anytime with `isid donate`

## Legal and Trademark Notice

Isidore is an independent open-source software framework published by Students of Local under the MIT License. Neither the authors nor Students of Local operate hosted nodes, relays, trackers, or inference endpoints, host zero AI models, and store zero personal data. Isidore is **not affiliated with, endorsed by, or sponsored by any third-party AI platform or wallet provider**. All third-party product names mentioned in documentation (such as Ollama, vLLM, llama.cpp, Rainbow Wallet, and MetaMask) are trademarks of their respective owners and are referenced solely to describe technical interoperability. Nothing in this repository constitutes legal advice; operators are responsible for complying with applicable laws in their jurisdiction.

## License

MIT. See [LICENSE](LICENSE).
