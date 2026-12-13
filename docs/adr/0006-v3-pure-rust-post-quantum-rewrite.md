# ADR 0006: v3 Pure-Rust Post-Quantum Rewrite

- **Status:** Accepted (v3.0.0)
- **Date:** 2026-12-13

## Context

An adversarial security and architecture review of Isidore v2 (`22.7k` lines of
Python in `src/isidore/` plus a partial helper crate in `rust/`) identified
critical flaws that could not be safely patched in place:

1. Unauthenticated remote code execution in `ci_mesh.py` and oversized
   subsystem sprawl (`arsi`, `vcs`, `ci_mesh`, `compute`, `swarms`, `runtime`,
   `reputation`, `ui`) carrying zero production users.
2. Plaintext vault key storage on disk, unauthenticated KEM MITM exposure,
   hand-rolled HTTP/1.1 servers without concurrency/body/timeout bounds,
   DNS-rebinding SSRF, payment replay/front-running hazards, and 1 MiB
   single-threaded chunking overhead.

## Decision

Replace the Python prototype and split `rust/` helper crate with a single
pure-Rust 8-crate workspace (`Cargo.toml`, `crates/*`) compiling to one static
`isid` binary with zero runtime dependencies:

1. **Memory safety:** Every crate enforces `#![forbid(unsafe_code)]` and
   `#![deny(clippy::all)]`.
2. **Post-quantum end to end:** Strict Ed25519 (`verify_strict`), NIST FIPS 204
   `ml-dsa-65`, hybrid `ed25519+ml-dsa-65`, X-Wing (`X25519 + NIST FIPS 203
   ML-KEM-768`) + `HKDF-SHA3-256` + `AES-256-GCM` with authenticated reply KEM
   keys and provider response signatures, PQ TLS 1.3 (`X25519MLKEM768`), and
   parallel `blake3` Merkle trees byte-compatible with
   `spec/conformance_v1.json`.
3. **Fail-closed security boundaries:** Connect-time `SsrfSafeResolver`,
   `socks5://` -> `socks5h://` remote DNS normalization, bounded streaming
   reads, deep structural scanning on both pack and staging assembly
   (`scan_artifact_deep_as`), O(1) SQLite WAL revocations, chain-pinned EVM
   JSON-RPC invoice binding, and fail-closed provider/gateway payment defaults.
4. **Retire legacy v2 bloat:** Remove `src/`, `tests/`, `pyproject.toml`,
   `rust/`, `examples/`, and `amorphous-security.yml` from `main` (preserved on
   tag `v2.0.0`).

## Consequences

- Single 15 MiB static `isid` binary with zero Python or OpenSSL CLI runtime
  dependencies.
- 347 workspace tests (including 8/8 `conformance_v1` cross-language vectors
  and 5/5 live end-to-end tests) pass under `cargo clippy -- -D warnings`.
- Faster hashing/verification (2.81x faster on 16 MiB in-process pack+verify;
  5.29 ms full-CLI 64 MiB Hybrid PQ + BLAKE3 verify) while adding durability
  `fsync`s and deep structural scanning.
