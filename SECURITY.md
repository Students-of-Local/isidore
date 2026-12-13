# Security Policy

## Reporting a Vulnerability

Report security bugs privately using GitHub Security Advisories on
`Students-of-Local/isidore`. Do not open a public issue for an
unpatched vulnerability.

Include a minimal reproduction (test case or CLI command), the affected
crate and version, and the security boundary bypassed. We target an
initial response within 72 hours.

## Isidore v3 Security Boundaries

Isidore v3 is a pure-Rust workspace (`#![forbid(unsafe_code)]` and
`#![deny(clippy::all)]` across all 8 crates) enforcing eight
defense-in-depth invariants:

1. **Audited post-quantum cryptography and memory hygiene.**
   Signatures use `ed25519-dalek` and NIST FIPS 204 `fips204` (`ML-DSA-65`
   and hybrid `ed25519+ml-dsa-65`). End-to-end encrypted inference uses
   the X-Wing hybrid KEM (`x25519-dalek` + NIST FIPS 203 `fips203`
   `ML-KEM-768`) combined with `HKDF-SHA3-256` and `AES-256-GCM`. Transport
   TLS 1.3 prefers `X25519MLKEM768` via `rustls` + `aws-lc-rs`. Secret key
   material is wrapped in `zeroize::Zeroizing` buffers and wiped on drop.
   Unknown algorithms fail closed.
2. **MITM-proof encrypted inference with pinned provider identities.**
   Providers sign short-lived X-Wing KEM advertisements with their
   long-term identity key. Clients verify the signature, timestamp window,
   and pinned `--provider-pubkey` before encrypting prompts. Responses are
   sealed to a fresh per-request client ephemeral X-Wing keypair with
   distinct request/response AEAD associated data.
3. **Zero-trust Merkle chunk transfers and peer quarantine.**
   Every chunk pulled from a peer is hashed (`BLAKE3`, `SHA-256`, or other
   declared manifest algorithm) and verified against the signed manifest's
   chunk digest, size, and Merkle root before persistence or atomic
   assembly. Peers serving corrupt or mis-sized chunks are quarantined
   automatically.
4. **Deep structural malware, polyglot, and SSTI screening.**
   `isidore-scanner` rejects unsafe serialization formats (`.pkl`, `.pt`,
   `.pth`, `.ckpt`, `.bin`, `.joblib`, `.dill`), executable magic headers
   (ELF, PE/MZ, Mach-O, WASM, shebang), Python pickle protocols 2 through 5,
   compressed containers (GZIP, BZIP2, XZ, ZSTD, TAR), ZIP polyglots and
   traversal members, symlinks, malformed `.gguf`/`.safetensors`/`.onnx`
   structures, and Jinja2 template-injection gadget chains. Manifest paths
   reject `..`, absolute paths, backslashes, drive prefixes, NUL bytes,
   and symlink escapes via `safe_resolve_under`.
5. **DNS-rebinding-proof SSRF guard and Tor/SOCKS5h isolation.**
   Outbound connections validate peer URLs statically, reject cloud
   metadata hosts (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`,
   `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`) and
   obfuscated numeric IP literals, resolve DNS once, validate every
   resolved IP address, and dial only validated socket addresses.
   `socks5h://` sends remote hostnames (`ATYP=0x03`) directly to the proxy
   so `.onion` lookups never leak to local DNS.
6. **Zero-PII compliance attestations, durable revocations, and receipts.**
   `ComplianceAttestationToken::from_json_strict` recursively rejects
   forbidden personal identity keys (`name`, `email`, `phone`, `ssn`,
   `passport`, `address`, `dob`, `ip`, `ip_address`, `government_id`, and
   variants) at any nesting depth. Revocations and zero-PII receipts are
   persisted in SQLite WAL mode and fail closed.
7. **Invoice-bound, replay-proof HTTP 402 crypto settlement.**
   Every payment proof is recorded atomically via SQLite `PRIMARY KEY`
   uniqueness in `SpentPaymentStore`. `EvmJsonRpcVerifier` pins
   `eth_chainId` to the invoice chain, rejects historical replays via
   `min_block_number` and block timestamp checks, and requires on-chain
   `keccak256(invoice_id)` binding (calldata memo or pinned payment-router
   `Paid` event) to prevent front-running.
8. **Bounded server resources and zero-IP-persistence Sentinel.**
   All axum HTTP servers enforce strict request body limits, concurrency
   caps, and timeouts. `BoundedSentinel` tracks abuse in an O(1)-bounded
   LRU cache keyed by rotating BLAKE3-keyed hashes in RAM only, using
   BLAKE3 PoW challenges on Tor-safe loopback so shared Tor circuits are
   not hard-banned.

## Honest Threat-Model Limits

- **Network anonymity requires Tor or another external anonymity layer.**
  Direct TCP/HTTP connections expose your IP address to connected peers.
  Route outbound traffic through Tor with `--proxy socks5h://127.0.0.1:9050`.
- **X-Wing E2EE protects prompts in transit, not from the inference provider.**
  To run model inference, the provider must decrypt your prompt in its own
  memory. Use pinned provider keys (`--provider-pubkey`), trusted peers, or
  local execution when prompts must never leave your hardware.
- **Public EVM payments are visible on-chain.**
  On-chain ETH and USDC settlements are permanently recorded on public
  blockchains. Off-chain signed micropayment vouchers avoid per-request
  on-chain visibility between cooperative peers.
- **Compliance Attestation Tokens separate identity from model peers, not from lawful process.**
  Tokens hide personal identity from model peers and hubs, while an
  off-network Identity Attestation Provider may still be compelled to
  respond to lawful legal process in its jurisdiction.
- **Software cannot override a court order or platform terms of service.**
  This repository stores zero model weights and zero user PII, and ships
  `scripts/mirror_repo.sh` for multi-forge mirroring and offline bundles.
