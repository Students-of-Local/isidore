# ADR 0005: Decentralized VCS, Compute/LoRA Mesh, Pi Harness, and P-vs-NP ARSI

- **Status:** Superseded by [ADR 0006](0006-v3-pure-rust-post-quantum-rewrite.md) (v3.0.0)
- **Date:** 2026-12-10

## Context

Even with git mirroring (`scripts/mirror_repo.sh`), relying on a centralized
forge for code distribution, CI checks, or maintainer governance leaves a
single choke point. Meanwhile, self-hosted operators want to:

1. Continue pushing verified updates and rotating maintainers peer-to-peer
   if a centralized GitHub repository is ever pulled.
2. Guarantee mathematically that NO single maintainer (even a founder) can
   push malware, obfuscated backdoors, or untested regressions.
3. Share all or a bounded slice of local GPU/CPU compute for LoRA training,
   P2P inference, and decentralized CI verification.
4. Run verified local models and LoRAs inside a minimal Pi-style harness and
   allow unmodified, quorum-approved ARSI maintainer agents to continuously
   find and patch vulnerabilities or speed up code with zero regressions.

## Decision

1. **Built-in Decentralized Content-Addressed VCS (`src/isidore/vcs.py` + `rust/src/vcs.rs`):**
   Every commit binds a sorted-file Merkle `tree_root` and `parent_hash`,
   synced via `/v1/vcs/head`. Advancing canonical `main` requires:
   - Passing an unbypassable AST + binary-magic malware gate (`scan_source_tree_for_malware`)
     on EVERY commit regardless of author or founder status.
   - M-of-N maintainer quorum signatures (Ed25519, NIST FIPS 204 ML-DSA-65,
     or Hybrid `ed25519+ml-dsa-65`).
   - K-of-M independent Decentralized CI verifier attestations proving
     malware scan pass, test pass, amorphous fuzz pass, and zero regressions.
2. **LoRA Adapters & Bounded Compute Contribution Mesh (`src/isidore/compute.py`):**
   `LoraAdapterSpec` binds LoRA adapters cryptographically to their
   `base_model_merkle_root`. `ComputeSliceOffer` lets any peer advertise a
   bounded GPU percentage (`max_gpu_percent` 1..100), VRAM cap, and roles
   (`inference`, `lora_train`, `ci_verify`, `eval`) settled non-custodially
   via EIP-681 crypto.
3. **Pi-Style Embedded Runtime Harness (`src/isidore/runtime.py`):**
   `PiHarnessRuntime` loads only Merkle-verified, malware-scanned models and
   matching LoRAs, enforces explicit tool allowlists, falls back seamlessly
   to remote crypto-paid `InferenceNode` peers, and computes deterministic
   `agent_bundle_root` digests mirrored in Rust.
4. **P-vs-NP Decentralized ARSI (`src/isidore/arsi.py`):**
   Unmodified autonomous agents prove identity via quorum-approved
   `agent_bundle_root` (`AgentAttestation`), claim work off `ArsiTaskBoard`
   with TTL leases, and submit proof-carrying patches verified in P-time by
   `PvsNPVerifier` (red-first exploit proofs for vulnerabilities, paired
   speedup ratios for optimizations, zero test regressions, and fresh
   amorphous adversarial checks).

## Consequences

- If GitHub disappears, peer nodes continue syncing verified code updates
  and rotating maintainers via M-of-N quorum governance commits.
- A compromised founder key alone cannot push malware or bypass CI.
- Autonomous ARSI agents earn trust strictly through fast, deterministic
  P-time proofs rather than authority.
