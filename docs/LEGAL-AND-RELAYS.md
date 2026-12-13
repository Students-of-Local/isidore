# Legal, Constitutional, Caselaw, and Relay Architecture Notes

*This document summarizes verified U.S. judicial precedents, constitutional
principles, pending and international legislation, and relay/debrid
boundaries that shaped Isidore's engineering design. It is general
informational commentary, not legal advice. Consult qualified counsel for
your jurisdiction and deployment.*

## 1. Verified U.S. Caselaw Reference and Engineering Mapping

Every core boundary in Isidore (zero hosted models, zero PII, neutral
protocol software, fail-closed declarative rulepacks, non-custodial HTTP
402 settlement, and clean-room brand independence) maps directly to
verified U.S. appellate and Supreme Court precedent:

| Case and Citation | Verified Holding / Principle | Isidore Engineering Invariant |
| --- | --- | --- |
| *Van Loon v. Department of the Treasury*, No. 23-50669 (5th Cir. Nov. 26, 2024) | Immutable, unownable protocol code (such as immutable smart contracts) is not "property" subject to IEEPA sanctions; the court applied *Loper Bright* and rejected OFAC deference. | Isidore ships immutable, MIT-licensed open-source protocol software with zero hosted relays, zero admin keys, zero custody, and zero protocol fees. |
| *Loper Bright Enterprises v. Raimondo*, 603 U.S. 369 (2024) | Overruled *Chevron* deference; federal courts must exercise independent judgment when interpreting statutes rather than deferring to agency expansions. | Policy rules are kept explicit and tied to enacted text or published rules in versioned JSON (`policy/*.json`), never hidden in opaque server logic. |
| *West Virginia v. EPA*, 597 U.S. 697 (2022) | Under the Major Questions Doctrine, agencies need clear congressional authorization before asserting sweeping authority of major economic or political significance. | Isidore separates statutory baselines (`trace-act-hr11301.json`) from optional stricter operator policies (`strict-zero-trust.json`, `open-local-only.json`). |
| *FCC v. Fox Television Stations, Inc.*, 567 U.S. 239 (2012) | Fifth Amendment Due Process requires fair notice of what conduct is forbidden or required before civil penalties may be imposed. | Every compute/parameter/origin threshold is human-readable, diffable, cryptographically signable, and evaluated fail-closed locally before transfer. |
| *Sony Corp. of America v. Universal City Studios, Inc.*, 464 U.S. 417 (1984) | Neutral distribution technology capable of substantial noninfringing uses does not create secondary liability merely because third parties could misuse it. | Isidore is a general-purpose content-addressed Merkle verification, compliance-gating, and P2P inference framework built for lawful open weights and local AI. |
| *MGM Studios, Inc. v. Grokster, Ltd.*, 545 U.S. 913 (2005) | Actively inducing unlawful use (through marketing, circumvention tooling, or business models built on infringement) destroys *Sony* protection. | Isidore prohibits circumvention features, hosts zero third-party weights, runs zero trackers, and enforces fail-closed compliance checks on covered tiers. |
| *Junger v. Daley*, 209 F.3d 481 (6th Cir. 2000); *Universal City Studios, Inc. v. Corley*, 273 F.3d 429 (2d Cir. 2001); *Bernstein v. U.S. Dept. of Justice*, 176 F.3d 1132 (9th Cir. 1999) *(panel opinion withdrawn on grant of rehearing en banc)* | Computer source code is expressive speech protected by the First Amendment, though *Corley* distinguished functional anti-circumvention exploits subject to content-neutral DMCA limits. | Publishing clean-room cryptographic verification, P2P transport, and policy software without hosting regulated weights or circumvention tools stays squarely inside protected software publication. |
| *McIntyre v. Ohio Elections Commission*, 514 U.S. 334 (1995); *NAACP v. Alabama*, 357 U.S. 449 (1958); *Watchtower Bible & Tract Society of New York, Inc. v. Village of Stratton*, 536 U.S. 150 (2002) | First Amendment protections for anonymous speech and association limit compelled real-name registration and blanket licensing permits for ordinary expression. | Uncovered `open` local models require zero account, zero ID, and zero token; regulated `covered` transfers accept blinded zero-PII attestations so peer networks never build real-name dossiers. |
| *Carpenter v. United States*, 585 U.S. 296 (2018) *(limiting Smith v. Maryland, 442 U.S. 735 (1979) and United States v. Miller, 425 U.S. 435 (1976))* | While *Carpenter* narrowed the Third-Party Doctrine for pervasive digital location tracking, personal dossiers stored on commercial platforms still create severe privacy and subpoena exposure. | Peer nodes store zero names, zero emails, zero government IDs, zero prompts, and zero IP-to-identity logs. Compliance receipts record only opaque salted hex commitments. |
| *Jack Daniel's Properties, Inc. v. VIP Products LLC*, 599 U.S. 140 (2023) | Using another company's mark as a source identifier loses automatic *Rogers* First Amendment immunity and faces standard likelihood-of-confusion trademark scrutiny. | Isidore uses an original St. Isidore liturgical navy-and-gold seal (`assets/brand/`), distinct CLI commands (`isid`), distinct wire headers (`X-Isidore-*`), and explicit non-affiliation notices. |
| *New Kids on the Block v. News America Publishing, Inc.*, 971 F.2d 302 (9th Cir. 1992) | Nominative fair use permits naming third-party trademarks solely to identify compatibility when no more of the mark is used than necessary and no sponsorship is implied. | Third-party product names (such as Rainbow Wallet, MetaMask, Ollama, vLLM, and llama.cpp) appear solely in plain text to describe technical interoperability, with zero third-party logos or implied endorsement. |

## 2. Adapting to Pending and Future Laws Without Rewrites

Legislation affecting AI weights, compute thresholds, and cryptography will
continue to evolve across U.S. federal, U.S. state, and international
jurisdictions:

- **U.S. TRACE Act (H.R. 11301, introduced Dec 9, 2026):** Targets covered
  foreign-adversary models, offensive cyber capabilities, and Commerce-defined
  frontier thresholds (`policy/trace-act-hr11301.json`).
- **EU AI Act General-Purpose AI (Regulation (EU) 2024/1689, Art. 51):**
  Establishes a `10^25` FLOPs cumulative training compute presumption for
  systemic-risk GPAI models (`policy/eu-ai-act-gpai.json`).
- **Future national, state, or sectoral rules:** Operators running across
  multiple jurisdictions compose any number of rulepacks using strictest-wins
  lattice composition (`isid policy compose trace-act-hr11301 eu-ai-act-gpai`
  or repeatable `--policy` flags on `serve`, `provide`, `publish`, and `pull`).
  Rulepacks support Ed25519 and post-quantum NIST FIPS 204 signatures
  (`sign_policy_dict` / `verify_policy_signature`) so compliance updates can be
  distributed and verified without trusting a central server.
- **Fail-closed revocations:** Compromised IAP keys, revoked tokens, or
  retracted publishers are blocked immediately via durable `RevocationList`
  enforcement (`isid attest revoke`) across both Python and Rust implementations.

## 3. End-to-End Privacy and Post-Quantum Resilience

Isidore defends individual and peer privacy against both present-day
correlation attacks and future quantum adversaries ("harvest now, decrypt
later"):

1. **Post-quantum signatures (`ml-dsa-65` and hybrid `ed25519+ml-dsa-65`):**
   Supported natively in both Python (OpenSSL 3.5+ via `cryptography`) and
   the memory-safe Rust core (`fips204` NIST FIPS 204 + `ed25519-dalek`),
   verified byte-for-byte via `spec/conformance_v1.json`. Hybrid mode requires
   both classical Ed25519 and lattice-based ML-DSA-65 verification to succeed.
2. **Post-quantum hash agility (`sha256`, `sha3_256`, `sha512`, `sha3_512`, `blake2b`):**
   Operators can opt into 512-bit hashes (`sha3_512` / `sha512`) for 256-bit
   post-quantum preimage resistance under Grover's algorithm on both Merkle
   roots and blinded subject commitments.
3. **Transport & peer privacy:**
   - TLS 1.2+ minimum (enabling OpenSSL 3.5+ TLS 1.3 hybrid `X25519MLKEM768`
     key exchange automatically with compatible peers/mirrors).
   - Native RFC 1928 SOCKS5h routing (`--proxy socks5h://127.0.0.1:9050`) with
     remote DNS (`ATYP=0x03`) and `.onion` Tor hidden service support.
   - Randomized chunk fetch ordering (`secrets.SystemRandom().shuffle`) to
     reduce sequential traffic-analysis fingerprinting across swarm peers.
   - Neutral `User-Agent: Isidore/1`, sanitized `INTERNAL_ERROR` responses
     with zero stack or filesystem path leakage, SSRF blocking of cloud
     link-local metadata endpoints (`169.254.169.254`, `metadata.google.internal`),
     and zero IP/prompt logging in compliance receipts.

## 4. Debrid Services and Caching Relays

Debrid services and caching relays fetch peer-to-peer content on behalf of
end users and serve cached chunks over HTTPS.

- **Integrity without trust:** Because every Isidore artifact is
  addressed by its domain-separated Merkle root and verified chunk-by-chunk,
  a client never has to trust a caching mirror for integrity. One flipped bit
  triggers immediate SHA-256 rejection and peer quarantine.
- **Liability boundaries:** Operating a centralized commercial debrid cache
  that knowingly stores and monetizes copyrighted or restricted files strips
  away passive-conduit safe harbors. Students of Local operates zero hosted
  debrid or relay servers. Self-hosted community mirrors that want zero
  covered-model attestation duties run with `--policy open-local-only`,
  refusing all covered artifacts fail-closed.
- **No evasion tooling:** Privacy layers (Tor, SOCKS5h, TLS) protect peers
  against passive surveillance and IP harvesting; they do not exempt an
  operator from applicable copyright, export-control, or statutory duties.

## 5. Non-Custodial Crypto Settlement (FinCEN Context)

Isidore's HTTP 402 inference protocol is strictly non-custodial:

- The software never holds user funds, never pools deposits, never operates
  an escrow or treasury, and collects zero protocol fees.
- Payments settle directly from the requester's self-custodied wallet
  (Rainbow Wallet, MetaMask, Rabby, or Coinbase Wallet via EIP-681 URIs) to
  the provider's own EVM address, verified directly against an operator-chosen
  JSON-RPC endpoint.
- Under FinCEN's 2019 Convertible Virtual Currency Guidance (`FIN-2019-G001`)
  and the Fifth Circuit's reasoning in *Van Loon*, publishing non-custodial
  protocol software is distinct from acting as a money transmitter. Individual
  providers earning revenue remain responsible for their own tax reporting,
  sanctions screening, and local compliance.
- Voluntary donations sent to `0x243eeB1ae280044bcAA675185f1907477dfFd6a5`
  are strictly for legal maintenance, compliance tracking, and open-source
  upkeep of the Isidore framework. They do not purchase hosted models,
  relay capacity, or inference compute.
