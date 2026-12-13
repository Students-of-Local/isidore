# Isidore Conformance and Certification v1.0

This document defines how an independent implementation in any language is tested and certified against the Isidore Open Standard v1.0. It is normative for certification. It does not replace `spec/ISIDORE-SPEC-v1.md`; where this document and the specification disagree, the specification governs.

## 1. Conformance Claims

An implementation claims conformance at one or more levels:

| Level | Name | Required capability |
| --- | --- | --- |
| 1 | Core Crypto and Manifests | Canonical JSON, all digest algorithms, Merkle trees and proofs, blinded commitments, all signature algorithms, manifest verification |
| 2 | Compliance and Deep Scanning | Rulepack parsing and composition, fail-closed evaluation, zero-PII attestations, revocation, receipt ledger, deep artifact scanning |
| 3 | Full PQ Network, E2EE and Settlement | X-Wing envelopes, KEM advertisements, E2EE inference, HTTP 402 invoices, EIP-681, payment proofs, replay protection, chain-pinned EVM verification, SSRF, SOCKS5h, gossip, Sentinel |

Levels are cumulative. A Level 3 claim includes Levels 1 and 2. A certification statement MUST name the level, the implementation version, the language, the commit or release hash, and the date of the run. A claim of Level 3 or "fully compliant" requires a completed Level 3 report and retained test logs; a lower-level claim names its level and does not imply the higher levels.

A claim of conformance is a claim about observable behavior, not about internal design. An implementation that passes every test at a level but adds stricter local policy MAY still claim the level, provided the stricter behavior does not reject a valid positive vector required by this document.

## 2. Certification Inputs

Every run uses these repository artifacts:

1. `spec/ISIDORE-SPEC-v1.md`, the normative specification.
2. `spec/conformance_v1.json`, the cross-language vector file.
3. `spec/schemas/manifest.schema.json`.
4. `spec/schemas/policy-rulepack.schema.json`.
5. `spec/schemas/attestation-token.schema.json`.
6. `spec/schemas/kem-advertisement.schema.json`.
7. `spec/schemas/invoice.schema.json`.
8. `spec/schemas/payment-proof.schema.json`.
9. `spec/schemas/peer-announcement.schema.json`.
10. The four built-in rulepacks under `policy/`: `trace-act-hr11301.json`, `eu-ai-act-gpai.json`, `open-local-only.json`, and `strict-zero-trust.json`.

The vector file contains these top-level sections:

- `protocol_version`
- `canonical_json`
- `blinded_commitments`
- `merkle`
- `signatures` with blocks `ed25519`, `ml-dsa-65`, and `ed25519+ml-dsa-65`
- `eip681`
- `hybrid_pq_attestation`
- `signed_composed_policy`
- `vcs_quorum_and_courage`

Every section that applies to the claimed level MUST be consumed. Level 1 consumes `protocol_version`, `canonical_json`, `blinded_commitments`, `merkle`, and `signatures`. Level 2 additionally consumes `hybrid_pq_attestation` and `signed_composed_policy`, plus `vcs_quorum_and_courage` when the implementation supports governance bundles. Level 3 additionally consumes `eip681`. An implementation MUST NOT skip an applicable section because it is inconvenient, because it requires a dependency, or because it is outside the implementation's primary use.

## 3. Harness Requirements

The test harness MUST:

1. Read the vector file as UTF-8 JSON and fail on any parse error.
2. Compare canonical JSON byte-for-byte, not semantically. A semantically equal object with different bytes fails.
3. Decode and encode base64 with canonical padding for producers; accept padded and unpadded URL-safe base64 for headers where the specification allows it.
4. Treat a verification function returning false as a rejection. A thrown error on malformed input is also a rejection unless the test expects a specific success.
5. Retain the raw output and exit status of every test.
6. Run every negative test in isolation, with a control positive test immediately before it, so a harness bug cannot masquerade as a secure rejection.
7. Report a test as failed if the implementation crashes, hangs, or exits non-zero on a positive test.
8. Report a test as failed if the implementation accepts a negative test.

The harness MUST NOT patch the vectors, normalize them, or relax comparisons. If a vector appears wrong, the run stops and the discrepancy is reported; it is not silently corrected.

## 4. Schema Validation Procedure

Every schema is a JSON Schema Draft 2020-12 document. Certification requires:

1. Every `.schema.json` file parses as JSON. Run:

```sh
for f in spec/schemas/*.schema.json; do
  python3 -m json.tool "$f" > /dev/null || exit 1
done
```

2. Every schema declares `"$schema": "https://json-schema.org/draft/2020-12/schema"`.
3. Every schema validates against the Draft 2020-12 meta-schema with a validator that supports that dialect. Run one of:

```sh
check-jsonschema --check-metaschema spec/schemas/*.schema.json
```

```sh
python3 - <<'PY'
import json, glob
from jsonschema import Draft202012Validator
meta = Draft202012Validator.META_SCHEMA
for path in glob.glob("spec/schemas/*.schema.json"):
    schema = json.load(open(path))
    Draft202012Validator(meta).validate(schema)
    print("metaschema ok", path)
PY
```

4. Canonical positive fixtures MUST validate. At minimum, the harness constructs:
   - A manifest built from a vector Merkle root with one file and one chunk.
   - Each of the four built-in rulepacks.
   - The `hybrid_pq_attestation.token` object.
   - A KEM advertisement built from a generated X-Wing key with a 600-second TTL.
   - The invoice implied by each `eip681` vector.
   - A signed voucher proof and an on-chain proof.
   - An ed25519 peer announcement with and without a KEM key.
5. Canonical negative fixtures MUST be rejected by the schema or by the semantic validator that follows it:
   - A manifest with schema major `2`.
   - A manifest with a `..` path component.
   - A rulepack with assurance `gold`.
   - A token with a scope `delete`.
   - A KEM advertisement with a 100-byte public key.
   - An invoice with a 39-hex-digit address.
   - A voucher proof with an empty `voucher_id`.
   - A peer announcement with a duplicate service or a fourth service.

Schema validation is necessary but not sufficient. A document that validates MUST still pass the semantic checks in the specification, including signature verification, Merkle recomputation, time windows, and cross-field rules. Conversely, the schemas define canonical producer output. A conforming reader MAY accept additional non-canonical forms that the specification explicitly permits, such as uppercase algorithm identifiers, numeric strings for integer fields, or unpadded base64 headers, but a producer MUST emit the canonical form.

## 5. Level 1: Core Crypto and Manifests

### 5.1 Positive Checklist

| ID | Test | Pass condition |
| --- | --- | --- |
| L1-P01 | Canonical JSON vector | `canonical_json.input` encodes exactly to `canonical_json.expected_ascii` |
| L1-P02 | ASCII escaping | `café` becomes `caf\u00e9`; U+1F600 becomes `\ud83d\ude00`; U+0001, newline, tab, quote, backslash and slash encode as specified |
| L1-P03 | Nested key ordering | Keys sort at every depth, including objects inside arrays |
| L1-P04 | Hash known-answer tests | All six algorithms match the `abc` vectors in section 3.1 of the specification |
| L1-P05 | Merkle roots | All five roots in `merkle.roots` match for the five leaves |
| L1-P06 | Single and empty Merkle roots | One-leaf root equals the leaf hash; empty root equals `H("isidore:merkle:empty")` |
| L1-P07 | Merkle proofs | For 0 through 9 leaves, every index proves and verifies; odd tails duplicate correctly |
| L1-P08 | Blinded commitments | Both `sha256` and `sha3_512` digests match the vector with the fixed salt |
| L1-P09 | Signature verification | Every block in `signatures` verifies with its published key and algorithm |
| L1-P10 | Signature round trip | Generate, sign and verify for `ed25519`, `ml-dsa-65`, and `ed25519+ml-dsa-65` |
| L1-P11 | Manifest round trip | Serialize and parse a hybrid-signed manifest with `blake3`; signature and root still verify |
| L1-P12 | Manifest schema | A valid manifest validates against `manifest.schema.json` |

### 5.2 Mandatory Negative Tests

Every item below MUST be rejected.

| ID | Test |
| --- | --- |
| L1-N01 | Canonical JSON input with duplicate member names |
| L1-N02 | Input that is not valid UTF-8 |
| L1-N03 | NaN, Infinity, or `-Infinity` in a numeric position |
| L1-N04 | Unknown `hash_alg`, including `md5`, `sha1`, and the empty string |
| L1-N05 | Unknown `sig_alg`, including `rsa`, `ecdsa`, and the empty string |
| L1-N06 | Ed25519 small-order identity public key with a forged signature |
| L1-N07 | Hybrid signature with a valid Ed25519 half and a corrupted ML-DSA-65 half, and the reverse |
| L1-N08 | A signature from one algorithm presented under a different algorithm identifier |
| L1-N09 | Manifest whose recomputed Merkle root differs from `merkle_root` |
| L1-N10 | Manifest with one signature byte flipped |
| L1-N11 | Manifest path containing `..` as a component |
| L1-N12 | Manifest path that starts with `/`, contains a backslash, a colon, a NUL, `//`, a trailing `/`, or an empty component |
| L1-N13 | Manifest with duplicate file paths |
| L1-N14 | Manifest whose file size does not equal the sum of its chunk sizes |
| L1-N15 | Digest of 63, 65, or 127 hex characters, or non-hex characters |
| L1-N16 | Manifest with `schema_version` major `2`, `0`, or a malformed value |
| L1-N17 | Model identifier with three segments, a leading `-`, a space, a backslash, a segment over 64 characters, or a bare 64-character hex digest with no slash |
| L1-N18 | Declared file sizes that overflow unsigned 64-bit |
| L1-N19 | Manifest signed by a revoked publisher, by raw key and by 16-hex fingerprint |
| L1-N20 | Manifest whose `merkle_root` is uppercase hexadecimal |
| L1-N21 | Manifest claiming a non-empty signature that does not verify |

### 5.3 Level 1 Completion

Level 1 passes only when all L1-P and L1-N tests pass, all schema commands in section 4 pass for the manifest schema, and the harness retains a byte comparison for every canonical JSON test. A semantic JSON equality check is not a pass.

## 6. Level 2: Compliance and Deep Scanning

### 6.1 Positive Checklist

| ID | Test | Pass condition |
| --- | --- | --- |
| L2-P01 | Built-in rulepacks | All four parse, with the expected `policy_id`, `block_unsafe_weight_formats = true`, and `fail_closed_on_missing_metadata = true` |
| L2-P02 | Composition | EU plus TRACE yields 100.0 parameters, 25.0 compute exponent, `kyc_l1`, 86400 TTL, countries `CN, IR, KP, RU` |
| L2-P03 | Commutativity | Composing in reverse order yields identical canonical JSON |
| L2-P04 | Conformance policy | The composed policy matches `signed_composed_policy.policy` and the signature verifies with the published signer key |
| L2-P05 | Identity composition | A single-element composition returns the input unchanged |
| L2-P06 | Open evaluation | A 7B model at 22 exponent from US with no covered category is `open` |
| L2-P07 | Covered evaluation | A covered origin, a frontier threshold, or a covered category yields `covered` with the correct attestation flag |
| L2-P08 | Blocked evaluation | Unsafe files and `refuse_all_covered_models` yield `blocked` |
| L2-P09 | Fail-closed metadata | Missing origin, null parameters, NaN parameters, and non-finite compute yield `covered` |
| L2-P10 | Attestation issuance | Issue and verify a token for each signature algorithm |
| L2-P11 | Conformance token | The `hybrid_pq_attestation.token` verifies at the published `now` for `download` at `kyc_l2` |
| L2-P12 | Header round trip | URL-safe base64 header round-trips, padded and unpadded, with normalized commitment and `sig_alg` |
| L2-P13 | Revocation semantics | Token, exact issuer key, issuer wildcard, raw publisher key, and publisher fingerprint all block verification |
| L2-P14 | Receipt ledger | A receipt contains the exact zero-PII field set and no forbidden key |
| L2-P15 | Scanner positives | Valid GGUF, safetensors, ONNX JSON, and JSON fixtures scan safe |

### 6.2 Mandatory Negative Tests

| ID | Test |
| --- | --- |
| L2-N01 | Empty composition |
| L2-N02 | Unknown built-in rulepack name |
| L2-N03 | Signed policy with a tampered body |
| L2-N04 | Signed policy under an untrusted public key |
| L2-N05 | Rulepack with no `policy_signature` when a trusted key set is configured |
| L2-N06 | Attestation token with a forbidden PII key at top level, in a nested object, inside an array, and in uppercase |
| L2-N07 | Attestation token whose root is a string or an array |
| L2-N08 | Revoked token, revoked exact issuer key, and revoked issuer wildcard |
| L2-N09 | Token from an issuer or key id absent from the trusted registry |
| L2-N10 | Token with a tampered signature, including one flipped bit in each algorithm half |
| L2-N11 | Token with `jurisdiction_cleared = false` |
| L2-N12 | Token whose scopes omit the required action |
| L2-N13 | Token whose assurance rank is below the required minimum |
| L2-N14 | Token issued more than 120 seconds in the future |
| L2-N15 | Expired token, including exactly at expiry |
| L2-N16 | Token lifetime above the policy maximum, including one second over |
| L2-N17 | Attestation header over 24,576 encoded bytes, rejected before decoding |
| L2-N18 | Attestation header decoding to more than 16,384 bytes |
| L2-N19 | Attestation header with malformed base64 or malformed JSON |
| L2-N20 | Scanner rejection of ELF, PE/MZ, Mach-O, Java class, WebAssembly, and shebang files regardless of extension |
| L2-N21 | Scanner rejection of pickle protocols 0, 1, 2, 3, 4, and 5, including a protocol stream hidden behind pickle no-ops |
| L2-N22 | Scanner rejection of GZIP, BZIP2, XZ, ZSTD, TAR, and polyglot ZIP members |
| L2-N23 | Scanner rejection of symlinks and non-regular files |
| L2-N24 | Scanner rejection of Jinja2 template-injection gadgets |
| L2-N25 | Scanner rejection of a file whose bytes contradict its declared format |
| L2-N26 | Receipt or ledger attempt that would insert a forbidden PII key |
| L2-N27 | Composition input containing an empty `policy_id` when the implementation requires a non-empty one |

### 6.3 Level 2 Completion

Level 2 passes only when Levels 1 and 2 pass, all schemas for the manifest, rulepack, and attestation token validate and reject their negative fixtures, and the implementation demonstrates recursive PII rejection at three depths. A top-level-only PII check is a Level 2 failure even if every other test passes.

## 7. Level 3: Full PQ Network, E2EE and HTTP 402 Settlement

### 7.1 Positive Checklist

| ID | Test | Pass condition |
| --- | --- | --- |
| L3-P01 | X-Wing key generation | Public key is 1216 bytes with the normative `pk_M || pk_X` order; fingerprint is 16 lowercase hex |
| L3-P02 | Envelope round trip | Bytes and canonical JSON round-trip through seal and open with the same AAD |
| L3-P03 | Advertisement | Sign and verify a 600-second advertisement; maximum TTL of 86,400 is accepted |
| L3-P04 | Pinning | Verification succeeds with the pinned identity key and at the maximum permitted clock skew |
| L3-P05 | Invoice issuance | Invoice is signed, bound and priced; `invoice_hash` equals `keccak256(invoice_id)`; a non-zero `min_block_number` is covered by the signature |
| L3-P06 | EIP-681 vectors | Both `eip681` vectors match byte-for-byte; all five canonical USDC contracts resolve |
| L3-P07 | Invoice wire round trip | Parsing the wire form preserves the signable payload and verifies the signature |
| L3-P08 | Voucher | A signed voucher verifies with a trusted key and, when configured, with any valid key |
| L3-P09 | Payment header | URL-safe base64 round trip, with padded and unpadded input accepted |
| L3-P10 | Replay store | Concurrent redemption of one key yields exactly one success and one replay error |
| L3-P11 | EVM verifier | ETH, USDC, router `Paid`, and calldata memo settlement all verify against a mock RPC |
| L3-P12 | E2EE exchange | A full encrypted request and response round trip verifies the nonce, AAD, and provider signature |
| L3-P13 | Gossip round trip | Sign, verify, merge, discover, persist, and reload a peer announcement |
| L3-P14 | SSRF acceptance | Public HTTPS peers and `.onion` v3 peers are accepted by the URL validator |
| L3-P15 | SOCKS5h | A domain target is sent to a mock proxy as `ATYP=0x03` and never resolved locally |
| L3-P16 | Sentinel | Table remains bounded; a valid PoW answer is accepted and an invalid one is rejected |

### 7.2 Mandatory Negative Tests

| ID | Test |
| --- | --- |
| L3-N01 | Envelope opened with the wrong recipient key |
| L3-N02 | Tampered ML-KEM ciphertext, ephemeral X25519 key, or AES-GCM ciphertext |
| L3-N03 | Wrong or tampered AAD, including a non-empty AAD replaced by an empty one and the reverse |
| L3-N04 | Zero X25519 public key and zero X25519 shared secret |
| L3-N05 | X-Wing public key of 32, 64, 1215, or 1217 bytes |
| L3-N06 | Unsupported KEM identifier |
| L3-N07 | Advertisement that is expired, future-dated beyond 120 seconds, inverted, or valid for more than 86,400 seconds |
| L3-N08 | Advertisement with a mismatched `peer_id`, swapped KEM key, swapped identity key, tampered signature, or pin mismatch |
| L3-N09 | Invoice with a tampered amount, an expired window, a wrong provider key, or an unsupported signature algorithm |
| L3-N10 | Invoice amount that overflows the canonical JSON integer range |
| L3-N11 | Voucher that underpaids, names the wrong invoice, chain, asset, or recipient, uses an untrusted payer key, or has a bad signature |
| L3-N12 | Duplicate on-chain transaction and duplicate voucher redemption |
| L3-N13 | RPC chain id that differs from the invoice chain id |
| L3-N14 | Transaction mined before `min_block_number` |
| L3-N15 | Transaction with fewer than the required confirmations |
| L3-N16 | Block timestamp before issuance minus the allowed clock skew |
| L3-N17 | Transaction with no calldata memo and no trusted router event when binding is required |
| L3-N18 | Reverted transaction with status other than `0x1` |
| L3-N19 | ERC-721 transfer log or a log with a non-canonical topic count counted as payment |
| L3-N20 | Encrypted request missing the reply key, missing or malformed nonce, or using an unsupported reply algorithm |
| L3-N21 | Response with the wrong nonce, a missing provider signature, or an invalid provider signature |
| L3-N22 | Peer announcement with an invalid service, duplicate services, zero sequence, out-of-bounds TTL, future timestamp beyond 300 seconds, expired TTL, bad signature, or SSRF-invalid URL |
| L3-N23 | Peer announcement with a stale sequence or a changed public key for an existing peer id |
| L3-N24 | Sybil flood against a full gossip table; no honest peer may be eclipsed |
| L3-N25 | SSRF metadata host, `localhost`, `*.localhost`, loopback, RFC 1918, CGNAT, link-local, and obfuscated decimal, hex, octal, IPv4-mapped, NAT64, 6to4, Teredo, and IPv4-translated literals |
| L3-N26 | SOCKS5 proxy that requires authentication; the connector must fail rather than bypass the proxy |
| L3-N27 | `.onion` target without a proxy; the client must fail rather than resolve locally |
| L3-N28 | Sentinel PoW answer with insufficient leading zero bits |
| L3-N29 | Invoice header over 16,384 bytes |
| L3-N30 | Payment proof header over 32,768 encoded bytes or 16,384 decoded bytes |
| L3-N31 | Invoice whose signed `min_block_number` is stripped, lowered, or zeroed after signing; signature verification must fail |
| L3-N32 | X-Wing public key in the historical `pk_X || pk_M` order, which must not parse as a valid normative key |

### 7.3 Interoperability Matrix

The following language notes identify the traps that most often break byte-level interoperability. They are guidance, not alternate requirements.

**Go.** Use a strict Ed25519 verifier that rejects small-order and non-canonical encodings. The standard library `crypto/ed25519` accepts some signatures that strict verification rejects on other platforms; test L1-N06 explicitly. Represent `u64` as `uint64`, not `float64`. Use an ML-DSA and ML-KEM library that implements FIPS 203 and FIPS 204 exactly.

**TypeScript.** `JSON.stringify` renders `70.0` as `70` and is not canonical JSON. Use a schema-driven encoder that emits integers and binary64 values according to section 2.4. Use `BigInt` for 64-bit and 128-bit amounts, then serialize digits manually. Do not rely on object insertion order.

**Python.** The standard library `json.dumps` with `sort_keys=True`, `separators=(",", ":")`, and `ensure_ascii=True` matches the vectors, but `json.dumps` zero-pads negative exponents to two digits. Keep signed binary64 values inside [1e-4, 1e16). Verify Ed25519 strictly; some libraries accept malleable signatures.

**Swift.** `JSONSerialization` does not order keys. Implement a deterministic encoder and keep `Double` only where the schema declares a binary64 field. Use `Int64` and `UInt64` for integer fields and avoid `NSNumber` bridging surprises.

**Zig.** `std.json` is not canonical by default. Implement member sorting and ASCII escaping explicitly. Use `u64` and `i64` exactly; do not round-trip through `f64` for identifiers or amounts.

**Rust.** The reference workspace already implements the canonical encoder, strict Ed25519 verification, FIPS 203 and FIPS 204, and the lattice. Use it as the behavioral oracle, and confirm the X-Wing key order against section 3.7.1 and the historical note in section 8.4 of the specification.

### 7.4 Level 3 Completion

Level 3 passes only when Levels 1 and 2 pass, every Level 3 test passes, every schema validates and rejects its negative fixtures, the E2EE exchange proves nonce and AAD binding, the payment tests prove atomic replay rejection, and the EVM verifier rejects every historical, cross-chain, unbound, and underpaid case.

## 8. Consolidated Fail-Closed Matrix

An implementation that accepts any row below is not conforming at the affected level.

| Category | Must reject |
| --- | --- |
| Encoding | Duplicate keys, invalid UTF-8, NaN, Infinity, non-canonical whitespace in signed bytes |
| Algorithms | Unknown hash, signature, or KEM identifiers |
| Signatures | Wrong key, wrong algorithm, tampered bytes, one valid half of a hybrid, small-order Ed25519 keys |
| Content | Merkle mismatch, chunk sum mismatch, duplicate path, traversal path, unsafe file, revoked publisher |
| Policy | Empty composition, untrusted signer, tampered signed body, unknown rulepack |
| Attestation | PII key at any depth, untrusted issuer, bad signature, revoked token or issuer, false jurisdiction, missing scope, low assurance, future issue time, expiry, excessive TTL, oversized header |
| KEM | Wrong key length, zero X25519 component, unsupported algorithm, expired or overlong advertisement, pin mismatch, tampered ciphertext or AAD |
| Payment | Wrong invoice, chain, asset, or recipient; underpayment; wrong provider; expired invoice; reverted, unconfirmed, pre-minimum-block, unbound, or historical transaction; duplicate replay key |
| Network | Private, loopback, link-local, metadata, obfuscated, credentialed, query-bearing or fragment-bearing peer URL; redirect; local DNS for `.onion`; unauthenticated proxy bypass |
| Gossip | Invalid or duplicate service, zero sequence, stale sequence, changed key, out-of-bounds TTL, future or expired timestamp, bad signature, SSRF URL, Sybil eclipse |

## 9. Reporting and Certification Statement

A run report MUST include:

1. Implementation name, version, language, commit or release hash, and build flags.
2. Claimed level.
3. The exact vector file hash, schema file hashes, and rulepack hashes used.
4. A table with one row per test ID, the expected result, the observed result, and pass or fail.
5. Command lines and environment details sufficient to reproduce the run.
6. The number of positive and negative tests passed and failed.
7. Any deviation, stricter local policy, or known limitation.

A certification statement is valid only when every test at the claimed level passes. Conditional statements such as "passes except for X" are not certification. A failed test may be retried only after a code or configuration change, and the report MUST state what changed.

## 10. Versioning of This Document

This document versions with the standard. A change that adds a mandatory test, removes a test, or changes a pass condition requires a new document version and, when it changes wire behavior, a new protocol version. Editorial clarifications do not.

Normative references:

- `spec/ISIDORE-SPEC-v1.md`
- `spec/conformance_v1.json`
- `spec/schemas/`
- `policy/trace-act-hr11301.json`
- `policy/eu-ai-act-gpai.json`
- `policy/open-local-only.json`
- `policy/strict-zero-trust.json`
