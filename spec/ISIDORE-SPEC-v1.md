# Isidore Open Standard v1.0

**Protocol identifier:** `isidore/1`
**Wire protocol version:** `1`
**Schema major version:** `1`
**Status:** Final
**Editors:** Students of Local
**Normative companion documents:** `spec/conformance_v1.json`, `spec/CONFORMANCE.md`, `spec/schemas/*.schema.json`

## Abstract

This document specifies Isidore Protocol version 1, the open standard for content-addressed AI model manifests, adaptive multi-jurisdiction compliance policy, zero-PII identity attestations, end-to-end encrypted post-quantum inference, and invoice-bound crypto settlement between independent peers. It defines the exact canonical JSON encoding, hash and Merkle constructions, signature and key-encapsulation algorithms, wire schemas, verification algorithms, transport defenses, and negative behaviors that an implementation must reproduce to interoperate. The standard is language neutral. A conforming implementation may be written in Go, TypeScript, Python, Swift, Zig, Rust, or any other language that provides the required primitives and exact integer and floating-point behavior described here.

## 1. Scope, Terminology, and Design Invariants

### 1.1 Scope

This standard defines:

1. The canonical JSON serialization used for every signed payload and every header-encoded object.
2. The cryptographic primitives and their exact encodings: the six supported digest algorithms, domain-separated binary Merkle trees, Ed25519, NIST FIPS 204 ML-DSA-65, the hybrid `ed25519+ml-dsa-65` construction, the X-Wing hybrid KEM, and the authenticated envelope.
3. The content-addressed model manifest, its signable payload, its verification algorithm, and the deep artifact scanning rules that decide whether a weight file may be published.
4. The compliance policy rulepack format, the strictest-wins lattice composition, fail-closed metadata evaluation, zero-PII attestation tokens, revocation, and the zero-PII receipt ledger.
5. The authenticated X-Wing end-to-end encrypted inference exchange, the HTTP 402 quote and invoice flow, EIP-681 payment URIs, signed payment vouchers, atomic replay protection, and chain-pinned EVM verification.
6. The swarm transport surface, SSRF defense, SOCKS5h and Tor isolation, the bounded sentinel, and signed peer gossip.

This standard does not define model training, model quality, consensus, token economics, or the internal storage format of any implementation. It does not provide legal advice. It defines only observable wire behavior and the verification decisions that peers must reach from that wire data.

### 1.2 Normative Language

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY, and OPTIONAL in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

An implementation is conforming at a given level only if it passes every mandatory positive and negative test at that level as defined by `spec/CONFORMANCE.md`. Passing a subset is not partial conformance.

### 1.3 Terminology

**Artifact.** A model weight file or an auxiliary model file whose bytes are published under a manifest.

**Chunk.** A contiguous byte range of an artifact, addressed by the digest of its bytes under the manifest hash algorithm.

**Manifest.** A signed document that binds model metadata, a chunking plan, per-file digests, and a Merkle root over all chunk digests.

**Publisher.** The holder of an identity key that signs a manifest.

**Provider.** A peer that serves manifests and chunks or performs inference.

**Requester.** A peer or client that fetches artifacts or requests inference.

**Peer.** A network participant identified by `peer_id`, the truncated SHA-256 fingerprint of its identity public key.

**Rulepack.** A declarative policy document that defines jurisdiction scope, frontier thresholds, weight-format rules, and attestation requirements.

**Compliance tier.** One of `open`, `covered`, or `blocked`, as defined in section 5.4.

**Compliance Attestation Token (CAT).** A short-lived, issuer-signed token that proves a blinded subject was cleared for one or more transfer scopes without revealing the subject.

**Identity Attestation Provider (IAP).** An off-network issuer that verifies a real identity and issues a CAT carrying only a salted commitment.

**Subject Commitment.** A salted, unlinkable digest computed from a subject handle and a random salt. It is the only subject-derived value that appears on the wire.

**Invoice.** A provider-signed HTTP 402 quote bound to one model, one token budget, one EVM recipient, one amount, and one expiry window.

**Payment Proof.** A zero-PII proof that settles one invoice, either through a mined on-chain transaction or through a signed off-chain voucher.

**KEM Advertisement.** A provider-signed record that binds the provider identity key to its X-Wing encapsulation key and a validity window.

**Receipt.** An append-only, zero-PII record of a compliance decision.

**Sentinel.** A bounded, in-memory abuse-defense component that rate-limits scrapes, 404 probes, and authentication failures, and issues proof-of-work challenges.

### 1.4 Design Invariants

The following invariants are normative. Every requirement in this document derives from them.

**INV-1, Zero-PII by construction.** No protocol object may require, transport, or log a real name, email address, phone number, physical address, date of birth, IP address, government identifier, passport number, or Social Security number. Identity enters the system only as a salted commitment. Implementations MUST reject forbidden personal-data keys recursively, not merely at the top level.

**INV-2, Fail closed.** Missing, malformed, unsupported, non-finite, oversized, replayed, revoked, or untrusted input MUST produce a rejection, never a best-effort acceptance. There is no implicit trust in a field because it is optional, because it parsed, or because a prior component accepted it.

**INV-3, Post-quantum agility without downgrade.** Every signature, key encapsulation, and transport choice has an explicit algorithm identifier bound into the signed bytes or the connection. An implementation MUST reject an unknown algorithm and MUST NOT silently substitute a weaker one. Hybrid algorithms require both halves to verify; they are never an either-or.

**INV-4, Content addressing.** Artifact identity is the digest of the artifact bytes. A manifest that does not reconstruct to its declared Merkle root is invalid even if its signature is valid. A signature proves authorship; the Merkle root proves content.

**INV-5, Sign canonical bytes only.** Every signature is computed over the canonical JSON encoding of a defined signable payload, never over a document with incidental whitespace, member order, or checkout-time fields. The signable payload of each object is enumerated in this document.

**INV-6, Bounded resources.** Every externally supplied structure has a hard ceiling: header bytes, JSON nesting, peer table size, invoice count, request body bytes, RPC response bytes, and Sentinel buckets. Protections are applied before allocation where possible.

**INV-7, Least authority and stateless verification where possible.** Verifiers rely on pinned keys and self-contained signed objects. A provider that loses its in-memory quote cache can still settle from the signed invoice header. A peer can verify a CAT offline without contacting the IAP.

**INV-8, Deterministic interoperability.** Two conforming implementations given the same logical value MUST produce identical canonical bytes and reach identical accept or reject decisions. Where host-language defaults differ, this document states the required behavior explicitly.

### 1.5 Version Identifiers

- The protocol version string is `1`. Swarm responses carry `X-Isidore-Protocol: 1`.
- The schema major version is `1`. Manifests carry `schema_version` equal to `1` or `1.<minor>`.
- A conforming v1 reader MUST accept `1.x` documents, MUST ignore unknown non-PII members, and MUST reject any major version other than `1`.
- Unknown hash, signature, or KEM algorithm identifiers MUST be rejected. They MUST NOT be treated as forward-compatible.

## 2. Canonical JSON Serialization

### 2.1 Definition

Canonical JSON is the deterministic UTF-8 byte encoding defined in this section. Every signature in this protocol is computed over the canonical JSON encoding of a signable payload. Every header that carries a JSON object uses canonical JSON before base64 encoding.

Canonical JSON is equivalent to the Python expression `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)` for values that contain only integers, finite binary64 values in the interoperable range, strings, booleans, null, arrays, and objects, with the number rules of section 2.4.

### 2.2 Object Member Ordering

Object members MUST be sorted by member name in ascending Unicode code point order, which for valid UTF-8 is identical to ascending byte order. Sorting is applied at every nesting depth, including inside arrays of objects. Member names MUST be unique. A reader that encounters duplicate member names MUST reject the document; it MUST NOT keep the first or last value.

No whitespace is permitted between tokens. The separators are exactly `,` between members and array elements, and `:` between a member name and its value.

### 2.3 String Escaping

Strings are encoded with these exact rules, applied to member names and values alike:

| Input | Encoding |
| --- | --- |
| `"` (U+0022) | `\"` |
| `\` (U+005C) | `\\` |
| backspace (U+0008) | `\b` |
| form feed (U+000C) | `\f` |
| line feed (U+000A) | `\n` |
| carriage return (U+000D) | `\r` |
| tab (U+0009) | `\t` |
| any other code point below U+0020 | `\u00xx` with lowercase hex |
| U+0020 through U+007E | the literal ASCII character |
| U+007F | the literal DEL character |
| U+0080 and above | one `\uXXXX` per UTF-16 code unit, lowercase hex |

Characters outside the Basic Multilingual Plane MUST be emitted as a UTF-16 surrogate pair. For example, U+1F600 is emitted as `\ud83d\ude00`. The forward slash `/` MUST NOT be escaped. Non-ASCII characters MUST NOT be emitted literally.

Examples:

- `{"z":1,"a":["hello","café",true,null],"nested":{"b":2,"a":3}}` encodes as `{"a":["hello","caf\u00e9",true,null],"nested":{"a":3,"b":2},"z":1}`.
- U+0001 followed by newline, tab, quote, backslash, slash encodes as `"\u0001\n\t\"\\/"`.
- The member name `é` encodes as `"\u00e9"`.

### 2.4 Numbers

Canonical JSON distinguishes integers from binary64 values by field type, not by lexical form.

- Integer fields MUST be emitted in minimal decimal form: an optional leading `-` for negative values, no leading zeros, no plus sign, and no fractional part. Negative zero is not a valid integer.
- Binary64 fields MUST be finite. NaN and both infinities MUST be rejected; they cannot be represented in canonical JSON.
- A binary64 value MUST be emitted as the shortest decimal representation that round-trips to the same IEEE-754 value under the Rust `serde_json` encoder, which uses `ryu`. Integral binary64 values in the interoperable window carry a mandatory fractional part: `70.0`, not `70`. Exponent notation is used outside that window: `1e+16`, `1.5e-7`, `1e+300`. The exponent carries an explicit `+` or `-` sign and no leading zeros.
- The interoperable binary64 window is [1e-4, 1e16). Within that window, canonical forms agree with historical Python `json.dumps` output. Implementations SHOULD restrict signed binary64 fields to that window. Values outside it are permitted but MUST use the `ryu` form above; the historical Python encoder zero-pads negative exponents to two digits and will not agree.
- Values MUST NOT be emitted as strings unless the field is declared as a string. Values MUST NOT be emitted as JSON floats when the field is declared as an integer.

The conformance vectors include `2.5`, `-3`, and `70.0` and must be reproduced exactly.

### 2.5 Containers and Literals

- Arrays preserve element order and are encoded as `[` elements separated by `,` `]`.
- Objects are encoded as `{` members separated by `,` `}` with no whitespace.
- The literals are exactly `null`, `true`, and `false`.
- Empty objects and arrays encode as `{}` and `[]`.
- Input MUST be valid UTF-8. A byte sequence that is not valid UTF-8 MUST be rejected before parsing.

### 2.6 Signable Payload Construction

A signable payload is a new JSON object built from typed fields, not a copy of the received document. Implementations MUST:

1. Omit the signature member itself.
2. Omit checkout-time or derived members that are explicitly excluded by the object definition.
3. Include an algorithm identifier only when it differs from that object's default, as specified per object.
4. Normalize fields exactly as the object definition requires before encoding, for example uppercasing `origin_country` or lowercasing a subject commitment.
5. Reconstruct numeric values in their declared type. A field received as the string `"8453"` for a `u64` field is signed as the integer `8453`.

This reconstruction rule is why a lenient reader may accept decimal strings for integer fields without breaking signature verification.

Unless a member is explicitly excluded or conditionally included, every member listed for a signable payload is present even when its value is the empty string, `null`, or an empty array. Omitting an empty member changes the signed bytes and is a signature failure.

### 2.7 Rejection Rules

A canonical JSON decoder MUST reject:

- Invalid UTF-8.
- Duplicate object member names.
- Unescaped control characters below U+0020 in strings.
- Trailing bytes after the top-level value.
- A top-level value that is not the required type for the protocol object.
- NaN, Infinity, or any non-finite numeric token.

A decoder MUST NOT silently repair malformed JSON.

## 3. Cryptographic Primitives

### 3.1 Hash Algorithms

The identifier is carried in `hash_alg` where a document hashing algorithm is selectable. Canonical identifiers are lowercase. A reader MAY compare an identifier case-insensitively and normalize it to lowercase, but a producer MUST emit the lowercase form. Implementations MUST reject an unknown identifier.

| Identifier | Construction | Digest bytes | Hex length |
| --- | --- | --- | --- |
| `sha256` | SHA-256 | 32 | 64 |
| `sha512` | SHA-512 | 64 | 128 |
| `sha3_256` | SHA3-256 | 32 | 64 |
| `sha3_512` | SHA3-512 | 64 | 128 |
| `blake2b` | BLAKE2b with 32-byte digest parameter, not truncated BLAKE2b-512 | 32 | 64 |
| `blake3` | BLAKE3 | 32 | 64 |

`sha256` is the wire default when `hash_alg` is absent or omitted from a signable payload. `blake3` is the RECOMMENDED algorithm for new content. BLAKE2b MUST be instantiated with a 32-byte output length in the parameter block; computing BLAKE2b-512 and truncating produces different bytes and is not conforming.

Known-answer test for the ASCII string `abc`:

- `sha256`: `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- `sha512`: `ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f`
- `sha3_256`: `3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532`
- `sha3_512`: `b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0`
- `blake2b`: `bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319`
- `blake3`: `6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85`

All digest outputs are lowercase hexadecimal. A digest field MUST be exactly 64 or 128 hex characters. Readers MAY accept uppercase hex for digest fields that are only decoded as bytes, but canonical output is lowercase. A Merkle root MUST be compared as a case-sensitive string against the recomputed lowercase root, so an uppercase Merkle root is invalid.

### 3.2 Domain-Separated Merkle Tree

The Merkle tree is a binary tree over ordered leaf digests. It is not the Bitcoin tree and must not be substituted with one.

Let `H` be the selected hash function, `raw(x)` the byte decoding of hex digest `x`, and `||` concatenation.

- Leaf hash: `L(x) = H(0x00 || raw(x))`.
- Interior node: `N(left, right) = H(0x01 || raw(left) || raw(right))`.
- Odd tail: when a level has an odd number of nodes, the final node is duplicated and hashed with itself as `N(x, x)`.
- Empty tree: when there are no leaves, the root is `H("isidore:merkle:empty")`.

The root is computed level by level from the ordered leaves. Leaves are the chunk digests in file order, and within each file in chunk order. A single-leaf tree root is the leaf hash of that leaf.

Reference vector: for the five leaves in `spec/conformance_v1.json` under `merkle.leaves`, the `sha256` root is `149c3ddd3cc9bef6539ee9fff43dd6e31c4522ee9a24dfde0a3951d739647d5e` and the `blake2b` root is `d84c9c34330594784614ccde89e80042f6daa640e604ba458d832f396350e6e3`. The `sha3_256`, `sha512`, and `sha3_512` roots are also present in that file and MUST match.

### 3.3 Merkle Proofs

A proof is an ordered array of `[side, sibling_hex]` pairs, where `side` is `"left"` or `"right"` and describes the position of the sibling relative to the current node.

Verification starts with `cur = L(leaf)` and, for each step, computes:

- `"left"`: `cur = H(0x01 || raw(sibling) || raw(cur))`
- `"right"`: `cur = H(0x01 || raw(cur) || raw(sibling))`

An unknown side value MUST make the proof invalid. The final `cur` MUST equal the expected root, compared case-insensitively. Proof generation for an out-of-range leaf index MUST fail.

### 3.4 Blinded Subject Commitments

A subject commitment is computed as:

`H("isidore:subject:v1:" || salt || ":" || subject_handle)`

where `salt` is 32 random bytes and `subject_handle` is the UTF-8 encoding of the subject string. The salt is returned as lowercase hex. Different salts for the same subject produce unlinkable commitments. Implementations MUST use a cryptographically secure random salt for every issuance unless a deterministic salt is explicitly supplied for testing.

Reference vector with salt `00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff` and subject `anon-subject-vector`: the `sha256` commitment is `0306cde89e9ed1e135f7f4329b26bf5560ff531db29f96093374063606e9bf12`, and the `sha3_512` commitment is `184ecbf0500660c7dd2f9f3f07179f11238a5491df54aff8f232a8ea46cb301a10e6d7e559fee7c9df8a359a4e6ae478280c8502da48d788745bdffba4b75410`.

### 3.5 Signature Algorithms

| Identifier | Public key | Private key input | Signature | Notes |
| --- | --- | --- | --- | --- |
| `ed25519` | 32 bytes | 32-byte seed | 64 bytes | Verification MUST use strict Ed25519 verification |
| `ml-dsa-65` | 1952 bytes | 32-byte key generation seed | 3309 bytes | NIST FIPS 204, empty context string |
| `ed25519+ml-dsa-65` | 1984 bytes, `ed25519_pk || ml_dsa_pk` | 64 bytes, `ed25519_seed || ml_dsa_seed` | 3373 bytes, `ed25519_sig || ml_dsa_sig` | Both halves MUST verify |

All keys and signatures are standard base64 with canonical padding when carried as strings. Private key material is never a wire object and may be stored in any secure form, provided the public key and signature layouts above are exact.

Ed25519 verification MUST be strict, as implemented by `ed25519-dalek` `verify_strict`. It MUST reject small-order public keys, non-canonical scalar and point encodings, and signatures that would pass only under a cofactored or malleable check. A small-order identity forgery MUST NOT verify.

ML-DSA-65 MUST follow FIPS 204 with the empty context string. The verifier MUST reject a public key or signature of the wrong length before invoking the primitive.

For the hybrid construction, verification succeeds only if the Ed25519 half verifies strictly and the ML-DSA-65 half verifies. An implementation MUST NOT accept a hybrid signature when only one half is valid. An ed25519 signature presented under the hybrid identifier MUST NOT verify.

Algorithm identifiers are trimmed and compared case-insensitively on input, but canonical output uses lowercase.

### 3.6 Signature Payload Binding and Algorithm Agility

Every signable payload is canonical JSON as defined in section 2. Signature and hash algorithm identifiers are bound into the payload when they are not the default, so a downgrade attack that strips an algorithm field changes the signed bytes and fails verification.

Default identifiers that are omitted from a signable payload:

- Manifest: `hash_alg = sha256`, `sig_alg = ed25519`.
- Attestation token: `sig_alg = ed25519`.
- Invoice: `sig_alg = ed25519`.
- Payment proof: `sig_alg = ed25519`.
- KEM advertisement: none omitted; `identity_sig_alg` is always present.
- Peer announcement: none omitted; `sig_alg` is always present.

An implementation that receives a non-default identifier MUST include it in the payload exactly as normalized, and MUST reject an unsupported identifier. Verification of an empty signature or empty public key MUST return false, not an error that could be mistaken for success.

### 3.7 X-Wing Hybrid KEM

The KEM identifier is `xwing-x25519-ml-kem-768`. It combines NIST FIPS 203 ML-KEM-768 with X25519 according to `draft-connolly-cfrg-xwing-kem`.

#### 3.7.1 Key Layout

The X-Wing encapsulation key is exactly 1216 bytes:

`pk = ek_M || ek_X`

where `ek_M` (also written `pk_M`) is the 1184-byte ML-KEM-768 encapsulation key and `ek_X` (also written `pk_X`) is the 32-byte X25519 public key. The ML-KEM component comes first. An implementation MUST reject a key of any other length, MUST validate `ek_M` as an ML-KEM-768 encapsulation key, and MUST reject a zero or low-order `ek_X`.

The decapsulation key is not a wire object. In this implementation family it is stored as the 32-byte X25519 scalar followed by the 2400-byte ML-KEM-768 decapsulation key, and the stored public key MUST be checked against the scalar before use.

#### 3.7.2 Combiner

Let `ss_M` be the 32-byte ML-KEM shared secret, `ss_X` the 32-byte X25519 shared secret, `ct_X` the 32-byte ephemeral X25519 public key, and `pk_X` the 32-byte recipient X25519 public key. The 32-byte X-Wing shared secret is:

`ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || label)`

where `label` is the six bytes `5c 2e 2f 2f 5e 5c`, the ASCII string `\.//^\`. The order of inputs is normative. The label bytes are normative.

#### 3.7.3 Encapsulation and Decapsulation

To encapsulate to `pk = ek_M || ek_X`:

1. Generate a fresh ephemeral X25519 key pair and compute `ct_X` as its public key.
2. Compute `ss_X = X25519(ephemeral_secret, ek_X)`. Reject a zero result.
3. Run `ML-KEM-768.Encaps(ek_M)` to obtain `(ss_M, ct_M)`.
4. Compute `ss` with the combiner above.
5. Output `ct_M` and `ct_X` as separate envelope fields; the protocol does not concatenate them into one ciphertext field.

To decapsulate:

1. Validate `ct_M` length and `ct_X` length.
2. Compute `ss_X = X25519(recipient_scalar, ct_X)`. Reject a zero result.
3. Run `ML-KEM-768.Decaps(dk_M, ct_M)` to obtain `ss_M`.
4. Compute `ss` with the combiner using the recipient `ek_X`.

Any length mismatch, zero X25519 component, zero shared secret, or ML-KEM decoding failure MUST abort with rejection.

#### 3.7.4 Authenticated Envelope and Key Derivation

The envelope wire object has exactly these members:

| Member | Type | Meaning |
| --- | --- | --- |
| `kem_alg` | string | `xwing-x25519-ml-kem-768` |
| `ephemeral_x25519_pub_b64` | string | Standard base64 32-byte `ct_X` |
| `mlkem_ciphertext_b64` | string | Standard base64 1088-byte `ct_M` |
| `nonce_b64` | string | Standard base64 12-byte AES-GCM nonce |
| `ciphertext_b64` | string | Standard base64 AES-256-GCM ciphertext including the 16-byte tag |
| `aad_b64` | string | Standard base64 associated data |

The symmetric key is derived as follows:

1. `salt = nonce || SHA3-256(ct_M)`, a 44-byte salt.
2. `info = "isidore:e2ee:v3:" || aad`, where `aad` is the raw decoded bytes.
3. `key = HKDF-SHA3-256(ikm = ss, salt = salt, info = info, length = 32)`.

Encryption is AES-256-GCM with the 12-byte nonce and the raw `aad` bytes as associated data. Decryption MUST:

1. Check `kem_alg` equals the supported identifier.
2. Decode `aad_b64` and compare it in constant time with the expected AAD. A mismatch MUST abort.
3. Reject a ciphertext shorter than the 16-byte tag.
4. Derive the key using the decoded envelope AAD, not the expected AAD.
5. Decrypt and authenticate. A tag failure MUST abort with rejection.

Every envelope MUST use a fresh random 12-byte nonce. Reusing a nonce with the same key is forbidden.

### 3.8 Post-Quantum Transport

Implementations SHOULD terminate TLS 1.3 with `X25519MLKEM768` as the preferred key-exchange group, with classical groups as fallback where the deployment requires it. Cleartext HTTP/2 is permitted only on loopback, on a private network, or behind a trusted local proxy; otherwise TLS MUST be used. A TLS peer MUST present a valid certificate chain. Redirects MUST NOT be followed by protocol clients.

### 3.9 Fingerprints

A peer identity fingerprint is the first 16 lowercase hex characters of SHA-256 over the decoded identity public key bytes. It is 8 bytes rendered as 16 hex characters. It is not a signature and MUST NOT be treated as proof of key possession.

A publisher revocation entry may be a raw base64 public key or its 16-character fingerprint. Both forms MUST match the same publisher.

### 3.10 Randomness and Secret Handling

All salts, nonces, seeds, ephemeral keys, invoice identifiers, and voucher identifiers MUST come from a cryptographically secure random number generator. Private key buffers SHOULD be zeroized on drop and MUST NOT appear in debug output, logs, error messages, or serialized diagnostics. Implementations MUST NOT log prompts, completions, client IP addresses, or attestation header contents.

## 4. Content-Addressed Model Manifests and Deep Artifact Scanning

### 4.1 Manifest Structure

A manifest is a JSON object with these members. Required means the member MUST be present for deserialization; members with defaults may be omitted and take the stated value.

| Member | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `schema_version` | string | yes | none | `1` or `1.<minor>` |
| `metadata` | object | yes | none | Model metadata, section 4.1.1 |
| `chunk_size` | integer | yes | none | Nominal chunk size in bytes, non-negative |
| `merkle_root` | string | yes | none | Lowercase hex Merkle root over chunk digests |
| `files` | array | yes | none | Ordered file entries |
| `created_at` | integer | yes | none | Unix seconds, signed 64-bit |
| `publisher_public_key` | string | no | `""` | Standard base64 publisher key |
| `signature` | string | no | `""` | Standard base64 publisher signature |
| `hash_alg` | string | no | `sha256` | Digest algorithm identifier |
| `sig_alg` | string | no | `ed25519` | Signature algorithm identifier |

#### 4.1.1 Model Metadata

| Member | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `model_id` | string | yes | none | `name` or `owner/name` |
| `version` | string | no | `1.0.0` | Publisher version string |
| `license` | string | no | `""` | License identifier |
| `origin_country` | string | yes | none | Jurisdiction code |
| `parameters_billions` | number or null | yes | none | Parameter count in billions |
| `training_flops_exponent` | number or null | yes | none | Base-10 training compute exponent |
| `categories` | array of string | no | `[]` | Capability categories |
| `description` | string | no | `""` | Free text |
| `publisher_fingerprint` | string | no | `""` | Optional short fingerprint |

`parameters_billions` and `training_flops_exponent` are optional values in the type system but are not defaulted by the deserializer, so they MUST be present and may be null. Non-finite values cannot occur in valid JSON; an in-memory implementation that constructs one MUST treat it as malformed.

A model identifier is valid when it has one or two segments separated by `/`. Each segment is 1 to 64 ASCII alphanumeric, `.`, `_`, or `-` characters, begins with an ASCII alphanumeric, and the identifier MUST NOT contain the two-character sequence `..` anywhere. A leading `-` is invalid. Three or more segments are invalid. A bare 64-character or 128-character hexadecimal string with no slash is a digest, not a model identifier, and MUST be rejected.

#### 4.1.2 File Entries and Chunk References

Each file entry has:

| Member | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `path` | string | yes | none | Manifest-relative path |
| `size` | integer | yes | none | Total bytes, unsigned 64-bit |
| `sha256` | string | yes | none | Full-file digest under `hash_alg` |
| `chunks` | array | yes | none | Ordered chunk references |
| `format_safe` | boolean | no | `true` | Deep scan verdict |

Each chunk reference has:

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `index` | integer | yes | Zero-based index within its file |
| `sha256` | string | yes | Chunk digest under `hash_alg` |
| `size` | integer | yes | Chunk bytes, unsigned 64-bit |

The member name `sha256` is retained for v1 wire compatibility even when `hash_alg` names another algorithm. It stores the digest produced by `hash_alg`.

### 4.2 Path Validation

A manifest path MUST be relative and MUST satisfy all of the following:

- Non-empty.
- Does not start with `/`.
- Contains no backslash.
- Contains no NUL.
- Contains no colon.
- Has no empty component, so `//`, a leading `/`, or a trailing `/` is invalid.
- Has no component equal to `.` or `..`.

A path such as `a..b` or `..b` is permitted because the component is not exactly `.` or `..`. A component-wise check, not a substring check, is required.

An implementation MUST also resolve the sanitized path under a base directory without following any symlink in an ancestor or leaf component, and MUST confirm the resolved target remains strictly inside the canonical base directory.

### 4.3 Manifest Signable Payload

The publisher signature covers a canonical JSON object with exactly these members:

- `schema_version`
- `metadata`, with members `model_id`, `version`, `license`, `origin_country`, `parameters_billions`, `training_flops_exponent`, `categories`, `description`, `publisher_fingerprint`
- `chunk_size`
- `merkle_root`
- `files`, each with `path`, `size`, `sha256`, `format_safe`, `chunks`
- `created_at`
- `publisher_public_key`

Each chunk object inside the payload has `index`, `sha256`, and `size`.

Rules:

1. `metadata.origin_country` MUST be uppercased in the payload.
2. `signature` MUST be omitted.
3. `hash_alg` MUST be included only when it differs from `sha256`.
4. `sig_alg` MUST be included only when it differs from `ed25519`.
5. All other values are reproduced as typed.

The signature is standard base64 over the canonical bytes.

### 4.4 Manifest Verification Algorithm

A verifier MUST perform these steps and MUST collect every failure rather than stopping at the first, so an operator sees a complete diagnosis. Acceptance requires zero failures.

1. Validate `schema_version`, accepting only major version 1.
2. Validate `metadata.model_id`.
3. Check that the total of all declared file sizes does not overflow unsigned 64-bit.
4. For each file, validate the path, reject a duplicate path, and validate the full-file digest.
5. For each file, check that the sum of chunk sizes does not overflow unsigned 64-bit and equals the declared file size.
6. Validate every chunk digest.
7. If a revocation list is supplied and the publisher key is non-empty, reject a revoked publisher.
8. If either the publisher key or the signature is non-empty, verify the signature over the signable payload. The signature MUST verify. A manifest with an empty key and empty signature is structurally unsigned and is permitted only for local use.
9. Recompute the Merkle root over all chunk digests in file order and chunk order and compare it byte-for-byte with `merkle_root`.
10. Reject the manifest if any step produced a failure.

A manifest that passes signature verification but fails Merkle recomputation is invalid. A manifest that passes Merkle recomputation but fails signature verification is invalid when a signature is claimed.

Chunk integrity during download requires recomputing each chunk digest and verifying it appears in the manifest and that the reassembled file digest matches the full-file digest. A Merkle proof, when requested, MUST verify against the manifest root.

### 4.5 Deep Artifact Scanning

Before a weight file is published, it MUST pass deep structural screening. The scanner is fail-closed: an unreadable, non-regular, or symlinked target is unsafe.

Mandatory rejection classes:

1. **Foreign executables and bytecode.** ELF, PE/MZ, Mach-O, Java class, WebAssembly, and shebang-prefixed files are rejected regardless of extension.
2. **Python pickle.** Pickle protocol magics for protocols 0 through 5 are rejected, including streams hidden behind pickle no-op prefixes and Python object containers that embed them.
3. **Compressed containers and archives.** GZIP, BZIP2, XZ, ZSTD, and TAR containers are rejected as weight artifacts. ZIP archives are rejected when any member is a polyglot or executable.
4. **Symlinks and non-regular files.** A symlink, directory, device, or other non-regular target is rejected.
5. **Template injection.** Jinja2 and comparable template gadget chains that could execute during model loading or serving are rejected.
6. **Format violations.** A file whose bytes contradict its declared format is rejected: malformed GGUF headers, invalid safetensors offsets or shapes, malformed ONNX JSON, and JSON files that are not valid JSON.

The scanner report has `path`, `safe`, `format_checked`, `findings`, and `warnings`. A report is safe only when `safe` is true and `findings` is empty. Warnings do not imply safety.

Publishers MUST set `format_safe` to false for any file the scanner rejects. A rulepack with `block_unsafe_weight_formats` set to true then blocks any transfer containing such a file. Publishers MUST NOT set `format_safe` true for a file that did not pass scanning.

### 4.6 Store and Reassembly Safety

An implementation that stores artifacts SHOULD use content-addressed paths, constant-memory chunking, atomic temporary-file writes followed by rename, and an index keyed by model identifier and Merkle root. Reassembly MUST verify every chunk digest and the final file digest, and MUST reject a duplicate chunk index, a missing chunk, a chunk not declared by the manifest, or a chunk whose digest does not match. The destination MUST be resolved with the symlink-safe path rules of section 4.2.

### 4.7 Schema Reference

The machine-readable manifest schema is `spec/schemas/manifest.schema.json`. It mirrors this section. Where the schema and this section disagree on a semantic rule, this section governs.

## 5. Adaptive Multi-Jurisdiction Policy Lattice and Zero-PII Attestations

### 5.1 Rulepack Structure

A rulepack is a JSON object with the following members. Only `policy_id` is required.

| Member | Type | Default | Meaning |
| --- | --- | --- | --- |
| `policy_id` | string | none | Stable identifier |
| `version` | string | `1.0.0` | Rulepack version |
| `title` | string | `""` | Human title |
| `effective_date` | string | `""` | Date string |
| `source_reference` | string | `""` | Citation |
| `fail_closed_on_missing_metadata` | boolean | `true` | Missing metadata triggers coverage |
| `require_attestation_for_covered_upload` | boolean | `true` | Upload requires a CAT when covered |
| `require_attestation_for_covered_download` | boolean | `true` | Download requires a CAT when covered |
| `refuse_all_covered_models` | boolean | `false` | Covered becomes blocked |
| `block_unsafe_weight_formats` | boolean | `true` | Unsafe files block |
| `allowed_weight_extensions` | array of string | `[]` | Optional allow-list |
| `blocked_weight_extensions` | array of string | `[]` | Deny-list |
| `covered_origin_countries` | array of string | `[]` | Country scope |
| `covered_categories` | array of string | `[]` | Category scope |
| `frontier_thresholds` | object | see below | Parameter and compute floors |
| `minimum_assurance_level` | string | `kyc_l1` | `none`, `kyc_l1`, `kyc_l2`, `institutional` |
| `max_attestation_ttl_seconds` | integer | `86400` | Maximum CAT lifetime |
| `policy_signature` | object | absent | Optional detached signature |

`frontier_thresholds` has `min_parameters_billions` defaulting to `100.0` and `min_training_flops_exponent` defaulting to `26.0`. Both are binary64 values.

The file `policy/courage-family.json` describes a model family bundle and is not a rulepack. It MUST NOT be evaluated as one.

### 5.2 Normalization

Before comparison or composition:

- `blocked_weight_extensions` entries are lowercase.
- `allowed_weight_extensions` entries are lowercase.
- `covered_origin_countries` entries are uppercase.
- `covered_categories` entries are lowercase.
- Model `origin_country` is trimmed and uppercased.
- Model categories are trimmed and lowercased.
- Model identifiers and text are compared as specified in their sections.

Normalization is idempotent.

### 5.3 Strictest-Wins Lattice Composition

Composition combines two or more rulepacks into one effective rulepack. Let `P` be the input list.

- If `P` is empty, composition MUST fail.
- If `P` has one element, composition returns a clone of that element unchanged.
- Otherwise:
  - `policy_id` is the shared identifier when every input has the same one; otherwise it is `composed:` followed by the sorted unique identifiers joined with `+`.
  - `version` is `1.0.0`.
  - `title` is the sorted unique non-empty titles joined with ` + `.
  - `effective_date` is the lexicographically greatest non-empty date.
  - `source_reference` is the sorted unique non-empty references joined with `; `.
  - Every boolean trigger is the logical OR of the inputs.
  - `blocked_weight_extensions` is the union, lowercased.
  - `covered_origin_countries` is the union, uppercased.
  - `covered_categories` is the union, lowercased.
  - `allowed_weight_extensions` is the intersection of every non-empty input allow-list, lowercased, minus the blocked union. Inputs with an empty allow-list do not restrict the intersection. If no input has a non-empty allow-list, the result is empty.
  - `min_parameters_billions` and `min_training_flops_exponent` are the minima across inputs. A lower threshold is stricter because it covers more models.
  - `max_attestation_ttl_seconds` is the minimum.
  - `minimum_assurance_level` is the maximum rank, with `none < kyc_l1 < kyc_l2 < institutional`.

The operator set is commutative and associative after normalization. Implementations SHOULD verify commutativity in tests by composing inputs in both orders and comparing canonical JSON. Note that composing a list of two or more identical rulepacks resets `version` to `1.0.0`; the single-element identity case is the only case that preserves the input version.

### 5.4 Evaluation

`evaluate(metadata, policy, action, unsafe_files)` returns a decision with `tier`, `attestation_required`, `allowed`, `policy_id`, `reasons`, and `minimum_assurance`.

Evaluation order is normative:

1. If `block_unsafe_weight_formats` is true and `unsafe_files` is non-empty, return `blocked`, `allowed = false`, `attestation_required = false`, `minimum_assurance = none`, with one reason per unsafe file. This check precedes all metadata checks.
2. Build a trigger list:
   - Let `origin` be the trimmed uppercase `origin_country`. If it is empty, `UNKNOWN`, or `UNSPECIFIED`, and `fail_closed_on_missing_metadata` is true, add a missing-origin trigger. Otherwise, if it matches a covered country case-insensitively, add a covered-country trigger.
   - If `parameters_billions` is null and fail-closed is true, add a missing-parameter trigger. If it is non-finite and fail-closed is true, add a non-finite trigger. If it is finite and greater than or equal to the parameter threshold, add a frontier-parameter trigger.
   - If `training_flops_exponent` is non-finite and fail-closed is true, add a non-finite trigger. If it is finite and greater than or equal to the compute threshold, add a frontier-compute trigger. If it is null, it does not by itself add a trigger.
   - If any trimmed lowercase category is in the covered set, add a category trigger.
3. If the trigger list is non-empty:
   - If `refuse_all_covered_models` is true, return `blocked`, `attestation_required = true`, `allowed = false`, `minimum_assurance` equal to the policy minimum.
   - Otherwise return `covered`, `allowed = true`, `attestation_required` equal to the policy flag for the requested action, and `minimum_assurance` equal to the policy minimum when attestation is required, otherwise `none`.
4. If the trigger list is empty, return `open`, `allowed = true`, `attestation_required = false`, `minimum_assurance = none`.

A model that is `covered` with `allowed = true` may proceed only when the request presents a valid CAT if `attestation_required` is true. A `blocked` decision MUST refuse the transfer regardless of any attestation.

### 5.5 Fail-Closed Metadata Semantics

When `fail_closed_on_missing_metadata` is true:

- Missing, empty, `UNKNOWN`, or `UNSPECIFIED` origin country is treated as covered.
- Null parameter count is treated as covered.
- Non-finite parameter count is treated as covered.
- Non-finite training compute exponent is treated as covered.
- Null training compute exponent alone is not treated as covered, because compute cannot be bounded from an absent value; implementations MUST NOT invent a value.

When the flag is false, missing and non-finite values do not by themselves trigger coverage. Threshold comparisons still apply to finite values.

### 5.6 Attestation Token Structure

A Compliance Attestation Token is a JSON object with these members.

| Member | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `token_id` | string | yes | none | Opaque identifier, canonical form `cat_` plus 32 hex |
| `issuer_id` | string | yes | none | IAP identifier |
| `key_id` | string | yes | none | IAP key identifier |
| `assurance_level` | string | yes | none | `none`, `kyc_l1`, `kyc_l2`, `institutional` |
| `jurisdiction_cleared` | boolean | yes | none | Must be true to authorize |
| `subject_commitment` | string | yes | none | 64 or 128 hex blinded commitment |
| `scopes` | array | yes | none | One or more of `upload`, `download` |
| `issued_at` | integer | yes | none | Unix seconds |
| `expires_at` | integer | yes | none | Unix seconds |
| `signature` | string | no | `""` | Standard base64 issuer signature |
| `sig_alg` | string | no | `ed25519` | Signature algorithm |

The reference issuer derives `token_id` as `cat_` plus the first 32 hex characters of SHA-256 over the NUL-separated string `issuer_id`, `key_id`, `subject_commitment`, `issued_at`, `expires_at`.

The signable payload contains `token_id`, `issuer_id`, `key_id`, `assurance_level`, `jurisdiction_cleared`, `subject_commitment`, `scopes`, `issued_at`, `expires_at`, and `sig_alg` only when it differs from `ed25519`. `signature` is omitted. `subject_commitment` and `sig_alg` are trimmed and lowercased before signing and verification.

Issuance MUST reject an empty issuer identifier, an empty key identifier, a non-positive TTL, a malformed commitment, and an empty scope list.

### 5.7 Recursive Personal-Data Rejection

A token reader MUST reject any object that contains a forbidden personal-data key at any depth, including objects nested inside arrays, before deserialization. Key comparison is case-insensitive.

The forbidden key set is:

`name`, `full_name`, `first_name`, `last_name`, `email`, `phone`, `ssn`, `passport`, `address`, `dob`, `date_of_birth`, `ip`, `ip_address`, `government_id`.

The check MUST walk the entire parsed JSON value. A top-level check is insufficient and is not conforming. A token whose root is not a JSON object MUST be rejected. The error MUST NOT echo the offending value, only the offending key name or a generic rejection.

### 5.8 Attestation Verification Algorithm

`verify(token, registry, required_action, minimum_assurance, max_ttl_seconds, now, revocations)` MUST perform these checks in order and reject on the first failure:

1. If a revocation list is supplied, reject a revoked token identifier.
2. Reject a revoked issuer key, including the issuer wildcard.
3. Look up `(issuer_id, key_id)` in the trusted issuer registry. An unknown pair MUST be rejected before any signature work.
4. Verify the issuer signature over the signable payload with the registered public key and `sig_alg`. An unsupported algorithm MUST be rejected. A false result MUST be rejected.
5. Reject when `jurisdiction_cleared` is false.
6. Reject when `scopes` does not contain the required action.
7. Reject when the token assurance rank is below the required minimum rank.
8. Reject when `issued_at` is more than 120 seconds in the future.
9. Reject when `expires_at` is less than or equal to `now`.
10. Reject when `expires_at - issued_at` exceeds `max_ttl_seconds`. Arithmetic MUST saturate rather than wrap.
11. Validate that `subject_commitment` is a 64 or 128 hex digest.

Acceptance returns no value. Every failure MUST be a typed rejection.

### 5.9 Header Encoding and Limits

The `X-Isidore-Attestation` header carries URL-safe base64 of the canonical JSON of the signable payload plus `signature`. `sig_alg` is omitted when it is the default `ed25519`.

The encoder MUST use URL-safe base64. The decoder MUST:

1. Trim the header value.
2. Reject an encoded value longer than 24,576 bytes before decoding.
3. Decode with URL-safe base64, accepting padded or unpadded input.
4. Reject decoded bytes longer than 16,384 bytes before JSON parsing.
5. Parse JSON, apply the recursive PII rejection of section 5.7, deserialize, and normalize `subject_commitment` and `sig_alg` to lowercase.

A malformed header is an authentication failure, not a server error. It MUST NOT reveal parser internals.

### 5.10 Revocations

Implementations MUST support revocation of:

- A token identifier.
- An issuer key, addressed by `(issuer_id, key_id)`. An empty key identifier revokes every key for that issuer through the wildcard `*`.
- A publisher, addressed by raw base64 public key or by the 16-character fingerprint of the decoded key.

Revocation storage SHOULD be durable across restarts and use an atomic write mode. SQLite in WAL mode with `synchronous = NORMAL` is the reference choice for revocation and receipts. A revocation check MUST be fail-closed: a storage error MUST NOT be interpreted as "not revoked". Point lookups SHOULD use indexed primary keys rather than materializing the whole table.

A verification path that uses a durable store MUST check token and issuer revocation before cryptographic verification and MUST use the same wildcard semantics as the in-memory list.

### 5.11 Zero-PII Receipt Ledger

A receipt records the compliance outcome without personal data. The receipt has:

`receipt_id`, `timestamp`, `action`, `model_id`, `merkle_root`, `policy_id`, `tier`, `outcome`, `token_id`, `issuer_id`, `subject_commitment`.

`receipt_id` is `rcpt_` plus random hex. `token_id`, `issuer_id`, and `subject_commitment` are present only when an attestation was presented. Outcomes are opaque stable codes, not free-form text. A receipt MUST NOT contain a name, email, phone, address, date of birth, IP address, or government identifier, and MUST NOT echo request headers or prompts.

The ledger is append-only. A receipt identifier is unique. A ledger write failure MUST be surfaced, not silently dropped.

### 5.12 Signed Rulepacks

A signed rulepack document includes a `policy_signature` object with `public_key`, optional `sig_alg` defaulting to `ed25519`, and `signature`.

Verification MUST:

1. Require the document to be a JSON object.
2. Require the `policy_signature` block.
3. Require a non-empty public key and signature.
4. If a trusted key set is configured, require the public key to be a member of it.
5. Remove `policy_signature` from a clone of the document.
6. Verify the signature over the canonical JSON of the remaining document.
7. Reject an unsupported signature algorithm, an empty key or signature, an untrusted key, or a signature mismatch.

The signed body is the received document with only `policy_signature` removed. It is not a re-serialization of the parsed rulepack, so any unknown member present in the received document remains part of the signed bytes. A verifier MUST NOT drop unknown members before verifying.

A rulepack may be used unsigned as local configuration. Signature verification is mandatory when a trusted key set is configured or when the document is distributed as a signed policy update.

## 6. Authenticated X-Wing E2EE Inference and HTTP 402 Settlement

### 6.1 Roles and Surface

A provider exposes quote and completion endpoints. A requester pins the provider identity key, obtains or derives a KEM advertisement, seals a request, pays an invoice, and verifies the sealed response. The protocol is transport-agnostic within the transport rules of section 7.

Standard headers:

| Header | Value | Purpose |
| --- | --- | --- |
| `X-Isidore-Protocol` | `1` | Protocol version |
| `X-Isidore-Encrypted` | `1` | Request or response is an encrypted envelope |
| `X-Isidore-Attestation` | URL-safe base64 canonical JSON | Zero-PII CAT |
| `X-Isidore-Payment-Proof` | URL-safe base64 canonical JSON | Payment proof |
| `X-Isidore-Invoice` | URL-safe base64 canonical JSON, or JSON | Signed invoice for stateless settlement |
| `X-Isidore-PoW-Solution` | ASCII hex | Sentinel proof of work |
| `X-Isidore-Merkle-Proof` | JSON array | Chunk proof when requested |

Responses MUST include `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. Servers MUST NOT log client IP addresses or prompt text.

### 6.2 KEM Advertisement and Pinning

A provider advertises its X-Wing encapsulation key in a `SignedKemAdvertisement`:

| Member | Type | Meaning |
| --- | --- | --- |
| `peer_id` | string | Fingerprint of the identity key |
| `kem_alg` | string | `xwing-x25519-ml-kem-768` |
| `kem_public_key_b64` | string | 1216-byte X-Wing encapsulation key |
| `issued_at` | integer | Unix seconds |
| `expires_at` | integer | Unix seconds |
| `identity_public_key_b64` | string | Provider identity public key |
| `identity_sig_alg` | string | `ed25519`, `ml-dsa-65`, or `ed25519+ml-dsa-65` |
| `signature` | string | Identity signature over the payload |

The signable payload contains every member except `signature`.

Verification MUST:

1. Require the supported KEM identifier.
2. Require `peer_id` to equal the fingerprint of `identity_public_key_b64`.
3. If an expected identity key is pinned, require a constant-time byte equality with it.
4. Reject `issued_at` more than 120 seconds in the future.
5. Reject `expires_at` at or before the current time.
6. Reject a validity window where `expires_at` is not after `issued_at` or exceeds 86,400 seconds.
7. Validate the X-Wing public key: exact 1216-byte length, valid ML-KEM-768 key, non-zero X25519 component.
8. Verify the identity signature.

A requester MUST pin the provider identity key out of band or through a trusted discovery channel. Fetching an advertisement over the same unauthenticated channel that serves the inference request, without pinning, does not establish provider identity. The 86,400-second cap limits the damage of a stale or swapped advertisement.

### 6.3 Sealed Inference Request

The outer request body for an encrypted request is:

`{"envelope": <EncryptedEnvelope>}`

The envelope is opened with the fixed request AAD `isidore:infer:req:v3` (ASCII, 20 bytes). The plaintext is canonical JSON of an inference request with this structure:

| Member | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `model_id` | string | yes | none | Valid model identifier |
| `prompt` | string | yes | none | May be empty when messages are present |
| `max_tokens` | integer | no | `256` | 1 to 32,768 |
| `temperature` | number | no | `0.2` | Finite, between 0.0 and 2.0 inclusive |
| `system_prompt` | string | no | `""` | System instruction |
| `messages` | array | no | `[]` | Chat turns with `role` and `content` |
| `reply_kem_public_key_b64` | string | yes | none | Requester reply X-Wing key |
| `reply_kem_alg` | string | no | absent | Must equal the supported KEM identifier when present |
| `request_nonce` | string | yes | none | Exactly 64 hex characters, 32 random bytes |

Validation MUST reject an empty model identifier, an invalid model identifier, `max_tokens` outside 1 to 32,768, a non-finite or out-of-range temperature, an empty prompt with no messages, an empty role or content in any message, total prompt and message text above 2 MiB, a missing reply key, a reply key above 4,096 base64 characters, an unsupported reply KEM identifier, and a missing or malformed nonce.

The reply key, its algorithm, and the nonce MUST travel inside the authenticated plaintext. An implementation MUST NOT take them from the unauthenticated outer JSON. A request nonce MUST be fresh for every request; reusing one enables response confusion and is forbidden.

### 6.4 Sealed Response and Provider Signature

The provider response object contains:

`model_id`, `merkle_root`, `text`, `prompt_tokens`, `completion_tokens`, `payment_verified`, nullable `invoice_id`, nullable `receipt_id`, and `encrypted`.

For an encrypted response, the provider MUST:

1. Build the response object and canonicalize it.
2. Sign the canonical JSON of `{"request_nonce": <nonce>, "response": <response object>}` with the provider identity key.
3. Insert `request_nonce` and `provider_signature` into a copy of the response object.
4. Seal that object to the requester reply key with AAD `isidore:infer:resp:v3:<request_nonce>:<reply_kem_public_key_b64>`, where the reply key string is exactly the base64 value received inside the request.
5. Return `{"encrypted": true, "envelope": <EncryptedEnvelope>}`.

The requester MUST:

1. Open the envelope with the exact expected AAD derived from its own nonce and reply key. The envelope `aad_b64` MUST equal the expected AAD before decryption.
2. Require the echoed `request_nonce` to equal the nonce it sent.
3. Remove `request_nonce` and `provider_signature` from the decrypted object, canonicalize the remaining response object, and verify `provider_signature` with the pinned provider identity key over `{"request_nonce": <nonce>, "response": <response object>}`. It MUST NOT rely on the envelope alone to establish authorship.
4. Treat a missing, mismatched, or invalid signature as a failed response.

The AAD binds the response to both the request nonce and the exact reply key. The provider signature binds the response body to the provider identity. Both checks are mandatory; either one alone is insufficient.

Responses MUST be bounded in size. Implementations SHOULD cap decrypted response bytes and MUST reject a ciphertext that exceeds their configured limit.

### 6.5 Pricing and Quote

A pricing schedule contains `recipient_address`, `asset`, `chain_id`, `price_per_1k_tokens_atomic`, `min_request_atomic`, `token_contract`, and `invoice_ttl_seconds`.

Validation MUST require a valid EVM recipient, an asset of `ETH` or `USDC` case-insensitively, a valid explicit token contract when non-empty, and a non-negative TTL. `token_contract` resolution order is: explicit contract, canonical USDC contract for the chain, empty. Canonical USDC contracts are:

| Chain | Contract |
| --- | --- |
| 1 Ethereum | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` |
| 8453 Base | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` |
| 42161 Arbitrum | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` |
| 10 Optimism | `0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85` |
| 137 Polygon | `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` |

The quote for `max_tokens` is ceiling-rounded: `ceil(max_tokens * price_per_1k_tokens_atomic / 1000)`, floored at `min_request_atomic`. `max_tokens` of zero MUST fail. Arithmetic overflow MUST fail.

### 6.6 Invoice

An invoice has the members below. `sig_alg` is emitted only when it differs from `ed25519`. The `signature`, `invoice_hash`, and `eip681_uri` members are produced at issuance. `min_block_number` is an optional settlement floor that becomes part of the signed payload when non-zero.

| Member | Type | Meaning |
| --- | --- | --- |
| `invoice_id` | string | `inv_` plus 24 lowercase hex |
| `model_id` | string | Bound model |
| `merkle_root` | string | Bound manifest root, lowercase hex |
| `max_tokens` | integer | Token ceiling |
| `recipient_address` | string | EVM recipient |
| `asset` | string | `ETH` or `USDC` |
| `chain_id` | integer | Settlement chain |
| `amount_atomic` | integer | Amount due |
| `token_contract` | string | ERC-20 contract or empty |
| `issued_at` | integer | Unix seconds |
| `expires_at` | integer | Unix seconds |
| `provider_public_key` | string | Provider identity key |
| `sig_alg` | string | Optional signature algorithm |
| `signature` | string | Provider signature |
| `invoice_hash` | string | `0x` plus `keccak256(invoice_id)` |
| `min_block_number` | integer | Optional settlement floor |
| `eip681_uri` | string | Derived payment URI |

The provider signature covers `invoice_id`, `model_id`, `merkle_root`, `max_tokens`, `recipient_address`, `asset`, `chain_id`, `amount_atomic`, `token_contract`, `issued_at`, `expires_at`, `provider_public_key`, `sig_alg` when non-default, and `min_block_number` when it is greater than zero. `signature`, `invoice_hash`, and `eip681_uri` are excluded.

`invoice_hash` is derived, never trusted from input: it MUST equal `"0x" + lowercase_hex(Keccak256(UTF-8(invoice_id)))`. Because `invoice_id` is signed, the on-chain binding is transitively authenticated.

`min_block_number` is an optional settlement floor that blocks historical transaction replay. When it is greater than zero, it MUST be inserted into the signable payload as a JSON integer and covered by the provider signature. When it is zero, it MUST be omitted from both the wire form and the payload, preserving compatibility with invoices that allow any block. A provider MUST pin the floor before signing, and MUST re-sign whenever the floor changes. Because the floor is signed, it cannot be stripped or zeroed in transit. A verifier MUST reject a transaction mined before `min_block_number`, and MUST reject an invoice whose signature does not cover the floor presented on the wire.

Verification of an invoice MUST require:

1. The presented provider public key equals the pinned provider key exactly.
2. The signature verifies over the signable payload with `sig_alg`, including `min_block_number` when the wire presents a non-zero value.
3. `expires_at` is strictly greater than the current time.
4. `invoice_hash` matches the derivation. A client MUST recompute the EIP-681 URI from the parsed invoice fields and MUST NOT pay a URI that differs from its recomputation.

Parsing a wire invoice MUST recompute `invoice_hash`, lowercase `merkle_root`, trim and uppercase `asset`, validate the recipient, default `token_contract`, `signature`, and `min_block_number` when absent, and normalize `sig_alg`.

### 6.7 EIP-681 Payment URI

For native ETH:

`ethereum:<recipient>@<chain_id>?value=<amount_atomic>`

For an ERC-20 asset with a resolved contract:

`ethereum:<contract>@<chain_id>/transfer?address=<recipient>&uint256=<amount_atomic>`

If the asset is not ETH and no contract is resolved, the native form using the recipient is emitted. Amounts are decimal integers. Addresses preserve their original hex case. The URI MUST match `spec/conformance_v1.json` exactly:

- ETH on chain 8453, amount 500000000000000: `ethereum:0x243eeB1ae280044bcAA675185f1907477dfFd6a5@8453?value=500000000000000`
- USDC on chain 8453, amount 25000: `ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer?address=0x243eeB1ae280044bcAA675185f1907477dfFd6a5&uint256=25000`

### 6.8 Payment Proof

A payment proof has `invoice_id`, `method`, `chain_id`, `asset`, `amount_atomic`, `recipient_address`, `tx_hash`, `voucher_id`, `payer_public_key`, optional `sig_alg`, and `signature`.

`method` is `onchain_tx` or `signed_voucher`. Unknown methods MUST be rejected. `asset` MUST be non-empty and is uppercased. The recipient MUST be a valid EVM address.

The payer signature on a signed voucher covers `invoice_id`, `method`, `chain_id`, `asset` (uppercase), `amount_atomic`, `recipient_address`, `tx_hash`, `voucher_id`, `payer_public_key`, and `sig_alg` when non-default. `signature` is excluded.

Voucher verification MUST require:

1. `method` is `signed_voucher`.
2. `invoice_id` equals the invoice.
3. `chain_id` equals the invoice chain and `asset` equals the invoice asset case-insensitively.
4. `recipient_address` equals the invoice recipient case-insensitively.
5. `amount_atomic` is at least the invoice amount.
6. `payer_public_key` is trusted, unless the provider explicitly accepts any valid key.
7. The payer signature verifies.

On-chain proofs carry no payer signature and an empty payer key. They are verified by the EVM verifier of section 6.10. The header `X-Isidore-Payment-Proof` carries URL-safe base64 canonical JSON. Both padded and unpadded URL-safe and standard alphabets MAY be accepted on decode. The encoded value MUST NOT exceed 32,768 bytes, and the decoded value MUST NOT exceed 16,384 bytes.

### 6.9 Stateless Invoice Header

A requester that has paid may send the signed invoice in `X-Isidore-Invoice`. The value is URL-safe base64 canonical JSON, or a plain JSON object for manual use. The raw header MUST NOT exceed 16,384 bytes. A malformed header is ignored and surfaces as an unknown invoice, which MUST cause payment rejection rather than a server error.

The provider MUST verify the invoice signature and expiry before accepting it, MUST require the payment proof to settle that exact invoice, and MUST reject a request whose `max_tokens` exceeds the invoice token ceiling. Providers SHOULD also retain live invoices in a bounded store and evict expired entries; the signed header exists so settlement survives cache eviction.

### 6.10 Atomic Replay Protection

The replay key is:

- `tx:<chain_id>:<tx_hash>` for `onchain_tx`.
- `voucher:<voucher_id>` for `signed_voucher`.

A voucher identifier MUST be non-empty. A transaction hash MUST be normalized to lowercase and match `0x` plus 64 hex characters.

Redemption MUST be atomic. The reference implementation inserts the replay key into a SQLite table whose primary key is the replay key, in WAL mode with `synchronous = FULL` and a 5-second busy timeout. A uniqueness violation is a replay and MUST be reported as such. A check-then-act sequence without a uniqueness constraint is not conforming because two concurrent requests can both pass the check.

Implementations SHOULD also hold an in-flight guard so a redelivered request during verification cannot start a second settlement, and MUST remove the guard on completion or failure.

### 6.11 Chain-Pinned EVM Verification

On-chain verification MUST perform all of the following:

1. Require `invoice_id`, `chain_id`, and `asset` to match the invoice.
2. Normalize and validate the transaction hash.
3. Query `eth_chainId` from the configured RPC and require it to equal the invoice chain id. A proof-supplied chain id MUST NOT be trusted on its own.
4. Require a mined receipt with status `0x1`.
5. Require the transaction block to be at or after `invoice.min_block_number`.
6. Require the RPC latest block to be at or after the transaction block.
7. Require the configured minimum confirmations.
8. Require the block timestamp to be at or after `invoice.issued_at - max_clock_skew_seconds`.
9. Require on-chain invoice binding when enabled: calldata memo bytes or a trusted payment-router `Paid` event MUST commit to `invoice.invoice_hash`.
10. For ETH, require the transaction recipient to equal the invoice recipient and the value to be at least the invoice amount, or a router credit that matches the recipient and amount.
11. For ERC-20, require a configured token contract and sum canonical `Transfer` logs from that contract to the invoice recipient, requiring at least the invoice amount. A log with a non-canonical topic count, such as an ERC-721 `Transfer`, MUST NOT count.
12. Reject on any RPC error, missing field, malformed quantity, or mismatch.

The HTTP client used for RPC MUST NOT follow redirects, MUST bound the response body, MUST enforce a timeout, and in production MUST pass the SSRF rules of section 7.3. Loopback RPC is permitted only when explicitly configured.

### 6.12 Status Codes and Error Codes

Non-200 responses MUST carry a stable error identifier in a JSON `error` member. The following codes are defined:

- `400` `BAD_REQUEST`
- `402` `PAYMENT_REQUIRED`, with an `invoice` object
- `402` `PAYMENT_INVALID`
- `403` `COMPLIANCE_ATTESTATION_REQUIRED`
- `403` `ATTESTATION_INVALID`
- `403` `POLICY_BLOCKED`
- `403` `SPY_BOT_BLOCKED`
- `404` `MANIFEST_NOT_FOUND`
- `404` `MODEL_NOT_FOUND`
- `404` `CHUNK_NOT_IN_MANIFEST`
- `404` `CHUNK_MISSING`
- `404` `ROUTE_NOT_FOUND`
- `413` `PAYLOAD_TOO_LARGE`
- `426` `ENCRYPTION_REQUIRED`
- `429` `POW_CHALLENGE_REQUIRED`
- `503` `SERVER_BUSY`
- `500` `INTERNAL_ERROR`

Error responses MUST NOT contain stack traces, filesystem paths, SQL text, key material, prompts, or attestation contents.

## 7. Swarm Transport, SSRF Defense, SOCKS5h Isolation, Sentinel, and Peer Gossip

### 7.1 Transport

Nodes speak HTTP/2 with HTTP/1.1 fallback. TLS 1.3 SHOULD be used outside loopback and private networks, with `X25519MLKEM768` preferred. Direct cleartext is permitted only on loopback, a private network, or behind a trusted local reverse proxy that terminates TLS.

Clients MUST:

- Disable automatic redirects.
- Bound response bodies and header sizes.
- Apply connect and request timeouts.
- Validate every advertised peer URL before dialing.
- Resolve once and pin the validated address for the connection attempt to prevent DNS rebinding.

### 7.2 Endpoint Surface

Swarm endpoints:

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/v1/health` | Status, policy id, counters |
| `GET` | `/v1/capabilities` | Protocol, schema, algorithms, PQ TLS groups |
| `GET` | `/v1/models` | Catalog with Merkle roots and tiers |
| `GET` | `/v1/manifests/{ref}` | Signed manifest by root or model id |
| `GET` | `/v1/chunks/{merkle_root}/{chunk_digest}` | Raw chunk, optional proof |
| `GET` | `/v1/gossip/peers` | Live signed peer announcements |
| `POST` | `/v1/gossip/peers` | Verify and merge announcements |

Inference endpoints:

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/v1/inference/health` | Provider key, KEM advertisement, E2EE state, pricing |
| `GET` | `/v1/inference/capabilities` | Algorithms, payment methods, assets, chains |
| `GET` | `/v1/inference/models` | Hosted models |
| `POST` | `/v1/inference/quote` | Signed invoice with EIP-681 URI |
| `POST` | `/v1/inference/completions` | Encrypted completion, policy and payment enforced |

Gateway endpoints expose `/health`, `/v1/models`, `/v1/chat/completions`, and `/v1/completions` in OpenAI-compatible form. The gateway is a privacy shim; it does not relax any rule in this standard.

### 7.3 SSRF Defense

The peer URL validator MUST reject:

1. A URL that is empty or contains control characters.
2. A missing authority or a host that cannot be parsed.
3. A scheme other than `http` or `https`.
4. Embedded credentials.
5. A query string.
6. A fragment.
7. A cloud metadata hostname or address, including common provider aliases.
8. A `localhost` or `*.localhost` hostname, because a forwarded proxy request could resolve it inside the proxy.
9. An obfuscated numeric host literal, including decimal, hexadecimal, octal, and mixed forms.
10. Any IP literal in a forbidden range: loopback, RFC 1918 private, carrier-grade NAT, unique local, link-local, unspecified, documentation, multicast, broadcast, and IPv4-mapped, NAT64, 6to4, Teredo, and IPv4-translated equivalents.

The validator MUST inspect the raw authority before URL normalization so an obfuscated literal cannot be normalized into a permitted host. `.onion` v3 hostnames are permitted because they are reachable only through the SOCKS5h connector of section 7.4.

Production clients MUST use a resolver that only returns already-validated public addresses, and MUST connect to the validated address rather than re-resolving the hostname at connect time.

### 7.4 SOCKS5h and Tor Isolation

The SOCKS5 connector MUST implement RFC 1928 no-authentication with remote domain name resolution (`ATYP=0x03`). It MUST NOT use local DNS for a proxied target, so `.onion` names never leak to a local resolver. A `socks5://` proxy URL MUST be normalized to `socks5h://` semantics. A proxy that demands authentication MUST be rejected rather than bypassed.

An implementation MUST NOT resolve an `.onion` host locally, MUST NOT dial an `.onion` host directly, and MUST NOT fall back to a direct connection when the proxy fails. Failure to reach the proxy is a connection failure, not an invitation to leak.

### 7.5 Bounded Sentinel

The Sentinel is a RAM-only, O(1)-bounded abuse defense. The reference defaults are:

- Maximum buckets: 16,384, managed by an LRU cache.
- Window: 60 seconds.
- Scrapes per window: 25.
- Not-found probes per window: 10.
- Authentication failures per window: 5.
- Ban duration: 900 seconds.
- Proof-of-work difficulty: 14 leading zero bits.
- Salt rotation: 86,400 seconds.
- Tor-safe loopback behavior: enabled.

Honeypot trap paths MUST NOT map to real handlers. The reference set is `/admin`, `/wp-login.php`, `/.env`, `/.git/config`, `/metrics`, `/debug`, `/v1/users`, `/v1/logs`, `/v1/receipts`, `/v1/identities`, and `/v1/ip-log`. A request to a trap path is recorded as a hostile probe.

A proof-of-work challenge is answered with an ASCII hex nonce. The digest is `BLAKE3(challenge || ":" || nonce)`, and the solution MUST have at least the advertised number of leading zero bits. A nonce longer than 64 characters is invalid.

The Sentinel MUST bound memory independently of request volume. Unbounded maps keyed by source address are not conforming. Because source addresses are personal data, the Sentinel MUST use them only in memory for rate limiting and MUST NOT persist or log them.

### 7.6 Signed Peer Gossip

A peer announcement has:

| Member | Type | Meaning |
| --- | --- | --- |
| `peer_id` | string | 16-hex identity fingerprint |
| `endpoint_url` | string | SSRF-validated endpoint, at most 512 bytes |
| `services` | array | One or more of `models`, `inference`, `gossip`, no duplicates |
| `seq` | integer | Monotonic sequence, at least 1 |
| `timestamp` | integer | Unix seconds |
| `ttl_seconds` | integer | 30 to 604,800 |
| `public_key_b64` | string | Identity public key |
| `sig_alg` | string | Signature algorithm, default `ed25519` |
| `kem_public_key_b64` | string | Optional 1216-byte X-Wing key |
| `kem_alg` | string | Required exactly when the KEM key is present |
| `signature` | string | Identity signature |

The signable payload contains `peer_id`, `endpoint_url`, `services`, `seq`, `timestamp`, `ttl_seconds`, `public_key_b64`, `sig_alg`, and, only when `kem_public_key_b64` is non-empty, `kem_public_key_b64` and `kem_alg`.

Verification MUST:

1. Validate the endpoint URL under section 7.3 and its 512-byte limit.
2. Require 1 to 3 services, all in the allowed set, with no duplicates.
3. Require the KEM fields to be both empty or both present, the supported algorithm, and a 1216-byte key.
4. Require `seq` at least 1 and at most the signed 64-bit maximum.
5. Require `ttl_seconds` in 30 to 604,800.
6. Require `peer_id` to equal the fingerprint of `public_key_b64`.
7. Reject a timestamp more than 300 seconds in the future.
8. Reject a record whose `timestamp + ttl_seconds` is before the current time.
9. Verify the signature.

Merging MUST verify every announcement before acquiring the storage lock, prune expired rows, reject a sequence at or below the stored sequence for the same peer, reject a record that changes the public key for an existing peer identifier, and clamp a future timestamp to the current time when computing expiry. The table MUST be capped at 1,024 live records. When full, an unknown peer MUST be refused rather than evicting an established peer, because `peer_id` is self-minted and an eviction policy would allow a Sybil flood to eclipse the honest view.

Discovery returns live, verified records sorted by timestamp descending and then peer identifier ascending. An implementation MUST NOT return an unverified stored record.

## 8. Versioning, Backward Compatibility, and Security Considerations

### 8.1 Versioning

- The wire protocol version is `1`.
- The schema major version is `1`. A manifest with `schema_version` major other than `1` MUST be rejected.
- A minor version increase may add optional members. A v1 reader MUST ignore unknown non-PII members.
- A new hash, signature, or KEM algorithm requires a new identifier. Implementations that do not recognize the identifier MUST reject the object. They MUST NOT treat an unknown identifier as the default.
- Removing a member, changing a type, changing a canonical encoding rule, or changing a verification decision requires a new major version.

### 8.2 Backward Compatibility Rules

1. Optional members with defaults MUST behave identically when absent and when set to the documented default.
2. A reader MUST NOT require a member that a producer may omit, such as a zero `min_block_number` that is intentionally absent from both the wire and the signable payload.
3. A reader MUST accept padded and unpadded URL-safe base64 for headers, and MAY accept the standard alphabet for payment proofs, while producers MUST emit padded URL-safe base64.
4. Signature verification MUST reconstruct typed values, so a lenient numeric-string reader remains interoperable with a strict integer producer.
5. An implementation MUST NOT weaken a mandatory check to accept an older producer.

### 8.3 Threat Model and Mitigations

**Tampered artifact.** The Merkle root and per-chunk digests bind content. A modified chunk fails its digest or the root check. A modified manifest fails the publisher signature.

**Algorithm downgrade.** Non-default algorithms are bound into signed payloads. Unknown algorithms fail closed. Hybrid signatures require both halves.

**Signature malleability and small-order forgery.** Ed25519 uses strict verification. ML-DSA follows FIPS 204 with an empty context. Hybrid verification is conjunctive.

**Cross-protocol signature reuse.** Each object has a distinct signable payload. Implementations MUST NOT reuse a signature across object types even if the JSON happens to match.

**Replay of payments.** Unique replay keys are inserted under a database primary key. Sequence checks and `min_block_number` reject historical transactions. Block timestamps must follow invoice issuance.

**Cross-chain payment confusion.** The verifier pins the RPC chain id to the invoice chain id and never trusts the proof chain id alone.

**Invoice substitution.** `invoice_hash` is derived from the signed `invoice_id`, and on-chain binding requires that hash in calldata or a trusted router event.

**Quote cache loss.** The signed invoice header lets a provider settle a paid request after eviction, while signature and expiry checks prevent forgery.

**Reflection and response confusion.** The reply KEM key and request nonce are inside the request AEAD. The response AAD binds both. The provider response signature binds the response body. A requester MUST reject a response with the wrong nonce.

**PII leakage.** Only salted commitments appear on the wire. Forbidden keys are rejected recursively. Receipts are zero-PII. Logs exclude prompts, completions, headers, and client addresses.

**SSRF and DNS rebinding.** Advertised URLs are statically validated before dialing, resolved once, and pinned. Metadata hosts, private ranges, and obfuscated literals are rejected. Redirects are disabled.

**Tor deanonymization.** `.onion` targets use SOCKS5h remote DNS only. Direct fallback is forbidden.

**Sybil eclipse.** The gossip table is capped and refuses unknown peers when full instead of evicting live honest peers. Future timestamps are clamped.

**Resource exhaustion.** Header, body, table, invoice, and sentinel bounds are mandatory. Expensive signature verification is performed before taking a shared storage lock.

**Key compromise.** Revocation covers token identifiers, issuer keys, and publishers. A KEM advertisement is capped at 86,400 seconds so a compromised or stale reply key ages out. Long-term identity keys SHOULD be rotated with overlapping validity.

**Quantum adversary.** Signatures, key encapsulation, and TLS can all operate with post-quantum or hybrid primitives. Deployments that require PQ security MUST select `ml-dsa-65` or `ed25519+ml-dsa-65` and the X-Wing KEM, and SHOULD prefer `X25519MLKEM768` for transport.

### 8.4 Interoperability Note: X-Wing Key Layout

The normative X-Wing encapsulation key layout in this standard is `ek_M || ek_X` (equivalently `pk_M || pk_X`), with the 1184-byte ML-KEM-768 key first, matching `draft-connolly-cfrg-xwing-kem`. Independent implementations MUST use this order for the identifier `xwing-x25519-ml-kem-768`.

An earlier revision of the v3 `isidore-crypto` crate encoded the X25519 component first and the ML-KEM component second. That historical order is non-conformant and MUST NOT be accepted under this identifier. The current reference implementation uses the normative order and rejects zero and low-order X25519 components. A deployment that must read artifacts produced by the older build MUST migrate them or negotiate a distinct KEM identifier; it MUST NOT silently accept both orders under one identifier.

This note is informational about historical builds. It does not weaken the normative requirement.

### 8.5 Privacy Considerations

The protocol is designed so that a peer can verify compliance without learning identity. Operators SHOULD:

- Avoid correlating commitments across issuers.
- Rotate salts and never reuse a salt for a new issuance.
- Keep receipts free of request metadata that could re-identify a subject.
- Avoid logging network addresses, even transiently, beyond the in-memory Sentinel window.
- Treat model descriptions and categories as public data, not as a covert channel for personal data.

### 8.6 References

- RFC 2119 and RFC 8174, Key words for use in RFCs to Indicate Requirement Levels.
- RFC 1928, SOCKS Protocol Version 5.
- RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3.
- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard.
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard.
- `draft-connolly-cfrg-xwing-kem`, X-Wing: A post-quantum hybrid KEM.
- RFC 7748, Elliptic Curves for Security (X25519).
- NIST SP 800-38D, Galois/Counter Mode.
- RFC 5869, HKDF.
- EIP-681, URL Format for Transaction Requests.
- EIP-55, Mixed-case checksum address encoding.
- `spec/conformance_v1.json`, normative cross-language vectors.
- `spec/CONFORMANCE.md`, certification procedure.
- `spec/schemas/`, machine-readable JSON Schemas.
