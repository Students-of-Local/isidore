#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Signature primitives: Ed25519, NIST FIPS 204 ML-DSA-65, and the hybrid
//! `ed25519+ml-dsa-65` construction, byte-compatible with `rust/src/crypto.rs`.
//!
//! Private key material, including every decoded seed buffer, is wrapped in
//! [`zeroize::Zeroizing`] so it is wiped when dropped. Operations fail closed:
//! unsupported algorithms return [`CryptoError::UnsupportedSignature`], while
//! malformed verification input returns `Ok(false)` and never panics.

use std::fmt;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqSigner, Verifier as PqVerifier};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hash::{canonical_json_bytes, sha256_hex};
use crate::CryptoError;

/// Default signature algorithm for new keys.
pub const DEFAULT_SIG_ALG: &str = "ed25519";
/// NIST FIPS 204 ML-DSA-65 post-quantum signature algorithm.
pub const PQ_SIG_ALG: &str = "ml-dsa-65";
/// Hybrid Ed25519 + ML-DSA-65 signature algorithm.
pub const HYBRID_PQ_SIG_ALG: &str = "ed25519+ml-dsa-65";

const ED25519_PRIV_LEN: usize = 32;
const ED25519_PUB_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;
const ML_DSA_SEED_LEN: usize = 32;

/// Signature algorithms accepted by this module, in canonical order.
pub fn supported_signature_algorithms() -> &'static [&'static str] {
    &["ed25519", "ed25519+ml-dsa-65", "ml-dsa-65"]
}

/// An opaque signing key pair whose private half is wiped on drop.
#[derive(Clone)]
pub struct KeyPair {
    private_key_b64: Zeroizing<String>,
    pub public_key_b64: String,
    pub sig_alg: String,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("private_key_b64", &"<redacted>")
            .field("public_key_b64", &self.public_key_b64)
            .field("sig_alg", &self.sig_alg)
            .finish()
    }
}

impl Zeroize for KeyPair {
    fn zeroize(&mut self) {
        self.private_key_b64.zeroize();
    }
}

impl ZeroizeOnDrop for KeyPair {}

impl KeyPair {
    /// Build a key pair from already-encoded parts. The private key is moved
    /// into a self-zeroizing buffer.
    pub fn from_parts(private_key_b64: String, public_key_b64: String, sig_alg: String) -> Self {
        let private_key_b64 = Zeroizing::new(private_key_b64);
        Self {
            private_key_b64,
            public_key_b64,
            sig_alg,
        }
    }

    /// Standard base64 private key material.
    pub fn private_key_b64(&self) -> &str {
        self.private_key_b64.as_str()
    }

    /// Generate a fresh key pair for `sig_alg`.
    ///
    /// Ed25519 stores the 32-byte seed. ML-DSA-65 stores the 32-byte key
    /// generation seed (the expanded key is derived at signing time), and the
    /// hybrid algorithm stores `ed25519 seed || ml-dsa-65 seed`.
    pub fn generate(sig_alg: &str) -> Result<Self, CryptoError> {
        match sig_alg.trim().to_ascii_lowercase().as_str() {
            DEFAULT_SIG_ALG => {
                let sk = SigningKey::generate(&mut OsRng);
                let vk = sk.verifying_key();
                Ok(Self::from_parts(
                    B64.encode(sk.to_bytes()),
                    B64.encode(vk.to_bytes()),
                    DEFAULT_SIG_ALG.to_string(),
                ))
            }
            PQ_SIG_ALG => {
                let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_LEN]);
                OsRng.fill_bytes(seed.as_mut_slice());
                let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
                Ok(Self::from_parts(
                    B64.encode(seed.as_slice()),
                    B64.encode(pk.into_bytes()),
                    PQ_SIG_ALG.to_string(),
                ))
            }
            HYBRID_PQ_SIG_ALG => {
                let ed_sk = SigningKey::generate(&mut OsRng);
                let ed_vk = ed_sk.verifying_key();
                let mut pq_seed = Zeroizing::new([0u8; ML_DSA_SEED_LEN]);
                OsRng.fill_bytes(pq_seed.as_mut_slice());
                let (pq_pk, _pq_sk) = ml_dsa_65::KG::keygen_from_seed(&pq_seed);
                let mut priv_combined =
                    Zeroizing::new(Vec::with_capacity(ED25519_PRIV_LEN + ML_DSA_SEED_LEN));
                priv_combined.extend_from_slice(&ed_sk.to_bytes());
                priv_combined.extend_from_slice(pq_seed.as_slice());
                let mut pub_combined = Vec::with_capacity(ED25519_PUB_LEN + ml_dsa_65::PK_LEN);
                pub_combined.extend_from_slice(&ed_vk.to_bytes());
                pub_combined.extend_from_slice(&pq_pk.into_bytes());
                Ok(Self::from_parts(
                    B64.encode(priv_combined.as_slice()),
                    B64.encode(pub_combined),
                    HYBRID_PQ_SIG_ALG.to_string(),
                ))
            }
            other => Err(CryptoError::UnsupportedSignature(other.to_string())),
        }
    }

    /// First 16 hex characters of the SHA-256 of the decoded public key,
    /// matching the Python and legacy Rust implementations.
    pub fn fingerprint(&self) -> Result<String, CryptoError> {
        public_key_fingerprint(&self.public_key_b64)
    }
}

/// First 16 hex characters of the SHA-256 of the decoded public key.
pub fn public_key_fingerprint(public_key_b64: &str) -> Result<String, CryptoError> {
    let raw = B64
        .decode(public_key_b64)
        .map_err(|e| CryptoError::InvalidMaterial(e.to_string()))?;
    Ok(sha256_hex(&raw)[..16].to_string())
}

fn sign_mldsa65_from_seed(seed_bytes: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let seed: Zeroizing<[u8; ML_DSA_SEED_LEN]> =
        Zeroizing::new(seed_bytes.try_into().map_err(|_| {
            CryptoError::InvalidMaterial("ML-DSA-65 private seed must be 32 bytes".into())
        })?);
    let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let sig = sk
        .try_sign(msg, &[])
        .map_err(|e| CryptoError::InvalidMaterial(format!("ML-DSA-65 signing failed: {e}")))?;
    Ok(sig.to_vec())
}

fn verify_mldsa65_raw(pk_bytes: &[u8], sig_bytes: &[u8], msg: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(msg, &sig_arr, &[])
}

/// Sign raw bytes with `private_key_b64`, returning a base64 signature.
///
/// Decoded private key bytes are held in zeroizing buffers for the duration of
/// the call and intermediate seed copies are zeroized as well.
pub fn sign_bytes(msg: &[u8], private_key_b64: &str, sig_alg: &str) -> Result<String, CryptoError> {
    let raw_priv = Zeroizing::new(
        B64.decode(private_key_b64)
            .map_err(|e| CryptoError::InvalidMaterial(e.to_string()))?,
    );
    match sig_alg.trim().to_ascii_lowercase().as_str() {
        DEFAULT_SIG_ALG => {
            let key_arr: Zeroizing<[u8; ED25519_PRIV_LEN]> =
                Zeroizing::new(raw_priv.as_slice().try_into().map_err(|_| {
                    CryptoError::InvalidMaterial("Ed25519 private key must be 32 bytes".into())
                })?);
            let sk = SigningKey::from_bytes(&key_arr);
            let sig = sk.sign(msg);
            Ok(B64.encode(sig.to_bytes()))
        }
        PQ_SIG_ALG => {
            let sig = sign_mldsa65_from_seed(raw_priv.as_slice(), msg)?;
            Ok(B64.encode(sig))
        }
        HYBRID_PQ_SIG_ALG => {
            if raw_priv.len() != ED25519_PRIV_LEN + ML_DSA_SEED_LEN {
                return Err(CryptoError::InvalidMaterial(
                    "Hybrid ed25519+ml-dsa-65 private key must be 64 bytes".into(),
                ));
            }
            let ed_arr: Zeroizing<[u8; ED25519_PRIV_LEN]> =
                Zeroizing::new(raw_priv[..ED25519_PRIV_LEN].try_into().map_err(|_| {
                    CryptoError::InvalidMaterial("Invalid Ed25519 key slice".into())
                })?);
            let ed_sig = SigningKey::from_bytes(&ed_arr).sign(msg);
            let pq_sig = sign_mldsa65_from_seed(&raw_priv[ED25519_PRIV_LEN..], msg)?;
            let mut combined = Vec::with_capacity(ED25519_SIG_LEN + pq_sig.len());
            combined.extend_from_slice(&ed_sig.to_bytes());
            combined.extend_from_slice(&pq_sig);
            Ok(B64.encode(combined))
        }
        other => Err(CryptoError::UnsupportedSignature(other.to_string())),
    }
}

/// Fail-closed verification of a raw-bytes signature.
///
/// Returns `Err(UnsupportedSignature)` for unknown algorithms and `Ok(false)`
/// for empty, malformed, or mismatched key/signature material.
pub fn verify_bytes(
    msg: &[u8],
    signature_b64: &str,
    public_key_b64: &str,
    sig_alg: &str,
) -> Result<bool, CryptoError> {
    let alg = sig_alg.trim().to_ascii_lowercase();
    if !matches!(
        alg.as_str(),
        DEFAULT_SIG_ALG | PQ_SIG_ALG | HYBRID_PQ_SIG_ALG
    ) {
        return Err(CryptoError::UnsupportedSignature(alg));
    }
    if signature_b64.is_empty() || public_key_b64.is_empty() {
        return Ok(false);
    }
    let Ok(raw_pub) = B64.decode(public_key_b64) else {
        return Ok(false);
    };
    let Ok(raw_sig) = B64.decode(signature_b64) else {
        return Ok(false);
    };

    match alg.as_str() {
        DEFAULT_SIG_ALG => {
            let Ok(pk_arr): Result<[u8; ED25519_PUB_LEN], _> = raw_pub.try_into() else {
                return Ok(false);
            };
            let Ok(sig_arr): Result<[u8; ED25519_SIG_LEN], _> = raw_sig.try_into() else {
                return Ok(false);
            };
            let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
                return Ok(false);
            };
            Ok(vk
                .verify_strict(msg, &EdSignature::from_bytes(&sig_arr))
                .is_ok())
        }
        PQ_SIG_ALG => Ok(verify_mldsa65_raw(&raw_pub, &raw_sig, msg)),
        HYBRID_PQ_SIG_ALG => {
            if raw_pub.len() != ED25519_PUB_LEN + ml_dsa_65::PK_LEN
                || raw_sig.len() != ED25519_SIG_LEN + ml_dsa_65::SIG_LEN
            {
                return Ok(false);
            }
            let Ok(ed_pk_arr): Result<[u8; ED25519_PUB_LEN], _> =
                raw_pub[..ED25519_PUB_LEN].try_into()
            else {
                return Ok(false);
            };
            let Ok(ed_sig_arr): Result<[u8; ED25519_SIG_LEN], _> =
                raw_sig[..ED25519_SIG_LEN].try_into()
            else {
                return Ok(false);
            };
            let Ok(ed_vk) = VerifyingKey::from_bytes(&ed_pk_arr) else {
                return Ok(false);
            };
            if ed_vk
                .verify_strict(msg, &EdSignature::from_bytes(&ed_sig_arr))
                .is_err()
            {
                return Ok(false);
            }
            Ok(verify_mldsa65_raw(
                &raw_pub[ED25519_PUB_LEN..],
                &raw_sig[ED25519_SIG_LEN..],
                msg,
            ))
        }
        _ => Err(CryptoError::UnsupportedSignature(alg)),
    }
}

/// Sign the canonical JSON encoding of `payload`.
pub fn sign_payload(
    payload: &Value,
    private_key_b64: &str,
    sig_alg: &str,
) -> Result<String, CryptoError> {
    let msg = canonical_json_bytes(payload);
    sign_bytes(&msg, private_key_b64, sig_alg)
}

/// Verify a signature over the canonical JSON encoding of `payload`.
pub fn verify_payload(
    payload: &Value,
    signature_b64: &str,
    public_key_b64: &str,
    sig_alg: &str,
) -> Result<bool, CryptoError> {
    let msg = canonical_json_bytes(payload);
    verify_bytes(&msg, signature_b64, public_key_b64, sig_alg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ALL_ALGS: [&str; 3] = [DEFAULT_SIG_ALG, HYBRID_PQ_SIG_ALG, PQ_SIG_ALG];

    fn flip_b64_byte(encoded: &str, index: usize) -> String {
        let mut raw = B64.decode(encoded).expect("valid base64 input");
        raw[index] ^= 0x01;
        B64.encode(raw)
    }

    fn sample_payload() -> Value {
        json!({
            "beta": {"unicode": "café", "flag": true, "nothing": null},
            "alpha": [1, 2, 3],
            "count": 42,
        })
    }

    #[test]
    fn supported_algorithms_are_stable() {
        let expected: &[&str] = &["ed25519", "ed25519+ml-dsa-65", "ml-dsa-65"];
        assert_eq!(supported_signature_algorithms(), expected);
    }

    #[test]
    fn keypair_generation_for_every_algorithm() {
        for alg in ALL_ALGS {
            let kp = KeyPair::generate(alg).expect("generate keypair");
            assert_eq!(kp.sig_alg, alg);
            assert!(!kp.private_key_b64().is_empty());
            assert!(!kp.public_key_b64.is_empty());
            assert_eq!(
                kp.fingerprint().expect("fingerprint").len(),
                16,
                "fingerprints are truncated SHA-256 hex"
            );
        }
    }

    #[test]
    fn ed25519_sign_verify_bytes_and_payload() {
        let kp = KeyPair::generate(DEFAULT_SIG_ALG).expect("ed25519 keypair");
        let sig =
            sign_bytes(b"hello isidore", kp.private_key_b64(), &kp.sig_alg).expect("sign bytes");
        assert!(
            verify_bytes(b"hello isidore", &sig, &kp.public_key_b64, &kp.sig_alg)
                .expect("verify bytes")
        );

        let payload = sample_payload();
        let sig =
            sign_payload(&payload, kp.private_key_b64(), DEFAULT_SIG_ALG).expect("sign payload");
        assert!(
            verify_payload(&payload, &sig, &kp.public_key_b64, DEFAULT_SIG_ALG)
                .expect("verify payload")
        );
    }

    #[test]
    fn ed25519_rejects_tampering() {
        let kp = KeyPair::generate(DEFAULT_SIG_ALG).expect("ed25519 keypair");
        let msg = b"transfer:100";
        let sig = sign_bytes(msg, kp.private_key_b64(), DEFAULT_SIG_ALG).expect("sign");

        assert!(
            !verify_bytes(b"transfer:101", &sig, &kp.public_key_b64, DEFAULT_SIG_ALG)
                .expect("verify tampered message")
        );
        assert!(!verify_bytes(
            msg,
            &flip_b64_byte(&sig, 7),
            &kp.public_key_b64,
            DEFAULT_SIG_ALG
        )
        .expect("verify tampered signature"));
        assert!(!verify_bytes(
            msg,
            &sig,
            &flip_b64_byte(&kp.public_key_b64, 7),
            DEFAULT_SIG_ALG
        )
        .expect("verify tampered public key"));

        let payload = sample_payload();
        let sig =
            sign_payload(&payload, kp.private_key_b64(), DEFAULT_SIG_ALG).expect("sign payload");
        let mut tampered = payload.clone();
        tampered["count"] = json!(43);
        assert!(
            !verify_payload(&tampered, &sig, &kp.public_key_b64, DEFAULT_SIG_ALG)
                .expect("verify tampered payload")
        );
    }

    #[test]
    fn ed25519_rejects_small_order_identity_forgery() {
        let mut identity_pub = [0u8; ED25519_PUB_LEN];
        identity_pub[0] = 1;
        let mut forged_sig = [0u8; ED25519_SIG_LEN];
        forged_sig[0] = 1;

        assert!(
            !verify_bytes(
                b"any message at all",
                &B64.encode(forged_sig),
                &B64.encode(identity_pub),
                DEFAULT_SIG_ALG,
            )
            .expect("verify identity forgery"),
            "small-order identity public key must not verify a universal forgery"
        );

        let mut hybrid_pub = vec![0u8; ED25519_PUB_LEN + ml_dsa_65::PK_LEN];
        hybrid_pub[0] = 1;
        let mut hybrid_sig = vec![0u8; ED25519_SIG_LEN + ml_dsa_65::SIG_LEN];
        hybrid_sig[0] = 1;
        assert!(
            !verify_bytes(
                b"any message at all",
                &B64.encode(hybrid_sig),
                &B64.encode(hybrid_pub),
                HYBRID_PQ_SIG_ALG,
            )
            .expect("verify hybrid identity forgery"),
            "small-order identity key half must not verify a hybrid forgery"
        );
    }

    #[test]
    fn mldsa65_sign_verify_and_tampering() {
        let kp = KeyPair::generate(PQ_SIG_ALG).expect("ml-dsa-65 keypair");
        let msg = b"post-quantum payload";
        let sig = sign_bytes(msg, kp.private_key_b64(), PQ_SIG_ALG).expect("sign");
        let raw_sig = B64.decode(&sig).expect("decode signature");
        assert_eq!(raw_sig.len(), ml_dsa_65::SIG_LEN);
        let raw_pub = B64.decode(&kp.public_key_b64).expect("decode public key");
        assert_eq!(raw_pub.len(), ml_dsa_65::PK_LEN);

        assert!(verify_bytes(msg, &sig, &kp.public_key_b64, PQ_SIG_ALG).expect("verify"));
        assert!(!verify_bytes(
            b"post-quantum payload!",
            &sig,
            &kp.public_key_b64,
            PQ_SIG_ALG
        )
        .expect("verify tampered message"));
        assert!(!verify_bytes(
            msg,
            &flip_b64_byte(&sig, 11),
            &kp.public_key_b64,
            PQ_SIG_ALG
        )
        .expect("verify tampered signature"));
        assert!(!verify_bytes(
            msg,
            &sig,
            &flip_b64_byte(&kp.public_key_b64, 11),
            PQ_SIG_ALG
        )
        .expect("verify tampered public key"));

        let payload = sample_payload();
        let sig = sign_payload(&payload, kp.private_key_b64(), PQ_SIG_ALG).expect("sign payload");
        assert!(
            verify_payload(&payload, &sig, &kp.public_key_b64, PQ_SIG_ALG).expect("verify payload")
        );
        let mut tampered = payload.clone();
        tampered["alpha"] = json!([1, 2, 4]);
        assert!(
            !verify_payload(&tampered, &sig, &kp.public_key_b64, PQ_SIG_ALG)
                .expect("verify tampered payload")
        );
    }

    #[test]
    fn hybrid_sign_verify_and_tampering() {
        let kp = KeyPair::generate(HYBRID_PQ_SIG_ALG).expect("hybrid keypair");
        let msg = b"hybrid payload";
        let sig = sign_bytes(msg, kp.private_key_b64(), HYBRID_PQ_SIG_ALG).expect("sign");
        let raw_sig = B64.decode(&sig).expect("decode signature");
        assert_eq!(raw_sig.len(), ED25519_SIG_LEN + ml_dsa_65::SIG_LEN);
        let raw_pub = B64.decode(&kp.public_key_b64).expect("decode public key");
        assert_eq!(raw_pub.len(), ED25519_PUB_LEN + ml_dsa_65::PK_LEN);

        assert!(verify_bytes(msg, &sig, &kp.public_key_b64, HYBRID_PQ_SIG_ALG).expect("verify"));
        assert!(!verify_bytes(
            b"hybrid payload!",
            &sig,
            &kp.public_key_b64,
            HYBRID_PQ_SIG_ALG
        )
        .expect("verify tampered message"));

        // Flip a bit in the Ed25519 half of the signature.
        assert!(!verify_bytes(
            msg,
            &flip_b64_byte(&sig, 3),
            &kp.public_key_b64,
            HYBRID_PQ_SIG_ALG
        )
        .expect("verify tampered ed25519 signature half"));
        // Flip a bit in the ML-DSA-65 half of the signature.
        assert!(!verify_bytes(
            msg,
            &flip_b64_byte(&sig, ED25519_SIG_LEN + 9),
            &kp.public_key_b64,
            HYBRID_PQ_SIG_ALG
        )
        .expect("verify tampered ml-dsa-65 signature half"));
        // Flip a bit in each half of the public key.
        assert!(!verify_bytes(
            msg,
            &sig,
            &flip_b64_byte(&kp.public_key_b64, 3),
            HYBRID_PQ_SIG_ALG
        )
        .expect("verify tampered ed25519 public key half"));
        assert!(!verify_bytes(
            msg,
            &sig,
            &flip_b64_byte(&kp.public_key_b64, ED25519_PUB_LEN + 9),
            HYBRID_PQ_SIG_ALG
        )
        .expect("verify tampered ml-dsa-65 public key half"));

        let payload = sample_payload();
        let sig =
            sign_payload(&payload, kp.private_key_b64(), HYBRID_PQ_SIG_ALG).expect("sign payload");
        assert!(
            verify_payload(&payload, &sig, &kp.public_key_b64, HYBRID_PQ_SIG_ALG)
                .expect("verify payload")
        );
    }

    #[test]
    fn debug_output_redacts_private_key() {
        let private_part = "c3VwZXItc2VjcmV0LXByaXZhdGUta2V5";
        let kp = KeyPair::from_parts(
            private_part.to_string(),
            "cHVibGljLWtleQ==".to_string(),
            DEFAULT_SIG_ALG.to_string(),
        );
        let rendered = format!("{kp:?}");
        assert!(!rendered.contains(private_part));
        assert!(rendered.contains("<redacted>"));
        assert_eq!(kp.private_key_b64(), private_part);
    }

    #[test]
    fn explicit_zeroize_clears_private_key() {
        let mut kp = KeyPair::generate(PQ_SIG_ALG).expect("keypair");
        assert!(!kp.private_key_b64().is_empty());
        kp.zeroize();
        assert!(kp.private_key_b64().is_empty());
    }

    #[test]
    fn malformed_inputs_fail_closed_on_verify() {
        let kp = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let msg = b"m";
        let sig = sign_bytes(msg, kp.private_key_b64(), DEFAULT_SIG_ALG).expect("sign");

        assert!(
            !verify_bytes(msg, "", &kp.public_key_b64, DEFAULT_SIG_ALG).expect("empty signature")
        );
        assert!(!verify_bytes(msg, &sig, "", DEFAULT_SIG_ALG).expect("empty public key"));
        assert!(
            !verify_bytes(msg, "@@@not-base64@@@", &kp.public_key_b64, DEFAULT_SIG_ALG)
                .expect("garbage signature")
        );
        assert!(
            !verify_bytes(msg, &sig, "@@@not-base64@@@", DEFAULT_SIG_ALG)
                .expect("garbage public key")
        );

        let short_pub = B64.encode([0u8; ED25519_PUB_LEN - 1]);
        let short_sig = B64.encode([0u8; ED25519_SIG_LEN - 1]);
        assert!(!verify_bytes(msg, &sig, &short_pub, DEFAULT_SIG_ALG).expect("short public key"));
        assert!(
            !verify_bytes(msg, &short_sig, &kp.public_key_b64, DEFAULT_SIG_ALG)
                .expect("short signature")
        );

        // A signature from one algorithm must not verify under another.
        assert!(!verify_bytes(msg, &sig, &kp.public_key_b64, PQ_SIG_ALG)
            .expect("cross-algorithm ed25519 signature as ml-dsa-65"));
        assert!(
            !verify_bytes(msg, &sig, &kp.public_key_b64, HYBRID_PQ_SIG_ALG)
                .expect("cross-algorithm ed25519 signature as hybrid")
        );

        assert!(matches!(
            sign_bytes(msg, "###", DEFAULT_SIG_ALG),
            Err(CryptoError::InvalidMaterial(_))
        ));
        assert!(matches!(
            sign_bytes(
                msg,
                &B64.encode([0u8; ED25519_PRIV_LEN - 1]),
                DEFAULT_SIG_ALG
            ),
            Err(CryptoError::InvalidMaterial(_))
        ));
        assert!(matches!(
            sign_bytes(msg, &B64.encode([0u8; ML_DSA_SEED_LEN - 1]), PQ_SIG_ALG),
            Err(CryptoError::InvalidMaterial(_))
        ));
        assert!(matches!(
            sign_bytes(msg, &B64.encode([0u8; 63]), HYBRID_PQ_SIG_ALG),
            Err(CryptoError::InvalidMaterial(_))
        ));
    }

    #[test]
    fn unknown_algorithms_are_rejected() {
        let kp = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");

        assert!(matches!(
            KeyPair::generate("rsa-pss"),
            Err(CryptoError::UnsupportedSignature(alg)) if alg == "rsa-pss"
        ));
        assert!(matches!(
            sign_bytes(b"x", kp.private_key_b64(), "rsa-pss"),
            Err(CryptoError::UnsupportedSignature(_))
        ));
        assert!(matches!(
            verify_bytes(b"x", "sig", &kp.public_key_b64, "rsa-pss"),
            Err(CryptoError::UnsupportedSignature(_))
        ));
        assert!(matches!(
            sign_payload(&sample_payload(), kp.private_key_b64(), "rsa-pss"),
            Err(CryptoError::UnsupportedSignature(_))
        ));
        assert!(matches!(
            verify_payload(&sample_payload(), "sig", &kp.public_key_b64, "rsa-pss"),
            Err(CryptoError::UnsupportedSignature(_))
        ));
        assert!(matches!(
            verify_bytes(b"x", "", "", "RSA-PSS"),
            Err(CryptoError::UnsupportedSignature(_))
        ));
    }

    #[test]
    fn fingerprint_is_stable_and_short() {
        let kp = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let fp = kp.fingerprint().expect("fingerprint");
        assert_eq!(fp.len(), 16);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            fp,
            public_key_fingerprint(&kp.public_key_b64).expect("helper fingerprint")
        );

        let other = KeyPair::generate(DEFAULT_SIG_ALG).expect("second keypair");
        assert_ne!(fp, other.fingerprint().expect("second fingerprint"));
        assert!(public_key_fingerprint("@@@not-base64@@@").is_err());
    }

    #[test]
    fn ed25519_signatures_are_deterministic_and_parts_roundtrip() {
        let kp = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let first = sign_bytes(b"same", kp.private_key_b64(), DEFAULT_SIG_ALG).expect("sign");
        let second = sign_bytes(b"same", kp.private_key_b64(), DEFAULT_SIG_ALG).expect("sign");
        assert_eq!(first, second);

        let rebuilt = KeyPair::from_parts(
            kp.private_key_b64().to_string(),
            kp.public_key_b64.clone(),
            kp.sig_alg.clone(),
        );
        assert_eq!(
            first,
            sign_bytes(b"same", rebuilt.private_key_b64(), &rebuilt.sig_alg)
                .expect("sign with rebuilt keypair")
        );
    }

    #[test]
    fn payload_signatures_use_canonical_json() {
        let kp = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let a: Value = serde_json::from_str(r#"{"b":2,"a":1}"#).expect("json a");
        let b: Value = serde_json::from_str(r#"{"a":1,"b":2}"#).expect("json b");
        let sig = sign_payload(&a, kp.private_key_b64(), DEFAULT_SIG_ALG).expect("sign payload");
        assert!(
            verify_payload(&b, &sig, &kp.public_key_b64, DEFAULT_SIG_ALG)
                .expect("verify reordered payload")
        );
    }

    #[test]
    fn algorithm_names_are_normalized() {
        let kp = KeyPair::generate(DEFAULT_SIG_ALG).expect("keypair");
        let sig = sign_bytes(b"case", kp.private_key_b64(), "  Ed25519  ").expect("sign");
        assert!(verify_bytes(b"case", &sig, &kp.public_key_b64, "ED25519").expect("verify"));

        let generated = KeyPair::generate(" ML-DSA-65 ").expect("normalized generate");
        assert_eq!(generated.sig_alg, PQ_SIG_ALG);
    }
}
