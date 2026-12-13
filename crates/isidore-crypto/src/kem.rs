#![forbid(unsafe_code)]
#![deny(clippy::all)]

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use fips203::ml_kem_768::{CipherText, DecapsKey, EncapsKey, KG};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha3::{Digest, Sha3_256};
use std::fmt;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hash::{canonical_json_bytes, sha256_hex};
use crate::sign::{public_key_fingerprint, sign_payload, verify_payload, KeyPair};
use crate::CryptoError;

pub const XWING_KEM_ALG: &str = "xwing-x25519-ml-kem-768";
/// Domain-separation label from `draft-connolly-cfrg-xwing-kem` (`"\.//^\"`).
pub const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

const X25519_LEN: usize = 32;
const MLKEM768_EK_LEN: usize = fips203::ml_kem_768::EK_LEN;
const MLKEM768_DK_LEN: usize = fips203::ml_kem_768::DK_LEN;
const MLKEM768_CT_LEN: usize = fips203::ml_kem_768::CT_LEN;
/// IETF X-Wing public key layout: `ek_M (ML-KEM-768) || ek_X (X25519)`.
const XWING_PUBLIC_KEY_LEN: usize = MLKEM768_EK_LEN + X25519_LEN;
/// Internal private-key blob layout: `sk_X (X25519 scalar) || dk_M (ML-KEM-768)`.
const XWING_PRIVATE_KEY_LEN: usize = X25519_LEN + MLKEM768_DK_LEN;
const NONCE_LEN: usize = 12;
const AES_GCM_TAG_LEN: usize = 16;
const E2EE_INFO_PREFIX: &[u8] = b"isidore:e2ee:v3:";
const MAX_ADVERTISEMENT_CLOCK_SKEW_SECONDS: i64 = 120;
/// Maximum validity window, in seconds, for a signed KEM advertisement.
pub const MAX_KEM_ADVERTISEMENT_TTL_SECONDS: i64 = 86_400;

/// X25519 encodings of the low-order Curve25519 points, matching libsodium's
/// `has_small_order` blocklist: `0`, `1`, the two order-8 points, and the
/// non-canonical aliases `p - 1`, `p`, `p + 1`.
///
/// As in RFC 7748 and libsodium, the most significant bit of the last byte is
/// ignored when comparing, so `2^255 + u` aliases are also caught. An all-zero
/// Diffie-Hellman output is rejected separately in [`x25519_shared`], so a peer
/// point that slips past this table still cannot pin the shared secret to zero.
const X25519_LOW_ORDER_POINTS: [[u8; X25519_LEN]; 7] = [
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

pub fn supported_kem_algorithms() -> &'static [&'static str] {
    &[XWING_KEM_ALG]
}

fn b64_decode(value: &str, what: &str) -> Result<Vec<u8>, CryptoError> {
    B64.decode(value)
        .map_err(|e| CryptoError::InvalidMaterial(format!("invalid base64 {what}: {e}")))
}

fn b64_array<const N: usize>(value: &str, what: &str) -> Result<[u8; N], CryptoError> {
    let raw = b64_decode(value, what)?;
    raw.as_slice().try_into().map_err(|_| {
        CryptoError::InvalidMaterial(format!(
            "{what} must be exactly {N} bytes, got {}",
            raw.len()
        ))
    })
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.ct_eq(&vec![0u8; bytes.len()]).into()
}

fn is_low_order_x25519(public: &[u8; X25519_LEN]) -> bool {
    let masked_last = public[X25519_LEN - 1] & 0x7f;
    X25519_LOW_ORDER_POINTS.iter().any(|known| {
        known[..X25519_LEN - 1] == public[..X25519_LEN - 1] && known[X25519_LEN - 1] == masked_last
    })
}

/// Split an IETF X-Wing public key (`ek_M || ek_X`) and fail closed.
fn parse_xwing_public_key(
    public_key_b64: &str,
) -> Result<([u8; X25519_LEN], [u8; MLKEM768_EK_LEN]), CryptoError> {
    let raw = b64_decode(public_key_b64, "X-Wing public key")?;
    if raw.len() != XWING_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidMaterial(format!(
            "X-Wing public key must be {XWING_PUBLIC_KEY_LEN} bytes, got {}",
            raw.len()
        )));
    }
    let mut mlkem_ek = [0u8; MLKEM768_EK_LEN];
    mlkem_ek.copy_from_slice(&raw[..MLKEM768_EK_LEN]);
    let mut x25519_pub = [0u8; X25519_LEN];
    x25519_pub.copy_from_slice(&raw[MLKEM768_EK_LEN..]);
    if is_all_zero(&x25519_pub) || is_low_order_x25519(&x25519_pub) {
        return Err(CryptoError::InvalidMaterial(
            "X-Wing public key contains a low-order X25519 component".into(),
        ));
    }
    EncapsKey::try_from_bytes(mlkem_ek).map_err(|e| {
        CryptoError::InvalidMaterial(format!("invalid ML-KEM-768 encapsulation key: {e}"))
    })?;
    Ok((x25519_pub, mlkem_ek))
}

fn x25519_shared(
    scalar: &[u8; X25519_LEN],
    peer_public: &[u8; X25519_LEN],
) -> Result<Zeroizing<[u8; X25519_LEN]>, CryptoError> {
    if is_all_zero(peer_public) {
        return Err(CryptoError::Encryption(
            "refusing a zero X25519 public key".into(),
        ));
    }
    let scalar = StaticSecret::from(*scalar);
    let shared = scalar.diffie_hellman(&X25519PublicKey::from(*peer_public));
    let mut out = Zeroizing::new([0u8; X25519_LEN]);
    out.copy_from_slice(shared.as_bytes());
    if is_all_zero(&out[..]) {
        return Err(CryptoError::Encryption(
            "X25519 produced a zero shared value".into(),
        ));
    }
    Ok(out)
}

/// Combine the X-Wing shared secrets exactly as `draft-connolly-cfrg-xwing-kem`
/// specifies: `SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")`, where
/// `ct_X` is the 32-byte ephemeral X25519 public key and `pk_X` is the
/// recipient's 32-byte X25519 public key.
fn xwing_combine(
    ss_pq: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_x25519: &[u8; X25519_LEN],
    pk_x25519: &[u8; X25519_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_pq);
    hasher.update(ss_x25519);
    hasher.update(ct_x25519);
    hasher.update(pk_x25519);
    hasher.update(XWING_LABEL);
    let digest = Zeroizing::new(hasher.finalize().to_vec());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(digest.as_slice());
    out
}

fn derive_aead_key(
    ss_xwing: &[u8; 32],
    mlkem_ciphertext: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ciphertext_hash = Sha3_256::digest(mlkem_ciphertext);
    let mut salt = Zeroizing::new(Vec::with_capacity(NONCE_LEN + ciphertext_hash.len()));
    salt.extend_from_slice(nonce);
    salt.extend_from_slice(&ciphertext_hash);
    let mut info = Vec::with_capacity(E2EE_INFO_PREFIX.len() + aad.len());
    info.extend_from_slice(E2EE_INFO_PREFIX);
    info.extend_from_slice(aad);
    let hkdf = Hkdf::<Sha3_256>::new(Some(salt.as_slice()), ss_xwing);
    let mut okm = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, &mut okm[..])
        .map_err(|e| CryptoError::Encryption(format!("HKDF-SHA3-256 expansion failed: {e}")))?;
    Ok(okm)
}

#[derive(Clone)]
pub struct HybridKemKeyPair {
    kem_state: Zeroizing<Vec<u8>>,
    pub public_key_b64: String,
    pub kem_alg: String,
}

impl HybridKemKeyPair {
    /// Generate an X-Wing keypair.
    ///
    /// The serialized public key follows `draft-connolly-cfrg-xwing-kem`:
    /// `ek_M (1184-byte ML-KEM-768) || ek_X (32-byte X25519)`, 1216 bytes total.
    /// The private blob is an internal encoding of `sk_X || dk_M` and is never
    /// published.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut rng = OsRng;
        let (mlkem_ek, mlkem_dk) = KG::try_keygen_with_rng(&mut rng).map_err(|e| {
            CryptoError::Encryption(format!("ML-KEM-768 key generation failed: {e}"))
        })?;
        let x_priv = StaticSecret::random_from_rng(OsRng);
        let x_priv_bytes = Zeroizing::new(x_priv.to_bytes());
        let x_public = X25519PublicKey::from(&x_priv);
        let ek_bytes = mlkem_ek.into_bytes();
        let dk_bytes = Zeroizing::new(mlkem_dk.into_bytes());
        let mut kem_state = Zeroizing::new(Vec::with_capacity(XWING_PRIVATE_KEY_LEN));
        kem_state.extend_from_slice(&x_priv_bytes[..]);
        kem_state.extend_from_slice(&dk_bytes[..]);
        let mut public_material = Vec::with_capacity(XWING_PUBLIC_KEY_LEN);
        public_material.extend_from_slice(&ek_bytes);
        public_material.extend_from_slice(x_public.as_bytes());
        Ok(Self {
            kem_state,
            public_key_b64: B64.encode(public_material),
            kem_alg: XWING_KEM_ALG.to_string(),
        })
    }

    /// Rebuild a keypair from its private blob and IETF X-Wing public key,
    /// rejecting any mismatch between the two halves.
    pub fn from_parts(
        private_key_b64: &str,
        public_key_b64: &str,
        kem_alg: &str,
    ) -> Result<Self, CryptoError> {
        if kem_alg.trim().to_ascii_lowercase() != XWING_KEM_ALG {
            return Err(CryptoError::UnsupportedKem(kem_alg.to_string()));
        }
        let kem_state = Zeroizing::new(b64_decode(private_key_b64, "X-Wing private key")?);
        if kem_state.len() != XWING_PRIVATE_KEY_LEN {
            return Err(CryptoError::InvalidMaterial(format!(
                "X-Wing private key must be {XWING_PRIVATE_KEY_LEN} bytes, got {}",
                kem_state.len()
            )));
        }
        let mut x_scalar = Zeroizing::new([0u8; X25519_LEN]);
        x_scalar.copy_from_slice(&kem_state[..X25519_LEN]);
        let (x25519_public, mlkem_ek) = parse_xwing_public_key(public_key_b64)?;
        let derived_x25519_public = X25519PublicKey::from(&StaticSecret::from(*x_scalar));
        if !bool::from(derived_x25519_public.as_bytes().ct_eq(&x25519_public)) {
            return Err(CryptoError::InvalidMaterial(
                "X25519 private key does not match the X-Wing public key".into(),
            ));
        }
        let mlkem_dk: Zeroizing<[u8; MLKEM768_DK_LEN]> =
            Zeroizing::new(kem_state[X25519_LEN..].try_into().map_err(|_| {
                CryptoError::InvalidMaterial("invalid ML-KEM-768 decapsulation key length".into())
            })?);
        if !KG::validate_keypair_with_rng_vartime(&mut OsRng, &mlkem_ek, &mlkem_dk) {
            return Err(CryptoError::InvalidMaterial(
                "ML-KEM-768 decapsulation key does not match the encapsulation key".into(),
            ));
        }
        DecapsKey::try_from_bytes(*mlkem_dk).map_err(|e| {
            CryptoError::InvalidMaterial(format!("invalid ML-KEM-768 decapsulation key: {e}"))
        })?;
        Ok(Self {
            kem_state,
            public_key_b64: public_key_b64.to_string(),
            kem_alg: XWING_KEM_ALG.to_string(),
        })
    }

    pub fn private_key_b64(&self) -> String {
        B64.encode(self.kem_state.as_slice())
    }

    pub fn fingerprint(&self) -> Result<String, CryptoError> {
        let raw = b64_decode(&self.public_key_b64, "X-Wing public key")?;
        if raw.len() != XWING_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidMaterial(format!(
                "X-Wing public key must be {XWING_PUBLIC_KEY_LEN} bytes, got {}",
                raw.len()
            )));
        }
        Ok(sha256_hex(&raw)[..16].to_string())
    }

    fn x25519_scalar(&self) -> Result<Zeroizing<[u8; X25519_LEN]>, CryptoError> {
        let mut scalar = Zeroizing::new([0u8; X25519_LEN]);
        scalar.copy_from_slice(self.kem_state.get(..X25519_LEN).ok_or_else(|| {
            CryptoError::InvalidMaterial("missing X25519 scalar component".into())
        })?);
        Ok(scalar)
    }

    fn x25519_public(&self) -> Result<[u8; X25519_LEN], CryptoError> {
        let (x25519_public, _) = parse_xwing_public_key(&self.public_key_b64)?;
        Ok(x25519_public)
    }

    fn mlkem_decoder(&self) -> Result<DecapsKey, CryptoError> {
        let mut dk = Zeroizing::new([0u8; MLKEM768_DK_LEN]);
        dk.copy_from_slice(self.kem_state.get(X25519_LEN..).ok_or_else(|| {
            CryptoError::InvalidMaterial("missing ML-KEM-768 decapsulation component".into())
        })?);
        DecapsKey::try_from_bytes(*dk).map_err(|e| {
            CryptoError::InvalidMaterial(format!("invalid ML-KEM-768 decapsulation key: {e}"))
        })
    }
}

impl Drop for HybridKemKeyPair {
    fn drop(&mut self) {
        self.kem_state.zeroize();
    }
}

impl ZeroizeOnDrop for HybridKemKeyPair {}

impl fmt::Debug for HybridKemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemKeyPair")
            .field("private_key_b64", &"<redacted>")
            .field("public_key_b64", &self.public_key_b64)
            .field("kem_alg", &self.kem_alg)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub kem_alg: String,
    pub ephemeral_x25519_pub_b64: String,
    pub mlkem_ciphertext_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub aad_b64: String,
}

pub fn seal_envelope(
    plaintext: &[u8],
    recipient_public_key_b64: &str,
    aad: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let (recipient_x25519_pub, mlkem_ek) = parse_xwing_public_key(recipient_public_key_b64)?;
    let mlkem_ek = EncapsKey::try_from_bytes(mlkem_ek).map_err(|e| {
        CryptoError::InvalidMaterial(format!("invalid ML-KEM-768 encapsulation key: {e}"))
    })?;
    let eph_priv = StaticSecret::random_from_rng(OsRng);
    let eph_priv_bytes = Zeroizing::new(eph_priv.to_bytes());
    let eph_public = X25519PublicKey::from(&eph_priv);
    let eph_public_bytes = eph_public.to_bytes();
    let ss_x25519 = x25519_shared(&eph_priv_bytes, &recipient_x25519_pub)?;
    let mut rng = OsRng;
    let (ss_pq, mlkem_ciphertext) = mlkem_ek
        .try_encaps_with_rng(&mut rng)
        .map_err(|e| CryptoError::Encryption(format!("ML-KEM-768 encapsulation failed: {e}")))?;
    let ss_pq = Zeroizing::new(ss_pq.into_bytes());
    let mlkem_ciphertext = mlkem_ciphertext.into_bytes();
    let nonce = {
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        nonce
    };
    let ss_xwing = xwing_combine(&ss_pq, &ss_x25519, &eph_public_bytes, &recipient_x25519_pub);
    let sym_material = derive_aead_key(&ss_xwing, &mlkem_ciphertext, &nonce, aad)?;
    let cipher = Aes256Gcm::new_from_slice(&sym_material[..])
        .map_err(|e| CryptoError::Encryption(format!("invalid AES-256-GCM key: {e}")))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encryption("AES-256-GCM encryption failed".into()))?;
    Ok(EncryptedEnvelope {
        kem_alg: XWING_KEM_ALG.to_string(),
        ephemeral_x25519_pub_b64: B64.encode(eph_public_bytes),
        mlkem_ciphertext_b64: B64.encode(mlkem_ciphertext),
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ciphertext),
        aad_b64: B64.encode(aad),
    })
}

pub fn open_envelope(
    envelope: &EncryptedEnvelope,
    recipient: &HybridKemKeyPair,
    expected_aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if envelope.kem_alg != XWING_KEM_ALG {
        return Err(CryptoError::UnsupportedKem(envelope.kem_alg.clone()));
    }
    if recipient.kem_alg != XWING_KEM_ALG {
        return Err(CryptoError::UnsupportedKem(recipient.kem_alg.clone()));
    }
    let envelope_aad = b64_decode(&envelope.aad_b64, "AAD")?;
    if !bool::from(envelope_aad.ct_eq(expected_aad)) {
        return Err(CryptoError::Encryption(
            "envelope AAD does not match the expected AAD".into(),
        ));
    }
    let ephemeral_public = b64_array::<X25519_LEN>(
        &envelope.ephemeral_x25519_pub_b64,
        "ephemeral X25519 public key",
    )?;
    let mlkem_ciphertext =
        b64_array::<MLKEM768_CT_LEN>(&envelope.mlkem_ciphertext_b64, "ML-KEM-768 ciphertext")?;
    let nonce = b64_array::<NONCE_LEN>(&envelope.nonce_b64, "AES-256-GCM nonce")?;
    let ciphertext = b64_decode(&envelope.ciphertext_b64, "AES-256-GCM ciphertext")?;
    if ciphertext.len() < AES_GCM_TAG_LEN {
        return Err(CryptoError::InvalidMaterial(
            "AES-256-GCM ciphertext is shorter than the authentication tag".into(),
        ));
    }
    let scalar = recipient.x25519_scalar()?;
    let ss_x25519 = x25519_shared(&scalar, &ephemeral_public)?;
    let decoder = recipient.mlkem_decoder()?;
    let mlkem_ciphertext_value = CipherText::try_from_bytes(mlkem_ciphertext)
        .map_err(|e| CryptoError::InvalidMaterial(format!("invalid ML-KEM-768 ciphertext: {e}")))?;
    let ss_pq = decoder
        .try_decaps(&mlkem_ciphertext_value)
        .map_err(|e| CryptoError::Encryption(format!("ML-KEM-768 decapsulation failed: {e}")))?;
    let ss_pq = Zeroizing::new(ss_pq.into_bytes());
    let recipient_x25519_pub = recipient.x25519_public()?;
    let ss_xwing = xwing_combine(&ss_pq, &ss_x25519, &ephemeral_public, &recipient_x25519_pub);
    let sym_material = derive_aead_key(&ss_xwing, &mlkem_ciphertext, &nonce, &envelope_aad)?;
    let cipher = Aes256Gcm::new_from_slice(&sym_material[..])
        .map_err(|e| CryptoError::Encryption(format!("invalid AES-256-GCM key: {e}")))?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &envelope_aad,
            },
        )
        .map_err(|_| CryptoError::Encryption("AES-256-GCM authentication failed".into()))
}

pub fn seal_json(
    val: &Value,
    recipient_public_key_b64: &str,
    aad: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let plaintext = canonical_json_bytes(val);
    seal_envelope(&plaintext, recipient_public_key_b64, aad)
}

pub fn open_json(
    envelope: &EncryptedEnvelope,
    recipient: &HybridKemKeyPair,
    expected_aad: &[u8],
) -> Result<Value, CryptoError> {
    let plaintext = open_envelope(envelope, recipient, expected_aad)?;
    serde_json::from_slice(&plaintext)
        .map_err(|e| CryptoError::InvalidMaterial(format!("invalid JSON plaintext: {e}")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedKemAdvertisement {
    pub peer_id: String,
    pub kem_alg: String,
    pub kem_public_key_b64: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub identity_public_key_b64: String,
    pub identity_sig_alg: String,
    pub signature: String,
}

fn validate_advertisement_window(issued_at: i64, expires_at: i64) -> Result<(), CryptoError> {
    if expires_at <= issued_at {
        return Err(CryptoError::InvalidMaterial(
            "KEM advertisement expiry must be after its issuance".into(),
        ));
    }
    if expires_at.saturating_sub(issued_at) > MAX_KEM_ADVERTISEMENT_TTL_SECONDS {
        return Err(CryptoError::InvalidMaterial(format!(
            "KEM advertisement validity window exceeds {MAX_KEM_ADVERTISEMENT_TTL_SECONDS} seconds"
        )));
    }
    Ok(())
}

fn advertisement_payload(advertisement: &SignedKemAdvertisement) -> Value {
    serde_json::json!({
        "peer_id": advertisement.peer_id,
        "kem_alg": advertisement.kem_alg,
        "kem_public_key_b64": advertisement.kem_public_key_b64,
        "issued_at": advertisement.issued_at,
        "expires_at": advertisement.expires_at,
        "identity_public_key_b64": advertisement.identity_public_key_b64,
        "identity_sig_alg": advertisement.identity_sig_alg,
    })
}

pub fn sign_kem_advertisement(
    identity: &KeyPair,
    kem: &HybridKemKeyPair,
    ttl_seconds: i64,
    now: i64,
) -> Result<SignedKemAdvertisement, CryptoError> {
    if ttl_seconds <= 0 {
        return Err(CryptoError::InvalidMaterial(
            "KEM advertisement TTL must be positive".into(),
        ));
    }
    if ttl_seconds > MAX_KEM_ADVERTISEMENT_TTL_SECONDS {
        return Err(CryptoError::InvalidMaterial(format!(
            "KEM advertisement TTL of {ttl_seconds}s exceeds the {MAX_KEM_ADVERTISEMENT_TTL_SECONDS}s maximum"
        )));
    }
    if kem.kem_alg != XWING_KEM_ALG {
        return Err(CryptoError::UnsupportedKem(kem.kem_alg.clone()));
    }
    let expires_at = now.checked_add(ttl_seconds).ok_or_else(|| {
        CryptoError::InvalidMaterial("KEM advertisement expiry overflows i64".into())
    })?;
    validate_advertisement_window(now, expires_at)?;
    let mut advertisement = SignedKemAdvertisement {
        peer_id: identity.fingerprint()?,
        kem_alg: kem.kem_alg.clone(),
        kem_public_key_b64: kem.public_key_b64.clone(),
        issued_at: now,
        expires_at,
        identity_public_key_b64: identity.public_key_b64.clone(),
        identity_sig_alg: identity.sig_alg.clone(),
        signature: String::new(),
    };
    let payload = advertisement_payload(&advertisement);
    advertisement.signature =
        sign_payload(&payload, identity.private_key_b64(), &identity.sig_alg)?;
    Ok(advertisement)
}

pub fn verify_kem_advertisement(
    advertisement: &SignedKemAdvertisement,
    expected_identity_pubkey: Option<&str>,
    now: i64,
) -> Result<(), CryptoError> {
    if !supported_kem_algorithms().contains(&advertisement.kem_alg.as_str()) {
        return Err(CryptoError::UnsupportedKem(advertisement.kem_alg.clone()));
    }
    let peer_id = public_key_fingerprint(&advertisement.identity_public_key_b64)?;
    if advertisement.peer_id != peer_id {
        return Err(CryptoError::InvalidMaterial(
            "KEM advertisement peer_id does not match its identity public key".into(),
        ));
    }
    if let Some(expected) = expected_identity_pubkey {
        let expected = b64_decode(expected, "expected identity public key")?;
        let actual = b64_decode(
            &advertisement.identity_public_key_b64,
            "identity public key",
        )?;
        if !bool::from(expected.ct_eq(&actual)) {
            return Err(CryptoError::InvalidMaterial(
                "KEM advertisement identity does not match the pinned identity key".into(),
            ));
        }
    }
    if advertisement.issued_at > now.saturating_add(MAX_ADVERTISEMENT_CLOCK_SKEW_SECONDS) {
        return Err(CryptoError::InvalidMaterial(
            "KEM advertisement issued_at is too far in the future".into(),
        ));
    }
    if advertisement.expires_at <= now {
        return Err(CryptoError::InvalidMaterial(
            "KEM advertisement has expired".into(),
        ));
    }
    validate_advertisement_window(advertisement.issued_at, advertisement.expires_at)?;
    parse_xwing_public_key(&advertisement.kem_public_key_b64)?;
    let payload = advertisement_payload(advertisement);
    let valid = verify_payload(
        &payload,
        &advertisement.signature,
        &advertisement.identity_public_key_b64,
        &advertisement.identity_sig_alg,
    )?;
    if !valid {
        return Err(CryptoError::Encryption(
            "KEM advertisement signature verification failed".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kem_keypair() -> HybridKemKeyPair {
        HybridKemKeyPair::generate().expect("X-Wing key generation")
    }

    fn identity_keypair() -> KeyPair {
        KeyPair::generate("ed25519").expect("identity key generation")
    }

    #[test]
    fn supported_algorithms_contain_xwing() {
        assert_eq!(supported_kem_algorithms(), &[XWING_KEM_ALG]);
        assert_eq!(XWING_LABEL, &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
    }

    #[test]
    fn keypair_lengths_and_fingerprint() {
        let kem = kem_keypair();
        assert_eq!(kem.kem_alg, XWING_KEM_ALG);
        assert_eq!(
            B64.decode(kem.private_key_b64())
                .expect("private base64")
                .len(),
            XWING_PRIVATE_KEY_LEN
        );
        assert_eq!(
            B64.decode(&kem.public_key_b64)
                .expect("public base64")
                .len(),
            XWING_PUBLIC_KEY_LEN
        );
        assert_eq!(kem.fingerprint().expect("fingerprint").len(), 16);
        let debug = format!("{kem:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&kem.private_key_b64()));
    }

    #[test]
    fn from_parts_roundtrip_and_validation() {
        let kem = kem_keypair();
        let restored = HybridKemKeyPair::from_parts(
            &kem.private_key_b64(),
            &kem.public_key_b64,
            XWING_KEM_ALG,
        )
        .expect("restore keypair");
        assert_eq!(restored.public_key_b64, kem.public_key_b64);
        assert_eq!(
            restored.fingerprint().expect("fingerprint"),
            kem.fingerprint().expect("fingerprint")
        );
        assert!(HybridKemKeyPair::from_parts(
            &kem.private_key_b64(),
            &kem.public_key_b64,
            "x25519",
        )
        .is_err());
        let truncated_private =
            B64.encode(&B64.decode(kem.private_key_b64()).expect("decode")[..64]);
        assert!(HybridKemKeyPair::from_parts(
            &truncated_private,
            &kem.public_key_b64,
            XWING_KEM_ALG,
        )
        .is_err());
        let truncated_public = B64.encode(&B64.decode(&kem.public_key_b64).expect("decode")[..64]);
        assert!(HybridKemKeyPair::from_parts(
            &kem.private_key_b64(),
            &truncated_public,
            XWING_KEM_ALG,
        )
        .is_err());
        let other = kem_keypair();
        assert!(HybridKemKeyPair::from_parts(
            &kem.private_key_b64(),
            &other.public_key_b64,
            XWING_KEM_ALG,
        )
        .is_err());
    }

    #[test]
    fn xwing_public_key_layout_matches_ietf_draft() {
        let kem = kem_keypair();
        let raw = B64.decode(&kem.public_key_b64).expect("public base64");
        assert_eq!(raw.len(), 1216);
        assert_eq!(raw.len(), XWING_PUBLIC_KEY_LEN);
        assert_eq!(MLKEM768_EK_LEN, 1184);

        let (ek_bytes, x_bytes) = raw.split_at(MLKEM768_EK_LEN);
        let ek: [u8; MLKEM768_EK_LEN] = ek_bytes.try_into().expect("ML-KEM-768 component length");
        EncapsKey::try_from_bytes(ek)
            .expect("the first 1184 bytes must parse as an ML-KEM-768 encapsulation key");

        let private = B64.decode(kem.private_key_b64()).expect("private base64");
        let mut scalar = [0u8; X25519_LEN];
        scalar.copy_from_slice(&private[..X25519_LEN]);
        let derived = X25519PublicKey::from(&StaticSecret::from(scalar));
        assert_eq!(x_bytes, derived.as_bytes().as_slice());

        let mut x_component = [0u8; X25519_LEN];
        x_component.copy_from_slice(x_bytes);
        assert_eq!(kem.x25519_public().expect("x25519 public"), x_component);
    }

    #[test]
    fn low_order_x25519_public_keys_are_rejected() {
        let kem = kem_keypair();
        let raw = B64.decode(&kem.public_key_b64).expect("public base64");

        for low_order in X25519_LOW_ORDER_POINTS {
            let mut crafted = raw.clone();
            crafted[MLKEM768_EK_LEN..].copy_from_slice(&low_order);
            assert!(
                parse_xwing_public_key(&B64.encode(&crafted)).is_err(),
                "low-order X25519 component should be rejected: {low_order:?}"
            );
        }

        // A non-canonical alias of `p - 1` that only differs in the ignored
        // top bit of the final byte must be rejected as well.
        let mut alias = X25519_LOW_ORDER_POINTS[4];
        alias[X25519_LEN - 1] |= 0x80;
        let mut crafted = raw;
        crafted[MLKEM768_EK_LEN..].copy_from_slice(&alias);
        assert!(seal_envelope(b"secret", &B64.encode(&crafted), b"").is_err());
    }

    #[test]
    fn xwing_combine_matches_the_draft_formula() {
        let ss_pq = [0x11u8; 32];
        let ss_x = [0x22u8; 32];
        let ct_x = [0x33u8; X25519_LEN];
        let pk_x = [0x44u8; X25519_LEN];

        let combined = xwing_combine(&ss_pq, &ss_x, &ct_x, &pk_x);
        let mut hasher = Sha3_256::new();
        hasher.update(ss_pq);
        hasher.update(ss_x);
        hasher.update(ct_x);
        hasher.update(pk_x);
        hasher.update(b"\\.//^\\");
        let expected = hasher.finalize();
        assert_eq!(combined.as_slice(), expected.as_slice());

        let swapped = xwing_combine(&ss_pq, &ss_x, &pk_x, &ct_x);
        assert_ne!(swapped.as_slice(), expected.as_slice());
    }

    #[test]
    fn xwing_envelope_roundtrip() {
        let recipient = kem_keypair();
        let aad = b"isidore:test:aad";
        let plaintext = b"post-quantum end-to-end plaintext";
        let envelope = seal_envelope(plaintext, &recipient.public_key_b64, aad).expect("seal");
        assert_eq!(envelope.kem_alg, XWING_KEM_ALG);
        assert_eq!(envelope.aad_b64, B64.encode(aad));
        let opened = open_envelope(&envelope, &recipient, aad).expect("open");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn xwing_json_roundtrip() {
        let recipient = kem_keypair();
        let value = serde_json::json!({
            "job": "pq-ci",
            "payload": {"n": 7, "ok": true},
        });
        let envelope =
            seal_json(&value, &recipient.public_key_b64, b"json-aad").expect("seal json");
        let opened = open_json(&envelope, &recipient, b"json-aad").expect("open json");
        assert_eq!(opened, value);
    }

    #[test]
    fn wrong_recipient_key_is_rejected() {
        let recipient = kem_keypair();
        let wrong = kem_keypair();
        let envelope = seal_envelope(b"secret", &recipient.public_key_b64, b"aad").expect("seal");
        assert!(open_envelope(&envelope, &wrong, b"aad").is_err());
    }

    #[test]
    fn tampered_mlkem_ciphertext_is_rejected() {
        let recipient = kem_keypair();
        let mut envelope =
            seal_envelope(b"secret", &recipient.public_key_b64, b"aad").expect("seal");
        let mut ciphertext = B64.decode(&envelope.mlkem_ciphertext_b64).expect("decode");
        ciphertext[0] ^= 0x01;
        envelope.mlkem_ciphertext_b64 = B64.encode(ciphertext);
        assert!(open_envelope(&envelope, &recipient, b"aad").is_err());
    }

    #[test]
    fn tampered_ephemeral_and_aead_ciphertext_are_rejected() {
        let recipient = kem_keypair();
        let envelope = seal_envelope(b"secret", &recipient.public_key_b64, b"aad").expect("seal");
        let mut tampered_ephemeral = envelope.clone();
        let mut ephemeral = B64
            .decode(&envelope.ephemeral_x25519_pub_b64)
            .expect("decode");
        ephemeral[0] ^= 0x80;
        tampered_ephemeral.ephemeral_x25519_pub_b64 = B64.encode(ephemeral);
        assert!(open_envelope(&tampered_ephemeral, &recipient, b"aad").is_err());
        let mut tampered_ciphertext = envelope;
        let mut ciphertext = B64
            .decode(&tampered_ciphertext.ciphertext_b64)
            .expect("decode");
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x01;
        tampered_ciphertext.ciphertext_b64 = B64.encode(ciphertext);
        assert!(open_envelope(&tampered_ciphertext, &recipient, b"aad").is_err());
    }

    #[test]
    fn wrong_or_tampered_aad_is_rejected() {
        let recipient = kem_keypair();
        let envelope =
            seal_envelope(b"secret", &recipient.public_key_b64, b"bound-aad").expect("seal");
        assert!(open_envelope(&envelope, &recipient, b"other-aad").is_err());
        let mut tampered = envelope;
        tampered.aad_b64 = B64.encode(b"other-aad");
        assert!(open_envelope(&tampered, &recipient, b"bound-aad").is_err());
    }

    #[test]
    fn empty_expected_aad_is_enforced() {
        let recipient = kem_keypair();
        let bound =
            seal_envelope(b"secret", &recipient.public_key_b64, b"bound-aad").expect("seal");
        assert!(open_envelope(&bound, &recipient, b"").is_err());
        let empty = seal_envelope(b"secret", &recipient.public_key_b64, b"").expect("seal");
        assert!(open_envelope(&empty, &recipient, b"").is_ok());
        let mut smuggled = empty;
        smuggled.aad_b64 = B64.encode(b"smuggled-aad");
        assert!(open_envelope(&smuggled, &recipient, b"").is_err());
    }

    #[test]
    fn unsupported_kem_alg_is_rejected() {
        let recipient = kem_keypair();
        let unchanged = seal_envelope(b"secret", &recipient.public_key_b64, b"").expect("seal");
        let mut envelope = unchanged.clone();
        envelope.kem_alg = "x25519".to_string();
        assert!(matches!(
            open_envelope(&envelope, &recipient, b""),
            Err(CryptoError::UnsupportedKem(_))
        ));
        assert!(seal_envelope(b"secret", &B64.encode([0u8; 32]), b"").is_err());
    }

    #[test]
    fn advertisement_signs_and_verifies() {
        let identity = identity_keypair();
        let kem = kem_keypair();
        let now = 1_700_000_000i64;
        let advertisement = sign_kem_advertisement(&identity, &kem, 600, now).expect("sign ad");
        assert_eq!(
            advertisement.peer_id,
            identity.fingerprint().expect("identity fingerprint")
        );
        assert_eq!(advertisement.kem_public_key_b64, kem.public_key_b64);
        assert_eq!(advertisement.kem_alg, XWING_KEM_ALG);
        assert_eq!(advertisement.issued_at, now);
        assert_eq!(advertisement.expires_at, now + 600);
        verify_kem_advertisement(&advertisement, None, now).expect("verify");
        verify_kem_advertisement(&advertisement, Some(&identity.public_key_b64), now + 599)
            .expect("verify pinned");
        verify_kem_advertisement(&advertisement, None, now - 120).expect("verify max skew");
    }

    #[test]
    fn advertisement_rejects_bad_ttl_and_overflow() {
        let identity = identity_keypair();
        let kem = kem_keypair();
        assert!(sign_kem_advertisement(&identity, &kem, 0, 0).is_err());
        assert!(sign_kem_advertisement(&identity, &kem, -1, 0).is_err());
        assert!(sign_kem_advertisement(&identity, &kem, 100, i64::MAX - 10).is_err());
    }

    #[test]
    fn advertisement_rejects_excessive_ttl() {
        let identity = identity_keypair();
        let kem = kem_keypair();
        let now = 1_700_000_000i64;
        assert!(sign_kem_advertisement(
            &identity,
            &kem,
            MAX_KEM_ADVERTISEMENT_TTL_SECONDS + 1,
            now
        )
        .is_err());
        assert!(sign_kem_advertisement(&identity, &kem, 7 * 24 * 3_600, now).is_err());
        let longest =
            sign_kem_advertisement(&identity, &kem, MAX_KEM_ADVERTISEMENT_TTL_SECONDS, now)
                .expect("maximum TTL is allowed");
        verify_kem_advertisement(&longest, None, now).expect("maximum TTL verifies");

        let mut stretched = sign_kem_advertisement(&identity, &kem, 600, now).expect("sign ad");
        stretched.expires_at = stretched.issued_at + MAX_KEM_ADVERTISEMENT_TTL_SECONDS + 1;
        assert!(verify_kem_advertisement(&stretched, None, now).is_err());

        let mut inverted = sign_kem_advertisement(&identity, &kem, 600, now).expect("sign ad");
        inverted.expires_at = inverted.issued_at;
        assert!(verify_kem_advertisement(&inverted, None, now).is_err());
    }

    #[test]
    fn advertisement_expiry_and_future_window_are_enforced() {
        let identity = identity_keypair();
        let kem = kem_keypair();
        let now = 1_000_000i64;
        let advertisement = sign_kem_advertisement(&identity, &kem, 60, now).expect("sign ad");
        assert!(verify_kem_advertisement(&advertisement, None, now + 60).is_err());
        assert!(verify_kem_advertisement(&advertisement, None, now + 600).is_err());
        assert!(verify_kem_advertisement(&advertisement, None, now - 121).is_err());
    }

    #[test]
    fn advertisement_rejects_mitm_key_swap() {
        let identity = identity_keypair();
        let kem = kem_keypair();
        let attacker = kem_keypair();
        let now = 1_700_000_000i64;
        let advertisement = sign_kem_advertisement(&identity, &kem, 600, now).expect("sign ad");
        let mut swapped = advertisement.clone();
        swapped.kem_public_key_b64 = attacker.public_key_b64.clone();
        assert!(verify_kem_advertisement(&swapped, None, now).is_err());
        let mut swapped_identity = advertisement.clone();
        swapped_identity.identity_public_key_b64 = identity_keypair().public_key_b64;
        assert!(verify_kem_advertisement(&swapped_identity, None, now).is_err());
        let mut tampered_signature = advertisement.clone();
        let mut signature = B64.decode(&advertisement.signature).expect("decode");
        signature[0] ^= 0x01;
        tampered_signature.signature = B64.encode(signature);
        assert!(verify_kem_advertisement(&tampered_signature, None, now).is_err());
        let mut truncated_key = advertisement;
        truncated_key.kem_public_key_b64 = B64.encode([0u8; 32]);
        assert!(verify_kem_advertisement(&truncated_key, None, now).is_err());
    }

    #[test]
    fn advertisement_pin_mismatch_is_rejected() {
        let identity = identity_keypair();
        let other = identity_keypair();
        let kem = kem_keypair();
        let now = 5_000_000i64;
        let advertisement = sign_kem_advertisement(&identity, &kem, 600, now).expect("sign ad");
        assert!(
            verify_kem_advertisement(&advertisement, Some(&other.public_key_b64), now).is_err()
        );
    }
}
