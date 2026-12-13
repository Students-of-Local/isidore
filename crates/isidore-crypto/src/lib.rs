#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Isidore v3 post-quantum cryptography, X-Wing hybrid KEM, BLAKE3/Merkle trees,
//! authenticated vault, and fail-closed security validators.

pub mod hash;
pub mod kem;
pub mod security;
pub mod sign;
pub mod vault;

pub const PROTOCOL_VERSION: &str = "1";
pub const SUPPORTED_SCHEMA_MAJOR: u32 = 1;
pub const DONATION_EVM_ADDRESS: &str = "0x243eeB1ae280044bcAA675185f1907477dfFd6a5";

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Unsupported hash algorithm '{0}'")]
    UnsupportedHash(String),
    #[error("Unsupported signature algorithm '{0}'")]
    UnsupportedSignature(String),
    #[error("Unsupported KEM algorithm '{0}'")]
    UnsupportedKem(String),
    #[error("Invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("Invalid key, ciphertext, or signature material: {0}")]
    InvalidMaterial(String),
    #[error("Encryption or authentication failed: {0}")]
    Encryption(String),
    #[error("Vault error: {0}")]
    Vault(String),
}
