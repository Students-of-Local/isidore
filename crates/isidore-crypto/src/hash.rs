#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Crypto-agile hashing, canonical JSON, domain-separated Merkle trees, and
//! unlinkable blinded subject commitments matching Isidore Protocol v1 Python
//! `isidore.crypto` byte-for-byte.

use blake2::digest::consts::U32;
use blake2::Blake2b;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

use crate::CryptoError;

pub const DEFAULT_HASH_ALG: &str = "sha256";
pub const FAST_HASH_ALG: &str = "blake3";

const MERKLE_EMPTY_DOMAIN: &[u8] = b"isidore:merkle:empty";
const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;
const COMMITMENT_DOMAIN: &[u8] = b"isidore:subject:v1:";
const PARALLEL_BLAKE3_THRESHOLD: usize = 128 * 1024;

pub fn supported_hash_algorithms() -> &'static [&'static str] {
    &[
        "blake2b", "blake3", "sha256", "sha3_256", "sha3_512", "sha512",
    ]
}

/// Deterministic ASCII-escaped, key-sorted, zero-whitespace JSON matching
/// Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out.into_bytes()
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_ascii_json_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_ascii_json_string(k, out);
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_ascii_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
}

pub fn hash_hex(data: &[u8], hash_alg: &str) -> Result<String, CryptoError> {
    match hash_alg.trim().to_ascii_lowercase().as_str() {
        "sha256" => Ok(sha256_hex(data)),
        "sha512" => Ok(hex::encode(Sha512::digest(data))),
        "sha3_256" => Ok(hex::encode(Sha3_256::digest(data))),
        "sha3_512" => Ok(hex::encode(Sha3_512::digest(data))),
        "blake2b" => {
            type Blake2b256 = Blake2b<U32>;
            Ok(hex::encode(Blake2b256::digest(data)))
        }
        "blake3" => Ok(blake3_hex(data)),
        other => Err(CryptoError::UnsupportedHash(other.to_string())),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

pub fn blake3_hash_parallel(data: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    if data.len() >= PARALLEL_BLAKE3_THRESHOLD {
        hasher.update_rayon(data);
    } else {
        hasher.update(data);
    }
    hasher.finalize().to_hex().to_string()
}

/// Domain-separated binary Merkle root matching v1 `compute_merkle_root`.
pub fn compute_merkle_root(leaf_hashes: &[String], hash_alg: &str) -> Result<String, CryptoError> {
    if leaf_hashes.is_empty() {
        return hash_hex(MERKLE_EMPTY_DOMAIN, hash_alg);
    }
    let mut level = hash_leaves(leaf_hashes, hash_alg)?;
    while level.len() > 1 {
        level = hash_parent_level(&level, hash_alg)?;
    }
    level
        .pop()
        .ok_or_else(|| CryptoError::InvalidMaterial("Merkle tree produced no root".into()))
}

/// Sibling proof steps as `("left" | "right", sibling_hex)` for `index`.
pub fn generate_merkle_proof(
    leaf_hashes: &[String],
    index: usize,
    hash_alg: &str,
) -> Result<Vec<(String, String)>, CryptoError> {
    if index >= leaf_hashes.len() {
        return Err(CryptoError::InvalidMaterial(format!(
            "Leaf index {index} out of range for {} leaves",
            leaf_hashes.len()
        )));
    }
    let mut level = hash_leaves(leaf_hashes, hash_alg)?;
    let mut proof = Vec::with_capacity(usize::BITS as usize);
    let mut pos = index;
    while level.len() > 1 {
        if pos & 1 == 0 {
            let sibling = level.get(pos + 1).unwrap_or(&level[pos]);
            proof.push(("right".to_string(), sibling.clone()));
        } else {
            proof.push(("left".to_string(), level[pos - 1].clone()));
        }
        level = hash_parent_level(&level, hash_alg)?;
        pos /= 2;
    }
    Ok(proof)
}

pub fn verify_merkle_proof(
    leaf_hash: &str,
    proof: &[(String, String)],
    expected_root: &str,
    hash_alg: &str,
) -> Result<bool, CryptoError> {
    let mut cur = hash_leaf(leaf_hash, hash_alg)?;
    for (side, sibling) in proof {
        let sibling = hex::decode(sibling).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
        let cur_raw = hex::decode(&cur).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
        let mut buf = Vec::with_capacity(1 + cur_raw.len() + sibling.len());
        buf.push(MERKLE_NODE_PREFIX);
        match side.as_str() {
            "left" => {
                buf.extend_from_slice(&sibling);
                buf.extend_from_slice(&cur_raw);
            }
            "right" => {
                buf.extend_from_slice(&cur_raw);
                buf.extend_from_slice(&sibling);
            }
            _ => return Ok(false),
        }
        cur = hash_hex(&buf, hash_alg)?;
    }
    Ok(cur.eq_ignore_ascii_case(expected_root))
}

fn hash_leaves(leaf_hashes: &[String], hash_alg: &str) -> Result<Vec<String>, CryptoError> {
    let mut level = Vec::with_capacity(leaf_hashes.len());
    for leaf in leaf_hashes {
        level.push(hash_leaf(leaf, hash_alg)?);
    }
    Ok(level)
}

fn hash_leaf(leaf_hex: &str, hash_alg: &str) -> Result<String, CryptoError> {
    let raw = hex::decode(leaf_hex).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
    let mut buf = Vec::with_capacity(1 + raw.len());
    buf.push(MERKLE_LEAF_PREFIX);
    buf.extend_from_slice(&raw);
    hash_hex(&buf, hash_alg)
}

fn hash_parent_level(level: &[String], hash_alg: &str) -> Result<Vec<String>, CryptoError> {
    let mut next = Vec::with_capacity(level.len().div_ceil(2));
    for pair in level.chunks(2) {
        let left = hex::decode(&pair[0]).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
        let right_hex = if pair.len() == 2 { &pair[1] } else { &pair[0] };
        let right = hex::decode(right_hex).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
        let mut buf = Vec::with_capacity(1 + left.len() + right.len());
        buf.push(MERKLE_NODE_PREFIX);
        buf.extend_from_slice(&left);
        buf.extend_from_slice(&right);
        next.push(hash_hex(&buf, hash_alg)?);
    }
    Ok(next)
}

/// Salted, unlinkable subject commitment matching v1 `create_blinded_commitment`.
/// Returns `(commitment_hex, salt_hex)`.
pub fn create_blinded_commitment(
    subject_secret: &str,
    nonce: Option<&[u8]>,
    hash_alg: &str,
) -> Result<(String, String), CryptoError> {
    let salt: Vec<u8> = match nonce {
        Some(n) => n.to_vec(),
        None => {
            let mut bytes = vec![0u8; 32];
            OsRng.fill_bytes(&mut bytes);
            bytes
        }
    };
    let mut buf =
        Vec::with_capacity(COMMITMENT_DOMAIN.len() + salt.len() + 1 + subject_secret.len());
    buf.extend_from_slice(COMMITMENT_DOMAIN);
    buf.extend_from_slice(&salt);
    buf.push(b':');
    buf.extend_from_slice(subject_secret.as_bytes());
    let digest = hash_hex(&buf, hash_alg)?;
    Ok((digest, hex::encode(&salt)))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MERKLE_LEAVES: [&str; 5] = [
        "848752e391aebba7b06b22847e7d19cc5539bf6f7c2dd0efb950e7ef042f22eb",
        "3874e10c4695b0bf2cdff92acdbea8e0bd7cb8de6258794101f8cdd7d6d6ab52",
        "83234f28b79c8567bd51bac3f480f9169a7a5db9b4f83cb24cb19537aec38f9b",
        "663a61819f974e5a1ad92331ec9e9cd772fee6ce15692cc952e335babbe98b68",
        "6315c3b3b24deddd341d4b4a377d5af9a681b8dfdc4047dd02bca2722b8c3b87",
    ];

    fn leaves() -> Vec<String> {
        MERKLE_LEAVES.iter().map(|s| s.to_string()).collect()
    }

    fn payloads(n: usize) -> Vec<String> {
        (0..n)
            .map(|i| sha256_hex(format!("leaf-{i}").as_bytes()))
            .collect()
    }

    #[test]
    fn supported_algorithms_and_constants() {
        assert_eq!(DEFAULT_HASH_ALG, "sha256");
        assert_eq!(FAST_HASH_ALG, "blake3");
        assert_eq!(
            supported_hash_algorithms(),
            &["blake2b", "blake3", "sha256", "sha3_256", "sha3_512", "sha512"]
        );
    }

    #[test]
    fn canonical_json_matches_python_vectors() {
        let value = json!({
            "z": 1,
            "a": ["hello", "café", true, null],
            "nested": {"b": 2, "a": 3}
        });
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&value)).unwrap(),
            "{\"a\":[\"hello\",\"caf\\u00e9\",true,null],\"nested\":{\"a\":3,\"b\":2},\"z\":1}"
        );
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&json!({}))).unwrap(),
            "{}"
        );
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&json!([]))).unwrap(),
            "[]"
        );
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&json!("\u{1f600}"))).unwrap(),
            "\"\\ud83d\\ude00\""
        );
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&json!("\u{0001}\n\t\"\\/"))).unwrap(),
            "\"\\u0001\\n\\t\\\"\\\\/\""
        );
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&json!({"é": "ü"}))).unwrap(),
            "{\"\\u00e9\":\"\\u00fc\"}"
        );
        assert_eq!(
            String::from_utf8(canonical_json_bytes(&json!([1, 2.5, -3, false]))).unwrap(),
            "[1,2.5,-3,false]"
        );
    }

    #[test]
    fn hashes_match_known_vectors() {
        assert_eq!(
            hash_hex(b"abc", "sha256").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_hex(b"abc", "sha512").unwrap(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hash_hex(b"abc", "sha3_256").unwrap(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hash_hex(b"abc", "sha3_512").unwrap(),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        assert_eq!(
            hash_hex(b"abc", "blake2b").unwrap(),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
        assert_eq!(
            hash_hex(b"abc", "blake3").unwrap(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert_eq!(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hash_hex_is_agile_and_fail_closed() {
        for alg in supported_hash_algorithms() {
            let out = hash_hex(b"agile", alg).unwrap();
            assert!(out.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(out, out.to_ascii_lowercase());
        }
        assert_eq!(hash_hex(b"abc", " SHA256 ").unwrap(), sha256_hex(b"abc"));
        assert_eq!(hash_hex(b"abc", "BLAKE3").unwrap(), blake3_hex(b"abc"));
        assert!(matches!(
            hash_hex(b"x", "md5"),
            Err(CryptoError::UnsupportedHash(ref alg)) if alg == "md5"
        ));
        assert!(hash_hex(b"x", "").is_err());
    }

    #[test]
    fn parallel_blake3_matches_single_shot() {
        let small = vec![7u8; 1024];
        assert_eq!(blake3_hash_parallel(&small), blake3_hex(&small));

        let large = vec![42u8; PARALLEL_BLAKE3_THRESHOLD * 3 + 17];
        assert_eq!(blake3_hash_parallel(&large), blake3_hex(&large));
        assert_eq!(blake3_hash_parallel(b""), blake3_hex(b""));
    }

    #[test]
    fn merkle_roots_match_conformance_vectors() {
        let vectors = [
            (
                "blake2b",
                "d84c9c34330594784614ccde89e80042f6daa640e604ba458d832f396350e6e3",
            ),
            (
                "sha256",
                "149c3ddd3cc9bef6539ee9fff43dd6e31c4522ee9a24dfde0a3951d739647d5e",
            ),
            (
                "sha3_256",
                "5e3507141bbf2d044a848a5478ec083900b0a9fa825a806b79fa0304acce9ba1",
            ),
            (
                "sha3_512",
                "71341014e556ddd37c2917d6fb0666b46d28d9b24d530e66446b8423c8a4411e\
                          5ef3ae7d9df265725a4cf0c352906e065ea3aa580ab5c3849326d670617286e0",
            ),
            (
                "sha512",
                "d48f6f463fb070a825a644370ebcdd36034778f304fe1c4b7bc08b6275d501c3\
                        8f2503901730647bf5906b4ec288dc7a21306b21a0cfc96f758fbb36c24ab5de",
            ),
        ];
        for (alg, expected) in vectors {
            assert_eq!(
                compute_merkle_root(&leaves(), alg).unwrap(),
                expected,
                "root mismatch for {alg}"
            );
        }
    }

    #[test]
    fn merkle_root_single_and_empty() {
        for alg in supported_hash_algorithms() {
            let leaf = &leaves()[0];
            let mut buf = vec![MERKLE_LEAF_PREFIX];
            buf.extend_from_slice(&hex::decode(leaf).unwrap());
            assert_eq!(
                compute_merkle_root(&leaves()[..1], alg).unwrap(),
                hash_hex(&buf, alg).unwrap()
            );
            assert_eq!(
                compute_merkle_root(&[], alg).unwrap(),
                hash_hex(MERKLE_EMPTY_DOMAIN, alg).unwrap()
            );
        }
    }

    #[test]
    fn merkle_proofs_verify_for_every_index_and_count() {
        for alg in supported_hash_algorithms() {
            for count in 0..=9 {
                let leaf_hashes = payloads(count);
                let root = compute_merkle_root(&leaf_hashes, alg).unwrap();
                for (index, leaf) in leaf_hashes.iter().enumerate() {
                    let proof = generate_merkle_proof(&leaf_hashes, index, alg).unwrap();
                    assert!(
                        verify_merkle_proof(leaf, &proof, &root, alg).unwrap(),
                        "proof failed alg={alg} count={count} index={index}"
                    );
                    assert!(
                        verify_merkle_proof(leaf, &proof, &root.to_uppercase(), alg).unwrap(),
                        "root comparison must be case-insensitive"
                    );
                }
            }
        }
    }

    #[test]
    fn merkle_proof_duplicates_odd_tail() {
        let leaf_hashes = payloads(3);
        let root = compute_merkle_root(&leaf_hashes, DEFAULT_HASH_ALG).unwrap();
        let proof = generate_merkle_proof(&leaf_hashes, 2, DEFAULT_HASH_ALG).unwrap();
        assert_eq!(proof[0].0, "right");
        assert_eq!(
            proof[0].1,
            hash_leaf(&leaf_hashes[2], DEFAULT_HASH_ALG).unwrap()
        );
        assert!(verify_merkle_proof(&leaf_hashes[2], &proof, &root, DEFAULT_HASH_ALG).unwrap());
    }

    #[test]
    fn merkle_proof_rejects_tampering_and_bad_input() {
        for alg in supported_hash_algorithms() {
            let leaf_hashes = payloads(5);
            let root = compute_merkle_root(&leaf_hashes, alg).unwrap();
            let proof = generate_merkle_proof(&leaf_hashes, 1, alg).unwrap();

            assert!(!verify_merkle_proof(&leaf_hashes[2], &proof, &root, alg).unwrap());
            assert!(!verify_merkle_proof(&leaf_hashes[1], &proof, "00", alg).unwrap());

            let mut bad_sibling = proof.clone();
            bad_sibling[0].1 = sha256_hex(b"forged");
            assert!(!verify_merkle_proof(&leaf_hashes[1], &bad_sibling, &root, alg).unwrap());

            let mut bad_side = proof.clone();
            bad_side[0].0 = "up".to_string();
            assert!(!verify_merkle_proof(&leaf_hashes[1], &bad_side, &root, alg).unwrap());

            let mut reordered = proof.clone();
            reordered.reverse();
            assert!(!verify_merkle_proof(&leaf_hashes[1], &reordered, &root, alg).unwrap());

            assert!(matches!(
                verify_merkle_proof(&leaf_hashes[1], &proof, &root, "md5"),
                Err(CryptoError::UnsupportedHash(_))
            ));
            assert!(matches!(
                verify_merkle_proof("zz", &proof, &root, alg),
                Err(CryptoError::InvalidHex(_))
            ));
        }
    }

    #[test]
    fn merkle_proof_index_out_of_range_is_rejected() {
        let leaf_hashes = payloads(4);
        assert!(matches!(
            generate_merkle_proof(&leaf_hashes, 4, DEFAULT_HASH_ALG),
            Err(CryptoError::InvalidMaterial(_))
        ));
        assert!(generate_merkle_proof(&[], 0, DEFAULT_HASH_ALG).is_err());
    }

    #[test]
    fn merkle_invalid_leaf_hex_is_rejected() {
        let bad = vec!["not-hex".to_string()];
        assert!(matches!(
            compute_merkle_root(&bad, DEFAULT_HASH_ALG),
            Err(CryptoError::InvalidHex(_))
        ));
        assert!(matches!(
            generate_merkle_proof(&bad, 0, DEFAULT_HASH_ALG),
            Err(CryptoError::InvalidHex(_))
        ));
    }

    #[test]
    fn blinded_commitments_match_python_vectors() {
        let salt = hex::decode("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
            .unwrap();
        let (sha256_digest, sha256_salt) =
            create_blinded_commitment("anon-subject-vector", Some(&salt), "sha256").unwrap();
        assert_eq!(
            sha256_digest,
            "0306cde89e9ed1e135f7f4329b26bf5560ff531db29f96093374063606e9bf12"
        );
        assert_eq!(sha256_salt, hex::encode(&salt));

        let (sha3_digest, _) =
            create_blinded_commitment("anon-subject-vector", Some(&salt), "sha3_512").unwrap();
        assert_eq!(
            sha3_digest,
            "184ecbf0500660c7dd2f9f3f07179f11238a5491df54aff8f232a8ea46cb301a\
             10e6d7e559fee7c9df8a359a4e6ae478280c8502da48d788745bdffba4b75410"
        );
    }

    #[test]
    fn blinded_commitments_are_deterministic_and_salted() {
        let (a, salt_a) = create_blinded_commitment("subject", None, DEFAULT_HASH_ALG).unwrap();
        let (b, _) = create_blinded_commitment("subject", None, DEFAULT_HASH_ALG).unwrap();
        assert_ne!(a, b, "fresh salts must produce unlinkable commitments");
        assert_eq!(salt_a.len(), 64);

        let nonce = [9u8; 16];
        let (c, salt_c) =
            create_blinded_commitment("subject", Some(&nonce), DEFAULT_HASH_ALG).unwrap();
        let (d, _) = create_blinded_commitment("subject", Some(&nonce), DEFAULT_HASH_ALG).unwrap();
        assert_eq!(c, d);
        assert_eq!(salt_c, hex::encode(nonce));

        for alg in supported_hash_algorithms() {
            let (digest, _) = create_blinded_commitment("subject", Some(&nonce), alg).unwrap();
            assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
        assert!(matches!(
            create_blinded_commitment("subject", None, "sha1"),
            Err(CryptoError::UnsupportedHash(_))
        ));
    }

    #[test]
    fn constant_time_comparison_behaves() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"isidore", b"isidore"));
        assert!(!constant_time_eq(b"isidore", b"isidorE"));
        assert!(!constant_time_eq(b"isidore", b"isidore!"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(constant_time_eq(&[0u8; 64], &[0u8; 64]));
        assert!(!constant_time_eq(&[0u8; 64], &[1u8; 64]));
    }
}
