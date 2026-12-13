#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Audited networking security layer: DNS-rebinding-proof SSRF guard, PQ TLS 1.3
//! (X25519MLKEM768 via rustls/aws-lc-rs), RFC 1928 SOCKS5h/Tor connector,
//! O(1)-bounded LRU Sentinel, and SQLite-backed signed peer gossip.

pub mod gossip;
pub mod sentinel;
pub mod ssrf;
pub mod transport;
