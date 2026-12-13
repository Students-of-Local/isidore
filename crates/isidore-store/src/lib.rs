#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! High-speed parallel BLAKE3/Merkle content-addressed store and SQLite WAL manifest index.

pub mod blobs;
pub mod db;
pub mod manifest;
