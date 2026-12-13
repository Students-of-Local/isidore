#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Adaptive compliance policy lattice, zero-PII attestations, and SQLite revocations/ledger.

pub mod attestation;
pub mod ledger;
pub mod rulepack;
