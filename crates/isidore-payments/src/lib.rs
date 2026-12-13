#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Invoice-bound, replay-proof HTTP 402 EVM crypto payments and signed micropayment vouchers.

pub mod evm_rpc;
pub mod invoice;
