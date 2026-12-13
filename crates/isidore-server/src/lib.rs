#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Audited axum/hyper HTTP/2 swarm server, X-Wing E2EE paid inference node,
//! and OpenAI-compatible local privacy gateway.

pub mod gateway;
pub mod inference;
pub mod swarm;
