# Contributing to Isidore

Isidore is clean-room, MIT-licensed open-source Rust software under
[Students of Local](https://github.com/Students-of-Local).

## Rules

- Keep changes focused on one concern per pull request.
- Every crate must keep `#![forbid(unsafe_code)]` and `#![deny(clippy::all)]`.
- Never commit model weights, copyrighted third-party blobs, private keys,
  personal data, or circumvention exploits.
- Maintain zero-PII invariants across tokens, logs, and receipts.
- Write tests that fail when the behavior is broken and pass without
  sleeps or external network calls.
- Run the full verification suite before opening a PR:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin isid
```
