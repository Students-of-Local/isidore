# Decentralization and Availability

Isidore has no central tracker, no single model hub, and no required
cloud account.

## Decentralized Model Distribution

1. **Content addressing:** Every model is identified by its cryptographic
   Merkle root (`blake3` default, or `sha256`, `sha3_256`, `blake2b`,
   `sha512`, `sha3_512`). Any peer holding the chunks can serve them
   without trusting the peer's identity or reputation.
2. **Signed peer gossip:** Peers exchange cryptographically signed,
   sequence-numbered `SignedPeerAnnouncement` records over `/v1/gossip/peers`
   backed by a bounded SQLite WAL table immune to future-timestamp Sybil
   eviction.
3. **Adversarial peer quarantine:** If a peer returns even one flipped
   bit, a mis-sized chunk, or a substituted manifest whose root or model ID
   does not match the requested reference, `SwarmClient` rejects it
   immediately, quarantines that peer, and fails over to honest peers.
4. **Network privacy:** Pass `--proxy socks5h://127.0.0.1:9050` to route
   peer connections over Tor or another SOCKS5h proxy with remote DNS
   resolution (`ATYP=0x03`). Any `socks5://` proxy URL is automatically
   upgraded to `socks5h://` so `.onion` and peer names never leak to local DNS.

## Censorship-Resistant Code Mirroring

The repository contains only clean-room MIT-licensed Rust code
(`#![forbid(unsafe_code)]`), JSON policy templates, cross-language conformance
vectors, and original vector assets. It hosts zero model weights and zero user
data.

To keep copies available across independent Git forges (Forgejo,
Codeberg, Gitea, self-hosted SSH servers, or offline archives), run:

```sh
./scripts/mirror_repo.sh ./dist-mirror \
  ssh://git@your-forge.example/org/isidore.git
```

This creates a self-contained git bundle with `SHA256SUMS` and mirrors
all refs to every listed remote.
