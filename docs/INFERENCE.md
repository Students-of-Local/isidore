# Peer-to-Peer Crypto-Paid Inference

Isidore v3 lets peers serve local model inference directly to each other with
X-Wing post-quantum end-to-end encryption and settle payments peer-to-peer in
ETH or USDC with no central broker, no accounts, and zero PII on the wire.

## Protocol Flow (X-Wing E2EE + HTTP 402 + EIP-681)

1. **Discover and pin identity:** A caller fetches `GET /v1/inference/health`
   and verifies the provider's signed, TTL-capped `SignedKemAdvertisement`
   against `--provider-pubkey` before encrypting any prompt.
2. **Authenticated X-Wing E2EE:** The caller generates an ephemeral X-Wing
   reply keypair and a fresh 32-byte `request_nonce`, places both inside the
   encrypted request payload (`isidore:infer:req:v3` AAD), and seals it to the
   provider's verified KEM key. The provider signs `(request_nonce, response)`
   and seals the reply under `isidore:infer:resp:v3:{nonce}:{reply_key}` AAD.
3. **Signed HTTP 402 invoice:** When priced compute is requested without a
   payment proof, the provider returns HTTP `402` with a signed
   `InferenceInvoice` containing:
   - `recipient_address` (provider's EVM `0x...` address)
   - `asset` (`ETH` or `USDC`) and `chain_id` (`8453` Base, `1` Ethereum,
     `42161` Arbitrum, `10` Optimism, `137` Polygon)
   - `amount_atomic` (wei for ETH, 6-decimal micro-units for USDC)
   - `min_block_number` and `invoice_hash` (`keccak256(invoice_id)`)
   - `eip681_uri` ready for Rainbow Wallet, MetaMask, Coinbase Wallet, or Rabby
4. **Fail-closed settlement and replay defense:**
   - Callers verify the 402 invoice signature, model ID, and token budget before
     paying, and enforce `--max-spend-atomic` (default `0`, refusing automatic
     voucher signing unless an explicit budget is configured).
   - Callers retry `POST /v1/inference/completions` with
     `X-Isidore-Payment-Proof` and `X-Isidore-Invoice` (allowing stateless
     settlement even if the provider evicted the invoice from its bounded RAM
     cache).
   - `EvmJsonRpcVerifier` pins `eth_chainId`, checks `status == 0x1`,
     confirmation depth, `min_block_number`, block timestamp, exact recipient
     value, and on-chain `keccak256(invoice_id)` binding (pinned payment-router
     `Paid` event first, then byte-aligned calldata fallback).
   - `SpentPaymentStore` records redeemed proofs via SQLite `PRIMARY KEY`
     uniqueness plus an in-flight dedup guard so concurrent replays fail closed.
5. **Compliance integration:** If a model is `covered` under the active policy,
   the provider enforces `403 COMPLIANCE_ATTESTATION_REQUIRED` and checks
   `SqliteRevocationStore` before accepting payment or running inference.

## Running a Paid Provider Node

Start a local OpenAI-compatible server (`llama-server`, Ollama, or vLLM on
`http://127.0.0.1:8080`). Pass any upstream API key through
`ISIDORE_UPSTREAM_API_KEY`. Paid providers fail closed unless `--rpc-url`,
`--trusted-payer-pubkey`, or `--insecure-allow-any-voucher-key` is supplied:

```sh
./target/release/isid provide \
  --host 127.0.0.1 \
  --port 7755 \
  --backend openai \
  --upstream-url http://127.0.0.1:8080 \
  --require-e2ee \
  --payout-address 0xYourProviderAddressHere \
  --asset USDC \
  --chain-id 8453 \
  --price-per-1k 50000 \
  --rpc-url https://mainnet.base.org
```

## Calling a Paid Provider Peer

```sh
# 1. Fetch a signed quote and EIP-681 URI
./target/release/isid quote local/my-model-8b \
  --provider http://127.0.0.1:7755 \
  --max-tokens 256 \
  --allow-private

# 2. Pay the EIP-681 URI and run X-Wing E2EE inference with a pinned provider key
./target/release/isid infer local/my-model-8b \
  --provider http://127.0.0.1:7755 \
  --prompt "Summarize Merkle verification." \
  --encrypt \
  --provider-pubkey <PROVIDER_PUBLIC_KEY_B64> \
  --tx-hash 0xYourConfirmedTransactionHash \
  --allow-private
```

Route client calls through Tor with `--proxy socks5h://127.0.0.1:9050` so
providers never learn your IP address. Passing `socks5://` is automatically
upgraded to `socks5h://` remote DNS resolution.
