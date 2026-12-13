#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! Hardened EVM JSON-RPC payment verification.
//!
//! The v2 verifier trusted the prover-supplied `chain_id` and accepted any
//! matching transfer, which enabled three attacks:
//!
//! 1. **Chain mismatch:** a cheap testnet transfer was replayed on mainnet.
//! 2. **Historical replay:** a transfer mined before the invoice existed was
//!    redeemed against a fresh invoice.
//! 3. **Front-running:** an unrelated transfer to the same provider address was
//!    claimed by a different payer.
//!
//! This verifier closes all three: it pins the RPC to the invoice chain id,
//! requires the transaction block to be at or after `invoice.min_block_number`
//! and the block timestamp to be at or after invoice issuance, and requires
//! on-chain binding to `invoice.invoice_hash` through calldata memo bytes or a
//! trusted payment-router `Paid` event.

use std::time::Duration;

use isidore_crypto::security::validate_tx_hash;
use isidore_net::ssrf::validate_http_target_url;
use isidore_net::transport::{build_pq_http_client, read_bounded_bytes};
use serde_json::{json, Value};

use crate::invoice::{
    invoice_id_hash_hex, CryptoPaymentProof, InferenceInvoice, PaymentError, ERC20_TRANSFER_TOPIC,
    PAYMENT_ROUTER_PAID_TOPIC,
};

/// Zero address used by the payment router to denote native ETH.
const NATIVE_ASSET_ADDRESS: &str = "0x0000000000000000000000000000000000000000";

/// Default timeout for one JSON-RPC round trip.
const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// Hard cap for one JSON-RPC response body, in bytes.
const MAX_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for [`EvmJsonRpcVerifier`].
#[derive(Debug, Clone)]
pub struct EvmVerifierConfig {
    /// HTTP(S) endpoint of an EVM JSON-RPC node.
    pub rpc_url: String,
    /// Minimum number of confirmations required (default `1`).
    pub min_confirmations: u64,
    /// Allowed clock skew when comparing block timestamps to invoice issuance.
    pub max_clock_skew_seconds: i64,
    /// Require on-chain proof that the transaction is bound to this invoice.
    pub require_invoice_binding: bool,
    /// Optional trusted payment-router contract for `Paid` events.
    pub router_contract: Option<String>,
    /// Per-request timeout in seconds (default `10`).
    pub timeout_secs: u64,
    /// Allow loopback/private RPC targets. Off in production so the SSRF guard
    /// is always enforced; tests against a localhost mock enable it.
    pub allow_private_rpc: bool,
}

impl Default for EvmVerifierConfig {
    fn default() -> Self {
        Self {
            rpc_url: String::new(),
            min_confirmations: 1,
            max_clock_skew_seconds: 120,
            require_invoice_binding: true,
            router_contract: None,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            allow_private_rpc: false,
        }
    }
}

/// Invoice-bound, replay-proof EVM payment verifier over JSON-RPC.
pub struct EvmJsonRpcVerifier {
    client: reqwest::Client,
    config: EvmVerifierConfig,
}

impl EvmJsonRpcVerifier {
    /// Build a verifier with a persistent pooled HTTP client.
    ///
    /// Fails closed unless `rpc_url` is an absolute `http://` or `https://`
    /// URL. Every URL passes the outbound-target guard
    /// ([`validate_http_target_url`]) and the client resolves through
    /// `SsrfSafeResolver`. Even when `allow_private_rpc` is set, embedded
    /// credentials, control characters, cloud metadata hostnames and addresses,
    /// and any IP literal that the SSRF `is_forbidden_ip` policy rejects with
    /// `allow_private = true` are refused; the static literal check closes
    /// `hyper-util`'s IP-literal resolver bypass. The HTTP client speaks PQ
    /// TLS 1.3 and never follows redirects.
    pub fn new(config: EvmVerifierConfig) -> Result<Self, PaymentError> {
        let raw = config.rpc_url.trim();
        let normalized = validate_http_target_url(raw, config.allow_private_rpc)
            .map_err(|e| PaymentError::Verification(format!("EVM RPC URL rejected: {e}.")))?
            .to_string();
        let client = build_pq_http_client(
            None,
            config.allow_private_rpc,
            None,
            Duration::from_secs(config.timeout_secs),
        )
        .map_err(|e| {
            PaymentError::Verification(format!("EVM RPC client construction failed: {e}."))
        })?;
        Ok(Self {
            client,
            config: EvmVerifierConfig {
                rpc_url: normalized,
                ..config
            },
        })
    }

    /// Verify a proof against an invoice, failing closed on any mismatch.
    pub async fn verify_payment(
        &self,
        invoice: &InferenceInvoice,
        proof: &CryptoPaymentProof,
    ) -> Result<(), PaymentError> {
        // (a) Proof shape must match the invoice before any network traffic.
        if proof.method != "onchain_tx" {
            return Err(PaymentError::Verification(
                "EvmJsonRpcVerifier requires an 'onchain_tx' proof.".into(),
            ));
        }
        if proof.invoice_id != invoice.invoice_id {
            return Err(PaymentError::Verification(
                "Payment proof invoice_id does not match invoice.".into(),
            ));
        }
        if proof.chain_id != invoice.chain_id || !proof.asset.eq_ignore_ascii_case(&invoice.asset) {
            return Err(PaymentError::Verification(
                "Payment proof chain_id or asset does not match invoice.".into(),
            ));
        }
        let invoice_chain_id = invoice.chain_id;
        let amount_atomic = invoice.amount_atomic;
        let min_block_number = invoice.min_block_number;
        let issued_at = invoice.issued_at;

        let tx_hash = validate_tx_hash(&proof.tx_hash)
            .map_err(|e| PaymentError::Verification(e.to_string()))?;

        // (b) Pin the RPC to the invoice chain; never trust proof.chain_id alone.
        let rpc_chain_id = self
            .rpc_quantity_u64("eth_chainId", json!([]), "chain id")
            .await?;
        if rpc_chain_id != invoice_chain_id {
            return Err(PaymentError::Verification(format!(
                "RPC chain id {rpc_chain_id} does not match invoice chain id {invoice_chain_id}; refusing to verify on the wrong chain."
            )));
        }

        // (c) A mined, successful receipt is mandatory.
        let receipt = self
            .rpc_call("eth_getTransactionReceipt", json!([tx_hash]))
            .await?;
        if receipt.is_null() {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} is not yet mined or not found on RPC."
            )));
        }
        let status = receipt.get("status").and_then(Value::as_str).unwrap_or("");
        if !status.eq_ignore_ascii_case("0x1") {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} reverted on-chain (status != 0x1)."
            )));
        }

        // (d) Historical replay guards: block range, confirmations, timestamp.
        // The block is fetched by the receipt's block hash so a split view
        // cannot substitute a different canonical block.
        let tx_block = self.receipt_block_number(&receipt, &tx_hash)?;
        let receipt_block_hash = self.receipt_block_hash(&receipt, &tx_hash)?;
        if tx_block < min_block_number {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} was mined in block {tx_block}, before invoice min_block_number {min_block_number}; historical transaction replay rejected."
            )));
        }
        let latest_block = self.latest_block_number().await?;
        if latest_block < tx_block {
            return Err(PaymentError::Verification(format!(
                "RPC latest block {latest_block} is behind transaction block {tx_block} for {tx_hash}."
            )));
        }
        let confirmations = latest_block.saturating_sub(tx_block).saturating_add(1);
        if confirmations < self.config.min_confirmations {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} has {confirmations} confirmations; {} required.",
                self.config.min_confirmations
            )));
        }
        let block = self.block_by_hash(&receipt_block_hash, &tx_hash).await?;
        let block_timestamp = self.block_timestamp(&block, tx_block, &tx_hash)?;
        let earliest_allowed = issued_at.saturating_sub(self.config.max_clock_skew_seconds);
        if block_timestamp < earliest_allowed {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} block timestamp {block_timestamp} precedes invoice issuance {earliest_allowed} (max clock skew {}s); historical transaction replay rejected.",
                self.config.max_clock_skew_seconds
            )));
        }

        // (e) Transaction body drives recipient, value, and calldata checks.
        let tx = self
            .rpc_call("eth_getTransactionByHash", json!([tx_hash]))
            .await?;
        if tx.is_null() {
            return Err(PaymentError::Verification(format!(
                "Transaction body for {tx_hash} not found on RPC."
            )));
        }
        // Reorg split-view protection: the receipt, the block and the
        // transaction must all agree on which block and hash committed the
        // payment.
        let tx_block_hash = tx.get("blockHash").and_then(Value::as_str).unwrap_or("");
        if normalize_hex(tx_block_hash) != normalize_hex(&receipt_block_hash) {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} blockHash 0x{} does not match receipt blockHash 0x{}; reorg split view rejected.",
                normalize_hex(tx_block_hash),
                normalize_hex(&receipt_block_hash)
            )));
        }
        let Some(tx_block_number_hex) = tx.get("blockNumber").and_then(Value::as_str) else {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} has no blockNumber."
            )));
        };
        let tx_block_number = parse_u64_quantity(tx_block_number_hex, "transaction blockNumber")?;
        if tx_block_number != tx_block {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} blockNumber {tx_block_number} does not match receipt blockNumber {tx_block}; reorg split view rejected."
            )));
        }
        let tx_to = tx.get("to").and_then(Value::as_str).unwrap_or("");
        let tx_value = parse_u128_quantity(
            tx.get("value").and_then(Value::as_str).unwrap_or("0x0"),
            "transaction value",
        )?;
        let tx_input = tx.get("input").and_then(Value::as_str).unwrap_or("0x");

        // (f) On-chain invoice binding defeats front-running and replay.
        let binding = if self.config.require_invoice_binding {
            self.invoice_binding(invoice, &receipt, tx_input)?
        } else {
            None
        };
        if self.config.require_invoice_binding && binding.is_none() {
            let expected = normalize_hex(&invoice.invoice_hash);
            return Err(PaymentError::Verification(format!(
                "On-chain transaction is not bound to invoice_hash 0x{expected}: no calldata memo or payment-router Paid event."
            )));
        }

        // (g) Value and recipient verification.
        if invoice.asset.eq_ignore_ascii_case("ETH") {
            let direct_ok =
                same_address(tx_to, &invoice.recipient_address) && tx_value >= amount_atomic;
            let router_ok = binding.as_ref().is_some_and(|credit| {
                credit.is_native_eth()
                    && credit.matches_recipient(invoice)
                    && credit.amount >= amount_atomic
            });
            if !direct_ok && !router_ok {
                let recipient_ok = same_address(tx_to, &invoice.recipient_address)
                    || binding
                        .as_ref()
                        .is_some_and(|credit| credit.matches_recipient(invoice));
                if !recipient_ok {
                    return Err(PaymentError::Verification(format!(
                        "ETH transfer recipient {tx_to} does not match provider {}.",
                        invoice.recipient_address
                    )));
                }
                return Err(PaymentError::Verification(format!(
                    "ETH transfer underpaid: {tx_value} wei < {amount_atomic} wei."
                )));
            }
            return Ok(());
        }

        // ERC-20 (USDC): sum matching Transfer logs from the token contract.
        if invoice.token_contract.trim().is_empty() {
            return Err(PaymentError::Verification(format!(
                "No ERC-20 token contract configured for {} on chain {invoice_chain_id}.",
                invoice.asset
            )));
        }
        // A router `Paid` event that supplied the invoice binding must also
        // name the invoice's token contract and cover the invoice amount;
        // otherwise a zero-value or wrong-asset event could hijack credit from
        // an unrelated USDC transfer in the same receipt.
        if let Some(credit) = binding.as_ref().filter(|credit| credit.from_router) {
            if !same_address(&credit.asset, &invoice.token_contract) {
                return Err(PaymentError::Verification(format!(
                    "Payment-router Paid event asset {} does not match invoice token contract {}; refusing to credit an unrelated transfer.",
                    credit.asset, invoice.token_contract
                )));
            }
            if credit.amount < amount_atomic {
                return Err(PaymentError::Verification(format!(
                    "Payment-router Paid event underpaid: {} < {amount_atomic}.",
                    credit.amount
                )));
            }
        }
        let paid_total = erc20_paid_total(
            &receipt,
            invoice,
            tx_to,
            self.config.router_contract.as_deref(),
        )?;
        if paid_total < amount_atomic {
            return Err(PaymentError::Verification(format!(
                "ERC-20 {} transfer to {} underpaid: {paid_total} < {amount_atomic}.",
                invoice.asset, invoice.recipient_address
            )));
        }
        Ok(())
    }

    /// Current head block number reported by the pinned RPC.
    pub async fn latest_block_number(&self) -> Result<u64, PaymentError> {
        self.rpc_quantity_u64("eth_blockNumber", json!([]), "latest block number")
            .await
    }

    /// Check that the transaction commits to `invoice.invoice_hash`.
    ///
    /// Returns the router credit when the binding came from a `Paid` event, so
    /// the caller can reuse it for value verification.
    fn invoice_binding(
        &self,
        invoice: &InferenceInvoice,
        receipt: &Value,
        tx_input: &str,
    ) -> Result<Option<RouterCredit>, PaymentError> {
        let expected = normalize_hex(&invoice.invoice_hash);
        if expected.len() != 64 || !is_hex(&expected) {
            return Err(PaymentError::Verification(format!(
                "Invoice invoice_hash '{}' is not a 32-byte hex digest.",
                invoice.invoice_hash
            )));
        }
        let computed = normalize_hex(&invoice_id_hash_hex(&invoice.invoice_id));
        if computed != expected {
            return Err(PaymentError::Verification(format!(
                "Invoice invoice_hash 0x{expected} does not match keccak256(invoice_id) 0x{computed}."
            )));
        }

        // A trusted router Paid event is authoritative: it carries the real
        // asset, recipient and amount, so it must win over any calldata memo
        // (a router call can legitimately embed the invoice hash in calldata).
        if self.config.router_contract.is_some() {
            if let Some(credit) = self.router_credit(invoice, receipt, &expected)? {
                return Ok(Some(credit));
            }
        }

        if calldata_binds_invoice(tx_input, &expected) {
            return Ok(Some(RouterCredit::calldata_marker()));
        }

        Ok(None)
    }

    /// Find a trusted payment-router `Paid` event bound to this invoice.
    ///
    /// A `Paid` event is only trusted when `router_contract` is configured:
    /// without a pinned router address any contract could emit a forged event
    /// naming an invoice hash it learned from the public quote.
    fn router_credit(
        &self,
        invoice: &InferenceInvoice,
        receipt: &Value,
        expected: &str,
    ) -> Result<Option<RouterCredit>, PaymentError> {
        let Some(router) = self.config.router_contract.as_deref() else {
            return Ok(None);
        };
        let Some(logs) = receipt.get("logs").and_then(Value::as_array) else {
            return Ok(None);
        };
        let paid_topic = normalize_hex(PAYMENT_ROUTER_PAID_TOPIC);
        for log in logs {
            let log_address = log.get("address").and_then(Value::as_str).unwrap_or("");
            if !same_address(log_address, router) {
                continue;
            }
            let Some(topics) = log.get("topics").and_then(Value::as_array) else {
                continue;
            };
            if topics.len() < 2 {
                continue;
            }
            let Some(topic0) = topics[0].as_str() else {
                continue;
            };
            if normalize_hex(topic0) != paid_topic {
                continue;
            }
            let Some(invoice_topic) = topics[1].as_str() else {
                continue;
            };
            if normalize_hex(invoice_topic) != expected {
                continue;
            }
            if let Some(credit) = parse_paid_event(log, invoice)? {
                return Ok(Some(credit));
            }
        }
        Ok(None)
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, PaymentError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let response = self
            .client
            .post(&self.config.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                PaymentError::Verification(format!("EVM JSON-RPC call '{method}' failed: {e}."))
            })?;
        let status = response.status();
        let raw = read_bounded_bytes(response, MAX_RPC_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                PaymentError::Verification(format!(
                    "EVM JSON-RPC call '{method}' response body failed: {e}."
                ))
            })?;
        if !status.is_success() {
            return Err(PaymentError::Verification(format!(
                "EVM JSON-RPC call '{method}' returned HTTP {status}."
            )));
        }
        let data: Value = serde_json::from_slice(&raw).map_err(|e| {
            PaymentError::Verification(format!(
                "EVM JSON-RPC call '{method}' returned malformed JSON: {e}."
            ))
        })?;
        if let Some(error) = data.get("error") {
            if !error.is_null() {
                return Err(PaymentError::Verification(format!(
                    "EVM JSON-RPC error in '{method}': {error}."
                )));
            }
        }
        data.get("result").cloned().ok_or_else(|| {
            PaymentError::Verification(format!(
                "EVM JSON-RPC call '{method}' returned no result field."
            ))
        })
    }

    async fn rpc_quantity_u64(
        &self,
        method: &str,
        params: Value,
        what: &str,
    ) -> Result<u64, PaymentError> {
        let value = self.rpc_call(method, params).await?;
        let Some(hex) = value.as_str() else {
            return Err(PaymentError::Verification(format!(
                "EVM JSON-RPC '{method}' returned a non-string {what}."
            )));
        };
        parse_u64_quantity(hex, what)
    }

    fn receipt_block_number(&self, receipt: &Value, tx_hash: &str) -> Result<u64, PaymentError> {
        let Some(hex) = receipt.get("blockNumber").and_then(Value::as_str) else {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} receipt has no blockNumber."
            )));
        };
        parse_u64_quantity(hex, "receipt blockNumber")
    }

    fn receipt_block_hash(&self, receipt: &Value, tx_hash: &str) -> Result<String, PaymentError> {
        let Some(hex) = receipt.get("blockHash").and_then(Value::as_str) else {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} receipt has no blockHash."
            )));
        };
        let digits = normalize_hex(hex);
        if digits.len() != 64 || !is_hex(&digits) {
            return Err(PaymentError::Verification(format!(
                "Transaction {tx_hash} receipt blockHash is not a 32-byte hex digest."
            )));
        }
        Ok(format!("0x{digits}"))
    }

    /// Fetch a block by hash and require the RPC to return that exact hash.
    async fn block_by_hash(&self, block_hash: &str, tx_hash: &str) -> Result<Value, PaymentError> {
        let block = self
            .rpc_call("eth_getBlockByHash", json!([block_hash, false]))
            .await?;
        if block.is_null() {
            return Err(PaymentError::Verification(format!(
                "Block {block_hash} for transaction {tx_hash} not found on RPC."
            )));
        }
        let Some(returned_hash) = block.get("hash").and_then(Value::as_str) else {
            return Err(PaymentError::Verification(format!(
                "Block {block_hash} for transaction {tx_hash} has no hash."
            )));
        };
        if normalize_hex(returned_hash) != normalize_hex(block_hash) {
            return Err(PaymentError::Verification(format!(
                "RPC returned block 0x{} for requested blockHash 0x{}; reorg split view rejected.",
                normalize_hex(returned_hash),
                normalize_hex(block_hash)
            )));
        }
        Ok(block)
    }

    fn block_timestamp(
        &self,
        block: &Value,
        tx_block: u64,
        tx_hash: &str,
    ) -> Result<i64, PaymentError> {
        let Some(hex) = block.get("timestamp").and_then(Value::as_str) else {
            return Err(PaymentError::Verification(format!(
                "Block {tx_block} for transaction {tx_hash} has no timestamp."
            )));
        };
        let timestamp = parse_u64_quantity(hex, "block timestamp")?;
        i64::try_from(timestamp).map_err(|_| {
            PaymentError::Verification(format!("Block timestamp {timestamp} is out of range."))
        })
    }
}

/// A payment-router `Paid` credit extracted from a receipt log.
struct RouterCredit {
    /// Lowercase `0x` + 40 hex digits, or [`NATIVE_ASSET_ADDRESS`] for ETH.
    asset: String,
    /// Lowercase `0x` + 40 hex digits.
    recipient: String,
    amount: u128,
    from_router: bool,
}

impl RouterCredit {
    fn calldata_marker() -> Self {
        Self {
            asset: NATIVE_ASSET_ADDRESS.to_string(),
            recipient: String::new(),
            amount: 0,
            from_router: false,
        }
    }

    fn is_native_eth(&self) -> bool {
        self.asset == NATIVE_ASSET_ADDRESS
    }

    fn matches_recipient(&self, invoice: &InferenceInvoice) -> bool {
        self.from_router
            && normalized_address(&self.recipient) == normalized_address(&invoice.recipient_address)
    }
}

/// Parse `Paid(bytes32 indexed invoiceHash, address asset, address recipient, uint256 amount)`.
fn parse_paid_event(
    log: &Value,
    invoice: &InferenceInvoice,
) -> Result<Option<RouterCredit>, PaymentError> {
    let Some(topics) = log.get("topics").and_then(Value::as_array) else {
        return Err(PaymentError::Verification(
            "Payment-router Paid event has no topics.".into(),
        ));
    };
    if topics.len() != 2 {
        return Err(PaymentError::Verification(format!(
            "Payment-router Paid event must have exactly 2 topics, got {}.",
            topics.len()
        )));
    }
    let Some(data) = log.get("data").and_then(Value::as_str) else {
        return Err(PaymentError::Verification(
            "Payment-router Paid event has no data.".into(),
        ));
    };
    let digits = normalize_hex(data);
    if digits.len() != 192 || !is_hex(&digits) {
        return Err(PaymentError::Verification(format!(
            "Payment-router Paid event data must be exactly 192 hex digits (3 ABI words), got {}.",
            digits.len()
        )));
    }
    let words = split_words(&digits);
    let (Some(asset), Some(recipient)) =
        (normalized_address(words[0]), normalized_address(words[1]))
    else {
        return Err(PaymentError::Verification(
            "Payment-router Paid event has malformed address words.".into(),
        ));
    };
    let amount = u128::from_str_radix(words[2], 16).map_err(|e| {
        PaymentError::Verification(format!("Payment-router Paid event amount rejected: {e}."))
    })?;
    if normalized_address(&invoice.recipient_address) != Some(recipient.clone()) {
        return Ok(None);
    }
    Ok(Some(RouterCredit {
        asset,
        recipient,
        amount,
        from_router: true,
    }))
}

/// Sum `Transfer(address,address,uint256)` values from the invoice's token
/// contract that credit the invoice recipient.
///
/// Only canonical ERC-20 logs qualify: exactly three topics (so an ERC-721
/// `Transfer` with a fourth `tokenId` topic can never be summed), a `from`
/// that is not the recipient itself (a self-transfer moves no net value), and,
/// unless the transfer originates from the pinned router contract, a
/// transaction that calls the token contract directly.
fn erc20_paid_total(
    receipt: &Value,
    invoice: &InferenceInvoice,
    tx_to: &str,
    router_contract: Option<&str>,
) -> Result<u128, PaymentError> {
    let Some(logs) = receipt.get("logs").and_then(Value::as_array) else {
        return Ok(0);
    };
    let contract = invoice.token_contract.trim();
    let transfer_topic = normalize_hex(ERC20_TRANSFER_TOPIC);
    let Some(recipient) = normalized_address(&invoice.recipient_address) else {
        return Err(PaymentError::Verification(format!(
            "Invoice recipient '{}' is not a valid EVM address.",
            invoice.recipient_address
        )));
    };
    let mut paid_total: u128 = 0;
    for log in logs {
        let log_address = log.get("address").and_then(Value::as_str).unwrap_or("");
        if !same_address(log_address, contract) {
            continue;
        }
        let Some(topics) = log.get("topics").and_then(Value::as_array) else {
            continue;
        };
        if topics.len() != 3 {
            continue;
        }
        let Some(topic0) = topics[0].as_str() else {
            continue;
        };
        if normalize_hex(topic0) != transfer_topic {
            continue;
        }
        let Some(from_topic) = topics[1].as_str() else {
            continue;
        };
        if same_address(from_topic, &invoice.recipient_address) {
            continue;
        }
        let Some(to_topic) = topics[2].as_str() else {
            continue;
        };
        if normalized_address(to_topic).as_deref() != Some(recipient.as_str()) {
            continue;
        }
        let from_router = router_contract.is_some_and(|router| same_address(from_topic, router));
        if !from_router && !same_address(tx_to, contract) {
            continue;
        }
        let data = log.get("data").and_then(Value::as_str).unwrap_or("0x");
        let digits = normalize_hex(data);
        if digits.len() != 64 || !is_hex(&digits) {
            return Err(PaymentError::Verification(format!(
                "ERC-20 Transfer log data must be exactly 64 hex digits (32 bytes), got {}.",
                digits.len()
            )));
        }
        let value = u128::from_str_radix(&digits, 16).map_err(|e| {
            PaymentError::Verification(format!("ERC-20 Transfer value rejected: {e}."))
        })?;
        paid_total = paid_total.saturating_add(value);
    }
    Ok(paid_total)
}

/// Normalize a hex string to lowercase digits without a `0x` prefix.
fn normalize_hex(value: &str) -> String {
    let trimmed = value.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    digits.to_ascii_lowercase()
}

fn is_hex(digits: &str) -> bool {
    digits.chars().all(|c| c.is_ascii_hexdigit())
}

/// True when `tx_input` contains the 32-byte `expected` digest on a byte-aligned
/// window. A substring match on hex text would accept a digest shifted by one
/// nibble (half a byte), so matching happens after decoding.
fn calldata_binds_invoice(tx_input: &str, expected: &str) -> bool {
    let Ok(expected_bytes) = hex::decode(expected) else {
        return false;
    };
    if expected_bytes.len() != 32 {
        return false;
    }
    let Ok(input_bytes) = hex::decode(normalize_hex(tx_input)) else {
        return false;
    };
    input_bytes
        .windows(expected_bytes.len())
        .any(|window| window == expected_bytes.as_slice())
}

/// Normalize a 20-byte address from an exact 40-digit value or an exact
/// 32-byte ABI word whose high 12 bytes are zero.
fn normalized_address(value: &str) -> Option<String> {
    let digits = normalize_hex(value);
    if !is_hex(&digits) {
        return None;
    }
    match digits.len() {
        40 => Some(format!("0x{digits}")),
        64 if digits[..24].chars().all(|c| c == '0') => Some(format!("0x{}", &digits[24..])),
        _ => None,
    }
}

fn same_address(left: &str, right: &str) -> bool {
    match (normalized_address(left), normalized_address(right)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn split_words(digits: &str) -> Vec<&str> {
    digits
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect()
}

/// Parse a JSON-RPC hex quantity (`0x` optional) as `u64`.
fn parse_u64_quantity(value: &str, what: &str) -> Result<u64, PaymentError> {
    let digits = normalize_hex(value);
    if digits.is_empty() || !is_hex(&digits) {
        return Err(PaymentError::Verification(format!(
            "Malformed {what} quantity '{value}'."
        )));
    }
    u64::from_str_radix(&digits, 16).map_err(|e| {
        PaymentError::Verification(format!("{what} quantity '{value}' rejected: {e}."))
    })
}

/// Parse a JSON-RPC hex quantity (`0x` optional) as `u128`.
fn parse_u128_quantity(value: &str, what: &str) -> Result<u128, PaymentError> {
    let digits = normalize_hex(value);
    if digits.is_empty() || !is_hex(&digits) {
        return Err(PaymentError::Verification(format!(
            "Malformed {what} quantity '{value}'."
        )));
    }
    u128::from_str_radix(&digits, 16).map_err(|e| {
        PaymentError::Verification(format!("{what} quantity '{value}' rejected: {e}."))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    const CHAIN_ID: u64 = 8453;
    const TX_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BLOCK_HASH: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const OTHER_BLOCK_HASH: &str =
        "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const RECIPIENT: &str = "0x1111111111111111111111111111111111111111";
    const PAYER: &str = "0x3333333333333333333333333333333333333333";
    const USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const ROUTER: &str = "0x2222222222222222222222222222222222222222";
    const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";
    const INVOICE_ID: &str = "inv_0123456789abcdef01234567";
    const ISSUED_AT: i64 = 1_800_000_000;
    const MIN_BLOCK: u64 = 1_000;
    const TX_BLOCK: u64 = 1_005;
    const LATEST_BLOCK: u64 = 1_006;

    #[derive(Clone)]
    struct MockState {
        responses: Arc<HashMap<String, Value>>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    struct MockRpc {
        url: String,
        calls: Arc<Mutex<Vec<String>>>,
    }

    async fn spawn_mock(responses: HashMap<String, Value>) -> MockRpc {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let state = MockState {
            responses: Arc::new(responses),
            calls: Arc::clone(&calls),
        };
        let app = Router::new()
            .route("/", post(rpc_handler))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockRpc {
            url: format!("http://{addr}"),
            calls,
        }
    }

    async fn rpc_handler(State(state): State<MockState>, Json(body): Json<Value>) -> Json<Value> {
        let method = body
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        state.calls.lock().unwrap().push(method.clone());
        let result = state.responses.get(&method).cloned().unwrap_or(Value::Null);
        let id = body.get("id").cloned().unwrap_or(json!(1));
        Json(json!({"jsonrpc": "2.0", "id": id, "result": result}))
    }

    fn sample_invoice(asset: &str, amount_atomic: u128) -> InferenceInvoice {
        InferenceInvoice {
            invoice_id: INVOICE_ID.to_owned(),
            model_id: "tiny".to_owned(),
            merkle_root: "a".repeat(64),
            max_tokens: 1_000,
            recipient_address: RECIPIENT.to_owned(),
            asset: asset.to_owned(),
            chain_id: CHAIN_ID,
            amount_atomic,
            token_contract: if asset == "USDC" {
                USDC.to_owned()
            } else {
                String::new()
            },
            issued_at: ISSUED_AT,
            expires_at: ISSUED_AT + 300,
            provider_public_key: "provider-public-key".to_owned(),
            signature: String::new(),
            sig_alg: "ed25519".to_owned(),
            min_block_number: MIN_BLOCK,
            invoice_hash: invoice_id_hash_hex(INVOICE_ID),
        }
    }

    fn sample_proof(asset: &str, amount_atomic: u128) -> CryptoPaymentProof {
        CryptoPaymentProof {
            invoice_id: INVOICE_ID.to_owned(),
            method: "onchain_tx".to_owned(),
            chain_id: CHAIN_ID,
            asset: asset.to_owned(),
            amount_atomic,
            recipient_address: RECIPIENT.to_owned(),
            tx_hash: TX_HASH.to_owned(),
            voucher_id: String::new(),
            payer_public_key: String::new(),
            signature: String::new(),
            sig_alg: "ed25519".to_owned(),
        }
    }

    fn default_config(url: &str) -> EvmVerifierConfig {
        EvmVerifierConfig {
            rpc_url: url.to_owned(),
            allow_private_rpc: true,
            ..EvmVerifierConfig::default()
        }
    }

    fn sample_responses(
        chain_id: u64,
        receipt: Value,
        tx: Value,
        block: Value,
        latest_block: u64,
    ) -> HashMap<String, Value> {
        HashMap::from([
            (
                "eth_chainId".to_owned(),
                Value::String(format!("0x{chain_id:x}")),
            ),
            ("eth_getTransactionReceipt".to_owned(), receipt),
            ("eth_getTransactionByHash".to_owned(), tx),
            ("eth_getBlockByHash".to_owned(), block.clone()),
            ("eth_getBlockByNumber".to_owned(), block),
            (
                "eth_blockNumber".to_owned(),
                Value::String(format!("0x{latest_block:x}")),
            ),
        ])
    }

    fn receipt_json(status: &str, block: u64, logs: Vec<Value>) -> Value {
        json!({
            "transactionHash": TX_HASH,
            "status": status,
            "blockNumber": format!("0x{block:x}"),
            "blockHash": BLOCK_HASH,
            "logs": logs,
        })
    }

    fn tx_json(to: &str, value: u128, input: &str) -> Value {
        json!({
            "hash": TX_HASH,
            "to": to,
            "value": format!("0x{value:x}"),
            "input": input,
            "blockHash": BLOCK_HASH,
            "blockNumber": format!("0x{TX_BLOCK:x}"),
        })
    }

    fn block_json(timestamp: i64) -> Value {
        json!({
            "hash": BLOCK_HASH,
            "timestamp": format!("0x{timestamp:x}"),
        })
    }

    fn pad_word(value: &str) -> String {
        let digits = normalize_hex(value);
        format!("{digits:0>64}")
    }

    fn pad_amount(value: u128) -> String {
        format!("{value:064x}")
    }

    fn memo_input(invoice_hash: &str) -> String {
        format!("0x{}", normalize_hex(invoice_hash))
    }

    fn transfer_log(contract: &str, from: &str, to: &str, value: u128) -> Value {
        json!({
            "address": contract,
            "topics": [
                ERC20_TRANSFER_TOPIC,
                format!("0x{}", pad_word(from)),
                format!("0x{}", pad_word(to)),
            ],
            "data": format!("0x{}", pad_amount(value)),
        })
    }

    // ERC-721 `Transfer(address,address,uint256)` shares the ERC-20 topic hash
    // but carries `tokenId` as a fourth indexed topic.
    fn nft_transfer_log(contract: &str, from: &str, to: &str, token_id: u128) -> Value {
        json!({
            "address": contract,
            "topics": [
                ERC20_TRANSFER_TOPIC,
                format!("0x{}", pad_word(from)),
                format!("0x{}", pad_word(to)),
                format!("0x{}", pad_amount(token_id)),
            ],
            "data": format!("0x{}", pad_amount(1)),
        })
    }

    fn paid_log(
        contract: &str,
        invoice_hash: &str,
        asset_address: &str,
        recipient: &str,
        amount: u128,
    ) -> Value {
        json!({
            "address": contract,
            "topics": [PAYMENT_ROUTER_PAID_TOPIC, invoice_hash],
            "data": format!("0x{}{}{}", pad_word(asset_address), pad_word(recipient), pad_amount(amount)),
        })
    }

    fn assert_rejected(result: Result<(), PaymentError>, needle: &str) {
        match result {
            Err(PaymentError::Verification(message)) => assert!(
                message.contains(needle),
                "expected verification error containing '{needle}', got: {message}"
            ),
            other => panic!("expected verification error containing '{needle}', got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn accepts_invoice_bound_eth_transfer() {
        let invoice = sample_invoice("ETH", 1_000_000_000_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        verifier.verify_payment(&invoice, &proof).await.unwrap();
        let calls = mock.calls.lock().unwrap();
        assert!(calls.contains(&"eth_chainId".to_owned()));
        assert!(calls.contains(&"eth_getTransactionReceipt".to_owned()));
        assert!(calls.contains(&"eth_getBlockByHash".to_owned()));
    }

    #[tokio::test]
    async fn accepts_invoice_bound_erc20_usdc_transfer() {
        let invoice = sample_invoice("USDC", 2_500_000);
        let proof = sample_proof("USDC", invoice.amount_atomic);
        let calldata = format!(
            "0xa9059cbb{}{}{}",
            pad_word(RECIPIENT),
            pad_amount(invoice.amount_atomic),
            normalize_hex(&invoice.invoice_hash)
        );
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![transfer_log(USDC, PAYER, RECIPIENT, invoice.amount_atomic)],
            ),
            tx_json(USDC, 0, &calldata),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        verifier.verify_payment(&invoice, &proof).await.unwrap();
    }

    #[tokio::test]
    async fn accepts_paid_router_event_binding() {
        let invoice = sample_invoice("ETH", 42_000_000_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![paid_log(
                    ROUTER,
                    &invoice.invoice_hash,
                    ZERO_ADDRESS,
                    RECIPIENT,
                    invoice.amount_atomic,
                )],
            ),
            tx_json(ROUTER, 0, "0x"),
            block_json(ISSUED_AT + 5),
            LATEST_BLOCK,
        ))
        .await;
        let mut config = default_config(&mock.url);
        config.router_contract = Some(ROUTER.to_owned());
        let verifier = EvmJsonRpcVerifier::new(config).unwrap();
        verifier.verify_payment(&invoice, &proof).await.unwrap();
    }

    #[tokio::test]
    async fn router_paid_event_wins_over_pay_calldata_memo() {
        // A real router settlement embeds the invoice hash in `pay(...)`
        // calldata. The router `Paid` event must supply the credit, otherwise
        // the ETH branch would look at tx.to (the router) and see no direct
        // transfer.
        let invoice = sample_invoice("ETH", 42_000_000_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let calldata = format!("0xdeadbeef{}", normalize_hex(&invoice.invoice_hash));
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![paid_log(
                    ROUTER,
                    &invoice.invoice_hash,
                    ZERO_ADDRESS,
                    RECIPIENT,
                    invoice.amount_atomic,
                )],
            ),
            tx_json(ROUTER, 0, &calldata),
            block_json(ISSUED_AT + 5),
            LATEST_BLOCK,
        ))
        .await;
        let mut config = default_config(&mock.url);
        config.router_contract = Some(ROUTER.to_owned());
        let verifier = EvmJsonRpcVerifier::new(config).unwrap();
        verifier.verify_payment(&invoice, &proof).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_invoice_hash_misaligned_in_calldata() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        // One extra hex nibble shifts the digest off every byte boundary; the
        // old substring match accepted this, byte-window matching must not.
        let misaligned = format!("0x0{}", normalize_hex(&invoice.invoice_hash));
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(RECIPIENT, invoice.amount_atomic, &misaligned),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "not bound to invoice_hash",
        );
    }

    #[tokio::test]
    async fn rejects_forged_paid_event_without_trusted_router() {
        let invoice = sample_invoice("ETH", 42_000_000_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![paid_log(
                    ROUTER,
                    &invoice.invoice_hash,
                    ZERO_ADDRESS,
                    RECIPIENT,
                    invoice.amount_atomic,
                )],
            ),
            tx_json(ROUTER, 0, "0x"),
            block_json(ISSUED_AT + 5),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "not bound to invoice_hash",
        );
    }

    #[tokio::test]
    async fn rejects_wrong_rpc_chain_id() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            1,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "refusing to verify on the wrong chain",
        );
    }

    #[tokio::test]
    async fn rejects_transaction_mined_before_invoice_min_block() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", MIN_BLOCK - 1, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "historical transaction replay rejected",
        );
    }

    #[tokio::test]
    async fn rejects_block_mined_before_invoice_issuance() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT - 121),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "precedes invoice issuance",
        );
    }

    #[tokio::test]
    async fn rejects_unbound_front_run_transfer() {
        let invoice = sample_invoice("ETH", 5_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(RECIPIENT, invoice.amount_atomic, "0x"),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "not bound to invoice_hash",
        );
    }

    #[tokio::test]
    async fn rejects_reverted_transaction() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x0", TX_BLOCK, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "reverted on-chain",
        );
    }

    #[tokio::test]
    async fn rejects_underpaid_eth_transfer() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic - 1,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(verifier.verify_payment(&invoice, &proof).await, "underpaid");
    }

    #[tokio::test]
    async fn rejects_underpaid_erc20_transfer() {
        let invoice = sample_invoice("USDC", 5_000_000);
        let proof = sample_proof("USDC", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![transfer_log(USDC, PAYER, RECIPIENT, 1)],
            ),
            tx_json(
                USDC,
                0,
                &format!(
                    "0xa9059cbb{}{}{}",
                    pad_word(RECIPIENT),
                    pad_amount(invoice.amount_atomic),
                    normalize_hex(&invoice.invoice_hash)
                ),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(verifier.verify_payment(&invoice, &proof).await, "underpaid");
    }

    #[tokio::test]
    async fn rejects_erc721_transfer_log_with_four_topics() {
        let invoice = sample_invoice("USDC", 5_000_000);
        let proof = sample_proof("USDC", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![nft_transfer_log(USDC, PAYER, RECIPIENT, 42)],
            ),
            tx_json(
                USDC,
                0,
                &format!(
                    "0xa9059cbb{}{}{}",
                    pad_word(RECIPIENT),
                    pad_amount(invoice.amount_atomic),
                    normalize_hex(&invoice.invoice_hash)
                ),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(verifier.verify_payment(&invoice, &proof).await, "underpaid");
    }

    #[tokio::test]
    async fn rejects_erc20_self_transfer_from_recipient() {
        let invoice = sample_invoice("USDC", 5_000_000);
        let proof = sample_proof("USDC", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![transfer_log(
                    USDC,
                    RECIPIENT,
                    RECIPIENT,
                    invoice.amount_atomic,
                )],
            ),
            tx_json(
                USDC,
                0,
                &format!(
                    "0xa9059cbb{}{}{}",
                    pad_word(RECIPIENT),
                    pad_amount(invoice.amount_atomic),
                    normalize_hex(&invoice.invoice_hash)
                ),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(verifier.verify_payment(&invoice, &proof).await, "underpaid");
    }

    #[tokio::test]
    async fn rejects_direct_erc20_transfer_when_tx_skips_token_contract() {
        // The receipt carries a real-looking Transfer log, but the transaction
        // never called the token contract: only the calldata memo binds the
        // invoice. Such a transaction is not a direct token payment.
        let invoice = sample_invoice("USDC", 5_000_000);
        let proof = sample_proof("USDC", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![transfer_log(USDC, PAYER, RECIPIENT, invoice.amount_atomic)],
            ),
            tx_json(PAYER, 0, &memo_input(&invoice.invoice_hash)),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(verifier.verify_payment(&invoice, &proof).await, "underpaid");
    }

    #[tokio::test]
    async fn rejects_insufficient_confirmations() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
            TX_BLOCK,
        ))
        .await;
        let mut config = default_config(&mock.url);
        config.min_confirmations = 2;
        let verifier = EvmJsonRpcVerifier::new(config).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "confirmations",
        );
    }

    #[tokio::test]
    async fn legacy_mode_accepts_unbound_eth_when_binding_disabled() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(RECIPIENT, invoice.amount_atomic, "0x"),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let mut config = default_config(&mock.url);
        config.require_invoice_binding = false;
        let verifier = EvmJsonRpcVerifier::new(config).unwrap();
        verifier.verify_payment(&invoice, &proof).await.unwrap();
    }

    #[test]
    fn config_defaults_match_security_baseline() {
        let config = EvmVerifierConfig::default();
        assert_eq!(config.min_confirmations, 1);
        assert_eq!(config.max_clock_skew_seconds, 120);
        assert!(config.require_invoice_binding);
        assert!(config.router_contract.is_none());
        assert_eq!(config.timeout_secs, 10);
        assert!(!config.allow_private_rpc);
    }

    #[test]
    fn rejects_non_http_rpc_urls() {
        for url in ["ftp://example.com", "file:///tmp/rpc.sock", "not a url"] {
            let config = EvmVerifierConfig {
                rpc_url: url.to_owned(),
                ..EvmVerifierConfig::default()
            };
            assert!(
                EvmJsonRpcVerifier::new(config).is_err(),
                "expected RPC URL '{url}' to be rejected"
            );
        }
        let config = EvmVerifierConfig {
            rpc_url: "https://rpc.example.com".to_owned(),
            ..EvmVerifierConfig::default()
        };
        assert!(EvmJsonRpcVerifier::new(config).is_ok());
    }

    #[test]
    fn rejects_private_and_metadata_rpc_urls_by_default() {
        for url in [
            "http://127.0.0.1:8545",
            "http://192.168.1.10:8545",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]:8545",
        ] {
            let config = EvmVerifierConfig {
                rpc_url: url.to_owned(),
                ..EvmVerifierConfig::default()
            };
            assert!(
                EvmJsonRpcVerifier::new(config).is_err(),
                "expected private/metadata RPC URL '{url}' to be rejected by default"
            );
        }

        let config = EvmVerifierConfig {
            rpc_url: "http://127.0.0.1:8545".to_owned(),
            allow_private_rpc: true,
            ..EvmVerifierConfig::default()
        };
        assert!(EvmJsonRpcVerifier::new(config).is_ok());
    }

    #[test]
    fn rejects_metadata_rpc_urls_even_when_private_rpc_is_allowed() {
        for url in [
            "http://169.254.169.254/latest/meta-data",
            "http://169.254.170.2/v2/credentials",
            "http://[fd00:ec2::254]:8545",
            "http://[fe80::1]:8545",
            "http://[::ffff:169.254.169.254]:8545",
            "http://100.100.100.200/latest/meta-data",
            "http://user:pass@127.0.0.1:8545",
            "http://127.0.0.1:8545/\u{7f}",
        ] {
            let config = EvmVerifierConfig {
                rpc_url: url.to_owned(),
                allow_private_rpc: true,
                ..EvmVerifierConfig::default()
            };
            assert!(
                EvmJsonRpcVerifier::new(config).is_err(),
                "expected '{url}' to be rejected even with allow_private_rpc"
            );
        }
    }

    fn responses_for(receipt: Value, tx: Value, block: Value) -> HashMap<String, Value> {
        sample_responses(CHAIN_ID, receipt, tx, block, LATEST_BLOCK)
    }

    #[tokio::test]
    async fn rejects_receipt_without_block_hash() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mut receipt = receipt_json("0x1", TX_BLOCK, vec![]);
        receipt
            .as_object_mut()
            .expect("receipt object")
            .remove("blockHash");
        let mock = spawn_mock(responses_for(
            receipt,
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(verifier.verify_payment(&invoice, &proof).await, "blockHash");
    }

    #[tokio::test]
    async fn rejects_block_hash_reorg_split_view() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mut responses = responses_for(
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
        );
        responses.insert(
            "eth_getBlockByHash".to_owned(),
            json!({
                "hash": OTHER_BLOCK_HASH,
                "timestamp": format!("0x{:x}", ISSUED_AT + 30),
            }),
        );
        let mock = spawn_mock(responses).await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "reorg split view rejected",
        );
    }

    #[tokio::test]
    async fn rejects_tx_block_hash_reorg_split_view() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mut tx = tx_json(
            RECIPIENT,
            invoice.amount_atomic,
            &memo_input(&invoice.invoice_hash),
        );
        tx["blockHash"] = json!(OTHER_BLOCK_HASH);
        let mock = spawn_mock(responses_for(
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx,
            block_json(ISSUED_AT + 30),
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "reorg split view rejected",
        );
    }

    #[tokio::test]
    async fn rejects_tx_block_number_reorg_split_view() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mut tx = tx_json(
            RECIPIENT,
            invoice.amount_atomic,
            &memo_input(&invoice.invoice_hash),
        );
        tx["blockNumber"] = json!("0x1");
        let mock = spawn_mock(responses_for(
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx,
            block_json(ISSUED_AT + 30),
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "reorg split view rejected",
        );
    }

    #[tokio::test]
    async fn rejects_paid_event_with_extra_topics() {
        let invoice = sample_invoice("ETH", 42_000_000_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mut log = paid_log(
            ROUTER,
            &invoice.invoice_hash,
            ZERO_ADDRESS,
            RECIPIENT,
            invoice.amount_atomic,
        );
        log["topics"]
            .as_array_mut()
            .expect("topics array")
            .push(json!(format!("0x{}", pad_amount(1))));
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![log]),
            tx_json(ROUTER, 0, "0x"),
            block_json(ISSUED_AT + 5),
            LATEST_BLOCK,
        ))
        .await;
        let mut config = default_config(&mock.url);
        config.router_contract = Some(ROUTER.to_owned());
        let verifier = EvmJsonRpcVerifier::new(config).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "exactly 2 topics",
        );
    }

    #[tokio::test]
    async fn rejects_paid_event_with_non_canonical_data_length() {
        let invoice = sample_invoice("ETH", 42_000_000_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mut log = paid_log(
            ROUTER,
            &invoice.invoice_hash,
            ZERO_ADDRESS,
            RECIPIENT,
            invoice.amount_atomic,
        );
        log["data"] = json!(format!(
            "0x{}{}{}{}",
            pad_word(ZERO_ADDRESS),
            pad_word(RECIPIENT),
            pad_amount(invoice.amount_atomic),
            pad_amount(0)
        ));
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![log]),
            tx_json(ROUTER, 0, "0x"),
            block_json(ISSUED_AT + 5),
            LATEST_BLOCK,
        ))
        .await;
        let mut config = default_config(&mock.url);
        config.router_contract = Some(ROUTER.to_owned());
        let verifier = EvmJsonRpcVerifier::new(config).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "192 hex digits",
        );
    }

    #[tokio::test]
    async fn rejects_erc20_transfer_with_non_canonical_data_length() {
        let invoice = sample_invoice("USDC", 2_500_000);
        let proof = sample_proof("USDC", invoice.amount_atomic);
        let mut log = transfer_log(USDC, PAYER, RECIPIENT, invoice.amount_atomic);
        log["data"] = json!("0x1");
        let calldata = format!(
            "0xa9059cbb{}{}{}",
            pad_word(RECIPIENT),
            pad_amount(invoice.amount_atomic),
            normalize_hex(&invoice.invoice_hash)
        );
        let mock = spawn_mock(responses_for(
            receipt_json("0x1", TX_BLOCK, vec![log]),
            tx_json(USDC, 0, &calldata),
            block_json(ISSUED_AT + 30),
        ))
        .await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "64 hex digits",
        );
    }

    #[tokio::test]
    async fn rejects_router_paid_event_with_wrong_asset_for_erc20_invoice() {
        let invoice = sample_invoice("USDC", 2_500_000);
        let proof = sample_proof("USDC", invoice.amount_atomic);
        let calldata = format!(
            "0xa9059cbb{}{}{}",
            pad_word(RECIPIENT),
            pad_amount(invoice.amount_atomic),
            normalize_hex(&invoice.invoice_hash)
        );
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![
                    paid_log(
                        ROUTER,
                        &invoice.invoice_hash,
                        ZERO_ADDRESS,
                        RECIPIENT,
                        invoice.amount_atomic,
                    ),
                    transfer_log(USDC, ROUTER, RECIPIENT, invoice.amount_atomic),
                ],
            ),
            tx_json(USDC, 0, &calldata),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let mut config = default_config(&mock.url);
        config.router_contract = Some(ROUTER.to_owned());
        let verifier = EvmJsonRpcVerifier::new(config).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "does not match invoice token contract",
        );
    }

    #[tokio::test]
    async fn rejects_router_paid_event_underpayment_even_when_erc20_log_covers_invoice() {
        let invoice = sample_invoice("USDC", 2_500_000);
        let proof = sample_proof("USDC", invoice.amount_atomic);
        let calldata = format!(
            "0xa9059cbb{}{}{}",
            pad_word(RECIPIENT),
            pad_amount(invoice.amount_atomic),
            normalize_hex(&invoice.invoice_hash)
        );
        let mock = spawn_mock(sample_responses(
            CHAIN_ID,
            receipt_json(
                "0x1",
                TX_BLOCK,
                vec![
                    paid_log(
                        ROUTER,
                        &invoice.invoice_hash,
                        USDC,
                        RECIPIENT,
                        invoice.amount_atomic - 1,
                    ),
                    transfer_log(USDC, ROUTER, RECIPIENT, invoice.amount_atomic),
                ],
            ),
            tx_json(USDC, 0, &calldata),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        ))
        .await;
        let mut config = default_config(&mock.url);
        config.router_contract = Some(ROUTER.to_owned());
        let verifier = EvmJsonRpcVerifier::new(config).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "Payment-router Paid event underpaid",
        );
    }

    #[tokio::test]
    async fn rejects_oversized_rpc_responses() {
        let invoice = sample_invoice("ETH", 1_000_000);
        let proof = sample_proof("ETH", invoice.amount_atomic);
        let mut responses = sample_responses(
            CHAIN_ID,
            receipt_json("0x1", TX_BLOCK, vec![]),
            tx_json(
                RECIPIENT,
                invoice.amount_atomic,
                &memo_input(&invoice.invoice_hash),
            ),
            block_json(ISSUED_AT + 30),
            LATEST_BLOCK,
        );
        responses.insert(
            "eth_chainId".to_owned(),
            Value::String("a".repeat(MAX_RPC_RESPONSE_BYTES + 1)),
        );
        let mock = spawn_mock(responses).await;
        let verifier = EvmJsonRpcVerifier::new(default_config(&mock.url)).unwrap();
        assert_rejected(
            verifier.verify_payment(&invoice, &proof).await,
            "response body failed",
        );
    }
}
