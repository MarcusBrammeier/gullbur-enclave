//! `EvmPlugin` type and `WalletPlugin` implementation.
//!
//! Construction/proxy plumbing, the network table, EIP-1559 fee helpers, and
//! the trait methods wiring EVM chains into the vault's plugin host. The RLP
//! codec lives in [`crate::rlp`], ABI/EIP-55 helpers in [`crate::abi`], and the
//! JSON-RPC client in [`crate::rpc`].

use async_trait::async_trait;
use k256::elliptic_curve::sec1::ToSec1Point;
use std::sync::LazyLock;
use wallet_plugin::{
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TokenMetadata,
    TxRecord, TxRequest, TxStatus, WalletPlugin,
};

use crate::abi::{
    SELECTOR_BALANCE_OF, SELECTOR_DECIMALS, SELECTOR_NAME, SELECTOR_SYMBOL, SELECTOR_TRANSFER,
    abi_decode_string, abi_decode_uint256, abi_encode_address, abi_encode_uint256, abi_pad_address,
    parse_evm_address,
};
use crate::rlp::{
    rlp_bytes_to_u64, rlp_decode_item, rlp_encode_bytes, rlp_encode_list, rlp_u128,
    strip_leading_zeros,
};
pub use crate::rpc::rpc_endpoint;
use crate::rpc::{hex_str_to_u128, network_chain_id, parse_hex_or_number};

pub struct EvmPlugin {
    /// Optional SOCKS5 proxy URL (normalised to `socks5h://…`) applied to every
    /// outbound HTTP request. Interior-mutable so the vault's Tor toggle can
    /// reconfigure a registered plugin in place.
    pub(crate) socks5_proxy: std::sync::RwLock<Option<String>>,
    /// Cached `eth_chainId` per `(network, endpoint)` so the cross-chain guard
    /// costs one RPC call per client lifetime instead of one per request.
    pub(crate) chain_id_cache: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

impl EvmPlugin {
    pub fn new() -> Self {
        Self {
            socks5_proxy: std::sync::RwLock::new(None),
            chain_id_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn with_tor(socks_port: u16) -> Self {
        Self::with_proxy(Some(format!("socks5h://127.0.0.1:{socks_port}")))
    }

    pub fn with_proxy(socks5_proxy: Option<String>) -> Self {
        Self {
            socks5_proxy: std::sync::RwLock::new(
                socks5_proxy
                    .as_deref()
                    .and_then(wallet_plugin::normalize_socks5_proxy),
            ),
            chain_id_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn new_with_proxy(socks5_proxy: Option<String>) -> Self {
        Self::with_proxy(socks5_proxy)
    }
}

impl Default for EvmPlugin {
    fn default() -> Self {
        Self::new()
    }
}
static EVM_NETWORKS: LazyLock<[NetworkSpec; 8]> = LazyLock::new(|| {
    [
        NetworkSpec {
            id: String::from("ethereum"),
            name: String::from("Ethereum"),
            symbol: String::from("ETH"),
            decimals: 18,
            is_testnet: false,
        },
        NetworkSpec {
            id: String::from("arbitrum"),
            name: String::from("Arbitrum One"),
            symbol: String::from("ETH"),
            decimals: 18,
            is_testnet: false,
        },
        NetworkSpec {
            id: String::from("optimism"),
            name: String::from("OP Mainnet"),
            symbol: String::from("ETH"),
            decimals: 18,
            is_testnet: false,
        },
        NetworkSpec {
            id: String::from("base"),
            name: String::from("Base"),
            symbol: String::from("ETH"),
            decimals: 18,
            is_testnet: false,
        },
        NetworkSpec {
            id: String::from("polygon"),
            name: String::from("Polygon"),
            symbol: String::from("POL"),
            decimals: 18,
            is_testnet: false,
        },
        NetworkSpec {
            id: String::from("bnb"),
            name: String::from("BNB Chain"),
            symbol: String::from("BNB"),
            decimals: 18,
            is_testnet: false,
        },
        NetworkSpec {
            id: String::from("sepolia"),
            name: String::from("Sepolia"),
            symbol: String::from("ETH"),
            decimals: 18,
            is_testnet: true,
        },
        NetworkSpec {
            id: String::from("base-sepolia"),
            name: String::from("Base Sepolia"),
            symbol: String::from("ETH"),
            decimals: 18,
            is_testnet: true,
        },
    ]
});

/// Map a signer refusal into the plugin error space.
fn signer_error(e: crypto_core::signer_handle::SignerError) -> PluginError {
    PluginError::Internal(format!("signer: {e}"))
}

/// Minimum priority fee to keep a transaction viable on congested chains.
pub(crate) const MIN_PRIORITY_FEE_WEI: u128 = 1_500_000_000; // 1.5 Gwei

/// Upper bound for a computed `maxFeePerGas` (10,000 Gwei) so a runaway RPC
/// base fee cannot produce an unbounded fee cap.
pub(crate) const MAX_FEE_PER_GAS_WEI: u128 = 10_000_000_000_000;

/// `max_fee = 2 * base_fee + priority`, bounded and at least the priority fee.
pub(crate) fn eip1559_max_fee(base_fee: u128, priority: u128) -> u128 {
    base_fee
        .saturating_mul(2)
        .saturating_add(priority)
        .min(MAX_FEE_PER_GAS_WEI)
        .max(priority.min(MAX_FEE_PER_GAS_WEI))
}

/// Format wei as an exact decimal string (no f64 rounding).
pub(crate) fn format_wei(wei: u128) -> String {
    const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;
    let whole = wei / WEI_PER_ETH;
    let frac = wei % WEI_PER_ETH;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_str = format!("{frac:018}");
    format!("{whole}.{}", frac_str.trim_end_matches('0'))
}

/// gwei (as the `fee_rate` / estimate strings are denominated) → wei.
pub(crate) fn gwei_to_wei(gwei: f64) -> Result<u128, PluginError> {
    if !gwei.is_finite() || gwei <= 0.0 {
        return Err(PluginError::Internal("invalid gas price".into()));
    }
    Ok((gwei * 1_000_000_000.0).round() as u128)
}

/// Build an unsigned EIP-1559 (type-2) transaction: `0x02 ‖ rlp([chain_id, nonce,
/// max_priority_fee, max_fee, gas_limit, to, value, data, access_list])`.
/// This is exactly the shape `sign_transaction_with` parses and signs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_eip1559_unsigned(
    chain_id: u64,
    nonce: u128,
    max_priority_fee: u128,
    max_fee: u128,
    gas_limit: u128,
    to: &[u8; 20],
    value: u128,
    data: &[u8],
) -> Vec<u8> {
    let fields = vec![
        rlp_u128(chain_id as u128),
        rlp_u128(nonce),
        rlp_u128(max_priority_fee),
        rlp_u128(max_fee),
        rlp_u128(gas_limit),
        rlp_encode_bytes(to),
        rlp_u128(value),
        rlp_encode_bytes(data),
        rlp_encode_list(&[]),
    ];
    let mut tx = vec![0x02u8];
    tx.extend_from_slice(&rlp_encode_list(&fields));
    tx
}

/// Parse `eth_feeHistory` into `(buffered_base_fee, slow_prio, medium_prio,
/// fast_prio)` in wei. Priorities are the median of the 10th/50th/90th
/// percentiles across the sampled blocks, with a 1.25x inclusion multiplier.
pub(crate) fn eip1559_fee_components(
    history: &serde_json::Value,
) -> Result<(u128, u128, u128, u128), PluginError> {
    // baseFeePerGas: array of N+1 hex base fees (per block + next predicted).
    // reward: array of N arrays, one per block, each with a hex fee per requested
    // percentile.
    let base_fees = history
        .get("baseFeePerGas")
        .and_then(|v| v.as_array())
        .ok_or_else(|| PluginError::NetworkError("feeHistory missing baseFeePerGas".into()))?;
    let rewards = history
        .get("reward")
        .and_then(|v| v.as_array())
        .ok_or_else(|| PluginError::NetworkError("feeHistory missing reward".into()))?;

    if base_fees.is_empty() || rewards.is_empty() {
        return Err(PluginError::NetworkError(
            "feeHistory returned empty arrays".into(),
        ));
    }

    // Use the LAST base fee as the current base, with a 1.15x safety buffer so
    // the tx survives a few blocks of base-fee growth (EIP-1559 burns the
    // rounded-down excess).
    let latest_base = parse_hex_or_number(&base_fees[base_fees.len() - 1]).ok_or_else(|| {
        PluginError::NetworkError("cannot parse latest base fee from feeHistory".into())
    })?;
    let buffered_base = latest_base.saturating_mul(115) / 100;

    // Collect priority fees per percentile across the sampled blocks.
    let mut diff_p0: Vec<u128> = Vec::new();
    let mut diff_p50: Vec<u128> = Vec::new();
    let mut diff_p90: Vec<u128> = Vec::new();
    for block_rewards in rewards {
        if let serde_json::Value::Array(percentiles) = block_rewards {
            if let Some(p0) = percentiles.first().and_then(parse_hex_or_number) {
                diff_p0.push(p0);
            }
            if let Some(p50) = percentiles.get(1).and_then(parse_hex_or_number) {
                diff_p50.push(p50);
            }
            if let Some(p90) = percentiles.get(2).and_then(parse_hex_or_number) {
                diff_p90.push(p90);
            }
        }
    }

    fn median_scaled(mut v: Vec<u128>) -> u128 {
        if v.is_empty() {
            return MIN_PRIORITY_FEE_WEI;
        }
        v.sort_unstable();
        let mid = v.len() / 2;
        let m = if v.len().is_multiple_of(2) {
            (v[mid - 1] + v[mid]) / 2
        } else {
            v[mid]
        };
        // Include a small multiplier so inclusion is reliable.
        m.saturating_mul(125) / 100
    }

    let prio_slow = median_scaled(diff_p0);
    let prio_medium = median_scaled(diff_p50);
    let prio_fast = median_scaled(diff_p90);
    Ok((buffered_base, prio_slow, prio_medium, prio_fast))
}

/// `eth_feeHistory` result. Each tier = max(latest_base_fee * 1.15 + priority,
/// priority itself), with priority taken from the 10th / 50th / 90th
/// percentiles respectively, clamped to a minimum.
pub(crate) fn eip1559_fee_tiers(
    history: &serde_json::Value,
) -> Result<(String, String, String), PluginError> {
    let (buffered_base, prio_slow, prio_medium, prio_fast) = eip1559_fee_components(history)?;

    // max_fee = buffered_base + priority (a tier's total cap the user is willing
    // to pay per gas unit).
    let tiers_wei = [
        buffered_base.saturating_add(prio_slow),
        buffered_base.saturating_add(prio_medium),
        buffered_base.saturating_add(prio_fast),
    ];

    let mut gwei = [String::new(), String::new(), String::new()];
    for (i, wei) in tiers_wei.iter().enumerate() {
        let g = *wei as f64 / 1_000_000_000.0;
        gwei[i] = format!("{:.9}", g)
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string();
    }

    Ok((gwei[2].clone(), gwei[1].clone(), gwei[0].clone()))
}
// ── WalletPlugin Implementation ─────────────────────────────────────────────

#[async_trait]
impl WalletPlugin for EvmPlugin {
    fn id(&self) -> &'static str {
        "evm"
    }
    fn name(&self) -> &'static str {
        "EVM (Ethereum + L2s)"
    }

    fn supported_networks(&self) -> &[NetworkSpec] {
        &*EVM_NETWORKS
    }

    fn set_socks5_proxy(&self, proxy: Option<String>) {
        let normalized = proxy
            .as_deref()
            .and_then(wallet_plugin::normalize_socks5_proxy);
        match self.socks5_proxy.write() {
            Ok(mut guard) => *guard = normalized,
            Err(poisoned) => *poisoned.into_inner() = normalized,
        }
    }

    fn socks5_proxy(&self) -> Option<String> {
        self.proxy_url()
    }

    fn plugin_metadata(&self) -> PluginMetadata {
        PluginMetadata {
            description: "Ethereum Virtual Machine — EIP-1559 (type-2) tx signing, balance via eth_getBalance, 8 networks",
            author: "Gullbúr Enclave",
            homepage: "https://github.com/MarcusBrammeier/gullbur-enclave",
            repository: "https://github.com/MarcusBrammeier/gullbur-enclave",
            min_wallet_version: "0.1.0",
            tags: &[
                "evm",
                "ethereum",
                "arbitrum",
                "optimism",
                "base",
                "base-sepolia",
                "polygon",
                "bnb",
                "eip1559",
            ],
        }
    }

    /// EVM builds transactions now: EIP-1559 construction with nonce/fees/gas.
    fn builds_transactions(&self) -> bool {
        true
    }

    fn signs_through_handle(&self) -> bool {
        true
    }

    async fn create_account_with(
        &self,
        signer: &dyn crypto_core::signer_handle::SignerHandle,
        index: u32,
        network: &str,
    ) -> Result<Account, PluginError> {
        let key_path = crypto_core::signer_handle::KeyPath::bip44_evm(index);
        let pubkey_bytes = signer
            .derive_public(&key_path)
            .await
            .map_err(signer_error)?;
        let public_key = k256::PublicKey::from_sec1_bytes(&pubkey_bytes).map_err(|e| {
            PluginError::Internal(format!("signer returned an invalid public key: {e}"))
        })?;
        // keccak256 over the uncompressed point (x || y, without the 0x04 prefix), last 20 bytes.
        let uncompressed = public_key.to_sec1_point(false);
        let addr = crypto_core::hash::keccak256(&uncompressed.as_bytes()[1..]);
        let address = format!("0x{}", hex::encode(&addr[12..]));
        Ok(Account {
            id: format!("{network}-{index}"),
            network: network.to_string(),
            address,
            // MUST match the derivation in KeyPath::bip44_evm:
            // m/44'/60'/0'/0/{index}. The account index lives in the LAST
            // (non-hardened) slot, NOT the hardened account slot. Reporting
            // anything else breaks cross-wallet recovery of the same seed.
            path: Some(key_path.describe()),
            label: None,
            index,
            watch_only: false,
            multisig: None,
            hardware: None,
        })
    }

    async fn sign_transaction_with(
        &self,
        tx: &[u8],
        signer: &dyn crypto_core::signer_handle::SignerHandle,
        account_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        if tx.is_empty() || tx[0] != 0x02 {
            return Err(PluginError::Internal(
                "Not a valid EIP-1559 transaction: missing 0x02 envelope byte".into(),
            ));
        }

        let (mut list, _rem) = rlp_decode_item(&tx[1..])?;
        if list.is_empty() || list[0] < 0xc0 {
            return Err(PluginError::Internal(
                "Invalid EIP-1559 RLP: not a list".into(),
            ));
        }
        // Remove the full list header: 1 byte for short lists (0xc0..=0xf7),
        // 1 + len-of-length bytes for long lists (0xf8+). Call-data-carrying
        // transactions (token transfers) always exceed the 55-byte short-list
        // limit, so stripping only one byte would leave the length byte as the
        // first field and corrupt every field that follows.
        let header_len = if list[0] <= 0xf7 {
            1
        } else {
            1 + (list[0] - 0xf7) as usize
        };
        list.drain(..header_len);

        let mut fields: Vec<Vec<u8>> = Vec::with_capacity(9);
        let mut remaining: &[u8] = &list;
        for i in 0..9 {
            let (item, rem) = rlp_decode_item(remaining).map_err(|e| {
                PluginError::Internal(format!("Failed to decode RLP field {i}: {e}"))
            })?;
            fields.push(item);
            remaining = rem;
        }

        let chain_id: u64 = rlp_bytes_to_u64(&fields[0])
            .ok_or_else(|| PluginError::Internal("Invalid chain_id in tx".into()))?;

        // Cross-check the transaction's embedded chain_id against the network
        // the wallet believes it is transacting on. Unknown networks are
        // refused too (never signal "skip the check" by leaving it unknown).
        let expected_chain = network_chain_id(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        if chain_id != expected_chain {
            return Err(PluginError::NetworkError(format!(
                "chain_id mismatch: transaction targets chain {chain_id}, but network '{network}' requires chain {expected_chain}. Refusing to sign to avoid cross-chain replay."
            )));
        }

        // Canonically re-encode the 9 unsigned fields once, and use exactly
        // these bytes for BOTH the signing hash and the signed payload. The old
        // code hashed the raw input list but re-encoded the access list,
        // silently replacing any access list longer than 55 bytes with 0xc0 —
        // the emitted signature then did not match the signed hash. Field 8 is
        // already the complete RLP list item from rlp_decode_item; preserve it
        // verbatim (validated to be a list header, guarded against underflow).
        let mut unsigned_fields: Vec<Vec<u8>> = Vec::with_capacity(9);
        for (i, f) in fields.iter().enumerate() {
            if i == 8 {
                let Some(&first) = f.first() else {
                    return Err(PluginError::Internal(
                        "Invalid EIP-1559 RLP: empty access list field".into(),
                    ));
                };
                if first < 0xc0 {
                    return Err(PluginError::Internal(format!(
                        "Invalid EIP-1559 RLP: access list field 8 is not a list (prefix 0x{first:02x})"
                    )));
                }
                // Validate it is a complete, canonical RLP list item.
                let (item, rest) = rlp_decode_item(f).map_err(|e| {
                    PluginError::Internal(format!("Failed to decode access list: {e}"))
                })?;
                if !rest.is_empty() || item != *f {
                    return Err(PluginError::Internal(
                        "Invalid EIP-1559 RLP: malformed access list encoding".into(),
                    ));
                }
                unsigned_fields.push(f.clone());
            } else {
                unsigned_fields.push(rlp_encode_bytes(f));
            }
        }

        // Build EIP-1559 signing hash: keccak256(0x02 || rlp(unsigned 9 fields)).
        let unsigned_rlp = rlp_encode_list(&unsigned_fields);
        let mut hash_input = vec![0x02u8];
        hash_input.extend_from_slice(&unsigned_rlp);
        let hash = crypto_core::hash::keccak256(&hash_input);

        // Sign through the handle: the plugin never sees the private key.
        let key_path = crypto_core::signer_handle::KeyPath::bip44_evm(account_index);
        let expected_pub = signer
            .derive_public(&key_path)
            .await
            .map_err(signer_error)?;
        let signature = signer.sign(&key_path, &hash).await.map_err(signer_error)?;
        if signature.bytes.len() != 64 {
            return Err(PluginError::Internal(format!(
                "signer returned a {}-byte signature, expected 64",
                signature.bytes.len()
            )));
        }
        let recid = k256::ecdsa::RecoveryId::from_byte(
            signature
                .recovery
                .ok_or_else(|| PluginError::Internal("signer returned no recovery id".into()))?,
        )
        .ok_or_else(|| PluginError::Internal("signer returned an invalid recovery id".into()))?;
        let sig = k256::ecdsa::Signature::from_slice(&signature.bytes).map_err(|e| {
            PluginError::Internal(format!("signer returned an invalid signature: {e}"))
        })?;
        // Enforce low-S (s <= n/2): EIP-2/EIP-1559 canonical signatures require
        // it and a high-S signature is a malleable/duplicate-tx vector.
        if sig.normalize_s() != sig {
            return Err(PluginError::Internal(
                "signer returned a high-S signature (s > n/2); refusing to emit a non-canonical signature".into(),
            ));
        }

        // F2: verify what the handle returned recovers the account's public key.
        let recovered = k256::ecdsa::VerifyingKey::recover_from_prehash(&hash, &sig, recid)
            .map_err(|e| {
                PluginError::Internal(format!(
                    "signer returned a signature that does not recover a key: {e}"
                ))
            })?;
        if recovered.to_sec1_point(true).as_bytes() != expected_pub.as_slice() {
            return Err(PluginError::Internal(
                "signer returned a signature that does not match the account key".into(),
            ));
        }

        // Strip leading zero bytes from r/s before RLP integer encoding. A raw
        // 32-byte scalar starting with 0x00 (about 1/128 of signatures, ~1.17%
        // for r or s combined) is not canonical RLP and every node rejects it.
        let r = strip_leading_zeros(&signature.bytes[..32]);
        let s = strip_leading_zeros(&signature.bytes[32..]);

        let y_parity = recid.is_y_odd();

        let mut encoded_fields: Vec<Vec<u8>> = Vec::with_capacity(12);
        encoded_fields.extend(unsigned_fields);
        if y_parity {
            encoded_fields.push(rlp_encode_bytes(&[0x01]));
        } else {
            encoded_fields.push(rlp_encode_bytes(&[]));
        }
        encoded_fields.push(rlp_encode_bytes(&r));
        encoded_fields.push(rlp_encode_bytes(&s));

        let list_rlp = rlp_encode_list(&encoded_fields);
        let mut signed_tx = vec![0x02];
        signed_tx.extend_from_slice(&list_rlp);

        Ok(signed_tx)
    }

    async fn broadcast_transaction(&self, tx: &[u8], network: &str) -> Result<String, PluginError> {
        let endpoint = rpc_endpoint(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        self.verify_chain_id(&endpoint, network).await?;

        let hex_tx = format!("0x{}", hex::encode(tx));

        let result = self
            .json_rpc_call(
                &endpoint,
                "eth_sendRawTransaction",
                serde_json::json!([hex_tx]),
            )
            .await?;

        result
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| PluginError::BroadcastFailed("JSON-RPC result is not a string".into()))
    }

    async fn get_balance(&self, account: &Account, network: &str) -> Result<Balance, PluginError> {
        let endpoint = rpc_endpoint(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        self.verify_chain_id(&endpoint, network).await?;

        let result = self
            .json_rpc_call(
                &endpoint,
                "eth_getBalance",
                serde_json::json!([account.address, "latest"]),
            )
            .await?;

        let wei = hex_str_to_u128(&result)?;
        let symbol = EVM_NETWORKS
            .iter()
            .find(|spec| spec.id == network)
            .map(|spec| spec.symbol.clone())
            .unwrap_or_else(|| "ETH".to_string());

        Ok(Balance {
            confirmed: format_wei(wei),
            unconfirmed: "0".into(),
            unit: symbol,
        })
    }

    async fn get_transaction_history(
        &self,
        account: &Account,
        network: &str,
        _limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        let endpoint = rpc_endpoint(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        self.verify_chain_id(&endpoint, network).await?;

        let result = self
            .json_rpc_call(
                &endpoint,
                "eth_getTransactionCount",
                serde_json::json!([account.address, "latest"]),
            )
            .await?;

        let count = hex_str_to_u128(&result)?;

        if count > 0 {
            Ok(vec![TxRecord {
                txid: "N/A (JSON-RPC only shows count)".into(),
                from_address: None,
                to_address: None,
                amount: "N/A".into(),
                fee: None,
                block_height: None,
                timestamp: None,
                status: TxStatus::Pending,
            }])
        } else {
            Ok(vec![])
        }
    }

    async fn build_transaction(
        &self,
        request: &TxRequest,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        let endpoint = rpc_endpoint(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let chain_id = network_chain_id(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        self.verify_chain_id(&endpoint, network).await?;

        let to = parse_evm_address(&request.to)?;
        let _from = parse_evm_address(&request.from)?;
        if request.amount == 0 {
            return Err(PluginError::Internal(
                "amount must be greater than zero".into(),
            ));
        }

        // Nonce (pending: includes our own unconfirmed outgoing txs).
        let nonce = self.rpc_nonce(&endpoint, &request.from).await?;

        // Gas limit: estimate (fall back to the 21,000 intrinsic cost only if
        // the node reports eth_estimateGas unsupported; reverts propagate).
        let gas_limit = self
            .rpc_estimate_gas(
                &endpoint,
                &request.from,
                &request.to,
                request.amount,
                &[],
                21_000,
            )
            .await?;

        // Fees in wei per gas: max_priority is the tip only, max_fee is
        // 2*base_fee + priority (bounded) — never "2x the base+tip total".
        let (max_priority_fee, max_fee) = self
            .rpc_fee_params(&endpoint, request.fee_rate, request.fee_level.as_deref())
            .await?;

        Ok(build_eip1559_unsigned(
            chain_id,
            nonce,
            max_priority_fee,
            max_fee,
            gas_limit,
            &to,
            request.amount,
            &[],
        ))
    }

    async fn token_metadata(
        &self,
        token: &str,
        network: &str,
    ) -> Result<TokenMetadata, PluginError> {
        let token_addr = token.trim();
        parse_evm_address(token_addr)?;
        let name = abi_decode_string(
            &self
                .erc20_call(network, token_addr, &SELECTOR_NAME, &[])
                .await?,
        )?;
        let symbol = abi_decode_string(
            &self
                .erc20_call(network, token_addr, &SELECTOR_SYMBOL, &[])
                .await?,
        )?;
        let decimals_raw = abi_decode_uint256(
            &self
                .erc20_call(network, token_addr, &SELECTOR_DECIMALS, &[])
                .await?,
        )?;
        let decimals = u8::try_from(decimals_raw).map_err(|_| {
            PluginError::Internal(format!("token decimals out of range: {decimals_raw}"))
        })?;
        if decimals > 36 {
            return Err(PluginError::Internal(format!(
                "token decimals {decimals} exceeds the supported maximum of 36"
            )));
        }
        Ok(TokenMetadata {
            name,
            symbol,
            decimals,
            address: token_addr.to_string(),
        })
    }

    async fn token_balance(
        &self,
        token: &str,
        owner: &str,
        network: &str,
    ) -> Result<String, PluginError> {
        let token_addr = token.trim();
        parse_evm_address(token_addr)?;
        let owner_word = abi_encode_address(owner.trim())?;
        let raw = abi_decode_uint256(
            &self
                .erc20_call(network, token_addr, &SELECTOR_BALANCE_OF, &owner_word)
                .await?,
        )?;
        Ok(raw.to_string())
    }

    async fn build_token_transfer(
        &self,
        token: &str,
        from: &str,
        to: &str,
        amount: &str,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        let token_addr = token.trim();
        let from = from.trim();
        let to = to.trim();
        let token_bytes = parse_evm_address(token_addr)?;
        parse_evm_address(from)?;
        let recipient = parse_evm_address(to)?;

        let amount_text = amount.trim();
        if amount_text.is_empty() || !amount_text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PluginError::Internal(
                "token amount must be an integer string in raw units".into(),
            ));
        }
        let amount_units: u128 = amount_text.parse().map_err(|_| {
            PluginError::Internal(format!("token amount out of range: {amount_text}"))
        })?;
        if amount_units == 0 {
            return Err(PluginError::Internal(
                "token amount must be greater than zero".into(),
            ));
        }

        let endpoint = rpc_endpoint(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let chain_id = network_chain_id(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        self.verify_chain_id(&endpoint, network).await?;

        // calldata = transfer(address,uint256)
        let mut calldata = SELECTOR_TRANSFER.to_vec();
        calldata.extend_from_slice(&abi_pad_address(&recipient));
        calldata.extend_from_slice(&abi_encode_uint256(amount_units));

        let nonce = self.rpc_nonce(&endpoint, from).await?;
        // Token transfers touch contract storage; 65k is a conservative floor
        // only when the node reports eth_estimateGas unsupported. Reverts
        // propagate.
        let gas_limit = self
            .rpc_estimate_gas(&endpoint, from, token_addr, 0, &calldata, 65_000)
            .await?;
        let (max_priority_fee, max_fee) =
            self.rpc_fee_params(&endpoint, None, Some("normal")).await?;

        Ok(build_eip1559_unsigned(
            chain_id,
            nonce,
            max_priority_fee,
            max_fee,
            gas_limit,
            &token_bytes,
            0,
            &calldata,
        ))
    }

    async fn eth_call(&self, to: &str, data: &str, network: &str) -> Result<String, PluginError> {
        let to = to.trim();
        parse_evm_address(to)?;
        let data = data.trim();
        let call_data = if data.is_empty() {
            "0x".to_string()
        } else {
            let hex_part = data
                .strip_prefix("0x")
                .ok_or_else(|| PluginError::Internal("call data must be 0x-prefixed hex".into()))?;
            if hex_part.len() % 2 != 0 {
                return Err(PluginError::Internal(
                    "call data must have an even number of hex digits".into(),
                ));
            }
            hex::decode(hex_part)
                .map_err(|e| PluginError::Internal(format!("call data is not hex: {e}")))?;
            data.to_string()
        };
        self.eth_call_raw(network, to, &call_data).await
    }

    async fn estimate_fee(&self, _tx: &[u8], network: &str) -> Result<FeeEstimate, PluginError> {
        let endpoint = rpc_endpoint(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        self.verify_chain_id(&endpoint, network).await?;

        // EIP-1559 fee estimation: maxFeePerGas = (base_fee * buffer) + priority_fee.
        // We query eth_feeHistory for the last 4 blocks, pull base fees and
        // percentile priority fees (10th/50th/90th) to produce slow/medium/fast
        // tiers instead of a single flat legacy eth_gasPrice value.
        let history = self
            .json_rpc_call(
                &endpoint,
                "eth_feeHistory",
                serde_json::json!([4u64, "latest", [10u64, 50u64, 90u64]]),
            )
            .await;

        // Graceful fallback: if eth_feeHistory is unavailable (e.g. a chain that
        // only exposes legacy RPC), fall back to legacy eth_gasPrice so the
        // wallet never loses fee estimation.
        let (fast, medium, slow) = match history {
            Ok(h) => match eip1559_fee_tiers(&h) {
                Ok(tiers) => tiers,
                Err(_) => self.legacy_gas_price(&endpoint).await?,
            },
            Err(_) => self.legacy_gas_price(&endpoint).await?,
        };

        Ok(FeeEstimate {
            fast,
            medium,
            slow,
            unit: "gwei".into(),
        })
    }

    async fn validate_address(&self, addr: &str, _network: &str) -> Result<bool, PluginError> {
        // Basic checks: 0x prefix, 42 chars total, all hex after 0x
        if !addr.starts_with("0x") || addr.len() != 42 {
            return Ok(false);
        }
        let hex_chars = &addr[2..];
        if !hex_chars.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(false);
        }

        // EIP-55 mixed-case checksum validation
        let lower = hex_chars.to_ascii_lowercase();
        let hash = crypto_core::hash::keccak256(lower.as_bytes());

        let expected: String = lower
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if c.is_ascii_digit() {
                    c
                } else {
                    let hash_byte = hash[i / 2];
                    let nybble = if i % 2 == 0 {
                        hash_byte >> 4
                    } else {
                        hash_byte & 0x0f
                    };
                    if nybble >= 8 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                }
            })
            .collect();

        // EIP-55: all-lowercase, all-uppercase, and correct mixed-case are all
        // accepted (all-lower/all-upper carry no checksum protection; only a
        // non-uniform casing must match the keccak checksum exactly).
        let upper = lower.to_ascii_uppercase();
        if addr[2..] == *lower || addr[2..] == upper || addr[2..] == expected {
            return Ok(true);
        }
        Ok(false)
    }
}
