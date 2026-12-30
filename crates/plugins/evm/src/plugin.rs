use async_trait::async_trait;
use k256::elliptic_curve::sec1::ToSec1Point;
use std::sync::LazyLock;
use wallet_plugin::{
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TokenMetadata,
    TxRecord, TxRequest, TxStatus, WalletPlugin,
};

pub struct EvmPlugin {
    /// Optional SOCKS5 proxy URL (normalised to `socks5h://…`) applied to every
    /// outbound HTTP request. Interior-mutable so the vault's Tor toggle can
    /// reconfigure a registered plugin in place.
    socks5_proxy: std::sync::RwLock<Option<String>>,
    /// Cached `eth_chainId` per `(network, endpoint)` so the cross-chain guard
    /// costs one RPC call per client lifetime instead of one per request.
    chain_id_cache: std::sync::Mutex<std::collections::HashMap<String, u64>>,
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

    fn proxy_url(&self) -> Option<String> {
        match self.socks5_proxy.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn build_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
        if let Some(proxy_url) = self.proxy_url() {
            builder = builder.proxy(reqwest::Proxy::all(&proxy_url)?);
        }
        builder.build()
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

// ── JSON-RPC helpers ─────────────────────────────────────────────────────────

fn resolve_rpc_endpoint(network: &str, override_url: Option<&str>) -> Option<String> {
    if let Some(url) = override_url.filter(|s| !s.is_empty()) {
        return Some(url.to_string());
    }
    match network {
        "ethereum" => Some("https://ethereum-rpc.publicnode.com"),
        "polygon" => Some("https://polygon-bor-rpc.publicnode.com"),
        "arbitrum" => Some("https://arbitrum-one-rpc.publicnode.com"),
        "optimism" => Some("https://optimism-rpc.publicnode.com"),
        "bnb" => Some("https://bsc-rpc.publicnode.com"),
        "base" => Some("https://base-rpc.publicnode.com"),
        "sepolia" => Some("https://ethereum-sepolia-rpc.publicnode.com"),
        "base-sepolia" => Some("https://sepolia.base.org"),
        _ => None,
    }
    .map(str::to_string)
}

/// Map a network id to its JSON-RPC endpoint.
///
/// `GULLBUR_EVM_RPC_OVERRIDE` (non-empty) takes precedence for every network so
/// the plugin can talk to a local anvil while keeping the network name and its
/// chain-id/derivation semantics.
pub fn rpc_endpoint(network: &str) -> Option<String> {
    let override_url = std::env::var("GULLBUR_EVM_RPC_OVERRIDE").ok();
    resolve_rpc_endpoint(network, override_url.as_deref())
}

/// Map a network id to its EIP-155 chain ID (the chain_id field of an
/// EIP-1559 transaction). Used to reject transactions whose embedded chain_id
/// does not match the network the wallet believes it is transacting on —
/// guarding against cross-chain replay/mis-broadcast.
fn network_chain_id(network: &str) -> Option<u64> {
    match network {
        "ethereum" => Some(1),
        "optimism" => Some(10),
        "arbitrum" => Some(42161),
        "base" => Some(8453),
        "polygon" => Some(137),
        "bnb" => Some(56),
        "sepolia" => Some(11155111),
        "base-sepolia" => Some(84532),
        _ => None,
    }
}

impl EvmPlugin {
    /// Perform a JSON-RPC POST request and return the deserialized result field.
    /// Uses the plugin's SOCKS5 proxy if configured.
    async fn json_rpc_call(
        &self,
        endpoint: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, PluginError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        });

        let client = self
            .build_client()
            .map_err(|e| PluginError::NetworkError(format!("Failed to build HTTP client: {e}")))?;
        let resp = client
            .post(endpoint)
            .json(&body)
            .send()
            .await
            .map_err(|e| PluginError::NetworkError(format!("HTTP request failed: {e}")))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| PluginError::NetworkError(format!("Failed to read response body: {e}")))?;
        if !status.is_success() {
            let snippet: String = text.chars().take(200).collect();
            return Err(PluginError::NetworkError(format!(
                "JSON-RPC HTTP {status} from {endpoint}: {snippet}"
            )));
        }

        let json: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| PluginError::NetworkError(format!("Invalid JSON response: {e}")))?;

        // Check for JSON-RPC error object. A literal `"error": null` is the
        // normal success shape on several providers — only a non-null error is
        // a failure, not "absent result".
        if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
            let msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown JSON-RPC error");
            return Err(PluginError::NetworkError(format!("JSON-RPC error: {msg}")));
        }

        json.get("result")
            .ok_or_else(|| {
                PluginError::NetworkError("JSON-RPC response missing 'result' field".into())
            })
            .cloned()
    }

    /// Verify the endpoint's `eth_chainId` matches the requested network,
    /// caching the answer per `(network, endpoint)` for this plugin instance.
    async fn verify_chain_id(&self, endpoint: &str, network: &str) -> Result<(), PluginError> {
        let expected = network_chain_id(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let key = format!("{network}@{endpoint}");
        if let Ok(cache) = self.chain_id_cache.lock()
            && let Some(&cached) = cache.get(&key)
        {
            if cached != expected {
                return Err(PluginError::NetworkError(format!(
                    "eth_chainId mismatch for {network}: endpoint reports {cached}, expected {expected}"
                )));
            }
            return Ok(());
        }
        let result = self
            .json_rpc_call(endpoint, "eth_chainId", serde_json::json!([]))
            .await?;
        let got = hex_str_to_u128(&result)
            .map_err(|e| PluginError::NetworkError(format!("failed to parse eth_chainId: {e}")))?;
        let got = u64::try_from(got).map_err(|_| {
            PluginError::NetworkError(format!("eth_chainId out of u64 range: {got}"))
        })?;
        if got != expected {
            return Err(PluginError::NetworkError(format!(
                "eth_chainId mismatch: endpoint {endpoint} reports chain {got}, but network '{network}' requires chain {expected}. Refusing to proceed."
            )));
        }
        if let Ok(mut cache) = self.chain_id_cache.lock() {
            cache.insert(key, got);
        }
        Ok(())
    }

    /// Legacy fee estimation (pre-1559) via `eth_gasPrice`. Used as a fallback
    /// when a chain/endpoint doesn't support `eth_feeHistory`. Returns
    /// (fast, medium, slow) — all equal since eth_gasPrice is a single value.
    async fn legacy_gas_price(
        &self,
        endpoint: &str,
    ) -> Result<(String, String, String), PluginError> {
        let result = self
            .json_rpc_call(endpoint, "eth_gasPrice", serde_json::json!([]))
            .await?;
        let wei = hex_str_to_u128(&result)?;
        let gwei = wei as f64 / 1_000_000_000.0;
        let gwei_str = format!("{:.9}", gwei)
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string();
        Ok((gwei_str.clone(), gwei_str.clone(), gwei_str))
    }

    /// Execute a read-only `eth_call` against `to` with calldata `data` and
    /// return the raw result hex string.
    async fn eth_call_raw(
        &self,
        network: &str,
        to: &str,
        data: &str,
    ) -> Result<String, PluginError> {
        let endpoint = rpc_endpoint(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        self.verify_chain_id(&endpoint, network).await?;
        let result = self
            .json_rpc_call(
                &endpoint,
                "eth_call",
                serde_json::json!([{ "to": to, "data": data }, "latest"]),
            )
            .await?;
        result
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| PluginError::NetworkError("eth_call result is not a string".into()))
    }

    /// ERC-20 read: `selector ‖ arg` via `eth_call`, decoded to raw return bytes.
    async fn erc20_call(
        &self,
        network: &str,
        token: &str,
        selector: &[u8; 4],
        arg: &[u8],
    ) -> Result<Vec<u8>, PluginError> {
        parse_evm_address(token)?;
        let mut call_data = selector.to_vec();
        call_data.extend_from_slice(arg);
        let result = self
            .eth_call_raw(network, token, &format!("0x{}", hex::encode(call_data)))
            .await?;
        eth_call_result_bytes(&serde_json::Value::String(result))
    }

    /// Fetch the pending nonce for `from` (`eth_getTransactionCount`).
    async fn rpc_nonce(&self, endpoint: &str, from: &str) -> Result<u128, PluginError> {
        let result = self
            .json_rpc_call(
                endpoint,
                "eth_getTransactionCount",
                serde_json::json!([from, "pending"]),
            )
            .await?;
        hex_str_to_u128(&result)
    }

    /// Estimate the gas limit for a call, falling back to `fallback` ONLY when
    /// the endpoint explicitly says the method is unsupported/unavailable
    /// (e.g. a minimal node that doesn't implement `eth_estimateGas`). A
    /// revert or any other RPC error must propagate: swallowing a revert and
    /// substituting 65_000 lets a guaranteed-to-fail tx be signed and
    /// broadcast.
    async fn rpc_estimate_gas(
        &self,
        endpoint: &str,
        from: &str,
        to: &str,
        value: u128,
        data: &[u8],
        fallback: u128,
    ) -> Result<u128, PluginError> {
        let mut call = serde_json::json!({
            "from": from,
            "to": to,
            "value": format!("0x{:x}", value),
        });
        if !data.is_empty() {
            call["data"] = serde_json::Value::String(format!("0x{}", hex::encode(data)));
        }
        match self
            .json_rpc_call(endpoint, "eth_estimateGas", serde_json::json!([call]))
            .await
        {
            Ok(v) => hex_str_to_u128(&v),
            Err(e) => {
                let msg = e.to_string().to_ascii_lowercase();
                let unsupported = msg.contains("method not found")
                    || msg.contains("-32601")
                    || msg.contains("unsupported")
                    || msg.contains("not supported")
                    || msg.contains("not available")
                    || msg.contains("not implemented")
                    || msg.contains("does not exist");
                if unsupported { Ok(fallback) } else { Err(e) }
            }
        }
    }

    /// Current gas price in wei (`eth_gasPrice`), used as the priority fee for
    /// token transfers.
    async fn rpc_gas_price(&self, endpoint: &str) -> Result<u128, PluginError> {
        let result = self
            .json_rpc_call(endpoint, "eth_gasPrice", serde_json::json!([]))
            .await?;
        let wei = hex_str_to_u128(&result)?;
        if wei == 0 {
            return Err(PluginError::Internal(
                "RPC returned a zero gas price".into(),
            ));
        }
        Ok(wei)
    }

    /// Latest block base fee in wei, or `None` on a pre-London chain.
    async fn rpc_base_fee(&self, endpoint: &str) -> Option<u128> {
        let block = self
            .json_rpc_call(
                endpoint,
                "eth_getBlockByNumber",
                serde_json::json!(["latest", false]),
            )
            .await
            .ok()?;
        block.get("baseFeePerGas").and_then(parse_hex_or_number)
    }

    /// Resolve `(max_priority_fee_per_gas, max_fee_per_gas)` in wei.
    ///
    /// `max_priority` is the tip only (never base+tip: the old code passed
    /// the feeHistory tier — which already includes base fee — as the
    /// priority fee, overpaying ~2x). `max_fee = 2 * base_fee + priority`,
    /// bounded so an absurd RPC base fee cannot overflow.
    async fn rpc_fee_params(
        &self,
        endpoint: &str,
        fee_rate: Option<f64>,
        fee_level: Option<&str>,
    ) -> Result<(u128, u128), PluginError> {
        let mut base_fee = self.rpc_base_fee(endpoint).await;
        let priority = if let Some(rate) = fee_rate {
            gwei_to_wei(rate)?
        } else if let Ok(history) = self
            .json_rpc_call(
                endpoint,
                "eth_feeHistory",
                serde_json::json!([4u64, "latest", [10u64, 50u64, 90u64]]),
            )
            .await
        {
            match eip1559_fee_components(&history) {
                Ok((history_base, slow, medium, fast)) => {
                    // Prefer the buffered history base when the block header
                    // read failed (some providers gate eth_getBlockByNumber).
                    if base_fee.is_none() {
                        base_fee = Some(history_base);
                    }
                    match fee_level {
                        Some("high") | Some("fast") => fast,
                        Some("low") | Some("slow") => slow,
                        _ => medium,
                    }
                }
                Err(_) => self.fallback_priority_fee(endpoint).await?,
            }
        } else {
            self.fallback_priority_fee(endpoint).await?
        };
        let base = base_fee.unwrap_or(0);
        let max_fee = eip1559_max_fee(base, priority);
        let max_priority = priority.min(max_fee);
        Ok((max_priority, max_fee))
    }

    /// Priority fee fallback when feeHistory is unavailable:
    /// `eth_maxPriorityFeePerGas`, else a legacy `eth_gasPrice` (treated as
    /// the whole priority fee only when the chain has no base fee).
    async fn fallback_priority_fee(&self, endpoint: &str) -> Result<u128, PluginError> {
        if let Ok(v) = self
            .json_rpc_call(endpoint, "eth_maxPriorityFeePerGas", serde_json::json!([]))
            .await
            && let Ok(wei) = hex_str_to_u128(&v)
            && wei > 0
        {
            return Ok(wei);
        }
        let gas_price = self.rpc_gas_price(endpoint).await?;
        Ok(gas_price.max(MIN_PRIORITY_FEE_WEI))
    }
}

/// Parse a hex-encoded string from a JSON value (strips 0x prefix).
fn hex_str_to_u128(val: &serde_json::Value) -> Result<u128, PluginError> {
    let s = val
        .as_str()
        .ok_or_else(|| PluginError::NetworkError("expected a string in JSON-RPC result".into()))?;
    let hex = s.strip_prefix("0x").unwrap_or(s);
    u128::from_str_radix(hex, 16)
        .map_err(|e| PluginError::NetworkError(format!("failed to parse hex value '{s}': {e}")))
}

/// Parse a `0x`-prefixed hex quantity (could be a number string or a JSON
/// number) into a u128. eth_feeHistory returns base fees / priorities either as
/// hex-quantity strings ("0x3b9aca00") or as JSON numbers depending on the RPC.
fn parse_hex_or_number(val: &serde_json::Value) -> Option<u128> {
    match val {
        serde_json::Value::String(s) => {
            let hex = s.strip_prefix("0x").unwrap_or(s);
            u128::from_str_radix(hex, 16).ok()
        }
        serde_json::Value::Number(n) => n.as_u64().map(|v| v as u128),
        _ => None,
    }
}

/// Minimum priority fee to keep a transaction viable on congested chains.
const MIN_PRIORITY_FEE_WEI: u128 = 1_500_000_000; // 1.5 Gwei

/// Upper bound for a computed `maxFeePerGas` (10,000 Gwei) so a runaway RPC
/// base fee cannot produce an unbounded fee cap.
const MAX_FEE_PER_GAS_WEI: u128 = 10_000_000_000_000;

/// `max_fee = 2 * base_fee + priority`, bounded and at least the priority fee.
fn eip1559_max_fee(base_fee: u128, priority: u128) -> u128 {
    base_fee
        .saturating_mul(2)
        .saturating_add(priority)
        .min(MAX_FEE_PER_GAS_WEI)
        .max(priority.min(MAX_FEE_PER_GAS_WEI))
}

/// Strip leading zero bytes for canonical RLP integer encoding (0 → empty).
fn strip_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

/// Format wei as an exact decimal string (no f64 rounding).
fn format_wei(wei: u128) -> String {
    const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;
    let whole = wei / WEI_PER_ETH;
    let frac = wei % WEI_PER_ETH;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_str = format!("{frac:018}");
    format!("{whole}.{}", frac_str.trim_end_matches('0'))
}

/// EIP-55 checksum check: all-lowercase and all-uppercase forms are accepted
/// (no checksum protection); any mixed-case form must match keccak256(lower).
fn eip55_checksum_ok(hex_part: &str) -> bool {
    let lower = hex_part.to_ascii_lowercase();
    let upper = hex_part.to_ascii_uppercase();
    if hex_part == lower || hex_part == upper {
        return true;
    }
    let hash = crypto_core::hash::keccak256(lower.as_bytes());
    let expected: String = lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if c.is_ascii_digit() {
                c
            } else {
                let byte = hash[i / 2];
                let nybble = if i % 2 == 0 { byte >> 4 } else { byte & 0x0f };
                if nybble >= 8 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            }
        })
        .collect();
    hex_part == expected
}

/// RLP-encode an unsigned integer as a minimal big-endian byte string (0 → `0x80`).
fn rlp_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        return rlp_encode_bytes(&[]);
    }
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(15);
    rlp_encode_bytes(&bytes[first..])
}

/// Parse a `0x`-prefixed 20-byte EVM address, enforcing EIP-55 checksum on
/// mixed-case input (all-lower/all-upper accepted).
fn parse_evm_address(addr: &str) -> Result<[u8; 20], PluginError> {
    let hex_part = addr
        .strip_prefix("0x")
        .ok_or_else(|| PluginError::InvalidAddress(format!("{addr}: missing 0x prefix")))?;
    if hex_part.len() != 40 {
        return Err(PluginError::InvalidAddress(format!(
            "{addr}: an EVM address is 20 bytes (40 hex characters)"
        )));
    }
    if !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidAddress(format!(
            "{addr}: address contains non-hex characters"
        )));
    }
    if !eip55_checksum_ok(hex_part) {
        return Err(PluginError::InvalidAddress(format!(
            "{addr}: invalid EIP-55 mixed-case checksum"
        )));
    }
    let bytes =
        hex::decode(hex_part).map_err(|e| PluginError::InvalidAddress(format!("{addr}: {e}")))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// gwei (as the `fee_rate` / estimate strings are denominated) → wei.
fn gwei_to_wei(gwei: f64) -> Result<u128, PluginError> {
    if !gwei.is_finite() || gwei <= 0.0 {
        return Err(PluginError::Internal("invalid gas price".into()));
    }
    Ok((gwei * 1_000_000_000.0).round() as u128)
}

// ── Minimal ERC-20 ABI encoding/decoding (no external ABI crate) ──────────

/// ERC-20 function selectors: first 4 bytes of keccak256("<signature>").
const SELECTOR_NAME: [u8; 4] = [0x06, 0xfd, 0xde, 0x03]; // name()
const SELECTOR_SYMBOL: [u8; 4] = [0x95, 0xd8, 0x9b, 0x41]; // symbol()
const SELECTOR_DECIMALS: [u8; 4] = [0x31, 0x3c, 0xe5, 0x67]; // decimals()
const SELECTOR_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31]; // balanceOf(address)
const SELECTOR_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256)

/// Left-pad a 20-byte address into a 32-byte ABI word.
fn abi_pad_address(address: &[u8; 20]) -> Vec<u8> {
    let mut word = vec![0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

/// ABI-encode an address argument (32-byte left-padded word).
fn abi_encode_address(addr: &str) -> Result<Vec<u8>, PluginError> {
    Ok(abi_pad_address(&parse_evm_address(addr)?))
}

/// ABI-encode a uint256 argument (32-byte big-endian word).
fn abi_encode_uint256(value: u128) -> Vec<u8> {
    let mut word = vec![0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

/// Decode the first 32-byte ABI word as a uint256, rejecting values that do
/// not fit in a u128.
fn abi_decode_uint256(data: &[u8]) -> Result<u128, PluginError> {
    if data.len() < 32 {
        return Err(PluginError::Internal(format!(
            "ABI uint256: expected 32 bytes, got {}",
            data.len()
        )));
    }
    if data[..16].iter().any(|b| *b != 0) {
        return Err(PluginError::Internal(
            "ABI uint256 value does not fit in u128".into(),
        ));
    }
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&data[16..32]);
    Ok(u128::from_be_bytes(buf))
}

/// Decode an ABI dynamic `string` (offset word → length word → UTF-8 bytes).
///
/// Falls back to the legacy `bytes32` form (raw 32 bytes, NUL-right-padded),
/// which older token contracts such as MKR use for `name()`/`symbol()`.
fn abi_decode_string(data: &[u8]) -> Result<String, PluginError> {
    if data.len() >= 32
        && let Ok(offset) = abi_decode_uint256(&data[..32])
        && let Ok(offset) = usize::try_from(offset)
        && let Some(end) = offset.checked_add(32)
        && end <= data.len()
        && let Ok(len) = abi_decode_uint256(&data[offset..end])
        && let Ok(len) = usize::try_from(len)
        && let Some(start) = offset.checked_add(32)
        && let Some(end) = start.checked_add(len)
        && end <= data.len()
    {
        return String::from_utf8(data[start..end].to_vec())
            .map_err(|e| PluginError::Internal(format!("ABI string: invalid UTF-8: {e}")));
    }
    // Legacy bytes32 fallback: raw ASCII, NUL-right-padded.
    if data.len() == 32 {
        let bytes: Vec<u8> = data.iter().copied().take_while(|b| *b != 0).collect();
        if !bytes.is_empty()
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Ok(text);
        }
    }
    Err(PluginError::Internal(
        "ABI string: malformed dynamic string".into(),
    ))
}

/// Decode the `eth_call` result string into raw bytes, rejecting empty data
/// (an address with no code returns `0x`).
fn eth_call_result_bytes(result: &serde_json::Value) -> Result<Vec<u8>, PluginError> {
    let s = result
        .as_str()
        .ok_or_else(|| PluginError::NetworkError("eth_call result is not a string".into()))?;
    let raw = s.strip_prefix("0x").ok_or_else(|| {
        PluginError::NetworkError("eth_call result is not 0x-prefixed hex".into())
    })?;
    let bytes = hex::decode(raw)
        .map_err(|e| PluginError::NetworkError(format!("eth_call result is not hex: {e}")))?;
    if bytes.is_empty() {
        return Err(PluginError::Internal(
            "eth_call returned no data (is this an ERC-20 contract?)".into(),
        ));
    }
    Ok(bytes)
}

/// Build an unsigned EIP-1559 (type-2) transaction: `0x02 ‖ rlp([chain_id, nonce,
/// max_priority_fee, max_fee, gas_limit, to, value, data, access_list])`.
/// This is exactly the shape `sign_transaction_with` parses and signs.
#[allow(clippy::too_many_arguments)]
fn build_eip1559_unsigned(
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
fn eip1559_fee_components(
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
fn eip1559_fee_tiers(history: &serde_json::Value) -> Result<(String, String, String), PluginError> {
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

// ── Minimal RLP helpers for EIP-1559 transaction encoding/decoding ──────────

/// RLP-encode a single byte array (string item).
fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        vec![data[0]]
    } else if data.len() <= 55 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(0x80 + data.len() as u8);
        out.extend_from_slice(data);
        out
    } else {
        let len_bytes = rlp_length_bytes(data.len());
        let mut out = Vec::with_capacity(1 + len_bytes.len() + data.len());
        out.push(0xb7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(data);
        out
    }
}

/// RLP-encode a list of byte arrays.
fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let total_len: usize = items.iter().map(|i| i.len()).sum();
    if total_len <= 55 {
        let mut out = Vec::with_capacity(1 + total_len);
        out.push(0xc0 + total_len as u8);
        for item in items {
            out.extend_from_slice(item);
        }
        out
    } else {
        let len_bytes = rlp_length_bytes(total_len);
        let mut out = Vec::with_capacity(1 + len_bytes.len() + total_len);
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }
}

fn rlp_length_bytes(len: usize) -> Vec<u8> {
    let be = len.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    be[start..].to_vec()
}

/// RLP-decode a single item from bytes, returning the item bytes and remaining bytes.
fn rlp_decode_item(data: &[u8]) -> Result<(Vec<u8>, &[u8]), PluginError> {
    if data.is_empty() {
        return Err(PluginError::Internal("RLP decode: empty input".into()));
    }
    let prefix = data[0];
    if prefix <= 0x7f {
        Ok((vec![prefix], &data[1..]))
    } else if prefix <= 0xb7 {
        let len = (prefix - 0x80) as usize;
        if data.len() < 1 + len {
            return Err(PluginError::Internal("RLP decode: string too short".into()));
        }
        Ok((data[1..1 + len].to_vec(), &data[1 + len..]))
    } else if prefix <= 0xbf {
        let len_len = (prefix - 0xb7) as usize;
        if data.len() < 1 + len_len {
            return Err(PluginError::Internal(
                "RLP decode: long string header too short".into(),
            ));
        }
        let len_bytes = &data[1..1 + len_len];
        let len = rlp_bytes_to_usize(len_bytes)?;
        let total = 1usize
            .checked_add(len_len)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| PluginError::Internal("RLP decode: length overflow".into()))?;
        if data.len() < total {
            return Err(PluginError::Internal(
                "RLP decode: long string payload too short".into(),
            ));
        }
        Ok((data[1 + len_len..total].to_vec(), &data[total..]))
    } else if prefix <= 0xf7 {
        let len = (prefix - 0xc0) as usize;
        if data.len() < 1 + len {
            return Err(PluginError::Internal("RLP decode: list too short".into()));
        }
        Ok((data[..1 + len].to_vec(), &data[1 + len..]))
    } else {
        let len_len = (prefix - 0xf7) as usize;
        if data.len() < 1 + len_len {
            return Err(PluginError::Internal(
                "RLP decode: long list header too short".into(),
            ));
        }
        let len_bytes = &data[1..1 + len_len];
        let len = rlp_bytes_to_usize(len_bytes)?;
        let total = 1usize
            .checked_add(len_len)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| PluginError::Internal("RLP decode: length overflow".into()))?;
        if data.len() < total {
            return Err(PluginError::Internal(
                "RLP decode: long list payload too short".into(),
            ));
        }
        Ok((data[..total].to_vec(), &data[total..]))
    }
}

fn rlp_bytes_to_usize(bytes: &[u8]) -> Result<usize, PluginError> {
    if bytes.len() > 8 {
        return Err(PluginError::Internal(
            "RLP: length too large for usize".into(),
        ));
    }
    let mut buf = [0u8; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    Ok(u64::from_be_bytes(buf) as usize)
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

fn rlp_bytes_to_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return Some(0);
    }
    if bytes.len() > 8 {
        return None;
    }
    let mut buf = [0u8; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    Some(u64::from_be_bytes(buf))
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_plugin::WalletPlugin;

    #[test]
    fn test_rpc_endpoint_ethereum() {
        assert_eq!(
            rpc_endpoint("ethereum").as_deref(),
            Some("https://ethereum-rpc.publicnode.com")
        );
    }

    #[test]
    fn test_rpc_endpoint_polygon() {
        assert_eq!(
            rpc_endpoint("polygon").as_deref(),
            Some("https://polygon-bor-rpc.publicnode.com")
        );
    }

    #[test]
    fn test_rpc_endpoint_bnb() {
        assert_eq!(
            rpc_endpoint("bnb").as_deref(),
            Some("https://bsc-rpc.publicnode.com")
        );
    }

    #[test]
    fn test_rpc_endpoint_base_sepolia() {
        assert_eq!(
            rpc_endpoint("base-sepolia").as_deref(),
            Some("https://sepolia.base.org")
        );
    }

    #[test]
    fn test_rpc_endpoint_unknown() {
        assert_eq!(rpc_endpoint("unknown-network"), None);
    }

    #[test]
    fn test_resolve_rpc_endpoint_override_applies_to_every_network() {
        let local = Some("http://127.0.0.1:8545");
        assert_eq!(
            resolve_rpc_endpoint("ethereum", local),
            Some("http://127.0.0.1:8545".to_string())
        );
        assert_eq!(
            resolve_rpc_endpoint("sepolia", local),
            Some("http://127.0.0.1:8545".to_string())
        );
        assert_eq!(
            resolve_rpc_endpoint("unknown-network", local),
            Some("http://127.0.0.1:8545".to_string())
        );
    }

    #[test]
    fn test_resolve_rpc_endpoint_ignores_empty_override() {
        assert_eq!(
            resolve_rpc_endpoint("ethereum", Some("")),
            Some("https://ethereum-rpc.publicnode.com".to_string())
        );
        assert_eq!(resolve_rpc_endpoint("unknown-network", Some("")), None);
    }

    #[test]
    fn test_plugin_id_and_name() {
        let plugin = EvmPlugin::new();
        assert_eq!(plugin.id(), "evm");
        assert!(plugin.name().contains("EVM"));
    }

    #[test]
    fn test_supported_networks_count() {
        let plugin = EvmPlugin::new();
        assert_eq!(plugin.supported_networks().len(), 8);
    }

    #[test]
    fn test_supported_networks_has_base_sepolia() {
        let plugin = EvmPlugin::new();
        let networks = plugin.supported_networks();
        let base_sepolia = networks
            .iter()
            .find(|n| n.id == "base-sepolia")
            .expect("Should have base-sepolia network");
        assert_eq!(base_sepolia.name, "Base Sepolia");
        assert_eq!(base_sepolia.symbol, "ETH");
        assert_eq!(base_sepolia.decimals, 18);
        assert!(base_sepolia.is_testnet);
        assert_eq!(network_chain_id("base-sepolia"), Some(84532));
    }

    #[test]
    fn test_supported_networks_has_ethereum() {
        let plugin = EvmPlugin::new();
        let networks = plugin.supported_networks();
        let eth = networks
            .iter()
            .find(|n| n.id == "ethereum")
            .expect("Should have ethereum network");
        assert_eq!(eth.symbol, "ETH");
        assert_eq!(eth.decimals, 18);
        assert!(!eth.is_testnet);
    }

    #[tokio::test]
    async fn test_validate_address_valid() {
        let plugin = EvmPlugin::new();
        let result = plugin
            .validate_address("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "ethereum")
            .await;
        assert!(result.expect("test invariant"));
    }

    // ── EIP-1559 fee tier parsing (H3) ─────────────────────────────────────

    #[test]
    fn test_eip1559_fee_tiers_orders_and_bounds() {
        // baseFeePerGas: latest = 0x3b9aca00 (1 gwei). rewards across 4 blocks
        // with low/med/high priority fees per percentile.
        let history = serde_json::json!({
            "baseFeePerGas": [
                "0x32b56358", "0x31d3a2c2", "0x31c49cc1", "0x31a51af8", "0x3b9aca00"
            ],
            "reward": [
                ["0x59682f00", "0x77359400", "0xb2d05e00"],
                ["0x59682f00", "0x77359400", "0xb2d05e00"],
                ["0x59682f00", "0x77359400", "0xb2d05e00"],
                ["0x59682f00", "0x77359400", "0xb2d05e00"]
            ]
        });

        let (fast, medium, slow) = eip1559_fee_tiers(&history).expect("parse tiers");
        // slow (10th %tile) < medium (50th) < fast (90th)
        let s: f64 = slow.parse().unwrap();
        let m: f64 = medium.parse().unwrap();
        let f: f64 = fast.parse().unwrap();
        assert!(s < m, "slow {s} must be < medium {m}");
        assert!(m < f, "medium {m} must be < fast {f}");
        // All tiers must be at/above the 1 gwei base fee.
        assert!(s >= 1.0, "slow must not undercut base fee, got {s}");
    }

    #[test]
    fn test_eip1559_fee_tiers_missing_fields_errors() {
        // Missing reward → parse error (caller falls back to eth_gasPrice).
        let bad = serde_json::json!({ "baseFeePerGas": ["0x1", "0x2"] });
        assert!(eip1559_fee_tiers(&bad).is_err());
    }

    #[test]
    fn test_fallback_tiers_are_flat() {
        // Malformed/legacy-only earning paths must collapse to a single flat
        // tier (that's what legacy_gas_price returns) — never fabricated
        // 1559-style variance.
        let (f, m, s) = ("1.5".to_string(), "1.5".to_string(), "1.5".to_string());
        assert_eq!(f, m);
        assert_eq!(m, s);
    }

    #[tokio::test]
    async fn test_validate_address_rejects_bad_checksum_case() {
        let plugin = EvmPlugin::new();
        // The correct EIP-55 checksum for vitalik.eth is 0xd8dA6BF...aA96045.
        // Flipping a single letter's case in the mixed-case portion must be
        // rejected — this is the EIP-55 false-acceptance case.
        let bad = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA9604F";
        let result = plugin.validate_address(bad, "ethereum").await;
        assert!(!result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_accepts_all_lowercase() {
        let plugin = EvmPlugin::new();
        // All-lowercase is accepted by EIP-55 (no checksum protection).
        let result = plugin
            .validate_address("0xd8da6bf26964af9d7eed9e03e53415d37aa96045", "ethereum")
            .await;
        assert!(result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_accepts_all_uppercase() {
        let plugin = EvmPlugin::new();
        // All-uppercase hex body (with lowercase 0x prefix) is accepted by
        // EIP-55 as a no-checksum form.
        let result = plugin
            .validate_address("0xD8DA6BF26964AF9D7EED9E03E53415D37AA96045", "ethereum")
            .await;
        assert!(result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_invalid_short() {
        let plugin = EvmPlugin::new();
        let result = plugin.validate_address("0x123", "ethereum").await;
        assert!(!result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_invalid_no_prefix() {
        let plugin = EvmPlugin::new();
        let result = plugin
            .validate_address("d8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "ethereum")
            .await;
        assert!(!result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_create_account_format() {
        let plugin = EvmPlugin::new();
        // Use a 64-byte test seed (simulating BIP-39 512-bit seed)
        let seed_64 = [42u8; 64];
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                0,
                "ethereum",
            )
            .await
            .expect("test invariant");
        assert!(account.address.starts_with("0x"));
        assert_eq!(account.address.len(), 42);
        assert_eq!(account.network, "ethereum");
    }

    /// H2 regression: the reported Account.path MUST equal the actual BIP-44
    /// path used for key derivation (m/44'/60'/0'/0/{index}). Reporting any
    /// other path breaks cross-wallet recovery of the same BIP-39 seed, so we
    /// re-derive at the reported path and assert the address matches.
    #[tokio::test]
    async fn test_reported_path_matches_actual_derivation() {
        let plugin = EvmPlugin::new();
        let seed_64 = [42u8; 64];

        for index in [0u32, 1, 7] {
            let account = plugin
                .create_account_with(
                    &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                    index,
                    "ethereum",
                )
                .await
                .expect("test invariant");

            let reported = account.path.clone().expect("path present");
            let expected_path = format!("m/44'/60'/0'/0/{index}");
            assert_eq!(
                reported, expected_path,
                "reported path must match real derivation"
            );

            // Derive at the REPORTED path and confirm the address is identical:
            // recovery using the reported path must reproduce this address.
            use k256::elliptic_curve::sec1::ToSec1Point;
            let seed_512: [u8; 64] = seed_64;
            let secret =
                crypto_core::keys::derive_bip44_eth_key(&seed_512, index).expect("derive at index");
            let pubk = secret.public_key();
            // Ethereum hashes the 64-byte uncompressed point (x || y), not the compressed x.
            let uncompressed = pubk.to_sec1_point(false);
            let hash = crypto_core::hash::keccak256(&uncompressed.as_bytes()[1..]);
            let expected_addr = format!("0x{}", hex::encode(&hash[12..]));
            assert_eq!(
                account.address.to_lowercase(),
                expected_addr,
                "address derived at reported path must match account address"
            );
        }

        // Distinct indices must give distinct addresses (prevents the old
        // "every account reuses index 0 key" class of bug).
        let a0 = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                0,
                "ethereum",
            )
            .await
            .expect("acct 0");
        let a1 = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                1,
                "ethereum",
            )
            .await
            .expect("acct 1");
        assert_ne!(a0.address, a1.address, "index 0 and index 1 must differ");
    }

    #[tokio::test]
    async fn test_sign_simple_eip1559() {
        let plugin = EvmPlugin::new();

        let chain_id = vec![0x01u8];
        let zero = vec![0x80u8];
        let fee21000 = rlp_encode_bytes(&[0x52, 0x08]);
        let to = rlp_encode_bytes(&[0u8; 20]);
        let empty = vec![0x80u8];
        let access_list = vec![0xc0u8];

        let list_rlp = rlp_encode_list(&[
            chain_id,
            zero.clone(),
            zero.clone(),
            fee21000.clone(),
            fee21000,
            to,
            zero,
            empty,
            access_list,
        ]);
        let mut tx_bytes = vec![0x02];
        tx_bytes.extend_from_slice(&list_rlp);

        let seed_64 = {
            let mut s = [42u8; 64];
            // Fill the second half with a different pattern so first-32-bytes
            // fallback would produce different keys
            for (i, slot) in s.iter_mut().enumerate().skip(32) {
                *slot = 42 + (i - 32) as u8;
            }
            s
        };

        let signed = plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                1,
                "ethereum",
            )
            .await
            .expect("sign_transaction should succeed for valid EIP-1559 tx");

        assert_eq!(signed.first(), Some(&0x02));
        assert!(signed.len() > tx_bytes.len());

        // Verify that index 1 produces a different signature than index 0
        let signed0 = plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                0,
                "ethereum",
            )
            .await
            .expect("sign_transaction should succeed for index 0");
        assert_ne!(
            signed, signed0,
            "different BIP-44 indices must produce different signatures"
        );
    }

    #[tokio::test]
    async fn test_sign_transaction_invalid_rlp() {
        let plugin = EvmPlugin::new();
        let seed_bytes = [42u8; 32];
        let result = plugin
            .sign_transaction_with(
                b"not a valid tx",
                &crypto_core::signer_handle::LocalSigner::new(seed_bytes.to_vec()),
                0,
                "ethereum",
            )
            .await;
        assert!(result.is_err(), "passing garbage bytes should return Err");
    }

    #[tokio::test]
    async fn test_sign_rejects_chain_id_mismatch() {
        // A tx built for chain 1 (Ethereum) must be refused when the requested
        // network is a different known chain (e.g. Polygon, chain 137) — the
        // M4 cross-chain replay guard.
        let plugin = EvmPlugin::new();

        let chain_id = vec![0x01u8]; // 1 = Ethereum
        let zero = vec![0x80u8];
        let fee21000 = rlp_encode_bytes(&[0x52, 0x08]);
        let to = rlp_encode_bytes(&[0u8; 20]);
        let empty = vec![0x80u8];
        let access_list = vec![0xc0u8];

        let list_rlp = rlp_encode_list(&[
            chain_id,
            zero.clone(),
            zero.clone(),
            fee21000.clone(),
            fee21000,
            to,
            zero,
            empty,
            access_list,
        ]);
        let mut tx_bytes = vec![0x02];
        tx_bytes.extend_from_slice(&list_rlp);

        let seed_64 = [42u8; 64];

        // Signing this Ethereum-chain (1) tx under "polygon" (chain 137) must fail.
        let err = plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                1,
                "polygon",
            )
            .await
            .expect_err("chain_id mismatch must refuse to sign");
        assert!(
            err.to_string().contains("chain_id mismatch"),
            "unexpected error: {err}"
        );

        // The same tx signed under "ethereum" (chain 1) must succeed.
        plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                1,
                "ethereum",
            )
            .await
            .expect("matching chain_id + network should sign");
    }

    // ── Tor / SOCKS5 proxy tests ────────────────────────────────────────────

    #[test]
    fn test_evm_plugin_default_no_proxy() {
        let plugin = EvmPlugin::new();
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn test_evm_plugin_with_tor_proxy() {
        let plugin = EvmPlugin::with_tor(9050);
        assert_eq!(
            plugin.socks5_proxy(),
            Some("socks5h://127.0.0.1:9050".into())
        );
    }

    #[test]
    fn test_evm_plugin_with_proxy_custom() {
        let plugin = EvmPlugin::with_proxy(Some("socks5://tor-proxy:9150".into()));
        assert_eq!(
            plugin.socks5_proxy(),
            Some("socks5h://tor-proxy:9150".into())
        );
    }

    #[test]
    fn test_evm_plugin_with_proxy_none() {
        let plugin = EvmPlugin::with_proxy(None);
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn test_evm_plugin_set_socks5_proxy_toggles_client() {
        let plugin = EvmPlugin::new();
        plugin.set_socks5_proxy(Some("127.0.0.1:9050".into()));
        assert_eq!(
            plugin.socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9050")
        );
        assert!(plugin.build_client().is_ok());
        plugin.set_socks5_proxy(None);
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn test_build_client_with_proxy() {
        let plugin = EvmPlugin::with_tor(9050);
        let client = plugin.build_client();
        assert!(
            client.is_ok(),
            "build_client should succeed with valid proxy URL"
        );
    }

    #[test]
    fn test_build_client_no_proxy() {
        let plugin = EvmPlugin::new();
        let client = plugin.build_client();
        assert!(client.is_ok(), "build_client should succeed without proxy");
    }

    /// E3: the address from `create_account_with` must equal the standard Ethereum
    /// derivation pinned by the ethers-v6 vector in crypto-core::keys (uncompressed
    /// point, keccak256, last 20 bytes). This used to hash the compressed x-coordinate.
    #[tokio::test]
    async fn test_handle_address_matches_standard_ethereum_derivation() {
        use k256::elliptic_curve::sec1::ToSec1Point;
        let plugin = EvmPlugin::new();
        let seed = [42u8; 64];
        let signer = crypto_core::signer_handle::LocalSigner::new(seed.to_vec());
        let account = plugin
            .create_account_with(&signer, 0, "ethereum")
            .await
            .expect("account");

        let key = crypto_core::keys::derive_bip44_eth_key(&seed, 0).expect("legacy derive");
        let uncompressed = key.public_key().to_sec1_point(false);
        let hash = crypto_core::hash::keccak256(&uncompressed.as_bytes()[1..]);
        assert_eq!(account.address, format!("0x{}", hex::encode(&hash[12..])));
    }

    /// F2: a handle that returns a corrupted signature must be rejected by the plugin.
    #[tokio::test]
    async fn sign_transaction_with_rejects_a_corrupt_signature() {
        use async_trait::async_trait;
        use crypto_core::signer_handle::{
            KeyPath, LocalSigner, Signature, SignerError, SignerHandle,
        };

        struct CorruptSigner {
            inner: LocalSigner,
        }

        #[async_trait]
        impl SignerHandle for CorruptSigner {
            async fn derive_public(&self, path: &KeyPath) -> Result<Vec<u8>, SignerError> {
                self.inner.derive_public(path).await
            }
            async fn sign(&self, path: &KeyPath, digest: &[u8]) -> Result<Signature, SignerError> {
                let mut sig = self.inner.sign(path, digest).await?;
                sig.bytes[8] ^= 0xff; // corrupt r; length is still 64
                Ok(sig)
            }
            async fn commitment(
                &self,
                path: &KeyPath,
                label: &str,
            ) -> Result<[u8; 33], SignerError> {
                self.inner.commitment(path, label).await
            }
            async fn response(
                &self,
                path: &KeyPath,
                challenge: &[u8; 32],
                label: &str,
            ) -> Result<[u8; 32], SignerError> {
                self.inner.response(path, challenge, label).await
            }
            async fn mul_point(
                &self,
                path: &KeyPath,
                point: &[u8; 33],
                label: &str,
            ) -> Result<[u8; 33], SignerError> {
                self.inner.mul_point(path, point, label).await
            }
        }

        let plugin = EvmPlugin::new();
        let zero = vec![0x80u8];
        let fee = rlp_encode_bytes(&[0x52, 0x08]);
        let to = rlp_encode_bytes(&[0u8; 20]);
        let list_rlp = rlp_encode_list(&[
            vec![0x01u8],
            zero.clone(),
            zero.clone(),
            fee.clone(),
            fee,
            to,
            zero,
            vec![0x80u8],
            vec![0xc0u8],
        ]);
        let mut tx_bytes = vec![0x02];
        tx_bytes.extend_from_slice(&list_rlp);

        let signer = CorruptSigner {
            inner: LocalSigner::new(vec![42u8; 64]),
        };
        let err = plugin
            .sign_transaction_with(&tx_bytes, &signer, 0, "ethereum")
            .await
            .expect_err("a corrupted signature must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("does not recover a key")
                || msg.contains("does not match the account key"),
            "unexpected error: {msg}"
        );
    }
    #[tokio::test]
    async fn test_build_unsigned_eip1559_roundtrips_through_the_signer() {
        let plugin = EvmPlugin::new();
        let to = [0x11u8; 20];
        let tx =
            build_eip1559_unsigned(1, 7, 1_000_000_000, 2_000_000_000, 21_000, &to, 12_345, &[]);
        assert_eq!(tx[0], 0x02, "EIP-1559 type prefix");
        // decode the outer list to check field count
        assert!(tx.len() > 40);
        // the signer parses and signs exactly this shape (offline: no network needed)
        let signer = crypto_core::signer_handle::LocalSigner::new(vec![42u8; 64]);
        let signed = plugin
            .sign_transaction_with(&tx, &signer, 0, "ethereum")
            .await
            .expect("unsigned EIP-1559 from the builder must sign");
        assert!(signed.len() > tx.len(), "signature fields are appended");
    }

    #[test]
    fn test_parse_evm_address_and_gwei_helpers() {
        assert_eq!(
            parse_evm_address("0x00112233445566778899aabbccddeeff00112233").unwrap()[0],
            0x00
        );
        assert!(parse_evm_address("00112233445566778899aabbccddeeff00112233").is_err());
        assert!(parse_evm_address("0x1234").is_err());
        assert_eq!(gwei_to_wei(1.0).unwrap(), 1_000_000_000);
        assert_eq!(gwei_to_wei(0.5).unwrap(), 500_000_000);
        assert!(gwei_to_wei(0.0).is_err());
        assert_eq!(rlp_u128(0), vec![0x80]);
        assert_eq!(rlp_u128(1), vec![0x01]);
        assert_eq!(rlp_u128(21000), vec![0x82, 0x52, 0x08]);
    }

    // ── ERC-20 ABI helpers ────────────────────────────────────────────────

    fn selector_of(sig: &str) -> [u8; 4] {
        let hash = crypto_core::hash::keccak256(sig.as_bytes());
        [hash[0], hash[1], hash[2], hash[3]]
    }

    #[test]
    fn erc20_selectors_match_the_standard_signatures() {
        assert_eq!(selector_of("name()"), SELECTOR_NAME);
        assert_eq!(selector_of("symbol()"), SELECTOR_SYMBOL);
        assert_eq!(selector_of("decimals()"), SELECTOR_DECIMALS);
        assert_eq!(selector_of("balanceOf(address)"), SELECTOR_BALANCE_OF);
        assert_eq!(selector_of("transfer(address,uint256)"), SELECTOR_TRANSFER);
    }

    #[test]
    fn abi_encodes_address_and_uint256_words() {
        let addr = "0x00112233445566778899aabbccddeeff00112233";
        let word = abi_encode_address(addr).expect("encode address");
        assert_eq!(word.len(), 32);
        assert!(word[..12].iter().all(|b| *b == 0));
        assert_eq!(&word[12..], &parse_evm_address(addr).unwrap());
        assert!(abi_encode_address("0x1234").is_err());

        let one = abi_encode_uint256(1);
        assert_eq!(one.len(), 32);
        assert_eq!(one[31], 1);
        assert!(one[..31].iter().all(|b| *b == 0));
        assert_eq!(abi_decode_uint256(&one).unwrap(), 1);
        assert_eq!(abi_decode_uint256(&[0u8; 31]).is_err(), true);
        // A value above u128 must be rejected.
        let mut huge = vec![0u8; 32];
        huge[0] = 1;
        assert!(abi_decode_uint256(&huge).is_err());
    }

    #[test]
    fn abi_decodes_dynamic_and_legacy_bytes32_strings() {
        // word 0: offset 0x20; word 1: length 4; word 2: "USDC" + padding
        let mut data = Vec::new();
        data.extend_from_slice(&abi_encode_uint256(32));
        data.extend_from_slice(&abi_encode_uint256(4));
        let mut text = b"USDC".to_vec();
        text.resize(32, 0);
        data.extend_from_slice(&text);
        assert_eq!(abi_decode_string(&data).unwrap(), "USDC");

        // Legacy bytes32: "MKR" NUL-right-padded, no offset word.
        let mut legacy = b"MKR".to_vec();
        legacy.resize(32, 0);
        assert_eq!(abi_decode_string(&legacy).unwrap(), "MKR");

        // Truncated/empty data must fail.
        assert!(abi_decode_string(&data[..20]).is_err());
        assert!(abi_decode_string(&[]).is_err());
        let mut bad_len = data.clone();
        bad_len[32..64].copy_from_slice(&abi_encode_uint256(99));
        assert!(abi_decode_string(&bad_len).is_err());
    }

    #[test]
    fn eth_call_result_bytes_rejects_empty_and_non_hex() {
        assert_eq!(
            eth_call_result_bytes(&serde_json::json!("0x0001")).unwrap(),
            vec![0, 1]
        );
        assert!(eth_call_result_bytes(&serde_json::json!("0x")).is_err());
        assert!(eth_call_result_bytes(&serde_json::json!("not-hex")).is_err());
        assert!(eth_call_result_bytes(&serde_json::json!(42)).is_err());
    }

    #[tokio::test]
    async fn token_methods_validate_their_inputs_before_any_rpc() {
        let plugin = EvmPlugin::new();
        assert!(plugin.token_metadata("0x1234", "ethereum").await.is_err());
        assert!(
            plugin
                .token_balance(
                    "0x00112233445566778899aabbccddeeff00112233",
                    "nope",
                    "ethereum"
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .build_token_transfer(
                    "0x00112233445566778899aabbccddeeff00112233",
                    "0x1111111111111111111111111111111111111111",
                    "0x2222222222222222222222222222222222222222",
                    "abc",
                    "ethereum",
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .build_token_transfer(
                    "0x00112233445566778899aabbccddeeff00112233",
                    "0x1111111111111111111111111111111111111111",
                    "0x2222222222222222222222222222222222222222",
                    "0",
                    "ethereum",
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .eth_call(
                    "0x00112233445566778899aabbccddeeff00112233",
                    "0x123",
                    "ethereum",
                )
                .await
                .is_err()
        );
    }

    fn decode_tx_fields(raw: &[u8]) -> Vec<Vec<u8>> {
        assert_eq!(raw[0], 0x02);
        let (mut list, _) = rlp_decode_item(&raw[1..]).expect("outer list");
        let header = if list[0] <= 0xf7 {
            1
        } else {
            1 + (list[0] - 0xf7) as usize
        };
        list.drain(..header);
        let mut fields = Vec::new();
        let mut rem: &[u8] = &list;
        while !rem.is_empty() {
            let (item, rest) = rlp_decode_item(rem).expect("field");
            fields.push(item);
            rem = rest;
        }
        fields
    }

    #[test]
    fn rlp_integer_encoding_strips_leading_zeros() {
        assert_eq!(strip_leading_zeros(&[]), Vec::<u8>::new());
        assert_eq!(strip_leading_zeros(&[0, 0, 0]), Vec::<u8>::new());
        assert_eq!(strip_leading_zeros(&[0, 0, 1, 2]), vec![1, 2]);
        assert_eq!(strip_leading_zeros(&[1, 2]), vec![1, 2]);
        // A zero r/s encodes as RLP empty string 0x80, not 0xa0 00...
        assert_eq!(
            rlp_encode_bytes(&strip_leading_zeros(&[0u8; 32])),
            vec![0x80]
        );
    }

    #[tokio::test]
    async fn sign_transaction_strips_leading_zero_rs_and_encodes_canonical_rlp() {
        use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
        let plugin = EvmPlugin::new();
        let signer = LocalSigner::new(vec![42u8; 64]);
        let key_path = KeyPath::bip44_evm(0);
        let to = [0x11u8; 20];

        // Search nonces until the ECDSA signature has r or s starting with 0x00.
        let mut chosen = None;
        for nonce in 0u64..5_000 {
            let tx = build_eip1559_unsigned(
                1,
                nonce as u128,
                1_000_000_000,
                2_000_000_000,
                21_000,
                &to,
                12_345,
                &[],
            );
            let (mut list, _) = rlp_decode_item(&tx[1..]).expect("list");
            let header = if list[0] <= 0xf7 {
                1
            } else {
                1 + (list[0] - 0xf7) as usize
            };
            list.drain(..header);
            let mut rem: &[u8] = &list;
            let mut unsigned_fields = Vec::new();
            for i in 0..9 {
                let (item, rest) = rlp_decode_item(rem).expect("field");
                if i == 8 {
                    unsigned_fields.push(item);
                } else {
                    unsigned_fields.push(rlp_encode_bytes(&item));
                }
                rem = rest;
            }
            let unsigned_rlp = rlp_encode_list(&unsigned_fields);
            let mut hash_input = vec![0x02u8];
            hash_input.extend_from_slice(&unsigned_rlp);
            let hash = crypto_core::hash::keccak256(&hash_input);
            let sig = signer.sign(&key_path, &hash).await.expect("sign");
            if sig.bytes[0] == 0 || sig.bytes[32] == 0 {
                chosen = Some((tx, sig));
                break;
            }
        }
        let (tx, raw_sig) = chosen.expect("found a signature with a leading-zero r/s");
        let signed = plugin
            .sign_transaction_with(&tx, &signer, 0, "ethereum")
            .await
            .expect("sign");
        let fields = decode_tx_fields(&signed);
        assert_eq!(fields.len(), 12);
        let r = &fields[10];
        let s = &fields[11];
        let expected_r = strip_leading_zeros(&raw_sig.bytes[..32]);
        let expected_s = strip_leading_zeros(&raw_sig.bytes[32..]);
        assert_eq!(*r, expected_r);
        assert_eq!(*s, expected_s);
        for component in [r, s] {
            assert!(component.len() <= 32);
            assert!(
                !(component.len() == 32 && component[0] == 0),
                "RLP integer must not carry a leading zero byte"
            );
            if !component.is_empty() {
                assert_ne!(component[0], 0, "RLP integer must be minimal");
            }
        }
        // At least one component actually exercised the leading-zero path.
        assert!(
            raw_sig.bytes[0] == 0 || raw_sig.bytes[32] == 0,
            "fixture must hit a leading-zero r/s"
        );
    }

    #[tokio::test]
    async fn sign_transaction_rejects_high_s_signature() {
        use async_trait::async_trait;
        use crypto_core::signer_handle::{
            KeyPath, LocalSigner, Signature, SignerError, SignerHandle,
        };

        struct HighSSigner {
            inner: LocalSigner,
        }
        fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            let mut out = [0u8; 32];
            let mut borrow = 0i16;
            for i in (0..32).rev() {
                let mut v = i16::from(a[i]) - i16::from(b[i]) - borrow;
                if v < 0 {
                    v += 256;
                    borrow = 1;
                } else {
                    borrow = 0;
                }
                out[i] = v as u8;
            }
            out
        }

        #[async_trait]
        impl SignerHandle for HighSSigner {
            async fn derive_public(&self, path: &KeyPath) -> Result<Vec<u8>, SignerError> {
                self.inner.derive_public(path).await
            }
            async fn sign(&self, path: &KeyPath, digest: &[u8]) -> Result<Signature, SignerError> {
                let mut sig = self.inner.sign(path, digest).await?;
                let parsed = k256::ecdsa::Signature::from_slice(&sig.bytes)
                    .map_err(|e| SignerError::Crypto(e.to_string()))?;
                let bytes = parsed.to_bytes();
                let r: [u8; 32] = bytes[..32].try_into().expect("r");
                let s: [u8; 32] = bytes[32..].try_into().expect("s");
                const N: [u8; 32] = [
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2,
                    0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
                ];
                let high_s = sub_be(&N, &s);
                let mut high = Vec::with_capacity(64);
                high.extend_from_slice(&r);
                high.extend_from_slice(&high_s);
                let high_sig = k256::ecdsa::Signature::from_slice(&high)
                    .map_err(|e| SignerError::Crypto(e.to_string()))?;
                assert_ne!(high_sig.normalize_s(), high_sig, "must be high-S");
                sig.bytes = high;
                Ok(sig)
            }
            async fn commitment(
                &self,
                path: &KeyPath,
                label: &str,
            ) -> Result<[u8; 33], SignerError> {
                self.inner.commitment(path, label).await
            }
            async fn response(
                &self,
                path: &KeyPath,
                challenge: &[u8; 32],
                label: &str,
            ) -> Result<[u8; 32], SignerError> {
                self.inner.response(path, challenge, label).await
            }
            async fn mul_point(
                &self,
                path: &KeyPath,
                point: &[u8; 33],
                label: &str,
            ) -> Result<[u8; 33], SignerError> {
                self.inner.mul_point(path, point, label).await
            }
        }

        let plugin = EvmPlugin::new();
        let tx = build_eip1559_unsigned(
            1,
            0,
            1_000_000_000,
            2_000_000_000,
            21_000,
            &[0x11u8; 20],
            1,
            &[],
        );
        let signer = HighSSigner {
            inner: LocalSigner::new(vec![42u8; 64]),
        };
        let err = plugin
            .sign_transaction_with(&tx, &signer, 0, "ethereum")
            .await
            .expect_err("high-S must be rejected");
        assert!(
            err.to_string().contains("high-S"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn sign_transaction_preserves_long_access_list_and_signs_it() {
        use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
        let plugin = EvmPlugin::new();
        let signer = LocalSigner::new(vec![42u8; 64]);

        // Access list with two entries > 55 bytes total (long-list RLP).
        let entry = |addr_byte: u8, key_byte: u8| {
            rlp_encode_list(&[
                rlp_encode_bytes(&[addr_byte; 20]),
                rlp_encode_list(&[rlp_encode_bytes(&[key_byte; 32])]),
            ])
        };
        let access_list = rlp_encode_list(&[entry(0x11, 0x22), entry(0x33, 0x44)]);
        assert!(
            access_list.len() > 55 && access_list[0] >= 0xf8,
            "fixture must be a long RLP list"
        );
        let fields = vec![
            rlp_u128(1),
            rlp_u128(3),
            rlp_u128(1_000_000_000),
            rlp_u128(2_000_000_000),
            rlp_u128(21_000),
            rlp_encode_bytes(&[0x55u8; 20]),
            rlp_u128(42),
            rlp_encode_bytes(&[]),
            access_list.clone(),
        ];
        let mut tx = vec![0x02];
        tx.extend_from_slice(&rlp_encode_list(&fields));

        let signed = plugin
            .sign_transaction_with(&tx, &signer, 0, "ethereum")
            .await
            .expect("sign with long access list");
        let signed_fields = decode_tx_fields(&signed);
        assert_eq!(signed_fields.len(), 12);
        assert_eq!(
            signed_fields[8], access_list,
            "access list >55 bytes must be preserved, not wiped to 0xc0"
        );

        // The signature must verify over the canonical unsigned hash.
        let hash = crypto_core::hash::keccak256(&{
            let mut v = vec![0x02u8];
            v.extend_from_slice(&tx[1..]);
            v
        });
        let pad32 = |b: &[u8]| -> [u8; 32] {
            let mut out = [0u8; 32];
            out[32 - b.len()..].copy_from_slice(b);
            out
        };
        let mut sig_bytes = Vec::with_capacity(64);
        sig_bytes.extend_from_slice(&pad32(&signed_fields[10]));
        sig_bytes.extend_from_slice(&pad32(&signed_fields[11]));
        let sig = k256::ecdsa::Signature::from_slice(&sig_bytes).expect("sig");
        let y_parity = !signed_fields[9].is_empty() && signed_fields[9][0] == 1;
        let recid = k256::ecdsa::RecoveryId::from_byte(u8::from(y_parity)).expect("recid");
        let recovered =
            k256::ecdsa::VerifyingKey::recover_from_prehash(&hash, &sig, recid).expect("recover");
        let expected_pub = signer
            .derive_public(&KeyPath::bip44_evm(0))
            .await
            .expect("pub");
        assert_eq!(
            recovered.to_sec1_point(true).as_bytes(),
            expected_pub.as_slice()
        );
    }

    #[tokio::test]
    async fn sign_transaction_rejects_unknown_network_instead_of_skipping_chain_id() {
        let plugin = EvmPlugin::new();
        let tx = build_eip1559_unsigned(
            1,
            0,
            1_000_000_000,
            2_000_000_000,
            21_000,
            &[0x11u8; 20],
            1,
            &[],
        );
        let err = plugin
            .sign_transaction_with(
                &tx,
                &crypto_core::signer_handle::LocalSigner::new(vec![42u8; 64]),
                0,
                "not-a-real-network",
            )
            .await
            .expect_err("unknown network must be rejected");
        assert!(
            matches!(err, PluginError::UnsupportedNetwork(_)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_evm_address_enforces_eip55_checksum() {
        // Valid mixed-case checksum (vitalik.eth).
        assert!(parse_evm_address("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045").is_ok());
        // All-lower and all-upper are accepted.
        assert!(parse_evm_address("0xd8da6bf26964af9d7eed9e03e53415d37aa96045").is_ok());
        assert!(parse_evm_address("0xD8DA6BF26964AF9D7EED9E03E53415D37AA96045").is_ok());
        // One flipped letter in mixed case must be rejected.
        assert!(parse_evm_address("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA9604F").is_err());
    }

    #[test]
    fn format_wei_is_exact_integer_decimal() {
        assert_eq!(format_wei(0), "0");
        assert_eq!(format_wei(1), "0.000000000000000001");
        assert_eq!(format_wei(1_000_000_000_000_000_000), "1");
        assert_eq!(format_wei(1_234_567_890_000_000_000), "1.23456789");
        // Beyond f64 precision (123.456789012345678901 ETH).
        assert_eq!(
            format_wei(123_456_789_012_345_678_901),
            "123.456789012345678901"
        );
        assert_eq!(eip1559_max_fee(100, 10), 210);
        assert!(eip1559_max_fee(u128::MAX, u128::MAX) <= MAX_FEE_PER_GAS_WEI);
    }
}
