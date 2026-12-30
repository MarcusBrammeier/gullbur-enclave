//! JSON-RPC client and endpoint resolution for the EVM plugin.
//!
//! Owns per-network endpoint defaults (with `GULLBUR_EVM_RPC_OVERRIDE`),
//! EIP-155 chain-id mapping and cross-chain verification, and the HTTP/JSON-RPC
//! helpers (`eth_call`, nonce, gas estimation, fee params) used by `EvmPlugin`.

use wallet_plugin::PluginError;

use crate::abi::{eth_call_result_bytes, parse_evm_address};
use crate::plugin::{
    EvmPlugin, MIN_PRIORITY_FEE_WEI, eip1559_fee_components, eip1559_max_fee, gwei_to_wei,
};

// ── JSON-RPC helpers ─────────────────────────────────────────────────────────

pub(crate) fn resolve_rpc_endpoint(network: &str, override_url: Option<&str>) -> Option<String> {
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
pub(crate) fn network_chain_id(network: &str) -> Option<u64> {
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
    pub(crate) fn proxy_url(&self) -> Option<String> {
        match self.socks5_proxy.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub(crate) fn build_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
        if let Some(proxy_url) = self.proxy_url() {
            builder = builder.proxy(reqwest::Proxy::all(&proxy_url)?);
        }
        builder.build()
    }

    /// Perform a JSON-RPC POST request and return the deserialized result field.
    /// Uses the plugin's SOCKS5 proxy if configured.
    pub(crate) async fn json_rpc_call(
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
    pub(crate) async fn verify_chain_id(
        &self,
        endpoint: &str,
        network: &str,
    ) -> Result<(), PluginError> {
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
    pub(crate) async fn legacy_gas_price(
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
    pub(crate) async fn eth_call_raw(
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
    pub(crate) async fn erc20_call(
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
    pub(crate) async fn rpc_nonce(&self, endpoint: &str, from: &str) -> Result<u128, PluginError> {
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
    pub(crate) async fn rpc_estimate_gas(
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
    pub(crate) async fn rpc_gas_price(&self, endpoint: &str) -> Result<u128, PluginError> {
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
    pub(crate) async fn rpc_base_fee(&self, endpoint: &str) -> Option<u128> {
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
    pub(crate) async fn rpc_fee_params(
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
    pub(crate) async fn fallback_priority_fee(&self, endpoint: &str) -> Result<u128, PluginError> {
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
pub(crate) fn hex_str_to_u128(val: &serde_json::Value) -> Result<u128, PluginError> {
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
pub(crate) fn parse_hex_or_number(val: &serde_json::Value) -> Option<u128> {
    match val {
        serde_json::Value::String(s) => {
            let hex = s.strip_prefix("0x").unwrap_or(s);
            u128::from_str_radix(hex, 16).ok()
        }
        serde_json::Value::Number(n) => n.as_u64().map(|v| v as u128),
        _ => None,
    }
}
