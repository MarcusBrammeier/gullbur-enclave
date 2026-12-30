//! Shared Esplora-compatible HTTP client used by UTXO chain plugins.

use std::collections::HashMap;
use std::time::Duration;

use gullbur_bitcoin::{ScriptBuf, Transaction, Txid};
use wallet_plugin::{Balance, FeeEstimate, PluginError, TxRecord, TxStatus};

use crate::build::{MAX_FEE_RATE_SAT_VB, Utxo};
use crate::config::ChainConfig;

/// Default HTTP request timeout used by chain plugins.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Build an HTTP client with the given timeout and optional SOCKS5 proxy.
pub fn build_http_client(
    proxy_url: Option<&str>,
    timeout_secs: u64,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(timeout_secs));
    if let Some(proxy_url) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(proxy_url)?);
    }
    builder.build()
}

/// Pure override resolution, kept separate from the environment for tests.
///
/// Overrides are checked in order; empty values fall through to the chain's
/// configured base URL for `network`.
pub fn resolve_esplora_base(
    config: &dyn ChainConfig,
    network: &str,
    overrides: &[Option<&str>],
) -> String {
    for candidate in overrides.iter().flatten() {
        if !candidate.is_empty() {
            return (*candidate).to_string();
        }
    }
    config.esplora_base_url(network)
}

/// Resolve the Esplora HTTP API base URL for `network`, honouring the chain's
/// override environment variables.
pub fn esplora_base(config: &dyn ChainConfig, network: &str) -> String {
    let env_values: Vec<Option<String>> = config
        .esplora_override_envs()
        .iter()
        .map(|name| std::env::var(name).ok())
        .collect();
    let overrides: Vec<Option<&str>> = env_values.iter().map(|v| v.as_deref()).collect();
    resolve_esplora_base(config, network, &overrides)
}

/// An Esplora-compatible API client bound to a base URL and optional proxy.
#[derive(Clone)]
pub struct EsploraClient {
    base: String,
    proxy: Option<String>,
    timeout_secs: u64,
}

impl EsploraClient {
    /// Client for `base` with the default timeout.
    pub fn new(base: impl Into<String>, proxy: Option<String>) -> Self {
        Self {
            base: base.into(),
            proxy,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    /// Client for `network`, resolving the base URL (including env overrides).
    pub fn for_network(config: &dyn ChainConfig, network: &str, proxy: Option<String>) -> Self {
        Self::new(esplora_base(config, network), proxy)
    }

    /// Override the HTTP request timeout.
    pub fn with_timeout(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }

    /// The resolved API base URL.
    pub fn base(&self) -> &str {
        &self.base
    }

    fn build_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        build_http_client(self.proxy.as_deref(), self.timeout_secs)
    }

    async fn get_json(&self, url: &str) -> Result<serde_json::Value, PluginError> {
        let client = self
            .build_client()
            .map_err(|e| PluginError::NetworkError(format!("GET {url}: {e}")))?;
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| PluginError::NetworkError(format!("GET {url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(PluginError::NetworkError(format!(
                "GET {url} returned {}",
                resp.status()
            )));
        }
        resp.json()
            .await
            .map_err(|e| PluginError::NetworkError(format!("JSON parse error for {url}: {e}")))
    }

    /// Fetch spendable outputs for an address.
    pub async fn fetch_utxos(&self, address: &str) -> Result<Vec<Utxo>, PluginError> {
        let url = format!("{}/address/{}/utxo", self.base, address);
        let raw = self.get_json(&url).await?;
        let entries: Vec<serde_json::Value> = serde_json::from_value(raw)
            .map_err(|e| PluginError::NetworkError(format!("UTXO parse error: {e}")))?;

        let mut utxos = Vec::with_capacity(entries.len());
        for entry in entries {
            let txid_str = entry
                .get("txid")
                .and_then(|v| v.as_str())
                .ok_or_else(|| PluginError::NetworkError("UTXO missing txid".into()))?;
            let txid = txid_str
                .parse::<Txid>()
                .map_err(|e| PluginError::NetworkError(format!("bad txid {txid_str}: {e}")))?;
            let vout = entry
                .get("vout")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| PluginError::NetworkError("UTXO missing vout".into()))?
                as u32;
            let value = entry
                .get("value")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| PluginError::NetworkError("UTXO missing value".into()))?;
            utxos.push(Utxo { txid, vout, value });
        }
        Ok(utxos)
    }

    /// Fetch one output (value + scriptPubKey) of a previous transaction.
    pub async fn fetch_prevout(
        &self,
        txid: &str,
        vout: u32,
    ) -> Result<(u64, ScriptBuf), PluginError> {
        let url = format!("{}/tx/{}", self.base, txid);
        let json = self.get_json(&url).await?;
        let output = json
            .get("vout")
            .and_then(|v| v.as_array())
            .and_then(|vouts| vouts.get(vout as usize))
            .ok_or_else(|| {
                PluginError::NetworkError(format!("transaction {txid} has no output {vout}"))
            })?;
        let value = output
            .get("value")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                PluginError::NetworkError(format!("tx {txid} vout {vout} missing value"))
            })?;
        let script_hex = output
            .get("scriptpubkey")
            .and_then(|v| v.as_str())
            .or_else(|| {
                output
                    .get("scriptPubKey")
                    .and_then(|spk| spk.get("hex"))
                    .and_then(|v| v.as_str())
            })
            .ok_or_else(|| {
                PluginError::NetworkError(format!("tx {txid} vout {vout} missing scriptpubkey"))
            })?;
        let script_bytes = hex::decode(script_hex).map_err(|e| {
            PluginError::NetworkError(format!("tx {txid} vout {vout} bad scriptpubkey: {e}"))
        })?;
        Ok((value, ScriptBuf::from_bytes(script_bytes)))
    }

    /// Fetch one previous raw transaction hex and decode it, verifying its txid.
    pub async fn fetch_raw_tx(&self, txid: &str) -> Result<Transaction, PluginError> {
        let url = format!("{}/tx/{}/hex", self.base, txid);
        let client = self
            .build_client()
            .map_err(|e| PluginError::NetworkError(format!("GET {url}: {e}")))?;
        let resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| PluginError::NetworkError(format!("GET {url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(PluginError::NetworkError(format!(
                "GET {url} returned {}",
                resp.status()
            )));
        }
        let text = resp
            .text()
            .await
            .map_err(|e| PluginError::NetworkError(format!("GET {url} body: {e}")))?;
        let raw = hex::decode(text.trim())
            .map_err(|e| PluginError::NetworkError(format!("raw tx hex: {e}")))?;
        let tx: Transaction = gullbur_bitcoin::consensus::deserialize(&raw)
            .map_err(|e| PluginError::NetworkError(format!("raw tx decode: {e}")))?;
        if tx.txid().to_string() != txid {
            return Err(PluginError::NetworkError(format!(
                "raw tx txid {} does not match requested {txid}",
                tx.txid()
            )));
        }
        Ok(tx)
    }

    /// Current fee rate in sat/vB for a human fee level, from `/fee-estimates`.
    pub async fn fee_rate_sat_vb(&self, level: Option<&str>) -> Result<f64, PluginError> {
        let target = match level.unwrap_or("normal") {
            "fast" | "high" => 1u64,
            "slow" | "low" => 6,
            _ => 3,
        };
        let url = format!("{}/fee-estimates", self.base);
        let json = self.get_json(&url).await?;
        let estimates: HashMap<String, f64> = serde_json::from_value(json)
            .map_err(|e| PluginError::NetworkError(format!("fee parse error: {e}")))?;

        let mut targets: Vec<(u64, f64)> = estimates
            .into_iter()
            .filter_map(|(k, v)| k.parse::<u64>().ok().map(|t| (t, v)))
            .filter(|(_, v)| v.is_finite() && *v > 0.0)
            .collect();
        if targets.is_empty() {
            return Err(PluginError::NetworkError(
                "fee estimate response contained no usable rates".into(),
            ));
        }
        targets.sort_by_key(|(t, _)| *t);

        // Exact target, else the next-slower bucket, else the slowest available.
        let chosen = targets
            .iter()
            .find(|(t, _)| *t >= target)
            .or_else(|| targets.last())
            .map(|(_, v)| *v)
            .ok_or_else(|| PluginError::NetworkError("no fee rate".into()))?;
        Ok(chosen.max(1.0))
    }

    /// Broadcast a raw transaction; returns the accepted 64-hex txid.
    pub async fn broadcast(&self, tx: &[u8]) -> Result<String, PluginError> {
        let url = format!("{}/tx", self.base);
        let client = self.build_client().map_err(|e| {
            PluginError::BroadcastFailed(format!("Failed to build HTTP client: {e}"))
        })?;
        let body = hex::encode(tx);
        let resp = client
            .post(&url)
            .header("Content-Type", "text/plain")
            .body(body)
            .send()
            .await
            .map_err(|e| PluginError::BroadcastFailed(format!("HTTP request failed: {e}")))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| PluginError::BroadcastFailed(format!("Failed to read response: {e}")))?;
        let txid = body.trim();
        // Esplora returns HTTP 200 with error text for invalid txs.
        // A valid txid is a 64-char hex string.
        if !status.is_success() || txid.len() != 64 || txid.chars().any(|c| !c.is_ascii_hexdigit())
        {
            return Err(PluginError::BroadcastFailed(txid.to_string()));
        }
        Ok(txid.to_string())
    }

    /// Confirmed/unconfirmed balance of `address` in whole coins (`ticker`).
    pub async fn get_balance(&self, address: &str, ticker: &str) -> Result<Balance, PluginError> {
        let url = format!("{}/address/{}", self.base, address);
        let client = self
            .build_client()
            .map_err(|e| PluginError::NetworkError(format!("Failed to build HTTP client: {e}")))?;
        let resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| PluginError::NetworkError(format!("HTTP request failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let snippet: String = body.chars().take(200).collect();
            return Err(PluginError::NetworkError(format!(
                "Esplora {status} for balance: {snippet}"
            )));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| PluginError::NetworkError(format!("Failed to parse address info: {e}")))?;

        let chain_funded = json["chain_stats"]["funded_txo_sum"].as_u64().unwrap_or(0);
        let chain_spent = json["chain_stats"]["spent_txo_sum"].as_u64().unwrap_or(0);
        let mempool_funded = json["mempool_stats"]["funded_txo_sum"]
            .as_u64()
            .unwrap_or(0);
        let mempool_spent = json["mempool_stats"]["spent_txo_sum"].as_u64().unwrap_or(0);

        let confirmed_sats = chain_funded.saturating_sub(chain_spent);
        let unconfirmed_sats = mempool_funded.saturating_sub(mempool_spent);

        let fmt_coin = |sats: u64| -> String {
            if sats == 0 {
                return "0".into();
            }
            let coins = sats as f64 / 100_000_000.0;
            let s = format!("{:.8}", coins);
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        };

        Ok(Balance {
            confirmed: fmt_coin(confirmed_sats),
            unconfirmed: fmt_coin(unconfirmed_sats),
            unit: ticker.into(),
        })
    }

    /// Transaction history of `address` (Esplora `/address/{addr}/txs`).
    pub async fn get_transaction_history(
        &self,
        address: &str,
        limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        let url = format!("{}/address/{}/txs", self.base, address);
        let json = self.get_json(&url).await?;
        let txs: Vec<serde_json::Value> = serde_json::from_value(json)
            .map_err(|e| PluginError::NetworkError(format!("Failed to parse history: {e}")))?;

        Ok(txs
            .into_iter()
            .take(limit as usize)
            .map(|tx| {
                let txid = tx["txid"].as_str().unwrap_or("").to_string();
                let from_address = tx["vin"][0]["prevout"]["scriptpubkey_address"]
                    .as_str()
                    .map(|s| s.to_string());
                let to_address = tx["vout"][0]["scriptpubkey_address"]
                    .as_str()
                    .map(|s| s.to_string());
                let amount_sats: u64 = tx["vout"]
                    .as_array()
                    .map(|vouts| vouts.iter().filter_map(|v| v["value"].as_u64()).sum())
                    .unwrap_or(0);
                let fee = tx["fee"].as_u64().map(|f| f.to_string());
                let block_height = tx["status"]["block_height"].as_u64();
                let timestamp = tx["status"]["block_time"].as_u64();
                let confirmed = tx["status"]["confirmed"].as_bool().unwrap_or(false);
                let status = if confirmed {
                    TxStatus::Confirmed {
                        confirmations: block_height.map(|_| 1u64).unwrap_or(1),
                    }
                } else {
                    TxStatus::Pending
                };

                TxRecord {
                    txid,
                    from_address,
                    to_address,
                    amount: amount_sats.to_string(),
                    fee,
                    block_height,
                    timestamp,
                    status,
                }
            })
            .collect())
    }

    /// Fee estimate from the standard Esplora `/fee-estimates` map (BTC).
    pub async fn estimate_fee_map(&self) -> Result<FeeEstimate, PluginError> {
        let url = format!("{}/fee-estimates", self.base);
        let json = self.get_json(&url).await?;
        let fast = json["1"]
            .as_f64()
            .map_or("0".to_string(), |v| format!("{:.1}", v));
        let medium = json["3"]
            .as_f64()
            .map_or("0".to_string(), |v| format!("{:.1}", v));
        let slow = json["6"]
            .as_f64()
            .map_or("0".to_string(), |v| format!("{:.1}", v));

        Ok(FeeEstimate {
            fast,
            medium,
            slow,
            unit: "sat/vB".into(),
        })
    }

    /// Fee estimate from the mempool.space `/v1/fees/recommended` endpoint (LTC).
    pub async fn estimate_fee_recommended(&self) -> Result<FeeEstimate, PluginError> {
        let url = format!("{}/v1/fees/recommended", self.base);
        let json = self.get_json(&url).await?;
        let fast = json["fastestFee"]
            .as_u64()
            .map_or("0".into(), |v| format!("{v}"));
        let medium = json["halfHourFee"]
            .as_u64()
            .map_or("0".into(), |v| format!("{v}"));
        let slow = json["hourFee"]
            .as_u64()
            .map_or("0".into(), |v| format!("{v}"));

        Ok(FeeEstimate {
            fast,
            medium,
            slow,
            unit: "sat/vB".into(),
        })
    }
}

/// Clamp a user-supplied fee rate to the accepted `(0, MAX_FEE_RATE_SAT_VB]` range.
pub fn validate_fee_rate(rate: f64) -> Result<f64, PluginError> {
    if rate.is_finite() && rate > 0.0 && rate <= MAX_FEE_RATE_SAT_VB {
        Ok(rate)
    } else {
        Err(PluginError::Internal(format!(
            "fee rate {rate} sat/vB is outside the allowed range (0, {MAX_FEE_RATE_SAT_VB}]"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScriptKind;
    use gullbur_bitcoin::{CompressedPublicKey, ScriptBuf};

    struct TestChain;

    impl ChainConfig for TestChain {
        fn ticker(&self) -> &'static str {
            "BTC"
        }
        fn esplora_base_url(&self, network: &str) -> String {
            match network {
                "bitcoin" => "https://blockstream.info/api",
                "bitcoin-testnet" => "https://mempool.space/testnet4/api",
                "bitcoin-signet" => "https://mempool.space/signet/api",
                _ => "https://blockstream.info/api",
            }
            .to_string()
        }
        fn esplora_override_envs(&self) -> &'static [&'static str] {
            &["__UTXO_CORE_TEST_OVERRIDE__"]
        }
        fn coin_type(&self, _network: &str) -> u32 {
            0
        }
        fn address_to_script(&self, _address: &str, _network: &str) -> Result<ScriptBuf, String> {
            Ok(ScriptBuf::new())
        }
        fn change_script(
            &self,
            _pubkey: &CompressedPublicKey,
            _network: &str,
        ) -> Result<ScriptBuf, String> {
            Ok(ScriptBuf::new())
        }
        fn classify_signing_script(
            &self,
            _index: usize,
            _script: &ScriptBuf,
            _pubkey: &CompressedPublicKey,
            _network: &str,
        ) -> Result<ScriptKind, String> {
            Ok(ScriptKind::P2wpkh)
        }
    }

    #[test]
    fn resolve_esplora_base_precedence() {
        let chain = TestChain;
        assert_eq!(
            resolve_esplora_base(
                &chain,
                "bitcoin-testnet",
                &[Some("http://127.0.0.1:3001"), Some("http://127.0.0.1:9999")]
            ),
            "http://127.0.0.1:3001"
        );
        assert_eq!(
            resolve_esplora_base(
                &chain,
                "bitcoin-testnet",
                &[None, Some("http://127.0.0.1:9999")]
            ),
            "http://127.0.0.1:9999"
        );
        assert_eq!(
            resolve_esplora_base(&chain, "bitcoin-testnet", &[Some(""), Some("")]),
            "https://mempool.space/testnet4/api"
        );
        assert_eq!(
            resolve_esplora_base(&chain, "bitcoin", &[None, None]),
            "https://blockstream.info/api"
        );
        assert_eq!(
            resolve_esplora_base(&chain, "bitcoin-signet", &[None]),
            "https://mempool.space/signet/api"
        );
    }

    #[test]
    fn fee_rate_validation_accepts_range_and_rejects_garbage() {
        assert_eq!(validate_fee_rate(1.0).expect("valid"), 1.0);
        assert!(validate_fee_rate(0.0).is_err());
        assert!(validate_fee_rate(f64::NAN).is_err());
        assert!(validate_fee_rate(MAX_FEE_RATE_SAT_VB + 1.0).is_err());
    }
}
