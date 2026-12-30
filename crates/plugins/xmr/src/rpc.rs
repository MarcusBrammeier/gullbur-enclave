//! Monero daemon JSON-RPC client, failover, and local scanner plumbing.
//!
//! Owns the per-network daemon endpoint resolution, retrying JSON-RPC calls,
//! view-key cache lookups, scan-state mutations, pending-spend tracking, and
//! the block-scanning/ring-fetch helpers behind `XmrPlugin`.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use std::collections::{HashMap, HashSet};
use wallet_plugin::{Account, PluginError};

use crate::address::decode_standard_address;
use crate::decoy_selector::fetch_and_build_ring;
use crate::plugin::{PendingSpend, XmrPlugin};
use crate::{scan, send, sync};

/// Default daemon JSON-RPC endpoints per network (verified live 2026-08).
pub(crate) fn default_daemon_urls() -> std::collections::HashMap<String, Vec<String>> {
    let mut m = std::collections::HashMap::new();
    m.insert(
        "monero".into(),
        vec!["http://node.monerodevs.org:18089/json_rpc".into()],
    );
    m.insert(
        "monero-stagenet".into(),
        vec![
            "http://node.monerodevs.org:38089/json_rpc".into(),
            "http://stagenet.xmr-tw.org:38081/json_rpc".into(),
        ],
    );
    m.insert(
        "monero-testnet".into(),
        vec!["http://node.monerodevs.org:28089/json_rpc".into()],
    );
    m.insert(
        "monero-regtest".into(),
        vec!["http://127.0.0.1:18081/json_rpc".into()],
    );
    m
}

/// Resolve the daemon endpoint list for `network`, honouring the
/// `GULLBUR_XMR_DAEMON_OVERRIDE` environment value when it is set and
/// non-empty. Pure so the override rules can be unit-tested without mutating
/// process-global environment variables.
pub(crate) fn daemon_urls_from_env(
    override_url: Option<String>,
    network: &str,
    defaults: &std::collections::HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    if let Some(url) = override_url {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            return Some(vec![trimmed.to_string()]);
        }
    }
    defaults.get(network).cloned()
}

impl XmrPlugin {
    pub(crate) fn proxy_url(&self) -> Option<String> {
        match self.socks5_proxy.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The candidate daemon endpoints for a network (for RPC + failover).
    ///
    /// `GULLBUR_XMR_DAEMON_OVERRIDE`, when set and non-empty, points every
    /// network at that single endpoint (used by a local regtest node).
    pub(crate) fn daemon_urls_for(&self, network: &str) -> Option<Vec<String>> {
        daemon_urls_from_env(
            std::env::var("GULLBUR_XMR_DAEMON_OVERRIDE").ok(),
            network,
            &self.daemon_urls,
        )
    }

    pub(crate) fn build_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
        if let Some(proxy_url) = self.proxy_url() {
            builder = builder.proxy(reqwest::Proxy::all(&proxy_url)?);
        }
        builder.build()
    }
}

/// Map a Monero network name to its default public daemon JSON-RPC URL.
///
/// The previous Cake Wallet endpoints (xmr-node.cakewallet.com and its
/// stagenet/testnet subdomains) are dead — stagenet/testnet no longer resolve
/// and mainnet times out. Replaced with node.monerodevs.org, a verified public
/// node serving mainnet (18089) / stagenet (38089) / testnet (28089), all
/// confirmed live via get_info (2026-08).
///
/// The URL lists live in `default_daemon_urls()` and are applied via
/// `daemon_rpc_with` so decoy fetches and spends honor the plugin's configured
/// daemon endpoints + socks5 proxy.
/// Attempts per daemon URL for transport / body-decode failures (public nodes
/// reset connections under bursts and cut large bodies mid-transfer).
const DAEMON_RPC_ATTEMPTS: u32 = 3;

/// Perform a JSON-RPC call to a Monero daemon, trying each candidate URL in order.
///
/// `urls` is the ordered fallback list (from `XmrPlugin`) for the network. If a
/// URL fails to connect or is unreachable, we try the next one, so a single dead
/// node can't break balance/fee/broadcast/decoys.
pub(crate) async fn daemon_rpc_with(
    client: &reqwest::Client,
    urls: &[String],
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, PluginError> {
    if urls.is_empty() {
        return Err(PluginError::NetworkError(
            "no daemon endpoints configured for this network".into(),
        ));
    }
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "0",
        "method": method,
        "params": params,
    });

    let mut last_err: Option<String> = None;
    for url in urls {
        // Public nodes reset connections under bursts / cut large bodies
        // mid-transfer ("bad JSON: error decoding response body"); retry the
        // same URL a couple of times before moving on.
        for attempt in 0..DAEMON_RPC_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(250 * u64::from(attempt)))
                    .await;
            }
            let send = client.post(url).json(&body).send().await;
            let resp = match send {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        "xmr daemon rpc {method} via {url} (attempt {}) failed: {e}",
                        attempt + 1
                    );
                    last_err = Some(format!("{url}: {e}"));
                    continue;
                }
            };
            let json = match resp.json::<serde_json::Value>().await {
                Ok(j) => j,
                Err(e) => {
                    tracing::warn!(
                        "xmr daemon rpc {method} via {url} (attempt {}) bad JSON: {e}",
                        attempt + 1
                    );
                    last_err = Some(format!("{url}: bad JSON: {e}"));
                    continue;
                }
            };
            if let Some(err) = json.get("error") {
                let msg = err
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown RPC error");
                return Err(PluginError::NetworkError(msg.to_string()));
            }
            if let Some(result) = json.get("result").cloned() {
                return Ok(result);
            }
            last_err = Some(format!("{url}: response missing 'result'"));
        }
    }

    Err(PluginError::NetworkError(format!(
        "all daemon endpoints failed: {}",
        last_err.unwrap_or_else(|| "no endpoints".into())
    )))
}

/// Blocks scanned back from the current tip on a fresh local scan.
///
/// The vault creates its own XMR accounts, so their outputs arrive after
/// creation; scanning from `tip - lookback` keeps the first scan short over
/// remote nodes instead of replaying the chain from a fixed height. The scan
/// state is cached in memory and persisted encrypted with the device key
///, so later queries and restarts only scan new blocks.
const RESTORE_LOOKBACK_BLOCKS: u64 = 1_000;

/// Configured fresh-scan lookback window. Defaults to
/// [`RESTORE_LOOKBACK_BLOCKS`] but can be overridden with
/// `GULLBUR_XMR_LOOKBACK_BLOCKS`; accounts that have scanned before use their
/// persisted `start_height` instead.
pub(crate) fn restore_lookback_blocks() -> u64 {
    std::env::var("GULLBUR_XMR_LOOKBACK_BLOCKS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(RESTORE_LOOKBACK_BLOCKS)
}

/// Parse a `GULLBUR_XMR_SCAN_FROM` override value (non-empty decimal height).
pub(crate) fn parse_scan_from(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok()
}

/// Fill `global_index` on outputs that lack one from the daemon's per-txid
/// output index lists. Outputs that already carry an index are left untouched;
/// a missing transaction list or out-of-range output index is an error. Pure.
pub(crate) fn apply_global_indices(
    outputs: &mut [scan::OwnedOutput],
    indices_by_txid: &HashMap<[u8; 32], Vec<u64>>,
) -> Result<(), PluginError> {
    for output in outputs {
        if output.global_index.is_some() {
            continue;
        }
        let txid_hex = hex::encode(output.txid);
        let indices = indices_by_txid.get(&output.txid).ok_or_else(|| {
            PluginError::NetworkError(format!(
                "daemon returned no output indices for transaction {txid_hex}"
            ))
        })?;
        let index = output.output_index as usize;
        let global_index = indices.get(index).copied().ok_or_else(|| {
            PluginError::NetworkError(format!(
                "daemon returned {} output indices for transaction {txid_hex}, but output {} was selected",
                indices.len(),
                output.output_index
            ))
        })?;
        output.global_index = Some(global_index);
    }
    Ok(())
}

// ── Scanner / send helpers (standalone impl block) ──────────────────

impl XmrPlugin {
    /// The set of outpoints this process has already broadcast-spent for
    /// `address`. Empty when no scan cache entry exists yet.
    #[cfg(test)]
    pub(crate) fn spent_outpoints(
        &self,
        address: &str,
    ) -> Result<HashSet<([u8; 32], u32)>, PluginError> {
        let cache = self
            .scan_cache
            .lock()
            .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
        Ok(cache
            .get(address.trim())
            .map(|entry| entry.spent.clone())
            .unwrap_or_default())
    }

    /// Stash the outpoints selected by a successful build for `network`, so an
    /// accepted broadcast can mark them spent.
    pub(crate) fn stash_pending_spend(
        &self,
        network: &str,
        address: &str,
        outpoints: Vec<([u8; 32], u32)>,
    ) -> Result<(), PluginError> {
        self.pending_spend
            .lock()
            .map_err(|e| PluginError::Internal(format!("pending spend lock: {e}")))?
            .insert(
                network.to_string(),
                PendingSpend {
                    address: address.trim().to_string(),
                    outpoints,
                },
            );
        Ok(())
    }

    /// Take (and remove) the pending spend stash for `network`. Dropping the
    /// returned value without recording it models a failed broadcast.
    pub(crate) fn take_pending_spend(
        &self,
        network: &str,
    ) -> Result<Option<PendingSpend>, PluginError> {
        Ok(self
            .pending_spend
            .lock()
            .map_err(|e| PluginError::Internal(format!("pending spend lock: {e}")))?
            .remove(network))
    }

    /// Inspect the pending spend stash for `network` without removing it.
    pub(crate) fn peek_pending_spend(
        &self,
        network: &str,
    ) -> Result<Option<PendingSpend>, PluginError> {
        Ok(self
            .pending_spend
            .lock()
            .map_err(|e| PluginError::Internal(format!("pending spend lock: {e}")))?
            .get(network)
            .cloned())
    }

    /// Drop any pending spend stash for `network` (build restart / failure).
    pub(crate) fn clear_pending_spend(&self, network: &str) -> Result<(), PluginError> {
        self.take_pending_spend(network)?;
        Ok(())
    }

    /// Mark `outpoints` spent in `address`'s scan-cache entry (creating it if
    /// needed so the bookkeeping survives a cache miss) and persist the cache.
    pub(crate) fn record_spent(
        &self,
        address: &str,
        outpoints: &[([u8; 32], u32)],
    ) -> Result<(), PluginError> {
        {
            let mut cache = self
                .scan_cache
                .lock()
                .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
            let entry = cache.entry(address.trim().to_string()).or_default();
            for outpoint in outpoints {
                entry.spent.insert(*outpoint);
            }
        }
        self.save_scan_state();
        Ok(())
    }

    /// Persist newly filled global output indices back into the scan cache so
    /// a later build skips the daemon lookup for those outpoints.
    pub(crate) fn remember_global_indices(
        &self,
        address: &str,
        owned: &[scan::OwnedOutput],
    ) -> Result<(), PluginError> {
        {
            let mut cache = self
                .scan_cache
                .lock()
                .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
            let Some(entry) = cache.get_mut(address.trim()) else {
                return Ok(());
            };
            for output in owned {
                let Some(global_index) = output.global_index else {
                    continue;
                };
                for scanned in &mut entry.outputs {
                    if scanned.output.outpoint() == output.outpoint() {
                        scanned.output.global_index = Some(global_index);
                    }
                }
            }
        }
        self.save_scan_state();
        Ok(())
    }

    /// Scan all outputs owned by `account` up to the daemon tip, incrementally
    /// using the per-address cache: a cached entry resumes at `scanned_to + 1`
    /// while keeping previously found outputs; a fresh entry starts at the
    /// account's recorded start height, else `tip - lookback` (default 1000,
    /// configurable with `GULLBUR_XMR_LOOKBACK_BLOCKS`). Returns
    /// `(all cached outputs, tip, tip_time, spent outpoints snapshot)`.
    pub(crate) async fn scan_account_outputs(
        &self,
        account: &Account,
        network: &str,
        view_key: &[u8],
    ) -> Result<(Vec<sync::ScannedOutput>, u64, u64, HashSet<([u8; 32], u32)>), PluginError> {
        let (_destination, spend_bytes, view_bytes) =
            decode_standard_address(&account.address, network)?;
        let spend_pub = CompressedEdwardsY(spend_bytes)
            .decompress()
            .ok_or_else(|| {
                PluginError::Internal("account spend public key is not a valid point".into())
            })?;
        let view_pub = CompressedEdwardsY(view_bytes).decompress().ok_or_else(|| {
            PluginError::Internal("account view public key is not a valid point".into())
        })?;
        if view_key.len() != 32 {
            return Err(PluginError::Internal(
                "cached view key must be 32 bytes".into(),
            ));
        }
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(view_key);
        let view_secret = Scalar::from_canonical_bytes(key_bytes)
            .into_option()
            .ok_or_else(|| {
                PluginError::Internal("cached view key is not a canonical scalar".into())
            })?;

        let daemon_urls = self
            .daemon_urls_for(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.into()))?;
        if daemon_urls.is_empty() {
            return Err(PluginError::NetworkError(
                "no daemon endpoints configured for this network".into(),
            ));
        }
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(120));
        if let Some(proxy_url) = self.proxy_url() {
            builder = builder.proxy(
                reqwest::Proxy::all(&proxy_url)
                    .map_err(|e| PluginError::Internal(e.to_string()))?,
            );
        }
        let client = builder
            .build()
            .map_err(|e| PluginError::Internal(e.to_string()))?;
        let tip = sync::daemon_height(&client, &daemon_urls).await?;
        let (tip_time, tip_hash) = sync::block_header_at(&client, &daemon_urls, tip).await?;

        let cache_key = account.address.trim().to_string();
        // Fresh scans start at the account's recorded start height when we have
        // one, otherwise a configurable lookback window. A live-test override
        // (GULLBUR_XMR_SCAN_FROM) points at an explicit height and forces a
        // fresh scan even when a persisted cache already covers the tip.
        let override_start = std::env::var("GULLBUR_XMR_SCAN_FROM")
            .ok()
            .as_deref()
            .and_then(parse_scan_from);
        let lookback = restore_lookback_blocks();
        let known_start = {
            let cache = self
                .scan_cache
                .lock()
                .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
            cache.get(&cache_key).and_then(|entry| entry.start_height)
        };
        let fresh_start = override_start
            .unwrap_or_else(|| known_start.unwrap_or_else(|| tip.saturating_sub(lookback)))
            .min(tip);

        // Reorg detection: if the block hash at the height we last scanned no
        // longer matches the cached tip hash, the chain reorganised under us.
        // Rewind and rescan from the wallet start height (deep reorgs > 10
        // blocks end up here too: a full rescan from start_height, never a
        // silent stale-output cache).
        let reorg_from = {
            let cached = {
                let cache = self
                    .scan_cache
                    .lock()
                    .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
                cache
                    .get(&cache_key)
                    .map(|entry| (entry.scanned_to, entry.tip_hash, entry.start_height))
            };
            match cached {
                Some((scanned_to, Some(stored_hash), start_height))
                    if scanned_to > 0 && scanned_to <= tip =>
                {
                    let current_hash = if scanned_to == tip {
                        tip_hash
                    } else {
                        sync::block_header_at(&client, &daemon_urls, scanned_to)
                            .await?
                            .1
                    };
                    if current_hash != stored_hash {
                        Some(
                            start_height
                                .unwrap_or_else(|| tip.saturating_sub(lookback))
                                .min(tip),
                        )
                    } else {
                        None
                    }
                }
                Some((scanned_to, _, start_height)) if scanned_to > tip => Some(
                    start_height
                        .unwrap_or_else(|| tip.saturating_sub(lookback))
                        .min(tip),
                ),
                _ => None,
            }
        };
        let effective_override = override_start.or(reorg_from);

        let decision = {
            let cache = self
                .scan_cache
                .lock()
                .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
            sync::decide_scan(cache.get(&cache_key), tip, effective_override, fresh_start)
        };
        let (from_height, cached_outputs, cached_spent, replace_outputs) = match decision {
            sync::ScanDecision::Cached { outputs, spent } => {
                let spent = self
                    .refresh_spent_by_key_images(&client, &daemon_urls, &cache_key, spent)
                    .await?;
                return Ok((outputs, tip, tip_time, spent));
            }
            sync::ScanDecision::Scan {
                from_height,
                cached_outputs,
                spent,
                replace_outputs,
            } => (from_height, cached_outputs, spent, replace_outputs),
        };

        let scanned = sync::scan_blocks(
            &client,
            &daemon_urls,
            &view_secret,
            &spend_pub,
            &view_pub,
            from_height,
            tip,
        )
        .await?;

        let (outputs, mut spent) = {
            let mut cache = self
                .scan_cache
                .lock()
                .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
            let entry = cache
                .entry(cache_key.clone())
                .or_insert_with(|| sync::ScanCache {
                    scanned_to: from_height.saturating_sub(1),
                    outputs: cached_outputs,
                    spent: cached_spent,
                    start_height: None,
                    tip_hash: None,
                    known_key_images: HashMap::new(),
                });
            if entry.start_height.is_none() {
                entry.start_height = Some(from_height);
            }
            if replace_outputs {
                entry.outputs.clear();
                entry.scanned_to = from_height.saturating_sub(1);
            }
            for item in scanned {
                if !entry
                    .outputs
                    .iter()
                    .any(|existing| existing.output.outpoint() == item.output.outpoint())
                {
                    entry.outputs.push(item);
                }
            }
            entry.scanned_to = entry.scanned_to.max(tip);
            entry.tip_hash = Some(tip_hash);
            entry
                .outputs
                .sort_by_key(|item| (item.height, item.output.txid, item.output.output_index));
            (entry.outputs.clone(), entry.spent.clone())
        };
        spent = self
            .refresh_spent_by_key_images(&client, &daemon_urls, &cache_key, spent)
            .await?;
        self.save_scan_state();
        Ok((outputs, tip, tip_time, spent))
    }

    /// Ask the daemon whether any cached key image is spent and fold the
    /// answer into the cache's spent-outpoint set. Returns the updated set.
    pub(crate) async fn refresh_spent_by_key_images(
        &self,
        client: &reqwest::Client,
        daemon_urls: &[String],
        cache_key: &str,
        mut spent: HashSet<([u8; 32], u32)>,
    ) -> Result<HashSet<([u8; 32], u32)>, PluginError> {
        let known = {
            let cache = self
                .scan_cache
                .lock()
                .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
            cache
                .get(cache_key)
                .map(|entry| entry.known_key_images.clone())
                .unwrap_or_default()
        };
        if known.is_empty() {
            return Ok(spent);
        }
        let key_images: Vec<[u8; 32]> = known.values().copied().collect();
        let spent_key_images = sync::key_images_spent(client, daemon_urls, &key_images).await?;
        if sync::mark_spent_by_key_images(&known, &spent_key_images, &mut spent) > 0 {
            let mut cache = self
                .scan_cache
                .lock()
                .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
            if let Some(entry) = cache.get_mut(cache_key) {
                entry.spent.extend(spent.iter().copied());
            }
        }
        Ok(spent)
    }

    /// Hex-encode the cached 32-byte view secret for the LWS backend, or `None`
    /// when the account has no cached view key yet. Rejects a malformed cache
    /// entry instead of sending a short key to the server.
    pub(crate) fn view_key_hex_for(
        &self,
        account: &Account,
        network: &str,
    ) -> Result<Option<String>, PluginError> {
        match self.view_key_for(account, network)? {
            None => Ok(None),
            Some(bytes) => {
                if bytes.len() != 32 {
                    return Err(PluginError::Internal(
                        "cached view key must be 32 bytes".into(),
                    ));
                }
                Ok(Some(hex::encode(bytes)))
            }
        }
    }

    /// Cached view-key entropy for an account. Prefers the exact account id
    /// (`xmr-<network>-<index>`, set when the account is created) and falls
    /// back to matching the address's public view key against the cached view
    /// secrets — `vault.get_balance` over IPC builds a transient account with
    /// a synthetic id (`<network>-temp`) and only has the address.
    pub(crate) fn view_key_for(
        &self,
        account: &Account,
        network: &str,
    ) -> Result<Option<Vec<u8>>, PluginError> {
        let cache = self
            .view_key_cache
            .lock()
            .map_err(|e| PluginError::Internal(format!("view key cache lock: {e}")))?;
        if let Some(key) = cache.get(&account.id) {
            return Ok(Some(key.clone()));
        }
        let Ok((_destination, _spend_bytes, view_bytes)) =
            decode_standard_address(&account.address, network)
        else {
            return Ok(None);
        };
        for key_bytes in cache.values() {
            if key_bytes.len() != 32 {
                continue;
            }
            let mut scalar_bytes = [0u8; 32];
            scalar_bytes.copy_from_slice(key_bytes);
            let Some(scalar) = Scalar::from_canonical_bytes(scalar_bytes).into_option() else {
                continue;
            };
            if (scalar * ED25519_BASEPOINT_POINT).compress().to_bytes() == view_bytes {
                return Ok(Some(key_bytes.clone()));
            }
        }
        Ok(None)
    }

    /// Match `from` against the cached view secrets of this network's accounts:
    /// the account whose view secret derives the address's public view key.
    pub(crate) fn find_sending_account(
        &self,
        network: &str,
        from: &str,
    ) -> Result<(u32, Scalar, crypto_core::monero_tx::Destination), PluginError> {
        let (destination, _spend_bytes, view_bytes) = decode_standard_address(from, network)?;
        let cache = self
            .view_key_cache
            .lock()
            .map_err(|e| PluginError::Internal(format!("view key cache lock: {e}")))?;
        let prefix = format!("xmr-{network}-");
        let mut best: Option<(u32, Scalar)> = None;
        for (account_id, key_bytes) in cache.iter() {
            let Some(suffix) = account_id.strip_prefix(&prefix) else {
                continue;
            };
            let Ok(index) = suffix.parse::<u32>() else {
                continue;
            };
            if key_bytes.len() != 32 {
                continue;
            }
            let mut scalar_bytes = [0u8; 32];
            scalar_bytes.copy_from_slice(key_bytes);
            let Some(scalar) = Scalar::from_canonical_bytes(scalar_bytes).into_option() else {
                continue;
            };
            if (scalar * ED25519_BASEPOINT_POINT).compress().to_bytes() == view_bytes
                && best
                    .as_ref()
                    .is_none_or(|(best_index, _)| index < *best_index)
            {
                best = Some((index, scalar));
            }
        }
        let Some((index, view_secret)) = best else {
            return Err(PluginError::InvalidAddress(format!(
                "from address does not match any cached XMR account for {network} — create the account first"
            )));
        };
        Ok((index, view_secret, destination))
    }

    /// Collect the spendable outputs of the sending account from the local
    /// scanner results: unlocked at `tip` and not already spent by a
    /// transaction this process broadcast. Global output indices (needed for
    /// ring offsets) are filled from the daemon for candidates that do not
    /// already carry one.
    pub(crate) async fn collect_owned_outputs(
        &self,
        client: &reqwest::Client,
        daemon_urls: &[String],
        scanned: &[sync::ScannedOutput],
        tip: u64,
        tip_time: u64,
        spent: &HashSet<([u8; 32], u32)>,
    ) -> Result<Vec<scan::OwnedOutput>, PluginError> {
        let mut candidates = sync::spendable_outputs(scanned, tip, tip_time, spent);
        let mut indices_by_txid: HashMap<[u8; 32], Vec<u64>> = HashMap::new();
        for output in &candidates {
            if output.global_index.is_some() || indices_by_txid.contains_key(&output.txid) {
                continue;
            }
            let txid_hex = hex::encode(output.txid);
            let indices = scan::output_global_indices(client, daemon_urls, &txid_hex).await?;
            indices_by_txid.insert(output.txid, indices);
        }
        apply_global_indices(&mut candidates, &indices_by_txid)?;
        Ok(candidates)
    }

    /// Fetch a real decoy ring for one selected input and re-assemble it in
    /// sorted global-index order with the signer at its true slot.
    pub(crate) async fn fetch_ring_input(
        &self,
        client: &reqwest::Client,
        daemon_urls: &[String],
        owned: &scan::OwnedOutput,
    ) -> Result<send::RingInput, PluginError> {
        let signer_point = CompressedEdwardsY(owned.one_time_key)
            .decompress()
            .ok_or_else(|| {
                PluginError::Internal("input one-time key is not a valid ed25519 point".into())
            })?;
        let (_member, ring, offsets) =
            fetch_and_build_ring(client, daemon_urls, &signer_point).await?;
        send::ring_input_from_fetched(owned, &ring, &offsets)
    }
}
