//! `XmrPlugin` type, construction/persistence, and `WalletPlugin` implementation.
//!
//! Holds the plugin state (daemon endpoints, proxy, view-key and scan caches,
//! pending-spend stash, sync-mode selection), encrypted scan-state persistence,
//! and the trait methods that wire Monero into the vault's plugin host.

use async_trait::async_trait;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use wallet_plugin::{
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TxRecord, TxRequest,
    WalletPlugin,
};

use crate::address::{base58_decode_bytes, decode_standard_address, monero_address_encode};
use crate::fees::select_inputs_for_fee;
use crate::rpc::{daemon_rpc_with, default_daemon_urls};
use crate::{lws, scan, send, sync, tx_format};

/// Where balance and transaction history come from.
///
/// `Local` (the default) is the daemon-only local scanner in [`sync`]: the
/// view secret never leaves the process. `LightWallet` is opt-in and delegates
/// to a monero-lws server, sending it the account's address + view key (the
/// server then sees the account's incoming transactions and balance).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum XmrSyncMode {
    #[default]
    Local,
    LightWallet {
        url: String,
    },
}

pub struct XmrPlugin {
    /// Optional SOCKS5 proxy URL (normalised to `socks5h://…`) applied to
    /// daemon RPC, LWS and decoy-selection HTTP traffic. Interior-mutable so
    /// the vault's Tor toggle can reconfigure a registered plugin in place.
    pub(crate) socks5_proxy: std::sync::RwLock<Option<String>>,
    /// Ordered fallback daemon JSON-RPC endpoints per network.
    /// Each network maps to a list; on a failed call we try the next entry.
    pub(crate) daemon_urls: Arc<std::collections::HashMap<String, Vec<String>>>,
    /// Cache of derived key entropy by account ID — the local scanner and the
    /// opt-in LWS backend use it; the spend secret never leaves the signer.
    pub(crate) view_key_cache: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    /// In-memory local-scanner state per account address,
    /// including the best-effort spent-outpoint set.
    pub(crate) scan_cache: Arc<Mutex<HashMap<String, sync::ScanCache>>>,
    /// Encrypted on-disk persistence for `scan_cache`, when
    /// configured via [`XmrPlugin::with_scan_state`]. `None` keeps the cache
    /// in memory only.
    pub(crate) scan_state: Option<ScanStatePersistence>,
    /// Outpoints selected by the last successful build, per network, waiting
    /// for an accepted broadcast to be marked spent.
    pub(crate) pending_spend: Arc<Mutex<HashMap<String, PendingSpend>>>,
    /// Balance/history backend selection.
    pub(crate) sync_mode: XmrSyncMode,
}
/// Where and under which device key the local-scanner cache is persisted.
///
/// The cache is serialized as versioned JSON and encrypted with
/// `keystore_core::vault::encrypt_file_with_key` (AES-256-GCM under the
/// 32-byte device key, AAD [`sync::SCAN_STATE_AAD`]) before being written
/// atomically with mode 0600. The plaintext is never written to disk.
#[derive(Clone, Debug)]
pub struct ScanStatePersistence {
    path: PathBuf,
    key: [u8; 32],
}

impl ScanStatePersistence {
    /// Load and decrypt the scan state; any error (missing file, wrong key,
    /// corrupt/truncated blob, bad JSON) logs a warning and yields an empty
    /// map so a damaged cache never bricks the plugin.
    fn load(&self) -> HashMap<String, sync::ScanCache> {
        let raw = match std::fs::read(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HashMap::new(),
            Err(e) => {
                tracing::warn!(
                    "XMR scan-state load skipped ({}): read failed: {e}",
                    self.path.display()
                );
                return HashMap::new();
            }
        };
        let plaintext = match keystore_core::vault::decrypt_file_with_key(
            &self.key,
            &raw,
            sync::SCAN_STATE_AAD,
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                tracing::warn!(
                    "XMR scan-state load skipped ({}): file is not a device-key encrypted blob",
                    self.path.display()
                );
                return HashMap::new();
            }
            Err(e) => {
                tracing::warn!(
                    "XMR scan-state load skipped ({}): decrypt failed: {e}",
                    self.path.display()
                );
                return HashMap::new();
            }
        };
        let value: serde_json::Value = match serde_json::from_slice(&plaintext) {
            Ok(value) => value,
            Err(e) => {
                tracing::warn!(
                    "XMR scan-state load skipped ({}): invalid JSON: {e}",
                    self.path.display()
                );
                return HashMap::new();
            }
        };
        match sync::decode_scan_state(&value) {
            Ok(caches) => caches,
            Err(e) => {
                tracing::warn!("XMR scan-state load skipped ({}): {e}", self.path.display());
                HashMap::new()
            }
        }
    }

    /// Encrypt and atomically write the scan state. Failures log a warning
    /// and leave any previous file untouched; plaintext is never written.
    fn save(&self, caches: &HashMap<String, sync::ScanCache>) {
        let value = sync::encode_scan_state(caches);
        let json = match serde_json::to_vec(&value) {
            Ok(json) => json,
            Err(e) => {
                tracing::warn!("XMR scan-state save skipped: JSON serialization failed: {e}");
                return;
            }
        };
        let blob = match keystore_core::vault::encrypt_file_with_key(
            &self.key,
            &json,
            sync::SCAN_STATE_AAD,
        ) {
            Ok(blob) => blob,
            Err(e) => {
                tracing::warn!("XMR scan-state save skipped: encryption failed: {e}");
                return;
            }
        };
        if let Err(e) = write_private_atomic(&self.path, &blob) {
            tracing::warn!("XMR scan-state save failed ({}): {e}", self.path.display());
        }
    }
}

/// Write `data` to `path` atomically: create parent dirs, write a same-dir
/// temp file created with mode 0600 (Unix), fsync, rename over `path`, and
/// remove the temp file if any step fails.
fn write_private_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("xmr-scan-state.enc");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(
        ".{file_name}.tmp-{}-{nanos}-{counter}",
        std::process::id()
    ));

    let result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

/// Outpoints selected by the most recent successful `build_transaction` for a
/// network, awaiting broadcast confirmation before being marked spent.
#[derive(Clone, Debug)]
pub(crate) struct PendingSpend {
    /// Account address whose scan-cache `spent` set receives the outpoints.
    pub(crate) address: String,
    /// Selected `(txid, output_index)` inputs.
    pub(crate) outpoints: Vec<([u8; 32], u32)>,
}
static XMR_NETWORKS: LazyLock<[NetworkSpec; 4]> = LazyLock::new(|| {
    [
        NetworkSpec {
            id: String::from("monero"),
            name: String::from("Monero Mainnet"),
            symbol: String::from("XMR"),
            decimals: 12,
            is_testnet: false,
        },
        NetworkSpec {
            id: String::from("monero-stagenet"),
            name: String::from("Monero Stagenet"),
            symbol: String::from("XMR"),
            decimals: 12,
            is_testnet: true,
        },
        NetworkSpec {
            id: String::from("monero-testnet"),
            name: String::from("Monero Testnet"),
            symbol: String::from("XMR"),
            decimals: 12,
            is_testnet: true,
        },
        NetworkSpec {
            id: String::from("monero-regtest"),
            name: String::from("Monero Regtest"),
            symbol: String::from("XMR"),
            decimals: 12,
            is_testnet: true,
        },
    ]
});

impl XmrPlugin {
    fn with_optional_proxy(socks5_proxy: Option<String>) -> Self {
        Self {
            socks5_proxy: std::sync::RwLock::new(
                socks5_proxy
                    .as_deref()
                    .and_then(wallet_plugin::normalize_socks5_proxy),
            ),
            daemon_urls: Arc::new(default_daemon_urls()),
            view_key_cache: Arc::new(Mutex::new(HashMap::new())),
            scan_cache: Arc::new(Mutex::new(HashMap::new())),
            scan_state: None,
            pending_spend: Arc::new(Mutex::new(HashMap::new())),
            sync_mode: XmrSyncMode::Local,
        }
    }

    pub fn new() -> Self {
        Self::with_optional_proxy(None)
    }

    pub fn with_proxy(socks5_proxy: Option<String>) -> Self {
        Self::with_optional_proxy(socks5_proxy)
    }

    pub fn with_tor(socks_port: u16) -> Self {
        Self::with_optional_proxy(Some(format!("socks5h://127.0.0.1:{socks_port}")))
    }

    /// Persist the local-scanner cache encrypted with `key` at `path`, and
    /// restore any existing state immediately.
    ///
    /// A missing file starts empty; an unreadable/undecryptable/corrupt file
    /// logs a warning and also starts empty so persistence failure never
    /// bricks the plugin. Every later cache mutation saves the whole map
    /// atomically with mode 0600.
    pub fn with_scan_state(mut self, path: impl Into<PathBuf>, key: [u8; 32]) -> Self {
        let persistence = ScanStatePersistence {
            path: path.into(),
            key,
        };
        let restored = persistence.load();
        match self.scan_cache.lock() {
            Ok(mut cache) => *cache = restored,
            Err(e) => tracing::warn!("XMR scan-state restore skipped: cache lock poisoned: {e}"),
        }
        self.scan_state = Some(persistence);
        self
    }

    /// Snapshot the scan cache under a brief lock and persist it if configured.
    /// The lock is dropped before any file I/O; failures are logged, never fatal.
    pub(crate) fn save_scan_state(&self) {
        let Some(persistence) = self.scan_state.as_ref() else {
            return;
        };
        let snapshot = match self.scan_cache.lock() {
            Ok(cache) => cache.clone(),
            Err(e) => {
                tracing::warn!("XMR scan-state save skipped: cache lock poisoned: {e}");
                return;
            }
        };
        persistence.save(&snapshot);
    }

    /// No-op retained for API compatibility: as of the XMR send
    /// path and all reads run on the local view-key scanner, so `monero-wallet-rpc`
    /// is never contacted and this URL is ignored.
    pub fn with_wallet_rpc(self, _url: impl Into<String>) -> Self {
        self
    }

    /// Opt into the monero-lws Light Wallet Server backend for balance and
    /// transaction history. The account's view key is sent to this server;
    /// local scanning stays the default when this is not called.
    pub fn with_lws(mut self, url: impl Into<String>) -> Self {
        self.sync_mode = XmrSyncMode::LightWallet { url: url.into() };
        self
    }

    /// Select the balance/history backend explicitly (default [`XmrSyncMode::Local`]).
    pub fn with_sync_mode(mut self, mode: XmrSyncMode) -> Self {
        self.sync_mode = mode;
        self
    }

    /// Override the daemon JSON-RPC endpoints for a network with an ordered fallback list.
    /// On a failed call the plugin tries the next URL in the list.
    pub fn with_daemon_urls(
        mut self,
        network: impl Into<String>,
        urls: impl IntoIterator<Item = String>,
    ) -> Self {
        Arc::make_mut(&mut self.daemon_urls).insert(network.into(), urls.into_iter().collect());
        self
    }
}

impl Default for XmrPlugin {
    fn default() -> Self {
        Self::new()
    }
}

// ── WalletPlugin implementation ─────────────────────────────────────────────

#[async_trait]
impl WalletPlugin for XmrPlugin {
    fn id(&self) -> &'static str {
        "xmr"
    }
    fn name(&self) -> &'static str {
        "Monero"
    }
    fn supported_networks(&self) -> &[NetworkSpec] {
        &*XMR_NETWORKS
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
            description: "Monero — private fungible cryptocurrency. CLSAG ring signatures, BIP-44 key derivation, daemon RPC integration",
            author: "Gullbúr Enclave",
            homepage: "https://github.com/MarcusBrammeier/gullbur-enclave",
            repository: "https://github.com/MarcusBrammeier/gullbur-enclave",
            min_wallet_version: "0.1.0",
            tags: &["monero", "xmr", "clsag", "private", "fungible"],
        }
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
        let prefix = match network {
            "monero" => 0x12,          // Mainnet primary address
            "monero-stagenet" => 0x18, // Stagenet
            "monero-testnet" => 0x35,  // Testnet
            // monerod --regtest (fakechain) uses the mainnet address format.
            "monero-regtest" => 0x12,
            _ => return Err(PluginError::UnsupportedNetwork(network.into())),
        };

        // The signer derives spend/view keys; the plugin only ever sees public material.
        let path = crypto_core::signer_handle::KeyPath::monero(index);
        let keys = signer
            .monero_keys(&path)
            .await
            .map_err(|e| PluginError::Internal(format!("signer refused key derivation: {e}")))?;

        // The view secret is a view-only credential. Caching it lets the local
        // scanner (and the opt-in LWS backend) derive ownership; no spend key is
        // kept anywhere.
        let view_key = signer.monero_view_key(&path).await.map_err(|e| {
            PluginError::Internal(format!("signer refused view key derivation: {e}"))
        })?;
        let account_id = format!("xmr-{network}-{index}");
        if let Ok(mut cache) = self.view_key_cache.lock() {
            cache.insert(account_id.clone(), view_key.to_vec());
        }

        // Encode Monero address: network_byte || public_spend_key || public_view_key
        let mut addr_bytes = Vec::with_capacity(1 + 32 + 32);
        addr_bytes.push(prefix);
        addr_bytes.extend_from_slice(&keys.spend);
        addr_bytes.extend_from_slice(&keys.view);
        let addr = monero_address_encode(&addr_bytes)?;

        Ok(Account {
            id: account_id,
            network: network.into(),
            address: addr,
            path: Some(format!("m/44'/128'/0'/0/{index}")),
            label: None,
            index,
            watch_only: false,
            multisig: None,
            hardware: None,
        })
    }

    /// XMR constructs real transactions end to end: `send.rs` builds the
    /// unsigned envelope (outputs, BP+, RCT type-6), `sign_transaction_with`
    /// signs it via the handle, and `broadcast_transaction` relays it.
    fn builds_transactions(&self) -> bool {
        true
    }

    async fn build_transaction(
        &self,
        request: &TxRequest,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        // Validate the network first so an unsupported id never looks like a
        // configuration error.
        if !matches!(
            network,
            "monero" | "monero-stagenet" | "monero-testnet" | "monero-regtest"
        ) {
            return Err(PluginError::UnsupportedNetwork(network.into()));
        }
        // A new build invalidates any outpoints stashed by a previous build
        // that was never broadcast.
        self.clear_pending_spend(network)?;
        let daemon_urls = self
            .daemon_urls_for(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.into()))?;
        if daemon_urls.is_empty() {
            return Err(PluginError::NetworkError(
                "no daemon endpoints configured for this network".into(),
            ));
        }

        let amount = u64::try_from(request.amount).map_err(|_| {
            PluginError::Internal("XMR amount exceeds the u64 piconero range".into())
        })?;
        if amount == 0 {
            return Err(PluginError::Internal("XMR amount must be non-zero".into()));
        }

        // Recipient and sender must both be standard addresses for this network;
        // the sender's address also identifies the cached account (view secret).
        let (to_destination, _, _) = decode_standard_address(&request.to, network)?;
        let (account_index, view_secret, change_destination) =
            self.find_sending_account(network, &request.from)?;

        let client = self
            .build_client()
            .map_err(|e| PluginError::Internal(e.to_string()))?;

        // Fee rate in piconero per kB (request.fee_rate) or from the daemon's
        // get_fee_estimate `fees` priority table (low/normal/high).
        let fee_rate = self
            .fee_rate_for_request(&client, &daemon_urls, request)
            .await?;

        // Gather spendable own outputs from the local scanner cache (no
        // wallet-rpc): only outputs unlocked at the daemon tip and not already
        // spent by a transaction this process broadcast.
        let sending_account = Account {
            id: format!("xmr-{network}-{account_index}"),
            network: network.to_string(),
            address: request.from.trim().to_string(),
            path: None,
            label: None,
            index: account_index,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        let view_key = view_secret.to_bytes();
        let (scanned_outputs, tip, tip_time, spent) = self
            .scan_account_outputs(&sending_account, network, &view_key)
            .await?;
        let owned_outputs = self
            .collect_owned_outputs(
                &client,
                &daemon_urls,
                &scanned_outputs,
                tip,
                tip_time,
                &spent,
            )
            .await?;
        self.remember_global_indices(&sending_account.address, &owned_outputs)?;
        if owned_outputs.is_empty() {
            return Err(PluginError::Internal(format!(
                "no spendable XMR outputs found for account {account_index} on {network}"
            )));
        }

        let (mut selected, mut fee) = select_inputs_for_fee(&owned_outputs, amount, fee_rate)?;

        // Build once, measure the real serialized weight (+ BP+ clawback), and
        // rebuild with the measured fee at most once more.
        for round in 0..2 {
            let mut rings = Vec::with_capacity(selected.len());
            for owned in &selected {
                rings.push(self.fetch_ring_input(&client, &daemon_urls, owned).await?);
            }
            let params = send::BuildParams {
                inputs: rings,
                to: to_destination,
                amount,
                fee,
                change: change_destination,
                network: network.to_string(),
            };
            let mut rng = rand_core::OsRng;
            let (tx, envelope) = send::build_unsigned(&params, &mut rng)?;
            let envelope_bytes = envelope.to_bytes()?;
            let weight = scan::tx_weight_for_outputs(
                tx.serialize_prefix().len() + tx.serialize_rct_base().len(),
                tx.serialize_rct_prunable().len(),
                tx.vout.len(),
            );
            let measured_fee = scan::fee_from_weight(weight, fee_rate);
            if round == 1 || measured_fee == fee {
                let outpoints: Vec<([u8; 32], u32)> =
                    selected.iter().map(|output| output.outpoint()).collect();
                self.stash_pending_spend(network, &sending_account.address, outpoints)?;
                return Ok(envelope_bytes);
            }
            // Re-select with the measured fee so the change amount covers it;
            // if the heavier weight pulled in more inputs, re-estimate the fee
            // for the new input count before the final build.
            let new_selected = scan::select_inputs(&owned_outputs, amount, measured_fee)?;
            let same_inputs = new_selected.len() == selected.len()
                && new_selected
                    .iter()
                    .zip(&selected)
                    .all(|(left, right)| left.outpoint() == right.outpoint());
            fee = if same_inputs {
                measured_fee
            } else {
                scan::fee_from_weight(scan::estimate_tx_weight(new_selected.len(), 2), fee_rate)
            };
            selected = new_selected;
        }
        Err(PluginError::Internal(
            "failed to build an XMR transaction in two rounds".into(),
        ))
    }

    async fn sign_transaction_with(
        &self,
        tx: &[u8],
        signer: &dyn crypto_core::signer_handle::SignerHandle,
        account_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        // `tx` is the internal staging envelope from `build_transaction`; the
        // signer handle fills key images/pseudo-outs/CLSAGs and the result is
        // self-verified before a serialized binary type-6 transaction is returned.
        let signed = send::sign_transaction_envelope(tx, signer, account_index, network).await?;
        // Cache the signed inputs' key images against the stashed outpoints so
        // a later balance/scan can detect the spend via the daemon's
        // `is_key_image_spent` even if broadcast happened elsewhere.
        if let Ok(parsed) = tx_format::Transaction::deserialize(&signed)
            && let Some(pending) = self.peek_pending_spend(network)?
            && pending.outpoints.len() == parsed.vin.len()
        {
            let mut cache = self
                .scan_cache
                .lock()
                .map_err(|e| PluginError::Internal(format!("scan cache lock: {e}")))?;
            let entry = cache.entry(pending.address.clone()).or_default();
            for (outpoint, input) in pending.outpoints.iter().zip(parsed.vin.iter()) {
                if input.k_image != [0u8; 32] {
                    entry.known_key_images.insert(*outpoint, input.k_image);
                }
            }
            drop(cache);
            self.save_scan_state();
        }
        Ok(signed)
    }

    async fn broadcast_transaction(&self, tx: &[u8], network: &str) -> Result<String, PluginError> {
        // Never relay a staging envelope: only a fully signed RCT type-6 binary
        // transaction is broadcastable. Parsing also catches truncated bytes.
        tx_format::Transaction::deserialize(tx).map_err(|e| {
            PluginError::BroadcastFailed(format!(
                "refusing to broadcast a malformed XMR transaction (staging envelopes are internal and never broadcastable): {e}"
            ))
        })?;

        let client = self
            .build_client()
            .map_err(|e| PluginError::Internal(e.to_string()))?;
        let urls = self
            .daemon_urls_for(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.into()))?;
        // Take the build-time stash: the selected outpoints are only marked
        // spent if the daemon accepts the transaction below. Any failure path
        // drops the stash without marking.
        let pending_spend = self.take_pending_spend(network)?;
        let tx_hex = hex::encode(tx);
        // monerod `send_raw_transaction`: a URI endpoint (POST
        // /send_raw_transaction with `{tx_as_hex}`), not a JSON-RPC method on
        // 0.18; result {status: "OK", tx_hash: "<hex txid>"} (failure: status
        // != OK + reason).
        let body = serde_json::json!({ "tx_as_hex": tx_hex });
        let result = scan::post_daemon_uri(&client, &urls, "/send_raw_transaction", &body).await?;

        let Some(status) = result.get("status").and_then(|v| v.as_str()) else {
            return Err(PluginError::BroadcastFailed(format!(
                "broadcast response missing 'status' field (refusing to treat it as accepted): {result}"
            )));
        };

        if status != "OK" {
            let reason = result
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            if reason.contains("double") || reason.contains("double_spend") {
                return Err(PluginError::BroadcastFailed(format!(
                    "double spend detected: {reason}"
                )));
            }
            return Err(PluginError::BroadcastFailed(format!(
                "broadcast failed: status={status}, reason={reason}, response={result}"
            )));
        }

        // The daemon accepted the raw tx: record the stashed outpoints as
        // spent so the next build from this process does not reuse them.
        if let Some(pending) = pending_spend {
            self.record_spent(&pending.address, &pending.outpoints)?;
        }

        // monerod's `/send_raw_transaction` response carries only the status
        // flags (no tx_hash), so the txid is derived from the raw transaction
        // bytes when the daemon does not return one.
        let tx_hash = match result
            .get("tx_hash")
            .and_then(|v| v.as_str())
            .filter(|hash| !hash.is_empty())
        {
            Some(hash) => hash.to_string(),
            None => {
                let parsed = tx_format::Transaction::deserialize(tx).map_err(|e| {
                    PluginError::BroadcastFailed(format!(
                        "daemon accepted the tx but it cannot be hashed: {e}"
                    ))
                })?;
                hex::encode(parsed.transaction_hash())
            }
        };
        Ok(tx_hash)
    }

    async fn get_balance(&self, account: &Account, network: &str) -> Result<Balance, PluginError> {
        match &self.sync_mode {
            // Default: daemon-only local scanner (view secret stays local).
            XmrSyncMode::Local => {
                // Balance comes from the local view-key scanner (daemon-only, no wallet-rpc).
                let view_key = self.view_key_for(account, network)?.ok_or_else(|| {
                    PluginError::NetworkError(
                        "XMR account not fully initialized — create the account first via the wallet"
                            .into(),
                    )
                })?;
                let (outputs, tip, tip_time, spent) = self
                    .scan_account_outputs(account, network, &view_key)
                    .await?;
                // Semantics match the LWS backend (balance_from_address_info):
                // `confirmed` = total unspent balance (all owned outputs, whether
                // unlocked or still locked), `unconfirmed` = the not-yet-spendable
                // locked portion (confirmed - unlocked). Spendable = confirmed -
                // unconfirmed. The old code put `unlocked` into `unconfirmed`.
                let confirmed = sync::confirmed_piconero(&outputs, &spent);
                let unlocked = sync::unlocked_piconero(&outputs, tip, tip_time, &spent);
                let unconfirmed = confirmed.saturating_sub(unlocked);
                Ok(Balance {
                    confirmed: confirmed.to_string(),
                    unconfirmed: unconfirmed.to_string(),
                    unit: "XMR".into(),
                })
            }
            // Opt-in: monero-lws sees the address + view key (no wallet-rpc).
            XmrSyncMode::LightWallet { url } => {
                let view_key_hex = self
                    .view_key_hex_for(account, network)?
                    .ok_or_else(|| {
                        PluginError::NetworkError(
                            "XMR account not fully initialized — create the account first via the wallet"
                                .into(),
                        )
                    })?;
                let proxy = self.proxy_url();
                let client = lws::LwsClient::new(url, proxy.as_deref())?;
                // LWS only answers /get_address_info for accounts it tracks;
                // /login registration is idempotent for existing accounts.
                client.add_account(&account.address, &view_key_hex).await?;
                let info = client.address_info(&account.address, &view_key_hex).await?;
                Ok(lws::balance_from_address_info(&info))
            }
        }
    }

    async fn get_transaction_history(
        &self,
        account: &Account,
        network: &str,
        limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        match &self.sync_mode {
            // Default: the same local scanner cache (incoming outputs only).
            XmrSyncMode::Local => {
                // History comes from the same local scanner cache (incoming
                // outputs only). Spent outputs remain listed as incoming
                // transaction history; only balance/spendable exclude them.
                let Some(view_key) = self.view_key_for(account, network)? else {
                    return Ok(vec![]);
                };
                let (outputs, tip, _tip_time, _spent) = self
                    .scan_account_outputs(account, network, &view_key)
                    .await?;
                let mut records = sync::group_transaction_records(&outputs, &account.address, tip);
                records.truncate(limit as usize);
                Ok(records)
            }
            // Opt-in: monero-lws sees the address + view key (no wallet-rpc).
            XmrSyncMode::LightWallet { url } => {
                let Some(view_key_hex) = self.view_key_hex_for(account, network)? else {
                    return Ok(vec![]);
                };
                let proxy = self.proxy_url();
                let client = lws::LwsClient::new(url, proxy.as_deref())?;
                client.add_account(&account.address, &view_key_hex).await?;
                let state = client
                    .address_txs_state(&account.address, &view_key_hex)
                    .await?;
                let mut records = lws::txs_to_records(
                    &state.transactions,
                    &account.address,
                    state.blockchain_height,
                );
                records.truncate(limit as usize);
                Ok(records)
            }
        }
    }

    async fn estimate_fee(&self, _t: &[u8], network: &str) -> Result<FeeEstimate, PluginError> {
        let client = self
            .build_client()
            .map_err(|e| PluginError::Internal(e.to_string()))?;
        let urls = self
            .daemon_urls_for(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.into()))?;
        let params = serde_json::json!({});
        let result = daemon_rpc_with(&client, &urls, "get_fee_estimate", params).await?;
        if let Some(status) = result.get("status").and_then(|v| v.as_str())
            && !status.eq_ignore_ascii_case("OK")
        {
            return Err(PluginError::NetworkError(format!(
                "daemon get_fee_estimate failed: {status}"
            )));
        }

        // `get_fee_estimate` reports piconero **per byte** in `fee_per_byte`
        // (and `fees` priority table), or per kB in `fee_per_kb`. The old code
        // read a non-existent `fee` field, defaulted to 20000, and labelled it
        // "piconero" as a whole-tx fee — off by ~1024x. Return piconero/byte
        // rates with an explicit unit; `fee_per_kb` is converted down.
        let per_byte = if let Some(fees) = result.get("fees").and_then(|v| v.as_array()) {
            let table: Vec<u64> = fees.iter().filter_map(|v| v.as_u64()).collect();
            if table.is_empty() {
                None
            } else {
                // fees[0]=low, [1]=normal/medium, [2]=high
                let normal = table[table.len().min(1)];
                let fast = table
                    .get(2)
                    .copied()
                    .unwrap_or_else(|| normal.saturating_mul(2));
                let slow = table[0].max(1);
                return Ok(FeeEstimate {
                    fast: fast.to_string(),
                    medium: normal.to_string(),
                    slow: slow.to_string(),
                    unit: "piconero/byte".into(),
                });
            }
        } else {
            None
        };
        let per_byte = match per_byte {
            Some(v) => v,
            None => {
                if let Some(v) = result.get("fee_per_byte").and_then(|v| v.as_u64()) {
                    v
                } else if let Some(v) = result.get("fee").and_then(|v| v.as_u64()) {
                    v
                } else if let Some(v) = result.get("fee_per_kb").and_then(|v| v.as_u64()) {
                    v.div_ceil(1024)
                } else {
                    return Err(PluginError::NetworkError(
                        "get_fee_estimate response has no fee fields".into(),
                    ));
                }
            }
        };
        if per_byte == 0 {
            return Err(PluginError::NetworkError(
                "get_fee_estimate returned a zero fee rate".into(),
            ));
        }

        Ok(FeeEstimate {
            fast: per_byte.saturating_mul(2).to_string(),
            medium: per_byte.to_string(),
            slow: (per_byte / 2).max(1).to_string(),
            unit: "piconero/byte".into(),
        })
    }

    async fn validate_address(&self, addr: &str, network: &str) -> Result<bool, PluginError> {
        // A valid Monero address decodes to: network_byte || spend_key(32) || view_key(32)
        // followed by a 4-byte keccak256 checksum. We verify the checksum, not just the
        // length/prefix, so corrupted or garbage addresses are rejected.
        let Some(decoded) = base58_decode_bytes(addr) else {
            return Ok(false);
        };
        // Standard and subaddress: 1 + 32 + 32 + 4 = 69 bytes. Integrated
        // address: 1 + 32 + 32 + 8-byte payment id + 4 = 77 bytes.
        if decoded.len() != 69 && decoded.len() != 77 {
            return Ok(false);
        }

        // Split off the 4-byte checksum
        let (payload, checksum) = decoded.split_at(decoded.len() - 4);
        let Some(&prefix) = payload.first() else {
            return Ok(false);
        };

        // Monero address prefixes (src/cryptonote_config.h):
        //   mainnet:  standard 18 (0x12), integrated 19 (0x13), subaddress 42 (0x2a)
        //   stagenet: standard 24 (0x18), integrated 25 (0x19), subaddress 36 (0x24)
        //   testnet:  standard 53 (0x35), integrated 54 (0x36), subaddress 63 (0x3f)
        // monerod --regtest (fakechain) uses the mainnet address format.
        // Integrated addresses carry the 8-byte payment id (77-byte payload);
        // standard and subaddress addresses are 69 bytes.
        let net_ok = match network {
            "monero" | "monero-regtest" => match decoded.len() {
                69 => matches!(prefix, 18 | 42),
                77 => prefix == 19,
                _ => false,
            },
            "monero-stagenet" => match decoded.len() {
                69 => matches!(prefix, 24 | 36),
                77 => prefix == 25,
                _ => false,
            },
            "monero-testnet" => match decoded.len() {
                69 => matches!(prefix, 53 | 63),
                77 => prefix == 54,
                _ => false,
            },
            _ => false,
        };
        if !net_ok {
            return Ok(false);
        }

        // Verify keccak256(payload)[..4] == checksum
        use sha3::Digest;
        let mut hasher = sha3::Keccak256::new();
        hasher.update(payload);
        let digest: [u8; 32] = hasher.finalize().into();
        Ok(&digest[..4] == checksum)
    }
}
