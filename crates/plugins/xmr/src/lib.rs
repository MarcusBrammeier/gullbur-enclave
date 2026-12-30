//! plugin-xmr — Monero blockchain plugin.
//! Implements `WalletPlugin` with Monero key derivation via Serai's monero-primitives.
//!
//! Phase 1: Key derivation + daemon RPC stubs.
//! Phase 2: CLSAG signing via monero-clsag-mirror with decoy selection.

use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use wallet_plugin::{
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TxRecord, TxRequest,
    WalletPlugin,
};

// ── Serai Monero primitives ────────────────────────────────────────────────
use crate::decoy_selector::fetch_and_build_ring;
use crypto_core::monero::hash_to_point;
use crypto_core::monero::keccak256_to_scalar;
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;

mod decoy_selector;
pub mod lws;
pub mod scan;
pub mod send;
pub mod sync;
pub mod tx_format;

pub use send::{BuildParams, Envelope, EnvelopeInput, RingInput, build_unsigned};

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
    socks5_proxy: std::sync::RwLock<Option<String>>,
    /// Ordered fallback daemon JSON-RPC endpoints per network.
    /// Each network maps to a list; on a failed call we try the next entry.
    daemon_urls: Arc<std::collections::HashMap<String, Vec<String>>>,
    /// Cache of derived key entropy by account ID — the local scanner and the
    /// opt-in LWS backend use it; the spend secret never leaves the signer.
    view_key_cache: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    /// In-memory local-scanner state per account address,
    /// including the best-effort spent-outpoint set.
    scan_cache: Arc<Mutex<HashMap<String, sync::ScanCache>>>,
    /// Encrypted on-disk persistence for `scan_cache`, when
    /// configured via [`XmrPlugin::with_scan_state`]. `None` keeps the cache
    /// in memory only.
    scan_state: Option<ScanStatePersistence>,
    /// Outpoints selected by the last successful build, per network, waiting
    /// for an accepted broadcast to be marked spent.
    pending_spend: Arc<Mutex<HashMap<String, PendingSpend>>>,
    /// Balance/history backend selection.
    sync_mode: XmrSyncMode,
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
struct PendingSpend {
    /// Account address whose scan-cache `spent` set receives the outpoints.
    address: String,
    /// Selected `(txid, output_index)` inputs.
    outpoints: Vec<([u8; 32], u32)>,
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

/// Default daemon JSON-RPC endpoints per network (verified live 2026-08).
fn default_daemon_urls() -> std::collections::HashMap<String, Vec<String>> {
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
fn daemon_urls_from_env(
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

    fn proxy_url(&self) -> Option<String> {
        match self.socks5_proxy.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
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
    fn save_scan_state(&self) {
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

    /// No-op retained for API compatibility: the XMR send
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

    /// The candidate daemon endpoints for a network (for RPC + failover).
    ///
    /// `GULLBUR_XMR_DAEMON_OVERRIDE`, when set and non-empty, points every
    /// network at that single endpoint (used by a local regtest node).
    fn daemon_urls_for(&self, network: &str) -> Option<Vec<String>> {
        daemon_urls_from_env(
            std::env::var("GULLBUR_XMR_DAEMON_OVERRIDE").ok(),
            network,
            &self.daemon_urls,
        )
    }

    fn build_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
        if let Some(proxy_url) = self.proxy_url() {
            builder = builder.proxy(reqwest::Proxy::all(&proxy_url)?);
        }
        builder.build()
    }
}

impl Default for XmrPlugin {
    fn default() -> Self {
        Self::new()
    }
}

// ── Monero key derivation (monero-primitives) ───────────────────────────────

/// A Monero spend key — a 256-bit scalar reduced mod l.
#[derive(Clone, Debug, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SpendKey {
    scalar: Scalar,
}

impl SpendKey {
    /// Derive a spend key from seed bytes and an account index.
    ///
    /// Monero key derivation: spend_key = keccak256(seed || varint(index)) mod l.
    pub fn from_seed(entropy: &[u8], index: u32) -> Self {
        let mut preimage = entropy.to_vec();
        // Monero-style varint encoding for the index
        write_varint(&mut preimage, index as u64);
        let scalar = keccak256_to_scalar(&preimage);
        Self { scalar }
    }

    /// Get the raw scalar bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.scalar.to_bytes()
    }

    /// Derive the public spend key: spend_key * G.
    pub fn public_spend_key(&self) -> EdwardsPoint {
        self.scalar * ED25519_BASEPOINT_POINT
    }

    /// Derive the view key from the spend key.
    ///
    /// Monero: `view_key = sc_reduce32(keccak256(spend_key_bytes))` — the
    /// reduced hash of the spend secret, with **no** `8⁻¹` scaling. Matches
    /// `crypto-core`'s `monero_view_scalar` (`keccak256(spend) mod l`).
    pub fn view_key(&self) -> ViewKey {
        let view_scalar = keccak256_to_scalar(&self.scalar.to_bytes());
        ViewKey {
            scalar: view_scalar,
        }
    }

    /// Compute the key image for this spend key.
    ///
    /// key_image = spend_key * H_p(public_spend_key)
    pub fn key_image(&self) -> EdwardsPoint {
        let public = self.public_spend_key();
        let hp = hash_to_point(public.compress().to_bytes());
        self.scalar * hp
    }
}

/// A Monero view key — derived from the spend key.
#[derive(Clone, Debug, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ViewKey {
    scalar: Scalar,
}

impl ViewKey {
    /// Get the raw scalar bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.scalar.to_bytes()
    }

    /// Derive the public view key: view_key * G.
    pub fn public_view_key(&self) -> EdwardsPoint {
        self.scalar * ED25519_BASEPOINT_POINT
    }
}

/// Encode a u64 as a Monero-style varint into a Vec<u8>.
fn write_varint(buf: &mut Vec<u8>, value: u64) {
    let mut v = value;
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if v == 0 {
            break;
        }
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
async fn daemon_rpc_with(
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

/// Decode a Monero-style base58 string (block-based, matching `base58_encode`).
/// Returns `None` on invalid characters, empty input, or a malformed block length.
///
/// Mirrors `base58_encode`: leading `'1'` chars map to leading zero bytes, then the
/// significant data is grouped into 11-char blocks (each → 8 bytes) with a final
/// 2–10-char block (each → 1–7 bytes) per Monero's block table.
fn base58_decode_bytes(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    if s.is_empty() {
        return None;
    }
    let bytes: Vec<u8> = s.bytes().collect();
    if bytes.iter().any(|&b| !ALPHABET.contains(&b)) {
        return None;
    }
    fn digit(c: u8) -> u64 {
        match c {
            b'1'..=b'9' => (c - b'1') as u64,
            b'A'..=b'H' => (c - b'A' + 9) as u64,
            b'J'..=b'N' => (c - b'J' + 17) as u64,
            b'P'..=b'Z' => (c - b'P' + 22) as u64,
            b'a'..=b'k' => (c - b'a' + 33) as u64,
            b'm'..=b'z' => (c - b'm' + 44) as u64,
            _ => u64::MAX, // 'O','I','l' are the excluded four — unreachable after alphabet check
        }
    }

    // Leading '1' chars → leading zero bytes
    let leading_ones = bytes.iter().take_while(|&&b| b == b'1').count();

    let mut out: Vec<u8> = vec![0u8; leading_ones];
    let significant = &bytes[leading_ones..];

    // Process full 11-char blocks → 8 bytes each. Arithmetic is checked: an
    // 11-char block can encode a value above 2^64-1 (58^11 > u64::MAX), and a
    // wrapping multiply/add would silently decode garbage. Reject instead.
    let mut i = 0;
    while significant.len() - i >= 11 {
        let block = &significant[i..i + 11];
        let mut value: u128 = 0;
        for &c in block {
            value = value
                .checked_mul(58)
                .and_then(|v| v.checked_add(u128::from(digit(c))))?;
            if value > u128::from(u64::MAX) {
                return None;
            }
        }
        out.extend_from_slice(&(value as u64).to_be_bytes());
        i += 11;
    }

    // Final partial block (2,3,5,6,7,8,10 chars → 1,2,3,4,5,6,7 bytes)
    let rem = significant.len() - i;
    if rem > 0 {
        // The only valid remainder lengths are those produced by the encoder.
        if ![2usize, 3, 5, 6, 7, 8, 10].contains(&rem) {
            return None;
        }
        let block = &significant[i..];
        let mut value: u128 = 0;
        for &c in block {
            value = value
                .checked_mul(58)
                .and_then(|v| v.checked_add(u128::from(digit(c))))?;
        }
        let nbytes = match rem {
            2 => 1,
            3 => 2,
            5 => 3,
            6 => 4,
            7 => 5,
            8 => 6,
            10 => 7,
            _ => unreachable!(),
        };
        // Reject a non-canonical final block whose value overflows the output
        // width (it could not have been produced by `base58_encode`).
        let max = 1u128 << (nbytes * 8);
        if value >= max {
            return None;
        }
        let be = (value as u64).to_be_bytes();
        out.extend_from_slice(&be[8 - nbytes..]);
    }

    Some(out)
}

/// Blocks scanned back from the current tip on a fresh local scan.
///
/// The vault creates its own XMR accounts, so their outputs arrive after
/// creation; scanning from `tip - lookback` keeps the first scan short over
/// remote nodes instead of replaying the chain from a fixed height. The scan
/// state is cached in memory and persisted encrypted with the device
/// key, so later queries and restarts only scan new blocks.
const RESTORE_LOOKBACK_BLOCKS: u64 = 1_000;

/// Configured fresh-scan lookback window. Defaults to
/// [`RESTORE_LOOKBACK_BLOCKS`] but can be overridden with
/// `GULLBUR_XMR_LOOKBACK_BLOCKS`; accounts that have scanned before use their
/// persisted `start_height` instead.
fn restore_lookback_blocks() -> u64 {
    std::env::var("GULLBUR_XMR_LOOKBACK_BLOCKS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(RESTORE_LOOKBACK_BLOCKS)
}

/// Parse a `GULLBUR_XMR_SCAN_FROM` override value (non-empty decimal height).
fn parse_scan_from(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok()
}

/// Decode and validate a **standard** Monero address for `network`:
/// `prefix || spend_pub || view_pub || keccak256(prefix‖spend‖view)[..4]`.
///
/// Subaddress and integrated addresses are rejected rather than silently
/// mishandled by the standard-address tx-pubkey rule.
fn decode_standard_address(
    address: &str,
    network: &str,
) -> Result<(crypto_core::monero_tx::Destination, [u8; 32], [u8; 32]), PluginError> {
    let expected_prefix = match network {
        "monero" => 18u8,
        "monero-stagenet" => 24u8,
        "monero-testnet" => 53u8,
        "monero-regtest" => 18u8,
        _ => return Err(PluginError::UnsupportedNetwork(network.into())),
    };
    let decoded = base58_decode_bytes(address.trim())
        .ok_or_else(|| PluginError::InvalidAddress("not a valid Monero base58 address".into()))?;
    if decoded.len() != 69 {
        return Err(PluginError::InvalidAddress(format!(
            "XMR send supports standard addresses only (expected 69 decoded bytes, got {})",
            decoded.len()
        )));
    }
    let (payload, checksum) = decoded.split_at(decoded.len() - 4);
    let Some(&prefix) = payload.first() else {
        return Err(PluginError::InvalidAddress("empty address payload".into()));
    };
    if prefix != expected_prefix {
        return Err(PluginError::InvalidAddress(format!(
            "address prefix {prefix:#04x} is not a {network} standard address (expected {expected_prefix:#04x}; subaddress/integrated addresses are not supported)"
        )));
    }
    use sha3::Digest;
    let mut hasher = sha3::Keccak256::new();
    hasher.update(payload);
    let digest: [u8; 32] = hasher.finalize().into();
    if &digest[..4] != checksum {
        return Err(PluginError::InvalidAddress(
            "address checksum mismatch".into(),
        ));
    }
    let mut spend_bytes = [0u8; 32];
    spend_bytes.copy_from_slice(&payload[1..33]);
    let mut view_bytes = [0u8; 32];
    view_bytes.copy_from_slice(&payload[33..65]);
    let spend = CompressedEdwardsY(spend_bytes)
        .decompress()
        .ok_or_else(|| {
            PluginError::InvalidAddress("address spend public key is not a valid point".into())
        })?;
    let view = CompressedEdwardsY(view_bytes).decompress().ok_or_else(|| {
        PluginError::InvalidAddress("address view public key is not a valid point".into())
    })?;
    Ok((
        crypto_core::monero_tx::Destination::standard(spend, view),
        spend_bytes,
        view_bytes,
    ))
}

/// Decode a standard Monero address into its compressed spend and view public
/// keys for callers that only need the public keys (the bundled LWS backend).
///
/// `network_hint` is `"monero"`, `"monero-stagenet"`, `"monero-testnet"`,
/// `"monero-regtest"`, or empty to infer the network from the address prefix
/// (mainnet/regtest `0x12`, stagenet `0x18`, testnet `0x35`). The checksum is
/// verified and subaddress / integrated addresses are rejected, same as the
/// send path.
pub fn decode_standard_address_pub(
    address: &str,
    network_hint: &str,
) -> Result<([u8; 32], [u8; 32]), PluginError> {
    let network = if network_hint.trim().is_empty() {
        let decoded = base58_decode_bytes(address.trim()).ok_or_else(|| {
            PluginError::InvalidAddress("not a valid Monero base58 address".into())
        })?;
        let prefix = decoded.first().copied().unwrap_or(0);
        match prefix {
            18 => "monero",
            24 => "monero-stagenet",
            53 => "monero-testnet",
            other => {
                return Err(PluginError::InvalidAddress(format!(
                    "unsupported Monero address prefix {other:#04x} (expected mainnet/regtest 0x12, stagenet 0x18 or testnet 0x35)"
                )));
            }
        }
    } else {
        network_hint.trim()
    };
    let (_destination, spend_bytes, view_bytes) = decode_standard_address(address, network)?;
    Ok((spend_bytes, view_bytes))
}

/// Deterministically select inputs and settle the estimated fee for the
/// resulting input/output count. The fee is `fee_from_weight(estimate_tx_weight)`
/// iterated to a fixed point (bounded), then `select_inputs` covers
/// `amount + fee`.
fn select_inputs_for_fee(
    outputs: &[scan::OwnedOutput],
    amount: u64,
    fee_rate: u64,
) -> Result<(Vec<scan::OwnedOutput>, u64), PluginError> {
    let mut fee = scan::fee_from_weight(scan::estimate_tx_weight(1, 2), fee_rate);
    for _ in 0..4 {
        let selected = scan::select_inputs(outputs, amount, fee)?;
        let total: u128 = selected
            .iter()
            .try_fold(0u128, |acc, output| {
                acc.checked_add(u128::from(output.amount))
            })
            .ok_or_else(|| PluginError::Internal("input amount sum overflowed".into()))?;
        let _ = total
            .checked_sub(u128::from(amount))
            .and_then(|rest| rest.checked_sub(u128::from(fee)));
        let n_outputs = 2; // HF12: always recipient + change (change can be zero)
        let next = scan::fee_from_weight(
            scan::estimate_tx_weight(selected.len(), n_outputs),
            fee_rate,
        );
        if next == fee {
            return Ok((selected, fee));
        }
        fee = next;
    }
    let selected = scan::select_inputs(outputs, amount, fee)?;
    Ok((selected, fee))
}

/// Fill `global_index` on outputs that lack one from the daemon's per-txid
/// output index lists. Outputs that already carry an index are left untouched;
/// a missing transaction list or out-of-range output index is an error. Pure.
fn apply_global_indices(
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
    fn spent_outpoints(&self, address: &str) -> Result<HashSet<([u8; 32], u32)>, PluginError> {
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
    fn stash_pending_spend(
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
    fn take_pending_spend(&self, network: &str) -> Result<Option<PendingSpend>, PluginError> {
        Ok(self
            .pending_spend
            .lock()
            .map_err(|e| PluginError::Internal(format!("pending spend lock: {e}")))?
            .remove(network))
    }

    /// Inspect the pending spend stash for `network` without removing it.
    fn peek_pending_spend(&self, network: &str) -> Result<Option<PendingSpend>, PluginError> {
        Ok(self
            .pending_spend
            .lock()
            .map_err(|e| PluginError::Internal(format!("pending spend lock: {e}")))?
            .get(network)
            .cloned())
    }

    /// Drop any pending spend stash for `network` (build restart / failure).
    fn clear_pending_spend(&self, network: &str) -> Result<(), PluginError> {
        self.take_pending_spend(network)?;
        Ok(())
    }

    /// Mark `outpoints` spent in `address`'s scan-cache entry (creating it if
    /// needed so the bookkeeping survives a cache miss) and persist the cache.
    fn record_spent(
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
    fn remember_global_indices(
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
    async fn scan_account_outputs(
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
    async fn refresh_spent_by_key_images(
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
    fn view_key_hex_for(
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
    fn view_key_for(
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
    fn find_sending_account(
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

    /// Determine the fee rate in piconero per kB from the request.
    async fn fee_rate_for_request(
        &self,
        client: &reqwest::Client,
        daemon_urls: &[String],
        request: &TxRequest,
    ) -> Result<u64, PluginError> {
        if let Some(rate) = request.fee_rate {
            if !rate.is_finite() || rate <= 0.0 || rate > u64::MAX as f64 {
                return Err(PluginError::Internal(format!(
                    "invalid XMR fee_rate {rate}: expected a positive piconero-per-kB rate"
                )));
            }
            return Ok(rate.ceil() as u64);
        }
        let level = request
            .fee_level
            .as_deref()
            .unwrap_or("normal")
            .to_ascii_lowercase();
        let priority_index = match level.as_str() {
            "low" | "slow" => 0usize,
            "normal" | "medium" => 1usize,
            "high" | "fast" => 2usize,
            other => {
                return Err(PluginError::Internal(format!(
                    "unsupported XMR fee_level '{other}' (expected low, normal or high)"
                )));
            }
        };
        let result = daemon_rpc_with(
            client,
            daemon_urls,
            "get_fee_estimate",
            serde_json::json!({}),
        )
        .await?;
        if let Some(fees) = result.get("fees").and_then(|v| v.as_array()) {
            let per_byte: Vec<u64> = fees.iter().filter_map(|v| v.as_u64()).collect();
            if !per_byte.is_empty() {
                let selected_index = priority_index.min(per_byte.len() - 1);
                return per_byte[selected_index]
                    .checked_mul(1024)
                    .ok_or_else(|| PluginError::Internal("XMR fee estimate overflow".into()));
            }
        }
        let base = scan::parse_fee_per_kb(&result)?;
        Ok(match priority_index {
            0 | 1 => base,
            _ => base.saturating_mul(2),
        })
    }

    /// Collect the spendable outputs of the sending account from the local
    /// scanner results: unlocked at `tip` and not already spent by a
    /// transaction this process broadcast. Global output indices (needed for
    /// ring offsets) are filled from the daemon for candidates that do not
    /// already carry one.
    async fn collect_owned_outputs(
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
    async fn fetch_ring_input(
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

// ── Monero address encoding (base58 with checksum) ─────────────────────────

/// Encode raw address bytes into a Monero base58 address string.
///
/// Format: network_byte || public_spend_key || public_view_key
/// With a 4-byte keccak256 checksum appended.
fn monero_address_encode(bytes: &[u8]) -> Result<String, PluginError> {
    use sha3::Digest;
    let mut hasher = sha3::Keccak256::new();
    hasher.update(bytes);
    let checksum: [u8; 32] = hasher.finalize().into();
    let mut raw = bytes.to_vec();
    raw.extend_from_slice(&checksum[..4]);
    base58_encode(&raw)
}

/// Encode bytes as base58 (Monero-style block-based algorithm).
///
/// Monero does NOT use Bitcoin's big-integer base58. Instead, it processes
/// the data in 8-byte blocks, each producing 11 base58 characters.
/// Reference: https://monerodocs.org/cryptography/base58/
fn base58_encode(data: &[u8]) -> Result<String, PluginError> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    if data.is_empty() {
        return Ok(String::new());
    }

    // Count leading zero bytes
    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();

    // Process the non-zero portion in 8-byte blocks
    let non_zero = &data[leading_zeros..];
    let mut result = String::new();

    // Add '1' for each leading zero byte
    for _ in 0..leading_zeros {
        result.push('1');
    }

    // Process full 8-byte blocks
    let full_blocks = non_zero.len() / 8;
    let remaining = non_zero.len() % 8;

    for block_idx in 0..full_blocks {
        let block_start = block_idx * 8;
        let block = &non_zero[block_start..block_start + 8];
        let mut value = u64::from_be_bytes(
            block
                .try_into()
                .expect("block slice is always 8 bytes as guarded by loop bounds"),
        );

        let mut block_chars = Vec::with_capacity(11);
        for _ in 0..11 {
            block_chars.push(ALPHABET[(value % 58) as usize]);
            value /= 58;
        }
        // Reverse because we extracted least-significant first
        for c in block_chars.into_iter().rev() {
            result.push(c as char);
        }
    }

    // Process remaining 1-7 bytes
    if remaining > 0 {
        let block_start = full_blocks * 8;
        let block = &non_zero[block_start..];
        let mut value = 0u64;
        for &b in block {
            value = (value << 8) | (b as u64);
        }

        // Number of base58 chars needed for r bytes: ceil(r * log2(256) / log2(58))
        // r=1→2, r=2→3, r=3→5, r=4→6, r=5→7, r=6→8, r=7→10
        let num_chars = match remaining {
            1 => 2,
            2 => 3,
            3 => 5,
            4 => 6,
            5 => 7,
            6 => 8,
            7 => 10,
            _ => 0,
        };

        let mut block_chars = Vec::with_capacity(num_chars);
        for _ in 0..num_chars {
            block_chars.push(ALPHABET[(value % 58) as usize]);
            value /= 58;
        }
        for c in block_chars.into_iter().rev() {
            result.push(c as char);
        }
    }

    Ok(result)
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_plugin::Capability;

    #[test]
    fn plugin_id_is_xmr() {
        assert_eq!(XmrPlugin::new().id(), "xmr");
    }

    #[test]
    fn supported_networks_count() {
        assert_eq!(XmrPlugin::new().supported_networks().len(), 4);
    }

    #[test]
    fn supported_networks_includes_monero_regtest_spec() {
        let plugin = XmrPlugin::new();
        let spec = plugin
            .supported_networks()
            .iter()
            .find(|spec| spec.id == "monero-regtest")
            .expect("monero-regtest must be advertised");
        assert_eq!(spec.name, "Monero Regtest");
        assert_eq!(spec.symbol, "XMR");
        assert_eq!(spec.decimals, 12);
        assert!(spec.is_testnet);
    }

    #[test]
    fn daemon_urls_from_env_override_and_defaults() {
        let mut defaults = std::collections::HashMap::new();
        defaults.insert(
            "monero-regtest".to_string(),
            vec!["http://127.0.0.1:18081/json_rpc".to_string()],
        );
        defaults.insert(
            "monero".to_string(),
            vec!["http://node.monerodevs.org:18089/json_rpc".to_string()],
        );

        // An override applies to every network, trimmed.
        assert_eq!(
            daemon_urls_from_env(
                Some("  http://127.0.0.1:19999/json_rpc \n".to_string()),
                "monero",
                &defaults,
            ),
            Some(vec!["http://127.0.0.1:19999/json_rpc".to_string()])
        );
        assert_eq!(
            daemon_urls_from_env(
                Some("http://127.0.0.1:19999/json_rpc".to_string()),
                "monero-regtest",
                &defaults,
            ),
            Some(vec!["http://127.0.0.1:19999/json_rpc".to_string()])
        );
        // Unset / blank override falls back to the per-network defaults.
        assert_eq!(
            daemon_urls_from_env(None, "monero-regtest", &defaults),
            Some(vec!["http://127.0.0.1:18081/json_rpc".to_string()])
        );
        assert_eq!(
            daemon_urls_from_env(Some("   ".to_string()), "monero", &defaults),
            Some(vec![
                "http://node.monerodevs.org:18089/json_rpc".to_string()
            ])
        );
        assert_eq!(daemon_urls_from_env(None, "dogecoin", &defaults), None);
    }

    #[test]
    fn default_daemon_urls_cover_all_networks() {
        let plugin = XmrPlugin::new();
        for net in ["monero", "monero-stagenet", "monero-testnet"] {
            let urls = plugin
                .daemon_urls_for(net)
                .expect("network should have a default");
            assert!(!urls.is_empty(), "{net} should have >= 1 endpoint");
            assert!(
                urls[0].contains("node.monerodevs.org"),
                "{net} default should use node.monerodevs.org, got {}",
                urls[0]
            );
        }
        let regtest = plugin
            .daemon_urls_for("monero-regtest")
            .expect("regtest defaults");
        assert_eq!(regtest, vec!["http://127.0.0.1:18081/json_rpc".to_string()]);
        // Stagenet has a second fallback node; mainnet/testnet stay single.
        let stagenet = plugin
            .daemon_urls_for("monero-stagenet")
            .expect("stagenet defaults");
        assert_eq!(
            stagenet,
            vec![
                "http://node.monerodevs.org:38089/json_rpc".to_string(),
                "http://stagenet.xmr-tw.org:38081/json_rpc".to_string(),
            ]
        );
        assert_eq!(plugin.daemon_urls_for("monero").expect("mainnet").len(), 1);
        assert_eq!(
            plugin
                .daemon_urls_for("monero-testnet")
                .expect("testnet")
                .len(),
            1
        );
    }

    #[test]
    fn daemon_urls_override_via_builder() {
        let plugin = XmrPlugin::new()
            .with_daemon_urls("monero", ["http://127.0.0.1:18089/json_rpc".to_string()])
            .with_daemon_urls(
                "monero-stagenet",
                [
                    "http://a.example/json_rpc".to_string(),
                    "http://b.example/json_rpc".to_string(),
                ],
            );

        let mainnet = plugin.daemon_urls_for("monero").unwrap();
        assert_eq!(mainnet, vec!["http://127.0.0.1:18089/json_rpc".to_string()]);

        // Ordered fallback list preserved
        let stagenet = plugin.daemon_urls_for("monero-stagenet").unwrap();
        assert_eq!(stagenet.len(), 2);
        assert_eq!(stagenet[0], "http://a.example/json_rpc");
        assert_eq!(stagenet[1], "http://b.example/json_rpc");

        // Un-overridden network keeps its default
        let testnet = plugin.daemon_urls_for("monero-testnet").unwrap();
        assert_eq!(testnet[0], "http://node.monerodevs.org:28089/json_rpc");
    }

    #[test]
    fn daemon_urls_for_unknown_network_is_none() {
        let plugin = XmrPlugin::new();
        assert!(plugin.daemon_urls_for("dogecoin").is_none());
    }

    #[test]
    fn daemon_rpc_with_empty_list_errors() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = reqwest::Client::new();
        let err = rt.block_on(async {
            daemon_rpc_with(&client, &[], "get_info", serde_json::json!({})).await
        });
        assert!(err.is_err(), "empty endpoint list must error");
        if let Err(PluginError::NetworkError(msg)) = err {
            assert!(msg.contains("no daemon endpoints"), "msg: {msg}");
        } else {
            panic!("expected NetworkError");
        }
    }

    #[test]
    fn test_spend_key_derivation_deterministic() {
        let seed = b"test-monero-seed-0001";
        let sk1 = SpendKey::from_seed(seed, 0);
        let sk2 = SpendKey::from_seed(seed, 0);
        assert_eq!(
            sk1.to_bytes(),
            sk2.to_bytes(),
            "same seed+index must produce same spend key"
        );
    }

    #[test]
    fn test_spend_key_derivation_different_index() {
        let seed = b"test-monero-seed-0002";
        let sk0 = SpendKey::from_seed(seed, 0);
        let sk1 = SpendKey::from_seed(seed, 1);
        assert_ne!(
            sk0.to_bytes(),
            sk1.to_bytes(),
            "different indices must produce different keys"
        );
    }

    #[test]
    fn test_public_spend_key_on_curve() {
        let seed = b"test-monero-seed-0003";
        let sk = SpendKey::from_seed(seed, 0);
        let pk = sk.public_spend_key();
        // Verify the point is on the curve (not identity)
        assert!(
            pk.is_torsion_free(),
            "public spend key must be on the curve"
        );
        assert!(
            !pk.compress().to_bytes().iter().all(|&b| b == 0),
            "public key must not be identity"
        );
    }

    #[test]
    fn test_key_image_not_identity() {
        let seed = b"test-monero-seed-0004";
        let sk = SpendKey::from_seed(seed, 0);
        let ki = sk.key_image();
        assert!(ki.is_torsion_free(), "key image must be on the curve");
        assert!(
            !ki.compress().to_bytes().iter().all(|&b| b == 0),
            "key image must not be identity"
        );
    }

    #[test]
    fn test_view_key_derivation() {
        let seed = b"test-monero-seed-0005";
        let sk = SpendKey::from_seed(seed, 0);
        let vk = sk.view_key();
        let vk_pub = vk.public_view_key();
        assert!(
            vk_pub.is_torsion_free(),
            "public view key must be on the curve"
        );
        // Must equal the crypto-core / Monero derivation: sc_reduce32(keccak(spend)),
        // with no 8^-1 scaling (the old code multiplied by INV_EIGHT here).
        let expected = keccak256_to_scalar(&sk.to_bytes());
        assert_eq!(vk.to_bytes(), expected.to_bytes());
        assert_eq!(
            vk_pub.compress().to_bytes(),
            (expected * ED25519_BASEPOINT_POINT).compress().to_bytes()
        );
    }

    #[test]
    fn test_key_image_deterministic() {
        let seed = b"test-monero-seed-0006";
        let sk = SpendKey::from_seed(seed, 0);
        let ki1 = sk.key_image();
        let ki2 = sk.key_image();
        assert_eq!(
            ki1.compress().to_bytes(),
            ki2.compress().to_bytes(),
            "key image must be deterministic"
        );
    }

    #[tokio::test]
    async fn test_create_account_produces_valid_address() {
        let plugin = XmrPlugin::new();
        // Mainnet
        let seed = [42u8; 64];
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(seed.to_vec()),
                0,
                "monero",
            )
            .await
            .expect("create_account should succeed");
        assert!(
            account.address.len() >= 94,
            "Monero address must be at least 94 chars, got {}",
            account.address.len()
        );
        assert!(
            account.address.chars().all(|c| c.is_alphanumeric()),
            "address must be alphanumeric"
        );
        assert_eq!(account.network, "monero");
        // Mainnet addresses must start with '4'
        assert!(
            account.address.starts_with('4'),
            "Mainnet address must start with '4', got: {}",
            account.address
        );

        // Stagenet — print address for faucet
        let stagenet = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0xaa; 64].to_vec()),
                0,
                "monero-stagenet",
            )
            .await
            .expect("test invariant");
        eprintln!("XMR_STAGENET_ADDR:{}", stagenet.address);
        assert_eq!(stagenet.network, "monero-stagenet");
    }

    #[tokio::test]
    async fn test_sign_transaction_rejects_malformed_envelope_json() {
        let plugin = XmrPlugin::new();
        let seed_bytes: [u8; 64] = [0x42u8; 64];

        // The old JSON placeholder format is not a staging envelope.
        let unsigned_tx = serde_json::json!({
            "version": 2,
            "inputs": [{"amount": 1000000000000u64}],
            "outputs": [{"amount": 0, "key": "0000000000000000000000000000000000000000000000000000000000000000"}],
            "extra": ""
        });
        let tx_bytes = serde_json::to_vec(&unsigned_tx).expect("test invariant");

        let result = plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_bytes.to_vec()),
                0,
                "monero-stagenet",
            )
            .await;
        assert!(
            result.is_err(),
            "malformed staging envelope must be rejected"
        );
        let err = result.err().expect("err").to_string();
        assert!(
            err.contains("staging envelope") || err.contains("envelope"),
            "error should explain the envelope parse failure, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_build_transaction_no_longer_requires_wallet_rpc() {
        let plugin = XmrPlugin::new();
        let request = wallet_plugin::TxRequest {
            from: "4from".into(),
            to: "4to".into(),
            amount: 1,
            fee_rate: None,
            fee_level: None,
        };
        // Without wallet-rpc the send path validates the recipient address
        // directly instead of demanding a wallet-rpc endpoint.
        let err = plugin
            .build_transaction(&request, "monero")
            .await
            .expect_err("invalid recipient must error");
        assert!(
            matches!(err, PluginError::InvalidAddress(_)),
            "expected address validation error, got: {err:?}"
        );
        assert!(
            !err.to_string().contains("monero-wallet-rpc"),
            "send must not need wallet-rpc, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_build_transaction_rejects_unknown_network() {
        let plugin = XmrPlugin::new();
        let request = wallet_plugin::TxRequest {
            from: "4from".into(),
            to: "4to".into(),
            amount: 1,
            fee_rate: None,
            fee_level: None,
        };
        let result = plugin.build_transaction(&request, "dogecoin").await;
        assert!(
            matches!(result, Err(PluginError::UnsupportedNetwork(_))),
            "unknown network must be UnsupportedNetwork, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_validate_mainnet_address() {
        let plugin = XmrPlugin::new();
        // Generate a REAL mainnet address (valid keccak checksum) via create_account
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x11u8; 64].to_vec()),
                0,
                "monero",
            )
            .await
            .expect("test invariant");
        let result = plugin
            .validate_address(&account.address, "monero")
            .await
            .expect("test invariant");
        assert!(result, "real mainnet address should validate");
    }

    #[tokio::test]
    async fn test_validate_stagenet_address() {
        let plugin = XmrPlugin::new();
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x22u8; 64].to_vec()),
                0,
                "monero-stagenet",
            )
            .await
            .expect("test invariant");
        let result = plugin
            .validate_address(&account.address, "monero-stagenet")
            .await
            .expect("test invariant");
        assert!(result, "real stagenet address should validate");
    }

    #[tokio::test]
    async fn test_regtest_network_derives_and_cross_validates_addresses() {
        let plugin = XmrPlugin::new();
        let signer = crypto_core::signer_handle::LocalSigner::new([0x42u8; 64].to_vec());
        let regtest = plugin
            .create_account_with(&signer, 0, "monero-regtest")
            .await
            .expect("derive regtest account");
        assert_eq!(regtest.network, "monero-regtest");
        assert_eq!(regtest.id, "xmr-monero-regtest-0");
        eprintln!("XMR_REGTEST_ADDR={}", regtest.address);
        assert!(
            plugin
                .validate_address(&regtest.address, "monero-regtest")
                .await
                .expect("validate regtest"),
            "regtest address must validate on monero-regtest: {}",
            regtest.address
        );
        assert!(
            !plugin
                .validate_address(&regtest.address, "monero-stagenet")
                .await
                .expect("validate stagenet"),
            "regtest address must be rejected on monero-stagenet"
        );
        // monerod --regtest (fakechain) uses the mainnet address format, so the
        // encoded standard prefix is 18 (0x12), matching upstream.
        let decoded = base58_decode_bytes(&regtest.address).expect("decode regtest address");
        assert_eq!(decoded[0], 18);
        // The regtest network hint decodes the same mainnet-format address.
        let (spend, view) = decode_standard_address_pub(&regtest.address, "monero-regtest")
            .expect("decode regtest");
        assert_eq!(spend.len(), 32);
        assert_eq!(view.len(), 32);

        let stagenet = plugin
            .create_account_with(&signer, 0, "monero-stagenet")
            .await
            .expect("derive stagenet account");
        assert!(
            !plugin
                .validate_address(&stagenet.address, "monero-regtest")
                .await
                .expect("validate regtest"),
            "stagenet address must be rejected on monero-regtest"
        );
        assert!(
            plugin
                .validate_address(&stagenet.address, "monero-stagenet")
                .await
                .expect("validate stagenet"),
            "stagenet address must still validate on stagenet"
        );
    }

    #[tokio::test]
    async fn test_validate_address_wrong_network_rejected() {
        let plugin = XmrPlugin::new();
        // A real mainnet address must be rejected on stagenet
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x33u8; 64].to_vec()),
                0,
                "monero",
            )
            .await
            .expect("test invariant");
        let result = plugin
            .validate_address(&account.address, "monero-stagenet")
            .await
            .expect("test invariant");
        assert!(!result, "mainnet address should be rejected on stagenet");
    }

    #[test]
    fn decode_standard_address_pub_infers_network_and_rejects_bad_addresses() {
        let spend = ED25519_BASEPOINT_POINT.compress().to_bytes();
        let view = (ED25519_BASEPOINT_POINT * Scalar::from(7u64))
            .compress()
            .to_bytes();
        for (prefix, network) in [
            (18u8, "monero"),
            (24u8, "monero-stagenet"),
            (53u8, "monero-testnet"),
        ] {
            let mut payload = vec![prefix];
            payload.extend_from_slice(&spend);
            payload.extend_from_slice(&view);
            let address = monero_address_encode(&payload).expect("encode address");
            let (spend_bytes, view_bytes) =
                decode_standard_address_pub(&address, "").expect("auto network decode");
            assert_eq!(spend_bytes, spend);
            assert_eq!(view_bytes, view);
            let (spend_bytes, view_bytes) =
                decode_standard_address_pub(&address, network).expect("hint decode");
            assert_eq!(spend_bytes, spend);
            assert_eq!(view_bytes, view);
        }

        // Corrupted checksum -> InvalidAddress.
        let mut payload = vec![18u8];
        payload.extend_from_slice(&spend);
        payload.extend_from_slice(&view);
        let mut address = monero_address_encode(&payload).expect("encode address");
        let replacement = if address.ends_with('A') { 'B' } else { 'A' };
        address.pop();
        address.push(replacement);
        assert!(matches!(
            decode_standard_address_pub(&address, ""),
            Err(PluginError::InvalidAddress(_))
        ));

        // Subaddress prefix (mainnet 0x2a) is not a standard address.
        let mut subaddress_payload = vec![42u8];
        subaddress_payload.extend_from_slice(&spend);
        subaddress_payload.extend_from_slice(&view);
        let subaddress = monero_address_encode(&subaddress_payload).expect("encode subaddress");
        assert!(matches!(
            decode_standard_address_pub(&subaddress, ""),
            Err(PluginError::InvalidAddress(_))
        ));
    }

    #[tokio::test]
    async fn test_validate_address_bad_checksum_rejected() {
        let plugin = XmrPlugin::new();
        // Corrupt a real address's checksum (flip a trailing char) → must be rejected.
        // This is the false-positive case: a garbage '4...' string used to pass.
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x44u8; 64].to_vec()),
                0,
                "monero",
            )
            .await
            .expect("test invariant");
        let mut chars: Vec<char> = account.address.chars().collect();
        let last = *chars.last().unwrap();
        *chars.last_mut().unwrap() = if last == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();
        let result = plugin
            .validate_address(&corrupted, "monero")
            .await
            .expect("test invariant");
        assert!(!result, "corrupted-checksum address should be rejected");
    }

    #[test]
    fn test_validate_address_wrong_length_rejected() {
        let plugin = XmrPlugin::new();
        let result = futures::executor::block_on(plugin.validate_address("4short", "monero"))
            .expect("test invariant");
        assert!(!result, "short address should be rejected");
    }

    #[test]
    fn test_validate_address_non_alphanumeric_rejected() {
        let plugin = XmrPlugin::new();
        let result = futures::executor::block_on(plugin.validate_address("4abc!def", "monero"))
            .expect("test invariant");
        assert!(!result, "non-alphanumeric address should be rejected");
    }

    /// Build an address payload of the given TOTAL decoded byte length (network
    /// byte + keys + optional field + 4-byte checksum). The helper pads the
    /// pre-checksum payload so the final base58 decode equals `total_bytes`,
    /// matching how the validator measures length (69 = standard, 77 = integrated).
    fn build_valid_xmr_address(network_byte: u8, total_bytes: usize) -> String {
        let payload = total_bytes.saturating_sub(4); // minus checksum
        let mut data = vec![network_byte];
        data.extend_from_slice(&[0x11u8; 32]); // spend key (public)
        data.extend_from_slice(&[0x22u8; 32]); // view key (public)
        // Extra field (integrated/sub-address payment id or subaddr index) padded
        // to reach the requested payload length (73 → 77 with checksum).
        while data.len() < payload {
            data.push(0x33u8);
        }
        monero_address_encode(&data).expect("encode")
    }

    #[tokio::test]
    async fn test_validate_address_generated_mainnet_accepted() {
        // Use a real DERIVED account address (as the app produces) rather than a
        // synthesized vector, so key/encoding quirks can't cause a false negative.
        let plugin = XmrPlugin::new();
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x55u8; 64].to_vec()),
                0,
                "monero",
            )
            .await
            .expect("test invariant");
        let ok = plugin
            .validate_address(&account.address, "monero")
            .await
            .expect("test invariant");
        assert!(ok, "real mainnet address must be accepted");
    }

    #[tokio::test]
    async fn test_validate_address_generated_stagenet_accepted() {
        let plugin = XmrPlugin::new();
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x66u8; 64].to_vec()),
                0,
                "monero-stagenet",
            )
            .await
            .expect("test invariant");
        let ok = plugin
            .validate_address(&account.address, "monero-stagenet")
            .await
            .expect("test invariant");
        assert!(ok, "real stagenet address must be accepted on stagenet");
    }

    #[test]
    fn test_validate_address_bad_length_76_byte_rejected() {
        let plugin = XmrPlugin::new();
        // 76 bytes is neither 69 nor 77 → must be rejected by the length gate.
        let addr = build_valid_xmr_address(18, 76);
        let ok = futures::executor::block_on(plugin.validate_address(&addr, "monero"))
            .expect("test invariant");
        assert!(!ok, "76-byte address (not 69/77) must be rejected");
    }

    #[test]
    fn test_validate_address_wrong_network_byte_same_length_rejected() {
        let plugin = XmrPlugin::new();
        // A stagenet-format 77-byte address (network byte 24) must be rejected on mainnet.
        let addr = build_valid_xmr_address(24, 77); // stagenet primary prefix
        let ok = futures::executor::block_on(plugin.validate_address(&addr, "monero"))
            .expect("test invariant");
        assert!(!ok, "stagenet network byte must be rejected on mainnet");
    }

    #[test]
    fn test_validate_address_77_byte_len_accepted_for_both_networks_checked() {
        // A 77-byte integrated/sub-address decodes cleanly (encode path); the
        // network-byte gate above governs acceptance. Assert the encode yields a
        // base58-decodable 77-byte payload (so the 69-vs-77 length gate is the
        // discriminator, not a decode failure).
        let addr = build_valid_xmr_address(18, 77);
        let decoded = base58_decode_bytes(&addr).expect("decodes");
        assert_eq!(
            decoded.len(),
            77,
            "integrated/sub-address payload must be 77 bytes"
        );
    }

    #[tokio::test]
    async fn validate_address_prefix_and_length_tables_match_monero_spec() {
        let plugin = XmrPlugin::new();
        // (network, prefix, total_bytes) accepted tuples.
        let cases = [
            ("monero", 18u8, 69usize),
            ("monero", 42, 69),
            ("monero", 19, 77),
            ("monero-regtest", 18, 69),
            ("monero-regtest", 42, 69),
            ("monero-regtest", 19, 77),
            ("monero-stagenet", 24, 69),
            ("monero-stagenet", 36, 69),
            ("monero-stagenet", 25, 77),
            ("monero-testnet", 53, 69),
            ("monero-testnet", 63, 69),
            ("monero-testnet", 54, 77),
        ];
        for (network, prefix, len) in cases {
            let addr = build_valid_xmr_address(prefix, len);
            assert!(
                plugin
                    .validate_address(&addr, network)
                    .await
                    .expect("validate"),
                "prefix {prefix} len {len} must be valid on {network}"
            );
        }
        // Old wrong tables / mismatched length-prefix pairs must be rejected.
        let rejects = [
            ("monero", 65u8, 69usize),
            ("monero", 66, 69),
            ("monero", 19, 69), // integrated prefix with standard length
            ("monero", 18, 77), // standard prefix with integrated length
            ("monero-stagenet", 54, 77),
            ("monero-stagenet", 26, 69),
            ("monero-testnet", 55, 69),
            ("monero-testnet", 53, 77),
        ];
        for (network, prefix, len) in rejects {
            let addr = build_valid_xmr_address(prefix, len);
            assert!(
                !plugin
                    .validate_address(&addr, network)
                    .await
                    .expect("validate"),
                "prefix {prefix} len {len} must be rejected on {network}"
            );
        }
    }

    #[test]
    fn base58_decode_rejects_wrapping_overflow_values() {
        // 58^11 > u64::MAX; the old wrapping arithmetic silently decoded it.
        assert!(base58_decode_bytes("zzzzzzzzzzz").is_none());
        // A 2-char block encodes 1 byte: value 3363 overflows 8 bits.
        assert!(base58_decode_bytes("zz").is_none());
        assert!(base58_decode_bytes("").is_none());
    }

    #[tokio::test]
    async fn estimate_fee_returns_piconero_per_byte_units() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body =
                r#"{"jsonrpc":"2.0","id":"0","result":{"fee_per_byte":20000,"status":"OK"}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });
        let plugin = XmrPlugin::new()
            .with_daemon_urls("monero", [format!("http://{addr}/json_rpc").to_string()]);
        let fees = plugin.estimate_fee(&[], "monero").await.expect("fee");
        assert_eq!(fees.unit, "piconero/byte");
        assert_eq!(fees.medium, "20000");
        assert_eq!(fees.fast, "40000");
        assert_eq!(fees.slow, "10000");
        server.await.expect("server");
    }

    #[tokio::test]
    async fn broadcast_transaction_rejects_missing_status_field() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"tx_hash":""}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });
        let plugin = XmrPlugin::new()
            .with_daemon_urls("monero", [format!("http://{addr}/json_rpc").to_string()]);
        let kat = include_str!("../tests/data/clsag_tx_kat.hex");
        let raw = hex::decode(kat.trim()).expect("kat hex");
        let err = plugin
            .broadcast_transaction(&raw, "monero")
            .await
            .expect_err("missing status must not count as accepted");
        assert!(
            err.to_string().contains("missing 'status'"),
            "unexpected error: {err}"
        );
        server.await.expect("server");
    }

    #[test]
    fn test_balance_errors_when_account_not_initialized() {
        let plugin = XmrPlugin::new();
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        let result = futures::executor::block_on(plugin.get_balance(&account, "monero"));
        let err = result.expect_err("uninitialized account must not report a balance");
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("not fully initialized") || msg.contains("wallet"),
            "expected uninitialized-account error, got: {err}"
        );
    }

    #[test]
    fn test_transaction_history_fallback_empty_when_no_wallet_rpc() {
        let plugin = XmrPlugin::new();
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        let result =
            futures::executor::block_on(plugin.get_transaction_history(&account, "monero", 10))
                .expect("test invariant");
        assert!(
            result.is_empty(),
            "history should be empty when no wallet-rpc configured"
        );
    }

    #[test]
    fn test_capabilities_includes_balance() {
        let caps = XmrPlugin::new().capabilities();
        assert!(caps.contains(&Capability::Balance));
    }

    #[test]
    fn parse_scan_from_accepts_trimmed_decimal_only() {
        assert_eq!(parse_scan_from(" 2281280 "), Some(2_281_280));
        assert_eq!(parse_scan_from(""), None);
        assert_eq!(parse_scan_from("abc"), None);
        assert_eq!(parse_scan_from("-5"), None);
    }

    #[test]
    fn view_key_for_matches_cached_view_secret_by_address_for_transient_ids() {
        let plugin = XmrPlugin::new();
        let view_secret = Scalar::from(7u64);
        let view_pub = (view_secret * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let spend_pub = (Scalar::from(11u64) * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let mut addr_bytes = vec![0x18u8];
        addr_bytes.extend_from_slice(&spend_pub);
        addr_bytes.extend_from_slice(&view_pub);
        let address = monero_address_encode(&addr_bytes).expect("encode");
        plugin.view_key_cache.lock().unwrap().insert(
            "xmr-monero-stagenet-0".into(),
            view_secret.to_bytes().to_vec(),
        );

        // vault.get_balance over IPC builds a transient account: synthetic id, address only.
        let transient = Account {
            id: "monero-stagenet-temp".into(),
            network: "monero-stagenet".into(),
            address: address.clone(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        assert_eq!(
            plugin.view_key_for(&transient, "monero-stagenet").unwrap(),
            Some(view_secret.to_bytes().to_vec())
        );

        // Exact account id still hits the cache directly.
        let by_id = Account {
            id: "xmr-monero-stagenet-0".into(),
            ..transient.clone()
        };
        assert_eq!(
            plugin.view_key_for(&by_id, "monero-stagenet").unwrap(),
            Some(view_secret.to_bytes().to_vec())
        );

        // An address whose view key isn't cached yields None (no accidental match).
        let other_view = (Scalar::from(13u64) * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let mut other_bytes = vec![0x18u8];
        other_bytes.extend_from_slice(&spend_pub);
        other_bytes.extend_from_slice(&other_view);
        let unknown = Account {
            address: monero_address_encode(&other_bytes).expect("encode"),
            ..transient
        };
        assert_eq!(
            plugin.view_key_for(&unknown, "monero-stagenet").unwrap(),
            None
        );
    }

    // ── E12b: sync mode selection + LightWallet path ───────────────────────

    #[test]
    fn proxy_setter_normalises_and_updates_clients() {
        let plugin = XmrPlugin::new();
        assert!(plugin.socks5_proxy().is_none());
        assert!(plugin.build_client().is_ok());

        plugin.set_socks5_proxy(Some("socks5://127.0.0.1:9050".into()));
        assert_eq!(
            plugin.socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9050")
        );
        assert!(
            plugin.build_client().is_ok(),
            "reqwest must accept the socks5h proxy URL"
        );

        assert_eq!(
            XmrPlugin::with_tor(9150).socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9150")
        );
        plugin.set_socks5_proxy(None);
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn sync_mode_defaults_to_local_and_builders_select_backends() {
        let plugin = XmrPlugin::new();
        assert_eq!(plugin.sync_mode, XmrSyncMode::Local);
        assert_eq!(XmrPlugin::with_proxy(None).sync_mode, XmrSyncMode::Local);
        assert_eq!(XmrPlugin::with_tor(9050).sync_mode, XmrSyncMode::Local);

        let plugin = XmrPlugin::new().with_lws("https://lws.example.org");
        assert_eq!(
            plugin.sync_mode,
            XmrSyncMode::LightWallet {
                url: "https://lws.example.org".into()
            }
        );

        let plugin = plugin.with_sync_mode(XmrSyncMode::Local);
        assert_eq!(plugin.sync_mode, XmrSyncMode::Local);
    }

    #[tokio::test]
    async fn light_wallet_balance_uses_lws_endpoint_not_local_scanner() {
        let plugin = XmrPlugin::new().with_lws("http://127.0.0.1:1");
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        plugin
            .view_key_cache
            .lock()
            .expect("view key cache lock")
            .insert("xmr-monero-0".into(), vec![7u8; 32]);

        let err = plugin
            .get_balance(&account, "monero")
            .await
            .expect_err("unreachable LWS must fail");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("LWS /login"),
            "light wallet balance must call the LWS endpoint, got: {msg}"
        );
    }

    #[tokio::test]
    async fn light_wallet_history_uses_lws_endpoint_not_local_scanner() {
        let plugin = XmrPlugin::new().with_lws("http://127.0.0.1:1");
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        plugin
            .view_key_cache
            .lock()
            .expect("view key cache lock")
            .insert("xmr-monero-0".into(), vec![7u8; 32]);

        let err = plugin
            .get_transaction_history(&account, "monero", 10)
            .await
            .expect_err("unreachable LWS must fail");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("LWS /login"),
            "light wallet history must call the LWS endpoint, got: {msg}"
        );
    }

    #[tokio::test]
    async fn light_wallet_history_without_view_key_is_empty_without_network() {
        let plugin = XmrPlugin::new().with_lws("http://127.0.0.1:1");
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        let records = plugin
            .get_transaction_history(&account, "monero", 10)
            .await
            .expect("no cached view key is an empty history");
        assert!(records.is_empty());
    }

    // ── E12d: local-scanner send path (selection, global index, spent set) ──

    fn owned_output(
        txid_byte: u8,
        output_index: u32,
        amount: u64,
        global_index: Option<u64>,
    ) -> scan::OwnedOutput {
        scan::OwnedOutput {
            txid: [txid_byte; 32],
            output_index,
            amount,
            amount_key: [0u8; 32],
            mask: [0u8; 32],
            one_time_key: [0u8; 32],
            tweak: [0u8; 32],
            subaddress_major: 0,
            subaddress_minor: 0,
            unlock_time: 0,
            global_index,
            commitment: [0u8; 32],
            spent: false,
        }
    }

    fn scanned_output(
        txid_byte: u8,
        output_index: u32,
        amount: u64,
        height: u64,
    ) -> sync::ScannedOutput {
        sync::ScannedOutput {
            output: owned_output(txid_byte, output_index, amount, None),
            height,
        }
    }

    #[test]
    fn apply_global_indices_fills_missing_and_skips_already_filled() {
        let mut outputs = vec![
            owned_output(0xaa, 1, 100, None),
            owned_output(0xbb, 0, 200, Some(42)),
            owned_output(0xcc, 0, 300, None),
        ];
        let mut indices = HashMap::new();
        indices.insert([0xaa; 32], vec![10, 20, 30]);
        indices.insert([0xbb; 32], vec![99]);
        indices.insert([0xcc; 32], vec![7]);

        apply_global_indices(&mut outputs, &indices).expect("indices fill");
        assert_eq!(outputs[0].global_index, Some(20), "uses output_index");
        assert_eq!(outputs[1].global_index, Some(42), "already-filled is kept");
        assert_eq!(outputs[2].global_index, Some(7));

        // Missing per-txid list errors.
        let mut missing = vec![owned_output(0xdd, 0, 1, None)];
        assert!(apply_global_indices(&mut missing, &indices).is_err());

        // Out-of-range output index errors instead of guessing.
        let mut out_of_range = vec![owned_output(0xaa, 3, 1, None)];
        assert!(apply_global_indices(&mut out_of_range, &indices).is_err());
        assert_eq!(out_of_range[0].global_index, None);
    }

    #[test]
    fn pending_spend_stash_marks_spent_only_after_accepted_broadcast() {
        let plugin = XmrPlugin::new();
        let address = "4sender";
        let outpoint = ([0xaau8; 32], 0);
        plugin
            .scan_cache
            .lock()
            .expect("scan cache lock")
            .insert(address.into(), sync::ScanCache::default());

        // Build stashes the selected outpoint.
        plugin
            .stash_pending_spend("monero", address, vec![outpoint])
            .expect("stash");
        // A failed broadcast takes and drops the stash without marking spent.
        let taken = plugin
            .take_pending_spend("monero")
            .expect("take pending")
            .expect("stashed");
        assert_eq!(taken.address, address);
        assert_eq!(taken.outpoints, vec![outpoint]);
        assert!(
            plugin
                .take_pending_spend("monero")
                .expect("take pending")
                .is_none()
        );
        assert!(
            !plugin
                .spent_outpoints(address)
                .expect("spent")
                .contains(&outpoint)
        );

        // A successful broadcast records the taken outpoints as spent.
        plugin
            .stash_pending_spend("monero", address, vec![outpoint])
            .expect("stash");
        let taken = plugin
            .take_pending_spend("monero")
            .expect("take pending")
            .expect("stashed");
        plugin
            .record_spent(&taken.address, &taken.outpoints)
            .expect("record spent");
        assert!(
            plugin
                .spent_outpoints(address)
                .expect("spent")
                .contains(&outpoint)
        );

        // Next selection excludes the spent outpoint.
        let scanned = vec![
            scanned_output(0xaa, 0, 1_000, 90),
            scanned_output(0xbb, 0, 1_000, 90),
        ];
        let spent = plugin.spent_outpoints(address).expect("spent");
        let spendable = sync::spendable_outputs(&scanned, 200, 0, &spent);
        assert_eq!(
            spendable.iter().map(|o| o.outpoint()).collect::<Vec<_>>(),
            vec![([0xbbu8; 32], 0)]
        );
    }

    #[test]
    fn build_restart_clears_stale_pending_spend_per_network() {
        let plugin = XmrPlugin::new();
        plugin
            .stash_pending_spend("monero", "4sender", vec![([0xaa; 32], 0)])
            .expect("stash");
        plugin
            .stash_pending_spend("monero-stagenet", "4stg", vec![([0xbb; 32], 0)])
            .expect("stash stagenet");

        // Clearing one network leaves the other's stash alone.
        plugin.clear_pending_spend("monero").expect("clear");
        assert!(
            plugin
                .take_pending_spend("monero")
                .expect("take mainnet")
                .is_none()
        );
        assert!(
            plugin
                .take_pending_spend("monero-stagenet")
                .expect("take stagenet")
                .is_some()
        );
    }

    #[tokio::test]
    async fn failed_build_drops_stale_pending_spend() {
        let plugin = XmrPlugin::new();
        plugin
            .stash_pending_spend("monero", "4sender", vec![([0xaa; 32], 0)])
            .expect("stash");
        let request = wallet_plugin::TxRequest {
            from: "4from".into(),
            to: "4to".into(),
            amount: 1,
            fee_rate: None,
            fee_level: None,
        };
        let err = plugin
            .build_transaction(&request, "monero")
            .await
            .expect_err("invalid recipient must fail");
        assert!(matches!(err, PluginError::InvalidAddress(_)));
        assert!(
            plugin
                .take_pending_spend("monero")
                .expect("take pending")
                .is_none()
        );
    }

    #[tokio::test]
    async fn broadcast_failure_drops_stash_without_marking_spent() {
        let plugin = XmrPlugin::new()
            .with_daemon_urls("monero", ["http://127.0.0.1:1/json_rpc".to_string()]);
        let address = "4sender";
        let outpoint = ([0xaau8; 32], 0);
        plugin
            .stash_pending_spend("monero", address, vec![outpoint])
            .expect("stash");

        // A valid signed tx (KAT) still fails against an unreachable daemon:
        // the stash is taken and dropped, and nothing is marked spent.
        let kat = include_str!("../tests/data/clsag_tx_kat.hex");
        let raw = hex::decode(kat.trim()).expect("kat hex");
        let err = plugin
            .broadcast_transaction(&raw, "monero")
            .await
            .expect_err("unreachable daemon must fail");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
        assert!(
            plugin
                .take_pending_spend("monero")
                .expect("take pending")
                .is_none()
        );
        assert!(
            !plugin
                .spent_outpoints(address)
                .expect("spent")
                .contains(&outpoint)
        );
    }

    #[test]
    fn remember_global_indices_updates_scan_cache() {
        let plugin = XmrPlugin::new();
        let address = "4sender";
        plugin.scan_cache.lock().expect("scan cache lock").insert(
            address.into(),
            sync::ScanCache {
                scanned_to: 100,
                outputs: vec![
                    scanned_output(0xaa, 0, 100, 50),
                    scanned_output(0xbb, 2, 200, 60),
                ],
                spent: HashSet::new(),
                ..Default::default()
            },
        );
        let owned = vec![
            owned_output(0xaa, 0, 100, Some(12)),
            owned_output(0xbb, 2, 200, None),
        ];
        plugin
            .remember_global_indices(address, &owned)
            .expect("remember");
        {
            let cache = plugin.scan_cache.lock().expect("scan cache lock");
            let entry = cache.get(address).expect("entry");
            assert_eq!(entry.outputs[0].output.global_index, Some(12));
            assert_eq!(entry.outputs[1].output.global_index, None);
        }
        // Unknown address is a no-op.
        plugin
            .remember_global_indices("4unknown", &owned)
            .expect("no-op for unknown address");
    }

    // ── E12f: encrypted scan-state persistence across restarts ────────────

    fn temp_scan_state_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "gullbur-xmr-scan-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn scan_state_persists_and_restores_encrypted_across_restart() {
        let dir = temp_scan_state_dir("restart");
        let path = dir.join("nested").join("xmr-scan-state.enc");
        let key = [0x5au8; 32];
        let address = "4sender";

        let plugin = XmrPlugin::new().with_scan_state(&path, key);
        {
            let mut cache = plugin.scan_cache.lock().expect("scan cache lock");
            cache.insert(
                address.into(),
                sync::ScanCache {
                    scanned_to: 2_500_000,
                    outputs: vec![
                        sync::ScannedOutput {
                            output: owned_output(0xaa, 0, 100_000_000_000, Some(7)),
                            height: 90,
                        },
                        scanned_output(0xbb, 1, 49_836_160_000, 95),
                    ],
                    spent: HashSet::from([([0xaau8; 32], 0)]),
                    ..Default::default()
                },
            );
        }
        plugin.save_scan_state();

        // Encrypted at rest with the GBAF device-key format; no plaintext.
        let raw = std::fs::read(&path).expect("scan-state file saved");
        assert_eq!(&raw[..4], b"GBAF");
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("4sender"), "address must not be plaintext");
        assert!(
            !text.contains(&hex::encode([0xaau8; 32])),
            "txid must not be plaintext"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "scan-state file must be owner-only");
        }
        // Atomic temp+rename leaves no temp files behind.
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().expect("parent"))
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );

        // Fresh plugin (simulated restart) restores the whole cache entry.
        let restored = XmrPlugin::new().with_scan_state(&path, key);
        let outputs = {
            let cache = restored.scan_cache.lock().expect("scan cache lock");
            let entry = cache.get(address).expect("restored entry");
            assert_eq!(entry.scanned_to, 2_500_000);
            assert_eq!(entry.outputs.len(), 2);
            assert_eq!(entry.outputs[0].output.outpoint(), ([0xaau8; 32], 0));
            assert_eq!(entry.outputs[0].output.amount, 100_000_000_000);
            assert_eq!(entry.outputs[0].output.global_index, Some(7));
            assert_eq!(entry.outputs[0].height, 90);
            assert_eq!(entry.outputs[1].output.outpoint(), ([0xbbu8; 32], 1));
            assert_eq!(entry.outputs[1].output.amount, 49_836_160_000);
            assert_eq!(entry.outputs[1].output.global_index, None);
            assert!(entry.spent.contains(&([0xaau8; 32], 0)));
            assert_eq!(entry.spent.len(), 1);
            entry.outputs.clone()
        };

        // Restored spent set drives balance helpers and spendable selection.
        let spent = restored.spent_outpoints(address).expect("spent");
        assert_eq!(
            sync::confirmed_piconero(&outputs, &spent),
            49_836_160_000,
            "restored wallet must report only the unspent change"
        );
        assert_eq!(
            sync::unlocked_piconero(&outputs, 300, 0, &spent),
            49_836_160_000
        );
        let spendable = sync::spendable_outputs(&outputs, 300, 0, &spent);
        assert_eq!(
            spendable.iter().map(|o| o.outpoint()).collect::<Vec<_>>(),
            vec![([0xbbu8; 32], 1)],
            "restored spent outpoint must not be re-picked"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_state_mutations_persist_record_spent_and_global_indices() {
        let dir = temp_scan_state_dir("mutations");
        let path = dir.join("xmr-scan-state.enc");
        let key = [0x6bu8; 32];
        let address = "4sender";

        let plugin = XmrPlugin::new().with_scan_state(&path, key);
        plugin.scan_cache.lock().expect("scan cache lock").insert(
            address.into(),
            sync::ScanCache {
                scanned_to: 100,
                outputs: vec![
                    scanned_output(0xaa, 0, 100, 50),
                    scanned_output(0xbb, 2, 200, 60),
                ],
                spent: HashSet::new(),
                ..Default::default()
            },
        );

        // Each mutation saves the full encrypted cache.
        plugin
            .remember_global_indices(address, &[owned_output(0xaa, 0, 100, Some(12))])
            .expect("remember global indices");
        plugin
            .record_spent(address, &[([0xbbu8; 32], 2)])
            .expect("record spent");

        let restored = XmrPlugin::new().with_scan_state(&path, key);
        let cache = restored.scan_cache.lock().expect("scan cache lock");
        let entry = cache.get(address).expect("restored entry");
        assert_eq!(entry.scanned_to, 100);
        assert_eq!(entry.outputs[0].output.global_index, Some(12));
        assert_eq!(entry.outputs[1].output.global_index, None);
        assert!(entry.spent.contains(&([0xbbu8; 32], 2)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_state_wrong_key_corrupt_or_missing_file_starts_empty() {
        let dir = temp_scan_state_dir("bad");
        let path = dir.join("xmr-scan-state.enc");
        let key = [0x5au8; 32];

        // Missing file -> empty cache.
        let missing = XmrPlugin::new().with_scan_state(&path, key);
        assert!(
            missing
                .scan_cache
                .lock()
                .expect("scan cache lock")
                .is_empty()
        );

        // Write a valid state first.
        let plugin = XmrPlugin::new().with_scan_state(&path, key);
        plugin.scan_cache.lock().expect("scan cache lock").insert(
            "4sender".into(),
            sync::ScanCache {
                scanned_to: 42,
                outputs: vec![scanned_output(0xaa, 0, 1_000, 10)],
                spent: HashSet::from([([0xaau8; 32], 0)]),
                ..Default::default()
            },
        );
        plugin.save_scan_state();
        let saved = std::fs::read(&path).expect("saved state");

        // Wrong key -> empty, no panic, file left untouched for the right key.
        let wrong = XmrPlugin::new().with_scan_state(&path, [0x11u8; 32]);
        assert!(wrong.scan_cache.lock().expect("scan cache lock").is_empty());
        assert_eq!(std::fs::read(&path).expect("file intact"), saved);

        // Truncated file -> empty.
        std::fs::write(&path, &saved[..saved.len() / 2]).expect("write truncated");
        let truncated = XmrPlugin::new().with_scan_state(&path, key);
        assert!(
            truncated
                .scan_cache
                .lock()
                .expect("scan cache lock")
                .is_empty()
        );

        // Not an encrypted blob (garbage / legacy plaintext) -> empty.
        std::fs::write(&path, b"not an encrypted blob").expect("write garbage");
        let garbage = XmrPlugin::new().with_scan_state(&path, key);
        assert!(
            garbage
                .scan_cache
                .lock()
                .expect("scan cache lock")
                .is_empty()
        );

        // GBAF magic but corrupted ciphertext -> empty.
        let mut corrupt = saved.clone();
        if let Some(last) = corrupt.last_mut() {
            *last ^= 0xff;
        }
        std::fs::write(&path, &corrupt).expect("write corrupt");
        let corrupted = XmrPlugin::new().with_scan_state(&path, key);
        assert!(
            corrupted
                .scan_cache
                .lock()
                .expect("scan cache lock")
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
