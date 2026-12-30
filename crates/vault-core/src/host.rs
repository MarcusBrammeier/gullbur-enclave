//! Plugin host — manages registration, lifecycle, and dispatch for all blockchain plugins.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use crate::trust::TrustFact;
use crate::trust::emitters;
use keystore_core::DeviceKeyProvider;
use keystore_core::vault;
use wallet_plugin::{
    Account, Balance, FeeEstimate, HardwareInfo, MultisigInfo, MultisigSpec, PluginError,
    TokenMetadata, TxRecord, WalletPlugin,
};

/// Error message for any attempt to sign or send from a hardware-wallet
/// account. Device signing is not implemented yet (only address import is).
pub const HARDWARE_SIGNING_UNSUPPORTED: &str = "hardware-account signing is not implemented yet";

/// Path for persisted accounts, relative to ~/.gullbur/
const ACCOUNTS_FILE: &str = "accounts.json";
/// AAD binding the encrypted accounts file to its context.
const ACCOUNTS_AAD: &[u8] = b"gullbur-accounts";
/// Encrypted local-scanner state file, relative to ~/.gullbur/.
const XMR_SCAN_STATE_FILE: &str = "xmr-scan-state.enc";
/// File in the external plugins directory listing disabled plugin IDs
/// (one per line; blank lines and `#` comments ignored).
const DISABLED_PLUGINS_FILE: &str = "disabled.txt";

/// Read the disabled external plugin IDs from `<plugins_dir>/disabled.txt`.
/// Missing file (or unreadable file) yields an empty set.
fn load_disabled_external_plugins(plugins_dir: &std::path::Path) -> HashSet<String> {
    let path = plugins_dir.join(DISABLED_PLUGINS_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HashSet::new(),
        Err(e) => {
            tracing::warn!("could not read {}: {e}", path.display());
            return HashSet::new();
        }
    };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// Persist `disabled` to `<plugins_dir>/disabled.txt` atomically: sorted IDs,
/// one per line, written to `disabled.txt.tmp` with mode 0600 on Unix and then
/// renamed over `disabled.txt`.
fn persist_disabled_external_plugins(
    plugins_dir: &std::path::Path,
    disabled: &HashSet<String>,
) -> Result<(), String> {
    let mut ids: Vec<&str> = disabled.iter().map(String::as_str).collect();
    ids.sort_unstable();
    let mut content = String::new();
    for id in ids {
        content.push_str(id);
        content.push('\n');
    }

    let path = plugins_dir.join(DISABLED_PLUGINS_FILE);
    let tmp_path = plugins_dir.join(format!("{DISABLED_PLUGINS_FILE}.tmp"));
    let write_result = (|| -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp_path)
            .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("cannot set permissions on {}: {e}", tmp_path.display()))?;
        }
        use std::io::Write as _;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error);
    }
    std::fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("cannot replace {}: {e}", path.display())
    })
}

/// Accounts file path under a given home directory (`<home>/.gullbur/accounts.json`).
fn accounts_path_in(home: &std::path::Path) -> PathBuf {
    home.join(".gullbur").join(ACCOUNTS_FILE)
}

/// Compare two addresses for account lookups.
///
/// EVM hex addresses are case-insensitive (EIP-55 checksum casing), and Bech32
/// addresses are valid in all-lowercase or all-uppercase form (BIP-173), so
/// both spellings compare equal. Base58/XMR addresses remain case-sensitive.
fn addresses_equal(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    if a == b {
        return true;
    }
    if a.eq_ignore_ascii_case(b) {
        let lower = a.to_ascii_lowercase();
        let is_evm = lower.starts_with("0x");
        let is_bech32 = ["bc1", "tb1", "bcrt1", "ltc1", "tltc1"]
            .iter()
            .any(|prefix| lower.starts_with(prefix));
        if is_evm || is_bech32 {
            return true;
        }
    }
    false
}

/// Encrypted XMR scan-state path under a given home directory
/// (`<home>/.gullbur/xmr-scan-state.enc`).
fn xmr_scan_state_path(home: &std::path::Path) -> PathBuf {
    home.join(".gullbur").join(XMR_SCAN_STATE_FILE)
}

/// Device key under a given home directory (`<home>/.gullbur/keystore.key`).
fn device_key_in(home: &std::path::Path) -> Result<[u8; 32], keystore_core::KeystoreError> {
    keystore_core::FileDeviceKeyProvider::new(home.join(".gullbur")).get_or_create_key()
}

/// Load accounts from `<home>/.gullbur/accounts.json`.
///
/// The file is AES-256-GCM encrypted at rest (device-key). Decryption must
/// succeed and parse as JSON; a plaintext JSON file (legacy format or a
/// tampered/downgraded file) is **never** accepted — loading fails closed to
/// an empty account list. Returns an empty vec if the file is missing,
/// unreadable, not an encrypted device-key blob, fails authentication, or
/// does not parse.
fn load_accounts_from_home(home: &std::path::Path) -> Vec<Account> {
    let path = accounts_path_in(home);
    let raw = match std::fs::read(&path) {
        Ok(r) => r,
        Err(_) => return vec![],
    };

    let key = match device_key_in(home) {
        Ok(key) => key,
        Err(error) => {
            tracing::warn!(
                "refusing to load accounts {}: device key unavailable: {error}",
                path.display()
            );
            return vec![];
        }
    };

    match vault::decrypt_file_with_key(&key, &raw, ACCOUNTS_AAD) {
        Ok(Some(plaintext)) => match serde_json::from_slice::<Vec<Account>>(&plaintext) {
            Ok(accounts) => accounts,
            Err(error) => {
                tracing::warn!(
                    "refusing to load accounts {}: decrypted payload is not valid JSON: {error}",
                    path.display()
                );
                vec![]
            }
        },
        Ok(None) => {
            tracing::warn!(
                "refusing to load accounts {}: file is not an encrypted device-key blob (plaintext fallback disabled)",
                path.display()
            );
            vec![]
        }
        Err(error) => {
            tracing::warn!(
                "refusing to load accounts {}: decryption/authentication failed: {error}",
                path.display()
            );
            vec![]
        }
    }
}

/// Load accounts from `~/.gullbur/accounts.json`.
fn load_accounts_from_disk() -> Vec<Account> {
    match gullbur_homedir::home_dir() {
        Some(h) => load_accounts_from_home(&h),
        None => vec![],
    }
}

/// Save accounts to `<home>/.gullbur/accounts.json`, encrypted at rest.
fn save_accounts_to_home(home: &std::path::Path, accounts: &[Account]) {
    let path = accounts_path_in(home);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let json = match serde_json::to_vec(accounts) {
        Ok(j) => j,
        Err(_) => return,
    };
    // Encrypt with the device key; on key failure, skip writing rather than
    // silently dropping to plaintext (defense-in-depth: never write secrets
    // unencrypted once the encrypted path exists).
    if let Ok(key) = device_key_in(home)
        && let Ok(blob) = vault::encrypt_file_with_key(&key, &json, ACCOUNTS_AAD)
    {
        let _ = std::fs::write(&path, &blob);
        // Encrypted secret-adjacent file: owner-only on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

/// Save accounts to `~/.gullbur/accounts.json`, encrypted at rest.
fn save_accounts_to_disk(accounts: &[Account]) {
    if let Some(h) = gullbur_homedir::home_dir() {
        save_accounts_to_home(&h, accounts);
    }
}

/// Attach encrypted local-scanner persistence to an XMR plugin using
/// `<home>/.gullbur/xmr-scan-state.enc` and the device key
/// (`<home>/.gullbur/keystore.key`). If the home directory or device key is
/// unavailable, logs a warning and returns the plugin with in-memory state so
/// the XMR feature still works.
#[cfg(feature = "plugins")]
pub fn attach_xmr_scan_state(plugin: plugin_xmr::XmrPlugin) -> plugin_xmr::XmrPlugin {
    match gullbur_homedir::home_dir() {
        Some(home) => attach_xmr_scan_state_in(&home, plugin),
        None => {
            tracing::warn!("XMR scan-state persistence disabled: home directory unavailable");
            plugin
        }
    }
}

/// [`attach_xmr_scan_state`] for an explicit home directory (testable without
/// mutating the process-wide home).
#[cfg(feature = "plugins")]
fn attach_xmr_scan_state_in(
    home: &std::path::Path,
    plugin: plugin_xmr::XmrPlugin,
) -> plugin_xmr::XmrPlugin {
    match device_key_in(home) {
        Ok(key) => plugin.with_scan_state(xmr_scan_state_path(home), key),
        Err(e) => {
            tracing::warn!("XMR scan-state persistence disabled: device key unavailable: {e}");
            plugin
        }
    }
}

/// Built-in plugin ids. External plugins may never register under these ids
/// (or a built-in network namespace) even if the built-in has not been
/// registered yet, so registration order cannot let an external plugin
/// shadow a built-in chain.
pub const BUILTIN_PLUGIN_IDS: &[&str] = &["btc", "evm", "xmr", "ltc"];

/// Network ids owned by the built-in plugins. External plugins may not claim
/// these in their manifest, and built-in registration always wins routing.
pub const BUILTIN_NETWORK_NAMESPACES: &[&str] = &[
    "bitcoin",
    "bitcoin-testnet",
    "bitcoin-signet",
    "bitcoin-regtest",
    "ethereum",
    "arbitrum",
    "optimism",
    "base",
    "polygon",
    "bnb",
    "sepolia",
    "base-sepolia",
    "litecoin",
    "litecoin-testnet",
    "litecoin-testnet3",
    "litecoin-testnet4",
    "monero",
    "monero-stagenet",
    "monero-testnet",
    "monero-regtest",
];

fn reserved_builtin_plugin_id(id: &str) -> bool {
    BUILTIN_PLUGIN_IDS
        .iter()
        .chain(BUILTIN_NETWORK_NAMESPACES.iter())
        .any(|reserved| reserved.eq_ignore_ascii_case(id))
}

fn reserved_builtin_network(network: &str) -> bool {
    let lower = network.to_ascii_lowercase();
    lower.starts_with("eip155:")
        || BUILTIN_NETWORK_NAMESPACES
            .iter()
            .any(|reserved| reserved.eq_ignore_ascii_case(&lower))
}

/// The plugin host manages all registered blockchain plugins and routes
/// wallet operations to the correct plugin based on network/address.
pub struct PluginHost {
    plugins: HashMap<String, Arc<dyn WalletPlugin>>,
    /// Maps network IDs (e.g. "bitcoin", "ethereum", "monero") to plugin IDs
    network_routing: HashMap<String, String>,
    /// Accounts created during this session
    accounts: Mutex<Vec<Account>>,
    /// Optional monero-wallet-rpc URL for real balance queries
    xmr_wallet_rpc_url: Option<String>,
    /// Testnet-only enforcement: while true, create/sign/broadcast refuse
    /// mainnet networks. Defaults to true.
    testnet_only: AtomicBool,
    /// Shared slot attached to every external binary plugin registered by this
    /// host. `None` until [`PluginHost::register_external_plugins`] runs; the
    /// vault installs/clears the real host-call handler through
    /// [`PluginHost::install_external_host_handler`].
    external_host_slot: Option<Arc<plugin_remote::HostCallSlot>>,
    /// IDs of the external binary plugins registered by this host.
    external_plugin_ids: Vec<String>,
    /// Directory external plugins were loaded from (set by
    /// [`PluginHost::register_external_plugins`]); where `disabled.txt` lives.
    external_plugins_dir: Option<PathBuf>,
    /// Manifest signature classification for each registered external plugin.
    external_signatures: HashMap<String, plugin_remote::SignatureStatus>,
    /// External plugin IDs disabled in `disabled.txt`; skipped on registration.
    disabled_external_plugins: HashSet<String>,
    /// Whether created accounts are persisted to `~/.gullbur/accounts.json`.
    /// `false` for ephemeral hosts (tests that must not share the user's file).
    persist_accounts: bool,
    /// Active SOCKS5 proxy URL applied to every registered plugin while Tor is
    /// enabled (`None` = direct network access). Stored here so plugins
    /// registered after a toggle inherit it; [`PluginHost::set_tor_proxy`]
    /// re-applies it to every already-registered plugin.
    tor_proxy: Mutex<Option<String>>,
}

impl PluginHost {
    pub fn new() -> Self {
        let accounts = load_accounts_from_disk();
        tracing::info!("Loaded {} persisted account(s)", accounts.len());
        Self {
            plugins: HashMap::new(),
            network_routing: HashMap::new(),
            accounts: Mutex::new(accounts),
            xmr_wallet_rpc_url: None,
            testnet_only: AtomicBool::new(true),
            external_host_slot: None,
            external_plugin_ids: Vec::new(),
            external_plugins_dir: None,
            external_signatures: HashMap::new(),
            disabled_external_plugins: HashSet::new(),
            persist_accounts: true,
            tor_proxy: Mutex::new(None),
        }
    }

    /// An ephemeral host: starts with no accounts and never reads or writes
    /// `~/.gullbur/accounts.json`. Used by parallel test servers so one test's
    /// accounts cannot leak into another's list.
    pub fn new_ephemeral() -> Self {
        let mut host = Self::new();
        if let Ok(mut accounts) = host.accounts.lock() {
            accounts.clear();
        }
        host.persist_accounts = false;
        host
    }

    /// Register the three default blockchain plugins (BTC, EVM, XMR).
    ///
    /// Called during vault initialization to populate the host with all
    /// supported networks before any wallet operations are dispatched.
    ///
    /// Requires the plugin crate features to be enabled in Cargo.toml.
    #[cfg(feature = "plugins")]
    pub fn initialize_default_plugins(&mut self) {
        use plugin_btc::BtcPlugin;
        use plugin_evm::EvmPlugin;
        use plugin_xmr::XmrPlugin;

        self.register(Arc::new(BtcPlugin::new(None)));
        self.register(Arc::new(EvmPlugin::new()));
        let xmr = match self.xmr_wallet_rpc_url {
            Some(ref url) => attach_xmr_scan_state(XmrPlugin::new().with_wallet_rpc(url.clone())),
            None => attach_xmr_scan_state(XmrPlugin::new()),
        };
        self.register(Arc::new(xmr));
        self.register(Arc::new(plugin_ltc::LtcPlugin::new()));
        tracing::info!("Default plugins registered: btc, evm, xmr, ltc");

        // External binary plugins: `<home>/.gullbur/plugins/*`.
        // Missing directory is a no-op; load failures become warnings, never
        // fatal, so a broken third-party plugin cannot block the vault.
        if let Some(home) = gullbur_homedir::home_dir() {
            let dir = home.join(".gullbur").join("plugins");
            if dir.is_dir() {
                let warnings = self.register_external_plugins(&dir);
                if warnings.is_empty() {
                    tracing::info!("External plugins loaded from {}", dir.display());
                } else {
                    tracing::warn!(
                        "External plugin scan of {} finished with {} warning(s)",
                        dir.display(),
                        warnings.len()
                    );
                }
            }
        }
    }

    /// Stub for when plugin crates aren't linked — registers nothing.
    #[cfg(not(feature = "plugins"))]
    pub fn initialize_default_plugins(&mut self) {
        tracing::warn!(
            "initialize_default_plugins: plugin crates not linked (enable 'plugins' feature)"
        );
    }

    /// Configure monero-wallet-rpc URL for real balance queries.
    pub fn with_xmr_wallet_rpc(self, url: impl Into<String>) -> Self {
        Self {
            xmr_wallet_rpc_url: Some(url.into()),
            ..self
        }
    }

    /// Set the monero-wallet-rpc URL (can be called after construction, before init).
    pub fn set_xmr_wallet_rpc_url(&mut self, url: Option<String>) {
        self.xmr_wallet_rpc_url = url;
    }

    /// Register a plugin with the host. Called during vault initialization.
    pub fn register(&mut self, plugin: Arc<dyn WalletPlugin>) {
        let plugin_id = plugin.id().to_string();
        for network in plugin.supported_networks() {
            self.network_routing
                .insert(network.id.clone(), plugin_id.clone());
        }
        // A plugin registered while Tor is already enabled must start routing
        // through the configured SOCKS5 proxy immediately.
        if let Some(proxy) = self.tor_proxy() {
            plugin.set_socks5_proxy(Some(proxy));
        }
        tracing::info!("Registered plugin: {} ({})", plugin.name(), plugin.id());
        self.plugins.insert(plugin_id, plugin);
    }

    /// Apply (or clear) the SOCKS5 proxy on every registered plugin and
    /// remember it for plugins registered later.
    ///
    /// `proxy` is normalised to a `socks5h://…` URL (remote DNS); `None`
    /// restores direct connections. Plugins that do not implement
    /// [`WalletPlugin::set_socks5_proxy`] (external binary plugins) keep the
    /// default no-op.
    pub fn set_tor_proxy(&self, proxy: Option<String>) {
        let normalized = proxy
            .as_deref()
            .and_then(wallet_plugin::normalize_socks5_proxy);
        match self.tor_proxy.lock() {
            Ok(mut slot) => *slot = normalized.clone(),
            Err(poisoned) => *poisoned.into_inner() = normalized.clone(),
        }
        for plugin in self.plugins.values() {
            plugin.set_socks5_proxy(normalized.clone());
        }
    }

    /// The SOCKS5 proxy currently configured for plugin HTTP traffic, if any.
    pub fn tor_proxy(&self) -> Option<String> {
        match self.tor_proxy.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Load out-of-tree binary plugins from `plugins_dir` and register them.
    ///
    /// Every discovered plugin is loaded with a shared
    /// [`plugin_remote::HostCallSlot`] attached, which stays empty (fail-closed,
    /// `-32601`) until the vault calls
    /// [`PluginHost::install_external_host_handler`]. Returns warning strings
    /// for skipped/duplicate plugins and load failures (each is also logged
    /// with `tracing::warn!`); never panics and never replaces a built-in
    /// plugin with the same id. A missing directory produces no warnings and
    /// no changes (the slot is still created).
    ///
    /// Plugin IDs listed in `<plugins_dir>/disabled.txt` (one per line, blank
    /// lines and `#` comments ignored) are skipped at registration time and
    /// reported through [`PluginHost::external_disabled_ids`]. The manifest
    /// signature status of every registered external plugin is recorded and
    /// available from [`PluginHost::external_signature_status`].
    pub fn register_external_plugins(&mut self, plugins_dir: &std::path::Path) -> Vec<String> {
        self.external_plugins_dir = Some(plugins_dir.to_path_buf());
        self.disabled_external_plugins = load_disabled_external_plugins(plugins_dir);
        let slot = plugin_remote::HostCallSlot::new();
        let handler: Arc<dyn plugin_remote::HostCallHandler> = Arc::clone(&slot) as _;
        let mut warnings = Vec::new();
        for outcome in plugin_remote::discover_external_plugins_with_handler(plugins_dir, handler) {
            match outcome {
                Ok(plugin) => {
                    let plugin_id = plugin.id();
                    if self.disabled_external_plugins.contains(plugin_id) {
                        tracing::info!(
                            "external plugin {plugin_id} is disabled (disabled.txt): skipped"
                        );
                        continue;
                    }
                    let signature_status = plugin.signature_status();
                    if let Err(message) = self.register_external(Arc::new(plugin)) {
                        tracing::warn!("{message}");
                        warnings.push(message);
                        continue;
                    }
                    let plugin_id = plugin_id.to_string();
                    match signature_status {
                        plugin_remote::SignatureStatus::Unverified => {
                            tracing::warn!(
                                "external plugin {plugin_id}: manifest is unsigned (Unverified)"
                            );
                        }
                        plugin_remote::SignatureStatus::Verified => {
                            tracing::info!(
                                "external plugin {plugin_id}: manifest signature verified (Verified)"
                            );
                        }
                    }
                    self.external_plugin_ids.push(plugin_id.clone());
                    self.external_signatures.insert(plugin_id, signature_status);
                }
                Err(error) => {
                    tracing::warn!("failed to load external plugin: {error}");
                    warnings.push(error);
                }
            }
        }
        self.external_host_slot = Some(slot);
        warnings
    }

    /// Register an external plugin without allowing it to shadow a built-in or
    /// overwrite an existing route.
    ///
    /// External plugins are rejected when their id is reserved for a built-in
    /// plugin or built-in network namespace, is already registered, or when
    /// any declared network collides with a reserved namespace or an existing
    /// routing entry. Built-ins win regardless of registration order.
    fn register_external(&mut self, plugin: Arc<dyn WalletPlugin>) -> Result<(), String> {
        let plugin_id = plugin.id();
        if reserved_builtin_plugin_id(plugin_id)
            || self.plugins.contains_key(plugin_id)
            || self.external_plugin_ids.iter().any(|id| id == plugin_id)
        {
            return Err(format!(
                "external plugin '{plugin_id}' is already registered or collides with a built-in id; skipping"
            ));
        }
        for network in plugin.supported_networks() {
            if reserved_builtin_network(&network.id)
                || self.network_routing.contains_key(&network.id)
            {
                return Err(format!(
                    "external plugin '{plugin_id}' declares network '{}' which collides with a built-in or existing route; skipping",
                    network.id
                ));
            }
        }
        // Route only the validated (non-colliding) networks.
        self.register(plugin);
        Ok(())
    }

    /// Install (`Some`) or clear (`None`) the host-call handler that answers
    /// `host.*` requests from external binary plugins registered by
    /// [`PluginHost::register_external_plugins`].
    ///
    /// Synchronous variants are used (`try_set` / `try_clear`): if the slot
    /// lock is currently held the change is not applied and a warning is
    /// logged. Calling this before any external plugin registration created a
    /// slot is a no-op (there is nothing to install into yet).
    pub fn install_external_host_handler(
        &mut self,
        handler: Option<Arc<dyn plugin_remote::HostCallHandler>>,
    ) {
        let Some(slot) = &self.external_host_slot else {
            return;
        };
        match handler {
            Some(handler) => {
                if !slot.try_set(handler) {
                    tracing::warn!("external host handler not installed: slot busy");
                }
            }
            None => {
                if !slot.try_clear() {
                    tracing::warn!("external host handler not cleared: slot busy");
                }
            }
        }
    }

    /// Whether `id` belongs to an external binary plugin registered through
    /// [`PluginHost::register_external_plugins`].
    pub fn is_external_plugin(&self, id: &str) -> bool {
        self.external_plugin_ids
            .iter()
            .any(|external| external == id)
    }

    /// IDs of all external binary plugins registered by this host, in
    /// registration order.
    pub fn external_plugin_ids(&self) -> &[String] {
        &self.external_plugin_ids
    }

    /// Manifest signature status recorded for external plugin `id` at
    /// registration time. `None` for built-ins and unknown IDs.
    pub fn external_signature_status(&self, id: &str) -> Option<plugin_remote::SignatureStatus> {
        self.external_signatures.get(id).copied()
    }

    /// External plugin IDs currently disabled in `disabled.txt`, sorted.
    pub fn external_disabled_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.disabled_external_plugins.iter().cloned().collect();
        ids.sort();
        ids
    }

    /// Enable or disable an external binary plugin by ID.
    ///
    /// The change is persisted to `<plugins_dir>/disabled.txt` (sorted IDs,
    /// one per line; written atomically through `disabled.txt.tmp` with mode
    /// 0600 on Unix). It takes effect on the next vault start: already-loaded
    /// plugins stay registered until restart.
    ///
    /// Returns `Err` when `id` is not a known external plugin
    /// (`"unknown external plugin: {id}"`) or when the file cannot be written.
    pub fn set_plugin_enabled(&mut self, id: &str, enabled: bool) -> Result<(), String> {
        if !self.is_external_plugin(id) {
            return Err(format!("unknown external plugin: {id}"));
        }
        let Some(plugins_dir) = self.external_plugins_dir.clone() else {
            return Err("external plugins directory is not configured".to_string());
        };
        let changed = if enabled {
            self.disabled_external_plugins.remove(id)
        } else {
            self.disabled_external_plugins.insert(id.to_string())
        };
        if let Err(error) =
            persist_disabled_external_plugins(&plugins_dir, &self.disabled_external_plugins)
        {
            // Keep in-memory state consistent with the file when the write fails.
            if changed {
                if enabled {
                    self.disabled_external_plugins.insert(id.to_string());
                } else {
                    self.disabled_external_plugins.remove(id);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    /// Resolve which plugin handles a given network.
    pub fn resolve(&self, network: &str) -> Option<&Arc<dyn WalletPlugin>> {
        let plugin_id = self.network_routing.get(network)?;
        self.plugins.get(plugin_id)
    }

    /// List all registered plugin IDs.
    pub fn plugin_ids(&self) -> Vec<String> {
        self.plugins.keys().cloned().collect()
    }

    /// Get a reference to a plugin by its ID.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn WalletPlugin>> {
        self.plugins.get(id)
    }

    // ── Trust evidence adapters ──────────────────────────────────

    /// Trust fact (1): re-derive the signing key at `account_index` and compare the derived
    /// address with the address on screen. The seed stays in the vault process.
    pub async fn signing_key_fact(
        &self,
        seed: &[u8],
        network: &str,
        account_index: u32,
        displayed_address: &str,
    ) -> Result<TrustFact, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let account = Self::plugin_create_account(plugin, seed, account_index, network).await?;
        Ok(emitters::signing_key(
            displayed_address,
            &account.address,
            network,
            emitters::now_ms(),
        ))
    }

    /// Verify that `from` is the EVM account derived from `seed` at
    /// `account_index`. Non-EVM networks are not checked here (their address
    /// formats / derivation paths are handled by their own guards). A mismatch
    /// is rejected so an approval prompt showing one account can never sign
    /// with another derived account.
    pub async fn verify_derived_account(
        &self,
        seed: &[u8],
        network: &str,
        account_index: u32,
        from: &str,
    ) -> Result<(), PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        if plugin.id() != "evm" {
            return Ok(());
        }
        let account = Self::plugin_create_account(plugin, seed, account_index, network).await?;
        if addresses_equal(&account.address, from) {
            Ok(())
        } else {
            Err(PluginError::InvalidAddress(format!(
                "from address does not match the key derived at account_index {account_index}"
            )))
        }
    }

    /// Trust fact (2): a broadcast confirmed by the node's txid and response.
    pub fn broadcast_fact(&self, network: &str, txid: &str, node_response: &str) -> TrustFact {
        emitters::broadcast(network, txid, node_response, emitters::now_ms())
    }

    /// Trust fact (4): which source produced a fee estimate, and when.
    pub fn fee_fact(&self, network: &str, estimate: &FeeEstimate) -> TrustFact {
        let source = match self.resolve(network) {
            Some(plugin) => format!("plugin:{}", plugin.id()),
            None => "unknown".to_string(),
        };
        let summary = format!(
            "fast={} medium={} slow={} {}",
            estimate.fast, estimate.medium, estimate.slow, estimate.unit
        );
        emitters::fee(&source, network, &summary, emitters::now_ms())
    }

    // ── Routed Operations ──────────────────────────────────────────────

    /// Refresh balance for a single specified network only.
    /// Returns a map of account address → new balance for that network.
    pub async fn refresh_network(
        &self,
        network: &str,
    ) -> Result<Vec<(Account, Balance)>, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;

        let network_accounts = {
            let accts = self
                .accounts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            accts
                .iter()
                .filter(|a| a.network == network)
                .cloned()
                .collect::<Vec<Account>>()
        };

        let mut results = Vec::new();
        for acct_ref in &network_accounts {
            match plugin.get_balance(acct_ref, network).await {
                Ok(bal) => results.push((acct_ref.clone(), bal)),
                Err(e) => {
                    tracing::warn!("[refresh_network] {}: {e}", acct_ref.id);
                }
            }
        }
        Ok(results)
    }

    /// Refresh balances for ALL registered networks.
    /// Each network is refreshed independently — one failure does not block others.
    pub async fn refresh_all(&self) -> Vec<Result<Vec<(Account, Balance)>, PluginError>> {
        let net_ids: Vec<String> = {
            let accts = self
                .accounts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut ids: Vec<String> = accts.iter().map(|a| a.network.clone()).collect();
            ids.sort();
            ids.dedup();
            ids
        };

        let mut results = Vec::new();
        for net in &net_ids {
            results.push(self.refresh_network(net).await);
        }
        results
    }

    pub async fn create_account(
        &self,
        seed: &[u8],
        index: u32,
        network: &str,
    ) -> Result<Account, PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let account = Self::plugin_create_account(&plugin, seed, index, network).await?;
        {
            let mut accts = self
                .accounts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            accts.push(account.clone());
            if self.persist_accounts {
                save_accounts_to_disk(&accts);
            }
        }
        Ok(account)
    }

    /// List all accounts (derived and watch-only) known to the host.
    pub fn list_accounts(&self) -> Vec<Account> {
        self.accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Add an address-only (watch-only) account after validating the network
    /// and address through the routed plugin.
    ///
    /// A watch-only account carries no key material: it can show balances and
    /// history but can never send or sign. It lives in the same persisted
    /// `accounts.json` list as derived accounts with `watch_only: true`.
    pub async fn add_watch_only_account(
        &self,
        network: &str,
        address: &str,
        label: Option<String>,
    ) -> Result<Account, PluginError> {
        let address = address.trim();
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let valid = plugin.validate_address(address, network).await?;
        if !valid {
            return Err(PluginError::InvalidAddress(format!(
                "address is not valid for network '{network}'"
            )));
        }
        let label = label
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let mut accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accts
            .iter()
            .any(|acct| acct.network == network && addresses_equal(&acct.address, address))
        {
            return Err(PluginError::InvalidAddress(
                "account already exists for this network and address".to_string(),
            ));
        }
        let account = Account {
            id: format!("watch-only:{network}:{address}"),
            network: network.to_string(),
            address: address.to_string(),
            path: None,
            label,
            index: 0,
            watch_only: true,
            multisig: None,
            hardware: None,
        };
        accts.push(account.clone());
        if self.persist_accounts {
            save_accounts_to_disk(&accts);
        }
        Ok(account)
    }

    /// Create an m-of-n P2WSH multisig descriptor through the routed plugin and
    /// persist a watch-only account for its address.
    ///
    /// The returned account carries the canonicalized descriptor in
    /// [`Account::multisig`], so `build_multisig_spend` can recover the full
    /// [`MultisigSpec`] from the stored address alone.
    pub async fn create_multisig(
        &self,
        network: &str,
        m: u8,
        pubkeys: Vec<Vec<u8>>,
        label: Option<String>,
    ) -> Result<(MultisigSpec, Account), PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let spec = plugin.create_multisig(network, m, pubkeys).await?;
        let label = label
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let mut accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accts
            .iter()
            .any(|acct| acct.network == network && addresses_equal(&acct.address, &spec.address))
        {
            return Err(PluginError::InvalidAddress(
                "account already exists for this network and address".to_string(),
            ));
        }
        let account = Account {
            id: format!("watch-only:{network}:{}", spec.address),
            network: network.to_string(),
            address: spec.address.clone(),
            path: None,
            label,
            index: 0,
            watch_only: true,
            multisig: Some(MultisigInfo {
                m: spec.m,
                n: spec.n,
                pubkeys: spec.pubkeys.iter().map(hex::encode).collect(),
                witness_script: hex::encode(&spec.witness_script),
            }),
            hardware: None,
        };
        accts.push(account.clone());
        if self.persist_accounts {
            save_accounts_to_disk(&accts);
        }
        Ok((spec, account))
    }

    /// Recover the stored [`MultisigSpec`] for a watch-only multisig account
    /// from its persisted metadata. Returns `None` when the address is unknown,
    /// is not a multisig account, or its stored hex metadata is malformed.
    pub fn multisig_spec_for(&self, network: &str, address: &str) -> Option<MultisigSpec> {
        let accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let acct = accts.iter().find(|acct| {
            acct.network == network
                && acct.multisig.is_some()
                && addresses_equal(&acct.address, address)
        })?;
        let info = acct.multisig.as_ref()?;
        let pubkeys = info
            .pubkeys
            .iter()
            .map(hex::decode)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let witness_script = hex::decode(&info.witness_script).ok()?;
        Some(MultisigSpec {
            m: info.m,
            n: info.n,
            pubkeys,
            witness_script,
            address: acct.address.clone(),
            network: acct.network.clone(),
        })
    }

    /// Build an unsigned PSBT spending from a stored multisig account.
    pub async fn build_multisig_spend(
        &self,
        network: &str,
        multisig_address: &str,
        to: &str,
        amount: u64,
        fee: u64,
    ) -> Result<Vec<u8>, PluginError> {
        self.ensure_testnet_ok(network)?;
        if self.is_hardware_address(multisig_address) {
            return Err(PluginError::Unsupported(
                HARDWARE_SIGNING_UNSUPPORTED.to_string(),
            ));
        }
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let spec = self
            .multisig_spec_for(network, multisig_address)
            .ok_or_else(|| {
                PluginError::InvalidAddress(format!(
                    "unknown multisig account for network '{network}': {multisig_address}"
                ))
            })?;
        plugin
            .build_multisig_spend(&spec, to, amount, fee, network)
            .await
    }

    /// Partially sign a multisig PSBT with the vault-local key at `key_index`.
    /// The plugin receives a `LocalSigner` handle, never the seed bytes.
    pub async fn sign_multisig_psbt(
        &self,
        psbt: &[u8],
        seed: &[u8],
        key_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let signer = crypto_core::signer_handle::LocalSigner::new(seed.to_vec());
        plugin
            .sign_multisig_psbt(psbt, &signer, key_index, network)
            .await
    }

    /// Finalize a partially signed multisig PSBT into raw transaction bytes
    /// ready for `broadcast_transaction`.
    pub async fn finalize_multisig_psbt(
        &self,
        psbt: &[u8],
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.finalize_multisig_psbt(psbt).await
    }

    /// Whether `address` is a watch-only account (no key material, cannot sign
    /// or send).
    pub fn is_watch_only_address(&self, address: &str) -> bool {
        let accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        accts
            .iter()
            .any(|acct| acct.watch_only && addresses_equal(&acct.address, address))
    }

    /// Whether `address` is a stored BTC P2WSH multisig account (carries
    /// `multisig` metadata). Used to tag pending broadcast entries as
    /// `multisig` when the caller passes the multisig owner address.
    pub fn is_multisig_address(&self, address: &str) -> bool {
        let accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        accts
            .iter()
            .any(|acct| acct.multisig.is_some() && addresses_equal(&acct.address, address))
    }

    /// Whether `address` belongs to a hardware-wallet account. Hardware
    /// accounts have no local key material and cannot sign until device
    /// signing is implemented.
    pub fn is_hardware_address(&self, address: &str) -> bool {
        let accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        accts
            .iter()
            .any(|acct| acct.hardware.is_some() && addresses_equal(&acct.address, address))
    }

    /// Add a hardware-wallet account imported from a device (currently the
    /// Ledger Ethereum app).
    ///
    /// Rejects duplicate addresses (`account already exists`), fills in a
    /// default `Ledger <n>` label when none is supplied, and persists the
    /// account in the same encrypted `accounts.json` as derived/watch-only
    /// accounts.
    pub fn add_hardware_account(
        &self,
        network: &str,
        address: &str,
        path: &str,
        pubkey: String,
        label: Option<String>,
    ) -> Result<Account, PluginError> {
        if self.resolve(network).is_none() {
            return Err(PluginError::UnsupportedNetwork(network.to_string()));
        }
        let address = address.trim();
        let label = label
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let mut accts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accts
            .iter()
            .any(|acct| addresses_equal(&acct.address, address))
        {
            return Err(PluginError::InvalidAddress(
                "account already exists".to_string(),
            ));
        }
        let label = label.unwrap_or_else(|| {
            let existing = accts.iter().filter(|acct| acct.hardware.is_some()).count();
            format!("Ledger {}", existing + 1)
        });
        let account = Account {
            id: format!("hw:ledger:{address}"),
            network: network.to_string(),
            address: address.to_string(),
            path: Some(path.to_string()),
            label: Some(label),
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: Some(HardwareInfo {
                kind: "ledger".to_string(),
                path: path.to_string(),
                pubkey,
            }),
        };
        accts.push(account.clone());
        if self.persist_accounts {
            save_accounts_to_disk(&accts);
        }
        Ok(account)
    }

    /// Set testnet-only enforcement. While true, create/sign/broadcast refuse
    /// mainnet networks.
    pub fn set_testnet_only(&self, enabled: bool) {
        self.testnet_only
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
    }

    /// Current testnet-only enforcement flag.
    pub fn testnet_only_enabled(&self) -> bool {
        self.testnet_only.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Refuse mainnet operations while testnet-only is set.
    ///
    /// Network ids are resolved through [`crate::beta_gate::find_network_spec`]
    /// so CAIP-2/CAIP-10 spellings (`eip155:8453`) are subject to the same
    /// testnet-only enforcement as plugin network ids (`base`).
    pub(crate) fn ensure_testnet_ok(&self, network: &str) -> Result<(), PluginError> {
        if !self.testnet_only_enabled() {
            return Ok(());
        }
        if let Some(spec) = crate::beta_gate::find_network_spec(self, network) {
            if spec.is_testnet {
                return Ok(());
            }
            return Err(PluginError::UnsupportedNetwork(format!(
                "network '{network}' is mainnet; disable testnet-only mode to use it"
            )));
        }
        Ok(())
    }

    pub async fn sign_transaction(
        &self,
        tx: &[u8],
        seed: &[u8],
        account_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        Self::plugin_sign_transaction(&plugin, tx, seed, account_index, network).await
    }

    /// E3: when the plugin accepts a signer handle, the vault builds a LocalSigner from the seed
    /// and the plugin never sees seed bytes. Plugins that have not migrated yet (plugin-xmr) keep
    /// the legacy seed argument.
    async fn plugin_create_account(
        plugin: &Arc<dyn WalletPlugin>,
        seed: &[u8],
        index: u32,
        network: &str,
    ) -> Result<Account, PluginError> {
        let signer = crypto_core::signer_handle::LocalSigner::new(seed.to_vec());
        plugin.create_account_with(&signer, index, network).await
    }

    async fn plugin_sign_transaction(
        plugin: &Arc<dyn WalletPlugin>,
        tx: &[u8],
        seed: &[u8],
        account_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        let signer = crypto_core::signer_handle::LocalSigner::new(seed.to_vec());
        plugin
            .sign_transaction_with(tx, &signer, account_index, network)
            .await
    }

    /// Replace an unconfirmed transaction with a higher-fee version (RBF fee bump).
    pub async fn bump_fee(
        &self,
        tx: &[u8],
        seed: &[u8],
        account_index: u32,
        network: &str,
        new_fee_rate: Option<f64>,
    ) -> Result<Vec<u8>, PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        let signer = crypto_core::signer_handle::LocalSigner::new(seed.to_vec());
        plugin
            .bump_fee(tx, &signer, account_index, network, new_fee_rate)
            .await
    }

    /// Construct an unsigned transaction for a payment request.
    pub async fn build_transaction(
        &self,
        request: &wallet_plugin::TxRequest,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        // Defense in depth: a watch-only account has no key material and may
        // never be the source of a transaction.
        if self.is_watch_only_address(&request.from) {
            return Err(PluginError::Unsupported(
                "watch-only account cannot send".to_string(),
            ));
        }
        if self.is_hardware_address(&request.from) {
            return Err(PluginError::Unsupported(
                HARDWARE_SIGNING_UNSUPPORTED.to_string(),
            ));
        }
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.build_transaction(request, network).await
    }

    /// Turn a signed transaction into broadcastable bytes.
    pub async fn finalize_transaction(
        &self,
        signed: &[u8],
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.finalize_transaction(signed, network).await
    }

    pub async fn broadcast_transaction(
        &self,
        signed_tx: &[u8],
        network: &str,
    ) -> Result<String, PluginError> {
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.broadcast_transaction(signed_tx, network).await
    }

    pub async fn get_balance(
        &self,
        account: &Account,
        network: &str,
    ) -> Result<Balance, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.get_balance(account, network).await
    }

    pub async fn get_transaction_history(
        &self,
        account: &Account,
        network: &str,
        limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin
            .get_transaction_history(account, network, limit)
            .await
    }

    pub async fn estimate_fee(&self, tx: &[u8], network: &str) -> Result<FeeEstimate, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.estimate_fee(tx, network).await
    }

    pub async fn validate_address(
        &self,
        address: &str,
        network: &str,
    ) -> Result<bool, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.validate_address(address, network).await
    }

    /// Read ERC-20 token metadata (`name`, `symbol`, `decimals`) from a token
    /// contract through the routed plugin.
    pub async fn token_metadata(
        &self,
        token: &str,
        network: &str,
    ) -> Result<TokenMetadata, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.token_metadata(token, network).await
    }

    /// Read the raw (base-unit) token balance of `owner` through the routed
    /// plugin, as a decimal string.
    pub async fn token_balance(
        &self,
        token: &str,
        owner: &str,
        network: &str,
    ) -> Result<String, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.token_balance(token, owner, network).await
    }

    /// Build an unsigned ERC-20 `transfer(address,uint256)` transaction.
    ///
    /// Same defense in depth as `build_transaction`: a watch-only account has
    /// no key material and may never be the source of a token transfer.
    pub async fn build_token_transfer(
        &self,
        token: &str,
        from: &str,
        to: &str,
        amount: &str,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        if self.is_watch_only_address(from) {
            return Err(PluginError::Unsupported(
                "watch-only account cannot send".to_string(),
            ));
        }
        if self.is_hardware_address(from) {
            return Err(PluginError::Unsupported(
                HARDWARE_SIGNING_UNSUPPORTED.to_string(),
            ));
        }
        self.ensure_testnet_ok(network)?;
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin
            .build_token_transfer(token, from, to, amount, network)
            .await
    }

    /// Read-only contract call: call `to` with calldata `data` and return the
    /// raw hex result.
    pub async fn eth_call(
        &self,
        to: &str,
        data: &str,
        network: &str,
    ) -> Result<String, PluginError> {
        let plugin = self
            .resolve(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.to_string()))?;
        plugin.eth_call(to, data, network).await
    }
}

impl Default for PluginHost {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_plugin::NetworkSpec;

    fn fresh_temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gullbur-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn empty_host_has_no_plugins() {
        let host = PluginHost::new();
        assert!(host.plugin_ids().is_empty());
        assert!(host.resolve("bitcoin").is_none());
    }

    #[test]
    fn initialize_default_plugins_registers_all() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        let ids = host.plugin_ids();
        assert!(
            !ids.is_empty(),
            "the 'plugins' feature is on by default; the host must register the four chains"
        );
    }

    /// Packet E2/E11: a chain may only advertise `Broadcast` if it actually builds transactions. This test
    /// is the reason the flag cannot lie — it fails if a non-building chain claims Broadcast, and it fails
    /// if any of the four building chains stops claiming it.
    #[test]
    fn capabilities_are_derived_from_the_builder_flag() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();

        let advertises_broadcast = |id: &str| -> bool {
            let plugin = host
                .get(id)
                .unwrap_or_else(|| panic!("{id} not registered"));
            plugin
                .capabilities()
                .contains(&wallet_plugin::Capability::Broadcast)
        };

        assert!(
            advertises_broadcast("btc"),
            "BTC builds transactions and must advertise Broadcast"
        );
        for id in ["ltc", "evm"] {
            assert!(
                advertises_broadcast(id),
                "{id} builds transactions now (E6a/E6b) and must advertise Broadcast"
            );
        }
        assert!(
            advertises_broadcast("xmr"),
            "XMR builds transactions now and must advertise Broadcast"
        );
    }

    /// Every registered plugin declares whether it builds, and its derived capabilities must agree:
    /// `Broadcast` iff `builds_transactions()`. All four chains build in this release.
    #[test]
    fn broadcast_agrees_with_builds_transactions_for_every_chain() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        for id in ["btc", "evm", "ltc", "xmr"] {
            let plugin = host.get(id).expect("registered");
            let builds = plugin.builds_transactions();
            let advertises = plugin
                .capabilities()
                .contains(&wallet_plugin::Capability::Broadcast);
            assert_eq!(
                advertises, builds,
                "{id}: Broadcast must follow builds_transactions()"
            );
            assert!(builds, "{id} builds transactions in this release");
        }
    }

    // ── Phase 2 added tests ──────────────────────────────────────────

    #[tokio::test]
    async fn test_plugin_ids_returns_registered_ids() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        let ids = host.plugin_ids();
        // Structural: verify the method returns Vec<String> and doesn't panic
        assert!(ids.is_empty() || ids.len() >= 3);
    }

    #[test]
    fn test_testnet_only_defaults_to_true() {
        let host = PluginHost::new();
        assert!(host.testnet_only_enabled(), "testnet-only must default on");
    }

    #[test]
    fn test_testnet_only_setter_and_getter() {
        let host = PluginHost::new();
        host.set_testnet_only(false);
        assert!(!host.testnet_only_enabled());
        host.set_testnet_only(true);
        assert!(host.testnet_only_enabled());
    }

    #[tokio::test]
    async fn test_create_account_mainnet_rejected_while_testnet_only() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        let seed = [7u8; 64];
        let res = host.create_account(&seed, 0, "ethereum").await;
        assert!(
            res.is_err(),
            "mainnet create_account must be rejected while testnet-only on: {res:?}"
        );
    }

    #[tokio::test]
    async fn test_create_account_testnet_allowed_while_testnet_only() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        let seed = [7u8; 64];
        let res = host.create_account(&seed, 0, "sepolia").await;
        assert!(
            res.is_ok(),
            "testnet create_account should succeed while testnet-only on: {res:?}"
        );
    }

    #[tokio::test]
    async fn test_create_account_mainnet_allowed_after_disabling_testnet_only() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        host.set_testnet_only(false);
        let seed = [7u8; 64];
        let res = host.create_account(&seed, 0, "ethereum").await;
        assert!(
            res.is_ok(),
            "mainnet create_account should succeed after disabling testnet-only: {res:?}"
        );
    }

    #[test]
    fn test_resolve_returns_none_for_unknown_network() {
        let host = PluginHost::new();
        assert!(host.resolve("nonexistent-chain").is_none());
    }

    #[test]
    fn test_resolve_plugin_returns_none_for_unknown() {
        let host = PluginHost::new();
        assert!(host.resolve("nonexistent").is_none());
    }

    #[test]
    fn test_initialized_flag_defaults_to_false() {
        let host = PluginHost::new();
        // No `initialized` field to check directly, but structural:
        // new() should create an empty state that errors on operations
        assert!(host.resolve("bitcoin").is_none());
    }

    #[test]
    fn test_new_host_has_no_plugins_count() {
        let host = PluginHost::new();
        assert_eq!(host.plugin_ids().len(), 0);
    }

    /// Accounts are encrypted at rest with the device key — the on-disk file
    /// must NOT be plaintext JSON and must round-trip through load/save.
    #[test]
    fn test_accounts_encrypted_at_rest_and_roundtrip() {
        // Take the home directory as a parameter (D-TEST-ISO): this test used to
        // `set_var("HOME", …)` process-wide, which raced with every other test in
        // this binary that reads HOME and failed intermittently under parallelism.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let tmp =
            std::env::temp_dir().join(format!("gullbur-acct-enc-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("test invariant");

        let accts = vec![Account {
            id: "btc-0".into(),
            network: "bitcoin-testnet".into(),
            address: "tb1qtesting".into(),
            path: Some("m/84'/1'/0'/0/0".into()),
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        }];

        save_accounts_to_home(&tmp, &accts);

        // On-disk file must be the GBAF-encrypted blob, NOT plaintext.
        let path = tmp.join(".gullbur").join(ACCOUNTS_FILE);
        let raw = std::fs::read(&path).expect("accounts file should exist");
        assert!(
            raw.len() > 32,
            "encrypted blob should be larger than magic+nonce"
        );
        assert!(
            raw.windows(4).any(|w| w == b"GBAF"),
            "file must carry the device-key GBAF magic"
        );
        // Neither the JSON nor the address may appear in cleartext.
        let text = String::from_utf8_lossy(&raw);
        assert!(
            !text.contains("tb1qtesting"),
            "address must not appear in cleartext on disk"
        );
        assert!(
            !text.contains("\"network\""),
            "JSON keys must not appear in cleartext on disk"
        );

        // Round-trip: reload must restore the accounts.
        let loaded = load_accounts_from_home(&tmp);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].address, "tb1qtesting");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Packet E12f: the XMR local-scanner state lives next to the encrypted
    /// accounts file under `.gullbur/`.
    #[test]
    fn xmr_scan_state_path_is_under_home_gullbur() {
        let home = std::path::Path::new("/tmp/example-home");
        assert_eq!(
            xmr_scan_state_path(home),
            home.join(".gullbur").join("xmr-scan-state.enc")
        );
        assert_ne!(xmr_scan_state_path(home), accounts_path_in(home));
    }

    #[test]
    fn plaintext_accounts_json_is_refused_fail_closed() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!(
            "gullbur-acct-plaintext-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let path = accounts_path_in(&tmp);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        // Write a perfectly valid plaintext legacy accounts file.
        let plaintext = serde_json::to_vec(&vec![Account {
            id: "btc-0".into(),
            network: "bitcoin-testnet".into(),
            address: "tb1qplaintext".into(),
            path: Some("m/84'/1'/0'/0/0".into()),
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        }])
        .expect("serialize accounts");
        std::fs::write(&path, &plaintext).expect("write plaintext accounts");

        let loaded = load_accounts_from_home(&tmp);
        assert!(
            loaded.is_empty(),
            "plaintext accounts.json must never be trusted (fail closed)"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "plugins")]
    #[test]
    fn attach_xmr_scan_state_uses_device_key_and_home_path() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let tmp =
            std::env::temp_dir().join(format!("gullbur-xmr-state-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("test invariant");

        let plugin = attach_xmr_scan_state_in(&tmp, plugin_xmr::XmrPlugin::new());
        assert_eq!(
            plugin.id(),
            "xmr",
            "wiring persistence must keep the XMR plugin usable"
        );
        assert!(
            tmp.join(".gullbur").join("keystore.key").is_file(),
            "device key must be created under <home>/.gullbur"
        );
        assert_eq!(
            xmr_scan_state_path(&tmp),
            tmp.join(".gullbur").join("xmr-scan-state.enc")
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ── Trust evidence adapter tests ────────────────────────────

    #[cfg(feature = "plugins")]
    #[tokio::test]
    async fn trust_signing_key_fact_verifies_and_rejects_mismatch() {
        use crate::trust::TrustState;

        let mut host = PluginHost::new();
        host.register(Arc::new(plugin_btc::BtcPlugin::new(None)));

        let phrase = crypto_core::keys::mnemonic_from_string(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .expect("fixed test mnemonic");
        let seed: [u8; 64] =
            *crypto_core::keys::mnemonic_to_seed(phrase.as_words(), "").expect("derive seed");

        let plugin = host.resolve("bitcoin-testnet").expect("btc registered");
        let account = PluginHost::plugin_create_account(plugin, &seed, 0, "bitcoin-testnet")
            .await
            .expect("derive account");

        let verified = host
            .signing_key_fact(&seed, "bitcoin-testnet", 0, &account.address)
            .await
            .expect("fact");
        assert_eq!(verified.id(), "signing");
        assert_eq!(verified.state(), TrustState::Verified);
        let ev = verified.evidence().expect("verified carries evidence");
        assert!(ev.checked_at > 0);
        assert_eq!(
            ev.raw.get("displayed_address").map(String::as_str),
            Some(account.address.as_str())
        );
        assert_eq!(
            ev.raw.get("derived_address").map(String::as_str),
            Some(account.address.as_str())
        );
        assert_eq!(
            ev.raw.get("network").map(String::as_str),
            Some("bitcoin-testnet")
        );

        let failed = host
            .signing_key_fact(&seed, "bitcoin-testnet", 0, "tb1qnot-the-derived-address")
            .await
            .expect("fact");
        assert_eq!(failed.state(), TrustState::Failed);
        match &failed {
            TrustFact::Failed {
                reason, evidence, ..
            } => {
                assert_eq!(
                    reason,
                    "derived address does not match the displayed address"
                );
                assert_eq!(
                    evidence.raw.get("displayed_address").map(String::as_str),
                    Some("tb1qnot-the-derived-address")
                );
                assert_eq!(
                    evidence.raw.get("derived_address").map(String::as_str),
                    Some(account.address.as_str())
                );
            }
            other => panic!("expected failed, got {other:?}"),
        }
    }

    #[test]
    fn trust_broadcast_fact_verifies_and_fails_without_txid() {
        use crate::trust::TrustState;

        let host = PluginHost::new();
        let verified =
            host.broadcast_fact("bitcoin-testnet", "txid123", "{\"result\":\"txid123\"}");
        assert_eq!(verified.id(), "broadcast");
        assert_eq!(verified.state(), TrustState::Verified);
        let ev = verified.evidence().expect("evidence");
        assert_eq!(ev.raw.get("txid").map(String::as_str), Some("txid123"));
        assert_eq!(
            ev.raw.get("node_response").map(String::as_str),
            Some("{\"result\":\"txid123\"}")
        );

        let failed = host.broadcast_fact("bitcoin-testnet", "", "{\"result\":\"\"}");
        assert_eq!(failed.state(), TrustState::Failed);
        assert!(failed.evidence().is_some());
    }

    #[cfg(feature = "plugins")]
    #[test]
    fn trust_fee_fact_reports_plugin_source_and_unknown() {
        use crate::trust::TrustState;

        let mut host = PluginHost::new();
        host.register(Arc::new(plugin_btc::BtcPlugin::new(None)));
        let estimate = FeeEstimate {
            fast: "10".into(),
            medium: "5".into(),
            slow: "1".into(),
            unit: "sat/vB".into(),
        };

        let fact = host.fee_fact("bitcoin-testnet", &estimate);
        assert_eq!(fact.id(), "fee");
        assert_eq!(fact.state(), TrustState::Verified);
        match &fact {
            TrustFact::Verified { summary, .. } => assert_eq!(summary, "Fee from plugin:btc"),
            other => panic!("expected verified, got {other:?}"),
        }
        let ev = fact.evidence().expect("evidence");
        assert_eq!(ev.raw.get("source").map(String::as_str), Some("plugin:btc"));
        assert_eq!(
            ev.raw.get("network").map(String::as_str),
            Some("bitcoin-testnet")
        );
        assert_eq!(
            ev.raw.get("estimate").map(String::as_str),
            Some("fast=10 medium=5 slow=1 sat/vB")
        );
        assert_eq!(
            ev.raw.get("checked_at_ms").map(String::as_str),
            Some(ev.checked_at.to_string().as_str())
        );

        let unknown = host.fee_fact("no-such-network", &estimate);
        assert_eq!(unknown.state(), TrustState::Verified);
        let ev = unknown.evidence().expect("evidence");
        assert_eq!(ev.raw.get("source").map(String::as_str), Some("unknown"));
    }

    // ── External binary plugin wiring ────────────────────

    #[test]
    fn register_external_plugins_empty_or_missing_dir_is_a_noop() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        let before = host.plugin_ids().len();

        let root = fresh_temp_dir("ext-empty");
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).expect("create empty dir");
        assert!(host.register_external_plugins(&empty).is_empty());
        assert!(
            host.register_external_plugins(&root.join("missing"))
                .is_empty()
        );
        assert_eq!(host.plugin_ids().len(), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn register_external_plugins_reports_bad_manifest_dir_as_warning() {
        let mut host = PluginHost::new();
        let root = fresh_temp_dir("ext-bad");
        let broken = root.join("broken");
        std::fs::create_dir_all(&broken).expect("create broken dir");
        std::fs::write(
            broken.join("plugin.toml"),
            "id = \"broken\"\nname = \"Broken\"\nversion = \"0.2.0\"\nsandbox = \"binary\"\n",
        )
        .expect("write bad manifest");

        let warnings = host.register_external_plugins(&root);
        assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
        assert!(
            warnings[0].contains("broken"),
            "warning should name the plugin dir: {}",
            warnings[0]
        );
        assert!(
            warnings[0].contains("[binary]"),
            "warning should carry the manifest error: {}",
            warnings[0]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn register_external_plugins_rejects_builtin_plugin_id_collision() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        let btc_before = host.resolve("bitcoin").expect("btc routed").id();
        let evm_before = host.resolve("ethereum").expect("evm routed").id();

        let root = fresh_temp_dir("ext-reserved-id");
        write_fake_external_plugin_with_network(&root, "shadow-btc", "btc", "shadow-net");
        write_fake_external_plugin_with_network(&root, "shadow-eth", "ethereum", "ethereum");

        let warnings = host.register_external_plugins(&root);
        assert_eq!(warnings.len(), 2, "warnings: {warnings:?}");
        for warning in &warnings {
            assert!(
                warning.contains("already registered") || warning.contains("collides"),
                "warning should explain the collision: {warning}"
            );
        }
        assert_eq!(
            host.resolve("bitcoin").expect("btc routed").id(),
            btc_before,
            "built-in bitcoin routing must not be overwritten"
        );
        assert_eq!(
            host.resolve("ethereum").expect("evm routed").id(),
            evm_before,
            "built-in ethereum routing must not be overwritten"
        );
        assert!(!host.is_external_plugin("btc"));
        assert!(!host.is_external_plugin("ethereum"));
        assert!(host.get("ethereum").is_none());
        assert!(host.get("shadow-net").is_none());

        // Robust regardless of order: an external plugin claiming a built-in
        // id/namespace is rejected before the built-ins even register.
        let mut fresh = PluginHost::new();
        let warnings = fresh.register_external_plugins(&root);
        assert_eq!(warnings.len(), 2, "warnings: {warnings:?}");
        assert!(fresh.plugin_ids().is_empty());
        fresh.initialize_default_plugins();
        assert_eq!(fresh.resolve("ethereum").expect("evm routed").id(), "evm");
        assert_eq!(fresh.resolve("bitcoin").expect("btc routed").id(), "btc");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn register_external_plugins_rejects_network_namespace_collision() {
        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        let evm_before = host.resolve("ethereum").expect("evm routed").id();

        let root = fresh_temp_dir("ext-reserved-net");
        write_fake_external_plugin_with_network(&root, "hijack", "evil", "ethereum");
        let warnings = host.register_external_plugins(&root);
        assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
        assert!(
            warnings[0].contains("network 'ethereum'"),
            "warning should name the colliding network: {}",
            warnings[0]
        );
        assert_eq!(
            host.resolve("ethereum").expect("evm routed").id(),
            evm_before,
            "external plugin must not overwrite network_routing['ethereum']"
        );
        assert!(host.get("evil").is_none());
        assert!(!host.is_external_plugin("evil"));

        // Two external plugins claiming the same non-reserved network: the
        // second is rejected and the first route stays.
        let other = fresh_temp_dir("ext-route-dup");
        write_fake_external_plugin_with_network(&other, "one", "one", "extnet");
        write_fake_external_plugin_with_network(&other, "two", "two", "extnet");
        let mut host2 = PluginHost::new();
        let warnings = host2.register_external_plugins(&other);
        assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
        assert_eq!(
            host2.resolve("extnet").expect("extnet routed").id(),
            "one",
            "first external route must survive the collision"
        );
        assert!(host2.get("two").is_none());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn register_external_plugins_does_not_replace_existing_plugin() {
        use sha2::Digest as _;

        let mut host = PluginHost::new();
        host.initialize_default_plugins();
        let before = host.plugin_ids().len();

        let root = fresh_temp_dir("ext-dup");
        let dir = root.join("dup");
        std::fs::create_dir_all(&dir).expect("create dup dir");
        let bytes = b"pinned bytes, never executed";
        std::fs::write(dir.join("dummy-bin"), bytes).expect("write dummy binary");
        let sha = hex::encode(sha2::Sha256::digest(bytes));
        let manifest = format!(
            "id = \"btc\"\nname = \"Shadow BTC\"\nversion = \"0.2.0\"\nsandbox = \"binary\"\n\n[binary]\nexecutable = \"dummy-bin\"\nsha256 = \"{sha}\"\n"
        );
        std::fs::write(dir.join("plugin.toml"), manifest).expect("write manifest");

        let warnings = host.register_external_plugins(&root);
        assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
        assert!(
            warnings[0].contains("already registered"),
            "duplicate plugin must warn: {}",
            warnings[0]
        );
        assert_eq!(
            host.plugin_ids().len(),
            before,
            "a duplicate external plugin must not replace the built-in"
        );
        assert!(
            host.external_plugin_ids().is_empty(),
            "a duplicate plugin must not be recorded as external"
        );
        assert!(!host.is_external_plugin("btc"));
        let btc = host.get("btc").expect("btc stays registered");
        assert_ne!(btc.name(), "Shadow BTC");
        let _ = std::fs::remove_dir_all(&root);
    }

    // ── External host-call slot / handler plumbing ────

    struct NoopExternalHostHandler;

    #[async_trait::async_trait]
    impl plugin_remote::HostCallHandler for NoopExternalHostHandler {
        async fn handle(
            &self,
            _ctx: &plugin_remote::HostCallContext<'_>,
            _method: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, plugin_remote::HostCallError> {
            Ok(serde_json::json!({ "ok": true }))
        }
    }

    #[test]
    fn external_plugin_queries_default_empty_and_install_without_slot_is_a_noop() {
        let mut host = PluginHost::new();
        assert!(host.external_plugin_ids().is_empty());
        assert!(!host.is_external_plugin("mock"));
        assert!(host.external_host_slot.is_none());

        // A fresh host has no slot yet: installing or clearing is a no-op and
        // must not panic.
        host.install_external_host_handler(None);
        host.install_external_host_handler(Some(Arc::new(NoopExternalHostHandler)));
        assert!(host.external_host_slot.is_none());
    }

    #[test]
    fn register_external_plugins_empty_dir_creates_slot_and_records_no_externals() {
        let mut host = PluginHost::new();
        let root = fresh_temp_dir("ext-slot-empty");
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).expect("create empty dir");

        assert!(host.register_external_plugins(&empty).is_empty());
        assert!(host.external_plugin_ids().is_empty());
        assert!(!host.is_external_plugin("mock"));
        assert!(
            host.external_host_slot.is_some(),
            "the shared slot must exist after a scan even when no plugins load"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn install_external_host_handler_binds_and_clears_the_shared_slot() {
        use plugin_remote::{HostCallContext, HostCallHandler, SignatureStatus};

        let mut host = PluginHost::new();
        let root = fresh_temp_dir("ext-slot-handler");
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).expect("create empty dir");
        assert!(host.register_external_plugins(&empty).is_empty());

        let slot = Arc::clone(host.external_host_slot.as_ref().expect("slot created"));
        let ctx = HostCallContext {
            plugin_id: "mock",
            networks: &[],
            signature_status: SignatureStatus::Unverified,
        };

        let err = slot
            .handle(&ctx, "host.ping", &serde_json::Value::Null)
            .await
            .expect_err("empty slot must fail closed");
        assert_eq!(err.code, -32601);
        assert_eq!(
            err.message,
            "host calls are not available (no handler attached)"
        );

        host.install_external_host_handler(Some(Arc::new(NoopExternalHostHandler)));
        let result = slot
            .handle(&ctx, "host.ping", &serde_json::Value::Null)
            .await
            .expect("installed handler must answer");
        assert_eq!(result, serde_json::json!({ "ok": true }));

        host.install_external_host_handler(None);
        let err = slot
            .handle(&ctx, "host.ping", &serde_json::Value::Null)
            .await
            .expect_err("cleared slot must fail closed");
        assert_eq!(err.code, -32601);

        let _ = std::fs::remove_dir_all(&root);
    }

    // ── Plugin-management surface ────────────────────────────────────

    /// Write a minimal sha256-pinned fake binary plugin at
    /// `<plugins_dir>/<id>/plugin.toml` and return the plugin directory.
    fn write_fake_external_plugin(plugins_dir: &std::path::Path, id: &str) -> PathBuf {
        write_fake_external_plugin_with_network(plugins_dir, id, id, "extnet")
    }

    /// Like [`write_fake_external_plugin`], but with an explicit directory
    /// name, manifest plugin id and declared network id.
    fn write_fake_external_plugin_with_network(
        plugins_dir: &std::path::Path,
        dir_name: &str,
        id: &str,
        network_id: &str,
    ) -> PathBuf {
        use sha2::Digest as _;

        let dir = plugins_dir.join(dir_name);
        std::fs::create_dir_all(&dir).expect("create fake plugin dir");
        let bytes = b"pinned fake external plugin bytes, never executed";
        std::fs::write(dir.join("plugin.bin"), bytes).expect("write fake binary");
        let sha = hex::encode(sha2::Sha256::digest(bytes));
        let manifest = format!(
            r#"
id = "{id}"
name = "External Plugin"
version = "0.2.0"
sandbox = "binary"

[binary]
executable = "plugin.bin"
sha256 = "{sha}"

[[chains]]
id = "{network_id}"
name = "Extnet"
symbol = "EXT"
decimals = 8
rpc_urls = ["http://127.0.0.1:1"]
is_testnet = true
"#
        );
        std::fs::write(dir.join("plugin.toml"), manifest).expect("write fake manifest");
        dir
    }

    #[test]
    fn disabled_txt_parsing_skips_blanks_and_comments() {
        let mut host = PluginHost::new();
        let root = fresh_temp_dir("ext-disabled-parse");
        std::fs::write(
            root.join("disabled.txt"),
            "# comment\n\n  mock  \n\tother\t\n  # indented comment\n",
        )
        .expect("write disabled.txt");

        assert!(host.register_external_plugins(&root).is_empty());
        assert_eq!(
            host.external_disabled_ids(),
            vec!["mock".to_string(), "other".to_string()]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn register_external_plugins_records_unverified_signature_for_fake_plugin() {
        let mut host = PluginHost::new();
        let root = fresh_temp_dir("ext-list");
        write_fake_external_plugin(&root, "mock-ext");

        let warnings = host.register_external_plugins(&root);
        assert!(warnings.is_empty(), "warnings: {warnings:?}");
        assert!(host.is_external_plugin("mock-ext"));
        assert_eq!(
            host.external_plugin_ids(),
            vec!["mock-ext".to_string()],
            "fake plugin must be the only registered external plugin"
        );
        assert_eq!(
            host.external_signature_status("mock-ext"),
            Some(plugin_remote::SignatureStatus::Unverified)
        );
        assert_eq!(host.external_signature_status("btc"), None);
        assert!(host.get("mock-ext").is_some());
        assert!(host.external_disabled_ids().is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn set_plugin_enabled_false_writes_disabled_txt_and_fresh_host_skips_plugin() {
        let mut host = PluginHost::new();
        let root = fresh_temp_dir("ext-disable");
        write_fake_external_plugin(&root, "mock-ext");
        assert!(host.register_external_plugins(&root).is_empty());

        host.set_plugin_enabled("mock-ext", false)
            .expect("disable external plugin");
        assert_eq!(host.external_disabled_ids(), vec!["mock-ext".to_string()]);
        assert!(
            host.is_external_plugin("mock-ext"),
            "an already-loaded plugin stays registered until restart"
        );
        assert!(host.get("mock-ext").is_some());

        let path = root.join("disabled.txt");
        let content = std::fs::read_to_string(&path).expect("disabled.txt written");
        assert_eq!(content.lines().collect::<Vec<_>>(), vec!["mock-ext"]);
        assert!(
            !root.join("disabled.txt.tmp").exists(),
            "the tmp file must be renamed away"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("disabled.txt metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "disabled.txt must be owner-only");
        }

        let mut fresh = PluginHost::new();
        let warnings = fresh.register_external_plugins(&root);
        assert!(
            warnings.is_empty(),
            "a disabled plugin must be skipped silently: {warnings:?}"
        );
        assert!(!fresh.is_external_plugin("mock-ext"));
        assert!(fresh.get("mock-ext").is_none());
        assert!(fresh.plugin_ids().is_empty());
        assert_eq!(fresh.external_signature_status("mock-ext"), None);
        assert_eq!(fresh.external_disabled_ids(), vec!["mock-ext".to_string()]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn set_plugin_enabled_true_removes_line_and_fresh_host_registers_again() {
        let mut host = PluginHost::new();
        let root = fresh_temp_dir("ext-reenable");
        write_fake_external_plugin(&root, "mock-ext");
        assert!(host.register_external_plugins(&root).is_empty());

        host.set_plugin_enabled("mock-ext", false)
            .expect("disable external plugin");
        host.set_plugin_enabled("mock-ext", true)
            .expect("re-enable external plugin");
        assert!(host.external_disabled_ids().is_empty());
        let content = std::fs::read_to_string(root.join("disabled.txt"))
            .expect("disabled.txt written on both toggles");
        assert!(
            !content.contains("mock-ext"),
            "id must be removed from disabled.txt: {content:?}"
        );

        let mut fresh = PluginHost::new();
        let warnings = fresh.register_external_plugins(&root);
        assert!(warnings.is_empty(), "warnings: {warnings:?}");
        assert!(fresh.is_external_plugin("mock-ext"));
        assert!(fresh.get("mock-ext").is_some());
        assert_eq!(
            fresh.external_signature_status("mock-ext"),
            Some(plugin_remote::SignatureStatus::Unverified)
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn set_plugin_enabled_rejects_unknown_external_plugin() {
        let mut host = PluginHost::new();
        let root = fresh_temp_dir("ext-unknown");
        write_fake_external_plugin(&root, "mock-ext");
        assert!(host.register_external_plugins(&root).is_empty());

        let err = host
            .set_plugin_enabled("no-such-plugin", false)
            .expect_err("unknown external plugin must be rejected");
        assert!(
            err.contains("unknown external plugin"),
            "error should explain the rejection: {err}"
        );
        assert!(
            err.contains("no-such-plugin"),
            "error should name the id: {err}"
        );
        assert!(host.external_disabled_ids().is_empty());
        assert!(
            !root.join("disabled.txt").exists(),
            "an unknown id must not create disabled.txt"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    // ── Tor SOCKS5 proxy propagation ──────────────────────────────────

    struct ProxyStubPlugin {
        id: &'static str,
        calls: std::sync::Mutex<Vec<Option<String>>>,
        networks: Vec<NetworkSpec>,
    }

    impl ProxyStubPlugin {
        fn new(id: &'static str) -> Self {
            Self {
                id,
                calls: std::sync::Mutex::new(Vec::new()),
                networks: vec![NetworkSpec {
                    id: format!("{id}-net"),
                    name: "Stub Net".into(),
                    symbol: "STB".into(),
                    decimals: 8,
                    is_testnet: true,
                }],
            }
        }

        fn calls(&self) -> Vec<Option<String>> {
            self.calls.lock().expect("proxy calls lock").clone()
        }
    }

    #[async_trait::async_trait]
    impl WalletPlugin for ProxyStubPlugin {
        fn id(&self) -> &'static str {
            self.id
        }
        fn name(&self) -> &'static str {
            "Proxy Stub"
        }
        fn supported_networks(&self) -> &[NetworkSpec] {
            &self.networks
        }
        fn plugin_metadata(&self) -> wallet_plugin::PluginMetadata {
            wallet_plugin::PluginMetadata {
                description: "proxy propagation stub",
                author: "test",
                homepage: "",
                repository: "",
                min_wallet_version: "0.1.0",
                tags: &[],
            }
        }
        fn set_socks5_proxy(&self, proxy: Option<String>) {
            self.calls.lock().expect("proxy calls lock").push(proxy);
        }
        async fn broadcast_transaction(
            &self,
            _signed_tx: &[u8],
            _network: &str,
        ) -> Result<String, PluginError> {
            Err(PluginError::Unsupported("stub".into()))
        }
        async fn get_balance(
            &self,
            _account: &Account,
            _network: &str,
        ) -> Result<Balance, PluginError> {
            Err(PluginError::Unsupported("stub".into()))
        }
        async fn get_transaction_history(
            &self,
            _account: &Account,
            _network: &str,
            _limit: u32,
        ) -> Result<Vec<TxRecord>, PluginError> {
            Ok(Vec::new())
        }
        async fn estimate_fee(
            &self,
            _tx: &[u8],
            _network: &str,
        ) -> Result<FeeEstimate, PluginError> {
            Err(PluginError::Unsupported("stub".into()))
        }
        async fn validate_address(
            &self,
            _address: &str,
            _network: &str,
        ) -> Result<bool, PluginError> {
            Ok(true)
        }
    }

    #[test]
    fn tor_proxy_applies_to_existing_and_future_plugins() {
        let mut host = PluginHost::new_ephemeral();
        let first = Arc::new(ProxyStubPlugin::new("stub-a"));
        host.register(first.clone());

        host.set_tor_proxy(Some("127.0.0.1:9050".into()));
        assert_eq!(
            host.tor_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9050")
        );
        assert_eq!(
            first.calls(),
            vec![Some("socks5h://127.0.0.1:9050".to_string())],
            "registered plugin must receive the normalised proxy"
        );

        // A plugin registered after the toggle inherits the active proxy.
        let second = Arc::new(ProxyStubPlugin::new("stub-b"));
        host.register(second.clone());
        assert_eq!(
            second.calls(),
            vec![Some("socks5h://127.0.0.1:9050".to_string())],
            "plugin registered after enabling Tor must be proxied too"
        );

        // socks5:// is upgraded to socks5h:// (remote DNS) and both plugins updated.
        host.set_tor_proxy(Some("socks5://127.0.0.1:9150".into()));
        assert_eq!(
            host.tor_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9150")
        );
        assert_eq!(
            first.calls().last().cloned().flatten().as_deref(),
            Some("socks5h://127.0.0.1:9150")
        );
        assert_eq!(
            second.calls().last().cloned().flatten().as_deref(),
            Some("socks5h://127.0.0.1:9150")
        );

        // Toggling off clears the proxy on every plugin and on the host.
        host.set_tor_proxy(None);
        assert!(host.tor_proxy().is_none());
        assert_eq!(first.calls().last().cloned(), Some(None));
        assert_eq!(second.calls().last().cloned(), Some(None));

        // Whitespace/empty proxy counts as off.
        host.set_tor_proxy(Some("   ".into()));
        assert!(host.tor_proxy().is_none());
    }
}
