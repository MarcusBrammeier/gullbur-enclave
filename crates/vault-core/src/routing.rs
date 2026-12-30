//! Plugin registration, routing, external plugins, and routed operations.
//!
//! Owns the host lifecycle (default/external plugin registration, proxy
//! propagation, `disabled.txt` persistence, trust-evidence adapters, and the
//! routed `WalletPlugin` operations that dispatch by network).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use crate::trust::TrustFact;
use crate::trust::emitters;
use wallet_plugin::{
    Account, Balance, FeeEstimate, PluginError, TokenMetadata, TxRecord, WalletPlugin,
};

use super::accounts_store::{addresses_equal, attach_xmr_scan_state, load_accounts_from_disk};
use super::guards::HARDWARE_SIGNING_UNSUPPORTED;
use super::{BUILTIN_NETWORK_NAMESPACES, BUILTIN_PLUGIN_IDS, PluginHost};

/// File in the external plugins directory listing disabled plugin IDs
/// (one per line; blank lines and `#` comments ignored).
const DISABLED_PLUGINS_FILE: &str = "disabled.txt";
/// Read the disabled external plugin IDs from `<plugins_dir>/disabled.txt`.
/// Missing file (or unreadable file) yields an empty set.
pub(super) fn load_disabled_external_plugins(plugins_dir: &std::path::Path) -> HashSet<String> {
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
pub(super) fn persist_disabled_external_plugins(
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

pub(super) fn reserved_builtin_plugin_id(id: &str) -> bool {
    BUILTIN_PLUGIN_IDS
        .iter()
        .chain(BUILTIN_NETWORK_NAMESPACES.iter())
        .any(|reserved| reserved.eq_ignore_ascii_case(id))
}

pub(super) fn reserved_builtin_network(network: &str) -> bool {
    let lower = network.to_ascii_lowercase();
    lower.starts_with("eip155:")
        || BUILTIN_NETWORK_NAMESPACES
            .iter()
            .any(|reserved| reserved.eq_ignore_ascii_case(&lower))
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
    pub(super) async fn plugin_create_account(
        plugin: &Arc<dyn WalletPlugin>,
        seed: &[u8],
        index: u32,
        network: &str,
    ) -> Result<Account, PluginError> {
        let signer = crypto_core::signer_handle::LocalSigner::new(seed.to_vec());
        plugin.create_account_with(&signer, index, network).await
    }

    pub(super) async fn plugin_sign_transaction(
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
