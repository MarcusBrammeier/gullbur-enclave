//! Plugin host — manages registration, lifecycle, and dispatch for all blockchain plugins.
//!
//! Module layout:
//! - [`accounts_store`]: encrypted account persistence and stored-account methods.
//! - [`routing`]: plugin registration, external plugins, and routed operations.
//! - [`guards`]: watch-only/hardware/multisig/testnet-only guards.
//!
//! `PluginHost` lives here; the implementation blocks and their helpers are in
//! the submodules, with every previously public item re-exported at this path.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use wallet_plugin::{Account, WalletPlugin};

#[path = "accounts_store.rs"]
mod accounts_store;
#[path = "guards.rs"]
mod guards;
#[path = "routing.rs"]
mod routing;

#[cfg(feature = "plugins")]
pub use accounts_store::attach_xmr_scan_state;
pub use guards::HARDWARE_SIGNING_UNSUPPORTED;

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

impl Default for PluginHost {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
