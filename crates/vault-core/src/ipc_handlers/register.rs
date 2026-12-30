//! Registration entry points for the `vault.*` JSON-RPC methods.
//!
//! [`register_vault_handlers_with`] builds the shared [`Ctx`] once and hands it
//! to each feature module's `register` function, which installs that feature's
//! handlers in a fixed order. The auth guard is installed last, so every
//! registered method — including any registered ad hoc later — passes through
//! [`super::auth::AUTH_TABLE`] first.

use ipc_core::handler::MessageHandler;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::sync::RwLock;

use crate::approval::ApprovalQueue;
use crate::beta_gate::BetaGate;
use crate::capability::CapabilityAuthority;
use crate::host::PluginHost;
use crate::ledger::LedgerManager;

use super::auth::auth_guard_with_secrets;
use super::{
    accounts, backup, balance, beta_gate, fee, fiat, initialize, labels, ledger, multisig, pending,
    plugins, send, status, token, tor, unlock, x402_pay,
};

use crate::fiat::PriceService;
use crate::tor::TorController;

/// Shared state handed to every feature module's handler registration.
///
/// Held by `Arc` so each handler closure can clone what it needs and operate
/// independently without borrowing the Vault struct.
#[derive(Clone)]
pub(super) struct Ctx {
    pub(super) plugin_host: Arc<RwLock<PluginHost>>,
    pub(super) seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    pub(super) mnemonic: Arc<RwLock<Option<String>>>,
    pub(super) initialized: Arc<AtomicBool>,
    pub(super) approval_queue: Arc<RwLock<ApprovalQueue>>,
    pub(super) auth_manager: Arc<auth_core::AuthManager>,
    pub(super) capabilities: Arc<CapabilityAuthority>,
    /// Staged mnemonic produced by `vault.stage_mnemonic`. Held in Rust memory so
    /// a freshly generated phrase is returned to the UI once for backup, then
    /// consumed by `vault.initialize` without the UI re-sending the seed.
    pub(super) staged_mnemonic: Arc<RwLock<Option<zeroize::Zeroizing<String>>>>,
    /// Persisted beta-gate state (`<data_dir>/beta-gate.json`). Defaults to
    /// `<home>/.gullbur`; tests can inject a temp directory via
    /// [`register_vault_handlers_with`].
    pub(super) beta_gate: Arc<BetaGate>,
    /// Ledger device access (production: real hidraw transport; tests inject a
    /// mock transport factory via [`register_vault_handlers_with_ledger`]).
    pub(super) ledger: LedgerManager,
    /// Where and under which device key `vault.initialize` persists the sealed
    /// seed (same sealing as `Vault::initialize`, atomic 0600 `keystore`).
    pub(super) seed_persistence: crate::SeedPersistence,
    /// Serialises read-modify-write cycles on the encrypted non-seed store
    /// (`store.enc`: account labels, address book).
    pub(super) store_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serialises `vault.initialize` so concurrent calls cannot both persist
    /// (and overwrite) the keystore.
    pub(super) init_lock: Arc<tokio::sync::Mutex<()>>,
    /// Tor preference + proxy controller shared with the Vault so the WS and
    /// Tauri surfaces read and write the same Tor state.
    pub(super) tor: Arc<TorController>,
    /// Opt-in fiat price service (encrypted settings + 5-minute price cache,
    /// Tor-proxied when Tor is enabled).
    pub(super) fiat: Arc<PriceService>,
}

/// Register all vault JSON-RPC methods on the given handler.
///
/// Captures the shared Arc'd state so each handler closure can
/// operate independently without borrowing the Vault struct.
///
/// Creates and returns its own [`CapabilityAuthority`] (used by callers that do not
/// have a vault-wide authority to share). Callers that own an authority should call
/// [`register_vault_handlers_with`] so capabilities minted by `vault.unlock` and by
/// the Tauri unlock commands verify against the same store.
pub fn register_vault_handlers(
    handler: &mut MessageHandler,
    plugin_host: Arc<RwLock<PluginHost>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    initialized: Arc<AtomicBool>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    auth_manager: Arc<auth_core::AuthManager>,
) -> Arc<CapabilityAuthority> {
    let capabilities = Arc::new(CapabilityAuthority::new());
    let beta_gate = Arc::new(BetaGate::default_home());
    register_vault_handlers_with(
        handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        auth_manager,
        Arc::clone(&capabilities),
        beta_gate,
    );
    capabilities
}

/// Register all vault JSON-RPC methods, sharing a caller-owned capability authority.
///
/// The guard installed here verifies per-call capability tokens against `capabilities`,
/// and the `vault.unlock` handler mints new tokens into the same authority.
#[allow(clippy::too_many_arguments)]
pub fn register_vault_handlers_with(
    handler: &mut MessageHandler,
    plugin_host: Arc<RwLock<PluginHost>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    initialized: Arc<AtomicBool>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    auth_manager: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    beta_gate: Arc<BetaGate>,
) {
    register_vault_handlers_with_ledger(
        handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        auth_manager,
        capabilities,
        beta_gate,
        LedgerManager::new(),
    );
}

/// Like [`register_vault_handlers_with`], with an explicit [`LedgerManager`]
/// so tests (or an embedding) can supply a scripted mock transport factory.
/// Production callers use [`register_vault_handlers_with`], which installs the
/// default manager that opens the real Linux hidraw transport.
#[allow(clippy::too_many_arguments)]
pub fn register_vault_handlers_with_ledger(
    handler: &mut MessageHandler,
    plugin_host: Arc<RwLock<PluginHost>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    initialized: Arc<AtomicBool>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    auth_manager: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    beta_gate: Arc<BetaGate>,
    ledger: LedgerManager,
) {
    let seed_persistence = crate::SeedPersistence::default_home();
    let tor = Arc::new(TorController::default_home());
    let fiat = Arc::new(PriceService::new(
        seed_persistence.clone(),
        Arc::clone(&tor),
    ));
    register_vault_handlers_inner(
        handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        auth_manager,
        capabilities,
        beta_gate,
        ledger,
        seed_persistence,
        tor,
        fiat,
    );
}

/// Like [`register_vault_handlers_with`], with an explicit seed-persistence
/// target so `vault.initialize` writes the sealed seed to the caller's data
/// directory with the caller's device-key provider instead of `~/.gullbur`.
#[allow(clippy::too_many_arguments)]
pub fn register_vault_handlers_with_persistence(
    handler: &mut MessageHandler,
    plugin_host: Arc<RwLock<PluginHost>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    initialized: Arc<AtomicBool>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    auth_manager: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    beta_gate: Arc<BetaGate>,
    seed_persistence: crate::SeedPersistence,
) {
    let tor = Arc::new(TorController::for_persistence(&seed_persistence));
    let fiat = Arc::new(PriceService::new(
        seed_persistence.clone(),
        Arc::clone(&tor),
    ));
    register_vault_handlers_inner(
        handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        auth_manager,
        capabilities,
        beta_gate,
        LedgerManager::new(),
        seed_persistence,
        tor,
        fiat,
    );
}

/// Like [`register_vault_handlers_with_persistence`], with an explicit
/// [`TorController`] shared with the caller (the `Vault` and the WS lifecycle
/// server must observe the same enabled/proxy state).
#[allow(clippy::too_many_arguments)]
pub fn register_vault_handlers_with_tor_persistence(
    handler: &mut MessageHandler,
    plugin_host: Arc<RwLock<PluginHost>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    initialized: Arc<AtomicBool>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    auth_manager: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    beta_gate: Arc<BetaGate>,
    seed_persistence: crate::SeedPersistence,
    tor: Arc<TorController>,
) {
    let fiat = Arc::new(PriceService::new(
        seed_persistence.clone(),
        Arc::clone(&tor),
    ));
    register_vault_handlers_inner(
        handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        auth_manager,
        capabilities,
        beta_gate,
        LedgerManager::new(),
        seed_persistence,
        tor,
        fiat,
    );
}

/// Like [`register_vault_handlers_with_tor_persistence`], with an explicit
/// [`PriceService`] so tests can inject a mock fetcher/clock (no network).
#[allow(clippy::too_many_arguments)]
pub fn register_vault_handlers_with_fiat_persistence(
    handler: &mut MessageHandler,
    plugin_host: Arc<RwLock<PluginHost>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    initialized: Arc<AtomicBool>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    auth_manager: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    beta_gate: Arc<BetaGate>,
    seed_persistence: crate::SeedPersistence,
    tor: Arc<TorController>,
    fiat: Arc<PriceService>,
) {
    register_vault_handlers_inner(
        handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        auth_manager,
        capabilities,
        beta_gate,
        LedgerManager::new(),
        seed_persistence,
        tor,
        fiat,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_vault_handlers_inner(
    handler: &mut MessageHandler,
    plugin_host: Arc<RwLock<PluginHost>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
    initialized: Arc<AtomicBool>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    auth_manager: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    beta_gate: Arc<BetaGate>,
    ledger: LedgerManager,
    seed_persistence: crate::SeedPersistence,
    tor: Arc<TorController>,
    fiat: Arc<PriceService>,
) {
    // Staged mnemonic produced by `vault.stage_mnemonic`. Held in Rust memory so
    // a freshly generated phrase is returned to the UI once for backup, then
    // consumed by `vault.initialize` without the UI re-sending the seed.
    let staged_mnemonic: Arc<RwLock<Option<zeroize::Zeroizing<String>>>> =
        Arc::new(RwLock::new(None));

    // Install the vault-side `host.sign_request` handler on the shared slot
    // created by `PluginHost::register_external_plugins` before `Ctx` consumes
    // the Arcs. Sync `try_write`: if the host is busy the install fails closed
    // (the slot stays empty and host calls answer -32601).
    let external_sign = Arc::new(crate::external_sign::ExternalSignHandler::new(
        Arc::clone(&plugin_host),
        Arc::clone(&seed),
        Arc::clone(&approval_queue),
        Arc::clone(&auth_manager),
        Arc::clone(&beta_gate),
    ));
    let external_sign: Arc<dyn plugin_remote::HostCallHandler> = external_sign;
    match plugin_host.try_write() {
        Ok(mut host) => host.install_external_host_handler(Some(external_sign)),
        Err(_) => tracing::warn!("external sign handler not installed: plugin host busy"),
    }

    // Apply any persisted Tor preference to the plugin host before handlers
    // run, and best-effort start the daemon when the preference is ON.
    if let Ok(host) = plugin_host.try_read() {
        tor.sync_host(&host);
    } else {
        tracing::warn!("Tor proxy not applied at registration: plugin host busy");
    }
    if tor.enabled() {
        tor.ensure_daemon();
    }

    let ctx = Ctx {
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        auth_manager,
        capabilities,
        staged_mnemonic,
        beta_gate,
        ledger,
        seed_persistence,
        store_lock: fiat.store_lock(),
        init_lock: Arc::new(tokio::sync::Mutex::new(())),
        tor,
        fiat,
    };

    initialize::register(handler, &ctx);
    status::register(handler, &ctx);
    tor::register(handler, &ctx);
    accounts::register(handler, &ctx);
    labels::register(handler, &ctx);
    fiat::register(handler, &ctx);
    pending::register(handler, &ctx);
    ledger::register(handler, &ctx);
    multisig::register(handler, &ctx);
    backup::register(handler, &ctx);
    balance::register(handler, &ctx);
    send::register(handler, &ctx);
    token::register(handler, &ctx);
    x402_pay::register(handler, &ctx);
    fee::register(handler, &ctx);
    plugins::register(handler, &ctx);
    beta_gate::register(handler, &ctx);
    unlock::register(handler, &ctx);

    // E4: one table, enforced before any handler runs. Per-handler `enforce_auth` calls are
    // gone; a handler registered without an AUTH_TABLE entry is denied by the guard.
    // F8: the guard also verifies the per-call capability token in `params.__capability`.
    // Beta gate: after auth, mainnet network calls are refused until acknowledged.
    handler.set_guard(auth_guard_with_secrets(
        Arc::clone(&ctx.auth_manager),
        Arc::clone(&ctx.capabilities),
        Arc::clone(&ctx.plugin_host),
        Arc::clone(&ctx.beta_gate),
        Arc::clone(&ctx.approval_queue),
        Arc::clone(&ctx.seed),
        Arc::clone(&ctx.mnemonic),
    ));
}
