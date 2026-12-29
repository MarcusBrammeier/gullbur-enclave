//! Dispatcher over the registered `vault.*` handler map.
//!
//! [`VaultDispatcher`] wraps a [`MessageHandler`] populated by
//! [`super::register::register_vault_handlers_with`], so every entry point
//! (WebSocket IPC, Tauri commands, encrypted isolation bridge) runs the same
//! handlers behind the same authorization guard.

use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::sync::RwLock;

use crate::approval::ApprovalQueue;
use crate::beta_gate::BetaGate;
use crate::capability::CapabilityAuthority;
use crate::host::PluginHost;
use crate::tor::TorController;

use super::register::register_vault_handlers_inner;
use super::register::register_vault_handlers_with;

/// A dispatcher over the registered vault handler map — the exact same handlers and
/// `auth_rule` / `auth_guard` authorization check the WebSocket IPC server runs.
///
/// The Tauri command surface and the encrypted isolation bridge must dispatch through this
/// type (or [`crate::Vault::dispatch_registered`], which owns one backed by the vault's
/// shared state) instead of calling `PluginHost` methods directly or keeping a parallel
/// `match method` table. That collapses every entry point onto one handler implementation
/// and one capability gate.
pub struct VaultDispatcher {
    handler: MessageHandler,
}

impl VaultDispatcher {
    /// Build a dispatcher over the vault handler registry, sharing the caller's state Arcs
    /// and capability authority. The guard installed by [`register_vault_handlers_with`]
    /// applies to every dispatch.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        plugin_host: Arc<RwLock<PluginHost>>,
        seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
        mnemonic: Arc<RwLock<Option<String>>>,
        initialized: Arc<AtomicBool>,
        approval_queue: Arc<RwLock<ApprovalQueue>>,
        auth_manager: Arc<auth_core::AuthManager>,
        capabilities: Arc<CapabilityAuthority>,
        beta_gate: Arc<BetaGate>,
    ) -> Self {
        let mut handler = MessageHandler::new();
        register_vault_handlers_with(
            &mut handler,
            plugin_host,
            seed,
            mnemonic,
            initialized,
            approval_queue,
            auth_manager,
            capabilities,
            beta_gate,
        );
        Self { handler }
    }

    /// Build a dispatcher whose `vault.initialize` handler persists the sealed
    /// seed to the given data directory/provider (used by `Vault` so its
    /// registered-handler surface matches the vault's lifecycle storage).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_persistence(
        plugin_host: Arc<RwLock<PluginHost>>,
        seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
        mnemonic: Arc<RwLock<Option<String>>>,
        initialized: Arc<AtomicBool>,
        approval_queue: Arc<RwLock<ApprovalQueue>>,
        auth_manager: Arc<auth_core::AuthManager>,
        capabilities: Arc<CapabilityAuthority>,
        beta_gate: Arc<BetaGate>,
        persistence: crate::SeedPersistence,
        tor: Arc<TorController>,
    ) -> Self {
        let mut handler = MessageHandler::new();
        let fiat = Arc::new(crate::fiat::PriceService::new(
            persistence.clone(),
            Arc::clone(&tor),
        ));
        register_vault_handlers_inner(
            &mut handler,
            plugin_host,
            seed,
            mnemonic,
            initialized,
            approval_queue,
            auth_manager,
            capabilities,
            beta_gate,
            crate::ledger::LedgerManager::new(),
            persistence,
            tor,
            fiat,
        );
        Self { handler }
    }

    /// Dispatch a JSON method + params through the registered handler map.
    ///
    /// Consults [`super::auth::AUTH_TABLE`] / [`super::auth::auth_guard`] exactly as the WS
    /// server does: protected
    /// methods require an unlocked vault and a valid `params.__capability` token; the
    /// reserved key is stripped before the handler sees the params. Returns the handler's
    /// JSON result or the JSON-RPC error (e.g. `-32002` for a missing/invalid capability,
    /// `-32601` for an unregistered method).
    pub async fn dispatch(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let request = JsonRpcRequest::new(method, Some(params), 1);
        match self.handler.dispatch(request).await {
            DispatchResult::Success(response) => Ok(response.result),
            DispatchResult::Error(error) => Err(error.error),
        }
    }
}
