//! Opt-in fiat price display handlers
//! (`vault.get_fiat_settings`, `vault.set_fiat_enabled`, `vault.get_fiat_prices`).
//!
//! `vault.get_fiat_settings` and `vault.get_fiat_prices` are Open: the
//! settings are an opt-in UI preference and the prices are public market data
//! (no account data), mirroring `vault.get_tor_status` / `vault.get_beta_gate`.
//! `vault.set_fiat_enabled` persists the preference in the encrypted store and
//! is Protected (`BiometricUnlocked`), mirroring the other mutating admin
//! surfaces. Fetch failures in `vault.get_fiat_prices` are non-fatal: the
//! handler returns the cached snapshot with `stale: true` (or empty prices).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::sync::Arc;

use crate::fiat::FiatPricesResponse;
use crate::store::FiatSettings;

use super::register::Ctx;

fn store_error(error: impl std::fmt::Display) -> RpcError {
    RpcError::new(-32000, format!("Vault store error: {error}"))
}

fn settings_json(settings: &FiatSettings) -> Value {
    json!({
        "enabled": settings.enabled,
        "currency": settings.currency,
    })
}

fn prices_json(snapshot: &FiatPricesResponse) -> Result<Value, RpcError> {
    serde_json::to_value(snapshot)
        .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
}

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.get_fiat_settings ─────────────────────────────────────────
    // Open read of the persisted opt-in preference (`{enabled, currency}`).
    {
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.get_fiat_settings", move |_params: Value| {
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let _guard = lock.lock().await;
                let store = persistence.open_store_for_read().map_err(store_error)?;
                let settings = store.fiat_settings().map_err(store_error)?;
                Ok(settings_json(&settings))
            }
        });
    }

    // ── vault.set_fiat_enabled ──────────────────────────────────────────
    // Protected: persists `{enabled: bool}` in the encrypted `fiat` section.
    {
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.set_fiat_enabled", move |params: Value| {
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let enabled = params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .ok_or_else(RpcError::invalid_params)?;
                let _guard = lock.lock().await;
                let mut store = persistence.open_store_for_write().map_err(store_error)?;
                let mut settings = store.fiat_settings().map_err(store_error)?;
                settings.enabled = enabled;
                store.set_fiat_settings(&settings).map_err(store_error)?;
                store.save().map_err(store_error)?;
                Ok(settings_json(&settings))
            }
        });
    }

    // ── vault.get_fiat_prices ───────────────────────────────────────────
    // Open read of public market data; fetches on demand when stale/forced
    // and fiat display is enabled. Non-fatal on fetch/store errors.
    {
        let fiat = Arc::clone(&ctx.fiat);
        handler.register("vault.get_fiat_prices", move |params: Value| {
            let fiat = Arc::clone(&fiat);
            async move {
                let force = match params.get("force") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(force)) => *force,
                    Some(_) => return Err(RpcError::invalid_params()),
                };
                let snapshot = fiat.snapshot(force).await;
                prices_json(&snapshot)
            }
        });
    }
}
