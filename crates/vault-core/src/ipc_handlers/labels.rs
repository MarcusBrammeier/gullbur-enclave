//! Account labels and address book handlers (`vault.set_account_label`,
//! `vault.list_labels`, `vault.address_book_add`, `vault.address_book_list`,
//! `vault.address_book_remove`).
//!
//! Persistence lives in the encrypted non-seed store (`vault-store` →
//! `<data_dir>/store.enc`, AES-256-GCM `GBAF` envelope, atomic write): the
//! `labels` section is a map `{account_id: label}` and the `address_book`
//! section is an array of [`vault_store::AddressBookEntry`]. There is no
//! plaintext fallback.

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use wallet_plugin::PluginError;

use crate::host::PluginHost;
use crate::store::AddressBookEntry;

use super::register::Ctx;

/// Maximum length of an account label, in Unicode scalar values.
pub const MAX_LABEL_CHARS: usize = 64;
/// Maximum length of an address-book recipient name, in Unicode scalar values.
pub const MAX_ADDRESS_BOOK_NAME_CHARS: usize = 64;

fn store_error(error: impl std::fmt::Display) -> RpcError {
    RpcError::new(-32000, format!("Vault store error: {error}"))
}

fn required_string(params: &Value, key: &str) -> Result<String, RpcError> {
    match params.get(key) {
        Some(Value::String(value)) => Ok(value.clone()),
        _ => Err(RpcError::new(-32602, format!("{key} must be a string"))),
    }
}

fn parse_account_id(params: &Value) -> Result<String, RpcError> {
    let raw = required_string(params, "account_id")?;
    let id = raw.trim();
    if id.is_empty() {
        return Err(RpcError::new(
            -32602,
            "account_id must be a non-empty string",
        ));
    }
    Ok(id.to_string())
}

fn parse_label(params: &Value) -> Result<String, RpcError> {
    let raw = required_string(params, "label")?;
    let label = raw.trim();
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(RpcError::new(
            -32602,
            format!("label must be at most {MAX_LABEL_CHARS} characters"),
        ));
    }
    Ok(label.to_string())
}

fn parse_network_and_address(params: &Value) -> Result<(String, String), RpcError> {
    let network = required_string(params, "network")?.trim().to_string();
    if network.is_empty() {
        return Err(RpcError::new(-32602, "network must be a non-empty string"));
    }
    let address = required_string(params, "address")?.trim().to_string();
    if address.is_empty() {
        return Err(RpcError::new(-32602, "address must be a non-empty string"));
    }
    Ok((network, address))
}

fn parse_address_book_name(params: &Value) -> Result<String, RpcError> {
    let raw = required_string(params, "name")?;
    let name = raw.trim();
    let count = name.chars().count();
    if count == 0 || count > MAX_ADDRESS_BOOK_NAME_CHARS {
        return Err(RpcError::new(
            -32602,
            format!("name must be 1 to {MAX_ADDRESS_BOOK_NAME_CHARS} characters"),
        ));
    }
    Ok(name.to_string())
}

fn parse_entry_id(params: &Value) -> Result<String, RpcError> {
    let raw = required_string(params, "id")?;
    let id = raw.trim();
    if id.is_empty() {
        return Err(RpcError::new(-32602, "id must be a non-empty string"));
    }
    Ok(id.to_string())
}

/// Validate `network` + `address` through the routed plugin, matching the
/// watch-only account path: unknown network / invalid address → `-32602`.
async fn validate_network_address(
    plugin_host: &Arc<RwLock<PluginHost>>,
    network: &str,
    address: &str,
) -> Result<(), RpcError> {
    let host = plugin_host.read().await;
    match host.validate_address(address, network).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(RpcError::new(
            -32602,
            format!("address is not valid for network '{network}'"),
        )),
        Err(PluginError::InvalidAddress(msg)) | Err(PluginError::UnsupportedNetwork(msg)) => {
            Err(RpcError::new(-32602, msg))
        }
        Err(error) => Err(RpcError::new(
            -32000,
            format!("Address validation failed: {error}"),
        )),
    }
}

/// Deterministic, UUID-free entry id: first 8 bytes (16 hex chars) of
/// `SHA-256(network || "\n" || address)`. Updating a name for the same
/// `(network, address)` keeps the same id.
fn address_book_id(network: &str, address: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(network.as_bytes());
    hasher.update(b"\n");
    hasher.update(address.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.set_account_label ─────────────────────────────────────────
    // Protected; trims the label, rejects >64 chars, an empty label clears
    // the entry. Persists to the encrypted store's `labels` section.
    {
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.set_account_label", move |params: Value| {
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let account_id = parse_account_id(&params)?;
                let label = parse_label(&params)?;
                let _guard = lock.lock().await;
                let mut store = persistence.open_store_for_write().map_err(store_error)?;
                store
                    .set_label(
                        &account_id,
                        if label.is_empty() {
                            None
                        } else {
                            Some(label.as_str())
                        },
                    )
                    .map_err(store_error)?;
                store.save().map_err(store_error)?;
                Ok(json!({
                    "account_id": account_id,
                    "label": label,
                }))
            }
        });
    }

    // ── vault.list_labels ───────────────────────────────────────────────
    // Protected read surface (unlocked + capability): returns
    // `{labels: {account_id: label}}`.
    {
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.list_labels", move |_params: Value| {
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let _guard = lock.lock().await;
                let store = persistence.open_store_for_read().map_err(store_error)?;
                let labels = store.labels().map_err(store_error)?;
                let labels = serde_json::to_value(labels)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))?;
                Ok(json!({ "labels": labels }))
            }
        });
    }

    // ── vault.address_book_add ──────────────────────────────────────────
    // Protected; validates network/address through the plugin, trims the
    // name (1..=64 chars), dedupes on `(network, address)` by updating the
    // existing entry's name (keeping its id + created_at), persists.
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        let gate = Arc::clone(&ctx.beta_gate);
        handler.register("vault.address_book_add", move |params: Value| {
            let ph = Arc::clone(&ph);
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            let gate = Arc::clone(&gate);
            async move {
                let (network, address) = parse_network_and_address(&params)?;
                let name = parse_address_book_name(&params)?;
                // Beta gate check with the trimmed network (before any approval
                // or mutation) so whitespace spelling cannot slip past it.
                if crate::beta_gate::mainnet_locked(&ph, &gate, &json!({ "network": &network })) {
                    return Err(RpcError::with_data(
                        -32001,
                        crate::beta_gate::mainnet_locked_message(),
                        json!({ "beta_gate": "mainnet_locked" }),
                    ));
                }
                validate_network_address(&ph, &network, &address).await?;

                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert(
                        "purpose".into(),
                        "Add or update address-book recipient".into(),
                    );
                    summary.insert("network".into(), network.clone());
                    summary.insert("address".into(), address.clone());
                    summary.insert("name".into(), name.clone());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.address_book_add",
                        "Approve address book change",
                        summary,
                        &params,
                    )
                    .await?;
                }

                let entry = AddressBookEntry {
                    id: address_book_id(&network, &address),
                    network,
                    address,
                    name,
                    created_at: unix_seconds(),
                };

                let _guard = lock.lock().await;
                let mut store = persistence.open_store_for_write().map_err(store_error)?;
                let stored = store
                    .upsert_address_book_entry(entry)
                    .map_err(store_error)?;
                store.save().map_err(store_error)?;
                serde_json::to_value(&stored)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
            }
        });
    }

    // ── vault.address_book_list ─────────────────────────────────────────
    // Protected read surface (unlocked + capability): returns
    // `{entries: [...]}` sorted by name.
    {
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.address_book_list", move |_params: Value| {
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let _guard = lock.lock().await;
                let store = persistence.open_store_for_read().map_err(store_error)?;
                let mut entries = store.address_book().map_err(store_error)?;
                entries.sort_by(|a, b| {
                    a.name
                        .to_lowercase()
                        .cmp(&b.name.to_lowercase())
                        .then_with(|| a.name.cmp(&b.name))
                        .then_with(|| a.id.cmp(&b.id))
                });
                let entries = serde_json::to_value(entries)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))?;
                Ok(json!({ "entries": entries }))
            }
        });
    }

    // ── vault.address_book_remove ───────────────────────────────────────
    // Protected; unknown id → -32602 (invalid params), persists removal.
    {
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.address_book_remove", move |params: Value| {
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            async move {
                let id = parse_entry_id(&params)?;
                // Look up the entry for the approval prompt (short read lock,
                // dropped before the waiting approval can block writers).
                let existing = {
                    let _guard = lock.lock().await;
                    let store = persistence.open_store_for_read().map_err(store_error)?;
                    store
                        .address_book()
                        .map_err(store_error)?
                        .into_iter()
                        .find(|entry| entry.id == id)
                };
                let Some(entry) = existing else {
                    return Err(RpcError::new(
                        -32602,
                        format!("unknown address book entry: {id}"),
                    ));
                };

                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("purpose".into(), "Remove address-book recipient".into());
                    summary.insert("id".into(), id.clone());
                    summary.insert("network".into(), entry.network.clone());
                    summary.insert("address".into(), entry.address.clone());
                    summary.insert("name".into(), entry.name.clone());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.address_book_remove",
                        "Approve removing address book entry",
                        summary,
                        &params,
                    )
                    .await?;
                }

                let _guard = lock.lock().await;
                let mut store = persistence.open_store_for_write().map_err(store_error)?;
                let removed = store.remove_address_book_entry(&id).map_err(store_error)?;
                let Some(_removed) = removed else {
                    return Err(RpcError::new(
                        -32602,
                        format!("unknown address book entry: {id}"),
                    ));
                };
                store.save().map_err(store_error)?;
                Ok(json!({
                    "success": true,
                    "id": id,
                }))
            }
        });
    }
}
