//! Transaction signing, broadcasting, sending and fee-bump handlers
//! (`vault.sign_transaction`, `vault.broadcast_transaction`,
//! `vault.send_transaction`, `vault.replace_transaction`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;

use super::register::Ctx;

fn tx_digest_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.sign_transaction ──────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let sd = Arc::clone(&ctx.seed);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.sign_transaction", move |params: Value| {
            let ph = Arc::clone(&ph);
            let sd = Arc::clone(&sd);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let tx_hex = params
                    .get("tx_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?;
                let _key_id = params
                    .get("key_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let account_index = super::parse_account_index(&params)?;

                // Watch-only accounts have no key material: a sign request that
                // names one as the source is refused outright.
                if let Some(from) = params.get("from").and_then(|v| v.as_str()) {
                    let host = ph.read().await;
                    if host.is_watch_only_address(from) {
                        return Err(RpcError::new(-32000, "watch-only account cannot send"));
                    }
                    if host.is_hardware_address(from) {
                        return Err(RpcError::new(
                            -32000,
                            crate::host::HARDWARE_SIGNING_UNSUPPORTED,
                        ));
                    }
                }

                let tx_bytes = hex::decode(tx_hex)
                    .map_err(|e| RpcError::new(-32000, format!("Invalid tx_hex: {e}")))?;

                // Approval gate: explicit extension origin OR capability-token
                // authentication (omitting origin must not bypass consent).
                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("network".into(), network.clone());
                    summary.insert("method".into(), "vault.sign_transaction".to_string());
                    summary.insert("key_id".into(), _key_id.clone());
                    summary.insert("account_index".into(), account_index.to_string());
                    if let Some(from) = params.get("from").and_then(|v| v.as_str()) {
                        summary.insert("from".into(), from.to_string());
                    } else {
                        summary.insert(
                            "from".into(),
                            format!("derived from account_index {account_index}"),
                        );
                    }
                    summary.insert("tx_sha256".into(), tx_digest_hex(&tx_bytes));
                    summary.insert("tx_bytes".into(), tx_bytes.len().to_string());
                    summary.insert("tx_hex".into(), tx_hex.to_string());
                    summary.insert(
                        "risk".into(),
                        "Signs these exact raw transaction bytes without decoding them. \
                         Verify destination, amount, fee and chain in the requesting app \
                         before approving. This cannot be undone once broadcast."
                            .to_string(),
                    );
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.sign_transaction",
                        &format!("Sign raw transaction on {network}"),
                        summary,
                        &params,
                    )
                    .await?;
                }

                // The seed is read AFTER the (up to 120 s) approval wait — a
                // pending prompt must never pin the seed read lock or keep the
                // plaintext usable past a lock.
                let seed_bytes = {
                    let seed_guard = sd.read().await;
                    let seed = seed_guard
                        .as_ref()
                        .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?;
                    seed.to_vec()
                };

                let host = ph.read().await;
                if let Some(from) = params.get("from").and_then(|v| v.as_str()) {
                    host.verify_derived_account(&seed_bytes, &network, account_index, from)
                        .await
                        .map_err(|e| match e {
                            wallet_plugin::PluginError::InvalidAddress(msg) => {
                                RpcError::new(-32602, msg)
                            }
                            other => RpcError::new(
                                -32000,
                                format!("Account verification failed: {other}"),
                            ),
                        })?;
                }
                let signed = host
                    .sign_transaction(&tx_bytes, &seed_bytes, account_index, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Signing failed: {e}")))?;

                Ok(serde_json::json!({
                    "signed_tx_hex": hex::encode(signed),
                }))
            }
        });
    }

    // ── vault.broadcast_transaction ─────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.broadcast_transaction", move |params: Value| {
            let ph = Arc::clone(&ph);
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let signed_tx_hex = params
                    .get("signed_tx_hex")
                    .or_else(|| params.get("signed_tx"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?;

                let tx_bytes = hex::decode(signed_tx_hex)
                    .map_err(|e| RpcError::new(-32000, format!("Invalid hex: {e}")))?;

                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("purpose".into(), "Broadcast signed transaction".into());
                    summary.insert("network".into(), network.clone());
                    summary.insert("tx_sha256".into(), tx_digest_hex(&tx_bytes));
                    summary.insert("tx_bytes".into(), tx_bytes.len().to_string());
                    summary.insert("signed_tx_hex".into(), signed_tx_hex.to_string());
                    summary.insert(
                        "risk".into(),
                        "Broadcasts these exact signed transaction bytes to the network. \
                         Broadcast cannot be undone."
                            .to_string(),
                    );
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.broadcast_transaction",
                        &format!("Approve broadcasting signed transaction on {network}"),
                        summary,
                        &params,
                    )
                    .await?;
                }

                let host = ph.read().await;
                // Optional owner metadata lets raw broadcasts (including the
                // multisig finalize → broadcast flow) tag the pending entry.
                let is_multisig_owner = params
                    .get("from")
                    .or_else(|| params.get("address"))
                    .or_else(|| params.get("owner"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|address| host.is_multisig_address(address));
                let txid = host
                    .broadcast_transaction(&tx_bytes, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Broadcast failed: {e}")))?;
                drop(host);

                super::pending::record_raw_broadcast(
                    &persistence,
                    &lock,
                    &params,
                    txid.clone(),
                    network.clone(),
                    is_multisig_owner,
                )
                .await;

                Ok(serde_json::json!({
                    "txid": txid,
                }))
            }
        });
    }

    // ── vault.send_transaction (build → sign → finalize → broadcast) ────
    //
    // The product path. Before this handler existed the GUI had no way to
    // produce a transaction at all: it passed {from,to,amount} to
    // vault.sign_transaction, which requires a tx_hex it never received.
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let sd = Arc::clone(&ctx.seed);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.send_transaction", move |params: Value| {
            let ph = Arc::clone(&ph);
            let sd = Arc::clone(&sd);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let from = params
                    .get("from")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let to = params
                    .get("to")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                // Amount is an integer string in the chain's base unit
                // (satoshi / wei). Floats never touch a transaction.
                let amount: u128 = params
                    .get("amount")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .parse()
                    .map_err(|_| {
                        RpcError::new(
                            -32602,
                            "amount must be an integer string in the chain's base unit",
                        )
                    })?;
                if amount == 0 {
                    return Err(RpcError::new(-32602, "amount must be greater than zero"));
                }

                let fee_level = params
                    .get("fee_level")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let fee_rate = params.get("fee_rate").and_then(|v| v.as_f64());
                let account_index = super::parse_account_index(&params)?;

                // Watch-only accounts have no key material: refuse to build or
                // sign anything from them before any approval or network work.
                // Hardware accounts need device signing (not implemented yet).
                {
                    let host = ph.read().await;
                    if host.is_watch_only_address(&from) {
                        return Err(RpcError::new(-32000, "watch-only account cannot send"));
                    }
                    if host.is_hardware_address(&from) {
                        return Err(RpcError::new(
                            -32000,
                            crate::host::HARDWARE_SIGNING_UNSUPPORTED,
                        ));
                    }
                }

                // Same approval rule as signing: explicit origin OR capability-
                // authenticated call requires out-of-band consent.
                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("network".into(), network.clone());
                    summary.insert("from".into(), from.clone());
                    summary.insert("to".into(), to.clone());
                    summary.insert("amount".into(), amount.to_string());
                    summary.insert("account_index".into(), account_index.to_string());
                    if let Some(level) = &fee_level {
                        summary.insert("fee_level".into(), level.clone());
                    }
                    if let Some(rate) = fee_rate {
                        summary.insert("fee_rate".into(), rate.to_string());
                    }
                    summary.insert("method".into(), "vault.send_transaction".to_string());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.send_transaction",
                        "Approve sending funds",
                        summary,
                        &params,
                    )
                    .await?;
                }

                let request = wallet_plugin::TxRequest {
                    from: from.clone(),
                    to,
                    amount,
                    fee_rate,
                    fee_level,
                };
                let pending_amount = amount.to_string();

                let host = ph.read().await;
                let seed_bytes = {
                    let seed_guard = sd.read().await;
                    seed_guard
                        .as_ref()
                        .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?
                        .to_vec()
                };
                host.verify_derived_account(&seed_bytes, &network, account_index, &from)
                    .await
                    .map_err(|e| match e {
                        wallet_plugin::PluginError::InvalidAddress(msg) => {
                            RpcError::new(-32602, msg)
                        }
                        other => {
                            RpcError::new(-32000, format!("Account verification failed: {other}"))
                        }
                    })?;
                let unsigned = host
                    .build_transaction(&request, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Build failed: {e}")))?;

                let signed = host
                    .sign_transaction(&unsigned, &seed_bytes, account_index, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Signing failed: {e}")))?;

                let raw = host
                    .finalize_transaction(&signed, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Finalisation failed: {e}")))?;

                let txid = host
                    .broadcast_transaction(&raw, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Broadcast failed: {e}")))?;
                drop(host);

                super::pending::record_native_send(
                    &persistence,
                    &lock,
                    txid.clone(),
                    network.clone(),
                    from,
                    pending_amount,
                )
                .await;

                Ok(serde_json::json!({
                    "txid": txid,
                    "raw_tx_hex": hex::encode(raw),
                    "network": network,
                }))
            }
        });
    }

    // ── vault.replace_transaction (RBF fee bump: bump → re-sign) ────────
    //
    // Rebuilds and re-signs an unconfirmed outgoing transaction at a higher
    // fee. Broadcast is opt-in (`broadcast: true`); by default the caller gets
    // the replacement hex and can relay it via vault.broadcast_transaction.
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let sd = Arc::clone(&ctx.seed);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.replace_transaction", move |params: Value| {
            let ph = Arc::clone(&ph);
            let sd = Arc::clone(&sd);
            let aq = Arc::clone(&aq);
            let auth = Arc::clone(&auth);
            let persistence = persistence.clone();
            let lock = Arc::clone(&lock);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let tx_hex = params
                    .get("tx_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?;
                let fee_rate = params.get("fee_rate").and_then(|v| v.as_f64());
                let account_index = super::parse_account_index(&params)?;
                let broadcast = params
                    .get("broadcast")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                if let Some(from) = params.get("from").and_then(|v| v.as_str()) {
                    let host = ph.read().await;
                    if host.is_watch_only_address(from) {
                        return Err(RpcError::new(-32000, "watch-only account cannot send"));
                    }
                    if host.is_hardware_address(from) {
                        return Err(RpcError::new(
                            -32000,
                            crate::host::HARDWARE_SIGNING_UNSUPPORTED,
                        ));
                    }
                }

                // Same approval rule as sending/signing: explicit origin OR
                // capability-authenticated call requires consent.
                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("network".into(), network.clone());
                    summary.insert("method".into(), "vault.replace_transaction".to_string());
                    summary.insert("account_index".into(), account_index.to_string());
                    if let Some(rate) = fee_rate {
                        summary.insert("fee_rate".into(), rate.to_string());
                    }
                    summary.insert("broadcast".into(), broadcast.to_string());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.replace_transaction",
                        "Approve fee bump",
                        summary,
                        &params,
                    )
                    .await?;
                }

                let tx_bytes = hex::decode(tx_hex)
                    .map_err(|e| RpcError::new(-32000, format!("Invalid tx_hex: {e}")))?;

                let host = ph.read().await;
                let seed_bytes = {
                    let seed_guard = sd.read().await;
                    seed_guard
                        .as_ref()
                        .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?
                        .to_vec()
                };
                if let Some(from) = params.get("from").and_then(|v| v.as_str()) {
                    host.verify_derived_account(&seed_bytes, &network, account_index, from)
                        .await
                        .map_err(|e| match e {
                            wallet_plugin::PluginError::InvalidAddress(msg) => {
                                RpcError::new(-32602, msg)
                            }
                            other => RpcError::new(
                                -32000,
                                format!("Account verification failed: {other}"),
                            ),
                        })?;
                }
                let replacement = host
                    .bump_fee(&tx_bytes, &seed_bytes, account_index, &network, fee_rate)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Fee bump failed: {e}")))?;

                if broadcast {
                    let txid = host
                        .broadcast_transaction(&replacement, &network)
                        .await
                        .map_err(|e| RpcError::new(-32000, format!("Broadcast failed: {e}")))?;
                    drop(host);
                    super::pending::record_replacement(
                        &persistence,
                        &lock,
                        &params,
                        txid.clone(),
                        network.clone(),
                    )
                    .await;
                    Ok(serde_json::json!({
                        "replacement_tx_hex": hex::encode(&replacement),
                        "broadcasted": true,
                        "txid": txid,
                        "network": network,
                    }))
                } else {
                    Ok(serde_json::json!({
                        "replacement_tx_hex": hex::encode(&replacement),
                        "broadcasted": false,
                        "network": network,
                    }))
                }
            }
        });
    }
}
