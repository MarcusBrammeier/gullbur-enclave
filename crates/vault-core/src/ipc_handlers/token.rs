//! ERC-20 token handlers (`vault.token_metadata`, `vault.token_balance`,
//! `vault.send_token`) and the read-only contract call (`vault.eth_call`).
//!
//! `vault.send_token` mirrors `vault.send_transaction`: build the unsigned
//! `transfer(address,uint256)` transaction through the plugin host, sign it
//! with the account index, finalise and broadcast. Anything arriving with an
//! extension `origin` goes through the same approval queue/digest path.

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.token_metadata (read-only, Open) ──────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.token_metadata", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let token = params
                    .get("token")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();

                let host = ph.read().await;
                let metadata = host
                    .token_metadata(&token, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Token metadata failed: {e}")))?;

                serde_json::to_value(&metadata)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
            }
        });
    }

    // ── vault.token_balance (mirrors vault.get_balance) ─────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.token_balance", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let token = params
                    .get("token")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let owner = params
                    .get("owner")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();

                let host = ph.read().await;
                let balance = host
                    .token_balance(&token, &owner, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Token balance failed: {e}")))?;

                Ok(json!({ "balance": balance }))
            }
        });
    }

    // ── vault.eth_call (read-only, Open) ────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.eth_call", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let to = params
                    .get("to")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let data = params.get("data").and_then(|v| v.as_str()).unwrap_or("");

                let host = ph.read().await;
                let result = host
                    .eth_call(&to, data, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Contract call failed: {e}")))?;

                Ok(json!({ "result": result }))
            }
        });
    }

    // ── vault.send_token (build → sign → finalize → broadcast) ──────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let sd = Arc::clone(&ctx.seed);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        let persistence = ctx.seed_persistence.clone();
        let lock = Arc::clone(&ctx.store_lock);
        handler.register("vault.send_token", move |params: Value| {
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
                let token = params
                    .get("token")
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
                // Amount is an integer string in the token's raw units
                // (10^decimals per whole token). Floats never touch the calldata.
                let amount: u128 = params
                    .get("amount")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .parse()
                    .map_err(|_| {
                        RpcError::new(
                            -32602,
                            "amount must be an integer string in the token's raw units",
                        )
                    })?;
                if amount == 0 {
                    return Err(RpcError::new(-32602, "amount must be greater than zero"));
                }
                let amount_text = amount.to_string();

                let account_index = super::parse_account_index(&params)?;

                // Watch-only accounts have no key material: refuse to build or
                // sign anything from them before any approval or network work.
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

                // Same approval rule as sending native funds: explicit origin OR
                // capability-authenticated call requires consent.
                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("network".into(), network.clone());
                    summary.insert("token".into(), token.clone());
                    summary.insert("from".into(), from.clone());
                    summary.insert("to".into(), to.clone());
                    summary.insert("amount".into(), amount_text.clone());
                    summary.insert("account_index".into(), account_index.to_string());
                    summary.insert("method".into(), "vault.send_token".to_string());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.send_token",
                        "Approve sending tokens",
                        summary,
                        &params,
                    )
                    .await?;
                }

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
                    .build_token_transfer(&token, &from, &to, &amount_text, &network)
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

                super::pending::record_token_send(
                    &persistence,
                    &lock,
                    txid.clone(),
                    network.clone(),
                    from,
                    amount_text,
                    token,
                )
                .await;

                Ok(json!({
                    "txid": txid,
                    "raw_tx_hex": hex::encode(raw),
                    "network": network,
                }))
            }
        });
    }
}
