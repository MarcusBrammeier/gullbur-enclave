//! Balance and transaction history handlers (`vault.get_balance`,
//! `vault.get_transaction_history`).

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::sync::Arc;
use wallet_plugin::Account;

use super::register::Ctx;

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.get_balance ───────────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.get_balance", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let address = params
                    .get("address")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();

                let account = Account {
                    id: format!("{network}-temp"),
                    network: network.clone(),
                    address,
                    path: None,
                    label: None,
                    index: 0,
                    watch_only: false,
                    multisig: None,
                    hardware: None,
                };

                let host = ph.read().await;
                let balance = host
                    .get_balance(&account, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Balance fetch failed: {e}")))?;

                serde_json::to_value(&balance)
                    .map_err(|e| RpcError::new(-32000, format!("Serialization failed: {e}")))
            }
        });
    }

    // ── vault.get_transaction_history ───────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.get_transaction_history", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let address = params
                    .get("address")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(10) as u32;

                let account = Account {
                    id: format!("{network}-temp"),
                    network: network.clone(),
                    address,
                    path: None,
                    label: None,
                    index: 0,
                    watch_only: false,
                    multisig: None,
                    hardware: None,
                };

                let host = ph.read().await;
                let records = host
                    .get_transaction_history(&account, &network, limit)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("History fetch failed: {e}")))?;

                // Map backend TxRecord fields to frontend TxRecord shape
                let json_records: Vec<Value> = records
                    .into_iter()
                    .map(|r| {
                        let status = match r.status {
                            wallet_plugin::TxStatus::Pending => "pending",
                            wallet_plugin::TxStatus::Confirmed { .. } => "confirmed",
                            wallet_plugin::TxStatus::Failed { .. } => "failed",
                        };
                        json!({
                            "txid": r.txid,
                            "from": r.from_address.unwrap_or_default(),
                            "to": r.to_address.unwrap_or_default(),
                            "amount": r.amount,
                            "blockHeight": r.block_height,
                            "timestamp": r.timestamp,
                            "status": status,
                        })
                    })
                    .collect();

                Ok(json!({ "transactions": json_records }))
            }
        });
    }
}
