//! Vault-side handler for external-plugin `host.sign_request` calls.
//!
//! External binary plugins never receive seed bytes or a signer handle. They
//! may ask the vault to build, sign and finalise a payment with the **built-in**
//! plugin for a network, but every request is unconditionally gated through the
//! approval queue (`approval::request_and_wait`) with the plugin id and its
//! manifest signature status on the prompt. The plugin only receives the
//! finalised signed transaction bytes.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use plugin_remote::{HostCallContext, HostCallError, HostCallHandler, SignatureStatus};
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::approval::ApprovalQueue;
use crate::beta_gate::BetaGate;
use crate::host::PluginHost;

const METHOD: &str = "host.sign_request";

/// `HostCallHandler` answering `host.sign_request` for external plugins.
pub struct ExternalSignHandler {
    plugin_host: Arc<RwLock<PluginHost>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    auth_manager: Arc<auth_core::AuthManager>,
    beta_gate: Arc<BetaGate>,
}

impl ExternalSignHandler {
    pub fn new(
        plugin_host: Arc<RwLock<PluginHost>>,
        seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
        approval_queue: Arc<RwLock<ApprovalQueue>>,
        auth_manager: Arc<auth_core::AuthManager>,
        beta_gate: Arc<BetaGate>,
    ) -> Self {
        Self {
            plugin_host,
            seed,
            approval_queue,
            auth_manager,
            beta_gate,
        }
    }
}

struct SignRequest {
    network: String,
    from: String,
    to: String,
    amount: u128,
    fee_level: Option<String>,
    fee_rate: Option<f64>,
    account_index: u32,
}

fn invalid_params(message: impl Into<String>) -> HostCallError {
    HostCallError::new(-32602, message)
}

fn ensure_unlocked(auth: &auth_core::AuthManager) -> Result<(), HostCallError> {
    if auth.check_and_lock() || !auth.status().can_sign() {
        return Err(HostCallError::new(
            -32000,
            "Vault is locked; unlock before signing",
        ));
    }
    Ok(())
}

fn non_empty_string(params: &Value, field: &str) -> Result<String, HostCallError> {
    params
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| invalid_params(format!("{field} must be a non-empty string")))
}

fn parse_params(params: &Value) -> Result<SignRequest, HostCallError> {
    let network = non_empty_string(params, "network")?;
    let from = non_empty_string(params, "from")?;
    let to = non_empty_string(params, "to")?;

    let amount: u128 = params
        .get("amount")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_params("amount must be an integer string in the chain's base unit"))?
        .parse()
        .map_err(|_| invalid_params("amount must be an integer string in the chain's base unit"))?;
    if amount == 0 {
        return Err(invalid_params("amount must be greater than zero"));
    }

    let fee_level = match params.get("fee_level") {
        None | Some(Value::Null) => None,
        Some(Value::String(level)) if matches!(level.as_str(), "low" | "normal" | "high") => {
            Some(level.clone())
        }
        Some(_) => {
            return Err(invalid_params(
                "fee_level must be one of: low, normal, high",
            ));
        }
    };

    let fee_rate = match params.get("fee_rate") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_f64()
                .ok_or_else(|| invalid_params("fee_rate must be a number"))?,
        ),
    };

    let account_index = match params.get("account_index") {
        None | Some(Value::Null) => 0u32,
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or_else(|| invalid_params("account_index must be a non-negative integer"))?;
            u32::try_from(raw).map_err(|_| {
                invalid_params(format!(
                    "account_index {raw} exceeds the maximum supported value {}",
                    u32::MAX
                ))
            })?
        }
    };

    Ok(SignRequest {
        network,
        from,
        to,
        amount,
        fee_level,
        fee_rate,
        account_index,
    })
}

#[async_trait]
impl HostCallHandler for ExternalSignHandler {
    async fn handle(
        &self,
        ctx: &HostCallContext<'_>,
        method: &str,
        params: &Value,
    ) -> Result<Value, HostCallError> {
        if method != METHOD {
            return Err(HostCallError::new(
                -32601,
                format!("unknown host method: {method}"),
            ));
        }

        let request = parse_params(params)?;

        if !ctx.networks.iter().any(|spec| spec.id == request.network) {
            return Err(invalid_params(format!(
                "network '{}' is not declared by plugin '{}'",
                request.network, ctx.plugin_id
            )));
        }

        // Same mainnet beta gate as built-in sign handlers: a mainnet network
        // requires the explicit beta acknowledgement before any approval or
        // signing. `mainnet_locked` fails closed if the host lock is contended.
        if crate::beta_gate::mainnet_locked(&self.plugin_host, &self.beta_gate, params) {
            return Err(HostCallError::new(
                -32001,
                crate::beta_gate::mainnet_locked_message(),
            ));
        }

        // Fail closed while the vault is locked: no build, no approval prompt,
        // no signing. Re-checked after the approval wait because the vault can
        // auto-lock or be locked while the human is looking at the prompt.
        ensure_unlocked(&self.auth_manager)?;

        // Resolve and classify under a short-lived read guard. It must be
        // dropped before waiting for approval so a pending prompt never blocks
        // a writer on the plugin host.
        {
            let host = self.plugin_host.read().await;
            let Some(plugin) = host.resolve(&request.network) else {
                return Err(HostCallError::new(
                    -32000,
                    format!("network '{}' has no built-in plugin", request.network),
                ));
            };
            if host.is_external_plugin(plugin.id()) {
                return Err(HostCallError::new(
                    -32000,
                    "signing for networks served by external plugins is not supported",
                ));
            }
        }

        // A consistent key set so the approval digest covers exactly what the
        // user is shown and what will be signed.
        let normalized = json!({
            "network": request.network.clone(),
            "from": request.from.clone(),
            "to": request.to.clone(),
            "amount": request.amount.to_string(),
            "fee_level": request.fee_level.clone(),
            "fee_rate": request.fee_rate,
            "account_index": request.account_index,
        });

        let mut summary = HashMap::new();
        summary.insert("plugin".to_string(), ctx.plugin_id.to_string());
        summary.insert(
            "signature".to_string(),
            match ctx.signature_status {
                SignatureStatus::Verified => "verified",
                SignatureStatus::Unverified => "unverified",
            }
            .to_string(),
        );
        summary.insert("network".to_string(), request.network.clone());
        summary.insert("from".to_string(), request.from.clone());
        summary.insert("to".to_string(), request.to.clone());
        summary.insert("amount".to_string(), request.amount.to_string());
        summary.insert(
            "account_index".to_string(),
            request.account_index.to_string(),
        );
        if let Some(level) = &request.fee_level {
            summary.insert("fee_level".to_string(), level.clone());
        }
        if let Some(rate) = request.fee_rate {
            summary.insert("fee_rate".to_string(), rate.to_string());
        }

        let origin = format!("plugin:{}", ctx.plugin_id);
        let description = format!("External plugin {} requests a payment", ctx.plugin_id);
        if let Err(error) = crate::approval::request_and_wait(
            &self.approval_queue,
            &self.auth_manager,
            &origin,
            METHOD,
            &description,
            summary,
            &normalized,
        )
        .await
        {
            return Err(HostCallError::new(i64::from(error.code), error.message));
        }

        // The vault may have locked (explicitly or via auto-lock) while the
        // approval prompt was open. Never sign after the unlocked window ended.
        ensure_unlocked(&self.auth_manager)?;

        let seed = self
            .seed
            .read()
            .await
            .clone()
            .ok_or_else(|| HostCallError::new(-32000, "Vault is not initialized"))?;

        let host = self.plugin_host.read().await;
        host.verify_derived_account(
            seed.as_slice(),
            &request.network,
            request.account_index,
            &request.from,
        )
        .await
        .map_err(|e| match e {
            wallet_plugin::PluginError::InvalidAddress(message) => {
                HostCallError::new(-32602, message)
            }
            other => HostCallError::new(-32000, format!("account verification failed: {other}")),
        })?;
        let tx_request = wallet_plugin::TxRequest {
            from: request.from,
            to: request.to,
            amount: request.amount,
            fee_rate: request.fee_rate,
            fee_level: request.fee_level,
        };
        let unsigned = host
            .build_transaction(&tx_request, &request.network)
            .await
            .map_err(|e| HostCallError::new(-32000, format!("build failed: {e}")))?;
        let signed = host
            .sign_transaction(
                &unsigned,
                seed.as_slice(),
                request.account_index,
                &request.network,
            )
            .await
            .map_err(|e| HostCallError::new(-32000, format!("signing failed: {e}")))?;
        let raw = host
            .finalize_transaction(&signed, &request.network)
            .await
            .map_err(|e| HostCallError::new(-32000, format!("finalisation failed: {e}")))?;

        Ok(json!({ "signed_tx_hex": hex::encode(raw) }))
    }
}
