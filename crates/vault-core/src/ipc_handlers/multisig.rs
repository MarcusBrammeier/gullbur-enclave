//! BTC P2WSH multisig handlers (`vault.create_multisig`,
//! `vault.build_multisig_spend`, `vault.sign_multisig_psbt`,
//! `vault.finalize_multisig_psbt`).
//!
//! The vault stores a created descriptor as a watch-only account carrying
//! [`wallet_plugin::MultisigInfo`], so later build/sign/finalize calls can be
//! addressed by the P2WSH address without re-sending the descriptor.

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

use super::register::Ctx;

/// Re-read the seed from auth/vault state after approval and return a
/// `Zeroizing` copy. Fails closed when the vault is locked/uninitialized.
async fn read_signing_seed(
    seed: &tokio::sync::RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, RpcError> {
    let guard = seed.read().await;
    let value = guard
        .as_ref()
        .ok_or_else(|| RpcError::new(-32000, "Vault is not initialized"))?;
    Ok(zeroize::Zeroizing::new(value.to_vec()))
}

/// Accept a base-unit amount as either a JSON integer or an integer string.
/// Floats and negative values are rejected so no rounding reaches a PSBT.
fn parse_u64_field(params: &Value, key: &str) -> Result<u64, RpcError> {
    match params.get(key) {
        Some(Value::Number(number)) => number
            .as_u64()
            .ok_or_else(|| RpcError::new(-32602, format!("{key} must be a non-negative integer"))),
        Some(Value::String(text)) => text.parse::<u64>().map_err(|_| {
            RpcError::new(
                -32602,
                format!("{key} must be a non-negative integer in satoshi"),
            )
        }),
        _ => Err(RpcError::new(
            -32602,
            format!("missing required field '{key}'"),
        )),
    }
}

/// Register this feature's vault.* handlers on `handler`.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    // ── vault.create_multisig ───────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.create_multisig", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let m_u64 = params
                    .get("m")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(RpcError::invalid_params)?;
                let m = u8::try_from(m_u64)
                    .map_err(|_| RpcError::new(-32602, "m must be an integer from 1 to 16"))?;
                if !(1..=16).contains(&m) {
                    return Err(RpcError::new(-32602, "m must be between 1 and 16"));
                }
                let pubkeys_json = params
                    .get("pubkeys")
                    .and_then(|v| v.as_array())
                    .ok_or_else(RpcError::invalid_params)?;
                if pubkeys_json.is_empty() || pubkeys_json.len() > 16 {
                    return Err(RpcError::new(
                        -32602,
                        "pubkeys must contain between 1 and 16 compressed public keys",
                    ));
                }
                let n = pubkeys_json.len();
                if usize::from(m) > n {
                    return Err(RpcError::new(
                        -32602,
                        format!("m={m} cannot exceed the {} pubkeys supplied", n),
                    ));
                }
                let mut pubkeys = Vec::with_capacity(n);
                for (i, value) in pubkeys_json.iter().enumerate() {
                    let hex_key = value.as_str().ok_or_else(|| {
                        RpcError::new(-32602, format!("pubkeys[{i}] must be a hex string"))
                    })?;
                    let bytes = hex::decode(hex_key).map_err(|e| {
                        RpcError::new(-32602, format!("pubkeys[{i}] is not valid hex: {e}"))
                    })?;
                    if bytes.len() != 33 {
                        return Err(RpcError::new(
                            -32602,
                            format!(
                                "pubkeys[{i}] must be a 33-byte compressed public key (got {} bytes)",
                                bytes.len()
                            ),
                        ));
                    }
                    pubkeys.push(bytes);
                }
                let label = params
                    .get("label")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);

                let host = ph.read().await;
                match host.create_multisig(&network, m, pubkeys, label).await {
                    Ok((spec, account)) => Ok(json!({
                        "spec": spec,
                        "account": account,
                    })),
                    Err(
                        wallet_plugin::PluginError::InvalidAddress(msg)
                        | wallet_plugin::PluginError::UnsupportedNetwork(msg),
                    ) => Err(RpcError::new(-32602, msg)),
                    Err(e) => Err(RpcError::new(
                        -32000,
                        format!("Multisig creation failed: {e}"),
                    )),
                }
            }
        });
    }

    // ── vault.build_multisig_spend ──────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.build_multisig_spend", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let multisig_address = params
                    .get("multisig_address")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let to = params
                    .get("to")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let amount = parse_u64_field(&params, "amount")?;
                let fee = parse_u64_field(&params, "fee")?;
                if amount == 0 {
                    return Err(RpcError::new(-32602, "amount must be greater than zero"));
                }
                if fee == 0 {
                    return Err(RpcError::new(-32602, "fee must be greater than zero"));
                }

                let host = ph.read().await;
                if host.is_hardware_address(&multisig_address) {
                    return Err(RpcError::new(
                        -32000,
                        crate::host::HARDWARE_SIGNING_UNSUPPORTED,
                    ));
                }
                match host
                    .build_multisig_spend(&network, &multisig_address, &to, amount, fee)
                    .await
                {
                    Ok(psbt) => Ok(json!({ "psbt_hex": hex::encode(psbt) })),
                    Err(
                        wallet_plugin::PluginError::InvalidAddress(msg)
                        | wallet_plugin::PluginError::UnsupportedNetwork(msg),
                    ) => Err(RpcError::new(-32602, msg)),
                    Err(e) => Err(RpcError::new(
                        -32000,
                        format!("Multisig spend build failed: {e}"),
                    )),
                }
            }
        });
    }

    // ── vault.sign_multisig_psbt ────────────────────────────────────────
    {
        let ph = Arc::clone(&ctx.plugin_host);
        let sd = Arc::clone(&ctx.seed);
        let aq = Arc::clone(&ctx.approval_queue);
        let auth = Arc::clone(&ctx.auth_manager);
        handler.register("vault.sign_multisig_psbt", move |params: Value| {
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
                let psbt_hex = params
                    .get("psbt_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?;
                let psbt_bytes = hex::decode(psbt_hex)
                    .map_err(|e| RpcError::new(-32000, format!("Invalid psbt_hex: {e}")))?;
                let key_index = super::parse_account_index(&params)?;

                if let Some(from) = params.get("from").and_then(|v| v.as_str()) {
                    let host = ph.read().await;
                    if host.is_hardware_address(from) {
                        return Err(RpcError::new(
                            -32000,
                            crate::host::HARDWARE_SIGNING_UNSUPPORTED,
                        ));
                    }
                }

                // Fail fast if the vault is locked/uninitialized, but do not
                // clone or keep seed material across the approval wait.
                {
                    let seed_guard = sd.read().await;
                    if seed_guard.is_none() {
                        return Err(RpcError::new(-32000, "Vault is not initialized"));
                    }
                }

                // Same approval rule as vault.sign_transaction: explicit origin
                // OR capability-authenticated call requires consent.
                if let Some(origin) = super::approval_origin(&params) {
                    let mut summary = HashMap::new();
                    summary.insert("network".into(), network.clone());
                    summary.insert("method".into(), "vault.sign_multisig_psbt".to_string());
                    summary.insert("key_index".into(), key_index.to_string());
                    crate::approval::request_and_wait(
                        &aq,
                        &auth,
                        origin,
                        "vault.sign_multisig_psbt",
                        "Confirm multisig signing in Gullbúr Enclave",
                        summary,
                        &params,
                    )
                    .await?;
                }

                // The seed is read AFTER the (up to 120 s) approval wait — a
                // pending prompt must never hold seed material or the read lock,
                // and a vault locked while the prompt was open fails closed.
                // `Zeroizing` wipes the local copy when this scope ends.
                let seed = read_signing_seed(&sd).await?;

                let host = ph.read().await;
                let signed = host
                    .sign_multisig_psbt(&psbt_bytes, seed.as_slice(), key_index, &network)
                    .await
                    .map_err(|e| RpcError::new(-32000, format!("Multisig signing failed: {e}")))?;
                Ok(json!({ "psbt_hex": hex::encode(signed) }))
            }
        });
    }

    // ── vault.finalize_multisig_psbt ────────────────────────────────────
    //
    // Pure transformation: PSBT bytes in, raw transaction bytes out. It needs
    // no seed, makes no state change and touches no account, so it is Open
    // like the other read-only/compute methods; broadcasting the result still
    // goes through the protected vault.broadcast_transaction.
    {
        let ph = Arc::clone(&ctx.plugin_host);
        handler.register("vault.finalize_multisig_psbt", move |params: Value| {
            let ph = Arc::clone(&ph);
            async move {
                let network = params
                    .get("network")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?
                    .to_string();
                let psbt_hex = params
                    .get("psbt_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(RpcError::invalid_params)?;
                let psbt_bytes = hex::decode(psbt_hex)
                    .map_err(|e| RpcError::new(-32000, format!("Invalid psbt_hex: {e}")))?;

                let host = ph.read().await;
                match host.finalize_multisig_psbt(&psbt_bytes, &network).await {
                    Ok(tx) => Ok(json!({ "tx_hex": hex::encode(tx) })),
                    Err(wallet_plugin::PluginError::UnsupportedNetwork(msg)) => {
                        Err(RpcError::new(-32602, msg))
                    }
                    Err(e) => Err(RpcError::new(
                        -32000,
                        format!("Multisig finalisation failed: {e}"),
                    )),
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::read_signing_seed;

    #[tokio::test]
    async fn read_signing_seed_fails_closed_when_locked_and_zeroizes_copy() {
        let seed: tokio::sync::RwLock<Option<zeroize::Zeroizing<Vec<u8>>>> =
            tokio::sync::RwLock::new(None);
        let err = read_signing_seed(&seed)
            .await
            .expect_err("locked vault must fail closed");
        assert_eq!(err.code, -32000);
        assert!(err.message.contains("Vault is not initialized"));

        let original = vec![0x42u8; 64];
        *seed.write().await = Some(zeroize::Zeroizing::new(original.clone()));
        let copy = read_signing_seed(&seed).await.expect("seed copy");
        assert_eq!(copy.as_slice(), original.as_slice());
        // The read guard must have been released before returning.
        *seed.write().await = None;
        assert!(read_signing_seed(&seed).await.is_err());
    }
}
