//! Shared BIP-125 RBF fee-bump flow: fetch prevouts, rebuild the replacement
//! transaction, re-sign and finalise.

use crypto_core::signer_handle::{KeyPath, SignerHandle};
use gullbur_bitcoin::psbt::Psbt;
use gullbur_bitcoin::{Amount, ScriptBuf, Transaction, TxIn, TxOut, Witness};
use wallet_plugin::PluginError;

use crate::build::finalize_psbt;
use crate::config::ChainConfig;
use crate::esplora::EsploraClient;
use crate::psbt_sign::{sign_psbt, signer_error};
use crate::rbf::{replacement_fee_target, select_change_output_with_dust};

/// Bump the fee of an RBF-signalling transaction by rebuilding its change
/// output, re-signing every input through the shared PSBT signer and
/// finalising.
///
/// The delta is always taken from our own change output (never a recipient
/// output). When the chain requires raw-prevout verification, each prevout is
/// fetched from `/tx/{txid}/hex`, checked against Esplora JSON, and attached as
/// `non_witness_utxo` for legacy P2PKH signing/finalisation.
pub async fn bump_fee_with_config(
    client: &EsploraClient,
    tx_bytes: &[u8],
    signer: &dyn SignerHandle,
    key_path: &KeyPath,
    network: &str,
    new_fee_rate: Option<f64>,
    config: &dyn ChainConfig,
) -> Result<Vec<u8>, PluginError> {
    let tx: Transaction = gullbur_bitcoin::consensus::deserialize(tx_bytes)
        .map_err(|e| PluginError::Internal(format!("transaction decode error: {e}")))?;
    if tx.input.is_empty() {
        return Err(PluginError::Internal("transaction has no inputs".into()));
    }
    if tx.input.iter().any(|input| !input.sequence.is_rbf()) {
        return Err(PluginError::Unsupported(
            "transaction does not signal replace-by-fee".into(),
        ));
    }

    // Fetch every input's prevout value and scriptPubKey from Esplora.
    let verify_raw = config.verify_legacy_prevout_from_raw_tx();
    let mut prevouts = Vec::with_capacity(tx.input.len());
    let mut raw_prev_txs = Vec::new();
    if verify_raw {
        raw_prev_txs.reserve(tx.input.len());
    }
    let mut total_in: u64 = 0;
    for input in &tx.input {
        let prev_txid = input.previous_output.txid.to_string();
        let vout = input.previous_output.vout;
        let (json_value, json_script) = client.fetch_prevout(&prev_txid, vout).await?;

        let (value, script_pubkey) = if verify_raw {
            // Do not trust Esplora JSON for the prevout value/script: fetch the
            // raw previous transaction, deserialize it and verify the output
            // bytes. The raw tx is also attached as non_witness_utxo so legacy
            // P2PKH finalisation/signing can verify against the real prevout.
            let raw_tx = client.fetch_raw_tx(&prev_txid).await?;
            let raw_out = raw_tx.output.get(vout as usize).ok_or_else(|| {
                PluginError::NetworkError(format!(
                    "raw transaction {prev_txid} has no output {vout}"
                ))
            })?;
            let value = raw_out.value.to_sat();
            let script_pubkey = raw_out.script_pubkey.clone();
            if value != json_value || script_pubkey != json_script {
                return Err(PluginError::NetworkError(format!(
                    "Esplora prevout mismatch for {prev_txid}:{vout}: JSON value/script does not match the raw transaction"
                )));
            }
            raw_prev_txs.push(raw_tx);
            (value, script_pubkey)
        } else {
            (json_value, json_script)
        };

        total_in = total_in
            .checked_add(value)
            .ok_or_else(|| PluginError::Internal("input value overflow".into()))?;
        prevouts.push(TxOut {
            value: Amount::from_sat(value),
            script_pubkey,
        });
    }
    let total_out = tx
        .output
        .iter()
        .try_fold(0u64, |acc, out| acc.checked_add(out.value.to_sat()))
        .ok_or_else(|| PluginError::Internal("output value overflow".into()))?;
    let current_fee = total_in
        .checked_sub(total_out)
        .ok_or_else(|| PluginError::Internal("transaction spends more than its inputs".into()))?;

    let target_fee = replacement_fee_target(current_fee, tx.vsize() as u64, new_fee_rate)?;
    let delta = target_fee - current_fee;

    // Prefer shrinking our own change output; never touch recipient outputs.
    let pubkey_bytes = signer.derive_public(key_path).await.map_err(signer_error)?;
    let secp_pubkey = gullbur_bitcoin::PublicKey::from_slice(&pubkey_bytes).map_err(|e| {
        PluginError::Internal(format!("signer returned an invalid public key: {e}"))
    })?;
    let compressed = gullbur_bitcoin::CompressedPublicKey(secp_pubkey);
    let change_script = config
        .change_script(&compressed, network)
        .map_err(PluginError::Internal)?;

    let (change_index, new_change_value) = select_change_output_with_dust(
        &tx.output,
        delta,
        Some(&change_script),
        config.dust_limit_sats(),
    )
    .ok_or_else(|| {
        PluginError::Unsupported("no change output large enough to absorb fee bump".into())
    })?;

    let mut outputs = tx.output.clone();
    outputs[change_index].value = Amount::from_sat(new_change_value);

    // Rebuild as PSBT v0 preserving inputs and sequence; strip old witness/scriptSig.
    let replacement_tx = Transaction {
        version: tx.version,
        lock_time: tx.lock_time,
        input: tx
            .input
            .iter()
            .map(|input| TxIn {
                previous_output: input.previous_output,
                script_sig: ScriptBuf::new(),
                sequence: input.sequence,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let mut psbt = Psbt::from_unsigned_tx(replacement_tx)
        .map_err(|e| PluginError::Internal(format!("PSBT construction failed: {e}")))?;
    for (i, prevout) in prevouts.iter().enumerate() {
        psbt.inputs[i].witness_utxo = Some(prevout.clone());
        if verify_raw {
            psbt.inputs[i].non_witness_utxo = Some(raw_prev_txs[i].clone());
        }
    }

    let signed = sign_psbt(&psbt.serialize(), signer, key_path, network, config).await?;
    finalize_psbt(&signed).map_err(|e| PluginError::Internal(e.to_string()))
}
