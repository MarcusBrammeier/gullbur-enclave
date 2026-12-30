//! Shared PSBT signing path for single-owner P2WPKH/P2PKH UTXOs.

use crypto_core::signer_handle::{KeyPath, SignerHandle};
use gullbur_bitcoin::psbt::Psbt;
use gullbur_bitcoin::sighash::{EcdsaSighashType, SighashCache};
use gullbur_bitcoin::{CompressedPublicKey, ScriptBuf};
use wallet_plugin::PluginError;

use crate::config::{ChainConfig, ScriptKind};

/// Map a signer refusal into the plugin error space.
pub fn signer_error(e: crypto_core::signer_handle::SignerError) -> PluginError {
    PluginError::Internal(format!("signer: {e}"))
}

fn expected_p2pkh(pubkey: &CompressedPublicKey) -> ScriptBuf {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(pubkey.pubkey_hash().as_byte_array());
    script.extend_from_slice(&[0x88, 0xac]);
    ScriptBuf::from_bytes(script)
}

/// Build the expected P2PKH scriptPubKey for `pubkey`.
pub fn p2pkh_script_for_pubkey(pubkey: &CompressedPublicKey) -> ScriptBuf {
    expected_p2pkh(pubkey)
}

/// Build the expected P2WPKH scriptPubKey for `pubkey` (network-independent
/// witness program: `OP_0 PUSH20 HASH160(pubkey)`).
pub fn p2wpkh_script_for_pubkey(pubkey: &CompressedPublicKey) -> ScriptBuf {
    gullbur_bitcoin::Address::p2wpkh(pubkey, gullbur_bitcoin::Network::Bitcoin).script_pubkey()
}

/// Sign every input of a PSBT with the account key derived at `key_path`.
///
/// Each input's `witness_utxo` is validated against the account key via
/// [`ChainConfig::classify_signing_script`], the appropriate sighash (BIP-143
/// for P2WPKH, legacy for P2PKH) is computed, the signer handle signs the
/// digest, and the returned signature is verified before insertion. When the
/// chain requires raw-prevout verification, a PSBT carrying `non_witness_utxo`
/// must agree with its `witness_utxo`.
pub async fn sign_psbt(
    psbt_bytes: &[u8],
    signer: &dyn SignerHandle,
    key_path: &KeyPath,
    network: &str,
    config: &dyn ChainConfig,
) -> Result<Vec<u8>, PluginError> {
    let mut psbt = Psbt::deserialize(psbt_bytes)
        .map_err(|e| PluginError::Internal(format!("PSBT parse error: {e}")))?;

    if psbt.inputs.is_empty() {
        return Err(PluginError::Internal("PSBT has no inputs".into()));
    }

    let pubkey_bytes = signer.derive_public(key_path).await.map_err(signer_error)?;
    let public_key = gullbur_bitcoin::PublicKey::from_slice(&pubkey_bytes).map_err(|e| {
        PluginError::Internal(format!("signer returned an invalid public key: {e}"))
    })?;
    let compressed_pubkey = CompressedPublicKey(public_key);
    let bitcoin_pubkey: gullbur_bitcoin::PublicKey = compressed_pubkey.into();

    let sighash_type = EcdsaSighashType::All;
    let mut sighasher = SighashCache::new(&psbt.unsigned_tx);

    for i in 0..psbt.inputs.len() {
        let utxo = psbt.inputs[i]
            .witness_utxo
            .as_ref()
            .ok_or_else(|| PluginError::Internal(format!("PSBT input {i} missing witness UTXO")))?;

        let kind = config
            .classify_signing_script(i, &utxo.script_pubkey, &compressed_pubkey, network)
            .map_err(PluginError::Internal)?;

        // If the PSBT carries the raw previous transaction and the chain
        // requires prevout verification, require its actual output to match the
        // witness UTXO (prevents a substituted prevout / untrusted Esplora JSON
        // value for legacy P2PKH).
        if config.verify_legacy_prevout_from_raw_tx()
            && let Some(raw_prev) = psbt.inputs[i].non_witness_utxo.as_ref()
        {
            let prev_vout = psbt
                .unsigned_tx
                .input
                .get(i)
                .map(|txin| txin.previous_output.vout as usize)
                .ok_or_else(|| {
                    PluginError::Internal(format!("PSBT input {i} has no previous output"))
                })?;
            let raw_out = raw_prev.output.get(prev_vout).ok_or_else(|| {
                PluginError::Internal(format!(
                    "PSBT input {i} non_witness_utxo has no output {prev_vout}"
                ))
            })?;
            if raw_out.value != utxo.value || raw_out.script_pubkey != utxo.script_pubkey {
                return Err(PluginError::Internal(format!(
                    "PSBT input {i} witness UTXO does not match its non_witness_utxo raw transaction"
                )));
            }
        }

        let digest: [u8; 32] = match kind {
            ScriptKind::P2wpkh => {
                let h = sighasher
                    .p2wpkh_signature_hash(i, &utxo.script_pubkey, utxo.value, sighash_type)
                    .map_err(|e| PluginError::Internal(format!("p2wpkh sighash: {e}")))?;
                *h.as_ref()
            }
            ScriptKind::P2pkh => {
                let h = sighasher
                    .legacy_signature_hash(i, &utxo.script_pubkey, sighash_type.to_u32())
                    .map_err(|e| PluginError::Internal(format!("p2pkh sighash: {e}")))?;
                *h.as_ref()
            }
        };

        // The handle signs the digest; this plugin never sees the key.
        let signature = signer.sign(key_path, &digest).await.map_err(signer_error)?;
        if signature.bytes.len() != 64 {
            return Err(PluginError::Internal(format!(
                "signer returned a {}-byte signature, expected 64",
                signature.bytes.len()
            )));
        }
        let mut compact = [0u8; 64];
        compact.copy_from_slice(&signature.bytes);
        let der = gullbur_bitcoin::ecdsa::compact_to_der_low_s(&compact).map_err(|e| {
            PluginError::Internal(format!("signer returned an invalid signature: {e}"))
        })?;

        // F2: verify what the handle returned before putting it in the PSBT.
        if !gullbur_bitcoin::ecdsa::verify_digest(&public_key, &digest, &der) {
            return Err(PluginError::Internal(format!(
                "signer returned a signature that does not verify for input {i}"
            )));
        }

        // Encode signature as DER + sighash type byte.
        let mut sig_bytes = der;
        sig_bytes.push(sighash_type.to_u32() as u8);

        let bitcoin_sig = gullbur_bitcoin::ecdsa::Signature::from_slice(&sig_bytes)
            .map_err(|e| PluginError::Internal(format!("signature conversion error: {e}")))?;
        psbt.inputs[i]
            .partial_sigs
            .insert(bitcoin_pubkey, bitcoin_sig);
    }

    Ok(psbt.serialize())
}
