//! Shared transaction construction for UTXO chains: coin selection, fee, change,
//! unsigned PSBT assembly, and PSBT finalisation.
//!
//! Both Bitcoin and Litecoin spend P2WPKH (and, for Litecoin, legacy P2PKH)
//! outputs, so the transaction/PSBT shape is identical. Chain-specific address
//! codecs and prevout rules live in the plugins behind [`crate::ChainConfig`].

use gullbur_bitcoin::absolute::LockTime;
use gullbur_bitcoin::psbt::Psbt;
use gullbur_bitcoin::transaction::Version;
use gullbur_bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};

/// Approximate vsize of a P2WPKH input: 41 vB base + 107 WU witness / 4 ≈ 68 vB.
pub const P2WPKH_INPUT_VSIZE: u64 = 68;
/// P2WPKH output: 8 (value) + 1 (len) + 22 (script) = 31 vB.
pub const P2WPKH_OUTPUT_VSIZE: u64 = 31;
/// Legacy P2PKH input: 148-149 bytes depending on DER signature length; use the upper bound.
pub const P2PKH_INPUT_VSIZE: u64 = 149;
/// Legacy P2PKH output: 8 (value) + 1 (len) + 25 (script) = 34 vB.
pub const P2PKH_OUTPUT_VSIZE: u64 = 34;
/// Version + locktime + varint counts.
pub const TX_OVERHEAD_VSIZE: u64 = 11;
/// Conservative dust limit for a P2WPKH/P2PKH output.
pub const DUST_LIMIT_SATS: u64 = 546;
/// Maximum accepted user fee rate (sat/vB) — guards against a fat-finger or
/// malicious request draining funds into fees.
pub const MAX_FEE_RATE_SAT_VB: f64 = 10_000.0;

/// vsize of one input spending `script_pubkey` (P2PKH legacy or P2WPKH segwit).
pub fn input_vsize_for_script(script_pubkey: &ScriptBuf) -> u64 {
    if script_pubkey.is_p2pkh() {
        P2PKH_INPUT_VSIZE
    } else {
        P2WPKH_INPUT_VSIZE
    }
}

/// vsize of one output paying `script_pubkey`.
pub fn output_vsize_for_script(script_pubkey: &ScriptBuf) -> u64 {
    if script_pubkey.is_p2pkh() {
        P2PKH_OUTPUT_VSIZE
    } else {
        P2WPKH_OUTPUT_VSIZE
    }
}

/// A spendable output belonging to the sending account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utxo {
    pub txid: Txid,
    pub vout: u32,
    pub value: u64,
}

/// Result of coin selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub inputs: Vec<Utxo>,
    pub fee_sats: u64,
    pub change_sats: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BuildError {
    NoUtxos,
    InsufficientFunds { available: u64, required: u64 },
    Address(String),
    Dust(String),
    Finalize(String),
    Multisig(String),
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BuildError::NoUtxos => write!(f, "account has no spendable outputs"),
            BuildError::InsufficientFunds {
                available,
                required,
            } => write!(
                f,
                "insufficient funds: {available} sats available, {required} sats required (incl. fee)"
            ),
            BuildError::Address(e) => write!(f, "invalid address: {e}"),
            BuildError::Dust(e) => write!(f, "dust output: {e}"),
            BuildError::Finalize(e) => write!(f, "PSBT finalisation failed: {e}"),
            BuildError::Multisig(e) => write!(f, "invalid multisig: {e}"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Estimated virtual size for a transaction with `n_in` P2WPKH inputs.
pub fn estimated_vsize(n_in: u64, n_out: u64) -> u64 {
    n_in * P2WPKH_INPUT_VSIZE + n_out * P2WPKH_OUTPUT_VSIZE + TX_OVERHEAD_VSIZE
}

/// Fee in sats for the given shape at `sat_per_vb`, rounded up.
pub fn fee_for(n_in: u64, n_out: u64, sat_per_vb: f64) -> u64 {
    let rate = if sat_per_vb.is_finite() && sat_per_vb > 0.0 {
        sat_per_vb.min(MAX_FEE_RATE_SAT_VB)
    } else {
        1.0
    };
    (estimated_vsize(n_in, n_out) as f64 * rate).ceil() as u64
}

/// Select outputs largest-first until the amount plus fee is covered.
///
/// Change below the dust limit is absorbed into the fee rather than created as
/// an unspendable output.
pub fn select_coins(utxos: &[Utxo], amount: u64, sat_per_vb: f64) -> Result<Selection, BuildError> {
    select_coins_with_vsizes(
        utxos,
        amount,
        sat_per_vb,
        P2WPKH_INPUT_VSIZE,
        2 * P2WPKH_OUTPUT_VSIZE,
        P2WPKH_OUTPUT_VSIZE,
    )
}

/// Script-aware coin selection: `with_change_out` is the combined vsize of the
/// payment and change outputs, `no_change_out` the payment output alone.
pub fn select_coins_with_vsizes(
    utxos: &[Utxo],
    amount: u64,
    sat_per_vb: f64,
    input_vsize: u64,
    with_change_out: u64,
    no_change_out: u64,
) -> Result<Selection, BuildError> {
    select_coins_with_params(
        utxos,
        amount,
        sat_per_vb,
        input_vsize,
        with_change_out,
        no_change_out,
        DUST_LIMIT_SATS,
    )
}

/// Fully parameterised coin selection (input/output vsizes and dust threshold).
pub fn select_coins_with_params(
    utxos: &[Utxo],
    amount: u64,
    sat_per_vb: f64,
    input_vsize: u64,
    with_change_out: u64,
    no_change_out: u64,
    dust_limit_sats: u64,
) -> Result<Selection, BuildError> {
    let rate = if sat_per_vb.is_finite() && sat_per_vb > 0.0 {
        sat_per_vb.min(MAX_FEE_RATE_SAT_VB)
    } else {
        1.0
    };
    let fee_for_shape = |n_in: u64, out_vsize: u64| -> u64 {
        let vsize = n_in * input_vsize + out_vsize + TX_OVERHEAD_VSIZE;
        ((vsize as f64) * rate).ceil() as u64
    };
    if utxos.is_empty() {
        return Err(BuildError::NoUtxos);
    }
    if amount == 0 {
        return Err(BuildError::InsufficientFunds {
            available: 0,
            required: 0,
        });
    }

    let mut sorted: Vec<Utxo> = utxos.iter().copied().filter(|u| u.value > 0).collect();
    if sorted.is_empty() {
        return Err(BuildError::NoUtxos);
    }
    sorted.sort_by_key(|u| std::cmp::Reverse(u.value));

    let mut total: u64 = 0;
    for (i, utxo) in sorted.iter().enumerate() {
        total = total.saturating_add(utxo.value);
        let n_in = (i as u64) + 1;

        let fee_with_change = fee_for_shape(n_in, with_change_out);
        let fee_no_change = fee_for_shape(n_in, no_change_out);
        let needed = amount.saturating_add(fee_with_change);
        if total >= needed {
            let change = total - needed;
            if change >= dust_limit_sats {
                return Ok(Selection {
                    inputs: sorted[..=i].to_vec(),
                    fee_sats: fee_with_change,
                    change_sats: change,
                });
            }
        }
        // Change-free sweep reachable even when the inputs cover only the
        // one-output fee (not the two-output fee). Dust change is absorbed.
        if total >= amount.saturating_add(fee_no_change) {
            return Ok(Selection {
                inputs: sorted[..=i].to_vec(),
                fee_sats: total - amount,
                change_sats: 0,
            });
        }
    }

    Err(BuildError::InsufficientFunds {
        available: total,
        required: amount.saturating_add(fee_for_shape(sorted.len() as u64, with_change_out)),
    })
}

/// Assemble an unsigned PSBT spending `selection` to `to` (scriptPubKey), with
/// change back to `from` when the selection produces change.
pub fn build_unsigned_psbt(
    from: &ScriptBuf,
    to: &ScriptBuf,
    selection: &Selection,
    amount: u64,
) -> Result<Vec<u8>, BuildError> {
    if selection.inputs.is_empty() {
        return Err(BuildError::NoUtxos);
    }
    if amount < DUST_LIMIT_SATS {
        return Err(BuildError::Dust(format!(
            "amount {amount} sats is below the dust limit of {DUST_LIMIT_SATS} sats"
        )));
    }

    let input: Vec<TxIn> = selection
        .inputs
        .iter()
        .map(|u| TxIn {
            previous_output: OutPoint {
                txid: u.txid,
                vout: u.vout,
            },
            script_sig: Default::default(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        })
        .collect();

    let mut output = vec![TxOut {
        value: Amount::from_sat(amount),
        script_pubkey: to.clone(),
    }];
    if selection.change_sats > 0 {
        output.push(TxOut {
            value: Amount::from_sat(selection.change_sats),
            script_pubkey: from.clone(),
        });
    }

    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    };

    let mut psbt = Psbt::from_unsigned_tx(unsigned)
        .map_err(|e| BuildError::Finalize(format!("PSBT construction failed: {e}")))?;

    // Every input is ours, so its witness UTXO is known up front. Without this
    // the signer cannot compute a BIP-143 sighash.
    for (i, utxo) in selection.inputs.iter().enumerate() {
        psbt.inputs[i].witness_utxo = Some(TxOut {
            value: Amount::from_sat(utxo.value),
            script_pubkey: from.clone(),
        });
    }

    Ok(psbt.serialize())
}

/// Finalise a signed PSBT into broadcastable raw transaction bytes.
///
/// `extract_tx()` is **not** a finalisation gate: rust-bitcoin will happily
/// extract a transaction whose inputs carry no witness, producing bytes that
/// every node rejects. This function performs the actual finalisation —
/// P2WPKH partial signatures go into the witness, legacy P2PKH partial
/// signatures go into the scriptSig (with an empty witness) — and refuses to
/// return bytes that are not spendable.
pub fn finalize_psbt(signed_psbt: &[u8]) -> Result<Vec<u8>, BuildError> {
    let mut psbt = Psbt::deserialize(signed_psbt)
        .map_err(|e| BuildError::Finalize(format!("PSBT parse error: {e}")))?;

    let unsigned_tx = &psbt.unsigned_tx;
    for (i, input) in psbt.inputs.iter_mut().enumerate() {
        let already_final = input
            .final_script_witness
            .as_ref()
            .is_some_and(|w| !w.is_empty())
            || input
                .final_script_sig
                .as_ref()
                .is_some_and(|s| !s.is_empty());
        if already_final {
            continue;
        }

        // Exactly one partial signature per input (single-owner P2WPKH/P2PKH).
        if input.partial_sigs.len() != 1 {
            return Err(BuildError::Finalize(format!(
                "input {i} has {} partial signatures; expected exactly 1 (was the PSBT signed?)",
                input.partial_sigs.len()
            )));
        }
        let (pubkey, sig) = input
            .partial_sigs
            .iter()
            .next()
            .expect("length checked above");

        let script_pubkey = input
            .witness_utxo
            .as_ref()
            .map(|utxo| utxo.script_pubkey.clone())
            .or_else(|| {
                let vout = unsigned_tx.input.get(i)?.previous_output.vout as usize;
                input
                    .non_witness_utxo
                    .as_ref()?
                    .output
                    .get(vout)
                    .map(|txout| txout.script_pubkey.clone())
            });

        if script_pubkey.as_ref().is_some_and(|s| s.is_p2pkh()) {
            // Legacy P2PKH: scriptSig = <sig> <pubkey>, witness stays empty.
            let script_sig = gullbur_bitcoin::script::Builder::new()
                .push_slice(sig.serialize())
                .push_key(pubkey)
                .into_script();
            input.final_script_sig = Some(script_sig);
            input.final_script_witness = None;
        } else {
            // P2WPKH: witness = [sig, pubkey], scriptSig stays empty.
            let mut witness = Witness::new();
            witness.push(sig.serialize());
            witness.push(pubkey.to_bytes());
            input.final_script_witness = Some(witness);
        }
        input.partial_sigs.clear();
    }

    let tx = psbt
        .extract_tx()
        .map_err(|e| BuildError::Finalize(format!("{e}")))?;

    // Belt and braces: every input must now carry witness data or a scriptSig.
    for (i, txin) in tx.input.iter().enumerate() {
        if txin.witness.is_empty() && txin.script_sig.is_empty() {
            return Err(BuildError::Finalize(format!(
                "input {i} extracted with no witness — refusing to broadcast an invalid transaction"
            )));
        }
    }

    Ok(gullbur_bitcoin::consensus::serialize(&tx))
}

/// Total value of the selected inputs.
pub fn input_total(selection: &Selection) -> u64 {
    selection.inputs.iter().map(|u| u.value).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gullbur_bitcoin::ecdsa::sign_digest_signature;
    use gullbur_bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use gullbur_bitcoin::{Address, CompressedPublicKey, Network, PublicKey};

    fn secp_key() -> (k256::ecdsa::SigningKey, PublicKey) {
        let sk = k256::ecdsa::SigningKey::from_slice(&[3u8; 32]).expect("test key");
        let secret_key = k256::SecretKey::from_slice(&[3u8; 32]).expect("test key");
        let pk = PublicKey::from_secret_key(&secret_key);
        (sk, pk)
    }

    fn utxo(n: u8, value: u64) -> Utxo {
        Utxo {
            txid: Txid::from_byte_array([n; 32]),
            vout: 0,
            value,
        }
    }

    #[test]
    fn fee_scales_with_shape() {
        assert_eq!(estimated_vsize(1, 2), 11 + 68 + 62);
        assert!(fee_for(2, 2, 2.0) > fee_for(1, 2, 2.0));
        assert_eq!(fee_for(0, 0, 0.0), TX_OVERHEAD_VSIZE);
        assert_eq!(
            fee_for(1, 2, 1_000_000.0),
            fee_for(1, 2, MAX_FEE_RATE_SAT_VB)
        );
    }

    #[test]
    fn change_free_sweep_is_reachable_when_two_output_fee_does_not_fit() {
        let one_out_fee = fee_for(1, 1, 2.0);
        let two_out_fee = fee_for(1, 2, 2.0);
        assert!(two_out_fee > one_out_fee);
        let amount = 100_000;
        let utxos = [utxo(1, amount + one_out_fee)];
        let sel = select_coins(&utxos, amount, 2.0).expect("change-free sweep");
        assert_eq!(sel.change_sats, 0);
        assert_eq!(sel.fee_sats, one_out_fee);
    }

    #[test]
    fn build_rejects_dust_recipient_amount() {
        let (_, pk) = secp_key();
        let addr = Address::p2wpkh(&CompressedPublicKey(pk), Network::Regtest);
        let script = addr.script_pubkey();
        let sel = Selection {
            inputs: vec![utxo(1, 100_000)],
            fee_sats: 200,
            change_sats: 99_000,
        };
        let err = build_unsigned_psbt(&script, &script, &sel, DUST_LIMIT_SATS - 1)
            .expect_err("dust amount must be rejected");
        assert!(matches!(err, BuildError::Dust(_)), "got {err:?}");
    }

    #[test]
    fn single_utxo_produces_change() {
        let sel = select_coins(&[utxo(1, 100_000)], 50_000, 1.0).expect("selectable");
        assert_eq!(sel.inputs.len(), 1);
        assert!(sel.change_sats >= DUST_LIMIT_SATS);
        assert_eq!(
            input_total(&sel),
            sel.fee_sats + 50_000 + sel.change_sats,
            "value must balance exactly"
        );
    }

    #[test]
    fn dust_change_is_absorbed_into_fee() {
        let one_out_fee = fee_for(1, 1, 1.0);
        let amount = 100_000 - one_out_fee - 100;
        let sel = select_coins(&[utxo(1, 100_000)], amount, 1.0).expect("selectable");
        assert_eq!(sel.change_sats, 0, "dust change must not become an output");
        assert_eq!(sel.fee_sats, 100_000 - amount);
        assert!(sel.fee_sats > one_out_fee);
    }

    #[test]
    fn selects_multiple_inputs_when_needed() {
        let utxos = [utxo(1, 30_000), utxo(2, 30_000), utxo(3, 30_000)];
        let sel = select_coins(&utxos, 70_000, 1.0).expect("selectable");
        assert!(sel.inputs.len() >= 3);
        assert_eq!(input_total(&sel), sel.fee_sats + 70_000 + sel.change_sats);
    }

    #[test]
    fn insufficient_funds_is_an_error() {
        let err = select_coins(&[utxo(1, 1_000)], 50_000, 5.0).expect_err("must fail");
        match err {
            BuildError::InsufficientFunds {
                available,
                required,
            } => {
                assert_eq!(available, 1_000);
                assert!(required > 50_000);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn empty_wallet_is_an_error() {
        assert_eq!(select_coins(&[], 1_000, 1.0), Err(BuildError::NoUtxos));
    }

    #[test]
    fn p2pkh_fee_uses_legacy_vsize() {
        let utxos = [utxo(1, 100_000)];
        let sel = select_coins_with_vsizes(&utxos, 50_000, 1.0, P2PKH_INPUT_VSIZE, 68, 34)
            .expect("selectable");
        // 149 input + 2 * 34 output + 11 overhead = 228 vB >= 225 actual.
        assert!(sel.fee_sats >= 225, "legacy fee too low: {}", sel.fee_sats);
    }

    #[test]
    fn builds_psbt_with_witness_utxos() {
        let (_, pk) = secp_key();
        let owner = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet4);
        let from = owner.script_pubkey();
        let to = ScriptBuf::from_bytes(vec![0x00, 0x14, 0xaa, 0xbb]);
        let sel = select_coins(&[utxo(1, 100_000)], 50_000, 1.0).expect("selectable");
        let psbt_bytes = build_unsigned_psbt(&from, &to, &sel, 50_000).expect("builds");
        let psbt = Psbt::deserialize(&psbt_bytes).expect("parses");

        assert_eq!(psbt.inputs.len(), 1);
        assert_eq!(psbt.unsigned_tx.output.len(), 2);
        assert_eq!(psbt.unsigned_tx.output[0].value.to_sat(), 50_000);
        assert!(
            psbt.inputs[0].witness_utxo.is_some(),
            "signer needs a witness UTXO on every input"
        );
        assert!(psbt.inputs[0].partial_sigs.is_empty(), "must be unsigned");
    }

    #[test]
    fn built_inputs_signal_opt_in_rbf_with_zero_locktime() {
        let from = ScriptBuf::from_bytes(vec![0x00, 0x14, 0x11, 0x22]);
        let to = ScriptBuf::from_bytes(vec![0x00, 0x14, 0xaa, 0xbb]);
        let sel = select_coins(&[utxo(1, 100_000)], 50_000, 1.0).expect("selectable");
        let psbt_bytes = build_unsigned_psbt(&from, &to, &sel, 50_000).expect("builds");
        let psbt = Psbt::deserialize(&psbt_bytes).expect("parses");
        for input in &psbt.unsigned_tx.input {
            assert_eq!(
                input.sequence,
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                "built inputs must opt in to BIP-125 RBF"
            );
            assert_eq!(input.sequence.to_consensus_u32(), 0xffff_fffd);
        }
        assert_eq!(psbt.unsigned_tx.lock_time, LockTime::ZERO);
    }

    #[test]
    fn unsigned_psbt_cannot_be_finalized() {
        let from = ScriptBuf::from_bytes(vec![0x00, 0x14, 0x11, 0x22]);
        let to = ScriptBuf::from_bytes(vec![0x00, 0x14, 0xaa, 0xbb]);
        let sel = select_coins(&[utxo(1, 100_000)], 50_000, 1.0).expect("selectable");
        let psbt_bytes = build_unsigned_psbt(&from, &to, &sel, 50_000).expect("builds");
        assert!(
            finalize_psbt(&psbt_bytes).is_err(),
            "finalising without signatures must fail, never silently succeed"
        );
    }

    #[test]
    fn finalize_rejects_garbage() {
        assert!(finalize_psbt(b"not a psbt").is_err());
    }

    fn synthetic_signed_psbt(
        script_pubkey: ScriptBuf,
        legacy: bool,
    ) -> (Vec<u8>, gullbur_bitcoin::ecdsa::Signature, PublicKey) {
        let (sk, pk) = secp_key();
        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([9u8; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0u8; 25]),
            }],
        };
        let value = Amount::from_sat(100_000);
        let sighash: [u8; 32] = {
            let mut cache = SighashCache::new(&unsigned);
            if legacy {
                let h = cache
                    .legacy_signature_hash(0, &script_pubkey, EcdsaSighashType::All.to_u32())
                    .expect("legacy sighash");
                *h.as_ref()
            } else {
                let h = cache
                    .p2wpkh_signature_hash(0, &script_pubkey, value, EcdsaSighashType::All)
                    .expect("p2wpkh sighash");
                *h.as_ref()
            }
        };
        let sig = sign_digest_signature(&sk, &sighash, EcdsaSighashType::All).expect("sign");
        let mut psbt = Psbt::from_unsigned_tx(unsigned).expect("psbt");
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value,
            script_pubkey,
        });
        psbt.inputs[0].partial_sigs.insert(pk, sig.clone());
        (psbt.serialize(), sig, pk)
    }

    #[test]
    fn finalize_p2wpkh_keeps_witness_and_empty_script_sig() {
        let (_, pk) = secp_key();
        let p2wpkh = Address::p2wpkh(&CompressedPublicKey(pk), Network::Regtest).script_pubkey();
        assert!(p2wpkh.is_p2wpkh());
        let (signed, _, _) = synthetic_signed_psbt(p2wpkh, false);
        let raw = finalize_psbt(&signed).expect("finalizes P2WPKH");
        let tx: Transaction = gullbur_bitcoin::consensus::deserialize(&raw).expect("valid tx");
        assert!(tx.input[0].script_sig.is_empty());
        assert_eq!(tx.input[0].witness.len(), 2, "witness = [sig, pubkey]");
    }

    #[test]
    fn finalize_p2pkh_puts_signature_in_script_sig_and_empties_witness() {
        let p2pkh = ScriptBuf::from_bytes({
            let mut v = vec![0x76, 0xa9, 0x14];
            v.extend_from_slice(&[0x11u8; 20]);
            v.extend_from_slice(&[0x88, 0xac]);
            v
        });
        assert!(p2pkh.is_p2pkh());
        let (signed, sig, pk) = synthetic_signed_psbt(p2pkh, true);
        let raw = finalize_psbt(&signed).expect("finalizes P2PKH");
        let tx: Transaction = gullbur_bitcoin::consensus::deserialize(&raw).expect("valid tx");
        assert!(
            tx.input[0].witness.is_empty(),
            "P2PKH input must have an empty witness"
        );
        let expected = gullbur_bitcoin::script::Builder::new()
            .push_slice(sig.serialize())
            .push_key(&pk)
            .into_script();
        assert_eq!(
            tx.input[0].script_sig, expected,
            "P2PKH scriptSig must be push(sig+sighash) push(pubkey)"
        );
    }

    #[test]
    fn full_path_produces_a_spendable_transaction() {
        let sk = k256::ecdsa::SigningKey::from_slice(&[1u8; 32]).expect("test key");
        let secret_key = k256::SecretKey::from_slice(&[1u8; 32]).expect("test key");
        let pk = PublicKey::from_secret_key(&secret_key);
        let owner = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet4);
        let script = owner.script_pubkey();

        let funding = Utxo {
            txid: Txid::from_byte_array([7u8; 32]),
            vout: 0,
            value: 100_000,
        };
        let selection = select_coins(&[funding], 50_000, 2.0).expect("selectable");
        let psbt_bytes = build_unsigned_psbt(&script, &script, &selection, 50_000).expect("builds");

        let mut psbt = Psbt::deserialize(&psbt_bytes).expect("parses");
        let witness_utxo = psbt.inputs[0].witness_utxo.clone().expect("witness utxo");
        let sighash = {
            let mut cache = SighashCache::new(&psbt.unsigned_tx);
            cache
                .p2wpkh_signature_hash(
                    0,
                    &witness_utxo.script_pubkey,
                    witness_utxo.value,
                    EcdsaSighashType::All,
                )
                .expect("sighash")
        };
        let digest: [u8; 32] = *sighash.as_ref();
        let sig = sign_digest_signature(&sk, &digest, EcdsaSighashType::All).expect("sign");
        psbt.inputs[0].partial_sigs.insert(pk, sig);

        let raw = finalize_psbt(&psbt.serialize()).expect("finalises a signed PSBT");
        let tx: Transaction =
            gullbur_bitcoin::consensus::deserialize(&raw).expect("output must be a valid tx");
        assert_eq!(tx.input.len(), 1);
        assert_eq!(
            tx.input[0].witness.len(),
            2,
            "P2WPKH witness = [sig, pubkey]"
        );
        let spent: u64 = selection.inputs.iter().map(|u| u.value).sum();
        let out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(spent - out, selection.fee_sats);
        assert_eq!(tx.output[0].value.to_sat(), 50_000);
    }
}
