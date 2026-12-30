//! Bitcoin-specific transaction helpers: P2WSH multisig, plus re-exports of the
//! shared UTXO-core builder/finaliser/coin-selection pieces.

use gullbur_bitcoin::absolute::LockTime;
use gullbur_bitcoin::psbt::Psbt;
use gullbur_bitcoin::script::Builder;
use gullbur_bitcoin::script::opcodes::all::OP_CHECKMULTISIG;
use gullbur_bitcoin::transaction::Version;
use gullbur_bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, PublicKey, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Witness,
};
use wallet_plugin::MultisigSpec;

pub use utxo_core::build::{
    BuildError, DUST_LIMIT_SATS, MAX_FEE_RATE_SAT_VB, P2PKH_INPUT_VSIZE, P2PKH_OUTPUT_VSIZE,
    P2WPKH_INPUT_VSIZE, P2WPKH_OUTPUT_VSIZE, Selection, TX_OVERHEAD_VSIZE, Utxo, estimated_vsize,
    fee_for, finalize_psbt, input_total, input_vsize_for_script, output_vsize_for_script,
    select_coins, select_coins_with_params, select_coins_with_vsizes,
};

/// Maximum number of keys in a multisig witness script (`OP_N` pushes 1..=16).
pub const MAX_MULTISIG_KEYS: usize = 16;

/// Assemble an unsigned PSBT spending `selection` to `to`, with change back to
/// `from` when the selection produces change.
pub fn build_unsigned_psbt(
    from: &Address,
    to: &Address,
    selection: &Selection,
    amount: u64,
) -> Result<Vec<u8>, BuildError> {
    utxo_core::build::build_unsigned_psbt(
        &from.script_pubkey(),
        &to.script_pubkey(),
        selection,
        amount,
    )
}

/// Decode an `OP_1`..`OP_16` opcode into the number it pushes.
fn op_n_to_u8(opcode: u8) -> Option<u8> {
    match opcode {
        0x51..=0x60 => Some(opcode - 0x50),
        _ => None,
    }
}

/// Build the multisig witness script `OP_M <pk_1> ... <pk_n> OP_N OP_CHECKMULTISIG`.
pub fn build_multisig_witness_script(m: u8, pubkeys: &[[u8; 33]]) -> Result<ScriptBuf, BuildError> {
    let n = pubkeys.len();
    if m == 0 {
        return Err(BuildError::Multisig("m must be at least 1".into()));
    }
    if n == 0 {
        return Err(BuildError::Multisig(
            "at least one public key is required".into(),
        ));
    }
    if n > MAX_MULTISIG_KEYS {
        return Err(BuildError::Multisig(format!(
            "at most {MAX_MULTISIG_KEYS} keys are supported (OP_N limit), got {n}"
        )));
    }
    if usize::from(m) > n {
        return Err(BuildError::Multisig(format!("m={m} cannot exceed n={n}")));
    }
    let mut builder = Builder::new().push_int(i64::from(m));
    for pk in pubkeys {
        builder = builder.push_slice(pk);
    }
    Ok(builder
        .push_int(n as i64)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script())
}

/// Parse a multisig witness script into `(m, pubkeys_in_script_order)`.
pub fn parse_multisig_witness_script(
    script: &ScriptBuf,
) -> Result<(u8, Vec<[u8; 33]>), BuildError> {
    let bytes = script.as_bytes();
    if bytes.len() < 3 || bytes[bytes.len() - 1] != OP_CHECKMULTISIG {
        return Err(BuildError::Multisig(
            "witness script is not OP_M <keys...> OP_N OP_CHECKMULTISIG".into(),
        ));
    }
    let m = op_n_to_u8(bytes[0])
        .ok_or_else(|| BuildError::Multisig("witness script has an invalid OP_M".into()))?;
    let n = op_n_to_u8(bytes[bytes.len() - 2])
        .ok_or_else(|| BuildError::Multisig("witness script has an invalid OP_N".into()))?;
    let body = &bytes[1..bytes.len() - 2];
    if !body.len().is_multiple_of(34) {
        return Err(BuildError::Multisig(
            "witness script body is not a sequence of 33-byte key pushes".into(),
        ));
    }
    let mut pubkeys = Vec::with_capacity(body.len() / 34);
    for chunk in body.as_chunks::<34>().0 {
        if chunk[0] != 33 {
            return Err(BuildError::Multisig(
                "witness script contains a non-33-byte push".into(),
            ));
        }
        let mut pk = [0u8; 33];
        pk.copy_from_slice(&chunk[1..]);
        CompressedPublicKey::from_slice(&pk)
            .map_err(|e| BuildError::Multisig(format!("invalid public key in script: {e}")))?;
        pubkeys.push(pk);
    }
    if pubkeys.len() != usize::from(n) {
        return Err(BuildError::Multisig(format!(
            "witness script OP_N={n} does not match {} keys",
            pubkeys.len()
        )));
    }
    if m == 0 || m > n || pubkeys.is_empty() {
        return Err(BuildError::Multisig(format!(
            "invalid threshold m={m} for n={n}"
        )));
    }
    Ok((m, pubkeys))
}

/// Canonicalize multisig parameters into a [`MultisigSpec`].
///
/// Public keys are validated as compressed SEC1 keys, sorted lexicographically
/// (BIP-67) and deduplicated. The witness script and P2WSH address are derived
/// deterministically from the canonical key order.
pub fn create_multisig_spec(
    network: &str,
    m: u8,
    pubkeys: Vec<Vec<u8>>,
    address_network: Network,
) -> Result<MultisigSpec, BuildError> {
    if m == 0 {
        return Err(BuildError::Multisig("m must be at least 1".into()));
    }
    if pubkeys.is_empty() {
        return Err(BuildError::Multisig(
            "at least one public key is required".into(),
        ));
    }
    let mut parsed: Vec<[u8; 33]> = Vec::with_capacity(pubkeys.len());
    for (i, bytes) in pubkeys.iter().enumerate() {
        if bytes.len() != 33 {
            return Err(BuildError::Multisig(format!(
                "public key {i} must be 33-byte compressed SEC1, got {} bytes",
                bytes.len()
            )));
        }
        let key = CompressedPublicKey::from_slice(bytes).map_err(|e| {
            BuildError::Multisig(format!("public key {i} is not a valid secp256k1 key: {e}"))
        })?;
        parsed.push(key.to_bytes());
    }
    parsed.sort_unstable();
    parsed.dedup();
    let n = parsed.len();
    if n > MAX_MULTISIG_KEYS {
        return Err(BuildError::Multisig(format!(
            "at most {MAX_MULTISIG_KEYS} keys are supported (OP_N limit), got {n}"
        )));
    }
    if usize::from(m) > n {
        return Err(BuildError::Multisig(format!("m={m} cannot exceed n={n}")));
    }
    let witness_script = build_multisig_witness_script(m, &parsed)?;
    let address = Address::p2wsh(&witness_script, address_network).to_string();
    Ok(MultisigSpec {
        m,
        n: n as u8,
        pubkeys: parsed.into_iter().map(|k| k.to_vec()).collect(),
        witness_script: witness_script.to_bytes(),
        address,
        network: network.to_string(),
    })
}

/// Largest-first UTXO selection for a fixed fee. Returns the selected outputs
/// and the change (0 when the leftover is below the dust limit and therefore
/// absorbed into the fee).
fn select_multisig_coins(
    utxos: &[Utxo],
    amount: u64,
    fee: u64,
) -> Result<(Vec<Utxo>, u64), BuildError> {
    if utxos.is_empty() {
        return Err(BuildError::NoUtxos);
    }
    let mut sorted: Vec<Utxo> = utxos.iter().copied().filter(|u| u.value > 0).collect();
    if sorted.is_empty() {
        return Err(BuildError::NoUtxos);
    }
    sorted.sort_by_key(|u| std::cmp::Reverse(u.value));
    let required = amount
        .checked_add(fee)
        .ok_or_else(|| BuildError::Multisig("amount + fee overflow".into()))?;
    let mut total = 0u64;
    for (i, utxo) in sorted.iter().enumerate() {
        total = total
            .checked_add(utxo.value)
            .ok_or_else(|| BuildError::Multisig("input total overflow".into()))?;
        if total >= required {
            let leftover = total - required;
            let change = if leftover >= DUST_LIMIT_SATS {
                leftover
            } else {
                0
            };
            return Ok((sorted[..=i].to_vec(), change));
        }
    }
    Err(BuildError::InsufficientFunds {
        available: total,
        required,
    })
}

/// Build an unsigned PSBT v0 spending a P2WSH multisig output.
///
/// Every input carries its `witness_utxo`, the `witness_script` and an opt-in
/// RBF sequence. Change at or above [`DUST_LIMIT_SATS`] returns to the multisig
/// address; dust change is absorbed into the fee.
pub fn build_multisig_psbt(
    spec: &MultisigSpec,
    address_network: Network,
    to: &Address,
    utxos: &[Utxo],
    amount: u64,
    fee: u64,
) -> Result<Vec<u8>, BuildError> {
    let witness_script = ScriptBuf::from_bytes(spec.witness_script.clone());
    let (script_m, script_pubkeys) = parse_multisig_witness_script(&witness_script)?;
    let spec_pubkeys: Vec<Vec<u8>> = script_pubkeys.iter().map(|k| k.to_vec()).collect();
    if script_m != spec.m
        || script_pubkeys.len() != usize::from(spec.n)
        || spec_pubkeys != spec.pubkeys
    {
        return Err(BuildError::Multisig(
            "spec m/n/pubkeys do not match its witness script".into(),
        ));
    }
    let from = Address::p2wsh(&witness_script, address_network);
    if from.to_string() != spec.address {
        return Err(BuildError::Multisig(format!(
            "spec address {} does not match the P2WSH address {} for its witness script",
            spec.address, from
        )));
    }
    if amount < DUST_LIMIT_SATS {
        return Err(BuildError::Multisig(format!(
            "amount {amount} sats is below the dust limit of {DUST_LIMIT_SATS} sats"
        )));
    }
    if fee == 0 {
        return Err(BuildError::Multisig("fee must be greater than zero".into()));
    }

    let (selected, change) = select_multisig_coins(utxos, amount, fee)?;

    let input: Vec<TxIn> = selected
        .iter()
        .map(|u| TxIn {
            previous_output: OutPoint {
                txid: u.txid,
                vout: u.vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        })
        .collect();

    let mut output = vec![TxOut {
        value: Amount::from_sat(amount),
        script_pubkey: to.script_pubkey(),
    }];
    if change > 0 {
        output.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: from.script_pubkey(),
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
    for (i, utxo) in selected.iter().enumerate() {
        psbt.inputs[i].witness_utxo = Some(TxOut {
            value: Amount::from_sat(utxo.value),
            script_pubkey: from.script_pubkey(),
        });
        psbt.inputs[i].witness_script = Some(witness_script.clone());
    }
    Ok(psbt.serialize())
}

/// The P2WSH scriptPubKey committing to `witness_script`
/// (`OP_0 <sha256(witness_script)>`); network-independent.
pub fn p2wsh_script_pubkey(witness_script: &ScriptBuf) -> ScriptBuf {
    let hash = gullbur_bitcoin::hash::sha256(witness_script.as_bytes());
    let mut bytes = Vec::with_capacity(34);
    bytes.push(0x00);
    bytes.push(0x20);
    bytes.extend_from_slice(&hash);
    ScriptBuf::from_bytes(bytes)
}

/// Finalize a partially signed multisig PSBT into broadcastable transaction bytes.
///
/// For each input, every partial signature present for a witness-script key is
/// verified against that input's BIP-143 sighash before it is counted; an
/// invalid signature is a hard error, and only verified signatures count
/// toward `m`. The witness is `[empty, sig_1, ..., sig_m, witness_script]`,
/// where the leading empty item is the CHECKMULTISIG dummy element.
pub fn finalize_multisig_psbt(psbt_bytes: &[u8]) -> Result<Vec<u8>, BuildError> {
    let mut psbt = Psbt::deserialize(psbt_bytes)
        .map_err(|e| BuildError::Finalize(format!("PSBT parse error: {e}")))?;
    let unsigned_tx = psbt.unsigned_tx.clone();

    for (i, input) in psbt.inputs.iter_mut().enumerate() {
        if input
            .final_script_witness
            .as_ref()
            .is_some_and(|w| !w.is_empty())
        {
            continue;
        }
        let witness_script = input.witness_script.clone().ok_or_else(|| {
            BuildError::Finalize(format!("input {i} is missing its witness script"))
        })?;
        let utxo = input.witness_utxo.as_ref().ok_or_else(|| {
            BuildError::Finalize(format!("input {i} is missing its witness UTXO"))
        })?;
        let expected_script = p2wsh_script_pubkey(&witness_script);
        if utxo.script_pubkey != expected_script {
            return Err(BuildError::Finalize(format!(
                "input {i} witness UTXO scriptPubKey does not match the P2WSH script of its witness script"
            )));
        }
        let (m, pubkeys) = parse_multisig_witness_script(&witness_script)
            .map_err(|e| BuildError::Finalize(format!("input {i}: {e}")))?;
        let mut sigs = Vec::with_capacity(usize::from(m));
        for pk in &pubkeys {
            let key = PublicKey::from_slice(pk).map_err(|e| {
                BuildError::Finalize(format!(
                    "input {i} has an invalid public key in its witness script: {e}"
                ))
            })?;
            if let Some(sig) = input.partial_sigs.get(&key) {
                let digest = {
                    let mut cache = gullbur_bitcoin::sighash::SighashCache::new(&unsigned_tx);
                    let h = cache
                        .segwit_signature_hash(i, &witness_script, utxo.value, sig.sighash_type)
                        .map_err(|e| {
                            BuildError::Finalize(format!(
                                "input {i} sighash computation failed: {e}"
                            ))
                        })?;
                    *h.as_ref()
                };
                if !gullbur_bitcoin::ecdsa::verify_digest(&key, &digest, sig.as_der()) {
                    return Err(BuildError::Finalize(format!(
                        "input {i} has a partial signature that does not verify for a witness-script key"
                    )));
                }
                sigs.push(sig.to_vec());
                if sigs.len() == usize::from(m) {
                    break;
                }
            }
        }
        if sigs.len() < usize::from(m) {
            let n = pubkeys.len();
            return Err(BuildError::Finalize(format!(
                "input {i} needs {m} signature(s) for a {m}-of-{n} multisig, has {}",
                sigs.len()
            )));
        }
        let mut witness = Witness::new();
        witness.push(Vec::<u8>::new()); // CHECKMULTISIG dummy element
        for sig in sigs {
            witness.push(sig);
        }
        witness.push(witness_script.as_bytes());
        input.final_script_witness = Some(witness);
        input.final_script_sig = None;
        input.partial_sigs.clear();
    }

    let tx = psbt
        .extract_tx()
        .map_err(|e| BuildError::Finalize(format!("{e}")))?;
    for (i, txin) in tx.input.iter().enumerate() {
        if txin.witness.is_empty() {
            return Err(BuildError::Finalize(format!(
                "input {i} extracted with no witness — refusing to broadcast an invalid transaction"
            )));
        }
    }
    Ok(gullbur_bitcoin::consensus::serialize(&tx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gullbur_bitcoin::ScriptBuf;
    use gullbur_bitcoin::Txid;
    use gullbur_bitcoin::ecdsa::sign_digest_signature;
    use gullbur_bitcoin::sighash::{EcdsaSighashType, SighashCache};

    type TestKey = (k256::ecdsa::SigningKey, PublicKey, [u8; 33]);

    fn multisig_key(secret: [u8; 32]) -> TestKey {
        let signing = k256::ecdsa::SigningKey::from_slice(&secret).expect("test signing key");
        let secret_key = k256::SecretKey::from_slice(&secret).expect("test secret key");
        let pk = PublicKey::from_secret_key(&secret_key);
        let mut bytes = [0u8; 33];
        bytes.copy_from_slice(&pk.to_bytes());
        (signing, pk, bytes)
    }

    fn two_multisig_keys() -> (TestKey, TestKey) {
        (multisig_key([1u8; 32]), multisig_key([2u8; 32]))
    }

    #[test]
    fn multisig_witness_script_is_deterministic_sorted_and_op_encoded() {
        let ((_, _, pk_a), (_, _, pk_b)) = two_multisig_keys();
        assert_ne!(pk_a, pk_b);
        let mut sorted = [pk_a, pk_b];
        sorted.sort();

        // Input keys are deliberately passed in the opposite order.
        let spec = create_multisig_spec(
            "bitcoin-regtest",
            2,
            vec![pk_b.to_vec(), pk_a.to_vec()],
            Network::Regtest,
        )
        .expect("2-of-2 spec");
        assert_eq!(spec.m, 2);
        assert_eq!(spec.n, 2);
        assert_eq!(spec.network, "bitcoin-regtest");
        assert_eq!(spec.pubkeys[0], sorted[0].to_vec());
        assert_eq!(spec.pubkeys[1], sorted[1].to_vec());

        let mut expected = vec![0x52]; // OP_2
        for pk in &sorted {
            expected.push(0x21); // push 33 bytes
            expected.extend_from_slice(pk);
        }
        expected.extend_from_slice(&[0x52, 0xae]); // OP_2 OP_CHECKMULTISIG
        assert_eq!(spec.witness_script, expected);

        assert!(spec.address.starts_with("bcrt1q"));
        assert_eq!(spec.address.len(), 64, "bcrt P2WSH address length");
        let parsed = spec
            .address
            .parse::<gullbur_bitcoin::Address<gullbur_bitcoin::address::NetworkUnchecked>>()
            .expect("p2wsh address parses")
            .require_network(Network::Regtest)
            .expect("p2wsh address belongs to regtest");
        assert!(parsed.script_pubkey().is_p2wsh());
        assert_eq!(
            parsed.script_pubkey(),
            ScriptBuf::p2wsh_script_from_witness_script(&ScriptBuf::from_bytes(
                spec.witness_script.clone()
            ))
        );

        // Same keys on mainnet get the bc hrp (62-char P2WSH address).
        let mainnet = create_multisig_spec(
            "bitcoin",
            2,
            vec![pk_a.to_vec(), pk_b.to_vec()],
            Network::Bitcoin,
        )
        .expect("mainnet spec");
        assert!(mainnet.address.starts_with("bc1q"));
        assert_eq!(mainnet.address.len(), 62);
        assert_ne!(mainnet.address, spec.address);

        // Parsed script roundtrips to m and the script-ordered keys.
        let (m, keys) =
            parse_multisig_witness_script(&ScriptBuf::from_bytes(spec.witness_script.clone()))
                .expect("witness script parses");
        assert_eq!(m, 2);
        assert_eq!(keys, sorted.to_vec());

        // 3-of-5 uses OP_3 / OP_5.
        let five: Vec<Vec<u8>> = (1u8..=5)
            .map(|n| multisig_key([n; 32]).2.to_vec())
            .collect();
        let three_of_five = create_multisig_spec("bitcoin-testnet", 3, five, Network::Testnet4)
            .expect("3-of-5 spec");
        assert_eq!(three_of_five.m, 3);
        assert_eq!(three_of_five.n, 5);
        assert_eq!(three_of_five.witness_script[0], 0x53); // OP_3
        assert_eq!(
            three_of_five.witness_script[three_of_five.witness_script.len() - 2],
            0x55 // OP_5
        );
        assert_eq!(*three_of_five.witness_script.last().expect("script"), 0xae);
    }

    #[test]
    fn multisig_spec_validation_rejects_bad_thresholds_keys_and_network() {
        let ((_, _, pk_a), (_, _, pk_b)) = two_multisig_keys();
        let keys = vec![pk_a.to_vec(), pk_b.to_vec()];
        assert!(matches!(
            create_multisig_spec("bitcoin-regtest", 0, keys.clone(), Network::Regtest),
            Err(BuildError::Multisig(_))
        ));
        assert!(matches!(
            create_multisig_spec("bitcoin-regtest", 3, keys.clone(), Network::Regtest),
            Err(BuildError::Multisig(_))
        ));
        assert!(matches!(
            create_multisig_spec("bitcoin-regtest", 1, vec![], Network::Regtest),
            Err(BuildError::Multisig(_))
        ));
        assert!(matches!(
            create_multisig_spec("bitcoin-regtest", 1, vec![vec![0u8; 32]], Network::Regtest,),
            Err(BuildError::Multisig(_))
        ));
        assert!(matches!(
            create_multisig_spec("bitcoin-regtest", 1, vec![vec![0u8; 33]], Network::Regtest,),
            Err(BuildError::Multisig(_))
        ));
        let mut too_many: Vec<Vec<u8>> = (1u8..=17)
            .map(|n| multisig_key([n; 32]).2.to_vec())
            .collect();
        assert!(matches!(
            create_multisig_spec("bitcoin-regtest", 1, too_many.clone(), Network::Regtest),
            Err(BuildError::Multisig(_))
        ));
        // 16 keys is the OP_N limit and is accepted.
        too_many.pop();
        let spec = create_multisig_spec("bitcoin-regtest", 1, too_many, Network::Regtest)
            .expect("16 keys allowed");
        assert_eq!(spec.n, 16);
        assert_eq!(spec.witness_script[spec.witness_script.len() - 2], 0x60);

        // Duplicate keys are deduplicated in the canonical spec.
        let deduped = create_multisig_spec(
            "bitcoin-regtest",
            1,
            vec![pk_a.to_vec(), pk_a.to_vec(), pk_b.to_vec()],
            Network::Regtest,
        )
        .expect("deduped spec");
        assert_eq!(deduped.n, 2);
        assert_eq!(deduped.pubkeys.len(), 2);
    }

    #[test]
    fn multisig_psbt_builds_with_witness_script_utxo_change_and_rbf() {
        let ((_, _, pk_a), (_, _, pk_b)) = two_multisig_keys();
        let spec = create_multisig_spec(
            "bitcoin-regtest",
            2,
            vec![pk_a.to_vec(), pk_b.to_vec()],
            Network::Regtest,
        )
        .expect("spec");
        let to = Address::p2wpkh(
            &CompressedPublicKey::from_slice(&pk_a).expect("compressed key"),
            Network::Regtest,
        );
        let utxos = vec![
            Utxo {
                txid: Txid::from_byte_array([7u8; 32]),
                vout: 1,
                value: 100_000,
            },
            Utxo {
                txid: Txid::from_byte_array([8u8; 32]),
                vout: 0,
                value: 500,
            },
        ];

        let psbt_bytes =
            build_multisig_psbt(&spec, Network::Regtest, &to, &utxos, 50_000, 500).expect("builds");
        let psbt = Psbt::deserialize(&psbt_bytes).expect("psbt parses");
        assert_eq!(psbt.inputs.len(), 1, "largest UTXO covers amount + fee");
        assert_eq!(psbt.unsigned_tx.input.len(), 1);
        assert_eq!(psbt.unsigned_tx.output.len(), 2);
        assert_eq!(psbt.unsigned_tx.output[0].value.to_sat(), 50_000);
        assert_eq!(psbt.unsigned_tx.output[0].script_pubkey, to.script_pubkey());
        assert_eq!(psbt.unsigned_tx.output[1].value.to_sat(), 49_500);
        assert_eq!(
            psbt.unsigned_tx.output[1].script_pubkey,
            gullbur_bitcoin::Address::p2wsh(
                &ScriptBuf::from_bytes(spec.witness_script.clone()),
                Network::Regtest,
            )
            .script_pubkey()
        );
        assert_eq!(
            psbt.unsigned_tx.input[0].sequence,
            Sequence::ENABLE_RBF_NO_LOCKTIME,
            "multisig spend opts in to RBF"
        );
        let input = &psbt.inputs[0];
        assert!(input.partial_sigs.is_empty(), "unsigned PSBT");
        assert_eq!(
            input.witness_script.as_ref().map(ScriptBuf::as_bytes),
            Some(spec.witness_script.as_slice())
        );
        let witness_utxo = input.witness_utxo.as_ref().expect("witness_utxo present");
        assert_eq!(witness_utxo.value.to_sat(), 100_000);
        assert!(witness_utxo.script_pubkey.is_p2wsh());
        assert_eq!(
            witness_utxo.script_pubkey,
            ScriptBuf::p2wsh_script_from_witness_script(&ScriptBuf::from_bytes(
                spec.witness_script.clone()
            ))
        );
        // The PSBT roundtrips byte-identically with witness_script preserved.
        assert_eq!(psbt.serialize(), psbt_bytes);

        // Multiple inputs when no single UTXO covers amount + fee.
        let small = [
            Utxo {
                txid: Txid::from_byte_array([1u8; 32]),
                vout: 0,
                value: 30_000,
            },
            Utxo {
                txid: Txid::from_byte_array([2u8; 32]),
                vout: 0,
                value: 30_000,
            },
            Utxo {
                txid: Txid::from_byte_array([3u8; 32]),
                vout: 0,
                value: 30_000,
            },
        ];
        let multi = Psbt::deserialize(
            &build_multisig_psbt(&spec, Network::Regtest, &to, &small, 70_000, 500)
                .expect("multi-input build"),
        )
        .expect("psbt parses");
        assert_eq!(multi.inputs.len(), 3);
        assert_eq!(multi.unsigned_tx.output.len(), 2);
        assert_eq!(multi.unsigned_tx.output[1].value.to_sat(), 19_500);
        assert!(
            multi
                .inputs
                .iter()
                .all(|i| i.witness_utxo.is_some() && i.witness_script.is_some())
        );
    }

    #[test]
    fn multisig_psbt_dust_fee_and_dust_amount_rules() {
        let ((_, _, pk_a), (_, _, pk_b)) = two_multisig_keys();
        let spec = create_multisig_spec(
            "bitcoin-regtest",
            2,
            vec![pk_a.to_vec(), pk_b.to_vec()],
            Network::Regtest,
        )
        .expect("spec");
        let to = Address::p2wpkh(
            &CompressedPublicKey::from_slice(&pk_a).expect("compressed key"),
            Network::Regtest,
        );
        let utxo = |value| Utxo {
            txid: Txid::from_byte_array([9u8; 32]),
            vout: 0,
            value,
        };

        // Leftover 500 sats is below dust; absorbed into the fee (one output).
        let psbt = Psbt::deserialize(
            &build_multisig_psbt(
                &spec,
                Network::Regtest,
                &to,
                &[utxo(100_000)],
                50_000,
                49_500,
            )
            .expect("dust change absorbed"),
        )
        .expect("psbt parses");
        assert_eq!(psbt.unsigned_tx.output.len(), 1);
        assert_eq!(psbt.unsigned_tx.output[0].value.to_sat(), 50_000);

        // Exactly dust change (546) produces a change output.
        let psbt = Psbt::deserialize(
            &build_multisig_psbt(
                &spec,
                Network::Regtest,
                &to,
                &[utxo(100_000)],
                50_000,
                49_454,
            )
            .expect("dust change kept"),
        )
        .expect("psbt parses");
        assert_eq!(psbt.unsigned_tx.output.len(), 2);
        assert_eq!(psbt.unsigned_tx.output[1].value.to_sat(), 546);

        // Paying below dust is rejected; the dust boundary itself is accepted.
        let err = build_multisig_psbt(&spec, Network::Regtest, &to, &[utxo(100_000)], 545, 500)
            .expect_err("sub-dust payment must fail");
        assert!(err.to_string().contains("dust"), "unexpected error: {err}");
        assert!(
            build_multisig_psbt(&spec, Network::Regtest, &to, &[utxo(100_000)], 546, 500).is_ok()
        );

        // Zero fee is rejected.
        assert!(matches!(
            build_multisig_psbt(&spec, Network::Regtest, &to, &[utxo(100_000)], 50_000, 0),
            Err(BuildError::Multisig(_))
        ));

        // Insufficient funds reports available vs required.
        let err = build_multisig_psbt(&spec, Network::Regtest, &to, &[utxo(1_000)], 50_000, 500)
            .expect_err("must fail");
        assert_eq!(
            err,
            BuildError::InsufficientFunds {
                available: 1_000,
                required: 50_500,
            }
        );
        assert_eq!(
            build_multisig_psbt(&spec, Network::Regtest, &to, &[], 50_000, 500),
            Err(BuildError::NoUtxos)
        );

        // Spec tampering is caught before building.
        let mut bad = spec.clone();
        bad.address = "bcrt1q8jxgf638tx5tmv3k3swxy2cjm59mfshqtxxur6".into();
        assert!(matches!(
            build_multisig_psbt(&bad, Network::Regtest, &to, &[utxo(100_000)], 50_000, 500),
            Err(BuildError::Multisig(_))
        ));
        let mut bad_script = spec.clone();
        bad_script.witness_script[0] = 0x51;
        assert!(matches!(
            build_multisig_psbt(
                &bad_script,
                Network::Regtest,
                &to,
                &[utxo(100_000)],
                50_000,
                500
            ),
            Err(BuildError::Multisig(_)) | Err(BuildError::Finalize(_))
        ));
    }

    #[test]
    fn multisig_psbt_sign_finalize_witness_order_and_verification() {
        let ((sk_a, pk_a, bytes_a), (sk_b, pk_b, bytes_b)) = two_multisig_keys();
        let spec = create_multisig_spec(
            "bitcoin-regtest",
            2,
            vec![bytes_a.to_vec(), bytes_b.to_vec()],
            Network::Regtest,
        )
        .expect("spec");
        let to = Address::p2wpkh(
            &CompressedPublicKey::from_slice(&bytes_a).expect("compressed key"),
            Network::Regtest,
        );
        let utxos = [
            Utxo {
                txid: Txid::from_byte_array([4u8; 32]),
                vout: 0,
                value: 100_000,
            },
            Utxo {
                txid: Txid::from_byte_array([5u8; 32]),
                vout: 1,
                value: 60_000,
            },
        ];
        let psbt_bytes = build_multisig_psbt(&spec, Network::Regtest, &to, &utxos, 120_000, 500)
            .expect("builds");
        let mut psbt = Psbt::deserialize(&psbt_bytes).expect("parses");
        assert_eq!(psbt.inputs.len(), 2);
        assert_eq!(psbt.unsigned_tx.output.len(), 2);

        let witness_script = ScriptBuf::from_bytes(spec.witness_script.clone());
        let (_, ordered_keys) =
            parse_multisig_witness_script(&witness_script).expect("script parses");
        // Insert signatures in reverse key order to prove finalization uses
        // witness-script pubkey order, not map/insertion order.
        let sorted_a_before_b = ordered_keys[0] == bytes_a;
        let key_order = if sorted_a_before_b {
            [(&sk_b, pk_b), (&sk_a, pk_a)]
        } else {
            [(&sk_a, pk_a), (&sk_b, pk_b)]
        };

        let mut digests = Vec::new();
        for i in 0..psbt.inputs.len() {
            let utxo = psbt.inputs[i].witness_utxo.clone().expect("witness utxo");
            let digest = {
                let mut cache = SighashCache::new(&psbt.unsigned_tx);
                let h = cache
                    .segwit_signature_hash(i, &witness_script, utxo.value, EcdsaSighashType::All)
                    .expect("sighash");
                let d: [u8; 32] = *h.as_ref();
                d
            };
            digests.push(digest);
            for (sk, pk) in key_order {
                let sig =
                    sign_digest_signature(sk, &digest, EcdsaSighashType::All).expect("sign digest");
                psbt.inputs[i].partial_sigs.insert(pk, sig);
            }
        }

        // Tampered partial signature: verify-before-count must reject it.
        // Flip the last byte of the DER s value (still structurally valid DER
        // so the PSBT parses, but the signature no longer verifies).
        let mut tampered = psbt.clone();
        for input in &mut tampered.inputs {
            for sig in input.partial_sigs.values_mut() {
                *sig.signature.last_mut().expect("der byte") ^= 0x01;
            }
        }
        let err = finalize_multisig_psbt(&tampered.serialize())
            .expect_err("tampered signature must be rejected");
        assert!(
            err.to_string().contains("does not verify"),
            "unexpected error: {err}"
        );

        // Witness UTXO script that isn't the P2WSH of the witness script.
        let mut bad_utxo = psbt.clone();
        bad_utxo.inputs[0]
            .witness_utxo
            .as_mut()
            .expect("witness utxo")
            .script_pubkey = ScriptBuf::from_bytes(vec![0x00, 0x14, 0x11, 0x22]);
        let err = finalize_multisig_psbt(&bad_utxo.serialize())
            .expect_err("wrong witness UTXO script must be rejected");
        assert!(
            err.to_string().contains("does not match the P2WSH"),
            "unexpected error: {err}"
        );

        // Too few signatures is a hard error naming the requirement.
        let mut one_sig = psbt.clone();
        for input in &mut one_sig.inputs {
            let first_key = ordered_keys[0];
            let key = PublicKey::from_slice(&first_key).expect("pubkey");
            let sig = input
                .partial_sigs
                .get(&key)
                .cloned()
                .unwrap_or_else(|| panic!("first key signature present"));
            input.partial_sigs.clear();
            input.partial_sigs.insert(key, sig);
        }
        let err =
            finalize_multisig_psbt(&one_sig.serialize()).expect_err("1-of-2 must not finalize");
        assert!(
            err.to_string().contains("needs 2") && err.to_string().contains("has 1"),
            "unexpected error: {err}"
        );

        // A signature from a key outside the script does not count.
        let outsider = multisig_key([3u8; 32]);
        let mut wrong_key_only = one_sig.clone();
        for input in &mut wrong_key_only.inputs {
            input.partial_sigs.clear();
            let sig = sign_digest_signature(&outsider.0, &digests[0], EcdsaSighashType::All)
                .expect("sign");
            input.partial_sigs.insert(outsider.1, sig);
        }
        assert!(finalize_multisig_psbt(&wrong_key_only.serialize()).is_err());

        let raw = finalize_multisig_psbt(&psbt.serialize()).expect("finalizes");
        let tx: Transaction =
            gullbur_bitcoin::consensus::deserialize(&raw).expect("raw tx decodes");
        assert_eq!(tx.input.len(), 2);
        let out_total: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(out_total, 120_000 + 39_500);
        assert_eq!(tx.output[0].value.to_sat(), 120_000);
        assert_eq!(tx.output[0].script_pubkey, to.script_pubkey());

        for (i, txin) in tx.input.iter().enumerate() {
            let witness = txin.witness.to_vec();
            assert_eq!(witness.len(), 4, "dummy + 2 sigs + witness script");
            assert!(witness[0].is_empty(), "CHECKMULTISIG dummy must be empty");
            assert_eq!(witness[3], spec.witness_script);
            // Witness signatures are in witness-script pubkey order.
            for (idx, pk_bytes) in ordered_keys.iter().enumerate() {
                let sig = &witness[1 + idx];
                let pk = PublicKey::from_slice(pk_bytes).expect("ordered pubkey parses");
                assert_eq!(*sig.last().expect("sighash byte"), 0x01);
                assert!(
                    gullbur_bitcoin::ecdsa::verify_digest(&pk, &digests[i], &sig[..sig.len() - 1]),
                    "witness signature {idx} for input {i} must verify under the ordered pubkey"
                );
            }
            let first_pk =
                PublicKey::from_slice(&ordered_keys[0]).expect("first ordered pubkey parses");
            assert!(
                !gullbur_bitcoin::ecdsa::verify_digest(
                    &first_pk,
                    &digests[i],
                    &witness[2][..witness[2].len() - 1],
                ),
                "signatures must not be swapped between keys"
            );
        }
    }

    #[test]
    fn multisig_witness_script_parser_rejects_malformed_scripts() {
        assert!(parse_multisig_witness_script(&ScriptBuf::new()).is_err());
        assert!(
            parse_multisig_witness_script(&ScriptBuf::from_bytes(vec![0x52, 0x52, 0xac])).is_err(),
            "missing key pushes must fail"
        );
        // Valid key, but OP_N says 3 while only one key is present.
        let ((_, _, pk_a), _) = two_multisig_keys();
        let mut bad_n = vec![0x51, 0x21];
        bad_n.extend_from_slice(&pk_a);
        bad_n.extend_from_slice(&[0x53, 0xae]);
        assert!(parse_multisig_witness_script(&ScriptBuf::from_bytes(bad_n)).is_err());
        // Not a multisig script at all.
        assert!(parse_multisig_witness_script(&ScriptBuf::p2wpkh_script(&[0u8; 20])).is_err());
    }
}
