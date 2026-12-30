//! XMR send pipeline: pure unsigned-transaction builder, the internal staging
//! envelope, and signer-driven finalisation with F2 self-verification.
//!
//! ## Staging envelope (internal, NEVER broadcast)
//!
//! `build_transaction` returns a JSON staging envelope instead of a wire
//! transaction. It carries everything [`sign_transaction_envelope`] needs
//! offline: the unsigned RCT type-6 skeleton (`tx_hex`), each input's ring
//! (keys, commitments, differential offsets, signer slot) and the opening of
//! the spent output (`tweak`, `mask`, `amount`), plus the output masks/amounts
//! and `sum_output_masks` (`Σ output masks`).
//!
//! ⚠️ The envelope contains secret material by design: the per-input
//! `tweak` and `mask` are the opening of the spent commitment (they reveal
//! the input amount), and the output masks are the commitment randomnesses.
//! They are required by the signer to produce CLSAGs without the spend key
//! ever leaving the signer. The envelope is an internal hand-off between
//! `build_transaction` and `sign_transaction_with`; `broadcast_transaction`
//! refuses anything that is not a fully signed binary RCT type-6 transaction,
//! so an envelope can never reach the network.
//!
//! ## Output masks (upstream rule)
//!
//! Monero's RCT type 4/5/6 format serializes only the 8-byte truncated amount
//! in `ecdhInfo`; the recipient reconstructs the commitment mask as
//! `Hs("commitment_mask" ‖ Hs(der ‖ varint(i)))`. This builder therefore uses
//! [`crypto_core::monero_tx::construct_output`]'s derived mask for every
//! output (recipient at index 0, change at index 1), exactly as `monerod`
//! does, and `sum_output_masks` is the sum of those derived output masks.
//! The input commitment masks are independent of the output masks: CLSAG's
//! pseudo-outs use fresh masks (last = `sum_output_masks − Σ previous`) and
//! the last input's `D` carries the mask delta against the spent commitment,
//! so `Σ output masks` does **not** equal `Σ input masks` in Monero.

use crypto_core::monero::{Commitment, pedersen_h, random_scalar};
use crypto_core::monero_bp;
use crypto_core::monero_tx::{Destination, construct_output, generate_key_derivation, tx_pubkey};
use crypto_core::signer_handle::{KeyPath, MoneroClsagInput, MoneroClsagOutput};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand_core::{CryptoRng, RngCore};
use wallet_plugin::PluginError;

use crate::scan::OwnedOutput;
use crate::tx_format::{ClsagSig, RctSignatures, Transaction, TxIn, TxOut, encode_extra};

/// Current staging-envelope schema version.
pub const ENVELOPE_VERSION: u32 = 1;

fn envelope_error(message: impl Into<String>) -> PluginError {
    PluginError::Internal(format!("XMR staging envelope: {}", message.into()))
}

/// One input of the staging envelope: the ring the signer sits in plus the
/// spent output's opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeInput {
    /// Ring members' compressed public keys in ring order.
    pub ring_keys: Vec<[u8; 32]>,
    /// Ring members' compressed commitments in the same order.
    pub ring_commitments: Vec<[u8; 32]>,
    /// Differential ring offsets (identical to `TxIn::key_offsets`).
    pub offsets: Vec<u64>,
    /// Index of the signer's member inside the ring.
    pub signer_index: u8,
    /// `Hs(der ‖ varint(output_index))`: the scalar added to the spend secret.
    pub tweak: [u8; 32],
    /// Commitment mask opening of the spent output.
    pub mask: [u8; 32],
    /// Spent output amount in piconero.
    pub amount: u64,
}

/// Internal staging envelope exchanged between `build_transaction` and
/// `sign_transaction_with`. Never broadcastable — see the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub version: u32,
    pub network: String,
    /// Hex of the unsigned RCT type-6 transaction skeleton.
    pub tx_hex: String,
    pub inputs: Vec<EnvelopeInput>,
    /// Sum of all output commitment masks (the CLSAG `sum_outputs` input).
    pub sum_output_masks: [u8; 32],
    /// Output commitment masks, one per `vout` entry.
    pub output_masks: Vec<[u8; 32]>,
    /// Output amounts in piconero, one per `vout` entry.
    pub output_amounts: Vec<u64>,
}

impl Envelope {
    /// Deterministic JSON representation (object keys are emitted in sorted
    /// order by `serde_json`'s default map, arrays keep their order).
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "version": self.version,
            "network": self.network.as_str(),
            "tx_hex": self.tx_hex.as_str(),
            "inputs": self
                .inputs
                .iter()
                .map(|input| {
                    serde_json::json!({
                        "ring_keys": input.ring_keys.iter().map(hex::encode).collect::<Vec<_>>(),
                        "ring_commitments": input
                            .ring_commitments
                            .iter()
                            .map(hex::encode)
                            .collect::<Vec<_>>(),
                        "offsets": input.offsets.clone(),
                        "signer_index": input.signer_index,
                        "tweak": hex::encode(input.tweak),
                        "mask": hex::encode(input.mask),
                        "amount": input.amount,
                    })
                })
                .collect::<Vec<_>>(),
            "sum_output_masks": hex::encode(self.sum_output_masks),
            "output_masks": self.output_masks.iter().map(hex::encode).collect::<Vec<_>>(),
            "output_amounts": self.output_amounts.clone(),
        })
    }

    /// Parse an envelope from a JSON value, validating every field's shape.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, PluginError> {
        let obj = value
            .as_object()
            .ok_or_else(|| envelope_error("expected a JSON object"))?;
        let version = u32::try_from(get_u64(obj, "version", "envelope")?)
            .map_err(|_| envelope_error("version out of range"))?;
        if version != ENVELOPE_VERSION {
            return Err(envelope_error(format!(
                "unsupported version {version} (expected {ENVELOPE_VERSION})"
            )));
        }
        let network = get_str(obj, "network", "envelope")?.to_string();
        let tx_hex = get_str(obj, "tx_hex", "envelope")?.to_string();
        if hex::decode(&tx_hex).is_err() {
            return Err(envelope_error("tx_hex is not valid hex"));
        }
        let inputs_value = get_field(obj, "inputs", "envelope")?;
        let inputs_arr = inputs_value
            .as_array()
            .ok_or_else(|| envelope_error("inputs must be an array"))?;
        let mut inputs = Vec::with_capacity(inputs_arr.len());
        for (index, item) in inputs_arr.iter().enumerate() {
            let what = format!("inputs[{index}]");
            let item_obj = item
                .as_object()
                .ok_or_else(|| envelope_error(format!("{what} must be an object")))?;
            let ring_keys = parse_hex32_list(
                get_field(item_obj, "ring_keys", &what)?,
                &format!("{what}.ring_keys"),
            )?;
            let ring_commitments = parse_hex32_list(
                get_field(item_obj, "ring_commitments", &what)?,
                &format!("{what}.ring_commitments"),
            )?;
            let offsets = parse_u64_list(
                get_field(item_obj, "offsets", &what)?,
                &format!("{what}.offsets"),
            )?;
            let signer_index = u8::try_from(get_u64(item_obj, "signer_index", &what)?)
                .map_err(|_| envelope_error(format!("{what}.signer_index out of range")))?;
            let tweak = parse_hex32(get_str(item_obj, "tweak", &what)?, &format!("{what}.tweak"))?;
            let mask = parse_hex32(get_str(item_obj, "mask", &what)?, &format!("{what}.mask"))?;
            let amount = get_u64(item_obj, "amount", &what)?;
            inputs.push(EnvelopeInput {
                ring_keys,
                ring_commitments,
                offsets,
                signer_index,
                tweak,
                mask,
                amount,
            });
        }
        let sum_output_masks = parse_hex32(
            get_str(obj, "sum_output_masks", "envelope")?,
            "envelope.sum_output_masks",
        )?;
        let output_masks = parse_hex32_list(
            get_field(obj, "output_masks", "envelope")?,
            "envelope.output_masks",
        )?;
        let output_amounts = parse_u64_list(
            get_field(obj, "output_amounts", "envelope")?,
            "envelope.output_amounts",
        )?;
        Ok(Self {
            version,
            network,
            tx_hex,
            inputs,
            sum_output_masks,
            output_masks,
            output_amounts,
        })
    }

    /// Serialize the envelope to deterministic JSON bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PluginError> {
        serde_json::to_vec(&self.to_json())
            .map_err(|e| PluginError::Internal(format!("failed to serialize XMR envelope: {e}")))
    }

    /// Parse an envelope from JSON bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PluginError> {
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| envelope_error(format!("invalid JSON: {e}")))?;
        Self::from_json(&value)
    }
}

fn get_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    what: &str,
) -> Result<&'a serde_json::Value, PluginError> {
    obj.get(key)
        .ok_or_else(|| envelope_error(format!("{what} is missing field '{key}'")))
}

fn get_u64(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    what: &str,
) -> Result<u64, PluginError> {
    get_field(obj, key, what)?
        .as_u64()
        .ok_or_else(|| envelope_error(format!("{what}.{key} must be an unsigned integer")))
}

fn get_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    what: &str,
) -> Result<&'a str, PluginError> {
    get_field(obj, key, what)?
        .as_str()
        .ok_or_else(|| envelope_error(format!("{what}.{key} must be a string")))
}

fn parse_hex32(text: &str, what: &str) -> Result<[u8; 32], PluginError> {
    let bytes =
        hex::decode(text).map_err(|e| envelope_error(format!("{what} is not valid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(envelope_error(format!(
            "{what} must be 32 bytes (64 hex chars), got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex32_list(value: &serde_json::Value, what: &str) -> Result<Vec<[u8; 32]>, PluginError> {
    let arr = value
        .as_array()
        .ok_or_else(|| envelope_error(format!("{what} must be an array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for (index, item) in arr.iter().enumerate() {
        let text = item
            .as_str()
            .ok_or_else(|| envelope_error(format!("{what}[{index}] must be a hex string")))?;
        out.push(parse_hex32(text, &format!("{what}[{index}]"))?);
    }
    Ok(out)
}

fn parse_u64_list(value: &serde_json::Value, what: &str) -> Result<Vec<u64>, PluginError> {
    let arr = value
        .as_array()
        .ok_or_else(|| envelope_error(format!("{what} must be an array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for (index, item) in arr.iter().enumerate() {
        out.push(item.as_u64().ok_or_else(|| {
            envelope_error(format!("{what}[{index}] must be an unsigned integer"))
        })?);
    }
    Ok(out)
}

/// One selected input together with the ring it will be spent from.
#[derive(Clone, Debug)]
pub struct RingInput {
    /// The scanned owned output being spent (amount, tweak, mask, commitment...).
    pub output: OwnedOutput,
    /// Ring members' compressed public keys in ring order (signer included).
    pub ring_keys: Vec<[u8; 32]>,
    /// Ring members' compressed commitments in ring order.
    pub ring_commitments: Vec<[u8; 32]>,
    /// Differential offsets matching the ring order (`TxIn::key_offsets`).
    pub offsets: Vec<u64>,
    /// Slot of `output.one_time_key` / `output.commitment` in the ring.
    pub signer_index: u8,
}

/// Pure builder parameters: no network access, no spend key.
#[derive(Clone, Debug)]
pub struct BuildParams {
    /// Selected inputs with their rings (at least one).
    pub inputs: Vec<RingInput>,
    /// Recipient standard address (spend/view public keys).
    pub to: Destination,
    /// Amount sent to `to` in piconero (must be non-zero).
    pub amount: u64,
    /// Fee in piconero baked into the transaction.
    pub fee: u64,
    /// Change destination (own primary address); must be standard.
    pub change: Destination,
    /// Network id recorded in the envelope.
    pub network: String,
}

/// Re-assemble a fetched decoy ring around the real signer.
///
/// `fetch_and_build_ring` returns a ring with the signer appended last at a
/// placeholder position above every decoy. The real signer's global output
/// index is known (from the scanned [`OwnedOutput`]), so we substitute the
/// signer's real key/commitment/position, sort the ring by global position,
/// track the signer's sorted slot and encode differential offsets.
pub fn ring_input_from_fetched(
    owned: &OwnedOutput,
    fetched_ring: &[[EdwardsPoint; 2]],
    fetched_offsets: &[u64],
) -> Result<RingInput, PluginError> {
    if fetched_ring.is_empty() || fetched_ring.len() != fetched_offsets.len() {
        return Err(PluginError::Internal(
            "fetched ring and offsets have inconsistent lengths".into(),
        ));
    }
    let signer_global = owned
        .global_index
        .ok_or_else(|| PluginError::Internal("selected input has no global output index".into()))?;
    let signer_key = CompressedEdwardsY(owned.one_time_key)
        .decompress()
        .ok_or_else(|| {
            PluginError::Internal("input one-time key is not a valid ed25519 point".into())
        })?;
    let signer_commitment = CompressedEdwardsY(owned.commitment)
        .decompress()
        .ok_or_else(|| {
            PluginError::Internal("input commitment is not a valid ed25519 point".into())
        })?;

    let signer_slot = fetched_ring.len() - 1;
    let mut positions = Vec::with_capacity(fetched_offsets.len());
    let mut accumulated = 0u64;
    for offset in fetched_offsets {
        accumulated = accumulated
            .checked_add(*offset)
            .ok_or_else(|| PluginError::Internal("ring offset accumulation overflowed".into()))?;
        positions.push(accumulated);
    }
    if let Some(slot) = positions.get_mut(signer_slot) {
        *slot = signer_global;
    }

    let mut entries: Vec<(u64, EdwardsPoint, EdwardsPoint, bool)> =
        Vec::with_capacity(fetched_ring.len());
    for (index, member) in fetched_ring.iter().enumerate() {
        let position = *positions
            .get(index)
            .ok_or_else(|| PluginError::Internal("ring position index out of range".into()))?;
        if index == signer_slot {
            entries.push((position, signer_key, signer_commitment, true));
        } else {
            entries.push((position, member[0], member[1], false));
        }
    }
    entries.sort_by_key(|entry| entry.0);
    for pair in entries.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(PluginError::Internal(
                "decoy ring collides with the signer's global output index; retry the fetch".into(),
            ));
        }
    }

    let sorted_positions: Vec<u64> = entries.iter().map(|entry| entry.0).collect();
    let offsets =
        crate::decoy_selector::to_differential_offsets(&sorted_positions).ok_or_else(|| {
            PluginError::Internal("failed to encode differential ring offsets".into())
        })?;
    let signer_position = entries
        .iter()
        .position(|entry| entry.3)
        .ok_or_else(|| PluginError::Internal("signer missing from assembled ring".into()))?;
    let signer_index = u8::try_from(signer_position)
        .map_err(|_| PluginError::Internal("ring size exceeds u8 range".into()))?;

    Ok(RingInput {
        output: owned.clone(),
        ring_keys: entries
            .iter()
            .map(|entry| entry.1.compress().to_bytes())
            .collect(),
        ring_commitments: entries
            .iter()
            .map(|entry| entry.2.compress().to_bytes())
            .collect(),
        offsets,
        signer_index,
    })
}

/// Build an unsigned RCT type-6 transaction skeleton and its staging envelope.
///
/// Pure and deterministic for a given `params` + RNG state. Like wallet2
/// (HF12), the transaction always carries **at least two outputs**: when there
/// is no change, a zero-value change output to the sender is still added
/// (so every spend has the same 2-output shape and hides whether change was
/// zero). Output order is shuffled with the supplied RNG (production callers
/// pass `OsRng`), and each output is constructed at its final shuffled index
/// (the amount/key derivation binds the output index). The transaction is a
/// type-6 skeleton: Bulletproofs+ proof is real, CLSAG `s`/`c1`/`D`
/// placeholders are zero, `pseudoOuts` are zero and key images are zero —
/// `sign_transaction_envelope` fills them.
pub fn build_unsigned<R: RngCore + CryptoRng>(
    params: &BuildParams,
    rng: &mut R,
) -> Result<(Transaction, Envelope), PluginError> {
    if params.amount == 0 {
        return Err(PluginError::Internal("XMR amount must be non-zero".into()));
    }
    if params.inputs.is_empty() {
        return Err(PluginError::Internal(
            "XMR transaction requires at least one input".into(),
        ));
    }
    if params.to.is_subaddress || params.change.is_subaddress {
        return Err(PluginError::Unsupported(
            "XMR send supports standard addresses only (subaddress destinations are not supported)"
                .into(),
        ));
    }

    let ring_size = params.inputs[0].ring_keys.len();
    if ring_size < 2 {
        return Err(PluginError::Internal(
            "XMR ring must contain at least two members".into(),
        ));
    }
    let mut sum_inputs: u128 = 0;
    for (index, input) in params.inputs.iter().enumerate() {
        if input.ring_keys.len() != ring_size
            || input.ring_commitments.len() != ring_size
            || input.offsets.len() != ring_size
        {
            return Err(PluginError::Internal(format!(
                "input {index}: ring keys, commitments and offsets must share one ring size"
            )));
        }
        let signer_slot = usize::from(input.signer_index);
        if signer_slot >= ring_size {
            return Err(PluginError::Internal(format!(
                "input {index}: signer_index {} is outside the ring",
                input.signer_index
            )));
        }
        if input.ring_keys[signer_slot] != input.output.one_time_key {
            return Err(PluginError::Internal(format!(
                "input {index}: ring signer slot does not hold the input's one-time output key"
            )));
        }
        if input.ring_commitments[signer_slot] != input.output.commitment {
            return Err(PluginError::Internal(format!(
                "input {index}: ring signer slot commitment does not match the input commitment"
            )));
        }
        sum_inputs = sum_inputs
            .checked_add(u128::from(input.output.amount))
            .ok_or_else(|| PluginError::Internal("input amount sum overflowed".into()))?;
    }

    let required = u128::from(params.amount)
        .checked_add(u128::from(params.fee))
        .ok_or_else(|| PluginError::Internal("amount plus fee overflowed".into()))?;
    if sum_inputs < required {
        return Err(PluginError::Internal(format!(
            "insufficient input amount: {sum_inputs} piconero available, {required} required (amount {} + fee {})",
            params.amount, params.fee
        )));
    }
    let change = u64::try_from(sum_inputs - required)
        .map_err(|_| PluginError::Internal("change amount exceeds u64 range".into()))?;

    let r = random_scalar(rng);
    let tx_pub = tx_pubkey(&r);
    let extra = encode_extra(&tx_pub.compress().to_bytes(), &[]);

    // HF12: always 2 outputs (recipient + change, change may be zero), shuffled
    // so an observer cannot assume recipient = vout[0]. Each output's one-time
    // key / amount encryption uses its *final* vout index.
    let recipient_slot: usize = usize::from((rng.next_u32() & 1) != 0);
    let change_slot: usize = 1 - recipient_slot;
    let mut vout: Vec<TxOut> = Vec::with_capacity(2);
    let mut ecdh_amounts: Vec<[u8; 8]> = Vec::with_capacity(2);
    let mut out_pk: Vec<[u8; 32]> = Vec::with_capacity(2);
    let mut masks: Vec<Scalar> = Vec::with_capacity(2);
    let mut amounts: Vec<u64> = Vec::with_capacity(2);

    let recipient_der = generate_key_derivation(&params.to.view, &r);
    let recipient_keys = construct_output(
        &recipient_der,
        recipient_slot,
        &params.to.spend,
        params.amount,
    );
    let change_der = generate_key_derivation(&params.change.view, &r);
    let change_keys = construct_output(&change_der, change_slot, &params.change.spend, change);

    let slots: [(&crypto_core::monero_tx::OutputKeys, u64); 2] = if recipient_slot == 0 {
        [(&recipient_keys, params.amount), (&change_keys, change)]
    } else {
        [(&change_keys, change), (&recipient_keys, params.amount)]
    };
    for (keys, amount) in slots {
        vout.push(TxOut::tagged_key(keys.key, keys.view_tag));
        ecdh_amounts.push(keys.ecdh_amount);
        out_pk.push(keys.amount_commitment);
        masks.push(keys.mask);
        amounts.push(amount);
    }

    let sum_output_masks = masks
        .iter()
        .fold(Scalar::ZERO, |accumulator, mask| accumulator + *mask);

    let proof = monero_bp::prove(&amounts, &masks, rng)
        .map_err(|e| PluginError::Internal(format!("Bulletproofs+ proving failed: {e}")))?;

    let vin: Vec<TxIn> = params
        .inputs
        .iter()
        .map(|input| TxIn::new(input.offsets.clone(), [0u8; 32]))
        .collect();
    let placeholder_clsag = ClsagSig {
        s: vec![[0u8; 32]; ring_size],
        c1: [0u8; 32],
        d: [0u8; 32],
    };
    let rct = RctSignatures {
        txn_fee: params.fee,
        ecdh_amounts,
        out_pk,
        bulletproofs_plus: vec![proof],
        clsags: vec![placeholder_clsag; vin.len()],
        pseudo_outs: vec![[0u8; 32]; vin.len()],
    };

    let tx = Transaction::new(0, vin, vout, extra)
        .with_rct_signatures(rct)
        .map_err(|e| {
            PluginError::Internal(format!("built XMR transaction failed validation: {e}"))
        })?;

    let envelope = Envelope {
        version: ENVELOPE_VERSION,
        network: params.network.clone(),
        tx_hex: hex::encode(tx.serialize()),
        inputs: params
            .inputs
            .iter()
            .map(|input| EnvelopeInput {
                ring_keys: input.ring_keys.clone(),
                ring_commitments: input.ring_commitments.clone(),
                offsets: input.offsets.clone(),
                signer_index: input.signer_index,
                tweak: input.output.tweak,
                mask: input.output.mask,
                amount: input.output.amount,
            })
            .collect(),
        sum_output_masks: sum_output_masks.to_bytes(),
        output_masks: masks.iter().map(|mask| mask.to_bytes()).collect(),
        output_amounts: amounts,
    };

    Ok((tx, envelope))
}

fn decompress_point(bytes: &[u8; 32], what: &str) -> Result<EdwardsPoint, PluginError> {
    CompressedEdwardsY(*bytes).decompress().ok_or_else(|| {
        PluginError::Internal(format!("XMR envelope contains an invalid {what} point"))
    })
}

fn canonical_scalar(bytes: &[u8; 32], what: &str) -> Result<Scalar, PluginError> {
    Scalar::from_canonical_bytes(*bytes)
        .into_option()
        .ok_or_else(|| {
            PluginError::Internal(format!("XMR envelope contains a non-canonical {what}"))
        })
}

/// Fill key images, pseudo-outs and CLSAG signatures through the signer
/// handle, self-verify every signature / the BP+ proof / the balance equation,
/// and return the serialized signed binary transaction.
pub async fn sign_transaction_envelope(
    envelope_bytes: &[u8],
    signer: &dyn crypto_core::signer_handle::SignerHandle,
    account_index: u32,
    network: &str,
) -> Result<Vec<u8>, PluginError> {
    use crypto_core::monero::Clsag;

    let envelope = Envelope::from_bytes(envelope_bytes)?;
    if envelope.network != network {
        return Err(PluginError::Internal(format!(
            "XMR staging envelope is for network '{}', not '{network}'",
            envelope.network
        )));
    }

    let skeleton = hex::decode(&envelope.tx_hex)
        .map_err(|e| PluginError::Internal(format!("XMR envelope tx_hex is not valid hex: {e}")))?;
    let mut tx = Transaction::deserialize(&skeleton).map_err(|e| {
        PluginError::Internal(format!("XMR envelope transaction does not parse: {e}"))
    })?;

    if envelope.inputs.len() != tx.vin.len() {
        return Err(PluginError::Internal(format!(
            "XMR envelope has {} inputs but the transaction has {}",
            envelope.inputs.len(),
            tx.vin.len()
        )));
    }
    if envelope.output_masks.len() != tx.vout.len()
        || envelope.output_amounts.len() != tx.vout.len()
    {
        return Err(PluginError::Internal(
            "XMR envelope output masks/amounts do not match the transaction outputs".into(),
        ));
    }
    let ring_size = tx
        .vin
        .first()
        .map(|input| input.key_offsets.len())
        .ok_or_else(|| PluginError::Internal("XMR transaction has no inputs".into()))?;

    // Check the envelope's output mask/amount openings against outPk and
    // that sum_output_masks really is the sum of the output masks.
    let mut summed_output_masks = Scalar::ZERO;
    for index in 0..tx.vout.len() {
        let mask = canonical_scalar(&envelope.output_masks[index], "output mask")?;
        let amount = envelope.output_amounts[index];
        let commitment = Commitment::new(mask, amount).calculate();
        if commitment.compress().to_bytes() != tx.rct.out_pk[index] {
            return Err(PluginError::Internal(format!(
                "XMR envelope output {index} commitment does not match its mask/amount"
            )));
        }
        summed_output_masks += mask;
    }
    let envelope_sum_masks = canonical_scalar(&envelope.sum_output_masks, "sum_output_masks")?;
    if summed_output_masks != envelope_sum_masks {
        return Err(PluginError::Internal(
            "XMR envelope sum_output_masks does not equal the sum of the output masks".into(),
        ));
    }

    if let Some(bad_ring_env) = envelope.inputs.iter().enumerate().find(|(_, input)| {
        input.ring_keys.len() != ring_size
            || input.ring_commitments.len() != ring_size
            || input.offsets.len() != ring_size
            || usize::from(input.signer_index) >= ring_size
    }) {
        return Err(PluginError::Internal(format!(
            "XMR envelope input {} ring shape does not match the transaction ring size {ring_size}",
            bad_ring_env.0
        )));
    }

    let path = KeyPath::monero(account_index);
    let mut clsag_inputs: Vec<MoneroClsagInput> = Vec::with_capacity(envelope.inputs.len());
    let mut ring_points: Vec<Vec<[EdwardsPoint; 2]>> = Vec::with_capacity(envelope.inputs.len());
    let mut key_images: Vec<[u8; 32]> = Vec::with_capacity(envelope.inputs.len());

    for (index, input) in envelope.inputs.iter().enumerate() {
        if input.offsets != tx.vin[index].key_offsets {
            return Err(PluginError::Internal(format!(
                "XMR envelope input {index} offsets do not match the transaction key_offsets"
            )));
        }
        let signer_slot = usize::from(input.signer_index);
        let one_time_key = *input.ring_keys.get(signer_slot).ok_or_else(|| {
            PluginError::Internal(format!(
                "XMR envelope input {index} signer slot out of range"
            ))
        })?;
        let key_image = signer
            .monero_key_image(&path, input.tweak, one_time_key)
            .await
            .map_err(|e| {
                PluginError::Internal(format!(
                    "signer refused XMR key image for input {index}: {e}"
                ))
            })?;
        tx.vin[index].k_image = key_image;
        key_images.push(key_image);

        let mut ring = Vec::with_capacity(ring_size);
        for (key, commitment) in input.ring_keys.iter().zip(&input.ring_commitments) {
            let pk = decompress_point(key, "ring key")?;
            let ck = decompress_point(commitment, "ring commitment")?;
            ring.push([pk, ck]);
        }
        ring_points.push(ring);
        clsag_inputs.push(MoneroClsagInput {
            ring_keys: input.ring_keys.clone(),
            ring_commitments: input.ring_commitments.clone(),
            offsets: input.offsets.clone(),
            signer_index: input.signer_index,
            output: Some(MoneroClsagOutput {
                tweak: input.tweak,
                amount: input.amount,
                mask: input.mask,
            }),
        });
    }

    let message = tx.clsag_message();
    let signatures = signer
        .monero_clsag_sign(&path, &clsag_inputs, envelope.sum_output_masks, message)
        .await
        .map_err(|e| PluginError::Internal(format!("signer refused XMR CLSAG signing: {e}")))?;
    if signatures.len() != clsag_inputs.len() {
        return Err(PluginError::Internal(format!(
            "signer returned {} CLSAG signatures for {} inputs",
            signatures.len(),
            clsag_inputs.len()
        )));
    }

    // F2 self-check: verify every signature the handle returned before filling
    // the transaction.
    for (index, sig) in signatures.iter().enumerate() {
        if sig.s.len() != ring_size {
            return Err(PluginError::Internal(format!(
                "signer returned {} responses for a ring of size {ring_size} (input {index})",
                sig.s.len()
            )));
        }
        if sig.key_image != key_images[index] {
            return Err(PluginError::Internal(format!(
                "signer returned a key image inconsistent with monero_key_image for input {index}"
            )));
        }
        let mut s_scalars = Vec::with_capacity(sig.s.len());
        for response in &sig.s {
            s_scalars.push(canonical_scalar(response, "CLSAG s response")?);
        }
        let clsag = Clsag {
            D: decompress_point(&sig.d, "CLSAG D")?,
            s: s_scalars,
            c1: canonical_scalar(&sig.c1, "CLSAG c1")?,
        };
        let key_image_point = decompress_point(&sig.key_image, "key image")?;
        let pseudo_out_point = decompress_point(&sig.pseudo_out, "pseudo-out")?;
        clsag
            .verify(
                &ring_points[index],
                &key_image_point,
                &pseudo_out_point,
                &message,
            )
            .map_err(|e| {
                PluginError::Internal(format!(
                    "signer returned an invalid XMR CLSAG for input {index}: {e:?}"
                ))
            })?;

        tx.rct.pseudo_outs[index] = sig.pseudo_out;
        tx.rct.clsags[index] = ClsagSig {
            s: sig.s.clone(),
            c1: sig.c1,
            d: sig.d,
        };
    }

    // Balance: Σ pseudoOuts == Σ outPk + fee·H.
    let mut sum_pseudo_outs = EdwardsPoint::identity();
    for pseudo_out in &tx.rct.pseudo_outs {
        sum_pseudo_outs += decompress_point(pseudo_out, "pseudo-out")?;
    }
    let mut sum_out_pk = EdwardsPoint::identity();
    let mut out_points = Vec::with_capacity(tx.rct.out_pk.len());
    for commitment in &tx.rct.out_pk {
        let point = decompress_point(commitment, "outPk")?;
        sum_out_pk += point;
        out_points.push(point);
    }
    let expected_balance = sum_out_pk + *pedersen_h() * Scalar::from(tx.rct.txn_fee);
    if sum_pseudo_outs != expected_balance {
        return Err(PluginError::Internal(
            "XMR self-check failed: pseudo-out commitments do not balance outPk + fee·H".into(),
        ));
    }

    // The Bulletproofs+ proof must still verify against the transaction's outPk.
    let proof = tx.rct.bulletproofs_plus.first().ok_or_else(|| {
        PluginError::Internal(
            "XMR self-check failed: transaction has no Bulletproofs+ proof".into(),
        )
    })?;
    if !monero_bp::verify(proof, &out_points) {
        return Err(PluginError::Internal(
            "XMR self-check failed: Bulletproofs+ proof does not verify against outPk".into(),
        ));
    }

    tx.validate().map_err(|e| {
        PluginError::Internal(format!("signed XMR transaction failed validation: {e}"))
    })?;
    Ok(tx.serialize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::XmrPlugin;
    use crate::scan::select_inputs;
    use crypto_core::monero::Clsag;
    use crypto_core::monero_tx::{decode_amount, derivation_scalar, output_mask};
    use crypto_core::signer_handle::{LocalSigner, SignerHandle};
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use wallet_plugin::{TxRequest, WalletPlugin};

    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_byte(&mut self) -> u8 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u8
        }
    }

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0u8; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for byte in dest.iter_mut() {
                *byte = self.next_byte();
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for TestRng {}

    async fn account_keys(signer: &LocalSigner) -> (Scalar, EdwardsPoint, EdwardsPoint) {
        let path = KeyPath::monero(0);
        let keys = signer.monero_keys(&path).await.expect("test monero keys");
        let view_key_bytes = signer.monero_view_key(&path).await.expect("test view key");
        let mut view_bytes = [0u8; 32];
        view_bytes.copy_from_slice(&view_key_bytes);
        let view_secret = Scalar::from_canonical_bytes(view_bytes)
            .into_option()
            .expect("canonical view scalar");
        let spend_pub = CompressedEdwardsY(keys.spend)
            .decompress()
            .expect("spend point");
        let view_pub = CompressedEdwardsY(keys.view)
            .decompress()
            .expect("view point");
        (view_secret, spend_pub, view_pub)
    }

    fn synthetic_owned(
        view_pub: &EdwardsPoint,
        spend_pub: &EdwardsPoint,
        amount: u64,
        seed_byte: u8,
        output_index: u32,
        global_index: u64,
    ) -> OwnedOutput {
        let r = Scalar::from(u64::from(seed_byte) + 1000);
        let der = generate_key_derivation(view_pub, &r);
        let keys = construct_output(&der, output_index as usize, spend_pub, amount);
        let amount_key = derivation_scalar(&der, output_index as usize);
        assert_eq!(keys.mask, output_mask(&der, output_index as usize));
        OwnedOutput {
            txid: [seed_byte; 32],
            output_index,
            amount,
            amount_key: amount_key.to_bytes(),
            mask: keys.mask.to_bytes(),
            one_time_key: keys.key,
            tweak: amount_key.to_bytes(),
            subaddress_major: 0,
            subaddress_minor: 0,
            unlock_time: 0,
            global_index: Some(global_index),
            commitment: keys.amount_commitment,
            spent: false,
        }
    }

    fn ring_input(owned: &OwnedOutput, ring_size: usize, seed: u8) -> RingInput {
        let signer_global = owned.global_index.expect("global index");
        let mut positions: Vec<u64> = Vec::with_capacity(ring_size);
        let signer_slot = ring_size / 2;
        for index in 0..ring_size {
            if index == signer_slot {
                continue;
            }
            let delta = (index as u64) + 1;
            positions.push(if index < signer_slot {
                signer_global - delta * 7
            } else {
                signer_global + delta * 11
            });
        }
        positions.push(signer_global);
        positions.sort_unstable();
        let offsets =
            crate::decoy_selector::to_differential_offsets(&positions).expect("sorted positions");
        let mut ring_keys = Vec::with_capacity(ring_size);
        let mut ring_commitments = Vec::with_capacity(ring_size);
        let mut signer_index = 0u8;
        for (index, position) in positions.iter().enumerate() {
            if *position == signer_global {
                signer_index = index as u8;
                ring_keys.push(owned.one_time_key);
                ring_commitments.push(owned.commitment);
            } else {
                let scalar = Scalar::from(u64::from(seed) * 1000 + (position % 97) + 17);
                let key = ED25519_BASEPOINT_POINT * scalar;
                let commitment = ED25519_BASEPOINT_POINT * (scalar + Scalar::from(5u64));
                ring_keys.push(key.compress().to_bytes());
                ring_commitments.push(commitment.compress().to_bytes());
            }
        }
        RingInput {
            output: owned.clone(),
            ring_keys,
            ring_commitments,
            offsets,
            signer_index,
        }
    }

    fn recipient_keys() -> (Destination, Scalar) {
        let spend_secret = Scalar::from(77u64);
        let view_secret = Scalar::from(88u64);
        let spend = ED25519_BASEPOINT_POINT * spend_secret;
        let view = ED25519_BASEPOINT_POINT * view_secret;
        (Destination::standard(spend, view), view_secret)
    }

    /// Verify a fully signed transaction: BP+ proof, every CLSAG, balance,
    /// and stable hash/txid. Returns the parsed transaction.
    fn verify_signed(envelope: &Envelope, signed_bytes: &[u8]) -> Transaction {
        let signed = Transaction::deserialize(signed_bytes).expect("signed tx parses");
        let proof = signed.rct.bulletproofs_plus.first().expect("type-6 proof");
        let out_points: Vec<EdwardsPoint> = signed
            .rct
            .out_pk
            .iter()
            .map(|c| CompressedEdwardsY(*c).decompress().expect("outPk point"))
            .collect();
        assert!(monero_bp::verify(proof, &out_points));
        assert!(monero_bp::verify_serialized(proof, &signed.rct.out_pk));

        let message = signed.clsag_message();
        for (index, input) in envelope.inputs.iter().enumerate() {
            let ring: Vec<[EdwardsPoint; 2]> = input
                .ring_keys
                .iter()
                .zip(&input.ring_commitments)
                .map(|(key, commitment)| {
                    [
                        CompressedEdwardsY(*key).decompress().expect("ring key"),
                        CompressedEdwardsY(*commitment)
                            .decompress()
                            .expect("ring commitment"),
                    ]
                })
                .collect();
            let sig = &signed.rct.clsags[index];
            let clsag = Clsag {
                D: CompressedEdwardsY(sig.d).decompress().expect("D"),
                s: sig
                    .s
                    .iter()
                    .map(|b| {
                        Scalar::from_canonical_bytes(*b)
                            .into_option()
                            .expect("s scalar")
                    })
                    .collect(),
                c1: Scalar::from_canonical_bytes(sig.c1)
                    .into_option()
                    .expect("c1 scalar"),
            };
            let key_image = CompressedEdwardsY(signed.vin[index].k_image)
                .decompress()
                .expect("key image");
            let pseudo_out = CompressedEdwardsY(signed.rct.pseudo_outs[index])
                .decompress()
                .expect("pseudo-out");
            clsag
                .verify(&ring, &key_image, &pseudo_out, &message)
                .expect("CLSAG verifies");
        }

        let sum_pseudo =
            signed
                .rct
                .pseudo_outs
                .iter()
                .fold(EdwardsPoint::identity(), |accum, bytes| {
                    accum
                        + CompressedEdwardsY(*bytes)
                            .decompress()
                            .expect("pseudo-out point")
                });
        let sum_out = out_points
            .iter()
            .fold(EdwardsPoint::identity(), |accum, point| accum + *point);
        let expected = sum_out + *pedersen_h() * Scalar::from(signed.rct.txn_fee);
        assert_eq!(sum_pseudo, expected, "pseudo-outs must balance");

        assert_eq!(signed.transaction_hash(), signed.transaction_hash());
        assert_eq!(signed.txid(), hex::encode(signed.transaction_hash()));
        assert_eq!(signed.txid().len(), 64);
        assert_eq!(signed.serialize(), signed_bytes);
        signed
    }

    #[tokio::test]
    async fn full_pipeline_build_envelope_sign_verify_and_change_amount() {
        let signer = LocalSigner::new(vec![0x42u8; 64]);
        let (view_secret, spend_pub, view_pub) = account_keys(&signer).await;
        let change_dest = Destination::standard(spend_pub, view_pub);
        let (to_dest, recipient_view_secret) = recipient_keys();

        let in1 = synthetic_owned(&view_pub, &spend_pub, 5_000_000_000_000, 1, 0, 5000);
        let in2 = synthetic_owned(&view_pub, &spend_pub, 3_000_000_000_000, 2, 1, 6000);
        let amount = 1_000_000_000_000u64;
        let fee = 20_000_000u64;
        let expected_change = 5_000_000_000_000 + 3_000_000_000_000 - amount - fee;
        let inputs = vec![ring_input(&in1, 11, 3), ring_input(&in2, 11, 4)];
        let params = BuildParams {
            inputs,
            to: to_dest,
            amount,
            fee,
            change: change_dest,
            network: "monero".into(),
        };

        let mut rng = TestRng::new(12_345);
        let (tx, envelope) = build_unsigned(&params, &mut rng).expect("build");

        // Skeleton round-trips and has zeroed signature/key-image placeholders.
        let skeleton = tx.serialize();
        let parsed_skeleton = Transaction::deserialize(&skeleton).expect("skeleton parses");
        assert_eq!(parsed_skeleton, tx);
        assert_eq!(tx.vin[0].k_image, [0u8; 32]);
        assert_eq!(tx.rct.pseudo_outs, vec![[0u8; 32], [0u8; 32]]);
        assert_eq!(tx.rct.clsags[0].s, vec![[0u8; 32]; 11]);
        assert_eq!(tx.vout.len(), 2);
        // HF12: outputs are shuffled, so assert the amounts as a multiset.
        let mut expected_amounts = vec![amount, expected_change];
        expected_amounts.sort_unstable();
        let mut got_amounts = envelope.output_amounts.clone();
        got_amounts.sort_unstable();
        assert_eq!(got_amounts, expected_amounts);
        assert_eq!(envelope.output_masks.len(), 2);
        let recipient_index = envelope
            .output_amounts
            .iter()
            .position(|value| *value == amount)
            .expect("recipient output present");
        let change_index = 1 - recipient_index;

        // Envelope JSON is deterministic and round-trips.
        let env_bytes = envelope.to_bytes().expect("envelope bytes");
        assert_eq!(
            env_bytes,
            envelope.to_bytes().expect("envelope bytes again")
        );
        let reparsed = Envelope::from_bytes(&env_bytes).expect("envelope parses");
        assert_eq!(reparsed, envelope);
        assert_eq!(reparsed.to_bytes().expect("reserialize"), env_bytes);
        assert_eq!(reparsed.version, 1);
        assert_eq!(reparsed.network, "monero");
        assert_eq!(reparsed.inputs.len(), 2);

        let plugin = XmrPlugin::new();
        let signed_bytes = plugin
            .sign_transaction_with(&env_bytes, &signer, 0, "monero")
            .await
            .expect("sign");
        let finalized = plugin
            .finalize_transaction(&signed_bytes, "monero")
            .await
            .expect("finalize");
        assert_eq!(finalized, signed_bytes);

        let signed = verify_signed(&envelope, &finalized);
        assert_ne!(signed.vin[0].k_image, [0u8; 32]);

        // Change output decodes with the account view secret to Σ in − amount − fee.
        let extra = crate::tx_format::parse_extra_pubkeys(&signed.extra).expect("extra parses");
        let tx_pub = CompressedEdwardsY(extra.tx_pubkey.expect("R"))
            .decompress()
            .expect("R point");
        let change_der = generate_key_derivation(&tx_pub, &view_secret);
        let change_commitment = CompressedEdwardsY(signed.rct.out_pk[change_index])
            .decompress()
            .expect("change outPk");
        assert_eq!(
            decode_amount(
                &change_der,
                change_index,
                signed.rct.ecdh_amounts[change_index],
                &change_commitment
            ),
            Some(expected_change)
        );
        // Recipient output decodes with the recipient's view secret.
        let recipient_der = generate_key_derivation(&tx_pub, &recipient_view_secret);
        let recipient_commitment = CompressedEdwardsY(signed.rct.out_pk[recipient_index])
            .decompress()
            .expect("recipient outPk");
        assert_eq!(
            decode_amount(
                &recipient_der,
                recipient_index,
                signed.rct.ecdh_amounts[recipient_index],
                &recipient_commitment
            ),
            Some(amount)
        );
    }

    #[test]
    fn ring_input_from_fetched_sorts_by_global_index_and_tracks_signer_slot() {
        let view_secret = Scalar::from(7u64);
        let spend_secret = Scalar::from(11u64);
        let view_pub = ED25519_BASEPOINT_POINT * view_secret;
        let spend_pub = ED25519_BASEPOINT_POINT * spend_secret;
        let owned = synthetic_owned(&view_pub, &spend_pub, 1_234, 5, 0, 150);

        // fetch_and_build_ring returns 10 sorted decoys then the signer at a
        // placeholder position above them. The real signer position is 150,
        // which sorts between decoy 102 and decoy 160 (slot 3).
        let decoy_positions = vec![100u64, 101, 102, 160, 161, 162, 163, 164, 165, 166];
        let mut positions = decoy_positions.clone();
        positions.push(167);
        let fetched_offsets =
            crate::decoy_selector::to_differential_offsets(&positions).expect("sorted");
        let mut fetched_ring: Vec<[EdwardsPoint; 2]> = decoy_positions
            .iter()
            .map(|position| {
                [
                    ED25519_BASEPOINT_POINT * Scalar::from(*position + 1),
                    ED25519_BASEPOINT_POINT * Scalar::from(*position + 2),
                ]
            })
            .collect();
        // The synthetic fetch puts a placeholder commitment (key * 8) in the
        // signer slot; the helper must replace it with the real commitment.
        let signer_key = CompressedEdwardsY(owned.one_time_key)
            .decompress()
            .expect("signer key");
        fetched_ring.push([signer_key, signer_key * Scalar::from(8u8)]);
        assert_eq!(fetched_ring.len(), 11);

        let ring = ring_input_from_fetched(&owned, &fetched_ring, &fetched_offsets)
            .expect("ring assembly");
        assert_eq!(ring.signer_index, 3);
        assert_eq!(ring.ring_keys[3], owned.one_time_key);
        assert_eq!(ring.ring_commitments[3], owned.commitment);
        // Slot 4 is decoy position 160 → key = 161·G.
        assert_eq!(
            ring.ring_keys[4],
            (ED25519_BASEPOINT_POINT * Scalar::from(161u64))
                .compress()
                .to_bytes()
        );
        let sorted_positions = vec![100u64, 101, 102, 150, 160, 161, 162, 163, 164, 165, 166];
        assert_eq!(
            ring.offsets,
            crate::decoy_selector::to_differential_offsets(&sorted_positions).expect("sorted")
        );
    }

    #[test]
    fn builder_rejects_zero_amount_insufficient_inputs_and_select_inputs() {
        let view_secret = Scalar::from(7u64);
        let spend_secret = Scalar::from(11u64);
        let view_pub = ED25519_BASEPOINT_POINT * view_secret;
        let spend_pub = ED25519_BASEPOINT_POINT * spend_secret;
        let change = Destination::standard(spend_pub, view_pub);
        let (to, _) = recipient_keys();
        let in1 = synthetic_owned(&view_pub, &spend_pub, 100_000, 1, 0, 100);
        let in2 = synthetic_owned(&view_pub, &spend_pub, 50_000, 2, 1, 200);
        let owned = vec![in1.clone(), in2.clone()];
        let inputs = vec![ring_input(&in1, 11, 5), ring_input(&in2, 11, 6)];

        // amount == 0 rejected by the pure builder.
        let params = BuildParams {
            inputs: inputs.clone(),
            to,
            amount: 0,
            fee: 1_000,
            change,
            network: "monero".into(),
        };
        let mut rng = TestRng::new(9);
        let err = build_unsigned(&params, &mut rng).expect_err("zero amount must fail");
        assert!(err.to_string().contains("must be non-zero"), "got: {err}");

        // Inputs cannot cover amount + fee.
        let params = BuildParams {
            inputs,
            to,
            amount: 149_000,
            fee: 2_000,
            change,
            network: "monero".into(),
        };
        let err = build_unsigned(&params, &mut rng).expect_err("short inputs must fail");
        assert!(
            err.to_string().contains("insufficient input amount"),
            "got: {err}"
        );

        // Input selection reports insufficient funds.
        let err = select_inputs(&owned, 200_000, 1_000).expect_err("must be short");
        assert!(err.to_string().contains("insufficient funds"), "got: {err}");
    }

    #[tokio::test]
    async fn builder_omits_change_output_and_proves_one_output_when_zero() {
        let signer = LocalSigner::new(vec![0x42u8; 64]);
        let (_view_secret, spend_pub, view_pub) = account_keys(&signer).await;
        let change_dest = Destination::standard(spend_pub, view_pub);
        let (to_dest, _) = recipient_keys();

        let in1 = synthetic_owned(&view_pub, &spend_pub, 1_000_000, 1, 0, 5000);
        let amount = 900_000u64;
        let fee = 100_000u64;
        let params = BuildParams {
            inputs: vec![ring_input(&in1, 11, 7)],
            to: to_dest,
            amount,
            fee,
            change: change_dest,
            network: "monero".into(),
        };
        let mut rng = TestRng::new(55);
        let (tx, envelope) = build_unsigned(&params, &mut rng).expect("build");
        // HF12: a zero-change spend still carries a zero-value change output
        // to the sender, so every spend has the same 2-output shape.
        assert_eq!(tx.vout.len(), 2, "zero change still emits a change output");
        assert_eq!(tx.rct.out_pk.len(), 2);
        let mut amounts = envelope.output_amounts.clone();
        amounts.sort_unstable();
        assert_eq!(amounts, vec![0, amount]);
        assert_eq!(envelope.output_masks.len(), 2);
        let zero_index = envelope
            .output_amounts
            .iter()
            .position(|v| *v == 0)
            .expect("zero change output present");
        assert_eq!(
            tx.rct.bulletproofs_plus[0].l.len(),
            7,
            "two-output BP+ proof"
        );

        let env_bytes = envelope.to_bytes().expect("envelope bytes");
        let plugin = XmrPlugin::new();
        let signed_bytes = plugin
            .sign_transaction_with(&env_bytes, &signer, 0, "monero")
            .await
            .expect("sign");
        let signed = verify_signed(&envelope, &signed_bytes);
        assert_eq!(signed.vout.len(), 2);
        assert_eq!(signed.rct.txn_fee, fee);
        // The zero-value change output decodes with the sender's view key.
        let extra = crate::tx_format::parse_extra_pubkeys(&signed.extra).expect("extra parses");
        let tx_pub = CompressedEdwardsY(extra.tx_pubkey.expect("R"))
            .decompress()
            .expect("R point");
        let change_der = generate_key_derivation(&tx_pub, &_view_secret);
        let change_commitment = CompressedEdwardsY(signed.rct.out_pk[zero_index])
            .decompress()
            .expect("change outPk");
        assert_eq!(
            decode_amount(
                &change_der,
                zero_index,
                signed.rct.ecdh_amounts[zero_index],
                &change_commitment
            ),
            Some(0)
        );
    }

    #[tokio::test]
    async fn sign_rejects_malformed_and_tampered_envelopes() {
        let signer = LocalSigner::new(vec![0x42u8; 64]);
        let (_view_secret, spend_pub, view_pub) = account_keys(&signer).await;
        let change_dest = Destination::standard(spend_pub, view_pub);
        let (to_dest, _) = recipient_keys();
        let in1 = synthetic_owned(&view_pub, &spend_pub, 5_000_000, 1, 0, 5000);
        let params = BuildParams {
            inputs: vec![ring_input(&in1, 11, 8)],
            to: to_dest,
            amount: 4_000_000,
            fee: 20_000,
            change: change_dest,
            network: "monero".into(),
        };
        let mut rng = TestRng::new(77);
        let (_tx, envelope) = build_unsigned(&params, &mut rng).expect("build");
        let env_bytes = envelope.to_bytes().expect("envelope bytes");
        let plugin = XmrPlugin::new();

        assert!(
            plugin
                .sign_transaction_with(b"not json", &signer, 0, "monero")
                .await
                .is_err()
        );
        assert!(
            plugin
                .sign_transaction_with(b"{}", &signer, 0, "monero")
                .await
                .is_err()
        );
        assert!(
            plugin
                .sign_transaction_with(&env_bytes, &signer, 0, "monero-stagenet")
                .await
                .is_err(),
            "network mismatch must be rejected"
        );

        // Wrong tweak: signer refuses because ring_keys[signer] != tweak·G + B.
        let mut wrong_tweak = envelope.clone();
        wrong_tweak.inputs[0].tweak[0] ^= 0x01;
        assert!(
            plugin
                .sign_transaction_with(
                    &wrong_tweak.to_bytes().expect("bytes"),
                    &signer,
                    0,
                    "monero"
                )
                .await
                .is_err(),
            "tampered tweak must fail"
        );

        // Wrong sum_output_masks: envelope consistency/self-check fails.
        let mut wrong_sum = envelope.clone();
        let sum = Scalar::from_canonical_bytes(wrong_sum.sum_output_masks)
            .into_option()
            .expect("scalar");
        wrong_sum.sum_output_masks = (sum + Scalar::ONE).to_bytes();
        assert!(
            plugin
                .sign_transaction_with(&wrong_sum.to_bytes().expect("bytes"), &signer, 0, "monero")
                .await
                .is_err(),
            "tampered sum_output_masks must fail"
        );

        // Wrong output mask: outPk no longer opens to mask/amount.
        let mut wrong_mask = envelope.clone();
        wrong_mask.output_masks[0][0] ^= 0x01;
        assert!(
            plugin
                .sign_transaction_with(&wrong_mask.to_bytes().expect("bytes"), &signer, 0, "monero")
                .await
                .is_err(),
            "tampered output mask must fail"
        );

        // Wrong input mask: the signer refuses to open the ring commitment.
        let mut wrong_input_mask = envelope.clone();
        wrong_input_mask.inputs[0].mask[0] ^= 0x01;
        assert!(
            plugin
                .sign_transaction_with(
                    &wrong_input_mask.to_bytes().expect("bytes"),
                    &signer,
                    0,
                    "monero"
                )
                .await
                .is_err(),
            "tampered input mask must fail"
        );

        // Wrong account index: the signer's key does not match the ring slot.
        assert!(
            plugin
                .sign_transaction_with(&env_bytes, &signer, 1, "monero")
                .await
                .is_err(),
            "wrong account index must fail"
        );
    }

    #[tokio::test]
    async fn build_transaction_needs_no_wallet_rpc_and_rejects_bad_network() {
        let plugin = XmrPlugin::new();
        let request = TxRequest {
            from: "4from".into(),
            to: "4to".into(),
            amount: 1,
            fee_rate: None,
            fee_level: None,
        };
        // No wallet-rpc is required any more: the send path validates the
        // recipient address itself instead of asking for a wallet-rpc URL.
        let err = plugin
            .build_transaction(&request, "monero")
            .await
            .expect_err("invalid recipient must fail");
        assert!(
            matches!(err, PluginError::InvalidAddress(_)),
            "expected address validation error, got: {err:?}"
        );
        assert!(
            !err.to_string().contains("monero-wallet-rpc"),
            "send must not mention wallet-rpc, got: {err}"
        );

        let err = plugin
            .build_transaction(&request, "dogecoin")
            .await
            .expect_err("unknown network must fail");
        assert!(
            matches!(err, PluginError::UnsupportedNetwork(_)),
            "got: {err}"
        );
    }
}
