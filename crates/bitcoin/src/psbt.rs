//! Partially Signed Bitcoin Transactions (BIP-174, version 0).
//!
//! This is a focused implementation covering the fields the Gullbúr Bitcoin and
//! Litecoin plugins use, plus preservation of unknown per-input/output keys so
//! PSBTs round-trip through the plugin without losing data.
//!
//! Serialization follows rust-bitcoin's canonical field order for the supported
//! fields, so a PSBT produced by rust-bitcoin deserializes and re-serializes
//! byte-identically when it does not contain fields outside this subset.

use std::collections::{BTreeMap, BTreeSet};

use crate::amount::LockTime;
use crate::consensus::{
    self, Decodable, Error as ConsensusError, MAX_VEC_SIZE, Reader, write_compact_size,
};
use crate::ecdsa::{EcdsaError, Signature};
use crate::key::{PublicKey, PublicKeyError};
use crate::script::ScriptBuf;
use crate::sighash::EcdsaSighashType;
use crate::tx::{Transaction, TxIn, TxOut, Version, Witness};

/// The PSBT magic bytes: `psbt` followed by the separator `0xff`.
pub const MAGIC: &[u8; 5] = b"psbt\xff";
/// The separator byte after the `psbt` magic.
pub const PSBT_SEPARATOR: u8 = 0xff;

/// Key type: unsigned transaction (global).
const PSBT_GLOBAL_UNSIGNED_TX: u8 = 0x00;
/// Key type: PSBT format version (global, BIP-174).
const PSBT_GLOBAL_VERSION: u8 = 0xfb;

/// Key type: non-witness UTXO (input).
const PSBT_IN_NON_WITNESS_UTXO: u8 = 0x00;
/// Key type: witness UTXO (input).
const PSBT_IN_WITNESS_UTXO: u8 = 0x01;
/// Key type: partial signature (input).
const PSBT_IN_PARTIAL_SIG: u8 = 0x02;
/// Key type: sighash type (input).
const PSBT_IN_SIGHASH_TYPE: u8 = 0x03;
/// Key type: redeem script (input).
const PSBT_IN_REDEEM_SCRIPT: u8 = 0x04;
/// Key type: witness script (input).
const PSBT_IN_WITNESS_SCRIPT: u8 = 0x05;
/// Key type: BIP-32 derivation path (input).
const PSBT_IN_BIP32_DERIVATION: u8 = 0x06;
/// Key type: final scriptSig (input).
const PSBT_IN_FINAL_SCRIPTSIG: u8 = 0x07;
/// Key type: final scriptWitness (input).
const PSBT_IN_FINAL_SCRIPTWITNESS: u8 = 0x08;

/// Key type: redeem script (output).
const PSBT_OUT_REDEEM_SCRIPT: u8 = 0x00;
/// Key type: witness script (output).
const PSBT_OUT_WITNESS_SCRIPT: u8 = 0x01;
/// Key type: BIP-32 derivation path (output).
const PSBT_OUT_BIP32_DERIVATION: u8 = 0x02;

/// Error parsing or serializing a PSBT.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PsbtError {
    /// The byte stream did not start with `psbt\xff`.
    #[error("invalid PSBT magic")]
    InvalidMagic,
    /// No `PSBT_GLOBAL_UNSIGNED_TX` key was present.
    #[error("PSBT is missing the unsigned transaction")]
    MissingUnsignedTx,
    /// The PSBT declares a format version other than v0, which this
    /// implementation does not support.
    #[error("unsupported PSBT version {0} (only version 0 is supported)")]
    UnsupportedVersion(u32),
    /// The unsigned transaction carries a scriptSig or witness.
    #[error("unsigned transaction must not contain scriptSig or witness data")]
    UnsignedTxNotEmpty,
    /// The same key appeared twice in one map.
    #[error("duplicate PSBT key: type {type_value:#04x}, key {key}")]
    DuplicateKey {
        /// Key type byte.
        type_value: u8,
        /// Hex-encoded key data.
        key: String,
    },
    /// A key was structurally invalid (e.g. keyed field with empty key data).
    #[error("invalid PSBT key: {0}")]
    InvalidKey(String),
    /// A value could not be decoded.
    #[error("invalid PSBT value: {0}")]
    InvalidValue(String),
    /// Number of PSBT input/output maps did not match the unsigned transaction.
    #[error("PSBT input/output map count does not match the unsigned transaction")]
    CountMismatch,
    /// Underlying consensus decoding error.
    #[error(transparent)]
    Consensus(#[from] ConsensusError),
    /// Underlying ECDSA signature error.
    #[error(transparent)]
    Signature(#[from] EcdsaError),
    /// Underlying public key error.
    #[error(transparent)]
    PublicKey(#[from] PublicKeyError),
}

/// A raw PSBT map key: the one-byte type plus key data.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawKey {
    /// The key type byte.
    pub type_value: u8,
    /// Key data bytes (without the type byte or length prefix).
    pub key: Vec<u8>,
}

impl RawKey {
    /// Construct a raw key.
    pub fn new(type_value: u8, key: impl Into<Vec<u8>>) -> Self {
        Self {
            type_value,
            key: key.into(),
        }
    }
}

/// BIP-32 key source: master key fingerprint and derivation path child numbers
/// (raw `u32` values, including the hardened bit).
pub type KeySource = ([u8; 4], Vec<u32>);

/// A PSBT sighash type field value (`PSBT_IN_SIGHASH_TYPE`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PsbtSighashType {
    inner: u32,
}

impl PsbtSighashType {
    /// Construct from a raw `u32`, preserving non-standard values.
    pub const fn from_u32(n: u32) -> Self {
        Self { inner: n }
    }

    /// Return the raw `u32` value.
    pub const fn to_u32(self) -> u32 {
        self.inner
    }

    /// Convert to a standard [`EcdsaSighashType`], if possible.
    pub fn ecdsa_hash_ty(self) -> Result<EcdsaSighashType, PsbtError> {
        EcdsaSighashType::from_standard(self.inner).map_err(|_| {
            PsbtError::InvalidValue(format!("non-standard sighash type {:#x}", self.inner))
        })
    }
}

impl From<EcdsaSighashType> for PsbtSighashType {
    fn from(ty: EcdsaSighashType) -> Self {
        Self { inner: ty.to_u32() }
    }
}

/// Per-input PSBT map (indexed by the corresponding unsigned transaction
/// input).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Input {
    /// The full previous transaction (`PSBT_IN_NON_WITNESS_UTXO`).
    pub non_witness_utxo: Option<Transaction>,
    /// The spent output, required for segwit inputs (`PSBT_IN_WITNESS_UTXO`).
    pub witness_utxo: Option<TxOut>,
    /// Public key -> `DER || sighash_byte` signature (`PSBT_IN_PARTIAL_SIG`).
    pub partial_sigs: BTreeMap<PublicKey, Signature>,
    /// Sighash type to be used for this input (`PSBT_IN_SIGHASH_TYPE`).
    pub sighash_type: Option<PsbtSighashType>,
    /// Redeem script (`PSBT_IN_REDEEM_SCRIPT`).
    pub redeem_script: Option<ScriptBuf>,
    /// Witness script (`PSBT_IN_WITNESS_SCRIPT`).
    pub witness_script: Option<ScriptBuf>,
    /// Public key -> BIP-32 key source (`PSBT_IN_BIP32_DERIVATION`).
    pub bip32_derivation: BTreeMap<PublicKey, KeySource>,
    /// Finalized scriptSig (`PSBT_IN_FINAL_SCRIPTSIG`).
    pub final_script_sig: Option<ScriptBuf>,
    /// Finalized scriptWitness (`PSBT_IN_FINAL_SCRIPTWITNESS`).
    pub final_script_witness: Option<Witness>,
    /// Unknown key-value pairs, preserved verbatim.
    pub unknown: BTreeMap<RawKey, Vec<u8>>,
}

/// Per-output PSBT map (indexed by the corresponding unsigned transaction
/// output).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Redeem script (`PSBT_OUT_REDEEM_SCRIPT`).
    pub redeem_script: Option<ScriptBuf>,
    /// Witness script (`PSBT_OUT_WITNESS_SCRIPT`).
    pub witness_script: Option<ScriptBuf>,
    /// Public key -> BIP-32 key source (`PSBT_OUT_BIP32_DERIVATION`).
    pub bip32_derivation: BTreeMap<PublicKey, KeySource>,
    /// Unknown key-value pairs, preserved verbatim.
    pub unknown: BTreeMap<RawKey, Vec<u8>>,
}

/// A partially signed Bitcoin transaction (PSBT v0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Psbt {
    /// The unsigned transaction (no scriptSigs, no witnesses).
    pub unsigned_tx: Transaction,
    /// One map per unsigned transaction input.
    pub inputs: Vec<Input>,
    /// One map per unsigned transaction output.
    pub outputs: Vec<Output>,
}

impl Psbt {
    /// Create a PSBT from an unsigned transaction.
    ///
    /// Fails if any input already carries a scriptSig or witness.
    pub fn from_unsigned_tx(tx: Transaction) -> Result<Self, PsbtError> {
        check_unsigned_tx(&tx)?;
        let inputs = vec![Input::default(); tx.input.len()];
        let outputs = vec![Output::default(); tx.output.len()];
        Ok(Self {
            unsigned_tx: tx,
            inputs,
            outputs,
        })
    }

    /// Serialize to the BIP-174 binary format.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);

        // Global map: unsigned transaction (always serialized legacy-style,
        // without segwit marker/flag).
        write_pair(
            &mut out,
            PSBT_GLOBAL_UNSIGNED_TX,
            &[],
            &self.unsigned_tx.serialize_legacy(),
        );
        out.push(0x00);

        for input in &self.inputs {
            out.extend_from_slice(&input.serialize_map());
        }
        for output in &self.outputs {
            out.extend_from_slice(&output.serialize_map());
        }
        out
    }

    /// Serialize to hex (convenience, lowercase).
    pub fn serialize_hex(&self) -> String {
        hex::encode(self.serialize())
    }

    /// Parse the BIP-174 binary format.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, PsbtError> {
        if bytes.get(..MAGIC.len()) != Some(MAGIC.as_slice()) {
            return Err(PsbtError::InvalidMagic);
        }
        let mut reader = Reader::new(&bytes[MAGIC.len()..]);

        let mut unsigned_tx: Option<Transaction> = None;
        let mut seen_globals: BTreeSet<RawKey> = BTreeSet::new();

        // Global map.
        while let Some((key, value)) = read_pair(&mut reader)? {
            // BIP-174 maps are sets: every key (known or unknown, including
            // keyed types) may appear at most once per map.
            if !seen_globals.insert(key.clone()) {
                return Err(duplicate_key(&key));
            }
            match key.type_value {
                PSBT_GLOBAL_UNSIGNED_TX => {
                    require_empty_key(&key)?;
                    if unsigned_tx.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    let tx = decode_unsigned_tx_value(&value)?;
                    unsigned_tx = Some(tx);
                }
                PSBT_GLOBAL_VERSION => {
                    require_empty_key(&key)?;
                    let version = parse_u32(&value)?;
                    if version != 0 {
                        return Err(PsbtError::UnsupportedVersion(version));
                    }
                }
                _ => {
                    // Well-formed unknown global keys are accepted and ignored
                    // (v0 struct has no global unknown map); duplicates above
                    // are still rejected.
                }
            }
        }

        let unsigned_tx = unsigned_tx.ok_or(PsbtError::MissingUnsignedTx)?;
        check_unsigned_tx(&unsigned_tx)?;

        let mut inputs = Vec::with_capacity(unsigned_tx.input.len());
        for _ in 0..unsigned_tx.input.len() {
            inputs.push(Input::decode(&mut reader)?);
        }

        let mut outputs = Vec::with_capacity(unsigned_tx.output.len());
        for _ in 0..unsigned_tx.output.len() {
            outputs.push(Output::decode(&mut reader)?);
        }

        if !reader.is_empty() {
            return Err(PsbtError::InvalidValue(
                "trailing data after PSBT maps".into(),
            ));
        }

        Ok(Self {
            unsigned_tx,
            inputs,
            outputs,
        })
    }

    /// Finalize the transaction by copying `final_script_sig` and
    /// `final_script_witness` into the unsigned transaction's inputs.
    pub fn extract_tx(self) -> Result<Transaction, PsbtError> {
        if self.inputs.len() != self.unsigned_tx.input.len() {
            return Err(PsbtError::CountMismatch);
        }
        let mut tx = self.unsigned_tx;
        for (txin, psbt_in) in tx.input.iter_mut().zip(self.inputs) {
            txin.script_sig = psbt_in.final_script_sig.unwrap_or_default();
            txin.witness = psbt_in.final_script_witness.unwrap_or_default();
        }
        Ok(tx)
    }
}

impl Input {
    fn serialize_map(&self) -> Vec<u8> {
        let mut out = Vec::new();

        if let Some(tx) = &self.non_witness_utxo {
            write_pair(
                &mut out,
                PSBT_IN_NON_WITNESS_UTXO,
                &[],
                &consensus::serialize(tx),
            );
        }
        if let Some(txout) = &self.witness_utxo {
            write_pair(
                &mut out,
                PSBT_IN_WITNESS_UTXO,
                &[],
                &consensus::serialize(txout),
            );
        }
        for (pubkey, sig) in &self.partial_sigs {
            let key = pubkey.to_bytes();
            write_pair(&mut out, PSBT_IN_PARTIAL_SIG, &key, &sig.to_vec());
        }
        if let Some(sighash_type) = self.sighash_type {
            write_pair(
                &mut out,
                PSBT_IN_SIGHASH_TYPE,
                &[],
                &sighash_type.to_u32().to_le_bytes(),
            );
        }
        if let Some(redeem_script) = &self.redeem_script {
            write_pair(
                &mut out,
                PSBT_IN_REDEEM_SCRIPT,
                &[],
                redeem_script.as_bytes(),
            );
        }
        if let Some(witness_script) = &self.witness_script {
            write_pair(
                &mut out,
                PSBT_IN_WITNESS_SCRIPT,
                &[],
                witness_script.as_bytes(),
            );
        }
        for (pubkey, key_source) in &self.bip32_derivation {
            let key = pubkey.to_bytes();
            write_pair(
                &mut out,
                PSBT_IN_BIP32_DERIVATION,
                &key,
                &serialize_key_source(key_source),
            );
        }
        if let Some(final_script_sig) = &self.final_script_sig {
            write_pair(
                &mut out,
                PSBT_IN_FINAL_SCRIPTSIG,
                &[],
                final_script_sig.as_bytes(),
            );
        }
        if let Some(final_script_witness) = &self.final_script_witness {
            write_pair(
                &mut out,
                PSBT_IN_FINAL_SCRIPTWITNESS,
                &[],
                &consensus::serialize(final_script_witness),
            );
        }
        for (key, value) in &self.unknown {
            write_pair(&mut out, key.type_value, &key.key, value);
        }

        out.push(0x00);
        out
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, PsbtError> {
        let mut input = Self::default();

        while let Some((key, value)) = read_pair(reader)? {
            match key.type_value {
                PSBT_IN_NON_WITNESS_UTXO => {
                    require_empty_key(&key)?;
                    if input.non_witness_utxo.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    input.non_witness_utxo = Some(consensus::deserialize(&value)?);
                }
                PSBT_IN_WITNESS_UTXO => {
                    require_empty_key(&key)?;
                    if input.witness_utxo.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    input.witness_utxo = Some(consensus::deserialize(&value)?);
                }
                PSBT_IN_PARTIAL_SIG => {
                    require_keyed(&key)?;
                    let pubkey = parse_compressed_pubkey(&key.key)?;
                    let sig = Signature::from_slice(&value)?;
                    if input.partial_sigs.insert(pubkey, sig).is_some() {
                        return Err(duplicate_key(&key));
                    }
                }
                PSBT_IN_SIGHASH_TYPE => {
                    require_empty_key(&key)?;
                    if input.sighash_type.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    let raw = parse_u32(&value)?;
                    input.sighash_type = Some(PsbtSighashType::from_u32(raw));
                }
                PSBT_IN_REDEEM_SCRIPT => {
                    require_empty_key(&key)?;
                    if input.redeem_script.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    input.redeem_script = Some(ScriptBuf::from_bytes(value));
                }
                PSBT_IN_WITNESS_SCRIPT => {
                    require_empty_key(&key)?;
                    if input.witness_script.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    input.witness_script = Some(ScriptBuf::from_bytes(value));
                }
                PSBT_IN_BIP32_DERIVATION => {
                    require_keyed(&key)?;
                    let pubkey = parse_compressed_pubkey(&key.key)?;
                    let key_source = parse_key_source(&value)?;
                    if input.bip32_derivation.insert(pubkey, key_source).is_some() {
                        return Err(duplicate_key(&key));
                    }
                }
                PSBT_IN_FINAL_SCRIPTSIG => {
                    require_empty_key(&key)?;
                    if input.final_script_sig.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    input.final_script_sig = Some(ScriptBuf::from_bytes(value));
                }
                PSBT_IN_FINAL_SCRIPTWITNESS => {
                    require_empty_key(&key)?;
                    if input.final_script_witness.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    input.final_script_witness = Some(consensus::deserialize(&value)?);
                }
                _ => {
                    if input.unknown.insert(key.clone(), value).is_some() {
                        return Err(duplicate_key(&key));
                    }
                }
            }
        }

        Ok(input)
    }
}

impl Output {
    fn serialize_map(&self) -> Vec<u8> {
        let mut out = Vec::new();

        if let Some(redeem_script) = &self.redeem_script {
            write_pair(
                &mut out,
                PSBT_OUT_REDEEM_SCRIPT,
                &[],
                redeem_script.as_bytes(),
            );
        }
        if let Some(witness_script) = &self.witness_script {
            write_pair(
                &mut out,
                PSBT_OUT_WITNESS_SCRIPT,
                &[],
                witness_script.as_bytes(),
            );
        }
        for (pubkey, key_source) in &self.bip32_derivation {
            let key = pubkey.to_bytes();
            write_pair(
                &mut out,
                PSBT_OUT_BIP32_DERIVATION,
                &key,
                &serialize_key_source(key_source),
            );
        }
        for (key, value) in &self.unknown {
            write_pair(&mut out, key.type_value, &key.key, value);
        }

        out.push(0x00);
        out
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, PsbtError> {
        let mut output = Self::default();

        while let Some((key, value)) = read_pair(reader)? {
            match key.type_value {
                PSBT_OUT_REDEEM_SCRIPT => {
                    require_empty_key(&key)?;
                    if output.redeem_script.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    output.redeem_script = Some(ScriptBuf::from_bytes(value));
                }
                PSBT_OUT_WITNESS_SCRIPT => {
                    require_empty_key(&key)?;
                    if output.witness_script.is_some() {
                        return Err(duplicate_key(&key));
                    }
                    output.witness_script = Some(ScriptBuf::from_bytes(value));
                }
                PSBT_OUT_BIP32_DERIVATION => {
                    require_keyed(&key)?;
                    let pubkey = parse_compressed_pubkey(&key.key)?;
                    let key_source = parse_key_source(&value)?;
                    if output.bip32_derivation.insert(pubkey, key_source).is_some() {
                        return Err(duplicate_key(&key));
                    }
                }
                _ => {
                    if output.unknown.insert(key.clone(), value).is_some() {
                        return Err(duplicate_key(&key));
                    }
                }
            }
        }

        Ok(output)
    }
}

fn check_unsigned_tx(tx: &Transaction) -> Result<(), PsbtError> {
    for txin in &tx.input {
        if !txin.script_sig.is_empty() || !txin.witness.is_empty() {
            return Err(PsbtError::UnsignedTxNotEmpty);
        }
    }
    Ok(())
}

/// Decode the global unsigned transaction value as a plain legacy transaction
/// (version, inputs, outputs, locktime), without segwit marker/flag detection.
///
/// This matches rust-bitcoin's PSBT global decoder and is required for
/// zero-input transactions whose input count `0x00` would otherwise look like a
/// segwit marker.
fn decode_unsigned_tx_value(bytes: &[u8]) -> Result<Transaction, PsbtError> {
    let mut reader = Reader::new(bytes);
    let version = Version::consensus_decode(&mut reader)?;

    let input_count = reader.read_compact_size()?;
    if input_count > MAX_VEC_SIZE as u64 {
        return Err(PsbtError::InvalidValue(format!(
            "unsigned transaction input count {input_count} exceeds limit"
        )));
    }
    // Never preallocate past what the remaining bytes could encode.
    const MIN_TXIN_SIZE: usize = 41;
    if input_count > (reader.remaining() / MIN_TXIN_SIZE) as u64 {
        return Err(PsbtError::Consensus(ConsensusError::UnexpectedEof));
    }
    let mut input = Vec::with_capacity(input_count as usize);
    for _ in 0..input_count {
        input.push(TxIn::consensus_decode(&mut reader)?);
    }

    let output_count = reader.read_compact_size()?;
    if output_count > MAX_VEC_SIZE as u64 {
        return Err(PsbtError::InvalidValue(format!(
            "unsigned transaction output count {output_count} exceeds limit"
        )));
    }
    const MIN_TXOUT_SIZE: usize = 9;
    if output_count > (reader.remaining() / MIN_TXOUT_SIZE) as u64 {
        return Err(PsbtError::Consensus(ConsensusError::UnexpectedEof));
    }
    let mut output = Vec::with_capacity(output_count as usize);
    for _ in 0..output_count {
        output.push(TxOut::consensus_decode(&mut reader)?);
    }

    let lock_time = LockTime::consensus_decode(&mut reader)?;

    if !reader.is_empty() {
        return Err(PsbtError::InvalidValue(
            "trailing data in unsigned transaction".into(),
        ));
    }

    Ok(Transaction {
        version,
        lock_time,
        input,
        output,
    })
}

fn write_pair(out: &mut Vec<u8>, type_value: u8, key: &[u8], value: &[u8]) {
    write_compact_size(out, (key.len() + 1) as u64);
    out.push(type_value);
    out.extend_from_slice(key);
    write_compact_size(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn read_pair(reader: &mut Reader<'_>) -> Result<Option<(RawKey, Vec<u8>)>, PsbtError> {
    let key_len = reader.read_compact_size()?;
    if key_len == 0 {
        return Ok(None);
    }
    if key_len > MAX_VEC_SIZE as u64 + 1 {
        return Err(PsbtError::InvalidKey(format!(
            "key length {key_len} exceeds limit"
        )));
    }
    let key_bytes = reader.read_exact(key_len as usize)?;
    let type_value = *key_bytes
        .first()
        .ok_or_else(|| PsbtError::InvalidKey("empty PSBT key despite non-zero length".into()))?;
    let key = key_bytes[1..].to_vec();

    let value_len = reader.read_compact_size()?;
    if value_len > MAX_VEC_SIZE as u64 {
        return Err(PsbtError::InvalidValue(format!(
            "value length {value_len} exceeds limit"
        )));
    }
    let value = reader.read_exact(value_len as usize)?.to_vec();

    Ok(Some((RawKey { type_value, key }, value)))
}

fn require_empty_key(key: &RawKey) -> Result<(), PsbtError> {
    if key.key.is_empty() {
        Ok(())
    } else {
        Err(PsbtError::InvalidKey(format!(
            "key type {:#04x} must not carry key data",
            key.type_value
        )))
    }
}

fn require_keyed(key: &RawKey) -> Result<(), PsbtError> {
    if key.key.is_empty() {
        Err(PsbtError::InvalidKey(format!(
            "key type {:#04x} requires key data",
            key.type_value
        )))
    } else {
        Ok(())
    }
}

fn duplicate_key(key: &RawKey) -> PsbtError {
    PsbtError::DuplicateKey {
        type_value: key.type_value,
        key: hex::encode(&key.key),
    }
}

fn parse_compressed_pubkey(bytes: &[u8]) -> Result<PublicKey, PsbtError> {
    if bytes.len() != 33 {
        return Err(PsbtError::PublicKey(PublicKeyError::InvalidLength(
            bytes.len(),
        )));
    }
    PublicKey::from_slice(bytes).map_err(PsbtError::from)
}

fn parse_u32(bytes: &[u8]) -> Result<u32, PsbtError> {
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| {
        PsbtError::InvalidValue(format!(
            "expected 4-byte u32 value, got {} bytes",
            bytes.len()
        ))
    })?;
    Ok(u32::from_le_bytes(bytes))
}

fn serialize_key_source(key_source: &KeySource) -> Vec<u8> {
    let (fingerprint, path) = key_source;
    let mut out = Vec::with_capacity(4 + path.len() * 4);
    out.extend_from_slice(fingerprint);
    for child in path {
        out.extend_from_slice(&child.to_le_bytes());
    }
    out
}

fn parse_key_source(bytes: &[u8]) -> Result<KeySource, PsbtError> {
    if bytes.len() < 4 || !(bytes.len() - 4).is_multiple_of(4) {
        return Err(PsbtError::InvalidValue(
            "invalid BIP-32 derivation value length".into(),
        ));
    }
    let mut fingerprint = [0u8; 4];
    fingerprint.copy_from_slice(&bytes[..4]);
    let (chunks, _) = bytes[4..].as_chunks::<4>();
    let mut path = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        path.push(u32::from_le_bytes(*chunk));
    }
    Ok((fingerprint, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amount::{Amount, LockTime, Sequence};
    use crate::consensus::{deserialize, serialize};
    use crate::ecdsa::sign_digest_signature;
    use crate::key::PublicKey;
    use crate::tx::{OutPoint, TxIn, Version};
    use k256::ecdsa::SigningKey;

    fn hex_decode(s: &str) -> Vec<u8> {
        hex::decode(s).expect("test vector hex")
    }

    fn key_one() -> (SigningKey, PublicKey, [u8; 33]) {
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let signing_key = SigningKey::from_slice(&secret).expect("test key");
        let secret_key = k256::SecretKey::from_slice(&secret).expect("test key");
        let public_key = PublicKey::from_secret_key(&secret_key);
        let mut compressed = [0u8; 33];
        compressed.copy_from_slice(&hex_decode(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ));
        (signing_key, public_key, compressed)
    }

    fn sample_unsigned_tx() -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(42),
            input: vec![TxIn {
                previous_output: OutPoint::new(crate::Txid::from_byte_array([9u8; 32]), 1),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0u8; 22]),
            }],
        }
    }

    /// Full synthetic PSBT containing every supported input/output field plus
    /// unknown keys. The expected hex was produced by rust-bitcoin 0.32.102 for
    /// the same value, so byte equality proves canonical compatibility.
    const SYNTHETIC_PSBT_HEX: &str = "70736274ff010052020000000109090909090909090909090909090909090909090909090909090909090909090100000000fdffffff01905f01000000000016000000000000000000000000000000000000000000002a0000000001011fa086010000000000160014111111111111111111111111111111111111111122020279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179848304502210091c5bd51ba175134ee4a6634a93c2f5cc3ae8fc9bac3c98b896055bf0e5cf71c022044f3bb8f35cd8e2704c3630ab1a3a92475502316d25cb8c166d77bdad9f3a6c901010304010000000104025152010502525322060279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179818deadbeef54000080000000800000008000000000000000000107020102010806020203040105047101020302aabb0001000154010102555622020279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817980c0102030400000000010000000372040501cc00";

    fn synthetic_psbt() -> Psbt {
        let (signing_key, public_key, _) = key_one();
        let digest = [0x42u8; 32];
        let sig =
            sign_digest_signature(&signing_key, &digest, EcdsaSighashType::All).expect("sign");

        let mut partial_sigs = BTreeMap::new();
        partial_sigs.insert(public_key, sig);

        let mut bip32 = BTreeMap::new();
        bip32.insert(
            public_key,
            (
                [0xde, 0xad, 0xbe, 0xef],
                vec![0x8000_0054, 0x8000_0000, 0x8000_0000, 0, 0],
            ),
        );

        let mut input_unknown = BTreeMap::new();
        input_unknown.insert(RawKey::new(0x71, vec![1, 2, 3]), vec![0xaa, 0xbb]);

        let mut output_bip32 = BTreeMap::new();
        output_bip32.insert(public_key, ([1, 2, 3, 4], vec![0, 1]));

        let mut output_unknown = BTreeMap::new();
        output_unknown.insert(RawKey::new(0x72, vec![4, 5]), vec![0xcc]);

        let mut final_signature_witness = Witness::new();
        final_signature_witness.push([0x03, 0x04]);
        final_signature_witness.push([0x05]);

        Psbt {
            unsigned_tx: sample_unsigned_tx(),
            inputs: vec![Input {
                non_witness_utxo: None,
                witness_utxo: Some(TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: ScriptBuf::from_bytes(
                        [vec![0x00, 0x14], vec![0x11u8; 20]].concat(),
                    ),
                }),
                partial_sigs,
                sighash_type: Some(PsbtSighashType::from(EcdsaSighashType::All)),
                redeem_script: Some(ScriptBuf::from_bytes(vec![0x51, 0x52])),
                witness_script: Some(ScriptBuf::from_bytes(vec![0x52, 0x53])),
                bip32_derivation: bip32,
                final_script_sig: Some(ScriptBuf::from_bytes(vec![0x01, 0x02])),
                final_script_witness: Some(final_signature_witness),
                unknown: input_unknown,
            }],
            outputs: vec![Output {
                redeem_script: Some(ScriptBuf::from_bytes(vec![0x54])),
                witness_script: Some(ScriptBuf::from_bytes(vec![0x55, 0x56])),
                bip32_derivation: output_bip32,
                unknown: output_unknown,
            }],
        }
    }

    #[test]
    fn trivial_psbt_serializes_like_rust_bitcoin() {
        let psbt = Psbt {
            unsigned_tx: Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![],
                output: vec![],
            },
            inputs: vec![],
            outputs: vec![],
        };
        assert_eq!(
            psbt.serialize_hex(),
            "70736274ff01000a0200000000000000000000"
        );
        let parsed = Psbt::deserialize(&hex_decode("70736274ff01000a0200000000000000000000"))
            .expect("parse trivial psbt");
        assert_eq!(parsed, psbt);
    }

    #[test]
    fn synthetic_psbt_matches_rust_bitcoin_bytes() {
        let psbt = synthetic_psbt();
        let serialized = psbt.serialize();
        assert_eq!(hex::encode(&serialized), SYNTHETIC_PSBT_HEX);

        let parsed = Psbt::deserialize(&hex_decode(SYNTHETIC_PSBT_HEX)).expect("parse");
        assert_eq!(parsed, psbt, "all fields and unknown keys preserved");
        assert_eq!(
            parsed.serialize(),
            serialized,
            "roundtrip is byte-identical"
        );

        // Spot-check the decoded fields.
        let input = &parsed.inputs[0];
        assert_eq!(input.partial_sigs.len(), 1);
        assert!(input.witness_utxo.is_some());
        assert_eq!(input.sighash_type.map(PsbtSighashType::to_u32), Some(0x01));
        assert_eq!(
            input.redeem_script.as_ref().map(ScriptBuf::as_bytes),
            Some(&[0x51u8, 0x52][..])
        );
        assert_eq!(
            input
                .bip32_derivation
                .values()
                .next()
                .map(|(fp, path)| (*fp, path.clone())),
            Some((
                [0xde, 0xad, 0xbe, 0xef],
                vec![0x8000_0054, 0x8000_0000, 0x8000_0000, 0, 0]
            ))
        );
        assert_eq!(input.unknown.len(), 1);
        let output = &parsed.outputs[0];
        assert_eq!(output.unknown.len(), 1);
        assert_eq!(output.bip32_derivation.len(), 1);
    }

    #[test]
    fn synthetic_psbt_signature_and_extract() {
        let psbt = synthetic_psbt();
        let (_, public_key, _) = key_one();
        let input = &psbt.inputs[0];
        let (pk, sig) = input.partial_sigs.iter().next().expect("one partial sig");
        assert_eq!(*pk, public_key);
        assert!(sig.verify(&public_key, &[0x42u8; 32]));

        let extracted = psbt.extract_tx().expect("extract");
        assert_eq!(extracted.input[0].script_sig.as_bytes(), &[0x01, 0x02]);
        assert_eq!(
            extracted.input[0].witness.to_vec(),
            vec![vec![0x03, 0x04], vec![0x05]]
        );
        assert_eq!(extracted.output[0].value, Amount::from_sat(90_000));
    }

    /// Real PSBT vector from rust-bitcoin's test suite (1 input, 2 outputs,
    /// input with witness_utxo, two partial sigs and a witness_script; outputs
    /// carry witness_scripts). Asserts exact byte round-trip.
    const REAL_PSBT_HEX: &str = "70736274ff0100890200000001207ae985d787dfe6143d5c58fad79cc7105e0e799fcf033b7f2ba17e62d7b3200000000000ffffffff02563d03000000000022002019899534b9a011043c0dd57c3ff9a381c3522c5f27c6a42319085b56ca543a1d6adc020000000000220020618b47a07ebecca4e156edb1b9ea7c24bdee0139fc049237965ffdaf56d5ee73000000000001012b801a0600000000002200201148e93e9315e37dbed2121be5239257af35adc03ffdfc5d914b083afa44dab82202025fe7371376d53cf8a2783917c28bf30bd690b0a4d4a207690093ca2b920ee076473044022007e06b362e89912abd4661f47945430739b006a85d1b2a16c01dc1a4bd07acab022061576d7aa834988b7ab94ef21d8eebd996ea59ea20529a19b15f0c9cebe3d8ac01220202b3fe93530020a8294f0e527e33fbdff184f047eb6b5a1558a352f62c29972f8a473044022002787f926d6817504431ee281183b8119b6845bfaa6befae45e13b6d430c9d2f02202859f149a6cd26ae2f03a107e7f33c7d91730dade305fe077bae677b5d44952a01010547522102b3fe93530020a8294f0e527e33fbdff184f047eb6b5a1558a352f62c29972f8a21025fe7371376d53cf8a2783917c28bf30bd690b0a4d4a207690093ca2b920ee07652ae0001014752210283ef76537f2d58ae3aa3a4bd8ae41c3f230ccadffb1a0bd3ca504d871cff05e7210353d79cc0cb1396f4ce278d005f16d948e02a6aec9ed1109f13747ecb1507b37b52ae00010147522102b3937241777b6665e0d694e52f9c1b188433641df852da6fc42187b5d8a368a321034cdd474f01cc5aa7ff834ad8bcc882a87e854affc775486bc2a9f62e8f49bd7852ae00";

    #[test]
    fn real_psbt_vector_roundtrips_byte_identically() {
        let raw = hex_decode(REAL_PSBT_HEX);
        let psbt = Psbt::deserialize(&raw).expect("vector parses");
        assert_eq!(psbt.unsigned_tx.input.len(), 1);
        assert_eq!(psbt.unsigned_tx.output.len(), 2);
        assert_eq!(psbt.inputs.len(), 1);
        assert_eq!(psbt.outputs.len(), 2);

        let input = &psbt.inputs[0];
        assert!(input.witness_utxo.is_some());
        assert_eq!(input.partial_sigs.len(), 2);
        assert!(input.witness_script.is_some());

        for (pk, sig) in &input.partial_sigs {
            assert_eq!(pk.to_bytes().len(), 33);
            let bytes = sig.to_vec();
            assert_eq!(*bytes.last().expect("sighash byte"), 0x01);
            let reparsed = Signature::from_slice(&bytes).expect("signature reparses");
            assert_eq!(&reparsed, sig);
        }

        assert!(psbt.outputs[0].witness_script.is_some());
        assert!(psbt.outputs[1].witness_script.is_some());

        assert_eq!(
            psbt.serialize(),
            raw,
            "canonical ordering matches rust-bitcoin"
        );
    }

    #[test]
    fn from_unsigned_tx_populates_maps_and_rejects_signed_tx() {
        let tx = sample_unsigned_tx();
        let psbt = Psbt::from_unsigned_tx(tx.clone()).expect("unsigned tx");
        assert_eq!(psbt.unsigned_tx, tx);
        assert_eq!(psbt.inputs.len(), 1);
        assert_eq!(psbt.outputs.len(), 1);
        assert_eq!(psbt.inputs[0], Input::default());
        assert_eq!(psbt.outputs[0], Output::default());

        let mut with_sig = tx.clone();
        with_sig.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        assert_eq!(
            Psbt::from_unsigned_tx(with_sig).err(),
            Some(PsbtError::UnsignedTxNotEmpty)
        );

        let mut with_witness = tx;
        with_witness.input[0].witness.push([0x01]);
        assert_eq!(
            Psbt::from_unsigned_tx(with_witness).err(),
            Some(PsbtError::UnsignedTxNotEmpty)
        );
    }

    #[test]
    fn psbt_huge_declared_unsigned_tx_counts_error_without_allocating() {
        // Global map with PSBT_GLOBAL_UNSIGNED_TX whose value declares 4_000_000
        // inputs but carries no input bytes.
        let mut raw = MAGIC.to_vec();
        let mut tx_value = Vec::new();
        tx_value.extend_from_slice(&2i32.to_le_bytes());
        tx_value.extend_from_slice(&[0xfe, 0x00, 0x09, 0x3d, 0x00]);
        write_pair(&mut raw, 0x00, &[], &tx_value);
        raw.push(0x00); // end global map
        assert!(matches!(
            Psbt::deserialize(&raw),
            Err(PsbtError::Consensus(ConsensusError::UnexpectedEof))
        ));

        // Same for a huge output count with zero inputs.
        let mut raw = MAGIC.to_vec();
        let mut tx_value = Vec::new();
        tx_value.extend_from_slice(&2i32.to_le_bytes());
        tx_value.push(0x00);
        tx_value.extend_from_slice(&[0xfe, 0x00, 0x09, 0x3d, 0x00]);
        write_pair(&mut raw, 0x00, &[], &tx_value);
        raw.push(0x00);
        assert!(matches!(
            Psbt::deserialize(&raw),
            Err(PsbtError::Consensus(ConsensusError::UnexpectedEof))
        ));
    }

    #[test]
    fn malformed_psbts_are_rejected() {
        assert_eq!(
            Psbt::deserialize(b"not a psbt").err(),
            Some(PsbtError::InvalidMagic)
        );
        assert_eq!(
            Psbt::deserialize(b"psbt\xfe").err(),
            Some(PsbtError::InvalidMagic)
        );
        let raw = hex_decode(REAL_PSBT_HEX);
        assert!(Psbt::deserialize(&raw[..raw.len() - 1]).is_err());
        let mut with_tail = raw;
        with_tail.push(0x00);
        assert!(matches!(
            Psbt::deserialize(&with_tail),
            Err(PsbtError::InvalidValue(_))
        ));

        // Missing unsigned tx global key.
        let mut no_tx = MAGIC.to_vec();
        no_tx.push(0x00);
        assert_eq!(
            Psbt::deserialize(&no_tx).err(),
            Some(PsbtError::MissingUnsignedTx)
        );

        // Duplicate witness_utxo key in the input map.
        let tx = sample_unsigned_tx();
        let txout = TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::new(),
        };
        let mut dup = MAGIC.to_vec();
        write_pair(&mut dup, 0x00, &[], &tx.serialize_legacy());
        dup.push(0x00);
        let encoded_out = serialize(&txout);
        write_pair(&mut dup, 0x01, &[], &encoded_out);
        write_pair(&mut dup, 0x01, &[], &encoded_out);
        dup.push(0x00);
        dup.push(0x00);
        assert_eq!(
            Psbt::deserialize(&dup).err(),
            Some(PsbtError::DuplicateKey {
                type_value: 0x01,
                key: String::new()
            })
        );

        // Keyed field without key data.
        let mut bad_key = MAGIC.to_vec();
        write_pair(&mut bad_key, 0x00, &[], &tx.serialize_legacy());
        bad_key.push(0x00);
        write_pair(&mut bad_key, 0x02, &[], &[0x30, 0x00, 0x01]);
        bad_key.push(0x00);
        bad_key.push(0x00);
        assert!(matches!(
            Psbt::deserialize(&bad_key),
            Err(PsbtError::InvalidKey(_))
        ));
    }

    #[test]
    fn psbt_global_version_and_duplicate_unknown_keys() {
        let tx = sample_unsigned_tx();
        let tx_bytes = tx.serialize_legacy();

        // PSBT_GLOBAL_VERSION = 0 is accepted for v0 PSBTs.
        let mut v0 = MAGIC.to_vec();
        write_pair(&mut v0, 0x00, &[], &tx_bytes);
        write_pair(&mut v0, 0xfb, &[], &0u32.to_le_bytes());
        v0.push(0x00);
        v0.push(0x00);
        v0.push(0x00);
        let parsed = Psbt::deserialize(&v0).expect("version 0 accepted");
        assert_eq!(parsed.unsigned_tx, tx);

        // Non-zero version is unsupported (only v0 is implemented).
        let mut v1 = MAGIC.to_vec();
        write_pair(&mut v1, 0x00, &[], &tx_bytes);
        write_pair(&mut v1, 0xfb, &[], &1u32.to_le_bytes());
        v1.push(0x00);
        v1.push(0x00);
        v1.push(0x00);
        assert_eq!(
            Psbt::deserialize(&v1).err(),
            Some(PsbtError::UnsupportedVersion(1))
        );

        // Version key must have empty key data and a 4-byte value.
        let mut bad_version_key = MAGIC.to_vec();
        write_pair(&mut bad_version_key, 0x00, &[], &tx_bytes);
        write_pair(&mut bad_version_key, 0xfb, &[0x01], &0u32.to_le_bytes());
        bad_version_key.push(0x00);
        bad_version_key.push(0x00);
        bad_version_key.push(0x00);
        assert!(matches!(
            Psbt::deserialize(&bad_version_key),
            Err(PsbtError::InvalidKey(_))
        ));

        let mut bad_version_value = MAGIC.to_vec();
        write_pair(&mut bad_version_value, 0x00, &[], &tx_bytes);
        write_pair(&mut bad_version_value, 0xfb, &[], &[0u8; 3]);
        bad_version_value.push(0x00);
        bad_version_value.push(0x00);
        bad_version_value.push(0x00);
        assert!(matches!(
            Psbt::deserialize(&bad_version_value),
            Err(PsbtError::InvalidValue(_))
        ));

        // Duplicate unknown global key (same type + key data) is rejected.
        let mut dup_unknown = MAGIC.to_vec();
        write_pair(&mut dup_unknown, 0x00, &[], &tx_bytes);
        write_pair(&mut dup_unknown, 0xfc, &[0xaa], &[0x01]);
        write_pair(&mut dup_unknown, 0xfc, &[0xaa], &[0x02]);
        dup_unknown.push(0x00);
        dup_unknown.push(0x00);
        dup_unknown.push(0x00);
        assert_eq!(
            Psbt::deserialize(&dup_unknown).err(),
            Some(PsbtError::DuplicateKey {
                type_value: 0xfc,
                key: "aa".to_string(),
            })
        );

        // Duplicate PSBT_GLOBAL_VERSION is rejected as a duplicate key.
        let mut dup_version = MAGIC.to_vec();
        write_pair(&mut dup_version, 0x00, &[], &tx_bytes);
        write_pair(&mut dup_version, 0xfb, &[], &0u32.to_le_bytes());
        write_pair(&mut dup_version, 0xfb, &[], &0u32.to_le_bytes());
        dup_version.push(0x00);
        dup_version.push(0x00);
        dup_version.push(0x00);
        assert_eq!(
            Psbt::deserialize(&dup_version).err(),
            Some(PsbtError::DuplicateKey {
                type_value: 0xfb,
                key: String::new(),
            })
        );

        // Distinct unknown global keys with the same type remain allowed.
        let mut two_unknown = MAGIC.to_vec();
        write_pair(&mut two_unknown, 0x00, &[], &tx_bytes);
        write_pair(&mut two_unknown, 0xfc, &[0xaa], &[0x01]);
        write_pair(&mut two_unknown, 0xfc, &[0xbb], &[0x02]);
        two_unknown.push(0x00);
        two_unknown.push(0x00);
        two_unknown.push(0x00);
        assert!(Psbt::deserialize(&two_unknown).is_ok());
    }

    #[test]
    fn non_witness_utxo_roundtrip() {
        let prev_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(123_456),
                script_pubkey: ScriptBuf::p2wpkh_script(&[0x44; 20]),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(sample_unsigned_tx()).expect("psbt");
        psbt.inputs[0].non_witness_utxo = Some(prev_tx.clone());
        psbt.inputs[0].sighash_type = Some(PsbtSighashType::from_u32(0x1234_5678));

        let parsed = Psbt::deserialize(&psbt.serialize()).expect("parse");
        assert_eq!(parsed, psbt);
        assert_eq!(parsed.inputs[0].non_witness_utxo.as_ref(), Some(&prev_tx));
        assert_eq!(
            parsed.inputs[0].sighash_type.map(PsbtSighashType::to_u32),
            Some(0x1234_5678)
        );
    }

    #[test]
    fn extracted_tx_parses_as_consensus_transaction() {
        let psbt = synthetic_psbt();
        let tx = psbt.extract_tx().expect("extract");
        let raw = serialize(&tx);
        let decoded: Transaction = deserialize(&raw).expect("valid tx");
        assert_eq!(decoded, tx);
        assert!(!decoded.input[0].witness.is_empty());
    }
}
