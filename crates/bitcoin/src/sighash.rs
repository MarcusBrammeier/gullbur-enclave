//! Bitcoin signature hashes: legacy (pre-segwit) and BIP-143 segwit v0.
//!
//! The API mirrors rust-bitcoin 0.32's `sighash` module closely enough that
//! the plugin port is mechanical:
//!
//! ```ignore
//! let mut cache = SighashCache::new(&psbt.unsigned_tx);
//! let hash = cache.p2wpkh_signature_hash(i, &utxo.script_pubkey, utxo.value, EcdsaSighashType::All)?;
//! let digest: [u8; 32] = *hash.as_ref();
//! ```
//!
//! [`SighashCache::segwit_signature_hash`] takes the raw BIP-143 `scriptCode`
//! (without its compact-size length prefix; serialization adds the prefix, so
//! the classic P2WPKH scriptCode is the 25-byte
//! `76a914{20-byte-pubkey-hash}88ac` and is written as `19` followed by those
//! 25 bytes).

use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

use crate::amount::{Amount, Sequence};
use crate::consensus::{Encodable, serialize};
use crate::hash::sha256d;
use crate::script::ScriptBuf;
use crate::tx::{Transaction, TxIn, TxOut, Witness};

/// The legacy SIGHASH_SINGLE bug value: `uint256` one (little-endian).
pub const UINT256_ONE: [u8; 32] = [
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Error computing or parsing a signature hash.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SighashError {
    /// The requested input index does not exist in the transaction.
    #[error("input index {0} out of bounds")]
    InputIndexOutOfBounds(usize),
    /// A P2WPKH sighash was requested for a non-P2WPKH script.
    #[error("script is not a P2WPKH scriptPubKey")]
    NotP2wpkhScript,
    /// A non-standard ECDSA sighash type was encountered.
    #[error("non-standard sighash type: {0:#x}")]
    NonStandardSighashType(u32),
}

/// Error returned when parsing a sighash type from a string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unrecognized SIGHASH string '{0}'")]
pub struct SighashTypeParseError(pub String);

/// Hashtype of an ECDSA input signature, encoded in the last byte of the
/// signature.
///
/// Values match rust-bitcoin's `EcdsaSighashType` (and Bitcoin Core).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum EcdsaSighashType {
    /// 0x1: Sign all outputs.
    All = 0x01,
    /// 0x2: Sign no outputs --- anyone can choose the destination.
    None = 0x02,
    /// 0x3: Sign the output whose index matches this input's index. If none
    /// exists, sign the hash `0000...0001`.
    Single = 0x03,
    /// 0x81: Sign all outputs but only this input.
    AllPlusAnyoneCanPay = 0x81,
    /// 0x82: Sign no outputs and only this input.
    NonePlusAnyoneCanPay = 0x82,
    /// 0x83: Sign one output and only this input.
    SinglePlusAnyoneCanPay = 0x83,
}

impl EcdsaSighashType {
    /// Split the sighash flag into the base sighash type and the
    /// `SIGHASH_ANYONECANPAY` boolean.
    pub(crate) fn split_anyonecanpay_flag(self) -> (EcdsaSighashType, bool) {
        use EcdsaSighashType::*;

        match self {
            All => (All, false),
            None => (None, false),
            Single => (Single, false),
            AllPlusAnyoneCanPay => (All, true),
            NonePlusAnyoneCanPay => (None, true),
            SinglePlusAnyoneCanPay => (Single, true),
        }
    }

    /// True for `SIGHASH_SINGLE` with or without `ANYONECANPAY`.
    pub fn is_single(&self) -> bool {
        matches!(self, Self::Single | Self::SinglePlusAnyoneCanPay)
    }

    /// Convert a raw `u32` the way consensus does.
    ///
    /// Non-standard values are mapped to `All` (or `AllPlusAnyoneCanPay` when
    /// the `0x80` bit is set), mirroring rust-bitcoin's
    /// `EcdsaSighashType::from_consensus`.
    pub fn from_consensus(n: u32) -> EcdsaSighashType {
        use EcdsaSighashType::*;

        let mask = 0x1f | 0x80;
        match n & mask {
            0x01 => All,
            0x02 => None,
            0x03 => Single,
            0x81 => AllPlusAnyoneCanPay,
            0x82 => NonePlusAnyoneCanPay,
            0x83 => SinglePlusAnyoneCanPay,
            x if x & 0x80 == 0x80 => AllPlusAnyoneCanPay,
            _ => All,
        }
    }

    /// Parse a standard sighash value (one of the six defined variants).
    pub fn from_standard(n: u32) -> Result<EcdsaSighashType, SighashError> {
        use EcdsaSighashType::*;

        match n {
            0x01 => Ok(All),
            0x02 => Ok(None),
            0x03 => Ok(Single),
            0x81 => Ok(AllPlusAnyoneCanPay),
            0x82 => Ok(NonePlusAnyoneCanPay),
            0x83 => Ok(SinglePlusAnyoneCanPay),
            non_standard => Err(SighashError::NonStandardSighashType(non_standard)),
        }
    }

    /// Convert to the `u32` sighash flag.
    pub fn to_u32(self) -> u32 {
        self as u32
    }
}

impl fmt::Display for EcdsaSighashType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use EcdsaSighashType::*;

        let s = match self {
            All => "SIGHASH_ALL",
            None => "SIGHASH_NONE",
            Single => "SIGHASH_SINGLE",
            AllPlusAnyoneCanPay => "SIGHASH_ALL|SIGHASH_ANYONECANPAY",
            NonePlusAnyoneCanPay => "SIGHASH_NONE|SIGHASH_ANYONECANPAY",
            SinglePlusAnyoneCanPay => "SIGHASH_SINGLE|SIGHASH_ANYONECANPAY",
        };
        f.write_str(s)
    }
}

impl FromStr for EcdsaSighashType {
    type Err = SighashTypeParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use EcdsaSighashType::*;

        match s {
            "SIGHASH_ALL" => Ok(All),
            "SIGHASH_NONE" => Ok(None),
            "SIGHASH_SINGLE" => Ok(Single),
            "SIGHASH_ALL|SIGHASH_ANYONECANPAY" => Ok(AllPlusAnyoneCanPay),
            "SIGHASH_NONE|SIGHASH_ANYONECANPAY" => Ok(NonePlusAnyoneCanPay),
            "SIGHASH_SINGLE|SIGHASH_ANYONECANPAY" => Ok(SinglePlusAnyoneCanPay),
            _ => Err(SighashTypeParseError(s.to_owned())),
        }
    }
}

macro_rules! sighash_newtype {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Construct from internal (wire/hash output) byte order.
            pub const fn from_byte_array(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// Return the internal byte order bytes.
            pub const fn to_byte_array(self) -> [u8; 32] {
                self.0
            }

            /// Borrow the internal byte order bytes.
            pub const fn as_byte_array(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl AsRef<[u8; 32]> for $name {
            fn as_ref(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl Deref for $name {
            type Target = [u8; 32];

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl From<[u8; 32]> for $name {
            fn from(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }
    };
}

sighash_newtype!(
    LegacySighash,
    "Hash of a transaction according to the legacy signature algorithm."
);
sighash_newtype!(
    SegwitV0Sighash,
    "Hash of a transaction according to the segwit version 0 signature algorithm."
);

/// Values cached for segwit v0 signature hashes (`hashPrevouts`,
/// `hashSequence`, `hashOutputs`).
#[derive(Debug, Clone, Copy)]
struct SegwitCache {
    prevouts: [u8; 32],
    sequences: [u8; 32],
    outputs: [u8; 32],
}

/// Efficiently computes signature hashes for legacy and segwit v0 inputs.
#[derive(Debug)]
pub struct SighashCache<'a> {
    tx: &'a Transaction,
    segwit_cache: Option<SegwitCache>,
}

impl<'a> SighashCache<'a> {
    /// Create a cache over `tx`.
    pub fn new(tx: &'a Transaction) -> Self {
        Self {
            tx,
            segwit_cache: None,
        }
    }

    /// Borrow the cached transaction.
    pub fn tx(&self) -> &'a Transaction {
        self.tx
    }

    fn validate_input(&self, input_index: usize) -> Result<(), SighashError> {
        if input_index < self.tx.input.len() {
            Ok(())
        } else {
            Err(SighashError::InputIndexOutOfBounds(input_index))
        }
    }

    fn segwit_cache(&mut self) -> &SegwitCache {
        let tx = self.tx;
        self.segwit_cache.get_or_insert_with(|| {
            let mut prevouts = Vec::new();
            let mut sequences = Vec::new();
            let mut outputs = Vec::new();
            for txin in &tx.input {
                txin.previous_output.consensus_encode(&mut prevouts);
                txin.sequence.consensus_encode(&mut sequences);
            }
            for txout in &tx.output {
                txout.consensus_encode(&mut outputs);
            }
            SegwitCache {
                prevouts: sha256d(&prevouts),
                sequences: sha256d(&sequences),
                outputs: sha256d(&outputs),
            }
        })
    }

    /// Compute the legacy (pre-segwit) signature hash for input
    /// `input_index`.
    ///
    /// `script_code` is the script being spent (for P2PKH the scriptPubKey, or
    /// the redeemScript for P2SH). `sighash_type` accepts an arbitrary `u32`
    /// because consensus hashes all four bytes even though only the low byte is
    /// appended to the signature. Handles the SIGHASH_SINGLE bug by returning
    /// `uint256` one when there is no output at `input_index`.
    pub fn legacy_signature_hash(
        &self,
        input_index: usize,
        script_code: &ScriptBuf,
        sighash_type: u32,
    ) -> Result<LegacySighash, SighashError> {
        let input = self
            .tx
            .input
            .get(input_index)
            .ok_or(SighashError::InputIndexOutOfBounds(input_index))?;

        let (base, anyone_can_pay) =
            EcdsaSighashType::from_consensus(sighash_type).split_anyonecanpay_flag();

        if base == EcdsaSighashType::Single && input_index >= self.tx.output.len() {
            return Ok(LegacySighash::from_byte_array(UINT256_ONE));
        }

        let inputs = if anyone_can_pay {
            vec![TxIn {
                previous_output: input.previous_output,
                script_sig: script_code.clone(),
                sequence: input.sequence,
                witness: Witness::new(),
            }]
        } else {
            self.tx
                .input
                .iter()
                .enumerate()
                .map(|(n, txin)| TxIn {
                    previous_output: txin.previous_output,
                    script_sig: if n == input_index {
                        script_code.clone()
                    } else {
                        ScriptBuf::new()
                    },
                    sequence: if n != input_index
                        && matches!(base, EcdsaSighashType::Single | EcdsaSighashType::None)
                    {
                        Sequence::ZERO
                    } else {
                        txin.sequence
                    },
                    witness: Witness::new(),
                })
                .collect()
        };

        let outputs = match base {
            EcdsaSighashType::All => self.tx.output.clone(),
            EcdsaSighashType::Single => self
                .tx
                .output
                .iter()
                .take(input_index + 1)
                .enumerate()
                .map(|(n, txout)| {
                    if n == input_index {
                        txout.clone()
                    } else {
                        TxOut::NULL
                    }
                })
                .collect(),
            _ => Vec::new(),
        };

        let tx = Transaction {
            version: self.tx.version,
            lock_time: self.tx.lock_time,
            input: inputs,
            output: outputs,
        };

        let mut data = tx.serialize_legacy();
        data.extend_from_slice(&sighash_type.to_le_bytes());
        Ok(LegacySighash::from_byte_array(sha256d(&data)))
    }

    /// Compute the BIP-143 segwit v0 signature hash for input `input_index`.
    ///
    /// `script_code` is the raw scriptCode *without* its compact-size length
    /// prefix; the preimage serializes it with the prefix. For P2WPKH use
    /// [`SighashCache::p2wpkh_signature_hash`] with the P2WPKH `script_pubkey`.
    pub fn segwit_signature_hash(
        &mut self,
        input_index: usize,
        script_code: &ScriptBuf,
        value: Amount,
        sighash_type: EcdsaSighashType,
    ) -> Result<SegwitV0Sighash, SighashError> {
        self.validate_input(input_index)?;

        let tx = self.tx;
        let cache = *self.segwit_cache();
        let (base, anyone_can_pay) = sighash_type.split_anyonecanpay_flag();
        let zero = [0u8; 32];

        let mut preimage = Vec::new();
        tx.version.consensus_encode(&mut preimage);

        if anyone_can_pay {
            preimage.extend_from_slice(&zero);
        } else {
            preimage.extend_from_slice(&cache.prevouts);
        }

        if !anyone_can_pay && !matches!(base, EcdsaSighashType::Single | EcdsaSighashType::None) {
            preimage.extend_from_slice(&cache.sequences);
        } else {
            preimage.extend_from_slice(&zero);
        }

        let txin = &tx.input[input_index];
        txin.previous_output.consensus_encode(&mut preimage);
        script_code.consensus_encode(&mut preimage);
        value.consensus_encode(&mut preimage);
        txin.sequence.consensus_encode(&mut preimage);

        if !matches!(base, EcdsaSighashType::Single | EcdsaSighashType::None) {
            preimage.extend_from_slice(&cache.outputs);
        } else if base == EcdsaSighashType::Single && input_index < tx.output.len() {
            let hash = sha256d(&serialize(&tx.output[input_index]));
            preimage.extend_from_slice(&hash);
        } else {
            preimage.extend_from_slice(&zero);
        }

        tx.lock_time.consensus_encode(&mut preimage);
        preimage.extend_from_slice(&sighash_type.to_u32().to_le_bytes());

        Ok(SegwitV0Sighash::from_byte_array(sha256d(&preimage)))
    }

    /// Compute the BIP-143 sighash to spend a P2WPKH output.
    ///
    /// `script_pubkey` is the P2WPKH `scriptPubKey` (`OP_0 <20-byte hash>`) or
    /// the P2WPKH `redeemScript` for P2SH-wrapped segwit.
    pub fn p2wpkh_signature_hash(
        &mut self,
        input_index: usize,
        script_pubkey: &ScriptBuf,
        value: Amount,
        sighash_type: EcdsaSighashType,
    ) -> Result<SegwitV0Sighash, SighashError> {
        let script_code = p2wpkh_script_code(script_pubkey).ok_or(SighashError::NotP2wpkhScript)?;
        self.segwit_signature_hash(input_index, &script_code, value, sighash_type)
    }
}

/// Build the BIP-143 scriptCode for a P2WPKH scriptPubKey (or redeemScript):
/// `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG`.
fn p2wpkh_script_code(script_pubkey: &ScriptBuf) -> Option<ScriptBuf> {
    if !script_pubkey.is_p2wpkh() {
        return None;
    }
    let bytes = script_pubkey.as_bytes();
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&bytes[2..22]);
    Some(ScriptBuf::p2pkh_script(&hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::deserialize;
    use crate::script::ScriptBuf;

    fn hex_decode(s: &str) -> Vec<u8> {
        hex::decode(s).expect("test vector hex")
    }

    fn tx_from_hex(s: &str) -> Transaction {
        deserialize::<Transaction>(&hex_decode(s)).expect("test vector tx")
    }

    #[test]
    fn sighash_type_conversions() {
        assert_eq!(EcdsaSighashType::All.to_u32(), 0x01);
        assert_eq!(EcdsaSighashType::None.to_u32(), 0x02);
        assert_eq!(EcdsaSighashType::Single.to_u32(), 0x03);
        assert_eq!(EcdsaSighashType::AllPlusAnyoneCanPay.to_u32(), 0x81);
        assert_eq!(EcdsaSighashType::NonePlusAnyoneCanPay.to_u32(), 0x82);
        assert_eq!(EcdsaSighashType::SinglePlusAnyoneCanPay.to_u32(), 0x83);

        for ty in [
            EcdsaSighashType::All,
            EcdsaSighashType::None,
            EcdsaSighashType::Single,
            EcdsaSighashType::AllPlusAnyoneCanPay,
            EcdsaSighashType::NonePlusAnyoneCanPay,
            EcdsaSighashType::SinglePlusAnyoneCanPay,
        ] {
            assert_eq!(
                EcdsaSighashType::from_standard(ty.to_u32()).expect("standard"),
                ty
            );
            assert_eq!(EcdsaSighashType::from_consensus(ty.to_u32()), ty);
        }

        // Consensus masking mirrors rust-bitcoin.
        assert_eq!(
            EcdsaSighashType::from_consensus(0x00),
            EcdsaSighashType::All
        );
        assert_eq!(
            EcdsaSighashType::from_consensus(0x04),
            EcdsaSighashType::All
        );
        assert_eq!(
            EcdsaSighashType::from_consensus(0x84),
            EcdsaSighashType::AllPlusAnyoneCanPay
        );
        assert_eq!(
            EcdsaSighashType::from_consensus(0x83),
            EcdsaSighashType::SinglePlusAnyoneCanPay
        );
        assert!(EcdsaSighashType::Single.is_single());
        assert!(EcdsaSighashType::SinglePlusAnyoneCanPay.is_single());
        assert!(!EcdsaSighashType::All.is_single());
        assert_eq!(
            EcdsaSighashType::from_standard(0x04),
            Err(SighashError::NonStandardSighashType(0x04))
        );
        assert_eq!(
            "SIGHASH_ALL|SIGHASH_ANYONECANPAY"
                .parse::<EcdsaSighashType>()
                .expect("parse"),
            EcdsaSighashType::AllPlusAnyoneCanPay
        );
        assert_eq!(
            EcdsaSighashType::SinglePlusAnyoneCanPay.to_string(),
            "SIGHASH_SINGLE|SIGHASH_ANYONECANPAY"
        );
    }

    // BIP-143 "Native P2WPKH" vector (unsigned form of the example tx).
    const BIP143_P2WPKH_TX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

    #[test]
    fn bip143_native_p2wpkh_vector() {
        let tx = tx_from_hex(BIP143_P2WPKH_TX);
        let spk = ScriptBuf::from_bytes(hex_decode("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1"));
        let value = Amount::from_sat(600_000_000);

        let mut cache = SighashCache::new(&tx);
        let hash = cache
            .p2wpkh_signature_hash(1, &spk, value, EcdsaSighashType::All)
            .expect("p2wpkh sighash");
        assert_eq!(
            hex::encode(hash.to_byte_array()),
            "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
        );
        // `*hash.as_ref()` must infer the 32-byte array, like rust-bitcoin.
        let digest: [u8; 32] = *hash.as_ref();
        assert_eq!(digest, hash.to_byte_array());
        assert_eq!(hash.as_byte_array(), &hash.to_byte_array());

        // BIP-143 intermediate hashes match the spec.
        let cached = cache.segwit_cache.as_ref().expect("segwit cache populated");
        assert_eq!(
            hex::encode(cached.prevouts),
            "96b827c8483d4e9b96712b6713a7b68d6e8003a781feba36c31143470b4efd37"
        );
        assert_eq!(
            hex::encode(cached.sequences),
            "52b0a642eea2fb7ae638c36f6252b6750293dbe574a806984b8e4d8548339a3b"
        );
        assert_eq!(
            hex::encode(cached.outputs),
            "863ef3e1a92afbfdb97f31ad0fc7683ee943e9abcf2501590ff8f6551f47e5e5"
        );

        // The explicit raw scriptCode (25-byte P2PKH form) gives the same hash.
        let script_code = ScriptBuf::p2pkh_script(&[
            0x1d, 0x0f, 0x17, 0x2a, 0x0e, 0xcb, 0x48, 0xae, 0xe1, 0xbe, 0x1f, 0x26, 0x87, 0xd2,
            0x96, 0x3a, 0xe3, 0x3f, 0x71, 0xa1,
        ]);
        let mut cache = SighashCache::new(&tx);
        let raw_hash = cache
            .segwit_signature_hash(1, &script_code, value, EcdsaSighashType::All)
            .expect("segwit sighash");
        assert_eq!(raw_hash, hash);
    }

    #[test]
    fn bip143_p2wpkh_nested_in_p2sh_vector() {
        let tx = tx_from_hex(
            "0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a54770100000000feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000",
        );
        let redeem_script =
            ScriptBuf::from_bytes(hex_decode("001479091972186c449eb1ded22b78e40d009bdf0089"));
        let value = Amount::from_sat(1_000_000_000);

        let mut cache = SighashCache::new(&tx);
        let hash = cache
            .p2wpkh_signature_hash(0, &redeem_script, value, EcdsaSighashType::All)
            .expect("sighash");
        assert_eq!(
            hex::encode(hash.to_byte_array()),
            "64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6"
        );
    }

    fn bip143_p2wsh_data() -> (Transaction, ScriptBuf, Amount) {
        let tx = tx_from_hex(
            "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
        );
        let witness_script = ScriptBuf::from_bytes(hex_decode(
            "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae",
        ));
        let value = Amount::from_sat(987_654_321);
        (tx, witness_script, value)
    }

    #[test]
    fn bip143_p2wsh_nested_in_p2sh_all_sighash_types() {
        use EcdsaSighashType::*;

        let (tx, witness_script, value) = bip143_p2wsh_data();
        let vectors = [
            (
                All,
                "185c0be5263dce5b4bb50a047973c1b6272bfbd0103a89444597dc40b248ee7c",
            ),
            (
                None,
                "e9733bc60ea13c95c6527066bb975a2ff29a925e80aa14c213f686cbae5d2f36",
            ),
            (
                Single,
                "1e1f1c303dc025bd664acb72e583e933fae4cff9148bf78c157d1e8f78530aea",
            ),
            (
                AllPlusAnyoneCanPay,
                "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e",
            ),
            (
                NonePlusAnyoneCanPay,
                "781ba15f3779d5542ce8ecb5c18716733a5ee42a6f51488ec96154934e2c890a",
            ),
            (
                SinglePlusAnyoneCanPay,
                "511e8e52ed574121fc1b654970395502128263f62662e076dc6baf05c2e6a99b",
            ),
        ];

        for (sighash_type, expected) in vectors {
            let mut cache = SighashCache::new(&tx);
            let hash = cache
                .segwit_signature_hash(0, &witness_script, value, sighash_type)
                .expect("segwit sighash");
            assert_eq!(
                hex::encode(hash.to_byte_array()),
                expected,
                "sighash type {sighash_type}"
            );
        }
    }

    /// Run one entry from Bitcoin Core's published legacy sighash vectors
    /// (`src/test/data/sighash.json`). The expected value is displayed in
    /// reversed (explorer) byte order.
    fn check_legacy_sighash_vector(
        tx_hex: &str,
        script_hex: &str,
        input_index: usize,
        hash_type: i64,
        expected_display_hex: &str,
    ) {
        let tx = tx_from_hex(tx_hex);
        let script = ScriptBuf::from_bytes(hex_decode(script_hex));
        let cache = SighashCache::new(&tx);
        let got = cache
            .legacy_signature_hash(input_index, &script, hash_type as u32)
            .expect("legacy sighash");
        let mut expected = hex_decode(expected_display_hex);
        expected.reverse();
        assert_eq!(got.to_byte_array().as_slice(), expected.as_slice());
    }

    #[test]
    fn legacy_sighash_bitcoin_core_vectors() {
        // SIGHASH_ALL over a 2-input transaction, signing input 1 with an empty script.
        check_legacy_sighash_vector(
            "cf7bdc250249e22cbe23baf6b648328d31773ea0e771b3b76a48b4748d7fbd390e88a004d30000000003ac536a4ab8cce0e097136c90b2037f231b7fde2063017facd40ed4e5896da7ad00e9c71dd70ae600000000096a0063516352525365ffffffff01b71e3e00000000000300536a00000000",
            "",
            1,
            546_970_113,
            "6a815ba155270af102322c882f26d22da11c5330a751f520807936b320b9af5d",
        );
        // SIGHASH_NONE (0x42 masks to NONE).
        check_legacy_sighash_vector(
            "2f7353dd02e395b0a4d16da0f7472db618857cd3de5b9e2789232952a9b154d249102245fd030000000151617fd88f103280b85b0a198198e438e7cab1a4c92ba58409709997cc7a65a619eb9eec3c0200000003636aabffffffff0397481c0200000000045300636a0dc97803000000000009d389030000000003ac6a53134007bb",
            "0000536552526a",
            0,
            -1_912_746_174,
            "30c4cd4bd6b291f7e9489cc4b4440a083f93a7664ea1f93e77a9597dab8ded9c",
        );
        // SIGHASH_SINGLE.
        check_legacy_sighash_vector(
            "6f62138301436f33a00b84a26a0457ccbfc0f82403288b9cbae39986b34357cb2ff9b889b302000000045253655335a7ff6701bac9960400000000086552ab656352635200000000",
            "6aac51",
            0,
            1_444_414_211,
            "502a2435fd02898d2ff3ab08a3c19078414b32ec9b73d64a944834efc9dae10c",
        );
        // SIGHASH_SINGLE|ANYONECANPAY on input 1 of a 4-input tx.
        check_legacy_sighash_vector(
            "ed3bb93802ddbd08cb030ef60a2247f715a0226de390c9c1a81d52e83f8674879065b5f87d0300000003ab6552ffffffff04d2c5e60a21fb6da8de20bf206db43b720e2a24ce26779bca25584c3f765d1e0200000008ab656a6aacab00ab6e946ded025a811d04000000000951abac6352ac00ab5143cfa3030000000005635200636a00000000",
            "5352ac650065535300",
            1,
            -668_727_133,
            "e9995065e1fddef72a796eef5274de62012249660dc9d233a4f24e02a2979c87",
        );
    }

    #[test]
    fn legacy_sighash_single_bug_returns_one() {
        let tx = Transaction {
            version: crate::tx::Version::ONE,
            lock_time: crate::amount::LockTime::ZERO,
            input: vec![TxIn::default(), TxIn::default()],
            output: vec![TxOut::NULL],
        };
        let script = ScriptBuf::new();
        let cache = SighashCache::new(&tx);

        for sighash_type in [3u32, 131u32] {
            let got = cache
                .legacy_signature_hash(1, &script, sighash_type)
                .expect("sighash");
            assert_eq!(got.to_byte_array(), UINT256_ONE);
        }
    }

    #[test]
    fn legacy_sighash_cross_checked_against_rust_bitcoin() {
        let tx = Transaction {
            version: crate::tx::Version::ONE,
            lock_time: crate::amount::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: crate::tx::OutPoint::new(
                    crate::Txid::from_byte_array([0x55; 32]),
                    0,
                ),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&[0x22u8; 20]);
        script.extend_from_slice(&[0x88, 0xac]);
        let script = ScriptBuf::from_bytes(script);
        let cache = SighashCache::new(&tx);
        let got = cache
            .legacy_signature_hash(0, &script, EcdsaSighashType::All.to_u32())
            .expect("legacy sighash");
        // Produced by rust-bitcoin 0.32.102 for the same tx and script.
        assert_eq!(
            hex::encode(got.to_byte_array()),
            "00b35d3f757ef97ddb7c06481e351f716916cf72330af4b0b932fe8ab18243ab"
        );
    }

    #[test]
    fn sighash_errors_are_reported() {
        let tx = tx_from_hex(BIP143_P2WPKH_TX);
        let mut cache = SighashCache::new(&tx);
        let spk = ScriptBuf::from_bytes(hex_decode("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1"));
        assert_eq!(
            cache
                .p2wpkh_signature_hash(9, &spk, Amount::from_sat(1), EcdsaSighashType::All)
                .err(),
            Some(SighashError::InputIndexOutOfBounds(9))
        );
        assert_eq!(
            cache
                .p2wpkh_signature_hash(
                    1,
                    &ScriptBuf::from_bytes(vec![0x51]),
                    Amount::from_sat(1),
                    EcdsaSighashType::All
                )
                .err(),
            Some(SighashError::NotP2wpkhScript)
        );
        let script = ScriptBuf::new();
        assert_eq!(
            cache.legacy_signature_hash(5, &script, 1).err(),
            Some(SighashError::InputIndexOutOfBounds(5))
        );
    }
}
