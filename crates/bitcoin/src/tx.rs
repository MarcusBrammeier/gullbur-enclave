//! Transactions, inputs, outputs, witnesses and transaction versions.

use std::fmt;

use crate::amount::{Amount, LockTime, Sequence};
use crate::consensus::{Decodable, Encodable, Error, MAX_VEC_SIZE, Reader, write_compact_size};
use crate::hash::{Txid, sha256d};
use crate::script::ScriptBuf;

/// A transaction version (`nVersion`), serialized as a little-endian `i32`.
///
/// Mirrors rust-bitcoin 0.32's `transaction::Version(pub i32)` newtype with
/// `ONE` and `TWO` constants, so non-standard versions round-trip.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub i32);

impl Version {
    /// The original Bitcoin transaction version (pre-BIP-68).
    pub const ONE: Self = Self(1);
    /// The second Bitcoin transaction version (post-BIP-68).
    pub const TWO: Self = Self(2);

    /// Create a non-standard version.
    pub const fn non_standard(version: i32) -> Self {
        Self(version)
    }

    /// True when the version is 1 or 2.
    pub const fn is_standard(self) -> bool {
        matches!(self.0, 1 | 2)
    }

    /// Return the consensus `i32`.
    pub const fn to_consensus_u32(self) -> i32 {
        self.0
    }

    /// Construct from a consensus `i32`.
    pub const fn from_consensus(version: i32) -> Self {
        Self(version)
    }
}

impl fmt::Debug for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Version({})", self.0)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl Encodable for Version {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        self.0.consensus_encode(out);
    }
}

impl Decodable for Version {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(i32::consensus_decode(r)?))
    }
}

/// Reference to a previous transaction output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    /// The previous transaction's id (internal byte order).
    pub txid: Txid,
    /// Output index in the previous transaction.
    pub vout: u32,
}

impl OutPoint {
    /// Construct a new outpoint.
    pub const fn new(txid: Txid, vout: u32) -> Self {
        Self { txid, vout }
    }

    /// The null outpoint used by coinbase inputs: all-zero txid, `vout = u32::MAX`.
    pub const fn null() -> Self {
        Self {
            txid: Txid::all_zeros(),
            vout: u32::MAX,
        }
    }

    /// True for the null (coinbase) outpoint.
    pub fn is_null(&self) -> bool {
        self.txid.is_all_zeros() && self.vout == u32::MAX
    }
}

impl Default for OutPoint {
    fn default() -> Self {
        Self::null()
    }
}

impl Encodable for OutPoint {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.txid.as_byte_array());
        self.vout.consensus_encode(out);
    }
}

impl Decodable for OutPoint {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let txid = Txid::from_byte_array(<[u8; 32]>::consensus_decode(r)?);
        let vout = u32::consensus_decode(r)?;
        Ok(Self { txid, vout })
    }
}

/// A transaction witness: a stack of byte vectors.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Witness {
    stack: Vec<Vec<u8>>,
}

impl Witness {
    /// An empty witness.
    pub fn new() -> Self {
        Self { stack: Vec::new() }
    }

    /// Push one witness element.
    pub fn push<T: AsRef<[u8]>>(&mut self, elem: T) {
        self.stack.push(elem.as_ref().to_vec());
    }

    /// True when the witness has no elements.
    pub fn is_empty(&self) -> bool {
        self.stack.is_empty()
    }

    /// Number of witness elements.
    pub fn len(&self) -> usize {
        self.stack.len()
    }

    /// Remove all elements.
    pub fn clear(&mut self) {
        self.stack.clear();
    }

    /// Iterate over witness elements.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.stack.iter().map(Vec::as_slice)
    }

    /// Clone the stack as a vector of byte vectors.
    pub fn to_vec(&self) -> Vec<Vec<u8>> {
        self.stack.clone()
    }
}

impl Encodable for Witness {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        write_compact_size(out, self.stack.len() as u64);
        for item in &self.stack {
            write_compact_size(out, item.len() as u64);
            out.extend_from_slice(item);
        }
    }
}

impl Decodable for Witness {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let count = r.read_compact_size()?;
        if count > MAX_VEC_SIZE as u64 {
            return Err(Error::OversizedVector(count));
        }
        // Every witness element is at least its compact-size length byte, so
        // the declared count cannot exceed the remaining input. Check before
        // preallocating so a tiny crafted envelope cannot force a huge alloc.
        if count > r.remaining() as u64 {
            return Err(Error::UnexpectedEof);
        }
        let mut stack = Vec::with_capacity(count as usize);
        for _ in 0..count {
            stack.push(r.read_var_bytes(MAX_VEC_SIZE)?);
        }
        Ok(Self { stack })
    }
}

/// A transaction input.
///
/// The witness is **not** part of [`TxIn`]'s own consensus encoding: it is
/// encoded at the transaction level after all outputs. This matches Bitcoin's
/// wire format and rust-bitcoin's `TxIn` encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    /// The output being spent.
    pub previous_output: OutPoint,
    /// Unlocking script (legacy).
    pub script_sig: ScriptBuf,
    /// Sequence number.
    pub sequence: Sequence,
    /// Witness stack (segwit inputs).
    pub witness: Witness,
}

impl TxIn {
    /// True when this input carries witness data.
    pub fn has_witness(&self) -> bool {
        !self.witness.is_empty()
    }
}

impl Default for TxIn {
    fn default() -> Self {
        Self {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }
    }
}

impl Encodable for TxIn {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        self.previous_output.consensus_encode(out);
        self.script_sig.consensus_encode(out);
        self.sequence.consensus_encode(out);
    }
}

impl Decodable for TxIn {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let previous_output = OutPoint::consensus_decode(r)?;
        let script_sig = ScriptBuf::consensus_decode(r)?;
        let sequence = Sequence::consensus_decode(r)?;
        Ok(Self {
            previous_output,
            script_sig,
            sequence,
            witness: Witness::new(),
        })
    }
}

/// A transaction output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    /// Value in satoshis.
    pub value: Amount,
    /// Locking script.
    pub script_pubkey: ScriptBuf,
}

impl TxOut {
    /// The null output used by `SIGHASH_SINGLE` for outputs before the signed
    /// input: value `u64::MAX` with an empty scriptPubKey.
    pub const NULL: Self = Self {
        value: Amount::from_sat(u64::MAX),
        script_pubkey: ScriptBuf::new(),
    };
}

impl Encodable for TxOut {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        self.value.consensus_encode(out);
        self.script_pubkey.consensus_encode(out);
    }
}

impl Decodable for TxOut {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let value = Amount::consensus_decode(r)?;
        let script_pubkey = ScriptBuf::consensus_decode(r)?;
        Ok(Self {
            value,
            script_pubkey,
        })
    }
}

/// A Bitcoin transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// Transaction version.
    pub version: Version,
    /// Lock time.
    pub lock_time: LockTime,
    /// Inputs.
    pub input: Vec<TxIn>,
    /// Outputs.
    pub output: Vec<TxOut>,
}

impl Transaction {
    /// True when at least one input has a non-empty witness.
    ///
    /// This is exactly the condition under which the segwit marker/flag
    /// (`0x00 0x01`) is serialized.
    pub fn has_witness(&self) -> bool {
        self.input.iter().any(TxIn::has_witness)
    }

    /// True for a coinbase transaction (single input spending the null outpoint).
    pub fn is_coinbase(&self) -> bool {
        self.input.len() == 1 && self.input[0].previous_output.is_null()
    }

    /// Serialize the legacy (witness-stripped) transaction encoding.
    pub fn serialize_legacy(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_legacy(&mut out);
        out
    }

    fn encode_legacy(&self, out: &mut Vec<u8>) {
        self.version.consensus_encode(out);
        write_compact_size(out, self.input.len() as u64);
        for input in &self.input {
            input.consensus_encode(out);
        }
        write_compact_size(out, self.output.len() as u64);
        for output in &self.output {
            output.consensus_encode(out);
        }
        self.lock_time.consensus_encode(out);
    }

    /// The transaction id: double-SHA256 of the legacy encoding (no witness).
    pub fn txid(&self) -> Txid {
        Txid::from_byte_array(sha256d(&self.serialize_legacy()))
    }

    /// The witness transaction id: double-SHA256 of the full wire encoding.
    ///
    /// Equals [`Transaction::txid`] for transactions without witness data.
    pub fn wtxid(&self) -> Txid {
        Txid::from_byte_array(sha256d(&crate::consensus::serialize(self)))
    }

    /// Transaction weight in weight units (BIP-141): `base_size * 3 +
    /// total_size`, where the base size is the witness-stripped serialization
    /// and the total size is the full wire serialization (including the segwit
    /// marker/flag and witnesses when present).
    pub fn weight(&self) -> usize {
        let base_size = self.serialize_legacy().len();
        let total_size = crate::consensus::serialize(self).len();
        base_size * 3 + total_size
    }

    /// Virtual transaction size (vsize) in vbytes: `ceil(weight / 4)`.
    pub fn vsize(&self) -> usize {
        self.weight().div_ceil(4)
    }
}

impl Encodable for Transaction {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        self.version.consensus_encode(out);
        let segwit = self.has_witness();
        if segwit {
            // Marker 0x00, flag 0x01 present iff any input witness is non-empty.
            out.push(0x00);
            out.push(0x01);
        }
        write_compact_size(out, self.input.len() as u64);
        for input in &self.input {
            input.consensus_encode(out);
        }
        write_compact_size(out, self.output.len() as u64);
        for output in &self.output {
            output.consensus_encode(out);
        }
        if segwit {
            for input in &self.input {
                input.witness.consensus_encode(out);
            }
        }
        self.lock_time.consensus_encode(out);
    }
}

impl Decodable for Transaction {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let version = Version::consensus_decode(r)?;

        let segwit = if r.peek_u8()? == 0x00 {
            // Segwit marker. Consume marker and require flag 0x01.
            r.read_u8()?;
            let flag = r.read_u8()?;
            if flag != 0x01 {
                return Err(Error::InvalidData(format!(
                    "invalid segwit flag 0x{flag:02x}"
                )));
            }
            true
        } else {
            false
        };

        let input_count = r.read_compact_size()?;
        if input_count > MAX_VEC_SIZE as u64 {
            return Err(Error::OversizedVector(input_count));
        }
        // Smallest possible TxIn: outpoint(36) + empty script length(1) + sequence(4).
        const MIN_TXIN_SIZE: usize = 41;
        if input_count > (r.remaining() / MIN_TXIN_SIZE) as u64 {
            return Err(Error::UnexpectedEof);
        }
        let mut input = Vec::with_capacity(input_count as usize);
        for _ in 0..input_count {
            input.push(TxIn::consensus_decode(r)?);
        }

        let output_count = r.read_compact_size()?;
        if output_count > MAX_VEC_SIZE as u64 {
            return Err(Error::OversizedVector(output_count));
        }
        // Smallest possible TxOut: value(8) + empty script length(1).
        const MIN_TXOUT_SIZE: usize = 9;
        if output_count > (r.remaining() / MIN_TXOUT_SIZE) as u64 {
            return Err(Error::UnexpectedEof);
        }
        let mut output = Vec::with_capacity(output_count as usize);
        for _ in 0..output_count {
            output.push(TxOut::consensus_decode(r)?);
        }

        if segwit {
            for txin in &mut input {
                txin.witness = Witness::consensus_decode(r)?;
            }
            // BIP-144: the marker/flag form is only valid when at least one
            // input carries witness data; otherwise the legacy encoding must
            // be used. Reject non-canonical empty-witness segwit transactions.
            if !input.iter().any(TxIn::has_witness) {
                return Err(Error::InvalidData(
                    "segwit marker/flag present but no input has witness data".into(),
                ));
            }
        }

        let lock_time = LockTime::consensus_decode(r)?;

        Ok(Self {
            version,
            lock_time,
            input,
            output,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{deserialize, serialize};
    use crate::hash::Txid;

    const GENESIS_TX_HEX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";

    // BIP-143 signed transaction vector (native P2WPKH first input + legacy second input).
    const BIP143_SIGNED_TX_HEX: &str = "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000";

    fn decode_hex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("test vector hex")
    }

    #[test]
    fn genesis_coinbase_roundtrip_and_txid() {
        let raw = decode_hex(GENESIS_TX_HEX);
        let tx: Transaction = deserialize(&raw).expect("genesis tx parses");

        assert_eq!(tx.version, Version::ONE);
        assert_eq!(tx.lock_time, LockTime::ZERO);
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.output.len(), 1);
        assert!(tx.is_coinbase());
        assert_eq!(tx.input[0].previous_output, OutPoint::null());
        assert_eq!(tx.input[0].sequence, Sequence::MAX);
        assert!(tx.input[0].witness.is_empty());
        assert_eq!(tx.output[0].value, Amount::from_sat(5_000_000_000));
        assert_eq!(tx.output[0].script_pubkey.len(), 67);
        assert!(tx.output[0].script_pubkey.as_bytes().starts_with(&[0x41]));
        assert!(!tx.has_witness());

        assert_eq!(serialize(&tx), raw, "genesis re-encodes byte-identically");
        assert_eq!(tx.serialize_legacy(), raw);
        assert_eq!(
            tx.txid().to_string(),
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
        );
        assert_eq!(tx.wtxid(), tx.txid());
        assert_eq!(tx.txid().to_byte_array()[0], 0x3b);
    }

    #[test]
    fn bip143_segwit_roundtrip_txid_and_wtxid() {
        let raw = decode_hex(BIP143_SIGNED_TX_HEX);
        let tx: Transaction = deserialize(&raw).expect("segwit tx parses");

        assert_eq!(tx.version, Version::ONE);
        assert_eq!(tx.lock_time, LockTime::from_consensus(17));
        assert_eq!(tx.input.len(), 2);
        assert_eq!(tx.output.len(), 2);
        assert!(tx.has_witness());

        // Input 0 is legacy (scriptSig present, empty witness); input 1 is P2WPKH
        // with witness [sig||sighash, pubkey].
        assert!(tx.input[0].witness.is_empty());
        assert!(!tx.input[0].script_sig.is_empty());
        assert_eq!(tx.input[1].witness.len(), 2);
        assert_eq!(tx.input[1].witness.iter().next().map(<[u8]>::len), Some(71));
        assert_eq!(tx.input[1].witness.iter().nth(1).map(<[u8]>::len), Some(33));
        assert!(tx.input[1].script_sig.is_empty());
        assert_eq!(tx.output[0].value, Amount::from_sat(112_340_000));
        assert_eq!(tx.output[1].value, Amount::from_sat(223_450_000));

        assert_eq!(serialize(&tx), raw, "segwit re-encodes byte-identically");
        assert_eq!(
            tx.txid().to_string(),
            "e8151a2af31c368a35053ddd4bdb285a8595c769a3ad83e0fa02314a602d4609"
        );
        assert_eq!(
            tx.wtxid().to_string(),
            "c36c38370907df2324d9ce9d149d191192f338b37665a82e78e76a12c909b762"
        );
        assert_ne!(tx.txid(), tx.wtxid());
    }

    #[test]
    fn segwit_marker_flag_rule() {
        // BIP-143 tx: marker/flag present because one input has a witness.
        let raw = decode_hex(BIP143_SIGNED_TX_HEX);
        assert_eq!(&raw[4..6], &[0x00, 0x01]);
        let tx: Transaction = deserialize(&raw).expect("segwit tx parses");

        // Clearing every witness removes marker/flag and leaves the txid unchanged.
        let mut stripped = tx.clone();
        for input in &mut stripped.input {
            input.witness.clear();
        }
        assert!(!stripped.has_witness());
        let stripped_bytes = serialize(&stripped);
        assert_eq!(&stripped_bytes[..4], &[0x01, 0x00, 0x00, 0x00]);
        assert_eq!(
            stripped_bytes[4], 0x02,
            "input count directly follows version"
        );
        assert_eq!(stripped_bytes, tx.serialize_legacy());
        assert_eq!(stripped.txid(), tx.txid());
        assert_eq!(stripped.wtxid(), tx.txid());
        assert_eq!(
            deserialize::<Transaction>(&stripped_bytes).expect("roundtrip"),
            stripped
        );

        // A transaction with no witness at all never emits the marker.
        let legacy = decode_hex(GENESIS_TX_HEX);
        assert_ne!(&legacy[4..6], &[0x00, 0x01]);
        let tx: Transaction = deserialize(&legacy).expect("legacy tx parses");
        assert!(!tx.has_witness());
        assert_eq!(serialize(&tx), legacy);
    }

    #[test]
    fn witness_consensus_encoding_and_empty_witness() {
        let mut w = Witness::new();
        assert!(w.is_empty());
        assert_eq!(serialize(&w), vec![0x00]);

        w.push([0xaa, 0xbb]);
        w.push(Vec::<u8>::new());
        assert_eq!(w.len(), 2);
        assert!(!w.is_empty());
        let encoded = serialize(&w);
        assert_eq!(encoded, vec![0x02, 0x02, 0xaa, 0xbb, 0x00]);
        assert_eq!(deserialize::<Witness>(&encoded).expect("roundtrip"), w);
        assert_eq!(w.to_vec(), vec![vec![0xaa, 0xbb], vec![]]);
        assert_eq!(w.iter().map(<[u8]>::len).collect::<Vec<_>>(), vec![2, 0]);
    }

    #[test]
    fn constructed_tx_roundtrip() {
        let mut witness = Witness::new();
        witness.push([0x30, 0x44, 0x02]);
        witness.push([0x02; 33]);
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(840_000),
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
                        .parse()
                        .expect("txid"),
                    3,
                ),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness,
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::p2wpkh_script(&[0x11; 20]),
            }],
        };
        assert_eq!(serialize(&tx)[4..6], [0x00, 0x01]);
        let encoded = serialize(&tx);
        let decoded: Transaction = deserialize(&encoded).expect("roundtrip");
        assert_eq!(decoded, tx);
        assert_eq!(decoded.lock_time, LockTime::from_consensus(840_000));
        assert_eq!(decoded.txid(), tx.txid());

        let legacy_bytes = tx.serialize_legacy();
        assert_eq!(&legacy_bytes[4..5], &[0x01]);
        assert_eq!(Txid::from_byte_array(sha256d(&legacy_bytes)), tx.txid());
    }

    #[test]
    fn weight_and_vsize_match_bip141() {
        // Legacy (pre-segwit) transaction: weight = 4 * serialized size.
        let genesis_raw = decode_hex(GENESIS_TX_HEX);
        let genesis: Transaction = deserialize(&genesis_raw).expect("genesis tx parses");
        assert_eq!(genesis.weight(), genesis_raw.len() * 4);
        assert_eq!(genesis.vsize(), genesis_raw.len());

        // 1 P2WPKH input (72-byte DER+sighash and 33-byte pubkey witness),
        // 2 P2WPKH outputs: base = 113 bytes, total = 223 bytes.
        let mut witness = Witness::new();
        witness.push([0x11u8; 72]);
        witness.push([0x22u8; 33]);
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([9u8; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness,
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: ScriptBuf::p2wpkh_script(&[0x33; 20]),
                },
                TxOut {
                    value: Amount::from_sat(49_000),
                    script_pubkey: ScriptBuf::p2wpkh_script(&[0x44; 20]),
                },
            ],
        };
        assert_eq!(tx.serialize_legacy().len(), 113);
        assert_eq!(serialize(&tx).len(), 223);
        assert_eq!(tx.weight(), 113 * 3 + 223);
        assert_eq!(tx.vsize(), 141);

        // Stripping the witness makes weight = 4 * base size and vsize = base.
        let mut stripped = tx.clone();
        for input in &mut stripped.input {
            input.witness.clear();
        }
        assert_eq!(stripped.weight(), 113 * 4);
        assert_eq!(stripped.vsize(), 113);
    }

    #[test]
    fn malformed_transactions_are_rejected() {
        // Truncated.
        let raw = decode_hex(GENESIS_TX_HEX);
        assert!(deserialize::<Transaction>(&raw[..raw.len() - 1]).is_err());

        // Trailing byte.
        let mut with_tail = raw.clone();
        with_tail.push(0x00);
        assert_eq!(
            deserialize::<Transaction>(&with_tail),
            Err(Error::TrailingData)
        );

        // Segwit marker with invalid flag (0x02 instead of 0x01).
        let mut bad_flag = raw.clone();
        bad_flag.truncate(4);
        bad_flag.extend_from_slice(&[0x00, 0x02]);
        bad_flag.extend_from_slice(&raw[4..]);
        assert!(matches!(
            deserialize::<Transaction>(&bad_flag),
            Err(Error::InvalidData(_))
        ));

        // BIP-144: marker/flag with an empty witness stack on every input is
        // non-canonical (the legacy encoding must be used instead).
        let mut empty_witness = raw.clone();
        empty_witness.truncate(4);
        empty_witness.extend_from_slice(&[0x00, 0x01]);
        empty_witness.extend_from_slice(&raw[4..]);
        assert!(matches!(
            deserialize::<Transaction>(&empty_witness),
            Err(Error::InvalidData(_))
        ));

        // Empty input.
        assert!(deserialize::<Transaction>(&[]).is_err());
    }

    #[test]
    fn tiny_input_with_huge_declared_counts_errors_without_allocating() {
        // version 2 || input_count 4_000_000 (compact 0xfe) and no more bytes.
        let mut raw = Vec::new();
        raw.extend_from_slice(&2i32.to_le_bytes());
        raw.extend_from_slice(&[0xfe, 0x00, 0x09, 0x3d, 0x00]);
        assert_eq!(
            deserialize::<Transaction>(&raw),
            Err(Error::UnexpectedEof),
            "huge input count on tiny input must fail cleanly"
        );

        // version 2 || 1 minimal input || output_count 4_000_000.
        let mut raw = Vec::new();
        raw.extend_from_slice(&2i32.to_le_bytes());
        raw.push(0x01);
        raw.extend_from_slice(&[0u8; 36]); // outpoint: txid(32) + vout(4)
        raw.push(0x00); // empty scriptSig
        raw.extend_from_slice(&[0xff; 4]); // sequence
        raw.extend_from_slice(&[0xfe, 0x00, 0x09, 0x3d, 0x00]);
        assert_eq!(
            deserialize::<Transaction>(&raw),
            Err(Error::UnexpectedEof),
            "huge output count on tiny input must fail cleanly"
        );

        // Witness vector with a huge declared element count.
        let witness_bytes = [0xfeu8, 0x00, 0x09, 0x3d, 0x00];
        assert_eq!(
            deserialize::<Witness>(&witness_bytes),
            Err(Error::UnexpectedEof),
            "huge witness count on tiny input must fail cleanly"
        );

        // A plausible-looking count still larger than the remaining bytes.
        let mut raw = Vec::new();
        raw.extend_from_slice(&2i32.to_le_bytes());
        raw.push(0x05); // 5 inputs declared, only 10 bytes follow
        raw.extend_from_slice(&[0u8; 10]);
        assert_eq!(deserialize::<Transaction>(&raw), Err(Error::UnexpectedEof));
    }

    #[test]
    fn outpoint_and_version_semantics() {
        let null = OutPoint::null();
        assert!(null.is_null());
        assert_eq!(OutPoint::default(), null);
        assert!(null.txid.is_all_zeros());
        assert_eq!(null.vout, u32::MAX);
        let txid: Txid = "00".repeat(32).parse().expect("zero txid");
        assert_eq!(OutPoint::new(txid, 0), OutPoint { txid, vout: 0 });
        assert!(!OutPoint::new(txid, 0).is_null());

        assert_eq!(Version::ONE.to_consensus_u32(), 1);
        assert_eq!(Version::TWO.to_consensus_u32(), 2);
        assert!(Version::ONE.is_standard());
        assert!(!Version::from_consensus(3).is_standard());
        assert_eq!(serialize(&Version::TWO), vec![0x02, 0x00, 0x00, 0x00]);
        assert_eq!(serialize(&Version::from_consensus(-1)), vec![0xff; 4]);
        assert_eq!(
            deserialize::<Version>(&serialize(&Version::from_consensus(7))).expect("roundtrip"),
            Version::from_consensus(7)
        );
        assert_eq!(Version::TWO.to_string(), "2");
    }

    #[test]
    fn txin_encoding_excludes_witness() {
        let mut witness = Witness::new();
        witness.push([0x01, 0x02]);
        let txin = TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([7u8; 32]), 1),
            script_sig: ScriptBuf::from_bytes(vec![0x51]),
            sequence: Sequence::MAX,
            witness,
        };
        let encoded = serialize(&txin);
        assert_eq!(encoded.len(), 32 + 4 + 1 + 1 + 4);
        assert_eq!(&encoded[0..32], &[7u8; 32]);
        assert_eq!(&encoded[32..36], &1u32.to_le_bytes());
        assert_eq!(&encoded[36..38], &[0x01, 0x51]);
        assert_eq!(&encoded[38..42], &0xffff_ffffu32.to_le_bytes());
        let decoded: TxIn = deserialize(&encoded).expect("roundtrip");
        assert_eq!(decoded.previous_output, txin.previous_output);
        assert_eq!(decoded.script_sig, txin.script_sig);
        assert_eq!(decoded.sequence, txin.sequence);
        assert!(
            decoded.witness.is_empty(),
            "witness is encoded at tx level only"
        );
    }
}
