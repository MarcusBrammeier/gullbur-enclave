//! Monero RCT type-6 transaction binary format (version 2, CLSAG + Bulletproofs+).
//!
//! This is a from-scratch port of Monero's binary serialization for a pruned=false,
//! non-coinbase, version-2 transaction with `rct_signatures.type == 6`:
//! `src/cryptonote_basic/cryptonote_basic.h` (`transaction_prefix`, `txin_to_key`,
//! `txout_to_tagged_key`, `transaction`), `src/ringct/rctTypes.h`
//! (`serialize_rctsig_base` / `serialize_rctsig_prunable` for `RCTTypeBulletproofPlus`),
//! `src/cryptonote_basic/tx_extra.h`, and the hashing rules of
//! `src/cryptonote_basic/cryptonote_format_utils.cpp` (`get_transaction_hash`,
//! `get_transaction_prefix_hash`) and `src/ringct/rctSigs.cpp` (`get_pre_mlsag_hash`,
//! `mlsag_prehash`).
//!
//! ## Byte order and encodings
//!
//! * All integers not named "varint" are fixed-width **little-endian**; `txin_to_key.amount`,
//!   `unlock_time`, `txnFee`, counts and lengths are Monero varints (LEB128, 7 bits per byte,
//!   continuation bit 0x80; never Bitcoin CompactSize).
//! * Scalars and points are 32-byte little-endian ed25519 encodings, exactly as Monero's
//!   `crypto::public_key` / `rct::key`; view tags are one byte.
//! * A point in `tx_extra` is stored as raw 32 bytes, no length prefix.
//!
//! ## Layout of the full transaction (`serialize` / `deserialize`)
//!
//! ```text
//! tx = tx_prefix ‖ rct_signatures_base ‖ rct_signatures_prunable
//!
//! tx_prefix:
//!   version         varint (must be 2)
//!   unlock_time     varint
//!   vin             varint count, then per input:
//!                     tag 0x02 (txin_to_key), amount varint, key_offsets
//!                     (varint count + varints), k_image[32]
//!   vout            varint count, then per output:
//!                     amount varint, target tag, key[32], and for tag 0x03 the view_tag byte
//!                     (tag 0x02 = txout_to_key: key only; 0x03 = txout_to_tagged_key: key + view_tag)
//!   extra           varint length + bytes
//!
//! rct_signatures_base (rctSigBase, type = 6):
//!   type            u8 = 6
//!   txnFee          varint
//!   ecdhInfo        exactly vout.len() × 8 bytes (truncated amounts; no count prefix,
//!                   mask part is omitted for types 4/5/6)
//!   outPk           exactly vout.len() × 32 bytes (commitment masks; no count prefix)
//!
//! rct_signatures_prunable (rctSigPrunable, type = 6):
//!   nbp             varint (number of Bulletproofs+ proofs; consensus requires 1 for type 6)
//!   bpp             nbp × BulletproofPlus: A, A1, B, r1, s1, d1 (6 × 32), then L as
//!                   varint count + 32×count, then R as varint count + 32×count
//!   CLSAGs          vin.len() × { s[ring_size] each 32 bytes (no count prefix),
//!                                c1[32], D[32] } — ring_size = vin[0].key_offsets.len()
//!   pseudoOuts      vin.len() × 32 bytes (no count prefix)
//! ```
//!
//! Note the CLSAG sub-fields are serialized `s… ‖ c1 ‖ D` (upstream tags `"s"`, `"c1"`,
//! `"D"` in that order), not in the struct-declaration order of `rct::clsag`. The key image
//! is not serialized in the CLSAG (it is reconstructed from the input).
//!
//! ## Tx-extra field tags (`tx_extra.h`)
//!
//! `0x00` padding (a run of zero bytes), `0x01` tx public key (`32` raw bytes),
//! `0x02` nonce (`varint len ‖ bytes`), `0x03` merge-mining tag (`varint len ‖ bytes`),
//! `0x04` **additional tx public keys** (`varint count ‖ 32×count` — the task sketch said
//! 0x02, upstream is 0x04), `0xde` mysterious-minergate (`varint len ‖ bytes`).
//! [`encode_extra`] emits `0x01 ‖ R` and, when non-empty, `0x04 ‖ count ‖ D_i…` in that
//! order (upstream `sort_tx_extra` sorts fields by tag, so this is the canonical order).
//!
//! ## Hashes and display order
//!
//! * `transaction_prefix_hash` = `keccak256(tx_prefix bytes)`.
//! * `rct_base_hash` = `keccak256(rct_signatures_base bytes)`.
//! * `rct_prunable_hash` = `keccak256(rct_signatures_prunable bytes)`.
//! * `transaction_hash` (the txid) = `keccak256(prefix_hash ‖ base_hash ‖ prunable_hash)`
//!   — **not** the hash of the whole blob (`get_transaction_hash` for version ≥ 2 hashes the
//!   three part hashes; only v1 hashes the whole blob).
//! * `clsag_message` (`get_pre_mlsag_hash`) = `keccak256(prefix_hash ‖ base_hash ‖
//!   bpp_hash)` where `bpp_hash = keccak256(flat Bulletproofs+ fields)` and the "flat"
//!   proof is `A ‖ A1 ‖ B ‖ r1 ‖ s1 ‖ d1 ‖ L… ‖ R…` **without** the varint length counts
//!   (i.e. `crypto_core::monero_bp::serialize_proof`, not `serialize_proof_with_lengths`).
//!   The rct `message` field is the prefix hash, and `mlsag_prehash` on the default device
//!   is `keccak256(hashes[0] ‖ hashes[1] ‖ hashes[2])`.
//! * `txid()` = lowercase hex of `transaction_hash()` in byte order. Monero's RPC prints
//!   the 32 hash bytes directly (no byte reversal, unlike Bitcoin's uint256 display).
//!
//! ## Scope
//!
//! Only version-2, RCT type-6, non-coinbase transactions with `txin_to_key` inputs are
//! supported; `deserialize` rejects other versions, rct types, input tags and carries a
//! strict length check (no trailing bytes). Pruned transactions (no prunable section) are
//! out of scope. `deserialize` accepts both `txout_to_key` (tag 2) and `txout_to_tagged_key`
//! (tag 3) outputs so pre-view-tag fixtures round-trip; type-6 mainnet transactions always
//! use tag 3.
//!
//! ## Known-answer tests
//!
//! The `tests` module pins two real transactions:
//!
//! * mainnet tx `2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c`
//!   (monero-oxide `src/tests/vectors/transactions.json`, the same tx monero_bp's KAT
//!   uses): byte-identical round-trip, txid, CLSAG message (`signature_hash` from the
//!   vector), and a full Bulletproofs+ verify against its `outPk`;
//! * monero-oxide `clsag_tx.json` (two inputs / two outputs, 16-ring CLSAGs, extra with
//!   nonce): byte-identical round-trip and Bulletproofs+ verify.

use crypto_core::hash::keccak256;
use crypto_core::monero_bp::{
    BpError, BulletproofPlus, deserialize_proof_with_lengths, serialize_proof,
    serialize_proof_with_lengths,
};

/// `rct_signatures.type` for Bulletproofs+ / CLSAG transactions (HF16+).
pub const RCT_TYPE_BULLETPROOF_PLUS: u8 = 6;
/// `rct_signatures.type` for coinbase / RCT-null transactions.
pub const RCT_TYPE_NULL: u8 = 0;
/// Binary variant tag of `txin_to_key` in `vin`.
pub const TXIN_TO_KEY_TAG: u8 = 0x02;
/// Binary variant tag of `txin_gen` (coinbase) in `vin`.
pub const TXIN_GEN_TAG: u8 = 0xff;
/// Binary variant tag of `txout_to_key` (output without view tag).
pub const TXOUT_TO_KEY_TAG: u8 = 0x02;
/// Binary variant tag of `txout_to_tagged_key` (output with view tag, HF16+).
pub const TXOUT_TO_TAGGED_KEY_TAG: u8 = 0x03;

/// Tx-extra field tag: padding (zero byte).
pub const EXTRA_TAG_PADDING: u8 = 0x00;
/// Tx-extra field tag: transaction public key `R`.
pub const EXTRA_TAG_PUBKEY: u8 = 0x01;
/// Tx-extra field tag: nonce (varint length + bytes).
pub const EXTRA_TAG_NONCE: u8 = 0x02;
/// Tx-extra field tag: merge-mining tag (varint length + bytes).
pub const EXTRA_TAG_MERGE_MINING: u8 = 0x03;
/// Tx-extra field tag: additional transaction public keys `D_i`.
pub const EXTRA_TAG_ADDITIONAL_PUBKEYS: u8 = 0x04;
/// Tx-extra field tag: mysterious-minergate field (varint length + bytes).
pub const EXTRA_TAG_MYSTERIOUS_MINERGATE: u8 = 0xde;

/// Minimum wire size of one `txin_to_key` (tag + amount varint + offsets count + k_image).
const MIN_TXIN_BYTES: usize = 1 + 1 + 1 + 32;
/// Minimum wire size of one `tx_out` (amount varint + tag + key).
const MIN_TXOUT_BYTES: usize = 1 + 1 + 32;
/// Bulletproofs+ header: `A ‖ A1 ‖ B ‖ r1 ‖ s1 ‖ d1`.
const BP_PLUS_HEADER_LEN: usize = 6 * 32;
/// Minimum / maximum number of Bulletproofs+ rounds (6 for 1 value … 10 for 16 values).
const BP_PLUS_MIN_ROUNDS: usize = 6;
const BP_PLUS_MAX_ROUNDS: usize = 10;

/// Errors from parsing or validating an RCT type-6 transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxError {
    /// Input ended before the transaction was complete.
    UnexpectedEof,
    /// A varint did not terminate within ten bytes or overflowed `u64`.
    InvalidVarint,
    /// `version` is not 2.
    UnsupportedVersion(u64),
    /// `rct_signatures.type` is not 6.
    UnsupportedRctType(u8),
    /// Input variant tag is not `txin_to_key` (0x02).
    UnsupportedTxInTag(u8),
    /// Output variant tag is neither `txout_to_key` (0x02) nor `txout_to_tagged_key` (0x03).
    UnsupportedTxOutTag(u8),
    /// Unknown tx-extra field tag.
    UnsupportedExtraTag(u8),
    /// Bytes remain after the transaction.
    TrailingBytes,
    /// Counts or sizes are mutually inconsistent.
    InvalidLayout(&'static str),
    /// Bulletproofs+ proof bytes or layout are invalid.
    Bulletproof(BpError),
}

impl std::fmt::Display for TxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TxError::UnexpectedEof => write!(f, "unexpected end of transaction data"),
            TxError::InvalidVarint => write!(f, "invalid varint"),
            TxError::UnsupportedVersion(v) => {
                write!(f, "unsupported transaction version {v} (expected 2)")
            }
            TxError::UnsupportedRctType(t) => {
                write!(f, "unsupported rct signature type {t} (expected 6)")
            }
            TxError::UnsupportedTxInTag(t) => {
                write!(f, "unsupported tx input variant tag {t:#04x}")
            }
            TxError::UnsupportedTxOutTag(t) => {
                write!(f, "unsupported tx output variant tag {t:#04x}")
            }
            TxError::UnsupportedExtraTag(t) => write!(f, "unsupported tx extra tag {t:#04x}"),
            TxError::TrailingBytes => write!(f, "trailing bytes after transaction"),
            TxError::InvalidLayout(why) => write!(f, "invalid transaction layout: {why}"),
            TxError::Bulletproof(e) => write!(f, "invalid bulletproofs+: {e}"),
        }
    }
}

impl std::error::Error for TxError {}

impl From<BpError> for TxError {
    fn from(e: BpError) -> Self {
        TxError::Bulletproof(e)
    }
}

impl From<TxError> for wallet_plugin::PluginError {
    fn from(e: TxError) -> Self {
        wallet_plugin::PluginError::Internal(format!("xmr transaction format: {e}"))
    }
}

// ── Varint helpers ─────────────────────────────────────────────────────────────────────────

/// Append a Monero varint (LEB128) to `out`.
pub fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return;
        }
    }
}

/// A bounds-checked cursor over a transaction buffer.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, TxError> {
        let byte = *self.data.get(self.pos).ok_or(TxError::UnexpectedEof)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], TxError> {
        let end = self.pos.checked_add(len).ok_or(TxError::UnexpectedEof)?;
        let slice = self.data.get(self.pos..end).ok_or(TxError::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }

    fn skip(&mut self, len: usize) -> Result<(), TxError> {
        self.read_bytes(len).map(|_| ())
    }

    fn read_key(&mut self) -> Result<[u8; 32], TxError> {
        let slice = self.read_bytes(32)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(slice);
        Ok(key)
    }

    fn read_varint(&mut self) -> Result<u64, TxError> {
        let mut value = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = self.read_u8()?;
            let low = u64::from(byte & 0x7f);
            if shift >= 64 || (shift == 63 && low > 1) {
                return Err(TxError::InvalidVarint);
            }
            value |= low << shift;
            if byte & 0x80 == 0 {
                // Overlong encoding (e.g. `80 00` for 0): the final group must
                // contribute at least one bit unless this is the first byte.
                if shift > 0 && byte == 0 {
                    return Err(TxError::InvalidVarint);
                }
                return Ok(value);
            }
            shift += 7;
        }
        Err(TxError::InvalidVarint)
    }

    /// Read a vector element count and refuse counts that cannot fit in the remaining
    /// bytes (each element needs at least `min_item_bytes`), so malformed input cannot
    /// trigger a huge allocation.
    fn read_count(&mut self, min_item_bytes: usize) -> Result<usize, TxError> {
        let raw = self.read_varint()?;
        let count = usize::try_from(raw).map_err(|_| TxError::InvalidVarint)?;
        if min_item_bytes > 0 && count > self.remaining() / min_item_bytes {
            return Err(TxError::UnexpectedEof);
        }
        Ok(count)
    }
}

// ── Data model ─────────────────────────────────────────────────────────────────────────────

/// One `txin_to_key` input (or a `txin_gen` coinbase input).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    /// `txin_to_key.amount` (a varint; 0 for every RCT transaction, kept for exact round-trip).
    pub amount: u64,
    /// Ring member offsets, delta-encoded from the previous member (first is absolute).
    pub key_offsets: Vec<u64>,
    /// Key image `I = x·Hp(K)`.
    pub k_image: [u8; 32],
    /// Set to the block height for a `txin_gen` (coinbase) input; `None` for
    /// normal `txin_to_key` inputs.
    pub coinbase_height: Option<u64>,
}

impl TxIn {
    /// A ring-CT input: amount 0, the given ring offsets and key image.
    pub fn new(key_offsets: Vec<u64>, k_image: [u8; 32]) -> Self {
        Self {
            amount: 0,
            key_offsets,
            k_image,
            coinbase_height: None,
        }
    }
}

/// Output target: a one-time key, optionally with its view tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxOutTarget {
    /// `txout_to_key` (variant tag 0x02): `{ key }` — pre-HF16 outputs.
    Key([u8; 32]),
    /// `txout_to_tagged_key` (variant tag 0x03): `{ key, view_tag }` — HF16+ outputs.
    TaggedKey {
        /// Compressed one-time output key `K`.
        key: [u8; 32],
        /// View tag byte.
        view_tag: u8,
    },
}

impl TxOutTarget {
    /// The one-time output key.
    pub fn key(&self) -> &[u8; 32] {
        match self {
            TxOutTarget::Key(key) | TxOutTarget::TaggedKey { key, .. } => key,
        }
    }

    /// The view tag, if this is a tagged output.
    pub fn view_tag(&self) -> Option<u8> {
        match self {
            TxOutTarget::Key(_) => None,
            TxOutTarget::TaggedKey { view_tag, .. } => Some(*view_tag),
        }
    }
}

/// One `tx_out` output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    /// `tx_out.amount` (a varint; 0 for every RCT transaction, kept for exact round-trip).
    pub amount: u64,
    /// The output target (`tagged_key` for all modern outputs).
    pub target: TxOutTarget,
}

impl TxOut {
    /// A type-6 output: amount 0 with a tagged one-time key.
    pub fn tagged_key(key: [u8; 32], view_tag: u8) -> Self {
        Self {
            amount: 0,
            target: TxOutTarget::TaggedKey { key, view_tag },
        }
    }
}

/// One CLSAG signature as serialized in `rct_signatures.p.CLSAGs[i]`.
///
/// Wire order is `s… ‖ c1 ‖ D`; the key image is not part of the CLSAG and is
/// reconstructed from the corresponding [`TxIn::k_image`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClsagSig {
    /// Responses, one per ring member (`ring_size = vin[0].key_offsets.len()`).
    pub s: Vec<[u8; 32]>,
    /// First challenge.
    pub c1: [u8; 32],
    /// `D = z·Hp(K)` (the commitment-mask difference times the key-image generator).
    pub d: [u8; 32],
}

/// The RCT type-6 signature payload split into its serialized base and prunable parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RctSignatures {
    /// Transaction fee in piconero (`varint`).
    pub txn_fee: u64,
    /// `ecdhInfo[i].amount`: 8-byte encrypted amounts, one per output.
    pub ecdh_amounts: Vec<[u8; 8]>,
    /// `outPk[i]`: 32-byte compressed Pedersen commitment masks, one per output.
    pub out_pk: Vec<[u8; 32]>,
    /// Bulletproofs+ range proofs (`rctsig_prunable.bpp`); a type-6 tx has exactly one.
    pub bulletproofs_plus: Vec<BulletproofPlus>,
    /// CLSAG signatures, one per input (`rctsig_prunable.CLSAGs`).
    pub clsags: Vec<ClsagSig>,
    /// Pseudo-outputs, one per input (`rctsig_prunable.pseudoOuts`).
    pub pseudo_outs: Vec<[u8; 32]>,
}

/// A version-2, RCT type-6 (CLSAG + Bulletproofs+) Monero transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// Transaction version (always 2 for type 6; serialized as a varint).
    pub version: u64,
    /// Unlock time (block height or timestamp; 0 = unlocked).
    pub unlock_time: u64,
    /// Inputs (`txin_to_key` only).
    pub vin: Vec<TxIn>,
    /// Outputs.
    pub vout: Vec<TxOut>,
    /// Raw tx-extra bytes (see [`encode_extra`] and [`parse_extra_pubkeys`]).
    pub extra: Vec<u8>,
    /// RCT type-6 signature payload.
    pub rct: RctSignatures,
}

/// Maximum number of values a Bulletproofs+ proof can range-prove, derived from its
/// number of rounds: `2^(rounds - 6)` (`n_bulletproof_plus_max_amounts`).
fn bp_plus_max_amounts(proof: &BulletproofPlus) -> Option<usize> {
    let rounds = proof.l.len();
    if rounds != proof.r.len() || !(BP_PLUS_MIN_ROUNDS..=BP_PLUS_MAX_ROUNDS).contains(&rounds) {
        return None;
    }
    Some(1usize << (rounds - BP_PLUS_MIN_ROUNDS))
}

impl Transaction {
    /// Whether this transaction is a coinbase (miner) transaction (`txin_gen`
    /// input with an RCT-null signature section).
    pub fn is_coinbase(&self) -> bool {
        self.vin.iter().any(|input| input.coinbase_height.is_some())
    }

    /// A version-2 transaction with the given prefix fields and an empty (invalid until
    /// filled in) RCT payload. Call [`Transaction::with_rct_signatures`] to complete it.
    pub fn new(unlock_time: u64, vin: Vec<TxIn>, vout: Vec<TxOut>, extra: Vec<u8>) -> Self {
        Self {
            version: 2,
            unlock_time,
            vin,
            vout,
            extra,
            rct: RctSignatures {
                txn_fee: 0,
                ecdh_amounts: Vec::new(),
                out_pk: Vec::new(),
                bulletproofs_plus: Vec::new(),
                clsags: Vec::new(),
                pseudo_outs: Vec::new(),
            },
        }
    }

    /// Replace the RCT payload and validate the resulting transaction.
    pub fn with_rct_signatures(mut self, rct: RctSignatures) -> Result<Self, TxError> {
        self.rct = rct;
        self.validate()?;
        Ok(self)
    }

    /// Serialize the transaction prefix (`version … extra`).
    pub fn serialize_prefix(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_varint(&mut out, self.version);
        push_varint(&mut out, self.unlock_time);
        push_varint(&mut out, self.vin.len() as u64);
        for input in &self.vin {
            if let Some(height) = input.coinbase_height {
                out.push(TXIN_GEN_TAG);
                push_varint(&mut out, height);
                continue;
            }
            out.push(TXIN_TO_KEY_TAG);
            push_varint(&mut out, input.amount);
            push_varint(&mut out, input.key_offsets.len() as u64);
            for offset in &input.key_offsets {
                push_varint(&mut out, *offset);
            }
            out.extend_from_slice(&input.k_image);
        }
        push_varint(&mut out, self.vout.len() as u64);
        for output in &self.vout {
            push_varint(&mut out, output.amount);
            match &output.target {
                TxOutTarget::Key(key) => {
                    out.push(TXOUT_TO_KEY_TAG);
                    out.extend_from_slice(key);
                }
                TxOutTarget::TaggedKey { key, view_tag } => {
                    out.push(TXOUT_TO_TAGGED_KEY_TAG);
                    out.extend_from_slice(key);
                    out.push(*view_tag);
                }
            }
        }
        push_varint(&mut out, self.extra.len() as u64);
        out.extend_from_slice(&self.extra);
        out
    }

    /// Serialize `rct_signatures` base (type, fee, 8-byte ecdh amounts, commitment masks).
    pub fn serialize_rct_base(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.is_coinbase() {
            out.push(RCT_TYPE_NULL);
            return out;
        }
        out.push(RCT_TYPE_BULLETPROOF_PLUS);
        push_varint(&mut out, self.rct.txn_fee);
        for amount in &self.rct.ecdh_amounts {
            out.extend_from_slice(amount);
        }
        for commitment in &self.rct.out_pk {
            out.extend_from_slice(commitment);
        }
        out
    }

    /// Serialize `rct_signatures` prunable (bpp with length-prefixed L/R, CLSAGs, pseudoOuts).
    pub fn serialize_rct_prunable(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.is_coinbase() {
            return out;
        }
        push_varint(&mut out, self.rct.bulletproofs_plus.len() as u64);
        for proof in &self.rct.bulletproofs_plus {
            out.extend_from_slice(&serialize_proof_with_lengths(proof));
        }
        for sig in &self.rct.clsags {
            for s in &sig.s {
                out.extend_from_slice(s);
            }
            out.extend_from_slice(&sig.c1);
            out.extend_from_slice(&sig.d);
        }
        for pseudo_out in &self.rct.pseudo_outs {
            out.extend_from_slice(pseudo_out);
        }
        out
    }

    /// Full transaction blob: `prefix ‖ rct base ‖ rct prunable`.
    ///
    /// The transaction must be well-formed (see [`Transaction::validate`]); use
    /// [`Transaction::serialize_checked`] when that is not already guaranteed.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = self.serialize_prefix();
        out.extend_from_slice(&self.serialize_rct_base());
        out.extend_from_slice(&self.serialize_rct_prunable());
        out
    }

    /// Validate, then serialize.
    pub fn serialize_checked(&self) -> Result<Vec<u8>, TxError> {
        self.validate()?;
        Ok(self.serialize())
    }

    /// Check every count / size invariant a type-6 transaction needs for the binary
    /// layout to be well-defined (output counts match `ecdhInfo` / `outPk`, one proof
    /// covering at least `vout.len()` outputs, one CLSAG per input with a common ring
    /// size, one pseudo-out per input, version 2, non-empty vin/vout).
    pub fn validate(&self) -> Result<(), TxError> {
        if self.version != 2 {
            return Err(TxError::UnsupportedVersion(self.version));
        }
        if self.vin.is_empty() {
            return Err(TxError::InvalidLayout("vin must not be empty"));
        }
        if self.vout.is_empty() {
            return Err(TxError::InvalidLayout("vout must not be empty"));
        }
        let Some(first) = self.vin.first() else {
            return Err(TxError::InvalidLayout("vin must not be empty"));
        };
        let ring_size = first.key_offsets.len();
        if ring_size == 0 {
            return Err(TxError::InvalidLayout("key_offsets must not be empty"));
        }
        if ring_size > usize::from(u8::MAX) {
            return Err(TxError::InvalidLayout(
                "ring size exceeds Monero's 255-member limit",
            ));
        }
        if self.vin.iter().any(|i| i.key_offsets.len() != ring_size) {
            return Err(TxError::InvalidLayout("inputs must share one ring size"));
        }
        if self.rct.ecdh_amounts.len() != self.vout.len() {
            return Err(TxError::InvalidLayout(
                "ecdhInfo count must equal vout count",
            ));
        }
        if self.rct.out_pk.len() != self.vout.len() {
            return Err(TxError::InvalidLayout("outPk count must equal vout count"));
        }
        if self.rct.clsags.len() != self.vin.len() {
            return Err(TxError::InvalidLayout("CLSAG count must equal vin count"));
        }
        if self.rct.clsags.iter().any(|c| c.s.len() != ring_size) {
            return Err(TxError::InvalidLayout(
                "CLSAG signature length must equal the ring size",
            ));
        }
        if self.rct.pseudo_outs.len() != self.vin.len() {
            return Err(TxError::InvalidLayout(
                "pseudoOuts count must equal vin count",
            ));
        }
        if self.rct.bulletproofs_plus.len() != 1 {
            return Err(TxError::InvalidLayout(
                "RCT type 6 requires exactly one Bulletproofs+ proof",
            ));
        }
        let Some(proof) = self.rct.bulletproofs_plus.first() else {
            return Err(TxError::InvalidLayout(
                "RCT type 6 requires exactly one Bulletproofs+ proof",
            ));
        };
        let Some(max_amounts) = bp_plus_max_amounts(proof) else {
            return Err(TxError::InvalidLayout(
                "Bulletproofs+ proof has an invalid number of rounds",
            ));
        };
        if max_amounts < self.vout.len() {
            return Err(TxError::InvalidLayout(
                "Bulletproofs+ proof covers fewer outputs than vout",
            ));
        }
        Ok(())
    }

    /// Parse a full transaction blob. Rejects truncated input, trailing bytes and every
    /// unsupported variant; see the module docs for the exact layout.
    pub fn deserialize(bytes: &[u8]) -> Result<Transaction, TxError> {
        let mut r = Reader::new(bytes);

        let version = r.read_varint()?;
        if version != 2 {
            return Err(TxError::UnsupportedVersion(version));
        }
        let unlock_time = r.read_varint()?;

        // vin
        let n_vin = r.read_count(MIN_TXIN_BYTES)?;
        if n_vin == 0 {
            return Err(TxError::InvalidLayout("vin must not be empty"));
        }
        let mut vin = Vec::with_capacity(n_vin);
        for _ in 0..n_vin {
            let tag = r.read_u8()?;
            if tag == TXIN_GEN_TAG {
                let height = r.read_varint()?;
                vin.push(TxIn {
                    amount: 0,
                    key_offsets: Vec::new(),
                    k_image: [0u8; 32],
                    coinbase_height: Some(height),
                });
                continue;
            }
            if tag != TXIN_TO_KEY_TAG {
                return Err(TxError::UnsupportedTxInTag(tag));
            }
            let amount = r.read_varint()?;
            let n_offsets = r.read_count(1)?;
            if n_offsets == 0 {
                return Err(TxError::InvalidLayout("key_offsets must not be empty"));
            }
            let mut key_offsets = Vec::with_capacity(n_offsets);
            for _ in 0..n_offsets {
                key_offsets.push(r.read_varint()?);
            }
            let k_image = r.read_key()?;
            vin.push(TxIn {
                amount,
                key_offsets,
                k_image,
                coinbase_height: None,
            });
        }
        let coinbase = vin.iter().any(|input| input.coinbase_height.is_some());

        // vout
        let n_vout = r.read_count(MIN_TXOUT_BYTES)?;
        if n_vout == 0 {
            return Err(TxError::InvalidLayout("vout must not be empty"));
        }
        let mut vout = Vec::with_capacity(n_vout);
        for _ in 0..n_vout {
            let amount = r.read_varint()?;
            let tag = r.read_u8()?;
            let target = match tag {
                TXOUT_TO_KEY_TAG => TxOutTarget::Key(r.read_key()?),
                TXOUT_TO_TAGGED_KEY_TAG => {
                    let key = r.read_key()?;
                    let view_tag = r.read_u8()?;
                    TxOutTarget::TaggedKey { key, view_tag }
                }
                other => return Err(TxError::UnsupportedTxOutTag(other)),
            };
            vout.push(TxOut { amount, target });
        }

        // extra
        let extra_len = r.read_varint()?;
        let extra_len = usize::try_from(extra_len).map_err(|_| TxError::InvalidVarint)?;
        let extra = r.read_bytes(extra_len)?.to_vec();

        // rct base
        let rct_type = r.read_u8()?;
        if rct_type == RCT_TYPE_NULL && coinbase {
            if r.remaining() != 0 {
                return Err(TxError::TrailingBytes);
            }
            return Ok(Transaction {
                version,
                unlock_time,
                vin,
                vout,
                extra,
                rct: RctSignatures {
                    txn_fee: 0,
                    ecdh_amounts: Vec::new(),
                    out_pk: Vec::new(),
                    bulletproofs_plus: Vec::new(),
                    clsags: Vec::new(),
                    pseudo_outs: Vec::new(),
                },
            });
        }
        if coinbase {
            return Err(TxError::InvalidLayout(
                "coinbase transaction must use RCT type 0",
            ));
        }
        if rct_type != RCT_TYPE_BULLETPROOF_PLUS {
            return Err(TxError::UnsupportedRctType(rct_type));
        }
        let txn_fee = r.read_varint()?;
        let mut ecdh_amounts = Vec::with_capacity(n_vout);
        for _ in 0..n_vout {
            let slice = r.read_bytes(8)?;
            let mut amount = [0u8; 8];
            amount.copy_from_slice(slice);
            ecdh_amounts.push(amount);
        }
        let mut out_pk = Vec::with_capacity(n_vout);
        for _ in 0..n_vout {
            out_pk.push(r.read_key()?);
        }

        // rct prunable
        let nbp = r.read_varint()?;
        let nbp = usize::try_from(nbp).map_err(|_| TxError::InvalidVarint)?;
        if nbp != 1 {
            return Err(TxError::InvalidLayout(
                "RCT type 6 requires exactly one Bulletproofs+ proof",
            ));
        }
        let mut bulletproofs_plus = Vec::with_capacity(nbp);
        for _ in 0..nbp {
            bulletproofs_plus.push(read_bulletproof_plus(&mut r)?);
        }
        let Some(proof) = bulletproofs_plus.first() else {
            return Err(TxError::InvalidLayout(
                "RCT type 6 requires exactly one Bulletproofs+ proof",
            ));
        };
        let Some(max_amounts) = bp_plus_max_amounts(proof) else {
            return Err(TxError::InvalidLayout(
                "Bulletproofs+ proof has an invalid number of rounds",
            ));
        };
        if max_amounts < n_vout {
            return Err(TxError::InvalidLayout(
                "Bulletproofs+ proof covers fewer outputs than vout",
            ));
        }

        let ring_size = vin[0].key_offsets.len();
        if vin.iter().any(|i| i.key_offsets.len() != ring_size) {
            return Err(TxError::InvalidLayout("inputs must share one ring size"));
        }
        let mut clsags = Vec::with_capacity(n_vin);
        for _ in 0..n_vin {
            let mut s = Vec::with_capacity(ring_size);
            for _ in 0..ring_size {
                s.push(r.read_key()?);
            }
            let c1 = r.read_key()?;
            let d = r.read_key()?;
            clsags.push(ClsagSig { s, c1, d });
        }
        let mut pseudo_outs = Vec::with_capacity(n_vin);
        for _ in 0..n_vin {
            pseudo_outs.push(r.read_key()?);
        }

        if r.remaining() != 0 {
            return Err(TxError::TrailingBytes);
        }

        Ok(Transaction {
            version,
            unlock_time,
            vin,
            vout,
            extra,
            rct: RctSignatures {
                txn_fee,
                ecdh_amounts,
                out_pk,
                bulletproofs_plus,
                clsags,
                pseudo_outs,
            },
        })
    }

    /// `keccak256(serialize_prefix())`.
    pub fn transaction_prefix_hash(&self) -> [u8; 32] {
        keccak256(&self.serialize_prefix())
    }

    /// `keccak256(serialize_rct_base())`.
    pub fn rct_base_hash(&self) -> [u8; 32] {
        keccak256(&self.serialize_rct_base())
    }

    /// `keccak256(serialize_rct_prunable())`.
    pub fn rct_prunable_hash(&self) -> [u8; 32] {
        keccak256(&self.serialize_rct_prunable())
    }

    /// `keccak256(prefix_hash ‖ base_hash ‖ prunable_hash)` — the transaction hash / txid
    /// (bytes in natural order; use [`Transaction::txid`] for lowercase hex).
    pub fn transaction_hash(&self) -> [u8; 32] {
        // v2 transactions hash three part hashes. For an RCT-null coinbase
        // transaction the prunable part hash is the all-zero hash (not
        // keccak(empty)); see Monero `calculate_transaction_hash`.
        if self.is_coinbase() {
            let mut parts = [0u8; 96];
            parts[..32].copy_from_slice(&self.transaction_prefix_hash());
            parts[32..64].copy_from_slice(&self.rct_base_hash());
            return keccak256(&parts);
        }
        let mut parts = [0u8; 96];
        parts[..32].copy_from_slice(&self.transaction_prefix_hash());
        parts[32..64].copy_from_slice(&self.rct_base_hash());
        parts[64..].copy_from_slice(&self.rct_prunable_hash());
        keccak256(&parts)
    }

    /// `keccak256` of the flat (`serialize_proof`, no length counts) Bulletproofs+ fields
    /// of all proofs — `hashes[2]` inside `get_pre_mlsag_hash`.
    pub fn bulletproofs_plus_hash(&self) -> [u8; 32] {
        let mut flat = Vec::new();
        for proof in &self.rct.bulletproofs_plus {
            flat.extend_from_slice(&serialize_proof(proof));
        }
        keccak256(&flat)
    }

    /// The 32-byte message the CLSAGs sign (`get_pre_mlsag_hash` for RCT type 6):
    /// `keccak256(prefix_hash ‖ base_hash ‖ bulletproofs_plus_hash)`.
    pub fn clsag_message(&self) -> [u8; 32] {
        let mut parts = [0u8; 96];
        parts[..32].copy_from_slice(&self.transaction_prefix_hash());
        parts[32..64].copy_from_slice(&self.rct_base_hash());
        parts[64..].copy_from_slice(&self.bulletproofs_plus_hash());
        keccak256(&parts)
    }

    /// The txid as monerod prints it: lowercase hex of [`Transaction::transaction_hash`]
    /// in byte order (no reversal).
    pub fn txid(&self) -> String {
        hex::encode(self.transaction_hash())
    }
}

/// Parse one Bulletproofs+ proof (with varint L/R length prefixes) at the reader position.
fn read_bulletproof_plus(r: &mut Reader<'_>) -> Result<BulletproofPlus, TxError> {
    let start = r.pos;
    r.skip(BP_PLUS_HEADER_LEN)?;
    let n_l = r.read_varint()?;
    let n_l = usize::try_from(n_l).map_err(|_| TxError::InvalidVarint)?;
    if !(BP_PLUS_MIN_ROUNDS..=BP_PLUS_MAX_ROUNDS).contains(&n_l) {
        return Err(TxError::InvalidLayout(
            "Bulletproofs+ proof has an invalid number of rounds",
        ));
    }
    r.skip(n_l.checked_mul(32).ok_or(TxError::UnexpectedEof)?)?;
    let n_r = r.read_varint()?;
    let n_r = usize::try_from(n_r).map_err(|_| TxError::InvalidVarint)?;
    if n_r != n_l {
        return Err(TxError::InvalidLayout(
            "Bulletproofs+ L and R lengths differ",
        ));
    }
    r.skip(n_r.checked_mul(32).ok_or(TxError::UnexpectedEof)?)?;
    let end = r.pos;
    let slice = r.data.get(start..end).ok_or(TxError::UnexpectedEof)?;
    let proof = deserialize_proof_with_lengths(slice)?;
    Ok(proof)
}

/// Build the canonical tx-extra for a type-6 transaction: `0x01 ‖ R`, then, when
/// `additional_pubkeys` is non-empty, `0x04 ‖ varint(count) ‖ D_0 ‖ …`.
///
/// Additional pubkeys are only used when at least one destination is a subaddress and
/// there is more than one destination or a mix of standard and subaddress destinations
/// (see `crypto_core::monero_tx`). Nonce / payment-id fields are not emitted; use the
/// raw `Transaction::extra` if a tx needs them.
pub fn encode_extra(tx_pubkey: &[u8; 32], additional_pubkeys: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + additional_pubkeys.len() * 32 + 3);
    out.push(EXTRA_TAG_PUBKEY);
    out.extend_from_slice(tx_pubkey);
    if !additional_pubkeys.is_empty() {
        out.push(EXTRA_TAG_ADDITIONAL_PUBKEYS);
        push_varint(&mut out, additional_pubkeys.len() as u64);
        for key in additional_pubkeys {
            out.extend_from_slice(key);
        }
    }
    out
}

/// The public-key fields found in a transaction's extra section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtraPubkeys {
    /// The main transaction public key `R`, if the extra contains tag `0x01`.
    pub tx_pubkey: Option<[u8; 32]>,
    /// Additional per-output public keys `D_i` (tag `0x04`), in serialized order.
    pub additional_pubkeys: Vec<[u8; 32]>,
}

/// Walk a tx-extra byte string and extract the tx public key and additional public keys.
///
/// Known fields (padding `0x00`, pubkey `0x01`, nonce `0x02`, merge-mining `0x03`,
/// additional pubkeys `0x04`, mysterious-minergate `0xde`) are skipped or parsed;
/// anything else is [`TxError::UnsupportedExtraTag`]. Truncated fields are
/// [`TxError::UnexpectedEof`].
pub fn parse_extra_pubkeys(extra: &[u8]) -> Result<ExtraPubkeys, TxError> {
    let mut r = Reader::new(extra);
    let mut parsed = ExtraPubkeys::default();
    while r.remaining() > 0 {
        let tag = r.read_u8()?;
        match tag {
            EXTRA_TAG_PADDING => {}
            EXTRA_TAG_PUBKEY => {
                let key = r.read_key()?;
                if parsed.tx_pubkey.is_none() {
                    parsed.tx_pubkey = Some(key);
                }
            }
            EXTRA_TAG_NONCE | EXTRA_TAG_MERGE_MINING | EXTRA_TAG_MYSTERIOUS_MINERGATE => {
                let len = r.read_varint()?;
                let len = usize::try_from(len).map_err(|_| TxError::InvalidVarint)?;
                r.skip(len)?;
            }
            EXTRA_TAG_ADDITIONAL_PUBKEYS => {
                let count = r.read_count(32)?;
                for _ in 0..count {
                    parsed.additional_pubkeys.push(r.read_key()?);
                }
            }
            other => return Err(TxError::UnsupportedExtraTag(other)),
        }
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_core::monero_bp::verify_serialized;

    /// Mainnet RCT type-6 transaction
    /// `2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c`
    /// (monero-oxide `src/tests/vectors/transactions.json`, entry 2). 1 input,
    /// 4 outputs, 16-member ring, one Bulletproofs+ proof, extra = `0x01 ‖ R`.
    const TX6_KAT_HEX: &str = include_str!("../tests/data/tx6_kat.hex");

    /// monero-oxide `clsag_tx.json`: RCT type-6 tx with 2 inputs, 2 outputs,
    /// 16-member rings and extra = `0x01 ‖ R ‖ 0x02 ‖ nonce`.
    const CLSAG_TX_KAT_HEX: &str = include_str!("../tests/data/clsag_tx_kat.hex");

    fn hex_decode(text: &str) -> Vec<u8> {
        hex::decode(text.trim()).expect("valid hex fixture")
    }

    fn decode_hex32(text: &str) -> [u8; 32] {
        let bytes = hex::decode(text).expect("hex32");
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    #[test]
    fn coinbase_rct_null_parses_and_roundtrips() {
        // Regtest (fakechain) block 10 miner transaction from monerod 0.18.5.5:
        // version 2, txin_gen(height 10), one plaintext-amount output, RCT type 0.
        const COINBASE_HEX: &str = "024601ff0a01bfa880d0fdff0703a80fb9d4cd44cb1bcbed75f30a7575ca7a290d86446d3ead0cee33723502ae10e021010fd78025fc3a0280ccbddafa4b363ba328f2114b4a31e4cacfd3c7423402686a00";
        let raw = hex_decode(COINBASE_HEX);
        let tx = Transaction::deserialize(&raw).expect("coinbase must parse");
        assert!(tx.is_coinbase());
        assert_eq!(tx.version, 2);
        assert_eq!(tx.unlock_time, 70);
        assert_eq!(tx.vin.len(), 1);
        assert_eq!(tx.vin[0].coinbase_height, Some(10));
        assert_eq!(tx.vout.len(), 1);
        assert_eq!(tx.vout[0].amount, 35_183_734_559_807);
        assert!(tx.rct.out_pk.is_empty());
        assert!(tx.rct.ecdh_amounts.is_empty());
        // Prefix + one-byte RCT-type-null base, empty prunable part.
        assert_eq!(tx.serialize_prefix(), raw[..raw.len() - 1]);
        assert_eq!(tx.serialize_rct_base(), vec![RCT_TYPE_NULL]);
        assert!(tx.serialize_rct_prunable().is_empty());
        // The miner tx hash monerod reports for this block-10 coinbase.
        assert_eq!(
            tx.txid(),
            "7986fa4fb18a6956bdaad9c3f03aaed886c8461a76a2cb7392b19fe7cad18cb4"
        );
    }

    #[test]
    fn kat_mainnet_rct_type6_roundtrip() {
        let raw = hex_decode(TX6_KAT_HEX);
        let tx = Transaction::deserialize(&raw).expect("the mainnet KAT must parse");

        // Prefix fields.
        assert_eq!(tx.version, 2);
        assert_eq!(tx.unlock_time, 0);
        assert_eq!(tx.vin.len(), 1);
        assert_eq!(
            tx.vin[0].key_offsets,
            vec![
                69335894, 196970, 944776, 182182, 153476, 19025, 34112, 79728, 10242, 3266, 16917,
                36772, 8115, 4259, 5029, 4445
            ]
        );
        assert_eq!(
            tx.vin[0].k_image,
            decode_hex32("7f94e759b07b2c025ce22a57db0cb062bfd1f50f6086b14ca3742730c7fa9e5d")
        );
        assert_eq!(tx.vin[0].amount, 0);
        assert_eq!(tx.vout.len(), 4);
        let expected_out = [
            (
                "fcdf91296bb4560335835fda30804a7d8d200acfabe4e98a0c425d38556dac06",
                0x87u8,
            ),
            (
                "d66821247fe13266bad423e445ddd6a1b51a86198e38049e2c8039ab6d5dc8b4",
                0x85u8,
            ),
            (
                "93ae131b8c649288a9fb61ebffa8ecb0fababa8f5159286f895f5bed10bad638",
                0x86u8,
            ),
            (
                "8abfdfa2d445934fe750607f9654e02389c056644453c942d1841bbf418d94e2",
                0x20u8,
            ),
        ];
        for (out, (key, tag)) in tx.vout.iter().zip(expected_out.iter()) {
            assert_eq!(out.amount, 0);
            assert_eq!(out.target.key(), &decode_hex32(key));
            assert_eq!(out.target.view_tag(), Some(*tag));
        }
        assert_eq!(tx.extra.len(), 33);
        assert_eq!(tx.extra[0], EXTRA_TAG_PUBKEY);
        let extra = parse_extra_pubkeys(&tx.extra).expect("extra parses");
        assert_eq!(
            extra.tx_pubkey,
            Some(decode_hex32(
                "4004716b1c1ffb8447e0c1d27f147a4691ed393fdf2eadb225ebfd54ffdf872f"
            ))
        );
        assert!(extra.additional_pubkeys.is_empty());

        // RCT base.
        assert_eq!(tx.rct.txn_fee, 43_920_000);
        assert_eq!(
            tx.rct.ecdh_amounts,
            vec![
                [0x75, 0x65, 0x96, 0x94, 0x5c, 0xa3, 0x85, 0x24],
                [0x76, 0xb4, 0x56, 0xac, 0x3c, 0x99, 0x42, 0xc9],
                [0x78, 0xd0, 0xa3, 0xbc, 0xd9, 0xe6, 0xc2, 0x36],
                [0xef, 0xad, 0xcd, 0xf5, 0x4e, 0x6e, 0xd0, 0xdb],
            ]
        );
        let expected_out_pk = [
            "9c4bc6ac562b6859a40ad8f3bc85ca35c98badb4b4c5d43832f330d6fedb08e8",
            "f9e2acd339c648bf03957cb02aa69b8ab15326e3bbe1ce35df677306edabd89e",
            "5635f226a743068500e25028fbdbf1ea19d0921a27c8baec842b753080f407ee",
            "4b9a87f2c525e9bfb61fb4d14187c0577e799bf20e53a86359cb75f40ee4d291",
        ];
        for (actual, expected) in tx.rct.out_pk.iter().zip(expected_out_pk.iter()) {
            assert_eq!(actual, &decode_hex32(expected));
        }

        // RCT prunable: one Bulletproofs+ proof matching monero_bp's pinned fields.
        assert_eq!(tx.rct.bulletproofs_plus.len(), 1);
        let proof = &tx.rct.bulletproofs_plus[0];
        assert_eq!(
            proof.a,
            decode_hex32("7c2b59e7278c94b6296dee9ac65ed5ccf61a77ba4f1b3edfb13c5d02748763b2")
        );
        assert_eq!(
            proof.a1,
            decode_hex32("3a6bac2f6a891b474d55b625030b35f9b7b564e747afd4cb8e1ce830a9bc59fd")
        );
        assert_eq!(
            proof.b,
            decode_hex32("6e146443965494f94a8433de054080fcb71f8d48803598cc91db3c7b3fd190ea")
        );
        assert_eq!(proof.l.len(), 8);
        assert_eq!(proof.r.len(), 8);
        assert_eq!(
            proof.l[0],
            decode_hex32("7178983179f1ba2ffb030d577638001b58f5e621b4723e5b0bd0853fb430113d")
        );
        assert_eq!(
            proof.r[7],
            decode_hex32("a3e5a745a7f32e6b2135a75f71117e2947c99647f14702417a9a76f6130b5d62")
        );
        // The proof really verifies against the parsed outPk commitments.
        assert!(verify_serialized(proof, &tx.rct.out_pk));

        // CLSAG: 16 s-responses (ring size), c1, D; pseudo-out.
        assert_eq!(tx.rct.clsags.len(), 1);
        assert_eq!(tx.rct.clsags[0].s.len(), 16);
        assert_eq!(
            tx.rct.clsags[0].s[0],
            decode_hex32("fd149a606061709a86253c3c2a30c8ccc0e2b5ee636bda81973b011fa8b96e0f")
        );
        assert_eq!(
            tx.rct.clsags[0].s[15],
            decode_hex32("992ca59657da958b48d21d12ae0a93a68596b72c6cc826fd8e079de67b053902")
        );
        assert_eq!(
            tx.rct.clsags[0].c1,
            decode_hex32("6a24c5dcea4875f16cd0722352424493647f7ad3b3148bcdf6c8504c25bbbb07")
        );
        assert_eq!(
            tx.rct.clsags[0].d,
            decode_hex32("a8b01a6352cb602a1964c02e7e10601644cee41c2bdbb39a9687fdd78dca9197")
        );
        assert_eq!(
            tx.rct.pseudo_outs,
            vec![decode_hex32(
                "26312d076b9e7a4e5b0324e305b99bb1c3ea40bd2296de41f2fc43f668e1a9fb"
            )]
        );

        // Byte-identical round-trip.
        assert_eq!(tx.serialize(), raw);

        // Hashes: txid and CLSAG message are the values recorded by monero-oxide.
        assert_eq!(
            tx.txid(),
            "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c"
        );
        assert_eq!(
            hex::encode(tx.clsag_message()),
            "9c13c702e03b54a3000a008e4deb1763d7e232c3378bf928df1e2e976f5ba9c5"
        );
        // The tx hash is the hash of the three part-hashes, not the blob hash.
        assert_ne!(
            tx.transaction_hash().to_vec(),
            keccak256(&raw).to_vec(),
            "v2 txid must not equal keccak256(full blob)"
        );
    }

    #[test]
    fn kat_clsag_tx_type6_roundtrip() {
        let raw = hex_decode(CLSAG_TX_KAT_HEX);
        let tx = Transaction::deserialize(&raw).expect("clsag_tx vector must parse");
        assert_eq!(tx.version, 2);
        assert_eq!(tx.vin.len(), 2);
        assert_eq!(tx.vout.len(), 2);
        assert_eq!(tx.vin[0].key_offsets.len(), 16);
        assert_eq!(tx.vin[1].key_offsets.len(), 16);
        assert_eq!(
            tx.vin[0].key_offsets,
            vec![2, 1, 2, 1, 1, 1, 1, 3, 2, 1, 12, 2, 1, 6, 1, 3]
        );
        assert_eq!(tx.vout[0].target.view_tag(), Some(0xcf));
        assert_eq!(tx.vout[1].target.view_tag(), Some(0x7e));
        assert_eq!(tx.rct.txn_fee, 2_605_200_000);
        assert_eq!(tx.rct.clsags.len(), 2);
        assert_eq!(tx.rct.clsags[0].s.len(), 16);
        assert_eq!(tx.rct.pseudo_outs.len(), 2);
        assert_eq!(tx.rct.bulletproofs_plus.len(), 1);
        assert!(verify_serialized(
            &tx.rct.bulletproofs_plus[0],
            &tx.rct.out_pk
        ));

        // extra = 0x01 ‖ R ‖ 0x02(nonce, len 9) ‖ bytes.
        assert_eq!(tx.extra.len(), 44);
        let extra = parse_extra_pubkeys(&tx.extra).expect("extra parses");
        assert_eq!(
            extra.tx_pubkey,
            Some(decode_hex32(
                "a57c93fb0ca77ab96b7dfd7380c4842d1e58c055430e0d425cd1c76c578cca39"
            ))
        );
        assert!(extra.additional_pubkeys.is_empty());

        assert_eq!(tx.serialize(), raw);
        assert_eq!(tx.txid().len(), 64);
        // The txid is the hex of the 32-byte hash (lowercase).
        assert_eq!(tx.txid(), hex::encode(tx.transaction_hash()));
    }

    #[test]
    fn extra_encode_and_parse_roundtrip() {
        let r = decode_hex32("1111111111111111111111111111111111111111111111111111111111111111");
        let d0 = decode_hex32("2222222222222222222222222222222222222222222222222222222222222222");
        let d1 = decode_hex32("3333333333333333333333333333333333333333333333333333333333333333");
        let extra = encode_extra(&r, &[d0, d1]);
        // 0x01 + 32 + 0x04 + count(2) + 64
        assert_eq!(extra.len(), 1 + 32 + 1 + 1 + 64);
        assert_eq!(extra[0], EXTRA_TAG_PUBKEY);
        assert_eq!(extra[33], EXTRA_TAG_ADDITIONAL_PUBKEYS);
        assert_eq!(extra[34], 2);
        let parsed = parse_extra_pubkeys(&extra).expect("roundtrip");
        assert_eq!(parsed.tx_pubkey, Some(r));
        assert_eq!(parsed.additional_pubkeys, vec![d0, d1]);
        // No additional keys → no 0x04 field.
        let plain = encode_extra(&r, &[]);
        assert_eq!(plain.len(), 33);
        assert!(
            parse_extra_pubkeys(&plain)
                .expect("plain parse")
                .additional_pubkeys
                .is_empty()
        );
        // Padding + nonce fields are skipped.
        let mut with_fields = vec![0u8, 0u8];
        with_fields.push(EXTRA_TAG_PUBKEY);
        with_fields.extend_from_slice(&r);
        with_fields.push(EXTRA_TAG_NONCE);
        with_fields.push(3);
        with_fields.extend_from_slice(&[9, 8, 7]);
        let parsed = parse_extra_pubkeys(&with_fields).expect("fields parse");
        assert_eq!(parsed.tx_pubkey, Some(r));
    }

    #[test]
    fn builder_roundtrip_and_validation() {
        let raw = hex_decode(TX6_KAT_HEX);
        let source = Transaction::deserialize(&raw).expect("KAT parses");

        // Rebuild from parts via the builder helper and assert the same bytes.
        let rebuilt = Transaction::new(
            source.unlock_time,
            source.vin.clone(),
            source.vout.clone(),
            source.extra.clone(),
        )
        .with_rct_signatures(source.rct.clone())
        .expect("source rct is valid");
        assert_eq!(rebuilt, source);
        assert_eq!(rebuilt.serialize_checked().expect("checked"), raw);

        // An empty RCT payload is rejected by validate.
        let empty = Transaction::new(0, source.vin.clone(), source.vout.clone(), Vec::new());
        assert_eq!(
            empty.validate().err(),
            Some(TxError::InvalidLayout(
                "ecdhInfo count must equal vout count"
            ))
        );

        // A wrong output count in outPk is rejected.
        let mut bad = source.clone();
        bad.rct.out_pk.pop();
        assert_eq!(
            bad.validate().err(),
            Some(TxError::InvalidLayout("outPk count must equal vout count"))
        );

        // A wrong ring size on the CLSAG is rejected.
        let mut bad = source.clone();
        bad.rct.clsags[0].s.pop();
        assert_eq!(
            bad.validate().err(),
            Some(TxError::InvalidLayout(
                "CLSAG signature length must equal the ring size"
            ))
        );
    }

    #[test]
    fn overlong_varints_are_rejected() {
        for bad in [
            &[0x80u8, 0x00][..],
            &[0x80, 0x80, 0x00],
            &[0xff, 0x80, 0x00],
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
            &[0xff; 10],
            &[0x80; 11],
        ] {
            let mut r = Reader::new(bad);
            assert_eq!(
                r.read_varint(),
                Err(TxError::InvalidVarint),
                "non-canonical varint {bad:02x?} must be rejected"
            );
        }
        // Canonical encodings still decode (including the max u64).
        let mut r = Reader::new(&[0x80, 0x01]);
        assert_eq!(r.read_varint(), Ok(128));
        let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        let mut r = Reader::new(&max);
        assert_eq!(r.read_varint(), Ok(u64::MAX));

        // A full transaction with an overlong `unlock_time` (0x80 0x00 for 0)
        // must be rejected.
        let raw = hex_decode(TX6_KAT_HEX);
        assert_eq!(raw[0], 2);
        assert_eq!(raw[1], 0);
        let mut overlong = vec![0x02, 0x80, 0x00];
        overlong.extend_from_slice(&raw[2..]);
        assert_eq!(
            Transaction::deserialize(&overlong),
            Err(TxError::InvalidVarint)
        );
    }

    #[test]
    fn deserialize_rejects_malformed_input() {
        let raw = hex_decode(TX6_KAT_HEX);

        // Truncated at every prefix length must error, never panic.
        for cut in [0usize, 1, 2, 3, 100, raw.len() / 2, raw.len() - 1] {
            let res = Transaction::deserialize(&raw[..cut]);
            assert!(res.is_err(), "truncated at {cut} must fail");
        }
        // Trailing byte.
        let mut with_trailing = raw.clone();
        with_trailing.push(0);
        assert_eq!(
            Transaction::deserialize(&with_trailing),
            Err(TxError::TrailingBytes)
        );
        // Version 1 in the first byte.
        let mut wrong_version = raw.clone();
        wrong_version[0] = 1;
        assert_eq!(
            Transaction::deserialize(&wrong_version),
            Err(TxError::UnsupportedVersion(1))
        );
        // rct type byte sits at the start of the base section; the prefix ends at 256
        // for this fixture (verified by the parser offsets / roundtrip).
        let mut wrong_type = raw.clone();
        let base_start = source_prefix_len(&raw);
        wrong_type[base_start] = 5;
        assert_eq!(
            Transaction::deserialize(&wrong_type),
            Err(TxError::UnsupportedRctType(5))
        );
        // Bad output variant tag: first vout tag is at offset 83 in this fixture.
        let mut wrong_out_tag = raw.clone();
        wrong_out_tag[83] = 0x09;
        assert_eq!(
            Transaction::deserialize(&wrong_out_tag),
            Err(TxError::UnsupportedTxOutTag(0x09))
        );
        // Bad input variant tag: offset 3.
        let mut wrong_in_tag = raw.clone();
        wrong_in_tag[3] = 0x01;
        assert_eq!(
            Transaction::deserialize(&wrong_in_tag),
            Err(TxError::UnsupportedTxInTag(0x01))
        );
    }

    /// Length of the prefix section of a valid fixture: parse a lenient cursor through
    /// version/unlock/vin/vout/extra so the test does not hard-code an offset that
    /// could silently drift.
    fn source_prefix_len(raw: &[u8]) -> usize {
        let mut pos = 0usize;
        fn varint(raw: &[u8], pos: &mut usize) -> u64 {
            let mut v = 0u64;
            let mut shift = 0u32;
            loop {
                let b = raw[*pos];
                *pos += 1;
                v |= u64::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    return v;
                }
                shift += 7;
            }
        }
        varint(raw, &mut pos); // version
        varint(raw, &mut pos); // unlock_time
        let n_vin = varint(raw, &mut pos);
        for _ in 0..n_vin {
            pos += 1; // tag
            varint(raw, &mut pos); // amount
            let n_off = varint(raw, &mut pos);
            for _ in 0..n_off {
                varint(raw, &mut pos);
            }
            pos += 32; // k_image
        }
        let n_vout = varint(raw, &mut pos);
        for _ in 0..n_vout {
            varint(raw, &mut pos); // amount
            let tag = raw[pos];
            pos += 1;
            pos += 32;
            if tag == TXOUT_TO_TAGGED_KEY_TAG {
                pos += 1;
            }
        }
        let extra_len = varint(raw, &mut pos) as usize;
        pos += extra_len;
        pos
    }
}
