//! Monero output / stealth construction (the "format" layer above [`crate::monero`]).
//!
//! This is a from-scratch port of the recipient-facing crypto of
//! `monero-project/monero`:
//!
//! * `src/crypto/crypto.cpp`: `generate_key_derivation`, `derivation_to_scalar`,
//!   `derive_public_key`, `derive_view_tag`;
//! * `src/device/device_default.cpp`: `get_subaddress_secret_key`,
//!   `get_subaddress_spend_public_key`, `get_subaddress`,
//!   `generate_output_ephemeral_keys`;
//! * `src/cryptonote_core/cryptonote_tx_utils.cpp`: `construct_tx_with_tx_key`
//!   (the single-subaddress / additional-tx-pubkey rules);
//! * `src/ringct/rctOps.cpp`: `genCommitmentMask`, `genAmountEncodingFactor`,
//!   `ecdhEncode` / `ecdhDecode` (v2 short-amount form);
//! * `src/ringct/rctSigs.cpp`: `decodeRct`.
//!
//! Everything here is pure: no RNG is called inside, the caller supplies the
//! transaction secret `r` (and, for the multi-destination / additional-pubkey
//! case, the per-output secrets `s_i`). Scalars are canonical little-endian
//! ed25519 scalars; points are 32-byte compressed ed25519 encodings exactly as
//! Monero's `crypto::public_key` / `rct::key`. Varints are Monero's LEB128
//! (`tools::write_varint`), never Bitcoin's CompactSize.
//!
//! ## Definitions (must match monerod byte for byte)
//!
//! * **Key derivation** (sender, given recipient view public key `A` and tx
//!   secret `r`; recipient, given tx public key `R` and view secret `a`):
//!   `der = 8·r·A = 8·a·R` (Monero's `generate_key_derivation` multiplies by
//!   the cofactor after the scalar mult). For a subaddress with spend public
//!   key `B_sub` and view public key `A_sub = a·B_sub`, the same formula on
//!   `A_sub` (sender) / on the output's tx public key (recipient) applies.
//! * **Output scalar** (`derivation_to_scalar`): `Hs(der_bytes ‖ varint(i))`,
//!   where `i` is the output index in the transaction and `Hs(m) =
//!   keccak256(m) mod l`.
//! * **One-time output key** (`derive_public_key`):
//!   `K = Hs(der ‖ varint(i))·G + B` (recipient spend public key `B`).
//! * **View tag** (`derive_view_tag`, HF16+): `view_tag =
//!   keccak256("view_tag" ‖ der_bytes ‖ varint(i))[0]`. This is *not* the
//!   first byte of `Hs(der ‖ varint(i))` — upstream hashes a separate
//!   domain-separated preimage (salt `"view_tag"`, 8 bytes, no NUL).
//! * **Subaddress spend public key** (`get_subaddress_spend_public_key`):
//!   for `(major, minor) == (0, 0)` it is the account spend public key `B`;
//!   otherwise `m = Hs("SubAddr\0" ‖ a ‖ major_le32 ‖ minor_le32)` and
//!   `B_sub = B + m·G` — note this needs the account **view secret** `a`
//!   (the upstream function reads the view secret key), not the view public
//!   key. The matching subaddress view public key is `A_sub = a·B_sub`
//!   (`get_subaddress`).
//! * **Commitment mask** (`genCommitmentMask`): `mask =
//!   Hs("commitment_mask" ‖ amount_key)` where `amount_key =
//!   Hs(der ‖ varint(i))` (the same scalar that derives `K`).
//! * **Encrypted amount** (`ecdhEncode` v2 / `ecdhInfo[i].amount` for RCT
//!   types 4/5/6): `amount_le_u64 XOR keccak256("amount" ‖
//!   amount_key)[0..8]`. Only those 8 bytes are serialized; the rest of the
//!   32-byte ecdh `amount` field is zero.
//! * **Decoding** (`decodeRct` + `ecdhDecode`): recompute `amount_key`, the
//!   mask and the XOR factor from `der` and `i`, recover the `u64`, and
//!   accept only if `mask·G + amount·H` equals the transaction's commitment
//!   `outPk[i]`. The commitment alone does **not** determine the amount
//!   (that would be a 64-bit discrete logarithm); Monero carries the 8-byte
//!   ciphertext in `rct_signatures.ecdhInfo[i].amount`.
//!
//! ## Transaction-public-key rules (`construct_tx_with_tx_key`)
//!
//! * All destinations standard: main tx pubkey `R = r·G`; every output uses
//!   `der = 8·r·A_i`.
//! * A single destination and it is a subaddress: main tx pubkey
//!   `R = r·B_sub` (so recipient `8·a·R = 8·r·A_sub`); no additional keys.
//! * Otherwise, if any destination is a subaddress (mixed, or more than one
//!   subaddress destination): main `R = r·G`, **and** every output `i` gets
//!   an additional tx pubkey in the extra section: `D_i = s_i·G` for a
//!   standard destination, `D_i = s_i·B_sub` for a subaddress destination,
//!   with a fresh caller-supplied secret `s_i`. The output key uses
//!   `der_i = 8·s_i·A_i` (subaddress `A_i = a·B_sub`); the recipient tries
//!   the main derivation first and then each `8·a·D_i`.
//! * Change back to the sender: `der = 8·a·R` using the sender's own view
//!   secret `a` and the main tx pubkey `R` (or the same additional-key rule
//!   when the change address is a subaddress in a multi-destination tx).

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;

use crate::hash::keccak256;
use crate::monero::{Commitment, keccak256_to_scalar};

/// Salt of `derive_view_tag`, 8 bytes, no trailing NUL (`"view_tag"`).
const VIEW_TAG_SALT: &[u8; 8] = b"view_tag";
/// `config::HASH_KEY_SUBADDRESS` copied with `sizeof` = `"SubAddr\0"` (8 bytes).
const SUBADDRESS_SALT: &[u8; 8] = b"SubAddr\0";
/// `"commitment_mask"` (15 bytes) in `genCommitmentMask`.
const COMMITMENT_MASK_SALT: &[u8; 15] = b"commitment_mask";
/// `"amount"` (6 bytes) in `genAmountEncodingFactor`.
const AMOUNT_SALT: &[u8; 6] = b"amount";

/// Append Monero's varint encoding of `value` (LEB128, `tools::write_varint`).
fn push_varint(out: &mut Vec<u8>, mut value: u64) {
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

/// `der = 8·r·A` (Monero's `generate_key_derivation`): multiply the recipient
/// view public key by the tx secret scalar, then clear the cofactor.
pub fn generate_key_derivation(recipient_view_pub: &EdwardsPoint, r: &Scalar) -> EdwardsPoint {
    (recipient_view_pub * r).mul_by_cofactor()
}

/// `Hs(der_bytes ‖ varint(index))` (Monero's `derivation_to_scalar`).
pub fn derivation_scalar(der: &EdwardsPoint, index: usize) -> Scalar {
    let mut preimage = Vec::with_capacity(32 + 10);
    preimage.extend_from_slice(&der.compress().to_bytes());
    push_varint(&mut preimage, index as u64);
    keccak256_to_scalar(&preimage)
}

/// `keccak256("view_tag" ‖ der_bytes ‖ varint(index))[0]` (`derive_view_tag`).
pub fn derive_view_tag(der: &EdwardsPoint, index: usize) -> u8 {
    let mut preimage = Vec::with_capacity(VIEW_TAG_SALT.len() + 32 + 10);
    preimage.extend_from_slice(VIEW_TAG_SALT);
    preimage.extend_from_slice(&der.compress().to_bytes());
    push_varint(&mut preimage, index as u64);
    keccak256(&preimage)[0]
}

/// `K = Hs(der ‖ varint(index))·G + B` and its view tag (`derive_public_key` +
/// `derive_view_tag`).
pub fn derive_output_key(
    der: &EdwardsPoint,
    index: usize,
    spend_pub: &EdwardsPoint,
) -> (EdwardsPoint, u8) {
    let key = ED25519_BASEPOINT_POINT * derivation_scalar(der, index) + spend_pub;
    (key, derive_view_tag(der, index))
}

/// `m = Hs("SubAddr\0" ‖ a ‖ major_le32 ‖ minor_le32)` (`get_subaddress_secret_key`).
///
/// `major`/`minor` are encoded as little-endian `u32`, matching upstream's
/// `SWAP32LE`. Returns `None` only for `(0, 0)`, which has no subaddress
/// secret (the primary address is used).
pub fn subaddress_secret(view_secret: &Scalar, major: u32, minor: u32) -> Option<Scalar> {
    if major == 0 && minor == 0 {
        return None;
    }
    let mut preimage = Vec::with_capacity(SUBADDRESS_SALT.len() + 32 + 8);
    preimage.extend_from_slice(SUBADDRESS_SALT);
    preimage.extend_from_slice(&view_secret.to_bytes());
    preimage.extend_from_slice(&major.to_le_bytes());
    preimage.extend_from_slice(&minor.to_le_bytes());
    Some(keccak256_to_scalar(&preimage))
}

/// `B_sub = B + Hs("SubAddr\0" ‖ a ‖ major_le32 ‖ minor_le32)·G`
/// (`get_subaddress_spend_public_key`).
///
/// `a` is the account **view secret** scalar; `spend_pub` is the account spend
/// public key `B`. `(0, 0)` returns `spend_pub` unchanged, as upstream does.
pub fn derive_subaddress_spend_pub(
    view_secret: &Scalar,
    spend_pub: &EdwardsPoint,
    major: u32,
    minor: u32,
) -> EdwardsPoint {
    match subaddress_secret(view_secret, major, minor) {
        None => *spend_pub,
        Some(m) => ED25519_BASEPOINT_POINT * m + spend_pub,
    }
}

/// The subaddress view public key `A_sub = a·B_sub` (`get_subaddress`).
pub fn derive_subaddress_view_pub(
    view_secret: &Scalar,
    subaddress_spend_pub: &EdwardsPoint,
) -> EdwardsPoint {
    subaddress_spend_pub * view_secret
}

/// `Hs("commitment_mask" ‖ amount_key)` (`rct::genCommitmentMask`).
pub fn commitment_mask(amount_key: &Scalar) -> Scalar {
    let mut preimage = Vec::with_capacity(COMMITMENT_MASK_SALT.len() + 32);
    preimage.extend_from_slice(COMMITMENT_MASK_SALT);
    preimage.extend_from_slice(&amount_key.to_bytes());
    keccak256_to_scalar(&preimage)
}

/// First 8 bytes of `keccak256("amount" ‖ amount_key)`
/// (`rct::genAmountEncodingFactor`).
pub fn amount_encryption_factor(amount_key: &Scalar) -> [u8; 8] {
    let mut preimage = Vec::with_capacity(AMOUNT_SALT.len() + 32);
    preimage.extend_from_slice(AMOUNT_SALT);
    preimage.extend_from_slice(&amount_key.to_bytes());
    let hash = keccak256(&preimage);
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash[..8]);
    out
}

/// The 8-byte `ecdhInfo[i].amount` wire value for a v2 (short amount) output:
/// `amount.to_le_bytes() XOR amount_encryption_factor(amount_key)`.
pub fn encrypt_amount(amount_key: &Scalar, amount: u64) -> [u8; 8] {
    let mut out = amount.to_le_bytes();
    let factor = amount_encryption_factor(amount_key);
    for (byte, mask) in out.iter_mut().zip(factor.iter()) {
        *byte ^= *mask;
    }
    out
}

/// Decrypt the 8-byte `ecdhInfo[i].amount` value (without checking the
/// commitment).
pub fn decrypt_amount(amount_key: &Scalar, ecdh_amount: [u8; 8]) -> u64 {
    let mut out = ecdh_amount;
    let factor = amount_encryption_factor(amount_key);
    for (byte, mask) in out.iter_mut().zip(factor.iter()) {
        *byte ^= *mask;
    }
    u64::from_le_bytes(out)
}

/// The Pedersen commitment mask for output `index` of a derivation.
pub fn output_mask(der: &EdwardsPoint, index: usize) -> Scalar {
    commitment_mask(&derivation_scalar(der, index))
}

/// Everything a sender needs for one output: key, view tag, commitment, and
/// the values that go into the RCT signature (`mask`, `ecdhInfo.amount`).
#[derive(Clone, PartialEq)]
pub struct OutputKeys {
    /// Compressed one-time output key `K` (`txout_to_tagged_key.key`).
    pub key: [u8; 32],
    /// View tag (`txout_to_tagged_key.view_tag`).
    pub view_tag: u8,
    /// Compressed Pedersen commitment `C = mask·G + amount·H` (`rct.outPk[i]`).
    pub amount_commitment: [u8; 32],
    /// Commitment mask `Hs("commitment_mask" ‖ Hs(der ‖ varint(index)))`.
    pub mask: Scalar,
    /// 8-byte encrypted amount as serialized in `ecdhInfo[i].amount` for
    /// RCT types 4/5/6.
    pub ecdh_amount: [u8; 8],
}

impl std::fmt::Debug for OutputKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `mask` is the secret commitment blinding factor; never render it
        // (nor the encrypted amount, which is key-equivalent for this output).
        f.debug_struct("OutputKeys")
            .field("key", &hex::encode(self.key))
            .field("view_tag", &self.view_tag)
            .field("amount_commitment", &hex::encode(self.amount_commitment))
            .field("mask", &"<redacted>")
            .field("ecdh_amount", &"<redacted>")
            .finish()
    }
}

impl OutputKeys {
    /// Decompress `key`; `None` if the bytes are not a valid ed25519 point.
    pub fn key_point(&self) -> Option<EdwardsPoint> {
        curve25519_dalek::edwards::CompressedEdwardsY(self.key).decompress()
    }

    /// Decompress `amount_commitment`; `None` if the bytes are not a valid
    /// ed25519 point.
    pub fn commitment_point(&self) -> Option<EdwardsPoint> {
        curve25519_dalek::edwards::CompressedEdwardsY(self.amount_commitment).decompress()
    }
}

/// Build the output keys, commitment, mask and encrypted amount for output
/// `index` of the transaction with key derivation `der`.
///
/// `der` is `generate_key_derivation(&destination_view_pub, &tx_secret)` (or,
/// for an additional-tx-pubkey output, with that output's secret `s_i`).
pub fn construct_output(
    der: &EdwardsPoint,
    index: usize,
    spend_pub: &EdwardsPoint,
    amount: u64,
) -> OutputKeys {
    let amount_key = derivation_scalar(der, index);
    let (key, view_tag) = derive_output_key(der, index, spend_pub);
    let mask = commitment_mask(&amount_key);
    let commitment = Commitment::new(mask, amount).calculate();
    let ecdh_amount = encrypt_amount(&amount_key, amount);
    OutputKeys {
        key: key.compress().to_bytes(),
        view_tag,
        amount_commitment: commitment.compress().to_bytes(),
        mask,
        ecdh_amount,
    }
}

/// Decode a v2 (RCT type 4/5/6) output amount and check it against the
/// transaction's commitment (`decodeRct` + `ecdhDecode`).
///
/// `der` is the recipient's derivation (`8·a·R`, or `8·a·D_i` for an
/// additional tx pubkey), `index` the output index, `ecdh_amount` the 8-byte
/// `rct_signatures.ecdhInfo[index].amount`, and `amount_commitment` the
/// `rct_signatures.outPk[index].mask` point. Returns `Some(amount)` only when
/// `mask·G + amount·H == commitment`; `None` if the ciphertext or derivation
/// is wrong for this output.
pub fn decode_amount(
    der: &EdwardsPoint,
    index: usize,
    ecdh_amount: [u8; 8],
    amount_commitment: &EdwardsPoint,
) -> Option<u64> {
    let amount_key = derivation_scalar(der, index);
    let mask = commitment_mask(&amount_key);
    let amount = decrypt_amount(&amount_key, ecdh_amount);
    let expected = Commitment::new(mask, amount).calculate();
    (expected == *amount_commitment).then_some(amount)
}

/// A destination address: the two public keys plus the subaddress flag that
/// selects the tx-pubkey rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Destination {
    /// Spend public key (`B` for a standard address, `B_sub` for a subaddress).
    pub spend: EdwardsPoint,
    /// View public key (`A = a·G` for a standard address, `A_sub = a·B_sub`
    /// for a subaddress).
    pub view: EdwardsPoint,
    /// Whether this is a subaddress (drives [`tx_pubkey_for_single`] and
    /// [`additional_tx_pubkey`]).
    pub is_subaddress: bool,
}

impl Destination {
    /// A standard account address from its spend and view public keys.
    pub fn standard(spend: EdwardsPoint, view: EdwardsPoint) -> Self {
        Self {
            spend,
            view,
            is_subaddress: false,
        }
    }

    /// A subaddress of an account: its spend public key is derived from the
    /// account view secret, and its view public key is `a·B_sub`.
    ///
    /// Per Monero (`get_subaddress`), subaddress index `(0, 0)` is the
    /// account's primary address, so this returns the standard address
    /// (`spend = account_spend_pub`, `view = a·G`, `is_subaddress = false`)
    /// rather than a "subaddress" carrying the base spend key.
    pub fn subaddress(
        view_secret: &Scalar,
        account_spend_pub: &EdwardsPoint,
        major: u32,
        minor: u32,
    ) -> Self {
        if major == 0 && minor == 0 {
            return Self {
                spend: *account_spend_pub,
                view: ED25519_BASEPOINT_POINT * view_secret,
                is_subaddress: false,
            };
        }
        let spend = derive_subaddress_spend_pub(view_secret, account_spend_pub, major, minor);
        let view = derive_subaddress_view_pub(view_secret, &spend);
        Self {
            spend,
            view,
            is_subaddress: true,
        }
    }
}

/// `R = r·G` (standard transaction public key).
pub fn tx_pubkey(r: &Scalar) -> EdwardsPoint {
    ED25519_BASEPOINT_POINT * r
}

/// `R = r·B_sub` — the main tx pubkey when the only destination is a
/// subaddress (`construct_tx_with_tx_key`: "single-destination transfer to a
/// subaddress, we set the tx pubkey to R=s*D").
pub fn subaddress_tx_pubkey(r: &Scalar, subaddress_spend_pub: &EdwardsPoint) -> EdwardsPoint {
    subaddress_spend_pub * r
}

/// Per-output additional tx pubkey (multi-destination transfers that include
/// at least one subaddress): `D_i = s_i·G` for a standard destination,
/// `D_i = s_i·B_sub` for a subaddress destination.
pub fn additional_tx_pubkey(
    s: &Scalar,
    destination_spend_pub: &EdwardsPoint,
    is_subaddress: bool,
) -> EdwardsPoint {
    if is_subaddress {
        destination_spend_pub * s
    } else {
        ED25519_BASEPOINT_POINT * s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::edwards::CompressedEdwardsY;

    fn scalar_from_hex(s: &str) -> Scalar {
        let v = hex::decode(s).expect("hex");
        let mut b = [0u8; 32];
        b.copy_from_slice(&v);
        Scalar::from_canonical_bytes(b)
            .into_option()
            .expect("scalar")
    }

    fn point_from_hex(s: &str) -> EdwardsPoint {
        let v = hex::decode(s).expect("hex");
        let mut b = [0u8; 32];
        b.copy_from_slice(&v);
        CompressedEdwardsY(b).decompress().expect("point")
    }

    #[test]
    fn derivation_sender_and_recipient_agree() {
        let a = scalar_from_hex("9df81dd2e369004d3737850e4f0abaf2111720f270b174acf8e08547e41afb0b");
        let b = scalar_from_hex("25f7339ce03a0206129c0bdd78396f80bf28183ccd16084d4ab1cbaf74f0c204");
        let r = scalar_from_hex("650c8038e5c6f1c533cacc1713ac27ef3ec70d7feedde0c5b37556d915b4460c");
        let view_pub = ED25519_BASEPOINT_POINT * a;
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        let tx_pub = tx_pubkey(&r);

        let der_sender = generate_key_derivation(&view_pub, &r);
        let der_recipient = generate_key_derivation(&tx_pub, &a);
        assert_eq!(der_sender.compress(), der_recipient.compress());
        assert_eq!(
            der_sender,
            (ED25519_BASEPOINT_POINT * (a * r)).mul_by_cofactor()
        );

        let out = construct_output(&der_sender, 3, &spend_pub, 123_456_789);
        let k = ED25519_BASEPOINT_POINT * derivation_scalar(&der_recipient, 3) + spend_pub;
        assert_eq!(out.key, k.compress().to_bytes());
        assert_eq!(out.key_point(), Some(k));
        assert_eq!(out.view_tag, derive_view_tag(&der_recipient, 3));
        assert_eq!(
            decode_amount(
                &der_recipient,
                3,
                out.ecdh_amount,
                &out.commitment_point().expect("commitment")
            ),
            Some(123_456_789)
        );
        // A wrong index/derivation must not decode to the amount.
        assert_eq!(
            decode_amount(
                &der_recipient,
                2,
                out.ecdh_amount,
                &out.commitment_point().expect("commitment")
            ),
            None
        );
    }

    #[test]
    fn view_tag_is_domain_separated_from_the_output_scalar() {
        let a = Scalar::from(7u64);
        let r = Scalar::from(11u64);
        let der = generate_key_derivation(&(ED25519_BASEPOINT_POINT * a), &r);
        let scalar_hash = keccak256(&{
            let mut v = der.compress().to_bytes().to_vec();
            push_varint(&mut v, 0);
            v
        });
        assert_ne!(
            derive_view_tag(&der, 0),
            scalar_hash[0],
            "view tag must not be the low byte of Hs(der || varint(i))"
        );
        let mut pre = b"view_tag".to_vec();
        pre.extend_from_slice(&der.compress().to_bytes());
        pre.push(0);
        assert_eq!(derive_view_tag(&der, 0), keccak256(&pre)[0]);
    }

    #[test]
    fn subaddress_is_primary_at_zero_and_distinct_otherwise() {
        let a = Scalar::from(5u64);
        let b = Scalar::from(9u64);
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        assert_eq!(
            derive_subaddress_spend_pub(&a, &spend_pub, 0, 0).compress(),
            spend_pub.compress()
        );
        let d1 = derive_subaddress_spend_pub(&a, &spend_pub, 0, 1);
        let d2 = derive_subaddress_spend_pub(&a, &spend_pub, 0, 2);
        let d3 = derive_subaddress_spend_pub(&a, &spend_pub, 1, 0);
        assert_ne!(d1, spend_pub);
        assert_ne!(d1, d2);
        assert_ne!(d1, d3);
        // m = Hs("SubAddr\0" || a || major_le || minor_le)
        let mut pre = b"SubAddr\0".to_vec();
        pre.extend_from_slice(&a.to_bytes());
        pre.extend_from_slice(&0u32.to_le_bytes());
        pre.extend_from_slice(&1u32.to_le_bytes());
        let m = Scalar::from_bytes_mod_order(keccak256(&pre));
        assert_eq!(d1, spend_pub + ED25519_BASEPOINT_POINT * m);
        // The subaddress view key A_sub = a * B_sub; sender and recipient
        // derivations agree for the single-subaddress tx-pubkey rule.
        let r = Scalar::from(13u64);
        let view_sub = derive_subaddress_view_pub(&a, &d1);
        let tx_pub = subaddress_tx_pubkey(&r, &d1);
        assert_eq!(
            generate_key_derivation(&view_sub, &r).compress(),
            generate_key_derivation(&tx_pub, &a).compress()
        );
    }

    #[test]
    fn destination_subaddress_zero_zero_is_the_standard_address() {
        let a = Scalar::from(5u64);
        let b = Scalar::from(9u64);
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        let base = Destination::standard(spend_pub, ED25519_BASEPOINT_POINT * a);
        let zero = Destination::subaddress(&a, &spend_pub, 0, 0);
        assert_eq!(zero, base, "(0, 0) is the primary address");
        assert!(!zero.is_subaddress);
        assert_eq!(zero.view, ED25519_BASEPOINT_POINT * a);

        let sub = Destination::subaddress(&a, &spend_pub, 0, 1);
        assert!(sub.is_subaddress);
        assert_ne!(sub.spend, spend_pub);
        assert_eq!(sub.view, derive_subaddress_view_pub(&a, &sub.spend));
    }

    #[test]
    fn output_keys_debug_redacts_secret_mask_and_amount() {
        let der = ED25519_BASEPOINT_POINT * Scalar::from(7u64);
        let spend_pub = ED25519_BASEPOINT_POINT * Scalar::from(3u64);
        let out = construct_output(&der, 0, &spend_pub, 42);
        let rendered = format!("{out:?}");
        assert!(rendered.contains("redacted"), "got {rendered}");
        let mask_hex = hex::encode(out.mask.to_bytes());
        assert!(!rendered.contains(&mask_hex), "mask leaked: {rendered}");
        let ecdh_hex = hex::encode(out.ecdh_amount);
        assert!(
            !rendered.contains(&ecdh_hex),
            "ecdh amount leaked: {rendered}"
        );
    }

    #[test]
    fn additional_pubkey_rules_match_monero() {
        let s = Scalar::from(17u64);
        let spend_sub = ED25519_BASEPOINT_POINT * Scalar::from(21u64);
        assert_eq!(
            additional_tx_pubkey(&s, &spend_sub, false),
            ED25519_BASEPOINT_POINT * s
        );
        assert_eq!(additional_tx_pubkey(&s, &spend_sub, true), spend_sub * s);
    }

    #[test]
    fn encrypt_and_decrypt_roundtrip_all_boundaries() {
        let k = Scalar::from(0x1234_5678_9abc_def0u64);
        for amount in [0u64, 1, u64::MAX, 1_234_567_890_123] {
            let enc = encrypt_amount(&k, amount);
            assert_eq!(decrypt_amount(&k, enc), amount);
        }
    }

    /// Vectors computed with an independent Python port of upstream's formulas
    /// (keccak from pycryptodome, affine ed25519 arithmetic, `monero_ref.py` in the
    /// scratch dir): standard output at index 7 for 123456789 piconero, subaddress
    /// (0, 1) including its view key, the single-subaddress tx pubkey `r·B_sub`,
    /// additional tx pubkeys, and an additional-key output at index 3.
    #[test]
    fn independent_reference_vectors_kat() {
        let a = scalar_from_hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0f");
        let b = scalar_from_hex("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0e");
        let r = scalar_from_hex("4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0d");
        let s = scalar_from_hex("6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f0c");
        let view_pub = ED25519_BASEPOINT_POINT * a;
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        assert_eq!(
            hex::encode(view_pub.compress().to_bytes()),
            "a3524fa3e97cf8de46f14d77b9602958035b3e78bdfe9cd61d2f3e2863830e34"
        );
        assert_eq!(
            hex::encode(spend_pub.compress().to_bytes()),
            "69ad43e118391374f9b88dc086e9c39c7c1a0aa7421a80b8277320ae9e4aabe2"
        );

        // Standard output, index 7, amount 123456789.
        let der = generate_key_derivation(&view_pub, &r);
        assert_eq!(
            hex::encode(der.compress().to_bytes()),
            "8a4be12b852867f500033f9ed1ba35486de53149a5e942fc618a85da212f4bd3"
        );
        assert_eq!(
            hex::encode(derivation_scalar(&der, 7).to_bytes()),
            "ac9487b760c561b8ced06fce737add94c50943ae83cafa51249da69c8fd8c403"
        );
        let (key, tag) = derive_output_key(&der, 7, &spend_pub);
        assert_eq!(
            hex::encode(key.compress().to_bytes()),
            "6e0aa6811f7e6794e509ea2c7784271f7c918ad7e37d75526b2ed66001ec34f6"
        );
        assert_eq!(tag, 0xd3);
        let out = construct_output(&der, 7, &spend_pub, 123_456_789);
        assert_eq!(out.key, key.compress().to_bytes());
        assert_eq!(out.view_tag, 0xd3);
        assert_eq!(
            hex::encode(out.mask.to_bytes()),
            "d6a67aae2f81a7324f27be89bcabaf3677d574fdbefdad155eeb321f8f2ab806"
        );
        assert_eq!(
            hex::encode(out.amount_commitment),
            "f91d69c669f64d8cf4f70da045d7bca957e4d721e6e00ec1a29c230ef470f1c0"
        );
        assert_eq!(hex::encode(out.ecdh_amount), "b791adf69f35b653");
        assert_eq!(
            decode_amount(
                &der,
                7,
                out.ecdh_amount,
                &out.commitment_point().expect("commitment")
            ),
            Some(123_456_789)
        );

        // Subaddress (0, 1).
        assert_eq!(
            hex::encode(
                subaddress_secret(&a, 0, 1)
                    .expect("non-zero index")
                    .to_bytes()
            ),
            "17a521450d7f5470749cd3c7efa1f88690f84b70cdff2babfe4f0ba67f08b70c"
        );
        let d_sub = derive_subaddress_spend_pub(&a, &spend_pub, 0, 1);
        assert_eq!(
            hex::encode(d_sub.compress().to_bytes()),
            "9a11ca4500957e9960925c187dd9f60518295146c90b8eaba9ea1fd2b63729dd"
        );
        let a_sub = derive_subaddress_view_pub(&a, &d_sub);
        assert_eq!(
            hex::encode(a_sub.compress().to_bytes()),
            "c722d8d5bd6a3e9a65d22f35778ec4a237ea06523410e3fc1b65ae4d7fb7ca26"
        );

        // Single-subaddress tx pubkey rule: R = r·B_sub; sender and recipient agree.
        let r_sub = subaddress_tx_pubkey(&r, &d_sub);
        assert_eq!(
            hex::encode(r_sub.compress().to_bytes()),
            "e277dbde886e0b9050e2eda615112f6ddf5df7af3c7fcfce0d9691cdf9bb4f76"
        );
        let der_sub = generate_key_derivation(&a_sub, &r);
        assert_eq!(
            hex::encode(der_sub.compress().to_bytes()),
            "6a7cc8ae1f039b11c4520a7d5ade9dba0a3773f9a7cf81a236cfa4f4c566d0d7"
        );
        assert_eq!(generate_key_derivation(&r_sub, &a), der_sub);
        let out_sub = construct_output(&der_sub, 0, &d_sub, 1000);
        assert_eq!(
            hex::encode(out_sub.key),
            "c838a6f7a9b854fbe1a7a79d61f953183c03527938a5c01b72bc6868b8718264"
        );
        assert_eq!(out_sub.view_tag, 0x36);
        assert_eq!(
            hex::encode(out_sub.mask.to_bytes()),
            "cb91c59e46dd0c5f4686a5faf35e9e356408fc9addcf13fb250091910f0e110b"
        );
        assert_eq!(
            hex::encode(out_sub.amount_commitment),
            "287ba8da237a27495ac91136e4b17fa50f1475d5bbe1067ab52e1e9cbd6effba"
        );
        assert_eq!(hex::encode(out_sub.ecdh_amount), "59c0c432aa947030");
        assert_eq!(
            decode_amount(
                &der_sub,
                0,
                out_sub.ecdh_amount,
                &out_sub.commitment_point().expect("commitment")
            ),
            Some(1000)
        );

        // Additional tx pubkeys and the derivation they produce.
        assert_eq!(
            hex::encode(
                additional_tx_pubkey(&s, &spend_pub, false)
                    .compress()
                    .to_bytes()
            ),
            "fdd05104a41aaf1624c5e1170fdaf61db883ea0d73f55a8a7a5f552ee4c698e2"
        );
        let d_add = additional_tx_pubkey(&s, &d_sub, true);
        assert_eq!(
            hex::encode(d_add.compress().to_bytes()),
            "53cd223d3fbaba67cb5bb31361c70283d32cbcb36a138b069f42d07833f7505e"
        );
        let der_add = generate_key_derivation(&a_sub, &s);
        assert_eq!(generate_key_derivation(&d_add, &a), der_add);
        let (k_add, _) = derive_output_key(&der_add, 3, &d_sub);
        assert_eq!(
            hex::encode(k_add.compress().to_bytes()),
            "5e860340dde791ef4b99343ad72ae65e83aeccab8c561f5d7d1a044161b4f395"
        );
    }

    /// Real transaction from monero-oxide's `clsag_tx.json` vector (the wallet's
    /// debug keys are recorded in `monero-oxide/src/tests/transaction.rs`).
    /// Output 0 is the wallet's change output: its one-time key, view tag,
    /// commitment mask, encrypted amount and commitment all fall out of the
    /// wallet's view secret, spend public key and the tx pubkey in `extra`.
    /// The other output belongs to someone else and must not match.
    #[test]
    fn mainnet_wallet_change_output_kat() {
        let a = scalar_from_hex("9df81dd2e369004d3737850e4f0abaf2111720f270b174acf8e08547e41afb0b");
        let b = scalar_from_hex("25f7339ce03a0206129c0bdd78396f80bf28183ccd16084d4ab1cbaf74f0c204");
        let spend_pub = ED25519_BASEPOINT_POINT * b;
        // tx extra: [0x01, R(32), 0x02, 0x09, ...]; R is bytes 1..33.
        let tx_pub =
            point_from_hex("a57c93fb0ca77ab96b7dfd7380c4842d1e58c055430e0d425cd1c76c578cca39");

        // The two vout tagged keys of CLSAG_TX.
        let vout_keys = [
            "9716cdbae38def9a74e7df5402c108270a1d5fc87c7e5ebaaaed68aae77701e3",
            "082e27ca8af2b9e3004156c152aa98503b548b1591fdcd839ab550612ae6c9dc",
        ];
        let vout_tags = [0xcf_u8, 0x7e_u8];
        let out_pk = [
            "88a96ac5cff1623fd2e4aaf56ed395a325393fbd950428a3ff7e6dc6c559669c",
            "8d5e8fb80d5e979c8a81c89754201d4bd094c37c143759260e282555dfed3100",
        ];
        let ecdh_amounts = [
            [0xac, 0xd0, 0x81, 0xc0, 0xdd, 0x2c, 0x71, 0x78],
            [0xa3, 0x41, 0x38, 0x27, 0x20, 0xad, 0xa8, 0x75],
        ];

        let der = generate_key_derivation(&tx_pub, &a);

        // Output 0 is the wallet's own change output.
        let (k0, tag0) = derive_output_key(&der, 0, &spend_pub);
        assert_eq!(hex::encode(k0.compress().to_bytes()), vout_keys[0]);
        assert_eq!(tag0, vout_tags[0]);
        assert_eq!(
            decode_amount(&der, 0, ecdh_amounts[0], &point_from_hex(out_pk[0])),
            Some(60_363_387_616_637)
        );

        // Output 1 is the external recipient and must not derive to the
        // wallet's spend key.
        let (k1, _) = derive_output_key(&der, 1, &spend_pub);
        assert_ne!(hex::encode(k1.compress().to_bytes()), vout_keys[1]);
        assert_eq!(
            decode_amount(&der, 1, ecdh_amounts[1], &point_from_hex(out_pk[1])),
            None
        );
    }
}
