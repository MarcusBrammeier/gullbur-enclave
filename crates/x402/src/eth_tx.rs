//! Minimal private RLP encoder/decoder and EIP-1559 transaction builder/signer.
//!
//! Deliberately tiny and dependency-free: x402 settlement only ever sends one
//! `transferWithAuthorization` call, so a full Ethereum transaction stack is
//! unnecessary. `plugin-evm`'s RLP helpers are private and are not touched.

use k256::SecretKey;
use k256::ecdsa::SigningKey;

use crate::error::X402Error;

/// An unsigned EIP-1559 (type 2) transaction.
#[derive(Debug, Clone)]
pub(crate) struct Eip1559Tx {
    pub(crate) chain_id: u64,
    pub(crate) nonce: u64,
    pub(crate) max_priority_fee_per_gas: u128,
    pub(crate) max_fee_per_gas: u128,
    pub(crate) gas_limit: u64,
    pub(crate) to: [u8; 20],
    pub(crate) value: u128,
    pub(crate) data: Vec<u8>,
}

impl Eip1559Tx {
    /// RLP list of the unsigned fields (without the `0x02` type prefix).
    pub(crate) fn unsigned_rlp(&self) -> Vec<u8> {
        rlp_encode_list(&[
            rlp_encode_uint(u128::from(self.chain_id)),
            rlp_encode_uint(u128::from(self.nonce)),
            rlp_encode_uint(self.max_priority_fee_per_gas),
            rlp_encode_uint(self.max_fee_per_gas),
            rlp_encode_uint(u128::from(self.gas_limit)),
            rlp_encode_bytes(&self.to),
            rlp_encode_uint(self.value),
            rlp_encode_bytes(&self.data),
            vec![0xc0], // empty access list
        ])
    }

    /// `keccak256(0x02 ‖ rlp(unsigned_fields))`.
    pub(crate) fn signing_hash(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(1 + 512);
        payload.push(0x02);
        payload.extend_from_slice(&self.unsigned_rlp());
        crypto_core::keccak256(&payload)
    }

    /// Sign with `key` and return the raw signed transaction
    /// (`0x02 ‖ rlp([...fields, y_parity, r, s])`).
    pub(crate) fn sign(&self, key: &SecretKey) -> Result<Vec<u8>, X402Error> {
        let signing_key = SigningKey::from(key);
        let hash = self.signing_hash();
        let (signature, recovery_id) = signing_key.sign_prehash_recoverable(&hash);
        let y_parity = recovery_id.is_y_odd();
        let r = signature.r().to_bytes();
        let s = signature.s().to_bytes();

        let items = vec![
            rlp_encode_uint(u128::from(self.chain_id)),
            rlp_encode_uint(u128::from(self.nonce)),
            rlp_encode_uint(self.max_priority_fee_per_gas),
            rlp_encode_uint(self.max_fee_per_gas),
            rlp_encode_uint(u128::from(self.gas_limit)),
            rlp_encode_bytes(&self.to),
            rlp_encode_uint(self.value),
            rlp_encode_bytes(&self.data),
            vec![0xc0],
            rlp_encode_uint(u128::from(y_parity)),
            rlp_encode_int_bytes(r.as_slice()),
            rlp_encode_int_bytes(s.as_slice()),
        ];
        let mut raw = Vec::with_capacity(1 + 512);
        raw.push(0x02);
        raw.extend_from_slice(&rlp_encode_list(&items));
        Ok(raw)
    }
}

/// RLP-encode a byte string.
pub(crate) fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return data.to_vec();
    }
    if data.len() <= 55 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(0x80 + data.len() as u8);
        out.extend_from_slice(data);
        return out;
    }
    let len = minimal_be(data.len() as u128);
    let mut out = Vec::with_capacity(1 + len.len() + data.len());
    out.push(0xb7 + len.len() as u8);
    out.extend_from_slice(&len);
    out.extend_from_slice(data);
    out
}

/// RLP-encode an unsigned integer as a minimal big-endian byte string.
pub(crate) fn rlp_encode_uint(value: u128) -> Vec<u8> {
    rlp_encode_bytes(&minimal_be(value))
}

/// RLP-encode a raw big-endian integer (leading zero bytes stripped). Used for
/// the secp256k1 `r`/`s` scalars, which are integers in a signed tx.
pub(crate) fn rlp_encode_int_bytes(data: &[u8]) -> Vec<u8> {
    let trimmed: Vec<u8> = data
        .iter()
        .skip_while(|byte| **byte == 0)
        .copied()
        .collect();
    rlp_encode_bytes(&trimmed)
}

/// RLP-encode a list from already-encoded items.
pub(crate) fn rlp_encode_list(encoded_items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = encoded_items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(1 + 4 + total);
    if total <= 55 {
        out.push(0xc0 + total as u8);
    } else {
        let len = minimal_be(total as u128);
        out.push(0xf7 + len.len() as u8);
        out.extend_from_slice(&len);
    }
    for item in encoded_items {
        out.extend_from_slice(item);
    }
    out
}

fn minimal_be(value: u128) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let bytes = value.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[start..].to_vec()
}

// ── Decoding helpers (tests and tx inspection) ──────────────────────────────

/// Split an RLP list into its raw (still-encoded) item slices.
#[cfg(test)]
pub(crate) fn rlp_split_list(encoded: &[u8]) -> Result<Vec<Vec<u8>>, X402Error> {
    let (is_list, payload, rest) = decode_header(encoded)?;
    if !is_list || !rest.is_empty() {
        return Err(X402Error::Encoding(
            "expected a single RLP list at top level".into(),
        ));
    }
    let mut items = Vec::new();
    let mut cursor = payload;
    while !cursor.is_empty() {
        let (_item_is_list, _item_payload, item_rest) = decode_header(cursor)?;
        let consumed = cursor.len() - item_rest.len();
        items.push(cursor[..consumed].to_vec());
        cursor = item_rest;
    }
    Ok(items)
}

/// Decode an RLP item that must be a byte string.
#[cfg(test)]
pub(crate) fn rlp_decode_bytes(item: &[u8]) -> Result<Vec<u8>, X402Error> {
    let (is_list, payload, rest) = decode_header(item)?;
    if is_list || !rest.is_empty() {
        return Err(X402Error::Encoding(
            "expected an RLP byte string item".into(),
        ));
    }
    Ok(payload.to_vec())
}

/// Decode an RLP item that must be an integer of at most 16 bytes.
#[cfg(test)]
pub(crate) fn rlp_decode_uint(item: &[u8]) -> Result<u128, X402Error> {
    let bytes = rlp_decode_bytes(item)?;
    if bytes.len() > 16 {
        return Err(X402Error::Encoding("RLP integer wider than u128".into()));
    }
    let mut out = 0u128;
    for byte in bytes {
        out = (out << 8) | u128::from(byte);
    }
    Ok(out)
}

#[cfg(test)]
fn decode_header(input: &[u8]) -> Result<(bool, &[u8], &[u8]), X402Error> {
    let first = *input
        .first()
        .ok_or_else(|| X402Error::Encoding("empty RLP input".into()))?;
    match first {
        0x00..=0x7f => Ok((false, &input[..1], &input[1..])),
        0x80..=0xb7 => {
            let len = usize::from(first - 0x80);
            let end = 1 + len;
            let payload = input
                .get(1..end)
                .ok_or_else(|| X402Error::Encoding("truncated RLP string".into()))?;
            Ok((false, payload, &input[end..]))
        }
        0xb8..=0xbf => {
            let len_of_len = usize::from(first - 0xb7);
            let len = read_length(input, len_of_len)?;
            let start = 1 + len_of_len;
            let end = start
                .checked_add(len)
                .ok_or_else(|| X402Error::Encoding("RLP length overflow".into()))?;
            let payload = input
                .get(start..end)
                .ok_or_else(|| X402Error::Encoding("truncated long RLP string".into()))?;
            Ok((false, payload, &input[end..]))
        }
        0xc0..=0xf7 => {
            let len = usize::from(first - 0xc0);
            let end = 1 + len;
            let payload = input
                .get(1..end)
                .ok_or_else(|| X402Error::Encoding("truncated RLP list".into()))?;
            Ok((true, payload, &input[end..]))
        }
        0xf8..=0xff => {
            let len_of_len = usize::from(first - 0xf7);
            let len = read_length(input, len_of_len)?;
            let start = 1 + len_of_len;
            let end = start
                .checked_add(len)
                .ok_or_else(|| X402Error::Encoding("RLP length overflow".into()))?;
            let payload = input
                .get(start..end)
                .ok_or_else(|| X402Error::Encoding("truncated long RLP list".into()))?;
            Ok((true, payload, &input[end..]))
        }
    }
}

#[cfg(test)]
fn read_length(input: &[u8], len_of_len: usize) -> Result<usize, X402Error> {
    let bytes = input
        .get(1..1 + len_of_len)
        .ok_or_else(|| X402Error::Encoding("truncated RLP length".into()))?;
    let mut len = 0usize;
    for byte in bytes {
        len = len
            .checked_mul(256)
            .and_then(|value| value.checked_add(usize::from(*byte)))
            .ok_or_else(|| X402Error::Encoding("RLP length overflow".into()))?;
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::{recover_address, signing_key_address};

    #[test]
    fn rlp_kat_strings_and_lists() {
        // Official RLP examples.
        assert_eq!(hex::encode(rlp_encode_bytes(b"dog")), "83646f67");
        let list = rlp_encode_list(&[rlp_encode_bytes(b"cat"), rlp_encode_bytes(b"dog")]);
        assert_eq!(hex::encode(list), "c88363617483646f67");
        assert_eq!(rlp_encode_bytes(&[]), vec![0x80]);
        assert_eq!(rlp_encode_bytes(&[0x00]), vec![0x00]);
        assert_eq!(rlp_encode_bytes(&[0x7f]), vec![0x7f]);
        assert_eq!(rlp_encode_bytes(&[0x80]), vec![0x81, 0x80]);

        // Long string (> 55 bytes): 0xb8 prefix with one length byte.
        let long = vec![0xab; 56];
        let encoded = rlp_encode_bytes(&long);
        assert_eq!(encoded[0], 0xb8);
        assert_eq!(encoded[1], 56);
        assert_eq!(encoded.len(), 58);
    }

    #[test]
    fn rlp_kat_integers() {
        assert_eq!(rlp_encode_uint(0), vec![0x80]);
        assert_eq!(rlp_encode_uint(15), vec![0x0f]);
        assert_eq!(rlp_encode_uint(127), vec![0x7f]);
        assert_eq!(rlp_encode_uint(128), vec![0x81, 0x80]);
        assert_eq!(rlp_encode_uint(1024), vec![0x82, 0x04, 0x00]);
        // Leading zeros are stripped for r/s style integers.
        assert_eq!(
            rlp_encode_int_bytes(&[0x00, 0x00, 0x01, 0x02]),
            vec![0x82, 0x01, 0x02]
        );
        assert_eq!(rlp_encode_int_bytes(&[0x00, 0x00]), vec![0x80]);
    }

    #[test]
    fn rlp_decode_roundtrips() {
        let items = [
            rlp_encode_uint(84532),
            rlp_encode_bytes(b"hello"),
            rlp_encode_uint(0),
            vec![0xc0],
        ];
        let list = rlp_encode_list(&items);
        let split = rlp_split_list(&list).expect("split");
        assert_eq!(split, items);
        assert_eq!(rlp_decode_uint(&split[0]).expect("uint"), 84532);
        assert_eq!(rlp_decode_bytes(&split[1]).expect("bytes"), b"hello");
        assert_eq!(rlp_decode_uint(&split[2]).expect("zero"), 0);
        assert!(rlp_split_list(&[0x01]).is_err());
        assert!(rlp_split_list(&[]).is_err());
        assert!(rlp_split_list(&[0xc1]).is_err());
    }

    #[test]
    fn eip1559_sign_recovers_the_signing_key() {
        let key_bytes =
            hex::decode("0000000000000000000000000000000000000000000000000000000000000001")
                .expect("hex");
        let secret = SecretKey::from_slice(&key_bytes).expect("secret");
        let signing_key = SigningKey::from(&secret);
        let tx = Eip1559Tx {
            chain_id: 84532,
            nonce: 7,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 120_000,
            to: [0x11; 20],
            value: 0,
            data: vec![0xe3, 0xee, 0x16, 0x0e],
        };
        let raw = tx.sign(&secret).expect("sign");
        assert_eq!(raw[0], 0x02);

        let items = rlp_split_list(&raw[1..]).expect("signed tx list");
        assert_eq!(items.len(), 12);
        assert_eq!(rlp_decode_uint(&items[0]).expect("chain id"), 84532);
        assert_eq!(rlp_decode_uint(&items[1]).expect("nonce"), 7);
        assert_eq!(rlp_decode_uint(&items[4]).expect("gas"), 120_000);
        assert_eq!(rlp_decode_bytes(&items[5]).expect("to"), vec![0x11; 20]);
        assert_eq!(
            rlp_decode_bytes(&items[7]).expect("data"),
            vec![0xe3, 0xee, 0x16, 0x0e]
        );
        let y_parity = rlp_decode_uint(&items[9]).expect("y parity") as u8;
        assert!(y_parity <= 1);
        let r = rlp_decode_bytes(&items[10]).expect("r");
        let s = rlp_decode_bytes(&items[11]).expect("s");

        // Rebuild the signing hash from the decoded fields and recover.
        let hash = tx.signing_hash();
        let mut sig = [0u8; 65];
        let r_padded = pad_left(&r, 32);
        let s_padded = pad_left(&s, 32);
        sig[..32].copy_from_slice(&r_padded);
        sig[32..64].copy_from_slice(&s_padded);
        sig[64] = 27 + y_parity;
        assert_eq!(
            recover_address(&hash, &sig).expect("recover"),
            signing_key_address(&signing_key)
        );
    }

    fn pad_left(input: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let start = len.saturating_sub(input.len());
        out[start..].copy_from_slice(input);
        out
    }
}
