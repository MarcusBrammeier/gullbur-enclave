//! Base58Check encoding/decoding (Bitcoin alphabet, double-SHA-256 checksum).
//!
//! Kept local to this crate: `crypto-core` cannot depend on `gullbur-bitcoin`
//! (that would invert the dependency direction and risk a cycle), and the
//! code is small enough to mirror.

use sha2::{Digest, Sha256};

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Errors from Base58Check decoding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Base58Error {
    /// The string contained a character outside the base58 alphabet.
    #[error("invalid base58 character {0:?}")]
    InvalidCharacter(char),
    /// The decoded payload is too short to contain a 4-byte checksum.
    #[error("base58check payload shorter than the 4-byte checksum")]
    TooShort,
    /// The trailing 4 checksum bytes do not match double-SHA-256 of the payload.
    #[error("base58check checksum mismatch")]
    Checksum,
}

fn sha256d(data: &[u8]) -> [u8; 32] {
    let mut first = Sha256::new();
    first.update(data);
    let digest = first.finalize();
    let mut second = Sha256::new();
    second.update(digest);
    second.finalize().into()
}

/// Encode bytes in base58 (no checksum).
fn encode(data: &[u8]) -> String {
    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &byte in data {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &digit in digits.iter().rev() {
        out.push(char::from(ALPHABET[usize::from(digit)]));
    }
    out
}

/// Decode base58 (no checksum).
fn decode(s: &str) -> Result<Vec<u8>, Base58Error> {
    let mut bytes: Vec<u8> = Vec::new();
    for ch in s.chars() {
        let value = if ch.is_ascii() {
            ALPHABET.iter().position(|&candidate| candidate == ch as u8)
        } else {
            None
        }
        .ok_or(Base58Error::InvalidCharacter(ch))?;
        let mut carry = value as u32;
        for byte in &mut bytes {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = s.bytes().take_while(|&b| b == b'1').count();
    let mut out = vec![0u8; leading_zeros];
    out.extend(bytes.iter().rev().copied());
    Ok(out)
}

/// Encode `payload` with a 4-byte double-SHA-256 Base58Check checksum.
pub(crate) fn encode_check(payload: &[u8]) -> String {
    let checksum = sha256d(payload);
    let mut data = Vec::with_capacity(payload.len() + 4);
    data.extend_from_slice(payload);
    data.extend_from_slice(&checksum[..4]);
    encode(&data)
}

/// Decode a Base58Check string, verifying the checksum and returning the
/// payload without the 4 checksum bytes.
pub(crate) fn decode_check(s: &str) -> Result<Vec<u8>, Base58Error> {
    let raw = decode(s)?;
    if raw.len() < 4 {
        return Err(Base58Error::TooShort);
    }
    let split = raw.len() - 4;
    let (payload, checksum) = raw.split_at(split);
    let expected = sha256d(payload);
    if checksum != &expected[..4] {
        return Err(Base58Error::Checksum);
    }
    Ok(payload.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_leading_zeros() {
        let payload = [0u8, 0, 1, 2, 3, 0xff, 0x7f];
        let encoded = encode_check(&payload);
        assert!(
            encoded.starts_with("11"),
            "leading zero bytes encode as '1'"
        );
        assert_eq!(decode_check(&encoded).expect("test invariant"), payload);
    }

    #[test]
    fn rejects_bad_checksum_and_bad_characters() {
        let encoded = encode_check(&[1, 2, 3, 4]);
        let mut corrupted = encoded.clone();
        corrupted.push('z');
        assert_eq!(decode_check(&corrupted), Err(Base58Error::Checksum));
        assert_eq!(
            decode_check("0OIl"),
            Err(Base58Error::InvalidCharacter('0'))
        );
        assert_eq!(decode_check(""), Err(Base58Error::TooShort));
    }
}
