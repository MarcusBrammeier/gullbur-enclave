//! Minimal RLP encoder/decoder for EIP-1559 (type-2) transactions.
//!
//! Encodes byte strings, lists and canonical unsigned integers, and decodes a
//! single RLP item (string or list) from a byte slice.

use wallet_plugin::PluginError;

/// RLP-encode an unsigned integer as a minimal big-endian byte string (0 → `0x80`).
pub(crate) fn rlp_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        return rlp_encode_bytes(&[]);
    }
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(15);
    rlp_encode_bytes(&bytes[first..])
}

/// Strip leading zero bytes for canonical RLP integer encoding (0 → empty).
pub(crate) fn strip_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

// ── Minimal RLP helpers for EIP-1559 transaction encoding/decoding ──────────

/// RLP-encode a single byte array (string item).
pub(crate) fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        vec![data[0]]
    } else if data.len() <= 55 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(0x80 + data.len() as u8);
        out.extend_from_slice(data);
        out
    } else {
        let len_bytes = rlp_length_bytes(data.len());
        let mut out = Vec::with_capacity(1 + len_bytes.len() + data.len());
        out.push(0xb7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(data);
        out
    }
}

/// RLP-encode a list of byte arrays.
pub(crate) fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let total_len: usize = items.iter().map(|i| i.len()).sum();
    if total_len <= 55 {
        let mut out = Vec::with_capacity(1 + total_len);
        out.push(0xc0 + total_len as u8);
        for item in items {
            out.extend_from_slice(item);
        }
        out
    } else {
        let len_bytes = rlp_length_bytes(total_len);
        let mut out = Vec::with_capacity(1 + len_bytes.len() + total_len);
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }
}

pub(crate) fn rlp_length_bytes(len: usize) -> Vec<u8> {
    let be = len.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    be[start..].to_vec()
}

/// RLP-decode a single item from bytes, returning the item bytes and remaining bytes.
///
/// Public so external byte-level consumers (and the fuzz harness) can exercise
/// the decoder directly; malformed input always returns `Err`, never panics.
pub fn rlp_decode_item(data: &[u8]) -> Result<(Vec<u8>, &[u8]), PluginError> {
    if data.is_empty() {
        return Err(PluginError::Internal("RLP decode: empty input".into()));
    }
    let prefix = data[0];
    if prefix <= 0x7f {
        Ok((vec![prefix], &data[1..]))
    } else if prefix <= 0xb7 {
        let len = (prefix - 0x80) as usize;
        if data.len() < 1 + len {
            return Err(PluginError::Internal("RLP decode: string too short".into()));
        }
        Ok((data[1..1 + len].to_vec(), &data[1 + len..]))
    } else if prefix <= 0xbf {
        let len_len = (prefix - 0xb7) as usize;
        if data.len() < 1 + len_len {
            return Err(PluginError::Internal(
                "RLP decode: long string header too short".into(),
            ));
        }
        let len_bytes = &data[1..1 + len_len];
        let len = rlp_bytes_to_usize(len_bytes)?;
        let total = 1usize
            .checked_add(len_len)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| PluginError::Internal("RLP decode: length overflow".into()))?;
        if data.len() < total {
            return Err(PluginError::Internal(
                "RLP decode: long string payload too short".into(),
            ));
        }
        Ok((data[1 + len_len..total].to_vec(), &data[total..]))
    } else if prefix <= 0xf7 {
        let len = (prefix - 0xc0) as usize;
        if data.len() < 1 + len {
            return Err(PluginError::Internal("RLP decode: list too short".into()));
        }
        Ok((data[..1 + len].to_vec(), &data[1 + len..]))
    } else {
        let len_len = (prefix - 0xf7) as usize;
        if data.len() < 1 + len_len {
            return Err(PluginError::Internal(
                "RLP decode: long list header too short".into(),
            ));
        }
        let len_bytes = &data[1..1 + len_len];
        let len = rlp_bytes_to_usize(len_bytes)?;
        let total = 1usize
            .checked_add(len_len)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| PluginError::Internal("RLP decode: length overflow".into()))?;
        if data.len() < total {
            return Err(PluginError::Internal(
                "RLP decode: long list payload too short".into(),
            ));
        }
        Ok((data[..total].to_vec(), &data[total..]))
    }
}

pub(crate) fn rlp_bytes_to_usize(bytes: &[u8]) -> Result<usize, PluginError> {
    if bytes.len() > 8 {
        return Err(PluginError::Internal(
            "RLP: length too large for usize".into(),
        ));
    }
    let mut buf = [0u8; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    Ok(u64::from_be_bytes(buf) as usize)
}

pub(crate) fn rlp_bytes_to_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return Some(0);
    }
    if bytes.len() > 8 {
        return None;
    }
    let mut buf = [0u8; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    Some(u64::from_be_bytes(buf))
}
