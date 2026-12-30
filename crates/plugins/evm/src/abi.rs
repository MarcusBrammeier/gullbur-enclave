//! Minimal ERC-20 ABI codec and EIP-55 address helpers.
//!
//! Encodes/decodes the ABI words used by the plugin's ERC-20 read/write paths
//! (addresses, uint256, dynamic strings) and validates `0x` addresses with
//! EIP-55 mixed-case checksums.

use wallet_plugin::PluginError;

/// EIP-55 checksum check: all-lowercase and all-uppercase forms are accepted
/// (no checksum protection); any mixed-case form must match keccak256(lower).
pub(crate) fn eip55_checksum_ok(hex_part: &str) -> bool {
    let lower = hex_part.to_ascii_lowercase();
    let upper = hex_part.to_ascii_uppercase();
    if hex_part == lower || hex_part == upper {
        return true;
    }
    let hash = crypto_core::hash::keccak256(lower.as_bytes());
    let expected: String = lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if c.is_ascii_digit() {
                c
            } else {
                let byte = hash[i / 2];
                let nybble = if i % 2 == 0 { byte >> 4 } else { byte & 0x0f };
                if nybble >= 8 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            }
        })
        .collect();
    hex_part == expected
}

/// Parse a `0x`-prefixed 20-byte EVM address, enforcing EIP-55 checksum on
/// mixed-case input (all-lower/all-upper accepted).
pub(crate) fn parse_evm_address(addr: &str) -> Result<[u8; 20], PluginError> {
    let hex_part = addr
        .strip_prefix("0x")
        .ok_or_else(|| PluginError::InvalidAddress(format!("{addr}: missing 0x prefix")))?;
    if hex_part.len() != 40 {
        return Err(PluginError::InvalidAddress(format!(
            "{addr}: an EVM address is 20 bytes (40 hex characters)"
        )));
    }
    if !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidAddress(format!(
            "{addr}: address contains non-hex characters"
        )));
    }
    if !eip55_checksum_ok(hex_part) {
        return Err(PluginError::InvalidAddress(format!(
            "{addr}: invalid EIP-55 mixed-case checksum"
        )));
    }
    let bytes =
        hex::decode(hex_part).map_err(|e| PluginError::InvalidAddress(format!("{addr}: {e}")))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ── Minimal ERC-20 ABI encoding/decoding (no external ABI crate) ──────────

/// ERC-20 function selectors: first 4 bytes of keccak256("<signature>").
pub(crate) const SELECTOR_NAME: [u8; 4] = [0x06, 0xfd, 0xde, 0x03]; // name()
pub(crate) const SELECTOR_SYMBOL: [u8; 4] = [0x95, 0xd8, 0x9b, 0x41]; // symbol()
pub(crate) const SELECTOR_DECIMALS: [u8; 4] = [0x31, 0x3c, 0xe5, 0x67]; // decimals()
pub(crate) const SELECTOR_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31]; // balanceOf(address)
pub(crate) const SELECTOR_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256)

/// Left-pad a 20-byte address into a 32-byte ABI word.
pub(crate) fn abi_pad_address(address: &[u8; 20]) -> Vec<u8> {
    let mut word = vec![0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

/// ABI-encode an address argument (32-byte left-padded word).
pub(crate) fn abi_encode_address(addr: &str) -> Result<Vec<u8>, PluginError> {
    Ok(abi_pad_address(&parse_evm_address(addr)?))
}

/// ABI-encode a uint256 argument (32-byte big-endian word).
pub(crate) fn abi_encode_uint256(value: u128) -> Vec<u8> {
    let mut word = vec![0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

/// Decode the first 32-byte ABI word as a uint256, rejecting values that do
/// not fit in a u128.
pub(crate) fn abi_decode_uint256(data: &[u8]) -> Result<u128, PluginError> {
    if data.len() < 32 {
        return Err(PluginError::Internal(format!(
            "ABI uint256: expected 32 bytes, got {}",
            data.len()
        )));
    }
    if data[..16].iter().any(|b| *b != 0) {
        return Err(PluginError::Internal(
            "ABI uint256 value does not fit in u128".into(),
        ));
    }
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&data[16..32]);
    Ok(u128::from_be_bytes(buf))
}

/// Decode an ABI dynamic `string` (offset word → length word → UTF-8 bytes).
///
/// Falls back to the legacy `bytes32` form (raw 32 bytes, NUL-right-padded),
/// which older token contracts such as MKR use for `name()`/`symbol()`.
pub(crate) fn abi_decode_string(data: &[u8]) -> Result<String, PluginError> {
    if data.len() >= 32
        && let Ok(offset) = abi_decode_uint256(&data[..32])
        && let Ok(offset) = usize::try_from(offset)
        && let Some(end) = offset.checked_add(32)
        && end <= data.len()
        && let Ok(len) = abi_decode_uint256(&data[offset..end])
        && let Ok(len) = usize::try_from(len)
        && let Some(start) = offset.checked_add(32)
        && let Some(end) = start.checked_add(len)
        && end <= data.len()
    {
        return String::from_utf8(data[start..end].to_vec())
            .map_err(|e| PluginError::Internal(format!("ABI string: invalid UTF-8: {e}")));
    }
    // Legacy bytes32 fallback: raw ASCII, NUL-right-padded.
    if data.len() == 32 {
        let bytes: Vec<u8> = data.iter().copied().take_while(|b| *b != 0).collect();
        if !bytes.is_empty()
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Ok(text);
        }
    }
    Err(PluginError::Internal(
        "ABI string: malformed dynamic string".into(),
    ))
}

/// Decode the `eth_call` result string into raw bytes, rejecting empty data
/// (an address with no code returns `0x`).
pub(crate) fn eth_call_result_bytes(result: &serde_json::Value) -> Result<Vec<u8>, PluginError> {
    let s = result
        .as_str()
        .ok_or_else(|| PluginError::NetworkError("eth_call result is not a string".into()))?;
    let raw = s.strip_prefix("0x").ok_or_else(|| {
        PluginError::NetworkError("eth_call result is not 0x-prefixed hex".into())
    })?;
    let bytes = hex::decode(raw)
        .map_err(|e| PluginError::NetworkError(format!("eth_call result is not hex: {e}")))?;
    if bytes.is_empty() {
        return Err(PluginError::Internal(
            "eth_call returned no data (is this an ERC-20 contract?)".into(),
        ));
    }
    Ok(bytes)
}
