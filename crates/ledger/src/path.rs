//! BIP-32 path parsing and Ledger wire encoding.
//!
//! Ledger apps take a path as `count (1 byte)` followed by `count` big-endian
//! `u32` components. Hardened components have bit 31 set
//! (`0x8000_0000 | index`).

use crate::error::LedgerError;

/// Bit set on hardened derivation components.
pub const HARDENED_BIT: u32 = 0x8000_0000;

/// Parses a BIP-32 path string into Ledger path components.
///
/// Accepted forms: `m/84'/1'/0'/0/0`, `84'/1'/0'/0/0` (the `m/` prefix is
/// optional) and `m` for the empty path. Hardened markers are `'`, `h` or `H`.
/// Each index must be `<= 0x7fff_ffff`.
pub fn parse_bip32_path(path: &str) -> Result<Vec<u32>, LedgerError> {
    if path == "m" || path == "M" {
        return Ok(Vec::new());
    }
    let body = path
        .strip_prefix("m/")
        .or_else(|| path.strip_prefix("M/"))
        .unwrap_or(path);
    if body.is_empty() {
        return Err(LedgerError::BadPath(format!("empty path: {path:?}")));
    }

    let mut components = Vec::new();
    for part in body.split('/') {
        if part.is_empty() {
            return Err(LedgerError::BadPath(format!(
                "empty component in path {path:?}"
            )));
        }
        let (digits, hardened) = match part.as_bytes().last() {
            Some(b'\'') | Some(b'h') | Some(b'H') => (&part[..part.len() - 1], true),
            _ => (part, false),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(LedgerError::BadPath(format!(
                "invalid component {part:?} in path {path:?}"
            )));
        }
        let index: u32 = digits.parse().map_err(|_| {
            LedgerError::BadPath(format!("index out of range in component {part:?}"))
        })?;
        if index > 0x7fff_ffff {
            return Err(LedgerError::BadPath(format!(
                "index out of range in component {part:?}"
            )));
        }
        components.push(if hardened {
            index | HARDENED_BIT
        } else {
            index
        });
    }
    Ok(components)
}

/// Encodes already-parsed components as `count || component[0] || ...`.
pub fn encode_path_components(components: &[u32]) -> Result<Vec<u8>, LedgerError> {
    let count = u8::try_from(components.len())
        .map_err(|_| LedgerError::BadPath("path has more than 255 components".to_string()))?;
    let mut out = Vec::with_capacity(1 + 4 * components.len());
    out.push(count);
    for component in components {
        out.extend_from_slice(&component.to_be_bytes());
    }
    Ok(out)
}

/// Parses and encodes a path string for a Ledger APDU.
pub fn encode_bip32_path(path: &str) -> Result<Vec<u8>, LedgerError> {
    encode_path_components(&parse_bip32_path(path)?)
}
