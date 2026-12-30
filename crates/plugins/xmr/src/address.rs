//! Monero address codec and key derivation.
//!
//! Implements the Monero base58 block codec, standard/integrated/subaddress
//! address validation, and the spend/view key types derived from seed entropy.

use crypto_core::monero::hash_to_point;
use crypto_core::monero::keccak256_to_scalar;
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use wallet_plugin::PluginError;

// ── Monero key derivation (monero-primitives) ───────────────────────────────

/// A Monero spend key — a 256-bit scalar reduced mod l.
#[derive(Clone, Debug, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SpendKey {
    scalar: Scalar,
}

impl SpendKey {
    /// Derive a spend key from seed bytes and an account index.
    ///
    /// Monero key derivation: spend_key = keccak256(seed || varint(index)) mod l.
    pub fn from_seed(entropy: &[u8], index: u32) -> Self {
        let mut preimage = entropy.to_vec();
        // Monero-style varint encoding for the index
        write_varint(&mut preimage, index as u64);
        let scalar = keccak256_to_scalar(&preimage);
        Self { scalar }
    }

    /// Get the raw scalar bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.scalar.to_bytes()
    }

    /// Derive the public spend key: spend_key * G.
    pub fn public_spend_key(&self) -> EdwardsPoint {
        self.scalar * ED25519_BASEPOINT_POINT
    }

    /// Derive the view key from the spend key.
    ///
    /// Monero: `view_key = sc_reduce32(keccak256(spend_key_bytes))` — the
    /// reduced hash of the spend secret, with **no** `8⁻¹` scaling. Matches
    /// `crypto-core`'s `monero_view_scalar` (`keccak256(spend) mod l`).
    pub fn view_key(&self) -> ViewKey {
        let view_scalar = keccak256_to_scalar(&self.scalar.to_bytes());
        ViewKey {
            scalar: view_scalar,
        }
    }

    /// Compute the key image for this spend key.
    ///
    /// key_image = spend_key * H_p(public_spend_key)
    pub fn key_image(&self) -> EdwardsPoint {
        let public = self.public_spend_key();
        let hp = hash_to_point(public.compress().to_bytes());
        self.scalar * hp
    }
}

/// A Monero view key — derived from the spend key.
#[derive(Clone, Debug, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ViewKey {
    scalar: Scalar,
}

impl ViewKey {
    /// Get the raw scalar bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.scalar.to_bytes()
    }

    /// Derive the public view key: view_key * G.
    pub fn public_view_key(&self) -> EdwardsPoint {
        self.scalar * ED25519_BASEPOINT_POINT
    }
}

/// Encode a u64 as a Monero-style varint into a Vec<u8>.
fn write_varint(buf: &mut Vec<u8>, value: u64) {
    let mut v = value;
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// Decode a Monero-style base58 string (block-based, matching `base58_encode`).
/// Returns `None` on invalid characters, empty input, or a malformed block length.
///
/// Mirrors `base58_encode`: leading `'1'` chars map to leading zero bytes, then the
/// significant data is grouped into 11-char blocks (each → 8 bytes) with a final
/// 2–10-char block (each → 1–7 bytes) per Monero's block table.
pub(crate) fn base58_decode_bytes(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    if s.is_empty() {
        return None;
    }
    let bytes: Vec<u8> = s.bytes().collect();
    if bytes.iter().any(|&b| !ALPHABET.contains(&b)) {
        return None;
    }
    fn digit(c: u8) -> u64 {
        match c {
            b'1'..=b'9' => (c - b'1') as u64,
            b'A'..=b'H' => (c - b'A' + 9) as u64,
            b'J'..=b'N' => (c - b'J' + 17) as u64,
            b'P'..=b'Z' => (c - b'P' + 22) as u64,
            b'a'..=b'k' => (c - b'a' + 33) as u64,
            b'm'..=b'z' => (c - b'm' + 44) as u64,
            _ => u64::MAX, // 'O','I','l' are the excluded four — unreachable after alphabet check
        }
    }

    // Leading '1' chars → leading zero bytes
    let leading_ones = bytes.iter().take_while(|&&b| b == b'1').count();

    let mut out: Vec<u8> = vec![0u8; leading_ones];
    let significant = &bytes[leading_ones..];

    // Process full 11-char blocks → 8 bytes each. Arithmetic is checked: an
    // 11-char block can encode a value above 2^64-1 (58^11 > u64::MAX), and a
    // wrapping multiply/add would silently decode garbage. Reject instead.
    let mut i = 0;
    while significant.len() - i >= 11 {
        let block = &significant[i..i + 11];
        let mut value: u128 = 0;
        for &c in block {
            value = value
                .checked_mul(58)
                .and_then(|v| v.checked_add(u128::from(digit(c))))?;
            if value > u128::from(u64::MAX) {
                return None;
            }
        }
        out.extend_from_slice(&(value as u64).to_be_bytes());
        i += 11;
    }

    // Final partial block (2,3,5,6,7,8,10 chars → 1,2,3,4,5,6,7 bytes)
    let rem = significant.len() - i;
    if rem > 0 {
        // The only valid remainder lengths are those produced by the encoder.
        if ![2usize, 3, 5, 6, 7, 8, 10].contains(&rem) {
            return None;
        }
        let block = &significant[i..];
        let mut value: u128 = 0;
        for &c in block {
            value = value
                .checked_mul(58)
                .and_then(|v| v.checked_add(u128::from(digit(c))))?;
        }
        let nbytes = match rem {
            2 => 1,
            3 => 2,
            5 => 3,
            6 => 4,
            7 => 5,
            8 => 6,
            10 => 7,
            _ => unreachable!(),
        };
        // Reject a non-canonical final block whose value overflows the output
        // width (it could not have been produced by `base58_encode`).
        let max = 1u128 << (nbytes * 8);
        if value >= max {
            return None;
        }
        let be = (value as u64).to_be_bytes();
        out.extend_from_slice(&be[8 - nbytes..]);
    }

    Some(out)
}

/// Decode and validate a **standard** Monero address for `network`:
/// `prefix || spend_pub || view_pub || keccak256(prefix‖spend‖view)[..4]`.
///
/// Subaddress and integrated addresses are rejected rather than silently
/// mishandled by the standard-address tx-pubkey rule.
pub(crate) fn decode_standard_address(
    address: &str,
    network: &str,
) -> Result<(crypto_core::monero_tx::Destination, [u8; 32], [u8; 32]), PluginError> {
    let expected_prefix = match network {
        "monero" => 18u8,
        "monero-stagenet" => 24u8,
        "monero-testnet" => 53u8,
        "monero-regtest" => 18u8,
        _ => return Err(PluginError::UnsupportedNetwork(network.into())),
    };
    let decoded = base58_decode_bytes(address.trim())
        .ok_or_else(|| PluginError::InvalidAddress("not a valid Monero base58 address".into()))?;
    if decoded.len() != 69 {
        return Err(PluginError::InvalidAddress(format!(
            "XMR send supports standard addresses only (expected 69 decoded bytes, got {})",
            decoded.len()
        )));
    }
    let (payload, checksum) = decoded.split_at(decoded.len() - 4);
    let Some(&prefix) = payload.first() else {
        return Err(PluginError::InvalidAddress("empty address payload".into()));
    };
    if prefix != expected_prefix {
        return Err(PluginError::InvalidAddress(format!(
            "address prefix {prefix:#04x} is not a {network} standard address (expected {expected_prefix:#04x}; subaddress/integrated addresses are not supported)"
        )));
    }
    use sha3::Digest;
    let mut hasher = sha3::Keccak256::new();
    hasher.update(payload);
    let digest: [u8; 32] = hasher.finalize().into();
    if &digest[..4] != checksum {
        return Err(PluginError::InvalidAddress(
            "address checksum mismatch".into(),
        ));
    }
    let mut spend_bytes = [0u8; 32];
    spend_bytes.copy_from_slice(&payload[1..33]);
    let mut view_bytes = [0u8; 32];
    view_bytes.copy_from_slice(&payload[33..65]);
    let spend = CompressedEdwardsY(spend_bytes)
        .decompress()
        .ok_or_else(|| {
            PluginError::InvalidAddress("address spend public key is not a valid point".into())
        })?;
    let view = CompressedEdwardsY(view_bytes).decompress().ok_or_else(|| {
        PluginError::InvalidAddress("address view public key is not a valid point".into())
    })?;
    Ok((
        crypto_core::monero_tx::Destination::standard(spend, view),
        spend_bytes,
        view_bytes,
    ))
}

/// Decode a standard Monero address into its compressed spend and view public
/// keys for callers that only need the public keys (the bundled LWS backend,
/// ).
///
/// `network_hint` is `"monero"`, `"monero-stagenet"`, `"monero-testnet"`,
/// `"monero-regtest"`, or empty to infer the network from the address prefix
/// (mainnet/regtest `0x12`, stagenet `0x18`, testnet `0x35`). The checksum is
/// verified and subaddress / integrated addresses are rejected, same as the
/// send path.
pub fn decode_standard_address_pub(
    address: &str,
    network_hint: &str,
) -> Result<([u8; 32], [u8; 32]), PluginError> {
    let network = if network_hint.trim().is_empty() {
        let decoded = base58_decode_bytes(address.trim()).ok_or_else(|| {
            PluginError::InvalidAddress("not a valid Monero base58 address".into())
        })?;
        let prefix = decoded.first().copied().unwrap_or(0);
        match prefix {
            18 => "monero",
            24 => "monero-stagenet",
            53 => "monero-testnet",
            other => {
                return Err(PluginError::InvalidAddress(format!(
                    "unsupported Monero address prefix {other:#04x} (expected mainnet/regtest 0x12, stagenet 0x18 or testnet 0x35)"
                )));
            }
        }
    } else {
        network_hint.trim()
    };
    let (_destination, spend_bytes, view_bytes) = decode_standard_address(address, network)?;
    Ok((spend_bytes, view_bytes))
}

// ── Monero address encoding (base58 with checksum) ─────────────────────────

/// Encode raw address bytes into a Monero base58 address string.
///
/// Format: network_byte || public_spend_key || public_view_key
/// With a 4-byte keccak256 checksum appended.
pub(crate) fn monero_address_encode(bytes: &[u8]) -> Result<String, PluginError> {
    use sha3::Digest;
    let mut hasher = sha3::Keccak256::new();
    hasher.update(bytes);
    let checksum: [u8; 32] = hasher.finalize().into();
    let mut raw = bytes.to_vec();
    raw.extend_from_slice(&checksum[..4]);
    base58_encode(&raw)
}

/// Encode bytes as base58 (Monero-style block-based algorithm).
///
/// Monero does NOT use Bitcoin's big-integer base58. Instead, it processes
/// the data in 8-byte blocks, each producing 11 base58 characters.
/// Reference: https://monerodocs.org/cryptography/base58/
pub(crate) fn base58_encode(data: &[u8]) -> Result<String, PluginError> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    if data.is_empty() {
        return Ok(String::new());
    }

    // Count leading zero bytes
    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();

    // Process the non-zero portion in 8-byte blocks
    let non_zero = &data[leading_zeros..];
    let mut result = String::new();

    // Add '1' for each leading zero byte
    for _ in 0..leading_zeros {
        result.push('1');
    }

    // Process full 8-byte blocks
    let full_blocks = non_zero.len() / 8;
    let remaining = non_zero.len() % 8;

    for block_idx in 0..full_blocks {
        let block_start = block_idx * 8;
        let block = &non_zero[block_start..block_start + 8];
        let mut value = u64::from_be_bytes(
            block
                .try_into()
                .expect("block slice is always 8 bytes as guarded by loop bounds"),
        );

        let mut block_chars = Vec::with_capacity(11);
        for _ in 0..11 {
            block_chars.push(ALPHABET[(value % 58) as usize]);
            value /= 58;
        }
        // Reverse because we extracted least-significant first
        for c in block_chars.into_iter().rev() {
            result.push(c as char);
        }
    }

    // Process remaining 1-7 bytes
    if remaining > 0 {
        let block_start = full_blocks * 8;
        let block = &non_zero[block_start..];
        let mut value = 0u64;
        for &b in block {
            value = (value << 8) | (b as u64);
        }

        // Number of base58 chars needed for r bytes: ceil(r * log2(256) / log2(58))
        // r=1→2, r=2→3, r=3→5, r=4→6, r=5→7, r=6→8, r=7→10
        let num_chars = match remaining {
            1 => 2,
            2 => 3,
            3 => 5,
            4 => 6,
            5 => 7,
            6 => 8,
            7 => 10,
            _ => 0,
        };

        let mut block_chars = Vec::with_capacity(num_chars);
        for _ in 0..num_chars {
            block_chars.push(ALPHABET[(value % 58) as usize]);
            value /= 58;
        }
        for c in block_chars.into_iter().rev() {
            result.push(c as char);
        }
    }

    Ok(result)
}
