//! Ledger Ethereum app commands.
//!
//! `CLA = 0xE0`. Sources: `LedgerHQ/app-ethereum/doc/ethapp.asc`,
//! `LedgerHQ/app-ethereum/src/apdu_constants.h`,
//! `LedgerHQ/ledger-live/libs/ledgerjs/packages/hw-app-eth/src/Eth.ts` and
//! `ethereum/go-ethereum/accounts/usbwallet/ledger.go`.

use crate::apdu::{Apdu, exchange};
use crate::error::LedgerError;
use crate::path::{encode_path_components, parse_bip32_path};
use crate::transport::Transport;
use sha3::{Digest, Keccak256};

/// Ethereum app class byte.
pub const ETH_CLA: u8 = 0xE0;
pub const INS_GET_PUBLIC_KEY: u8 = 0x02;
pub const INS_SIGN_TRANSACTION: u8 = 0x04;
pub const INS_GET_APP_CONFIGURATION: u8 = 0x06;

/// `P1` for `SIGN_TRANSACTION`: first chunk (carries the BIP-32 path).
pub const P1_FIRST_CHUNK: u8 = 0x00;
/// `P1` for `SIGN_TRANSACTION`: any following chunk.
pub const P1_MORE_CHUNK: u8 = 0x80;
/// `P2` for `GET_PUBLIC_KEY`: do not return the chain code.
pub const P2_NO_CHAIN_CODE: u8 = 0x00;
/// `P2` for `GET_PUBLIC_KEY`: append the 32-byte chain code.
pub const P2_CHAIN_CODE: u8 = 0x01;

/// Maximum BIP-32 path components accepted by the Ethereum app.
pub const ETH_MAX_PATH_COMPONENTS: usize = 10;
/// Largest `SIGN_TRANSACTION` data chunk (`Lc` is one byte).
pub const ETH_MAX_CHUNK: usize = 255;

/// Public key and address returned by `GET_PUBLIC_KEY`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthAddress {
    /// Lowercase/digit ASCII address with a `0x` prefix, as returned by the
    /// device (the device sends 40 hex characters without the prefix).
    pub address: String,
    /// 65-byte uncompressed secp256k1 public key (`0x04 || X || Y`).
    pub pubkey: [u8; 65],
    /// 32-byte chain code when requested.
    pub chain_code: Option<[u8; 32]>,
}

/// Application flags and version from `GET_APP_CONFIGURATION`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthAppConfig {
    pub flags: u8,
    pub version_major: u8,
    pub version_minor: u8,
    pub version_patch: u8,
}

impl EthAppConfig {
    /// Bit 0 of `flags`: arbitrary-data (blind) signing enabled by the user.
    pub fn arbitrary_data_enabled(&self) -> bool {
        self.flags & 0x01 != 0
    }
    /// Bit 1 of `flags`: ERC-20 provisioning necessary.
    pub fn erc20_provisioning_necessary(&self) -> bool {
        self.flags & 0x02 != 0
    }
    /// Bit 2 of `flags`: Stark signing enabled.
    pub fn stark_enabled(&self) -> bool {
        self.flags & 0x04 != 0
    }
    /// Bit 3 of `flags`: Stark v2 supported.
    pub fn starkv2_supported(&self) -> bool {
        self.flags & 0x08 != 0
    }
}

/// Signature returned by `SIGN_TRANSACTION`.
///
/// Modern app firmware returns 65 bytes `v || r || s`.
///
/// * Typed transactions (EIP-2930/1559/4844/7702): `v` is the y-parity `0/1`.
/// * Legacy transactions: `v` is the single low byte of
///   `chain_id * 2 + 35 + parity` (the device prints it as one byte; reconstruct
///   the full EIP-155 `v` from the chain id and the parity, see ledger-live
///   `getV`/`getParity`).
///
/// A legacy firmware response carrying a DER signature followed by a parity
/// byte is also accepted (best effort, see [`parse_signature_response`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthSignature {
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

/// Returns the address and public key at `path`.
///
/// `display = true` makes the device show the address and wait for user
/// confirmation before answering.
pub fn get_address(
    transport: &mut dyn Transport,
    path: &str,
    display: bool,
) -> Result<EthAddress, LedgerError> {
    get_address_inner(transport, path, display, false)
}

/// Like [`get_address`], additionally requesting the 32-byte chain code
/// (`P2 = 0x01`).
pub fn get_address_with_chain_code(
    transport: &mut dyn Transport,
    path: &str,
    display: bool,
) -> Result<EthAddress, LedgerError> {
    get_address_inner(transport, path, display, true)
}

fn get_address_inner(
    transport: &mut dyn Transport,
    path: &str,
    display: bool,
    chain_code: bool,
) -> Result<EthAddress, LedgerError> {
    let components = parse_bip32_path(path)?;
    if components.is_empty() || components.len() > ETH_MAX_PATH_COMPONENTS {
        return Err(LedgerError::BadPath(format!(
            "Ethereum app requires 1..={ETH_MAX_PATH_COMPONENTS} path components: {path:?}"
        )));
    }
    let data = encode_path_components(&components)?;
    let apdu = Apdu::new(
        ETH_CLA,
        INS_GET_PUBLIC_KEY,
        u8::from(display),
        if chain_code {
            P2_CHAIN_CODE
        } else {
            P2_NO_CHAIN_CODE
        },
        data,
    );
    let response = exchange(transport, &apdu)?;
    parse_address_response(&response, chain_code)
}

fn parse_address_response(
    response: &[u8],
    expect_chain_code: bool,
) -> Result<EthAddress, LedgerError> {
    if response.len() < 2 {
        return Err(LedgerError::Malformed(
            "ETH GET_PUBLIC_KEY response is too short",
        ));
    }
    let pubkey_len = usize::from(response[0]);
    if pubkey_len != 65 {
        return Err(LedgerError::Malformed(
            "ETH GET_PUBLIC_KEY public key length is not 65",
        ));
    }
    if response.len() < 1 + 65 + 1 {
        return Err(LedgerError::Malformed(
            "ETH GET_PUBLIC_KEY response is truncated before the address length",
        ));
    }
    let mut pubkey = [0u8; 65];
    pubkey.copy_from_slice(&response[1..66]);
    if pubkey[0] != 0x04 {
        return Err(LedgerError::Malformed(
            "ETH GET_PUBLIC_KEY public key is not uncompressed",
        ));
    }
    let address_len = usize::from(response[66]);
    if address_len != 40 {
        return Err(LedgerError::Malformed(
            "ETH GET_PUBLIC_KEY address length is not 40",
        ));
    }
    let address_end = 67 + 40;
    if response.len() < address_end {
        return Err(LedgerError::Malformed(
            "ETH GET_PUBLIC_KEY response is truncated inside the address",
        ));
    }
    let address_bytes = &response[67..address_end];
    if !address_bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(LedgerError::Malformed(
            "ETH GET_PUBLIC_KEY address is not ASCII hex",
        ));
    }
    let address_text = std::str::from_utf8(address_bytes)
        .map_err(|_| LedgerError::Malformed("ETH GET_PUBLIC_KEY address is not UTF-8"))?;

    // Never trust the device-provided address string blindly: verify it is the
    // last 20 bytes of keccak256(pubkey[1..65]) (Ethereum address derivation).
    let derived = Keccak256::digest(&pubkey[1..65]);
    let expected_address = &derived[12..32];
    let observed_address = hex::decode(address_text)
        .map_err(|_| LedgerError::Malformed("ETH GET_PUBLIC_KEY address is not ASCII hex"))?;
    if observed_address.len() != 20 || observed_address.as_slice() != expected_address {
        return Err(LedgerError::Malformed(
            "ETH GET_PUBLIC_KEY address does not match the public key",
        ));
    }

    let chain_code = if expect_chain_code {
        if response.len() != address_end + 32 {
            return Err(LedgerError::Malformed(
                "ETH GET_PUBLIC_KEY response has the wrong length for a chain code",
            ));
        }
        let mut code = [0u8; 32];
        code.copy_from_slice(&response[address_end..address_end + 32]);
        Some(code)
    } else {
        if response.len() != address_end {
            return Err(LedgerError::Malformed(
                "ETH GET_PUBLIC_KEY response has unexpected trailing bytes",
            ));
        }
        None
    };

    Ok(EthAddress {
        address: format!("0x{address_text}"),
        pubkey,
        chain_code,
    })
}

/// Reads the app configuration (`GET_APP_CONFIGURATION`, INS `0x06`).
pub fn get_app_configuration(transport: &mut dyn Transport) -> Result<EthAppConfig, LedgerError> {
    let apdu = Apdu::new(ETH_CLA, INS_GET_APP_CONFIGURATION, 0x00, 0x00, Vec::new());
    let response = exchange(transport, &apdu)?;
    if response.len() != 4 {
        return Err(LedgerError::Malformed(
            "GET_APP_CONFIGURATION response is not 4 bytes",
        ));
    }
    Ok(EthAppConfig {
        flags: response[0],
        version_major: response[1],
        version_minor: response[2],
        version_patch: response[3],
    })
}

/// Builds the APDU chunks that ask the device to sign an unsigned transaction.
///
/// Works for legacy and typed (EIP-2930/1559/4844/7702) transactions: the
/// device is sent the raw unsigned transaction bytes as-is, prefixed in the
/// first chunk with the encoded BIP-32 path. Data is split into 255-byte
/// chunks; `P1` is `0x00` for the first chunk and `0x80` after it.
///
/// Ledger Live additionally avoids splitting a *legacy* transaction right
/// before its final `v, r, s` fields (`safeChunkTransaction`); that quirk is
/// not reproduced here, so extremely rare legacy splits at that exact boundary
/// may be rejected by older firmware. Typed transactions are unaffected.
pub fn sign_legacy_or_eip1559(path: &str, raw_tx: &[u8]) -> Result<Vec<Apdu>, LedgerError> {
    if raw_tx.is_empty() {
        return Err(LedgerError::Malformed("raw transaction must not be empty"));
    }
    let components = parse_bip32_path(path)?;
    if components.is_empty() || components.len() > ETH_MAX_PATH_COMPONENTS {
        return Err(LedgerError::BadPath(format!(
            "Ethereum app requires 1..={ETH_MAX_PATH_COMPONENTS} path components: {path:?}"
        )));
    }
    let path_data = encode_path_components(&components)?;
    let mut payload = Vec::with_capacity(path_data.len() + raw_tx.len());
    payload.extend_from_slice(&path_data);
    payload.extend_from_slice(raw_tx);

    let mut apdus = Vec::with_capacity(payload.len().div_ceil(ETH_MAX_CHUNK));
    for (index, chunk) in payload.chunks(ETH_MAX_CHUNK).enumerate() {
        apdus.push(Apdu::new(
            ETH_CLA,
            INS_SIGN_TRANSACTION,
            if index == 0 {
                P1_FIRST_CHUNK
            } else {
                P1_MORE_CHUNK
            },
            0x00,
            chunk.to_vec(),
        ));
    }
    Ok(apdus)
}

/// Sends the unsigned transaction in chunks and parses the signature from the
/// final response.
///
/// Each APDU must be confirmed on the device for every non-first chunk flow;
/// the final chunk's response carries the signature (see [`EthSignature`]).
pub fn sign_transaction(
    transport: &mut dyn Transport,
    path: &str,
    raw_tx: &[u8],
) -> Result<EthSignature, LedgerError> {
    let apdus = sign_legacy_or_eip1559(path, raw_tx)?;
    let mut last = Vec::new();
    for apdu in &apdus {
        // Intermediate chunks answer with an empty data field and SW 0x9000;
        // the signature arrives with the last chunk's response.
        last = exchange(transport, apdu)?;
    }
    parse_signature_response(&last)
}

/// Parses an Ethereum app signature response.
///
/// * 65 bytes: `v || r || s` (current firmware, verified against ledger-live
///   `Eth.ts` and go-ethereum `ledger.go`).
/// * DER `SEQUENCE` followed by one parity byte: legacy firmware format;
///   parsed best effort. The `SEQUENCE` tag may be `0x30` or the Ledger SDK's
///   `0x31` odd-`y` variant: `0x31` encodes `CX_ECCINFO_PARITY_ODD` in the low
///   bit of the tag, so it is only accepted with an odd trailing parity byte.
///   Not verified against a physical device in this crate.
///
/// Every parsed signature must be canonical and low-`S` (`0 < s <= n/2`,
/// matching Ethereum's EIP-2 rule); high-`S` or out-of-range scalars are
/// malformed.
pub fn parse_signature_response(response: &[u8]) -> Result<EthSignature, LedgerError> {
    if response.len() == 65 {
        let mut r = [0u8; 32];
        r.copy_from_slice(&response[1..33]);
        let mut s = [0u8; 32];
        s.copy_from_slice(&response[33..65]);
        validate_low_s(&r, &s)?;
        return Ok(EthSignature {
            v: response[0],
            r,
            s,
        });
    }
    if response.len() >= 8 && (response[0] == 0x30 || response[0] == 0x31) {
        return parse_der_signature_with_parity(response);
    }
    Err(LedgerError::Malformed(
        "unexpected ETH SIGN_TRANSACTION response format",
    ))
}

/// secp256k1 group order `n` (big-endian).
const SECP256K1_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// `floor(n / 2)`: the largest `S` accepted by Ethereum's low-S rule.
const SECP256K1_HALF_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

fn is_zero(bytes: &[u8; 32]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// Lexicographic big-endian comparison.
fn cmp_be(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    a.iter().cmp(b.iter())
}

/// Reject zero, `>= n`, and high-`S` (`> n/2`) scalars.
fn validate_low_s(r: &[u8; 32], s: &[u8; 32]) -> Result<(), LedgerError> {
    if is_zero(r) || cmp_be(r, &SECP256K1_N) != std::cmp::Ordering::Less {
        return Err(LedgerError::Malformed(
            "signature r is zero or not below the secp256k1 order",
        ));
    }
    if is_zero(s) || cmp_be(s, &SECP256K1_HALF_N) == std::cmp::Ordering::Greater {
        return Err(LedgerError::Malformed(
            "signature s is zero or not low-S (EIP-2)",
        ));
    }
    Ok(())
}

fn parse_der_signature_with_parity(response: &[u8]) -> Result<EthSignature, LedgerError> {
    if response.len() < 8 {
        return Err(LedgerError::Malformed(
            "legacy DER signature response is too short",
        ));
    }
    let tag = response[0];
    if tag != 0x30 && tag != 0x31 {
        return Err(LedgerError::Malformed(
            "legacy DER signature has an unexpected SEQUENCE tag",
        ));
    }
    let sequence_len = usize::from(response[1]);
    if sequence_len >= 0x80 {
        return Err(LedgerError::Malformed(
            "legacy DER signature uses a long-form length",
        ));
    }
    let sequence_end = 2 + sequence_len;
    if sequence_end + 1 != response.len() {
        return Err(LedgerError::Malformed(
            "legacy DER signature length does not match the response",
        ));
    }
    let (r, next) = parse_der_integer(response, 2, sequence_end)?;
    let (s, next) = parse_der_integer(response, next, sequence_end)?;
    if next != sequence_end {
        return Err(LedgerError::Malformed(
            "legacy DER signature has trailing data inside the sequence",
        ));
    }
    let parity = response[sequence_end];
    if parity > 1 {
        return Err(LedgerError::Malformed(
            "legacy signature parity byte is not 0 or 1",
        ));
    }
    // `0x31` is the SDK's odd-y tag (SEQUENCE tag | CX_ECCINFO_PARITY_ODD):
    // it must agree with the trailing parity byte.
    if tag == 0x31 && parity != 1 {
        return Err(LedgerError::Malformed(
            "legacy DER odd-y tag 0x31 disagrees with parity byte 0",
        ));
    }
    validate_low_s(&r, &s)?;
    Ok(EthSignature { v: parity, r, s })
}

fn parse_der_integer(
    response: &[u8],
    start: usize,
    limit: usize,
) -> Result<([u8; 32], usize), LedgerError> {
    if start + 2 > limit || response[start] != 0x02 {
        return Err(LedgerError::Malformed(
            "legacy DER signature is missing an INTEGER",
        ));
    }
    let len = usize::from(response[start + 1]);
    let end = start + 2 + len;
    if len == 0 || len >= 0x80 || end > limit {
        return Err(LedgerError::Malformed(
            "legacy DER signature INTEGER has a bad length",
        ));
    }
    let mut value = &response[start + 2..end];
    if value[0] & 0x80 != 0 {
        return Err(LedgerError::Malformed(
            "legacy DER signature INTEGER is negative",
        ));
    }
    while value.len() > 1 && value[0] == 0 {
        value = &value[1..];
    }
    if value.len() > 32 {
        return Err(LedgerError::Malformed(
            "legacy DER signature INTEGER exceeds 32 bytes",
        ));
    }
    let mut out = [0u8; 32];
    out[32 - value.len()..].copy_from_slice(value);
    Ok((out, end))
}
