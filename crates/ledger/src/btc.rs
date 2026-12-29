//! Ledger Bitcoin app commands.
//!
//! Implements the current app protocol (app-bitcoin >= 2.1.0):
//! `CLA = 0xE1`, `P1 = 0`, `P2 = 0x01` (protocol version 1).
//!
//! Sources: `LedgerHQ/app-bitcoin/doc/bitcoin.md` (GET_EXTENDED_PUBKEY,
//! GET_WALLET_ADDRESS, SIGN_PSBT, GET_MASTER_FINGERPRINT) and
//! `LedgerHQ/app-bitcoin/doc/wallet.md`.
//!
//! Address derivation and PSBT signing require the BIP-388 wallet-policy
//! protocol (wallet id, key-information Merkle tree, interactive `0xE000`
//! client commands). This layer only implements the stateless
//! `GET_EXTENDED_PUBKEY` and `GET_MASTER_FINGERPRINT` commands.

use crate::apdu::{Apdu, exchange};
use crate::error::LedgerError;
use crate::path::{encode_path_components, parse_bip32_path};
use crate::transport::Transport;

/// Bitcoin app class byte for the current protocol (app >= 2.1.0).
pub const BTC_CLA: u8 = 0xE1;
/// Legacy Bitcoin app class byte (pre-2.0 app; not used by this module).
pub const BTC_LEGACY_CLA: u8 = 0xE0;
/// `P2` protocol version for app-bitcoin >= 2.1.0.
pub const BTC_PROTOCOL_V1: u8 = 0x01;
/// `P1` is reserved and must be zero in v2.1 commands.
pub const BTC_P1_DEFAULT: u8 = 0x00;

pub const INS_GET_EXTENDED_PUBKEY: u8 = 0x00;
pub const INS_REGISTER_WALLET: u8 = 0x02;
pub const INS_GET_WALLET_ADDRESS: u8 = 0x03;
pub const INS_SIGN_PSBT: u8 = 0x04;
pub const INS_GET_MASTER_FINGERPRINT: u8 = 0x05;
pub const INS_SIGN_MESSAGE: u8 = 0x10;

/// Maximum derivation steps accepted by `GET_EXTENDED_PUBKEY` (app >= 2.1.0).
pub const BTC_MAX_PATH_COMPONENTS: usize = 8;

/// Serialized BIP-32 extended public key returned by the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xpub {
    /// 4-byte version (`0x0488b21e` xpub mainnet, `0x043587cf` tpub testnet).
    pub version: [u8; 4],
    /// Depth in the BIP-32 tree (number of derived steps).
    pub depth: u8,
    /// Parent key fingerprint.
    pub parent_fingerprint: [u8; 4],
    /// Child number of the last derived step.
    pub child_number: u32,
    /// 32-byte chain code.
    pub chain_code: [u8; 32],
    /// 33-byte compressed secp256k1 public key.
    pub pubkey: [u8; 33],
}

impl Xpub {
    /// Parses the 78-byte BIP-32 serialization returned by the device.
    pub fn parse(raw: &[u8]) -> Result<Self, LedgerError> {
        if raw.len() != 78 {
            return Err(LedgerError::Malformed(
                "extended public key is not 78 bytes",
            ));
        }
        let mut version = [0u8; 4];
        version.copy_from_slice(&raw[0..4]);
        let depth = raw[4];
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&raw[5..9]);
        let mut child = [0u8; 4];
        child.copy_from_slice(&raw[9..13]);
        let child_number = u32::from_be_bytes(child);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&raw[13..45]);
        let mut pubkey = [0u8; 33];
        pubkey.copy_from_slice(&raw[45..78]);
        if pubkey[0] != 0x02 && pubkey[0] != 0x03 {
            return Err(LedgerError::Malformed(
                "extended public key does not hold a compressed secp256k1 key",
            ));
        }
        Ok(Self {
            version,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            pubkey,
        })
    }

    /// Serializes back to the 78-byte BIP-32 form.
    pub fn to_bytes(&self) -> [u8; 78] {
        let mut raw = [0u8; 78];
        raw[0..4].copy_from_slice(&self.version);
        raw[4] = self.depth;
        raw[5..9].copy_from_slice(&self.parent_fingerprint);
        raw[9..13].copy_from_slice(&self.child_number.to_be_bytes());
        raw[13..45].copy_from_slice(&self.chain_code);
        raw[45..78].copy_from_slice(&self.pubkey);
        raw
    }

    /// `true` for the mainnet `xpub` version bytes.
    pub fn is_mainnet(&self) -> bool {
        self.version == [0x04, 0x88, 0xB2, 0x1E]
    }

    /// `true` for the testnet `tpub` version bytes.
    pub fn is_testnet(&self) -> bool {
        self.version == [0x04, 0x35, 0x87, 0xCF]
    }
}

/// Result of the high-level BTC public-key lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcPubkeyResult {
    /// 33-byte compressed public key.
    pub pubkey: Vec<u8>,
    /// Address, when a command in the supported protocol set returned one.
    ///
    /// `None` for the current `GET_EXTENDED_PUBKEY` path: the Bitcoin app only
    /// returns addresses through `GET_WALLET_ADDRESS` (INS `0x03`), which needs
    /// a BIP-388 wallet policy id and the interactive wallet-policy protocol.
    pub address: Option<String>,
}

/// Reads the serialized BIP-32 extended public key for `path`.
///
/// `display = true` asks the device to show the path and the xpub on its
/// screen and wait for user approval. The Bitcoin app rejects non-standard
/// paths when `display = false`.
pub fn get_extended_pubkey(
    transport: &mut dyn Transport,
    path: &str,
    display: bool,
) -> Result<Xpub, LedgerError> {
    let components = parse_bip32_path(path)?;
    if components.is_empty() || components.len() > BTC_MAX_PATH_COMPONENTS {
        return Err(LedgerError::BadPath(format!(
            "Bitcoin app requires 1..={BTC_MAX_PATH_COMPONENTS} path components: {path:?}"
        )));
    }
    let mut data = Vec::with_capacity(2 + 4 * components.len());
    data.push(u8::from(display));
    data.push(components.len() as u8);
    data.extend_from_slice(&encode_path_components(&components)?[1..]);

    let apdu = Apdu::new(
        BTC_CLA,
        INS_GET_EXTENDED_PUBKEY,
        BTC_P1_DEFAULT,
        BTC_PROTOCOL_V1,
        data,
    );
    let response = exchange(transport, &apdu)?;
    let xpub = Xpub::parse(&response)?;
    if usize::from(xpub.depth) != components.len() {
        return Err(LedgerError::Malformed(
            "extended public key depth does not match the requested path",
        ));
    }
    Ok(xpub)
}

/// High-level helper returning the compressed public key at `path`.
///
/// Currently wraps [`get_extended_pubkey`]; `address` is always `None` until
/// the wallet-policy address command lands (see [`BtcPubkeyResult::address`]).
pub fn get_extended_pubkey_or_address(
    transport: &mut dyn Transport,
    path: &str,
    display: bool,
) -> Result<BtcPubkeyResult, LedgerError> {
    let xpub = get_extended_pubkey(transport, path, display)?;
    Ok(BtcPubkeyResult {
        pubkey: xpub.pubkey.to_vec(),
        address: None,
    })
}

/// Reads the master key fingerprint (`GET_MASTER_FINGERPRINT`, INS `0x05`).
pub fn get_master_fingerprint(transport: &mut dyn Transport) -> Result<[u8; 4], LedgerError> {
    let apdu = Apdu::new(
        BTC_CLA,
        INS_GET_MASTER_FINGERPRINT,
        BTC_P1_DEFAULT,
        BTC_PROTOCOL_V1,
        Vec::new(),
    );
    let response = exchange(transport, &apdu)?;
    if response.len() != 4 {
        return Err(LedgerError::Malformed(
            "GET_MASTER_FINGERPRINT response is not 4 bytes",
        ));
    }
    let mut fingerprint = [0u8; 4];
    fingerprint.copy_from_slice(&response);
    Ok(fingerprint)
}

/// PSBT signing stub.
///
/// `SIGN_PSBT` (INS `0x04`) takes Merkle roots of the PSBTv2 global/input/
/// output maps plus a wallet policy id and HMAC, and returns signatures through
/// the interactive `YIELD` client command (`SW 0xE000`). That protocol needs
/// the wallet-policy layer (BIP-388 serialization, Merkle tree proofs,
/// `GET_PREIMAGE` / `GET_MERKLE_LEAF_PROOF` / `GET_MERKLE_LEAF_INDEX` /
/// `GET_MORE_ELEMENTS` handlers) and is not implemented yet.
pub fn sign_psbt(_transport: &mut dyn Transport, _psbt_v2: &[u8]) -> Result<Vec<u8>, LedgerError> {
    Err(LedgerError::Unsupported(
        "BTC PSBT signing protocol not implemented yet".to_string(),
    ))
}
