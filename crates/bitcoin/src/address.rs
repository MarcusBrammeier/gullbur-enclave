//! Bitcoin/Litecoin addresses: Base58Check, bech32 (BIP-173 segwit v0 P2WPKH)
//! and the [`Address`] type.
//!
//! `Address` mirrors rust-bitcoin's checked/unchecked split:
//! `"…".parse::<Address<NetworkUnchecked>>()` validates the encoding but not the
//! network; `require_network(network)` (or `require_params`) then checks that
//! the address belongs to that network. Constructors (`Address::p2wpkh`,
//! `p2pkh`, `p2sh`) return a checked `Address`.

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use crate::hash::{PubkeyHash, ScriptHash, WPubkeyHash, WScriptHash, sha256};
use crate::key::CompressedPublicKey;
use crate::network::{AddressParams, Network};
use crate::script::ScriptBuf;

/// Address encoding/parsing error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// Bech32 HRP was structurally invalid.
    #[error("invalid bech32 HRP {0:?}")]
    InvalidHrp(String),
    /// Bech32 HRP is not a known Bitcoin/Litecoin HRP.
    #[error("unknown bech32 HRP {0:?}")]
    UnknownHrp(String),
    /// Bech32 string mixed upper and lower case.
    #[error("mixed-case bech32 string")]
    MixedCase,
    /// Bech32 string exceeded the 90-character limit.
    #[error("invalid bech32 length {0}")]
    InvalidBech32Length(usize),
    /// Bech32 string had no separator.
    #[error("missing bech32 separator")]
    MissingSeparator,
    /// Bech32 string contained a character outside the bech32 charset.
    #[error("invalid bech32 character {0:?}")]
    InvalidBech32Character(char),
    /// Bech32 data values were out of range or had invalid length.
    #[error("invalid bech32 data")]
    InvalidBech32Data,
    /// Bech32 data had non-zero or invalid padding.
    #[error("invalid bech32 padding")]
    InvalidPadding,
    /// Bech32 checksum did not verify.
    #[error("invalid bech32 checksum")]
    InvalidBech32Checksum,
    /// A bech32m (witness v1+) string was supplied; only witness v0 is supported.
    #[error("bech32m (witness v1+) is not supported")]
    UnsupportedBech32m,
    /// Witness version other than 0 was supplied.
    #[error("unsupported witness version {0}")]
    UnsupportedWitnessVersion(u8),
    /// Witness program was not the 20-byte P2WPKH length.
    #[error("invalid witness program length {0}")]
    InvalidWitnessProgramLength(usize),
    /// Base58 string contained a character outside the base58 alphabet.
    #[error("invalid base58 character {0:?}")]
    InvalidBase58Character(char),
    /// Base58 string exceeded the maximum supported length (DoS guard for the
    /// quadratic decode loop).
    #[error("base58 string is too long ({0} characters, maximum 200)")]
    Base58TooLong(usize),
    /// Base58Check payload was too short or not 21 bytes.
    #[error("invalid base58 payload length {0}")]
    InvalidBase58PayloadLength(usize),
    /// Base58Check checksum did not verify.
    #[error("invalid address checksum")]
    InvalidChecksum,
    /// Legacy version byte is not a known Bitcoin/Litecoin address prefix.
    #[error("invalid legacy address prefix 0x{0:02x}")]
    InvalidPrefix(u8),
    /// Address does not belong to the requested network.
    #[error("address {found} is not valid for {expected}")]
    NetworkMismatch {
        /// Requested network name.
        expected: String,
        /// Address string.
        found: String,
    },
}

/// bech32 encoding (BIP-173, checksum constant 1), witness v0 P2WPKH only.
///
/// `encode`/`decode` deal with segwit v0 20-byte witness programs;
/// `encode_raw`/`decode_raw` are the lower-level bech32 primitive over 5-bit
/// data values (useful for testing and for future witness versions).
pub mod bech32 {
    use super::AddressError;

    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const BECH32_CONST: u32 = 1;
    const BECH32M_CONST: u32 = 0x2bc8_30a3;
    const MAX_BECH32_LEN: usize = 90;

    fn polymod(values: &[u8]) -> u32 {
        const GENERATORS: [u32; 5] = [
            0x3b6a_57b2,
            0x2650_8e6d,
            0x1ea1_19fa,
            0x3d42_33dd,
            0x2a14_62b3,
        ];
        let mut checksum: u32 = 1;
        for &value in values {
            let top = checksum >> 25;
            checksum = ((checksum & 0x01ff_ffff) << 5) ^ u32::from(value);
            for (i, generator) in GENERATORS.iter().enumerate() {
                if (top >> i) & 1 == 1 {
                    checksum ^= generator;
                }
            }
        }
        checksum
    }

    fn hrp_expand(hrp: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
        for byte in hrp.bytes() {
            out.push(byte >> 5);
        }
        out.push(0);
        for byte in hrp.bytes() {
            out.push(byte & 31);
        }
        out
    }

    fn charset_value(byte: u8) -> Option<u8> {
        CHARSET
            .iter()
            .position(|&candidate| candidate == byte)
            .map(|index| index as u8)
    }

    /// Convert between bit widths, as specified by BIP-173.
    fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, AddressError> {
        let mut accumulator: u32 = 0;
        let mut bits: u32 = 0;
        let max_value: u32 = (1 << to) - 1;
        let max_accumulator: u32 = (1 << (from + to - 1)) - 1;
        let mut out = Vec::with_capacity((data.len() * from as usize) / to as usize + 1);
        for &value in data {
            let value = u32::from(value);
            if value >> from != 0 {
                return Err(AddressError::InvalidBech32Data);
            }
            accumulator = ((accumulator << from) | value) & max_accumulator;
            bits += from;
            while bits >= to {
                bits -= to;
                out.push(((accumulator >> bits) & max_value) as u8);
            }
        }
        if pad {
            if bits > 0 {
                out.push(((accumulator << (to - bits)) & max_value) as u8);
            }
        } else if bits >= from || (bits > 0 && ((accumulator << (to - bits)) & max_value) != 0) {
            return Err(AddressError::InvalidPadding);
        }
        Ok(out)
    }

    /// Encode raw 5-bit data values with a bech32 checksum.
    pub fn encode_raw(hrp: &str, data: &[u8]) -> Result<String, AddressError> {
        if hrp.is_empty() || hrp.len() > 83 || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
            return Err(AddressError::InvalidHrp(hrp.to_string()));
        }
        if data.iter().any(|&value| value >= 32) {
            return Err(AddressError::InvalidBech32Data);
        }
        let hrp = hrp.to_ascii_lowercase();
        let mut values = hrp_expand(&hrp);
        values.extend_from_slice(data);
        values.extend_from_slice(&[0u8; 6]);
        let checksum = polymod(&values) ^ BECH32_CONST;

        let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
        out.push_str(&hrp);
        out.push('1');
        for &value in data {
            out.push(CHARSET[value as usize] as char);
        }
        for i in 0..6 {
            let value = ((checksum >> (5 * (5 - i))) & 31) as usize;
            out.push(CHARSET[value] as char);
        }
        Ok(out)
    }

    /// Decode a bech32 string into its lowercase HRP and raw 5-bit data values
    /// (checksum removed). Rejects bech32m.
    pub fn decode_raw(s: &str) -> Result<(String, Vec<u8>), AddressError> {
        if s.len() > MAX_BECH32_LEN {
            return Err(AddressError::InvalidBech32Length(s.len()));
        }
        if s.is_empty() {
            return Err(AddressError::InvalidBech32Length(0));
        }
        let bytes = s.as_bytes();
        if bytes.iter().any(|&b| !(33..=126).contains(&b)) {
            return Err(AddressError::InvalidBech32Character(
                s.chars()
                    .find(|c| !('!'..='~').contains(c))
                    .unwrap_or('\u{0}'),
            ));
        }
        let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
        let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
        if has_lower && has_upper {
            return Err(AddressError::MixedCase);
        }
        let lowered = s.to_ascii_lowercase();
        let separator = lowered.rfind('1').ok_or(AddressError::MissingSeparator)?;
        if separator == 0 {
            return Err(AddressError::InvalidHrp(String::new()));
        }
        let hrp = &lowered[..separator];
        let data_part = &lowered[separator + 1..];
        if data_part.len() < 6 {
            return Err(AddressError::InvalidBech32Data);
        }
        let mut data = Vec::with_capacity(data_part.len());
        for byte in data_part.bytes() {
            let value = charset_value(byte)
                .ok_or_else(|| AddressError::InvalidBech32Character(char::from(byte)))?;
            data.push(value);
        }
        let mut checksum_input = hrp_expand(hrp);
        checksum_input.extend_from_slice(&data);
        match polymod(&checksum_input) {
            BECH32_CONST => {}
            BECH32M_CONST => return Err(AddressError::UnsupportedBech32m),
            _ => return Err(AddressError::InvalidBech32Checksum),
        }
        data.truncate(data.len() - 6);
        Ok((hrp.to_string(), data))
    }

    /// Encode a segwit v0 20-byte witness program (P2WPKH) with `hrp`.
    pub fn encode_segwit_v0(hrp: &str, program: &[u8; 20]) -> Result<String, AddressError> {
        let mut data = Vec::with_capacity(33);
        data.push(0); // witness version 0
        data.extend_from_slice(&convert_bits(program, 8, 5, true)?);
        encode_raw(hrp, &data)
    }

    /// Decode a segwit v0 bech32 address into `(hrp, 20-byte witness program)`.
    ///
    /// Rejects bech32m, non-v0 witness versions, and non-20-byte programs.
    pub fn decode_segwit_v0(s: &str) -> Result<(String, [u8; 20]), AddressError> {
        let (hrp, data) = decode_raw(s)?;
        let (&version, rest) = data.split_first().ok_or(AddressError::InvalidBech32Data)?;
        if version != 0 {
            return Err(AddressError::UnsupportedWitnessVersion(version));
        }
        let program = convert_bits(rest, 5, 8, false)?;
        let program: [u8; 20] = program
            .try_into()
            .map_err(|v: Vec<u8>| AddressError::InvalidWitnessProgramLength(v.len()))?;
        Ok((hrp, program))
    }

    /// Encode a segwit v0 witness program of 20 bytes (P2WPKH) or 32 bytes
    /// (P2WSH) with `hrp`.
    pub fn encode_segwit_v0_program(hrp: &str, program: &[u8]) -> Result<String, AddressError> {
        if program.len() != 20 && program.len() != 32 {
            return Err(AddressError::InvalidWitnessProgramLength(program.len()));
        }
        let mut data = Vec::with_capacity(33);
        data.push(0); // witness version 0
        data.extend_from_slice(&convert_bits(program, 8, 5, true)?);
        encode_raw(hrp, &data)
    }

    /// Decode a segwit v0 bech32 address into `(hrp, witness program)` where
    /// the program is 20 bytes (P2WPKH) or 32 bytes (P2WSH).
    ///
    /// Rejects bech32m, non-v0 witness versions and other program lengths.
    pub fn decode_segwit_v0_program(s: &str) -> Result<(String, Vec<u8>), AddressError> {
        let (hrp, data) = decode_raw(s)?;
        let (&version, rest) = data.split_first().ok_or(AddressError::InvalidBech32Data)?;
        if version != 0 {
            return Err(AddressError::UnsupportedWitnessVersion(version));
        }
        let program = convert_bits(rest, 5, 8, false)?;
        if program.len() != 20 && program.len() != 32 {
            return Err(AddressError::InvalidWitnessProgramLength(program.len()));
        }
        Ok((hrp, program))
    }

    /// Encode a segwit v0 20-byte witness program. Alias for
    /// [`encode_segwit_v0`].
    pub fn encode(hrp: &str, program: &[u8; 20]) -> Result<String, AddressError> {
        encode_segwit_v0(hrp, program)
    }

    /// Decode a segwit v0 bech32 address. Alias for [`decode_segwit_v0`].
    pub fn decode(s: &str) -> Result<(String, [u8; 20]), AddressError> {
        decode_segwit_v0(s)
    }
}

/// Base58Check encoding/decoding (Bitcoin alphabet, double-SHA256 checksum).
pub mod base58 {
    use super::AddressError;
    use crate::hash::sha256d;

    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    /// Maximum input length accepted by the quadratic base58 decoder. Every
    /// valid address is well under this (P2PKH/P2SH are ~34 chars); longer
    /// inputs are attacker-controlled DoS work and are rejected up front.
    pub const MAX_BASE58_LEN: usize = 200;

    /// Encode bytes in base58 (no checksum).
    fn encode(payload: &[u8]) -> String {
        let leading_zeros = payload.iter().take_while(|&&b| b == 0).count();
        let mut digits: Vec<u8> = Vec::new();
        for &byte in payload {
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
            out.push(ALPHABET[digit as usize] as char);
        }
        out
    }

    /// Decode base58 (no checksum).
    fn decode(s: &str) -> Result<Vec<u8>, AddressError> {
        if s.len() > MAX_BASE58_LEN {
            return Err(AddressError::Base58TooLong(s.len()));
        }
        let mut bytes: Vec<u8> = Vec::new();
        for ch in s.chars() {
            let value = if ch.is_ascii() {
                ALPHABET.iter().position(|&candidate| candidate == ch as u8)
            } else {
                None
            };
            let value = value.ok_or(AddressError::InvalidBase58Character(ch))? as u32;
            let mut carry = value;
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

    /// Encode `payload` with a 4-byte double-SHA256 Base58Check checksum.
    pub fn encode_check(payload: &[u8]) -> String {
        let checksum = sha256d(payload);
        let mut data = Vec::with_capacity(payload.len() + 4);
        data.extend_from_slice(payload);
        data.extend_from_slice(&checksum[..4]);
        encode(&data)
    }

    /// Decode a Base58Check string, verifying the checksum and returning the
    /// payload without the 4 checksum bytes.
    pub fn decode_check(s: &str) -> Result<Vec<u8>, AddressError> {
        let raw = decode(s)?;
        if raw.len() < 4 {
            return Err(AddressError::InvalidBase58PayloadLength(raw.len()));
        }
        let split = raw.len() - 4;
        let (payload, checksum) = raw.split_at(split);
        let expected = sha256d(payload);
        if checksum != &expected[..4] {
            return Err(AddressError::InvalidChecksum);
        }
        Ok(payload.to_vec())
    }
}

/// Marker type: address's network has been validated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkChecked;

/// Marker type: address parsed but not validated against a network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkUnchecked;

/// Sealed-ish marker trait for [`Address`] network validation state.
pub trait NetworkValidation {
    /// True for [`NetworkChecked`].
    const IS_CHECKED: bool;
}

impl NetworkValidation for NetworkChecked {
    const IS_CHECKED: bool = true;
}

impl NetworkValidation for NetworkUnchecked {
    const IS_CHECKED: bool = false;
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum AddressInner {
    P2pkh { hash: PubkeyHash, prefix: u8 },
    P2sh { hash: ScriptHash, prefix: u8 },
    P2wpkh { hash: WPubkeyHash, hrp: String },
    P2wsh { hash: WScriptHash, hrp: String },
}

/// A Bitcoin or Litecoin address.
///
/// `Address` defaults to the network-checked state. Parsing yields
/// `Address<NetworkUnchecked>`; call [`Address::require_network`] (or
/// `require_params`) to obtain a checked address.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Address<V: NetworkValidation = NetworkChecked> {
    inner: AddressInner,
    _marker: PhantomData<V>,
}

impl Address<NetworkChecked> {
    /// Construct a checked P2WPKH address from a compressed public key.
    pub fn p2wpkh(pk: &CompressedPublicKey, network: impl Into<AddressParams>) -> Self {
        let params = network.into();
        Self::p2wpkh_with_params(pk, &params)
    }

    /// Construct a checked P2WPKH address with explicit parameters.
    pub fn p2wpkh_with_params(pk: &CompressedPublicKey, params: &AddressParams) -> Self {
        let hash = pk.wpubkey_hash();
        Self {
            inner: AddressInner::P2wpkh {
                hash,
                hrp: params.hrp.to_string(),
            },
            _marker: PhantomData,
        }
    }

    /// Construct a checked P2WSH address from the witness script it commits to.
    pub fn p2wsh(witness_script: &ScriptBuf, network: impl Into<AddressParams>) -> Self {
        let params = network.into();
        Self::p2wsh_with_params(witness_script, &params)
    }

    /// Construct a checked P2WSH address from a witness script and explicit
    /// parameters.
    pub fn p2wsh_with_params(witness_script: &ScriptBuf, params: &AddressParams) -> Self {
        let hash = WScriptHash::from_byte_array(sha256(witness_script.as_bytes()));
        Self {
            inner: AddressInner::P2wsh {
                hash,
                hrp: params.hrp.to_string(),
            },
            _marker: PhantomData,
        }
    }

    /// Construct a checked P2WSH address from a 32-byte witness script hash.
    pub fn p2wsh_from_hash(
        hash: impl Into<WScriptHash>,
        network: impl Into<AddressParams>,
    ) -> Self {
        let params = network.into();
        Self {
            inner: AddressInner::P2wsh {
                hash: hash.into(),
                hrp: params.hrp.to_string(),
            },
            _marker: PhantomData,
        }
    }

    /// Construct a checked legacy P2PKH address from a pubkey hash.
    pub fn p2pkh(hash: impl Into<PubkeyHash>, network: impl Into<AddressParams>) -> Self {
        let params = network.into();
        Self::p2pkh_with_params(hash, &params)
    }

    /// Construct a checked legacy P2PKH address with explicit parameters.
    pub fn p2pkh_with_params(hash: impl Into<PubkeyHash>, params: &AddressParams) -> Self {
        Self {
            inner: AddressInner::P2pkh {
                hash: hash.into(),
                prefix: params.p2pkh_prefix,
            },
            _marker: PhantomData,
        }
    }

    /// Construct a checked legacy P2SH address from a script hash.
    pub fn p2sh(hash: impl Into<ScriptHash>, network: impl Into<AddressParams>) -> Self {
        let params = network.into();
        Self::p2sh_with_params(hash, &params)
    }

    /// Construct a checked legacy P2SH address with explicit parameters.
    pub fn p2sh_with_params(hash: impl Into<ScriptHash>, params: &AddressParams) -> Self {
        Self {
            inner: AddressInner::P2sh {
                hash: hash.into(),
                prefix: params.p2sh_prefix,
            },
            _marker: PhantomData,
        }
    }

    /// Alias for [`Address::p2sh`] matching rust-bitcoin's naming.
    pub fn p2sh_from_hash(hash: impl Into<ScriptHash>, network: impl Into<AddressParams>) -> Self {
        Self::p2sh(hash, network)
    }
}

impl Address<NetworkUnchecked> {
    /// Check that this address belongs to `network` and return a checked address.
    pub fn require_network(
        self,
        network: Network,
    ) -> Result<Address<NetworkChecked>, AddressError> {
        self.require_params(&network.params())
    }

    /// Check that this address belongs to `params` and return a checked address.
    pub fn require_params(
        self,
        params: &AddressParams,
    ) -> Result<Address<NetworkChecked>, AddressError> {
        if self.is_valid_for_params(params) {
            Ok(self.assume_checked())
        } else {
            Err(AddressError::NetworkMismatch {
                expected: params.name.to_string(),
                found: address_string(&self.inner).unwrap_or_default(),
            })
        }
    }

    /// Mark this address as network-checked without validating it.
    pub fn assume_checked(self) -> Address<NetworkChecked> {
        Address {
            inner: self.inner,
            _marker: PhantomData,
        }
    }
}

impl<V: NetworkValidation> Address<V> {
    /// Whether this address is valid for `network` (rust-bitcoin's semantics:
    /// legacy testnet/regtest/signet/testnet4 share prefixes; segwit checks
    /// the exact HRP).
    pub fn is_valid_for_network(&self, network: Network) -> bool {
        self.is_valid_for_params(&network.params())
    }

    /// Whether this address is valid for `params`.
    pub fn is_valid_for_params(&self, params: &AddressParams) -> bool {
        match &self.inner {
            AddressInner::P2pkh { prefix, .. } => *prefix == params.p2pkh_prefix,
            AddressInner::P2sh { prefix, .. } => {
                *prefix == params.p2sh_prefix || Some(*prefix) == params.p2sh_prefix_alt
            }
            AddressInner::P2wpkh { hrp, .. } => hrp == params.hrp,
            AddressInner::P2wsh { hrp, .. } => hrp == params.hrp,
        }
    }

    /// Return the output script for this address.
    pub fn script_pubkey(&self) -> ScriptBuf {
        match &self.inner {
            AddressInner::P2pkh { hash, .. } => ScriptBuf::p2pkh_script(hash.as_byte_array()),
            AddressInner::P2sh { hash, .. } => ScriptBuf::p2sh_script(hash.as_byte_array()),
            AddressInner::P2wpkh { hash, .. } => ScriptBuf::p2wpkh_script(hash.as_byte_array()),
            AddressInner::P2wsh { hash, .. } => ScriptBuf::p2wsh_script(hash.as_byte_array()),
        }
    }

    /// Return the output script, first checking that the address belongs to
    /// `params`.
    pub fn script_pubkey_with_params(
        &self,
        params: &AddressParams,
    ) -> Result<ScriptBuf, AddressError> {
        if !self.is_valid_for_params(params) {
            return Err(AddressError::NetworkMismatch {
                expected: params.name.to_string(),
                found: address_string(&self.inner).unwrap_or_default(),
            });
        }
        Ok(self.script_pubkey())
    }

    /// Return the P2PKH pubkey hash, if this is a P2PKH address.
    pub fn pubkey_hash(&self) -> Option<PubkeyHash> {
        match &self.inner {
            AddressInner::P2pkh { hash, .. } => Some(*hash),
            _ => None,
        }
    }

    /// Return the P2SH script hash, if this is a P2SH address.
    pub fn script_hash(&self) -> Option<ScriptHash> {
        match &self.inner {
            AddressInner::P2sh { hash, .. } => Some(*hash),
            _ => None,
        }
    }

    /// Return the P2WPKH witness program hash, if this is a P2WPKH address.
    pub fn witness_program_hash(&self) -> Option<WPubkeyHash> {
        match &self.inner {
            AddressInner::P2wpkh { hash, .. } => Some(*hash),
            _ => None,
        }
    }

    /// Return the P2WSH witness script hash, if this is a P2WSH address.
    pub fn witness_script_hash(&self) -> Option<WScriptHash> {
        match &self.inner {
            AddressInner::P2wsh { hash, .. } => Some(*hash),
            _ => None,
        }
    }
}

impl fmt::Display for Address<NetworkChecked> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_inner(&self.inner, f)
    }
}

impl fmt::Display for Address<NetworkUnchecked> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_inner(&self.inner, f)
    }
}

fn address_string(inner: &AddressInner) -> Result<String, AddressError> {
    match inner {
        AddressInner::P2pkh { hash, prefix } => {
            let mut payload = [0u8; 21];
            payload[0] = *prefix;
            payload[1..].copy_from_slice(hash.as_byte_array());
            Ok(base58::encode_check(&payload))
        }
        AddressInner::P2sh { hash, prefix } => {
            let mut payload = [0u8; 21];
            payload[0] = *prefix;
            payload[1..].copy_from_slice(hash.as_byte_array());
            Ok(base58::encode_check(&payload))
        }
        AddressInner::P2wpkh { hash, hrp } => bech32::encode_segwit_v0(hrp, hash.as_byte_array()),
        AddressInner::P2wsh { hash, hrp } => {
            bech32::encode_segwit_v0_program(hrp, hash.as_byte_array())
        }
    }
}

fn format_inner(inner: &AddressInner, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let encoded = address_string(inner).map_err(|_| fmt::Error)?;
    f.write_str(&encoded)
}

impl fmt::Debug for Address<NetworkChecked> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Debug for Address<NetworkUnchecked> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address<NetworkUnchecked>(")?;
        format_inner(&self.inner, f)?;
        write!(f, ")")
    }
}

impl FromStr for Address<NetworkUnchecked> {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Try bech32 segwit v0 (P2WPKH 20-byte or P2WSH 32-byte program) first.
        // If the string is valid bech32 with a known HRP, parse it; otherwise
        // fall back to Base58Check.
        if let Ok((hrp, program)) = bech32::decode_segwit_v0_program(s) {
            let known = matches!(hrp.as_str(), "bc" | "tb" | "bcrt" | "ltc" | "tltc");
            if !known {
                return Err(AddressError::UnknownHrp(hrp));
            }
            let inner = if program.len() == 20 {
                let mut bytes = [0u8; 20];
                bytes.copy_from_slice(&program);
                AddressInner::P2wpkh {
                    hash: WPubkeyHash::from_byte_array(bytes),
                    hrp,
                }
            } else {
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&program);
                AddressInner::P2wsh {
                    hash: WScriptHash::from_byte_array(bytes),
                    hrp,
                }
            };
            return Ok(Address {
                inner,
                _marker: PhantomData,
            });
        }

        // Legacy Base58Check.
        let payload = base58::decode_check(s)?;
        if payload.len() != 21 {
            return Err(AddressError::InvalidBase58PayloadLength(payload.len()));
        }
        let prefix = payload[0];
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&payload[1..]);
        let inner = match prefix {
            0x00 | 0x6f | 0x30 => AddressInner::P2pkh {
                hash: PubkeyHash::from_byte_array(hash),
                prefix,
            },
            0x05 | 0xc4 | 0x32 | 0x3a => AddressInner::P2sh {
                hash: ScriptHash::from_byte_array(hash),
                prefix,
            },
            other => return Err(AddressError::InvalidPrefix(other)),
        };
        Ok(Address {
            inner,
            _marker: PhantomData,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::bech32::{decode_raw, encode_raw};
    use crate::hash::{PubkeyHash, hash160};
    use crate::network::AddressParams;

    const G_COMPRESSED: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn g_key() -> CompressedPublicKey {
        CompressedPublicKey::from_slice(&hex::decode(G_COMPRESSED).expect("test vector"))
            .expect("valid key")
    }

    fn parse_unchecked(s: &str) -> Address<NetworkUnchecked> {
        s.parse::<Address<NetworkUnchecked>>()
            .expect("valid address")
    }

    #[test]
    fn bech32_bip173_vector() {
        let addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let (hrp, program) = bech32::decode(addr).expect("valid BIP-173 vector");
        assert_eq!(hrp, "bc");
        assert_eq!(
            hex::encode(program),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        assert_eq!(bech32::encode("bc", &program).expect("encode"), addr);
        // BIP-173 allows all-uppercase input; display canonicalizes lowercase.
        let upper = addr.to_ascii_uppercase();
        let (hrp_u, program_u) = bech32::decode(&upper).expect("uppercase valid");
        assert_eq!(hrp_u, "bc");
        assert_eq!(program_u, program);
    }

    #[test]
    fn bech32_rejects_invalid_checksum_case_and_version() {
        // Last character corrupted (BIP-173 invalid vector).
        assert_eq!(
            bech32::decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"),
            Err(AddressError::InvalidBech32Checksum)
        );
        // Mixed case.
        assert_eq!(
            bech32::decode("bc1QW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            Err(AddressError::MixedCase)
        );
        // Bech32m checksum (witness v1 encoding) is rejected.
        let v1 = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
        assert_eq!(bech32::decode(v1), Err(AddressError::UnsupportedBech32m));
        // Raw bech32 with a non-zero witness version reports the version.
        let data = [1u8; 33];
        let wrong_ver = encode_raw("bc", &data).expect("encode raw");
        assert_eq!(
            bech32::decode(&wrong_ver),
            Err(AddressError::UnsupportedWitnessVersion(1))
        );
        // 32-byte v0 program (P2WSH) is not P2WPKH and is rejected by decode().
        let p2wsh = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
        assert_eq!(
            bech32::decode(p2wsh),
            Err(AddressError::InvalidWitnessProgramLength(32))
        );
    }

    #[test]
    fn bech32_raw_roundtrip_and_errors() {
        let data = [0u8, 1, 2, 31, 5, 6, 7, 8];
        let encoded = encode_raw("test", &data).expect("encode raw");
        let (hrp, decoded) = decode_raw(&encoded).expect("decode raw");
        assert_eq!(hrp, "test");
        assert_eq!(decoded, data);
        assert_eq!(
            encode_raw("", &data),
            Err(AddressError::InvalidHrp(String::new()))
        );
        assert_eq!(
            decode_raw("no-separator"),
            Err(AddressError::MissingSeparator)
        );
        assert!(matches!(
            decode_raw("bc1qqqqqq"),
            Err(AddressError::InvalidBech32Checksum)
        ));
        assert!(matches!(
            encode_raw("bc", &[32]),
            Err(AddressError::InvalidBech32Data)
        ));
    }

    #[test]
    fn bech32_known_repo_addresses_roundtrip() {
        // Public BIP-39 test wallet, BTC testnet #0.
        let tb = "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl";
        let parsed = parse_unchecked(tb);
        assert_eq!(
            hex::encode(
                parsed
                    .witness_program_hash()
                    .expect("p2wpkh")
                    .as_byte_array()
            ),
            "d0c4a3ef09e997b6e99e397e518fe3e41a118ca1"
        );
        assert!(parsed.is_valid_for_network(Network::Testnet));
        assert!(parsed.is_valid_for_network(Network::Testnet4));
        assert!(parsed.is_valid_for_network(Network::Signet));
        assert!(!parsed.is_valid_for_network(Network::Bitcoin));
        assert!(!parsed.is_valid_for_network(Network::Regtest));
        assert_eq!(
            parsed
                .clone()
                .require_network(Network::Testnet4)
                .expect("valid")
                .to_string(),
            tb
        );
        assert!(parsed.clone().require_network(Network::Bitcoin).is_err());
        let script = parsed.script_pubkey();
        assert!(script.is_p2wpkh());
        assert_eq!(
            large_hex(&script),
            format!("0014{}", "d0c4a3ef09e997b6e99e397e518fe3e41a118ca1")
        );

        // Regtest address derived from seed 0x42..0x42, index 0.
        let bcrt = "bcrt1q8jxgf638tx5tmv3k3swxy2cjm59mfshqtxxur6";
        let parsed = parse_unchecked(bcrt);
        assert_eq!(
            hex::encode(
                parsed
                    .witness_program_hash()
                    .expect("p2wpkh")
                    .as_byte_array()
            ),
            "3c8c84ea2759a8bdb2368c1c622b12dd0bb4c2e0"
        );
        assert!(parsed.is_valid_for_network(Network::Regtest));
        assert!(!parsed.is_valid_for_network(Network::Testnet4));
        assert!(!parsed.is_valid_for_network(Network::Bitcoin));
        assert_eq!(
            parsed
                .clone()
                .require_network(Network::Regtest)
                .expect("valid")
                .to_string(),
            bcrt
        );
        assert!(parsed.require_network(Network::Testnet4).is_err());
        assert_eq!(parse_unchecked(bcrt).to_string(), bcrt);
    }

    fn large_hex(script: &ScriptBuf) -> String {
        hex::encode(script.as_bytes())
    }

    #[test]
    fn p2wsh_bip173_vector_and_script_address_roundtrip() {
        // BIP-173 P2WSH example.
        let addr = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
        let (hrp, program) = bech32::decode_segwit_v0_program(addr).expect("decode p2wsh");
        assert_eq!(hrp, "bc");
        assert_eq!(
            hex::encode(&program),
            "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
        );
        let program_arr: [u8; 32] = program.as_slice().try_into().expect("32-byte program");
        assert_eq!(
            bech32::encode_segwit_v0_program("bc", &program_arr).expect("encode p2wsh"),
            addr
        );
        // The strict P2WPKH decoder still rejects 32-byte programs.
        assert_eq!(
            bech32::decode_segwit_v0(addr),
            Err(AddressError::InvalidWitnessProgramLength(32))
        );
        assert_eq!(
            bech32::encode_segwit_v0_program("bc", &[0u8; 31]),
            Err(AddressError::InvalidWitnessProgramLength(31))
        );

        let parsed = parse_unchecked(addr);
        assert!(parsed.is_valid_for_network(Network::Bitcoin));
        assert!(!parsed.is_valid_for_network(Network::Testnet4));
        assert_eq!(
            parsed
                .witness_script_hash()
                .expect("p2wsh must expose its witness script hash")
                .to_byte_array(),
            program_arr
        );
        assert!(parsed.witness_program_hash().is_none());
        assert_eq!(parsed.to_string(), addr);
        let spk = parsed.script_pubkey();
        assert!(spk.is_p2wsh());
        assert_eq!(
            large_hex(&spk),
            format!(
                "0020{}",
                "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
            )
        );

        // Address::p2wsh commits to sha256(witness_script) and roundtrips for
        // every Bitcoin HRP.
        let witness_script = ScriptBuf::from_bytes(vec![0x51]);
        let hash = crate::hash::sha256(witness_script.as_bytes());
        let regtest = Address::p2wsh(&witness_script, Network::Regtest);
        assert!(regtest.to_string().starts_with("bcrt1q"));
        assert_eq!(regtest.to_string().len(), 64, "bcrt P2WSH address length");
        assert_eq!(regtest.script_pubkey(), ScriptBuf::p2wsh_script(&hash));
        let reparsed = parse_unchecked(&regtest.to_string());
        assert!(reparsed.is_valid_for_network(Network::Regtest));
        assert!(!reparsed.is_valid_for_network(Network::Bitcoin));
        assert_eq!(
            reparsed
                .witness_script_hash()
                .expect("p2wsh")
                .to_byte_array(),
            hash
        );
        assert_eq!(
            reparsed
                .require_network(Network::Regtest)
                .expect("valid regtest p2wsh"),
            regtest
        );
        assert_eq!(Address::p2wsh_from_hash(hash, Network::Regtest), regtest);

        // Mainnet / testnet / signet prefixes.
        assert!(
            Address::p2wsh(&witness_script, Network::Bitcoin)
                .to_string()
                .starts_with("bc1q")
        );
        assert!(
            Address::p2wsh(&witness_script, Network::Testnet4)
                .to_string()
                .starts_with("tb1q")
        );
        assert!(
            Address::p2wsh(&witness_script, Network::Signet)
                .to_string()
                .starts_with("tb1q")
        );
    }

    #[test]
    fn p2wpkh_constructor_matches_bip173_and_ltc_hrps() {
        let key = g_key();
        let expected = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let addr = Address::p2wpkh(&key, Network::Bitcoin);
        assert_eq!(addr.to_string(), expected);
        assert_eq!(
            addr.script_pubkey(),
            ScriptBuf::p2wpkh_script_from_pubkey(&key)
        );
        assert_eq!(
            addr.script_pubkey().as_bytes(),
            &{
                let mut v = vec![0x00, 0x14];
                v.extend_from_slice(
                    &hex::decode("751e76e8199196d454941c45d1b3a323f1433bd6").expect("hash"),
                );
                v
            }[..]
        );
        // Testnet4 and signet share the tb HRP.
        assert!(
            Address::p2wpkh(&key, Network::Testnet4)
                .to_string()
                .starts_with("tb1q")
        );
        assert!(
            Address::p2wpkh(&key, Network::Signet)
                .to_string()
                .starts_with("tb1q")
        );
        assert!(
            Address::p2wpkh(&key, Network::Regtest)
                .to_string()
                .starts_with("bcrt1q")
        );

        // Litecoin mainnet/testnet HRPs.
        let ltc = Address::p2wpkh(&key, AddressParams::LITECOIN);
        assert!(ltc.to_string().starts_with("ltc1q"));
        assert_eq!(ltc.to_string().len(), 43);
        let tltc = Address::p2wpkh(&key, AddressParams::LITECOIN_TESTNET);
        assert!(tltc.to_string().starts_with("tltc1q"));
        assert_eq!(tltc.to_string().len(), 44);
        assert!(
            parse_unchecked(&tltc.to_string())
                .is_valid_for_params(&AddressParams::LITECOIN_TESTNET)
        );
        assert!(!parse_unchecked(&tltc.to_string()).is_valid_for_params(&AddressParams::LITECOIN));
        assert!(!parse_unchecked(&tltc.to_string()).is_valid_for_network(Network::Testnet4));
    }

    #[test]
    fn legacy_p2pkh_genesis_and_private_key_one_addresses() {
        // Genesis coinbase P2PKH address (Bitcoin wiki base58check vector).
        let genesis = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let addr = parse_unchecked(genesis);
        assert_eq!(
            hex::encode(addr.pubkey_hash().expect("p2pkh").as_byte_array()),
            "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
        );
        assert!(addr.is_valid_for_network(Network::Bitcoin));
        assert!(!addr.is_valid_for_network(Network::Testnet4));
        assert!(addr.clone().require_network(Network::Bitcoin).is_ok());
        assert!(addr.clone().require_network(Network::Testnet).is_err());
        assert_eq!(addr.to_string(), genesis);
        let script = addr.script_pubkey();
        assert!(script.is_p2pkh());
        assert_eq!(
            large_hex(&script),
            "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac"
        );

        // Compressed private key 1 -> generator pubkey -> known P2PKH addresses.
        let hash = hash160(&hex::decode(G_COMPRESSED).expect("test vector"));
        let main = Address::p2pkh(PubkeyHash::from_byte_array(hash), Network::Bitcoin);
        assert_eq!(main.to_string(), "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        let test = Address::p2pkh(PubkeyHash::from_byte_array(hash), Network::Testnet4);
        assert_eq!(test.to_string(), "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r");
        assert_eq!(
            parse_unchecked(&test.to_string()).to_string(),
            test.to_string()
        );
        assert!(test.is_valid_for_network(Network::Testnet));
        assert!(test.is_valid_for_network(Network::Signet));
        assert!(!test.is_valid_for_network(Network::Bitcoin));
        assert_eq!(main.script_pubkey(), ScriptBuf::p2pkh_script(&hash));
    }

    #[test]
    fn legacy_p2sh_roundtrip_and_network_validation() {
        let addr = Address::p2sh(ScriptHash::from_byte_array([0x11; 20]), Network::Bitcoin);
        assert_eq!(addr.to_string(), "33FFrcn4Tv1qgGEuXPkkPdr44DuWp3RzPo");
        let parsed = parse_unchecked(&addr.to_string());
        assert_eq!(
            parsed.script_hash().expect("p2sh").as_byte_array(),
            &[0x11; 20]
        );
        assert!(parsed.is_valid_for_network(Network::Bitcoin));
        assert!(!parsed.is_valid_for_network(Network::Testnet4));
        let script = parsed.script_pubkey();
        assert!(script.is_p2sh());
        assert_eq!(large_hex(&script), format!("a914{}87", "11".repeat(20)));
        assert_eq!(
            parsed
                .require_network(Network::Bitcoin)
                .expect("checked")
                .to_string(),
            addr.to_string()
        );

        // Testnet P2SH uses 0xc4 and starts with '2'.
        let test = Address::p2sh(ScriptHash::from_byte_array([0x11; 20]), Network::Testnet4);
        assert!(test.to_string().starts_with('2'));
        assert!(parse_unchecked(&test.to_string()).is_valid_for_network(Network::Regtest));
        assert!(!parse_unchecked(&test.to_string()).is_valid_for_network(Network::Bitcoin));
    }

    #[test]
    fn litecoin_legacy_and_bech32_vectors() {
        // Public BIP-39 test wallet, LTC testnet #0.
        let ltc_test = "muGKTuUuomoxgpaMSzREeDxe76uaTDbmde";
        let parsed = parse_unchecked(ltc_test);
        assert_eq!(
            hex::encode(parsed.pubkey_hash().expect("p2pkh").as_byte_array()),
            "96cd3178f3de0f307bcee1aeaa4d5987862dd30a"
        );
        assert!(parsed.is_valid_for_params(&AddressParams::LITECOIN_TESTNET));
        assert!(parsed.is_valid_for_params(&AddressParams::LITECOIN_TESTNET4));
        assert!(parsed.is_valid_for_network(Network::Testnet4));
        assert!(!parsed.is_valid_for_params(&AddressParams::LITECOIN));
        assert!(!parsed.is_valid_for_network(Network::Bitcoin));
        assert_eq!(parsed.to_string(), ltc_test);
        assert!(parsed.script_pubkey().is_p2pkh());
        assert_eq!(
            parsed
                .clone()
                .require_params(&AddressParams::LITECOIN_TESTNET)
                .expect("valid")
                .to_string(),
            ltc_test
        );
        assert!(parsed.require_params(&AddressParams::LITECOIN).is_err());

        // LTC mainnet P2PKH fixture from the ltc plugin tests.
        let ltc_main = "LKDyUEtTR1HXamkiEphisSiBJu6o3ZPE34";
        let parsed = parse_unchecked(ltc_main);
        assert_eq!(
            hex::encode(parsed.pubkey_hash().expect("p2pkh").as_byte_array()),
            "000102030405060708090a0b0c0d0e0f10111213"
        );
        assert!(parsed.is_valid_for_params(&AddressParams::LITECOIN));
        assert!(
            !parsed.is_valid_for_network(Network::Bitcoin),
            "0x30 is not BTC mainnet"
        );
        assert_eq!(parsed.to_string(), ltc_main);
        assert_eq!(
            Address::p2pkh(
                PubkeyHash::from_byte_array([
                    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
                    0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
                ]),
                AddressParams::LITECOIN
            )
            .to_string(),
            ltc_main
        );

        // LTC mainnet bech32 fixture from the ltc plugin tests.
        let ltc_bech = "ltc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysn3s44dy";
        let parsed = parse_unchecked(ltc_bech);
        assert_eq!(
            hex::encode(
                parsed
                    .witness_program_hash()
                    .expect("p2wpkh")
                    .as_byte_array()
            ),
            "000102030405060708090a0b0c0d0e0f10111213"
        );
        assert!(parsed.is_valid_for_params(&AddressParams::LITECOIN));
        assert!(
            !parsed.is_valid_for_network(Network::Bitcoin),
            "hrp ltc is not bc"
        );
        assert!(!parsed.is_valid_for_params(&AddressParams::LITECOIN_TESTNET));
        assert_eq!(parsed.to_string(), ltc_bech);
        assert_eq!(
            parsed.script_pubkey(),
            ScriptBuf::p2wpkh_script(&[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
            ])
        );

        // LTC testnet bech32 (independently computed vector for program 00..13).
        let tltc = "tltc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysnxzku7w";
        let parsed = parse_unchecked(tltc);
        assert!(parsed.is_valid_for_params(&AddressParams::LITECOIN_TESTNET));
        assert!(!parsed.is_valid_for_params(&AddressParams::LITECOIN));
        assert_eq!(parsed.to_string(), tltc);
    }

    #[test]
    fn litecoin_p2sh_prefixes() {
        let addr = Address::p2sh(
            ScriptHash::from_byte_array([0x11; 20]),
            AddressParams::LITECOIN,
        );
        assert_eq!(addr.to_string(), "M9TQAWC2R2sGUmWodGk6DH6TNvVxiqXnU6");
        let parsed = parse_unchecked(&addr.to_string());
        assert!(parsed.is_valid_for_params(&AddressParams::LITECOIN));
        assert!(!parsed.is_valid_for_network(Network::Bitcoin));

        // LTC testnet encodes 0x3a (Q...) and accepts the legacy 0xc4 (2...) on decode.
        let t = Address::p2sh(
            ScriptHash::from_byte_array([0x11; 20]),
            AddressParams::LITECOIN_TESTNET,
        );
        let encoded = t.to_string();
        assert_eq!(encoded, "QNAE3NaL6UaH2EdVpdQe6HGkQxZWWDoUK7");
        assert!(encoded.starts_with('Q'), "got {encoded}");
        assert!(parse_unchecked(&encoded).is_valid_for_params(&AddressParams::LITECOIN_TESTNET));
        assert!(!parse_unchecked(&encoded).is_valid_for_params(&AddressParams::BITCOIN_TESTNET));
        let alt = base58::encode_check(&[&[0xc4u8][..], &[0x11u8; 20][..]].concat());
        let alt_parsed = parse_unchecked(&alt);
        assert!(alt_parsed.is_valid_for_params(&AddressParams::LITECOIN_TESTNET));
        assert!(alt_parsed.is_valid_for_network(Network::Testnet4));
    }

    #[test]
    fn base58check_known_vectors_and_errors() {
        let payload =
            hex::decode("0062e907b15cbf27d5425399ebf6f0fb50ebb88f18").expect("payload hex");
        let encoded = base58::encode_check(&payload);
        assert_eq!(encoded, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        assert_eq!(base58::decode_check(&encoded).expect("decode"), payload);

        // Leading-zero payloads keep their '1' prefixes.
        let zero_payload = [0u8; 21];
        let z = base58::encode_check(&zero_payload);
        assert!(z.starts_with(&"1".repeat(21)));
        assert_eq!(base58::decode_check(&z).expect("decode"), zero_payload);

        // Corrupted base58 checksum.
        assert_eq!(
            base58::decode_check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
            Err(AddressError::InvalidChecksum)
        );
        // Invalid character ('0' is not in the base58 alphabet).
        assert_eq!(
            base58::decode_check("10A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            Err(AddressError::InvalidBase58Character('0'))
        );
        // Too short to hold a checksum.
        assert_eq!(
            base58::decode_check("1"),
            Err(AddressError::InvalidBase58PayloadLength(1))
        );

        // DoS guard: overlong base58 input is rejected before the O(n^2) loop.
        let long = "1".repeat(base58::MAX_BASE58_LEN + 1);
        assert_eq!(
            base58::decode_check(&long),
            Err(AddressError::Base58TooLong(base58::MAX_BASE58_LEN + 1))
        );
        let huge = "2".repeat(10_000);
        assert_eq!(
            base58::decode_check(&huge),
            Err(AddressError::Base58TooLong(10_000))
        );
        assert!(AddressError::Base58TooLong(201).to_string().contains("200"));
    }

    #[test]
    fn address_parse_rejects_bad_checksum_prefix_and_length() {
        assert_eq!(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb".parse::<Address<NetworkUnchecked>>(),
            Err(AddressError::InvalidChecksum)
        );
        // Valid base58check but unknown version byte (0x01).
        let bad_prefix = base58::encode_check(&[&[0x01u8][..], &[0x11u8; 20][..]].concat());
        assert_eq!(
            bad_prefix.parse::<Address<NetworkUnchecked>>(),
            Err(AddressError::InvalidPrefix(0x01))
        );
        // Valid base58check with a 20-byte payload (not 21).
        let bad_len = base58::encode_check(&[0x00u8; 20]);
        assert_eq!(
            bad_len.parse::<Address<NetworkUnchecked>>(),
            Err(AddressError::InvalidBase58PayloadLength(20))
        );
        // Valid bech32 checksum but unknown HRP.
        let unknown_hrp = bech32::encode("tc", &[0x11; 20]).expect("encode");
        assert_eq!(
            unknown_hrp.parse::<Address<NetworkUnchecked>>(),
            Err(AddressError::UnknownHrp("tc".to_string()))
        );
        // Bech32 invalid checksum falls through to base58 and fails.
        assert!(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"
                .parse::<Address<NetworkUnchecked>>()
                .is_err()
        );
        assert!(
            "not-an-address"
                .parse::<Address<NetworkUnchecked>>()
                .is_err()
        );
    }

    #[test]
    fn script_pubkey_with_params_checks_network() {
        let key = g_key();
        let addr = Address::p2wpkh(&key, Network::Testnet4);
        assert_eq!(
            addr.script_pubkey_with_params(&AddressParams::BITCOIN_TESTNET4),
            Ok(addr.script_pubkey())
        );
        assert!(matches!(
            addr.script_pubkey_with_params(&AddressParams::BITCOIN),
            Err(AddressError::NetworkMismatch { .. })
        ));
        let checked = parse_unchecked(&addr.to_string())
            .require_params(&AddressParams::BITCOIN_TESTNET4)
            .expect("valid");
        assert_eq!(checked.script_pubkey(), addr.script_pubkey());
    }
}
