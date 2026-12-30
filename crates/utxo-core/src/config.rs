//! Chain parameters shared code is parameterised by.

use gullbur_bitcoin::{CompressedPublicKey, ScriptBuf};

use crate::build::{DUST_LIMIT_SATS, MAX_FEE_RATE_SAT_VB};

/// Sighash family required for an input, derived from its scriptPubKey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptKind {
    /// SegWit v0 P2WPKH (BIP-143 sighash).
    P2wpkh,
    /// Legacy P2PKH (pre-segwit sighash).
    P2pkh,
}

/// Per-chain parameters and hooks used by the shared UTXO implementation.
///
/// Everything that genuinely differs between UTXO chains (address codecs,
/// Esplora endpoints, the legacy-P2PKH prevout verification rule, ticker and
/// fee constants) is supplied here; the plugins keep only chain-specific
/// behaviour (BTC P2WSH multisig, LTC legacy address formats and coin type).
pub trait ChainConfig: Send + Sync + 'static {
    /// Balance unit / ticker (e.g. `"BTC"`, `"LTC"`).
    fn ticker(&self) -> &'static str;

    /// Dust threshold in satoshis.
    fn dust_limit_sats(&self) -> u64 {
        DUST_LIMIT_SATS
    }

    /// Maximum accepted user fee rate in sat/vB.
    fn max_fee_rate_sat_vb(&self) -> f64 {
        MAX_FEE_RATE_SAT_VB
    }

    /// Default Esplora-compatible API base URL for a plugin network id.
    fn esplora_base_url(&self, network: &str) -> String;

    /// Environment variables checked (in precedence order) to override the
    /// Esplora base URL.
    fn esplora_override_envs(&self) -> &'static [&'static str];

    /// Legacy P2PKH prevouts must be verified against the raw previous
    /// transaction (deserialized from Esplora `/tx/{txid}/hex`) and attached as
    /// `non_witness_utxo`, rather than trusted from Esplora JSON.
    fn verify_legacy_prevout_from_raw_tx(&self) -> bool {
        false
    }

    /// SLIP-44 coin type used for BIP-84 derivation on `network`.
    fn coin_type(&self, network: &str) -> u32;

    /// Decode a chain address into its scriptPubKey (validating the network and
    /// checksum/HRP).
    fn address_to_script(&self, address: &str, network: &str) -> Result<ScriptBuf, String>;

    /// Compute the change scriptPubKey for the account's compressed public key.
    fn change_script(
        &self,
        pubkey: &CompressedPublicKey,
        network: &str,
    ) -> Result<ScriptBuf, String>;

    /// Validate that an input's scriptPubKey is spendable by `pubkey` on
    /// `network`, returning the required sighash family or a human-readable
    /// error message.
    fn classify_signing_script(
        &self,
        index: usize,
        script: &ScriptBuf,
        pubkey: &CompressedPublicKey,
        network: &str,
    ) -> Result<ScriptKind, String>;
}
