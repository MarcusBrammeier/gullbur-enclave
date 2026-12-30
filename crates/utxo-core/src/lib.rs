//! Shared UTXO-chain logic for Gullbúr Enclave plugins.
//!
//! Bitcoin and Litecoin share the same Esplora HTTP client, largest-first coin
//! selection, PSBT build/sign/finalise path and BIP-125 RBF fee bump. This
//! crate implements that logic once, parameterised by [`ChainConfig`]; chain
//! plugins keep only their address codecs, network mappings and chain-specific
//! extras (BTC P2WSH multisig, LTC legacy P2PKH prevout verification).

pub mod build;
pub mod bump;
pub mod config;
pub mod esplora;
pub mod psbt_sign;
pub mod rbf;

pub use build::{
    BuildError, DUST_LIMIT_SATS, MAX_FEE_RATE_SAT_VB, P2PKH_INPUT_VSIZE, P2PKH_OUTPUT_VSIZE,
    P2WPKH_INPUT_VSIZE, P2WPKH_OUTPUT_VSIZE, Selection, TX_OVERHEAD_VSIZE, Utxo,
};
pub use config::{ChainConfig, ScriptKind};
pub use esplora::EsploraClient;
