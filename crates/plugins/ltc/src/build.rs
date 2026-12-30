//! Litecoin transaction construction: coin selection, fee, change, unsigned PSBT
//! assembly, and PSBT finalisation.
//!
//! Shared with Bitcoin in `utxo-core`; this module re-exports the shared
//! builder/finaliser API so the plugin's public surface is unchanged.

pub use utxo_core::build::*;
