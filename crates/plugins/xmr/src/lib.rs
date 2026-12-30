//! plugin-xmr — Monero blockchain plugin.
//! Implements `WalletPlugin` with Monero key derivation via Serai's monero-primitives.
//!
//! Phase 1: Key derivation + daemon RPC stubs.
//! Phase 2: CLSAG signing via monero-clsag-mirror with decoy selection.
//!
//! Module layout:
//! - [`address`]: Monero base58 address codec and spend/view key derivation.
//! - [`rpc`]: daemon JSON-RPC client, failover, scan and pending-spend helpers.
//! - [`fees`]: fee-rate resolution and deterministic input selection.
//! - [`plugin`]: `XmrPlugin`, scan-state persistence, and the `WalletPlugin` impl.

mod address;
mod decoy_selector;
mod fees;
pub mod lws;
mod plugin;
mod rpc;
pub mod scan;
pub mod send;
pub mod sync;
pub mod tx_format;

pub use address::{SpendKey, ViewKey, decode_standard_address_pub};
pub use plugin::{ScanStatePersistence, XmrPlugin, XmrSyncMode};
pub use send::{BuildParams, Envelope, EnvelopeInput, RingInput, build_unsigned};

// Crate-internal paths kept at the root so sibling modules (`scan`, `sync`, and
// `decoy_selector`) continue to resolve `crate::PluginError` and
// `crate::daemon_rpc_with` unchanged.
pub(crate) use rpc::daemon_rpc_with;
pub(crate) use wallet_plugin::PluginError;

#[cfg(test)]
mod tests;
