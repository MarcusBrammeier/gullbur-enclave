//! Tauri command handlers — the bridge between Svelte UI and Rust vault engine.
//!
//! SECURITY: These commands route through the vault-core engine. The UI never
//! touches raw key material. All signing, key derivation, and cryptographic
//! operations happen exclusively in the Rust memory heap.
//!
//! Module layout:
//! - [`state`]: shared `VaultState`, response types, and dispatch helpers.
//! - [`auth`]: unlock/initialize/lock, hardware confirmation, security stats.
//! - [`network`]: status, accounts, balances, signing, broadcast, simulation, Tor.
//! - [`ipc`]: IPC launch, auth token/agent capability, isolation bridge.
//! - [`approval`]: approval-queue commands.
//! - [`keystore`]: keystore import/export.
//! - [`diagnostics`]: console bridge, bug reporter, debug report, updates.
//!
//! Every `#[tauri::command]` and public helper is re-exported here so the
//! `commands::*` paths used by `lib.rs` and the generated handler list are
//! unchanged.

mod approval;
mod auth;
mod diagnostics;
mod ipc;
mod keystore;
mod network;
mod state;

#[cfg(test)]
mod tests;

pub use approval::*;
pub use auth::*;
pub use diagnostics::*;
pub use ipc::*;
pub use keystore::*;
pub use network::*;
pub use state::*;

pub(crate) use diagnostics::sanitize_crash_report;
