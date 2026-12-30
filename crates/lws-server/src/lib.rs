//! # gullbur-lws — self-hosted Monero light-wallet-server
//!
//! A small axum HTTP server that implements the monero-lws wallet endpoints
//! used by `plugin_xmr::lws` (the opt-in LightWallet sync backend):
//!
//! * `POST /login` — register / confirm an account (`address`, `view_key`,
//!   `create_account`, `generated_locally`, optional `start_height`).
//! * `POST /get_address_info` — balance totals + scan progress.
//! * `POST /get_address_txs` — transaction history + scan progress.
//! * `POST /get_unspent_outs` — stored unspent outputs for coin selection.
//! * `POST /get_random_outs` — proxy decoy output requests to the daemon.
//! * `POST /submit_tx` — proxy raw transaction broadcast, mapping the daemon
//!   status to LWS `Accepted` / `Rejected`.
//!
//! Accounts are identified by their standard Monero address; the view key is
//! stored (hex) in `accounts.json` and only used locally to scan transactions
//! with [`plugin_xmr::scan::scan_transaction`]. A background worker walks new
//! blocks through the configured daemon and persists discovered outputs and
//! per-account cursors atomically (`0600` JSON files). View keys are never
//! logged.
//!
//! This server is the *server* side of the opt-in privacy trade-off documented
//! in `plugin_xmr::lws`: it holds view keys, so the default bind is loopback
//! (`127.0.0.1:38084`) and a non-loopback bind logs a warning.

pub mod cli;
pub mod daemon;
pub mod error;
pub mod http;
pub mod state;
pub mod storage;
pub mod worker;

pub use error::LwsError;
pub use http::router;
pub use state::AppState;

/// Build the LWS axum application over `state`.
///
/// Exposed as a library function so tests can bind it on `127.0.0.1:0`.
pub fn app(state: AppState) -> axum::Router {
    http::router(state)
}
