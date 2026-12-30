//! Error type shared by the LWS server, storage and daemon client.

use thiserror::Error;

/// Errors surfaced by the LWS backend.
///
/// Error messages never contain a view key value; callers may include them in
/// logs and HTTP error bodies.
#[derive(Debug, Error)]
pub enum LwsError {
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("invalid view key: {0}")]
    InvalidViewKey(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("daemon error: {0}")]
    Daemon(String),
    #[error("scan error: {0}")]
    Scan(String),
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("server overloaded: {0}")]
    Overloaded(String),
}

impl From<std::io::Error> for LwsError {
    fn from(error: std::io::Error) -> Self {
        LwsError::Storage(error.to_string())
    }
}

impl From<serde_json::Error> for LwsError {
    fn from(error: serde_json::Error) -> Self {
        LwsError::Storage(format!("JSON error: {error}"))
    }
}
