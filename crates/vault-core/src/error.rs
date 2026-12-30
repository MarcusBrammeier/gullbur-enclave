//! Vault error types.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Vault is not initialized")]
    NotInitialized,

    #[error("Vault is already initialized")]
    AlreadyInitialized,

    #[error("IPC server error: {0}")]
    IpcError(String),

    #[error("Tor daemon error: {0}")]
    TorError(String),

    #[error("Plugin error: {0}")]
    PluginError(#[from] wallet_plugin::PluginError),

    #[error("Keystore error: {0}")]
    KeystoreError(String),

    #[error("Vault store error: {0}")]
    StoreError(String),

    /// The persisted vault blob exists but is not a well-formed blob: truncated, or its header does not
    /// describe the bytes that follow. This is deliberately distinct from a decryption failure — a crash
    /// mid-write must never be reported to the user as "wrong password".
    #[error("Vault file is corrupt: {0}")]
    Corrupt(String),

    #[error("Crypto error: {0}")]
    CryptoError(String),

    #[error("Invalid passphrase: {0}")]
    InvalidPassphrase(String),

    #[error("Internal error: {0}")]
    Internal(String),
}
