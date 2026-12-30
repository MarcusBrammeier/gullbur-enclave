//! Out-of-tree chain plugins over a process boundary (`fpi-jsonrpc-1`).
//!
//! The Rust [`WalletPlugin`] trait is not ABI-stable (it is `#[async_trait]` and
//! returns `&'static str` metadata), so the dynamic plugin ABI is defined as
//! a **separate process speaking
//! line-delimited JSON-RPC 2.0 over stdin/stdout**. A plugin ships a
//! `plugin.toml` manifest with `sandbox = "binary"` and a `[binary]` table:
//!
//! ```toml
//! id = "mock"
//! name = "Mock Chain"
//! version = "0.2.0"
//! sandbox = "binary"
//!
//! [binary]
//! executable = "fpi-mock-plugin"   # relative to the plugin directory
//! sha256 = "<64 hex chars>"        # pin over the executable bytes
//! protocol = "fpi-jsonrpc-1"       # optional, this is the default
//!
//! [[chains]]
//! id = "mocknet"
//! name = "Mocknet"
//! symbol = "MOCK"
//! decimals = 6
//! rpc_urls = ["http://127.0.0.1:1"]
//! is_testnet = true
//! ```
//!
//! # Pin and path hardening
//!
//! [`RemotePlugin::load`] loads and validates the manifest, requires
//! `sandbox = "binary"` with a `[binary]` spec, canonicalizes the plugin
//! directory and the executable, and rejects:
//!
//! - an executable that resolves outside the canonical plugin directory
//!   (including through a symlink, which is why lexical checks in
//!   `plugin-manifest` are not enough on their own);
//! - an executable that is not a regular file;
//! - a SHA-256 of the executable bytes that does not match the manifest pin
//!   (case-insensitive hex compare);
//! - any protocol other than `fpi-jsonrpc-1`.
//!
//! `plugin-manifest::PluginManifest::validate` additionally rejects an empty,
//! absolute, or `..`-containing `binary.executable` and a `binary.sha256` that
//! is not exactly 64 hex characters. Nothing is executed at load time; the
//! child is only spawned on the first RPC call. The child runs with the
//! canonical plugin directory as its working directory and a cleared stderr.
//!
//! # Lifetime of metadata
//!
//! `WalletPlugin` requires `&'static str` metadata and a `&'static
//! [&'static str]` tag slice. The strings the manifest supplies for a
//! [`RemotePlugin`] are leaked once with `Box::leak` at load time. These
//! plugins are loaded once at vault startup (from `<home>/.gullbur/plugins`)
//! and stay registered for the process lifetime — there is no reload or
//! unload path, so the leak is bounded by the number of installed plugins.
//!
//! # Protocol (`fpi-jsonrpc-1`)
//!
//! The child is spawned lazily on the first call with stdin/stdout piped and
//! is killed when the [`RemotePlugin`] is dropped. Calls are serialized with a
//! `tokio::sync::Mutex` around the child connection; request ids are a
//! monotonically increasing counter starting at 1. Each message is one JSON
//! object followed by `\n`.
//!
//! Request:
//!
//! ```json
//! {"jsonrpc":"2.0","id":1,"method":"get_balance","params":{"account":{...},"network":"mocknet"}}
//! ```
//!
//! Methods (the only surface a `WalletPlugin` method may proxy):
//!
//! | method | params | result |
//! |---|---|---|
//! | `get_balance` | `{"account": Account, "network": str}` | `Balance` |
//! | `get_transaction_history` | `{"account": Account, "network": str, "limit": u32}` | `[TxRecord]` |
//! | `estimate_fee` | `{"tx_hex": hex(&[u8]), "network": str}` | `FeeEstimate` |
//! | `validate_address` | `{"address": str, "network": str}` | `bool` |
//!
//! Success response: `{"jsonrpc":"2.0","id":N,"result":...}`. The result is
//! deserialized into the matching `wallet_plugin` type.
//!
//! Error response: `{"jsonrpc":"2.0","id":N,"error":{"code":i64,"message":str}}`.
//! Code `-32601` maps to [`PluginError::Unsupported`]; any other code maps to
//! [`PluginError::NetworkError`] formatted as `plugin <id>: <message>`.
//!
//! Each response read, request write and host-response write is bounded by
//! [`CALL_TIMEOUT`] (30 seconds, mapped to [`PluginError::NetworkError`]).
//! A child exit, a malformed or oversized (> 1 MiB) response line, a response
//! id mismatch, or a missing/unknown id drops the connection and returns
//! [`PluginError::NetworkError`]; the next call starts a fresh child.
//!
//! # Host calls (plugin → vault)
//!
//! The same line-delimited JSON-RPC 2.0 channel carries requests in the other
//! direction while a plugin call is in flight. The plugin may write a
//! `host.*` request on its stdout, for example:
//!
//! ```json
//! {"jsonrpc":"2.0","id":"host-1","method":"host.ping","params":{...}}
//! ```
//!
//! and the vault answers on the plugin's stdin with
//! `{"jsonrpc":"2.0","id":"host-1","result":...}` or an `error` object. A
//! request without an `id` is a notification: it is dispatched (when a handler
//! is attached) but no response line is written.
//!
//! Host calls are **fail-closed**. Unless a [`HostCallHandler`] was attached
//! with [`RemotePlugin::load_with_trust_and_host`], every `host.*` request is
//! answered with JSON-RPC error code `-32601` and message
//! `host calls are not available (no handler attached)`. That is the default
//! for [`RemotePlugin::load`] and [`RemotePlugin::load_with_trust`]. A method
//! that does not start with `host.` is answered with `-32601`
//! `unknown host method: <method>` and never reaches the handler. An
//! `Err(HostCallError)` returned by the handler becomes the JSON-RPC error
//! object `{"code":..., "message":...}`.
//!
//! Every dispatch passes a [`HostCallContext`] carrying the calling plugin's
//! identity (`plugin_id`), its declared networks and its manifest
//! [`SignatureStatus`], so a handler can make per-plugin trust decisions
//! without knowing which [`RemotePlugin`] issued the call.
//!
//! [`HostCallSlot`] is a late-bindable [`HostCallHandler`]: load plugins with
//! the slot attached, then install the real handler later via
//! [`HostCallSlot::set`] / [`HostCallSlot::try_set`]. While the slot is empty
//! it fails closed with the same `-32601` error.
//!
//! [`discover_external_plugins_with_handler`] attaches one handler to every
//! binary plugin discovered in a plugins directory; plain
//! [`discover_external_plugins`] attaches none.
//!
//! One plugin call may issue at most [`MAX_HOST_CALLS_PER_REQUEST`] host calls.
//! Exceeding that budget fails the call with [`PluginError::NetworkError`]
//! (`plugin <id>: exceeded 8 host calls in one request`) and drops the child
//! connection, just like any other protocol error. Request writes and response
//! reads are each bounded by the 30 second [`CALL_TIMEOUT`]. A handler await
//! is bounded by [`HOST_CALL_TIMEOUT`] (150 seconds, which exceeds the vault's
//! 120 second approval timeout so a handler waiting for user approval is not
//! aborted mid-approval): when a handler does not finish in time, that single
//! `host.*` request is answered with JSON-RPC error `-32000` (`host call timed
//! out`) and the exchange continues — the child is not killed for a slow
//! handler. No timer longer than [`CALL_TIMEOUT`] spans a host-call await.
//!
//! This crate ships **no** vault-side signer or approval handler: nothing
//! implements or auto-wires `host.sign_request`, and external plugins still
//! cannot sign. Callers may attach their own [`HostCallHandler`], but the
//! signing/approval bridge remains unimplemented.
//!
//! # Manifest signatures
//!
//! Loaders verify an optional detached ed25519 signature at
//! `<plugin dir>/plugin.toml.sig` (128 hex characters = 64-byte signature over
//! the **exact raw bytes** of `plugin.toml`):
//!
//! - absent → [`SignatureStatus::Unverified`] (plugin still loads; callers log
//!   a warning);
//! - present and valid for a trusted key → [`SignatureStatus::Verified`];
//! - present but malformed, tampered, or signed by a key not in the trust
//!   list → load error (never downgraded to `Unverified`).
//!
//! Trust anchors come from `<plugins dir>/trusted-keys.txt`: one 64-hex-char
//! ed25519 public key per line, blank lines and `#` comments ignored,
//! malformed lines warned and skipped. [`RemotePlugin::load`] uses an empty
//! trust list; [`RemotePlugin::load_with_trust`] accepts explicit keys.
//!
//! # Capability surface
//!
//! Every external plugin advertises `Balance`, `FeeEstimation` and
//! `AddressValidation`, never `Signing` or `AccountCreation`. A plugin also
//! advertises `Broadcast` — and [`RemotePlugin::broadcast_transaction`]
//! proxies `{"tx_hex": hex, "network": str}` to the child — only when its
//! manifest opts in with `capabilities = ["broadcast"]` under `[binary]`.
//! Without that opt-in, `Broadcast` is absent and `broadcast_transaction`
//! returns [`PluginError::Unsupported`]. `builds_transactions()` stays false:
//! an external plugin cannot build or sign transactions.
//!
//! # Discovery
//!
//! [`discover_external_plugins`] and
//! [`discover_external_plugins_with_handler`] scan the immediate
//! subdirectories of a plugins directory that contain a `plugin.toml`, loading
//! trust anchors from `<plugins dir>/trusted-keys.txt`. Manifests whose sandbox is not
//! `"binary"` are skipped silently (debug log): they belong to the
//! Native/Wasm loaders. Every other failure (invalid manifest, bad manifest
//! signature, pin mismatch, path escape, missing executable) is returned as
//! `Err("<plugin dir>: <error>")` without panicking; a missing directory
//! yields an empty list.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::{Signature, VerifyingKey};
use plugin_manifest::manifest::{ManifestError, PluginManifest, SandboxLevel};
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, RwLock};
use wallet_plugin::{
    Account, Balance, Capability, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TxRecord,
    WalletPlugin,
};

/// The only binary plugin protocol this crate speaks.
pub const PROTOCOL: &str = "fpi-jsonrpc-1";

/// Per-call response timeout: bounds each request write, each response read
/// and each host-response write inside one exchange.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum time a single `host.*` request may spend inside a
/// [`HostCallHandler`] before the vault answers it with JSON-RPC error
/// `-32000` (`host call timed out`).
///
/// Must exceed the vault approval timeout (120 seconds) so a handler waiting
/// for user approval is not aborted mid-approval. A slow handler only fails
/// its own host request; the plugin child stays alive.
pub const HOST_CALL_TIMEOUT: Duration = Duration::from_secs(150);

/// Maximum accepted response line length (1 MiB).
const MAX_RESPONSE_LINE: usize = 1024 * 1024;

/// Environment variables passed through to a spawned plugin child process.
///
/// The child starts from an empty environment (`.env_clear()`) and receives
/// only the keys in this allowlist, so vault secrets, tokens, passphrases and
/// API keys can never leak into an external plugin process.
const CHILD_ENV_ALLOWLIST: &[&str] = &["PATH"];

/// JSON-RPC error code for an unknown method.
const METHOD_NOT_FOUND_CODE: i64 = -32601;

/// JSON-RPC error code returned to the plugin when its `host.*` handler
/// exceeds [`HOST_CALL_TIMEOUT`].
const HOST_CALL_TIMEOUT_CODE: i64 = -32000;

/// Maximum number of `host.*` requests a plugin may issue during one plugin
/// call.
///
/// The budget is per [`RemotePlugin`] call and is reset on the next call.
/// Exceeding it fails the call with [`PluginError::NetworkError`] and drops
/// the child connection.
pub const MAX_HOST_CALLS_PER_REQUEST: u32 = 8;

/// Error returned by a [`HostCallHandler`] for one `host.*` request; mapped
/// onto the JSON-RPC error object sent back to the plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCallError {
    pub code: i64,
    pub message: String,
}

impl HostCallError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Context passed to a [`HostCallHandler`] for every `host.*` request: which
/// plugin is calling, which networks its manifest declares, and whether its
/// manifest signature was verified at load time.
#[derive(Debug, Clone, Copy)]
pub struct HostCallContext<'a> {
    /// Manifest id of the plugin that issued the request.
    pub plugin_id: &'static str,
    /// Networks declared in the plugin's manifest (`[[chains]]`).
    pub networks: &'a [NetworkSpec],
    /// Trust classification of the plugin's manifest at load time.
    pub signature_status: SignatureStatus,
}

/// Handles `host.*` requests a plugin sends on its stdout while one of its
/// calls is in flight.
///
/// Without an attached handler every `host.*` request fails closed with
/// JSON-RPC error `-32601`; see the crate docs on host calls.
#[async_trait::async_trait]
pub trait HostCallHandler: Send + Sync {
    /// Handle one `host.*` request issued by the plugin while a plugin call is in flight.
    ///
    /// `ctx` identifies the calling plugin (id, declared networks, manifest
    /// signature status); `method` always starts with `host.`. An
    /// `Err(HostCallError)` becomes the JSON-RPC error sent back to the plugin.
    async fn handle(
        &self,
        ctx: &HostCallContext<'_>,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, HostCallError>;
}

/// A late-bindable [`HostCallHandler`] that can be shared with plugins at
/// load time and have the real handler installed later.
///
/// Load plugins with the slot attached (for example via
/// [`discover_external_plugins_with_handler`]); while the slot is empty every
/// `host.*` request fails closed with JSON-RPC error `-32601` (`host calls are
/// not available (no handler attached)`). Binding a handler delegates every
/// request to it, with the same [`HostCallContext`] a directly attached
/// handler would receive.
#[derive(Default)]
pub struct HostCallSlot {
    inner: RwLock<Option<Arc<dyn HostCallHandler>>>,
}

impl HostCallSlot {
    /// Create an empty slot behind a shared `Arc`.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Install `handler` (replacing any previous one).
    pub async fn set(&self, handler: Arc<dyn HostCallHandler>) {
        *self.inner.write().await = Some(handler);
    }

    /// Sync variant for registration-time installs; returns `false` if the
    /// lock is currently held (nothing is installed in that case).
    pub fn try_set(&self, handler: Arc<dyn HostCallHandler>) -> bool {
        match self.inner.try_write() {
            Ok(mut guard) => {
                *guard = Some(handler);
                true
            }
            Err(_) => false,
        }
    }

    /// Remove the installed handler, returning to the fail-closed state.
    pub async fn clear(&self) {
        *self.inner.write().await = None;
    }

    /// Sync variant of [`HostCallSlot::clear`]; returns `false` if the lock is
    /// currently held (nothing is cleared in that case).
    pub fn try_clear(&self) -> bool {
        match self.inner.try_write() {
            Ok(mut guard) => {
                *guard = None;
                true
            }
            Err(_) => false,
        }
    }
}

#[async_trait::async_trait]
impl HostCallHandler for HostCallSlot {
    async fn handle(
        &self,
        ctx: &HostCallContext<'_>,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, HostCallError> {
        // Clone the Arc and release the read guard before awaiting the
        // handler, so a handler may itself call `set`/`clear` without deadlock.
        let handler = self.inner.read().await.clone();
        match handler {
            Some(handler) => handler.handle(ctx, method, params).await,
            None => Err(HostCallError::new(
                METHOD_NOT_FOUND_CODE,
                "host calls are not available (no handler attached)",
            )),
        }
    }
}

/// Error returned while loading or validating a binary plugin.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),
    #[error("plugin '{0}' is not a binary plugin")]
    NotBinary(String),
    #[error("binary plugin '{0}' has no [binary] specification")]
    MissingBinarySpec(String),
    #[error("unsupported binary protocol '{0}' (expected 'fpi-jsonrpc-1')")]
    UnsupportedProtocol(String),
    #[error("cannot resolve executable '{0}': {1}")]
    Executable(String, String),
    #[error("executable '{0}' is not a regular file")]
    NotAFile(String),
    #[error("executable '{0}' resolves outside the plugin directory")]
    PathEscape(String),
    #[error("executable '{0}' was replaced by a symlink since load")]
    ExecutableSymlink(String),
    #[error("executable '{path}' sha256 mismatch: manifest pins {expected}, actual is {actual}")]
    Sha256Mismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("manifest '{path}' changed since load: expected sha256 {expected}, actual is {actual}")]
    ManifestChanged {
        path: String,
        expected: String,
        actual: String,
    },
    #[error(
        "manifest signature status changed since load: expected {expected}, actual is {actual}"
    )]
    SignatureStatusChanged { expected: String, actual: String },
    #[error("malformed manifest signature '{path}': {reason}")]
    MalformedSignature { path: String, reason: String },
    #[error(
        "manifest '{path}' is signed but the signature does not verify against any trusted key"
    )]
    UntrustedSignature { path: String },
}

/// How a binary plugin's manifest signature was classified at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// No `plugin.toml.sig` was present; the manifest was not authenticated.
    Unverified,
    /// A detached ed25519 signature over the raw manifest bytes matched a
    /// trusted key from `trusted-keys.txt`.
    Verified,
}

/// A live child process speaking `fpi-jsonrpc-1` over its stdio.
struct ChildConnection {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// An out-of-tree chain plugin running as a pinned child process.
///
/// Metadata is leaked once to `&'static str` because [`WalletPlugin`] requires
/// it; see the crate docs for why that is bounded.
pub struct RemotePlugin {
    id: &'static str,
    name: &'static str,
    version: &'static str,
    fpi_version: &'static str,
    min_wallet_version: &'static str,
    author: &'static str,
    description: &'static str,
    homepage: &'static str,
    repository: &'static str,
    tags: &'static [&'static str],
    networks: Vec<NetworkSpec>,
    plugin_dir: PathBuf,
    executable: PathBuf,
    /// Manifest-pinned hex SHA-256 of the executable bytes. Re-checked before
    /// every spawn (lazy first spawn and respawn after a dropped child).
    executable_sha256: String,
    /// Hex SHA-256 of the raw `plugin.toml` bytes verified at load time.
    manifest_sha256: String,
    /// Trust anchors used when the manifest was loaded, re-used before spawn
    /// to confirm a verified manifest has not silently changed.
    trusted_keys: Vec<VerifyingKey>,
    signature_status: SignatureStatus,
    broadcast: bool,
    host_handler: Option<Arc<dyn HostCallHandler>>,
    connection: Mutex<Option<ChildConnection>>,
    next_id: AtomicU64,
}

impl RemotePlugin {
    /// Load a binary plugin from `plugin_dir` (`<dir>/plugin.toml`).
    ///
    /// Equivalent to [`RemotePlugin::load_with_trust`] with an empty trust
    /// list: an unsigned manifest loads as [`SignatureStatus::Unverified`],
    /// while a signed one is refused because no key is trusted. Verifies the
    /// sandbox level, protocol, path confinement and the SHA-256 pin of the
    /// executable bytes before returning. Does not spawn the child.
    pub fn load(plugin_dir: &Path) -> Result<Self, RemoteError> {
        Self::load_with_trust(plugin_dir, &[])
    }

    /// Load a binary plugin and verify its optional detached manifest
    /// signature (`<dir>/plugin.toml.sig`) against `trusted_keys`.
    ///
    /// Absent signature → [`SignatureStatus::Unverified`]; present and valid
    /// over the exact raw `plugin.toml` bytes for any trusted key →
    /// [`SignatureStatus::Verified`]; present but malformed, tampered, or
    /// signed by an untrusted key → `Err` (never downgraded). No host-call
    /// handler is attached, so plugin-initiated `host.*` requests fail closed
    /// with `-32601`.
    pub fn load_with_trust(
        plugin_dir: &Path,
        trusted_keys: &[VerifyingKey],
    ) -> Result<Self, RemoteError> {
        Self::load_with_trust_and_host(plugin_dir, trusted_keys, None)
    }

    /// Like [`RemotePlugin::load_with_trust`], but also attaches a
    /// [`HostCallHandler`] that answers `host.*` requests the plugin sends
    /// while a call is in flight.
    ///
    /// With `None` the channel is fail-closed: every `host.*` request gets
    /// JSON-RPC error `-32601` (`host calls are not available (no handler
    /// attached)`). The handler is never invoked for ordinary plugin calls
    /// that do not issue host requests.
    pub fn load_with_trust_and_host(
        plugin_dir: &Path,
        trusted_keys: &[VerifyingKey],
        host_handler: Option<Arc<dyn HostCallHandler>>,
    ) -> Result<Self, RemoteError> {
        let manifest_path = plugin_dir.join("plugin.toml");
        let raw_manifest = std::fs::read(&manifest_path)?;
        let signature_status = verify_manifest_signature(plugin_dir, &raw_manifest, trusted_keys)?;
        let manifest_text = std::str::from_utf8(&raw_manifest).map_err(|e| {
            RemoteError::Manifest(ManifestError::Toml(format!(
                "plugin.toml is not valid UTF-8: {e}"
            )))
        })?;
        let manifest = PluginManifest::from_toml_str(manifest_text)?;
        if manifest.sandbox != SandboxLevel::Binary {
            return Err(RemoteError::NotBinary(manifest.id));
        }
        let binary = manifest
            .binary
            .as_ref()
            .ok_or_else(|| RemoteError::MissingBinarySpec(manifest.id.clone()))?;
        if binary.protocol != PROTOCOL {
            return Err(RemoteError::UnsupportedProtocol(binary.protocol.clone()));
        }

        // Canonicalize both sides before the containment check so symlinks (and
        // `..` in the directory argument) cannot escape the plugin directory.
        let canonical_dir = std::fs::canonicalize(plugin_dir)?;
        let candidate = canonical_dir.join(&binary.executable);
        let canonical_exe = std::fs::canonicalize(&candidate)
            .map_err(|e| RemoteError::Executable(binary.executable.clone(), e.to_string()))?;
        if !canonical_exe.starts_with(&canonical_dir) {
            return Err(RemoteError::PathEscape(binary.executable.clone()));
        }
        let metadata = std::fs::metadata(&canonical_exe)?;
        if !metadata.is_file() {
            return Err(RemoteError::NotAFile(binary.executable.clone()));
        }
        verify_sha256(&canonical_exe, &binary.sha256)?;
        let manifest_sha256 = hex::encode(Sha256::digest(&raw_manifest));

        Ok(Self::from_manifest(
            &manifest,
            canonical_dir,
            canonical_exe,
            binary.sha256.trim().to_ascii_lowercase(),
            manifest_sha256,
            trusted_keys.to_vec(),
            signature_status,
            host_handler,
        ))
    }

    /// Trust classification of the manifest at load time.
    pub fn signature_status(&self) -> SignatureStatus {
        self.signature_status
    }

    fn from_manifest(
        manifest: &PluginManifest,
        plugin_dir: PathBuf,
        executable: PathBuf,
        executable_sha256: String,
        manifest_sha256: String,
        trusted_keys: Vec<VerifyingKey>,
        signature_status: SignatureStatus,
        host_handler: Option<Arc<dyn HostCallHandler>>,
    ) -> Self {
        let tags: Vec<&'static str> = manifest.tags.iter().map(|t| leak_str(t)).collect();
        let networks = manifest
            .chains
            .iter()
            .map(|chain| NetworkSpec {
                id: chain.id.clone(),
                name: chain.name.clone(),
                symbol: chain.symbol.clone(),
                decimals: chain.decimals,
                is_testnet: chain.is_testnet,
            })
            .collect();
        let broadcast = manifest
            .binary
            .as_ref()
            .is_some_and(|binary| binary.capabilities.iter().any(|c| c == "broadcast"));
        Self {
            id: leak_str(&manifest.id),
            name: leak_str(&manifest.name),
            version: leak_str(&manifest.version),
            fpi_version: leak_str(&manifest.fpi_version),
            min_wallet_version: leak_str(&manifest.min_wallet_version),
            author: leak_opt(manifest.author.as_deref()),
            description: leak_opt(manifest.description.as_deref()),
            homepage: leak_opt(manifest.homepage.as_deref()),
            repository: leak_opt(manifest.repository.as_deref()),
            tags: Box::leak(tags.into_boxed_slice()),
            networks,
            plugin_dir,
            executable,
            executable_sha256,
            manifest_sha256,
            trusted_keys,
            signature_status,
            broadcast,
            host_handler,
            connection: Mutex::new(None),
            next_id: AtomicU64::new(0),
        }
    }

    /// Re-verify the executable and manifest immediately before spawning.
    ///
    /// The load-time checks are not enough because the child is spawned
    /// lazily and re-spawned after a dropped connection; an attacker who
    /// swaps the binary or manifest between load and spawn would otherwise get
    /// a TOCTOU execution. Fail closed on any mismatch.
    fn verify_before_spawn(&self) -> Result<(), RemoteError> {
        let metadata = std::fs::symlink_metadata(&self.executable)?;
        if metadata.file_type().is_symlink() {
            return Err(RemoteError::ExecutableSymlink(
                self.executable.display().to_string(),
            ));
        }
        if !metadata.is_file() {
            return Err(RemoteError::NotAFile(self.executable.display().to_string()));
        }
        let canonical = std::fs::canonicalize(&self.executable)?;
        if !canonical.starts_with(&self.plugin_dir) {
            return Err(RemoteError::PathEscape(
                self.executable.display().to_string(),
            ));
        }
        verify_sha256(&self.executable, &self.executable_sha256)?;

        let manifest_path = self.plugin_dir.join("plugin.toml");
        let manifest_meta = std::fs::symlink_metadata(&manifest_path)?;
        if manifest_meta.file_type().is_symlink() || !manifest_meta.is_file() {
            return Err(RemoteError::NotAFile(manifest_path.display().to_string()));
        }
        let raw_manifest = std::fs::read(&manifest_path)?;
        let manifest_sha256 = hex::encode(Sha256::digest(&raw_manifest));
        if !manifest_sha256.eq_ignore_ascii_case(&self.manifest_sha256) {
            return Err(RemoteError::ManifestChanged {
                path: manifest_path.display().to_string(),
                expected: self.manifest_sha256.clone(),
                actual: manifest_sha256,
            });
        }
        let status =
            verify_manifest_signature(&self.plugin_dir, &raw_manifest, &self.trusted_keys)?;
        if status != self.signature_status {
            return Err(RemoteError::SignatureStatusChanged {
                expected: format!("{:?}", self.signature_status),
                actual: format!("{status:?}"),
            });
        }
        Ok(())
    }

    /// Build the child command with a cleared environment and only the
    /// allowlisted variables from [`CHILD_ENV_ALLOWLIST`].
    fn child_command(&self) -> Command {
        let mut command = Command::new(&self.executable);
        command
            .env_clear()
            .current_dir(&self.plugin_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for key in CHILD_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
    }

    fn spawn(&self) -> Result<ChildConnection, PluginError> {
        self.verify_before_spawn().map_err(|e| {
            PluginError::NetworkError(format!(
                "plugin {}: refusing to spawn {}: {e}",
                self.id,
                self.executable.display()
            ))
        })?;
        let mut command = self.child_command();
        let mut child = command.spawn().map_err(|e| {
            PluginError::NetworkError(format!(
                "plugin {}: failed to spawn {}: {e}",
                self.id,
                self.executable.display()
            ))
        })?;
        let Some(stdin) = child.stdin.take() else {
            let _ = child.start_kill();
            return Err(PluginError::NetworkError(format!(
                "plugin {}: child stdin unavailable",
                self.id
            )));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.start_kill();
            return Err(PluginError::NetworkError(format!(
                "plugin {}: child stdout unavailable",
                self.id
            )));
        };
        Ok(ChildConnection {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    /// Send one JSON-RPC request and decode its result into `T`.
    async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T, PluginError> {
        let value = self.call_raw(method, params).await?;
        serde_json::from_value(value).map_err(|e| {
            PluginError::NetworkError(format!(
                "plugin {}: invalid '{method}' result: {e}",
                self.id
            ))
        })
    }

    /// Send one JSON-RPC request and return its raw `result` value.
    ///
    /// Exposed for tests and diagnostics that need to drive methods outside
    /// the [`WalletPlugin`] surface (for example the mock plugin's
    /// `test_host_call`). Runs the exact same serialized exchange, timeout,
    /// error mapping and host-call handling as `call`.
    #[doc(hidden)]
    pub async fn call_raw(&self, method: &str, params: Value) -> Result<Value, PluginError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&request).map_err(|e| {
            PluginError::Internal(format!("plugin {}: encode request: {e}", self.id))
        })?;
        line.push('\n');

        let mut guard = self.connection.lock().await;
        if guard.is_none() {
            *guard = Some(self.spawn()?);
        }
        let outcome = {
            let Some(conn) = guard.as_mut() else {
                return Err(net(self.id, "connection unavailable"));
            };
            exchange(conn, &line, id, self, self.host_handler.as_deref()).await
        };
        match outcome {
            Ok(value) => Ok(value),
            Err(e) => {
                // Parsing/protocol/timeout failure leaves the stream unusable:
                // drop the child so the next call starts a clean process.
                if let Some(mut dead) = guard.take() {
                    let _ = dead.child.start_kill();
                    let _ = dead.child.wait().await;
                }
                Err(e)
            }
        }
    }
}

impl Drop for RemotePlugin {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.connection.try_lock()
            && let Some(conn) = guard.as_mut()
        {
            let _ = conn.child.start_kill();
        }
    }
}

#[async_trait]
impl WalletPlugin for RemotePlugin {
    fn fpi_version(&self) -> &'static str {
        self.fpi_version
    }

    fn plugin_version(&self) -> &'static str {
        self.version
    }

    fn id(&self) -> &'static str {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn plugin_metadata(&self) -> PluginMetadata {
        PluginMetadata {
            description: self.description,
            author: self.author,
            homepage: self.homepage,
            repository: self.repository,
            min_wallet_version: self.min_wallet_version,
            tags: self.tags,
        }
    }

    /// Read rows, plus `Broadcast` only when the manifest's `[binary]`
    /// `capabilities` opted in (`["broadcast"]`). Never `Signing` or
    /// `AccountCreation`.
    fn capabilities(&self) -> Vec<Capability> {
        let mut caps = vec![
            Capability::Balance,
            Capability::FeeEstimation,
            Capability::AddressValidation,
        ];
        if self.broadcast {
            caps.push(Capability::Broadcast);
        }
        caps
    }

    fn builds_transactions(&self) -> bool {
        false
    }

    fn signs_through_handle(&self) -> bool {
        false
    }

    fn supported_networks(&self) -> &[NetworkSpec] {
        &self.networks
    }

    async fn create_account_with(
        &self,
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _index: u32,
        _network: &str,
    ) -> Result<Account, PluginError> {
        Err(read_only())
    }

    async fn sign_transaction_with(
        &self,
        _tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _account_index: u32,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Err(read_only())
    }

    async fn build_transaction(
        &self,
        _request: &wallet_plugin::TxRequest,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Err(read_only())
    }

    async fn broadcast_transaction(
        &self,
        signed_tx: &[u8],
        network: &str,
    ) -> Result<String, PluginError> {
        if !self.broadcast {
            return Err(PluginError::Unsupported(
                "external plugin did not declare the broadcast capability".into(),
            ));
        }
        self.call(
            "broadcast_transaction",
            serde_json::json!({ "tx_hex": hex::encode(signed_tx), "network": network }),
        )
        .await
    }

    async fn get_balance(&self, account: &Account, network: &str) -> Result<Balance, PluginError> {
        self.call(
            "get_balance",
            serde_json::json!({ "account": account, "network": network }),
        )
        .await
    }

    async fn get_transaction_history(
        &self,
        account: &Account,
        network: &str,
        limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        self.call(
            "get_transaction_history",
            serde_json::json!({ "account": account, "network": network, "limit": limit }),
        )
        .await
    }

    async fn estimate_fee(&self, tx: &[u8], network: &str) -> Result<FeeEstimate, PluginError> {
        self.call(
            "estimate_fee",
            serde_json::json!({ "tx_hex": hex::encode(tx), "network": network }),
        )
        .await
    }

    async fn validate_address(&self, address: &str, network: &str) -> Result<bool, PluginError> {
        self.call(
            "validate_address",
            serde_json::json!({ "address": address, "network": network }),
        )
        .await
    }
}

/// Discover external binary plugins in the immediate subdirectories of
/// `plugins_dir`.
///
/// Only subdirectories containing a `plugin.toml` are considered. Trusted
/// manifest-signing keys are read from `<plugins_dir>/trusted-keys.txt` (one
/// 64-hex-character ed25519 public key per line, `#` comments and blank lines
/// ignored; a malformed line is warned about and skipped) and passed to
/// [`RemotePlugin::load_with_trust`]. Manifests whose sandbox is not
/// `"binary"` are skipped silently (logged at debug level); every other load
/// failure is collected as `Err("<plugin dir>: <error>")`. A missing directory
/// yields an empty vector. Results are ordered by directory path.
///
/// No host-call handler is attached: every `host.*` request from a discovered
/// plugin fails closed with `-32601`. Use
/// [`discover_external_plugins_with_handler`] to attach one.
pub fn discover_external_plugins(plugins_dir: &Path) -> Vec<Result<RemotePlugin, String>> {
    discover_external_plugins_impl(plugins_dir, None)
}

/// Like [`discover_external_plugins`], but attaches `handler` to every loaded
/// plugin so its `host.*` requests are dispatched to it (with the plugin's
/// [`HostCallContext`]).
pub fn discover_external_plugins_with_handler(
    plugins_dir: &Path,
    handler: Arc<dyn HostCallHandler>,
) -> Vec<Result<RemotePlugin, String>> {
    discover_external_plugins_impl(plugins_dir, Some(handler))
}

fn discover_external_plugins_impl(
    plugins_dir: &Path,
    host_handler: Option<Arc<dyn HostCallHandler>>,
) -> Vec<Result<RemotePlugin, String>> {
    let entries = match std::fs::read_dir(plugins_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => return vec![Err(format!("{}: {e}", plugins_dir.display()))],
    };

    let trusted_keys = load_trusted_keys(plugins_dir);
    let mut out = Vec::new();
    let mut candidates = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => {
                let path = entry.path();
                // Do not follow symlinks: a symlinked subdirectory or
                // `plugin.toml` could point discovery at arbitrary paths
                // outside the plugins directory.
                let file_type = match entry.file_type() {
                    Ok(file_type) => file_type,
                    Err(e) => {
                        out.push(Err(format!("{}: {e}", path.display())));
                        continue;
                    }
                };
                if file_type.is_symlink() {
                    tracing::debug!("skipping symlinked plugin entry {}", path.display());
                    continue;
                }
                if !file_type.is_dir() {
                    continue;
                }
                let manifest_path = path.join("plugin.toml");
                match std::fs::symlink_metadata(&manifest_path) {
                    Ok(metadata)
                        if metadata.file_type().is_file() && !metadata.file_type().is_symlink() =>
                    {
                        candidates.push(path);
                    }
                    Ok(_) => {
                        tracing::debug!(
                            "skipping symlinked or non-file manifest {}",
                            manifest_path.display()
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        tracing::debug!(
                            "skipping plugin dir {}: cannot stat {}: {e}",
                            path.display(),
                            manifest_path.display()
                        );
                    }
                }
            }
            Err(e) => out.push(Err(format!("{}: {e}", plugins_dir.display()))),
        }
    }
    candidates.sort();

    for dir in candidates {
        match RemotePlugin::load_with_trust_and_host(&dir, &trusted_keys, host_handler.clone()) {
            Ok(plugin) => out.push(Ok(plugin)),
            Err(RemoteError::NotBinary(id)) => {
                tracing::debug!("skipping non-binary plugin '{}' in {}", id, dir.display());
            }
            Err(e) => out.push(Err(format!("{}: {e}", dir.display()))),
        }
    }
    out
}

/// Read `<plugins_dir>/trusted-keys.txt`. Absent or empty yields no keys;
/// malformed lines are warned about and skipped.
fn load_trusted_keys(plugins_dir: &Path) -> Vec<VerifyingKey> {
    let path = plugins_dir.join("trusted-keys.txt");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            tracing::warn!("could not read {}: {e}", path.display());
            return Vec::new();
        }
    };
    let mut keys = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() != 64 || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
            tracing::warn!(
                "ignoring malformed trusted key at {}:{}: expected 64 hex characters",
                path.display(),
                index + 1
            );
            continue;
        }
        let mut bytes = [0u8; 32];
        if let Err(e) = hex::decode_to_slice(line, &mut bytes) {
            tracing::warn!(
                "ignoring malformed trusted key at {}:{}: {e}",
                path.display(),
                index + 1
            );
            continue;
        }
        match VerifyingKey::from_bytes(&bytes) {
            Ok(key) => keys.push(key),
            Err(e) => {
                tracing::warn!(
                    "ignoring invalid trusted key at {}:{}: {e}",
                    path.display(),
                    index + 1
                );
            }
        }
    }
    keys
}

/// Classify `<plugin_dir>/plugin.toml.sig` against the raw manifest bytes and
/// the trusted keys. A present signature is never downgraded to `Unverified`.
fn verify_manifest_signature(
    plugin_dir: &Path,
    manifest_bytes: &[u8],
    trusted_keys: &[VerifyingKey],
) -> Result<SignatureStatus, RemoteError> {
    let sig_path = plugin_dir.join("plugin.toml.sig");
    let raw = match std::fs::read(&sig_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SignatureStatus::Unverified);
        }
        Err(e) => return Err(RemoteError::Io(e)),
    };
    let malformed = |reason: String| RemoteError::MalformedSignature {
        path: sig_path.display().to_string(),
        reason,
    };
    let text =
        std::str::from_utf8(&raw).map_err(|_| malformed("signature file is not UTF-8".into()))?;
    let trimmed = text.trim();
    if trimmed.len() != 128 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(malformed(format!(
            "expected 128 hex characters, got {}",
            trimmed.len()
        )));
    }
    let mut sig_bytes = [0u8; 64];
    hex::decode_to_slice(trimmed, &mut sig_bytes)
        .map_err(|e| malformed(format!("invalid hex: {e}")))?;
    let signature = Signature::from_bytes(&sig_bytes);
    if trusted_keys
        .iter()
        .any(|key| key.verify_strict(manifest_bytes, &signature).is_ok())
    {
        return Ok(SignatureStatus::Verified);
    }
    Err(RemoteError::UntrustedSignature {
        path: plugin_dir.join("plugin.toml").display().to_string(),
    })
}

fn read_only() -> PluginError {
    PluginError::Unsupported("external plugin (fpi-jsonrpc-1) is read-only".into())
}

/// Leak one manifest string to satisfy `WalletPlugin`'s `&'static str` metadata.
/// Bounded: plugins are loaded once at startup and never unloaded.
fn leak_str(value: &str) -> &'static str {
    Box::leak(value.to_owned().into_boxed_str())
}

fn leak_opt(value: Option<&str>) -> &'static str {
    value.map(leak_str).unwrap_or("")
}

fn net(plugin_id: &str, message: impl std::fmt::Display) -> PluginError {
    PluginError::NetworkError(format!("plugin {plugin_id}: {message}"))
}

/// Verify the executable bytes against the manifest's hex SHA-256 pin.
fn verify_sha256(path: &Path, expected: &str) -> Result<(), RemoteError> {
    let bytes = std::fs::read(path)?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(expected.trim()) {
        return Err(RemoteError::Sha256Mismatch {
            path: path.display().to_string(),
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(())
}

/// Write one request line, read response lines until the awaited response
/// arrives, answering any plugin-initiated `host.*` requests in between, and
/// map JSON-RPC errors.
///
/// Every write and every read is individually bounded by [`CALL_TIMEOUT`]; a
/// handler await is bounded by [`HOST_CALL_TIMEOUT`]. A handler that exceeds
/// that budget fails only its own `host.*` request with JSON-RPC error
/// `-32000` (`host call timed out`) and the exchange keeps waiting for the
/// plugin's response — the child is not killed for a slow handler.
async fn exchange(
    conn: &mut ChildConnection,
    line: &str,
    expected_id: u64,
    plugin: &RemotePlugin,
    host: Option<&dyn HostCallHandler>,
) -> Result<Value, PluginError> {
    let plugin_id = plugin.id;
    let ctx = HostCallContext {
        plugin_id: plugin.id,
        networks: &plugin.networks,
        signature_status: plugin.signature_status,
    };
    write_line_bounded(conn, line.as_bytes(), plugin_id, "write").await?;
    let mut host_calls: u32 = 0;
    loop {
        let raw = match tokio::time::timeout(
            CALL_TIMEOUT,
            read_line_bounded(&mut conn.stdout, plugin_id),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                return Err(net(
                    plugin_id,
                    format!(
                        "timed out after {}s waiting for plugin response",
                        CALL_TIMEOUT.as_secs()
                    ),
                ));
            }
        };
        let text = std::str::from_utf8(&raw)
            .map_err(|e| net(plugin_id, format!("response is not UTF-8: {e}")))?;
        // Malformed JSON (or a non-object line) falls through to
        // parse_response below so its error message stays unchanged.
        let Ok(parsed) = serde_json::from_str::<Value>(text) else {
            return parse_response(plugin_id, expected_id, text);
        };
        let Some(object) = parsed.as_object() else {
            return parse_response(plugin_id, expected_id, text);
        };
        if !object.contains_key("method") {
            return parse_response(plugin_id, expected_id, text);
        }

        host_calls += 1;
        if host_calls > MAX_HOST_CALLS_PER_REQUEST {
            return Err(PluginError::NetworkError(format!(
                "plugin {plugin_id}: exceeded {MAX_HOST_CALLS_PER_REQUEST} host calls in one request"
            )));
        }
        let method = object.get("method").and_then(Value::as_str).unwrap_or("");
        let id = object.get("id").cloned();
        let params = object.get("params").cloned().unwrap_or(Value::Null);
        let outcome = if !method.starts_with("host.") {
            Err(HostCallError::new(
                METHOD_NOT_FOUND_CODE,
                format!("unknown host method: {method}"),
            ))
        } else if let Some(handler) = host {
            match tokio::time::timeout(HOST_CALL_TIMEOUT, handler.handle(&ctx, method, &params))
                .await
            {
                Ok(outcome) => outcome,
                Err(_) => Err(HostCallError::new(
                    HOST_CALL_TIMEOUT_CODE,
                    "host call timed out",
                )),
            }
        } else {
            Err(HostCallError::new(
                METHOD_NOT_FOUND_CODE,
                "host calls are not available (no handler attached)",
            ))
        };
        if let Some(id) = id {
            let response = host_response(id, outcome);
            let mut encoded = serde_json::to_string(&response).map_err(|e| {
                PluginError::Internal(format!("plugin {plugin_id}: encode host response: {e}"))
            })?;
            encoded.push('\n');
            write_line_bounded(conn, encoded.as_bytes(), plugin_id, "host response write").await?;
        }
    }
}

/// Write one line to the plugin's stdin and flush, bounded by
/// [`CALL_TIMEOUT`] so a stalled child cannot hang the vault.
async fn write_line_bounded(
    conn: &mut ChildConnection,
    bytes: &[u8],
    plugin_id: &str,
    what: &str,
) -> Result<(), PluginError> {
    let write = async {
        conn.stdin.write_all(bytes).await?;
        conn.stdin.flush().await
    };
    match tokio::time::timeout(CALL_TIMEOUT, write).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(net(plugin_id, format!("{what} failed: {e}"))),
        Err(_) => Err(net(
            plugin_id,
            format!("{what} timed out after {}s", CALL_TIMEOUT.as_secs()),
        )),
    }
}

/// Build the JSON-RPC response sent back to the plugin for one `host.*`
/// request: either its `result` or its `error` object.
fn host_response(id: Value, outcome: Result<Value, HostCallError>) -> Value {
    match outcome {
        Ok(result) => serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        }),
        Err(error) => serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": error.code, "message": error.message },
        }),
    }
}

async fn read_line_bounded(
    stdout: &mut BufReader<ChildStdout>,
    plugin_id: &str,
) -> Result<Vec<u8>, PluginError> {
    let mut line = Vec::new();
    loop {
        let available = stdout
            .fill_buf()
            .await
            .map_err(|e| net(plugin_id, format!("read failed: {e}")))?;
        if available.is_empty() {
            if line.is_empty() {
                return Err(net(plugin_id, "plugin exited before responding"));
            }
            return Err(net(plugin_id, "plugin closed stdout mid-response"));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if line.len() + pos > MAX_RESPONSE_LINE {
                return Err(net(plugin_id, "response line exceeds 1 MiB limit"));
            }
            line.extend_from_slice(&available[..pos]);
            stdout.consume(pos + 1);
            return Ok(line);
        }
        let len = available.len();
        if line.len() + len > MAX_RESPONSE_LINE {
            return Err(net(plugin_id, "response line exceeds 1 MiB limit"));
        }
        line.extend_from_slice(available);
        stdout.consume(len);
    }
}

fn parse_response(plugin_id: &str, expected_id: u64, line: &str) -> Result<Value, PluginError> {
    let response: Value = serde_json::from_str(line)
        .map_err(|e| net(plugin_id, format!("malformed response: {e}")))?;
    let response_id = response.get("id").and_then(Value::as_u64);
    if response_id != Some(expected_id) {
        let got = response
            .get("id")
            .map(Value::to_string)
            .unwrap_or_else(|| "none".to_string());
        return Err(net(
            plugin_id,
            format!("response id mismatch: expected {expected_id}, got {got}"),
        ));
    }
    if let Some(error) = response.get("error") {
        let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        if code == METHOD_NOT_FOUND_CODE {
            return Err(PluginError::Unsupported(message.to_string()));
        }
        return Err(PluginError::NetworkError(format!(
            "plugin {plugin_id}: {message}"
        )));
    }
    response
        .get("result")
        .cloned()
        .ok_or_else(|| net(plugin_id, "response has neither result nor error"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "gullbur-remote-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn pin(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn write_manifest(
        dir: &Path,
        sandbox: &str,
        executable: &str,
        sha256: &str,
        protocol: Option<&str>,
    ) {
        let protocol_line = protocol
            .map(|p| format!("protocol = \"{p}\"\n"))
            .unwrap_or_default();
        let toml = format!(
            "id = \"mock\"\nname = \"Mock Chain\"\nversion = \"0.2.0\"\nsandbox = \"{sandbox}\"\n\n[binary]\nexecutable = \"{executable}\"\nsha256 = \"{sha256}\"\n{protocol_line}"
        );
        std::fs::write(dir.join("plugin.toml"), toml).expect("write plugin.toml");
    }

    #[test]
    fn load_rejects_pin_mismatch() {
        let dir = temp_dir("pin");
        std::fs::write(dir.join("mock-bin"), b"binary bytes").expect("write binary");
        write_manifest(&dir, "binary", "mock-bin", &"0".repeat(64), None);

        let err = match RemotePlugin::load(&dir) {
            Ok(_) => panic!("pin mismatch must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::Sha256Mismatch { .. }),
            "expected Sha256Mismatch, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_accepts_matching_pin_case_insensitively() {
        let dir = temp_dir("pin-ok");
        let bytes = b"binary bytes";
        std::fs::write(dir.join("mock-bin"), bytes).expect("write binary");
        write_manifest(&dir, "binary", "mock-bin", &pin(bytes).to_uppercase(), None);

        let plugin = RemotePlugin::load(&dir).expect("matching pin must load");
        assert_eq!(plugin.id(), "mock");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_symlink_escaping_plugin_dir() {
        let root = temp_dir("escape");
        let plugin_dir = root.join("plugin");
        std::fs::create_dir_all(&plugin_dir).expect("create plugin dir");
        let bytes = b"#!/bin/sh\nexit 0\n";
        let outside = root.join("outside-bin");
        std::fs::write(&outside, bytes).expect("write outside binary");
        std::os::unix::fs::symlink(&outside, plugin_dir.join("escape")).expect("create symlink");
        write_manifest(&plugin_dir, "binary", "escape", &pin(bytes), None);

        let err = match RemotePlugin::load(&plugin_dir) {
            Ok(_) => panic!("symlink escape must be rejected"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::PathEscape(_)),
            "expected PathEscape, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_rejects_missing_executable() {
        let dir = temp_dir("missing");
        write_manifest(&dir, "binary", "no-such-bin", &"a".repeat(64), None);
        let err = match RemotePlugin::load(&dir) {
            Ok(_) => panic!("missing executable must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::Executable(_, _)),
            "expected Executable, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_directory_as_executable() {
        let dir = temp_dir("dir-exe");
        write_manifest(&dir, "binary", ".", &"a".repeat(64), None);
        let err = match RemotePlugin::load(&dir) {
            Ok(_) => panic!("directory as executable must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::NotAFile(_)),
            "expected NotAFile, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_non_binary_manifest() {
        let dir = temp_dir("native");
        let toml = "id = \"mock\"\nname = \"Mock\"\nversion = \"0.2.0\"\nsandbox = \"native\"\n";
        std::fs::write(dir.join("plugin.toml"), toml).expect("write plugin.toml");
        let err = match RemotePlugin::load(&dir) {
            Ok(_) => panic!("non-binary manifest must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::NotBinary(_)),
            "expected NotBinary, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_unsupported_protocol() {
        let dir = temp_dir("proto");
        let bytes = b"binary bytes";
        std::fs::write(dir.join("mock-bin"), bytes).expect("write binary");
        write_manifest(
            &dir,
            "binary",
            "mock-bin",
            &pin(bytes),
            Some("fpi-jsonrpc-2"),
        );
        let err = match RemotePlugin::load(&dir) {
            Ok(_) => panic!("unknown protocol must fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::UnsupportedProtocol(_)),
            "expected UnsupportedProtocol, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_missing_dir_is_empty() {
        let root = temp_dir("missing-root");
        let missing = root.join("does-not-exist");
        assert!(discover_external_plugins(&missing).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_response_maps_jsonrpc_errors() {
        let unsupported = parse_response(
            "mock",
            7,
            r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"no such method"}}"#,
        );
        match unsupported {
            Err(PluginError::Unsupported(message)) => assert_eq!(message, "no such method"),
            other => panic!("expected Unsupported, got {other:?}"),
        }

        let other_error = parse_response(
            "mock",
            7,
            r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"boom"}}"#,
        );
        match other_error {
            Err(PluginError::NetworkError(message)) => assert_eq!(message, "plugin mock: boom"),
            other => panic!("expected NetworkError, got {other:?}"),
        }

        assert!(matches!(
            parse_response("mock", 7, "not json"),
            Err(PluginError::NetworkError(_))
        ));
        assert!(matches!(
            parse_response("mock", 7, r#"{"jsonrpc":"2.0","id":8,"result":true}"#),
            Err(PluginError::NetworkError(_))
        ));
        assert!(matches!(
            parse_response("mock", 7, r#"{"jsonrpc":"2.0","id":7}"#),
            Err(PluginError::NetworkError(_))
        ));

        let ok = parse_response("mock", 7, r#"{"jsonrpc":"2.0","id":7,"result":true}"#);
        assert_eq!(ok.expect("valid result"), Value::Bool(true));
    }

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn setup_valid_plugin(tag: &str) -> PathBuf {
        let dir = temp_dir(tag);
        let bytes = b"binary bytes";
        std::fs::write(dir.join("mock-bin"), bytes).expect("write binary");
        write_manifest(&dir, "binary", "mock-bin", &pin(bytes), None);
        dir
    }

    fn sign_manifest_file(dir: &Path, key: &SigningKey) {
        let bytes = std::fs::read(dir.join("plugin.toml")).expect("read manifest");
        let signature = key.sign(&bytes);
        std::fs::write(
            dir.join("plugin.toml.sig"),
            hex::encode(signature.to_bytes()),
        )
        .expect("write plugin.toml.sig");
    }

    #[test]
    fn unsigned_manifest_loads_as_unverified() {
        let dir = setup_valid_plugin("unsigned");
        let plugin = RemotePlugin::load(&dir).expect("unsigned manifest loads");
        assert_eq!(plugin.signature_status(), SignatureStatus::Unverified);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signed_manifest_with_trusted_key_is_verified() {
        let dir = setup_valid_plugin("signed-ok");
        let key = signing_key(7);
        sign_manifest_file(&dir, &key);
        let plugin = RemotePlugin::load_with_trust(&dir, &[key.verifying_key()])
            .expect("signature from trusted key verifies");
        assert_eq!(plugin.signature_status(), SignatureStatus::Verified);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signed_manifest_with_non_trusted_key_is_refused() {
        let dir = setup_valid_plugin("signed-untrusted");
        let signer = signing_key(7);
        sign_manifest_file(&dir, &signer);
        let other_key = signing_key(8).verifying_key();
        let err = match RemotePlugin::load_with_trust(&dir, &[other_key]) {
            Ok(_) => panic!("signature from an untrusted key must be refused"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::UntrustedSignature { .. }),
            "expected UntrustedSignature, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signed_manifest_with_empty_trust_list_is_refused() {
        let dir = setup_valid_plugin("signed-no-trust");
        let key = signing_key(7);
        sign_manifest_file(&dir, &key);
        let err = match RemotePlugin::load_with_trust(&dir, &[]) {
            Ok(_) => panic!("signed manifest with no trusted keys must be refused"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::UntrustedSignature { .. }),
            "expected UntrustedSignature, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_manifest_byte_is_refused() {
        let dir = setup_valid_plugin("tampered");
        let key = signing_key(7);
        sign_manifest_file(&dir, &key);
        let manifest_path = dir.join("plugin.toml");
        let mut bytes = std::fs::read(&manifest_path).expect("read manifest");
        bytes.push(b'\n');
        std::fs::write(&manifest_path, bytes).expect("write tampered manifest");
        let err = match RemotePlugin::load_with_trust(&dir, &[key.verifying_key()]) {
            Ok(_) => panic!("tampered manifest must be refused"),
            Err(e) => e,
        };
        assert!(
            matches!(err, RemoteError::UntrustedSignature { .. }),
            "expected UntrustedSignature, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_signature_file_is_refused() {
        let cases = [
            ("empty", String::new()),
            ("short", "a".repeat(126)),
            ("long", "a".repeat(130)),
            ("non-hex", "z".repeat(128)),
        ];
        for (tag, content) in cases {
            let dir = setup_valid_plugin(&format!("sig-malformed-{tag}"));
            std::fs::write(dir.join("plugin.toml.sig"), content).expect("write malformed sig");
            let key = signing_key(7).verifying_key();
            let err = match RemotePlugin::load_with_trust(&dir, &[key]) {
                Ok(_) => panic!("malformed signature ({tag}) must be refused"),
                Err(e) => e,
            };
            assert!(
                matches!(err, RemoteError::MalformedSignature { .. }),
                "expected MalformedSignature for {tag}, got: {err}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn trusted_keys_file_skips_blanks_comments_and_malformed_lines() {
        let dir = temp_dir("trusted-keys");
        let key1 = signing_key(1).verifying_key();
        let key2 = signing_key(2).verifying_key();
        let content = format!(
            "# trusted keys\n\n{}\n   \nnot-a-key\n{}\n{}\n# {}\n",
            hex::encode(key1.to_bytes()),
            "z".repeat(64),
            hex::encode(key2.to_bytes()).to_uppercase(),
            hex::encode(key1.to_bytes()),
        );
        std::fs::write(dir.join("trusted-keys.txt"), content).expect("write trusted-keys.txt");
        let keys = load_trusted_keys(&dir);
        let decoded: Vec<[u8; 32]> = keys.iter().map(|k| k.to_bytes()).collect();
        assert_eq!(
            decoded,
            vec![key1.to_bytes(), key2.to_bytes()],
            "only the two valid non-comment keys should be loaded"
        );
        assert!(
            load_trusted_keys(&dir.join("missing")).is_empty(),
            "an absent trusted-keys.txt yields no keys"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct NoopHostHandler;

    #[async_trait::async_trait]
    impl HostCallHandler for NoopHostHandler {
        async fn handle(
            &self,
            _ctx: &HostCallContext<'_>,
            _method: &str,
            _params: &Value,
        ) -> Result<Value, HostCallError> {
            Err(HostCallError::new(-32601, "noop"))
        }
    }

    #[tokio::test]
    async fn host_call_slot_is_empty_by_default_and_fails_closed() {
        let slot = HostCallSlot::new();
        let ctx = HostCallContext {
            plugin_id: "mock",
            networks: &[],
            signature_status: SignatureStatus::Unverified,
        };
        let err = slot
            .handle(&ctx, "host.ping", &Value::Null)
            .await
            .expect_err("empty slot must fail closed");
        assert_eq!(err.code, -32601);
        assert_eq!(
            err.message,
            "host calls are not available (no handler attached)"
        );
    }

    #[tokio::test]
    async fn host_call_slot_set_clear_and_try_variants() {
        let slot = HostCallSlot::new();
        let ctx = HostCallContext {
            plugin_id: "mock",
            networks: &[],
            signature_status: SignatureStatus::Verified,
        };

        assert!(slot.try_set(Arc::new(NoopHostHandler)));
        let err = slot
            .handle(&ctx, "host.ping", &Value::Null)
            .await
            .expect_err("noop handler always errors");
        assert_eq!(err.message, "noop");

        assert!(slot.try_clear());
        let err = slot
            .handle(&ctx, "host.ping", &Value::Null)
            .await
            .expect_err("cleared slot fails closed");
        assert_eq!(err.code, -32601);

        slot.set(Arc::new(NoopHostHandler)).await;
        let err = slot
            .handle(&ctx, "host.ping", &Value::Null)
            .await
            .expect_err("noop handler always errors");
        assert_eq!(err.message, "noop");

        slot.clear().await;
        let err = slot
            .handle(&ctx, "host.ping", &Value::Null)
            .await
            .expect_err("cleared slot fails closed");
        assert_eq!(err.code, -32601);
    }

    #[test]
    fn host_call_timeout_exceeds_vault_approval_timeout() {
        assert_eq!(HOST_CALL_TIMEOUT, Duration::from_secs(150));
        assert_eq!(CALL_TIMEOUT, Duration::from_secs(30));
        assert!(
            HOST_CALL_TIMEOUT > Duration::from_secs(120),
            "HOST_CALL_TIMEOUT must exceed the 120s vault approval timeout"
        );
    }

    #[test]
    fn host_call_error_new_preserves_code_and_message() {
        let err = HostCallError::new(-32001, "denied by policy");
        assert_eq!(err.code, -32001);
        assert_eq!(err.message, "denied by policy");
        assert_eq!(err, HostCallError::new(-32001, "denied by policy"));
        assert_eq!(HostCallError::new(-1, String::from("x")).message, "x");
    }

    #[test]
    fn host_response_builds_result_and_error_shapes() {
        let ok = host_response(
            json_value("host-1"),
            Ok(serde_json::json!({ "pong": true })),
        );
        assert_eq!(
            ok,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": "host-1",
                "result": { "pong": true }
            })
        );
        assert!(ok.get("error").is_none());

        let err = host_response(
            json_value(3),
            Err(HostCallError::new(-32001, "denied by policy")),
        );
        assert_eq!(
            err,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "error": { "code": -32001, "message": "denied by policy" }
            })
        );
        assert!(err.get("result").is_none());
    }

    fn json_value(value: impl Into<Value>) -> Value {
        value.into()
    }

    #[test]
    fn load_with_trust_and_host_verifies_signed_manifest_and_attaches_handler() {
        let dir = setup_valid_plugin("signed-with-host");
        let key = signing_key(7);
        sign_manifest_file(&dir, &key);
        let plugin = RemotePlugin::load_with_trust_and_host(
            &dir,
            &[key.verifying_key()],
            Some(Arc::new(NoopHostHandler)),
        )
        .expect("signed manifest with host handler loads");
        assert_eq!(plugin.signature_status(), SignatureStatus::Verified);
        assert!(plugin.host_handler.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_with_trust_leaves_host_handler_unattached() {
        let dir = setup_valid_plugin("no-host-handler");
        let plugin = RemotePlugin::load_with_trust(&dir, &[]).expect("unsigned manifest loads");
        assert!(plugin.host_handler.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spawn_verification_rejects_binary_swapped_after_load() {
        let dir = setup_valid_plugin("swap-bin");
        let plugin = RemotePlugin::load(&dir).expect("valid plugin loads");

        std::fs::write(dir.join("mock-bin"), b"tampered binary bytes").expect("swap binary");
        let err = plugin
            .verify_before_spawn()
            .expect_err("swapped binary must fail verification");
        assert!(
            matches!(err, RemoteError::Sha256Mismatch { .. }),
            "expected Sha256Mismatch, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spawn_verification_rejects_manifest_swapped_after_load() {
        let dir = setup_valid_plugin("swap-manifest");
        let plugin = RemotePlugin::load(&dir).expect("valid plugin loads");

        let manifest_path = dir.join("plugin.toml");
        let mut manifest = std::fs::read(&manifest_path).expect("read manifest");
        manifest.extend_from_slice(b"\n# tampered\n");
        std::fs::write(&manifest_path, manifest).expect("swap manifest");
        let err = plugin
            .verify_before_spawn()
            .expect_err("swapped manifest must fail verification");
        assert!(
            matches!(err, RemoteError::ManifestChanged { .. }),
            "expected ManifestChanged, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_verification_rejects_executable_replaced_by_symlink() {
        let dir = setup_valid_plugin("swap-symlink");
        let plugin = RemotePlugin::load(&dir).expect("valid plugin loads");

        let outside = temp_dir("swap-symlink-outside");
        let outside_bin = outside.join("evil-bin");
        std::fs::write(&outside_bin, b"binary bytes").expect("write outside binary");
        std::fs::remove_file(dir.join("mock-bin")).expect("remove original binary");
        std::os::unix::fs::symlink(&outside_bin, dir.join("mock-bin")).expect("create symlink");

        let err = plugin
            .verify_before_spawn()
            .expect_err("symlink-swapped executable must fail verification");
        assert!(
            matches!(err, RemoteError::ExecutableSymlink(_)),
            "expected ExecutableSymlink, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&outside);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_command_clears_env_and_only_sets_allowlisted_keys() {
        let dir = setup_valid_plugin("child-env");
        let plugin = RemotePlugin::load(&dir).expect("valid plugin loads");

        let command = plugin.child_command();
        let std_command = command.as_std();
        let envs: Vec<String> = std_command
            .get_envs()
            .map(|(key, _)| key.to_string_lossy().into_owned())
            .collect();
        assert!(
            !envs.iter().any(|key| key == "HOME"),
            "HOME must not be forwarded to a plugin child: {envs:?}"
        );
        for key in &envs {
            assert!(
                CHILD_ENV_ALLOWLIST.contains(&key.as_str()),
                "unexpected env key forwarded to child: {key}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn discover_skips_symlinked_plugin_dir_and_manifest() {
        let root = temp_dir("discover-symlinks");
        let plugins = root.join("plugins");
        std::fs::create_dir_all(&plugins).expect("create plugins dir");

        // Real plugin lives outside the plugins dir and is symlinked in.
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).expect("create outside dir");
        let bytes = b"binary bytes";
        std::fs::write(outside.join("mock-bin"), bytes).expect("write binary");
        write_manifest(&outside, "binary", "mock-bin", &pin(bytes), None);
        std::os::unix::fs::symlink(&outside, plugins.join("linked-dir"))
            .expect("symlink plugin dir");

        // A real plugin dir whose plugin.toml is a symlink to outside.
        let linked_manifest_dir = plugins.join("linked-manifest");
        std::fs::create_dir_all(&linked_manifest_dir).expect("create plugin dir");
        std::fs::write(linked_manifest_dir.join("mock-bin"), bytes).expect("write binary");
        std::os::unix::fs::symlink(
            outside.join("plugin.toml"),
            linked_manifest_dir.join("plugin.toml"),
        )
        .expect("symlink plugin.toml");

        let results = discover_external_plugins(&plugins);
        assert!(
            results.is_empty(),
            "symlinked plugin dir and symlinked manifest must both be skipped (got {} results)",
            results.len()
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
