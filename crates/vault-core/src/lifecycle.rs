//! Vault lifecycle management — IPC server, Tor daemon, shutdown coordination.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::RwLock;

use crate::error::VaultError;
use crate::xmr_downloader;
use crate::xmr_wallet_rpc::MoneroWalletRpcProcess;
use tor_daemon::daemon::TorDaemon;

/// Manages the lifecycle of all vault sub-systems:
/// - IPC WebSocket server (extension bridge)
/// - Tor daemon (privacy proxy)
/// - Plugin host
pub struct LifecycleManager {
    ipc_port: Option<u16>,
    /// Optional unix-socket IPC listener attached to the same server.
    ipc_socket: Option<std::path::PathBuf>,
    no_encrypt: bool,
    tor_socks_port: Option<u16>,
    /// Handle to the running IPC server task
    ipc_handle: Option<tokio::task::JoinHandle<()>>,
    /// Path to the IPC auth token file (for cleanup on shutdown)
    token_path: Option<std::path::PathBuf>,
    /// Managed Tor daemon instance
    tor_daemon: Option<TorDaemon>,
    /// Path to monero-wallet-rpc binary (optional — set to enable XMR balance)
    xmr_binary_path: Option<String>,
    /// Managed monero-wallet-rpc process
    xmr_wallet_rpc: Option<MoneroWalletRpcProcess>,
    /// Wallet directory for XMR
    xmr_wallet_dir: Option<String>,
    /// Capability authority shared with the vault. When set, the IPC handlers are
    /// registered against this authority so tokens minted by the Tauri unlock commands
    /// verify in the WS dispatch guard and vice versa.
    capabilities: Option<Arc<crate::capability::CapabilityAuthority>>,
    /// Seed persistence target for `vault.initialize` (defaults to the home data dir
    /// with the tiered device-key provider when not configured).
    seed_persistence: Option<crate::SeedPersistence>,
    /// Shared Tor controller (set by `Vault::launch` so the WS IPC handlers
    /// and the Tauri command surface observe the same Tor state).
    tor_controller: Option<Arc<crate::tor::TorController>>,
    /// Optional explicit directory for the one-time IPC auth token file.
    /// When unset the server uses the environment-derived default.
    token_dir: Option<std::path::PathBuf>,
}

impl LifecycleManager {
    pub fn new() -> Self {
        Self {
            ipc_port: None,
            ipc_socket: None,
            no_encrypt: false,
            tor_socks_port: None,
            ipc_handle: None,
            token_path: None,
            tor_daemon: None,
            xmr_binary_path: None,
            xmr_wallet_rpc: None,
            xmr_wallet_dir: None,
            capabilities: None,
            seed_persistence: None,
            tor_controller: None,
            token_dir: None,
        }
    }

    /// Configure an explicit directory for the IPC one-time auth token file
    /// (desktop app cache dir), avoiding any process-global `TMPDIR` mutation.
    pub fn with_token_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.token_dir = Some(dir.into());
        self
    }

    /// Configure the path to the `monero-wallet-rpc` binary.
    /// Enables automatic XMR balance queries via a managed subprocess.
    pub fn with_xmr_wallet_rpc(mut self, binary_path: impl Into<String>) -> Self {
        self.xmr_binary_path = Some(binary_path.into());
        self
    }

    // NOT test-only: a headless client can launch the vault engine without
    // on-disk encryption for functional testing. The `no_encrypt` field is a
    // production struct member; keep the accessor available beyond #[cfg(test)].
    pub fn with_no_encrypt(mut self) -> Self {
        self.no_encrypt = true;
        self
    }

    /// Configure the IPC WebSocket server port.
    pub fn with_ipc_port(mut self, port: u16) -> Self {
        self.ipc_port = Some(port);
        self
    }

    /// Configure an additional unix-socket IPC listener (same server as the
    /// TCP port; SO_PEERCRED uid-checked, token still required).
    pub fn with_ipc_socket(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.ipc_socket = Some(path.into());
        self
    }

    /// Configure the Tor SOCKS proxy port.
    pub fn with_tor_port(mut self, port: u16) -> Self {
        self.tor_socks_port = Some(port);
        self
    }

    /// Share a caller-owned capability authority with the IPC handlers, so
    /// capabilities minted by the vault's unlock paths verify in the dispatch guard.
    pub fn with_capabilities(
        mut self,
        capabilities: Arc<crate::capability::CapabilityAuthority>,
    ) -> Self {
        self.capabilities = Some(capabilities);
        self
    }

    /// Configure where `vault.initialize` persists the sealed seed (and which
    /// device-key provider seals it). Defaults to the home data directory.
    pub fn with_seed_persistence(mut self, persistence: crate::SeedPersistence) -> Self {
        self.seed_persistence = Some(persistence);
        self
    }

    /// Share a caller-owned Tor controller with the IPC handlers so `vault.
    /// get_tor_status` / `vault.set_tor_enabled` over the WebSocket server see
    /// and mutate the same preference/proxy state as the Tauri surface.
    pub fn with_tor_controller(mut self, tor: Arc<crate::tor::TorController>) -> Self {
        self.tor_controller = Some(tor);
        self
    }

    /// Start all configured sub-systems.
    ///
    /// Registers vault IPC handlers and returns the IPC server's `JoinHandle`
    /// so the caller can manage the task lifecycle (abort on shutdown).
    pub async fn start(
        &mut self,
        plugin_host: Arc<RwLock<crate::host::PluginHost>>,
        seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
        mnemonic: Arc<RwLock<Option<String>>>,
        initialized: Arc<AtomicBool>,
        approval_queue: Arc<RwLock<crate::approval::ApprovalQueue>>,
        auth_manager: Arc<auth_core::AuthManager>,
    ) -> Result<tokio::task::JoinHandle<()>, VaultError> {
        let persistence = self
            .seed_persistence
            .clone()
            .unwrap_or_else(crate::SeedPersistence::default_home);

        // Restore an existing persisted keystore in a LOCKED state when the
        // caller has not already restored it (e.g. the headless CLI, which
        // starts no Vault and never calls `Vault::try_restore`). Mirrors
        // `Vault::try_restore`: validate the sealed blob via the shared
        // persistence crypto, keep only the sealed copy on disk (no plaintext
        // resident while locked), and let `vault.unlock` unseal + verify the
        // passphrase later. A fresh data dir (no keystore) is untouched, and an
        // already-initialized caller (desktop `Vault::launch`) skips this.
        if !initialized.load(Ordering::SeqCst)
            && persistence.keystore_exists().map_err(|e| {
                VaultError::Internal(format!("Failed to check existing keystore: {e}"))
            })?
        {
            let payload = persistence
                .unseal_current()
                .map_err(|e| VaultError::Internal(format!("Failed to restore keystore: {e}")))?
                .ok_or_else(|| {
                    VaultError::Internal("Persisted keystore vanished during restore".into())
                })?;
            drop(payload);

            {
                let mut host = plugin_host.write().await;
                if host.plugin_ids().is_empty() {
                    host.initialize_default_plugins();
                }
            }
            auth_manager.lock();
            initialized.store(true, Ordering::SeqCst);
            tracing::info!(
                "Vault state restored from persisted keystore (locked; plaintext not resident)"
            );
        }

        if let Some(port) = self.ipc_port {
            // Honor no_encrypt: a headless client runs the engine without encryption
            // for functional testing, and loopback is trusted on that plaintext
            // path. Production LifecycleManager (no_encrypt=false) always uses the
            // encrypted server.
            let server = if self.no_encrypt {
                match self.token_dir.clone() {
                    Some(dir) => ipc_core::server::IpcServer::with_token_dir(port, false, dir),
                    None => ipc_core::server::IpcServer::with_encryption(port, false),
                }
            } else {
                match self.token_dir.clone() {
                    Some(dir) => ipc_core::server::IpcServer::with_token_dir(port, true, dir),
                    None => ipc_core::server::IpcServer::new(port),
                }
            }
            .map_err(|e| VaultError::Internal(format!("IPC server creation failed: {e}")))?;
            let server = if let Some(socket_path) = self.ipc_socket.clone() {
                tracing::info!(
                    "Attaching unix IPC listener at {} (0700 dir, 0600 socket, SO_PEERCRED uid check)",
                    socket_path.display()
                );
                server.with_unix_socket(socket_path)
            } else {
                server
            };
            tracing::info!("IPC server starting on 127.0.0.1:{port}");

            // Register vault IPC handlers before starting the server
            {
                let mut handler = server.handler().await;
                let capabilities = match self.capabilities.clone() {
                    Some(capabilities) => capabilities,
                    None => Arc::new(crate::capability::CapabilityAuthority::new()),
                };
                let persistence = persistence.clone();
                let beta_gate = Arc::new(persistence.beta_gate());
                match self.tor_controller.clone() {
                    Some(tor) => {
                        crate::ipc_handlers::register_vault_handlers_with_tor_persistence(
                            &mut handler,
                            plugin_host,
                            seed,
                            mnemonic,
                            initialized,
                            approval_queue,
                            auth_manager,
                            capabilities,
                            beta_gate,
                            persistence,
                            tor,
                        );
                    }
                    None => {
                        crate::ipc_handlers::register_vault_handlers_with_persistence(
                            &mut handler,
                            plugin_host,
                            seed,
                            mnemonic,
                            initialized,
                            approval_queue,
                            auth_manager,
                            capabilities,
                            beta_gate,
                            persistence,
                        );
                    }
                }
            } // handler write guard dropped here

            // Capture the token path for cleanup on shutdown
            self.token_path = Some(server.auth_token_path().to_path_buf());

            // Spawn the server and wait for it to actually bind the port.
            // The oneshot channel fires once bind() succeeds (or returns
            // the error). This prevents callers from racing a background
            // task that hasn't called TcpListener::bind() yet.
            let (handle, ready) = server.run();
            match ready.await {
                Ok(Ok(())) => {
                    if let Some(socket_path) = &self.ipc_socket {
                        tracing::info!("IPC unix listener bound at {}", socket_path.display());
                    }
                    self.ipc_handle = Some(handle);
                }
                Ok(Err(e)) => {
                    tracing::error!("IPC server failed to bind: {e}");
                    return Err(VaultError::Internal(format!("IPC server bind failed: {e}")));
                }
                Err(_) => {
                    tracing::error!("IPC server readiness channel closed without signal");
                    return Err(VaultError::Internal(
                        "IPC server readiness channel closed".into(),
                    ));
                }
            }
        }

        if let Some(port) = self.tor_socks_port {
            tracing::info!("Tor daemon starting with SOCKS on 127.0.0.1:{}", port);
            let mut daemon = TorDaemon::with_port(port);
            daemon
                .start()
                .await
                .map_err(|e| VaultError::Internal(format!("Tor daemon start failed: {e}")))?;
            self.tor_daemon = Some(daemon);
        }

        // Start monero-wallet-rpc subprocess if binary path is configured
        if self.xmr_binary_path.is_some() {
            // Determine cache directory (app data dir or ~/.gullbur/xmr-bin)
            let cache_dir = self.xmr_wallet_dir.clone().unwrap_or_else(|| {
                gullbur_homedir::home_dir()
                    .map(|h| {
                        h.join(".gullbur")
                            .join("xmr-bin")
                            .to_string_lossy()
                            .to_string()
                    })
                    .unwrap_or_else(|| "/tmp/foss-xmr-bin".into())
            });
            let cache_path = std::path::PathBuf::from(&cache_dir);
            tracing::info!("Ensuring monero-wallet-rpc binary in {:?}", cache_path);
            let ensured = xmr_downloader::ensure_binary(&cache_path)
                .await
                .map_err(|e| VaultError::Internal(format!("XMR binary download failed: {e}")))?;

            let network = "monero-stagenet";
            let wallet_dir = format!("{}/wallets", cache_dir);
            tracing::info!(
                "Starting monero-wallet-rpc from {:?} (network: {}, dir: {})",
                ensured.path,
                network,
                wallet_dir
            );
            let mut xmr_proc = MoneroWalletRpcProcess::new(
                ensured.path.to_string_lossy().to_string(),
                network,
                wallet_dir,
            );
            xmr_proc.start().await.map_err(|e| {
                VaultError::Internal(format!("monero-wallet-rpc start failed: {e}"))
            })?;
            tracing::info!(
                "monero-wallet-rpc ready at {}",
                xmr_proc.url().unwrap_or_default()
            );
            self.xmr_wallet_rpc = Some(xmr_proc);
        }

        // Return the IPC handle so the vault can manage abort
        self.ipc_handle
            .take()
            .ok_or_else(|| VaultError::Internal("No IPC server was configured".into()))
    }

    /// Gracefully shut down all sub-systems.
    pub async fn shutdown(&mut self) -> Result<(), VaultError> {
        tracing::info!("Lifecycle manager shutting down all sub-systems");

        // Abort the IPC server task
        if let Some(handle) = self.ipc_handle.take() {
            handle.abort();
            tracing::info!("IPC server task aborted");
        }

        // Clean up the auth token file
        if let Some(path) = self.token_path.take()
            && let Err(e) = std::fs::remove_file(&path)
        {
            tracing::warn!("Failed to remove IPC token file {:?}: {e}", path);
        }

        // Shut down the Tor daemon if running
        if let Some(mut daemon) = self.tor_daemon.take() {
            tracing::info!("Shutting down Tor daemon");
            if let Err(e) = daemon.shutdown().await {
                tracing::warn!("Tor daemon shutdown error: {e}");
            }
        }

        // Shut down monero-wallet-rpc if running
        if let Some(mut xmr) = self.xmr_wallet_rpc.take() {
            tracing::info!("Shutting down monero-wallet-rpc");
            if let Err(e) = xmr.shutdown().await {
                tracing::warn!("monero-wallet-rpc shutdown error: {e}");
            }
        }
        Ok(())
    }
}

impl Default for LifecycleManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio;

    #[tokio::test]
    async fn lifecycle_new_is_idle() {
        let lm = LifecycleManager::new();
        assert!(lm.ipc_port.is_none());
        assert!(lm.ipc_handle.is_none());
        assert!(lm.tor_daemon.is_none());
    }

    #[tokio::test]
    async fn lifecycle_with_ipc_port_sets_config() {
        let lm = LifecycleManager::new().with_ipc_port(19876);
        assert_eq!(lm.ipc_port, Some(19876));
    }

    #[tokio::test]
    async fn lifecycle_with_ipc_socket_sets_config() {
        let lm = LifecycleManager::new()
            .with_ipc_port(19876)
            .with_ipc_socket("/run/user/1000/gullbur-ipc/ipc.sock");
        assert_eq!(
            lm.ipc_socket.as_deref(),
            Some(std::path::Path::new("/run/user/1000/gullbur-ipc/ipc.sock"))
        );
    }

    #[tokio::test]
    async fn lifecycle_with_tor_port_sets_config() {
        let lm = LifecycleManager::new().with_tor_port(19050);
        assert_eq!(lm.tor_socks_port, Some(19050));
    }

    #[tokio::test]
    async fn lifecycle_start_fails_without_ipc_port() {
        let mut lm = LifecycleManager::new();
        let plugin_host = Arc::new(RwLock::new(crate::host::PluginHost::new()));
        let seed = Arc::new(RwLock::new(None));
        let initialized = Arc::new(AtomicBool::new(false));
        let approval_queue = Arc::new(RwLock::new(crate::approval::ApprovalQueue::new()));
        let auth_manager = Arc::new(auth_core::AuthManager::new());

        let mnemonic = Arc::new(RwLock::new(None));
        let result = lm
            .start(
                plugin_host,
                seed,
                mnemonic,
                initialized,
                approval_queue,
                auth_manager,
            )
            .await;
        assert!(result.is_err(), "start without IPC port should fail");
        assert!(
            result
                .expect_err("result must be Err")
                .to_string()
                .contains("No IPC server")
        );
    }

    #[tokio::test]
    async fn lifecycle_shutdown_idempotent() {
        let mut lm = LifecycleManager::new();
        // Shutdown on a never-started manager should not panic
        let result = lm.shutdown().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn lifecycle_with_no_encrypt_flag() {
        let lm = LifecycleManager::new().with_no_encrypt();
        assert!(lm.no_encrypt);
    }

    #[tokio::test]
    async fn lifecycle_double_shutdown_ok() {
        let mut lm = LifecycleManager::new();
        assert!(lm.shutdown().await.is_ok());
        assert!(lm.shutdown().await.is_ok());
    }

    #[tokio::test]
    async fn lifecycle_ipc_port_stored_after_config() {
        let lm = LifecycleManager::new().with_ipc_port(19877);
        assert_eq!(lm.ipc_port, Some(19877));
    }

    #[tokio::test]
    async fn lifecycle_start_configures_ipc_port_only() {
        let lm = LifecycleManager::new().with_ipc_port(19878);
        assert!(lm.ipc_port.is_some());
        assert!(lm.tor_socks_port.is_none());
    }
}
