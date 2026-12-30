//! Tor SOCKS5 proxy controller: persisted preference, proxy propagation to
//! plugins, best-effort `tor-daemon` supervision and honest status reporting.
//!
//! The preference lives at `<data_dir>/tor.json` as `{"enabled": false}`
//! (atomic, owner-only 0600 write; missing/malformed means disabled).
//!
//! When enabled, the controller applies the SOCKS5 proxy URL
//! (`socks5h://127.0.0.1:<port>`, built from [`tor_daemon::TorDaemon`]) to
//! every plugin through [`crate::host::PluginHost::set_tor_proxy`] and, if an
//! `arti` binary is available, starts a managed [`TorDaemon`] in the
//! background. [`TorStatus`] reports the preference (`enabled`), whether this
//! build routes plugin HTTP through the proxy (`wired`), the active proxy URL
//! (`proxy`) and whether the configured SOCKS port is actually accepting
//! connections (`daemon_running`, via a short loopback probe). Enabling without
//! a running daemon is reported honestly (`daemon_running: false`,
//! `last_error`) — it never claims protection that is not there.

use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock};

use crate::host::PluginHost;
use tor_daemon::daemon::{TorConfig, TorDaemon};

/// File name of the persisted Tor preference inside the data directory.
pub const TOR_STATE_FILE: &str = "tor.json";
/// Default Tor SOCKS5 port (matches [`tor_daemon::daemon::TorConfig::default`]).
pub const DEFAULT_TOR_SOCKS_PORT: u16 = 9050;
/// Loopback connect timeout used to probe whether the SOCKS port is live.
const PROXY_PROBE_TIMEOUT: Duration = Duration::from_millis(100);

/// Persisted Tor preference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorPreference {
    #[serde(default)]
    pub enabled: bool,
}

/// Honest Tor status returned by `vault.get_tor_status` / `vault.set_tor_enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TorStatus {
    /// User preference (persisted): Tor routing requested.
    pub enabled: bool,
    /// Build capability: true when this build propagates the proxy into the
    /// built-in plugins' HTTP clients.
    pub wired: bool,
    /// Active SOCKS5 proxy URL applied to plugins (`None` when disabled).
    pub proxy: Option<String>,
    /// Whether the configured SOCKS port is currently accepting connections
    /// (readiness probe; false when no daemon is listening).
    pub daemon_running: bool,
    /// Last daemon supervision error, if any (omitted when absent).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Path of the Tor preference file inside a data directory.
pub fn tor_state_path(dir: &Path) -> PathBuf {
    dir.join(TOR_STATE_FILE)
}

/// Load the persisted preference from `dir`. Missing/invalid means disabled.
pub fn load_tor_preference(dir: &Path) -> TorPreference {
    std::fs::read(tor_state_path(dir))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<TorPreference>(&bytes).ok())
        .unwrap_or_default()
}

/// Persist the preference to `dir` atomically (0600 temp + fsync + rename +
/// dir fsync), mirroring `beta-gate.json`.
pub fn save_tor_preference(dir: &Path, enabled: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let target = tor_state_path(dir);
    let tmp = dir.join(format!("{TOR_STATE_FILE}.tmp"));

    let body = serde_json::to_vec(&TorPreference { enabled }).map_err(std::io::Error::other)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(&body)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e
    })?;

    if let Ok(dir_handle) = std::fs::File::open(dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

/// True when an `arti` binary can be spawned (the tor-daemon binary).
fn arti_available() -> bool {
    std::process::Command::new("arti")
        .arg("--version")
        .output()
        .is_ok()
}

/// Coordinates Tor preference, plugin proxy propagation and daemon status.
pub struct TorController {
    /// Directory holding `tor.json`; `None` keeps state in memory only.
    state_dir: Option<PathBuf>,
    socks_port: AtomicU16,
    enabled: AtomicBool,
    proxy: RwLock<Option<String>>,
    last_error: RwLock<Option<String>>,
    /// Managed `arti` process started by this controller (if any).
    daemon: AsyncMutex<Option<TorDaemon>>,
    /// Guards against spawning two daemon starts concurrently.
    starting: AtomicBool,
}

impl TorController {
    /// Build a controller reading any persisted preference from `state_dir`.
    pub fn new(state_dir: Option<PathBuf>, socks_port: u16) -> Self {
        let preference = state_dir
            .as_deref()
            .map(load_tor_preference)
            .unwrap_or_default();
        let controller = Self {
            state_dir,
            socks_port: AtomicU16::new(socks_port),
            enabled: AtomicBool::new(preference.enabled),
            proxy: RwLock::new(None),
            last_error: RwLock::new(None),
            daemon: AsyncMutex::new(None),
            starting: AtomicBool::new(false),
        };
        if preference.enabled {
            let url = controller.proxy_url();
            *controller.proxy_write() = url;
        }
        controller
    }

    /// Controller pinned to an explicit data directory, default SOCKS port.
    pub fn for_data_dir(dir: impl Into<PathBuf>) -> Self {
        Self::new(Some(dir.into()), DEFAULT_TOR_SOCKS_PORT)
    }

    /// Production default: `<home>/.gullbur` (falls back to `.gullbur`).
    pub fn default_home() -> Self {
        let dir = gullbur_homedir::home_dir()
            .map(|home| home.join(".gullbur"))
            .unwrap_or_else(|| PathBuf::from(".gullbur"));
        Self::new(Some(dir), DEFAULT_TOR_SOCKS_PORT)
    }

    /// Derive the state directory from the vault's [`crate::SeedPersistence`].
    pub fn for_persistence(persistence: &crate::SeedPersistence) -> Self {
        let dir = persistence
            .store_path()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf));
        Self::new(dir, DEFAULT_TOR_SOCKS_PORT)
    }

    /// Configured SOCKS5 port.
    pub fn socks_port(&self) -> u16 {
        self.socks_port.load(Ordering::SeqCst)
    }

    /// Update the SOCKS5 port (e.g. from `--tor-port`). If Tor is currently
    /// enabled the active proxy URL is recomputed and returned in status.
    pub fn set_socks_port(&self, port: u16) {
        self.socks_port.store(port, Ordering::SeqCst);
        if self.enabled() {
            let url = self.proxy_url();
            *self.proxy_write() = url;
        }
    }

    /// Persisted/current preference.
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Whether this build routes built-in plugin HTTP through the proxy.
    pub fn wired(&self) -> bool {
        true
    }

    /// The configured SOCKS5 proxy URL (`socks5h://127.0.0.1:<port>`).
    pub fn proxy_url(&self) -> Option<String> {
        let daemon = TorDaemon::with_port(self.socks_port());
        wallet_plugin::normalize_socks5_proxy(&daemon.socks_proxy())
    }

    fn proxy(&self) -> Option<String> {
        match self.proxy.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn proxy_write(&self) -> std::sync::RwLockWriteGuard<'_, Option<String>> {
        match self.proxy.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn last_error(&self) -> Option<String> {
        match self.last_error.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn set_error(&self, error: Option<String>) {
        match self.last_error.write() {
            Ok(mut guard) => *guard = error,
            Err(poisoned) => *poisoned.into_inner() = error,
        }
    }

    /// True when the configured SOCKS port accepts a loopback connection.
    fn socks_port_open(&self) -> bool {
        let addr = format!("127.0.0.1:{}", self.socks_port());
        let Ok(addr) = addr.parse::<SocketAddr>() else {
            return false;
        };
        TcpStream::connect_timeout(&addr, PROXY_PROBE_TIMEOUT).is_ok()
    }

    /// Honest status snapshot. `daemon_running` is measured with a short
    /// loopback probe, not assumed from the preference.
    pub fn status(&self) -> TorStatus {
        let enabled = self.enabled();
        let proxy = if enabled {
            self.proxy().or_else(|| self.proxy_url())
        } else {
            None
        };
        TorStatus {
            enabled,
            wired: self.wired(),
            proxy,
            daemon_running: self.socks_port_open(),
            last_error: self.last_error(),
        }
    }

    /// Apply the controller's current state to `host` without touching
    /// persistence (used at startup so a persisted ON preference proxies
    /// plugins registered later).
    pub fn sync_host(&self, host: &PluginHost) {
        if self.enabled() {
            let url = self.proxy_url();
            *self.proxy_write() = url.clone();
            host.set_tor_proxy(url);
        } else {
            *self.proxy_write() = None;
            host.set_tor_proxy(None);
        }
    }

    /// Persist the preference, apply/clear the proxy on all plugins, and
    /// best-effort start/stop the managed daemon. Returns the honest status.
    pub async fn set_enabled(
        self: &Arc<Self>,
        plugin_host: &Arc<AsyncRwLock<PluginHost>>,
        enabled: bool,
    ) -> Result<TorStatus, String> {
        if let Some(dir) = &self.state_dir {
            save_tor_preference(dir, enabled)
                .map_err(|e| format!("failed to persist Tor preference: {e}"))?;
        }
        self.enabled.store(enabled, Ordering::SeqCst);
        if enabled {
            let proxy_url = self
                .proxy_url()
                .ok_or_else(|| "invalid Tor SOCKS5 proxy URL".to_string())?;
            *self.proxy_write() = Some(proxy_url.clone());
            {
                let host = plugin_host.read().await;
                host.set_tor_proxy(Some(proxy_url));
            }
            self.ensure_daemon();
            tracing::info!(
                "Tor proxy enabled for plugin HTTP ({}); daemon_running={}",
                self.proxy_url().unwrap_or_default(),
                self.socks_port_open()
            );
        } else {
            *self.proxy_write() = None;
            {
                let host = plugin_host.read().await;
                host.set_tor_proxy(None);
            }
            self.stop_owned_daemon().await;
            self.set_error(None);
            tracing::info!("Tor proxy disabled for plugin HTTP (direct connections)");
        }
        Ok(self.status())
    }

    /// Best-effort background start of the managed `arti` daemon when enabled
    /// and nothing is listening yet. Never blocks the caller. If `arti` is
    /// missing the proxy preference still stands, `daemon_running` stays false
    /// and `last_error` explains why.
    pub fn ensure_daemon(self: &Arc<Self>) {
        if !self.enabled() {
            return;
        }
        if self.socks_port_open() {
            self.set_error(None);
            return;
        }
        if self.starting.swap(true, Ordering::SeqCst) {
            return;
        }
        if !arti_available() {
            self.starting.store(false, Ordering::SeqCst);
            self.set_error(Some(
                "arti binary not found in PATH; SOCKS5 proxy configured but no Tor daemon is running"
                    .into(),
            ));
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            self.starting.store(false, Ordering::SeqCst);
            self.set_error(Some(
                "no async runtime available to start the Tor daemon".into(),
            ));
            return;
        };
        let controller = Arc::clone(self);
        runtime.spawn(async move {
            let port = controller.socks_port();
            let mut daemon = TorDaemon::new(TorConfig {
                socks_port: port,
                readiness_timeout_secs: 20,
                connect_timeout_secs: 10,
                max_retries: 1,
                ..Default::default()
            });
            match daemon.start().await {
                Ok(()) => {
                    if controller.enabled() {
                        let mut slot = controller.daemon.lock().await;
                        *slot = Some(daemon);
                        controller.set_error(None);
                        tracing::info!(
                            "Tor daemon ready — SOCKS5 proxy available on 127.0.0.1:{port}"
                        );
                    } else {
                        // Disabled while starting: clean up the process.
                        let _ = daemon.shutdown().await;
                    }
                }
                Err(error) => {
                    controller.set_error(Some(format!("Tor daemon start failed: {error}")));
                    tracing::warn!("Tor daemon start failed: {error}");
                }
            }
            controller.starting.store(false, Ordering::SeqCst);
        });
    }

    async fn stop_owned_daemon(&self) {
        if let Ok(mut slot) = self.daemon.try_lock()
            && let Some(mut daemon) = slot.take()
        {
            if let Err(error) = daemon.shutdown().await {
                tracing::warn!("Tor daemon shutdown error: {error}");
            }
        }
    }

    /// Stop any daemon owned by this controller (vault shutdown).
    pub async fn shutdown(&self) {
        self.stop_owned_daemon().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gullbur-tor-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn default_status_is_disabled_wired_with_no_proxy() {
        let dir = temp_dir("default");
        let controller = TorController::new(Some(dir.clone()), 19999);
        let status = controller.status();
        assert!(!status.enabled);
        assert!(status.wired, "this build routes plugin HTTP via SOCKS5");
        assert!(status.proxy.is_none());
        assert!(!status.daemon_running);
        assert!(status.last_error.is_none());
        let json = serde_json::to_value(&status).expect("serialize status");
        assert_eq!(json["enabled"], false);
        assert_eq!(json["wired"], true);
        assert!(json["proxy"].is_null());
        assert_eq!(json["daemon_running"], false);
        assert!(json.get("last_error").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn enable_applies_proxy_persists_and_disable_clears_it() {
        let dir = temp_dir("toggle");
        let controller = Arc::new(TorController::new(Some(dir.clone()), 19999));
        let host = Arc::new(AsyncRwLock::new(PluginHost::new_ephemeral()));
        host.write()
            .await
            .register(Arc::new(plugin_btc::BtcPlugin::new(None)));
        {
            let host_guard = host.read().await;
            controller.sync_host(&host_guard);
        }

        let status = controller
            .set_enabled(&host, true)
            .await
            .expect("enable succeeds");
        assert!(status.enabled);
        assert!(status.wired);
        assert_eq!(status.proxy.as_deref(), Some("socks5h://127.0.0.1:19999"));
        assert_eq!(
            host.read().await.tor_proxy().as_deref(),
            Some("socks5h://127.0.0.1:19999")
        );
        {
            let host = host.read().await;
            let btc = host.get("btc").expect("btc registered");
            assert_eq!(
                btc.socks5_proxy().as_deref(),
                Some("socks5h://127.0.0.1:19999"),
                "plugin client config must receive the proxy"
            );
        }
        let persisted = std::fs::read_to_string(tor_state_path(&dir)).expect("tor.json");
        assert_eq!(persisted.trim(), r#"{"enabled":true}"#);

        let status = controller
            .set_enabled(&host, false)
            .await
            .expect("disable succeeds");
        assert!(!status.enabled);
        assert!(status.proxy.is_none());
        assert!(host.read().await.tor_proxy().is_none());
        assert!(
            host.read()
                .await
                .get("btc")
                .expect("btc registered")
                .socks5_proxy()
                .is_none()
        );
        let persisted = std::fs::read_to_string(tor_state_path(&dir)).expect("tor.json");
        assert_eq!(persisted.trim(), r#"{"enabled":false}"#);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn enabled_preference_reloads_from_disk_and_syncs_host() {
        let dir = temp_dir("reload");
        {
            let controller = Arc::new(TorController::new(Some(dir.clone()), 19998));
            let host = Arc::new(AsyncRwLock::new(PluginHost::new_ephemeral()));
            controller.set_enabled(&host, true).await.expect("enable");
        }

        let reloaded = TorController::new(Some(dir.clone()), 19998);
        let status = reloaded.status();
        assert!(status.enabled);
        assert_eq!(status.proxy.as_deref(), Some("socks5h://127.0.0.1:19998"));

        let host = PluginHost::new_ephemeral();
        reloaded.sync_host(&host);
        assert_eq!(
            host.tor_proxy().as_deref(),
            Some("socks5h://127.0.0.1:19998")
        );

        let mut fresh = PluginHost::new_ephemeral();
        fresh.register(Arc::new(plugin_btc::BtcPlugin::new(None)));
        reloaded.sync_host(&fresh);
        // sync_host applied to already-registered plugins.
        assert_eq!(
            fresh.get("btc").expect("btc").socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:19998")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn enabling_without_arti_reports_honest_daemon_state() {
        if arti_available() {
            // Environment has arti: the daemon may actually boot; skip the
            // "missing binary" assertion and just check the status shape.
            return;
        }
        let dir = temp_dir("no-arti");
        let controller = Arc::new(TorController::new(Some(dir.clone()), 19997));
        let host = Arc::new(AsyncRwLock::new(PluginHost::new_ephemeral()));
        let status = controller.set_enabled(&host, true).await.expect("enable");
        assert!(status.enabled);
        assert!(status.wired);
        assert_eq!(status.proxy.as_deref(), Some("socks5h://127.0.0.1:19997"));
        assert!(!status.daemon_running, "no daemon is listening");
        assert!(
            status
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("arti")),
            "missing arti must be reported: {:?}",
            status.last_error
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
