use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::{Duration, sleep, timeout};
use tracing::{info, warn};

use crate::error::TorError;

/// Configuration for the Tor daemon.
#[derive(Debug, Clone)]
pub struct TorConfig {
    pub socks_port: u16,
    pub control_port: u16,
    pub readiness_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub max_retries: u32,
    /// Binary to spawn (default `arti`). Used by tests to inject a fake
    /// process; production leaves this `None`.
    pub arti_binary: Option<String>,
    /// Seconds to wait for graceful exit (SIGTERM) before sending SIGKILL.
    pub shutdown_grace_secs: u64,
}

impl Default for TorConfig {
    fn default() -> Self {
        Self {
            socks_port: 9050,
            control_port: 9051,
            readiness_timeout_secs: 30,
            connect_timeout_secs: 30,
            max_retries: 5,
            arti_binary: None,
            shutdown_grace_secs: 5,
        }
    }
}

/// Manages an out-of-process arti Tor daemon.
///
/// Spawns `arti` as a child process and provides lifecycle management
/// (start, health check, shutdown), retry with exponential backoff,
/// SOCKS port readiness polling, and circuit isolation.
pub struct TorDaemon {
    config: TorConfig,
    child: Option<Child>,
    /// Current retry count for backoff tracking
    retry_count: u32,
    /// Total circuit counter for naming
    circuit_counter: u32,
}

impl TorDaemon {
    /// Create a new Tor daemon from a TorConfig.
    pub fn new(config: TorConfig) -> Self {
        Self {
            config,
            child: None,
            retry_count: 0,
            circuit_counter: 0,
        }
    }

    /// Convenience: create with just a SOCKS port (backward-compat).
    pub fn with_port(socks_port: u16) -> Self {
        Self::new(TorConfig {
            socks_port,
            ..Default::default()
        })
    }

    /// Returns the SOCKS proxy address. Uses `socks5h://` so target hostnames
    /// are resolved by the Tor proxy (remote DNS) instead of leaking to the
    /// local resolver.
    pub fn socks_proxy(&self) -> String {
        format!("socks5h://127.0.0.1:{}", self.config.socks_port)
    }

    /// Returns the raw SOCKS address (host:port).
    pub fn socks_addr(&self) -> String {
        format!("127.0.0.1:{}", self.config.socks_port)
    }

    /// Returns the underlying config.
    pub fn config(&self) -> &TorConfig {
        &self.config
    }

    fn program(&self) -> &str {
        self.config.arti_binary.as_deref().unwrap_or("arti")
    }

    /// Whether the configured binary is arti (which does not implement the
    /// `SIGNAL NEWNYM` control-port command) versus C tor.
    fn uses_arti(&self) -> bool {
        is_arti_program(self.program())
    }

    // ── Lifecycle ──────────────────────────────────────────────────────────

    /// Start the arti daemon with retry and backoff.
    ///
    /// Spawns `arti proxy --socks-port {port}` and polls the SOCKS port
    /// for readiness. Retries with exponential backoff on failure. A failed
    /// attempt never leaves a live or zombie child behind.
    pub async fn start(&mut self) -> Result<(), TorError> {
        if self.child.is_some() {
            // A child that already exited is reaped and cleared so a previous
            // crash can never wedge the manager in `AlreadyRunning`.
            if self.is_running() {
                return Err(TorError::AlreadyRunning);
            }
            self.child = None;
        }

        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match self.try_start_once().await {
                Ok(()) => {
                    self.retry_count = 0;
                    return Ok(());
                }
                Err(e) => {
                    if attempt >= self.config.max_retries {
                        self.retry_count = 0;
                        return Err(TorError::MaxRetriesExceeded(self.config.max_retries));
                    }
                    let backoff = Duration::from_secs((1u64 << attempt.saturating_sub(1)).min(32));
                    warn!(
                        "Tor daemon start failed (attempt {attempt}/{}): {e}. Retrying in {backoff:?}",
                        self.config.max_retries
                    );
                    sleep(backoff).await;
                    self.retry_count = attempt;
                }
            }
        }
    }

    /// Single start attempt: spawn arti and wait for SOCKS readiness.
    async fn try_start_once(&mut self) -> Result<(), TorError> {
        let socks_arg = format!("-p={}", self.config.socks_port);

        let child = Command::new(self.program())
            .arg("proxy")
            .arg(&socks_arg)
            .arg("-o")
            .arg("application.allow_running_as_root=true")
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    TorError::DaemonNotFound(format!("{} binary not found in PATH", self.program()))
                } else {
                    TorError::SpawnFailed(e.to_string())
                }
            })?;

        let pid = child.id().unwrap_or(0);
        self.child = Some(child);
        info!(
            "Tor daemon spawned (pid={pid}), waiting for SOCKS readiness on port {}...",
            self.config.socks_port
        );

        // Poll SOCKS port for readiness; on any failure reap the child so the
        // supervisor does not keep a zombie or report AlreadyRunning forever.
        if let Err(error) = self.wait_for_readiness().await {
            self.cleanup_child().await;
            return Err(error);
        }

        info!(
            "Tor daemon ready — SOCKS proxy available on 127.0.0.1:{}",
            self.config.socks_port
        );
        Ok(())
    }

    /// Kill and reap any child process, clearing the child slot.
    async fn cleanup_child(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Err(e) = child.kill().await {
                warn!("Failed to kill Tor daemon child during cleanup: {e}");
                let _ = child.wait().await;
            }
        }
    }

    /// Poll the SOCKS port every 500ms until it accepts connections or timeout.
    /// Fails fast if the child process exits.
    async fn wait_for_readiness(&mut self) -> Result<(), TorError> {
        let addr = format!("127.0.0.1:{}", self.config.socks_port);
        let deadline = Duration::from_secs(self.config.readiness_timeout_secs);
        let start = tokio::time::Instant::now();

        loop {
            if start.elapsed() >= deadline {
                return Err(TorError::ReadinessTimeout(
                    self.config.readiness_timeout_secs,
                ));
            }

            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        return Err(TorError::DaemonCrashed(format!(
                            "Tor daemon exited before becoming ready: {status}"
                        )));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Err(TorError::DaemonCrashed(format!(
                            "failed to check Tor daemon status: {e}"
                        )));
                    }
                }
            }

            match timeout(Duration::from_millis(500), TcpStream::connect(&addr)).await {
                Ok(Ok(_)) => return Ok(()), // port is open
                Ok(Err(_)) => {}            // connection refused, retry
                Err(_) => {}                // timeout, retry
            }

            sleep(Duration::from_millis(500)).await;
        }
    }

    /// Check whether the arti process is still running.
    pub fn is_running(&mut self) -> bool {
        match &mut self.child {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => {
                    warn!("Tor daemon exited with status: {status}");
                    false
                }
                Ok(None) => true,
                Err(e) => {
                    warn!("Failed to check Tor daemon status: {e}");
                    false
                }
            },
            None => false,
        }
    }

    /// Restart the daemon if it has crashed, with backoff.
    pub async fn restart_if_crashed(&mut self) -> Result<(), TorError> {
        if self.is_running() {
            return Ok(());
        }

        warn!(
            "Tor daemon crashed — restarting (attempt {})...",
            self.retry_count + 1
        );
        self.cleanup_child().await;
        Box::pin(self.start()).await
    }

    // ── Circuit Isolation ──────────────────────────────────────────────────

    /// Request a fresh circuit.
    ///
    /// For C `tor` this uses the control-port `AUTHENTICATE` + `SIGNAL NEWNYM`
    /// protocol. `arti` does not implement `SIGNAL NEWNYM`; instead of sending
    /// an invalid command, the managed `arti` daemon is restarted (forcing
    /// fresh circuits) and any restart failure is reported honestly as
    /// [`TorError::CircuitIsolationFailed`].
    pub async fn new_circuit(&mut self) -> Result<String, TorError> {
        if self.uses_arti() {
            if self.child.is_none() {
                return Err(TorError::CircuitIsolationFailed(
                    "arti does not support SIGNAL NEWNYM and the daemon is not running to restart"
                        .into(),
                ));
            }
            if let Err(error) = self.shutdown().await {
                return Err(TorError::CircuitIsolationFailed(format!(
                    "arti does not support SIGNAL NEWNYM; restart failed: {error}"
                )));
            }
            if let Err(error) = self.start().await {
                return Err(TorError::CircuitIsolationFailed(format!(
                    "arti does not support SIGNAL NEWNYM; restart failed: {error}"
                )));
            }
            self.circuit_counter += 1;
            let id = format!("tor-circuit-{}", self.circuit_counter);
            info!("New circuit established via arti restart: {id}");
            return Ok(id);
        }

        let addr = format!("127.0.0.1:{}", self.config.control_port);

        let mut stream = timeout(
            Duration::from_secs(self.config.connect_timeout_secs),
            TcpStream::connect(&addr),
        )
        .await
        .map_err(|_| TorError::CircuitIsolationFailed("control port connection timed out".into()))?
        .map_err(|e| TorError::CircuitIsolationFailed(format!("control port unreachable: {e}")))?;

        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (reader, mut writer) = stream.split();
        let mut buf = BufReader::new(reader);

        // Read the banner line
        let mut line = String::new();
        buf.read_line(&mut line).await.map_err(|e| {
            TorError::CircuitIsolationFailed(format!("failed to read control banner: {e}"))
        })?;

        // Authenticate
        writer.write_all(b"AUTHENTICATE\r\n").await.map_err(|e| {
            TorError::CircuitIsolationFailed(format!("failed to send AUTHENTICATE: {e}"))
        })?;
        let mut resp = String::new();
        buf.read_line(&mut resp).await.map_err(|e| {
            TorError::CircuitIsolationFailed(format!("AUTHENTICATE read failed: {e}"))
        })?;
        if !resp.starts_with("250") {
            return Err(TorError::CircuitIsolationFailed(format!(
                "AUTHENTICATE rejected: {}",
                resp.trim()
            )));
        }

        // Signal NEWNYM
        writer
            .write_all(b"SIGNAL NEWNYM\r\n")
            .await
            .map_err(|e| TorError::CircuitIsolationFailed(format!("failed to send NEWNYM: {e}")))?;
        resp.clear();
        buf.read_line(&mut resp)
            .await
            .map_err(|e| TorError::CircuitIsolationFailed(format!("NEWNYM read failed: {e}")))?;
        if !resp.starts_with("250") {
            return Err(TorError::CircuitIsolationFailed(format!(
                "NEWNYM rejected: {}",
                resp.trim()
            )));
        }

        // QUIT
        let _ = writer.write_all(b"QUIT\r\n").await;

        self.circuit_counter += 1;
        let id = format!("tor-circuit-{}", self.circuit_counter);
        info!("New circuit established: {id}");
        Ok(id)
    }

    // ── Shutdown ───────────────────────────────────────────────────────────

    /// Shut down the arti daemon gracefully (SIGTERM), then force-kill after
    /// the configured grace period.
    pub async fn shutdown(&mut self) -> Result<(), TorError> {
        let Some(mut child) = self.child.take() else {
            return Err(TorError::DaemonCrashed("no child process".into()));
        };

        // Send SIGTERM (not SIGKILL) so arti can flush state and exit cleanly.
        if !send_sigterm(&mut child) {
            warn!("Failed to send SIGTERM to arti; falling back to kill");
            let _ = child.start_kill();
        }

        // Wait up to the grace period for graceful shutdown.
        let deadline = Duration::from_secs(self.config.shutdown_grace_secs);
        match timeout(deadline, child.wait()).await {
            Ok(Ok(status)) => {
                info!("Tor daemon exited gracefully: {status}");
            }
            Ok(Err(e)) => {
                warn!("Error waiting for Tor daemon: {e}");
                let _ = child.kill().await;
            }
            Err(_) => {
                warn!("Tor daemon did not shut down in time; sending SIGKILL");
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }

        self.child = None;
        self.retry_count = 0;
        Ok(())
    }
}

/// Whether `program` names `arti` (as opposed to C `tor`).
fn is_arti_program(program: &str) -> bool {
    let name = std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(program);
    name.to_ascii_lowercase().contains("arti")
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn send_sigterm(child: &mut Child) -> bool {
    const SIGTERM: i32 = 15;
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let Some(pid) = child.id() else {
        return false;
    };
    // SAFETY: `kill(2)` with a pid we spawned and SIGTERM; no memory safety
    // implications. Returns 0 on success.
    unsafe { kill(pid as i32, SIGTERM) == 0 }
}

#[cfg(not(unix))]
fn send_sigterm(child: &mut Child) -> bool {
    child.start_kill().is_ok()
}

impl Drop for TorDaemon {
    fn drop(&mut self) {
        if self.child.is_some()
            && let Some(mut child) = self.child.take()
        {
            let _ = child.start_kill();
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        let cfg = TorConfig::default();
        assert_eq!(cfg.socks_port, 9050);
        assert_eq!(cfg.control_port, 9051);
        assert_eq!(cfg.readiness_timeout_secs, 30);
        assert_eq!(cfg.connect_timeout_secs, 30);
        assert_eq!(cfg.max_retries, 5);
        assert_eq!(cfg.arti_binary, None);
        assert_eq!(cfg.shutdown_grace_secs, 5);
    }

    #[test]
    fn test_daemon_new_has_correct_port() {
        let daemon = TorDaemon::with_port(9050);
        assert_eq!(daemon.config().socks_port, 9050);
    }

    #[test]
    fn test_daemon_socks_proxy_returns_correct_addr() {
        let daemon = TorDaemon::with_port(9150);
        assert_eq!(daemon.socks_proxy(), "socks5h://127.0.0.1:9150");
        assert_eq!(daemon.socks_addr(), "127.0.0.1:9150");
    }

    #[test]
    fn test_arti_program_detection() {
        assert!(is_arti_program("arti"));
        assert!(is_arti_program("/usr/bin/arti"));
        assert!(is_arti_program("/opt/arti-1.4/arti"));
        assert!(!is_arti_program("tor"));
        assert!(!is_arti_program("/usr/sbin/tor"));
    }

    #[test]
    fn test_daemon_not_running_initially() {
        let mut daemon = TorDaemon::with_port(9050);
        assert!(!daemon.is_running());
    }

    #[tokio::test]
    async fn test_daemon_start_fails_when_arti_missing() {
        // Skip when arti is installed on this system — this test expects the arti
        // binary to be absent from PATH (CI-only scenario).
        if std::process::Command::new("arti")
            .arg("--version")
            .output()
            .is_ok()
        {
            eprintln!("SKIP: arti is installed on this system — skipping CI-only test");
            return;
        }

        let mut daemon = TorDaemon::with_port(9999);
        let result = daemon.start().await;
        assert!(result.is_err());
        match result {
            Err(TorError::DaemonNotFound(_)) | Err(TorError::MaxRetriesExceeded(_)) => {}
            other => panic!("Expected DaemonNotFound/MaxRetriesExceeded, got: {other:?}"),
        }
    }

    #[test]
    fn test_readiness_timeout_error() {
        // With 0-second timeout, any poll should time out immediately
        let mut daemon = TorDaemon::new(TorConfig {
            socks_port: 19999,
            readiness_timeout_secs: 0,
            max_retries: 1,
            ..Default::default()
        });
        let rt = tokio::runtime::Runtime::new().expect("test invariant");
        let result = rt.block_on(daemon.start());
        assert!(result.is_err());
        match result {
            Err(TorError::ReadinessTimeout(0))
            | Err(TorError::DaemonNotFound(_))
            | Err(TorError::MaxRetriesExceeded(_)) => {}
            other => panic!("Expected timeout/notfound/max-retries, got: {other:?}"),
        }
    }

    #[test]
    fn test_with_port_uses_custom_socks_port() {
        let daemon = TorDaemon::with_port(9150);
        assert_eq!(daemon.config().socks_port, 9150);
        assert_eq!(daemon.config().control_port, 9051); // unchanged default
    }

    #[cfg(unix)]
    fn write_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let mut file = std::fs::File::create(&path).expect("create script");
        file.write_all(body.as_bytes()).expect("write script");
        file.sync_all().expect("sync script");
        drop(file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("chmod script");
        path
    }

    #[cfg(unix)]
    async fn spawn_script(script: &std::path::Path) -> Child {
        // On some filesystems exec immediately after write can transiently
        // fail with ETXTBSY; retry briefly.
        for attempt in 0..10 {
            match Command::new(script).arg("proxy").kill_on_drop(true).spawn() {
                Ok(child) => return child,
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 9 =>
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("spawn script: {error}"),
            }
        }
        unreachable!("spawn retry loop returns or panics")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_start_reaps_child_and_does_not_wedge_already_running() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gullbur-tor-test-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let script = write_script(&dir, "fake-arti", "#!/bin/sh\nexit 1\n");

        let mut daemon = TorDaemon::new(TorConfig {
            socks_port: 19991,
            readiness_timeout_secs: 5,
            max_retries: 1,
            arti_binary: Some(script.to_string_lossy().to_string()),
            ..Default::default()
        });
        let first = daemon.start().await;
        assert!(first.is_err(), "fake arti exits before readiness");
        assert!(
            daemon.child.is_none(),
            "failed start must reap and clear the child (no zombie / no wedged state)"
        );
        let second = daemon.start().await;
        assert!(
            !matches!(second, Err(TorError::AlreadyRunning)),
            "a failed start must not leave the daemon permanently AlreadyRunning: {second:?}"
        );
        assert!(daemon.child.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_sends_sigterm_so_child_can_trap_and_exit() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gullbur-tor-term-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let marker = dir.join("terminated");
        let script_body = format!(
            "#!/bin/sh\ntrap 'echo term > {}; exit 0' TERM\nwhile true; do sleep 0.05; done\n",
            marker.display()
        );
        let script = write_script(&dir, "trapping-arti", &script_body);

        let child = spawn_script(&script).await;
        let mut daemon = TorDaemon::new(TorConfig {
            socks_port: 19992,
            shutdown_grace_secs: 5,
            arti_binary: Some(script.to_string_lossy().to_string()),
            ..Default::default()
        });
        daemon.child = Some(child);
        tokio::time::sleep(Duration::from_millis(150)).await;
        daemon.shutdown().await.expect("graceful shutdown");
        let contents = std::fs::read_to_string(&marker).unwrap_or_default();
        assert_eq!(
            contents.trim(),
            "term",
            "shutdown must deliver SIGTERM (SIGKILL would skip the trap)"
        );
        assert!(daemon.child.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_kills_child_that_ignores_sigterm_after_grace() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gullbur-tor-kill-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let script_body = "#!/bin/sh\ntrap '' TERM\nwhile true; do sleep 0.05; done\n";
        let script = write_script(&dir, "ignoring-arti", script_body);

        let child = spawn_script(&script).await;
        let mut daemon = TorDaemon::new(TorConfig {
            socks_port: 19993,
            shutdown_grace_secs: 1,
            arti_binary: Some(script.to_string_lossy().to_string()),
            ..Default::default()
        });
        daemon.child = Some(child);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let started = tokio::time::Instant::now();
        daemon.shutdown().await.expect("forced shutdown");
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "must wait out the grace period before SIGKILL"
        );
        assert!(daemon.child.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn new_circuit_on_arti_without_daemon_reports_unsupported_honestly() {
        let mut daemon = TorDaemon::with_port(19994);
        let err = daemon
            .new_circuit()
            .await
            .expect_err("arti NEWNYM is unsupported and no daemon is running");
        match err {
            TorError::CircuitIsolationFailed(message) => {
                assert!(
                    message.contains("NEWNYM") && message.contains("arti"),
                    "honest message expected, got: {message}"
                );
            }
            other => panic!("expected CircuitIsolationFailed, got {other:?}"),
        }
    }
}
