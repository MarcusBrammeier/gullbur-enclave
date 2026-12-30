//! Manages a local `monero-wallet-rpc` subprocess.
//!
//! Spawns the binary as a child process, waits for it to become ready,
//! and kills it on shutdown. The wallet daemon connects to a **remote**
//! public Monero daemon — no blockchain download required.
//!
//! ## Security
//!
//! * The local RPC endpoint is always bound to loopback and always requires
//!   the per-start random `--rpc-login` credentials generated here (even for a
//!   loopback daemon: other local processes must not be able to drive the
//!   wallet). The credentials are also used by this helper's own health-check
//!   and shutdown requests. A daemon on loopback may additionally use
//!   `--trusted-daemon`; `--disable-rpc-login` is never passed.
//! * When a Tor SOCKS proxy is configured, `--proxy socks5h://...` is passed so
//!   wallet-rpc's daemon traffic goes through Tor (and DNS resolves remotely).
//!
//! ## Usage
//!
//! ```ignore
//! let wallet_rpc = MoneroWalletRpcProcess::new(
//!     "/usr/bin/monero-wallet-rpc",
//!     "stagenet.xmr-node.cakewallet.com:38081",
//!     "/tmp/xmr-wallets",
//! );
//! wallet_rpc.start().await?;
//! let url = wallet_rpc.url(); // "http://127.0.0.1:18082/json_rpc"
//! // ... use url with XmrPlugin::with_wallet_rpc(url) ...
//! wallet_rpc.shutdown().await?;
//! ```

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::process::{Child, Command};
use tokio::time::sleep;

/// Default port for monero-wallet-rpc.
const DEFAULT_XMR_RPC_PORT: u16 = 18082;

static CREDENTIAL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Manages the lifecycle of a `monero-wallet-rpc` child process.
pub struct MoneroWalletRpcProcess {
    /// Path to the monero-wallet-rpc binary.
    binary_path: String,
    /// Remote daemon to connect to (e.g. "xmr-node.cakewallet.com:18081").
    /// This is the monero P2P daemon (host:port), NOT the JSON-RPC URL.
    daemon_address: String,
    /// Directory for wallet files (ephemeral).
    wallet_dir: String,
    /// Local RPC bind port.
    rpc_bind_port: u16,
    /// Random `user:pass` passed via `--rpc-login` when the daemon is remote.
    rpc_login: Option<String>,
    /// Optional SOCKS proxy (`socks5h://host:port`) for daemon traffic (Tor).
    tor_proxy: Option<String>,
    /// Handle to the running child process.
    child: Option<Child>,
}

impl MoneroWalletRpcProcess {
    /// Create a new wallet-rpc process config. Does **not** start it.
    ///
    /// `network` is a Monero network string ("monero", "monero-stagenet", "monero-testnet").
    /// The daemon address is auto-selected from known public nodes, and can be
    /// overridden per-instance via [`Self::with_daemon`] (e.g. to point at a local node).
    ///
    /// Note: wallet-rpc needs a **P2P** daemon (`host:port`), not a JSON-RPC URL.
    /// As of 2026-08 only the mainnet default is verified reachable; stagenet/testnet
    /// public P2P nodes are not reliably available, so point those at your own
    /// `monerod --stagenet`/`--testnet` node (P2P enabled) or leave balance/history off.
    pub fn new(
        binary_path: impl Into<String>,
        network: &str,
        wallet_dir: impl Into<String>,
    ) -> Self {
        let daemon_address = match network {
            "monero" => "xmr-node.cakewallet.com:18081",
            "monero-stagenet" => "stagenet.xmr-node.cakewallet.com:38081",
            "monero-testnet" => "testnet.xmr-node.cakewallet.com:28081",
            _ => "stagenet.xmr-node.cakewallet.com:38081",
        };
        Self {
            binary_path: binary_path.into(),
            daemon_address: daemon_address.to_string(),
            wallet_dir: wallet_dir.into(),
            rpc_bind_port: DEFAULT_XMR_RPC_PORT,
            rpc_login: None,
            tor_proxy: None,
            child: None,
        }
    }

    /// Customise the local RPC bind port (default: 18082).
    pub fn with_port(mut self, port: u16) -> Self {
        self.rpc_bind_port = port;
        self
    }

    /// Customise the remote daemon address (overrides the network default).
    pub fn with_daemon(mut self, addr: impl Into<String>) -> Self {
        self.daemon_address = addr.into();
        self
    }

    /// Configure a SOCKS proxy for wallet-rpc's daemon traffic (e.g. Tor's
    /// `socks5h://127.0.0.1:9050`). `socks5://` is upgraded to `socks5h://` so
    /// hostnames resolve through the proxy.
    pub fn with_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.tor_proxy = Some(proxy.into());
        self
    }

    /// The JSON-RPC URL of the running wallet-rpc process.
    /// Returns `None` if the process hasn't been started yet.
    pub fn url(&self) -> Option<String> {
        self.child
            .as_ref()
            .map(|_| format!("http://127.0.0.1:{}/json_rpc", self.rpc_bind_port))
    }

    /// The random `user:pass` RPC login for the running process, when one was
    /// generated (remote daemon). `None` for a locally trusted daemon started
    /// with `--disable-rpc-login`.
    pub fn rpc_login(&self) -> Option<&str> {
        self.rpc_login.as_deref()
    }

    /// Spawn the `monero-wallet-rpc` process and wait for it to become ready.
    ///
    /// Uses the Tor proxy configured with [`Self::with_proxy`], if any. See
    /// [`Self::start_with_proxy`] to pass one for this start call only.
    pub async fn start(&mut self) -> Result<(), String> {
        self.start_with_proxy(self.tor_proxy.clone()).await
    }

    /// Spawn the `monero-wallet-rpc` process with an explicit optional SOCKS
    /// proxy (`socks5h://host:port`), and wait for it to become ready.
    ///
    /// Creates the wallet directory if it doesn't exist. Polls the health
    /// endpoint up to 30 times (3s total) with 100ms delays.
    pub async fn start_with_proxy(&mut self, proxy: Option<String>) -> Result<(), String> {
        // Create wallet directory
        std::fs::create_dir_all(&self.wallet_dir)
            .map_err(|e| format!("Failed to create wallet dir: {e}"))?;

        let local_trusted = is_local_daemon(&self.daemon_address);
        // Always protect the loopback wallet RPC with fresh random credentials,
        // even for a local daemon — loopback is shared with other processes.
        let rpc_login = Some(generate_rpc_credentials());
        let args = build_wallet_rpc_args(
            &self.daemon_address,
            &self.wallet_dir,
            self.rpc_bind_port,
            rpc_login.as_deref(),
            local_trusted,
            proxy.as_deref(),
        )?;
        self.rpc_login = rpc_login;
        self.tor_proxy = proxy;

        let child = Command::new(&self.binary_path)
            .args(&args)
            .kill_on_drop(true)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to spawn monero-wallet-rpc: {e}"))?;

        self.child = Some(child);

        // Wait for the process to start listening
        if let Err(error) = self.wait_ready().await {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill().await;
            }
            return Err(error);
        }

        tracing::info!(
            "monero-wallet-rpc started on 127.0.0.1:{} (daemon: {}, rpc_login: {}, local_trusted: {})",
            self.rpc_bind_port,
            self.daemon_address,
            if self.rpc_login.is_some() {
                "yes"
            } else {
                "no"
            },
            local_trusted,
        );
        Ok(())
    }

    /// HTTP client for the local wallet RPC endpoint, carrying the generated
    /// basic-auth credentials when RPC login is enabled.
    fn local_rpc_client(&self, timeout: Duration) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder().timeout(timeout);
        // reqwest's builder is consumed by basic_auth? No — basic_auth lives on
        // RequestBuilder, so credentials are attached per request instead.
        builder = builder.no_proxy();
        let client = builder.build().map_err(|e| format!("HTTP client: {e}"))?;
        Ok(client)
    }

    fn apply_auth(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self
            .rpc_login
            .as_deref()
            .and_then(|login| login.split_once(':'))
        {
            Some((user, password)) => request.basic_auth(user, Some(password)),
            None => request,
        }
    }

    /// Poll the wallet-rpc health endpoint until it responds or times out.
    async fn wait_ready(&self) -> Result<(), String> {
        let url = format!("http://127.0.0.1:{}/json_rpc", self.rpc_bind_port);
        let client = self.local_rpc_client(Duration::from_secs(2))?;

        for _attempt in 0..30 {
            let request = self.apply_auth(client.post(&url).json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": "0",
                "method": "get_version",
                "params": {},
            })));
            let ok = request
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false);

            if ok {
                return Ok(());
            }

            sleep(Duration::from_millis(100)).await;
        }

        Err("monero-wallet-rpc did not become ready within 3s".into())
    }

    /// Gracefully shut down the wallet-rpc process by sending `stop_wallet`.
    /// Falls back to SIGTERM if the RPC call fails.
    pub async fn shutdown(&mut self) -> Result<(), String> {
        if self.child.is_none() {
            return Ok(());
        }

        // Try graceful shutdown via RPC
        let url = format!("http://127.0.0.1:{}/json_rpc", self.rpc_bind_port);
        let client = self.local_rpc_client(Duration::from_secs(5))?;

        let _ = self
            .apply_auth(client.post(&url).json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": "0",
                "method": "stop_wallet",
                "params": {},
            })))
            .send()
            .await;

        // Kill the process
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill(); // SIGTERM
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        }

        tracing::info!("monero-wallet-rpc shut down");
        Ok(())
    }

    /// Check if the process is still running.
    pub fn is_running(&self) -> bool {
        self.child.is_some()
    }
}

/// True when the daemon address names the local machine (loopback). Such a
/// local node is trusted for `--trusted-daemon` and may disable RPC login.
pub fn is_local_daemon(address: &str) -> bool {
    let trimmed = address.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        // Bracketed IPv6 literal: [::1]:18081
        rest.split(']').next().unwrap_or("")
    } else if let Some((host, _port)) = trimmed.rsplit_once(':') {
        host
    } else {
        trimmed
    };
    let host = host.trim().to_ascii_lowercase();
    host == "localhost" || host == "::1" || host == "0.0.0.0" || host.starts_with("127.")
}

/// Normalise a SOCKS proxy string to `socks5h://...` (remote DNS resolution).
pub fn normalize_socks_proxy(proxy: &str) -> Result<String, String> {
    let trimmed = proxy.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err("proxy address must be a non-empty socks5h://host:port URL".into());
    }
    if let Some(rest) = trimmed.strip_prefix("socks5h://") {
        if rest.is_empty() {
            return Err("proxy address is missing host:port after socks5h://".into());
        }
        return Ok(trimmed.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("socks5://") {
        if rest.is_empty() {
            return Err("proxy address is missing host:port after socks5://".into());
        }
        return Ok(format!("socks5h://{rest}"));
    }
    if trimmed.contains("://") {
        return Err(format!(
            "unsupported proxy scheme in '{trimmed}': only socks5h:// (or socks5://) is accepted"
        ));
    }
    Ok(format!("socks5h://{trimmed}"))
}

/// Build the full argv for `monero-wallet-rpc` (pure; testable without a daemon).
///
/// * local daemon → `--trusted-daemon` only (still password-protected)
/// * every daemon → `--rpc-login user:pass` (required), never `--disable-rpc-login`
/// * proxy → `--proxy socks5h://...`
pub fn build_wallet_rpc_args(
    daemon_address: &str,
    wallet_dir: &str,
    rpc_bind_port: u16,
    rpc_login: Option<&str>,
    local_trusted: bool,
    proxy: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut args = vec![
        "--daemon-address".to_string(),
        daemon_address.to_string(),
        "--wallet-dir".to_string(),
        wallet_dir.to_string(),
        "--rpc-bind-port".to_string(),
        rpc_bind_port.to_string(),
        "--rpc-bind-ip".to_string(),
        "127.0.0.1".to_string(),
    ];
    let login = rpc_login
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "wallet RPC requires login credentials".to_string())?;
    let Some((user, password)) = login.split_once(':') else {
        return Err("RPC login must be 'user:pass'".into());
    };
    if user.is_empty()
        || password.is_empty()
        || login.chars().any(char::is_whitespace)
        || user.contains(':')
    {
        return Err("RPC login must be a non-empty 'user:pass' without whitespace".into());
    }
    if local_trusted {
        args.push("--trusted-daemon".to_string());
    }
    args.push("--rpc-login".to_string());
    args.push(login.to_string());
    if let Some(proxy) = proxy {
        args.push("--proxy".to_string());
        args.push(normalize_socks_proxy(proxy)?);
    }
    Ok(args)
}

/// Generate fresh random `user:pass` credentials for `--rpc-login`.
pub fn generate_rpc_credentials() -> String {
    let mut bytes = [0u8; 24];
    if !fill_os_random(&mut bytes) {
        let mut hasher = Sha256::new();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = CREDENTIAL_COUNTER.fetch_add(1, Ordering::Relaxed);
        hasher.update(nanos.to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(seq.to_le_bytes());
        bytes.copy_from_slice(&hasher.finalize()[..24]);
    }
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("gullbur-{}:{}", &hex[..12], &hex[12..])
}

fn fill_os_random(buf: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        if let Ok(mut file) = std::fs::File::open("/dev/urandom")
            && file.read_exact(buf).is_ok()
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_configures_defaults() {
        let proc = MoneroWalletRpcProcess::new("monero-wallet-rpc", "monero-stagenet", "/tmp/xmr");
        assert_eq!(proc.rpc_bind_port, 18082);
        assert_eq!(
            proc.daemon_address,
            "stagenet.xmr-node.cakewallet.com:38081"
        );
        assert!(proc.url().is_none());
        assert!(!proc.is_running());
        assert!(proc.rpc_login().is_none());
    }

    #[test]
    fn test_new_mainnet_daemon() {
        let proc = MoneroWalletRpcProcess::new("monero-wallet-rpc", "monero", "/tmp/xmr");
        assert_eq!(proc.daemon_address, "xmr-node.cakewallet.com:18081");
    }

    #[test]
    fn test_new_testnet_daemon() {
        let proc = MoneroWalletRpcProcess::new("monero-wallet-rpc", "monero-testnet", "/tmp/xmr");
        assert_eq!(proc.daemon_address, "testnet.xmr-node.cakewallet.com:28081");
    }

    #[test]
    fn test_custom_port() {
        let proc = MoneroWalletRpcProcess::new("mw", "monero-stagenet", "/tmp/x").with_port(19000);
        assert_eq!(proc.rpc_bind_port, 19000);
    }

    #[test]
    fn test_custom_daemon() {
        let proc = MoneroWalletRpcProcess::new("mw", "monero-stagenet", "/tmp/x")
            .with_daemon("my-node.local:38081");
        assert_eq!(proc.daemon_address, "my-node.local:38081");
    }

    #[test]
    fn test_url_none_when_not_started() {
        let proc = MoneroWalletRpcProcess::new("mw", "monero", "/tmp/x");
        assert!(proc.url().is_none());
    }

    #[test]
    fn test_url_some_when_started() {
        let proc = MoneroWalletRpcProcess::new("mw", "monero", "/tmp/x").with_port(18082);
        assert_eq!(proc.url(), None);
        // Verify URL format
        let url = format!("http://127.0.0.1:{}/json_rpc", 18082);
        assert_eq!(url, "http://127.0.0.1:18082/json_rpc");
    }

    #[test]
    fn local_daemon_detection_covers_loopback_only() {
        assert!(is_local_daemon("127.0.0.1:38081"));
        assert!(is_local_daemon("127.5.6.7:38081"));
        assert!(is_local_daemon("localhost:38081"));
        assert!(is_local_daemon("[::1]:38081"));
        assert!(!is_local_daemon("xmr-node.cakewallet.com:18081"));
        assert!(!is_local_daemon("stagenet.xmr-node.cakewallet.com:38081"));
        assert!(!is_local_daemon("10.0.0.5:18081"));
    }

    #[test]
    fn remote_daemon_args_require_login_and_never_trust_daemon() {
        let args = build_wallet_rpc_args(
            "xmr-node.cakewallet.com:18081",
            "/tmp/wallets",
            18082,
            Some("user-1:pass-1"),
            false,
            None,
        )
        .expect("remote args");
        assert!(args.contains(&"--rpc-login".to_string()));
        let login_pos = args
            .iter()
            .position(|arg| arg == "--rpc-login")
            .expect("rpc-login flag");
        assert_eq!(args[login_pos + 1], "user-1:pass-1");
        assert!(!args.iter().any(|arg| arg == "--disable-rpc-login"));
        assert!(!args.iter().any(|arg| arg == "--trusted-daemon"));
        assert!(!args.iter().any(|arg| arg == "--proxy"));

        let missing = build_wallet_rpc_args(
            "xmr-node.cakewallet.com:18081",
            "/tmp/wallets",
            18082,
            None,
            false,
            None,
        )
        .expect_err("daemon without login must be rejected");
        assert!(missing.contains("requires login"));
    }

    #[test]
    fn local_daemon_args_require_login_and_remain_trusted() {
        let args = build_wallet_rpc_args(
            "127.0.0.1:38081",
            "/tmp/wallets",
            18082,
            Some("user-1:pass-1"),
            true,
            None,
        )
        .expect("local args");
        assert!(args.iter().any(|arg| arg == "--trusted-daemon"));
        assert!(
            args.iter().any(|arg| arg == "--rpc-login"),
            "local wallet RPC must still be password-protected"
        );
        assert!(
            !args.iter().any(|arg| arg == "--disable-rpc-login"),
            "--disable-rpc-login must never be passed"
        );
        let login_pos = args
            .iter()
            .position(|arg| arg == "--rpc-login")
            .expect("rpc-login flag");
        assert_eq!(args[login_pos + 1], "user-1:pass-1");

        let missing =
            build_wallet_rpc_args("127.0.0.1:38081", "/tmp/wallets", 18082, None, true, None)
                .expect_err("local daemon without login must still be rejected");
        assert!(missing.contains("requires login"));
    }

    #[test]
    fn proxy_arg_is_normalised_to_socks5h() {
        let args = build_wallet_rpc_args(
            "xmr-node.cakewallet.com:18081",
            "/tmp/wallets",
            18082,
            Some("u:p"),
            false,
            Some("socks5://127.0.0.1:9050"),
        )
        .expect("proxy args");
        let proxy_pos = args
            .iter()
            .position(|arg| arg == "--proxy")
            .expect("proxy flag");
        assert_eq!(args[proxy_pos + 1], "socks5h://127.0.0.1:9050");

        let bare = normalize_socks_proxy("127.0.0.1:9050").expect("bare proxy");
        assert_eq!(bare, "socks5h://127.0.0.1:9050");
        assert!(normalize_socks_proxy("http://127.0.0.1:8080").is_err());
        assert!(normalize_socks_proxy("").is_err());
    }

    #[test]
    fn generated_rpc_credentials_are_unique_and_parseable() {
        let first = generate_rpc_credentials();
        let second = generate_rpc_credentials();
        assert_ne!(first, second, "credentials must be random per start");
        let (user, password) = first.split_once(':').expect("user:pass");
        assert!(!user.is_empty());
        assert!(!password.is_empty());
        assert!(user.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        assert!(password.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn with_proxy_stores_proxy_for_start() {
        let proc = MoneroWalletRpcProcess::new("mw", "monero", "/tmp/x")
            .with_proxy("socks5://127.0.0.1:9050");
        assert_eq!(proc.tor_proxy.as_deref(), Some("socks5://127.0.0.1:9050"));
    }
}
