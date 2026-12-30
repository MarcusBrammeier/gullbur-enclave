//! Command-line configuration for the `gullbur-lws` binary (no CLI crate
//! dependency; parsed by hand).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::state::DEFAULT_MAX_SCAN_WINDOW;

/// Default listen address (loopback only — the server holds view keys).
pub const DEFAULT_BIND: &str = "127.0.0.1:38084";
/// Default daemon poll interval in seconds.
pub const DEFAULT_POLL_SECS: u64 = 15;

/// Parsed CLI configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliConfig {
    /// Monero daemon URL (with or without `/json_rpc`, e.g.
    /// `http://127.0.0.1:18081/json_rpc`).
    pub daemon: String,
    /// Listen address.
    pub bind: SocketAddr,
    /// Data directory holding `accounts.json` and `outputs/`.
    pub data_dir: PathBuf,
    /// Seconds between daemon polls when caught up.
    pub poll_secs: u64,
    /// Maximum block lookback window for newly registered accounts.
    pub max_scan_window: u64,
    /// Optional SOCKS5 proxy (`socks5h://host:port`) for daemon traffic, e.g.
    /// Tor's local SOCKS port. From `--proxy` or `GULLBUR_LWS_PROXY`.
    pub proxy: Option<String>,
}

/// Resolve the proxy from an explicit CLI value or the `GULLBUR_LWS_PROXY`
/// environment fallback. Blank values are treated as unset. Pure.
pub fn resolve_proxy(cli_value: Option<String>, env_value: Option<String>) -> Option<String> {
    cli_value
        .or(env_value)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Default data directory: `$HOME/.gullbur/lws` (falls back to
/// `.gullbur/lws` relative to the working directory when `$HOME` is unset).
pub fn default_data_dir(home: Option<&Path>) -> PathBuf {
    match home {
        Some(home) if !home.as_os_str().is_empty() => home.join(".gullbur").join("lws"),
        _ => PathBuf::from(".gullbur").join("lws"),
    }
}

/// Whether a listen address is loopback-only.
pub fn is_loopback(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Human-readable usage text.
pub fn usage() -> String {
    format!(
        "gullbur-lws — self-hosted Monero light-wallet-server\n\
         \n\
         USAGE:\n\
         \x20 gullbur-lws --daemon <url> [--bind 127.0.0.1:38084] [--data-dir <dir>] [--poll-secs 15] [--max-scan-window 20000] [--proxy socks5h://127.0.0.1:9050]\n\
         \n\
         OPTIONS:\n\
         \x20 --daemon <url>     Monero daemon JSON-RPC URL (required), e.g. http://127.0.0.1:18081/json_rpc\n\
         \x20 --bind <addr>      Listen address (default {DEFAULT_BIND}; loopback strongly recommended)\n\
         \x20 --data-dir <dir>   Data directory (default ~/.gullbur/lws)\n\
         \x20 --poll-secs <n>    Daemon poll interval in seconds (default {DEFAULT_POLL_SECS})\n\
         \x20 --max-scan-window <n>  Maximum block lookback for new accounts (default {DEFAULT_MAX_SCAN_WINDOW})\n\
         \x20 --proxy <url>      Optional SOCKS5 proxy for daemon traffic (socks5h://host:port; env GULLBUR_LWS_PROXY)\n\
         \x20 -h, --help         Show this help\n\
         \n\
         The server stores account view keys in the data directory (mode 0600 files).\n\
         Never expose a non-loopback bind without your own transport security.\n"
    )
}

impl CliConfig {
    /// Parse arguments (excluding argv[0]).
    pub fn parse<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let args: Vec<String> = args
            .into_iter()
            .map(|arg| arg.as_ref().to_string())
            .collect();
        let mut daemon: Option<String> = None;
        let mut bind: Option<SocketAddr> = None;
        let mut data_dir: Option<PathBuf> = None;
        let mut poll_secs: Option<u64> = None;
        let mut max_scan_window: Option<u64> = None;
        let mut proxy: Option<String> = None;

        let mut index = 0usize;
        while index < args.len() {
            let raw = args[index].as_str();
            let (flag, inline) = match raw.split_once('=') {
                Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_string())),
                _ => (raw, None),
            };
            let takes_value = matches!(
                flag,
                "--daemon"
                    | "--bind"
                    | "--data-dir"
                    | "--poll-secs"
                    | "--max-scan-window"
                    | "--proxy"
            );
            let value = if takes_value {
                match inline {
                    Some(value) => value,
                    None => {
                        index += 1;
                        args.get(index)
                            .cloned()
                            .ok_or_else(|| format!("missing value for {flag}"))?
                    }
                }
            } else {
                String::new()
            };
            match flag {
                "--daemon" => daemon = Some(value),
                "--bind" => {
                    let parsed = value
                        .parse::<SocketAddr>()
                        .map_err(|error| format!("invalid --bind '{value}': {error}"))?;
                    bind = Some(parsed);
                }
                "--data-dir" => {
                    if value.trim().is_empty() {
                        return Err("--data-dir must not be empty".into());
                    }
                    data_dir = Some(PathBuf::from(value));
                }
                "--poll-secs" => {
                    let seconds = value
                        .parse::<u64>()
                        .map_err(|error| format!("invalid --poll-secs '{value}': {error}"))?;
                    if seconds == 0 {
                        return Err("--poll-secs must be at least 1".into());
                    }
                    poll_secs = Some(seconds);
                }
                "--max-scan-window" => {
                    let blocks = value
                        .parse::<u64>()
                        .map_err(|error| format!("invalid --max-scan-window '{value}': {error}"))?;
                    if blocks == 0 {
                        return Err("--max-scan-window must be at least 1".into());
                    }
                    max_scan_window = Some(blocks);
                }
                "--proxy" => {
                    if value.trim().is_empty() {
                        return Err("--proxy must not be empty".into());
                    }
                    proxy = Some(value);
                }
                "-h" | "--help" => return Err("help requested".into()),
                other => return Err(format!("unknown argument '{other}'")),
            }
            index += 1;
        }

        let daemon = daemon.ok_or_else(|| "missing required --daemon <url>".to_string())?;
        if daemon.trim().is_empty() {
            return Err("--daemon URL must not be empty".into());
        }
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let proxy = resolve_proxy(proxy, std::env::var("GULLBUR_LWS_PROXY").ok());
        Ok(Self {
            daemon: daemon.trim().to_string(),
            bind: bind.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 38084))),
            data_dir: data_dir.unwrap_or_else(|| default_data_dir(home.as_deref())),
            poll_secs: poll_secs.unwrap_or(DEFAULT_POLL_SECS),
            max_scan_window: max_scan_window.unwrap_or(DEFAULT_MAX_SCAN_WINDOW),
            proxy,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_and_overrides() {
        let config =
            CliConfig::parse(["--daemon", "http://127.0.0.1:18081/json_rpc"]).expect("defaults");
        assert_eq!(config.daemon, "http://127.0.0.1:18081/json_rpc");
        assert_eq!(config.bind, SocketAddr::from(([127, 0, 0, 1], 38084)));
        assert_eq!(config.poll_secs, 15);
        assert_eq!(config.proxy, None);

        let config = CliConfig::parse([
            "--daemon=http://daemon:18081",
            "--bind=0.0.0.0:9999",
            "--data-dir",
            "/tmp/lws-data",
            "--poll-secs=3",
            "--max-scan-window=500",
            "--proxy=socks5://127.0.0.1:9050",
        ])
        .expect("overrides");
        assert_eq!(config.daemon, "http://daemon:18081");
        assert_eq!(config.bind, SocketAddr::from(([0, 0, 0, 0], 9999)));
        assert_eq!(config.data_dir, PathBuf::from("/tmp/lws-data"));
        assert_eq!(config.poll_secs, 3);
        assert_eq!(config.max_scan_window, 500);
        assert_eq!(config.proxy.as_deref(), Some("socks5://127.0.0.1:9050"));
        assert!(!is_loopback(&config.bind));
        assert!(is_loopback(&SocketAddr::from(([127, 0, 0, 5], 1))));
        assert!(is_loopback(&"[::1]:38084".parse().expect("ipv6 loopback")));

        assert_eq!(
            resolve_proxy(Some(" socks5h://a:1 ".into()), Some("socks5h://b:2".into())),
            Some("socks5h://a:1".into())
        );
        assert_eq!(
            resolve_proxy(None, Some("socks5h://b:2".into())),
            Some("socks5h://b:2".into())
        );
        assert_eq!(resolve_proxy(Some("  ".into()), None), None);
        assert_eq!(resolve_proxy(None, Some("".into())), None);
    }

    #[test]
    fn rejects_missing_or_invalid_arguments() {
        assert!(CliConfig::parse(Vec::<String>::new()).is_err());
        assert!(CliConfig::parse(["--daemon"]).is_err());
        assert!(CliConfig::parse(["--daemon", "http://x", "--poll-secs", "0"]).is_err());
        assert!(CliConfig::parse(["--daemon", "http://x", "--max-scan-window", "0"]).is_err());
        assert!(CliConfig::parse(["--daemon", "http://x", "--max-scan-window", "nope"]).is_err());
        assert!(CliConfig::parse(["--daemon", "http://x", "--poll-secs", "nope"]).is_err());
        assert!(CliConfig::parse(["--daemon", "http://x", "--bind", "nope"]).is_err());
        assert!(CliConfig::parse(["--daemon", "http://x", "--bogus"]).is_err());
        assert!(CliConfig::parse(["--daemon", "   "]).is_err());
    }

    #[test]
    fn default_data_dir_uses_home_or_relative_fallback() {
        assert_eq!(
            default_data_dir(Some(Path::new("/home/ferris"))),
            PathBuf::from("/home/ferris/.gullbur/lws")
        );
        assert_eq!(
            default_data_dir(None),
            PathBuf::from(".gullbur").join("lws")
        );
    }
}
