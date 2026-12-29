//! Dev-process tools: `dev_launch`, `dev_stop`, `dev_logs`.
//!
//! These tools exist so a dev agent can start/stop the headless debug vault
//! without a UI. They are intentionally limited to ONE fixed command shape:
//! `<cli-bin> --port <port> launch` with `HOME`, `XDG_RUNTIME_DIR` and
//! `TMPDIR` overridden to an isolated data dir. There is no arbitrary command
//! execution tool.

use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_LOG_LINES: usize = 2000;
const DEFAULT_DEV_PORT: u16 = 19876;
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);

static NEXT_DATA_DIR: AtomicU64 = AtomicU64::new(0);

/// Pure gate check: the dev MCP server may start only when
/// `GULLBUR_DEV_MCP=1` is set in the environment.
pub fn dev_mcp_enabled(value: Option<&str>) -> bool {
    value == Some("1")
}

/// Default debug CLI path: `$GULLBUR_CLI_BIN` or `target/debug/gullbur-cli`.
pub fn cli_bin_from_env_or_default() -> PathBuf {
    match std::env::var_os("GULLBUR_CLI_BIN") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("target/debug/gullbur-cli"),
    }
}

struct RunningChild {
    child: Child,
    pid: u32,
}

/// Manages at most one headless `gullbur-cli ... launch` child process and its
/// captured stdout/stderr tail.
pub struct DevManager {
    cli_bin: PathBuf,
    child: Option<RunningChild>,
    logs: Arc<Mutex<VecDeque<String>>>,
}

impl DevManager {
    /// Create a manager that will spawn `cli_bin` for `dev_launch`.
    pub fn new(cli_bin: impl Into<PathBuf>) -> Self {
        Self {
            cli_bin: cli_bin.into(),
            child: None,
            logs: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Spawn the headless debug vault and wait until its IPC port answers.
    pub async fn dev_launch(&mut self, args: &Value) -> Result<Value, String> {
        let (port, data_dir) = parse_dev_launch_args(args)?;
        if let Some(running) = &self.child {
            return Err(format!(
                "dev_launch: a dev vault process is already running (pid {}); call dev_stop first",
                running.pid
            ));
        }
        if !self.cli_bin.is_file() {
            return Err(format!(
                "dev_launch: gullbur-cli binary not found at {} — build it with `cargo build -p gullbur-cli --features headless` or set GULLBUR_CLI_BIN/--cli-bin",
                self.cli_bin.display()
            ));
        }

        // Fixed command shape only: <cli-bin> --port <port> launch.
        let mut command = Command::new(&self.cli_bin);
        command.arg("--port").arg(port.to_string()).arg("launch");
        command.env("HOME", &data_dir);
        command.env("XDG_RUNTIME_DIR", &data_dir);
        command.env("TMPDIR", &data_dir);
        command.stdin(Stdio::null());
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());

        let mut child = command.spawn().map_err(|e| {
            format!(
                "dev_launch: failed to spawn {}: {e}",
                self.cli_bin.display()
            )
        })?;
        let pid = child.id();
        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(stdout, "stdout", Arc::clone(&self.logs));
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, "stderr", Arc::clone(&self.logs));
        }
        push_log(
            &self.logs,
            format!(
                "[mcp] launched {} --port {port} launch (pid {pid}, HOME={})",
                self.cli_bin.display(),
                data_dir.display()
            ),
        );

        let deadline = tokio::time::Instant::now() + LAUNCH_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let tail = self.logs_tail(50);
                    return Err(format!(
                        "dev_launch: gullbur-cli exited before the IPC port answered ({status}). Logs:\n{tail}"
                    ));
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("dev_launch: failed to check child status: {e}"));
                }
            }
            let probe = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await;
            if matches!(probe, Ok(Ok(_))) {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let tail = self.logs_tail(50);
                return Err(format!(
                    "dev_launch: timed out after 30s waiting for 127.0.0.1:{port}. Logs:\n{tail}"
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        self.child = Some(RunningChild { child, pid });
        Ok(json!({
            "pid": pid,
            "port": port,
            "data_dir": data_dir.to_string_lossy(),
        }))
    }

    /// Stop the child started by `dev_launch`. Clean error when none is running.
    pub fn dev_stop(&mut self) -> Result<Value, String> {
        let Some(mut running) = self.child.take() else {
            return Err("dev_stop: no dev vault process is running".to_string());
        };
        let pid = running.pid;
        match running.child.try_wait() {
            Ok(Some(_status)) => {}
            Ok(None) => match running.child.kill() {
                Ok(()) => {
                    if let Err(e) = running.child.wait() {
                        return Err(format!(
                            "dev_stop: failed to reap dev vault process {pid}: {e}"
                        ));
                    }
                }
                Err(e) => {
                    let _ = running.child.wait();
                    return Err(format!(
                        "dev_stop: failed to stop dev vault process {pid}: {e}"
                    ));
                }
            },
            Err(e) => {
                return Err(format!(
                    "dev_stop: failed to check dev vault process {pid}: {e}"
                ));
            }
        }
        push_log(
            &self.logs,
            format!("[mcp] stopped dev vault process (pid {pid})"),
        );
        Ok(json!({ "stopped": true, "pid": pid }))
    }

    /// Return the tail of captured stdout/stderr.
    pub fn dev_logs(&self, args: &Value) -> Result<Value, String> {
        let obj = args
            .as_object()
            .ok_or_else(|| "dev_logs: arguments must be an object".to_string())?;
        for key in obj.keys() {
            if key != "lines" {
                return Err(format!(
                    "dev_logs: unknown argument '{key}' (only 'lines' is allowed)"
                ));
            }
        }
        let lines = match obj.get("lines") {
            None | Some(Value::Null) => 100usize,
            Some(v) => {
                let Some(n) = v.as_u64() else {
                    return Err(
                        "dev_logs: 'lines' must be an integer between 1 and 2000".to_string()
                    );
                };
                if n == 0 || n > MAX_LOG_LINES as u64 {
                    return Err(
                        "dev_logs: 'lines' must be an integer between 1 and 2000".to_string()
                    );
                }
                n as usize
            }
        };
        Ok(json!({ "logs": self.logs_tail(lines) }))
    }

    /// Whether a child process is currently tracked.
    pub fn is_running(&self) -> bool {
        self.child.is_some()
    }

    fn logs_tail(&self, max: usize) -> String {
        match self.logs.lock() {
            Ok(guard) => {
                let start = guard.len().saturating_sub(max);
                guard
                    .iter()
                    .skip(start)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n")
            }
            Err(_) => String::new(),
        }
    }
}

impl Drop for DevManager {
    fn drop(&mut self) {
        if let Some(mut running) = self.child.take() {
            let _ = running.child.kill();
            let _ = running.child.wait();
        }
    }
}

fn parse_dev_launch_args(args: &Value) -> Result<(u16, PathBuf), String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "dev_launch: arguments must be an object".to_string())?;
    for key in obj.keys() {
        if key != "port" && key != "data_dir" {
            return Err(format!(
                "dev_launch: unknown argument '{key}' (only 'port' and 'data_dir' are allowed)"
            ));
        }
    }
    let port = match obj.get("port") {
        None | Some(Value::Null) => DEFAULT_DEV_PORT,
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err("dev_launch: 'port' must be an integer between 1 and 65535".to_string());
            };
            if n == 0 || n > u16::MAX as u64 {
                return Err("dev_launch: 'port' must be an integer between 1 and 65535".to_string());
            }
            n as u16
        }
    };
    let data_dir = match obj.get("data_dir") {
        None | Some(Value::Null) => default_data_dir()?,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err("dev_launch: 'data_dir' must be a non-empty string path".to_string());
            }
            let path = PathBuf::from(trimmed);
            let path = if path.is_absolute() {
                path
            } else {
                std::env::current_dir()
                    .map_err(|e| format!("dev_launch: cannot resolve current dir: {e}"))?
                    .join(path)
            };
            std::fs::create_dir_all(&path).map_err(|e| {
                format!("dev_launch: cannot create data_dir {}: {e}", path.display())
            })?;
            std::fs::canonicalize(&path).unwrap_or(path)
        }
        Some(_) => {
            return Err("dev_launch: 'data_dir' must be a non-empty string path".to_string());
        }
    };
    Ok((port, data_dir))
}

fn default_data_dir() -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = NEXT_DATA_DIR.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "gullbur-mcp-data-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path)
        .map_err(|e| format!("dev_launch: cannot create temp data_dir: {e}"))?;
    Ok(std::fs::canonicalize(&path).unwrap_or(path))
}

fn push_log(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
    if let Ok(mut guard) = logs.lock() {
        if guard.len() >= MAX_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back(line);
    }
}

fn spawn_log_reader<R: Read + Send + 'static>(
    reader: R,
    label: &'static str,
    logs: Arc<Mutex<VecDeque<String>>>,
) {
    std::thread::spawn(move || {
        let reader = BufReader::new(reader);
        for line in reader.lines() {
            match line {
                Ok(line) => push_log(&logs, format!("[{label}] {line}")),
                Err(_) => break,
            }
        }
    });
}
