//! Vault WebSocket IPC client with lazy connect + one-time token handshake.
//!
//! Mirrors the connection flow used by `extension-relay`: connect (loopback
//! TCP or unix socket), present the one-time auth token, wait for the
//! `session_key` control frame, then exchange plaintext JSON-RPC 2.0
//! requests/responses. The headless dev CLI runs the IPC server with
//! `with_no_encrypt()`, which is the transport this dev tool targets.

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

/// Vault calls can block on a human approval prompt for up to 120 s, so the
/// client waits a little longer than the approval window before giving up.
const CALL_TIMEOUT: Duration = Duration::from_secs(150);

/// Format a vault JSON-RPC error into a human-readable message for MCP tool
/// output.
///
/// * `-32002` → wallet locked / invalid capability, plus `data.capability`
///   when present (`missing` / `invalid`).
/// * `-32003` → approval timed out or was denied, plus `data.type` /
///   `data.reason` when present (`approval_timeout`, `timeout` / `cancelled`).
/// * `-32601` → method not available.
/// * anything else keeps the vault's own message (with `data` if present).
pub fn format_vault_error(code: i64, message: &str, data: &Value) -> String {
    match code {
        -32002 => {
            let mut text = "vault error -32002: wallet is locked or the capability is invalid — unlock in the desktop app and grant a capability".to_string();
            if let Some(capability) = data.get("capability").and_then(Value::as_str) {
                text.push_str(&format!(" (capability: {capability})"));
            }
            text
        }
        -32003 => {
            let mut text =
                "vault error -32003: approval timed out or was denied by the user".to_string();
            let kind = data.get("type").and_then(Value::as_str);
            let reason = data.get("reason").and_then(Value::as_str);
            match (kind, reason) {
                (Some(kind), Some(reason)) => {
                    text.push_str(&format!(" (type: {kind}, reason: {reason})"));
                }
                (Some(kind), None) => text.push_str(&format!(" (type: {kind})")),
                (None, Some(reason)) => text.push_str(&format!(" (reason: {reason})")),
                (None, None) => {}
            }
            text
        }
        -32601 => "vault error -32601: method not available".to_string(),
        _ => {
            let mut text = format!("vault error {code}: {message}");
            if !data.is_null() {
                text.push_str(&format!(" (data: {data})"));
            }
            text
        }
    }
}

/// Minimal vault client interface so the MCP server can be driven by a mock in
/// tests without a live vault process.
#[allow(async_fn_in_trait)]
pub trait VaultClient {
    /// Call one vault IPC method with JSON params, returning its JSON result or
    /// a human-readable error string (including JSON-RPC error code/message).
    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String>;
}

/// Where the vault IPC WebSocket lives.
#[derive(Debug, Clone)]
pub enum IpcTarget {
    /// Loopback TCP port (`ws://127.0.0.1:<port>`).
    Tcp(u16),
    /// Unix domain socket path (`ws://localhost/` over the unix stream).
    Unix(PathBuf),
}

/// Type-erased WebSocket halves so TCP and unix-socket transports share the
/// same client code (same pattern as `extension-relay`).
type IpcSink = Box<dyn Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Send + Unpin>;
type IpcStream =
    Box<dyn Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Send + Unpin>;

/// Resolve the base directory for the IPC token file, mirroring
/// `ipc_core::server`'s resolution: `$XDG_RUNTIME_DIR` → `$TMPDIR` →
/// `~/.gullbur/ipc-tokens` → current working directory.
pub fn token_base_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .or_else(|| std::env::var_os("TMPDIR"))
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".gullbur").join("ipc-tokens"))
        })
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Discover the newest `gullbur-auth-*.token` in the resolved base dir.
pub fn discover_ipc_token() -> Option<String> {
    let base = token_base_dir();
    let entries = std::fs::read_dir(&base).ok()?;
    let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("gullbur-auth-") || !name.ends_with(".token") {
            continue;
        }
        let path = entry.path();
        let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
        let Some(mtime) = mtime else { continue };
        if newest.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
            newest = Some((mtime, path));
        }
    }
    match newest {
        Some((_, path)) => std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string()),
        None => None,
    }
}

enum CallOutcome {
    Result(Value),
    RpcError(String),
    TransportError(String),
}

/// WebSocket vault IPC client. Connects lazily on the first [`VaultClient::call`]
/// and keeps the connection open for subsequent calls.
pub struct WsVaultClient {
    target: IpcTarget,
    token_file: Option<PathBuf>,
    conn: Option<(IpcSink, IpcStream)>,
    next_id: u64,
}

impl WsVaultClient {
    /// Create a client for `target`. When `token_file` is `None` the one-time
    /// auth token is discovered on each connect attempt.
    pub fn new(target: IpcTarget, token_file: Option<PathBuf>) -> Self {
        Self {
            target,
            token_file,
            conn: None,
            next_id: 0,
        }
    }

    fn resolve_token(&self) -> Result<Option<String>, String> {
        match &self.token_file {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(s) => Ok(Some(s.trim().to_string())),
                Err(e) => Err(format!(
                    "failed to read IPC token file {}: {e}",
                    path.display()
                )),
            },
            None => Ok(discover_ipc_token()),
        }
    }

    async fn connect(&mut self) -> Result<(), String> {
        let (mut ws_write, mut ws_read): (IpcSink, IpcStream) = match &self.target {
            IpcTarget::Unix(path) => {
                let stream = tokio::net::UnixStream::connect(path)
                    .await
                    .map_err(|e| format!("unix socket connect failed ({}): {e}", path.display()))?;
                let (ws, _resp) = tokio_tungstenite::client_async("ws://localhost/", stream)
                    .await
                    .map_err(|e| format!("WebSocket handshake over unix socket failed: {e}"))?;
                let (w, r) = ws.split();
                (Box::new(w), Box::new(r))
            }
            IpcTarget::Tcp(port) => {
                let url = format!("ws://127.0.0.1:{port}");
                let (ws, _resp) = tokio_tungstenite::connect_async(&url)
                    .await
                    .map_err(|e| format!("WebSocket connect to {url} failed: {e}"))?;
                let (w, r) = ws.split();
                (Box::new(w), Box::new(r))
            }
        };

        // Present the one-time token like extension-relay / the Python sweep:
        // the server accepts either a bare token or {"type":"hello","token":..}.
        // With no token discovered we still send a hello — the plaintext headless
        // CLI accepts it, while an encrypted server answers "auth-failed".
        let token = self.resolve_token()?;
        let hello = match token {
            Some(t) if !t.is_empty() => json!({ "type": "hello", "token": t }),
            _ => json!({ "type": "hello" }),
        };
        ws_write
            .send(Message::Text(hello.to_string().into()))
            .await
            .map_err(|e| format!("failed to send IPC hello: {e}"))?;

        let handshake = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match ws_read.next().await {
                    Some(Ok(Message::Text(text))) => {
                        if text.trim() == "auth-failed" {
                            return Err(
                                "vault IPC authentication failed (bad or missing one-time token)"
                                    .to_string(),
                            );
                        }
                        let Ok(value) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        match value.get("type").and_then(Value::as_str) {
                            Some("session_key") => return Ok(()),
                            Some("auth-failed") => {
                                return Err(
                                    "vault IPC authentication failed (bad or missing one-time token)"
                                        .to_string(),
                                );
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) => {
                        return Err("vault IPC closed during handshake".to_string());
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        return Err(format!("vault IPC websocket error during handshake: {e}"));
                    }
                    None => return Err("vault IPC connection closed during handshake".to_string()),
                }
            }
        })
        .await;

        match handshake {
            Ok(result) => result?,
            Err(_) => return Err("vault IPC handshake timed out (5s)".to_string()),
        }

        self.conn = Some((ws_write, ws_read));
        Ok(())
    }
}

#[allow(async_fn_in_trait)]
impl VaultClient for WsVaultClient {
    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        if self.conn.is_none() {
            self.connect().await?;
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        let request = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": id,
        });

        let (Some((write, read)), request_text) = (self.conn.as_mut(), request.to_string()) else {
            return Err("vault IPC is not connected".to_string());
        };

        let outcome = tokio::time::timeout(CALL_TIMEOUT, async {
            if let Err(e) = write.send(Message::Text(request_text.into())).await {
                return CallOutcome::TransportError(format!(
                    "failed to send {method} to vault IPC: {e}"
                ));
            }
            loop {
                match read.next().await {
                    Some(Ok(Message::Text(text))) => {
                        if text.trim() == "auth-failed" {
                            return CallOutcome::TransportError(
                                "vault IPC authentication failed".to_string(),
                            );
                        }
                        let Ok(value) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        if value.get("__encrypted__").and_then(Value::as_bool) == Some(true) {
                            return CallOutcome::TransportError(
                                "vault IPC returned an encrypted response; the dev MCP server only supports the plaintext headless CLI transport"
                                    .to_string(),
                            );
                        }
                        // Skip control frames (session_key) and mismatched ids.
                        if value.get("id").and_then(Value::as_u64) != Some(id) {
                            continue;
                        }
                        if let Some(err) = value.get("error") {
                            let code = err
                                .get("code")
                                .and_then(Value::as_i64)
                                .unwrap_or(-32000);
                            let message = err
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown vault error");
                            let data = err.get("data").cloned().unwrap_or(Value::Null);
                            return CallOutcome::RpcError(format_vault_error(
                                code, message, &data,
                            ));
                        }
                        return CallOutcome::Result(
                            value.get("result").cloned().unwrap_or(Value::Null),
                        );
                    }
                    Some(Ok(Message::Close(_))) => {
                        return CallOutcome::TransportError(
                            "vault IPC connection closed".to_string(),
                        );
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        return CallOutcome::TransportError(format!(
                            "vault IPC websocket error: {e}"
                        ));
                    }
                    None => {
                        return CallOutcome::TransportError(
                            "vault IPC connection closed".to_string(),
                        );
                    }
                }
            }
        })
        .await;

        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(_) => CallOutcome::TransportError(format!(
                "vault IPC request {method} timed out ({}s)",
                CALL_TIMEOUT.as_secs()
            )),
        };

        match outcome {
            CallOutcome::Result(value) => Ok(value),
            CallOutcome::RpcError(message) => Err(message),
            CallOutcome::TransportError(message) => {
                self.conn = None;
                Err(message)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::format_vault_error;
    use serde_json::json;

    #[test]
    fn error_32002_maps_to_locked_wallet_message_with_capability() {
        let text = format_vault_error(
            -32002,
            "Capability token required: biometric_unlocked",
            &json!({ "required_level": "biometric_unlocked", "capability": "missing" }),
        );
        assert!(text.contains("wallet is locked or the capability is invalid"));
        assert!(text.contains("unlock in the desktop app and grant a capability"));
        assert!(text.contains("capability: missing"));
    }

    #[test]
    fn error_32002_without_data_still_names_locked_wallet() {
        let text = format_vault_error(-32002, "Incorrect passphrase", &serde_json::Value::Null);
        assert!(text.contains("wallet is locked or the capability is invalid"));
        assert!(!text.contains("capability:"));
    }

    #[test]
    fn error_32003_maps_to_approval_message_with_type_and_reason() {
        let text = format_vault_error(
            -32003,
            "Approval request timed out",
            &json!({ "type": "approval_timeout", "reason": "timeout" }),
        );
        assert!(text.contains("approval timed out or was denied by the user"));
        assert!(text.contains("type: approval_timeout"));
        assert!(text.contains("reason: timeout"));

        let cancelled = format_vault_error(
            -32003,
            "Approval request timed out",
            &json!({ "type": "approval_timeout", "reason": "cancelled" }),
        );
        assert!(cancelled.contains("reason: cancelled"));
    }

    #[test]
    fn error_32601_maps_to_method_not_available() {
        let text = format_vault_error(-32601, "Method not found", &serde_json::Value::Null);
        assert_eq!(text, "vault error -32601: method not available");
    }

    #[test]
    fn other_error_keeps_vault_message() {
        let text = format_vault_error(-32001, "User denied: Looks like a scam", &json!({}));
        assert!(text.contains("User denied: Looks like a scam"));
        assert!(text.contains("-32001"));

        let with_data = format_vault_error(-32000, "boom", &json!({ "detail": "x" }));
        assert!(with_data.contains("boom"));
        assert!(with_data.contains("\"detail\":\"x\""));
    }
}
