//! gullbur-relay — Native Messaging Host binary.
//!
//! Bridges Chrome/Firefox native messaging (stdio JSON) to vault-core
//! WebSocket IPC. All logging goes to stderr; stdout is reserved for
//! the 4-byte LE length-prefixed JSON protocol.
//!
//! Security properties:
//! * `--allowed-ids` is mandatory unless `--allow-all-origins` is explicitly
//!   passed; an empty allowlist refuses to start.
//! * The caller origin is the browser-provided argv argument (Chrome passes
//!   `chrome-extension://<id>`, Firefox the extension id), never a JSON field
//!   the page/extension can self-assert.
//! * The IPC token is read from `GULLBUR_RELAY_AUTH_TOKEN`, a `0600`
//!   `--auth-token-file`, or the discovered one-time token file — never from
//!   argv (`--auth-token` is refused because argv is visible in `ps`).
//! * Native Messaging stdout frames are serialised by a shared writer mutex
//!   so the request loop and the WebSocket task cannot interleave framing.

use clap::Parser;
use extension_relay::native_host::{self, NativeMessage, NativeResponse, PendingRequests};
use extension_relay::rate_limiter::RateLimiter;
use extension_relay::router;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

/// Session key negotiated with the vault IPC server (`{"type":"session_key"}`).
/// The relay owns decryption/encryption at this boundary; the browser extension
/// stays a dumb pipe and never sees the key or encrypted frames.
#[derive(Default)]
struct SessionKeyState {
    key: Option<[u8; 32]>,
    /// True once a session_key arrived or the first vault frame arrived
    /// without one (plaintext IPC server / test stub).
    settled: bool,
}

/// Wait briefly for the vault's session_key handshake frame before sending the
/// first request. Returns `None` for a plaintext peer that sends no key.
async fn wait_for_session_key(state: &Arc<Mutex<SessionKeyState>>) -> Option<[u8; 32]> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    loop {
        {
            let guard = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.settled {
                return guard.key;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let mut guard = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !guard.settled && guard.key.is_none() {
                guard.settled = true;
            }
            return guard.key;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Type-erased WebSocket halves so TCP and unix-socket transports share the
/// same relay loop.
type IpcSink = Box<dyn Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Send + Unpin>;
type IpcStream =
    Box<dyn Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Send + Unpin>;

/// Gullbúr Enclave — Native Messaging Relay
#[derive(Parser)]
#[command(name = "gullbur-relay")]
struct Args {
    /// vault-core IPC WebSocket port (default: 19876)
    #[arg(long, default_value = "19876")]
    ipc_port: u16,

    /// vault-core IPC unix socket path (overrides --ipc-port)
    #[arg(long)]
    ipc_socket: Option<std::path::PathBuf>,

    /// Allowed extension IDs (comma-separated). Required unless
    /// --allow-all-origins is given; empty refuses to start.
    #[arg(long, default_value = "")]
    allowed_ids: String,

    /// Explicitly allow any browser-provided extension origin (no allowlist).
    #[arg(long)]
    allow_all_origins: bool,

    /// Deprecated/insecure: never accepted (visible in `ps`). Use
    /// --auth-token-file or GULLBUR_RELAY_AUTH_TOKEN instead.
    #[arg(long, default_value = "")]
    auth_token: String,

    /// File containing the IPC auth token; must be mode 0600.
    #[arg(long)]
    auth_token_file: Option<PathBuf>,

    /// Browser-provided arguments (extension origin, manifest path/window id).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    browser_args: Vec<String>,
}

/// Resolve the base directory for the IPC token file, mirroring
/// `ipc_core::server`'s resolution: `$XDG_RUNTIME_DIR` → `$TMPDIR` →
/// `~/.gullbur/ipc-tokens` → current working directory.
fn token_base_dir() -> std::path::PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .or_else(|| std::env::var_os("TMPDIR"))
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| {
                std::path::PathBuf::from(h)
                    .join(".gullbur")
                    .join("ipc-tokens")
            })
        })
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

/// Read a token file after checking it is a regular, non-symlink file with
/// mode `0600` (IPC tokens are bearer credentials).
fn read_token_file(path: &Path) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot read token file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "token file {} is a symlink; refusing to read it",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "token file {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "token file {} must have mode 0600 (found {:04o})",
                path.display(),
                mode
            ));
        }
    }
    let token = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read token file {}: {e}", path.display()))?;
    let token = token.trim().to_string();
    if token.is_empty() {
        return Err(format!("token file {} is empty", path.display()));
    }
    Ok(token)
}

/// Discover the newest `gullbur-auth-*.token` in the resolved base dir.
fn discover_ipc_token() -> Option<String> {
    let base = token_base_dir();
    let entries = std::fs::read_dir(&base).ok()?;
    let mut newest: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("gullbur-auth-") || !name.ends_with(".token") {
            continue;
        }
        let path = entry.path();
        let mtime = entry.metadata().ok().and_then(|m| m.modified().ok())?;
        if newest.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
            newest = Some((mtime, path));
        }
    }
    match newest {
        Some((_, path)) => read_token_file(&path).ok(),
        None => None,
    }
}

/// Resolve the IPC auth token from env/file/discovery (never argv).
fn resolve_auth_token(args: &Args) -> Result<String, String> {
    if let Ok(env_token) = std::env::var("GULLBUR_RELAY_AUTH_TOKEN") {
        let trimmed = env_token.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(path) = &args.auth_token_file {
        return read_token_file(path);
    }
    discover_ipc_token().ok_or_else(|| {
        "No IPC auth token provided (GULLBUR_RELAY_AUTH_TOKEN / --auth-token-file) and no token file found — refusing to connect".to_string()
    })
}

#[tokio::main]
async fn main() {
    // ── Logging to stderr only ─────────────────────────────────────────
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();

    let args = Args::parse();

    if !args.auth_token.is_empty() {
        eprintln!(
            "gullbur-relay: --auth-token is retired: tokens on the command line are visible in process listings. Use --auth-token-file <0600 file> or GULLBUR_RELAY_AUTH_TOKEN."
        );
        std::process::exit(2);
    }

    if args.allowed_ids.trim().is_empty() {
        if !args.allow_all_origins {
            eprintln!(
                "gullbur-relay: refusing to start with an empty --allowed-ids allowlist; pass one or more extension ids or the explicit --allow-all-origins flag"
            );
            std::process::exit(2);
        }
    }
    let allowed_ids: Vec<String> = if args.allowed_ids.trim().is_empty() {
        Vec::new()
    } else {
        args.allowed_ids
            .split(',')
            .map(|id| id.trim().to_string())
            .collect()
    };
    if allowed_ids.iter().any(|id| id.is_empty()) {
        eprintln!("gullbur-relay: --allowed-ids must not contain empty entries");
        std::process::exit(2);
    }

    // Origin comes from the browser's argv, not the message JSON field.
    let effective_origin = match native_host::extract_browser_origin(
        &args.browser_args,
        &allowed_ids,
    ) {
        Some(origin) => {
            if !native_host::origin_allowed(&origin, &allowed_ids, args.allow_all_origins) {
                eprintln!(
                    "gullbur-relay: browser-provided origin {origin} is not allowed by --allowed-ids; refusing to start"
                );
                std::process::exit(2);
            }
            origin
        }
        None if args.allow_all_origins => "browser-origin-unspecified".to_string(),
        None => {
            eprintln!(
                "gullbur-relay: no browser-provided extension origin in argv; refusing to start (pass --allow-all-origins to override the allowlist check)"
            );
            std::process::exit(2);
        }
    };

    tracing::info!(
        "gullbur-relay starting — IPC {}, origin {}, {} allowed origin(s)",
        match &args.ipc_socket {
            Some(path) => format!("unix socket {}", path.display()),
            None => format!("port {}", args.ipc_port),
        },
        effective_origin,
        allowed_ids.len()
    );

    let token = match resolve_auth_token(&args) {
        Ok(token) => token,
        Err(error) => {
            tracing::error!("{error}");
            eprintln!("gullbur-relay: {error}");
            std::process::exit(1);
        }
    };

    // ── Connect to vault-core WebSocket (with retry) ──────────────────
    let ws_url = format!("ws://127.0.0.1:{}", args.ipc_port);
    match &args.ipc_socket {
        Some(path) => tracing::info!("Connecting to vault IPC unix socket at {}", path.display()),
        None => tracing::info!("Connecting to vault IPC at {ws_url}"),
    }

    let (mut ws_write, mut ws_read): (IpcSink, IpcStream) = {
        let mut attempts = 0u32;
        loop {
            let connected: Result<(IpcSink, IpcStream), String> =
                if let Some(path) = &args.ipc_socket {
                    match tokio::net::UnixStream::connect(path).await {
                        Ok(stream) => {
                            match tokio_tungstenite::client_async("ws://localhost/", stream).await {
                                Ok((ws, _resp)) => {
                                    let (w, r) = ws.split();
                                    let w: IpcSink = Box::new(w);
                                    let r: IpcStream = Box::new(r);
                                    Ok((w, r))
                                }
                                Err(e) => Err(format!("WebSocket handshake failed: {e}")),
                            }
                        }
                        Err(e) => Err(format!("unix socket connect failed: {e}")),
                    }
                } else {
                    match connect_async(&ws_url).await {
                        Ok((ws, _resp)) => {
                            let (w, r) = ws.split();
                            let w: IpcSink = Box::new(w);
                            let r: IpcStream = Box::new(r);
                            Ok((w, r))
                        }
                        Err(e) => Err(format!("{e}")),
                    }
                };
            match connected {
                Ok(c) => break c,
                Err(e) => {
                    attempts += 1;
                    if attempts > 50 {
                        tracing::error!("Failed to connect after {attempts} attempts: {e}");
                        std::process::exit(1);
                    }
                    tracing::warn!("IPC connection retry ({attempts}/50): {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    };

    // Send auth token for IPC. SECURITY (H5): never fall back to a hardcoded
    // dev token — that would let anyone authenticate as the relay.
    if let Err(e) = ws_write.send(Message::Text(token.into())).await {
        tracing::error!("Auth failed: {e}");
        std::process::exit(1);
    }
    tracing::info!("IPC authenticated");

    // Wrap write half in mutex for shared access
    let ws_write = Arc::new(AsyncMutex::new(ws_write));

    // In-flight caller-id ↔ internal-id map (bounded).
    let pending_requests = Arc::new(Mutex::new(PendingRequests::default()));
    let session_key_state = Arc::new(Mutex::new(SessionKeyState::default()));

    // Spawn task to forward WebSocket responses to stdout
    let pending_for_ws = Arc::clone(&pending_requests);
    let session_key_for_ws = Arc::clone(&session_key_state);
    let ws_to_stdout = tokio::spawn(async move {
        while let Some(msg) = ws_read.next().await {
            match msg {
                Ok(Message::Text(text)) => {
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                        if let Some(key) = native_host::parse_session_key_frame(&value) {
                            let mut state = session_key_for_ws
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            state.key = Some(key);
                            state.settled = true;
                            continue;
                        }
                        let session_key = {
                            let mut state = session_key_for_ws
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            if !state.settled {
                                state.settled = true;
                            }
                            state.key
                        };
                        let response = {
                            let mut pending = pending_for_ws
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            native_host::translate_ipc_response_with_key(
                                &value,
                                &mut pending,
                                session_key.as_ref(),
                            )
                        };
                        if let Some(response) = response {
                            native_host::write_response(&response).await;
                        }
                    }
                }
                Ok(Message::Close(_)) => {
                    tracing::info!("Vault IPC connection closed");
                    break;
                }
                Ok(_) => {} // Skip binary/ping/pong
                Err(e) => {
                    tracing::error!("WebSocket error: {e}");
                    break;
                }
            }
        }
    });

    // ── Main stdio loop ────────────────────────────────────────────────
    let mut request_counter: u64 = 0;
    let mut limiter = RateLimiter::new();

    loop {
        let msg: NativeMessage = match native_host::read_message().await {
            Some(m) => m,
            None => {
                tracing::info!("stdin closed, shutting down");
                break;
            }
        };

        request_counter = request_counter.saturating_add(1);
        let rpc_id = request_counter;
        let client_id = msg.id.clone().unwrap_or_else(|| serde_json::json!(rpc_id));

        // Security: rate-limit per validated browser origin. The origin was
        // checked against the allowlist at startup; the JSON `origin` field
        // is untrusted metadata and never used for authorization or keys.
        if let Err(e) = limiter.check(&effective_origin) {
            tracing::warn!("{e} for origin: {effective_origin}");
            let response = NativeResponse {
                id: client_id,
                result: None,
                error: Some(native_host::NativeError {
                    code: -32000,
                    message: e,
                }),
            };
            native_host::write_response(&response).await;
            continue;
        }

        // Route dApp method to vault IPC method (positional array params are
        // normalised to the vault handlers' named-object shape).
        let routed = match router::route(&msg.method, msg.params.unwrap_or(serde_json::Value::Null))
        {
            Some(r) => r,
            None => {
                let response = NativeResponse {
                    id: client_id,
                    result: None,
                    error: Some(native_host::NativeError {
                        code: -32601,
                        message: format!("Method not found: {}", msg.method),
                    }),
                };
                native_host::write_response(&response).await;
                continue;
            }
        };

        // Security: gate approval-required methods
        if routed.requires_approval {
            tracing::info!(
                "Blocked {} — requires user approval (no UI available in relay)",
                msg.method
            );
            let response = NativeResponse {
                id: client_id,
                result: None,
                error: Some(native_host::NativeError {
                    code: -32000,
                    message: format!(
                        "{} requires user approval — not available in relay mode",
                        msg.method
                    ),
                }),
            };
            native_host::write_response(&response).await;
            continue;
        }

        // Track the caller's id + method so the response can be mapped back.
        if let Err(error) = pending_requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(rpc_id, client_id.clone(), msg.method.clone())
        {
            let response = NativeResponse {
                id: client_id,
                result: None,
                error: Some(native_host::NativeError {
                    code: -32000,
                    message: error,
                }),
            };
            native_host::write_response(&response).await;
            continue;
        }

        // Build JSON-RPC request for vault-core, encrypting it when a session
        // key was negotiated with the vault IPC server.
        let rpc_request = serde_json::json!({
            "jsonrpc": "2.0",
            "method": routed.vault_method,
            "params": routed.params,
            "id": rpc_id,
        });
        let frame = match wait_for_session_key(&session_key_state).await {
            Some(key) => match native_host::encrypt_request_frame(&rpc_request, &key) {
                Ok(frame) => frame,
                Err(error) => {
                    tracing::error!("Failed to encrypt vault IPC request: {error}");
                    pending_requests
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .take(rpc_id);
                    let response = NativeResponse {
                        id: client_id,
                        result: None,
                        error: Some(native_host::NativeError {
                            code: -32000,
                            message: format!("Vault IPC encryption failed: {error}"),
                        }),
                    };
                    native_host::write_response(&response).await;
                    continue;
                }
            },
            None => rpc_request,
        };

        // Forward to vault-core via WebSocket
        tracing::debug!("→ vault: {} (id={rpc_id})", routed.vault_method);
        if let Err(e) = ws_write
            .lock()
            .await
            .send(Message::Text(frame.to_string().into()))
            .await
        {
            tracing::error!("Failed to send to vault IPC: {e}");
            pending_requests
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take(rpc_id);
            let response = NativeResponse {
                id: client_id,
                result: None,
                error: Some(native_host::NativeError {
                    code: -32000,
                    message: "Vault IPC connection error".into(),
                }),
            };
            native_host::write_response(&response).await;
            break;
        }
    }

    // Cleanup
    ws_to_stdout.abort();
    tracing::info!("gullbur-relay shutting down");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_file(tag: &str, contents: &str, mode: u32) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "gullbur-relay-token-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write temp token");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("chmod token file");
        path
    }

    #[test]
    fn token_file_requires_0600_and_rejects_symlink() {
        let ok = temp_file("ok", "abc123\n", 0o600);
        assert_eq!(read_token_file(&ok).expect("0600 token"), "abc123");

        let loose = temp_file("loose", "abc123\n", 0o644);
        let err = read_token_file(&loose).expect_err("0644 token must be refused");
        assert!(err.contains("0600"), "err: {err}");

        let link = ok.with_file_name(format!(
            "gullbur-relay-token-link-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::os::unix::fs::symlink(&ok, &link).expect("symlink");
        let err = read_token_file(&link).expect_err("symlink token must be refused");
        assert!(err.contains("symlink"), "err: {err}");

        let _ = std::fs::remove_file(&ok);
        let _ = std::fs::remove_file(&loose);
        let _ = std::fs::remove_file(&link);
    }
}
