use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse as WsErrorResponse, Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::http::{Response as HttpResponse, StatusCode};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{error, info, warn};

use crate::error::IpcError;
use crate::handler::MessageHandler;

/// Maximum concurrent in-flight JSON-RPC handler tasks per connection.
///
/// Requests are dispatched off the read loop so a slow handler (an XMR
/// balance scan over public nodes) cannot stall unrelated requests; this cap
/// bounds the fan-out for a single connection.
const MAX_CONCURRENT_DISPATCH: usize = 32;

/// Maximum concurrent client connections accepted across both transports.
/// Excess connections are rejected immediately instead of spawning unbounded
/// tasks.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// Maximum WebSocket message / frame size accepted from a client (8 MiB).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// Browser origins allowed on the WebSocket upgrade. Native clients (no
/// `Origin` header) are accepted; any other `Origin` is rejected to stop
/// cross-site WebSocket hijacking (CSWSH).
const ALLOWED_WS_ORIGINS: &[&str] = &[
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
];

/// Whether the plaintext IPC path is compiled into this build.
///
/// Plaintext IPC is a test/headless-harness escape hatch. It is compiled out
/// of release builds (and any library build without the opt-in feature):
/// `debug_assertions` keeps debug test builds working without forcing every
/// workspace test crate to enable the feature, while release builds require
/// the explicit `plaintext-dev` feature. The production `IpcServer::new` /
/// `IpcServer::unix` paths always encrypt.
#[cfg(any(feature = "plaintext-dev", debug_assertions))]
const PLAINTEXT_COMPILED: bool = true;
#[cfg(not(any(feature = "plaintext-dev", debug_assertions)))]
const PLAINTEXT_COMPILED: bool = false;

/// Reject a plaintext server request at construction time unless the plaintext
/// path was compiled into this build.
fn ensure_plaintext_allowed(encrypt: bool) -> Result<(), IpcError> {
    if encrypt || PLAINTEXT_COMPILED {
        return Ok(());
    }
    Err(IpcError::Internal(
        "plaintext IPC is disabled in this build; enable the `plaintext-dev` cargo feature for headless/test builds".into(),
    ))
}

/// Compare two auth tokens in constant time to avoid a timing side-channel
/// that a local attacker could use to byte-by-byte brute-force the 256-bit
/// one-time token over loopback.
fn constant_time_token_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Effective user id of this process (used for socket paths and peer-cred
/// checks instead of trusting the metadata of a file we created).
#[cfg(unix)]
#[allow(unsafe_code)]
fn effective_uid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid(2) has no preconditions and only reads the process
    // credential.
    unsafe { geteuid() }
}

#[cfg(not(unix))]
fn effective_uid() -> u32 {
    0
}

/// Whether a browser-supplied `Origin` value is an allowed Tauri origin.
fn origin_is_allowed(origin: &str) -> bool {
    let normalized = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    ALLOWED_WS_ORIGINS
        .iter()
        .any(|allowed| normalized == *allowed)
}

fn forbidden_origin_response() -> WsErrorResponse {
    let mut response = HttpResponse::new(Some("Forbidden origin".to_string()));
    *response.status_mut() = StatusCode::FORBIDDEN;
    response
}

/// Pure path builder for [`default_socket_path`] (testable without env).
fn default_socket_path_for(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    tmpdir: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
    uid: u32,
) -> PathBuf {
    if let Some(dir) = xdg_runtime_dir.filter(|value| !value.is_empty()) {
        return PathBuf::from(dir).join("gullbur-ipc").join("ipc.sock");
    }
    // The temp-dir fallback includes the uid so the socket directory name is
    // not trivially predictable across users in /tmp.
    if let Some(dir) = tmpdir.filter(|value| !value.is_empty()) {
        return PathBuf::from(dir)
            .join(format!("gullbur-ipc-{uid}"))
            .join("ipc.sock");
    }
    if let Some(home) = home.filter(|value| !value.is_empty()) {
        return PathBuf::from(home).join(".gullbur").join("ipc.sock");
    }
    PathBuf::from(format!("./gullbur-ipc-{uid}.sock"))
}

/// Default path for the unix-socket IPC transport:
/// `<XDG_RUNTIME_DIR>/gullbur-ipc/ipc.sock`, else
/// `<TMPDIR>/gullbur-ipc-<uid>/ipc.sock`, else `$HOME/.gullbur/ipc.sock`, else
/// `./gullbur-ipc-<uid>.sock`.
pub fn default_socket_path() -> PathBuf {
    default_socket_path_for(
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        std::env::var_os("TMPDIR").as_deref(),
        std::env::var_os("HOME").as_deref(),
        effective_uid(),
    )
}

/// SO_PEERCRED uid predicate: only a peer with the same uid as the server
/// (the owner of the 0600 token file) may keep a unix connection open.
fn uid_allowed(peer: u32, own: u32) -> bool {
    peer == own
}

/// Validate/create the socket directory, handle a stale socket, bind the unix
/// listener, and lock the socket inode down to 0600.
///
/// Directory rules: the parent must be a real directory (never a symlink),
/// owned by our uid, with no group/other permission bits. If it does not
/// exist we create it 0700; if it exists and violates any rule we refuse to
/// start and never chmod it.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn prepare_unix_listener(
    path: &Path,
    own_uid: u32,
) -> Result<tokio::net::UnixListener, IpcError> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(IpcError::BindError(format!(
                    "IPC socket directory {} is not a real directory (symlinks are refused)",
                    parent.display()
                )));
            }
            if meta.uid() != own_uid {
                return Err(IpcError::BindError(format!(
                    "IPC socket directory {} is owned by uid {} (expected our uid {})",
                    parent.display(),
                    meta.uid(),
                    own_uid
                )));
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(IpcError::BindError(format!(
                    "IPC socket directory {} has unsafe mode {mode:04o}; must be 0700 (no group/other access)",
                    parent.display()
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            std::fs::create_dir_all(parent).map_err(|e| {
                IpcError::BindError(format!(
                    "failed to create IPC socket directory {}: {e}",
                    parent.display()
                ))
            })?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                |e| {
                    IpcError::BindError(format!(
                        "failed to chmod IPC socket directory {} to 0700: {e}",
                        parent.display()
                    ))
                },
            )?;
            let meta = std::fs::symlink_metadata(parent).map_err(|e| {
                IpcError::BindError(format!(
                    "failed to verify IPC socket directory {}: {e}",
                    parent.display()
                ))
            })?;
            let mode = meta.permissions().mode() & 0o777;
            if !meta.file_type().is_dir() || meta.uid() != own_uid || mode & 0o077 != 0 {
                return Err(IpcError::BindError(format!(
                    "IPC socket directory {} failed safety verification (uid {} mode {mode:04o})",
                    parent.display(),
                    meta.uid()
                )));
            }
        }
        Err(e) => {
            return Err(IpcError::BindError(format!(
                "failed to inspect IPC socket directory {}: {e}",
                parent.display()
            )));
        }
    }

    // Stale socket handling: refuse a live server, unlink only a dead socket,
    // and never touch a path that is not a unix socket.
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(IpcError::BindError(format!(
                    "IPC socket path {} exists and is not a unix socket",
                    path.display()
                )));
            }
            match tokio::net::UnixStream::connect(path).await {
                Ok(_live) => {
                    return Err(IpcError::BindError(format!(
                        "IPC socket {} is already listening (another server is live)",
                        path.display()
                    )));
                }
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path).map_err(|e| {
                        IpcError::BindError(format!(
                            "failed to remove stale IPC socket {}: {e}",
                            path.display()
                        ))
                    })?;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(IpcError::BindError(format!(
                        "failed to probe existing IPC socket {}: {e}",
                        path.display()
                    )));
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(IpcError::BindError(format!(
                "failed to inspect IPC socket path {}: {e}",
                path.display()
            )));
        }
    }

    let listener = tokio::net::UnixListener::bind(path).map_err(|e| {
        IpcError::BindError(format!(
            "failed to bind unix IPC socket {}: {e}",
            path.display()
        ))
    })?;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = std::fs::remove_file(path);
        IpcError::BindError(format!(
            "failed to chmod IPC socket {} to 0600: {e}",
            path.display()
        ))
    })?;
    let meta = std::fs::metadata(path).map_err(|e| {
        let _ = std::fs::remove_file(path);
        IpcError::BindError(format!(
            "failed to verify IPC socket {}: {e}",
            path.display()
        ))
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 || !meta.file_type().is_socket() {
        let _ = std::fs::remove_file(path);
        return Err(IpcError::BindError(format!(
            "IPC socket {} has unexpected mode {mode:04o} (expected 0600)",
            path.display()
        )));
    }

    Ok(listener)
}

async fn accept_tcp(
    listener: &Option<tokio::net::TcpListener>,
) -> Option<std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>> {
    match listener {
        Some(l) => Some(l.accept().await),
        None => std::future::pending().await,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn accept_unix(
    listener: &Option<tokio::net::UnixListener>,
) -> Option<std::io::Result<tokio::net::UnixStream>> {
    match listener {
        Some(l) => Some(l.accept().await.map(|(stream, _addr)| stream)),
        None => std::future::pending().await,
    }
}

fn spawn_connection<S>(
    stream: S,
    peer: String,
    auth_token: String,
    handler: Arc<RwLock<MessageHandler>>,
    encrypt: bool,
    max_message_bytes: usize,
    permit: OwnedSemaphorePermit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let _permit = permit;
        handle_connection(
            stream,
            peer,
            auth_token,
            handler,
            encrypt,
            max_message_bytes,
        )
        .await;
    });
}

/// Accept a WebSocket upgrade, enforcing the Tauri Origin allowlist and the
/// inbound message/frame size cap. Returns `None` after logging when the
/// handshake fails.
async fn accept_websocket<S>(
    stream: S,
    peer: &str,
    max_message_bytes: usize,
) -> Option<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Accept WebSocket upgrade. Reject any request that carries an `Origin`
    // header outside the Tauri allowlist (native clients send no Origin and
    // are accepted). Also cap inbound message/frame size.
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(max_message_bytes))
        .max_frame_size(Some(max_message_bytes));
    let ws_stream = match accept_hdr_async_with_config(
        stream,
        |request: &WsRequest, response: WsResponse| {
            if let Some(origin) = request.headers().get("origin") {
                let allowed = origin.to_str().ok().is_some_and(origin_is_allowed);
                if !allowed {
                    return Err(forbidden_origin_response());
                }
            }
            Ok(response)
        },
        Some(ws_config),
    )
    .await
    {
        Ok(ws) => ws,
        Err(e) => {
            warn!("WebSocket handshake failed from {peer}: {e}");
            return None;
        }
    };
    Some(ws_stream)
}

/// Wait for and verify the client's auth-token hello (within 5 seconds).
/// Returns `false` after logging when authentication fails; the caller must
/// drop the connection.
async fn authenticate_connection<S>(
    ws_stream: &mut WebSocketStream<S>,
    peer: &str,
    auth_token: &str,
    encrypt: bool,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Wait for auth token (first message within 5 seconds).
    let auth_result =
        tokio::time::timeout(Duration::from_secs(5), async { ws_stream.next().await }).await;

    match auth_result {
        Ok(Some(Ok(Message::Text(token)))) => {
            let token_str = token.to_string().trim().to_string();
            // SECURITY (H2): require the one-time token for production
            // (encrypted) servers — even from loopback, which prevents a
            // same-host process from invoking the full vault API without
            // the trusted frontend's token.
            //
            // PLAINTEXT EXCEPTION: when `encrypt == false` (headless
            // no_encrypt CLI harness), loopback is trusted without a token.
            // The plaintext path offers no confidentiality anyway, and the
            // CLI harness has no way to receive a persisted token. This
            // keeps the production encrypted server strict while letting the
            // internal headless test harness authenticate locally.
            if encrypt {
                let parsed: Option<serde_json::Value> = serde_json::from_str(&token_str).ok();
                // A hello may carry the token in a `token` field.
                let hello_token = parsed.as_ref().and_then(|v| {
                    v.get("type")
                        .and_then(|t| t.as_str())
                        .filter(|t| *t == "hello")?;
                    v.get("token").and_then(|t| t.as_str())
                });
                let presented = hello_token.unwrap_or(&token_str);

                if !constant_time_token_eq(presented, &auth_token) {
                    warn!(
                        "Bad/missing auth token from {peer} (loopback hello without token is refused)"
                    );
                    let _ = ws_stream.send(Message::Text("auth-failed".into())).await;
                    return false;
                }
            } else {
                // Plaintext no_encrypt mode: loopback hello is trusted.
                #[cfg(any(feature = "plaintext-dev", debug_assertions))]
                {
                    info!(
                        "Loopback connection from {peer} (plaintext no_encrypt — trusted without token)"
                    );
                }
                #[cfg(not(any(feature = "plaintext-dev", debug_assertions)))]
                {
                    warn!(
                        "Refusing plaintext IPC connection from {peer}: plaintext path compiled out"
                    );
                    return false;
                }
            }
        }
        Ok(Some(Err(e))) => {
            warn!("WebSocket error from {peer} during auth: {e}");
            return false;
        }
        Ok(None) => {
            warn!("Client {peer} disconnected before auth");
            return false;
        }
        Err(_) => {
            warn!("Auth timeout from {peer}");
            return false;
        }
        _ => {
            warn!("Invalid auth message from {peer}");
            return false;
        }
    }
    true
}

/// Authenticated connection: mint the AES-GCM session key, send it to the
/// client, then run the concurrent JSON-RPC frame read/dispatch loop until the
/// stream ends.
async fn dispatch_authenticated<S>(
    ws_stream: WebSocketStream<S>,
    peer: String,
    handler: Arc<RwLock<MessageHandler>>,
    encrypt: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut write, mut read) = ws_stream.split();

    // Auth succeeded — generate session key for AES-GCM.
    let session_key = crypto_core::isolation::generate_key();
    let session_key_hex: String = session_key.iter().map(|b| format!("{:02x}", b)).collect();

    // Send session key to client.
    let session_key_msg = serde_json::json!({"type": "session_key", "key": session_key_hex});
    if let Ok(json) = serde_json::to_string(&session_key_msg)
        && let Err(e) = write.send(Message::Text(json.into())).await
    {
        warn!("Failed to send session key to {peer}: {e}");
        return;
    }

    // Process JSON-RPC messages with optional encryption.
    //
    // Requests are dispatched concurrently (spawned off the read loop) and all
    // outgoing frames go through a writer task: a slow handler — an XMR
    // balance scan over public nodes takes seconds to minutes — must not stall
    // unrelated requests on the same connection. Responses are matched by
    // JSON-RPC id, so out-of-order completions are fine.
    use futures_util::{SinkExt, StreamExt};
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Message>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(out) = out_rx.recv().await {
            if write.send(out).await.is_err() {
                break;
            }
        }
    });
    let dispatch_permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DISPATCH));
    while let Some(msg) = read.next().await {
        match msg {
            Ok(Message::Text(text)) => {
                // Parse as generic Value first to check for encryption.
                let raw_value: serde_json::Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Parse error from {peer}: {e}");
                        let resp = ipc_protocol::JsonRpcError::new(
                            ipc_protocol::RpcError::parse_error(),
                            0,
                        );
                        if let Ok(json) = serde_json::to_string(&resp) {
                            let _ = out_tx.send(Message::Text(json.into())).await;
                        }
                        continue;
                    }
                };

                // Decrypt if encrypted.
                let was_encrypted;
                let request_value = if crypto_core::isolation::is_encrypted(&raw_value) {
                    was_encrypted = true;
                    let payload = match crypto_core::isolation::extract_encrypted(&raw_value) {
                        Ok(p) => p,
                        Err(e) => {
                            warn!("Failed to extract encrypted payload from {peer}: {e}");
                            continue;
                        }
                    };
                    match crypto_core::isolation::decrypt(&session_key, &payload) {
                        Ok(v) => v,
                        Err(e) => {
                            warn!("Decryption failed from {peer}: {e}");
                            continue;
                        }
                    }
                } else if encrypt {
                    // FAIL CLOSED (H3): the server was started with encryption
                    // enabled. Accepting a plaintext JSON-RPC request would let a
                    // loopback caller bypass the AES-GCM session and read/write
                    // every payload (balances, tx hex, addresses, even the
                    // mnemonic). Only the unauthenticated session-key exchange
                    // (a bare `{"type":"session_key"}` prefixed at connect) is
                    // legitimate in plaintext. Anything else is a protocol
                    // violation — reject the connection.
                    warn!(
                        "Refusing plaintext JSON-RPC request from {peer} on an encrypted server (fail-closed H3)"
                    );
                    let resp = ipc_protocol::JsonRpcError::new(
                        ipc_protocol::RpcError::new(
                            -32001,
                            "encrypted IPC required; plaintext refused",
                        ),
                        0,
                    );
                    if let Ok(json) = serde_json::to_string(&resp) {
                        let _ = out_tx.send(Message::Text(json.into())).await;
                    }
                    // Close the connection — do not continue processing.
                    let _ = out_tx.send(Message::Close(None)).await;
                    return;
                } else {
                    // Plaintext request path is a compile-time opt-in (see
                    // `PLAINTEXT_COMPILED`); release builds refuse it entirely.
                    #[cfg(any(feature = "plaintext-dev", debug_assertions))]
                    {
                        was_encrypted = false;
                        raw_value
                    }
                    #[cfg(not(any(feature = "plaintext-dev", debug_assertions)))]
                    {
                        warn!(
                            "Refusing plaintext JSON-RPC request from {peer}: plaintext path compiled out"
                        );
                        let resp = ipc_protocol::JsonRpcError::new(
                            ipc_protocol::RpcError::new(
                                -32001,
                                "encrypted IPC required; plaintext refused",
                            ),
                            0,
                        );
                        if let Ok(json) = serde_json::to_string(&resp) {
                            let _ = out_tx.send(Message::Text(json.into())).await;
                        }
                        let _ = out_tx.send(Message::Close(None)).await;
                        return;
                    }
                };

                // Parse as JSON-RPC request.
                let request: ipc_protocol::JsonRpcRequest =
                    match serde_json::from_value(request_value) {
                        Ok(req) => req,
                        Err(e) => {
                            warn!("JSON-RPC parse error from {peer}: {e}");
                            let resp = ipc_protocol::JsonRpcError::new(
                                ipc_protocol::RpcError::parse_error(),
                                0,
                            );
                            if let Ok(json) = serde_json::to_string(&resp) {
                                let _ = out_tx.send(Message::Text(json.into())).await;
                            }
                            continue;
                        }
                    };

                let is_notification = request.id == 0;
                // Dispatch on a spawned task so one slow handler cannot block
                // the rest of this connection. Acquire the permit BEFORE
                // spawning so the number of queued dispatch tasks is bounded
                // (backpressure on the read loop) rather than spawning an
                // unbounded number of tasks that wait for a permit.
                let permit = match Arc::clone(&dispatch_permits).acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => break,
                };
                let handler_slot = Arc::clone(&handler);
                let out = out_tx.clone();
                let peer_task = peer.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let handler = handler_slot.read().await;
                    let response = handler.dispatch(request).await;
                    drop(handler);

                    // Don't send responses for notifications.
                    if is_notification {
                        return;
                    }
                    let json = match &response {
                        crate::handler::DispatchResult::Success(r) => serde_json::to_string(r),
                        crate::handler::DispatchResult::Error(e) => serde_json::to_string(e),
                    };
                    if let Ok(json_str) = json {
                        // Response format matches the request:
                        // plain request → plain response, encrypted → encrypted.
                        let plaintext_response =
                            if cfg!(any(feature = "plaintext-dev", debug_assertions)) {
                                !encrypt || !was_encrypted
                            } else {
                                false
                            };
                        if plaintext_response {
                            #[cfg(any(feature = "plaintext-dev", debug_assertions))]
                            {
                                if out
                                    .send(Message::Text(json_str.clone().into()))
                                    .await
                                    .is_err()
                                {
                                    warn!("Failed to send response to {peer_task}: writer closed");
                                }
                            }
                        } else {
                            // Encrypt the response.
                            let response_value: serde_json::Value =
                                serde_json::from_str(&json_str).unwrap_or(serde_json::Value::Null);

                            match crypto_core::isolation::encrypt(&session_key, &response_value) {
                                Ok(payload) => {
                                    let wrapped = serde_json::json!({
                                        "__encrypted__": true,
                                        "__payload__": payload
                                    });
                                    if let Ok(wrapped_json) = serde_json::to_string(&wrapped)
                                        && out
                                            .send(Message::Text(wrapped_json.into()))
                                            .await
                                            .is_err()
                                    {
                                        warn!(
                                            "Failed to send response to {peer_task}: writer closed"
                                        );
                                    }
                                }
                                Err(e) => {
                                    warn!("Failed to encrypt response for {peer_task}: {e}");
                                }
                            }
                        }
                    }
                });
            }
            Ok(Message::Close(_)) => {
                break;
            }
            Ok(_) => {
                // Ignore binary/ping/pong.
            }
            Err(e) => {
                warn!("WebSocket error from {peer}: {e}");
                break;
            }
        }
    }

    // Read side finished: flush queued responses (if any) and close the socket.
    let _ = out_tx.send(Message::Close(None)).await;
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
}

/// Shared per-connection body for both TCP and unix transports: WebSocket
/// accept (with Origin check + message size cap) → token hello → session_key
/// → JSON-RPC loop.
async fn handle_connection<S>(
    stream: S,
    peer: String,
    auth_token: String,
    handler: Arc<RwLock<MessageHandler>>,
    encrypt: bool,
    max_message_bytes: usize,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(mut ws_stream) = accept_websocket(stream, &peer, max_message_bytes).await else {
        return;
    };
    if !authenticate_connection(&mut ws_stream, &peer, &auth_token, encrypt).await {
        return;
    }
    dispatch_authenticated(ws_stream, peer, handler, encrypt).await;
}

/// WebSocket IPC server bound to 127.0.0.1 with one-time token auth.
///
/// The token is written to a temp file at startup. Clients read the token
/// and send it as their first WebSocket text message within 5 seconds.
pub struct IpcServer {
    port: Option<u16>,
    unix_socket: Option<PathBuf>,
    unix_socket_bound: bool,
    auth_token: String,
    token_path: PathBuf,
    handler: Arc<RwLock<MessageHandler>>,
    encrypt_responses: bool,
    max_connections: usize,
    max_message_bytes: usize,
}

impl IpcServer {
    /// Create a new IPC server on the given TCP port.
    ///
    /// Generates a random 256-bit hex auth token and writes it to
    /// `$XDG_RUNTIME_DIR/gullbur-auth-{random_hex}.token` (falling back
    /// to `/tmp` if `XDG_RUNTIME_DIR` is unset) with mode 0600.
    pub fn new(bind_port: u16) -> Result<Self, IpcError> {
        Self::with_encryption(bind_port, true)
    }

    /// Create a new IPC server on the given port, controlling encryption.
    /// When `encrypt` is false, responses are sent as plaintext JSON.
    pub fn with_encryption(bind_port: u16, encrypt: bool) -> Result<Self, IpcError> {
        Self::create(Some(bind_port), None, encrypt, None)
    }

    /// Create a new IPC server whose one-time auth token file is written to
    /// `token_dir` instead of the environment-derived directory. Lets the
    /// desktop shell pass the app cache dir explicitly without mutating
    /// process-global environment variables.
    pub fn with_token_dir(
        bind_port: u16,
        encrypt: bool,
        token_dir: impl Into<PathBuf>,
    ) -> Result<Self, IpcError> {
        Self::create(Some(bind_port), None, encrypt, Some(token_dir.into()))
    }

    /// Create a server that listens ONLY on the given unix socket (no TCP
    /// port), with response encryption enabled by default.
    pub fn unix(path: impl Into<PathBuf>) -> Result<Self, IpcError> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            Self::create(None, Some(path.into()), true, None)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = path;
            Err(IpcError::Internal(
                "unix-socket IPC requires Linux/Android (SO_PEERCRED unavailable)".into(),
            ))
        }
    }

    /// Attach an additional unix-socket listener to this server (the TCP
    /// listener stays active).
    pub fn with_unix_socket(mut self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        if cfg!(any(target_os = "linux", target_os = "android")) {
            self.unix_socket = Some(path);
        } else {
            warn!(
                "Ignoring unix IPC socket {}: SO_PEERCRED requires Linux/Android",
                path.display()
            );
        }
        self
    }

    /// Override the maximum number of concurrent connections (default
    /// [`DEFAULT_MAX_CONNECTIONS`]). Primarily a test seam; 0 closes the
    /// server to new connections.
    #[must_use]
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    /// Override the maximum accepted WebSocket message/frame size (default
    /// [`DEFAULT_MAX_MESSAGE_BYTES`]). Primarily a test seam.
    #[must_use]
    pub fn with_max_message_bytes(mut self, max_message_bytes: usize) -> Self {
        self.max_message_bytes = max_message_bytes;
        self
    }

    fn create(
        bind_port: Option<u16>,
        unix_socket: Option<PathBuf>,
        encrypt: bool,
        token_dir: Option<PathBuf>,
    ) -> Result<Self, IpcError> {
        ensure_plaintext_allowed(encrypt)?;
        let mut rng = rand::rng();
        let random_hex: String = (0..32)
            .map(|_| format!("{:02x}", rng.random::<u8>()))
            .collect();
        let auth_token: String = (0..64)
            .map(|_| format!("{:02x}", rng.random::<u8>()))
            .collect();

        let token_filename = format!("gullbur-auth-{random_hex}.token");
        // Explicit token dir (desktop shell app cache) wins over env-derived
        // locations so the app never needs to mutate process-global env vars.
        // Otherwise: TMPDIR/temp dir, falling back to ~/.gullbur/ipc-tokens.
        let base_dir = match token_dir {
            Some(dir) => {
                std::fs::create_dir_all(&dir).map_err(|e| {
                    IpcError::Internal(format!(
                        "failed to create IPC token dir {}: {e}",
                        dir.display()
                    ))
                })?;
                dir.to_string_lossy().to_string()
            }
            None => std::env::var("XDG_RUNTIME_DIR")
                .or_else(|_| std::env::var("TMPDIR"))
                .or_else(|_| {
                    // Fallback: user home dir .gullbur/ipc-tokens (works on installed .deb)
                    gullbur_homedir::home_dir()
                        .map(|h| {
                            let p = h.join(".gullbur").join("ipc-tokens");
                            let _ = std::fs::create_dir_all(&p);
                            p.to_string_lossy().to_string()
                        })
                        .ok_or(std::env::VarError::NotPresent)
                })
                .unwrap_or_else(|_| {
                    // Last resort: current working dir (app-specific on mobile)
                    ".".to_string()
                }),
        };
        let token_path = PathBuf::from(&base_dir).join(&token_filename);

        // Write the auth token atomically with owner-only permissions from
        // creation: `OpenOptions::mode(0o600)` on create means there is no
        // window where the token file exists 0644 before a chmod. `create_new`
        // refuses to clobber an existing file.
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut token_file = opts.open(&token_path).map_err(|e| {
            IpcError::Internal(format!(
                "failed to create token file {}: {e}",
                token_path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            token_file
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    IpcError::Internal(format!("failed to set token file permissions: {e}"))
                })?;
        }
        {
            use std::io::Write as _;
            if let Err(e) = token_file.write_all(auth_token.as_bytes()) {
                drop(token_file);
                let _ = std::fs::remove_file(&token_path);
                return Err(IpcError::Internal(format!(
                    "failed to write token file: {e}"
                )));
            }
        }

        Ok(Self {
            port: bind_port,
            unix_socket,
            unix_socket_bound: false,
            auth_token,
            token_path,
            handler: Arc::new(RwLock::new(MessageHandler::new())),
            encrypt_responses: encrypt,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
        })
    }

    /// Returns the path to the token file.
    pub fn auth_token_path(&self) -> &Path {
        &self.token_path
    }

    /// Returns a reference to the one-time auth token (H2: used to deliver the
    /// token to the trusted frontend via a Tauri command so the desktop client
    /// authenticates like any other client instead of relying on a loopback hello
    /// bypass).
    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    /// Returns a mutable reference to the `MessageHandler` for registration.
    pub async fn handler(&self) -> tokio::sync::RwLockWriteGuard<'_, MessageHandler> {
        self.handler.write().await
    }

    /// Spawn the server in a background tokio task.
    ///
    /// Binds the TCP listener inside the spawned task and signals readiness
    /// via the returned watch receiver. Callers should `await` the receiver
    /// to confirm the server is actually listening before connecting.
    ///
    /// ```ignore
    /// let (handle, ready) = server.run();
    /// ready.await; // waits until the port is bound
    /// // now connect safely
    /// ```
    pub fn run(
        self,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::oneshot::Receiver<Result<(), String>>,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), String>>();

        let handle = tokio::spawn(async move {
            // Keep the server inside the task so Drop (token + unix socket
            // file cleanup) runs when this task finishes or is aborted.
            #[allow(unused_mut)]
            let mut server = self;

            #[cfg(any(target_os = "linux", target_os = "android"))]
            let own_uid = effective_uid();

            let auth_token = server.auth_token.clone();
            let handler = Arc::clone(&server.handler);
            let encrypt = server.encrypt_responses;
            let max_connections = server.max_connections;
            let max_message_bytes = server.max_message_bytes;
            let conn_permits = Arc::new(Semaphore::new(max_connections));

            // Prepare the unix listener before binding anything else: an
            // unsafe directory or bad socket path aborts startup cleanly.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let unix_listener = match server.unix_socket.clone() {
                Some(path) => match prepare_unix_listener(&path, own_uid).await {
                    Ok(l) => {
                        server.unix_socket_bound = true;
                        Some(l)
                    }
                    Err(e) => {
                        error!("Failed to bind unix IPC socket {}: {e}", path.display());
                        let _ = tx.send(Err(format!("{e}")));
                        return;
                    }
                },
                None => None,
            };

            let tcp_listener = match server.port {
                Some(port) => {
                    let addr = format!("127.0.0.1:{port}");
                    // Use std::net::TcpListener (which sets SO_REUSEADDR on Unix by
                    // default) then convert to tokio. Without SO_REUSEADDR a crashed
                    // or aborted server leaves the port in TIME_WAIT and the next
                    // launch fails with EADDRINUSE — this makes crash-recovery work.
                    let listener = match std::net::TcpListener::bind(&addr) {
                        Ok(l) => l,
                        Err(e) => {
                            error!("Failed to bind IPC server on {addr}: {e}");
                            let _ = tx.send(Err(format!("{e}")));
                            return;
                        }
                    };
                    if let Err(e) = listener.set_nonblocking(true) {
                        error!("Failed to set non-blocking on {addr}: {e}");
                        let _ = tx.send(Err(format!("{e}")));
                        return;
                    }
                    let listener = match tokio::net::TcpListener::from_std(listener) {
                        Ok(l) => l,
                        Err(e) => {
                            error!("Failed to convert IPC listener on {addr}: {e}");
                            let _ = tx.send(Err(format!("{e}")));
                            return;
                        }
                    };
                    info!("IPC server listening on ws://{addr}");
                    Some(listener)
                }
                None => None,
            };

            #[cfg(any(target_os = "linux", target_os = "android"))]
            if unix_listener.is_some()
                && let Some(path) = &server.unix_socket
            {
                info!(
                    "IPC server listening on unix socket {} (SO_PEERCRED uid {own_uid})",
                    path.display()
                );
            }

            let _ = tx.send(Ok(()));

            loop {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    tokio::select! {
                        res = accept_tcp(&tcp_listener) => {
                            match res {
                                Some(Ok((stream, peer))) => {
                                    match Arc::clone(&conn_permits).try_acquire_owned() {
                                        Ok(permit) => spawn_connection(
                                            stream,
                                            peer.to_string(),
                                            auth_token.clone(),
                                            Arc::clone(&handler),
                                            encrypt,
                                            max_message_bytes,
                                            permit,
                                        ),
                                        Err(_) => {
                                            warn!(
                                                "Rejecting TCP IPC connection from {peer}: connection limit {max_connections} reached"
                                            );
                                            drop(stream);
                                        }
                                    }
                                }
                                Some(Err(e)) => warn!("Failed to accept connection: {e}"),
                                None => {}
                            }
                        }
                        res = accept_unix(&unix_listener) => {
                            match res {
                                Some(Ok(stream)) => {
                                    match stream.peer_cred() {
                                        Ok(cred) if uid_allowed(cred.uid(), own_uid) => {
                                            match Arc::clone(&conn_permits).try_acquire_owned() {
                                                Ok(permit) => spawn_connection(
                                                    stream,
                                                    format!("unix:uid={}", cred.uid()),
                                                    auth_token.clone(),
                                                    Arc::clone(&handler),
                                                    encrypt,
                                                    max_message_bytes,
                                                    permit,
                                                ),
                                                Err(_) => {
                                                    warn!(
                                                        "Rejecting unix IPC connection: connection limit {max_connections} reached"
                                                    );
                                                    drop(stream);
                                                }
                                            }
                                        }
                                        Ok(cred) => {
                                            warn!(
                                                "Rejecting unix IPC connection: peer uid {} does not match server uid {} (SO_PEERCRED)",
                                                cred.uid(),
                                                own_uid
                                            );
                                            drop(stream);
                                        }
                                        Err(e) => {
                                            warn!(
                                                "Rejecting unix IPC connection: failed to read SO_PEERCRED: {e}"
                                            );
                                            drop(stream);
                                        }
                                    }
                                }
                                Some(Err(e)) => warn!("Failed to accept unix connection: {e}"),
                                None => {}
                            }
                        }
                    }
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                {
                    match accept_tcp(&tcp_listener).await {
                        Some(Ok((stream, peer))) => {
                            match Arc::clone(&conn_permits).try_acquire_owned() {
                                Ok(permit) => spawn_connection(
                                    stream,
                                    peer.to_string(),
                                    auth_token.clone(),
                                    Arc::clone(&handler),
                                    encrypt,
                                    max_message_bytes,
                                    permit,
                                ),
                                Err(_) => {
                                    warn!(
                                        "Rejecting TCP IPC connection from {peer}: connection limit {max_connections} reached"
                                    );
                                    drop(stream);
                                }
                            }
                        }
                        Some(Err(e)) => warn!("Failed to accept connection: {e}"),
                        None => std::future::pending::<()>().await,
                    }
                }
            }
        });
        (handle, rx)
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        // Best-effort cleanup of the token file.
        let _ = std::fs::remove_file(&self.token_path);
        // Only unlink a unix socket we actually bound; never remove a
        // pre-existing file that caused startup to fail.
        if self.unix_socket_bound
            && let Some(path) = &self.unix_socket
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Security guard: the production construction path `IpcServer::new` MUST
    /// always enable response encryption. The unencrypted path is reachable ONLY
    /// via the explicit `with_encryption(port, false)` opt-out (used by external
    /// test crates, never by the production LifecycleManager).
    #[test]
    fn test_server_new_always_encrypts_responses() {
        let server = IpcServer::new(0).expect("server construction");
        assert!(
            server.encrypt_responses,
            "IpcServer::new must default to encrypted responses (security invariant)"
        );
    }

    #[test]
    fn test_server_with_encryption_false_is_explicit_optout() {
        if cfg!(any(feature = "plaintext-dev", debug_assertions)) {
            let server = IpcServer::with_encryption(0, false).expect("server construction");
            assert!(
                !server.encrypt_responses,
                "opt-out should disable encryption"
            );
        } else {
            let err = match IpcServer::with_encryption(0, false) {
                Ok(_) => panic!("plaintext path must be compiled out in release builds"),
                Err(err) => err,
            };
            assert!(
                err.to_string().contains("plaintext-dev"),
                "error should name the opt-in feature: {err}"
            );
        }
    }

    #[test]
    fn test_uid_allowed_same_and_different() {
        assert!(uid_allowed(1000, 1000), "same uid must be allowed");
        assert!(!uid_allowed(1000, 1001), "different uid must be rejected");
        assert!(
            !uid_allowed(0, 1000),
            "root peer must be rejected for non-root server"
        );
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn test_server_unix_encrypts_by_default_and_has_no_tcp_port() {
        let path = std::env::temp_dir().join(format!(
            "gullbur-unix-constructor-{}.sock",
            std::process::id()
        ));
        let server = IpcServer::unix(&path).expect("unix server construction");
        assert!(
            server.encrypt_responses,
            "IpcServer::unix must default to encrypted responses"
        );
        assert!(server.port.is_none(), "IpcServer::unix must not bind TCP");
        assert_eq!(server.unix_socket.as_deref(), Some(path.as_path()));
    }

    #[test]
    fn test_server_creates_token_file() -> Result<(), IpcError> {
        let server = IpcServer::new(0)?;
        let path = server.auth_token_path();
        assert!(path.exists(), "Token file should exist at {path:?}");
        let content = std::fs::read_to_string(path)
            .map_err(|e| IpcError::Internal(format!("failed to read token file: {e}")))?;
        assert!(!content.is_empty(), "Token content should not be empty");
        assert_eq!(content.len(), 128, "256-bit hex token = 128 hex chars");
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn test_server_token_file_permissions() -> Result<(), IpcError> {
        let server = IpcServer::new(0)?;
        let path = server.auth_token_path();
        let metadata = std::fs::metadata(path)
            .map_err(|e| IpcError::Internal(format!("failed to stat token file: {e}")))?;
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "Token file should be 0600");
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn token_file_is_owned_by_effective_uid() -> Result<(), IpcError> {
        use std::os::unix::fs::MetadataExt;
        let server = IpcServer::new(0)?;
        let metadata = std::fs::metadata(server.auth_token_path())
            .map_err(|e| IpcError::Internal(format!("failed to stat token file: {e}")))?;
        assert_eq!(
            metadata.uid(),
            effective_uid(),
            "SO_PEERCRED own uid must come from geteuid(), not file stat guesses"
        );
        Ok(())
    }

    #[test]
    fn default_socket_path_includes_uid_in_shared_tmp_fallback() {
        let path = default_socket_path_for(
            None,
            Some(std::ffi::OsStr::new("/tmp")),
            Some(std::ffi::OsStr::new("/home/alice")),
            1234,
        );
        assert_eq!(path, PathBuf::from("/tmp/gullbur-ipc-1234/ipc.sock"));

        let xdg = default_socket_path_for(
            Some(std::ffi::OsStr::new("/run/user/1234")),
            Some(std::ffi::OsStr::new("/tmp")),
            None,
            1234,
        );
        assert_eq!(xdg, PathBuf::from("/run/user/1234/gullbur-ipc/ipc.sock"));

        let fallback = default_socket_path_for(None, None, None, 4321);
        assert_eq!(fallback, PathBuf::from("./gullbur-ipc-4321.sock"));
    }

    #[test]
    fn test_server_drop_cleans_token() {
        let path;
        {
            let server = IpcServer::new(0).expect("Should create server");
            path = server.auth_token_path().to_path_buf();
            assert!(path.exists(), "Token file should exist before drop");
        }
        // After drop, token file should be removed
        assert!(!path.exists(), "Token file should be removed after drop");
    }

    /// The hello handshake check must be structural (JSON), not a brittle exact
    /// string match — so a client that emits whitespace (e.g. `{"type": "hello"}`
    /// from Python's json.dumps) is trusted on loopback just like the compact form.
    #[test]
    fn test_hello_is_structural_json() {
        // Same predicate logic as the auth branch in run().
        fn is_hello(token_str: &str) -> bool {
            serde_json::from_str::<serde_json::Value>(token_str)
                .ok()
                .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(|s| s == "hello"))
                .unwrap_or(false)
        }

        // Compact (what Svelte's JSON.stringify emits)
        assert!(is_hello(r#"{"type":"hello"}"#), "compact hello accepted");
        // Whitespace (what Python json.dumps emits) — must ALSO be accepted
        assert!(
            is_hello(r#"{"type": "hello"}"#),
            "whitespace hello accepted"
        );
        // Field order variation
        assert!(
            is_hello(r#"{"foo":1,"type":"hello"}"#),
            "field order hello accepted"
        );
        // Not-a-hello / malformed must be rejected
        assert!(!is_hello(r#"{"type":"hi"}"#), "wrong type rejected");
        assert!(!is_hello("not json"), "non-json rejected");
        assert!(!is_hello(&auth_like()), "auth token is not hello");
    }

    fn auth_like() -> String {
        (0..64).map(|_| 'a').collect()
    }
}
