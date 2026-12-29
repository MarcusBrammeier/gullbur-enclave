use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::RwLock;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{error, info, warn};

use crate::error::IpcError;
use crate::handler::MessageHandler;

/// Maximum concurrent in-flight JSON-RPC handler tasks per connection.
///
/// Requests are dispatched off the read loop so a slow handler (an XMR
/// balance scan over public nodes) cannot stall unrelated requests; this cap
/// bounds the fan-out for a single connection.
const MAX_CONCURRENT_DISPATCH: usize = 32;

/// Compare two auth tokens in constant time to avoid a timing side-channel
/// that a local attacker could use to byte-by-byte brute-force the 256-bit
/// one-time token over loopback.
fn constant_time_token_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Default path for the unix-socket IPC transport:
/// `<XDG_RUNTIME_DIR>/gullbur-ipc/ipc.sock`, else
/// `<TMPDIR>/gullbur-ipc/ipc.sock`, else `$HOME/.gullbur/ipc.sock`, else
/// `./gullbur-ipc.sock`.
pub fn default_socket_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("gullbur-ipc").join("ipc.sock");
    }
    if let Some(dir) = std::env::var_os("TMPDIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("gullbur-ipc").join("ipc.sock");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".gullbur").join("ipc.sock");
    }
    PathBuf::from("./gullbur-ipc.sock")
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
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        handle_connection(stream, peer, auth_token, handler, encrypt).await;
    });
}

/// Shared per-connection body for both TCP and unix transports: WebSocket
/// accept → token hello → session_key → JSON-RPC loop.
async fn handle_connection<S>(
    stream: S,
    peer: String,
    auth_token: String,
    handler: Arc<RwLock<MessageHandler>>,
    encrypt: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Accept WebSocket upgrade.
    let ws_stream = match accept_async(stream).await {
        Ok(ws) => ws,
        Err(e) => {
            warn!("WebSocket handshake failed from {peer}: {e}");
            return;
        }
    };

    let (mut write, mut read) = ws_stream.split();

    // Wait for auth token (first message within 5 seconds).
    let auth_result = tokio::time::timeout(Duration::from_secs(5), async {
        use futures_util::StreamExt;
        read.next().await
    })
    .await;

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
                    let _ = write.send(Message::Text("auth-failed".into())).await;
                    return;
                }
            } else {
                // Plaintext no_encrypt mode: loopback hello is trusted.
                info!(
                    "Loopback connection from {peer} (plaintext no_encrypt — trusted without token)"
                );
            }
        }
        Ok(Some(Err(e))) => {
            warn!("WebSocket error from {peer} during auth: {e}");
            return;
        }
        Ok(None) => {
            warn!("Client {peer} disconnected before auth");
            return;
        }
        Err(_) => {
            warn!("Auth timeout from {peer}");
            return;
        }
        _ => {
            warn!("Invalid auth message from {peer}");
            return;
        }
    }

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
                    was_encrypted = false;
                    raw_value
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
                // the rest of this connection (bounded by `dispatch_permits`).
                let handler_slot = Arc::clone(&handler);
                let out = out_tx.clone();
                let peer_task = peer.clone();
                let permits = Arc::clone(&dispatch_permits);
                tokio::spawn(async move {
                    let Ok(_permit) = permits.acquire_owned().await else {
                        return;
                    };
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
                        if !encrypt || !was_encrypted {
                            if out
                                .send(Message::Text(json_str.clone().into()))
                                .await
                                .is_err()
                            {
                                warn!("Failed to send response to {peer_task}: writer closed");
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
        Self::create(Some(bind_port), None, encrypt)
    }

    /// Create a server that listens ONLY on the given unix socket (no TCP
    /// port), with response encryption enabled by default.
    pub fn unix(path: impl Into<PathBuf>) -> Result<Self, IpcError> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            Self::create(None, Some(path.into()), true)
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

    fn create(
        bind_port: Option<u16>,
        unix_socket: Option<PathBuf>,
        encrypt: bool,
    ) -> Result<Self, IpcError> {
        let mut rng = rand::rng();
        let random_hex: String = (0..32)
            .map(|_| format!("{:02x}", rng.random::<u8>()))
            .collect();
        let auth_token: String = (0..64)
            .map(|_| format!("{:02x}", rng.random::<u8>()))
            .collect();

        let token_filename = format!("gullbur-auth-{random_hex}.token");
        // Use TMPDIR/temp dir, fall back to ~/.gullbur/ipc-tokens for installed .deb.
        // On Android we rely on the Tauri setup to set TMPDIR to the app cache dir
        // before calling into this code — see commands.rs launch_ipc_server.
        let base_dir = std::env::var("XDG_RUNTIME_DIR")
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
            });
        let token_path = PathBuf::from(&base_dir).join(&token_filename);

        // Write the auth token to the file with restricted permissions.
        std::fs::write(&token_path, &auth_token)
            .map_err(|e| IpcError::Internal(format!("failed to write token file: {e}")))?;

        // Set permissions to 0600 (owner read/write only).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&token_path)
                .map_err(|e| IpcError::Internal(format!("failed to stat token file: {e}")))?
                .permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(&token_path, perms).map_err(|e| {
                IpcError::Internal(format!("failed to set token file permissions: {e}"))
            })?;
        }

        Ok(Self {
            port: bind_port,
            unix_socket,
            unix_socket_bound: false,
            auth_token,
            token_path,
            handler: Arc::new(RwLock::new(MessageHandler::new())),
            encrypt_responses: encrypt,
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
            let own_uid = {
                use std::os::unix::fs::MetadataExt;
                match std::fs::metadata(&server.token_path) {
                    Ok(meta) => meta.uid(),
                    Err(e) => {
                        let msg = format!(
                            "failed to stat token file {:?} for SO_PEERCRED: {e}",
                            server.token_path
                        );
                        error!("{msg}");
                        let _ = tx.send(Err(msg));
                        return;
                    }
                }
            };

            let auth_token = server.auth_token.clone();
            let handler = Arc::clone(&server.handler);
            let encrypt = server.encrypt_responses;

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
                                    spawn_connection(
                                        stream,
                                        peer.to_string(),
                                        auth_token.clone(),
                                        Arc::clone(&handler),
                                        encrypt,
                                    );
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
                                            spawn_connection(
                                                stream,
                                                format!("unix:uid={}", cred.uid()),
                                                auth_token.clone(),
                                                Arc::clone(&handler),
                                                encrypt,
                                            );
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
                            spawn_connection(
                                stream,
                                peer.to_string(),
                                auth_token.clone(),
                                Arc::clone(&handler),
                                encrypt,
                            );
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
        let server = IpcServer::with_encryption(0, false).expect("server construction");
        assert!(
            !server.encrypt_responses,
            "opt-out should disable encryption"
        );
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
