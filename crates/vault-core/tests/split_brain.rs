//! H23(c) regression: one shared `Vault` on cold start, one IPC binding.
//!
//! Restoring the persisted keystore in place (rather than swapping in a fresh
//! `Vault` after the IPC server launched) means:
//!   - the WS IPC server reports initialized=true for returning users;
//!   - a capability token minted by the Tauri-side `dispatch_registered`
//!     unlock path (same shared `Vault`) is accepted by the WS handler map;
//!   - the plaintext seed hydrated on unlock is visible to WS handlers because
//!     both surfaces hold the same Arcs.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "test-passphrase";

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "gullbur-split-brain-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

struct EncryptedWs {
    write: futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    read: futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    key: [u8; 32],
}

impl EncryptedWs {
    async fn connect(port: u16, auth_token: &str) -> Self {
        let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}"))
            .await
            .expect("ws connect");
        let (mut write, mut read) = ws.split();
        write
            .send(Message::Text(
                format!(r#"{{"type":"hello","token":"{auth_token}"}}"#).into(),
            ))
            .await
            .expect("send hello");
        let msg = tokio::time::timeout(Duration::from_secs(5), read.next())
            .await
            .expect("session key timeout")
            .expect("stream ended")
            .expect("ws error");
        let text = match msg {
            Message::Text(t) => t.to_string(),
            other => panic!("expected text session key, got {other:?}"),
        };
        let val: Value = serde_json::from_str(&text).expect("session json");
        assert_eq!(val["type"], "session_key");
        let key_hex = val["key"].as_str().expect("session key hex");
        let key: [u8; 32] = hex::decode(key_hex)
            .expect("valid key hex")
            .try_into()
            .expect("32 byte session key");
        Self { write, read, key }
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        let id: u64 = rand::random();
        let request = json!({"jsonrpc": "2.0", "method": method, "params": params, "id": id});
        let payload =
            crypto_core::isolation::encrypt(&self.key, &request).expect("encrypt request");
        let wrapped = json!({"__encrypted__": true, "__payload__": payload});
        self.write
            .send(Message::Text(wrapped.to_string().into()))
            .await
            .expect("send encrypted request");
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(10), self.read.next())
                .await
                .expect("response timeout")
                .expect("stream ended")
                .expect("ws error");
            let text = match msg {
                Message::Text(t) => t.to_string(),
                _ => continue,
            };
            let envelope: Value = serde_json::from_str(&text).expect("response json");
            if envelope.get("__encrypted__").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            let ep = crypto_core::isolation::extract_encrypted(&envelope).expect("extract");
            let decoded = crypto_core::isolation::decrypt(&self.key, &ep).expect("decrypt");
            if decoded.get("id").and_then(Value::as_u64) == Some(id) {
                return decoded;
            }
        }
    }
}

#[tokio::test]
async fn cold_start_restore_and_unlock_token_work_over_ws_ipc() {
    let dir = temp_dir("data");
    let token_dir = temp_dir("tokens");

    // Session 1: initialize through the registered handler (persists sealed seed).
    {
        let vault = vault_core::Vault::new().with_data_dir(&dir);
        let init = vault
            .dispatch_registered(
                "vault.initialize",
                json!({ "seed_phrase": TEST_MNEMONIC, "passphrase": PASSPHRASE }),
            )
            .await
            .expect("vault.initialize");
        assert_eq!(init["initialized"], true);
    }

    // Session 2 (cold start): restore in place, then launch the WS IPC server on
    // this SAME vault instance.
    let port = free_port();
    let mut vault = vault_core::Vault::new().with_data_dir(&dir);
    vault.try_restore().await.expect("try_restore");
    assert!(vault.initialized.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
        vault.seed.read().await.is_none(),
        "cold-start restored vault starts locked without plaintext seed"
    );

    vault
        .launch_with_token_dir(port, None, Some(token_dir.clone()))
        .await
        .expect("launch IPC server");
    tokio::time::sleep(Duration::from_millis(120)).await;

    let token_file = std::fs::read_dir(&token_dir)
        .expect("read token dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("gullbur-auth-") && n.ends_with(".token"))
        })
        .expect("auth token file");
    let auth_token = std::fs::read_to_string(&token_file).expect("read auth token");

    let mut ws = EncryptedWs::connect(port, auth_token.trim()).await;

    // Returning users must see initialized=true over WS (redirect to /lock,
    // not /onboarding) — the server is bound to the restored shared vault.
    let status = ws.call("vault.status", json!({})).await;
    assert!(
        status.get("error").is_none(),
        "vault.status error: {status}"
    );
    assert_eq!(
        status["result"]["initialized"], true,
        "WS status must reflect the restored vault"
    );

    // Tauri-side unlock path (dispatch_registered on the same shared Vault)
    // mints a capability token; that token must verify over WS IPC, and the
    // hydrated plaintext seed must be visible to the WS handler map.
    let unlocked = vault
        .dispatch_registered("vault.unlock", json!({ "passphrase": PASSPHRASE }))
        .await
        .expect("vault.unlock via shared dispatcher");
    let capability = unlocked["capability"]
        .as_str()
        .expect("capability token")
        .to_string();
    assert!(
        vault.seed.read().await.is_some(),
        "unlock must hydrate the shared seed Arc"
    );

    let approver = common::spawn_one_approver(Arc::clone(&vault.approval_queue));
    let created = ws
        .call(
            "vault.create_account",
            json!({ "network": "sepolia", "index": 0, "__capability": capability }),
        )
        .await;
    approver.await.expect("create_account approver");
    assert!(
        created.get("error").is_none(),
        "WS handler must accept the unlock capability minted on the shared vault: {created}"
    );
    assert!(
        created["result"]["address"]
            .as_str()
            .is_some_and(|a| a.starts_with("0x")),
        "unexpected account response: {created}"
    );

    let _ = vault.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&token_dir);
}
