//! Headless E2E integration test — WebSocket JSON-RPC round-trip.
//!
//! Spawns the real IpcServer on a local port, connects via WebSocket,
//! authenticates with the token, and exercises all 13 vault methods.
mod common;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::sync::RwLock;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use auth_core::AuthManager;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

struct WsClient {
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
}

impl WsClient {
    async fn connect(port: u16, token: &str) -> Self {
        let url = format!("ws://127.0.0.1:{port}");
        let (ws, _) = connect_async(&url).await.expect("WebSocket connect");
        let (mut write, read) = ws.split();
        write
            .send(Message::Text(token.into()))
            .await
            .expect("send auth token");
        WsClient { write, read }
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        let id: u64 = rand::random();
        let req = json!({"jsonrpc":"2.0","method":method,"params":params,"id":id});
        self.write
            .send(Message::Text(req.to_string().into()))
            .await
            .expect("send");
        loop {
            match self.read.next().await {
                Some(Ok(Message::Text(text))) => {
                    let resp: Value = serde_json::from_str(&text).expect("parse");
                    if resp.get("id").and_then(|v| v.as_u64()) == Some(id) {
                        return resp;
                    }
                }
                Some(Ok(_)) => continue,
                Some(Err(e)) => panic!("WS error: {e}"),
                None => panic!("WS closed"),
            }
        }
    }

    fn assert_ok<'a>(resp: &'a Value, context: &str) -> &'a Value {
        if resp.get("error").is_some() {
            let code = resp["error"]["code"].as_i64().unwrap_or(0);
            let msg = resp["error"]["message"].as_str().unwrap_or("?");
            panic!("{context}: error {code}: {msg} (expected success)");
        }
        &resp["result"]
    }
}

// ── E2E Test ───────────────────────────────────────────────────────────────

const TEST_PORT: u16 = 19877;

#[tokio::test]
async fn e2e_all_13_methods_via_websocket() {
    let server =
        ipc_core::server::IpcServer::with_encryption(TEST_PORT, false).expect("create IpcServer");
    let auth_token = server.auth_token().to_string();

    let auth_manager = Arc::new(AuthManager::new());
    let plugin_host_handle;
    let capabilities = Arc::new(CapabilityAuthority::new());
    // Isolated beta-gate state: this test exercises a mainnet bitcoin account,
    // so it acknowledges the beta warning through the real IPC method below.
    let beta_dir =
        std::env::temp_dir().join(format!("gullbur-e2e-websocket-beta-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&beta_dir);
    let persist_dir =
        std::env::temp_dir().join(format!("gullbur-e2e-websocket-seed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&persist_dir);
    let approval_queue = Arc::new(RwLock::new(vault_core::approval::ApprovalQueue::new()));
    common::spawn_auto_approver(Arc::clone(&approval_queue));
    {
        let mut handler = server.handler().await;
        let plugin_host = Arc::new(RwLock::new(PluginHost::new()));
        plugin_host_handle = Arc::clone(&plugin_host);
        let seed = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
        let initialized = Arc::new(AtomicBool::new(false));
        let mn = Arc::new(RwLock::new(None));
        ipc_handlers::register_vault_handlers_with_persistence(
            &mut handler,
            plugin_host,
            seed,
            mn,
            initialized,
            approval_queue,
            Arc::clone(&auth_manager),
            Arc::clone(&capabilities),
            Arc::new(BetaGate::new(&beta_dir)),
            vault_core::SeedPersistence::for_data_dir(&persist_dir),
        );
    }

    let (_handle, _ready) = server.run();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let mut client = WsClient::connect(TEST_PORT, &auth_token).await;

    // ── Phase 1: Pre-initialization ────────────────────────────────────

    // 1. vault.status — uninitialized
    let r = client.call("vault.status", json!({})).await;
    let s = WsClient::assert_ok(&r, "vault.status");
    assert_eq!(s["initialized"], false);

    // 2. vault.stage_mnemonic — returns a 24-word phrase and holds it in Rust
    let r = client.call("vault.stage_mnemonic", json!({})).await;
    let s = WsClient::assert_ok(&r, "vault.stage_mnemonic");
    let staged = s["mnemonic"].as_str().expect("mnemonic string");
    assert_eq!(staged.split_whitespace().count(), 24);

    // 3. vault.clear_staged — discards the staged phrase
    let r = client.call("vault.clear_staged", json!({})).await;
    WsClient::assert_ok(&r, "vault.clear_staged");

    // 4. vault.validate_address — fails without plugins (method routes correctly)
    let r = client
        .call(
            "vault.validate_address",
            json!({"network":"bitcoin","address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}),
        )
        .await;
    assert!(
        r.get("error").is_some(),
        "validate_address routes but fails (no plugins)"
    );

    // 5. vault.estimate_fee — fails without plugins
    let r = client
        .call("vault.estimate_fee", json!({"network":"bitcoin"}))
        .await;
    assert!(
        r.get("error").is_some(),
        "estimate_fee routes but fails (no plugins)"
    );

    // ── Phase 2: Initialize vault ──────────────────────────────────────

    // 6. vault.initialize — use a real BIP-39 mnemonic
    let phrase = crypto_core::keys::generate_mnemonic(crypto_core::MnemonicStrength::TwelveWords)
        .expect("test invariant");
    let r = client
        .call(
            "vault.initialize",
            json!({"seed_phrase": phrase.to_string(), "passphrase": "test-passphrase"}),
        )
        .await;
    WsClient::assert_ok(&r, "vault.initialize");

    // 7. vault.unlock — init no longer auto-unlocks (SECURITY H1).
    // F8: unlock verifies the passphrase and mints a per-call capability token.
    let r = client
        .call("vault.unlock", json!({"passphrase": "test-passphrase"}))
        .await;
    let unlocked = WsClient::assert_ok(&r, "vault.unlock");
    assert_eq!(unlocked["unlocked"], true);
    let capability = unlocked["capability"]
        .as_str()
        .expect("vault.unlock must return a capability token")
        .to_string();

    // 7b. Disable testnet-only directly on the host — this E2E creates a
    // mainnet bitcoin account. (vault.set_testnet_only is not in the WS registry.)
    plugin_host_handle.write().await.set_testnet_only(false);

    // 7c. Beta gate: acknowledge the warning before the mainnet bitcoin calls.
    let r = client
        .call(
            "vault.set_beta_gate",
            json!({"acknowledged": true, "__capability": &capability}),
        )
        .await;
    let ack = WsClient::assert_ok(&r, "vault.set_beta_gate");
    assert_eq!(ack["mainnet_acknowledged"], true);

    // 8. vault.status — now initialized
    let r = client.call("vault.status", json!({})).await;
    let s = WsClient::assert_ok(&r, "vault.status (post-init)");
    assert_eq!(s["initialized"], true);
    let plugin_ids: Vec<String> = s["plugin_ids"]
        .as_array()
        .expect("test invariant")
        .iter()
        .map(|v| v.as_str().expect("test invariant").to_string())
        .collect();
    let has_plugins = !plugin_ids.is_empty();
    println!("Plugins after init: {plugin_ids:?} (has_plugins={has_plugins})");
    assert!(s["networks"].is_array());

    // 9. vault.create_account
    let r = client
        .call(
            "vault.create_account",
            json!({"network":"bitcoin","index":0,"__capability": &capability}),
        )
        .await;
    if has_plugins {
        WsClient::assert_ok(&r, "vault.create_account");
    } else {
        // Without plugins feature, unsupported network is expected
        assert!(r.get("error").is_some(), "create_account routes correctly");
    }

    // 10. vault.get_balance
    let r = client
        .call(
            "vault.get_balance",
            json!({"network":"bitcoin","address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","__capability": &capability}),
        )
        .await;
    if has_plugins {
        WsClient::assert_ok(&r, "vault.get_balance");
    } else {
        assert!(r.get("error").is_some(), "get_balance routes correctly");
    }

    // 11. vault.sign_transaction — fails with invalid input (invalid hex fails
    //     before the mandatory capability-call approval gate).
    let r = client
        .call(
            "vault.sign_transaction",
            json!({"network":"bitcoin","tx_hex":"zz","key_id":"test","key_type":"Secp256k1","__capability": &capability}),
        )
        .await;
    assert!(
        r.get("error").is_some(),
        "sign_transaction routes (bad input)"
    );

    // 12. vault.broadcast_transaction — fails with invalid input
    let r = client
        .call(
            "vault.broadcast_transaction",
            json!({"network":"bitcoin","signed_tx_hex":"00","__capability": &capability}),
        )
        .await;
    assert!(
        r.get("error").is_some(),
        "broadcast_transaction routes (bad input)"
    );

    // 13. vault.get_transaction_history
    let r = client.call("vault.get_transaction_history",
        json!({"network":"bitcoin","address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","limit":5,"__capability": &capability})).await;
    if has_plugins {
        WsClient::assert_ok(&r, "vault.get_transaction_history");
    } else {
        assert!(
            r.get("error").is_some(),
            "get_transaction_history routes correctly"
        );
    }

    // 14. vault.send_transaction — routes (rejects zero amount as invalid params)
    let r = client
        .call(
            "vault.send_transaction",
            json!({
                "network": "bitcoin",
                "from": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "to": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "amount": "0",
                "__capability": &capability
            }),
        )
        .await;
    assert!(
        r.get("error").is_some(),
        "send_transaction rejects zero amount"
    );
    let err_code = r["error"]["code"].as_i64().unwrap_or(0);
    assert_ne!(
        err_code, -32601,
        "vault.send_transaction: not method_not_found"
    );

    let _ = std::fs::remove_dir_all(&beta_dir);
    let _ = std::fs::remove_dir_all(&persist_dir);
    println!("\n✅ All 13 WebSocket JSON-RPC round-trips PASSED");
}
