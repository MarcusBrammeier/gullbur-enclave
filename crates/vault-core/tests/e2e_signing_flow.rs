//! End-to-end integration test for the vault-core IPC handler pipeline.
//!
//! Exercises the full flow: initialize → create account → get balance →
//! sign transaction → broadcast transaction, using the JSON-RPC
//! dispatch mechanism directly (no WebSocket).

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::sync::RwLock;

use auth_core::AuthManager;
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::JsonRpcRequest;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

/// RLP-encode a byte string (string item, not list).
fn rlp_string(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return data.to_vec();
    }
    let mut out = vec![0x80u8 + data.len() as u8];
    out.extend_from_slice(data);
    out
}

/// RLP-encode a list from pre-encoded items.
fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut out = vec![0xc0u8 + total as u8];
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

#[tokio::test]
async fn e2e_signing_flow() {
    // ── Setup: shared state -------------------------------------------------
    let mut handler = MessageHandler::new();
    let plugin_host = Arc::new(RwLock::new(PluginHost::new()));
    let plugin_host_handle = Arc::clone(&plugin_host);
    let seed = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(vault_core::approval::ApprovalQueue::new()));
    let approval_queue_for_test = Arc::clone(&approval_queue);
    let mn = Arc::new(RwLock::new(None));

    // Register EVM plugin manually before initialize so it's available even
    // when the `plugins` feature is not enabled.
    {
        let mut host = plugin_host.write().await;
        host.register(Arc::new(plugin_evm::EvmPlugin::new()));
    }

    // Register all IPC handlers (isolated seed persistence directory).
    let auth_manager = Arc::new(AuthManager::new());
    let am_for_test = Arc::clone(&auth_manager);
    let capabilities = Arc::new(CapabilityAuthority::new());
    let beta_dir =
        std::env::temp_dir().join(format!("gullbur-e2e-signing-beta-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&beta_dir);
    let persist_dir =
        std::env::temp_dir().join(format!("gullbur-e2e-signing-seed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&persist_dir);
    ipc_handlers::register_vault_handlers_with_persistence(
        &mut handler,
        plugin_host,
        seed,
        mn,
        initialized,
        approval_queue,
        auth_manager,
        Arc::clone(&capabilities),
        Arc::new(BetaGate::new(&beta_dir)),
        vault_core::SeedPersistence::for_data_dir(&persist_dir),
    );

    // ── Step 1: vault.initialize ───────────────────────────────────────────
    let mnemonic = crypto_core::keys::generate_mnemonic(crypto_core::MnemonicStrength::TwelveWords)
        .expect("test invariant");
    let result = handler
        .dispatch(JsonRpcRequest::new(
            "vault.initialize",
            Some(serde_json::json!({ "seed_phrase": mnemonic.to_string(), "passphrase": "test-passphrase" })),
            1,
        ))
        .await;

    let init_val = match &result {
        DispatchResult::Success(resp) => {
            assert_eq!(resp.id, 1);
            assert!(
                resp.result
                    .get("initialized")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                "vault.initialize should set initialized=true"
            );
            resp.result.clone()
        }
        DispatchResult::Error(err) => {
            panic!("vault.initialize returned an error: {:?}", err);
        }
    };
    assert!(
        init_val.get("master_key").is_some(),
        "initialize response should contain master_key"
    );
    // SECURITY (H1): init no longer auto-unlocks; create_account is gated on
    // BiometricUnlocked — unlock explicitly for the rest of this flow.
    let _ = am_for_test.try_biometric();
    // F8: protected calls must carry a per-call capability token minted after unlock.
    let capability = capabilities.issue(am_for_test.status());

    // Beta gate: acknowledge the warning before the mainnet (ethereum) calls.
    let approver = common::spawn_one_approver(Arc::clone(&approval_queue_for_test));
    let ack = handler
        .dispatch(JsonRpcRequest::new(
            "vault.set_beta_gate",
            Some(serde_json::json!({
                "acknowledged": true,
                "__capability": &capability,
            })),
            99,
        ))
        .await;
    approver.await.expect("set_beta_gate approver");
    match ack {
        DispatchResult::Success(resp) => assert_eq!(resp.result["mainnet_acknowledged"], true),
        DispatchResult::Error(err) => panic!("vault.set_beta_gate failed: {err:?}"),
    }

    // ── Step 2: vault.status ───────────────────────────────────────────────
    let result = handler
        .dispatch(JsonRpcRequest::new("vault.status", None, 2))
        .await;

    let status_val = match &result {
        DispatchResult::Success(resp) => {
            assert_eq!(resp.id, 2);
            resp.result.clone()
        }
        DispatchResult::Error(err) => {
            panic!("vault.status returned an error: {:?}", err);
        }
    };
    assert_eq!(
        status_val.get("initialized").and_then(|v| v.as_bool()),
        Some(true),
        "vault.status should report initialized=true"
    );
    let plugin_ids = status_val
        .get("plugin_ids")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    assert!(
        plugin_ids >= 1,
        "Expected at least 1 registered plugin, got {plugin_ids}"
    );

    // This E2E signs on mainnet (ethereum) — disable testnet-only directly on
    // the host (vault.set_testnet_only is not in the 13-method IPC registry).
    plugin_host_handle.write().await.set_testnet_only(false);

    // ── Step 3: vault.create_account ───────────────────────────────────────
    let approver = common::spawn_one_approver(Arc::clone(&approval_queue_for_test));
    let result = handler
        .dispatch(JsonRpcRequest::new(
            "vault.create_account",
            Some(serde_json::json!({
                "network": "ethereum",
                "index": 0,
                "__capability": &capability,
            })),
            3,
        ))
        .await;
    approver.await.expect("create_account approver");

    let account_val = match &result {
        DispatchResult::Success(resp) => {
            assert_eq!(resp.id, 3);
            resp.result.clone()
        }
        DispatchResult::Error(err) => {
            panic!("vault.create_account returned an error: {:?}", err);
        }
    };
    let address = account_val
        .get("address")
        .and_then(|v| v.as_str())
        .expect("account should have an address")
        .to_string();
    assert!(
        address.starts_with("0x"),
        "Ethereum address should start with 0x, got: {address}"
    );
    assert_eq!(address.len(), 42, "Ethereum address should be 42 chars");
    let account_id = account_val
        .get("id")
        .and_then(|v| v.as_str())
        .expect("account should have an id")
        .to_string();
    assert_eq!(account_id, "ethereum-0", "expected network-index id format");

    // ── Step 4: vault.get_balance ──────────────────────────────────────────
    let result = handler
        .dispatch(JsonRpcRequest::new(
            "vault.get_balance",
            Some(serde_json::json!({
                "network": "ethereum",
                "address": address,
                "__capability": &capability,
            })),
            4,
        ))
        .await;

    // get_balance may succeed (network available) or fail with an operational
    // error (no network / RPC unreachable). Either is acceptable as long as
    // the handler was found (not -32601).
    match &result {
        DispatchResult::Success(resp) => {
            assert_eq!(resp.id, 4);
            let bal = &resp.result;
            // Balance response should at least have a unit field
            assert!(
                bal.get("unit").and_then(|v| v.as_str()).is_some(),
                "balance should have a unit field: {bal}"
            );
        }
        DispatchResult::Error(err) => {
            assert_ne!(
                err.error.code, -32601,
                "vault.get_balance must be a registered handler"
            );
            // Operational error (timeout, network unreachable) is expected
            // when running without live RPC endpoints.
        }
    }

    // ── Authenticate before signing ────────────────────────────────────────
    let _ = am_for_test.try_biometric();

    // ── Step 5: vault.sign_transaction ─────────────────────────────────────
    // Build a minimal valid EIP-1559 transaction:
    //   0x02 || RLP([chain_id, nonce, max_priority_fee, max_fee,
    //               gas_limit, to, value, data, access_list])
    let chain_id = vec![0x01u8]; // Ethereum mainnet
    let zero_str = rlp_string(&[]); // RLP-encoded empty byte string (0x80)
    let fee_21000 = rlp_string(&[0x52, 0x08]); // 21000 in big-endian
    let to = rlp_string(&[0u8; 20]); // zero address
    let empty_data = rlp_string(&[]); // empty calldata
    let access_list = vec![0xc0u8]; // empty list

    let tx_items = vec![
        chain_id,
        zero_str.clone(),
        zero_str.clone(),
        fee_21000.clone(),
        fee_21000,
        to,
        zero_str,
        empty_data,
        access_list,
    ];
    let encoded_list = rlp_list(&tx_items);
    let mut tx_bytes = vec![0x02u8];
    tx_bytes.extend_from_slice(&encoded_list);
    let tx_hex = hex::encode(&tx_bytes);

    // a capability-authenticated signing call with no origin still asks
    // for approval; answer it from a background responder.
    let queue_for_approval = Arc::clone(&approval_queue_for_test);
    let approval_responder = tokio::spawn(async move {
        for _ in 0..500 {
            let pending = {
                let queue = queue_for_approval.read().await;
                queue.list_pending().into_iter().next()
            };
            if let Some(request) = pending {
                assert_eq!(request.origin, "ipc:capability");
                assert_eq!(request.method, "vault.sign_transaction");
                assert!(
                    queue_for_approval
                        .write()
                        .await
                        .respond(&request.id, true, None)
                );
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("sign_transaction approval request was never queued");
    });

    let result = handler
        .dispatch(JsonRpcRequest::new(
            "vault.sign_transaction",
            Some(serde_json::json!({
                "network": "ethereum",
                "tx_hex": tx_hex,
                "key_id": account_id,
                "key_type": "Secp256k1",
                "__capability": &capability,
            })),
            5,
        ))
        .await;
    approval_responder.await.expect("approval responder task");

    let sign_val = match &result {
        DispatchResult::Success(resp) => {
            assert_eq!(resp.id, 5);
            resp.result.clone()
        }
        DispatchResult::Error(err) => {
            panic!("vault.sign_transaction returned an error: {:?}", err);
        }
    };
    let signed_tx_hex = sign_val
        .get("signed_tx_hex")
        .and_then(|v| v.as_str())
        .expect("sign response should contain signed_tx_hex")
        .to_string();
    assert!(
        signed_tx_hex.len() > tx_hex.len(),
        "signed transaction should be longer than unsigned (contains v,r,s)"
    );

    // ── Step 6: vault.broadcast_transaction ────────────────────────────────
    let approver = common::spawn_one_approver(Arc::clone(&approval_queue_for_test));
    let result = handler
        .dispatch(JsonRpcRequest::new(
            "vault.broadcast_transaction",
            Some(serde_json::json!({
                "network": "ethereum",
                "signed_tx_hex": signed_tx_hex,
                "__capability": &capability,
            })),
            6,
        ))
        .await;
    approver.await.expect("broadcast approver");

    // broadcast may fail without network access; just verify handler exists.
    match &result {
        DispatchResult::Success(resp) => {
            assert_eq!(resp.id, 6);
            assert!(
                resp.result.get("txid").is_some(),
                "broadcast response should contain txid"
            );
        }
        DispatchResult::Error(err) => {
            assert_ne!(
                err.error.code, -32601,
                "vault.broadcast_transaction must be a registered handler"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&beta_dir);
    let _ = std::fs::remove_dir_all(&persist_dir);
}
