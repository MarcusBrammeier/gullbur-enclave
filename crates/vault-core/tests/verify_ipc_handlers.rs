//! Ad-hoc verification: IPC handler registration smoke test.
//! Ensures all 43 vault methods of the WS IPC registry are registered (not
//! 404) when register_vault_handlers is called.
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::sync::RwLock;

use auth_core::AuthManager;
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::JsonRpcRequest;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;

const METHODS: &[&str] = &[
    "vault.initialize",
    "vault.stage_mnemonic",
    "vault.clear_staged",
    "vault.status",
    "vault.unlock",
    "vault.create_account",
    "vault.add_watch_only_account",
    "vault.set_account_label",
    "vault.list_labels",
    "vault.address_book_add",
    "vault.address_book_list",
    "vault.address_book_remove",
    "vault.list_pending_transactions",
    "vault.remove_pending_transaction",
    "vault.create_multisig",
    "vault.build_multisig_spend",
    "vault.get_balance",
    "vault.sign_transaction",
    "vault.sign_multisig_psbt",
    "vault.finalize_multisig_psbt",
    "vault.broadcast_transaction",
    "vault.send_transaction",
    "vault.get_transaction_history",
    "vault.estimate_fee",
    "vault.validate_address",
    "vault.export_seed",
    "vault.ledger_import_evm_account",
    "vault.ledger_status",
    "vault.list_plugins",
    "vault.set_plugin_enabled",
    "vault.get_beta_gate",
    "vault.set_beta_gate",
    "vault.get_fiat_settings",
    "vault.set_fiat_enabled",
    "vault.get_fiat_prices",
    "vault.get_tor_status",
    "vault.set_tor_enabled",
    "vault.x402_pay",
    "vault.replace_transaction",
    "vault.token_metadata",
    "vault.token_balance",
    "vault.send_token",
    "vault.eth_call",
];

#[tokio::test]
async fn all_43_methods_registered() {
    let mut handler = MessageHandler::new();
    let plugin_host = Arc::new(RwLock::new(PluginHost::new()));
    let seed = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(vault_core::approval::ApprovalQueue::new()));

    let auth_manager = Arc::new(AuthManager::new());
    let mn = Arc::new(RwLock::new(None));
    ipc_handlers::register_vault_handlers(
        &mut handler,
        plugin_host,
        seed,
        mn,
        initialized,
        approval_queue,
        auth_manager,
    );

    let mut passed = 0u32;

    for method in METHODS {
        let req = JsonRpcRequest::new(*method, None, 1);
        match handler.dispatch(req).await {
            DispatchResult::Success(_) => passed += 1,
            DispatchResult::Error(err) if err.error.code == -32601 => {
                panic!("Method {method} returned method_not_found — not registered");
            }
            DispatchResult::Error(_) => {
                // Operational error (e.g. invalid params) means method WAS found
                passed += 1;
            }
        }
    }

    assert_eq!(
        passed,
        METHODS.len() as u32,
        "All {} methods should be registered",
        METHODS.len()
    );
}

/// Build a handler with the given plugin host setup, returning the registered
/// MessageHandler, the shared Arc<AuthManager> and the capability authority so tests can
/// unlock it and mint a per-call token before dispatching (isolates param-validation from
/// the auth gate).
async fn build_handler() -> (
    MessageHandler,
    Arc<auth_core::AuthManager>,
    Arc<vault_core::capability::CapabilityAuthority>,
) {
    let mut handler = MessageHandler::new();
    let plugin_host = Arc::new(RwLock::new(PluginHost::new()));
    let seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(vault_core::approval::ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    let mn = Arc::new(RwLock::new(None::<String>));
    let caps = ipc_handlers::register_vault_handlers(
        &mut handler,
        plugin_host,
        seed,
        mn,
        initialized,
        approval_queue,
        Arc::clone(&auth),
    );
    (handler, auth, caps)
}

/// Unlock the shared auth manager so protected handlers run their real param
/// validation rather than short-circuiting on the auth gate, and mint the per-call
/// capability token those calls must carry.
fn unlock(
    auth: &auth_core::AuthManager,
    caps: &vault_core::capability::CapabilityAuthority,
) -> String {
    auth.try_biometric()
        .expect("test invariant: biometric unlock");
    caps.issue(auth.status())
}

async fn dispatch_error_code(
    handler: &MessageHandler,
    method: &str,
    params: serde_json::Value,
) -> i32 {
    let req = JsonRpcRequest::new(method, Some(params), 1);
    match handler.dispatch(req).await {
        DispatchResult::Success(_) => 0,
        DispatchResult::Error(err) => err.error.code,
    }
}

#[tokio::test]
async fn get_balance_rejects_missing_network_with_invalid_params() {
    let (handler, auth, caps) = build_handler().await;
    let capability = unlock(&auth, &caps);
    // Missing "network" should be invalid_params (-32602), not silent success.
    let code = dispatch_error_code(
        &handler,
        "vault.get_balance",
        serde_json::json!({ "address": "0xabc", "__capability": &capability }),
    )
    .await;
    assert_eq!(
        code, -32602,
        "missing network must be rejected as invalid_params"
    );
}

#[tokio::test]
async fn get_balance_rejects_non_string_address_with_invalid_params() {
    let (handler, auth, caps) = build_handler().await;
    let capability = unlock(&auth, &caps);
    // A non-string address must be rejected, not coerced/panicked.
    let code = dispatch_error_code(
        &handler,
        "vault.get_balance",
        serde_json::json!({ "network": "bitcoin", "address": 12345, "__capability": &capability }),
    )
    .await;
    assert_eq!(
        code, -32602,
        "non-string address must be rejected as invalid_params"
    );
}

#[tokio::test]
async fn sign_transaction_rejects_invalid_params_without_panic() {
    let (handler, auth, caps) = build_handler().await;
    let capability = unlock(&auth, &caps);
    // Even with a freshly-unlocked vault but NO seed set, sign must not panic and
    // must return a structured error (vault-not-initialized), never success.
    let code = dispatch_error_code(
        &handler,
        "vault.sign_transaction",
        serde_json::json!({ "network": "bitcoin", "tx_hex": "!!not-hex!!", "key_id": "x", "__capability": &capability }),
    )
    .await;
    assert_ne!(
        code, 0,
        "sign must not succeed against an uninitialized vault"
    );
    assert_ne!(
        code, -32602,
        "params are present so this should not be a param error"
    );
}

#[tokio::test]
async fn protected_handlers_reject_when_vault_locked() {
    let (handler, _auth, _caps) = build_handler().await;
    // Do NOT unlock — the auth gate must block broadcast.
    let code = dispatch_error_code(
        &handler,
        "vault.broadcast_transaction",
        serde_json::json!({ "network": "bitcoin", "signed_tx_hex": "abcd" }),
    )
    .await;
    assert_eq!(
        code, -32002,
        "locked vault must reject with auth_required (-32002)"
    );
}

/// Auth split: 18 Open (pre-unlock read surface) and 25 Protected
/// (unlocked + capability token), 43 total.
#[test]
fn auth_table_split_is_18_open_25_protected() {
    use vault_core::ipc_handlers::{AUTH_TABLE, AuthRule};

    let open = AUTH_TABLE
        .iter()
        .filter(|(_, rule)| *rule == AuthRule::Open)
        .count();
    let protected = AUTH_TABLE
        .iter()
        .filter(|(_, rule)| {
            matches!(
                rule,
                AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked)
            )
        })
        .count();
    assert_eq!(AUTH_TABLE.len(), 43, "AUTH_TABLE total");
    assert_eq!(open, 18, "Open entries");
    assert_eq!(protected, 25, "Protected entries");
    assert_eq!(open + protected, 43, "Open + Protected");
}
