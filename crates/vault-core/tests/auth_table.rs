//! E4: the authorization table is the single gate — default-deny.
//!
//! `register_vault_handlers` installs a dispatch guard that consults `AUTH_TABLE` before any
//! handler runs. This file is the registry check: every registered method must have a rule and
//! every rule must have a handler; a handler added to the registry without a table entry is
//! denied by the guard and fails `every_registered_handler_has_a_rule_and_every_rule_a_handler`.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use auth_core::AuthManager;
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::JsonRpcRequest;
use tokio::sync::RwLock;
use vault_core::SeedPersistence;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::PluginHost;
use vault_core::ipc_handlers::{self, AUTH_TABLE, AuthRule, auth_rule};

async fn build() -> (MessageHandler, Arc<AuthManager>, Arc<CapabilityAuthority>) {
    let mut handler = MessageHandler::new();
    let plugin_host = Arc::new(RwLock::new(PluginHost::new_ephemeral()));
    let seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    let capabilities = Arc::new(CapabilityAuthority::new());
    // Isolate keystore/state from the developer's real ~/.gullbur: vault.status
    // now reflects an existing on-disk keystore, so a shared home would make a
    // "fresh" dispatcher look initialized.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("gullbur-auth-table-{}-{nanos}", std::process::id()));
    ipc_handlers::register_vault_handlers_with_persistence(
        &mut handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        queue,
        Arc::clone(&auth),
        Arc::clone(&capabilities),
        Arc::new(BetaGate::new(&dir)),
        SeedPersistence::for_data_dir(&dir),
    );
    (handler, auth, capabilities)
}

fn required_level(err: &ipc_protocol::RpcError) -> Option<String> {
    err.data
        .as_ref()
        .and_then(|d| d.get("required_level"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

#[tokio::test]
async fn every_registered_handler_has_a_rule_and_every_rule_a_handler() {
    let (handler, _auth, _caps) = build().await;
    let registered = handler.method_names();

    const EXPECTED_METHODS: &[&str] = &[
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

    let mut registered_sorted = registered.clone();
    registered_sorted.sort_unstable();
    let mut expected_sorted = EXPECTED_METHODS.to_vec();
    expected_sorted.sort_unstable();
    assert_eq!(
        registered_sorted, expected_sorted,
        "registered vault methods must equal the 43-method WS IPC registry"
    );
    assert_eq!(AUTH_TABLE.len(), 43, "AUTH_TABLE entry count");

    let missing_from_table: Vec<&str> = registered
        .iter()
        .copied()
        .filter(|m| auth_rule(m).is_none())
        .collect();
    assert!(
        missing_from_table.is_empty(),
        "registered handler(s) missing from AUTH_TABLE (default-deny would kill them): {missing_from_table:?}"
    );

    let table: Vec<&str> = AUTH_TABLE.iter().map(|(m, _)| *m).collect();
    let missing_handler: Vec<&str> = table
        .iter()
        .copied()
        .filter(|m| !registered.contains(m))
        .collect();
    assert!(
        missing_handler.is_empty(),
        "AUTH_TABLE entries with no registered handler: {missing_handler:?}"
    );

    let mut sorted = table.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, table, "AUTH_TABLE must be sorted and unique");

    println!("AUTH_TABLE ({} entries):", AUTH_TABLE.len());
    for (method, rule) in AUTH_TABLE {
        println!("  {method:<30} {rule:?}");
    }
}

#[tokio::test]
async fn a_handler_without_a_table_entry_is_denied_and_never_runs() {
    let (mut handler, _auth, _caps) = build().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_in_closure = Arc::clone(&hits);
    handler.register(
        "vault.unlisted_backdoor",
        move |_params: serde_json::Value| {
            let hits = Arc::clone(&hits_in_closure);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Ok(serde_json::json!({ "ran": true }))
            }
        },
    );

    let req = JsonRpcRequest::new("vault.unlisted_backdoor", Some(serde_json::json!({})), 7);
    match handler.dispatch(req).await {
        DispatchResult::Error(e) => {
            assert_eq!(e.error.code, -32002, "default-deny must refuse the call");
            assert_eq!(required_level(&e.error).as_deref(), Some("denied"));
        }
        DispatchResult::Success(_) => panic!("default-deny failed: an unlisted handler ran"),
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the handler body must not have executed"
    );
}

#[tokio::test]
async fn locked_vault_blocks_protected_methods_but_open_methods_answer() {
    let (handler, _auth, _caps) = build().await; // never unlocked

    // Open: vault.status is explicitly unauthenticated, but while locked it
    // returns only the minimal metadata envelope (no accounts/labels/etc).
    let open = handler
        .dispatch(JsonRpcRequest::new("vault.status", None, 1))
        .await;
    match open {
        DispatchResult::Success(resp) => {
            assert_eq!(resp.result["initialized"], false);
            assert_eq!(resp.result["locked"], true);
            assert!(
                resp.result
                    .get("version")
                    .and_then(|v| v.as_str())
                    .is_some()
            );
            assert!(resp.result.get("accounts").is_none());
            assert!(resp.result.get("networks").is_none());
            assert!(resp.result.get("plugin_ids").is_none());
        }
        DispatchResult::Error(err) => {
            panic!("vault.status is Open and must answer while locked: {err:?}")
        }
    }

    // Requires(BiometricUnlocked): refused while locked, with the auth_required payload.
    let blocked = handler
        .dispatch(JsonRpcRequest::new(
            "vault.get_balance",
            Some(serde_json::json!({ "network": "bitcoin", "address": "bc1qtest" })),
            2,
        ))
        .await;
    match blocked {
        DispatchResult::Error(e) => {
            assert_eq!(e.error.code, -32002);
            assert_eq!(
                required_level(&e.error).as_deref(),
                Some("biometric_unlocked")
            );
        }
        DispatchResult::Success(_) => panic!("locked vault must reject vault.get_balance"),
    }

    // Account metadata reads are Protected too (no pre-unlock leak).
    for method in ["vault.list_labels", "vault.address_book_list"] {
        match handler
            .dispatch(JsonRpcRequest::new(method, Some(serde_json::json!({})), 3))
            .await
        {
            DispatchResult::Error(e) => {
                assert_eq!(e.error.code, -32002, "{method} must require unlock");
                assert_eq!(
                    required_level(&e.error).as_deref(),
                    Some("biometric_unlocked")
                );
            }
            DispatchResult::Success(v) => panic!("{method} must be protected while locked: {v:?}"),
        }
    }
}

#[tokio::test]
async fn unknown_method_still_answers_method_not_found() {
    let (handler, _auth, _caps) = build().await;
    match handler
        .dispatch(JsonRpcRequest::new("vault.no_such_method", None, 1))
        .await
    {
        DispatchResult::Error(e) => assert_eq!(e.error.code, -32601),
        DispatchResult::Success(_) => panic!("unknown methods must stay -32601"),
    }
}

/// Token surface: metadata + eth_call are read-only and Open; token_balance
/// mirrors get_balance; send_token mirrors send_transaction's mutating tier.
#[test]
fn token_rules_mirror_existing_read_and_send_levels() {
    assert_eq!(
        auth_rule("vault.token_metadata"),
        Some(AuthRule::Open),
        "vault.token_metadata is a read-only contract read"
    );
    assert_eq!(
        auth_rule("vault.eth_call"),
        Some(AuthRule::Open),
        "vault.eth_call is a read-only contract call"
    );
    assert_eq!(
        auth_rule("vault.token_balance"),
        auth_rule("vault.get_balance"),
        "vault.token_balance must match vault.get_balance"
    );
    assert_eq!(
        auth_rule("vault.send_token"),
        auth_rule("vault.send_transaction"),
        "vault.send_token must match vault.send_transaction"
    );
}

/// The table must be explicit about the pre-unlock surface: these stay Open.
#[test]
fn table_marks_the_pre_unlock_surface_explicitly_open() {
    for method in ["vault.initialize", "vault.status", "vault.unlock"] {
        assert_eq!(
            auth_rule(method),
            Some(AuthRule::Open),
            "{method} must be explicitly Open"
        );
    }
}

/// Plugin management follows the existing two tiers: listing mirrors the
/// read-only `vault.status` surface (Open); toggling mirrors the mutating
/// admin methods (BiometricUnlocked).
#[test]
fn plugin_management_rules_mirror_existing_read_and_admin_levels() {
    assert_eq!(
        auth_rule("vault.list_plugins"),
        auth_rule("vault.status"),
        "vault.list_plugins must match the read/list level of vault.status"
    );
    assert_eq!(
        auth_rule("vault.set_plugin_enabled"),
        auth_rule("vault.create_account"),
        "vault.set_plugin_enabled must match the mutating admin level"
    );
}

/// BTC multisig follows the existing tiers: create/build/sign spend state or
/// key material and mirror the send/sign tier (`BiometricUnlocked`);
/// finalize is a pure PSBT→tx transformation and stays Open.
#[test]
fn multisig_rules_mirror_existing_tiers() {
    for method in [
        "vault.create_multisig",
        "vault.build_multisig_spend",
        "vault.sign_multisig_psbt",
    ] {
        assert_eq!(
            auth_rule(method),
            Some(AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked)),
            "{method} must require BiometricUnlocked"
        );
    }
    assert_eq!(
        auth_rule("vault.finalize_multisig_psbt"),
        Some(AuthRule::Open),
        "vault.finalize_multisig_psbt is a pure transformation and stays Open"
    );
}

/// Ledger hardware accounts follow the existing tiers: reading device
/// presence is a non-secret read (Open); importing an address persists a new
/// account and mirrors the mutating admin tier (`BiometricUnlocked`).
#[test]
fn ledger_rules_mirror_existing_read_and_admin_levels() {
    assert_eq!(
        auth_rule("vault.ledger_status"),
        Some(AuthRule::Open),
        "vault.ledger_status is a read-only device-presence probe"
    );
    assert_eq!(
        auth_rule("vault.ledger_import_evm_account"),
        auth_rule("vault.create_account"),
        "vault.ledger_import_evm_account must match the mutating account tier"
    );
}

/// The beta-gate surface follows the same two tiers: reading the gate state is
/// Open (pre-unlock surface); acknowledging it persists state and requires an
/// unlocked vault + capability token like the other mutating admin methods.
#[test]
fn beta_gate_rules_mirror_existing_read_and_admin_levels() {
    assert_eq!(
        auth_rule("vault.get_beta_gate"),
        Some(AuthRule::Open),
        "vault.get_beta_gate is the read-only pre-unlock surface"
    );
    assert_eq!(
        auth_rule("vault.set_beta_gate"),
        auth_rule("vault.create_account"),
        "vault.set_beta_gate must match the mutating admin level"
    );
}

/// Account metadata reads (`list_labels`, `address_book_list`) moved from the
/// pre-unlock surface to the Protected tier: they expose account ids/labels/
/// recipient metadata, so they need an unlocked vault + capability token.
#[test]
fn account_metadata_reads_are_protected() {
    for method in ["vault.list_labels", "vault.address_book_list"] {
        assert_eq!(
            auth_rule(method),
            Some(AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked)),
            "{method} must require BiometricUnlocked"
        );
    }
}

/// Pending-transaction tracking follows the account-activity tiers: listing
/// (txids, addresses, amounts + network reconciliation) mirrors
/// `vault.get_transaction_history` (unlocked + capability), and dismissing an
/// entry mirrors the mutating admin surface (`vault.create_account`).
#[test]
fn pending_tx_rules_mirror_history_and_admin_levels() {
    assert_eq!(
        auth_rule("vault.list_pending_transactions"),
        auth_rule("vault.get_transaction_history"),
        "vault.list_pending_transactions must match vault.get_transaction_history"
    );
    assert_eq!(
        auth_rule("vault.list_pending_transactions"),
        Some(AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked)),
        "pending tx list is account activity, not pre-unlock metadata"
    );
    assert_eq!(
        auth_rule("vault.remove_pending_transaction"),
        auth_rule("vault.create_account"),
        "vault.remove_pending_transaction must match the mutating admin level"
    );
}

/// Tor proxy status is a read-only surface (mirrors `vault.get_beta_gate`);
/// toggling Tor persists a preference and reconfigures plugin HTTP clients,
/// mirroring the mutating admin tier (`vault.create_account`).
#[test]
fn tor_rules_mirror_existing_read_and_admin_levels() {
    assert_eq!(
        auth_rule("vault.get_tor_status"),
        Some(AuthRule::Open),
        "vault.get_tor_status is the read-only pre-unlock surface"
    );
    assert_eq!(
        auth_rule("vault.set_tor_enabled"),
        auth_rule("vault.create_account"),
        "vault.set_tor_enabled must match the mutating admin level"
    );
}

/// Fiat price display follows the same two tiers as Tor: reading the opt-in
/// preference and public prices is Open; changing the preference persists
/// state and mirrors the mutating admin tier (`vault.create_account`).
#[test]
fn fiat_rules_mirror_existing_read_and_admin_levels() {
    assert_eq!(
        auth_rule("vault.get_fiat_settings"),
        Some(AuthRule::Open),
        "vault.get_fiat_settings is the read-only pre-unlock surface"
    );
    assert_eq!(
        auth_rule("vault.get_fiat_prices"),
        Some(AuthRule::Open),
        "vault.get_fiat_prices is public market data"
    );
    assert_eq!(
        auth_rule("vault.set_fiat_enabled"),
        auth_rule("vault.create_account"),
        "vault.set_fiat_enabled must match the mutating admin level"
    );
}
