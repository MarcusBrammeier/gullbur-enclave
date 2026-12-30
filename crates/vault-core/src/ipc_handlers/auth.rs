//! Authorization table and dispatch guard for the vault IPC surface.
//!
//! [`AUTH_TABLE`] is the single place that says which authentication level each
//! `vault.*` method requires; [`auth_guard`] enforces it (plus the per-call
//! capability token in `params.__capability`) before any handler runs.

use ipc_protocol::RpcError;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::approval::ApprovalQueue;
use crate::beta_gate::{BetaGate, mainnet_locked, mainnet_locked_message};
use crate::capability::CapabilityAuthority;
use crate::host::PluginHost;

/// Snake-case name of the authentication level a protected method requires, used in the
/// `auth_required` / capability error payloads.
fn required_level(required: auth_core::AuthStatus) -> &'static str {
    match required {
        auth_core::AuthStatus::BiometricUnlocked => "biometric_unlocked",
        auth_core::AuthStatus::HardwareRequired => "hardware_required",
        _ => "unauthenticated",
    }
}

/// Enforce a minimum authentication level for the given operation.
///
/// Called at the top of every sensitive handler. If the current
/// `AuthStatus` is below `required`, returns an `AuthRequired` error
/// that the frontend uses to trigger the appropriate auth prompt.
fn enforce_auth(
    auth: &auth_core::AuthManager,
    required: auth_core::AuthStatus,
) -> Result<(), RpcError> {
    // Check auto-lock timer before anything else.
    // If the timer expired, lock() was called and we're now Unauthenticated.
    if auth.check_and_lock() {
        return Err(RpcError::auth_required("unauthenticated"));
    }

    let current = auth.status();
    if current.can_sign() && required == auth_core::AuthStatus::BiometricUnlocked {
        return Ok(());
    }
    if current == auth_core::AuthStatus::HardwareRequired
        && required == auth_core::AuthStatus::HardwareRequired
    {
        return Ok(());
    }
    // Map the current status to a string for the error payload
    Err(RpcError::auth_required(required_level(required)))
}

/// What a method requires before its handler may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRule {
    /// Explicitly unauthenticated: the pre-unlock surface (initialize/status/unlock/…).
    Open,
    /// Requires this authentication level (`BiometricUnlocked` accepts any unlocked state,
    /// `HardwareRequired` accepts only a hardware-confirmed one).
    Requires(auth_core::AuthStatus),
}

/// The authorization table — the single place that says who may call what.
///
/// DEFAULT-DENY: the dispatch guard refuses any method absent from this table. A handler
/// registered without an entry here is therefore dead, and the `auth_table` registry test
/// fails the build. Keep the list sorted by method; the test compares both directions.
pub const AUTH_TABLE: &[(&str, AuthRule)] = &[
    (
        "vault.add_watch_only_account",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Address book mutations persist recipient metadata; mirrors watch-only add.
    (
        "vault.address_book_add",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Address book read exposes saved recipient addresses/metadata: account
    // data, unlocked + capability required (same tier as account history).
    (
        "vault.address_book_list",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    (
        "vault.address_book_remove",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    (
        "vault.broadcast_transaction",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    (
        "vault.build_multisig_spend",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    ("vault.clear_staged", AuthRule::Open),
    (
        "vault.create_account",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    (
        "vault.create_multisig",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    ("vault.estimate_fee", AuthRule::Open),
    // Read-only contract call; makes no state change, mirrors validate_address.
    ("vault.eth_call", AuthRule::Open),
    (
        "vault.export_seed",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Pure PSBT finalisation (no seed, no state); broadcast stays protected.
    ("vault.finalize_multisig_psbt", AuthRule::Open),
    (
        "vault.get_balance",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Beta gate state read; mirrors the read-only `vault.status` surface.
    ("vault.get_beta_gate", AuthRule::Open),
    // Fiat prices are public market data (no account data); read-only surface.
    ("vault.get_fiat_prices", AuthRule::Open),
    // Fiat display preference is a non-secret opt-in toggle state; read surface.
    ("vault.get_fiat_settings", AuthRule::Open),
    // Tor status read (preference + proxy + daemon probe); read-only surface.
    ("vault.get_tor_status", AuthRule::Open),
    (
        "vault.get_transaction_history",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    ("vault.initialize", AuthRule::Open),
    (
        "vault.ledger_import_evm_account",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Device presence is not secret; mirrors the read-only `vault.status` surface.
    ("vault.ledger_status", AuthRule::Open),
    // Account labels map account ids to user labels: account metadata, so the
    // read requires an unlocked vault + capability like other account reads.
    (
        "vault.list_labels",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Pending tx entries carry per-address activity (txids, addresses, amounts)
    // and reconciliation queries the plugin network layer; mirrors history.
    (
        "vault.list_pending_transactions",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Read-only plugin metadata; mirrors `vault.status` (the pre-unlock read surface).
    ("vault.list_plugins", AuthRule::Open),
    // Dismisses a tracked pending transaction; mutating admin surface.
    (
        "vault.remove_pending_transaction",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    (
        "vault.replace_transaction",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Token send is a state-changing payment, same tier as send_transaction.
    (
        "vault.send_token",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    (
        "vault.send_transaction",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Label writes persist user metadata; mirrors the mutating admin surface.
    (
        "vault.set_account_label",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Persists the beta warning acknowledgement; mutating admin surface.
    (
        "vault.set_beta_gate",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Persists the opt-in fiat-display preference; mutating admin surface.
    (
        "vault.set_fiat_enabled",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Mutating admin surface; mirrors `vault.create_account` / send / sign / broadcast.
    (
        "vault.set_plugin_enabled",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Persists the Tor preference and reconfigures plugin HTTP clients;
    // mutating admin surface (mirrors set_beta_gate / set_plugin_enabled).
    (
        "vault.set_tor_enabled",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    (
        "vault.sign_multisig_psbt",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    (
        "vault.sign_transaction",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    ("vault.stage_mnemonic", AuthRule::Open),
    ("vault.status", AuthRule::Open),
    // Token balance is account data, same tier as vault.get_balance.
    (
        "vault.token_balance",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
    // Token metadata is a read-only contract read; mirrors validate_address.
    ("vault.token_metadata", AuthRule::Open),
    ("vault.unlock", AuthRule::Open),
    ("vault.validate_address", AuthRule::Open),
    (
        "vault.x402_pay",
        AuthRule::Requires(auth_core::AuthStatus::BiometricUnlocked),
    ),
];

/// Look up the rule for a method. `None` means denied (default-deny).
pub fn auth_rule(method: &str) -> Option<AuthRule> {
    AUTH_TABLE
        .iter()
        .find(|(m, _)| *m == method)
        .map(|(_, rule)| *rule)
}

/// The dispatch guard that enforces `AUTH_TABLE`. Installed by `register_vault_handlers`, so
/// every message — including one registered ad hoc later — passes through the table first.
///
/// F8: a method that requires authentication needs BOTH an ambient unlock (the vault must
/// currently be unlocked — a locked vault rejects even a previously valid token) and a
/// per-call capability token carried in `params.__capability`, minted at a sufficient level
/// and checked against the table. Missing/invalid tokens answer -32002 with
/// `data.capability` = `"missing"` / `"invalid"`.
///
/// Beta gate: AFTER the table/auth check succeeds, a call whose `params.network` string
/// resolves (across all registered plugins' `supported_networks`) to a `NetworkSpec` with
/// `is_testnet == false` is refused with `-32001` while the beta gate is not acknowledged.
/// Testnet/regtest networks, unknown network ids and calls without a string `network` pass
/// through to the handler. A contended plugin-host lock **fails closed** (the call is
/// treated as mainnet-locked), never fail-open.
///
/// Auto-lock: when the inactivity timer fires in the guard, the guard revokes every
/// capability token, withdraws every pending approval request (`ApprovalQueue::cancel_all`)
/// and wipes any plaintext seed/mnemonic it was given.
pub fn auth_guard(
    auth: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    plugin_host: Arc<RwLock<PluginHost>>,
    beta_gate: Arc<BetaGate>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
) -> ipc_core::handler::DispatchGuard {
    auth_guard_inner(
        auth,
        capabilities,
        plugin_host,
        beta_gate,
        approval_queue,
        None,
        None,
    )
}

/// Like [`auth_guard`], but also wipes the in-memory plaintext seed and
/// mnemonic when the auto-lock timer fires. The wipe is best-effort
/// (`try_write`) so the dispatch guard never blocks; a failed try is retried
/// by the explicit lock path.
pub fn auth_guard_with_secrets(
    auth: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    plugin_host: Arc<RwLock<PluginHost>>,
    beta_gate: Arc<BetaGate>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>,
    mnemonic: Arc<RwLock<Option<String>>>,
) -> ipc_core::handler::DispatchGuard {
    auth_guard_inner(
        auth,
        capabilities,
        plugin_host,
        beta_gate,
        approval_queue,
        Some(seed),
        Some(mnemonic),
    )
}

fn auth_guard_inner(
    auth: Arc<auth_core::AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    plugin_host: Arc<RwLock<PluginHost>>,
    beta_gate: Arc<BetaGate>,
    approval_queue: Arc<RwLock<ApprovalQueue>>,
    seed: Option<Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>>>,
    mnemonic: Option<Arc<RwLock<Option<String>>>>,
) -> ipc_core::handler::DispatchGuard {
    use zeroize::Zeroize;
    let seed_wipe = seed.clone();
    let mnemonic_wipe = mnemonic.clone();
    Arc::new(move |method: &str, params: &serde_json::Value| {
        match auth_rule(method) {
            Some(AuthRule::Open) => {}
            Some(AuthRule::Requires(required)) => {
                if let Err(e) = enforce_auth(&auth, required) {
                    // If the auto-lock timer fired, every minted capability dies with the
                    // unlocked window and no plaintext key material stays resident.
                    if auth.check_and_lock() {
                        capabilities.revoke_all();
                        // A blocked handler must never outlive the unlocked window that
                        // asked for consent: withdraw every pending approval request.
                        // `try_write` keeps the sync dispatch guard non-blocking; a
                        // contended queue's waiters also observe the auth state and
                        // cancel themselves on their next 200 ms poll.
                        if let Ok(mut queue) = approval_queue.try_write() {
                            queue.cancel_all();
                        }
                        if let Some(slot) = &seed_wipe
                            && let Ok(mut guard) = slot.try_write()
                            && let Some(mut seed) = guard.take()
                        {
                            seed.zeroize();
                        }
                        if let Some(slot) = &mnemonic_wipe
                            && let Ok(mut guard) = slot.try_write()
                            && let Some(mut phrase) = guard.take()
                        {
                            phrase.zeroize();
                        }
                    }
                    return Err(e);
                }
                let level = required_level(required);
                match params.get("__capability").and_then(|v| v.as_str()) {
                    Some(token) if capabilities.verify_for_method(token, required, method) => {
                        // Authorized activity counts as user interaction: keep
                        // the unlocked window alive while the session is in
                        // active use (inactivity auto-lock still fires after
                        // the configured idle period).
                        auth.touch();
                    }
                    Some(_) => {
                        return Err(RpcError::with_data(
                            -32002,
                            format!("Capability token required: {level}"),
                            json!({ "required_level": level, "capability": "invalid" }),
                        ));
                    }
                    None => {
                        return Err(RpcError::with_data(
                            -32002,
                            format!("Capability token required: {level}"),
                            json!({ "required_level": level, "capability": "missing" }),
                        ));
                    }
                }
            }
            None => {
                return Err(RpcError::with_data(
                    -32002,
                    format!("Method not permitted by the authorization table: {method}"),
                    json!({ "required_level": "denied", "method": method }),
                ));
            }
        }

        if mainnet_locked(&plugin_host, &beta_gate, params) {
            return Err(RpcError::with_data(
                -32001,
                mainnet_locked_message(),
                json!({ "beta_gate": "mainnet_locked" }),
            ));
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_core::AuthStatus;
    use serde_json::json;

    #[test]
    fn enforce_auth_allows_biometric_unlocked() {
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("test invariant");
        assert!(enforce_auth(&auth, AuthStatus::BiometricUnlocked).is_ok());
    }

    #[test]
    fn enforce_auth_rejects_unauthenticated_for_signing() {
        let auth = auth_core::AuthManager::new();
        let result = enforce_auth(&auth, AuthStatus::BiometricUnlocked);
        assert!(result.is_err());
        assert_eq!(result.expect_err("result must be Err").code, -32002);
    }

    #[test]
    fn enforce_auth_allows_hardware_required() {
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("test invariant");
        auth.request_hardware().expect("test invariant");
        assert!(enforce_auth(&auth, AuthStatus::HardwareRequired).is_ok());
    }

    #[test]
    fn enforce_auth_rejects_hardware_required_when_unauthenticated() {
        let auth = auth_core::AuthManager::new();
        let result = enforce_auth(&auth, AuthStatus::HardwareRequired);
        assert!(result.is_err());
        assert_eq!(result.expect_err("result must be Err").code, -32002);
    }

    #[test]
    fn enforce_auth_rejects_after_lock() {
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("test invariant");
        auth.lock();
        let result = enforce_auth(&auth, AuthStatus::BiometricUnlocked);
        assert!(result.is_err());
    }

    #[test]
    fn enforce_auth_status_after_try_biometric_is_unlocked() {
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("test invariant");
        assert_eq!(auth.status(), auth_core::AuthStatus::BiometricUnlocked);
    }

    #[test]
    fn enforce_auth_status_after_request_hardware() {
        let auth = auth_core::AuthManager::new();
        auth.try_biometric().expect("test invariant");
        auth.request_hardware().expect("test invariant");
        assert_eq!(auth.status(), auth_core::AuthStatus::HardwareRequired);
    }

    fn guard_fixture() -> (
        Arc<auth_core::AuthManager>,
        Arc<CapabilityAuthority>,
        ipc_core::handler::DispatchGuard,
    ) {
        let auth = Arc::new(auth_core::AuthManager::new());
        let caps = Arc::new(CapabilityAuthority::new());
        let host = Arc::new(RwLock::new(PluginHost::new()));
        let gate = Arc::new(BetaGate::new(
            std::env::temp_dir().join(format!("gullbur-guard-auth-{}", std::process::id())),
        ));
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let guard = auth_guard(Arc::clone(&auth), Arc::clone(&caps), host, gate, queue);
        (auth, caps, guard)
    }

    #[test]
    fn auth_guard_requires_missing_token_when_unlocked() {
        let (auth, _caps, guard) = guard_fixture();
        auth.try_biometric().expect("test invariant");
        let err = guard("vault.get_balance", &json!({})).expect_err("missing token rejected");
        assert_eq!(err.code, -32002);
        let data = err.data.expect("data present");
        assert_eq!(data["capability"], "missing");
        assert_eq!(data["required_level"], "biometric_unlocked");
        assert_eq!(err.message, "Capability token required: biometric_unlocked");
    }

    #[test]
    fn auth_guard_rejects_invalid_token_when_unlocked() {
        let (auth, _caps, guard) = guard_fixture();
        auth.try_biometric().expect("test invariant");
        let err = guard(
            "vault.get_balance",
            &json!({ "__capability": "not-a-real-token" }),
        )
        .expect_err("bogus token rejected");
        assert_eq!(err.code, -32002);
        let data = err.data.expect("data present");
        assert_eq!(data["capability"], "invalid");
        assert_eq!(data["required_level"], "biometric_unlocked");
    }

    #[test]
    fn auth_guard_accepts_valid_token_and_still_checks_level() {
        let (auth, caps, guard) = guard_fixture();
        auth.try_biometric().expect("test invariant");
        let token = caps.issue(AuthStatus::BiometricUnlocked);
        assert!(guard("vault.get_balance", &json!({ "__capability": token })).is_ok());

        // A HardwareRequired capability must not satisfy a BiometricUnlocked method,
        // even while the vault is unlocked (the table decides the required level).
        let hw_token = caps.issue(AuthStatus::HardwareRequired);
        let err = guard("vault.get_balance", &json!({ "__capability": hw_token }))
            .expect_err("hardware-tier capability cannot satisfy biometric tier");
        assert_eq!(err.code, -32002);
        let data = err.data.expect("data");
        assert_eq!(data["capability"], "invalid");
        assert_eq!(data["required_level"], "biometric_unlocked");

        // PasswordUnlocked satisfies BiometricUnlocked, like the old enforce_auth.
        let pw_token = caps.issue(AuthStatus::PasswordUnlocked);
        assert!(guard("vault.get_balance", &json!({ "__capability": pw_token })).is_ok());
    }

    #[test]
    fn auth_guard_rejects_token_outside_its_method_scope() {
        let (auth, caps, guard) = guard_fixture();
        auth.try_biometric().expect("test invariant");
        let token = caps.issue_scoped(AuthStatus::BiometricUnlocked, ["vault.get_balance"]);
        assert!(guard("vault.get_balance", &json!({ "__capability": token })).is_ok());
        let err = guard("vault.create_account", &json!({ "__capability": token }))
            .expect_err("token minted for get_balance must not authorize create_account");
        assert_eq!(err.code, -32002);
        let data = err.data.expect("data present");
        assert_eq!(
            data["capability"], "invalid",
            "out-of-scope token is reported exactly like an invalid token"
        );
        assert_eq!(data["required_level"], "biometric_unlocked");
    }

    #[test]
    fn auth_guard_rejects_previously_valid_token_after_lock() {
        let (auth, caps, guard) = guard_fixture();
        auth.try_biometric().expect("test invariant");
        let token = caps.issue(AuthStatus::BiometricUnlocked);
        assert!(guard("vault.get_balance", &json!({ "__capability": token })).is_ok());
        auth.lock();
        let err = guard("vault.get_balance", &json!({ "__capability": token }))
            .expect_err("locked vault rejects even a valid token");
        assert_eq!(err.code, -32002);
        assert_eq!(
            err.data.expect("data")["required_level"],
            "biometric_unlocked"
        );
    }

    #[test]
    fn auth_guard_revokes_all_capabilities_when_auto_lock_fires() {
        let (auth, caps, guard) = guard_fixture();
        auth.try_biometric().expect("test invariant");
        auth.set_auto_lock_duration(1);
        auth.touch();
        let token = caps.issue(AuthStatus::BiometricUnlocked);
        std::thread::sleep(std::time::Duration::from_millis(5));
        let err = guard("vault.get_balance", &json!({ "__capability": token }))
            .expect_err("auto-lock rejects the call");
        assert_eq!(err.code, -32002);
        assert!(
            caps.is_empty(),
            "auto-lock must revoke every live capability"
        );
    }

    #[test]
    fn auth_guard_with_secrets_wipes_plaintext_on_auto_lock() {
        let auth = Arc::new(auth_core::AuthManager::new());
        let caps = Arc::new(CapabilityAuthority::new());
        let host = Arc::new(RwLock::new(PluginHost::new()));
        let gate = Arc::new(BetaGate::new(
            std::env::temp_dir().join(format!("gullbur-guard-wipe-{}", std::process::id())),
        ));
        let seed: Arc<RwLock<Option<zeroize::Zeroizing<Vec<u8>>>>> =
            Arc::new(RwLock::new(Some(zeroize::Zeroizing::new(vec![7u8; 64]))));
        let mnemonic: Arc<RwLock<Option<String>>> =
            Arc::new(RwLock::new(Some("abandon abandon".to_string())));
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let guard = auth_guard_with_secrets(
            Arc::clone(&auth),
            Arc::clone(&caps),
            host,
            gate,
            Arc::clone(&queue),
            Arc::clone(&seed),
            Arc::clone(&mnemonic),
        );
        auth.try_biometric().expect("test invariant");
        auth.set_auto_lock_duration(1);
        auth.touch();
        let token = caps.issue(AuthStatus::BiometricUnlocked);
        std::thread::sleep(std::time::Duration::from_millis(5));
        let err = guard("vault.get_balance", &json!({ "__capability": token }))
            .expect_err("auto-lock rejects the call");
        assert_eq!(err.code, -32002);
        assert!(caps.is_empty());
        assert!(
            seed.try_read().expect("seed lock").is_none(),
            "auto-lock must wipe the plaintext seed"
        );
        assert!(
            mnemonic.try_read().expect("mnemonic lock").is_none(),
            "auto-lock must wipe the plaintext mnemonic"
        );
    }

    #[tokio::test]
    async fn auth_guard_cancels_pending_approvals_when_auto_lock_fires() {
        let queue = Arc::new(RwLock::new(ApprovalQueue::new()));
        let auth = Arc::new(auth_core::AuthManager::new());
        let caps = Arc::new(CapabilityAuthority::new());
        let host = Arc::new(RwLock::new(PluginHost::new()));
        let gate = Arc::new(BetaGate::new(
            std::env::temp_dir().join(format!("gullbur-guard-cancel-{}", std::process::id())),
        ));
        let guarded = auth_guard(
            Arc::clone(&auth),
            Arc::clone(&caps),
            host,
            gate,
            Arc::clone(&queue),
        );
        auth.try_biometric().expect("test invariant");
        let (id, _rx) = queue.write().await.submit(
            "ipc:capability",
            "vault.send_transaction",
            "Approve sending funds",
            std::collections::HashMap::new(),
            "0".repeat(64),
        );
        assert_eq!(queue.read().await.list_pending().len(), 1);
        auth.set_auto_lock_duration(1);
        auth.touch();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let err = guarded("vault.get_balance", &json!({})).expect_err("auto-lock rejects the call");
        assert_eq!(err.code, -32002);
        assert!(
            queue.read().await.list_pending().is_empty(),
            "auto-lock must cancel every pending approval ({id})"
        );
    }

    #[test]
    fn auth_guard_leaves_open_and_unlisted_rules_unchanged() {
        let (_auth, caps, guard) = guard_fixture();
        // Open methods need neither unlock nor token.
        assert!(guard("vault.status", &json!({})).is_ok());
        // Unlisted methods stay default-deny.
        let err =
            guard("vault.unlisted", &json!({ "__capability": "x" })).expect_err("default-deny");
        assert_eq!(err.data.expect("data")["required_level"], "denied");
        assert!(caps.is_empty());
    }
}
