#![allow(unsafe_code)]
// Test-only binary: process-global env overrides for isolated integration runs.
//! Ledger hardware accounts (L2): `vault.ledger_status` and
//! `vault.ledger_import_evm_account` backed by a scripted `MockTransport`
//! device factory.
//!
//! Covers:
//! - `vault.ledger_status` Open, `available` false when the factory fails and
//!   true when a fake device is present;
//! - import creates an `hw:ledger:<address>` account with `hardware` metadata
//!   (kind/path/pubkey), default path/network/label, persisted to the encrypted
//!   `accounts.json` and listed by `vault.status` (survives a host reload);
//! - duplicate address → -32602 `account already exists`;
//! - locked vault → -32002; params validation and bad-path mapping;
//! - device errors (`NoDevice`, status word) → -32000 with message forwarded;
//! - send/sign/build/replace/token/multisig paths reject hardware accounts
//!   with -32000 `hardware-account signing is not implemented yet`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use auth_core::AuthManager;
use gullbur_ledger::mock::MockTransport;
use gullbur_ledger::{LedgerError, Transport};
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use serde_json::{Value, json};
use serial_test::serial;
use tokio::sync::RwLock;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::host::{HARDWARE_SIGNING_UNSUPPORTED, PluginHost};
use vault_core::ipc_handlers;
use vault_core::ledger::{LedgerManager, LedgerTransportFactory};

const ADDRESS: &str = "0x78a00e3eeb90690e56ed3442fa8ec00063bc503d";
const OTHER_ADDRESS: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const DEFAULT_PATH: &str = "m/44'/60'/0'/0/0";

fn test_pubkey() -> [u8; 65] {
    let mut key = [0x22u8; 65];
    key[0] = 0x04;
    key
}

fn eth_address_payload() -> Vec<u8> {
    let pubkey = test_pubkey();
    let mut payload = Vec::with_capacity(109);
    payload.push(65);
    payload.extend_from_slice(&pubkey);
    payload.push(40);
    // Address derived as keccak256(pubkey[1..65])[12..32] so eth.rs's
    // address-vs-pubkey verification accepts the scripted device response.
    payload.extend_from_slice(ADDRESS.trim_start_matches("0x").as_bytes());
    payload.extend_from_slice(&[0x90, 0x00]);
    payload
}

fn mock_ledger(payload: Vec<u8>) -> LedgerManager {
    let factory: LedgerTransportFactory = Arc::new(move || {
        let mut transport = MockTransport::new();
        transport.script_response(&payload)?;
        Ok(Box::new(transport) as Box<dyn Transport>)
    });
    LedgerManager::with_factory(factory)
}

fn failing_ledger(error: fn() -> LedgerError) -> LedgerManager {
    let factory: LedgerTransportFactory = Arc::new(move || Err(error()));
    LedgerManager::with_factory(factory)
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("gullbur-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    capabilities: Arc<CapabilityAuthority>,
    plugin_host: Arc<RwLock<PluginHost>>,
    home: PathBuf,
    beta_dir: PathBuf,
    original_home: Option<OsString>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        match &self.original_home {
            Some(home) => unsafe {
                std::env::set_var("HOME", home);
            },
            None => unsafe {
                std::env::remove_var("HOME");
            },
        }
        let _ = std::fs::remove_dir_all(&self.home);
        let _ = std::fs::remove_dir_all(&self.beta_dir);
    }
}

fn fixture(tag: &str, ledger: LedgerManager) -> Fixture {
    let home = temp_dir(&format!("ledger-accts-{tag}"));
    let original_home = std::env::var_os("HOME");
    unsafe {
        std::env::set_var("HOME", &home);
    }

    let mut host = PluginHost::new();
    host.initialize_default_plugins();
    let plugin_host = Arc::new(RwLock::new(host));

    let beta_dir = temp_dir(&format!("ledger-accts-{tag}-beta"));
    let beta_gate = BetaGate::new(&beta_dir);
    beta_gate
        .set_acknowledged(true)
        .expect("acknowledge isolated beta gate");

    let mut handler = MessageHandler::new();
    let seed = Arc::new(RwLock::new(None::<zeroize::Zeroizing<Vec<u8>>>));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    let capabilities = Arc::new(CapabilityAuthority::new());
    ipc_handlers::register_vault_handlers_with_ledger(
        &mut handler,
        Arc::clone(&plugin_host),
        seed,
        mnemonic,
        initialized,
        approval_queue,
        Arc::clone(&auth),
        Arc::clone(&capabilities),
        Arc::new(beta_gate),
        ledger,
    );
    Fixture {
        handler,
        auth,
        capabilities,
        plugin_host,
        home,
        beta_dir,
        original_home,
    }
}

async fn dispatch(handler: &MessageHandler, method: &str, params: Value) -> DispatchResult {
    handler
        .dispatch(JsonRpcRequest::new(method, Some(params), 1))
        .await
}

fn expect_success(outcome: DispatchResult, context: &str) -> Value {
    match outcome {
        DispatchResult::Success(v) => v.result,
        DispatchResult::Error(e) => panic!("{context}: expected success, got error: {:?}", e.error),
    }
}

fn expect_error(outcome: DispatchResult, context: &str) -> RpcError {
    match outcome {
        DispatchResult::Error(e) => e.error,
        DispatchResult::Success(v) => {
            panic!("{context}: expected error, got success: {:?}", v.result)
        }
    }
}

fn unlock(fixture: &Fixture) -> String {
    fixture
        .auth
        .try_biometric()
        .expect("test invariant: biometric unlock");
    fixture.capabilities.issue(fixture.auth.status())
}

#[tokio::test]
#[serial]
async fn ledger_status_is_open_and_reports_device_absence() {
    let fixture = fixture("status-absent", failing_ledger(|| LedgerError::NoDevice));
    // Open method: no unlock or capability token.
    let status = expect_success(
        dispatch(&fixture.handler, "vault.ledger_status", json!({})).await,
        "ledger_status with no device",
    );
    assert_eq!(status["available"], false);
    assert_eq!(status["kind"], "ledger");
}

#[tokio::test]
#[serial]
async fn ledger_status_reports_fake_device_available() {
    let fixture = fixture("status-present", mock_ledger(eth_address_payload()));
    let status = expect_success(
        dispatch(&fixture.handler, "vault.ledger_status", json!({})).await,
        "ledger_status with fake device",
    );
    assert_eq!(status["available"], true);
    assert_eq!(status["kind"], "ledger");
}

#[tokio::test]
#[serial]
async fn ledger_import_creates_persisted_hardware_account_and_status_lists_it() {
    let fixture = fixture("import", mock_ledger(eth_address_payload()));
    let capability = unlock(&fixture);

    let added = expect_success(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({
                "network": "sepolia",
                "label": "Device A",
                "__capability": capability,
            }),
        )
        .await,
        "ledger import",
    );
    assert_eq!(added["id"], format!("hw:ledger:{ADDRESS}"));
    assert_eq!(added["network"], "sepolia");
    assert_eq!(added["address"], ADDRESS);
    assert_eq!(added["label"], "Device A");
    assert_eq!(added["path"], DEFAULT_PATH);
    assert!(added.get("watch_only").is_none());
    assert_eq!(added["hardware"]["kind"], "ledger");
    assert_eq!(added["hardware"]["path"], DEFAULT_PATH);
    assert_eq!(
        added["hardware"]["pubkey"],
        hex::encode(test_pubkey()),
        "hardware pubkey must be the 65-byte hex returned by the device"
    );

    let host = fixture.plugin_host.read().await;
    assert!(host.is_hardware_address(ADDRESS));
    assert!(!host.is_hardware_address(OTHER_ADDRESS));
    assert!(
        !host.is_watch_only_address(ADDRESS),
        "a hardware account is distinct from a watch-only account"
    );
    drop(host);

    // vault.status lists the imported account with its hardware metadata.
    let status = expect_success(
        dispatch(&fixture.handler, "vault.status", json!({})).await,
        "vault.status",
    );
    let listed = status["accounts"]
        .as_array()
        .expect("accounts array")
        .iter()
        .find(|a| a["address"] == ADDRESS)
        .expect("hardware account listed in vault.status");
    assert_eq!(listed["hardware"]["kind"], "ledger");
    assert_eq!(listed["hardware"]["pubkey"], hex::encode(test_pubkey()));
    assert_eq!(listed["label"], "Device A");
    assert!(listed.get("watch_only").is_none());

    // Persisted encrypted at rest, not plaintext JSON.
    let accounts_file = fixture.home.join(".gullbur").join("accounts.json");
    let raw = std::fs::read(&accounts_file).expect("accounts.json persisted");
    assert!(
        serde_json::from_slice::<Value>(&raw).is_err(),
        "accounts.json must be encrypted at rest"
    );

    // A fresh host reloads the hardware account from the same HOME.
    let fresh = PluginHost::new();
    let reloaded = fresh
        .list_accounts()
        .into_iter()
        .find(|a| a.address == ADDRESS)
        .expect("hardware account reloaded from accounts.json");
    assert_eq!(reloaded.network, "sepolia");
    assert_eq!(reloaded.label.as_deref(), Some("Device A"));
    let hardware = reloaded.hardware.expect("hardware metadata persisted");
    assert_eq!(hardware.kind, "ledger");
    assert_eq!(hardware.path, DEFAULT_PATH);
    assert_eq!(hardware.pubkey, hex::encode(test_pubkey()));
    assert!(fresh.is_hardware_address(ADDRESS));
}

#[tokio::test]
#[serial]
async fn ledger_import_defaults_to_testnet_sepolia_and_ledger_label() {
    let fixture = fixture("defaults", mock_ledger(eth_address_payload()));
    let capability = unlock(&fixture);

    let added = expect_success(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({ "__capability": capability }),
        )
        .await,
        "ledger import with defaults",
    );
    assert_eq!(added["network"], "sepolia");
    assert_eq!(added["path"], DEFAULT_PATH);
    assert_eq!(added["label"], "Ledger 1");
    assert_eq!(added["hardware"]["path"], DEFAULT_PATH);
    assert_eq!(added["hardware"]["kind"], "ledger");
}

#[tokio::test]
#[serial]
async fn ledger_import_duplicate_address_is_invalid_params() {
    let fixture = fixture("duplicate", mock_ledger(eth_address_payload()));
    let capability = unlock(&fixture);

    expect_success(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({ "network": "sepolia", "__capability": capability }),
        )
        .await,
        "first import",
    );

    let duplicate = expect_error(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({ "network": "sepolia", "__capability": capability }),
        )
        .await,
        "duplicate import",
    );
    assert_eq!(duplicate.code, -32602);
    assert_eq!(duplicate.message, "account already exists");
}

#[tokio::test]
#[serial]
async fn ledger_import_requires_unlocked_vault() {
    let fixture = fixture("locked", mock_ledger(eth_address_payload()));
    let err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({ "network": "sepolia" }),
        )
        .await,
        "import while locked",
    );
    assert_eq!(err.code, -32002);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|d| d.get("required_level"))
            .and_then(|v| v.as_str()),
        Some("biometric_unlocked")
    );
}

#[tokio::test]
#[serial]
async fn ledger_import_validates_params_and_maps_bad_path() {
    let fixture = fixture("params", mock_ledger(eth_address_payload()));
    let capability = unlock(&fixture);

    // Device/transport is not reached for param errors.
    let cases = [
        (
            json!({ "path": 42, "__capability": capability }),
            "path must be a string",
        ),
        (
            json!({ "display": "yes", "__capability": capability }),
            "display must be a boolean",
        ),
        (
            json!({ "label": 7, "__capability": capability }),
            "label must be a string",
        ),
        (
            json!({ "network": 9, "__capability": capability }),
            "network must be a string",
        ),
        (
            json!({ "network": "bitcoin", "__capability": capability }),
            "is not an EVM network",
        ),
        (
            json!({ "network": "not-a-network", "__capability": capability }),
            "unknown network",
        ),
    ];
    for (params, needle) in cases {
        let err = expect_error(
            dispatch(&fixture.handler, "vault.ledger_import_evm_account", params).await,
            "invalid import params",
        );
        assert_eq!(err.code, -32602, "expected -32602 for {needle}: {err:?}");
        assert!(
            err.message.contains(needle),
            "expected '{needle}' in error, got: {}",
            err.message
        );
    }

    // Invalid BIP-32 path is reported by the Ledger layer and mapped to -32602.
    let bad_path = expect_error(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({ "network": "sepolia", "path": "m/44'/60'/oops", "__capability": capability }),
        )
        .await,
        "bad path",
    );
    assert_eq!(bad_path.code, -32602);
    assert!(
        bad_path.message.contains("invalid BIP-32 path"),
        "expected BadPath message, got: {}",
        bad_path.message
    );

    // Nothing was stored by any of the failed calls.
    let status = expect_success(
        dispatch(&fixture.handler, "vault.status", json!({})).await,
        "vault.status",
    );
    assert!(
        status["accounts"]
            .as_array()
            .expect("accounts array")
            .is_empty(),
        "failed imports must not create accounts"
    );
}

#[tokio::test]
#[serial]
async fn ledger_import_forwards_no_device_error() {
    let fixture = fixture("no-device", failing_ledger(|| LedgerError::NoDevice));
    let capability = unlock(&fixture);
    let err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({ "network": "sepolia", "__capability": capability }),
        )
        .await,
        "import without device",
    );
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("no Ledger device found"),
        "expected no-device message, got: {}",
        err.message
    );
}

#[tokio::test]
#[serial]
async fn ledger_import_forwards_status_word_error() {
    let fixture = fixture(
        "status-word",
        failing_ledger(|| LedgerError::Status(0x6985)),
    );
    let capability = unlock(&fixture);
    let err = expect_error(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({ "network": "sepolia", "__capability": capability }),
        )
        .await,
        "import rejected on device",
    );
    assert_eq!(err.code, -32000);
    assert!(
        err.message.contains("0x6985") && err.message.contains("DENY"),
        "expected status word forwarded, got: {}",
        err.message
    );
}

#[tokio::test]
#[serial]
async fn hardware_account_send_sign_build_paths_are_rejected() {
    let fixture = fixture("guard", mock_ledger(eth_address_payload()));
    let capability = unlock(&fixture);

    expect_success(
        dispatch(
            &fixture.handler,
            "vault.ledger_import_evm_account",
            json!({ "network": "sepolia", "__capability": capability }),
        )
        .await,
        "import hardware account",
    );

    // vault.send_transaction
    let send = expect_error(
        dispatch(
            &fixture.handler,
            "vault.send_transaction",
            json!({
                "network": "sepolia",
                "from": ADDRESS,
                "to": OTHER_ADDRESS,
                "amount": "1",
                "__capability": capability,
            }),
        )
        .await,
        "send from hardware account",
    );
    assert_eq!(send.code, -32000);
    assert_eq!(send.message, HARDWARE_SIGNING_UNSUPPORTED);

    // vault.sign_transaction (with from naming the hardware account)
    let sign = expect_error(
        dispatch(
            &fixture.handler,
            "vault.sign_transaction",
            json!({
                "network": "sepolia",
                "tx_hex": "00",
                "key_id": "x",
                "from": ADDRESS,
                "__capability": capability,
            }),
        )
        .await,
        "sign from hardware account",
    );
    assert_eq!(sign.code, -32000);
    assert_eq!(sign.message, HARDWARE_SIGNING_UNSUPPORTED);

    // vault.replace_transaction
    let replace = expect_error(
        dispatch(
            &fixture.handler,
            "vault.replace_transaction",
            json!({
                "network": "sepolia",
                "tx_hex": "00",
                "from": ADDRESS,
                "__capability": capability,
            }),
        )
        .await,
        "replace from hardware account",
    );
    assert_eq!(replace.code, -32000);
    assert_eq!(replace.message, HARDWARE_SIGNING_UNSUPPORTED);

    // vault.send_token
    let send_token = expect_error(
        dispatch(
            &fixture.handler,
            "vault.send_token",
            json!({
                "network": "sepolia",
                "token": OTHER_ADDRESS,
                "from": ADDRESS,
                "to": OTHER_ADDRESS,
                "amount": "1",
                "__capability": capability,
            }),
        )
        .await,
        "token send from hardware account",
    );
    assert_eq!(send_token.code, -32000);
    assert_eq!(send_token.message, HARDWARE_SIGNING_UNSUPPORTED);

    // vault.build_multisig_spend naming the hardware address
    let multisig = expect_error(
        dispatch(
            &fixture.handler,
            "vault.build_multisig_spend",
            json!({
                "network": "bitcoin-testnet",
                "multisig_address": ADDRESS,
                "to": OTHER_ADDRESS,
                "amount": "1000",
                "fee": "100",
                "__capability": capability,
            }),
        )
        .await,
        "multisig build from hardware address",
    );
    assert_eq!(multisig.code, -32000);
    assert_eq!(multisig.message, HARDWARE_SIGNING_UNSUPPORTED);

    // Host-level build guards (defense in depth).
    let host = fixture.plugin_host.read().await;
    let request = wallet_plugin::TxRequest {
        from: ADDRESS.to_string(),
        to: OTHER_ADDRESS.to_string(),
        amount: 1,
        fee_rate: None,
        fee_level: None,
    };
    let build = host
        .build_transaction(&request, "sepolia")
        .await
        .expect_err("host build must refuse hardware source");
    assert!(
        build.to_string().contains(HARDWARE_SIGNING_UNSUPPORTED),
        "unexpected host build error: {build}"
    );
    let token_build = host
        .build_token_transfer(OTHER_ADDRESS, ADDRESS, OTHER_ADDRESS, "1", "sepolia")
        .await
        .expect_err("host token build must refuse hardware source");
    assert!(
        token_build
            .to_string()
            .contains(HARDWARE_SIGNING_UNSUPPORTED),
        "unexpected host token error: {token_build}"
    );
    let multisig_host = host
        .build_multisig_spend("bitcoin-testnet", ADDRESS, OTHER_ADDRESS, 1000, 100)
        .await
        .expect_err("host multisig build must refuse hardware source");
    assert!(
        multisig_host
            .to_string()
            .contains(HARDWARE_SIGNING_UNSUPPORTED),
        "unexpected host multisig error: {multisig_host}"
    );
}
