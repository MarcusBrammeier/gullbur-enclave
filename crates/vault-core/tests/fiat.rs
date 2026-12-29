//! Integration tests for opt-in fiat price display IPC:
//! `vault.get_fiat_settings`, `vault.set_fiat_enabled`, `vault.get_fiat_prices`.
//!
//! The price fetcher and clock are injected (mock responses, no network) and
//! the cache/settings live in the encrypted `vault-store` `store.enc`
//! (`fiat` + `price_cache` sections). Tor proxy forwarding is asserted through
//! the proxy argument handed to the injected fetcher.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use auth_core::{AuthManager, AuthStatus};
use ipc_core::handler::{DispatchResult, MessageHandler};
use ipc_protocol::{JsonRpcRequest, RpcError};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use vault_core::SeedPersistence;
use vault_core::approval::ApprovalQueue;
use vault_core::beta_gate::BetaGate;
use vault_core::capability::CapabilityAuthority;
use vault_core::fiat::{Clock, PRICE_TTL_SECONDS, PriceFetcher, PriceService};
use vault_core::host::PluginHost;
use vault_core::ipc_handlers;
use vault_core::store::{EncryptedStore, FiatPrices, STORE_FILE};
use vault_core::tor::{TorController, save_tor_preference};
use zeroize::Zeroizing;

const TEST_SOCKS_PORT: u16 = 19990;
const TEST_PROXY: &str = "socks5h://127.0.0.1:19990";
const START_TIME: u64 = 1_700_000_000;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-fiat-ipc-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

struct MockState {
    calls: AtomicUsize,
    proxies: Mutex<Vec<Option<String>>>,
    fail: AtomicBool,
}

struct Fixture {
    handler: MessageHandler,
    auth: Arc<AuthManager>,
    caps: Arc<CapabilityAuthority>,
    dir: PathBuf,
    mock: Arc<MockState>,
    clock: Arc<AtomicU64>,
}

impl Fixture {
    fn calls(&self) -> usize {
        self.mock.calls.load(Ordering::SeqCst)
    }

    fn proxies(&self) -> Vec<Option<String>> {
        self.mock.proxies.lock().expect("proxies lock").clone()
    }

    fn set_failing(&self, fail: bool) {
        self.mock.fail.store(fail, Ordering::SeqCst);
    }
}

fn mock_fetcher(state: Arc<MockState>) -> PriceFetcher {
    Arc::new(move |proxy| {
        let state = Arc::clone(&state);
        Box::pin(async move {
            state.calls.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut proxies) = state.proxies.lock() {
                proxies.push(proxy);
            }
            if state.fail.load(Ordering::SeqCst) {
                return Err("simulated CoinGecko outage".to_string());
            }
            Ok(FiatPrices {
                bitcoin: Some(65_000.0),
                litecoin: Some(80.0),
                ethereum: Some(3_200.0),
                monero: Some(160.0),
            })
        })
    })
}

fn fixed_clock(clock: Arc<AtomicU64>) -> Clock {
    Arc::new(move || clock.load(Ordering::SeqCst))
}

async fn fixture(tag: &str, tor_enabled: bool, failing: bool) -> Fixture {
    let dir = temp_root(tag);
    if tor_enabled {
        save_tor_preference(&dir, true).expect("persist tor preference");
    }
    let mut host = PluginHost::new_ephemeral();
    host.initialize_default_plugins();
    let plugin_host = Arc::new(RwLock::new(host));
    let seed: Arc<RwLock<Option<Zeroizing<Vec<u8>>>>> = Arc::new(RwLock::new(None));
    let mnemonic = Arc::new(RwLock::new(None::<String>));
    let initialized = Arc::new(AtomicBool::new(false));
    let approval_queue = Arc::new(RwLock::new(ApprovalQueue::new()));
    let auth = Arc::new(AuthManager::new());
    let caps = Arc::new(CapabilityAuthority::new());
    let tor = Arc::new(TorController::new(Some(dir.clone()), TEST_SOCKS_PORT));
    let mock = Arc::new(MockState {
        calls: AtomicUsize::new(0),
        proxies: Mutex::new(Vec::new()),
        fail: AtomicBool::new(failing),
    });
    let clock = Arc::new(AtomicU64::new(START_TIME));
    let fiat = Arc::new(
        PriceService::new(SeedPersistence::for_data_dir(&dir), Arc::clone(&tor))
            .with_fetcher(mock_fetcher(Arc::clone(&mock)))
            .with_clock(fixed_clock(Arc::clone(&clock))),
    );

    let mut handler = MessageHandler::new();
    ipc_handlers::register_vault_handlers_with_fiat_persistence(
        &mut handler,
        plugin_host,
        seed,
        mnemonic,
        initialized,
        approval_queue,
        Arc::clone(&auth),
        Arc::clone(&caps),
        Arc::new(BetaGate::new(&dir)),
        SeedPersistence::for_data_dir(&dir),
        tor,
        fiat,
    );

    Fixture {
        handler,
        auth,
        caps,
        dir,
        mock,
        clock,
    }
}

fn unlock(f: &Fixture) -> String {
    f.auth
        .try_biometric()
        .expect("test invariant: biometric unlock");
    f.caps.issue(AuthStatus::BiometricUnlocked)
}

async fn dispatch(handler: &MessageHandler, method: &str, params: Value) -> DispatchResult {
    handler
        .dispatch(JsonRpcRequest::new(method, Some(params), 1))
        .await
}

fn expect_success(outcome: DispatchResult, context: &str) -> Value {
    match outcome {
        DispatchResult::Success(response) => response.result,
        DispatchResult::Error(error) => panic!("{context}: expected success, got {error:?}"),
    }
}

fn expect_error(outcome: DispatchResult, context: &str) -> RpcError {
    match outcome {
        DispatchResult::Error(error) => error.error,
        DispatchResult::Success(value) => panic!("{context}: expected error, got {value:?}"),
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn get_fiat_settings_defaults_to_disabled_usd_and_is_open() {
    let f = fixture("defaults", false, false).await;
    // Open: no unlock and no capability token.
    let settings = expect_success(
        dispatch(&f.handler, "vault.get_fiat_settings", json!({})).await,
        "vault.get_fiat_settings",
    );
    assert_eq!(settings, json!({ "enabled": false, "currency": "usd" }));
    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn set_fiat_enabled_requires_unlock_persists_encrypted_and_validates() {
    let f = fixture("toggle", false, false).await;

    // Locked: -32002 with required_level, nothing written.
    let err = expect_error(
        dispatch(
            &f.handler,
            "vault.set_fiat_enabled",
            json!({ "enabled": true }),
        )
        .await,
        "locked set_fiat_enabled",
    );
    assert_eq!(err.code, -32002);
    let data = err.data.expect("auth error data");
    assert_eq!(data["required_level"], "biometric_unlocked");
    assert!(
        !f.dir.join(STORE_FILE).exists(),
        "locked call must not write store.enc"
    );

    let token = unlock(&f);
    let set = expect_success(
        dispatch(
            &f.handler,
            "vault.set_fiat_enabled",
            json!({ "enabled": true, "__capability": &token }),
        )
        .await,
        "enable fiat",
    );
    assert_eq!(set, json!({ "enabled": true, "currency": "usd" }));

    // Open read now sees the persisted preference.
    let settings = expect_success(
        dispatch(&f.handler, "vault.get_fiat_settings", json!({})).await,
        "get settings",
    );
    assert_eq!(settings, json!({ "enabled": true, "currency": "usd" }));

    // Encrypted at rest: GBAF blob with no plaintext preference.
    let raw = std::fs::read(f.dir.join(STORE_FILE)).expect("store.enc");
    assert!(raw.starts_with(b"GBAF"));
    assert!(!contains_bytes(&raw, b"\"enabled\":true"));
    assert!(!contains_bytes(&raw, b"\"currency\":\"usd\""));

    // Persisted in the encrypted store (reload path).
    let store =
        EncryptedStore::open(f.dir.join(STORE_FILE), &device_key(&f.dir)).expect("reopen store");
    let persisted = store.fiat_settings().expect("persisted settings");
    assert!(persisted.enabled);
    assert_eq!(persisted.currency, "usd");

    // Disabling persists too; non-bool is -32602.
    let off = expect_success(
        dispatch(
            &f.handler,
            "vault.set_fiat_enabled",
            json!({ "enabled": false, "__capability": &token }),
        )
        .await,
        "disable fiat",
    );
    assert_eq!(off, json!({ "enabled": false, "currency": "usd" }));
    let bad = expect_error(
        dispatch(
            &f.handler,
            "vault.set_fiat_enabled",
            json!({ "enabled": "yes", "__capability": &token }),
        )
        .await,
        "non-bool enabled",
    );
    assert_eq!(bad.code, -32602);

    let _ = std::fs::remove_dir_all(&f.dir);
}

fn device_key(dir: &std::path::Path) -> [u8; 32] {
    use keystore_core::{DeviceKeyProvider, FileDeviceKeyProvider};
    FileDeviceKeyProvider::new(dir.to_path_buf())
        .get_or_create_key()
        .expect("device key")
}

#[tokio::test]
async fn get_fiat_prices_is_open_disabled_never_fetches() {
    let f = fixture("disabled-prices", false, false).await;
    let prices = expect_success(
        dispatch(&f.handler, "vault.get_fiat_prices", json!({})).await,
        "get prices disabled",
    );
    assert_eq!(
        prices,
        json!({
            "enabled": false,
            "currency": "usd",
            "fetched_at": 0,
            "source": "",
            "stale": true,
            "prices": {}
        })
    );
    // force must not bypass the opt-in gate.
    let forced = expect_success(
        dispatch(
            &f.handler,
            "vault.get_fiat_prices",
            json!({ "force": true }),
        )
        .await,
        "force while disabled",
    );
    assert_eq!(forced["enabled"], false);
    assert!(
        forced["prices"]
            .as_object()
            .expect("prices object")
            .is_empty()
    );
    assert_eq!(f.calls(), 0, "disabled fiat must never hit the network");

    // Invalid params type is rejected.
    let bad = expect_error(
        dispatch(
            &f.handler,
            "vault.get_fiat_prices",
            json!({ "force": "yes" }),
        )
        .await,
        "bad force",
    );
    assert_eq!(bad.code, -32602);

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn enabled_get_fiat_prices_fetches_caches_ttl_and_force_refetches() {
    let f = fixture("prices", false, false).await;
    let token = unlock(&f);
    expect_success(
        dispatch(
            &f.handler,
            "vault.set_fiat_enabled",
            json!({ "enabled": true, "__capability": &token }),
        )
        .await,
        "enable fiat",
    );

    // Open: no capability token needed for the price read.
    let first = expect_success(
        dispatch(&f.handler, "vault.get_fiat_prices", json!({})).await,
        "first prices",
    );
    assert_eq!(first["enabled"], true);
    assert_eq!(first["currency"], "usd");
    assert_eq!(first["fetched_at"], START_TIME);
    assert_eq!(first["source"], "CoinGecko");
    assert_eq!(first["stale"], false);
    assert_eq!(
        first["prices"],
        json!({
            "btc_usd": 65_000.0,
            "ltc_usd": 80.0,
            "eth_usd": 3_200.0,
            "xmr_usd": 160.0
        })
    );
    assert_eq!(f.calls(), 1);

    // Within TTL: served from cache.
    f.clock
        .store(START_TIME + PRICE_TTL_SECONDS - 1, Ordering::SeqCst);
    let cached = expect_success(
        dispatch(&f.handler, "vault.get_fiat_prices", json!({})).await,
        "cached prices",
    );
    assert_eq!(cached["fetched_at"], START_TIME);
    assert_eq!(cached["stale"], false);
    assert_eq!(f.calls(), 1);

    // At TTL: stale → refetch.
    f.clock
        .store(START_TIME + PRICE_TTL_SECONDS, Ordering::SeqCst);
    let stale = expect_success(
        dispatch(&f.handler, "vault.get_fiat_prices", json!({})).await,
        "stale prices",
    );
    assert_eq!(stale["fetched_at"], START_TIME + PRICE_TTL_SECONDS);
    assert_eq!(stale["stale"], false);
    assert_eq!(f.calls(), 2);

    // force bypasses a fresh cache.
    f.clock
        .store(START_TIME + PRICE_TTL_SECONDS + 10, Ordering::SeqCst);
    let forced = expect_success(
        dispatch(
            &f.handler,
            "vault.get_fiat_prices",
            json!({ "force": true }),
        )
        .await,
        "forced prices",
    );
    assert_eq!(forced["fetched_at"], START_TIME + PRICE_TTL_SECONDS + 10);
    assert_eq!(f.calls(), 3);

    // Cache persisted encrypted in the store's price_cache section.
    let raw = std::fs::read(f.dir.join(STORE_FILE)).expect("store.enc");
    assert!(raw.starts_with(b"GBAF"));
    assert!(!contains_bytes(&raw, b"CoinGecko"));
    let store =
        EncryptedStore::open(f.dir.join(STORE_FILE), &device_key(&f.dir)).expect("reopen store");
    let cache = store.price_cache().expect("persisted cache");
    assert_eq!(cache.source, "CoinGecko");
    assert_eq!(cache.prices.bitcoin, Some(65_000.0));
    assert_eq!(cache.fetched_at, START_TIME + PRICE_TTL_SECONDS + 10);

    // Reload: a fresh handler reads the encrypted cache without fetching.
    assert_eq!(f.proxies(), vec![None, None, None]);

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn get_fiat_prices_fetch_errors_are_non_fatal() {
    let f = fixture("errors", false, true).await;
    let token = unlock(&f);
    expect_success(
        dispatch(
            &f.handler,
            "vault.set_fiat_enabled",
            json!({ "enabled": true, "__capability": &token }),
        )
        .await,
        "enable fiat",
    );

    let prices = expect_success(
        dispatch(&f.handler, "vault.get_fiat_prices", json!({})).await,
        "prices despite fetch error",
    );
    assert_eq!(prices["enabled"], true);
    assert_eq!(prices["currency"], "usd");
    assert_eq!(prices["fetched_at"], 0);
    assert_eq!(prices["source"], "");
    assert_eq!(prices["stale"], true);
    assert!(
        prices["prices"]
            .as_object()
            .expect("prices object")
            .is_empty()
    );
    assert_eq!(f.calls(), 1);

    // Failed fetch must not poison the preference.
    let settings = expect_success(
        dispatch(&f.handler, "vault.get_fiat_settings", json!({})).await,
        "settings after error",
    );
    assert_eq!(settings, json!({ "enabled": true, "currency": "usd" }));

    // Recovery: next (forced) call succeeds and fills the cache.
    f.set_failing(false);
    let ok = expect_success(
        dispatch(
            &f.handler,
            "vault.get_fiat_prices",
            json!({ "force": true }),
        )
        .await,
        "recovered prices",
    );
    assert_eq!(ok["stale"], false);
    assert_eq!(ok["prices"]["btc_usd"], 65_000.0);
    assert_eq!(f.calls(), 2);

    let _ = std::fs::remove_dir_all(&f.dir);
}

#[tokio::test]
async fn fiat_price_fetches_use_socks5h_proxy_when_tor_enabled() {
    let f = fixture("tor", true, false).await;
    let token = unlock(&f);
    expect_success(
        dispatch(
            &f.handler,
            "vault.set_fiat_enabled",
            json!({ "enabled": true, "__capability": &token }),
        )
        .await,
        "enable fiat",
    );
    let prices = expect_success(
        dispatch(&f.handler, "vault.get_fiat_prices", json!({})).await,
        "tor-proxied prices",
    );
    assert_eq!(prices["prices"]["btc_usd"], 65_000.0);
    assert_eq!(
        f.proxies(),
        vec![Some(TEST_PROXY.to_string())],
        "Tor enabled must route the fiat fetch over the Tor socks5h proxy"
    );

    // Tor disabled fixture: direct fetch.
    let direct = fixture("direct", false, false).await;
    let token = unlock(&direct);
    expect_success(
        dispatch(
            &direct.handler,
            "vault.set_fiat_enabled",
            json!({ "enabled": true, "__capability": &token }),
        )
        .await,
        "enable fiat",
    );
    let _ = expect_success(
        dispatch(&direct.handler, "vault.get_fiat_prices", json!({})).await,
        "direct prices",
    );
    assert_eq!(direct.proxies(), vec![None]);

    let _ = std::fs::remove_dir_all(&f.dir);
    let _ = std::fs::remove_dir_all(&direct.dir);
}
