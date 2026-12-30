//! Opt-in fiat price display service.
//!
//! [`PriceService`] reads the encrypted fiat preference (`fiat` section of
//! `store.enc`) and the cached price snapshot (`price_cache` section), and
//! fetches fresh CoinGecko simple prices when the cache is older than
//! [`PRICE_TTL_SECONDS`] (or `force` is requested). The source is the
//! keyless CoinGecko endpoint:
//!
//! <https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,litecoin,ethereum,monero&vs_currencies=usd>
//!
//! Privacy: when Tor is enabled the HTTP client is built with the
//! `socks5h://127.0.0.1:<port>` proxy from [`TorController::proxy_url`] (the
//! same proxy the plugins use), so price lookups do not reveal the user's IP
//! to CoinGecko. When fiat display is disabled (the default) no request is
//! ever made. Fetch errors are logged and never fatal: the cached snapshot is
//! returned with `stale: true` (or an empty price map when no cache exists).
//!
//! The fetcher and clock are injectable ([`PriceService::with_fetcher`],
//! [`PriceService::with_clock`]) so tests never touch the network.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::Mutex as AsyncMutex;

use crate::SeedPersistence;
use crate::store::{FiatPrices, FiatSettings, PriceCache};
use crate::tor::TorController;

/// Freshness window for the cached price snapshot (5 minutes).
pub const PRICE_TTL_SECONDS: u64 = 300;

/// Display name of the price source recorded in the cache and returned by IPC.
pub const COINGECKO_SOURCE: &str = "CoinGecko";

/// Keyless CoinGecko simple-price endpoint (USD quotes for the four chains).
pub const COINGECKO_PRICE_URL: &str = "https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,litecoin,ethereum,monero&vs_currencies=usd";

/// Timeout applied to a single price fetch.
const FETCH_TIMEOUT_SECONDS: u64 = 10;

/// CoinGecko ids mapped to the chain families the wallet supports, in the
/// order they are requested/stored.
pub const COIN_IDS: &[&str] = &["bitcoin", "litecoin", "ethereum", "monero"];

/// Future returned by a [`PriceFetcher`].
pub type FetchFuture = Pin<Box<dyn Future<Output = Result<FiatPrices, String>> + Send>>;

/// Injectable price fetcher: receives the normalised `socks5h://…` proxy URL
/// when Tor is enabled (`None` = direct connection) and returns USD prices.
pub type PriceFetcher = Arc<dyn Fn(Option<String>) -> FetchFuture + Send + Sync>;

/// Injectable unix-seconds clock (tests advance it to exercise the TTL).
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Fiat equivalents keyed by the wallet's chain symbols (`btc_usd`, …).
/// Missing prices are omitted from JSON.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct FiatPriceQuote {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub btc_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ltc_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eth_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xmr_usd: Option<f64>,
}

impl FiatPriceQuote {
    fn from_prices(prices: &FiatPrices) -> Self {
        fn tidy(value: Option<f64>) -> Option<f64> {
            value.filter(|v| v.is_finite() && *v > 0.0)
        }
        Self {
            btc_usd: tidy(prices.bitcoin),
            ltc_usd: tidy(prices.litecoin),
            eth_usd: tidy(prices.ethereum),
            xmr_usd: tidy(prices.monero),
        }
    }

    /// True when no coin price is available.
    pub fn is_empty(&self) -> bool {
        self.btc_usd.is_none()
            && self.ltc_usd.is_none()
            && self.eth_usd.is_none()
            && self.xmr_usd.is_none()
    }
}

/// Response shape of `vault.get_fiat_prices`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FiatPricesResponse {
    /// Persisted opt-in preference.
    pub enabled: bool,
    /// Quote currency (currently always `"usd"`).
    pub currency: String,
    /// Unix seconds of the cached snapshot (`0` = never fetched).
    pub fetched_at: u64,
    /// Source label of the cached snapshot (`"CoinGecko"`, or `""`).
    pub source: String,
    /// True when the snapshot is absent or older than [`PRICE_TTL_SECONDS`].
    pub stale: bool,
    /// USD prices keyed by chain symbol.
    pub prices: FiatPriceQuote,
}

/// True when a snapshot fetched at `fetched_at` is absent or expired at
/// `now` (TTL [`PRICE_TTL_SECONDS`]).
pub fn is_stale(fetched_at: u64, now: u64) -> bool {
    fetched_at == 0 || now.saturating_sub(fetched_at) >= PRICE_TTL_SECONDS
}

/// Parse the CoinGecko simple-price response
/// (`{"bitcoin":{"usd":123.4}, …}`) into [`FiatPrices`]. Unknown ids and
/// non-positive/non-finite values are ignored; a response with no usable
/// price is an error.
pub fn parse_coingecko_response(body: &serde_json::Value) -> Result<FiatPrices, String> {
    let object = body
        .as_object()
        .ok_or_else(|| "CoinGecko response is not a JSON object".to_string())?;
    let mut prices = FiatPrices::default();
    for id in COIN_IDS {
        let Some(quote) = object.get(*id).and_then(serde_json::Value::as_object) else {
            continue;
        };
        let Some(value) = quote.get("usd").and_then(serde_json::Value::as_f64) else {
            continue;
        };
        if value.is_finite() && value > 0.0 {
            prices.set(id, value);
        }
    }
    if !prices.any() {
        return Err("CoinGecko response contained no usable usd prices".to_string());
    }
    Ok(prices)
}

/// Build the reqwest client used for price fetches. When `proxy` is present
/// it is normalised to a `socks5h://…` URL (remote DNS from the Tor proxy).
pub fn build_http_client(proxy: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(FETCH_TIMEOUT_SECONDS))
        .user_agent(concat!("gullbur-enclave/", env!("CARGO_PKG_VERSION")));
    if let Some(raw) = proxy
        && let Some(url) = wallet_plugin::normalize_socks5_proxy(raw)
    {
        let proxy = reqwest::Proxy::all(&url)
            .map_err(|error| format!("invalid SOCKS5 proxy URL '{url}': {error}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|error| format!("build price HTTP client: {error}"))
}

async fn fetch_coin_gecko(proxy: Option<String>) -> Result<FiatPrices, String> {
    let client = build_http_client(proxy.as_deref())?;
    let response = client
        .get(COINGECKO_PRICE_URL)
        .send()
        .await
        .map_err(|error| format!("CoinGecko request failed: {error}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("CoinGecko returned HTTP {status}"));
    }
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|error| format!("CoinGecko response parse failed: {error}"))?;
    parse_coingecko_response(&body)
}

fn coin_gecko_fetcher(proxy: Option<String>) -> FetchFuture {
    Box::pin(fetch_coin_gecko(proxy))
}

/// Fiat price service shared by the IPC handlers and (`Vault`-side) callers.
pub struct PriceService {
    persistence: SeedPersistence,
    tor: Arc<TorController>,
    store_lock: Arc<AsyncMutex<()>>,
    fetcher: PriceFetcher,
    clock: Clock,
}

impl PriceService {
    /// Production service: CoinGecko fetcher, wall clock, Tor-aware proxy.
    pub fn new(persistence: SeedPersistence, tor: Arc<TorController>) -> Self {
        Self {
            persistence,
            tor,
            store_lock: Arc::new(AsyncMutex::new(())),
            fetcher: Arc::new(coin_gecko_fetcher),
            clock: Arc::new(unix_seconds),
        }
    }

    /// Override the price fetcher (tests inject mock responses; no network).
    pub fn with_fetcher(mut self, fetcher: PriceFetcher) -> Self {
        self.fetcher = fetcher;
        self
    }

    /// Override the unix-seconds clock (tests advance it to exercise the TTL).
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// The store write lock shared with the other `store.enc` handlers.
    pub fn store_lock(&self) -> Arc<AsyncMutex<()>> {
        Arc::clone(&self.store_lock)
    }

    /// Read the persisted fiat preference and cached snapshot, falling back to
    /// defaults (and logging) if the store cannot be read.
    async fn load_state(&self) -> (FiatSettings, PriceCache) {
        let _guard = self.store_lock.lock().await;
        match self.persistence.open_store_for_read() {
            Ok(store) => {
                let settings = store.fiat_settings().unwrap_or_else(|error| {
                    tracing::warn!("fiat settings unreadable (using defaults): {error}");
                    FiatSettings::default()
                });
                let cache = store.price_cache().unwrap_or_else(|error| {
                    tracing::warn!("fiat price cache unreadable (using empty cache): {error}");
                    PriceCache::default()
                });
                (settings, cache)
            }
            Err(error) => {
                tracing::warn!("fiat store open failed (using defaults): {error}");
                (FiatSettings::default(), PriceCache::default())
            }
        }
    }

    /// Persist a fresh price snapshot; failures are logged, never fatal.
    async fn persist_cache(&self, cache: &PriceCache) {
        let _guard = self.store_lock.lock().await;
        let result = self
            .persistence
            .open_store_for_write()
            .and_then(|mut store| {
                store
                    .set_price_cache(cache)
                    .map_err(|error| crate::VaultError::StoreError(error.to_string()))?;
                store
                    .save()
                    .map_err(|error| crate::VaultError::StoreError(error.to_string()))
            });
        if let Err(error) = result {
            tracing::warn!("failed to persist fiat price cache (non-fatal): {error}");
        }
    }

    /// Current snapshot. Fetches only when fiat display is enabled AND the
    /// cache is stale (or `force` is set). Fetch/store errors are non-fatal.
    pub async fn snapshot(&self, force: bool) -> FiatPricesResponse {
        let (settings, cache) = self.load_state().await;
        let mut effective = cache;
        let now = (self.clock)();
        if settings.enabled && (force || is_stale(effective.fetched_at, now)) {
            let proxy = if self.tor.enabled() {
                self.tor.proxy_url()
            } else {
                None
            };
            match (self.fetcher)(proxy).await {
                Ok(prices) if prices.any() && prices.is_valid() => {
                    let fresh = PriceCache {
                        fetched_at: (self.clock)(),
                        source: COINGECKO_SOURCE.to_string(),
                        prices,
                    };
                    self.persist_cache(&fresh).await;
                    effective = fresh;
                }
                Ok(_) => {
                    tracing::warn!(
                        "fiat price fetch returned no usable prices; keeping cached snapshot"
                    );
                }
                Err(error) => {
                    tracing::warn!("fiat price fetch failed (non-fatal): {error}");
                }
            }
        }
        let now = (self.clock)();
        FiatPricesResponse {
            enabled: settings.enabled,
            currency: settings.currency,
            fetched_at: effective.fetched_at,
            source: effective.source,
            stale: is_stale(effective.fetched_at, now),
            prices: FiatPriceQuote::from_prices(&effective.prices),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use crate::store::{FIAT_SECTION, FiatSettings};
    use crate::tor::save_tor_preference;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gullbur-fiat-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn sample_prices() -> FiatPrices {
        FiatPrices {
            bitcoin: Some(65_000.0),
            litecoin: Some(80.0),
            ethereum: Some(3_200.0),
            monero: Some(160.0),
        }
    }

    fn enable_fiat(dir: &std::path::Path) {
        let persistence = SeedPersistence::for_data_dir(dir);
        let mut store = persistence.open_store_for_write().expect("open store");
        store
            .set_fiat_settings(&FiatSettings {
                enabled: true,
                currency: "usd".to_string(),
            })
            .expect("set fiat settings");
        store.save().expect("save store");
    }

    struct MockFetcher {
        calls: Arc<AtomicUsize>,
        proxies: Arc<std::sync::Mutex<Vec<Option<String>>>>,
        result: Result<FiatPrices, String>,
    }

    impl MockFetcher {
        fn ok(prices: FiatPrices) -> Self {
            Self {
                calls: Arc::new(AtomicUsize::new(0)),
                proxies: Arc::new(std::sync::Mutex::new(Vec::new())),
                result: Ok(prices),
            }
        }

        fn err(message: &str) -> Self {
            Self {
                calls: Arc::new(AtomicUsize::new(0)),
                proxies: Arc::new(std::sync::Mutex::new(Vec::new())),
                result: Err(message.to_string()),
            }
        }

        fn into_fetcher(
            self,
        ) -> (
            PriceFetcher,
            Arc<AtomicUsize>,
            Arc<std::sync::Mutex<Vec<Option<String>>>>,
        ) {
            let calls = Arc::clone(&self.calls);
            let proxies = Arc::clone(&self.proxies);
            let result = self.result;
            let fetcher: PriceFetcher = Arc::new(move |proxy| {
                let calls = Arc::clone(&calls);
                let proxies = Arc::clone(&proxies);
                let result = result.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    if let Ok(mut guard) = proxies.lock() {
                        guard.push(proxy);
                    }
                    result
                })
            });
            (fetcher, self.calls, self.proxies)
        }
    }

    fn clock_from(counter: Arc<AtomicU64>) -> Clock {
        Arc::new(move || counter.load(Ordering::SeqCst))
    }

    #[test]
    fn parse_coingecko_maps_ids_and_ignores_unknown_or_invalid() {
        let body = serde_json::json!({
            "bitcoin": { "usd": 65000.5 },
            "litecoin": { "usd": 82.25 },
            "ethereum": { "usd": 3200.0 },
            "monero": { "usd": 161.75 },
            "dogecoin": { "usd": 0.12 }
        });
        let prices = parse_coingecko_response(&body).expect("parse");
        assert_eq!(prices.bitcoin, Some(65000.5));
        assert_eq!(prices.litecoin, Some(82.25));
        assert_eq!(prices.ethereum, Some(3200.0));
        assert_eq!(prices.monero, Some(161.75));

        // Partial response: missing/invalid entries are skipped, rest kept.
        let partial = serde_json::json!({
            "bitcoin": { "usd": 1.0 },
            "ethereum": { "usd": 0 },
            "monero": { "usd": -5 },
            "litecoin": {}
        });
        let prices = parse_coingecko_response(&partial).expect("partial parse");
        assert_eq!(prices.bitcoin, Some(1.0));
        assert_eq!(prices.litecoin, None);
        assert_eq!(prices.ethereum, None);
        assert_eq!(prices.monero, None);

        assert!(parse_coingecko_response(&serde_json::json!({})).is_err());
        assert!(parse_coingecko_response(&serde_json::json!({"error": "rate limited"})).is_err());
        assert!(parse_coingecko_response(&serde_json::json!([1, 2])).is_err());
    }

    #[test]
    fn stale_threshold_is_ttl_seconds_and_zero_means_never_fetched() {
        assert!(is_stale(0, 1_700_000_000));
        assert!(!is_stale(1_000, 1_299));
        assert!(is_stale(1_000, 1_300));
        assert!(is_stale(1_000, 2_000));
        assert_eq!(PRICE_TTL_SECONDS, 300);
    }

    #[test]
    fn http_client_builds_direct_and_socks5h() {
        assert!(build_http_client(None).is_ok());
        assert!(build_http_client(Some("127.0.0.1:9050")).is_ok());
        assert!(build_http_client(Some("socks5h://127.0.0.1:9050")).is_ok());
        // Unsupported scheme is rejected by reqwest's Proxy::all.
        assert!(build_http_client(Some("://bad-proxy")).is_err());
    }

    #[tokio::test]
    async fn disabled_fiat_never_fetches_and_reports_opt_in_state() {
        let dir = temp_dir("disabled");
        let tor = Arc::new(TorController::new(Some(dir.clone()), 19991));
        let mock = MockFetcher::ok(sample_prices());
        let (fetcher, calls, _proxies) = mock.into_fetcher();
        let service =
            PriceService::new(SeedPersistence::for_data_dir(&dir), tor).with_fetcher(fetcher);

        let snapshot = service.snapshot(false).await;
        assert!(!snapshot.enabled);
        assert_eq!(snapshot.currency, "usd");
        assert_eq!(snapshot.fetched_at, 0);
        assert_eq!(snapshot.source, "");
        assert!(snapshot.stale);
        assert!(snapshot.prices.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0, "disabled must not fetch");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn enabled_fetches_once_caches_for_ttl_and_force_refetches() {
        let dir = temp_dir("ttl");
        enable_fiat(&dir);
        let now = Arc::new(AtomicU64::new(1_700_000_000));
        let tor = Arc::new(TorController::new(Some(dir.clone()), 19992));
        let mock = MockFetcher::ok(sample_prices());
        let (fetcher, calls, _) = mock.into_fetcher();
        let service = PriceService::new(SeedPersistence::for_data_dir(&dir), tor)
            .with_fetcher(fetcher)
            .with_clock(clock_from(Arc::clone(&now)));

        let first = service.snapshot(false).await;
        assert!(first.enabled);
        assert_eq!(first.currency, "usd");
        assert_eq!(first.fetched_at, 1_700_000_000);
        assert_eq!(first.source, "CoinGecko");
        assert!(!first.stale);
        assert_eq!(first.prices.btc_usd, Some(65_000.0));
        assert_eq!(first.prices.ltc_usd, Some(80.0));
        assert_eq!(first.prices.eth_usd, Some(3_200.0));
        assert_eq!(first.prices.xmr_usd, Some(160.0));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Within TTL: cached, no new fetch.
        now.store(1_700_000_299, Ordering::SeqCst);
        let cached = service.snapshot(false).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cached.fetched_at, 1_700_000_000);
        assert!(!cached.stale);

        // At TTL boundary: stale → fetch again.
        now.store(1_700_000_300, Ordering::SeqCst);
        let refreshed = service.snapshot(false).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(refreshed.fetched_at, 1_700_000_300);
        assert!(!refreshed.stale);

        // force bypasses a fresh cache.
        now.store(1_700_000_310, Ordering::SeqCst);
        let forced = service.snapshot(true).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(forced.fetched_at, 1_700_000_310);

        // Cache persisted encrypted; a fresh service reads it without fetching.
        let tor2 = Arc::new(TorController::new(Some(dir.clone()), 19992));
        let mock2 = MockFetcher::ok(sample_prices());
        let (fetcher2, calls2, _) = mock2.into_fetcher();
        let service2 = PriceService::new(SeedPersistence::for_data_dir(&dir), tor2)
            .with_fetcher(fetcher2)
            .with_clock(clock_from(Arc::clone(&now)));
        now.store(1_700_000_320, Ordering::SeqCst);
        let persisted = service2.snapshot(false).await;
        assert_eq!(calls2.load(Ordering::SeqCst), 0);
        assert_eq!(persisted.fetched_at, 1_700_000_310);
        assert_eq!(persisted.source, "CoinGecko");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tor_enabled_passes_socks5h_proxy_to_fetcher() {
        let dir_on = temp_dir("tor-on");
        enable_fiat(&dir_on);
        save_tor_preference(&dir_on, true).expect("persist tor preference");
        let tor_on = Arc::new(TorController::new(Some(dir_on.clone()), 19993));
        assert!(tor_on.enabled());
        let mock = MockFetcher::ok(sample_prices());
        let (fetcher, _calls, proxies) = mock.into_fetcher();
        let service =
            PriceService::new(SeedPersistence::for_data_dir(&dir_on), tor_on).with_fetcher(fetcher);
        let snapshot = service.snapshot(false).await;
        assert_eq!(snapshot.prices.btc_usd, Some(65_000.0));
        let seen = proxies.lock().expect("seen proxies");
        assert_eq!(
            seen.as_slice(),
            &[Some("socks5h://127.0.0.1:19993".to_string())],
            "tor enabled must route the price fetch over socks5h"
        );

        let dir_off = temp_dir("tor-off");
        enable_fiat(&dir_off);
        let tor_off = Arc::new(TorController::new(Some(dir_off.clone()), 19993));
        assert!(!tor_off.enabled());
        let mock = MockFetcher::ok(sample_prices());
        let (fetcher, _calls, proxies) = mock.into_fetcher();
        let service = PriceService::new(SeedPersistence::for_data_dir(&dir_off), tor_off)
            .with_fetcher(fetcher);
        let _ = service.snapshot(false).await;
        let seen = proxies.lock().expect("seen proxies");
        assert_eq!(
            seen.as_slice(),
            &[None],
            "tor disabled uses a direct client"
        );

        let _ = std::fs::remove_dir_all(&dir_on);
        let _ = std::fs::remove_dir_all(&dir_off);
    }

    #[tokio::test]
    async fn fetch_errors_are_non_fatal_and_keep_or_return_empty_cache() {
        let dir = temp_dir("errors");
        enable_fiat(&dir);
        let now = Arc::new(AtomicU64::new(1_700_100_000));
        let tor = Arc::new(TorController::new(Some(dir.clone()), 19994));
        let mock = MockFetcher::err("offline");
        let (fetcher, calls, _) = mock.into_fetcher();
        let service = PriceService::new(SeedPersistence::for_data_dir(&dir), tor)
            .with_fetcher(fetcher)
            .with_clock(clock_from(Arc::clone(&now)));

        // No cache yet: non-fatal error returns empty stale prices, still enabled.
        let empty = service.snapshot(false).await;
        assert!(empty.enabled);
        assert_eq!(empty.fetched_at, 0);
        assert!(empty.stale);
        assert!(empty.prices.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Seed an old cache; a failing refresh keeps it and marks it stale.
        let persistence = SeedPersistence::for_data_dir(&dir);
        let mut store = persistence.open_store_for_write().expect("open store");
        store
            .set_price_cache(&PriceCache {
                fetched_at: 1_700_000_000,
                source: "CoinGecko".to_string(),
                prices: sample_prices(),
            })
            .expect("seed cache");
        store.save().expect("save cache");
        let kept = service.snapshot(true).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(kept.fetched_at, 1_700_000_000);
        assert_eq!(kept.source, "CoinGecko");
        assert!(kept.stale);
        assert_eq!(kept.prices.btc_usd, Some(65_000.0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn malformed_fiat_section_falls_back_to_defaults() {
        let dir = temp_dir("corrupt");
        let persistence = SeedPersistence::for_data_dir(&dir);
        let mut store = persistence.open_store_for_write().expect("open store");
        store.set_section(FIAT_SECTION, serde_json::json!("not-an-object"));
        store.save().expect("save");
        let tor = Arc::new(TorController::new(Some(dir.clone()), 19995));
        let mock = MockFetcher::ok(sample_prices());
        let (fetcher, calls, _) = mock.into_fetcher();
        let service = PriceService::new(persistence, tor).with_fetcher(fetcher);

        let snapshot = service.snapshot(false).await;
        assert!(!snapshot.enabled, "corrupt settings fall back to disabled");
        assert_eq!(snapshot.currency, "usd");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
