//! Light Wallet Server (monero-lws) opt-in sync backend.
//!
//! # Opt-in privacy trade-off
//!
//! The default XMR sync backend is the local scanner ([`crate::sync`]): it
//! walks the blockchain through `monerod` and the view secret never leaves the
//! process. Enabling [`crate::XmrSyncMode::LightWallet`] sends the account's
//! **address and view key** to the configured LWS server, which then sees the
//! account's incoming transactions and balance (and can correlate them). It is
//! strictly opt-in; nothing here is used unless the caller selects it.
//!
//! # Protocol (verified against `vtnerd/monero-lws` master)
//!
//! Sources: `docs/api/wallet.yaml`, `src/rpc/light_wallet.cpp`,
//! `src/rpc/light_wallet.h`, `src/rest_server.cpp` in monero-lws.
//!
//! * Every wallet endpoint is HTTP `POST` with `Content-Type: application/json`.
//! * Requests authenticate with `{"address": <base58>, "view_key": <64 hex>}`
//!   in the body on every call. monero-lws has no session token and no
//!   `account_id`; the account is identified by its address. There is no
//!   wallet-facing `/add_account`: account creation is `POST /login` with
//!   `create_account: true, generated_locally: true` (the admin API has a
//!   separate password-protected `/add_account` that wallets must not use).
//! * `POST /login` answers `{new_address, generated_locally, lookahead}`;
//!   calling it for an existing account is idempotent (`new_address: false`).
//! * `POST /get_address_info` answers `locked_funds`, `total_received`,
//!   `total_sent` (uint64 encoded as JSON strings), `scanned_height`,
//!   `scanned_block_height`, `start_height`, `transaction_height`,
//!   `blockchain_height` (JSON numbers), `spent_outputs`, `lookahead`, ...
//! * `POST /get_address_txs` (optional `receives: bool`, default false) answers
//!   `total_received`, scan progress + `blockchain_height`, and `transactions`:
//!   `{id, hash, timestamp, total_received, total_sent, fee, unlock_time,
//!   height, coinbase, mempool, mixin, spent_outputs, ...}`. `transactions`
//!   is omitted when empty; mempool entries omit `timestamp` and `height`.
//! * `POST /get_unspent_outs` (`address`, `view_key`, `amount`, optional
//!   `mixin`, `use_dust`, `dust_threshold`) answers `per_byte_fee`, `fee_mask`,
//!   `amount`, `outputs[]`, `fees[]` — not needed for balance/history.
//! * Errors are HTTP status codes with an empty body (400 invalid JSON/address,
//!   403 account missing/disabled or bad view key, 405 not POST, 500 general,
//!   503 database/daemon unavailable). A MyMonero-style `{"error": "..."}`
//!   JSON body is still recognised when a compatible server sends one.
//!
//! Unknown JSON fields are ignored; numeric fields accept both JSON strings
//! (LWS `safe_uint64`) and JSON numbers for compatibility with other
//! monero-lws-compatible servers.

use serde_json::Value;
use wallet_plugin::{Balance, PluginError, TxRecord, TxStatus};

/// HTTP timeout for LWS calls (seconds).
const LWS_TIMEOUT_SECS: u64 = 60;

/// Result of `POST /login` (account registration / check).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LwsAccount {
    /// True when the server registered this address for the first time.
    pub new_address: bool,
    /// Echo of the `generated_locally` flag stored with the account.
    pub generated_locally: bool,
    /// Scan start height when the server reports one. monero-lws master does
    /// not send it in `login_response`; older/compatible servers may.
    pub start_height: Option<u64>,
}

/// Balance-relevant fields of `POST /get_address_info`.
///
/// LWS semantics: `total_received` is the sum of all outputs ever received by
/// the account, `total_sent` is the sum of outputs the server considers spent
/// (candidate spends — the server has no spend key/key images), and
/// `locked_funds` is the part of the received outputs that is not yet
/// spendable (unlock time in the future or fewer than 10 confirmations).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LwsAddressInfo {
    pub locked_funds: u64,
    pub total_received: u64,
    pub total_sent: u64,
    pub scanned_height: u64,
    pub scanned_block_height: u64,
    pub start_height: u64,
    pub transaction_height: u64,
    pub blockchain_height: u64,
}

/// One entry of `transactions[]` in `POST /get_address_txs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LwsTx {
    pub id: u64,
    pub hash: String,
    /// `YYYY-MM-DDTHH:MM:SSZ` (omitted for mempool transactions).
    pub timestamp: Option<String>,
    pub total_received: u64,
    pub total_sent: u64,
    pub fee: Option<u64>,
    pub unlock_time: u64,
    /// Block height; `None` for mempool transactions.
    pub height: Option<u64>,
    pub payment_id: Option<String>,
    pub coinbase: bool,
    pub mempool: bool,
    pub mixin: u32,
}

/// Parsed `POST /get_address_txs` response (includes the chain tip needed to
/// turn a transaction height into a confirmation count).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LwsAddressTxs {
    pub total_received: u64,
    pub scanned_height: u64,
    pub scanned_block_height: u64,
    pub start_height: u64,
    pub transaction_height: u64,
    pub blockchain_height: u64,
    pub transactions: Vec<LwsTx>,
}

// ── JSON parsing helpers ───────────────────────────────────────────────────

/// Accept both LWS `safe_uint64` strings and plain JSON numbers.
fn u64_from_json(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn as_object<'a>(
    value: &'a Value,
    what: &str,
) -> Result<&'a serde_json::Map<String, Value>, PluginError> {
    value.as_object().ok_or_else(|| {
        PluginError::NetworkError(format!("LWS {what} response is not a JSON object"))
    })
}

fn required_u64(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<u64, PluginError> {
    let value = obj.get(field).ok_or_else(|| {
        PluginError::NetworkError(format!("LWS {what} response missing '{field}'"))
    })?;
    u64_from_json(value).ok_or_else(|| {
        PluginError::NetworkError(format!(
            "LWS {what} response field '{field}' is not an unsigned 64-bit integer"
        ))
    })
}

fn optional_u64(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<u64>, PluginError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => u64_from_json(value).map(Some).ok_or_else(|| {
            PluginError::NetworkError(format!(
                "LWS {what} response field '{field}' is not an unsigned 64-bit integer"
            ))
        }),
    }
}

fn required_bool(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<bool, PluginError> {
    match obj.get(field) {
        Some(Value::Bool(flag)) => Ok(*flag),
        None => Err(PluginError::NetworkError(format!(
            "LWS {what} response missing '{field}'"
        ))),
        Some(_) => Err(PluginError::NetworkError(format!(
            "LWS {what} response field '{field}' is not a boolean"
        ))),
    }
}

fn optional_bool(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<bool>, PluginError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(PluginError::NetworkError(format!(
            "LWS {what} response field '{field}' is not a boolean"
        ))),
    }
}

fn optional_string(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<String>, PluginError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(PluginError::NetworkError(format!(
            "LWS {what} response field '{field}' is not a string"
        ))),
    }
}

/// Parse a `POST /login` response body.
pub fn parse_login_response(value: &Value) -> Result<LwsAccount, PluginError> {
    let obj = as_object(value, "login")?;
    Ok(LwsAccount {
        new_address: required_bool(obj, "new_address", "login")?,
        generated_locally: optional_bool(obj, "generated_locally", "login")?.unwrap_or(false),
        start_height: optional_u64(obj, "start_height", "login")?,
    })
}

/// Parse a `POST /get_address_info` response body.
///
/// `locked_funds`, `total_received`, `total_sent` and `blockchain_height` are
/// required; scan-progress fields default to `0` when absent.
pub fn parse_address_info_response(value: &Value) -> Result<LwsAddressInfo, PluginError> {
    let obj = as_object(value, "get_address_info")?;
    let what = "get_address_info";
    Ok(LwsAddressInfo {
        locked_funds: required_u64(obj, "locked_funds", what)?,
        total_received: required_u64(obj, "total_received", what)?,
        total_sent: required_u64(obj, "total_sent", what)?,
        scanned_height: optional_u64(obj, "scanned_height", what)?.unwrap_or(0),
        scanned_block_height: optional_u64(obj, "scanned_block_height", what)?.unwrap_or(0),
        start_height: optional_u64(obj, "start_height", what)?.unwrap_or(0),
        transaction_height: optional_u64(obj, "transaction_height", what)?.unwrap_or(0),
        blockchain_height: required_u64(obj, "blockchain_height", what)?,
    })
}

fn parse_transaction(value: &Value) -> Result<LwsTx, PluginError> {
    let what = "get_address_txs transaction";
    let obj = as_object(value, what)?;
    let hash = obj
        .get("hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|hash| !hash.is_empty())
        .ok_or_else(|| PluginError::NetworkError(format!("LWS {what} missing string 'hash'")))?;
    let mixin_raw = optional_u64(obj, "mixin", what)?.unwrap_or(0);
    let mixin = u32::try_from(mixin_raw).map_err(|_| {
        PluginError::NetworkError(format!("LWS {what} field 'mixin' exceeds the 32-bit range"))
    })?;
    Ok(LwsTx {
        id: optional_u64(obj, "id", what)?.unwrap_or(0),
        hash: hash.to_string(),
        timestamp: optional_string(obj, "timestamp", what)?,
        total_received: required_u64(obj, "total_received", what)?,
        total_sent: optional_u64(obj, "total_sent", what)?.unwrap_or(0),
        fee: optional_u64(obj, "fee", what)?,
        unlock_time: optional_u64(obj, "unlock_time", what)?.unwrap_or(0),
        height: optional_u64(obj, "height", what)?,
        payment_id: optional_string(obj, "payment_id", what)?,
        coinbase: optional_bool(obj, "coinbase", what)?.unwrap_or(false),
        mempool: optional_bool(obj, "mempool", what)?.unwrap_or(false),
        mixin,
    })
}

/// Parse a `POST /get_address_txs` response body.
///
/// monero-lws omits `transactions` when the list is empty, so a missing array
/// is an empty history rather than an error.
pub fn parse_address_txs_response(value: &Value) -> Result<LwsAddressTxs, PluginError> {
    let obj = as_object(value, "get_address_txs")?;
    let what = "get_address_txs";
    let mut transactions = Vec::new();
    match obj.get("transactions") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            transactions.reserve(items.len());
            for item in items {
                transactions.push(parse_transaction(item)?);
            }
        }
        Some(_) => {
            return Err(PluginError::NetworkError(format!(
                "LWS {what} response field 'transactions' is not an array"
            )));
        }
    }
    Ok(LwsAddressTxs {
        total_received: optional_u64(obj, "total_received", what)?.unwrap_or(0),
        scanned_height: optional_u64(obj, "scanned_height", what)?.unwrap_or(0),
        scanned_block_height: optional_u64(obj, "scanned_block_height", what)?.unwrap_or(0),
        start_height: optional_u64(obj, "start_height", what)?.unwrap_or(0),
        transaction_height: optional_u64(obj, "transaction_height", what)?.unwrap_or(0),
        blockchain_height: required_u64(obj, "blockchain_height", what)?,
        transactions,
    })
}

// ── Pure mapping helpers ───────────────────────────────────────────────────

/// Map an LWS `get_address_info` response to a plugin [`Balance`].
///
/// LWS reports the *total* balance as `total_received - total_sent` (the server
/// only sees candidate spends, never key images) and reports the not-yet-
/// spendable part of the received outputs as `locked_funds` (unlock time in
/// the future or fewer than 10 confirmations). `confirmed` carries that LWS
/// total balance — the same notion the local scanner uses (confirmed = every
/// owned output) — and `unconfirmed` carries the locked, pending portion.
/// Spendable balance is `confirmed - unconfirmed`. Amounts are piconero decimal
/// strings; subtraction saturates instead of underflowing.
pub fn balance_from_address_info(info: &LwsAddressInfo) -> Balance {
    Balance {
        confirmed: info
            .total_received
            .saturating_sub(info.total_sent)
            .to_string(),
        unconfirmed: info.locked_funds.to_string(),
        unit: "XMR".into(),
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil` algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse an LWS ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix
/// seconds. Returns `None` for malformed text or an impossible calendar date.
pub fn timestamp_to_unix(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: i64 = text.get(5..7)?.parse().ok()?;
    let day: i64 = text.get(8..10)?.parse().ok()?;
    let hour: i64 = text.get(11..13)?.parse().ok()?;
    let minute: i64 = text.get(14..16)?.parse().ok()?;
    let second: i64 = text.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || day > days_in_month(year, month)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    u64::try_from(secs).ok()
}

/// Map one LWS transaction to a plugin [`TxRecord`].
///
/// `amount` is the transaction's `total_received` (piconero decimal string),
/// `fee` is forwarded when the server reports it, `timestamp` is parsed from
/// the ISO-8601 string, and the status uses `blockchain_height` from the same
/// response: `confirmations = blockchain_height - height + 1` for mined
/// transactions, `Pending` for mempool (or height-less) entries.
pub fn tx_to_record(tx: &LwsTx, account_address: &str, blockchain_height: u64) -> TxRecord {
    let block_height = if tx.mempool { None } else { tx.height };
    let status = match block_height {
        Some(height) if !tx.mempool => TxStatus::Confirmed {
            confirmations: blockchain_height.saturating_sub(height).saturating_add(1),
        },
        _ => TxStatus::Pending,
    };
    let timestamp = if tx.mempool {
        None
    } else {
        tx.timestamp.as_deref().and_then(timestamp_to_unix)
    };
    TxRecord {
        txid: tx.hash.clone(),
        from_address: None,
        to_address: Some(account_address.to_string()),
        amount: tx.total_received.to_string(),
        fee: tx.fee.map(|fee| fee.to_string()),
        block_height,
        timestamp,
        status,
    }
}

/// Map LWS transactions to [`TxRecord`] rows sorted newest-first (mempool
/// entries first, then height descending, txid descending tiebreak), matching
/// the local scanner's ordering.
pub fn txs_to_records(
    txs: &[LwsTx],
    account_address: &str,
    blockchain_height: u64,
) -> Vec<TxRecord> {
    let mut records: Vec<TxRecord> = txs
        .iter()
        .map(|tx| tx_to_record(tx, account_address, blockchain_height))
        .collect();
    records.sort_by(|left, right| {
        let left_key = (left.block_height.unwrap_or(u64::MAX), left.txid.as_str());
        let right_key = (right.block_height.unwrap_or(u64::MAX), right.txid.as_str());
        right_key.cmp(&left_key)
    });
    records
}

// ── HTTP error / body decoding ─────────────────────────────────────────────

fn error_detail_from_value(error: &Value) -> Option<String> {
    match error {
        Value::String(text) => {
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        other => other
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|message| !message.is_empty())
            .map(str::to_string)
            .or_else(|| Some(other.to_string())),
    }
}

fn server_error_message(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    if let Some(error) = value.get("error")
        && let Some(message) = error_detail_from_value(error)
    {
        return Some(message);
    }
    value
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|message| !message.is_empty())
        .map(str::to_string)
}

fn status_reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Build the [`PluginError::NetworkError`] for a non-2xx LWS response.
///
/// monero-lws sends an empty body with its status code; if a compatible server
/// sends `{"error": ...}` or `{"message": ...}`, that server message is
/// included. Otherwise a short plain-text body is included verbatim (bounded).
pub fn http_error(endpoint: &str, status: u16, body: &str) -> PluginError {
    let reason = status_reason(status);
    let detail = server_error_message(body).or_else(|| {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.chars().take(200).collect::<String>())
        }
    });
    match detail {
        Some(message) => {
            PluginError::NetworkError(format!("LWS {endpoint} HTTP {status} {reason}: {message}"))
        }
        None => PluginError::NetworkError(format!("LWS {endpoint} HTTP {status} {reason}")),
    }
}

/// Decode an LWS response body into JSON.
///
/// Non-2xx statuses and 200 responses containing an `error` field become
/// [`PluginError::NetworkError`] with the status / server message; malformed
/// JSON also becomes a [`PluginError::NetworkError`].
pub fn decode_lws_json(endpoint: &str, status: u16, body: &str) -> Result<Value, PluginError> {
    if !(200..300).contains(&status) {
        return Err(http_error(endpoint, status, body));
    }
    let value: Value = serde_json::from_str(body).map_err(|e| {
        PluginError::NetworkError(format!("LWS {endpoint} returned malformed JSON: {e}"))
    })?;
    if let Some(error) = value.get("error") {
        let message = error_detail_from_value(error).unwrap_or_else(|| error.to_string());
        return Err(PluginError::NetworkError(format!(
            "LWS {endpoint} error: {message}"
        )));
    }
    Ok(value)
}

// ── Request body builders (pure, unit-tested) ──────────────────────────────

/// `{"address", "view_key"}` credentials sent on every LWS wallet call.
pub(crate) fn credentials_body(address: &str, view_key_hex: &str) -> Value {
    serde_json::json!({
        "address": address.trim(),
        "view_key": view_key_hex.trim(),
    })
}

/// `POST /login` body that registers a locally generated account.
pub(crate) fn login_body(address: &str, view_key_hex: &str) -> Value {
    let mut body = credentials_body(address, view_key_hex);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("create_account".into(), Value::Bool(true));
        obj.insert("generated_locally".into(), Value::Bool(true));
    }
    body
}

/// `POST /get_address_txs` body (no incremental `since_tx_id` filtering).
pub(crate) fn address_txs_body(address: &str, view_key_hex: &str) -> Value {
    let mut body = credentials_body(address, view_key_hex);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("receives".into(), Value::Bool(false));
    }
    body
}

// ── Client ─────────────────────────────────────────────────────────────────

/// Minimal monero-lws HTTP/JSON client used by the LightWallet sync mode.
#[derive(Debug)]
pub struct LwsClient {
    base_url: String,
    client: reqwest::Client,
}

impl LwsClient {
    /// Build a client for an LWS base URL such as `https://lws.example.org`
    /// (a trailing slash is trimmed). `socks5_proxy` is honoured when the
    /// plugin has one configured.
    pub fn new(
        base_url: impl Into<String>,
        socks5_proxy: Option<&str>,
    ) -> Result<Self, PluginError> {
        let base_url = base_url.into();
        let base_url = base_url.trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(PluginError::NetworkError("LWS base URL is empty".into()));
        }
        let mut builder =
            reqwest::Client::builder().timeout(std::time::Duration::from_secs(LWS_TIMEOUT_SECS));
        if let Some(proxy_url) = socks5_proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy_url).map_err(|e| {
                PluginError::Internal(format!("invalid socks5 proxy for LWS: {e}"))
            })?);
        }
        let client = builder
            .build()
            .map_err(|e| PluginError::Internal(format!("failed to build LWS client: {e}")))?;
        Ok(Self { base_url, client })
    }

    /// The normalised base URL (no trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn post(&self, endpoint: &str, body: Value) -> Result<Value, PluginError> {
        let url = format!("{}{}", self.base_url, endpoint);
        let response = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| PluginError::NetworkError(format!("LWS {endpoint}: {e}")))?;
        let status = response.status().as_u16();
        let text = response.text().await.map_err(|e| {
            PluginError::NetworkError(format!("LWS {endpoint}: failed reading response body: {e}"))
        })?;
        decode_lws_json(endpoint, status, &text)
    }

    /// Register (or confirm) the account with the LWS.
    ///
    /// Uses `POST /login` with `create_account: true, generated_locally: true`.
    /// monero-lws has no wallet-facing `/add_account` and returns no account
    /// id/token: subsequent calls re-send the same address + view key, and an
    /// already-registered account answers `new_address: false`.
    pub async fn add_account(
        &self,
        address: &str,
        view_key_hex: &str,
    ) -> Result<LwsAccount, PluginError> {
        let value = self
            .post("/login", login_body(address, view_key_hex))
            .await?;
        parse_login_response(&value)
    }

    /// Fetch balance totals via `POST /get_address_info`.
    pub async fn address_info(
        &self,
        address: &str,
        view_key_hex: &str,
    ) -> Result<LwsAddressInfo, PluginError> {
        let value = self
            .post("/get_address_info", credentials_body(address, view_key_hex))
            .await?;
        parse_address_info_response(&value)
    }

    /// Fetch history + scan state via `POST /get_address_txs`.
    pub async fn address_txs_state(
        &self,
        address: &str,
        view_key_hex: &str,
    ) -> Result<LwsAddressTxs, PluginError> {
        let value = self
            .post("/get_address_txs", address_txs_body(address, view_key_hex))
            .await?;
        parse_address_txs_response(&value)
    }

    /// Fetch only the transaction list via `POST /get_address_txs`.
    pub async fn address_txs(
        &self,
        address: &str,
        view_key_hex: &str,
    ) -> Result<Vec<LwsTx>, PluginError> {
        Ok(self
            .address_txs_state(address, view_key_hex)
            .await?
            .transactions)
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures mirror the wire shape emitted by monero-lws
    // (src/rpc/light_wallet.cpp `write_bytes` + docs/api/wallet.yaml).
    const ADDRESS_INFO_FIXTURE: &str = r#"{
        "locked_funds": "300000000000",
        "total_received": "5000000000000",
        "total_sent": "1000000000000",
        "scanned_height": 3300000,
        "scanned_block_height": 3300000,
        "start_height": 3200000,
        "transaction_height": 3300000,
        "blockchain_height": 3300005,
        "lookahead_fail": 0,
        "lookahead": {"maj_i": 0, "min_i": 0},
        "spent_outputs": [
            {
                "amount": "1000000000000",
                "key_image": "ee171270296bbc26d5be4455b6313e1a2086a92080e205f77d6f861f8e5fd205",
                "tx_pub_key": "ee171270296bbc26d5be4455b6313e1a2086a92080e205f77d6f861f8e5fd205",
                "out_index": 1,
                "mixin": 15,
                "sender": {"maj_i": 0, "min_i": 0}
            }
        ],
        "rates": {"USD": 150.5, "EUR": 140.2}
    }"#;

    const ADDRESS_TXS_FIXTURE: &str = r#"{
        "total_received": "5000000000000",
        "scanned_height": 3300000,
        "scanned_block_height": 3300000,
        "start_height": 3200000,
        "transaction_height": 3300000,
        "blockchain_height": 3300005,
        "lookahead": {"maj_i": 0, "min_i": 0},
        "transactions": [
            {
                "id": 100,
                "hash": "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c",
                "timestamp": "2025-06-29T20:44:32Z",
                "total_received": "250000000000",
                "total_sent": "0",
                "fee": "1000000",
                "unlock_time": 0,
                "height": 3300000,
                "coinbase": false,
                "mempool": false,
                "mixin": 15,
                "recipient": {"maj_i": 0, "min_i": 0},
                "spent_outputs": []
            },
            {
                "id": 101,
                "hash": "ee171270296bbc26d5be4455b6313e1a2086a92080e205f77d6f861f8e5fd205",
                "timestamp": "2025-06-30T00:00:00Z",
                "total_received": "125000000000",
                "total_sent": "0",
                "fee": "500000",
                "unlock_time": 0,
                "height": 3300004,
                "coinbase": false,
                "mempool": false,
                "mixin": 15,
                "recipient": {"maj_i": 0, "min_i": 0},
                "spent_outputs": []
            }
        ]
    }"#;

    fn fixture(text: &str) -> Value {
        decode_lws_json("/fixture", 200, text).expect("fixture must decode")
    }

    // ── login / account registration ───────────────────────────────────────

    #[test]
    fn parse_login_response_new_and_existing_accounts() {
        let new_account = fixture(
            r#"{"new_address": true, "generated_locally": true, "lookahead": {"maj_i": 0, "min_i": 0}}"#,
        );
        assert_eq!(
            parse_login_response(&new_account).expect("new account"),
            LwsAccount {
                new_address: true,
                generated_locally: true,
                start_height: None,
            }
        );

        let existing = fixture(
            r#"{"new_address": false, "generated_locally": false, "start_height": 3100000}"#,
        );
        assert_eq!(
            parse_login_response(&existing).expect("existing account"),
            LwsAccount {
                new_address: false,
                generated_locally: false,
                start_height: Some(3100000),
            }
        );
    }

    #[test]
    fn parse_login_response_rejects_missing_or_mistyped_fields() {
        let missing = fixture(r#"{"generated_locally": true}"#);
        assert!(parse_login_response(&missing).is_err());

        let mistyped = fixture(r#"{"new_address": "yes"}"#);
        assert!(parse_login_response(&mistyped).is_err());

        let not_object = fixture(r#"[]"#);
        assert!(parse_login_response(&not_object).is_err());
    }

    #[test]
    fn login_body_requests_account_creation_with_view_key_only() {
        let body = login_body(" 4addr ", " abcd ");
        assert_eq!(body.get("address").and_then(Value::as_str), Some("4addr"));
        assert_eq!(body.get("view_key").and_then(Value::as_str), Some("abcd"));
        assert_eq!(
            body.get("create_account").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            body.get("generated_locally").and_then(Value::as_bool),
            Some(true)
        );
        assert!(body.get("spend_key").is_none());
        assert!(body.get("seed").is_none());
        assert!(body.get("mnemonic").is_none());
    }

    #[test]
    fn credentials_and_txs_bodies_carry_address_and_view_key_only() {
        let creds = credentials_body("4addr", "view");
        assert_eq!(creds.get("address").and_then(Value::as_str), Some("4addr"));
        assert_eq!(creds.get("view_key").and_then(Value::as_str), Some("view"));
        assert_eq!(creds.as_object().map(|o| o.len()), Some(2));

        let txs = address_txs_body("4addr", "view");
        assert_eq!(txs.get("address").and_then(Value::as_str), Some("4addr"));
        assert_eq!(txs.get("view_key").and_then(Value::as_str), Some("view"));
        assert_eq!(txs.get("receives").and_then(Value::as_bool), Some(false));
        assert_eq!(txs.as_object().map(|o| o.len()), Some(3));
    }

    // ── address info ───────────────────────────────────────────────────────

    #[test]
    fn parse_address_info_response_matches_real_wire_shape() {
        let value = fixture(ADDRESS_INFO_FIXTURE);
        let info = parse_address_info_response(&value).expect("address info parses");
        assert_eq!(
            info,
            LwsAddressInfo {
                locked_funds: 300_000_000_000,
                total_received: 5_000_000_000_000,
                total_sent: 1_000_000_000_000,
                scanned_height: 3_300_000,
                scanned_block_height: 3_300_000,
                start_height: 3_200_000,
                transaction_height: 3_300_000,
                blockchain_height: 3_300_005,
            }
        );
    }

    #[test]
    fn parse_address_info_accepts_string_or_number_u64() {
        // safe_uint64 strings in the real shape; numbers tolerated too.
        let value = fixture(
            r#"{"locked_funds": 5, "total_received": "10", "total_sent": "0", "blockchain_height": 100}"#,
        );
        let info = parse_address_info_response(&value).expect("numeric string/number mix");
        assert_eq!(info.locked_funds, 5);
        assert_eq!(info.total_received, 10);
        assert_eq!(info.total_sent, 0);
        assert_eq!(info.blockchain_height, 100);
        // Scan-progress fields absent -> default 0.
        assert_eq!(info.scanned_height, 0);
        assert_eq!(info.scanned_block_height, 0);
    }

    #[test]
    fn parse_address_info_rejects_missing_or_invalid_fields() {
        let missing =
            fixture(r#"{"locked_funds": "0", "total_sent": "0", "blockchain_height": 100}"#);
        assert!(parse_address_info_response(&missing).is_err());

        let invalid = fixture(
            r#"{"locked_funds": "0", "total_received": "abc", "total_sent": "0", "blockchain_height": 100}"#,
        );
        let err = parse_address_info_response(&invalid).expect_err("bad total_received");
        assert!(err.to_string().contains("total_received"), "err: {err}");

        let missing_height =
            fixture(r#"{"locked_funds": "0", "total_received": "1", "total_sent": "0"}"#);
        assert!(parse_address_info_response(&missing_height).is_err());

        let not_object = fixture(r#""oops""#);
        assert!(parse_address_info_response(&not_object).is_err());
    }

    // ── balance mapping ────────────────────────────────────────────────────

    #[test]
    fn balance_from_address_info_subtracts_spent_and_reports_locked() {
        let info = parse_address_info_response(&fixture(ADDRESS_INFO_FIXTURE))
            .expect("address info parses");
        let balance = balance_from_address_info(&info);
        assert_eq!(balance.confirmed, "4000000000000");
        assert_eq!(balance.unconfirmed, "300000000000");
        assert_eq!(balance.unit, "XMR");
    }

    #[test]
    fn balance_from_address_info_saturates_and_zero_fills() {
        let info = LwsAddressInfo {
            total_received: 100,
            total_sent: 250,
            locked_funds: 0,
            ..LwsAddressInfo::default()
        };
        let balance = balance_from_address_info(&info);
        assert_eq!(balance.confirmed, "0");
        assert_eq!(balance.unconfirmed, "0");
    }

    // ── address txs ────────────────────────────────────────────────────────

    #[test]
    fn parse_address_txs_response_matches_real_wire_shape() {
        let state = parse_address_txs_response(&fixture(ADDRESS_TXS_FIXTURE)).expect("txs parse");
        assert_eq!(state.total_received, 5_000_000_000_000);
        assert_eq!(state.blockchain_height, 3_300_005);
        assert_eq!(state.scanned_height, 3_300_000);
        assert_eq!(state.transactions.len(), 2);

        let first = &state.transactions[0];
        assert_eq!(first.id, 100);
        assert_eq!(
            first.hash,
            "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c"
        );
        assert_eq!(first.timestamp.as_deref(), Some("2025-06-29T20:44:32Z"));
        assert_eq!(first.total_received, 250_000_000_000);
        assert_eq!(first.total_sent, 0);
        assert_eq!(first.fee, Some(1_000_000));
        assert_eq!(first.height, Some(3_300_000));
        assert!(!first.mempool);
        assert!(!first.coinbase);
        assert_eq!(first.mixin, 15);

        let second = &state.transactions[1];
        assert_eq!(second.id, 101);
        assert_eq!(second.height, Some(3_300_004));
        assert_eq!(second.fee, Some(500_000));
    }

    #[test]
    fn parse_address_txs_treats_omitted_transactions_as_empty() {
        let state = parse_address_txs_response(&fixture(
            r#"{"total_received": "0", "blockchain_height": 42}"#,
        ))
        .expect("empty history");
        assert!(state.transactions.is_empty());
        assert_eq!(state.blockchain_height, 42);
    }

    #[test]
    fn parse_address_txs_rejects_bad_shapes() {
        let missing_height = fixture(r#"{"total_received": "0", "transactions": []}"#);
        assert!(parse_address_txs_response(&missing_height).is_err());

        let bad_array = fixture(r#"{"blockchain_height": 1, "transactions": {}}"#);
        assert!(parse_address_txs_response(&bad_array).is_err());

        let missing_hash =
            fixture(r#"{"blockchain_height": 1, "transactions": [{"total_received": "1"}]}"#);
        assert!(parse_address_txs_response(&missing_hash).is_err());

        let bad_amount = fixture(
            r#"{"blockchain_height": 1, "transactions": [{"hash": "aa", "total_received": "x"}]}"#,
        );
        assert!(parse_address_txs_response(&bad_amount).is_err());

        let bad_mixin = fixture(
            r#"{"blockchain_height": 1, "transactions": [{"hash": "aa", "total_received": "1", "mixin": 5000000000}]}"#,
        );
        assert!(parse_address_txs_response(&bad_mixin).is_err());
    }

    // ── tx mapping ─────────────────────────────────────────────────────────

    #[test]
    fn tx_to_record_confirmed_maps_all_fields() {
        let state = parse_address_txs_response(&fixture(ADDRESS_TXS_FIXTURE)).expect("txs parse");
        let record = tx_to_record(&state.transactions[0], "4account", state.blockchain_height);
        assert_eq!(
            record.txid,
            "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c"
        );
        assert_eq!(record.from_address, None);
        assert_eq!(record.to_address.as_deref(), Some("4account"));
        assert_eq!(record.amount, "250000000000");
        assert_eq!(record.fee.as_deref(), Some("1000000"));
        assert_eq!(record.block_height, Some(3_300_000));
        assert_eq!(record.timestamp, Some(1_751_229_872));
        assert!(matches!(
            record.status,
            TxStatus::Confirmed { confirmations: 6 }
        ));
    }

    #[test]
    fn tx_to_record_mempool_is_pending_without_height_or_timestamp() {
        let mempool = LwsTx {
            id: 102,
            hash: "cc".repeat(32),
            timestamp: Some("2025-06-30T00:00:00Z".into()),
            total_received: 7,
            total_sent: 0,
            fee: None,
            unlock_time: 0,
            height: Some(3_300_005),
            payment_id: None,
            coinbase: false,
            mempool: true,
            mixin: 0,
        };
        let record = tx_to_record(&mempool, "4account", 3_300_005);
        assert_eq!(record.block_height, None);
        assert_eq!(record.timestamp, None);
        assert_eq!(record.fee, None);
        assert!(matches!(record.status, TxStatus::Pending));
    }

    #[test]
    fn tx_to_record_height_without_mempool_uses_chain_tip() {
        let tx = LwsTx {
            id: 1,
            hash: "dd".repeat(32),
            timestamp: None,
            total_received: 1,
            total_sent: 0,
            fee: Some(10),
            unlock_time: 0,
            height: Some(100),
            payment_id: Some("0000000000000000".into()),
            coinbase: true,
            mempool: false,
            mixin: 0,
        };
        let record = tx_to_record(&tx, "4account", 100);
        assert_eq!(record.timestamp, None);
        assert_eq!(record.fee.as_deref(), Some("10"));
        assert!(matches!(
            record.status,
            TxStatus::Confirmed { confirmations: 1 }
        ));
    }

    #[test]
    fn txs_to_records_sorts_newest_first_with_mempool_first() {
        let state = parse_address_txs_response(&fixture(ADDRESS_TXS_FIXTURE)).expect("txs parse");
        let mempool = LwsTx {
            id: 102,
            hash: "cc".repeat(32),
            timestamp: None,
            total_received: 1,
            total_sent: 0,
            fee: None,
            unlock_time: 0,
            height: None,
            payment_id: None,
            coinbase: false,
            mempool: true,
            mixin: 0,
        };
        let mut txs = state.transactions.clone();
        txs.push(mempool);
        // Fixture order is oldest-first; mapping must flip to newest-first.
        let records = txs_to_records(&txs, "4account", state.blockchain_height);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].txid, "cc".repeat(32));
        assert_eq!(records[0].block_height, None);
        assert_eq!(
            records[1].txid,
            "ee171270296bbc26d5be4455b6313e1a2086a92080e205f77d6f861f8e5fd205"
        );
        assert_eq!(records[1].block_height, Some(3_300_004));
        assert_eq!(
            records[2].txid,
            "2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c"
        );
        assert_eq!(records[2].block_height, Some(3_300_000));
    }

    // ── timestamp parsing ──────────────────────────────────────────────────

    #[test]
    fn timestamp_to_unix_parses_iso8601_utc() {
        assert_eq!(timestamp_to_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            timestamp_to_unix("2025-06-29T20:44:32Z"),
            Some(1_751_229_872)
        );
        assert_eq!(
            timestamp_to_unix("2024-02-29T00:00:00Z"),
            Some(1_709_164_800)
        );
    }

    #[test]
    fn timestamp_to_unix_rejects_malformed_or_impossible_dates() {
        for bad in [
            "",
            "2025-06-29",
            "2025-06-29 20:44:32Z",
            "2025-06-29T20:44:32",
            "2025-13-01T00:00:00Z",
            "2025-00-01T00:00:00Z",
            "2025-02-30T00:00:00Z",
            "2025-06-32T00:00:00Z",
            "2025-06-29T24:00:00Z",
            "2025-06-29T20:60:00Z",
            "2025-06-29T20:44:60Z",
            "2025-06-29T20:44:3xZ",
            "not-a-timestamp-0000",
        ] {
            assert_eq!(timestamp_to_unix(bad), None, "must reject {bad:?}");
        }
    }

    // ── error mapping ──────────────────────────────────────────────────────

    #[test]
    fn decode_lws_json_maps_http_errors_to_network_error() {
        let err = decode_lws_json(
            "/get_address_info",
            403,
            r#"{"error": "No account with the specified address exists"}"#,
        )
        .expect_err("403 must fail");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
        let text = err.to_string();
        assert!(text.contains("403"), "text: {text}");
        assert!(
            text.contains("No account with the specified address exists"),
            "text: {text}"
        );

        let object_error = decode_lws_json(
            "/login",
            403,
            r#"{"error": {"message": "Address/viewkey mismatch"}}"#,
        )
        .expect_err("object error must fail");
        assert!(
            object_error
                .to_string()
                .contains("Address/viewkey mismatch"),
            "err: {object_error}"
        );

        // monero-lws itself sends an empty body with the status.
        let empty = decode_lws_json("/get_address_info", 405, "").expect_err("empty 405 must fail");
        let text = empty.to_string();
        assert!(text.contains("405"), "text: {text}");
        assert!(text.contains("Method Not Allowed"), "text: {text}");

        let plain = decode_lws_json("/get_address_info", 503, "database unavailable")
            .expect_err("plain body must fail");
        let text = plain.to_string();
        assert!(text.contains("503"), "text: {text}");
        assert!(text.contains("database unavailable"), "text: {text}");
    }

    #[test]
    fn decode_lws_json_maps_error_json_on_200_and_malformed_json() {
        let err = decode_lws_json("/login", 200, r#"{"error": "account disabled"}"#)
            .expect_err("200 error JSON must fail");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
        assert!(err.to_string().contains("account disabled"), "err: {err}");

        let malformed = decode_lws_json("/get_address_txs", 200, "<html>oops</html>")
            .expect_err("non-JSON must fail");
        assert!(matches!(malformed, PluginError::NetworkError(_)));
        assert!(
            malformed.to_string().contains("malformed JSON"),
            "err: {malformed}"
        );
    }

    #[test]
    fn lws_client_rejects_empty_url_and_trims_trailing_slash() {
        let err = LwsClient::new("   ", None).expect_err("empty URL");
        assert!(matches!(err, PluginError::NetworkError(_)));

        let client = LwsClient::new(" https://lws.example.org/ ", None).expect("client");
        assert_eq!(client.base_url(), "https://lws.example.org");

        let proxied = LwsClient::new("https://lws.example.org", Some("socks5://127.0.0.1:9050"))
            .expect("proxied client");
        assert_eq!(proxied.base_url(), "https://lws.example.org");

        let bad_proxy = LwsClient::new("https://lws.example.org", Some("not a proxy url"))
            .expect_err("bad proxy");
        assert!(matches!(bad_proxy, PluginError::Internal(_)));
    }
}
