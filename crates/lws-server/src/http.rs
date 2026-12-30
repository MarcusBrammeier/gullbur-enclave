//! Axum HTTP handlers implementing the monero-lws wallet surface expected by
//! `plugin_xmr::lws`.
//!
//! All wallet endpoints are `POST` with a JSON object body; requests carry
//! `address` + `view_key` credentials on every call. Errors are HTTP status
//! codes with a small `{"error": "..."}` JSON body (recognised by the client):
//!
//! * `400` malformed JSON, missing/invalid fields, invalid address/view key;
//! * `403` unknown account or view key mismatch;
//! * `405` non-POST method (axum rejects before the handler);
//! * `500` storage/internal failure;
//! * `503` daemon unavailable for proxy routes.
//!
//! View keys are never logged and never echoed in error messages.

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Map, Value, json};

use crate::error::LwsError;
use crate::state::{
    AppState, DEFAULT_PER_BYTE_FEE, FEE_MASK, format_timestamp, normalize_view_key,
    validate_standard_address,
};
use crate::storage::{AccountRecord, StoredOutput};

/// API error mapped to a status code + `{"error": ...}` body.
#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }
}

impl From<LwsError> for ApiError {
    fn from(error: LwsError) -> Self {
        let status = match &error {
            LwsError::InvalidAddress(_) | LwsError::InvalidViewKey(_) | LwsError::BadRequest(_) => {
                StatusCode::BAD_REQUEST
            }
            LwsError::Forbidden(_) => StatusCode::FORBIDDEN,
            LwsError::Daemon(_) => StatusCode::SERVICE_UNAVAILABLE,
            LwsError::Overloaded(_) => StatusCode::SERVICE_UNAVAILABLE,
            LwsError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            LwsError::Storage(_) | LwsError::Scan(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self {
            status,
            message: error.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

/// Build the LWS router over `state`.
pub fn router(state: AppState) -> Router {
    let max_request_bytes = state.limits().max_request_bytes;
    Router::new()
        .route("/login", post(login))
        .route("/get_address_info", post(get_address_info))
        .route("/get_address_txs", post(get_address_txs))
        .route("/get_unspent_outs", post(get_unspent_outs))
        .route("/get_random_outs", post(get_random_outs))
        .route("/submit_tx", post(submit_tx))
        .layer(DefaultBodyLimit::max(max_request_bytes))
        .with_state(state)
}

fn parse_body(bytes: &Bytes) -> Result<Map<String, Value>, ApiError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| ApiError::bad_request("malformed JSON request body"))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(ApiError::bad_request("request body must be a JSON object")),
    }
}

fn string_field<'a>(object: &'a Map<String, Value>, name: &str) -> Result<&'a str, ApiError> {
    match object.get(name) {
        Some(Value::String(text)) => Ok(text.as_str()),
        Some(_) => Err(ApiError::bad_request(format!(
            "field '{name}' must be a string"
        ))),
        None => Err(ApiError::bad_request(format!("missing field '{name}'"))),
    }
}

fn optional_bool_field(object: &Map<String, Value>, name: &str) -> Result<bool, ApiError> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(ApiError::bad_request(format!(
            "field '{name}' must be a boolean"
        ))),
    }
}

fn optional_u64_field(object: &Map<String, Value>, name: &str) -> Result<Option<u64>, ApiError> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number.as_u64().map(Some).ok_or_else(|| {
            ApiError::bad_request(format!("field '{name}' must be an unsigned 64-bit integer"))
        }),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed.parse::<u64>().map(Some).map_err(|_| {
                ApiError::bad_request(format!("field '{name}' must be an unsigned 64-bit integer"))
            })
        }
        Some(_) => Err(ApiError::bad_request(format!(
            "field '{name}' must be an unsigned 64-bit integer"
        ))),
    }
}

/// Validate and authorise the `address` + `view_key` credentials carried by
/// every wallet endpoint.
fn authorize(state: &AppState, object: &Map<String, Value>) -> Result<String, ApiError> {
    let address = string_field(object, "address")?.trim().to_string();
    let view_key = string_field(object, "view_key")?;
    validate_standard_address(&address)?;
    state.authorize(&address, view_key)?;
    Ok(address)
}

fn login_response(record: &AccountRecord, new_address: bool) -> Value {
    json!({
        "new_address": new_address,
        "generated_locally": record.generated_locally,
        "start_height": record.start_height,
        "lookahead": { "maj_i": 0, "min_i": 0 },
    })
}

async fn login(State(state): State<AppState>, body: Bytes) -> Result<Json<Value>, ApiError> {
    state.check_login_rate()?;
    let object = parse_body(&body)?;
    let address = string_field(&object, "address")?.trim().to_string();
    let view_key = string_field(&object, "view_key")?;
    let create_account = optional_bool_field(&object, "create_account")?;
    let generated_locally = optional_bool_field(&object, "generated_locally")?;
    let start_height = optional_u64_field(&object, "start_height")?;

    validate_standard_address(&address)?;
    let normalized_view_key = normalize_view_key(view_key)?;

    // Existing account: idempotent when the view key matches.
    if let Some(existing) = state.account(&address) {
        if existing.view_key_hex != normalized_view_key {
            return Err(ApiError::forbidden(
                "view key does not match the registered account",
            ));
        }
        return Ok(Json(login_response(&existing, false)));
    }
    if !create_account {
        return Err(ApiError::forbidden(
            "no account registered for this address",
        ));
    }

    // Always resolve the tip so the scan-window floor can be applied to an
    // explicit start_height too (unauthenticated full-chain scan DoS).
    let mut chain_height = state.chain_height();
    if chain_height == 0
        && let Ok(height) = state.refresh_chain_height().await
    {
        chain_height = height;
    }
    let resolved_start_height = match start_height {
        Some(height) => height,
        None => chain_height.saturating_sub(1),
    };
    let (record, new_address) = state.register_account(
        &address,
        view_key,
        true,
        generated_locally,
        resolved_start_height,
    )?;
    if new_address {
        state.notify_scan();
    }
    Ok(Json(login_response(&record, new_address)))
}

async fn get_address_info(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let object = parse_body(&body)?;
    let address = authorize(&state, &object)?;
    let info = state
        .address_info(&address)
        .ok_or_else(|| ApiError::forbidden("no account registered for this address"))?;
    Ok(Json(json!({
        "locked_funds": info.locked_funds.to_string(),
        "total_received": info.total_received.to_string(),
        "total_sent": info.total_sent.to_string(),
        "scanned_height": info.scanned_height,
        "scanned_block_height": info.scanned_block_height,
        "start_height": info.start_height,
        "transaction_height": info.transaction_height,
        "blockchain_height": info.blockchain_height,
        "lookahead": { "maj_i": 0, "min_i": 0 },
        "spent_outputs": [],
    })))
}

async fn get_address_txs(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let object = parse_body(&body)?;
    let _receives = optional_bool_field(&object, "receives")?;
    let address = authorize(&state, &object)?;
    let txs = state
        .address_txs(&address)
        .ok_or_else(|| ApiError::forbidden("no account registered for this address"))?;

    let mut response = json!({
        "total_received": txs.total_received.to_string(),
        "scanned_height": txs.scanned_height,
        "scanned_block_height": txs.scanned_block_height,
        "start_height": txs.start_height,
        "transaction_height": txs.transaction_height,
        "blockchain_height": txs.blockchain_height,
        "lookahead": { "maj_i": 0, "min_i": 0 },
    });
    if !txs.transactions.is_empty() {
        let rows: Vec<Value> = txs
            .transactions
            .iter()
            .map(|tx| {
                let mut row = json!({
                    "id": tx.id,
                    "hash": tx.hash,
                    "total_received": tx.total_received.to_string(),
                    "total_sent": tx.total_sent.to_string(),
                    "fee": tx.fee.unwrap_or(0).to_string(),
                    "unlock_time": tx.unlock_time,
                    "height": tx.height,
                    "coinbase": tx.coinbase,
                    "mempool": tx.mempool,
                    "mixin": tx.mixin,
                });
                if let Some(timestamp) = tx.timestamp {
                    row["timestamp"] = json!(format_timestamp(timestamp));
                }
                row
            })
            .collect();
        response["transactions"] = json!(rows);
    }
    Ok(Json(response))
}

fn unspent_output_json(output: &StoredOutput) -> Value {
    let mut value = json!({
        "txid": output.txid,
        "public_key": output.one_time_key,
        "one_time_key": output.one_time_key,
        "index": output.output_index,
        "output_index": output.output_index,
        "amount": output.amount.to_string(),
        "mask": output.mask,
        "commitment": output.commitment,
        "unlock_time": output.unlock_time,
        "height": output.height,
        "spent": output.spent,
        "subaddress_major": output.subaddress_major,
        "subaddress_minor": output.subaddress_minor,
    });
    if let Some(global_index) = output.global_index {
        value["global_index"] = json!(global_index);
    }
    value
}

async fn get_unspent_outs(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let object = parse_body(&body)?;
    let address = authorize(&state, &object)?;
    let requested_amount = optional_u64_field(&object, "amount")?;
    let _mixin = optional_u64_field(&object, "mixin")?;
    let outputs = state.unspent_outputs(&address).unwrap_or_default();
    let outputs_json: Vec<Value> = outputs.iter().map(unspent_output_json).collect();
    Ok(Json(json!({
        "per_byte_fee": DEFAULT_PER_BYTE_FEE,
        "fee_mask": FEE_MASK,
        "amount": requested_amount
            .map(|amount| amount.to_string())
            .unwrap_or_else(|| "0".to_string()),
        "outputs": outputs_json,
        "fees": [],
    })))
}

fn reject_unknown_fields(object: &Map<String, Value>, allowed: &[&str]) -> Result<(), ApiError> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ApiError::bad_request(format!("unsupported field '{key}'")));
        }
    }
    Ok(())
}

/// Unauthenticated decoy proxy. Only the validated `amounts`/`count` fields
/// are forwarded to the configured daemon — never an arbitrary body, URL or
/// extra parameter.
async fn get_random_outs(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    state.check_proxy_rate()?;
    let limits = state.limits().clone();
    if body.len() > limits.max_random_outs_request_bytes {
        return Err(ApiError::bad_request(format!(
            "request body too large (max {} bytes)",
            limits.max_random_outs_request_bytes
        )));
    }
    let object = parse_body(&body)?;
    reject_unknown_fields(&object, &["amounts", "count"])?;
    let amounts_value = object
        .get("amounts")
        .ok_or_else(|| ApiError::bad_request("missing field 'amounts'"))?;
    let amounts_array = amounts_value
        .as_array()
        .ok_or_else(|| ApiError::bad_request("field 'amounts' must be an array"))?;
    if amounts_array.is_empty() || amounts_array.len() > limits.max_random_outs_amounts {
        return Err(ApiError::bad_request(format!(
            "field 'amounts' must contain between 1 and {} entries",
            limits.max_random_outs_amounts
        )));
    }
    let mut amounts = Vec::with_capacity(amounts_array.len());
    for entry in amounts_array {
        let amount = entry.as_u64().ok_or_else(|| {
            ApiError::bad_request("field 'amounts' entries must be unsigned 64-bit integers")
        })?;
        amounts.push(amount);
    }
    let count = optional_u64_field(&object, "count")?.unwrap_or(1);
    if count == 0 || count > limits.max_random_outs_count {
        return Err(ApiError::bad_request(format!(
            "field 'count' must be between 1 and {}",
            limits.max_random_outs_count
        )));
    }
    let forwarded = json!({ "amounts": amounts, "count": count });
    let response = state.proxy_get_outs(&forwarded).await?;
    Ok(Json(response))
}

async fn submit_tx(State(state): State<AppState>, body: Bytes) -> Result<Json<Value>, ApiError> {
    state.check_proxy_rate()?;
    let limits = state.limits().clone();
    let object = parse_body(&body)?;
    reject_unknown_fields(&object, &["tx_as_hex"])?;
    let tx_as_hex = string_field(&object, "tx_as_hex")?.trim().to_string();
    if tx_as_hex.is_empty() {
        return Err(ApiError::bad_request("'tx_as_hex' must not be empty"));
    }
    if tx_as_hex.len() > limits.max_tx_hex_bytes {
        return Err(ApiError::bad_request(format!(
            "'tx_as_hex' is too large (max {} hex characters)",
            limits.max_tx_hex_bytes
        )));
    }
    if !tx_as_hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request("'tx_as_hex' must be hex-encoded"));
    }
    if tx_as_hex.len() % 2 != 0 {
        return Err(ApiError::bad_request(
            "'tx_as_hex' must have an even number of hex characters",
        ));
    }
    let daemon_response = state.proxy_send_raw_transaction(&tx_as_hex).await?;
    let daemon_status = daemon_response
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("");
    if daemon_status.eq_ignore_ascii_case("OK") {
        let mut accepted = json!({ "status": "Accepted" });
        if let Some(tx_hash) = daemon_response.get("tx_hash") {
            accepted["tx_hash"] = tx_hash.clone();
        }
        Ok(Json(accepted))
    } else {
        let reason = daemon_response
            .get("reason")
            .and_then(Value::as_str)
            .or_else(|| {
                daemon_response
                    .get("error")
                    .and_then(|error| error.get("message"))
                    .and_then(Value::as_str)
            })
            .unwrap_or(if daemon_status.is_empty() {
                "daemon rejected the transaction"
            } else {
                daemon_status
            });
        Ok(Json(json!({ "status": "Rejected", "reason": reason })))
    }
}
