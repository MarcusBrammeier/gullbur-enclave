//! `vault.x402_pay` — pay an x402 (HTTP 402) resource with the vault's EVM key.
//!
//! Flow:
//! 1. Send the caller's request (30 s timeout). A non-402 response is returned
//!    as-is (`paid: false`).
//! 2. On `402`, parse the challenge and select an acceptable USDC / EIP-3009
//!    requirement (Base Sepolia `eip155:84532` preferred; `network: "base"`
//!    selects Base mainnet `eip155:8453`).
//! 3. ALWAYS ask the user through the approval queue (`x402:<host>` origin,
//!    method `vault.x402_pay`) before touching the seed. There is no origin
//!    bypass: every payment is approved explicitly.
//! 4. Derive the EVM account key (`m/44'/60'/0'/0/0`) from the vault seed,
//!    sign the EIP-3009 authorization with a small [`x402::PaymentSigner`]
//!    adapter, retry the request once with `PAYMENT-SIGNATURE` (or `X-PAYMENT`
//!    for a v1 challenge), and return the response summary plus the raw
//!    `PAYMENT-RESPONSE` settlement header when present.
//!
//! Seed bytes, the derived key, and the signature are never logged or included
//! in errors.

use std::collections::HashMap;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ipc_core::handler::MessageHandler;
use ipc_protocol::RpcError;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Url};
use serde_json::Value;
use zeroize::Zeroizing;

use super::register::Ctx;

/// Client timeout for the initial and retried request.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum response body returned to the caller.
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Opt-in test env: allow loopback targets (and http to loopback) in debug/test
/// builds only. Never set in production builds; loopback/private/link-local/
/// multicast targets are refused by default to prevent SSRF via `vault.x402_pay`.
const ALLOW_LOOPBACK_ENV: &str = "GULLBUR_X402_ALLOW_LOOPBACK";
/// Method name used for approval prompts and the authorization table.
const METHOD: &str = "vault.x402_pay";
/// Default network preference (Base Sepolia testnet).
const PREFERRED_CHAIN: u64 = x402::CHAIN_ID_BASE_SEPOLIA;

/// Small [`x402::PaymentSigner`] backed by the vault's derived EVM key.
struct VaultPaymentSigner {
    signing_key: k256::ecdsa::SigningKey,
    address: [u8; 20],
}

impl VaultPaymentSigner {
    fn from_secret(secret: &k256::SecretKey) -> Self {
        let signing_key = k256::ecdsa::SigningKey::from(secret);
        let address = x402::signing_key_address(&signing_key);
        Self {
            signing_key,
            address,
        }
    }
}

impl x402::PaymentSigner for VaultPaymentSigner {
    fn address(&self) -> [u8; 20] {
        self.address
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 65], x402::X402Error> {
        x402::sign_digest_bytes(&self.signing_key, digest)
    }
}

/// Parsed request parameters.
#[derive(Debug)]
struct PayParams {
    url: Url,
    method: Method,
    body: Option<String>,
    headers: HeaderMap,
    /// Explicit network preference (`base-sepolia` / `base`), if supplied.
    network_chain: Option<u64>,
}

fn invalid_params(message: impl Into<String>) -> RpcError {
    RpcError::new(-32602, message.into())
}

fn payment_error(message: impl Into<String>) -> RpcError {
    RpcError::new(-32000, message.into())
}

fn parse_params(params: &Value) -> Result<PayParams, RpcError> {
    let url_str = params
        .get("url")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid_params("url must be a non-empty http(s) URL"))?;
    let url = Url::parse(url_str).map_err(|e| invalid_params(format!("invalid url: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid_params("only http and https URLs are supported"));
    }
    if url.host_str().is_none() {
        return Err(invalid_params("url must include a host"));
    }

    let method = match params.get("method") {
        None | Some(Value::Null) => Method::GET,
        Some(Value::String(value)) if value == "GET" => Method::GET,
        Some(Value::String(value)) if value == "POST" => Method::POST,
        Some(_) => return Err(invalid_params("method must be \"GET\" or \"POST\"")),
    };

    let body = match params.get("body") {
        None | Some(Value::Null) => None,
        Some(Value::String(body)) => Some(body.clone()),
        Some(_) => return Err(invalid_params("body must be a string")),
    };

    let mut headers = HeaderMap::new();
    match params.get("headers") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (name, value) in map {
                let value = value
                    .as_str()
                    .ok_or_else(|| invalid_params("headers must map strings to strings"))?;
                let header_name = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|e| invalid_params(format!("invalid header name '{name}': {e}")))?;
                let header_value = HeaderValue::from_str(value).map_err(|e| {
                    invalid_params(format!("invalid header value for '{name}': {e}"))
                })?;
                headers.insert(header_name, header_value);
            }
        }
        Some(_) => return Err(invalid_params("headers must be an object")),
    }

    let network_chain = match params.get("network") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => match value.as_str() {
            "base-sepolia" | "eip155:84532" => Some(x402::CHAIN_ID_BASE_SEPOLIA),
            "base" | "eip155:8453" => Some(x402::CHAIN_ID_BASE),
            _ => {
                return Err(invalid_params(
                    "network must be \"base-sepolia\" or \"base\"",
                ));
            }
        },
        Some(_) => return Err(invalid_params("network must be a string")),
    };

    Ok(PayParams {
        url,
        method,
        body,
        headers,
        network_chain,
    })
}

fn host_string(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

/// Whether the loopback test escape hatch is enabled (exact value `"1"`).
/// Ignored in release builds; only debug/test builds honor it.
fn loopback_override_enabled() -> bool {
    if !(cfg!(debug_assertions) || cfg!(test)) {
        return false;
    }
    std::env::var(ALLOW_LOOPBACK_ENV).as_deref() == Ok("1")
}

/// Egress policy for `vault.x402_pay`, delegated to `x402::ssrf`.
///
/// - `https` required; `http` is accepted only for loopback targets when
///   `GULLBUR_X402_ALLOW_LOOPBACK=1` is set (tests).
/// - Blocks loopback, private/CGNAT, link-local, multicast, broadcast,
///   unspecified (`0.0.0.0/8`), and IPv4-mapped / IPv4-compatible / NAT64
///   spellings of those ranges.
/// - Resolves the host once and returns the validated addresses so the caller
///   can pin the reqwest connection to them (no DNS rebinding).
#[cfg(test)]
async fn validate_target(url: &Url, allow_loopback: bool) -> Result<Vec<SocketAddr>, RpcError> {
    x402::resolve_and_validate_url(url, allow_loopback)
        .await
        .map(|target| target.addrs)
        .map_err(|error| invalid_params(error.to_string()))
}

/// Build the reqwest client used for the request/retry.
///
/// `proxy` (Tor `socks5h://…`) takes precedence over local DNS pinning: the
/// proxy resolves the target hostname remotely, so we only validate the URL
/// shape/range policy without leaking a local lookup. Without a proxy the
/// client is pinned to the already-validated `target` addresses and redirects
/// are always disabled.
fn build_pay_client(
    proxy: Option<&str>,
    target: Option<&x402::ResolvedTarget>,
    timeout: Duration,
) -> Result<reqwest::Client, RpcError> {
    let builder = x402::build_client_builder(timeout, proxy)
        .map_err(|e| payment_error(format!("failed to configure HTTP client: {e}")))?
        .redirect(reqwest::redirect::Policy::none());
    let builder = match target {
        Some(target) if proxy.is_none() => x402::apply_pinned_resolution(builder, target),
        _ => builder,
    };
    builder
        .build()
        .map_err(|e| payment_error(format!("failed to build HTTP client: {e}")))
}

fn select_requirements(
    required: &x402::PaymentRequired,
    preferred_chain: u64,
    explicit_network: bool,
) -> Result<&x402::PaymentRequirements, RpcError> {
    let supported: Vec<&x402::PaymentRequirements> = required
        .accepts
        .iter()
        .filter(|entry| x402::is_supported_requirement(entry))
        .collect();
    if supported.is_empty() {
        return Err(payment_error(
            "402 challenge has no acceptable exact/EIP-3009 USDC requirement",
        ));
    }
    if let Some(entry) = supported
        .iter()
        .find(|entry| x402::chain_id_from_network(&entry.network) == Some(preferred_chain))
    {
        return Ok(*entry);
    }
    if !explicit_network {
        // Omitted `network` defaults to the testnet preference only — never
        // silently pay a mainnet requirement. The caller must opt into
        // mainnet explicitly.
        return Err(invalid_params(format!(
            "402 challenge does not offer the testnet network (chain {preferred_chain}); specify \"network\" explicitly to pay another network"
        )));
    }
    Err(payment_error(format!(
        "402 challenge does not offer the requested network (chain {preferred_chain})"
    )))
}

fn build_request(
    client: &reqwest::Client,
    method: &Method,
    url: &Url,
    headers: &HeaderMap,
    body: Option<&str>,
) -> reqwest::RequestBuilder {
    let mut builder = client
        .request(method.clone(), url.clone())
        .headers(headers.clone());
    if let Some(body) = body {
        builder = builder.body(body.to_string());
    }
    builder
}

async fn read_body_capped(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<String, RpcError> {
    let mut bytes = Vec::new();
    while bytes.len() < limit {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| payment_error(format!("failed to read response body: {e}")))?;
        let Some(chunk) = chunk else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        let remaining = limit - bytes.len();
        if chunk.len() > remaining {
            bytes.extend_from_slice(&chunk[..remaining]);
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn settlement_header(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get(x402::PAYMENT_RESPONSE_HEADER)
        .or_else(|| response.headers().get(x402::X_PAYMENT_RESPONSE_HEADER))
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

/// Render an atomic USDC amount (6 decimals, decimal string) as a
/// human-readable token amount ("0.01", "1.5"), without floating point.
fn format_atomic_amount(amount: &str) -> String {
    let raw = amount.trim();
    if raw.is_empty() || !raw.chars().all(|c| c.is_ascii_digit()) {
        return raw.to_string();
    }
    let digits = raw.trim_start_matches('0');
    if digits.is_empty() {
        return "0".to_string();
    }
    let decimals = usize::from(x402::USDC_DECIMALS);
    if digits.len() <= decimals {
        let frac = format!("{digits:0>decimals$}");
        let frac = frac.trim_end_matches('0');
        if frac.is_empty() {
            "0".to_string()
        } else {
            format!("0.{frac}")
        }
    } else {
        let split = digits.len() - decimals;
        let whole = &digits[..split];
        let frac = digits[split..].trim_end_matches('0');
        if frac.is_empty() {
            whole.to_string()
        } else {
            format!("{whole}.{frac}")
        }
    }
}

/// Register this feature's `vault.*` handler.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    let sd = Arc::clone(&ctx.seed);
    let aq = Arc::clone(&ctx.approval_queue);
    let auth = Arc::clone(&ctx.auth_manager);
    let plugin_host = Arc::clone(&ctx.plugin_host);
    let tor = Arc::clone(&ctx.tor);

    handler.register(METHOD, move |params: Value| {
        let sd = Arc::clone(&sd);
        let aq = Arc::clone(&aq);
        let auth = Arc::clone(&auth);
        let plugin_host = Arc::clone(&plugin_host);
        let tor = Arc::clone(&tor);
        async move {
            let request = parse_params(&params)?;
            let allow_loopback = loopback_override_enabled();
            // When Tor is enabled route through the socks5h proxy (remote DNS,
            // no local resolution leak); only literal/URL policy is checked.
            // Otherwise resolve once, validate every address, and pin the
            // reqwest client to those addresses (no DNS rebinding).
            let tor_proxy = if tor.enabled() {
                Some(tor.proxy_url().ok_or_else(|| {
                    payment_error("Tor is enabled but no valid SOCKS5 proxy URL is configured")
                })?)
            } else {
                None
            };
            let pinned = match &tor_proxy {
                Some(_) => {
                    x402::validate_proxied_url(&request.url, allow_loopback)
                        .map_err(|e| invalid_params(e.to_string()))?;
                    None
                }
                None => Some(
                    x402::resolve_and_validate_url(&request.url, allow_loopback)
                        .await
                        .map_err(|e| invalid_params(e.to_string()))?,
                ),
            };
            let host = host_string(&request.url);

            let client = build_pay_client(tor_proxy.as_deref(), pinned.as_ref(), HTTP_TIMEOUT)?;

            let first = build_request(
                &client,
                &request.method,
                &request.url,
                &request.headers,
                request.body.as_deref(),
            )
            .send()
            .await
            .map_err(|e| payment_error(format!("HTTP request failed: {e}")))?;

            if first.status() != reqwest::StatusCode::PAYMENT_REQUIRED {
                let status = first.status().as_u16();
                let body = read_body_capped(first, MAX_BODY_BYTES).await?;
                return Ok(serde_json::json!({
                    "status": status,
                    "body": body,
                    "paid": false,
                    "url": request.url.as_str(),
                }));
            }

            let parsed = x402::parse_challenge_response(first)
                .await
                .map_err(|e| payment_error(format!("failed to parse x402 challenge: {e}")))?;
            let preferred_chain = request.network_chain.unwrap_or(PREFERRED_CHAIN);
            let explicit_network = request.network_chain.is_some();
            let requirements =
                select_requirements(&parsed.required, preferred_chain, explicit_network)?.clone();

            // Testnet-only enforcement applies to the network that will
            // actually be signed with the derived key (including CAIP-2
            // spellings like `eip155:8453`), before approval is requested.
            {
                let host = plugin_host.read().await;
                host.ensure_testnet_ok(&requirements.network)
                    .map_err(|error| payment_error(format!("x402 payment refused: {error}")))?;
            }

            let description = parsed
                .required
                .resource
                .as_ref()
                .and_then(|resource| resource.description.clone())
                .or_else(|| requirements.description.clone())
                .unwrap_or_default();

            let mut summary = HashMap::new();
            let human_amount = format!("{} USDC", format_atomic_amount(&requirements.amount));
            summary.insert("url".to_string(), request.url.as_str().to_string());
            summary.insert("host".to_string(), host.clone());
            summary.insert("amount".to_string(), human_amount.clone());
            summary.insert("amount_atomic".to_string(), requirements.amount.clone());
            summary.insert("asset".to_string(), requirements.asset.clone());
            summary.insert("network".to_string(), requirements.network.clone());
            summary.insert("pay_to".to_string(), requirements.pay_to.clone());
            summary.insert("description".to_string(), description);
            summary.insert(
                "provenance".to_string(),
                format!(
                    "x402 challenge from {host} ({}) for {}",
                    requirements.network, request.url
                ),
            );

            // The digest covers the destination plus the exact payment terms
            // that will be signed.
            let approval_params = serde_json::json!({
                "url": request.url.as_str(),
                "method": request.method.as_str(),
                "network": requirements.network,
                "asset": requirements.asset,
                "amount": requirements.amount,
                "pay_to": requirements.pay_to,
                "max_timeout_seconds": requirements.max_timeout_seconds,
            });

            // ALWAYS approval-gated: no origin parameter bypasses this prompt.
            crate::approval::request_and_wait(
                &aq,
                &auth,
                &format!("x402:{host}"),
                METHOD,
                "Approve x402 payment",
                summary,
                &approval_params,
            )
            .await?;

            let seed = {
                let guard = sd.read().await;
                let seed = guard
                    .as_ref()
                    .ok_or_else(|| payment_error("Vault is not initialized"))?;
                if seed.len() != 64 {
                    return Err(payment_error("vault seed is not a 64-byte BIP-39 seed"));
                }
                let mut seed_arr = Zeroizing::new([0u8; 64]);
                seed_arr.copy_from_slice(seed.as_slice());
                seed_arr
            };
            let secret = crypto_core::keys::derive_bip44_eth_key(&seed, 0)
                .map_err(|e| payment_error(format!("failed to derive EVM key: {e}")))?;
            let signer = VaultPaymentSigner::from_secret(&secret);
            drop(seed);

            let now = x402::unix_now();
            let (payload, header_name, header_value) =
                if parsed.required.x402_version == x402::types::X402_VERSION_V1 {
                    let (payload, value) =
                        x402::build_legacy_payment_payload(&requirements, &signer, now)
                            .map_err(|e| payment_error(format!("x402 payment failed: {e}")))?;
                    (payload, "x-payment", value)
                } else {
                    let (payload, value) = x402::build_payment_payload(&requirements, &signer, now)
                        .map_err(|e| payment_error(format!("x402 payment failed: {e}")))?;
                    (payload, "payment-signature", value)
                };

            let mut retry_headers = request.headers.clone();
            retry_headers.insert(
                HeaderName::from_static(header_name),
                HeaderValue::from_str(&header_value)
                    .map_err(|e| payment_error(format!("invalid payment header value: {e}")))?,
            );
            let second = build_request(
                &client,
                &request.method,
                &request.url,
                &retry_headers,
                request.body.as_deref(),
            )
            .send()
            .await
            .map_err(|e| payment_error(format!("x402 retry request failed: {e}")))?;

            let status = second.status().as_u16();
            let settlement_header = settlement_header(&second);
            let body = read_body_capped(second, MAX_BODY_BYTES).await?;
            let authorization = &payload.payload.authorization;
            Ok(serde_json::json!({
                "status": status,
                "body": body,
                "paid": true,
                "payment": {
                    "network": requirements.network,
                    "asset": requirements.asset,
                    "amount": requirements.amount,
                    "pay_to": requirements.pay_to,
                    "valid_before": authorization.valid_before,
                },
                "settlement_header": settlement_header,
                "url": request.url.as_str(),
            }))
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use x402::{
        ChallengeBuilder, DomainInfo, PaymentSigner, authorization_digest, format_address,
        parse_address, recover_address, signature_from_hex, verify_authorization,
    };

    const PAY_TO: &str = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C";

    fn test_seed() -> Zeroizing<[u8; 64]> {
        let mut seed = Zeroizing::new([0u8; 64]);
        for (i, byte) in seed.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_add(1);
        }
        seed
    }

    #[test]
    fn payment_signer_signs_digest_and_recovers_derived_address() {
        let seed = test_seed();
        let secret = crypto_core::keys::derive_bip44_eth_key(&seed, 0).expect("derive key");
        let signer = VaultPaymentSigner::from_secret(&secret);
        let signing_key = k256::ecdsa::SigningKey::from(&secret);
        assert_eq!(signer.address(), x402::signing_key_address(&signing_key));

        let requirements =
            ChallengeBuilder::new("https://example.com/paid", PAY_TO, "10000").build_requirements();
        let now = 1_740_672_100;
        let (payload, _header) =
            x402::build_payment_payload(&requirements, &signer, now).expect("payload");
        let auth = &payload.payload.authorization;
        assert_eq!(auth.from, format_address(&signer.address()));

        let domain = DomainInfo::from_requirements(&requirements).expect("domain");
        let digest = authorization_digest(&domain, auth).expect("digest");
        let signature = signature_from_hex(&payload.payload.signature).expect("signature");
        let recovered = recover_address(&digest, &signature).expect("recover");
        assert_eq!(recovered, signer.address());
        assert_eq!(recovered, parse_address(&auth.from).expect("from address"));

        verify_authorization(&requirements, auth, &signature, &domain, now)
            .expect("authorization must verify against the derived address");
    }

    #[test]
    fn parse_params_validates_url_method_headers_and_network() {
        let ok = parse_params(&serde_json::json!({
            "url": "https://example.com/paid",
            "method": "POST",
            "body": "{\"a\":1}",
            "headers": { "content-type": "application/json" },
            "network": "base"
        }))
        .expect("valid params");
        assert_eq!(ok.method, Method::POST);
        assert_eq!(ok.network_chain, Some(x402::CHAIN_ID_BASE));
        assert_eq!(ok.body.as_deref(), Some("{\"a\":1}"));

        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "url": "file:///etc/passwd" }),
            serde_json::json!({ "url": "ftp://example.com/x" }),
            serde_json::json!({ "url": "not a url" }),
            serde_json::json!({ "url": "https://example.com", "method": "DELETE" }),
            serde_json::json!({ "url": "https://example.com", "body": 7 }),
            serde_json::json!({ "url": "https://example.com", "headers": { "x-a": 1 } }),
            serde_json::json!({ "url": "https://example.com", "headers": "nope" }),
            serde_json::json!({ "url": "https://example.com", "network": "ethereum" }),
            serde_json::json!({ "url": "https://example.com", "network": 84532 }),
        ] {
            let err = parse_params(&bad).expect_err("must be invalid params");
            assert_eq!(err.code, -32602, "params {bad}: {}", err.message);
        }
    }

    #[tokio::test]
    async fn validate_target_blocks_private_loopback_link_local_and_multicast_by_default() {
        let blocked = [
            "http://127.0.0.1:8080/paid",
            "https://127.0.0.1/paid",
            "https://localhost/paid",
            "http://localhost:8080/paid",
            "https://10.0.0.5/paid",
            "https://172.16.0.1/paid",
            "https://192.168.1.10/paid",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/paid",
            "https://224.0.0.1/paid",
            "https://0.0.0.0/paid",
            "https://0.1.2.3/paid",
            "https://255.255.255.255/paid",
            "https://[::1]/paid",
            "https://[fe80::1]/paid",
            "https://[fc00::1]/paid",
            "https://[::127.0.0.1]/paid",
            "https://[::ffff:127.0.0.1]/paid",
            "https://[::ffff:10.0.0.1]/paid",
            "https://[64:ff9b::7f00:1]/paid",
            "https://[64:ff9b::a00:1]/paid",
            "https://[ff02::1]/paid",
        ];
        for raw in blocked {
            let url = Url::parse(raw).expect("test url");
            let err = validate_target(&url, false)
                .await
                .expect_err("forbidden target must be rejected");
            assert_eq!(err.code, -32602, "url {raw}: {}", err.message);
        }
    }

    #[tokio::test]
    async fn validate_target_loopback_override_allows_only_loopback_and_https_elsewhere() {
        for raw in [
            "http://127.0.0.1:8080/paid",
            "https://127.0.0.1/paid",
            "http://localhost:8080/paid",
            "https://[::1]/paid",
        ] {
            let url = Url::parse(raw).expect("test url");
            validate_target(&url, true).await.unwrap_or_else(|e| {
                panic!("loopback {raw} should be allowed with override: {e:?}")
            });
        }
        // The override never permits private/link-local ranges.
        for raw in [
            "https://10.0.0.5/paid",
            "http://10.0.0.5/paid",
            "https://169.254.169.254/latest",
        ] {
            let url = Url::parse(raw).expect("test url");
            let err = validate_target(&url, true)
                .await
                .expect_err("non-loopback internal target must stay blocked");
            assert_eq!(err.code, -32602, "url {raw}");
        }
        // Plain http to a public host is refused even with the override; the
        // scheme check happens after DNS, so use an IP literal in public space
        // to avoid a network lookup (8.8.8.8 is allowed by the IP policy).
        let url = Url::parse("http://8.8.8.8/paid").expect("test url");
        let err = validate_target(&url, true)
            .await
            .expect_err("http to non-loopback must be rejected");
        assert_eq!(err.code, -32602);
        // https to a public literal IP passes the policy (no network involved).
        let url = Url::parse("https://8.8.8.8/paid").expect("test url");
        validate_target(&url, false)
            .await
            .expect("https to public IP allowed");
    }

    #[test]
    fn atomic_amount_formatting_is_human_readable_without_floats() {
        assert_eq!(format_atomic_amount("10000"), "0.01");
        assert_eq!(format_atomic_amount("1"), "0.000001");
        assert_eq!(format_atomic_amount("1000000"), "1");
        assert_eq!(format_atomic_amount("1500000"), "1.5");
        assert_eq!(format_atomic_amount("0"), "0");
        assert_eq!(format_atomic_amount("not-a-number"), "not-a-number");
    }

    #[test]
    fn selection_prefers_base_sepolia_unless_base_requested() {
        let mut base = ChallengeBuilder::new("https://example.com/paid", PAY_TO, "10000")
            .network(x402::NETWORK_BASE)
            .build_requirements();
        base.extra = Some(x402::Extra::new("USD Coin", "2"));
        let sepolia =
            ChallengeBuilder::new("https://example.com/paid", PAY_TO, "10000").build_requirements();
        let required = x402::PaymentRequired::new(vec![base.clone(), sepolia.clone()]);

        let picked = select_requirements(&required, x402::CHAIN_ID_BASE_SEPOLIA, false)
            .expect("sepolia pick");
        assert_eq!(picked.network, x402::NETWORK_BASE_SEPOLIA);

        let picked = select_requirements(&required, x402::CHAIN_ID_BASE, true).expect("base pick");
        assert_eq!(picked.network, x402::NETWORK_BASE);

        let only_base = x402::PaymentRequired::new(vec![base]);
        let err = select_requirements(&only_base, x402::CHAIN_ID_BASE_SEPOLIA, true)
            .expect_err("explicit sepolia preference must not silently pay base");
        assert_eq!(err.code, -32000);
        let err = select_requirements(&only_base, x402::CHAIN_ID_BASE_SEPOLIA, false)
            .expect_err("omitted network must never fall back to Base mainnet");
        assert_eq!(err.code, -32602);
        assert!(
            err.message.contains("testnet"),
            "error should explain the testnet default: {}",
            err.message
        );
    }

    #[cfg(feature = "plugins")]
    #[test]
    fn testnet_only_applies_to_caip_network_ids_for_derived_key() {
        let mut host = crate::host::PluginHost::new_ephemeral();
        host.initialize_default_plugins();
        assert!(
            host.ensure_testnet_ok("eip155:8453").is_err(),
            "mainnet CAIP-2 id must be refused while testnet-only is on"
        );
        assert!(host.ensure_testnet_ok("base").is_err());
        assert!(host.ensure_testnet_ok("eip155:84532").is_ok());
        assert!(host.ensure_testnet_ok("base-sepolia").is_ok());
    }

    #[tokio::test]
    async fn pay_client_with_socks5h_proxy_uses_the_proxy() {
        use axum::Router;
        use axum::routing::get;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = Router::new().route("/free", get(|| async { "ok" }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let url = format!("http://{addr}/free");

        // Direct client reaches the loopback server (test-only http loopback).
        let direct = build_pay_client(None, None, Duration::from_secs(2)).expect("direct client");
        let response = direct.get(&url).send().await.expect("direct request");
        assert_eq!(response.status().as_u16(), 200);

        // A client with the Tor proxy configured routes through the proxy: a
        // dead SOCKS port fails instead of reaching the server directly.
        let proxied = build_pay_client(Some("SOCKS5://127.0.0.1:1"), None, Duration::from_secs(2))
            .expect("proxied client");
        assert!(
            proxied.get(&url).send().await.is_err(),
            "request must go through the configured SOCKS5 proxy"
        );
    }
}
