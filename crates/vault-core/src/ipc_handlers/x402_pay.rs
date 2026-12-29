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
use std::net::IpAddr;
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
/// Opt-in test env: allow loopback targets (and http to loopback). Never set in
/// production builds; loopback/private/link-local/multicast targets are refused
/// by default to prevent SSRF via `vault.x402_pay`.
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
fn loopback_override_enabled() -> bool {
    std::env::var(ALLOW_LOOPBACK_ENV).as_deref() == Ok("1")
}

/// Normalise IPv4-mapped IPv6 addresses to their IPv4 form so range checks
/// cannot be bypassed with `::ffff:127.0.0.1` and friends.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    canonical_ip(ip).is_loopback()
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || cgnat
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00 // unique-local (private)
                || (segments[0] & 0xffc0) == 0xfe80 // link-local
                || (segments[0] & 0xffc0) == 0xfec0 // deprecated site-local
        }
    }
}

/// Egress policy for `vault.x402_pay`.
///
/// - `https` required; `http` is accepted only for loopback targets when
///   `GULLBUR_X402_ALLOW_LOOPBACK=1` is set (tests).
/// - Resolve the host (or parse a literal IP) and reject any target that is
///   loopback, private (RFC1918 / CGNAT / IPv6 unique-local), link-local
///   (169.254.0.0/16, fe80::/10), multicast, unspecified or broadcast. Every
///   resolved address must pass, so dual-stack DNS records cannot smuggle an
///   internal address. The loopback override only exempts loopback addresses,
///   never private/link-local ranges.
async fn validate_target(url: &Url, allow_loopback: bool) -> Result<(), RpcError> {
    let raw_host = url
        .host_str()
        .ok_or_else(|| invalid_params("url must include a host"))?;
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    let port = url.port_or_known_default().unwrap_or(443);

    let mut addrs: Vec<IpAddr> = Vec::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        addrs.push(ip);
    } else {
        let resolved = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| invalid_params(format!("could not resolve host '{host}': {e}")))?;
        for addr in resolved {
            addrs.push(addr.ip());
        }
        if addrs.is_empty() {
            return Err(invalid_params(format!(
                "host '{host}' resolved to no addresses"
            )));
        }
    }

    for ip in &addrs {
        let forbidden = is_forbidden_ip(*ip);
        if forbidden && !(allow_loopback && is_loopback_ip(*ip)) {
            return Err(invalid_params(format!(
                "host '{host}' resolves to a disallowed address (loopback, private, link-local or multicast)"
            )));
        }
    }

    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let all_loopback = !addrs.is_empty() && addrs.iter().all(|ip| is_loopback_ip(*ip));
            if allow_loopback && all_loopback {
                Ok(())
            } else {
                Err(invalid_params(format!(
                    "only https URLs are supported (http requires loopback with {ALLOW_LOOPBACK_ENV}=1)"
                )))
            }
        }
        _ => Err(invalid_params("only http and https URLs are supported")),
    }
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
    if explicit_network {
        return Err(payment_error(format!(
            "402 challenge does not offer the requested network (chain {preferred_chain})"
        )));
    }
    Ok(supported[0])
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

/// Register this feature's `vault.*` handler.
pub(super) fn register(handler: &mut MessageHandler, ctx: &Ctx) {
    let sd = Arc::clone(&ctx.seed);
    let aq = Arc::clone(&ctx.approval_queue);
    let auth = Arc::clone(&ctx.auth_manager);

    handler.register(METHOD, move |params: Value| {
        let sd = Arc::clone(&sd);
        let aq = Arc::clone(&aq);
        let auth = Arc::clone(&auth);
        async move {
            let request = parse_params(&params)?;
            validate_target(&request.url, loopback_override_enabled()).await?;
            let host = host_string(&request.url);

            let client = reqwest::Client::builder()
                .timeout(HTTP_TIMEOUT)
                // Never follow redirects: a 3xx is returned as an unpaid
                // non-402 response and the signed payment header can never be
                // replayed to another host.
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| payment_error(format!("failed to build HTTP client: {e}")))?;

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

            let description = parsed
                .required
                .resource
                .as_ref()
                .and_then(|resource| resource.description.clone())
                .or_else(|| requirements.description.clone())
                .unwrap_or_default();

            let mut summary = HashMap::new();
            summary.insert("url".to_string(), request.url.as_str().to_string());
            summary.insert("host".to_string(), host.clone());
            summary.insert("amount".to_string(), requirements.amount.clone());
            summary.insert("asset".to_string(), requirements.asset.clone());
            summary.insert("network".to_string(), requirements.network.clone());
            summary.insert("pay_to".to_string(), requirements.pay_to.clone());
            summary.insert("description".to_string(), description);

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
            "https://[::1]/paid",
            "https://[fe80::1]/paid",
            "https://[fc00::1]/paid",
            "https://[::ffff:127.0.0.1]/paid",
            "https://[::ffff:10.0.0.1]/paid",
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
        let fallback = select_requirements(&only_base, x402::CHAIN_ID_BASE_SEPOLIA, false)
            .expect("default preference may fall back");
        assert_eq!(fallback.network, x402::NETWORK_BASE);
    }
}
