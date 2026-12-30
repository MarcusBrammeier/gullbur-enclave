//! Shared HTTP helpers: bounded response reads and proxy-aware clients.
//!
//! The payer and facilitator clients never trust a remote peer to bound its
//! response body: every read goes through [`read_body_limited`], capped at
//! [`MAX_RESPONSE_BODY_BYTES`]. Proxy configuration is normalised so a
//! `socks5://` URL is always upgraded to `socks5h://` (remote DNS, no local
//! lookup leak) before reqwest sees it.

use std::time::Duration;

use crate::error::X402Error;

/// Maximum response body read from any remote endpoint (1 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

/// Normalise a SOCKS5 proxy specification.
///
/// - bare `host:port` becomes `socks5h://host:port`
/// - `socks5://host:port` (case-insensitive scheme) becomes
///   `socks5h://host:port` so target hostnames are resolved by the proxy
/// - `socks5h://host:port` is kept (scheme lowercased)
/// - any other explicit scheme is passed through unchanged
/// - empty/whitespace-only or scheme-only input yields `None`
pub fn normalize_proxy_url(proxy: &str) -> Option<String> {
    let proxy = proxy.trim();
    if proxy.is_empty() {
        return None;
    }
    let lower = proxy.to_ascii_lowercase();
    for scheme in ["socks5h://", "socks5://"] {
        if lower.starts_with(scheme) {
            let rest = &proxy[scheme.len()..];
            if rest.is_empty() {
                return None;
            }
            return Some(format!("socks5h://{rest}"));
        }
    }
    if lower.contains("://") {
        return Some(proxy.to_string());
    }
    Some(format!("socks5h://{proxy}"))
}

/// Build a reqwest client builder with a timeout and an optional SOCKS5
/// proxy (normalised to `socks5h://`).
pub fn build_client_builder(
    timeout: Duration,
    proxy: Option<&str>,
) -> Result<reqwest::ClientBuilder, X402Error> {
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if let Some(raw) = proxy {
        let normalized = normalize_proxy_url(raw).ok_or_else(|| {
            X402Error::Http(format!("invalid SOCKS5 proxy specification {raw:?}"))
        })?;
        let proxy = reqwest::Proxy::all(&normalized)
            .map_err(|e| X402Error::Http(format!("invalid proxy URL '{normalized}': {e}")))?;
        builder = builder.proxy(proxy);
    }
    Ok(builder)
}

/// Read at most `limit` bytes from `response`; fail with
/// [`X402Error::BodyTooLarge`] if the peer sends more.
pub async fn read_body_limited(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, X402Error> {
    let mut bytes = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| X402Error::Http(e.to_string()))?;
        let Some(chunk) = chunk else {
            return Ok(bytes);
        };
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(X402Error::BodyTooLarge { limit });
        }
        bytes.extend_from_slice(&chunk);
    }
}

/// Read at most `limit` bytes from `response` as lossy UTF-8.
pub async fn read_body_string(
    response: reqwest::Response,
    limit: usize,
) -> Result<String, X402Error> {
    let bytes = read_body_limited(response, limit).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_normalisation_is_case_insensitive_and_upgrades_socks5() {
        assert_eq!(
            normalize_proxy_url("SOCKS5://127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
        assert_eq!(
            normalize_proxy_url("Socks5H://127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
        assert_eq!(
            normalize_proxy_url("127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
        assert_eq!(normalize_proxy_url("socks5://"), None);
        assert_eq!(normalize_proxy_url("socks5h://"), None);
        assert_eq!(normalize_proxy_url("   "), None);
        assert_eq!(
            normalize_proxy_url("http://127.0.0.1:8080"),
            Some("http://127.0.0.1:8080".into())
        );
    }

    #[test]
    fn client_builder_accepts_socks5h_and_rejects_empty_proxy_spec() {
        assert!(build_client_builder(Duration::from_secs(1), None).is_ok());
        assert!(
            build_client_builder(Duration::from_secs(1), Some("SOCKS5://127.0.0.1:9050")).is_ok()
        );
        assert!(build_client_builder(Duration::from_secs(1), Some("   ")).is_err());
    }
}
