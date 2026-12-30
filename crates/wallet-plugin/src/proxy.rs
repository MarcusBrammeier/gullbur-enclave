//! SOCKS5 proxy URL normalisation shared by the built-in plugins.

/// Normalise a SOCKS5 proxy specification into the URL form `reqwest` expects.
///
/// - bare `host:port` becomes `socks5h://host:port`
/// - `socks5://host:port` becomes `socks5h://host:port` so target hostnames
///   are resolved by the proxy (remote DNS) instead of leaking to the local
///   resolver
/// - `socks5h://host:port` is kept as-is
/// - any other explicit scheme (e.g. `http://`) is passed through unchanged
/// - empty/whitespace-only input yields `None`
pub fn normalize_socks5_proxy(proxy: &str) -> Option<String> {
    let proxy = proxy.trim();
    if proxy.is_empty() {
        return None;
    }
    let lower = proxy.to_ascii_lowercase();
    for scheme in ["socks5h://", "socks5://"] {
        if lower.starts_with(scheme) {
            let rest = &proxy[scheme.len()..];
            return if rest.is_empty() {
                None
            } else {
                Some(format!("socks5h://{rest}"))
            };
        }
    }
    if lower.contains("://") {
        return Some(proxy.to_string());
    }
    Some(format!("socks5h://{proxy}"))
}

#[cfg(test)]
mod tests {
    use super::normalize_socks5_proxy;

    #[test]
    fn bare_host_port_becomes_socks5h() {
        assert_eq!(
            normalize_socks5_proxy("127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
    }

    #[test]
    fn socks5_scheme_is_upgraded_to_remote_dns() {
        assert_eq!(
            normalize_socks5_proxy("socks5://127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
    }

    #[test]
    fn socks5_scheme_is_case_insensitive() {
        assert_eq!(
            normalize_socks5_proxy("SOCKS5://127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
        assert_eq!(
            normalize_socks5_proxy("Socks5H://127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
        assert_eq!(normalize_socks5_proxy("SOCKS5://"), None);
    }

    #[test]
    fn socks5h_and_other_schemes_are_preserved() {
        assert_eq!(
            normalize_socks5_proxy("socks5h://tor-proxy:9150"),
            Some("socks5h://tor-proxy:9150".into())
        );
        assert_eq!(
            normalize_socks5_proxy("http://127.0.0.1:8080"),
            Some("http://127.0.0.1:8080".into())
        );
    }

    #[test]
    fn whitespace_is_trimmed_and_empty_is_none() {
        assert_eq!(
            normalize_socks5_proxy("  127.0.0.1:9150  "),
            Some("socks5h://127.0.0.1:9150".into())
        );
        assert_eq!(normalize_socks5_proxy(""), None);
        assert_eq!(normalize_socks5_proxy("   "), None);
        assert_eq!(normalize_socks5_proxy("socks5://"), None);
        assert_eq!(normalize_socks5_proxy("socks5h://"), None);
    }
}
