//! SSRF egress policy and DNS pinning for user-supplied URLs.
//!
//! [`resolve_and_validate_url`] resolves the target host **once**, rejects
//! loopback / private / link-local / multicast / broadcast / unspecified /
//! NAT64 / IPv4-mapped / IPv4-compatible addresses, and returns the resolved
//! socket addresses so a caller can pin reqwest's connection to exactly those
//! addresses (`ClientBuilder::resolve_to_addrs`) — a DNS record that changes
//! after the check cannot redirect the request. Redirects must be disabled
//! (see [`build_pinned_client`]); if a caller enables them it must re-run this
//! validation on every hop.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use reqwest::Url;

use crate::error::X402Error;

/// Rewrite IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`) and
/// NAT64 (`64:ff9b::/96`) IPv6 addresses to their embedded IPv4 form so range
/// checks cannot be bypassed with an IPv6 spelling.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            // Keep the unspecified address and IPv6 loopback as IPv6 — they
            // are not IPv4-compatible addresses, even though their first 96
            // bits are zero.
            if v6 == std::net::Ipv6Addr::LOCALHOST || v6 == std::net::Ipv6Addr::UNSPECIFIED {
                return IpAddr::V6(v6);
            }
            let segments = v6.segments();
            let octets = v6.octets();
            let embedded = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
            // IPv4-compatible ::a.b.c.d (first 96 bits zero).
            if segments[0] == 0
                && segments[1] == 0
                && segments[2] == 0
                && segments[3] == 0
                && segments[4] == 0
                && segments[5] == 0
            {
                return IpAddr::V4(embedded);
            }
            // NAT64 well-known prefix 64:ff9b::/96.
            if segments[0] == 0x0064
                && segments[1] == 0xff9b
                && segments[2] == 0
                && segments[3] == 0
                && segments[4] == 0
                && segments[5] == 0
            {
                return IpAddr::V4(embedded);
            }
            IpAddr::V6(v6)
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Whether `ip` is loopback (after canonicalisation).
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    canonical_ip(ip).is_loopback()
}

/// Whether `ip` is in a range that must never be reached from a user-supplied
/// URL: unspecified `0.0.0.0/8`, loopback, RFC1918 private, CGNAT,
/// link-local, multicast, broadcast, IPv6 loopback/unspecified/multicast,
/// unique-local, link-local, deprecated site-local, plus IPv4-mapped /
/// IPv4-compatible / NAT64 spellings of any of those.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            octets[0] == 0
                || v4.is_loopback()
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
                || (segments[0] & 0xfe00) == 0xfc00 // unique-local
                || (segments[0] & 0xffc0) == 0xfe80 // link-local
                || (segments[0] & 0xffc0) == 0xfec0 // deprecated site-local
        }
    }
}

/// A validated target: the original host (for the `Host` header / SNI) and
/// the exact socket addresses the connection is pinned to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    /// Host as written in the URL, without IPv6 brackets.
    pub host: String,
    /// Effective port.
    pub port: u16,
    /// Resolved addresses (already policy-checked).
    pub addrs: Vec<SocketAddr>,
    /// True when the URL host was an IP literal (no DNS pinning needed).
    pub is_ip_literal: bool,
}

fn url_host(url: &Url) -> Result<(&str, String), X402Error> {
    let raw_host = url
        .host_str()
        .ok_or_else(|| X402Error::ForbiddenTarget("url must include a host".into()))?;
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    Ok((raw_host, host.to_string()))
}

/// Validate scheme/host policy and resolve the host once.
///
/// * `https` is required; `http` is accepted only for loopback targets when
///   `allow_loopback` is set (tests).
/// * Every resolved address must pass [`is_forbidden_ip`]; the loopback
///   override exempts loopback addresses only, never private/link-local.
pub async fn resolve_and_validate_url(
    url: &Url,
    allow_loopback: bool,
) -> Result<ResolvedTarget, X402Error> {
    let (_raw_host, host) = url_host(url)?;
    let port = url.port_or_known_default().unwrap_or(443);

    let (addrs, is_ip_literal): (Vec<SocketAddr>, bool) = if let Ok(ip) = host.parse::<IpAddr>() {
        (vec![SocketAddr::new(ip, port)], true)
    } else {
        let resolved = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| {
                X402Error::ForbiddenTarget(format!("could not resolve host '{host}': {e}"))
            })?;
        let addrs: Vec<SocketAddr> = resolved.collect();
        if addrs.is_empty() {
            return Err(X402Error::ForbiddenTarget(format!(
                "host '{host}' resolved to no addresses"
            )));
        }
        (addrs, false)
    };

    for addr in &addrs {
        let ip = addr.ip();
        if is_forbidden_ip(ip) && !(allow_loopback && is_loopback_ip(ip)) {
            return Err(X402Error::ForbiddenTarget(format!(
                "host '{host}' resolves to a disallowed address (loopback, private, link-local or multicast)"
            )));
        }
    }

    match url.scheme() {
        "https" => {}
        "http" => {
            let all_loopback =
                !addrs.is_empty() && addrs.iter().all(|addr| is_loopback_ip(addr.ip()));
            if !(allow_loopback && all_loopback) {
                return Err(X402Error::ForbiddenTarget(format!(
                    "only https URLs are supported (http requires loopback with the explicit test override)"
                )));
            }
        }
        _ => {
            return Err(X402Error::ForbiddenTarget(
                "only http and https URLs are supported".into(),
            ));
        }
    }

    Ok(ResolvedTarget {
        host,
        port,
        addrs,
        is_ip_literal,
    })
}

/// Validate a URL that will be fetched through a remote-DNS proxy (Tor
/// `socks5h://`). Literal IP targets are still range-checked, but hostnames
/// are **not** resolved locally — the proxy resolves them remotely, so no
/// local DNS lookup leaks. Only `https` is allowed (except the explicit
/// loopback test override for literal loopback hosts).
pub fn validate_proxied_url(url: &Url, allow_loopback: bool) -> Result<(), X402Error> {
    let (_raw_host, host) = url_host(url)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ip(ip) && !(allow_loopback && is_loopback_ip(ip)) {
            return Err(X402Error::ForbiddenTarget(format!(
                "host '{host}' is a disallowed address (loopback, private, link-local or multicast)"
            )));
        }
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let literal_loopback = host
                .parse::<IpAddr>()
                .map(is_loopback_ip)
                .unwrap_or(host.eq_ignore_ascii_case("localhost"));
            if allow_loopback && literal_loopback {
                Ok(())
            } else {
                Err(X402Error::ForbiddenTarget(
                    "only https URLs are supported through a proxy".into(),
                ))
            }
        }
        _ => Err(X402Error::ForbiddenTarget(
            "only http and https URLs are supported".into(),
        )),
    }
}

/// Pin `builder` to the already-validated addresses of `target` (no second
/// DNS lookup). IP-literal targets need no override.
pub fn apply_pinned_resolution(
    builder: reqwest::ClientBuilder,
    target: &ResolvedTarget,
) -> reqwest::ClientBuilder {
    if target.is_ip_literal || target.addrs.is_empty() {
        return builder;
    }
    builder.resolve_to_addrs(&target.host, &target.addrs)
}

/// Build a reqwest client pinned to `target` with redirects disabled.
pub fn build_pinned_client(
    target: &ResolvedTarget,
    timeout: Duration,
) -> Result<reqwest::Client, X402Error> {
    let builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    apply_pinned_resolution(builder, target)
        .build()
        .map_err(|e| X402Error::Http(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse::<IpAddr>().expect("test IP literal")
    }

    #[test]
    fn canonical_ip_rewrites_mapped_compatible_and_nat64_forms() {
        assert_eq!(canonical_ip(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
        assert_eq!(canonical_ip(ip("::ffff:10.0.0.1")), ip("10.0.0.1"));
        assert_eq!(canonical_ip(ip("::127.0.0.1")), ip("127.0.0.1"));
        assert_eq!(canonical_ip(ip("64:ff9b::7f00:1")), ip("127.0.0.1"));
        assert_eq!(canonical_ip(ip("64:ff9b::a00:1")), ip("10.0.0.1"));
        assert_eq!(canonical_ip(ip("::1")), ip("::1"));
        assert_eq!(canonical_ip(ip("::")), ip("::"));
        assert!(is_loopback_ip(ip("::1")));
        assert!(is_forbidden_ip(ip("::1")));
        assert_eq!(
            canonical_ip(ip("2001:4860:4860::8888")),
            ip("2001:4860:4860::8888")
        );
    }

    #[test]
    fn forbidden_ranges_cover_unspecified_broadcast_nat64_and_compatible() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "fe80::1",
            "fc00::1",
            "ff02::1",
        ] {
            assert!(is_forbidden_ip(ip(blocked)), "{blocked} must be forbidden");
        }
        for allowed in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(!is_forbidden_ip(ip(allowed)), "{allowed} must be allowed");
        }
    }
}
