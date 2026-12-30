//! GitHub release update checker.
//!
//! Queries the GitHub Releases API for the latest published release
//! and compares it against the local compile-time version string.
//!
//! # Usage
//!
//! ```rust,ignore
//! use update_checker::check_for_updates;
//!
//! let result = check_for_updates("MarcusBrammeier/gullbur-enclave").await;
//! match result {
//!     Ok(Some(release)) => println!("New version: {}", release.tag_name),
//!     Ok(None) => println!("Up to date"),
//!     Err(e) => println!("Check failed: {e}"),
//! }
//! ```

use std::cmp::Ordering;

use serde::Deserialize;
use thiserror::Error;

/// Hosts allowed in any URL this crate constructs, validates, or returns.
pub const ALLOWED_GITHUB_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
];

/// Errors from the update checker.
#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Failed to parse release response: {0}")]
    Parse(String),

    #[error("No releases found for {0}")]
    NoReleases(String),

    #[error("Rate limited by GitHub API")]
    RateLimited,

    #[error("Invalid repository slug: {0}")]
    InvalidRepo(String),

    #[error("Invalid or disallowed URL: {0}")]
    InvalidUrl(String),
}

/// A single GitHub release (latest).
#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    /// Tag name, e.g. "v0.1.0-beta"
    pub tag_name: String,
    /// Release name, e.g. "v0.1.0 Beta"
    pub name: Option<String>,
    /// Body / release notes (markdown)
    pub body: Option<String>,
    /// URL to the release page
    pub html_url: String,
    /// Whether this is a pre-release
    pub prerelease: bool,
    /// Published timestamp
    pub published_at: Option<String>,
    /// Download URLs for assets
    pub assets: Vec<ReleaseAsset>,
}

/// A downloadable asset attached to a release.
#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseAsset {
    /// Display name, e.g. "gullbur-x86_64.AppImage"
    pub name: String,
    /// Download URL
    pub browser_download_url: String,
    /// Size in bytes
    pub size: u64,
    /// Content type
    pub content_type: Option<String>,
}

/// The result of an update check.
#[derive(Debug, Clone)]
pub struct UpdateInfo {
    /// The latest release from GitHub
    pub release: Release,
    /// Whether the user is currently up to date
    pub up_to_date: bool,
    /// The parsed local version
    pub local_version: String,
}

/// Compile-time package version — set by Cargo.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Validate that `raw` is an `https` URL on one of [`ALLOWED_GITHUB_HOSTS`]
/// with no embedded credentials and the default port.
pub fn validate_github_url(raw: &str) -> Result<(), UpdateError> {
    let url =
        reqwest::Url::parse(raw).map_err(|e| UpdateError::InvalidUrl(format!("{raw:?}: {e}")))?;
    if url.scheme() != "https" {
        return Err(UpdateError::InvalidUrl(format!(
            "{raw:?}: only https URLs are allowed"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UpdateError::InvalidUrl(format!(
            "{raw:?}: credentials in URLs are not allowed"
        )));
    }
    if url.port().is_some_and(|port| port != 443) {
        return Err(UpdateError::InvalidUrl(format!(
            "{raw:?}: only the default https port is allowed"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| UpdateError::InvalidUrl(format!("{raw:?}: missing host")))?;
    if !ALLOWED_GITHUB_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
    {
        return Err(UpdateError::InvalidUrl(format!(
            "{raw:?}: host '{host}' is not an allowed GitHub host"
        )));
    }
    Ok(())
}

/// Validate a GitHub `owner/repo` slug (no path traversal, query, or extra
/// path segments).
fn validate_repo_slug(repo: &str) -> Result<(), UpdateError> {
    let mut parts = repo.split('/');
    let owner = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    let extra = parts.next();
    let valid_part = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    if extra.is_some() || !valid_part(owner) || !valid_part(name) {
        return Err(UpdateError::InvalidRepo(format!(
            "{repo:?} is not an 'owner/repo' GitHub slug"
        )));
    }
    Ok(())
}

fn validate_release_urls(release: &Release) -> Result<(), UpdateError> {
    validate_github_url(&release.html_url)?;
    for asset in &release.assets {
        validate_github_url(&asset.browser_download_url)?;
    }
    Ok(())
}

/// Normalise a SOCKS5 proxy specification, upgrading `socks5://` (any case)
/// to `socks5h://` so target hostnames are resolved by the proxy.
fn normalize_socks5h(proxy: &str) -> Option<String> {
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

fn build_http_client(proxy: Option<&str>) -> Result<reqwest::Client, UpdateError> {
    let mut builder = reqwest::Client::builder()
        .user_agent("gullbur/0.1.0")
        .timeout(std::time::Duration::from_secs(15));
    if let Some(raw) = proxy {
        let normalized = normalize_socks5h(raw)
            .ok_or_else(|| UpdateError::InvalidUrl(format!("invalid proxy {raw:?}")))?;
        let parsed = reqwest::Proxy::all(&normalized)?;
        builder = builder.proxy(parsed);
    }
    Ok(builder.build()?)
}

/// Check the GitHub releases API for a newer version.
///
/// `repo` should be in the format `"owner/repo"`, e.g. `"MarcusBrammeier/gullbur-enclave"`.
/// `token` is an optional GitHub personal access token. Required when the repo is
/// private (GitHub REST API returns 401/404 for unauthenticated requests on private repos).
///
/// Returns:
/// - `Ok(Some(UpdateInfo))` — a newer release exists or info on current release
/// - `Ok(None)` — no releases found
/// - `Err(UpdateError)` — the check failed
pub async fn check_for_updates(
    repo: &str,
    token: Option<&str>,
) -> Result<Option<UpdateInfo>, UpdateError> {
    check_for_updates_with_proxy(repo, token, None).await
}

/// Like [`check_for_updates`], but routes the GitHub API request through
/// `proxy` when present (normalised to `socks5h://` for remote DNS — pass the
/// Tor SOCKS proxy when Tor is enabled).
pub async fn check_for_updates_with_proxy(
    repo: &str,
    token: Option<&str>,
    proxy: Option<&str>,
) -> Result<Option<UpdateInfo>, UpdateError> {
    validate_repo_slug(repo)?;
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    validate_github_url(&url)?;

    let client = build_http_client(proxy)?;

    let mut req = client.get(&url);
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let response = req.send().await?;

    match response.status().as_u16() {
        200 => {
            let release: Release = response
                .json()
                .await
                .map_err(|e| UpdateError::Parse(e.to_string()))?;
            validate_release_urls(&release)?;

            let up_to_date = compare_versions(CURRENT_VERSION, &release.tag_name);

            Ok(Some(UpdateInfo {
                release,
                up_to_date,
                local_version: CURRENT_VERSION.to_string(),
            }))
        }
        404 => {
            // No releases yet — fall back to listing tags
            let tags_url = format!("https://api.github.com/repos/{repo}/releases?per_page=1");
            validate_github_url(&tags_url)?;
            let resp = client.get(&tags_url).send().await?;
            if resp.status().as_u16() == 200 {
                let releases: Vec<Release> = resp
                    .json()
                    .await
                    .map_err(|e| UpdateError::Parse(e.to_string()))?;
                match releases.into_iter().next() {
                    Some(release) => {
                        validate_release_urls(&release)?;
                        let up_to_date = compare_versions(CURRENT_VERSION, &release.tag_name);
                        Ok(Some(UpdateInfo {
                            release,
                            up_to_date,
                            local_version: CURRENT_VERSION.to_string(),
                        }))
                    }
                    None => Ok(None),
                }
            } else {
                Err(UpdateError::NoReleases(repo.to_string()))
            }
        }
        403 | 429 => Err(UpdateError::RateLimited),
        status => {
            let body = response.text().await.unwrap_or_default();
            Err(UpdateError::Parse(format!(
                "Unexpected HTTP {status}: {body}"
            )))
        }
    }
}

// ── SemVer comparison ──────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Numeric(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(left), Self::Numeric(right)) => left.cmp(right),
            (Self::Numeric(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alpha(left), Self::Alpha(right)) => left.cmp(right),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

impl SemVer {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let trimmed = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let without_build = trimmed.split('+').next().unwrap_or(trimmed);
        let (core, pre_text) = match without_build.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let pre = match pre_text {
            Some(text) if !text.is_empty() => text
                .split('.')
                .map(|id| {
                    if !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()) {
                        id.parse::<u64>()
                            .map(PreId::Numeric)
                            .unwrap_or_else(|_| PreId::Alpha(id.to_string()))
                    } else {
                        PreId::Alpha(id.to_string())
                    }
                })
                .collect(),
            Some(_) => return None,
            None => Vec::new(),
        };
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // A release version has higher precedence than any prerelease
                // of the same major.minor.patch.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compare local version string against a release tag.
///
/// Tags can be `"v1.0.0"`, `"1.0.0-beta.3"`, etc. Strips a leading `v`, ignores
/// build metadata, and applies SemVer 2.0 prerelease precedence. Returns `true`
/// if local version is >= release version (up to date). An unparseable version
/// never reports up-to-date.
fn compare_versions(local: &str, release_tag: &str) -> bool {
    match (SemVer::parse(local), SemVer::parse(release_tag)) {
        (Some(local), Some(release)) => local >= release,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_equal() {
        assert!(compare_versions("0.1.0", "v0.1.0"));
    }

    #[test]
    fn test_compare_newer_local() {
        assert!(compare_versions("0.2.0", "v0.1.0"));
    }

    #[test]
    fn test_compare_older_local() {
        assert!(!compare_versions("0.1.0", "v0.2.0"));
    }

    #[test]
    fn test_compare_patch_ahead() {
        assert!(compare_versions("0.1.1", "v0.1.0"));
    }

    #[test]
    fn test_compare_major_ahead() {
        assert!(compare_versions("1.0.0", "v0.9.9"));
    }

    #[test]
    fn test_compare_same_different_prefix() {
        assert!(compare_versions("0.1.0", "0.1.0"));
    }

    #[test]
    fn test_compare_beta_same() {
        // A final release is newer than its prerelease.
        assert!(compare_versions("0.1.0", "v0.1.0-beta"));
    }

    #[test]
    fn test_compare_prerelease() {
        assert!(compare_versions("0.2.0-alpha", "v0.1.0"));
    }

    #[test]
    fn test_compare_with_build_meta() {
        assert!(compare_versions("0.1.0", "v0.1.0+build123"));
    }

    #[test]
    fn test_prerelease_is_older_than_final_release() {
        assert!(
            !compare_versions("1.0.0-beta.3", "v1.0.0"),
            "1.0.0-beta.3 must see 1.0.0 as an update"
        );
        assert!(compare_versions("1.0.0", "v1.0.0-beta.3"));
        assert!(compare_versions("1.0.0-beta.3", "v1.0.0-beta.3"));
    }

    #[test]
    fn test_prerelease_identifiers_order_semver() {
        assert!(!compare_versions("1.0.0-beta.3", "v1.0.0-beta.4"));
        assert!(compare_versions("1.0.0-beta.4", "v1.0.0-beta.3"));
        assert!(!compare_versions("1.0.0-beta.3", "v1.0.0-beta.10"));
        assert!(compare_versions("1.0.0-beta.10", "v1.0.0-beta.3"));
        assert!(!compare_versions("1.0.0-alpha", "v1.0.0-alpha.1"));
        assert!(compare_versions("1.0.0-alpha.1", "v1.0.0-alpha"));
        assert!(compare_versions("1.0.0-beta", "v1.0.0-alpha"));
        assert!(!compare_versions("1.0.0-rc.1", "v1.0.0"));
        assert!(compare_versions("1.0.0", "v1.0.0-rc.1"));
    }

    #[test]
    fn test_unparseable_version_not_up_to_date() {
        assert!(!compare_versions("1.0.0", "vnot-a-version"));
        assert!(!compare_versions("garbage", "v1.0.0"));
    }

    #[test]
    fn test_validate_github_url_allowlist_and_https() {
        for ok in [
            "https://github.com/MarcusBrammeier/gullbur-enclave/releases/tag/v1.0.0",
            "https://api.github.com/repos/MarcusBrammeier/gullbur-enclave/releases/latest",
            "https://objects.githubusercontent.com/some/asset",
        ] {
            assert!(validate_github_url(ok).is_ok(), "{ok} must be allowed");
        }
        for bad in [
            "http://github.com/MarcusBrammeier/gullbur-enclave",
            "https://evil.example/release",
            "https://github.com.evil.example/release",
            "https://github.com@evil.example/release",
            "https://user:pass@github.com/release",
            "ftp://github.com/release",
            "javascript:alert(1)",
            "https://github.com:8443/release",
        ] {
            assert!(validate_github_url(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn test_validate_repo_slug_rejects_traversal_and_injection() {
        assert!(validate_repo_slug("MarcusBrammeier/gullbur-enclave").is_ok());
        for bad in [
            "",
            "owner",
            "owner/repo/extra",
            "../repo",
            "owner/..",
            "owner/repo?x=1",
            "owner/repo#frag",
            "owner /repo",
        ] {
            assert!(validate_repo_slug(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn test_proxy_normalisation_and_client_build() {
        assert_eq!(
            normalize_socks5h("SOCKS5://127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
        assert_eq!(
            normalize_socks5h("127.0.0.1:9050"),
            Some("socks5h://127.0.0.1:9050".into())
        );
        assert!(build_http_client(None).is_ok());
        assert!(build_http_client(Some("SOCKS5://127.0.0.1:9050")).is_ok());
        assert!(build_http_client(Some("   ")).is_err());
    }
}
