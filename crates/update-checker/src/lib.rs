//! GitHub release update checker.
//!
//! Queries the GitHub Releases API for the latest published release
//! and compares it against the local compile-time version string.
//!
//! # Signed release metadata (H-22)
//!
//! Release metadata is only accepted after a detached Ed25519 signature is
//! verified over the exact bytes of the immutable `release.json` asset:
//!
//! - The `/releases/latest` API response is used only as a locator for the
//!   `release.json` and `release.json.sig` asset download URLs (both validated
//!   with [`validate_github_url`]); the API response itself is never trusted
//!   and mutates over time (`download_count`, asset uploads).
//! - The trusted public key is a 32-byte Ed25519 key: the embedded
//!   [`EMBEDDED_RELEASE_PUBKEY_HEX`] constant is the default. A non-empty
//!   [`UPDATE_PUBKEY_ENV`] (`GULLBUR_UPDATE_PUBKEY`) environment variable
//!   overrides it only in debug/test builds (for rotation testing); release
//!   builds always use the embedded key. If no key is configured the checker
//!   fails closed with [`UpdateError::MissingPublicKey`].
//! - The signature is published as a release asset named
//!   [`RELEASE_SIGNATURE_ASSET`] (`release.json.sig`) containing the 64-byte
//!   Ed25519 signature as 128 hex characters.
//! - [`verify_release_signature`] verifies the signature over the exact
//!   `release.json` bytes before the release version/URLs are parsed or
//!   accepted. Missing or invalid signatures fail closed. Asset `digest`
//!   fields (when present) are validated and, because they live inside the
//!   signed metadata, are covered by the signature.
//! - [`sign_release_metadata`] is the matching release-tooling signing helper
//!   (produces the hex signature written to `release.json.sig`).
//!
//! ```rust,ignore
//! use update_checker::check_for_updates;
//!
//! let result = check_for_updates("MarcusBrammeier/gullbur-enclave", None).await;
//! match result {
//!     Ok(Some(release)) => println!("New version: {}", release.release.tag_name),
//!     Ok(None) => println!("Up to date"),
//!     Err(e) => println!("Check failed: {e}"),
//! }
//! ```

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hosts allowed in any URL this crate constructs, validates, or returns.
pub const ALLOWED_GITHUB_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
];

/// Release asset carrying the signed release manifest (immutable bytes that
/// the detached signature covers, including asset `sha256:` digests).
pub const RELEASE_METADATA_ASSET: &str = "release.json";

/// Release asset carrying the detached Ed25519 signature over the exact
/// `release.json` asset bytes (128 hex characters = 64-byte signature).
pub const RELEASE_SIGNATURE_ASSET: &str = "release.json.sig";

/// Environment variable overriding the embedded release-signing public key
/// (64 hex characters = 32-byte Ed25519 public key) in debug/test builds only.
pub const UPDATE_PUBKEY_ENV: &str = "GULLBUR_UPDATE_PUBKEY";

/// Embedded release-signing public key (64 hex chars = 32-byte Ed25519
/// public key). This is the provisioned Gullbúr Enclave release key; the
/// matching 32-byte signing seed lives only in the `GULLBUR_UPDATE_SIGNING_KEY`
/// CI secret (never in the repo). Release builds trust only this embedded key;
/// `GULLBUR_UPDATE_PUBKEY` can override it in debug/test builds. If the key is
/// absent/malformed the checker fails closed instead of trusting unsigned
/// metadata.
pub const EMBEDDED_RELEASE_PUBKEY_HEX: &str =
    "7ffd9793a4fcccca4b1e48f6f281f939a938b452a7008cb3bb3653154f40a205";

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

    #[error("Release metadata signature is missing")]
    MissingSignature,

    #[error("Release metadata signature is invalid: {0}")]
    InvalidSignature(String),

    #[error(
        "Release signing public key is not configured (embed one or set GULLBUR_UPDATE_PUBKEY)"
    )]
    MissingPublicKey,

    #[error("Invalid release signing public key: {0}")]
    InvalidPublicKey(String),

    #[error("Invalid release asset digest: {0}")]
    InvalidDigest(String),
}

/// A single GitHub release (latest).
///
/// Serialized by the release tooling as `release.json`; field names match the
/// GitHub Releases API so the same schema is accepted by
/// [`verify_release_metadata`].
#[derive(Debug, Clone, Deserialize, Serialize)]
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
    /// Commit the release was built from (GitHub API field, optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_commitish: Option<String>,
    /// Download URLs for assets
    pub assets: Vec<ReleaseAsset>,
}

/// A downloadable asset attached to a release.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReleaseAsset {
    /// Display name, e.g. "gullbur-x86_64.AppImage"
    pub name: String,
    /// Download URL
    pub browser_download_url: String,
    /// Size in bytes
    pub size: u64,
    /// Content type
    pub content_type: Option<String>,
    /// Optional GitHub-computed digest, e.g. `"sha256:<64 hex>"`. Authenticated
    /// by the metadata signature when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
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
pub fn validate_repo_slug(repo: &str) -> Result<(), UpdateError> {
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
        if let Some(digest) = &asset.digest {
            validate_asset_digest(asset, digest)?;
        }
    }
    Ok(())
}

fn validate_asset_digest(asset: &ReleaseAsset, digest: &str) -> Result<(), UpdateError> {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest).trim();
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(UpdateError::InvalidDigest(format!(
            "asset '{}' has malformed digest {digest:?}",
            asset.name
        )));
    }
    Ok(())
}

/// Decode a strict lowercase/uppercase hex string into exactly `N` bytes.
fn decode_hex_exact<const N: usize>(input: &str) -> Result<[u8; N], String> {
    let bytes = input.as_bytes();
    if bytes.len() != N * 2 {
        return Err(format!(
            "expected {} hex characters, got {}",
            N * 2,
            bytes.len()
        ));
    }
    let value = |byte: u8| -> Result<u8, String> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(format!("invalid hex character {:?}", byte as char)),
        }
    };
    let mut out = [0u8; N];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        out[index] = (value(pair[0])? << 4) | value(pair[1])?;
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Parse a 32-byte Ed25519 public key from hex.
pub fn parse_release_pubkey(hex_key: &str) -> Result<[u8; 32], UpdateError> {
    let trimmed = hex_key.trim();
    if trimmed.is_empty() {
        return Err(UpdateError::MissingPublicKey);
    }
    decode_hex_exact::<32>(trimmed).map_err(UpdateError::InvalidPublicKey)
}

/// Resolve the configured release-signing public key: in debug/test builds a
/// non-empty [`UPDATE_PUBKEY_ENV`] environment variable overrides the embedded
/// [`EMBEDDED_RELEASE_PUBKEY_HEX`] constant; release builds always use the
/// embedded key. `Ok(None)` means no key is configured and verification must
/// fail closed.
pub fn configured_release_pubkey() -> Result<Option<[u8; 32]>, UpdateError> {
    #[cfg(any(test, debug_assertions))]
    if let Ok(raw) = std::env::var(UPDATE_PUBKEY_ENV)
        && !raw.trim().is_empty()
    {
        return parse_release_pubkey(&raw).map(Some);
    }
    let embedded = EMBEDDED_RELEASE_PUBKEY_HEX.trim();
    if embedded.is_empty() {
        Ok(None)
    } else {
        parse_release_pubkey(embedded).map(Some)
    }
}

/// Verify a detached Ed25519 signature over the exact release metadata bytes.
///
/// `signature_bytes` may be the 64 raw signature bytes or the 128 hex
/// characters published in the `release.json.sig` asset. Missing/empty input
/// returns [`UpdateError::MissingSignature`]; malformed or non-matching
/// signatures return [`UpdateError::InvalidSignature`].
pub fn verify_release_signature(
    metadata_bytes: &[u8],
    signature_bytes: &[u8],
    pubkey: &[u8],
) -> Result<(), UpdateError> {
    use ed25519_dalek::{Signature, VerifyingKey};

    if signature_bytes
        .iter()
        .all(|byte| byte.is_ascii_whitespace())
    {
        return Err(UpdateError::MissingSignature);
    }
    let sig_array: [u8; 64] = if signature_bytes.len() == 64 {
        signature_bytes
            .try_into()
            .map_err(|_| UpdateError::InvalidSignature("bad raw signature length".into()))?
    } else {
        let text = std::str::from_utf8(signature_bytes).map_err(|_| {
            UpdateError::InvalidSignature("signature is neither 64 raw bytes nor hex".into())
        })?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(UpdateError::MissingSignature);
        }
        decode_hex_exact::<64>(trimmed).map_err(UpdateError::InvalidSignature)?
    };
    let key_array: [u8; 32] = pubkey.try_into().map_err(|_| {
        UpdateError::InvalidPublicKey(format!(
            "expected 32-byte public key, got {} bytes",
            pubkey.len()
        ))
    })?;
    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|e| UpdateError::InvalidPublicKey(e.to_string()))?;
    let signature = Signature::from_bytes(&sig_array);
    verifying_key
        .verify_strict(metadata_bytes, &signature)
        .map_err(|_| UpdateError::InvalidSignature("ed25519 verification failed".into()))
}

/// Verify metadata bytes + signature and then parse/validate the release.
///
/// The signature is checked over `metadata_bytes` before any version or URL
/// from the payload is trusted.
pub fn verify_release_metadata(
    metadata_bytes: &[u8],
    signature_bytes: &[u8],
    pubkey: &[u8],
) -> Result<Release, UpdateError> {
    verify_release_signature(metadata_bytes, signature_bytes, pubkey)?;
    let release: Release =
        serde_json::from_slice(metadata_bytes).map_err(|e| UpdateError::Parse(e.to_string()))?;
    validate_release_urls(&release)?;
    Ok(release)
}

/// Sign release metadata bytes with a 32-byte Ed25519 seed (release tooling).
///
/// Returns 128 lowercase hex characters suitable for the `release.json.sig`
/// release asset. Keep the signing seed offline; only the public key belongs
/// in [`EMBEDDED_RELEASE_PUBKEY_HEX`] / `GULLBUR_UPDATE_PUBKEY`.
pub fn sign_release_metadata(signing_seed: &[u8; 32], metadata_bytes: &[u8]) -> String {
    use ed25519_dalek::{Signer, SigningKey};

    let key = SigningKey::from_bytes(signing_seed);
    let signature = key.sign(metadata_bytes);
    encode_hex(&signature.to_bytes())
}

/// Parse a release signing key from hex (release tooling).
///
/// Accepts either the 64-hex-character 32-byte Ed25519 seed, or the
/// 128-hex-character expanded `seed || pubkey` form. In the expanded form the
/// trailing public key must match the key derived from the seed, so a
/// mismatched keypair is rejected instead of silently signing with the seed.
/// Returns the 32-byte signing seed.
pub fn parse_signing_key_hex(raw: &str) -> Result<[u8; 32], String> {
    use ed25519_dalek::SigningKey;

    let trimmed = raw.trim();
    match trimmed.len() {
        64 => decode_hex_exact::<32>(trimmed),
        128 => {
            let expanded = decode_hex_exact::<64>(trimmed)?;
            let seed: [u8; 32] = expanded[..32]
                .try_into()
                .map_err(|_| "expanded signing key seed is not 32 bytes".to_string())?;
            let expected_pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            if expanded[32..] != expected_pubkey {
                return Err("expanded signing key public half does not match the seed".to_string());
            }
            Ok(seed)
        }
        other => Err(format!(
            "signing key must be 64 hex chars (32-byte seed) or 128 hex chars (seed || pubkey), got {other} chars"
        )),
    }
}

/// Locate a named asset's download URL in the untrusted `/releases/latest`
/// API response (used only as a locator; its contents are not trusted).
fn latest_asset_url(api_release_bytes: &[u8], asset_name: &str) -> Result<String, UpdateError> {
    let value: serde_json::Value =
        serde_json::from_slice(api_release_bytes).map_err(|e| UpdateError::Parse(e.to_string()))?;
    let assets = value
        .get("assets")
        .and_then(|assets| assets.as_array())
        .ok_or_else(|| UpdateError::Parse("release response has no assets array".into()))?;
    let asset = assets
        .iter()
        .find(|asset| asset.get("name").and_then(|name| name.as_str()) == Some(asset_name))
        .ok_or_else(|| {
            if asset_name == RELEASE_METADATA_ASSET {
                UpdateError::Parse("release is missing the signed release.json asset".into())
            } else {
                UpdateError::MissingSignature
            }
        })?;
    let url = asset
        .get("browser_download_url")
        .and_then(|url| url.as_str())
        .ok_or(UpdateError::MissingSignature)?;
    validate_github_url(url)?;
    Ok(url.to_string())
}

async fn download_asset(
    client: &reqwest::Client,
    url: &str,
    missing: UpdateError,
) -> Result<Vec<u8>, UpdateError> {
    const MAX_ASSET_BYTES: usize = 1024 * 1024;
    let response = client.get(url).send().await?;
    if !response.status().is_success() {
        return Err(missing);
    }
    if let Some(len) = response.content_length()
        && len as usize > MAX_ASSET_BYTES
    {
        return Err(UpdateError::Parse(format!(
            "release asset too large ({len} bytes)"
        )));
    }
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_ASSET_BYTES {
        return Err(UpdateError::Parse(format!(
            "release asset too large ({} bytes)",
            bytes.len()
        )));
    }
    Ok(bytes.to_vec())
}

/// Fetch the immutable signed manifest (`release.json`) and its detached
/// signature (`release.json.sig`) from the release located by the
/// `/releases/latest` API response, verify the signature over the exact
/// manifest bytes, and only then parse/validate the signed manifest.
async fn verify_fetched_release(
    client: &reqwest::Client,
    api_release_bytes: &[u8],
) -> Result<Release, UpdateError> {
    let Some(pubkey) = configured_release_pubkey()? else {
        return Err(UpdateError::MissingPublicKey);
    };
    let metadata_url = latest_asset_url(api_release_bytes, RELEASE_METADATA_ASSET)?;
    let signature_url = latest_asset_url(api_release_bytes, RELEASE_SIGNATURE_ASSET)?;
    let metadata_bytes =
        download_asset(client, &metadata_url, UpdateError::MissingSignature).await?;
    let signature_bytes =
        download_asset(client, &signature_url, UpdateError::MissingSignature).await?;
    verify_release_metadata(&metadata_bytes, &signature_bytes, &pubkey)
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
            // The `/releases/latest` response only locates the signed
            // `release.json` + `release.json.sig` assets; the signature is
            // verified over the immutable manifest asset bytes, never over
            // this (mutating) API JSON.
            let api_bytes = response
                .bytes()
                .await
                .map_err(|e| UpdateError::Parse(e.to_string()))?;
            let release = verify_fetched_release(&client, &api_bytes).await?;

            let up_to_date = compare_versions(CURRENT_VERSION, &release.tag_name);

            Ok(Some(UpdateInfo {
                release,
                up_to_date,
                local_version: CURRENT_VERSION.to_string(),
            }))
        }
        404 => {
            // A repository that only has prereleases returns 404 for
            // `/releases/latest`. Fall back to the release list and verify the
            // first release's immutable `release.json` + `release.json.sig`
            // assets exactly like the `/latest` path (the list JSON itself is
            // only a locator and is never trusted).
            let list_url = format!("https://api.github.com/repos/{repo}/releases?per_page=1");
            validate_github_url(&list_url)?;
            let mut list_req = client.get(&list_url);
            if let Some(t) = token {
                list_req = list_req.header("Authorization", format!("Bearer {t}"));
            }
            let resp = list_req.send().await?;
            if resp.status().as_u16() == 200 {
                let body = resp
                    .bytes()
                    .await
                    .map_err(|e| UpdateError::Parse(e.to_string()))?;
                let mut releases: Vec<serde_json::Value> =
                    serde_json::from_slice(&body).map_err(|e| UpdateError::Parse(e.to_string()))?;
                if releases.is_empty() {
                    return Ok(None);
                }
                let first = releases.remove(0);
                let first_bytes =
                    serde_json::to_vec(&first).map_err(|e| UpdateError::Parse(e.to_string()))?;
                let release = verify_fetched_release(&client, &first_bytes).await?;
                let up_to_date = compare_versions(CURRENT_VERSION, &release.tag_name);
                Ok(Some(UpdateInfo {
                    release,
                    up_to_date,
                    local_version: CURRENT_VERSION.to_string(),
                }))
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
    use serde_json::json;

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

    // ── H-22: Ed25519 release metadata signature verification ─────────────

    const TEST_SEED: [u8; 32] = [0x42u8; 32];

    #[test]
    fn test_embedded_release_pubkey_is_provisioned_and_parsed() {
        assert_eq!(
            EMBEDDED_RELEASE_PUBKEY_HEX,
            "7ffd9793a4fcccca4b1e48f6f281f939a938b452a7008cb3bb3653154f40a205"
        );
        assert_eq!(EMBEDDED_RELEASE_PUBKEY_HEX.len(), 64);
        let parsed = parse_release_pubkey(EMBEDDED_RELEASE_PUBKEY_HEX)
            .expect("embedded release pubkey must be valid hex");
        assert_eq!(
            encode_hex(&parsed),
            "7ffd9793a4fcccca4b1e48f6f281f939a938b452a7008cb3bb3653154f40a205"
        );
        // With no override env var the embedded key is what the checker uses.
        if std::env::var(UPDATE_PUBKEY_ENV).is_err() {
            assert_eq!(
                configured_release_pubkey().expect("embedded key resolves"),
                Some(parsed)
            );
        }
    }

    #[test]
    fn test_parse_signing_key_seed_and_expanded_forms() {
        use ed25519_dalek::SigningKey;

        let seed = [0x11u8; 32];
        let seed_hex = encode_hex(&seed);
        assert_eq!(
            parse_signing_key_hex(&seed_hex).expect("64-hex seed accepted"),
            seed
        );

        let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let expanded = format!("{seed_hex}{}", encode_hex(&pubkey));
        assert_eq!(
            parse_signing_key_hex(&expanded).expect("128-hex expanded key accepted"),
            seed
        );

        // Mismatched public half is rejected rather than signing blindly.
        let bad_expanded = format!("{seed_hex}{}", encode_hex(&[0x22u8; 32]));
        assert!(parse_signing_key_hex(&bad_expanded).is_err());

        assert!(parse_signing_key_hex("").is_err());
        assert!(parse_signing_key_hex("abcd").is_err());
        assert!(parse_signing_key_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn test_generated_release_metadata_schema_roundtrips() {
        let release = Release {
            tag_name: "v1.0.0-beta.7".to_string(),
            name: Some("v1.0.0-beta.7".to_string()),
            body: Some("notes".to_string()),
            html_url: "https://github.com/MarcusBrammeier/gullbur-enclave/releases/tag/v1.0.0-beta.7".to_string(),
            prerelease: true,
            published_at: Some("2026-01-01T00:00:00Z".to_string()),
            target_commitish: Some("abc123".to_string()),
            assets: vec![
                ReleaseAsset {
                    name: "gullbur-x86_64.AppImage".to_string(),
                    browser_download_url: "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v1.0.0-beta.7/gullbur-x86_64.AppImage".to_string(),
                    size: 1234,
                    content_type: Some("application/octet-stream".to_string()),
                    digest: Some(format!("sha256:{}", "ab".repeat(32))),
                },
                ReleaseAsset {
                    name: RELEASE_SIGNATURE_ASSET.to_string(),
                    browser_download_url: "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v1.0.0-beta.7/release.json.sig".to_string(),
                    size: 128,
                    content_type: Some("text/plain".to_string()),
                    digest: None,
                },
            ],
        };
        let bytes = serde_json::to_vec(&release).expect("serialize metadata");
        let pubkey = test_pubkey();
        let sig = sign_release_metadata(&TEST_SEED, &bytes);
        let parsed = verify_release_metadata(&bytes, sig.as_bytes(), &pubkey)
            .expect("signed serialized metadata verifies and parses");
        assert_eq!(parsed.tag_name, release.tag_name);
        assert_eq!(parsed.assets.len(), 2);
        assert_eq!(parsed.assets[0].digest, release.assets[0].digest);
        assert_eq!(
            parsed.assets[1].browser_download_url,
            release.assets[1].browser_download_url
        );
    }

    fn test_pubkey() -> [u8; 32] {
        use ed25519_dalek::SigningKey;
        let key = SigningKey::from_bytes(&TEST_SEED);
        key.verifying_key().to_bytes()
    }

    fn release_metadata_bytes() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "tag_name": "v1.0.0-beta.7",
            "name": "v1.0.0-beta.7",
            "body": "notes",
            "html_url": "https://github.com/MarcusBrammeier/gullbur-enclave/releases/tag/v1.0.0-beta.7",
            "prerelease": true,
            "published_at": "2026-01-01T00:00:00Z",
            "assets": [
                {
                    "name": "gullbur-x86_64.AppImage",
                    "browser_download_url": "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v1.0.0-beta.7/gullbur-x86_64.AppImage",
                    "size": 1234,
                    "content_type": "application/octet-stream",
                    "digest": format!("sha256:{}", "ab".repeat(32))
                },
                {
                    "name": "release.json.sig",
                    "browser_download_url": "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v1.0.0-beta.7/release.json.sig",
                    "size": 128,
                    "content_type": "text/plain"
                }
            ]
        }))
        .expect("serialize test metadata")
    }

    #[test]
    fn test_release_signature_valid_accepted() {
        let metadata = release_metadata_bytes();
        let pubkey = test_pubkey();
        let sig_hex = sign_release_metadata(&TEST_SEED, &metadata);
        assert_eq!(sig_hex.len(), 128);
        verify_release_signature(&metadata, sig_hex.as_bytes(), &pubkey)
            .expect("valid hex signature must verify");
        // Raw 64-byte signature form is accepted too.
        let raw = decode_hex_exact::<64>(&sig_hex).expect("decode sig");
        verify_release_signature(&metadata, &raw, &pubkey)
            .expect("valid raw signature must verify");
        let release = verify_release_metadata(&metadata, sig_hex.as_bytes(), &pubkey)
            .expect("signed metadata parses");
        assert_eq!(release.tag_name, "v1.0.0-beta.7");
        assert_eq!(
            release.assets[0].digest.as_deref(),
            Some(format!("sha256:{}", "ab".repeat(32)).as_str())
        );
    }

    #[test]
    fn test_release_signature_tampered_metadata_rejected() {
        let metadata = release_metadata_bytes();
        let pubkey = test_pubkey();
        let sig_hex = sign_release_metadata(&TEST_SEED, &metadata);

        let mut tampered = metadata.clone();
        tampered.extend_from_slice(b" ");
        assert!(matches!(
            verify_release_signature(&tampered, sig_hex.as_bytes(), &pubkey),
            Err(UpdateError::InvalidSignature(_))
        ));

        // Tampering a URL/tag inside JSON changes the signed bytes.
        let mut value: serde_json::Value = serde_json::from_slice(&metadata).expect("json");
        value["html_url"] = json!("https://evil.example/release");
        let changed = serde_json::to_vec(&value).expect("serialize");
        assert!(matches!(
            verify_release_signature(&changed, sig_hex.as_bytes(), &pubkey),
            Err(UpdateError::InvalidSignature(_))
        ));
    }

    #[test]
    fn test_release_signature_missing_or_invalid_rejected() {
        let metadata = release_metadata_bytes();
        let pubkey = test_pubkey();

        assert!(matches!(
            verify_release_signature(&metadata, b"", &pubkey),
            Err(UpdateError::MissingSignature)
        ));
        assert!(matches!(
            verify_release_signature(&metadata, b"   \n", &pubkey),
            Err(UpdateError::MissingSignature)
        ));
        assert!(matches!(
            verify_release_signature(&metadata, b"not-hex", &pubkey),
            Err(UpdateError::InvalidSignature(_))
        ));
        assert!(matches!(
            verify_release_signature(&metadata, &"zz".repeat(64).into_bytes(), &pubkey),
            Err(UpdateError::InvalidSignature(_))
        ));

        // Signature from a different key is rejected.
        let other_sig = sign_release_metadata(&[0x99u8; 32], &metadata);
        assert!(matches!(
            verify_release_signature(&metadata, other_sig.as_bytes(), &pubkey),
            Err(UpdateError::InvalidSignature(_))
        ));

        // Malformed public key length/point is rejected.
        assert!(matches!(
            verify_release_signature(&metadata, other_sig.as_bytes(), &[0u8; 31]),
            Err(UpdateError::InvalidPublicKey(_))
        ));
        assert!(parse_release_pubkey("not-a-key").is_err());
        assert_eq!(
            parse_release_pubkey(&encode_hex(&pubkey)).expect("pubkey parses"),
            pubkey
        );
    }

    #[test]
    fn test_release_asset_digest_validation() {
        let metadata = release_metadata_bytes();
        let pubkey = test_pubkey();
        let sig = sign_release_metadata(&TEST_SEED, &metadata);

        let mut value: serde_json::Value = serde_json::from_slice(&metadata).expect("json");
        value["assets"][0]["digest"] = json!("sha256:not-hex");
        let malformed = serde_json::to_vec(&value).expect("serialize");
        let malformed_sig = sign_release_metadata(&TEST_SEED, &malformed);
        assert!(matches!(
            verify_release_metadata(&malformed, malformed_sig.as_bytes(), &pubkey),
            Err(UpdateError::InvalidDigest(_))
        ));
        // Signature itself is still valid over the malformed metadata.
        verify_release_signature(&malformed, malformed_sig.as_bytes(), &pubkey)
            .expect("signature covers malformed digest bytes");

        // Locator: the /releases/latest API JSON only finds asset URLs. The
        // signature itself is verified over the immutable release.json bytes
        // (never the mutating API response), so missing assets fail closed and
        // disallowed URLs are rejected.
        let api = serde_json::json!({
            "tag_name": "v9.9.9",
            "assets": [
                {"name": "release.json", "browser_download_url": "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v9.9.9/release.json"},
                {"name": "release.json.sig", "browser_download_url": "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v9.9.9/release.json.sig"}
            ]
        });
        let api_bytes = serde_json::to_vec(&api).expect("serialize");
        assert_eq!(
            latest_asset_url(&api_bytes, RELEASE_METADATA_ASSET).expect("metadata asset url"),
            "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v9.9.9/release.json"
        );
        assert_eq!(
            latest_asset_url(&api_bytes, RELEASE_SIGNATURE_ASSET).expect("signature asset url"),
            "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v9.9.9/release.json.sig"
        );

        let mut no_sig = api.clone();
        no_sig["assets"].as_array_mut().expect("assets").pop();
        let no_sig_bytes = serde_json::to_vec(&no_sig).expect("serialize");
        assert!(matches!(
            latest_asset_url(&no_sig_bytes, RELEASE_SIGNATURE_ASSET),
            Err(UpdateError::MissingSignature)
        ));
        // release.json still present in no_sig: metadata lookup works.
        assert!(latest_asset_url(&no_sig_bytes, RELEASE_METADATA_ASSET).is_ok());

        let no_meta = serde_json::json!({
            "assets": [
                {"name": "release.json.sig", "browser_download_url": "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v9.9.9/release.json.sig"}
            ]
        });
        assert!(matches!(
            latest_asset_url(
                &serde_json::to_vec(&no_meta).expect("serialize"),
                RELEASE_METADATA_ASSET
            ),
            Err(UpdateError::Parse(_))
        ));

        let bad_url = serde_json::json!({
            "assets": [
                {"name": "release.json", "browser_download_url": "https://evil.example/release.json"}
            ]
        });
        assert!(matches!(
            latest_asset_url(
                &serde_json::to_vec(&bad_url).expect("serialize"),
                RELEASE_METADATA_ASSET
            ),
            Err(UpdateError::InvalidUrl(_))
        ));
        let _ = sig;
    }
}
