//! Generate a deterministic `release.json` metadata document matching the
//! schema the update checker parses (`update_checker::Release`).
//!
//! The schema follows the GitHub Releases API response: `tag_name`, `name`,
//! `body`, `html_url`, `prerelease`, `published_at`, `target_commitish` and
//! `assets` (`name`, `browser_download_url`, `size`, `content_type`, `digest`
//! with a `sha256:<64 hex>` digest). The detached `release.json.sig` asset
//! entry is added automatically (it is where the checker finds the signature
//! download URL). Output is compact JSON with no trailing newline and sorted
//! assets, so the same inputs always produce identical bytes.
//!
//! Usage:
//!
//! ```text
//! gen-release-metadata \
//!   --version 1.0.0-beta.6 \
//!   --tag v1.0.0-beta.6 \
//!   --repo MarcusBrammeier/gullbur-enclave \
//!   --commit <git-sha> \
//!   [--published-at <rfc3339>] \
//!   [--body <release notes>] \
//!   --asset gullbur-x86_64.AppImage=<sha256hex>[:<size-bytes>] ... \
//!   [--output release.json]
//! ```

use std::io::Write;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use update_checker::{RELEASE_SIGNATURE_ASSET, Release, ReleaseAsset, validate_repo_slug};

const USAGE: &str = "usage: gen-release-metadata --tag <tag> [--version <version>] \
--repo <owner/repo> --commit <sha> [--published-at <rfc3339>] [--body <text>] \
--asset <name>=<sha256>[:<size-bytes>]... [--output <path>]";

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's days-from-civil inverse (proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn content_type_for(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".sig") || lower.ends_with(".txt") || lower.ends_with(".json") {
        "text/plain"
    } else if lower.ends_with(".deb") {
        "application/vnd.debian.binary-package"
    } else if lower.ends_with(".apk") {
        "application/vnd.android.package-archive"
    } else {
        "application/octet-stream"
    }
}

struct AssetSpec {
    name: String,
    digest_hex: String,
    size: u64,
}

fn parse_asset(raw: &str) -> Result<AssetSpec, String> {
    let (name, spec) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid --asset {raw:?}: expected <name>=<sha256>[:<size>]"))?;
    if name.is_empty() || name.contains('/') || name.chars().any(char::is_whitespace) {
        return Err(format!("invalid asset name {name:?}"));
    }
    let (digest, size) = match spec.split_once(':') {
        Some((digest, size)) => {
            let parsed = size
                .parse::<u64>()
                .map_err(|_| format!("invalid asset size {size:?} for {name:?}"))?;
            (digest, parsed)
        }
        None => (spec, 0),
    };
    if !is_hex_sha256(digest) {
        return Err(format!(
            "invalid sha256 digest for {name:?}: expected 64 hex chars, got {:?}",
            digest
        ));
    }
    Ok(AssetSpec {
        name: name.to_string(),
        digest_hex: digest.to_ascii_lowercase(),
        size,
    })
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1).peekable();
    let mut version: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut repo: Option<String> = None;
    let mut commit: Option<String> = None;
    let mut published_at: Option<String> = None;
    let mut body: Option<String> = None;
    let mut output: Option<String> = None;
    let mut assets: Vec<AssetSpec> = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--version" => version = Some(next_value(&mut args, "--version")?),
            "--tag" => tag = Some(next_value(&mut args, "--tag")?),
            "--repo" => repo = Some(next_value(&mut args, "--repo")?),
            "--commit" => commit = Some(next_value(&mut args, "--commit")?),
            "--published-at" => published_at = Some(next_value(&mut args, "--published-at")?),
            "--body" => body = Some(next_value(&mut args, "--body")?),
            "--output" => output = Some(next_value(&mut args, "--output")?),
            "--asset" => assets.push(parse_asset(&next_value(&mut args, "--asset")?)?),
            other => return Err(format!("unknown argument {other:?}; {USAGE}")),
        }
    }

    let version = match (version, tag.as_deref()) {
        (Some(version), _) => version,
        (None, Some(tag)) => tag.trim_start_matches(['v', 'V']).to_string(),
        (None, None) => return Err(format!("--tag (or --version) is required; {USAGE}")),
    };
    if version.is_empty() {
        return Err("--version must not be empty".to_string());
    }
    let tag = tag.unwrap_or_else(|| {
        if version.starts_with('v') || version.starts_with('V') {
            version.clone()
        } else {
            format!("v{version}")
        }
    });
    if tag.is_empty() {
        return Err("--tag must not be empty".to_string());
    }
    let repo = repo.ok_or_else(|| format!("--repo is required; {USAGE}"))?;
    validate_repo_slug(&repo).map_err(|err| err.to_string())?;
    let commit = commit.ok_or_else(|| format!("--commit is required; {USAGE}"))?;
    if commit.trim().is_empty() {
        return Err("--commit must not be empty".to_string());
    }
    let published_at = published_at.unwrap_or_else(rfc3339_now);
    if published_at.trim().is_empty() {
        return Err("--published-at must not be empty".to_string());
    }
    let release_url = format!("https://github.com/{repo}/releases/tag/{tag}");
    let download_base = format!("https://github.com/{repo}/releases/download/{tag}");

    assets.sort_by(|left, right| left.name.cmp(&right.name));
    let mut release_assets: Vec<ReleaseAsset> = assets
        .iter()
        .map(|asset| ReleaseAsset {
            name: asset.name.clone(),
            browser_download_url: format!("{download_base}/{}", asset.name),
            size: asset.size,
            content_type: Some(content_type_for(&asset.name).to_string()),
            digest: Some(format!("sha256:{}", asset.digest_hex)),
        })
        .collect();
    if !release_assets
        .iter()
        .any(|asset| asset.name == RELEASE_SIGNATURE_ASSET)
    {
        release_assets.push(ReleaseAsset {
            name: RELEASE_SIGNATURE_ASSET.to_string(),
            browser_download_url: format!("{download_base}/{RELEASE_SIGNATURE_ASSET}"),
            size: 128,
            content_type: Some("text/plain".to_string()),
            digest: None,
        });
        release_assets.sort_by(|left, right| left.name.cmp(&right.name));
    }

    let release = Release {
        tag_name: tag.clone(),
        name: Some(tag),
        body,
        html_url: release_url,
        prerelease: version.contains('-'),
        published_at: Some(published_at),
        target_commitish: Some(commit),
        assets: release_assets,
    };
    let bytes =
        serde_json::to_vec(&release).map_err(|err| format!("serialize release.json: {err}"))?;
    match output {
        Some(path) => std::fs::write(&path, &bytes)
            .map_err(|err| format!("failed to write {path:?}: {err}"))?,
        None => {
            let stdout = std::io::stdout();
            let mut handle = stdout.lock();
            handle
                .write_all(&bytes)
                .map_err(|err| format!("failed to write stdout: {err}"))?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("gen-release-metadata: {err}");
            ExitCode::from(2)
        }
    }
}
