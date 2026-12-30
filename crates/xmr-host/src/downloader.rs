//! Auto-download and verify `monero-wallet-rpc` binary.
//!
//! On first XMR interaction, the vault detects the binary is missing,
//! downloads the official Monero CLI release for the current platform,
//! verifies its SHA256 hash, extracts `monero-wallet-rpc`, caches it,
//! and spawns it. No bundling, no user action.
//!
//! **Fail closed:** every platform must carry a non-empty SHA-256 pin. An
//! unpinned platform refuses to download or run anything (`x86_64-linux` is
//! currently the only pinned target; Android/macOS pins must be filled before
//! those targets can use the downloader). The pinned SHA-256 is the digest of
//! the downloaded `.tar.bz2` archive and is verified BEFORE extraction; the
//! extracted binary's own digest is recorded in a `.sha256` sidecar next to
//! it. A cached binary is re-hashed and compared with that recorded digest
//! before reuse; a missing/corrupt record or a mismatch deletes the cache and
//! errors (fail closed).
//!
//! ## Cache location
//!
//! Binary is cached at `~/.gullbur/xmr-bin/<version>/monero-wallet-rpc`
//! (or the equivalent system data directory on Android).
//!
//! ## Platforms supported
//!
//! - Linux x86_64 (`monero-linux-x64-cli.tar.bz2`)
//! - Android aarch64 (`monero-linux-armv8-cli.tar.bz2`)
//! - macOS aarch64 (`monero-mac-armv8-cli.tar.bz2`)
//! - macOS x86_64 (`monero-mac-x64-cli.tar.bz2`)

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use vault_trust::emitters;
use vault_trust::{BackendOutcome, TrustEvidence, TrustFact};

/// The Monero release version we target.
/// This is the latest stable release as of writing.
const MONERO_VERSION: &str = "v0.18.5.1";

/// Registry of known-good SHA256 hashes for monero-wallet-rpc binaries.
/// Downloaded from getmonero.org. Update these when bumping `MONERO_VERSION`.
///
/// ```bash
/// V=v0.18.5.1
/// curl -sL "https://downloads.getmonero.org/cli/monero-linux-x64-$V.tar.bz2" | sha256sum
/// ```
static KNOWN_HASHES: LazyLock<[PlatformHash; 5]> = LazyLock::new(|| {
    [
        PlatformHash {
            triple: "x86_64-linux",
            archive_name: "monero-linux-x64-v0.18.5.1.tar.bz2",
            archive_url: "https://downloads.getmonero.org/cli/monero-linux-x64-v0.18.5.1.tar.bz2",
            binary_name: "monero-wallet-rpc",
            sha256: "22a7dda7b0cb699fdd6b7674c3b4a4465b337cc98a54983523b759e1e7cc9958",
        },
        PlatformHash {
            triple: "aarch64-linux",
            archive_name: "monero-linux-armv8-v0.18.5.1.tar.bz2",
            archive_url: "https://downloads.getmonero.org/cli/monero-linux-armv8-v0.18.5.1.tar.bz2",
            binary_name: "monero-wallet-rpc",
            // Fail closed until a verified SHA-256 pin is added for this target.
            sha256: "",
        },
        PlatformHash {
            triple: "aarch64-linux-android",
            archive_name: "monero-android-armv8-v0.18.5.1.tar.bz2",
            archive_url: "https://downloads.getmonero.org/cli/monero-android-armv8-v0.18.5.1.tar.bz2",
            binary_name: "monero-wallet-rpc",
            sha256: "",
        },
        PlatformHash {
            triple: "aarch64-macos",
            archive_name: "monero-mac-armv8-v0.18.5.1.tar.bz2",
            archive_url: "https://downloads.getmonero.org/cli/monero-mac-armv8-v0.18.5.1.tar.bz2",
            binary_name: "monero-wallet-rpc",
            sha256: "",
        },
        PlatformHash {
            triple: "x86_64-macos",
            archive_name: "monero-mac-x64-v0.18.5.1.tar.bz2",
            archive_url: "https://downloads.getmonero.org/cli/monero-mac-x64-v0.18.5.1.tar.bz2",
            binary_name: "monero-wallet-rpc",
            sha256: "",
        },
    ]
});

/// Known hash for one platform binary.
struct PlatformHash {
    triple: &'static str,
    archive_name: &'static str,
    archive_url: &'static str,
    binary_name: &'static str,
    sha256: &'static str,
}

/// Result of ensuring the monero-wallet-rpc binary is available.
pub struct EnsuredBinary {
    /// Path to the cached binary.
    pub path: PathBuf,
    /// Version string for logging.
    pub version: &'static str,
}

/// Ensure the `monero-wallet-rpc` binary is available.
/// Downloads and verifies it if not already cached.
///
/// `cache_dir` is the directory to store the binary in
/// (e.g. `~/.gullbur/xmr-bin` or `app_cache_dir/xmr-bin`).
pub async fn ensure_binary(cache_dir: &Path) -> Result<EnsuredBinary, String> {
    // Determine current platform
    let platform = detect_platform()?;
    let info = KNOWN_HASHES
        .iter()
        .find(|p| p.triple == platform)
        .ok_or_else(|| format!("Unsupported platform: {platform}"))?;

    // Fail closed: never download, cache or execute an unverified binary.
    ensure_platform_pin(info)?;

    let version_dir = cache_dir.join(MONERO_VERSION);
    let binary_path = version_dir.join(info.binary_name);

    // Already cached — re-hash before reuse; a mismatch removes the cache.
    if binary_path.exists() {
        verify_cached_binary(&binary_path, info)?;
        return Ok(EnsuredBinary {
            path: binary_path,
            version: MONERO_VERSION,
        });
    }

    // Download and cache
    tracing::info!(
        "monero-wallet-rpc not cached — downloading {} ({})",
        info.archive_name,
        platform
    );
    std::fs::create_dir_all(&version_dir)
        .map_err(|e| format!("Failed to create cache dir: {e}"))?;

    let temp_file = version_dir.join(format!(".download.{}", info.archive_name));
    download_and_extract(info, &temp_file, &binary_path).await?;

    tracing::info!("monero-wallet-rpc cached at {:?}", binary_path);
    Ok(EnsuredBinary {
        path: binary_path,
        version: MONERO_VERSION,
    })
}

/// Map an `(os, arch)` pair to a release-platform triple. Pure so the
/// Linux/Android/macOS mappings can be tested on any host.
fn platform_for(os: &str, arch: &str) -> Result<&'static str, String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("x86_64-linux"),
        ("linux", "aarch64") => Ok("aarch64-linux"),
        ("android", "aarch64") => Ok("aarch64-linux-android"),
        ("macos", "aarch64") => Ok("aarch64-macos"),
        ("macos", "x86_64") => Ok("x86_64-macos"),
        _ => Err(format!("Unsupported platform: {os}-{arch}")),
    }
}

/// Detect the current target triple.
fn detect_platform() -> Result<&'static str, String> {
    platform_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// SHA256 hex digest of a file's whole contents.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256(&data))
}

/// Refuse a platform entry whose SHA-256 pin is empty. Fail closed: an empty
/// pin must never verify a binary or fall through to an unverified download.
fn ensure_platform_pin(info: &PlatformHash) -> Result<(), String> {
    if info.sha256.is_empty() {
        return Err(format!(
            "no pinned SHA-256 for platform {} ({}) — refusing to download or run an unverified monero-wallet-rpc",
            info.triple, info.archive_name
        ));
    }
    Ok(())
}

/// Path of the sidecar recording the archive + extracted-binary SHA-256.
///
/// The archive digest is the platform pin (`KNOWN_HASHES`); the binary digest
/// is what `sha256(binary)` produced right after verifying and extracting that
/// archive. The archive is not kept on disk, so the sidecar is the durable
/// record that a later cache check compares the extracted binary against.
pub fn sha256_sidecar_path(binary_path: &Path) -> PathBuf {
    let name = binary_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("monero-wallet-rpc");
    binary_path.with_file_name(format!("{name}.sha256"))
}

/// Record written next to the extracted binary:
/// `<archive_sha256> <binary_sha256>\n`.
fn write_binary_record(
    binary_path: &Path,
    archive_sha256: &str,
    binary_sha256: &str,
) -> Result<(), String> {
    let record = format!("{archive_sha256} {binary_sha256}\n");
    let path = sha256_sidecar_path(binary_path);
    std::fs::write(&path, record).map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

/// Read `(archive_sha256, binary_sha256)` from the sidecar. Malformed records
/// are treated as absent (fail closed), never as a match.
fn read_binary_record(binary_path: &Path) -> Option<(String, String)> {
    let path = sha256_sidecar_path(binary_path);
    let text = std::fs::read_to_string(path).ok()?;
    let mut fields = text.split_whitespace();
    let archive = fields.next()?.to_string();
    let binary = fields.next()?.to_string();
    if fields.next().is_some() {
        return None;
    }
    if archive.len() != 64 || binary.len() != 64 {
        return None;
    }
    if !archive.bytes().all(|b| b.is_ascii_hexdigit())
        || !binary.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some((archive.to_ascii_lowercase(), binary.to_ascii_lowercase()))
}

/// Re-hash an existing cached binary and compare it with the digest recorded
/// when the verified archive was extracted. On a missing/corrupt record, a
/// record that does not belong to this platform's pinned archive, or a hash
/// mismatch, delete the cached binary + sidecar and return an error so nothing
/// executes.
fn verify_cached_binary(binary_path: &Path, info: &PlatformHash) -> Result<(), String> {
    let observed = sha256_file(binary_path)
        .map_err(|e| format!("cannot hash cached monero-wallet-rpc: {e}"))?;
    let remove_cache = || {
        let _ = std::fs::remove_file(binary_path);
        let _ = std::fs::remove_file(sha256_sidecar_path(binary_path));
    };
    let Some((record_archive, record_binary)) = read_binary_record(binary_path) else {
        remove_cache();
        return Err(format!(
            "cached monero-wallet-rpc for {} has no valid .sha256 record; removed cached files",
            info.triple
        ));
    };
    if record_archive != info.sha256.to_ascii_lowercase() {
        remove_cache();
        return Err(format!(
            "cached monero-wallet-rpc record does not match the pinned archive SHA256 for {}; removed cached files",
            info.triple
        ));
    }
    if observed.to_ascii_lowercase() != record_binary {
        remove_cache();
        return Err(format!(
            "cached monero-wallet-rpc SHA256 mismatch for {}: expected {} got {}; removed cached file",
            info.triple, record_binary, observed
        ));
    }
    Ok(())
}

/// The pinned SHA256 for the current platform triples, or `""` when there is no pin (unsupported
/// platform or an unpinned triple). An empty pin must never verify a binary.
pub fn current_platform_pin() -> &'static str {
    detect_platform()
        .ok()
        .and_then(|platform| KNOWN_HASHES.iter().find(|p| p.triple == platform))
        .map(|p| p.sha256)
        .unwrap_or("")
}

/// Trust fact (3): hash the monero-wallet-rpc file and compare it to the
/// digest recorded in the sidecar when the pinned archive was extracted. The
/// `.tar.bz2` archive pin itself is not comparable to the extracted ELF, so a
/// missing record yields an empty pin (and therefore `Unverified`). An
/// unreadable file is a `Failed` fact.
pub fn binary_fact(path: &Path) -> TrustFact {
    match sha256_file(path) {
        Ok(observed) => {
            let recorded = read_binary_record(path)
                .map(|(_, binary)| binary)
                .unwrap_or_default();
            emitters::binary(
                &path.display().to_string(),
                &observed,
                &recorded,
                emitters::now_ms(),
            )
        }
        Err(reason) => TrustFact::from_backend(
            "binary",
            "Wallet binary",
            BackendOutcome::Failed {
                reason: format!("cannot read wallet binary: {reason}"),
                evidence: TrustEvidence::new(
                    emitters::now_ms(),
                    "The wallet binary could not be read, so its hash could not be checked.",
                    "Check that the file exists and is readable, then check again.",
                )
                .with("path", path.display().to_string()),
            },
        ),
    }
}

/// Download the archive, verify hash, and extract monero-wallet-rpc.
async fn download_and_extract(
    info: &PlatformHash,
    temp_path: &Path,
    binary_path: &Path,
) -> Result<(), String> {
    ensure_platform_pin(info)?;
    let url = info.archive_url;

    // Download
    tracing::info!("Downloading {url}");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .map_err(|e| format!("HTTP client: {e}"))?;

    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;

    let bytes = response
        .bytes()
        .await
        .map_err(|e| format!("Read response failed: {e}"))?;

    // Always verify the downloaded archive against the non-empty pin.
    let hash = sha256(&bytes);
    if hash != info.sha256 {
        return Err(format!(
            "SHA256 mismatch for {}: expected {} got {}",
            info.archive_name, info.sha256, hash
        ));
    }
    tracing::info!("SHA256 verified for {}", info.archive_name);

    // Write temp file
    tokio::fs::write(temp_path, &bytes)
        .await
        .map_err(|e| format!("Write temp file failed: {e}"))?;

    // Extract monero-wallet-rpc from the bzip2 tarball
    let binary = extract_tar_bz2_bytes(&bytes, info.binary_name)?;
    // Record the extracted binary's digest alongside the verified archive pin.
    // The pinned hash is the archive hash, never the ELF hash; comparing the
    // extracted binary to the archive pin would always fail.
    let binary_sha256 = sha256(&binary);

    // Write the extracted binary with executable permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::write(binary_path, &binary)
            .await
            .map_err(|e| format!("Write binary failed: {e}"))?;
        std::fs::set_permissions(binary_path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("Set permissions: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        tokio::fs::write(binary_path, &binary)
            .await
            .map_err(|e| format!("Write binary failed: {e}"))?;
    }
    write_binary_record(binary_path, info.sha256, &binary_sha256)?;

    // Clean up temp file
    let _ = tokio::fs::remove_file(temp_path).await;

    Ok(())
}

/// Extract a single file from a .tar.bz2 archive in memory.
fn extract_tar_bz2_bytes(archive: &[u8], target_name: &str) -> Result<Vec<u8>, String> {
    // First decompress bzip2
    let mut decompressed = Vec::with_capacity(archive.len() * 3);
    {
        let mut decompressor = bzip2::read::BzDecoder::new(archive);
        std::io::Read::read_to_end(&mut decompressor, &mut decompressed)
            .map_err(|e| format!("Bzip2 decompress failed: {e}"))?;
    }

    // Then scan tar entries
    let entries =
        crate::tar::entries(&decompressed).map_err(|e| format!("Tar read failed: {e}"))?;
    for entry in entries {
        if entry.kind == crate::tar::EntryKind::File && entry.path.ends_with(target_name) {
            return Ok(entry.data.to_vec());
        }
    }

    Err(format!("{target_name} not found in archive"))
}

/// Simple SHA256 hex digest.
fn sha256(data: &[u8]) -> String {
    use sha2::Digest;
    let hash = sha2::Sha256::digest(data);
    hex::encode(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_platform() {
        let platform = detect_platform();
        assert!(
            platform.is_ok(),
            "Platform should be detectable: {:?}",
            platform.err()
        );
        let triple = platform.expect("platform should be detectable");
        // We're on x86_64-linux most likely
        assert!(triple.contains("linux") || triple.contains("macos"));
    }

    #[test]
    fn test_known_hashes_loaded() {
        assert_eq!(KNOWN_HASHES.len(), 5);
        assert_eq!(KNOWN_HASHES[0].triple, "x86_64-linux");
        assert!(KNOWN_HASHES.iter().any(|p| p.triple == "aarch64-linux"));
        assert!(
            KNOWN_HASHES
                .iter()
                .any(|p| p.triple == "aarch64-linux-android")
        );
    }

    #[test]
    fn platform_mapping_distinguishes_linux_aarch64_from_android() {
        assert_eq!(platform_for("linux", "x86_64"), Ok("x86_64-linux"));
        assert_eq!(
            platform_for("linux", "aarch64"),
            Ok("aarch64-linux"),
            "aarch64 Linux must not resolve to the Android triple"
        );
        assert_eq!(
            platform_for("android", "aarch64"),
            Ok("aarch64-linux-android")
        );
        assert_eq!(platform_for("macos", "aarch64"), Ok("aarch64-macos"));
        assert_eq!(platform_for("macos", "x86_64"), Ok("x86_64-macos"));
        assert!(platform_for("linux", "riscv64").is_err());
    }

    #[test]
    #[ignore = "requires network to be unreachable — run manually to verify error path"]
    fn test_ensure_binary_returns_err_when_no_network() {
        // Verifies that without network, ensure_binary returns Err gracefully
        let temp = std::env::temp_dir().join("foss-xmr-test");
        let _ = std::fs::remove_dir_all(&temp);
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let result = rt.block_on(ensure_binary(&temp));
        assert!(result.is_err(), "Should fail without network");
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_sha256_hex() {
        let hash = sha256(b"hello");
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn empty_pin_is_rejected_before_any_download() {
        let unpinned = KNOWN_HASHES
            .iter()
            .find(|p| p.sha256.is_empty())
            .expect("registry has an unpinned platform (fail-closed test fixture)");
        let err = ensure_platform_pin(unpinned).expect_err("empty pin must fail closed");
        assert!(err.contains("no pinned SHA-256"), "unexpected error: {err}");
        assert!(
            err.contains(unpinned.triple),
            "error must name the platform: {err}"
        );
    }

    #[test]
    fn cached_binary_with_mismatched_hash_is_rejected_and_removed() {
        let dir = std::env::temp_dir().join(format!(
            "gullbur-xmr-cache-mismatch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp cache dir");
        let cached_path = dir.join("monero-wallet-rpc");
        std::fs::write(&cached_path, b"tampered cached binary").expect("write fake cache");
        let info = PlatformHash {
            triple: "test-triple",
            archive_name: "test.tar.bz2",
            archive_url: "https://example.invalid/test.tar.bz2",
            binary_name: "monero-wallet-rpc",
            sha256: "22a7dda7b0cb699fdd6b7674c3b4a4465b337cc98a54983523b759e1e7cc9958",
        };
        // The sidecar records the digest of the ORIGINAL extracted binary, not
        // the archive pin (which never equals an extracted ELF digest).
        write_binary_record(
            &cached_path,
            info.sha256,
            &sha256(b"original extracted binary"),
        )
        .expect("write sidecar");

        let err = verify_cached_binary(&cached_path, &info)
            .expect_err("mismatched cached binary must be rejected");
        assert!(
            err.contains("cached monero-wallet-rpc SHA256 mismatch"),
            "unexpected error: {err}"
        );
        assert!(
            !cached_path.exists(),
            "mismatched cached binary must be removed"
        );
        assert!(
            !sha256_sidecar_path(&cached_path).exists(),
            "mismatched cached binary sidecar must be removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cached_binary_without_sidecar_is_rejected_and_removed() {
        let dir = std::env::temp_dir().join(format!(
            "gullbur-xmr-cache-nosidecar-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp cache dir");
        let cached_path = dir.join("monero-wallet-rpc");
        std::fs::write(&cached_path, b"unrecorded cached binary").expect("write fake cache");
        let info = PlatformHash {
            triple: "test-triple",
            archive_name: "test.tar.bz2",
            archive_url: "https://example.invalid/test.tar.bz2",
            binary_name: "monero-wallet-rpc",
            sha256: "22a7dda7b0cb699fdd6b7674c3b4a4465b337cc98a54983523b759e1e7cc9958",
        };
        let err = verify_cached_binary(&cached_path, &info)
            .expect_err("unrecorded cache must fail closed");
        assert!(err.contains(".sha256 record"), "unexpected error: {err}");
        assert!(!cached_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn matching_cached_binary_is_accepted() {
        let dir = std::env::temp_dir().join(format!(
            "gullbur-xmr-cache-match-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp cache dir");
        let cached_path = dir.join("monero-wallet-rpc");
        let contents = b"pinned cached binary";
        std::fs::write(&cached_path, contents).expect("write cached binary");
        let archive_pin = "22a7dda7b0cb699fdd6b7674c3b4a4465b337cc98a54983523b759e1e7cc9958";
        let info = PlatformHash {
            triple: "test-triple",
            archive_name: "test.tar.bz2",
            archive_url: "https://example.invalid/test.tar.bz2",
            binary_name: "monero-wallet-rpc",
            sha256: archive_pin,
        };
        write_binary_record(&cached_path, archive_pin, &sha256(contents)).expect("write sidecar");

        verify_cached_binary(&cached_path, &info).expect("matching cache must be accepted");
        assert!(cached_path.exists(), "valid cache must be kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cached_binary_record_for_another_archive_is_rejected() {
        let dir = std::env::temp_dir().join(format!(
            "gullbur-xmr-cache-archivepin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp cache dir");
        let cached_path = dir.join("monero-wallet-rpc");
        let contents = b"pinned cached binary";
        std::fs::write(&cached_path, contents).expect("write cached binary");
        let info = PlatformHash {
            triple: "test-triple",
            archive_name: "test.tar.bz2",
            archive_url: "https://example.invalid/test.tar.bz2",
            binary_name: "monero-wallet-rpc",
            sha256: "22a7dda7b0cb699fdd6b7674c3b4a4465b337cc98a54983523b759e1e7cc9958",
        };
        write_binary_record(&cached_path, &"00".repeat(32), &sha256(contents))
            .expect("write sidecar");

        let err = verify_cached_binary(&cached_path, &info)
            .expect_err("sidecar from another archive pin must be rejected");
        assert!(
            err.contains("pinned archive SHA256"),
            "unexpected error: {err}"
        );
        assert!(!cached_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_extract_tar_bz2_when_not_tar() {
        let result = extract_tar_bz2_bytes(b"not a tar", "nope");
        assert!(result.is_err());
    }

    // ── Trust evidence adapter tests ────────────────────────────

    fn scratch_file(tag: &str, bytes: &[u8]) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("gullbur-xmr-{tag}-{}-{nanos}", std::process::id()));
        std::fs::write(&path, bytes).expect("write scratch file");
        path
    }

    #[test]
    fn trust_sha256_file_matches_sha2_of_content() {
        use sha2::Digest;
        let bytes = b"monero-wallet-rpc test payload";
        let path = scratch_file("hash", bytes);
        let expected = hex::encode(sha2::Sha256::digest(bytes));
        assert_eq!(sha256_file(&path).expect("hash"), expected);
        let _ = std::fs::remove_file(&path);
        assert!(
            sha256_file(&path).is_err(),
            "missing file must be an error, not a hash"
        );
    }

    #[test]
    fn trust_current_platform_pin_is_nonempty_on_x86_64_linux() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(
            current_platform_pin(),
            "22a7dda7b0cb699fdd6b7674c3b4a4465b337cc98a54983523b759e1e7cc9958"
        );
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        let _ = current_platform_pin();
    }

    #[test]
    fn trust_binary_fact_is_unverified_without_sidecar_and_verified_with_one() {
        let bytes = b"not the pinned monero-wallet-rpc";
        let path = scratch_file("binfact", bytes);
        let path_str = path.display().to_string();
        let observed = sha256_file(&path).expect("hash");
        // No sidecar: there is no recorded expected ELF digest here, so the
        // archive pin cannot be compared to an extracted binary.
        let fact = binary_fact(&path);
        match fact {
            TrustFact::Unverified { id, reason, .. } => {
                assert_eq!(id, "binary");
                assert_eq!(reason, vault_trust::UnverifiedReason::BackendUnavailable);
            }
            other => panic!("temp file without sidecar must be Unverified: {other:?}"),
        }

        // With a sidecar recording this file's digest, the fact verifies.
        write_binary_record(&path, &current_platform_pin_or_test(), &observed)
            .expect("write sidecar");
        match binary_fact(&path) {
            TrustFact::Verified { id, evidence, .. } => {
                assert_eq!(id, "binary");
                assert_eq!(
                    evidence.raw.get("path").map(String::as_str),
                    Some(path_str.as_str())
                );
                assert_eq!(
                    evidence.raw.get("observed_sha256").map(String::as_str),
                    Some(observed.as_str())
                );
                assert!(evidence.checked_at > 0);
            }
            other => panic!("matching sidecar must verify: {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(sha256_sidecar_path(&path));
    }

    /// 64-hex placeholder archive pin for sidecar unit tests (the sidecar's
    /// archive field is only checked by `verify_cached_binary`, not by
    /// `binary_fact`).
    fn current_platform_pin_or_test() -> String {
        let pin = current_platform_pin();
        if pin.is_empty() {
            "11".repeat(32)
        } else {
            pin.to_string()
        }
    }

    #[test]
    fn trust_binary_fact_unreadable_file_is_failed() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let missing = std::env::temp_dir().join(format!(
            "gullbur-xmr-missing-{}-{nanos}",
            std::process::id()
        ));
        let path_str = missing.display().to_string();
        match binary_fact(&missing) {
            TrustFact::Failed {
                id,
                reason,
                evidence,
                ..
            } => {
                assert_eq!(id, "binary");
                assert!(
                    reason.contains("cannot read"),
                    "unexpected reason: {reason}"
                );
                assert!(evidence.checked_at > 0);
                assert_eq!(
                    evidence.raw.get("path").map(String::as_str),
                    Some(path_str.as_str())
                );
            }
            other => panic!("unreadable file must be Failed, got {other:?}"),
        }
    }
}
