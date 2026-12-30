//! CLI integration tests for the release tooling binaries:
//! `gen-release-metadata` and `sign-release`.
//!
//! Covers: deterministic metadata generation matching the checker schema,
//! sign -> `verify_release_signature` round-trip, CLI writing 128 lowercase
//! hex, tampered metadata rejection, wrong key rejection, and missing/invalid
//! signing-key env handling.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use update_checker::{
    Release, UpdateError, parse_release_pubkey, sign_release_metadata, verify_release_signature,
};

const GEN_BIN: &str = env!("CARGO_BIN_EXE_gen-release-metadata");
const SIGN_BIN: &str = env!("CARGO_BIN_EXE_sign-release");
const TEST_SEED: [u8; 32] = [0x42u8; 32];
const OTHER_SEED: [u8; 32] = [0x99u8; 32];

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "gullbur-update-cli-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn pubkey_for(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn generate_metadata(dir: &Path, output: &Path) -> Vec<u8> {
    let digest = "ab".repeat(32);
    let status = Command::new(GEN_BIN)
        .args([
            "--version",
            "1.0.0-beta.7",
            "--tag",
            "v1.0.0-beta.7",
            "--repo",
            "MarcusBrammeier/gullbur-enclave",
            "--commit",
            "abc123def456",
            "--published-at",
            "2026-01-01T00:00:00Z",
            "--body",
            "Release notes",
            "--asset",
            &format!("gullbur-x86_64.AppImage={digest}:1234"),
            "--output",
        ])
        .arg(output)
        .current_dir(dir)
        .status()
        .expect("run gen-release-metadata");
    assert!(status.success(), "gen-release-metadata must succeed");
    fs::read(output).expect("read generated release.json")
}

fn sign(metadata_path: &Path, sig_path: &Path, key: Option<&str>) -> std::process::Output {
    let mut command = Command::new(SIGN_BIN);
    command.arg(metadata_path).arg(sig_path);
    match key {
        Some(key) => command.env("GULLBUR_UPDATE_SIGNING_KEY", key),
        None => command.env_remove("GULLBUR_UPDATE_SIGNING_KEY"),
    };
    command.output().expect("run sign-release")
}

#[test]
fn gen_cli_emits_schema_matching_deterministic_metadata() {
    let dir = temp_dir("gen");
    let first = dir.join("release.json");
    let second = dir.join("release2.json");
    let bytes = generate_metadata(&dir, &first);
    let bytes_again = generate_metadata(&dir, &second);
    assert_eq!(
        bytes, bytes_again,
        "metadata generation must be deterministic"
    );
    assert!(
        !bytes.ends_with(b"\n"),
        "metadata is written without trailing newline"
    );

    let release: Release = serde_json::from_slice(&bytes).expect("schema matches Release");
    assert_eq!(release.tag_name, "v1.0.0-beta.7");
    assert_eq!(release.name.as_deref(), Some("v1.0.0-beta.7"));
    assert!(release.prerelease);
    assert_eq!(
        release.published_at.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
    assert_eq!(release.target_commitish.as_deref(), Some("abc123def456"));
    assert_eq!(
        release.html_url,
        "https://github.com/MarcusBrammeier/gullbur-enclave/releases/tag/v1.0.0-beta.7"
    );
    assert_eq!(release.assets.len(), 2);
    let appimage = release
        .assets
        .iter()
        .find(|asset| asset.name == "gullbur-x86_64.AppImage")
        .expect("artifact asset present");
    assert_eq!(appimage.size, 1234);
    assert_eq!(
        appimage.digest.as_deref(),
        Some(format!("sha256:{}", "ab".repeat(32)).as_str())
    );
    assert_eq!(
        appimage.browser_download_url,
        "https://github.com/MarcusBrammeier/gullbur-enclave/releases/download/v1.0.0-beta.7/gullbur-x86_64.AppImage"
    );
    let sig_asset = release
        .assets
        .iter()
        .find(|asset| asset.name == "release.json.sig")
        .expect("signature asset entry present");
    assert_eq!(sig_asset.size, 128);
    assert!(sig_asset.digest.is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sign_cli_writes_hex_and_roundtrips_through_verifier() {
    let dir = temp_dir("sign");
    let metadata_path = dir.join("release.json");
    let sig_path = dir.join("release.json.sig");
    let metadata = generate_metadata(&dir, &metadata_path);

    let seed_hex = hex(&TEST_SEED);
    let output = sign(&metadata_path, &sig_path, Some(&seed_hex));
    assert!(
        output.status.success(),
        "sign-release failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sig_hex = fs::read_to_string(&sig_path).expect("read signature");
    assert_eq!(sig_hex.len(), 128, "signature file is 128 hex chars");
    assert!(
        sig_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "signature must be lowercase hex"
    );
    assert_eq!(
        sig_hex,
        sign_release_metadata(&TEST_SEED, &metadata),
        "CLI signature matches library signing over exact bytes"
    );

    let pubkey = pubkey_for(&TEST_SEED);
    let pubkey_hex = hex(&pubkey);
    let parsed_pubkey = parse_release_pubkey(&pubkey_hex).expect("pubkey parses");
    assert_eq!(parsed_pubkey, pubkey);
    verify_release_signature(&metadata, sig_hex.as_bytes(), &pubkey)
        .expect("CLI signature verifies");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sign_cli_accepts_expanded_key_and_rejects_tampering_and_wrong_key() {
    let dir = temp_dir("expanded");
    let metadata_path = dir.join("release.json");
    let sig_path = dir.join("release.json.sig");
    let metadata = generate_metadata(&dir, &metadata_path);

    let seed_hex = hex(&TEST_SEED);
    let expanded = format!("{seed_hex}{}", hex(&pubkey_for(&TEST_SEED)));
    let output = sign(&metadata_path, &sig_path, Some(&expanded));
    assert!(
        output.status.success(),
        "expanded key must be accepted: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sig_hex = fs::read_to_string(&sig_path).expect("read signature");
    let pubkey = pubkey_for(&TEST_SEED);
    verify_release_signature(&metadata, sig_hex.as_bytes(), &pubkey)
        .expect("expanded-key signature verifies");

    // Tampered metadata (changed bytes) must fail against the same signature.
    let mut tampered = metadata.clone();
    tampered.extend_from_slice(b" ");
    assert!(matches!(
        verify_release_signature(&tampered, sig_hex.as_bytes(), &pubkey),
        Err(UpdateError::InvalidSignature(_))
    ));

    // A signature from a different key must not verify under the real pubkey.
    let other_sig_path = dir.join("other.sig");
    let output = sign(&metadata_path, &other_sig_path, Some(&hex(&OTHER_SEED)));
    assert!(output.status.success());
    let other_sig = fs::read_to_string(&other_sig_path).expect("read other signature");
    assert!(matches!(
        verify_release_signature(&metadata, other_sig.as_bytes(), &pubkey),
        Err(UpdateError::InvalidSignature(_))
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sign_cli_fails_closed_when_key_is_missing_or_invalid() {
    let dir = temp_dir("badkey");
    let metadata_path = dir.join("release.json");
    let sig_path = dir.join("release.json.sig");
    let _ = generate_metadata(&dir, &metadata_path);

    let output = sign(&metadata_path, &sig_path, None);
    assert!(!output.status.success(), "missing key must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("GULLBUR_UPDATE_SIGNING_KEY"),
        "error names the env var: {stderr}"
    );
    assert!(!sig_path.exists(), "no signature written on failure");

    let output = sign(&metadata_path, &sig_path, Some("not-hex"));
    assert!(!output.status.success(), "invalid key must fail");
    assert!(!sig_path.exists(), "no signature written on invalid key");

    // Expanded key with a mismatched public half is rejected.
    let mismatched = format!("{}{}", hex(&TEST_SEED), "22".repeat(32));
    let output = sign(&metadata_path, &sig_path, Some(&mismatched));
    assert!(
        !output.status.success(),
        "mismatched expanded key must fail"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("public half"),
        "error explains mismatch"
    );
    let _ = fs::remove_dir_all(&dir);
}
