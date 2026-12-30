//! Diagnostics Tauri commands: console bridge, bug reporter, sanitizer, debug report.
//!
//! Split out of the original monolithic `commands.rs`; every item is re-exported
//! from `commands` so existing `commands::*` paths keep working.

use super::state::*;
use std::sync::Arc;
use tauri::State;
use tokio::sync::RwLock;

// ── Bug Reporter ────────────────────────────────────────────────────────────

/// Build a GitHub issue URL with the sanitized crash payload and open it
/// in the user's default browser.
///
/// SAFETY: The reporter strips PII (local paths, IPs, hex key material)
/// before URL-encoding the markdown body. No seed data, keys, or
/// transaction details are ever included.
#[tauri::command]
pub async fn webview_log(level: String, message: String) -> Result<(), String> {
    // Bridge: route frontend console.* into the native/Rust log so WebView
    // errors surface in the terminal (desktop) and logcat (Android), not just
    // the web inspector. Best-effort — never fails the caller.
    let msg = format!("[webview:{level}] {message}");
    match level.as_str() {
        "error" | "warn" => {
            tracing::warn!("{msg}");
        }
        _ => {
            tracing::info!("{msg}");
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn report_bug(
    description: Option<String>,
    app_handle: tauri::AppHandle,
) -> Result<String, String> {
    use std::sync::LazyLock;
    use std::sync::Mutex;

    static LAST_CRASH: LazyLock<Mutex<Option<serde_json::Value>>> =
        LazyLock::new(|| Mutex::new(None));

    let mut body = String::new();
    body.push_str("## Bug Report\n\n");

    if let Some(desc) = &description {
        body.push_str(&format!("**Description:** {desc}\n\n"));
    }

    // Inject crash report if one exists
    if let Ok(guard) = LAST_CRASH.lock()
        && let Some(ref crash) = *guard
    {
        let sanitized = sanitize_crash_report(crash);
        body.push_str(&format!(
            "### Crash Report\n\n```json\n{}\n```\n\n",
            serde_json::to_string_pretty(&sanitized).unwrap_or_default()
        ));
    }

    // Read and rotate crash files from disk
    let crash_dir = gullbur_homedir::home_dir()
        .unwrap_or_default()
        .join(".gullbur")
        .join("crashes");

    if let Ok(entries) = std::fs::read_dir(&crash_dir) {
        let mut crash_files: Vec<_> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .collect();
        crash_files.sort_by_key(|e| e.path());
        // Take the most recent crash
        if let Some(latest) = crash_files.pop()
            && let Ok(raw) = std::fs::read_to_string(latest.path())
            && let Ok(crash) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            let sanitized = sanitize_crash_report(&crash);
            if let Ok(mut guard) = LAST_CRASH.lock() {
                *guard = Some(crash.clone());
            }
            body.push_str(&format!(
                "### Crash Report\n\n```json\n{}\n```\n\n",
                serde_json::to_string_pretty(&sanitized).unwrap_or_default()
            ));
        }
    }

    body.push_str("### Environment\n\n");
    body.push_str(&format!(
        "- **Version:** {}\n- **OS:** {} {}\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    ));

    // Build the GitHub issue URL
    // Build the GitHub issue URL
    let repo = "MarcusBrammeier/gullbur-enclave";
    let base_url = format!("https://github.com/{repo}/issues/new");

    // Build final URL with URL-encoded body
    let title = urlencoding("Bug Report: [describe the issue]");
    let labels = urlencoding("bug");
    let encoded_body = urlencoding(&body);
    let issue_url = format!("{base_url}?title={title}&labels={labels}&body={encoded_body}");

    // Open in default browser using tauri-plugin-shell
    use tauri_plugin_shell::ShellExt;
    let shell = app_handle.shell();
    #[allow(deprecated)]
    let _ = shell.open(&issue_url, None);

    Ok(issue_url)
}

pub(super) fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "passphrase",
        "passcode",
        "password",
        "mnemonic",
        "seed",
        "capability",
        "private",
        "secret",
        "token",
        "authorization",
        "apikey",
        "api_key",
        "cookie",
        "credential",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub(super) fn looks_like_fs_path(word: &str) -> bool {
    word.starts_with('/')
        || word.starts_with("./")
        || word.starts_with("../")
        || word.starts_with("~/")
        || word.starts_with("$HOME/")
        || word.starts_with("\\\\")
        || (word.len() >= 3
            && word.as_bytes()[1] == b':'
            && (word.as_bytes()[2] == b'\\' || word.as_bytes()[2] == b'/'))
}

pub(super) fn sanitize_text_word(word: &str, redact_next: &mut bool) -> String {
    let trimmed = word.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '"' | '\''
        )
    });
    if *redact_next {
        *redact_next = false;
        return "[REDACTED]".to_string();
    }
    if trimmed.eq_ignore_ascii_case("bearer") || trimmed.eq_ignore_ascii_case("basic") {
        *redact_next = true;
        return word.to_string();
    }
    if let Some((key, _)) = trimmed.split_once('=')
        && is_secret_key(key)
    {
        return format!("{key}=[REDACTED]");
    }
    if !looks_like_fs_path(trimmed)
        && let Some((key, value)) = trimmed.split_once(':')
        && is_secret_key(key)
    {
        if value.is_empty() {
            *redact_next = true;
            return word.to_string();
        }
        return format!("{key}:[REDACTED]");
    }
    if looks_like_fs_path(trimmed) {
        if trimmed.contains(':') && trimmed.contains(".rs") {
            // Keep the source filename:line but strip the absolute prefix.
            return trimmed.rsplit('/').next().unwrap_or(trimmed).to_string();
        }
        return "$PATH".to_string();
    }
    if trimmed.len() >= 32 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        // 32+ hex chars look like keys, seeds, capability tokens or digests.
        return "[REDACTED]".to_string();
    }
    if trimmed.starts_with("eyJ") && trimmed.len() >= 20 {
        // JWT / base64url token.
        return "[REDACTED]".to_string();
    }
    if trimmed.len() >= 40 && trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        // Long opaque token / base58 key material.
        return "[REDACTED]".to_string();
    }
    if is_ip_address(trimmed) {
        return "[REDACTED]".to_string();
    }
    word.to_string()
}

/// Sanitize PII from a crash report JSON value.
/// Strips: secret-bearing object keys, local filesystem paths, IP addresses,
/// token/secret assignments, JWTs, long hex/key material, and the full tail of
/// any line containing a mnemonic/seed/private-key/keystore/passphrase marker.
/// Multi-line 12/24-word mnemonic sequences are dropped entirely.
pub(crate) fn sanitize_crash_report(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            let mut s = s.clone();
            // Remove home directory paths
            if let Some(home) = gullbur_homedir::home_dir() {
                let home_str = home.to_string_lossy();
                s = s.replace(&*home_str, "$HOME");
            }
            serde_json::Value::String(sanitize_text_block(&s))
        }
        serde_json::Value::Object(map) => {
            let sanitized: serde_json::Map<_, _> = map
                .iter()
                .map(|(k, v)| {
                    let value = if is_secret_key(k) {
                        serde_json::Value::String("[REDACTED]".to_string())
                    } else {
                        sanitize_crash_report(v)
                    };
                    (k.clone(), value)
                })
                .collect();
            serde_json::Value::Object(sanitized)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(sanitize_crash_report).collect())
        }
        other => other.clone(),
    }
}

/// Line-level secret markers. Any line containing one masks everything after
/// the marker to end-of-line (conservative — the value may contain spaces).
pub(super) const SECRET_LINE_MARKERS: &[&str] = &[
    "mnemonic",
    "seed",
    "private key",
    "private_key",
    "privatekey",
    "keystore",
    "passphrase",
    "password",
];

pub(super) fn find_secret_marker(line: &str) -> Option<(usize, usize)> {
    let lower = line.to_ascii_lowercase();
    let mut best: Option<(usize, usize)> = None;
    for marker in SECRET_LINE_MARKERS {
        if let Some(index) = lower.find(marker) {
            let candidate = (index, marker.len());
            if best.is_none_or(|(b, _)| index < b) {
                best = Some(candidate);
            }
        }
    }
    best
}

/// True for a line that is only lowercase mnemonic-like words (no punctuation,
/// digits or mixed case). Returns the word count.
pub(super) fn mnemonic_word_count(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_lowercase() || b == b' ') {
        return None;
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words
        .iter()
        .all(|word| (3..=8).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase()))
    {
        Some(words.len())
    } else {
        None
    }
}

pub(super) fn sanitize_line_words(line: &str) -> String {
    let indent_len = line.len() - line.trim_start().len();
    let indent = &line[..indent_len];
    let mut redact_next = false;
    let mut changed = false;
    let cleaned: Vec<String> = line
        .split_whitespace()
        .map(|word| {
            let sanitized = sanitize_text_word(word, &mut redact_next);
            if sanitized != word {
                changed = true;
            }
            sanitized
        })
        .collect();
    if changed {
        format!("{indent}{}", cleaned.join(" "))
    } else {
        line.to_string()
    }
}

/// Sanitize a multi-line crash-report string: preserve normal text and line
/// structure while dropping multi-line 12/24-word mnemonic sequences and
/// masking the entire tail of any secret-marker line.
pub(super) fn sanitize_text_block(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut index = 0usize;

    while index < lines.len() {
        let line = lines[index];

        // Drop a contiguous run of mnemonic-word-only lines totalling exactly
        // 12 or 24 words (e.g. a phrase wrapped over several lines). Start at
        // each line so a phrase embedded next to word-only crash text is still
        // found.
        if mnemonic_word_count(line).is_some() {
            let mut probe = index;
            let mut total = 0usize;
            let mut found_end = None;
            while probe < lines.len() {
                let Some(count) = mnemonic_word_count(lines[probe]) else {
                    break;
                };
                if total + count > 24 {
                    break;
                }
                total += count;
                probe += 1;
                if total == 12 || total == 24 {
                    found_end = Some(probe);
                    break;
                }
            }
            if let Some(end) = found_end {
                index = end;
                continue;
            }
        }

        if let Some((marker_start, marker_len)) = find_secret_marker(line) {
            let prefix = sanitize_line_words(&line[..marker_start]);
            let marker_end = marker_start + marker_len;
            // Preserve an immediately-following key delimiter (`:`/`=`) or the
            // rest of the key name (e.g. `seed_hex=`) but never the value.
            let mut keep_end = marker_end;
            let rest = &line[marker_end..];
            if let Some(delim_offset) = rest.find([':', '=']) {
                let candidate = &rest[..delim_offset];
                if !candidate.chars().any(char::is_whitespace) {
                    keep_end = marker_end + delim_offset + 1;
                }
            } else if let Some(space_offset) = rest.find(char::is_whitespace) {
                // Key name with suffix (e.g. `seed_hex=...` handled above);
                // otherwise keep just the marker token.
                let token = &rest[..space_offset];
                if !token.is_empty()
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    keep_end = marker_end + space_offset;
                }
            }
            let kept = &line[marker_start..keep_end];
            let tail = &line[keep_end..];
            let has_tail = !tail.trim().is_empty();
            let joined = if prefix.trim().is_empty() {
                kept.to_string()
            } else {
                let separator = if line[..marker_start].ends_with(char::is_whitespace) {
                    " "
                } else {
                    ""
                };
                format!("{}{separator}{kept}", prefix.trim_end())
            };
            if has_tail {
                out.push(format!("{joined} [REDACTED]"));
            } else {
                out.push(joined);
            }

            // A bare marker line (`mnemonic:`) followed by word-only lines is a
            // wrapped phrase: consume and drop those continuation lines.
            if tail.trim().is_empty() || tail.trim().chars().all(|c| matches!(c, ':' | '=')) {
                let mut probe = index + 1;
                let mut consumed = 0usize;
                while probe < lines.len() {
                    let Some(count) = mnemonic_word_count(lines[probe]) else {
                        break;
                    };
                    if consumed + count > 24 {
                        break;
                    }
                    consumed += count;
                    probe += 1;
                    if consumed == 12 || consumed == 24 {
                        break;
                    }
                }
                index = probe;
                continue;
            }
            index += 1;
            continue;
        }

        out.push(sanitize_line_words(line));
        index += 1;
    }

    out.join("\n")
}

/// Crude IP-address detector for sanitization.
pub(super) fn is_ip_address(s: &str) -> bool {
    // IPv4: 4 octets separated by dots
    if s.chars().filter(|&c| c == '.').count() == 3
        && s.split('.').all(|octet| octet.parse::<u8>().is_ok())
    {
        return true;
    }
    // IPv6: contains at least two colons and only hex-ish chars + colons
    if s.contains("::") || s.chars().filter(|&c| c == ':').count() >= 2 {
        let hex_colon: Vec<char> = "0123456789abcdefABCDEF:".chars().collect();
        if s.chars().all(|c| hex_colon.contains(&c)) && s.len() >= 3 {
            return true;
        }
    }
    false
}

/// Percent-encode a string for use in a URL query parameter.
pub(super) fn urlencoding(input: &str) -> String {
    let mut result = String::with_capacity(input.len() * 3 / 2);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                result.push(byte as char);
            }
            b' ' => result.push_str("%20"),
            other => {
                result.push_str(&format!("%{other:02X}"));
            }
        }
    }
    result
}

// ── Debug Report ──────────────────────────────────────────────────────

/// Generate a privacy-safe debug report for bug triage.
///
/// Contents:
/// - Version info (commit, build date, OS)
/// - Loaded plugins and their config (networks — NO API keys)
/// - Account list (addresses only — NO seeds, NO private keys)
/// - Last N errors from the internal error log
/// - Plugin manifest versions
/// - Config state (non-sensitive sections)
///
/// This report is designed to be safe for sharing on GitHub issues.
/// NO seed phrases, private keys, or balances are included.
#[derive(Debug, serde::Serialize)]
pub struct DebugReport {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub build_date: String,
    pub plugins: Vec<DebugPluginInfo>,
    pub accounts: Vec<DebugAccountInfo>,
    pub env_config: DebugConfigInfo,
    pub recent_crashes: Vec<serde_json::Value>,
}

#[derive(Debug, serde::Serialize)]
pub struct DebugPluginInfo {
    pub id: String,
    pub name: String,
    pub networks: Vec<String>,
    pub capabilities: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct DebugAccountInfo {
    pub network: String,
    pub address: String,
    pub path: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct DebugConfigInfo {
    pub testnet_only: bool,
    pub tor_enabled: bool,
    pub auto_lock_seconds: u32,
}

#[tauri::command]
pub async fn generate_debug_report(
    vault_state: State<'_, Arc<RwLock<VaultState>>>,
) -> Result<DebugReport, String> {
    {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        let vault = vault_guard.as_ref().ok_or("Vault not available")?;
        require_unlocked(vault)?;
    }
    let version = env!("CARGO_PKG_VERSION").to_string();
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    use std::time::SystemTime;
    let build_date = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .to_string();

    // Collect plugin info
    let mut plugins = Vec::new();
    {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        if let Some(ref vault) = *vault_guard {
            let host = vault.plugin_host.read().await;
            for pid in host.plugin_ids() {
                if let Some(plugin) = host.get(&pid) {
                    let networks: Vec<String> = plugin
                        .supported_networks()
                        .iter()
                        .map(|n| n.id.clone())
                        .collect();
                    let caps: Vec<String> = plugin
                        .capabilities()
                        .iter()
                        .map(|c| format!("{c:?}"))
                        .collect();
                    plugins.push(DebugPluginInfo {
                        id: pid,
                        name: plugin.name().to_string(),
                        networks,
                        capabilities: caps,
                    });
                }
            }
        }
    }

    // Collect account info (addresses only — no balances, no keys)
    let mut accounts = Vec::new();
    {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        if let Some(ref vault) = *vault_guard {
            let host = vault.plugin_host.read().await;
            for acct in host.list_accounts() {
                accounts.push(DebugAccountInfo {
                    network: acct.network,
                    address: acct.address,
                    path: acct.path,
                });
            }
        }
    }

    // Read crash reports from disk
    let mut recent_crashes: Vec<serde_json::Value> = Vec::new();
    if let Some(home) = gullbur_homedir::home_dir() {
        let crash_dir = home.join(".gullbur").join("crashes");
        if let Ok(entries) = std::fs::read_dir(&crash_dir) {
            let mut crash_files: Vec<_> = entries
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .collect();
            crash_files.sort_by_key(|e| e.path());
            // Take up to 3 most recent crashes
            for entry in crash_files.iter().rev().take(3) {
                if let Ok(raw) = std::fs::read_to_string(entry.path())
                    && let Ok(crash) = serde_json::from_str::<serde_json::Value>(&raw)
                {
                    let sanitized = sanitize_crash_report(&crash);
                    recent_crashes.push(sanitized);
                }
            }
        }
    }

    let tor_enabled = {
        let vs = vault_state.read().await;
        let vault_guard = vs.vault.read().await;
        vault_guard
            .as_ref()
            .is_some_and(|vault| vault.tor_enabled())
    };

    Ok(DebugReport {
        version,
        os,
        arch,
        build_date,
        plugins,
        accounts,
        env_config: DebugConfigInfo {
            testnet_only: false,
            tor_enabled,
            auto_lock_seconds: 30,
        },
        recent_crashes,
    })
}
