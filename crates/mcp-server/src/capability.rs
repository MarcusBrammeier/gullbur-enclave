//! Reading an externally granted capability token (and optional method
//! allowlist) for agent mode.
//!
//! The human unlocks the vault in the desktop app and grants the agent a
//! capability token, which is delivered to this server in a `0600` file.
//! The token is loaded once at startup and kept in memory (never printed).
//!
//! Two file formats are accepted:
//!
//! * Legacy bare token: the trimmed file content is a hex capability token.
//!   Agent mode then uses the safe default read-only method allowlist.
//! * JSON grant object: `{"token": "<hex>", "methods": ["vault.status", ...]}`.
//!   `methods` is optional; when absent/null the safe default allowlist applies.
//!   `version` is accepted for forward compatibility.
//!
//! In every case the file must be a regular file with mode `0600`, and
//! `vault.export_seed` remains blocked regardless of the `methods` list.

use serde_json::Value;
use std::path::Path;

/// Maximum accepted capability-file size (64 KiB).
pub const MAX_CAPABILITY_FILE_BYTES: u64 = 64 * 1024;

/// Parsed capability grant: the hex token plus an optional method allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityGrant {
    /// Hex capability token (never logged or printed).
    pub token: String,
    /// Explicit allowlist from the file. `None` means "no explicit list":
    /// agent mode falls back to the safe default allowlist and dev mode allows
    /// every known method except [`crate::tools::DENIED_METHODS`].
    pub methods: Option<Vec<String>>,
}

fn validate_token(path: &Path, token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err(format!(
            "capability file {} is empty (expected a hex capability token or a JSON grant object)",
            path.display()
        ));
    }
    if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "capability file {} must contain a hex capability token",
            path.display()
        ));
    }
    Ok(())
}

fn parse_grant(path: &Path, trimmed: &str) -> Result<CapabilityGrant, String> {
    if trimmed.is_empty() {
        return Err(format!(
            "capability file {} is empty (expected a hex capability token or a JSON grant object)",
            path.display()
        ));
    }
    if !trimmed.starts_with('{') {
        validate_token(path, trimmed)?;
        return Ok(CapabilityGrant {
            token: trimmed.to_string(),
            methods: None,
        });
    }

    let value: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("capability file {} is not valid JSON: {e}", path.display()))?;
    let obj = value.as_object().ok_or_else(|| {
        format!(
            "capability file {} must contain a JSON object with 'token' and optional 'methods'",
            path.display()
        )
    })?;
    for key in obj.keys() {
        if key != "token" && key != "methods" && key != "version" {
            return Err(format!(
                "capability file {} has unknown field '{key}' (allowed: token, methods, version)",
                path.display()
            ));
        }
    }

    let token = obj
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| {
            format!(
                "capability file {} must contain a non-empty string 'token'",
                path.display()
            )
        })?;
    validate_token(path, token)?;

    let methods = match obj.get("methods") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            let mut methods = Vec::with_capacity(items.len());
            for item in items {
                let method = item.as_str().filter(|m| !m.is_empty()).ok_or_else(|| {
                    format!(
                        "capability file {} 'methods' must be an array of non-empty method name strings",
                        path.display()
                    )
                })?;
                methods.push(method.to_string());
            }
            Some(methods)
        }
        Some(_) => {
            return Err(format!(
                "capability file {} 'methods' must be an array of method name strings",
                path.display()
            ));
        }
    };

    Ok(CapabilityGrant {
        token: token.to_string(),
        methods,
    })
}

/// Read a capability grant (token + optional method allowlist) from `path`.
///
/// Refuses any file that is not a regular `0600` file, is larger than
/// [`MAX_CAPABILITY_FILE_BYTES`], is empty, contains a non-hex token, or
/// contains malformed JSON. Error messages name the path and problem but never
/// include the file contents.
pub fn read_capability_grant(path: &Path) -> Result<CapabilityGrant, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("failed to read capability file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "capability file {} is not a regular file",
            path.display()
        ));
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "capability file {} must have mode 0600 (found {:04o})",
                path.display(),
                mode
            ));
        }
    }
    if meta.len() > MAX_CAPABILITY_FILE_BYTES {
        return Err(format!(
            "capability file {} is too large ({} bytes; max {} bytes)",
            path.display(),
            meta.len(),
            MAX_CAPABILITY_FILE_BYTES
        ));
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read capability file {}: {e}", path.display()))?;
    parse_grant(path, raw.trim())
}

/// Read only the hex capability token from `path` (backwards-compatible API).
///
/// Accepts both the legacy bare-hex format and the JSON grant object. Use
/// [`read_capability_grant`] to also obtain the method allowlist.
pub fn read_capability_file(path: &Path) -> Result<String, String> {
    read_capability_grant(path).map(|grant| grant.token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempCap {
        path: std::path::PathBuf,
    }

    impl TempCap {
        fn new(tag: &str, contents: &str, mode: u32) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "gullbur-mcp-cap-unit-{tag}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            let path = dir.join("agent.cap");
            std::fs::write(&path, contents).expect("write capability file");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("set mode");
            Self { path }
        }
    }

    impl Drop for TempCap {
        fn drop(&mut self) {
            if let Some(dir) = self.path.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn json_grant_with_methods_parses() {
        let token = "ab".repeat(32);
        let cap = TempCap::new(
            "json",
            &format!(
                "{{\"version\": 1, \"token\": \"{token}\", \"methods\": [\"vault.status\", \"vault.get_balance\"]}}\n"
            ),
            0o600,
        );
        let grant = read_capability_grant(&cap.path).expect("grant parses");
        assert_eq!(grant.token, token);
        assert_eq!(
            grant.methods,
            Some(vec![
                "vault.status".to_string(),
                "vault.get_balance".to_string()
            ])
        );
    }

    #[test]
    fn json_grant_without_methods_keeps_none_for_default_allowlist() {
        let token = "cd".repeat(32);
        let cap = TempCap::new(
            "json-nomethods",
            &format!("{{\"token\":\"{token}\"}}"),
            0o600,
        );
        let grant = read_capability_grant(&cap.path).expect("grant parses");
        assert_eq!(grant.token, token);
        assert_eq!(grant.methods, None);
    }

    #[test]
    fn legacy_bare_hex_token_has_no_explicit_allowlist() {
        let token = "01".repeat(32);
        let cap = TempCap::new("bare", &format!(" {token}\n"), 0o600);
        let grant = read_capability_grant(&cap.path).expect("grant parses");
        assert_eq!(grant.token, token);
        assert_eq!(grant.methods, None);
        assert_eq!(read_capability_file(&cap.path).expect("token"), token);
    }

    #[test]
    fn json_grant_refuses_wrong_mode_and_bad_shapes_without_leaking_token() {
        let token = "ef".repeat(32);
        let bad_mode = TempCap::new("mode", &format!("{{\"token\":\"{token}\"}}"), 0o644);
        let err = read_capability_grant(&bad_mode.path).expect_err("0644 refused");
        assert!(err.contains("0600"));
        assert!(!err.contains(&token));

        let bad_methods = TempCap::new(
            "methods-type",
            &format!("{{\"token\":\"{token}\",\"methods\":\"vault.status\"}}"),
            0o600,
        );
        let err = read_capability_grant(&bad_methods.path).expect_err("bad methods refused");
        assert!(err.contains("'methods'"));
        assert!(!err.contains(&token));

        let bad_method_item = TempCap::new(
            "methods-item",
            &format!("{{\"token\":\"{token}\",\"methods\":[42]}}"),
            0o600,
        );
        let err = read_capability_grant(&bad_method_item.path).expect_err("bad item refused");
        assert!(err.contains("'methods'"));
        assert!(!err.contains(&token));

        let unknown_field = TempCap::new(
            "unknown-field",
            &format!("{{\"token\":\"{token}\",\"allow\":[]}}"),
            0o600,
        );
        let err = read_capability_grant(&unknown_field.path).expect_err("unknown field refused");
        assert!(err.contains("unknown field 'allow'"));
        assert!(!err.contains(&token));

        let bad_json = TempCap::new("bad-json", "{\"token\": \"zz\",", 0o600);
        let err = read_capability_grant(&bad_json.path).expect_err("bad json refused");
        assert!(err.contains("not valid JSON"));
    }
}
