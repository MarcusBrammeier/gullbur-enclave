use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Error types for manifest loading and validation.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    Toml(String),
    #[error("YAML parse error: {0}")]
    Yaml(String),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("missing field: {0}")]
    MissingField(String),
}

/// Sandbox isolation level for a plugin.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxLevel {
    /// Untrusted plugin — runs in a WASM sandbox, no direct system access.
    #[default]
    Wasm,
    /// Trusted plugin — linked directly into the wallet process.
    Native,
    /// External binary — communicates via IPC over a Unix socket or stdio.
    Binary,
}

/// A supported chain entry in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainEntry {
    pub id: String,
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub rpc_urls: Vec<String>,
    /// Whether this entry describes a test network. Defaults to false so
    /// manifests written before the field existed keep parsing.
    #[serde(default)]
    pub is_testnet: bool,
}

/// Executable specification for a `sandbox = "binary"` plugin.
///
/// The wallet resolves `executable` relative to the plugin directory, verifies
/// that its bytes hash to `sha256`, and speaks `protocol` over its stdio.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinarySpec {
    /// Path to the executable, relative to the plugin directory. Absolute
    /// paths and `..` components are rejected by [`PluginManifest::validate`].
    pub executable: String,
    /// SHA-256 pin of the executable's bytes: exactly 64 hex characters.
    pub sha256: String,
    /// Wire protocol the executable speaks. Defaults to `fpi-jsonrpc-1`.
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// Optional write-surface opt-ins for this binary. Only `"broadcast"` is
    /// recognised; [`PluginManifest::validate`] rejects any other value.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// The FPI plugin manifest (`plugin.toml`).
///
/// Every plugin must ship a `plugin.toml` at its root that describes
/// its identity, capabilities, and network connections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Plugin identifier (e.g. "litecoin", "solana"). Must match the plugin's `WalletPlugin::id()`.
    pub id: String,
    /// Human-readable name (e.g. "Litecoin").
    pub name: String,
    /// Semantic version of this plugin.
    pub version: String,
    /// FPI spec version this manifest conforms to.
    #[serde(default = "default_fpi_version")]
    pub fpi_version: String,
    /// Minimum wallet version required to load this plugin.
    #[serde(default = "default_min_wallet")]
    pub min_wallet_version: String,

    // ── Authorship ─────────────────────────────────────────────
    pub author: Option<String>,
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub repository: Option<String>,

    // ── Tags ───────────────────────────────────────────────────
    #[serde(default)]
    pub tags: Vec<String>,

    // ── Capabilities ───────────────────────────────────────────
    #[serde(default)]
    pub capabilities: Vec<String>,

    // ── Sandboxing ─────────────────────────────────────────────
    #[serde(default)]
    pub sandbox: SandboxLevel,

    /// Binary executable specification (required when `sandbox = "binary"`).
    #[serde(default)]
    pub binary: Option<BinarySpec>,

    // ── Supported chains ───────────────────────────────────────
    #[serde(default)]
    pub chains: Vec<ChainEntry>,

    // ── Extra metadata (pass-through, not validated) ───────────
    #[serde(default)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

fn default_fpi_version() -> String {
    "0.1.0".into()
}
fn default_min_wallet() -> String {
    "0.1.0".into()
}
fn default_protocol() -> String {
    "fpi-jsonrpc-1".into()
}

impl PluginManifest {
    /// Load and validate a manifest from a TOML file at `path`.
    pub fn load_toml(path: impl AsRef<Path>) -> Result<Self, ManifestError> {
        let text = std::fs::read_to_string(path.as_ref())?;
        let manifest: PluginManifest =
            toml::from_str(&text).map_err(|e| ManifestError::Toml(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Load and validate a manifest from a TOML string.
    pub fn from_toml_str(text: &str) -> Result<Self, ManifestError> {
        let manifest: PluginManifest =
            toml::from_str(text).map_err(|e| ManifestError::Toml(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Load and validate a manifest from a YAML string.
    pub fn from_yaml_str(text: &str) -> Result<Self, ManifestError> {
        let manifest: PluginManifest =
            serde_yaml::from_str(text).map_err(|e| ManifestError::Yaml(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Serialize this manifest back to TOML.
    pub fn to_toml_string(&self) -> Result<String, ManifestError> {
        toml::to_string_pretty(self).map_err(|e| ManifestError::Toml(e.to_string()))
    }

    /// Validate required fields.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.id.is_empty() {
            return Err(ManifestError::Validation("id must not be empty".into()));
        }
        if self.name.is_empty() {
            return Err(ManifestError::Validation("name must not be empty".into()));
        }
        if self.version.is_empty() {
            return Err(ManifestError::Validation(
                "version must not be empty".into(),
            ));
        }
        // Validate semver-ish — at least X.Y
        if !self.version.contains('.') {
            return Err(ManifestError::Validation(format!(
                "version '{}' is not semver (expected X.Y.Z)",
                self.version
            )));
        }
        // Binary sandbox specification: pin the executable.
        if let Some(binary) = &self.binary {
            validate_binary_spec(binary)?;
        }
        if self.sandbox == SandboxLevel::Binary && self.binary.is_none() {
            return Err(ManifestError::Validation(
                "sandbox = binary requires a [binary] section".into(),
            ));
        }
        // Validate chain entries have required fields
        for chain in &self.chains {
            if chain.id.is_empty() {
                return Err(ManifestError::Validation("chain entry has empty id".into()));
            }
            if chain.rpc_urls.is_empty() {
                return Err(ManifestError::Validation(format!(
                    "chain '{}' has no rpc_urls",
                    chain.id
                )));
            }
        }
        Ok(())
    }
}

/// Validate a `[binary]` specification: path confinement and sha256 pin shape.
fn validate_binary_spec(binary: &BinarySpec) -> Result<(), ManifestError> {
    if binary.executable.trim().is_empty() {
        return Err(ManifestError::Validation(
            "binary.executable must not be empty".into(),
        ));
    }
    let path = Path::new(&binary.executable);
    if path.is_absolute() {
        return Err(ManifestError::Validation(format!(
            "binary.executable '{}' must be a relative path",
            binary.executable
        )));
    }
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                return Err(ManifestError::Validation(format!(
                    "binary.executable '{}' must not contain '..'",
                    binary.executable
                )));
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(ManifestError::Validation(format!(
                    "binary.executable '{}' must be a relative path",
                    binary.executable
                )));
            }
            _ => {}
        }
    }
    if binary.sha256.len() != 64 || !binary.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ManifestError::Validation(format!(
            "binary.sha256 must be 64 hex characters (got '{}')",
            binary.sha256
        )));
    }
    for capability in &binary.capabilities {
        if capability != "broadcast" {
            return Err(ManifestError::Validation(format!(
                "binary.capabilities entry '{capability}' is not supported (only 'broadcast' is allowed)"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_minimal_manifest() {
        let toml = r#"
id = "litecoin"
name = "Litecoin"
version = "0.1.0"
"#;
        let m = PluginManifest::from_toml_str(toml).expect("test invariant");
        assert_eq!(m.id, "litecoin");
        assert_eq!(m.fpi_version, "0.1.0");
        assert_eq!(m.capabilities.len(), 0);
    }

    #[test]
    fn test_full_manifest() {
        let toml = r#"
id = "bitcoin"
name = "Bitcoin"
version = "1.0.0"
fpi_version = "0.1.0"
min_wallet_version = "0.1.0"
author = "Gullbúr Enclave"
description = "Bitcoin P2WPKH"
capabilities = ["signing", "broadcast", "balance"]

[[chains]]
id = "bitcoin"
name = "Bitcoin"
symbol = "BTC"
decimals = 8
rpc_urls = ["https://blockstream.info/api"]
"#;
        let m = PluginManifest::from_toml_str(toml).expect("test invariant");
        assert_eq!(m.id, "bitcoin");
        assert_eq!(m.chains.len(), 1);
        assert_eq!(m.chains[0].rpc_urls[0], "https://blockstream.info/api");
    }

    #[test]
    fn test_requires_semver() {
        let toml = r#"
id = "bad"
name = "Bad"
version = "1"
"#;
        let err = PluginManifest::from_toml_str(toml).unwrap_err();
        assert!(err.to_string().contains("semver"), "bad version: {err}");
    }

    #[test]
    fn test_requires_id() {
        let toml = r#"
id = ""
name = "Empty"
version = "0.1.0"
"#;
        let err = PluginManifest::from_toml_str(toml).unwrap_err();
        assert!(err.to_string().contains("id"), "empty id: {err}");
    }

    #[test]
    fn test_chain_must_have_rpc() {
        let toml = r#"
id = "test"
name = "Test"
version = "0.1.0"

[[chains]]
id = "no-rpc"
name = "No RPC"
symbol = "X"
decimals = 8
rpc_urls = []
"#;
        let err = PluginManifest::from_toml_str(toml).unwrap_err();
        assert!(err.to_string().contains("no rpc_urls"), "no rpc: {err}");
    }

    #[test]
    fn test_yaml_load() {
        let yaml = r#"
id: dogecoin
name: Dogecoin
version: 0.1.0
"#;
        let m = PluginManifest::from_yaml_str(yaml).expect("test invariant");
        assert_eq!(m.id, "dogecoin");
    }

    #[test]
    fn test_toml_roundtrip() {
        let m = PluginManifest {
            id: "btc".into(),
            name: "Bitcoin".into(),
            version: "0.1.0".into(),
            fpi_version: "0.1.0".into(),
            min_wallet_version: "0.1.0".into(),
            author: Some("FOSS".into()),
            description: None,
            homepage: None,
            repository: None,
            tags: vec![],
            capabilities: vec!["signing".into()],
            sandbox: SandboxLevel::Native,
            binary: None,
            chains: vec![],
            extra: HashMap::new(),
        };
        let toml = m.to_toml_string().expect("test invariant");
        let parsed = PluginManifest::from_toml_str(&toml).expect("test invariant");
        assert_eq!(parsed.id, "btc");
        assert_eq!(parsed.capabilities, vec!["signing".to_string()]);
        assert_eq!(parsed.sandbox, SandboxLevel::Native);
        assert!(parsed.binary.is_none());
    }

    #[test]
    fn test_chain_is_testnet_defaults_false_and_roundtrips() {
        let toml = r#"
id = "bitcoin"
name = "Bitcoin"
version = "0.1.0"

[[chains]]
id = "bitcoin"
name = "Bitcoin"
symbol = "BTC"
decimals = 8
rpc_urls = ["https://blockstream.info/api"]
"#;
        let m = PluginManifest::from_toml_str(toml).expect("test invariant");
        assert!(!m.chains[0].is_testnet);

        let testnet_toml = r#"
id = "bitcoin-testnet"
name = "Bitcoin Testnet"
version = "0.1.0"

[[chains]]
id = "bitcoin-testnet"
name = "Bitcoin Testnet"
symbol = "tBTC"
decimals = 8
rpc_urls = ["https://blockstream.info/testnet/api"]
is_testnet = true
"#;
        let t = PluginManifest::from_toml_str(testnet_toml).expect("test invariant");
        assert!(t.chains[0].is_testnet);
    }

    #[test]
    fn test_binary_spec_toml_roundtrip() {
        let toml = format!(
            r#"
id = "mock"
name = "Mock Chain"
version = "0.2.0"
sandbox = "binary"

[binary]
executable = "bin/mock-plugin"
sha256 = "{}"
"#,
            "a".repeat(64)
        );
        let m = PluginManifest::from_toml_str(&toml).expect("test invariant");
        assert_eq!(m.sandbox, SandboxLevel::Binary);
        let binary = m.binary.as_ref().expect("binary spec present");
        assert_eq!(binary.executable, "bin/mock-plugin");
        assert_eq!(binary.sha256, "a".repeat(64));
        assert_eq!(binary.protocol, "fpi-jsonrpc-1");

        let encoded = m.to_toml_string().expect("test invariant");
        let parsed = PluginManifest::from_toml_str(&encoded).expect("test invariant");
        let parsed_binary = parsed
            .binary
            .as_ref()
            .expect("binary spec survives roundtrip");
        assert_eq!(parsed_binary.executable, "bin/mock-plugin");
        assert_eq!(parsed_binary.sha256, "a".repeat(64));
        assert_eq!(parsed_binary.protocol, "fpi-jsonrpc-1");
    }

    #[test]
    fn test_binary_spec_preserves_explicit_protocol() {
        let toml = format!(
            r#"
id = "mock"
name = "Mock Chain"
version = "0.2.0"
sandbox = "binary"

[binary]
executable = "mock"
sha256 = "{}"
protocol = "custom-proto"
"#,
            "b".repeat(64)
        );
        let m = PluginManifest::from_toml_str(&toml).expect("test invariant");
        let binary = m.binary.as_ref().expect("binary spec present");
        assert_eq!(binary.protocol, "custom-proto");
    }

    fn binary_toml(sandbox_line: &str, executable: &str, sha256: &str) -> String {
        format!(
            r#"
id = "mock"
name = "Mock Chain"
version = "0.2.0"
{sandbox_line}

[binary]
executable = "{executable}"
sha256 = "{sha256}"
"#
        )
    }

    #[test]
    fn test_binary_spec_validation_errors() {
        let good_sha = "c".repeat(64);

        let empty_exe = binary_toml("sandbox = \"binary\"", "", &good_sha);
        let err = PluginManifest::from_toml_str(&empty_exe).unwrap_err();
        assert!(
            err.to_string().contains("executable"),
            "empty executable: {err}"
        );

        let absolute = binary_toml("sandbox = \"binary\"", "/usr/bin/mock", &good_sha);
        let err = PluginManifest::from_toml_str(&absolute).unwrap_err();
        assert!(
            err.to_string().contains("relative path"),
            "absolute executable: {err}"
        );

        let parent = binary_toml("sandbox = \"binary\"", "../mock", &good_sha);
        let err = PluginManifest::from_toml_str(&parent).unwrap_err();
        assert!(
            err.to_string().contains(".."),
            "parent-dir executable: {err}"
        );

        let nested_parent = binary_toml("sandbox = \"binary\"", "bin/../mock", &good_sha);
        let err = PluginManifest::from_toml_str(&nested_parent).unwrap_err();
        assert!(
            err.to_string().contains(".."),
            "nested parent-dir executable: {err}"
        );

        let short_sha = binary_toml("sandbox = \"binary\"", "mock", "abc123");
        let err = PluginManifest::from_toml_str(&short_sha).unwrap_err();
        assert!(err.to_string().contains("64 hex"), "short sha256: {err}");

        let non_hex_sha = binary_toml("sandbox = \"binary\"", "mock", &"z".repeat(64));
        let err = PluginManifest::from_toml_str(&non_hex_sha).unwrap_err();
        assert!(err.to_string().contains("64 hex"), "non-hex sha256: {err}");
    }

    #[test]
    fn test_binary_sandbox_requires_binary_section() {
        let toml = r#"
id = "mock"
name = "Mock Chain"
version = "0.2.0"
sandbox = "binary"
"#;
        let err = PluginManifest::from_toml_str(toml).unwrap_err();
        assert!(
            err.to_string().contains("[binary]"),
            "binary sandbox without binary spec: {err}"
        );
    }

    #[test]
    fn test_binary_spec_uppercase_hex_is_accepted() {
        let toml = binary_toml("sandbox = \"binary\"", "mock", &"A".repeat(64));
        let m = PluginManifest::from_toml_str(&toml).expect("test invariant");
        assert!(m.binary.is_some());
    }

    #[test]
    fn test_binary_spec_capabilities_default_empty_and_allow_broadcast() {
        let toml = binary_toml("sandbox = \"binary\"", "mock", &"A".repeat(64));
        let m = PluginManifest::from_toml_str(&toml).expect("test invariant");
        let binary = m.binary.as_ref().expect("binary spec present");
        assert!(binary.capabilities.is_empty());

        let opt_in = format!(
            r#"
id = "mock"
name = "Mock Chain"
version = "0.2.0"
sandbox = "binary"

[binary]
executable = "mock"
sha256 = "{}"
capabilities = ["broadcast"]
"#,
            "b".repeat(64)
        );
        let m = PluginManifest::from_toml_str(&opt_in).expect("broadcast is accepted");
        let binary = m.binary.as_ref().expect("binary spec present");
        assert_eq!(binary.capabilities, vec!["broadcast".to_string()]);

        let encoded = m.to_toml_string().expect("test invariant");
        let parsed = PluginManifest::from_toml_str(&encoded).expect("roundtrip");
        let parsed_binary = parsed.binary.as_ref().expect("binary spec present");
        assert_eq!(parsed_binary.capabilities, vec!["broadcast".to_string()]);
    }

    #[test]
    fn test_binary_spec_capabilities_reject_unknown_and_allow_duplicates() {
        let unknown = format!(
            r#"
id = "mock"
name = "Mock Chain"
version = "0.2.0"
sandbox = "binary"

[binary]
executable = "mock"
sha256 = "{}"
capabilities = ["broadcast", "signing"]
"#,
            "c".repeat(64)
        );
        let err = PluginManifest::from_toml_str(&unknown).unwrap_err();
        assert!(
            err.to_string().contains("signing"),
            "error must name the unknown capability: {err}"
        );

        let duplicates = format!(
            r#"
id = "mock"
name = "Mock Chain"
version = "0.2.0"
sandbox = "binary"

[binary]
executable = "mock"
sha256 = "{}"
capabilities = ["broadcast", "broadcast"]
"#,
            "d".repeat(64)
        );
        let m = PluginManifest::from_toml_str(&duplicates).expect("duplicates are allowed");
        let binary = m.binary.as_ref().expect("binary spec present");
        assert_eq!(
            binary.capabilities,
            vec!["broadcast".to_string(), "broadcast".to_string()]
        );
    }
}
