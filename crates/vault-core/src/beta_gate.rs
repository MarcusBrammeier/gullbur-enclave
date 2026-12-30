//! Beta gate: mainnet operations are refused until the user explicitly
//! acknowledges the beta warning.
//!
//! The acknowledgement is persisted at `<data_dir>/beta-gate.json` (normally
//! `<home>/.gullbur/beta-gate.json`) as `{"mainnet_acknowledged": false}` with
//! an atomic, owner-only (0600) write. Loading tolerates a missing, unreadable
//! or malformed file by treating it as not acknowledged — the safe default.
//!
//! Test-only seam: `GULLBUR_BETA_GATE_BYPASS=1` (or `true`) counts as
//! acknowledged for gate enforcement in debug/test builds only. Release builds
//! ignore it; production code never sets it.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::host::PluginHost;
use wallet_plugin::NetworkSpec;

/// File name of the persisted beta-gate state inside the data directory.
pub const BETA_GATE_FILE: &str = "beta-gate.json";

/// Environment variable that bypasses the gate (test-only seam).
pub const BETA_GATE_BYPASS_ENV: &str = "GULLBUR_BETA_GATE_BYPASS";

/// The shared beta notice shown by the UI and returned with every gate error.
pub const BETA_NOTICE: &str = "Gullbúr Enclave is beta software under active development. Do not use it for your personal funds or for live transactions — it is provided for testing purposes only until it is further proven. Test networks and the local regtest devnet are always available.";

/// Appended to the notice when a mainnet call is refused by the gate.
pub const MAINNET_LOCK_SUFFIX: &str = " To use mainnet, confirm the beta warning (vault.set_beta_gate {\"acknowledged\": true} from the warning page).";

/// The beta notice constant.
pub fn beta_notice() -> &'static str {
    BETA_NOTICE
}

/// Full error message returned when a mainnet call is blocked by the gate.
pub fn mainnet_locked_message() -> String {
    format!("{BETA_NOTICE}{MAINNET_LOCK_SUFFIX}")
}

/// Persisted beta-gate state. Defaults to `false` (mainnet locked).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BetaGateState {
    /// Whether the user has acknowledged the beta warning for mainnet use.
    #[serde(default)]
    pub mainnet_acknowledged: bool,
}

/// Path of the beta-gate state file inside a data directory.
pub fn beta_gate_path(dir: &Path) -> PathBuf {
    dir.join(BETA_GATE_FILE)
}

/// Load the beta-gate state from `dir`.
///
/// Missing, unreadable, or invalid JSON is treated as `mainnet_acknowledged:
/// false` — the safe default. This never errors.
pub fn load_beta_gate_from(dir: &Path) -> BetaGateState {
    let path = beta_gate_path(dir);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<BetaGateState>(&bytes).unwrap_or_default(),
        Err(_) => BetaGateState::default(),
    }
}

/// Persist the beta-gate state to `dir` atomically.
///
/// Creates the directory, writes a temp file with mode 0600, fsyncs it,
/// renames it over the target, then fsyncs the directory. A crash leaves
/// either the old complete file or the new one, never a partial write.
pub fn save_beta_gate_to(dir: &Path, acknowledged: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let target = beta_gate_path(dir);
    let tmp = dir.join(format!("{BETA_GATE_FILE}.tmp"));

    let body = serde_json::to_vec(&BetaGateState {
        mainnet_acknowledged: acknowledged,
    })
    .map_err(std::io::Error::other)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Tighten an existing stale temp file too; mode() only applies on create.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(&body)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e
    })?;

    // fsync the directory so the rename itself is durable.
    if let Ok(dir_handle) = std::fs::File::open(dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

/// Pure parser for the test-only bypass env value (`1` or `true`).
pub fn bypass_value_is_enabled(value: &str) -> bool {
    let value = value.trim();
    value == "1" || value.eq_ignore_ascii_case("true")
}

/// Whether the test-only bypass env var is set.
///
/// The seam is honored only in debug or test builds; a release build ignores
/// `GULLBUR_BETA_GATE_BYPASS` even if the environment variable is present.
pub fn env_bypass_enabled() -> bool {
    if !(cfg!(debug_assertions) || cfg!(test)) {
        return false;
    }
    std::env::var(BETA_GATE_BYPASS_ENV)
        .map(|value| bypass_value_is_enabled(&value))
        .unwrap_or(false)
}

/// Shared handle to the persisted beta-gate state directory.
#[derive(Debug, Clone)]
pub struct BetaGate {
    dir: PathBuf,
}

impl BetaGate {
    /// Point the gate at an explicit data directory (the directory that holds
    /// `beta-gate.json`).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `<home>/.gullbur`.
    pub fn from_home(home: &Path) -> Self {
        Self::new(home.join(".gullbur"))
    }

    /// Default data directory: `<home>/.gullbur` (falls back to `.gullbur`).
    pub fn default_home() -> Self {
        let dir = gullbur_homedir::home_dir()
            .map(|home| home.join(".gullbur"))
            .unwrap_or_else(|| PathBuf::from(".gullbur"));
        Self::new(dir)
    }

    /// The directory holding `beta-gate.json`.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Current persisted state (missing/invalid -> not acknowledged).
    pub fn state(&self) -> BetaGateState {
        load_beta_gate_from(&self.dir)
    }

    /// Whether mainnet counts as acknowledged: persisted state or the
    /// test-only env bypass.
    pub fn acknowledged(&self) -> bool {
        self.state().mainnet_acknowledged || env_bypass_enabled()
    }

    /// Persist the acknowledgement flag.
    pub fn set_acknowledged(&self, acknowledged: bool) -> std::io::Result<()> {
        save_beta_gate_to(&self.dir, acknowledged)
    }
}

impl Default for BetaGate {
    fn default() -> Self {
        Self::default_home()
    }
}

/// Map a plugin network id to its EVM chain id (used to canonicalise CAIP-2 /
/// CAIP-10 `eip155:<chain>` network ids against plugin network ids).
fn chain_id_for_network_spec_id(id: &str) -> Option<u64> {
    match id.to_ascii_lowercase().as_str() {
        "ethereum" => Some(1),
        "optimism" => Some(10),
        "bnb" => Some(56),
        "polygon" => Some(137),
        "base" => Some(8453),
        "base-sepolia" => Some(84532),
        "arbitrum" => Some(42161),
        "sepolia" => Some(11155111),
        _ => None,
    }
}

/// Parse the chain id from a CAIP-2 (`eip155:8453`), CAIP-10
/// (`eip155:8453:0x…`) or legacy network id.
fn chain_id_from_network_ref(network: &str) -> Option<u64> {
    let trimmed = network.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("eip155:") {
        // CAIP-10 appends `:<account-address>`; CAIP-2 has only the chain.
        let chain_part = rest.split(':').next().unwrap_or(rest);
        return chain_part.parse::<u64>().ok();
    }
    chain_id_for_network_spec_id(&lower)
}

/// Resolve a network id to its [`NetworkSpec`] across every registered plugin.
///
/// Matching accepts the exact plugin network id, legacy CAIP-2 ids
/// (`eip155:8453` → `base`, `eip155:84532` → `base-sepolia`, `eip155:1` →
/// `ethereum`, …) and CAIP-10 ids (`eip155:8453:0x…`), so a beta-gate lookup
/// cannot be bypassed by spelling a mainnet network in CAIP form.
pub fn find_network_spec(host: &PluginHost, network_id: &str) -> Option<NetworkSpec> {
    let requested = network_id.trim().to_ascii_lowercase();
    let requested_chain = chain_id_from_network_ref(&requested);
    for id in host.plugin_ids() {
        let Some(plugin) = host.get(&id) else {
            continue;
        };
        if let Some(spec) = plugin.supported_networks().iter().find(|spec| {
            spec.id.eq_ignore_ascii_case(&requested)
                || (requested_chain.is_some()
                    && chain_id_for_network_spec_id(&spec.id) == requested_chain)
        }) {
            return Some(spec.clone());
        }
    }
    None
}

/// True when `params["network"]` is a string that resolves to a mainnet
/// (`is_testnet == false`) network and the beta gate is not acknowledged.
///
/// Fail closed: if the plugin host lock is currently contended the lookup
/// cannot distinguish testnet from mainnet, so the call is treated as
/// mainnet-locked. Unknown network ids pass through so the handler keeps
/// answering its own invalid-params / unsupported-network error.
pub fn mainnet_locked(
    plugin_host: &Arc<RwLock<PluginHost>>,
    beta_gate: &BetaGate,
    params: &serde_json::Value,
) -> bool {
    let Some(network) = params.get("network").and_then(|value| value.as_str()) else {
        return false;
    };
    let network = network.trim();
    if beta_gate.acknowledged() {
        return false;
    }
    let host = match plugin_host.try_read() {
        Ok(host) => host,
        Err(_) => {
            tracing::debug!(
                "beta gate: plugin host busy while resolving '{network}'; failing closed"
            );
            return true;
        }
    };
    matches!(find_network_spec(&host, network), Some(spec) if !spec.is_testnet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "gullbur-beta-gate-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn missing_file_defaults_to_not_acknowledged() {
        let dir = temp_dir("missing");
        let state = load_beta_gate_from(&dir);
        assert!(!state.mainnet_acknowledged);
        assert!(!BetaGate::new(&dir).acknowledged());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_json_and_wrong_shape_default_to_false() {
        let dir = temp_dir("invalid");
        let path = beta_gate_path(&dir);
        for body in [
            "not json at all",
            "null",
            "[]",
            r#"{"mainnet_acknowledged":"yes"}"#,
            "{",
        ] {
            std::fs::write(&path, body).expect("write invalid state");
            assert!(
                !load_beta_gate_from(&dir).mainnet_acknowledged,
                "invalid state must default to false: {body}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_and_load_roundtrip_with_owner_only_permissions() {
        let dir = temp_dir("roundtrip");
        save_beta_gate_to(&dir, true).expect("save true");
        assert_eq!(
            load_beta_gate_from(&dir),
            BetaGateState {
                mainnet_acknowledged: true
            }
        );
        let path = beta_gate_path(&dir);
        assert!(!dir.join(format!("{BETA_GATE_FILE}.tmp")).exists());
        let bytes = std::fs::read(&path).expect("read state");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(parsed, serde_json::json!({ "mainnet_acknowledged": true }));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "beta-gate.json must be owner-only");
        }
        save_beta_gate_to(&dir, false).expect("save false");
        assert!(!load_beta_gate_from(&dir).mainnet_acknowledged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_creates_missing_directory() {
        let dir = temp_dir("nested");
        let nested = dir.join("a").join("b");
        save_beta_gate_to(&nested, true).expect("save nested");
        assert!(load_beta_gate_from(&nested).mainnet_acknowledged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bypass_value_accepts_only_one_or_true() {
        assert!(bypass_value_is_enabled("1"));
        assert!(bypass_value_is_enabled("true"));
        assert!(bypass_value_is_enabled("TRUE"));
        assert!(bypass_value_is_enabled(" true "));
        assert!(!bypass_value_is_enabled("0"));
        assert!(!bypass_value_is_enabled("false"));
        assert!(!bypass_value_is_enabled("yes"));
        assert!(!bypass_value_is_enabled(""));
    }

    #[test]
    fn mainnet_locked_requires_a_string_network_param() {
        let host = Arc::new(RwLock::new(PluginHost::new()));
        let dir = temp_dir("params");
        let gate = BetaGate::new(&dir);
        assert!(!mainnet_locked(&host, &gate, &serde_json::json!({})));
        assert!(!mainnet_locked(
            &host,
            &gate,
            &serde_json::json!({ "network": 123 })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mainnet_locked_passes_unknown_network_ids_through() {
        let host = Arc::new(RwLock::new(PluginHost::new()));
        let dir = temp_dir("unknown");
        let gate = BetaGate::new(&dir);
        assert!(!mainnet_locked(
            &host,
            &gate,
            &serde_json::json!({ "network": "not-a-network" })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "plugins")]
    #[tokio::test]
    async fn find_network_spec_canonicalizes_caip2_and_caip10_network_ids() {
        let mut host = PluginHost::new_ephemeral();
        host.initialize_default_plugins();

        let base = find_network_spec(&host, "eip155:8453").expect("eip155:8453 maps to base");
        assert_eq!(base.id, "base");
        assert!(!base.is_testnet);

        let base_sepolia =
            find_network_spec(&host, "eip155:84532").expect("eip155:84532 maps to base-sepolia");
        assert_eq!(base_sepolia.id, "base-sepolia");
        assert!(base_sepolia.is_testnet);

        let ethereum = find_network_spec(&host, "eip155:1").expect("eip155:1 maps to ethereum");
        assert_eq!(ethereum.id, "ethereum");
        assert!(!ethereum.is_testnet);

        let caip10 = find_network_spec(
            &host,
            "eip155:8453:0x0000000000000000000000000000000000000000",
        )
        .expect("CAIP-10 maps to base");
        assert_eq!(caip10.id, "base");

        assert!(find_network_spec(&host, "eip155:999999999").is_none());

        let dir = temp_dir("caip");
        let gate = BetaGate::new(&dir);
        let locked_host = Arc::new(RwLock::new(host));
        assert!(
            mainnet_locked(
                &locked_host,
                &gate,
                &serde_json::json!({ "network": "eip155:8453" })
            ),
            "CAIP-2 mainnet id must be beta-gate locked"
        );
        assert!(
            !mainnet_locked(
                &locked_host,
                &gate,
                &serde_json::json!({ "network": "eip155:84532" })
            ),
            "CAIP-2 testnet id must pass"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mainnet_locked_fails_closed_when_plugin_host_is_contended() {
        let host = Arc::new(RwLock::new(PluginHost::new_ephemeral()));
        let dir = temp_dir("contended");
        let gate = BetaGate::new(&dir);
        let _guard = host.write().await;
        assert!(
            mainnet_locked(
                &host,
                &gate,
                &serde_json::json!({ "network": "eip155:8453" })
            ),
            "a contended host lock must fail closed (treat as mainnet-locked)"
        );
        assert!(
            mainnet_locked(&host, &gate, &serde_json::json!({ "network": "bitcoin" })),
            "fail-closed applies to any network lookup while contended"
        );
        drop(_guard);
        assert!(!mainnet_locked(
            &host,
            &gate,
            &serde_json::json!({ "network": "eip155:84532" })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
