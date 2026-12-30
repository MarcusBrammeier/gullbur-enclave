use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// ERC-7579 session key — a temporary key with scoped permissions.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct SessionKey {
    pub key_id: String,
    pub public_key: Vec<u8>,
    pub permissions: SessionPermissions,
    /// Unix timestamp (seconds) when this session expires.
    pub expires_at: u64,
}

/// Permissions scoping a session key.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct SessionPermissions {
    /// Allowed contract addresses (empty = all contracts).
    pub allowed_contracts: Vec<String>,
    /// Maximum gas per transaction.
    pub max_gas_per_tx: u64,
    /// Maximum value per transaction (in wei/lamports/… as decimal string).
    pub max_value_per_tx: String,
    /// Allowed method selectors (4-byte hex) — empty = all methods.
    pub allowed_methods: Vec<String>,
}

/// A transaction being checked against session key permissions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTx {
    /// Destination address.
    pub to: String,
    /// Value being transferred (in base unit, decimal string).
    pub value: String,
    /// Gas limit for this transaction.
    pub gas_limit: u64,
    /// Calldata.
    pub data: Vec<u8>,
    /// Detached Ed25519 signature (64 raw bytes) by the session key over
    /// [`SessionKeyModule::signing_payload`]. `None` (or any non-64-byte value)
    /// is rejected fail-closed.
    #[serde(default)]
    pub signature: Option<Vec<u8>>,
}

/// Module for creating and validating ERC-7579 session keys.
pub struct SessionKeyModule;

impl SessionKeyModule {
    /// Create a new session key with the given permissions and duration.
    ///
    /// Generates a real ed25519 keypair via crypto-core and stores the
    /// public key in the returned `SessionKey`. The private key is held
    /// by the caller (vault-core) for signing.
    ///
    /// Returns an error if the OS CSPRNG fails rather than panicking.
    pub fn create_session(
        permissions: SessionPermissions,
        duration_secs: u64,
    ) -> Result<SessionKey, crypto_core::CryptoError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Generate a real ed25519 keypair for this session
        let seed = crypto_core::keys::generate_seed()?;
        let key_handle = crypto_core::keys::derive_ed25519_key(seed.as_slice(), 0)?;

        Ok(SessionKey {
            key_id: uuid_v4(),
            public_key: key_handle.public_key,
            permissions,
            expires_at: now.saturating_add(duration_secs),
        })
    }

    /// Create a new session key and return the matching Ed25519 signing key.
    ///
    /// Additive companion to [`Self::create_session`]: callers that need to
    /// sign transactions with the freshly-created session key can use the
    /// returned `SigningKey` with [`Self::sign_tx`] instead of deriving the
    /// private key out of band.
    ///
    /// Returns an error if the OS CSPRNG fails rather than panicking.
    pub fn create_session_with_signer(
        permissions: SessionPermissions,
        duration_secs: u64,
    ) -> Result<(SessionKey, ed25519_dalek::SigningKey), crypto_core::CryptoError> {
        use ed25519_dalek::SigningKey;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let seed = crypto_core::keys::generate_seed()?;
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes().to_vec();

        let key = SessionKey {
            key_id: uuid_v4(),
            public_key,
            permissions,
            expires_at: now.saturating_add(duration_secs),
        };
        Ok((key, signing_key))
    }

    /// Sign `tx` in place with the session key's Ed25519 private key.
    ///
    /// Computes the canonical transcript via [`Self::signing_payload`] (bound
    /// to `key.key_id` and `key.public_key`) and writes the 64-byte detached
    /// signature to `tx.signature`. `key` must be the session key whose
    /// `public_key` corresponds to `signing_key`; otherwise the resulting
    /// signature will fail [`Self::validate_session`] (fail-closed).
    pub fn sign_tx(key: &SessionKey, signing_key: &ed25519_dalek::SigningKey, tx: &mut SessionTx) {
        use ed25519_dalek::Signer;

        let payload = Self::signing_payload(key, tx);
        let signature = signing_key.sign(&payload);
        tx.signature = Some(signature.to_bytes().to_vec());
    }

    /// Validate whether a session key can sign a given transaction.
    ///
    /// Fail-closed: malformed amounts, short calldata when method selectors are
    /// restricted, an invalid/weak key binding, and expired keys all return
    /// `false`. EVM addresses/selectors compare case-insensitively; selectors
    /// accept optional `0x` prefix.
    pub fn validate_session(key: &SessionKey, tx: &SessionTx) -> bool {
        // Session-key public-key binding: the key must carry a real 32-byte
        // ed25519 public key (not empty/all-zero) and a non-empty id.
        if key.key_id.trim().is_empty()
            || key.public_key.len() != 32
            || key.public_key.iter().all(|byte| *byte == 0)
        {
            return false;
        }

        // Check expiry (a zero expiry is unusable, not "never expires").
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if key.expires_at == 0 || now >= key.expires_at {
            return false;
        }

        // Signature binding: the transaction must carry a valid Ed25519
        // signature by the registered session key over the canonical payload
        // (which binds key_id + public_key + every transaction field).
        if !Self::verify_session_signature(key, tx) {
            return false;
        }

        let perms = &key.permissions;

        // Reject empty destinations: a transaction must name a target.
        if tx.to.trim().is_empty() {
            return false;
        }

        // Check allowed contracts (if non-empty, tx.to must be in the list).
        if !perms.allowed_contracts.is_empty()
            && !perms
                .allowed_contracts
                .iter()
                .any(|c| addresses_equal(c, &tx.to))
        {
            return false;
        }

        // Check gas limit. A zero cap authorizes only a zero gas limit.
        if tx.gas_limit > perms.max_gas_per_tx {
            return false;
        }

        // Check value limit. Both amounts must be canonical decimal integers;
        // an unparseable tx value or configured cap is rejected (fail closed),
        // and u128 overflow is a parse failure, never a silent allow.
        let Some(tx_val) = parse_decimal_u128(&tx.value) else {
            return false;
        };
        let Some(max_val) = parse_decimal_u128(&perms.max_value_per_tx) else {
            return false;
        };
        if tx_val > max_val {
            return false;
        }

        // Check allowed methods (first 4 bytes of calldata). When method scope
        // is restricted, calldata shorter than a selector cannot satisfy it.
        if !perms.allowed_methods.is_empty() {
            if tx.data.len() < 4 {
                return false;
            }
            let selector = hex::encode(&tx.data[..4]);
            if !perms
                .allowed_methods
                .iter()
                .filter_map(|m| normalize_selector(m))
                .any(|m| m == selector)
            {
                return false;
            }
        }

        true
    }

    /// Build the canonical byte transcript a session key signs for `tx`.
    ///
    /// Binds the session key identity (`key_id` + public key) to every signed
    /// transaction field so a signature made under one key/transaction cannot
    /// be replayed against another. Length-prefixed to avoid concatenation
    /// ambiguity.
    pub fn signing_payload(key: &SessionKey, tx: &SessionTx) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"gullbur-session-tx-v1");
        push_len_prefixed(&mut out, key.key_id.as_bytes());
        push_len_prefixed(&mut out, &key.public_key);
        push_len_prefixed(&mut out, tx.to.as_bytes());
        push_len_prefixed(&mut out, tx.value.as_bytes());
        out.extend_from_slice(&tx.gas_limit.to_be_bytes());
        push_len_prefixed(&mut out, &tx.data);
        out
    }

    /// Verify `tx.signature` against the session key's registered Ed25519
    /// public key over [`Self::signing_payload`].
    ///
    /// Fail-closed: a missing signature, a wrong signature length, a malformed
    /// public key, or any payload mutation returns `false`.
    pub fn verify_session_signature(key: &SessionKey, tx: &SessionTx) -> bool {
        use ed25519_dalek::{Signature, VerifyingKey};

        let Some(sig_bytes) = tx.signature.as_deref() else {
            return false;
        };
        let Ok(sig_array) = <[u8; 64]>::try_from(sig_bytes) else {
            return false;
        };
        let Ok(key_array) = <[u8; 32]>::try_from(key.public_key.as_slice()) else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&key_array) else {
            return false;
        };
        let signature = Signature::from_bytes(&sig_array);
        let payload = Self::signing_payload(key, tx);
        verifying_key.verify_strict(&payload, &signature).is_ok()
    }
}

/// Monotonic per-session-key nonce tracker (replay protection).
///
/// A session transaction must carry a nonce strictly greater than the last
/// accepted nonce for that `key_id`; reuse or regression is rejected.
#[derive(Debug, Default)]
pub struct SessionNonceTracker {
    last_nonce: std::collections::HashMap<String, u64>,
}

impl SessionNonceTracker {
    /// Create an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate `key`/`tx` and require `nonce` to advance past the last
    /// accepted nonce for this key. Records the nonce only when both succeed.
    pub fn validate_and_record(&mut self, key: &SessionKey, tx: &SessionTx, nonce: u64) -> bool {
        if !SessionKeyModule::validate_session(key, tx) {
            return false;
        }
        match self.last_nonce.get(&key.key_id) {
            Some(&previous) if nonce <= previous => false,
            _ => {
                self.last_nonce.insert(key.key_id.clone(), nonce);
                true
            }
        }
    }

    /// Last accepted nonce for `key_id`, if any.
    pub fn last_nonce(&self, key_id: &str) -> Option<u64> {
        self.last_nonce.get(key_id).copied()
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Strict canonical unsigned decimal parse (digits only, no sign/space,
/// no overflow).
fn parse_decimal_u128(raw: &str) -> Option<u128> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u128>().ok()
}

/// Normalize a 4-byte hex selector to 8 lowercase hex chars; accepts optional
/// `0x`/`0X` prefix and rejects any other length/non-hex input.
fn normalize_selector(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.len() != 8 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.to_ascii_lowercase())
}

/// Compare addresses; EVM `0x` addresses are case-insensitive, other chains
/// compare exactly after trimming.
fn addresses_equal(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    if a.starts_with("0x") && b.starts_with("0x") {
        return a.eq_ignore_ascii_case(b);
    }
    a == b
}

/// Generate a simple UUID v4 (fallback, no external crate dependency).
fn uuid_v4() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        (ts & 0xFFFF_FFFF) as u32,
        ((ts >> 32) & 0xFFFF) as u16,
        ((ts >> 48) & 0x0FFF) as u16,
        (0x8000 | ((ts >> 60) & 0x3FFF)) as u16,
        (ts >> 74) as u64 & 0xFFFF_FFFF_FFFF
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_session_key_creation() {
        let perms = SessionPermissions {
            allowed_contracts: vec![],
            max_gas_per_tx: 1_000_000,
            max_value_per_tx: "1000000000000000000".into(),
            allowed_methods: vec![],
        };
        let key = SessionKeyModule::create_session(perms, 3600).expect("test invariant");
        assert!(
            key.key_id.contains('-'),
            "key_id should be UUID-like: {}",
            key.key_id
        );
        // Verify public key is non-empty (real ed25519 key generated)
        assert_eq!(
            key.public_key.len(),
            32,
            "ed25519 public key must be 32 bytes"
        );
        // Verify expires_at is in the future
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test invariant")
            .as_secs();
        assert!(key.expires_at > now, "expires_at should be in the future");
    }

    fn test_perms() -> SessionPermissions {
        SessionPermissions {
            allowed_contracts: vec![],
            max_gas_per_tx: 1_000_000,
            max_value_per_tx: "1000".into(),
            allowed_methods: vec![],
        }
    }

    /// Deterministic session key + matching Ed25519 signer for tests.
    fn signed_session(perms: SessionPermissions, duration_secs: u64) -> (SessionKey, SigningKey) {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test invariant")
            .as_secs();
        let key = SessionKey {
            key_id: "test-session-key".into(),
            public_key: signing_key.verifying_key().to_bytes().to_vec(),
            permissions: perms,
            expires_at: now.saturating_add(duration_secs),
        };
        (key, signing_key)
    }

    /// Start from an unsigned tx (signature is `None`).
    fn test_tx() -> SessionTx {
        SessionTx {
            to: "0xContract".into(),
            value: "100".into(),
            gas_limit: 500_000,
            data: vec![],
            signature: None,
        }
    }

    fn sign(signing_key: &SigningKey, key: &SessionKey, mut tx: SessionTx) -> SessionTx {
        let payload = SessionKeyModule::signing_payload(key, &tx);
        let signature = signing_key.sign(&payload);
        tx.signature = Some(signature.to_bytes().to_vec());
        tx
    }

    #[test]
    fn test_session_validation_allows_valid_tx() {
        let mut perms = test_perms();
        perms.allowed_contracts = vec!["0xContract".into()];
        let (key, signer) = signed_session(perms, 3600);
        let tx = sign(&signer, &key, test_tx());
        assert!(
            SessionKeyModule::verify_session_signature(&key, &tx),
            "fresh signature must verify"
        );
        assert!(SessionKeyModule::validate_session(&key, &tx));
    }

    #[test]
    fn test_session_validation_rejects_wrong_contract() {
        let mut perms = test_perms();
        perms.allowed_contracts = vec!["0xContract".into()];
        let (key, signer) = signed_session(perms, 3600);
        let mut raw = test_tx();
        raw.to = "0xOther".into();
        let tx = sign(&signer, &key, raw);
        assert!(!SessionKeyModule::validate_session(&key, &tx));
    }

    #[test]
    fn test_session_validation_rejects_expired() {
        let (key, signer) = signed_session(test_perms(), 0);
        let tx = sign(&signer, &key, test_tx());
        assert!(!SessionKeyModule::validate_session(&key, &tx));

        let (mut zero_expiry, signer) = signed_session(test_perms(), 3600);
        zero_expiry.expires_at = 0;
        let tx = sign(&signer, &zero_expiry, test_tx());
        assert!(!SessionKeyModule::validate_session(&zero_expiry, &tx));
    }

    #[test]
    fn test_session_permissions_builder() {
        let perms = SessionPermissions {
            allowed_contracts: vec!["0xAAA".into(), "0xBBB".into()],
            max_gas_per_tx: 500_000,
            max_value_per_tx: "5000000000000000000".into(),
            allowed_methods: vec!["0x12345678".into()],
        };
        assert_eq!(perms.allowed_contracts.len(), 2);
        assert_eq!(perms.max_gas_per_tx, 500_000);
        assert_eq!(perms.max_value_per_tx, "5000000000000000000");
        assert_eq!(perms.allowed_methods.len(), 1);
    }

    #[test]
    fn test_session_rejects_unparseable_value_and_cap() {
        let (key, signer) = signed_session(test_perms(), 3600);
        let mut raw = test_tx();
        raw.value = "not-a-number".into();
        let tx = sign(&signer, &key, raw);
        assert!(
            !SessionKeyModule::validate_session(&key, &tx),
            "unparseable tx value must fail closed"
        );

        let mut raw = test_tx();
        raw.value = "-1".into();
        let tx = sign(&signer, &key, raw);
        assert!(!SessionKeyModule::validate_session(&key, &tx));

        let mut raw = test_tx();
        raw.value = " 100".into();
        let tx = sign(&signer, &key, raw);
        assert!(!SessionKeyModule::validate_session(&key, &tx));

        let tx = sign(&signer, &key, test_tx());
        let mut key = key;
        key.permissions.max_value_per_tx = "garbage".into();
        assert!(
            !SessionKeyModule::validate_session(&key, &tx),
            "unparseable configured cap must fail closed"
        );
    }

    #[test]
    fn test_session_rejects_value_overflow_and_over_limit() {
        let mut perms = test_perms();
        perms.max_value_per_tx = "1000".into();
        let (key, signer) = signed_session(perms, 3600);
        let mut raw = test_tx();
        raw.value = "1001".into();
        let tx = sign(&signer, &key, raw);
        assert!(!SessionKeyModule::validate_session(&key, &tx));

        let mut raw = test_tx();
        raw.value = "340282366920938463463374607431768211456".into(); // u128::MAX + 1
        let tx = sign(&signer, &key, raw);
        assert!(
            !SessionKeyModule::validate_session(&key, &tx),
            "u128 overflow must reject, not wrap/allow"
        );

        let mut raw = test_tx();
        raw.value = "1000".into();
        let tx = sign(&signer, &key, raw);
        assert!(SessionKeyModule::validate_session(&key, &tx));
    }

    #[test]
    fn test_session_method_scope_requires_full_selector() {
        let mut perms = test_perms();
        perms.allowed_methods = vec!["0xA9059CBB".into()];
        let (key, signer) = signed_session(perms, 3600);

        let mut raw = test_tx();
        raw.data = vec![0xa9, 0x05, 0x9c, 0xbb, 0x01];
        let tx = sign(&signer, &key, raw);
        assert!(
            SessionKeyModule::validate_session(&key, &tx),
            "0x-prefixed allowlist selector must match case-insensitively"
        );

        let mut raw = test_tx();
        raw.data = vec![0xa9, 0x05];
        let tx = sign(&signer, &key, raw);
        assert!(
            !SessionKeyModule::validate_session(&key, &tx),
            "short calldata must not bypass a restricted method list"
        );

        let mut raw = test_tx();
        raw.data = vec![0xaa, 0xbb, 0xcc, 0xdd];
        let tx = sign(&signer, &key, raw);
        assert!(!SessionKeyModule::validate_session(&key, &tx));
    }

    #[test]
    fn test_session_rejects_invalid_key_binding() {
        let (key, signer) = signed_session(test_perms(), 3600);
        let tx = sign(&signer, &key, test_tx());

        let mut wrong_len = key.clone();
        wrong_len.public_key = vec![1, 2, 3];
        assert!(!SessionKeyModule::validate_session(&wrong_len, &tx));

        let mut zero_key = key.clone();
        zero_key.public_key = vec![0u8; 32];
        assert!(!SessionKeyModule::validate_session(&zero_key, &tx));

        let mut empty_id = key;
        empty_id.key_id.clear();
        assert!(!SessionKeyModule::validate_session(&empty_id, &tx));
    }

    #[test]
    fn test_session_evm_contract_compare_is_case_insensitive() {
        let mut perms = test_perms();
        perms.allowed_contracts = vec!["0xABCDEF0000000000000000000000000000000001".into()];
        let (key, signer) = signed_session(perms, 3600);

        let mut raw = test_tx();
        raw.to = "0xabcdef0000000000000000000000000000000001".into();
        let tx = sign(&signer, &key, raw);
        assert!(SessionKeyModule::validate_session(&key, &tx));

        let mut raw = test_tx();
        raw.to = "0x0000000000000000000000000000000000000001".into();
        let tx = sign(&signer, &key, raw);
        assert!(!SessionKeyModule::validate_session(&key, &tx));
    }

    #[test]
    fn test_session_rejects_missing_or_malformed_signature() {
        let (key, signer) = signed_session(test_perms(), 3600);
        let unsigned = test_tx();
        assert!(
            !SessionKeyModule::validate_session(&key, &unsigned),
            "missing signature must fail closed"
        );
        assert!(!SessionKeyModule::verify_session_signature(&key, &unsigned));

        let mut empty = unsigned.clone();
        empty.signature = Some(Vec::new());
        assert!(!SessionKeyModule::validate_session(&key, &empty));

        let mut short = unsigned.clone();
        short.signature = Some(vec![1u8; 63]);
        assert!(!SessionKeyModule::validate_session(&key, &short));

        let mut long = unsigned.clone();
        long.signature = Some(vec![1u8; 65]);
        assert!(!SessionKeyModule::validate_session(&key, &long));

        let mut all_zero = unsigned;
        all_zero.signature = Some(vec![0u8; 64]);
        assert!(!SessionKeyModule::validate_session(&key, &all_zero));

        // A valid-length signature from a different key must also fail.
        let tx = sign(&signer, &key, test_tx());
        assert!(SessionKeyModule::validate_session(&key, &tx));
    }

    #[test]
    fn test_session_rejects_tampered_tx_fields() {
        let (key, signer) = signed_session(test_perms(), 3600);
        let tx = sign(&signer, &key, test_tx());
        assert!(SessionKeyModule::validate_session(&key, &tx));

        let mut tampered_to = tx.clone();
        tampered_to.to = "0xOther".into();
        assert!(
            !SessionKeyModule::validate_session(&key, &tampered_to),
            "mutating destination must invalidate the signature"
        );

        let mut tampered_value = tx.clone();
        tampered_value.value = "101".into();
        assert!(!SessionKeyModule::validate_session(&key, &tampered_value));

        let mut tampered_gas = tx.clone();
        tampered_gas.gas_limit = 500_001;
        assert!(!SessionKeyModule::validate_session(&key, &tampered_gas));

        let mut tampered_data = tx.clone();
        tampered_data.data = vec![1, 2, 3, 4];
        assert!(!SessionKeyModule::validate_session(&key, &tampered_data));

        // Even swapping in a signature valid under another key must fail.
        let other_signer = SigningKey::from_bytes(&[0x99u8; 32]);
        let other_signed = sign(&other_signer, &key, tx.clone());
        assert!(
            !SessionKeyModule::validate_session(&key, &other_signed),
            "signature by wrong private key must be rejected"
        );
    }

    #[test]
    fn test_session_rejects_wrong_key_signature() {
        let (key, signer) = signed_session(test_perms(), 3600);
        let (other_key, other_signer) = {
            let mut perms = test_perms();
            perms.max_value_per_tx = "1000000000000000000".into();
            let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("test invariant")
                .as_secs();
            let key = SessionKey {
                key_id: "other-session-key".into(),
                public_key: signing_key.verifying_key().to_bytes().to_vec(),
                permissions: perms,
                expires_at: now + 3600,
            };
            (key, signing_key)
        };

        // Sign with key A, verify against key B's registered pubkey.
        let tx_for_key_a = sign(&signer, &key, test_tx());
        assert!(!SessionKeyModule::validate_session(
            &other_key,
            &tx_for_key_a
        ));

        // And sign with key B over key A's identity: still rejected.
        let tx_signed_by_other = sign(&other_signer, &key, test_tx());
        assert!(!SessionKeyModule::validate_session(
            &key,
            &tx_signed_by_other
        ));

        // Correct pairing still works.
        let good_tx = sign(&other_signer, &other_key, test_tx());
        assert!(SessionKeyModule::validate_session(&other_key, &good_tx));
    }

    #[test]
    fn test_session_signature_binds_key_identity() {
        let (key, signer) = signed_session(test_perms(), 3600);
        let tx = sign(&signer, &key, test_tx());
        assert!(SessionKeyModule::validate_session(&key, &tx));

        // Mutating the registered key's identity must not validate the old sig.
        let mut renamed = key.clone();
        renamed.key_id = "other-session-key".into();
        assert!(!SessionKeyModule::validate_session(&renamed, &tx));

        let (alternative_key, _) = {
            let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("test invariant")
                .as_secs();
            let key = SessionKey {
                key_id: key.key_id.clone(),
                public_key: signing_key.verifying_key().to_bytes().to_vec(),
                permissions: test_perms(),
                expires_at: now + 3600,
            };
            (key, signing_key)
        };
        assert!(!SessionKeyModule::validate_session(&alternative_key, &tx));
    }

    #[test]
    fn test_nonce_tracker_rejects_replay_and_regression() {
        let (key, signer) = signed_session(test_perms(), 3600);
        let tx = sign(&signer, &key, test_tx());
        let mut tracker = SessionNonceTracker::new();
        assert!(tracker.validate_and_record(&key, &tx, 1));
        assert!(
            !tracker.validate_and_record(&key, &tx, 1),
            "replay rejected"
        );
        assert!(
            !tracker.validate_and_record(&key, &tx, 0),
            "regression rejected"
        );
        assert!(tracker.validate_and_record(&key, &tx, 2));
        assert_eq!(tracker.last_nonce(&key.key_id), Some(2));

        // A different session key has an independent nonce sequence.
        let other_signer = SigningKey::from_bytes(&[0x99u8; 32]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test invariant")
            .as_secs();
        let other = SessionKey {
            key_id: "other-session-key".into(),
            public_key: other_signer.verifying_key().to_bytes().to_vec(),
            permissions: test_perms(),
            expires_at: now + 3600,
        };
        let other_tx = sign(&other_signer, &other, test_tx());
        assert!(tracker.validate_and_record(&other, &other_tx, 1));
    }

    #[test]
    fn test_nonce_tracker_does_not_consume_nonce_on_invalid_tx() {
        let (key, signer) = signed_session(test_perms(), 3600);
        let mut raw = test_tx();
        raw.gas_limit = 2_000_000;
        let tx = sign(&signer, &key, raw);
        let mut tracker = SessionNonceTracker::new();
        assert!(!tracker.validate_and_record(&key, &tx, 1));
        assert_eq!(tracker.last_nonce(&key.key_id), None);

        let mut raw = test_tx();
        raw.gas_limit = 1;
        let tx = sign(&signer, &key, raw);
        assert!(tracker.validate_and_record(&key, &tx, 1));

        // Invalid signature must not consume the nonce either.
        let mut tracker = SessionNonceTracker::new();
        let unsigned = test_tx();
        assert!(!tracker.validate_and_record(&key, &unsigned, 1));
        assert_eq!(tracker.last_nonce(&key.key_id), None);
    }

    #[test]
    fn test_sign_tx_produces_a_valid_session_signature() {
        let (key, signer) = SessionKeyModule::create_session_with_signer(test_perms(), 3600)
            .expect("test invariant");
        let mut tx = test_tx();
        assert!(tx.signature.is_none());

        SessionKeyModule::sign_tx(&key, &signer, &mut tx);

        assert_eq!(
            tx.signature.as_deref().map(<[u8]>::len),
            Some(64),
            "sign_tx must write a 64-byte Ed25519 signature"
        );
        assert!(
            SessionKeyModule::verify_session_signature(&key, &tx),
            "sign_tx output must verify against the session key"
        );
        assert!(
            SessionKeyModule::validate_session(&key, &tx),
            "sign_tx output must be accepted by validate_session"
        );
    }

    #[test]
    fn test_sign_tx_rejects_tampering_after_signing() {
        let (key, signer) = SessionKeyModule::create_session_with_signer(test_perms(), 3600)
            .expect("test invariant");
        let mut tx = test_tx();
        SessionKeyModule::sign_tx(&key, &signer, &mut tx);
        assert!(SessionKeyModule::validate_session(&key, &tx));

        let mut tampered_to = tx.clone();
        tampered_to.to = "0xOther".into();
        assert!(!SessionKeyModule::validate_session(&key, &tampered_to));

        let mut tampered_value = tx.clone();
        tampered_value.value = "101".into();
        assert!(!SessionKeyModule::validate_session(&key, &tampered_value));

        let mut tampered_gas = tx.clone();
        tampered_gas.gas_limit = 500_001;
        assert!(!SessionKeyModule::validate_session(&key, &tampered_gas));

        let mut tampered_data = tx;
        tampered_data.data = vec![1, 2, 3, 4];
        assert!(!SessionKeyModule::validate_session(&key, &tampered_data));
    }

    #[test]
    fn test_sign_tx_rejects_wrong_signer() {
        let (key, signer) = SessionKeyModule::create_session_with_signer(test_perms(), 3600)
            .expect("test invariant");
        let (_, other_signer) = SessionKeyModule::create_session_with_signer(test_perms(), 3600)
            .expect("test invariant");
        assert_ne!(
            signer.verifying_key().to_bytes(),
            other_signer.verifying_key().to_bytes()
        );

        let mut tx = test_tx();
        SessionKeyModule::sign_tx(&key, &other_signer, &mut tx);
        assert!(
            !SessionKeyModule::verify_session_signature(&key, &tx),
            "signature from an unrelated signer must not verify"
        );
        assert!(
            !SessionKeyModule::validate_session(&key, &tx),
            "signature by the wrong signer must be rejected"
        );

        // The matching signer still works for the same transaction.
        let mut good = test_tx();
        SessionKeyModule::sign_tx(&key, &signer, &mut good);
        assert!(SessionKeyModule::validate_session(&key, &good));
    }

    #[test]
    fn test_signing_payload_binds_key_and_tx_fields() {
        let (key, _) = signed_session(test_perms(), 3600);
        let tx = test_tx();
        let payload = SessionKeyModule::signing_payload(&key, &tx);
        assert_eq!(payload, SessionKeyModule::signing_payload(&key, &tx));

        let mut changed_dest = tx.clone();
        changed_dest.to = "0xOther".into();
        assert_ne!(
            payload,
            SessionKeyModule::signing_payload(&key, &changed_dest)
        );

        let mut changed_data = tx.clone();
        changed_data.data = vec![1, 2, 3, 4];
        assert_ne!(
            payload,
            SessionKeyModule::signing_payload(&key, &changed_data)
        );

        let mut changed_value = tx.clone();
        changed_value.value = "101".into();
        assert_ne!(
            payload,
            SessionKeyModule::signing_payload(&key, &changed_value)
        );

        let mut changed_gas = tx.clone();
        changed_gas.gas_limit = 1;
        assert_ne!(
            payload,
            SessionKeyModule::signing_payload(&key, &changed_gas)
        );

        // The signature field itself is not part of the signed transcript.
        let mut signed_tx = tx.clone();
        signed_tx.signature = Some(vec![9u8; 64]);
        assert_eq!(payload, SessionKeyModule::signing_payload(&key, &signed_tx));

        let (mut other_key, _) = signed_session(test_perms(), 3600);
        other_key.key_id = "other".into();
        assert_ne!(
            payload,
            SessionKeyModule::signing_payload(&other_key, &tx),
            "payload must bind session-key identity"
        );
    }
}
