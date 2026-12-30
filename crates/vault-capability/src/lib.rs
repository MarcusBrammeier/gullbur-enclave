//! E4 / F8: per-call capability tokens.
//!
//! Authorization is a token minted after a successful unlock and presented on every
//! protected call (`params.__capability`). The dispatch guard checks the token in
//! the vault's AUTH_TABLE instead of trusting an ambient "vault is unlocked"
//! read: a token can be revoked the moment the vault locks, so a capability minted before
//! the lock cannot be replayed after it.
//!
//! Tokens are 32 random bytes rendered as 64 hex characters, kept in memory only, and
//! compared in constant time.
//!
//! ## Method scoping (H-9)
//!
//! Every token also carries an explicit allow-list of IPC method names. The dispatch
//! guard verifies both the auth level and that the called method is in the token's
//! scope (`verify_for_method`), so a token minted for one workflow cannot be replayed
//! against an unrelated protected method. Presenting a token outside its scope is
//! indistinguishable from presenting an invalid token (`-32002`, capability `invalid`).
//!
//! [`CapabilityAuthority::issue`] and [`issue_with_ttl`](CapabilityAuthority::issue_with_ttl)
//! default to [`DEFAULT_SESSION_METHODS`] — the set of protected methods the interactive
//! desktop/IPC session actually calls. Callers that need a narrower grant (for example
//! an agent capability file) should mint with [`issue_scoped`](CapabilityAuthority::issue_scoped)
//! / [`issue_scoped_with_ttl`](CapabilityAuthority::issue_scoped_with_ttl). Passing an
//! empty list mints a token that authorizes no method.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use auth_core::AuthStatus;
use rand::TryRngCore;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// At most this many live tokens are kept; issuing beyond the cap drops the oldest.
const MAX_LIVE_CAPABILITIES: usize = 8;

/// Default lifetime of an issued capability token: 12 hours.
///
/// Capabilities are per-session secrets presented on every protected IPC call;
/// bounding their lifetime limits replay of a token captured from a live
/// session. `AuthManager` auto-lock/revocation still ends them earlier.
pub const DEFAULT_CAPABILITY_TTL: Duration = Duration::from_secs(12 * 60 * 60);

/// Default method scope of a capability minted without an explicit method list.
///
/// This is the exact set of protected `AUTH_TABLE` methods the interactive
/// desktop UI / IPC session calls. It mirrors `AUTH_TABLE`'s protected entries; a
/// newly added protected method is denied by scoped session tokens until listed
/// here (fail closed) or explicitly scoped by its mint call site. Narrower grants
/// (agents, background jobs) must use [`CapabilityAuthority::issue_scoped`].
pub const DEFAULT_SESSION_METHODS: &[&str] = &[
    "vault.add_watch_only_account",
    "vault.address_book_add",
    "vault.address_book_list",
    "vault.address_book_remove",
    "vault.broadcast_transaction",
    "vault.build_multisig_spend",
    "vault.create_account",
    "vault.create_multisig",
    "vault.export_seed",
    "vault.get_balance",
    "vault.get_transaction_history",
    "vault.ledger_import_evm_account",
    "vault.list_labels",
    "vault.list_pending_transactions",
    "vault.remove_pending_transaction",
    "vault.replace_transaction",
    "vault.send_token",
    "vault.send_transaction",
    "vault.set_account_label",
    "vault.set_beta_gate",
    "vault.set_fiat_enabled",
    "vault.set_plugin_enabled",
    "vault.set_tor_enabled",
    "vault.sign_multisig_psbt",
    "vault.sign_transaction",
    "vault.token_balance",
    "vault.x402_pay",
];

/// One issued capability: the secret token, the authentication level it was minted at,
/// the IPC methods it may authorize, when it was issued (used to evict the oldest when
/// the cap is reached), and when it expires.
struct Capability {
    token: Zeroizing<String>,
    level: AuthStatus,
    methods: Vec<String>,
    issued_at: Instant,
    expires_at: Instant,
}

/// Authority that mints, verifies and revokes per-call capability tokens.
pub struct CapabilityAuthority {
    capabilities: Mutex<Vec<Capability>>,
    ttl: Duration,
}

impl CapabilityAuthority {
    /// Create an empty authority with the default 12-hour per-token TTL.
    pub fn new() -> Self {
        Self::with_ttl(DEFAULT_CAPABILITY_TTL)
    }

    /// Create an empty authority whose tokens live for `ttl`.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            capabilities: Mutex::new(Vec::new()),
            ttl,
        }
    }

    /// The default TTL applied to newly minted tokens.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Mint a new capability at `level`, scoped to [`DEFAULT_SESSION_METHODS`].
    /// Returns the 64-char hex token to hand to the caller; the token is stored
    /// here for later verification. Keeps at most 8 live tokens, dropping the
    /// oldest. Callers needing a narrower grant should use
    /// [`issue_scoped`](Self::issue_scoped).
    pub fn issue(&self, level: AuthStatus) -> String {
        self.issue_with_ttl(level, self.ttl)
    }

    /// Mint a new capability at `level` with an explicit per-token `ttl`.
    ///
    /// The token is scoped to [`DEFAULT_SESSION_METHODS`]; use
    /// [`issue_scoped_with_ttl`](Self::issue_scoped_with_ttl) for an explicit
    /// method list. Keeps at most 8 live tokens, dropping the oldest.
    pub fn issue_with_ttl(&self, level: AuthStatus, ttl: Duration) -> String {
        self.issue_scoped_with_ttl(level, DEFAULT_SESSION_METHODS.iter().copied(), ttl)
    }

    /// Mint a new capability at `level` scoped to exactly `allowed_methods`.
    ///
    /// Exact, case-sensitive method-name matching; an empty iterator mints a
    /// token that authorizes no protected method (never an unscoped token).
    pub fn issue_scoped<I, S>(&self, level: AuthStatus, allowed_methods: I) -> String
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.issue_scoped_with_ttl(level, allowed_methods, self.ttl)
    }

    /// Mint a new capability at `level` scoped to `allowed_methods` with an
    /// explicit per-token `ttl`.
    pub fn issue_scoped_with_ttl<I, S>(
        &self,
        level: AuthStatus,
        allowed_methods: I,
        ttl: Duration,
    ) -> String
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let methods: Vec<String> = allowed_methods
            .into_iter()
            .map(|method| method.as_ref().to_string())
            .collect();
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut bytes)
            .expect("OS CSPRNG failed to produce a capability token");
        let token = Zeroizing::new(hex::encode(bytes));
        let issued_at = Instant::now();
        // Overflow would mean a TTL of many centuries; treat it as already
        // expired rather than panicking.
        let expires_at = issued_at.checked_add(ttl).unwrap_or(issued_at);

        let mut guard = self
            .capabilities
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_LIVE_CAPABILITIES {
            // Order by issue time and drop the oldest so a live token never grows unbounded.
            guard.sort_by_key(|c| c.issued_at);
            let overflow = guard.len() + 1 - MAX_LIVE_CAPABILITIES;
            guard.drain(0..overflow);
        }
        guard.push(Capability {
            token: Zeroizing::new(token.to_string()),
            level,
            methods,
            issued_at,
            expires_at,
        });
        token.to_string()
    }

    /// Check a presented token against the level the method requires.
    ///
    /// Level-only compatibility check (ignores method scope). The dispatch guard
    /// uses [`verify_for_method`](Self::verify_for_method); tests and callers
    /// that only need level semantics may keep using this.
    ///
    /// Constant-time comparison against every live token. Expired tokens are
    /// rejected and dropped. Level rule mirrors the old ambient `enforce_auth`:
    /// `BiometricUnlocked`/`PasswordUnlocked` capabilities satisfy
    /// `Requires(BiometricUnlocked)`; a `HardwareRequired` capability satisfies
    /// only `Requires(HardwareRequired)`.
    pub fn verify(&self, presented: &str, required: AuthStatus) -> bool {
        self.verify_inner(presented, required, None)
    }

    /// Check a presented token against both the auth level and the called
    /// method's scope. A valid token used for a method outside its allow-list
    /// is rejected exactly like an invalid token.
    pub fn verify_for_method(&self, presented: &str, required: AuthStatus, method: &str) -> bool {
        self.verify_inner(presented, required, Some(method))
    }

    fn verify_inner(&self, presented: &str, required: AuthStatus, method: Option<&str>) -> bool {
        let mut guard = self
            .capabilities
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        guard.retain(|cap| now < cap.expires_at);
        for cap in guard.iter() {
            let matches = bool::from(cap.token.as_bytes().ct_eq(presented.as_bytes()));
            if matches
                && level_satisfies(cap.level, required)
                && method.is_none_or(|m| cap.methods.iter().any(|allowed| allowed == m))
            {
                return true;
            }
        }
        false
    }

    /// Revoke a single token. Constant-time comparison against every live token;
    /// removes the matching entry and returns whether one was removed.
    pub fn revoke(&self, presented: &str) -> bool {
        let mut guard = self
            .capabilities
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut removed = false;
        guard.retain(|cap| {
            let matches = bool::from(cap.token.as_bytes().ct_eq(presented.as_bytes()));
            if matches {
                removed = true;
            }
            !matches
        });
        removed
    }

    /// Drop every live token. Called when the vault locks so pre-lock tokens die with
    /// the session.
    pub fn revoke_all(&self) {
        self.capabilities
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    /// Number of live tokens currently held.
    pub fn len(&self) -> usize {
        self.capabilities
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Whether no tokens are live.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for CapabilityAuthority {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether a capability minted at `held` satisfies a method requiring `required`.
fn level_satisfies(held: AuthStatus, required: AuthStatus) -> bool {
    match required {
        AuthStatus::BiometricUnlocked => held.can_sign(),
        AuthStatus::HardwareRequired => held == AuthStatus::HardwareRequired,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_token_verifies_and_same_level_rule_holds() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue(AuthStatus::BiometricUnlocked);
        assert_eq!(token.len(), 64, "32 random bytes as 64 hex chars");
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(caps.verify(&token, AuthStatus::BiometricUnlocked));
        assert!(!caps.verify(&token, AuthStatus::HardwareRequired));
    }

    #[test]
    fn wrong_token_is_rejected() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue(AuthStatus::BiometricUnlocked);
        let mut bogus = token.clone();
        // Flip the last hex digit to keep the same length but a different token.
        let last = bogus.pop().expect("non-empty");
        bogus.push(if last == '0' { '1' } else { '0' });
        assert!(!caps.verify(&bogus, AuthStatus::BiometricUnlocked));
        assert!(!caps.verify("", AuthStatus::BiometricUnlocked));
        assert!(!caps.verify("deadbeef", AuthStatus::BiometricUnlocked));
    }

    #[test]
    fn password_unlocked_capability_satisfies_biometric_required() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue(AuthStatus::PasswordUnlocked);
        assert!(caps.verify(&token, AuthStatus::BiometricUnlocked));
        assert!(!caps.verify(&token, AuthStatus::HardwareRequired));
    }

    #[test]
    fn hardware_required_capability_satisfies_only_hardware_required() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue(AuthStatus::HardwareRequired);
        assert!(caps.verify(&token, AuthStatus::HardwareRequired));
        assert!(
            !caps.verify(&token, AuthStatus::BiometricUnlocked),
            "a hardware-tier token must not satisfy a biometric-tier method"
        );
    }

    #[test]
    fn unauthenticated_capability_verifies_nothing() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue(AuthStatus::Unauthenticated);
        assert!(!caps.verify(&token, AuthStatus::BiometricUnlocked));
        assert!(!caps.verify(&token, AuthStatus::HardwareRequired));
    }

    #[test]
    fn revoke_removes_only_the_matching_token_and_reports_whether_it_was_live() {
        let caps = CapabilityAuthority::new();
        let a = caps.issue(AuthStatus::BiometricUnlocked);
        let b = caps.issue(AuthStatus::PasswordUnlocked);
        assert!(caps.verify(&a, AuthStatus::BiometricUnlocked));
        assert!(caps.revoke(&a), "revoking a live token returns true");
        assert!(!caps.verify(&a, AuthStatus::BiometricUnlocked));
        assert!(caps.verify(&b, AuthStatus::BiometricUnlocked));
        assert_eq!(caps.len(), 1);

        assert!(
            !caps.revoke(&a),
            "revoking an already-removed token returns false"
        );
        assert!(!caps.revoke("deadbeef"));
        assert!(!caps.revoke(""));

        caps.revoke_all();
        assert!(caps.is_empty());
        assert!(!caps.verify(&b, AuthStatus::BiometricUnlocked));
    }

    #[test]
    fn revoke_all_invalidates_every_token() {
        let caps = CapabilityAuthority::new();
        let a = caps.issue(AuthStatus::BiometricUnlocked);
        let b = caps.issue(AuthStatus::PasswordUnlocked);
        assert_eq!(caps.len(), 2);
        assert!(!caps.is_empty());
        caps.revoke_all();
        assert!(caps.is_empty());
        assert_eq!(caps.len(), 0);
        assert!(!caps.verify(&a, AuthStatus::BiometricUnlocked));
        assert!(!caps.verify(&b, AuthStatus::BiometricUnlocked));
    }

    #[test]
    fn keeps_at_most_eight_live_tokens_and_drops_the_oldest() {
        let caps = CapabilityAuthority::new();
        let tokens: Vec<String> = (0..10)
            .map(|_| caps.issue(AuthStatus::BiometricUnlocked))
            .collect();
        assert_eq!(caps.len(), 8, "cap of 8 live tokens");
        assert!(!caps.verify(&tokens[0], AuthStatus::BiometricUnlocked));
        assert!(!caps.verify(&tokens[1], AuthStatus::BiometricUnlocked));
        for token in &tokens[2..] {
            assert!(caps.verify(token, AuthStatus::BiometricUnlocked));
        }
    }

    #[test]
    fn default_ttl_is_documented_twelve_hours() {
        let caps = CapabilityAuthority::new();
        assert_eq!(caps.ttl(), Duration::from_secs(12 * 60 * 60));
        assert_eq!(caps.ttl(), DEFAULT_CAPABILITY_TTL);
    }

    #[test]
    fn expired_tokens_are_rejected_and_purged_on_verify() {
        let caps = CapabilityAuthority::with_ttl(Duration::from_millis(25));
        let token = caps.issue(AuthStatus::BiometricUnlocked);
        assert!(caps.verify(&token, AuthStatus::BiometricUnlocked));

        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !caps.verify(&token, AuthStatus::BiometricUnlocked),
            "token must not verify after its TTL"
        );
        assert_eq!(caps.len(), 0, "expired token is purged on validate");
        assert!(caps.is_empty());
    }

    #[test]
    fn zero_ttl_expires_immediately() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue_with_ttl(AuthStatus::BiometricUnlocked, Duration::ZERO);
        assert!(!caps.verify(&token, AuthStatus::BiometricUnlocked));
    }

    #[test]
    fn per_token_ttl_only_expires_the_short_lived_token() {
        let caps = CapabilityAuthority::with_ttl(Duration::from_secs(3600));
        let long_lived = caps.issue(AuthStatus::BiometricUnlocked);
        let short_lived =
            caps.issue_with_ttl(AuthStatus::PasswordUnlocked, Duration::from_millis(20));
        assert!(caps.verify(&long_lived, AuthStatus::BiometricUnlocked));
        assert!(caps.verify(&short_lived, AuthStatus::BiometricUnlocked));

        std::thread::sleep(Duration::from_millis(35));
        assert!(!caps.verify(&short_lived, AuthStatus::BiometricUnlocked));
        assert!(caps.verify(&long_lived, AuthStatus::BiometricUnlocked));
        assert_eq!(caps.len(), 1);
    }

    // ── H-9: method scoping ──────────────────────────────────────────────

    #[test]
    fn scoped_token_authorizes_only_its_allow_list() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue_scoped(
            AuthStatus::BiometricUnlocked,
            ["vault.get_balance", "vault.list_labels"],
        );
        assert!(caps.verify_for_method(&token, AuthStatus::BiometricUnlocked, "vault.get_balance"));
        assert!(caps.verify_for_method(&token, AuthStatus::BiometricUnlocked, "vault.list_labels"));
        assert!(
            !caps.verify_for_method(
                &token,
                AuthStatus::BiometricUnlocked,
                "vault.sign_transaction"
            ),
            "token minted for method A must be rejected on method B"
        );
        assert!(
            !caps.verify_for_method(&token, AuthStatus::BiometricUnlocked, "vault.export_seed"),
            "unrelated protected method is outside scope"
        );
        // Level-only compatibility check still sees a valid live token.
        assert!(caps.verify(&token, AuthStatus::BiometricUnlocked));
    }

    #[test]
    fn out_of_scope_method_is_indistinguishable_from_invalid_token() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue_scoped(AuthStatus::BiometricUnlocked, ["vault.get_balance"]);
        let bogus = "00".repeat(32);
        assert_eq!(
            caps.verify_for_method(&token, AuthStatus::BiometricUnlocked, "vault.send_token"),
            caps.verify_for_method(&bogus, AuthStatus::BiometricUnlocked, "vault.send_token")
        );
    }

    #[test]
    fn default_issue_carries_explicit_session_scope() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue(AuthStatus::BiometricUnlocked);
        for method in DEFAULT_SESSION_METHODS {
            assert!(
                caps.verify_for_method(&token, AuthStatus::BiometricUnlocked, method),
                "default session token must include protected method {method}"
            );
        }
        assert!(
            !caps.verify_for_method(&token, AuthStatus::BiometricUnlocked, "vault.not_a_method"),
            "default token is an explicit list, not an unscoped wildcard"
        );
    }

    #[test]
    fn empty_scope_token_authorizes_no_method() {
        let caps = CapabilityAuthority::new();
        let token = caps.issue_scoped(AuthStatus::BiometricUnlocked, std::iter::empty::<&str>());
        assert!(!caps.verify_for_method(
            &token,
            AuthStatus::BiometricUnlocked,
            DEFAULT_SESSION_METHODS[0]
        ));
        assert!(caps.verify(&token, AuthStatus::BiometricUnlocked));
    }

    #[test]
    fn scoped_token_still_enforces_level_and_ttl() {
        let caps = CapabilityAuthority::with_ttl(Duration::from_secs(3600));
        let hw = caps.issue_scoped(AuthStatus::HardwareRequired, ["vault.get_balance"]);
        assert!(caps.verify_for_method(&hw, AuthStatus::HardwareRequired, "vault.get_balance"));
        assert!(
            !caps.verify_for_method(&hw, AuthStatus::BiometricUnlocked, "vault.get_balance"),
            "hardware-tier token cannot satisfy a biometric-tier method"
        );
        let short = caps.issue_scoped_with_ttl(
            AuthStatus::BiometricUnlocked,
            ["vault.get_balance"],
            Duration::from_millis(20),
        );
        assert!(caps.verify_for_method(&short, AuthStatus::BiometricUnlocked, "vault.get_balance"));
        std::thread::sleep(Duration::from_millis(35));
        assert!(
            !caps.verify_for_method(&short, AuthStatus::BiometricUnlocked, "vault.get_balance"),
            "expired scoped token must be rejected"
        );
    }
}
