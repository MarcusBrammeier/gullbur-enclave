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

/// One issued capability: the secret token, the authentication level it was minted at,
/// when it was issued (used to evict the oldest when the cap is reached), and when
/// it expires.
struct Capability {
    token: Zeroizing<String>,
    level: AuthStatus,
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

    /// Mint a new capability at `level`. Returns the 64-char hex token to hand to the
    /// caller; the token is stored here for later verification. Keeps at most 8 live
    /// tokens, dropping the oldest.
    pub fn issue(&self, level: AuthStatus) -> String {
        self.issue_with_ttl(level, self.ttl)
    }

    /// Mint a new capability at `level` with an explicit per-token `ttl`.
    ///
    /// Keeps at most 8 live tokens, dropping the oldest.
    pub fn issue_with_ttl(&self, level: AuthStatus, ttl: Duration) -> String {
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
            issued_at,
            expires_at,
        });
        token.to_string()
    }

    /// Check a presented token against the level the method requires.
    ///
    /// Constant-time comparison against every live token. Expired tokens are
    /// rejected and dropped. Level rule mirrors the old ambient `enforce_auth`:
    /// `BiometricUnlocked`/`PasswordUnlocked` capabilities satisfy
    /// `Requires(BiometricUnlocked)`; a `HardwareRequired` capability satisfies
    /// only `Requires(HardwareRequired)`.
    pub fn verify(&self, presented: &str, required: AuthStatus) -> bool {
        let mut guard = self
            .capabilities
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        guard.retain(|cap| now < cap.expires_at);
        for cap in guard.iter() {
            let matches = bool::from(cap.token.as_bytes().ct_eq(presented.as_bytes()));
            if matches && level_satisfies(cap.level, required) {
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
}
