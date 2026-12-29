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
use std::time::Instant;

use auth_core::AuthStatus;
use rand::TryRngCore;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// At most this many live tokens are kept; issuing beyond the cap drops the oldest.
const MAX_LIVE_CAPABILITIES: usize = 8;

/// One issued capability: the secret token, the authentication level it was minted at,
/// and when it was issued (used to evict the oldest when the cap is reached).
struct Capability {
    token: Zeroizing<String>,
    level: AuthStatus,
    issued_at: Instant,
}

/// Authority that mints, verifies and revokes per-call capability tokens.
pub struct CapabilityAuthority {
    capabilities: Mutex<Vec<Capability>>,
}

impl CapabilityAuthority {
    /// Create an empty authority — no token verifies until one is issued.
    pub fn new() -> Self {
        Self {
            capabilities: Mutex::new(Vec::new()),
        }
    }

    /// Mint a new capability at `level`. Returns the 64-char hex token to hand to the
    /// caller; the token is stored here for later verification. Keeps at most 8 live
    /// tokens, dropping the oldest.
    pub fn issue(&self, level: AuthStatus) -> String {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut bytes)
            .expect("OS CSPRNG failed to produce a capability token");
        let token = Zeroizing::new(hex::encode(bytes));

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
            issued_at: Instant::now(),
        });
        token.to_string()
    }

    /// Check a presented token against the level the method requires.
    ///
    /// Constant-time comparison against every live token. Level rule mirrors the old
    /// ambient `enforce_auth`: `BiometricUnlocked`/`PasswordUnlocked` capabilities satisfy
    /// `Requires(BiometricUnlocked)`; a `HardwareRequired` capability satisfies only
    /// `Requires(HardwareRequired)`.
    pub fn verify(&self, presented: &str, required: AuthStatus) -> bool {
        let guard = self
            .capabilities
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
}
