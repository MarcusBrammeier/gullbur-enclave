use super::BiometricEngine;
use crate::{AuthError, AuthStatus};

/// A deny-by-default biometric engine used when no platform biometric
/// backend has been wired in.
///
/// Every verification attempt fails with [`AuthError::NotSupported`]; callers
/// must fail closed (never unlock, never fall back to an unauthenticated
/// software path). Production `VaultState::default()` uses this engine until
/// a real platform implementation is injected through
/// `VaultState::with_biometric_engine`.
pub struct UnavailableEngine;

impl BiometricEngine for UnavailableEngine {
    fn name(&self) -> &'static str {
        "unavailable"
    }

    fn verify(&self, _status: AuthStatus) -> Result<(), AuthError> {
        Err(AuthError::NotSupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_engine_name() {
        assert_eq!(UnavailableEngine.name(), "unavailable");
    }

    #[test]
    fn unavailable_engine_fails_closed_for_every_level() {
        for status in [
            AuthStatus::Unauthenticated,
            AuthStatus::BiometricUnlocked,
            AuthStatus::HardwareRequired,
            AuthStatus::PasswordUnlocked,
        ] {
            assert!(matches!(
                UnavailableEngine.verify(status),
                Err(AuthError::NotSupported)
            ));
        }
    }
}
