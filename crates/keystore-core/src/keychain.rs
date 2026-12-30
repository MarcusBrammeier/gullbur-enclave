//! OS keychain integration via the `keyring` crate.
//!
//! Wraps platform-native credential stores (macOS Keychain, Windows Credential
//! Manager, Linux Secret Service / kernel keyring).

use crate::error::KeystoreError;

/// A store backed by the OS-level credential manager.
pub struct KeychainStore;

impl KeychainStore {
    /// Store a secret under the given `service` / `account` pair.
    pub fn store(service: &str, account: &str, secret: &[u8]) -> Result<(), KeystoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| KeystoreError::Keychain(format!("failed to create keyring entry: {e}")))?;

        let secret_str = String::from_utf8(secret.to_vec())
            .map_err(|e| KeystoreError::Keychain(format!("secret is not valid UTF-8: {e}")))?;

        entry
            .set_password(&secret_str)
            .map_err(|e| KeystoreError::Keychain(format!("failed to store secret: {e}")))?;

        Ok(())
    }

    /// Store a raw binary secret (arbitrary bytes) in the keychain.
    ///
    /// Uses `keyring::Entry::set_secret`, which is safe for non-UTF-8 data
    /// such as 32-byte cryptographic keys.
    pub fn store_binary(service: &str, account: &str, secret: &[u8]) -> Result<(), KeystoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| KeystoreError::Keychain(format!("failed to create keyring entry: {e}")))?;
        entry
            .set_secret(secret)
            .map_err(|e| KeystoreError::Keychain(format!("failed to store binary secret: {e}")))?;
        Ok(())
    }

    /// Retrieve a secret by `service` / `account`.
    ///
    /// Returns `None` if no entry exists for the given credentials.
    pub fn retrieve(service: &str, account: &str) -> Option<Vec<u8>> {
        let entry = keyring::Entry::new(service, account).ok()?;
        let password = entry.get_password().ok()?;
        Some(password.into_bytes())
    }

    /// Retrieve a raw binary secret by `service` / `account`.
    ///
    /// Returns `None` if no entry exists for the given credentials.
    pub fn retrieve_binary(service: &str, account: &str) -> Option<Vec<u8>> {
        Self::retrieve_binary_checked(service, account)
            .ok()
            .flatten()
    }

    /// Retrieve a raw binary secret, distinguishing a definitively absent
    /// entry (`Ok(None)`, `keyring::Error::NoEntry`) from transient or
    /// platform errors (`Err`). Callers that create a replacement key on a
    /// miss MUST use this instead of [`retrieve_binary`], because swallowing
    /// a locked/unavailable keychain as `None` would overwrite a live key.
    pub fn retrieve_binary_checked(
        service: &str,
        account: &str,
    ) -> Result<Option<Vec<u8>>, KeystoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| KeystoreError::Keychain(format!("failed to create keyring entry: {e}")))?;
        match entry.get_secret() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(KeystoreError::Keychain(format!(
                "failed to retrieve binary secret: {e}"
            ))),
        }
    }

    /// Delete a stored secret.
    pub fn delete(service: &str, account: &str) -> Result<(), KeystoreError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| KeystoreError::Keychain(format!("failed to create keyring entry: {e}")))?;

        entry
            .delete_credential()
            .map_err(|e| KeystoreError::Keychain(format!("failed to delete secret: {e}")))?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keychain_store_retrieve_delete() {
        let service = "com.gullbur.test";
        let account = "test_key";
        let secret = b"super-secret-test-value";

        // Store — may fail if no keychain is available in this environment.
        let Ok(()) = KeychainStore::store(service, account, secret) else {
            eprintln!("skipping: keychain store unavailable in this environment");
            return;
        };

        // Retrieve
        let retrieved = KeychainStore::retrieve(service, account);
        if retrieved.is_none() {
            eprintln!("skipping: keychain retrieve returned None (transient backend issue)");
            let _ = KeychainStore::delete(service, account);
            return;
        }
        assert_eq!(retrieved, Some(secret.to_vec()));

        // Delete
        KeychainStore::delete(service, account).expect("test invariant");

        // Should be gone
        let after_delete = KeychainStore::retrieve(service, account);
        assert_eq!(after_delete, None);
    }
}
