/// Minimal AES-256-GCM isolation crypto — no native dependencies.
///
/// This crate exists solely so `crypto-wasm` doesn't pull in `secp256k1-sys`
/// or other native-only crates that fail to compile to wasm32-unknown-unknown.
///
/// `crypto-core` re-exports everything from this crate in its `isolation` module.
///
/// ## AAD and zeroization (H-22 follow-up)
///
/// [`encrypt`]/[`decrypt`] use an empty AAD and remain wire-compatible with
/// existing payloads. [`encrypt_with_aad`]/[`decrypt_with_aad`] bind a caller
/// AAD into AES-256-GCM (mismatched AAD fails authentication). Key copies and
/// serialized plaintext buffers are wrapped in [`Zeroizing`] and wiped on drop
/// (best-effort, safe-Rust overwrite).
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Best-effort safe-Rust zeroization: overwrite `bytes` with zeros and make the
/// write observable to the optimizer.
pub fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(bytes);
}

/// Buffer wrapper that wipes its bytes on drop (mirrors `zeroize::Zeroizing`
/// without adding a dependency to the minimal WASM-compatible crate).
pub struct Zeroizing<T: AsMut<[u8]> + AsRef<[u8]>>(T);

impl<T: AsMut<[u8]> + AsRef<[u8]>> Zeroizing<T> {
    /// Wrap `value`; its bytes are wiped when dropped.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Borrow the wrapped bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Mutably borrow the wrapped bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

impl<T: AsMut<[u8]> + AsRef<[u8]>> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        zeroize_bytes(self.0.as_mut());
    }
}

/// Encrypted payload format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPayload {
    pub iv_hex: String,
    pub data_b64: String,
}

/// Generate a random 256-bit AES-GCM key.
pub fn generate_key() -> [u8; 32] {
    let mut raw = [0u8; 32];
    rand::Rng::fill(&mut rand::rng(), &mut raw);
    raw
}

/// Generate a random 256-bit AES-GCM key as hex.
pub fn generate_key_hex() -> String {
    let mut key = generate_key();
    let encoded = hex::encode(key);
    zeroize_bytes(&mut key);
    encoded
}

/// Encrypt a JSON value with AES-256-GCM (empty AAD).
pub fn encrypt(key: &[u8; 32], value: &Value) -> Result<EncryptedPayload, String> {
    encrypt_with_aad(key, value, &[])
}

/// Encrypt a JSON value with AES-256-GCM binding `aad` into authentication.
pub fn encrypt_with_aad(
    key: &[u8; 32],
    value: &Value,
    aad: &[u8],
) -> Result<EncryptedPayload, String> {
    let key_guard = Zeroizing::new(*key);
    let aes_key = Key::<Aes256Gcm>::from_iter(key_guard.as_slice().iter().copied());
    let cipher = Aes256Gcm::new(&aes_key);
    let mut iv_arr = [0u8; 12];
    rand::Rng::fill(&mut rand::rng(), &mut iv_arr);
    let nonce = Nonce::from(iv_arr);
    let plaintext =
        Zeroizing::new(serde_json::to_vec(value).map_err(|e| format!("Serialize failed: {e}"))?);
    let combined = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad,
            },
        )
        .map_err(|e| format!("AES-GCM encrypt failed: {e}"))?;
    Ok(EncryptedPayload {
        iv_hex: hex::encode(iv_arr),
        data_b64: general_purpose::STANDARD.encode(&combined),
    })
}

/// Decrypt an AES-256-GCM encrypted payload (empty AAD).
pub fn decrypt(key: &[u8; 32], payload: &EncryptedPayload) -> Result<Value, String> {
    decrypt_with_aad(key, payload, &[])
}

/// Decrypt an AES-256-GCM encrypted payload expecting `aad`.
pub fn decrypt_with_aad(
    key: &[u8; 32],
    payload: &EncryptedPayload,
    aad: &[u8],
) -> Result<Value, String> {
    let key_guard = Zeroizing::new(*key);
    let aes_key = Key::<Aes256Gcm>::from_iter(key_guard.as_slice().iter().copied());
    let cipher = Aes256Gcm::new(&aes_key);
    let iv_bytes = hex::decode(&payload.iv_hex).map_err(|e| format!("Bad IV hex: {e}"))?;
    // AES-GCM requires a 12-byte nonce. Converting through `[u8; 12]` rejects
    // any other length with a decryption error instead of letting the array
    // constructor panic (or abort) on attacker-controlled IV lengths.
    let iv_arr: [u8; 12] = iv_bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("Bad IV length: expected 12 bytes, got {}", iv_bytes.len()))?;
    let nonce = Nonce::from(iv_arr);
    let combined = Zeroizing::new(
        general_purpose::STANDARD
            .decode(&payload.data_b64)
            .map_err(|e| format!("Bad base64: {e}"))?,
    );
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: combined.as_slice(),
                    aad,
                },
            )
            .map_err(|e| format!("AES-GCM decrypt failed: {e}"))?,
    );
    serde_json::from_slice(plaintext.as_slice()).map_err(|e| format!("JSON parse failed: {e}"))
}

/// Check if a JSON value is an encrypted payload wrapper.
pub fn is_encrypted(args: &Value) -> bool {
    args.as_object()
        .and_then(|o| o.get("__encrypted__"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

/// Extract EncryptedPayload from `{ __encrypted__: true, __payload__: {...} }`.
pub fn extract_encrypted(args: &Value) -> Result<EncryptedPayload, String> {
    let obj = args.as_object().ok_or("Args is not an object")?;
    let payload_val = obj.get("__payload__").ok_or("Missing __payload__ field")?;
    serde_json::from_value(payload_val.clone()).map_err(|e| format!("Bad encrypted payload: {e}"))
}

/// Encode bytes to base64 using the `base64` crate.
pub fn encode_base64(input: &[u8]) -> String {
    general_purpose::STANDARD.encode(input)
}

/// Decode base64 string to bytes using the `base64` crate.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
    general_purpose::STANDARD
        .decode(input)
        .map_err(|_| "Invalid base64")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_key_length() {
        let key = generate_key();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = generate_key();
        let original = serde_json::json!({"method": "test", "params": {"value": 42}});
        let encrypted = encrypt(&key, &original).expect("encrypt");
        let decrypted = decrypt(&key, &encrypted).expect("decrypt");
        assert_eq!(original, decrypted);
    }

    #[test]
    fn test_tampered_data_fails() {
        let key = generate_key();
        let original = serde_json::json!({"test": "value"});
        let encrypted = encrypt(&key, &original).expect("encrypt");
        let mut decrypted_bytes = general_purpose::STANDARD
            .decode(&encrypted.data_b64)
            .expect("test invariant");
        if let Some(b) = decrypted_bytes.last_mut() {
            *b ^= 0x01;
        }
        let mut tampered = encrypted.clone();
        tampered.data_b64 = general_purpose::STANDARD.encode(&decrypted_bytes);
        assert!(decrypt(&key, &tampered).is_err());
    }

    #[test]
    fn test_base64_roundtrip() {
        let data = b"hello world! 123";
        assert_eq!(
            decode_base64(&encode_base64(data)).expect("test invariant"),
            data
        );
    }

    #[test]
    fn test_aad_roundtrip_and_mismatch_rejected() {
        let key = generate_key();
        let value = serde_json::json!({"method": "vault.get_balance", "params": {"id": 7}});
        let encrypted = encrypt_with_aad(&key, &value, b"ipc-session-1").expect("encrypt");
        let decrypted =
            decrypt_with_aad(&key, &encrypted, b"ipc-session-1").expect("decrypt matching aad");
        assert_eq!(value, decrypted);

        assert!(
            decrypt_with_aad(&key, &encrypted, b"ipc-session-2").is_err(),
            "a different AAD must fail authentication"
        );
        assert!(
            decrypt_with_aad(&key, &encrypted, b"").is_err(),
            "empty AAD must not decrypt an AAD-bound payload"
        );
        assert!(
            decrypt(&key, &encrypted).is_err(),
            "legacy decrypt (empty AAD) must reject an AAD-bound payload"
        );
    }

    #[test]
    fn test_empty_aad_is_wire_compatible_with_legacy_api() {
        let key = generate_key();
        let value = serde_json::json!({"legacy": true});
        let encrypted = encrypt(&key, &value).expect("encrypt");
        assert_eq!(
            decrypt_with_aad(&key, &encrypted, b"").expect("empty-aad decrypt"),
            value
        );
        let encrypted_aad = encrypt_with_aad(&key, &value, b"").expect("encrypt empty aad");
        assert_eq!(
            decrypt(&key, &encrypted_aad).expect("legacy decrypt"),
            value
        );
    }

    #[test]
    fn test_zeroizing_wipes_bytes_and_zeroize_helper() {
        let mut raw = [0xABu8; 32];
        zeroize_bytes(&mut raw);
        assert!(raw.iter().all(|byte| *byte == 0));

        let mut guard = Zeroizing::new(vec![0x55u8; 8]);
        guard.as_mut_slice()[0] = 0x01;
        assert_eq!(guard.as_slice()[0], 0x01);
        // Dropping the guard wipes its buffer (implementation exercised; the
        // overwrite is black-boxed so it cannot be optimized away).
        drop(guard);
        let array_guard = Zeroizing::new([0x77u8; 32]);
        assert_eq!(array_guard.as_slice().len(), 32);
    }

    #[test]
    fn test_wrong_length_iv_returns_err_not_panic() {
        let key = generate_key();
        let original = serde_json::json!({"secret": true});
        let encrypted = encrypt(&key, &original).expect("encrypt");

        // Lengths that previously reached `Nonce::from_iter` and panicked
        // inside the generic-array constructor (or aborted).
        for len in [0usize, 1, 11, 13, 16, 24, 32, 64] {
            let payload = EncryptedPayload {
                iv_hex: hex::encode(vec![0xAAu8; len]),
                data_b64: encrypted.data_b64.clone(),
            };
            let result = decrypt(&key, &payload);
            assert!(
                result.is_err(),
                "an IV of {len} bytes must be rejected, not panic"
            );
        }

        // A 12-byte IV is accepted by the parser but fails authentication
        // because it is not the IV that was used to encrypt.
        let mut valid_iv = vec![0x00u8; 12];
        valid_iv[0] = 0x42;
        let payload = EncryptedPayload {
            iv_hex: hex::encode(&valid_iv),
            data_b64: encrypted.data_b64.clone(),
        };
        assert!(
            decrypt(&key, &payload).is_err(),
            "wrong 12-byte IV fails auth"
        );
    }

    // ── Proptest: AES-GCM roundtrip ───────────────────────────────────────

    proptest::proptest! {
        #[test]
        fn proptest_aes_gcm_roundtrip(
            key_byte in proptest::array::uniform32(proptest::num::u8::ANY),
            json_value in proptest::string::string_regex(".{0,64}").expect("test invariant"),
        ) {
            let key: [u8; 32] = key_byte;
            let original = serde_json::json!({"data": json_value});
            let encrypted = encrypt(&key, &original).expect("test invariant");
            let decrypted = decrypt(&key, &encrypted).expect("test invariant");
            assert_eq!(original, decrypted);
        }
    }

    // ── Proptest: AES-GCM tamper detection ────────────────────────────────

    proptest::proptest! {
        #[test]
        fn proptest_aes_gcm_tamper_detection(
            key_byte in proptest::array::uniform32(proptest::num::u8::ANY),
            value in proptest::string::string_regex(".{1,32}").expect("test invariant"),
        ) {
            let key: [u8; 32] = key_byte;
            let original = serde_json::json!({"value": value});
            let encrypted = encrypt(&key, &original).expect("test invariant");

            // Corrupt the IV (flip a bit in the raw 12-byte IV, not the hex string)
            let iv_bytes = hex::decode(&encrypted.iv_hex).expect("test invariant");
            let mut corrupted_iv = iv_bytes;
            if let Some(b) = corrupted_iv.last_mut() {
                *b ^= 0xff;
            }
            let tampered_iv = EncryptedPayload {
                iv_hex: hex::encode(corrupted_iv),
                data_b64: encrypted.data_b64.clone(),
            };
            assert!(decrypt(&key, &tampered_iv).is_err());

            // Corrupt the ciphertext
            let mut corrupted_data = general_purpose::STANDARD.decode(&encrypted.data_b64).expect("test invariant");
            if !corrupted_data.is_empty() {
                corrupted_data[0] ^= 0xff;
            }
            let tampered_data = EncryptedPayload {
                iv_hex: encrypted.iv_hex.clone(),
                data_b64: general_purpose::STANDARD.encode(&corrupted_data),
            };
            assert!(decrypt(&key, &tampered_data).is_err());
        }
    }
}
