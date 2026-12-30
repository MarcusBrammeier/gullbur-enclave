#![no_main]
use keystore_core::vault::{decrypt_with_password, has_v2_magic};
use libfuzzer_sys::fuzz_target;

/// Upper bound on input size.
const MAX_INPUT: usize = 64 * 1024;

fn exercise(blob: &[u8]) {
    // `has_v2_magic` parses and validates the full GBKF header (magic,
    // version, Argon2 m/t/p bounds) before any slicing or KDF allocation.
    let magic_ok = has_v2_magic(blob);
    // Only call the decrypt parser when the header is NOT a valid GBKF
    // envelope: then `split_blob`/`parse_header` either rejects it before the
    // KDF or it takes the fast legacy HKDF path. A valid GBKF header would run
    // Argon2id (up to 512 MiB / t=10), which is far too slow for fuzzing.
    if !magic_ok {
        let _ = decrypt_with_password(b"fuzz-password", blob, b"fuzz-aad");
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }

    // Raw bytes: exercises magic/legacy format auto-detection.
    exercise(data);

    // Prefix with the GBKF magic so every mutated input reaches the header
    // parser instead of failing the magic check immediately.
    let mut blob = Vec::with_capacity(4 + data.len());
    blob.extend_from_slice(b"GBKF");
    blob.extend_from_slice(data);
    exercise(&blob);
});
