//! Encrypted vault — AES-256-GCM envelope encryption with Argon2id KDF.
//!
//! The vault seals arbitrary data under a password. Key material is derived
//! from the password with **Argon2id** (memory-hard) and a random salt, then
//! used for AES-256-GCM encryption. The current format (v3, self-describing):
//!
//! ```text
//! [MAGIC "GBKF" 4B][version u8=3][argon m_cost u32LE][argon t_cost u32LE]
//! [argon p_cost u8][salt 16B][nonce 12B][ciphertext ...]
//! ```
//!
//! For v3 the 14-byte header (`MAGIC || version || m_cost || t_cost || p_cost`)
//! is bound into the AES-GCM AAD: `AAD = header || caller_aad`. Tampering with
//! any KDF parameter or the version byte therefore fails authentication as
//! well as changing the derived key.
//!
//! Backward compatibility:
//! - **v2** (same layout with version byte `2`) is read with `caller_aad`
//!   only (its header was not authenticated). New seals always emit v3.
//! - **pre-v2** vaults were sealed with HKDF-SHA256 in a fixed
//!   `salt(32) || nonce(12) || ciphertext` layout with no magic prefix; blobs
//!   without the `GBKF` magic fall back to that legacy layout.
//!
//! Argon2 parameters from a blob are validated against hard bounds
//! ([`ARGON2_M_COST_MIN`]..=[`ARGON2_M_COST_MAX`] KiB, `t_cost` 1..=10,
//! `p_cost` 1..=4) before any memory is allocated, so a crafted header cannot
//! request an arbitrary amount of memory/CPU.
//!
//! Note: `Nonce::from_slice` is deprecated in aes-gcm 0.11 but the
//! replacement (`TryFrom`) has varying availability across versions.
//! Allowed until a stable cross-version API is available.
#![allow(deprecated)]

use crate::error::KeystoreError;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Magic prefix identifying the Argon2id sealed format (`GBKF`).
const MAGIC: [u8; 4] = *b"GBKF";
/// Current format version tag: Argon2id with the header bound into AAD.
const KDF_VERSION_ARGON2: u8 = 3;
/// Legacy v2 format: Argon2id without header-bound AAD (read-only support).
const KDF_VERSION_ARGON2_V2: u8 = 2;

// ── Argon2id defaults (OWASP-informed, wallet-appropriate) ──
const ARGON2_SALT_LEN: usize = 16;
/// Memory cost (KiB) — 32 MiB.
const ARGON2_M_COST: u32 = 32 * 1024;
/// Time cost.
const ARGON2_T_COST: u32 = 3;
/// Parallelism.
const ARGON2_P_COST: u32 = 1;

/// Hard upper/lower bounds for Argon2 parameters read from a sealed blob
/// (units: KiB for `m_cost`). Out-of-range headers are rejected before any
/// Argon2 allocation.
const ARGON2_M_COST_MIN: u32 = 19 * 1024; // 19 MiB
const ARGON2_M_COST_MAX: u32 = 512 * 1024; // 512 MiB
const ARGON2_T_COST_MIN: u32 = 1;
const ARGON2_T_COST_MAX: u32 = 10;
const ARGON2_P_COST_MIN: u32 = 1;
const ARGON2_P_COST_MAX: u32 = 4;

/// Length of the self-describing Argon2 header:
/// `MAGIC(4) || version(1) || m_cost(4) || t_cost(4) || p_cost(1)`.
const ARGON_HEADER_LEN: usize = 14;
/// Header + salt + nonce (everything before the ciphertext).
const ARGON_PREFIX_LEN: usize = ARGON_HEADER_LEN + ARGON2_SALT_LEN + 12;
/// Legacy HKDF layout prefix: `salt(32) || nonce(12)`.
const LEGACY_HKDF_PREFIX_LEN: usize = 32 + 12;

/// An AES-256 key derived from a password.
#[derive(ZeroizeOnDrop)]
struct DerivedKey([u8; 32]);

impl AsRef<[u8]> for DerivedKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Argon2id KDF parameters that are stored alongside each sealed blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgonParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for ArgonParams {
    fn default() -> Self {
        Self {
            m_cost: ARGON2_M_COST,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        }
    }
}

/// Reject Argon2 parameters outside the wallet's sane operating envelope.
fn validate_argon_params(p: &ArgonParams) -> Result<(), KeystoreError> {
    if !(ARGON2_M_COST_MIN..=ARGON2_M_COST_MAX).contains(&p.m_cost) {
        return Err(KeystoreError::Crypto(format!(
            "argon2 m_cost {} KiB is outside the allowed range {}..={} KiB",
            p.m_cost, ARGON2_M_COST_MIN, ARGON2_M_COST_MAX
        )));
    }
    if !(ARGON2_T_COST_MIN..=ARGON2_T_COST_MAX).contains(&p.t_cost) {
        return Err(KeystoreError::Crypto(format!(
            "argon2 t_cost {} is outside the allowed range {}..={}",
            p.t_cost, ARGON2_T_COST_MIN, ARGON2_T_COST_MAX
        )));
    }
    if !(ARGON2_P_COST_MIN..=ARGON2_P_COST_MAX).contains(&p.p_cost) {
        return Err(KeystoreError::Crypto(format!(
            "argon2 p_cost {} is outside the allowed range {}..={}",
            p.p_cost, ARGON2_P_COST_MIN, ARGON2_P_COST_MAX
        )));
    }
    Ok(())
}

/// Derive a 256-bit key from a password + salt using Argon2id.
fn derive_key_argon2(
    password: &[u8],
    salt: &[u8],
    p: &ArgonParams,
) -> Result<DerivedKey, KeystoreError> {
    validate_argon_params(p)?;
    let params = Params::new(p.m_cost, p.t_cost, p.p_cost, Some(32))
        .map_err(|e| KeystoreError::Crypto(format!("argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = DerivedKey([0u8; 32]);
    argon2
        .hash_password_into(password, salt, &mut key.0)
        .map_err(|e| KeystoreError::Crypto(format!("argon2id kdf failed: {e}")))?;
    Ok(key)
}

/// Derive a 256-bit key from a password + salt using HKDF-SHA256 (legacy).
fn derive_key_hkdf(password: &[u8], salt: &[u8]) -> DerivedKey {
    let mut key = DerivedKey([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(salt), password)
        .expand(b"gullbur-vault-key", &mut key.0)
        .expect("HKDF expand: 32 bytes fits SHA-256 output");
    key
}

/// A sealed blob: salt + nonce + ciphertext (plus KDF metadata for v2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedData {
    pub kdf: u8,
    pub salt: Vec<u8>,
    pub argon: Option<ArgonParams>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// An encrypted vault that can lock / unlock and seal / open data.
///
/// Workflow:
/// 1. `seal(password, data, aad)` — encrypt data with a key derived from password.
/// 2. `lock()` — zeroize the derived key so the vault is locked.
/// 3. `unlock(password)` — re-derive the key from the password + stored salt.
/// 4. `open(sealed_bytes, aad)` — decrypt the sealed data with the key.
#[derive(Default)]
pub struct Vault {
    sealed: Option<SealedData>,
    derived_key: Option<DerivedKey>,
    unlocked: bool,
    /// Caller AAD used when `seal` was called, needed to verify the password
    /// against the stored ciphertext in `unlock`.
    aad: Vec<u8>,
}

impl Vault {
    /// Create a new empty vault (unlocked, no sealed data).
    pub fn new() -> Self {
        Self {
            sealed: None,
            derived_key: None,
            unlocked: true,
            aad: Vec::new(),
        }
    }

    /// Lock the vault — zeroizes the derived key.
    pub fn lock(&mut self, _password: &[u8]) -> Result<(), KeystoreError> {
        if !self.unlocked {
            return Err(KeystoreError::AlreadyLocked);
        }
        self.derived_key = None;
        self.unlocked = false;
        Ok(())
    }

    /// Unlock the vault by re-deriving the key from the password + stored salt.
    ///
    /// The candidate key is verified by decrypting the stored sealed
    /// ciphertext (with its header-bound AAD) before `unlocked` is set; a
    /// wrong password returns [`KeystoreError::InvalidPassword`] and leaves
    /// the vault locked.
    pub fn unlock(&mut self, password: &[u8]) -> Result<(), KeystoreError> {
        if self.unlocked {
            return Ok(());
        }

        let sealed = self.sealed.as_ref().ok_or(KeystoreError::Locked)?;
        let (key, aad_effective) = match sealed.kdf {
            KDF_VERSION_ARGON2 | KDF_VERSION_ARGON2_V2 => {
                let p = sealed
                    .argon
                    .as_ref()
                    .ok_or(KeystoreError::InvalidCiphertext)?;
                let header = encode_header(sealed.kdf, p)?;
                let key = derive_key_argon2(password, &sealed.salt, p)?;
                (key, aad_with_header(sealed.kdf, &header, &self.aad))
            }
            0 => (derive_key_hkdf(password, &sealed.salt), self.aad.clone()),
            _ => return Err(KeystoreError::InvalidCiphertext),
        };
        if sealed.salt.len() != ARGON2_SALT_LEN && sealed.kdf != 0 {
            return Err(KeystoreError::InvalidCiphertext);
        }
        let nonce_bytes: [u8; 12] = sealed
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| KeystoreError::InvalidCiphertext)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .map_err(|e| KeystoreError::Crypto(format!("AES-GCM init: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        // Verification-only decrypt of the stored ciphertext: wipe the recovered
        // plaintext immediately instead of leaving it unzeroized in memory.
        let _plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &sealed.ciphertext,
                        aad: &aad_effective,
                    },
                )
                .map_err(|_| KeystoreError::InvalidPassword)?,
        );

        self.derived_key = Some(key);
        self.unlocked = true;
        Ok(())
    }

    /// Seal (encrypt) data with AES-256-GCM (Argon2id key derivation).
    ///
    /// Returns serialized bytes: magic || header || salt || nonce || ciphertext.
    /// The header is bound into the AES-GCM AAD (v3 format).
    pub fn seal(
        &mut self,
        password: &[u8],
        data: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, KeystoreError> {
        let argon = ArgonParams::default();
        validate_argon_params(&argon)?;
        let mut salt = [0u8; ARGON2_SALT_LEN];
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce_bytes);

        let header = encode_header(KDF_VERSION_ARGON2, &argon)?;
        let key = derive_key_argon2(password, &salt, &argon)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .map_err(|e| KeystoreError::Crypto(format!("AES-GCM init: {e}")))?;

        let effective_aad = aad_with_header(KDF_VERSION_ARGON2, &header, aad);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: data,
                    aad: &effective_aad,
                },
            )
            .map_err(|e| KeystoreError::Crypto(format!("encryption failed: {e}")))?;

        let sealed = SealedData {
            kdf: KDF_VERSION_ARGON2,
            salt: salt.to_vec(),
            argon: Some(argon),
            nonce: nonce_bytes.to_vec(),
            ciphertext: ciphertext.clone(),
        };

        // Store internally
        self.sealed = Some(sealed);
        self.derived_key = Some(key);
        self.aad = aad.to_vec();
        self.unlocked = true;

        serialize_blob(&header, &salt, &nonce_bytes, &ciphertext)
    }

    /// Open (decrypt) sealed data with AES-256-GCM.
    ///
    /// The vault must be unlocked (i.e., `unlock()` called with the correct
    /// password matching the salt stored in the sealed data).
    pub fn open(&mut self, sealed_bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>, KeystoreError> {
        if !self.unlocked {
            return Err(KeystoreError::Locked);
        }

        let parts = split_blob(sealed_bytes)?;
        let key = self.derived_key.as_ref().ok_or(KeystoreError::Locked)?;
        let effective_aad = aad_with_header(parts.version, parts.header, aad);

        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .map_err(|e| KeystoreError::Crypto(format!("AES-GCM init: {e}")))?;

        let nonce = Nonce::from_slice(parts.nonce);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: parts.ciphertext,
                    aad: &effective_aad,
                },
            )
            .map_err(|_| KeystoreError::InvalidPassword)?;

        Ok(plaintext)
    }

    /// Returns true if the vault is unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    /// Returns a reference to the sealed data, if any.
    pub fn sealed_data(&self) -> Option<&SealedData> {
        self.sealed.as_ref()
    }
}

/// Parsed layout of a sealed blob (auto-detected by magic).
struct BlobParts<'a> {
    /// 0 = legacy HKDF, 2 = legacy Argon2id (no header AAD), 3 = current v3.
    version: u8,
    /// The authenticated (v3) or unauthenticated (v2) Argon2 header bytes.
    header: &'a [u8],
    salt: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

/// Split a sealed blob into its logical parts, auto-detecting the format.
fn split_blob(blob: &[u8]) -> Result<BlobParts<'_>, KeystoreError> {
    if blob.len() < 4 {
        return Err(KeystoreError::InvalidCiphertext);
    }
    if blob[..4] == MAGIC {
        // Argon2 layout: magic(4) || version(1) || m(4) || t(4) || p(1) || salt(16) || nonce(12) || ct
        // Parse/validate the header first (version + KDF bounds) and only then
        // slice the fixed-size fields.
        let (version, _params) = parse_header(blob)?;
        if blob.len() < ARGON_PREFIX_LEN {
            return Err(KeystoreError::InvalidCiphertext);
        }
        let salt = &blob[ARGON_HEADER_LEN..ARGON_HEADER_LEN + ARGON2_SALT_LEN];
        let nonce = &blob[ARGON_HEADER_LEN + ARGON2_SALT_LEN..ARGON_PREFIX_LEN];
        let ciphertext = &blob[ARGON_PREFIX_LEN..];
        Ok(BlobParts {
            version,
            header: &blob[..ARGON_HEADER_LEN],
            salt,
            nonce,
            ciphertext,
        })
    } else {
        // Legacy: salt(32) || nonce(12) || ct
        if blob.len() < LEGACY_HKDF_PREFIX_LEN {
            return Err(KeystoreError::InvalidCiphertext);
        }
        Ok(BlobParts {
            version: 0,
            header: &[],
            salt: &blob[0..32],
            nonce: &blob[32..LEGACY_HKDF_PREFIX_LEN],
            ciphertext: &blob[LEGACY_HKDF_PREFIX_LEN..],
        })
    }
}

/// Encode the 14-byte Argon2 header (`MAGIC || version || m || t || p`).
fn encode_header(version: u8, p: &ArgonParams) -> Result<[u8; ARGON_HEADER_LEN], KeystoreError> {
    if p.p_cost > u8::MAX as u32 {
        return Err(KeystoreError::Crypto(format!(
            "Argon2 p_cost {} exceeds the format limit of {}",
            p.p_cost,
            u8::MAX
        )));
    }
    let mut out = [0u8; ARGON_HEADER_LEN];
    out[0..4].copy_from_slice(&MAGIC);
    out[4] = version;
    out[5..9].copy_from_slice(&p.m_cost.to_le_bytes());
    out[9..13].copy_from_slice(&p.t_cost.to_le_bytes());
    out[13] = p.p_cost as u8;
    Ok(out)
}

/// Parse + validate an Argon2 header from a blob starting with `MAGIC`.
///
/// Rejects unsupported version bytes and out-of-range KDF parameters before
/// any slicing/slicing panic or KDF allocation can happen.
fn parse_header(blob: &[u8]) -> Result<(u8, ArgonParams), KeystoreError> {
    if blob.len() < ARGON_HEADER_LEN || blob[..4] != MAGIC {
        return Err(KeystoreError::InvalidCiphertext);
    }
    let version = blob[4];
    if version != KDF_VERSION_ARGON2 && version != KDF_VERSION_ARGON2_V2 {
        return Err(KeystoreError::InvalidCiphertext);
    }
    // offsets: magic(4) version(1) m(4) t(4) p(1)
    let m_cost = u32::from_le_bytes([blob[5], blob[6], blob[7], blob[8]]);
    let t_cost = u32::from_le_bytes([blob[9], blob[10], blob[11], blob[12]]);
    let p_cost = u32::from(blob[13]);
    let params = ArgonParams {
        m_cost,
        t_cost,
        p_cost,
    };
    validate_argon_params(&params)?;
    Ok((version, params))
}

/// Parse the argon2 params from a v2/v3 blob (magic must already be confirmed).
#[cfg(test)]
fn parse_v2_params(blob: &[u8]) -> Result<ArgonParams, KeystoreError> {
    parse_header(blob).map(|(_, params)| params)
}

/// Effective AES-GCM AAD: v3 binds the 14-byte header ahead of caller AAD;
/// v2 and legacy blobs keep caller AAD only (their format predates binding).
fn aad_with_header(version: u8, header: &[u8], aad: &[u8]) -> Vec<u8> {
    if version == KDF_VERSION_ARGON2 {
        let mut out = Vec::with_capacity(header.len() + aad.len());
        out.extend_from_slice(header);
        out.extend_from_slice(aad);
        out
    } else {
        aad.to_vec()
    }
}

/// Serialize an Argon2 blob: header || salt || nonce || ciphertext.
fn serialize_blob(
    header: &[u8; ARGON_HEADER_LEN],
    salt: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    if salt.len() != ARGON2_SALT_LEN || nonce.len() != 12 {
        return Err(KeystoreError::InvalidCiphertext);
    }
    let mut out = Vec::with_capacity(ARGON_HEADER_LEN + salt.len() + nonce.len() + ct.len());
    out.extend_from_slice(header);
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ct);
    Ok(out)
}

/// Encrypt with Argon2id using an explicit format version (v2 fixture support).
fn encrypt_argon2_with_version(
    password: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    version: u8,
) -> Result<Vec<u8>, KeystoreError> {
    if version != KDF_VERSION_ARGON2 && version != KDF_VERSION_ARGON2_V2 {
        return Err(KeystoreError::InvalidCiphertext);
    }
    let argon = ArgonParams::default();
    validate_argon_params(&argon)?;
    let mut salt = [0u8; ARGON2_SALT_LEN];
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce_bytes);

    let header = encode_header(version, &argon)?;
    let key = derive_key_argon2(password, &salt, &argon)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| KeystoreError::Crypto(format!("AES-GCM init: {e}")))?;

    let effective_aad = aad_with_header(version, &header, aad);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &effective_aad,
            },
        )
        .map_err(|e| KeystoreError::Crypto(format!("encryption failed: {e}")))?;

    serialize_blob(&header, &salt, &nonce_bytes, &ciphertext)
}

/// One-shot encrypt with a password (Argon2id KDF, v3 with header-bound AAD).
pub fn encrypt_with_password(
    password: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    encrypt_argon2_with_version(password, plaintext, aad, KDF_VERSION_ARGON2)
}

/// Returns true iff the blob is a complete Argon2id envelope with the `GBKF`
/// magic and a supported version byte (2 = legacy no-header-AAD, 3 = current
/// header-bound AAD).
///
/// The check parses and validates the full 14-byte header (magic, exact
/// version, Argon2 bounds) and requires the salt/nonce prefix to be present, so
/// a bare `GBKF` prefix, a truncated header, or an unknown version byte is not
/// mistaken for a v2/v3 envelope.
pub fn has_v2_magic(blob: &[u8]) -> bool {
    if blob.len() < ARGON_PREFIX_LEN {
        return false;
    }
    parse_header(blob).is_ok()
}

/// Re-seal an existing sealed blob with Argon2id (v2).
///
/// Decrypts `sealed` with `password` (auto-detecting legacy HKDF vs v2) and
/// encrypts the recovered plaintext with the current v2 format, so the result
/// always starts with the `GBKF` magic. Used by the legacy-envelope migration.
pub fn reseal_with_password(
    password: &[u8],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    let plaintext = zeroize::Zeroizing::new(decrypt_with_password(password, sealed, aad)?);
    encrypt_with_password(password, &plaintext, aad)
}

/// Emit a pre-v2 legacy blob: `salt(32) || nonce(12) || ciphertext` sealed
/// under the fast HKDF-SHA256 key derivation (no magic prefix).
///
/// **Test fixtures only.** This exists solely so tests can build legacy
/// envelopes to exercise the re-seal migration; it must never be used for new
/// seals. New seals always go through [`encrypt_with_password`] (Argon2id).
///
/// Kept `pub` (not `#[cfg(test)]`/`pub(crate)`) because integration tests in
/// `vault-core/tests` build legacy fixtures with it; `#[doc(hidden)]` keeps it
/// off the supported API surface.
#[doc(hidden)]
pub fn encrypt_with_password_legacy_hkdf(
    password: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce_bytes);

    let key = derive_key_hkdf(password, &salt);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| KeystoreError::Crypto(format!("AES-GCM init: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| KeystoreError::Crypto(format!("encryption failed: {e}")))?;

    let mut out = Vec::with_capacity(44 + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// One-shot decrypt with a password (auto-detects Argon2id v3/v2 vs legacy HKDF).
///
/// * v3 (`GBKF`, version 3): header is validated and bound into the AAD.
/// * v2 (`GBKF`, version 2): legacy Argon2id without header binding (`caller_aad` only).
/// * no magic: pre-v2 HKDF layout (`salt(32) || nonce(12) || ciphertext`), `caller_aad` only.
///
/// Truncated blobs, unknown versions and out-of-range Argon2 parameters return
/// an `Err` before any slicing or KDF memory allocation.
pub fn decrypt_with_password(
    password: &[u8],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    let parts = split_blob(sealed)?;
    let key = match parts.version {
        KDF_VERSION_ARGON2 | KDF_VERSION_ARGON2_V2 => {
            let (_, params) = parse_header(sealed)?;
            derive_key_argon2(password, parts.salt, &params)?
        }
        0 => derive_key_hkdf(password, parts.salt),
        _ => return Err(KeystoreError::InvalidCiphertext),
    };

    let effective_aad = aad_with_header(parts.version, parts.header, aad);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| KeystoreError::Crypto(format!("AES-GCM init: {e}")))?;

    let nonce = Nonce::from_slice(parts.nonce);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: parts.ciphertext,
                aad: &effective_aad,
            },
        )
        .map_err(|_| KeystoreError::InvalidPassword)?;

    Ok(plaintext)
}

// ── Device-key file encryption (raw 32-byte key, no KDF) ──────────────
//
// Used for at-rest encryption of non-secret-but-sensitive files like
// `accounts.json`, which must be readable before the user unlocks with their
// password. The 32-byte device key (keystore.key) is already high-entropy
// random, so no memory-hard KDF is needed. Format:
//   `[MAGIC "GBAF" 4B][version u8=1][nonce 12B][ciphertext ...]`

/// Magic prefix for device-key AES-GCM file blobs.
const FILE_MAGIC: [u8; 4] = *b"GBAF";
const FILE_VERSION: u8 = 1;

/// Encrypt a file payload with a raw 32-byte key (AES-256-GCM).
pub fn encrypt_file_with_key(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| KeystoreError::Crypto(format!("AES-GCM init: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| KeystoreError::Crypto(format!("encryption failed: {e}")))?;

    let mut out = Vec::with_capacity(17 + ciphertext.len());
    out.extend_from_slice(&FILE_MAGIC);
    out.push(FILE_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a device-key encrypted file blob produced by `encrypt_file_with_key`.
///
/// Returns `Ok(None)` if the input is not a device-key blob (e.g. a legacy
/// plaintext file still on disk) — callers may then fall back to reading it
/// as plaintext. Returns `Err` on magic match but wrong key (integrity fail).
pub fn decrypt_file_with_key(
    key: &[u8; 32],
    blob: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>, KeystoreError> {
    if blob.len() < 17 {
        return Ok(None);
    }
    if blob[..4] != FILE_MAGIC {
        return Ok(None); // not a device-key blob → legacy plaintext
    }
    if blob[4] != FILE_VERSION {
        return Err(KeystoreError::InvalidCiphertext);
    }
    let nonce_bytes = &blob[5..17];
    let ciphertext = &blob[17..];
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| KeystoreError::Crypto(format!("AES-GCM init: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| KeystoreError::InvalidPassword)?;
    Ok(Some(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_device_key_file_encrypt_decrypt_roundtrip() {
        let key = [0x77u8; 32];
        let payload = br#"{"accounts":[]}"#;
        let aad = b"gullbur-accounts";

        let blob = encrypt_file_with_key(&key, payload, aad).expect("test invariant");
        assert_eq!(&blob[..4], &FILE_MAGIC);
        assert_eq!(blob[4], FILE_VERSION);

        let decrypted = decrypt_file_with_key(&key, &blob, aad)
            .expect("test invariant")
            .expect("should decrypt");
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_device_key_wrong_key_fails() {
        let key = [0x11u8; 32];
        let blob = encrypt_file_with_key(&key, b"data", b"aad").expect("test invariant");
        let wrong = decrypt_file_with_key(&[0x22u8; 32], &blob, b"aad");
        // Magic matches → must be Err (integrity failure), not None.
        assert!(wrong.is_err(), "wrong key on a GBAF blob must fail");
    }

    #[test]
    fn test_device_key_empty_or_legacy_returns_none() {
        let key = [0x33u8; 32];
        // Legacy plaintext (no magic) → Ok(None)
        let legacy = b"[\"plaintext json\"]";
        let r = decrypt_file_with_key(&key, legacy, b"aad").expect("test invariant");
        assert!(r.is_none(), "legacy file must be reported as None");
    }

    #[test]
    fn test_seal_open_roundtrip() {
        let mut vault = Vault::new();
        let password = b"correct-horse-battery-staple";
        let data = b"sensitive key material";
        let aad = b"wallet-context";

        let sealed = vault.seal(password, data, aad).expect("test invariant");
        assert!(vault.is_unlocked());

        vault.lock(password).expect("test invariant");
        assert!(!vault.is_unlocked());

        // Open should fail when locked
        let sealed_copy = sealed.clone();
        let result = vault.open(&sealed_copy, aad);
        assert!(result.is_err());

        // Unlock and open
        vault.unlock(password).expect("test invariant");
        assert!(vault.is_unlocked());

        let decrypted = vault.open(&sealed, aad).expect("test invariant");
        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_one_shot_encrypt_decrypt() {
        let password = b"my-secret-password";
        let plaintext = b"wallet-private-key-data";
        let aad = b"application-context";

        let sealed = encrypt_with_password(password, plaintext, aad).expect("test invariant");
        let decrypted = decrypt_with_password(password, &sealed, aad).expect("test invariant");
        assert_eq!(decrypted, plaintext);

        let wrong = decrypt_with_password(b"wrong-password", &sealed, aad);
        assert!(wrong.is_err());
    }

    #[test]
    fn test_tampered_ciphertext() {
        let password = b"password";
        let plaintext = b"data";
        let aad = b"ctx";

        let mut sealed = encrypt_with_password(password, plaintext, aad).expect("test invariant");
        if let Some(last) = sealed.last_mut() {
            *last ^= 0xff;
        }

        let result = decrypt_with_password(password, &sealed, aad);
        assert!(result.is_err());
    }

    #[test]
    fn test_v2_blob_has_magic_and_self_describing_params() {
        let sealed = encrypt_with_password(b"pw", b"payload", b"aad").expect("test invariant");
        assert_eq!(&sealed[..4], &MAGIC, "v2 blob must carry GBKF magic");
        assert_eq!(sealed[4], KDF_VERSION_ARGON2);
        let params = parse_v2_params(&sealed).expect("test invariant");
        assert_eq!(params.m_cost, ARGON2_M_COST);
        assert_eq!(params.t_cost, ARGON2_T_COST);
        // salt + nonce + ciphertext present after header
        assert!(sealed.len() > 42);
    }

    #[test]
    fn test_decrypt_legacy_hkdf_format_still_works() {
        // Simulate a legacy pre-upgrade blob: salt(32) || nonce(12) || ct,
        // encrypted under the old HKDF derivation.
        let password = b"legacy-vault-password";
        let plaintext = b"old persisted seed";
        let aad = b"vault-seed";

        let mut salt = [0u8; 32];
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce_bytes);

        let key = derive_key_hkdf(password, &salt);
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("test invariant");
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("test invariant");

        let mut legacy = Vec::new();
        legacy.extend_from_slice(&salt);
        legacy.extend_from_slice(&nonce_bytes);
        legacy.extend_from_slice(&ct);

        let decrypted = decrypt_with_password(password, &legacy, aad).expect("legacy decrypt");
        assert_eq!(
            decrypted, plaintext,
            "legacy HKDF blob must remain decryptable"
        );

        // Wrong password must still fail on legacy format.
        assert!(decrypt_with_password(b"wrong", &legacy, aad).is_err());
    }

    #[test]
    fn test_has_v2_magic() {
        let v2 = encrypt_with_password(b"pw", b"payload", b"aad").expect("test invariant");
        assert!(has_v2_magic(&v2), "v2 blob must be recognised by magic");
        let legacy =
            encrypt_with_password_legacy_hkdf(b"pw", b"payload", b"aad").expect("test invariant");
        assert!(
            !has_v2_magic(&legacy),
            "legacy blob must not carry the v2 magic"
        );
        assert!(!has_v2_magic(b""));
        assert!(!has_v2_magic(b"GBK"));
    }

    #[test]
    fn test_has_v2_magic_checks_version_and_full_header() {
        let password = b"pw";
        let aad = b"aad";
        let v2 = encrypt_argon2_with_version(password, b"payload", aad, KDF_VERSION_ARGON2_V2)
            .expect("v2 fixture");
        let v3 = encrypt_with_password(password, b"payload", aad).expect("v3 blob");
        assert_eq!(v3[4], KDF_VERSION_ARGON2);
        assert!(has_v2_magic(&v2), "version 2 envelope is recognised");
        assert!(has_v2_magic(&v3), "version 3 envelope is recognised");

        // Bare magic, truncated prefixes and unknown versions must not match.
        assert!(!has_v2_magic(&v3[..4]), "bare GBKF magic must not match");
        assert!(!has_v2_magic(&v3[..10]), "truncated header must not match");
        assert!(!has_v2_magic(&v3[..ARGON_PREFIX_LEN - 1]));
        for version in [0u8, 1, 4, 255] {
            let mut bad = v3.clone();
            bad[4] = version;
            assert!(
                !has_v2_magic(&bad),
                "unknown envelope version {version} must not match"
            );
        }
        // Invalid Argon2 bounds also fail the envelope check.
        let mut bad_params = v3.clone();
        bad_params[5..9].copy_from_slice(&0u32.to_le_bytes());
        assert!(!has_v2_magic(&bad_params));
    }

    #[test]
    fn test_v2_to_v3_reseal_binds_header_in_aad() {
        let password = b"v2-to-v3-password";
        let plaintext = b"legacy v2 payload";
        let aad = b"vault-seed";
        let v2 = encrypt_argon2_with_version(password, plaintext, aad, KDF_VERSION_ARGON2_V2)
            .expect("v2 fixture");
        assert_eq!(v2[4], KDF_VERSION_ARGON2_V2);
        assert_eq!(
            decrypt_with_password(password, &v2, aad).expect("v2 decrypt"),
            plaintext
        );

        // Re-sealing the v2 blob upgrades it to v3 with the header-bound AAD.
        let v3 = reseal_with_password(password, &v2, aad).expect("v2->v3 reseal");
        assert_eq!(v3[4], KDF_VERSION_ARGON2, "reseal must emit v3");
        assert!(has_v2_magic(&v3));
        assert_eq!(
            decrypt_with_password(password, &v3, aad).expect("v3 decrypt"),
            plaintext
        );

        // v3 authenticates the header: relabelling it as v2 (caller-AAD only)
        // must fail authentication even though the KDF params are unchanged.
        let mut downgraded = v3.clone();
        downgraded[4] = KDF_VERSION_ARGON2_V2;
        assert!(
            decrypt_with_password(password, &downgraded, aad).is_err(),
            "v3 ciphertext must be bound to the v3 header AAD"
        );
    }

    #[test]
    fn test_encrypt_legacy_hkdf_fixture_roundtrips_through_auto_detect() {
        let password = b"legacy-fixture-password";
        let plaintext = b"legacy fixture payload";
        let aad = b"vault-seed";
        let legacy = encrypt_with_password_legacy_hkdf(password, plaintext, aad)
            .expect("legacy fixture seal");
        assert!(!has_v2_magic(&legacy));
        assert_eq!(
            decrypt_with_password(password, &legacy, aad).expect("auto-detect legacy decrypt"),
            plaintext
        );
        assert!(decrypt_with_password(b"wrong", &legacy, aad).is_err());
    }

    #[test]
    fn test_reseal_with_password_upgrades_legacy_blob() {
        let password = b"reseal-password";
        let plaintext = b"seed material to preserve";
        let aad = b"vault-seed";
        let legacy = encrypt_with_password_legacy_hkdf(password, plaintext, aad)
            .expect("legacy fixture seal");
        assert!(!has_v2_magic(&legacy));

        let resealed = reseal_with_password(password, &legacy, aad).expect("reseal");
        assert!(has_v2_magic(&resealed), "resealed blob must be v2/GBKF");
        assert_ne!(resealed, legacy, "reseal must produce a fresh blob");
        assert_eq!(
            decrypt_with_password(password, &resealed, aad).expect("v2 decrypt"),
            plaintext,
            "resealed blob must decrypt to the same plaintext"
        );
    }

    #[test]
    fn test_reseal_with_password_keeps_v2_blob_v2() {
        let password = b"reseal-v2-password";
        let plaintext = b"already argon2-sealed payload";
        let aad = b"vault-seed";
        let v2 = encrypt_with_password(password, plaintext, aad).expect("v2 seal");
        let resealed = reseal_with_password(password, &v2, aad).expect("reseal v2");
        assert!(has_v2_magic(&resealed));
        assert_eq!(
            decrypt_with_password(password, &resealed, aad).expect("v2 decrypt"),
            plaintext
        );
    }

    #[test]
    fn test_reseal_with_password_refuses_undecryptable_blob() {
        let password = b"correct-password";
        let aad = b"vault-seed";
        let legacy = encrypt_with_password_legacy_hkdf(b"other-password", b"payload", aad)
            .expect("legacy fixture seal");
        assert!(reseal_with_password(password, &legacy, aad).is_err());
        assert!(reseal_with_password(password, b"not a blob", aad).is_err());
    }

    #[test]
    fn test_argon2_mem_safety() {
        assert!(
            ARGON2_M_COST >= 16 * 1024,
            "m_cost should be at least 16 MiB"
        );
    }

    #[test]
    fn test_truncated_sealed_blob_returns_err_without_panic() {
        let password = b"truncated-secret";
        let aad = b"vault-seed";
        let sealed = encrypt_with_password(password, b"payload", aad).expect("seal");
        // Lengths 0..42 cover every prefix before ciphertext: magic shorter
        // than 4, incomplete header (4..14, including the old OOB 14..30
        // range) and missing salt/nonce. None may panic.
        for len in 0..ARGON_PREFIX_LEN {
            let result = decrypt_with_password(password, &sealed[..len], aad);
            assert!(result.is_err(), "truncated v3 blob len {len} must be Err");
        }
        // Empty ciphertext / truncated tag and one-byte-short ciphertext are
        // also clean errors.
        assert!(decrypt_with_password(password, &sealed[..ARGON_PREFIX_LEN], aad).is_err());
        assert!(decrypt_with_password(password, &sealed[..sealed.len() - 1], aad).is_err());

        // Same for the legacy HKDF layout (salt + nonce prefix).
        let legacy =
            encrypt_with_password_legacy_hkdf(password, b"payload", aad).expect("legacy seal");
        for len in 0..LEGACY_HKDF_PREFIX_LEN {
            assert!(
                decrypt_with_password(password, &legacy[..len], aad).is_err(),
                "truncated legacy blob len {len} must be Err"
            );
        }
        assert!(decrypt_with_password(password, &legacy[..LEGACY_HKDF_PREFIX_LEN], aad).is_err());
    }

    #[test]
    fn test_bad_version_and_out_of_range_kdf_params_are_rejected() {
        let password = b"pw";
        let aad = b"aad";
        let sealed = encrypt_with_password(password, b"payload", aad).expect("seal");

        // Unknown versions must fail before any slicing/KDF work.
        for version in [0u8, 1, 4, 9, 255] {
            let mut bad = sealed.clone();
            bad[4] = version;
            assert!(
                decrypt_with_password(password, &bad, aad).is_err(),
                "version {version} must be rejected"
            );
        }

        // Out-of-range Argon2 parameters are rejected (no huge allocation).
        let cases: [(&str, u32); 3] = [
            ("m_cost zero", 0),
            ("m_cost above max", ARGON2_M_COST_MAX + 1),
            ("m_cost huge", u32::MAX),
        ];
        for (label, m_cost) in cases {
            let mut bad = sealed.clone();
            bad[5..9].copy_from_slice(&m_cost.to_le_bytes());
            match decrypt_with_password(password, &bad, aad) {
                Err(KeystoreError::Crypto(_)) => {}
                other => panic!("{label}: expected Crypto error, got {other:?}"),
            }
        }
        for t_cost in [0u32, ARGON2_T_COST_MAX + 1] {
            let mut bad = sealed.clone();
            bad[9..13].copy_from_slice(&t_cost.to_le_bytes());
            assert!(
                decrypt_with_password(password, &bad, aad).is_err(),
                "t_cost {t_cost} must be rejected"
            );
        }
        for p_cost in [0u8, ARGON2_P_COST_MAX as u8 + 1, 255] {
            let mut bad = sealed.clone();
            bad[13] = p_cost;
            assert!(
                decrypt_with_password(password, &bad, aad).is_err(),
                "p_cost {p_cost} must be rejected"
            );
        }

        // A valid-range header mutation still fails (v3 binds the header into
        // AAD and the derived key depends on it).
        let mut tampered = sealed.clone();
        let new_m = (ARGON2_M_COST + 1).to_le_bytes();
        tampered[5..9].copy_from_slice(&new_m);
        assert!(matches!(
            decrypt_with_password(password, &tampered, aad),
            Err(KeystoreError::InvalidPassword)
        ));
    }

    #[test]
    fn test_v2_legacy_argon2_blob_still_decrypts_without_header_aad() {
        let password = b"v2-legacy-password";
        let plaintext = b"old v2 payload";
        let aad = b"vault-seed";
        let v2 = encrypt_argon2_with_version(password, plaintext, aad, KDF_VERSION_ARGON2_V2)
            .expect("v2 fixture");
        assert_eq!(&v2[..4], &MAGIC);
        assert_eq!(v2[4], KDF_VERSION_ARGON2_V2);
        assert_eq!(
            decrypt_with_password(password, &v2, aad).expect("v2 decrypt"),
            plaintext,
            "v2 Argon2id blobs (no header AAD) must remain readable"
        );
        assert!(decrypt_with_password(b"wrong", &v2, aad).is_err());
        // v2 header was not bound into AAD: this is the documented legacy
        // limitation, but the key derivation still fails if params change.
        assert!(decrypt_with_password(password, &v2, b"other-aad").is_err());
    }

    #[test]
    fn test_wrong_password_unlock_fails_and_keeps_vault_locked() {
        let mut vault = Vault::new();
        let password = b"correct password";
        let aad = b"wallet";
        let sealed = vault
            .seal(password, b"secret seed material", aad)
            .expect("seal");
        vault.lock(password).expect("lock");

        let err = vault.unlock(b"wrong password").unwrap_err();
        assert!(matches!(err, KeystoreError::InvalidPassword), "got {err:?}");
        assert!(
            !vault.is_unlocked(),
            "a failed unlock must not mark the vault unlocked"
        );
        assert!(
            vault.open(&sealed, aad).is_err(),
            "open must stay refused while locked"
        );

        vault.unlock(password).expect("correct password unlocks");
        assert!(vault.is_unlocked());
        assert_eq!(
            vault.open(&sealed, aad).expect("open after unlock"),
            b"secret seed material"
        );
    }

    #[test]
    fn test_device_key_file_blob_rejects_unknown_version() {
        let key = [0x55u8; 32];
        let mut blob = encrypt_file_with_key(&key, b"data", b"aad").expect("encrypt");
        blob[4] = 2;
        match decrypt_file_with_key(&key, &blob, b"aad") {
            Err(KeystoreError::InvalidCiphertext) => {}
            other => panic!("expected InvalidCiphertext, got {other:?}"),
        }
    }
}
