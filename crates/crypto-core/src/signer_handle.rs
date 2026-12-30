//! Opaque signer handles.
//!
//! Until now every plugin was handed raw seed bytes and did its own derivation: `sign_transaction(tx,
//! seed, index, network)`. That made the seed reachable from four plugin crates, made derivation a
//! per-plugin decision, and made it impossible to move signing behind a device or a separate process
//! without rewriting all four.
//!
//! A `SignerHandle` inverts that. The plugin says *what* to sign and *which key path* to sign with; the
//! handle decides whether it can, derives internally, and returns only public material — a signature, a
//! public key, or a curve point. There is deliberately no method that returns a secret scalar.
//!
//! The handle is async and fallible: it may refuse, time out, or (for a hostile or buggy
//! implementation) return a signature over a different digest, so callers verify signatures they receive.
//!
//! `LocalSigner` wraps a seed held in this process and zeroizes it on drop. `DeviceSigner` is the seam for
//! hardware signing: it exists, it is constructible, and every operation returns `Unsupported`.

use async_trait::async_trait;
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar as EdScalar;
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{ProjectivePoint, Scalar};
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

/// Why a signer could not satisfy a request.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignerError {
    #[error("key path is not valid for this signer: {0}")]
    InvalidPath(String),
    #[error("the signer refused the request: {0}")]
    Refused(String),
    #[error("the signer did not answer in time")]
    Timeout,
    #[error("this signer cannot do that: {0}")]
    Unsupported(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
}

/// Curve family. The derivation scheme follows from the family, which is why paths are typed rather than
/// free strings: a plugin cannot ask for `m/84'/0'/0'/0/0` on an ed25519 key and get nonsense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFamily {
    /// BIP-32 secp256k1 (BTC, LTC, EVM).
    Secp256k1,
    /// SLIP-10 ed25519 (XMR spends and the Monero view key).
    Ed25519,
    /// Monero (keccak256-based derivation, ed25519 subgroup — not SLIP-10).
    Monero,
}

/// A derivation path plus the curve it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPath {
    family: KeyFamily,
    /// BIP-32 child numbers, hardened entries carry `1 << 31`.
    components: Vec<u32>,
    /// SLIP-10 index for ed25519 keys.
    index: u32,
}

impl KeyPath {
    /// BIP-84 native SegWit: `m/84'/{coin_type}'/0'/0/{account}`.
    pub fn bip84(coin_type: u32, account: u32) -> Self {
        Self {
            family: KeyFamily::Secp256k1,
            components: vec![
                84 | (1 << 31),
                coin_type | (1 << 31),
                0 | (1 << 31),
                0,
                account,
            ],
            index: account,
        }
    }

    /// BIP-44 Ethereum: `m/44'/60'/0'/0/{account}`.
    pub fn bip44_evm(account: u32) -> Self {
        Self {
            family: KeyFamily::Secp256k1,
            components: vec![44 | (1 << 31), 60 | (1 << 31), 0 | (1 << 31), 0, account],
            index: account,
        }
    }

    /// SLIP-10 ed25519 key at `index`.
    pub fn ed25519(index: u32) -> Self {
        Self {
            family: KeyFamily::Ed25519,
            components: Vec::new(),
            index,
        }
    }

    /// Monero account key at `index`:
    /// spend = keccak256(derive_bip44_xmr_entropy(seed, index) ‖ varint(0)) mod l,
    /// view  = keccak256(spend) mod l (`sc_reduce32(hash(spend))`, no cofactor scaling).
    pub fn monero(index: u32) -> Self {
        Self {
            family: KeyFamily::Monero,
            components: Vec::new(),
            index,
        }
    }

    pub fn family(&self) -> KeyFamily {
        self.family
    }

    /// Human-readable form, for logs and for the approval sheet — never for parsing back.
    pub fn describe(&self) -> String {
        match self.family {
            KeyFamily::Ed25519 => format!("ed25519/{}", self.index),
            KeyFamily::Monero => format!("monero/{}", self.index),
            KeyFamily::Secp256k1 => {
                let parts: Vec<String> = self
                    .components
                    .iter()
                    .map(|c| {
                        if c & (1 << 31) != 0 {
                            format!("{}'", c & !(1 << 31))
                        } else {
                            c.to_string()
                        }
                    })
                    .collect();
                format!("m/{}", parts.join("/"))
            }
        }
    }
}

/// A signature plus the recovery id when the curve has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// 64-byte `r‖s` for ECDSA, 64-byte signature for ed25519.
    pub bytes: Vec<u8>,
    /// 0..=3 for secp256k1 ECDSA; `None` for ed25519.
    pub recovery: Option<u8>,
}

/// Monero public key material at a `KeyPath::monero` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoneroKeys {
    /// 32-byte compressed ed25519 public spend key.
    pub spend: [u8; 32],
    /// 32-byte compressed ed25519 public view key.
    pub view: [u8; 32],
}

/// Real-output descriptor for one CLSAG input.
///
/// With this present the signer treats `ring_keys[signer_index]` as the one-time output key
/// `K = tweak·G + B`, opens `ring_commitments[signer_index]` with `mask`/`amount`, and signs
/// with the one-time secret `x = b + tweak` instead of the legacy zero-amount placeholder.
#[derive(Clone, PartialEq, Eq)]
pub struct MoneroClsagOutput {
    /// `Hs(der ‖ varint(index))`: the scalar the one-time output key was built with.
    pub tweak: [u8; 32],
    /// Output amount in atomic units.
    pub amount: u64,
    /// Commitment mask `r` such that `ring_commitments[signer_index] == r·G + amount·H`.
    pub mask: [u8; 32],
}

impl fmt::Debug for MoneroClsagOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `mask` is secret randomness and `tweak` is key-derivation material;
        // never render either in logs or error messages.
        f.debug_struct("MoneroClsagOutput")
            .field("tweak", &"<redacted>")
            .field("amount", &self.amount)
            .field("mask", &"<redacted>")
            .finish()
    }
}

/// One CLSAG input: the ring the signer sits in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoneroClsagInput {
    /// Ring members' public keys (32-byte compressed ed25519 points), in ring order.
    pub ring_keys: Vec<[u8; 32]>,
    /// Ring members' commitments (32-byte compressed points), same order.
    pub ring_commitments: Vec<[u8; 32]>,
    /// Ring member offsets passed through to the decoy context.
    pub offsets: Vec<u64>,
    /// Index in the ring that belongs to this signer.
    pub signer_index: u8,
    /// Real-output commitment opening for this input. `None` selects the legacy zero-amount
    /// placeholder path (plain spend key in the ring slot, `8·b·G` commitment); `Some` signs a
    /// real one-time output key.
    pub output: Option<MoneroClsagOutput>,
}

/// One CLSAG signature produced by the handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoneroClsagSignature {
    /// First challenge in the ring (32-byte scalar, little-endian).
    pub c1: [u8; 32],
    /// Per-member responses (32-byte scalars, little-endian).
    pub s: Vec<[u8; 32]>,
    /// `D` component of the signature (32-byte compressed point).
    pub d: [u8; 32],
    /// Key image `I = x·H_p(P)` (32-byte compressed point).
    pub key_image: [u8; 32],
    /// Pseudo-output commitment (32-byte compressed point).
    pub pseudo_out: [u8; 32],
}

/// What a plugin is allowed to ask a signer for.
#[async_trait]
pub trait SignerHandle: Send + Sync {
    /// The compressed public key (secp256k1) or 32-byte public key (ed25519) at `path`.
    async fn derive_public(&self, path: &KeyPath) -> Result<Vec<u8>, SignerError>;

    /// Sign a 32-byte digest. ECDSA is deterministic (RFC 6979); ed25519 signs `digest` as the message.
    async fn sign(&self, path: &KeyPath, digest: &[u8]) -> Result<Signature, SignerError>;

    /// `r·G` for a fresh random nonce `r` bound to `(path, label)`, as a compressed point.
    ///
    /// The nonce is drawn from `OsRng` (never derived from the seed) and stored single-use under
    /// `(path, label)`: at most one matching [`response`](Self::response) can consume it. A repeated
    /// `commitment` call with the same `(path, label)` replaces the pending nonce with a new random
    /// one, so two commitments for the same label are independent and no response oracle exists.
    async fn commitment(&self, path: &KeyPath, label: &str) -> Result<[u8; 33], SignerError>;

    /// `r + c·a` in the scalar field, where `a` is the key at `path` and `r` is the single-use
    /// nonce created by the preceding [`commitment`](Self::commitment) for `(path, label)`.
    ///
    /// The nonce is atomically removed and zeroized on first use; a second `response` for the same
    /// `(path, label)` (or one with no prior commitment) is refused. This prevents the two-challenge
    /// nonce-reuse attack `s1 - s2 = (c1 - c2)·a`.
    async fn response(
        &self,
        path: &KeyPath,
        challenge: &[u8; 32],
        label: &str,
    ) -> Result<[u8; 32], SignerError>;

    /// `a·P` for the key at `path` and a caller-supplied point. Used for key images.
    ///
    /// `label` is informational only; this operation consumes no nonce.
    async fn mul_point(
        &self,
        path: &KeyPath,
        point: &[u8; 33],
        label: &str,
    ) -> Result<[u8; 33], SignerError>;

    /// Monero public keys (public spend + public view key) at a `KeyPath::monero` path.
    async fn monero_keys(&self, _path: &KeyPath) -> Result<MoneroKeys, SignerError> {
        Err(SignerError::Unsupported(
            "this signer cannot derive Monero keys".into(),
        ))
    }

    /// The Monero view secret (32 bytes) at a `KeyPath::monero` path — a **view-only**
    /// credential: it reveals incoming transactions and balances, never a spend.
    ///
    /// It exists so the wallet-rpc balance/history path can open a watch-only wallet
    /// (`generate_from_keys` with the view key and no spend key). Any other caller
    /// of this method is a bug: the spend scalar has no accessor at all.
    async fn monero_view_key(&self, _path: &KeyPath) -> Result<[u8; 32], SignerError> {
        Err(SignerError::Unsupported(
            "this signer cannot derive the Monero view key".into(),
        ))
    }

    /// Key image `(b + tweak)·H_p(one_time_key)` for the one-time output key `K = tweak·G + B`
    /// at a `KeyPath::monero` path. The transaction builder needs `vin.k_image` before the
    /// sighash is known; the spend scalar `b` remains inside the handle.
    async fn monero_key_image(
        &self,
        _path: &KeyPath,
        _tweak: [u8; 32],
        _one_time_key: [u8; 32],
    ) -> Result<[u8; 32], SignerError> {
        Err(SignerError::Unsupported(
            "this signer cannot compute Monero key images".into(),
        ))
    }

    /// Sign a whole list of Monero CLSAG inputs with the spend key at `path`.
    ///
    /// Each input's `output` selects the signing model: `None` keeps the legacy zero-amount
    /// placeholder (plain spend key in the ring slot, `8·b·G` commitment); `Some` signs a real
    /// one-time output key `K = tweak·G + B` with `x = b + tweak`, opens the ring commitment
    /// with the supplied mask/amount and returns `key_image = x·Hp(K)`.
    ///
    /// All inputs are signed in one call because the mask of the last input balances
    /// `sum_outputs` against the masks of the earlier ones; signing inputs one at a time would
    /// not satisfy the RingCT balance equation. The spend scalar never leaves the handle: the
    /// caller supplies only public ring members, offsets, the sum of output masks and the
    /// sighash.
    async fn monero_clsag_sign(
        &self,
        _path: &KeyPath,
        _inputs: &[MoneroClsagInput],
        _sum_outputs: [u8; 32],
        _message: [u8; 32],
    ) -> Result<Vec<MoneroClsagSignature>, SignerError> {
        Err(SignerError::Unsupported(
            "this signer cannot sign Monero transactions".into(),
        ))
    }
}

/// Maximum number of pending single-use nonces held by [`LocalSigner`].
///
/// A plugin that calls `commitment` without ever calling `response` must not be
/// able to grow the signer's memory without bound; the oldest entry (insertion
/// order) is evicted once the cap is reached.
const MAX_PENDING_COMMITMENTS: usize = 256;
/// Maximum accepted length (bytes) of a commitment/response label.
const MAX_NONCE_LABEL_LEN: usize = 64;

/// Bounded pending-nonce table: a map for O(1) consumption plus insertion
/// order for FIFO eviction when the cap is reached.
struct NonceTable {
    map: HashMap<(String, String), Zeroizing<[u8; 32]>>,
    order: std::collections::VecDeque<(String, String)>,
}

impl NonceTable {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    /// Test-only view of the table size (production code never reads it).
    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }

    fn insert(&mut self, key: (String, String), value: Zeroizing<[u8; 32]>) {
        if !self.map.contains_key(&key) {
            while self.map.len() >= MAX_PENDING_COMMITMENTS {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.map.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        // Replacing an existing entry drops (and zeroizes) the old value.
        self.map.insert(key, value);
    }

    fn remove(&mut self, key: &(String, String)) -> Option<Zeroizing<[u8; 32]>> {
        let removed = self.map.remove(key);
        if removed.is_some()
            && let Some(pos) = self.order.iter().position(|entry| entry == key)
        {
            self.order.remove(pos);
        }
        removed
    }
}

/// A signer backed by a seed held in this process.
pub struct LocalSigner {
    seed: Zeroizing<Vec<u8>>,
    /// Single-use random nonces created by `commitment`, keyed by `(path, label)`
    /// and capped at [`MAX_PENDING_COMMITMENTS`]. Values are raw little-endian
    /// scalar bytes wrapped in `Zeroizing` so removing or overwriting an entry
    /// wipes the nonce.
    nonces: Mutex<NonceTable>,
}

impl fmt::Debug for LocalSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never render the seed, not even its length.
        f.write_str("LocalSigner(<seed redacted>)")
    }
}

impl Drop for LocalSigner {
    fn drop(&mut self) {
        self.seed.zeroize();
        if let Ok(mut table) = self.nonces.lock() {
            table.order.clear();
            for (_, value) in table.map.drain() {
                let mut bytes = *value;
                bytes.zeroize();
            }
        }
    }
}

impl LocalSigner {
    pub fn new(seed: impl Into<Vec<u8>>) -> Self {
        Self {
            seed: Zeroizing::new(seed.into()),
            nonces: Mutex::new(NonceTable::new()),
        }
    }

    /// Reject empty or oversized nonce labels with a clear error so a hostile
    /// caller cannot fill the nonce table with unbounded key material.
    fn validate_nonce_label(label: &str) -> Result<(), SignerError> {
        if label.is_empty() {
            return Err(SignerError::Refused("nonce label must not be empty".into()));
        }
        if label.len() > MAX_NONCE_LABEL_LEN {
            return Err(SignerError::Refused(format!(
                "nonce label exceeds {MAX_NONCE_LABEL_LEN} bytes"
            )));
        }
        Ok(())
    }

    /// Derive the secret scalar for `path`. Private on purpose: it never leaves this module.
    fn secret_scalar(&self, path: &KeyPath) -> Result<Scalar, SignerError> {
        match path.family {
            KeyFamily::Secp256k1 => {
                use bip::XPrv;
                let mut child = XPrv::from_seed(self.seed.as_slice())
                    .map_err(|e| SignerError::Crypto(e.to_string()))?;
                for c in &path.components {
                    let hardened = c & (1 << 31) != 0;
                    let number = c & !(1 << 31);
                    let step = bip::ChildNumber::new(number, hardened)
                        .map_err(|e| SignerError::Crypto(e.to_string()))?;
                    child = child
                        .derive_child(step)
                        .map_err(|e| SignerError::Crypto(e.to_string()))?;
                }
                let bytes = Zeroizing::new(child.private_key().to_bytes());
                let mut repr = k256::FieldBytes::default();
                repr.copy_from_slice(&bytes);
                Scalar::from_repr(repr)
                    .into_option()
                    .ok_or_else(|| SignerError::Crypto("derived key is not a valid scalar".into()))
            }
            KeyFamily::Ed25519 => Err(SignerError::InvalidPath(
                "ed25519 keys are not scalars in the secp256k1 field; use sign() or derive_public()"
                    .into(),
            )),
            KeyFamily::Monero => Err(SignerError::InvalidPath(
                "Monero keys are ed25519 scalars, not secp256k1 scalars; use monero_keys() or monero_clsag_sign()".into(),
            )),
        }
    }

    fn ed25519_key(&self, path: &KeyPath) -> Result<ed25519_dalek::SigningKey, SignerError> {
        let bytes = crate::keys::derive_ed25519_secret(&self.seed, path.index)
            .map_err(|e| SignerError::Crypto(e.to_string()))?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
    }

    /// Monero spend scalar for the account at `path`:
    /// `keccak256(derive_bip44_xmr_entropy(seed, index) ‖ varint(0)) mod l`.
    fn monero_spend_scalar(&self, path: &KeyPath) -> Result<EdScalar, SignerError> {
        let seed_512: &[u8; 64] = self.seed.as_slice().try_into().map_err(|_| {
            SignerError::Crypto("Monero derivation needs the 64-byte BIP-39 seed".into())
        })?;
        let entropy = crate::keys::derive_bip44_xmr_entropy(seed_512, path.index)
            .map_err(|e| SignerError::Crypto(e.to_string()))?;
        let mut preimage: Vec<u8> = entropy.to_vec();
        preimage.push(0u8); // varint(0): SpendKey::from_seed(entropy, 0)
        let digest = crate::hash::keccak256(&preimage);
        Ok(EdScalar::from_bytes_mod_order(digest))
    }

    /// Monero view scalar: `keccak256(spend)` reduced mod l (`sc_reduce32(hash(spend))`).
    ///
    /// Monero's `get_account_key` / `generate` derives the view secret as the reduced hash of
    /// the spend secret; it does **not** multiply by `8⁻¹`.
    fn monero_view_scalar(&self, spend: &EdScalar) -> EdScalar {
        let digest = crate::hash::keccak256(&spend.to_bytes());
        EdScalar::from_bytes_mod_order(digest)
    }

    /// Draw a fresh uniform secp256k1 scalar from `OsRng`.
    fn random_secp_scalar() -> Result<Scalar, SignerError> {
        let mut rng = OsRng;
        loop {
            let mut bytes = [0u8; 32];
            rng.try_fill_bytes(&mut bytes)
                .map_err(|e| SignerError::Crypto(format!("OsRng failed: {e}")))?;
            if let Some(scalar) = Scalar::from_repr(bytes.into()).into_option() {
                return Ok(scalar);
            }
        }
    }

    /// Key used to bind a pending nonce to a path and caller label.
    fn nonce_key(path: &KeyPath, label: &str) -> (String, String) {
        (path.describe(), label.to_string())
    }

    /// Parse a caller-supplied ed25519 scalar field (tweak/mask/sum_outputs)
    /// requiring canonical little-endian encoding; silently reducing a
    /// non-canonical value would let two distinct encodings name the same
    /// scalar and break transcript/signature binding.
    fn parse_canonical_scalar(bytes: [u8; 32], field: &str) -> Result<EdScalar, SignerError> {
        EdScalar::from_canonical_bytes(bytes)
            .into_option()
            .ok_or_else(|| SignerError::Refused(format!("{field} is not a canonical scalar")))
    }
}

#[async_trait]
impl SignerHandle for LocalSigner {
    async fn derive_public(&self, path: &KeyPath) -> Result<Vec<u8>, SignerError> {
        match path.family {
            KeyFamily::Secp256k1 => {
                let a = self.secret_scalar(path)?;
                let point = (ProjectivePoint::GENERATOR * a).to_affine();
                Ok(point.to_sec1_point(true).as_bytes().to_vec())
            }
            KeyFamily::Ed25519 => {
                let key = self.ed25519_key(path)?;
                Ok(key.verifying_key().as_bytes().to_vec())
            }
            KeyFamily::Monero => Err(SignerError::InvalidPath(
                "use monero_keys() for Monero keys".into(),
            )),
        }
    }

    async fn sign(&self, path: &KeyPath, digest: &[u8]) -> Result<Signature, SignerError> {
        match path.family {
            KeyFamily::Secp256k1 => {
                let a = self.secret_scalar(path)?;
                let signing_key = k256::ecdsa::SigningKey::from_bytes(&a.to_bytes())
                    .map_err(|e| SignerError::Crypto(e.to_string()))?;
                let prehash = if digest.len() == 32 {
                    digest.to_vec()
                } else {
                    use sha2::{Digest, Sha256};
                    Sha256::digest(digest).to_vec()
                };
                let (sig, recid) = signing_key.sign_prehash_recoverable(&prehash);
                Ok(Signature {
                    bytes: sig.to_bytes().to_vec(),
                    recovery: Some(recid.to_byte()),
                })
            }
            KeyFamily::Ed25519 => {
                use ed25519_dalek::Signer as _;
                let key = self.ed25519_key(path)?;
                let sig = key.sign(digest);
                Ok(Signature {
                    bytes: sig.to_bytes().to_vec(),
                    recovery: None,
                })
            }
            KeyFamily::Monero => Err(SignerError::InvalidPath(
                "Monero signing goes through monero_clsag_sign()".into(),
            )),
        }
    }

    async fn commitment(&self, path: &KeyPath, label: &str) -> Result<[u8; 33], SignerError> {
        if path.family != KeyFamily::Secp256k1 {
            return Err(SignerError::Unsupported(
                "ring signatures are secp256k1 constructions in this wallet".into(),
            ));
        }
        Self::validate_nonce_label(label)?;
        let r = Self::random_secp_scalar()?;
        let point = (ProjectivePoint::GENERATOR * r).to_affine();
        let encoded = point.to_sec1_point(true);
        let mut out = [0u8; 33];
        out.copy_from_slice(encoded.as_bytes());

        // Store the nonce single-use. Replacing an entry drops (and zeroizes)
        // the previous pending nonce, so repeated calls cannot reuse one; the
        // table is capped and evicts the oldest entry (FIFO) when full.
        let mut nonces = self
            .nonces
            .lock()
            .map_err(|_| SignerError::Crypto("nonce table lock poisoned".into()))?;
        let mut nonce_bytes = [0u8; 32];
        nonce_bytes.copy_from_slice(&r.to_bytes());
        nonces.insert(Self::nonce_key(path, label), Zeroizing::new(nonce_bytes));
        Ok(out)
    }

    async fn response(
        &self,
        path: &KeyPath,
        challenge: &[u8; 32],
        label: &str,
    ) -> Result<[u8; 32], SignerError> {
        Self::validate_nonce_label(label)?;
        let a = self.secret_scalar(path)?;
        // Atomically take the pending nonce out of the table (and zeroize it
        // when the `Zeroizing` value is dropped at the end of this function).
        let nonce_bytes = {
            let mut nonces = self
                .nonces
                .lock()
                .map_err(|_| SignerError::Crypto("nonce table lock poisoned".into()))?;
            nonces
                .remove(&Self::nonce_key(path, label))
                .ok_or_else(|| {
                    SignerError::Refused(
                        "nonce label has no pending commitment (unknown or already used)".into(),
                    )
                })?
        };
        let r = Scalar::from_repr((*nonce_bytes).into())
            .into_option()
            .ok_or_else(|| SignerError::Crypto("stored nonce is not a scalar".into()))?;
        let c = Scalar::from_repr((*challenge).into())
            .into_option()
            .ok_or_else(|| SignerError::Crypto("challenge is not a scalar".into()))?;
        let s = r + c * a;
        Ok(s.to_bytes().into())
    }

    async fn mul_point(
        &self,
        path: &KeyPath,
        point: &[u8; 33],
        _label: &str,
    ) -> Result<[u8; 33], SignerError> {
        let a = self.secret_scalar(path)?;
        let mut sec1 = Vec::with_capacity(33);
        sec1.extend_from_slice(point);
        let p = k256::PublicKey::from_sec1_bytes(&sec1)
            .map_err(|e| SignerError::Crypto(e.to_string()))?;
        let q = p.to_projective() * a;
        let encoded = q.to_affine().to_sec1_point(true);
        let mut out = [0u8; 33];
        out.copy_from_slice(encoded.as_bytes());
        Ok(out)
    }

    async fn monero_keys(&self, path: &KeyPath) -> Result<MoneroKeys, SignerError> {
        if path.family() != KeyFamily::Monero {
            return Err(SignerError::InvalidPath(
                "expected a Monero key path (KeyPath::monero)".into(),
            ));
        }
        let spend = self.monero_spend_scalar(path)?;
        let view = self.monero_view_scalar(&spend);
        Ok(MoneroKeys {
            spend: (spend * ED25519_BASEPOINT_POINT).compress().to_bytes(),
            view: (view * ED25519_BASEPOINT_POINT).compress().to_bytes(),
        })
    }

    async fn monero_view_key(&self, path: &KeyPath) -> Result<[u8; 32], SignerError> {
        if path.family() != KeyFamily::Monero {
            return Err(SignerError::InvalidPath(
                "expected a Monero key path (KeyPath::monero)".into(),
            ));
        }
        let spend = self.monero_spend_scalar(path)?;
        Ok(self.monero_view_scalar(&spend).to_bytes())
    }

    async fn monero_key_image(
        &self,
        path: &KeyPath,
        tweak: [u8; 32],
        one_time_key: [u8; 32],
    ) -> Result<[u8; 32], SignerError> {
        if path.family() != KeyFamily::Monero {
            return Err(SignerError::InvalidPath(
                "expected a Monero key path (KeyPath::monero)".into(),
            ));
        }
        let spend = self.monero_spend_scalar(path)?;
        let tweak_scalar = Self::parse_canonical_scalar(tweak, "tweak")?;
        // Only reveal `(b + tweak)·H_p(K)` when `K` really is the one-time key
        // `tweak·G + B` for this account. Without this check a caller could
        // pass an arbitrary `one_time_key` and obtain a `b·H_p(m)` oracle.
        let expected_one_time = (ED25519_BASEPOINT_POINT * tweak_scalar
            + ED25519_BASEPOINT_POINT * spend)
            .compress()
            .to_bytes();
        if expected_one_time != one_time_key {
            return Err(SignerError::Refused(
                "one_time_key does not match tweak·G + spend public key".into(),
            ));
        }
        let x = Zeroizing::new(spend + tweak_scalar);
        Ok((*x * crate::monero::hash_to_point(one_time_key))
            .compress()
            .to_bytes())
    }

    async fn monero_clsag_sign(
        &self,
        path: &KeyPath,
        inputs: &[MoneroClsagInput],
        sum_outputs: [u8; 32],
        message: [u8; 32],
    ) -> Result<Vec<MoneroClsagSignature>, SignerError> {
        use crate::monero::{Clsag, ClsagContext, Commitment, Decoys, hash_to_point};

        if path.family() != KeyFamily::Monero {
            return Err(SignerError::InvalidPath(
                "expected a Monero key path (KeyPath::monero)".into(),
            ));
        }
        if inputs.is_empty() {
            return Err(SignerError::Refused("no CLSAG inputs to sign".into()));
        }

        let spend = self.monero_spend_scalar(path)?;
        let spend_pub = (spend * ED25519_BASEPOINT_POINT).compress().to_bytes();

        let mut clsag_inputs = Vec::with_capacity(inputs.len());
        let mut key_images = Vec::with_capacity(inputs.len());
        for input in inputs {
            let n = input.ring_keys.len();
            if n == 0 || input.ring_commitments.len() != n || input.offsets.len() != n {
                return Err(SignerError::Refused(
                    "ring keys, commitments and offsets must have the same non-zero length".into(),
                ));
            }
            let r = input.signer_index as usize;
            if r >= n {
                return Err(SignerError::Refused(
                    "signer_index is outside the ring".into(),
                ));
            }

            // Real path: the ring slot must hold the one-time output key `K = tweak·G + B` and
            // the signing scalar is `x = b + tweak`, with the real commitment opening. Legacy
            // path (`None`): the zero-amount placeholder signs with `b` against the plain spend
            // key and an `8·b·G` commitment.
            let (x, one_time_key, commitment) = match &input.output {
                None => {
                    if input.ring_keys[r] != spend_pub {
                        return Err(SignerError::Refused(
                            "the ring's signer slot does not hold this signer's public spend key"
                                .into(),
                        ));
                    }
                    let mask = spend * EdScalar::from(8u8);
                    (Zeroizing::new(spend), spend_pub, Commitment::new(mask, 0))
                }
                Some(output) => {
                    let tweak = Self::parse_canonical_scalar(output.tweak, "tweak")?;
                    let one_time_pub =
                        ED25519_BASEPOINT_POINT * tweak + ED25519_BASEPOINT_POINT * spend;
                    let expected = one_time_pub.compress().to_bytes();
                    if input.ring_keys[r] != expected {
                        return Err(SignerError::Refused(
                            "the ring's signer slot does not hold this signer's one-time output key (tweak·G + B)"
                                .into(),
                        ));
                    }
                    let mask = Self::parse_canonical_scalar(output.mask, "mask")?;
                    (
                        Zeroizing::new(spend + tweak),
                        expected,
                        Commitment::new(mask, output.amount),
                    )
                }
            };

            let mut ring = Vec::with_capacity(n);
            for (k, c) in input.ring_keys.iter().zip(&input.ring_commitments) {
                let pk = CompressedEdwardsY(*k).decompress().ok_or_else(|| {
                    SignerError::Crypto("ring key is not a valid ed25519 point".into())
                })?;
                let ck = CompressedEdwardsY(*c).decompress().ok_or_else(|| {
                    SignerError::Crypto("ring commitment is not a valid ed25519 point".into())
                })?;
                ring.push([pk, ck]);
            }
            let decoys = Decoys::new(input.offsets.clone(), input.signer_index, ring)
                .ok_or_else(|| SignerError::Crypto("failed to build the decoy context".into()))?;
            let context = ClsagContext::new(decoys, commitment)
                .map_err(|e| SignerError::Crypto(format!("CLSAG context: {e:?}")))?;
            key_images.push((*x * hash_to_point(one_time_key)).compress().to_bytes());
            clsag_inputs.push((x, context));
        }

        let sum_outputs = Self::parse_canonical_scalar(sum_outputs, "sum_outputs")?;
        let mut rng = rand_core::OsRng;
        let signatures = Clsag::sign(&mut rng, clsag_inputs, sum_outputs, message)
            .map_err(|e| SignerError::Crypto(format!("CLSAG signing failed: {e:?}")))?;

        Ok(signatures
            .iter()
            .zip(key_images)
            .map(|((sig, pseudo_out), key_image)| MoneroClsagSignature {
                c1: sig.c1.to_bytes(),
                s: sig.s.iter().map(|s| s.to_bytes()).collect(),
                d: sig.D.compress().to_bytes(),
                key_image,
                pseudo_out: pseudo_out.compress().to_bytes(),
            })
            .collect())
    }
}

/// The seam for hardware and remote signing. Constructible, and every operation refuses, so callers handle
/// the absence of a device the same way they handle a refusal.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeviceSigner;

#[async_trait]
impl SignerHandle for DeviceSigner {
    async fn derive_public(&self, _path: &KeyPath) -> Result<Vec<u8>, SignerError> {
        Err(SignerError::Unsupported(
            "no hardware device is connected (DeviceSigner is not implemented in this release)"
                .into(),
        ))
    }
    async fn sign(&self, _path: &KeyPath, _digest: &[u8]) -> Result<Signature, SignerError> {
        Err(SignerError::Unsupported(
            "no hardware device is connected (DeviceSigner is not implemented in this release)"
                .into(),
        ))
    }
    async fn commitment(&self, _path: &KeyPath, _label: &str) -> Result<[u8; 33], SignerError> {
        Err(SignerError::Unsupported(
            "no hardware device is connected".into(),
        ))
    }
    async fn response(
        &self,
        _path: &KeyPath,
        _challenge: &[u8; 32],
        _label: &str,
    ) -> Result<[u8; 32], SignerError> {
        Err(SignerError::Unsupported(
            "no hardware device is connected".into(),
        ))
    }
    async fn mul_point(
        &self,
        _path: &KeyPath,
        _point: &[u8; 33],
        _label: &str,
    ) -> Result<[u8; 33], SignerError> {
        Err(SignerError::Unsupported(
            "no hardware device is connected".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monero::Clsag;
    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::traits::Identity;

    /// LocalSigner's futures never yield, so a minimal executor is enough and keeps this crate free of a
    /// runtime dependency.
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        use std::task::{Context, Poll};
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
            std::thread::yield_now();
        }
    }

    fn seed64() -> Vec<u8> {
        (0u8..64).collect()
    }

    #[test]
    fn evm_accounts_are_distinct_and_match_the_legacy_derivation() {
        // The collapse bug this guards against: every account index deriving index 0's key.
        let signer = LocalSigner::new(seed64());
        let key0 = block_on(signer.derive_public(&KeyPath::bip44_evm(0))).expect("key 0");
        let key1 = block_on(signer.derive_public(&KeyPath::bip44_evm(1))).expect("key 1");
        assert_ne!(key0, key1, "account 1 must not reuse account 0's key");

        // Parity with the derivation the EVM plugin has always used, so this change cannot silently
        // move anyone's funds to a different address.
        let mut seed = [0u8; 64];
        seed.copy_from_slice(&seed64());
        let legacy = crate::keys::derive_bip44_eth_key(&seed, 0).expect("legacy derive");
        let expected = legacy.public_key().to_sec1_bytes();
        assert_eq!(key0, expected.to_vec(), "derivation must be unchanged");
    }

    #[test]
    fn bip84_matches_a_manual_bip32_walk() {
        let signer = LocalSigner::new(seed64());
        let got = block_on(signer.derive_public(&KeyPath::bip84(0, 2))).expect("pubkey");

        use bip::{ChildNumber, XPrv};
        let mut child = XPrv::from_seed(seed64().as_slice()).expect("master");
        for step in [
            ChildNumber::new(84, true).unwrap(),
            ChildNumber::new(0, true).unwrap(),
            ChildNumber::new(0, true).unwrap(),
            ChildNumber::new(0, false).unwrap(),
            ChildNumber::new(2, false).unwrap(),
        ] {
            child = child.derive_child(step).unwrap();
        }
        let mut sk = [0u8; 32];
        let priv_bytes = child.private_key().to_bytes();
        sk.copy_from_slice(priv_bytes.as_slice());
        let key = k256::ecdsa::SigningKey::from_bytes(&sk.into()).unwrap();
        assert_eq!(got, key.verifying_key().to_sec1_bytes().to_vec());
    }

    #[test]
    fn ecdsa_signatures_verify_under_the_derived_public_key() {
        let signer = LocalSigner::new(seed64());
        let path = KeyPath::bip84(0, 0);
        let digest = [7u8; 32];
        let sig = block_on(signer.sign(&path, &digest)).expect("sign");
        assert_eq!(sig.bytes.len(), 64);
        assert!(
            sig.recovery.is_some(),
            "secp256k1 ECDSA must carry a recovery id"
        );

        let pubkey = block_on(signer.derive_public(&path)).expect("pubkey");
        let verifier = k256::ecdsa::VerifyingKey::from_sec1_bytes(&pubkey).expect("parse pubkey");
        let parsed = k256::ecdsa::Signature::from_slice(&sig.bytes).expect("parse sig");
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        verifier
            .verify_prehash(&digest, &parsed)
            .expect("signature must verify");
    }

    #[test]
    fn ed25519_parity_and_signature() {
        let signer = LocalSigner::new(seed64());
        let path = KeyPath::ed25519(0);
        let pubkey = block_on(signer.derive_public(&path)).expect("pubkey");

        let legacy = crate::keys::derive_ed25519_key(&seed64(), 0).expect("legacy");
        assert_eq!(
            pubkey, legacy.public_key,
            "ed25519 derivation must be unchanged"
        );

        let msg = b"gullbur enclave";
        let sig = block_on(signer.sign(&path, msg)).expect("sign");
        assert!(sig.recovery.is_none(), "ed25519 has no recovery id");

        use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey};
        let vk = VerifyingKey::from_bytes(&pubkey.as_slice().try_into().unwrap()).expect("vk");
        vk.verify(msg, &EdSignature::from_slice(&sig.bytes).expect("sig"))
            .expect("ed25519 signature must verify");
    }

    /// The ring-response relation `s·G == R + c·A`, computed without the handle ever yielding `a`,
    /// plus the single-use invariant: the same `(path, label)` never yields a reusable nonce.
    #[test]
    fn ring_nonce_is_random_and_single_use() {
        let signer = LocalSigner::new(seed64());
        let path = KeyPath::bip84(0, 0);

        // Two commitments under the same (path, label) must be independent:
        // the old deterministic H(seed‖path‖label) nonce made them identical.
        let r1 = block_on(signer.commitment(&path, "nonce-0")).expect("R1");
        let r2 = block_on(signer.commitment(&path, "nonce-0")).expect("R2");
        assert_ne!(
            r1, r2,
            "nonce commitments must never repeat for the same label"
        );

        // A fresh commitment is stored and can be consumed exactly once.
        let r_point = block_on(signer.commitment(&path, "fresh")).expect("R");
        let a_point = block_on(signer.derive_public(&path)).expect("A");

        let challenge: [u8; 32] = {
            let mut c = [1u8; 32];
            while Scalar::from_repr(c.into()).into_option().is_none() {
                c[31] = c[31].wrapping_add(1);
            }
            c
        };
        let s = block_on(signer.response(&path, &challenge, "fresh")).expect("s");

        let a = k256::PublicKey::from_sec1_bytes(&a_point)
            .unwrap()
            .to_projective();
        let r = k256::PublicKey::from_sec1_bytes(&r_point)
            .unwrap()
            .to_projective();
        let c = Scalar::from_repr(challenge.into()).into_option().unwrap();
        let lhs = ProjectivePoint::GENERATOR * Scalar::from_repr(s.into()).into_option().unwrap();
        let rhs = r + a * c;
        assert_eq!(lhs, rhs, "s·G must equal R + c·A");

        // Second response for the same label is refused (no two-challenge oracle).
        let err = block_on(signer.response(&path, &challenge, "fresh")).unwrap_err();
        assert!(matches!(err, SignerError::Refused(_)), "got {err:?}");

        // Response with no prior commitment is refused too.
        let err = block_on(signer.response(&path, &challenge, "never-committed")).unwrap_err();
        assert!(matches!(err, SignerError::Refused(_)), "got {err:?}");
    }

    #[test]
    fn nonce_table_is_bounded_and_evicts_oldest() {
        let signer = LocalSigner::new(seed64());
        let path = KeyPath::bip84(0, 0);

        for i in 0..MAX_PENDING_COMMITMENTS {
            block_on(signer.commitment(&path, &format!("label-{i}"))).expect("commitment");
        }
        assert_eq!(
            signer.nonces.lock().expect("nonce lock").len(),
            MAX_PENDING_COMMITMENTS,
            "table fills up to the cap"
        );

        // One more commitment must evict the oldest entry (FIFO), not grow.
        block_on(signer.commitment(&path, "label-extra")).expect("over-cap commitment");
        assert_eq!(
            signer.nonces.lock().expect("nonce lock").len(),
            MAX_PENDING_COMMITMENTS,
            "memory stays bounded at the cap"
        );

        let challenge: [u8; 32] = {
            let mut c = [1u8; 32];
            while Scalar::from_repr(c.into()).into_option().is_none() {
                c[31] = c[31].wrapping_add(1);
            }
            c
        };
        // Oldest label was evicted, so its response is refused.
        let err = block_on(signer.response(&path, &challenge, "label-0")).unwrap_err();
        assert!(
            matches!(err, SignerError::Refused(_)),
            "evicted oldest label must be refused, got {err:?}"
        );
        // The newest commitment is still usable and is single-use.
        block_on(signer.response(&path, &challenge, "label-extra"))
            .expect("newest commitment survives eviction");
        assert_eq!(
            signer.nonces.lock().expect("nonce lock").len(),
            MAX_PENDING_COMMITMENTS - 1,
            "consuming a nonce shrinks the table"
        );
    }

    #[test]
    fn nonce_labels_are_validated() {
        let signer = LocalSigner::new(seed64());
        let path = KeyPath::bip84(0, 0);
        let long_label = "x".repeat(MAX_NONCE_LABEL_LEN + 1);
        let challenge = [1u8; 32];

        for bad in ["", long_label.as_str()] {
            let err = block_on(signer.commitment(&path, bad)).unwrap_err();
            assert!(
                matches!(err, SignerError::Refused(_)),
                "commitment with bad label {bad:?} must be refused, got {err:?}"
            );
            let err = block_on(signer.response(&path, &challenge, bad)).unwrap_err();
            assert!(
                matches!(err, SignerError::Refused(_)),
                "response with bad label {bad:?} must be refused, got {err:?}"
            );
        }
        assert_eq!(
            signer.nonces.lock().expect("nonce lock").len(),
            0,
            "rejected labels must not allocate table entries"
        );

        // A label at the exact cap is accepted.
        let max_label = "x".repeat(MAX_NONCE_LABEL_LEN);
        block_on(signer.commitment(&path, &max_label)).expect("max-length label");
        assert_eq!(signer.nonces.lock().expect("nonce lock").len(), 1);
    }

    #[test]
    fn monero_clsag_output_debug_is_redacted() {
        let output = MoneroClsagOutput {
            tweak: [0xAB; 32],
            amount: 1234,
            mask: [0xCD; 32],
        };
        let rendered = format!("{output:?}");
        assert!(rendered.contains("redacted"), "got {rendered}");
        assert!(!rendered.contains("abababab"), "tweak leaked: {rendered}");
        assert!(!rendered.contains("cdcdcdcd"), "mask leaked: {rendered}");
    }

    #[test]
    fn mul_point_with_the_generator_is_the_public_key() {
        let signer = LocalSigner::new(seed64());
        let path = KeyPath::bip44_evm(3);
        let mut g = [0u8; 33];
        g[0] = 0x02;
        g[1..].copy_from_slice(
            &hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap(),
        );
        let product = block_on(signer.mul_point(&path, &g, "test")).expect("mul");
        let pubkey = block_on(signer.derive_public(&path)).expect("pubkey");
        assert_eq!(product.to_vec(), pubkey);
    }

    #[test]
    fn device_signer_refuses_rather_than_pretends() {
        let dev = DeviceSigner;
        let err = block_on(dev.derive_public(&KeyPath::bip84(0, 0))).unwrap_err();
        assert!(matches!(err, SignerError::Unsupported(_)), "got {err:?}");
        let err = block_on(dev.sign(&KeyPath::bip84(0, 0), &[0u8; 32])).unwrap_err();
        assert!(matches!(err, SignerError::Unsupported(_)), "got {err:?}");
    }

    #[test]
    fn debug_never_renders_the_seed() {
        let signer = LocalSigner::new(seed64());
        let rendered = format!("{signer:?}");
        assert!(rendered.contains("redacted"), "got {rendered}");
        assert!(
            !rendered.contains("64"),
            "must not leak even the seed length"
        );
    }

    #[test]
    fn monero_keys_match_the_monero_derivation() {
        let signer = LocalSigner::new(seed64());
        let keys = block_on(signer.monero_keys(&KeyPath::monero(0))).expect("monero keys");

        // Recompute the Monero derivation by hand:
        // spend = keccak256(derive_bip44_xmr_entropy(seed, index) ‖ 0x00) mod l,
        // view  = keccak256(spend) mod l (`sc_reduce32(hash(spend))`, no inv8).
        let seed: [u8; 64] = seed64().try_into().unwrap();
        let entropy = crate::keys::derive_bip44_xmr_entropy(&seed, 0).unwrap();
        let spend = {
            let mut preimage = entropy.to_vec();
            preimage.push(0);
            EdScalar::from_bytes_mod_order(crate::hash::keccak256(&preimage))
        };
        let view = EdScalar::from_bytes_mod_order(crate::hash::keccak256(&spend.to_bytes()));
        assert_eq!(
            keys.spend,
            (spend * ED25519_BASEPOINT_POINT).compress().to_bytes()
        );
        assert_eq!(
            keys.view,
            (view * ED25519_BASEPOINT_POINT).compress().to_bytes()
        );
        assert_ne!(keys.spend, keys.view);

        // Known Monero key pair recorded in the `monero-oxide` mainnet vector
        // (`clsag_tx.json`): view secret = sc_reduce32(keccak256(spend secret)),
        // with no cofactor factor.
        let b = {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(
                &hex::decode("25f7339ce03a0206129c0bdd78396f80bf28183ccd16084d4ab1cbaf74f0c204")
                    .unwrap(),
            );
            bytes
        };
        let a = {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(
                &hex::decode("9df81dd2e369004d3737850e4f0abaf2111720f270b174acf8e08547e41afb0b")
                    .unwrap(),
            );
            bytes
        };
        assert_eq!(
            EdScalar::from_bytes_mod_order(crate::hash::keccak256(&b)).to_bytes(),
            a,
            "view secret must be keccak256(spend secret) without an inv8 factor"
        );

        // The view secret is a separate credential whose public half is `keys.view`.
        let view_secret =
            block_on(signer.monero_view_key(&KeyPath::monero(0))).expect("view secret");
        assert_eq!(
            (EdScalar::from_bytes_mod_order(view_secret) * ED25519_BASEPOINT_POINT)
                .compress()
                .to_bytes(),
            keys.view,
            "the view secret must derive the public view key"
        );
        assert_ne!(
            view_secret, keys.spend,
            "the view secret must not be the spend key"
        );

        let other = block_on(signer.monero_keys(&KeyPath::monero(1))).unwrap();
        assert_ne!(
            keys.spend, other.spend,
            "account 1 must not reuse account 0's spend key"
        );
    }

    #[test]
    fn monero_clsag_signatures_verify_and_a_wrong_ring_is_refused() {
        use crate::monero::Clsag;
        use curve25519_dalek::edwards::EdwardsPoint;

        let signer = LocalSigner::new(seed64());
        let path = KeyPath::monero(0);
        let keys = block_on(signer.monero_keys(&path)).unwrap();
        let signer_point = CompressedEdwardsY(keys.spend).decompress().unwrap();

        let mut rng = rand_core::OsRng;
        let mut ring: Vec<[EdwardsPoint; 2]> = Vec::new();
        let mut ring_keys = Vec::new();
        let mut ring_commitments = Vec::new();
        for i in 0..3usize {
            let point = if i == 1 {
                signer_point
            } else {
                crate::monero::random_scalar(&mut rng) * ED25519_BASEPOINT_POINT
            };
            let commitment = point * EdScalar::from(8u8);
            ring.push([point, commitment]);
            ring_keys.push(point.compress().to_bytes());
            ring_commitments.push(commitment.compress().to_bytes());
        }
        let offsets = vec![0u64; 3];
        let message = [9u8; 32];
        let input = MoneroClsagInput {
            ring_keys: ring_keys.clone(),
            ring_commitments: ring_commitments.clone(),
            offsets: offsets.clone(),
            signer_index: 1,
            output: None,
        };

        let sigs = block_on(signer.monero_clsag_sign(&path, &[input], [0u8; 32], message))
            .expect("CLSAG signing");
        assert_eq!(sigs.len(), 1);

        let parsed = Clsag {
            D: CompressedEdwardsY(sigs[0].d).decompress().unwrap(),
            s: sigs[0]
                .s
                .iter()
                .map(|b| EdScalar::from_bytes_mod_order(*b))
                .collect(),
            c1: EdScalar::from_bytes_mod_order(sigs[0].c1),
        };
        let key_image = CompressedEdwardsY(sigs[0].key_image).decompress().unwrap();
        let pseudo_out = CompressedEdwardsY(sigs[0].pseudo_out).decompress().unwrap();
        parsed
            .verify(&ring, &key_image, &pseudo_out, &message)
            .expect("the returned CLSAG must verify");

        // A ring whose signer slot holds somebody else's key must be refused.
        let mut bad_keys = ring_keys;
        bad_keys[1] = bad_keys[0];
        let bad_input = MoneroClsagInput {
            ring_keys: bad_keys,
            ring_commitments,
            offsets,
            signer_index: 1,
            output: None,
        };
        let err = block_on(signer.monero_clsag_sign(&path, &[bad_input], [0u8; 32], message))
            .unwrap_err();
        assert!(matches!(err, SignerError::Refused(_)), "got {err:?}");
    }

    fn rand_scalar() -> EdScalar {
        crate::monero::random_scalar(&mut rand_core::OsRng)
    }

    /// A ring of `size` members with the signer's one-time key/commitment at `signer_index`.
    /// Decoys get random keys and random commitments; their openings are irrelevant to the signer.
    fn real_mode_ring(
        signer_key: EdwardsPoint,
        signer_commitment: EdwardsPoint,
        signer_index: usize,
        size: usize,
    ) -> (
        Vec<[EdwardsPoint; 2]>,
        Vec<[u8; 32]>,
        Vec<[u8; 32]>,
        Vec<u64>,
    ) {
        let mut rng = rand_core::OsRng;
        let mut ring = Vec::with_capacity(size);
        let mut ring_keys = Vec::with_capacity(size);
        let mut ring_commitments = Vec::with_capacity(size);
        for i in 0..size {
            let (key, commitment) = if i == signer_index {
                (signer_key, signer_commitment)
            } else {
                (
                    crate::monero::random_scalar(&mut rng) * ED25519_BASEPOINT_POINT,
                    crate::monero::random_scalar(&mut rng) * ED25519_BASEPOINT_POINT,
                )
            };
            ring.push([key, commitment]);
            ring_keys.push(key.compress().to_bytes());
            ring_commitments.push(commitment.compress().to_bytes());
        }
        let offsets: Vec<u64> = (0..size as u64).collect();
        (ring, ring_keys, ring_commitments, offsets)
    }

    fn parse_clsag_signature(sig: &MoneroClsagSignature) -> (Clsag, EdwardsPoint, EdwardsPoint) {
        let parsed = Clsag {
            D: CompressedEdwardsY(sig.d).decompress().unwrap(),
            s: sig
                .s
                .iter()
                .map(|b| EdScalar::from_bytes_mod_order(*b))
                .collect(),
            c1: EdScalar::from_bytes_mod_order(sig.c1),
        };
        let key_image = CompressedEdwardsY(sig.key_image).decompress().unwrap();
        let pseudo_out = CompressedEdwardsY(sig.pseudo_out).decompress().unwrap();
        (parsed, key_image, pseudo_out)
    }

    #[test]
    fn monero_clsag_real_one_time_key_signing_verifies() {
        use crate::monero::{Commitment, hash_to_point};

        let signer = LocalSigner::new(seed64());
        let path = KeyPath::monero(0);
        let keys = block_on(signer.monero_keys(&path)).unwrap();
        let b = signer.monero_spend_scalar(&path).unwrap();
        let spend_pub = CompressedEdwardsY(keys.spend).decompress().unwrap();

        let tweak = rand_scalar();
        let amount = 123_456_789u64;
        let mask = rand_scalar();
        // Sum of the new outputs' masks. It must differ from the spent output's commitment
        // mask: equal masks would make D identity, which Clsag::verify rejects as a signer leak.
        let sum_outputs = mask + EdScalar::ONE;

        let one_time_key = ED25519_BASEPOINT_POINT * tweak + spend_pub;
        assert_ne!(
            one_time_key.compress().to_bytes(),
            keys.spend,
            "the one-time key must differ from the account spend key"
        );
        let commitment = Commitment::new(mask, amount).calculate();
        let signer_index = 4usize;
        let (ring, ring_keys, ring_commitments, offsets) =
            real_mode_ring(one_time_key, commitment, signer_index, 11);
        let message = [0x42u8; 32];
        let input = MoneroClsagInput {
            ring_keys,
            ring_commitments,
            offsets,
            signer_index: signer_index as u8,
            output: Some(MoneroClsagOutput {
                tweak: tweak.to_bytes(),
                amount,
                mask: mask.to_bytes(),
            }),
        };

        let sigs =
            block_on(signer.monero_clsag_sign(&path, &[input], sum_outputs.to_bytes(), message))
                .expect("real one-time-key CLSAG signing");
        assert_eq!(sigs.len(), 1);

        let (parsed, key_image, pseudo_out) = parse_clsag_signature(&sigs[0]);
        parsed
            .verify(&ring, &key_image, &pseudo_out, &message)
            .expect("the real-mode CLSAG must verify");

        // Key image = (b + tweak)·Hp(K), K = tweak·G + B.
        let expected_key_image = (b + tweak) * hash_to_point(one_time_key.compress().to_bytes());
        assert_eq!(
            sigs[0].key_image,
            expected_key_image.compress().to_bytes(),
            "key image must use the one-time secret, not the spend scalar"
        );

        // Single input: the pseudo-out mask is the caller's sum_outputs, so
        // pseudo_out = sum_outputs·G + amount·H.
        assert_eq!(
            sigs[0].pseudo_out,
            Commitment::new(sum_outputs, amount)
                .calculate()
                .compress()
                .to_bytes()
        );
    }

    #[test]
    fn monero_clsag_real_mode_refuses_a_ring_without_the_one_time_key() {
        use crate::monero::Commitment;

        let signer = LocalSigner::new(seed64());
        let path = KeyPath::monero(0);
        let keys = block_on(signer.monero_keys(&path)).unwrap();
        let spend_pub = CompressedEdwardsY(keys.spend).decompress().unwrap();
        let tweak = rand_scalar();
        let amount = 7_777u64;
        let mask = rand_scalar();
        let commitment = Commitment::new(mask, amount).calculate();
        let output = MoneroClsagOutput {
            tweak: tweak.to_bytes(),
            amount,
            mask: mask.to_bytes(),
        };
        let message = [0x11u8; 32];

        // The legacy placeholder slot (plain spend pubkey, no tweak) is not accepted in real mode.
        let (_, ring_keys, ring_commitments, offsets) = real_mode_ring(spend_pub, commitment, 2, 5);
        let plain = MoneroClsagInput {
            ring_keys,
            ring_commitments,
            offsets,
            signer_index: 2,
            output: Some(output.clone()),
        };
        let err =
            block_on(signer.monero_clsag_sign(&path, &[plain], [0u8; 32], message)).unwrap_err();
        assert!(matches!(err, SignerError::Refused(_)), "got {err:?}");

        // A ring slot built from a different tweak must be refused too.
        let wrong_tweak = rand_scalar();
        let wrong_key = ED25519_BASEPOINT_POINT * wrong_tweak + spend_pub;
        let (_, ring_keys, ring_commitments, offsets) = real_mode_ring(wrong_key, commitment, 2, 5);
        let wrong = MoneroClsagInput {
            ring_keys,
            ring_commitments,
            offsets,
            signer_index: 2,
            output: Some(output),
        };
        let err =
            block_on(signer.monero_clsag_sign(&path, &[wrong], [0u8; 32], message)).unwrap_err();
        assert!(matches!(err, SignerError::Refused(_)), "got {err:?}");
    }

    #[test]
    fn monero_clsag_real_mode_two_inputs_verify_and_balance() {
        use crate::monero::{Commitment, pedersen_h};

        let signer = LocalSigner::new(seed64());
        let path = KeyPath::monero(0);
        let keys = block_on(signer.monero_keys(&path)).unwrap();
        let spend_pub = CompressedEdwardsY(keys.spend).decompress().unwrap();

        let amounts = [1_000_000u64, 2_500_000u64];
        let masks = [rand_scalar(), rand_scalar()];
        let sum_outputs = masks[0] + masks[1];
        let message = [0x77u8; 32];

        let mut inputs = Vec::new();
        let mut rings = Vec::new();
        for i in 0..2 {
            let tweak = rand_scalar();
            let one_time_key = ED25519_BASEPOINT_POINT * tweak + spend_pub;
            let commitment = Commitment::new(masks[i], amounts[i]).calculate();
            let signer_index = i + 2;
            let (ring, ring_keys, ring_commitments, offsets) =
                real_mode_ring(one_time_key, commitment, signer_index, 5);
            rings.push(ring);
            inputs.push(MoneroClsagInput {
                ring_keys,
                ring_commitments,
                offsets,
                signer_index: signer_index as u8,
                output: Some(MoneroClsagOutput {
                    tweak: tweak.to_bytes(),
                    amount: amounts[i],
                    mask: masks[i].to_bytes(),
                }),
            });
        }

        let sigs =
            block_on(signer.monero_clsag_sign(&path, &inputs, sum_outputs.to_bytes(), message))
                .expect("two-input real-mode signing");
        assert_eq!(sigs.len(), 2);

        let mut sum_pseudo_outs = EdwardsPoint::identity();
        for (i, sig) in sigs.iter().enumerate() {
            let (parsed, key_image, pseudo_out) = parse_clsag_signature(sig);
            parsed
                .verify(&rings[i], &key_image, &pseudo_out, &message)
                .unwrap_or_else(|e| panic!("input {i} failed verification: {e:?}"));
            sum_pseudo_outs += pseudo_out;
        }

        // Balance: Σ pseudo_out = sum_outputs·G + Σ amount_i·H.
        let expected = ED25519_BASEPOINT_POINT * sum_outputs
            + *pedersen_h() * EdScalar::from(amounts[0] + amounts[1]);
        assert_eq!(
            sum_pseudo_outs, expected,
            "pseudo-out masks must sum to sum_outputs"
        );
    }

    #[test]
    fn monero_key_image_matches_signing_and_refuses_other_path_families() {
        use crate::monero::{Commitment, hash_to_point};

        let signer = LocalSigner::new(seed64());
        let path = KeyPath::monero(0);
        let keys = block_on(signer.monero_keys(&path)).unwrap();
        let b = signer.monero_spend_scalar(&path).unwrap();
        let spend_pub = CompressedEdwardsY(keys.spend).decompress().unwrap();

        let tweak = rand_scalar();
        let one_time_key = ED25519_BASEPOINT_POINT * tweak + spend_pub;
        let one_time_bytes = one_time_key.compress().to_bytes();
        let key_image = block_on(signer.monero_key_image(&path, tweak.to_bytes(), one_time_bytes))
            .expect("key image query");
        let expected = ((b + tweak) * hash_to_point(one_time_bytes))
            .compress()
            .to_bytes();
        assert_eq!(key_image, expected);

        // The query must agree with the key image returned by signing the same input.
        let amount = 42u64;
        let mask = rand_scalar();
        let commitment = Commitment::new(mask, amount).calculate();
        let (ring, ring_keys, ring_commitments, offsets) =
            real_mode_ring(one_time_key, commitment, 3, 11);
        let message = [0x5Au8; 32];
        let input = MoneroClsagInput {
            ring_keys,
            ring_commitments,
            offsets,
            signer_index: 3,
            output: Some(MoneroClsagOutput {
                tweak: tweak.to_bytes(),
                amount,
                mask: mask.to_bytes(),
            }),
        };
        let sum_outputs = mask + EdScalar::ONE;
        let sigs =
            block_on(signer.monero_clsag_sign(&path, &[input], sum_outputs.to_bytes(), message))
                .expect("sign");
        assert_eq!(sigs[0].key_image, key_image);
        let (parsed, parsed_image, pseudo_out) = parse_clsag_signature(&sigs[0]);
        parsed
            .verify(&ring, &parsed_image, &pseudo_out, &message)
            .expect("verify");

        // Wrong path families are refused.
        for wrong_path in [KeyPath::bip84(0, 0), KeyPath::ed25519(0)] {
            let err =
                block_on(signer.monero_key_image(&wrong_path, tweak.to_bytes(), one_time_bytes))
                    .unwrap_err();
            assert!(matches!(err, SignerError::InvalidPath(_)), "got {err:?}");
        }

        // A mismatched one_time_key must be refused rather than acting as a
        // `b·H_p(m)` oracle: with tweak = 0 the old code returned b·H_p(arbitrary).
        let arbitrary_point = ED25519_BASEPOINT_POINT * rand_scalar();
        let arbitrary_bytes = arbitrary_point.compress().to_bytes();
        let err = block_on(signer.monero_key_image(&path, [0u8; 32], arbitrary_bytes)).unwrap_err();
        assert!(matches!(err, SignerError::Refused(_)), "got {err:?}");
        // Also refuse a one_time_key from a different tweak than the one supplied.
        let other_tweak = rand_scalar();
        let other_one_time = (ED25519_BASEPOINT_POINT * other_tweak + spend_pub)
            .compress()
            .to_bytes();
        let err =
            block_on(signer.monero_key_image(&path, tweak.to_bytes(), other_one_time)).unwrap_err();
        assert!(matches!(err, SignerError::Refused(_)), "got {err:?}");

        // DeviceSigner keeps the default refusal.
        let err = block_on(DeviceSigner.monero_key_image(
            &KeyPath::monero(0),
            tweak.to_bytes(),
            one_time_bytes,
        ))
        .unwrap_err();
        assert!(matches!(err, SignerError::Unsupported(_)), "got {err:?}");
    }

    #[test]
    fn non_canonical_monero_scalars_are_rejected() {
        use crate::monero::Commitment;

        let bad = [0xffu8; 32];
        let assert_canonical_refusal = |err: SignerError, field: &str| {
            assert!(
                matches!(err, SignerError::Refused(_)),
                "{field}: expected Refused, got {err:?}"
            );
            let rendered = err.to_string();
            assert!(
                rendered.contains("canonical") && rendered.contains(field),
                "{field}: unexpected message {rendered}"
            );
        };

        // Direct parser check.
        let err = LocalSigner::parse_canonical_scalar(bad, "tweak").unwrap_err();
        assert_canonical_refusal(err, "tweak");

        let signer = LocalSigner::new(seed64());
        let path = KeyPath::monero(0);
        let keys = block_on(signer.monero_keys(&path)).unwrap();
        let spend_pub = CompressedEdwardsY(keys.spend).decompress().unwrap();

        // key_image rejects a non-canonical tweak instead of reducing it.
        let err = block_on(signer.monero_key_image(&path, bad, keys.spend)).unwrap_err();
        assert_canonical_refusal(err, "tweak");

        let amount = 7u64;
        let good_tweak = rand_scalar();
        let good_mask = rand_scalar();
        let commitment = Commitment::new(good_mask, amount).calculate();
        let one_time = ED25519_BASEPOINT_POINT * good_tweak + spend_pub;
        let (_, ring_keys, ring_commitments, offsets) = real_mode_ring(one_time, commitment, 2, 5);

        // clSAG rejects non-canonical output tweak.
        let bad_tweak = MoneroClsagInput {
            ring_keys: ring_keys.clone(),
            ring_commitments: ring_commitments.clone(),
            offsets: offsets.clone(),
            signer_index: 2,
            output: Some(MoneroClsagOutput {
                tweak: bad,
                amount,
                mask: good_mask.to_bytes(),
            }),
        };
        let err = block_on(signer.monero_clsag_sign(&path, &[bad_tweak], [0u8; 32], [0u8; 32]))
            .unwrap_err();
        assert_canonical_refusal(err, "tweak");

        // clSAG rejects non-canonical output mask.
        let bad_mask = MoneroClsagInput {
            ring_keys: ring_keys.clone(),
            ring_commitments,
            offsets,
            signer_index: 2,
            output: Some(MoneroClsagOutput {
                tweak: good_tweak.to_bytes(),
                amount,
                mask: bad,
            }),
        };
        let err = block_on(signer.monero_clsag_sign(&path, &[bad_mask], [0u8; 32], [0u8; 32]))
            .unwrap_err();
        assert_canonical_refusal(err, "mask");

        // Legacy path still validates sum_outputs (using a valid 8·b·G
        // placeholder commitment so the failure is the non-canonical scalar).
        let legacy_mask = signer.monero_spend_scalar(&path).unwrap() * EdScalar::from(8u8);
        let legacy_commitment = Commitment::new(legacy_mask, 0).calculate();
        let (_, legacy_keys, legacy_commitments, legacy_offsets) =
            real_mode_ring(spend_pub, legacy_commitment, 2, 5);
        let legacy = MoneroClsagInput {
            ring_keys: legacy_keys,
            ring_commitments: legacy_commitments,
            offsets: legacy_offsets,
            signer_index: 2,
            output: None,
        };
        let err = block_on(signer.monero_clsag_sign(&path, &[legacy], bad, [0u8; 32])).unwrap_err();
        assert_canonical_refusal(err, "sum_outputs");
    }
}
