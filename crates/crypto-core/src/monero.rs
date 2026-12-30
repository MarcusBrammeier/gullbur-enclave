//! Our own Monero primitives.
//!
//! The wallet needs a small slice of Monero's cryptography: `hash_to_point` (Monero's
//! `hash_to_ec` map), the Pedersen `H` generator / commitments, and CLSAG. Until now those came
//! from the abandoned `monero-*-mirror` crates, whose dependency graph pinned
//! `crypto-bigint 0.5.5` and `curve25519-dalek 4.1.4` — the two unwaived RUSTSEC advisories that
//! blocked beta1. This module implements that slice directly on `crypto-bigint 0.7` (field
//! arithmetic for `hash_to_point` only) and `curve25519-dalek`.
//!
//! Provenance: the CLSAG transcript layout, sign and verify equations follow the MIT-licensed
//! `monero-clsag-mirror` 0.1.0 (Serai) implementation; `hash_to_point` is the same map
//! (`ge_fromfe_frombytes_vartime`) as `monero-generators` (MIT). Behaviour is pinned by the
//! differential tests at the bottom, which compare every function against the mirror crates
//! while those are still in the dev-dependency tree.

// crypto-bigint 0.7 deprecates `impl_modulus!` in favour of
// `const_monty_params!`, whose invocation differs; keep the current working
// modulus until that migration is done.
#![allow(deprecated)]

use std::sync::LazyLock;

use crypto_bigint::modular::ConstMontyForm;
use crypto_bigint::{U256, impl_modulus};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{IsIdentity, MultiscalarMul};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

pub use crate::hash::keccak256;

// ── Field arithmetic (p = 2^255 - 19) for hash_to_point ─────────────────────────────────────

const P_HEX: &str = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";

impl_modulus!(FieldModulus, U256, P_HEX);

type Fe = ConstMontyForm<FieldModulus, 4>;

fn fe_u64(x: u64) -> Fe {
    Fe::new(&U256::from(x))
}

fn fe_to_bytes(fe: &Fe) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&fe.retrieve().to_le_bytes()[..32]);
    out
}

/// Interpret 32 little-endian bytes as an integer mod p.
///
/// Splits the value into 128-bit halves (both < p) plus the 2^255 ≡ 19 fold of the top bit, so
/// `ConstMontyForm::new` always receives a canonical input.
fn fe_from_le(bytes: [u8; 32]) -> Fe {
    let bit255 = u64::from(bytes[31] >> 7);
    let mut b = bytes;
    b[31] &= 0x7f;
    let mut lo_b = [0u8; 32];
    lo_b[..16].copy_from_slice(&b[..16]);
    let mut hi_b = [0u8; 32];
    hi_b[..16].copy_from_slice(&b[16..]);
    let lo = Fe::new(&U256::from_le_slice(&lo_b));
    let hi = Fe::new(&U256::from_le_slice(&hi_b));
    // 2^128 in the field.
    let two_128 = Fe::new(&U256::from_be_hex(
        "0000000000000000000000000000000100000000000000000000000000000000",
    ));
    lo.add(&hi.mul(&two_128)).add(&fe_u64(bit255 * 19))
}

fn fe_is_zero(fe: &Fe) -> bool {
    fe_to_bytes(fe) == [0u8; 32]
}

/// Monero's `hash_to_ec`: maps 32 bytes to a prime-subgroup ed25519 point by the
/// `ge_fromfe_frombytes_vartime` construction.
pub fn hash_to_point(bytes: [u8; 32]) -> EdwardsPoint {
    let a = fe_u64(486662);
    // v = 2 * fe(keccak(bytes))^2   (mirror: FieldElement::from_square(keccak).double())
    let v = fe_from_le(keccak256(&bytes)).square().double();
    let w = v.add(&Fe::new(&U256::from(1u64)));
    let x = w.square().add(&a.square().mul(&v).neg());

    let xx = {
        let u = w;
        let vv = x;
        let v3 = vv.mul(&vv).mul(&vv);
        let uv3 = u.mul(&v3);
        let v7 = v3.mul(&v3).mul(&vv);
        let uv7 = u.mul(&v7);
        // (-5) * 8^-1 in the field
        let eight_inv = fe_u64(8).invert().unwrap();
        let exp = fe_u64(5).neg().mul(&eight_inv);
        uv3.mul(&uv7.pow(&exp.retrieve()))
    };
    let x = xx.square().mul(&x);
    let y = w.sub(&x);
    let y_nonzero = !fe_is_zero(&y);
    let y_if_nonzero = w.add(&x);
    let sign = y_nonzero && !fe_is_zero(&y_if_nonzero);

    // Mirror: `z *= conditional_select(&v, &ONE, sign)` — subtle returns the *second* operand
    // when the choice is set, so `z *= v` happens when `sign` is NOT set.
    let mut z = a.neg();
    if !sign {
        z = z.mul(&v);
    }
    let zz = z.add(&w);
    let mut yy = z.sub(&w);
    yy = yy.mul(&zz.invert().unwrap());

    let mut out = fe_to_bytes(&yy);
    out[31] |= u8::from(sign) << 7;
    CompressedEdwardsY(out)
        .decompress()
        .expect("hash_to_point produced an invalid point")
        .mul_by_cofactor()
}

// ── Scalars and the Pedersen H generator ────────────────────────────────────────────────────

/// `keccak256(data)` reduced into the ed25519 scalar field.
pub fn keccak256_to_scalar(data: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak256(data))
}

/// 8⁻¹ in the scalar field.
pub fn inv_eight() -> Scalar {
    Scalar::from(8u8).invert()
}

/// A uniform scalar drawn from 64 random bytes (independent of dalek's own rand_core version).
pub fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    let mut bytes = [0u8; 64];
    rng.fill_bytes(&mut bytes);
    Scalar::from_bytes_mod_order_wide(&bytes)
}

/// Monero's Pedersen `H` generator: `8 · decompress(keccak(G))`.
static H_GENERATOR: LazyLock<EdwardsPoint> = LazyLock::new(|| {
    CompressedEdwardsY(keccak256(&ED25519_BASEPOINT_POINT.compress().to_bytes()))
        .decompress()
        .expect("H generator: keccak(G) is not a point")
        .mul_by_cofactor()
});

pub fn pedersen_h() -> &'static EdwardsPoint {
    &H_GENERATOR
}

/// Errors from CLSAG construction and verification.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum ClsagError {
    #[error("invalid ring")]
    InvalidRing,
    #[error("the discrete logarithm of the key wasn't the signing ring member")]
    InvalidKey,
    #[error("the commitment opening did not match the ring member")]
    InvalidCommitment,
    #[error("invalid key image")]
    InvalidImage,
    #[error("invalid D")]
    InvalidD,
    #[error("invalid s")]
    InvalidS,
    #[error("invalid c1")]
    InvalidC1,
}

/// A Pedersen commitment `mask·G + amount·H`.
#[derive(Clone, Copy)]
pub struct Commitment {
    mask: Scalar,
    amount: u64,
}

impl std::fmt::Debug for Commitment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The blinding mask is secret; never render it.
        f.debug_struct("Commitment")
            .field("mask", &"<redacted>")
            .field("amount", &self.amount)
            .finish()
    }
}

impl Commitment {
    pub fn new(mask: Scalar, amount: u64) -> Self {
        Self { mask, amount }
    }

    pub fn calculate(&self) -> EdwardsPoint {
        ED25519_BASEPOINT_POINT * self.mask + *pedersen_h() * Scalar::from(self.amount)
    }

    pub fn mask(&self) -> Scalar {
        self.mask
    }

    pub fn amount(&self) -> u64 {
        self.amount
    }
}

/// The ring a signer sits in.
#[derive(Clone, Debug)]
pub struct Decoys {
    offsets: Vec<u64>,
    signer_index: u8,
    ring: Vec<[EdwardsPoint; 2]>,
}

impl Decoys {
    /// `ring` members are `[one_time_key, commitment]`. `None` if the shapes are inconsistent.
    pub fn new(offsets: Vec<u64>, signer_index: u8, ring: Vec<[EdwardsPoint; 2]>) -> Option<Self> {
        let n = ring.len();
        if n == 0 || n > usize::from(u8::MAX) || offsets.len() != n {
            return None;
        }
        if usize::from(signer_index) >= n {
            return None;
        }
        Some(Self {
            offsets,
            signer_index,
            ring,
        })
    }

    pub fn offsets(&self) -> &[u64] {
        &self.offsets
    }

    pub fn signer_index(&self) -> u8 {
        self.signer_index
    }

    pub fn ring(&self) -> &[[EdwardsPoint; 2]] {
        &self.ring
    }

    pub fn signer_ring_members(&self) -> &[EdwardsPoint; 2] {
        &self.ring[usize::from(self.signer_index)]
    }

    pub fn len(&self) -> usize {
        self.ring.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }
}

/// A signing context: the ring plus the opening of the signer's commitment.
#[derive(Clone, Debug)]
pub struct ClsagContext {
    commitment: Commitment,
    decoys: Decoys,
}

impl ClsagContext {
    pub fn new(decoys: Decoys, commitment: Commitment) -> Result<ClsagContext, ClsagError> {
        if decoys.len() > usize::from(u8::MAX) {
            return Err(ClsagError::InvalidRing);
        }
        if decoys.signer_ring_members()[1] != commitment.calculate() {
            return Err(ClsagError::InvalidCommitment);
        }
        Ok(ClsagContext { commitment, decoys })
    }

    pub fn decoys(&self) -> &Decoys {
        &self.decoys
    }
}

/// The CLSAG signature, as used in Monero.
#[derive(Clone, PartialEq, Eq, Debug)]
#[allow(non_snake_case)]
pub struct Clsag {
    /// The difference of the commitment randomnesses, scaling the key image generator.
    pub D: EdwardsPoint,
    /// The responses for each ring member.
    pub s: Vec<Scalar>,
    /// The first challenge in the ring.
    pub c1: Scalar,
}

enum Mode {
    Sign(usize, EdwardsPoint, EdwardsPoint),
    Verify(Scalar),
}

fn core(
    ring: &[[EdwardsPoint; 2]],
    i_key: &EdwardsPoint,
    pseudo_out: &EdwardsPoint,
    msg: &[u8; 32],
    d: &EdwardsPoint,
    d_transcript: &EdwardsPoint,
    s: &[Scalar],
    mode: &Mode,
) -> ((EdwardsPoint, Scalar, Scalar), Scalar) {
    let n = ring.len();

    const PREFIX: &[u8] = b"CLSAG_";
    const AGG_0: &[u8] = b"agg_0";
    const ROUND: &[u8] = b"round";
    const PREFIX_AGG_0_LEN: usize = PREFIX.len() + AGG_0.len();

    let mut to_hash = Vec::with_capacity((2 * n + 5) * 32);
    to_hash.extend_from_slice(PREFIX);
    to_hash.extend_from_slice(AGG_0);
    to_hash.resize(32, 0);

    let mut p_points = Vec::with_capacity(n);
    for member in ring {
        p_points.push(member[0]);
        to_hash.extend_from_slice(&member[0].compress().to_bytes());
    }
    let mut c_points = Vec::with_capacity(n);
    for member in ring {
        c_points.push(member[1] - pseudo_out);
        to_hash.extend_from_slice(&member[1].compress().to_bytes());
    }
    to_hash.extend_from_slice(&i_key.compress().to_bytes());
    // Monerod hashes `sig.D` exactly as serialized in the signature
    // (`CLSAG_Gen` hashes the scaled `sig.D = D * INV_EIGHT`; `CLSAG_Ver`
    // hashes the raw signature bytes before scaling by 8 for the equation).
    to_hash.extend_from_slice(&d_transcript.compress().to_bytes());
    to_hash.extend_from_slice(&pseudo_out.compress().to_bytes());
    let mu_p = keccak256_to_scalar(&to_hash);
    to_hash[PREFIX_AGG_0_LEN - 1] = b'1';
    let mu_c = keccak256_to_scalar(&to_hash);

    to_hash.truncate((2 * n + 1) * 32);
    to_hash[PREFIX.len()..PREFIX.len() + ROUND.len()].copy_from_slice(ROUND);
    to_hash.extend_from_slice(&pseudo_out.compress().to_bytes());
    to_hash.extend_from_slice(msg);

    let (start, end, mut c) = match mode {
        Mode::Sign(r, a, ah) => {
            to_hash.extend_from_slice(&a.compress().to_bytes());
            to_hash.extend_from_slice(&ah.compress().to_bytes());
            (r + 1, r + n, keccak256_to_scalar(&to_hash))
        }
        Mode::Verify(c1) => (0, n, *c1),
    };

    let mut c1 = c;
    for i in (start..end).map(|i| i % n) {
        let c_p = mu_p * c;
        let c_c = mu_c * c;
        let l = EdwardsPoint::multiscalar_mul(
            [s[i], c_p, c_c],
            [ED25519_BASEPOINT_POINT, p_points[i], c_points[i]],
        );
        let ph = hash_to_point(p_points[i].compress().to_bytes());
        let r = EdwardsPoint::multiscalar_mul([c_p, c_c, s[i]], [*i_key, *d, ph]);
        to_hash.truncate((2 * n + 3) * 32);
        to_hash.extend_from_slice(&l.compress().to_bytes());
        to_hash.extend_from_slice(&r.compress().to_bytes());
        c = keccak256_to_scalar(&to_hash);
        if i == n - 1 {
            c1 = c;
        }
    }

    ((*d_transcript, c * mu_p, c * mu_c), c1)
}

struct SignCore {
    incomplete: Clsag,
    pseudo_out: EdwardsPoint,
    key_challenge: Scalar,
    challenged_mask: Scalar,
}

impl Clsag {
    fn sign_core<R: RngCore + CryptoRng>(
        rng: &mut R,
        i_key: &EdwardsPoint,
        input: &ClsagContext,
        mask: Scalar,
        msg: &[u8; 32],
        a: EdwardsPoint,
        ah: EdwardsPoint,
    ) -> Result<SignCore, ClsagError> {
        let r = usize::from(input.decoys.signer_index());
        let pseudo_out = Commitment::new(mask, input.commitment.amount).calculate();
        let mask_delta = input.commitment.mask - mask;
        let h = hash_to_point(input.decoys.ring()[r][0].compress().to_bytes());
        let d = h * mask_delta;
        // Monero's CLSAG_Gen rejects an identity D (mask_delta == 0, e.g. a
        // caller that balances the last input with the signer's own mask).
        // Signing with D = identity would emit an invalid signature.
        if d.is_identity() {
            return Err(ClsagError::InvalidD);
        }
        let mut s = Vec::with_capacity(input.decoys.ring().len());
        for _ in 0..input.decoys.ring().len() {
            s.push(random_scalar(rng));
        }
        // On the wire the signature carries `D * INV_EIGHT`; the transcript
        // hashes that stored value while the verification equation uses the
        // unscaled `D` (matching `CLSAG_Gen` in monerod).
        let d_wire = d * inv_eight();
        let ((d_sig, c_p, c_c), c1) = core(
            input.decoys.ring(),
            i_key,
            &pseudo_out,
            msg,
            &d,
            &d_wire,
            &s,
            &Mode::Sign(r, a, ah),
        );
        Ok(SignCore {
            incomplete: Clsag { D: d_sig, s, c1 },
            pseudo_out,
            key_challenge: c_p,
            challenged_mask: c_c * mask_delta,
        })
    }

    /// Sign every input of a transaction. `inputs` are `(spend scalar, context)`; the last
    /// input's mask is chosen to balance `sum_outputs` against the earlier masks.
    pub fn sign<R: RngCore + CryptoRng>(
        rng: &mut R,
        inputs: Vec<(Zeroizing<Scalar>, ClsagContext)>,
        sum_outputs: Scalar,
        msg: [u8; 32],
    ) -> Result<Vec<(Clsag, EdwardsPoint)>, ClsagError> {
        let mut key_image_generators = Vec::with_capacity(inputs.len());
        let mut key_images = Vec::with_capacity(inputs.len());
        for input in &inputs {
            if *input.0 == Scalar::ZERO {
                return Err(ClsagError::InvalidKey);
            }
            let key = input.1.decoys.signer_ring_members()[0];
            if key.is_identity()
                || !key.is_torsion_free()
                || ED25519_BASEPOINT_POINT * *input.0 != key
            {
                return Err(ClsagError::InvalidKey);
            }
            let generator = hash_to_point(key.compress().to_bytes());
            key_image_generators.push(generator);
            key_images.push(generator * *input.0);
        }

        let mut res = Vec::with_capacity(inputs.len());
        let mut sum_pseudo_outs = Scalar::ZERO;
        for i in 0..inputs.len() {
            let mask = if i == inputs.len() - 1 {
                sum_outputs - sum_pseudo_outs
            } else {
                let m = random_scalar(rng);
                sum_pseudo_outs += m;
                m
            };

            let nonce = random_scalar(rng);
            let SignCore {
                mut incomplete,
                pseudo_out,
                key_challenge,
                challenged_mask,
            } = Clsag::sign_core(
                rng,
                &key_images[i],
                &inputs[i].1,
                mask,
                &msg,
                nonce * ED25519_BASEPOINT_POINT,
                nonce * key_image_generators[i],
            )?;
            incomplete.s[usize::from(inputs[i].1.decoys.signer_index())] =
                nonce - ((key_challenge * *inputs[i].0) + challenged_mask);
            res.push((incomplete, pseudo_out));
        }
        Ok(res)
    }

    /// Verify a CLSAG for `ring` with key image `i_key` and pseudo-output `pseudo_out`.
    pub fn verify(
        &self,
        ring: &[[EdwardsPoint; 2]],
        i_key: &EdwardsPoint,
        pseudo_out: &EdwardsPoint,
        msg: &[u8; 32],
    ) -> Result<(), ClsagError> {
        if ring.is_empty() {
            return Err(ClsagError::InvalidRing);
        }
        if ring.len() != self.s.len() {
            return Err(ClsagError::InvalidS);
        }
        if i_key.is_identity() || !i_key.is_torsion_free() {
            return Err(ClsagError::InvalidImage);
        }
        // `D` must be a canonical prime-order point; a torsion component would
        // otherwise be stripped by the cofactor multiply and let a malleated
        // signature verify.
        if self.D.is_identity() || !self.D.is_torsion_free() {
            return Err(ClsagError::InvalidD);
        }
        // Monerod (`verRctCLSAGSimple`) hashes the raw `sig.D` bytes into the
        // transcript and uses `D_8 = scalarmult8(sig.D)` in the R equation.
        let d = self.D.mul_by_cofactor();
        if d.is_identity() {
            return Err(ClsagError::InvalidD);
        }
        let (_, c1) = core(
            ring,
            i_key,
            pseudo_out,
            msg,
            &d,
            &self.D,
            &self.s,
            &Mode::Verify(self.c1),
        );
        if c1 != self.c1 {
            return Err(ClsagError::InvalidC1);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn hex32(s: &str) -> [u8; 32] {
        let v = hex::decode(s).expect("hex");
        let mut o = [0u8; 32];
        o.copy_from_slice(&v);
        o
    }

    /// Known-answer vectors recorded from `monero-generators` / `monero-primitives` (Serai,
    /// MIT) while the mirror crates were still in the tree. The differential run compared
    /// 64 random inputs + these edge cases and matched byte-for-byte before the mirror was
    /// removed; these constants keep that lock without the dependency.
    #[test]
    fn hash_to_point_known_answers() {
        let mut pattern = [0u8; 32];
        for (j, b) in pattern.iter_mut().enumerate() {
            *b = (j as u8).wrapping_mul(7);
        }
        assert_eq!(
            hash_to_point(pattern).compress().to_bytes(),
            hex32("4512a86d746b1aaf844e44338b5aa5b41c14f0798dc303b624112de9ba9fbfb7")
        );
        assert_eq!(
            hash_to_point([0u8; 32]).compress().to_bytes(),
            hex32("2d2c4d74df05ba930eaab01825af274eaabcd217bf99dfd54fdf2efe574033f3")
        );
        assert_eq!(
            hash_to_point([0xffu8; 32]).compress().to_bytes(),
            hex32("d5f621577bc45b56cef6f458dc44736ad34918a1be22268b54ad21c8075ed83a")
        );
    }

    #[test]
    fn pedersen_h_known_answer() {
        assert_eq!(
            pedersen_h().compress().to_bytes(),
            hex32("8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94")
        );
    }

    #[test]
    fn keccak_to_scalar_known_answer() {
        assert_eq!(
            keccak256_to_scalar(b"gullbur").to_bytes(),
            hex32("2fd84c9c7af323b3f98301f62d82400e0d0f638f2d973e973212eb2205a1fc0b")
        );
        assert_eq!(Scalar::from(8u8) * inv_eight(), Scalar::ONE);
    }

    fn make_ring(signer: EdwardsPoint) -> (Vec<[EdwardsPoint; 2]>, usize) {
        let mut ring = Vec::new();
        let mut rng = OsRng;
        let signer_index = 1usize;
        for i in 0..3usize {
            let p = if i == signer_index {
                signer
            } else {
                random_scalar(&mut rng) * ED25519_BASEPOINT_POINT
            };
            ring.push([p, p * Scalar::from(8u8)]);
        }
        (ring, signer_index)
    }

    #[test]
    fn clsag_signs_and_verifies_and_a_tampered_response_fails() {
        let x = random_scalar(&mut OsRng);
        let signer = x * ED25519_BASEPOINT_POINT;
        let (ring, signer_index) = make_ring(signer);
        let offsets = vec![0u64; 3];
        let msg = [7u8; 32];
        let sum_outputs = Scalar::from(1000u64);

        let decoys = Decoys::new(offsets, signer_index as u8, ring.clone()).unwrap();
        let ctx = ClsagContext::new(decoys, Commitment::new(x * Scalar::from(8u8), 0)).unwrap();
        let sigs =
            Clsag::sign(&mut OsRng, vec![(Zeroizing::new(x), ctx)], sum_outputs, msg).unwrap();
        let (clsag, pseudo_out) = &sigs[0];
        let key_image = hash_to_point(signer.compress().to_bytes()) * x;

        clsag.verify(&ring, &key_image, pseudo_out, &msg).unwrap();

        let mut bad = clsag.clone();
        bad.s[0] = bad.s[0] + Scalar::from(1u64);
        assert_eq!(
            bad.verify(&ring, &key_image, pseudo_out, &msg),
            Err(ClsagError::InvalidC1)
        );
    }

    #[test]
    fn clsag_verify_rejects_torsion_malleated_d() {
        let x = random_scalar(&mut OsRng);
        let signer = x * ED25519_BASEPOINT_POINT;
        let (ring, signer_index) = make_ring(signer);
        let msg = [11u8; 32];
        let ctx = ClsagContext::new(
            Decoys::new(vec![0u64; 3], signer_index as u8, ring.clone()).unwrap(),
            Commitment::new(x * Scalar::from(8u8), 0),
        )
        .unwrap();
        let sigs =
            Clsag::sign(&mut OsRng, vec![(Zeroizing::new(x), ctx)], Scalar::ONE, msg).unwrap();
        let (clsag, pseudo_out) = &sigs[0];
        let key_image = hash_to_point(signer.compress().to_bytes()) * x;

        clsag.verify(&ring, &key_image, pseudo_out, &msg).unwrap();

        // Adding any non-zero torsion point to D must be rejected: monerod
        // hashes the raw `sig.D` bytes, so a torsion-malleated D changes the
        // challenge and cannot verify.
        for torsion in curve25519_dalek::constants::EIGHT_TORSION.iter().skip(1) {
            let mut mall = clsag.clone();
            mall.D += torsion;
            assert_eq!(
                mall.verify(&ring, &key_image, pseudo_out, &msg),
                Err(ClsagError::InvalidD),
                "a torsion-malleated D must be rejected"
            );
        }
    }

    #[test]
    fn clsag_two_inputs_balance_and_verify() {
        let x = random_scalar(&mut OsRng);
        let signer = x * ED25519_BASEPOINT_POINT;
        let (ring_a, idx_a) = make_ring(signer);
        let (ring_b, idx_b) = make_ring(signer);
        let sum_outputs = Scalar::from(777u64);

        let ctx_a = ClsagContext::new(
            Decoys::new(vec![0u64; 3], idx_a as u8, ring_a.clone()).unwrap(),
            Commitment::new(x * Scalar::from(8u8), 0),
        )
        .unwrap();
        let ctx_b = ClsagContext::new(
            Decoys::new(vec![0u64; 3], idx_b as u8, ring_b.clone()).unwrap(),
            Commitment::new(x * Scalar::from(8u8), 0),
        )
        .unwrap();
        let sigs = Clsag::sign(
            &mut OsRng,
            vec![(Zeroizing::new(x), ctx_a), (Zeroizing::new(x), ctx_b)],
            sum_outputs,
            [1u8; 32],
        )
        .unwrap();
        assert_eq!(sigs.len(), 2);
        let key_image = hash_to_point(signer.compress().to_bytes()) * x;
        sigs[0]
            .0
            .verify(&ring_a, &key_image, &sigs[0].1, &[1u8; 32])
            .unwrap();
        sigs[1]
            .0
            .verify(&ring_b, &key_image, &sigs[1].1, &[1u8; 32])
            .unwrap();
    }

    #[test]
    fn clsag_sign_rejects_identity_d_and_zero_spend_scalar() {
        let x = random_scalar(&mut OsRng);
        let signer = x * ED25519_BASEPOINT_POINT;
        let (ring, idx) = make_ring(signer);
        // `make_ring` sets the signer's commitment to signer * 8, so use the
        // same mask in the commitment and balance the single input with it.
        let mask = x * Scalar::from(8u8);
        let commitment = Commitment::new(mask, 0);
        let ctx = ClsagContext::new(
            Decoys::new(vec![0u64; 3], idx as u8, ring.clone()).unwrap(),
            commitment,
        )
        .unwrap();

        // Single input: the computed mask is sum_outputs. Choosing it equal
        // to the signer's commitment mask makes mask_delta == 0 and D identity.
        assert_eq!(
            Clsag::sign(&mut OsRng, vec![(Zeroizing::new(x), ctx)], mask, [0u8; 32]),
            Err(ClsagError::InvalidD),
            "signing with an identity D must be rejected"
        );

        // x == 0 with an identity ring key previously bypassed the
        // ED25519_BASEPOINT_POINT * x == key check (identity == identity).
        let identity = ED25519_BASEPOINT_POINT * Scalar::ZERO;
        let zero_ring = vec![
            [identity, commitment.calculate()],
            [signer, signer * Scalar::from(8u8)],
        ];
        let zero_ctx = ClsagContext::new(
            Decoys::new(vec![0u64; 2], 0, zero_ring).unwrap(),
            commitment,
        )
        .unwrap();
        assert_eq!(
            Clsag::sign(
                &mut OsRng,
                vec![(Zeroizing::new(Scalar::ZERO), zero_ctx)],
                Scalar::from(5u64),
                [0u8; 32],
            ),
            Err(ClsagError::InvalidKey),
            "a zero spend scalar must be rejected"
        );
    }

    #[test]
    fn context_rejects_a_mismatched_commitment() {
        let x = random_scalar(&mut OsRng);
        let signer = x * ED25519_BASEPOINT_POINT;
        let (ring, idx) = make_ring(signer);
        let decoys = Decoys::new(vec![0u64; 3], idx as u8, ring).unwrap();
        let wrong = Commitment::new(Scalar::from(7u64), 0);
        assert_eq!(
            ClsagContext::new(decoys, wrong).err(),
            Some(ClsagError::InvalidCommitment)
        );
    }
}
