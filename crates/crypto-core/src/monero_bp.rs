//! Monero Bulletproofs+ range proofs (RCT type 6, used since the v16 hard fork).
//!
//! This is a from-scratch port of `monero-project/monero` `src/ringct/bulletproofs_plus.cc`
//! (and the serialization in `src/ringct/rctTypes.h`). It proves that a batch of up to 16
//! `u64` values lies in `[0, 2^64)` with a single aggregated proof.
//!
//! ## Conventions (must match monerod byte for byte)
//!
//! * Curve generators: `G` is the ed25519 basepoint ([`ED25519_BASEPOINT_POINT`], Monero's
//!   `rct::G`) and `H` is [`crate::monero::pedersen_h`] (Monero's `rct::H`). As in Monero's
//!   code, the roles of the preprint's `g`/`h` are swapped: `G` multiplies masks, `H` carries
//!   the value, so a commitment is `mask·G + value·H`.
//! * Bold generators, for `i in 0..1024` (`64 · 16`):
//!   `Gi[i] = hash_to_point(keccak256(H ‖ "bulletproof_plus" ‖ varint(2i+1)))`
//!   `Hi[i] = hash_to_point(keccak256(H ‖ "bulletproof_plus" ‖ varint(2i)))`
//!   where `H` is the 32-byte compressed generator, `varint` is Monero's LEB128
//!   (`tools::get_varint_data`) and `hash_to_point` is Monero's `hash_to_p3`, i.e.
//!   `ge_fromfe_frombytes_vartime` followed by multiplication by the cofactor 8. Upstream
//!   computes `hash_to_p3(cn_fast_hash(H.bytes ‖ tag ‖ varint(idx)))`; because
//!   `hash_to_p3(x) = 8·map(keccak256(x))` and our `hash_to_point(x) = 8·map(keccak256(x))`,
//!   the double hash collapses into the expression above.
//! * Fiat-Shamir transcript: there are no textual labels. The initial state is the compressed
//!   point `hash_to_point(keccak256("bulletproof_plus_transcript"))`; every update replaces the
//!   state with `Scalar::from_bytes_mod_order(keccak256(state ‖ items…))`. The order is:
//!   1. `V`: the commitment vector, hashed as `keccak256(V_0 ‖ … ‖ V_{n-1}) mod l` (the
//!      `8⁻¹`-scaled commitments described below, not the `outPk` form), one update;
//!   2. `A`: one update, its result is `y`; then `z = keccak256(y) mod l`;
//!   3. one update per inner-product round with `(L_j, R_j)`; each result is the round
//!      challenge;
//!   4. one update with `(A1, B)`, its result is `e`.
//!
//!   All scalars are 32-byte little-endian, all points 32-byte compressed ed25519 encodings.
//! * `8⁻¹` offset: `V_i = 8⁻¹·(mask_i·G + value_i·H)`, and `A`, `A1`, `B`, `L`, `R` are
//!   scaled the same way, so the verifier multiplies everything by 8 to land in the
//!   prime-order subgroup. [`verify`] takes the *unscaled* commitments (the same values a
//!   transaction carries in `rct_signatures.outPk`), as Monero does (`proof.V =
//!   outPk[i].mask · 8⁻¹`).
//!
//! ## Proof layout
//!
//! [`BulletproofPlus`] mirrors `rct::BulletproofPlus` minus its `V` field: Monero does not
//! serialize `V` either, it is reconstructed from `outPk`.
//!
//! * [`serialize_proof`] / [`deserialize_proof`]: flat layout, `a ‖ a1 ‖ b ‖ r1 ‖ s1 ‖ d1`
//!   (6 × 32 bytes) then `L[0..]` then `R[0..]`, no length prefixes. The number of rounds is
//!   implied by the buffer length: `rounds = (len - 192) / 64`, and must be `6 + log2(M)`
//!   where `M` is the smallest power of two `>= n` (capped at 16), i.e. `rounds ∈ 6..=10`.
//!   A proof with `n` values therefore has `192 + 64·(6 + ceil(log2(max(1, n))))` bytes.
//! * [`serialize_proof_with_lengths`] / [`deserialize_proof_with_lengths`]: Monero's
//!   `BulletproofPlus` binary form inside a transaction (`BEGIN_SERIALIZE_OBJECT` in
//!   `rctTypes.h`), identical except that `L` and `R` are each preceded by a varint count
//!   (Monero's `keyV` field serialization).
//!
//! ## Scope
//!
//! Single-proof verification only (`bulletproof_plus_VERIFY`'s batch path is an optimization,
//! not a different statement); verification is deterministic. Proving consumes randomness from
//! the injected RNG; ephemeral proof randomness is sampled from 64 bytes held in
//! [`zeroize::Zeroizing`] buffers.
//!
//! ## Known-answer tests
//!
//! The `tests` module pins upstream data: Monero's `tests/data/fuzz/bulletproof-plus/BP0..BP4`
//! (`fuzz_input`: a `keyV` of `8⁻¹`-scaled commitments followed by a serialized
//! `BulletproofPlus`, covering 1, 2, 4, 8 and 16 aggregated values) and the Bulletproof+ of
//! mainnet RCT type-6 transaction
//! `2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c` (4 outputs).

use std::sync::LazyLock;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{IsIdentity, MultiscalarMul};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::hash::keccak256;
use crate::monero::{hash_to_point, inv_eight, pedersen_h};

/// Number of bits in a range-proved value (Monero's `logN = 6`, `N = 64`).
pub const BP_PLUS_BITS: usize = 64;
/// Maximum number of values (outputs) aggregated into a single proof.
pub const BP_PLUS_MAX_OUTPUTS: usize = 16;

const LOG_N: usize = 6;
const N: usize = 1 << LOG_N;
const MAX_MN: usize = N * BP_PLUS_MAX_OUTPUTS;
const MAX_ROUNDS: usize = LOG_N + 4;
const MAX_ATTEMPTS: usize = 4;
const KEY_LEN: usize = 32;
const HEADER_LEN: usize = 6 * KEY_LEN;

const EXPONENT_TAG: &[u8] = b"bulletproof_plus";
const TRANSCRIPT_TAG: &[u8] = b"bulletproof_plus_transcript";

/// Errors from Bulletproofs+ proving and (de)serialization.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum BpError {
    /// `prove` was called with no values; a proof needs at least one.
    #[error("no values to prove")]
    NoValues,
    /// More than [`BP_PLUS_MAX_OUTPUTS`] values were passed to `prove`.
    #[error("too many values for one aggregated proof (max 16)")]
    TooManyValues,
    /// The mask slice length differs from the values slice length.
    #[error("masks length does not match values length")]
    MaskCountMismatch,
    /// The proof's `L` and `R` vectors are empty or of different lengths.
    #[error("malformed proof: L and R must be non-empty and of equal length")]
    InvalidLayout,
    /// The proof buffer is truncated, has trailing bytes, or a length is not the fixed size
    /// implied by the number of rounds.
    #[error("malformed proof encoding: bad length or trailing bytes")]
    InvalidLength,
    /// Every prover attempt produced a zero challenge (probability ~2⁻²⁵² per attempt).
    #[error("prover transcript challenge was zero; retries exhausted")]
    RetriesExhausted,
}

/// A Bulletproofs+ proof as serialized in a Monero transaction (`rct::BulletproofPlus`
/// without its `V` vector, which lives in the transaction's `outPk`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BulletproofPlus {
    /// Commitment to the bit decomposition (`A`), `8⁻¹`-scaled.
    pub a: [u8; 32],
    /// Final-round commitment (`A1`), `8⁻¹`-scaled.
    pub a1: [u8; 32],
    /// Final-round commitment (`B`), `8⁻¹`-scaled.
    pub b: [u8; 32],
    /// Final response `r1` (scalar).
    pub r1: [u8; 32],
    /// Final response `s1` (scalar).
    pub s1: [u8; 32],
    /// Final response `d1` (scalar).
    pub d1: [u8; 32],
    /// Left inner-product commitments, `8⁻¹`-scaled, one per round.
    pub l: Vec<[u8; 32]>,
    /// Right inner-product commitments, `8⁻¹`-scaled, one per round.
    pub r: Vec<[u8; 32]>,
}

// ── Generators ─────────────────────────────────────────────────────────────────────────────

struct Generators {
    /// `Gi[i]`: multiplies the value-bit vector `aL` (`get_exponent(H, 2i+1)`).
    g: Vec<EdwardsPoint>,
    /// `Hi[i]`: multiplies the blinding vector `aR` (`get_exponent(H, 2i)`).
    h: Vec<EdwardsPoint>,
}

static GENERATORS: LazyLock<Generators> = LazyLock::new(|| {
    let base = pedersen_h().compress().to_bytes();
    let mut g = Vec::with_capacity(MAX_MN);
    let mut h = Vec::with_capacity(MAX_MN);
    for i in 0..MAX_MN {
        h.push(exponent(&base, (i * 2) as u64));
        g.push(exponent(&base, (i * 2 + 1) as u64));
    }
    Generators { g, h }
});

/// `get_exponent(rct::H, idx)`: `hash_to_p3(cn_fast_hash(H ‖ "bulletproof_plus" ‖ varint(idx)))`.
fn exponent(base: &[u8; 32], idx: u64) -> EdwardsPoint {
    let mut preimage = Vec::with_capacity(KEY_LEN + EXPONENT_TAG.len() + 3);
    preimage.extend_from_slice(base);
    preimage.extend_from_slice(EXPONENT_TAG);
    preimage.extend_from_slice(&varint(idx));
    hash_to_point(keccak256(&preimage))
}

/// Monero's LEB128 encoding (`tools::get_varint_data`).
fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(3);
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return out;
        }
    }
}

/// `initial_transcript = ge_p3_tobytes(hash_to_p3(cn_fast_hash("bulletproof_plus_transcript")))`.
static INITIAL_TRANSCRIPT: LazyLock<[u8; 32]> = LazyLock::new(|| {
    hash_to_point(keccak256(TRANSCRIPT_TAG))
        .compress()
        .to_bytes()
});

// ── Small helpers ──────────────────────────────────────────────────────────────────────────

/// Number of bits of `M`: the smallest power of two `>= n`, `n` in `1..=16`.
/// Mirrors Monero's `for (logM = 0; (M = 1<<logM) <= maxM && M < sv.size(); ++logM);`.
fn log_m_for(n: usize) -> Option<usize> {
    if n == 0 || n > BP_PLUS_MAX_OUTPUTS {
        return None;
    }
    let mut log_m = 0usize;
    let mut m = 1usize;
    while m < n {
        log_m += 1;
        m <<= 1;
    }
    Some(log_m)
}

fn decompress(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(*bytes).decompress()
}

/// A scalar is accepted only in its canonical (reduced) encoding, as Monero's `is_reduced`.
fn canonical_scalar(bytes: [u8; 32]) -> Option<Scalar> {
    let scalar = Scalar::from_bytes_mod_order(bytes);
    (scalar.to_bytes() == bytes).then_some(scalar)
}

/// `scalarmult8`: clears any torsion component.
fn mul8(point: &EdwardsPoint) -> EdwardsPoint {
    point.mul_by_cofactor()
}

/// One transcript update: `state ← keccak256(state ‖ data) mod l`.
fn transcript_update(transcript: &mut [u8; 32], data: &[u8]) -> Scalar {
    let mut buffer = Vec::with_capacity(KEY_LEN + data.len());
    buffer.extend_from_slice(transcript);
    buffer.extend_from_slice(data);
    let scalar = Scalar::from_bytes_mod_order(keccak256(&buffer));
    *transcript = scalar.to_bytes();
    scalar
}

/// Fresh uniform scalar for the prover; the 64-byte entropy buffer is zeroized on drop.
fn sample_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    let mut bytes = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut bytes[..]);
    Scalar::from_bytes_mod_order_wide(&bytes)
}

fn scalar_powers(x: Scalar, count: usize) -> Vec<Scalar> {
    let mut powers = Vec::with_capacity(count);
    let mut current = Scalar::ONE;
    for _ in 0..count {
        powers.push(current);
        current *= x;
    }
    powers
}

/// `x¹ + x² + … + xⁿ`.
fn sum_of_scalar_powers(x: Scalar, n: usize) -> Scalar {
    let mut sum = Scalar::ZERO;
    let mut current = Scalar::ONE;
    for _ in 0..n {
        current *= x;
        sum += current;
    }
    sum
}

/// `z² + z⁴ + … + z^(2m)`.
fn sum_of_even_powers(z: Scalar, m: usize) -> Scalar {
    let z_squared = z * z;
    let mut sum = Scalar::ZERO;
    let mut current = Scalar::ONE;
    for _ in 0..m {
        current *= z_squared;
        sum += current;
    }
    sum
}

/// `Σ_i a_i·b_i·y^(i+1)`.
fn weighted_inner_product(a: &[Scalar], b: &[Scalar], y: Scalar) -> Scalar {
    let mut sum = Scalar::ZERO;
    let mut y_power = Scalar::ONE;
    for i in 0..a.len().min(b.len()) {
        y_power *= y;
        sum += a[i] * b[i] * y_power;
    }
    sum
}

/// `v[n] ← a·v[n] + b·v[n + sz]`, keeping the first half.
fn hadamard_fold(points: &mut Vec<EdwardsPoint>, a: Scalar, b: Scalar) {
    let size = points.len() / 2;
    for n in 0..size {
        points[n] = points[n] * a + points[size + n] * b;
    }
    points.truncate(size);
}

/// `aL/8·Gi + aR/8·Hi`.
fn vector_exponent(a_l: &[Scalar], a_r: &[Scalar], inv8: Scalar) -> EdwardsPoint {
    let gens = &*GENERATORS;
    let mut scalars = Vec::with_capacity(a_l.len() * 2);
    let mut points = Vec::with_capacity(a_l.len() * 2);
    for i in 0..a_l.len() {
        scalars.push(a_l[i] * inv8);
        points.push(gens.g[i]);
        scalars.push(a_r[i] * inv8);
        points.push(gens.h[i]);
    }
    EdwardsPoint::multiscalar_mul(scalars, points)
}

/// Monero's `compute_LR`: the `L`/`R` inner-product commitment for one round.
///
/// `Σ_i (a_i·y·8⁻¹·G_i + b_i·8⁻¹·H_i) + c·8⁻¹·H + d·8⁻¹·G`.
#[allow(clippy::too_many_arguments)]
fn compute_lr(
    y: Scalar,
    g: &[EdwardsPoint],
    h: &[EdwardsPoint],
    a: &[Scalar],
    b: &[Scalar],
    c: Scalar,
    d: Scalar,
    inv8: Scalar,
) -> EdwardsPoint {
    let size = g.len().min(h.len()).min(a.len()).min(b.len());
    let mut scalars = Vec::with_capacity(size * 2 + 2);
    let mut points = Vec::with_capacity(size * 2 + 2);
    for i in 0..size {
        scalars.push(a[i] * y * inv8);
        points.push(g[i]);
        scalars.push(b[i] * inv8);
        points.push(h[i]);
    }
    scalars.push(c * inv8);
    points.push(*pedersen_h());
    scalars.push(d * inv8);
    points.push(ED25519_BASEPOINT_POINT);
    EdwardsPoint::multiscalar_mul(scalars, points)
}

// ── Prover ─────────────────────────────────────────────────────────────────────────────────

/// Prove that each `values[i]` is in `[0, 2^64)` for the commitment
/// `masks[i]·G + values[i]·H`.
///
/// The commitments are recomputed from `values`/`masks` (as Monero's prover does); the caller
/// can reconstruct the same points with
/// [`crate::monero::Commitment::new(mask, value).calculate()`] and pass them to [`verify`].
/// `values.len()` must be in `1..=16`; a single proof aggregates all of them.
pub fn prove<R: RngCore + CryptoRng>(
    values: &[u64],
    masks: &[Scalar],
    rng: &mut R,
) -> Result<BulletproofPlus, BpError> {
    let n = values.len();
    if n == 0 {
        return Err(BpError::NoValues);
    }
    if n > BP_PLUS_MAX_OUTPUTS {
        return Err(BpError::TooManyValues);
    }
    if masks.len() != n {
        return Err(BpError::MaskCountMismatch);
    }
    let log_m = log_m_for(n).ok_or(BpError::TooManyValues)?;
    let m = 1usize << log_m;
    let mn = m * N;
    let rounds = LOG_N + log_m;
    let inv8 = inv_eight();

    // V_i = gamma_i/8 · G + v_i/8 · H
    let mut v_scaled = Vec::with_capacity(n);
    for i in 0..n {
        let gamma8 = masks[i] * inv8;
        let value8 = Scalar::from(values[i]) * inv8;
        v_scaled.push(ED25519_BASEPOINT_POINT * gamma8 + *pedersen_h() * value8);
    }

    // Bit decomposition of the values, padded with zero values up to M · 64 bits.
    // aL[i] = 1 for a set bit, aR[i] = -1 for an unset bit (aL - 1 = aR).
    let mut a_l = vec![Scalar::ZERO; mn];
    let mut a_r = vec![Scalar::ZERO; mn];
    for j in 0..m {
        for i in 0..N {
            let set = j < n && ((values[j] >> i) & 1) == 1;
            if set {
                a_l[j * N + i] = Scalar::ONE;
            } else {
                a_r[j * N + i] = -Scalar::ONE;
            }
        }
    }

    // hash_to_scalar(V)
    let mut v_bytes = Vec::with_capacity(n * KEY_LEN);
    for v in &v_scaled {
        v_bytes.extend_from_slice(&v.compress().to_bytes());
    }
    let v_hash = Scalar::from_bytes_mod_order(keccak256(&v_bytes));

    for _attempt in 0..MAX_ATTEMPTS {
        let mut transcript = *INITIAL_TRANSCRIPT;
        let _ = transcript_update(&mut transcript, &v_hash.to_bytes());

        // A = <aL/8, Gi> + <aR/8, Hi> + (alpha/8)·G
        let alpha = sample_scalar(rng);
        let a_point = vector_exponent(&a_l, &a_r, inv8) + ED25519_BASEPOINT_POINT * (alpha * inv8);
        let a_bytes = a_point.compress().to_bytes();

        let y = transcript_update(&mut transcript, &a_bytes);
        if y == Scalar::ZERO {
            continue;
        }
        let z = Scalar::from_bytes_mod_order(keccak256(&y.to_bytes()));
        transcript = z.to_bytes();
        if z == Scalar::ZERO {
            continue;
        }
        let z_squared = z * z;

        // d[j*64 + i] = z^(2(j+1)) · 2^i
        let mut d = vec![Scalar::ZERO; mn];
        d[0] = z_squared;
        for i in 1..N {
            d[i] = d[i - 1] + d[i - 1];
        }
        for j in 1..m {
            for i in 0..N {
                d[j * N + i] = d[(j - 1) * N + i] * z_squared;
            }
        }

        let y_powers = scalar_powers(y, mn + 2);

        // aL' = aL - z ; aR' = aR + z + d·y^(MN-i)
        let mut aprime = Vec::with_capacity(mn);
        let mut bprime = Vec::with_capacity(mn);
        for i in 0..mn {
            aprime.push(a_l[i] - z);
            bprime.push(a_r[i] + z + d[i] * y_powers[mn - i]);
        }

        // alpha1 = alpha + y^(MN+1) · Σ_j z^(2(j+1)) · gamma_j
        let mut alpha1 = alpha;
        let mut z_power = Scalar::ONE;
        for mask in masks.iter().take(n) {
            z_power *= z_squared;
            alpha1 += y_powers[mn + 1] * z_power * *mask;
        }

        let gens = &*GENERATORS;
        let mut gprime: Vec<EdwardsPoint> = gens.g[..mn].to_vec();
        let mut hprime: Vec<EdwardsPoint> = gens.h[..mn].to_vec();

        let y_inv = y.invert();
        let mut y_inv_powers = vec![Scalar::ONE; mn];
        for i in 1..mn {
            y_inv_powers[i] = y_inv_powers[i - 1] * y_inv;
        }

        let mut l_bytes = Vec::with_capacity(rounds);
        let mut r_bytes = Vec::with_capacity(rounds);

        let mut nprime = mn;
        let mut retry = false;
        for _round in 0..rounds {
            nprime /= 2;

            // cL = <a'[0..n'], b'[n'..2n']>_{y} ; cR = <a'[n'..2n']·y^n', b'[0..n']>_{y}
            let c_l = weighted_inner_product(&aprime[..nprime], &bprime[nprime..2 * nprime], y);
            let mut a_high = Vec::with_capacity(nprime);
            for i in 0..nprime {
                a_high.push(aprime[nprime + i] * y_powers[nprime]);
            }
            let c_r = weighted_inner_product(&a_high, &bprime[..nprime], y);

            let d_l = sample_scalar(rng);
            let d_r = sample_scalar(rng);

            let l_point = compute_lr(
                y_inv_powers[nprime],
                &gprime[nprime..2 * nprime],
                &hprime[..nprime],
                &aprime[..nprime],
                &bprime[nprime..2 * nprime],
                c_l,
                d_l,
                inv8,
            );
            let r_point = compute_lr(
                y_powers[nprime],
                &gprime[..nprime],
                &hprime[nprime..2 * nprime],
                &aprime[nprime..2 * nprime],
                &bprime[..nprime],
                c_r,
                d_r,
                inv8,
            );

            let l = l_point.compress().to_bytes();
            let r = r_point.compress().to_bytes();
            let mut lr = [0u8; 64];
            lr[..KEY_LEN].copy_from_slice(&l);
            lr[KEY_LEN..].copy_from_slice(&r);
            let challenge = transcript_update(&mut transcript, &lr);
            if challenge == Scalar::ZERO {
                retry = true;
                break;
            }
            l_bytes.push(l);
            r_bytes.push(r);

            let challenge_inv = challenge.invert();

            // G' ← challenge⁻¹·G'[0..n'] + y⁻ⁿ'·challenge·G'[n'..2n']
            let fold = y_inv_powers[nprime] * challenge;
            hadamard_fold(&mut gprime, challenge_inv, fold);
            // H' ← challenge·H'[0..n'] + challenge⁻¹·H'[n'..2n']
            hadamard_fold(&mut hprime, challenge, challenge_inv);

            // a' ← challenge·a'[0..n'] + challenge⁻¹·yⁿ'·a'[n'..2n']
            // b' ← challenge⁻¹·b'[0..n'] + challenge·b'[n'..2n']
            let a_fold = challenge_inv * y_powers[nprime];
            let mut new_a = Vec::with_capacity(nprime);
            let mut new_b = Vec::with_capacity(nprime);
            for i in 0..nprime {
                new_a.push(aprime[i] * challenge + aprime[nprime + i] * a_fold);
                new_b.push(bprime[i] * challenge_inv + bprime[nprime + i] * challenge);
            }
            aprime = new_a;
            bprime = new_b;

            alpha1 += d_l * challenge * challenge + d_r * challenge_inv * challenge_inv;
        }
        if retry {
            continue;
        }

        let (Some(g0), Some(h0), Some(a0), Some(b0)) = (
            gprime.first().copied(),
            hprime.first().copied(),
            aprime.first().copied(),
            bprime.first().copied(),
        ) else {
            continue;
        };

        // Final round: A1, B and the responses r1, s1, d1.
        let r_secret = sample_scalar(rng);
        let s_secret = sample_scalar(rng);
        let d_secret = sample_scalar(rng);
        let eta = sample_scalar(rng);

        let a1_point = g0 * (r_secret * inv8)
            + h0 * (s_secret * inv8)
            + ED25519_BASEPOINT_POINT * (d_secret * inv8)
            + *pedersen_h() * ((r_secret * y * b0 + s_secret * y * a0) * inv8);
        let b_point = ED25519_BASEPOINT_POINT * (eta * inv8)
            + *pedersen_h() * (r_secret * y * s_secret * inv8);

        let a1_bytes = a1_point.compress().to_bytes();
        let b_bytes = b_point.compress().to_bytes();
        let mut ab = [0u8; 64];
        ab[..KEY_LEN].copy_from_slice(&a1_bytes);
        ab[KEY_LEN..].copy_from_slice(&b_bytes);
        let e = transcript_update(&mut transcript, &ab);
        if e == Scalar::ZERO {
            continue;
        }
        let e_squared = e * e;

        let r1 = a0 * e + r_secret;
        let s1 = b0 * e + s_secret;
        let d1 = d_secret * e + eta + alpha1 * e_squared;

        return Ok(BulletproofPlus {
            a: a_bytes,
            a1: a1_bytes,
            b: b_bytes,
            r1: r1.to_bytes(),
            s1: s1.to_bytes(),
            d1: d1.to_bytes(),
            l: l_bytes,
            r: r_bytes,
        });
    }
    Err(BpError::RetriesExhausted)
}

// ── Verifier ───────────────────────────────────────────────────────────────────────────────

/// Verify a single aggregated Bulletproofs+ proof against its (unscaled) Pedersen
/// commitments `C_i = mask_i·G + value_i·H`.
///
/// Returns `false` on any malformed proof (unparseable point, non-canonical scalar, wrong
/// `L`/`R` count for the number of commitments) or if the verification equation fails.
pub fn verify(proof: &BulletproofPlus, commitments: &[EdwardsPoint]) -> bool {
    verify_inner(proof, commitments).is_some()
}

/// [`verify`] for commitments given as 32-byte compressed ed25519 encodings.
pub fn verify_serialized(proof: &BulletproofPlus, commitments: &[[u8; 32]]) -> bool {
    let mut points = Vec::with_capacity(commitments.len());
    for commitment in commitments {
        match decompress(commitment) {
            Some(point) => points.push(point),
            None => return false,
        }
    }
    verify(proof, &points)
}

fn verify_inner(proof: &BulletproofPlus, commitments: &[EdwardsPoint]) -> Option<()> {
    let n = commitments.len();
    let log_m = log_m_for(n)?;
    let m = 1usize << log_m;
    let mn = m * N;
    let rounds = LOG_N + log_m;

    if proof.l.is_empty() || proof.l.len() != proof.r.len() || proof.l.len() != rounds {
        return None;
    }

    let r1 = canonical_scalar(proof.r1)?;
    let s1 = canonical_scalar(proof.s1)?;
    let d1 = canonical_scalar(proof.d1)?;

    // Rescale the 8⁻¹-offset proof elements (Monero's scalarmult8), clearing torsion.
    let a_point = mul8(&decompress(&proof.a)?);
    let a1_point = mul8(&decompress(&proof.a1)?);
    let b_point = mul8(&decompress(&proof.b)?);
    let mut l_points = Vec::with_capacity(rounds);
    let mut r_points = Vec::with_capacity(rounds);
    for j in 0..rounds {
        l_points.push(mul8(&decompress(&proof.l[j])?));
        r_points.push(mul8(&decompress(&proof.r[j])?));
    }

    let inv8 = inv_eight();
    let mut v_bytes = Vec::with_capacity(n * KEY_LEN);
    let mut v8_points = Vec::with_capacity(n);
    for commitment in commitments {
        let scaled = commitment * inv8;
        v_bytes.extend_from_slice(&scaled.compress().to_bytes());
        v8_points.push(mul8(&scaled));
    }
    let v_hash = Scalar::from_bytes_mod_order(keccak256(&v_bytes));

    let mut transcript = *INITIAL_TRANSCRIPT;
    let _ = transcript_update(&mut transcript, &v_hash.to_bytes());

    let y = transcript_update(&mut transcript, &proof.a);
    if y == Scalar::ZERO {
        return None;
    }
    let z = Scalar::from_bytes_mod_order(keccak256(&y.to_bytes()));
    transcript = z.to_bytes();
    if z == Scalar::ZERO {
        return None;
    }

    let mut challenges = Vec::with_capacity(rounds);
    let mut challenges_inv = Vec::with_capacity(rounds);
    for j in 0..rounds {
        let mut lr = [0u8; 64];
        lr[..KEY_LEN].copy_from_slice(&proof.l[j]);
        lr[KEY_LEN..].copy_from_slice(&proof.r[j]);
        let challenge = transcript_update(&mut transcript, &lr);
        if challenge == Scalar::ZERO {
            return None;
        }
        challenges.push(challenge);
        challenges_inv.push(challenge.invert());
    }

    let mut ab = [0u8; 64];
    ab[..KEY_LEN].copy_from_slice(&proof.a1);
    ab[KEY_LEN..].copy_from_slice(&proof.b);
    let e = transcript_update(&mut transcript, &ab);
    if e == Scalar::ZERO {
        return None;
    }

    let e_squared = e * e;
    let z_squared = z * z;
    let y_inv = y.invert();

    // y^(MN) and y^(MN+1)
    let mut y_mn = y;
    for _ in 0..rounds {
        y_mn *= y_mn;
    }
    let y_mn_1 = y_mn * y;

    // Windowed vector d[j*64 + i] = z^(2(j+1)) · 2^i
    let mut d = vec![Scalar::ZERO; mn];
    d[0] = z_squared;
    for i in 1..N {
        d[i] = d[i - 1] + d[i - 1];
    }
    for j in 1..m {
        for i in 0..N {
            d[j * N + i] = d[(j - 1) * N + i] * z_squared;
        }
    }

    // Challenge products: cache[i] = Π_j challenges[j]^(bit_j(i) ? 1 : -1).
    let mut cache = vec![Scalar::ZERO; mn];
    cache[0] = challenges_inv[0];
    cache[1] = challenges[0];
    for j in 1..rounds {
        let mut slot = (1usize << (j + 1)) - 1;
        while slot > 0 {
            cache[slot] = cache[slot / 2] * challenges[j];
            cache[slot - 1] = cache[slot / 2] * challenges_inv[j];
            if slot <= 1 {
                break;
            }
            slot -= 2;
        }
    }

    // H scalar: r1·y·s1 + e²·( y^(MN+1)·z·Σd + (z²-z)·Σy )
    let sum_d = Scalar::from(u64::MAX) * sum_of_even_powers(z, m);
    let sum_y = sum_of_scalar_powers(y, mn);
    let h_scalar = r1 * y * s1 + e_squared * (y_mn_1 * z * sum_d + (z_squared - z) * sum_y);

    // Gi/Hi scalars
    let mut gi_scalars = vec![Scalar::ZERO; mn];
    let mut hi_scalars = vec![Scalar::ZERO; mn];
    let e_s1 = e * s1;
    let e_squared_z = e_squared * z;
    let mut e_r1_y = e * r1;
    let mut minus_e_squared_y = -(e_squared * y_mn);
    for i in 0..mn {
        let g_scalar = e_r1_y * cache[i] + e_squared_z;
        let h_scalar_i = e_s1 * cache[(!i) & (mn - 1)] - e_squared_z + minus_e_squared_y * d[i];
        gi_scalars[i] += g_scalar;
        hi_scalars[i] += h_scalar_i;
        e_r1_y *= y_inv;
        minus_e_squared_y *= y_inv;
    }

    // Single weighted multiexp check (batch weight = 1): everything must sum to identity.
    let mut scalars = Vec::with_capacity(n + 2 * rounds + 2 * mn + 5);
    let mut points = Vec::with_capacity(n + 2 * rounds + 2 * mn + 5);

    // V_j: -e²·y^(MN+1)·z^(2(j+1))
    let mut v_coefficient = -(e_squared * y_mn_1);
    for point in &v8_points {
        v_coefficient *= z_squared;
        scalars.push(v_coefficient);
        points.push(*point);
    }

    // B: -1 ; A1: -e ; A: -e² ; G: d1 ; H: h_scalar
    scalars.push(-Scalar::ONE);
    points.push(b_point);
    scalars.push(-e);
    points.push(a1_point);
    scalars.push(-e_squared);
    points.push(a_point);
    scalars.push(d1);
    points.push(ED25519_BASEPOINT_POINT);
    scalars.push(h_scalar);
    points.push(*pedersen_h());

    let gens = &*GENERATORS;
    for (scalar, point) in gi_scalars.iter().zip(gens.g.iter()) {
        scalars.push(*scalar);
        points.push(*point);
    }
    for (scalar, point) in hi_scalars.iter().zip(gens.h.iter()) {
        scalars.push(*scalar);
        points.push(*point);
    }

    // L_j: -e²·challenge_j² ; R_j: -e²·challenge_j⁻²
    for j in 0..rounds {
        scalars.push(-(e_squared * challenges[j] * challenges[j]));
        points.push(l_points[j]);
        scalars.push(-(e_squared * challenges_inv[j] * challenges_inv[j]));
        points.push(r_points[j]);
    }

    let check = EdwardsPoint::multiscalar_mul(scalars, points);
    if check.is_identity() { Some(()) } else { None }
}

// ── Serialization ──────────────────────────────────────────────────────────────────────────

/// Serialize in the flat fixed layout: `a ‖ a1 ‖ b ‖ r1 ‖ s1 ‖ d1 ‖ L[0..] ‖ R[0..]`.
///
/// No length prefixes: the number of `L`/`R` entries is derived from the total length (see
/// [`deserialize_proof`]).
pub fn serialize_proof(proof: &BulletproofPlus) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + (proof.l.len() + proof.r.len()) * KEY_LEN);
    for key in [
        &proof.a, &proof.a1, &proof.b, &proof.r1, &proof.s1, &proof.d1,
    ] {
        out.extend_from_slice(key);
    }
    for key in &proof.l {
        out.extend_from_slice(key);
    }
    for key in &proof.r {
        out.extend_from_slice(key);
    }
    out
}

/// Deserialize the flat fixed layout written by [`serialize_proof`].
///
/// `rounds = (bytes.len() - 192) / 64` must be exact and in `6..=10` (the fixed counts for
/// 1..=16 aggregated values). Scalar canonicality and point validity are checked by
/// [`verify`], not here.
pub fn deserialize_proof(bytes: &[u8]) -> Result<BulletproofPlus, BpError> {
    if bytes.len() < HEADER_LEN {
        return Err(BpError::InvalidLength);
    }
    let tail = bytes.len() - HEADER_LEN;
    if tail == 0 || !tail.is_multiple_of(2 * KEY_LEN) {
        return Err(BpError::InvalidLength);
    }
    let rounds = tail / (2 * KEY_LEN);
    if !(LOG_N..=MAX_ROUNDS).contains(&rounds) {
        return Err(BpError::InvalidLength);
    }
    let mut proof = read_header(bytes)?;
    proof.l = Vec::with_capacity(rounds);
    proof.r = Vec::with_capacity(rounds);
    let mut index = 6usize;
    for _ in 0..rounds {
        proof
            .l
            .push(read_key(bytes, index).ok_or(BpError::InvalidLength)?);
        index += 1;
    }
    for _ in 0..rounds {
        proof
            .r
            .push(read_key(bytes, index).ok_or(BpError::InvalidLength)?);
        index += 1;
    }
    Ok(proof)
}

/// Serialize in Monero's transaction (`rct::BulletproofPlus`) form: the flat layout with a
/// varint count before `L` and before `R` (the `keyV` field serialization).
pub fn serialize_proof_with_lengths(proof: &BulletproofPlus) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + (proof.l.len() + proof.r.len()) * KEY_LEN + 4);
    for key in [
        &proof.a, &proof.a1, &proof.b, &proof.r1, &proof.s1, &proof.d1,
    ] {
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&varint(proof.l.len() as u64));
    for key in &proof.l {
        out.extend_from_slice(key);
    }
    out.extend_from_slice(&varint(proof.r.len() as u64));
    for key in &proof.r {
        out.extend_from_slice(key);
    }
    out
}

/// Deserialize Monero's transaction (`rct::BulletproofPlus`) form written by
/// [`serialize_proof_with_lengths`]. Trailing bytes are rejected.
pub fn deserialize_proof_with_lengths(bytes: &[u8]) -> Result<BulletproofPlus, BpError> {
    let mut proof = read_header(bytes)?;
    let mut pos = HEADER_LEN;
    let n_l = read_varint(bytes, &mut pos).ok_or(BpError::InvalidLength)?;
    let n_l = usize::try_from(n_l).map_err(|_| BpError::InvalidLength)?;
    if n_l == 0 || n_l > MAX_ROUNDS {
        return Err(BpError::InvalidLength);
    }
    proof.l = Vec::with_capacity(n_l);
    for _ in 0..n_l {
        let key = key_at(bytes, pos).ok_or(BpError::InvalidLength)?;
        pos += KEY_LEN;
        proof.l.push(key);
    }
    let n_r = read_varint(bytes, &mut pos).ok_or(BpError::InvalidLength)?;
    let n_r = usize::try_from(n_r).map_err(|_| BpError::InvalidLength)?;
    if n_r != n_l {
        return Err(BpError::InvalidLayout);
    }
    proof.r = Vec::with_capacity(n_r);
    for _ in 0..n_r {
        let key = key_at(bytes, pos).ok_or(BpError::InvalidLength)?;
        pos += KEY_LEN;
        proof.r.push(key);
    }
    if pos != bytes.len() {
        return Err(BpError::InvalidLength);
    }
    Ok(proof)
}

fn read_header(bytes: &[u8]) -> Result<BulletproofPlus, BpError> {
    if bytes.len() < HEADER_LEN {
        return Err(BpError::InvalidLength);
    }
    Ok(BulletproofPlus {
        a: read_key(bytes, 0).ok_or(BpError::InvalidLength)?,
        a1: read_key(bytes, 1).ok_or(BpError::InvalidLength)?,
        b: read_key(bytes, 2).ok_or(BpError::InvalidLength)?,
        r1: read_key(bytes, 3).ok_or(BpError::InvalidLength)?,
        s1: read_key(bytes, 4).ok_or(BpError::InvalidLength)?,
        d1: read_key(bytes, 5).ok_or(BpError::InvalidLength)?,
        l: Vec::new(),
        r: Vec::new(),
    })
}

fn read_key(bytes: &[u8], index: usize) -> Option<[u8; 32]> {
    let start = index.checked_mul(KEY_LEN)?;
    key_at(bytes, start)
}

fn key_at(bytes: &[u8], start: usize) -> Option<[u8; 32]> {
    let end = start.checked_add(KEY_LEN)?;
    let slice = bytes.get(start..end)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(slice);
    Some(key)
}

/// Decode Monero's canonical LEB128 varint.
///
/// Mirrors `tools::read_varint` in Monero's `epee`: at most 10 bytes, the
/// 10th byte may only carry bit 63, and overlong encodings (a trailing zero
/// group such as `80 00`) are rejected so every integer has one encoding.
fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if shift == 63 && (byte & 0xfe) != 0 {
            // Only bit 63 fits in the 10th byte and it must terminate.
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if shift > 0 && byte == 0 {
                // Overlong encoding: the final group contributes no bits.
                return None;
            }
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monero::Commitment;

    /// Deterministic SplitMix64 generator so every prover test is reproducible.
    struct TestRng(u64);

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                let len = chunk.len();
                chunk.copy_from_slice(&bytes[..len]);
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for TestRng {}

    fn hex32(s: &str) -> [u8; 32] {
        let v = hex::decode(s).expect("hex");
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    /// Upstream Monero `tests/data/fuzz/bulletproof-plus/BP*`: a serialized `fuzz_input`
    /// (`keyV` of `8⁻¹`-scaled commitments, then a `BulletproofPlus` with varint counts).
    fn parse_fuzz_input(blob: &str) -> (Vec<[u8; 32]>, BulletproofPlus) {
        let bytes = hex::decode(blob).expect("fuzz blob hex");
        let mut pos = 0usize;
        let count = read_varint(&bytes, &mut pos).expect("commitment count") as usize;
        assert!(count <= BP_PLUS_MAX_OUTPUTS, "unexpected commitment count");
        let mut commitments = Vec::with_capacity(count);
        for _ in 0..count {
            commitments.push(key_at(&bytes, pos).expect("commitment key"));
            pos += KEY_LEN;
        }
        let proof = deserialize_proof_with_lengths(&bytes[pos..]).expect("proof from fuzz blob");
        (commitments, proof)
    }

    /// Monero stores `8⁻¹·C` in `proof.V`; `verify` wants the unscaled commitment `C`.
    fn unscale(commitments: &[[u8; 32]]) -> Vec<EdwardsPoint> {
        commitments
            .iter()
            .map(|key| mul8(&decompress(key).expect("valid commitment point")))
            .collect()
    }

    /// Monero `tests/data/fuzz/bulletproof-plus/BP0` (1 value, 6 rounds).
    const BP0: &str = "01b28b4c50fb29d8f1a69868bc4a723f43c7d3e4cb660a42b51f81ddfd2ae249d77f4126880530ad334f377e24f41de7ce2cda2b58e6c43336c59198e33542a7249d8866e23abaa7f30abcea4a6c9a3fce7cbf1a2b1e2e413df048c951eed8c8661cc135bd278071b0397eb81abb3347a619c567f21d941de64f0b73b45cfaecd81d892dddb5f34b98828c6449f8322d10e9ba69d91f39f88e3c6cdeed9bb35f0e46bf0ada9ba20c1b368c21f6d7078e41b19c7af03e6adafc95fba06d04bf0a0aec405498e445d3f3ee0993b994bfa497fae8691bd13072798115a17f5e6c33070623409113c15f00d34e743fb74a17916f6fd3ea096a9af6c2c9c3ff282ae833950e1ca64db3ca5d8d56d6a10865af301c9e30bf7a6119883b3da95cfa3c62b6cc5b6733dd1cba9f0694126f6e1e456adab24aac6efed131c21f86a9efff57434abd12968d44e45b3775615ade275a7fcbae36320c5b839a927fbc05a4ef1e50c10d0e03331837f1712c883cc8c832835100eec92505f6957a85fe34a0c71690c5401eb51370da0de77f024249826e0852905717b981c3c7c0f8963defb28d80ba064148eaa037973d40dddf234006d78d5e3f9d2247723f53ce3c1b32f260d41959ece6be890a3bf477b849724c6109edffb6dfd86ec5a52fe6489214e932f42d172dc1588a3e480b0ad688efad8069121d53566d71c012fa7643d8980a6421ce3590accf1d35913b217d9cbcdcbc7b8dd2398e4257f77dcf686d638f33acd7a409320c801c3b019e5f82f9d12b82468b805438c9ccbdb3684f2c354e515e566cc0595d652084c46ec097f496f98d5ef40319e4e8427935190f14a64d78e84ed74b";

    /// Monero `tests/data/fuzz/bulletproof-plus/BP1` (2 values, 7 rounds).
    const BP1: &str = "022714eb42eeaff3c123891b84335cd74212645787745a889d147a6fd761a4b6adb4493bc003da1f3e0a49f575cee1ca911a07253fc4d8525b638e15ef0e532d55335cbd188a75dab700e924a314a7baa6c43da0c0511c72ed8035e67cb9a68e4806524d3db08efc0f48b574108267fb10b8f7cd453718b6bfdd4901ac3d5b1c671b60e090230c3821faa74901aec6dfe5fca2a6ba85fc56bba2804719328eb08ef52346ab7f98b2c0a89f8834a6d045834892283203a0ae48f9160a4c1b89dc0ce66ccbd7962c58723e11e91c585d96e808387a46fce163c422244691dfd0d00a81ce59f70216b8b94979105b4c9c1441db7fa967d612a00795b950d5f7c648050731e73865cdac54b5b0815465fa8b90823684fc013bf0372625f18a015ce2745d472f9bc0534e9ff45fb235736fd0512bff65daedf45dad4aa85a06d3973ab7b1cd1b4ebed3a1969ae3fb2c926dd4c2788d1175e94f37fbaba608395bfa48b45f028c89b92997fb0b5b3deda2880e557a8ea7c31fc802aadc6a4e64acea9edb3d1c2302dc4b54f4565f45ea62bb120e080ac78d378d465c994c5c9388f44c91b23f1d7949e09a361714b62fca84b9c15a1de0184b54d977d02d964a826fa71f7107028a5922a36cc7581b1274f6ad6d6dc16cdcb6cf8f14463b3260064f452b4107260bfb1dae8dc5c9932d01d8adbe2a0ea55c22d254fcd8d2e1975daf5b6729ac268592e43120de5af43f382d0059d166926f18b7c0e9c84a76b10e665fb000936e7263065bc0eb8177431f4464a1c7332ba40527b6176f7041e3ab5ddd25040e45ccb456193beff660b44d5367418d7a9d4e82d028ca0bb4991bda963cefe9ad63f5fb0f768621e014d342c55a6f33285cbbe9ea6b4816b4dc1d9b049cb61f01498260cdbbde1e1afcf531112ad2900bba309fe85c4f9b46393a4f998ddd9565bf9c1fa9c2abd1692611ae1b203c895d7108fe591d589cd7e10c9e3c8e4a129f";

    /// Monero `tests/data/fuzz/bulletproof-plus/BP2` (4 values, 8 rounds).
    const BP2: &str = "046c9121cdda6490818edc5ccf474f6f66d585dad01791e3f00b0a197e616fda98fe686c538e1b12ebbdf839c84096f2987d8040fa2fc1673519caaacfcf4e72dc10f648e1a7a2691f16d47811b1d4c46e17df9d1f33043c0a0d66d83e455ab1cd92796d6bae1acb01f4db0823db31b96c8c6e0073a233650e01efe2393bf148282f4d2b7bffb0ec99baa3f95c5be91dd2d2bea42798c51f8d6039aaad0307d5d0fd82106393c59eb6844714b6bf5efa1fedd29a37ef48f33bba8b88c613dc90029cad55c8485025546c2f5298ac008a602cd788a8a089bd0495acd00ece889239ddb32a2b11bc5cfa812baea8750bebc60e1e6aeb6f39746dcdc84e3a42486a0a0885c8bbc15a8a188604e43fdc73e12589375e90b5b3db9b81baaa0c2fef59000891f1d059c2a58b79a82f6341c05ee2a278c10ea01df632b7f45557c6849a000896f9eb79784608ad3cc3fc12cd6622d07285e80913c3e229c5aa7746422c818e394371a27ce6290134928585c0ec7d7e97efc92bd7b03f77fa72219bcfa58375b87cb0d47a57c7bf8cb7fbad7f4fafc28f28bf4dab80b971608df769a11203ec58780ccc53e2e50efc648f699215948fd677a78d9d3ab2fbadf9e33df331f115a39489cce6e692c189ef51e74c28a667dee844cb16bf23d9d7735060e3ae98b868146a7aad77e9253856c1c03d8f3ad516ae2701f3e0be0b39b0f84238b3c987c397efbed701e37da4a1ab5dc319eaa110a3f97b6668e6476924f3e627280a7647dbfa843d214f92364b0c80085ea5e02c5ae0f849b82514e5f2cf81c36dd4b5089d22c753c3eb448c6b32ddc5308a8685a71cc8ac47f42661fec7c160f5c72f5628647a568e786c27486378816c585f9fc402adad1d2d7f8bb4ea199cc1484ba2fb70c7ee2e7f84b6f7e702191fbd130679466e58460b66fec12aa67cec201118c113f155840683c71d4cc45fa90f1e2ea920eac4ddc82af2e2ac45de537edfd87794bc1015612d8b934fcc8ec5dced4770d880225226da19ab9e2ee8e72b51314fd0d0d9e5b9d825f9657bfca9480345c0e8a78abceefceb02945a6ea8cbada0dc22b07bd04cb2308ed058f3b56a243cc04877fedc4408508757d755728ec80efeec5a6a274ca0afb724e0e166174ea0bda81c7ced1e9514c5289c42f0490f6e";

    /// Monero `tests/data/fuzz/bulletproof-plus/BP3` (8 values, 9 rounds).
    const BP3: &str = "08b6bb571e8874a1e97621c888174ca01a60be61854ebe201562faf83824e61a89540a3ef47e938676182c9b235afb20ab5258e8cd7cda93d963f1d023415b4c68e7e5e7c7c415080aa914298cdb9e0a2c29a2fbb38f72bb4607921951bde13d7869153e7aa157febba834f80e5dcf50f69daf3bf1744552a78ee222e6f0c022054adde9461f887026765c2ec64cf409ba7b44f4710622ac0ca23f0e19b3b7db5a9874df52282851d8ac6a76171fba929be62fe003f8031f2fa7cac52c20fad6f8c5494eb621be5dde6bb8011069545b96c068dcc5b76c7f8356f1d9e55a1a3e491f9df04f27ed28e322d0b5cb60d1f59424fd863801518a0f5efb1650735003d2f0efec3d61269e015a8ad217df86c14c2280fbb1cb3f2d3e88ee420a37a8945b9639793540b0536ff05832efb339d2f656076b10ea4cc122f79ed40a6f7bb027cb0d576585d417ffb2b0ab52c663eedad152d951e294a20f6c12d5ab8c6efcf9264337896a12ab1e3cbc533e5d30ac1aeedc8f805f03e16820bc4189bfb05b0fcf1b4aa08a33c7b93a82f016415cd3337e195ff2cc73403d419fca14c947f60bbb635c2664a31c2e8d327df3da04ee2968b7b9492ea961b6e873333942b0a705091a7bdbfdeafe1b2556a6060f71f472cfe07705153ec93395d0816e7d2a40f3ddad03867c4aa51641155fa3a5996cb0eaa85ec8e1d1ba92e986bec9e426129b5f2c19d0efb9e45269a201f0697b88311354b12b48b00bb85d33889cd008043325b275474a9b969aefc6fb0c92472439cfaaef32bed9609ad8bc33b8bb5028cabed6d6625aef9dde6b137ec6396b8a9607f01f11762701ad4d21822b42047f47de50efb6f842c1f2c0240c852078a3718c6e1f1336cbcc0dd9cc8f0e6f3a6392a0eedf30186a6e8d85790cd24fd95513b54b829f51cbb15471fdc3a92de4ad0431aeb6f774b6fd24f1430416bdef668fbfb62ae6f7835987dd09b93df2a0b1f31fa20c38437ba243228b08830366774ec51b0e5b6ef9b6ab1301e73261dd32c88109bd5c49d4c3c40f9e94b05e74e8c09dd52f3367df9ca36cebfd669ae884622fa85c180db15f3cf9dc7e80eaf5020192e743d577182d59ec3f87b6afd409f1d1d6f725b9b4d9dc3490e69be48767169917342c79300b404f8277cd7786c2cec03248fb85a8096881db7409b83cf48fd70d4998472f3eb090a9aba115386c8c3480bc4b3d8ab188407feb0e6b67b8e518d0a74dff258d48c47a0cbf83ed0cb4b40e123222e8d91b0fd6e8fe5da622ad78c8dfc39de3d387923aabd7ea6f11eaf185be8651f062f1cea8005fcc65dbf493f8ebb321b393be8492e7ff48b3e6d42dfe24e5f9521799364c18aac7d1ac499c2b39a0e544d31b89b5f308d3c01c7ebdabfab61e8912e42a79b8cf4b8bd931a9ed389dcf720c4c306fd927db7180d185ad";

    /// Monero `tests/data/fuzz/bulletproof-plus/BP4` (16 values, 10 rounds).
    const BP4: &str = "10cee4402df360b63d06e7b4b1f349a096728ea3f5e4938b6fda755857992bbe073717a107eec9bafe895c669c790a1ca43af1191848b8299b2b04b1d554dc92dc7875eec16ab4fac13a21cd129c1ba38e25bf99edf1c74419559c1c1e5dc428f1feecb1e4a578f4db6337f5f1e6d7e82fc3c2bb43549af115bcbe83cc89e77d04cab838b15c29ea7d6e770d12a8b7f2eff4287d9d34a949fcd1207773850b92655327fa8db34068d6436e7e9a6e7ed2f8b19825877a64dcf34dfbeb7f9365ad5170ec50a316238947c2f6f579a22888b1e62d845546b18ab2d4001be724bbdbd2f441b88685160b22135f852e87a3bdfe1aed6f444d9de1ca2ca99812725e2ac752086ac18aa5ac7a39c5f512469e9f200962fc3064f02da7c64641c0fa27e6b5e338d48904c18d6d6944f30c171bf9927a56791c8f698a447083460b95f1ee7be9eb420df1a5bf94d09669571b15319cb05de42c2762f043f19afc69487950851c8e207050104284998a46d8b06dfca06c22d8fabee6120179d4a02184867d9605ac88f22fd3b250dfdc83945c497ab14ada53e9f3600b9fc1342da63ba0daefe61b28aca1173b94e64327a3b7f219c648b32a14f44100270345f6dcdfec7843245c8bdaa4aa7946cda54cbac8fae16ffba9a964d8f3f3d66bd62ec291f6053bdbb00becfc06e10a5bedbbd318eb978902d579205f476f89e3f53904e3456636e2876257f292d95d1619e58d878b168cfdb57258cbb6b7be6a43c254ef04caa5ac29c7f06a73d24a96c6688d8c85f832328fce0469d398395d474209f91b2802df8d3e0531aa4fdf7aa3d4faecfe0c0f8084dfdd11a7ef9e1bd9d904fdd816d6bbef42a17ad107b55e536a414d438458c361602e5214e416d4bc0092adb4900f89abacb564417e7e2d9b9c7b9dcd1ed88e98ac90149e788c88c39f44fa74ef094d29993b116b3fc5dfbfd8f2718d22c44231e0adae7b0365913ddceab46252060a6f8e19eaf0b0a0e0ffb7d32b50e629f03de788b28524040cea5fdbaeb58b20caf8615aebc5bab1aeb5be2afe2c1ec75d0550971bbd281974a62d29eebdfd3e8a6044ef4dd98690a0425fb9914ec5ace6e5dc262b6396a45d9e930a9428f7a421461c9548cb1939f07598f2204121600fb26dcbd6f8a1a2e0189d6bf2c67216fb9a2ecf575b901d80fbdc42557f0658b50f6a56a8eb22bf9110c1fef86773a7745450fcf21903d1802a9aef3f751935fa36a8ff3226d6d7e79113bcd5afb6d949d9dfea421637fefa01520730199cc33db07e790adb8949931f37962b676ba00cdf85ef2c196448cbe231b0c6591fe438484e05d8c73b413bac7b2f7b4ed5ce84b93add1ac9194d34bad77cba5785624460c94d3cc0acc2d75df8780b4db201bae374e43080dbf423c09e1360a256cb1f566960058e34183bbe435c32d558b0600a95cc167ba92ce058207632ee5de5b8cb19ee3da9220f8edc25f697663da8e6a41a6161cd476d844326469527817391f0332bffd702ee8abdadd28a55fbc125d953ea7b3e34f0faaea6645fcf3dc7ca4500fde705fa261990882acf78bbbf0fca7570b532524098256fb2a8e982925f2b90cadde30a501ab7d2920bde0db8d6058f5c6ab7ca331507f29e9bc99835928ab50bffa75ae32db30148320953d1b07004e5480e9dda31a6313dbaf88945183204d5424247129636085fc450ff7a84aa83e987322ebf1a6dc686d3a2209663a31b3127316ce010e54437ed8dc06b7dd41d27fc250052aa5652626dbec277f4e06b0d103c1acc53750c35bc399463ec59a7826d75fc03058ae52afc5b47c35b2e20bd5e649d450e27c9ce16e65097b014522e6af4cbfd6de74c98df6ef8246620dea6346cc58710a2cbca233fb8bad2e1";

    /// `outPk` (commitments) of mainnet RCT type-6 transaction
    /// `2f650db5bafd37ce8982f37ee443f2ecf0a8f08f639591583aecb6cd74d5a80c` (4 outputs).
    const TX6_OUTPK: [&str; 4] = [
        "9c4bc6ac562b6859a40ad8f3bc85ca35c98badb4b4c5d43832f330d6fedb08e8",
        "f9e2acd339c648bf03957cb02aa69b8ab15326e3bbe1ce35df677306edabd89e",
        "5635f226a743068500e25028fbdbf1ea19d0921a27c8baec842b753080f407ee",
        "4b9a87f2c525e9bfb61fb4d14187c0577e799bf20e53a86359cb75f40ee4d291",
    ];

    /// `rct_signatures.p.bulletproofs_plus[0]` of the same transaction.
    const TX6_PROOF: [&str; 6] = [
        "7c2b59e7278c94b6296dee9ac65ed5ccf61a77ba4f1b3edfb13c5d02748763b2",
        "3a6bac2f6a891b474d55b625030b35f9b7b564e747afd4cb8e1ce830a9bc59fd",
        "6e146443965494f94a8433de054080fcb71f8d48803598cc91db3c7b3fd190ea",
        "8ff5f67980a63de4cb9cd06568a9b27aa994992bc33d70990225acb09faf6806",
        "6aa27c1118c685cb8f3516c3b664450fabdced384de01650d6455287bc0f210a",
        "aa5c173c491844155736a64d7cbdda79f0c8a5ccc07d187ca112664a0e6eb500",
    ];
    const TX6_L: [&str; 8] = [
        "7178983179f1ba2ffb030d577638001b58f5e621b4723e5b0bd0853fb430113d",
        "03efd026660a18a23c7582e9788f770212b604759aa242b35b3ca4a835bb1888",
        "1c8593ac4247ba51ea95946cf079721588bac494f563a687fe1010818caa9458",
        "3969b0f4a4a40eeee395cbb7881a53d98cad51b1e5d12c7071a7424b4c534e32",
        "c53a31b11e6151edd0a13ef9695021bff9bd4c62df9a62d9e0fbd01e750d0b6a",
        "bc56cc96d55ef06f6428b42fc63f6610633ecf023211e64a1ff89dcabfeeb4b9",
        "38e64312dcc849929e8d4a290eff601e06dc65141665d7b312ac1f0f859a00fd",
        "6d6ccf7dc695e7ae3cf44bed1d9c8659ee3451dd3498f462912ba881a473c9bc",
    ];
    const TX6_R: [&str; 8] = [
        "66e4fb33114b2ef7c25869f9cc3c40a06fc2407e2c678126ff1c38a35c5c949b",
        "c219fb33ba15730510c41554c727d5adfce33a518148234e0aa5411cb20c115e",
        "749792ad47ee19e9f1544dba61593d95cb98d4720a8ae6e60146416d673e5707",
        "c3de31d91043422ab848d4676a6845ced6e7075c5a09bc8b4e0ad706c8c07bda",
        "527a7325771438e04f37517f3ca5262ef2ddfc9e13db988a90c50be5422a83ad",
        "75b93f4faae980d6e6a3abfd0e96387121101afaf55f425dc876d9a8735c1e29",
        "d823e19fee5e502c18d16ec9225f232cfbc3dcd143aaa1904f42e880b612beee",
        "a3e5a745a7f32e6b2135a75f71117e2947c99647f14702417a9a76f6130b5d62",
    ];

    #[test]
    fn upstream_monero_fuzz_vectors_verify() {
        for (name, blob, expected_n) in [
            ("BP0", BP0, 1usize),
            ("BP1", BP1, 2),
            ("BP2", BP2, 4),
            ("BP3", BP3, 8),
            ("BP4", BP4, 16),
        ] {
            let (scaled, proof) = parse_fuzz_input(blob);
            assert_eq!(scaled.len(), expected_n, "{name}: commitment count");
            assert_eq!(
                proof.l.len(),
                LOG_N + log_m_for(expected_n).expect("log_m"),
                "{name}: rounds"
            );
            assert_eq!(proof.l.len(), proof.r.len(), "{name}: L/R lengths");
            assert!(
                verify(&proof, &unscale(&scaled)),
                "{name}: upstream Monero proof was rejected"
            );
        }
    }

    #[test]
    fn upstream_mainnet_rct_type6_proof_verifies() {
        let commitments: Vec<EdwardsPoint> = TX6_OUTPK
            .iter()
            .map(|key| decompress(&hex32(key)).expect("outPk point"))
            .collect();
        let proof = BulletproofPlus {
            a: hex32(TX6_PROOF[0]),
            a1: hex32(TX6_PROOF[1]),
            b: hex32(TX6_PROOF[2]),
            r1: hex32(TX6_PROOF[3]),
            s1: hex32(TX6_PROOF[4]),
            d1: hex32(TX6_PROOF[5]),
            l: TX6_L.iter().map(|key| hex32(key)).collect(),
            r: TX6_R.iter().map(|key| hex32(key)).collect(),
        };
        assert_eq!(proof.l.len(), LOG_N + 2);
        assert!(verify(&proof, &commitments), "mainnet proof rejected");

        let serialized_keys: Vec<[u8; 32]> = TX6_OUTPK.iter().map(|key| hex32(key)).collect();
        assert!(verify_serialized(&proof, &serialized_keys));

        // Monero's on-chain encoding round-trips.
        let on_chain = serialize_proof_with_lengths(&proof);
        assert_eq!(
            deserialize_proof_with_lengths(&on_chain).expect("on-chain decode"),
            proof
        );
        // ... and so does the flat layout.
        let flat = serialize_proof(&proof);
        assert_eq!(flat.len(), HEADER_LEN + 2 * 8 * KEY_LEN);
        assert_eq!(deserialize_proof(&flat).expect("flat decode"), proof);
    }

    #[test]
    fn prove_serialize_verify_roundtrip_for_all_aggregate_sizes() {
        for n in 1..=BP_PLUS_MAX_OUTPUTS {
            let mut rng = TestRng(0x5eed_0000 + n as u64);
            let values: Vec<u64> = (0..n)
                .map(|i| match i {
                    0 => 0,
                    1 => u64::MAX,
                    _ => rng.next_u64(),
                })
                .collect();
            let masks: Vec<Scalar> = (0..n).map(|_| sample_scalar(&mut rng)).collect();

            let proof = prove(&values, &masks, &mut rng).expect("prove");
            let commitments: Vec<EdwardsPoint> = values
                .iter()
                .zip(&masks)
                .map(|(value, mask)| Commitment::new(*mask, *value).calculate())
                .collect();
            assert!(verify(&proof, &commitments), "n={n}: proof did not verify");

            let rounds = LOG_N + log_m_for(n).expect("log_m");
            assert_eq!(proof.l.len(), rounds, "n={n}: rounds");
            assert_eq!(proof.r.len(), rounds, "n={n}: rounds");

            let flat = serialize_proof(&proof);
            assert_eq!(flat.len(), HEADER_LEN + 2 * rounds * KEY_LEN);
            let parsed = deserialize_proof(&flat).expect("flat decode");
            assert_eq!(parsed, proof);
            assert!(verify(&parsed, &commitments), "n={n}: decoded proof");

            let on_chain = serialize_proof_with_lengths(&proof);
            let parsed_oc = deserialize_proof_with_lengths(&on_chain).expect("on-chain decode");
            assert_eq!(parsed_oc, proof);
            assert!(verify(&parsed_oc, &commitments), "n={n}: on-chain proof");
        }
    }

    #[test]
    fn prover_is_deterministic_and_seed_sensitive() {
        let values = [5u64, 6, 7];
        let masks = [
            Scalar::from(11u64),
            Scalar::from(12u64),
            Scalar::from(13u64),
        ];
        let first = prove(&values, &masks, &mut TestRng(99)).expect("first");
        let second = prove(&values, &masks, &mut TestRng(99)).expect("second");
        let other = prove(&values, &masks, &mut TestRng(100)).expect("other");
        assert_eq!(first, second);
        assert_ne!(first, other);

        let commitments: Vec<EdwardsPoint> = values
            .iter()
            .zip(&masks)
            .map(|(value, mask)| Commitment::new(*mask, *value).calculate())
            .collect();
        assert!(verify(&first, &commitments));
    }

    #[test]
    fn tampered_proof_value_or_commitment_is_rejected() {
        let mut rng = TestRng(42);
        let values = [1u64, 0xdead_beef_u64];
        let masks = [sample_scalar(&mut rng), sample_scalar(&mut rng)];
        let proof = prove(&values, &masks, &mut rng).expect("prove");
        let commitments: Vec<EdwardsPoint> = values
            .iter()
            .zip(&masks)
            .map(|(value, mask)| Commitment::new(*mask, *value).calculate())
            .collect();
        assert!(verify(&proof, &commitments));

        let mut bad = proof.clone();
        bad.a[0] ^= 1;
        assert!(!verify(&bad, &commitments), "tampered A");

        let mut bad = proof.clone();
        bad.a1[7] ^= 0x80;
        assert!(!verify(&bad, &commitments), "tampered A1");

        let mut bad = proof.clone();
        bad.b[31] ^= 1;
        assert!(!verify(&bad, &commitments), "tampered B");

        let mut bad = proof.clone();
        bad.l[0][0] ^= 1;
        assert!(!verify(&bad, &commitments), "tampered L[0]");

        let mut bad = proof.clone();
        bad.r[1][15] ^= 4;
        assert!(!verify(&bad, &commitments), "tampered R[1]");

        let mut bad = proof.clone();
        let r1 = canonical_scalar(bad.r1).expect("r1") + Scalar::ONE;
        bad.r1 = r1.to_bytes();
        assert!(!verify(&bad, &commitments), "tampered r1");

        // Same proof against a commitment to a different value.
        let mut wrong = commitments.clone();
        wrong[0] = Commitment::new(masks[0], values[0] + 1).calculate();
        assert!(!verify(&proof, &wrong), "tampered value");

        // Same proof against the wrong number of commitments.
        assert!(!verify(&proof, &commitments[..1]));
        assert!(!verify(&proof, &[]));
        assert!(!verify(
            &proof,
            &[commitments[0], commitments[1], commitments[0]]
        ));
    }

    #[test]
    fn torsion_shifted_proof_elements_are_rejected() {
        // First torsion element of Monero's `tests/unit_tests/bulletproofs_plus.cpp`.
        const TORSION: &str = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa";
        let torsion = decompress(&hex32(TORSION)).expect("torsion point");

        let mut rng = TestRng(7);
        let values = [7u64];
        let masks = [sample_scalar(&mut rng)];
        let proof = prove(&values, &masks, &mut rng).expect("prove");
        let commitments = vec![Commitment::new(masks[0], values[0]).calculate()];
        assert!(verify(&proof, &commitments));

        let shifted = |key: &[u8; 32]| -> [u8; 32] {
            (decompress(key).expect("point") + torsion)
                .compress()
                .to_bytes()
        };

        let mut bad = proof.clone();
        bad.a = shifted(&proof.a);
        assert!(!verify(&bad, &commitments), "torsion on A");

        let mut bad = proof.clone();
        bad.a1 = shifted(&proof.a1);
        assert!(!verify(&bad, &commitments), "torsion on A1");

        let mut bad = proof.clone();
        bad.b = shifted(&proof.b);
        assert!(!verify(&bad, &commitments), "torsion on B");

        let mut bad = proof.clone();
        bad.l[0] = shifted(&proof.l[0]);
        assert!(!verify(&bad, &commitments), "torsion on L[0]");

        let mut bad = proof.clone();
        bad.r[5] = shifted(&proof.r[5]);
        assert!(!verify(&bad, &commitments), "torsion on R[5]");

        let mut wrong = commitments.clone();
        wrong[0] += torsion;
        assert!(!verify(&proof, &wrong), "torsion on V");
    }

    #[test]
    fn verify_rejects_malformed_points_and_scalars() {
        let mut rng = TestRng(1234);
        let values = [3u64];
        let masks = [sample_scalar(&mut rng)];
        let proof = prove(&values, &masks, &mut rng).expect("prove");
        let commitments = vec![Commitment::new(masks[0], values[0]).calculate()];
        assert!(verify(&proof, &commitments));

        let mut bad = proof.clone();
        bad.a = [0xffu8; 32];
        assert!(!verify(&bad, &commitments), "undecodable A");

        // The scalar order itself is non-canonical (== l).
        let mut bad = proof.clone();
        bad.r1 = hex32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        assert!(!verify(&bad, &commitments), "non-reduced r1");

        // Wrong rounds for one commitment.
        let mut bad = proof.clone();
        bad.l.push(bad.l[0]);
        bad.r.push(bad.r[0]);
        assert!(!verify(&bad, &commitments), "extra round");
    }

    #[test]
    fn prove_rejects_invalid_inputs() {
        let mut rng = TestRng(3);
        assert_eq!(prove(&[], &[], &mut rng).err(), Some(BpError::NoValues));
        let values = [1u64; BP_PLUS_MAX_OUTPUTS + 1];
        let masks = vec![Scalar::ONE; BP_PLUS_MAX_OUTPUTS + 1];
        assert_eq!(
            prove(&values, &masks, &mut rng).err(),
            Some(BpError::TooManyValues)
        );
        assert_eq!(
            prove(&[1u64, 2], &[Scalar::ONE], &mut rng).err(),
            Some(BpError::MaskCountMismatch)
        );
    }

    #[test]
    fn deserialize_rejects_bad_lengths() {
        let mut rng = TestRng(11);
        let proof = prove(&[1u64], &[Scalar::from(2u64)], &mut rng).expect("prove");
        let flat = serialize_proof(&proof);
        assert_eq!(flat.len(), HEADER_LEN + 6 * 2 * KEY_LEN);

        assert_eq!(
            deserialize_proof(&flat[..flat.len() - 1]).err(),
            Some(BpError::InvalidLength)
        );
        assert_eq!(deserialize_proof(&[]).err(), Some(BpError::InvalidLength));
        let mut trailing = flat.clone();
        trailing.push(0);
        assert_eq!(
            deserialize_proof(&trailing).err(),
            Some(BpError::InvalidLength)
        );
        // Rounds below 6 cannot be a Bulletproof+.
        assert_eq!(
            deserialize_proof(&flat[..HEADER_LEN + 5 * 2 * KEY_LEN]).err(),
            Some(BpError::InvalidLength)
        );

        let on_chain = serialize_proof_with_lengths(&proof);
        let mut trailing = on_chain.clone();
        trailing.push(0);
        assert_eq!(
            deserialize_proof_with_lengths(&trailing).err(),
            Some(BpError::InvalidLength)
        );
        assert_eq!(
            deserialize_proof_with_lengths(&on_chain[..on_chain.len() - 1]).err(),
            Some(BpError::InvalidLength)
        );
    }

    #[test]
    fn varint_matches_monero_encoding() {
        assert_eq!(varint(0), vec![0x00]);
        assert_eq!(varint(127), vec![0x7f]);
        assert_eq!(varint(128), vec![0x80, 0x01]);
        assert_eq!(varint(16383), vec![0xff, 0x7f]);
        assert_eq!(varint(16384), vec![0x80, 0x80, 0x01]);
        let mut pos = 0;
        assert_eq!(read_varint(&varint(2047), &mut pos), Some(2047));
        assert_eq!(pos, 2);

        // Canonical max u64 (10th byte carries only bit 63).
        let max = varint(u64::MAX);
        assert_eq!(max.len(), 10);
        assert_eq!(max[9], 0x01);
        let mut pos = 0;
        assert_eq!(read_varint(&max, &mut pos), Some(u64::MAX));
        assert_eq!(pos, 10);
    }

    #[test]
    fn overlong_and_overflowing_varints_are_rejected() {
        for bad in [
            &[0x80u8, 0x00][..],
            &[0x80, 0x80, 0x00],
            &[0xff, 0x80, 0x00],
            // 10th byte has bits beyond bit 63 or continues past 10 bytes.
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
            &[
                0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x81, 0x00,
            ],
            &[0xff; 11],
        ] {
            let mut pos = 0;
            assert_eq!(
                read_varint(bad, &mut pos),
                None,
                "non-canonical varint {bad:02x?} must be rejected"
            );
        }

        // Proof serialization with an overlong L-count must fail too.
        let proof = BulletproofPlus {
            a: [1; 32],
            a1: [2; 32],
            b: [3; 32],
            r1: [4; 32],
            s1: [5; 32],
            d1: [6; 32],
            l: vec![[7; 32]],
            r: vec![[8; 32]],
        };
        let mut encoded = serialize_proof_with_lengths(&proof);
        // Replace the single-byte L count (1) with the overlong 0x81 0x00.
        let count_pos = HEADER_LEN;
        assert_eq!(encoded[count_pos], 1);
        encoded.splice(count_pos..=count_pos, [0x81, 0x00]);
        assert_eq!(
            deserialize_proof_with_lengths(&encoded),
            Err(BpError::InvalidLength)
        );
    }
}
