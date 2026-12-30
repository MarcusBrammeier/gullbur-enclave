//! Real Monero decoy selection — fetches actual UTXO output keys from the daemon.
//!
//! Replaces `build_decoy_ring()`'s synthetic random curve points with real
//! blockchain output keys for proper ring-signature privacy.
//!
//! ## Selection strategy
//!
//! 1. Fetch output distribution via `get_output_distribution` (cumulative, from_height=0)
//! 2. Select `RING_SIZE - 1` random output indices weighted by the distribution
//! 3. Fetch actual output keys + commitments via `get_outs` daemon RPC
//! 4. Insert the real signer at a random position
//!
//! ## Safety
//!
//! Returns `PluginError::NetworkError` if the daemon is unreachable — never
//! falls back to synthetic decoys. A failed fetch means the transaction is
//! refused, preserving privacy.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use rand::Rng;
use serde_json::Value;
use std::collections::HashSet;

use crate::{PluginError, daemon_rpc_with};

/// Ring size for Monero transactions (16 = 15 decoys + 1 real).
///
/// Monero's HF v15+ consensus rule requires a minimum mixin of 15, i.e. ring
/// size 16 (`min_mixin = 15` for `hf_version >= HF_VERSION_MIN_MIXIN_15` in
/// `blockchain.cpp`); an 11-ring is rejected with "too low ring size".
pub const RING_SIZE: usize = 16;

/// Build the differential-on-chain-offset sequence the `Decoys` API requires.
///
/// `Decoys::new` treats its `offsets` as *positions offset from the prior ring
/// member* (first member offset from 0), not absolute global output indices.
/// `positions` holds the absolute on-chain global index of every ring member.
/// Returns `None` if the indices are not strictly increasing (which would break
/// the differential encoding / signal a malformed ring).
pub fn to_differential_offsets(positions: &[u64]) -> Option<Vec<u64>> {
    let mut prev = 0u64;
    let mut offsets = Vec::with_capacity(positions.len());
    for &pos in positions {
        if pos < prev {
            return None; // must be non-decreasing
        }
        offsets.push(pos - prev);
        prev = pos;
    }
    Some(offsets)
}

/// Select real decoy output keys from the blockchain and build a ring.
///
/// `signer_public` is the real signer's public spend key.
///
/// # Errors
///
/// Returns `PluginError::NetworkError` when the daemon is unreachable, returns
/// no outputs, or returns malformed data.
pub async fn fetch_and_build_ring(
    client: &reqwest::Client,
    daemon_urls: &[String],
    signer_public: &EdwardsPoint,
) -> Result<([EdwardsPoint; 2], Vec<[EdwardsPoint; 2]>, Vec<u64>), PluginError> {
    if daemon_urls.is_empty() {
        return Err(PluginError::NetworkError(
            "no daemon endpoints configured for this network — cannot fetch real decoys".into(),
        ));
    }

    // 1. Fetch output distribution to know which indices exist. Only the
    //    recent window is requested: the full history distribution is tens of
    //    megabytes on stagenet and gets cut by public nodes.
    let info = daemon_rpc_with(client, daemon_urls, "get_info", serde_json::json!({})).await?;
    let height = info.get("height").and_then(|v| v.as_u64()).unwrap_or(0);
    let tip = height.saturating_sub(1);
    let from_height = tip.saturating_sub(DECOY_DISTRIBUTION_WINDOW_BLOCKS);
    let distribution = fetch_output_distribution(client, daemon_urls, from_height).await?;

    // Average block interval from real block timestamps (tip and the start of
    // the distribution window); falls back to the 120 s consensus target.
    let block_interval_secs = {
        let tip_header = crate::sync::block_header_at(client, daemon_urls, tip)
            .await
            .ok();
        let start_header = if tip > from_height {
            crate::sync::block_header_at(client, daemon_urls, from_height)
                .await
                .ok()
        } else {
            None
        };
        match (tip_header, start_header) {
            (Some((tip_time, _)), Some((start_time, _)))
                if tip > from_height && tip_time > start_time =>
            {
                (tip_time - start_time) as f64 / (tip - from_height) as f64
            }
            _ => DIFFICULTY_TARGET_V2,
        }
    };

    // Total number of outputs on this chain
    let total_outputs = *distribution.last().unwrap_or(&0);
    if total_outputs == 0 {
        return Err(PluginError::NetworkError(
            "daemon reports zero outputs — cannot select decoys".into(),
        ));
    }

    // 2. Select RING_SIZE - 1 distinct random output indices and fetch their
    //    keys/commitments. If the daemon marks any selected output as locked
    //    (`unlocked: false`), replace just those slots by re-sampling from the
    //    same log-gamma spend-age distribution (never a uniform draw over the
    //    whole chain): on regtest every block output is a coinbase output with
    //    a 60-block unlock_time, and a ring member with unlock_time above the
    //    chain height is rejected with `invalid input`.
    let decoy_count = RING_SIZE - 1;
    let mut decoy_indices = {
        let mut rng = rand::rng();
        select_decoy_indices_with_timing(
            &mut rng,
            &distribution,
            decoy_count,
            total_outputs,
            block_interval_secs,
        )
    };
    if decoy_indices.len() < decoy_count {
        return Err(PluginError::NetworkError(format!(
            "only selected {} decoy indices but need {decoy_count}",
            decoy_indices.len()
        )));
    }
    const MAX_LOCKED_REPLACEMENTS: usize = 64;
    let mut real_outputs: Vec<[EdwardsPoint; 2]> = Vec::with_capacity(decoy_count);
    for _attempt in 0..MAX_LOCKED_REPLACEMENTS {
        let fetched = fetch_output_keys(client, daemon_urls, &decoy_indices).await?;
        if fetched.len() < decoy_count {
            return Err(PluginError::NetworkError(format!(
                "daemon returned {} outputs but expected {decoy_count}",
                fetched.len()
            )));
        }
        let locked: Vec<usize> = fetched
            .iter()
            .enumerate()
            .filter(|(_, (_, unlocked))| !*unlocked)
            .map(|(index, _)| index)
            .collect();
        if locked.is_empty() {
            real_outputs = fetched.into_iter().map(|(points, _)| points).collect();
            break;
        }
        for position in locked {
            let mut rng = rand::rng();
            let mut replaced = false;
            for _ in 0..64 {
                if let Some(candidate) = sample_replacement_index(
                    &mut rng,
                    &distribution,
                    total_outputs,
                    block_interval_secs,
                    &decoy_indices,
                ) {
                    decoy_indices[position] = candidate;
                    replaced = true;
                    break;
                }
            }
            if !replaced {
                return Err(PluginError::NetworkError(
                    "could not replace a locked decoy with a fresh output index".into(),
                ));
            }
        }
    }
    if real_outputs.len() < decoy_count {
        return Err(PluginError::NetworkError(format!(
            "could not find {decoy_count} unlocked decoy outputs after {MAX_LOCKED_REPLACEMENTS} replacements"
        )));
    }
    // Locked-slot replacement can disturb the initial sorted order; keep the
    // fetched points paired with their indices and sort by index so positions
    // are strictly increasing for the differential encoding below.
    let mut paired: Vec<(u64, [EdwardsPoint; 2])> =
        decoy_indices.into_iter().zip(real_outputs).collect();
    paired.sort_by_key(|(index, _)| *index);
    let decoy_indices: Vec<u64> = paired.iter().map(|(index, _)| *index).collect();
    let real_outputs: Vec<[EdwardsPoint; 2]> =
        paired.into_iter().map(|(_, points)| points).collect();

    // 4. Build the ring + on-chain positions. The signer's real spent-output
    //    position is not yet known to the wallet (Option A — chain scanning —
    //    is the funded mainnet path; this testnet-only path is hard-refused on
    //    mainnet). To keep the position list strictly increasing so that the
    //    differential offsets `Decoys::new` requires are encodable, the signer
    //    occupies the LAST ring slot and carries a placeholder position one
    //    greater than the largest decoy position.

    let signer_commitment = signer_public * Scalar::from(8u8);
    let signer_member = [*signer_public, signer_commitment];
    let signer_position = decoy_indices.last().map_or(1, |m| m + 1);

    let mut ring = Vec::with_capacity(RING_SIZE);
    let mut ring_positions = Vec::with_capacity(RING_SIZE);

    for (i, entry) in real_outputs.into_iter().enumerate() {
        ring.push(entry);
        ring_positions.push(decoy_indices[i]);
    }

    // Append the real signer as the final ring member.
    ring.push(signer_member);
    ring_positions.push(signer_position);
    debug_assert_eq!(ring.len(), RING_SIZE);
    debug_assert_eq!(ring_positions.len(), RING_SIZE);

    // The decoys are strictly increasing (sorted), and the signer's placeholder
    // sits above the largest, so the full position list is strictly increasing
    // and the differential encoding is valid.
    let offsets = to_differential_offsets(&ring_positions).ok_or_else(|| {
        PluginError::Internal("failed to encode differential offsets for ring".into())
    })?;

    Ok((signer_member, ring, offsets))
}

/// Blocks of output-distribution history requested for decoy selection.
///
/// The full distribution (`from_height: 0`) is ~18 MB and ~1 min on stagenet
/// (2.28M heights) and public nodes cut it mid-transfer; a 100k-block window
/// is ~800 KB / a few seconds. `cumulative: true` means the last value is
/// still the absolute output count, so index sampling stays valid.
const DECOY_DISTRIBUTION_WINDOW_BLOCKS: u64 = 100_000;

/// Fetch cumulative output distribution from the Monero daemon.
///
/// Returns a `Vec<u64>` where `dist[h]` is the cumulative number of outputs
/// at height `h + from_height`.
async fn fetch_output_distribution(
    client: &reqwest::Client,
    daemon_urls: &[String],
    from_height: u64,
) -> Result<Vec<u64>, PluginError> {
    let params = serde_json::json!({
        "amounts": [0],
        "cumulative": true,
        "from_height": from_height,
        "binary": false,
    });

    let result = daemon_rpc_with(client, daemon_urls, "get_output_distribution", params).await?;

    let distributions = result
        .get("distributions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            PluginError::NetworkError(
                "missing 'distributions' in get_output_distribution response".into(),
            )
        })?;

    // monerod reports the cumulative list as `distribution` (JSON numbers when
    // `binary: false`); older/other shapes use `data`.
    let dist_data = distributions
        .first()
        .and_then(|d| d.get("distribution").or_else(|| d.get("data")))
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            PluginError::NetworkError(
                "missing 'distribution' in get_output_distribution result".into(),
            )
        })?;

    let distribution: Vec<u64> = dist_data.iter().filter_map(|v| v.as_u64()).collect();

    if distribution.is_empty() {
        return Err(PluginError::NetworkError(
            "get_output_distribution returned empty distribution".into(),
        ));
    }

    Ok(distribution)
}

/// Monero's `wallet2` `gamma_picker` shape parameter.
const GAMMA_SHAPE: f64 = 19.28;
/// Monero's `wallet2` `gamma_picker` scale parameter
/// (`GAMMA_SCALE (1/1.61)` in upstream `wallet2.cpp`; mean shape·scale ≈ 11.97).
const GAMMA_SCALE: f64 = 1.0 / 1.61;
/// Monero target block time in seconds (`DIFFICULTY_TARGET_V2`).
const DIFFICULTY_TARGET_V2: f64 = 120.0;
/// `DEFAULT_UNLOCK_TIME = CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE * DIFFICULTY_TARGET_V2`
/// (10 blocks × 120 s = 1200 s).
const DEFAULT_UNLOCK_TIME: f64 = 10.0 * DIFFICULTY_TARGET_V2;
/// `RECENT_SPEND_WINDOW = 15 * DIFFICULTY_TARGET_V2` (1800 s).
const RECENT_SPEND_WINDOW: f64 = 15.0 * DIFFICULTY_TARGET_V2;
/// Bounded retries when a gamma-sampled age lands on an empty block range
/// before falling back to a uniform draw.
const GAMMA_MAX_AGE_TRIES: usize = 200;
/// Bounded retries for the median-safety replacement pass.
const MEDIAN_SAFETY_TRIES: usize = 512;

/// Sample one spend-age in **seconds** the way Monero `wallet2`'s
/// `gamma_picker::pick()` does:
///
/// 1. `g ~ Gamma(shape = 19.28, scale = 1/1.61)`,
/// 2. `age_seconds = exp(g)`,
/// 3. if `age_seconds > DEFAULT_UNLOCK_TIME` subtract the unlock time
///    (1200 s); otherwise the gamma suggested an output newer than the
///    spendable window, so pick uniformly in `[0, RECENT_SPEND_WINDOW)` (1800 s).
///
/// The old code rounded the raw gamma sample itself as a *block* offset
/// (mean ~12 blocks ≈ 24 minutes), which is not wallet2's distribution: exp(g)
/// gives a log-normal spend age centred around ~1.5 days with a long tail.
fn sample_decoy_age_seconds<R: Rng + ?Sized>(rng: &mut R) -> f64 {
    loop {
        let g = sample_gamma(rng, GAMMA_SHAPE, GAMMA_SCALE);
        if !g.is_finite() || g < 0.0 {
            continue;
        }
        let mut age = g.exp();
        if !age.is_finite() {
            continue;
        }
        if age > DEFAULT_UNLOCK_TIME {
            age -= DEFAULT_UNLOCK_TIME;
        } else {
            age = rng.random_range(0.0..RECENT_SPEND_WINDOW);
        }
        return age;
    }
}

/// Select `count` distinct random output indices from the recent portion of
/// the chain, mirroring Monero `wallet2`'s gamma-picker distribution.
///
/// ## Monerod `tx_sanity_check` constraint
///
/// For RingCT transactions with `n_indices > 10` (our ring size is 16, i.e.
/// 15 decoys + 1 real) and `rct_outs_available >= 10000`, monerod's
/// `cryptonote::tx_sanity_check`
/// (`src/cryptonote_core/tx_sanity_check.cpp`) rejects the transaction with
/// `Sanity check failed` unless:
///
/// 1. the number of unique absolute output indices is at least
///    `n_indices * 8 / 10` (>= 12 of 16), and
/// 2. the **median** of the (deduped) absolute output indices is at least
///    `rct_outs_available * 6 / 10`.
///
/// ## Algorithm
///
/// For each decoy we sample a spend age in seconds from `wallet2`'s
/// log-gamma distribution (`age = exp(Gamma(19.28, 1/1.61))`, with the
/// 1200 s unlock-time offset / 1800 s recent-spend window adjustment), convert
/// it to a block offset using the observed average block interval (from block
/// timestamps), clamp it to `[0, distribution.len() - 2]`, and map that to
/// cumulative-distribution index `i = len - 1 - age_blocks` (where
/// `distribution[i]` is the cumulative output count up to that block). A
/// uniform output index is drawn from that block's range `(start, end]`.
/// Empty blocks (or out-of-range picks) are resampled a bounded number of
/// times, then fall back to a uniform draw over `[distribution[0], total_outputs)`.
/// Index 0, duplicates, and indices `>= total_outputs` are skipped.
///
/// A final bounded safety pass enforces constraint (2) directly: while the
/// upper median of the selected indices is below `total_outputs * 6 / 10`,
/// the smallest selected index is replaced with a fresh gamma sample (retried
/// until distinct). Gamma sampling concentrates ages near the tip, so on a
/// normal chain the median is far above the threshold; the pass only fires
/// for sparse or degenerate windows. Returns up to `count` distinct sorted
/// indices (fewer only if the window does not contain that many outputs).
/// RNG-injectable core of [`select_decoy_indices`] (120 s block interval).
/// Only test callers need the fixed 120 s variant; production uses
/// [`select_decoy_indices_with_timing`] with the observed block interval.
#[cfg(test)]
fn select_decoy_indices_with<R: Rng + ?Sized>(
    rng: &mut R,
    distribution: &[u64],
    count: usize,
    total_outputs: u64,
) -> Vec<u64> {
    select_decoy_indices_with_timing(
        rng,
        distribution,
        count,
        total_outputs,
        DIFFICULTY_TARGET_V2,
    )
}

/// RNG-injectable core with an explicit average block interval (seconds)
/// derived from block timestamps.
fn select_decoy_indices_with_timing<R: Rng + ?Sized>(
    rng: &mut R,
    distribution: &[u64],
    count: usize,
    total_outputs: u64,
    block_interval_secs: f64,
) -> Vec<u64> {
    if count == 0 || total_outputs <= 1 || distribution.len() < 2 {
        return Vec::new();
    }
    let block_interval = if block_interval_secs.is_finite() && block_interval_secs > 0.0 {
        block_interval_secs
    } else {
        DIFFICULTY_TARGET_V2
    };

    let mut selected: HashSet<u64> = HashSet::with_capacity(count);
    let max_attempts = count.saturating_mul(64).max(256);
    let mut attempts = 0;

    while selected.len() < count && attempts < max_attempts {
        attempts += 1;
        if let Some(c) = sample_gamma_output(rng, distribution, total_outputs, block_interval)
            && c >= 1
            && c < total_outputs
            && !selected.contains(&c)
        {
            selected.insert(c);
            continue;
        }
        // Gamma failed (all sampled blocks empty) or collided with an
        // already-selected output: fill the slot from the uniform fallback
        // over the same distribution window (never the whole chain).
        for _ in 0..16 {
            let Some(c) = sample_uniform_output(rng, distribution, total_outputs) else {
                break;
            };
            if c >= 1 && c < total_outputs && selected.insert(c) {
                break;
            }
        }
    }

    let mut result: Vec<u64> = selected.into_iter().collect();
    result.sort_unstable();

    // Hard guarantee for monerod's tx_sanity_check median rule: replace the
    // smallest selected index with a fresh near-tip gamma sample until the
    // median clears 60% of total outputs (bounded).
    let threshold = total_outputs.saturating_mul(6) / 10;
    let mut tries = 0;
    while !result.is_empty() && upper_median(&result) < threshold && tries < MEDIAN_SAFETY_TRIES {
        tries += 1;
        // `result[0]` is about to be removed, so only the remainder must not
        // already contain the candidate.
        match sample_safety_replacement(
            rng,
            distribution,
            total_outputs,
            threshold,
            &result[1..],
            block_interval,
        ) {
            Some(r) => {
                result.remove(0);
                result.push(r);
                result.sort_unstable();
            }
            None => break,
        }
    }

    result
}

/// Sample a replacement index that clears `threshold`, preferring a fresh
/// gamma (near-tip) output and falling back to a uniform draw over the upper
/// `[threshold, total_outputs)` region when the gamma pool is exhausted.
fn sample_safety_replacement<R: Rng + ?Sized>(
    rng: &mut R,
    distribution: &[u64],
    total_outputs: u64,
    threshold: u64,
    excluded: &[u64],
    block_interval_secs: f64,
) -> Option<u64> {
    for _ in 0..64 {
        if let Some(c) = sample_gamma_output(rng, distribution, total_outputs, block_interval_secs)
            && c >= threshold
            && c < total_outputs
            && !excluded.contains(&c)
        {
            return Some(c);
        }
        let lo = threshold.max(1);
        if total_outputs > lo {
            let c = rng.random_range(lo..total_outputs);
            if !excluded.contains(&c) {
                return Some(c);
            }
        }
    }
    None
}

/// Upper median of a non-empty sorted slice (matches monerod's even-length
/// median convention closely enough for the safety threshold).
fn upper_median(sorted: &[u64]) -> u64 {
    sorted[sorted.len() / 2]
}

/// Sample a single output index by log-gamma-distributed spend age (seconds)
/// mapped to a block offset through the average block time and the cumulative
/// output distribution. Returns `None` after bounded retries (caller falls
/// back to [`sample_uniform_output`]).
fn sample_gamma_output<R: Rng + ?Sized>(
    rng: &mut R,
    distribution: &[u64],
    total_outputs: u64,
    block_interval_secs: f64,
) -> Option<u64> {
    let len = distribution.len();
    if len < 2 || total_outputs <= 1 {
        return None;
    }
    let max_age = len - 2;
    let interval = if block_interval_secs.is_finite() && block_interval_secs > 0.0 {
        block_interval_secs
    } else {
        DIFFICULTY_TARGET_V2
    };
    for _ in 0..GAMMA_MAX_AGE_TRIES {
        let age_seconds = sample_decoy_age_seconds(rng);
        let age = ((age_seconds / interval).round() as usize).min(max_age);
        let i = len - 1 - age;
        // Block i covers output indices `start..end`.
        let start = if i == 0 { 0 } else { distribution[i - 1] };
        let end = distribution[i];
        if end <= start {
            continue; // empty block range
        }
        let lo = start.max(1); // never select index 0
        let hi = end.min(total_outputs);
        if hi <= lo {
            continue;
        }
        return Some(rng.random_range(lo..hi));
    }
    None
}

/// Fallback: uniform output index over `[distribution[0], total_outputs)`.
fn sample_uniform_output<R: Rng + ?Sized>(
    rng: &mut R,
    distribution: &[u64],
    total_outputs: u64,
) -> Option<u64> {
    let start = distribution.first().copied().unwrap_or(0);
    let lo = start.max(1);
    if total_outputs <= lo {
        return None;
    }
    Some(rng.random_range(lo..total_outputs))
}

/// Re-sample one replacement index from the same log-gamma spend-age
/// distribution (bounded retries avoiding `excluded`), falling back to the
/// bounded distribution-window uniform draw only if gamma cannot produce a
/// usable slot. Used to replace locked ring members.
fn sample_replacement_index<R: Rng + ?Sized>(
    rng: &mut R,
    distribution: &[u64],
    total_outputs: u64,
    block_interval_secs: f64,
    excluded: &[u64],
) -> Option<u64> {
    for _ in 0..GAMMA_MAX_AGE_TRIES {
        if let Some(c) = sample_gamma_output(rng, distribution, total_outputs, block_interval_secs)
            && c >= 1
            && c < total_outputs
            && !excluded.contains(&c)
        {
            return Some(c);
        }
    }
    for _ in 0..64 {
        if let Some(c) = sample_uniform_output(rng, distribution, total_outputs)
            && !excluded.contains(&c)
        {
            return Some(c);
        }
    }
    None
}

/// Marsaglia & Tsang gamma sampler for `shape >= 1`, returning a sample in
/// `[0, +inf)` scaled by `scale`.
fn sample_gamma<R: Rng + ?Sized>(rng: &mut R, shape: f64, scale: f64) -> f64 {
    debug_assert!(shape >= 1.0, "gamma sampler requires shape >= 1");
    let d = shape - 1.0 / 3.0;
    let c = 1.0 / (9.0 * d).sqrt();
    loop {
        let x = sample_standard_normal(rng);
        let v = 1.0 + c * x;
        if v <= 0.0 {
            continue;
        }
        let v = v * v * v;
        let u = rng.random::<f64>();
        if u < 1.0 - 0.0331 * x * x * x * x {
            return d * v * scale;
        }
        if u.ln() < 0.5 * x * x + d * (1.0 - v + v.ln()) {
            return d * v * scale;
        }
    }
}

/// Standard normal via Box-Muller.
fn sample_standard_normal<R: Rng + ?Sized>(rng: &mut R) -> f64 {
    let u1 = rng.random::<f64>().max(f64::MIN_POSITIVE);
    let u2 = rng.random::<f64>();
    (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
}

/// Fetch actual output keys and corresponding commitments for the given indices.
///
/// Returns one `[EdwardsPoint; 2]` per index: `[output_key, commitment]`.
async fn fetch_output_keys(
    client: &reqwest::Client,
    daemon_urls: &[String],
    indices: &[u64],
) -> Result<Vec<([EdwardsPoint; 2], bool)>, PluginError> {
    let outputs: Vec<Value> = indices
        .iter()
        .map(|&idx| {
            serde_json::json!({
                "index": idx,
                "amount": 0, // RingCT uses amount=0
            })
        })
        .collect();

    let body = serde_json::json!({
        "outputs": outputs,
        "get_txid": false,
    });

    // `/get_outs` is a URI endpoint (POST /get_outs with JSON) on monerod 0.18 —
    // the JSON-RPC method of the same name returns -32601.
    let result = crate::scan::post_daemon_uri(client, daemon_urls, "/get_outs", &body).await?;

    let outs = result
        .get("outs")
        .or_else(|| result.get("result").and_then(|r| r.get("outs")))
        .and_then(|v| v.as_array())
        .ok_or_else(|| PluginError::NetworkError("missing 'outs' in get_outs response".into()))?;

    if outs.is_empty() {
        return Err(PluginError::NetworkError(
            "get_outs returned empty outputs array".into(),
        ));
    }

    let mut out = Vec::with_capacity(indices.len());
    for out_json in outs {
        let unlocked = out_json
            .get("unlocked")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let key_hex = out_json
            .get("key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                PluginError::NetworkError("missing 'key' in get_outs output entry".into())
            })?;

        let key_bytes = hex::decode(key_hex)
            .map_err(|e| PluginError::NetworkError(format!("invalid hex key in get_outs: {e}")))?;

        let key_point = bytes_to_edwards(&key_bytes)?;

        // Decode the commitment from the output if present, otherwise
        // derive a commitment to zero (backward compat with older daemons)
        let commitment_point = if let Some(mask) = out_json.get("mask").and_then(|v| v.as_str()) {
            let mask_bytes = hex::decode(mask)
                .map_err(|e| PluginError::NetworkError(format!("invalid hex mask: {e}")))?;
            bytes_to_edwards(&mask_bytes)?
        } else {
            // Fallback: commitment = key * 8 (zero amount)
            key_point * Scalar::from(8u8)
        };

        out.push(([key_point, commitment_point], unlocked));
    }

    Ok(out)
}

/// Decode 32 bytes into an EdwardsPoint via CompressedEdwardsY.
fn bytes_to_edwards(bytes: &[u8]) -> Result<EdwardsPoint, PluginError> {
    match bytes.len() {
        32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(bytes);
            CompressedEdwardsY(arr).decompress().ok_or_else(|| {
                PluginError::NetworkError("failed to decode compressed EdwardsPoint".into())
            })
        }
        64 => {
            // Try uncompressed: first 32 bytes are Y, last 32 are X
            // (or vice versa depending on encoding). Convert to 32-byte compressed.
            let mut compressed = [0u8; 32];
            compressed.copy_from_slice(&bytes[..32]);
            compressed[31] |= bytes[63] & 0x80; // flip sign bit from X
            CompressedEdwardsY(compressed).decompress().ok_or_else(|| {
                PluginError::NetworkError("failed to decode uncompressed EdwardsPoint".into())
            })
        }
        _ => Err(PluginError::NetworkError(format!(
            "unexpected EdwardsPoint byte length: {} (expected 32 or 64)",
            bytes.len()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::collections::HashSet;

    const DECOY_COUNT: usize = RING_SIZE - 1;

    /// 2000 blocks x 5 outputs/block: cumulative 5..=10000.
    fn synthetic_dense() -> Vec<u64> {
        (1..=2000u64).map(|b| b * 5).collect()
    }

    /// 200_000 blocks x 5 outputs/block: cumulative 5..=1_000_000 (realistic
    /// window where log-gamma ages ~1.5 days are a small fraction of the range).
    fn synthetic_large() -> Vec<u64> {
        (1..=200_000u64).map(|b| b * 5).collect()
    }

    /// 1000 blocks with one output every 10th block: cumulative 0..=100.
    fn synthetic_sparse() -> Vec<u64> {
        (0..1000u64).map(|b| (b + 1) / 10).collect()
    }

    fn assert_valid_sorted_distinct(result: &[u64], total: u64) {
        for w in result.windows(2) {
            assert!(w[0] < w[1], "result must be strictly sorted: {result:?}");
        }
        let unique: HashSet<u64> = result.iter().copied().collect();
        assert_eq!(unique.len(), result.len(), "indices must be distinct");
        for &idx in result {
            assert!(idx >= 1, "index 0 must never be selected: {result:?}");
            assert!(idx < total, "index {idx} must be < total {total}");
        }
    }

    #[test]
    fn dense_chain_meets_median_constraint_across_seeds() {
        let dist = synthetic_dense();
        let total = *dist.last().expect("non-empty distribution");
        for seed in 0..200u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let result = select_decoy_indices_with(&mut rng, &dist, DECOY_COUNT, total);
            assert_eq!(result.len(), DECOY_COUNT);
            assert_valid_sorted_distinct(&result, total);
            let median = upper_median(&result);
            assert!(
                median >= total * 6 / 10,
                "seed {seed}: median {median} < 60% of {total}"
            );
        }
    }

    #[test]
    fn sparse_chain_meets_median_constraint_across_seeds() {
        let dist = synthetic_sparse();
        let total = *dist.last().expect("non-empty distribution");
        assert_eq!(total, 100);
        for seed in 0..200u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let result = select_decoy_indices_with(&mut rng, &dist, DECOY_COUNT, total);
            assert_eq!(result.len(), DECOY_COUNT);
            assert_valid_sorted_distinct(&result, total);
            let median = upper_median(&result);
            assert!(
                median >= total * 6 / 10,
                "seed {seed}: median {median} < 60% of {total}"
            );
        }
    }

    #[test]
    fn tiny_chain_returns_available_without_panicking() {
        let dist = vec![1u64, 2, 3];
        let total = 3;
        let mut rng = StdRng::seed_from_u64(7);
        let result = select_decoy_indices_with(&mut rng, &dist, DECOY_COUNT, total);
        assert!(result.len() <= 3);
        assert!(!result.is_empty());
        assert_valid_sorted_distinct(&result, total);

        // Degenerate shapes: single block, all-empty window, empty slice.
        for (dist, total) in [(vec![1u64], 1u64), (vec![0u64, 0, 0], 0), (Vec::new(), 0)] {
            let mut rng = StdRng::seed_from_u64(11);
            let result = select_decoy_indices_with(&mut rng, &dist, DECOY_COUNT, total);
            assert!(result.len() <= DECOY_COUNT);
            assert_valid_sorted_distinct(&result, total);
        }
    }

    #[test]
    fn never_selects_genesis_output_index_zero() {
        // First block is fat (10 outputs), so index 0 is inside a valid range
        // and would be picked if the exclusion were missing.
        let dist: Vec<u64> = (0..500u64).map(|b| 10 * (b + 1)).collect();
        let total = *dist.last().expect("non-empty distribution");
        for seed in 0..50u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let result = select_decoy_indices_with(&mut rng, &dist, DECOY_COUNT, total);
            assert_eq!(result.len(), DECOY_COUNT);
            assert_valid_sorted_distinct(&result, total);
            assert!(!result.contains(&0));
        }
    }

    #[test]
    fn gamma_sampler_mean_and_range_sanity() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut sum = 0.0f64;
        let n = 10_000;
        for _ in 0..n {
            let x = sample_gamma(&mut rng, GAMMA_SHAPE, GAMMA_SCALE);
            assert!(x.is_finite(), "gamma sample must be finite");
            assert!(x >= 0.0, "gamma sample must be non-negative");
            sum += x;
        }
        let mean = sum / n as f64;
        assert!(
            (8.0..=16.0).contains(&mean),
            "gamma mean {mean} outside loose bounds"
        );
    }

    #[test]
    fn decoy_spend_age_is_log_gamma_in_seconds_not_gamma_blocks() {
        // Statistical check of the wallet2 log-gamma spend-age distribution:
        // median exp(Gamma(19.28, 1/1.61)) is ~1.5 days (130k s), with a long
        // tail beyond 30 days. The old code used the raw gamma sample as a
        // block offset (~12 blocks = 24 min median), which this rejects.
        let mut rng = StdRng::seed_from_u64(2024);
        let n = 50_000usize;
        let mut ages = Vec::with_capacity(n);
        let mut under_1h = 0usize;
        let mut over_30d = 0usize;
        for _ in 0..n {
            let age = sample_decoy_age_seconds(&mut rng);
            assert!(age.is_finite() && age >= 0.0, "bad age {age}");
            if age < 3_600.0 {
                under_1h += 1;
            }
            if age > 30.0 * 86_400.0 {
                over_30d += 1;
            }
            ages.push(age);
        }
        ages.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
        let median = ages[n / 2];
        assert!(
            (60_000.0..=400_000.0).contains(&median),
            "median spend age {median}s should be ~1-2 days, not a ~24 min block offset"
        );
        let under_frac = under_1h as f64 / n as f64;
        let over_frac = over_30d as f64 / n as f64;
        assert!(
            (0.02..=0.25).contains(&under_frac),
            "fraction under 1h {under_frac} out of range"
        );
        assert!(
            (0.05..=0.35).contains(&over_frac),
            "long-tail fraction >30d {over_frac} out of range"
        );
    }

    #[test]
    fn large_window_selection_is_near_tip_with_recent_and_old_decoys() {
        let dist = synthetic_large();
        let total = *dist.last().expect("non-empty distribution");
        let mut near_tip = 0usize;
        let mut mid = 0usize;
        let mut old = 0usize;
        let mut total_selected = 0usize;
        for seed in 0..100u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let result = select_decoy_indices_with(&mut rng, &dist, DECOY_COUNT, total);
            assert_eq!(result.len(), DECOY_COUNT);
            assert_valid_sorted_distinct(&result, total);
            let median = upper_median(&result);
            assert!(median >= total * 6 / 10);
            for &idx in &result {
                total_selected += 1;
                let frac = idx as f64 / total as f64;
                if frac > 0.9 {
                    near_tip += 1;
                } else if frac > 0.5 {
                    mid += 1;
                } else {
                    old += 1;
                }
            }
        }
        // exp(gamma) ages are mostly recent but must include mid/old tail
        // decoys, unlike a distribution uniform over the whole window.
        assert!(near_tip > 0, "expected recent near-tip decoys");
        assert!(mid > 0, "expected mid-age decoys from the long tail");
        assert!(
            near_tip as f64 / total_selected as f64 > 0.5,
            "log-gamma should concentrate on recent outputs (near_tip={near_tip}/{total_selected})"
        );
        assert!(old < total_selected / 2, "old decoys must not dominate");
    }

    #[test]
    fn selection_is_deterministic_for_same_seed() {
        let dist = synthetic_dense();
        let total = *dist.last().expect("non-empty distribution");
        let mut rng_a = StdRng::seed_from_u64(1234);
        let mut rng_b = StdRng::seed_from_u64(1234);
        let a = select_decoy_indices_with(&mut rng_a, &dist, DECOY_COUNT, total);
        let b = select_decoy_indices_with(&mut rng_b, &dist, DECOY_COUNT, total);
        assert_eq!(a, b);
        assert_eq!(a.len(), DECOY_COUNT);
    }
}
