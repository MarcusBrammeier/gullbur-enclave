//! BIP-125 RBF fee-bump helpers shared by UTXO chain plugins.

use gullbur_bitcoin::{ScriptBuf, TxOut};
use wallet_plugin::PluginError;

use crate::build::DUST_LIMIT_SATS;

/// BIP-125 rule 4: the replacement must pay an absolute fee of at least the
/// original fee plus `new_vsize * incremental_relay_fee` (1 sat/vB default).
pub const INCREMENTAL_RELAY_FEE_SAT_VB: u64 = 1;

/// Replacement fee target for a fee bump.
///
/// Explicit `new_fee_rate` is sat/vB against the replacement's vsize and is
/// additionally floored at the BIP-125 rule-4 incremental fee. Without a rate,
/// bump by 25% or one whole sat/vB of vsize, whichever is larger, and still
/// require the incremental floor.
pub fn replacement_fee_target(
    current_fee: u64,
    vsize: u64,
    new_fee_rate: Option<f64>,
) -> Result<u64, PluginError> {
    let vsize = vsize.max(1);
    let incremental_floor = current_fee
        .checked_add(vsize.saturating_mul(INCREMENTAL_RELAY_FEE_SAT_VB))
        .ok_or_else(|| PluginError::Internal("replacement fee overflow".into()))?;
    let target = match new_fee_rate {
        Some(rate) if rate.is_finite() && rate > 0.0 => {
            (rate.max(1.0) * vsize as f64).ceil() as u64
        }
        Some(_) => {
            return Err(PluginError::Internal(
                "fee rate must be a positive finite number".into(),
            ));
        }
        None => {
            let bump = (current_fee / 4).max(vsize);
            current_fee.saturating_add(bump)
        }
    }
    .max(incremental_floor)
    .max(vsize);
    if target <= current_fee {
        return Err(PluginError::Internal(
            "replacement fee must be higher than the current fee".into(),
        ));
    }
    Ok(target)
}

/// Pick the output to shrink by `delta` sats with the default dust limit.
pub fn select_change_output(
    outputs: &[TxOut],
    delta: u64,
    preferred_script: Option<&ScriptBuf>,
) -> Option<(usize, u64)> {
    select_change_output_with_dust(outputs, delta, preferred_script, DUST_LIMIT_SATS)
}

/// Pick the output to shrink by `delta` sats.
///
/// Only an output paying our own change script is eligible: a fee bump must
/// NEVER reduce a recipient payment (or the largest output, which is usually
/// the recipient). Returns `None` if the change output cannot absorb the
/// delta while staying at or above `dust_limit_sats` — the caller then returns
/// an error instead of touching someone else's output.
pub fn select_change_output_with_dust(
    outputs: &[TxOut],
    delta: u64,
    preferred_script: Option<&ScriptBuf>,
    dust_limit_sats: u64,
) -> Option<(usize, u64)> {
    let script = preferred_script?;
    let can_absorb = |index: usize| {
        outputs[index]
            .value
            .to_sat()
            .checked_sub(delta)
            .is_some_and(|remaining| remaining >= dust_limit_sats)
    };
    let mut order: Vec<usize> = (0..outputs.len()).collect();
    order.sort_by(|&a, &b| {
        outputs[b]
            .value
            .cmp(&outputs[a].value)
            .then_with(|| a.cmp(&b))
    });
    order
        .into_iter()
        .find(|&index| &outputs[index].script_pubkey == script && can_absorb(index))
        .map(|index| (index, outputs[index].value.to_sat() - delta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gullbur_bitcoin::Amount;

    #[test]
    fn replacement_fee_obeys_bip125_incremental_rule_and_change_only_shrink() {
        let outputs_of = |change_value: Option<u64>| {
            let mut v = vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x00, 0x14, 0xaa, 0xbb]),
            }];
            if let Some(value) = change_value {
                v.push(TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x00, 0x14, 0xcc, 0xdd]),
                });
            }
            v
        };
        let change_script = ScriptBuf::from_bytes(vec![0x00, 0x14, 0xcc, 0xdd]);

        assert_eq!(
            replacement_fee_target(100, 100, Some(1.0)).expect("target"),
            200
        );
        assert_eq!(replacement_fee_target(100, 100, None).expect("target"), 200);

        let recipient_only = outputs_of(None);
        assert!(
            select_change_output(&recipient_only, 100, Some(&change_script)).is_none(),
            "must never shrink the recipient output"
        );
        let with_change = outputs_of(Some(1_000));
        let (idx, remaining) =
            select_change_output(&with_change, 100, Some(&change_script)).expect("change shrinks");
        assert_eq!(idx, 1);
        assert_eq!(remaining, 900);
        assert_eq!(with_change[0].value.to_sat(), 50_000);
        assert!(
            select_change_output(&with_change, 500, Some(&change_script)).is_none(),
            "change below dust must not fall back to recipient"
        );
    }
}
