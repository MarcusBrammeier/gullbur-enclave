//! Monero fee-rate resolution and input selection.
//!
//! Turns a `TxRequest` fee hint (`fee_rate` or `fee_level`) into a piconero/kB
//! rate using the daemon's `get_fee_estimate` and settles the deterministic
//! "fee for the selected input count" fixed point.

use wallet_plugin::{PluginError, TxRequest};

use crate::plugin::XmrPlugin;
use crate::rpc::daemon_rpc_with;
use crate::scan;

/// Deterministically select inputs and settle the estimated fee for the
/// resulting input/output count. The fee is `fee_from_weight(estimate_tx_weight)`
/// iterated to a fixed point (bounded), then `select_inputs` covers
/// `amount + fee`.
pub(crate) fn select_inputs_for_fee(
    outputs: &[scan::OwnedOutput],
    amount: u64,
    fee_rate: u64,
) -> Result<(Vec<scan::OwnedOutput>, u64), PluginError> {
    let mut fee = scan::fee_from_weight(scan::estimate_tx_weight(1, 2), fee_rate);
    for _ in 0..4 {
        let selected = scan::select_inputs(outputs, amount, fee)?;
        let total: u128 = selected
            .iter()
            .try_fold(0u128, |acc, output| {
                acc.checked_add(u128::from(output.amount))
            })
            .ok_or_else(|| PluginError::Internal("input amount sum overflowed".into()))?;
        let _ = total
            .checked_sub(u128::from(amount))
            .and_then(|rest| rest.checked_sub(u128::from(fee)));
        let n_outputs = 2; // HF12: always recipient + change (change can be zero)
        let next = scan::fee_from_weight(
            scan::estimate_tx_weight(selected.len(), n_outputs),
            fee_rate,
        );
        if next == fee {
            return Ok((selected, fee));
        }
        fee = next;
    }
    let selected = scan::select_inputs(outputs, amount, fee)?;
    Ok((selected, fee))
}

impl XmrPlugin {
    /// Determine the fee rate in piconero per kB from the request.
    pub(crate) async fn fee_rate_for_request(
        &self,
        client: &reqwest::Client,
        daemon_urls: &[String],
        request: &TxRequest,
    ) -> Result<u64, PluginError> {
        if let Some(rate) = request.fee_rate {
            if !rate.is_finite() || rate <= 0.0 || rate > u64::MAX as f64 {
                return Err(PluginError::Internal(format!(
                    "invalid XMR fee_rate {rate}: expected a positive piconero-per-kB rate"
                )));
            }
            return Ok(rate.ceil() as u64);
        }
        let level = request
            .fee_level
            .as_deref()
            .unwrap_or("normal")
            .to_ascii_lowercase();
        let priority_index = match level.as_str() {
            "low" | "slow" => 0usize,
            "normal" | "medium" => 1usize,
            "high" | "fast" => 2usize,
            other => {
                return Err(PluginError::Internal(format!(
                    "unsupported XMR fee_level '{other}' (expected low, normal or high)"
                )));
            }
        };
        let result = daemon_rpc_with(
            client,
            daemon_urls,
            "get_fee_estimate",
            serde_json::json!({}),
        )
        .await?;
        if let Some(fees) = result.get("fees").and_then(|v| v.as_array()) {
            let per_byte: Vec<u64> = fees.iter().filter_map(|v| v.as_u64()).collect();
            if !per_byte.is_empty() {
                let selected_index = priority_index.min(per_byte.len() - 1);
                return per_byte[selected_index]
                    .checked_mul(1024)
                    .ok_or_else(|| PluginError::Internal("XMR fee estimate overflow".into()));
            }
        }
        let base = scan::parse_fee_per_kb(&result)?;
        Ok(match priority_index {
            0 | 1 => base,
            _ => base.saturating_mul(2),
        })
    }
}
