//! The four trust-evidence emitters.
//!
//! The engine emits evidence; the UI renders it. Every `Verified` / `Failed` fact here goes through
//! [`TrustFact::from_backend`], which returns `Err` for evidence with `checked_at == 0`; the
//! emitters map that to `Unverified` (`BackendUnavailable`) instead of panicking. The only
//! way to report "no check behind this" is `Unverified` — `binary` with no pin is the case in this
//! module.

use super::{BackendOutcome, TrustEvidence, TrustFact, UnverifiedReason};

/// The four evidence kinds this engine emits. Exactly four; every id here must also be in
/// [`super::FACT_IDS`].
pub const EVIDENCE_KINDS: &[&str] = &["signing", "broadcast", "binary", "fee"];

fn finish(id: &str, label: &str, outcome: BackendOutcome) -> TrustFact {
    match TrustFact::try_from_backend(id, label, outcome) {
        Ok(fact) => fact,
        Err(_) => TrustFact::unverified(id, label, UnverifiedReason::BackendUnavailable),
    }
}

/// Current wall-clock time as epoch milliseconds. Always > 0, which is what `TrustEvidence` requires.
pub fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
        .max(1)
}

/// Evidence kind (1): the signing key. The displayed address is compared to the address re-derived
/// from the seed; matching is over the trimmed strings.
pub fn signing_key(
    displayed_address: &str,
    derived_address: &str,
    network: &str,
    checked_at: u64,
) -> TrustFact {
    let matches = displayed_address.trim() == derived_address.trim();
    let evidence = |meaning: &str, action: &str| {
        TrustEvidence::new(checked_at, meaning, action)
            .with("network", network)
            .with("displayed_address", displayed_address)
            .with("derived_address", derived_address)
    };
    let outcome = if matches {
        BackendOutcome::Passed {
            summary: "Signing key verified".to_string(),
            evidence: evidence(
                "The signing key was re-derived from your seed and matches the address on screen.",
                "Nothing to do.",
            ),
        }
    } else {
        BackendOutcome::Failed {
            reason: "derived address does not match the displayed address".to_string(),
            evidence: evidence(
                "The signing key was re-derived from your seed, but it does not match the address on screen.",
                "Do not send to this address. Check the device and report the mismatch.",
            ),
        }
    };
    finish("signing", "Signing key", outcome)
}

/// Evidence kind (2): broadcast. A txid is only confirmed when the node returned both the txid and
/// its own response.
pub fn broadcast(network: &str, txid: &str, node_response: &str, checked_at: u64) -> TrustFact {
    let confirmed = !txid.trim().is_empty() && !node_response.trim().is_empty();
    let evidence = |meaning: &str, action: &str| {
        TrustEvidence::new(checked_at, meaning, action)
            .with("network", network)
            .with("txid", txid)
            .with("node_response", node_response)
    };
    let outcome = if confirmed {
        BackendOutcome::Passed {
            summary: "Broadcast confirmed by the node".to_string(),
            evidence: evidence(
                "The node accepted the transaction and returned this txid.",
                "Nothing to do.",
            ),
        }
    } else {
        BackendOutcome::Failed {
            reason: "node did not return a txid".to_string(),
            evidence: evidence(
                "The node did not confirm the transaction or return a txid.",
                "Check the node connection and the transaction status before trying again.",
            ),
        }
    };
    finish("broadcast", "Broadcast", outcome)
}

/// Evidence kind (3): the wallet binary. Without a pin the fact is `Unverified` — never `Verified`.
pub fn binary(
    path: &str,
    observed_sha256: &str,
    pinned_sha256: &str,
    checked_at: u64,
) -> TrustFact {
    if pinned_sha256.trim().is_empty() {
        return TrustFact::unverified(
            "binary",
            "Wallet binary",
            UnverifiedReason::BackendUnavailable,
        );
    }
    let matches = observed_sha256
        .trim()
        .eq_ignore_ascii_case(pinned_sha256.trim());
    let evidence = |meaning: &str, action: &str| {
        TrustEvidence::new(checked_at, meaning, action)
            .with("path", path)
            .with("observed_sha256", observed_sha256)
            .with("pinned_sha256", pinned_sha256)
    };
    let outcome = if matches {
        BackendOutcome::Passed {
            summary: "Wallet binary matches the pinned hash".to_string(),
            evidence: evidence(
                "The monero-wallet-rpc file hash matches the pin shipped with this build.",
                "Nothing to do.",
            ),
        }
    } else {
        BackendOutcome::Failed {
            reason: "binary hash does not match the pinned hash".to_string(),
            evidence: evidence(
                "The monero-wallet-rpc file hash does not match the pin shipped with this build.",
                "Do not run this binary. Re-download the wallet binary from the official source.",
            ),
        }
    };
    finish("binary", "Wallet binary", outcome)
}

/// Evidence kind (4): the fee estimate. Records which source produced the estimate and when.
pub fn fee(source: &str, network: &str, estimate_summary: &str, checked_at: u64) -> TrustFact {
    let evidence = |meaning: String, action: &str| {
        TrustEvidence::new(checked_at, meaning, action)
            .with("source", source)
            .with("network", network)
            .with("estimate", estimate_summary)
            .with("checked_at_ms", checked_at.to_string())
    };
    let outcome = if source.trim().is_empty() {
        BackendOutcome::Failed {
            reason: "no fee source reported".to_string(),
            evidence: evidence(
                "No fee source was reported, so this estimate has no provenance.".to_string(),
                "Refresh the fee estimate before sending.",
            ),
        }
    } else {
        BackendOutcome::Passed {
            summary: format!("Fee from {source}"),
            evidence: evidence(
                format!("This fee estimate came from {source} at {checked_at} ms."),
                "Nothing to do.",
            ),
        }
    };
    finish("fee", "Fee estimate", outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FACT_IDS, TrustState};

    const T: u64 = 1_700_000_000_000;
    const PIN: &str = "22a7dda7b0cb699fdd6b7674c3b4a4465b337cc98a54983523b759e1e7cc9958";

    fn assert_verified<'a>(fact: &'a TrustFact, id: &str) -> &'a TrustEvidence {
        assert_eq!(fact.id(), id);
        assert_eq!(fact.state(), TrustState::Verified);
        fact.evidence().expect("verified fact carries evidence")
    }

    #[test]
    fn evidence_kinds_are_exactly_four_and_registered() {
        assert_eq!(EVIDENCE_KINDS, &["signing", "broadcast", "binary", "fee"]);
        assert_eq!(EVIDENCE_KINDS.len(), 4);
        for kind in EVIDENCE_KINDS {
            assert!(FACT_IDS.contains(kind), "{kind} must be in FACT_IDS");
        }
    }

    #[test]
    fn now_ms_is_nonzero_epoch_millis() {
        assert!(now_ms() > 0);
    }

    #[test]
    fn signing_key_verified_when_addresses_match() {
        let fact = signing_key(" bc1qdisplayed ", "bc1qdisplayed", "bitcoin-testnet", T);
        let ev = assert_verified(&fact, "signing");
        match &fact {
            TrustFact::Verified { label, summary, .. } => {
                assert_eq!(label, "Signing key");
                assert_eq!(summary, "Signing key verified");
            }
            other => panic!("expected verified, got {other:?}"),
        }
        assert_eq!(ev.checked_at, T);
        assert_eq!(
            ev.meaning,
            "The signing key was re-derived from your seed and matches the address on screen."
        );
        assert_eq!(ev.action, "Nothing to do.");
        assert_eq!(
            ev.raw.get("network").map(String::as_str),
            Some("bitcoin-testnet")
        );
        assert_eq!(
            ev.raw.get("displayed_address").map(String::as_str),
            Some(" bc1qdisplayed ")
        );
        assert_eq!(
            ev.raw.get("derived_address").map(String::as_str),
            Some("bc1qdisplayed")
        );
    }

    #[test]
    fn signing_key_failed_when_addresses_differ() {
        let fact = signing_key("bc1qdisplayed", "bc1qderived", "bitcoin-testnet", T);
        match &fact {
            TrustFact::Failed {
                label,
                reason,
                evidence,
                ..
            } => {
                assert_eq!(label, "Signing key");
                assert_eq!(
                    reason,
                    "derived address does not match the displayed address"
                );
                assert_eq!(evidence.checked_at, T);
                assert_eq!(
                    evidence.raw.get("displayed_address").map(String::as_str),
                    Some("bc1qdisplayed")
                );
                assert_eq!(
                    evidence.raw.get("derived_address").map(String::as_str),
                    Some("bc1qderived")
                );
                assert_eq!(
                    evidence.raw.get("network").map(String::as_str),
                    Some("bitcoin-testnet")
                );
            }
            other => panic!("expected failed, got {other:?}"),
        }
        assert_eq!(fact.state(), TrustState::Failed);
    }

    #[test]
    fn broadcast_verified_with_txid_and_node_response() {
        let fact = broadcast(
            "bitcoin-testnet",
            "txid-abc",
            "{\"result\":\"txid-abc\"}",
            T,
        );
        let ev = assert_verified(&fact, "broadcast");
        match &fact {
            TrustFact::Verified { label, summary, .. } => {
                assert_eq!(label, "Broadcast");
                assert_eq!(summary, "Broadcast confirmed by the node");
            }
            other => panic!("expected verified, got {other:?}"),
        }
        assert_eq!(
            ev.meaning,
            "The node accepted the transaction and returned this txid."
        );
        assert_eq!(ev.action, "Nothing to do.");
        assert_eq!(
            ev.raw.get("network").map(String::as_str),
            Some("bitcoin-testnet")
        );
        assert_eq!(ev.raw.get("txid").map(String::as_str), Some("txid-abc"));
        assert_eq!(
            ev.raw.get("node_response").map(String::as_str),
            Some("{\"result\":\"txid-abc\"}")
        );
    }

    #[test]
    fn broadcast_failed_without_txid() {
        let fact = broadcast("bitcoin-testnet", "", "{\"result\":\"\"}", T);
        match &fact {
            TrustFact::Failed {
                label,
                reason,
                evidence,
                ..
            } => {
                assert_eq!(label, "Broadcast");
                assert_eq!(reason, "node did not return a txid");
                assert_eq!(
                    evidence.raw.get("node_response").map(String::as_str),
                    Some("{\"result\":\"\"}")
                );
                assert_eq!(evidence.raw.get("txid").map(String::as_str), Some(""));
            }
            other => panic!("expected failed, got {other:?}"),
        }
        assert_eq!(fact.state(), TrustState::Failed);
    }

    #[test]
    fn broadcast_failed_without_node_response() {
        let fact = broadcast("bitcoin-testnet", "txid-abc", "  ", T);
        match &fact {
            TrustFact::Failed {
                reason, evidence, ..
            } => {
                assert_eq!(reason, "node did not return a txid");
                assert_eq!(
                    evidence.raw.get("txid").map(String::as_str),
                    Some("txid-abc")
                );
            }
            other => panic!("expected failed, got {other:?}"),
        }
        assert_eq!(fact.state(), TrustState::Failed);
    }

    #[test]
    fn binary_verified_when_hash_matches_pin_case_insensitively() {
        let observed = PIN.to_uppercase();
        let fact = binary("/tmp/monero-wallet-rpc", &observed, PIN, T);
        let ev = assert_verified(&fact, "binary");
        match &fact {
            TrustFact::Verified { label, summary, .. } => {
                assert_eq!(label, "Wallet binary");
                assert_eq!(summary, "Wallet binary matches the pinned hash");
            }
            other => panic!("expected verified, got {other:?}"),
        }
        assert_eq!(
            ev.meaning,
            "The monero-wallet-rpc file hash matches the pin shipped with this build."
        );
        assert_eq!(ev.action, "Nothing to do.");
        assert_eq!(
            ev.raw.get("path").map(String::as_str),
            Some("/tmp/monero-wallet-rpc")
        );
        assert_eq!(
            ev.raw.get("observed_sha256").map(String::as_str),
            Some(observed.as_str())
        );
        assert_eq!(ev.raw.get("pinned_sha256").map(String::as_str), Some(PIN));
    }

    #[test]
    fn binary_failed_when_hash_differs() {
        let observed = "0".repeat(64);
        let fact = binary("/tmp/monero-wallet-rpc", &observed, PIN, T);
        match &fact {
            TrustFact::Failed {
                label,
                reason,
                evidence,
                ..
            } => {
                assert_eq!(label, "Wallet binary");
                assert_eq!(reason, "binary hash does not match the pinned hash");
                assert_eq!(
                    evidence.raw.get("observed_sha256").map(String::as_str),
                    Some(observed.as_str())
                );
                assert_eq!(
                    evidence.raw.get("pinned_sha256").map(String::as_str),
                    Some(PIN)
                );
            }
            other => panic!("expected failed, got {other:?}"),
        }
        assert_eq!(fact.state(), TrustState::Failed);
    }

    #[test]
    fn binary_without_pin_is_unverified_never_verified() {
        for empty_pin in ["", "   "] {
            let fact = binary("/tmp/monero-wallet-rpc", PIN, empty_pin, T);
            assert_ne!(fact.state(), TrustState::Verified);
            assert!(fact.evidence().is_none());
            match fact {
                TrustFact::Unverified { id, label, reason } => {
                    assert_eq!(id, "binary");
                    assert_eq!(label, "Wallet binary");
                    assert_eq!(reason, UnverifiedReason::BackendUnavailable);
                }
                other => panic!("an empty pin must be unverified, got {other:?}"),
            }
        }
    }

    #[test]
    fn fee_verified_names_source_and_time() {
        let fact = fee(
            "plugin:btc",
            "bitcoin-testnet",
            "fast=10 medium=5 slow=1 sat/vB",
            T,
        );
        let ev = assert_verified(&fact, "fee");
        match &fact {
            TrustFact::Verified { label, summary, .. } => {
                assert_eq!(label, "Fee estimate");
                assert_eq!(summary, "Fee from plugin:btc");
            }
            other => panic!("expected verified, got {other:?}"),
        }
        assert_eq!(ev.checked_at, T);
        assert_eq!(
            ev.meaning,
            "This fee estimate came from plugin:btc at 1700000000000 ms."
        );
        assert_eq!(ev.action, "Nothing to do.");
        assert_eq!(ev.raw.get("source").map(String::as_str), Some("plugin:btc"));
        assert_eq!(
            ev.raw.get("network").map(String::as_str),
            Some("bitcoin-testnet")
        );
        assert_eq!(
            ev.raw.get("estimate").map(String::as_str),
            Some("fast=10 medium=5 slow=1 sat/vB")
        );
        assert_eq!(
            ev.raw.get("checked_at_ms").map(String::as_str),
            Some("1700000000000")
        );
    }

    #[test]
    fn fee_failed_when_source_empty() {
        let fact = fee("", "bitcoin-testnet", "fast=1 medium=1 slow=1 sat/vB", T);
        match &fact {
            TrustFact::Failed {
                label,
                reason,
                evidence,
                ..
            } => {
                assert_eq!(label, "Fee estimate");
                assert_eq!(reason, "no fee source reported");
                assert_eq!(evidence.checked_at, T);
                assert_eq!(evidence.raw.get("source").map(String::as_str), Some(""));
            }
            other => panic!("expected failed, got {other:?}"),
        }
        assert_eq!(fact.state(), TrustState::Failed);
    }

    #[test]
    fn empty_evidence_is_unverified_on_passed_arm() {
        let fact = fee(
            "plugin:btc",
            "bitcoin-testnet",
            "fast=1 medium=1 slow=1 sat/vB",
            0,
        );
        assert_eq!(fact.state(), TrustState::Unverified);
        assert!(fact.evidence().is_none());
    }

    #[test]
    fn empty_evidence_is_unverified_on_failed_arm() {
        let fact = signing_key("bc1qdisplayed", "bc1qderived", "bitcoin-testnet", 0);
        assert_eq!(fact.state(), TrustState::Unverified);
        assert!(fact.evidence().is_none());
    }
}
