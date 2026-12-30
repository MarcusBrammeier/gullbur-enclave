//! Trust facts — the typed contract between the engine and every trust surface in the UI.
//!
//! Rule (decision A4): the engine emits evidence, the UI renders it. A `verified` fact cannot be constructed
//! without `TrustEvidence`, and evidence can only be produced by a backend check, never by the UI or a default.
//!
//! Rule (decision A6): these facts are generated from checks that can fail. A fact with no check behind it is
//! `Unverified` with `reason = FeatureAbsent`, never `Verified`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod emitters;

/// The four states. `ReadOnly` is a scope statement (this capability is intentionally receive-only),
/// not a failure — Monero in this release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Verified,
    Unverified,
    Failed,
    ReadOnly,
}

/// Why something is unverified. The UI renders these differently; none of them is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnverifiedReason {
    /// No check has run yet in this session.
    NotChecked,
    /// The check exists but the backend could not answer (offline, command missing).
    BackendUnavailable,
    /// A check is in flight.
    Pending,
    /// The engine does not implement this capability at all.
    FeatureAbsent,
}

/// Where evidence came from. `Engine` is the only legal producer of a non-unverified fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    Engine,
}

/// The proof behind a fact. Required by `Verified` and `Failed`; absent otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEvidence {
    pub source: EvidenceSource,
    /// Epoch milliseconds. Must be > 0: "verified at the beginning of time" is not evidence.
    pub checked_at: u64,
    /// Verbatim values the drawer shows: hashes, key ids, node responses, versions.
    pub raw: BTreeMap<String, String>,
    /// One sentence, engine-authored, about what this means.
    pub meaning: String,
    /// One sentence, engine-authored, about what the user can do.
    pub action: String,
}

impl TrustEvidence {
    pub fn new(checked_at: u64, meaning: impl Into<String>, action: impl Into<String>) -> Self {
        Self {
            source: EvidenceSource::Engine,
            checked_at,
            raw: BTreeMap::new(),
            meaning: meaning.into(),
            action: action.into(),
        }
    }

    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.raw.insert(key.into(), value.into());
        self
    }
}

/// Stable fact identifiers. Adding one here requires a producer and a CI check (A6).
pub const FACT_IDS: &[&str] = &[
    "lock",
    "signing",
    "provenance",
    "network",
    "backup",
    "broadcast",
    "binary",
    "fee",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustFact {
    Verified {
        id: String,
        label: String,
        summary: String,
        evidence: TrustEvidence,
    },
    Unverified {
        id: String,
        label: String,
        reason: UnverifiedReason,
    },
    Failed {
        id: String,
        label: String,
        reason: String,
        evidence: TrustEvidence,
    },
    ReadOnly {
        id: String,
        label: String,
        why: String,
    },
}

impl TrustFact {
    pub fn id(&self) -> &str {
        match self {
            Self::Verified { id, .. }
            | Self::Unverified { id, .. }
            | Self::Failed { id, .. }
            | Self::ReadOnly { id, .. } => id,
        }
    }

    pub fn state(&self) -> TrustState {
        match self {
            Self::Verified { .. } => TrustState::Verified,
            Self::Unverified { .. } => TrustState::Unverified,
            Self::Failed { .. } => TrustState::Failed,
            Self::ReadOnly { .. } => TrustState::ReadOnly,
        }
    }

    pub fn evidence(&self) -> Option<&TrustEvidence> {
        match self {
            Self::Verified { evidence, .. } | Self::Failed { evidence, .. } => Some(evidence),
            _ => None,
        }
    }

    /// The only sanctioned way to produce a `Verified` or `Failed` fact. Called from the adapter that
    /// runs a real check. Refuses to build evidence with no timestamp.
    ///
    /// Returns `Result` so callers can handle invalid evidence; the
    /// compatibility wrapper [`TrustFact::from_backend`] maps invalid evidence
    /// to `Unverified` instead of panicking.
    pub fn try_from_backend(
        id: impl Into<String>,
        label: impl Into<String>,
        outcome: BackendOutcome,
    ) -> Result<Self, InvalidTrustEvidence> {
        match outcome {
            BackendOutcome::Passed { summary, evidence } => {
                if evidence.checked_at == 0 {
                    return Err(InvalidTrustEvidence {
                        reason: "verified without a checked_at is not evidence",
                    });
                }
                Ok(Self::Verified {
                    id: id.into(),
                    label: label.into(),
                    summary,
                    evidence,
                })
            }
            BackendOutcome::Failed { reason, evidence } => {
                if evidence.checked_at == 0 {
                    return Err(InvalidTrustEvidence {
                        reason: "failure must also be a computed fact",
                    });
                }
                Ok(Self::Failed {
                    id: id.into(),
                    label: label.into(),
                    reason,
                    evidence,
                })
            }
        }
    }

    /// Compatibility wrapper around [`TrustFact::try_from_backend`]: invalid
    /// evidence (e.g. `checked_at == 0`) yields `Unverified` instead of a panic.
    pub fn from_backend(
        id: impl Into<String>,
        label: impl Into<String>,
        outcome: BackendOutcome,
    ) -> Self {
        let id = id.into();
        let label = label.into();
        match Self::try_from_backend(id.clone(), label.clone(), outcome) {
            Ok(fact) => fact,
            Err(_) => Self::unverified(id, label, UnverifiedReason::BackendUnavailable),
        }
    }

    pub fn unverified(
        id: impl Into<String>,
        label: impl Into<String>,
        reason: UnverifiedReason,
    ) -> Self {
        Self::Unverified {
            id: id.into(),
            label: label.into(),
            reason,
        }
    }

    pub fn read_only(
        id: impl Into<String>,
        label: impl Into<String>,
        why: impl Into<String>,
    ) -> Self {
        Self::ReadOnly {
            id: id.into(),
            label: label.into(),
            why: why.into(),
        }
    }
}

/// What a backend check returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendOutcome {
    Passed {
        summary: String,
        evidence: TrustEvidence,
    },
    Failed {
        reason: String,
        evidence: TrustEvidence,
    },
}

/// Error returned when a backend outcome lacks valid evidence (for example a
/// `checked_at` of 0). Callers map this to `Unverified` instead of panicking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTrustEvidence {
    pub reason: &'static str,
}

impl std::fmt::Display for InvalidTrustEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}

impl std::error::Error for InvalidTrustEvidence {}

/// The full set of facts the UI may render. Initial state is all-unverified, by construction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustSnapshot {
    facts: BTreeMap<String, TrustFact>,
}

impl TrustSnapshot {
    /// All known fact ids, unverified. A fresh snapshot contains zero verified facts (invariant I1).
    pub fn initial() -> Self {
        let mut facts = BTreeMap::new();
        for id in FACT_IDS {
            facts.insert(
                (*id).to_string(),
                TrustFact::unverified(*id, default_label(id), UnverifiedReason::NotChecked),
            );
        }
        Self { facts }
    }

    pub fn insert(&mut self, fact: TrustFact) {
        self.facts.insert(fact.id().to_string(), fact);
    }

    pub fn get(&self, id: &str) -> Option<&TrustFact> {
        self.facts.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &TrustFact> {
        self.facts.values()
    }

    pub fn verified_count(&self) -> usize {
        self.facts
            .values()
            .filter(|f| f.state() == TrustState::Verified)
            .count()
    }

    /// Facts whose state changed in a way the live region must announce: transitions into `Failed`,
    /// and recoveries from `Failed`. Unverified→Verified is deliberately silent (A4 restraint).
    pub fn announceable_changes<'s, 'p>(
        &'s self,
        previous: &'p TrustSnapshot,
    ) -> Vec<(&'p TrustFact, &'s TrustFact)> {
        previous
            .facts
            .iter()
            .filter_map(|(id, old)| {
                let new = self.facts.get(id)?;
                let announce = matches!(
                    (old.state(), new.state()),
                    (_, TrustState::Failed) | (TrustState::Failed, TrustState::Verified)
                );
                announce.then_some((old, new))
            })
            .collect()
    }
}

fn default_label(id: &str) -> &'static str {
    match id {
        "lock" => "Vault lock",
        "signing" => "Signing key",
        "provenance" => "Build provenance",
        "network" => "Network",
        "backup" => "Seed backup",
        "broadcast" => "Broadcast",
        "binary" => "Wallet binary",
        "fee" => "Fee estimate",
        _ => "Check",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence() -> TrustEvidence {
        TrustEvidence::new(
            1_700_000_000_000,
            "Checked by the engine.",
            "Nothing to do.",
        )
    }

    #[test]
    fn initial_snapshot_has_zero_verified() {
        let s = TrustSnapshot::initial();
        assert_eq!(s.verified_count(), 0);
        assert_eq!(s.iter().count(), FACT_IDS.len());
        assert!(s.iter().all(|f| f.state() == TrustState::Unverified));
    }

    #[test]
    fn initial_unverified_is_not_checked_not_error() {
        let s = TrustSnapshot::initial();
        match s.get("signing").unwrap() {
            TrustFact::Unverified { reason, .. } => {
                assert_eq!(*reason, UnverifiedReason::NotChecked)
            }
            other => panic!("expected unverified, got {other:?}"),
        }
    }

    #[test]
    fn verified_carries_evidence_and_state() {
        let f = TrustFact::try_from_backend(
            "signing",
            "Signing key",
            BackendOutcome::Passed {
                summary: "Signed · key 8F3A".into(),
                evidence: evidence(),
            },
        )
        .expect("valid evidence");
        assert_eq!(f.state(), TrustState::Verified);
        assert!(f.evidence().is_some());
    }

    #[test]
    fn failed_is_also_a_computed_fact() {
        let f = TrustFact::try_from_backend(
            "provenance",
            "Build provenance",
            BackendOutcome::Failed {
                reason: "signature mismatch".into(),
                evidence: evidence(),
            },
        )
        .expect("valid evidence");
        assert_eq!(f.state(), TrustState::Failed);
        assert!(f.evidence().is_some());
    }

    #[test]
    fn zero_checked_at_is_an_error_not_a_panic() {
        let evidence = TrustEvidence::new(0, "no time", "none");
        let err = TrustFact::try_from_backend(
            "signing",
            "Signing key",
            BackendOutcome::Passed {
                summary: "ok".into(),
                evidence: evidence.clone(),
            },
        )
        .expect_err("checked_at 0 must be refused");
        assert!(err.reason.contains("checked_at"), "{err}");
        let err = TrustFact::try_from_backend(
            "signing",
            "Signing key",
            BackendOutcome::Failed {
                reason: "bad".into(),
                evidence: evidence.clone(),
            },
        )
        .expect_err("checked_at 0 must be refused on failed arm too");
        assert!(err.reason.contains("computed fact"), "{err}");
        // The compatibility wrapper maps invalid evidence to Unverified.
        let fact = TrustFact::from_backend(
            "signing",
            "Signing key",
            BackendOutcome::Passed {
                summary: "ok".into(),
                evidence,
            },
        );
        assert_eq!(fact.state(), TrustState::Unverified);
    }

    #[test]
    fn read_only_is_its_own_state() {
        let f = TrustFact::read_only(
            "xmr-send",
            "Monero sending",
            "receiving only in this release",
        );
        assert_eq!(f.state(), TrustState::ReadOnly);
        assert!(f.evidence().is_none());
    }

    #[test]
    fn announceable_only_for_failed_transitions() {
        let mut before = TrustSnapshot::initial();
        before.insert(
            TrustFact::try_from_backend(
                "signing",
                "Signing key",
                BackendOutcome::Passed {
                    summary: "ok".into(),
                    evidence: evidence(),
                },
            )
            .expect("valid evidence"),
        );
        let mut after = before.clone();
        after.insert(
            TrustFact::try_from_backend(
                "provenance",
                "Build provenance",
                BackendOutcome::Failed {
                    reason: "mismatch".into(),
                    evidence: evidence(),
                },
            )
            .expect("valid evidence"),
        );
        let changes = after.announceable_changes(&before);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].1.id(), "provenance");
    }

    #[test]
    fn fact_ids_match_typescript_mirror() {
        // Invariant: the Rust registry and the TS mirror cannot drift silently.
        let ts = include_str!("../../../apps/desktop/src/lib/trust/types.ts");
        let line = ts
            .lines()
            .find(|l| l.contains("TRUST_FACT_IDS"))
            .expect("TRUST_FACT_IDS missing from the TS mirror");
        for id in FACT_IDS {
            assert!(
                line.contains(&format!("\"{id}\"")),
                "TS mirror is missing fact id {id}"
            );
        }
        let ts_count = line.matches('"').count() / 2;
        assert_eq!(
            ts_count,
            FACT_IDS.len(),
            "TS mirror has {ts_count} ids, Rust has {}",
            FACT_IDS.len()
        );
    }
}
