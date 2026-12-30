//! Capability matrix registry — the single source of truth for what each chain's
//! plugin advertises.
//!
//! Every cell names an evidence test; the desktop trust surface renders the
//! generated `apps/desktop/src/lib/capabilities/matrix.json`; nothing here is
//! hand-maintained UI data.

/// Whether a chain's plugin advertises a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellState {
    Supported,
    Unsupported,
}

impl CellState {
    pub fn as_str(&self) -> &'static str {
        match self {
            CellState::Supported => "supported",
            CellState::Unsupported => "unsupported",
        }
    }
}

/// Chain rows of the matrix (sorted).
pub const CHAINS: &[&str] = &["btc", "evm", "ltc", "xmr"];

/// Capability columns exposed by the derived `WalletPlugin::capabilities()` surface
/// (sorted). `PsbtParsing`, `History` and `Custom` are not advertised by any plugin
/// and are not columns.
pub const CAPABILITY_COLUMNS: &[&str] = &[
    "account_creation",
    "address_validation",
    "balance",
    "broadcast",
    "fee_estimation",
    "signing",
];

/// One matrix cell: chain row × capability column, its state and the name of the
/// test that proves the state.
pub struct CapabilityCell {
    pub chain: &'static str,
    pub capability: &'static str,
    pub state: CellState,
    pub test: &'static str,
}

use CellState::Supported;

/// All 24 cells, ordered by chain then column. The 5 base capabilities are
/// advertised on every chain; `Broadcast` only on chains whose plugin constructs
/// transactions (`builds_transactions() == true`): btc, evm, ltc and xmr.
pub const CELLS: &[CapabilityCell] = &[
    // ── btc ────────────────────────────────────────────────────────────────
    CapabilityCell {
        chain: "btc",
        capability: "account_creation",
        state: Supported,
        test: "btc_account_creation_is_supported",
    },
    CapabilityCell {
        chain: "btc",
        capability: "address_validation",
        state: Supported,
        test: "btc_address_validation_is_supported",
    },
    CapabilityCell {
        chain: "btc",
        capability: "balance",
        state: Supported,
        test: "btc_balance_is_supported",
    },
    CapabilityCell {
        chain: "btc",
        capability: "broadcast",
        state: Supported,
        test: "btc_broadcast_is_supported",
    },
    CapabilityCell {
        chain: "btc",
        capability: "fee_estimation",
        state: Supported,
        test: "btc_fee_estimation_is_supported",
    },
    CapabilityCell {
        chain: "btc",
        capability: "signing",
        state: Supported,
        test: "btc_signing_is_supported",
    },
    // ── evm ────────────────────────────────────────────────────────────────
    CapabilityCell {
        chain: "evm",
        capability: "account_creation",
        state: Supported,
        test: "evm_account_creation_is_supported",
    },
    CapabilityCell {
        chain: "evm",
        capability: "address_validation",
        state: Supported,
        test: "evm_address_validation_is_supported",
    },
    CapabilityCell {
        chain: "evm",
        capability: "balance",
        state: Supported,
        test: "evm_balance_is_supported",
    },
    CapabilityCell {
        chain: "evm",
        capability: "broadcast",
        state: Supported,
        test: "evm_broadcast_is_supported",
    },
    CapabilityCell {
        chain: "evm",
        capability: "fee_estimation",
        state: Supported,
        test: "evm_fee_estimation_is_supported",
    },
    CapabilityCell {
        chain: "evm",
        capability: "signing",
        state: Supported,
        test: "evm_signing_is_supported",
    },
    // ── ltc ────────────────────────────────────────────────────────────────
    CapabilityCell {
        chain: "ltc",
        capability: "account_creation",
        state: Supported,
        test: "ltc_account_creation_is_supported",
    },
    CapabilityCell {
        chain: "ltc",
        capability: "address_validation",
        state: Supported,
        test: "ltc_address_validation_is_supported",
    },
    CapabilityCell {
        chain: "ltc",
        capability: "balance",
        state: Supported,
        test: "ltc_balance_is_supported",
    },
    CapabilityCell {
        chain: "ltc",
        capability: "broadcast",
        state: Supported,
        test: "ltc_broadcast_is_supported",
    },
    CapabilityCell {
        chain: "ltc",
        capability: "fee_estimation",
        state: Supported,
        test: "ltc_fee_estimation_is_supported",
    },
    CapabilityCell {
        chain: "ltc",
        capability: "signing",
        state: Supported,
        test: "ltc_signing_is_supported",
    },
    // ── xmr ────────────────────────────────────────────────────────────────
    CapabilityCell {
        chain: "xmr",
        capability: "account_creation",
        state: Supported,
        test: "xmr_account_creation_is_supported",
    },
    CapabilityCell {
        chain: "xmr",
        capability: "address_validation",
        state: Supported,
        test: "xmr_address_validation_is_supported",
    },
    CapabilityCell {
        chain: "xmr",
        capability: "balance",
        state: Supported,
        test: "xmr_balance_is_supported",
    },
    CapabilityCell {
        chain: "xmr",
        capability: "broadcast",
        state: Supported,
        test: "xmr_broadcast_is_supported",
    },
    CapabilityCell {
        chain: "xmr",
        capability: "fee_estimation",
        state: Supported,
        test: "xmr_fee_estimation_is_supported",
    },
    CapabilityCell {
        chain: "xmr",
        capability: "signing",
        state: Supported,
        test: "xmr_signing_is_supported",
    },
];

/// All cells for one chain row, in column order.
pub fn cells_for(chain: &str) -> Vec<&'static CapabilityCell> {
    CELLS.iter().filter(|c| c.chain == chain).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_has_24_cells() {
        assert_eq!(CELLS.len(), 24);
        assert_eq!(CELLS.len(), CHAINS.len() * CAPABILITY_COLUMNS.len());
    }

    #[test]
    fn every_chain_column_pair_appears_exactly_once() {
        let mut seen = HashSet::new();
        for cell in CELLS {
            assert!(
                CHAINS.contains(&cell.chain),
                "unknown chain in cell: {}",
                cell.chain
            );
            assert!(
                CAPABILITY_COLUMNS.contains(&cell.capability),
                "unknown capability in cell: {}",
                cell.capability
            );
            assert!(
                seen.insert((cell.chain, cell.capability)),
                "duplicate cell: {} / {}",
                cell.chain,
                cell.capability
            );
        }
        for chain in CHAINS {
            for column in CAPABILITY_COLUMNS {
                assert!(
                    seen.contains(&(*chain, *column)),
                    "missing cell: {chain} / {column}"
                );
            }
        }
    }

    #[test]
    fn every_cell_has_a_unique_non_empty_test_name() {
        let mut names = HashSet::new();
        for cell in CELLS {
            assert!(
                !cell.test.trim().is_empty(),
                "empty test name for {} / {}",
                cell.chain,
                cell.capability
            );
            assert!(
                names.insert(cell.test),
                "duplicate test name: {}",
                cell.test
            );
        }
    }

    #[test]
    fn chains_and_columns_are_sorted_and_unique() {
        assert_eq!(CHAINS.len(), 4);
        assert_eq!(CAPABILITY_COLUMNS.len(), 6);
        for pair in CHAINS.windows(2) {
            assert!(pair[0] < pair[1], "CHAINS not sorted/unique: {pair:?}");
        }
        for pair in CAPABILITY_COLUMNS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "CAPABILITY_COLUMNS not sorted/unique: {pair:?}"
            );
        }
    }

    #[test]
    fn cells_for_returns_every_column_in_order() {
        for chain in CHAINS {
            let cells = cells_for(chain);
            assert_eq!(cells.len(), CAPABILITY_COLUMNS.len());
            for (cell, column) in cells.iter().zip(CAPABILITY_COLUMNS) {
                assert_eq!(cell.chain, *chain);
                assert_eq!(cell.capability, *column);
            }
        }
        assert!(cells_for("doge").is_empty());
    }

    #[test]
    fn every_cell_is_supported_including_xmr_broadcast() {
        for chain in CHAINS {
            for cell in cells_for(chain) {
                assert_eq!(
                    cell.state, Supported,
                    "{} must be supported on {chain} now that all four plugins build transactions",
                    cell.capability
                );
            }
        }
        assert_eq!(CellState::Supported.as_str(), "supported");
        assert_eq!(CellState::Unsupported.as_str(), "unsupported");
    }
}
