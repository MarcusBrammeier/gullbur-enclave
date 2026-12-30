//! ERC-7715 Session Key Policy Engine — Rust structs.
//!
//! Defines the policy object that binds a Session Key to strict
//! four-dimensional constraints enforced at the blockchain level:
//!
//! 1. **Target Scope** — which contracts/dApps are permitted
//! 2. **Function Scope** — which method selectors may be called
//! 3. **Financial Scope** — maximum token allowance (value + rate-limit)
//! 4. **Temporal Scope** — absolute expiry timestamp
//!
//! ## Architecture
//!
//! ```text
//! User Wallet (Vault)
//!   │
//!   │  wallet_grantPermissions → ERC7715Policy
//!   ▼
//! SessionKeyManager
//!   ├─ issues SessionKeyPair
//!   ├─ binds Policy to key
//!   └─ hands to MCP Server
//! ```

use serde::{Deserialize, Serialize};

// ── Target Scope ──────────────────────────────────────────────────────────

/// Which contracts / addresses the session key is allowed to interact with.
///
/// `None` = any contract (wide-open, use with caution).
/// `Some(vec![])` = no contracts permitted (revoke-only key).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetScope {
    /// Whitelist of permitted contract addresses (20-byte hex, 0x-prefixed).
    /// Empty = send-only (no contract calls). None = no restriction.
    pub allowed_contracts: Option<Vec<String>>,
}

// ── Function Scope ────────────────────────────────────────────────────────

/// Which function selectors / ABI methods the session key may invoke on
/// permitted contracts.
///
/// `None` = any function (wide-open). Only meaningful when a contract
/// whitelist is also provided.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionScope {
    /// Allowed 4-byte method selectors (8 hex chars, 0x-prefixed).
    /// e.g. `["0x23b872dd"]` for `transferFrom`.
    pub allowed_selectors: Option<Vec<String>>,
}

// ── Financial Scope ───────────────────────────────────────────────────────

/// Per-token financial cap enforced on every transfer the session key signs.
///
/// ## Rate-limiting
///
/// The `period_seconds` + `max_amount` pair define a sliding-window budget:
/// the key may spend at most `max_amount` of the token per `period_seconds`.
/// This prevents a compromised agent from draining the wallet in one shot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenAllowance {
    /// Token address (0x-prefixed hex). Use `0x0000...0000` for native ETH.
    pub token: String,
    /// Maximum spendable amount (decimal string, in the token's smallest unit).
    pub max_amount: String,
    /// Rolling window length in seconds. 0 = no rate limit (single-shot cap only).
    pub period_seconds: u64,
    /// Total lifetime cap across all periods. 0 = unlimited (bounded by max_amount per period).
    pub lifetime_cap: String,
}

/// The full financial constraint set.
///
/// Multiple `TokenAllowance` entries let the policy author grant access to
/// multiple tokens (e.g. 50 USDC/day + 0.1 ETH/day) independently.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialScope {
    pub allowances: Vec<TokenAllowance>,
}

// ── Temporal Scope ────────────────────────────────────────────────────────

/// When the session key expires. After this Unix timestamp, the key is
/// invalid at the blockchain level — no transaction signed by it will
/// be accepted by an ERC-7715-compliant bundler or relayer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemporalScope {
    /// Unix timestamp (seconds). Use `std::time::SystemTime::now()
    /// + Duration::from_secs(3600)` for one hour from now.
    pub expires_at: u64,
    /// Optional "not valid before" timestamp for scheduled delegation.
    pub not_valid_before: Option<u64>,
}

// ── Top-Level Policy Object ───────────────────────────────────────────────

/// The complete ERC-7715 session key policy, as serialized into the
/// `wallet_grantPermissions` response and stored on-chain by the bundler.
///
/// ## Serialization
///
/// Normal serialization to JSON via serde. The Vault stores this alongside
/// the session key public key so it can verify compliance before signing
/// any x402 authorization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ERC7715Policy {
    /// Human-readable label for the policy (shown in wallet UIs).
    pub label: String,
    /// Unique policy ID (UUID v4, generated at creation time).
    pub policy_id: String,
    /// Target contracts.
    pub target: TargetScope,
    /// Allowed functions.
    pub functions: FunctionScope,
    /// Token allowances.
    pub financial: FinancialScope,
    /// Expiry.
    pub temporal: TemporalScope,
    /// Optional: which bundler/relayer endpoints are authorised to forward
    /// UserOps signed by this key.
    pub authorised_relayers: Option<Vec<String>>,
    /// Optional: EIP-712 domain separator overrides (default = wallet domain).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_override: Option<serde_json::Value>,
}

impl ERC7715Policy {
    /// Validate the policy is internally consistent.
    /// Returns `Ok(())` on success, `Err` with a description of the problem.
    ///
    /// Fail-closed checks cover temporal bounds (expiry in the future,
    /// `not_valid_before` strictly before expiry), well-formed contract/selector/
    /// token/relayer identifiers, strict decimal amounts (no overflow, nonzero
    /// per-period cap), duplicate token allowances, and non-empty identity.
    pub fn validate(&self) -> Result<(), String> {
        if self.label.trim().is_empty() {
            return Err("label must be non-empty".into());
        }
        if self.policy_id.trim().is_empty() {
            return Err("policy_id must be non-empty".into());
        }

        // Temporal: expiry must be set and in the future; not-before, when
        // present, must be strictly before expiry.
        if self.temporal.expires_at == 0 {
            return Err("expires_at must be set".into());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if self.temporal.expires_at <= now {
            return Err("expires_at must be in the future".into());
        }
        if let Some(not_before) = self.temporal.not_valid_before
            && not_before >= self.temporal.expires_at
        {
            return Err("not_valid_before must be strictly before expires_at".into());
        }

        // Financial: at least one allowance, each well-formed with a positive
        // strict-decimal cap and no duplicate token entries.
        if self.financial.allowances.is_empty() {
            return Err("financial scope must have at least one allowance".into());
        }
        let mut seen_tokens = std::collections::BTreeSet::new();
        for allowance in &self.financial.allowances {
            if !is_hex_address(&allowance.token) {
                return Err(format!("Invalid token address: {}", allowance.token));
            }
            let max_amount = parse_decimal_u128(&allowance.max_amount)
                .ok_or_else(|| format!("Invalid max_amount: {}", allowance.max_amount))?;
            if max_amount == 0 {
                return Err("max_amount must be greater than zero".into());
            }
            // Lifetime cap "0" means unlimited; otherwise it must be a valid
            // strict decimal and cannot be smaller than the per-period max.
            let lifetime_cap = parse_decimal_u128(&allowance.lifetime_cap)
                .ok_or_else(|| format!("Invalid lifetime_cap: {}", allowance.lifetime_cap))?;
            if lifetime_cap != 0 && lifetime_cap < max_amount {
                return Err("lifetime_cap must be zero (unlimited) or >= max_amount".into());
            }
            let token_key = allowance.token.trim().to_ascii_lowercase();
            if !seen_tokens.insert(token_key) {
                return Err(format!("Duplicate token allowance: {}", allowance.token));
            }
        }

        // Target: if contracts are listed, each must look like a 20-byte address
        if let Some(ref contracts) = self.target.allowed_contracts {
            for addr in contracts {
                if !is_hex_address(addr) {
                    return Err(format!("Invalid contract address: {addr}"));
                }
            }
        }

        // Function: if selectors are listed, each must be 4 bytes (10 hex chars including 0x)
        if let Some(ref selectors) = self.functions.allowed_selectors {
            for sel in selectors {
                if !is_hex_selector(sel) {
                    return Err(format!("Invalid function selector: {sel}"));
                }
            }
        }

        // Authorised relayers: optional, but each endpoint must be a non-empty
        // https URL with no whitespace.
        if let Some(ref relayers) = self.authorised_relayers {
            for relay in relayers {
                if relay.is_empty()
                    || relay.chars().any(char::is_whitespace)
                    || !relay.starts_with("https://")
                    || relay.len() <= "https://".len()
                {
                    return Err(format!("Invalid authorised relayer: {relay}"));
                }
            }
        }

        Ok(())
    }
}

/// Strict `0x` + 40 hex digit (20-byte) address check.
fn is_hex_address(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    else {
        return false;
    };
    hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Strict `0x` + 8 hex digit (4-byte) selector check.
fn is_hex_selector(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    else {
        return false;
    };
    hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Canonical unsigned decimal parse: digits only, no sign/space, no overflow.
fn parse_decimal_u128(raw: &str) -> Option<u128> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u128>().ok()
}

// ── Unit tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_validate_valid() {
        let policy = ERC7715Policy {
            label: "test".into(),
            policy_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            target: TargetScope {
                allowed_contracts: Some(vec!["0x1234567890123456789012345678901234567890".into()]),
            },
            functions: FunctionScope {
                allowed_selectors: Some(vec!["0x23b872dd".into()]),
            },
            financial: FinancialScope {
                allowances: vec![TokenAllowance {
                    token: "0x0000000000000000000000000000000000000000".into(),
                    max_amount: "50000000".into(),
                    period_seconds: 86400,
                    lifetime_cap: "0".into(),
                }],
            },
            temporal: TemporalScope {
                expires_at: 9999999999,
                not_valid_before: None,
            },
            authorised_relayers: None,
            domain_override: None,
        };
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn test_policy_validate_no_expiry() {
        let policy = ERC7715Policy {
            label: "test".into(),
            policy_id: "x".into(),
            target: TargetScope {
                allowed_contracts: None,
            },
            functions: FunctionScope {
                allowed_selectors: None,
            },
            financial: FinancialScope {
                allowances: vec![TokenAllowance {
                    token: "0x0".into(),
                    max_amount: "100".into(),
                    period_seconds: 3600,
                    lifetime_cap: "0".into(),
                }],
            },
            temporal: TemporalScope {
                expires_at: 0,
                not_valid_before: None,
            },
            authorised_relayers: None,
            domain_override: None,
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn test_policy_validate_invalid_address() {
        let policy = ERC7715Policy {
            label: "test".into(),
            policy_id: "y".into(),
            target: TargetScope {
                allowed_contracts: Some(vec!["not-an-address".into()]),
            },
            functions: FunctionScope {
                allowed_selectors: None,
            },
            financial: FinancialScope {
                allowances: vec![TokenAllowance {
                    token: "0x0".into(),
                    max_amount: "100".into(),
                    period_seconds: 3600,
                    lifetime_cap: "0".into(),
                }],
            },
            temporal: TemporalScope {
                expires_at: 1,
                not_valid_before: None,
            },
            authorised_relayers: None,
            domain_override: None,
        };
        assert!(policy.validate().is_err());
    }

    fn valid_policy() -> ERC7715Policy {
        ERC7715Policy {
            label: "test".into(),
            policy_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            target: TargetScope {
                allowed_contracts: Some(vec!["0x1234567890123456789012345678901234567890".into()]),
            },
            functions: FunctionScope {
                allowed_selectors: Some(vec!["0x23b872dd".into()]),
            },
            financial: FinancialScope {
                allowances: vec![TokenAllowance {
                    token: "0x0000000000000000000000000000000000000000".into(),
                    max_amount: "50000000".into(),
                    period_seconds: 86400,
                    lifetime_cap: "0".into(),
                }],
            },
            temporal: TemporalScope {
                expires_at: 9_999_999_999,
                not_valid_before: None,
            },
            authorised_relayers: None,
            domain_override: None,
        }
    }

    #[test]
    fn test_policy_rejects_past_expiry() {
        let mut policy = valid_policy();
        policy.temporal.expires_at = 1;
        assert!(policy.validate().is_err());
    }

    #[test]
    fn test_policy_rejects_not_valid_before_after_expiry() {
        let mut policy = valid_policy();
        policy.temporal.not_valid_before = Some(9_999_999_999);
        assert!(policy.validate().is_err());
        policy.temporal.not_valid_before = Some(9_999_999_998);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn test_policy_rejects_malformed_and_zero_allowance_values() {
        let mut policy = valid_policy();
        policy.financial.allowances[0].max_amount = "0".into();
        assert!(
            policy.validate().is_err(),
            "zero max_amount must be rejected"
        );

        let mut policy = valid_policy();
        policy.financial.allowances[0].max_amount = "abc".into();
        assert!(policy.validate().is_err());

        let mut policy = valid_policy();
        policy.financial.allowances[0].max_amount =
            "340282366920938463463374607431768211456".into();
        assert!(policy.validate().is_err(), "u128 overflow must be rejected");

        let mut policy = valid_policy();
        policy.financial.allowances[0].lifetime_cap = "-1".into();
        assert!(policy.validate().is_err());

        let mut policy = valid_policy();
        policy.financial.allowances[0].lifetime_cap = "10".into();
        assert!(
            policy.validate().is_err(),
            "lifetime cap smaller than per-period max is inconsistent"
        );

        let mut policy = valid_policy();
        policy.financial.allowances[0].token = "0xnothex".into();
        assert!(policy.validate().is_err());
    }

    #[test]
    fn test_policy_rejects_duplicate_token_allowances() {
        let mut policy = valid_policy();
        let duplicate = policy.financial.allowances[0].clone();
        policy.financial.allowances.push(TokenAllowance {
            token: duplicate.token.to_ascii_uppercase().replace("0X", "0x"),
            ..duplicate
        });
        assert!(policy.validate().is_err());
    }

    #[test]
    fn test_policy_rejects_non_hex_selectors_and_relayers() {
        let mut policy = valid_policy();
        policy.functions.allowed_selectors = Some(vec!["0xzzb872dd".into()]);
        assert!(policy.validate().is_err());

        let mut policy = valid_policy();
        policy.target.allowed_contracts =
            Some(vec!["0xzz34567890123456789012345678901234567890".into()]);
        assert!(policy.validate().is_err());

        let mut policy = valid_policy();
        policy.authorised_relayers = Some(vec!["http://relay.example".into()]);
        assert!(policy.validate().is_err());

        policy.authorised_relayers = Some(vec!["https://relay.example".into()]);
        assert!(policy.validate().is_ok());

        let mut policy = valid_policy();
        policy.label = "   ".into();
        assert!(policy.validate().is_err());
    }
}
