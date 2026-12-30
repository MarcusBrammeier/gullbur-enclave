//! Typed errors for the x402 crate.

use thiserror::Error;

/// Every failure mode of the x402 crate.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum X402Error {
    /// A header value was not valid base64.
    #[error("invalid base64: {0}")]
    Base64(String),
    /// JSON serialization or deserialization failed.
    #[error("invalid JSON: {0}")]
    Json(String),
    /// `x402Version` was not 1 or 2 (or a v2-only codec saw a v1 value).
    #[error("unsupported x402Version {0} (expected 1 or 2)")]
    UnsupportedVersion(u32),
    /// An encoded header exceeds the transport safety limit.
    #[error("header value is too large: {len} bytes (max {max})")]
    HeaderTooLarge { len: usize, max: usize },
    /// A remote response body exceeded the bounded-read cap.
    #[error("response body exceeds {limit} bytes")]
    BodyTooLarge { limit: usize },
    /// A user-supplied URL targets a forbidden address range or scheme.
    #[error("URL target is not allowed: {0}")]
    ForbiddenTarget(String),
    /// An address was not 20 bytes of hex.
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    /// The zero address is never a valid payer.
    #[error("zero address is not allowed")]
    ZeroAddress,
    /// A uint256 decimal or hex string was malformed.
    #[error("invalid uint256: {0}")]
    InvalidAmount(String),
    /// A nonce was not 32 bytes of hex.
    #[error("invalid nonce: {0}")]
    InvalidNonce(String),
    /// A signature was malformed, high-s, had a bad `v`, or failed recovery.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    /// A network name / CAIP-2 id is not supported.
    #[error("unsupported network: {0}")]
    UnsupportedNetwork(String),
    /// The EIP-712 domain could not be constructed.
    #[error("invalid EIP-712 domain: {0}")]
    InvalidDomain(String),
    /// Requirements and EIP-712 domain disagree on the token contract.
    #[error("requirements asset {expected} does not match domain verifyingContract {actual}")]
    AssetMismatch { expected: String, actual: String },
    /// Requirements and EIP-712 domain disagree on the chain.
    #[error(
        "requirements network {network} (chain {expected_chain}) does not match domain chain {actual_chain}"
    )]
    NetworkMismatch {
        network: String,
        expected_chain: u64,
        actual_chain: u64,
    },
    /// `authorization.to` does not equal `requirements.payTo`.
    #[error("authorization recipient {actual} does not match payTo {expected}")]
    RecipientMismatch { expected: String, actual: String },
    /// `authorization.value` is below `requirements.amount`.
    #[error("authorization value {actual} is below required amount {required}")]
    ValueTooLow { required: String, actual: String },
    /// `now` is past `validBefore`.
    #[error("authorization expired: validBefore {valid_before} < now {now}")]
    Expired { now: u64, valid_before: String },
    /// `now` is before `validAfter`.
    #[error("authorization not yet valid: validAfter {valid_after} > now {now}")]
    NotYetValid { now: u64, valid_after: String },
    /// The recovered signer is not `authorization.from`.
    #[error("signature signer {recovered} does not match authorization from {expected}")]
    SignerMismatch { expected: String, recovered: String },
    /// The payment requirements name a scheme this crate does not implement.
    #[error("unsupported scheme: {0}")]
    UnsupportedScheme(String),
    /// HTTP transport failure (payer client, RPC, or facilitator).
    #[error("HTTP error: {0}")]
    Http(String),
    /// The approval callback declined to sign the payment.
    #[error("payment approval denied")]
    ApprovalDenied,
    /// No `accepts[]` entry is supported by this payer.
    #[error("no acceptable payment requirements")]
    NoAcceptableRequirements,
    /// A 402 response did not carry a decodable challenge.
    #[error("missing payment challenge: {0}")]
    MissingChallenge(String),
    /// The payload's `accepted` (or v1 scheme/network) does not bind to the
    /// server's requirements.
    #[error("payment payload does not match requirements: {0}")]
    AcceptedMismatch(String),
    /// v2 `exact` requires `authorization.value == requirements.amount`.
    #[error("authorization value {actual} does not equal required amount {expected}")]
    ValueMismatch { expected: String, actual: String },
    /// The EIP-3009 nonce was already consumed (replay).
    #[error("payment nonce {0} was already used")]
    NonceReplay(String),
    /// JSON-RPC transport or protocol failure.
    #[error("JSON-RPC error: {0}")]
    Rpc(String),
    /// The RPC reported a different chain id than expected.
    #[error("RPC chain id {actual} does not match expected chain id {expected}")]
    ChainIdMismatch { expected: u64, actual: u64 },
    /// Pre-broadcast simulation (`eth_call` / balance check) failed; nothing
    /// was broadcast and no gas was spent.
    #[error("settlement simulation failed: {0}")]
    SimulationFailed(String),
    /// The settlement transaction was mined with status 0.
    #[error("settlement transaction {0} failed")]
    TransactionFailed(String),
    /// Timed out waiting for a settlement receipt (broadcast outcome unknown).
    #[error("timed out waiting for settlement transaction {0}")]
    SettlementTimeout(String),
    /// RLP / transaction encoding error.
    #[error("transaction encoding error: {0}")]
    Encoding(String),
    /// A remote facilitator returned a non-success HTTP status.
    #[error("facilitator returned HTTP {status}: {message}")]
    Facilitator { status: u16, message: String },
}

impl X402Error {
    /// Stable machine-readable code used for `SettlementResponse.errorReason`.
    ///
    /// Names follow the x402 `exact` EVM error vocabulary where one exists.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Base64(_)
            | Self::Json(_)
            | Self::UnsupportedVersion(_)
            | Self::HeaderTooLarge { .. }
            | Self::BodyTooLarge { .. }
            | Self::ForbiddenTarget(_)
            | Self::InvalidAddress(_)
            | Self::ZeroAddress
            | Self::InvalidAmount(_)
            | Self::InvalidNonce(_)
            | Self::AcceptedMismatch(_)
            | Self::MissingChallenge(_) => "invalid_payload",
            Self::InvalidSignature(_) | Self::SignerMismatch { .. } => {
                "invalid_exact_evm_payload_signature"
            }
            Self::UnsupportedNetwork(_) | Self::NetworkMismatch { .. } => "invalid_network",
            Self::InvalidDomain(_) | Self::AssetMismatch { .. } => "invalid_payment_requirements",
            Self::RecipientMismatch { .. } => "invalid_exact_evm_payload_recipient_mismatch",
            Self::ValueTooLow { .. } | Self::ValueMismatch { .. } => {
                "invalid_exact_evm_payload_authorization_value_mismatch"
            }
            Self::Expired { .. } => "invalid_exact_evm_payload_authorization_valid_before",
            Self::NotYetValid { .. } => "invalid_exact_evm_payload_authorization_valid_after",
            Self::UnsupportedScheme(_) => "unsupported_scheme",
            Self::ApprovalDenied => "payment_denied",
            Self::NoAcceptableRequirements => "invalid_payment_requirements",
            Self::NonceReplay(_) => "invalid_exact_evm_payload_authorization_nonce_used",
            Self::Http(_)
            | Self::Rpc(_)
            | Self::Facilitator { .. }
            | Self::Encoding(_)
            | Self::SimulationFailed(_) => "settlement_failed",
            Self::ChainIdMismatch { .. } => "invalid_network",
            Self::TransactionFailed(_) => "settlement_failed",
            Self::SettlementTimeout(_) => "settlement_pending",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_distinct_for_key_errors() {
        assert_eq!(X402Error::ZeroAddress.code(), "invalid_payload");
        assert_eq!(
            X402Error::Expired {
                now: 2,
                valid_before: "1".into()
            }
            .code(),
            "invalid_exact_evm_payload_authorization_valid_before"
        );
        assert_eq!(X402Error::ApprovalDenied.code(), "payment_denied");
        assert_eq!(
            X402Error::SettlementTimeout("0xabc".into()).code(),
            "settlement_pending"
        );
    }
}
