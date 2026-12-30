//! # x402
//!
//! In-house implementation of x402 HTTP 402 payments: canonical v2 wire types
//! with a v1 compatibility reader, base64 JSON header codecs, EIP-3009 /
//! EIP-712 hashing for USDC on Base and Base Sepolia, secp256k1 sign/recover
//! helpers, pure authorization verification, and the packet-2 HTTP flows:
//!
//! * [`payer`] — parse a 402 (v2 `PAYMENT-REQUIRED` header or v1 body),
//!   select an acceptable requirement, require approval, sign EIP-3009, retry
//!   once with `PAYMENT-SIGNATURE` / `X-PAYMENT`.
//! * [`payee`] — [`payee::ChallengeBuilder`] for 402 responses,
//!   [`payee::verify_payment`], and the nonce replay store.
//! * [`settle`] — in-process EIP-1559 `transferWithAuthorization` builder +
//!   signer + JSON-RPC broadcast + receipt polling.
//! * [`facilitator`] — in-process verify/settle helper and a remote
//!   facilitator HTTP client (`/verify`, `/settle`, `/supported`).
//! * [`middleware`] — axum 0.8 middleware (`from_fn_with_state`) enforcing
//!   payment on a route, with optional post-handler settlement.
//!
//! The crate holds no keys and never signs without an explicit approval
//! callback. Wallet/key-vault wiring plugs into [`payer::PaymentSigner`] and
//! [`payer::ApprovalCallback`].

mod eth_tx;

pub mod eip712;
pub mod error;
pub mod facilitator;
pub mod headers;
pub mod http;
pub mod middleware;
pub mod nonce;
pub mod payee;
pub mod payer;
pub mod settle;
pub mod sig;
pub mod ssrf;
pub mod types;
pub mod verify;

#[cfg(test)]
mod test_util;

pub use eip712::{
    CHAIN_ID_BASE, CHAIN_ID_BASE_SEPOLIA, DomainInfo, EIP712_DOMAIN_TYPEHASH,
    TRANSFER_WITH_AUTHORIZATION_TYPEHASH, USDC_BASE, USDC_BASE_SEPOLIA, USDC_DECIMALS,
    USDC_NAME_BASE, USDC_NAME_BASE_SEPOLIA, USDC_VERSION, authorization_digest, domain_separator,
    parse_nonce_hex, parse_u256_decimal, parse_u256_hex, struct_hash,
    transfer_with_authorization_digest, u256_from_u64, u256_to_hex,
};
pub use error::X402Error;
pub use facilitator::{
    DEFAULT_FACILITATOR_TIMEOUT_SECS, DEFAULT_FACILITATOR_URL, FacilitatorClient,
    FacilitatorRequest, LocalFacilitator, SupportedKind, SupportedResponse, VerifyResponse,
};
pub use headers::{
    MAX_HEADER_VALUE_BYTES, PAYMENT_REQUIRED_HEADER, PAYMENT_RESPONSE_HEADER,
    PAYMENT_SIGNATURE_HEADER, X_PAYMENT_HEADER, X_PAYMENT_RESPONSE_HEADER, decode_legacy_payment,
    decode_legacy_payment_response, decode_payment_required, decode_payment_response,
    decode_payment_signature, encode_legacy_payment, encode_legacy_payment_response,
    encode_payment_required, encode_payment_response, encode_payment_signature,
    parse_payment_payload_json, parse_payment_required_json,
};
pub use http::{
    MAX_RESPONSE_BODY_BYTES, build_client_builder, normalize_proxy_url, read_body_limited,
    read_body_string,
};
pub use middleware::{PaywallState, Settler, payment_middleware};
pub use nonce::{random_nonce, random_nonce_hex};
pub use payee::{
    ChallengeBuilder, InMemoryNonceStore, NonceStore, requirements_diff, requirements_match,
    settlement_failure, verify_payment, verify_payment_and_consume,
};
pub use payer::{
    ApprovalCallback, ChallengeSource, FnApproval, MAX_AUTHORIZATION_TIMEOUT_SECONDS, PaidResponse,
    ParsedChallenge, PaymentSigner, PaymentTrace, UsdcPreset, build_legacy_payment_payload,
    build_payer_client, build_payment_payload, is_supported_requirement, parse_challenge_response,
    pay_and_fetch, pay_and_fetch_traced, select_accept, supported_usdc_domain, unix_now,
    usdc_preset, usdc_preset_for_network,
};
pub use settle::{
    DEFAULT_RECEIPT_TIMEOUT_SECS, Receipt, TRANSFER_GAS_LIMIT,
    TRANSFER_WITH_AUTHORIZATION_SELECTOR, TRANSFER_WITH_AUTHORIZATION_SIGNATURE,
    encode_transfer_with_authorization_calldata, settle_transfer_with_authorization,
    settle_transfer_with_authorization_with_proxy, transfer_with_authorization_selector,
    verify_receipt,
};
pub use sig::{
    format_address, is_zero_address, normalize_address, parse_address, recover_address,
    recover_address_hex, recover_address_slice, sign_digest, sign_digest_bytes, signature_from_hex,
    signature_to_hex, signing_key_address, to_checksum_address, verifying_key_address,
};
pub use ssrf::{
    ResolvedTarget, apply_pinned_resolution, build_pinned_client, canonical_ip, is_forbidden_ip,
    is_loopback_ip, resolve_and_validate_url, validate_proxied_url,
};
pub use types::{
    Authorization, ExactPayload, Extra, NETWORK_BASE, NETWORK_BASE_SEPOLIA,
    NETWORK_BASE_SEPOLIA_V1, NETWORK_BASE_V1, PaymentPayload, PaymentRequired, PaymentRequirements,
    ResourceInfo, SettlementResponse, X402_VERSION, X402_VERSION_V1, caip2_for_chain_id,
    chain_id_from_network,
};
pub use verify::verify_authorization;
