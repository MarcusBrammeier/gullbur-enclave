//! Live on-chain settlement smoke test — ignored by default.
//!
//! Broadcasts a real EIP-3009 `transferWithAuthorization` on Base Sepolia via
//! [`x402::settle_transfer_with_authorization`]. Requires a payer key holding
//! testnet USDC (`0x036C…CF7e`) and a funded facilitator key for gas.
//!
//! Run by hand:
//!
//! ```text
//! X402_LIVE_PAYER_KEY=0x... \
//! X402_LIVE_FACILITATOR_KEY=0x... \
//! X402_LIVE_PAY_TO=0x... \
//! cargo test --locked -p gullbur-x402 --test live_settle -- --ignored live_settle_base_sepolia
//! ```
//!
//! Optional env: `X402_LIVE_RPC_URL` (default Base Sepolia publicnode),
//! `X402_LIVE_AMOUNT` (atomic units, default `"1"` = 0.000001 USDC).

use k256::ecdsa::SigningKey;
use x402::{
    Authorization, CHAIN_ID_BASE_SEPOLIA, DomainInfo, USDC_BASE_SEPOLIA, format_address,
    random_nonce_hex, settle_transfer_with_authorization, sign_digest_bytes, signing_key_address,
    transfer_with_authorization_digest, unix_now,
};

#[tokio::test]
#[ignore = "requires funded Base Sepolia facilitator key and USDC"]
async fn live_settle_base_sepolia() {
    let payer_key = std::env::var("X402_LIVE_PAYER_KEY")
        .expect("set X402_LIVE_PAYER_KEY to a Base Sepolia key holding testnet USDC");
    let facilitator_key = std::env::var("X402_LIVE_FACILITATOR_KEY")
        .expect("set X402_LIVE_FACILITATOR_KEY to a Base Sepolia ETH-funded key");
    let pay_to = std::env::var("X402_LIVE_PAY_TO").expect("set X402_LIVE_PAY_TO to the payee");
    let rpc_url = std::env::var("X402_LIVE_RPC_URL")
        .unwrap_or_else(|_| "https://base-sepolia-rpc.publicnode.com".to_string());
    let amount = std::env::var("X402_LIVE_AMOUNT").unwrap_or_else(|_| "1".to_string());

    let payer_bytes =
        hex::decode(payer_key.trim_start_matches("0x")).expect("payer key must be hex");
    let payer = SigningKey::from_slice(&payer_bytes).expect("payer key must be 32 bytes");
    let facilitator_bytes =
        hex::decode(facilitator_key.trim_start_matches("0x")).expect("facilitator key must be hex");
    let facilitator =
        k256::SecretKey::from_slice(&facilitator_bytes).expect("facilitator key must be 32 bytes");

    let now = unix_now();
    let auth = Authorization {
        from: format_address(&signing_key_address(&payer)),
        to: pay_to,
        value: amount,
        valid_after: now.to_string(),
        valid_before: (now + 600).to_string(),
        nonce: random_nonce_hex(),
    };
    let domain = DomainInfo::usdc_base_sepolia();
    let digest = transfer_with_authorization_digest(&domain, &auth).expect("EIP-712 digest");
    let signature = sign_digest_bytes(&payer, &digest).expect("sign authorization");

    let tx_hash = settle_transfer_with_authorization(
        &rpc_url,
        CHAIN_ID_BASE_SEPOLIA,
        USDC_BASE_SEPOLIA,
        &facilitator,
        &auth,
        &signature,
    )
    .await
    .expect("settlement should broadcast and confirm");
    println!("settled on Base Sepolia: {tx_hash}");
    assert!(tx_hash.starts_with("0x"));
    assert_eq!(tx_hash.len(), 66);
}
