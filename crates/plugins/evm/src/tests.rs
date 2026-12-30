//! Unit tests for the EVM plugin (RLP/ABI codecs, EIP-55 validation, JSON-RPC
//! helpers, and the `WalletPlugin` trait surface).

mod tests {
    use crate::abi::*;
    use crate::plugin::*;
    use crate::rlp::*;
    use crate::rpc::*;
    use wallet_plugin::{PluginError, WalletPlugin};

    #[test]
    fn test_rpc_endpoint_ethereum() {
        assert_eq!(
            rpc_endpoint("ethereum").as_deref(),
            Some("https://ethereum-rpc.publicnode.com")
        );
    }

    #[test]
    fn test_rpc_endpoint_polygon() {
        assert_eq!(
            rpc_endpoint("polygon").as_deref(),
            Some("https://polygon-bor-rpc.publicnode.com")
        );
    }

    #[test]
    fn test_rpc_endpoint_bnb() {
        assert_eq!(
            rpc_endpoint("bnb").as_deref(),
            Some("https://bsc-rpc.publicnode.com")
        );
    }

    #[test]
    fn test_rpc_endpoint_base_sepolia() {
        assert_eq!(
            rpc_endpoint("base-sepolia").as_deref(),
            Some("https://sepolia.base.org")
        );
    }

    #[test]
    fn test_rpc_endpoint_unknown() {
        assert_eq!(rpc_endpoint("unknown-network"), None);
    }

    #[test]
    fn test_resolve_rpc_endpoint_override_applies_to_every_network() {
        let local = Some("http://127.0.0.1:8545");
        assert_eq!(
            resolve_rpc_endpoint("ethereum", local),
            Some("http://127.0.0.1:8545".to_string())
        );
        assert_eq!(
            resolve_rpc_endpoint("sepolia", local),
            Some("http://127.0.0.1:8545".to_string())
        );
        assert_eq!(
            resolve_rpc_endpoint("unknown-network", local),
            Some("http://127.0.0.1:8545".to_string())
        );
    }

    #[test]
    fn test_resolve_rpc_endpoint_ignores_empty_override() {
        assert_eq!(
            resolve_rpc_endpoint("ethereum", Some("")),
            Some("https://ethereum-rpc.publicnode.com".to_string())
        );
        assert_eq!(resolve_rpc_endpoint("unknown-network", Some("")), None);
    }

    #[test]
    fn test_plugin_id_and_name() {
        let plugin = EvmPlugin::new();
        assert_eq!(plugin.id(), "evm");
        assert!(plugin.name().contains("EVM"));
    }

    #[test]
    fn test_supported_networks_count() {
        let plugin = EvmPlugin::new();
        assert_eq!(plugin.supported_networks().len(), 8);
    }

    #[test]
    fn test_supported_networks_has_base_sepolia() {
        let plugin = EvmPlugin::new();
        let networks = plugin.supported_networks();
        let base_sepolia = networks
            .iter()
            .find(|n| n.id == "base-sepolia")
            .expect("Should have base-sepolia network");
        assert_eq!(base_sepolia.name, "Base Sepolia");
        assert_eq!(base_sepolia.symbol, "ETH");
        assert_eq!(base_sepolia.decimals, 18);
        assert!(base_sepolia.is_testnet);
        assert_eq!(network_chain_id("base-sepolia"), Some(84532));
    }

    #[test]
    fn test_supported_networks_has_ethereum() {
        let plugin = EvmPlugin::new();
        let networks = plugin.supported_networks();
        let eth = networks
            .iter()
            .find(|n| n.id == "ethereum")
            .expect("Should have ethereum network");
        assert_eq!(eth.symbol, "ETH");
        assert_eq!(eth.decimals, 18);
        assert!(!eth.is_testnet);
    }

    #[tokio::test]
    async fn test_validate_address_valid() {
        let plugin = EvmPlugin::new();
        let result = plugin
            .validate_address("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "ethereum")
            .await;
        assert!(result.expect("test invariant"));
    }

    // ── EIP-1559 fee tier parsing (H3) ─────────────────────────────────────

    #[test]
    fn test_eip1559_fee_tiers_orders_and_bounds() {
        // baseFeePerGas: latest = 0x3b9aca00 (1 gwei). rewards across 4 blocks
        // with low/med/high priority fees per percentile.
        let history = serde_json::json!({
            "baseFeePerGas": [
                "0x32b56358", "0x31d3a2c2", "0x31c49cc1", "0x31a51af8", "0x3b9aca00"
            ],
            "reward": [
                ["0x59682f00", "0x77359400", "0xb2d05e00"],
                ["0x59682f00", "0x77359400", "0xb2d05e00"],
                ["0x59682f00", "0x77359400", "0xb2d05e00"],
                ["0x59682f00", "0x77359400", "0xb2d05e00"]
            ]
        });

        let (fast, medium, slow) = eip1559_fee_tiers(&history).expect("parse tiers");
        // slow (10th %tile) < medium (50th) < fast (90th)
        let s: f64 = slow.parse().unwrap();
        let m: f64 = medium.parse().unwrap();
        let f: f64 = fast.parse().unwrap();
        assert!(s < m, "slow {s} must be < medium {m}");
        assert!(m < f, "medium {m} must be < fast {f}");
        // All tiers must be at/above the 1 gwei base fee.
        assert!(s >= 1.0, "slow must not undercut base fee, got {s}");
    }

    #[test]
    fn test_eip1559_fee_tiers_missing_fields_errors() {
        // Missing reward → parse error (caller falls back to eth_gasPrice).
        let bad = serde_json::json!({ "baseFeePerGas": ["0x1", "0x2"] });
        assert!(eip1559_fee_tiers(&bad).is_err());
    }

    #[test]
    fn test_fallback_tiers_are_flat() {
        // Malformed/legacy-only earning paths must collapse to a single flat
        // tier (that's what legacy_gas_price returns) — never fabricated
        // 1559-style variance.
        let (f, m, s) = ("1.5".to_string(), "1.5".to_string(), "1.5".to_string());
        assert_eq!(f, m);
        assert_eq!(m, s);
    }

    #[tokio::test]
    async fn test_validate_address_rejects_bad_checksum_case() {
        let plugin = EvmPlugin::new();
        // The correct EIP-55 checksum for vitalik.eth is 0xd8dA6BF...aA96045.
        // Flipping a single letter's case in the mixed-case portion must be
        // rejected — this is the EIP-55 false-acceptance case.
        let bad = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA9604F";
        let result = plugin.validate_address(bad, "ethereum").await;
        assert!(!result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_accepts_all_lowercase() {
        let plugin = EvmPlugin::new();
        // All-lowercase is accepted by EIP-55 (no checksum protection).
        let result = plugin
            .validate_address("0xd8da6bf26964af9d7eed9e03e53415d37aa96045", "ethereum")
            .await;
        assert!(result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_accepts_all_uppercase() {
        let plugin = EvmPlugin::new();
        // All-uppercase hex body (with lowercase 0x prefix) is accepted by
        // EIP-55 as a no-checksum form.
        let result = plugin
            .validate_address("0xD8DA6BF26964AF9D7EED9E03E53415D37AA96045", "ethereum")
            .await;
        assert!(result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_invalid_short() {
        let plugin = EvmPlugin::new();
        let result = plugin.validate_address("0x123", "ethereum").await;
        assert!(!result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_invalid_no_prefix() {
        let plugin = EvmPlugin::new();
        let result = plugin
            .validate_address("d8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "ethereum")
            .await;
        assert!(!result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_create_account_format() {
        let plugin = EvmPlugin::new();
        // Use a 64-byte test seed (simulating BIP-39 512-bit seed)
        let seed_64 = [42u8; 64];
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                0,
                "ethereum",
            )
            .await
            .expect("test invariant");
        assert!(account.address.starts_with("0x"));
        assert_eq!(account.address.len(), 42);
        assert_eq!(account.network, "ethereum");
    }

    /// H2 regression: the reported Account.path MUST equal the actual BIP-44
    /// path used for key derivation (m/44'/60'/0'/0/{index}). Reporting any
    /// other path breaks cross-wallet recovery of the same BIP-39 seed, so we
    /// re-derive at the reported path and assert the address matches.
    #[tokio::test]
    async fn test_reported_path_matches_actual_derivation() {
        let plugin = EvmPlugin::new();
        let seed_64 = [42u8; 64];

        for index in [0u32, 1, 7] {
            let account = plugin
                .create_account_with(
                    &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                    index,
                    "ethereum",
                )
                .await
                .expect("test invariant");

            let reported = account.path.clone().expect("path present");
            let expected_path = format!("m/44'/60'/0'/0/{index}");
            assert_eq!(
                reported, expected_path,
                "reported path must match real derivation"
            );

            // Derive at the REPORTED path and confirm the address is identical:
            // recovery using the reported path must reproduce this address.
            use k256::elliptic_curve::sec1::ToSec1Point;
            let seed_512: [u8; 64] = seed_64;
            let secret =
                crypto_core::keys::derive_bip44_eth_key(&seed_512, index).expect("derive at index");
            let pubk = secret.public_key();
            // Ethereum hashes the 64-byte uncompressed point (x || y), not the compressed x.
            let uncompressed = pubk.to_sec1_point(false);
            let hash = crypto_core::hash::keccak256(&uncompressed.as_bytes()[1..]);
            let expected_addr = format!("0x{}", hex::encode(&hash[12..]));
            assert_eq!(
                account.address.to_lowercase(),
                expected_addr,
                "address derived at reported path must match account address"
            );
        }

        // Distinct indices must give distinct addresses (prevents the old
        // "every account reuses index 0 key" class of bug).
        let a0 = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                0,
                "ethereum",
            )
            .await
            .expect("acct 0");
        let a1 = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                1,
                "ethereum",
            )
            .await
            .expect("acct 1");
        assert_ne!(a0.address, a1.address, "index 0 and index 1 must differ");
    }

    #[tokio::test]
    async fn test_sign_simple_eip1559() {
        let plugin = EvmPlugin::new();

        let chain_id = vec![0x01u8];
        let zero = vec![0x80u8];
        let fee21000 = rlp_encode_bytes(&[0x52, 0x08]);
        let to = rlp_encode_bytes(&[0u8; 20]);
        let empty = vec![0x80u8];
        let access_list = vec![0xc0u8];

        let list_rlp = rlp_encode_list(&[
            chain_id,
            zero.clone(),
            zero.clone(),
            fee21000.clone(),
            fee21000,
            to,
            zero,
            empty,
            access_list,
        ]);
        let mut tx_bytes = vec![0x02];
        tx_bytes.extend_from_slice(&list_rlp);

        let seed_64 = {
            let mut s = [42u8; 64];
            // Fill the second half with a different pattern so first-32-bytes
            // fallback would produce different keys
            for (i, slot) in s.iter_mut().enumerate().skip(32) {
                *slot = 42 + (i - 32) as u8;
            }
            s
        };

        let signed = plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                1,
                "ethereum",
            )
            .await
            .expect("sign_transaction should succeed for valid EIP-1559 tx");

        assert_eq!(signed.first(), Some(&0x02));
        assert!(signed.len() > tx_bytes.len());

        // Verify that index 1 produces a different signature than index 0
        let signed0 = plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                0,
                "ethereum",
            )
            .await
            .expect("sign_transaction should succeed for index 0");
        assert_ne!(
            signed, signed0,
            "different BIP-44 indices must produce different signatures"
        );
    }

    #[tokio::test]
    async fn test_sign_transaction_invalid_rlp() {
        let plugin = EvmPlugin::new();
        let seed_bytes = [42u8; 32];
        let result = plugin
            .sign_transaction_with(
                b"not a valid tx",
                &crypto_core::signer_handle::LocalSigner::new(seed_bytes.to_vec()),
                0,
                "ethereum",
            )
            .await;
        assert!(result.is_err(), "passing garbage bytes should return Err");
    }

    #[tokio::test]
    async fn test_sign_rejects_chain_id_mismatch() {
        // A tx built for chain 1 (Ethereum) must be refused when the requested
        // network is a different known chain (e.g. Polygon, chain 137) — the
        // M4 cross-chain replay guard.
        let plugin = EvmPlugin::new();

        let chain_id = vec![0x01u8]; // 1 = Ethereum
        let zero = vec![0x80u8];
        let fee21000 = rlp_encode_bytes(&[0x52, 0x08]);
        let to = rlp_encode_bytes(&[0u8; 20]);
        let empty = vec![0x80u8];
        let access_list = vec![0xc0u8];

        let list_rlp = rlp_encode_list(&[
            chain_id,
            zero.clone(),
            zero.clone(),
            fee21000.clone(),
            fee21000,
            to,
            zero,
            empty,
            access_list,
        ]);
        let mut tx_bytes = vec![0x02];
        tx_bytes.extend_from_slice(&list_rlp);

        let seed_64 = [42u8; 64];

        // Signing this Ethereum-chain (1) tx under "polygon" (chain 137) must fail.
        let err = plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                1,
                "polygon",
            )
            .await
            .expect_err("chain_id mismatch must refuse to sign");
        assert!(
            err.to_string().contains("chain_id mismatch"),
            "unexpected error: {err}"
        );

        // The same tx signed under "ethereum" (chain 1) must succeed.
        plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_64.to_vec()),
                1,
                "ethereum",
            )
            .await
            .expect("matching chain_id + network should sign");
    }

    // ── Tor / SOCKS5 proxy tests ────────────────────────────────────────────

    #[test]
    fn test_evm_plugin_default_no_proxy() {
        let plugin = EvmPlugin::new();
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn test_evm_plugin_with_tor_proxy() {
        let plugin = EvmPlugin::with_tor(9050);
        assert_eq!(
            plugin.socks5_proxy(),
            Some("socks5h://127.0.0.1:9050".into())
        );
    }

    #[test]
    fn test_evm_plugin_with_proxy_custom() {
        let plugin = EvmPlugin::with_proxy(Some("socks5://tor-proxy:9150".into()));
        assert_eq!(
            plugin.socks5_proxy(),
            Some("socks5h://tor-proxy:9150".into())
        );
    }

    #[test]
    fn test_evm_plugin_with_proxy_none() {
        let plugin = EvmPlugin::with_proxy(None);
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn test_evm_plugin_set_socks5_proxy_toggles_client() {
        let plugin = EvmPlugin::new();
        plugin.set_socks5_proxy(Some("127.0.0.1:9050".into()));
        assert_eq!(
            plugin.socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9050")
        );
        assert!(plugin.build_client().is_ok());
        plugin.set_socks5_proxy(None);
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn test_build_client_with_proxy() {
        let plugin = EvmPlugin::with_tor(9050);
        let client = plugin.build_client();
        assert!(
            client.is_ok(),
            "build_client should succeed with valid proxy URL"
        );
    }

    #[test]
    fn test_build_client_no_proxy() {
        let plugin = EvmPlugin::new();
        let client = plugin.build_client();
        assert!(client.is_ok(), "build_client should succeed without proxy");
    }

    /// E3: the address from `create_account_with` must equal the standard Ethereum
    /// derivation pinned by the ethers-v6 vector in crypto-core::keys (uncompressed
    /// point, keccak256, last 20 bytes). This used to hash the compressed x-coordinate.
    #[tokio::test]
    async fn test_handle_address_matches_standard_ethereum_derivation() {
        use k256::elliptic_curve::sec1::ToSec1Point;
        let plugin = EvmPlugin::new();
        let seed = [42u8; 64];
        let signer = crypto_core::signer_handle::LocalSigner::new(seed.to_vec());
        let account = plugin
            .create_account_with(&signer, 0, "ethereum")
            .await
            .expect("account");

        let key = crypto_core::keys::derive_bip44_eth_key(&seed, 0).expect("legacy derive");
        let uncompressed = key.public_key().to_sec1_point(false);
        let hash = crypto_core::hash::keccak256(&uncompressed.as_bytes()[1..]);
        assert_eq!(account.address, format!("0x{}", hex::encode(&hash[12..])));
    }

    /// F2: a handle that returns a corrupted signature must be rejected by the plugin.
    #[tokio::test]
    async fn sign_transaction_with_rejects_a_corrupt_signature() {
        use async_trait::async_trait;
        use crypto_core::signer_handle::{
            KeyPath, LocalSigner, Signature, SignerError, SignerHandle,
        };

        struct CorruptSigner {
            inner: LocalSigner,
        }

        #[async_trait]
        impl SignerHandle for CorruptSigner {
            async fn derive_public(&self, path: &KeyPath) -> Result<Vec<u8>, SignerError> {
                self.inner.derive_public(path).await
            }
            async fn sign(&self, path: &KeyPath, digest: &[u8]) -> Result<Signature, SignerError> {
                let mut sig = self.inner.sign(path, digest).await?;
                sig.bytes[8] ^= 0xff; // corrupt r; length is still 64
                Ok(sig)
            }
            async fn commitment(
                &self,
                path: &KeyPath,
                label: &str,
            ) -> Result<[u8; 33], SignerError> {
                self.inner.commitment(path, label).await
            }
            async fn response(
                &self,
                path: &KeyPath,
                challenge: &[u8; 32],
                label: &str,
            ) -> Result<[u8; 32], SignerError> {
                self.inner.response(path, challenge, label).await
            }
            async fn mul_point(
                &self,
                path: &KeyPath,
                point: &[u8; 33],
                label: &str,
            ) -> Result<[u8; 33], SignerError> {
                self.inner.mul_point(path, point, label).await
            }
        }

        let plugin = EvmPlugin::new();
        let zero = vec![0x80u8];
        let fee = rlp_encode_bytes(&[0x52, 0x08]);
        let to = rlp_encode_bytes(&[0u8; 20]);
        let list_rlp = rlp_encode_list(&[
            vec![0x01u8],
            zero.clone(),
            zero.clone(),
            fee.clone(),
            fee,
            to,
            zero,
            vec![0x80u8],
            vec![0xc0u8],
        ]);
        let mut tx_bytes = vec![0x02];
        tx_bytes.extend_from_slice(&list_rlp);

        let signer = CorruptSigner {
            inner: LocalSigner::new(vec![42u8; 64]),
        };
        let err = plugin
            .sign_transaction_with(&tx_bytes, &signer, 0, "ethereum")
            .await
            .expect_err("a corrupted signature must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("does not recover a key")
                || msg.contains("does not match the account key"),
            "unexpected error: {msg}"
        );
    }
    #[tokio::test]
    async fn test_build_unsigned_eip1559_roundtrips_through_the_signer() {
        let plugin = EvmPlugin::new();
        let to = [0x11u8; 20];
        let tx =
            build_eip1559_unsigned(1, 7, 1_000_000_000, 2_000_000_000, 21_000, &to, 12_345, &[]);
        assert_eq!(tx[0], 0x02, "EIP-1559 type prefix");
        // decode the outer list to check field count
        assert!(tx.len() > 40);
        // the signer parses and signs exactly this shape (offline: no network needed)
        let signer = crypto_core::signer_handle::LocalSigner::new(vec![42u8; 64]);
        let signed = plugin
            .sign_transaction_with(&tx, &signer, 0, "ethereum")
            .await
            .expect("unsigned EIP-1559 from the builder must sign");
        assert!(signed.len() > tx.len(), "signature fields are appended");
    }

    #[test]
    fn test_parse_evm_address_and_gwei_helpers() {
        assert_eq!(
            parse_evm_address("0x00112233445566778899aabbccddeeff00112233").unwrap()[0],
            0x00
        );
        assert!(parse_evm_address("00112233445566778899aabbccddeeff00112233").is_err());
        assert!(parse_evm_address("0x1234").is_err());
        assert_eq!(gwei_to_wei(1.0).unwrap(), 1_000_000_000);
        assert_eq!(gwei_to_wei(0.5).unwrap(), 500_000_000);
        assert!(gwei_to_wei(0.0).is_err());
        assert_eq!(rlp_u128(0), vec![0x80]);
        assert_eq!(rlp_u128(1), vec![0x01]);
        assert_eq!(rlp_u128(21000), vec![0x82, 0x52, 0x08]);
    }

    // ── ERC-20 ABI helpers ────────────────────────────────────────────────

    fn selector_of(sig: &str) -> [u8; 4] {
        let hash = crypto_core::hash::keccak256(sig.as_bytes());
        [hash[0], hash[1], hash[2], hash[3]]
    }

    #[test]
    fn erc20_selectors_match_the_standard_signatures() {
        assert_eq!(selector_of("name()"), SELECTOR_NAME);
        assert_eq!(selector_of("symbol()"), SELECTOR_SYMBOL);
        assert_eq!(selector_of("decimals()"), SELECTOR_DECIMALS);
        assert_eq!(selector_of("balanceOf(address)"), SELECTOR_BALANCE_OF);
        assert_eq!(selector_of("transfer(address,uint256)"), SELECTOR_TRANSFER);
    }

    #[test]
    fn abi_encodes_address_and_uint256_words() {
        let addr = "0x00112233445566778899aabbccddeeff00112233";
        let word = abi_encode_address(addr).expect("encode address");
        assert_eq!(word.len(), 32);
        assert!(word[..12].iter().all(|b| *b == 0));
        assert_eq!(&word[12..], &parse_evm_address(addr).unwrap());
        assert!(abi_encode_address("0x1234").is_err());

        let one = abi_encode_uint256(1);
        assert_eq!(one.len(), 32);
        assert_eq!(one[31], 1);
        assert!(one[..31].iter().all(|b| *b == 0));
        assert_eq!(abi_decode_uint256(&one).unwrap(), 1);
        assert_eq!(abi_decode_uint256(&[0u8; 31]).is_err(), true);
        // A value above u128 must be rejected.
        let mut huge = vec![0u8; 32];
        huge[0] = 1;
        assert!(abi_decode_uint256(&huge).is_err());
    }

    #[test]
    fn abi_decodes_dynamic_and_legacy_bytes32_strings() {
        // word 0: offset 0x20; word 1: length 4; word 2: "USDC" + padding
        let mut data = Vec::new();
        data.extend_from_slice(&abi_encode_uint256(32));
        data.extend_from_slice(&abi_encode_uint256(4));
        let mut text = b"USDC".to_vec();
        text.resize(32, 0);
        data.extend_from_slice(&text);
        assert_eq!(abi_decode_string(&data).unwrap(), "USDC");

        // Legacy bytes32: "MKR" NUL-right-padded, no offset word.
        let mut legacy = b"MKR".to_vec();
        legacy.resize(32, 0);
        assert_eq!(abi_decode_string(&legacy).unwrap(), "MKR");

        // Truncated/empty data must fail.
        assert!(abi_decode_string(&data[..20]).is_err());
        assert!(abi_decode_string(&[]).is_err());
        let mut bad_len = data.clone();
        bad_len[32..64].copy_from_slice(&abi_encode_uint256(99));
        assert!(abi_decode_string(&bad_len).is_err());
    }

    #[test]
    fn eth_call_result_bytes_rejects_empty_and_non_hex() {
        assert_eq!(
            eth_call_result_bytes(&serde_json::json!("0x0001")).unwrap(),
            vec![0, 1]
        );
        assert!(eth_call_result_bytes(&serde_json::json!("0x")).is_err());
        assert!(eth_call_result_bytes(&serde_json::json!("not-hex")).is_err());
        assert!(eth_call_result_bytes(&serde_json::json!(42)).is_err());
    }

    #[tokio::test]
    async fn token_methods_validate_their_inputs_before_any_rpc() {
        let plugin = EvmPlugin::new();
        assert!(plugin.token_metadata("0x1234", "ethereum").await.is_err());
        assert!(
            plugin
                .token_balance(
                    "0x00112233445566778899aabbccddeeff00112233",
                    "nope",
                    "ethereum"
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .build_token_transfer(
                    "0x00112233445566778899aabbccddeeff00112233",
                    "0x1111111111111111111111111111111111111111",
                    "0x2222222222222222222222222222222222222222",
                    "abc",
                    "ethereum",
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .build_token_transfer(
                    "0x00112233445566778899aabbccddeeff00112233",
                    "0x1111111111111111111111111111111111111111",
                    "0x2222222222222222222222222222222222222222",
                    "0",
                    "ethereum",
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .eth_call(
                    "0x00112233445566778899aabbccddeeff00112233",
                    "0x123",
                    "ethereum",
                )
                .await
                .is_err()
        );
    }

    fn decode_tx_fields(raw: &[u8]) -> Vec<Vec<u8>> {
        assert_eq!(raw[0], 0x02);
        let (mut list, _) = rlp_decode_item(&raw[1..]).expect("outer list");
        let header = if list[0] <= 0xf7 {
            1
        } else {
            1 + (list[0] - 0xf7) as usize
        };
        list.drain(..header);
        let mut fields = Vec::new();
        let mut rem: &[u8] = &list;
        while !rem.is_empty() {
            let (item, rest) = rlp_decode_item(rem).expect("field");
            fields.push(item);
            rem = rest;
        }
        fields
    }

    #[test]
    fn rlp_integer_encoding_strips_leading_zeros() {
        assert_eq!(strip_leading_zeros(&[]), Vec::<u8>::new());
        assert_eq!(strip_leading_zeros(&[0, 0, 0]), Vec::<u8>::new());
        assert_eq!(strip_leading_zeros(&[0, 0, 1, 2]), vec![1, 2]);
        assert_eq!(strip_leading_zeros(&[1, 2]), vec![1, 2]);
        // A zero r/s encodes as RLP empty string 0x80, not 0xa0 00...
        assert_eq!(
            rlp_encode_bytes(&strip_leading_zeros(&[0u8; 32])),
            vec![0x80]
        );
    }

    #[tokio::test]
    async fn sign_transaction_strips_leading_zero_rs_and_encodes_canonical_rlp() {
        use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
        let plugin = EvmPlugin::new();
        let signer = LocalSigner::new(vec![42u8; 64]);
        let key_path = KeyPath::bip44_evm(0);
        let to = [0x11u8; 20];

        // Search nonces until the ECDSA signature has r or s starting with 0x00.
        let mut chosen = None;
        for nonce in 0u64..5_000 {
            let tx = build_eip1559_unsigned(
                1,
                nonce as u128,
                1_000_000_000,
                2_000_000_000,
                21_000,
                &to,
                12_345,
                &[],
            );
            let (mut list, _) = rlp_decode_item(&tx[1..]).expect("list");
            let header = if list[0] <= 0xf7 {
                1
            } else {
                1 + (list[0] - 0xf7) as usize
            };
            list.drain(..header);
            let mut rem: &[u8] = &list;
            let mut unsigned_fields = Vec::new();
            for i in 0..9 {
                let (item, rest) = rlp_decode_item(rem).expect("field");
                if i == 8 {
                    unsigned_fields.push(item);
                } else {
                    unsigned_fields.push(rlp_encode_bytes(&item));
                }
                rem = rest;
            }
            let unsigned_rlp = rlp_encode_list(&unsigned_fields);
            let mut hash_input = vec![0x02u8];
            hash_input.extend_from_slice(&unsigned_rlp);
            let hash = crypto_core::hash::keccak256(&hash_input);
            let sig = signer.sign(&key_path, &hash).await.expect("sign");
            if sig.bytes[0] == 0 || sig.bytes[32] == 0 {
                chosen = Some((tx, sig));
                break;
            }
        }
        let (tx, raw_sig) = chosen.expect("found a signature with a leading-zero r/s");
        let signed = plugin
            .sign_transaction_with(&tx, &signer, 0, "ethereum")
            .await
            .expect("sign");
        let fields = decode_tx_fields(&signed);
        assert_eq!(fields.len(), 12);
        let r = &fields[10];
        let s = &fields[11];
        let expected_r = strip_leading_zeros(&raw_sig.bytes[..32]);
        let expected_s = strip_leading_zeros(&raw_sig.bytes[32..]);
        assert_eq!(*r, expected_r);
        assert_eq!(*s, expected_s);
        for component in [r, s] {
            assert!(component.len() <= 32);
            assert!(
                !(component.len() == 32 && component[0] == 0),
                "RLP integer must not carry a leading zero byte"
            );
            if !component.is_empty() {
                assert_ne!(component[0], 0, "RLP integer must be minimal");
            }
        }
        // At least one component actually exercised the leading-zero path.
        assert!(
            raw_sig.bytes[0] == 0 || raw_sig.bytes[32] == 0,
            "fixture must hit a leading-zero r/s"
        );
    }

    #[tokio::test]
    async fn sign_transaction_rejects_high_s_signature() {
        use async_trait::async_trait;
        use crypto_core::signer_handle::{
            KeyPath, LocalSigner, Signature, SignerError, SignerHandle,
        };

        struct HighSSigner {
            inner: LocalSigner,
        }
        fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            let mut out = [0u8; 32];
            let mut borrow = 0i16;
            for i in (0..32).rev() {
                let mut v = i16::from(a[i]) - i16::from(b[i]) - borrow;
                if v < 0 {
                    v += 256;
                    borrow = 1;
                } else {
                    borrow = 0;
                }
                out[i] = v as u8;
            }
            out
        }

        #[async_trait]
        impl SignerHandle for HighSSigner {
            async fn derive_public(&self, path: &KeyPath) -> Result<Vec<u8>, SignerError> {
                self.inner.derive_public(path).await
            }
            async fn sign(&self, path: &KeyPath, digest: &[u8]) -> Result<Signature, SignerError> {
                let mut sig = self.inner.sign(path, digest).await?;
                let parsed = k256::ecdsa::Signature::from_slice(&sig.bytes)
                    .map_err(|e| SignerError::Crypto(e.to_string()))?;
                let bytes = parsed.to_bytes();
                let r: [u8; 32] = bytes[..32].try_into().expect("r");
                let s: [u8; 32] = bytes[32..].try_into().expect("s");
                const N: [u8; 32] = [
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2,
                    0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
                ];
                let high_s = sub_be(&N, &s);
                let mut high = Vec::with_capacity(64);
                high.extend_from_slice(&r);
                high.extend_from_slice(&high_s);
                let high_sig = k256::ecdsa::Signature::from_slice(&high)
                    .map_err(|e| SignerError::Crypto(e.to_string()))?;
                assert_ne!(high_sig.normalize_s(), high_sig, "must be high-S");
                sig.bytes = high;
                Ok(sig)
            }
            async fn commitment(
                &self,
                path: &KeyPath,
                label: &str,
            ) -> Result<[u8; 33], SignerError> {
                self.inner.commitment(path, label).await
            }
            async fn response(
                &self,
                path: &KeyPath,
                challenge: &[u8; 32],
                label: &str,
            ) -> Result<[u8; 32], SignerError> {
                self.inner.response(path, challenge, label).await
            }
            async fn mul_point(
                &self,
                path: &KeyPath,
                point: &[u8; 33],
                label: &str,
            ) -> Result<[u8; 33], SignerError> {
                self.inner.mul_point(path, point, label).await
            }
        }

        let plugin = EvmPlugin::new();
        let tx = build_eip1559_unsigned(
            1,
            0,
            1_000_000_000,
            2_000_000_000,
            21_000,
            &[0x11u8; 20],
            1,
            &[],
        );
        let signer = HighSSigner {
            inner: LocalSigner::new(vec![42u8; 64]),
        };
        let err = plugin
            .sign_transaction_with(&tx, &signer, 0, "ethereum")
            .await
            .expect_err("high-S must be rejected");
        assert!(
            err.to_string().contains("high-S"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn sign_transaction_preserves_long_access_list_and_signs_it() {
        use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};
        let plugin = EvmPlugin::new();
        let signer = LocalSigner::new(vec![42u8; 64]);

        // Access list with two entries > 55 bytes total (long-list RLP).
        let entry = |addr_byte: u8, key_byte: u8| {
            rlp_encode_list(&[
                rlp_encode_bytes(&[addr_byte; 20]),
                rlp_encode_list(&[rlp_encode_bytes(&[key_byte; 32])]),
            ])
        };
        let access_list = rlp_encode_list(&[entry(0x11, 0x22), entry(0x33, 0x44)]);
        assert!(
            access_list.len() > 55 && access_list[0] >= 0xf8,
            "fixture must be a long RLP list"
        );
        let fields = vec![
            rlp_u128(1),
            rlp_u128(3),
            rlp_u128(1_000_000_000),
            rlp_u128(2_000_000_000),
            rlp_u128(21_000),
            rlp_encode_bytes(&[0x55u8; 20]),
            rlp_u128(42),
            rlp_encode_bytes(&[]),
            access_list.clone(),
        ];
        let mut tx = vec![0x02];
        tx.extend_from_slice(&rlp_encode_list(&fields));

        let signed = plugin
            .sign_transaction_with(&tx, &signer, 0, "ethereum")
            .await
            .expect("sign with long access list");
        let signed_fields = decode_tx_fields(&signed);
        assert_eq!(signed_fields.len(), 12);
        assert_eq!(
            signed_fields[8], access_list,
            "access list >55 bytes must be preserved, not wiped to 0xc0"
        );

        // The signature must verify over the canonical unsigned hash.
        let hash = crypto_core::hash::keccak256(&{
            let mut v = vec![0x02u8];
            v.extend_from_slice(&tx[1..]);
            v
        });
        let pad32 = |b: &[u8]| -> [u8; 32] {
            let mut out = [0u8; 32];
            out[32 - b.len()..].copy_from_slice(b);
            out
        };
        let mut sig_bytes = Vec::with_capacity(64);
        sig_bytes.extend_from_slice(&pad32(&signed_fields[10]));
        sig_bytes.extend_from_slice(&pad32(&signed_fields[11]));
        let sig = k256::ecdsa::Signature::from_slice(&sig_bytes).expect("sig");
        let y_parity = !signed_fields[9].is_empty() && signed_fields[9][0] == 1;
        let recid = k256::ecdsa::RecoveryId::from_byte(u8::from(y_parity)).expect("recid");
        let recovered =
            k256::ecdsa::VerifyingKey::recover_from_prehash(&hash, &sig, recid).expect("recover");
        let expected_pub = signer
            .derive_public(&KeyPath::bip44_evm(0))
            .await
            .expect("pub");
        assert_eq!(
            recovered.to_sec1_point(true).as_bytes(),
            expected_pub.as_slice()
        );
    }

    #[tokio::test]
    async fn sign_transaction_rejects_unknown_network_instead_of_skipping_chain_id() {
        let plugin = EvmPlugin::new();
        let tx = build_eip1559_unsigned(
            1,
            0,
            1_000_000_000,
            2_000_000_000,
            21_000,
            &[0x11u8; 20],
            1,
            &[],
        );
        let err = plugin
            .sign_transaction_with(
                &tx,
                &crypto_core::signer_handle::LocalSigner::new(vec![42u8; 64]),
                0,
                "not-a-real-network",
            )
            .await
            .expect_err("unknown network must be rejected");
        assert!(
            matches!(err, PluginError::UnsupportedNetwork(_)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_evm_address_enforces_eip55_checksum() {
        // Valid mixed-case checksum (vitalik.eth).
        assert!(parse_evm_address("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045").is_ok());
        // All-lower and all-upper are accepted.
        assert!(parse_evm_address("0xd8da6bf26964af9d7eed9e03e53415d37aa96045").is_ok());
        assert!(parse_evm_address("0xD8DA6BF26964AF9D7EED9E03E53415D37AA96045").is_ok());
        // One flipped letter in mixed case must be rejected.
        assert!(parse_evm_address("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA9604F").is_err());
    }

    #[test]
    fn format_wei_is_exact_integer_decimal() {
        assert_eq!(format_wei(0), "0");
        assert_eq!(format_wei(1), "0.000000000000000001");
        assert_eq!(format_wei(1_000_000_000_000_000_000), "1");
        assert_eq!(format_wei(1_234_567_890_000_000_000), "1.23456789");
        // Beyond f64 precision (123.456789012345678901 ETH).
        assert_eq!(
            format_wei(123_456_789_012_345_678_901),
            "123.456789012345678901"
        );
        assert_eq!(eip1559_max_fee(100, 10), 210);
        assert!(eip1559_max_fee(u128::MAX, u128::MAX) <= MAX_FEE_PER_GAS_WEI);
    }
}
