//! Unit tests for the Monero plugin (address codec, RPC failover, fee logic,
//! scanner helpers, and the `WalletPlugin` trait surface).

mod tests {
    use std::collections::{HashMap, HashSet};

    use crate::address::*;
    use crate::plugin::*;
    use crate::rpc::*;
    use crate::*;
    use crypto_core::monero::keccak256_to_scalar;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::scalar::Scalar;
    use wallet_plugin::{Account, Capability, PluginError, WalletPlugin};

    #[test]
    fn plugin_id_is_xmr() {
        assert_eq!(XmrPlugin::new().id(), "xmr");
    }

    #[test]
    fn supported_networks_count() {
        assert_eq!(XmrPlugin::new().supported_networks().len(), 4);
    }

    #[test]
    fn supported_networks_includes_monero_regtest_spec() {
        let plugin = XmrPlugin::new();
        let spec = plugin
            .supported_networks()
            .iter()
            .find(|spec| spec.id == "monero-regtest")
            .expect("monero-regtest must be advertised");
        assert_eq!(spec.name, "Monero Regtest");
        assert_eq!(spec.symbol, "XMR");
        assert_eq!(spec.decimals, 12);
        assert!(spec.is_testnet);
    }

    #[test]
    fn daemon_urls_from_env_override_and_defaults() {
        let mut defaults = std::collections::HashMap::new();
        defaults.insert(
            "monero-regtest".to_string(),
            vec!["http://127.0.0.1:18081/json_rpc".to_string()],
        );
        defaults.insert(
            "monero".to_string(),
            vec!["http://node.monerodevs.org:18089/json_rpc".to_string()],
        );

        // An override applies to every network, trimmed.
        assert_eq!(
            daemon_urls_from_env(
                Some("  http://127.0.0.1:19999/json_rpc \n".to_string()),
                "monero",
                &defaults,
            ),
            Some(vec!["http://127.0.0.1:19999/json_rpc".to_string()])
        );
        assert_eq!(
            daemon_urls_from_env(
                Some("http://127.0.0.1:19999/json_rpc".to_string()),
                "monero-regtest",
                &defaults,
            ),
            Some(vec!["http://127.0.0.1:19999/json_rpc".to_string()])
        );
        // Unset / blank override falls back to the per-network defaults.
        assert_eq!(
            daemon_urls_from_env(None, "monero-regtest", &defaults),
            Some(vec!["http://127.0.0.1:18081/json_rpc".to_string()])
        );
        assert_eq!(
            daemon_urls_from_env(Some("   ".to_string()), "monero", &defaults),
            Some(vec![
                "http://node.monerodevs.org:18089/json_rpc".to_string()
            ])
        );
        assert_eq!(daemon_urls_from_env(None, "dogecoin", &defaults), None);
    }

    #[test]
    fn default_daemon_urls_cover_all_networks() {
        let plugin = XmrPlugin::new();
        for net in ["monero", "monero-stagenet", "monero-testnet"] {
            let urls = plugin
                .daemon_urls_for(net)
                .expect("network should have a default");
            assert!(!urls.is_empty(), "{net} should have >= 1 endpoint");
            assert!(
                urls[0].contains("node.monerodevs.org"),
                "{net} default should use node.monerodevs.org, got {}",
                urls[0]
            );
        }
        let regtest = plugin
            .daemon_urls_for("monero-regtest")
            .expect("regtest defaults");
        assert_eq!(regtest, vec!["http://127.0.0.1:18081/json_rpc".to_string()]);
        // Stagenet has a second fallback node; mainnet/testnet stay single.
        let stagenet = plugin
            .daemon_urls_for("monero-stagenet")
            .expect("stagenet defaults");
        assert_eq!(
            stagenet,
            vec![
                "http://node.monerodevs.org:38089/json_rpc".to_string(),
                "http://stagenet.xmr-tw.org:38081/json_rpc".to_string(),
            ]
        );
        assert_eq!(plugin.daemon_urls_for("monero").expect("mainnet").len(), 1);
        assert_eq!(
            plugin
                .daemon_urls_for("monero-testnet")
                .expect("testnet")
                .len(),
            1
        );
    }

    #[test]
    fn daemon_urls_override_via_builder() {
        let plugin = XmrPlugin::new()
            .with_daemon_urls("monero", ["http://127.0.0.1:18089/json_rpc".to_string()])
            .with_daemon_urls(
                "monero-stagenet",
                [
                    "http://a.example/json_rpc".to_string(),
                    "http://b.example/json_rpc".to_string(),
                ],
            );

        let mainnet = plugin.daemon_urls_for("monero").unwrap();
        assert_eq!(mainnet, vec!["http://127.0.0.1:18089/json_rpc".to_string()]);

        // Ordered fallback list preserved
        let stagenet = plugin.daemon_urls_for("monero-stagenet").unwrap();
        assert_eq!(stagenet.len(), 2);
        assert_eq!(stagenet[0], "http://a.example/json_rpc");
        assert_eq!(stagenet[1], "http://b.example/json_rpc");

        // Un-overridden network keeps its default
        let testnet = plugin.daemon_urls_for("monero-testnet").unwrap();
        assert_eq!(testnet[0], "http://node.monerodevs.org:28089/json_rpc");
    }

    #[test]
    fn daemon_urls_for_unknown_network_is_none() {
        let plugin = XmrPlugin::new();
        assert!(plugin.daemon_urls_for("dogecoin").is_none());
    }

    #[test]
    fn daemon_rpc_with_empty_list_errors() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = reqwest::Client::new();
        let err = rt.block_on(async {
            daemon_rpc_with(&client, &[], "get_info", serde_json::json!({})).await
        });
        assert!(err.is_err(), "empty endpoint list must error");
        if let Err(PluginError::NetworkError(msg)) = err {
            assert!(msg.contains("no daemon endpoints"), "msg: {msg}");
        } else {
            panic!("expected NetworkError");
        }
    }

    #[test]
    fn test_spend_key_derivation_deterministic() {
        let seed = b"test-monero-seed-0001";
        let sk1 = SpendKey::from_seed(seed, 0);
        let sk2 = SpendKey::from_seed(seed, 0);
        assert_eq!(
            sk1.to_bytes(),
            sk2.to_bytes(),
            "same seed+index must produce same spend key"
        );
    }

    #[test]
    fn test_spend_key_derivation_different_index() {
        let seed = b"test-monero-seed-0002";
        let sk0 = SpendKey::from_seed(seed, 0);
        let sk1 = SpendKey::from_seed(seed, 1);
        assert_ne!(
            sk0.to_bytes(),
            sk1.to_bytes(),
            "different indices must produce different keys"
        );
    }

    #[test]
    fn test_public_spend_key_on_curve() {
        let seed = b"test-monero-seed-0003";
        let sk = SpendKey::from_seed(seed, 0);
        let pk = sk.public_spend_key();
        // Verify the point is on the curve (not identity)
        assert!(
            pk.is_torsion_free(),
            "public spend key must be on the curve"
        );
        assert!(
            !pk.compress().to_bytes().iter().all(|&b| b == 0),
            "public key must not be identity"
        );
    }

    #[test]
    fn test_key_image_not_identity() {
        let seed = b"test-monero-seed-0004";
        let sk = SpendKey::from_seed(seed, 0);
        let ki = sk.key_image();
        assert!(ki.is_torsion_free(), "key image must be on the curve");
        assert!(
            !ki.compress().to_bytes().iter().all(|&b| b == 0),
            "key image must not be identity"
        );
    }

    #[test]
    fn test_view_key_derivation() {
        let seed = b"test-monero-seed-0005";
        let sk = SpendKey::from_seed(seed, 0);
        let vk = sk.view_key();
        let vk_pub = vk.public_view_key();
        assert!(
            vk_pub.is_torsion_free(),
            "public view key must be on the curve"
        );
        // Must equal the crypto-core / Monero derivation: sc_reduce32(keccak(spend)),
        // with no 8^-1 scaling (the old code multiplied by INV_EIGHT here).
        let expected = keccak256_to_scalar(&sk.to_bytes());
        assert_eq!(vk.to_bytes(), expected.to_bytes());
        assert_eq!(
            vk_pub.compress().to_bytes(),
            (expected * ED25519_BASEPOINT_POINT).compress().to_bytes()
        );
    }

    #[test]
    fn test_key_image_deterministic() {
        let seed = b"test-monero-seed-0006";
        let sk = SpendKey::from_seed(seed, 0);
        let ki1 = sk.key_image();
        let ki2 = sk.key_image();
        assert_eq!(
            ki1.compress().to_bytes(),
            ki2.compress().to_bytes(),
            "key image must be deterministic"
        );
    }

    #[tokio::test]
    async fn test_create_account_produces_valid_address() {
        let plugin = XmrPlugin::new();
        // Mainnet
        let seed = [42u8; 64];
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(seed.to_vec()),
                0,
                "monero",
            )
            .await
            .expect("create_account should succeed");
        assert!(
            account.address.len() >= 94,
            "Monero address must be at least 94 chars, got {}",
            account.address.len()
        );
        assert!(
            account.address.chars().all(|c| c.is_alphanumeric()),
            "address must be alphanumeric"
        );
        assert_eq!(account.network, "monero");
        // Mainnet addresses must start with '4'
        assert!(
            account.address.starts_with('4'),
            "Mainnet address must start with '4', got: {}",
            account.address
        );

        // Stagenet — print address for faucet
        let stagenet = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0xaa; 64].to_vec()),
                0,
                "monero-stagenet",
            )
            .await
            .expect("test invariant");
        eprintln!("XMR_STAGENET_ADDR:{}", stagenet.address);
        assert_eq!(stagenet.network, "monero-stagenet");
    }

    #[tokio::test]
    async fn test_sign_transaction_rejects_malformed_envelope_json() {
        let plugin = XmrPlugin::new();
        let seed_bytes: [u8; 64] = [0x42u8; 64];

        // The old JSON placeholder format is not a staging envelope.
        let unsigned_tx = serde_json::json!({
            "version": 2,
            "inputs": [{"amount": 1000000000000u64}],
            "outputs": [{"amount": 0, "key": "0000000000000000000000000000000000000000000000000000000000000000"}],
            "extra": ""
        });
        let tx_bytes = serde_json::to_vec(&unsigned_tx).expect("test invariant");

        let result = plugin
            .sign_transaction_with(
                &tx_bytes,
                &crypto_core::signer_handle::LocalSigner::new(seed_bytes.to_vec()),
                0,
                "monero-stagenet",
            )
            .await;
        assert!(
            result.is_err(),
            "malformed staging envelope must be rejected"
        );
        let err = result.err().expect("err").to_string();
        assert!(
            err.contains("staging envelope") || err.contains("envelope"),
            "error should explain the envelope parse failure, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_build_transaction_no_longer_requires_wallet_rpc() {
        let plugin = XmrPlugin::new();
        let request = wallet_plugin::TxRequest {
            from: "4from".into(),
            to: "4to".into(),
            amount: 1,
            fee_rate: None,
            fee_level: None,
        };
        // Without wallet-rpc the send path validates the recipient address
        // directly instead of demanding a wallet-rpc endpoint.
        let err = plugin
            .build_transaction(&request, "monero")
            .await
            .expect_err("invalid recipient must error");
        assert!(
            matches!(err, PluginError::InvalidAddress(_)),
            "expected address validation error, got: {err:?}"
        );
        assert!(
            !err.to_string().contains("monero-wallet-rpc"),
            "send must not need wallet-rpc, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_build_transaction_rejects_unknown_network() {
        let plugin = XmrPlugin::new();
        let request = wallet_plugin::TxRequest {
            from: "4from".into(),
            to: "4to".into(),
            amount: 1,
            fee_rate: None,
            fee_level: None,
        };
        let result = plugin.build_transaction(&request, "dogecoin").await;
        assert!(
            matches!(result, Err(PluginError::UnsupportedNetwork(_))),
            "unknown network must be UnsupportedNetwork, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_validate_mainnet_address() {
        let plugin = XmrPlugin::new();
        // Generate a REAL mainnet address (valid keccak checksum) via create_account
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x11u8; 64].to_vec()),
                0,
                "monero",
            )
            .await
            .expect("test invariant");
        let result = plugin
            .validate_address(&account.address, "monero")
            .await
            .expect("test invariant");
        assert!(result, "real mainnet address should validate");
    }

    #[tokio::test]
    async fn test_validate_stagenet_address() {
        let plugin = XmrPlugin::new();
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x22u8; 64].to_vec()),
                0,
                "monero-stagenet",
            )
            .await
            .expect("test invariant");
        let result = plugin
            .validate_address(&account.address, "monero-stagenet")
            .await
            .expect("test invariant");
        assert!(result, "real stagenet address should validate");
    }

    #[tokio::test]
    async fn test_regtest_network_derives_and_cross_validates_addresses() {
        let plugin = XmrPlugin::new();
        let signer = crypto_core::signer_handle::LocalSigner::new([0x42u8; 64].to_vec());
        let regtest = plugin
            .create_account_with(&signer, 0, "monero-regtest")
            .await
            .expect("derive regtest account");
        assert_eq!(regtest.network, "monero-regtest");
        assert_eq!(regtest.id, "xmr-monero-regtest-0");
        eprintln!("XMR_REGTEST_ADDR={}", regtest.address);
        assert!(
            plugin
                .validate_address(&regtest.address, "monero-regtest")
                .await
                .expect("validate regtest"),
            "regtest address must validate on monero-regtest: {}",
            regtest.address
        );
        assert!(
            !plugin
                .validate_address(&regtest.address, "monero-stagenet")
                .await
                .expect("validate stagenet"),
            "regtest address must be rejected on monero-stagenet"
        );
        // monerod --regtest (fakechain) uses the mainnet address format, so the
        // encoded standard prefix is 18 (0x12), matching upstream.
        let decoded = base58_decode_bytes(&regtest.address).expect("decode regtest address");
        assert_eq!(decoded[0], 18);
        // The regtest network hint decodes the same mainnet-format address.
        let (spend, view) = decode_standard_address_pub(&regtest.address, "monero-regtest")
            .expect("decode regtest");
        assert_eq!(spend.len(), 32);
        assert_eq!(view.len(), 32);

        let stagenet = plugin
            .create_account_with(&signer, 0, "monero-stagenet")
            .await
            .expect("derive stagenet account");
        assert!(
            !plugin
                .validate_address(&stagenet.address, "monero-regtest")
                .await
                .expect("validate regtest"),
            "stagenet address must be rejected on monero-regtest"
        );
        assert!(
            plugin
                .validate_address(&stagenet.address, "monero-stagenet")
                .await
                .expect("validate stagenet"),
            "stagenet address must still validate on stagenet"
        );
    }

    #[tokio::test]
    async fn test_validate_address_wrong_network_rejected() {
        let plugin = XmrPlugin::new();
        // A real mainnet address must be rejected on stagenet
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x33u8; 64].to_vec()),
                0,
                "monero",
            )
            .await
            .expect("test invariant");
        let result = plugin
            .validate_address(&account.address, "monero-stagenet")
            .await
            .expect("test invariant");
        assert!(!result, "mainnet address should be rejected on stagenet");
    }

    #[test]
    fn decode_standard_address_pub_infers_network_and_rejects_bad_addresses() {
        let spend = ED25519_BASEPOINT_POINT.compress().to_bytes();
        let view = (ED25519_BASEPOINT_POINT * Scalar::from(7u64))
            .compress()
            .to_bytes();
        for (prefix, network) in [
            (18u8, "monero"),
            (24u8, "monero-stagenet"),
            (53u8, "monero-testnet"),
        ] {
            let mut payload = vec![prefix];
            payload.extend_from_slice(&spend);
            payload.extend_from_slice(&view);
            let address = monero_address_encode(&payload).expect("encode address");
            let (spend_bytes, view_bytes) =
                decode_standard_address_pub(&address, "").expect("auto network decode");
            assert_eq!(spend_bytes, spend);
            assert_eq!(view_bytes, view);
            let (spend_bytes, view_bytes) =
                decode_standard_address_pub(&address, network).expect("hint decode");
            assert_eq!(spend_bytes, spend);
            assert_eq!(view_bytes, view);
        }

        // Corrupted checksum -> InvalidAddress.
        let mut payload = vec![18u8];
        payload.extend_from_slice(&spend);
        payload.extend_from_slice(&view);
        let mut address = monero_address_encode(&payload).expect("encode address");
        let replacement = if address.ends_with('A') { 'B' } else { 'A' };
        address.pop();
        address.push(replacement);
        assert!(matches!(
            decode_standard_address_pub(&address, ""),
            Err(PluginError::InvalidAddress(_))
        ));

        // Subaddress prefix (mainnet 0x2a) is not a standard address.
        let mut subaddress_payload = vec![42u8];
        subaddress_payload.extend_from_slice(&spend);
        subaddress_payload.extend_from_slice(&view);
        let subaddress = monero_address_encode(&subaddress_payload).expect("encode subaddress");
        assert!(matches!(
            decode_standard_address_pub(&subaddress, ""),
            Err(PluginError::InvalidAddress(_))
        ));
    }

    #[tokio::test]
    async fn test_validate_address_bad_checksum_rejected() {
        let plugin = XmrPlugin::new();
        // Corrupt a real address's checksum (flip a trailing char) → must be rejected.
        // This is the false-positive case: a garbage '4...' string used to pass.
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x44u8; 64].to_vec()),
                0,
                "monero",
            )
            .await
            .expect("test invariant");
        let mut chars: Vec<char> = account.address.chars().collect();
        let last = *chars.last().unwrap();
        *chars.last_mut().unwrap() = if last == 'A' { 'B' } else { 'A' };
        let corrupted: String = chars.into_iter().collect();
        let result = plugin
            .validate_address(&corrupted, "monero")
            .await
            .expect("test invariant");
        assert!(!result, "corrupted-checksum address should be rejected");
    }

    #[test]
    fn test_validate_address_wrong_length_rejected() {
        let plugin = XmrPlugin::new();
        let result = futures::executor::block_on(plugin.validate_address("4short", "monero"))
            .expect("test invariant");
        assert!(!result, "short address should be rejected");
    }

    #[test]
    fn test_validate_address_non_alphanumeric_rejected() {
        let plugin = XmrPlugin::new();
        let result = futures::executor::block_on(plugin.validate_address("4abc!def", "monero"))
            .expect("test invariant");
        assert!(!result, "non-alphanumeric address should be rejected");
    }

    /// Build an address payload of the given TOTAL decoded byte length (network
    /// byte + keys + optional field + 4-byte checksum). The helper pads the
    /// pre-checksum payload so the final base58 decode equals `total_bytes`,
    /// matching how the validator measures length (69 = standard, 77 = integrated).
    fn build_valid_xmr_address(network_byte: u8, total_bytes: usize) -> String {
        let payload = total_bytes.saturating_sub(4); // minus checksum
        let mut data = vec![network_byte];
        data.extend_from_slice(&[0x11u8; 32]); // spend key (public)
        data.extend_from_slice(&[0x22u8; 32]); // view key (public)
        // Extra field (integrated/sub-address payment id or subaddr index) padded
        // to reach the requested payload length (73 → 77 with checksum).
        while data.len() < payload {
            data.push(0x33u8);
        }
        monero_address_encode(&data).expect("encode")
    }

    #[tokio::test]
    async fn test_validate_address_generated_mainnet_accepted() {
        // Use a real DERIVED account address (as the app produces) rather than a
        // synthesized vector, so key/encoding quirks can't cause a false negative.
        let plugin = XmrPlugin::new();
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x55u8; 64].to_vec()),
                0,
                "monero",
            )
            .await
            .expect("test invariant");
        let ok = plugin
            .validate_address(&account.address, "monero")
            .await
            .expect("test invariant");
        assert!(ok, "real mainnet address must be accepted");
    }

    #[tokio::test]
    async fn test_validate_address_generated_stagenet_accepted() {
        let plugin = XmrPlugin::new();
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0x66u8; 64].to_vec()),
                0,
                "monero-stagenet",
            )
            .await
            .expect("test invariant");
        let ok = plugin
            .validate_address(&account.address, "monero-stagenet")
            .await
            .expect("test invariant");
        assert!(ok, "real stagenet address must be accepted on stagenet");
    }

    #[test]
    fn test_validate_address_bad_length_76_byte_rejected() {
        let plugin = XmrPlugin::new();
        // 76 bytes is neither 69 nor 77 → must be rejected by the length gate.
        let addr = build_valid_xmr_address(18, 76);
        let ok = futures::executor::block_on(plugin.validate_address(&addr, "monero"))
            .expect("test invariant");
        assert!(!ok, "76-byte address (not 69/77) must be rejected");
    }

    #[test]
    fn test_validate_address_wrong_network_byte_same_length_rejected() {
        let plugin = XmrPlugin::new();
        // A stagenet-format 77-byte address (network byte 24) must be rejected on mainnet.
        let addr = build_valid_xmr_address(24, 77); // stagenet primary prefix
        let ok = futures::executor::block_on(plugin.validate_address(&addr, "monero"))
            .expect("test invariant");
        assert!(!ok, "stagenet network byte must be rejected on mainnet");
    }

    #[test]
    fn test_validate_address_77_byte_len_accepted_for_both_networks_checked() {
        // A 77-byte integrated/sub-address decodes cleanly (encode path); the
        // network-byte gate above governs acceptance. Assert the encode yields a
        // base58-decodable 77-byte payload (so the 69-vs-77 length gate is the
        // discriminator, not a decode failure).
        let addr = build_valid_xmr_address(18, 77);
        let decoded = base58_decode_bytes(&addr).expect("decodes");
        assert_eq!(
            decoded.len(),
            77,
            "integrated/sub-address payload must be 77 bytes"
        );
    }

    #[tokio::test]
    async fn validate_address_prefix_and_length_tables_match_monero_spec() {
        let plugin = XmrPlugin::new();
        // (network, prefix, total_bytes) accepted tuples.
        let cases = [
            ("monero", 18u8, 69usize),
            ("monero", 42, 69),
            ("monero", 19, 77),
            ("monero-regtest", 18, 69),
            ("monero-regtest", 42, 69),
            ("monero-regtest", 19, 77),
            ("monero-stagenet", 24, 69),
            ("monero-stagenet", 36, 69),
            ("monero-stagenet", 25, 77),
            ("monero-testnet", 53, 69),
            ("monero-testnet", 63, 69),
            ("monero-testnet", 54, 77),
        ];
        for (network, prefix, len) in cases {
            let addr = build_valid_xmr_address(prefix, len);
            assert!(
                plugin
                    .validate_address(&addr, network)
                    .await
                    .expect("validate"),
                "prefix {prefix} len {len} must be valid on {network}"
            );
        }
        // Old wrong tables / mismatched length-prefix pairs must be rejected.
        let rejects = [
            ("monero", 65u8, 69usize),
            ("monero", 66, 69),
            ("monero", 19, 69), // integrated prefix with standard length
            ("monero", 18, 77), // standard prefix with integrated length
            ("monero-stagenet", 54, 77),
            ("monero-stagenet", 26, 69),
            ("monero-testnet", 55, 69),
            ("monero-testnet", 53, 77),
        ];
        for (network, prefix, len) in rejects {
            let addr = build_valid_xmr_address(prefix, len);
            assert!(
                !plugin
                    .validate_address(&addr, network)
                    .await
                    .expect("validate"),
                "prefix {prefix} len {len} must be rejected on {network}"
            );
        }
    }

    #[test]
    fn base58_decode_rejects_wrapping_overflow_values() {
        // 58^11 > u64::MAX; the old wrapping arithmetic silently decoded it.
        assert!(base58_decode_bytes("zzzzzzzzzzz").is_none());
        // A 2-char block encodes 1 byte: value 3363 overflows 8 bits.
        assert!(base58_decode_bytes("zz").is_none());
        assert!(base58_decode_bytes("").is_none());
    }

    #[tokio::test]
    async fn estimate_fee_returns_piconero_per_byte_units() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body =
                r#"{"jsonrpc":"2.0","id":"0","result":{"fee_per_byte":20000,"status":"OK"}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });
        let plugin = XmrPlugin::new()
            .with_daemon_urls("monero", [format!("http://{addr}/json_rpc").to_string()]);
        let fees = plugin.estimate_fee(&[], "monero").await.expect("fee");
        assert_eq!(fees.unit, "piconero/byte");
        assert_eq!(fees.medium, "20000");
        assert_eq!(fees.fast, "40000");
        assert_eq!(fees.slow, "10000");
        server.await.expect("server");
    }

    #[tokio::test]
    async fn broadcast_transaction_rejects_missing_status_field() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"tx_hash":""}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });
        let plugin = XmrPlugin::new()
            .with_daemon_urls("monero", [format!("http://{addr}/json_rpc").to_string()]);
        let kat = include_str!("../tests/data/clsag_tx_kat.hex");
        let raw = hex::decode(kat.trim()).expect("kat hex");
        let err = plugin
            .broadcast_transaction(&raw, "monero")
            .await
            .expect_err("missing status must not count as accepted");
        assert!(
            err.to_string().contains("missing 'status'"),
            "unexpected error: {err}"
        );
        server.await.expect("server");
    }

    #[test]
    fn test_balance_errors_when_account_not_initialized() {
        let plugin = XmrPlugin::new();
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        let result = futures::executor::block_on(plugin.get_balance(&account, "monero"));
        let err = result.expect_err("uninitialized account must not report a balance");
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("not fully initialized") || msg.contains("wallet"),
            "expected uninitialized-account error, got: {err}"
        );
    }

    #[test]
    fn test_transaction_history_fallback_empty_when_no_wallet_rpc() {
        let plugin = XmrPlugin::new();
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        let result =
            futures::executor::block_on(plugin.get_transaction_history(&account, "monero", 10))
                .expect("test invariant");
        assert!(
            result.is_empty(),
            "history should be empty when no wallet-rpc configured"
        );
    }

    #[test]
    fn test_capabilities_includes_balance() {
        let caps = XmrPlugin::new().capabilities();
        assert!(caps.contains(&Capability::Balance));
    }

    #[test]
    fn parse_scan_from_accepts_trimmed_decimal_only() {
        assert_eq!(parse_scan_from(" 2281280 "), Some(2_281_280));
        assert_eq!(parse_scan_from(""), None);
        assert_eq!(parse_scan_from("abc"), None);
        assert_eq!(parse_scan_from("-5"), None);
    }

    #[test]
    fn view_key_for_matches_cached_view_secret_by_address_for_transient_ids() {
        let plugin = XmrPlugin::new();
        let view_secret = Scalar::from(7u64);
        let view_pub = (view_secret * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let spend_pub = (Scalar::from(11u64) * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let mut addr_bytes = vec![0x18u8];
        addr_bytes.extend_from_slice(&spend_pub);
        addr_bytes.extend_from_slice(&view_pub);
        let address = monero_address_encode(&addr_bytes).expect("encode");
        plugin.view_key_cache.lock().unwrap().insert(
            "xmr-monero-stagenet-0".into(),
            view_secret.to_bytes().to_vec(),
        );

        // vault.get_balance over IPC builds a transient account: synthetic id, address only.
        let transient = Account {
            id: "monero-stagenet-temp".into(),
            network: "monero-stagenet".into(),
            address: address.clone(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        assert_eq!(
            plugin.view_key_for(&transient, "monero-stagenet").unwrap(),
            Some(view_secret.to_bytes().to_vec())
        );

        // Exact account id still hits the cache directly.
        let by_id = Account {
            id: "xmr-monero-stagenet-0".into(),
            ..transient.clone()
        };
        assert_eq!(
            plugin.view_key_for(&by_id, "monero-stagenet").unwrap(),
            Some(view_secret.to_bytes().to_vec())
        );

        // An address whose view key isn't cached yields None (no accidental match).
        let other_view = (Scalar::from(13u64) * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let mut other_bytes = vec![0x18u8];
        other_bytes.extend_from_slice(&spend_pub);
        other_bytes.extend_from_slice(&other_view);
        let unknown = Account {
            address: monero_address_encode(&other_bytes).expect("encode"),
            ..transient
        };
        assert_eq!(
            plugin.view_key_for(&unknown, "monero-stagenet").unwrap(),
            None
        );
    }

    // ── E12b: sync mode selection + LightWallet path ───────────────────────

    #[test]
    fn proxy_setter_normalises_and_updates_clients() {
        let plugin = XmrPlugin::new();
        assert!(plugin.socks5_proxy().is_none());
        assert!(plugin.build_client().is_ok());

        plugin.set_socks5_proxy(Some("socks5://127.0.0.1:9050".into()));
        assert_eq!(
            plugin.socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9050")
        );
        assert!(
            plugin.build_client().is_ok(),
            "reqwest must accept the socks5h proxy URL"
        );

        assert_eq!(
            XmrPlugin::with_tor(9150).socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9150")
        );
        plugin.set_socks5_proxy(None);
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn sync_mode_defaults_to_local_and_builders_select_backends() {
        let plugin = XmrPlugin::new();
        assert_eq!(plugin.sync_mode, XmrSyncMode::Local);
        assert_eq!(XmrPlugin::with_proxy(None).sync_mode, XmrSyncMode::Local);
        assert_eq!(XmrPlugin::with_tor(9050).sync_mode, XmrSyncMode::Local);

        let plugin = XmrPlugin::new().with_lws("https://lws.example.org");
        assert_eq!(
            plugin.sync_mode,
            XmrSyncMode::LightWallet {
                url: "https://lws.example.org".into()
            }
        );

        let plugin = plugin.with_sync_mode(XmrSyncMode::Local);
        assert_eq!(plugin.sync_mode, XmrSyncMode::Local);
    }

    #[tokio::test]
    async fn light_wallet_balance_uses_lws_endpoint_not_local_scanner() {
        let plugin = XmrPlugin::new().with_lws("http://127.0.0.1:1");
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        plugin
            .view_key_cache
            .lock()
            .expect("view key cache lock")
            .insert("xmr-monero-0".into(), vec![7u8; 32]);

        let err = plugin
            .get_balance(&account, "monero")
            .await
            .expect_err("unreachable LWS must fail");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("LWS /login"),
            "light wallet balance must call the LWS endpoint, got: {msg}"
        );
    }

    #[tokio::test]
    async fn light_wallet_history_uses_lws_endpoint_not_local_scanner() {
        let plugin = XmrPlugin::new().with_lws("http://127.0.0.1:1");
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        plugin
            .view_key_cache
            .lock()
            .expect("view key cache lock")
            .insert("xmr-monero-0".into(), vec![7u8; 32]);

        let err = plugin
            .get_transaction_history(&account, "monero", 10)
            .await
            .expect_err("unreachable LWS must fail");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("LWS /login"),
            "light wallet history must call the LWS endpoint, got: {msg}"
        );
    }

    #[tokio::test]
    async fn light_wallet_history_without_view_key_is_empty_without_network() {
        let plugin = XmrPlugin::new().with_lws("http://127.0.0.1:1");
        let account = Account {
            id: "xmr-monero-0".into(),
            network: "monero".into(),
            address: "4abc123".into(),
            path: None,
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        let records = plugin
            .get_transaction_history(&account, "monero", 10)
            .await
            .expect("no cached view key is an empty history");
        assert!(records.is_empty());
    }

    // ── E12d: local-scanner send path (selection, global index, spent set) ──

    fn owned_output(
        txid_byte: u8,
        output_index: u32,
        amount: u64,
        global_index: Option<u64>,
    ) -> scan::OwnedOutput {
        scan::OwnedOutput {
            txid: [txid_byte; 32],
            output_index,
            amount,
            amount_key: [0u8; 32],
            mask: [0u8; 32],
            one_time_key: [0u8; 32],
            tweak: [0u8; 32],
            subaddress_major: 0,
            subaddress_minor: 0,
            unlock_time: 0,
            global_index,
            commitment: [0u8; 32],
            spent: false,
        }
    }

    fn scanned_output(
        txid_byte: u8,
        output_index: u32,
        amount: u64,
        height: u64,
    ) -> sync::ScannedOutput {
        sync::ScannedOutput {
            output: owned_output(txid_byte, output_index, amount, None),
            height,
        }
    }

    #[test]
    fn apply_global_indices_fills_missing_and_skips_already_filled() {
        let mut outputs = vec![
            owned_output(0xaa, 1, 100, None),
            owned_output(0xbb, 0, 200, Some(42)),
            owned_output(0xcc, 0, 300, None),
        ];
        let mut indices = HashMap::new();
        indices.insert([0xaa; 32], vec![10, 20, 30]);
        indices.insert([0xbb; 32], vec![99]);
        indices.insert([0xcc; 32], vec![7]);

        apply_global_indices(&mut outputs, &indices).expect("indices fill");
        assert_eq!(outputs[0].global_index, Some(20), "uses output_index");
        assert_eq!(outputs[1].global_index, Some(42), "already-filled is kept");
        assert_eq!(outputs[2].global_index, Some(7));

        // Missing per-txid list errors.
        let mut missing = vec![owned_output(0xdd, 0, 1, None)];
        assert!(apply_global_indices(&mut missing, &indices).is_err());

        // Out-of-range output index errors instead of guessing.
        let mut out_of_range = vec![owned_output(0xaa, 3, 1, None)];
        assert!(apply_global_indices(&mut out_of_range, &indices).is_err());
        assert_eq!(out_of_range[0].global_index, None);
    }

    #[test]
    fn pending_spend_stash_marks_spent_only_after_accepted_broadcast() {
        let plugin = XmrPlugin::new();
        let address = "4sender";
        let outpoint = ([0xaau8; 32], 0);
        plugin
            .scan_cache
            .lock()
            .expect("scan cache lock")
            .insert(address.into(), sync::ScanCache::default());

        // Build stashes the selected outpoint.
        plugin
            .stash_pending_spend("monero", address, vec![outpoint])
            .expect("stash");
        // A failed broadcast takes and drops the stash without marking spent.
        let taken = plugin
            .take_pending_spend("monero")
            .expect("take pending")
            .expect("stashed");
        assert_eq!(taken.address, address);
        assert_eq!(taken.outpoints, vec![outpoint]);
        assert!(
            plugin
                .take_pending_spend("monero")
                .expect("take pending")
                .is_none()
        );
        assert!(
            !plugin
                .spent_outpoints(address)
                .expect("spent")
                .contains(&outpoint)
        );

        // A successful broadcast records the taken outpoints as spent.
        plugin
            .stash_pending_spend("monero", address, vec![outpoint])
            .expect("stash");
        let taken = plugin
            .take_pending_spend("monero")
            .expect("take pending")
            .expect("stashed");
        plugin
            .record_spent(&taken.address, &taken.outpoints)
            .expect("record spent");
        assert!(
            plugin
                .spent_outpoints(address)
                .expect("spent")
                .contains(&outpoint)
        );

        // Next selection excludes the spent outpoint.
        let scanned = vec![
            scanned_output(0xaa, 0, 1_000, 90),
            scanned_output(0xbb, 0, 1_000, 90),
        ];
        let spent = plugin.spent_outpoints(address).expect("spent");
        let spendable = sync::spendable_outputs(&scanned, 200, 0, &spent);
        assert_eq!(
            spendable.iter().map(|o| o.outpoint()).collect::<Vec<_>>(),
            vec![([0xbbu8; 32], 0)]
        );
    }

    #[test]
    fn build_restart_clears_stale_pending_spend_per_network() {
        let plugin = XmrPlugin::new();
        plugin
            .stash_pending_spend("monero", "4sender", vec![([0xaa; 32], 0)])
            .expect("stash");
        plugin
            .stash_pending_spend("monero-stagenet", "4stg", vec![([0xbb; 32], 0)])
            .expect("stash stagenet");

        // Clearing one network leaves the other's stash alone.
        plugin.clear_pending_spend("monero").expect("clear");
        assert!(
            plugin
                .take_pending_spend("monero")
                .expect("take mainnet")
                .is_none()
        );
        assert!(
            plugin
                .take_pending_spend("monero-stagenet")
                .expect("take stagenet")
                .is_some()
        );
    }

    #[tokio::test]
    async fn failed_build_drops_stale_pending_spend() {
        let plugin = XmrPlugin::new();
        plugin
            .stash_pending_spend("monero", "4sender", vec![([0xaa; 32], 0)])
            .expect("stash");
        let request = wallet_plugin::TxRequest {
            from: "4from".into(),
            to: "4to".into(),
            amount: 1,
            fee_rate: None,
            fee_level: None,
        };
        let err = plugin
            .build_transaction(&request, "monero")
            .await
            .expect_err("invalid recipient must fail");
        assert!(matches!(err, PluginError::InvalidAddress(_)));
        assert!(
            plugin
                .take_pending_spend("monero")
                .expect("take pending")
                .is_none()
        );
    }

    #[tokio::test]
    async fn broadcast_failure_drops_stash_without_marking_spent() {
        let plugin = XmrPlugin::new()
            .with_daemon_urls("monero", ["http://127.0.0.1:1/json_rpc".to_string()]);
        let address = "4sender";
        let outpoint = ([0xaau8; 32], 0);
        plugin
            .stash_pending_spend("monero", address, vec![outpoint])
            .expect("stash");

        // A valid signed tx (KAT) still fails against an unreachable daemon:
        // the stash is taken and dropped, and nothing is marked spent.
        let kat = include_str!("../tests/data/clsag_tx_kat.hex");
        let raw = hex::decode(kat.trim()).expect("kat hex");
        let err = plugin
            .broadcast_transaction(&raw, "monero")
            .await
            .expect_err("unreachable daemon must fail");
        assert!(matches!(err, PluginError::NetworkError(_)), "err: {err:?}");
        assert!(
            plugin
                .take_pending_spend("monero")
                .expect("take pending")
                .is_none()
        );
        assert!(
            !plugin
                .spent_outpoints(address)
                .expect("spent")
                .contains(&outpoint)
        );
    }

    #[test]
    fn remember_global_indices_updates_scan_cache() {
        let plugin = XmrPlugin::new();
        let address = "4sender";
        plugin.scan_cache.lock().expect("scan cache lock").insert(
            address.into(),
            sync::ScanCache {
                scanned_to: 100,
                outputs: vec![
                    scanned_output(0xaa, 0, 100, 50),
                    scanned_output(0xbb, 2, 200, 60),
                ],
                spent: HashSet::new(),
                ..Default::default()
            },
        );
        let owned = vec![
            owned_output(0xaa, 0, 100, Some(12)),
            owned_output(0xbb, 2, 200, None),
        ];
        plugin
            .remember_global_indices(address, &owned)
            .expect("remember");
        {
            let cache = plugin.scan_cache.lock().expect("scan cache lock");
            let entry = cache.get(address).expect("entry");
            assert_eq!(entry.outputs[0].output.global_index, Some(12));
            assert_eq!(entry.outputs[1].output.global_index, None);
        }
        // Unknown address is a no-op.
        plugin
            .remember_global_indices("4unknown", &owned)
            .expect("no-op for unknown address");
    }

    // ── E12f: encrypted scan-state persistence across restarts ────────────

    fn temp_scan_state_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "gullbur-xmr-scan-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn scan_state_persists_and_restores_encrypted_across_restart() {
        let dir = temp_scan_state_dir("restart");
        let path = dir.join("nested").join("xmr-scan-state.enc");
        let key = [0x5au8; 32];
        let address = "4sender";

        let plugin = XmrPlugin::new().with_scan_state(&path, key);
        {
            let mut cache = plugin.scan_cache.lock().expect("scan cache lock");
            cache.insert(
                address.into(),
                sync::ScanCache {
                    scanned_to: 2_500_000,
                    outputs: vec![
                        sync::ScannedOutput {
                            output: owned_output(0xaa, 0, 100_000_000_000, Some(7)),
                            height: 90,
                        },
                        scanned_output(0xbb, 1, 49_836_160_000, 95),
                    ],
                    spent: HashSet::from([([0xaau8; 32], 0)]),
                    ..Default::default()
                },
            );
        }
        plugin.save_scan_state();

        // Encrypted at rest with the GBAF device-key format; no plaintext.
        let raw = std::fs::read(&path).expect("scan-state file saved");
        assert_eq!(&raw[..4], b"GBAF");
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("4sender"), "address must not be plaintext");
        assert!(
            !text.contains(&hex::encode([0xaau8; 32])),
            "txid must not be plaintext"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "scan-state file must be owner-only");
        }
        // Atomic temp+rename leaves no temp files behind.
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().expect("parent"))
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );

        // Fresh plugin (simulated restart) restores the whole cache entry.
        let restored = XmrPlugin::new().with_scan_state(&path, key);
        let outputs = {
            let cache = restored.scan_cache.lock().expect("scan cache lock");
            let entry = cache.get(address).expect("restored entry");
            assert_eq!(entry.scanned_to, 2_500_000);
            assert_eq!(entry.outputs.len(), 2);
            assert_eq!(entry.outputs[0].output.outpoint(), ([0xaau8; 32], 0));
            assert_eq!(entry.outputs[0].output.amount, 100_000_000_000);
            assert_eq!(entry.outputs[0].output.global_index, Some(7));
            assert_eq!(entry.outputs[0].height, 90);
            assert_eq!(entry.outputs[1].output.outpoint(), ([0xbbu8; 32], 1));
            assert_eq!(entry.outputs[1].output.amount, 49_836_160_000);
            assert_eq!(entry.outputs[1].output.global_index, None);
            assert!(entry.spent.contains(&([0xaau8; 32], 0)));
            assert_eq!(entry.spent.len(), 1);
            entry.outputs.clone()
        };

        // Restored spent set drives balance helpers and spendable selection.
        let spent = restored.spent_outpoints(address).expect("spent");
        assert_eq!(
            sync::confirmed_piconero(&outputs, &spent),
            49_836_160_000,
            "restored wallet must report only the unspent change"
        );
        assert_eq!(
            sync::unlocked_piconero(&outputs, 300, 0, &spent),
            49_836_160_000
        );
        let spendable = sync::spendable_outputs(&outputs, 300, 0, &spent);
        assert_eq!(
            spendable.iter().map(|o| o.outpoint()).collect::<Vec<_>>(),
            vec![([0xbbu8; 32], 1)],
            "restored spent outpoint must not be re-picked"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_state_mutations_persist_record_spent_and_global_indices() {
        let dir = temp_scan_state_dir("mutations");
        let path = dir.join("xmr-scan-state.enc");
        let key = [0x6bu8; 32];
        let address = "4sender";

        let plugin = XmrPlugin::new().with_scan_state(&path, key);
        plugin.scan_cache.lock().expect("scan cache lock").insert(
            address.into(),
            sync::ScanCache {
                scanned_to: 100,
                outputs: vec![
                    scanned_output(0xaa, 0, 100, 50),
                    scanned_output(0xbb, 2, 200, 60),
                ],
                spent: HashSet::new(),
                ..Default::default()
            },
        );

        // Each mutation saves the full encrypted cache.
        plugin
            .remember_global_indices(address, &[owned_output(0xaa, 0, 100, Some(12))])
            .expect("remember global indices");
        plugin
            .record_spent(address, &[([0xbbu8; 32], 2)])
            .expect("record spent");

        let restored = XmrPlugin::new().with_scan_state(&path, key);
        let cache = restored.scan_cache.lock().expect("scan cache lock");
        let entry = cache.get(address).expect("restored entry");
        assert_eq!(entry.scanned_to, 100);
        assert_eq!(entry.outputs[0].output.global_index, Some(12));
        assert_eq!(entry.outputs[1].output.global_index, None);
        assert!(entry.spent.contains(&([0xbbu8; 32], 2)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_state_wrong_key_corrupt_or_missing_file_starts_empty() {
        let dir = temp_scan_state_dir("bad");
        let path = dir.join("xmr-scan-state.enc");
        let key = [0x5au8; 32];

        // Missing file -> empty cache.
        let missing = XmrPlugin::new().with_scan_state(&path, key);
        assert!(
            missing
                .scan_cache
                .lock()
                .expect("scan cache lock")
                .is_empty()
        );

        // Write a valid state first.
        let plugin = XmrPlugin::new().with_scan_state(&path, key);
        plugin.scan_cache.lock().expect("scan cache lock").insert(
            "4sender".into(),
            sync::ScanCache {
                scanned_to: 42,
                outputs: vec![scanned_output(0xaa, 0, 1_000, 10)],
                spent: HashSet::from([([0xaau8; 32], 0)]),
                ..Default::default()
            },
        );
        plugin.save_scan_state();
        let saved = std::fs::read(&path).expect("saved state");

        // Wrong key -> empty, no panic, file left untouched for the right key.
        let wrong = XmrPlugin::new().with_scan_state(&path, [0x11u8; 32]);
        assert!(wrong.scan_cache.lock().expect("scan cache lock").is_empty());
        assert_eq!(std::fs::read(&path).expect("file intact"), saved);

        // Truncated file -> empty.
        std::fs::write(&path, &saved[..saved.len() / 2]).expect("write truncated");
        let truncated = XmrPlugin::new().with_scan_state(&path, key);
        assert!(
            truncated
                .scan_cache
                .lock()
                .expect("scan cache lock")
                .is_empty()
        );

        // Not an encrypted blob (garbage / legacy plaintext) -> empty.
        std::fs::write(&path, b"not an encrypted blob").expect("write garbage");
        let garbage = XmrPlugin::new().with_scan_state(&path, key);
        assert!(
            garbage
                .scan_cache
                .lock()
                .expect("scan cache lock")
                .is_empty()
        );

        // GBAF magic but corrupted ciphertext -> empty.
        let mut corrupt = saved.clone();
        if let Some(last) = corrupt.last_mut() {
            *last ^= 0xff;
        }
        std::fs::write(&path, &corrupt).expect("write corrupt");
        let corrupted = XmrPlugin::new().with_scan_state(&path, key);
        assert!(
            corrupted
                .scan_cache
                .lock()
                .expect("scan cache lock")
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
