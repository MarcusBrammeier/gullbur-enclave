use serde::{Deserialize, Serialize};

/// Describes a blockchain network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSpec {
    pub id: String,
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub is_testnet: bool,
}

/// An account derived from a seed, or an address-only (watch-only) account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub network: String,
    pub address: String,
    pub path: Option<String>,
    pub label: Option<String>,
    /// BIP-44 account index used for derivation. Serialized so the UI can
    /// compute the next free index; defaults to 0 for legacy persisted data.
    #[serde(default)]
    pub index: u32,
    /// True for address-only (watch-only) accounts: they can show balances and
    /// history but have no key material and can never send or sign. Omitted
    /// from serialized output when false so existing account JSON is unchanged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub watch_only: bool,
    /// Multisig descriptor metadata for a P2WSH watch-only account created by
    /// `create_multisig`. Omitted from serialized output when absent, so
    /// ordinary accounts keep their existing JSON shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multisig: Option<MultisigInfo>,
    /// Hardware-wallet metadata for an account whose key lives on a device
    /// (currently Ledger Ethereum address import). Omitted from serialized
    /// output when absent, so ordinary accounts keep their existing JSON shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<HardwareInfo>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Stored metadata for a hardware-wallet account.
///
/// `kind` identifies the vendor ("ledger"), `path` is the BIP-32 path the
/// address was derived at on the device, and `pubkey` is the uncompressed
/// public key as lowercase hex. The account has no local key material: signing
/// must go through the device, which is not implemented yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareInfo {
    /// Hardware wallet kind, e.g. `"ledger"`.
    pub kind: String,
    /// BIP-32 path used on the device, e.g. `m/44'/60'/0'/0/0`.
    pub path: String,
    /// Uncompressed public key as lowercase hex.
    pub pubkey: String,
}

/// Stored descriptor for a P2WSH m-of-n multisig account.
///
/// Byte blobs are lowercase hex strings so the metadata survives JSON
/// persistence unchanged and `build_multisig_spend` can reconstruct the full
/// [`MultisigSpec`] from the account alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigInfo {
    /// Number of signatures required (`1 <= m <= n`).
    pub m: u8,
    /// Total number of keys (`1 <= n <= 16`).
    pub n: u8,
    /// Compressed public keys in canonical BIP-67 order, lowercase hex.
    pub pubkeys: Vec<String>,
    /// Serialized multisig witness script, lowercase hex.
    pub witness_script: String,
}

/// Balance of an account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Balance {
    pub confirmed: String,
    pub unconfirmed: String,
    pub unit: String,
}

/// Status of a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum TxStatus {
    Pending,
    Confirmed { confirmations: u64 },
    Failed { reason: String },
}

/// A transaction record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxRecord {
    pub txid: String,
    pub from_address: Option<String>,
    pub to_address: Option<String>,
    pub amount: String,
    pub fee: Option<String>,
    pub block_height: Option<u64>,
    pub timestamp: Option<u64>,
    pub status: TxStatus,
}

/// Metadata of an ERC-20-style token contract.
///
/// Returned by [`crate::WalletPlugin::token_metadata`]: the display name,
/// ticker symbol and base-unit decimals read from the contract, plus the
/// contract address the metadata was read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMetadata {
    pub name: String,
    pub symbol: String,
    pub decimals: u8,
    pub address: String,
}

/// A native SegWit (P2WSH) m-of-n multisig descriptor.
///
/// `pubkeys` are the compressed (33-byte) public keys in canonical BIP-67
/// order (lexicographically sorted). `witness_script` is the script that must
/// be revealed when spending: `OP_M <pk_1> ... <pk_n> OP_N OP_CHECKMULTISIG`.
/// `address` is the P2WSH bech32 address for `network`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigSpec {
    /// Number of signatures required (`1 <= m <= n`).
    pub m: u8,
    /// Total number of keys (`1 <= n <= 16`, the `OP_N` limit).
    pub n: u8,
    /// Compressed public keys, sorted lexicographically (BIP-67).
    pub pubkeys: Vec<Vec<u8>>,
    /// Serialized multisig witness script.
    pub witness_script: Vec<u8>,
    /// P2WSH bech32 address for the network.
    pub address: String,
    /// Network id this spec was created for.
    pub network: String,
}

/// Fee estimate for a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeEstimate {
    pub fast: String,
    pub medium: String,
    pub slow: String,
    pub unit: String,
}

/// A request to build, sign and broadcast a payment.
///
/// `amount` is in the chain's smallest unit (satoshi for UTXO chains, wei for
/// EVM) so float rounding can never reach a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxRequest {
    pub from: String,
    pub to: String,
    pub amount: u128,
    /// Fixed fee rate: sat/vB for UTXO chains, gwei for EVM.
    pub fee_rate: Option<f64>,
    /// Human fee level used when no explicit rate is given: "low" | "normal" | "high".
    pub fee_level: Option<String>,
}

/// Capabilities a plugin can advertise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub enum Capability {
    Signing,
    Broadcast,
    Balance,
    History,
    FeeEstimation,
    AddressValidation,
    AccountCreation,
    PsbtParsing,
    Custom(String),
}

/// Metadata about a wallet plugin for discovery and registry use.
#[derive(Debug, Clone)]
pub struct PluginMetadata {
    pub description: &'static str,
    pub author: &'static str,
    pub homepage: &'static str,
    pub repository: &'static str,
    pub min_wallet_version: &'static str,
    pub tags: &'static [&'static str],
}

/// Key types supported by wallet plugins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    Secp256k1,
    Ed25519,
}

/// Handle to a key stored in the keystore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyHandle {
    pub key_id: String,
    pub key_type: KeyType,
    pub public_key: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::PluginError;

    #[test]
    fn test_network_spec_construction() {
        let spec = NetworkSpec {
            id: "bitcoin".into(),
            name: "Bitcoin".into(),
            symbol: "BTC".into(),
            decimals: 8,
            is_testnet: false,
        };
        assert_eq!(spec.id, "bitcoin");
        assert_eq!(spec.name, "Bitcoin");
        assert_eq!(spec.symbol, "BTC");
        assert_eq!(spec.decimals, 8);
        assert!(!spec.is_testnet);
    }

    #[test]
    fn test_account_construction() {
        let account = Account {
            id: "btc-mainnet-0".into(),
            network: "bitcoin".into(),
            address: "bc1qtest".into(),
            path: Some("m/84'/0'/0'/0/0".into()),
            label: None,
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: None,
        };
        assert_eq!(account.id, "btc-mainnet-0");
        assert_eq!(account.network, "bitcoin");
        assert_eq!(account.address, "bc1qtest");
        assert_eq!(account.path.as_deref(), Some("m/84'/0'/0'/0/0"));
    }

    #[test]
    fn test_balance_default() {
        let balance = Balance {
            confirmed: "0".into(),
            unconfirmed: "0".into(),
            unit: "BTC".into(),
        };
        assert_eq!(balance.confirmed, "0");
        assert_eq!(balance.unconfirmed, "0");
        assert_eq!(balance.unit, "BTC");
    }

    #[test]
    fn test_fee_estimate() {
        let fee = FeeEstimate {
            fast: "100".into(),
            medium: "50".into(),
            slow: "10".into(),
            unit: "sat/vB".into(),
        };
        assert_eq!(fee.fast, "100");
        assert_eq!(fee.medium, "50");
        assert_eq!(fee.slow, "10");
        assert_eq!(fee.unit, "sat/vB");
    }

    #[test]
    fn test_key_handle() {
        let handle = KeyHandle {
            key_id: "key-1".into(),
            key_type: KeyType::Secp256k1,
            public_key: vec![1, 2, 3],
        };
        assert_eq!(handle.key_id, "key-1");
        assert_eq!(handle.key_type, KeyType::Secp256k1);
        assert_eq!(handle.public_key, vec![1, 2, 3]);
    }

    #[test]
    fn test_tx_status_serialization() {
        let status = TxStatus::Pending;
        let json = serde_json::to_string(&status).expect("test invariant");
        let parsed: TxStatus = serde_json::from_str(&json).expect("test invariant");
        match parsed {
            TxStatus::Pending => {} // expected
            _ => panic!("Expected Pending after roundtrip"),
        }
    }

    #[test]
    fn account_multisig_metadata_roundtrips_and_omits_when_absent() {
        let info = MultisigInfo {
            m: 2,
            n: 3,
            pubkeys: vec![
                "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            ],
            witness_script: "522102aa2103bb53ae".into(),
        };
        let acct = Account {
            id: "watch-only:bitcoin-regtest:bcrt1qtest".into(),
            network: "bitcoin-regtest".into(),
            address: "bcrt1qtest".into(),
            path: None,
            label: Some("Treasury".into()),
            index: 0,
            watch_only: true,
            multisig: Some(info.clone()),
            hardware: None,
        };
        let value = serde_json::to_value(&acct).expect("test invariant");
        assert_eq!(value["multisig"]["m"], 2);
        assert_eq!(value["multisig"]["n"], 3);
        let parsed: Account = serde_json::from_value(value).expect("test invariant");
        assert_eq!(parsed.watch_only, true);
        assert_eq!(parsed.multisig, Some(info));

        let plain = Account {
            multisig: None,
            hardware: None,
            ..parsed
        };
        let value = serde_json::to_value(&plain).expect("test invariant");
        assert!(
            value.get("multisig").is_none(),
            "None multisig metadata must be omitted from JSON"
        );
        let legacy: Account = serde_json::from_value(serde_json::json!({
            "id": "btc-0",
            "network": "bitcoin",
            "address": "bc1qlegacy",
            "path": null,
            "label": null
        }))
        .expect("legacy accounts deserialize without multisig");
        assert!(legacy.multisig.is_none());
    }

    #[test]
    fn account_hardware_metadata_roundtrips_and_omits_when_absent() {
        let info = HardwareInfo {
            kind: "ledger".into(),
            path: "m/44'/60'/0'/0/0".into(),
            pubkey: format!("04{}", "ab".repeat(64)),
        };
        let acct = Account {
            id: format!("hw:ledger:0x{}", "11".repeat(20)),
            network: "ethereum".into(),
            address: format!("0x{}", "11".repeat(20)),
            path: Some("m/44'/60'/0'/0/0".into()),
            label: Some("Ledger 1".into()),
            index: 0,
            watch_only: false,
            multisig: None,
            hardware: Some(info.clone()),
        };
        let value = serde_json::to_value(&acct).expect("test invariant");
        assert_eq!(value["hardware"]["kind"], "ledger");
        assert_eq!(value["hardware"]["path"], "m/44'/60'/0'/0/0");
        assert_eq!(value["hardware"]["pubkey"], info.pubkey);
        let parsed: Account = serde_json::from_value(value).expect("test invariant");
        assert_eq!(parsed.hardware, Some(info));
        assert!(!parsed.watch_only);

        let plain = Account {
            hardware: None,
            ..parsed
        };
        let value = serde_json::to_value(&plain).expect("test invariant");
        assert!(
            value.get("hardware").is_none(),
            "None hardware metadata must be omitted from JSON"
        );
        let legacy: Account = serde_json::from_value(serde_json::json!({
            "id": "btc-0",
            "network": "bitcoin",
            "address": "bc1qlegacy",
            "path": null,
            "label": null
        }))
        .expect("legacy accounts deserialize without hardware");
        assert!(legacy.hardware.is_none());
    }

    #[test]
    fn test_plugin_error_display() {
        let err = PluginError::UnsupportedNetwork("test".into());
        let msg = err.to_string();
        assert!(msg.contains("unsupported network"), "message: {msg}");
        assert!(msg.contains("test"), "message: {msg}");
    }

    // ── Proptest: type serialization roundtrip ──────────────────────────

    proptest::proptest! {
        #[test]
        fn proptest_account_roundtrip(
            id in ".{1,32}", network in ".{1,20}", address in ".{1,64}",
            path_present: bool, label_present: bool,
        ) {
            let acct = Account {
                id: id.clone(), network: network.clone(), address: address.clone(),
                path: if path_present { Some("m/44'/0'/0'/0/0".into()) } else { None },
                label: if label_present { Some("My Wallet".into()) } else { None },
                index: 0,
                watch_only: false,
                multisig: None,
                hardware: None,
            };
            let json = serde_json::to_string(&acct).expect("test invariant");
            let parsed: Account = serde_json::from_str(&json).expect("test invariant");
            assert_eq!(parsed.id, id);
            assert_eq!(parsed.network, network);
            assert_eq!(parsed.address, address);
            assert_eq!(parsed.path.is_some(), path_present);
            assert_eq!(parsed.label.is_some(), label_present);
        }
    }

    proptest::proptest! {
        #[test]
        fn proptest_balance_roundtrip(confirmed: u64, unconfirmed: u64, unit in ".{1,8}") {
            let bal = Balance {
                confirmed: confirmed.to_string(),
                unconfirmed: unconfirmed.to_string(),
                unit,
            };
            let json = serde_json::to_string(&bal).expect("test invariant");
            let parsed: Balance = serde_json::from_str(&json).expect("test invariant");
            assert_eq!(parsed.confirmed.parse::<u64>().expect("test invariant"), confirmed);
            assert_eq!(parsed.unconfirmed.parse::<u64>().expect("test invariant"), unconfirmed);
        }
    }

    proptest::proptest! {
        #[test]
        fn proptest_tx_record_roundtrip(txid_hex in "[0-9a-f]{64}", amount: u64) {
            let tx = TxRecord {
                txid: txid_hex.clone(),
                from_address: Some("addr1".into()),
                to_address: Some("addr2".into()),
                amount: amount.to_string(),
                fee: Some("100".into()),
                block_height: Some(12345),
                timestamp: Some(1000000),
                status: TxStatus::Pending,
            };
            let json = serde_json::to_string(&tx).expect("test invariant");
            let parsed: TxRecord = serde_json::from_str(&json).expect("test invariant");
            assert_eq!(parsed.txid, txid_hex);
            assert_eq!(parsed.amount.parse::<u64>().expect("test invariant"), amount);
        }
    }

    proptest::proptest! {
        #[test]
        fn proptest_fee_estimate_roundtrip(fast: u64, medium: u64, slow: u64) {
            let fee = FeeEstimate {
                fast: fast.to_string(),
                medium: medium.to_string(),
                slow: slow.to_string(),
                unit: "sat/vB".into(),
            };
            let json = serde_json::to_string(&fee).expect("test invariant");
            let parsed: FeeEstimate = serde_json::from_str(&json).expect("test invariant");
            assert_eq!(parsed.fast.parse::<u64>().expect("test invariant"), fast);
            assert_eq!(parsed.medium.parse::<u64>().expect("test invariant"), medium);
        }
    }
}
