use async_trait::async_trait;
use std::sync::LazyLock;
use std::sync::RwLock;
use utxo_core::config::{ChainConfig, ScriptKind};
use utxo_core::esplora::EsploraClient;
use utxo_core::psbt_sign::signer_error;
use wallet_plugin::normalize_socks5_proxy;
use wallet_plugin::{
    Account, Balance, FeeEstimate, NetworkSpec, PluginError, PluginMetadata, TxRecord, TxRequest,
    WalletPlugin,
};

pub struct LtcPlugin {
    /// Optional SOCKS5 proxy URL (normalised to `socks5h://…`) applied to every
    /// outbound HTTP request. Interior-mutable so the vault's Tor toggle can
    /// reconfigure a registered plugin in place.
    socks5_proxy: RwLock<Option<String>>,
}

impl LtcPlugin {
    pub fn new() -> Self {
        Self {
            socks5_proxy: RwLock::new(None),
        }
    }

    /// Create an LTC plugin with an explicit SOCKS5 proxy (or `None` for direct).
    pub fn with_proxy(socks5_proxy: Option<String>) -> Self {
        Self {
            socks5_proxy: RwLock::new(socks5_proxy.as_deref().and_then(normalize_socks5_proxy)),
        }
    }

    /// Create an LTC plugin that routes all requests through a local Tor SOCKS port.
    pub fn with_tor(socks_port: u16) -> Self {
        Self::with_proxy(Some(format!("socks5h://127.0.0.1:{socks_port}")))
    }

    fn proxy_url(&self) -> Option<String> {
        match self.socks5_proxy.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Build an HTTP client with the given timeout and the configured proxy.
    #[cfg(test)]
    fn build_client(&self, timeout_secs: u64) -> Result<reqwest::Client, reqwest::Error> {
        utxo_core::esplora::build_http_client(self.proxy_url().as_deref(), timeout_secs)
    }

    fn esplora(&self, network: &str) -> EsploraClient {
        EsploraClient::new(esplora_base(network), self.proxy_url())
    }
}

impl Default for LtcPlugin {
    fn default() -> Self {
        Self::new()
    }
}

static LTC_NETWORKS: LazyLock<[NetworkSpec; 4]> = LazyLock::new(|| {
    [
        NetworkSpec {
            id: "litecoin".into(),
            name: "Litecoin".into(),
            symbol: "LTC".into(),
            decimals: 8,
            is_testnet: false,
        },
        NetworkSpec {
            id: "litecoin-testnet3".into(),
            name: "Litecoin Testnet3".into(),
            symbol: "tLTC".into(),
            decimals: 8,
            is_testnet: true,
        },
        NetworkSpec {
            id: "litecoin-testnet4".into(),
            name: "Litecoin Testnet4".into(),
            symbol: "tLTC".into(),
            decimals: 8,
            is_testnet: true,
        },
        // Backward-compat alias: "litecoin-testnet" resolves to testnet3.
        NetworkSpec {
            id: "litecoin-testnet".into(),
            name: "Litecoin Testnet (alias → testnet3)".into(),
            symbol: "tLTC".into(),
            decimals: 8,
            is_testnet: true,
        },
    ]
});

#[cfg(test)]
fn resolve_esplora_base(network: &str, override_base: Option<&str>) -> String {
    utxo_core::esplora::resolve_esplora_base(&LtcChain, network, &[override_base])
}

fn esplora_base(network: &str) -> String {
    utxo_core::esplora::esplora_base(&LtcChain, network)
}

/// Decode a Litecoin address to its scriptPubKey: bech32 segwit (`ltc1…` / `tltc1…`) or legacy
/// base58check (P2PKH `L…/m…/n…`, P2SH `M…/Q…/T…`).
fn ltc_address_to_script(addr: &str, network: &str) -> Result<gullbur_bitcoin::ScriptBuf, String> {
    let mainnet = network == "litecoin";
    let testnet = matches!(
        network,
        "litecoin-testnet3" | "litecoin-testnet4" | "litecoin-testnet"
    );
    if !mainnet && !testnet {
        return Err(format!("unsupported network: {network}"));
    }

    // Bech32 segwit: witness program → scriptPubKey (v0 / P2WPKH).
    if let Ok((hrp, program)) = gullbur_bitcoin::bech32::decode_segwit_v0(addr) {
        let expected = if mainnet { "ltc" } else { "tltc" };
        if hrp != expected {
            return Err(format!("bech32 HRP '{}' does not belong to {network}", hrp));
        }
        let mut script = Vec::with_capacity(2 + program.len());
        script.push(0x00);
        script.push(program.len() as u8);
        script.extend_from_slice(&program);
        return Ok(gullbur_bitcoin::ScriptBuf::from_bytes(script));
    }

    // Legacy base58check: version byte selects P2PKH or P2SH.
    if let Ok(payload) = gullbur_bitcoin::base58::decode_check(addr) {
        if payload.len() != 21 {
            return Err(format!(
                "legacy address payload is {} bytes, expected 21",
                payload.len()
            ));
        }
        let version = payload[0];
        let hash20 = &payload[1..];
        let (p2pkh, p2sh) = if mainnet {
            (0x30u8, 0x32u8)
        } else {
            (0x6fu8, 0x3au8)
        };
        if version == p2pkh {
            let mut script = vec![0x76, 0xa9, 0x14];
            script.extend_from_slice(hash20);
            script.extend_from_slice(&[0x88, 0xac]);
            return Ok(gullbur_bitcoin::ScriptBuf::from_bytes(script));
        }
        if version == p2sh {
            let mut script = vec![0xa9, 0x14];
            script.extend_from_slice(hash20);
            script.push(0x87);
            return Ok(gullbur_bitcoin::ScriptBuf::from_bytes(script));
        }
        return Err(format!(
            "legacy version byte 0x{version:02x} is not an LTC address for {network}"
        ));
    }

    Err(format!("not a valid Litecoin address: {addr}"))
}

/// Generate a properly checksummed Litecoin segwit address from a compressed public key.
///
/// # Why this exists
///
/// Bitcoin and Litecoin share the same segwit witness program (P2WPKH = HASH160 of compressed
/// pubkey = 20 bytes, witness version 0), but differ in the bech32 HRP:
/// - Bitcoin mainnet: `bc`, testnet: `tb`
/// - Litecoin mainnet: `ltc`, testnet: `tltc`
///
/// Simply doing a string replacement of `bc1`→`ltc1` or `tb1`→`tltc1` produces an *invalid*
/// checksum because the bech32 checksum includes the HRP. This function computes the correct
/// checksum by encoding the witness program with the proper Litecoin HRP from scratch.
fn ltc_p2wpkh_address(
    compressed: &gullbur_bitcoin::CompressedPublicKey,
    network: &str,
) -> Result<String, PluginError> {
    let hrp_str = match network {
        "litecoin" => "ltc",
        "litecoin-testnet3" | "litecoin-testnet4" | "litecoin-testnet" => "tltc",
        _ => return Err(PluginError::UnsupportedNetwork(network.into())),
    };
    // P2WPKH witness program: version 0, HASH160 of the compressed pub key.
    let pubkey_hash = compressed.pubkey_hash();

    let address = gullbur_bitcoin::bech32::encode_segwit_v0(hrp_str, pubkey_hash.as_byte_array())
        .map_err(|e| PluginError::Internal(format!("bech32 encode: {e}")))?;
    Ok(address)
}

/// Generate a legacy P2PKH (Pay-to-PubKey-Hash) address for Litecoin.
///
/// This produces addresses with the legacy prefix:
/// - Mainnet: `L...` (starting with L or M)
/// - Testnet: `m...` or `n...`
///
/// Many LTC testnet faucets only accept legacy P2PKH addresses (not bech32 `tltc1`),
/// so this function exists as a fallback when bech32 addresses are rejected.
fn ltc_p2pkh_address(
    compressed: &gullbur_bitcoin::CompressedPublicKey,
    network: &str,
) -> Result<String, PluginError> {
    // Build the address payload: [version_byte] ++ HASH160(compressed_pubkey)
    let pubkey_hash = compressed.pubkey_hash();
    let (version_byte, _) = match network {
        // Litecoin mainnet P2PKH: 0x30 ('L')
        // Litecoin mainnet P2SH:  0x32 ('M')
        "litecoin" => (0x30u8, "L"),
        // Litecoin testnet P2PKH: 0x6f ('m'/'n')
        // Litecoin testnet P2SH:  0xc4 ('2')
        "litecoin-testnet3" | "litecoin-testnet4" | "litecoin-testnet" => (0x6fu8, "m"),
        _ => return Err(PluginError::UnsupportedNetwork(network.into())),
    };

    let mut payload = Vec::with_capacity(1 + 20);
    payload.push(version_byte);
    payload.extend_from_slice(pubkey_hash.as_byte_array());

    let address = gullbur_bitcoin::base58::encode_check(&payload);
    Ok(address)
}

/// Map an LTC network string to a `gullbur_bitcoin::Network` for BIP-32 / address derivation.
///
/// ⚠️ **Litecoin FPI reference:** This uses Bitcoin's `Network` enum because Litecoin
/// shares the same BIP-32 HD derivation structure (secp256k1, BIP-84 key paths).
/// A future version should switch to proper Litecoin network parameters
/// (`litecoin::Network` when such a crate stabilises) for correct address prefix
/// validation and p2p message magic bytes. The current mapping works for:
///   - Key derivation (identical BIP-32 algorithm)
///   - Address generation (Bech32/Bech32m via P2WPKH)
///   - PSBT signing (identical ECDSA secp256k1)
#[cfg(test)]
fn btc_network(network: &str) -> Result<gullbur_bitcoin::Network, PluginError> {
    match network {
        "litecoin" => Ok(gullbur_bitcoin::Network::Bitcoin),
        // testnet3 (the network the key-index 0 testnet address lives on).
        "litecoin-testnet3" | "litecoin-testnet" => Ok(gullbur_bitcoin::Network::Testnet),
        "litecoin-testnet4" => Ok(gullbur_bitcoin::Network::Testnet4),
        _ => Err(PluginError::UnsupportedNetwork(network.into())),
    }
}

fn coin_type(network: &str) -> u32 {
    // BIP-44 / SLIP-44: Litecoin is registered coin type 2, used for both
    // mainnet and testnet. (Coin type 1 is Bitcoin testnet only.)
    match network {
        "litecoin" => 2,
        "litecoin-testnet3" | "litecoin-testnet4" | "litecoin-testnet" => 2,
        _ => 2,
    }
}

/// Litecoin chain parameters for the shared UTXO-core implementation.
struct LtcChain;

impl ChainConfig for LtcChain {
    fn ticker(&self) -> &'static str {
        "LTC"
    }

    fn esplora_base_url(&self, network: &str) -> String {
        match network {
            "litecoin" => "https://litecoin.mempool.space/api",
            // testnet3 JSON-RPC (the network the key-index 0 testnet address lives on).
            "litecoin-testnet3" | "litecoin-testnet" => {
                "https://litecoin.mempool.space/testnet/api"
            }
            "litecoin-testnet4" => "https://litecoin.mempool.space/testnet4/api",
            _ => "https://litecoin.mempool.space/api",
        }
        .to_string()
    }

    fn esplora_override_envs(&self) -> &'static [&'static str] {
        &["GULLBUR_LTC_ESPLORA_OVERRIDE"]
    }

    fn verify_legacy_prevout_from_raw_tx(&self) -> bool {
        true
    }

    fn coin_type(&self, network: &str) -> u32 {
        coin_type(network)
    }

    fn address_to_script(
        &self,
        address: &str,
        network: &str,
    ) -> Result<gullbur_bitcoin::ScriptBuf, String> {
        ltc_address_to_script(address, network)
    }

    fn change_script(
        &self,
        pubkey: &gullbur_bitcoin::CompressedPublicKey,
        network: &str,
    ) -> Result<gullbur_bitcoin::ScriptBuf, String> {
        let change_address = match network {
            "litecoin" => ltc_p2wpkh_address(pubkey, network).map_err(|e| e.to_string())?,
            _ => ltc_p2pkh_address(pubkey, network).map_err(|e| e.to_string())?,
        };
        ltc_address_to_script(&change_address, network)
    }

    fn classify_signing_script(
        &self,
        index: usize,
        script: &gullbur_bitcoin::ScriptBuf,
        pubkey: &gullbur_bitcoin::CompressedPublicKey,
        _network: &str,
    ) -> Result<ScriptKind, String> {
        let expected_p2wpkh = utxo_core::psbt_sign::p2wpkh_script_for_pubkey(pubkey);
        let expected_p2pkh = utxo_core::psbt_sign::p2pkh_script_for_pubkey(pubkey);
        if script.is_p2wpkh() {
            if script != &expected_p2wpkh {
                return Err(format!(
                    "PSBT input {index} witness UTXO scriptPubKey does not match this account's P2WPKH script"
                ));
            }
            Ok(ScriptKind::P2wpkh)
        } else if script.is_p2pkh() {
            if script != &expected_p2pkh {
                return Err(format!(
                    "PSBT input {index} witness UTXO scriptPubKey does not match this account's P2PKH script"
                ));
            }
            Ok(ScriptKind::P2pkh)
        } else {
            Err(format!(
                "unsupported UTXO script type for input {index}: {script}"
            ))
        }
    }
}

#[async_trait]
impl WalletPlugin for LtcPlugin {
    fn id(&self) -> &'static str {
        "ltc"
    }
    fn name(&self) -> &'static str {
        "Litecoin"
    }
    fn supported_networks(&self) -> &[NetworkSpec] {
        &*LTC_NETWORKS
    }

    fn set_socks5_proxy(&self, proxy: Option<String>) {
        let normalized = proxy.as_deref().and_then(normalize_socks5_proxy);
        match self.socks5_proxy.write() {
            Ok(mut guard) => *guard = normalized,
            Err(poisoned) => *poisoned.into_inner() = normalized,
        }
    }

    fn socks5_proxy(&self) -> Option<String> {
        self.proxy_url()
    }

    fn plugin_metadata(&self) -> PluginMetadata {
        PluginMetadata {
            description: "Litecoin — Scrypt-based cryptocurrency, FPI reference implementation. BIP-84 key derivation, PSBT signing, Esplora-backed queries. NOTE: mainnet outputs P2WPKH (ltc1...), testnet3/testnet4 force legacy P2PKH (m/n...) for faucet compatibility — both share the same BIP-84 m/84'/2' path.",
            author: "Gullbúr Enclave",
            homepage: "https://github.com/MarcusBrammeier/gullbur-enclave",
            repository: "https://github.com/MarcusBrammeier/gullbur-enclave",
            min_wallet_version: "0.1.0",
            tags: &[
                "litecoin",
                "ltc",
                "reference",
                "scrypt",
                "bip84",
                "p2wpkh",
                "p2pkh",
            ],
        }
    }

    /// LTC builds transactions now: coin selection, fee, change, PSBT finalisation.
    fn builds_transactions(&self) -> bool {
        true
    }

    fn signs_through_handle(&self) -> bool {
        true
    }

    async fn create_account_with(
        &self,
        signer: &dyn crypto_core::signer_handle::SignerHandle,
        index: u32,
        network: &str,
    ) -> Result<Account, PluginError> {
        let ct = coin_type(network);
        let key_path = crypto_core::signer_handle::KeyPath::bip84(ct, index);
        let pubkey_bytes = signer
            .derive_public(&key_path)
            .await
            .map_err(signer_error)?;
        let public_key = gullbur_bitcoin::PublicKey::from_slice(&pubkey_bytes).map_err(|e| {
            PluginError::Internal(format!("signer returned an invalid public key: {e}"))
        })?;
        let compressed = gullbur_bitcoin::CompressedPublicKey(public_key);
        // Use legacy P2PKH address for testnet (most faucets only accept m/n prefix)
        // and Bech32 segwit for mainnet (modern wallets prefer ltc1).
        // Both testnet3 and testnet4 use the same legacy m/n P2PKH prefix (0x6f).
        let address_str = match network {
            "litecoin-testnet3" | "litecoin-testnet4" | "litecoin-testnet" => {
                ltc_p2pkh_address(&compressed, network)?
            }
            _ => ltc_p2wpkh_address(&compressed, network)?,
        };
        Ok(Account {
            id: format!("ltc-{network}-{index}"),
            network: network.into(),
            address: address_str,
            path: Some(key_path.describe()),
            label: None,
            index,
            watch_only: false,
            multisig: None,
            hardware: None,
        })
    }

    async fn sign_transaction_with(
        &self,
        tx: &[u8],
        signer: &dyn crypto_core::signer_handle::SignerHandle,
        account_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        let key_path =
            crypto_core::signer_handle::KeyPath::bip84(coin_type(network), account_index);
        utxo_core::psbt_sign::sign_psbt(tx, signer, &key_path, network, &LtcChain).await
    }

    async fn bump_fee(
        &self,
        tx_bytes: &[u8],
        signer: &dyn crypto_core::signer_handle::SignerHandle,
        account_index: u32,
        network: &str,
        new_fee_rate: Option<f64>,
    ) -> Result<Vec<u8>, PluginError> {
        match network {
            "litecoin" | "litecoin-testnet3" | "litecoin-testnet4" | "litecoin-testnet" => {}
            _ => return Err(PluginError::UnsupportedNetwork(network.into())),
        }
        let key_path =
            crypto_core::signer_handle::KeyPath::bip84(coin_type(network), account_index);
        let client = self.esplora(network);
        utxo_core::bump::bump_fee_with_config(
            &client,
            tx_bytes,
            signer,
            &key_path,
            network,
            new_fee_rate,
            &LtcChain,
        )
        .await
    }

    async fn broadcast_transaction(&self, tx: &[u8], network: &str) -> Result<String, PluginError> {
        self.esplora(network).broadcast(tx).await
    }

    async fn get_balance(&self, account: &Account, network: &str) -> Result<Balance, PluginError> {
        self.esplora(network)
            .get_balance(&account.address, "LTC")
            .await
    }

    async fn get_transaction_history(
        &self,
        _a: &Account,
        _n: &str,
        _l: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        Ok(vec![])
    }

    async fn build_transaction(
        &self,
        request: &TxRequest,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        let from_script =
            ltc_address_to_script(&request.from, network).map_err(PluginError::InvalidAddress)?;
        let to_script =
            ltc_address_to_script(&request.to, network).map_err(PluginError::InvalidAddress)?;
        let amount = u64::try_from(request.amount)
            .map_err(|_| PluginError::Internal("amount exceeds satoshi range".into()))?;
        if amount == 0 {
            return Err(PluginError::Internal(
                "amount must be greater than zero".into(),
            ));
        }
        if amount < crate::build::DUST_LIMIT_SATS {
            return Err(PluginError::Internal(format!(
                "amount {amount} sats is below the dust limit of {} sats",
                crate::build::DUST_LIMIT_SATS
            )));
        }

        let utxos = self.esplora(network).fetch_utxos(&request.from).await?;
        let rate = match request.fee_rate {
            Some(r) if r.is_finite() && r > 0.0 && r <= crate::build::MAX_FEE_RATE_SAT_VB => r,
            Some(r) => {
                return Err(PluginError::Internal(format!(
                    "fee rate {r} sat/vB is outside the allowed range (0, {}]",
                    crate::build::MAX_FEE_RATE_SAT_VB
                )));
            }
            None => {
                self.esplora(network)
                    .fee_rate_sat_vb(request.fee_level.as_deref())
                    .await?
            }
        };
        if !rate.is_finite() || rate <= 0.0 || rate > crate::build::MAX_FEE_RATE_SAT_VB {
            return Err(PluginError::Internal(format!(
                "fee rate {rate} sat/vB is outside the allowed range (0, {}]",
                crate::build::MAX_FEE_RATE_SAT_VB
            )));
        }
        // Legacy P2PKH inputs/outputs are ~2x the vsize of P2WPKH ones; fee the
        // actual script shapes so relay nodes accept the transaction.
        let input_vsize = crate::build::input_vsize_for_script(&from_script);
        let payment_out = crate::build::output_vsize_for_script(&to_script);
        let change_out = crate::build::output_vsize_for_script(&from_script);
        let selection = crate::build::select_coins_with_vsizes(
            &utxos,
            amount,
            rate,
            input_vsize,
            payment_out.saturating_add(change_out),
            payment_out,
        )
        .map_err(|e| PluginError::Internal(e.to_string()))?;
        crate::build::build_unsigned_psbt(&from_script, &to_script, &selection, amount)
            .map_err(|e| PluginError::Internal(e.to_string()))
    }

    async fn finalize_transaction(
        &self,
        signed: &[u8],
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        crate::build::finalize_psbt(signed).map_err(|e| PluginError::Internal(e.to_string()))
    }

    async fn estimate_fee(&self, _t: &[u8], network: &str) -> Result<FeeEstimate, PluginError> {
        self.esplora(network).estimate_fee_recommended().await
    }

    async fn validate_address(&self, addr: &str, network: &str) -> Result<bool, PluginError> {
        let mainnet = network == "litecoin";
        let testnet = matches!(
            network,
            "litecoin-testnet3" | "litecoin-testnet4" | "litecoin-testnet"
        );
        if !mainnet && !testnet {
            return Ok(false);
        }
        // Bech32 segwit: HRP must match the network (checksum is validated by
        // decode_segwit_v0).
        if let Ok((hrp, program)) = gullbur_bitcoin::bech32::decode_segwit_v0(addr) {
            let expected = if mainnet { "ltc" } else { "tltc" };
            return Ok(hrp == expected && matches!(program.len(), 20 | 32));
        }
        // Legacy base58check: verify checksum AND exact version byte. This
        // rejects WIF-prefixed strings (e.g. 'T…') and wrong-network prefixes.
        let Ok(payload) = gullbur_bitcoin::base58::decode_check(addr) else {
            return Ok(false);
        };
        if payload.len() != 21 {
            return Ok(false);
        }
        let version = payload[0];
        Ok(if mainnet {
            matches!(version, 0x30 | 0x32)
        } else {
            matches!(version, 0x6f | 0x3a)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures;
    use wallet_plugin::Capability;

    #[test]
    fn test_plugin_id() {
        assert_eq!(LtcPlugin::new().id(), "ltc");
    }

    #[test]
    fn test_proxy_defaults_to_none_and_normalises_socks5h() {
        let plugin = LtcPlugin::new();
        assert!(plugin.socks5_proxy().is_none());
        assert!(plugin.build_client(30).is_ok());

        plugin.set_socks5_proxy(Some("socks5://127.0.0.1:9050".into()));
        assert_eq!(
            plugin.socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9050")
        );
        assert!(
            plugin.build_client(30).is_ok(),
            "reqwest must accept the socks5h proxy URL"
        );

        let tor = LtcPlugin::with_tor(9150);
        assert_eq!(
            tor.socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9150")
        );
        plugin.set_socks5_proxy(None);
        assert!(plugin.socks5_proxy().is_none());
    }

    #[test]
    fn test_supported_networks() {
        let plugin = LtcPlugin::new();
        let ids: Vec<&str> = plugin
            .supported_networks()
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(ids.len(), 4);
        assert!(ids.contains(&"litecoin"));
        assert!(ids.contains(&"litecoin-testnet3"));
        assert!(ids.contains(&"litecoin-testnet4"));
        assert!(ids.contains(&"litecoin-testnet"), "backward-compat alias");
    }

    #[test]
    fn test_capabilities_includes_account_creation() {
        let caps = LtcPlugin::new().capabilities();
        assert!(caps.contains(&Capability::AccountCreation));
    }

    #[test]
    fn test_validate_ltc1_address() {
        let plugin = LtcPlugin::new();
        // Valid LTC mainnet bech32 segwit (real checksum), starts with 'ltc1'
        let result = futures::executor::block_on(
            plugin.validate_address("ltc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysn3s44dy", "litecoin"),
        )
        .expect("test invariant");
        assert!(result);
    }

    #[test]
    fn test_validate_invalid_address() {
        let plugin = LtcPlugin::new();
        let result = futures::executor::block_on(plugin.validate_address("bad", "litecoin"))
            .expect("test invariant");
        assert!(!result);
    }

    #[test]
    fn test_coin_type_mainnet() {
        assert_eq!(coin_type("litecoin"), 2);
    }

    #[test]
    fn test_coin_type_testnet() {
        assert_eq!(coin_type("litecoin-testnet"), 2);
    }

    #[test]
    fn test_coin_type_unknown() {
        assert_eq!(coin_type("unknown"), 2);
    }

    #[test]
    fn test_btc_network_mainnet() {
        assert_eq!(
            btc_network("litecoin").expect("test invariant"),
            gullbur_bitcoin::Network::Bitcoin
        );
    }

    #[test]
    fn test_btc_network_testnet3() {
        assert_eq!(
            btc_network("litecoin-testnet3").expect("test invariant"),
            gullbur_bitcoin::Network::Testnet
        );
    }

    #[test]
    fn test_btc_network_testnet_alias() {
        assert_eq!(
            btc_network("litecoin-testnet").expect("test invariant"),
            gullbur_bitcoin::Network::Testnet
        );
    }

    #[test]
    fn test_btc_network_testnet4() {
        assert_eq!(
            btc_network("litecoin-testnet4").expect("test invariant"),
            gullbur_bitcoin::Network::Testnet4
        );
    }

    #[test]
    fn test_btc_network_unsupported() {
        assert!(btc_network("dogecoin").is_err());
    }

    #[test]
    fn test_esplora_base_mainnet() {
        assert_eq!(
            esplora_base("litecoin"),
            "https://litecoin.mempool.space/api"
        );
    }

    #[test]
    fn test_esplora_base_testnet3() {
        assert_eq!(
            esplora_base("litecoin-testnet3"),
            "https://litecoin.mempool.space/testnet/api"
        );
        assert_eq!(
            esplora_base("litecoin-testnet"),
            "https://litecoin.mempool.space/testnet/api"
        );
    }

    #[test]
    fn test_esplora_base_testnet4() {
        assert_eq!(
            esplora_base("litecoin-testnet4"),
            "https://litecoin.mempool.space/testnet4/api"
        );
    }

    #[test]
    fn test_resolve_esplora_base_override() {
        assert_eq!(
            resolve_esplora_base("litecoin", Some("http://127.0.0.1:3002")),
            "http://127.0.0.1:3002"
        );
        // Empty override falls through to the network map.
        assert_eq!(
            resolve_esplora_base("litecoin", Some("")),
            "https://litecoin.mempool.space/api"
        );
        assert_eq!(
            resolve_esplora_base("litecoin-testnet3", None),
            "https://litecoin.mempool.space/testnet/api"
        );
    }

    #[test]
    fn test_balance_base_mainnet() {
        assert_eq!(
            esplora_base("litecoin"),
            "https://litecoin.mempool.space/api"
        );
    }

    #[test]
    fn test_balance_base_testnet4() {
        assert_eq!(
            esplora_base("litecoin-testnet4"),
            "https://litecoin.mempool.space/testnet4/api"
        );
    }

    #[test]
    fn test_ltc_p2wpkh_mainnet() {
        // Known test vector: Bitcoin test pubkey → Litecoin mainnet address
        // Using a known compressed pubkey to verify proper checksum
        let pk = gullbur_bitcoin::PublicKey::from_slice(
            &hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap(),
        )
        .unwrap();
        let compressed = gullbur_bitcoin::CompressedPublicKey(pk);
        let addr = ltc_p2wpkh_address(&compressed, "litecoin").unwrap();
        assert!(
            addr.starts_with("ltc1"),
            "LTC mainnet should start with ltc1, got {addr}"
        );
        // Verify it has a valid bech32 checksum (at least 52 chars for length 20 witness program)
        assert_eq!(
            addr.len(),
            43,
            "P2WPKH address should be 43 chars, got {addr}"
        );
    }

    #[test]
    fn test_ltc_p2wpkh_testnet() {
        let pk = gullbur_bitcoin::PublicKey::from_slice(
            &hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap(),
        )
        .unwrap();
        let compressed = gullbur_bitcoin::CompressedPublicKey(pk);
        let addr = ltc_p2wpkh_address(&compressed, "litecoin-testnet").unwrap();
        assert!(
            addr.starts_with("tltc1"),
            "LTC testnet should start with tltc1, got {addr}"
        );
        assert_eq!(
            addr.len(),
            44,
            "P2WPKH testnet address should be 44 chars, got {addr}"
        );
    }

    #[test]
    fn test_ltc_p2wpkh_unsupported_network() {
        let pk = gullbur_bitcoin::PublicKey::from_slice(
            &hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap(),
        )
        .unwrap();
        let compressed = gullbur_bitcoin::CompressedPublicKey(pk);
        let result = ltc_p2wpkh_address(&compressed, "dogecoin");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_address_mainnet_legacy() {
        let plugin = LtcPlugin::new();
        // Valid LTC mainnet P2PKH (starts with 'L', correct base58check checksum)
        let r = futures::executor::block_on(
            plugin.validate_address("LKDyUEtTR1HXamkiEphisSiBJu6o3ZPE34", "litecoin"),
        )
        .expect("test invariant");
        assert!(r);
    }

    #[test]
    fn test_validate_address_mainnet_legacy_rejects_bad_checksum() {
        let plugin = LtcPlugin::new();
        // Same prefix and length, but corrupted base58check checksum → must reject.
        // This is the false-positive case: a garbage 'L...' string used to pass.
        let r = futures::executor::block_on(plugin.validate_address("Labc123", "litecoin"))
            .expect("test invariant");
        assert!(!r);
    }

    #[test]
    fn test_validate_address_mainnet_bech32() {
        let plugin = LtcPlugin::new();
        // Valid LTC mainnet bech32 segwit, starts with 'ltc1'
        let r = futures::executor::block_on(
            plugin.validate_address("ltc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysn3s44dy", "litecoin"),
        )
        .expect("test invariant");
        assert!(r);
    }

    #[test]
    fn test_validate_address_testnet_bech32() {
        let plugin = LtcPlugin::new();
        // Valid LTC testnet bech32 segwit, starts with 'tltc1'
        let r = futures::executor::block_on(plugin.validate_address(
            "tltc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysnxzku7w",
            "litecoin-testnet",
        ))
        .expect("test invariant");
        assert!(r);
    }

    #[test]
    fn test_validate_address_testnet_legacy() {
        let plugin = LtcPlugin::new();
        // Valid LTC testnet P2PKH (starts with 'm', correct checksum)
        let r = futures::executor::block_on(
            plugin.validate_address("mfWyW5fc9NUj75YAnFgoRLrjxgLDn2MMth", "litecoin-testnet"),
        )
        .expect("test invariant");
        assert!(r);
    }

    #[test]
    fn test_validate_address_testnet_legacy_rejects_bad_checksum() {
        let plugin = LtcPlugin::new();
        let r =
            futures::executor::block_on(plugin.validate_address("mabc12345", "litecoin-testnet"))
                .expect("test invariant");
        assert!(!r);
    }

    #[test]
    fn test_validate_address_testnet_rejects_mainnet() {
        let plugin = LtcPlugin::new();
        // A valid mainnet LTC address must not validate as testnet
        let r = futures::executor::block_on(
            plugin.validate_address("LKDyUEtTR1HXamkiEphisSiBJu6o3ZPE34", "litecoin-testnet"),
        )
        .expect("test invariant");
        assert!(!r);
    }

    #[test]
    fn test_validate_address_unknown_network_returns_false() {
        let plugin = LtcPlugin::new();
        let r = futures::executor::block_on(plugin.validate_address("Labc", "unknown"))
            .expect("test invariant");
        assert!(!r);
    }

    #[tokio::test]
    async fn test_sign_transaction_multi_input_all_inputs_signed() {
        // Regression test for the "multi-input PSBT only signs inputs[0]" bug.
        // sign_transaction must produce a partial sig for EVERY input that has
        // a witness UTXO — mirror of the BTC plugin's test, but for LTC.
        use gullbur_bitcoin::absolute::LockTime;
        use gullbur_bitcoin::psbt::Psbt;
        use gullbur_bitcoin::transaction::Version;
        use gullbur_bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let plugin = LtcPlugin::new();

        // Deterministic 32-byte seed.
        let seed_hex = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let seed_bytes = hex::decode(seed_hex).expect("test invariant");

        // A single unsigned tx that spends TWO different UTXOs (2 inputs).
        let unsigned_tx = gullbur_bitcoin::Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(
                        gullbur_bitcoin::Txid::from_byte_array([1u8; 32]),
                        0,
                    ),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                },
                TxIn {
                    previous_output: OutPoint::new(
                        gullbur_bitcoin::Txid::from_byte_array([2u8; 32]),
                        1,
                    ),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(90000),
                script_pubkey: ScriptBuf::from_bytes(vec![0u8; 22]),
            }],
        };

        // Same P2WPKH script for both inputs (derived from the signer key).
        use crypto_core::signer_handle::{KeyPath, SignerHandle};
        let signer = crypto_core::signer_handle::LocalSigner::new(seed_bytes.clone());
        let pubkey_bytes = signer
            .derive_public(&KeyPath::bip84(2, 0))
            .await
            .expect("derive pubkey");
        let pk = gullbur_bitcoin::PublicKey::from_slice(&pubkey_bytes).expect("pubkey");
        let p2wpkh_script = gullbur_bitcoin::Address::p2wpkh(
            &gullbur_bitcoin::CompressedPublicKey(pk),
            gullbur_bitcoin::Network::Bitcoin,
        )
        .script_pubkey();

        let psbt = Psbt {
            unsigned_tx,
            inputs: vec![
                gullbur_bitcoin::psbt::Input {
                    witness_utxo: Some(TxOut {
                        value: Amount::from_sat(50000),
                        script_pubkey: p2wpkh_script.clone(),
                    }),
                    ..Default::default()
                },
                gullbur_bitcoin::psbt::Input {
                    witness_utxo: Some(TxOut {
                        value: Amount::from_sat(50000),
                        script_pubkey: p2wpkh_script,
                    }),
                    ..Default::default()
                },
            ],
            outputs: vec![Default::default()],
        };

        let psbt_bytes = psbt.serialize();

        // LTC's sign_transaction parses key_id as "hexseed@index".
        let key = wallet_plugin::KeyHandle {
            key_id: format!("{seed_hex}@0"),
            key_type: wallet_plugin::KeyType::Secp256k1,
            public_key: vec![],
        };
        let _ = key;

        let signed = plugin
            .sign_transaction_with(&psbt_bytes, &signer, 0, "litecoin")
            .await
            .expect("sign_transaction should succeed");

        let signed_psbt = Psbt::deserialize(&signed).expect("signed PSBT should deserialize");

        // Critical regression assertion: BOTH inputs must carry a partial sig.
        assert!(
            !signed_psbt.inputs[0].partial_sigs.is_empty(),
            "input[0] must have a partial sig"
        );
        assert!(
            !signed_psbt.inputs[1].partial_sigs.is_empty(),
            "input[1] must have a partial sig (multi-input regression) — was only signing inputs[0]"
        );

        // Both inputs must be signed by the SAME key (single account key).
        let key0: &gullbur_bitcoin::PublicKey = signed_psbt.inputs[0]
            .partial_sigs
            .keys()
            .next()
            .expect("input[0] pubkey");
        let key1: &gullbur_bitcoin::PublicKey = signed_psbt.inputs[1]
            .partial_sigs
            .keys()
            .next()
            .expect("input[1] pubkey");
        assert_eq!(
            key0, key1,
            "both inputs must be signed by the same account key"
        );
    }

    #[tokio::test]
    async fn test_sign_transaction_invalid_psbt() {
        let plugin = LtcPlugin::new();
        let seed_bytes = vec![0xdeu8; 32];
        let result = plugin
            .sign_transaction_with(
                b"not a valid PSBT",
                &crypto_core::signer_handle::LocalSigner::new(seed_bytes.to_vec()),
                0,
                "litecoin",
            )
            .await;
        assert!(result.is_err(), "passing garbage bytes should return Err");
    }

    #[tokio::test]
    async fn test_sign_transaction_p2pkh_legacy_input() {
        // Regression test for the P2PKH (legacy, m/n...) signing path.
        // create_account emits *legacy P2PKH* addresses for testnet, but sign_transaction
        // previously only handled P2WPKH (BIP-143). That mismatch made the plugin sign a
        // P2PKH UTXO with the wrong sighash algorithm, so any broadcast of a funded
        // legacy testnet address was rejected by the node. This test proves a P2PKH
        // witness_utxo now signs via the legacy (pre-segwit) signature hash.
        use gullbur_bitcoin::absolute::LockTime;
        use gullbur_bitcoin::psbt::Psbt;
        use gullbur_bitcoin::transaction::Version;
        use gullbur_bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let plugin = LtcPlugin::new();

        let seed_hex = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let seed_bytes = hex::decode(seed_hex).expect("test invariant");

        let unsigned_tx = gullbur_bitcoin::Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    gullbur_bitcoin::Txid::from_byte_array([1u8; 32]),
                    0,
                ),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90000),
                script_pubkey: ScriptBuf::from_bytes(vec![0u8; 25]),
            }],
        };

        // Legacy P2PKH script for the signer's key:
        // OP_DUP OP_HASH160 <hash160(pubkey)> OP_EQUALVERIFY OP_CHECKSIG
        use crypto_core::signer_handle::{KeyPath, SignerHandle};
        let signer = crypto_core::signer_handle::LocalSigner::new(seed_bytes.clone());
        let pubkey_bytes = signer
            .derive_public(&KeyPath::bip84(2, 0))
            .await
            .expect("derive pubkey");
        let pk = gullbur_bitcoin::PublicKey::from_slice(&pubkey_bytes).expect("pubkey");
        let compressed = gullbur_bitcoin::CompressedPublicKey(pk);
        let mut p2pkh_bytes = vec![0x76u8, 0xa9, 0x14];
        p2pkh_bytes.extend_from_slice(compressed.pubkey_hash().as_byte_array());
        p2pkh_bytes.push(0x88);
        p2pkh_bytes.push(0xac);
        let p2pkh_script = ScriptBuf::from_bytes(p2pkh_bytes);
        assert!(
            p2pkh_script.is_p2pkh(),
            "test invariant: script must be P2PKH"
        );

        let psbt = Psbt {
            unsigned_tx,
            inputs: vec![gullbur_bitcoin::psbt::Input {
                witness_utxo: Some(TxOut {
                    value: Amount::from_sat(50000),
                    script_pubkey: p2pkh_script,
                }),
                ..Default::default()
            }],
            outputs: vec![Default::default()],
        };

        let psbt_bytes = psbt.serialize();
        let signed = plugin
            .sign_transaction_with(&psbt_bytes, &signer, 0, "litecoin-testnet")
            .await
            .expect("sign_transaction should succeed on a P2PKH legacy input");

        let signed_psbt = Psbt::deserialize(&signed).expect("signed PSBT should deserialize");
        assert!(
            !signed_psbt.inputs[0].partial_sigs.is_empty(),
            "P2PKH input must carry a partial sig"
        );

        // Confirm the UTXO script we signed stayed P2PKH (not rewritten to a witness
        // program), proving the legacy sighash path was used for THIS script.
        assert!(
            signed_psbt.inputs[0]
                .witness_utxo
                .as_ref()
                .expect("witness_utxo preserved")
                .script_pubkey
                .is_p2pkh(),
            "signed input's UTXO script must remain P2PKH"
        );
    }

    /// F2: a handle that returns a corrupted signature must be rejected by the plugin.
    #[tokio::test]
    async fn sign_transaction_with_rejects_a_corrupt_signature() {
        use async_trait::async_trait;
        use crypto_core::signer_handle::{
            KeyPath, LocalSigner, Signature, SignerError, SignerHandle,
        };
        use gullbur_bitcoin::absolute::LockTime;
        use gullbur_bitcoin::psbt::Psbt;
        use gullbur_bitcoin::transaction::Version;
        use gullbur_bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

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
                sig.bytes[8] ^= 0xff;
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

        let plugin = LtcPlugin::new();
        let unsigned_tx = gullbur_bitcoin::Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::default(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90000),
                script_pubkey: ScriptBuf::from_bytes(vec![0u8; 25]),
            }],
        };
        let signer = CorruptSigner {
            inner: LocalSigner::new(vec![0xdeu8; 32]),
        };
        let pubkey_bytes = signer
            .derive_public(&KeyPath::bip84(2, 0))
            .await
            .expect("derive pubkey");
        let pk = gullbur_bitcoin::PublicKey::from_slice(&pubkey_bytes).expect("pubkey");
        let p2wpkh_script = gullbur_bitcoin::Address::p2wpkh(
            &gullbur_bitcoin::CompressedPublicKey(pk),
            gullbur_bitcoin::Network::Bitcoin,
        )
        .script_pubkey();
        let psbt = Psbt {
            unsigned_tx,
            inputs: vec![gullbur_bitcoin::psbt::Input {
                witness_utxo: Some(TxOut {
                    value: Amount::from_sat(50000),
                    script_pubkey: p2wpkh_script,
                }),
                ..Default::default()
            }],
            outputs: vec![Default::default()],
        };

        let err = plugin
            .sign_transaction_with(&psbt.serialize(), &signer, 0, "litecoin")
            .await
            .expect_err("a corrupted signature must be rejected");
        assert!(
            err.to_string().contains("does not verify"),
            "unexpected error: {err}"
        );
    }
    #[test]
    fn test_ltc_address_to_script_bech32_and_legacy() {
        // A P2WPKH witness program: script = OP_0 PUSH20 <hash>.
        let program = [0x42u8; 20];
        let addr = gullbur_bitcoin::bech32::encode_segwit_v0("ltc", &program).unwrap();
        let script = ltc_address_to_script(&addr, "litecoin").unwrap();
        let expected = {
            let mut v = vec![0x00u8, 0x14];
            v.extend_from_slice(&program);
            v
        };
        assert_eq!(script.as_bytes(), &expected[..]);

        // The same address on testnet is rejected (HRP ltc vs tltc).
        assert!(ltc_address_to_script(&addr, "litecoin-testnet4").is_err());
        // Bech32 on the wrong HRP network is rejected.
        let t_addr = gullbur_bitcoin::bech32::encode_segwit_v0("tltc", &program).unwrap();
        assert!(ltc_address_to_script(&t_addr, "litecoin-testnet4").is_ok());
        assert!(ltc_address_to_script(&t_addr, "litecoin").is_err());

        // Legacy P2PKH: version 0x30 mainnet / 0x6f testnet → 76 a9 14 <hash> 88 ac.
        let mut payload = vec![0x30u8];
        payload.extend_from_slice(&[0x11u8; 20]);
        let legacy = gullbur_bitcoin::base58::encode_check(&payload);
        let script = ltc_address_to_script(&legacy, "litecoin").unwrap();
        assert_eq!(script.as_bytes()[..3], [0x76, 0xa9, 0x14]);
        assert_eq!(script.as_bytes()[23..], [0x88, 0xac]);
        // Legacy prefix 0x30 is not valid on testnet.
        assert!(ltc_address_to_script(&legacy, "litecoin-testnet4").is_err());
    }

    #[test]
    fn test_ltc_build_transaction_rejects_bad_address_before_touching_the_network() {
        let plugin = LtcPlugin::new();
        let req = TxRequest {
            from: "not-an-address".into(),
            to: "ltc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".into(),
            amount: 1000,
            fee_rate: None,
            fee_level: None,
        };
        let err = futures::executor::block_on(plugin.build_transaction(&req, "litecoin"));
        assert!(
            matches!(err, Err(PluginError::InvalidAddress(_))),
            "got {err:?}"
        );
    }
    /// E6a compensating test: build and finalise a P2WPKH spend against fixed UTXOs (no node),
    /// then check the fee, the change, and that the finalised transaction carries a witness.
    #[tokio::test]
    async fn test_ltc_builds_and_finalises_against_fixed_utxos() {
        use crypto_core::signer_handle::{KeyPath, LocalSigner, SignerHandle};

        let signer = LocalSigner::new(vec![0x11u8; 64]);
        let pk_bytes = signer.derive_public(&KeyPath::bip84(2, 0)).await.unwrap();
        let pk = gullbur_bitcoin::PublicKey::from_slice(&pk_bytes).unwrap();
        let from_addr =
            ltc_p2wpkh_address(&gullbur_bitcoin::CompressedPublicKey(pk), "litecoin").unwrap();
        let from_script = ltc_address_to_script(&from_addr, "litecoin").unwrap();

        // Recipient: a second derived address on the same account.
        let pk2_bytes = signer.derive_public(&KeyPath::bip84(2, 1)).await.unwrap();
        let pk2 = gullbur_bitcoin::PublicKey::from_slice(&pk2_bytes).unwrap();
        let to_addr =
            ltc_p2wpkh_address(&gullbur_bitcoin::CompressedPublicKey(pk2), "litecoin").unwrap();
        let to_script = ltc_address_to_script(&to_addr, "litecoin").unwrap();

        let utxos = vec![crate::build::Utxo {
            txid: gullbur_bitcoin::Txid::from_byte_array([7u8; 32]),
            vout: 0,
            value: 200_000,
        }];
        let amount = 50_000u64;
        let selection = crate::build::select_coins(&utxos, amount, 1.0).unwrap();
        // vsize(1 in, 2 out) = 68 + 62 + 11 = 141 → fee 141 sat at 1 sat/vB
        assert_eq!(selection.fee_sats, 141);
        assert_eq!(selection.change_sats, 200_000 - amount - 141);

        let psbt = crate::build::build_unsigned_psbt(&from_script, &to_script, &selection, amount)
            .unwrap();
        let plugin = LtcPlugin::new();
        let signed = plugin
            .sign_transaction_with(&psbt, &signer, 0, "litecoin")
            .await
            .expect("sign the built PSBT");
        let raw = plugin
            .finalize_transaction(&signed, "litecoin")
            .await
            .expect("finalise into a broadcastable tx");
        let tx: gullbur_bitcoin::Transaction =
            gullbur_bitcoin::consensus::deserialize(&raw).unwrap();
        assert_eq!(tx.input.len(), 1);
        assert_eq!(
            tx.input[0].witness.len(),
            2,
            "P2WPKH witness must be [signature, pubkey]"
        );
        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].value.to_sat(), amount);
        assert_eq!(tx.output[0].script_pubkey, to_script);
        assert_eq!(tx.output[1].value.to_sat(), selection.change_sats);
        assert_eq!(tx.output[1].script_pubkey, from_script);
    }

    #[test]
    fn validate_address_rejects_wif_t_prefix_and_bad_versions() {
        let plugin = LtcPlugin::new();
        // Find a WIF-style version byte whose base58check encoding starts with 'T'.
        let mut found = None;
        for version in 0u8..=255 {
            let mut payload = vec![version];
            payload.extend_from_slice(&[0x11u8; 20]);
            let addr = gullbur_bitcoin::base58::encode_check(&payload);
            if addr.starts_with('T') {
                found = Some(addr);
                break;
            }
        }
        let addr = found.expect("a version byte encodes to a T… address");
        let ok = futures::executor::block_on(plugin.validate_address(&addr, "litecoin-testnet3"))
            .expect("validate");
        assert!(
            !ok,
            "WIF-prefixed T… string must be rejected as an LTC address"
        );

        // Wrong network/unknown version bytes also rejected.
        let mut payload = vec![0x6fu8];
        payload.extend_from_slice(&[0x22u8; 20]);
        let testnet_ok = gullbur_bitcoin::base58::encode_check(&payload);
        assert!(
            futures::executor::block_on(plugin.validate_address(&testnet_ok, "litecoin-testnet3"))
                .expect("validate")
        );
        assert!(
            !futures::executor::block_on(plugin.validate_address(&testnet_ok, "litecoin"))
                .expect("validate")
        );
    }

    #[test]
    fn ltc_fee_cap_and_dust_rules() {
        assert_eq!(
            crate::build::fee_for(1, 2, 1_000_000.0),
            crate::build::fee_for(1, 2, crate::build::MAX_FEE_RATE_SAT_VB)
        );
        let from = gullbur_bitcoin::ScriptBuf::from_bytes(vec![0x00, 0x14, 0x11, 0x22]);
        let to = from.clone();
        let sel = crate::build::Selection {
            inputs: vec![crate::build::Utxo {
                txid: gullbur_bitcoin::Txid::from_byte_array([1u8; 32]),
                vout: 0,
                value: 100_000,
            }],
            fee_sats: 200,
            change_sats: 99_000,
        };
        let err =
            crate::build::build_unsigned_psbt(&from, &to, &sel, crate::build::DUST_LIMIT_SATS - 1)
                .expect_err("dust amount must be rejected");
        assert!(matches!(err, crate::build::BuildError::Dust(_)));
    }
}
