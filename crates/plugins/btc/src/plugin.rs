use async_trait::async_trait;
use std::sync::LazyLock;
use std::sync::RwLock;
use utxo_core::config::{ChainConfig, ScriptKind};
use utxo_core::esplora::EsploraClient;
use utxo_core::psbt_sign::signer_error;
use wallet_plugin::normalize_socks5_proxy;
use wallet_plugin::{
    Account, Balance, FeeEstimate, MultisigSpec, NetworkSpec, PluginError, PluginMetadata,
    TxRecord, TxRequest, WalletPlugin,
};

/// Bitcoin plugin for Gullbúr Enclave.
///
/// Implements [`WalletPlugin`] for P2WPKH (SegWit v0, BIP-84) accounts, PSBT signing,
/// and Esplora-backed balance/history/fee/broadcast. All network access can be routed
/// through a SOCKS5 proxy (e.g. Tor) via [`BtcPlugin::with_tor`] or
/// [`WalletPlugin::set_socks5_proxy`].
pub struct BtcPlugin {
    /// Optional SOCKS5 proxy URL (normalised to `socks5h://…`) used for all
    /// outbound HTTP requests. Interior-mutable so the vault's Tor toggle can
    /// reconfigure a registered plugin without rebuilding it.
    socks5_proxy: RwLock<Option<String>>,
}

fn btc_network_for(network: &str) -> Option<gullbur_bitcoin::Network> {
    match network {
        "bitcoin" => Some(gullbur_bitcoin::Network::Bitcoin),
        "bitcoin-testnet" => Some(gullbur_bitcoin::Network::Testnet4),
        "bitcoin-signet" => Some(gullbur_bitcoin::Network::Signet),
        "bitcoin-regtest" => Some(gullbur_bitcoin::Network::Regtest),
        _ => None,
    }
}

/// Bitcoin chain parameters for the shared UTXO-core implementation.
struct BtcChain;

impl ChainConfig for BtcChain {
    fn ticker(&self) -> &'static str {
        "BTC"
    }

    fn esplora_base_url(&self, network: &str) -> String {
        match network {
            "bitcoin" => "https://blockstream.info/api",
            "bitcoin-testnet" => "https://mempool.space/testnet4/api",
            "bitcoin-signet" => "https://mempool.space/signet/api",
            "bitcoin-regtest" => "https://mempool.space/testnet4/api",
            _ => "https://blockstream.info/api",
        }
        .to_string()
    }

    fn esplora_override_envs(&self) -> &'static [&'static str] {
        &["GULLBUR_BTC_ESPLORA_OVERRIDE", "GULLBUR_ESPLORA_OVERRIDE"]
    }

    fn coin_type(&self, network: &str) -> u32 {
        match btc_network_for(network) {
            Some(gullbur_bitcoin::Network::Bitcoin) => 0,
            _ => 1,
        }
    }

    fn address_to_script(
        &self,
        address: &str,
        network: &str,
    ) -> Result<gullbur_bitcoin::ScriptBuf, String> {
        use std::str::FromStr;
        let net =
            btc_network_for(network).ok_or_else(|| format!("unsupported network: {network}"))?;
        let addr = gullbur_bitcoin::Address::from_str(address)
            .map_err(|e| format!("{address}: {e}"))?
            .require_network(net)
            .map_err(|e| format!("{address}: {e}"))?;
        Ok(addr.script_pubkey())
    }

    fn change_script(
        &self,
        pubkey: &gullbur_bitcoin::CompressedPublicKey,
        network: &str,
    ) -> Result<gullbur_bitcoin::ScriptBuf, String> {
        let net =
            btc_network_for(network).ok_or_else(|| format!("unsupported network: {network}"))?;
        Ok(gullbur_bitcoin::Address::p2wpkh(pubkey, net).script_pubkey())
    }

    fn classify_signing_script(
        &self,
        index: usize,
        script: &gullbur_bitcoin::ScriptBuf,
        pubkey: &gullbur_bitcoin::CompressedPublicKey,
        _network: &str,
    ) -> Result<ScriptKind, String> {
        let expected = utxo_core::psbt_sign::p2wpkh_script_for_pubkey(pubkey);
        if script != &expected {
            return Err(format!(
                "PSBT input {index} witness UTXO scriptPubKey does not match this account's P2WPKH script"
            ));
        }
        Ok(ScriptKind::P2wpkh)
    }
}

impl BtcPlugin {
    /// Create a BTC plugin with no proxy (direct network access).
    pub fn new(socks5_proxy: Option<String>) -> Self {
        Self {
            socks5_proxy: RwLock::new(socks5_proxy.as_deref().and_then(normalize_socks5_proxy)),
        }
    }

    /// Create a BTC plugin that routes all requests through a local Tor SOCKS port.
    pub fn with_tor(socks_port: u16) -> Self {
        Self::new(Some(format!("socks5h://127.0.0.1:{socks_port}")))
    }

    fn proxy_url(&self) -> Option<String> {
        match self.socks5_proxy.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Build an HTTP client with the configured timeout and optional proxy.
    #[cfg(test)]
    fn build_client(&self) -> Result<reqwest::Client, reqwest::Error> {
        utxo_core::esplora::build_http_client(self.proxy_url().as_deref(), 30)
    }

    fn esplora(&self, network: &str) -> EsploraClient {
        EsploraClient::new(esplora_base(network), self.proxy_url())
    }
}

static BTC_NETWORKS: LazyLock<[NetworkSpec; 4]> = LazyLock::new(|| {
    [
        NetworkSpec {
            id: String::from("bitcoin"),
            name: String::from("Bitcoin"),
            symbol: String::from("BTC"),
            decimals: 8,
            is_testnet: false,
        },
        NetworkSpec {
            id: String::from("bitcoin-testnet"),
            name: String::from("Bitcoin Testnet"),
            symbol: String::from("tBTC"),
            decimals: 8,
            is_testnet: true,
        },
        NetworkSpec {
            id: String::from("bitcoin-signet"),
            name: String::from("Bitcoin Signet"),
            symbol: String::from("sBTC"),
            decimals: 8,
            is_testnet: true,
        },
        NetworkSpec {
            id: String::from("bitcoin-regtest"),
            name: String::from("Bitcoin Regtest"),
            symbol: String::from("BTC"),
            decimals: 8,
            is_testnet: true,
        },
    ]
});

/// Pure override resolution, kept separate from the environment for tests.
#[cfg(test)]
fn resolve_esplora_base(
    network: &str,
    btc_override: Option<&str>,
    legacy_override: Option<&str>,
) -> String {
    utxo_core::esplora::resolve_esplora_base(&BtcChain, network, &[btc_override, legacy_override])
}

/// Return the Esplora HTTP API base URL for the given Bitcoin network.
fn esplora_base(network: &str) -> String {
    utxo_core::esplora::esplora_base(&BtcChain, network)
}

#[async_trait]
impl WalletPlugin for BtcPlugin {
    fn id(&self) -> &'static str {
        "btc"
    }
    fn name(&self) -> &'static str {
        "Bitcoin"
    }
    fn supported_networks(&self) -> &[NetworkSpec] {
        &*BTC_NETWORKS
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
            description: "Bitcoin — P2WPKH (SegWit v0) via BIP-84, PSBT signing, Esplora-backed balance & history",
            author: "Gullbúr Enclave",
            homepage: "https://github.com/MarcusBrammeier/gullbur-enclave",
            repository: "https://github.com/MarcusBrammeier/gullbur-enclave",
            min_wallet_version: "0.1.0",
            tags: &["bitcoin", "btc", "segwit", "bip84", "psbt"],
        }
    }

    /// BTC is the one chain in this release that constructs transactions, so it is the one chain that
    /// advertises `Broadcast`. Everything else follows from this single flag.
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
        let btc_network = btc_network_for(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.into()))?;
        // BIP-84: m/84'/0'/0'/0/index (mainnet) or m/84'/1'/0'/0/index (testnet)
        let coin_type = BtcChain.coin_type(network);
        let key_path = crypto_core::signer_handle::KeyPath::bip84(coin_type, index);
        let pubkey_bytes = signer
            .derive_public(&key_path)
            .await
            .map_err(signer_error)?;
        let public_key = gullbur_bitcoin::PublicKey::from_slice(&pubkey_bytes).map_err(|e| {
            PluginError::Internal(format!("signer returned an invalid public key: {e}"))
        })?;
        let compressed = gullbur_bitcoin::CompressedPublicKey(public_key);
        let address = gullbur_bitcoin::Address::p2wpkh(&compressed, btc_network);

        Ok(Account {
            id: format!("btc-{network}-{index}"),
            network: network.into(),
            address: address.to_string(),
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
        if btc_network_for(network).is_none() {
            return Err(PluginError::UnsupportedNetwork(network.into()));
        }
        let key_path =
            crypto_core::signer_handle::KeyPath::bip84(BtcChain.coin_type(network), account_index);
        utxo_core::psbt_sign::sign_psbt(tx, signer, &key_path, network, &BtcChain).await
    }

    async fn bump_fee(
        &self,
        tx_bytes: &[u8],
        signer: &dyn crypto_core::signer_handle::SignerHandle,
        account_index: u32,
        network: &str,
        new_fee_rate: Option<f64>,
    ) -> Result<Vec<u8>, PluginError> {
        if btc_network_for(network).is_none() {
            return Err(PluginError::UnsupportedNetwork(network.into()));
        }
        let key_path =
            crypto_core::signer_handle::KeyPath::bip84(BtcChain.coin_type(network), account_index);
        let client = self.esplora(network);
        utxo_core::bump::bump_fee_with_config(
            &client,
            tx_bytes,
            signer,
            &key_path,
            network,
            new_fee_rate,
            &BtcChain,
        )
        .await
    }

    async fn build_transaction(
        &self,
        request: &TxRequest,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        if btc_network_for(network).is_none() {
            return Err(PluginError::UnsupportedNetwork(network.into()));
        }

        let from_script = BtcChain
            .address_to_script(&request.from, network)
            .map_err(PluginError::InvalidAddress)?;
        let to_script = BtcChain
            .address_to_script(&request.to, network)
            .map_err(PluginError::InvalidAddress)?;

        let amount = u64::try_from(request.amount)
            .map_err(|_| PluginError::Internal("amount exceeds satoshi range".into()))?;
        if amount == 0 {
            return Err(PluginError::Internal(
                "amount must be greater than zero".into(),
            ));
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
        if amount < crate::build::DUST_LIMIT_SATS {
            return Err(PluginError::Internal(format!(
                "amount {amount} sats is below the dust limit of {} sats",
                crate::build::DUST_LIMIT_SATS
            )));
        }

        let selection = crate::build::select_coins(&utxos, amount, rate)
            .map_err(|e| PluginError::Internal(e.to_string()))?;
        utxo_core::build::build_unsigned_psbt(&from_script, &to_script, &selection, amount)
            .map_err(|e| PluginError::Internal(e.to_string()))
    }

    async fn finalize_transaction(
        &self,
        signed: &[u8],
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        crate::build::finalize_psbt(signed).map_err(|e| PluginError::Internal(e.to_string()))
    }

    async fn create_multisig(
        &self,
        network: &str,
        m: u8,
        pubkeys: Vec<Vec<u8>>,
    ) -> Result<MultisigSpec, PluginError> {
        let btc_network = btc_network_for(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.into()))?;
        crate::build::create_multisig_spec(network, m, pubkeys, btc_network)
            .map_err(|e| PluginError::Internal(e.to_string()))
    }

    async fn build_multisig_spend(
        &self,
        spec: &MultisigSpec,
        to: &str,
        amount: u64,
        fee: u64,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        use std::str::FromStr;

        let btc_network = btc_network_for(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.into()))?;
        if spec.network != network {
            return Err(PluginError::Unsupported(format!(
                "multisig spec is for network {}, not {network}",
                spec.network
            )));
        }
        let to_addr = gullbur_bitcoin::Address::from_str(to)
            .map_err(|e| PluginError::InvalidAddress(format!("{to}: {e}")))?
            .require_network(btc_network)
            .map_err(|e| PluginError::InvalidAddress(format!("{to}: {e}")))?;

        let utxos = self.esplora(network).fetch_utxos(&spec.address).await?;
        crate::build::build_multisig_psbt(spec, btc_network, &to_addr, &utxos, amount, fee).map_err(
            |e| match e {
                crate::build::BuildError::Address(msg) => PluginError::InvalidAddress(msg),
                other => PluginError::Internal(other.to_string()),
            },
        )
    }

    async fn sign_multisig_psbt(
        &self,
        psbt: &[u8],
        signer: &dyn crypto_core::signer_handle::SignerHandle,
        key_index: u32,
        network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        use gullbur_bitcoin::psbt::Psbt;
        use gullbur_bitcoin::sighash::{EcdsaSighashType, SighashCache};

        let btc_network = btc_network_for(network)
            .ok_or_else(|| PluginError::UnsupportedNetwork(network.into()))?;
        let coin_type = BtcChain.coin_type(network);
        let key_path = crypto_core::signer_handle::KeyPath::bip84(coin_type, key_index);

        let pubkey_bytes = signer
            .derive_public(&key_path)
            .await
            .map_err(signer_error)?;
        if pubkey_bytes.len() != 33 {
            return Err(PluginError::SigningFailed(format!(
                "signer returned a {}-byte public key, expected a 33-byte compressed key",
                pubkey_bytes.len()
            )));
        }
        let public_key = gullbur_bitcoin::PublicKey::from_slice(&pubkey_bytes).map_err(|e| {
            PluginError::Internal(format!("signer returned an invalid public key: {e}"))
        })?;

        let mut psbt = Psbt::deserialize(psbt)
            .map_err(|e| PluginError::Internal(format!("PSBT parse error: {e}")))?;
        if psbt.inputs.is_empty() {
            return Err(PluginError::Internal("PSBT has no inputs".into()));
        }

        let sighash_type = EcdsaSighashType::All;
        let mut sighasher = SighashCache::new(&psbt.unsigned_tx);
        for i in 0..psbt.inputs.len() {
            let witness_script = psbt.inputs[i].witness_script.clone().ok_or_else(|| {
                PluginError::SigningFailed(format!("PSBT input {i} is missing its witness script"))
            })?;
            let (_, script_pubkeys) = crate::build::parse_multisig_witness_script(&witness_script)
                .map_err(|e| {
                    PluginError::SigningFailed(format!("input {i} witness script: {e}"))
                })?;
            if !script_pubkeys
                .iter()
                .any(|pk| pk.as_slice() == pubkey_bytes.as_slice())
            {
                return Err(PluginError::SigningFailed(format!(
                    "key index {key_index} is not part of the multisig script for input {i}"
                )));
            }
            let utxo = psbt.inputs[i].witness_utxo.as_ref().ok_or_else(|| {
                PluginError::SigningFailed(format!("PSBT input {i} is missing its witness UTXO"))
            })?;
            // Verify the claimed prevout really is the P2WSH output committing
            // to this witness script (prevouts cannot be substituted).
            let expected_script = crate::build::p2wsh_script_pubkey(&witness_script);
            if utxo.script_pubkey != expected_script {
                return Err(PluginError::SigningFailed(format!(
                    "PSBT input {i} witness UTXO scriptPubKey does not match the P2WSH script of its witness script"
                )));
            }
            let value = utxo.value;
            let sighash = sighasher
                .segwit_signature_hash(i, &witness_script, value, sighash_type)
                .map_err(|e| {
                    PluginError::Internal(format!("sighash compute error for input {i}: {e}"))
                })?;
            let digest: [u8; 32] = *sighash.as_ref();

            let signature = signer
                .sign(&key_path, &digest)
                .await
                .map_err(signer_error)?;
            if signature.bytes.len() != 64 {
                return Err(PluginError::Internal(format!(
                    "signer returned a {}-byte signature, expected 64",
                    signature.bytes.len()
                )));
            }
            let mut compact = [0u8; 64];
            compact.copy_from_slice(&signature.bytes);
            let der = gullbur_bitcoin::ecdsa::compact_to_der_low_s(&compact).map_err(|e| {
                PluginError::Internal(format!("signer returned an invalid signature: {e}"))
            })?;
            if !gullbur_bitcoin::ecdsa::verify_digest(&public_key, &digest, &der) {
                return Err(PluginError::SigningFailed(format!(
                    "signer returned a signature that does not verify for input {i}"
                )));
            }
            let mut sig_bytes = der;
            sig_bytes.push(sighash_type.to_u32() as u8);
            let bitcoin_sig = gullbur_bitcoin::ecdsa::Signature::from_slice(&sig_bytes)
                .map_err(|e| PluginError::Internal(format!("signature conversion error: {e}")))?;
            psbt.inputs[i].partial_sigs.insert(public_key, bitcoin_sig);
        }
        let _ = btc_network;
        Ok(psbt.serialize())
    }

    async fn finalize_multisig_psbt(&self, psbt: &[u8]) -> Result<Vec<u8>, PluginError> {
        crate::build::finalize_multisig_psbt(psbt).map_err(|e| PluginError::Internal(e.to_string()))
    }

    async fn broadcast_transaction(&self, tx: &[u8], network: &str) -> Result<String, PluginError> {
        self.esplora(network).broadcast(tx).await
    }

    async fn get_balance(&self, account: &Account, network: &str) -> Result<Balance, PluginError> {
        self.esplora(network)
            .get_balance(&account.address, "BTC")
            .await
    }

    async fn get_transaction_history(
        &self,
        account: &Account,
        network: &str,
        limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError> {
        self.esplora(network)
            .get_transaction_history(&account.address, limit)
            .await
    }

    async fn estimate_fee(&self, _t: &[u8], network: &str) -> Result<FeeEstimate, PluginError> {
        self.esplora(network).estimate_fee_map().await
    }

    async fn validate_address(&self, addr: &str, network: &str) -> Result<bool, PluginError> {
        // Full address validation via gullbur-bitcoin: bech32 checksum,
        // Base58Check for legacy, and network match. A parse failure is always
        // `false` — there is no prefix-only fallback (which would accept
        // "bc1garbage" or a bare "1").
        use gullbur_bitcoin::address::NetworkUnchecked;
        let Ok(unchecked) = addr.parse::<gullbur_bitcoin::Address<NetworkUnchecked>>() else {
            return Ok(false);
        };
        let expected = match btc_network_for(network) {
            Some(net) => net,
            None => return Ok(false),
        };
        Ok(unchecked.require_network(expected).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_plugin::WalletPlugin;

    #[test]
    fn test_plugin_id_and_name() {
        let plugin = BtcPlugin::new(None);
        assert_eq!(plugin.id(), "btc");
        assert_eq!(plugin.name(), "Bitcoin");
    }

    #[test]
    fn test_proxy_defaults_to_none_and_normalises_socks5h() {
        let plugin = BtcPlugin::new(None);
        assert!(plugin.socks5_proxy().is_none());
        assert!(plugin.build_client().is_ok());

        plugin.set_socks5_proxy(Some("127.0.0.1:9050".into()));
        assert_eq!(
            plugin.socks5_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9050")
        );
        assert!(
            plugin.build_client().is_ok(),
            "reqwest must accept the socks5h proxy URL"
        );

        plugin.set_socks5_proxy(None);
        assert!(plugin.socks5_proxy().is_none());
    }

    /// Proves the reqwest client actually dials the SOCKS5 proxy (not the
    /// target directly): a minimal fake SOCKS5 server records the CONNECT
    /// destination and refuses the tunnel, so the request fails after the
    /// proxy handshake. No real Tor daemon required.
    #[tokio::test]
    async fn client_routes_http_through_configured_socks5_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake socks server");
        let port = listener.local_addr().expect("addr").port();
        let seen_target = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let seen_clone = std::sync::Arc::clone(&seen_target);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [0x05, 0x01, 0x00], "SOCKS5 no-auth greeting");
            stream
                .write_all(&[0x05, 0x00])
                .await
                .expect("greeting reply");
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).await.expect("request head");
            assert_eq!(head[0], 0x05, "SOCKS version");
            assert_eq!(head[1], 0x01, "CONNECT command");
            let target = match head[3] {
                0x03 => {
                    let len = stream.read_u8().await.expect("domain length") as usize;
                    let mut host = vec![0u8; len];
                    stream.read_exact(&mut host).await.expect("domain");
                    String::from_utf8_lossy(&host).to_string()
                }
                0x01 => {
                    let mut ip = [0u8; 4];
                    stream.read_exact(&mut ip).await.expect("ipv4");
                    std::net::Ipv4Addr::from(ip).to_string()
                }
                other => panic!("unexpected SOCKS ATYP {other}"),
            };
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes).await.expect("port");
            *seen_clone.lock().expect("lock") =
                format!("{target}:{}", u16::from_be_bytes(port_bytes));
            // General SOCKS failure: the request must fail, but only after
            // reaching the proxy proves the client used it.
            stream
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .expect("failure reply");
        });

        let plugin = BtcPlugin::new(Some(format!("127.0.0.1:{port}")));
        let expected_proxy = format!("socks5h://127.0.0.1:{port}");
        assert_eq!(
            plugin.socks5_proxy().as_deref(),
            Some(expected_proxy.as_str())
        );
        let client = plugin.build_client().expect("client with proxy");
        let result = client
            .get("http://esplora.invalid/fee-estimates")
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await;
        assert!(result.is_err(), "fake proxy refuses the tunnel");
        server.await.expect("fake socks server task");
        assert_eq!(
            *seen_target.lock().expect("lock"),
            "esplora.invalid:80",
            "the client must hand the hostname to the SOCKS5 proxy (socks5h remote DNS)"
        );
    }

    #[test]
    fn test_resolve_esplora_base_precedence() {
        // GULLBUR_BTC_ESPLORA_OVERRIDE wins over the legacy override.
        assert_eq!(
            resolve_esplora_base(
                "bitcoin-testnet",
                Some("http://127.0.0.1:3001"),
                Some("http://127.0.0.1:9999")
            ),
            "http://127.0.0.1:3001"
        );
        // Legacy GULLBUR_ESPLORA_OVERRIDE still works for existing tests.
        assert_eq!(
            resolve_esplora_base("bitcoin-testnet", None, Some("http://127.0.0.1:9999")),
            "http://127.0.0.1:9999"
        );
        // Empty overrides fall through to the network map.
        assert_eq!(
            resolve_esplora_base("bitcoin-testnet", Some(""), Some("")),
            "https://mempool.space/testnet4/api"
        );
        assert_eq!(
            resolve_esplora_base("bitcoin", None, None),
            "https://blockstream.info/api"
        );
    }

    #[test]
    fn test_supported_networks_count() {
        let plugin = BtcPlugin::new(None);
        assert_eq!(plugin.supported_networks().len(), 4);
    }

    #[test]
    fn test_supported_networks_data() {
        let plugin = BtcPlugin::new(None);
        let networks = plugin.supported_networks();
        let first = &networks[0];
        assert_eq!(first.id, "bitcoin");
        assert_eq!(first.symbol, "BTC");
        assert_eq!(first.decimals, 8);
        assert!(!first.is_testnet);
    }

    #[test]
    fn test_bitcoin_regtest_network_spec() {
        let plugin = BtcPlugin::new(None);
        let regtest = plugin
            .supported_networks()
            .iter()
            .find(|spec| spec.id == "bitcoin-regtest")
            .expect("bitcoin-regtest must be advertised");
        assert_eq!(regtest.name, "Bitcoin Regtest");
        assert_eq!(regtest.symbol, "BTC");
        assert_eq!(regtest.decimals, 8);
        assert!(regtest.is_testnet);
    }

    #[tokio::test]
    async fn test_bitcoin_regtest_derives_bcrt_address() {
        let plugin = BtcPlugin::new(None);
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new(vec![0x42u8; 64]),
                0,
                "bitcoin-regtest",
            )
            .await
            .expect("regtest account derivation");
        assert_eq!(account.network, "bitcoin-regtest");
        assert_eq!(account.id, "btc-bitcoin-regtest-0");
        assert!(
            account.address.starts_with("bcrt1q"),
            "regtest P2WPKH address must use the bcrt hrp, got {}",
            account.address
        );
        assert!(
            plugin
                .validate_address(&account.address, "bitcoin-regtest")
                .await
                .expect("validate_address"),
            "derived regtest address must validate on bitcoin-regtest"
        );
        assert!(
            !plugin
                .validate_address(&account.address, "bitcoin-testnet")
                .await
                .expect("validate_address"),
            "bcrt address must not validate on bitcoin-testnet"
        );
    }

    #[tokio::test]
    async fn test_validate_address_valid() {
        let plugin = BtcPlugin::new(None);
        let result = plugin
            .validate_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "bitcoin")
            .await;
        assert!(result.expect("test invariant"));
    }

    #[tokio::test]
    async fn validate_address_rejects_prefix_only_garbage() {
        let plugin = BtcPlugin::new(None);
        for (bad, net) in [
            ("1", "bitcoin"),
            ("bc1garbage", "bitcoin"),
            ("3notbase58", "bitcoin"),
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", "bitcoin"),
            ("tb1garbage", "bitcoin-testnet"),
        ] {
            assert!(
                !plugin
                    .validate_address(bad, net)
                    .await
                    .expect("validate should return bool"),
                "{bad} must be rejected on {net}"
            );
        }
    }

    #[test]
    fn signet_esplora_uses_mempool_signet_endpoint() {
        assert_eq!(
            resolve_esplora_base("bitcoin-signet", None, None),
            "https://mempool.space/signet/api"
        );
    }

    #[tokio::test]
    async fn test_validate_address_invalid() {
        let plugin = BtcPlugin::new(None);
        let result = plugin.validate_address("not-an-address", "bitcoin").await;
        assert!(!result.expect("test invariant"));
    }

    #[tokio::test]
    async fn test_validate_address_testnet() {
        let plugin = BtcPlugin::new(None);
        let result = plugin
            .validate_address(
                "tb1q7f5gpwcjvspelyu8sj9jlvt40wjlk93t4heqgk",
                "bitcoin-testnet",
            )
            .await;
        assert!(
            result.expect("test invariant"),
            "testnet bech32 address should be valid"
        );
    }

    #[tokio::test]
    async fn test_validate_address_mainnet_rejects_testnet() {
        let plugin = BtcPlugin::new(None);
        let result = plugin
            .validate_address("tb1q7f5gpwcjvspelyu8sj9jlvt40wjlk93t4heqgk", "bitcoin")
            .await;
        assert!(
            !result.expect("test invariant"),
            "testnet address should be rejected on mainnet"
        );
    }

    #[tokio::test]
    async fn test_create_account_returns_account() {
        let plugin = BtcPlugin::new(None);
        let account = plugin
            .create_account_with(
                &crypto_core::signer_handle::LocalSigner::new([0xaa; 32].to_vec()),
                0,
                "bitcoin-testnet",
            )
            .await
            .expect("test invariant");
        eprintln!("BTC_TESTNET_ADDR:{}", account.address);
        assert_eq!(account.network, "bitcoin-testnet");
        assert!(account.id.starts_with("btc-bitcoin-testnet-"));
        assert!(account.address.starts_with("tb1q") || account.address.starts_with("bc1q"));
        assert_eq!(account.index, 0, "account must carry its derivation index");
    }

    /// Regression: distinct account indices MUST yield distinct addresses.
    /// A wallet bug once computed nextIndex wrong so the 3rd+ account reused
    /// index 1; this guards the backend uniqueness invariant.
    #[tokio::test]
    async fn test_distinct_indices_yield_distinct_addresses() {
        let plugin = BtcPlugin::new(None);
        let seed = [0x42u8; 32];
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for idx in 0..8u32 {
            let account = plugin
                .create_account_with(
                    &crypto_core::signer_handle::LocalSigner::new(seed.to_vec()),
                    idx,
                    "bitcoin-testnet",
                )
                .await
                .expect("test invariant");
            assert_eq!(account.index, idx);
            assert!(
                seen.insert(account.address.clone()),
                "address for index {idx} collided with an earlier account"
            );
        }
        assert_eq!(seen.len(), 8, "all 8 accounts must have unique addresses");
    }

    #[tokio::test]
    async fn test_create_multisig_from_signer_keys() {
        let plugin = BtcPlugin::new(None);
        let signer = crypto_core::signer_handle::LocalSigner::new(vec![0x42u8; 64]);
        let key_path0 = crypto_core::signer_handle::KeyPath::bip84(1, 0);
        let key_path1 = crypto_core::signer_handle::KeyPath::bip84(1, 1);
        let pk0 = crypto_core::signer_handle::SignerHandle::derive_public(&signer, &key_path0)
            .await
            .expect("derived key 0");
        let pk1 = crypto_core::signer_handle::SignerHandle::derive_public(&signer, &key_path1)
            .await
            .expect("derived key 1");
        assert_ne!(pk0, pk1);

        let spec = plugin
            .create_multisig("bitcoin-regtest", 2, vec![pk1.clone(), pk0.clone()])
            .await
            .expect("2-of-2 spec");
        let mut sorted = vec![pk0.clone(), pk1.clone()];
        sorted.sort();
        assert_eq!(spec.pubkeys, sorted);
        assert_eq!(spec.m, 2);
        assert_eq!(spec.n, 2);
        assert!(spec.address.starts_with("bcrt1q"));
        assert_eq!(spec.address.len(), 64);
        assert_eq!(spec.witness_script.len(), 71);
        assert_eq!(spec.witness_script[0], 0x52);
        assert_eq!(spec.witness_script[70], 0xae);

        // 1-of-2 encoding uses OP_2 for n.
        let one_of_two = plugin
            .create_multisig("bitcoin-regtest", 1, vec![pk0.clone(), pk1.clone()])
            .await
            .expect("1-of-2 spec");
        assert_eq!(one_of_two.witness_script[0], 0x51);
        assert_eq!(
            one_of_two.witness_script[one_of_two.witness_script.len() - 2],
            0x52
        );

        // Parameter validation.
        assert!(
            plugin
                .create_multisig("bitcoin-regtest", 0, vec![pk0.clone(), pk1.clone()])
                .await
                .is_err()
        );
        assert!(
            plugin
                .create_multisig("bitcoin-regtest", 3, vec![pk0.clone(), pk1.clone()])
                .await
                .is_err()
        );
        assert!(
            plugin
                .create_multisig("bitcoin-regtest", 1, vec![vec![0u8; 33]])
                .await
                .is_err()
        );
        assert!(matches!(
            plugin.create_multisig("not-a-network", 1, vec![pk0]).await,
            Err(PluginError::UnsupportedNetwork(_))
        ));
    }

    #[tokio::test]
    async fn test_sign_transaction_with_test_key() {
        use gullbur_bitcoin::absolute::LockTime;
        use gullbur_bitcoin::psbt::Psbt;
        use gullbur_bitcoin::transaction::Version;
        use gullbur_bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let plugin = BtcPlugin::new(None);

        // Create a minimal transaction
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
                value: Amount::from_sat(10000),
                script_pubkey: ScriptBuf::from_bytes(vec![0u8; 22]),
            }],
        };

        // Build a PSBT with a witness UTXO paying the signer's real P2WPKH script.
        use crypto_core::signer_handle::{KeyPath, SignerHandle};
        let seed_bytes = vec![0xdeu8; 32];
        let signer = crypto_core::signer_handle::LocalSigner::new(seed_bytes.clone());
        let pubkey_bytes = signer
            .derive_public(&KeyPath::bip84(0, 0))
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

        let psbt_bytes = psbt.serialize();

        let signed = plugin
            .sign_transaction_with(&psbt_bytes, &signer, 0, "bitcoin")
            .await
            .expect("sign_transaction should succeed");

        // Deserialize the signed PSBT and verify it has a partial signature
        let signed_psbt = Psbt::deserialize(&signed).expect("signed PSBT should deserialize");
        assert!(
            !signed_psbt.inputs[0].partial_sigs.is_empty(),
            "partial_sigs should contain at least one signature"
        );
    }

    #[tokio::test]
    async fn test_sign_transaction_multi_input_all_inputs_signed() {
        // Validates the fix: sign_transaction must loop over EVERY input and
        // produce a partial sig for each — not just inputs[0]. Regression test
        // for the "multi-input PSBT only signed first input" bug.
        use gullbur_bitcoin::absolute::LockTime;
        use gullbur_bitcoin::psbt::Psbt;
        use gullbur_bitcoin::transaction::Version;
        use gullbur_bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let plugin = BtcPlugin::new(None);

        // Deterministic 32-byte seed so derivation is stable.
        let seed_hex = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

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

        // Same real P2WPKH script for both inputs (derived from the signer key).
        use crypto_core::signer_handle::{KeyPath, SignerHandle};
        let seed_bytes = hex::decode(seed_hex).expect("test invariant");
        let signer = crypto_core::signer_handle::LocalSigner::new(seed_bytes.clone());
        let pubkey_bytes = signer
            .derive_public(&KeyPath::bip84(0, 0))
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
        let key = wallet_plugin::KeyHandle {
            key_id: seed_hex.into(),
            key_type: wallet_plugin::KeyType::Secp256k1,
            public_key: vec![],
        };
        let _ = key;

        let signed = plugin
            .sign_transaction_with(&psbt_bytes, &signer, 0, "bitcoin")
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
            "input[1] must have a partial sig (multi-input regressions) — was only signing inputs[0]"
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
        let plugin = BtcPlugin::new(None);
        let seed_bytes = vec![0xdeu8; 32];
        let result = plugin
            .sign_transaction_with(
                b"not a valid PSBT",
                &crypto_core::signer_handle::LocalSigner::new(seed_bytes.to_vec()),
                0,
                "bitcoin",
            )
            .await;
        assert!(result.is_err(), "passing garbage bytes should return Err");
    }

    /// F2: the plugin must verify what the signer handle returns. A handle that derives the
    /// right public key but hands back a corrupted signature must be rejected, not inserted.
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
                sig.bytes[8] ^= 0xff; // same length, wrong signature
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

        let plugin = BtcPlugin::new(None);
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
                value: Amount::from_sat(10000),
                script_pubkey: ScriptBuf::from_bytes(vec![0u8; 22]),
            }],
        };
        let signer = CorruptSigner {
            inner: LocalSigner::new(vec![0xdeu8; 32]),
        };
        let pubkey_bytes = signer
            .derive_public(&KeyPath::bip84(0, 0))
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
            .sign_transaction_with(&psbt.serialize(), &signer, 0, "bitcoin")
            .await
            .expect_err("a corrupted signature must be rejected, not inserted");
        assert!(
            err.to_string().contains("does not verify"),
            "unexpected error: {err}"
        );
    }
}
