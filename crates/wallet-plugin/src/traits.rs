use async_trait::async_trait;

use crate::error::PluginError;
use crate::types::{
    Account, Balance, Capability, FeeEstimate, MultisigSpec, NetworkSpec, PluginMetadata,
    TokenMetadata, TxRecord,
};

/// The core trait that every blockchain plugin must implement.
/// Methods are async so plugins can perform network I/O (RPC calls, etc.)
/// without blocking the async runtime.
#[async_trait]
pub trait WalletPlugin: Send + Sync {
    /// FPI (FOSS Plugin Interface) spec version this plugin conforms to.
    fn fpi_version(&self) -> &'static str {
        "0.1.0"
    }

    /// Plugin version in semver format.
    fn plugin_version(&self) -> &'static str {
        "0.1.0"
    }

    /// Unique identifier for this plugin (e.g. "bitcoin", "ethereum").
    fn id(&self) -> &'static str;

    /// Human-readable name for this plugin.
    fn name(&self) -> &'static str;

    /// Metadata for discovery and registry use.
    fn plugin_metadata(&self) -> PluginMetadata;

    /// Capabilities this plugin advertises.
    ///
    /// DERIVED, not hand-written. A chain may only advertise `Broadcast` — which in this wallet
    /// means "can take a send from address to txid" — if it actually constructs transactions. LTC, EVM and
    /// XMR could sign and relay but not build, and all three advertised Broadcast anyway, so the capability
    /// surface lied to every consumer of it. Plugins now declare exactly one thing: whether they build.
    fn capabilities(&self) -> Vec<Capability> {
        let mut caps = vec![
            Capability::AccountCreation,
            Capability::Signing,
            Capability::Balance,
            Capability::FeeEstimation,
            Capability::AddressValidation,
        ];
        if self.builds_transactions() {
            caps.push(Capability::Broadcast);
        }
        caps
    }

    /// Does this plugin construct transactions (coin selection, fee, change)?
    ///
    /// Default: no. Overriding this to `true` is the only way to advertise `Broadcast`, and a test must
    /// prove an override is truthful — a chain that claims it has to actually build.
    fn builds_transactions(&self) -> bool {
        false
    }

    /// Networks this plugin supports (mainnet + testnets).
    fn supported_networks(&self) -> &[NetworkSpec];

    /// Configure the SOCKS5 proxy used for outbound HTTP requests.
    ///
    /// `None` restores direct connections. Built-in HTTP plugins normalise the
    /// value (`socks5h://host:port`, remote DNS resolution) and build every
    /// subsequent `reqwest` client with it. Plugins without HTTP I/O (and
    /// external binary plugins, which manage their own transport) keep the
    /// default no-op.
    fn set_socks5_proxy(&self, _proxy: Option<String>) {}

    /// The SOCKS5 proxy URL currently configured on this plugin, if any.
    /// Default: `None` (direct / unsupported).
    fn socks5_proxy(&self) -> Option<String> {
        None
    }

    /// Whether this plugin serves its account and signing flow through a `SignerHandle`
    /// All four plugins now do; the vault never hands a plugin seed bytes.
    fn signs_through_handle(&self) -> bool {
        false
    }

    /// Handle-based account derivation: the signer derives the key and returns the
    /// public key; the plugin never sees the seed.
    async fn create_account_with(
        &self,
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _index: u32,
        _network: &str,
    ) -> Result<Account, PluginError> {
        Err(PluginError::Unsupported(
            "this plugin does not accept a signer handle".into(),
        ))
    }

    /// Handle-based transaction signing. The plugin computes the digest, asks the
    /// handle for a signature, and verifies what it got back (F2: the handle may refuse or lie).
    async fn sign_transaction_with(
        &self,
        _tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _account_index: u32,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unsupported(
            "this plugin does not accept a signer handle".into(),
        ))
    }

    /// Replace an unconfirmed transaction with a higher-fee version (RBF fee bump).
    ///
    /// The plugin decodes the finalized transaction, requires every input to
    /// signal replace-by-fee, rebuilds the transaction with the fee taken from a
    /// change output, and re-signs it through `signer`. Returns the replacement
    /// raw transaction bytes (not broadcast).
    ///
    /// Default: unsupported.
    async fn bump_fee(
        &self,
        _tx: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _account_index: u32,
        _network: &str,
        _new_fee_rate: Option<f64>,
    ) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unsupported(
            "fee bump not supported for this chain".into(),
        ))
    }

    /// Build an unsigned transaction for `request`: input selection, fee and change.
    ///
    /// Default: unsupported. Plugins opt in once they can construct a transaction
    /// (this is the seam that was missing entirely before 2026-11).
    async fn build_transaction(
        &self,
        _request: &crate::types::TxRequest,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unsupported(
            "transaction construction is not implemented for this chain".into(),
        ))
    }

    /// Read ERC-20 token metadata (`name`, `symbol`, `decimals`) from a token
    /// contract via read-only RPC calls. `token` is the contract address.
    ///
    /// Default: unsupported.
    async fn token_metadata(
        &self,
        _token: &str,
        _network: &str,
    ) -> Result<TokenMetadata, PluginError> {
        Err(PluginError::Unsupported(
            "token metadata is not supported for this chain".into(),
        ))
    }

    /// Read the raw (base-unit) token balance of `owner` as a decimal string.
    ///
    /// Default: unsupported.
    async fn token_balance(
        &self,
        _token: &str,
        _owner: &str,
        _network: &str,
    ) -> Result<String, PluginError> {
        Err(PluginError::Unsupported(
            "token balance is not supported for this chain".into(),
        ))
    }

    /// Build an unsigned transaction that calls `transfer(address,uint256)`
    /// on the token contract: `from` pays gas, `to` receives `amount` raw
    /// token units (decimal string), and the token contract's value is zero.
    ///
    /// The returned bytes have the same unsigned shape as `build_transaction`,
    /// so the existing `sign_transaction_with` / `finalize_transaction` path
    /// signs and finalises them unchanged.
    ///
    /// Default: unsupported.
    async fn build_token_transfer(
        &self,
        _token: &str,
        _from: &str,
        _to: &str,
        _amount: &str,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unsupported(
            "token transfers are not supported for this chain".into(),
        ))
    }

    /// Create a native SegWit (P2WSH) m-of-n multisig descriptor for `network`.
    ///
    /// `pubkeys` are compressed (33-byte) SEC1 public keys. Implementations
    /// canonicalize them (BIP-67 lexicographic order), build the witness script
    /// and return the P2WSH address.
    ///
    /// Default: unsupported.
    async fn create_multisig(
        &self,
        _network: &str,
        _m: u8,
        _pubkeys: Vec<Vec<u8>>,
    ) -> Result<MultisigSpec, PluginError> {
        Err(PluginError::Unsupported(
            "multisig is not supported for this chain".into(),
        ))
    }

    /// Build an unsigned PSBT v0 spending the multisig output described by
    /// `spec` to `to`, paying `amount` with a fixed `fee` in base units.
    ///
    /// The multisig address's UTXOs are selected to cover `amount + fee`;
    /// leftover change at or above the dust limit returns to `spec.address`.
    /// Inputs carry `witness_utxo`, `witness_script` and RBF sequences.
    ///
    /// Default: unsupported.
    async fn build_multisig_spend(
        &self,
        _spec: &MultisigSpec,
        _to: &str,
        _amount: u64,
        _fee: u64,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unsupported(
            "multisig is not supported for this chain".into(),
        ))
    }

    /// Partially sign a multisig PSBT with the key derived at `key_index`.
    ///
    /// The signature is added to each input's `partial_sigs` map only when the
    /// derived public key is part of that input's witness script; otherwise the
    /// call fails. Calling this sequentially for different key indices
    /// accumulates signatures until enough are present to finalize.
    ///
    /// Default: unsupported.
    async fn sign_multisig_psbt(
        &self,
        _psbt: &[u8],
        _signer: &dyn crypto_core::signer_handle::SignerHandle,
        _key_index: u32,
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unsupported(
            "multisig is not supported for this chain".into(),
        ))
    }

    /// Finalize a partially signed multisig PSBT into broadcastable raw
    /// transaction bytes.
    ///
    /// For each input, exactly `m` signatures are selected in witness-script
    /// public-key order and placed in the witness after the CHECKMULTISIG dummy
    /// element, followed by the witness script.
    ///
    /// Default: unsupported.
    async fn finalize_multisig_psbt(&self, _psbt: &[u8]) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Unsupported(
            "multisig is not supported for this chain".into(),
        ))
    }

    /// Read-only contract call (`eth_call` for EVM chains): call `to` with
    /// calldata `data` (hex, may be empty) and return the raw hex result.
    ///
    /// Default: unsupported.
    async fn eth_call(
        &self,
        _to: &str,
        _data: &str,
        _network: &str,
    ) -> Result<String, PluginError> {
        Err(PluginError::Unsupported(
            "contract calls are not supported for this chain".into(),
        ))
    }

    /// Finalise a signed transaction into broadcastable bytes.
    ///
    /// Default: pass through — an EVM signed transaction is already final. UTXO
    /// chains override this to extract the witness from a signed PSBT.
    async fn finalize_transaction(
        &self,
        signed: &[u8],
        _network: &str,
    ) -> Result<Vec<u8>, PluginError> {
        Ok(signed.to_vec())
    }

    /// Broadcast a signed transaction to the network.
    /// Returns the transaction ID (txid / hash).
    async fn broadcast_transaction(
        &self,
        signed_tx: &[u8],
        network: &str,
    ) -> Result<String, PluginError>;

    /// Get the balance of an account.
    async fn get_balance(&self, account: &Account, network: &str) -> Result<Balance, PluginError>;

    /// Get transaction history for an account.
    async fn get_transaction_history(
        &self,
        account: &Account,
        network: &str,
        limit: u32,
    ) -> Result<Vec<TxRecord>, PluginError>;

    /// Estimate the fee for a transaction.
    async fn estimate_fee(&self, tx: &[u8], network: &str) -> Result<FeeEstimate, PluginError>;

    /// Validate an address on the given network.
    async fn validate_address(&self, address: &str, network: &str) -> Result<bool, PluginError>;
}
