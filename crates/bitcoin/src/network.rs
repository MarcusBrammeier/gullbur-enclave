//! Network identifiers and address encoding parameters (Bitcoin and Litecoin).

/// Mainnet vs test-network family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkKind {
    /// Mainnet.
    Main,
    /// Any test network (testnet, testnet4, signet, regtest, Litecoin testnet).
    Test,
}

impl NetworkKind {
    /// True for mainnet.
    pub const fn is_mainnet(self) -> bool {
        matches!(self, Self::Main)
    }
}

/// Bitcoin network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Network {
    /// Bitcoin mainnet.
    Bitcoin,
    /// Bitcoin testnet (testnet3).
    Testnet,
    /// Bitcoin testnet4.
    Testnet4,
    /// Bitcoin signet.
    Signet,
    /// Bitcoin regtest.
    Regtest,
}

impl Network {
    /// Mainnet/test family of this network.
    pub const fn kind(self) -> NetworkKind {
        match self {
            Self::Bitcoin => NetworkKind::Main,
            Self::Testnet | Self::Testnet4 | Self::Signet | Self::Regtest => NetworkKind::Test,
        }
    }

    /// True for mainnet.
    pub const fn is_mainnet(self) -> bool {
        matches!(self.kind(), NetworkKind::Main)
    }

    /// Bech32 human-readable part for segwit addresses.
    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Bitcoin => "bc",
            Self::Testnet | Self::Testnet4 | Self::Signet => "tb",
            Self::Regtest => "bcrt",
        }
    }

    /// Base58Check version byte for P2PKH addresses.
    pub const fn p2pkh_prefix(self) -> u8 {
        match self {
            Self::Bitcoin => 0x00,
            Self::Testnet | Self::Testnet4 | Self::Signet | Self::Regtest => 0x6f,
        }
    }

    /// Base58Check version byte for P2SH addresses.
    pub const fn p2sh_prefix(self) -> u8 {
        match self {
            Self::Bitcoin => 0x05,
            Self::Testnet | Self::Testnet4 | Self::Signet | Self::Regtest => 0xc4,
        }
    }

    /// Address encoding parameters for this network.
    pub const fn params(self) -> AddressParams {
        match self {
            Self::Bitcoin => AddressParams::BITCOIN,
            Self::Testnet => AddressParams::BITCOIN_TESTNET,
            Self::Testnet4 => AddressParams::BITCOIN_TESTNET4,
            Self::Signet => AddressParams::BITCOIN_SIGNET,
            Self::Regtest => AddressParams::BITCOIN_REGTEST,
        }
    }
}

impl From<Network> for NetworkKind {
    fn from(network: Network) -> Self {
        network.kind()
    }
}

/// Address encoding parameters (bech32 HRP and Base58Check version bytes).
///
/// Covers Bitcoin's five [`Network`] variants and Litecoin mainnet/testnet,
/// which share BIP-32/BIP-84 key derivation and P2WPKH witness layout but use
/// different address prefixes and HRPs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressParams {
    /// Human-readable network name used in error messages.
    pub name: &'static str,
    /// Bech32 HRP for segwit v0 addresses.
    pub hrp: &'static str,
    /// Base58Check version byte for P2PKH addresses.
    pub p2pkh_prefix: u8,
    /// Base58Check version byte for P2SH addresses used when encoding.
    pub p2sh_prefix: u8,
    /// Optional additional accepted P2SH prefix when decoding (LTC testnet is
    /// seen with both 0x3a, the Litecoin prefix, and 0xc4, the Bitcoin-testnet
    /// prefix, in the wild).
    pub p2sh_prefix_alt: Option<u8>,
    /// Mainnet/test family.
    pub kind: NetworkKind,
}

impl AddressParams {
    /// Bitcoin mainnet: P2PKH `0x00` (`1…`), P2SH `0x05` (`3…`), HRP `bc`.
    pub const BITCOIN: Self = Self {
        name: "bitcoin",
        hrp: "bc",
        p2pkh_prefix: 0x00,
        p2sh_prefix: 0x05,
        p2sh_prefix_alt: None,
        kind: NetworkKind::Main,
    };

    /// Bitcoin testnet (testnet3): P2PKH `0x6f` (`m`/`n…`), P2SH `0xc4` (`2…`), HRP `tb`.
    pub const BITCOIN_TESTNET: Self = Self {
        name: "bitcoin-testnet",
        hrp: "tb",
        p2pkh_prefix: 0x6f,
        p2sh_prefix: 0xc4,
        p2sh_prefix_alt: None,
        kind: NetworkKind::Test,
    };

    /// Bitcoin testnet4: same prefixes/HRP as testnet3.
    pub const BITCOIN_TESTNET4: Self = Self {
        name: "bitcoin-testnet4",
        hrp: "tb",
        p2pkh_prefix: 0x6f,
        p2sh_prefix: 0xc4,
        p2sh_prefix_alt: None,
        kind: NetworkKind::Test,
    };

    /// Bitcoin signet: same prefixes/HRP as testnet3.
    pub const BITCOIN_SIGNET: Self = Self {
        name: "bitcoin-signet",
        hrp: "tb",
        p2pkh_prefix: 0x6f,
        p2sh_prefix: 0xc4,
        p2sh_prefix_alt: None,
        kind: NetworkKind::Test,
    };

    /// Bitcoin regtest: P2PKH `0x6f`, P2SH `0xc4`, HRP `bcrt`.
    pub const BITCOIN_REGTEST: Self = Self {
        name: "bitcoin-regtest",
        hrp: "bcrt",
        p2pkh_prefix: 0x6f,
        p2sh_prefix: 0xc4,
        p2sh_prefix_alt: None,
        kind: NetworkKind::Test,
    };

    /// Litecoin mainnet: P2PKH `0x30` (`L…`), P2SH `0x32` (`M…`), HRP `ltc`.
    pub const LITECOIN: Self = Self {
        name: "litecoin",
        hrp: "ltc",
        p2pkh_prefix: 0x30,
        p2sh_prefix: 0x32,
        p2sh_prefix_alt: None,
        kind: NetworkKind::Main,
    };

    /// Litecoin testnet: P2PKH `0x6f` (`m`/`n…`), P2SH `0x3a` (`Q…`; the
    /// legacy Bitcoin-testnet `0xc4` is also accepted on decode), HRP `tltc`.
    pub const LITECOIN_TESTNET: Self = Self {
        name: "litecoin-testnet",
        hrp: "tltc",
        p2pkh_prefix: 0x6f,
        p2sh_prefix: 0x3a,
        p2sh_prefix_alt: Some(0xc4),
        kind: NetworkKind::Test,
    };

    /// Litecoin testnet4 uses the same parameters as Litecoin testnet.
    pub const LITECOIN_TESTNET4: Self = Self::LITECOIN_TESTNET;

    /// Parameters for a Bitcoin network.
    pub const fn for_network(network: Network) -> Self {
        network.params()
    }
}

impl From<Network> for AddressParams {
    fn from(network: Network) -> Self {
        network.params()
    }
}

impl From<&AddressParams> for AddressParams {
    fn from(params: &AddressParams) -> Self {
        *params
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitcoin_network_prefixes_and_hrps() {
        assert_eq!(Network::Bitcoin.hrp(), "bc");
        assert_eq!(Network::Bitcoin.p2pkh_prefix(), 0x00);
        assert_eq!(Network::Bitcoin.p2sh_prefix(), 0x05);
        assert!(Network::Bitcoin.is_mainnet());
        assert_eq!(Network::Bitcoin.kind(), NetworkKind::Main);

        for test in [
            Network::Testnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            assert_eq!(test.p2pkh_prefix(), 0x6f);
            assert_eq!(test.p2sh_prefix(), 0xc4);
            assert!(!test.is_mainnet());
            assert_eq!(test.kind(), NetworkKind::Test);
        }
        assert_eq!(Network::Testnet.hrp(), "tb");
        assert_eq!(Network::Testnet4.hrp(), "tb");
        assert_eq!(Network::Signet.hrp(), "tb");
        assert_eq!(Network::Regtest.hrp(), "bcrt");
    }

    #[test]
    fn litecoin_params() {
        assert_eq!(AddressParams::LITECOIN.hrp, "ltc");
        assert_eq!(AddressParams::LITECOIN.p2pkh_prefix, 0x30);
        assert_eq!(AddressParams::LITECOIN.p2sh_prefix, 0x32);
        assert!(AddressParams::LITECOIN.kind.is_mainnet());

        assert_eq!(AddressParams::LITECOIN_TESTNET.hrp, "tltc");
        assert_eq!(AddressParams::LITECOIN_TESTNET.p2pkh_prefix, 0x6f);
        assert_eq!(AddressParams::LITECOIN_TESTNET.p2sh_prefix, 0x3a);
        assert_eq!(AddressParams::LITECOIN_TESTNET.p2sh_prefix_alt, Some(0xc4));
        assert!(!AddressParams::LITECOIN_TESTNET.kind.is_mainnet());
    }

    #[test]
    fn network_params_conversion() {
        let params: AddressParams = Network::Regtest.into();
        assert_eq!(params, AddressParams::BITCOIN_REGTEST);
        assert_eq!(
            AddressParams::from(&AddressParams::LITECOIN),
            AddressParams::LITECOIN
        );
        assert_eq!(NetworkKind::from(Network::Bitcoin), NetworkKind::Main);
        assert_eq!(NetworkKind::from(Network::Signet), NetworkKind::Test);
    }
}
