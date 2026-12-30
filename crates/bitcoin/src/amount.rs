//! Monetary amounts, sequence numbers, lock times and transaction versions.

use crate::consensus::{Decodable, Encodable, Error, Reader};

/// An amount in satoshis.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(u64);

impl Amount {
    /// Zero satoshis.
    pub const ZERO: Self = Self(0);

    /// Bitcoin's maximum money supply: 21,000,000 BTC in satoshis.
    pub const MAX_MONEY_SAT: u64 = 21_000_000 * 100_000_000;

    /// Maximum representable `rust-bitcoin` amount (21M BTC).
    pub const MAX: Self = Self(Self::MAX_MONEY_SAT);

    /// Construct from a satoshi count.
    pub const fn from_sat(sat: u64) -> Self {
        Self(sat)
    }

    /// Return the satoshi count.
    pub const fn to_sat(self) -> u64 {
        self.0
    }

    /// True when the amount is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Checked addition.
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Checked subtraction.
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Saturating addition.
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }
}

/// Arithmetic failure for the `Amount` operator impls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AmountError {
    /// Addition overflowed `u64`.
    #[error("amount addition overflow")]
    Overflow,
    /// Subtraction would go below zero.
    #[error("amount subtraction underflow")]
    Underflow,
}

impl std::ops::Add for Amount {
    type Output = Result<Self, AmountError>;

    /// Checked addition: returns `Err(AmountError::Overflow)` instead of
    /// wrapping in release builds.
    fn add(self, rhs: Self) -> Self::Output {
        self.checked_add(rhs).ok_or(AmountError::Overflow)
    }
}

impl std::ops::Sub for Amount {
    type Output = Result<Self, AmountError>;

    /// Checked subtraction: returns `Err(AmountError::Underflow)` instead of
    /// wrapping in release builds.
    fn sub(self, rhs: Self) -> Self::Output {
        self.checked_sub(rhs).ok_or(AmountError::Underflow)
    }
}

impl Encodable for Amount {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        self.0.consensus_encode(out);
    }
}

impl Decodable for Amount {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(u64::consensus_decode(r)?))
    }
}

/// A transaction input sequence number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sequence(pub u32);

impl Sequence {
    /// The maximum allowable sequence number: disables absolute lock time and RBF.
    pub const MAX: Self = Self(0xFFFF_FFFF);
    /// Zero value sequence: enables RBF and absolute lock time.
    pub const ZERO: Self = Self(0);
    /// The minimum sequence number that does not signal RBF (disables RBF,
    /// enables absolute lock time).
    pub const MIN_NO_RBF: Self = Self(0xFFFF_FFFE);
    /// The sequence number that enables RBF and absolute lock time but disables
    /// relative lock time.
    pub const ENABLE_RBF_NO_LOCKTIME: Self = Self(0xFFFF_FFFD);

    /// Return the consensus `u32`.
    pub const fn to_consensus_u32(self) -> u32 {
        self.0
    }

    /// Construct from a consensus `u32`.
    pub const fn from_consensus(n: u32) -> Self {
        Self(n)
    }

    /// True when this sequence number signals opt-in replace-by-fee (BIP-125):
    /// any value below `0xFFFF_FFFE` (`MIN_NO_RBF`).
    pub const fn is_rbf(self) -> bool {
        self.0 < Self::MIN_NO_RBF.0
    }
}

impl Encodable for Sequence {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        self.0.consensus_encode(out);
    }
}

impl Decodable for Sequence {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(u32::consensus_decode(r)?))
    }
}

/// Absolute lock time threshold: values below are block heights, values at or
/// above are UNIX timestamps.
pub const LOCK_TIME_THRESHOLD: u32 = 500_000_000;

/// An absolute lock time (`nLockTime`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockTime {
    /// A block height lock time.
    Blocks(u32),
    /// A UNIX timestamp lock time.
    Seconds(u32),
}

impl LockTime {
    /// Zero lock time (ignored by consensus).
    pub const ZERO: Self = Self::Blocks(0);

    /// Construct from a consensus `u32`, classifying by
    /// [`LOCK_TIME_THRESHOLD`].
    pub const fn from_consensus(n: u32) -> Self {
        if n < LOCK_TIME_THRESHOLD {
            Self::Blocks(n)
        } else {
            Self::Seconds(n)
        }
    }

    /// Return the consensus `u32`.
    pub const fn to_consensus_u32(self) -> u32 {
        match self {
            Self::Blocks(height) => height,
            Self::Seconds(seconds) => seconds,
        }
    }

    /// True if this is a block-height lock time.
    pub const fn is_block_height(self) -> bool {
        matches!(self, Self::Blocks(_))
    }

    /// True if this is a timestamp lock time.
    pub const fn is_block_time(self) -> bool {
        matches!(self, Self::Seconds(_))
    }

    /// Construct a block-height lock time, returning `None` if `height` is at
    /// or above the timestamp threshold.
    pub const fn from_height(height: u32) -> Option<Self> {
        if height < LOCK_TIME_THRESHOLD {
            Some(Self::Blocks(height))
        } else {
            None
        }
    }

    /// Construct a timestamp lock time, returning `None` if `seconds` is below
    /// the threshold.
    pub const fn from_time(seconds: u32) -> Option<Self> {
        if seconds >= LOCK_TIME_THRESHOLD {
            Some(Self::Seconds(seconds))
        } else {
            None
        }
    }
}

impl Default for LockTime {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Encodable for LockTime {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        self.to_consensus_u32().consensus_encode(out);
    }
}

impl Decodable for LockTime {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self::from_consensus(u32::consensus_decode(r)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{deserialize, serialize};

    #[test]
    fn amount_units_and_ops() {
        let a = Amount::from_sat(50_000);
        assert_eq!(a.to_sat(), 50_000);
        assert_eq!(Amount::ZERO.to_sat(), 0);
        assert_eq!(Amount::MAX.to_sat(), 2_100_000_000_000_000);
        assert_eq!(
            a.checked_add(Amount::from_sat(1)),
            Some(Amount::from_sat(50_001))
        );
        assert_eq!(a.checked_sub(Amount::from_sat(60_000)), None);
        assert_eq!(
            a.saturating_add(Amount::from_sat(u64::MAX)).to_sat(),
            u64::MAX
        );
        assert_eq!(a + Amount::from_sat(1), Ok(Amount::from_sat(50_001)));
        assert_eq!(a - Amount::from_sat(1), Ok(Amount::from_sat(49_999)));
        assert_eq!(
            Amount::from_sat(u64::MAX) + Amount::from_sat(1),
            Err(AmountError::Overflow)
        );
        assert_eq!(
            Amount::ZERO - Amount::from_sat(1),
            Err(AmountError::Underflow)
        );
        assert!(Amount::ZERO.is_zero());
    }

    #[test]
    fn amount_consensus_roundtrip() {
        let amount = Amount::from_sat(0x0102_0304_0506_0708);
        let bytes = serialize(&amount);
        assert_eq!(bytes, vec![0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
        assert_eq!(deserialize::<Amount>(&bytes).expect("roundtrip"), amount);
    }

    #[test]
    fn sequence_constants_match_rust_bitcoin() {
        assert_eq!(Sequence::MAX.to_consensus_u32(), 0xFFFF_FFFF);
        assert_eq!(Sequence::ZERO.to_consensus_u32(), 0);
        assert_eq!(Sequence::MIN_NO_RBF.to_consensus_u32(), 0xFFFF_FFFE);
        assert_eq!(
            Sequence::ENABLE_RBF_NO_LOCKTIME.to_consensus_u32(),
            0xFFFF_FFFD
        );
        assert!(Sequence::ENABLE_RBF_NO_LOCKTIME.is_rbf());
        assert!(Sequence::ZERO.is_rbf());
        assert!(Sequence::from_consensus(0xFFFF_FFFC).is_rbf());
        assert!(!Sequence::MIN_NO_RBF.is_rbf());
        assert!(!Sequence::MAX.is_rbf());
        let s = Sequence::from_consensus(42);
        assert_eq!(s.0, 42);
        assert_eq!(
            deserialize::<Sequence>(&serialize(&s)).expect("roundtrip"),
            s
        );
    }

    #[test]
    fn locktime_threshold_and_roundtrip() {
        assert_eq!(LockTime::ZERO.to_consensus_u32(), 0);
        assert!(LockTime::ZERO.is_block_height());
        assert_eq!(LockTime::from_consensus(0), LockTime::Blocks(0));
        assert_eq!(
            LockTime::from_consensus(LOCK_TIME_THRESHOLD - 1),
            LockTime::Blocks(LOCK_TIME_THRESHOLD - 1)
        );
        assert_eq!(
            LockTime::from_consensus(LOCK_TIME_THRESHOLD),
            LockTime::Seconds(LOCK_TIME_THRESHOLD)
        );
        assert!(LockTime::from_consensus(1_700_000_000).is_block_time());
        assert_eq!(LockTime::from_height(100), Some(LockTime::Blocks(100)));
        assert_eq!(LockTime::from_height(LOCK_TIME_THRESHOLD), None);
        assert_eq!(
            LockTime::from_time(1_700_000_000),
            Some(LockTime::Seconds(1_700_000_000))
        );
        assert_eq!(LockTime::from_time(1), None);

        let lt = LockTime::from_consensus(840_000);
        assert_eq!(
            deserialize::<LockTime>(&serialize(&lt)).expect("roundtrip"),
            lt
        );
        let time = LockTime::from_consensus(1_700_000_000);
        assert_eq!(
            deserialize::<LockTime>(&serialize(&time)).expect("roundtrip"),
            time
        );
    }
}
