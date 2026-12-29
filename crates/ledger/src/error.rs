//! Error type and Ledger status words.

use std::fmt;

/// `SW_OK` — the device completed the command.
pub const SW_OK: u16 = 0x9000;
/// `SW_DENY` — the user rejected the request on the device screen.
pub const SW_DENY: u16 = 0x6985;

/// Human-readable name for a Ledger status word.
///
/// The table follows the status words documented for the Ledger Bitcoin app
/// (`app-bitcoin/doc/bitcoin.md`) and shared by the Ethereum app.
pub fn status_name(sw: u16) -> &'static str {
    match sw {
        0x9000 => "OK",
        0x6982 => "SECURITY_STATUS_NOT_SATISFIED",
        0x6985 => "DENY (rejected by user)",
        0x6A80 => "INCORRECT_DATA",
        0x6A82 => "NOT_SUPPORTED",
        0x6A86 => "WRONG_P1P2",
        0x6A87 => "WRONG_DATA_LENGTH",
        0x6B00 => "FAIL_SWAP",
        0x6D00 => "INS_NOT_SUPPORTED",
        0x6E00 => "CLA_NOT_SUPPORTED",
        0xB000 => "WRONG_RESPONSE_LENGTH",
        0xB007 => "BAD_STATE",
        0xB008 => "SIGNATURE_FAIL",
        0xE000 => "INTERRUPTED_EXECUTION",
        _ => "UNKNOWN_STATUS_WORD",
    }
}

/// Everything that can go wrong while talking to a Ledger device.
#[derive(Debug)]
pub enum LedgerError {
    /// No HID interface with the Ledger vendor id (`0x2c97`) was found.
    NoDevice,
    /// Operating-system I/O error while opening, reading or writing the device.
    Io(std::io::Error),
    /// A transport with timeout support gave up waiting for the device.
    ///
    /// [`crate::transport::LinuxHidraw`] has no timeout: its reads block until
    /// the kernel returns a report. The variant exists for transports that can
    /// impose one (mocks, future poll-based transports).
    Timeout,
    /// The device answered with a non-`0x9000` status word.
    Status(u16),
    /// The request or response did not have the documented shape.
    Malformed(&'static str),
    /// The platform or interface is not supported by this build.
    NotSupported,
    /// A protocol command that is planned but not implemented yet.
    Unsupported(String),
    /// The BIP-32 path could not be parsed or violates a command limit.
    BadPath(String),
    /// APDU data exceeds the short-APDU `Lc` limit of 255 bytes.
    ApduTooLong(usize),
}

impl LedgerError {
    /// The status word when this is a [`LedgerError::Status`].
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status(sw) => Some(*sw),
            _ => None,
        }
    }

    /// `true` when the device reported that the user rejected the request.
    pub fn is_user_rejected(&self) -> bool {
        self.status() == Some(SW_DENY)
    }
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDevice => write!(f, "no Ledger device found (HID vendor id 0x2c97)"),
            Self::Io(err) => write!(f, "Ledger I/O error: {err}"),
            Self::Timeout => write!(f, "timed out waiting for the Ledger device"),
            Self::Status(sw) => write!(f, "Ledger status word 0x{sw:04x} ({})", status_name(*sw)),
            Self::Malformed(what) => write!(f, "malformed Ledger data: {what}"),
            Self::NotSupported => write!(f, "Ledger transport is not supported on this platform"),
            Self::Unsupported(what) => write!(f, "Ledger operation not supported yet: {what}"),
            Self::BadPath(what) => write!(f, "invalid BIP-32 path: {what}"),
            Self::ApduTooLong(len) => {
                write!(f, "APDU data is {len} bytes; short APDUs allow at most 255")
            }
        }
    }
}

impl std::error::Error for LedgerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for LedgerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
