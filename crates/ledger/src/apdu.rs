//! Short APDU exchange over any [`Transport`].

use crate::error::{LedgerError, SW_OK};
use crate::framing::{ResponseAccumulator, make_blocks};
use crate::transport::Transport;

/// Short APDU data limit (`Lc` is a single byte).
pub const MAX_SHORT_APDU_DATA: usize = 255;

/// A Ledger short APDU request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Apdu {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
}

impl Apdu {
    /// Builds an APDU from its header and data.
    pub fn new(cla: u8, ins: u8, p1: u8, p2: u8, data: impl Into<Vec<u8>>) -> Self {
        Self {
            cla,
            ins,
            p1,
            p2,
            data: data.into(),
        }
    }

    /// Encodes the APDU in short form: `CLA INS P1 P2 Lc data...`.
    ///
    /// No `Le` byte is emitted; Ledger apps return their response data as a
    /// separate HID message terminated by the status word.
    pub fn to_bytes(&self) -> Result<Vec<u8>, LedgerError> {
        if self.data.len() > MAX_SHORT_APDU_DATA {
            return Err(LedgerError::ApduTooLong(self.data.len()));
        }
        let mut out = Vec::with_capacity(5 + self.data.len());
        out.extend_from_slice(&[self.cla, self.ins, self.p1, self.p2, self.data.len() as u8]);
        out.extend_from_slice(&self.data);
        Ok(out)
    }
}

/// Sends one APDU and returns the response data without the status word.
///
/// A status word other than `0x9000` is returned as [`LedgerError::Status`].
pub fn exchange(transport: &mut dyn Transport, apdu: &Apdu) -> Result<Vec<u8>, LedgerError> {
    let bytes = apdu.to_bytes()?;
    for block in make_blocks(&bytes)? {
        transport.write_packet(&block)?;
    }

    let mut accumulator = ResponseAccumulator::new();
    loop {
        let packet = transport.read_packet()?;
        if accumulator.push(&packet)? {
            break;
        }
    }

    let raw = accumulator.finish();
    if raw.len() < 2 {
        return Err(LedgerError::Malformed(
            "response is shorter than the status word",
        ));
    }
    let split = raw.len() - 2;
    let (data, sw_bytes) = raw.split_at(split);
    let sw = u16::from_be_bytes([sw_bytes[0], sw_bytes[1]]);
    if sw != SW_OK {
        return Err(LedgerError::Status(sw));
    }
    Ok(data.to_vec())
}
