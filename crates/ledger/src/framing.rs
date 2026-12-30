//! Ledger HID framing.
//!
//! A Ledger transport moves 64-byte HID reports. Each report starts with a
//! 5-byte header:
//!
//! ```text
//! [channel_hi, channel_lo, tag, seq_hi, seq_lo, payload...]
//! ```
//!
//! * channel is `0x0101` (big endian),
//! * tag is `0x05` for APDU traffic,
//! * sequence is a big-endian `u16` starting at 0,
//! * payload is up to 59 bytes.
//!
//! The stream carried by those reports is prefixed with a 2-byte big-endian
//! length. Requests therefore carry `len(apdu) || apdu`; responses carry
//! `len(response_data + sw) || response_data || sw`.
//!
//! The first response report has the length in bytes 5..7 and 57 bytes of data
//! in bytes 7..64; every following report has 59 bytes of data in bytes 5..64.
//!
//! Sources: `LedgerHQ/ledgerjs/packages/devices/src/hid-framing.ts`,
//! `LedgerHQ/app-ethereum/doc/ethapp.asc` ("General transport description")
//! and `ethereum/go-ethereum/accounts/usbwallet/ledger.go`.

use crate::error::LedgerError;

/// HID report size exchanged with Ledger devices.
pub const PACKET_SIZE: usize = 64;
/// Communication channel id (`0x0101`, big endian on the wire).
pub const CHANNEL: u16 = 0x0101;
/// APDU command tag.
pub const TAG_APDU: u8 = 0x05;
/// Bytes reserved for the channel, tag and sequence in every report.
pub const HEADER_SIZE: usize = 5;
/// APDU bytes per request report (64 - 5).
pub const BLOCK_PAYLOAD: usize = PACKET_SIZE - HEADER_SIZE;
/// Response bytes in the first report (64 - 5 header - 2 length).
pub const RESPONSE_FIRST_PAYLOAD: usize = PACKET_SIZE - HEADER_SIZE - 2;
/// Largest APDU (or response) payload representable by the 2-byte length prefix.
pub const MAX_STREAM_LEN: usize = u16::MAX as usize;

fn header(seq: u16) -> [u8; HEADER_SIZE] {
    let channel = CHANNEL.to_be_bytes();
    let seq = seq.to_be_bytes();
    [channel[0], channel[1], TAG_APDU, seq[0], seq[1]]
}

/// Frames one APDU (with its 2-byte length prefix) into 64-byte request reports.
///
/// The final report is zero-padded. The returned vector always has at least
/// one report.
pub fn make_blocks(apdu: &[u8]) -> Result<Vec<[u8; PACKET_SIZE]>, LedgerError> {
    let total = apdu
        .len()
        .checked_add(2)
        .ok_or(LedgerError::ApduTooLong(apdu.len()))?;
    if total > MAX_STREAM_LEN {
        return Err(LedgerError::ApduTooLong(apdu.len()));
    }
    let mut stream = Vec::with_capacity(total);
    stream.extend_from_slice(&(apdu.len() as u16).to_be_bytes());
    stream.extend_from_slice(apdu);

    let block_count = stream.len().div_ceil(BLOCK_PAYLOAD);
    let mut blocks = Vec::with_capacity(block_count);
    for (index, chunk) in stream.chunks(BLOCK_PAYLOAD).enumerate() {
        let seq =
            u16::try_from(index).map_err(|_| LedgerError::Malformed("too many HID frames"))?;
        let mut block = [0u8; PACKET_SIZE];
        block[..HEADER_SIZE].copy_from_slice(&header(seq));
        block[HEADER_SIZE..HEADER_SIZE + chunk.len()].copy_from_slice(chunk);
        blocks.push(block);
    }
    Ok(blocks)
}

/// Frames a complete response payload (data followed by the status word) into
/// 64-byte response reports, as a device would send them.
///
/// This is the inverse of [`ResponseAccumulator`] and exists for the mock
/// transport and tests. A zero-length payload still produces one report with a
/// declared length of zero.
pub fn frame_response(payload: &[u8]) -> Result<Vec<[u8; PACKET_SIZE]>, LedgerError> {
    if payload.len() > MAX_STREAM_LEN {
        return Err(LedgerError::Malformed(
            "response payload exceeds 65535 bytes",
        ));
    }
    let mut blocks = Vec::new();

    let mut first = [0u8; PACKET_SIZE];
    first[..HEADER_SIZE].copy_from_slice(&header(0));
    first[HEADER_SIZE..HEADER_SIZE + 2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    let first_len = payload.len().min(RESPONSE_FIRST_PAYLOAD);
    first[HEADER_SIZE + 2..HEADER_SIZE + 2 + first_len].copy_from_slice(&payload[..first_len]);
    blocks.push(first);

    let mut offset = first_len;
    let mut seq: u16 = 1;
    while offset < payload.len() {
        let mut block = [0u8; PACKET_SIZE];
        block[..HEADER_SIZE].copy_from_slice(&header(seq));
        let take = (payload.len() - offset).min(BLOCK_PAYLOAD);
        block[HEADER_SIZE..HEADER_SIZE + take].copy_from_slice(&payload[offset..offset + take]);
        blocks.push(block);
        offset += take;
        seq = seq
            .checked_add(1)
            .ok_or(LedgerError::Malformed("too many HID response frames"))?;
    }
    Ok(blocks)
}

/// Reassembles a response from 64-byte HID reports.
#[derive(Debug, Default)]
pub struct ResponseAccumulator {
    data: Vec<u8>,
    expected_len: Option<usize>,
    next_seq: u16,
}

impl ResponseAccumulator {
    /// A fresh accumulator expecting sequence 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one report. Returns `Ok(true)` once the declared length is reached.
    pub fn push(&mut self, packet: &[u8; PACKET_SIZE]) -> Result<bool, LedgerError> {
        let channel = u16::from_be_bytes([packet[0], packet[1]]);
        if channel != CHANNEL {
            return Err(LedgerError::Malformed("HID response channel mismatch"));
        }
        if packet[2] != TAG_APDU {
            return Err(LedgerError::Malformed("HID response tag is not 0x05"));
        }
        let seq = u16::from_be_bytes([packet[3], packet[4]]);
        if seq != self.next_seq {
            return Err(LedgerError::Malformed("HID response sequence mismatch"));
        }
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(LedgerError::Malformed("HID response sequence overflow"))?;

        if self.expected_len.is_none() {
            let declared = usize::from(u16::from_be_bytes([packet[5], packet[6]]));
            self.expected_len = Some(declared);
            self.data.extend_from_slice(&packet[HEADER_SIZE + 2..]);
        } else {
            self.data.extend_from_slice(&packet[HEADER_SIZE..]);
        }

        if let Some(expected) = self.expected_len {
            if self.data.len() >= expected {
                self.data.truncate(expected);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The reassembled bytes (valid once [`push`](Self::push) returned `true`).
    pub fn finish(self) -> Vec<u8> {
        self.data
    }
}
