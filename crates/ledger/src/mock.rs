//! In-memory transport for scripted protocol tests.

use crate::error::LedgerError;
use crate::framing::{PACKET_SIZE, frame_response};
use crate::transport::Transport;
use std::collections::VecDeque;

/// Records written reports and plays back scripted 64-byte response reports.
#[derive(Debug, Default)]
pub struct MockTransport {
    written: Vec<[u8; PACKET_SIZE]>,
    reads: VecDeque<[u8; PACKET_SIZE]>,
}

impl MockTransport {
    /// An empty mock (no scripted replies).
    pub fn new() -> Self {
        Self::default()
    }

    /// A mock pre-loaded with raw response reports.
    pub fn with_frames(frames: impl IntoIterator<Item = [u8; PACKET_SIZE]>) -> Self {
        Self {
            written: Vec::new(),
            reads: frames.into_iter().collect(),
        }
    }

    /// Appends one scripted APDU response (data followed by status word),
    /// framed into HID reports exactly as a device would send it.
    pub fn script_response(&mut self, payload: &[u8]) -> Result<&mut Self, LedgerError> {
        self.reads.extend(frame_response(payload)?);
        Ok(self)
    }

    /// Every report written through [`Transport::write_packet`], in order.
    pub fn written(&self) -> &[[u8; PACKET_SIZE]] {
        &self.written
    }

    /// Scripted reports that have not been read yet.
    pub fn pending_reads(&self) -> usize {
        self.reads.len()
    }
}

impl Transport for MockTransport {
    fn write_packet(&mut self, packet: &[u8; 64]) -> Result<(), LedgerError> {
        self.written.push(*packet);
        Ok(())
    }

    fn read_packet(&mut self) -> Result<[u8; 64], LedgerError> {
        self.reads.pop_front().ok_or_else(|| {
            LedgerError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "mock transport: scripted replies exhausted",
            ))
        })
    }
}
