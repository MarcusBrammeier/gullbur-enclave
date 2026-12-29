//! Byte transports to a Ledger device.

use crate::error::LedgerError;
use crate::framing::PACKET_SIZE;
use std::path::{Path, PathBuf};

/// Ledger USB vendor id.
pub const LEDGER_VENDOR_ID: u16 = 0x2C97;

/// A packet-oriented connection to a Ledger device.
///
/// Implementors move single 64-byte HID reports; APDU chunking lives in
/// [`crate::apdu::exchange`].
pub trait Transport {
    /// Writes one 64-byte HID report.
    fn write_packet(&mut self, packet: &[u8; 64]) -> Result<(), LedgerError>;
    /// Reads one 64-byte HID report.
    fn read_packet(&mut self) -> Result<[u8; 64], LedgerError>;
}

/// Linux `/dev/hidrawN` transport for Ledger devices.
///
/// The device is discovered by scanning `/sys/class/hidraw/hidraw*/device/uevent`
/// for a `HID_ID` line containing the Ledger vendor id (`:00002C97:`).
///
/// # Report sizes on Linux hidraw
///
/// The device uses unnumbered HID reports. Per the Linux hidraw contract,
/// `write()` takes a leading report-number byte (`0`) followed by the 64-byte
/// report, while `read()` returns the 64 report bytes directly. This differs
/// from hidapi, which exposes the same convention to callers on every platform.
///
/// # Blocking reads
///
/// `std::fs::File` has no read timeout and `std` exposes no `poll`, so
/// [`read_packet`](Transport::read_packet) blocks until the kernel delivers a
/// report (or the device disappears). Run device I/O on a worker thread and
/// keep a request deadline in the caller if the UI must stay responsive.
#[derive(Debug)]
pub struct LinuxHidraw {
    file: std::fs::File,
    path: PathBuf,
}

impl LinuxHidraw {
    /// Opens the first Ledger HID interface found on this machine.
    ///
    /// Returns [`LedgerError::NoDevice`] when no matching interface exists and
    /// [`LedgerError::NotSupported`] on non-Linux platforms.
    pub fn open() -> Result<Self, LedgerError> {
        #[cfg(target_os = "linux")]
        {
            let name = discover_hidraw(Path::new("/sys/class/hidraw"))?;
            Self::open_path(&Path::new("/dev").join(name))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(LedgerError::NotSupported)
        }
    }

    /// Opens a specific hidraw node.
    pub fn open_path(path: &Path) -> Result<Self, LedgerError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::NotFound => LedgerError::NoDevice,
                _ => LedgerError::Io(err),
            })?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    /// The hidraw node this transport is bound to.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Transport for LinuxHidraw {
    fn write_packet(&mut self, packet: &[u8; 64]) -> Result<(), LedgerError> {
        use std::io::Write;
        // hidraw write() expects the report number as the first byte; Ledger
        // reports are unnumbered, so the report id is 0 and the 64-byte HID
        // packet starts at byte 1.
        let mut report = [0u8; PACKET_SIZE + 1];
        report[1..].copy_from_slice(packet);
        self.file.write_all(&report)?;
        Ok(())
    }

    fn read_packet(&mut self) -> Result<[u8; 64], LedgerError> {
        use std::io::Read;
        let mut buffer = [0u8; PACKET_SIZE];
        let mut filled = 0;
        while filled < buffer.len() {
            match self.file.read(&mut buffer[filled..]) {
                Ok(0) => {
                    return Err(LedgerError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "hidraw device closed while reading a report",
                    )));
                }
                Ok(n) => filled += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(LedgerError::Io(err)),
            }
        }
        Ok(buffer)
    }
}

/// Finds a Ledger hidraw node name (`hidrawN`) under a sysfs class directory.
///
/// Exposed for tests: production callers use [`LinuxHidraw::open`].
pub fn discover_hidraw(sys_class_hidraw: &Path) -> Result<String, LedgerError> {
    let entries = std::fs::read_dir(sys_class_hidraw).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => LedgerError::NoDevice,
        _ => LedgerError::Io(err),
    })?;

    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("hidraw") {
            continue;
        }
        let uevent = entry.path().join("device/uevent");
        let Ok(text) = std::fs::read_to_string(&uevent) else {
            continue;
        };
        let is_ledger = text.lines().any(|line| {
            line.trim()
                .strip_prefix("HID_ID=")
                .is_some_and(|value| value.to_ascii_uppercase().contains(":00002C97:"))
        });
        if is_ledger {
            candidates.push(name);
        }
    }
    candidates.sort();
    candidates.into_iter().next().ok_or(LedgerError::NoDevice)
}
