//! Byte transports to a Ledger device.

use crate::error::LedgerError;
use crate::framing::PACKET_SIZE;
use std::path::{Path, PathBuf};

/// Ledger USB vendor id.
pub const LEDGER_VENDOR_ID: u16 = 0x2C97;
/// HID usage page of the Ledger HID interface (`vendor-defined 0xFFA0`).
///
/// A Ledger device also exposes other HID interfaces (e.g. FIDO/U2F on usage
/// page `0xF1D0`); only the `0xFFA0` interface speaks the APDU framing.
pub const LEDGER_USAGE_PAGE: u16 = 0xFFA0;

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

/// Returns true when a HID report descriptor contains a global Usage Page
/// item equal to `target`.
///
/// HID items are `prefix || data`, where `prefix & 0x03` gives the data size
/// (0, 1, 2 or 4 bytes), `(prefix >> 2) & 0x03` the item type (1 = Global) and
/// `(prefix >> 4) & 0x0F` the tag (0 = Usage Page). Long items (`0xFE`) are
/// skipped.
fn descriptor_has_usage_page(descriptor: &[u8], target: u16) -> bool {
    let mut i = 0;
    while i < descriptor.len() {
        let prefix = descriptor[i];
        if prefix == 0xFE {
            if i + 3 > descriptor.len() {
                break;
            }
            let size = usize::from(descriptor[i + 1]);
            i = i.saturating_add(3).saturating_add(size);
            continue;
        }
        let size = match prefix & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        let item_type = (prefix >> 2) & 0x03;
        let tag = (prefix >> 4) & 0x0F;
        if i + 1 + size > descriptor.len() {
            break;
        }
        if item_type == 0x01 && tag == 0x00 {
            let mut value = 0u32;
            for (k, byte) in descriptor[i + 1..i + 1 + size].iter().enumerate() {
                value |= u32::from(*byte) << (8 * k);
            }
            if value == u32::from(target) {
                return true;
            }
        }
        i += 1 + size;
    }
    false
}

/// Finds a Ledger hidraw node name (`hidrawN`) under a sysfs class directory.
///
/// A candidate must match both the Ledger USB vendor id in its `device/uevent`
/// `HID_ID` line and have a `device/report_descriptor` whose Usage Page is
/// [`LEDGER_USAGE_PAGE`] (`0xFFA0`), so sibling HID interfaces of the same
/// device (e.g. FIDO) are not selected.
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
        if !is_ledger {
            continue;
        }
        // Filter to the vendor-defined Ledger APDU interface.
        let descriptor_path = entry.path().join("device/report_descriptor");
        let Ok(descriptor) = std::fs::read(&descriptor_path) else {
            continue;
        };
        if descriptor.len() > 4096 || !descriptor_has_usage_page(&descriptor, LEDGER_USAGE_PAGE) {
            continue;
        }
        candidates.push(name);
    }
    candidates.sort();
    candidates.into_iter().next().ok_or(LedgerError::NoDevice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_page_parser_handles_short_long_and_truncated_items() {
        // Ledger-style descriptor: Usage Page 0xFFA0 (2-byte global item).
        assert!(descriptor_has_usage_page(
            &[0x06, 0xA0, 0xFF, 0x09, 0x01],
            0xFFA0
        ));
        // FIDO usage page 0xF1D0 is not accepted.
        assert!(!descriptor_has_usage_page(
            &[0x06, 0xD0, 0xF1, 0x09, 0x01],
            0xFFA0
        ));
        // 1-byte Usage Page item (e.g. 0x01) before a 0xFFA0 one.
        assert!(descriptor_has_usage_page(
            &[0x05, 0x01, 0x09, 0x02, 0x06, 0xA0, 0xFF],
            0xFFA0
        ));
        // Truncated items are ignored, not panics.
        assert!(!descriptor_has_usage_page(&[0x06, 0xA0], 0xFFA0));
        assert!(!descriptor_has_usage_page(&[0xFE, 0x10], 0xFFA0));
        assert!(!descriptor_has_usage_page(&[], 0xFFA0));
    }
}
