//! Byte transports to a Ledger device.

use crate::error::LedgerError;
use crate::framing::PACKET_SIZE;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

/// Bounded timeout for one HID report read. Matches the 5–10 s window the UI
/// can tolerate while waiting for a Ledger approval screen.
pub const HID_READ_TIMEOUT: Duration = Duration::from_secs(5);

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
/// `std::fs::File` has no read timeout and `std` exposes no `poll`, so a
/// dedicated reader thread moves reports off the kernel and
/// [`read_packet`](Transport::read_packet) waits on a channel with a bounded
/// timeout ([`HID_READ_TIMEOUT`]), returning [`LedgerError::Timeout`] instead
/// of hanging forever.
#[derive(Debug)]
pub struct LinuxHidraw {
    file: std::fs::File,
    path: PathBuf,
    read_timeout: Duration,
    responses: Receiver<Result<[u8; PACKET_SIZE], LedgerError>>,
}

fn read_exact_packet<R: std::io::Read>(reader: &mut R) -> Result<[u8; PACKET_SIZE], LedgerError> {
    let mut buffer = [0u8; PACKET_SIZE];
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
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

/// Spawn a dedicated thread that reads 64-byte reports from `reader` and sends
/// them over a channel. The thread stays bounded to one per transport.
///
/// Note: a timed-out `receive_packet` returns to the caller, but this blocking
/// reader thread stays parked in `read()` until the device delivers data or
/// disconnects; it is not joined/aborted on drop. Fine for one-shot retries;
/// revisit if a polling loop is added around the same transport.
fn spawn_reader<R: std::io::Read + Send + 'static>(
    mut reader: R,
) -> Result<Receiver<Result<[u8; PACKET_SIZE], LedgerError>>, LedgerError> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("ledger-hid-read".into())
        .spawn(move || {
            loop {
                let packet = read_exact_packet(&mut reader);
                let failed = packet.is_err();
                if tx.send(packet).is_err() || failed {
                    break;
                }
            }
        })
        .map_err(LedgerError::Io)?;
    Ok(rx)
}

fn receive_packet(
    responses: &Receiver<Result<[u8; PACKET_SIZE], LedgerError>>,
    timeout: Duration,
) -> Result<[u8; PACKET_SIZE], LedgerError> {
    match responses.recv_timeout(timeout) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(LedgerError::Timeout),
        Err(RecvTimeoutError::Disconnected) => Err(LedgerError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "hidraw reader thread stopped",
        ))),
    }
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
        Self::open_path_with_timeout(path, HID_READ_TIMEOUT)
    }

    /// Opens a specific hidraw node with an explicit HID report read timeout.
    pub fn open_path_with_timeout(
        path: &Path,
        read_timeout: Duration,
    ) -> Result<Self, LedgerError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::NotFound => LedgerError::NoDevice,
                _ => LedgerError::Io(err),
            })?;
        let reader = file.try_clone().map_err(LedgerError::Io)?;
        let responses = spawn_reader(reader)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            read_timeout,
            responses,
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
        receive_packet(&self.responses, self.read_timeout)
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
    fn hid_read_returns_timeout_instead_of_hanging() {
        // No report is ever delivered on this channel.
        let (_tx, rx) = mpsc::channel::<Result<[u8; PACKET_SIZE], LedgerError>>();
        let err = receive_packet(&rx, Duration::from_millis(20))
            .expect_err("an idle device must time out");
        assert!(
            matches!(err, LedgerError::Timeout),
            "unexpected error: {err:?}"
        );

        // A reader that blocks forever: spawn_reader must surface Timeout
        // through receive_packet rather than blocking the caller.
        struct BlockingReader {
            gate: Receiver<()>,
        }
        impl std::io::Read for BlockingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                let _ = self.gate.recv();
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "test reader released",
                ))
            }
        }
        let (gate_tx, gate_rx) = mpsc::channel();
        let responses = spawn_reader(BlockingReader { gate: gate_rx }).expect("spawn reader");
        let err = receive_packet(&responses, Duration::from_millis(20))
            .expect_err("blocked reader must time out");
        assert!(
            matches!(err, LedgerError::Timeout),
            "unexpected error: {err:?}"
        );
        drop(gate_tx); // let the test thread exit
    }

    #[cfg(unix)]
    #[test]
    fn linux_hidraw_read_packet_times_out_on_silent_device() {
        let path = std::env::temp_dir().join(format!(
            "gullbur-ledger-fifo-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let status = std::process::Command::new("mkfifo").arg(&path).status();
        if !matches!(status, Ok(status) if status.success()) {
            return; // mkfifo unavailable; receive_packet test covers the timeout path
        }
        let mut device = LinuxHidraw::open_path_with_timeout(&path, Duration::from_millis(30))
            .expect("open fifo as hidraw-like transport");
        let err = device
            .read_packet()
            .expect_err("silent device must time out");
        assert!(
            matches!(err, LedgerError::Timeout),
            "unexpected error: {err:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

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
