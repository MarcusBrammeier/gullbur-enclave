//! Minimal USTAR tar reader.
//!
//! Supports regular files, directories, and GNU `L` long-name entries. Other
//! entry types (symlinks, hard links, devices, …) are skipped with a debug log.
//! Extracted paths are confined to the destination: absolute paths and `..`
//! components are rejected.

use std::fs;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};

const BLOCK: usize = 512;
const NAME_FIELD: Range<usize> = 0..100;
const MODE_FIELD: Range<usize> = 100..108;
const SIZE_FIELD: Range<usize> = 124..136;
const CHECKSUM_FIELD: Range<usize> = 148..156;
const TYPEFLAG_OFFSET: usize = 156;
const MAGIC_FIELD: Range<usize> = 257..262;
const PREFIX_FIELD: Range<usize> = 345..500;

/// Entry kind supported by this reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
}

/// A parsed tar entry borrowing its payload from the archive buffer.
#[derive(Debug)]
pub struct Entry<'a> {
    pub path: PathBuf,
    pub mode: u32,
    pub kind: EntryKind,
    pub data: &'a [u8],
}

/// Parse all supported entries from a tar buffer.
///
/// Unsupported entry types are skipped (logged at debug level). GNU `L`
/// long-name entries supply the path for the following header.
pub fn entries(data: &[u8]) -> Result<Vec<Entry<'_>>, String> {
    let mut parsed = Vec::new();
    let mut offset = 0usize;
    let mut pending_long_name: Option<Vec<u8>> = None;

    while offset < data.len() {
        if data.len() - offset < BLOCK {
            if data[offset..].iter().all(|&byte| byte == 0) {
                break;
            }
            return Err("truncated tar header".to_string());
        }

        let header = &data[offset..offset + BLOCK];
        if header.iter().all(|&byte| byte == 0) {
            break;
        }
        validate_header(header)?;

        let size = parse_octal(&header[SIZE_FIELD], "size")?;
        let size = usize::try_from(size).map_err(|_| "tar entry size out of range".to_string())?;
        let mode = parse_octal(&header[MODE_FIELD], "mode")?;
        let mode =
            u32::try_from(mode & 0o7777).map_err(|_| "tar entry mode out of range".to_string())?;

        let data_start = offset + BLOCK;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| "tar entry size overflow".to_string())?;
        if data_end > data.len() {
            return Err(format!("truncated tar entry data at offset {offset}"));
        }
        let padded_size = size.div_ceil(BLOCK) * BLOCK;
        let next = data_start
            .checked_add(padded_size)
            .ok_or_else(|| "tar entry padding overflow".to_string())?;
        if next > data.len() {
            return Err(format!("truncated tar entry padding at offset {offset}"));
        }
        let payload = &data[data_start..data_end];
        let typeflag = header[TYPEFLAG_OFFSET];

        if typeflag == b'L' {
            let long_name = cstr(payload);
            if long_name.is_empty() {
                return Err("empty GNU longname entry".to_string());
            }
            pending_long_name = Some(long_name.to_vec());
            offset = next;
            continue;
        }

        let pending_name = pending_long_name.take();
        offset = next;

        let kind = match typeflag {
            b'0' | 0 | b'7' => EntryKind::File,
            b'5' => EntryKind::Directory,
            other => {
                tracing::debug!(entry_type = other, "skipping unsupported tar entry type");
                continue;
            }
        };

        let raw_name = match pending_name {
            Some(name) => name,
            None => header_name(header),
        };
        let path = sanitize_path(&raw_name)?;
        let entry_data = match kind {
            EntryKind::File => payload,
            EntryKind::Directory => &[][..],
        };
        parsed.push(Entry {
            path,
            mode,
            kind,
            data: entry_data,
        });
    }

    Ok(parsed)
}

/// Extract a tar buffer into `dest`, creating parent directories as needed.
///
/// Regular files and directories are written with their header mode bits
/// (permission bits only). Unsupported entry types are skipped.
pub fn extract(data: &[u8], dest: &Path) -> Result<(), String> {
    fs::create_dir_all(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;

    for entry in entries(data)? {
        let target = dest.join(&entry.path);
        match entry.kind {
            EntryKind::Directory => {
                fs::create_dir_all(&target)
                    .map_err(|e| format!("create dir {}: {e}", target.display()))?;
                set_mode(&target, entry.mode)?;
            }
            EntryKind::File => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
                }
                fs::write(&target, entry.data)
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
                set_mode(&target, entry.mode)?;
            }
        }
    }

    Ok(())
}

fn validate_header(header: &[u8]) -> Result<(), String> {
    if &header[MAGIC_FIELD] != b"ustar" {
        return Err("unsupported tar header: missing ustar magic".to_string());
    }
    let stored = parse_octal(&header[CHECKSUM_FIELD], "checksum")?;
    let computed: u64 = header
        .iter()
        .enumerate()
        .map(|(index, &byte)| {
            if CHECKSUM_FIELD.contains(&index) {
                u64::from(b' ')
            } else {
                u64::from(byte)
            }
        })
        .sum();
    if stored != computed {
        return Err(format!(
            "tar header checksum mismatch: stored {stored}, computed {computed}"
        ));
    }
    Ok(())
}

fn parse_octal(field: &[u8], what: &str) -> Result<u64, String> {
    let start = field
        .iter()
        .position(|&byte| byte != 0 && byte != b' ')
        .ok_or_else(|| format!("empty tar {what} field"))?;
    let mut value = 0u64;
    for &byte in &field[start..] {
        match byte {
            0 | b' ' => break,
            b'0'..=b'7' => {
                value = value
                    .checked_mul(8)
                    .and_then(|v| v.checked_add(u64::from(byte - b'0')))
                    .ok_or_else(|| format!("tar {what} field overflow"))?;
            }
            other => return Err(format!("invalid byte {other:#x} in tar {what} field")),
        }
    }
    Ok(value)
}

fn cstr(field: &[u8]) -> &[u8] {
    match field.iter().position(|&byte| byte == 0) {
        Some(end) => &field[..end],
        None => field,
    }
}

fn header_name(header: &[u8]) -> Vec<u8> {
    let name = cstr(&header[NAME_FIELD]);
    let prefix = cstr(&header[PREFIX_FIELD]);
    if prefix.is_empty() {
        return name.to_vec();
    }
    let mut combined = Vec::with_capacity(prefix.len() + 1 + name.len());
    combined.extend_from_slice(prefix);
    combined.push(b'/');
    combined.extend_from_slice(name);
    combined
}

fn sanitize_path(raw: &[u8]) -> Result<PathBuf, String> {
    let text =
        std::str::from_utf8(raw).map_err(|_| "tar entry path is not valid UTF-8".to_string())?;
    let mut path = PathBuf::new();
    for component in Path::new(text).components() {
        match component {
            Component::Normal(part) => path.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("unsafe tar entry path: {text}"));
            }
        }
    }
    if path.as_os_str().is_empty() {
        return Err("empty tar entry path".to_string());
    }
    Ok(path)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let permissions = mode & 0o777;
    if permissions == 0 {
        return Ok(());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(permissions))
        .map_err(|e| format!("set mode on {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn write_octal(field: &mut [u8], value: u64) {
        field.fill(b'0');
        let last = field.len() - 1;
        let digits = format!("{value:o}");
        let bytes = digits.as_bytes();
        assert!(bytes.len() <= last, "octal value too wide for field");
        let start = last - bytes.len();
        field[start..last].copy_from_slice(bytes);
        field[last] = 0;
    }

    fn header(name: &str, size: u64, mode: u32, typeflag: u8, linkname: &str) -> [u8; BLOCK] {
        let mut block = [0u8; BLOCK];
        assert!(name.len() <= 100, "test name must fit ustar name field");
        block[..name.len()].copy_from_slice(name.as_bytes());
        write_octal(&mut block[100..108], u64::from(mode));
        write_octal(&mut block[124..136], size);
        write_octal(&mut block[136..148], 0);
        block[148..156].fill(b' ');
        block[156] = typeflag;
        assert!(linkname.len() <= 100, "test linkname must fit");
        block[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        let checksum: u64 = block.iter().map(|&byte| u64::from(byte)).sum();
        write_octal(&mut block[148..156], checksum);
        block
    }

    fn with_prefix(mut block: [u8; BLOCK], prefix: &str) -> [u8; BLOCK] {
        assert!(prefix.len() <= 155, "test prefix must fit");
        block[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        block[148..156].fill(b' ');
        let checksum: u64 = block.iter().map(|&byte| u64::from(byte)).sum();
        write_octal(&mut block[148..156], checksum);
        block
    }

    fn append_header_and_data(out: &mut Vec<u8>, block: &[u8; BLOCK], data: &[u8]) {
        out.extend_from_slice(block);
        out.extend_from_slice(data);
        let padding = (BLOCK - data.len() % BLOCK) % BLOCK;
        out.resize(out.len() + padding, 0);
    }

    fn append_entry(out: &mut Vec<u8>, name: &str, data: &[u8], mode: u32, typeflag: u8) {
        let block = header(name, data.len() as u64, mode, typeflag, "");
        append_header_and_data(out, &block, data);
    }

    fn append_longname_entry(out: &mut Vec<u8>, long_name: &str, data: &[u8], mode: u32) {
        let block = header("././@LongLink", long_name.len() as u64, 0o644, b'L', "");
        append_header_and_data(out, &block, long_name.as_bytes());
        append_entry(out, "truncated-name", data, mode, b'0');
    }

    fn scratch(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gullbur-tar-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn extracts_two_files_and_a_directory() {
        let mut tar = Vec::new();
        append_entry(&mut tar, "pkg/", b"", 0o755, b'5');
        append_entry(&mut tar, "pkg/README.txt", b"hello tar", 0o644, b'0');
        append_entry(&mut tar, "pkg/bin/tool", b"\x7fELFpayload", 0o755, b'0');
        tar.resize(tar.len() + 2 * BLOCK, 0);

        let dest = scratch("extract");
        extract(&tar, &dest).expect("extract tar");

        assert!(dest.join("pkg").is_dir());
        assert_eq!(
            fs::read(dest.join("pkg/README.txt")).expect("read readme"),
            b"hello tar"
        );
        assert_eq!(
            fs::read(dest.join("pkg/bin/tool")).expect("read tool"),
            b"\x7fELFpayload"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tool_mode = fs::metadata(dest.join("pkg/bin/tool"))
                .expect("tool metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(tool_mode, 0o755);
            let readme_mode = fs::metadata(dest.join("pkg/README.txt"))
                .expect("readme metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(readme_mode, 0o644);
        }

        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn parses_ustar_prefix_field() {
        let block = with_prefix(header("wallet.bin", 4, 0o755, b'0', ""), "pkg/release");
        let mut tar = Vec::new();
        append_header_and_data(&mut tar, &block, b"data");
        tar.resize(tar.len() + 2 * BLOCK, 0);

        let parsed = entries(&tar).expect("entries");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].path, PathBuf::from("pkg/release/wallet.bin"));
        assert_eq!(parsed[0].data, b"data");
    }

    #[test]
    fn extracts_gnu_longname_entry() {
        let long_name = format!("pkg/{}/monero-wallet-rpc", "nested-segment-".repeat(8));
        assert!(long_name.len() > 100);
        let mut tar = Vec::new();
        append_longname_entry(&mut tar, &long_name, b"longname payload", 0o755);
        tar.resize(tar.len() + 2 * BLOCK, 0);

        let parsed = entries(&tar).expect("entries");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].path, PathBuf::from(&long_name));
        assert_eq!(parsed[0].kind, EntryKind::File);
        assert_eq!(parsed[0].data, b"longname payload");

        let dest = scratch("longname");
        extract(&tar, &dest).expect("extract longname tar");
        assert_eq!(
            fs::read(dest.join(&long_name)).expect("read longname file"),
            b"longname payload"
        );
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn skips_unsupported_entry_types() {
        let mut tar = Vec::new();
        let symlink = header("pkg/link", 0, 0o777, b'2', "pkg/README.txt");
        append_header_and_data(&mut tar, &symlink, b"");
        append_entry(&mut tar, "pkg/README.txt", b"real", 0o644, b'0');
        tar.resize(tar.len() + 2 * BLOCK, 0);

        let parsed = entries(&tar).expect("entries");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].path, PathBuf::from("pkg/README.txt"));

        let dest = scratch("skip");
        extract(&tar, &dest).expect("extract tar");
        assert!(!dest.join("pkg/link").exists());
        assert_eq!(
            fs::read(dest.join("pkg/README.txt")).expect("read file"),
            b"real"
        );
        let _ = fs::remove_dir_all(&dest);
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        for bad in ["../escape.txt", "/abs/path.txt"] {
            let mut tar = Vec::new();
            append_entry(&mut tar, bad, b"evil", 0o644, b'0');
            tar.resize(tar.len() + 2 * BLOCK, 0);
            assert!(entries(&tar).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn rejects_bad_checksum_and_truncated_entries() {
        let mut bad = header("file.txt", 0, 0o644, b'0', "");
        bad[0] = b'X';
        assert!(entries(&bad).is_err());

        let truncated = header("file.txt", 10, 0o644, b'0', "");
        assert!(entries(&truncated).is_err());
    }
}
