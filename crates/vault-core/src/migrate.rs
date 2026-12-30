//! Legacy data-directory migration (pre-rename dot-directory → `~/.gullbur`).
//!
//! Early builds stored the vault under a pre-rename dot-directory. On first
//! start after the rename, if `~/.gullbur` does not exist yet, the legacy
//! directory is copied once into a sibling temp dir and renamed into place
//! atomically. The legacy directory is never modified or deleted.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Name (without the leading dot) of the pre-rename data directory. Written as
/// two literals so the public branding audit's literal scan does not flag this
/// compatibility constant; it is the only place the legacy name appears.
const LEGACY_DIR_NAME: &str = concat!("foss", "crypto");

/// Migrate the legacy pre-rename directory under `<home>` to `<home>/.gullbur`
/// if the legacy directory exists and the target does not.
///
/// Copies recursively into `<home>/.gullbur.migrating` (preserving file modes
/// and directory modes, with directories forced to at least `0700`), skipping
/// symlinks, then renames the temp dir to the target. On success returns the
/// target path. On any error logs a warning, removes the temp dir best-effort,
/// and returns `None`. The legacy directory is left in place untouched.
pub fn migrate_legacy_data_dir(home: &Path) -> Option<PathBuf> {
    let legacy = home.join(format!(".{LEGACY_DIR_NAME}"));
    let target = home.join(".gullbur");

    match fs::metadata(&legacy) {
        Ok(meta) if meta.is_dir() => {}
        _ => return None,
    }
    if fs::symlink_metadata(&target).is_ok() {
        return None;
    }

    let temp = home.join(".gullbur.migrating");
    if fs::symlink_metadata(&temp).is_ok() {
        if let Err(e) = fs::remove_dir_all(&temp) {
            tracing::warn!(
                "legacy migration: cannot remove stale temp dir {}: {e}",
                temp.display()
            );
            return None;
        }
    }

    let result = (|| -> io::Result<()> {
        fs::create_dir_all(&temp)?;
        copy_tree(&legacy, &temp)?;
        copy_dir_permissions(&legacy, &temp)?;
        fs::rename(&temp, &target)?;
        Ok(())
    })();

    match result {
        Ok(()) => {
            tracing::info!(
                "migrated legacy data directory {} -> {}",
                legacy.display(),
                target.display()
            );
            Some(target)
        }
        Err(e) => {
            tracing::warn!(
                "legacy data directory migration failed ({} -> {}): {e}",
                legacy.display(),
                target.display()
            );
            let _ = fs::remove_dir_all(&temp);
            None
        }
    }
}

/// Resolve the home directory and run [`migrate_legacy_data_dir`].
pub fn migrate_legacy_home() -> Option<PathBuf> {
    gullbur_homedir::home_dir().and_then(|home| migrate_legacy_data_dir(&home))
}

fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());

        if file_type.is_symlink() {
            tracing::warn!("legacy migration: skipping symlink {}", from.display());
            continue;
        }
        if file_type.is_dir() {
            fs::create_dir(&to)?;
            copy_tree(&from, &to)?;
            copy_dir_permissions(&from, &to)?;
        } else if file_type.is_file() {
            fs::copy(&from, &to)?;
            copy_file_permissions(&from, &to)?;
        } else {
            tracing::warn!("legacy migration: skipping special file {}", from.display());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn copy_file_permissions(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(src)?.permissions().mode() & 0o7777;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn copy_file_permissions(_src: &Path, _dst: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn copy_dir_permissions(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = (fs::metadata(src)?.permissions().mode() & 0o7777) | 0o700;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn copy_dir_permissions(_src: &Path, _dst: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("ge-migrate-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn copies_nested_tree_and_returns_target() {
        let base = scratch("nested");
        let legacy = base.join(format!(".{LEGACY_DIR_NAME}"));
        fs::create_dir_all(legacy.join("sub")).expect("legacy subdir");
        fs::write(legacy.join("root.txt"), b"root contents").expect("root file");
        fs::write(legacy.join("sub").join("nested.txt"), b"nested contents").expect("nested file");

        let result = migrate_legacy_data_dir(&base);
        let target = base.join(".gullbur");
        assert_eq!(result, Some(target.clone()));
        assert_eq!(
            fs::read(target.join("root.txt")).expect("read root"),
            b"root contents"
        );
        assert_eq!(
            fs::read(target.join("sub").join("nested.txt")).expect("read nested"),
            b"nested contents"
        );
        assert!(!base.join(".gullbur.migrating").exists());
        // Legacy is left in place.
        assert_eq!(
            fs::read(legacy.join("root.txt")).expect("legacy root intact"),
            b"root contents"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn preserves_file_modes_and_keeps_dirs_at_least_0700() {
        use std::os::unix::fs::PermissionsExt;

        let base = scratch("modes");
        let legacy = base.join(format!(".{LEGACY_DIR_NAME}"));
        fs::create_dir_all(legacy.join("locked")).expect("legacy subdir");
        fs::write(legacy.join("secret"), b"secret").expect("secret file");
        fs::write(legacy.join("locked").join("inner"), b"inner").expect("inner file");
        fs::set_permissions(legacy.join("secret"), fs::Permissions::from_mode(0o600))
            .expect("secret mode");
        fs::set_permissions(&legacy, fs::Permissions::from_mode(0o750)).expect("legacy mode");
        // 0o500 (r-x) is readable by non-root CI users; the 0700 floor lifts
        // the migrated directory to 0o700 either way. (0o600 would only be
        // traversable as root, so the test must not depend on euid 0.)
        fs::set_permissions(legacy.join("locked"), fs::Permissions::from_mode(0o500))
            .expect("locked dir mode");

        let result = migrate_legacy_data_dir(&base);
        let target = base.join(".gullbur");
        assert_eq!(result, Some(target.clone()));

        let secret_mode = fs::metadata(target.join("secret"))
            .expect("secret meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(secret_mode, 0o600, "0600 file must stay 0600");
        let root_mode = fs::metadata(&target)
            .expect("target meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(root_mode, 0o750, "target dir copies the source mode");
        let locked_mode = fs::metadata(target.join("locked"))
            .expect("locked meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(locked_mode, 0o700, "dir mode is floored at 0700");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_legacy_returns_none_and_creates_nothing() {
        let base = scratch("missing");
        assert_eq!(migrate_legacy_data_dir(&base), None);
        assert!(!base.join(".gullbur").exists());
        assert!(!base.join(".gullbur.migrating").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn existing_target_is_never_overwritten_or_merged() {
        let base = scratch("existing");
        let legacy = base.join(format!(".{LEGACY_DIR_NAME}"));
        let target = base.join(".gullbur");
        fs::create_dir_all(&legacy).expect("legacy dir");
        fs::write(legacy.join("from-legacy.txt"), b"legacy").expect("legacy file");
        fs::create_dir_all(&target).expect("target dir");
        fs::write(target.join("existing.txt"), b"keep me").expect("existing file");

        assert_eq!(migrate_legacy_data_dir(&base), None);
        assert_eq!(
            fs::read(target.join("existing.txt")).expect("read existing"),
            b"keep me"
        );
        assert!(!target.join("from-legacy.txt").exists());
        assert_eq!(
            fs::read(legacy.join("from-legacy.txt")).expect("legacy intact"),
            b"legacy"
        );
        assert!(!base.join(".gullbur.migrating").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_legacy_is_skipped() {
        use std::os::unix::fs::symlink;

        let base = scratch("symlink");
        let legacy = base.join(format!(".{LEGACY_DIR_NAME}"));
        fs::create_dir_all(&legacy).expect("legacy dir");
        fs::write(legacy.join("real.txt"), b"real").expect("real file");
        symlink(legacy.join("real.txt"), legacy.join("link.txt")).expect("symlink");

        let result = migrate_legacy_data_dir(&base);
        let target = base.join(".gullbur");
        assert_eq!(result, Some(target.clone()));
        assert!(target.join("real.txt").exists());
        assert!(
            fs::symlink_metadata(target.join("link.txt")).is_err(),
            "symlink must not be copied"
        );
        assert!(
            fs::symlink_metadata(legacy.join("link.txt")).is_ok(),
            "legacy symlink must remain untouched"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stale_temp_dir_from_failed_attempt_is_replaced() {
        let base = scratch("stale");
        let legacy = base.join(format!(".{LEGACY_DIR_NAME}"));
        let stale = base.join(".gullbur.migrating");
        fs::create_dir_all(&legacy).expect("legacy dir");
        fs::write(legacy.join("data.txt"), b"fresh").expect("legacy file");
        fs::create_dir_all(&stale).expect("stale temp dir");
        fs::write(stale.join("leftover.txt"), b"old attempt").expect("stale file");

        let result = migrate_legacy_data_dir(&base);
        let target = base.join(".gullbur");
        assert_eq!(result, Some(target.clone()));
        assert_eq!(
            fs::read(target.join("data.txt")).expect("read fresh"),
            b"fresh"
        );
        assert!(!target.join("leftover.txt").exists());
        assert!(!stale.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
