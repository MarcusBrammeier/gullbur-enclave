//! Minimal home-directory resolution.
//!
//! On Unix the home directory is `$HOME` when set and non-empty. On Windows it
//! is `%USERPROFILE%` when set and non-empty. No environment lookup is cached;
//! callers that mutate the environment between calls (tests) see fresh values.

use std::ffi::OsString;
use std::path::PathBuf;

/// Resolve the current user's home directory.
///
/// Returns `None` when the platform or environment does not provide a
/// non-empty home-directory variable.
pub fn home_dir() -> Option<PathBuf> {
    #[cfg(any(unix, windows))]
    {
        home_dir_from(|key| std::env::var_os(key))
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

#[cfg(any(unix, windows))]
fn home_dir_from<F>(lookup: F) -> Option<PathBuf>
where
    F: FnOnce(&str) -> Option<OsString>,
{
    #[cfg(unix)]
    let variable = "HOME";
    #[cfg(windows)]
    let variable = "USERPROFILE";

    lookup(variable)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(unix, windows))]
    const HOME_VARIABLE: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

    #[cfg(any(unix, windows))]
    #[test]
    fn returns_value_from_lookup() {
        let resolved = home_dir_from(|key| {
            assert_eq!(key, HOME_VARIABLE);
            Some(OsString::from("/home/alice"))
        });
        assert_eq!(resolved, Some(PathBuf::from("/home/alice")));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn missing_variable_resolves_to_none() {
        let requested = std::cell::Cell::new(false);
        let resolved = home_dir_from(|_| {
            requested.set(true);
            None
        });
        assert_eq!(resolved, None);
        assert!(requested.get(), "lookup must be consulted");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn empty_variable_resolves_to_none() {
        assert_eq!(home_dir_from(|_| Some(OsString::new())), None);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn only_the_expected_variable_is_read() {
        let resolved = home_dir_from(|key| {
            if key == HOME_VARIABLE {
                Some(OsString::from("/tmp/expected"))
            } else {
                None
            }
        });
        assert_eq!(resolved, Some(PathBuf::from("/tmp/expected")));
    }

    #[test]
    fn public_home_dir_matches_environment() {
        #[cfg(any(unix, windows))]
        {
            let expected = std::env::var_os(HOME_VARIABLE)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from);
            assert_eq!(home_dir(), expected);
        }
        #[cfg(not(any(unix, windows)))]
        {
            assert_eq!(home_dir(), None);
        }
    }
}
