//! Prompt-free Full Disk Access (FDA) probe.

use std::env;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

const TCC_DB_PATH: &str = "/Library/Application Support/com.apple.TCC/TCC.db";

/// Checks macOS Full Disk Access without triggering OS authorization dialogs.
///
/// Probes `/Library/Application Support/com.apple.TCC/TCC.db` first, falling back to
/// `~/Library/Safari` and `~/Library/Messages` if `TCC.db` returns `ENOENT`.
/// Returns `1` if granted, `0` if not granted (`EPERM`/`EACCES`), or `-1` on error.
pub fn check_fda() -> i32 {
    let mut fallbacks = Vec::new();
    if let Some(home) = env::var_os("HOME").filter(|h| !h.is_empty()) {
        let home_dir = PathBuf::from(home);
        fallbacks.push(home_dir.join("Library/Safari"));
        fallbacks.push(home_dir.join("Library/Messages"));
    }

    check_fda_with_paths(Path::new(TCC_DB_PATH), &fallbacks)
}

/// Executes [`check_fda`] against injectable primary TCC database and fallback paths.
pub(crate) fn check_fda_with_paths(tcc_db: &Path, fallback_paths: &[PathBuf]) -> i32 {
    match probe_readable(tcc_db) {
        ProbeOutcome::Readable => return 1,
        ProbeOutcome::Denied => return 0,
        ProbeOutcome::NotFound => {}
        ProbeOutcome::Error => return -1,
    }

    for path in fallback_paths {
        match probe_readable(path) {
            ProbeOutcome::Readable => return 1,
            ProbeOutcome::Denied => return 0,
            ProbeOutcome::NotFound => continue,
            ProbeOutcome::Error => return -1,
        }
    }

    -1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Readable,
    Denied,
    NotFound,
    Error,
}

/// Probes whether a file or directory can be opened for reading without prompting macOS TCC.
fn probe_readable(path: &Path) -> ProbeOutcome {
    match File::open(path) {
        Ok(_) => ProbeOutcome::Readable,
        Err(err) if is_permission_denied(&err) => ProbeOutcome::Denied,
        Err(err) if err.kind() == io::ErrorKind::NotFound => ProbeOutcome::NotFound,
        Err(err) if is_is_a_directory(&err) => match fs::read_dir(path) {
            Ok(_) => ProbeOutcome::Readable,
            Err(dir_err) if is_permission_denied(&dir_err) => ProbeOutcome::Denied,
            Err(dir_err) if dir_err.kind() == io::ErrorKind::NotFound => ProbeOutcome::NotFound,
            Err(_) => ProbeOutcome::Error,
        },
        Err(_) => ProbeOutcome::Error,
    }
}

/// Returns `true` for permission-denied errors (`PermissionDenied`, `EPERM`, or `EACCES`).
fn is_permission_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(1 | 13))
}

/// Returns `true` when `err` corresponds to Unix `EISDIR` (`21`).
fn is_is_a_directory(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(21) // EISDIR on macOS/Linux
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::check_fda_with_paths;

    struct RestorePerms {
        path: PathBuf,
        mode: u32,
    }

    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.path, Permissions::from_mode(self.mode));
        }
    }

    #[test]
    fn readable_tcc_db_returns_granted() {
        let dir = TempDir::new().unwrap();
        let tcc = dir.path().join("TCC.db");
        fs::write(&tcc, b"sqlite").unwrap();

        assert_eq!(check_fda_with_paths(&tcc, &[]), 1);
    }

    #[test]
    fn enoent_tcc_falls_back_to_readable_and_denied_dirs() {
        let dir = TempDir::new().unwrap();
        let missing_tcc = dir.path().join("missing-TCC.db");
        let safari_dir = dir.path().join("Safari");
        fs::create_dir_all(&safari_dir).unwrap();

        assert_eq!(
            check_fda_with_paths(&missing_tcc, std::slice::from_ref(&safari_dir)),
            1
        );

        let missing_safari = dir.path().join("missing-Safari");
        let denied_messages = dir.path().join("Messages");
        fs::create_dir_all(&denied_messages).unwrap();
        fs::set_permissions(&denied_messages, Permissions::from_mode(0o000)).unwrap();
        let _guard = RestorePerms {
            path: denied_messages.clone(),
            mode: 0o755,
        };

        // Running as non-root denies access (`0`); as root (`USER == root`), kernel permits (`1`).
        let expected = if is_root_user() { 1 } else { 0 };
        assert_eq!(
            check_fda_with_paths(&missing_tcc, &[missing_safari.clone(), denied_messages]),
            expected
        );

        assert_eq!(check_fda_with_paths(&missing_tcc, &[missing_safari]), -1);
    }

    fn is_root_user() -> bool {
        std::env::var_os("USER").is_some_and(|u| u == "root")
    }
}
