//! Concrete security audit checks implemented against `macsweep-domain` ports.

pub mod btm_login_items;
pub mod launch_plists;
pub mod quarantine;

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use macsweep_domain::models::{SecurityContext, SecurityError};
use plist::Value;

/// Returns `Err(SecurityError::Cancelled)` when cancellation has been signaled on `ctx`.
pub(crate) fn check_cancelled(ctx: &SecurityContext) -> Result<(), SecurityError> {
    if ctx.is_cancelled() {
        Err(SecurityError::Cancelled)
    } else {
        Ok(())
    }
}

/// Returns `true` if `err` is `std::io::ErrorKind::PermissionDenied`.
pub(crate) fn is_permission_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
}

/// Returns `true` if `path` (raw or canonicalized) resides inside temporary or `/Users/Shared` directories.
pub(crate) fn is_temp_or_shared_path(path: &Path) -> bool {
    if matches_temp_or_shared_prefix(path) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(path) {
        return matches_temp_or_shared_prefix(&canon);
    }
    false
}

/// Checks whether `path` begins with `/tmp`, `/var/tmp`, or `/Users/Shared`.
fn matches_temp_or_shared_prefix(path: &Path) -> bool {
    const PREFIXES: &[&str] = &[
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/Users/Shared",
    ];
    PREFIXES.iter().any(|prefix| path.starts_with(prefix))
}

/// Returns `true` when `path` has a `.app` extension (case-insensitive).
pub(crate) fn is_mac_app_bundle(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
}

/// Resolves `CFBundleExecutable` inside an `.app` bundle while enforcing containment under `Contents/MacOS`.
pub(crate) fn resolve_app_bundle_executable(app_path: &Path) -> Option<PathBuf> {
    let info_plist = app_path.join("Contents/Info.plist");
    let Value::Dictionary(dict) = Value::from_file(&info_plist).ok()? else {
        return None;
    };
    let exec_name = dict
        .get("CFBundleExecutable")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let rel = Path::new(exec_name);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return None;
    }

    let macos_dir = app_path.join("Contents/MacOS");
    let candidate = macos_dir.join(rel);
    let canon_macos = fs::canonicalize(&macos_dir).ok()?;
    let canon_exec = fs::canonicalize(&candidate).ok()?;
    if !canon_exec.starts_with(&canon_macos) || !canon_exec.is_file() {
        return None;
    }

    Some(candidate)
}
