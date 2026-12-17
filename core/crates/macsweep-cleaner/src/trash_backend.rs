//! macOS Trash-first deletion and UserTrash permanent-removal adapter.

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use macsweep_domain::models::{CleanError, JunkCategory, SafetyError, ValidatedPath};
use macsweep_domain::ports::DeletionBackend;
use trash::macos::{DeleteMethod, TrashContextExtMacos};
use trash::TrashContext;

/// Deletion backend moving standard junk items to macOS Trash and allowing
/// permanent deletion exclusively for confirmed `JunkCategory::UserTrash` targets.
#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsTrashBackend;

impl MacOsTrashBackend {
    /// Constructs a `MacOsTrashBackend`.
    pub fn new() -> Self {
        Self
    }

    /// Invokes macOS `NSFileManager` Trash API for `path`.
    fn trash_item(path: &Path) -> Result<(), CleanError> {
        let mut ctx = TrashContext::new();
        ctx.set_delete_method(DeleteMethod::NsFileManager);
        ctx.delete(path).map_err(map_trash_error)
    }
}

impl DeletionBackend for MacOsTrashBackend {
    /// Verifies symlink expectations on disk and moves `target` to macOS Trash,
    /// unlocking restrictive permissions on user-owned subtrees if Trashing hits EACCES/EPERM.
    fn move_to_trash(&self, target: &ValidatedPath) -> Result<(), CleanError> {
        let path = &target.canonical_path;
        let _meta = inspect_target_metadata(path, target.is_symlink)?;

        // `TrashContext::delete` canonicalizes only parent directories and passes the leaf path
        // (including symlinks) directly to `NSFileManager::trashItemAtURL` without dereferencing
        // symlink targets.
        match Self::trash_item(path) {
            Ok(()) => Ok(()),
            Err(CleanError::Io(msg)) if is_permission_error_message(&msg) => {
                unlock_user_owned_subtree(path);
                Self::trash_item(path)
            }
            Err(err) => Err(err),
        }
    }

    /// Permanently removes a confirmed `UserTrash` target without following leaf or inner symlinks,
    /// unlocking user-owned restrictive permissions and retrying once on `PermissionDenied`.
    fn delete_permanently(&self, target: &ValidatedPath) -> Result<(), CleanError> {
        if target.category != Some(JunkCategory::UserTrash) {
            return Err(CleanError::Safety(SafetyError::OutsideAllowedRoot(
                target.canonical_path.display().to_string(),
            )));
        }

        let path = &target.canonical_path;
        let meta = inspect_target_metadata(path, target.is_symlink)?;

        match remove_validated_entry(path, &meta) {
            Ok(()) => Ok(()),
            Err(err) if is_io_permission_denied(&err) => {
                unlock_user_owned_subtree(path);
                let refreshed_meta = inspect_target_metadata(path, target.is_symlink)?;
                remove_validated_entry(path, &refreshed_meta).map_err(|e| map_io_error(path, e))
            }
            Err(err) => Err(map_io_error(path, err)),
        }
    }
}

/// Reads leaf symlink metadata without dereferencing and rejects unexpected symlink flips.
fn inspect_target_metadata(
    path: &Path,
    expected_symlink: bool,
) -> Result<fs::Metadata, CleanError> {
    let meta = fs::symlink_metadata(path).map_err(|err| map_io_error(path, err))?;
    if !expected_symlink && meta.file_type().is_symlink() {
        return Err(CleanError::Safety(SafetyError::SymlinkEscape(
            path.display().to_string(),
        )));
    }
    Ok(meta)
}

/// Maps `std::io::Error` into `CleanError::NotFound` or `CleanError::Io`.
fn map_io_error(path: &Path, err: io::Error) -> CleanError {
    if err.kind() == io::ErrorKind::NotFound {
        CleanError::NotFound(path.display().to_string())
    } else {
        CleanError::Io(err.to_string())
    }
}

/// Maps `trash::Error` into structured `CleanError` variants.
fn map_trash_error(err: trash::Error) -> CleanError {
    match err {
        trash::Error::CouldNotAccess { target } => CleanError::NotFound(target),
        other => CleanError::Io(other.to_string()),
    }
}

/// Removes a validated file, symlink, or directory using non-symlink-following stdlib primitives.
fn remove_validated_entry(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        fs::remove_file(path)
    } else {
        fs::remove_dir_all(path)
    }
}

/// Returns `true` when `err` represents `PermissionDenied`, `EPERM`, or `EACCES`.
fn is_io_permission_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(1 | 13))
}

/// Returns `true` when a `trash` error string describes a filesystem permission failure.
fn is_permission_error_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("permission")
        || lower.contains("not permitted")
        || lower.contains("access is denied")
        || lower.contains("eacces")
        || lower.contains("eperm")
}

/// Returns the current process effective UID.
fn current_euid() -> u32 {
    // SAFETY: `geteuid()` has no invariants or side effects and always returns the caller EUID.
    unsafe { libc::geteuid() }
}

/// Grants `0o700` on user-owned directories and `0o600` on user-owned files inside `root`,
/// skipping any symlinks and leaving entries owned by other users untouched.
fn unlock_user_owned_subtree(root: &Path) {
    unlock_subtree_with_euid(root, current_euid());
}

/// Recursive implementation of [`unlock_user_owned_subtree`] for a known effective UID.
fn unlock_subtree_with_euid(path: &Path, euid: u32) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || meta.uid() != euid {
        return;
    }

    let mode = meta.permissions().mode();
    if meta.is_dir() {
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700));
        }
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        for entry_res in entries.flatten() {
            unlock_subtree_with_euid(&entry_res.path(), euid);
        }
    } else if mode & 0o600 != 0o600 {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o600));
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink as unix_symlink;
    use std::path::PathBuf;

    use macsweep_domain::models::{CleanError, JunkCategory, SafetyError, ValidatedPath};
    use macsweep_domain::ports::DeletionBackend;
    use tempfile::TempDir;

    use super::MacOsTrashBackend;

    #[test]
    fn delete_permanently_rejects_non_user_trash_categories() {
        let temp = TempDir::new().unwrap();
        let file = temp.path().join("cache.bin");
        fs::write(&file, b"abc").unwrap();

        let target = ValidatedPath {
            original_path: file.clone(),
            canonical_path: file.clone(),
            category: Some(JunkCategory::UserCaches),
            is_symlink: false,
            is_dir: false,
            size_bytes: 3,
        };

        let backend = MacOsTrashBackend::new();
        let err = backend.delete_permanently(&target).unwrap_err();
        assert!(matches!(
            err,
            CleanError::Safety(SafetyError::OutsideAllowedRoot(_))
        ));
        assert!(file.exists());
    }

    #[test]
    fn delete_permanently_removes_user_trash_file_dir_and_symlink_without_touching_target() {
        let temp = TempDir::new().unwrap();
        let trash_dir = temp.path().join(".Trash");
        let outside_dir = temp.path().join("Documents");
        fs::create_dir_all(&trash_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let outside_secret = outside_dir.join("keep.txt");
        fs::write(&outside_secret, b"do-not-delete").unwrap();

        let backend = MacOsTrashBackend::new();

        // 1. Regular file in UserTrash
        let trashed_file = trash_dir.join("file.txt");
        fs::write(&trashed_file, b"bye").unwrap();
        backend
            .delete_permanently(&ValidatedPath {
                original_path: trashed_file.clone(),
                canonical_path: trashed_file.clone(),
                category: Some(JunkCategory::UserTrash),
                is_symlink: false,
                is_dir: false,
                size_bytes: 3,
            })
            .unwrap();
        assert!(!trashed_file.exists());

        // 2. Directory containing an inner symlink in UserTrash
        let trashed_subdir = trash_dir.join("folder");
        fs::create_dir_all(&trashed_subdir).unwrap();
        fs::write(trashed_subdir.join("inner.txt"), b"inner").unwrap();
        unix_symlink(&outside_dir, trashed_subdir.join("link_out")).unwrap();
        backend
            .delete_permanently(&ValidatedPath {
                original_path: trashed_subdir.clone(),
                canonical_path: trashed_subdir.clone(),
                category: Some(JunkCategory::UserTrash),
                is_symlink: false,
                is_dir: true,
                size_bytes: 5,
            })
            .unwrap();
        assert!(!trashed_subdir.exists());
        assert_eq!(fs::read(&outside_secret).unwrap(), b"do-not-delete");

        // 3. Leaf symlink in UserTrash
        let leaf_symlink = trash_dir.join("leaf_link");
        unix_symlink(&outside_secret, &leaf_symlink).unwrap();
        backend
            .delete_permanently(&ValidatedPath {
                original_path: leaf_symlink.clone(),
                canonical_path: leaf_symlink.clone(),
                category: Some(JunkCategory::UserTrash),
                is_symlink: true,
                is_dir: false,
                size_bytes: 0,
            })
            .unwrap();
        assert!(fs::symlink_metadata(&leaf_symlink).is_err());
        assert_eq!(fs::read(&outside_secret).unwrap(), b"do-not-delete");
    }

    #[test]
    fn move_to_trash_and_delete_permanently_reject_toctou_symlink_flip() {
        let temp = TempDir::new().unwrap();
        let target_file = temp.path().join("real.txt");
        fs::write(&target_file, b"real").unwrap();
        let link = temp.path().join("flipped");
        unix_symlink(&target_file, &link).unwrap();

        let forged = ValidatedPath {
            original_path: link.clone(),
            canonical_path: link.clone(),
            category: Some(JunkCategory::UserTrash),
            is_symlink: false,
            is_dir: false,
            size_bytes: 0,
        };

        let backend = MacOsTrashBackend::new();
        assert!(matches!(
            backend.move_to_trash(&forged),
            Err(CleanError::Safety(SafetyError::SymlinkEscape(_)))
        ));
        assert!(matches!(
            backend.delete_permanently(&forged),
            Err(CleanError::Safety(SafetyError::SymlinkEscape(_)))
        ));
        assert!(fs::symlink_metadata(&link).is_ok());

        let missing = ValidatedPath {
            original_path: PathBuf::from("/nonexistent/macsweep-missing"),
            canonical_path: temp.path().join("missing"),
            category: Some(JunkCategory::UserTrash),
            is_symlink: false,
            is_dir: false,
            size_bytes: 0,
        };
        assert!(matches!(
            backend.delete_permanently(&missing),
            Err(CleanError::NotFound(_))
        ));
    }

    #[test]
    fn delete_permanently_unlocks_readonly_user_subtree_without_modifying_symlink_target() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().unwrap();
        let trash_dir = temp.path().join(".Trash");
        let outside_dir = temp.path().join("Outside");
        fs::create_dir_all(&trash_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let outside_readonly = outside_dir.join("preserve.txt");
        fs::write(&outside_readonly, b"keep-readonly").unwrap();
        fs::set_permissions(&outside_readonly, fs::Permissions::from_mode(0o444)).unwrap();

        let locked_root = trash_dir.join("locked-bundle");
        let nested_dir = locked_root.join("inner");
        let locked_file = nested_dir.join("secret.bin");
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(&locked_file, b"locked-payload").unwrap();
        unix_symlink(&outside_readonly, locked_root.join("escape_link")).unwrap();

        // Lock child file and child/parent directories cleanly bottom-up.
        fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&nested_dir, fs::Permissions::from_mode(0o355)).unwrap();
        fs::set_permissions(&locked_root, fs::Permissions::from_mode(0o555)).unwrap();

        let backend = MacOsTrashBackend::new();
        let result = backend.delete_permanently(&ValidatedPath {
            original_path: locked_root.clone(),
            canonical_path: locked_root.clone(),
            category: Some(JunkCategory::UserTrash),
            is_symlink: false,
            is_dir: true,
            size_bytes: 14,
        });

        // Clean up outside readonly mode first before asserting in case assertions unwind.
        let outside_mode = fs::symlink_metadata(&outside_readonly)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let _ = fs::set_permissions(&outside_readonly, fs::Permissions::from_mode(0o644));

        assert!(
            result.is_ok(),
            "expected locked subtree removal: {result:?}"
        );
        assert!(!locked_root.exists());
        assert_eq!(outside_mode, 0o444);
        assert_eq!(fs::read(&outside_readonly).unwrap(), b"keep-readonly");
    }
}
