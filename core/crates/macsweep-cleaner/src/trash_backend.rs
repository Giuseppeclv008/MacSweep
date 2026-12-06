//! macOS Trash-first deletion and UserTrash permanent-removal adapter.

use std::fs;
use std::io;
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
    /// Verifies symlink expectations on disk and moves `target` to macOS Trash.
    fn move_to_trash(&self, target: &ValidatedPath) -> Result<(), CleanError> {
        let path = &target.canonical_path;
        let _meta = inspect_target_metadata(path, target.is_symlink)?;

        // `TrashContext::delete` canonicalizes only parent directories and passes the leaf path
        // (including symlinks) directly to `NSFileManager::trashItemAtURL` without dereferencing
        // symlink targets.
        Self::trash_item(path)
    }

    /// Permanently removes a confirmed `UserTrash` target without following leaf or inner symlinks.
    fn delete_permanently(&self, target: &ValidatedPath) -> Result<(), CleanError> {
        if target.category != Some(JunkCategory::UserTrash) {
            return Err(CleanError::Safety(SafetyError::OutsideAllowedRoot(
                target.canonical_path.display().to_string(),
            )));
        }

        let path = &target.canonical_path;
        let meta = inspect_target_metadata(path, target.is_symlink)?;

        if meta.file_type().is_symlink() || !meta.is_dir() {
            fs::remove_file(path).map_err(|err| map_io_error(path, err))
        } else {
            fs::remove_dir_all(path).map_err(|err| map_io_error(path, err))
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
}
