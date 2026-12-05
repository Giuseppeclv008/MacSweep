//! Centralized macOS path safety boundary enforcement.

use std::collections::HashSet;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};

use macsweep_domain::models::{JunkCategory, SafetyError, ValidatedPath};
use macsweep_domain::ports::SafetyGuard;

const MAX_SYMLINK_HOPS: usize = 40;

const SYSTEM_DENIED_PREFIXES: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library/Apple",
    "/Applications",
    "/System/Applications",
];

const HOME_DENIED_RELATIVE_PATHS: &[&str] = &[
    "Library/Keychains",
    "Library/Mail",
    "Library/Messages",
    "Library/Safari/Bookmarks.plist",
    "Library/Application Support/AddressBook",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".config/gcloud",
    "Library/Logs/MacSweep",
];

const DEV_JUNK_EXACT_OR_DESCENDANT_RELATIVE: &[&str] = &[
    "Library/Developer/Xcode/DerivedData",
    "Library/Developer/CoreSimulator/Caches",
    "Library/Caches/Homebrew",
    "Library/Caches/pip",
    ".cargo/registry/cache",
    ".npm/_cacache",
    ".bun/install/cache",
];

const DEV_JUNK_PARENT_ONLY_RELATIVE: &[&str] = &["Library/Developer/Xcode/Archives"];

const APP_LEFTOVER_ROOTS_RELATIVE: &[&str] = &[
    "Library/Application Support",
    "Library/Preferences",
    "Library/Containers",
    "Library/Saved Application State",
    "Library/HTTPStorages",
    "Library/WebKit",
];

const LARGE_AND_OLD_ROOTS_RELATIVE: &[&str] = &["Downloads", "Desktop", "Documents", "Movies"];

/// macOS filesystem safety guard enforcing canonicalization, symlink-escape rejection,
/// hard deny-lists, and per-category allow-list roots before any deletion occurs.
#[derive(Debug, Clone)]
pub struct MacOsSafetyGuard {
    raw_home_dir: PathBuf,
    home_dir: PathBuf,
    protected_app_paths: Vec<PathBuf>,
}

impl MacOsSafetyGuard {
    /// Constructs a safety guard scoped to `home_dir` and additional `protected_app_paths`.
    pub fn new(home_dir: PathBuf, protected_app_paths: Vec<PathBuf>) -> Self {
        let raw_home_dir = normalize_lexical(&home_dir);
        let canonical_home = resolve_with_existing_ancestors(&raw_home_dir);

        let mut normalized_protected = Vec::new();
        let mut seen = HashSet::new();
        for path in protected_app_paths {
            let lexical = normalize_lexical(&path);
            let mapped = map_raw_home(&lexical, &raw_home_dir, &canonical_home);
            if seen.insert(mapped.clone()) {
                normalized_protected.push(mapped);
            }
            let resolved = resolve_with_existing_ancestors(&lexical);
            if seen.insert(resolved.clone()) {
                normalized_protected.push(resolved);
            }
        }

        Self {
            raw_home_dir,
            home_dir: canonical_home,
            protected_app_paths: normalized_protected,
        }
    }

    fn map_home(&self, lexical: &Path) -> PathBuf {
        map_raw_home(lexical, &self.raw_home_dir, &self.home_dir)
    }

    fn is_hard_denied(&self, candidate: &Path) -> bool {
        if candidate == Path::new("/") {
            return true;
        }

        if SYSTEM_DENIED_PREFIXES
            .iter()
            .any(|prefix| candidate.starts_with(Path::new(prefix)))
        {
            return true;
        }

        // Deny `/private` and anything inside it, while allowing a test `TempDir` home
        // directory that itself lives under `/private/var/folders` or `/private/tmp`.
        let private_root = Path::new("/private");
        if candidate == private_root
            || (candidate.starts_with(private_root)
                && (self.home_dir == private_root
                    || self.home_dir == Path::new("/")
                    || !candidate.starts_with(&self.home_dir)))
        {
            return true;
        }

        if HOME_DENIED_RELATIVE_PATHS
            .iter()
            .any(|rel| candidate.starts_with(self.home_dir.join(rel)))
        {
            return true;
        }

        self.protected_app_paths
            .iter()
            .any(|protected| candidate.starts_with(protected))
    }

    fn check_category_boundary(
        &self,
        candidate: &Path,
        category: JunkCategory,
    ) -> CategoryBoundary {
        match category {
            JunkCategory::DevJunk => {
                for rel in DEV_JUNK_EXACT_OR_DESCENDANT_RELATIVE {
                    let root = self.home_dir.join(rel);
                    if candidate.starts_with(&root) {
                        return CategoryBoundary::Allowed;
                    }
                }
                for rel in DEV_JUNK_PARENT_ONLY_RELATIVE {
                    let root = self.home_dir.join(rel);
                    if candidate == root {
                        return CategoryBoundary::RootDirectory;
                    }
                    if candidate.starts_with(&root) {
                        return CategoryBoundary::Allowed;
                    }
                }
                CategoryBoundary::Outside
            }
            JunkCategory::UserCaches => {
                check_strict_descendant(candidate, &self.home_dir.join("Library/Caches"))
            }
            JunkCategory::UserLogs => {
                check_strict_descendant(candidate, &self.home_dir.join("Library/Logs"))
            }
            JunkCategory::AppLeftovers => {
                check_strict_descendant_any(candidate, &self.home_dir, APP_LEFTOVER_ROOTS_RELATIVE)
            }
            JunkCategory::LargeAndOldFiles => {
                check_strict_descendant_any(candidate, &self.home_dir, LARGE_AND_OLD_ROOTS_RELATIVE)
            }
            JunkCategory::UserTrash => {
                check_strict_descendant(candidate, &self.home_dir.join(".Trash"))
            }
        }
    }

    fn detect_ancestor_symlink_escape_for_category(
        &self,
        lexical_parent: &Path,
        category: JunkCategory,
    ) -> Result<(), SafetyError> {
        let mut current = PathBuf::new();
        for component in lexical_parent.components() {
            current.push(component);
            if current.starts_with(&self.raw_home_dir) && current != self.raw_home_dir {
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let resolved = resolve_symlink_target_chain(&current)?;
                        if self.is_hard_denied(&resolved)
                            || self.check_category_boundary(&resolved, category)
                                != CategoryBoundary::Allowed
                        {
                            return Err(SafetyError::SymlinkEscape(
                                lexical_parent.display().to_string(),
                            ));
                        }
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                    Err(err) => return Err(SafetyError::Io(err.to_string())),
                }
            }
        }
        Ok(())
    }
}

impl SafetyGuard for MacOsSafetyGuard {
    fn validate(&self, path: &Path, category: JunkCategory) -> Result<ValidatedPath, SafetyError> {
        let raw_display = path.display().to_string();
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(SafetyError::OutsideAllowedRoot(raw_display));
        }

        let lexical = normalize_lexical(path);
        let mapped_lexical = self.map_home(&lexical);

        if self.is_hard_denied(&mapped_lexical) {
            return Err(SafetyError::DeniedPath(raw_display));
        }

        match self.check_category_boundary(&mapped_lexical, category) {
            CategoryBoundary::Allowed => {}
            CategoryBoundary::RootDirectory => {
                return Err(SafetyError::RootDirectoryNotAllowed(raw_display));
            }
            CategoryBoundary::Outside => {
                return Err(SafetyError::OutsideAllowedRoot(raw_display));
            }
        }

        let leaf_name = lexical
            .file_name()
            .ok_or_else(|| SafetyError::DeniedPath(raw_display.clone()))?;
        let lexical_parent = lexical
            .parent()
            .ok_or_else(|| SafetyError::DeniedPath(raw_display.clone()))?;
        let fs_parent = if matches!(path.components().next_back(), Some(Component::Normal(_))) {
            path.parent().unwrap_or(lexical_parent)
        } else {
            lexical_parent
        };

        let canon_parent = match fs::canonicalize(fs_parent) {
            Ok(canon) => canon,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.detect_ancestor_symlink_escape_for_category(lexical_parent, category)?;
                return Err(SafetyError::NotFound(raw_display));
            }
            Err(err) => return Err(SafetyError::Io(err.to_string())),
        };

        let canonical_leaf = canon_parent.join(leaf_name);

        // Verify the canonicalized path did not escape into a denied or outside location.
        if self.check_category_boundary(&canonical_leaf, category) != CategoryBoundary::Allowed {
            return Err(SafetyError::SymlinkEscape(raw_display));
        }
        if self.is_hard_denied(&canonical_leaf) {
            return Err(SafetyError::DeniedPath(raw_display));
        }

        let meta = match fs::symlink_metadata(&canonical_leaf) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(SafetyError::NotFound(raw_display));
            }
            Err(err) => return Err(SafetyError::Io(err.to_string())),
        };

        let is_symlink = meta.file_type().is_symlink();
        if is_symlink {
            let resolved_target = resolve_symlink_target_chain(&canonical_leaf)?;
            if self.is_hard_denied(&resolved_target)
                || self.check_category_boundary(&resolved_target, category)
                    != CategoryBoundary::Allowed
            {
                return Err(SafetyError::SymlinkEscape(raw_display));
            }
        }

        let is_dir = !is_symlink && meta.is_dir();
        let size_bytes = if is_symlink {
            meta.len()
        } else {
            compute_entry_size(&canonical_leaf, &meta)
        };

        Ok(ValidatedPath {
            original_path: path.to_path_buf(),
            canonical_path: canonical_leaf,
            category: Some(category),
            is_symlink,
            is_dir,
            size_bytes,
        })
    }

    fn validate_user_launch_agent(&self, path: &Path) -> Result<ValidatedPath, SafetyError> {
        let raw_display = path.display().to_string();
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(SafetyError::OutsideAllowedRoot(raw_display));
        }

        let lexical = normalize_lexical(path);
        let mapped_lexical = self.map_home(&lexical);

        if self.is_hard_denied(&mapped_lexical) {
            return Err(SafetyError::DeniedPath(raw_display));
        }

        let expected_dir = self.home_dir.join("Library/LaunchAgents");
        if mapped_lexical == expected_dir {
            return Err(SafetyError::RootDirectoryNotAllowed(raw_display));
        }
        if mapped_lexical.starts_with(Path::new("/Library")) {
            return Err(SafetyError::OutsideAllowedRoot(raw_display));
        }
        if mapped_lexical.parent() != Some(expected_dir.as_path()) {
            return Err(SafetyError::OutsideAllowedRoot(raw_display));
        }

        if mapped_lexical.extension().and_then(|e| e.to_str()) != Some("plist") {
            return Err(SafetyError::InvalidExtension(raw_display));
        }

        let raw_launch_agents = self.raw_home_dir.join("Library/LaunchAgents");
        let canon_dir = match fs::canonicalize(&raw_launch_agents) {
            Ok(canon) => canon,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(SafetyError::NotFound(raw_display));
            }
            Err(err) => return Err(SafetyError::Io(err.to_string())),
        };
        if canon_dir != expected_dir {
            return Err(SafetyError::SymlinkEscape(raw_display));
        }

        let leaf_name = lexical
            .file_name()
            .ok_or_else(|| SafetyError::OutsideAllowedRoot(raw_display.clone()))?;
        let canonical_leaf = canon_dir.join(leaf_name);

        let meta = match fs::symlink_metadata(&canonical_leaf) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(SafetyError::NotFound(raw_display));
            }
            Err(err) => return Err(SafetyError::Io(err.to_string())),
        };

        let is_symlink = meta.file_type().is_symlink();
        if is_symlink {
            let resolved_target = resolve_symlink_target_chain(&canonical_leaf)?;
            if self.is_hard_denied(&resolved_target)
                || resolved_target.parent() != Some(expected_dir.as_path())
                || resolved_target.extension().and_then(|e| e.to_str()) != Some("plist")
            {
                return Err(SafetyError::SymlinkEscape(raw_display));
            }
        } else if meta.is_dir() {
            return Err(SafetyError::InvalidExtension(raw_display));
        }

        Ok(ValidatedPath {
            original_path: path.to_path_buf(),
            canonical_path: canonical_leaf,
            category: None,
            is_symlink,
            is_dir: false,
            size_bytes: meta.len(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CategoryBoundary {
    Allowed,
    RootDirectory,
    Outside,
}

fn check_strict_descendant(candidate: &Path, root: &Path) -> CategoryBoundary {
    if candidate == root {
        CategoryBoundary::RootDirectory
    } else if candidate.starts_with(root) {
        CategoryBoundary::Allowed
    } else {
        CategoryBoundary::Outside
    }
}

fn check_strict_descendant_any(
    candidate: &Path,
    home_dir: &Path,
    relative_roots: &[&str],
) -> CategoryBoundary {
    for rel in relative_roots {
        match check_strict_descendant(candidate, &home_dir.join(rel)) {
            CategoryBoundary::Allowed => return CategoryBoundary::Allowed,
            CategoryBoundary::RootDirectory => return CategoryBoundary::RootDirectory,
            CategoryBoundary::Outside => {}
        }
    }
    CategoryBoundary::Outside
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn map_raw_home(lexical: &Path, raw_home: &Path, canonical_home: &Path) -> PathBuf {
    if raw_home != canonical_home {
        if let Ok(suffix) = lexical.strip_prefix(raw_home) {
            return if suffix.as_os_str().is_empty() {
                canonical_home.to_path_buf()
            } else {
                canonical_home.join(suffix)
            };
        }
    }
    lexical.to_path_buf()
}

fn resolve_with_existing_ancestors(path: &Path) -> PathBuf {
    let normalized = normalize_lexical(path);
    if let Ok(canon) = fs::canonicalize(&normalized) {
        return canon;
    }

    let mut suffix_parts = Vec::new();
    let mut cursor = normalized.as_path();
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            suffix_parts.push(name.to_os_string());
        }
        if let Ok(canon) = fs::canonicalize(parent) {
            let mut out = canon;
            for part in suffix_parts.iter().rev() {
                out.push(part);
            }
            return out;
        }
        cursor = parent;
    }
    normalized
}

fn resolve_symlink_target_chain(link_path: &Path) -> Result<PathBuf, SafetyError> {
    let mut current = link_path.to_path_buf();
    let mut visited = HashSet::new();

    for _ in 0..MAX_SYMLINK_HOPS {
        if !visited.insert(current.clone()) {
            return Err(SafetyError::SymlinkEscape(link_path.display().to_string()));
        }

        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&current).map_err(|e| SafetyError::Io(e.to_string()))?;
                let next = if target.is_absolute() {
                    normalize_lexical(&target)
                } else {
                    let parent = current.parent().unwrap_or_else(|| Path::new("/"));
                    normalize_lexical(&parent.join(target))
                };
                current = resolve_with_existing_ancestors_without_leaf(&next);
            }
            Ok(_) => {
                return fs::canonicalize(&current).map_err(|e| SafetyError::Io(e.to_string()));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(resolve_with_existing_ancestors(&current));
            }
            Err(err) => return Err(SafetyError::Io(err.to_string())),
        }
    }

    Err(SafetyError::SymlinkEscape(link_path.display().to_string()))
}

fn resolve_with_existing_ancestors_without_leaf(path: &Path) -> PathBuf {
    let normalized = normalize_lexical(path);
    if let (Some(parent), Some(leaf)) = (normalized.parent(), normalized.file_name()) {
        resolve_with_existing_ancestors(parent).join(leaf)
    } else {
        normalized
    }
}

fn compute_entry_size(path: &Path, root_meta: &Metadata) -> u64 {
    if !root_meta.is_dir() {
        return root_meta.len();
    }

    let mut total = 0_u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                stack.push(entry_path);
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}
