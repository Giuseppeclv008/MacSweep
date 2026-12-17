//! Centralized macOS path safety boundary enforcement.

use macsweep_support::paths::normalize_lexical;
use macsweep_support::project_artifacts::{has_matching_artifact_manifest, is_repo_worktree_entry};
use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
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

const DEV_JUNK_ROOTS_RELATIVE: &[&str] = &[
    "Library/Developer/Xcode/DerivedData",
    "Library/Developer/Xcode/Archives",
    "Library/Developer/CoreSimulator/Caches",
    "Library/Caches/Homebrew",
    "Library/Caches/pip",
    ".cargo/registry/cache",
    ".npm/_cacache",
    ".npm/_npx",
    ".bun/install/cache",
    "Library/pnpm/store",
    ".yarn/cache",
    ".gradle/caches",
    ".minikube/cache",
    ".sonarlint/storage",
    ".platformio/.cache",
    "Library/Application Support/Code/CachedExtensionVSIXs",
    "Library/Application Support/Cursor/CachedExtensionVSIXs",
    "Library/Application Support/Antigravity/CachedExtensionVSIXs",
    ".local/share/claude/versions",
    "Library/Application Support/Claude/claude-code",
];

const PROJECT_CODE_ROOTS_RELATIVE: &[&str] = &[
    "Desktop",
    "Documents",
    "Developer",
    "Projects",
    "dev",
    "workspace",
];

const INSTALLER_ROOTS_RELATIVE: &[&str] = &["Downloads", "Desktop", "Documents"];

const APP_LEFTOVER_ROOTS_RELATIVE: &[&str] = &[
    "Library/Application Support",
    "Library/Preferences",
    "Library/Containers",
    "Library/Saved Application State",
    "Library/HTTPStorages",
    "Library/WebKit",
];

const LARGE_AND_OLD_ROOTS_RELATIVE: &[&str] = &[
    "Downloads",
    "Desktop",
    "Documents",
    "Movies",
    "Developer",
    "Pictures",
    "Music",
];

const DUPLICATE_ROOTS_RELATIVE: &[&str] = &[
    "Downloads",
    "Desktop",
    "Documents",
    "Movies",
    "Pictures",
    "Music",
];

/// macOS filesystem safety guard enforcing canonicalization, symlink-escape rejection,
/// hard deny-lists, and per-category allow-list roots before any deletion occurs.
#[derive(Debug, Clone)]
pub struct MacOsSafetyGuard {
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
            home_dir: canonical_home,
            protected_app_paths: normalized_protected,
        }
    }

    /// Returns `true` when `candidate` falls under any hard-denied system, sensitive home, or protected app path.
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

    /// Classifies `candidate` relative to the allowed root directory set of `category`.
    fn check_category_boundary(
        &self,
        candidate: &Path,
        category: JunkCategory,
    ) -> CategoryBoundary {
        match category {
            JunkCategory::DevJunk => self.check_dev_junk_boundary(candidate),
            JunkCategory::ProjectBuildArtifacts => self.check_project_artifacts_boundary(candidate),
            JunkCategory::UserCaches => {
                check_strict_descendant(candidate, &self.home_dir.join("Library/Caches"))
            }
            JunkCategory::UserLogs => {
                check_strict_descendant(candidate, &self.home_dir.join("Library/Logs"))
            }
            JunkCategory::InstallersAndUpdaters => {
                self.check_installers_updaters_boundary(candidate)
            }
            JunkCategory::AppLeftovers => {
                check_strict_descendant_any(candidate, &self.home_dir, APP_LEFTOVER_ROOTS_RELATIVE)
            }
            JunkCategory::LargeAndOldFiles => self.check_large_old_boundary(candidate),
            JunkCategory::UserTrash => {
                check_strict_descendant(candidate, &self.home_dir.join(".Trash"))
            }
            JunkCategory::DuplicateFiles => {
                check_strict_descendant_any(candidate, &self.home_dir, DUPLICATE_ROOTS_RELATIVE)
            }
        }
    }

    /// Validates `DevJunk` roots plus `.old` backups directly inside `~/.local/bin`.
    fn check_dev_junk_boundary(&self, candidate: &Path) -> CategoryBoundary {
        match check_strict_descendant_any(candidate, &self.home_dir, DEV_JUNK_ROOTS_RELATIVE) {
            CategoryBoundary::Outside => {
                let local_bin = self.home_dir.join(".local/bin");
                if candidate == local_bin {
                    return CategoryBoundary::RootDirectory;
                }
                if candidate.parent() == Some(local_bin.as_path())
                    && candidate
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".old"))
                {
                    return CategoryBoundary::Allowed;
                }
                CategoryBoundary::Outside
            }
            other => other,
        }
    }

    /// Validates manifest-verified project build artifacts or merged repo worktrees under allowed code roots.
    fn check_project_artifacts_boundary(&self, candidate: &Path) -> CategoryBoundary {
        match check_strict_descendant_any(candidate, &self.home_dir, PROJECT_CODE_ROOTS_RELATIVE) {
            CategoryBoundary::Allowed => {
                if is_repo_worktree_entry(candidate) {
                    return CategoryBoundary::Allowed;
                }
                if let (Some(dir_name), Some(parent)) = (
                    candidate.file_name().and_then(|n| n.to_str()),
                    candidate.parent(),
                ) {
                    if has_matching_artifact_manifest(dir_name, parent) {
                        return CategoryBoundary::Allowed;
                    }
                }
                CategoryBoundary::Outside
            }
            other => other,
        }
    }

    /// Validates installer images/duplicate apps in allowed roots or pending `*-updater` archives.
    fn check_installers_updaters_boundary(&self, candidate: &Path) -> CategoryBoundary {
        let caches_root = self.home_dir.join("Library/Application Support/Caches");
        if candidate == caches_root {
            return CategoryBoundary::RootDirectory;
        }
        if let Ok(rel) = candidate.strip_prefix(&caches_root) {
            let mut comps = rel.components();
            if let (Some(Component::Normal(updater)), Some(Component::Normal(pending)), third) =
                (comps.next(), comps.next(), comps.next())
            {
                let is_updater_dir = updater
                    .to_str()
                    .is_some_and(|s| s.to_ascii_lowercase().ends_with("-updater"));
                if is_updater_dir && pending == "pending" {
                    return if third.is_some() {
                        CategoryBoundary::Allowed
                    } else {
                        CategoryBoundary::RootDirectory
                    };
                }
            }
        }

        let in_installer_dir = match check_strict_descendant_any(
            candidate,
            &self.home_dir,
            INSTALLER_ROOTS_RELATIVE,
        ) {
            CategoryBoundary::Allowed => true,
            CategoryBoundary::RootDirectory => return CategoryBoundary::RootDirectory,
            CategoryBoundary::Outside => is_non_hidden_direct_home_entry(candidate, &self.home_dir),
        };

        if in_installer_dir && has_installer_or_app_extension(candidate) {
            return CategoryBoundary::Allowed;
        }

        CategoryBoundary::Outside
    }

    /// Validates `LargeAndOldFiles` roots and non-hidden top-level regular files directly in `~`.
    fn check_large_old_boundary(&self, candidate: &Path) -> CategoryBoundary {
        match check_strict_descendant_any(candidate, &self.home_dir, LARGE_AND_OLD_ROOTS_RELATIVE) {
            CategoryBoundary::Outside => {
                if is_non_hidden_direct_home_entry(candidate, &self.home_dir)
                    && fs::symlink_metadata(candidate).is_ok_and(|meta| !meta.is_dir())
                {
                    return CategoryBoundary::Allowed;
                }
                CategoryBoundary::Outside
            }
            other => other,
        }
    }

    /// Checks whether an intermediate symlink-walked path remains inside `category` allow-list roots.
    fn is_allowed_category_intermediate(&self, candidate: &Path, category: JunkCategory) -> bool {
        !self.is_hard_denied(candidate)
            && self.check_category_boundary(candidate, category) == CategoryBoundary::Allowed
    }

    /// Walks `path` segment-by-segment on disk, expanding symlinks within `MAX_SYMLINK_HOPS` and tracking escapes.
    fn resolve_path_on_disk<F>(
        &self,
        path: &Path,
        follow_leaf: bool,
        raw_display: &str,
        in_allowed_dir: F,
    ) -> Result<ResolvedPath, SafetyError>
    where
        F: Fn(&Path) -> bool,
    {
        let mut queue: VecDeque<QueueItem> = VecDeque::new();
        for comp in path.components() {
            match comp {
                Component::Prefix(_) | Component::RootDir => {}
                Component::CurDir => queue.push_back(QueueItem::Segment(OsString::from("."))),
                Component::ParentDir => queue.push_back(QueueItem::Segment(OsString::from(".."))),
                Component::Normal(seg) => queue.push_back(QueueItem::Segment(seg.to_os_string())),
            }
        }

        let mut current = PathBuf::from("/");
        let mut still_on_disk = true;
        let mut saw_symlink_in_home = false;
        let mut intermediate_escaped = false;
        let mut symlink_expansions = 0_usize;
        let mut leaf_meta: Option<Metadata> = None;

        while let Some(item) = queue.pop_front() {
            let seg = match item {
                QueueItem::Checkpoint { from_inside_home } => {
                    if from_inside_home && !in_allowed_dir(&current) {
                        intermediate_escaped = true;
                    }
                    continue;
                }
                QueueItem::Segment(s) => s,
            };

            if seg == "." {
                continue;
            }

            if seg == ".." {
                if matches!(current.components().next_back(), Some(Component::Normal(_))) {
                    current.pop();
                }
                leaf_meta = None;
                continue;
            }

            if !still_on_disk {
                current.push(&seg);
                leaf_meta = None;
                continue;
            }

            let candidate = current.join(&seg);
            match fs::symlink_metadata(&candidate) {
                Ok(meta) => {
                    let is_symlink = meta.file_type().is_symlink();
                    let has_more_segments = queue
                        .iter()
                        .any(|queued| matches!(queued, QueueItem::Segment(_)));

                    if is_symlink && (follow_leaf || has_more_segments) {
                        symlink_expansions += 1;
                        if symlink_expansions > MAX_SYMLINK_HOPS {
                            return Err(SafetyError::SymlinkEscape(raw_display.to_string()));
                        }
                        let from_inside_home = current.starts_with(&self.home_dir);
                        if from_inside_home {
                            saw_symlink_in_home = true;
                        }

                        let target = fs::read_link(&candidate).map_err(|err| {
                            if is_symlink_loop_error(&err) {
                                SafetyError::SymlinkEscape(raw_display.to_string())
                            } else {
                                SafetyError::Io(err.to_string())
                            }
                        })?;

                        queue.push_front(QueueItem::Checkpoint { from_inside_home });
                        let target_items: Vec<QueueItem> = target
                            .components()
                            .filter_map(|c| match c {
                                Component::Prefix(_) | Component::RootDir => None,
                                Component::CurDir => Some(QueueItem::Segment(OsString::from("."))),
                                Component::ParentDir => {
                                    Some(QueueItem::Segment(OsString::from("..")))
                                }
                                Component::Normal(s) => Some(QueueItem::Segment(s.to_os_string())),
                            })
                            .collect();
                        for t_item in target_items.into_iter().rev() {
                            queue.push_front(t_item);
                        }

                        if target.is_absolute() {
                            current = PathBuf::from("/");
                        }
                        leaf_meta = None;
                    } else {
                        current = candidate;
                        leaf_meta = Some(meta);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    still_on_disk = false;
                    current = candidate;
                    leaf_meta = None;
                }
                Err(err) if is_symlink_loop_error(&err) => {
                    return Err(SafetyError::SymlinkEscape(raw_display.to_string()));
                }
                Err(err) => {
                    if self.is_hard_denied(&candidate) {
                        return Err(SafetyError::DeniedPath(raw_display.to_string()));
                    }
                    return Err(SafetyError::Io(err.to_string()));
                }
            }
        }

        if still_on_disk && leaf_meta.is_none() {
            match fs::symlink_metadata(&current) {
                Ok(meta) => leaf_meta = Some(meta),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    still_on_disk = false;
                }
                Err(err) if is_symlink_loop_error(&err) => {
                    return Err(SafetyError::SymlinkEscape(raw_display.to_string()));
                }
                Err(err) => {
                    if self.is_hard_denied(&current) {
                        return Err(SafetyError::DeniedPath(raw_display.to_string()));
                    }
                    return Err(SafetyError::Io(err.to_string()));
                }
            }
        }

        Ok(ResolvedPath {
            resolved: current,
            exists: still_on_disk,
            leaf_meta,
            saw_symlink_in_home,
            intermediate_escaped,
        })
    }
}

impl SafetyGuard for MacOsSafetyGuard {
    /// Validates `path` for deletion within `category`, returning a [`ValidatedPath`] proof token.
    fn validate(&self, path: &Path, category: JunkCategory) -> Result<ValidatedPath, SafetyError> {
        let raw_display = path.display().to_string();
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(SafetyError::OutsideAllowedRoot(raw_display));
        }

        let resolved = self.resolve_path_on_disk(path, false, &raw_display, |p| {
            self.is_allowed_category_intermediate(p, category)
        })?;

        if self.is_hard_denied(&resolved.resolved) {
            return if resolved.saw_symlink_in_home {
                Err(SafetyError::SymlinkEscape(raw_display))
            } else {
                Err(SafetyError::DeniedPath(raw_display))
            };
        }

        match self.check_category_boundary(&resolved.resolved, category) {
            CategoryBoundary::Allowed => {
                if resolved.intermediate_escaped {
                    return Err(SafetyError::SymlinkEscape(raw_display));
                }
            }
            CategoryBoundary::RootDirectory => {
                return if resolved.saw_symlink_in_home || resolved.intermediate_escaped {
                    Err(SafetyError::SymlinkEscape(raw_display))
                } else {
                    Err(SafetyError::RootDirectoryNotAllowed(raw_display))
                };
            }
            CategoryBoundary::Outside => {
                return if resolved.saw_symlink_in_home || resolved.intermediate_escaped {
                    Err(SafetyError::SymlinkEscape(raw_display))
                } else {
                    Err(SafetyError::OutsideAllowedRoot(raw_display))
                };
            }
        }

        if !resolved.exists {
            return Err(SafetyError::NotFound(raw_display));
        }

        let meta = resolved
            .leaf_meta
            .ok_or_else(|| SafetyError::NotFound(raw_display.clone()))?;
        let is_symlink = meta.file_type().is_symlink();
        if is_symlink {
            let target_resolved =
                self.resolve_path_on_disk(&resolved.resolved, true, &raw_display, |p| {
                    self.is_allowed_category_intermediate(p, category)
                })?;
            if target_resolved.intermediate_escaped
                || self.is_hard_denied(&target_resolved.resolved)
                || self.check_category_boundary(&target_resolved.resolved, category)
                    != CategoryBoundary::Allowed
            {
                return Err(SafetyError::SymlinkEscape(raw_display));
            }
        }

        let is_dir = !is_symlink && meta.is_dir();
        let size_bytes = if is_symlink {
            meta.len()
        } else {
            compute_entry_size(&resolved.resolved, &meta)
        };

        Ok(ValidatedPath {
            original_path: path.to_path_buf(),
            canonical_path: resolved.resolved,
            category: Some(category),
            is_symlink,
            is_dir,
            size_bytes,
        })
    }

    /// Validates that `path` refers to a user LaunchAgent plist inside `~/Library/LaunchAgents`.
    fn validate_user_launch_agent(&self, path: &Path) -> Result<ValidatedPath, SafetyError> {
        let raw_display = path.display().to_string();
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(SafetyError::OutsideAllowedRoot(raw_display));
        }

        let expected_dir = self.home_dir.join("Library/LaunchAgents");
        let resolved = self.resolve_path_on_disk(path, false, &raw_display, |p| {
            !self.is_hard_denied(p) && p.starts_with(&expected_dir)
        })?;

        if self.is_hard_denied(&resolved.resolved) {
            return if resolved.saw_symlink_in_home {
                Err(SafetyError::SymlinkEscape(raw_display))
            } else {
                Err(SafetyError::DeniedPath(raw_display))
            };
        }

        if resolved.resolved == expected_dir {
            return if resolved.saw_symlink_in_home || resolved.intermediate_escaped {
                Err(SafetyError::SymlinkEscape(raw_display))
            } else {
                Err(SafetyError::RootDirectoryNotAllowed(raw_display))
            };
        }

        if resolved.resolved.parent() != Some(expected_dir.as_path()) {
            return if resolved.saw_symlink_in_home || resolved.intermediate_escaped {
                Err(SafetyError::SymlinkEscape(raw_display))
            } else {
                Err(SafetyError::OutsideAllowedRoot(raw_display))
            };
        }

        if resolved.intermediate_escaped {
            return Err(SafetyError::SymlinkEscape(raw_display));
        }

        if resolved.resolved.extension().and_then(|e| e.to_str()) != Some("plist") {
            return Err(SafetyError::InvalidExtension(raw_display));
        }

        if !resolved.exists {
            return Err(SafetyError::NotFound(raw_display));
        }

        let meta = resolved
            .leaf_meta
            .ok_or_else(|| SafetyError::NotFound(raw_display.clone()))?;
        let is_symlink = meta.file_type().is_symlink();
        if is_symlink {
            let target_resolved =
                self.resolve_path_on_disk(&resolved.resolved, true, &raw_display, |p| {
                    !self.is_hard_denied(p) && p.starts_with(&expected_dir)
                })?;
            if target_resolved.intermediate_escaped
                || self.is_hard_denied(&target_resolved.resolved)
                || target_resolved.resolved.parent() != Some(expected_dir.as_path())
                || target_resolved
                    .resolved
                    .extension()
                    .and_then(|e| e.to_str())
                    != Some("plist")
            {
                return Err(SafetyError::SymlinkEscape(raw_display));
            }
        } else if meta.is_dir() {
            return Err(SafetyError::InvalidExtension(raw_display));
        }

        Ok(ValidatedPath {
            original_path: path.to_path_buf(),
            canonical_path: resolved.resolved,
            category: None,
            is_symlink,
            is_dir: false,
            size_bytes: meta.len(),
        })
    }
}

#[derive(Debug, Clone)]
enum QueueItem {
    Segment(OsString),
    Checkpoint { from_inside_home: bool },
}

struct ResolvedPath {
    resolved: PathBuf,
    exists: bool,
    leaf_meta: Option<Metadata>,
    saw_symlink_in_home: bool,
    intermediate_escaped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CategoryBoundary {
    Allowed,
    RootDirectory,
    Outside,
}

/// Returns `true` when `candidate` is a non-hidden direct child entry inside `home_dir`.
fn is_non_hidden_direct_home_entry(candidate: &Path, home_dir: &Path) -> bool {
    candidate.parent() == Some(home_dir)
        && candidate
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| !n.is_empty() && !n.starts_with('.'))
}

/// Returns `true` when `candidate` carries a `.dmg`, `.pkg`, `.iso`, or `.app` extension.
fn has_installer_or_app_extension(candidate: &Path) -> bool {
    candidate
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "dmg" | "pkg" | "iso" | "app"
            )
        })
}

/// Returns `true` if `err` represents an `ELOOP` symlink-loop error on the current OS.
fn is_symlink_loop_error(err: &io::Error) -> bool {
    #[cfg(target_os = "macos")]
    const ELOOP: i32 = 62;
    #[cfg(not(target_os = "macos"))]
    const ELOOP: i32 = 40;
    err.raw_os_error() == Some(ELOOP)
}

/// Checks whether `candidate` is strictly beneath `root`, equal to `root`, or outside it.
fn check_strict_descendant(candidate: &Path, root: &Path) -> CategoryBoundary {
    if candidate == root {
        CategoryBoundary::RootDirectory
    } else if candidate.starts_with(root) {
        CategoryBoundary::Allowed
    } else {
        CategoryBoundary::Outside
    }
}

/// Checks `candidate` against multiple relative allow-list directories under `home_dir`.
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

/// Rewrites a prefix matching `raw_home` onto `canonical_home` when symlinked home paths differ.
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

/// Canonicalizes the nearest existing ancestor directory and re-attaches non-existent trailing segments.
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

/// Sums apparent byte sizes beneath `path` without following symlinks.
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
