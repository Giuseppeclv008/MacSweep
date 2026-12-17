//! `InstallersAndUpdatersRule` — disk images, packages, duplicate `.app` bundles, and pending updater payloads.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use jwalk::WalkDir;
use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;

use super::app_leftovers::{collect_installed_apps, InstalledOwners};
use crate::walker::{
    check_cancelled, collect_direct_children, is_cloud_sync_dir, is_permission_denied,
    is_protected_bundle, measure_candidates, record_iter_error, walk_pool_parallelism,
    CandidateEntry,
};

/// Home-relative directories traversed recursively for forgotten installers and duplicate `.app` bundles.
const INSTALLER_SCAN_ROOTS: &[&str] = &["Downloads", "Desktop", "Documents"];

/// Maximum traversal depth inside each installer root.
const INSTALLER_SCAN_MAX_DEPTH: usize = 4;

/// File extensions treated as installer archives.
const INSTALLER_EXTENSIONS: &[&str] = &["dmg", "pkg", "iso"];

/// Discovers `.dmg`/`.pkg`/`.iso` installers, duplicate `.app` bundles already installed under
/// [`ScanContext::application_dirs`], and `~/Library/Caches/*-updater/pending/*` staging payloads.
#[derive(Debug, Default, Clone, Copy)]
pub struct InstallersAndUpdatersRule;

impl JunkRule for InstallersAndUpdatersRule {
    /// Returns the rule identifier (`"installers_and_updaters"`).
    fn id(&self) -> &'static str {
        "installers_and_updaters"
    }

    /// Returns [`JunkCategory::InstallersAndUpdaters`].
    fn category(&self) -> JunkCategory {
        JunkCategory::InstallersAndUpdaters
    }

    /// Returns priority `35`.
    fn priority(&self) -> u8 {
        35
    }

    /// Collects forgotten installers, duplicate app bundles, and pending updater payloads.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let mut owners = InstalledOwners::default();
        collect_installed_apps(&ctx.application_dirs, ctx, &mut owners)?;

        let mut candidates = Vec::new();
        let mut seen = HashSet::new();

        for rel in INSTALLER_SCAN_ROOTS {
            check_cancelled(ctx)?;
            scan_installer_root(
                &ctx.home_dir.join(rel),
                ctx,
                &owners,
                &mut seen,
                &mut candidates,
            )?;
        }

        scan_top_level_home_installers(ctx, &owners, &mut seen, &mut candidates)?;
        scan_pending_updater_caches(ctx, &mut seen, &mut candidates)?;

        measure_candidates(self.id(), candidates, ctx)
    }
}

/// Traverses `root` up to [`INSTALLER_SCAN_MAX_DEPTH`] looking for installers and duplicate `.app` bundles.
fn scan_installer_root(
    root: &Path,
    ctx: &ScanContext,
    owners: &InstalledOwners,
    seen: &mut HashSet<PathBuf>,
    candidates: &mut Vec<CandidateEntry>,
) -> Result<(), ScanError> {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return Ok(());
    };
    if root_meta.file_type().is_symlink()
        || !root_meta.is_dir()
        || is_cloud_sync_dir(root, &ctx.home_dir)
    {
        return Ok(());
    }

    let flag = ctx.cancel.clone();
    let home = ctx.home_dir.clone();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .skip_hidden(true)
        .max_depth(INSTALLER_SCAN_MAX_DEPTH)
        .parallelism(walk_pool_parallelism())
        .process_read_dir(move |_depth, _path, _state, children| {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                children.clear();
                return;
            }
            for child_res in children.iter_mut() {
                let Ok(child) = child_res.as_mut() else {
                    continue;
                };
                if child.file_type().is_symlink() || !child.file_type().is_dir() {
                    continue;
                }
                let name = child.file_name().to_string_lossy();
                let child_path = child.path();
                if is_protected_bundle(&name)
                    || is_app_bundle_name(&name)
                    || is_cloud_sync_dir(&child_path, &home)
                {
                    child.read_children = None;
                }
            }
        });

    for entry_res in walker {
        check_cancelled(ctx)?;
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) => {
                record_iter_error(&err, ctx);
                continue;
            }
        };
        if entry.depth() == 0 || entry.file_type().is_symlink() {
            continue;
        }
        let path = entry.path();
        if is_cloud_sync_dir(&path, &ctx.home_dir) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };

        evaluate_installer_or_duplicate_app(&path, meta, owners, ctx, seen, candidates);
    }

    Ok(())
}

/// Inspects depth-1 non-hidden entries directly inside `ctx.home_dir`.
fn scan_top_level_home_installers(
    ctx: &ScanContext,
    owners: &InstalledOwners,
    seen: &mut HashSet<PathBuf>,
    candidates: &mut Vec<CandidateEntry>,
) -> Result<(), ScanError> {
    let entries = match fs::read_dir(&ctx.home_dir) {
        Ok(entries) => entries,
        Err(err) => {
            if is_permission_denied(&err) {
                ctx.record_permission_denied();
            }
            return Ok(());
        }
    };

    for entry_res in entries {
        check_cancelled(ctx)?;
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        evaluate_installer_or_duplicate_app(&path, meta, owners, ctx, seen, candidates);
    }

    Ok(())
}

/// Scans `~/Library/Caches/*-updater/pending/*` for staged auto-updater downloads.
fn scan_pending_updater_caches(
    ctx: &ScanContext,
    seen: &mut HashSet<PathBuf>,
    candidates: &mut Vec<CandidateEntry>,
) -> Result<(), ScanError> {
    let caches_root = ctx.home_dir.join("Library/Caches");
    let updater_dirs = collect_direct_children(&caches_root, ctx, |name, _path, meta| {
        if !meta.file_type().is_symlink()
            && meta.is_dir()
            && name.to_ascii_lowercase().ends_with("-updater")
        {
            Some((Confidence::High, true))
        } else {
            None
        }
    })?;

    for updater in updater_dirs {
        check_cancelled(ctx)?;
        let pending_dir = updater.path.join("pending");
        let pending_entries = collect_direct_children(&pending_dir, ctx, |_name, _path, meta| {
            if meta.file_type().is_symlink() {
                None
            } else {
                Some((Confidence::High, true))
            }
        })?;
        for entry in pending_entries {
            if seen.insert(entry.path.clone()) {
                candidates.push(entry);
            }
        }
    }

    Ok(())
}

/// Classifies a single non-symlink file or directory as an installer archive or duplicate `.app`.
fn evaluate_installer_or_duplicate_app(
    path: &Path,
    meta: fs::Metadata,
    owners: &InstalledOwners,
    ctx: &ScanContext,
    seen: &mut HashSet<PathBuf>,
    candidates: &mut Vec<CandidateEntry>,
) {
    if meta.is_dir() {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return;
        };
        if !is_app_bundle_name(name) || is_inside_application_dirs(path, &ctx.application_dirs) {
            return;
        }
        let Some(bundle_id) = read_app_bundle_id(path) else {
            return;
        };
        if owners.contains_bundle_id(&bundle_id) && seen.insert(path.to_path_buf()) {
            candidates.push(CandidateEntry {
                path: path.to_path_buf(),
                display_name: format!("{name} (Already installed)"),
                meta,
                confidence: Confidence::High,
                default_selected: false,
            });
        }
        return;
    }

    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return;
    };
    if !INSTALLER_EXTENSIONS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(ext))
    {
        return;
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);

    if !seen.insert(path.to_path_buf()) {
        return;
    }

    if owners.matches_installer_stem(stem) {
        candidates.push(CandidateEntry {
            path: path.to_path_buf(),
            display_name: format!("{file_name} (Already installed)"),
            meta,
            confidence: Confidence::High,
            default_selected: true,
        });
    } else {
        candidates.push(CandidateEntry {
            path: path.to_path_buf(),
            display_name: file_name.to_owned(),
            meta,
            confidence: Confidence::Ambiguous,
            default_selected: false,
        });
    }
}

/// Returns `true` when `name` ends with `.app` (case-insensitive) and has a non-empty base name.
fn is_app_bundle_name(name: &str) -> bool {
    name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".app")
}

/// Returns `true` when `path` is located inside any configured application directory.
fn is_inside_application_dirs(path: &Path, application_dirs: &[PathBuf]) -> bool {
    application_dirs
        .iter()
        .any(|app_dir| path.starts_with(app_dir))
}

/// Reads `CFBundleIdentifier` from `<app_bundle>/Contents/Info.plist`, ignoring unreadable bundles.
fn read_app_bundle_id(app_bundle: &Path) -> Option<String> {
    let info_plist = app_bundle.join("Contents/Info.plist");
    let meta = fs::symlink_metadata(&info_plist).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let val = plist::Value::from_file(info_plist).ok()?;
    val.as_dictionary()?
        .get("CFBundleIdentifier")?
        .as_string()
        .map(str::to_owned)
}
