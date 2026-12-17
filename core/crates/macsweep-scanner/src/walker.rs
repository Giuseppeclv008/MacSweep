//! Bounded `rayon` thread pool and `jwalk`-based parallel filesystem sizing utilities.

use macsweep_support::paths::normalize_lexical;
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use jwalk::{Parallelism, WalkDir};
use macsweep_domain::models::{Confidence, JunkItem, ScanContext, ScanError};
use rayon::prelude::*;

const MAX_SCAN_THREADS: usize = 4;

static SHARED_SCAN_POOL: OnceLock<Arc<rayon::ThreadPool>> = OnceLock::new();

/// Builds a bounded `rayon::ThreadPool` capped at `min(num_cpus, 4)` worker threads.
pub fn build_scan_pool() -> rayon::ThreadPool {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, MAX_SCAN_THREADS);

    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap_or_else(|_| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .expect("failed to build fallback single-threaded scan pool")
        })
}

/// Returns the process-wide shared bounded scan thread pool.
pub(crate) fn shared_scan_pool() -> &'static Arc<rayon::ThreadPool> {
    SHARED_SCAN_POOL.get_or_init(|| Arc::new(build_scan_pool()))
}

/// Returns `jwalk` parallelism bound to [`shared_scan_pool`].
pub(crate) fn walk_pool_parallelism() -> Parallelism {
    Parallelism::RayonExistingPool {
        pool: Arc::clone(shared_scan_pool()),
        busy_timeout: Some(Duration::from_millis(50)),
    }
}

/// Returns `Err(ScanError::Cancelled)` if the cancellation flag is set.
#[inline]
pub(crate) fn check_cancelled_flag(cancel: &AtomicBool) -> Result<(), ScanError> {
    if cancel.load(Ordering::Relaxed) {
        Err(ScanError::Cancelled)
    } else {
        Ok(())
    }
}

/// Returns `Err(ScanError::Cancelled)` if the scan context cancellation flag is set.
#[inline]
pub(crate) fn check_cancelled(ctx: &ScanContext) -> Result<(), ScanError> {
    check_cancelled_flag(&ctx.cancel)
}

/// Returns `true` when `err` represents `PermissionDenied`, `EPERM`, or `EACCES`.
pub(crate) fn is_permission_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(1 | 13))
}

/// Records permission-denied errors attached to a `jwalk` directory entry's child read.
pub(crate) fn record_dir_read_error_counter<C: jwalk::ClientState>(
    entry: &jwalk::DirEntry<C>,
    counter: &AtomicU64,
) -> bool {
    if let Some(read_err) = entry.read_children.as_ref().and_then(|rc| rc.error()) {
        if read_err.io_error().is_some_and(is_permission_denied) {
            counter.fetch_add(1, Ordering::Relaxed);
            return true;
        }
    }
    false
}

/// Records permission-denied errors attached to a `jwalk` directory entry's child read.
pub(crate) fn record_dir_read_error<C: jwalk::ClientState>(
    entry: &jwalk::DirEntry<C>,
    ctx: &ScanContext,
) -> bool {
    record_dir_read_error_counter(entry, &ctx.permission_denied_count)
}

/// Records permission-denied errors yielded directly by a `jwalk` iterator item.
pub(crate) fn record_iter_error_counter(err: &jwalk::Error, counter: &AtomicU64) -> bool {
    if err.io_error().is_some_and(is_permission_denied) {
        counter.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    false
}

/// Records permission-denied errors yielded directly by a `jwalk` iterator item.
pub(crate) fn record_iter_error(err: &jwalk::Error, ctx: &ScanContext) -> bool {
    record_iter_error_counter(err, &ctx.permission_denied_count)
}

/// Extracts whole seconds since the Unix epoch from `meta.modified()` when available.
pub(crate) fn modified_epoch_s(meta: &Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|dur| dur.as_secs())
}

/// Returns `true` for Finder metadata files (`.DS_Store`, `.localized`) skipped by rules.
pub(crate) fn is_metadata_filename(name: &str) -> bool {
    name == ".DS_Store" || name == ".localized"
}

const PROTECTED_BUNDLE_SUFFIXES: &[&str] = &[
    ".app",
    ".photoslibrary",
    ".musiclibrary",
    ".tvlibrary",
    ".fcpbundle",
    ".xcodeproj",
    ".xcworkspace",
];

/// Returns `true` for macOS app, media library, and Xcode project bundle extensions
/// skipped during flat file traversal.
pub(crate) fn is_protected_bundle(name: &str) -> bool {
    PROTECTED_BUNDLE_SUFFIXES
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// Returns `true` when `name` refers to MacSweep itself so rules never self-delete caches.
pub(crate) fn is_macsweep_entry(name: &str) -> bool {
    name.eq_ignore_ascii_case("MacSweep") || name.eq_ignore_ascii_case("local.macsweep.app")
}

/// Returns `true` if `entry_path` is a symlink whose target escapes `root_dir` or cannot be verified.
pub(crate) fn is_escaping_symlink(entry_path: &Path, root_dir: &Path) -> bool {
    let Ok(root_canon) = fs::canonicalize(root_dir) else {
        return true;
    };

    if let Ok(target_canon) = fs::canonicalize(entry_path) {
        return !target_canon.starts_with(&root_canon);
    }

    // Dangling symlink: resolve lexically relative to parent to detect obvious escapes.
    let Ok(link_target) = fs::read_link(entry_path) else {
        return true;
    };
    let resolved_lexical = if link_target.is_absolute() {
        normalize_lexical(&link_target)
    } else {
        let base = entry_path.parent().unwrap_or(root_dir);
        normalize_lexical(&base.join(&link_target))
    };
    let raw_root_norm = normalize_lexical(root_dir);
    !resolved_lexical.starts_with(&root_canon) && !resolved_lexical.starts_with(&raw_root_norm)
}

pub(crate) struct CandidateEntry {
    pub(crate) path: PathBuf,
    pub(crate) display_name: String,
    pub(crate) meta: Metadata,
    pub(crate) confidence: Confidence,
    pub(crate) default_selected: bool,
}

/// Lists direct children of `dir`, preserving `PermissionDenied` accounting without failing scans.
pub(crate) fn collect_direct_children<F>(
    dir: &Path,
    ctx: &ScanContext,
    mut accept: F,
) -> Result<Vec<CandidateEntry>, ScanError>
where
    F: FnMut(&str, &Path, &Metadata) -> Option<(Confidence, bool)>,
{
    check_cancelled(ctx)?;

    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            return Ok(Vec::new());
        }
        Err(err) => return Err(ScanError::Io(format!("read_dir {}: {err}", dir.display()))),
    };

    let mut out = Vec::new();
    for entry_res in entries {
        check_cancelled(ctx)?;
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) if is_permission_denied(&err) => {
                ctx.record_permission_denied();
                continue;
            }
            Err(_) => continue,
        };

        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_metadata_filename(&name) {
            continue;
        }

        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) if is_permission_denied(&err) => {
                ctx.record_permission_denied();
                continue;
            }
            Err(_) => continue,
        };

        if let Some((confidence, default_selected)) = accept(&name, &path, &meta) {
            out.push(CandidateEntry {
                path,
                display_name: name,
                meta,
                confidence,
                default_selected,
            });
        }
    }

    Ok(out)
}

/// Computes sizes across `candidates` on the bounded `rayon` pool and returns sorted [`JunkItem`]s.
pub(crate) fn measure_candidates(
    rule_id: &'static str,
    candidates: Vec<CandidateEntry>,
    ctx: &ScanContext,
) -> Result<Vec<JunkItem>, ScanError> {
    check_cancelled(ctx)?;
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = if candidates.len() == 1 || rayon::current_thread_index().is_some() {
        let use_pool = candidates.len() == 1 && rayon::current_thread_index().is_none();
        let mut results = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if let Some(item) = measure_single_candidate(rule_id, candidate, ctx, use_pool)? {
                results.push(item);
            }
        }
        results
    } else {
        let pool = shared_scan_pool();
        let mapped: Vec<Result<Option<JunkItem>, ScanError>> = pool.install(|| {
            candidates
                .into_par_iter()
                .map(|candidate| measure_single_candidate(rule_id, candidate, ctx, false))
                .collect()
        });
        let mut results = Vec::with_capacity(mapped.len());
        for res in mapped {
            if let Some(item) = res? {
                results.push(item);
            }
        }
        results
    };

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(items)
}

/// Returns the APFS physical disk footprint in bytes (`blocks * 512`), avoiding
/// inflated totals for sparse files and cloud-dataless placeholders.
pub(crate) fn physical_file_size(meta: &Metadata) -> u64 {
    if meta.file_type().is_symlink() || meta.is_dir() {
        0
    } else {
        meta.blocks().saturating_mul(512)
    }
}

/// Returns `true` when `path` equals or is inside `~/Library/CloudStorage` or `~/Library/Mobile Documents`.
pub(crate) fn is_cloud_sync_dir(path: &Path, home_dir: &Path) -> bool {
    let cloud_storage = home_dir.join("Library/CloudStorage");
    let mobile_docs = home_dir.join("Library/Mobile Documents");
    path.starts_with(&cloud_storage) || path.starts_with(&mobile_docs)
}

/// Computes the byte size for a single candidate entry (direct physical size or recursive directory sum).
fn measure_single_candidate(
    rule_id: &'static str,
    candidate: CandidateEntry,
    ctx: &ScanContext,
    use_existing_pool: bool,
) -> Result<Option<JunkItem>, ScanError> {
    check_cancelled(ctx)?;

    let size_bytes = if candidate.meta.file_type().is_symlink() {
        0
    } else if !candidate.meta.is_dir() {
        physical_file_size(&candidate.meta)
    } else {
        match compute_dir_size(&candidate.path, ctx, use_existing_pool)? {
            Some(total) => total,
            None => return Ok(None),
        }
    };

    let path_str = candidate.path.to_string_lossy().into_owned();
    Ok(Some(JunkItem {
        id: format!("{rule_id}:{path_str}"),
        path: path_str,
        display_name: candidate.display_name,
        size_bytes,
        modified_epoch_s: modified_epoch_s(&candidate.meta),
        confidence: candidate.confidence,
        default_selected: candidate.default_selected,
    }))
}

/// Sums regular file sizes under `dir` using `jwalk`, ignoring symlinks and counting `PermissionDenied`.
/// Returns `Ok(None)` if opening `dir` itself failed with `PermissionDenied`.
fn compute_dir_size(
    dir: &Path,
    ctx: &ScanContext,
    use_existing_pool: bool,
) -> Result<Option<u64>, ScanError> {
    check_cancelled(ctx)?;

    let parallelism = if use_existing_pool {
        walk_pool_parallelism()
    } else {
        Parallelism::Serial
    };

    let cancel = Arc::clone(&ctx.cancel);
    let walker = WalkDir::new(dir)
        .skip_hidden(false)
        .follow_links(false)
        .parallelism(parallelism)
        .process_read_dir(move |_depth, _path, _state, children| {
            if cancel.load(Ordering::Relaxed) {
                children.clear();
                return;
            }
            children.retain(|entry_res| match entry_res {
                Ok(entry) => !entry.file_type.is_symlink(),
                Err(_) => true,
            });
        });

    let mut total: u64 = 0;
    let mut root_permission_denied = false;

    for entry_res in walker {
        check_cancelled(ctx)?;
        match entry_res {
            Ok(entry) => {
                if record_dir_read_error(&entry, ctx) && entry.depth == 0 {
                    root_permission_denied = true;
                }
                if entry.depth == 0 || entry.file_type.is_symlink() || entry.file_type.is_dir() {
                    continue;
                }
                match entry.metadata() {
                    Ok(meta) => {
                        if !meta.file_type().is_symlink() && !meta.is_dir() {
                            total = total.saturating_add(physical_file_size(&meta));
                        }
                    }
                    Err(err) => {
                        record_iter_error(&err, ctx);
                    }
                }
            }
            Err(err) => {
                if record_iter_error(&err, ctx) && err.depth() == 0 {
                    root_permission_denied = true;
                }
            }
        }
    }

    if root_permission_denied {
        Ok(None)
    } else {
        Ok(Some(total))
    }
}
