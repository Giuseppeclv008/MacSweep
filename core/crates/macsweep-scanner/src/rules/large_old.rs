//! `LargeAndOldFilesRule` — large, stale user files capped to top 500 matches.

use std::cmp::Ordering as CmpOrdering;
use std::collections::BinaryHeap;
use std::fs::{self, Metadata};
use std::io;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use jwalk::{Parallelism, WalkDir};
use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;

use crate::walker::{
    check_cancelled, is_cloud_sync_dir, is_metadata_filename, is_permission_denied,
    is_protected_bundle, modified_epoch_s, physical_file_size, record_dir_read_error,
    record_iter_error, shared_scan_pool,
};

const LARGE_OLD_ROOTS: &[&str] = &[
    "Downloads",
    "Desktop",
    "Documents",
    "Movies",
    "Developer",
    "Pictures",
    "Music",
];
const TOP_MATCH_CAP: usize = 500;

/// Discovers large, stale user files across expanded home folders and top-level `~` files
/// using physical APFS sizes (`blocks() * 512`), skipping CloudStorage/iCloud folders,
/// capped to top 500 descending by size and always `default_selected = false`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LargeAndOldFilesRule;

impl JunkRule for LargeAndOldFilesRule {
    /// Returns the rule identifier (`"large_and_old_files"`).
    fn id(&self) -> &'static str {
        "large_and_old_files"
    }

    /// Returns [`JunkCategory::LargeAndOldFiles`].
    fn category(&self) -> JunkCategory {
        JunkCategory::LargeAndOldFiles
    }

    /// Returns priority `50`.
    fn priority(&self) -> u8 {
        50
    }

    /// Collects the top 500 user files exceeding configured physical size and age thresholds.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let min_bytes = ctx.large_file_min_bytes;
        let min_age =
            Duration::from_secs(u64::from(ctx.large_file_min_age_days).saturating_mul(86_400));
        let now = SystemTime::now();
        let use_pool = rayon::current_thread_index().is_none();

        let mut heap: BinaryHeap<HeapItem> = BinaryHeap::with_capacity(TOP_MATCH_CAP + 1);

        for rel_root in LARGE_OLD_ROOTS {
            check_cancelled(ctx)?;
            let root = ctx.home_dir.join(rel_root);
            match fs::symlink_metadata(&root) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) if is_permission_denied(&err) => {
                    ctx.record_permission_denied();
                    continue;
                }
                Err(_) => continue,
            }

            let parallelism = if use_pool {
                Parallelism::RayonExistingPool {
                    pool: Arc::clone(shared_scan_pool()),
                    busy_timeout: Some(Duration::from_millis(50)),
                }
            } else {
                Parallelism::Serial
            };

            let cancel = Arc::clone(&ctx.cancel);
            let home_for_filter = ctx.home_dir.clone();
            let walker = WalkDir::new(&root)
                .skip_hidden(false)
                .follow_links(false)
                .parallelism(parallelism)
                .process_read_dir(move |_depth, _path, _state, children| {
                    if cancel.load(Ordering::Relaxed) {
                        children.clear();
                        return;
                    }
                    children.retain(|entry_res| match entry_res {
                        Ok(entry) => {
                            if entry.file_type.is_symlink() {
                                return false;
                            }
                            if is_cloud_sync_dir(&entry.path(), &home_for_filter) {
                                return false;
                            }
                            if entry.file_type.is_dir() {
                                if let Some(name) = entry.file_name.to_str() {
                                    if is_protected_bundle(name) {
                                        return false;
                                    }
                                }
                            }
                            true
                        }
                        Err(_) => true,
                    });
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

                record_dir_read_error(&entry, ctx);
                if entry.depth == 0 || entry.file_type.is_symlink() || entry.file_type.is_dir() {
                    continue;
                }

                let file_name = entry.file_name.to_string_lossy().into_owned();
                let meta = match entry.metadata() {
                    Ok(meta) => meta,
                    Err(err) => {
                        record_iter_error(&err, ctx);
                        continue;
                    }
                };

                if let Some(item) = evaluate_large_old_file(
                    &entry.path(),
                    file_name,
                    &meta,
                    min_bytes,
                    min_age,
                    now,
                    self.id(),
                ) {
                    push_bounded(&mut heap, item);
                }
            }
        }

        collect_top_level_home_files(ctx, min_bytes, min_age, now, self.id(), &mut heap)?;

        let mut items: Vec<JunkItem> = heap.into_iter().map(|wrapped| wrapped.0).collect();
        items.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        Ok(items)
    }
}

/// Evaluates top-level non-hidden regular files directly inside `ctx.home_dir`.
fn collect_top_level_home_files(
    ctx: &ScanContext,
    min_bytes: u64,
    min_age: Duration,
    now: SystemTime,
    rule_id: &str,
    heap: &mut BinaryHeap<HeapItem>,
) -> Result<(), ScanError> {
    check_cancelled(ctx)?;
    let entries = match fs::read_dir(&ctx.home_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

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

        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if is_permission_denied(&err) => {
                ctx.record_permission_denied();
                continue;
            }
            Err(_) => continue,
        };
        if let Some(item) =
            evaluate_large_old_file(&path, name, &meta, min_bytes, min_age, now, rule_id)
        {
            push_bounded(heap, item);
        }
    }

    Ok(())
}

/// Checks whether a regular non-symlink file passes physical size and age thresholds.
fn evaluate_large_old_file(
    path: &Path,
    file_name: String,
    meta: &Metadata,
    min_bytes: u64,
    min_age: Duration,
    now: SystemTime,
    rule_id: &str,
) -> Option<JunkItem> {
    if is_metadata_filename(&file_name) || meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let size_bytes = physical_file_size(meta);
    if size_bytes < min_bytes {
        return None;
    }
    let modified = meta.modified().ok()?;
    let age = now.duration_since(modified).ok()?;
    if age < min_age {
        return None;
    }
    let path_str = path.to_string_lossy().into_owned();
    Some(JunkItem {
        id: format!("{rule_id}:{path_str}"),
        path: path_str,
        display_name: file_name,
        size_bytes,
        modified_epoch_s: modified_epoch_s(meta),
        confidence: Confidence::High,
        default_selected: false,
    })
}

/// Pushes `item` into the size-bounded max-500 min-heap, evicting the smallest entry when full.
fn push_bounded(heap: &mut BinaryHeap<HeapItem>, item: JunkItem) {
    heap.push(HeapItem(item));
    if heap.len() > TOP_MATCH_CAP {
        heap.pop();
    }
}

/// Min-heap wrapper ordering smallest `size_bytes` (and lexicographically largest path) at top,
/// so `heap.pop()` evicts the weakest candidate when maintaining the top 500 largest matches.
#[derive(Eq, PartialEq)]
struct HeapItem(JunkItem);

impl Ord for HeapItem {
    /// Orders smaller byte sizes first to turn `BinaryHeap` into a size-bounded min-heap.
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .0
            .size_bytes
            .cmp(&self.0.size_bytes)
            .then_with(|| self.0.path.cmp(&other.0.path))
    }
}

impl PartialOrd for HeapItem {
    /// Delegates partial comparison to [`Ord::cmp`].
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}
