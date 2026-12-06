//! `LargeAndOldFilesRule` — large, stale user files capped to top 500 matches.

use std::cmp::Ordering as CmpOrdering;
use std::collections::BinaryHeap;
use std::fs;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use jwalk::{Parallelism, WalkDir};
use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;

use crate::walker::{
    check_cancelled, is_metadata_filename, is_permission_denied, modified_epoch_s,
    record_dir_read_error, record_iter_error, shared_scan_pool,
};

const LARGE_OLD_ROOTS: &[&str] = &["Downloads", "Desktop", "Documents", "Movies"];
const TOP_MATCH_CAP: usize = 500;

/// Discovers files across `~/Downloads`, `~/Desktop`, `~/Documents`, and `~/Movies`
/// meeting `large_file_min_bytes` and `large_file_min_age_days`, capped to top 500
/// descending by size and always `default_selected = false`.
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

    /// Collects the top 500 user files exceeding configured size and age thresholds.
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
                if is_metadata_filename(&file_name) {
                    continue;
                }

                let meta = match entry.metadata() {
                    Ok(meta) => meta,
                    Err(err) => {
                        record_iter_error(&err, ctx);
                        continue;
                    }
                };

                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }

                let size_bytes = meta.len();
                if size_bytes < min_bytes {
                    continue;
                }

                let Ok(modified) = meta.modified() else {
                    continue;
                };
                let Ok(age) = now.duration_since(modified) else {
                    continue;
                };
                if age < min_age {
                    continue;
                }

                let path_str = entry.path().to_string_lossy().into_owned();
                let item = JunkItem {
                    id: format!("{}:{path_str}", self.id()),
                    path: path_str,
                    display_name: file_name,
                    size_bytes,
                    modified_epoch_s: modified_epoch_s(&meta),
                    confidence: Confidence::High,
                    default_selected: false,
                };

                heap.push(HeapItem(item));
                if heap.len() > TOP_MATCH_CAP {
                    heap.pop();
                }
            }
        }

        let mut items: Vec<JunkItem> = heap.into_iter().map(|wrapped| wrapped.0).collect();
        items.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        Ok(items)
    }
}

/// Returns `true` for app and media library bundle extensions skipped during flat file traversal.
fn is_protected_bundle(name: &str) -> bool {
    name.ends_with(".app") || name.ends_with(".photoslibrary") || name.ends_with(".musiclibrary")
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
