//! 3-stage content-identical duplicate file scanner and keeper recommendation heuristic.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jwalk::{Parallelism, WalkDir};
use macsweep_domain::models::{
    DuplicateFileEntry, DuplicateGroup, DuplicateReasonCode, DuplicateRecommendation,
    DuplicateScanOptions, DuplicateScanProgress, ScanError,
};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::walker::{
    check_cancelled_flag, is_metadata_filename, is_permission_denied, is_protected_bundle,
    modified_epoch_s, record_dir_read_error_counter, record_iter_error_counter, shared_scan_pool,
};

const PARTIAL_HASH_BYTES: usize = 4_096;
const FULL_HASH_BUF_BYTES: usize = 65_536;
const PROGRESS_EMIT_INTERVAL: u64 = 128;

const IGNORED_DIRS: &[&str] = &[".git", ".svn", "node_modules", "target"];

#[derive(Debug, Clone)]
struct CandidateFile {
    path: PathBuf,
    rel_path: PathBuf,
    display_name: String,
    size_bytes: u64,
    modified_epoch_s: Option<u64>,
}

enum HashOutcome<T> {
    Ok(T),
    Skipped,
    PermissionDenied,
    Warning(String),
    Cancelled,
}

/// Runs the 3-stage duplicate file scanner under `home_dir` using `options`.
///
/// Stage 1 collects regular files >= `options.effective_min_bytes()`, skipping symlinks,
/// metadata files, protected bundles, VCS/build directories, and duplicate hardlinks (`dev`, `ino`),
/// and groups candidates by byte size (`len >= 2`).
/// Stage 2 computes a head+tail partial SHA-256 hash (`4 KiB` head + `4 KiB` tail) in parallel.
/// Stage 3 streams full `64 KiB`-buffered SHA-256 digests and ranks each duplicate group to
/// recommend one `Keep` original and mark remaining copies as `Remove`.
pub fn scan_duplicates<F>(
    home_dir: &Path,
    options: &DuplicateScanOptions,
    cancel: &Arc<AtomicBool>,
    live_permission_denied: &Arc<AtomicU64>,
    on_progress: F,
) -> Result<(Vec<DuplicateGroup>, Vec<String>, u64), ScanError>
where
    F: Fn(DuplicateScanProgress),
{
    check_cancelled_flag(cancel)?;

    let mut warnings = Vec::new();
    if home_dir.as_os_str().is_empty() {
        warnings.push("home directory is empty".to_string());
        return Ok((Vec::new(), warnings, 0));
    }

    let emit_progress =
        |phase: &str, files_scanned: u64, groups_found: u64, reclaimable_bytes: u64| {
            on_progress(DuplicateScanProgress {
                phase: phase.to_string(),
                files_scanned,
                groups_found,
                reclaimable_bytes,
                permission_denied_count: live_permission_denied.load(Ordering::Relaxed),
            });
        };

    emit_progress("Collecting", 0, 0, 0);

    let (size_candidates, total_files_scanned) = collect_size_candidates(
        home_dir,
        options,
        cancel,
        live_permission_denied,
        &|files_scanned| emit_progress("Collecting", files_scanned, 0, 0),
    )?;

    if size_candidates.is_empty() {
        emit_progress("Completed", total_files_scanned, 0, 0);
        return Ok((Vec::new(), warnings, total_files_scanned));
    }

    emit_progress("PartialHash", total_files_scanned, 0, 0);
    let partial_candidates = filter_by_partial_hash(
        size_candidates,
        cancel,
        live_permission_denied,
        &mut warnings,
    )?;

    if partial_candidates.is_empty() {
        emit_progress("Completed", total_files_scanned, 0, 0);
        return Ok((Vec::new(), warnings, total_files_scanned));
    }

    emit_progress("FullHash", total_files_scanned, 0, 0);
    let full_buckets = filter_by_full_hash(
        partial_candidates,
        cancel,
        live_permission_denied,
        &mut warnings,
    )?;

    check_cancelled_flag(cancel)?;

    let mut groups: Vec<DuplicateGroup> = full_buckets
        .into_iter()
        .map(|(sha256, candidates)| build_duplicate_group(sha256, candidates))
        .collect();

    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.sha256.cmp(&b.sha256))
    });
    groups.truncate(options.effective_max_groups());

    let reclaimable_bytes = groups
        .iter()
        .fold(0_u64, |acc, g| acc.saturating_add(g.reclaimable_bytes));
    let groups_found = groups.len() as u64;

    emit_progress(
        "Completed",
        total_files_scanned,
        groups_found,
        reclaimable_bytes,
    );

    Ok((groups, warnings, total_files_scanned))
}

/// Stage 1: walks configured home-relative roots, filters entries, deduplicates hardlinks, and
/// returns candidates belonging to size buckets of length >= 2 alongside `total_files_scanned`.
fn collect_size_candidates<F>(
    home_dir: &Path,
    options: &DuplicateScanOptions,
    cancel: &Arc<AtomicBool>,
    live_permission_denied: &Arc<AtomicU64>,
    on_tick: &F,
) -> Result<(Vec<CandidateFile>, u64), ScanError>
where
    F: Fn(u64),
{
    let min_bytes = options.effective_min_bytes();
    let use_pool = rayon::current_thread_index().is_none();

    let mut total_files_scanned: u64 = 0;
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut size_buckets: HashMap<u64, Vec<CandidateFile>> = HashMap::new();

    for rel_root in options.effective_roots() {
        check_cancelled_flag(cancel)?;
        let root = home_dir.join(rel_root);
        match fs::symlink_metadata(&root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    continue;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) if is_permission_denied(&err) => {
                live_permission_denied.fetch_add(1, Ordering::Relaxed);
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

        let cancel_walk = Arc::clone(cancel);
        let walker = WalkDir::new(&root)
            .skip_hidden(false)
            .follow_links(false)
            .parallelism(parallelism)
            .process_read_dir(move |_depth, _path, _state, children| {
                if cancel_walk.load(Ordering::Relaxed) {
                    children.clear();
                    return;
                }
                children.retain(|entry_res| match entry_res {
                    Ok(entry) => {
                        if entry.file_type.is_symlink() {
                            return false;
                        }
                        if entry.file_type.is_dir() {
                            let name = entry.file_name.to_string_lossy();
                            if is_protected_bundle(&name) || is_ignored_dir(&name) {
                                return false;
                            }
                        }
                        true
                    }
                    Err(_) => true,
                });
            });

        for entry_res in walker {
            check_cancelled_flag(cancel)?;
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) => {
                    record_iter_error_counter(&err, live_permission_denied);
                    continue;
                }
            };

            record_dir_read_error_counter(&entry, live_permission_denied);
            if entry.depth == 0 || entry.file_type.is_symlink() || entry.file_type.is_dir() {
                continue;
            }

            let file_name = entry.file_name.to_string_lossy().into_owned();
            if is_ignored_metadata_file(&file_name) {
                continue;
            }

            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(err) => {
                    record_iter_error_counter(&err, live_permission_denied);
                    continue;
                }
            };

            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }

            total_files_scanned = total_files_scanned.saturating_add(1);
            if total_files_scanned.is_multiple_of(PROGRESS_EMIT_INTERVAL) {
                on_tick(total_files_scanned);
            }

            let size_bytes = meta.len();
            if size_bytes < min_bytes {
                continue;
            }

            if !seen_inodes.insert((meta.dev(), meta.ino())) {
                continue;
            }

            let path = entry.path();
            let rel_path = path
                .strip_prefix(home_dir)
                .map(Path::to_path_buf)
                .unwrap_or_else(|_| PathBuf::from(rel_root).join(&file_name));

            size_buckets
                .entry(size_bytes)
                .or_default()
                .push(CandidateFile {
                    path,
                    rel_path,
                    display_name: file_name,
                    size_bytes,
                    modified_epoch_s: modified_epoch_s(&meta),
                });
        }
    }

    on_tick(total_files_scanned);

    let candidates: Vec<CandidateFile> = size_buckets
        .into_values()
        .filter(|bucket| bucket.len() >= 2)
        .flatten()
        .collect();

    Ok((candidates, total_files_scanned))
}

/// Stage 2: computes head+tail partial SHA-256 digests and retains buckets of length >= 2.
fn filter_by_partial_hash(
    candidates: Vec<CandidateFile>,
    cancel: &AtomicBool,
    live_permission_denied: &AtomicU64,
    warnings: &mut Vec<String>,
) -> Result<Vec<CandidateFile>, ScanError> {
    let hashed = map_candidates_bounded(candidates, cancel, warnings, |candidate| {
        if cancel.load(Ordering::Relaxed) {
            return HashOutcome::Cancelled;
        }
        match compute_partial_hash(&candidate.path, candidate.size_bytes) {
            Ok(digest) => HashOutcome::Ok(((candidate.size_bytes, digest), candidate)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => HashOutcome::Skipped,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => HashOutcome::Skipped,
            Err(err) if is_permission_denied(&err) => {
                live_permission_denied.fetch_add(1, Ordering::Relaxed);
                HashOutcome::PermissionDenied
            }
            Err(err) => HashOutcome::Warning(format!(
                "partial hash failed for {}: {err}",
                candidate.path.display()
            )),
        }
    })?;

    let mut buckets: HashMap<(u64, [u8; 32]), Vec<CandidateFile>> = HashMap::new();
    for (key, candidate) in hashed {
        buckets.entry(key).or_default().push(candidate);
    }

    Ok(buckets
        .into_values()
        .filter(|bucket| bucket.len() >= 2)
        .flatten()
        .collect())
}

/// Stage 3: computes full streaming SHA-256 digests and returns grouped buckets of length >= 2.
fn filter_by_full_hash(
    candidates: Vec<CandidateFile>,
    cancel: &AtomicBool,
    live_permission_denied: &AtomicU64,
    warnings: &mut Vec<String>,
) -> Result<HashMap<String, Vec<CandidateFile>>, ScanError> {
    let hashed =
        map_candidates_bounded(
            candidates,
            cancel,
            warnings,
            |candidate| match compute_full_hash(&candidate.path, candidate.size_bytes, cancel) {
                HashOutcome::Ok(sha256) => HashOutcome::Ok((sha256, candidate)),
                HashOutcome::Skipped => HashOutcome::Skipped,
                HashOutcome::PermissionDenied => {
                    live_permission_denied.fetch_add(1, Ordering::Relaxed);
                    HashOutcome::PermissionDenied
                }
                HashOutcome::Warning(msg) => HashOutcome::Warning(msg),
                HashOutcome::Cancelled => HashOutcome::Cancelled,
            },
        )?;

    let mut buckets: HashMap<String, Vec<CandidateFile>> = HashMap::new();
    for (sha256, candidate) in hashed {
        buckets.entry(sha256).or_default().push(candidate);
    }
    buckets.retain(|_, bucket| bucket.len() >= 2);
    Ok(buckets)
}

/// Maps `items` across [`shared_scan_pool`] (or sequentially if already inside a `rayon` pool),
/// propagating cancellation promptly and collecting per-item warnings.
fn map_candidates_bounded<T, R, F>(
    items: Vec<T>,
    cancel: &AtomicBool,
    warnings: &mut Vec<String>,
    worker: F,
) -> Result<Vec<R>, ScanError>
where
    T: Send,
    R: Send,
    F: Fn(T) -> HashOutcome<R> + Sync + Send,
{
    check_cancelled_flag(cancel)?;
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let local_warnings: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let run_one = |item: T| -> Result<Option<R>, ScanError> {
        match worker(item) {
            HashOutcome::Ok(val) => Ok(Some(val)),
            HashOutcome::Skipped | HashOutcome::PermissionDenied => Ok(None),
            HashOutcome::Warning(msg) => {
                local_warnings
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(msg);
                Ok(None)
            }
            HashOutcome::Cancelled => Err(ScanError::Cancelled),
        }
    };

    let outcomes: Vec<Result<Option<R>, ScanError>> = if rayon::current_thread_index().is_some() {
        let mut results = Vec::with_capacity(items.len());
        for item in items {
            let outcome = run_one(item)?;
            results.push(Ok(outcome));
        }
        results
    } else {
        shared_scan_pool().install(|| items.into_par_iter().map(run_one).collect())
    };

    if cancel.load(Ordering::Relaxed) {
        return Err(ScanError::Cancelled);
    }

    let mut collected = Vec::with_capacity(outcomes.len());
    for res in outcomes {
        if let Some(val) = res? {
            collected.push(val);
        }
    }

    let mut emitted_warnings = local_warnings
        .into_inner()
        .unwrap_or_else(|e| e.into_inner());
    warnings.append(&mut emitted_warnings);
    Ok(collected)
}

/// Computes SHA-256 over the first `4096` bytes and (when `size_bytes > 4096`) the last `4096` bytes.
fn compute_partial_hash(path: &Path, size_bytes: u64) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; PARTIAL_HASH_BYTES];

    let head_len = usize::try_from(size_bytes)
        .unwrap_or(usize::MAX)
        .min(PARTIAL_HASH_BYTES);
    file.read_exact(&mut buf[..head_len])?;
    hasher.update(&buf[..head_len]);

    if size_bytes > PARTIAL_HASH_BYTES as u64 {
        file.seek(SeekFrom::End(-(PARTIAL_HASH_BYTES as i64)))?;
        file.read_exact(&mut buf)?;
        hasher.update(buf);
    }

    Ok(hasher.finalize().into())
}

/// Computes lowercase hex SHA-256 over the full file in `64 KiB` streaming chunks.
fn compute_full_hash(path: &Path, expected_size: u64, cancel: &AtomicBool) -> HashOutcome<String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return HashOutcome::Skipped,
        Err(err) if is_permission_denied(&err) => return HashOutcome::PermissionDenied,
        Err(err) => {
            return HashOutcome::Warning(format!(
                "full hash open failed for {}: {err}",
                path.display()
            ));
        }
    };

    let mut hasher = Sha256::new();
    let mut buf = [0_u8; FULL_HASH_BUF_BYTES];
    let mut total: u64 = 0;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return HashOutcome::Cancelled;
        }
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > expected_size {
                    return HashOutcome::Skipped;
                }
                hasher.update(&buf[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if is_permission_denied(&err) => return HashOutcome::PermissionDenied,
            Err(err) => {
                return HashOutcome::Warning(format!(
                    "full hash read failed for {}: {err}",
                    path.display()
                ));
            }
        }
    }

    if total != expected_size {
        return HashOutcome::Skipped;
    }

    let digest: [u8; 32] = hasher.finalize().into();
    HashOutcome::Ok(to_lower_hex(&digest))
}

/// Encodes a 32-byte digest into a 64-character lowercase hexadecimal string.
fn to_lower_hex(bytes: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Ranks `candidates` in a duplicate group to select one `Keep` original and builds [`DuplicateGroup`].
fn build_duplicate_group(sha256: String, candidates: Vec<CandidateFile>) -> DuplicateGroup {
    let file_size_bytes = candidates.first().map_or(0, |c| c.size_bytes);
    let reclaimable_bytes =
        file_size_bytes.saturating_mul((candidates.len() as u64).saturating_sub(1));
    let files = choose_keeper(&sha256, candidates);
    let group_id = format!("dup-group:{}", &sha256[..12]);

    DuplicateGroup {
        id: group_id,
        sha256,
        file_size_bytes,
        reclaimable_bytes,
        files,
    }
}

/// Orders `candidates` by keeper priority and assigns `Keep` / `Remove` recommendations and reasons.
fn choose_keeper(sha256: &str, mut candidates: Vec<CandidateFile>) -> Vec<DuplicateFileEntry> {
    candidates.sort_by_key(keeper_sort_key);

    let mut iter = candidates.into_iter();
    let Some(keeper) = iter.next() else {
        return Vec::new();
    };
    let others: Vec<CandidateFile> = iter.collect();

    let keeper_has_copy = has_copy_pattern(&keeper.display_name);
    let keeper_priority = folder_priority(&keeper.rel_path);
    let any_other_has_copy = others.iter().any(|o| has_copy_pattern(&o.display_name));

    let keeper_reason = if !keeper_has_copy && any_other_has_copy {
        DuplicateReasonCode::CleanerFilename
    } else if others
        .iter()
        .all(|o| keeper_priority < folder_priority(&o.rel_path))
    {
        DuplicateReasonCode::PreferredFolder
    } else {
        DuplicateReasonCode::OldestOriginal
    };

    let mut entries = Vec::with_capacity(1 + others.len());
    entries.push(to_file_entry(
        sha256,
        keeper,
        DuplicateRecommendation::Keep,
        keeper_reason,
    ));

    for other in others {
        let reason = if has_copy_pattern(&other.display_name) {
            DuplicateReasonCode::CopyNamePattern
        } else if folder_priority(&other.rel_path) == 2 && keeper_priority != 2 {
            DuplicateReasonCode::DownloadsCopy
        } else {
            DuplicateReasonCode::NewerCopy
        };

        entries.push(to_file_entry(
            sha256,
            other,
            DuplicateRecommendation::Remove,
            reason,
        ));
    }

    entries
}

/// Converts a [`CandidateFile`] into a [`DuplicateFileEntry`].
fn to_file_entry(
    sha256: &str,
    candidate: CandidateFile,
    recommendation: DuplicateRecommendation,
    reason_code: DuplicateReasonCode,
) -> DuplicateFileEntry {
    let path_str = candidate.path.to_string_lossy().into_owned();
    let parent_folder = format_parent_folder(&candidate.rel_path);

    DuplicateFileEntry {
        id: format!("dup:{}:{}", &sha256[..12], path_str),
        path: path_str,
        display_name: candidate.display_name,
        parent_folder,
        size_bytes: candidate.size_bytes,
        modified_epoch_s: candidate.modified_epoch_s,
        recommendation,
        reason_code,
    }
}

/// Returns the deterministic tuple used to rank keeper preference (smaller sorts first).
fn keeper_sort_key(candidate: &CandidateFile) -> (bool, u8, usize, usize, u64, String) {
    (
        has_copy_pattern(&candidate.display_name),
        folder_priority(&candidate.rel_path),
        candidate.rel_path.components().count(),
        candidate.display_name.len(),
        candidate.modified_epoch_s.unwrap_or(u64::MAX),
        candidate.path.to_string_lossy().into_owned(),
    )
}

/// Detects common duplicate copy suffixes/tokens (case-insensitive) before the file extension.
fn has_copy_pattern(filename: &str) -> bool {
    let stem = match filename.rfind('.') {
        Some(idx) if idx > 0 => &filename[..idx],
        _ => filename,
    };
    let lower = stem.to_ascii_lowercase();

    if has_numbered_paren_suffix(&lower) {
        return true;
    }

    let base = strip_trailing_copy_number(&lower);
    base.ends_with(" copy")
        || base.ends_with(" copia")
        || base.ends_with("-copy")
        || base.ends_with("_copy")
        || base.ends_with("-copia")
        || base.ends_with("_copia")
}

/// Returns `true` when `lower` ends with `" (1)"` through `" (99)"`.
fn has_numbered_paren_suffix(lower: &str) -> bool {
    let Some(inner_rest) = lower.strip_suffix(')') else {
        return false;
    };
    let Some(open_idx) = inner_rest.rfind(" (") else {
        return false;
    };
    let digits = &inner_rest[open_idx + 2..];
    if digits.is_empty() || digits.len() > 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(digits.parse::<u8>(), Ok(1..=99))
}

/// Strips a trailing `" <digits>"` counter when preceded by a copy/copia suffix.
fn strip_trailing_copy_number(lower: &str) -> &str {
    if let Some(space_idx) = lower.rfind(' ') {
        let tail = &lower[space_idx + 1..];
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            let prefix = &lower[..space_idx];
            if prefix.ends_with(" copy")
                || prefix.ends_with(" copia")
                || prefix.ends_with("-copy")
                || prefix.ends_with("_copy")
                || prefix.ends_with("-copia")
                || prefix.ends_with("_copia")
            {
                return prefix;
            }
        }
    }
    lower
}

/// Assigns keeper folder preference (`0` Documents/Pictures/Movies/Music, `1` Desktop, `2` Downloads, `3` other).
fn folder_priority(rel_path: &Path) -> u8 {
    let Some(first) = rel_path.components().next() else {
        return 3;
    };
    let root = first.as_os_str().to_string_lossy();
    if root.eq_ignore_ascii_case("Documents")
        || root.eq_ignore_ascii_case("Pictures")
        || root.eq_ignore_ascii_case("Movies")
        || root.eq_ignore_ascii_case("Music")
    {
        0
    } else if root.eq_ignore_ascii_case("Desktop") {
        1
    } else if root.eq_ignore_ascii_case("Downloads") {
        2
    } else {
        3
    }
}

/// Formats a home-relative parent folder as `~/<rel_parent>` or `~`.
fn format_parent_folder(rel_path: &Path) -> String {
    match rel_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            format!("~/{}", parent.to_string_lossy())
        }
        _ => "~".to_string(),
    }
}

/// Returns `true` for OS metadata files ignored during duplicate scanning.
fn is_ignored_metadata_file(name: &str) -> bool {
    is_metadata_filename(name) || name.starts_with("._") || name.eq_ignore_ascii_case("Thumbs.db")
}

/// Returns `true` for VCS and dependency/build directories skipped during duplicate scanning.
fn is_ignored_dir(name: &str) -> bool {
    IGNORED_DIRS.contains(&name)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::os::unix::fs::symlink as unix_symlink;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};

    use macsweep_domain::models::{
        DuplicateReasonCode, DuplicateRecommendation, DuplicateScanOptions, ScanError,
    };
    use tempfile::TempDir;

    use super::{folder_priority, has_copy_pattern, scan_duplicates};

    /// Sets a file's modification timestamp for deterministic keeper tie-break testing.
    fn set_mtime(path: &Path, time: SystemTime) {
        let file = File::open(path).expect("open file for set_modified");
        file.set_modified(time).expect("set_modified on file");
    }

    /// Writes `bytes` at `path`, creating parent directories automatically.
    fn write_bytes(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn copy_pattern_and_folder_priority_helpers() {
        assert!(has_copy_pattern("report copy.pdf"));
        assert!(has_copy_pattern("report COPY 2.pdf"));
        assert!(has_copy_pattern("foto copia.jpg"));
        assert!(has_copy_pattern("foto-copy.png"));
        assert!(has_copy_pattern("foto_copy.png"));
        assert!(has_copy_pattern("archive (1).zip"));
        assert!(has_copy_pattern("archive (99).zip"));
        assert!(!has_copy_pattern("archive (0).zip"));
        assert!(!has_copy_pattern("archive (100).zip"));
        assert!(!has_copy_pattern("copy_utility.rs"));
        assert!(!has_copy_pattern("README"));
        assert!(!has_copy_pattern(".gitignore"));

        assert_eq!(folder_priority(Path::new("Documents/a.txt")), 0);
        assert_eq!(folder_priority(Path::new("Pictures/a.jpg")), 0);
        assert_eq!(folder_priority(Path::new("Movies/a.mov")), 0);
        assert_eq!(folder_priority(Path::new("Music/a.mp3")), 0);
        assert_eq!(folder_priority(Path::new("Desktop/a.txt")), 1);
        assert_eq!(folder_priority(Path::new("Downloads/a.txt")), 2);
        assert_eq!(folder_priority(Path::new("Other/a.txt")), 3);
    }

    #[test]
    fn finds_exact_duplicates_and_rejects_same_size_different_content() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();

        let payload_a = vec![0x41_u8; 8_192];
        let mut payload_mid_diff = payload_a.clone();
        // Same head (4096) and tail (4096), differs only in the middle? 8192 = 4096 + 4096,
        // so test > 8192 bytes where head+tail match (Stage 2 collision) and middle differs (Stage 3 rejects).
        let mut big_a = vec![0x42_u8; 16_384];
        let mut big_b = big_a.clone();
        big_b[8_000] = 0x99;
        // Also test same size with different head/tail (Stage 2 rejects).
        payload_mid_diff[0] = 0x98;

        let dup1 = home.join("Documents/report.pdf");
        let dup2 = home.join("Downloads/report copy.pdf");
        let diff_head = home.join("Desktop/other.pdf");
        let stage2_collide_a = home.join("Documents/big_a.bin");
        let stage2_collide_b = home.join("Downloads/big_b.bin");

        write_bytes(&dup1, &payload_a);
        write_bytes(&dup2, &payload_a);
        write_bytes(&diff_head, &payload_mid_diff);
        write_bytes(&stage2_collide_a, &big_a);
        write_bytes(&stage2_collide_b, &big_b);

        // Make sure big_a has no duplicate
        big_a[0] = 0x42;

        let cancel = Arc::new(AtomicBool::new(false));
        let denied = Arc::new(AtomicU64::new(0));
        let phases: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let opts = DuplicateScanOptions {
            min_file_bytes: Some(1_024),
            ..Default::default()
        };

        let (groups, warnings, total_scanned) =
            scan_duplicates(home, &opts, &cancel, &denied, |p| {
                phases.lock().unwrap().push(p.phase);
            })
            .unwrap();

        assert!(warnings.is_empty());
        assert_eq!(total_scanned, 5);
        assert_eq!(groups.len(), 1);

        let group = &groups[0];
        assert_eq!(group.file_size_bytes, 8_192);
        assert_eq!(group.reclaimable_bytes, 8_192);
        assert_eq!(group.files.len(), 2);
        assert_eq!(group.files[0].path, dup1.to_string_lossy());
        assert_eq!(group.files[0].parent_folder, "~/Documents");
        assert_eq!(group.files[0].recommendation, DuplicateRecommendation::Keep);
        assert_eq!(
            group.files[0].reason_code,
            DuplicateReasonCode::CleanerFilename
        );
        assert!(group.files[0]
            .id
            .starts_with(&format!("dup:{}:", &group.sha256[..12])));

        assert_eq!(group.files[1].path, dup2.to_string_lossy());
        assert_eq!(group.files[1].parent_folder, "~/Downloads");
        assert_eq!(
            group.files[1].recommendation,
            DuplicateRecommendation::Remove
        );
        assert_eq!(
            group.files[1].reason_code,
            DuplicateReasonCode::CopyNamePattern
        );

        let recorded_phases = phases.into_inner().unwrap();
        assert!(recorded_phases.iter().any(|p| p == "Collecting"));
        assert!(recorded_phases.iter().any(|p| p == "PartialHash"));
        assert!(recorded_phases.iter().any(|p| p == "FullHash"));
    }

    #[test]
    fn excludes_hardlinks_symlinks_metadata_and_protected_bundles() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();

        let payload = vec![0x77_u8; 4_096];
        let original = home.join("Documents/source.bin");
        write_bytes(&original, &payload);

        // Hardlink to the same inode must not form a duplicate group.
        let hardlink = home.join("Downloads/hardlink.bin");
        fs::create_dir_all(hardlink.parent().unwrap()).unwrap();
        fs::hard_link(&original, &hardlink).unwrap();

        // Symlink to the same content must be skipped.
        let symlink = home.join("Desktop/symlink.bin");
        fs::create_dir_all(symlink.parent().unwrap()).unwrap();
        unix_symlink(&original, &symlink).unwrap();

        // Metadata files and files inside protected bundles / ignored dirs must be skipped.
        write_bytes(&home.join("Downloads/.DS_Store"), &payload);
        write_bytes(&home.join("Downloads/._appledouble"), &payload);
        write_bytes(&home.join("Downloads/Thumbs.db"), &payload);
        write_bytes(&home.join("Desktop/Foo.app/Contents/MacOS/bin"), &payload);
        write_bytes(
            &home.join("Documents/project/node_modules/pkg/a.bin"),
            &payload,
        );
        write_bytes(&home.join("Documents/project/.git/objects/a.bin"), &payload);

        let cancel = Arc::new(AtomicBool::new(false));
        let denied = Arc::new(AtomicU64::new(0));
        let opts = DuplicateScanOptions {
            min_file_bytes: Some(512),
            ..Default::default()
        };

        let (groups, _, total_scanned) =
            scan_duplicates(home, &opts, &cancel, &denied, |_| {}).unwrap();

        assert!(groups.is_empty());
        // Only `original` and `hardlink` are regular non-metadata files outside protected bundles;
        // `hardlink` is deduplicated by `(dev, ino)` before bucketing so no duplicate group forms.
        assert_eq!(total_scanned, 2);
    }

    #[test]
    fn truncates_to_max_groups_sorted_by_reclaimable_bytes() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();

        write_bytes(&home.join("Documents/small_a.bin"), &[1_u8; 1_024]);
        write_bytes(&home.join("Downloads/small_b.bin"), &[1_u8; 1_024]);
        write_bytes(&home.join("Documents/big_a.bin"), &[2_u8; 4_096]);
        write_bytes(&home.join("Downloads/big_b.bin"), &[2_u8; 4_096]);

        let cancel = Arc::new(AtomicBool::new(false));
        let denied = Arc::new(AtomicU64::new(0));
        let opts = DuplicateScanOptions {
            min_file_bytes: Some(512),
            max_groups: Some(1),
            ..Default::default()
        };

        let (groups, _, _) = scan_duplicates(home, &opts, &cancel, &denied, |_| {}).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].reclaimable_bytes, 4_096);
    }

    #[test]
    fn respects_min_file_bytes_and_roots_filter() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();

        let small = vec![0x11_u8; 500];
        let large = vec![0x22_u8; 2_048];

        write_bytes(&home.join("Downloads/small_a.bin"), &small);
        write_bytes(&home.join("Downloads/small_b.bin"), &small);
        write_bytes(&home.join("Downloads/large_a.bin"), &large);
        write_bytes(&home.join("Pictures/large_b.bin"), &large);

        let cancel = Arc::new(AtomicBool::new(false));
        let denied = Arc::new(AtomicU64::new(0));

        // Only scan Downloads -> only 1 copy of large.bin is visible, and small_*.bin < 1024.
        let opts_downloads = DuplicateScanOptions {
            min_file_bytes: Some(1_024),
            roots: Some(vec!["Downloads".to_string()]),
            ..Default::default()
        };
        let (groups_dl, _, _) =
            scan_duplicates(home, &opts_downloads, &cancel, &denied, |_| {}).unwrap();
        assert!(groups_dl.is_empty());

        // Scan Downloads + Pictures with min_file_bytes = 1024 -> finds large group, ignores small group.
        let opts_both = DuplicateScanOptions {
            min_file_bytes: Some(1_024),
            roots: Some(vec!["Downloads".to_string(), "Pictures".to_string()]),
            ..Default::default()
        };
        let (groups_both, _, _) =
            scan_duplicates(home, &opts_both, &cancel, &denied, |_| {}).unwrap();
        assert_eq!(groups_both.len(), 1);
        assert_eq!(groups_both[0].file_size_bytes, 2_048);
    }

    #[test]
    fn keeper_reason_codes_cover_preferred_folder_downloads_copy_oldest_and_newer() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();

        let old_time = SystemTime::now() - Duration::from_secs(7_200);
        let new_time = SystemTime::now() - Duration::from_secs(60);

        // Group 1: Pictures (priority 0) vs Downloads (priority 2), clean names -> PreferredFolder + DownloadsCopy.
        let p1 = vec![0x31_u8; 2_048];
        let pic = home.join("Pictures/vacation.jpg");
        let dl = home.join("Downloads/vacation.jpg");
        write_bytes(&pic, &p1);
        write_bytes(&dl, &p1);

        // Group 2: Both inside Documents (same priority 0, same depth, same filename length) -> OldestOriginal + NewerCopy.
        let p2 = vec![0x32_u8; 1_024];
        let doc_old = home.join("Documents/a/notes.txt");
        let doc_new = home.join("Documents/b/notes.txt");
        write_bytes(&doc_old, &p2);
        write_bytes(&doc_new, &p2);
        set_mtime(&doc_old, old_time);
        set_mtime(&doc_new, new_time);

        let cancel = Arc::new(AtomicBool::new(false));
        let denied = Arc::new(AtomicU64::new(0));
        let opts = DuplicateScanOptions {
            min_file_bytes: Some(512),
            ..Default::default()
        };

        let (groups, _, _) = scan_duplicates(home, &opts, &cancel, &denied, |_| {}).unwrap();
        assert_eq!(groups.len(), 2);

        // Groups sorted descending by reclaimable_bytes: 2048 first, 1024 second.
        let g1 = &groups[0];
        assert_eq!(g1.files[0].path, pic.to_string_lossy());
        assert_eq!(g1.files[0].recommendation, DuplicateRecommendation::Keep);
        assert_eq!(
            g1.files[0].reason_code,
            DuplicateReasonCode::PreferredFolder
        );
        assert_eq!(g1.files[1].path, dl.to_string_lossy());
        assert_eq!(g1.files[1].recommendation, DuplicateRecommendation::Remove);
        assert_eq!(g1.files[1].reason_code, DuplicateReasonCode::DownloadsCopy);

        let g2 = &groups[1];
        assert_eq!(g2.files[0].path, doc_old.to_string_lossy());
        assert_eq!(g2.files[0].recommendation, DuplicateRecommendation::Keep);
        assert_eq!(g2.files[0].reason_code, DuplicateReasonCode::OldestOriginal);
        assert_eq!(g2.files[1].path, doc_new.to_string_lossy());
        assert_eq!(g2.files[1].recommendation, DuplicateRecommendation::Remove);
        assert_eq!(g2.files[1].reason_code, DuplicateReasonCode::NewerCopy);
    }

    #[test]
    fn cancellation_stops_duplicate_scan_promptly() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();
        write_bytes(&home.join("Downloads/a.bin"), &[1_u8; 2_048]);
        write_bytes(&home.join("Downloads/b.bin"), &[1_u8; 2_048]);

        let cancel = Arc::new(AtomicBool::new(true));
        let denied = Arc::new(AtomicU64::new(0));
        let opts = DuplicateScanOptions {
            min_file_bytes: Some(512),
            ..Default::default()
        };

        let res = scan_duplicates(home, &opts, &cancel, &denied, |_| {});
        assert_eq!(res, Err(ScanError::Cancelled));

        // Mid-scan cancellation triggered during progress callback.
        let mid_cancel = Arc::new(AtomicBool::new(false));
        let flag_clone = Arc::clone(&mid_cancel);
        let res_mid = scan_duplicates(home, &opts, &mid_cancel, &denied, |progress| {
            if progress.phase == "PartialHash" {
                flag_clone.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        });
        assert_eq!(res_mid, Err(ScanError::Cancelled));
    }
}
