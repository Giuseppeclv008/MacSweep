//! Asynchronous duplicate file scan job registry with live progress and cancellation.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use macsweep_domain::models::{
    DuplicateGroup, DuplicateScanOptions, DuplicateScanPollResponse, ScanError, ScanStatus,
};
use macsweep_scanner::scan_duplicates;

use crate::composition;
use crate::scan_registry::panic_message;

/// Shared registry of active and completed asynchronous duplicate file scan jobs.
pub struct DuplicateScanRegistry {
    next_id: AtomicU64,
    jobs: Mutex<HashMap<u64, Arc<Mutex<DuplicateScanJob>>>>,
}

struct DuplicateScanJob {
    scan_id: u64,
    cancel: Arc<AtomicBool>,
    live_permission_denied: Arc<AtomicU64>,
    status: ScanStatus,
    phase: String,
    files_scanned: u64,
    groups_found: u64,
    reclaimable_bytes: u64,
    permission_denied_count: u64,
    groups: Vec<DuplicateGroup>,
    warnings: Vec<String>,
}

impl DuplicateScanJob {
    /// Creates initial [`DuplicateScanJob`] state for a newly spawned background duplicate scan.
    fn new(scan_id: u64, cancel: Arc<AtomicBool>, live_permission_denied: Arc<AtomicU64>) -> Self {
        Self {
            scan_id,
            cancel,
            live_permission_denied,
            status: ScanStatus::Running,
            phase: "Starting".to_string(),
            files_scanned: 0,
            groups_found: 0,
            reclaimable_bytes: 0,
            permission_denied_count: 0,
            groups: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Snapshots live progress, results, and atomic permission-denied counters into a poll response.
    fn to_poll_response(&self) -> DuplicateScanPollResponse {
        let live_denied = self.live_permission_denied.load(Ordering::Relaxed);
        DuplicateScanPollResponse {
            scan_id: self.scan_id,
            status: self.status,
            phase: self.phase.clone(),
            files_scanned: self.files_scanned,
            groups_found: self.groups_found,
            reclaimable_bytes: self.reclaimable_bytes,
            permission_denied_count: self.permission_denied_count.max(live_denied),
            groups: self.groups.clone(),
            warnings: self.warnings.clone(),
        }
    }
}

static DUPLICATE_SCAN_REGISTRY: OnceLock<DuplicateScanRegistry> = OnceLock::new();

/// Returns the global [`DuplicateScanRegistry`] singleton.
pub fn global_duplicate_scan_registry() -> &'static DuplicateScanRegistry {
    DUPLICATE_SCAN_REGISTRY.get_or_init(DuplicateScanRegistry::new)
}

impl DuplicateScanRegistry {
    /// Creates an empty duplicate scan registry starting IDs at `1`.
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            jobs: Mutex::new(HashMap::new()),
        }
    }

    /// Spawns a background duplicate file scan under the configured home directory and returns its `scan_id`.
    pub fn start(&self, options: DuplicateScanOptions) -> Result<u64, String> {
        let home_dir = composition::effective_home_dir();
        self.start_with_home(home_dir, options)
    }

    /// Spawns a background duplicate file scan scoped to `home_dir` and returns its unique non-zero `scan_id`.
    pub fn start_with_home(
        &self,
        home_dir: PathBuf,
        options: DuplicateScanOptions,
    ) -> Result<u64, String> {
        let mut scan_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if scan_id == 0 {
            scan_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let live_denied = Arc::new(AtomicU64::new(0));
        let job = Arc::new(Mutex::new(DuplicateScanJob::new(
            scan_id,
            Arc::clone(&cancel),
            Arc::clone(&live_denied),
        )));

        {
            let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            jobs.insert(scan_id, Arc::clone(&job));
        }

        let worker_job = Arc::clone(&job);

        let spawn_res = thread::Builder::new()
            .name(format!("macsweep-dup-scan-{scan_id}"))
            .spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    scan_duplicates(&home_dir, &options, &cancel, &live_denied, |progress| {
                        let mut guard = worker_job.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.status == ScanStatus::Running {
                            guard.phase = progress.phase;
                            guard.files_scanned = progress.files_scanned;
                            guard.groups_found = progress.groups_found;
                            guard.reclaimable_bytes = progress.reclaimable_bytes;
                            guard.permission_denied_count = progress.permission_denied_count;
                        }
                    })
                }));

                let mut guard = worker_job.lock().unwrap_or_else(|e| e.into_inner());
                let final_denied = live_denied.load(Ordering::Relaxed);
                match outcome {
                    Ok(Ok((groups, warnings, files_scanned))) => {
                        let groups_found = groups.len() as u64;
                        let reclaimable_bytes = groups
                            .iter()
                            .fold(0_u64, |acc, g| acc.saturating_add(g.reclaimable_bytes));
                        guard.status = ScanStatus::Completed;
                        guard.phase = "Completed".to_string();
                        guard.files_scanned = files_scanned;
                        guard.groups_found = groups_found;
                        guard.reclaimable_bytes = reclaimable_bytes;
                        guard.permission_denied_count = final_denied;
                        guard.groups = groups;
                        guard.warnings = warnings;
                    }
                    Ok(Err(ScanError::Cancelled)) => {
                        guard.status = ScanStatus::Cancelled;
                        guard.phase = "Cancelled".to_string();
                        guard.permission_denied_count = final_denied;
                    }
                    Ok(Err(err)) => {
                        guard.status = ScanStatus::Failed;
                        guard.phase = "Failed".to_string();
                        guard.permission_denied_count = final_denied;
                        guard.warnings.push(err.to_string());
                    }
                    Err(payload) => {
                        guard.status = ScanStatus::Failed;
                        guard.phase = "Failed".to_string();
                        guard.permission_denied_count = final_denied;
                        guard.warnings.push(format!(
                            "Duplicate scan worker panicked: {}",
                            panic_message(payload)
                        ));
                    }
                }
            });

        if let Err(err) = spawn_res {
            let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            jobs.remove(&scan_id);
            return Err(format!("failed to spawn duplicate scan thread: {err}"));
        }

        Ok(scan_id)
    }

    /// Returns a snapshot of progress or final results for `scan_id`, or `None` if unknown.
    pub fn poll(&self, scan_id: u64) -> Option<DuplicateScanPollResponse> {
        let job = {
            let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            jobs.get(&scan_id).cloned()
        }?;
        let guard = job.lock().unwrap_or_else(|e| e.into_inner());
        Some(guard.to_poll_response())
    }

    /// Signals cancellation for `scan_id`. Returns `true` if the ID exists.
    pub fn cancel(&self, scan_id: u64) -> bool {
        let job = {
            let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            jobs.get(&scan_id).cloned()
        };
        let Some(job) = job else {
            return false;
        };
        let guard = job.lock().unwrap_or_else(|e| e.into_inner());
        guard.cancel.store(true, Ordering::Relaxed);
        true
    }

    /// Removes `scan_id` from the registry and cancels it if still running. Safe no-op if unknown.
    pub fn drop_scan(&self, scan_id: u64) {
        let removed = {
            let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            jobs.remove(&scan_id)
        };
        if let Some(job) = removed {
            let guard = job.lock().unwrap_or_else(|e| e.into_inner());
            guard.cancel.store(true, Ordering::Relaxed);
        }
    }
}

impl Default for DuplicateScanRegistry {
    /// Returns a new empty [`DuplicateScanRegistry`].
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::thread;
    use std::time::{Duration, Instant};

    use macsweep_domain::models::{DuplicateScanOptions, ScanStatus};
    use tempfile::TempDir;

    use super::DuplicateScanRegistry;

    #[test]
    fn duplicate_registry_completes_cancels_and_drops() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();
        fs::create_dir_all(home.join("Downloads")).unwrap();
        fs::create_dir_all(home.join("Documents")).unwrap();
        fs::write(home.join("Documents/file.bin"), vec![0xAA_u8; 2_048]).unwrap();
        fs::write(home.join("Downloads/file copy.bin"), vec![0xAA_u8; 2_048]).unwrap();

        let registry = DuplicateScanRegistry::new();
        let opts = DuplicateScanOptions {
            min_file_bytes: Some(512),
            ..Default::default()
        };

        let scan_id = registry
            .start_with_home(home.to_path_buf(), opts.clone())
            .unwrap();
        assert_eq!(scan_id, 1);

        let deadline = Instant::now() + Duration::from_secs(3);
        let terminal = loop {
            let snap = registry.poll(scan_id).unwrap();
            if snap.status != ScanStatus::Running {
                break snap;
            }
            assert!(Instant::now() < deadline, "duplicate scan hung");
            thread::sleep(Duration::from_millis(5));
        };

        assert_eq!(terminal.status, ScanStatus::Completed);
        assert_eq!(terminal.groups_found, 1);
        assert_eq!(terminal.reclaimable_bytes, 2_048);
        assert_eq!(terminal.groups.len(), 1);

        // Unknown ID handling
        assert!(registry.poll(999).is_none());
        assert!(!registry.cancel(999));

        registry.drop_scan(scan_id);
        assert!(registry.poll(scan_id).is_none());
    }
}
