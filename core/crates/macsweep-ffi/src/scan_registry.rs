//! Asynchronous Smart Scan job registry with live progress and cancellation.

use std::any::Any;
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use macsweep_domain::models::{
    JunkCategoryGroup, ScanOptions, ScanPollResponse, ScanStatus, SecurityFinding,
};

use crate::composition::{self, BuiltSmartScan};

/// Shared registry of active and completed asynchronous Smart Scan jobs.
pub struct ScanRegistry {
    next_id: AtomicU64,
    jobs: Mutex<HashMap<u64, Arc<Mutex<ScanJob>>>>,
}

struct ScanJob {
    scan_id: u64,
    cancel: Arc<AtomicBool>,
    live_permission_denied: Arc<AtomicU64>,
    status: ScanStatus,
    phase: String,
    items_scanned: u64,
    bytes_found: u64,
    permission_denied_count: u64,
    junk_groups: Vec<JunkCategoryGroup>,
    security_findings: Vec<SecurityFinding>,
    warnings: Vec<String>,
}

impl ScanJob {
    /// Creates initial [`ScanJob`] state for a newly spawned background Smart Scan.
    fn new(scan_id: u64, cancel: Arc<AtomicBool>, live_permission_denied: Arc<AtomicU64>) -> Self {
        Self {
            scan_id,
            cancel,
            live_permission_denied,
            status: ScanStatus::Running,
            phase: "Starting".to_string(),
            items_scanned: 0,
            bytes_found: 0,
            permission_denied_count: 0,
            junk_groups: Vec::new(),
            security_findings: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Snapshots live progress, results, and atomic permission-denied counters into a poll response.
    fn to_poll_response(&self) -> ScanPollResponse {
        let live_denied = self.live_permission_denied.load(Ordering::Relaxed);
        ScanPollResponse {
            scan_id: self.scan_id,
            status: self.status,
            phase: self.phase.clone(),
            items_scanned: self.items_scanned,
            bytes_found: self.bytes_found,
            permission_denied_count: self.permission_denied_count.max(live_denied),
            junk_groups: self.junk_groups.clone(),
            security_findings: self.security_findings.clone(),
            warnings: self.warnings.clone(),
        }
    }
}

static SCAN_REGISTRY: OnceLock<ScanRegistry> = OnceLock::new();

/// Returns the global [`ScanRegistry`] singleton.
pub fn global_scan_registry() -> &'static ScanRegistry {
    SCAN_REGISTRY.get_or_init(ScanRegistry::new)
}

impl ScanRegistry {
    /// Creates an empty scan registry starting IDs at `1`.
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            jobs: Mutex::new(HashMap::new()),
        }
    }

    /// Spawns a background Smart Scan and returns its unique non-zero `scan_id`.
    pub fn start(&self, options: ScanOptions) -> Result<u64, String> {
        let cancel = Arc::new(AtomicBool::new(false));
        let live_denied = Arc::new(AtomicU64::new(0));
        let built = composition::build_smart_scan(&options, cancel, live_denied);
        self.start_with_built(built)
    }

    /// Registers `built` as an active job, spawns its worker thread, and returns its `scan_id`.
    pub(crate) fn start_with_built(&self, built: BuiltSmartScan) -> Result<u64, String> {
        let mut scan_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if scan_id == 0 {
            scan_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }

        let cancel = Arc::clone(&built.scan_ctx.cancel);
        let live_denied = Arc::clone(&built.scan_ctx.permission_denied_count);
        let job = Arc::new(Mutex::new(ScanJob::new(scan_id, cancel, live_denied)));

        {
            let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            jobs.insert(scan_id, Arc::clone(&job));
        }

        let worker_job = Arc::clone(&job);

        let spawn_res = thread::Builder::new()
            .name(format!("macsweep-scan-{scan_id}"))
            .spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    built
                        .use_case
                        .run(&built.scan_ctx, &built.security_ctx, &|progress| {
                            let mut guard = worker_job.lock().unwrap_or_else(|e| e.into_inner());
                            if guard.status == ScanStatus::Running {
                                guard.phase = progress.phase;
                                guard.items_scanned = progress.items_scanned;
                                guard.bytes_found = progress.bytes_found;
                                guard.permission_denied_count = progress.permission_denied_count;
                            }
                        })
                }));

                let mut guard = worker_job.lock().unwrap_or_else(|e| e.into_inner());
                match outcome {
                    Ok(mut result) => {
                        let mut warnings = built.ioc_warnings;
                        warnings.append(&mut result.warnings);

                        guard.status = result.status;
                        guard.phase = result.phase;
                        guard.items_scanned = result.items_scanned;
                        guard.bytes_found = result.bytes_found;
                        guard.permission_denied_count = result.permission_denied_count;
                        guard.junk_groups = result.junk_groups;
                        guard.security_findings = result.security_findings;
                        guard.warnings = warnings;
                    }
                    Err(payload) => {
                        guard.status = ScanStatus::Failed;
                        guard.phase = "Failed".to_string();
                        guard.warnings = built.ioc_warnings;
                        guard.warnings.push(format!(
                            "Smart scan worker panicked: {}",
                            panic_message(payload)
                        ));
                    }
                }
            });

        if let Err(err) = spawn_res {
            let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            jobs.remove(&scan_id);
            return Err(format!("failed to spawn smart scan thread: {err}"));
        }

        Ok(scan_id)
    }

    /// Returns a snapshot of progress or final results for `scan_id`, or `None` if unknown.
    pub fn poll(&self, scan_id: u64) -> Option<ScanPollResponse> {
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

impl Default for ScanRegistry {
    /// Returns a new empty [`ScanRegistry`].
    fn default() -> Self {
        Self::new()
    }
}

/// Extracts a human-readable string from a caught `catch_unwind` panic payload.
pub(crate) fn panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    use macsweep_domain::models::{
        Confidence, JunkCategory, JunkItem, ScanContext, ScanError, ScanStatus, SecurityContext,
    };
    use macsweep_domain::ports::JunkRule;
    use macsweep_domain::use_cases::SmartScanUseCase;

    use super::ScanRegistry;
    use crate::composition::BuiltSmartScan;

    struct FastRule;

    impl JunkRule for FastRule {
        fn id(&self) -> &'static str {
            "fast_rule"
        }

        fn category(&self) -> JunkCategory {
            JunkCategory::DevJunk
        }

        fn priority(&self) -> u8 {
            10
        }

        fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
            ctx.record_permission_denied();
            Ok(vec![JunkItem {
                id: "fast:1".into(),
                path: "/tmp/fast/item".into(),
                display_name: "item".into(),
                size_bytes: 512,
                modified_epoch_s: None,
                confidence: Confidence::High,
                default_selected: true,
            }])
        }
    }

    struct BlockingRule {
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
    }

    impl JunkRule for BlockingRule {
        fn id(&self) -> &'static str {
            "blocking_rule"
        }

        fn category(&self) -> JunkCategory {
            JunkCategory::UserCaches
        }

        fn priority(&self) -> u8 {
            20
        }

        fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
            self.entered.wait();
            self.release.wait();
            if ctx.is_cancelled() {
                return Err(ScanError::Cancelled);
            }
            Ok(Vec::new())
        }
    }

    struct PanickingRule;

    impl JunkRule for PanickingRule {
        fn id(&self) -> &'static str {
            "panic_rule"
        }

        fn category(&self) -> JunkCategory {
            JunkCategory::UserLogs
        }

        fn priority(&self) -> u8 {
            30
        }

        fn scan(&self, _ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
            panic!("simulated rule failure");
        }
    }

    #[test]
    fn streams_running_progress_and_supports_prompt_cancel() {
        let registry = ScanRegistry::new();
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        let cancel = Arc::new(AtomicBool::new(false));
        let denied = Arc::new(AtomicU64::new(0));
        let built = BuiltSmartScan {
            use_case: SmartScanUseCase::new(
                vec![
                    Box::new(FastRule),
                    Box::new(BlockingRule {
                        entered: Arc::clone(&entered),
                        release: Arc::clone(&release),
                    }),
                ],
                Vec::new(),
            ),
            scan_ctx: ScanContext {
                cancel: Arc::clone(&cancel),
                permission_denied_count: Arc::clone(&denied),
                ..ScanContext::default()
            },
            security_ctx: SecurityContext {
                cancel,
                permission_denied_count: denied,
                enable_security: false,
                ..SecurityContext::default()
            },
            ioc_warnings: vec!["ioc-warn".to_string()],
        };

        let scan_id = registry.start_with_built(built).unwrap();
        assert_eq!(scan_id, 1);

        entered.wait();
        let live = registry.poll(scan_id).expect("active scan");
        assert_eq!(live.status, ScanStatus::Running);
        assert_eq!(live.phase, "Scanning blocking_rule");
        assert_eq!(live.items_scanned, 1);
        assert_eq!(live.bytes_found, 512);
        assert_eq!(live.permission_denied_count, 1);
        assert!(live.junk_groups.is_empty());
        assert!(live.security_findings.is_empty());

        assert!(registry.cancel(scan_id));
        release.wait();

        let deadline = Instant::now() + Duration::from_secs(2);
        let terminal = loop {
            let snap = registry.poll(scan_id).unwrap();
            if snap.status != ScanStatus::Running {
                break snap;
            }
            assert!(Instant::now() < deadline, "cancelled scan hung");
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(terminal.status, ScanStatus::Cancelled);
        assert_eq!(terminal.warnings, vec!["ioc-warn".to_string()]);

        registry.drop_scan(scan_id);
        assert!(registry.poll(scan_id).is_none());
    }

    #[test]
    fn worker_panic_transitions_scan_to_failed_with_warning() {
        let registry = ScanRegistry::new();
        let built = BuiltSmartScan {
            use_case: SmartScanUseCase::new(vec![Box::new(PanickingRule)], Vec::new()),
            scan_ctx: ScanContext::default(),
            security_ctx: SecurityContext {
                enable_security: false,
                ..SecurityContext::default()
            },
            ioc_warnings: Vec::new(),
        };

        let scan_id = registry.start_with_built(built).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let terminal = loop {
            let snap = registry.poll(scan_id).unwrap();
            if snap.status != ScanStatus::Running {
                break snap;
            }
            assert!(Instant::now() < deadline, "panicked scan hung");
            thread::sleep(Duration::from_millis(5));
        };

        assert_eq!(terminal.status, ScanStatus::Failed);
        assert_eq!(terminal.phase, "Failed");
        assert!(terminal
            .warnings
            .iter()
            .any(|w| w.contains("simulated rule failure")));
    }
}
