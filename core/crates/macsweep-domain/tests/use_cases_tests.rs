use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use macsweep_domain::models::*;
use macsweep_domain::ports::*;
use macsweep_domain::use_cases::*;

struct StubJunkRule {
    id: &'static str,
    category: JunkCategory,
    priority: u8,
    items: Vec<(String, u64)>,
    ran: Arc<AtomicUsize>,
}

impl StubJunkRule {
    fn new(id: &'static str, category: JunkCategory, priority: u8, paths: Vec<&str>) -> Self {
        Self {
            id,
            category,
            priority,
            items: paths.into_iter().map(|p| (p.to_string(), 512)).collect(),
            ran: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn with_ran_counter(mut self, ran: Arc<AtomicUsize>) -> Self {
        self.ran = ran;
        self
    }

    fn with_sized_items(mut self, items: Vec<(&str, u64)>) -> Self {
        self.items = items
            .into_iter()
            .map(|(p, bytes)| (p.to_string(), bytes))
            .collect();
        self
    }
}

impl JunkRule for StubJunkRule {
    fn id(&self) -> &'static str {
        self.id
    }

    fn category(&self) -> JunkCategory {
        self.category
    }

    fn priority(&self) -> u8 {
        self.priority
    }

    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        self.ran.fetch_add(1, Ordering::Relaxed);
        if ctx.cancel.load(Ordering::Relaxed) {
            return Err(ScanError::Cancelled);
        }
        Ok(self
            .items
            .iter()
            .enumerate()
            .map(|(idx, (path, size_bytes))| JunkItem {
                id: format!("{}-{}", self.id, idx),
                path: path.clone(),
                display_name: path.rsplit('/').next().unwrap_or(path).to_string(),
                size_bytes: *size_bytes,
                modified_epoch_s: Some(1_700_000_000),
                confidence: Confidence::High,
                default_selected: true,
            })
            .collect())
    }
}

struct StubSecurityCheck {
    id: &'static str,
    requires_admin: bool,
    kind: FindingKind,
    ran: Arc<AtomicUsize>,
}

impl StubSecurityCheck {
    fn new(id: &'static str, requires_admin: bool, kind: FindingKind) -> Self {
        Self {
            id,
            requires_admin,
            kind,
            ran: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn with_ran_counter(mut self, ran: Arc<AtomicUsize>) -> Self {
        self.ran = ran;
        self
    }
}

impl SecurityCheck for StubSecurityCheck {
    fn id(&self) -> &'static str {
        self.id
    }

    fn requires_admin(&self) -> bool {
        self.requires_admin
    }

    fn audit(&self, _ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError> {
        self.ran.fetch_add(1, Ordering::Relaxed);
        Ok(vec![SecurityFinding {
            id: format!("finding-{}", self.id),
            kind: self.kind,
            severity: Severity::Info,
            title: format!("Finding {}", self.id),
            reason: "Stub security check".to_string(),
            item_path: format!("/tmp/{}.plist", self.id),
            executable_path: Some("/usr/bin/true".to_string()),
            sha256: None,
            ioc_match: None,
            signature_status: Some(SignatureStatus::Valid),
            signing_authority: Some("Apple".to_string()),
            team_id: None,
            can_disable_user_agent: self.kind == FindingKind::LaunchAgent,
        }])
    }
}

struct AcceptAllGuard;

impl SafetyGuard for AcceptAllGuard {
    fn validate(&self, path: &Path, category: JunkCategory) -> Result<ValidatedPath, SafetyError> {
        Ok(ValidatedPath {
            original_path: path.to_path_buf(),
            canonical_path: path.to_path_buf(),
            category: Some(category),
            is_symlink: false,
            is_dir: false,
            size_bytes: 1024,
        })
    }

    fn validate_user_launch_agent(&self, path: &Path) -> Result<ValidatedPath, SafetyError> {
        Ok(ValidatedPath {
            original_path: path.to_path_buf(),
            canonical_path: path.to_path_buf(),
            category: None,
            is_symlink: false,
            is_dir: false,
            size_bytes: 256,
        })
    }
}

struct SelectiveGuard {
    rejected_prefix: String,
}

impl SafetyGuard for SelectiveGuard {
    fn validate(&self, path: &Path, category: JunkCategory) -> Result<ValidatedPath, SafetyError> {
        let s = path.to_string_lossy();
        if s.starts_with(&self.rejected_prefix) {
            return Err(SafetyError::DeniedPath(s.into_owned()));
        }
        AcceptAllGuard.validate(path, category)
    }

    fn validate_user_launch_agent(&self, path: &Path) -> Result<ValidatedPath, SafetyError> {
        let s = path.to_string_lossy();
        if s.starts_with(&self.rejected_prefix) {
            return Err(SafetyError::OutsideAllowedRoot(s.into_owned()));
        }
        AcceptAllGuard.validate_user_launch_agent(path)
    }
}

#[derive(Default)]
struct SpyBackend {
    trashed: Mutex<Vec<PathBuf>>,
    deleted: Mutex<Vec<PathBuf>>,
}

impl SpyBackend {
    fn total_calls(&self) -> usize {
        self.trashed.lock().unwrap().len() + self.deleted.lock().unwrap().len()
    }
}

impl DeletionBackend for SpyBackend {
    fn move_to_trash(&self, target: &ValidatedPath) -> Result<(), CleanError> {
        self.trashed
            .lock()
            .unwrap()
            .push(target.original_path.clone());
        Ok(())
    }

    fn delete_permanently(&self, target: &ValidatedPath) -> Result<(), CleanError> {
        self.deleted
            .lock()
            .unwrap()
            .push(target.original_path.clone());
        Ok(())
    }
}

#[derive(Default)]
struct SpyDisabler {
    booted_out: Mutex<Vec<PathBuf>>,
}

impl UserAgentControl for SpyDisabler {
    fn bootout_user_agent(&self, plist_path: &ValidatedPath) -> Result<(), CleanError> {
        self.booted_out
            .lock()
            .unwrap()
            .push(plist_path.original_path.clone());
        Ok(())
    }
}

#[derive(Default)]
struct SpyLogSink {
    entries: Mutex<Vec<AuditLogEntry>>,
    log_path: Option<String>,
}

impl SpyLogSink {
    fn with_path(path: &str) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            log_path: Some(path.to_string()),
        }
    }
}

impl AuditLogSink for SpyLogSink {
    fn record(&self, entry: &AuditLogEntry) -> Result<(), String> {
        self.entries.lock().unwrap().push(entry.clone());
        Ok(())
    }

    fn current_log_path(&self) -> Option<String> {
        self.log_path.clone()
    }
}

struct StubTelemetryCollector {
    id: &'static str,
    lightweight: bool,
    called: Arc<AtomicBool>,
}

impl StubTelemetryCollector {
    fn new(id: &'static str, lightweight: bool, called: Arc<AtomicBool>) -> Self {
        Self {
            id,
            lightweight,
            called,
        }
    }
}

impl TelemetryCollector for StubTelemetryCollector {
    fn id(&self) -> &'static str {
        self.id
    }

    fn is_lightweight(&self) -> bool {
        self.lightweight
    }

    fn collect(&self, out: &mut TelemetrySnapshot) {
        self.called.store(true, Ordering::Relaxed);
        if self.lightweight {
            out.memory.total_bytes = 16 * 1024 * 1024 * 1024;
        } else {
            out.usb_devices.push(UsbDevice {
                name: "External SSD".to_string(),
                vendor: Some("SanDisk".to_string()),
                speed_mbps: Some(10_000),
                is_internal: false,
            });
        }
    }
}

#[test]
fn test_smart_scan_deduplicates_by_priority_and_skips_admin_checks() {
    let admin_ran = Arc::new(AtomicUsize::new(0));
    let rules: Vec<Box<dyn JunkRule>> = vec![
        Box::new(StubJunkRule::new(
            "caches",
            JunkCategory::UserCaches,
            20,
            vec!["/tmp/a/Caches/Homebrew"],
        )),
        Box::new(StubJunkRule::new(
            "dev",
            JunkCategory::DevJunk,
            10,
            vec!["/tmp/a/Caches/Homebrew"],
        )),
    ];
    let checks: Vec<Box<dyn SecurityCheck>> = vec![
        Box::new(StubSecurityCheck::new(
            "launch",
            false,
            FindingKind::LaunchAgent,
        )),
        Box::new(
            StubSecurityCheck::new("btm", true, FindingKind::LoginItem)
                .with_ran_counter(Arc::clone(&admin_ran)),
        ),
    ];
    let out = SmartScanUseCase::new(rules, checks).run(
        &ScanContext::default(),
        &SecurityContext::default(),
        &|_| {},
    );
    assert_eq!(out.status, ScanStatus::Completed);
    assert_eq!(out.junk_groups.len(), 1);
    assert_eq!(out.junk_groups[0].category, JunkCategory::DevJunk);
    assert_eq!(out.junk_groups[0].items.len(), 1);
    assert_eq!(out.security_findings.len(), 1);
    assert_eq!(out.security_findings[0].kind, FindingKind::LaunchAgent);
    assert_eq!(admin_ran.load(Ordering::Relaxed), 0);
}

#[test]
fn test_login_items_use_case_runs_only_admin_checks() {
    let non_admin_ran = Arc::new(AtomicUsize::new(0));
    let admin_ran = Arc::new(AtomicUsize::new(0));
    let checks: Vec<Box<dyn SecurityCheck>> = vec![
        Box::new(
            StubSecurityCheck::new("launch", false, FindingKind::LaunchAgent)
                .with_ran_counter(Arc::clone(&non_admin_ran)),
        ),
        Box::new(
            StubSecurityCheck::new("btm", true, FindingKind::LoginItem)
                .with_ran_counter(Arc::clone(&admin_ran)),
        ),
    ];

    let findings = LoginItemsAuditUseCase::new(checks)
        .run(&SecurityContext::default())
        .expect("admin check should succeed");

    assert_eq!(non_admin_ran.load(Ordering::Relaxed), 0);
    assert_eq!(admin_ran.load(Ordering::Relaxed), 1);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, FindingKind::LoginItem);
}

#[test]
fn test_clean_use_case_rejects_unconfirmed_permanent_trash() {
    let req = CleanRequest {
        dry_run: false,
        confirm_permanent_trash: false,
        targets: vec![CleanTarget {
            category: JunkCategory::UserTrash,
            path: "/Users/test/.Trash/old.zip".into(),
        }],
    };
    let backend = SpyBackend::default();
    let disabler = SpyDisabler::default();
    let log_sink = SpyLogSink::default();

    let report = CleanUseCase::new(&AcceptAllGuard, &backend, &disabler, &log_sink).execute(&req);

    assert_eq!(report.succeeded_count, 0);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.bytes_freed, 0);
    assert_eq!(report.results[0].status, CleanItemStatus::Rejected);
    assert_eq!(backend.total_calls(), 0);
    assert_eq!(log_sink.entries.lock().unwrap().len(), 1);
    assert_eq!(
        log_sink.entries.lock().unwrap()[0].outcome,
        AuditOutcome::Rejected
    );
}

#[test]
fn test_clean_use_case_dry_run_skips_backend_and_logs() {
    let req = CleanRequest {
        dry_run: true,
        confirm_permanent_trash: false,
        targets: vec![CleanTarget {
            category: JunkCategory::UserCaches,
            path: "/Users/test/Library/Caches/com.example.app".into(),
        }],
    };
    let backend = SpyBackend::default();
    let disabler = SpyDisabler::default();
    let log_sink =
        SpyLogSink::with_path("/Users/test/Library/Logs/MacSweep/cleanup-2026-12-05.log");

    let report = CleanUseCase::new(&AcceptAllGuard, &backend, &disabler, &log_sink).execute(&req);

    assert!(report.dry_run);
    assert_eq!(report.succeeded_count, 1);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.bytes_freed, 1024);
    assert_eq!(
        report.log_path,
        "/Users/test/Library/Logs/MacSweep/cleanup-2026-12-05.log"
    );
    assert_eq!(report.results[0].status, CleanItemStatus::DryRun);
    assert_eq!(backend.total_calls(), 0);

    let entries = log_sink.entries.lock().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].dry_run);
    assert_eq!(entries[0].outcome, AuditOutcome::DryRun);
}

#[test]
fn test_telemetry_use_case_filters_lightweight_collectors() {
    let light_called = Arc::new(AtomicBool::new(false));
    let heavy_called = Arc::new(AtomicBool::new(false));
    let collectors: Vec<Box<dyn TelemetryCollector>> = vec![
        Box::new(StubTelemetryCollector::new(
            "memory",
            true,
            Arc::clone(&light_called),
        )),
        Box::new(StubTelemetryCollector::new(
            "usb",
            false,
            Arc::clone(&heavy_called),
        )),
    ];

    let uc = TelemetryUseCase::new(collectors);

    let minimal = uc.collect(false);
    assert!(light_called.load(Ordering::Relaxed));
    assert!(!heavy_called.load(Ordering::Relaxed));
    assert_eq!(minimal.memory.total_bytes, 16 * 1024 * 1024 * 1024);
    assert!(minimal.usb_devices.is_empty());

    let full = uc.collect(true);
    assert!(heavy_called.load(Ordering::Relaxed));
    assert_eq!(full.usb_devices.len(), 1);
    assert_eq!(full.usb_devices[0].name, "External SSD");
}

#[test]
fn test_smart_scan_deduplicates_equivalent_paths_and_respects_cancellation() {
    let rules: Vec<Box<dyn JunkRule>> = vec![
        Box::new(
            StubJunkRule::new("dev", JunkCategory::DevJunk, 10, vec![])
                .with_sized_items(vec![("/tmp/a/Caches/Homebrew/", 2000)]),
        ),
        Box::new(
            StubJunkRule::new("caches", JunkCategory::UserCaches, 20, vec![])
                .with_sized_items(vec![("/tmp/a//Caches/./Homebrew", 2000)]),
        ),
    ];

    let out = SmartScanUseCase::new(rules, vec![]).run(
        &ScanContext::default(),
        &SecurityContext::default(),
        &|_| {},
    );
    assert_eq!(out.junk_groups.len(), 1);
    assert_eq!(out.bytes_found, 2000);
    assert_eq!(out.items_scanned, 1);

    let skipped_rule_ran = Arc::new(AtomicUsize::new(0));
    let cancel_ctx = ScanContext::default();
    cancel_ctx.cancel.store(true, Ordering::Relaxed);
    let cancelled_out = SmartScanUseCase::new(
        vec![Box::new(
            StubJunkRule::new("dev", JunkCategory::DevJunk, 10, vec!["/tmp/x"])
                .with_ran_counter(Arc::clone(&skipped_rule_ran)),
        )],
        vec![],
    )
    .run(&cancel_ctx, &SecurityContext::default(), &|_| {});

    assert_eq!(cancelled_out.status, ScanStatus::Cancelled);
    assert_eq!(skipped_rule_ran.load(Ordering::Relaxed), 0);
}

#[test]
fn test_clean_use_case_executes_trash_and_confirmed_permanent_delete() {
    let guard = SelectiveGuard {
        rejected_prefix: "/System".to_string(),
    };
    let backend = SpyBackend::default();
    let disabler = SpyDisabler::default();
    let log_sink = SpyLogSink::default();

    let req = CleanRequest {
        dry_run: false,
        confirm_permanent_trash: true,
        targets: vec![
            CleanTarget {
                category: JunkCategory::UserCaches,
                path: "/System/Library/Caches/nope".into(),
            },
            CleanTarget {
                category: JunkCategory::UserCaches,
                path: "/Users/test/Library/Caches/ok".into(),
            },
            CleanTarget {
                category: JunkCategory::UserTrash,
                path: "/Users/test/.Trash/old.dmg".into(),
            },
        ],
    };

    let report = CleanUseCase::new(&guard, &backend, &disabler, &log_sink).execute(&req);

    assert_eq!(report.succeeded_count, 2);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.bytes_freed, 2048);
    assert_eq!(report.results[0].status, CleanItemStatus::Rejected);
    assert_eq!(report.results[1].status, CleanItemStatus::Succeeded);
    assert_eq!(report.results[2].status, CleanItemStatus::Succeeded);
    assert_eq!(
        backend.trashed.lock().unwrap().as_slice(),
        &[PathBuf::from("/Users/test/Library/Caches/ok")]
    );
    assert_eq!(
        backend.deleted.lock().unwrap().as_slice(),
        &[PathBuf::from("/Users/test/.Trash/old.dmg")]
    );
    assert_eq!(log_sink.entries.lock().unwrap().len(), 3);
}

#[test]
fn test_clean_use_case_disable_user_agent_enforces_guard_and_order() {
    let guard = SelectiveGuard {
        rejected_prefix: "/Library/LaunchDaemons".to_string(),
    };
    let backend = SpyBackend::default();
    let disabler = SpyDisabler::default();
    let log_sink = SpyLogSink::with_path("/Users/test/Library/Logs/MacSweep/cleanup.log");

    let uc = CleanUseCase::new(&guard, &backend, &disabler, &log_sink);

    let rejected = uc.disable_user_agent(Path::new("/Library/LaunchDaemons/com.sys.plist"));
    assert!(matches!(rejected, Err(CleanError::Safety(_))));
    assert!(disabler.booted_out.lock().unwrap().is_empty());
    assert!(backend.trashed.lock().unwrap().is_empty());

    let user_plist = Path::new("/Users/test/Library/LaunchAgents/com.user.plist");
    let report = uc
        .disable_user_agent(user_plist)
        .expect("user LaunchAgent should disable cleanly");

    assert!(report.booted_out);
    assert!(report.moved_to_trash);
    assert_eq!(
        report.plist_path,
        "/Users/test/Library/LaunchAgents/com.user.plist"
    );
    assert_eq!(
        disabler.booted_out.lock().unwrap().as_slice(),
        &[user_plist.to_path_buf()]
    );
    assert_eq!(
        backend.trashed.lock().unwrap().as_slice(),
        &[user_plist.to_path_buf()]
    );
    assert_eq!(log_sink.entries.lock().unwrap().len(), 2);
}

#[test]
fn test_json_defaults_and_ffi_response_serialization() {
    let opts: ScanOptions = serde_json::from_str(r#"{"home_override":"/tmp/fakehome"}"#)
        .expect("partial ScanOptions JSON should use defaults");
    assert!(opts.enable_junk);
    assert!(opts.enable_security);
    assert_eq!(opts.large_file_min_bytes, 104_857_600);
    assert_eq!(opts.large_file_min_age_days, 90);
    assert_eq!(opts.home_override.as_deref(), Some("/tmp/fakehome"));

    let ok_resp = FfiResponse::ok(42_u64);
    let ok_json = serde_json::to_string(&ok_resp).unwrap();
    assert_eq!(ok_json, r#"{"ok":true,"data":42}"#);

    let err_resp: FfiResponse<u64> = FfiResponse::err(ErrorCode::UnknownScanId, "missing");
    let err_json = serde_json::to_string(&err_resp).unwrap();
    assert_eq!(
        err_json,
        r#"{"ok":false,"error":{"code":"UnknownScanId","message":"missing"}}"#
    );
}

struct FailingRule;

impl JunkRule for FailingRule {
    fn id(&self) -> &'static str {
        "failing_rule"
    }

    fn category(&self) -> JunkCategory {
        JunkCategory::UserLogs
    }

    fn priority(&self) -> u8 {
        5
    }

    fn scan(&self, _ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        Err(ScanError::Io("simulated error".to_string()))
    }
}

struct FailingBackend;

impl DeletionBackend for FailingBackend {
    fn move_to_trash(&self, target: &ValidatedPath) -> Result<(), CleanError> {
        Err(CleanError::Io(format!(
            "cannot trash {}",
            target.original_path.display()
        )))
    }

    fn delete_permanently(&self, target: &ValidatedPath) -> Result<(), CleanError> {
        Err(CleanError::Io(format!(
            "cannot delete {}",
            target.original_path.display()
        )))
    }
}

#[test]
fn test_smart_scan_surfaces_nonfatal_rule_warning_and_shared_permission_counter() {
    let shared_denied = Arc::new(std::sync::atomic::AtomicU64::new(3));
    let scan_ctx = ScanContext {
        permission_denied_count: Arc::clone(&shared_denied),
        ..Default::default()
    };
    let sec_ctx = SecurityContext {
        permission_denied_count: Arc::clone(&shared_denied),
        ..Default::default()
    };

    let rules: Vec<Box<dyn JunkRule>> = vec![
        Box::new(FailingRule),
        Box::new(StubJunkRule::new(
            "caches",
            JunkCategory::UserCaches,
            20,
            vec!["/tmp/a/Caches/Foo"],
        )),
    ];

    let out = SmartScanUseCase::new(rules, vec![]).run(&scan_ctx, &sec_ctx, &|_| {});
    assert_eq!(out.status, ScanStatus::Completed);
    assert_eq!(out.warnings.len(), 1);
    assert_eq!(out.junk_groups.len(), 1);
    assert_eq!(out.permission_denied_count, 3);
}

#[test]
fn test_clean_use_case_records_failed_backend_and_user_agent_errors() {
    let backend = FailingBackend;
    let disabler = SpyDisabler::default();
    let log_sink = SpyLogSink::default();

    let req = CleanRequest {
        dry_run: false,
        confirm_permanent_trash: false,
        targets: vec![CleanTarget {
            category: JunkCategory::UserCaches,
            path: "/Users/test/Library/Caches/fail".into(),
        }],
    };

    let uc = CleanUseCase::new(&AcceptAllGuard, &backend, &disabler, &log_sink);
    let report = uc.execute(&req);
    assert_eq!(report.succeeded_count, 0);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.results[0].status, CleanItemStatus::Failed);
    assert!(report.results[0].error.is_some());

    let agent_res = uc.disable_user_agent(Path::new("/Users/test/Library/LaunchAgents/a.plist"));
    assert!(matches!(agent_res, Err(CleanError::Io(_))));
    assert_eq!(log_sink.entries.lock().unwrap().len(), 2);
    assert_eq!(
        log_sink.entries.lock().unwrap()[1].outcome,
        AuditOutcome::Failed
    );
}

struct FailingAuditLogSink;

impl AuditLogSink for FailingAuditLogSink {
    fn record(&self, _entry: &AuditLogEntry) -> Result<(), String> {
        Err("disk full writing audit log".to_string())
    }
}

#[test]
fn test_disable_user_agent_propagates_audit_failure() {
    let backend = SpyBackend::default();
    let disabler = SpyDisabler::default();
    let log_sink = FailingAuditLogSink;

    let uc = CleanUseCase::new(&AcceptAllGuard, &backend, &disabler, &log_sink);
    let res = uc.disable_user_agent(Path::new("/Users/test/Library/LaunchAgents/com.test.plist"));
    assert_eq!(
        res,
        Err(CleanError::AuditFailed(
            "disk full writing audit log".to_string()
        ))
    );
}

#[test]
fn test_clean_execute_keeps_mutation_status_when_audit_log_fails() {
    let backend = SpyBackend::default();
    let disabler = SpyDisabler::default();
    let log_sink = FailingAuditLogSink;

    let req = CleanRequest {
        dry_run: false,
        confirm_permanent_trash: false,
        targets: vec![CleanTarget {
            category: JunkCategory::UserCaches,
            path: "/Users/test/Library/Caches/ok".into(),
        }],
    };
    let report = CleanUseCase::new(&AcceptAllGuard, &backend, &disabler, &log_sink).execute(&req);
    assert_eq!(report.succeeded_count, 1);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.results[0].status, CleanItemStatus::Succeeded);
}

#[test]
fn test_legacy_cpu_and_memory_metrics_json_backward_compatibility() {
    let legacy_cpu = r#"{
        "total_pct": 12.5,
        "user_pct": 8.0,
        "system_pct": 4.5,
        "temperature_c": 51.0,
        "temp_sensor_count": 4
    }"#;
    let cpu: CpuMetrics = serde_json::from_str(legacy_cpu).expect("legacy cpu json should parse");
    assert_eq!(cpu.uptime_seconds, 0);

    let legacy_mem = r#"{
        "total_bytes": 17179869184,
        "available_bytes": 4294967296,
        "active_bytes": 6442450944,
        "wired_bytes": 2147483648,
        "compressed_bytes": 1073741824,
        "swap_used_bytes": 0,
        "swap_total_bytes": 2147483648,
        "pressure": "Normal"
    }"#;
    let mem: MemoryMetrics =
        serde_json::from_str(legacy_mem).expect("legacy mem json should parse");
    assert_eq!(mem.pressure_pct, None);
    assert_eq!(mem.app_bytes, 0);
    assert_eq!(mem.cached_files_bytes, 0);
}
