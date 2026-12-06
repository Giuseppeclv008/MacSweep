//! Safe Trash-first cleanup and user LaunchAgent disable orchestration.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::models::{
    AuditLogEntry, AuditOutcome, CleanError, CleanItemResult, CleanItemStatus, CleanReport,
    CleanRequest, DisableAgentReport, JunkCategory,
};
use crate::ports::{AuditLogSink, DeletionBackend, SafetyGuard, UserAgentControl};

/// Coordinates path validation, deletion/bootout backends, and audit logging.
pub struct CleanUseCase<'a> {
    guard: &'a dyn SafetyGuard,
    backend: &'a dyn DeletionBackend,
    agent_control: &'a dyn UserAgentControl,
    audit_log: &'a dyn AuditLogSink,
}

impl<'a> CleanUseCase<'a> {
    /// Constructs a [`CleanUseCase`] from borrowed safety, deletion, control, and audit ports.
    pub fn new(
        guard: &'a dyn SafetyGuard,
        backend: &'a dyn DeletionBackend,
        agent_control: &'a dyn UserAgentControl,
        audit_log: &'a dyn AuditLogSink,
    ) -> Self {
        Self {
            guard,
            backend,
            agent_control,
            audit_log,
        }
    }

    /// Validates every target via [`SafetyGuard`], enforces permanent Trash confirmation,
    /// skips disk mutations when `dry_run` is true, and logs every item outcome.
    pub fn execute(&self, req: &CleanRequest) -> CleanReport {
        let mut succeeded_count = 0_u64;
        let mut failed_count = 0_u64;
        let mut bytes_freed = 0_u64;
        let mut results = Vec::with_capacity(req.targets.len());

        for target in &req.targets {
            let result = self.execute_target(req, target.category, &target.path);
            match result.status {
                CleanItemStatus::Succeeded | CleanItemStatus::DryRun => {
                    succeeded_count = succeeded_count.saturating_add(1);
                    bytes_freed = bytes_freed.saturating_add(result.bytes);
                }
                CleanItemStatus::Rejected | CleanItemStatus::Failed => {
                    failed_count = failed_count.saturating_add(1);
                }
            }
            results.push(result);
        }

        CleanReport {
            dry_run: req.dry_run,
            succeeded_count,
            failed_count,
            bytes_freed,
            log_path: self.audit_log.current_log_path().unwrap_or_default(),
            results,
        }
    }

    /// Validates a user-level LaunchAgent plist, boots it out, moves it to Trash,
    /// and appends an audit log entry.
    pub fn disable_user_agent(&self, plist_path: &Path) -> Result<DisableAgentReport, CleanError> {
        let path_str = plist_path.to_string_lossy().into_owned();
        let validated = match self.guard.validate_user_launch_agent(plist_path) {
            Ok(v) => v,
            Err(err) => {
                self.record_audit_best_effort(
                    false,
                    "disable_user_agent",
                    None,
                    &path_str,
                    0,
                    AuditOutcome::Rejected,
                    Some(err.to_string()),
                );
                return Err(CleanError::Safety(err));
            }
        };

        if let Err(err) = self.agent_control.bootout_user_agent(&validated) {
            self.record_audit_best_effort(
                false,
                "disable_user_agent",
                None,
                &path_str,
                validated.size_bytes,
                AuditOutcome::Failed,
                Some(err.to_string()),
            );
            return Err(err);
        }

        if let Err(err) = self.backend.move_to_trash(&validated) {
            self.record_audit_best_effort(
                false,
                "disable_user_agent",
                None,
                &path_str,
                validated.size_bytes,
                AuditOutcome::Failed,
                Some(err.to_string()),
            );
            return Err(err);
        }

        self.record_audit(
            false,
            "disable_user_agent",
            None,
            &path_str,
            validated.size_bytes,
            AuditOutcome::Succeeded,
            None,
        )?;

        Ok(DisableAgentReport {
            plist_path: validated.original_path.to_string_lossy().into_owned(),
            booted_out: true,
            moved_to_trash: true,
            log_path: self.audit_log.current_log_path().unwrap_or_default(),
        })
    }

    /// Validates and executes (or dry-runs) a single cleanup target path.
    fn execute_target(
        &self,
        req: &CleanRequest,
        category: JunkCategory,
        path: &str,
    ) -> CleanItemResult {
        let validated = match self.guard.validate(Path::new(path), category) {
            Ok(v) => v,
            Err(err) => {
                let message = err.to_string();
                self.record_audit_best_effort(
                    req.dry_run,
                    "clean",
                    Some(category),
                    path,
                    0,
                    AuditOutcome::Rejected,
                    Some(message.clone()),
                );
                return CleanItemResult {
                    path: path.to_string(),
                    category,
                    status: CleanItemStatus::Rejected,
                    bytes: 0,
                    error: Some(message),
                };
            }
        };

        if !req.dry_run && category == JunkCategory::UserTrash && !req.confirm_permanent_trash {
            let message =
                "permanent Trash deletion requires confirm_permanent_trash = true".to_string();
            self.record_audit_best_effort(
                false,
                "clean",
                Some(category),
                path,
                0,
                AuditOutcome::Rejected,
                Some(message.clone()),
            );
            return CleanItemResult {
                path: path.to_string(),
                category,
                status: CleanItemStatus::Rejected,
                bytes: 0,
                error: Some(message),
            };
        }

        if req.dry_run {
            self.record_audit_best_effort(
                true,
                "clean",
                Some(category),
                path,
                validated.size_bytes,
                AuditOutcome::DryRun,
                None,
            );
            return CleanItemResult {
                path: path.to_string(),
                category,
                status: CleanItemStatus::DryRun,
                bytes: validated.size_bytes,
                error: None,
            };
        }

        let op_result = if category == JunkCategory::UserTrash {
            self.backend.delete_permanently(&validated)
        } else {
            self.backend.move_to_trash(&validated)
        };

        match op_result {
            Ok(()) => {
                self.record_audit_best_effort(
                    false,
                    "clean",
                    Some(category),
                    path,
                    validated.size_bytes,
                    AuditOutcome::Succeeded,
                    None,
                );
                CleanItemResult {
                    path: path.to_string(),
                    category,
                    status: CleanItemStatus::Succeeded,
                    bytes: validated.size_bytes,
                    error: None,
                }
            }
            Err(err) => {
                let message = err.to_string();
                self.record_audit_best_effort(
                    false,
                    "clean",
                    Some(category),
                    path,
                    0,
                    AuditOutcome::Failed,
                    Some(message.clone()),
                );
                CleanItemResult {
                    path: path.to_string(),
                    category,
                    status: CleanItemStatus::Failed,
                    bytes: 0,
                    error: Some(message),
                }
            }
        }
    }

    /// Post-mutation/post-rejection audit logging for batch `execute` (and secondary logging on
    /// already-failing `disable_user_agent` branches) is intentionally best-effort: `CleanReport`
    /// has no top-level warnings field in the FFI schema and disk mutations have already executed,
    /// so an audit sink write failure must not misreport a succeeded Trash move as a deletion error
    /// or mask the primary safety/backend failure.
    #[allow(clippy::too_many_arguments)]
    fn record_audit_best_effort(
        &self,
        dry_run: bool,
        action: &str,
        category: Option<JunkCategory>,
        path: &str,
        bytes: u64,
        outcome: AuditOutcome,
        error: Option<String>,
    ) {
        let _ = self.record_audit(dry_run, action, category, path, bytes, outcome, error);
    }

    /// Builds and writes an [`AuditLogEntry`] to [`AuditLogSink`].
    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        dry_run: bool,
        action: &str,
        category: Option<JunkCategory>,
        path: &str,
        bytes: u64,
        outcome: AuditOutcome,
        error: Option<String>,
    ) -> Result<(), CleanError> {
        let timestamp_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = AuditLogEntry {
            timestamp: None,
            timestamp_epoch_s,
            dry_run,
            action: action.to_string(),
            category,
            path: path.to_string(),
            bytes,
            outcome,
            error,
        };
        self.audit_log
            .record(&entry)
            .map_err(CleanError::AuditFailed)
    }
}
