//! Dependency-inverted port traits implemented by outer infrastructure adapters.

use std::path::Path;

use crate::models::{
    AuditLogEntry, CleanError, IocMatch, JunkCategory, JunkItem, SafetyError, ScanContext,
    ScanError, SecurityContext, SecurityError, SecurityFinding, SignatureInfo, TelemetrySnapshot,
    ValidatedPath,
};

/// Discovers cleanable items belonging to a single [`JunkCategory`].
pub trait JunkRule: Send + Sync {
    /// Stable rule identifier surfaced in progress phases and warnings.
    fn id(&self) -> &'static str;
    /// Category produced by all items returned from this rule.
    fn category(&self) -> JunkCategory;
    /// Lower numeric priority wins path-ownership deduplication.
    fn priority(&self) -> u8;
    /// Scans `ctx` for cleanable entries matching this rule.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError>;
}

/// Audits a single security surface (LaunchAgents, quarantine, BTM login items, etc.).
pub trait SecurityCheck: Send + Sync {
    /// Stable check identifier surfaced in progress phases and warnings.
    fn id(&self) -> &'static str;
    /// Returns `true` if this check triggers OS admin authorization prompts.
    fn requires_admin(&self) -> bool;
    /// Executes the audit check within `ctx` without mutating system state.
    fn audit(&self, ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError>;
}

/// Collects a single telemetry subsystem into a shared [`TelemetrySnapshot`].
pub trait TelemetryCollector: Send + Sync {
    /// Stable collector identifier.
    fn id(&self) -> &'static str;
    /// Lightweight collectors run during background minimal polling.
    fn is_lightweight(&self) -> bool;
    /// Populates the subsystem fields of `out`.
    fn collect(&self, out: &mut TelemetrySnapshot);
}

/// Centralized path safety validator enforced before any disk mutation.
pub trait SafetyGuard: Send + Sync {
    /// Validates `path` against hard deny-lists, symlink escapes, and category roots.
    fn validate(&self, path: &Path, category: JunkCategory) -> Result<ValidatedPath, SafetyError>;
    /// Validates that `path` is a real `.plist` directly under `~/Library/LaunchAgents`.
    fn validate_user_launch_agent(&self, path: &Path) -> Result<ValidatedPath, SafetyError>;
}

/// Performs Trash-first or confirmed permanent deletion for validated targets.
pub trait DeletionBackend: Send + Sync {
    /// Moves a validated path to the macOS user Trash.
    fn move_to_trash(&self, target: &ValidatedPath) -> Result<(), CleanError>;
    /// Permanently deletes a validated `UserTrash` item without following symlinks.
    fn delete_permanently(&self, target: &ValidatedPath) -> Result<(), CleanError>;
}

/// Boots out user-level LaunchAgents prior to Trash removal.
pub trait UserAgentControl: Send + Sync {
    /// Unloads the user LaunchAgent defined by `plist_path` in the current GUI domain.
    fn bootout_user_agent(&self, plist_path: &ValidatedPath) -> Result<(), CleanError>;
}

/// Appends structured audit records for cleanup and LaunchAgent disable operations.
pub trait AuditLogSink: Send + Sync {
    /// Writes a single audit record to the underlying sink.
    fn record(&self, entry: &AuditLogEntry) -> Result<(), String>;

    /// Optional active log file path surfaced in cleanup reports.
    fn current_log_path(&self) -> Option<String> {
        None
    }
}

/// Verifies macOS code signatures for persistence and quarantined binaries.
pub trait CodeSignatureVerifier: Send + Sync {
    /// Inspects and validates the static code signature of `path`.
    fn verify(&self, path: &Path) -> SignatureInfo;
}

/// Offline SHA-256 threat indicator repository.
pub trait IocRepository: Send + Sync {
    /// Looks up a lowercase hex SHA-256 digest against loaded IOC definitions.
    fn lookup_sha256(&self, hex: &str) -> Option<IocMatch>;
    /// Returns non-fatal warnings encountered while parsing bundled or override IOC files.
    fn warnings(&self) -> &[String];
}
