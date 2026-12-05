//! Dependency-inverted port traits implemented by outer infrastructure adapters.

use std::path::Path;

use crate::models::{
    AuditLogEntry, CleanError, IocMatch, JunkCategory, JunkItem, SafetyError, ScanContext,
    ScanError, SecurityContext, SecurityError, SecurityFinding, SignatureInfo, TelemetrySnapshot,
    ValidatedPath,
};

/// Discovers cleanable items belonging to a single [`JunkCategory`].
pub trait JunkRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn category(&self) -> JunkCategory;
    /// Lower numeric priority wins path-ownership deduplication.
    fn priority(&self) -> u8;
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError>;
}

/// Audits a single security surface (LaunchAgents, quarantine, BTM login items, etc.).
pub trait SecurityCheck: Send + Sync {
    fn id(&self) -> &'static str;
    /// Returns `true` if this check triggers OS admin authorization prompts.
    fn requires_admin(&self) -> bool;
    fn audit(&self, ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError>;
}

/// Collects a single telemetry subsystem into a shared [`TelemetrySnapshot`].
pub trait TelemetryCollector: Send + Sync {
    fn id(&self) -> &'static str;
    /// Lightweight collectors run during background minimal polling.
    fn is_lightweight(&self) -> bool;
    fn collect(&self, out: &mut TelemetrySnapshot);
}

/// Centralized path safety validator enforced before any disk mutation.
pub trait SafetyGuard: Send + Sync {
    fn validate(&self, path: &Path, category: JunkCategory) -> Result<ValidatedPath, SafetyError>;
    fn validate_user_launch_agent(&self, path: &Path) -> Result<ValidatedPath, SafetyError>;
}

/// Performs Trash-first or confirmed permanent deletion for validated targets.
pub trait DeletionBackend: Send + Sync {
    fn move_to_trash(&self, target: &ValidatedPath) -> Result<(), CleanError>;
    fn delete_permanently(&self, target: &ValidatedPath) -> Result<(), CleanError>;
}

/// Boots out user-level LaunchAgents prior to Trash removal.
pub trait UserAgentControl: Send + Sync {
    fn bootout_user_agent(&self, plist_path: &ValidatedPath) -> Result<(), CleanError>;
}

/// Appends structured audit records for cleanup and LaunchAgent disable operations.
pub trait AuditLogSink: Send + Sync {
    fn record(&self, entry: &AuditLogEntry) -> Result<(), String>;

    /// Optional active log file path surfaced in cleanup reports.
    fn current_log_path(&self) -> Option<String> {
        None
    }
}

/// Verifies macOS code signatures for persistence and quarantined binaries.
pub trait CodeSignatureVerifier: Send + Sync {
    fn verify(&self, path: &Path) -> SignatureInfo;
}

/// Offline SHA-256 threat indicator repository.
pub trait IocRepository: Send + Sync {
    fn lookup_sha256(&self, hex: &str) -> Option<IocMatch>;
    fn warnings(&self) -> &[String];
}
