//! Pure domain DTOs, error enums, and execution context types.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

const DEFAULT_LARGE_FILE_MIN_BYTES: u64 = 104_857_600;
const DEFAULT_LARGE_FILE_MIN_AGE_DAYS: u32 = 90;
const DEFAULT_MAX_IOC_HASH_BYTES: u64 = 104_857_600;
const DEFAULT_QUARANTINE_CAP: usize = 200;

/// Machine-readable error codes returned across the C-ABI boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    InvalidInput,
    UnknownScanId,
    SafetyRejected,
    ConfirmationRequired,
    IoError,
    InternalPanic,
}

/// Structured FFI error payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiError {
    pub code: ErrorCode,
    pub message: String,
}

/// Envelope returned by all JSON-returning FFI functions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiResponse<T> {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<FfiError>,
}

impl<T> FfiResponse<T> {
    /// Constructs a successful response wrapping `data`.
    pub fn ok(data: T) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// Constructs an error response with `code` and `message`.
    pub fn err(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(FfiError {
                code,
                message: message.into(),
            }),
        }
    }

    /// Serializes the response envelope into compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error>
    where
        T: Serialize,
    {
        serde_json::to_string(self)
    }
}

/// Combined hardware and system telemetry snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub timestamp_ms: u64,
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub storage: StorageMetrics,
    pub battery: Option<BatteryMetrics>,
    pub network: NetworkMetrics,
    pub usb_devices: Vec<UsbDevice>,
    pub external_volumes: Vec<ExternalVolume>,
    #[serde(default)]
    pub thermal_sensors: Vec<ThermalSensorReading>,
}

/// Hardware component category associated with a thermal sensor.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub enum ThermalComponentCategory {
    Cpu,
    Gpu,
    Battery,
    Storage,
    Memory,
    Network,
    #[default]
    Chassis,
}

/// Single hardware thermal sensor reading captured via AppleSMC or IOHID fallback.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThermalSensorReading {
    pub id: String,
    pub label: String,
    pub key: String,
    pub category: ThermalComponentCategory,
    pub temperature_c: f32,
}

/// Aggregate CPU utilization, system uptime, and Apple Silicon thermal reading.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CpuMetrics {
    pub total_pct: f32,
    pub user_pct: f32,
    pub system_pct: f32,
    pub temperature_c: Option<f32>,
    pub temp_sensor_count: u32,
    #[serde(default)]
    pub uptime_seconds: u64,
}

/// macOS virtual memory pressure state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryPressure {
    #[default]
    Normal,
    Warning,
    Critical,
}

/// Physical and swap memory telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryMetrics {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub active_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub pressure: MemoryPressure,
    #[serde(default)]
    pub pressure_pct: Option<u8>,
    #[serde(default)]
    pub app_bytes: u64,
    #[serde(default)]
    pub cached_files_bytes: u64,
}

/// Root volume capacity metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMetrics {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
}

/// Battery charging state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum BatteryState {
    Charging,
    Discharging,
    Charged,
    AcPower,
    #[default]
    Unknown,
}

/// Internal battery telemetry (`None` on desktop Macs without a battery).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BatteryMetrics {
    pub present: bool,
    pub charge_pct: f32,
    pub state: BatteryState,
    pub health_pct: Option<f32>,
    pub cycle_count: Option<u32>,
    pub power_watts: Option<f32>,
    pub time_remaining_mins: Option<u32>,
}

/// Primary interface network throughput delta.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkMetrics {
    pub primary_interface: Option<String>,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
}

/// Attached USB peripheral descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDevice {
    pub name: String,
    pub vendor: Option<String>,
    pub speed_mbps: Option<u32>,
    pub is_internal: bool,
}

/// Mounted external or removable volume descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalVolume {
    pub name: String,
    pub mount_path: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

/// Configuration options supplied when starting a Smart Scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanOptions {
    pub enable_junk: bool,
    pub enable_security: bool,
    pub large_file_min_bytes: u64,
    pub large_file_min_age_days: u32,
    pub home_override: Option<String>,
    pub applications_override: Option<Vec<String>>,
    pub ioc_path_override: Option<String>,
}

impl Default for ScanOptions {
    /// Returns default Smart Scan configuration enabling junk and security checks.
    fn default() -> Self {
        Self {
            enable_junk: true,
            enable_security: true,
            large_file_min_bytes: DEFAULT_LARGE_FILE_MIN_BYTES,
            large_file_min_age_days: DEFAULT_LARGE_FILE_MIN_AGE_DAYS,
            home_override: None,
            applications_override: None,
            ioc_path_override: None,
        }
    }
}

impl ScanOptions {
    /// Parses `ScanOptions` from optional JSON, returning defaults when `None` or empty.
    pub fn from_json_opt(json: Option<&str>) -> Result<Self, serde_json::Error> {
        match json {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw),
            _ => Ok(Self::default()),
        }
    }
}

/// Lifecycle state of an asynchronous Smart Scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanStatus {
    Running,
    Completed,
    Cancelled,
    Failed,
}

/// Live progress snapshot emitted during a Smart Scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: String,
    pub items_scanned: u64,
    pub bytes_found: u64,
    pub permission_denied_count: u64,
}

/// Response returned when polling an asynchronous Smart Scan job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanPollResponse {
    pub scan_id: u64,
    pub status: ScanStatus,
    pub phase: String,
    pub items_scanned: u64,
    pub bytes_found: u64,
    pub permission_denied_count: u64,
    pub junk_groups: Vec<JunkCategoryGroup>,
    pub security_findings: Vec<SecurityFinding>,
    pub warnings: Vec<String>,
}

/// Cleanable file categories ordered by ownership precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum JunkCategory {
    DevJunk,
    ProjectBuildArtifacts,
    UserCaches,
    UserLogs,
    InstallersAndUpdaters,
    AppLeftovers,
    LargeAndOldFiles,
    UserTrash,
    DuplicateFiles,
}

/// Junk items grouped under a single category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunkCategoryGroup {
    pub category: JunkCategory,
    pub items: Vec<JunkItem>,
}

impl JunkCategoryGroup {
    /// Total size in bytes across all items in this group.
    pub fn total_bytes(&self) -> u64 {
        self.items
            .iter()
            .fold(0_u64, |acc, item| acc.saturating_add(item.size_bytes))
    }
}

/// Individual cleanable filesystem entry discovered during a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunkItem {
    pub id: String,
    pub path: String,
    pub display_name: String,
    pub size_bytes: u64,
    pub modified_epoch_s: Option<u64>,
    pub confidence: Confidence,
    pub default_selected: bool,
}

/// Attribution confidence for discovered junk entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    High,
    Ambiguous,
}

/// Category of security audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingKind {
    LaunchAgent,
    LaunchDaemon,
    LoginItem,
    QuarantinedFile,
    IocHashMatch,
}

/// Risk severity associated with a security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Medium,
    High,
}

/// Code-signing validation result from Apple Security framework checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    Valid,
    AdHoc,
    Unsigned,
    Invalid,
    MissingBinary,
}

/// Extracted code signature details for an executable binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub signing_authority: Option<String>,
    pub team_id: Option<String>,
}

/// Local SHA-256 indicator-of-compromise match metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocMatch {
    pub family: String,
    pub description: Option<String>,
}

/// Single security finding emitted by an audit check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub id: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub title: String,
    pub reason: String,
    pub item_path: String,
    pub executable_path: Option<String>,
    pub sha256: Option<String>,
    pub ioc_match: Option<IocMatch>,
    pub signature_status: Option<SignatureStatus>,
    pub signing_authority: Option<String>,
    pub team_id: Option<String>,
    pub can_disable_user_agent: bool,
}

/// Target path queued for cleanup or dry-run evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanTarget {
    pub category: JunkCategory,
    pub path: String,
}

/// Cleanup execution request passed from the UI/FFI layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRequest {
    pub dry_run: bool,
    pub confirm_permanent_trash: bool,
    pub targets: Vec<CleanTarget>,
}

impl CleanRequest {
    /// Parses a `CleanRequest` from a JSON string.
    pub fn from_json_str(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// Outcome status for an individual cleanup target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanItemStatus {
    Succeeded,
    DryRun,
    Rejected,
    Failed,
}

/// Per-target result entry included in [`CleanReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanItemResult {
    pub path: String,
    pub category: JunkCategory,
    pub status: CleanItemStatus,
    pub bytes: u64,
    pub error: Option<String>,
}

/// Aggregate result report returned after executing or previewing cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanReport {
    pub dry_run: bool,
    pub succeeded_count: u64,
    pub failed_count: u64,
    pub bytes_freed: u64,
    pub log_path: String,
    pub results: Vec<CleanItemResult>,
}

/// Result returned when disabling a user-level LaunchAgent plist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisableAgentReport {
    pub plist_path: String,
    pub booted_out: bool,
    pub moved_to_trash: bool,
    pub log_path: String,
}

/// Outcome recorded for each line in the cleanup audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditOutcome {
    Succeeded,
    DryRun,
    Rejected,
    Failed,
}

/// Structured audit log record emitted for cleanup and agent-disable actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub timestamp_epoch_s: u64,
    pub dry_run: bool,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<JunkCategory>,
    pub path: String,
    pub bytes: u64,
    pub outcome: AuditOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Proof token returned by [`crate::ports::SafetyGuard`] after boundary validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPath {
    pub original_path: PathBuf,
    pub canonical_path: PathBuf,
    pub category: Option<JunkCategory>,
    pub is_symlink: bool,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Execution context shared across junk discovery rules.
#[derive(Debug, Clone)]
pub struct ScanContext {
    pub home_dir: PathBuf,
    pub application_dirs: Vec<PathBuf>,
    pub large_file_min_bytes: u64,
    pub large_file_min_age_days: u32,
    pub cancel: Arc<AtomicBool>,
    pub permission_denied_count: Arc<AtomicU64>,
    pub enable_junk: bool,
}

impl Default for ScanContext {
    /// Returns an empty `ScanContext` with junk discovery enabled and default thresholds.
    fn default() -> Self {
        Self {
            home_dir: PathBuf::new(),
            application_dirs: Vec::new(),
            large_file_min_bytes: DEFAULT_LARGE_FILE_MIN_BYTES,
            large_file_min_age_days: DEFAULT_LARGE_FILE_MIN_AGE_DAYS,
            cancel: Arc::new(AtomicBool::new(false)),
            permission_denied_count: Arc::new(AtomicU64::new(0)),
            enable_junk: true,
        }
    }
}

impl ScanContext {
    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Increments the permission-denied counter atomically.
    pub fn record_permission_denied(&self) {
        self.permission_denied_count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Execution context shared across security audit checks.
#[derive(Debug, Clone)]
pub struct SecurityContext {
    pub home_dir: PathBuf,
    pub application_dirs: Vec<PathBuf>,
    pub user_launch_agents_dir: Option<PathBuf>,
    pub system_launch_agents_dirs: Vec<PathBuf>,
    pub system_launch_daemons_dirs: Vec<PathBuf>,
    pub ioc_path_override: Option<PathBuf>,
    pub max_ioc_hash_bytes: u64,
    pub quarantine_cap: usize,
    pub cancel: Arc<AtomicBool>,
    pub permission_denied_count: Arc<AtomicU64>,
    pub enable_security: bool,
}

impl Default for SecurityContext {
    /// Returns a `SecurityContext` pointing at standard `/Library` persistence directories.
    fn default() -> Self {
        Self {
            home_dir: PathBuf::new(),
            application_dirs: Vec::new(),
            user_launch_agents_dir: None,
            system_launch_agents_dirs: vec![PathBuf::from("/Library/LaunchAgents")],
            system_launch_daemons_dirs: vec![PathBuf::from("/Library/LaunchDaemons")],
            ioc_path_override: None,
            max_ioc_hash_bytes: DEFAULT_MAX_IOC_HASH_BYTES,
            quarantine_cap: DEFAULT_QUARANTINE_CAP,
            cancel: Arc::new(AtomicBool::new(false)),
            permission_denied_count: Arc::new(AtomicU64::new(0)),
            enable_security: true,
        }
    }
}

impl SecurityContext {
    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Increments the permission-denied counter atomically.
    pub fn record_permission_denied(&self) {
        self.permission_denied_count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Errors produced by [`crate::ports::JunkRule`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanError {
    Cancelled,
    InvalidPath(String),
    Io(String),
    Other(String),
}

impl fmt::Display for ScanError {
    /// Formats a human-readable scan error message.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "scan cancelled"),
            Self::InvalidPath(msg) => write!(f, "invalid scan path: {msg}"),
            Self::Io(msg) => write!(f, "scan I/O error: {msg}"),
            Self::Other(msg) => write!(f, "scan error: {msg}"),
        }
    }
}

impl std::error::Error for ScanError {}

/// Errors produced by [`crate::ports::SecurityCheck`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityError {
    Cancelled,
    CommandFailed(String),
    ParseError(String),
    Io(String),
    Other(String),
}

impl fmt::Display for SecurityError {
    /// Formats a human-readable security audit error message.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "security audit cancelled"),
            Self::CommandFailed(msg) => write!(f, "security command failed: {msg}"),
            Self::ParseError(msg) => write!(f, "security parse error: {msg}"),
            Self::Io(msg) => write!(f, "security I/O error: {msg}"),
            Self::Other(msg) => write!(f, "security error: {msg}"),
        }
    }
}

impl std::error::Error for SecurityError {}

/// Errors produced by [`crate::ports::SafetyGuard`] boundary checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafetyError {
    DeniedPath(String),
    OutsideAllowedRoot(String),
    SymlinkEscape(String),
    RootDirectoryNotAllowed(String),
    InvalidExtension(String),
    NotFound(String),
    Io(String),
}

impl fmt::Display for SafetyError {
    /// Formats a human-readable safety validation error message.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeniedPath(p) => write!(f, "path is on the hard deny-list: {p}"),
            Self::OutsideAllowedRoot(p) => write!(f, "path is outside category allow-list: {p}"),
            Self::SymlinkEscape(p) => write!(f, "symlink escapes allowed root: {p}"),
            Self::RootDirectoryNotAllowed(p) => {
                write!(f, "category root directory cannot be deleted: {p}")
            }
            Self::InvalidExtension(p) => write!(f, "unexpected file extension: {p}"),
            Self::NotFound(p) => write!(f, "path not found: {p}"),
            Self::Io(msg) => write!(f, "safety validation I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SafetyError {}

/// Errors produced by cleanup execution and LaunchAgent control operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanError {
    Safety(SafetyError),
    ConfirmationRequired(String),
    NotFound(String),
    CommandFailed(String),
    Io(String),
    AuditFailed(String),
}

impl fmt::Display for CleanError {
    /// Formats a human-readable cleanup execution error message.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Safety(err) => write!(f, "safety rejected target: {err}"),
            Self::ConfirmationRequired(msg) => write!(f, "confirmation required: {msg}"),
            Self::NotFound(msg) => write!(f, "target not found: {msg}"),
            Self::CommandFailed(msg) => write!(f, "command failed: {msg}"),
            Self::Io(msg) => write!(f, "cleanup I/O error: {msg}"),
            Self::AuditFailed(msg) => write!(f, "audit logging failed: {msg}"),
        }
    }
}

impl std::error::Error for CleanError {}

impl From<SafetyError> for CleanError {
    /// Converts a [`SafetyError`] into [`CleanError::Safety`].
    fn from(value: SafetyError) -> Self {
        Self::Safety(value)
    }
}

/// Result of verifying a hybrid Ed25519 + ML-DSA-65 release signature against pinned public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSignatureVerification {
    pub valid: bool,
    pub scheme: String,
    pub key_id: String,
    pub ed25519_valid: bool,
    pub ml_dsa_65_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Default minimum file size (100 KiB) considered by the duplicate file scanner.
pub const DEFAULT_DUPLICATE_MIN_BYTES: u64 = 102_400;

/// Default maximum number of duplicate groups returned by a scan.
pub const DEFAULT_DUPLICATE_MAX_GROUPS: usize = 250;

/// Hard upper bound on duplicate groups returned to keep payloads bounded.
pub const MAX_DUPLICATE_GROUPS_CAP: usize = 1_000;

/// Allowed home-relative user folders scanned by the duplicate file scanner.
pub const DUPLICATE_ALLOWED_ROOTS: &[&str] = &[
    "Downloads",
    "Desktop",
    "Documents",
    "Movies",
    "Pictures",
    "Music",
];

/// User-configurable options for an on-demand duplicate file scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateScanOptions {
    #[serde(default)]
    pub min_file_bytes: Option<u64>,
    #[serde(default)]
    pub roots: Option<Vec<String>>,
    #[serde(default)]
    pub max_groups: Option<usize>,
}

impl DuplicateScanOptions {
    /// Parses `DuplicateScanOptions` from optional JSON, returning defaults when `None` or empty.
    pub fn from_json_opt(json: Option<&str>) -> Result<Self, serde_json::Error> {
        match json {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw),
            _ => Ok(Self::default()),
        }
    }

    /// Returns the effective minimum file size in bytes (at least 1 byte).
    pub fn effective_min_bytes(&self) -> u64 {
        self.min_file_bytes
            .unwrap_or(DEFAULT_DUPLICATE_MIN_BYTES)
            .max(1)
    }

    /// Returns the effective group cap clamped to `1..=MAX_DUPLICATE_GROUPS_CAP`.
    pub fn effective_max_groups(&self) -> usize {
        self.max_groups
            .unwrap_or(DEFAULT_DUPLICATE_MAX_GROUPS)
            .clamp(1, MAX_DUPLICATE_GROUPS_CAP)
    }

    /// Returns the validated subset of allowed home-relative root folder names.
    pub fn effective_roots(&self) -> Vec<&'static str> {
        let Some(requested) = self.roots.as_ref().filter(|list| !list.is_empty()) else {
            return DUPLICATE_ALLOWED_ROOTS.to_vec();
        };

        let mut selected = Vec::new();
        for &allowed in DUPLICATE_ALLOWED_ROOTS {
            if requested.iter().any(|r| r.eq_ignore_ascii_case(allowed)) {
                selected.push(allowed);
            }
        }
        if selected.is_empty() {
            DUPLICATE_ALLOWED_ROOTS.to_vec()
        } else {
            selected
        }
    }
}

/// Recommendation advising whether to preserve or remove a duplicate file copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DuplicateRecommendation {
    Keep,
    Remove,
}

/// Machine-readable rationale behind a [`DuplicateRecommendation`] for UI localization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DuplicateReasonCode {
    OldestOriginal,
    PreferredFolder,
    CleanerFilename,
    NewerCopy,
    CopyNamePattern,
    DownloadsCopy,
}

/// Single file participating in a content-identical [`DuplicateGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFileEntry {
    pub id: String,
    pub path: String,
    pub display_name: String,
    pub parent_folder: String,
    pub size_bytes: u64,
    pub modified_epoch_s: Option<u64>,
    pub recommendation: DuplicateRecommendation,
    pub reason_code: DuplicateReasonCode,
}

/// Set of two or more distinct files sharing identical SHA-256 content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub id: String,
    pub sha256: String,
    pub file_size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub files: Vec<DuplicateFileEntry>,
}

/// Live progress snapshot emitted during a duplicate file scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateScanProgress {
    pub phase: String,
    pub files_scanned: u64,
    pub groups_found: u64,
    pub reclaimable_bytes: u64,
    pub permission_denied_count: u64,
}

/// Response returned when polling an asynchronous duplicate file scan job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateScanPollResponse {
    pub scan_id: u64,
    pub status: ScanStatus,
    pub phase: String,
    pub files_scanned: u64,
    pub groups_found: u64,
    pub reclaimable_bytes: u64,
    pub permission_denied_count: u64,
    pub groups: Vec<DuplicateGroup>,
    pub warnings: Vec<String>,
}
