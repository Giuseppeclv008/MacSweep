//! Composition Root wiring `macsweep-domain` use cases with concrete macOS adapters.

use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, OnceLock};

use macsweep_cleaner::{MacOsTrashBackend, SystemUserAgentControl};
use macsweep_domain::models::{ScanContext, ScanOptions, SecurityContext};
use macsweep_domain::ports::{CodeSignatureVerifier, IocRepository};
use macsweep_domain::use_cases::{
    CleanUseCase, LoginItemsAuditUseCase, SmartScanUseCase, TelemetryUseCase,
};
use macsweep_safety::{JsonlAuditLogSink, MacOsSafetyGuard};
use macsweep_scanner::default_junk_rules;
use macsweep_security::{
    default_security_checks, AppleSecurityFrameworkVerifier, JsonIocRepository,
};
use macsweep_telemetry::default_collectors;
use serde::{Deserialize, Serialize};

/// Optional global overrides supplied to [`crate::macsweep_init`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub home_override: Option<String>,
    pub applications_override: Option<Vec<String>>,
    pub ioc_path_override: Option<String>,
    pub log_dir_override: Option<String>,
    pub protected_app_paths: Vec<String>,
}

impl AppConfig {
    /// Parses `AppConfig` from optional JSON, returning defaults when `None` or blank.
    pub fn from_json_opt(json: Option<&str>) -> Result<Self, serde_json::Error> {
        match json {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw),
            _ => Ok(Self::default()),
        }
    }
}

static APP_CONFIG: OnceLock<AppConfig> = OnceLock::new();
static TELEMETRY_USE_CASE: OnceLock<TelemetryUseCase> = OnceLock::new();

/// Parses and stores global `AppConfig` overrides in the `OnceLock` singleton.
pub fn init_config(config_json: Option<&str>) -> Result<(), serde_json::Error> {
    let config = AppConfig::from_json_opt(config_json)?;
    let _ = APP_CONFIG.set(config);
    Ok(())
}

/// Returns the active global `AppConfig`, initializing defaults on first access.
pub fn app_config() -> &'static AppConfig {
    APP_CONFIG.get_or_init(AppConfig::default)
}

/// Resolves the active home directory from global [`AppConfig`] or `$HOME`.
pub fn effective_home_dir() -> PathBuf {
    resolve_home_dir(None, app_config())
}

/// Returns the stateful `TelemetryUseCase` singleton preserving CPU/network delta history.
pub fn telemetry_use_case() -> &'static TelemetryUseCase {
    TELEMETRY_USE_CASE.get_or_init(|| TelemetryUseCase::new(default_collectors()))
}

/// Fully wired Smart Scan use case together with its resolved contexts and IOC load warnings.
pub struct BuiltSmartScan {
    pub use_case: SmartScanUseCase,
    pub scan_ctx: ScanContext,
    pub security_ctx: SecurityContext,
    pub ioc_warnings: Vec<String>,
}

/// Builds a [`SmartScanUseCase`] wired with concrete scanner and security adapters.
pub fn build_smart_scan(
    options: &ScanOptions,
    cancel: Arc<AtomicBool>,
    permission_denied_count: Arc<AtomicU64>,
) -> BuiltSmartScan {
    build_smart_scan_with_config(app_config(), options, cancel, permission_denied_count)
}

/// Builds a [`BuiltSmartScan`] using an explicit [`AppConfig`] override (used by unit tests).
pub(crate) fn build_smart_scan_with_config(
    config: &AppConfig,
    options: &ScanOptions,
    cancel: Arc<AtomicBool>,
    permission_denied_count: Arc<AtomicU64>,
) -> BuiltSmartScan {
    let home_dir = resolve_home_dir(options.home_override.as_deref(), config);
    let application_dirs =
        resolve_application_dirs(options.applications_override.as_deref(), config, &home_dir);
    let ioc_path_override = resolve_ioc_path_override(options.ioc_path_override.as_deref(), config);
    let user_launch_agents_dir =
        (!home_dir.as_os_str().is_empty()).then(|| home_dir.join("Library/LaunchAgents"));

    let scan_ctx = ScanContext {
        home_dir: home_dir.clone(),
        application_dirs: application_dirs.clone(),
        large_file_min_bytes: options.large_file_min_bytes,
        large_file_min_age_days: options.large_file_min_age_days,
        cancel: Arc::clone(&cancel),
        permission_denied_count: Arc::clone(&permission_denied_count),
        enable_junk: options.enable_junk,
    };

    let security_ctx = SecurityContext {
        home_dir,
        application_dirs,
        user_launch_agents_dir,
        ioc_path_override,
        cancel,
        permission_denied_count,
        enable_security: options.enable_security,
        ..SecurityContext::default()
    };

    let ioc_repo = Arc::new(JsonIocRepository::for_context(&security_ctx));
    let ioc_warnings = ioc_repo.warnings().to_vec();
    let verifier: Arc<dyn CodeSignatureVerifier> = Arc::new(AppleSecurityFrameworkVerifier);

    let rules = if options.enable_junk {
        default_junk_rules()
    } else {
        Vec::new()
    };
    let checks = if options.enable_security {
        default_security_checks(verifier, ioc_repo)
    } else {
        Vec::new()
    };

    BuiltSmartScan {
        use_case: SmartScanUseCase::new(rules, checks),
        scan_ctx,
        security_ctx,
        ioc_warnings,
    }
}

/// Fully wired admin-gated Login Items / BTM audit use case and its security context.
pub struct BuiltLoginItemsAudit {
    pub use_case: LoginItemsAuditUseCase,
    pub security_ctx: SecurityContext,
}

/// Builds a [`LoginItemsAuditUseCase`] for explicit user-triggered BTM inspection.
pub fn build_login_items_audit() -> BuiltLoginItemsAudit {
    build_login_items_audit_with_config(app_config())
}

/// Builds a [`BuiltLoginItemsAudit`] using an explicit [`AppConfig`] override.
pub(crate) fn build_login_items_audit_with_config(config: &AppConfig) -> BuiltLoginItemsAudit {
    let home_dir = resolve_home_dir(None, config);
    let application_dirs = resolve_application_dirs(None, config, &home_dir);
    let ioc_path_override = resolve_ioc_path_override(None, config);
    let user_launch_agents_dir =
        (!home_dir.as_os_str().is_empty()).then(|| home_dir.join("Library/LaunchAgents"));

    let security_ctx = SecurityContext {
        home_dir,
        application_dirs,
        user_launch_agents_dir,
        ioc_path_override,
        ..SecurityContext::default()
    };

    let ioc_repo = Arc::new(JsonIocRepository::for_context(&security_ctx));
    let verifier: Arc<dyn CodeSignatureVerifier> = Arc::new(AppleSecurityFrameworkVerifier);
    let checks = default_security_checks(verifier, ioc_repo);

    BuiltLoginItemsAudit {
        use_case: LoginItemsAuditUseCase::new(checks),
        security_ctx,
    }
}

/// Concrete cleanup adapters owned together so [`CleanUseCase`] can borrow their ports.
pub struct CleanAdapters {
    guard: MacOsSafetyGuard,
    backend: MacOsTrashBackend,
    agent_control: SystemUserAgentControl,
    audit_log: JsonlAuditLogSink,
}

impl CleanAdapters {
    /// Borrows the wired adapters as a [`CleanUseCase`].
    pub fn as_use_case(&self) -> CleanUseCase<'_> {
        CleanUseCase::new(
            &self.guard,
            &self.backend,
            &self.agent_control,
            &self.audit_log,
        )
    }
}

/// Builds the concrete cleanup adapters using active global [`AppConfig`].
pub fn build_clean_adapters() -> CleanAdapters {
    build_clean_adapters_with_config(app_config())
}

/// Builds [`CleanAdapters`] from an explicit [`AppConfig`], scoping SafetyGuard and audit log paths.
pub(crate) fn build_clean_adapters_with_config(config: &AppConfig) -> CleanAdapters {
    let home_dir = resolve_home_dir(None, config);
    let log_dir = resolve_log_dir(config, &home_dir);
    let protected = resolve_protected_app_paths(config);

    CleanAdapters {
        guard: MacOsSafetyGuard::new(home_dir, protected),
        backend: MacOsTrashBackend::new(),
        agent_control: SystemUserAgentControl::new(),
        audit_log: JsonlAuditLogSink::new(log_dir),
    }
}

/// Resolves the active home directory from per-scan override, global config, or `$HOME`.
fn resolve_home_dir(override_opt: Option<&str>, config: &AppConfig) -> PathBuf {
    if let Some(raw) = override_opt.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(raw);
    }
    if let Some(raw) = config
        .home_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return PathBuf::from(raw);
    }
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// Resolves application scan directories from overrides or default macOS app locations.
fn resolve_application_dirs(
    override_opt: Option<&[String]>,
    config: &AppConfig,
    home_dir: &Path,
) -> Vec<PathBuf> {
    if let Some(dirs) = override_opt {
        return dirs
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
    }
    if let Some(dirs) = config.applications_override.as_deref() {
        return dirs
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
    }

    let mut dirs = vec![
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Applications"),
    ];
    if !home_dir.as_os_str().is_empty() {
        dirs.push(home_dir.join("Applications"));
    }
    dirs
}

/// Resolves an optional user IOC denylist JSON file override path.
fn resolve_ioc_path_override(override_opt: Option<&str>, config: &AppConfig) -> Option<PathBuf> {
    override_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            config
                .ioc_path_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(PathBuf::from)
}

/// Resolves the cleanup audit log directory from config override or `~/Library/Logs/MacSweep`.
fn resolve_log_dir(config: &AppConfig, home_dir: &Path) -> PathBuf {
    if let Some(raw) = config
        .log_dir_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return PathBuf::from(raw);
    }
    home_dir.join("Library/Logs/MacSweep")
}

/// Collects protected self-preservation paths from config plus the currently executing bundle/binary.
fn resolve_protected_app_paths(config: &AppConfig) -> Vec<PathBuf> {
    let mut protected = Vec::new();
    for raw in &config.protected_app_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        let path = PathBuf::from(trimmed);
        if path.is_absolute() {
            protected.push(path);
        }
    }

    if let Ok(exe) = env::current_exe() {
        if exe.is_absolute() {
            for ancestor in exe.ancestors() {
                if ancestor
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("app"))
                {
                    protected.push(ancestor.to_path_buf());
                    break;
                }
            }
            protected.push(exe);
        }
    }

    protected
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::Arc;

    use macsweep_domain::models::{
        CleanItemStatus, CleanRequest, CleanTarget, JunkCategory, ScanOptions,
    };
    use tempfile::TempDir;

    use super::{
        build_clean_adapters_with_config, build_login_items_audit_with_config,
        build_smart_scan_with_config, resolve_application_dirs, AppConfig,
    };

    #[test]
    fn app_config_defaults_and_application_dirs_population() {
        let default_cfg = AppConfig::from_json_opt(None).unwrap();
        assert_eq!(default_cfg, AppConfig::default());
        assert_eq!(
            AppConfig::from_json_opt(Some("   ")).unwrap(),
            AppConfig::default()
        );
        assert!(AppConfig::from_json_opt(Some("{bad")).is_err());

        let home = PathBuf::from("/tmp/fake-home");
        assert_eq!(
            resolve_application_dirs(None, &default_cfg, &home),
            vec![
                PathBuf::from("/Applications"),
                PathBuf::from("/System/Applications"),
                PathBuf::from("/tmp/fake-home/Applications"),
            ]
        );

        let dir = TempDir::new().unwrap();
        let bad_ioc = dir.path().join("bad-ioc.json");
        fs::write(&bad_ioc, "not json").unwrap();

        let opts = ScanOptions {
            home_override: Some(dir.path().to_string_lossy().into_owned()),
            applications_override: None,
            ioc_path_override: Some(bad_ioc.to_string_lossy().into_owned()),
            ..ScanOptions::default()
        };
        let built = build_smart_scan_with_config(
            &default_cfg,
            &opts,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        );
        assert_eq!(
            built.security_ctx.application_dirs,
            vec![
                PathBuf::from("/Applications"),
                PathBuf::from("/System/Applications"),
                dir.path().join("Applications"),
            ]
        );
        assert_eq!(
            built.scan_ctx.application_dirs,
            built.security_ctx.application_dirs
        );
        assert_eq!(built.ioc_warnings.len(), 1);
    }

    #[test]
    fn clean_adapters_respect_home_and_log_overrides() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let cache = home.join("Library/Caches/com.test/item.bin");
        fs::create_dir_all(cache.parent().unwrap()).unwrap();
        fs::write(&cache, b"hello").unwrap();

        let cfg = AppConfig {
            home_override: Some(home.to_string_lossy().into_owned()),
            log_dir_override: Some(dir.path().join("logs").to_string_lossy().into_owned()),
            protected_app_paths: vec!["".into(), ".".into()],
            ..AppConfig::default()
        };
        let adapters = build_clean_adapters_with_config(&cfg);
        let report = adapters.as_use_case().execute(&CleanRequest {
            dry_run: true,
            confirm_permanent_trash: false,
            targets: vec![CleanTarget {
                category: JunkCategory::UserCaches,
                path: cache.to_string_lossy().into_owned(),
            }],
        });
        assert_eq!(report.succeeded_count, 1);
        assert_eq!(report.results[0].status, CleanItemStatus::DryRun);
        assert!(PathBuf::from(&report.log_path).starts_with(dir.path().join("logs")));

        let login_audit = build_login_items_audit_with_config(&cfg);
        assert_eq!(login_audit.security_ctx.home_dir, home);
        assert_eq!(
            login_audit.security_ctx.user_launch_agents_dir,
            Some(home.join("Library/LaunchAgents"))
        );
    }
}
