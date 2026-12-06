//! 1-Click passwordless Smart Scan orchestration with priority deduplication.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::models::{
    JunkCategory, JunkCategoryGroup, JunkItem, ScanContext, ScanError, ScanPollResponse,
    ScanProgress, ScanStatus, SecurityContext, SecurityError, SecurityFinding,
};
use crate::ports::{JunkRule, SecurityCheck};

/// Aggregate outcome produced by [`SmartScanUseCase::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartScanResult {
    pub status: ScanStatus,
    pub phase: String,
    pub items_scanned: u64,
    pub bytes_found: u64,
    pub permission_denied_count: u64,
    pub junk_groups: Vec<JunkCategoryGroup>,
    pub security_findings: Vec<SecurityFinding>,
    pub warnings: Vec<String>,
}

impl SmartScanResult {
    /// Converts the domain scan result into an FFI poll response with `scan_id`.
    pub fn into_poll_response(self, scan_id: u64) -> ScanPollResponse {
        ScanPollResponse {
            scan_id,
            status: self.status,
            phase: self.phase,
            items_scanned: self.items_scanned,
            bytes_found: self.bytes_found,
            permission_denied_count: self.permission_denied_count,
            junk_groups: self.junk_groups,
            security_findings: self.security_findings,
            warnings: self.warnings,
        }
    }
}

/// Coordinates junk discovery rules and non-admin security checks.
pub struct SmartScanUseCase {
    rules: Vec<Box<dyn JunkRule>>,
    checks: Vec<Box<dyn SecurityCheck>>,
}

impl SmartScanUseCase {
    /// Creates a Smart Scan orchestrator from injected rules and security checks.
    pub fn new(rules: Vec<Box<dyn JunkRule>>, checks: Vec<Box<dyn SecurityCheck>>) -> Self {
        Self { rules, checks }
    }

    /// Runs junk rules sorted by ascending priority, deduplicates paths, and runs
    /// only passwordless (`!requires_admin()`) security checks.
    pub fn run(
        &self,
        scan_ctx: &ScanContext,
        security_ctx: &SecurityContext,
        on_progress: &dyn Fn(ScanProgress),
    ) -> SmartScanResult {
        let mut sorted_rules: Vec<&dyn JunkRule> =
            self.rules.iter().map(|rule| rule.as_ref()).collect();
        sorted_rules.sort_by_key(|rule| rule.priority());

        let mut seen_paths = HashSet::new();
        let mut grouped: BTreeMap<JunkCategory, Vec<JunkItem>> = BTreeMap::new();
        let mut security_findings = Vec::new();
        let mut warnings = Vec::new();
        let mut items_scanned: u64 = 0;
        let mut bytes_found: u64 = 0;
        let mut cancelled = is_any_cancelled(scan_ctx, security_ctx);

        if scan_ctx.enable_junk && !cancelled {
            for rule in sorted_rules {
                if is_any_cancelled(scan_ctx, security_ctx) {
                    cancelled = true;
                    break;
                }

                emit_progress(
                    on_progress,
                    format!("Scanning {}", rule.id()),
                    items_scanned,
                    bytes_found,
                    scan_ctx,
                    security_ctx,
                );

                match rule.scan(scan_ctx) {
                    Ok(items) => {
                        let category = rule.category();
                        for item in items {
                            let key = canonical_path_key(&item.path);
                            if seen_paths.insert(key) {
                                bytes_found = bytes_found.saturating_add(item.size_bytes);
                                items_scanned = items_scanned.saturating_add(1);
                                grouped.entry(category).or_default().push(item);
                            }
                        }
                    }
                    Err(ScanError::Cancelled) => {
                        cancelled = true;
                        break;
                    }
                    Err(err) => {
                        warnings.push(format!("Junk rule '{}' failed: {err}", rule.id()));
                    }
                }
            }
        }

        if security_ctx.enable_security && !cancelled {
            for check in self.checks.iter().filter(|c| !c.requires_admin()) {
                if is_any_cancelled(scan_ctx, security_ctx) {
                    cancelled = true;
                    break;
                }

                emit_progress(
                    on_progress,
                    format!("Auditing {}", check.id()),
                    items_scanned,
                    bytes_found,
                    scan_ctx,
                    security_ctx,
                );

                match check.audit(security_ctx) {
                    Ok(findings) => {
                        items_scanned = items_scanned.saturating_add(findings.len() as u64);
                        security_findings.extend(findings);
                    }
                    Err(SecurityError::Cancelled) => {
                        cancelled = true;
                        break;
                    }
                    Err(err) => {
                        warnings.push(format!("Security check '{}' failed: {err}", check.id()));
                    }
                }
            }
        }

        if is_any_cancelled(scan_ctx, security_ctx) {
            cancelled = true;
        }

        let status = if cancelled {
            ScanStatus::Cancelled
        } else {
            ScanStatus::Completed
        };
        let phase = if cancelled {
            "Cancelled".to_string()
        } else {
            "Completed".to_string()
        };
        let permission_denied_count = total_permission_denied(scan_ctx, security_ctx);

        on_progress(ScanProgress {
            phase: phase.clone(),
            items_scanned,
            bytes_found,
            permission_denied_count,
        });

        let junk_groups = grouped
            .into_iter()
            .filter(|(_, items)| !items.is_empty())
            .map(|(category, items)| JunkCategoryGroup { category, items })
            .collect();

        SmartScanResult {
            status,
            phase,
            items_scanned,
            bytes_found,
            permission_denied_count,
            junk_groups,
            security_findings,
            warnings,
        }
    }
}

/// Emits a [`ScanProgress`] update with the combined permission-denied count.
fn emit_progress(
    on_progress: &dyn Fn(ScanProgress),
    phase: String,
    items_scanned: u64,
    bytes_found: u64,
    scan_ctx: &ScanContext,
    security_ctx: &SecurityContext,
) {
    on_progress(ScanProgress {
        phase,
        items_scanned,
        bytes_found,
        permission_denied_count: total_permission_denied(scan_ctx, security_ctx),
    });
}

/// Returns `true` if either `scan_ctx` or `security_ctx` has been cancelled.
fn is_any_cancelled(scan_ctx: &ScanContext, security_ctx: &SecurityContext) -> bool {
    scan_ctx.is_cancelled() || security_ctx.is_cancelled()
}

/// Returns combined permission-denied counts without double-counting shared atomics.
fn total_permission_denied(scan_ctx: &ScanContext, security_ctx: &SecurityContext) -> u64 {
    let scan_denied = scan_ctx.permission_denied_count.load(Ordering::Relaxed);
    if Arc::ptr_eq(
        &scan_ctx.permission_denied_count,
        &security_ctx.permission_denied_count,
    ) {
        scan_denied
    } else {
        scan_denied.saturating_add(security_ctx.permission_denied_count.load(Ordering::Relaxed))
    }
}

/// Pure lexical path normalization used for cross-rule path deduplication
/// without issuing filesystem syscalls inside `macsweep-domain`.
fn canonical_path_key(raw: &str) -> String {
    let is_abs = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if is_abs || matches!(parts.last(), Some(&last) if last != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}
