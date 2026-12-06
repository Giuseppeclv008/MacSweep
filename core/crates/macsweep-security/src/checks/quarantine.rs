//! Passwordless quarantine extended attribute (`com.apple.quarantine`) and IOC check.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use macsweep_domain::models::{
    FindingKind, SecurityContext, SecurityError, SecurityFinding, Severity,
};
use macsweep_domain::ports::{IocRepository, SecurityCheck};

use crate::checks::{
    check_cancelled, is_mac_app_bundle, is_permission_denied, resolve_app_bundle_executable,
};
use crate::ioc::sha256_capped;

const QUARANTINE_XATTR: &str = "com.apple.quarantine";
const MAX_QUARANTINE_WALK_DEPTH: usize = 3;

#[derive(Debug, Clone)]
struct QuarantineCandidate {
    item_path: PathBuf,
    is_app_bundle: bool,
    quarantine_agent: Option<String>,
    modified: SystemTime,
}

/// Audits `~/Downloads` and configured application directories for `com.apple.quarantine` items
/// (capped to `ctx.quarantine_cap` most recent entries) and hashes Mach-O/`.app` main executables.
pub struct QuarantineCheck {
    ioc_repo: Arc<dyn IocRepository>,
}

impl QuarantineCheck {
    /// Creates a quarantine audit check backed by `ioc_repo`.
    pub fn new(ioc_repo: Arc<dyn IocRepository>) -> Self {
        Self { ioc_repo }
    }
}

impl SecurityCheck for QuarantineCheck {
    /// Returns `"quarantine"`.
    fn id(&self) -> &'static str {
        "quarantine"
    }

    /// Returns `false` so Smart Scan runs quarantine and IOC checks without admin prompts.
    fn requires_admin(&self) -> bool {
        false
    }

    /// Scans Downloads and application directories for `com.apple.quarantine` items up to `ctx.quarantine_cap`.
    fn audit(&self, ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError> {
        check_cancelled(ctx)?;

        let mut roots: Vec<PathBuf> = Vec::new();
        if !ctx.home_dir.as_os_str().is_empty() {
            roots.push(ctx.home_dir.join("Downloads"));
        }
        roots.extend(ctx.application_dirs.iter().cloned());

        let mut seen_paths: HashSet<PathBuf> = HashSet::new();
        let mut candidates: Vec<QuarantineCandidate> = Vec::new();

        for root in roots {
            check_cancelled(ctx)?;
            collect_quarantined_in_dir(&root, 0, ctx, &mut seen_paths, &mut candidates)?;
        }

        // Most recent entries first; deterministic tie-breaker on item path.
        candidates.sort_by(|a, b| {
            b.modified
                .cmp(&a.modified)
                .then_with(|| a.item_path.cmp(&b.item_path))
        });
        candidates.truncate(ctx.quarantine_cap);

        let mut findings = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            check_cancelled(ctx)?;
            findings.push(evaluate_candidate(candidate, ctx, self.ioc_repo.as_ref()));
        }

        Ok(findings)
    }
}

/// Recursively walks `dir` up to `MAX_QUARANTINE_WALK_DEPTH` collecting quarantined files and `.app` bundles.
fn collect_quarantined_in_dir(
    dir: &Path,
    depth: usize,
    ctx: &SecurityContext,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<QuarantineCandidate>,
) -> Result<(), SecurityError> {
    if depth >= MAX_QUARANTINE_WALK_DEPTH {
        return Ok(());
    }

    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    for entry_res in entries {
        check_cancelled(ctx)?;
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) if is_permission_denied(&err) => {
                ctx.record_permission_denied();
                continue;
            }
            Err(_) => continue,
        };

        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if is_permission_denied(&err) => {
                ctx.record_permission_denied();
                continue;
            }
            Err(_) => continue,
        };

        if meta.file_type().is_symlink() {
            continue;
        }

        let canonical_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if meta.is_dir() && is_mac_app_bundle(&path) {
            let xattr_val = read_quarantine_xattr(&path, ctx).or_else(|| {
                resolve_app_bundle_executable(&path)
                    .and_then(|exec| read_quarantine_xattr(&exec, ctx))
            });
            if let Some(raw_q) = xattr_val {
                if seen.insert(canonical_key) {
                    out.push(QuarantineCandidate {
                        item_path: path,
                        is_app_bundle: true,
                        quarantine_agent: parse_quarantine_agent(&raw_q),
                        modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    });
                }
            }
            continue;
        }

        if meta.is_dir() {
            collect_quarantined_in_dir(&path, depth + 1, ctx, seen, out)?;
            continue;
        }

        if meta.is_file() {
            if let Some(raw_q) = read_quarantine_xattr(&path, ctx) {
                if seen.insert(canonical_key) {
                    out.push(QuarantineCandidate {
                        item_path: path,
                        is_app_bundle: false,
                        quarantine_agent: parse_quarantine_agent(&raw_q),
                        modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    });
                }
            }
        }
    }

    Ok(())
}

/// Hashes Mach-O or `.app` executables for `candidate` and checks them against `ioc_repo`.
fn evaluate_candidate(
    candidate: QuarantineCandidate,
    ctx: &SecurityContext,
    ioc_repo: &dyn IocRepository,
) -> SecurityFinding {
    let item_path_str = candidate.item_path.to_string_lossy().to_string();
    let title = candidate
        .item_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("Quarantined item")
        .to_string();

    let exec_target = if candidate.is_app_bundle {
        resolve_app_bundle_executable(&candidate.item_path)
    } else if is_macho_file(&candidate.item_path, ctx) {
        Some(candidate.item_path.clone())
    } else {
        None
    };

    let sha256 = exec_target.as_deref().and_then(|target| {
        match sha256_capped(target, ctx.max_ioc_hash_bytes) {
            Ok(hash) => hash,
            Err(err) if is_permission_denied(&err) => {
                ctx.record_permission_denied();
                None
            }
            Err(_) => None,
        }
    });

    let ioc_match = sha256.as_deref().and_then(|h| ioc_repo.lookup_sha256(h));
    let executable_path = exec_target.map(|p| p.to_string_lossy().to_string());

    if let Some(matched) = ioc_match {
        let desc = matched
            .description
            .as_deref()
            .map(|d| format!(": {d}"))
            .unwrap_or_default();
        return SecurityFinding {
            id: format!("ioc:{item_path_str}"),
            kind: FindingKind::IocHashMatch,
            severity: Severity::High,
            title,
            reason: format!(
                "Quarantined binary matches local IOC denylist ({}){desc}",
                matched.family
            ),
            item_path: item_path_str,
            executable_path,
            sha256,
            ioc_match: Some(matched),
            signature_status: None,
            signing_authority: None,
            team_id: None,
            can_disable_user_agent: false,
        };
    }

    let reason = match candidate.quarantine_agent.as_deref() {
        Some(agent) => format!("Quarantined item (downloaded via {agent})"),
        None => "Quarantined item carrying com.apple.quarantine attribute".to_string(),
    };

    SecurityFinding {
        id: format!("quarantine:{item_path_str}"),
        kind: FindingKind::QuarantinedFile,
        severity: Severity::Info,
        title,
        reason,
        item_path: item_path_str,
        executable_path,
        sha256,
        ioc_match: None,
        signature_status: None,
        signing_authority: None,
        team_id: None,
        can_disable_user_agent: false,
    }
}

/// Reads raw `com.apple.quarantine` xattr bytes while recording permission-denied errors.
fn read_quarantine_xattr(path: &Path, ctx: &SecurityContext) -> Option<Vec<u8>> {
    match xattr::get(path, QUARANTINE_XATTR) {
        Ok(val) => val,
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            None
        }
        Err(_) => None,
    }
}

/// Extracts the third semicolon-delimited quarantine agent field (e.g., downloading app name).
fn parse_quarantine_agent(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut parts = text.split(';');
    let _flags = parts.next()?;
    let _timestamp = parts.next()?;
    let agent = parts.next()?.trim();
    if agent.is_empty() {
        None
    } else {
        Some(agent.to_string())
    }
}

/// Returns `true` when `path` starts with a thin or universal Mach-O magic header.
fn is_macho_file(path: &Path, ctx: &SecurityContext) -> bool {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            return false;
        }
        Err(_) => return false,
    };

    let mut header = [0_u8; 8];
    let n = match file.read(&mut header) {
        Ok(n) => n,
        Err(_) => return false,
    };
    if n < 4 {
        return false;
    }

    let magic = [header[0], header[1], header[2], header[3]];
    if matches!(
        magic,
        [0xcf, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xce]
    ) {
        return true;
    }

    // Distinguish Universal/Fat Mach-O (`0xCAFEBABE` / `0xCAFEBABF`) from Java class files
    // using bounded `nfat_arch` in bytes 4..8.
    if n == 8 {
        let count_bytes = [header[4], header[5], header[6], header[7]];
        if matches!(magic, [0xca, 0xfe, 0xba, 0xbe] | [0xca, 0xfe, 0xba, 0xbf]) {
            let nfat = u32::from_be_bytes(count_bytes);
            return (1..=32).contains(&nfat);
        }
        if matches!(magic, [0xbe, 0xba, 0xfe, 0xca] | [0xbf, 0xba, 0xfe, 0xca]) {
            let nfat = u32::from_le_bytes(count_bytes);
            return (1..=32).contains(&nfat);
        }
    }

    false
}
