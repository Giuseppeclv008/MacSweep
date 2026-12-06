//! Passwordless persistence audit for LaunchAgents and LaunchDaemons (`*.plist`).

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use macsweep_domain::models::{
    FindingKind, SecurityContext, SecurityError, SecurityFinding, Severity, SignatureInfo,
    SignatureStatus,
};
use macsweep_domain::ports::{CodeSignatureVerifier, IocRepository, SecurityCheck};
use plist::Value;

use crate::checks::{
    check_cancelled, is_mac_app_bundle, is_permission_denied, is_temp_or_shared_path,
    resolve_app_bundle_executable,
};
use crate::ioc::sha256_capped;

const ALLOWED_HIDDEN_TOOLCHAINS: &[&str] = &[".cargo", ".rustup", ".nvm", ".bun", ".local"];

/// Audits `~/Library/LaunchAgents`, `/Library/LaunchAgents`, and `/Library/LaunchDaemons`.
pub struct LaunchPlistCheck {
    verifier: Arc<dyn CodeSignatureVerifier>,
    ioc_repo: Arc<dyn IocRepository>,
}

impl LaunchPlistCheck {
    /// Creates a plist persistence check using the provided signature verifier and IOC repository.
    pub fn new(verifier: Arc<dyn CodeSignatureVerifier>, ioc_repo: Arc<dyn IocRepository>) -> Self {
        Self { verifier, ioc_repo }
    }
}

impl SecurityCheck for LaunchPlistCheck {
    /// Returns `"launch_plists"`.
    fn id(&self) -> &'static str {
        "launch_plists"
    }

    /// Returns `false` so passwordless Smart Scan always includes plist audits.
    fn requires_admin(&self) -> bool {
        false
    }

    /// Walks configured LaunchAgent and LaunchDaemon directories and emits persistence findings.
    fn audit(&self, ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError> {
        check_cancelled(ctx)?;

        let mut roots: Vec<(PathBuf, FindingKind, bool)> = Vec::new();
        let user_agents_dir = ctx.user_launch_agents_dir.clone().or_else(|| {
            if ctx.home_dir.as_os_str().is_empty() {
                None
            } else {
                Some(ctx.home_dir.join("Library/LaunchAgents"))
            }
        });

        if let Some(dir) = user_agents_dir {
            roots.push((dir, FindingKind::LaunchAgent, true));
        }
        for dir in &ctx.system_launch_agents_dirs {
            roots.push((dir.clone(), FindingKind::LaunchAgent, false));
        }
        for dir in &ctx.system_launch_daemons_dirs {
            roots.push((dir.clone(), FindingKind::LaunchDaemon, false));
        }

        let mut findings = Vec::new();
        for (dir, kind, is_user_agent) in roots {
            check_cancelled(ctx)?;
            scan_plist_dir(
                &dir,
                kind,
                is_user_agent,
                ctx,
                self.verifier.as_ref(),
                self.ioc_repo.as_ref(),
                &mut findings,
            )?;
        }

        Ok(findings)
    }
}

/// Scans a single persistence directory for sorted `.plist` files and evaluates each entry.
fn scan_plist_dir(
    dir: &Path,
    kind: FindingKind,
    is_user_agent: bool,
    ctx: &SecurityContext,
    verifier: &dyn CodeSignatureVerifier,
    ioc_repo: &dyn IocRepository,
    out: &mut Vec<SecurityFinding>,
) -> Result<(), SecurityError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    let mut plist_paths = Vec::new();
    for entry_res in entries {
        check_cancelled(ctx)?;
        match entry_res {
            Ok(entry) => {
                let path = entry.path();
                if path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("plist"))
                {
                    plist_paths.push(path);
                }
            }
            Err(err) if is_permission_denied(&err) => {
                ctx.record_permission_denied();
            }
            Err(_) => {}
        }
    }
    plist_paths.sort();

    for plist_path in plist_paths {
        check_cancelled(ctx)?;
        if let Some(finding) = evaluate_plist(
            dir,
            &plist_path,
            kind,
            is_user_agent,
            ctx,
            verifier,
            ioc_repo,
        ) {
            out.push(finding);
        }
    }

    Ok(())
}

/// Parses and scores a single LaunchAgent or LaunchDaemon plist alongside its executable.
fn evaluate_plist(
    dir: &Path,
    plist_path: &Path,
    kind: FindingKind,
    is_user_agent: bool,
    ctx: &SecurityContext,
    verifier: &dyn CodeSignatureVerifier,
    ioc_repo: &dyn IocRepository,
) -> Option<SecurityFinding> {
    let item_path = plist_path.to_string_lossy().to_string();
    let kind_tag = match kind {
        FindingKind::LaunchAgent => "launch_agent",
        FindingKind::LaunchDaemon => "launch_daemon",
        _ => "launch_item",
    };
    let id = format!("{kind_tag}:{item_path}");
    let can_disable_user_agent = is_user_agent && is_disableable_user_agent(plist_path, dir);
    let plist_world_writable = is_world_writable(plist_path);

    let parsed = match fs::read(plist_path) {
        Ok(bytes) => plist::from_bytes::<Value>(&bytes),
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            return None;
        }
        Err(_) => return None,
    };

    let Value::Dictionary(dict) = (match parsed {
        Ok(val) => val,
        Err(err) => {
            let title = plist_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Malformed plist")
                .to_string();
            return Some(SecurityFinding {
                id,
                kind,
                severity: Severity::Medium,
                title,
                reason: format!("Malformed or unreadable launch plist ({err})"),
                item_path,
                executable_path: None,
                sha256: None,
                ioc_match: None,
                signature_status: None,
                signing_authority: None,
                team_id: None,
                can_disable_user_agent,
            });
        }
    }) else {
        return None;
    };

    let title = dict
        .get("Label")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            plist_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Unnamed plist")
                .to_string()
        });

    let Some(exec_path) = extract_executable_path(&dict, &ctx.home_dir) else {
        let mut reasons = vec!["Launch plist missing Program or ProgramArguments".to_string()];
        if plist_world_writable {
            reasons.push("Plist file is world-writable".to_string());
        }
        return Some(SecurityFinding {
            id,
            kind,
            severity: Severity::Medium,
            title,
            reason: reasons.join("; "),
            item_path,
            executable_path: None,
            sha256: None,
            ioc_match: None,
            signature_status: None,
            signing_authority: None,
            team_id: None,
            can_disable_user_agent,
        });
    };

    let sig: SignatureInfo = verifier.verify(&exec_path);
    let sha256 = compute_persistence_sha256(&exec_path, &sig, ctx);
    let ioc_match = sha256.as_deref().and_then(|h| ioc_repo.lookup_sha256(h));

    let temp_or_shared = is_temp_or_shared_path(&exec_path);
    let hidden_dot_dir = is_hidden_dot_dir_in_home(&exec_path, &ctx.home_dir);
    let exec_world_writable = is_world_writable(&exec_path);

    let mut reasons = Vec::new();
    let mut severity = Severity::Info;

    if let Some(ref matched) = ioc_match {
        severity = Severity::High;
        reasons.push(format!("Matches local IOC denylist ({})", matched.family));
    }
    if sig.status == SignatureStatus::Invalid {
        severity = Severity::High;
        reasons.push("Code signature is invalid or corrupted".to_string());
    }
    if temp_or_shared {
        severity = Severity::High;
        reasons.push("Executable is located in a temporary or shared path".to_string());
    }

    match sig.status {
        SignatureStatus::Unsigned => {
            if severity < Severity::Medium {
                severity = Severity::Medium;
            }
            reasons.push("Executable is unsigned".to_string());
        }
        SignatureStatus::AdHoc => {
            if severity < Severity::Medium {
                severity = Severity::Medium;
            }
            reasons.push("Executable uses an ad-hoc code signature".to_string());
        }
        SignatureStatus::MissingBinary => {
            if severity < Severity::Medium {
                severity = Severity::Medium;
            }
            reasons.push("Referenced executable binary is missing".to_string());
        }
        SignatureStatus::Valid | SignatureStatus::Invalid => {}
    }

    if hidden_dot_dir {
        if severity < Severity::Medium {
            severity = Severity::Medium;
        }
        reasons.push("Executable is located inside a hidden home directory".to_string());
    }
    if plist_world_writable {
        if severity < Severity::Medium {
            severity = Severity::Medium;
        }
        reasons.push("Launch plist file is world-writable".to_string());
    }
    if exec_world_writable {
        if severity < Severity::Medium {
            severity = Severity::Medium;
        }
        reasons.push("Referenced executable is world-writable".to_string());
    }

    if reasons.is_empty() {
        let authority = sig
            .signing_authority
            .as_deref()
            .unwrap_or("verified signer");
        let detail = match sig.team_id.as_deref() {
            Some(team) => format!("Validly signed by {authority} (Team ID: {team})"),
            None => format!("Validly signed by {authority}"),
        };
        reasons.push(detail);
    }

    Some(SecurityFinding {
        id,
        kind,
        severity,
        title,
        reason: reasons.join("; "),
        item_path,
        executable_path: Some(exec_path.to_string_lossy().to_string()),
        sha256,
        ioc_match,
        signature_status: Some(sig.status),
        signing_authority: sig.signing_authority,
        team_id: sig.team_id,
        can_disable_user_agent,
    })
}

/// Extracts `Program` or `ProgramArguments[0]` from `dict`, expanding a leading `~` when `home_dir` is set.
fn extract_executable_path(dict: &plist::Dictionary, home_dir: &Path) -> Option<PathBuf> {
    let raw = dict
        .get("Program")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            dict.get("ProgramArguments")
                .and_then(Value::as_array)
                .and_then(|args| args.first())
                .and_then(Value::as_string)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })?;

    if raw == "~" && !home_dir.as_os_str().is_empty() {
        return Some(home_dir.to_path_buf());
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if !home_dir.as_os_str().is_empty() {
            return Some(home_dir.join(rest));
        }
    }
    Some(PathBuf::from(raw))
}

/// Hashes an executable or resolved `.app` main binary up to `ctx.max_ioc_hash_bytes`.
fn compute_persistence_sha256(
    exec_path: &Path,
    sig: &SignatureInfo,
    ctx: &SecurityContext,
) -> Option<String> {
    if sig.status == SignatureStatus::MissingBinary {
        return None;
    }

    let hash_target = if is_mac_app_bundle(exec_path) && exec_path.is_dir() {
        resolve_app_bundle_executable(exec_path)?
    } else {
        exec_path.to_path_buf()
    };

    match sha256_capped(&hash_target, ctx.max_ioc_hash_bytes) {
        Ok(hash) => hash,
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            None
        }
        Err(_) => None,
    }
}

/// Returns `true` if `plist_path` is a regular `.plist` (or stays inside `dir`) safe to disable via UI.
fn is_disableable_user_agent(plist_path: &Path, dir: &Path) -> bool {
    if plist_path.extension().and_then(|e| e.to_str()) != Some("plist") {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(plist_path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        let Ok(canon_dir) = fs::canonicalize(dir) else {
            return false;
        };
        let Ok(canon_target) = fs::canonicalize(plist_path) else {
            return false;
        };
        return canon_target.parent() == Some(canon_dir.as_path())
            && canon_target.extension().and_then(|e| e.to_str()) == Some("plist");
    }
    meta.is_file()
}

/// Returns `true` when POSIX permissions grant write access to other (`o+w`).
fn is_world_writable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| (meta.permissions().mode() & 0o002) != 0)
        .unwrap_or(false)
}

/// Checks whether `exec_path` sits inside a hidden dot-directory under `home_dir`.
fn is_hidden_dot_dir_in_home(exec_path: &Path, home_dir: &Path) -> bool {
    if home_dir.as_os_str().is_empty() {
        return false;
    }

    if let Ok(rel) = exec_path.strip_prefix(home_dir) {
        return has_disallowed_dot_component(rel);
    }

    if let (Ok(canon_exec), Ok(canon_home)) =
        (fs::canonicalize(exec_path), fs::canonicalize(home_dir))
    {
        if let Ok(rel) = canon_exec.strip_prefix(&canon_home) {
            return has_disallowed_dot_component(rel);
        }
    }

    false
}

/// Returns `true` when `rel` contains a dot-prefixed component other than allowed dev toolchains.
fn has_disallowed_dot_component(rel: &Path) -> bool {
    let mut normals = rel.components().filter_map(|c| match c {
        Component::Normal(s) => s.to_str(),
        _ => None,
    });

    let Some(first) = normals.next() else {
        return false;
    };
    if ALLOWED_HIDDEN_TOOLCHAINS.contains(&first) {
        return false;
    }

    if first.starts_with('.') {
        return true;
    }
    normals.any(|part| part.starts_with('.'))
}
