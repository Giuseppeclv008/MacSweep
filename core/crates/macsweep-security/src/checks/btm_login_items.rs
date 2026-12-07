//! Explicit admin-gated Background Task Management (`sfltool dumpbtm`) audit.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use macsweep_domain::models::{
    FindingKind, SecurityContext, SecurityError, SecurityFinding, Severity, SignatureStatus,
};
use macsweep_domain::ports::{CodeSignatureVerifier, IocRepository, SecurityCheck};

use crate::checks::{
    check_cancelled, is_mac_app_bundle, is_permission_denied, is_temp_or_shared_path,
    resolve_app_bundle_executable,
};
use crate::ioc::sha256_capped;

const SFLTOOL_PATH: &str = "/usr/bin/sfltool";

/// Captured stdout/stderr from running an external command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Command execution abstraction enabling deterministic tests for `/usr/bin/sfltool dumpbtm`.
pub trait CommandRunner: Send + Sync {
    /// Runs `program` with `args` and returns captured stdout/stderr and exit status.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String>;
}

/// Standard `std::process::Command` runner invoking host binaries directly.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdCommandRunner;

impl CommandRunner for StdCommandRunner {
    /// Spawns `program` synchronously via `std::process::Command` and collects output.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let output = Command::new(program)
            .args(args)
            .output()
            .map_err(|e| e.to_string())?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Admin-gated check invoking `/usr/bin/sfltool dumpbtm` on explicit user request.
pub struct BtmLoginItemsCheck {
    verifier: Arc<dyn CodeSignatureVerifier>,
    ioc_repo: Arc<dyn IocRepository>,
    runner: Arc<dyn CommandRunner>,
}

impl BtmLoginItemsCheck {
    /// Creates the default production `BtmLoginItemsCheck` backed by `StdCommandRunner`.
    pub fn new(verifier: Arc<dyn CodeSignatureVerifier>, ioc_repo: Arc<dyn IocRepository>) -> Self {
        Self {
            verifier,
            ioc_repo,
            runner: Arc::new(StdCommandRunner),
        }
    }

    /// Creates a `BtmLoginItemsCheck` with a custom `CommandRunner` (for deterministic tests).
    pub fn with_runner(
        verifier: Arc<dyn CodeSignatureVerifier>,
        ioc_repo: Arc<dyn IocRepository>,
        runner: Arc<dyn CommandRunner>,
    ) -> Self {
        Self {
            verifier,
            ioc_repo,
            runner,
        }
    }
}

impl SecurityCheck for BtmLoginItemsCheck {
    /// Returns `"btm_login_items"`.
    fn id(&self) -> &'static str {
        "btm_login_items"
    }

    /// Returns `true` because `sfltool dumpbtm` may trigger macOS authorization prompts.
    fn requires_admin(&self) -> bool {
        true
    }

    /// Executes `sfltool dumpbtm`, parses registered login/background items, and verifies binaries.
    fn audit(&self, ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError> {
        check_cancelled(ctx)?;

        let output = self
            .runner
            .run(SFLTOOL_PATH, &["dumpbtm"])
            .map_err(SecurityError::CommandFailed)?;

        check_cancelled(ctx)?;

        if !output.success {
            let detail = if output.stderr.trim().is_empty() {
                "sfltool dumpbtm failed".to_string()
            } else {
                output.stderr.trim().to_string()
            };
            return Err(SecurityError::CommandFailed(detail));
        }

        let mut findings = parse_sfltool_dumpbtm(&output.stdout);
        for finding in &mut findings {
            check_cancelled(ctx)?;
            enrich_btm_finding(finding, ctx, self.verifier.as_ref(), self.ioc_repo.as_ref());
        }

        Ok(findings)
    }
}

#[derive(Default)]
struct RawBtmRecord {
    uuid: Option<String>,
    name: Option<String>,
    developer_name: Option<String>,
    team_identifier: Option<String>,
    item_type: Option<String>,
    disposition: Option<String>,
    identifier: Option<String>,
    url: Option<String>,
    executable_path: Option<String>,
}

/// Parses textual output of `/usr/bin/sfltool dumpbtm` into [`SecurityFinding`] records.
pub fn parse_sfltool_dumpbtm(raw: &str) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    let mut current: Option<RawBtmRecord> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("====") {
            if let Some(rec) = current.take() {
                if let Some(finding) = build_btm_finding(rec, findings.len()) {
                    findings.push(finding);
                }
            }
            continue;
        }

        if is_record_header(trimmed) {
            if let Some(rec) = current.take() {
                if let Some(finding) = build_btm_finding(rec, findings.len()) {
                    findings.push(finding);
                }
            }
            let mut rec = RawBtmRecord::default();
            if let Some(uuid_pos) = trimmed.find("UUID:") {
                rec.uuid = normalize_btm_value(&trimmed[uuid_pos + "UUID:".len()..]);
            }
            current = Some(rec);
            continue;
        }

        if let Some(rec) = current.as_mut() {
            if let Some((key, val)) = trimmed.split_once(':') {
                let key = key.trim();
                let value = normalize_btm_value(val);
                match key {
                    "UUID" => rec.uuid = value,
                    "Name" => rec.name = value,
                    "Developer Name" => rec.developer_name = value,
                    "Team Identifier" => rec.team_identifier = value,
                    "Type" => rec.item_type = value,
                    "Disposition" => rec.disposition = value,
                    "Identifier" => rec.identifier = value,
                    "URL" => {
                        rec.url = value
                            .map(|u| decode_file_url(&u))
                            .map(|u| u.trim().to_string())
                            .filter(|u| !u.is_empty());
                    }
                    "Executable Path" => rec.executable_path = value,
                    _ => {}
                }
            }
        }
    }

    if let Some(rec) = current.take() {
        if let Some(finding) = build_btm_finding(rec, findings.len()) {
            findings.push(finding);
        }
    }

    findings
}

/// Returns `true` when `trimmed` marks the start of a numbered BTM record header (e.g. `#1:`).
fn is_record_header(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix('#') else {
        return false;
    };
    let digit_count = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_count == 0 {
        return false;
    }
    let after_digits = &rest[digit_count..];
    after_digits.is_empty()
        || after_digits.starts_with(' ')
        || after_digits.starts_with(':')
        || after_digits.starts_with('\t')
}

/// Trims `raw` and converts empty or null sentinel strings into `None`.
fn normalize_btm_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "(null)" || trimmed == "null" {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Strips a `file://` scheme and percent-decodes local path strings.
fn decode_file_url(raw: &str) -> String {
    let Some(path_part) = raw.strip_prefix("file://") else {
        return raw.to_string();
    };
    percent_decode(path_part)
}

/// Percent-decodes UTF-8 URL path sequences losslessly.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Converts an ASCII hex digit byte into its 0..15 nibble value.
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Converts a parsed `RawBtmRecord` into a [`SecurityFinding`] if it carries identifying fields.
fn build_btm_finding(rec: RawBtmRecord, index: usize) -> Option<SecurityFinding> {
    if rec.name.is_none()
        && rec.identifier.is_none()
        && rec.url.is_none()
        && rec.executable_path.is_none()
    {
        return None;
    }

    let item_path = rec
        .url
        .clone()
        .or_else(|| rec.executable_path.clone())
        .or_else(|| rec.identifier.clone())
        .or_else(|| rec.name.clone())
        .unwrap_or_default();

    let title = rec
        .name
        .clone()
        .or_else(|| rec.identifier.clone())
        .or_else(|| {
            Path::new(&item_path)
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "Login Item".to_string());

    let id_key = rec
        .uuid
        .as_deref()
        .or(rec.identifier.as_deref())
        .unwrap_or(&item_path);
    let id = format!("login_item:{index}:{id_key}");

    let mut reason_parts = Vec::new();
    if let Some(ref item_type) = rec.item_type {
        reason_parts.push(format!("Type: {item_type}"));
    }
    if let Some(ref disp) = rec.disposition {
        reason_parts.push(format!("Disposition: {disp}"));
    }
    if let Some(ref dev) = rec.developer_name {
        reason_parts.push(format!("Developer: {dev}"));
    }
    if let Some(ref team) = rec.team_identifier {
        reason_parts.push(format!("Team ID: {team}"));
    }

    let temp_or_shared = rec
        .executable_path
        .as_deref()
        .is_some_and(|p| is_temp_or_shared_path(Path::new(p)))
        || (!item_path.is_empty() && is_temp_or_shared_path(Path::new(&item_path)));

    let severity = if temp_or_shared {
        reason_parts.push("Executable/item in temporary or shared path".to_string());
        Severity::High
    } else {
        Severity::Info
    };

    let reason = if reason_parts.is_empty() {
        "Background task or login item registered in BTM".to_string()
    } else {
        reason_parts.join("; ")
    };

    Some(SecurityFinding {
        id,
        kind: FindingKind::LoginItem,
        severity,
        title,
        reason,
        item_path,
        executable_path: rec.executable_path,
        sha256: None,
        ioc_match: None,
        signature_status: None,
        signing_authority: rec.developer_name,
        team_id: rec.team_identifier,
        can_disable_user_agent: false,
    })
}

/// Enriches a BTM finding with code-signature verification and capped SHA-256 IOC lookup.
fn enrich_btm_finding(
    finding: &mut SecurityFinding,
    ctx: &SecurityContext,
    verifier: &dyn CodeSignatureVerifier,
    ioc_repo: &dyn IocRepository,
) {
    let target_path: Option<PathBuf> = if let Some(ref exec) = finding.executable_path {
        let p = PathBuf::from(exec);
        if p.is_absolute() {
            Some(p)
        } else if !finding.item_path.is_empty() {
            let item = PathBuf::from(&finding.item_path);
            if item.is_dir() {
                Some(item.join(p))
            } else {
                None
            }
        } else {
            None
        }
    } else if !finding.item_path.is_empty() && Path::new(&finding.item_path).is_absolute() {
        let item = PathBuf::from(&finding.item_path);
        if is_mac_app_bundle(&item) && item.is_dir() {
            resolve_app_bundle_executable(&item)
        } else if item.is_file()
            && !item
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("plist"))
        {
            Some(item)
        } else {
            None
        }
    } else {
        None
    };

    let Some(target) = target_path else {
        return;
    };

    let sig = verifier.verify(&target);
    finding.signature_status = Some(sig.status);
    if finding.signing_authority.is_none() {
        finding.signing_authority = sig.signing_authority;
    }
    if finding.team_id.is_none() {
        finding.team_id = sig.team_id;
    }

    if sig.status != SignatureStatus::MissingBinary {
        let hash_target = if is_mac_app_bundle(&target) && target.is_dir() {
            resolve_app_bundle_executable(&target)
        } else {
            Some(target.clone())
        };
        if let Some(h_path) = hash_target {
            match sha256_capped(&h_path, ctx.max_ioc_hash_bytes) {
                Ok(Some(hash)) => {
                    finding.ioc_match = ioc_repo.lookup_sha256(&hash);
                    finding.sha256 = Some(hash);
                }
                Ok(None) => {}
                Err(err) if is_permission_denied(&err) => ctx.record_permission_denied(),
                Err(_) => {}
            }
        }
    }

    if finding.ioc_match.is_some()
        || sig.status == SignatureStatus::Invalid
        || is_temp_or_shared_path(&target)
    {
        finding.severity = Severity::High;
        if let Some(ref matched) = finding.ioc_match {
            finding.reason = format!(
                "{}; Matches local IOC denylist ({})",
                finding.reason, matched.family
            );
        }
    } else if matches!(
        sig.status,
        SignatureStatus::Unsigned | SignatureStatus::AdHoc | SignatureStatus::MissingBinary
    ) && finding.severity < Severity::Medium
    {
        finding.severity = Severity::Medium;
    }
}
