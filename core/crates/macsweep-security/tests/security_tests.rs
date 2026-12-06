use std::collections::HashMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use macsweep_domain::models::{
    FindingKind, ScanContext, SecurityContext, SecurityError, SecurityFinding, Severity,
    SignatureInfo, SignatureStatus,
};
use macsweep_domain::ports::{CodeSignatureVerifier, IocRepository, SecurityCheck};
use macsweep_domain::use_cases::SmartScanUseCase;
use macsweep_security::{
    default_security_checks, parse_sfltool_dumpbtm, sha256_capped, AppleSecurityFrameworkVerifier,
    BtmLoginItemsCheck, CommandOutput, CommandRunner, JsonIocRepository, LaunchPlistCheck,
    QuarantineCheck,
};
use sha2::{Digest, Sha256};

#[derive(Default)]
struct StubSignatureVerifier {
    by_path: HashMap<PathBuf, SignatureInfo>,
    default_status: Option<SignatureInfo>,
}

impl StubSignatureVerifier {
    fn with_entry(mut self, path: impl Into<PathBuf>, info: SignatureInfo) -> Self {
        self.by_path.insert(path.into(), info);
        self
    }
}

impl CodeSignatureVerifier for StubSignatureVerifier {
    fn verify(&self, path: &Path) -> SignatureInfo {
        if let Some(info) = self.by_path.get(path) {
            return info.clone();
        }
        if let Ok(canon) = fs::canonicalize(path) {
            if let Some(info) = self.by_path.get(&canon) {
                return info.clone();
            }
        }
        self.default_status.clone().unwrap_or(SignatureInfo {
            status: SignatureStatus::MissingBinary,
            signing_authority: None,
            team_id: None,
        })
    }
}

struct StubCommandRunner {
    stdout: String,
    status_ok: bool,
}

impl CommandRunner for StubCommandRunner {
    fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, String> {
        Ok(CommandOutput {
            success: self.status_ok,
            stdout: self.stdout.clone(),
            stderr: if self.status_ok {
                String::new()
            } else {
                "authorization cancelled".to_string()
            },
        })
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn write_launch_plist(dir: &Path, filename: &str, label: &str, program: &str) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let plist_path = dir.join(filename);
    let content = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{program}</string>
    </array>
</dict>
</plist>
"#
    );
    fs::write(&plist_path, content).unwrap();
    plist_path
}

fn write_info_plist(contents_dir: &Path, bundle_id: &str, executable_name: &str) {
    fs::create_dir_all(contents_dir).unwrap();
    let content = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleExecutable</key>
    <string>{executable_name}</string>
</dict>
</plist>
"#
    );
    fs::write(contents_dir.join("Info.plist"), content).unwrap();
}

#[test]
fn test_ioc_repository_merges_user_override_and_warns_on_malformed_json() {
    let dir = tempfile::tempdir().unwrap();
    let bundled_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let user_extra_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let bundled_json = format!(
        r#"{{
            "version": 1,
            "entries": [
                {{ "sha256": "{bundled_hash}", "family": "OldFamily", "description": "bundled desc" }}
            ]
        }}"#
    );

    let valid_user_path = dir.path().join("ioc-user.json");
    fs::write(
        &valid_user_path,
        format!(
            r#"{{
                "version": 1,
                "entries": [
                    {{ "sha256": "{}", "family": "OverriddenFamily", "description": "user override" }},
                    {{ "sha256": "{user_extra_hash}", "family": "ExtraFamily" }}
                ]
            }}"#,
            bundled_hash.to_ascii_uppercase()
        ),
    )
    .unwrap();

    let merged =
        JsonIocRepository::from_bundled_and_override(&bundled_json, Some(&valid_user_path));
    assert!(
        merged.warnings().is_empty(),
        "warnings: {:?}",
        merged.warnings()
    );

    let overridden = merged.lookup_sha256(bundled_hash).expect("overridden hash");
    assert_eq!(overridden.family, "OverriddenFamily");
    assert_eq!(overridden.description.as_deref(), Some("user override"));

    let added = merged
        .lookup_sha256(&user_extra_hash.to_ascii_uppercase())
        .expect("extended hash");
    assert_eq!(added.family, "ExtraFamily");
    assert_eq!(added.description, None);

    let malformed_user_path = dir.path().join("ioc-bad.json");
    fs::write(&malformed_user_path, "{ malformed json !!!").unwrap();

    let fallback =
        JsonIocRepository::from_bundled_and_override(&bundled_json, Some(&malformed_user_path));
    assert_eq!(fallback.warnings().len(), 1);
    let preserved = fallback
        .lookup_sha256(bundled_hash)
        .expect("bundled hash preserved");
    assert_eq!(preserved.family, "OldFamily");

    // Verify sha256_capped hashes <= max_bytes and skips > max_bytes.
    let small_file = dir.path().join("sample.bin");
    fs::write(&small_file, b"macsweep-ioc-test").unwrap();
    assert_eq!(
        sha256_capped(&small_file, 104_857_600).unwrap(),
        Some(sha256_hex(b"macsweep-ioc-test"))
    );
    assert_eq!(sha256_capped(&small_file, 4).unwrap(), None);
}

#[test]
fn test_launch_plist_flags_temp_path_unsigned_ioc_and_preserves_disable_flag() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let user_agents_dir = home.join("Library/LaunchAgents");
    let sys_agents_dir = dir.path().join("sys/LaunchAgents");
    let sys_daemons_dir = dir.path().join("sys/LaunchDaemons");
    fs::create_dir_all(&user_agents_dir).unwrap();
    fs::create_dir_all(&sys_agents_dir).unwrap();
    fs::create_dir_all(&sys_daemons_dir).unwrap();

    // Real temp binary under /tmp so temp-path heuristic matches real /tmp path.
    let evil_tmp_bin = tempfile::NamedTempFile::new_in("/tmp").unwrap();
    let evil_bytes = b"\xcf\xfa\xed\xfemalicious-payload";
    fs::write(evil_tmp_bin.path(), evil_bytes).unwrap();
    let evil_hash = sha256_hex(evil_bytes);

    let agent_plist = write_launch_plist(
        &user_agents_dir,
        "com.evil.tempagent.plist",
        "com.evil.tempagent",
        &evil_tmp_bin.path().to_string_lossy(),
    );

    // System LaunchDaemon pointing to a validly signed binary.
    let daemon_bin = dir.path().join("daemon_helper");
    fs::write(&daemon_bin, b"signed-daemon-bytes").unwrap();
    let daemon_plist = write_launch_plist(
        &sys_daemons_dir,
        "com.vendor.daemon.plist",
        "com.vendor.daemon",
        &daemon_bin.to_string_lossy(),
    );

    // User LaunchAgent pointing into hidden dot-directory (~/.hidden/agent) vs allowed toolchain (~/.cargo/bin/tool).
    let hidden_dir = home.join(".hidden");
    fs::create_dir_all(&hidden_dir).unwrap();
    let hidden_bin = hidden_dir.join("stealth");
    fs::write(&hidden_bin, b"stealth").unwrap();
    let hidden_plist = write_launch_plist(
        &user_agents_dir,
        "com.hidden.agent.plist",
        "com.hidden.agent",
        &hidden_bin.to_string_lossy(),
    );

    let cargo_bin_dir = home.join(".cargo/bin");
    fs::create_dir_all(&cargo_bin_dir).unwrap();
    let cargo_bin = cargo_bin_dir.join("rust-helper");
    fs::write(&cargo_bin, b"rust-helper").unwrap();
    let cargo_plist = write_launch_plist(
        &user_agents_dir,
        "com.rust.helper.plist",
        "com.rust.helper",
        &cargo_bin.to_string_lossy(),
    );

    // World-writable plist with valid signature -> Medium.
    let writable_bin = dir.path().join("writable_target");
    fs::write(&writable_bin, b"writable-target").unwrap();
    let writable_plist = write_launch_plist(
        &sys_agents_dir,
        "com.writable.agent.plist",
        "com.writable.agent",
        &writable_bin.to_string_lossy(),
    );
    fs::set_permissions(&writable_plist, Permissions::from_mode(0o666)).unwrap();

    // Orphaned plist pointing to missing binary -> Medium + MissingBinary.
    let missing_bin = dir.path().join("does_not_exist");
    let missing_plist = write_launch_plist(
        &user_agents_dir,
        "com.orphan.agent.plist",
        "com.orphan.agent",
        &missing_bin.to_string_lossy(),
    );

    let verifier = Arc::new(
        StubSignatureVerifier::default()
            .with_entry(
                evil_tmp_bin.path(),
                SignatureInfo {
                    status: SignatureStatus::Unsigned,
                    signing_authority: None,
                    team_id: None,
                },
            )
            .with_entry(
                &daemon_bin,
                SignatureInfo {
                    status: SignatureStatus::Valid,
                    signing_authority: Some("Developer ID Application: Vendor (TEAM123456)".into()),
                    team_id: Some("TEAM123456".into()),
                },
            )
            .with_entry(
                &hidden_bin,
                SignatureInfo {
                    status: SignatureStatus::Valid,
                    signing_authority: Some("Developer ID Application: Test (ABCDEF1234)".into()),
                    team_id: Some("ABCDEF1234".into()),
                },
            )
            .with_entry(
                &cargo_bin,
                SignatureInfo {
                    status: SignatureStatus::Valid,
                    signing_authority: Some("Developer ID Application: Rust (RUST123456)".into()),
                    team_id: Some("RUST123456".into()),
                },
            )
            .with_entry(
                &writable_bin,
                SignatureInfo {
                    status: SignatureStatus::Valid,
                    signing_authority: Some(
                        "Developer ID Application: Writable (WRIT123456)".into(),
                    ),
                    team_id: Some("WRIT123456".into()),
                },
            )
            .with_entry(
                &missing_bin,
                SignatureInfo {
                    status: SignatureStatus::MissingBinary,
                    signing_authority: None,
                    team_id: None,
                },
            ),
    );

    let ioc_json = format!(
        r#"{{
            "version": 1,
            "entries": [
                {{ "sha256": "{evil_hash}", "family": "EvilAgent", "description": "known temp dropper" }}
            ]
        }}"#
    );
    let ioc_repo = Arc::new(JsonIocRepository::from_bundled_and_override(
        &ioc_json, None,
    ));

    let check = LaunchPlistCheck::new(verifier, ioc_repo);
    assert!(!check.requires_admin());

    let ctx = SecurityContext {
        home_dir: home,
        user_launch_agents_dir: Some(user_agents_dir),
        system_launch_agents_dirs: vec![sys_agents_dir],
        system_launch_daemons_dirs: vec![sys_daemons_dir],
        ..SecurityContext::default()
    };

    let findings = check.audit(&ctx).unwrap();

    let agent_finding = findings
        .iter()
        .find(|f| f.item_path == agent_plist.to_string_lossy())
        .expect("evil user LaunchAgent finding");
    assert_eq!(agent_finding.kind, FindingKind::LaunchAgent);
    assert_eq!(agent_finding.severity, Severity::High);
    assert_eq!(
        agent_finding.ioc_match.as_ref().map(|m| m.family.as_str()),
        Some("EvilAgent")
    );
    assert_eq!(agent_finding.sha256.as_deref(), Some(evil_hash.as_str()));
    assert_eq!(
        agent_finding.signature_status,
        Some(SignatureStatus::Unsigned)
    );
    assert!(agent_finding.can_disable_user_agent);

    let daemon_finding = findings
        .iter()
        .find(|f| f.item_path == daemon_plist.to_string_lossy())
        .expect("system LaunchDaemon finding");
    assert_eq!(daemon_finding.kind, FindingKind::LaunchDaemon);
    assert_eq!(daemon_finding.severity, Severity::Info);
    assert!(!daemon_finding.can_disable_user_agent);
    assert_eq!(daemon_finding.team_id.as_deref(), Some("TEAM123456"));

    let hidden_finding = findings
        .iter()
        .find(|f| f.item_path == hidden_plist.to_string_lossy())
        .expect("hidden dot-dir LaunchAgent finding");
    assert_eq!(hidden_finding.severity, Severity::Medium);
    assert!(hidden_finding.can_disable_user_agent);

    let cargo_finding = findings
        .iter()
        .find(|f| f.item_path == cargo_plist.to_string_lossy())
        .expect("cargo toolchain LaunchAgent finding");
    assert_eq!(cargo_finding.severity, Severity::Info);

    let writable_finding = findings
        .iter()
        .find(|f| f.item_path == writable_plist.to_string_lossy())
        .expect("world-writable system LaunchAgent finding");
    assert_eq!(writable_finding.kind, FindingKind::LaunchAgent);
    assert_eq!(writable_finding.severity, Severity::Medium);
    assert!(!writable_finding.can_disable_user_agent);

    let missing_finding = findings
        .iter()
        .find(|f| f.item_path == missing_plist.to_string_lossy())
        .expect("missing binary LaunchAgent finding");
    assert_eq!(missing_finding.severity, Severity::Medium);
    assert_eq!(
        missing_finding.signature_status,
        Some(SignatureStatus::MissingBinary)
    );
    assert!(missing_finding.can_disable_user_agent);
}

#[test]
fn test_quarantine_check_detects_xattr_and_emits_ioc_hash_match() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let downloads = home.join("Downloads");
    let apps = dir.path().join("Applications");
    fs::create_dir_all(&downloads).unwrap();
    fs::create_dir_all(&apps).unwrap();

    // 1. Quarantined Mach-O (0xfeedfacf little-endian) matching IOC -> IocHashMatch / High.
    let mut macho_bytes = 0xfeed_facf_u32.to_le_bytes().to_vec();
    macho_bytes.extend_from_slice(b"evil-macho-payload");
    let macho_path = downloads.join("dropper");
    fs::write(&macho_path, &macho_bytes).unwrap();
    xattr::set(
        &macho_path,
        "com.apple.quarantine",
        b"0083;65432100;Safari;11111111-2222-3333-4444-555555555555",
    )
    .unwrap();
    let macho_hash = sha256_hex(&macho_bytes);

    // 2. Quarantined non-matching file -> QuarantinedFile / Info.
    let benign_path = downloads.join("notes.pdf");
    fs::write(&benign_path, b"%PDF-1.4\nbenign").unwrap();
    xattr::set(
        &benign_path,
        "com.apple.quarantine",
        b"0081;65432101;Chrome;99999999-2222-3333-4444-555555555555",
    )
    .unwrap();

    // 3. Non-quarantined file -> must NOT appear.
    let clean_path = downloads.join("clean.txt");
    fs::write(&clean_path, b"hello").unwrap();

    // 4. Quarantined .app bundle with CFBundleExecutable matching IOC -> IocHashMatch / High.
    let evil_app = apps.join("Sketchy.app");
    let macos_dir = evil_app.join("Contents/MacOS");
    fs::create_dir_all(&macos_dir).unwrap();
    write_info_plist(&evil_app.join("Contents"), "com.sketchy.app", "Sketchy");
    let mut app_bin_bytes = 0xfeed_facf_u32.to_le_bytes().to_vec();
    app_bin_bytes.extend_from_slice(b"sketchy-app-main-binary");
    let app_bin_path = macos_dir.join("Sketchy");
    fs::write(&app_bin_path, &app_bin_bytes).unwrap();
    xattr::set(
        &evil_app,
        "com.apple.quarantine",
        b"0083;65432102;curl;aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    )
    .unwrap();
    let app_bin_hash = sha256_hex(&app_bin_bytes);

    let ioc_json = format!(
        r#"{{
            "version": 1,
            "entries": [
                {{ "sha256": "{macho_hash}", "family": "TrojanDropper", "description": "standalone binary" }},
                {{ "sha256": "{app_bin_hash}", "family": "FakeInstaller", "description": "quarantined app" }}
            ]
        }}"#
    );
    let ioc_repo = Arc::new(JsonIocRepository::from_bundled_and_override(
        &ioc_json, None,
    ));

    let check = QuarantineCheck::new(ioc_repo);
    assert!(!check.requires_admin());

    let ctx = SecurityContext {
        home_dir: home,
        application_dirs: vec![apps],
        ..SecurityContext::default()
    };

    let findings = check.audit(&ctx).unwrap();
    assert_eq!(findings.len(), 3, "findings: {findings:?}");

    let macho_finding = findings
        .iter()
        .find(|f| f.item_path == macho_path.to_string_lossy())
        .expect("macho IOC finding");
    assert_eq!(macho_finding.kind, FindingKind::IocHashMatch);
    assert_eq!(macho_finding.severity, Severity::High);
    assert_eq!(macho_finding.sha256.as_deref(), Some(macho_hash.as_str()));
    assert_eq!(
        macho_finding.ioc_match.as_ref().map(|m| m.family.as_str()),
        Some("TrojanDropper")
    );
    assert!(!macho_finding.can_disable_user_agent);

    let app_finding = findings
        .iter()
        .find(|f| f.item_path == evil_app.to_string_lossy())
        .expect("quarantined app IOC finding");
    assert_eq!(app_finding.kind, FindingKind::IocHashMatch);
    assert_eq!(app_finding.severity, Severity::High);
    assert_eq!(
        app_finding.executable_path.as_deref(),
        Some(app_bin_path.to_string_lossy().as_ref())
    );
    assert_eq!(app_finding.sha256.as_deref(), Some(app_bin_hash.as_str()));

    let benign_finding = findings
        .iter()
        .find(|f| f.item_path == benign_path.to_string_lossy())
        .expect("benign quarantined file");
    assert_eq!(benign_finding.kind, FindingKind::QuarantinedFile);
    assert_eq!(benign_finding.severity, Severity::Info);
    assert!(benign_finding.ioc_match.is_none());
    assert!(benign_finding.sha256.is_none());
}

#[test]
fn test_parse_sfltool_dumpbtm_extracts_login_items() {
    let sample = r#"
======================== Records for UID 501 : 1CAA5D2B-A526-49E2-9A6F-58CACBDF0AFB ========================

#1 UUID: 58AA238A-CE72-4A09-BB6B-627A0D51CBC0
    Name: com.microsoft.autoupdate.helper
    Developer Name: Microsoft AutoUpdate
    Team Identifier: UBF8T346G9
    Type: curated legacy daemon (0x90010)
    Disposition: [enabled, allowed, visible, notified] (11)
    Identifier: com.microsoft.autoupdate.helper
    URL: file:///Library/LaunchDaemons/com.microsoft.autoupdate.helper.plist
    Executable Path: /Library/PrivilegedHelperTools/com.microsoft.autoupdate.helper
    Generation: 3

#2 UUID: 99BB1122-3344-5566-7788-99AABBCCDDEE
    Name: HelperApp
    Developer Name: Example Developer
    Team Identifier: XYZ9876543
    Type: login item (0x4)
    Disposition: [enabled, allowed, visible] (7)
    Identifier: com.example.HelperApp
    URL: file:///Applications/My%20App.app/Contents/Library/LoginItems/HelperApp.app
    Executable Path: (null)
"#;

    let findings = parse_sfltool_dumpbtm(sample);
    assert_eq!(findings.len(), 2);

    assert_eq!(findings[0].kind, FindingKind::LoginItem);
    assert_eq!(findings[0].severity, Severity::Info);
    assert_eq!(findings[0].title, "com.microsoft.autoupdate.helper");
    assert_eq!(
        findings[0].item_path,
        "/Library/LaunchDaemons/com.microsoft.autoupdate.helper.plist"
    );
    assert_eq!(
        findings[0].executable_path.as_deref(),
        Some("/Library/PrivilegedHelperTools/com.microsoft.autoupdate.helper")
    );
    assert_eq!(findings[0].team_id.as_deref(), Some("UBF8T346G9"));
    assert_eq!(
        findings[0].signing_authority.as_deref(),
        Some("Microsoft AutoUpdate")
    );
    assert!(!findings[0].can_disable_user_agent);

    assert_eq!(findings[1].kind, FindingKind::LoginItem);
    assert_eq!(findings[1].title, "HelperApp");
    assert_eq!(
        findings[1].item_path,
        "/Applications/My App.app/Contents/Library/LoginItems/HelperApp.app"
    );
    assert_eq!(findings[1].executable_path, None);
    assert_eq!(findings[1].team_id.as_deref(), Some("XYZ9876543"));
    assert!(!findings[1].can_disable_user_agent);

    // Also verify BtmLoginItemsCheck marks requires_admin() == true and delegates via CommandRunner.
    let verifier = Arc::new(StubSignatureVerifier::default());
    let ioc_repo = Arc::new(JsonIocRepository::load(None));
    let runner = Arc::new(StubCommandRunner {
        stdout: sample.to_string(),
        status_ok: true,
    });
    let btm_check = BtmLoginItemsCheck::with_runner(verifier, ioc_repo, runner);
    assert!(btm_check.requires_admin());
    let btm_findings: Vec<SecurityFinding> = btm_check.audit(&SecurityContext::default()).unwrap();
    assert_eq!(btm_findings.len(), 2);
}

#[test]
fn test_apple_security_framework_verifier_statuses_and_smart_scan_skips_admin() {
    let verifier = AppleSecurityFrameworkVerifier;

    // Missing binary
    let dir = tempfile::tempdir().unwrap();
    let missing_info = verifier.verify(&dir.path().join("nonexistent"));
    assert_eq!(missing_info.status, SignatureStatus::MissingBinary);

    // Unsigned file
    let unsigned_file = dir.path().join("unsigned.sh");
    fs::write(&unsigned_file, b"#!/bin/sh\necho hi\n").unwrap();
    let unsigned_info = verifier.verify(&unsigned_file);
    assert_eq!(unsigned_info.status, SignatureStatus::Unsigned);

    // Ad-hoc signed copy of /usr/bin/true, then tampered -> Invalid.
    let adhoc_bin = dir.path().join("adhoc_true");
    fs::copy("/usr/bin/true", &adhoc_bin).unwrap();
    let sign_status = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", adhoc_bin.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(sign_status.success());

    let adhoc_info = verifier.verify(&adhoc_bin);
    assert_eq!(adhoc_info.status, SignatureStatus::AdHoc);
    assert_eq!(adhoc_info.signing_authority, None);

    // Tamper every embedded LC_CODE_SIGNATURE SuperBlob and write to a new path
    // so validation deterministically fails across thin and universal Mach-O binaries.
    let mut bytes = fs::read(&adhoc_bin).unwrap();
    const CSMAGIC_EMBEDDED_SIGNATURE: [u8; 4] = [0xFA, 0xDE, 0x0C, 0xC0];
    let sig_offsets: Vec<usize> = bytes
        .windows(4)
        .enumerate()
        .filter_map(|(idx, window)| (window == CSMAGIC_EMBEDDED_SIGNATURE).then_some(idx))
        .collect();
    assert!(
        !sig_offsets.is_empty(),
        "expected at least one embedded LC_CODE_SIGNATURE SuperBlob"
    );
    for offset in sig_offsets {
        if offset + 16 < bytes.len() {
            bytes[offset + 16] ^= 0xFF;
        }
        if offset + 20 < bytes.len() {
            bytes[offset + 20] ^= 0xFF;
        }
    }
    let tampered_bin = dir.path().join("tampered_true");
    fs::write(&tampered_bin, &bytes).unwrap();
    let invalid_info = verifier.verify(&tampered_bin);
    assert_eq!(invalid_info.status, SignatureStatus::Invalid);

    // Verify default_security_checks includes non-admin checks + BtmLoginItemsCheck (admin)
    // and SmartScanUseCase never executes requires_admin() == true checks.
    let verifier_arc: Arc<dyn CodeSignatureVerifier> = Arc::new(AppleSecurityFrameworkVerifier);
    let ioc_arc: Arc<dyn IocRepository> = Arc::new(JsonIocRepository::load(None));
    let checks = default_security_checks(verifier_arc, ioc_arc);
    assert!(checks.iter().any(|c| !c.requires_admin()));
    assert!(checks.iter().any(|c| c.requires_admin()));

    // Cancelled SecurityContext fails cleanly with SecurityError::Cancelled.
    let cancelled_ctx = SecurityContext {
        home_dir: dir.path().to_path_buf(),
        system_launch_agents_dirs: vec![],
        system_launch_daemons_dirs: vec![],
        cancel: Arc::new(AtomicBool::new(true)),
        ..SecurityContext::default()
    };
    let plist_check = LaunchPlistCheck::new(
        Arc::new(StubSignatureVerifier::default()),
        Arc::new(JsonIocRepository::load(None)),
    );
    assert_eq!(
        plist_check.audit(&cancelled_ctx),
        Err(SecurityError::Cancelled)
    );

    // SmartScanUseCase runs cleanly against empty temp home without admin prompts.
    let scan_ctx = ScanContext {
        home_dir: dir.path().to_path_buf(),
        enable_junk: false,
        ..ScanContext::default()
    };
    let sec_ctx = SecurityContext {
        home_dir: dir.path().to_path_buf(),
        user_launch_agents_dir: Some(dir.path().join("LaunchAgents")),
        system_launch_agents_dirs: vec![],
        system_launch_daemons_dirs: vec![],
        application_dirs: vec![],
        ..SecurityContext::default()
    };
    let result = SmartScanUseCase::new(vec![], checks).run(&scan_ctx, &sec_ctx, &|_| {});
    assert!(result.security_findings.is_empty());
    assert!(result.warnings.is_empty());
}

#[test]
fn test_edge_cases_quarantine_cap_btm_ioc_and_escaping_agent_symlink() {
    use std::os::unix::fs::symlink;
    use std::thread;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let downloads = home.join("Downloads");
    fs::create_dir_all(&downloads).unwrap();

    // Create 3 quarantined files with distinct mtimes and verify quarantine_cap = 2 keeps 2 most recent.
    let f1 = downloads.join("oldest.dmg");
    fs::write(&f1, b"1").unwrap();
    xattr::set(&f1, "com.apple.quarantine", b"0081;1;Safari;1").unwrap();
    thread::sleep(Duration::from_millis(15));

    let f2 = downloads.join("middle.dmg");
    fs::write(&f2, b"2").unwrap();
    xattr::set(&f2, "com.apple.quarantine", b"0081;2;Safari;2").unwrap();
    thread::sleep(Duration::from_millis(15));

    let f3 = downloads.join("newest.dmg");
    fs::write(&f3, b"3").unwrap();
    xattr::set(&f3, "com.apple.quarantine", b"0081;3;Safari;3").unwrap();

    let empty_ioc = Arc::new(JsonIocRepository::load(None));
    let cap_ctx = SecurityContext {
        home_dir: home.clone(),
        application_dirs: vec![],
        quarantine_cap: 2,
        ..SecurityContext::default()
    };
    let cap_findings = QuarantineCheck::new(empty_ioc).audit(&cap_ctx).unwrap();
    assert_eq!(cap_findings.len(), 2);
    assert_eq!(cap_findings[0].item_path, f3.to_string_lossy());
    assert_eq!(cap_findings[1].item_path, f2.to_string_lossy());

    // Escaping symlink in user LaunchAgents must not advertise can_disable_user_agent = true,
    // and Invalid signature triggers Severity::High.
    let external_plist = dir.path().join("external.plist");
    let invalid_bin = dir.path().join("invalid_bin");
    fs::write(&invalid_bin, b"tampered-bin").unwrap();
    let plist_body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.escaped.agent</string>
    <key>Program</key>
    <string>{}</string>
</dict>
</plist>
"#,
        invalid_bin.to_string_lossy()
    );
    fs::write(&external_plist, plist_body).unwrap();
    let user_agents = home.join("Library/LaunchAgents");
    fs::create_dir_all(&user_agents).unwrap();
    let symlink_plist = user_agents.join("com.escaped.agent.plist");
    symlink(&external_plist, &symlink_plist).unwrap();

    let verifier = Arc::new(StubSignatureVerifier::default().with_entry(
        &invalid_bin,
        SignatureInfo {
            status: SignatureStatus::Invalid,
            signing_authority: None,
            team_id: None,
        },
    ));
    let plist_ctx = SecurityContext {
        home_dir: home.clone(),
        user_launch_agents_dir: Some(user_agents),
        system_launch_agents_dirs: vec![],
        system_launch_daemons_dirs: vec![],
        ..SecurityContext::default()
    };
    let plist_findings = LaunchPlistCheck::new(
        verifier.clone(),
        Arc::new(JsonIocRepository::for_context(&plist_ctx)),
    )
    .audit(&plist_ctx)
    .unwrap();
    assert_eq!(plist_findings.len(), 1);
    assert_eq!(plist_findings[0].severity, Severity::High);
    assert!(!plist_findings[0].can_disable_user_agent);

    // BtmLoginItemsCheck enriches IOC match while keeping FindingKind::LoginItem and surfaces failure.
    let login_bin = dir.path().join("login_helper");
    let login_bytes = b"login-item-ioc";
    fs::write(&login_bin, login_bytes).unwrap();
    let login_hash = sha256_hex(login_bytes);
    let btm_verifier = Arc::new(StubSignatureVerifier::default().with_entry(
        &login_bin,
        SignatureInfo {
            status: SignatureStatus::Valid,
            signing_authority: Some("Developer ID Application: Test (TEST123456)".into()),
            team_id: Some("TEST123456".into()),
        },
    ));
    let btm_ioc_json = format!(
        r#"{{
            "version": 1,
            "entries": [
                {{ "sha256": "{login_hash}", "family": "LoginMalware" }}
            ]
        }}"#
    );
    let btm_ioc = Arc::new(JsonIocRepository::from_bundled_and_override(
        &btm_ioc_json,
        None,
    ));
    let btm_stdout = format!(
        "#1 UUID: 11111111-1111-1111-1111-111111111111\n    Name: EvilLogin\n    Type: login item (0x4)\n    Executable Path: {}\n",
        login_bin.to_string_lossy()
    );
    let btm_ok = BtmLoginItemsCheck::with_runner(
        btm_verifier.clone(),
        btm_ioc.clone(),
        Arc::new(StubCommandRunner {
            stdout: btm_stdout,
            status_ok: true,
        }),
    );
    let enriched = btm_ok.audit(&SecurityContext::default()).unwrap();
    assert_eq!(enriched.len(), 1);
    assert_eq!(enriched[0].kind, FindingKind::LoginItem);
    assert_eq!(enriched[0].severity, Severity::High);
    assert_eq!(
        enriched[0].ioc_match.as_ref().map(|m| m.family.as_str()),
        Some("LoginMalware")
    );

    let btm_fail = BtmLoginItemsCheck::with_runner(
        btm_verifier,
        btm_ioc,
        Arc::new(StubCommandRunner {
            stdout: String::new(),
            status_ok: false,
        }),
    );
    assert!(matches!(
        btm_fail.audit(&SecurityContext::default()),
        Err(SecurityError::CommandFailed(_))
    ));
}
