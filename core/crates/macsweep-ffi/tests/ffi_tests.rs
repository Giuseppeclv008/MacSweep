use std::ffi::{CStr, CString};
use std::fs;
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use macsweep_core::{
    macsweep_check_fda, macsweep_clean_execute, macsweep_disable_user_agent,
    macsweep_duplicate_scan_cancel, macsweep_duplicate_scan_drop, macsweep_duplicate_scan_poll,
    macsweep_duplicate_scan_start, macsweep_free_string, macsweep_init,
    macsweep_release_pqc_key_configured, macsweep_smart_scan_cancel, macsweep_smart_scan_drop,
    macsweep_smart_scan_poll, macsweep_smart_scan_start, macsweep_telemetry_snapshot,
    macsweep_verify_release_signature,
};
use macsweep_domain::models::{
    CleanItemStatus, CleanReport, CleanRequest, CleanTarget, DisableAgentReport,
    DuplicateRecommendation, DuplicateScanOptions, DuplicateScanPollResponse, ErrorCode,
    FfiResponse, FindingKind, JunkCategory, ScanOptions, ScanPollResponse, ScanStatus, Severity,
    TelemetrySnapshot,
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

static TEST_ENV: OnceLock<TempDir> = OnceLock::new();

fn shared_test_home() -> &'static Path {
    TEST_ENV
        .get_or_init(|| {
            let dir = TempDir::new().expect("create shared FFI test home");
            let home = dir.path();
            fs::create_dir_all(home.join("Library/Caches")).unwrap();
            fs::create_dir_all(home.join("Library/Logs/MacSweep")).unwrap();
            fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();

            let cfg = serde_json::json!({
                "home_override": home.to_string_lossy(),
                "applications_override": [],
                "log_dir_override": home.join("Library/Logs/MacSweep").to_string_lossy()
            });
            let c_cfg = CString::new(cfg.to_string()).unwrap();
            let rc = unsafe { macsweep_init(c_cfg.as_ptr()) };
            assert_eq!(rc, 0, "macsweep_init with test overrides must succeed");
            dir
        })
        .path()
}

unsafe fn read_and_free<T: DeserializeOwned>(ptr: *mut c_char) -> FfiResponse<T> {
    assert!(!ptr.is_null(), "FFI function returned NULL string pointer");
    let raw = CStr::from_ptr(ptr)
        .to_str()
        .expect("FFI response must be valid UTF-8")
        .to_owned();
    macsweep_free_string(ptr);
    serde_json::from_str(&raw).expect("FFI response must deserialize as FfiResponse<T>")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn poll_until_terminal(scan_id: u64, timeout: Duration) -> ScanPollResponse {
    let start = Instant::now();
    loop {
        let ptr = macsweep_smart_scan_poll(scan_id);
        let resp: FfiResponse<ScanPollResponse> = unsafe { read_and_free(ptr) };
        assert!(resp.ok, "poll failed unexpectedly: {:?}", resp.error);
        let data = resp.data.expect("poll ok must contain data");
        if data.status != ScanStatus::Running {
            return data;
        }
        assert!(
            start.elapsed() < timeout,
            "smart scan {scan_id} did not finish within {timeout:?} (last phase: {})",
            data.phase
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn test_ffi_null_and_malformed_json_return_structured_errors() {
    let _ = shared_test_home();

    unsafe {
        macsweep_free_string(std::ptr::null_mut());

        assert_eq!(macsweep_init(std::ptr::null()), 0);
        let bad_json = CString::new("{ malformed json").unwrap();
        assert_ne!(macsweep_init(bad_json.as_ptr()), 0);
        let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
        assert_ne!(macsweep_init(bad_utf8.as_ptr().cast::<c_char>()), 0);

        assert_eq!(macsweep_smart_scan_start(bad_json.as_ptr()), 0);
        assert_eq!(
            macsweep_smart_scan_start(bad_utf8.as_ptr().cast::<c_char>()),
            0
        );

        let clean_null_ptr = macsweep_clean_execute(std::ptr::null());
        let clean_null: FfiResponse<CleanReport> = read_and_free(clean_null_ptr);
        assert!(!clean_null.ok);
        assert_eq!(
            clean_null.error.expect("error payload").code,
            ErrorCode::InvalidInput
        );

        let clean_bad_ptr = macsweep_clean_execute(bad_json.as_ptr());
        let clean_bad: FfiResponse<CleanReport> = read_and_free(clean_bad_ptr);
        assert!(!clean_bad.ok);
        assert_eq!(
            clean_bad.error.expect("error payload").code,
            ErrorCode::InvalidInput
        );

        let disable_null_ptr = macsweep_disable_user_agent(std::ptr::null());
        let disable_null: FfiResponse<DisableAgentReport> = read_and_free(disable_null_ptr);
        assert!(!disable_null.ok);
        assert_eq!(
            disable_null.error.expect("error payload").code,
            ErrorCode::InvalidInput
        );

        let poll_unknown_ptr = macsweep_smart_scan_poll(999_999);
        let poll_unknown: FfiResponse<ScanPollResponse> = read_and_free(poll_unknown_ptr);
        assert!(!poll_unknown.ok);
        assert_eq!(
            poll_unknown.error.expect("error payload").code,
            ErrorCode::UnknownScanId
        );

        assert_eq!(macsweep_smart_scan_cancel(999_999), -1);
        macsweep_smart_scan_drop(999_999);
    }
}

#[test]
fn test_ffi_smart_scan_lifecycle_start_poll_cancel_drop() {
    let _ = shared_test_home();
    let dir = TempDir::new().unwrap();
    let home = dir.path();
    let cache_dir = home.join("Library/Caches/com.example.ffi");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("cache.bin"), vec![0xAB_u8; 4096]).unwrap();

    let opts = ScanOptions {
        enable_junk: true,
        enable_security: true,
        home_override: Some(home.to_string_lossy().into_owned()),
        applications_override: Some(Vec::new()),
        ..ScanOptions::default()
    };
    let opts_json = CString::new(serde_json::to_string(&opts).unwrap()).unwrap();

    let scan_id = unsafe { macsweep_smart_scan_start(opts_json.as_ptr()) };
    assert!(scan_id > 0, "scan_id must be > 0");

    let poll = poll_until_terminal(scan_id, Duration::from_secs(15));
    assert_eq!(poll.scan_id, scan_id);
    assert_eq!(poll.status, ScanStatus::Completed);
    assert!(
        poll.junk_groups
            .iter()
            .any(|g| g.category == JunkCategory::UserCaches && !g.items.is_empty()),
        "expected UserCaches junk group in {:?}",
        poll.junk_groups
    );

    macsweep_smart_scan_drop(scan_id);

    let after_drop: FfiResponse<ScanPollResponse> =
        unsafe { read_and_free(macsweep_smart_scan_poll(scan_id)) };
    assert!(!after_drop.ok);
    assert_eq!(after_drop.error.unwrap().code, ErrorCode::UnknownScanId);
    assert_eq!(macsweep_smart_scan_cancel(scan_id), -1);

    // Also verify NULL options_json uses configured defaults cleanly, and cancel returns 0.
    let cancel_id = unsafe { macsweep_smart_scan_start(std::ptr::null()) };
    assert!(cancel_id > 0);
    assert_eq!(macsweep_smart_scan_cancel(cancel_id), 0);
    let cancel_poll = poll_until_terminal(cancel_id, Duration::from_secs(15));
    assert!(
        matches!(
            cancel_poll.status,
            ScanStatus::Cancelled | ScanStatus::Completed
        ),
        "unexpected post-cancel status: {:?}",
        cancel_poll.status
    );
    macsweep_smart_scan_drop(cancel_id);
}

#[test]
fn test_ffi_smart_scan_wires_applications_override_and_forwards_ioc_warnings() {
    let _ = shared_test_home();
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let apps = dir.path().join("Applications");
    let evil_app = apps.join("QuarantinedTool.app");
    let macos_dir = evil_app.join("Contents/MacOS");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&macos_dir).unwrap();

    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.example.quarantinedtool</string>
    <key>CFBundleExecutable</key>
    <string>QuarantinedTool</string>
</dict>
</plist>
"#;
    fs::write(evil_app.join("Contents/Info.plist"), info_plist).unwrap();
    let mut macho_bytes = 0xfeed_facf_u32.to_le_bytes().to_vec();
    macho_bytes.extend_from_slice(b"ffi-ioc-payload");
    fs::write(macos_dir.join("QuarantinedTool"), &macho_bytes).unwrap();
    xattr::set(
        &evil_app,
        "com.apple.quarantine",
        b"0083;65432100;Safari;11111111-2222-3333-4444-555555555555",
    )
    .unwrap();

    let ioc_path = dir.path().join("ioc-valid.json");
    let hash = sha256_hex(&macho_bytes);
    fs::write(
        &ioc_path,
        format!(
            r#"{{ "version": 1, "entries": [{{ "sha256": "{hash}", "family": "FfiTestTrojan" }}] }}"#
        ),
    )
    .unwrap();

    let opts = ScanOptions {
        enable_junk: false,
        enable_security: true,
        home_override: Some(home.to_string_lossy().into_owned()),
        applications_override: Some(vec![apps.to_string_lossy().into_owned()]),
        ioc_path_override: Some(ioc_path.to_string_lossy().into_owned()),
        ..ScanOptions::default()
    };
    let opts_json = CString::new(serde_json::to_string(&opts).unwrap()).unwrap();
    let scan_id = unsafe { macsweep_smart_scan_start(opts_json.as_ptr()) };
    assert!(scan_id > 0);
    let poll = poll_until_terminal(scan_id, Duration::from_secs(15));
    macsweep_smart_scan_drop(scan_id);

    assert_eq!(poll.status, ScanStatus::Completed);
    let ioc_hit = poll
        .security_findings
        .iter()
        .find(|f| f.item_path == evil_app.to_string_lossy())
        .expect("expected quarantined app from applications_override");
    assert_eq!(ioc_hit.kind, FindingKind::IocHashMatch);
    assert_eq!(ioc_hit.severity, Severity::High);
    assert_eq!(
        ioc_hit.ioc_match.as_ref().map(|m| m.family.as_str()),
        Some("FfiTestTrojan")
    );

    // Malformed user IOC JSON must emit non-fatal warning in ScanPollResponse.warnings.
    let bad_ioc_path = dir.path().join("ioc-malformed.json");
    fs::write(&bad_ioc_path, "{ not valid json").unwrap();
    let warn_opts = ScanOptions {
        enable_junk: false,
        enable_security: true,
        home_override: Some(home.to_string_lossy().into_owned()),
        applications_override: Some(Vec::new()),
        ioc_path_override: Some(bad_ioc_path.to_string_lossy().into_owned()),
        ..ScanOptions::default()
    };
    let warn_opts_json = CString::new(serde_json::to_string(&warn_opts).unwrap()).unwrap();
    let warn_scan_id = unsafe { macsweep_smart_scan_start(warn_opts_json.as_ptr()) };
    assert!(warn_scan_id > 0);
    let warn_poll = poll_until_terminal(warn_scan_id, Duration::from_secs(15));
    macsweep_smart_scan_drop(warn_scan_id);

    assert_eq!(warn_poll.status, ScanStatus::Completed);
    assert!(
        !warn_poll.warnings.is_empty(),
        "expected malformed IOC override warning in ScanPollResponse.warnings"
    );
}

#[test]
fn test_ffi_telemetry_snapshot_minimal_and_full_json() {
    let _ = shared_test_home();

    let min_resp: FfiResponse<TelemetrySnapshot> =
        unsafe { read_and_free(macsweep_telemetry_snapshot(0)) };
    assert!(
        min_resp.ok,
        "minimal telemetry failed: {:?}",
        min_resp.error
    );
    let min_snap = min_resp.data.expect("minimal telemetry data");
    assert!(min_snap.memory.total_bytes > 0);
    assert!(min_snap.storage.total_bytes > 0);
    assert!(min_snap.usb_devices.is_empty());
    assert!(min_snap.external_volumes.is_empty());
    assert!(min_snap.network.primary_interface.is_none());

    std::thread::sleep(Duration::from_millis(50));

    let full_resp: FfiResponse<TelemetrySnapshot> =
        unsafe { read_and_free(macsweep_telemetry_snapshot(1)) };
    assert!(full_resp.ok, "full telemetry failed: {:?}", full_resp.error);
    let full_snap = full_resp.data.expect("full telemetry data");
    assert!(full_snap.memory.total_bytes > 0);
    assert!(full_snap.storage.total_bytes > 0);
    assert!((0.0..=100.0).contains(&full_snap.cpu.total_pct));
}

#[test]
fn test_ffi_clean_dry_run_round_trip() {
    let home = shared_test_home();
    let cache_dir = home.join("Library/Caches/com.example.dryrun");
    fs::create_dir_all(&cache_dir).unwrap();
    let cache_file = cache_dir.join("payload.bin");
    let payload = vec![0x42_u8; 1024];
    fs::write(&cache_file, &payload).unwrap();

    let req = CleanRequest {
        dry_run: true,
        confirm_permanent_trash: false,
        targets: vec![
            CleanTarget {
                category: JunkCategory::UserCaches,
                path: cache_file.to_string_lossy().into_owned(),
            },
            CleanTarget {
                category: JunkCategory::UserCaches,
                path: "/".to_string(),
            },
        ],
    };
    let req_json = CString::new(serde_json::to_string(&req).unwrap()).unwrap();
    let resp: FfiResponse<CleanReport> =
        unsafe { read_and_free(macsweep_clean_execute(req_json.as_ptr())) };
    assert!(resp.ok, "clean execute failed: {:?}", resp.error);

    let report = resp.data.expect("clean report");
    assert!(report.dry_run);
    assert_eq!(report.succeeded_count, 1);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.bytes_freed, payload.len() as u64);
    assert_eq!(report.results.len(), 2);
    assert_eq!(report.results[0].status, CleanItemStatus::DryRun);
    assert_eq!(report.results[1].status, CleanItemStatus::Rejected);
    assert!(cache_file.exists(), "dry_run must not delete file");
    assert!(
        PathBuf::from(&report.log_path).starts_with(home.join("Library/Logs/MacSweep")),
        "audit log path {} should live inside test home",
        report.log_path
    );

    let daemon_path = CString::new("/Library/LaunchDaemons/com.example.daemon.plist").unwrap();
    let disable_resp: FfiResponse<DisableAgentReport> =
        unsafe { read_and_free(macsweep_disable_user_agent(daemon_path.as_ptr())) };
    assert!(!disable_resp.ok);
    assert_eq!(
        disable_resp.error.expect("safety rejection").code,
        ErrorCode::SafetyRejected
    );
}

#[test]
fn test_ffi_check_fda_returns_valid_tristate() {
    let fda = macsweep_check_fda();
    assert!([-1, 0, 1].contains(&fda), "unexpected FDA value: {fda}");
}

#[test]
/// Ensures `macsweep_release_pqc_key_configured` returns a valid boolean tristate (`0` or `1`).
fn test_ffi_release_pqc_key_configured_returns_valid_state() {
    let configured = macsweep_release_pqc_key_configured();
    assert!(
        [0, 1].contains(&configured),
        "unexpected pqc configured state: {configured}"
    );
}

#[test]
/// Verifies hybrid release signatures and structured rejections across the C-ABI boundary.
fn test_ffi_verify_release_signature_roundtrip_and_tamper_rejection() {
    use macsweep_domain::models::ReleaseSignatureVerification;
    use macsweep_security::release_signing::{
        generate_hybrid_keypair, sign_release_payload, DEFAULT_SIGNATURE_CONTEXT,
        HYBRID_SIGNATURE_SCHEME,
    };

    let null_ptr = unsafe { macsweep_verify_release_signature(std::ptr::null()) };
    let null_resp: FfiResponse<ReleaseSignatureVerification> = unsafe { read_and_free(null_ptr) };
    assert!(!null_resp.ok);
    assert_eq!(
        null_resp.error.expect("null error").code,
        ErrorCode::InvalidInput
    );

    let (pub_key, sec_key) = generate_hybrid_keypair("ffi-test").expect("keygen");
    let payload = "deadbeef  MacSweep-v9.9.9-arm64.zip\n";
    let sig = sign_release_payload(payload.as_bytes(), &sec_key, DEFAULT_SIGNATURE_CONTEXT)
        .expect("sign");

    let valid_req = serde_json::json!({
        "payload": payload,
        "signature_json": serde_json::to_string(&sig).unwrap(),
        "public_key_json": serde_json::to_string(&pub_key).unwrap(),
    });
    let valid_cstr = CString::new(valid_req.to_string()).unwrap();
    let valid_resp: FfiResponse<ReleaseSignatureVerification> =
        unsafe { read_and_free(macsweep_verify_release_signature(valid_cstr.as_ptr())) };
    assert!(valid_resp.ok, "unexpected error: {:?}", valid_resp.error);
    let data = valid_resp.data.expect("verification payload");
    assert!(data.valid);
    assert!(data.ed25519_valid);
    assert!(data.ml_dsa_65_valid);
    assert_eq!(data.scheme, HYBRID_SIGNATURE_SCHEME);

    let tampered_req = serde_json::json!({
        "payload": "cafebabe  MacSweep-v9.9.9-arm64.zip\n",
        "signature_json": serde_json::to_string(&sig).unwrap(),
        "public_key_json": serde_json::to_string(&pub_key).unwrap(),
    });
    let tampered_cstr = CString::new(tampered_req.to_string()).unwrap();
    let tampered_resp: FfiResponse<ReleaseSignatureVerification> =
        unsafe { read_and_free(macsweep_verify_release_signature(tampered_cstr.as_ptr())) };
    assert!(tampered_resp.ok);
    let tampered_data = tampered_resp.data.expect("verification payload");
    assert!(!tampered_data.valid);
    assert!(!tampered_data.ed25519_valid);
    assert!(!tampered_data.ml_dsa_65_valid);
}

#[test]
fn test_ffi_duplicate_scan_lifecycle_start_poll_cancel_drop() {
    let home = shared_test_home();

    let bad_json = CString::new("{ bad json").unwrap();
    let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
    unsafe {
        assert_eq!(macsweep_duplicate_scan_start(bad_json.as_ptr()), 0);
        assert_eq!(
            macsweep_duplicate_scan_start(bad_utf8.as_ptr().cast::<c_char>()),
            0
        );

        let unknown_poll: FfiResponse<DuplicateScanPollResponse> =
            read_and_free(macsweep_duplicate_scan_poll(888_888));
        assert!(!unknown_poll.ok);
        assert_eq!(
            unknown_poll.error.expect("error").code,
            ErrorCode::UnknownScanId
        );
        assert_eq!(macsweep_duplicate_scan_cancel(888_888), -1);
        macsweep_duplicate_scan_drop(888_888);
    }

    let pictures_file = home.join("Pictures/ffi_dup_test/photo.bin");
    let downloads_file = home.join("Downloads/ffi_dup_test/photo copy.bin");
    fs::create_dir_all(pictures_file.parent().unwrap()).unwrap();
    fs::create_dir_all(downloads_file.parent().unwrap()).unwrap();
    let payload = vec![0x5A_u8; 4_096];
    fs::write(&pictures_file, &payload).unwrap();
    fs::write(&downloads_file, &payload).unwrap();

    let opts = DuplicateScanOptions {
        min_file_bytes: Some(1_024),
        roots: Some(vec!["Downloads".to_string(), "Pictures".to_string()]),
        max_groups: Some(50),
    };
    let opts_json = CString::new(serde_json::to_string(&opts).unwrap()).unwrap();
    let scan_id = unsafe { macsweep_duplicate_scan_start(opts_json.as_ptr()) };
    assert!(scan_id > 0, "duplicate scan_id must be > 0");

    let start = Instant::now();
    let terminal = loop {
        let ptr = macsweep_duplicate_scan_poll(scan_id);
        let resp: FfiResponse<DuplicateScanPollResponse> = unsafe { read_and_free(ptr) };
        assert!(resp.ok, "duplicate poll failed: {:?}", resp.error);
        let data = resp.data.expect("poll data");
        if data.status != ScanStatus::Running {
            break data;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "duplicate scan timed out in phase {}",
            data.phase
        );
        std::thread::sleep(Duration::from_millis(10));
    };

    assert_eq!(terminal.status, ScanStatus::Completed);
    assert_eq!(terminal.groups_found, 1);
    assert_eq!(terminal.reclaimable_bytes, 4_096);
    assert_eq!(terminal.groups.len(), 1);
    assert_eq!(terminal.groups[0].files.len(), 2);
    assert_eq!(
        terminal.groups[0].files[0].recommendation,
        DuplicateRecommendation::Keep
    );
    assert_eq!(
        terminal.groups[0].files[1].recommendation,
        DuplicateRecommendation::Remove
    );

    assert_eq!(macsweep_duplicate_scan_cancel(scan_id), 0);
    macsweep_duplicate_scan_drop(scan_id);

    let after_drop: FfiResponse<DuplicateScanPollResponse> =
        unsafe { read_and_free(macsweep_duplicate_scan_poll(scan_id)) };
    assert!(!after_drop.ok);
    assert_eq!(
        after_drop.error.expect("after drop error").code,
        ErrorCode::UnknownScanId
    );
}
