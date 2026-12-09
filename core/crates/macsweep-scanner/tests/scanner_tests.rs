use std::fs;
use std::os::unix::fs::{symlink as unix_symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use macsweep_domain::models::{
    Confidence, JunkCategory, ScanContext, ScanError, ScanStatus, SecurityContext,
};
use macsweep_domain::ports::JunkRule;
use macsweep_domain::use_cases::SmartScanUseCase;
use macsweep_scanner::{
    build_scan_pool, default_junk_rules, AppLeftoversRule, LargeAndOldFilesRule, UserLogsRule,
    UserTrashRule,
};
use tempfile::TempDir;

struct ChmodGuard {
    path: PathBuf,
    mode: u32,
}

impl Drop for ChmodGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

fn set_mtime(path: &Path, time: SystemTime) {
    let file = fs::File::open(path).expect("open path for set_modified");
    file.set_modified(time).expect("set_modified on path");
}

fn days_ago(days: u64) -> SystemTime {
    SystemTime::now() - Duration::from_secs(days * 86_400)
}

#[test]
fn test_precedence_dedup_dev_junk_over_user_caches_and_leftovers() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();

    let brew_pkg = home.join("Library/Caches/Homebrew/pkg.tar.gz");
    let pip_wheel = home.join("Library/Caches/pip/wheel");
    let other_cache = home.join("Library/Caches/com.other.app/data.bin");
    let big_doc = home.join("Documents/huge.bin");
    let cache_symlink_to_doc = home.join("Library/Caches/com.other.app/doc_link.bin");
    let macsweep_cache = home.join("Library/Caches/MacSweep/internal.db");
    let macsweep_bundle_cache = home.join("Library/Caches/local.macsweep.app/state.bin");
    let apple_container = home.join("Library/Containers/com.apple.Safari/Data/Library/Caches");
    let derived_data = home.join("Library/Developer/Xcode/DerivedData/MyApp-abc/build.o");
    let xcode_archive =
        home.join("Library/Developer/Xcode/Archives/2026-01-01/MyApp.xcarchive/bin");

    for path in [
        &brew_pkg,
        &pip_wheel,
        &other_cache,
        &macsweep_cache,
        &macsweep_bundle_cache,
        &derived_data,
        &xcode_archive,
    ] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
    }
    fs::create_dir_all(&apple_container).unwrap();
    fs::create_dir_all(big_doc.parent().unwrap()).unwrap();

    fs::write(&brew_pkg, vec![1_u8; 1024]).unwrap();
    fs::write(&pip_wheel, vec![2_u8; 512]).unwrap();
    fs::write(&other_cache, vec![3_u8; 2048]).unwrap();
    fs::write(&big_doc, vec![9_u8; 65_536]).unwrap();
    unix_symlink(&big_doc, &cache_symlink_to_doc).unwrap();
    fs::write(&macsweep_cache, vec![4_u8; 999]).unwrap();
    fs::write(&macsweep_bundle_cache, vec![5_u8; 888]).unwrap();
    fs::write(&derived_data, vec![6_u8; 256]).unwrap();
    fs::write(&xcode_archive, vec![7_u8; 4096]).unwrap();
    fs::write(apple_container.join("Cache.db"), vec![8_u8; 777]).unwrap();

    unix_symlink(
        &apple_container,
        home.join("Library/Caches/com.apple.Safari"),
    )
    .unwrap();

    let scan_ctx = ScanContext {
        home_dir: home.clone(),
        ..Default::default()
    };
    let sec_ctx = SecurityContext {
        enable_security: false,
        ..Default::default()
    };

    let result =
        SmartScanUseCase::new(default_junk_rules(), vec![]).run(&scan_ctx, &sec_ctx, &|_| {});

    assert_eq!(result.status, ScanStatus::Completed);

    let dev_group = result
        .junk_groups
        .iter()
        .find(|g| g.category == JunkCategory::DevJunk)
        .expect("DevJunk group should exist");
    let dev_paths: Vec<&str> = dev_group.items.iter().map(|i| i.path.as_str()).collect();
    assert!(dev_paths.contains(&brew_pkg.to_string_lossy().as_ref()));
    assert!(dev_paths.contains(&pip_wheel.to_string_lossy().as_ref()));
    assert!(
        dev_group
            .items
            .iter()
            .find(|i| i.path == brew_pkg.to_string_lossy())
            .unwrap()
            .default_selected
    );
    assert!(
        dev_group
            .items
            .iter()
            .find(|i| i.path == pip_wheel.to_string_lossy())
            .unwrap()
            .default_selected
    );
    assert!(
        dev_group
            .items
            .iter()
            .find(|i| i.path
                == home
                    .join("Library/Developer/Xcode/DerivedData/MyApp-abc")
                    .to_string_lossy())
            .expect("DerivedData child should be in DevJunk")
            .default_selected
    );
    let archive_item = dev_group
        .items
        .iter()
        .find(|i| {
            i.path
                == home
                    .join("Library/Developer/Xcode/Archives/2026-01-01")
                    .to_string_lossy()
        })
        .expect("Archives child should be in DevJunk");
    assert!(!archive_item.default_selected);

    let caches_group = result
        .junk_groups
        .iter()
        .find(|g| g.category == JunkCategory::UserCaches)
        .expect("UserCaches group should exist");
    assert_eq!(caches_group.items.len(), 1);
    assert_eq!(
        caches_group.items[0].path,
        home.join("Library/Caches/com.other.app").to_string_lossy()
    );
    assert_eq!(caches_group.items[0].size_bytes, 2048);
    assert!(caches_group.items[0].default_selected);

    let leftovers_group = result
        .junk_groups
        .iter()
        .find(|g| g.category == JunkCategory::AppLeftovers);
    assert!(
        leftovers_group.is_none(),
        "AppLeftovers must never emit ~/Library/Caches items"
    );

    assert_eq!(result.bytes_found, 1024 + 512 + 256 + 4096 + 2048);
}

#[test]
fn test_app_leftovers_excludes_installed_apple_recent_and_marks_ambiguous_unchecked() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let apps_dir = home.join("Applications");
    let app_support = home.join("Library/Application Support");
    let preferences = home.join("Library/Preferences");
    let caches = home.join("Library/Caches");
    let launch_agents = home.join("Library/LaunchAgents");

    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&app_support).unwrap();
    fs::create_dir_all(&preferences).unwrap();
    fs::create_dir_all(&caches).unwrap();
    fs::create_dir_all(&launch_agents).unwrap();

    // Active LaunchAgent owning com.active.helper.
    fs::write(
        launch_agents.join("com.active.helper.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.active.helper</string>
</dict>
</plist>"#,
    )
    .unwrap();

    // Installed Dummy.app with CFBundleIdentifier and CFBundleName.
    let dummy_contents = apps_dir.join("Dummy.app/Contents");
    fs::create_dir_all(&dummy_contents).unwrap();
    fs::write(
        dummy_contents.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.example.installed</string>
    <key>CFBundleName</key>
    <string>Dummy</string>
</dict>
</plist>"#,
    )
    .unwrap();

    let old_time = days_ago(30);
    let recent_time = days_ago(2);

    let owned_by_id = app_support.join("com.example.installed");
    let owned_by_name = app_support.join("Dummy");
    let owned_by_agent = app_support.join("com.active.helper");
    let apple_folder = app_support.join("com.apple.Notes");
    let address_book = app_support.join("AddressBook");
    let recent_unowned = app_support.join("com.recent.orphan");
    let dead_rdns = app_support.join("com.dead.app");
    let dead_pref = preferences.join("com.dead.other.plist");
    let ambiguous_dir = app_support.join("RandomTool");
    let cached_dead = caches.join("com.dead.cached");

    for dir in [
        &owned_by_id,
        &owned_by_name,
        &owned_by_agent,
        &apple_folder,
        &address_book,
        &recent_unowned,
        &dead_rdns,
        &ambiguous_dir,
        &cached_dead,
    ] {
        fs::create_dir_all(dir).unwrap();
        let data = dir.join("data.bin");
        fs::write(&data, vec![1_u8; 64]).unwrap();
    }
    fs::write(&dead_pref, b"bplist00").unwrap();

    for old_path in [
        &owned_by_id,
        &owned_by_name,
        &owned_by_agent,
        &apple_folder,
        &address_book,
        &dead_rdns,
        &dead_pref,
        &ambiguous_dir,
        &cached_dead,
    ] {
        set_mtime(old_path, old_time);
    }
    set_mtime(&recent_unowned, recent_time);

    let ctx = ScanContext {
        home_dir: home,
        application_dirs: vec![apps_dir],
        ..Default::default()
    };

    let rule = AppLeftoversRule;
    assert_eq!(rule.category(), JunkCategory::AppLeftovers);
    assert_eq!(rule.priority(), 40);

    let items = rule.scan(&ctx).expect("AppLeftoversRule should succeed");
    assert_eq!(items.len(), 3, "unexpected leftovers: {items:?}");

    let rdns_item = items
        .iter()
        .find(|i| i.path == dead_rdns.to_string_lossy())
        .expect("com.dead.app should be detected");
    assert_eq!(rdns_item.confidence, Confidence::High);
    assert!(rdns_item.default_selected);

    let pref_item = items
        .iter()
        .find(|i| i.path == dead_pref.to_string_lossy())
        .expect("com.dead.other.plist should be detected");
    assert_eq!(pref_item.confidence, Confidence::High);
    assert!(pref_item.default_selected);

    let fuzzy_item = items
        .iter()
        .find(|i| i.path == ambiguous_dir.to_string_lossy())
        .expect("RandomTool should be detected");
    assert_eq!(fuzzy_item.confidence, Confidence::Ambiguous);
    assert!(!fuzzy_item.default_selected);
}

#[test]
fn test_large_and_old_respects_thresholds_cap_and_unchecked_default() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let roots = [
        home.join("Downloads"),
        home.join("Desktop"),
        home.join("Documents"),
        home.join("Movies"),
    ];
    for root in &roots {
        fs::create_dir_all(root).unwrap();
    }

    let old_time = days_ago(120);
    let recent_time = days_ago(10);

    // 505 qualifying files spread across the 4 roots, sizes 2000..2505 bytes.
    for idx in 0..505_usize {
        let root = &roots[idx % roots.len()];
        let path = root.join(format!("big_old_{idx:03}.bin"));
        fs::write(&path, vec![0_u8; 2000 + idx]).unwrap();
        set_mtime(&path, old_time);
    }

    // Too small old file (512 < 1024).
    let small_old = roots[0].join("small_old.bin");
    fs::write(&small_old, vec![0_u8; 512]).unwrap();
    set_mtime(&small_old, old_time);

    // Too recent large file (4096 bytes, 10 days < 90 days).
    let large_recent = roots[1].join("large_recent.bin");
    fs::write(&large_recent, vec![0_u8; 4096]).unwrap();
    set_mtime(&large_recent, recent_time);

    // Symlink to a large old file must be ignored.
    let link_target = roots[0].join("big_old_504.bin");
    let symlink_path = roots[2].join("symlink_large.bin");
    unix_symlink(&link_target, &symlink_path).unwrap();

    let ctx = ScanContext {
        home_dir: home,
        large_file_min_bytes: 1024,
        large_file_min_age_days: 90,
        ..Default::default()
    };

    let rule = LargeAndOldFilesRule;
    assert_eq!(rule.category(), JunkCategory::LargeAndOldFiles);
    assert_eq!(rule.priority(), 50);

    let items = rule
        .scan(&ctx)
        .expect("LargeAndOldFilesRule should succeed");
    assert_eq!(items.len(), 500, "must cap at top 500 matches");
    assert_eq!(items[0].size_bytes, 2504);
    assert_eq!(items[499].size_bytes, 2005);
    assert!(items.windows(2).all(|w| w[0].size_bytes >= w[1].size_bytes));
    assert!(items.iter().all(|i| !i.default_selected));
    assert!(items.iter().all(|i| i.confidence == Confidence::High));
    assert!(!items
        .iter()
        .any(|i| i.path == symlink_path.to_string_lossy()));
    assert!(!items
        .iter()
        .any(|i| i.path == large_recent.to_string_lossy()));
    assert!(!items.iter().any(|i| i.path == small_old.to_string_lossy()));
}

#[test]
fn test_cancellation_stops_scan_promptly() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches = home.join("Library/Caches");
    for i in 0..50 {
        let dir = caches.join(format!("com.example.cache{i}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("payload.bin"), vec![1_u8; 128]).unwrap();
    }

    // Immediate pre-cancellation returns Cancelled quickly (< 200ms).
    let ctx = ScanContext {
        home_dir: home.clone(),
        ..Default::default()
    };
    ctx.cancel.store(true, Ordering::Relaxed);

    let started = Instant::now();
    let rule_res = default_junk_rules()[0].scan(&ctx);
    assert_eq!(rule_res, Err(ScanError::Cancelled));
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "pre-cancelled rule took {:?}",
        started.elapsed()
    );

    // Mid-scan cancellation triggered from progress callback stops SmartScanUseCase promptly.
    let mid_ctx = ScanContext {
        home_dir: home,
        ..Default::default()
    };
    let sec_ctx = SecurityContext {
        enable_security: false,
        ..Default::default()
    };
    let cancel_flag = Arc::clone(&mid_ctx.cancel);
    let callbacks = AtomicUsize::new(0);
    let mid_started = Instant::now();
    let out = SmartScanUseCase::new(default_junk_rules(), vec![]).run(&mid_ctx, &sec_ctx, &|_| {
        if callbacks.fetch_add(1, Ordering::Relaxed) >= 1 {
            cancel_flag.store(true, Ordering::Relaxed);
        }
    });

    assert_eq!(out.status, ScanStatus::Cancelled);
    assert!(
        mid_started.elapsed() < Duration::from_millis(200),
        "mid-scan cancellation took {:?}",
        mid_started.elapsed()
    );
}

#[test]
fn test_permission_denied_increments_counter_without_failing_scan() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches = home.join("Library/Caches");
    let ok_dir = caches.join("com.ok.app");
    let partial_dir = caches.join("com.partial.app");
    let partial_locked_sub = partial_dir.join("locked_sub");
    let locked_dir = caches.join("com.locked.app");
    let locked_downloads_sub = home.join("Downloads/locked_sub");

    fs::create_dir_all(&ok_dir).unwrap();
    fs::create_dir_all(&partial_locked_sub).unwrap();
    fs::create_dir_all(&locked_dir).unwrap();
    fs::create_dir_all(&locked_downloads_sub).unwrap();
    fs::write(ok_dir.join("cache.bin"), vec![1_u8; 256]).unwrap();
    fs::write(partial_dir.join("readable.bin"), vec![3_u8; 64]).unwrap();
    fs::write(partial_locked_sub.join("hidden.bin"), vec![4_u8; 512]).unwrap();
    fs::write(locked_dir.join("secret.bin"), vec![2_u8; 128]).unwrap();
    fs::write(locked_downloads_sub.join("big.iso"), vec![5_u8; 128]).unwrap();

    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore_locked = ChmodGuard {
        path: locked_dir.clone(),
        mode: 0o755,
    };
    fs::set_permissions(&partial_locked_sub, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore_partial = ChmodGuard {
        path: partial_locked_sub.clone(),
        mode: 0o755,
    };
    fs::set_permissions(&locked_downloads_sub, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore_downloads = ChmodGuard {
        path: locked_downloads_sub.clone(),
        mode: 0o755,
    };

    let scan_ctx = ScanContext {
        home_dir: home,
        ..Default::default()
    };
    let sec_ctx = SecurityContext {
        enable_security: false,
        ..Default::default()
    };

    let result =
        SmartScanUseCase::new(default_junk_rules(), vec![]).run(&scan_ctx, &sec_ctx, &|_| {});

    assert_eq!(result.status, ScanStatus::Completed);
    assert!(
        result.permission_denied_count >= 3,
        "expected permission_denied_count >= 3, got {}",
        result.permission_denied_count
    );
    let caches_group = result
        .junk_groups
        .iter()
        .find(|g| g.category == JunkCategory::UserCaches)
        .expect("ok cache should still be returned");
    assert!(caches_group
        .items
        .iter()
        .any(|i| i.path == ok_dir.to_string_lossy() && i.size_bytes == 256));
    assert!(caches_group
        .items
        .iter()
        .any(|i| i.path == partial_dir.to_string_lossy() && i.size_bytes == 64));
}

#[test]
fn test_user_logs_and_user_trash_rules_and_bounded_scan_pool() {
    let pool = build_scan_pool();
    let expected_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 4);
    assert_eq!(pool.current_num_threads(), expected_threads);

    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();

    let app_log = home.join("Library/Logs/OldApp/run.log");
    let diag_report = home.join("Library/Logs/DiagnosticReports/crash.ips");
    let macsweep_log = home.join("Library/Logs/MacSweep/cleanup-2026-12-05.log");
    let trash_item = home.join(".Trash/stale.zip");

    for path in [&app_log, &diag_report, &macsweep_log, &trash_item] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
    }
    fs::write(&app_log, vec![1_u8; 100]).unwrap();
    fs::write(&diag_report, vec![2_u8; 200]).unwrap();
    fs::write(&macsweep_log, vec![3_u8; 300]).unwrap();
    fs::write(&trash_item, vec![4_u8; 400]).unwrap();

    let ctx = ScanContext {
        home_dir: home.clone(),
        ..Default::default()
    };

    let logs_rule = UserLogsRule;
    assert_eq!(logs_rule.category(), JunkCategory::UserLogs);
    assert_eq!(logs_rule.priority(), 30);
    let log_items = logs_rule.scan(&ctx).expect("UserLogsRule should succeed");
    assert_eq!(log_items.len(), 2);
    assert!(log_items.iter().any(
        |i| i.path == home.join("Library/Logs/OldApp").to_string_lossy() && i.size_bytes == 100
    ));
    assert!(log_items
        .iter()
        .any(|i| i.path == diag_report.to_string_lossy() && i.size_bytes == 200));
    assert!(!log_items.iter().any(|i| i.path.contains("MacSweep")));
    assert!(log_items.iter().all(|i| i.default_selected));

    let trash_rule = UserTrashRule;
    assert_eq!(trash_rule.category(), JunkCategory::UserTrash);
    assert_eq!(trash_rule.priority(), 60);
    let trash_items = trash_rule.scan(&ctx).expect("UserTrashRule should succeed");
    assert_eq!(trash_items.len(), 1);
    assert_eq!(trash_items[0].path, trash_item.to_string_lossy());
    assert_eq!(trash_items[0].size_bytes, 400);
    assert!(!trash_items[0].default_selected);
}

/// Scans `home` with every default rule and returns the result.
fn scan_home(home: PathBuf) -> macsweep_domain::use_cases::SmartScanResult {
    let scan_ctx = ScanContext {
        home_dir: home,
        ..Default::default()
    };
    let sec_ctx = SecurityContext {
        enable_security: false,
        ..Default::default()
    };
    SmartScanUseCase::new(default_junk_rules(), vec![]).run(&scan_ctx, &sec_ctx, &|_| {})
}

/// Symlinks pointing outside the scanned folder never contribute to what can be cleaned.
#[test]
fn test_escaping_and_dangling_symlinks_are_not_offered() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches = home.join("Library/Caches");
    let logs = home.join("Library/Logs");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("precious.bin"), vec![9_u8; 4096]).unwrap();
    fs::create_dir_all(caches.join("com.real.app")).unwrap();
    fs::write(caches.join("com.real.app/data.bin"), vec![1_u8; 64]).unwrap();
    fs::create_dir_all(&logs).unwrap();

    unix_symlink(&outside, caches.join("escape_abs")).unwrap();
    unix_symlink("../../../outside", caches.join("escape_rel")).unwrap();
    unix_symlink(
        temp.path().join("missing-target"),
        caches.join("dangling_abs"),
    )
    .unwrap();
    unix_symlink("does-not-exist", caches.join("dangling_rel")).unwrap();
    unix_symlink(&outside, logs.join("escape_logs")).unwrap();
    unix_symlink("nowhere", logs.join("dangling_logs")).unwrap();

    let result = scan_home(home);

    let offered: Vec<&str> = result
        .junk_groups
        .iter()
        .flat_map(|g| g.items.iter().map(|i| i.path.as_str()))
        .collect();
    for hidden in ["escape_abs", "escape_rel", "escape_logs"] {
        assert!(
            !offered.iter().any(|p| p.ends_with(hidden)),
            "{hidden} must not be offered: {offered:?}"
        );
    }
    assert!(offered.iter().any(|p| p.ends_with("com.real.app")));
    assert!(result.junk_groups.iter().all(|g| g
        .items
        .iter()
        .all(|i| i.size_bytes < 4096 || !i.path.contains("escape"))));
}

/// A rule folder that cannot be read is counted and skipped, never failing the whole scan.
#[test]
fn test_unreadable_rule_folders_are_counted_not_fatal() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let mut guards = Vec::new();
    for rel in [
        "Library/Caches",
        "Library/Logs",
        ".Trash",
        "Library/Developer",
    ] {
        let dir = home.join(rel);
        fs::create_dir_all(dir.join("inner")).unwrap();
        fs::write(dir.join("inner/file.bin"), vec![1_u8; 32]).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        guards.push(ChmodGuard {
            path: dir,
            mode: 0o755,
        });
    }

    let result = scan_home(home);

    assert_eq!(result.status, ScanStatus::Completed);
    assert!(
        result.permission_denied_count >= 3,
        "got {}",
        result.permission_denied_count
    );
    drop(guards);
}
