use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{symlink as unix_symlink, MetadataExt, PermissionsExt};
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
    build_scan_pool, default_junk_rules, AppLeftoversRule, DevJunkRule, InstallersAndUpdatersRule,
    LargeAndOldFilesRule, ProjectBuildArtifactsRule, UserCachesRule, UserLogsRule, UserTrashRule,
};
use macsweep_support::command::{CommandOutput, CommandRunner};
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

fn physical_len(path: &Path) -> u64 {
    fs::symlink_metadata(path)
        .expect("read metadata for physical_len")
        .blocks()
        .saturating_mul(512)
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
    assert_eq!(caches_group.items[0].size_bytes, physical_len(&other_cache));
    assert!(caches_group.items[0].default_selected);

    let leftovers_group = result
        .junk_groups
        .iter()
        .find(|g| g.category == JunkCategory::AppLeftovers);
    assert!(
        leftovers_group.is_none(),
        "AppLeftovers must never emit ~/Library/Caches items"
    );

    let expected_total = physical_len(&brew_pkg)
        + physical_len(&pip_wheel)
        + physical_len(&other_cache)
        + physical_len(&derived_data)
        + physical_len(&xcode_archive);
    assert_eq!(result.bytes_found, expected_total);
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
        let allocated_len = 8192 + (idx % 5) * 4096;
        fs::write(&path, vec![1_u8; allocated_len]).unwrap();
        set_mtime(&path, old_time);
    }

    // Too small old file (512 bytes => 4096 physical bytes on APFS < 8192 threshold).
    let small_old = roots[0].join("small_old.bin");
    fs::write(&small_old, vec![1_u8; 512]).unwrap();
    set_mtime(&small_old, old_time);

    // Too recent large file (16384 bytes, 10 days < 90 days).
    let large_recent = roots[1].join("large_recent.bin");
    fs::write(&large_recent, vec![1_u8; 16_384]).unwrap();
    set_mtime(&large_recent, recent_time);

    // Symlink to a large old file must be ignored.
    let link_target = roots[0].join("big_old_504.bin");
    let symlink_path = roots[2].join("symlink_large.bin");
    unix_symlink(&link_target, &symlink_path).unwrap();

    let ctx = ScanContext {
        home_dir: home,
        large_file_min_bytes: 8192,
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
    assert!(items[0].size_bytes >= 24_576);
    assert!(items[499].size_bytes >= 8192);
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
        .any(|i| i.path == ok_dir.to_string_lossy()
            && i.size_bytes == physical_len(&ok_dir.join("cache.bin"))));
    assert!(caches_group
        .items
        .iter()
        .any(|i| i.path == partial_dir.to_string_lossy()
            && i.size_bytes == physical_len(&partial_dir.join("readable.bin"))));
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
    assert!(log_items.iter().any(|i| {
        i.path == home.join("Library/Logs/OldApp").to_string_lossy()
            && i.size_bytes == physical_len(&app_log)
    }));
    assert!(log_items
        .iter()
        .any(|i| i.path == diag_report.to_string_lossy()
            && i.size_bytes == physical_len(&diag_report)));
    assert!(!log_items.iter().any(|i| i.path.contains("MacSweep")));
    assert!(log_items.iter().all(|i| i.default_selected));

    let trash_rule = UserTrashRule;
    assert_eq!(trash_rule.category(), JunkCategory::UserTrash);
    assert_eq!(trash_rule.priority(), 60);
    let trash_items = trash_rule.scan(&ctx).expect("UserTrashRule should succeed");
    assert_eq!(trash_items.len(), 1);
    assert_eq!(trash_items[0].path, trash_item.to_string_lossy());
    assert_eq!(trash_items[0].size_bytes, physical_len(&trash_item));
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

#[test]
fn test_physical_file_size_accounts_for_sparse_and_nonempty_blocks() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let trash = home.join(".Trash");
    fs::create_dir_all(&trash).unwrap();

    let sparse = trash.join("sparse.img");
    {
        let file = fs::File::create(&sparse).unwrap();
        file.set_len(1024 * 1024).unwrap();
    }
    let allocated = trash.join("real.bin");
    fs::write(&allocated, vec![7_u8; 4096]).unwrap();

    let ctx = ScanContext {
        home_dir: home,
        ..Default::default()
    };
    let items = UserTrashRule.scan(&ctx).unwrap();
    let sparse_item = items
        .iter()
        .find(|i| i.path == sparse.to_string_lossy())
        .unwrap();
    let real_item = items
        .iter()
        .find(|i| i.path == allocated.to_string_lossy())
        .unwrap();
    assert_eq!(sparse_item.size_bytes, 0);
    assert!(real_item.size_bytes >= 4096);
}

#[test]
fn test_large_and_old_scans_home_top_level_and_skips_cloud_storage() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let old_time = days_ago(120);

    let top_home = home.join("huge_installer_dump.tar");
    let hidden_home = home.join(".hidden_huge.bin");
    let cloud_drive = home.join("Library/CloudStorage/iCloud Drive/big_cloud.bin");
    let mobile_docs = home.join("Library/Mobile Documents/com~apple~CloudDocs/big_docs.bin");
    let dev_big = home.join("Developer/huge_local.bin");

    for path in [&cloud_drive, &mobile_docs, &dev_big] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
    }
    for path in [
        &top_home,
        &hidden_home,
        &cloud_drive,
        &mobile_docs,
        &dev_big,
    ] {
        fs::write(path, vec![1_u8; 8192]).unwrap();
        set_mtime(path, old_time);
    }

    let ctx = ScanContext {
        home_dir: home,
        large_file_min_bytes: 8192,
        large_file_min_age_days: 90,
        ..Default::default()
    };
    let items = LargeAndOldFilesRule.scan(&ctx).unwrap();
    let paths: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();
    assert!(paths.contains(&top_home.to_string_lossy().as_ref()));
    assert!(paths.contains(&dev_big.to_string_lossy().as_ref()));
    assert!(!paths.contains(&hidden_home.to_string_lossy().as_ref()));
    assert!(!paths.contains(&cloud_drive.to_string_lossy().as_ref()));
    assert!(!paths.contains(&mobile_docs.to_string_lossy().as_ref()));
}

struct MockGitRunner {
    responses: HashMap<Vec<String>, CommandOutput>,
}

impl CommandRunner for MockGitRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let mut key = Vec::with_capacity(args.len() + 1);
        key.push(program.to_owned());
        key.extend(args.iter().map(|s| (*s).to_owned()));
        self.responses
            .get(&key)
            .cloned()
            .ok_or_else(|| format!("unexpected command: {key:?}"))
    }
}

#[test]
fn test_project_build_artifacts_rule_manifests_staleness_and_worktrees() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let stale_time = days_ago(45);

    let stale_proj = home.join("Projects/stale-web");
    let stale_manifest = stale_proj.join("package.json");
    let stale_nm = stale_proj.join("node_modules");
    fs::create_dir_all(&stale_nm).unwrap();
    fs::write(&stale_manifest, b"{}").unwrap();
    fs::write(stale_nm.join("index.js"), vec![1_u8; 4096]).unwrap();
    set_mtime(&stale_manifest, stale_time);
    set_mtime(&stale_nm, stale_time);

    let active_proj = home.join("Projects/active-rust");
    let active_manifest = active_proj.join("Cargo.toml");
    let active_target = active_proj.join("target");
    fs::create_dir_all(active_target.join("debug")).unwrap();
    fs::write(&active_manifest, b"[package]").unwrap();
    fs::write(active_target.join("debug/app"), vec![2_u8; 4096]).unwrap();

    let orphan_nm = home.join("Projects/plain-dir/node_modules");
    fs::create_dir_all(&orphan_nm).unwrap();
    fs::write(orphan_nm.join("keep.js"), b"keep").unwrap();

    let repo_root = home.join("Projects/gitrepo");
    let merged_wt = repo_root.join(".worktrees/merged-feat");
    let dirty_wt = repo_root.join(".worktrees/dirty-feat");
    let unmerged_wt = repo_root.join(".worktrees/unmerged-feat");
    fs::create_dir_all(repo_root.join(".git")).unwrap();
    for wt in [&merged_wt, &dirty_wt, &unmerged_wt] {
        fs::create_dir_all(wt).unwrap();
        fs::write(wt.join("src.rs"), vec![3_u8; 4096]).unwrap();
    }

    let mut responses = HashMap::new();
    let merged_str = merged_wt.to_string_lossy().into_owned();
    let dirty_str = dirty_wt.to_string_lossy().into_owned();
    let unmerged_str = unmerged_wt.to_string_lossy().into_owned();
    let repo_str = repo_root.to_string_lossy().into_owned();

    let ok = |stdout: &str| CommandOutput {
        success: true,
        stdout: stdout.to_owned(),
        stderr: String::new(),
    };
    responses.insert(
        vec![
            "git".into(),
            "-C".into(),
            merged_str.clone(),
            "status".into(),
            "--porcelain".into(),
        ],
        ok(""),
    );
    responses.insert(
        vec![
            "git".into(),
            "-C".into(),
            merged_str,
            "rev-parse".into(),
            "--abbrev-ref".into(),
            "HEAD".into(),
        ],
        ok("merged-feat\n"),
    );
    responses.insert(
        vec![
            "git".into(),
            "-C".into(),
            repo_str.clone(),
            "branch".into(),
            "--merged".into(),
        ],
        ok("* main\n  merged-feat\n"),
    );
    responses.insert(
        vec![
            "git".into(),
            "-C".into(),
            dirty_str,
            "status".into(),
            "--porcelain".into(),
        ],
        ok(" M Cargo.toml\n"),
    );
    responses.insert(
        vec![
            "git".into(),
            "-C".into(),
            unmerged_str.clone(),
            "status".into(),
            "--porcelain".into(),
        ],
        ok(""),
    );
    responses.insert(
        vec![
            "git".into(),
            "-C".into(),
            unmerged_str,
            "rev-parse".into(),
            "--abbrev-ref".into(),
            "HEAD".into(),
        ],
        ok("unmerged-feat\n"),
    );

    let rule = ProjectBuildArtifactsRule::with_runner(Arc::new(MockGitRunner { responses }));
    assert_eq!(rule.category(), JunkCategory::ProjectBuildArtifacts);
    assert_eq!(rule.priority(), 15);

    let ctx = ScanContext {
        home_dir: home,
        ..Default::default()
    };
    let items = rule.scan(&ctx).unwrap();

    let stale_item = items
        .iter()
        .find(|i| i.path == stale_nm.to_string_lossy())
        .expect("stale node_modules");
    assert!(stale_item.default_selected);
    assert_eq!(stale_item.confidence, Confidence::High);

    let active_item = items
        .iter()
        .find(|i| i.path == active_target.to_string_lossy())
        .expect("active target");
    assert!(!active_item.default_selected);

    let merged_item = items
        .iter()
        .find(|i| i.path == merged_wt.to_string_lossy())
        .expect("clean merged worktree");
    assert!(!merged_item.default_selected);

    assert!(!items.iter().any(|i| i.path == orphan_nm.to_string_lossy()));
    assert!(!items.iter().any(|i| i.path == dirty_wt.to_string_lossy()));
    assert!(!items
        .iter()
        .any(|i| i.path == unmerged_wt.to_string_lossy()));
}

#[test]
fn test_dev_junk_expanded_roots_pnpm_sonarlint_and_orphaned_clis() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();

    let bun_pkg = home.join(".bun/install/cache/lodash");
    let pnpm_old = home.join("Library/pnpm/store/v3/cas");
    let pnpm_new = home.join("Library/pnpm/store/v10/cas");
    let jar_old = home.join(".sonarlint/storage/srv/plugins/sonar-java-plugin-7.30.0.jar");
    let jar_new = home.join(".sonarlint/storage/srv/plugins/sonar-java-plugin-8.1.0.jar");
    let bin_old = home.join(".local/bin/mytool.old");
    let bin_live = home.join(".local/bin/mytool");
    let claude_old = home.join(".local/share/claude/versions/1.0.10");
    let claude_new = home.join(".local/share/claude/versions/1.0.20");

    for p in [
        &bun_pkg,
        &pnpm_old,
        &pnpm_new,
        &jar_old,
        &jar_new,
        &bin_old,
        &bin_live,
        &claude_old,
        &claude_new,
    ] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"payload").unwrap();
    }

    let ctx = ScanContext {
        home_dir: home.clone(),
        ..Default::default()
    };
    let items = DevJunkRule.scan(&ctx).unwrap();
    let paths: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();

    assert!(paths.contains(&bun_pkg.to_string_lossy().as_ref()));
    assert!(paths.contains(
        &home
            .join("Library/pnpm/store/v3")
            .to_string_lossy()
            .as_ref()
    ));
    assert!(!paths.contains(
        &home
            .join("Library/pnpm/store/v10")
            .to_string_lossy()
            .as_ref()
    ));
    assert!(paths.contains(&jar_old.to_string_lossy().as_ref()));
    assert!(!paths.contains(&jar_new.to_string_lossy().as_ref()));
    assert!(paths.contains(&bin_old.to_string_lossy().as_ref()));
    assert!(!paths.contains(&bin_live.to_string_lossy().as_ref()));
    assert!(paths.contains(&claude_old.to_string_lossy().as_ref()));
    assert!(!paths.contains(&claude_new.to_string_lossy().as_ref()));
}

#[test]
fn test_installers_and_updaters_rule_badges_duplicates_and_pending_caches() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let apps = home.join("Applications");
    let downloads = home.join("Downloads");
    let desktop = home.join("Desktop");
    let pending_update = home.join("Library/Caches/ElectronApp-updater/pending/update.zip");

    let firefox_plist = apps.join("Firefox.app/Contents/Info.plist");
    let dup_plist = desktop.join("FirefoxCopy.app/Contents/Info.plist");
    for p in [&firefox_plist, &dup_plist, &pending_update] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
    }
    fs::create_dir_all(&downloads).unwrap();

    let plist_body = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>org.mozilla.firefox</string>
    <key>CFBundleName</key>
    <string>Firefox</string>
</dict>
</plist>"#;
    fs::write(&firefox_plist, plist_body).unwrap();
    fs::write(&dup_plist, plist_body).unwrap();

    let matched_dmg = downloads.join("Firefox-130.0.1-arm64.dmg");
    let unknown_pkg = downloads.join("UnknownTool-1.0.pkg");
    let home_iso = home.join("Ubuntu-24.04.iso");
    for p in [&matched_dmg, &unknown_pkg, &home_iso, &pending_update] {
        fs::write(p, b"installer-bytes").unwrap();
    }

    let ctx = ScanContext {
        home_dir: home.clone(),
        application_dirs: vec![apps],
        ..Default::default()
    };

    let items = InstallersAndUpdatersRule.scan(&ctx).unwrap();
    let cache_items = UserCachesRule.scan(&ctx).unwrap();

    let dmg_item = items
        .iter()
        .find(|i| i.path == matched_dmg.to_string_lossy())
        .expect("matched dmg");
    assert!(dmg_item.display_name.ends_with("(Already installed)"));
    assert_eq!(dmg_item.confidence, Confidence::High);
    assert!(dmg_item.default_selected);

    let pkg_item = items
        .iter()
        .find(|i| i.path == unknown_pkg.to_string_lossy())
        .expect("unknown pkg");
    assert_eq!(pkg_item.confidence, Confidence::Ambiguous);
    assert!(!pkg_item.default_selected);

    let dup_item = items
        .iter()
        .find(|i| i.path == desktop.join("FirefoxCopy.app").to_string_lossy())
        .expect("duplicate app bundle");
    assert!(dup_item.display_name.ends_with("(Already installed)"));
    assert_eq!(dup_item.confidence, Confidence::High);
    assert!(!dup_item.default_selected);

    let iso_item = items
        .iter()
        .find(|i| i.path == home_iso.to_string_lossy())
        .expect("top-level home iso");
    assert_eq!(iso_item.confidence, Confidence::Ambiguous);
    assert!(!iso_item.default_selected);

    let updater_item = items
        .iter()
        .find(|i| i.path == pending_update.to_string_lossy())
        .expect("pending updater payload");
    assert_eq!(updater_item.confidence, Confidence::High);
    assert!(updater_item.default_selected);

    assert!(!cache_items
        .iter()
        .any(|i| i.path.contains("ElectronApp-updater")));
}
