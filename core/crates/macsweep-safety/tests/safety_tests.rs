use std::fs;
use std::os::unix::fs::symlink as unix_symlink;
use std::path::PathBuf;

use macsweep_domain::models::{AuditLogEntry, AuditOutcome, JunkCategory, SafetyError};
use macsweep_domain::ports::{AuditLogSink, SafetyGuard};
use macsweep_safety::{JsonlAuditLogSink, MacOsSafetyGuard};
use tempfile::TempDir;

#[test]
fn test_rejects_hard_denied_and_root_dirs() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches_root = home.join("Library/Caches");
    let logs_macsweep = home.join("Library/Logs/MacSweep");
    let ssh_dir = home.join(".ssh");
    let keychains_dir = home.join("Library/Keychains");
    let trash_root = home.join(".Trash");
    let protected_app = home.join("Applications/ProtectedApp.app");

    fs::create_dir_all(&caches_root).unwrap();
    fs::create_dir_all(&logs_macsweep).unwrap();
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::create_dir_all(&keychains_dir).unwrap();
    fs::create_dir_all(&trash_root).unwrap();
    fs::create_dir_all(&protected_app).unwrap();
    fs::write(ssh_dir.join("id_ed25519"), b"secret").unwrap();
    fs::write(keychains_dir.join("login.keychain-db"), b"keychain").unwrap();
    fs::write(logs_macsweep.join("cleanup-2026-12-05.log"), b"{}\n").unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), vec![protected_app.clone()]);

    assert!(matches!(
        guard.validate(PathBuf::from("/").as_path(), JunkCategory::UserCaches),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(PathBuf::from("/System").as_path(), JunkCategory::UserCaches),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(
            PathBuf::from("/Applications/Foo.app").as_path(),
            JunkCategory::AppLeftovers
        ),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(&ssh_dir.join("id_ed25519"), JunkCategory::LargeAndOldFiles),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(
            &keychains_dir.join("login.keychain-db"),
            JunkCategory::AppLeftovers
        ),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(
            &logs_macsweep.join("cleanup-2026-12-05.log"),
            JunkCategory::UserLogs
        ),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(&protected_app, JunkCategory::LargeAndOldFiles),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(&caches_root, JunkCategory::UserCaches),
        Err(SafetyError::RootDirectoryNotAllowed(_))
    ));
    assert!(matches!(
        guard.validate(&trash_root, JunkCategory::UserTrash),
        Err(SafetyError::RootDirectoryNotAllowed(_))
    ));

    // Path inside ~/Library/Caches cannot be validated under AppLeftovers.
    let cache_item = caches_root.join("com.example.app");
    fs::create_dir_all(&cache_item).unwrap();
    assert!(matches!(
        guard.validate(&cache_item, JunkCategory::AppLeftovers),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));
}

#[test]
fn test_rejects_symlink_escaping_allowed_root() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches_root = home.join("Library/Caches");
    let secret_dir = home.join("Documents/secret_dir");
    let ssh_dir = home.join(".ssh");

    fs::create_dir_all(&caches_root).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::write(secret_dir.join("file.txt"), b"private").unwrap();
    fs::write(ssh_dir.join("id_ed25519"), b"private-key").unwrap();

    let evil_link = caches_root.join("evil_link");
    unix_symlink(&secret_dir, &evil_link).unwrap();

    let ssh_link = caches_root.join("ssh_link");
    unix_symlink(&ssh_dir, &ssh_link).unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), vec![]);

    assert!(matches!(
        guard.validate(&evil_link.join("file.txt"), JunkCategory::UserCaches),
        Err(SafetyError::SymlinkEscape(_))
    ));
    assert!(matches!(
        guard.validate(&evil_link, JunkCategory::UserCaches),
        Err(SafetyError::SymlinkEscape(_))
    ));
    assert!(matches!(
        guard.validate(&ssh_link.join("id_ed25519"), JunkCategory::UserCaches),
        Err(SafetyError::SymlinkEscape(_))
    ));

    // Also reject `..` traversal across an ancestor symlink (`evil_link/../secret.txt`).
    fs::write(home.join("Documents/secret.txt"), b"top-secret").unwrap();
    assert!(matches!(
        guard.validate(&evil_link.join("../secret.txt"), JunkCategory::UserCaches),
        Err(SafetyError::SymlinkEscape(_))
    ));
}

#[test]
fn test_allows_direct_symlink_inside_allowed_root_without_following() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches_root = home.join("Library/Caches");
    let target_dir = caches_root.join("real_target_dir");

    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("payload.bin"), vec![1_u8; 256]).unwrap();

    let local_link = caches_root.join("local_link");
    unix_symlink(&target_dir, &local_link).unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), vec![]);
    let validated = guard
        .validate(&local_link, JunkCategory::UserCaches)
        .expect("direct symlink inside allowed root should validate");

    assert!(validated.is_symlink);
    assert!(!validated.is_dir);
    assert_eq!(validated.category, Some(JunkCategory::UserCaches));
    assert_eq!(
        validated.canonical_path,
        fs::canonicalize(&caches_root).unwrap().join("local_link")
    );
}

#[test]
fn test_audit_log_appends_jsonl_to_daily_file() {
    let temp = TempDir::new().expect("create temp log dir");
    let log_dir = temp.path().join("Logs/MacSweep");
    let sink = JsonlAuditLogSink::new(log_dir.clone());

    let log_path_str = sink
        .current_log_path()
        .expect("JsonlAuditLogSink should expose active daily log path");
    assert!(log_path_str.contains("cleanup-"));
    assert!(log_path_str.ends_with(".log"));

    let entry1 = AuditLogEntry {
        timestamp: None,
        timestamp_epoch_s: 1_764_950_400,
        dry_run: true,
        action: "clean".to_string(),
        category: Some(JunkCategory::UserCaches),
        path: "/Users/test/Library/Caches/com.example.app".to_string(),
        bytes: 4096,
        outcome: AuditOutcome::DryRun,
        error: None,
    };
    let entry2 = AuditLogEntry {
        timestamp: None,
        timestamp_epoch_s: 1_764_950_405,
        dry_run: false,
        action: "clean".to_string(),
        category: Some(JunkCategory::UserCaches),
        path: "/Users/test/Library/Caches/com.example.app".to_string(),
        bytes: 4096,
        outcome: AuditOutcome::Succeeded,
        error: None,
    };

    sink.record(&entry1).expect("record first entry");
    sink.record(&entry2).expect("record second entry");

    let contents = fs::read_to_string(&log_path_str).expect("read daily audit log");
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(lines.len(), 2);

    let parsed1: AuditLogEntry = serde_json::from_str(lines[0]).expect("valid JSON line 1");
    let parsed2: AuditLogEntry = serde_json::from_str(lines[1]).expect("valid JSON line 2");
    assert_eq!(parsed1.outcome, AuditOutcome::DryRun);
    assert!(parsed1.timestamp.is_some());
    assert_eq!(parsed2.outcome, AuditOutcome::Succeeded);
    assert_eq!(parsed2.bytes, 4096);
}

#[test]
fn test_allows_valid_category_targets_and_sums_directory_bytes() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();

    let brew_cache = home.join("Library/Caches/Homebrew/pkg.tar.gz");
    let xcode_archive = home.join("Library/Developer/Xcode/Archives/app.xcarchive");
    let user_log = home.join("Library/Logs/OldApp/run.log");
    let app_leftover = home.join("Library/Application Support/DeadApp");
    let large_file = home.join("Downloads/big.dmg");
    let trash_item = home.join(".Trash/stale.zip");

    fs::create_dir_all(brew_cache.parent().unwrap()).unwrap();
    fs::create_dir_all(&xcode_archive).unwrap();
    fs::create_dir_all(user_log.parent().unwrap()).unwrap();
    fs::create_dir_all(&app_leftover).unwrap();
    fs::create_dir_all(large_file.parent().unwrap()).unwrap();
    fs::create_dir_all(trash_item.parent().unwrap()).unwrap();

    fs::write(&brew_cache, vec![0_u8; 100]).unwrap();
    fs::write(xcode_archive.join("Info.plist"), vec![0_u8; 50]).unwrap();
    fs::write(&user_log, vec![0_u8; 75]).unwrap();
    fs::write(app_leftover.join("a.db"), vec![0_u8; 120]).unwrap();
    fs::write(app_leftover.join("b.db"), vec![0_u8; 80]).unwrap();
    fs::write(&large_file, vec![0_u8; 300]).unwrap();
    fs::write(&trash_item, vec![0_u8; 40]).unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), vec![]);

    let v_brew = guard.validate(&brew_cache, JunkCategory::DevJunk).unwrap();
    assert_eq!(v_brew.size_bytes, 100);
    assert!(!v_brew.is_dir);

    let v_archive = guard
        .validate(&xcode_archive, JunkCategory::DevJunk)
        .unwrap();
    assert_eq!(v_archive.size_bytes, 50);
    assert!(v_archive.is_dir);

    let v_log = guard.validate(&user_log, JunkCategory::UserLogs).unwrap();
    assert_eq!(v_log.size_bytes, 75);

    let v_leftover = guard
        .validate(&app_leftover, JunkCategory::AppLeftovers)
        .unwrap();
    assert!(v_leftover.is_dir);
    assert_eq!(v_leftover.size_bytes, 200);

    let v_large = guard
        .validate(&large_file, JunkCategory::LargeAndOldFiles)
        .unwrap();
    assert_eq!(v_large.size_bytes, 300);

    let v_trash = guard
        .validate(&trash_item, JunkCategory::UserTrash)
        .unwrap();
    assert_eq!(v_trash.size_bytes, 40);
}

#[test]
fn test_validate_user_launch_agent_enforces_boundaries() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let launch_agents = home.join("Library/LaunchAgents");
    let nested = launch_agents.join("nested");
    let docs = home.join("Documents");

    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(&docs).unwrap();

    let valid_plist = launch_agents.join("com.example.agent.plist");
    let wrong_ext = launch_agents.join("com.example.script.sh");
    let nested_plist = nested.join("com.example.nested.plist");
    let doc_plist = docs.join("external.plist");
    let escape_plist = launch_agents.join("escape.plist");

    fs::write(&valid_plist, b"<plist/>").unwrap();
    fs::write(&wrong_ext, b"#!/bin/sh").unwrap();
    fs::write(&nested_plist, b"<plist/>").unwrap();
    fs::write(&doc_plist, b"<plist/>").unwrap();
    unix_symlink(&doc_plist, &escape_plist).unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), vec![]);

    let ok = guard
        .validate_user_launch_agent(&valid_plist)
        .expect("valid user LaunchAgent plist should pass");
    assert_eq!(ok.category, None);
    assert!(!ok.is_symlink);

    assert!(matches!(
        guard.validate_user_launch_agent(&wrong_ext),
        Err(SafetyError::InvalidExtension(_))
    ));
    assert!(matches!(
        guard.validate_user_launch_agent(&nested_plist),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));
    assert!(matches!(
        guard.validate_user_launch_agent(
            PathBuf::from("/Library/LaunchAgents/com.foo.plist").as_path()
        ),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));
    assert!(matches!(
        guard.validate_user_launch_agent(
            PathBuf::from("/Library/LaunchDaemons/com.foo.plist").as_path()
        ),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));
    assert!(matches!(
        guard.validate_user_launch_agent(&escape_plist),
        Err(SafetyError::SymlinkEscape(_))
    ));
    assert!(matches!(
        guard.validate_user_launch_agent(&launch_agents),
        Err(SafetyError::RootDirectoryNotAllowed(_))
    ));
}

#[test]
fn test_rejects_parent_dir_traversal_after_escaping_symlink() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches_root = home.join("Library/Caches");
    let sub_dir = caches_root.join("sub");
    let secret_dir = home.join("Documents/secret_dir");

    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(caches_root.join("victim.txt"), b"keep").unwrap();

    let evil_link = caches_root.join("evil_link");
    unix_symlink(&secret_dir, &evil_link).unwrap();

    let sub_evil_link = sub_dir.join("evil_link");
    unix_symlink(&secret_dir, &sub_evil_link).unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), vec![]);

    // Trailing `..` after an escaping symlink must not fold lexically back into Caches/sub.
    assert!(matches!(
        guard.validate(&sub_evil_link.join(".."), JunkCategory::UserCaches),
        Err(SafetyError::SymlinkEscape(_))
    ));

    // Missing path behind `evil_link/..` must still detect the symlink escape.
    assert!(matches!(
        guard.validate(
            &evil_link.join("../missing/file.txt"),
            JunkCategory::UserCaches
        ),
        Err(SafetyError::SymlinkEscape(_))
    ));

    // Escaping via `evil_link` and traversing `..` back into Caches must be rejected.
    assert!(matches!(
        guard.validate(
            &evil_link.join("../../Library/Caches/victim.txt"),
            JunkCategory::UserCaches
        ),
        Err(SafetyError::SymlinkEscape(_))
    ));
}

#[test]
fn test_rejects_relative_symlink_target_traversing_escaping_symlink() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches_root = home.join("Library/Caches");
    let secret_dir = home.join("Documents/secret_dir");

    fs::create_dir_all(&caches_root).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(home.join("Documents/secret.txt"), b"top-secret").unwrap();

    let evil_link = caches_root.join("evil_link");
    unix_symlink(&secret_dir, &evil_link).unwrap();

    let tricky_link = caches_root.join("tricky_link");
    unix_symlink("evil_link/../secret.txt", &tricky_link).unwrap();

    let guard = MacOsSafetyGuard::new(home, vec![]);
    assert!(matches!(
        guard.validate(&tricky_link, JunkCategory::UserCaches),
        Err(SafetyError::SymlinkEscape(_))
    ));
}

#[test]
fn test_rejects_symlink_loops_as_symlink_escape() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches_root = home.join("Library/Caches");
    let launch_agents = home.join("Library/LaunchAgents");

    fs::create_dir_all(&caches_root).unwrap();
    fs::create_dir_all(&launch_agents).unwrap();

    let loop_a = caches_root.join("loop_a");
    let loop_b = caches_root.join("loop_b");
    unix_symlink(&loop_b, &loop_a).unwrap();
    unix_symlink(&loop_a, &loop_b).unwrap();

    let loop_dir = caches_root.join("loop_dir");
    unix_symlink(&loop_dir, &loop_dir).unwrap();

    let loop_plist = launch_agents.join("loop.plist");
    unix_symlink(&loop_plist, &loop_plist).unwrap();

    let guard = MacOsSafetyGuard::new(home, vec![]);

    assert!(matches!(
        guard.validate(&loop_a, JunkCategory::UserCaches),
        Err(SafetyError::SymlinkEscape(_))
    ));
    assert!(matches!(
        guard.validate(&loop_dir.join("file.txt"), JunkCategory::UserCaches),
        Err(SafetyError::SymlinkEscape(_))
    ));
    assert!(matches!(
        guard.validate_user_launch_agent(&loop_plist),
        Err(SafetyError::SymlinkEscape(_))
    ));
}

#[test]
fn test_rejects_not_found_with_escaping_symlink_under_canonical_home() {
    let temp = TempDir::new().expect("create temp home");
    let raw_home = temp.path().to_path_buf();
    let canon_home = fs::canonicalize(&raw_home).expect("canonicalize temp home");
    let caches_root = canon_home.join("Library/Caches");
    let secret_dir = canon_home.join("Documents/secret_dir");

    fs::create_dir_all(&caches_root).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();

    let evil_link = caches_root.join("evil_link");
    unix_symlink(&secret_dir, &evil_link).unwrap();

    // Guard constructed with raw TempDir path (/var/folders/...) queried with canonical path (/private/var/folders/...).
    let guard_raw = MacOsSafetyGuard::new(raw_home, vec![]);
    assert!(matches!(
        guard_raw.validate(
            &evil_link.join("nonexistent/file.txt"),
            JunkCategory::UserCaches
        ),
        Err(SafetyError::SymlinkEscape(_))
    ));

    let guard_canon = MacOsSafetyGuard::new(canon_home, vec![]);
    assert!(matches!(
        guard_canon.validate(
            &evil_link.join("nonexistent/file.txt"),
            JunkCategory::UserCaches
        ),
        Err(SafetyError::SymlinkEscape(_))
    ));
}

#[test]
fn test_rejects_launch_agent_parent_dir_and_escaping_library_symlink() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let launch_agents = home.join("Library/LaunchAgents");
    let secret_dir = home.join("Documents/secret_dir");

    fs::create_dir_all(&launch_agents).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(home.join("Documents/evil.plist"), b"<plist/>").unwrap();

    let sub_link = launch_agents.join("sub");
    unix_symlink(&secret_dir, &sub_link).unwrap();

    let guard = MacOsSafetyGuard::new(home, vec![]);
    assert!(matches!(
        guard.validate_user_launch_agent(&sub_link.join("../evil.plist")),
        Err(SafetyError::SymlinkEscape(_))
    ));

    // Separate temp home where ~/Library itself is a symlink escaping to ~/Documents
    // and ~/Documents/LaunchAgents does not exist.
    let temp2 = TempDir::new().expect("create second temp home");
    let home2 = temp2.path().to_path_buf();
    let docs2 = home2.join("Documents");
    fs::create_dir_all(&docs2).unwrap();
    unix_symlink(&docs2, home2.join("Library")).unwrap();

    let guard2 = MacOsSafetyGuard::new(home2.clone(), vec![]);
    assert!(matches!(
        guard2.validate_user_launch_agent(&home2.join("Library/LaunchAgents/com.foo.plist")),
        Err(SafetyError::SymlinkEscape(_))
    ));
}

#[test]
fn test_rejects_root_directories_across_all_categories() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();

    let dev_roots = [
        "Library/Developer/Xcode/DerivedData",
        "Library/Developer/Xcode/Archives",
        "Library/Developer/CoreSimulator/Caches",
        "Library/Caches/Homebrew",
        "Library/Caches/pip",
        ".cargo/registry/cache",
        ".npm/_cacache",
        ".bun/install/cache",
    ];
    for rel in dev_roots {
        fs::create_dir_all(home.join(rel)).unwrap();
    }

    let other_roots = [
        ("Library/Logs", JunkCategory::UserLogs),
        ("Library/Application Support", JunkCategory::AppLeftovers),
        ("Library/Preferences", JunkCategory::AppLeftovers),
        ("Library/Containers", JunkCategory::AppLeftovers),
        (
            "Library/Saved Application State",
            JunkCategory::AppLeftovers,
        ),
        ("Library/HTTPStorages", JunkCategory::AppLeftovers),
        ("Library/WebKit", JunkCategory::AppLeftovers),
        ("Downloads", JunkCategory::LargeAndOldFiles),
        ("Desktop", JunkCategory::LargeAndOldFiles),
        ("Documents", JunkCategory::LargeAndOldFiles),
        ("Movies", JunkCategory::LargeAndOldFiles),
    ];
    for (rel, _) in other_roots {
        fs::create_dir_all(home.join(rel)).unwrap();
    }

    let guard = MacOsSafetyGuard::new(home.clone(), vec![]);

    for rel in dev_roots {
        assert!(
            matches!(
                guard.validate(&home.join(rel), JunkCategory::DevJunk),
                Err(SafetyError::RootDirectoryNotAllowed(_))
            ),
            "DevJunk root {rel} should be rejected"
        );
    }

    for (rel, category) in other_roots {
        assert!(
            matches!(
                guard.validate(&home.join(rel), category),
                Err(SafetyError::RootDirectoryNotAllowed(_))
            ),
            "category {category:?} root {rel} should be rejected"
        );
    }
}

/// Launch agent paths are refused when they are links to elsewhere, not `.plist` files, or missing.
#[test]
fn test_launch_agent_validation_refuses_links_and_wrong_targets() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let agents = home.join("Library/LaunchAgents");
    let elsewhere = home.join("Documents");
    fs::create_dir_all(&agents).unwrap();
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("real.plist"), b"<plist/>").unwrap();
    fs::write(agents.join("notes.txt"), b"x").unwrap();
    fs::write(agents.join("ok.plist"), b"<plist/>").unwrap();
    unix_symlink(elsewhere.join("real.plist"), agents.join("linked.plist")).unwrap();
    unix_symlink(agents.join("notes.txt"), agents.join("as_text.plist")).unwrap();
    unix_symlink(agents.join("gone.plist"), agents.join("dangling.plist")).unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), vec![]);

    assert!(guard
        .validate_user_launch_agent(&agents.join("ok.plist"))
        .is_ok());
    for refused in ["linked.plist", "as_text.plist", "notes.txt", "absent.plist"] {
        assert!(
            guard
                .validate_user_launch_agent(&agents.join(refused))
                .is_err(),
            "{refused} must be refused"
        );
    }
    // A link whose target does not exist is accepted: only the link itself is ever moved, never its target.
    assert!(guard
        .validate_user_launch_agent(&agents.join("dangling.plist"))
        .is_ok());
    assert!(guard.validate_user_launch_agent(&agents).is_err());
    assert!(guard
        .validate_user_launch_agent(&home.join("Documents/real.plist"))
        .is_err());
}

/// Path spellings with `.`, `..` and a symlinked home resolve to the same decision as the plain path.
#[test]
fn test_validate_normalizes_dot_segments_and_symlinked_home() {
    let temp = TempDir::new().expect("create temp");
    let real_home = temp.path().join("real-home");
    let link_home = temp.path().join("link-home");
    fs::create_dir_all(real_home.join("Library/Caches/app")).unwrap();
    fs::write(real_home.join("Library/Caches/app/f.bin"), b"abc").unwrap();
    unix_symlink(&real_home, &link_home).unwrap();

    let guard = MacOsSafetyGuard::new(
        link_home.clone(),
        vec![real_home.join("Applications/P.app")],
    );

    for spelling in [
        link_home.join("Library/Caches/./app/f.bin"),
        link_home.join("Library/Caches/app/../app/f.bin"),
        link_home.join("Library/Caches/app/f.bin"),
        real_home.join("Library/Caches/app/f.bin"),
    ] {
        let validated = guard
            .validate(&spelling, JunkCategory::UserCaches)
            .unwrap_or_else(|e| panic!("{} refused: {e}", spelling.display()));
        assert_eq!(validated.size_bytes, 3);
    }
    assert!(guard
        .validate(
            &link_home.join("Library/Caches/../../.ssh/key"),
            JunkCategory::UserCaches
        )
        .is_err());
    assert!(matches!(
        guard.validate(
            &link_home.join("Library/Caches/missing-entry"),
            JunkCategory::UserCaches
        ),
        Err(SafetyError::NotFound(_))
    ));
}

#[test]
fn test_duplicate_files_safety_boundary() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();

    let downloads_root = home.join("Downloads");
    let pictures_root = home.join("Pictures");
    let music_root = home.join("Music");
    let ssh_dir = home.join(".ssh");
    let caches_dir = home.join("Library/Caches");

    fs::create_dir_all(&downloads_root).unwrap();
    fs::create_dir_all(&pictures_root).unwrap();
    fs::create_dir_all(&music_root).unwrap();
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::create_dir_all(&caches_dir).unwrap();

    let dl_file = downloads_root.join("archive copy.zip");
    let pic_file = pictures_root.join("vacation/photo.jpg");
    let music_file = music_root.join("album/track.mp3");
    let ssh_key = ssh_dir.join("id_ed25519");
    let cache_file = caches_dir.join("cache.bin");

    fs::create_dir_all(pic_file.parent().unwrap()).unwrap();
    fs::create_dir_all(music_file.parent().unwrap()).unwrap();
    fs::write(&dl_file, b"zip-payload").unwrap();
    fs::write(&pic_file, b"jpg-payload").unwrap();
    fs::write(&music_file, b"mp3-payload").unwrap();
    fs::write(&ssh_key, b"secret-key").unwrap();
    fs::write(&cache_file, b"cache-data").unwrap();

    let escape_link = downloads_root.join("escape_ssh");
    unix_symlink(&ssh_dir, &escape_link).unwrap();
    let outside_link = pictures_root.join("escape_etc");
    unix_symlink(PathBuf::from("/System"), &outside_link).unwrap();

    let guard = MacOsSafetyGuard::new(home, vec![]);

    for allowed in [&dl_file, &pic_file, &music_file] {
        let validated = guard
            .validate(allowed, JunkCategory::DuplicateFiles)
            .unwrap_or_else(|e| panic!("expected {} to be allowed: {e}", allowed.display()));
        assert!(!validated.is_dir);
    }

    // Reject root directories themselves.
    for root in [&downloads_root, &pictures_root, &music_root] {
        assert!(matches!(
            guard.validate(root, JunkCategory::DuplicateFiles),
            Err(SafetyError::RootDirectoryNotAllowed(_))
        ));
    }

    // Reject /System, ~/.ssh, and non-duplicate categories like ~/Library/Caches.
    assert!(matches!(
        guard.validate(
            PathBuf::from("/System").as_path(),
            JunkCategory::DuplicateFiles
        ),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(&ssh_key, JunkCategory::DuplicateFiles),
        Err(SafetyError::DeniedPath(_))
    ));
    assert!(matches!(
        guard.validate(&cache_file, JunkCategory::DuplicateFiles),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));

    // Reject symlink escapes.
    assert!(matches!(
        guard.validate(
            &escape_link.join("id_ed25519"),
            JunkCategory::DuplicateFiles
        ),
        Err(SafetyError::SymlinkEscape(_))
    ));
    assert!(matches!(
        guard.validate(&outside_link, JunkCategory::DuplicateFiles),
        Err(SafetyError::SymlinkEscape(_))
    ));
}

#[test]
fn test_phase1_category_safety_boundaries_and_manifest_enforcement() {
    let temp = TempDir::new().expect("create temp dir");
    let home = temp.path().join("home");

    let dev_project = home.join("Developer/web-app");
    let valid_node_modules = dev_project.join("node_modules");
    let fake_node_modules = home.join("Developer/no-manifest/node_modules");
    let random_dev_dir = home.join("Developer/src");
    let repo = home.join("Projects/repo");
    let valid_worktree = repo.join(".worktrees/feat-x");
    let installer_dmg = home.join("Downloads/App.dmg");
    let installer_doc = home.join("Downloads/Notes.txt");
    let updater_pending =
        home.join("Library/Application Support/Caches/demo-updater/pending/1.zip");
    let local_bin_old = home.join(".local/bin/tool.old");
    let local_bin_live = home.join(".local/bin/tool");
    let home_top_archive = home.join("archive.tar.gz");
    let home_top_dir = home.join("MyFolder");

    for dir in [
        &valid_node_modules,
        &fake_node_modules,
        &random_dev_dir,
        &repo.join(".git"),
        &valid_worktree,
        updater_pending.parent().unwrap(),
        local_bin_old.parent().unwrap(),
        installer_dmg.parent().unwrap(),
        &home_top_dir,
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(dev_project.join("package.json"), "{}").unwrap();
    fs::write(&installer_dmg, "dmg").unwrap();
    fs::write(&installer_doc, "notes").unwrap();
    fs::write(&updater_pending, "zip").unwrap();
    fs::write(&local_bin_old, "old").unwrap();
    fs::write(&local_bin_live, "live").unwrap();
    fs::write(&home_top_archive, "archive").unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), Vec::new());

    // ProjectBuildArtifacts allows manifest-paired folders and repo .worktrees entries, rejects unverified dirs.
    assert!(guard
        .validate(&valid_node_modules, JunkCategory::ProjectBuildArtifacts)
        .is_ok());
    assert!(guard
        .validate(&valid_worktree, JunkCategory::ProjectBuildArtifacts)
        .is_ok());
    assert!(matches!(
        guard.validate(&fake_node_modules, JunkCategory::ProjectBuildArtifacts),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));
    assert!(matches!(
        guard.validate(&random_dev_dir, JunkCategory::ProjectBuildArtifacts),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));

    // InstallersAndUpdaters allows .dmg and *-updater/pending items, rejects plain documents.
    assert!(guard
        .validate(&installer_dmg, JunkCategory::InstallersAndUpdaters)
        .is_ok());
    assert!(guard
        .validate(&updater_pending, JunkCategory::InstallersAndUpdaters)
        .is_ok());
    assert!(matches!(
        guard.validate(&installer_doc, JunkCategory::InstallersAndUpdaters),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));

    // DevJunk allows ~/.local/bin/*.old but rejects live ~/.local/bin binaries.
    assert!(guard
        .validate(&local_bin_old, JunkCategory::DevJunk)
        .is_ok());
    assert!(matches!(
        guard.validate(&local_bin_live, JunkCategory::DevJunk),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));

    // LargeAndOldFiles allows non-hidden top-level regular files in ~ but rejects top-level dirs.
    assert!(guard
        .validate(&home_top_archive, JunkCategory::LargeAndOldFiles)
        .is_ok());
    assert!(matches!(
        guard.validate(&home_top_dir, JunkCategory::LargeAndOldFiles),
        Err(SafetyError::OutsideAllowedRoot(_))
    ));
}
