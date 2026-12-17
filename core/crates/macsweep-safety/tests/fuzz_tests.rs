use macsweep_testkit::{fuzz_config, FuzzRng};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use macsweep_domain::models::{AuditLogEntry, AuditOutcome, JunkCategory, DUPLICATE_ALLOWED_ROOTS};
use macsweep_domain::ports::{AuditLogSink, SafetyGuard};
use macsweep_safety::{JsonlAuditLogSink, MacOsSafetyGuard};
use tempfile::TempDir;

/// Generators specific to this suite.
trait SuiteRng {
    /// Generates an arbitrary string containing escapes, control chars, quotes, and UTF-8.
    fn fuzz_text(&mut self, max_segments: usize) -> String;
}

impl SuiteRng for FuzzRng {
    /// Generates an arbitrary string containing escapes, control chars, quotes, and UTF-8.
    fn fuzz_text(&mut self, max_segments: usize) -> String {
        let tokens = [
            "a",
            "..",
            ".",
            "/",
            "//",
            "\n",
            "\r\n",
            "\t",
            "\0",
            "\"",
            "\\",
            "'",
            "Library",
            "Caches",
            ".ssh",
            "id_rsa",
            "System",
            "LaunchDaemons",
            "evil.plist",
            "🦀",
            "{}",
            "\",\"",
        ];
        let count = self.gen_range(max_segments + 1);
        let mut out = String::new();
        for _ in 0..count {
            out.push_str(self.pick(&tokens));
        }
        out
    }
}

const SYSTEM_DENIED_PREFIXES: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library/Apple",
    "/Applications",
    "/System/Applications",
];

const HOME_DENIED_REL: &[&str] = &[
    "Library/Keychains",
    "Library/Mail",
    "Library/Messages",
    "Library/Safari/Bookmarks.plist",
    "Library/Application Support/AddressBook",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".config/gcloud",
    "Library/Logs/MacSweep",
];

/// Returns relative allowed roots for `category`.
fn allowed_roots_for(category: JunkCategory) -> &'static [&'static str] {
    match category {
        JunkCategory::DevJunk => &[
            "Library/Developer/Xcode/DerivedData",
            "Library/Developer/Xcode/Archives",
            "Library/Developer/CoreSimulator/Caches",
            "Library/Caches/Homebrew",
            "Library/Caches/pip",
            ".cargo/registry/cache",
            ".npm/_cacache",
            ".npm/_npx",
            ".bun/install/cache",
            "Library/pnpm/store",
            ".yarn/cache",
            ".gradle/caches",
            ".minikube/cache",
            ".sonarlint/storage",
            ".platformio/.cache",
            "Library/Application Support/Code/CachedExtensionVSIXs",
            "Library/Application Support/Cursor/CachedExtensionVSIXs",
            "Library/Application Support/Antigravity/CachedExtensionVSIXs",
            ".local/share/claude/versions",
            "Library/Application Support/Claude/claude-code",
        ],
        JunkCategory::ProjectBuildArtifacts => &[
            "Desktop",
            "Documents",
            "Developer",
            "Projects",
            "dev",
            "workspace",
        ],
        JunkCategory::UserCaches => &["Library/Caches"],
        JunkCategory::UserLogs => &["Library/Logs"],
        JunkCategory::InstallersAndUpdaters => &[
            "Downloads",
            "Desktop",
            "Documents",
            "Library/Application Support/Caches",
        ],
        JunkCategory::AppLeftovers => &[
            "Library/Application Support",
            "Library/Preferences",
            "Library/Containers",
            "Library/Saved Application State",
            "Library/HTTPStorages",
            "Library/WebKit",
        ],
        JunkCategory::LargeAndOldFiles => &[
            "Downloads",
            "Desktop",
            "Documents",
            "Movies",
            "Developer",
            "Pictures",
            "Music",
        ],
        JunkCategory::UserTrash => &[".Trash"],
        JunkCategory::DuplicateFiles => DUPLICATE_ALLOWED_ROOTS,
    }
}

/// Checks whether `canon_path` is strictly nested beneath one of the allowed roots for `category`.
fn is_strict_allowed_descendant(
    canon_home: &Path,
    canon_path: &Path,
    category: JunkCategory,
) -> bool {
    let under_roots = allowed_roots_for(category).iter().any(|rel| {
        let root = canon_home.join(rel);
        canon_path != root && canon_path.starts_with(&root)
    });
    if under_roots {
        return true;
    }

    match category {
        JunkCategory::DevJunk => {
            canon_path.parent() == Some(canon_home.join(".local/bin").as_path())
                && canon_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".old"))
        }
        JunkCategory::LargeAndOldFiles | JunkCategory::InstallersAndUpdaters => {
            canon_path.parent() == Some(canon_home)
                && canon_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
        }
        _ => false,
    }
}

#[test]
fn fuzz_safety_guard_path_containment_and_symlinks() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed);
    let tmp = TempDir::new().expect("create temp dir");
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    let protected_dir = home.join("Downloads/ProtectedAppData");

    for cat in [
        JunkCategory::DevJunk,
        JunkCategory::ProjectBuildArtifacts,
        JunkCategory::UserCaches,
        JunkCategory::UserLogs,
        JunkCategory::InstallersAndUpdaters,
        JunkCategory::AppLeftovers,
        JunkCategory::LargeAndOldFiles,
        JunkCategory::UserTrash,
        JunkCategory::DuplicateFiles,
    ] {
        for rel in allowed_roots_for(cat) {
            fs::create_dir_all(home.join(rel)).expect("create allowed root");
        }
    }
    for rel in HOME_DENIED_REL {
        let target = home.join(rel);
        if rel.ends_with(".plist") {
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(&target, b"secret").unwrap();
        } else {
            fs::create_dir_all(&target).unwrap();
            fs::write(target.join("secret.txt"), b"secret").unwrap();
        }
    }
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"outside").unwrap();
    fs::create_dir_all(&protected_dir).unwrap();
    fs::write(protected_dir.join("keep.dat"), b"protected").unwrap();

    // Valid sample junk targets
    let valid_cache = home.join("Library/Caches/com.example.fuzz");
    fs::create_dir_all(&valid_cache).unwrap();
    let valid_cache_file = valid_cache.join("cache.bin");
    fs::write(&valid_cache_file, b"cache-bytes").unwrap();

    let valid_trash_file = home.join(".Trash/old.tmp");
    fs::write(&valid_trash_file, b"trash").unwrap();

    // Adversarial symlinks
    let caches_dir = home.join("Library/Caches");
    let link_to_ssh = caches_dir.join("link_to_ssh");
    symlink(home.join(".ssh/secret.txt"), &link_to_ssh).unwrap();

    let link_to_system = caches_dir.join("link_to_system");
    symlink("/System/Library", &link_to_system).unwrap();

    let link_outside = caches_dir.join("link_outside");
    symlink(&outside, &link_outside).unwrap();

    let link_loop = caches_dir.join("link_loop");
    symlink(&link_loop, &link_loop).unwrap();

    let link_dangling = caches_dir.join("link_dangling");
    symlink(caches_dir.join("nonexistent_target"), &link_dangling).unwrap();

    // 45-hop chain (> MAX_SYMLINK_HOPS = 40)
    let mut prev_hop = valid_cache_file.clone();
    for i in 0..45 {
        let hop = caches_dir.join(format!("hop_{i}"));
        symlink(&prev_hop, &hop).unwrap();
        prev_hop = hop;
    }

    // Intermediate escape and return into Caches
    let outside_back_dir = outside.join("bounce");
    fs::create_dir_all(&outside_back_dir).unwrap();
    symlink(&valid_cache, outside_back_dir.join("back_in")).unwrap();
    let link_bounce = caches_dir.join("bounce_escape");
    symlink(&outside_back_dir, &link_bounce).unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), vec![protected_dir.clone()]);
    let canon_home = fs::canonicalize(&home).unwrap();
    let canon_protected = fs::canonicalize(&protected_dir).unwrap();

    let categories = [
        JunkCategory::DevJunk,
        JunkCategory::ProjectBuildArtifacts,
        JunkCategory::UserCaches,
        JunkCategory::UserLogs,
        JunkCategory::InstallersAndUpdaters,
        JunkCategory::AppLeftovers,
        JunkCategory::LargeAndOldFiles,
        JunkCategory::UserTrash,
        JunkCategory::DuplicateFiles,
    ];

    let corpus_paths: Vec<PathBuf> = vec![
        PathBuf::from(""),
        PathBuf::from("/"),
        PathBuf::from("relative/path/cache"),
        PathBuf::from("/System/Library/CoreServices"),
        PathBuf::from("/usr/bin/env"),
        PathBuf::from("/bin/sh"),
        PathBuf::from("/sbin/launchd"),
        PathBuf::from("/Library/Apple"),
        PathBuf::from("/Applications/Safari.app"),
        PathBuf::from("/private/etc/passwd"),
        home.join(".ssh/secret.txt"),
        home.join("Library/Keychains/secret.txt"),
        home.join("Library/Logs/MacSweep/audit.log"),
        protected_dir.join("keep.dat"),
        home.join("Library/Caches"),
        home.join("Downloads"),
        home.join(".Trash"),
        valid_cache_file.clone(),
        valid_trash_file.clone(),
        link_to_ssh,
        link_to_system,
        link_outside,
        link_loop,
        link_dangling,
        prev_hop,
        link_bounce.join("back_in/cache.bin"),
        home.join("Library/Caches/../../.ssh/secret.txt"),
        home.join("Library/Caches//./com.example.fuzz/../com.example.fuzz/cache.bin"),
    ];

    for iter in 0..iters {
        let category = *rng.pick(&categories);
        let candidate = match iter % 4 {
            0 => rng.pick(&corpus_paths).clone(),
            1 => {
                let base = rng.pick(&corpus_paths).to_string_lossy().into_owned();
                let suffix = rng.fuzz_text(5);
                PathBuf::from(format!("{base}/{suffix}"))
            }
            2 => home.join(rng.fuzz_text(6)),
            _ => PathBuf::from(rng.fuzz_text(7)),
        };

        if let Ok(validated) = guard.validate(&candidate, category) {
            assert!(
                validated.canonical_path.starts_with(&canon_home),
                "seed={seed} iter={iter} escaped home: candidate={candidate:?} canon={:?}",
                validated.canonical_path
            );
            assert!(
                is_strict_allowed_descendant(&canon_home, &validated.canonical_path, category),
                "seed={seed} iter={iter} outside category {category:?}: candidate={candidate:?} canon={:?}",
                validated.canonical_path
            );
            assert!(
                !SYSTEM_DENIED_PREFIXES
                    .iter()
                    .any(|p| validated.canonical_path.starts_with(Path::new(p))),
                "seed={seed} iter={iter} hit system deny-list: {:?}",
                validated.canonical_path
            );
            assert!(
                !HOME_DENIED_REL
                    .iter()
                    .any(|r| validated.canonical_path.starts_with(canon_home.join(r))),
                "seed={seed} iter={iter} hit home deny-list: {:?}",
                validated.canonical_path
            );
            assert!(
                !validated.canonical_path.starts_with(&canon_protected),
                "seed={seed} iter={iter} hit protected path: {:?}",
                validated.canonical_path
            );
            assert!(
                fs::symlink_metadata(&validated.canonical_path).is_ok(),
                "seed={seed} iter={iter} validated non-existent path: {:?}",
                validated.canonical_path
            );
        }
    }
}

#[test]
fn fuzz_safety_guard_user_launch_agent() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed ^ 0x2222_3333_4444_5555);
    let tmp = TempDir::new().expect("create temp dir");
    let home = tmp.path().join("home");
    let agents_dir = home.join("Library/LaunchAgents");
    fs::create_dir_all(&agents_dir).unwrap();

    let valid_plist = agents_dir.join("com.example.valid.plist");
    fs::write(&valid_plist, b"<plist/>").unwrap();

    let nested_dir = agents_dir.join("nested");
    fs::create_dir_all(&nested_dir).unwrap();
    let nested_plist = nested_dir.join("com.example.nested.plist");
    fs::write(&nested_plist, b"<plist/>").unwrap();

    let dir_named_plist = agents_dir.join("evil.plist");
    fs::create_dir_all(&dir_named_plist).unwrap();

    let not_plist = agents_dir.join("com.example.txt");
    fs::write(&not_plist, b"text").unwrap();

    let outside_plist = tmp.path().join("outside.plist");
    fs::write(&outside_plist, b"<plist/>").unwrap();
    let escaping_link = agents_dir.join("escape.plist");
    symlink(&outside_plist, &escaping_link).unwrap();

    let guard = MacOsSafetyGuard::new(home.clone(), Vec::new());
    let canon_agents = fs::canonicalize(&agents_dir).unwrap();

    let corpus = [
        PathBuf::from(""),
        PathBuf::from("/"),
        PathBuf::from("/Library/LaunchDaemons/com.apple.test.plist"),
        PathBuf::from("/System/Library/LaunchAgents/com.apple.test.plist"),
        agents_dir.clone(),
        valid_plist,
        nested_plist,
        dir_named_plist,
        not_plist,
        escaping_link,
        agents_dir.join("../LaunchAgents/com.example.valid.plist"),
        agents_dir.join("missing.plist"),
    ];

    for iter in 0..iters {
        let candidate = if iter % 2 == 0 {
            rng.pick(&corpus).clone()
        } else {
            agents_dir.join(rng.fuzz_text(5))
        };

        if let Ok(validated) = guard.validate_user_launch_agent(&candidate) {
            assert_eq!(
                validated.canonical_path.parent(),
                Some(canon_agents.as_path()),
                "seed={seed} iter={iter} invalid parent for {candidate:?}"
            );
            assert_eq!(
                validated
                    .canonical_path
                    .extension()
                    .and_then(|e| e.to_str()),
                Some("plist"),
                "seed={seed} iter={iter} invalid extension for {candidate:?}"
            );
            assert!(
                !validated.is_dir,
                "seed={seed} iter={iter} directory accepted for {candidate:?}"
            );
        }
    }
}

#[test]
fn fuzz_jsonl_audit_log_framing() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed ^ 0x5555_6666_7777_8888);
    let tmp = TempDir::new().expect("create temp dir");
    let sink = JsonlAuditLogSink::new(tmp.path().join("logs"));
    let outcomes = [
        AuditOutcome::Succeeded,
        AuditOutcome::DryRun,
        AuditOutcome::Rejected,
        AuditOutcome::Failed,
    ];
    let epochs = [0_u64, 1_700_000_000, i64::MAX as u64, u64::MAX];

    let record_iters = iters.min(1_000);
    for iter in 0..record_iters {
        let entry = AuditLogEntry {
            timestamp: (iter % 3 == 0).then(|| rng.fuzz_text(4)),
            timestamp_epoch_s: if iter % 4 == 0 {
                *rng.pick(&epochs)
            } else {
                rng.next_u64()
            },
            dry_run: iter % 2 == 0,
            action: rng.fuzz_text(4),
            category: Some(JunkCategory::UserCaches),
            path: rng.fuzz_text(8),
            bytes: rng.next_u64(),
            outcome: *rng.pick(&outcomes),
            error: (iter % 2 == 1).then(|| rng.fuzz_text(6)),
        };

        sink.record(&entry).unwrap_or_else(|e| {
            panic!("seed={seed} iter={iter} audit record failed for {entry:?}: {e}")
        });
    }

    let log_path = sink.current_log_path().expect("expected audit log path");
    let contents = fs::read_to_string(&log_path).expect("read audit log");
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(
        lines.len(),
        record_iters,
        "seed={seed} JSONL line count mismatch"
    );

    for (idx, line) in lines.iter().enumerate() {
        let parsed: AuditLogEntry = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("seed={seed} line={idx} invalid JSONL entry {line:?}: {e}"));
        assert_eq!(
            parsed.category,
            Some(JunkCategory::UserCaches),
            "seed={seed} line={idx} unexpected category"
        );
    }
}
