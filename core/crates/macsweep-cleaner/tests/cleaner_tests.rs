use std::fs;
use std::os::unix::fs::symlink as unix_symlink;
use std::path::Path;
use std::sync::{Arc, Mutex};

use macsweep_cleaner::{CommandOutput, CommandRunner, MacOsTrashBackend, SystemUserAgentControl};
use macsweep_domain::models::{
    CleanError, CleanItemStatus, CleanRequest, CleanTarget, JunkCategory,
};
use macsweep_domain::ports::{DeletionBackend, SafetyGuard};
use macsweep_domain::use_cases::CleanUseCase;
use macsweep_safety::{JsonlAuditLogSink, MacOsSafetyGuard};
use tempfile::TempDir;

#[derive(Debug, Default)]
struct RecordingCommandRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    response: Mutex<Option<Result<CommandOutput, String>>>,
}

impl RecordingCommandRunner {
    fn with_response(res: Result<CommandOutput, String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new(Some(res)),
        }
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for RecordingCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        self.calls.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        self.response.lock().unwrap().clone().unwrap_or_else(|| {
            Ok(CommandOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            })
        })
    }
}

#[test]
fn test_trash_backend_moves_file_and_does_not_delete_symlink_target() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let caches_root = home.join("Library/Caches");
    let cache_item_dir = caches_root.join("com.example.cache");
    let real_target_dir = caches_root.join("com.example.real");

    fs::create_dir_all(&cache_item_dir).unwrap();
    fs::create_dir_all(&real_target_dir).unwrap();

    let cached_file = cache_item_dir.join("data.bin");
    fs::write(&cached_file, b"cached-payload").unwrap();

    let target_file = real_target_dir.join("keep.txt");
    fs::write(&target_file, b"must-survive").unwrap();

    let allowed_symlink = caches_root.join("com.example.symlink");
    unix_symlink(&real_target_dir, &allowed_symlink).unwrap();

    let guard = MacOsSafetyGuard::new(home, vec![]);
    let backend = MacOsTrashBackend::new();

    let validated_file = guard
        .validate(&cached_file, JunkCategory::UserCaches)
        .expect("cached file should validate");
    backend
        .move_to_trash(&validated_file)
        .expect("moving cached file to Trash should succeed");
    assert!(
        fs::symlink_metadata(&cached_file).is_err(),
        "cached file should no longer exist at original path"
    );

    let validated_symlink = guard
        .validate(&allowed_symlink, JunkCategory::UserCaches)
        .expect("allowed symlink within Library/Caches should validate");
    assert!(validated_symlink.is_symlink);

    backend
        .move_to_trash(&validated_symlink)
        .expect("moving allowed symlink to Trash should succeed");

    assert!(
        fs::symlink_metadata(&allowed_symlink).is_err(),
        "symlink itself should be removed from original path"
    );
    assert!(
        real_target_dir.exists(),
        "symlink target directory must NOT be deleted"
    );
    assert_eq!(
        fs::read(&target_file).expect("target file inside symlink target must survive"),
        b"must-survive"
    );
}

#[test]
fn test_clean_use_case_with_real_guard_rejects_unconfirmed_trash() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let trash_dir = home.join(".Trash");
    let log_dir = home.join("Library/Logs/MacSweep");

    fs::create_dir_all(&trash_dir).unwrap();
    let trashed_file = trash_dir.join("old-archive.zip");
    fs::write(&trashed_file, b"archive-bytes").unwrap();

    let guard = MacOsSafetyGuard::new(home, vec![]);
    let backend = MacOsTrashBackend::new();
    let agent_control = SystemUserAgentControl::new();
    let audit_log = JsonlAuditLogSink::new(log_dir.clone());

    let uc = CleanUseCase::new(&guard, &backend, &agent_control, &audit_log);
    let req = CleanRequest {
        dry_run: false,
        confirm_permanent_trash: false,
        targets: vec![CleanTarget {
            category: JunkCategory::UserTrash,
            path: trashed_file.to_string_lossy().into_owned(),
        }],
    };

    let report = uc.execute(&req);
    assert_eq!(report.succeeded_count, 0);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.bytes_freed, 0);
    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].status, CleanItemStatus::Rejected);
    assert!(
        trashed_file.exists(),
        "unconfirmed permanent Trash target must remain on disk"
    );

    let log_contents = fs::read_to_string(&report.log_path).expect("audit log should be written");
    assert!(log_contents.contains("\"Rejected\""));
}

#[test]
fn test_disable_user_agent_rejects_system_daemons_and_boots_out_user_agent() {
    let temp = TempDir::new().expect("create temp home");
    let home = temp.path().to_path_buf();
    let agents_dir = home.join("Library/LaunchAgents");
    let log_dir = home.join("Library/Logs/MacSweep");

    fs::create_dir_all(&agents_dir).unwrap();
    let user_plist = agents_dir.join("com.foo.plist");
    fs::write(
        &user_plist,
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict></dict></plist>",
    )
    .unwrap();
    let canonical_plist = fs::canonicalize(&user_plist).unwrap();

    let runner = Arc::new(RecordingCommandRunner::with_response(Ok(CommandOutput {
        success: true,
        stdout: String::new(),
        stderr: String::new(),
    })));
    let guard = MacOsSafetyGuard::new(home, vec![]);
    let backend = MacOsTrashBackend::new();
    let agent_control = SystemUserAgentControl::with_runner(Arc::clone(&runner));
    let audit_log = JsonlAuditLogSink::new(log_dir);

    let uc = CleanUseCase::new(&guard, &backend, &agent_control, &audit_log);

    let rejected = uc.disable_user_agent(Path::new("/Library/LaunchDaemons/com.foo.plist"));
    assert!(matches!(rejected, Err(CleanError::Safety(_))));
    assert!(
        runner.calls().is_empty(),
        "launchctl must not run for rejected system daemon"
    );

    let report = uc
        .disable_user_agent(&user_plist)
        .expect("user LaunchAgent should bootout and move to Trash");
    assert!(report.booted_out);
    assert!(report.moved_to_trash);
    assert!(
        fs::symlink_metadata(&user_plist).is_err(),
        "user agent plist should be moved to Trash"
    );

    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    let expected_uid = unsafe { libc::geteuid() };
    let expected_domain = format!("gui/{expected_uid}");
    assert!(
        calls[0].0 == "/bin/launchctl" || calls[0].0 == "launchctl",
        "unexpected command program: {}",
        calls[0].0
    );
    assert_eq!(
        calls[0].1,
        vec![
            "bootout".to_string(),
            expected_domain,
            canonical_plist.to_string_lossy().into_owned(),
        ]
    );
}
