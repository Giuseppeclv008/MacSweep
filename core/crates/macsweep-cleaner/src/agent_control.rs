//! User-level LaunchAgent control via `launchctl bootout gui/<uid>`.

use std::process::Command;
use std::sync::Arc;

use macsweep_domain::models::{CleanError, SafetyError, ValidatedPath};
use macsweep_domain::ports::UserAgentControl;

const LAUNCHCTL_PATH: &str = "/bin/launchctl";
const ALREADY_UNLOADED_MARKER: &str = "Could not find specified service";

/// Captured stdout/stderr from running an external command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Command execution abstraction enabling deterministic tests for `launchctl bootout`.
pub trait CommandRunner: Send + Sync {
    /// Executes `program` with `args` and returns captured stdout/stderr and exit status.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String>;
}

impl<T: CommandRunner + ?Sized> CommandRunner for Arc<T> {
    /// Delegates command execution through an `Arc`-wrapped runner.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        (**self).run(program, args)
    }
}

/// Standard `std::process::Command` runner invoking host binaries directly.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdCommandRunner;

impl CommandRunner for StdCommandRunner {
    /// Spawns `program` synchronously via `std::process::Command` and captures output.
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

/// Boots out validated user LaunchAgents from `gui/<uid>` before Trash removal.
#[derive(Debug, Clone)]
pub struct SystemUserAgentControl<R: CommandRunner = StdCommandRunner> {
    runner: R,
}

impl SystemUserAgentControl<StdCommandRunner> {
    /// Constructs a `SystemUserAgentControl` backed by `StdCommandRunner`.
    pub fn new() -> Self {
        Self {
            runner: StdCommandRunner,
        }
    }
}

impl Default for SystemUserAgentControl<StdCommandRunner> {
    /// Returns a [`SystemUserAgentControl`] using [`StdCommandRunner`].
    fn default() -> Self {
        Self::new()
    }
}

impl<R: CommandRunner> SystemUserAgentControl<R> {
    /// Constructs a `SystemUserAgentControl` with a custom `CommandRunner` (for tests).
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

impl<R: CommandRunner> UserAgentControl for SystemUserAgentControl<R> {
    /// Boots out a validated user LaunchAgent plist via `launchctl bootout gui/<uid>`.
    fn bootout_user_agent(&self, plist_path: &ValidatedPath) -> Result<(), CleanError> {
        if plist_path.is_dir
            || plist_path
                .canonical_path
                .extension()
                .and_then(|ext| ext.to_str())
                != Some("plist")
        {
            return Err(CleanError::Safety(SafetyError::InvalidExtension(
                plist_path.canonical_path.display().to_string(),
            )));
        }

        let uid = current_effective_uid();
        let domain_target = format!("gui/{uid}");
        let plist_str = plist_path.canonical_path.to_string_lossy();

        let output = self
            .runner
            .run(
                LAUNCHCTL_PATH,
                &["bootout", &domain_target, plist_str.as_ref()],
            )
            .map_err(CleanError::CommandFailed)?;

        if output.success {
            return Ok(());
        }

        let details = format!("{}\n{}", output.stderr, output.stdout);
        if details.contains(ALREADY_UNLOADED_MARKER) {
            return Ok(());
        }

        let message = output.stderr.trim();
        let fallback = output.stdout.trim();
        let reason = if !message.is_empty() {
            message
        } else if !fallback.is_empty() {
            fallback
        } else {
            "launchctl bootout failed"
        };
        Err(CleanError::CommandFailed(reason.to_string()))
    }
}

/// Returns the caller's effective Unix user ID via `libc::geteuid`.
fn current_effective_uid() -> libc::uid_t {
    // SAFETY: `geteuid()` has no preconditions and always returns the calling process's effective UID.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use macsweep_domain::models::{CleanError, SafetyError, ValidatedPath};
    use macsweep_domain::ports::UserAgentControl;

    use super::{CommandOutput, CommandRunner, SystemUserAgentControl};

    struct StubRunner(Result<CommandOutput, String>);

    impl CommandRunner for StubRunner {
        fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, String> {
            self.0.clone()
        }
    }

    fn sample_plist_validated() -> ValidatedPath {
        ValidatedPath {
            original_path: PathBuf::from("/Users/test/Library/LaunchAgents/com.foo.plist"),
            canonical_path: PathBuf::from("/Users/test/Library/LaunchAgents/com.foo.plist"),
            category: None,
            is_symlink: false,
            is_dir: false,
            size_bytes: 128,
        }
    }

    #[test]
    fn tolerates_already_unloaded_service_error() {
        let control = SystemUserAgentControl::with_runner(StubRunner(Ok(CommandOutput {
            success: false,
            stdout: String::new(),
            stderr: "Boot-out failed: 113: Could not find specified service".to_string(),
        })));

        assert!(control
            .bootout_user_agent(&sample_plist_validated())
            .is_ok());
    }

    #[test]
    fn fails_on_unexpected_launchctl_error() {
        let control = SystemUserAgentControl::with_runner(StubRunner(Ok(CommandOutput {
            success: false,
            stdout: String::new(),
            stderr: "Operation not permitted".to_string(),
        })));

        let err = control
            .bootout_user_agent(&sample_plist_validated())
            .unwrap_err();
        assert_eq!(
            err,
            CleanError::CommandFailed("Operation not permitted".to_string())
        );
    }

    #[test]
    fn fails_when_runner_returns_spawn_error() {
        let control =
            SystemUserAgentControl::with_runner(StubRunner(Err("spawn failed".to_string())));

        let err = control
            .bootout_user_agent(&sample_plist_validated())
            .unwrap_err();
        assert_eq!(err, CleanError::CommandFailed("spawn failed".to_string()));
    }

    #[test]
    fn rejects_non_plist_or_directory_validated_path() {
        let control = SystemUserAgentControl::with_runner(StubRunner(Ok(CommandOutput {
            success: true,
            stdout: String::new(),
            stderr: String::new(),
        })));

        let invalid = ValidatedPath {
            original_path: PathBuf::from("/Users/test/Library/LaunchAgents/not_a_plist.txt"),
            canonical_path: PathBuf::from("/Users/test/Library/LaunchAgents/not_a_plist.txt"),
            category: None,
            is_symlink: false,
            is_dir: false,
            size_bytes: 10,
        };
        assert!(matches!(
            control.bootout_user_agent(&invalid),
            Err(CleanError::Safety(SafetyError::InvalidExtension(_)))
        ));
    }
}
