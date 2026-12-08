//! Running external commands behind a trait that tests can replace.

use std::process::Command;
use std::sync::Arc;

/// Captured stdout/stderr from running an external command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Command execution abstraction enabling deterministic tests for host binaries.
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

/// Standard `std::process::Command` runner invoking host binaries directly (no shell).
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Output, exit status and arguments pass through without a shell, also via `Arc`.
    #[test]
    fn captures_stdout_and_exit_status() {
        let runner = Arc::new(StdCommandRunner);

        let echoed = runner.run("/bin/echo", &["a;b", "$HOME"]).unwrap();
        assert!(echoed.success);
        assert_eq!(echoed.stdout, "a;b $HOME\n");
        assert!(echoed.stderr.is_empty());

        let failed = runner.run("/usr/bin/false", &[]).unwrap();
        assert!(!failed.success);
    }

    /// A program that cannot be started is an error, not a failed exit status.
    #[test]
    fn reports_unlaunchable_programs() {
        assert!(StdCommandRunner.run("/nonexistent/binary", &[]).is_err());
    }
}
