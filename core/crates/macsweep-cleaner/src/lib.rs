//! macOS Trash-first deletion and user LaunchAgent control adapters.

pub mod agent_control;
pub mod trash_backend;

pub use agent_control::{CommandOutput, CommandRunner, StdCommandRunner, SystemUserAgentControl};
pub use trash_backend::MacOsTrashBackend;
