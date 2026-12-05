//! Safety validation and cleanup audit logging adapters for MacSweep.

pub mod audit_log;
pub mod guard;

pub use audit_log::JsonlAuditLogSink;
pub use guard::MacOsSafetyGuard;
