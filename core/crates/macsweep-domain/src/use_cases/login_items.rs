//! Explicit on-demand admin-gated Login Items / BTM audit orchestration.

use crate::models::{SecurityContext, SecurityError, SecurityFinding};
use crate::ports::SecurityCheck;

/// Runs only security checks that require OS administrator authorization.
pub struct LoginItemsAuditUseCase {
    checks: Vec<Box<dyn SecurityCheck>>,
}

impl LoginItemsAuditUseCase {
    /// Creates an audit orchestrator from injected security checks.
    pub fn new(checks: Vec<Box<dyn SecurityCheck>>) -> Self {
        Self { checks }
    }

    /// Executes every check where `requires_admin() == true`.
    pub fn run(&self, ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError> {
        let mut findings = Vec::new();
        for check in self.checks.iter().filter(|c| c.requires_admin()) {
            if ctx.is_cancelled() {
                return Err(SecurityError::Cancelled);
            }
            findings.extend(check.audit(ctx)?);
        }
        Ok(findings)
    }
}
