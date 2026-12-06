//! `UserLogsRule` — user application logs and diagnostic reports.

use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;

use crate::walker::{
    check_cancelled, collect_direct_children, is_escaping_symlink, measure_candidates,
};

/// Discovers `~/Library/Logs/*` and `~/Library/Logs/DiagnosticReports/*` entries,
/// excluding `~/Library/Logs/MacSweep`.
#[derive(Debug, Default, Clone, Copy)]
pub struct UserLogsRule;

impl JunkRule for UserLogsRule {
    /// Returns the rule identifier (`"user_logs"`).
    fn id(&self) -> &'static str {
        "user_logs"
    }

    /// Returns [`JunkCategory::UserLogs`].
    fn category(&self) -> JunkCategory {
        JunkCategory::UserLogs
    }

    /// Returns priority `30`.
    fn priority(&self) -> u8 {
        30
    }

    /// Scans `~/Library/Logs` and individual files inside `DiagnosticReports`.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let logs_root = ctx.home_dir.join("Library/Logs");
        let diag_root = logs_root.join("DiagnosticReports");

        let mut candidates = collect_direct_children(&logs_root, ctx, |name, path, meta| {
            if name.eq_ignore_ascii_case("MacSweep") {
                return None;
            }
            // DiagnosticReports is expanded individually below so reports are not double-counted.
            if name == "DiagnosticReports" && meta.is_dir() && !meta.file_type().is_symlink() {
                return None;
            }
            if meta.file_type().is_symlink() && is_escaping_symlink(path, &logs_root) {
                return None;
            }
            Some((Confidence::High, true))
        })?;

        let mut diag_candidates = collect_direct_children(&diag_root, ctx, |_name, path, meta| {
            if meta.file_type().is_symlink() && is_escaping_symlink(path, &logs_root) {
                return None;
            }
            Some((Confidence::High, true))
        })?;
        candidates.append(&mut diag_candidates);

        measure_candidates(self.id(), candidates, ctx)
    }
}
