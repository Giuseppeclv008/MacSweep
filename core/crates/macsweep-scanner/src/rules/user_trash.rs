//! `UserTrashRule` — user Trash entries (`~/.Trash/*`), unchecked by default.

use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;

use crate::walker::{
    check_cancelled, collect_direct_children, is_escaping_symlink, measure_candidates,
};

/// Discovers `~/.Trash/*` entries with `default_selected = false`.
#[derive(Debug, Default, Clone, Copy)]
pub struct UserTrashRule;

impl JunkRule for UserTrashRule {
    /// Returns the rule identifier (`"user_trash"`).
    fn id(&self) -> &'static str {
        "user_trash"
    }

    /// Returns [`JunkCategory::UserTrash`].
    fn category(&self) -> JunkCategory {
        JunkCategory::UserTrash
    }

    /// Returns priority `60`.
    fn priority(&self) -> u8 {
        60
    }

    /// Scans `~/.Trash` entries while leaving all items unselected by default.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let trash_root = ctx.home_dir.join(".Trash");
        let candidates = collect_direct_children(&trash_root, ctx, |_name, path, meta| {
            if meta.file_type().is_symlink() && is_escaping_symlink(path, &trash_root) {
                return None;
            }
            Some((Confidence::High, false))
        })?;

        measure_candidates(self.id(), candidates, ctx)
    }
}
