//! `DevJunkRule` — rebuildable developer caches and Xcode archives.

use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;

use crate::walker::{
    check_cancelled, collect_direct_children, is_escaping_symlink, measure_candidates,
};

const DEV_JUNK_ROOTS: &[(&str, bool)] = &[
    ("Library/Developer/Xcode/DerivedData", true),
    ("Library/Developer/CoreSimulator/Caches", true),
    ("Library/Caches/Homebrew", true),
    ("Library/Caches/pip", true),
    (".cargo/registry/cache", true),
    (".npm/_cacache", true),
    (".bun/install/cache", true),
    ("Library/Developer/Xcode/Archives", false),
];

/// Discovers developer build/package caches (`default_selected = true`) and
/// Xcode release archives (`default_selected = false`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DevJunkRule;

impl JunkRule for DevJunkRule {
    /// Returns the rule identifier (`"dev_junk"`).
    fn id(&self) -> &'static str {
        "dev_junk"
    }

    /// Returns [`JunkCategory::DevJunk`].
    fn category(&self) -> JunkCategory {
        JunkCategory::DevJunk
    }

    /// Returns priority `10` (highest precedence among junk rules).
    fn priority(&self) -> u8 {
        10
    }

    /// Enumerates cleanable developer caches and Xcode archives inside allowed roots.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let mut candidates = Vec::new();
        for &(rel_root, default_selected) in DEV_JUNK_ROOTS {
            check_cancelled(ctx)?;
            let root = ctx.home_dir.join(rel_root);
            let mut found = collect_direct_children(&root, ctx, |_name, path, meta| {
                if meta.file_type().is_symlink() && is_escaping_symlink(path, &root) {
                    return None;
                }
                Some((Confidence::High, default_selected))
            })?;
            candidates.append(&mut found);
        }

        measure_candidates(self.id(), candidates, ctx)
    }
}
