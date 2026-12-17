//! `UserCachesRule` — per-application user caches under `~/Library/Caches`.

use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;

use crate::walker::{
    check_cancelled, collect_direct_children, is_escaping_symlink, is_macsweep_entry,
    measure_candidates,
};

/// Discovers `~/Library/Caches/*` entries while excluding MacSweep's own caches,
/// `DevJunk`-owned directories (`Homebrew`, `pip`), `InstallersAndUpdatersRule`-owned
/// `*-updater` folders, and protected Apple container symlinks.
#[derive(Debug, Default, Clone, Copy)]
pub struct UserCachesRule;

impl JunkRule for UserCachesRule {
    /// Returns the rule identifier (`"user_caches"`).
    fn id(&self) -> &'static str {
        "user_caches"
    }

    /// Returns [`JunkCategory::UserCaches`].
    fn category(&self) -> JunkCategory {
        JunkCategory::UserCaches
    }

    /// Returns priority `20`.
    fn priority(&self) -> u8 {
        20
    }

    /// Scans `~/Library/Caches` while excluding MacSweep, `DevJunk`-owned roots, and Apple container symlinks.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let caches_root = ctx.home_dir.join("Library/Caches");
        let candidates = collect_direct_children(&caches_root, ctx, |name, path, meta| {
            if is_macsweep_entry(name) || is_dev_junk_cache(name) || is_updater_cache(name) {
                return None;
            }
            if meta.file_type().is_symlink()
                && (name.to_ascii_lowercase().starts_with("com.apple.")
                    || is_escaping_symlink(path, &caches_root))
            {
                return None;
            }
            Some((Confidence::High, true))
        })?;

        measure_candidates(self.id(), candidates, ctx)
    }
}

/// Returns `true` for package caches owned by `DevJunkRule` (`Homebrew`, `pip`).
fn is_dev_junk_cache(name: &str) -> bool {
    name == "Homebrew" || name == "pip"
}

/// Returns `true` for updater staging caches owned by `InstallersAndUpdatersRule`.
fn is_updater_cache(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with("-updater")
}
