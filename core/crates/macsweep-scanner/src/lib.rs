//! Bounded parallel filesystem junk discovery rules for MacSweep.

pub mod rules;
pub mod walker;

use macsweep_domain::ports::JunkRule;

pub use rules::{
    AppLeftoversRule, DevJunkRule, LargeAndOldFilesRule, UserCachesRule, UserLogsRule,
    UserTrashRule,
};
pub use walker::build_scan_pool;

/// Returns the default ordered set of MacSweep junk discovery rules.
pub fn default_junk_rules() -> Vec<Box<dyn JunkRule>> {
    vec![
        Box::new(DevJunkRule),
        Box::new(UserCachesRule),
        Box::new(UserLogsRule),
        Box::new(AppLeftoversRule),
        Box::new(LargeAndOldFilesRule),
        Box::new(UserTrashRule),
    ]
}
