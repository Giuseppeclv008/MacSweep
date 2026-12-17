//! Bounded parallel filesystem junk discovery rules for MacSweep.

pub mod duplicates;
pub mod rules;
pub mod walker;

use macsweep_domain::ports::JunkRule;

pub use duplicates::scan_duplicates;

pub use rules::{
    AppLeftoversRule, DevJunkRule, InstallersAndUpdatersRule, LargeAndOldFilesRule,
    ProjectBuildArtifactsRule, UserCachesRule, UserLogsRule, UserTrashRule,
};
pub use walker::build_scan_pool;

/// Returns the default ordered set of MacSweep junk discovery rules.
pub fn default_junk_rules() -> Vec<Box<dyn JunkRule>> {
    vec![
        Box::new(DevJunkRule),
        Box::new(ProjectBuildArtifactsRule::default()),
        Box::new(UserCachesRule),
        Box::new(UserLogsRule),
        Box::new(InstallersAndUpdatersRule),
        Box::new(AppLeftoversRule),
        Box::new(LargeAndOldFilesRule),
        Box::new(UserTrashRule),
    ]
}
