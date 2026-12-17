//! Concrete [`macsweep_domain::ports::JunkRule`] implementations.

pub mod app_leftovers;
pub mod dev_junk;
pub mod installers_updaters;
pub mod large_old;
pub mod project_artifacts;
pub mod user_caches;
pub mod user_logs;
pub mod user_trash;

pub use app_leftovers::AppLeftoversRule;
pub use dev_junk::DevJunkRule;
pub use installers_updaters::InstallersAndUpdatersRule;
pub use large_old::LargeAndOldFilesRule;
pub use project_artifacts::ProjectBuildArtifactsRule;
pub use user_caches::UserCachesRule;
pub use user_logs::UserLogsRule;
pub use user_trash::UserTrashRule;
