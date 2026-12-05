//! Concrete [`macsweep_domain::ports::JunkRule`] implementations.

pub mod app_leftovers;
pub mod dev_junk;
pub mod large_old;
pub mod user_caches;
pub mod user_logs;
pub mod user_trash;

pub use app_leftovers::AppLeftoversRule;
pub use dev_junk::DevJunkRule;
pub use large_old::LargeAndOldFilesRule;
pub use user_caches::UserCachesRule;
pub use user_logs::UserLogsRule;
pub use user_trash::UserTrashRule;
