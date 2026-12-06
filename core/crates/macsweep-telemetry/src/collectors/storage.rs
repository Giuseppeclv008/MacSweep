//! BSD `statvfs("/")` root volume capacity collector.

use macsweep_domain::models::{StorageMetrics, TelemetrySnapshot};
use macsweep_domain::ports::TelemetryCollector;

/// Collects total, free, and non-root-available byte capacity of the `/` volume.
#[derive(Debug, Default, Clone, Copy)]
pub struct StatvfsStorageCollector;

impl TelemetryCollector for StatvfsStorageCollector {
    /// Returns the collector identifier (`"storage"`).
    fn id(&self) -> &'static str {
        "statvfs_storage"
    }

    /// Marks storage telemetry collection as lightweight for background polling.
    fn is_lightweight(&self) -> bool {
        true
    }

    /// Populates `out.storage` with root volume capacity and available free space.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        // SAFETY: `statvfs` is plain C POD fields; all-zero initialization is valid.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `"/"` is a static NUL-terminated C string and `&mut stat` is valid.
        let rc = unsafe { libc::statvfs(c"/".as_ptr(), &mut stat) };
        if rc == 0 {
            out.storage = storage_from_statvfs(
                stat.f_bsize as u64,
                stat.f_frsize as u64,
                stat.f_blocks as u64,
                stat.f_bfree as u64,
                stat.f_bavail as u64,
            );
        }
    }
}

/// Converts `statvfs` block counts and fragment size into normalized storage totals.
pub(crate) fn storage_from_statvfs(
    bsize: u64,
    frsize: u64,
    blocks: u64,
    bfree: u64,
    bavail: u64,
) -> StorageMetrics {
    // Per POSIX/macOS `<sys/statvfs.h>`, `f_blocks`, `f_bfree`, and `f_bavail` are
    // expressed in units of `f_frsize` (falling back to `f_bsize` only if 0).
    let unit = if frsize > 0 { frsize } else { bsize };
    let total_bytes = blocks.saturating_mul(unit);
    let free_bytes = bfree.min(blocks).saturating_mul(unit);
    let available_bytes = bavail.min(blocks).saturating_mul(unit);

    StorageMetrics {
        total_bytes,
        free_bytes,
        available_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::storage_from_statvfs;

    #[test]
    fn uses_frsize_rather_than_io_bsize() {
        // Typical APFS values: f_bsize=1 MiB, f_frsize=4 KiB.
        let metrics = storage_from_statvfs(1_048_576, 4_096, 1_000_000, 400_000, 350_000);
        assert_eq!(metrics.total_bytes, 4_096_000_000);
        assert_eq!(metrics.free_bytes, 1_638_400_000);
        assert_eq!(metrics.available_bytes, 1_433_600_000);
    }

    #[test]
    fn falls_back_to_bsize_when_frsize_is_zero() {
        let metrics = storage_from_statvfs(4_096, 0, 100, 60, 50);
        assert_eq!(metrics.total_bytes, 409_600);
        assert_eq!(metrics.free_bytes, 245_760);
        assert_eq!(metrics.available_bytes, 204_800);
    }
}
