//! BSD `getfsstat` external/removable mounted volumes collector.

use std::mem::size_of;
use std::path::Path;

use macsweep_domain::models::{ExternalVolume, TelemetrySnapshot};
use macsweep_domain::ports::TelemetryCollector;

use super::cf::cstr_from_fixed_buf;

/// From `<sys/mount.h>`: filesystem is marked `nobrowse` (not user-facing data).
const MNT_DONTBROWSE: u32 = 0x0010_0000;

const SYNTHETIC_FS_TYPES: &[&str] = &[
    "devfs",
    "autofs",
    "procfs",
    "fdesc",
    "volfs",
    "mtmfs",
    "nullfs",
    "unionfs",
    "synthetics",
];

/// Enumerates user-visible mounted volumes under `/Volumes/*`, excluding `/` and synthetic mounts.
#[derive(Debug, Default, Clone, Copy)]
pub struct ExternalVolumesCollector;

impl TelemetryCollector for ExternalVolumesCollector {
    /// Returns the collector identifier (`"volumes"`).
    fn id(&self) -> &'static str {
        "external_volumes"
    }

    /// Marks external volume enumeration as non-lightweight for periodic polling.
    fn is_lightweight(&self) -> bool {
        false
    }

    /// Populates `out.external_volumes` with mounted removable or external disks.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        out.external_volumes = enumerate_external_volumes();
    }
}

/// Queries mounted volumes via `getfsstat` and collects non-system external volumes.
fn enumerate_external_volumes() -> Vec<ExternalVolume> {
    // SAFETY: passing null buffer with size 0 queries the current mounted filesystem count.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return Vec::new();
    }

    let capacity = (count as usize).saturating_add(4);
    // SAFETY: `libc::statfs` is plain C POD fields where all-zero initialization is valid.
    let mut entries: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; capacity];
    let buf_bytes = match i32::try_from(capacity.saturating_mul(size_of::<libc::statfs>())) {
        Ok(bytes) => bytes,
        Err(_) => return Vec::new(),
    };

    // SAFETY: `entries` holds `buf_bytes` writable bytes for `statfs` structs.
    let actual = unsafe { libc::getfsstat(entries.as_mut_ptr(), buf_bytes, libc::MNT_NOWAIT) };
    if actual <= 0 {
        return Vec::new();
    }

    entries.truncate((actual as usize).min(entries.len()));

    let mut volumes = Vec::new();
    for fs in &entries {
        let mount_path = cstr_from_fixed_buf(&fs.f_mntonname);
        let fstype = cstr_from_fixed_buf(&fs.f_fstypename);
        let block_size = fs.f_bsize as u64;
        let total_bytes = fs.f_blocks.saturating_mul(block_size);

        if !should_include_volume(&mount_path, &fstype, fs.f_flags, total_bytes) {
            continue;
        }

        let free_bytes = fs.f_bavail.min(fs.f_blocks).saturating_mul(block_size);
        let name = Path::new(&mount_path)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&mount_path)
            .to_string();

        volumes.push(ExternalVolume {
            name,
            mount_path,
            total_bytes,
            free_bytes,
        });
    }

    volumes.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.mount_path.cmp(&b.mount_path))
    });
    volumes
}

/// Filters mounted filesystems to exclude system, virtual, and non-user-facing mounts.
pub(crate) fn should_include_volume(
    mount_path: &str,
    fstype: &str,
    flags: u32,
    total_bytes: u64,
) -> bool {
    if mount_path == "/" || !mount_path.starts_with("/Volumes/") || mount_path == "/Volumes/" {
        return false;
    }
    if total_bytes == 0 {
        return false;
    }
    if (flags & MNT_DONTBROWSE) != 0 {
        return false;
    }
    let fs_lower = fstype.to_ascii_lowercase();
    !SYNTHETIC_FS_TYPES.contains(&fs_lower.as_str())
}

#[cfg(test)]
mod tests {
    use super::{should_include_volume, MNT_DONTBROWSE};

    #[test]
    fn excludes_root_nobrowse_and_synthetic_mounts() {
        assert!(!should_include_volume("/", "apfs", 0, 500_000_000_000));
        assert!(!should_include_volume(
            "/System/Volumes/Data",
            "apfs",
            MNT_DONTBROWSE,
            500_000_000_000
        ));
        assert!(!should_include_volume(
            "/Volumes/Recovery",
            "apfs",
            MNT_DONTBROWSE,
            500_000_000_000
        ));
        assert!(!should_include_volume("/Volumes/dev", "devfs", 0, 1_024));
        assert!(!should_include_volume("/Volumes/auto", "autofs", 0, 1_024));
        assert!(!should_include_volume("/Volumes/Empty", "exfat", 0, 0));
    }

    #[test]
    fn includes_real_user_visible_external_volumes() {
        assert!(should_include_volume(
            "/Volumes/MyPassport",
            "exfat",
            0,
            1_000_000_000_000
        ));
        assert!(should_include_volume(
            "/Volumes/MacBackup",
            "apfs",
            0,
            2_000_000_000_000
        ));
    }
}
