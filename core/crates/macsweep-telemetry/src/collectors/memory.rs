//! Mach VM statistics and BSD sysctl memory/swap/pressure collector.

use std::ffi::CStr;
use std::mem::{offset_of, size_of};

use macsweep_domain::models::{MemoryMetrics, MemoryPressure, TelemetrySnapshot};
use macsweep_domain::ports::TelemetryCollector;

use super::cf::MachHostPort;

const PRESSURE_WARNING_BIT: i32 = 0x02;
const PRESSURE_CRITICAL_BIT: i32 = 0x04;

/// Collects physical memory, virtual memory breakdown, swap usage, and pressure level.
#[derive(Debug, Default, Clone, Copy)]
pub struct MachMemoryCollector;

impl TelemetryCollector for MachMemoryCollector {
    /// Returns `"mach_memory"`.
    fn id(&self) -> &'static str {
        "mach_memory"
    }

    /// Returns `true` so RAM/swap metrics update during minimal polling.
    fn is_lightweight(&self) -> bool {
        true
    }

    /// Collects Mach VM page counts, sysctl swap usage, and virtual memory pressure into `out`.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        let total_bytes = sysctl_read::<u64>(c"hw.memsize").unwrap_or(0);
        let host = MachHostPort::acquire();
        let page_size = query_page_size(host.0)
            .or_else(|| sysctl_read::<u64>(c"hw.pagesize"))
            .unwrap_or(16_384);
        let vm = query_vm_statistics64(host.0);
        let pressure_level =
            sysctl_read::<i32>(c"kern.memorystatus_vm_pressure_level").unwrap_or(1);
        let swap = sysctl_read::<libc::xsw_usage>(c"vm.swapusage");

        let (free_pages, active_pages, inactive_pages, wired_pages, compressed_pages) = match vm {
            Some(stat) => (
                stat.free_count as u64,
                stat.active_count as u64,
                stat.inactive_count as u64,
                stat.wire_count as u64,
                stat.compressor_page_count as u64,
            ),
            None => (0, 0, 0, 0, 0),
        };

        let (swap_used, swap_total) = match swap {
            Some(xsw) => (xsw.xsu_used, xsw.xsu_total),
            None => (0, 0),
        };

        out.memory = compute_memory_metrics(
            total_bytes,
            page_size,
            free_pages,
            active_pages,
            inactive_pages,
            wired_pages,
            compressed_pages,
            swap_used,
            swap_total,
            pressure_level,
        );
    }
}

/// Reads a fixed-size `Copy` value for sysctl MIB `name` via `sysctlbyname`.
fn sysctl_read<T: Copy>(name: &CStr) -> Option<T> {
    let mut val = std::mem::MaybeUninit::<T>::zeroed();
    let mut size = size_of::<T>();
    // SAFETY: `name` is a valid NUL-terminated C string; `val` holds `size` writable bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            val.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && size == size_of::<T>() {
        // SAFETY: `sysctlbyname` succeeded and wrote the full `T` value.
        Some(unsafe { val.assume_init() })
    } else {
        None
    }
}

/// Queries the active kernel VM page size via `host_page_size`.
fn query_page_size(host: libc::mach_port_t) -> Option<u64> {
    extern "C" {
        /// Queries the Mach kernel virtual-memory page size for `host`.
        fn host_page_size(
            host: libc::host_t,
            out_page_size: *mut libc::vm_size_t,
        ) -> libc::kern_return_t;
    }
    let mut page_size: libc::vm_size_t = 0;
    // SAFETY: `host` is a valid Mach host port and `page_size` is a valid out-pointer.
    let kr = unsafe { host_page_size(host, &mut page_size) };
    if kr == libc::KERN_SUCCESS && page_size > 0 {
        Some(page_size as u64)
    } else {
        None
    }
}

/// Queries 64-bit Mach VM page statistics with fallback to rev2 structure count.
fn query_vm_statistics64(host: libc::mach_port_t) -> Option<libc::vm_statistics64> {
    // Try full `libc::HOST_VM_INFO64_COUNT` first, falling back to the rev2 field boundary
    // in case an older macOS kernel reports a smaller `HOST_VM_INFO64_LATEST_COUNT`.
    let rev2_count = (offset_of!(libc::vm_statistics64, total_tag_storage_pages)
        / size_of::<libc::integer_t>()) as libc::mach_msg_type_number_t;

    for initial_count in [libc::HOST_VM_INFO64_COUNT, rev2_count] {
        // SAFETY: `vm_statistics64` is plain C integers/counters where all-zero is valid.
        let mut stat: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
        let mut count = initial_count;
        // SAFETY: `host` is a valid host port; `stat` has capacity for `initial_count` `integer_t`s.
        let kr = unsafe {
            libc::host_statistics64(
                host,
                libc::HOST_VM_INFO64,
                (&mut stat as *mut libc::vm_statistics64).cast::<libc::integer_t>(),
                &mut count,
            )
        };
        if kr == libc::KERN_SUCCESS {
            return Some(stat);
        }
    }

    None
}

/// Maps macOS `kern.memorystatus_vm_pressure_level` bitmask values to [`MemoryPressure`].
pub(crate) fn map_memory_pressure(level: i32) -> MemoryPressure {
    if (level & PRESSURE_CRITICAL_BIT) != 0 {
        MemoryPressure::Critical
    } else if (level & PRESSURE_WARNING_BIT) != 0 {
        MemoryPressure::Warning
    } else {
        MemoryPressure::Normal
    }
}

/// Computes bounded memory, compressed, available, and swap byte totals from raw Mach counters.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_memory_metrics(
    total_bytes: u64,
    page_size: u64,
    free_pages: u64,
    active_pages: u64,
    inactive_pages: u64,
    wired_pages: u64,
    compressed_pages: u64,
    swap_used_bytes: u64,
    swap_total_bytes: u64,
    pressure_level: i32,
) -> MemoryMetrics {
    let available_bytes = free_pages
        .saturating_add(inactive_pages)
        .saturating_mul(page_size)
        .min(total_bytes);
    let active_bytes = active_pages.saturating_mul(page_size).min(total_bytes);
    let wired_bytes = wired_pages.saturating_mul(page_size).min(total_bytes);
    let compressed_bytes = compressed_pages.saturating_mul(page_size).min(total_bytes);

    MemoryMetrics {
        total_bytes,
        available_bytes,
        active_bytes,
        wired_bytes,
        compressed_bytes,
        swap_used_bytes: swap_used_bytes.min(swap_total_bytes),
        swap_total_bytes,
        pressure: map_memory_pressure(pressure_level),
    }
}

#[cfg(test)]
mod tests {
    use super::{compute_memory_metrics, map_memory_pressure};
    use macsweep_domain::models::MemoryPressure;

    #[test]
    fn maps_darwin_pressure_levels() {
        assert_eq!(map_memory_pressure(1), MemoryPressure::Normal);
        assert_eq!(map_memory_pressure(2), MemoryPressure::Warning);
        assert_eq!(map_memory_pressure(4), MemoryPressure::Critical);
        assert_eq!(map_memory_pressure(0), MemoryPressure::Normal);
    }

    #[test]
    fn computes_bounded_byte_metrics() {
        let total = 16_u64 * 1024 * 1024 * 1024;
        let metrics = compute_memory_metrics(
            total,
            16_384,
            100_000,
            300_000,
            200_000,
            150_000,
            50_000,
            1_024 * 1_024 * 1_024,
            4_u64 * 1024 * 1024 * 1024,
            2,
        );
        assert_eq!(metrics.total_bytes, total);
        assert_eq!(metrics.available_bytes, 300_000 * 16_384);
        assert_eq!(metrics.active_bytes, 300_000 * 16_384);
        assert_eq!(metrics.wired_bytes, 150_000 * 16_384);
        assert_eq!(metrics.compressed_bytes, 50_000 * 16_384);
        assert_eq!(metrics.pressure, MemoryPressure::Warning);
        assert!(metrics.swap_used_bytes <= metrics.swap_total_bytes);
    }
}
