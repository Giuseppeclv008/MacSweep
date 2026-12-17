//! Mach `host_processor_info` aggregate CPU utilization and system uptime collector.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use macsweep_domain::models::TelemetrySnapshot;
use macsweep_domain::ports::TelemetryCollector;

use super::cf::{mach_task_self_port, MachHostPort};
use super::memory::sysctl_read;

const CPU_EMA_ALPHA: f32 = 0.45;

#[derive(Debug, Default, Clone, Copy)]
struct CpuSamplerState {
    prev_ticks: Option<[u64; 4]>,
    smoothed: Option<(f32, f32, f32)>,
}

struct ProcessorInfoGuard {
    ptr: libc::processor_info_array_t,
    len: libc::mach_msg_type_number_t,
}

impl Drop for ProcessorInfoGuard {
    /// Deallocates the `vm_allocate`d processor tick array returned by `host_processor_info`.
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            let byte_len = (self.len as libc::vm_size_t)
                .saturating_mul(std::mem::size_of::<libc::integer_t>() as libc::vm_size_t);
            // SAFETY: `self.ptr` and `byte_len` were allocated by `host_processor_info`
            // in our task's address space and must be released with `vm_deallocate`.
            unsafe {
                libc::vm_deallocate(
                    mach_task_self_port(),
                    self.ptr as libc::vm_address_t,
                    byte_len,
                );
            }
        }
    }
}

/// Collects aggregate user/system/total CPU utilization and system uptime.
#[derive(Debug, Default)]
pub struct MachCpuCollector {
    state: Mutex<CpuSamplerState>,
}

impl MachCpuCollector {
    /// Creates a new stateful CPU delta collector.
    pub fn new() -> Self {
        Self::default()
    }
}

impl TelemetryCollector for MachCpuCollector {
    /// Returns `"mach_cpu"`.
    fn id(&self) -> &'static str {
        "mach_cpu"
    }

    /// Returns `true` so CPU utilization updates during minimal polling.
    fn is_lightweight(&self) -> bool {
        true
    }

    /// Samples system uptime and Mach CPU ticks, applying lightweight EMA smoothing relative to the prior snapshot.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        out.cpu.uptime_seconds = read_system_uptime_seconds();

        let Some(curr) = read_cpu_ticks() else {
            return;
        };

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (total_pct, user_pct, system_pct) = match guard.prev_ticks {
            Some(prev) => {
                let raw = compute_cpu_delta(prev, curr);
                let smoothed = smooth_cpu_sample(guard.smoothed, raw, CPU_EMA_ALPHA);
                guard.smoothed = Some(smoothed);
                smoothed
            }
            None => (0.0, 0.0, 0.0),
        };
        guard.prev_ticks = Some(curr);

        out.cpu.total_pct = total_pct;
        out.cpu.user_pct = user_pct;
        out.cpu.system_pct = system_pct;
    }
}

/// Queries per-core CPU load ticks from `host_processor_info` and sums them across cores.
fn read_cpu_ticks() -> Option<[u64; 4]> {
    let host = MachHostPort::acquire();
    let mut cpu_count: libc::natural_t = 0;
    let mut cpu_info: libc::processor_info_array_t = std::ptr::null_mut();
    let mut info_len: libc::mach_msg_type_number_t = 0;

    // SAFETY: `host.0` is a valid Mach host port; out-pointers are valid stack locations.
    let kr = unsafe {
        libc::host_processor_info(
            host.0,
            libc::PROCESSOR_CPU_LOAD_INFO,
            &mut cpu_count,
            &mut cpu_info,
            &mut info_len,
        )
    };
    if kr != libc::KERN_SUCCESS || cpu_info.is_null() || cpu_count == 0 {
        return None;
    }

    let _vm_guard = ProcessorInfoGuard {
        ptr: cpu_info,
        len: info_len,
    };

    let total_elems = info_len as usize;
    // SAFETY: `host_processor_info` succeeded and returned `info_len` `integer_t` entries at `cpu_info`.
    let ticks = unsafe { std::slice::from_raw_parts(cpu_info, total_elems) };

    Some(accumulate_cpu_ticks(ticks, cpu_count as usize))
}

/// Sums `[user, system, idle, nice]` tick counts across `cpu_count` hardware threads.
pub(crate) fn accumulate_cpu_ticks(ticks: &[libc::integer_t], cpu_count: usize) -> [u64; 4] {
    let stride = libc::CPU_STATE_MAX as usize;
    let state_offsets = [
        libc::CPU_STATE_USER as usize,
        libc::CPU_STATE_SYSTEM as usize,
        libc::CPU_STATE_IDLE as usize,
        libc::CPU_STATE_NICE as usize,
    ];
    let mut totals = [0_u64; 4];
    for core in 0..cpu_count {
        let base = core.saturating_mul(stride);
        if base.saturating_add(stride) > ticks.len() {
            break;
        }
        for (slot, offset) in totals.iter_mut().zip(state_offsets) {
            // `host_processor_info` returns `processor_info_array_t` (`*mut i32`), while
            // `cpu_ticks` stores unsigned `natural_t` (`u32`) counts; convert via `u32`
            // so ticks > `i32::MAX` do not sign-extend when widened to `u64`.
            *slot = slot.saturating_add(u64::from(ticks[base + offset] as u32));
        }
    }
    totals
}

/// Computes clamped `(total_pct, user_pct, system_pct)` CPU utilization from two tick snapshots.
pub(crate) fn compute_cpu_delta(prev: [u64; 4], curr: [u64; 4]) -> (f32, f32, f32) {
    let du = curr[0].saturating_sub(prev[0]);
    let ds = curr[1].saturating_sub(prev[1]);
    let di = curr[2].saturating_sub(prev[2]);
    let dn = curr[3].saturating_sub(prev[3]);

    let total_ticks = du.saturating_add(ds).saturating_add(di).saturating_add(dn);
    if total_ticks == 0 {
        return (0.0, 0.0, 0.0);
    }

    let user_ticks = du.saturating_add(dn);
    let denom = total_ticks as f64;
    let user_pct = ((user_ticks as f64 / denom) * 100.0).clamp(0.0, 100.0) as f32;
    let system_pct = ((ds as f64 / denom) * 100.0).clamp(0.0, 100.0) as f32;
    let total_pct =
        (((user_ticks.saturating_add(ds)) as f64 / denom) * 100.0).clamp(0.0, 100.0) as f32;

    (total_pct, user_pct, system_pct)
}

/// Applies exponential moving-average smoothing to user and system CPU percentages, keeping total consistent.
pub(crate) fn smooth_cpu_sample(
    prev: Option<(f32, f32, f32)>,
    raw: (f32, f32, f32),
    alpha: f32,
) -> (f32, f32, f32) {
    let raw_user = if raw.1.is_finite() {
        raw.1.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let raw_sys = if raw.2.is_finite() {
        raw.2.clamp(0.0, 100.0)
    } else {
        0.0
    };

    match prev {
        Some((_, prev_user, prev_sys)) => {
            let a = if alpha.is_finite() {
                alpha.clamp(0.0, 1.0)
            } else {
                CPU_EMA_ALPHA
            };
            let user = (a * raw_user + (1.0 - a) * prev_user).clamp(0.0, 100.0);
            let system = (a * raw_sys + (1.0 - a) * prev_sys).clamp(0.0, 100.0);
            let total = (user + system).clamp(0.0, 100.0);
            (total, user, system)
        }
        None => {
            let total = (raw_user + raw_sys).clamp(0.0, 100.0);
            (total, raw_user, raw_sys)
        }
    }
}

/// Computes elapsed system uptime in seconds from a kernel boot epoch and current UNIX epoch seconds.
pub(crate) fn compute_uptime_seconds(boot_epoch_secs: i64, now_epoch_secs: u64) -> u64 {
    if boot_epoch_secs <= 0 {
        return 0;
    }
    now_epoch_secs.saturating_sub(boot_epoch_secs as u64)
}

/// Reads macOS `kern.boottime` via sysctl and returns elapsed system uptime in seconds.
fn read_system_uptime_seconds() -> u64 {
    let Some(boot_tv) = sysctl_read::<libc::timeval>(c"kern.boottime") else {
        return 0;
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    compute_uptime_seconds(boot_tv.tv_sec, now_secs)
}

#[cfg(test)]
mod tests {
    use super::{
        accumulate_cpu_ticks, compute_cpu_delta, compute_uptime_seconds, smooth_cpu_sample,
        CPU_EMA_ALPHA,
    };

    #[test]
    fn accumulates_ticks_above_i32_max_without_sign_extension() {
        let high_user = 0x8000_0001_u32;
        let high_idle = 0xFFFF_FFFE_u32;
        let ticks: [libc::integer_t; 8] = [
            high_user as libc::integer_t,
            100,
            high_idle as libc::integer_t,
            5,
            200,
            50,
            300,
            10,
        ];

        let totals = accumulate_cpu_ticks(&ticks, 2);
        assert_eq!(totals[0], u64::from(high_user) + 200);
        assert_eq!(totals[1], 150);
        assert_eq!(totals[2], u64::from(high_idle) + 300);
        assert_eq!(totals[3], 15);
    }

    #[test]
    fn computes_bounded_percentages_from_tick_deltas() {
        let prev = [100, 50, 850, 0];
        let curr = [125, 65, 910, 0]; // +25 user, +15 system, +60 idle => 100 total
        let (total, user, system) = compute_cpu_delta(prev, curr);
        assert!((user - 25.0).abs() < 0.01);
        assert!((system - 15.0).abs() < 0.01);
        assert!((total - 40.0).abs() < 0.01);
    }

    #[test]
    fn handles_zero_delta_and_nice_ticks_safely() {
        let ticks = [500, 200, 1000, 10];
        assert_eq!(compute_cpu_delta(ticks, ticks), (0.0, 0.0, 0.0));

        let next = [520, 220, 1050, 20]; // +20 user, +20 system, +50 idle, +10 nice => 100 total
        let (total, user, system) = compute_cpu_delta(ticks, next);
        assert!((user - 30.0).abs() < 0.01);
        assert!((system - 20.0).abs() < 0.01);
        assert!((total - 50.0).abs() < 0.01);
    }

    #[test]
    fn smooths_cpu_spikes_and_keeps_components_bounded() {
        let first = smooth_cpu_sample(None, (30.0, 20.0, 10.0), CPU_EMA_ALPHA);
        assert!((first.0 - 30.0).abs() < 0.001);
        assert!((first.1 - 20.0).abs() < 0.001);
        assert!((first.2 - 10.0).abs() < 0.001);

        let spike = smooth_cpu_sample(Some(first), (90.0, 70.0, 20.0), 0.5);
        assert!((spike.1 - 45.0).abs() < 0.001);
        assert!((spike.2 - 15.0).abs() < 0.001);
        assert!((spike.0 - 60.0).abs() < 0.001);

        let clamped = smooth_cpu_sample(Some((80.0, 60.0, 20.0)), (150.0, 120.0, 90.0), 1.0);
        assert_eq!(clamped.1, 100.0);
        assert_eq!(clamped.2, 90.0);
        assert_eq!(clamped.0, 100.0);
    }

    #[test]
    fn computes_uptime_seconds_safely() {
        assert_eq!(compute_uptime_seconds(1_700_000_000, 1_700_003_600), 3_600);
        assert_eq!(compute_uptime_seconds(1_700_005_000, 1_700_003_600), 0);
        assert_eq!(compute_uptime_seconds(-5, 1_700_003_600), 0);
        assert_eq!(compute_uptime_seconds(0, 1_700_003_600), 0);
    }
}
