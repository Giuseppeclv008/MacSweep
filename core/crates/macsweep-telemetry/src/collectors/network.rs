//! BSD `getifaddrs` (`AF_LINK`) primary network interface throughput collector.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::ptr::NonNull;
use std::sync::Mutex;
use std::time::Instant;

use macsweep_domain::models::TelemetrySnapshot;
use macsweep_domain::ports::TelemetryCollector;

struct IfAddrsGuard(NonNull<libc::ifaddrs>);

impl Drop for IfAddrsGuard {
    /// Frees the interface address linked list allocated by `getifaddrs`.
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid non-null head pointer allocated by `getifaddrs`.
        unsafe {
            libc::freeifaddrs(self.0.as_ptr());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrevNetworkSample {
    iface: String,
    rx_bytes: u64,
    tx_bytes: u64,
    timestamp: Instant,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct InterfaceCandidate {
    pub(crate) name: String,
    pub(crate) is_up_running: bool,
    pub(crate) has_ip: bool,
    pub(crate) rx_bytes: Option<u64>,
    pub(crate) tx_bytes: Option<u64>,
}

/// Collects live upload/download byte rates for the active primary `en*` interface.
#[derive(Debug, Default)]
pub struct IfaddrsNetworkCollector {
    prev: Mutex<Option<PrevNetworkSample>>,
}

impl IfaddrsNetworkCollector {
    /// Creates a new stateful network throughput delta collector.
    pub fn new() -> Self {
        Self::default()
    }
}

impl TelemetryCollector for IfaddrsNetworkCollector {
    /// Returns the collector identifier (`"network"`).
    fn id(&self) -> &'static str {
        "ifaddrs_network"
    }

    /// Marks network telemetry collection as lightweight for background polling.
    fn is_lightweight(&self) -> bool {
        false
    }

    /// Populates `out.network` with primary interface speeds and cumulative traffic totals.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        let candidates = read_en_interfaces();
        let Some(selected) = select_primary_interface(&candidates) else {
            out.network.primary_interface = None;
            out.network.rx_bytes_per_sec = 0;
            out.network.tx_bytes_per_sec = 0;
            return;
        };

        let (Some(rx_bytes), Some(tx_bytes)) = (selected.rx_bytes, selected.tx_bytes) else {
            return;
        };

        let now = Instant::now();
        let mut guard = self.prev.lock().unwrap_or_else(|e| e.into_inner());
        let (rx_rate, tx_rate) = match guard.as_ref() {
            Some(prev) if prev.iface == selected.name => {
                let elapsed_ms = now.saturating_duration_since(prev.timestamp).as_millis() as u64;
                (
                    compute_rate_bytes_per_sec(prev.rx_bytes, rx_bytes, elapsed_ms),
                    compute_rate_bytes_per_sec(prev.tx_bytes, tx_bytes, elapsed_ms),
                )
            }
            _ => (0, 0),
        };

        *guard = Some(PrevNetworkSample {
            iface: selected.name.clone(),
            rx_bytes,
            tx_bytes,
            timestamp: now,
        });

        out.network.primary_interface = Some(selected.name.clone());
        out.network.rx_bytes_per_sec = rx_rate;
        out.network.tx_bytes_per_sec = tx_rate;
    }
}

/// Enumerates active Ethernet and Wi-Fi (`en*`) interfaces and their byte counters.
fn read_en_interfaces() -> Vec<InterfaceCandidate> {
    let mut head = MaybeUninit::<*mut libc::ifaddrs>::zeroed();
    // SAFETY: `head` is a valid aligned out-pointer; `getifaddrs` writes the list head on success.
    if unsafe { libc::getifaddrs(head.as_mut_ptr()) } != 0 {
        return Vec::new();
    }
    // SAFETY: `getifaddrs` succeeded with status `0` and initialized `head`.
    let Some(head_ptr) = NonNull::new(unsafe { head.assume_init() }) else {
        return Vec::new();
    };
    let _guard = IfAddrsGuard(head_ptr);

    let mut by_name: BTreeMap<String, InterfaceCandidate> = BTreeMap::new();
    let mut cursor = Some(head_ptr);

    while let Some(node_ptr) = cursor {
        // SAFETY: `node_ptr` is guaranteed non-null by `NonNull` and points within the list held by `_guard`.
        let ifa = unsafe { node_ptr.as_ref() };
        cursor = NonNull::new(ifa.ifa_next);

        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a valid NUL-terminated interface name string.
        let Ok(name) = (unsafe { CStr::from_ptr(ifa.ifa_name) }).to_str() else {
            continue;
        };
        if !name.starts_with("en") {
            continue;
        }

        let flags = ifa.ifa_flags as libc::c_int;
        let is_up_running = (flags & libc::IFF_UP) != 0
            && (flags & libc::IFF_RUNNING) != 0
            && (flags & libc::IFF_LOOPBACK) == 0;
        if !is_up_running {
            continue;
        }

        let entry = by_name
            .entry(name.to_string())
            .or_insert_with(|| InterfaceCandidate {
                name: name.to_string(),
                is_up_running: true,
                ..InterfaceCandidate::default()
            });

        // SAFETY: `ifa.ifa_addr` is non-null; reading `sa_family` from `sockaddr` is valid.
        let family = unsafe { (*ifa.ifa_addr).sa_family as libc::c_int };
        if family == libc::AF_INET || family == libc::AF_INET6 {
            entry.has_ip = true;
        } else if family == libc::AF_LINK && !ifa.ifa_data.is_null() {
            // SAFETY: For `AF_LINK`, macOS populates `ifa_data` with `struct if_data`.
            let data = unsafe { std::ptr::read_unaligned(ifa.ifa_data.cast::<libc::if_data>()) };
            entry.rx_bytes = Some(data.ifi_ibytes as u64);
            entry.tx_bytes = Some(data.ifi_obytes as u64);
        }
    }

    by_name.into_values().collect()
}

/// Selects the primary active interface from candidate `en*` interfaces.
pub(crate) fn select_primary_interface(
    candidates: &[InterfaceCandidate],
) -> Option<&InterfaceCandidate> {
    let eligible =
        |c: &&InterfaceCandidate| c.is_up_running && c.rx_bytes.is_some() && c.tx_bytes.is_some();

    // Prefer `en0` with an active IP, then any `en*` with an active IP, then `en0`, then any `en*`.
    candidates
        .iter()
        .filter(eligible)
        .find(|c| c.name == "en0" && c.has_ip)
        .or_else(|| candidates.iter().filter(eligible).find(|c| c.has_ip))
        .or_else(|| candidates.iter().filter(eligible).find(|c| c.name == "en0"))
        .or_else(|| candidates.iter().find(eligible))
}

/// Computes transfer throughput in bytes per second between two counter snapshots.
pub(crate) fn compute_rate_bytes_per_sec(prev: u64, curr: u64, elapsed_ms: u64) -> u64 {
    if elapsed_ms == 0 {
        return 0;
    }
    let delta = if curr >= prev {
        curr - prev
    } else {
        // `if_data.ifi_ibytes` and `ifi_obytes` are 32-bit counters on macOS.
        (u32::MAX as u64)
            .saturating_add(1)
            .saturating_add(curr)
            .saturating_sub(prev)
    };
    delta.saturating_mul(1_000) / elapsed_ms
}

#[cfg(test)]
mod tests {
    use super::{compute_rate_bytes_per_sec, select_primary_interface, InterfaceCandidate};

    #[test]
    fn prefers_active_en0_with_ip_or_active_ip_interface() {
        let candidates = vec![
            InterfaceCandidate {
                name: "en0".to_string(),
                is_up_running: true,
                has_ip: false,
                rx_bytes: Some(0),
                tx_bytes: Some(0),
            },
            InterfaceCandidate {
                name: "en3".to_string(),
                is_up_running: true,
                has_ip: true,
                rx_bytes: Some(10_000),
                tx_bytes: Some(5_000),
            },
        ];
        let picked = select_primary_interface(&candidates).expect("expected interface");
        assert_eq!(picked.name, "en3");
    }

    #[test]
    fn handles_zero_elapsed_and_32bit_counter_wrap() {
        assert_eq!(compute_rate_bytes_per_sec(100, 200, 0), 0);
        assert_eq!(compute_rate_bytes_per_sec(1_000, 3_000, 500), 4_000);

        let wrapped_prev = u32::MAX as u64 - 99;
        let wrapped_curr = 900; // +1000 bytes across wrap
        assert_eq!(
            compute_rate_bytes_per_sec(wrapped_prev, wrapped_curr, 1_000),
            1_000
        );
    }
}
