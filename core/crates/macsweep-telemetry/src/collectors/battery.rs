//! IOKit Power Sources and `AppleSmartBattery` IORegistry telemetry collector.

use std::ffi::c_void;

use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::TCFType;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef, CFMutableDictionaryRef};
use core_foundation_sys::base::{kCFAllocatorDefault, CFTypeRef};
use macsweep_domain::models::{BatteryMetrics, BatteryState, TelemetrySnapshot};
use macsweep_domain::ports::TelemetryCollector;

use super::cf::{
    dict_get_bool, dict_get_dict, dict_get_i64, dict_get_string, kIOMainPortDefault,
    IOIteratorNext, IORegistryEntryCreateCFProperties, IOServiceGetMatchingServices,
    IOServiceMatching, OwnedCfRef, OwnedIoObject,
};

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    /// Captures a snapshot of power-source information from `IOKit`.
    fn IOPSCopyPowerSourcesInfo() -> CFTypeRef;
    /// Returns an array of power-source handles from an `IOPSCopyPowerSourcesInfo` blob.
    fn IOPSCopyPowerSourcesList(blob: CFTypeRef) -> CFArrayRef;
    /// Retrieves the property dictionary describing a specific power source.
    fn IOPSGetPowerSourceDescription(blob: CFTypeRef, ps: CFTypeRef) -> CFDictionaryRef;
}

#[derive(Debug, Default)]
struct IopsData {
    present: bool,
    charge_pct: f32,
    state: BatteryState,
    time_remaining_mins: Option<u32>,
}

#[derive(Debug, Default)]
struct SmartBatteryData {
    installed: Option<bool>,
    cycle_count: Option<u32>,
    design_capacity: Option<i64>,
    raw_max_capacity: Option<i64>,
    amperage_ma: Option<i64>,
    voltage_mv: Option<i64>,
}

/// Collects internal battery charge, state, health, cycles, and live power draw.
///
/// Gracefully sets `out.battery = None` on desktop Macs without an internal battery.
#[derive(Debug, Default, Clone, Copy)]
pub struct IoKitBatteryCollector;

impl TelemetryCollector for IoKitBatteryCollector {
    /// Returns `"iokit_battery"`.
    fn id(&self) -> &'static str {
        "iokit_battery"
    }

    /// Returns `true` so battery status updates during background minimal polling.
    fn is_lightweight(&self) -> bool {
        true
    }

    /// Collects internal battery metrics from IOPS and `AppleSmartBattery` into `out`.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        let iops = read_iops_internal_battery();
        let smart = read_smart_battery_registry();
        out.battery = build_battery_metrics(iops, smart);
    }
}

/// Reads internal battery state and charge percentage via `IOPSCopyPowerSourcesInfo`.
fn read_iops_internal_battery() -> Option<IopsData> {
    // SAFETY: `IOPSCopyPowerSourcesInfo` returns an owned `CFTypeRef` or null.
    let blob_raw = unsafe { IOPSCopyPowerSourcesInfo() };
    if blob_raw.is_null() {
        return None;
    }
    let blob = OwnedCfRef(blob_raw);

    // SAFETY: `blob.0` is a valid non-null power sources info blob.
    let list_raw = unsafe { IOPSCopyPowerSourcesList(blob.0) };
    if list_raw.is_null() {
        return None;
    }
    // SAFETY: `list_raw` is non-null and follows Create/Copy rule from `IOPSCopyPowerSourcesList`.
    let list: CFArray<*const c_void> = unsafe { TCFType::wrap_under_create_rule(list_raw) };

    for ps in list.iter() {
        if ps.is_null() {
            continue;
        }
        // SAFETY: `blob.0` and `*ps` are valid; returned dictionary follows Get rule.
        let desc_raw = unsafe { IOPSGetPowerSourceDescription(blob.0, *ps) };
        if desc_raw.is_null() {
            continue;
        }
        // SAFETY: `desc_raw` is non-null and borrowed from `blob`.
        let dict: CFDictionary<*const c_void, *const c_void> =
            unsafe { TCFType::wrap_under_get_rule(desc_raw) };

        let ps_type = dict_get_string(&dict, "Type");
        let current = dict_get_i64(&dict, "Current Capacity");
        let is_internal = match ps_type.as_deref() {
            Some("InternalBattery") => true,
            Some(_) => false,
            None => current.is_some(),
        };
        if !is_internal {
            continue;
        }

        let present = dict_get_bool(&dict, "Is Present").unwrap_or(true);
        if !present {
            continue;
        }

        let max_cap = dict_get_i64(&dict, "Max Capacity").unwrap_or(100);
        let curr_cap = current.unwrap_or(0);
        let charge_pct = if max_cap > 0 {
            ((curr_cap as f64 / max_cap as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };

        let is_charging = dict_get_bool(&dict, "Is Charging");
        let is_charged = dict_get_bool(&dict, "Is Charged");
        let power_source_state = dict_get_string(&dict, "Power Source State");
        let state = parse_battery_state(is_charging, is_charged, power_source_state.as_deref());

        let raw_time = match state {
            BatteryState::Charging => dict_get_i64(&dict, "Time to Full Charge"),
            BatteryState::Discharging => dict_get_i64(&dict, "Time to Empty"),
            _ => None,
        };
        let time_remaining_mins = raw_time.and_then(|mins| u32::try_from(mins).ok());

        return Some(IopsData {
            present,
            charge_pct,
            state,
            time_remaining_mins,
        });
    }

    None
}

/// Reads cycle count, design/max capacity, and power draw from `AppleSmartBattery`.
fn read_smart_battery_registry() -> Option<SmartBatteryData> {
    // SAFETY: `"AppleSmartBattery"` is a static NUL-terminated class name; `IOServiceMatching`
    // returns a retained matching dictionary whose reference is consumed by `IOServiceGetMatchingServices`.
    let matching = unsafe { IOServiceMatching(c"AppleSmartBattery".as_ptr()) };
    if matching.is_null() {
        return None;
    }

    let mut iter_raw = 0;
    // SAFETY: `kIOMainPortDefault` is valid; `matching` ownership transfers to `IOServiceGetMatchingServices`.
    let kr =
        unsafe { IOServiceGetMatchingServices(kIOMainPortDefault, matching.cast(), &mut iter_raw) };
    if kr != libc::KERN_SUCCESS || iter_raw == 0 {
        return None;
    }
    let iter = OwnedIoObject(iter_raw);

    // SAFETY: `iter.0` is a valid IOKit service iterator.
    let service_raw = unsafe { IOIteratorNext(iter.0) };
    if service_raw == 0 {
        return None;
    }
    let service = OwnedIoObject(service_raw);

    let mut props_raw: CFMutableDictionaryRef = std::ptr::null_mut();
    // SAFETY: `service.0` is a valid IORegistry entry; `props_raw` receives a retained CFDictionary on success.
    let kr = unsafe {
        IORegistryEntryCreateCFProperties(service.0, &mut props_raw, kCFAllocatorDefault, 0)
    };
    if kr != libc::KERN_SUCCESS || props_raw.is_null() {
        return None;
    }
    // SAFETY: `props_raw` is non-null and follows Create rule from `IORegistryEntryCreateCFProperties`.
    let props: CFDictionary<*const c_void, *const c_void> =
        unsafe { TCFType::wrap_under_create_rule(props_raw as CFDictionaryRef) };
    let battery_data = dict_get_dict(&props, "BatteryData");
    let lookup_i64 = |key: &str| {
        dict_get_i64(&props, key)
            .or_else(|| battery_data.as_ref().and_then(|bd| dict_get_i64(bd, key)))
    };

    Some(SmartBatteryData {
        installed: dict_get_bool(&props, "BatteryInstalled"),
        cycle_count: lookup_i64("CycleCount").and_then(|v| u32::try_from(v).ok()),
        design_capacity: lookup_i64("DesignCapacity"),
        raw_max_capacity: lookup_i64("AppleRawMaxCapacity"),
        amperage_ma: lookup_i64("Amperage"),
        voltage_mv: lookup_i64("Voltage"),
    })
}

/// Maps CoreFoundation power source flags into [`BatteryState`].
fn parse_battery_state(
    is_charging: Option<bool>,
    is_charged: Option<bool>,
    power_source_state: Option<&str>,
) -> BatteryState {
    if is_charging == Some(true) {
        BatteryState::Charging
    } else if power_source_state == Some("Battery Power") {
        BatteryState::Discharging
    } else if is_charged == Some(true) {
        BatteryState::Charged
    } else if power_source_state == Some("AC Power") {
        BatteryState::AcPower
    } else {
        BatteryState::Unknown
    }
}

/// Merges IOPS and `AppleSmartBattery` readings into [`BatteryMetrics`], or `None` when absent.
fn build_battery_metrics(
    iops: Option<IopsData>,
    smart: Option<SmartBatteryData>,
) -> Option<BatteryMetrics> {
    let iops = iops?;
    if !iops.present {
        return None;
    }
    if let Some(ref sb) = smart {
        if sb.installed == Some(false) {
            return None;
        }
    }

    let (health_pct, cycle_count, power_watts) = match smart {
        Some(sb) => {
            let health = match (sb.raw_max_capacity, sb.design_capacity) {
                (Some(raw_max), Some(design)) if raw_max > 0 && design > 0 => {
                    Some(((raw_max as f64 / design as f64) * 100.0).clamp(0.0, 100.0) as f32)
                }
                _ => None,
            };
            let power = match (sb.amperage_ma, sb.voltage_mv) {
                (Some(amps_ma), Some(volts_mv)) if volts_mv > 0 => {
                    let mw = amps_ma.unsigned_abs() as f64 * volts_mv.unsigned_abs() as f64;
                    Some((mw / 1_000_000.0) as f32)
                }
                _ => None,
            };
            (health, sb.cycle_count, power)
        }
        None => (None, None, None),
    };

    Some(BatteryMetrics {
        present: true,
        charge_pct: iops.charge_pct,
        state: iops.state,
        health_pct,
        cycle_count,
        power_watts,
        time_remaining_mins: iops.time_remaining_mins,
    })
}

#[cfg(test)]
mod tests {
    use super::{build_battery_metrics, parse_battery_state, IopsData, SmartBatteryData};
    use macsweep_domain::models::BatteryState;

    #[test]
    fn desktop_without_battery_returns_none() {
        assert!(build_battery_metrics(None, None).is_none());
        let not_installed = SmartBatteryData {
            installed: Some(false),
            ..SmartBatteryData::default()
        };
        let iops = IopsData {
            present: true,
            charge_pct: 100.0,
            state: BatteryState::AcPower,
            time_remaining_mins: None,
        };
        assert!(build_battery_metrics(Some(iops), Some(not_installed)).is_none());
    }

    #[test]
    fn maps_battery_states_health_and_watts_accurately() {
        assert_eq!(
            parse_battery_state(Some(true), Some(false), Some("AC Power")),
            BatteryState::Charging
        );
        assert_eq!(
            parse_battery_state(Some(false), Some(false), Some("Battery Power")),
            BatteryState::Discharging
        );
        assert_eq!(
            parse_battery_state(Some(false), Some(true), Some("AC Power")),
            BatteryState::Charged
        );
        assert_eq!(
            parse_battery_state(Some(false), Some(false), Some("AC Power")),
            BatteryState::AcPower
        );

        let iops = IopsData {
            present: true,
            charge_pct: 78.0,
            state: BatteryState::Discharging,
            time_remaining_mins: Some(245),
        };
        let smart = SmartBatteryData {
            installed: Some(true),
            cycle_count: Some(112),
            design_capacity: Some(5000),
            raw_max_capacity: Some(4600),
            amperage_ma: Some(-1250),
            voltage_mv: Some(12_000),
        };

        let metrics = build_battery_metrics(Some(iops), Some(smart)).expect("expected battery");
        assert!(metrics.present);
        assert_eq!(metrics.charge_pct, 78.0);
        assert_eq!(metrics.state, BatteryState::Discharging);
        assert_eq!(metrics.cycle_count, Some(112));
        assert_eq!(metrics.time_remaining_mins, Some(245));
        assert!((metrics.health_pct.unwrap() - 92.0).abs() < 0.01);
        assert!((metrics.power_watts.unwrap() - 15.0).abs() < 0.01);
    }
}
