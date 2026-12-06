//! Dynamically resolved Apple Silicon `IOHIDEventSystemClient` thermal collector.

use std::ffi::c_void;
use std::sync::OnceLock;

use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::TCFType;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::{kCFAllocatorDefault, CFAllocatorRef};
use macsweep_domain::models::TelemetrySnapshot;
use macsweep_domain::ports::TelemetryCollector;

use super::cf::OwnedCfRef;

const HID_PAGE_APPLE_VENDOR: i32 = 0xff00;
const HID_USAGE_APPLE_TEMP_SENSOR: i32 = 5;
const IOHID_EVENT_TYPE_TEMPERATURE: u32 = 15;
const IOHID_EVENT_FIELD_TEMPERATURE_LEVEL: i32 = 0xf0000;
const VALID_TEMP_RANGE_C: std::ops::RangeInclusive<f64> = 10.0..=120.0;

type IoHidEventSystemClientCreateFn = unsafe extern "C" fn(CFAllocatorRef) -> *const c_void;
type IoHidEventSystemClientSetMatchingFn = unsafe extern "C" fn(*const c_void, CFDictionaryRef);
type IoHidEventSystemClientCopyServicesFn = unsafe extern "C" fn(*const c_void) -> CFArrayRef;
type IoHidServiceClientCopyEventFn =
    unsafe extern "C" fn(*const c_void, u32, *const c_void, u32) -> *const c_void;
type IoHidEventGetFloatValueFn = unsafe extern "C" fn(*const c_void, i32) -> f64;

struct IoHidApi {
    client_create: IoHidEventSystemClientCreateFn,
    client_set_matching: IoHidEventSystemClientSetMatchingFn,
    client_copy_services: IoHidEventSystemClientCopyServicesFn,
    service_copy_event: IoHidServiceClientCopyEventFn,
    event_get_float_value: IoHidEventGetFloatValueFn,
}

static IOHID_API: OnceLock<Option<IoHidApi>> = OnceLock::new();

/// Reads Apple Silicon SoC thermal sensors via dynamically loaded `IOHIDEventSystemClient` symbols.
#[derive(Debug, Default, Clone, Copy)]
pub struct IoHidThermalCollector;

impl TelemetryCollector for IoHidThermalCollector {
    /// Returns the collector identifier (`"thermal"`).
    fn id(&self) -> &'static str {
        "iohid_thermal"
    }

    /// Marks thermal sensor polling as non-lightweight so it respects slower intervals.
    fn is_lightweight(&self) -> bool {
        true
    }

    /// Populates `out.thermal` with aggregated temperature sensor readings.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        let (temperature_c, temp_sensor_count) = read_temperature_sensors();
        out.cpu.temperature_c = temperature_c;
        out.cpu.temp_sensor_count = temp_sensor_count;
    }
}

/// Dynamically loads `IOKit` HID event symbols needed to query Apple Silicon temperature sensors.
fn load_iohid_api() -> Option<&'static IoHidApi> {
    IOHID_API
        .get_or_init(|| {
            // SAFETY: `dlopen` receives a static NUL-terminated path to the system `IOKit` framework;
            // each `dlsym` symbol is checked for null before transmuting to its C ABI signature.
            unsafe {
                let handle = libc::dlopen(
                    c"/System/Library/Frameworks/IOKit.framework/IOKit".as_ptr(),
                    libc::RTLD_LAZY,
                );
                if handle.is_null() {
                    return None;
                }

                let sym_create = libc::dlsym(handle, c"IOHIDEventSystemClientCreate".as_ptr());
                let sym_match = libc::dlsym(handle, c"IOHIDEventSystemClientSetMatching".as_ptr());
                let sym_services =
                    libc::dlsym(handle, c"IOHIDEventSystemClientCopyServices".as_ptr());
                let sym_event = libc::dlsym(handle, c"IOHIDServiceClientCopyEvent".as_ptr());
                let sym_float = libc::dlsym(handle, c"IOHIDEventGetFloatValue".as_ptr());

                if sym_create.is_null()
                    || sym_match.is_null()
                    || sym_services.is_null()
                    || sym_event.is_null()
                    || sym_float.is_null()
                {
                    libc::dlclose(handle);
                    return None;
                }

                Some(IoHidApi {
                    client_create: std::mem::transmute::<*mut c_void, IoHidEventSystemClientCreateFn>(
                        sym_create,
                    ),
                    client_set_matching: std::mem::transmute::<
                        *mut c_void,
                        IoHidEventSystemClientSetMatchingFn,
                    >(sym_match),
                    client_copy_services: std::mem::transmute::<
                        *mut c_void,
                        IoHidEventSystemClientCopyServicesFn,
                    >(sym_services),
                    service_copy_event: std::mem::transmute::<
                        *mut c_void,
                        IoHidServiceClientCopyEventFn,
                    >(sym_event),
                    event_get_float_value: std::mem::transmute::<
                        *mut c_void,
                        IoHidEventGetFloatValueFn,
                    >(sym_float),
                })
            }
        })
        .as_ref()
}

/// Queries available HID temperature sensors and returns the average temperature and sensor count.
fn read_temperature_sensors() -> (Option<f32>, u32) {
    let Some(api) = load_iohid_api() else {
        return (None, 0);
    };

    // SAFETY: `kCFAllocatorDefault` is a valid global CFAllocatorRef.
    let client_raw = unsafe { (api.client_create)(kCFAllocatorDefault) };
    if client_raw.is_null() {
        return (None, 0);
    }
    let client = OwnedCfRef(client_raw);

    let matching = CFDictionary::from_CFType_pairs(&[
        (
            CFString::new("PrimaryUsagePage").as_CFType(),
            CFNumber::from(HID_PAGE_APPLE_VENDOR).as_CFType(),
        ),
        (
            CFString::new("PrimaryUsage").as_CFType(),
            CFNumber::from(HID_USAGE_APPLE_TEMP_SENSOR).as_CFType(),
        ),
    ]);

    // SAFETY: `client.0` and `matching` are valid non-null CF references.
    unsafe {
        (api.client_set_matching)(client.0, matching.as_concrete_TypeRef());
    }

    // SAFETY: `client.0` is valid; returned CFArrayRef follows Create/Copy rule when non-null.
    let services_ref = unsafe { (api.client_copy_services)(client.0) };
    if services_ref.is_null() {
        return (None, 0);
    }
    // SAFETY: `services_ref` is non-null and retained by `IOHIDEventSystemClientCopyServices`.
    let services: CFArray<*const c_void> = unsafe { TCFType::wrap_under_create_rule(services_ref) };

    let mut readings = Vec::with_capacity(usize::try_from(services.len()).unwrap_or(0));
    for service in services.iter() {
        if service.is_null() {
            continue;
        }
        // SAFETY: `*service` is a retained `IOHIDServiceClientRef` element inside `services`.
        let event_raw = unsafe {
            (api.service_copy_event)(*service, IOHID_EVENT_TYPE_TEMPERATURE, std::ptr::null(), 0)
        };
        if event_raw.is_null() {
            continue;
        }
        let event = OwnedCfRef(event_raw);
        // SAFETY: `event.0` is a valid temperature `IOHIDEventRef`.
        let temp_c =
            unsafe { (api.event_get_float_value)(event.0, IOHID_EVENT_FIELD_TEMPERATURE_LEVEL) };
        readings.push(temp_c);
    }

    aggregate_temperatures(readings)
}

/// Filters out invalid sensor readings and averages valid temperatures in Celsius.
pub(crate) fn aggregate_temperatures<I: IntoIterator<Item = f64>>(
    readings: I,
) -> (Option<f32>, u32) {
    let mut sum = 0.0_f64;
    let mut count = 0_u32;

    for temp in readings {
        if temp.is_finite() && VALID_TEMP_RANGE_C.contains(&temp) {
            sum += temp;
            count += 1;
        }
    }

    if count == 0 {
        (None, 0)
    } else {
        (Some((sum / f64::from(count)) as f32), count)
    }
}

#[cfg(test)]
mod tests {
    use super::aggregate_temperatures;

    #[test]
    fn filters_out_of_range_and_non_finite_sensors() {
        let (avg, count) =
            aggregate_temperatures([9.9, 10.0, 50.0, 120.0, 120.1, f64::NAN, f64::INFINITY, -5.0]);
        assert_eq!(count, 3);
        let avg = avg.expect("expected valid mean temperature");
        assert!((avg - 60.0).abs() < 0.01);
    }

    #[test]
    fn returns_none_when_no_sensors_match() {
        assert_eq!(aggregate_temperatures([0.0, 200.0, f64::NAN]), (None, 0));
        assert_eq!(aggregate_temperatures(std::iter::empty::<f64>()), (None, 0));
    }
}
