//! Hardware thermal collector prioritizing AppleSMC per-core CPU sensors with IOHID fallback.

use std::collections::HashMap;
use std::ffi::{c_void, CStr};
use std::sync::OnceLock;

use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::{CFType, CFTypeRef, TCFType};
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use core_foundation_sys::base::{kCFAllocatorDefault, CFAllocatorRef};
use macsweep_domain::models::{TelemetrySnapshot, ThermalComponentCategory, ThermalSensorReading};
use macsweep_domain::ports::TelemetryCollector;

use super::cf::{
    kIOMainPortDefault, mach_task_self_port, IOConnectCallStructMethod,
    IOServiceGetMatchingService, IOServiceMatching, IOServiceOpen, OwnedCfRef, OwnedIoConnect,
    OwnedIoObject,
};

const HID_PAGE_APPLE_VENDOR: i32 = 0xff00;
const HID_USAGE_APPLE_TEMP_SENSOR: i32 = 5;
const IOHID_EVENT_TYPE_TEMPERATURE: u32 = 15;
const IOHID_EVENT_FIELD_TEMPERATURE_LEVEL: i32 = 0xf0000;
const VALID_TEMP_RANGE_C: std::ops::RangeInclusive<f64> = 10.0..=120.0;

const KERNEL_INDEX_SMC: u32 = 2;
const SMC_CMD_READ_KEY: u8 = 5;
const SMC_CMD_GET_KEY_FROM_INDEX: u8 = 8;
const SMC_CMD_GET_KEY_INFO: u8 = 9;
const SMC_KEY_COUNT_CODE: u32 = u32::from_be_bytes(*b"#KEY");
const TYPE_FLT: u32 = u32::from_be_bytes(*b"flt ");
const TYPE_SP78: u32 = u32::from_be_bytes(*b"sp78");
const TYPE_UI32: u32 = u32::from_be_bytes(*b"ui32");

/// Known Apple M3 live CPU core SMC temperature keys (excluding fixed-offset channels).
const M3_LIVE_CPU_KEYS: &[&str] = &[
    "Te05", "Te06", "Te0L", "Te0M", "Te0O", "Te0P", "Te0S", "Tf04", "Tf09", "Tf0A", "Tf0B", "Tf0D",
    "Tf0E", "Tf44", "Tf49", "Tf4A", "Tf4B", "Tf4D", "Tf4E", "Tp02", "Tp06", "Tp0A", "Tp0E", "Tp0I",
    "Tp0M", "Tp0Q", "Tp0U", "Tp0Y", "Tp0c", "Tp0g", "Tp0k", "Tp0o", "Tp0s", "Tp0w", "Tp10", "Tp14",
    "Tp18", "Tp1F", "Tp1I", "Tp1L",
];

/// Known Apple M1 primary CPU die SMC temperature keys.
const M1_CPU_KEYS: &[&str] = &[
    "Tp01", "Tp05", "Tp09", "Tp0D", "Tp0H", "Tp0L", "Tp0P", "Tp0T", "Tp0X", "Tp0b",
];

/// Known Apple M2 primary CPU die SMC temperature keys.
const M2_CPU_KEYS: &[&str] = &[
    "Tp01", "Tp05", "Tp09", "Tp0D", "Tp0X", "Tp0b", "Tp0f", "Tp0j", "Tp1h", "Tp1l", "Tp1p", "Tp1t",
];

type IoHidEventSystemClientCreateFn = unsafe extern "C" fn(CFAllocatorRef) -> *const c_void;
type IoHidEventSystemClientSetMatchingFn = unsafe extern "C" fn(*const c_void, CFDictionaryRef);
type IoHidEventSystemClientCopyServicesFn = unsafe extern "C" fn(*const c_void) -> CFArrayRef;
type IoHidServiceClientCopyPropertyFn =
    unsafe extern "C" fn(*const c_void, CFStringRef) -> CFTypeRef;
type IoHidServiceClientCopyEventFn =
    unsafe extern "C" fn(*const c_void, u32, *const c_void, u32) -> *const c_void;
type IoHidEventGetFloatValueFn = unsafe extern "C" fn(*const c_void, i32) -> f64;

struct IoHidApi {
    client_create: IoHidEventSystemClientCreateFn,
    client_set_matching: IoHidEventSystemClientSetMatchingFn,
    client_copy_services: IoHidEventSystemClientCopyServicesFn,
    service_copy_property: IoHidServiceClientCopyPropertyFn,
    service_copy_event: IoHidServiceClientCopyEventFn,
    event_get_float_value: IoHidEventGetFloatValueFn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChipFamily {
    AppleM1,
    AppleM2,
    AppleM3,
    AppleM4,
    AppleOther,
    Intel,
}

#[derive(Debug, Clone)]
struct SmcTempKeyMeta {
    key_u32: u32,
    key: String,
    data_type: u32,
    data_size: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcVersion {
    major: u8,
    minor: u8,
    build: u8,
    reserved: u8,
    release: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcPLimitData {
    version: u16,
    length: u16,
    cpu_plimit: u32,
    gpu_plimit: u32,
    mem_plimit: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyInfoData {
    data_size: u32,
    data_type: u32,
    data_attributes: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyData {
    key: u32,
    vers: SmcVersion,
    plimit_data: SmcPLimitData,
    key_info: SmcKeyInfoData,
    result: u8,
    status: u8,
    data8: u8,
    data32: u32,
    bytes: [u8; 32],
}

const _: () = assert!(std::mem::size_of::<SmcKeyData>() == 80);

static IOHID_API: OnceLock<Option<IoHidApi>> = OnceLock::new();
static CHIP_FAMILY: OnceLock<ChipFamily> = OnceLock::new();
static SMC_TEMP_KEYS: OnceLock<Vec<SmcTempKeyMeta>> = OnceLock::new();

/// Collects CPU-only average temperature and per-component thermal sensor readings.
#[derive(Debug, Default, Clone, Copy)]
pub struct IoHidThermalCollector;

impl TelemetryCollector for IoHidThermalCollector {
    /// Returns the collector identifier (`"iohid_thermal"`).
    fn id(&self) -> &'static str {
        "iohid_thermal"
    }

    /// Marks thermal polling as lightweight so CPU and component temps update at minimal intervals.
    fn is_lightweight(&self) -> bool {
        true
    }

    /// Populates `out.cpu` temperature fields with CPU-only readings and `out.thermal_sensors` with all components.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        let (temperature_c, temp_sensor_count, thermal_sensors) = read_thermal_snapshot();
        out.cpu.temperature_c = temperature_c;
        out.cpu.temp_sensor_count = temp_sensor_count;
        out.thermal_sensors = thermal_sensors;
    }
}

/// Queries AppleSMC first for accurate die/component temperatures and falls back to IOHID when SMC is blocked.
fn read_thermal_snapshot() -> (Option<f32>, u32, Vec<ThermalSensorReading>) {
    if let Some(result) = read_smc_thermal_snapshot() {
        return result;
    }
    read_hid_thermal_snapshot()
}

/// Detects the current Mac CPU family from `machdep.cpu.brand_string`.
fn detect_chip_family() -> ChipFamily {
    *CHIP_FAMILY.get_or_init(|| {
        read_sysctl_string(c"machdep.cpu.brand_string")
            .map(|brand| parse_chip_family(&brand))
            .unwrap_or(ChipFamily::AppleOther)
    })
}

/// Reads a NUL-terminated string sysctl MIB via `sysctlbyname`.
fn read_sysctl_string(name: &CStr) -> Option<String> {
    let mut size: usize = 0;
    // SAFETY: `name` is a valid C string; null output queries required buffer size.
    let rc_len = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc_len != 0 || size == 0 || size > 1024 {
        return None;
    }

    let mut buf = vec![0_u8; size];
    // SAFETY: `buf` has capacity `size` writable bytes matching the previous size query.
    let rc_read = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc_read != 0 {
        return None;
    }

    let nul_pos = buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(size.min(buf.len()));
    Some(String::from_utf8_lossy(&buf[..nul_pos]).trim().to_string())
}

/// Parses `machdep.cpu.brand_string` into a known Apple Silicon or Intel family.
pub(crate) fn parse_chip_family(brand: &str) -> ChipFamily {
    let lower = brand.trim().to_ascii_lowercase();
    if lower.contains("intel") {
        ChipFamily::Intel
    } else if lower.contains("apple m4") {
        ChipFamily::AppleM4
    } else if lower.contains("apple m3") {
        ChipFamily::AppleM3
    } else if lower.contains("apple m2") {
        ChipFamily::AppleM2
    } else if lower.contains("apple m1") {
        ChipFamily::AppleM1
    } else {
        ChipFamily::AppleOther
    }
}

/// Opens a user-client connection to `AppleSMC` if permitted by the current execution environment.
fn open_smc_connection() -> Option<OwnedIoConnect> {
    let matching = unsafe { IOServiceMatching(c"AppleSMC".as_ptr()) };
    if matching.is_null() {
        return None;
    }

    // SAFETY: `matching` is consumed by `IOServiceGetMatchingService`.
    let service_raw = unsafe { IOServiceGetMatchingService(kIOMainPortDefault, matching) };
    if service_raw == 0 {
        return None;
    }
    let _service = OwnedIoObject(service_raw);

    let mut connect: u32 = 0;
    // SAFETY: `_service.0` is a valid retained `AppleSMC` IOKit service object.
    let kr = unsafe { IOServiceOpen(_service.0, mach_task_self_port(), 0, &mut connect) };
    if kr != libc::KERN_SUCCESS || connect == 0 {
        return None;
    }

    Some(OwnedIoConnect(connect))
}

/// Executes an `AppleSMC` struct method call against an open connection.
fn call_smc(conn: &OwnedIoConnect, input: &SmcKeyData) -> Option<SmcKeyData> {
    let mut output = SmcKeyData::default();
    let mut output_size = std::mem::size_of::<SmcKeyData>();
    // SAFETY: `conn.0` is an open `AppleSMC` user client and both structs are `#[repr(C)]` 80-byte buffers.
    let kr = unsafe {
        IOConnectCallStructMethod(
            conn.0,
            KERNEL_INDEX_SMC,
            (input as *const SmcKeyData).cast(),
            std::mem::size_of::<SmcKeyData>(),
            (&mut output as *mut SmcKeyData).cast(),
            &mut output_size,
        )
    };
    if kr == libc::KERN_SUCCESS && output.result == 0 {
        Some(output)
    } else {
        None
    }
}

/// Queries key metadata (`data_type` and `data_size`) for a 4CC SMC key identifier.
fn query_smc_key_info(conn: &OwnedIoConnect, key_u32: u32) -> Option<SmcKeyInfoData> {
    let input = SmcKeyData {
        key: key_u32,
        data8: SMC_CMD_GET_KEY_INFO,
        ..SmcKeyData::default()
    };
    call_smc(conn, &input).map(|out| out.key_info)
}

/// Reads the raw value bytes for an SMC key described by `data_size`.
fn read_smc_key_bytes(conn: &OwnedIoConnect, key_u32: u32, data_size: u32) -> Option<[u8; 32]> {
    if data_size == 0 || usize::try_from(data_size).ok()? > 32 {
        return None;
    }
    let input = SmcKeyData {
        key: key_u32,
        key_info: SmcKeyInfoData {
            data_size,
            ..SmcKeyInfoData::default()
        },
        data8: SMC_CMD_READ_KEY,
        ..SmcKeyData::default()
    };
    call_smc(conn, &input).map(|out| out.bytes)
}

/// Formats a big-endian 4-byte SMC key integer as a 4-character ASCII string when printable.
fn smc_key_to_string(key_u32: u32) -> Option<String> {
    let bytes = key_u32.to_be_bytes();
    if bytes.iter().all(|b| b.is_ascii() && !b.is_ascii_control()) {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        None
    }
}

/// Enumerates all printable `T*` float/sp78 SMC temperature keys from the system controller.
fn discover_smc_temp_keys(conn: &OwnedIoConnect) -> Vec<SmcTempKeyMeta> {
    let Some(count_info) = query_smc_key_info(conn, SMC_KEY_COUNT_CODE) else {
        return Vec::new();
    };
    if count_info.data_type != TYPE_UI32 || count_info.data_size < 4 {
        return Vec::new();
    }
    let Some(count_bytes) = read_smc_key_bytes(conn, SMC_KEY_COUNT_CODE, count_info.data_size)
    else {
        return Vec::new();
    };
    let total_keys = u32::from_be_bytes([
        count_bytes[0],
        count_bytes[1],
        count_bytes[2],
        count_bytes[3],
    ])
    .min(8_192);

    let mut keys = Vec::new();
    for idx in 0..total_keys {
        let input = SmcKeyData {
            data8: SMC_CMD_GET_KEY_FROM_INDEX,
            data32: idx,
            ..SmcKeyData::default()
        };
        let Some(out) = call_smc(conn, &input) else {
            continue;
        };
        let Some(key_str) = smc_key_to_string(out.key) else {
            continue;
        };
        if !key_str.starts_with('T') {
            continue;
        }
        let Some(info) = query_smc_key_info(conn, out.key) else {
            continue;
        };
        if !((info.data_type == TYPE_FLT && info.data_size >= 4)
            || (info.data_type == TYPE_SP78 && info.data_size >= 2))
        {
            continue;
        }
        keys.push(SmcTempKeyMeta {
            key_u32: out.key,
            key: key_str,
            data_type: info.data_type,
            data_size: info.data_size,
        });
    }
    keys
}

/// Returns cached `AppleSMC` temperature key metadata, performing one-time discovery when `AppleSMC` is reachable.
fn cached_or_discover_smc_keys(conn: &OwnedIoConnect) -> Option<&'static [SmcTempKeyMeta]> {
    if let Some(existing) = SMC_TEMP_KEYS.get() {
        return Some(existing.as_slice());
    }
    let discovered = discover_smc_temp_keys(conn);
    if discovered.is_empty() {
        return None;
    }
    let _ = SMC_TEMP_KEYS.set(discovered);
    SMC_TEMP_KEYS.get().map(Vec::as_slice)
}

/// Decodes a raw `flt ` or `sp78` SMC payload into a validated Celsius reading.
pub(crate) fn decode_smc_temperature(data_type: u32, data_size: u32, bytes: &[u8]) -> Option<f32> {
    let temp = if data_type == TYPE_FLT && data_size >= 4 && bytes.len() >= 4 {
        f64::from(f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    } else if data_type == TYPE_SP78 && data_size >= 2 && bytes.len() >= 2 {
        f64::from(i16::from_be_bytes([bytes[0], bytes[1]])) / 256.0
    } else {
        return None;
    };

    if temp.is_finite() && VALID_TEMP_RANGE_C.contains(&temp) {
        Some(temp as f32)
    } else {
        None
    }
}

/// Reads temperature keys from `AppleSMC` and splits them into CPU-only average and full sensor list.
fn read_smc_thermal_snapshot() -> Option<(Option<f32>, u32, Vec<ThermalSensorReading>)> {
    let conn = open_smc_connection()?;
    let keys = cached_or_discover_smc_keys(&conn)?;
    let chip = detect_chip_family();

    let mut raw_readings = Vec::with_capacity(keys.len());
    for meta in keys {
        let Some(bytes) = read_smc_key_bytes(&conn, meta.key_u32, meta.data_size) else {
            continue;
        };
        let Some(temp_c) = decode_smc_temperature(meta.data_type, meta.data_size, &bytes) else {
            continue;
        };
        raw_readings.push((meta.key.clone(), temp_c));
    }

    if raw_readings.is_empty() {
        return None;
    }

    Some(process_smc_readings(&raw_readings, chip))
}

/// Returns whether an SMC key is a primary CPU core temperature channel for `chip`.
pub(crate) fn is_primary_cpu_smc_key(key: &str, chip: ChipFamily) -> bool {
    if key == "TCHP" || key == "TCMz" || key == "TCMb" {
        return false;
    }
    match chip {
        ChipFamily::AppleM3 => M3_LIVE_CPU_KEYS.contains(&key),
        ChipFamily::AppleM1 => M1_CPU_KEYS.contains(&key),
        ChipFamily::AppleM2 => M2_CPU_KEYS.contains(&key),
        ChipFamily::AppleM4 | ChipFamily::AppleOther => {
            key.starts_with("Te") || key.starts_with("Tp") || key.starts_with("Tf")
        }
        ChipFamily::Intel => key.starts_with("TC"),
    }
}

/// Maps an SMC key name to its hardware component category and human-readable Italian label.
pub(crate) fn classify_smc_key(key: &str) -> (ThermalComponentCategory, String) {
    if key == "TCMz" {
        return (
            ThermalComponentCategory::Cpu,
            "CPU Die Picco (TCMz)".to_string(),
        );
    }
    if key == "TCMb" {
        return (
            ThermalComponentCategory::Cpu,
            "CPU Die Base (TCMb)".to_string(),
        );
    }
    if key == "TCHP" {
        return (
            ThermalComponentCategory::Chassis,
            "PMU / Alimentazione (TCHP)".to_string(),
        );
    }
    if key.starts_with("Te") {
        return (
            ThermalComponentCategory::Cpu,
            format!("CPU Efficiency Core ({key})"),
        );
    }
    if key.starts_with("Tp") || key.starts_with("Tf") {
        return (
            ThermalComponentCategory::Cpu,
            format!("CPU Performance Core ({key})"),
        );
    }
    if key.starts_with("TC") {
        return (ThermalComponentCategory::Cpu, format!("CPU Core ({key})"));
    }
    if key.starts_with("Tg") || key.starts_with("TG") {
        return (ThermalComponentCategory::Gpu, format!("GPU Core ({key})"));
    }
    if key.starts_with("TB") {
        return (
            ThermalComponentCategory::Battery,
            format!("Batteria ({key})"),
        );
    }
    if key.starts_with("TH") || key.starts_with("TN") {
        return (
            ThermalComponentCategory::Storage,
            format!("Archivio SSD ({key})"),
        );
    }
    if key.starts_with("TM") || key.starts_with("Tm") {
        return (
            ThermalComponentCategory::Memory,
            format!("Memoria / VRM ({key})"),
        );
    }
    if key.starts_with("TW") {
        return (
            ThermalComponentCategory::Network,
            format!("Modulo Wi-Fi ({key})"),
        );
    }
    if key.starts_with("Ts") {
        return (
            ThermalComponentCategory::Chassis,
            format!("Scocca / Palm Rest ({key})"),
        );
    }
    if key.starts_with("TP") || key.starts_with("TR") {
        return (
            ThermalComponentCategory::Chassis,
            format!("PMU / Alimentazione ({key})"),
        );
    }
    if key.starts_with("TA") {
        return (
            ThermalComponentCategory::Chassis,
            format!("Aria Ambiente ({key})"),
        );
    }
    (
        ThermalComponentCategory::Chassis,
        format!("Sensore Scheda ({key})"),
    )
}

/// Processes raw SMC readings into CPU-only mean, sensor count, and sorted component list.
pub(crate) fn process_smc_readings(
    raw_readings: &[(String, f32)],
    chip: ChipFamily,
) -> (Option<f32>, u32, Vec<ThermalSensorReading>) {
    let has_known_primary = raw_readings.iter().any(|(key, temp_c)| {
        let temp = f64::from(*temp_c);
        temp.is_finite() && VALID_TEMP_RANGE_C.contains(&temp) && is_primary_cpu_smc_key(key, chip)
    });

    let mut cpu_temps = Vec::new();
    let mut sensors = Vec::with_capacity(raw_readings.len());

    for (key, temp_c) in raw_readings {
        let temp = f64::from(*temp_c);
        if !(temp.is_finite() && VALID_TEMP_RANGE_C.contains(&temp)) {
            continue;
        }
        let is_core_key = key.starts_with("Te") || key.starts_with("Tp") || key.starts_with("Tf");
        let is_primary = if has_known_primary {
            is_primary_cpu_smc_key(key, chip)
        } else if matches!(
            chip,
            ChipFamily::AppleM1 | ChipFamily::AppleM2 | ChipFamily::AppleM3
        ) {
            is_core_key
        } else {
            is_primary_cpu_smc_key(key, chip)
        };

        // Exclude fixed-offset Apple M3 `Te*`/`Tp*`/`Tf*` calibration duplicates when live M3 core keys exist.
        if chip == ChipFamily::AppleM3 && has_known_primary && is_core_key && !is_primary {
            continue;
        }

        if is_primary {
            cpu_temps.push(f64::from(*temp_c));
        }

        let (category, label) = classify_smc_key(key);
        sensors.push(ThermalSensorReading {
            id: format!("smc:{key}"),
            label,
            key: key.clone(),
            category,
            temperature_c: *temp_c,
        });
    }

    sensors.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.label.cmp(&b.label))
            .then_with(|| a.key.cmp(&b.key))
    });

    let (cpu_avg, cpu_count) = compute_cpu_temperature(cpu_temps);
    (cpu_avg, cpu_count, sensors)
}

/// Dynamically loads `IOKit` HID event symbols needed for fallback temperature discovery.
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
                let sym_prop = libc::dlsym(handle, c"IOHIDServiceClientCopyProperty".as_ptr());
                let sym_event = libc::dlsym(handle, c"IOHIDServiceClientCopyEvent".as_ptr());
                let sym_float = libc::dlsym(handle, c"IOHIDEventGetFloatValue".as_ptr());

                if sym_create.is_null()
                    || sym_match.is_null()
                    || sym_services.is_null()
                    || sym_prop.is_null()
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
                    service_copy_property: std::mem::transmute::<
                        *mut c_void,
                        IoHidServiceClientCopyPropertyFn,
                    >(sym_prop),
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

/// Reads the string `"Product"` property of an `IOHIDServiceClient` when present.
fn read_hid_product_name(api: &IoHidApi, service: *const c_void) -> Option<String> {
    let key = CFString::new("Product");
    // SAFETY: `service` and `key` are valid CF references; `IOHIDServiceClientCopyProperty` follows Create rule.
    let prop_raw = unsafe { (api.service_copy_property)(service, key.as_concrete_TypeRef()) };
    if prop_raw.is_null() {
        return None;
    }
    // SAFETY: `prop_raw` is non-null and retained by `IOHIDServiceClientCopyProperty`.
    let cf_val: CFType = unsafe { TCFType::wrap_under_create_rule(prop_raw) };
    let text = cf_val.downcast::<CFString>()?.to_string();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Queries IOHID thermal sensors as a fallback when `AppleSMC` cannot be opened.
fn read_hid_thermal_snapshot() -> (Option<f32>, u32, Vec<ThermalSensorReading>) {
    let Some(api) = load_iohid_api() else {
        return (None, 0, Vec::new());
    };

    // SAFETY: `kCFAllocatorDefault` is a valid global CFAllocatorRef.
    let client_raw = unsafe { (api.client_create)(kCFAllocatorDefault) };
    if client_raw.is_null() {
        return (None, 0, Vec::new());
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
        return (None, 0, Vec::new());
    }
    // SAFETY: `services_ref` is non-null and retained by `IOHIDEventSystemClientCopyServices`.
    let services: CFArray<*const c_void> = unsafe { TCFType::wrap_under_create_rule(services_ref) };

    let mut raw_readings = Vec::with_capacity(usize::try_from(services.len()).unwrap_or(0));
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
        if temp_c.is_finite() && VALID_TEMP_RANGE_C.contains(&temp_c) {
            let name = read_hid_product_name(api, *service)
                .unwrap_or_else(|| "Sensore Termico HID".to_string());
            raw_readings.push((name, temp_c as f32));
        }
    }

    process_hid_readings(&raw_readings)
}

/// Classifies an IOHID thermal sensor product name into its hardware component category.
pub(crate) fn classify_hid_sensor_name(name: &str) -> ThermalComponentCategory {
    let lower = name.to_ascii_lowercase();
    let is_tdie = lower.contains("tdie") && !lower.contains("tdev") && !lower.contains("tcal");
    if lower.contains("eacc")
        || lower.contains("pacc")
        || lower.contains("cpu")
        || lower.contains("soc mtr")
        || is_tdie
    {
        ThermalComponentCategory::Cpu
    } else if lower.contains("gpu") {
        ThermalComponentCategory::Gpu
    } else if lower.contains("battery") || lower.contains("gas gauge") {
        ThermalComponentCategory::Battery
    } else if lower.contains("nand") || lower.contains("ssd") || lower.contains("nvme") {
        ThermalComponentCategory::Storage
    } else if lower.contains("wifi") || lower.contains("airport") || lower.contains("wlan") {
        ThermalComponentCategory::Network
    } else if lower.contains("memory") || lower.contains("dram") {
        ThermalComponentCategory::Memory
    } else {
        ThermalComponentCategory::Chassis
    }
}

/// Maps an IOHID fallback sensor name and category to an Italian label.
fn hid_sensor_display_label(name: &str, category: ThermalComponentCategory) -> String {
    let lower = name.to_ascii_lowercase();
    match category {
        ThermalComponentCategory::Cpu => format!("CPU ({name})"),
        ThermalComponentCategory::Gpu => format!("GPU ({name})"),
        ThermalComponentCategory::Battery => {
            if lower.contains("gas gauge") {
                "Batteria (Gas Gauge)".to_string()
            } else {
                format!("Batteria ({name})")
            }
        }
        ThermalComponentCategory::Storage => format!("Archivio SSD ({name})"),
        ThermalComponentCategory::Network => format!("Modulo Wi-Fi ({name})"),
        ThermalComponentCategory::Memory => format!("Memoria ({name})"),
        ThermalComponentCategory::Chassis => name.to_string(),
    }
}

/// Converts raw IOHID sensor `(product_name, temp_c)` pairs into CPU-only stats and unique component rows.
pub(crate) fn process_hid_readings(
    raw_readings: &[(String, f32)],
) -> (Option<f32>, u32, Vec<ThermalSensorReading>) {
    let mut name_totals: HashMap<String, usize> = HashMap::new();
    for (name, _) in raw_readings {
        *name_totals.entry(name.clone()).or_insert(0) += 1;
    }

    let mut seen_counts: HashMap<String, usize> = HashMap::new();
    let mut seen_slugs: HashMap<String, usize> = HashMap::new();
    let mut cpu_temps = Vec::new();
    let mut sensors = Vec::with_capacity(raw_readings.len());

    for (name, temp_c) in raw_readings {
        if !(f64::from(*temp_c).is_finite() && VALID_TEMP_RANGE_C.contains(&f64::from(*temp_c))) {
            continue;
        }

        let category = classify_hid_sensor_name(name);
        if category == ThermalComponentCategory::Cpu {
            cpu_temps.push(f64::from(*temp_c));
        }

        let total = name_totals.get(name).copied().unwrap_or(1);
        let ordinal = {
            let entry = seen_counts.entry(name.clone()).or_insert(0);
            *entry += 1;
            *entry
        };

        let base_label = hid_sensor_display_label(name, category);
        let label = if total > 1 {
            format!("{base_label} #{ordinal}")
        } else {
            base_label
        };
        let key = if total > 1 {
            format!("{name} #{ordinal}")
        } else {
            name.clone()
        };
        let slug: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let slug_ordinal = {
            let entry = seen_slugs.entry(slug.clone()).or_insert(0);
            *entry += 1;
            *entry
        };
        let id = format!("hid:{slug}:{slug_ordinal}");

        sensors.push(ThermalSensorReading {
            id,
            label,
            key,
            category,
            temperature_c: *temp_c,
        });
    }

    sensors.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.label.cmp(&b.label))
            .then_with(|| a.key.cmp(&b.key))
    });

    let (cpu_avg, cpu_count) = compute_cpu_temperature(cpu_temps);
    (cpu_avg, cpu_count, sensors)
}

/// Filters out invalid sensor readings and averages valid CPU temperatures in Celsius.
pub(crate) fn compute_cpu_temperature<I: IntoIterator<Item = f64>>(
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
    use super::{
        classify_hid_sensor_name, classify_smc_key, compute_cpu_temperature,
        decode_smc_temperature, parse_chip_family, process_hid_readings, process_smc_readings,
        ChipFamily, TYPE_FLT, TYPE_SP78,
    };
    use macsweep_domain::models::ThermalComponentCategory;
    use std::collections::HashSet;

    #[test]
    fn computes_cpu_only_average_and_rejects_invalid_samples() {
        let (avg, count) =
            compute_cpu_temperature([9.9, 10.0, 50.0, 120.0, 120.1, f64::NAN, f64::INFINITY, -5.0]);
        assert_eq!(count, 3);
        let avg = avg.expect("expected valid mean temperature");
        assert!((avg - 60.0).abs() < 0.01);

        assert_eq!(compute_cpu_temperature([0.0, 200.0, f64::NAN]), (None, 0));
        assert_eq!(
            compute_cpu_temperature(std::iter::empty::<f64>()),
            (None, 0)
        );
    }

    #[test]
    fn decodes_smc_flt_and_sp78_and_rejects_out_of_range() {
        let flt_bytes = 56.5_f32.to_le_bytes();
        let decoded_flt =
            decode_smc_temperature(TYPE_FLT, 4, &flt_bytes).expect("expected valid flt temp");
        assert!((decoded_flt - 56.5).abs() < 0.01);

        // sp78 for 48.25 °C = 48.25 * 256 = 12352 (0x3040)
        let sp78_bytes = 12352_i16.to_be_bytes();
        let decoded_sp78 =
            decode_smc_temperature(TYPE_SP78, 2, &sp78_bytes).expect("expected valid sp78 temp");
        assert!((decoded_sp78 - 48.25).abs() < 0.01);

        let too_cold = 4.0_f32.to_le_bytes();
        assert_eq!(decode_smc_temperature(TYPE_FLT, 4, &too_cold), None);
        let nan_bytes = f32::NAN.to_le_bytes();
        assert_eq!(decode_smc_temperature(TYPE_FLT, 4, &nan_bytes), None);
    }

    #[test]
    fn isolates_m3_live_cpu_cores_and_categorizes_all_components() {
        assert_eq!(parse_chip_family("Apple M3"), ChipFamily::AppleM3);
        assert_eq!(parse_chip_family("Apple M1 Pro"), ChipFamily::AppleM1);
        assert_eq!(parse_chip_family("Apple M2 Max"), ChipFamily::AppleM2);
        assert_eq!(parse_chip_family("Apple M4"), ChipFamily::AppleM4);
        assert_eq!(
            parse_chip_family("Intel(R) Core(TM) i9-9980HK"),
            ChipFamily::Intel
        );

        let readings = vec![
            ("Tp00".to_string(), 36.4), // M3 non-live cluster offset channel (must be excluded)
            ("Tp01".to_string(), 42.9), // M3 non-live cluster offset channel (must be excluded)
            ("Tp02".to_string(), 58.0), // M3 live P-core
            ("Tp06".to_string(), 60.0), // M3 live P-core
            ("Te06".to_string(), 44.0), // M3 live E-core
            ("TCMz".to_string(), 63.4), // M3 die peak (kept in list, not averaged with cores)
            ("Tg0D".to_string(), 39.0), // GPU
            ("TB0T".to_string(), 24.8), // Battery (cold)
            ("TH0T".to_string(), 28.8), // Storage SSD (cold)
            ("Tm0B".to_string(), 30.9), // Memory
            ("TW0P".to_string(), 30.7), // Wi-Fi
            ("TCHP".to_string(), 29.3), // Charger proximity (Chassis, NOT Cpu)
        ];

        let (cpu_avg, cpu_count, sensors) = process_smc_readings(&readings, ChipFamily::AppleM3);
        assert_eq!(cpu_count, 3);
        let cpu_avg = cpu_avg.expect("expected M3 CPU average");
        assert!((cpu_avg - 54.0).abs() < 0.01);

        assert!(!sensors.iter().any(|s| s.key == "Tp00" || s.key == "Tp01"));
        assert!(sensors
            .iter()
            .any(|s| s.key == "TCMz" && s.category == ThermalComponentCategory::Cpu));
        assert!(sensors
            .iter()
            .any(|s| s.key == "Tg0D" && s.category == ThermalComponentCategory::Gpu));
        assert!(sensors
            .iter()
            .any(|s| s.key == "TB0T" && s.category == ThermalComponentCategory::Battery));
        assert!(sensors
            .iter()
            .any(|s| s.key == "TH0T" && s.category == ThermalComponentCategory::Storage));
        assert!(sensors
            .iter()
            .any(|s| s.key == "Tm0B" && s.category == ThermalComponentCategory::Memory));
        assert!(sensors
            .iter()
            .any(|s| s.key == "TW0P" && s.category == ThermalComponentCategory::Network));
        assert!(sensors
            .iter()
            .any(|s| s.key == "TCHP" && s.category == ThermalComponentCategory::Chassis));
    }

    #[test]
    fn classifies_intel_and_apple_smc_keys_consistently() {
        assert_eq!(classify_smc_key("TC0D").0, ThermalComponentCategory::Cpu);
        assert_eq!(
            classify_smc_key("TCHP").0,
            ThermalComponentCategory::Chassis
        );
        assert_eq!(
            classify_smc_key("Ts0P").0,
            ThermalComponentCategory::Chassis
        );

        let m1_readings = vec![
            ("Tp01".to_string(), 50.0),
            ("Tp05".to_string(), 54.0),
            ("TB0T".to_string(), 25.0),
        ];
        let (avg, count, _) = process_smc_readings(&m1_readings, ChipFamily::AppleM1);
        assert_eq!(count, 2);
        assert!((avg.unwrap() - 52.0).abs() < 0.01);
    }

    #[test]
    fn hid_fallback_filters_cpu_only_and_disambiguates_duplicate_names() {
        assert_eq!(
            classify_hid_sensor_name("eACC MTR Temp Sensor0"),
            ThermalComponentCategory::Cpu
        );
        assert_eq!(
            classify_hid_sensor_name("PMU tdie1"),
            ThermalComponentCategory::Cpu
        );
        assert_eq!(
            classify_hid_sensor_name("PMU tdev2"),
            ThermalComponentCategory::Chassis
        );
        assert_eq!(
            classify_hid_sensor_name("PMU tcal"),
            ThermalComponentCategory::Chassis
        );
        assert_eq!(
            classify_hid_sensor_name("GPU MTR Temp Sensor1"),
            ThermalComponentCategory::Gpu
        );
        assert_eq!(
            classify_hid_sensor_name("NAND CH0 temp"),
            ThermalComponentCategory::Storage
        );
        assert_eq!(
            classify_hid_sensor_name("gas gauge battery"),
            ThermalComponentCategory::Battery
        );

        let raw = vec![
            ("PMU tdie1".to_string(), 42.0),
            ("PMU tdie2".to_string(), 44.0),
            ("PMU tdev2".to_string(), 28.0),
            ("NAND CH0 temp".to_string(), 28.0),
            ("gas gauge battery".to_string(), 23.0),
            ("gas gauge battery".to_string(), 24.0),
        ];
        let (cpu_avg, cpu_count, sensors) = process_hid_readings(&raw);
        assert_eq!(cpu_count, 2);
        assert!((cpu_avg.unwrap() - 43.0).abs() < 0.01);
        assert_eq!(sensors.len(), 6);

        let ids: HashSet<&str> = sensors.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids.len(), 6);

        let non_cpu = vec![
            ("NAND CH0 temp".to_string(), 28.0),
            ("gas gauge battery".to_string(), 23.0),
        ];
        let (no_cpu_avg, no_cpu_count, non_cpu_sensors) = process_hid_readings(&non_cpu);
        assert_eq!(no_cpu_avg, None);
        assert_eq!(no_cpu_count, 0);
        assert_eq!(non_cpu_sensors.len(), 2);
    }

    /// Resolves deterministic or random fuzz seed and iteration count from environment variables.
    fn thermal_fuzz_config() -> (u64, usize) {
        let seed = match std::env::var("MACSWEEP_FUZZ_SEED") {
            Ok(raw) if raw.eq_ignore_ascii_case("random") => {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0x4D41_4353_5745_4550);
                nanos ^ u64::from(std::process::id()) ^ 0xA076_1D64_78BD_642F
            }
            Ok(raw) => raw.trim().parse::<u64>().unwrap_or(0x4D41_4353_5745_4550),
            Err(_) => 0x4D41_4353_5745_4550,
        };
        let iters = std::env::var("MACSWEEP_FUZZ_ITERS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(500);
        (seed, iters)
    }

    /// Advances a SplitMix64 state and returns the next pseudo-random `u64`.
    fn next_splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[test]
    fn fuzz_decode_smc_temperature() {
        let (seed, iters) = thermal_fuzz_config();
        let mut state = seed;
        let data_types = [
            TYPE_FLT,
            TYPE_SP78,
            0,
            u32::MAX,
            u32::from_be_bytes(*b"ui32"),
        ];
        let edge_floats = [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            0.0_f32,
            -10.0_f32,
            9.99_f32,
            10.0_f32,
            65.25_f32,
            120.0_f32,
            120.01_f32,
            f32::MIN_POSITIVE,
        ];

        for iter in 0..iters {
            let dt = data_types[(next_splitmix64(&mut state) as usize) % data_types.len()];
            let data_size = (next_splitmix64(&mut state) % 65) as u32;
            let len = (next_splitmix64(&mut state) % 33) as usize;
            let mut buf = Vec::with_capacity(len);
            if iter % 3 == 0 {
                let val = edge_floats[(next_splitmix64(&mut state) as usize) % edge_floats.len()];
                buf.extend_from_slice(&val.to_le_bytes());
                buf.truncate(len);
            } else if iter % 3 == 1 {
                let raw_sp78 = (next_splitmix64(&mut state) & 0xFFFF) as u16;
                buf.extend_from_slice(&raw_sp78.to_be_bytes());
                buf.truncate(len);
            } else {
                for _ in 0..len {
                    buf.push((next_splitmix64(&mut state) & 0xFF) as u8);
                }
            }

            if let Some(temp) = decode_smc_temperature(dt, data_size, &buf) {
                assert!(
                    temp.is_finite() && (10.0..=120.0).contains(&temp),
                    "seed={seed} iter={iter} invalid decoded temp={temp} dt={dt} size={data_size} buf={buf:?}"
                );
            }
        }
    }

    #[test]
    fn fuzz_thermal_classification_and_aggregation() {
        let (seed, iters) = thermal_fuzz_config();
        let mut state = seed ^ 0xDEAD_BEEF_CAFE_BABE;
        let chips = [
            ChipFamily::AppleM1,
            ChipFamily::AppleM2,
            ChipFamily::AppleM3,
            ChipFamily::AppleM4,
            ChipFamily::AppleOther,
            ChipFamily::Intel,
        ];
        let key_tokens = [
            "Tp",
            "Te",
            "Tf",
            "TC",
            "Tg",
            "TB",
            "TH",
            "Tm",
            "TW",
            "Ts",
            "TCHP",
            "TCMz",
            "TCMb",
            "00",
            "05",
            "gpu",
            "CPU",
            "tdie",
            "tdev",
            "tcal",
            "NAND",
            "gas gauge",
            "memory",
            "wifi",
            "M1",
            "M2",
            "M3",
            "M4",
            "Intel",
            " ",
            "_",
            "🦀",
        ];
        let temp_edges = [
            -273.15_f32,
            0.0,
            9.9,
            10.0,
            45.5,
            120.0,
            120.1,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ];

        for iter in 0..iters {
            let count = 1 + ((next_splitmix64(&mut state) as usize) % 16);
            let mut readings = Vec::with_capacity(count);
            for _ in 0..count {
                let token_count = 1 + ((next_splitmix64(&mut state) as usize) % 4);
                let mut name = String::new();
                for _ in 0..token_count {
                    let tok = key_tokens[(next_splitmix64(&mut state) as usize) % key_tokens.len()];
                    name.push_str(tok);
                }
                let _ = parse_chip_family(&name);
                let _ = classify_smc_key(&name);
                let _ = classify_hid_sensor_name(&name);

                let temp = if next_splitmix64(&mut state).is_multiple_of(2) {
                    temp_edges[(next_splitmix64(&mut state) as usize) % temp_edges.len()]
                } else {
                    f32::from_bits(next_splitmix64(&mut state) as u32)
                };
                readings.push((name, temp));
            }

            let chip = chips[(next_splitmix64(&mut state) as usize) % chips.len()];
            let (smc_avg, _, smc_sensors) = process_smc_readings(&readings, chip);
            if let Some(avg) = smc_avg {
                assert!(
                    avg.is_finite() && (10.0..=120.0).contains(&avg),
                    "seed={seed} iter={iter} invalid smc_avg={avg}"
                );
            }
            for s in &smc_sensors {
                assert!(
                    s.temperature_c.is_finite() && (10.0..=120.0).contains(&s.temperature_c),
                    "seed={seed} iter={iter} invalid smc sensor temp={:?}",
                    s
                );
            }

            let (hid_avg, _, hid_sensors) = process_hid_readings(&readings);
            if let Some(avg) = hid_avg {
                assert!(
                    avg.is_finite() && (10.0..=120.0).contains(&avg),
                    "seed={seed} iter={iter} invalid hid_avg={avg}"
                );
            }
            let mut seen_ids = HashSet::with_capacity(hid_sensors.len());
            for s in &hid_sensors {
                assert!(
                    s.temperature_c.is_finite() && (10.0..=120.0).contains(&s.temperature_c),
                    "seed={seed} iter={iter} invalid hid sensor temp={:?}",
                    s
                );
                assert!(
                    seen_ids.insert(s.id.as_str()),
                    "seed={seed} iter={iter} duplicate hid sensor id={}",
                    s.id
                );
            }
        }
    }
}
