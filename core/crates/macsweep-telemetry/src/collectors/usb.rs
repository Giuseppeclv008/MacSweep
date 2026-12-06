//! IOKit `IOUSBHostDevice` connected USB peripherals collector.

use std::ffi::{c_char, c_void};

use core_foundation::base::TCFType;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef, CFMutableDictionaryRef};
use core_foundation_sys::base::kCFAllocatorDefault;
use macsweep_domain::models::{TelemetrySnapshot, UsbDevice};
use macsweep_domain::ports::TelemetryCollector;

use super::cf::{
    cstr_from_fixed_buf, dict_get_bool, dict_get_i64, dict_get_string, kIOMainPortDefault,
    IOIteratorNext, IORegistryEntryCreateCFProperties, IORegistryEntryGetName,
    IOServiceGetMatchingServices, IOServiceMatching, OwnedIoObject,
};

const USB_HUB_DEVICE_CLASS: i64 = 9;

/// Enumerates attached USB peripherals via `IOUSBHostDevice`, filtering internal root hubs.
#[derive(Debug, Default, Clone, Copy)]
pub struct IoKitUsbCollector;

impl TelemetryCollector for IoKitUsbCollector {
    /// Returns the collector identifier (`"usb"`).
    fn id(&self) -> &'static str {
        "iokit_usb"
    }

    /// Marks USB enumeration as non-lightweight so IOKit matching runs less frequently.
    fn is_lightweight(&self) -> bool {
        false
    }

    /// Populates `out.usb_devices` with connected external USB peripherals.
    fn collect(&self, out: &mut TelemetrySnapshot) {
        out.usb_devices = enumerate_usb_devices();
    }
}

/// Traverses the IOKit USB registry to collect connected external USB devices.
fn enumerate_usb_devices() -> Vec<UsbDevice> {
    // SAFETY: `"IOUSBHostDevice"` is a static NUL-terminated IOKit class name.
    let matching = unsafe { IOServiceMatching(c"IOUSBHostDevice".as_ptr()) };
    if matching.is_null() {
        return Vec::new();
    }

    let mut iter_raw = 0;
    // SAFETY: `matching` ownership transfers to `IOServiceGetMatchingServices`.
    let kr =
        unsafe { IOServiceGetMatchingServices(kIOMainPortDefault, matching.cast(), &mut iter_raw) };
    if kr != libc::KERN_SUCCESS || iter_raw == 0 {
        return Vec::new();
    }
    let iter = OwnedIoObject(iter_raw);

    let mut devices = Vec::new();
    loop {
        // SAFETY: `iter.0` is a valid IOKit service iterator.
        let service_raw = unsafe { IOIteratorNext(iter.0) };
        if service_raw == 0 {
            break;
        }
        let service = OwnedIoObject(service_raw);

        let mut name_buf = [0 as c_char; 128];
        // SAFETY: `service.0` is a valid IORegistry entry; `name_buf` is an `io_name_t` (128 bytes).
        let name_kr = unsafe { IORegistryEntryGetName(service.0, name_buf.as_mut_ptr()) };
        let registry_name = if name_kr == libc::KERN_SUCCESS {
            cstr_from_fixed_buf(&name_buf)
        } else {
            String::new()
        };

        let mut props_raw: CFMutableDictionaryRef = std::ptr::null_mut();
        // SAFETY: `service.0` is valid; `props_raw` receives a retained CFDictionary on success.
        let props_kr = unsafe {
            IORegistryEntryCreateCFProperties(service.0, &mut props_raw, kCFAllocatorDefault, 0)
        };

        let (product, vendor, speed_mbps, device_class, is_built_in) =
            if props_kr == libc::KERN_SUCCESS && !props_raw.is_null() {
                // SAFETY: `props_raw` follows Create rule from `IORegistryEntryCreateCFProperties`.
                let props: CFDictionary<*const c_void, *const c_void> =
                    unsafe { TCFType::wrap_under_create_rule(props_raw as CFDictionaryRef) };

                let product = dict_get_string(&props, "kUSBProductString")
                    .or_else(|| dict_get_string(&props, "USB Product Name"));
                let vendor = dict_get_string(&props, "kUSBVendorString")
                    .or_else(|| dict_get_string(&props, "USB Vendor Name"));
                let speed_mbps = usb_speed_to_mbps(
                    dict_get_i64(&props, "USBSpeed"),
                    dict_get_i64(&props, "UsbLinkSpeed"),
                    dict_get_i64(&props, "Device Speed"),
                );
                let device_class = dict_get_i64(&props, "bDeviceClass");
                let is_built_in = dict_get_bool(&props, "Built-In")
                    .or_else(|| {
                        dict_get_string(&props, "non-removable")
                            .map(|v| v.eq_ignore_ascii_case("yes"))
                    })
                    .unwrap_or(false);

                (product, vendor, speed_mbps, device_class, is_built_in)
            } else {
                (None, None, None, None, false)
            };

        if is_internal_root_hub(
            &registry_name,
            product.as_deref(),
            device_class,
            is_built_in,
        ) {
            continue;
        }

        let name = product
            .filter(|p| !p.is_empty())
            .or_else(|| (!registry_name.is_empty()).then_some(registry_name))
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }

        devices.push(UsbDevice {
            name,
            vendor,
            speed_mbps,
            is_internal: is_built_in,
        });
    }

    devices.sort_by(|a, b| {
        a.is_internal
            .cmp(&b.is_internal)
            .then_with(|| a.name.cmp(&b.name))
    });
    devices
}

/// Returns `true` when an entry represents an internal Apple root hub or host controller to skip.
pub(crate) fn is_internal_root_hub(
    registry_name: &str,
    product: Option<&str>,
    device_class: Option<i64>,
    is_built_in: bool,
) -> bool {
    let lower_reg = registry_name.to_ascii_lowercase();
    let lower_prod = product.unwrap_or_default().to_ascii_lowercase();

    if lower_reg.contains("root hub")
        || lower_prod.contains("root hub")
        || lower_reg.contains("xhci")
        || lower_reg.contains("ehci")
        || lower_reg.contains("ohci")
        || lower_reg.contains("uhci")
    {
        return true;
    }

    if device_class == Some(USB_HUB_DEVICE_CLASS) && is_built_in {
        return true;
    }

    product.is_none()
        && (registry_name == "IOUSBHostDevice" || registry_name.starts_with("IOUSBHostDevice@"))
}

/// Maps IOKit USB device speed codes into approximate Mbps throughput values.
pub(crate) fn usb_speed_to_mbps(
    usb_speed: Option<i64>,
    link_speed_bps: Option<i64>,
    legacy_speed: Option<i64>,
) -> Option<u32> {
    if let Some(code) = usb_speed {
        // Matches `enum tIOUSBHostConnectionSpeed` in `<IOKit/usb/IOUSBHostFamilyDefinitions.h>`.
        return match code {
            1 => Some(12),
            2 => Some(1),
            3 => Some(480),
            4 => Some(5_000),
            5 => Some(10_000),
            6 => Some(20_000),
            _ => None,
        };
    }

    if let Some(bps) = link_speed_bps {
        if bps >= 1_000_000 {
            return u32::try_from(bps / 1_000_000).ok();
        }
    }

    legacy_speed.and_then(|code| match code {
        0 => Some(1),
        1 => Some(12),
        2 => Some(480),
        3 => Some(5_000),
        4 => Some(10_000),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::{is_internal_root_hub, usb_speed_to_mbps};

    #[test]
    fn filters_internal_root_hubs_but_keeps_external_peripherals_and_hubs() {
        assert!(is_internal_root_hub(
            "AppleUSBXHCIFL1100 Root Hub",
            Some("XHCI Root Hub SS Simulation"),
            Some(9),
            true
        ));
        assert!(is_internal_root_hub(
            "IOUSBHostDevice@01100000",
            None,
            None,
            false
        ));
        assert!(is_internal_root_hub(
            "Internal USB Hub",
            Some("USB3.1 Hub"),
            Some(9),
            true
        ));

        // External USB hub or adapter should remain visible.
        assert!(!is_internal_root_hub(
            "USB Type-C Digital AV Adapter",
            Some("USB Type-C Digital AV Adapter"),
            Some(0),
            false
        ));
        assert!(!is_internal_root_hub(
            "USB3.0 Hub",
            Some("CalDigit TS4 Hub"),
            Some(9),
            false
        ));
    }

    #[test]
    fn maps_iousbhost_speed_enum_to_mbps() {
        assert_eq!(usb_speed_to_mbps(Some(1), None, None), Some(12));
        assert_eq!(usb_speed_to_mbps(Some(3), None, None), Some(480));
        assert_eq!(usb_speed_to_mbps(Some(4), None, None), Some(5_000));
        assert_eq!(usb_speed_to_mbps(Some(5), None, None), Some(10_000));
        assert_eq!(usb_speed_to_mbps(None, Some(480_000_000), None), Some(480));
        assert_eq!(usb_speed_to_mbps(Some(0), None, None), None);
    }
}
