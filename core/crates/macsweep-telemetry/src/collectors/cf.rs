//! Shared CoreFoundation and IOKit RAII wrappers and dictionary helpers.

use std::ffi::{c_char, c_void};

use core_foundation::base::{CFRelease, CFType, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef, CFMutableDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::CFAllocatorRef;

pub(crate) type IoObject = u32;

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    pub(crate) static kIOMainPortDefault: libc::mach_port_t;

    pub(crate) fn IOObjectRelease(object: IoObject) -> libc::kern_return_t;
    pub(crate) fn IOIteratorNext(iterator: IoObject) -> IoObject;
    pub(crate) fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
    pub(crate) fn IOServiceGetMatchingServices(
        main_port: libc::mach_port_t,
        matching: CFDictionaryRef,
        existing: *mut IoObject,
    ) -> libc::kern_return_t;
    pub(crate) fn IORegistryEntryCreateCFProperties(
        entry: IoObject,
        properties: *mut CFMutableDictionaryRef,
        allocator: CFAllocatorRef,
        options: u32,
    ) -> libc::kern_return_t;
    pub(crate) fn IORegistryEntryGetName(entry: IoObject, name: *mut c_char)
        -> libc::kern_return_t;
}

/// RAII wrapper for an IOKit `io_object_t` handle released via `IOObjectRelease`.
pub(crate) struct OwnedIoObject(pub(crate) IoObject);

impl Drop for OwnedIoObject {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is an owned non-zero IOKit object handle.
            unsafe {
                IOObjectRelease(self.0);
            }
        }
    }
}

/// RAII wrapper for a raw CoreFoundation reference following the Create/Copy rule.
pub(crate) struct OwnedCfRef(pub(crate) CFTypeRef);

impl Drop for OwnedCfRef {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was retained under CoreFoundation Create/Copy rules.
            unsafe {
                CFRelease(self.0);
            }
        }
    }
}

/// RAII wrapper for a Mach host port handle from `mach_host_self()`.
pub(crate) struct MachHostPort(pub(crate) libc::mach_port_t);

impl MachHostPort {
    pub(crate) fn acquire() -> Self {
        // SAFETY: `mach_host_self()` returns a send right to the host port.
        #[allow(deprecated)]
        let port = unsafe { libc::mach_host_self() };
        Self(port)
    }
}

impl Drop for MachHostPort {
    fn drop(&mut self) {
        extern "C" {
            fn mach_port_deallocate(
                task: libc::mach_port_t,
                name: libc::mach_port_t,
            ) -> libc::kern_return_t;
        }
        if self.0 != 0 {
            // SAFETY: `mach_task_self()` returns our task port and `self.0` is an owned send right.
            #[allow(deprecated)]
            unsafe {
                mach_port_deallocate(libc::mach_task_self(), self.0);
            }
        }
    }
}

pub(crate) fn mach_task_self_port() -> libc::mach_port_t {
    // SAFETY: reads the process's immutable Mach task self port.
    #[allow(deprecated)]
    unsafe {
        libc::mach_task_self()
    }
}

/// Looks up a string key in an untyped CoreFoundation dictionary.
pub(crate) fn dict_get_cf_type(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: &str,
) -> Option<CFType> {
    let cf_key = CFString::new(key);
    let raw = *dict.find(cf_key.as_CFTypeRef())?;
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is a non-null CoreFoundation object borrowed from `dict`.
    Some(unsafe { TCFType::wrap_under_get_rule(raw) })
}

pub(crate) fn dict_get_string(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: &str,
) -> Option<String> {
    let val = dict_get_cf_type(dict, key)?;
    let s = val.downcast::<CFString>()?.to_string();
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(crate) fn dict_get_i64(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: &str,
) -> Option<i64> {
    let val = dict_get_cf_type(dict, key)?;
    val.downcast::<CFNumber>()?.to_i64()
}

pub(crate) fn dict_get_bool(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: &str,
) -> Option<bool> {
    let val = dict_get_cf_type(dict, key)?;
    if let Some(b) = val.downcast::<CFBoolean>() {
        return Some(bool::from(b));
    }
    val.downcast::<CFNumber>()?.to_i64().map(|n| n != 0)
}

pub(crate) fn dict_get_dict(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: &str,
) -> Option<CFDictionary<*const c_void, *const c_void>> {
    dict_get_cf_type(dict, key)?.downcast::<CFDictionary>()
}

/// Decodes a NUL-terminated C string from a fixed-size `c_char` buffer safely.
pub(crate) fn cstr_from_fixed_buf(buf: &[c_char]) -> String {
    let bytes: &[u8] =
        // SAFETY: `c_char` and `u8` have identical size and alignment (1 byte).
        unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) };
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).trim().to_string()
}
