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

    /// Decrements the retain count of an `IOKit` object handle.
    pub(crate) fn IOObjectRelease(object: IoObject) -> libc::kern_return_t;
    /// Advances an `IOKit` service iterator and returns the next matching object.
    pub(crate) fn IOIteratorNext(iterator: IoObject) -> IoObject;
    /// Builds an `IOKit` matching dictionary for a named driver or service class.
    pub(crate) fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
    /// Returns the first `IOKit` service matching `matching`, consuming one reference to it.
    pub(crate) fn IOServiceGetMatchingService(
        main_port: libc::mach_port_t,
        matching: CFDictionaryRef,
    ) -> IoObject;
    /// Populates an iterator over `IOKit` registry services matching the given dictionary.
    pub(crate) fn IOServiceGetMatchingServices(
        main_port: libc::mach_port_t,
        matching: CFDictionaryRef,
        existing: *mut IoObject,
    ) -> libc::kern_return_t;
    /// Opens a user-client connection to an `IOKit` service handle.
    pub(crate) fn IOServiceOpen(
        service: IoObject,
        owning_task: libc::mach_port_t,
        connect_type: u32,
        connect: *mut IoObject,
    ) -> libc::kern_return_t;
    /// Closes an `IOKit` user-client connection opened via `IOServiceOpen`.
    pub(crate) fn IOServiceClose(connect: IoObject) -> libc::kern_return_t;
    /// Invokes a structure-based selector method on an open `IOKit` user-client connection.
    pub(crate) fn IOConnectCallStructMethod(
        connection: IoObject,
        selector: u32,
        input_struct: *const c_void,
        input_struct_cnt: usize,
        output_struct: *mut c_void,
        output_struct_cnt: *mut usize,
    ) -> libc::kern_return_t;
    /// Allocates a `CoreFoundation` dictionary containing all properties of an `IOKit` entry.
    pub(crate) fn IORegistryEntryCreateCFProperties(
        entry: IoObject,
        properties: *mut CFMutableDictionaryRef,
        allocator: CFAllocatorRef,
        options: u32,
    ) -> libc::kern_return_t;
    /// Copies the C-string name of an `IOKit` registry entry into `name`.
    pub(crate) fn IORegistryEntryGetName(entry: IoObject, name: *mut c_char)
        -> libc::kern_return_t;
}

/// RAII wrapper for an IOKit `io_object_t` handle released via `IOObjectRelease`.
pub(crate) struct OwnedIoObject(pub(crate) IoObject);

impl Drop for OwnedIoObject {
    /// Releases the underlying IOKit object handle via `IOObjectRelease`.
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is an owned non-zero IOKit object handle.
            unsafe {
                IOObjectRelease(self.0);
            }
        }
    }
}

/// RAII wrapper for an IOKit `io_connect_t` handle closed via `IOServiceClose`.
pub(crate) struct OwnedIoConnect(pub(crate) IoObject);

impl Drop for OwnedIoConnect {
    /// Closes the underlying IOKit connection handle via `IOServiceClose`.
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is an owned non-zero IOKit user-client connection.
            unsafe {
                IOServiceClose(self.0);
            }
        }
    }
}

/// RAII wrapper for a raw CoreFoundation reference following the Create/Copy rule.
pub(crate) struct OwnedCfRef(pub(crate) CFTypeRef);

impl Drop for OwnedCfRef {
    /// Releases the retained CoreFoundation reference via `CFRelease`.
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
    /// Acquires a send right to the current Mach host port via `mach_host_self`.
    pub(crate) fn acquire() -> Self {
        // SAFETY: `mach_host_self()` returns a send right to the host port.
        #[allow(deprecated)]
        let port = unsafe { libc::mach_host_self() };
        Self(port)
    }
}

impl Drop for MachHostPort {
    /// Deallocates the owned Mach host port send right.
    fn drop(&mut self) {
        extern "C" {
            /// Releases a Mach port right held by the current task.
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

/// Returns the current process's Mach task port via `mach_task_self`.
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

/// Reads a trimmed non-empty string property for `key` from `dict`.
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

/// Reads a signed 64-bit integer property for `key` from `dict`.
pub(crate) fn dict_get_i64(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: &str,
) -> Option<i64> {
    let val = dict_get_cf_type(dict, key)?;
    val.downcast::<CFNumber>()?.to_i64()
}

/// Reads a boolean (or numeric non-zero) property for `key` from `dict`.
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

/// Reads a nested CoreFoundation dictionary property for `key` from `dict`.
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
