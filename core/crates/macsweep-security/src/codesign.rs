//! Apple `Security.framework` static code signature verification adapter.

use std::ffi::c_void;
use std::fs;
use std::path::Path;

use core_foundation::array::CFArray;
use core_foundation::base::{CFRelease, CFType, CFTypeRef, TCFType};
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use core_foundation::url::{CFURLRef, CFURL};
use macsweep_domain::models::{SignatureInfo, SignatureStatus};
use macsweep_domain::ports::CodeSignatureVerifier;

const ERR_SEC_SUCCESS: i32 = 0;
const ERR_SEC_CS_STATIC_CODE_NOT_FOUND: i32 = -67068;
const ERR_SEC_CS_UNSIGNED: i32 = -67062;

const K_SEC_CS_DEFAULT_FLAGS: u32 = 0;
const K_SEC_CS_CHECK_ALL_ARCHITECTURES: u32 = 1 << 0;
const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
const K_SEC_CS_NO_NETWORK_ACCESS: u32 = 1 << 29;
const K_SEC_CODE_SIGNATURE_ADHOC: u32 = 0x0002;

#[repr(C)]
struct OpaqueSecStaticCode(c_void);
type SecStaticCodeRef = *const OpaqueSecStaticCode;

#[repr(C)]
struct OpaqueSecCertificate(c_void);
type SecCertificateRef = *const OpaqueSecCertificate;

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecCodeInfoIdentifier: CFStringRef;
    static kSecCodeInfoFlags: CFStringRef;
    static kSecCodeInfoCertificates: CFStringRef;
    static kSecCodeInfoTeamIdentifier: CFStringRef;

    /// Creates a `SecStaticCodeRef` handle for the filesystem object at `path`.
    fn SecStaticCodeCreateWithPath(
        path: CFURLRef,
        flags: u32,
        static_code: *mut SecStaticCodeRef,
    ) -> i32;

    /// Validates the code signature of a static code object against system requirements.
    fn SecStaticCodeCheckValidity(
        static_code: SecStaticCodeRef,
        flags: u32,
        requirement: *const c_void,
    ) -> i32;

    /// Copies code-signing metadata and certificates for a static code object.
    fn SecCodeCopySigningInformation(
        code: SecStaticCodeRef,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> i32;

    /// Returns a human-readable summary string for a signing certificate.
    fn SecCertificateCopySubjectSummary(certificate: SecCertificateRef) -> CFStringRef;
}

struct OwnedStaticCode(SecStaticCodeRef);

impl Drop for OwnedStaticCode {
    /// Releases the retained `SecStaticCodeRef` when dropped.
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was retained by `SecStaticCodeCreateWithPath`.
            unsafe {
                CFRelease(self.0 as CFTypeRef);
            }
        }
    }
}

/// Verifies macOS code signatures via Apple's `Security.framework` C APIs.
#[derive(Debug, Default, Clone, Copy)]
pub struct AppleSecurityFrameworkVerifier;

impl CodeSignatureVerifier for AppleSecurityFrameworkVerifier {
    /// Evaluates static code signature validity across all architectures without network OCSP calls.
    fn verify(&self, path: &Path) -> SignatureInfo {
        if let Err(err) = fs::metadata(path) {
            if err.kind() == std::io::ErrorKind::NotFound {
                return missing_binary();
            }
        }

        let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let Some(url) = CFURL::from_path(&resolved, resolved.is_dir()) else {
            return invalid_signature();
        };

        let mut static_code: SecStaticCodeRef = std::ptr::null();
        // SAFETY: `url` is a valid retained `CFURLRef`; `static_code` out-pointer receives retained ref on `ERR_SEC_SUCCESS`.
        let create_status = unsafe {
            SecStaticCodeCreateWithPath(
                url.as_concrete_TypeRef(),
                K_SEC_CS_DEFAULT_FLAGS,
                &mut static_code,
            )
        };
        if create_status != ERR_SEC_SUCCESS || static_code.is_null() {
            return match create_status {
                ERR_SEC_CS_STATIC_CODE_NOT_FOUND => missing_binary(),
                ERR_SEC_CS_UNSIGNED => unsigned_signature(),
                _ => invalid_signature(),
            };
        }
        let owned_code = OwnedStaticCode(static_code);

        // SAFETY: `owned_code.0` is valid and non-null; `K_SEC_CS_NO_NETWORK_ACCESS` prevents network OCSP stalls
        // and `K_SEC_CS_CHECK_ALL_ARCHITECTURES` validates every slice of universal binaries.
        let validity_status = unsafe {
            SecStaticCodeCheckValidity(
                owned_code.0,
                K_SEC_CS_NO_NETWORK_ACCESS | K_SEC_CS_CHECK_ALL_ARCHITECTURES,
                std::ptr::null(),
            )
        };

        match validity_status {
            ERR_SEC_SUCCESS => extract_signing_info(owned_code.0),
            ERR_SEC_CS_UNSIGNED => unsigned_signature(),
            ERR_SEC_CS_STATIC_CODE_NOT_FOUND => missing_binary(),
            _ => invalid_signature(),
        }
    }
}

/// Extracts signing authority, team ID, and ad-hoc flags from a valid `SecStaticCodeRef`.
fn extract_signing_info(static_code: SecStaticCodeRef) -> SignatureInfo {
    let mut info_ref: CFDictionaryRef = std::ptr::null();
    // SAFETY: `static_code` is valid; `info_ref` receives a retained `CFDictionaryRef` on success.
    let status = unsafe {
        SecCodeCopySigningInformation(static_code, K_SEC_CS_SIGNING_INFORMATION, &mut info_ref)
    };
    if status != ERR_SEC_SUCCESS || info_ref.is_null() {
        return invalid_signature();
    }

    // SAFETY: `info_ref` follows Create Rule from `SecCodeCopySigningInformation`.
    let dict: CFDictionary<*const c_void, *const c_void> =
        unsafe { TCFType::wrap_under_create_rule(info_ref) };

    // Per SecCode.h, `kSecCodeInfoIdentifier` is absent iff the binary is unsigned.
    // SAFETY: `kSecCodeInfoIdentifier` is an immutable framework global `CFStringRef`.
    let has_identifier = unsafe { dict.contains_key(&(kSecCodeInfoIdentifier as *const c_void)) };
    if !has_identifier {
        return unsigned_signature();
    }

    // SAFETY: `kSecCodeInfoFlags` is an immutable framework global `CFStringRef`.
    let flags = unsafe { dict_get_u32(&dict, kSecCodeInfoFlags) }.unwrap_or(0);
    if (flags & K_SEC_CODE_SIGNATURE_ADHOC) != 0 {
        return SignatureInfo {
            status: SignatureStatus::AdHoc,
            signing_authority: None,
            team_id: None,
        };
    }

    // SAFETY: `kSecCodeInfoTeamIdentifier` is an immutable framework global `CFStringRef`.
    let team_id = unsafe { dict_get_string(&dict, kSecCodeInfoTeamIdentifier) };
    // SAFETY: `kSecCodeInfoCertificates` is an immutable framework global `CFStringRef`.
    let signing_authority =
        unsafe { dict_get_leaf_certificate_summary(&dict, kSecCodeInfoCertificates) };

    SignatureInfo {
        status: SignatureStatus::Valid,
        signing_authority,
        team_id,
    }
}

/// Borrows a typed `CFType` value for `key` from a signing-information dictionary.
unsafe fn dict_get_cf_type(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: CFStringRef,
) -> Option<CFType> {
    if key.is_null() {
        return None;
    }
    let raw = *dict.find(key as *const c_void)?;
    if raw.is_null() {
        return None;
    }
    Some(TCFType::wrap_under_get_rule(raw))
}

/// Reads an unsigned 32-bit integer value for `key` from a signing-information dictionary.
unsafe fn dict_get_u32(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: CFStringRef,
) -> Option<u32> {
    let cf_val = dict_get_cf_type(dict, key)?;
    let num = cf_val.downcast::<CFNumber>()?;
    num.to_i64().map(|v| v as u32)
}

/// Reads a non-empty UTF-8 string value for `key` from a signing-information dictionary.
unsafe fn dict_get_string(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: CFStringRef,
) -> Option<String> {
    let cf_val = dict_get_cf_type(dict, key)?;
    let s = cf_val.downcast::<CFString>()?.to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Extracts the subject summary from the leaf X.509 certificate in `key`'s certificate array.
unsafe fn dict_get_leaf_certificate_summary(
    dict: &CFDictionary<*const c_void, *const c_void>,
    key: CFStringRef,
) -> Option<String> {
    let cf_val = dict_get_cf_type(dict, key)?;
    let certs = cf_val.downcast::<CFArray>()?;
    if certs.is_empty() {
        return None;
    }
    let leaf_raw = *certs.get(0)?;
    if leaf_raw.is_null() {
        return None;
    }
    let summary_ref = SecCertificateCopySubjectSummary(leaf_raw as SecCertificateRef);
    if summary_ref.is_null() {
        return None;
    }
    let summary: CFString = TCFType::wrap_under_create_rule(summary_ref);
    let text = summary.to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Returns a `SignatureInfo` representing a missing executable on disk.
fn missing_binary() -> SignatureInfo {
    SignatureInfo {
        status: SignatureStatus::MissingBinary,
        signing_authority: None,
        team_id: None,
    }
}

/// Returns a `SignatureInfo` representing an unsigned binary.
fn unsigned_signature() -> SignatureInfo {
    SignatureInfo {
        status: SignatureStatus::Unsigned,
        signing_authority: None,
        team_id: None,
    }
}

/// Returns a `SignatureInfo` representing a tampered or invalid code signature.
fn invalid_signature() -> SignatureInfo {
    SignatureInfo {
        status: SignatureStatus::Invalid,
        signing_authority: None,
        team_id: None,
    }
}
