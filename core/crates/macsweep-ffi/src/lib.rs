//! C-ABI Composition Root exposing MacSweep core use cases to Swift via `macsweep_core.h`.

pub mod composition;
pub mod duplicate_registry;
pub mod fda;
pub mod scan_registry;

use std::any::Any;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use macsweep_domain::models::{
    CleanError, CleanReport, CleanRequest, DisableAgentReport, DuplicateScanOptions,
    DuplicateScanPollResponse, ErrorCode, FfiResponse, ReleaseSignatureVerification, ScanOptions,
    ScanPollResponse, SecurityFinding, TelemetrySnapshot,
};
use serde::{Deserialize, Serialize};

use crate::duplicate_registry::global_duplicate_scan_registry;
use crate::scan_registry::global_scan_registry;

/// Initializes logger and global configuration overrides.
///
/// `config_json` may be `NULL` for default configuration.
/// Returns `0` on success, or non-zero on invalid UTF-8, invalid JSON, or internal panic.
///
/// # Safety
///
/// If `config_json` is non-null, it must point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn macsweep_init(config_json: *const c_char) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let cfg_str = if config_json.is_null() {
            None
        } else {
            let Ok(s) = CStr::from_ptr(config_json).to_str() else {
                return -1;
            };
            Some(s)
        };

        match composition::init_config(cfg_str) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }));

    res.unwrap_or(-1)
}

/// Captures a synchronous hardware/system telemetry snapshot.
///
/// `include_devices == 0` runs minimal lightweight collectors only; non-zero runs full collection.
/// Caller MUST free the returned non-NULL string via [`macsweep_free_string`].
#[no_mangle]
pub extern "C" fn macsweep_telemetry_snapshot(include_devices: i32) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let snapshot = composition::telemetry_use_case().collect(include_devices != 0);
        into_c_json(&FfiResponse::ok(snapshot))
    }));

    res.unwrap_or_else(panic_response::<TelemetrySnapshot>)
}

/// Starts an asynchronous Smart Scan on a background thread.
///
/// `options_json` may be `NULL` for defaults.
/// Returns a monotonic `scan_id > 0` on success, or `0` on invalid options or spawn failure.
///
/// # Safety
///
/// If `options_json` is non-null, it must point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn macsweep_smart_scan_start(options_json: *const c_char) -> u64 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let opt_str = if options_json.is_null() {
            None
        } else {
            let Ok(s) = CStr::from_ptr(options_json).to_str() else {
                return 0;
            };
            Some(s)
        };

        let Ok(options) = ScanOptions::from_json_opt(opt_str) else {
            return 0;
        };

        global_scan_registry().start(options).unwrap_or(0)
    }));

    res.unwrap_or(0)
}

/// Polls progress or final results for `scan_id`.
///
/// Caller MUST free the returned non-NULL string via [`macsweep_free_string`].
#[no_mangle]
pub extern "C" fn macsweep_smart_scan_poll(scan_id: u64) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        match global_scan_registry().poll(scan_id) {
            Some(poll) => into_c_json(&FfiResponse::ok(poll)),
            None => into_c_json(&FfiResponse::<ScanPollResponse>::err(
                ErrorCode::UnknownScanId,
                format!("unknown scan_id {scan_id}"),
            )),
        }
    }));

    res.unwrap_or_else(panic_response::<ScanPollResponse>)
}

/// Signals cancellation for an active `scan_id`.
///
/// Returns `0` if `scan_id` exists, or `-1` if unknown.
#[no_mangle]
pub extern "C" fn macsweep_smart_scan_cancel(scan_id: u64) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if global_scan_registry().cancel(scan_id) {
            0
        } else {
            -1
        }
    }));

    res.unwrap_or(-1)
}

/// Releases resources held for a finished or cancelled `scan_id`. Safe no-op if unknown.
#[no_mangle]
pub extern "C" fn macsweep_smart_scan_drop(scan_id: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        global_scan_registry().drop_scan(scan_id);
    }));
}

/// Starts an asynchronous duplicate file scan on a background thread.
///
/// `options_json` may be `NULL` for defaults.
/// Returns a monotonic `scan_id > 0` on success, or `0` on invalid UTF-8, invalid JSON, or spawn failure.
///
/// # Safety
///
/// If `options_json` is non-null, it must point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn macsweep_duplicate_scan_start(options_json: *const c_char) -> u64 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let opt_str = if options_json.is_null() {
            None
        } else {
            let Ok(s) = CStr::from_ptr(options_json).to_str() else {
                return 0;
            };
            Some(s)
        };

        let Ok(options) = DuplicateScanOptions::from_json_opt(opt_str) else {
            return 0;
        };

        global_duplicate_scan_registry().start(options).unwrap_or(0)
    }));

    res.unwrap_or(0)
}

/// Polls progress or final results for a duplicate file `scan_id`.
///
/// Caller MUST free the returned non-NULL string via [`macsweep_free_string`].
#[no_mangle]
pub extern "C" fn macsweep_duplicate_scan_poll(scan_id: u64) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        match global_duplicate_scan_registry().poll(scan_id) {
            Some(poll) => into_c_json(&FfiResponse::ok(poll)),
            None => into_c_json(&FfiResponse::<DuplicateScanPollResponse>::err(
                ErrorCode::UnknownScanId,
                format!("unknown scan_id {scan_id}"),
            )),
        }
    }));

    res.unwrap_or_else(panic_response::<DuplicateScanPollResponse>)
}

/// Signals cancellation for an active duplicate file `scan_id`.
///
/// Returns `0` if `scan_id` exists, or `-1` if unknown.
#[no_mangle]
pub extern "C" fn macsweep_duplicate_scan_cancel(scan_id: u64) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if global_duplicate_scan_registry().cancel(scan_id) {
            0
        } else {
            -1
        }
    }));

    res.unwrap_or(-1)
}

/// Releases resources held for a finished or cancelled duplicate file `scan_id`. Safe no-op if unknown.
#[no_mangle]
pub extern "C" fn macsweep_duplicate_scan_drop(scan_id: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        global_duplicate_scan_registry().drop_scan(scan_id);
    }));
}

/// Validates and executes cleanup targets (dry-run or actual Trash/permanent deletion).
///
/// Caller MUST free the returned non-NULL string via [`macsweep_free_string`].
///
/// # Safety
///
/// `request_json` must either be `NULL` or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn macsweep_clean_execute(request_json: *const c_char) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let raw = match cstr_to_str(request_json, "request_json") {
            Ok(s) => s,
            Err(msg) => {
                return into_c_json(&FfiResponse::<CleanReport>::err(
                    ErrorCode::InvalidInput,
                    msg,
                ));
            }
        };

        let req = match CleanRequest::from_json_str(raw) {
            Ok(req) => req,
            Err(err) => {
                return into_c_json(&FfiResponse::<CleanReport>::err(
                    ErrorCode::InvalidInput,
                    format!("invalid CleanRequest JSON: {err}"),
                ));
            }
        };

        let adapters = composition::build_clean_adapters();
        let report = adapters.as_use_case().execute(&req);
        into_c_json(&FfiResponse::ok(report))
    }));

    res.unwrap_or_else(panic_response::<CleanReport>)
}

/// Disables a user-level LaunchAgent (`~/Library/LaunchAgents/*.plist`) via `launchctl bootout` + Trash.
///
/// Caller MUST free the returned non-NULL string via [`macsweep_free_string`].
///
/// # Safety
///
/// `plist_path` must either be `NULL` or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn macsweep_disable_user_agent(plist_path: *const c_char) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let raw = match cstr_to_str(plist_path, "plist_path") {
            Ok(s) if !s.trim().is_empty() => s,
            Ok(_) => {
                return into_c_json(&FfiResponse::<DisableAgentReport>::err(
                    ErrorCode::InvalidInput,
                    "plist_path must not be empty",
                ));
            }
            Err(msg) => {
                return into_c_json(&FfiResponse::<DisableAgentReport>::err(
                    ErrorCode::InvalidInput,
                    msg,
                ));
            }
        };

        let adapters = composition::build_clean_adapters();
        match adapters.as_use_case().disable_user_agent(Path::new(raw)) {
            Ok(report) => into_c_json(&FfiResponse::ok(report)),
            Err(CleanError::Safety(err)) => into_c_json(&FfiResponse::<DisableAgentReport>::err(
                ErrorCode::SafetyRejected,
                err.to_string(),
            )),
            Err(CleanError::ConfirmationRequired(msg)) => {
                into_c_json(&FfiResponse::<DisableAgentReport>::err(
                    ErrorCode::ConfirmationRequired,
                    msg,
                ))
            }
            Err(err) => into_c_json(&FfiResponse::<DisableAgentReport>::err(
                ErrorCode::IoError,
                err.to_string(),
            )),
        }
    }));

    res.unwrap_or_else(panic_response::<DisableAgentReport>)
}

/// Executes the explicit on-demand Login Items / BTM audit (`sfltool dumpbtm`).
///
/// Caller MUST free the returned non-NULL string via [`macsweep_free_string`].
#[no_mangle]
pub extern "C" fn macsweep_scan_login_items() -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let built = composition::build_login_items_audit();
        match built.use_case.run(&built.security_ctx) {
            Ok(findings) => into_c_json(&FfiResponse::ok(findings)),
            Err(err) => into_c_json(&FfiResponse::<Vec<SecurityFinding>>::err(
                ErrorCode::IoError,
                err.to_string(),
            )),
        }
    }));

    res.unwrap_or_else(panic_response::<Vec<SecurityFinding>>)
}

/// Checks macOS Full Disk Access without raising OS prompts.
///
/// Returns `1` = granted, `0` = not granted, `-1` = error.
#[no_mangle]
pub extern "C" fn macsweep_check_fda() -> i32 {
    catch_unwind(fda::check_fda).unwrap_or(-1)
}

/// JSON request payload for [`macsweep_verify_release_signature`].
#[derive(Deserialize)]
struct VerifyReleaseSignatureRequest {
    payload: String,
    signature_json: String,
    #[serde(default)]
    public_key_json: Option<String>,
    #[serde(default)]
    expected_context: Option<String>,
}

/// Verifies a hybrid `Ed25519 + ML-DSA-65` release signature for a `SHA256SUMS.txt` payload.
///
/// Caller MUST free the returned non-NULL string via [`macsweep_free_string`].
///
/// # Safety
///
/// `request_json` must point to a valid NUL-terminated JSON string containing
/// `payload`, `signature_json`, optional `public_key_json`, and optional `expected_context`.
#[no_mangle]
pub unsafe extern "C" fn macsweep_verify_release_signature(
    request_json: *const c_char,
) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let req_str = match cstr_to_str(request_json, "request_json") {
            Ok(s) => s,
            Err(msg) => {
                return into_c_json(&FfiResponse::<ReleaseSignatureVerification>::err(
                    ErrorCode::InvalidInput,
                    msg,
                ));
            }
        };

        let req: VerifyReleaseSignatureRequest = match serde_json::from_str(req_str) {
            Ok(parsed) => parsed,
            Err(err) => {
                return into_c_json(&FfiResponse::<ReleaseSignatureVerification>::err(
                    ErrorCode::InvalidInput,
                    format!("invalid verify_release_signature JSON: {err}"),
                ));
            }
        };

        let expected_context = req.expected_context.as_deref().or(Some(
            macsweep_security::release_signing::DEFAULT_SIGNATURE_CONTEXT,
        ));

        match macsweep_security::release_signing::verify_release_payload_json(
            req.payload.as_bytes(),
            &req.signature_json,
            req.public_key_json.as_deref(),
            expected_context,
        ) {
            Ok(result) => into_c_json(&FfiResponse::ok(result)),
            Err(err) => into_c_json(&FfiResponse::<ReleaseSignatureVerification>::err(
                ErrorCode::InvalidInput,
                err.to_string(),
            )),
        }
    }));

    res.unwrap_or_else(panic_response::<ReleaseSignatureVerification>)
}

/// Checks whether the bundled hybrid `Ed25519 + ML-DSA-65` release public key is active.
///
/// Returns `1` = configured, `0` = unconfigured, `-1` = internal error.
#[no_mangle]
pub extern "C" fn macsweep_release_pqc_key_configured() -> i32 {
    catch_unwind(|| {
        i32::from(macsweep_security::release_signing::is_bundled_public_key_configured())
    })
    .unwrap_or(-1)
}

/// Frees a non-NULL string pointer previously returned by a `macsweep_*` FFI call.
///
/// Safe no-op when `ptr` is `NULL`.
///
/// # Safety
///
/// `ptr` must either be `NULL` or a pointer returned by a `macsweep_*` function that has not
/// already been freed.
#[no_mangle]
pub unsafe extern "C" fn macsweep_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(CString::from_raw(ptr));
    }));
}

/// Validates a non-null C string pointer as UTF-8 for parameter `param_name`.
///
/// # Safety
///
/// If non-null, `ptr` must point to a valid NUL-terminated C string.
unsafe fn cstr_to_str<'a>(ptr: *const c_char, param_name: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{param_name} must not be NULL"));
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|err| format!("{param_name} is not valid UTF-8: {err}"))
}

/// Serializes `resp` into a newly allocated raw C string, falling back to an internal-error payload.
fn into_c_json<T: Serialize>(resp: &FfiResponse<T>) -> *mut c_char {
    let json = match resp.to_json() {
        Ok(s) => s,
        Err(err) => FfiResponse::<()>::err(
            ErrorCode::InternalPanic,
            format!("response serialization failed: {err}"),
        )
        .to_json()
        .unwrap_or_else(|_| {
            r#"{"ok":false,"error":{"code":"InternalPanic","message":"serialization error"}}"#
                .to_string()
        }),
    };

    match CString::new(json) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => CString::new(
            r#"{"ok":false,"error":{"code":"InternalPanic","message":"interior NUL in JSON response"}}"#,
        )
        .expect("static fallback JSON contains no NUL bytes")
        .into_raw(),
    }
}

/// Converts a caught panic payload into an `FfiError` JSON response across the C-ABI boundary.
fn panic_response<T: Serialize>(payload: Box<dyn Any + Send>) -> *mut c_char {
    let msg = if let Some(s) = payload.downcast_ref::<&'static str>() {
        format!("internal panic across FFI boundary: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("internal panic across FFI boundary: {s}")
    } else {
        "internal panic across FFI boundary".to_string()
    };

    into_c_json(&FfiResponse::<T>::err(ErrorCode::InternalPanic, msg))
}
