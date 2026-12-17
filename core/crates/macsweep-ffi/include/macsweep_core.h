#ifndef MACSWEEP_CORE_H
#define MACSWEEP_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Initializes logger/config overrides. config_json may be NULL for defaults.
// Returns 0 on success, non-zero on error.
int32_t macsweep_init(const char *config_json);

// Synchronous telemetry snapshot.
// include_devices: 0 = minimal (CPU, RAM, Battery, Storage), 1 = full (adds USB, Volumes, Net).
// Returns heap-allocated UTF-8 JSON (FfiResponse<TelemetrySnapshot>). Caller MUST free with macsweep_free_string.
char *macsweep_telemetry_snapshot(int32_t include_devices);

// Starts an asynchronous Smart Scan on a background thread.
// options_json: ScanOptions JSON (or NULL for defaults).
// Returns scan_id > 0 on success, 0 on invalid options or spawn failure.
uint64_t macsweep_smart_scan_start(const char *options_json);

// Polls progress or final result of scan_id.
// Returns heap-allocated UTF-8 JSON (FfiResponse<ScanPollResponse>). Caller MUST free with macsweep_free_string.
char *macsweep_smart_scan_poll(uint64_t scan_id);

// Signals cancellation for an active scan_id. Returns 0 if signaled, -1 if scan_id unknown.
int32_t macsweep_smart_scan_cancel(uint64_t scan_id);

// Releases memory held for a finished or cancelled scan_id. Safe no-op if unknown.
void macsweep_smart_scan_drop(uint64_t scan_id);

// Starts an asynchronous duplicate file scan on a background thread.
// options_json: DuplicateScanOptions JSON (or NULL for defaults).
// Returns scan_id > 0 on success, 0 on invalid options or spawn failure.
uint64_t macsweep_duplicate_scan_start(const char *options_json);

// Polls progress or final result of duplicate scan_id.
// Returns heap-allocated UTF-8 JSON (FfiResponse<DuplicateScanPollResponse>). Caller MUST free with macsweep_free_string.
char *macsweep_duplicate_scan_poll(uint64_t scan_id);

// Signals cancellation for an active duplicate scan_id. Returns 0 if signaled, -1 if scan_id unknown.
int32_t macsweep_duplicate_scan_cancel(uint64_t scan_id);

// Releases memory held for a finished or cancelled duplicate scan_id. Safe no-op if unknown.
void macsweep_duplicate_scan_drop(uint64_t scan_id);

// Validates and executes cleanup targets (dry-run or actual execution).
// request_json: CleanRequest JSON.
// Returns heap-allocated UTF-8 JSON (FfiResponse<CleanReport>). Caller MUST free with macsweep_free_string.
char *macsweep_clean_execute(const char *request_json);

// Disables a user-level LaunchAgent (~/Library/LaunchAgents/*.plist only) via launchctl bootout + Trash.
// Returns heap-allocated UTF-8 JSON (FfiResponse<DisableAgentReport>). Caller MUST free with macsweep_free_string.
char *macsweep_disable_user_agent(const char *plist_path);

// On-demand Login Items / BTM audit (runs sfltool dumpbtm; triggers macOS admin prompt).
// MUST be called only from the explicit user action button, never during 1-Click Smart Scan.
// Returns heap-allocated UTF-8 JSON (FfiResponse<Vec<SecurityFinding>>). Caller MUST free with macsweep_free_string.
char *macsweep_scan_login_items(void);

// Checks Full Disk Access permission without triggering OS prompts.
// Returns 1 = granted, 0 = not granted, -1 = error.
int32_t macsweep_check_fda(void);

// Verifies a hybrid Ed25519 + ML-DSA-65 release signature JSON payload against
// pinned or override public key JSON.
// Caller must free the returned non-NULL string with macsweep_free_string().
char *macsweep_verify_release_signature(const char *request_json);

// Checks whether a bundled post-quantum hybrid release public key is configured.
// Returns 1 = configured, 0 = unconfigured, -1 = error.
int32_t macsweep_release_pqc_key_configured(void);

// Frees any non-NULL char* returned by macsweep_* functions. Safe no-op on NULL.
void macsweep_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif // MACSWEEP_CORE_H
