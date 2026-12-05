# MacSweep Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build MacSweep, a lean, high-performance macOS Apple Silicon utility combining a Rust Clean-Architecture core (`staticlib`) with a native SwiftUI shell (`MenuBarExtra` system monitor overlay + 1-click Smart Scan, safe Trash-first cleanup, and on-demand security audit).

**Architecture:** Clean Architecture with strict inward-only dependencies and SOLID traits/protocols. Seven Rust workspace crates (`macsweep-domain` zero-OS inner core with DTOs, port traits, and use cases; five focused OS adapter crates `macsweep-safety`, `macsweep-scanner`, `macsweep-security`, `macsweep-cleaner`, `macsweep-telemetry`; and `macsweep-ffi` Composition Root exposing an 11-function C-ABI JSON bridge) linked statically into a SwiftPM package (`MacSweepKit` testable library + thin `MacSweepApp` executable) packaged into `dist/MacSweep.app` without requiring Xcode.app.

**Tech Stack:** Rust stable (`aarch64-apple-darwin`, `serde`, `serde_json`, `jwalk`, `rayon`, `plist`, `sha2`, `xattr`, `trash`, `libc`, `core-foundation`, `time`), Apple Swift 6.4.2 (`SwiftPM`, `SwiftUI`, `AppKit`, `Security`, `IOKit`, `CoreWLAN`, `CoreLocation`, `LocalAuthentication`, `IOBluetooth`, `Testing`/`XCTest`), Bash `.app` packager + ad-hoc `codesign`.

**Spec:** `docs/superpowers/specs/2026-12-05-macsweep-design.md`

---

## Global Constraints

- **Project Identity & Language:** Project `MacSweep`, bundle ID `local.macsweep.app`. All user-facing UI strings are in Italian; all specs, code symbols, comments, and tests are in English.
- **Target Platform & Toolchain:** macOS 14.0+ deployment target, Apple Silicon (`arm64`, observed host macOS 27.2.1, Swift 6.4.2 CommandLineTools). Full `Xcode.app` is NOT installed (`xcodebuild` unavailable), so Swift MUST build via SwiftPM (`app/Package.swift` + `swift build`) and package via `scripts/build-app.sh` with ad-hoc signing (`codesign --force --deep --sign -`).
- **Rust Prerequisite:** Verify `rustc` and `cargo` stable (`aarch64-apple-darwin`) are on `PATH` before compiling `core/`.
- **Clean Architecture Dependency Rule:** `macsweep-domain` has ZERO OS, filesystem, IOKit, or framework dependencies (`serde` and `serde_json` only). Adapter crates depend strictly inward on `macsweep-domain` (never on sibling adapters). `macsweep-ffi` is the Composition Root wiring adapters into use cases.
- **Performance & Footprint Targets:** Idle RAM target `< 40 MB` (hard ceiling `< 60 MB`), idle CPU `< 1%` when popover is closed. Adaptive polling: `2.0s` full mode when popover is open; `15.0s` minimal mode when popover is closed. Scan `rayon` thread pool capped at `min(num_cpus, 4)`; cancellation latency `< 200 ms`.
- **Safety Invariants:** Every deletion passes `SafetyGuard::validate` (canonicalization, symlink-escape rejection, non-following symlink handling, hard deny-list, category allow-list with depth `>= 1`). Standard cleanup moves targets to macOS Trash; `UserTrash` (`~/.Trash/*`), `LargeAndOldFiles` (`>= 100 MiB` & `>= 90 days`, top 500 cap), `Xcode/Archives`, and `Ambiguous` leftovers are unchecked by default. Permanent `UserTrash` deletion requires `confirm_permanent_trash: true`. Structured daily log at `~/Library/Logs/MacSweep/cleanup-YYYY-MM-DD.log`.
- **Category Precedence & IOC Scope:** Precedence `DevJunk` > `UserCaches` > `AppLeftovers` (`AppLeftovers` excludes `~/Library/Caches`), plus canonical-path deduplication. SHA-256 IOC hashing checks only persistence targets and quarantined Mach-O/`.app` binaries (`<= 104_857_600` bytes).
- **Auth & Privacy Invariants:** 1-Click Smart Scan is 100% passwordless (NEVER calls `sfltool dumpbtm`). `LocalAuthentication` (`LAContext` `.deviceOwnerAuthentication`) is mandatory before EVERY non-dry-run clean and user `LaunchAgent` disable (`~/Library/LaunchAgents/*.plist` only). `sfltool dumpbtm` runs ONLY via explicit Security tab button (`macsweep_scan_login_items`). Root-owned `/Library/*` paths are audited read-only in v1 (no persistent root daemon). Wi-Fi SSID `CLLocationManager` runs ONLY on explicit `"Mostra nome Wi-Fi"` click.
- **FFI Safety & Concurrency:** All 11 C-ABI functions in `macsweep_core.h` are `Send + Sync`, wrap boundaries in `std::panic::catch_unwind`, return UTF-8 JSON `char *` freed with `macsweep_free_string`, and blocking FFI calls MUST be invoked off `@MainActor` in Swift.

## Review Focus

1. **Symlink escape inside `~/Library/Caches` targeting a hard-denied or external path (`~/Documents`, `~/.ssh`):** `SafetyGuard` must reject escape without deleting the target; `DeletionBackend` must never follow symlinks outside allow-list → pinned in Task 2 and Task 5.
2. **Overlapping paths across `DevJunk`, `UserCaches`, and `AppLeftovers` (`~/Library/Caches/Homebrew`, `~/Library/Caches/pip`):** `SmartScanUseCase` must assign exclusively to `DevJunk` by priority, deduplicate canonical paths, and never double-count or return `NotFound` during clean → pinned in Task 1 and Task 3.
3. **Unauthenticated or unconfirmed destructive mutation (`dry_run = false` when `LocalAuthenticator` cancels/fails, or `UserTrash` with `confirm_permanent_trash = false`):** `CleanUseCase` must reject unconfirmed permanent `UserTrash`; `SmartScanStore` must abort before invoking `cleanExecute` or `disableUserAgent` when local authentication fails → pinned in Task 1, Task 5, and Task 9.
4. **Corrupt or null FFI boundary inputs (`NULL` pointers, malformed JSON, unknown `scan_id`, `macsweep_free_string(NULL)`, invalid user `ioc-hashes.json`):** Rust FFI must never unwind across C-ABI, must return `{ "ok": false, "error": ... }` or safe sentinel (`0`/`-1`), and invalid user IOC JSON must emit a non-fatal warning → pinned in Task 4 and Task 7.
5. **Degraded macOS environment (missing Full Disk Access `EPERM`, no Location permission, desktop Mac without battery, unavailable thermal sensors):** Scanner must count `permission_denied_count` and finish cleanly; telemetry must return `battery: None` / `temperature_c: None` safely; Wi-Fi must display `"SSID nascosto"` without auto-prompting `CLLocationManager` → pinned in Task 3, Task 6, Task 8, and Task 9.

---

## File Structure

```text
CleanMyMacClone/
├── .gitignore
├── docs/superpowers/
│   ├── specs/2026-12-05-macsweep-design.md
│   └── plans/2026-12-05-macsweep-implementation.md
├── resources/
│   └── ioc-hashes.json
├── scripts/
│   └── build-app.sh
├── core/
│   ├── Cargo.toml
│   └── crates/
│       ├── macsweep-domain/
│       │   ├── Cargo.toml
│       │   └── src/
│       │       ├── lib.rs
│       │       ├── models.rs
│       │       ├── ports.rs
│       │       └── use_cases/
│       │           ├── mod.rs
│       │           ├── smart_scan.rs
│       │           ├── login_items.rs
│       │           ├── clean.rs
│       │           └── telemetry.rs
│       ├── macsweep-safety/
│       │   ├── Cargo.toml
│       │   └── src/{lib.rs, guard.rs, audit_log.rs}
│       ├── macsweep-scanner/
│       │   ├── Cargo.toml
│       │   └── src/
│       │       ├── lib.rs
│       │       ├── walker.rs
│       │       └── rules/{mod.rs, dev_junk.rs, user_caches.rs, user_logs.rs, app_leftovers.rs, large_old.rs, user_trash.rs}
│       ├── macsweep-security/
│       │   ├── Cargo.toml
│       │   ├── build.rs
│       │   └── src/
│       │       ├── lib.rs
│       │       ├── codesign.rs
│       │       ├── ioc.rs
│       │       └── checks/{mod.rs, launch_plists.rs, quarantine.rs, btm_login_items.rs}
│       ├── macsweep-cleaner/
│       │   ├── Cargo.toml
│       │   └── src/{lib.rs, trash_backend.rs, agent_control.rs}
│       ├── macsweep-telemetry/
│       │   ├── Cargo.toml
│       │   ├── build.rs
│       │   └── src/
│       │       ├── lib.rs
│       │       └── collectors/{mod.rs, cpu.rs, memory.rs, storage.rs, thermal.rs, battery.rs, network.rs, usb.rs, volumes.rs}
│       └── macsweep-ffi/
│           ├── Cargo.toml
│           ├── include/macsweep_core.h
│           └── src/{lib.rs, composition.rs, scan_registry.rs, fda.rs}
└── app/
    ├── Package.swift
    ├── Sources/
    │   ├── CMacSweepCore/{module.modulemap, shim.c}
    │   ├── MacSweepKit/
    │   │   ├── Models/CoreModels.swift
    │   │   ├── Protocols/AppProtocols.swift
    │   │   ├── Bridge/RustBridge.swift
    │   │   ├── Security/LAContextAuthenticator.swift
    │   │   ├── Native/MacOSNativeProviders.swift
    │   │   ├── State/{TelemetryStore.swift, SmartScanStore.swift}
    │   │   └── UI/{MenuBarPopoverView.swift, MainWindowView.swift}
    │   └── MacSweepApp/MacSweepApp.swift
    └── Tests/MacSweepAppTests/
        ├── BridgeAndNativeTests.swift
        └── StoreBehaviorTests.swift
```

*Note: Splitting `app/` into testable library `MacSweepKit` + thin `@main` executable `MacSweepApp` keeps `swift test` cleanly runnable via CommandLineTools Swift 6.4.2.*

---

### Task 1: Rust Workspace & `macsweep-domain` (Models, Port Traits, Pure Use Cases)

**Files:**
- Create: `core/Cargo.toml`
- Create: `core/crates/macsweep-domain/Cargo.toml`
- Create: `core/crates/macsweep-domain/src/lib.rs`
- Create: `core/crates/macsweep-domain/src/models.rs`
- Create: `core/crates/macsweep-domain/src/ports.rs`
- Create: `core/crates/macsweep-domain/src/use_cases/mod.rs`
- Create: `core/crates/macsweep-domain/src/use_cases/smart_scan.rs`
- Create: `core/crates/macsweep-domain/src/use_cases/login_items.rs`
- Create: `core/crates/macsweep-domain/src/use_cases/clean.rs`
- Create: `core/crates/macsweep-domain/src/use_cases/telemetry.rs`
- Test: `core/crates/macsweep-domain/tests/use_cases_tests.rs`

**Interfaces:**
- Produces DTOs (`models.rs`): `FfiResponse<T>`, `FfiError`, `ErrorCode` (`InvalidInput | UnknownScanId | SafetyRejected | ConfirmationRequired | IoError | InternalPanic`), `TelemetrySnapshot`, `CpuMetrics`, `MemoryMetrics`, `MemoryPressure`, `StorageMetrics`, `BatteryMetrics`, `BatteryState`, `NetworkMetrics`, `UsbDevice`, `ExternalVolume`, `ScanOptions`, `ScanStatus`, `ScanProgress`, `ScanPollResponse`, `JunkCategory`, `JunkCategoryGroup`, `JunkItem`, `Confidence`, `FindingKind`, `Severity`, `SignatureStatus`, `SignatureInfo`, `IocMatch`, `SecurityFinding`, `CleanTarget`, `CleanRequest`, `CleanItemStatus`, `CleanItemResult`, `CleanReport`, `DisableAgentReport`, `AuditOutcome`, `AuditLogEntry`, `ValidatedPath`, `ScanContext`, `SecurityContext`, `ScanError`, `SecurityError`, `SafetyError`, `CleanError`.
- Produces Port traits (`ports.rs`, all `Send + Sync`):
  - `JunkRule`: `id(&self) -> &'static str`, `category(&self) -> JunkCategory`, `priority(&self) -> u8`, `scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError>`
  - `SecurityCheck`: `id(&self) -> &'static str`, `requires_admin(&self) -> bool`, `audit(&self, ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError>`
  - `TelemetryCollector`: `id(&self) -> &'static str`, `is_lightweight(&self) -> bool`, `collect(&self, out: &mut TelemetrySnapshot)`
  - `SafetyGuard`: `validate(&self, path: &Path, category: JunkCategory) -> Result<ValidatedPath, SafetyError>`, `validate_user_launch_agent(&self, path: &Path) -> Result<ValidatedPath, SafetyError>`
  - `DeletionBackend`: `move_to_trash(&self, target: &ValidatedPath) -> Result<(), CleanError>`, `delete_permanently(&self, target: &ValidatedPath) -> Result<(), CleanError>`
  - `UserAgentControl`: `bootout_user_agent(&self, plist_path: &ValidatedPath) -> Result<(), CleanError>`
  - `AuditLogSink`: `record(&self, entry: &AuditLogEntry) -> Result<(), String>`
  - `CodeSignatureVerifier`: `verify(&self, path: &Path) -> SignatureInfo`
  - `IocRepository`: `lookup_sha256(&self, hex: &str) -> Option<IocMatch>`, `warnings(&self) -> &[String]`
- Produces Use Cases (`use_cases`): `SmartScanUseCase::run`, `LoginItemsAuditUseCase::run`, `CleanUseCase::execute`, `CleanUseCase::disable_user_agent`, `TelemetryUseCase::collect`.

- [ ] **Step 0: Verify Rust toolchain prerequisite**

Run: `rustc --version && cargo --version`
Expected: stable `rustc` & `cargo` (`aarch64-apple-darwin`) installed. If missing, install via `rustup` before continuing.

- [ ] **Step 1: Write failing use-case tests**

Create `core/crates/macsweep-domain/tests/use_cases_tests.rs` with stub trait doubles asserting priority deduplication, admin-check filtering, unconfirmed trash rejection, dry-run backend skip + logging, and lightweight telemetry filtering:

```rust
use macsweep_domain::models::*;
use macsweep_domain::ports::*;
use macsweep_domain::use_cases::*;

#[test]
fn test_smart_scan_deduplicates_by_priority_and_skips_admin_checks() {
    let rules: Vec<Box<dyn JunkRule>> = vec![
        Box::new(StubJunkRule::new("caches", JunkCategory::UserCaches, 20, vec!["/tmp/a/Caches/Homebrew"])),
        Box::new(StubJunkRule::new("dev", JunkCategory::DevJunk, 10, vec!["/tmp/a/Caches/Homebrew"])),
    ];
    let checks: Vec<Box<dyn SecurityCheck>> = vec![
        Box::new(StubSecurityCheck::new("launch", false, FindingKind::LaunchAgent)),
        Box::new(StubSecurityCheck::new("btm", true, FindingKind::LoginItem)),
    ];
    let out = SmartScanUseCase::new(rules, checks).run(&ScanContext::default(), &SecurityContext::default(), &|_| {});
    assert_eq!(out.junk_groups.len(), 1);
    assert_eq!(out.junk_groups[0].category, JunkCategory::DevJunk);
    assert_eq!(out.security_findings.len(), 1);
    assert_eq!(out.security_findings[0].kind, FindingKind::LaunchAgent);
}

#[test]
fn test_login_items_use_case_runs_only_admin_checks() { /* asserts only requires_admin() == true runs */ }

#[test]
fn test_clean_use_case_rejects_unconfirmed_permanent_trash() {
    let req = CleanRequest {
        dry_run: false,
        confirm_permanent_trash: false,
        targets: vec![CleanTarget { category: JunkCategory::UserTrash, path: "/Users/test/.Trash/old.zip".into() }],
    };
    let report = CleanUseCase::new(&AcceptAllGuard, &SpyBackend::default(), &SpyDisabler, &SpyLogSink::default()).execute(&req);
    assert_eq!(report.succeeded_count, 0);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.results[0].status, CleanItemStatus::Rejected);
}

#[test]
fn test_clean_use_case_dry_run_skips_backend_and_logs() { /* asserts backend call count == 0, log entries == 1, dry_run == true */ }

#[test]
fn test_telemetry_use_case_filters_lightweight_collectors() { /* include_devices=false runs only is_lightweight()==true */ }
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p macsweep-domain --manifest-path core/Cargo.toml`
Expected: FAIL because workspace/crate files do not exist yet.

- [ ] **Step 3: Implement `core/Cargo.toml` and `macsweep-domain`**

Create `core/Cargo.toml` declaring all 7 workspace members and `core/crates/macsweep-domain/Cargo.toml` depending ONLY on `serde` and `serde_json`. Implement `models.rs`, `ports.rs`, and `use_cases/*` (`SmartScanUseCase` sorts rules by ascending `priority()`, runs rules/non-admin checks, deduplicates `JunkItem.path` by canonical string key preserving first/lowest-priority owner, tracks `permission_denied_count`; `CleanUseCase::execute` validates via `SafetyGuard::validate`, rejects `UserTrash` when `!req.confirm_permanent_trash`, honors `dry_run`, records every item via `AuditLogSink`; `CleanUseCase::disable_user_agent` calls `SafetyGuard::validate_user_launch_agent`, `UserAgentControl::bootout_user_agent`, `DeletionBackend::move_to_trash`, and `AuditLogSink::record`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p macsweep-domain --manifest-path core/Cargo.toml`
Expected: PASS (5 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add core/Cargo.toml core/crates/macsweep-domain
git commit -m "feat(domain): add Clean Architecture models, ports, and use cases"
```

---

### Task 2: `macsweep-safety` (`MacOsSafetyGuard` & `JsonlAuditLogSink`)

**Files:**
- Create: `core/crates/macsweep-safety/Cargo.toml`
- Create: `core/crates/macsweep-safety/src/lib.rs`
- Create: `core/crates/macsweep-safety/src/guard.rs`
- Create: `core/crates/macsweep-safety/src/audit_log.rs`
- Test: `core/crates/macsweep-safety/tests/safety_tests.rs`

**Interfaces:**
- Consumes: `macsweep_domain::models::{JunkCategory, ValidatedPath, SafetyError, AuditLogEntry}`, `macsweep_domain::ports::{SafetyGuard, AuditLogSink}`.
- Produces:
  - `MacOsSafetyGuard::new(home_dir: PathBuf, protected_app_paths: Vec<PathBuf>) -> Self` implementing `SafetyGuard`.
  - `JsonlAuditLogSink::new(log_dir: PathBuf) -> Self` implementing `AuditLogSink` (writes `cleanup-YYYY-MM-DD.log`).

- [ ] **Step 1: Write failing safety and audit-log tests (pins Review Focus #1)**

Create `core/crates/macsweep-safety/tests/safety_tests.rs`:

```rust
#[test]
fn test_rejects_hard_denied_and_root_dirs() {
    // Targets "/", "/System", "/Applications/Foo.app", "$HOME/.ssh/id_ed25519",
    // "$HOME/Library/Keychains/login.keychain-db", and root "$HOME/Library/Caches" itself
    // must all return Err(SafetyError::DeniedPath | OutsideAllowedRoot).
}

#[test]
fn test_rejects_symlink_escaping_allowed_root() {
    // Temp home: create $HOME/Library/Caches/evil_link -> $HOME/Documents/secret_dir
    // and query $HOME/Library/Caches/evil_link/file.txt; must return Err(SafetyError::SymlinkEscape).
}

#[test]
fn test_allows_direct_symlink_inside_allowed_root_without_following() {
    // Symlink directly inside $HOME/Library/Caches whose target is inside $HOME/Library/Caches
    // returns Ok(ValidatedPath { is_symlink: true, .. }) for deleting the link itself.
}

#[test]
fn test_audit_log_appends_jsonl_to_daily_file() {
    // Writes two AuditLogEntry records and asserts daily file contains 2 valid JSON lines.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p macsweep-safety --manifest-path core/Cargo.toml`
Expected: FAIL (`crate macsweep-safety not found`).

- [ ] **Step 3: Implement `MacOsSafetyGuard` and `JsonlAuditLogSink`**

Implement `guard.rs` enforcing:
1. Symlink-safe canonicalization via ancestor resolution (`symlink_metadata` on leaf + `canonicalize` on parent/ancestors without dereferencing a leaf symlink).
2. Hard deny-list matching `/`, `/System`, `/usr`, `/bin`, `/sbin`, `/private`, `/Library/Apple`, `/Applications`, `/System/Applications`, `~/Library/Keychains`, `~/Library/Mail`, `~/Library/Messages`, `~/Library/Safari/Bookmarks.plist`, `~/Library/Application Support/AddressBook`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.config/gcloud`, `~/Library/Logs/MacSweep`, and `protected_app_paths`.
3. Per-`JunkCategory` allow-list requiring canonical ancestor under the permitted root with strict depth `>= 1` below root (and `~/.Trash` for `UserTrash`).
4. `validate_user_launch_agent` requiring canonical parent == `$HOME/Library/LaunchAgents`, `.plist` extension, no symlink escape, and rejecting `/Library/*`.
Implement `audit_log.rs` appending formatted JSON lines using `time` crate dates (`cleanup-YYYY-MM-DD.log`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p macsweep-safety --manifest-path core/Cargo.toml`
Expected: PASS (4 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add core/crates/macsweep-safety
git commit -m "feat(safety): implement PathSafetyGuard and JSONL cleanup audit sink"
```

---

### Task 3: `macsweep-scanner` (Parallel `jwalk`/`rayon` Junk Rules)

**Files:**
- Create: `core/crates/macsweep-scanner/Cargo.toml`
- Create: `core/crates/macsweep-scanner/src/lib.rs`
- Create: `core/crates/macsweep-scanner/src/walker.rs`
- Create: `core/crates/macsweep-scanner/src/rules/mod.rs`
- Create: `core/crates/macsweep-scanner/src/rules/dev_junk.rs`
- Create: `core/crates/macsweep-scanner/src/rules/user_caches.rs`
- Create: `core/crates/macsweep-scanner/src/rules/user_logs.rs`
- Create: `core/crates/macsweep-scanner/src/rules/app_leftovers.rs`
- Create: `core/crates/macsweep-scanner/src/rules/large_old.rs`
- Create: `core/crates/macsweep-scanner/src/rules/user_trash.rs`
- Test: `core/crates/macsweep-scanner/tests/scanner_tests.rs`

**Interfaces:**
- Consumes: `macsweep_domain::{models::{JunkCategory, JunkItem, Confidence, ScanContext, ScanError}, ports::JunkRule}`.
- Produces: `pub fn default_junk_rules() -> Vec<Box<dyn JunkRule>>`, `pub fn build_scan_pool() -> rayon::ThreadPool` (`min(num_cpus, 4)` threads), plus 6 public rule structs (`DevJunkRule`, `UserCachesRule`, `UserLogsRule`, `AppLeftoversRule`, `LargeAndOldFilesRule`, `UserTrashRule`).

- [ ] **Step 1: Write failing scanner rule tests (pins Review Focus #2 & #5)**

Create `core/crates/macsweep-scanner/tests/scanner_tests.rs` using temp directories via `ScanContext.home_dir` and `ScanContext.application_dirs`:

```rust
#[test]
fn test_precedence_dedup_dev_junk_over_user_caches_and_leftovers() {
    // Temp home contains ~/Library/Caches/Homebrew/pkg.tar.gz, ~/Library/Caches/pip/wheel,
    // and ~/Library/Caches/com.other.app/data.bin.
    // Running SmartScanUseCase with default_junk_rules() must place Homebrew & pip ONLY under DevJunk,
    // com.other.app ONLY under UserCaches, and ZERO ~/Library/Caches items under AppLeftovers.
}

#[test]
fn test_app_leftovers_excludes_installed_apple_recent_and_marks_ambiguous_unchecked() {
    // Installed Dummy.app (com.example.installed), com.apple.Notes folder, recent (<7d) unowned folder,
    // old unowned reverse-DNS folder com.dead.app (High -> default_selected=true),
    // and old fuzzy-name folder "RandomTool" (Ambiguous -> default_selected=false).
}

#[test]
fn test_large_and_old_respects_thresholds_cap_and_unchecked_default() {
    // Validates min_bytes, min_age_days, top-500 descending cap, and default_selected == false.
}

#[test]
fn test_cancellation_stops_scan_promptly() {
    // Sets AtomicBool cancel=true before/during scan and verifies Ok/Cancelled quickly with < 200ms response.
}

#[test]
fn test_permission_denied_increments_counter_without_failing_scan() {
    // chmod 0o000 on a subdirectory inside temp ~/Library/Caches -> scan succeeds and permission_denied_count >= 1.
    // (Restore 0o755 in Drop guard for cleanup.)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p macsweep-scanner --manifest-path core/Cargo.toml`
Expected: FAIL (`crate macsweep-scanner not found`).

- [ ] **Step 3: Implement `walker.rs` and the 6 `JunkRule` modules**

- `walker.rs`: directory size summation using `jwalk` on bounded `rayon` pool (`std::thread::available_parallelism().clamp(1, 4)`), checking `ctx.cancel.load(Ordering::Relaxed)`, ignoring symlinks during size traversal, and incrementing `ctx.permission_denied_count` (`AtomicU64`) on `PermissionDenied`.
- `DevJunkRule` (`priority = 10`): rebuildable paths (`DerivedData`, `CoreSimulator/Caches`, `Caches/Homebrew`, `.cargo/registry/cache`, `.npm/_cacache`, `.bun/install/cache`, `Caches/pip`) with `default_selected = true`; `Xcode/Archives/*` with `default_selected = false`.
- `UserCachesRule` (`priority = 20`): `~/Library/Caches/*` excluding MacSweep & `DevJunk` paths (`default_selected = true`).
- `UserLogsRule` (`priority = 30`): `~/Library/Logs/*` & `~/Library/Logs/DiagnosticReports/*` excluding `~/Library/Logs/MacSweep` (`default_selected = true`).
- `AppLeftoversRule` (`priority = 40`): reads installed `.app/Contents/Info.plist` (`CFBundleIdentifier`, `CFBundleName`) in `ctx.application_dirs`; scans `~/Library/{Application Support,Preferences,Containers,Saved Application State,HTTPStorages,WebKit}` (never `~/Library/Caches`); skips `com.apple.*` & `< 7 days` entries; sets `Confidence::High` (`default_selected = true`) vs `Confidence::Ambiguous` (`default_selected = false`).
- `LargeAndOldFilesRule` (`priority = 50`): `~/Downloads`, `~/Desktop`, `~/Documents`, `~/Movies`, `default_selected = false`, top 500 cap.
- `UserTrashRule` (`priority = 60`): `~/.Trash/*`, `default_selected = false`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p macsweep-scanner --manifest-path core/Cargo.toml`
Expected: PASS (5 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add core/crates/macsweep-scanner
git commit -m "feat(scanner): implement parallel junk rules and precedence deduplication"
```

---

### Task 4: `macsweep-security` (Persistence, `Security.framework`, Quarantine, IOC, BTM Login Items)

**Files:**
- Create: `resources/ioc-hashes.json`
- Create: `core/crates/macsweep-security/Cargo.toml`
- Create: `core/crates/macsweep-security/build.rs`
- Create: `core/crates/macsweep-security/src/lib.rs`
- Create: `core/crates/macsweep-security/src/codesign.rs`
- Create: `core/crates/macsweep-security/src/ioc.rs`
- Create: `core/crates/macsweep-security/src/checks/mod.rs`
- Create: `core/crates/macsweep-security/src/checks/launch_plists.rs`
- Create: `core/crates/macsweep-security/src/checks/quarantine.rs`
- Create: `core/crates/macsweep-security/src/checks/btm_login_items.rs`
- Test: `core/crates/macsweep-security/tests/security_tests.rs`

**Interfaces:**
- Consumes: `macsweep_domain::{models::*, ports::{SecurityCheck, CodeSignatureVerifier, IocRepository}}`.
- Produces: `AppleSecurityFrameworkVerifier`, `JsonIocRepository`, `LaunchPlistCheck`, `QuarantineCheck`, `BtmLoginItemsCheck`, `pub fn parse_sfltool_dumpbtm(raw: &str) -> Vec<SecurityFinding>`, `pub fn default_security_checks(...) -> Vec<Box<dyn SecurityCheck>>`.

- [ ] **Step 1: Write failing security audit & IOC tests (pins Review Focus #4)**

Create `core/crates/macsweep-security/tests/security_tests.rs` with stub `CodeSignatureVerifier` for deterministic plist tests + real `JsonIocRepository`, xattr quarantine, and `parse_sfltool_dumpbtm` tests:

```rust
#[test]
fn test_ioc_repository_merges_user_override_and_warns_on_malformed_json() {
    // Valid bundled + valid user JSON extends & overrides matching sha256 metadata.
    // Malformed user JSON preserves bundled hashes and populates warnings().len() == 1.
}

#[test]
fn test_launch_plist_flags_temp_path_unsigned_ioc_and_preserves_disable_flag() {
    // User LaunchAgent pointing to /tmp/evil matching IOC hash ->
    // kind == FindingKind::LaunchAgent, severity == Severity::High,
    // ioc_match.is_some(), can_disable_user_agent == true.
    // System LaunchDaemon -> can_disable_user_agent == false.
}

#[test]
fn test_quarantine_check_detects_xattr_and_emits_ioc_hash_match() {
    // Set com.apple.quarantine xattr on temp Mach-O file (0xfeedfacf header) in temp Downloads;
    // when sha256 matches IOC, emits FindingKind::IocHashMatch with Severity::High;
    // non-matching quarantined file emits FindingKind::QuarantinedFile with Severity::Info.
}

#[test]
fn test_parse_sfltool_dumpbtm_extracts_login_items() {
    // Parses sample sfltool dumpbtm text block into FindingKind::LoginItem entries cleanly.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p macsweep-security --manifest-path core/Cargo.toml`
Expected: FAIL (`crate macsweep-security not found`).

- [ ] **Step 3: Implement `resources/ioc-hashes.json` and `macsweep-security`**

- `resources/ioc-hashes.json`: `{"version": 1, "entries": []}`.
- `build.rs`: emit `cargo:rustc-link-lib=framework=Security` and `cargo:rustc-link-lib=framework=CoreFoundation`.
- `codesign.rs`: FFI binding to `SecStaticCodeCreateWithPath`, `SecStaticCodeCheckValidity`, `SecCodeCopySigningInformation` returning `SignatureInfo` (`Valid | AdHoc | Unsigned | Invalid | MissingBinary`, `signing_authority`, `team_id`).
- `ioc.rs`: `JsonIocRepository` embedding bundled `include_str!("../../../../resources/ioc-hashes.json")` plus optional user JSON override (`~/Library/Application Support/MacSweep/ioc-hashes.json` or `ioc_path_override`) and `<= 104_857_600` byte hashing helper `sha256_capped`.
- `launch_plists.rs` (`requires_admin = false`): parses `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons` `.plist` files, evaluates heuristics (`High` invalid sig / `/tmp`|`/var/tmp`|`/Users/Shared` / IOC match; `Medium` unsigned|ad-hoc / hidden dot-dir outside toolchains / world-writable / `MissingBinary`; `Info` valid third-party).
- `quarantine.rs` (`requires_admin = false`): checks `com.apple.quarantine` xattr in `~/Downloads` and `/Applications` (cap 200), hashes Mach-O/`.app` `CFBundleExecutable` (`<= 100 MiB`).
- `btm_login_items.rs` (`requires_admin = true`): invokes `/usr/bin/sfltool dumpbtm` and parses via `parse_sfltool_dumpbtm`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p macsweep-security --manifest-path core/Cargo.toml`
Expected: PASS (4 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add resources/ioc-hashes.json core/crates/macsweep-security
git commit -m "feat(security): add plist audit, Security.framework verify, quarantine, IOC, and BTM parser"
```

---

### Task 5: `macsweep-cleaner` (`MacOsTrashBackend` & `SystemUserAgentControl`)

**Files:**
- Create: `core/crates/macsweep-cleaner/Cargo.toml`
- Create: `core/crates/macsweep-cleaner/src/lib.rs`
- Create: `core/crates/macsweep-cleaner/src/trash_backend.rs`
- Create: `core/crates/macsweep-cleaner/src/agent_control.rs`
- Test: `core/crates/macsweep-cleaner/tests/cleaner_tests.rs`

**Interfaces:**
- Consumes: `macsweep_domain::{models::*, ports::{DeletionBackend, UserAgentControl, SafetyGuard, AuditLogSink}, use_cases::CleanUseCase}`.
- Produces: `MacOsTrashBackend`, `SystemUserAgentControl<R: CommandRunner>`, `CommandRunner` trait + `StdCommandRunner`.

- [ ] **Step 1: Write failing cleaner & agent-disable tests (pins Review Focus #1 & #3)**

Create `core/crates/macsweep-cleaner/tests/cleaner_tests.rs`:

```rust
#[test]
fn test_trash_backend_moves_file_and_does_not_delete_symlink_target() {
    // Validates safe Trash move on a temp file in ~/Library/Caches and verifies that deleting
    // an allowed symlink removes only the link without touching its target file.
}

#[test]
fn test_clean_use_case_with_real_guard_rejects_unconfirmed_trash() {
    // Wires real MacOsSafetyGuard + MacOsTrashBackend + JsonlAuditLogSink into CleanUseCase;
    // asserts UserTrash with confirm_permanent_trash=false is rejected and target file still exists.
}

#[test]
fn test_disable_user_agent_rejects_system_daemons_and_boots_out_user_agent() {
    // /Library/LaunchDaemons/com.foo.plist fails SafetyGuard;
    // $HOME/Library/LaunchAgents/com.foo.plist runs mock launchctl bootout + moves plist to Trash.
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p macsweep-cleaner --manifest-path core/Cargo.toml`
Expected: FAIL (`crate macsweep-cleaner not found`).

- [ ] **Step 3: Implement `MacOsTrashBackend` and `SystemUserAgentControl`**

- `trash_backend.rs`: `move_to_trash` handles symlinks safely via `trash::delete` without dereferencing target directories; `delete_permanently` handles `remove_file` / `remove_dir_all` ONLY when invoked for `JunkCategory::UserTrash`.
- `agent_control.rs`: computes `gui/<uid>` (`libc::geteuid()`), runs `launchctl bootout gui/<uid> <plist>` via `CommandRunner` (tolerating "Could not find specified service" if already unloaded while failing on unexpected errors).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p macsweep-cleaner --manifest-path core/Cargo.toml`
Expected: PASS (3 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add core/crates/macsweep-cleaner
git commit -m "feat(cleaner): implement Trash deletion backend and user LaunchAgent bootout"
```

---

### Task 6: `macsweep-telemetry` (Mach/BSD/IOKit/IOHID Collectors)

**Files:**
- Create: `core/crates/macsweep-telemetry/Cargo.toml`
- Create: `core/crates/macsweep-telemetry/build.rs`
- Create: `core/crates/macsweep-telemetry/src/lib.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/mod.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/cpu.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/memory.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/storage.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/thermal.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/battery.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/network.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/usb.rs`
- Create: `core/crates/macsweep-telemetry/src/collectors/volumes.rs`
- Test: `core/crates/macsweep-telemetry/tests/telemetry_tests.rs`

**Interfaces:**
- Consumes: `macsweep_domain::{models::TelemetrySnapshot, ports::TelemetryCollector}`.
- Produces: `pub fn default_collectors() -> Vec<Box<dyn TelemetryCollector>>` plus the 8 collector structs (`MachCpuCollector`, `MachMemoryCollector`, `StatvfsStorageCollector`, `IoHidThermalCollector`, `IoKitBatteryCollector`, `IfaddrsNetworkCollector`, `IoKitUsbCollector`, `ExternalVolumesCollector`).

- [ ] **Step 1: Write failing telemetry tests (pins Review Focus #5)**

Create `core/crates/macsweep-telemetry/tests/telemetry_tests.rs`:

```rust
#[test]
fn test_minimal_telemetry_skips_heavy_device_collectors() {
    let snap = TelemetryUseCase::new(default_collectors()).collect(false);
    assert!(snap.usb_devices.is_empty());
    assert!(snap.external_volumes.is_empty());
    assert!(snap.network.primary_interface.is_none());
}

#[test]
fn test_memory_and_storage_return_positive_totals() {
    let snap = TelemetryUseCase::new(default_collectors()).collect(false);
    assert!(snap.memory.total_bytes > 0);
    assert!(snap.storage.total_bytes > 0);
}

#[test]
fn test_thermal_and_battery_graceful_fallback_never_panics() {
    let snap = TelemetryUseCase::new(default_collectors()).collect(false);
    if let Some(t) = snap.cpu.temperature_c {
        assert!((10.0..=120.0).contains(&t));
    }
    if let Some(b) = snap.battery {
        assert!((0.0..=100.0).contains(&b.charge_pct));
    }
}

#[test]
fn test_cpu_and_network_delta_return_bounded_values() {
    let uc = TelemetryUseCase::new(default_collectors());
    let _ = uc.collect(true);
    std::thread::sleep(std::time::Duration::from_millis(50));
    let snap = uc.collect(true);
    assert!((0.0..=100.0).contains(&snap.cpu.total_pct));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p macsweep-telemetry --manifest-path core/Cargo.toml`
Expected: FAIL (`crate macsweep-telemetry not found`).

- [ ] **Step 3: Implement `build.rs` and the 8 `TelemetryCollector` structs**

- `build.rs`: emit `cargo:rustc-link-lib=framework=IOKit` and `cargo:rustc-link-lib=framework=CoreFoundation`.
- `cpu.rs` (`is_lightweight = true`): `host_processor_info(PROCESSOR_CPU_LOAD_INFO)` stateful previous-tick delta (`Mutex<Option<[u64; 4]>>` inside struct) + `vm_deallocate` cleanup.
- `memory.rs` (`is_lightweight = true`): `sysctl("hw.memsize")`, `host_statistics64(HOST_VM_INFO64)`, `sysctl("kern.memorystatus_vm_pressure_level")`, `sysctl("vm.swapusage")`.
- `storage.rs` (`is_lightweight = true`): `statvfs("/")`.
- `thermal.rs` (`is_lightweight = true`): dynamic/symbol-resolved `IOHIDEventSystemClientCreate` + matching `{ PrimaryUsagePage: 0xff00, PrimaryUsage: 5 }`, reading `IOHIDEventGetFloatValue(..., 0xf0000)` filtered to `10.0..=120.0`, returning `None` gracefully if no sensors available.
- `battery.rs` (`is_lightweight = true`): `IOPSCopyPowerSourcesInfo` + `IORegistry` `AppleSmartBattery` (`CycleCount`, `DesignCapacity`, `AppleRawMaxCapacity`, `Amperage`, `Voltage`), returning `None` on desktop Macs.
- `network.rs` (`is_lightweight = false`): `getifaddrs` (`AF_LINK`) stateful delta (`ibytes`/`obytes` over elapsed ms) on active non-loopback `en*` interface.
- `usb.rs` (`is_lightweight = false`): `IOServiceGetMatchingServices` on `IOUSBHostDevice`, filtering internal root hubs.
- `volumes.rs` (`is_lightweight = false`): `getfsstat` excluding `/` and synthetic devfs/autofs mounts, filtering non-root external mounts under `/Volumes/*`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p macsweep-telemetry --manifest-path core/Cargo.toml`
Expected: PASS (4 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add core/crates/macsweep-telemetry
git commit -m "feat(telemetry): implement Mach, BSD, IOKit, and arm64 IOHID collectors"
```

---

### Task 7: `macsweep-ffi` (Composition Root, Staticlib, `macsweep_core.h`, FDA Probe)

**Files:**
- Create: `core/crates/macsweep-ffi/Cargo.toml`
- Create: `core/crates/macsweep-ffi/include/macsweep_core.h`
- Create: `core/crates/macsweep-ffi/src/lib.rs`
- Create: `core/crates/macsweep-ffi/src/composition.rs`
- Create: `core/crates/macsweep-ffi/src/scan_registry.rs`
- Create: `core/crates/macsweep-ffi/src/fda.rs`
- Test: `core/crates/macsweep-ffi/tests/ffi_tests.rs`

**Interfaces:**
- Consumes: `macsweep-domain` + all 5 adapter crates.
- Produces: `staticlib` (`libmacsweep_core.a`) + `include/macsweep_core.h` exporting exact 11 C-ABI symbols: `macsweep_init`, `macsweep_telemetry_snapshot`, `macsweep_smart_scan_start`, `macsweep_smart_scan_poll`, `macsweep_smart_scan_cancel`, `macsweep_smart_scan_drop`, `macsweep_clean_execute`, `macsweep_disable_user_agent`, `macsweep_scan_login_items`, `macsweep_check_fda`, `macsweep_free_string`.

- [ ] **Step 1: Write failing FFI contract tests (pins Review Focus #4)**

Create `core/crates/macsweep-ffi/tests/ffi_tests.rs`:

```rust
#[test]
fn test_ffi_null_and_malformed_json_return_structured_errors() {
    unsafe {
        macsweep_free_string(std::ptr::null_mut()); // must not crash
        let ptr = macsweep_clean_execute(std::ptr::null());
        let resp: FfiResponse<CleanReport> = read_and_free(ptr);
        assert!(!resp.ok);
        assert_eq!(resp.error.unwrap().code, ErrorCode::InvalidInput);
        let bad_ptr = macsweep_smart_scan_poll(999_999);
        let poll: FfiResponse<ScanPollResponse> = read_and_free(bad_ptr);
        assert!(!poll.ok);
    }
}

#[test]
fn test_ffi_smart_scan_lifecycle_start_poll_cancel_drop() {
    // Starts scan against empty temp home_override, polls until Completed, drops handle, verifies subsequent poll returns UnknownScanId.
}

#[test]
fn test_ffi_telemetry_snapshot_minimal_and_full_json() { /* verifies ok==true JSON decode for 0 and 1 */ }

#[test]
fn test_ffi_clean_dry_run_round_trip() { /* verifies CleanRequest dry_run JSON round-trip & safety rejection of "/" */ }

#[test]
fn test_ffi_check_fda_returns_valid_tristate() {
    let fda = macsweep_check_fda();
    assert!([-1, 0, 1].contains(&fda));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p macsweep-ffi --manifest-path core/Cargo.toml`
Expected: FAIL (`crate macsweep-ffi not found`).

- [ ] **Step 3: Implement `macsweep_core.h`, Composition Root, `ScanRegistry`, and `fda.rs`**

- `macsweep_core.h`: exact 11 declarations from spec Section 6.4.
- `composition.rs`: `OnceLock<AppConfig>` + `TelemetryUseCase` singleton (for stateful CPU/net deltas) + builders for `SmartScanUseCase`, `LoginItemsAuditUseCase`, `CleanUseCase`.
- `scan_registry.rs`: `Mutex<HashMap<u64, Arc<Mutex<ScanJob>>>>`, monotonic `AtomicU64` ID starting at `1`, `AtomicBool` cancel token.
- `fda.rs`: probes `/Library/Application Support/com.apple.TCC/TCC.db`, falling back to `~/Library/Safari` / `~/Library/Messages` on `ENOENT`; `PermissionDenied` → `0`, openable → `1`.
- `lib.rs`: wraps every `extern "C" fn` in `std::panic::catch_unwind`.

- [ ] **Step 4: Run workspace tests and build release staticlib**

Run: `cargo test --workspace --manifest-path core/Cargo.toml && cargo build --release -p macsweep-ffi --manifest-path core/Cargo.toml`
Expected: All workspace tests PASS and `core/target/release/libmacsweep_core.a` exists.

- [ ] **Step 5: Commit**

```bash
git add core/crates/macsweep-ffi
git commit -m "feat(ffi): implement Composition Root, 11-function C-ABI bridge, and FDA probe"
```

---

### Task 8: SwiftPM Package (`CMacSweepCore` + `MacSweepKit` Models, Protocols, `RustBridge`, Native Providers)

**Files:**
- Create: `app/Package.swift`
- Create: `app/Sources/CMacSweepCore/module.modulemap`
- Create: `app/Sources/CMacSweepCore/shim.c`
- Create: `app/Sources/MacSweepKit/Models/CoreModels.swift`
- Create: `app/Sources/MacSweepKit/Protocols/AppProtocols.swift`
- Create: `app/Sources/MacSweepKit/Bridge/RustBridge.swift`
- Create: `app/Sources/MacSweepKit/Security/LAContextAuthenticator.swift`
- Create: `app/Sources/MacSweepKit/Native/MacOSNativeProviders.swift`
- Test: `app/Tests/MacSweepAppTests/BridgeAndNativeTests.swift`

**Interfaces:**
- Consumes: `core/crates/macsweep-ffi/include/macsweep_core.h` & `core/target/release/libmacsweep_core.a`.
- Produces Swift `Sendable` protocols (`AppProtocols.swift`):
  - `CoreEngineClient`: `telemetrySnapshot(includeDevices:)`, `smartScanStart(options:)`, `smartScanPoll(scanId:)`, `smartScanCancel(scanId:)`, `smartScanDrop(scanId:)`, `cleanExecute(request:)`, `disableUserAgent(plistPath:)`, `scanLoginItems()`, `checkFDA()`
  - `LocalAuthenticator`: `authenticate(reason: String) async -> Bool`
  - `WiFiInfoProvider`, `StoragePurgeableProvider`, `BluetoothDeviceProvider`, `LocationPermissionProvider`, `WorkspaceActionsProvider`
- Produces `RustBridge`, `LAContextAuthenticator`, `MacOSNativeProviders`, `SystemMetrics` merged model.

- [ ] **Step 1: Write failing Swift package + bridge/native tests (pins Review Focus #5)**

Create `app/Tests/MacSweepAppTests/BridgeAndNativeTests.swift`:

```swift
import XCTest
@testable import MacSweepKit

final class BridgeAndNativeTests: XCTestCase {
    func testDecodeTelemetryAndScanPollJson() throws {
        // Decodes snake_case Rust JSON payloads into TelemetrySnapshot & ScanPollResponse cleanly.
    }

    func testRustBridgeTelemetrySmokeAndFda() async throws {
        let bridge = RustBridge()
        let snap = try await bridge.telemetrySnapshot(includeDevices: false)
        XCTAssertGreaterThan(snap.memory.totalBytes, 0)
        _ = await bridge.checkFDA()
    }

    func testWiFiProviderDoesNotAutoPromptLocation() {
        // Verifies MacOSLocationPermissionProvider does not call requestWhenInUseAuthorization() on init/read,
        // and only triggers when explicit requestPermission() is called.
    }
}
```

- [ ] **Step 2: Run Swift tests to verify failure**

Run: `swift test --package-path app`
Expected: FAIL (`no Package.swift`).

- [ ] **Step 3: Implement `Package.swift`, `CMacSweepCore`, `CoreModels`, `AppProtocols`, `RustBridge`, `LAContextAuthenticator`, and `MacOSNativeProviders`**

- `app/Package.swift`: `platforms: [.macOS(.v14)]`, `.systemLibrary` / `.target` `CMacSweepCore` with `headerSearchPath("../../core/crates/macsweep-ffi/include")`, `MacSweepKit` linking `#filePath`-resolved `../core/target/release/libmacsweep_core.a` + `-framework Security -framework CoreFoundation -framework IOKit -framework SystemConfiguration -framework CoreWLAN -framework CoreLocation -framework LocalAuthentication -framework IOBluetooth -framework AppKit -framework SwiftUI`.
- `RustBridge.swift`: calls C-ABI inside `Task.detached(priority: .userInitiated)` (never blocking `@MainActor`), always calls `defer { macsweep_free_string(ptr) }`.
- `LAContextAuthenticator.swift`: `LAContext().evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)`.
- `MacOSNativeProviders.swift`: `CWWiFiClient` + click-only `CLLocationManager` (`didChangeAuthorization`), `URL.resourceValues` purgeable bytes, `IOBluetoothDevice.pairedDevices()` + `IORegistry` battery, `NSWorkspace` reveal/eject/FDA settings deep link.

- [ ] **Step 4: Run Swift tests to verify they pass**

Run: `swift test --package-path app --filter BridgeAndNativeTests`
Expected: PASS (3 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add app/Package.swift app/Sources/CMacSweepCore app/Sources/MacSweepKit/Models app/Sources/MacSweepKit/Protocols app/Sources/MacSweepKit/Bridge app/Sources/MacSweepKit/Security app/Sources/MacSweepKit/Native app/Tests/MacSweepAppTests/BridgeAndNativeTests.swift
git commit -m "feat(swift): add SwiftPM C-ABI bridge, protocols, LocalAuthentication, and native providers"
```

---

### Task 9: SwiftUI State Stores (`TelemetryStore` & `SmartScanStore`)

**Files:**
- Create: `app/Sources/MacSweepKit/State/TelemetryStore.swift`
- Create: `app/Sources/MacSweepKit/State/SmartScanStore.swift`
- Create: `app/Tests/MacSweepAppTests/StoreBehaviorTests.swift`

**Interfaces:**
- Consumes: `CoreEngineClient`, `LocalAuthenticator`, `WiFiInfoProvider`, `StoragePurgeableProvider`, `BluetoothDeviceProvider`, `LocationPermissionProvider`.
- Produces:
  - `@MainActor @Observable TelemetryStore`: `metrics: SystemMetrics?`, `isPopoverOpen: Bool`, `setPopoverOpen(_:)`, `requestWiFiSSIDPermission()`, `ejectVolume(mountPath:)`.
  - `@MainActor @Observable SmartScanStore`: `phase: SmartScanPhase` (`idle | scanning | review | cleaning | summary | error`), `fdaGranted: Bool`, `selectedItemIDs: Set<String>`, `startSmartScan()`, `cancelSmartScan()`, `previewDryRun()`, `executeClean(confirmPermanentTrash: Bool)`, `disableUserAgent(_ finding: SecurityFinding)`, `scanLoginItems()`.

- [ ] **Step 1: Write failing store behavior tests (pins Review Focus #3 & #5)**

Create `app/Tests/MacSweepAppTests/StoreBehaviorTests.swift` using mock implementations of `CoreEngineClient` and `LocalAuthenticator`:

```swift
@MainActor
final class StoreBehaviorTests: XCTestCase {
    func testCleanAbortsWhenLocalAuthDenied() async {
        // MockAuthenticator returns false -> executeClean never calls MockEngine.cleanExecute.
    }

    func testDryRunSkipsLocalAuth() async {
        // previewDryRun calls MockEngine.cleanExecute(dryRun: true) without invoking LocalAuthenticator.
    }

    func testDisableUserAgentRequiresLocalAuth() async {
        // MockAuthenticator returns false -> disableUserAgent aborts without calling MockEngine.disableUserAgent.
    }

    func testTelemetrySwitchesPollingModeOnPopoverToggle() async {
        // Popover closed polls includeDevices=false (minimal); setPopoverOpen(true) switches to includeDevices=true (full).
    }

    func testSmartScanDropsHandleOnCompletion() async {
        // Polls scanId until Completed and asserts smartScanDrop(scanId) was called once.
    }

    func testScanLoginItemsMergesIntoSecurityFindings() async {
        // Calls scanLoginItems() and verifies LoginItem findings append cleanly without duplicating existing IDs.
    }
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `swift test --package-path app --filter StoreBehaviorTests`
Expected: FAIL (`TelemetryStore` and `SmartScanStore` missing).

- [ ] **Step 3: Implement `TelemetryStore.swift` and `SmartScanStore.swift`**

- `TelemetryStore`: adaptive polling task (`2.0s` when `isPopoverOpen == true`, `15.0s` when `false`), merges Rust `TelemetrySnapshot` with Swift `WiFiInfoProvider`, `StoragePurgeableProvider`, `BluetoothDeviceProvider`.
- `SmartScanStore`: `100 ms` poll loop calling `smartScanDrop` on terminal state; initializes `selectedItemIDs` solely from items with `defaultSelected == true`; blocks EVERY `dry_run == false` clean and `disableUserAgent` until `authenticator.authenticate(...)` returns `true`; exposes `scanLoginItems()`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `swift test --package-path app --filter StoreBehaviorTests`
Expected: PASS (6 passed, 0 failed).

- [ ] **Step 5: Commit**

```bash
git add app/Sources/MacSweepKit/State app/Tests/MacSweepAppTests/StoreBehaviorTests.swift
git commit -m "feat(state): implement adaptive TelemetryStore and auth-gated SmartScanStore"
```

---

### Task 10: SwiftUI Native Views (`MenuBarPopoverView`, `MainWindowView`) & `MacSweepApp`

**Files:**
- Create: `app/Sources/MacSweepKit/UI/MenuBarPopoverView.swift`
- Create: `app/Sources/MacSweepKit/UI/MainWindowView.swift`
- Create: `app/Sources/MacSweepApp/MacSweepApp.swift`

**Interfaces:**
- Consumes: `TelemetryStore`, `SmartScanStore`, `WorkspaceActionsProvider`.
- Produces: `MenuBarPopoverView`, `MainWindowView`, `@main MacSweepApp`.

- [ ] **Step 1: Implement `MenuBarPopoverView.swift`, `MainWindowView.swift`, and `MacSweepApp.swift`**

- `MenuBarPopoverView` (width `360pt`, Italian copy):
  - 6 cards: **Archiviazione** (libero + purgabile), **Memoria** (pressione RAM verde/gialla/rossa + usata/compressa/swap), **Batteria** (%, stato, salute, cicli, watt, o `"Alimentazione AC (Desktop)"`), **CPU & Temperatura** (CPU % + °C o `"N/D"`), **Wi-Fi & Rete** (Up/Down live, RSSI, Tx rate, SSID + bottone opt-in `"Mostra nome Wi-Fi"` quando nascosto), **Dispositivi Connessi** (USB, Volumi esterni con bottone `"Espelli"`, Bluetooth con % batteria).
  - Footer actions: `"Scansione Rapida"` (calls `openWindow(id: "main")` + `smartScanStore.startSmartScan()`), `"Apri MacSweep"` (`openWindow(id: "main")`), `"Esci"` (`NSApp.terminate(nil)`).
- `MainWindowView` (Italian copy):
  - Non-blocking Full Disk Access banner with `"Apri Impostazioni Sistema"` button when `!smartScanStore.fdaGranted`.
  - `"Scansione Sistema"` button + live progress + `"Annulla"`.
  - Segmented tabs: **Pulizia File** (grouped `JunkCategoryGroup` checkboxes respecting `defaultSelected`, `"Anteprima (Dry Run)"`, `"Pulisci Selezionati"` with explicit permanent-delete sheet if `UserTrash` selected) & **Controllo Sicurezza** (severity badges `High`/`Medium`/`Info`, `"Mostra nel Finder"`, `"Copia percorso"`, explicit single-item `"Disabilita elemento"` for `canDisableUserAgent`, and dedicated button `"Scansiona Login Items (richiede password macOS)"`).
  - Summary banner with bytes freed and `"Apri Log Pulizia"` link.
- `MacSweepApp`:
  - `MenuBarExtra` (`.window`) + `Window("MacSweep", id: "main")`, toggling `NSApp.setActivationPolicy(.regular)` when Main Window opens and `.accessory` when all windows close.
  - Registers `onAppear`/`onDisappear` on popover content to drive `telemetryStore.setPopoverOpen(true/false)`.

- [ ] **Step 2: Build and run Swift test suite**

Run: `swift build --package-path app && swift test --package-path app`
Expected: Zero compiler warnings/errors (Swift 6 strict concurrency clean) and all tests PASS.

- [ ] **Step 3: Commit**

```bash
git add app/Sources/MacSweepKit/UI app/Sources/MacSweepApp
git commit -m "feat(ui): implement native SwiftUI MenuBarExtra overlay and Smart Scan window"
```

---

### Task 11: `.app` Bundle Packager (`scripts/build-app.sh`), `.gitignore`, & End-to-End Verification

**Files:**
- Create: `.gitignore`
- Create: `scripts/build-app.sh`

**Interfaces:**
- Produces: standalone `dist/MacSweep.app` bundle signed locally (`codesign --force --deep --sign -`).

- [ ] **Step 1: Write `.gitignore` and executable `scripts/build-app.sh`**

- `.gitignore`: ignores `core/target/`, `app/.build/`, `dist/`, `.DS_Store`.
- `scripts/build-app.sh` (`chmod +x`, `set -euo pipefail`):
  1. `cargo build --release -p macsweep-ffi --manifest-path core/Cargo.toml`
  2. `swift build -c release --package-path app`
  3. Assembles `dist/MacSweep.app/Contents/{MacOS,Resources}` copying release binary `MacSweepApp` as `MacSweep` and `resources/ioc-hashes.json`.
  4. Generates `dist/MacSweep.app/Contents/Info.plist` with `CFBundleIdentifier=local.macsweep.app`, `CFBundleName=MacSweep`, `LSMinimumSystemVersion=14.0`, `LSUIElement=true`, and `NSLocationWhenInUseUsageDescription="MacSweep usa la posizione solo se scegli di mostrare il nome della rete Wi-Fi (SSID) nell'overlay."`.
  5. Signs with `codesign --force --deep --sign - dist/MacSweep.app`.

- [ ] **Step 2: Run full end-to-end verification suite**

Run sequentially:
1. `cargo test --workspace --manifest-path core/Cargo.toml` → Expected: PASS (all Rust crate tests green).
2. `swift test --package-path app` → Expected: PASS (all Swift tests green).
3. `./scripts/build-app.sh` → Expected: Exit 0, creates `dist/MacSweep.app`.
4. `plutil -lint dist/MacSweep.app/Contents/Info.plist && codesign --verify --deep --strict dist/MacSweep.app && file dist/MacSweep.app/Contents/MacOS/MacSweep` → Expected: `Info.plist: OK`, codesign valid, Mach-O `arm64`.

- [ ] **Step 3: Commit**

```bash
git add .gitignore scripts/build-app.sh
git commit -m "build: add .gitignore and standalone .app bundler script"
```
