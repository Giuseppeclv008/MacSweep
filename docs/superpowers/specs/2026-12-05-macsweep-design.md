# MacSweep — Design Specification

- **Status:** Ready for User Approval
- **Date:** 2026-12-05
- **Project Name:** `MacSweep` (Our call)
- **Bundle Identifier:** `local.macsweep.app` (Our call)
- **Target Platform:** macOS 14.0+ (Sonoma or newer), Apple Silicon (`arm64`)
- **UI Language:** Italian (Our call; spec, code symbols, and tests are in English)

---

## 1. Intent & Why

The user's cracked copy of CleanMyMac is blocked by macOS security protections after system updates. Rather than paying for a subscription or running untrusted binaries, the user wants a lean, free, trustworthy macOS utility built from scratch in Rust with minimal memory footprint and high runtime performance.

The application focuses on the workflows the user relies on weekly:
1. **Smart Scan (1-Click System Scan):** Unified scan combining unused/junk file discovery and an on-demand security audit.
2. **Unused File & Junk Cleanup:** Safe discovery and removal of caches, logs, developer artifacts, orphaned app leftovers, large/old files, and user Trash.
3. **On-Demand Security Check:** Persistence inspection (`LaunchAgents`, `LaunchDaemons`, Login Items), binary signature verification, suspicious-path/permission heuristics, quarantined file listing, and local hash IOC matching.
4. **Menu Bar System Monitor Overlay:** Always-available native macOS top-bar popover displaying Storage, RAM Pressure, Battery, CPU & Temperature, Wi-Fi throughput/details, and Connected Devices (USB, external volumes, Bluetooth).

---

## 2. Observed Host Environment & Build Constraints

Host inspection (`2026-12-05`) established the following environment facts:
- **OS & Architecture:** macOS 27.2.1 (`BuildVersion 26B131`), `arm64`.
- **Swift Toolchain:** Apple Command Line Tools (`/usr/bin/swift`, `/usr/bin/swiftc` — Apple Swift `6.4.2`, target `arm64-apple-macosx27.2.0`) and `/usr/bin/clang` are installed.
- **No Full `Xcode.app`:** `xcodebuild` errors out because active developer directory is `/Library/Developer/CommandLineTools`. Therefore:
  - The SwiftUI application **MUST** build via **Swift Package Manager (`Package.swift` + `swift build`)**, not an `.xcodeproj`.
  - App bundling (`dist/MacSweep.app`), `Info.plist` injection, and local ad-hoc signing (`codesign --force --deep --sign -`) **MUST** be handled by `scripts/build-app.sh` (Our call).
- **Rust Prerequisite:** `rustc` and `cargo` were not found on `PATH` during recon; installing/activating a stable Rust toolchain (`aarch64-apple-darwin`) via `rustup` is an implementation prerequisite before compiling `core/`.

---

## 3. Goals, Non-Goals, and Anti-Goals

### 3.1 Goals

1. **Smart Scan (1-Click Unified Flow):**
   - Single primary trigger runs Junk Discovery and Security Audit concurrently in Rust on a bounded background thread pool.
   - Streams live progress (current phase, scanned item count, bytes discovered, permission-denied count) and supports fast cancellation (`< 200 ms`).
   - Presents grouped, reviewable findings before any disk mutation occurs.

2. **Unused File & Junk Cleanup:**
   - **User & App Caches (`UserCaches`):** `~/Library/Caches/*` (excluding MacSweep's own directories and protected Apple container symlinks). *Default selected: `true`.*
   - **User Logs (`UserLogs`):** `~/Library/Logs/*` and `~/Library/Logs/DiagnosticReports/*` (excluding MacSweep's active log file). *Default selected: `true`.*
   - **Developer Junk (`DevJunk`):**
     - Rebuildable caches (`~/Library/Developer/Xcode/DerivedData/*`, `~/Library/Developer/CoreSimulator/Caches/*`, `~/Library/Caches/Homebrew/*`, `~/.cargo/registry/cache/*`, `~/.npm/_cacache/*`, `~/.bun/install/cache/*`, `~/Library/Caches/pip/*`). *Default selected: `true`.*
     - Xcode Release Archives (`~/Library/Developer/Xcode/Archives/*`). *Default selected: `false` (may hold irreplaceable signed archives).*
   - **Orphaned App Leftovers (`AppLeftovers`):**
     - Enumerates installed `.app` bundles in `/Applications`, `/System/Applications`, and `~/Applications` to collect valid `CFBundleIdentifier` values and normalized bundle names (`Info.plist`).
     - Scans `~/Library/{Application Support,Preferences,Containers,Saved Application State,HTTPStorages,WebKit}` (explicitly **excluding `~/Library/Caches`**, which is owned by `DevJunk`/`UserCaches` — Our call) for orphaned entries not matching any installed app, excluding `com.apple.*`, Apple system/daemon prefixes, active LaunchAgent owners, and recently modified (`< 7 days`) entries.
     - Assigns confidence: `High` (explicit unowned reverse-DNS bundle identifier) vs `Ambiguous` (name-only/fuzzy match). *Default selected: `High` = `true`, `Ambiguous` = `false` (never pre-selected).*
   - **Category Ownership Precedence & Deduplication (`macsweep-scanner`, Our call):**
     - Precedence order is `DevJunk` > `UserCaches` > `AppLeftovers`: `DevJunk` claims `~/Library/Caches/Homebrew`, `~/Library/Caches/pip`, and `~/Library/Developer/CoreSimulator/Caches`; `UserCaches` claims all remaining eligible `~/Library/Caches/*` entries; `AppLeftovers` skips `~/Library/Caches`.
     - Before emitting `JunkCategoryGroup` results, `macsweep-scanner` enforces canonical-path deduplication so no path is counted or cleaned twice.
   - **Large & Old Files (`LargeAndOldFiles`):**
     - Configurable thresholds with defaults `min_bytes = 104_857_600` (100 MiB) and `min_age_days = 90` (measured via `mtime`, or `max(mtime, atime)` when reliable).
     - Scans `~/Downloads`, `~/Desktop`, `~/Documents`, `~/Movies`. Capped in memory to top `500` largest matches.
     - *Default selected: `false` (always unchecked by default).*
   - **User Trash (`UserTrash`):**
     - Enumerates `~/.Trash/*`.
     - *Default selected: `false` (always unchecked by default; permanent removal requires explicit confirmation).*

3. **On-Demand Security Audit:**
   - **1-Click Smart Scan (100% Passwordless):**
     - Enumerates persistence configurations without triggering OS authorization prompts:
       - `~/Library/LaunchAgents/*.plist` (user-level)
       - `/Library/LaunchAgents/*.plist` (system-wide, audited read-only)
       - `/Library/LaunchDaemons/*.plist` (system-wide, audited read-only)
     - **NEVER** invokes `sfltool dumpbtm` during 1-Click Smart Scan.
   - **Explicit On-Demand Login Items Audit (Decision 1A):**
     - Login Items / Background Task Management inspection (`sfltool dumpbtm`) lives behind a **separate explicit user-triggered button** in the Security tab: `"Scansiona Login Items (richiede password macOS)"`.
     - Clicking this button clearly warns the user that macOS will request administrator authorization (`SFAuthorization` via `sfltool`) and invokes `macsweep_scan_login_items()` off `@MainActor`.
   - Verifies referenced target executables (`Program` / `ProgramArguments[0]`) using Apple `Security.framework` (`SecStaticCodeCreateWithPath`, `SecStaticCodeCheckValidity`, `SecCodeCopySigningInformation`) to extract signature validity, ad-hoc status, signing authority, and Team ID.
   - Applies local risk heuristics with severities `High`, `Medium`, `Info`:
     - **`High`:** Invalid/corrupted code signature on existing executable; persistence executable located in temp/shared locations (`/tmp`, `/var/tmp`, `/Users/Shared`); SHA-256 hash matches local IOC denylist.
     - **`Medium`:** Unsigned or ad-hoc signed binary launched automatically by a LaunchAgent/Daemon (outside explicit user/Homebrew script exceptions noted in metadata); executable located in a hidden dot-directory inside `~` (excluding standard dev toolchains `~/.cargo`, `~/.rustup`, `~/.nvm`, `~/.bun`, `~/.local`); world-writable (`mode & 0o002 != 0`) plist or launched executable; orphaned plist pointing to missing binary (`MissingBinary`).
     - **`Info`:** Validly signed third-party LaunchAgent/Daemon/Login Item (lists Team ID, authority, label, path); files in `~/Downloads` and `/Applications` carrying `com.apple.quarantine` extended attribute (capped to 200 most recent entries).
   - **Local SHA-256 IOC Matching (`macsweep-security`, Our call):**
     - **Hashed targets:** `macsweep-security` computes SHA-256 hashes ONLY for (1) resolved executables referenced by persistence items (`LaunchAgents`, `LaunchDaemons`, and `LoginItems` when enabled) and (2) quarantined Mach-O executables or `.app` main binaries (`CFBundleExecutable`) discovered in `~/Downloads` and `/Applications`, capped at `max_ioc_hash_bytes = 104_857_600` (100 MiB) per binary to keep Smart Scan fast and memory-bounded. Junk caches/logs/media are never hashed.
     - **Finding representation:** When a persistence item's executable matches the IOC denylist, it retains its primary `FindingKind` (`LaunchAgent` / `LaunchDaemon` / `LoginItem`) with `severity = Severity::High` and populates `ioc_match: Option<IocMatch>` (preserving `can_disable_user_agent = true` for `~/Library/LaunchAgents/*.plist`). Standalone quarantined binaries matching the denylist emit `FindingKind::IocHashMatch` with `severity = Severity::High`.
     - **Schema & merge semantics (`resources/ioc-hashes.json` + optional `~/Library/Application Support/MacSweep/ioc-hashes.json`):** JSON `{ "version": 1, "entries": [{ "sha256": "<64_lowercase_hex>", "family": "<name>", "description": "<optional>" }] }`. Bundled entries load first; user override entries extend the map by normalized lowercase `sha256` and replace metadata on duplicate hashes. Malformed user JSON emits a non-fatal warning in `ScanPollResponse.warnings`.
   - Remediation in v1 (Our call): Read-only inspection + "Mostra nel Finder" + copy path/SHA-256 for all items. User-owned `~/Library/LaunchAgents/*.plist` items also offer an explicit single-item **"Disabilita elemento"** action (`launchctl bootout gui/<uid> <plist>` + move plist to Trash after confirmation dialog).

4. **Menu Bar Overlay (`MenuBarExtra(.window)`):**
   - Native macOS top-bar popover (`360pt` wide) with live telemetry cards:
     - **Storage (Archiviazione):** Total capacity, used, truly free, APFS purgeable space, and available-for-important-usage metric (`URLResourceKey.volumeAvailableCapacityForImportantUsageKey` + `statvfs`).
     - **RAM Pressure (Memoria):** macOS memory pressure (`Normal` green, `Warning` yellow, `Critical` red via `kern.memorystatus_vm_pressure_level`), physical total, available (`free + inactive/purgeable`), active, wired, compressed, and swap usage (`vm.swapusage`).
     - **Battery (Batteria):** Charge %, power state (Charging / Discharging / Charged / AC Power), health % (`AppleRawMaxCapacity / DesignCapacity`), cycle count, and live power draw (W). Displays `"Alimentazione AC (Desktop)"` gracefully on desktop Macs with no internal battery.
     - **CPU & Temperature:** Aggregate CPU % (user + system delta via `host_processor_info`) and Apple Silicon `arm64` SoC/CPU temperature (°C) via `IOHIDEventSystemClient` (zero root required; displays `"N/D"` gracefully if sensors are unavailable or blocked).
     - **Wi-Fi & Network (Decision 2A):** Live upload/download throughput (`B/s` delta via `getifaddrs` on active primary interface), Wi-Fi transmit rate (Mbps), and RSSI (dBm) via `CoreWLAN` always render with zero OS permission prompts. When Location Services permission is absent, the card displays `"SSID nascosto"` alongside an explicit opt-in button **`"Mostra nome Wi-Fi"`**; clicking it invokes `CLLocationManager.requestWhenInUseAuthorization()` (never prompting automatically without user click). Requires linking `CoreLocation` and setting `NSLocationWhenInUseUsageDescription` in `Info.plist`.
     - **Connected Devices (Dispositivi Connessi):**
       - USB peripherals (`IOKit` `IOUSBHostDevice` / `IOUSBDevice`, prioritizing external devices over internal bus controllers).
       - External mounted volumes (`getfsstat` / `FileManager` removable/non-internal volumes) with capacity and safe **"Espelli"** button (`NSWorkspace.shared.unmountAndEjectDevice`).
       - Connected Bluetooth peripherals (`IOBluetoothDevice.pairedDevices()` filtered to connected) enriched with HID battery % from `IORegistry` when exposed.
   - Quick actions footer: **"Scansione Rapida"** (opens Main Window and immediately triggers Smart Scan), **"Apri MacSweep"**, **"Esci"**.

5. **Performance & Resource Footprint Targets:**
   - **Idle RAM** (Menu Bar running, Main Window closed, popover closed): target `< 40 MB`, hard ceiling `< 60 MB`.
   - **Idle CPU** (popover closed): `< 1%` average.
   - **Adaptive Polling:** `2.0s` interval in `full` mode when popover is open; `15.0s` interval in `minimal` mode (CPU/RAM/Battery only; skips USB/Bluetooth/Volume/Wi-Fi enumeration) when popover is closed.
   - **Bounded Scan Concurrency:** `rayon` thread pool capped at `min(num_cpus, 4)` so macOS UI remains responsive during large scans.

### 3.2 Non-Goals
- Real-time kernel/endpoint antivirus monitoring (`EndpointSecurity.framework` requires Apple-restricted entitlements).
- Third-party app updater (Sparkle feeds, Mac App Store, Homebrew upgrades).
- Cloud accounts, telemetry, remote IOC feeds, or Apple notarization for public distribution.
- Modifying SIP-protected paths (`/System`, `/usr`, `/bin`, `/sbin`).
- Privileged root helper daemon (`SMAppService` root helper) in v1: root-owned `/Library/LaunchAgents` and `/Library/LaunchDaemons` are audited read-only; no `sudo` prompts or privileged helpers are used (Our call).

### 3.3 Anti-Goals
- Deleting user documents, keychains, mail, messages, SSH/GPG/AWS credentials, or installed `.app` bundles.
- High idle RAM/CPU footprint (e.g., embedding a browser/WebView runtime).
- Requiring `Xcode.app` to compile or root privileges to run.
- Silent or irreversible deletion without explicit user review.

---

## 4. Safety & Permissions Invariants (Non-Negotiable)

### 4.1 Centralized `PathSafetyGuard` (`macsweep-safety`)
Every path queued for deletion or Trash move **MUST** pass `PathSafetyGuard::validate(path, rule_category)` before execution:
1. **Path Normalization & Symlink Boundary Check:**
   - Resolve symlinks on the target and its parent chain (`canonicalize` for existing targets, or canonicalize deepest existing ancestor + relative suffix).
   - Reject any target whose resolved real path escapes the `rule_category` allow-listed root directory (prevents symlink-escape attacks inside `~/Library/Caches`).
   - Do **not** follow symlinks when deleting: delete the symlink itself only if it lives directly under an allow-listed root; never traverse through a symlink into a directory outside the allow-list.
2. **Hard Deny-List (Always Rejected):**
   - `/`, `/System`, `/usr`, `/bin`, `/sbin`, `/private`, `/Library/Apple`, `/Applications`, `/System/Applications`
   - `~/Library/Keychains`, `~/Library/Mail`, `~/Library/Messages`, `~/Library/Safari/Bookmarks.plist`, `~/Library/Application Support/AddressBook`
   - `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.config/gcloud`
   - MacSweep's own executable, bundle, and `~/Library/Logs/MacSweep`
3. **Allow-List Binding:**
   - Each `JunkCategory` maps strictly to its permitted root paths (e.g., `UserCaches` only accepts paths strictly beneath `$HOME/Library/Caches/...` with depth >= 1 below root). Root directories themselves (`~/Library/Caches`, `~/.Trash`, `~/Downloads`) can never be targeted as a whole.

### 4.2 Safe Deletion Semantics & Mandatory Authentication Gate
- **Mandatory User Authentication Gate (`LocalAuthentication`):**
  - Before EVERY non-dry-run file mutation (`macsweep_clean_execute` with `dry_run = false`, covering both Trash moves and permanent `UserTrash` emptying) and before disabling a user LaunchAgent (`macsweep_disable_user_agent`), the Swift layer **MUST** authenticate the user via `LocalAuthentication` (`LAContext.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: ...)`, natively supporting Touch ID, Apple Watch, or macOS account password).
  - If authentication fails or is cancelled, abort immediately without invoking the Rust mutation FFI.
  - Read-only operations (1-Click Smart Scan, Menu Bar Telemetry, `dry_run = true` previews) **NEVER** require a password.
  - Explicit OS admin authorization (`SFAuthorization`) occurs **ONLY** when the user clicks the dedicated `"Scansiona Login Items"` button (`sfltool dumpbtm`). Root-owned `/Library/*` paths remain audited read-only in v1 (no persistent root helper daemon — Our call).
- **Trash-First Default:** All junk categories (`UserCaches`, `UserLogs`, `DevJunk`, `AppLeftovers`, `LargeAndOldFiles`) move targets to macOS Trash (`trash` crate / Finder-compatible Trash API) — never permanent `remove_dir_all`.
- **Explicit Permanent Trash Flow:** Only `UserTrash` (`~/.Trash/*`) performs permanent deletion, is **unchecked by default**, and requires `confirm_permanent_trash: true` passed from an explicit SwiftUI confirmation dialog (in addition to `LocalAuthentication`).
- **Dry-Run Support:** `CleanRequest.dry_run = true` runs `PathSafetyGuard::validate` and computes projected freed bytes without modifying disk.
- **Audit Logging:** Every clean operation (and dry-run summary) appends structured JSON-lines or timestamped records (`timestamp`, `dry_run`, `category`, `path`, `bytes`, `outcome`, `error`) to `~/Library/Logs/MacSweep/cleanup-YYYY-MM-DD.log`.

### 4.3 Full Disk Access (FDA) Handling
- `macsweep_check_fda()` probes read access to `/Library/Application Support/com.apple.TCC/TCC.db` (falling back to probing `~/Library/Safari` / `~/Library/Messages` if `TCC.db` returns `ENOENT` in a synthetic environment). `EPERM`/`EACCES` maps to `0` (not granted) without raising OS permission dialogs; readable maps to `1` (granted).
- When FDA is missing:
  - Smart Scan still executes cleanly across all accessible paths, counting skipped `EPERM`/`EACCES` entries in `permission_denied_count`.
  - Main Window displays a non-blocking banner explaining limited visibility with a button opening `x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles`.

---

## 5. Approaches Considered

- **Approach A — Rust Core (`staticlib`) + SwiftUI Shell (`Package.swift`) via C-ABI/JSON *(Selected)***
  - Rust (`core/`) owns 100% of scanning, safety validation, security auditing, safe cleanup, and Mach/BSD/IOKit/IOHID telemetry.
  - Native SwiftUI macOS shell (`app/`) owns `MenuBarExtra(.window)`, Main Window, `CoreWLAN`, `CoreLocation`, `LocalAuthentication`, `IOBluetooth`, APFS purgeable space API, and `NSWorkspace` actions.
  - **Trade-offs:** Requires maintaining a compact C-ABI JSON bridge (11 functions); avoids Swift 6 `uniffi` macro/build complexity; delivers ~25–40 MB RAM, 100% native macOS vibrancy/UX, and builds cleanly using existing Command Line Tools Swift 6.4.2 without `Xcode.app`.
- **Approach B — 100% Pure Rust (`gpui`/`iced` + `objc2` `NSPopover`) *(Rejected)***
  - Lower theoretical RAM (~15–30 MB), but replicating macOS `NSPopover` focus/dismiss behavior, native vibrancy, `CoreWLAN`, and `IOBluetooth` via manual Objective-C FFI significantly increases fragility and UI development effort.
- **Approach C — Tauri v2 (Rust + `WKWebView`) *(Rejected)***
  - Fast web UI development, but `WKWebView` pushes baseline memory to ~80–120 MB and degrades native Menu Bar responsiveness.

---

## 6. System Architecture & Boundaries

### 6.1 Clean Architecture & SOLID Principles (Rust Traits + Swift Protocols)

To keep adding new cleaners, security checks, telemetry sensors, or UI providers minimal (1 new module implementing a trait/protocol + 1 registration line, zero core changes), both Rust and Swift layers enforce Clean Architecture + SOLID:

- **Dependency Rule:** Dependencies point strictly inward:
  `Interface Adapters / Composition Root (macsweep-ffi, SwiftUI Views)` → `Infrastructure Adapters (scanner, security, cleaner, safety, telemetry, MacOSNativeProviders)` → `Application Use Cases & Domain Ports (macsweep-domain)`.
  The inner crate `macsweep-domain` has **zero** OS, filesystem, IOKit, or framework dependencies (`serde` / `serde_json` only). All adapter crates depend strictly inward on `macsweep-domain` (never on sibling adapters).
- **SOLID Mapping:**
  - **SRP (Single Responsibility):** One focused module per junk rule (`rules/<name>.rs`), per security check (`checks/<name>.rs`), per telemetry collector (`collectors/<name>.rs`), and per Swift native provider.
  - **OCP (Open/Closed):** Adding a new cleaner rule (e.g., Docker cache), security check (e.g., browser extensions), or telemetry sensor requires creating one new struct implementing its trait and registering it in `macsweep-ffi` — zero edits to use cases, FFI signatures, or SwiftUI stores.
  - **LSP (Liskov Substitution):** Production macOS adapters and deterministic in-memory/temp-dir test doubles are transparently substitutable through identical trait/protocol contracts.
  - **ISP (Interface Segregation):** Narrow, single-purpose Rust traits (`1–3` methods each) and segregated Swift protocols rather than monolithic manager interfaces.
  - **DIP (Dependency Inversion):** Use cases and SwiftUI `@Observable` stores depend exclusively on Rust `trait`s and Swift `protocol`s, never on concrete OS APIs or singletons.

**Core Rust Port Traits (`macsweep-domain::ports`, all `Send + Sync`):**
- `JunkRule`: `fn id(&self) -> &'static str; fn category(&self) -> JunkCategory; fn priority(&self) -> u8; fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError>;` *(where lower `priority()` wins deduplication: `DevJunk` < `UserCaches` < `AppLeftovers`)*
- `SecurityCheck`: `fn id(&self) -> &'static str; fn requires_admin(&self) -> bool; fn audit(&self, ctx: &SecurityContext) -> Result<Vec<SecurityFinding>, SecurityError>;`
- `TelemetryCollector`: `fn id(&self) -> &'static str; fn is_lightweight(&self) -> bool; fn collect(&self, out: &mut TelemetrySnapshot);`
- `SafetyGuard`: `fn validate(&self, path: &Path, category: JunkCategory) -> Result<ValidatedPath, SafetyError>;`
- `DeletionBackend`: `fn move_to_trash(&self, target: &ValidatedPath) -> Result<(), CleanError>; fn delete_permanently(&self, target: &ValidatedPath) -> Result<(), CleanError>;`
- `AuditLogSink`: `fn record(&self, entry: &AuditLogEntry) -> Result<(), String>;`
- `CodeSignatureVerifier`: `fn verify(&self, path: &Path) -> SignatureInfo;`
- `IocRepository`: `fn lookup_sha256(&self, hex: &str) -> Option<IocMatch>;`

**Application Use Cases (`macsweep-domain::use_cases`) & Composition Root (`macsweep-ffi`):**
- `SmartScanUseCase`: composes `Vec<Box<dyn JunkRule>>` (sorted by `priority()`, with canonical-path deduplication) and `Vec<Box<dyn SecurityCheck>>` filtered to `!check.requires_admin()`.
- `LoginItemsAuditUseCase`: executes `SecurityCheck` implementations where `check.requires_admin() == true` (`BtmLoginItemsCheck`).
- `CleanUseCase`: coordinates `&dyn SafetyGuard`, `&dyn DeletionBackend`, and `&dyn AuditLogSink`.
- `TelemetryUseCase`: composes `Vec<Box<dyn TelemetryCollector>>`, running only `is_lightweight() == true` collectors when `include_devices == 0` and all collectors when `include_devices == 1`.
- `macsweep-ffi` acts as the Rust **Composition Root**, instantiating concrete macOS adapters, wiring them into use cases, and exposing the C-ABI.

**Core Swift Protocols (`app/Sources/MacSweepApp/Protocols/`, all `Sendable`):**
- `CoreEngineClient`: abstracts all C-ABI Rust calls (`RustBridge` in production, mock double in `MacSweepAppTests`).
- `LocalAuthenticator`: abstracts `LAContext` Touch ID / macOS account password gating (`LAContextAuthenticator` in production, deterministic stub in tests).
- Segregated Native Providers (`WiFiInfoProvider`, `StoragePurgeableProvider`, `BluetoothDeviceProvider`, `LocationPermissionProvider`, `WorkspaceActionsProvider`): isolate `CoreWLAN`, `CoreLocation`, `IOBluetooth`, and `NSWorkspace` behind clean protocols.

### 6.2 Repository Layout (Our call)

```text
CleanMyMacClone/
├── docs/superpowers/specs/
│   └── 2026-12-05-macsweep-design.md
├── resources/
│   └── ioc-hashes.json                 # Local SHA-256 threat denylist (offline)
├── core/                               # Cargo workspace
│   ├── Cargo.toml
│   └── crates/
│       ├── macsweep-domain/            # Models/DTOs, ErrorCode, Port traits, Use Cases (0 OS deps)
│       ├── macsweep-safety/            # SafetyGuard + AuditLogSink adapters
│       ├── macsweep-scanner/           # JunkRule adapters (jwalk+rayon, rules/, leftovers)
│       ├── macsweep-security/          # SecurityCheck, CodeSignatureVerifier, IocRepository adapters
│       ├── macsweep-cleaner/           # DeletionBackend adapter (dry-run, Trash, launchctl bootout)
│       ├── macsweep-telemetry/         # TelemetryCollector adapters (Mach/BSD/IOKit/IOHID)
│       └── macsweep-ffi/               # Composition Root: staticlib + include/macsweep_core.h
├── app/                                # SwiftPM package (macOS 14+)
│   ├── Package.swift
│   ├── Sources/
│   │   ├── CMacSweepCore/              # module.modulemap bridging macsweep_core.h
│   │   └── MacSweepApp/
│   │       ├── App/MacSweepApp.swift
│   │       ├── Protocols/AppProtocols.swift
│   │       ├── Bridge/RustBridge.swift
│   │       ├── Native/MacOSNativeProviders.swift
│   │       ├── Security/LAContextAuthenticator.swift
│   │       ├── State/TelemetryStore.swift
│   │       ├── State/SmartScanStore.swift
│   │       └── UI/
│   │           ├── MenuBarPopoverView.swift
│   │           └── MainWindowView.swift
│   └── Tests/MacSweepAppTests/
└── scripts/
    └── build-app.sh                    # Release build: cargo + swift build + .app + ad-hoc codesign
```

### 6.3 Rust Workspace Crate Responsibilities

| Crate | Responsibility | Key Dependencies / APIs |
|---|---|---|
| `macsweep-domain` | Domain DTOs (`serde`), `FfiResponse<T>`, `ErrorCode`, Port traits (`JunkRule`, `SecurityCheck`, `TelemetryCollector`, `SafetyGuard`, `DeletionBackend`, `AuditLogSink`, `CodeSignatureVerifier`, `IocRepository`), and Use Cases (`SmartScanUseCase`, `LoginItemsAuditUseCase`, `CleanUseCase`, `TelemetryUseCase`). Zero OS calls. | `serde`, `serde_json` |
| `macsweep-safety` | Implements `SafetyGuard` (canonicalization, symlink-escape check, hard deny-list, allow-list per category) and `AuditLogSink` (structured cleanup audit logger). | `macsweep-domain`, `std::fs`, `time` (or `chrono`), `serde_json` |
| `macsweep-scanner` | Implements `JunkRule` per category (`UserCaches`, `UserLogs`, `DevJunk`, `AppLeftovers`, `LargeAndOldFiles`, `UserTrash`) using `jwalk` + bounded `rayon` pool, cancellation via `AtomicBool`, memory caps. | `macsweep-domain`, `jwalk`, `rayon`, `plist` |
| `macsweep-security` | Implements `SecurityCheck` (`LaunchAgents`, `LaunchDaemons`, `QuarantinedFiles`, and admin-gated `BtmLoginItemsCheck`), `CodeSignatureVerifier` (`Security.framework`), and `IocRepository` (SHA-256 local denylist). | `macsweep-domain`, `plist`, `sha2`, `xattr`, `core-foundation`, `Security.framework` FFI |
| `macsweep-cleaner` | Implements `DeletionBackend` (Trash move, permanent delete for `UserTrash`, user LaunchAgent disable via `launchctl bootout` + Trash). | `macsweep-domain`, `trash`, `std::process::Command` (`launchctl`) |
| `macsweep-telemetry` | Implements `TelemetryCollector` per subsystem: Mach CPU delta, `vm_statistics64` + `sysctl` memory pressure/swap, `statvfs` disk, `IOHIDEventSystemClient` arm64 temp, `IOPSCopyPowerSourcesInfo` + `IORegistry` `AppleSmartBattery`, `getifaddrs` net throughput, `IOKit` USB, `getfsstat` external volumes. | `macsweep-domain`, `libc`, `core-foundation`, `IOKit` / `IOHID` FFI |
| `macsweep-ffi` | Composition Root wiring concrete adapters into use cases; exposes 11 `extern "C"` symbols (`staticlib` `libmacsweep_core.a`) + `include/macsweep_core.h`. Holds global `OnceLock` state + `Mutex<HashMap<u64, ScanJob>>`. | All internal crates |

### 6.4 FFI C-ABI Contract (`core/crates/macsweep-ffi/include/macsweep_core.h`)

```c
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

// Frees any non-NULL char* returned by macsweep_* functions. Safe no-op on NULL.
void macsweep_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif // MACSWEEP_CORE_H
```

**Concurrency & Lifetime Rules:**
- Every Rust FFI function is thread-safe (`Send + Sync` internal synchronization; `catch_unwind` at every FFI boundary so Rust panics never unwind across C-ABI into Swift).
- Swift **MUST** invoke blocking FFI calls (`macsweep_telemetry_snapshot`, `macsweep_clean_execute`, `macsweep_disable_user_agent`, `macsweep_scan_login_items`) off `@MainActor` (e.g., via Swift actor / `Task.detached`).
- `SmartScanStore` polls `macsweep_smart_scan_poll(scan_id)` every `100 ms` while scanning, and **MUST** call `macsweep_smart_scan_drop(scan_id)` once terminal status (`Completed`, `Cancelled`, `Failed`) is consumed.

### 6.5 Core DTO Schemas (`macsweep-domain`)

- **`FfiResponse<T>`:** `{ ok: bool, data?: T, error?: { code: ErrorCode, message: String } }`
- **`TelemetrySnapshot`:**
  - `timestamp_ms: u64`
  - `cpu: { total_pct: f32, user_pct: f32, system_pct: f32, temperature_c: Option<f32>, temp_sensor_count: u32 }`
  - `memory: { total_bytes: u64, available_bytes: u64, active_bytes: u64, wired_bytes: u64, compressed_bytes: u64, swap_used_bytes: u64, swap_total_bytes: u64, pressure: MemoryPressure /* Normal | Warning | Critical */ }`
  - `storage: { total_bytes: u64, free_bytes: u64, available_bytes: u64 }` *(Swift supplements `purgeable_bytes` and `important_available_bytes` via `URL.resourceValues`)*
  - `battery: Option<{ present: bool, charge_pct: f32, state: BatteryState, health_pct: Option<f32>, cycle_count: Option<u32>, power_watts: Option<f32>, time_remaining_mins: Option<u32> }>`
  - `network: { primary_interface: Option<String>, rx_bytes_per_sec: u64, tx_bytes_per_sec: u64 }` *(Swift supplements `CoreWLAN` RSSI, Tx rate, SSID)*
  - `usb_devices: Vec<{ name: String, vendor: Option<String>, speed_mbps: Option<u32>, is_internal: bool }>` *(empty when `include_devices == 0`)*
  - `external_volumes: Vec<{ name: String, mount_path: String, total_bytes: u64, free_bytes: u64 }>` *(empty when `include_devices == 0`)*
- **`ScanOptions`:**
  - `enable_junk: bool` (default `true`)
  - `enable_security: bool` (default `true`)
  - `large_file_min_bytes: u64` (default `104_857_600`)
  - `large_file_min_age_days: u32` (default `90`)
  - `home_override: Option<String>` / `applications_override: Option<Vec<String>>` / `ioc_path_override: Option<String>` *(supports isolated deterministic tests without touching real `$HOME`)*
- **`ScanPollResponse`:**
  - `scan_id: u64`, `status: ScanStatus` (`Running` | `Completed` | `Cancelled` | `Failed`)
  - `phase: String`, `items_scanned: u64`, `bytes_found: u64`, `permission_denied_count: u64`
  - `junk_groups: Vec<JunkCategoryGroup>` (populated when `Completed`)
  - `security_findings: Vec<SecurityFinding>` (populated when `Completed`)
  - `warnings: Vec<String>`
- **`JunkCategoryGroup` & `JunkItem`:**
  - `category: JunkCategory` (`UserCaches` | `UserLogs` | `DevJunk` | `AppLeftovers` | `LargeAndOldFiles` | `UserTrash`)
  - `items: Vec<{ id: String, path: String, display_name: String, size_bytes: u64, modified_epoch_s: Option<u64>, confidence: Confidence /* High | Ambiguous */, default_selected: bool }>`
- **`SecurityFinding`:**
  - `id: String`, `kind: FindingKind` (`LaunchAgent` | `LaunchDaemon` | `LoginItem` | `QuarantinedFile` | `IocHashMatch`)
  - `severity: Severity` (`High` | `Medium` | `Info`)
  - `title: String`, `reason: String`
  - `item_path: String`, `executable_path: Option<String>`, `sha256: Option<String>`
  - `ioc_match: Option<{ family: String, description: Option<String> }>`
  - `signature_status: Option<SignatureStatus>` (`Valid` | `AdHoc` | `Unsigned` | `Invalid` | `MissingBinary`), `signing_authority: Option<String>`, `team_id: Option<String>`
  - `can_disable_user_agent: bool` *(true ONLY for existing `~/Library/LaunchAgents/*.plist`)*
- **`CleanRequest` & `CleanReport`:**
  - `CleanRequest { dry_run: bool, confirm_permanent_trash: bool, targets: Vec<{ category: JunkCategory, path: String }> }`
  - `CleanReport { dry_run: bool, succeeded_count: u64, failed_count: u64, bytes_freed: u64, log_path: String, results: Vec<{ path: String, category: JunkCategory, status: CleanItemStatus, bytes: u64, error: Option<String> }> }`

### 6.6 SwiftUI Shell Architecture (`app/`)

- **`MacSweepApp.swift`:**
  - Uses SwiftUI `MenuBarExtra` (`.menuBarExtraStyle(.window)`) for the top-bar overlay and `Window("MacSweep", id: "main")` for the Smart Scan / Audit window.
  - Manages `NSApp.setActivationPolicy`: `.accessory` while only the menu bar overlay is active (no Dock clutter), switching to `.regular` when the Main Window opens and back to `.accessory` when Main Window closes (Our call).
- **`MacOSNativeProviders.swift`:**
  - `CoreWLAN` + `CoreLocation` provider: reads RSSI (dBm), link Tx rate (Mbps), and SSID; exposes explicit `requestLocationPermissionForSSID()` action triggered ONLY when user clicks `"Mostra nome Wi-Fi"` in the Wi-Fi card.
  - Storage purgeable provider: queries `URL.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey, .volumeAvailableCapacityKey])` on `/` to compute APFS purgeable space (`importantAvailable - free`).
  - `IOBluetooth` + `IORegistry` provider: enumerates connected paired Bluetooth devices (`IOBluetoothDevice.pairedDevices()`) and reads HID `BatteryPercent` from `IORegistry` when available.
  - `NSWorkspace` actions: Reveal in Finder (`activateFileViewerSelecting`), safe Eject (`unmountAndEjectDevice`), and open System Settings FDA pane.
- **`TelemetryStore.swift` (`@MainActor @Observable`):**
  - Depends on `CoreEngineClient` and native provider protocols; holds latest combined `SystemMetrics`.
  - Reacts to popover visibility (`onAppear`/`onDisappear` or `scenePhase` tracking): schedules `2.0s` full refresh when popover is open, `15.0s` minimal refresh when popover is closed.
- **`SmartScanStore.swift` (`@MainActor @Observable`):**
  - Depends on `CoreEngineClient` and `LocalAuthenticator`; state machine: `idle` → `scanning(progress)` → `review(results)` → `cleaning` → `summary(report)`.
  - Automatically checks `macsweep_check_fda()` on Main Window open and exposes "Apri Impostazioni Sistema" CTA if missing.
  - Enforces confirmation sheet + `LocalAuthenticator` (Touch ID / macOS account password) before EVERY real cleanup execution (`dry_run == false`) and before `macsweep_disable_user_agent`.
  - Exposes `scanLoginItems()` for the separate `"Scansiona Login Items (richiede password macOS)"` button in the Security tab.
- **`Package.swift` & `scripts/build-app.sh` Linking:**
  - `CMacSweepCore` system/C target exposes `macsweep_core.h` via `module.modulemap`.
  - `MacSweepApp` executable target links `libmacsweep_core.a` (`-L../core/target/release -lmacsweep_core` or debug path) plus Apple frameworks (`Security`, `CoreFoundation`, `IOKit`, `SystemConfiguration`, `CoreWLAN`, `CoreLocation`, `LocalAuthentication`, `IOBluetooth`, `AppKit`, `SwiftUI`).
  - `scripts/build-app.sh` writes `NSLocationWhenInUseUsageDescription` (Italian copy explaining optional Wi-Fi SSID display) into `dist/MacSweep.app/Contents/Info.plist`.

---

## 7. Explicit List of Our Calls (For User Review)

*(Decisions made as our engineering calls outside explicit user directives in Sections 3, 4, and 6)*:

1. **Naming & Language:** Project named `MacSweep` (`local.macsweep.app`); all app UI copy in Italian; code, specs, and tests in English.
2. **Build Pipeline without `Xcode.app`:** SwiftUI app uses Swift Package Manager (`Package.swift`) + `scripts/build-app.sh` + local ad-hoc `codesign --force --deep --sign -` (no `.xcodeproj`, zero Apple Developer account required).
3. **FFI Strategy:** Minimal hand-written 11-function C-ABI + JSON bridge (`macsweep_core.h`) with opaque `scan_id` polling instead of `uniffi` codegen, avoiding Swift 6 concurrency/codegen friction.
4. **Auth Mechanism & No Persistent Root Daemon in v1:** Uses `LocalAuthentication` (`LAContext` Touch ID / macOS account password) before file deletions and user LaunchAgent disable; `/Library/LaunchAgents` and `/Library/LaunchDaemons` are audited read-only in v1 (no persistent `SMAppService` root helper daemon).
5. **Conservative Safety Defaults:** Standard deletions move to macOS Trash; `UserTrash`, `LargeAndOldFiles`, `Xcode Archives`, and `Ambiguous` app leftovers are unchecked by default; Security Audit never bulk-deletes binaries automatically.
6. **Category Precedence & Deduplication:** Precedence order `DevJunk` > `UserCaches` > `AppLeftovers` (explicitly excluding `~/Library/Caches` from `AppLeftovers`) plus canonical-path deduplication.
7. **SHA-256 IOC Scope & Schema:** Hashes only persistence executables and quarantined Mach-O/`.app` binaries (`<= 100 MiB`); persistence hits retain their `LaunchAgent`/`LaunchDaemon` kind + `ioc_match` metadata (`High` severity); user `ioc-hashes.json` extends and overrides bundled entries by `sha256`.
8. **Adaptive Menu Bar Polling & Fallbacks:** `2s` full telemetry when popover is open, `15s` minimal telemetry when closed; Dock icon hidden unless Main Window is open; graceful `"N/D"` / fallback states for desktop Macs without battery and unavailable thermal sensors.

---

## 8. Explicitly Left to the Builder

- Exact crate minor versions and Cargo feature flags in `core/Cargo.toml`.
- Internal helper files within each crate beyond the crate boundaries and public FFI/DTO contracts defined in Section 6.
- Exact SwiftUI visual styling, SF Symbols, color tokens, spacing, and card layout details inside `MenuBarPopoverView.swift` and `MainWindowView.swift`.
- Exact fuzzy-matching normalization algorithm for `AppLeftovers` (constrained by: match `CFBundleIdentifier` + normalized name, exclude `com.apple.*` and `< 7 days` items, never pre-select `Ambiguous`).
- Unit/integration test fixture layouts (constrained by: `PathSafetyGuard` symlink/deny-list/allow-list tests, scanner rule tests using `home_override`/`applications_override`, `dry_run` + Trash-move cleaner tests, plist/quarantine/IOC security parser tests, and FFI JSON round-trip + `macsweep_free_string` tests MUST all be automated and runnable via `cargo test` and `swift test` without mutating user `$HOME`).
