# MacSweep

[![CI](https://github.com/Giuseppeclv008/MacSweep/actions/workflows/ci.yml/badge.svg)](https://github.com/Giuseppeclv008/MacSweep/actions/workflows/ci.yml)
[![Security](https://github.com/Giuseppeclv008/MacSweep/actions/workflows/security.yml/badge.svg)](https://github.com/Giuseppeclv008/MacSweep/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Giuseppeclv008/MacSweep/badge)](https://scorecard.dev/viewer/?uri=github.com/Giuseppeclv008/MacSweep)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/17696/baseline)](https://www.bestpractices.dev/projects/17696)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platform: macOS 14+ Apple Silicon](https://img.shields.io/badge/macOS-14%2B%20Apple%20Silicon-black)

A lean, zero-privilege-escalation macOS maintenance utility built with a **Rust Clean Architecture** core and a native **SwiftUI** menu bar shell (`LSUIElement`).

MacSweep combines a real-time hardware & network system monitor overlay with a passwordless Smart Scan, Trash-first junk cleanup protected by Touch ID / macOS password (`LAContext`), and an on-demand security audit.

---

## Screenshots

| Menu Bar Overlay | Simple Mode |
| :---: | :---: |
| ![Menu Bar Overlay](docs/assets/menubar-overlay.png) | ![Simple Mode](docs/assets/main-simple.png) |

| Smart Scan (Expert Mode) | Security Audit (Expert Mode) |
| :---: | :---: |
| ![Smart Scan (Expert Mode)](docs/assets/smart-scan-junk.png) | ![Security Audit (Expert Mode)](docs/assets/security-audit.png) |

---

## Features

### Menu Bar System Monitor Overlay (`MenuBarExtra`)
- **2-column Bento dashboard (`app/Sources/MacSweepKit/UI/MenuBarPopoverView.swift`):** `Stato del Mac` health header, `Macintosh HD`, `Memoria`, `Batteria`, `CPU & °C`, `Wi-Fi`, `Dispositivi connessi`, `Il consiglio di oggi`, and inline Settings gear (top-right macOS menu bar icon).
- **Interactive Side-by-Side Detail Panels (`app/Sources/MacSweepKit/UI/OverlaySectionDetailView.swift`, `OverlayDetailPanelController.swift`):** click any card in the Menu Bar popover to open a detached non-activating `NSPanel` drilldown showing:
  - **Storage (`Macintosh HD`):** free/purgeable donut breakdown, Trash status, and one-click scan trigger.
  - **Memory (`Memoria`):** Active/Wired/Compressed/Swap donut, memory pressure badge, and Top 5 RAM-consuming apps with Force/Quit action.
  - **Battery (`Batteria`):** charge gauge, cycle count, health %, temperature/wattage, and Top CPU apps.
  - **CPU (`CPU`):** user/system/idle breakdown, Apple Silicon thermal reading, live sparkline graph, and Top CPU apps.
  - **Network (`Wi-Fi` / `Network`):** live Download/Upload sparklines, session totals, SSID opt-in button, and built-in speed test.
  - **Connected Devices (`Dispositivi connessi`):** Bluetooth battery levels, USB speeds, and one-click external volume eject.
- **Wi-Fi Speed Test (`MacOSNetworkQualitySpeedTestProvider` in `app/Sources/MacSweepKit/Native/MacOSNativeProviders.swift`):** located inside the Menu Bar Overlay (`Wi-Fi` card and `Network` detail panel -> **Test di velocità**) using macOS's non-privileged `/usr/bin/networkQuality`.
- **Simple Mode & Expert Mode (`SettingsSheetView.swift`, `AppSettingsStore.swift`):** accessible via the gear icon in `Main Window` or `Menu Bar Overlay` — **Modalità Semplice** (default) keeps daily cleanup streamlined; **Modalità Esperto** unlocks full per-item paths, dry-run preview, code signatures, SHA-256 hashes, BTM Login Items, and Expert tabs.
- **Adaptive polling (`app/Sources/MacSweepKit/State/TelemetryStore.swift`):** lightweight telemetry when closed; full device + volume polling every 2s when the popover is open.
- **CPU utilization, uptime & Apple Silicon thermals (`Menu Bar Overlay -> CPU`):** EMA-smoothed CPU usage (`user` / `system`), live macOS system uptime (`kern.boottime`), and **CPU-only die/core average temperature** reported via `AppleSMC` per-core sensors (with `IOHIDEventSystemClient` fallback) (`core/crates/macsweep-telemetry/src/collectors/cpu.rs`, `thermal.rs`, `OverlaySectionDetailView.swift`).
- **Memory & APFS storage (`Menu Bar Overlay -> Memoria` & `Macintosh HD`):** kernel memory pressure percentage (`kern.memorystatus_level` / `kern.memorystatus_vm_pressure_level`), Activity Monitor-aligned App Memory and Cached Files breakdown (`vm_statistics64`), internal disk capacity, and APFS purgeable space (`core/crates/macsweep-telemetry/src/collectors/memory.rs`, `MenuBarPopoverView.swift`, `OverlaySectionDetailView.swift`).
- **Process-tree resource monitor (`Menu Bar Overlay -> Memoria` / `CPU` / `Batteria`):** aggregates main processes, nested `.app` helpers (renderer/GPU workers), and child processes across regular and `.accessory` menu-bar apps via `libproc` (`app/Sources/MacSweepKit/Native/MacOSNativeProviders.swift`).
- **Opt-in Wi-Fi SSID (zero unexpected Location popups):** displays `SSID nascosto` until the user explicitly clicks **Mostra nome Wi-Fi**.

### Smart Scan & Safe Cleanup (`Main Window -> Modalità Semplice` / `Modalità Esperto -> Pulizia File`)
- **Location:** `app/Sources/MacSweepKit/UI/MainWindowView.swift`, `core/crates/macsweep-scanner`, `core/crates/macsweep-cleaner`, `core/crates/macsweep-safety`.
- **Interactive Side-by-Side Detail Panels (`app/Sources/MacSweepKit/UI/OverlaySectionDetailView.swift`, `OverlayDetailPanelController.swift`):** click any section card in the Menu Bar popover to open a detached non-activating `NSPanel` drilldown (Storage, Memory + Top 5 apps, Battery, CPU + sparkline & sensor temp, Network + live speed test, Connected Devices).
- **Simple Mode & Expert Mode (`SettingsSheetView.swift`, `AppSettingsStore.swift`):** persistent graphical toggle in Settings (gear icon in `Main Window` or `Menu Bar Overlay`) — **Modalità Semplice** (default) keeps daily cleanup clean and beginner-friendly; **Modalità Esperto** unlocks full per-item paths, dry-run preview, code signatures, SHA-256 hashes, BTM Login Items, Docker cleanup, and all-component hardware temperatures.
- **Language: System / Italiano / English (`L10n/`, `Resources/*.lproj`, `AppSettingsStore.swift`):** choose it in Settings (gear icon in `Main Window` or `Menu Bar Overlay`); the interface switches immediately. "System" uses Italian when macOS prefers Italian, otherwise English. To add a language, add `Resources/<code>.lproj/Localizable.strings` with the same keys, add the case to `AppLanguage`, and list it in `scripts/build-app.sh`. macOS permission prompts follow the system language.
- **Smoked Forest Graphite design (`MacSweepDesignSystem.swift`, `MacSweepButtonStyle.swift`):** dark emerald theme across `Menu Bar Overlay`, detail panels, Settings and `Main Window`, with shared buttons whose labels stay readable in every state.
- **Expert mode sidebar (`Main Window -> Modalità Esperto`, `ExpertModeView.swift`):** `Pulizia File`, `Duplicati`, `Controllo Sicurezza`, `Temperature`, `Docker` (also ⌘1–⌘5), with the Semplice/Esperto switch and Settings at the bottom. Simple mode keeps one centered main action.
- **Settings layout & buttons (`SettingsSheetView.swift`, `MacSweepButtonStyle.swift`):** Settings fits both hosts (inline in `Menu Bar Overlay`, sheet in `Main Window`) with `Esci da MacSweep` / `Fine` pinned at the bottom; shared button styles keep labels readable, including when disabled.
- **Adaptive polling (`app/Sources/MacSweepKit/State/TelemetryStore.swift`):** lightweight telemetry when closed; full device + volume polling every 2s when the popover is open.
- **CPU-only temperature, uptime & Apple Silicon thermals:** smoothed CPU usage (`user` / `system`), live macOS uptime, and **CPU-only die/core average temperature** reported via `AppleSMC` per-core sensors (e.g. live Apple M-series `Tp*`/`Te*`/`Tf*` keys and Intel `TC*` keys, with `IOHIDEventSystemClient` fallback) — visible in `Menu Bar Overlay -> CPU` card and the `CPU` detail panel (`core/crates/macsweep-telemetry/src/collectors/cpu.rs`, `thermal.rs`).
- **Memory, process aggregation & APFS storage:** kernel-aligned memory pressure (`Normale` / `Attenzione` / `Critica`) with percentage, Activity Monitor-aligned App Memory + Cached Files breakdown (`Menu Bar Overlay -> Memoria`), grouped helper-process RAM/CPU totals (`MacOSProcessMonitorProvider`), internal disk capacity, and APFS purgeable space (`Menu Bar Overlay -> Macintosh HD`).
- **Battery, Wi-Fi & Peripherals:** charge/health/cycle/wattage, live Rx/Tx throughput, RSSI/Tx rate, built-in `/usr/bin/networkQuality` speed test (`Menu Bar Overlay -> Wi-Fi / Network -> Test di velocità`), Bluetooth HID battery levels, external USB speeds, and one-click external volume eject.
- **Opt-in Wi-Fi SSID (zero unexpected Location popups):** displays `SSID nascosto` until the user explicitly clicks **Mostra nome Wi-Fi**.

### Duplicate File Scanner (`Main Window -> Modalità Esperto -> Duplicati`)
- **Location:** `Main Window -> Modalità Esperto -> Duplicati` (`app/Sources/MacSweepKit/UI/DuplicateScannerView.swift`, `app/Sources/MacSweepKit/State/DuplicateScanStore.swift`, `app/Sources/MacSweepKit/Bridge/RustBridge.swift`, `core/crates/macsweep-scanner/src/duplicates.rs`, `core/crates/macsweep-ffi/src/duplicate_registry.rs`, `core/crates/macsweep-safety/src/guard.rs`).
- **3-Stage Content Verification:** groups candidate files across selectable user folders (`Downloads`, `Desktop`, `Documents`, `Movies`, `Pictures`, `Music`) by byte size, then parallel head+tail partial SHA-256 (`4 KiB` + `4 KiB`), then streaming full SHA-256 while skipping symlinks, macOS bundles, metadata files, and hardlinks pointing to the same inode.
- **Elimination Advice & Safe Cleanup:** recommends one original copy to **Keep** and marks redundant copies to **Remove** with localized rationale (copy name pattern, Downloads copy, newer copy, preferred folder, cleaner filename, oldest original), warns if all copies in a group are selected, and moves selected copies to macOS Trash behind Touch ID / macOS password (`LAContext`) + `MacOsSafetyGuard` + JSONL audit logging.

### Hardware Component Temperatures (`Main Window -> Modalità Esperto -> Temperature`)
- **Location:** `Main Window -> Modalità Esperto -> Temperature` (`app/Sources/MacSweepKit/UI/ThermalSensorsView.swift`, `MainWindowView.swift`, `core/crates/macsweep-telemetry/src/collectors/thermal.rs`, `core/crates/macsweep-domain/src/models.rs`).
- **Per-component thermal breakdown:** groups hardware thermal readings into **CPU**, **GPU**, **Batteria**, **Archivio / SSD**, **Memoria**, **Wi-Fi / Rete**, and **Scheda Madre e Chassis**, displaying average/min/max badges, per-sensor progress meters, category filter pills, and automatic 3-second live polling.

### Docker Cleanup (`Main Window -> Modalità Esperto -> Docker`)
- **Location:** `Main Window -> Modalità Esperto -> Docker` (`app/Sources/MacSweepKit/UI/DockerCleanupView.swift`, `DockerCleanupStore.swift`, `MacOSDockerProvider.swift`).
- **Safe pruning:** inspects unused Docker containers, images, build cache, custom networks, and opt-in volumes with Touch ID / macOS password confirmation.

### Smart Scan & Safe Cleanup
- **Categorized rules with deterministic ownership:** `DevJunk` -> `ProjectBuildArtifacts` -> `UserCaches` -> `UserLogs` -> `InstallersAndUpdaters` -> `AppLeftovers` -> `LargeAndOldFiles` -> `UserTrash` (items are never double-counted; priority order defined in `core/crates/macsweep-scanner/src/lib.rs`, displayed in `Main Window -> Modalità Semplice` / `Modalità Esperto -> Pulizia File`).
- **APFS physical size accounting & Cloud exclusion:** measures real allocated disk blocks (`blocks() * 512`) in `core/crates/macsweep-scanner/src/walker.rs` and `rules/large_old.rs`, skips `~/Library/CloudStorage` and `~/Library/Mobile Documents`, and covers `Developer`, `Pictures`, `Music`, and non-hidden top-level `~` files.
- **Project build artifacts & merged worktrees (`core/crates/macsweep-scanner/src/rules/project_artifacts.rs`, `core/crates/macsweep-support/src/project_artifacts.rs`):** finds manifest-verified build folders (`node_modules`, `target`, `.build`, `.venv`, `Pods`, `.gradle`) with early traversal pruning and auto-selects only >30-day stale artifacts, plus clean merged `.worktrees/*` worktrees (unchecked by default).
- **Installers, duplicate `.app` bundles, and pending updaters (`core/crates/macsweep-scanner/src/rules/installers_updaters.rs`):** surfaces `.dmg`/`.pkg`/`.iso` installers (badging installed matches), duplicate `.app` copies matching `/Applications` bundle IDs, and `~/Library/Caches/*-updater/pending/*` staging payloads.
- **Expanded DevJunk & Homebrew CLI adapter:** detects Bun/Yarn/Gradle/Minikube/PlatformIO/IDE VSIX caches, legacy pnpm stores, superseded SonarLint JARs, `~/.local/bin/*.old`, older Claude CLI versions (`core/crates/macsweep-scanner/src/rules/dev_junk.rs`), and adds `MacOSHomebrewProvider` (`app/Sources/MacSweepKit/Native/MacOSHomebrewProvider.swift`) for `brew cleanup --dry-run` / `brew cleanup -s`.
- **Safe defaults & permission recovery:** ambiguous app leftovers, active build artifacts, unmatched installers, large/old files, and Trash items start unchecked; `MacOsTrashBackend` (`core/crates/macsweep-cleaner/src/trash_backend.rs`) safely unlocks user-owned read-only subtrees (never following symlinks) and retries on `PermissionDenied`.
- **Dry-Run & Audit Log:** preview every target before touching disk; every deletion and agent disable appends a structured JSONL audit log entry.
- **Trash-first & path containment:** moves files to macOS Trash (`NSFileManager.trashItem`) without following symlinks; permanent deletion applies strictly to `UserTrash` after explicit two-step confirmation.

### Security Audit (`Main Window -> Modalità Esperto -> Controllo Sicurezza`)
- **Location:** `app/Sources/MacSweepKit/UI/MainWindowView.swift`, `core/crates/macsweep-security`.
- **User & System Persistence:** inspects `~/Library/LaunchAgents`, `/Library/LaunchAgents`, and `/Library/LaunchDaemons` read-only without elevation prompts.
- **Quarantine & Code Signing:** verifies binaries against Apple Security framework (`SecStaticCodeCheckValidity`) and flags unsigned / ad-hoc quarantined downloads.
- **Local IOC Matching:** compares SHA-256 hashes against bundled `resources/ioc-hashes.json` (plus optional user overrides).
- **Opt-in BTM Login Items & Protected Mutations:** `sfltool dumpbtm` runs only when clicking the dedicated button; cleanup and `~/Library/LaunchAgents/*.plist` disablement always require Touch ID / password (`LAContext`).

### Docker Cleanup (`Main Window -> Modalità Esperto -> Docker`)
- **Location:** `app/Sources/MacSweepKit/UI/DockerCleanupView.swift`, `app/Sources/MacSweepKit/State/DockerCleanupStore.swift`, `app/Sources/MacSweepKit/Native/MacOSDockerProvider.swift`.
- **Inspect & Prune Local Docker Usage:** summarizes reclaimable space across unused containers, dangling/unused images, build cache, custom networks, and opt-in volumes (Docker Desktop, OrbStack, or Rancher Desktop) without shell invocation.
- **Protected Mutations:** requires explicit confirmation plus Touch ID / macOS password (`LAContext`) before pruning selected resources.

### In-App Update Check & One-Click Update (`Menu Bar Overlay`, `Main Window`, `Settings -> Aggiornamenti`)
- **Location:** `app/Sources/MacSweepKit/Models/UpdateModels.swift`, `app/Sources/MacSweepKit/Protocols/UpdateProtocols.swift`, `app/Sources/MacSweepKit/Bridge/RustBridge.swift` (`RustReleaseSignatureVerifier`), `app/Sources/MacSweepKit/Native/GitHubAppUpdateProvider.swift`, `app/Sources/MacSweepKit/State/AppUpdateStore.swift`, `app/Sources/MacSweepKit/UI/UpdateBannerView.swift`, `app/Sources/MacSweepKit/UI/SettingsSheetView.swift`, `core/crates/macsweep-security/src/release_signing.rs`, `core/crates/macsweep-ffi/src/lib.rs`, `resources/release-signing-pub.json`.
- **Periodic & Manual Detection:** compares the running `CFBundleShortVersionString` against GitHub Releases (`releases/latest`) every 6 hours and on demand via **Verifica aggiornamenti** in Settings.
- **Hybrid Post-Quantum + SHA-256 Verification:** when a pinned release public key is active in `resources/release-signing-pub.json`, downloads `SHA256SUMS.txt` + `SHA256SUMS.txt.pqc.sig.json` and verifies **both** `Ed25519` and NIST FIPS 204 `ML-DSA-65` signatures via `macsweep_verify_release_signature` before downloading or extracting any `arm64` archive.
- **One-Click Install & Safe Fallback:** verifies archive SHA-256 digest and `codesign`, atomically swaps the writable `.app` bundle via a detached helper and relaunches; if read-only, translocated, offline, or signature-missing, preserves the notification banner with **Scarica da GitHub**.

---

## Architecture

MacSweep follows **Clean Architecture** and **SOLID** boundaries. `macsweep-domain` has zero OS or I/O dependencies (`serde` / `serde_json` only), all adapter crates depend strictly inward on `macsweep-domain`, and `macsweep-ffi` wires the composition root exposed via a 17-function C ABI.

```mermaid
flowchart LR
    UI["SwiftUI Views (MenuBarPopoverView / MainWindowView)"] --> Stores["Swift Stores (TelemetryStore / SmartScanStore)"]
    Stores --> Protocols["Sendable Protocols & LAContext"]
    Stores --> Bridge["RustBridge (C-ABI / CMacSweepCore)"]
    Bridge --> FFI["macsweep-ffi (Composition Root)"]
    FFI --> Domain["macsweep-domain (Entities, Ports, Use Cases)"]
    Safety["macsweep-safety"] --> Domain
    Scanner["macsweep-scanner"] --> Domain
    Security["macsweep-security"] --> Domain
    Cleaner["macsweep-cleaner"] --> Domain
    Telemetry["macsweep-telemetry"] --> Domain
    FFI --> Safety
    FFI --> Scanner
    FFI --> Security
    FFI --> Cleaner
    FFI --> Telemetry
```

| Layer | Crate / Module | Responsibility |
| :--- | :--- | :--- |
| Domain | `core/crates/macsweep-domain` | Pure entities, DTOs, port traits, and use cases (`SmartScan`, `Clean`, `Telemetry`) |
| Safety | `core/crates/macsweep-safety` | Component-by-component symlink containment, allow/deny policies, JSONL audit sink |
| Scanner | `core/crates/macsweep-scanner` | APFS physical-size parallel junk discovery (`rayon` + `jwalk`), project artifact & installer rules, priority deduplication, and 3-stage SHA-256 duplicate file scanner |
| Security | `core/crates/macsweep-security` | Launch plist parser, quarantine check, Apple code signing, IOC SHA-256 matcher, `sfltool dumpbtm`, hybrid `Ed25519 + ML-DSA-65` release signing (`macsweep-release-sign`) |
| Cleaner | `core/crates/macsweep-cleaner` | `NSFileManager` Trash backend (`trash`) with user-owned permission retry, guarded permanent Trash deletion, `launchctl bootout` |
| Telemetry | `core/crates/macsweep-telemetry` | Darwin CPU/RAM, IOKit thermals/USB/battery, `statvfs`, `getifaddrs` network/volumes |
| FFI | `core/crates/macsweep-ffi` | Panic-safe `extern "C"` C ABI (`macsweep_core.h`), async scan registry, FDA check |
| App | `app/Sources/MacSweepKit` & `MacSweepApp` | Native SwiftUI UI, `CoreWLAN`/`CoreLocation`/`IOBluetooth`/`LAContext`/`MacOSDockerProvider`/`MacOSHomebrewProvider` providers, `@Observable` stores |

---

## Quick Start

### Download Prebuilt Release
Download the latest release from [GitHub Releases](https://github.com/Giuseppeclv008/MacSweep/releases):
- **`MacSweep-vX.Y.Z-arm64.dmg`** (recommended): open the disk image and drag `MacSweep.app` into **Applications**.
- **`MacSweep-vX.Y.Z-arm64.zip`**: portable compressed app bundle + `SHA256SUMS.txt` verification file.
- **`SHA256SUMS.txt.pqc.sig.json`**: detached hybrid `Ed25519 + ML-DSA-65` signature manifest (published when `RELEASE_PQC_SIGNING_KEY_JSON` secret is configured).

Verify downloaded release artifacts locally against the pinned public key (`resources/release-signing-pub.json`):
```bash
./scripts/verify-release.sh \
  --checksums ~/Downloads/SHA256SUMS.txt \
  --signature ~/Downloads/SHA256SUMS.txt.pqc.sig.json \
  --artifact ~/Downloads/MacSweep-vX.Y.Z-arm64.dmg
```

### First Launch on Another Mac (Gatekeeper)
Prebuilt releases are ad-hoc signed (`codesign --sign -`) and **not notarized**, so macOS Gatekeeper blocks the first launch of a downloaded app with *"MacSweep non è stata aperta: Apple non è in grado di verificare che MacSweep non contenga malware"*. Right-click -> **Open** is no longer enough on recent macOS. Use one of these (once):

1. **System Settings:** drag `MacSweep.app` into **Applications** and open it (click **Fine**), then go to **System Settings -> Privacy & Security**, scroll to the bottom, click **Open Anyway** and confirm with your password.
2. **Terminal:** remove the quarantine flag set by the download:
   ```bash
   xattr -dr com.apple.quarantine /Applications/MacSweep.app
   ```

Only do this for builds downloaded from the official [GitHub Releases](https://github.com/Giuseppeclv008/MacSweep/releases), and check them first with `./scripts/verify-release.sh` (see above). Developer ID signing and notarization, which will remove this step, are tracked in [#44](https://github.com/Giuseppeclv008/MacSweep/issues/44).

### Build from Source
#### Requirements
- **macOS 14+ on Apple Silicon (`arm64`)**
- **Rust stable toolchain** (`cargo`, `rustc`)
- **Swift 6+ / Xcode Command Line Tools**

### Build and Launch
```bash
git clone https://github.com/Giuseppeclv008/MacSweep.git
cd MacSweep
./scripts/build-app.sh
open dist/MacSweep.app
```

MacSweep launches as a menu bar utility (`LSUIElement = true`) — look for the shield icon in the top-right macOS menu bar. No Dock icon appears until you click **Scansione Rapida**.

To install in `/Applications`:
```bash
cp -R dist/MacSweep.app /Applications/
```

### Optional Permissions
- **Full Disk Access (System Settings):** optional; grants visibility into protected user caches/containers (without it, MacSweep skips protected paths cleanly and reports the skipped count).
- **Location Services:** never requested automatically; prompted only if you click **Mostra nome Wi-Fi** inside the menu bar popover.

---

## Development & Testing

Code style rules are defined in [`.editorconfig`](.editorconfig), [`core/rustfmt.toml`](core/rustfmt.toml), and [`.swift-format`](.swift-format). Always format and verify changes before pushing or opening a Pull Request:

```bash
# Auto-format Rust + Swift code and verify formatting/script syntax
./scripts/format.sh
./scripts/format.sh --check

# Rust format check, lint, docs check, and unit/integration tests
cargo fmt --all --manifest-path core/Cargo.toml -- --check
cargo clippy --workspace --all-targets --manifest-path core/Cargo.toml -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --manifest-path core/Cargo.toml
cargo test --workspace --manifest-path core/Cargo.toml

# Build Rust FFI static library (release) + run Swift test suite
cargo build --release -p macsweep-ffi --manifest-path core/Cargo.toml
swift test --package-path app

# Optional: regenerate README GUI screenshots
MACSWEEP_SCREENSHOT_DIR="$PWD/docs/assets" \
  swift test --package-path app --filter testExportReadmeScreenshots
```

### Fuzz Testing

MacSweep includes zero-dependency, seedable mutation-based fuzz tests across both the Rust core and Swift layers:
- **Rust fuzz targets:** `core/crates/macsweep-domain/tests/fuzz_tests.rs`, `core/crates/macsweep-safety/tests/fuzz_tests.rs`, `core/crates/macsweep-security/tests/fuzz_tests.rs`, `core/crates/macsweep-ffi/tests/fuzz_tests.rs`, and `core/crates/macsweep-telemetry/src/collectors/thermal.rs` (testing JSON parsers, `MacOsSafetyGuard` path containment and symlink-escape defenses, JSONL audit framing, `sfltool dumpbtm`/IOC/plist/quarantine/Mach-O parsers, SMC/IOHID thermal decoding, and C-ABI memory/JSON boundaries).
- **Swift fuzz targets:** `app/Tests/MacSweepAppTests/FuzzTests.swift` (`DockerOutputParser`, `MacOSNetworkQualitySpeedTestProvider.parseNetworkQualityJSON`, `FfiResponse` JSON envelopes, `MacSweepFormatters`, and dry-run `RustBridge` FFI calls).
- **Fast CI default & extended campaigns:** Both `cargo test` and `swift test` run the fuzz suites automatically with `MACSWEEP_FUZZ_ITERS=500`. Run longer or randomized campaigns with [`scripts/fuzz.sh`](scripts/fuzz.sh):

```bash
# Run 5,000 iterations per target with a logged random seed
./scripts/fuzz.sh --iters 5000 --seed random

# Replay a specific seed or override counts directly
MACSWEEP_FUZZ_ITERS=20000 MACSWEEP_FUZZ_SEED=5566801808239412560 \
  cargo test --locked --workspace --manifest-path core/Cargo.toml fuzz
```

### Test Coverage

[`scripts/coverage.sh`](scripts/coverage.sh) produces the two report formats SonarQube Cloud imports,
written to `coverage/` (git-ignored):

| Report | Format | Sonar parameter |
| --- | --- | --- |
| `coverage/rust-lcov.info` | LCOV (`cargo llvm-cov`) | `sonar.rust.lcov.reportPaths` |
| `coverage/swift-coverage.xml` | Generic coverage XML | `sonar.coverageReportPaths` |

```bash
# Prerequisite (once): coverage instrumentation tooling
cargo install cargo-llvm-cov --locked
rustup component add llvm-tools-preview   # skipped on Homebrew Rust; see note below

# Generate both reports (or --rust-only / --swift-only)
./scripts/coverage.sh
```

Swift has no native SonarQube LCOV importer for SwiftPM projects, so the Swift profile is exported
with `llvm-cov export -format=lcov` and converted by
[`scripts/lcov-to-sonar-generic.py`](scripts/lcov-to-sonar-generic.py) into Sonar's generic coverage
XML. Both reports are rewritten to repository-relative paths, because coverage is generated on a macOS
runner and imported by the Linux scanner job. On Homebrew Rust installs (no `rustup`), the script
falls back to a Homebrew LLVM whose major version matches `rustc`.

> **Coverage requires CI-based Sonar analysis.** SonarCloud Automatic Analysis cannot ingest coverage
> reports. Disable Automatic Analysis in SonarCloud project settings **first**, then set the
> `SONAR_ANALYSIS_METHOD=ci` repository variable. Until then the `Sonar Coverage (macOS arm64)` and
> `SonarQube Cloud` jobs intentionally self-skip.

---

## Automated CI & Security Pipeline

Every push and pull request runs automated quality and security checks for free on GitHub Actions:
- **CI (`.github/workflows/ci.yml`):** `./scripts/format.sh --check` (`rustfmt`, `swift format`, script syntax), `clippy -D warnings`, Rust workspace tests, Swift tests, `MacSweep.app` bundle verification (`plutil`, `codesign`, `Mach-O arm64`).
- **Supply Chain & Licenses (`core/deny.toml`):** `cargo-audit` (RustSec CVE checks), `cargo-deny` (yanked crates, license allowlist, unknown registry/git blocking), and GitHub Dependency Review on PRs.
- **SAST & Secrets:** **CodeQL v4** (Rust, Swift, GitHub Actions), **Gitleaks**, **ShellCheck**, **OpenSSF Scorecard**, plus optional **SonarQube Cloud** (`SONAR_TOKEN`) and **Snyk Code** (`SNYK_TOKEN`).
- **Code Coverage:** the `Sonar Coverage (macOS arm64)` job runs [`scripts/coverage.sh`](scripts/coverage.sh) and hands Rust LCOV + Swift generic-XML reports to the `SonarQube Cloud` job, so coverage is refreshed on every pull request and on every merge to `main` (requires `SONAR_ANALYSIS_METHOD=ci`).
- **Supply-Chain Hardening & Releases:** **StepSecurity Harden-Runner** (`egress-policy: audit`), **Dependabot**, and automated semver macOS releases on code pushes to `main` (`.github/workflows/release.yml` + `scripts/next-version.py`) with SHA-256 checksums, hybrid `Ed25519 + ML-DSA-65` post-quantum manifest signatures (`macsweep-release-sign`), and SLSA build provenance attestations (`actions/attest`). Documentation-only merges to `main` (`*.md`, `docs/**`, `LICENSE`, issue/PR templates) automatically skip release creation.

### Maintainer Key Setup & Rotation (`Ed25519 + ML-DSA-65`)
1. Generate an offline keypair outside the repository:
   ```bash
   cargo build --locked --release --bin macsweep-release-sign -p macsweep-security --manifest-path core/Cargo.toml
   ./core/target/release/macsweep-release-sign keygen \
     --public-out resources/release-signing-pub.json \
     --secret-out "$HOME/macsweep-release-signing.secret.json" \
     --key-id-prefix macsweep-2026
   ```
2. Commit `resources/release-signing-pub.json` via Pull Request so both release builds and in-app updates pin the public key.
3. Upload the contents of `$HOME/macsweep-release-signing.secret.json` to GitHub Repository Secrets as `RELEASE_PQC_SIGNING_KEY_JSON` (`gh secret set RELEASE_PQC_SIGNING_KEY_JSON < "$HOME/macsweep-release-signing.secret.json"`), then keep an encrypted offline backup and remove temporary unencrypted copies.

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and [LICENSE](LICENSE) for MIT license terms.
