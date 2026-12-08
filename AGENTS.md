# AGENTS.md — MacSweep Repository Guide for AI Agents

This file provides complete repository context, architectural invariants, safety boundaries, build/test commands, and Git/CI rules for AI coding agents working on **MacSweep**.

---

## 1. Project Overview

**MacSweep** is a macOS 14+ (Apple Silicon `arm64`) CleanMyMac-inspired menu bar system monitor, Smart Scan junk cleaner, and persistence/security auditor.

- **Core engine (`core/`)**: 9-crate Rust workspace using a hexagonal (ports & adapters) architecture, compiled into a static C FFI library (`libmacsweep_ffi.a` via `macsweep-ffi` / `macsweep_core`).
- **Desktop & Menu Bar app (`app/`)**: Swift 6 / SwiftUI application targeting `macOS 14` with **zero third-party SwiftPM dependencies**.
- **Automation & packaging (`scripts/`, `.github/workflows/`)**: macOS `.app` bundle builder, `.dmg` release packager, CoreGraphics `.icns` icon generator, and strict security/CI pipelines.

---

## 2. Repository Map

### Root Files & Config
- [`app/Package.swift`](app/Package.swift) — SwiftPM package defining `CMacSweepCore`, `MacSweepKit`, `MacSweepApp`, and `MacSweepAppTests`.
- [`.editorconfig`](.editorconfig), [`.swift-format`](.swift-format), & [`core/rustfmt.toml`](core/rustfmt.toml) — Cross-editor encoding/whitespace rules and mandatory Swift (`swift format`) + Rust (`rustfmt`) style configs.
- [`core/Cargo.toml`](core/Cargo.toml) & [`core/Cargo.lock`](core/Cargo.lock) — Rust workspace manifest and locked dependency graph.
- [`core/deny.toml`](core/deny.toml) — `cargo-deny` license, advisory, and source allowlist policy.
- [`sonar-project.properties`](sonar-project.properties) — SonarQube Cloud scope (`core/crates`, `app/Sources`, `scripts`).
- [`.gitleaks.toml`](.gitleaks.toml) — Secret-scanning rules and allowlists.
- [`.githooks/prepare-commit-msg`](.githooks/prepare-commit-msg) — Optional local Ollama commit message hook (`OLLAMA_SKIP_HOOK=1` bypasses it).
- [`resources/AppIcon.icns`](resources/AppIcon.icns) & [`resources/ioc-hashes.json`](resources/ioc-hashes.json) — App icon and bundled SHA-256 IOC dataset.
- [`resources/release-signing-pub.json`](resources/release-signing-pub.json) — Pinned hybrid `Ed25519 + ML-DSA-65` release public key bundle (`configured: false` until a real key is generated and committed).
- [`SECURITY.md`](SECURITY.md), [`README.md`](README.md), [`docs/`](docs/) — Security policy, project documentation, and screenshots/plans.
- [`HANDOFF.md`](HANDOFF.md) — In-flight branch state, verified checks, owner-only follow-ups, and local environment gotchas. Update it whenever the working state changes.

### Rust Workspace (`core/crates/`)
| Crate | Responsibility |
| --- | --- |
| `macsweep-domain` | Pure domain models (`models.rs`), port traits (`ports.rs`), and use cases (`use_cases/smart_scan.rs`, `use_cases/clean.rs`). No direct OS/UI I/O. |
| `macsweep-safety` | `PathSafetyGuard` (`guard.rs`: path canonicalization, allowed-root enforcement, TOCTOU symlink-flip checks) and `JsonlAuditLog` (`audit_log.rs`). |
| `macsweep-cleaner` | Deletion & cleanup backends: `trash_backend.rs` (default move-to-Trash + gated `UserTrash` permanent delete) and `agent_control.rs` (`launchctl bootout` + plist trashing for user LaunchAgents). |
| `macsweep-scanner` | Bounded parallel filesystem walker (`walker.rs`) and 6 junk rules under `rules/`: `dev_junk.rs`, `user_caches.rs`, `user_logs.rs`, `user_trash.rs`, `app_leftovers.rs`, `large_old.rs`. |
| `macsweep-security` | Persistence & binary checks under `checks/`: `launch_plists.rs`, `quarantine.rs`, `btm_login_items.rs`, plus `codesign.rs` (Security.framework verification), `ioc.rs` (hash matching), and `release_signing.rs` (hybrid `Ed25519 + ML-DSA-65` sign/verify) exposed by the `bin/macsweep-release-sign.rs` CLI (`keygen`/`sign`/`verify`). |
| `macsweep-telemetry` | Native macOS collectors under `collectors/`: `cpu.rs`, `memory.rs`, `storage.rs`, `battery.rs`, `network.rs`, `thermal.rs`, `usb.rs`, `volumes.rs`, `cf.rs` (lightweight vs heavy device collectors). |
| `macsweep-support` | Small adapters shared across crates: `command.rs` (`CommandRunner`, no shell) and `paths.rs` (`normalize_lexical`). |
| `macsweep-testkit` | Seedable fuzz harness (`FuzzRng`, `fuzz_config`) used as a dev-dependency by the fuzz suites. |
| `macsweep-ffi` | Composition root (`composition.rs`), async scan job registry (`scan_registry.rs`), non-prompting Full Disk Access probe (`fda.rs`), and C ABI exports (`lib.rs`). |

### Swift Targets (`app/`)
- **`CMacSweepCore`** (`app/Sources/CMacSweepCore/`): C header & modulemap exposing `macsweep_ffi` functions to Swift.
- **`MacSweepApp`** (`app/Sources/MacSweepApp/MacSweepApp.swift`): `@main` entry point, `AppContainer` composition root, `MenuBarExtra(.window)` + main `Window("MacSweep", id: "main")`, `AppDelegate`, and `WindowPolicyCoordinator` (`.accessory` Dock hiding when no normal window is open).
- **`MacSweepKit`** (`app/Sources/MacSweepKit/`):
  - `L10n/` (`L10n.swift`, `AppLanguage.swift`) and `Resources/{it,en}.lproj/Localizable.strings`: localization lookup and string tables.
  - `Bridge/RustBridge.swift`: Async Swift actor/client wrapping C FFI JSON calls (`decodeAndFree` always frees Rust pointers).
  - `Models/UpdateModels.swift`: Update-check DTOs (`UpdateCheckOutcome`, release asset/manifest models, hybrid signature verification results).
  - `Models/CoreModels.swift`: `Sendable`, `Codable` (`snake_case` Rust DTOs + UI domain models such as `NetworkSuitabilityItem`, `RunningAppUsage`, `OverlayDetailSection`).
  - `Protocols/UpdateProtocols.swift`: Update abstractions (`AppUpdateProvider`, `ReleaseSignatureVerifier`, installer/relaunch ports).
  - `Protocols/AppProtocols.swift`: Abstractions (`CoreEngineClient`, `LocalAuthenticator`, `LocationPermissionProvider`, `WiFiInfoProvider`, `StoragePurgeableProvider`, `BluetoothDeviceProvider`, `WorkspaceActionsProvider`, `NetworkSpeedTestProvider`, `ProcessMonitorProvider`, `BatteryExtraInfoProvider`).
  - `Native/GitHubAppUpdateProvider.swift`: GitHub Releases update provider — fetches `releases/latest`, downloads `SHA256SUMS.txt` + `SHA256SUMS.txt.pqc.sig.json`, verifies hybrid signature and archive digest, then atomically swaps and relaunches the `.app`.
  - `Native/MacOSDockerProvider.swift`: Docker/OrbStack/Rancher Desktop reclaimable-space inspection and guarded pruning (no shell invocation).
  - `Native/MacOSNativeProviders.swift`: Production CoreWLAN, CoreLocation, APFS purgeable space, IOBluetooth/IORegistry battery, `NSWorkspace`, `/usr/bin/networkQuality`, and `proc_pid_rusage` providers.
  - `Security/LAContextAuthenticator.swift`: Touch ID / macOS account password gating (`LocalAuthentication`).
  - `State/`: `AppSettingsStore.swift` (Simple vs Expert mode), `SmartScanStore.swift` (scan/clean state machine), `TelemetryStore.swift` (adaptive polling, ring-buffer histories, speed test lifecycle, app termination), `AppUpdateStore.swift` (6-hour periodic + manual update checks, download/install lifecycle, GitHub fallback).
  - `UI/`: `MacSweepDesignSystem.swift`, `MacSweepFormatters.swift`, `MenuBarPopoverView.swift`, `OverlaySectionDetailView.swift`, `OverlayDetailPanelController.swift` (detached borderless `NSPanel`; see §3.5), `SettingsSheetView.swift`, `MainWindowView.swift`, `UpdateBannerView.swift` (update notification banner + one-click install), `DockerCleanupView.swift`.
- **`MacSweepAppTests`** (`app/Tests/MacSweepAppTests/`): Swift Testing suites `BridgeAndNativeTests.swift`, `StoreBehaviorTests.swift`, `UIViewTests.swift`, `AppUpdateTests.swift`, `DockerCleanupTests.swift`, `FuzzTests.swift`.

### Scripts (`scripts/`)
- [`scripts/format.sh`](scripts/format.sh): Formats all Rust (`cargo fmt`) and Swift (`swift format`) code in place, or verifies formatting + script syntax with `--check`.
- [`scripts/build-app.sh`](scripts/build-app.sh): Compiles release `macsweep-ffi` + `MacSweepApp`, writes `Info.plist` with mandatory TCC usage keys and `AppIcon.icns`, and ad-hoc codesigns `dist/MacSweep.app`.
- [`scripts/package-release.sh`](scripts/package-release.sh): Packages `dist/MacSweep.app` into a versioned macOS `.dmg` and checksum.
- [`scripts/verify-release.sh`](scripts/verify-release.sh): Verifies a downloaded release manifest against the pinned hybrid `Ed25519 + ML-DSA-65` public key, then checks each artifact's SHA-256 digest.
- [`scripts/coverage.sh`](scripts/coverage.sh): Generates Rust LCOV (`cargo llvm-cov`) and Swift coverage reports under `coverage/` for SonarQube Cloud import (`--rust-only` / `--swift-only`).
- [`scripts/lcov-to-sonar-generic.py`](scripts/lcov-to-sonar-generic.py): Converts an LCOV tracefile into SonarQube's generic coverage XML (used for Swift, which has no native SwiftPM LCOV importer).
- [`scripts/fuzz.sh`](scripts/fuzz.sh): Runs seedable Rust + Swift fuzz campaigns (`--iters`, `--seed`, `--rust-only`, `--swift-only`).
- [`scripts/next-version.py`](scripts/next-version.py): Resolves the next `vMAJOR.MINOR.PATCH` release tag from Conventional Commits (`--self-test` runs its unit checks).
- [`scripts/local-llm.py`](scripts/local-llm.py): Drafts translations, doc comments and summaries with the local Ollama model and validates translation keys and placeholders (`--self-test`).
- [`scripts/generate-app-icon.swift`](scripts/generate-app-icon.swift): Generates the vector squircle iconset compiled into `resources/AppIcon.icns`.
- [`scripts/ollama-commit-msg.py`](scripts/ollama-commit-msg.py): Builds a rule-checked Conventional Commit line with a subject from local Ollama, falling back to file names (`--self-test`).

---

## 3. Architecture & Non-Negotiable Safety Invariants

1. **Hexagonal Boundaries**:
   - Keep `macsweep-domain` pure (traits and business rules only; zero OS/filesystem/AppKit dependencies).
   - Wire concrete adapters in `macsweep-ffi/src/composition.rs` and `AppContainer` (`MacSweepApp.swift`), behind traits (`ports.rs`) and Swift protocols (`AppProtocols.swift`).

2. **C FFI & Memory Ownership**:
   - All C FFI calls exchange JSON envelopes (`FfiResponse<T>`) with `snake_case` keys matching Rust `serde` serialization.
   - Every `*mut c_char` returned by Rust MUST be freed by calling `macsweep_free_string`. Route all Swift decodes through `RustBridge.decodeAndFree`.
   - Never allow panics or unwinding across `extern "C"` boundaries.

3. **Deletion & Remediation Safety Guardrails**:
   - **Path validation**: Never bypass `PathSafetyGuard` (canonicalization, allowed-root restrictions, non-following symlink/TOCTOU checks).
   - **Trash by default**: Normal cleanup MUST move items to macOS Trash (`~/.Trash`) via `trash_backend.rs`, never direct unlink.
   - **Permanent deletion gate**: Permanent deletion is permitted strictly for `JunkCategory::UserTrash` AND only when `confirm_permanent_trash: true` is explicitly passed alongside user confirmation.
   - **Authentication gate**: Destructive operations (`executeClean` non-dry-run and `disableUserAgent`) MUST pass `LocalAuthenticator.authenticate(reason:)` (Touch ID / macOS password) before mutating anything. `dryRun: true` previews MUST NOT prompt for auth or touch files.
   - **Audit logging**: Every clean/disable mutation writes a record through `JsonlAuditLog`.
   - **Agent control boundaries**: `agent_control` (`disableUserAgent`) MUST reject system LaunchDaemons (`/System/...`, `/Library/LaunchDaemons/...`), directories, and non-`.plist` targets.

4. **Privacy, TCC & Permission Hygiene**:
   - **No unsolicited OS permission dialogs**: `MacOSLocationPermissionProvider`, `MacOSWiFiInfoProvider`, and `fda.rs` MUST NEVER call `requestWhenInUseAuthorization()` or trigger TCC prompts during initialization, background polling, or passive reads. Location prompts may ONLY run when the user explicitly clicks the Location permission button.
   - **`Info.plist` keys**: Preserve `NSBluetoothAlwaysUsageDescription`, `NSLocationWhenInUseUsageDescription`, `CFBundleIconFile` (`AppIcon.icns`), and `LSUIElement` in [`scripts/build-app.sh`](scripts/build-app.sh) (`UIViewTests` asserts these).

5. **macOS SwiftUI & `MenuBarExtra` Constraints**:
   - **Fixed `MenuBarExtra(.window)` width**: macOS locks the horizontal width of a `MenuBarExtra(.window)` scene to its initial layout width (`396pt`). Keep `MenuBarPopoverView` fixed at `.frame(width: 396)` and present side-by-side detail panels in a separate detached borderless, non-activating `NSPanel` (`OverlayDetailPanelController`, `canBecomeKey = false`, `acceptsFirstMouse = true`) rather than resizing `MenuBarPopoverView` with a wide `HStack`.
   - **CLT macro workaround**: Preserve the `typealias PopoverState = SwiftUI.State` / `AppState = SwiftUI.State` pattern where used so builds succeed with Apple Command Line Tools (`SwiftUIMacros` plugin constraints).
   - **UI localization vs code language**: never hardcode user-facing copy. Every string, tooltip, status label, error and auth reason goes through `L10n.tr("area.element")` (see §4.6). Write code identifiers, doc comments, and commit messages in **English**. Preserve both **Simple** (`Semplice`) and **Expert** (`Esperto`) modes driven by `AppSettingsStore`.

---

## 4. Documentation, Security & CI Standards

1. **100% Function Documentation**:
   - Every production Rust `fn` (including `extern "C"` declarations) MUST have `///` doc comments and compile cleanly under `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`.
   - Every Swift `func` in `app/Sources/**/*.swift` MUST have `///` DocC comments.
   - Every function in `scripts/` (`.sh`, `.py`, `.swift`) MUST have a doc comment / docstring.

2. **Supply-Chain & Static Analysis Compliance**:
   - Pin every GitHub Actions `uses:` reference in `.github/workflows/` to a full 40-character commit SHA (with `# vX.Y.Z` comment).
   - Always pass `--locked` to Cargo commands and `--disable-automatic-resolution` to SwiftPM commands in workflows and build scripts (SonarCloud rules `githubactions:S7637`, `S8549`, `S7694`).
   - Do not add external SwiftPM dependencies to `app/Package.swift` without updating lock/security verification; keep `core/Cargo.lock` synced and clean under `cargo-audit` + `cargo-deny` (`core/deny.toml`).
   - Workflows enforce `ShellCheck` on shell scripts, `Gitleaks` for secrets, `Snyk Code`, `CodeQL` (`actions`, `rust`, `swift`), `Dependency Review`, and `SonarQube Cloud`.
   - **Coverage import requires CI-based Sonar analysis.** SonarCloud Automatic Analysis cannot ingest coverage, so the `Sonar Coverage (macOS arm64)` and `SonarQube Cloud` jobs self-skip unless `SONAR_TOKEN` is set **and** the `SONAR_ANALYSIS_METHOD` repository variable is `ci` (set it only after disabling Automatic Analysis in SonarCloud).
   - Coverage reports are generated on macOS and imported by the Linux scanner job, so `scripts/coverage.sh` MUST keep rewriting absolute `SF:` LCOV paths to repository-relative paths; absolute paths make Sonar silently report 0%.

3. **Swift Concurrency & Test Hygiene**:
   - Project uses Swift 6 strict concurrency. Never access `@MainActor`-isolated properties directly in `deinit` or pass non-`Sendable` captures across isolation boundaries.
   - Keep heavy synchronous `@MainActor` AppKit render loops (like `UIViewTests`) yielding cleanly (`await Task.yield()`) between iterations so parallel `StoreBehaviorTests` do not starve `@MainActor` on macOS CI runners.

4. **Code Formatting & Mandatory Pre-Push / Pre-PR Gate**:
   - Style and whitespace rules are standardized in [`.editorconfig`](.editorconfig), [`core/rustfmt.toml`](core/rustfmt.toml) (`rustfmt`), and [`.swift-format`](.swift-format) (Apple `swift format`).
   - **Before EVERY `git push` or opening/updating a Pull Request**, you MUST run and pass all formatting and lint checks:
     1. `./scripts/format.sh` — format all Rust (`cargo fmt`) and Swift (`swift format`) files in place;
     2. `./scripts/format.sh --check` — verify Rust formatting, Swift formatting, `bash -n`, `shellcheck` (when installed), and Python syntax with zero diffs;
     3. `cargo clippy --locked --workspace --all-targets --manifest-path core/Cargo.toml -- -D warnings`;
     4. `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --manifest-path core/Cargo.toml`.
   - Never push unformatted Rust or Swift code; CI enforces `./scripts/format.sh --check` on every push and Pull Request.
5. **Always Update `README.md` & Feature Documentation**:
   - Whenever adding a new feature or changing user-visible behavior, ALWAYS update [`README.md`](README.md) (and any relevant docs) in the same PR.
   - Explicitly indicate **where** each feature is located both in the app UI (e.g. `Menu Bar Overlay`, `Main Window -> Modalità Semplice`, `Main Window -> Modalità Esperto -> <Tab>`) and in the codebase (key Swift/Rust file paths).

6. **Internationalization (mandatory for every change)**:
   - A new or changed feature MUST update **every** locale in `app/Sources/MacSweepKit/Resources/*.lproj/Localizable.strings` in the same change. Italian (`it`) is the source and fallback; each `it` entry carries a `/* context */` comment that tells a translator what the string means.
   - The agent making the change writes the translations itself (see §4.7).
   - Never build copy in `static let` or other cached values: it would not follow a language change. Format numbers and dates with `L10n.locale`.
   - In tests, scope a language with `L10n.$languageOverride.withValue("en")`; never call `L10n.setLanguage` (suites run in parallel).
   - `LocalizationTests` fails on differing key sets, differing format specifiers, or hardcoded copy.

7. **Local model (`qwen2.5-coder:3b` via Ollama): commit subjects only**:
   - Every agent commit takes its message from the local model, used **without manual review** (an accepted trade-off: some subjects will be vague or inaccurate; the code is unaffected):

     ```bash
     git commit -m "$(python3 scripts/ollama-commit-msg.py --stdout --type fix --scope ui)"
     ```

   - The agent chooses `--type` (it drives release versioning) and `--scope`. The type is derived from the files only for docs-, test- or CI-only changes. The script validates the subject and falls back to the changed file names when the model's answer fails or Ollama is unavailable.
   - Everything else (code, translations, doc comments, Pull Request text, summaries, review) is written by the agent: the model's output there cannot be verified automatically. `scripts/local-llm.py` remains available when the owner asks for local drafts, which must then be reviewed.

8. **No AI attribution**: commit messages and Pull Request text carry no AI co-author or session trailers and no reference to an AI assistant or its vendor.

9. **Reuse before writing; zero duplication**:
   - Before adding a function, type or view, search for one that already does the job and reuse or extend it.
   - When the same logic is needed twice, extract it into a named, reusable function or component and use it in both places. Do not copy and adapt.
   - Shared homes: Rust adapters in `core/crates/macsweep-support`, fuzz harness code in `core/crates/macsweep-testkit` (dev-dependency only), SwiftUI components in `app/Sources/MacSweepKit/UI/` (`MacSweepButtonStyle`, `BannerArea`, `AdaptiveRow`, `TipCard`, `UIModeSwitch`), Swift test helpers in `app/Tests/MacSweepAppTests/TestSupport.swift`, script path checks in `scripts/repo_paths.py`.
   - SonarQube Cloud duplication and open issues are to stay at **0**. Fix them in code; do not hide them with exclusions or suppressions.

---

## 5. Essential Commands

### Formatting & Pre-PR Gate (Required Before Every Push / PR)
```bash
# Auto-format all Rust crates, Swift targets, and scripts
./scripts/format.sh

# Verify Rust, Swift, shell, and Python formatting/syntax without modifying files (run in CI)
./scripts/format.sh --check
```

### Rust Workspace (`core/`)
```bash
# Formatting fix & check
cargo fmt --all --manifest-path core/Cargo.toml
cargo fmt --all --manifest-path core/Cargo.toml -- --check

# Lint (warnings are errors)
cargo clippy --locked --workspace --all-targets --manifest-path core/Cargo.toml -- -D warnings

# Documentation check (broken/private doc links fail)
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --manifest-path core/Cargo.toml

# Full workspace tests (note: Trash tests require ~/.Trash access)
cargo test --locked --workspace --manifest-path core/Cargo.toml

# Release FFI static library (for SwiftPM linking)
cargo build --locked --release -p macsweep-ffi --manifest-path core/Cargo.toml
```

### Swift App & Tests (`app/`)
```bash
# Build Swift targets (requires Rust static library built first)
swift build --package-path app --arch arm64 --disable-automatic-resolution

# Run Swift Testing suites
swift test --package-path app --arch arm64 --disable-automatic-resolution
```
*Environment notes for headless / CLT / sandboxed runners:*
- If running `swift test` with Xcode Command Line Tools where Swift Testing macro plugin resolution needs explicit flags, pass:
  `-Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing`
- When caches in `~` are read-only or sandboxed, isolate caches via `CARGO_HOME=/tmp/macsweep-cargo-home HOME=/tmp/swift-home TMPDIR=/tmp CLANG_MODULE_CACHE_PATH=/tmp/clang-module-cache SWIFTPM_CUSTOM_LIBS_DIR=/tmp/swiftpm-libs` and `--disable-sandbox` for `swift build` / `swift test`.

### Test Coverage (SonarQube Cloud Import)
```bash
# Generate coverage/rust-lcov.info (LCOV) and coverage/swift-coverage.xml (generic XML)
./scripts/coverage.sh

# Single-language runs
./scripts/coverage.sh --rust-only
./scripts/coverage.sh --swift-only
```
*Requires `cargo install cargo-llvm-cov --locked` plus the `llvm-tools-preview` component (or a
Homebrew LLVM whose major version matches `rustc`; the script falls back automatically).*

### Fuzzing & Release Verification
```bash
# Seedable Rust + Swift fuzz campaigns (replay a failure with the printed seed)
./scripts/fuzz.sh --iters 5000 --seed 12345

# Verify a downloaded release against the pinned hybrid public key
./scripts/verify-release.sh \
  --checksums ~/Downloads/SHA256SUMS.txt \
  --signature ~/Downloads/SHA256SUMS.txt.pqc.sig.json \
  --artifact ~/Downloads/MacSweep-vX.Y.Z-arm64.dmg
```

### Bundle, Packaging & Script Checks (`scripts/`)
```bash
# Syntax check shell & Python scripts
bash -n scripts/build-app.sh scripts/package-release.sh
python3 -m py_compile scripts/ollama-commit-msg.py

# Build dist/MacSweep.app locally (must pass before launching the app bundle)
./scripts/build-app.sh

# Package release .dmg
./scripts/package-release.sh <version>
```

---

## 6. Git, Branch Protection, PR & Release Workflow

- **Protected `main` branch (`enforce_admins: true`)**:
  - Direct pushes and direct merges to `main` are disabled for **everyone** (including admins).
  - Force pushes and branch deletions on `main` are blocked.
  - All merges into `main` MUST go through a Pull Request with:
    - Up-to-date branch (`strict: true`).
    - All review conversations resolved.
    - All 6 required checks passing:
      1. `Build and Test (macOS arm64)`
      2. `Rust Advisories & Licenses`
      3. `Gitleaks Secret Scan`
      4. `ShellCheck`
      5. `Dependency Review`
      6. `SonarQube Cloud`
- **Branch conventions**:
  - Create dedicated branches per change (`feat/...`, `fix/...`, `docs/...`, `chore/...`).
  - If editing code that overlaps an open PR branch, stack your branch onto that PR branch cleanly instead of racing `main`.
  - Run `./scripts/format.sh`, `./scripts/format.sh --check`, `cargo clippy`, and `cargo doc` before every push or Pull Request.
  - Follow Conventional Commits (`feat(...)`, `fix(...)`, `docs(...)`, `test(...)`, `build(...)`, `chore(...)`).
- **Releases**:
  - Pushing or merging code changes to `main` automatically tags (`vMAJOR.MINOR.PATCH`) and publishes a GitHub Release via [`.github/workflows/release.yml`](.github/workflows/release.yml) and [`scripts/next-version.py`](scripts/next-version.py) using Conventional Commits (and pushing a `v*.*.*` tag or running `workflow_dispatch` also triggers a release).
  - Merges to `main` that modify **only documentation** (`*.md`, `*.mdx`, `*.rst`, `docs/**`, `LICENSE`, issue/PR templates) automatically skip release creation (`bump=docs-only`).
