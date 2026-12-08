# HANDOFF.md — Agent Handoff State

Working state for whoever (human or AI agent) picks this repository up next.
Read [`AGENTS.md`](AGENTS.md) first for architecture, safety invariants and repository rules — this
file only covers **what is currently in flight, what is verified, and what is still owed**.

- **Last updated:** 2026-12-08
- **Branch:** `feat/pqc-hybrid-release-signing`
- **Open Pull Request:** [#33](https://github.com/Giuseppeclv008/MacSweep/pull/33) → `main`

---

## 0. In Flight (2026-12-08)

| Work | Branch | State |
| --- | --- | --- |
| Update relaunch blocked by an open sheet | `fix/update-relaunch-sheet` | PR #35, merged |
| Settings layout and button styles (#18) | `fix/settings-sheet-layout` | PR #36 |
| i18n and agent rules (#29) | `feat/i18n` (stacked on #36) | this branch |
| Redesign (#19) | `feat/redesign` (stacked on i18n) | implemented; real-window visual pass by the owner still owed |

A development build from `scripts/build-app.sh` reports version `0.1.0`, so the in-app updater offers
the latest release; installing it replaces the development build.

### Deferred review findings (to fix later)

Settings and buttons (#18):
- The width test builds Settings without `updateStore`, so the update section and long messages are untested.
- A long update status is squeezed into a narrow column next to the check button.
- `Kind`, `MacSweepButtonStyle.init` and `SettingsPresentation.width` lack `///` comments.
- `ViewThatFits` builds the Settings content twice; adding `@State` inside it would reset on switch.

i18n (#29):
- English plurals are wrong for a count of 1 ("1 items"); Italian too. Needs one/other keys or `.stringsdict`.
- English wording: `security.loginItems.help`, `detail.devices.volumeSpace`, `update.notInstalled`, `popover.tip.fast.body`, inconsistent title case.
- Inline Settings scrolls back to the top after a language change.
- An open detail panel would not rebuild on a language change (`OverlayDetailPanelController.sync` keys on section only).
- Stored messages keep the old language until refreshed; "System" is resolved only at launch or on change.
- Stale "Italian" / "N/D" wording in `MacSweepFormatters.swift` doc comments.
- Tests asserting Italian rely on the default instead of `L10n.$languageOverride`.
- `local-llm.py translate` does not flag English values whose Italian source changed.
- Not localized: "Bluetooth Device" fallback, severity labels, Rust finding titles and warnings, `item.status.rawValue`.

Redesign (#19):
- The selected severity filter chip uses the primary button style and lost the severity color.
- Docker confirmation Cancel button relies on the inherited style instead of setting one.
- The update banner can show a second primary button next to a scan button.
- Scan is no longer offered on the Temperature and Docker sections.
- Sidebar icons are not fixed-width, so labels do not align; long labels truncate at minimum width.
- Custom sidebar rows have no arrow-key navigation.
- One `swift format lint` warning at the `ExpertModeView` call (multiple trailing closures).
- Owner check owed in a real window: sidebar hide/show, ⌘1–4, title bar area, minimum size.

Updates:
- If quitting fails for another reason, the install helper times out silently and the button just reappears.

### Reuse and duplication rule (owner's standing instruction)
Prefer reusable functions and components, and reuse existing ones, over copies. SonarQube Cloud
issues and duplication are kept at 0. Details and shared locations: `AGENTS.md` §4.9.

### SonarQube Cloud analysis method
The owner wants CI-based analysis so coverage reaches the dashboard. Order matters:
1. In SonarCloud, *Administration -> Analysis Method*: disable Automatic Analysis.
2. Then `gh variable set SONAR_ANALYSIS_METHOD --body ci`. The value must be exactly `ci`.

Until 2026-12-08 the variable held the text `SONAR_ANALYSIS_METHOD=ci`, so the CI scan step was
silently skipped while the job still reported success. Setting `ci` while Automatic Analysis is on
makes the required `SonarQube Cloud` check fail.

---

## 1. What This Branch Delivers

Hybrid post-quantum release signing, plus the Sonar coverage pipeline added on top of it.

| Area | Files |
| --- | --- |
| Hybrid signing core | `core/crates/macsweep-security/src/release_signing.rs` |
| Signing CLI (`keygen`/`sign`/`verify`) | `core/crates/macsweep-security/src/bin/macsweep-release-sign.rs` |
| FFI verification export | `core/crates/macsweep-ffi/src/lib.rs`, `core/crates/macsweep-ffi/include/macsweep_core.h` |
| Pinned public key bundle | `resources/release-signing-pub.json` |
| Local artifact verification | `scripts/verify-release.sh` |
| Release signing + attestations | `.github/workflows/release.yml` |
| Coverage generation | `scripts/coverage.sh`, `scripts/lcov-to-sonar-generic.py` |
| Coverage import config | `sonar-project.properties`, `.github/workflows/security.yml` |

The scheme is `ed25519+ml-dsa-65`: `SHA256SUMS.txt` is signed with **both** Ed25519 and NIST FIPS 204
ML-DSA-65, and a verifier must accept **both** signatures. The in-app updater refuses to install an
archive whose manifest signature does not verify (see `GitHubAppUpdateProvider.swift`).

---

## 2. Verified State (run locally on 2026-12-08)

| Check | Result |
| --- | --- |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps` | clean |
| `cargo test --locked --workspace` | **107 passed, 0 failed** |
| `shellcheck scripts/*.sh` | clean |
| `gitleaks git --config .gitleaks.toml` | no leaks (71 commits) |
| `actionlint .github/workflows/*.yml` | clean |
| `./scripts/coverage.sh --rust-only` | works — 41 files, **83.5%** Rust line coverage |
| End-to-end `keygen` → `sign` → `verify-release.sh` | works, including tamper rejection |
| `swift test --package-path app` | **NOT RUN LOCALLY** — see §4 |

Swift coverage generation (`./scripts/coverage.sh` without `--rust-only`) is therefore
**unverified locally**; it is exercised for the first time by the `Sonar Coverage (macOS arm64)` CI job.

---

## 3. Outstanding Work (owner action required)

These cannot be completed by an agent — they need repository/account access.

### 3.1 Release signing is inert until a real key exists
`resources/release-signing-pub.json` is committed as a placeholder:
```json
{ "version": 1, "scheme": "ed25519+ml-dsa-65", "configured": false, "key_id": "unconfigured", ... }
```
While `configured` is `false`, the release workflow skips signing and the in-app updater falls back to
the "Scarica da GitHub" path. To activate:

1. Generate a keypair **offline**:
   ```bash
   cargo run --locked --release --bin macsweep-release-sign -p macsweep-security \
     --manifest-path core/Cargo.toml -- \
     keygen --public-out resources/release-signing-pub.json --secret-out /tmp/release-signing-secret.json
   ```
2. Commit the **public** bundle only. `.gitignore` already blocks `release-signing-secret*.json`
   and `*.secret.json` — never commit the secret bundle.
3. Store the secret bundle's JSON as the repository secret `RELEASE_PQC_SIGNING_KEY_JSON`.
4. Keep an offline backup of the secret key. Losing it means existing installs cannot verify new
   releases and users must reinstall manually.

### 3.2 SonarQube coverage needs CI-based analysis switched on
Coverage import **cannot work with SonarCloud Automatic Analysis** — this is a Sonar platform
limitation, not a config bug. The `SonarQube Cloud` job currently self-skips (it completed in ~9s on
the last run) because `vars.SONAR_ANALYSIS_METHOD` is not `ci`.

Do these **in this order**, or the required check will go red:
1. In SonarCloud → project → *Administration → Analysis Method*, **disable Automatic Analysis**.
2. Only then set the repository variable `SONAR_ANALYSIS_METHOD=ci`
   (`gh variable set SONAR_ANALYSIS_METHOD --body ci`).
3. Confirm `SONAR_TOKEN` is set as a repository secret.

Until step 2, both `Sonar Coverage (macOS arm64)` and `SonarQube Cloud` skip their real work by
design, so no macOS runner minutes are spent.

---

## 4. Local Environment Gotchas

### 4.1 `swift build` / `swift test` is broken on this machine
Command Line Tools 6.4.2 has a half-updated SwiftPM manifest API
(`libPackageDescription.dylib` dated Oct 21, `PackageDescription.swiftmodule` dated Nov 12), so every
SwiftPM invocation fails while *compiling `Package.swift` itself*:

```
error: 'app': Invalid manifest
Undefined symbols for architecture arm64:
  "PackageDescription.Package.__allocating_init(name: ...)"
```

This is **not** caused by this branch (last successful local Swift build: 2026-12-06) and does not
affect CI, which uses full Xcode on `macos-15`. Fix locally by installing/selecting full Xcode
(`sudo xcode-select -s /Applications/Xcode.app`) or reinstalling CLT. `swift format` still works, so
`./scripts/format.sh` passes.

### 4.2 No `rustup` on this machine
Rust is Homebrew-installed (`rustc 1.100.1`, LLVM 23.1.7), so `rustup component add
llvm-tools-preview` is unavailable. `scripts/coverage.sh` detects this and falls back to Homebrew LLVM
when its major version matches rustc's, exporting `LLVM_COV`/`LLVM_PROFDATA`. CI uses
`dtolnay/rust-toolchain` with `components: llvm-tools-preview`, so the fallback is a no-op there.

### 4.3 LCOV paths must stay relative
`cargo llvm-cov` and `llvm-cov export` emit **absolute** `SF:` paths. Coverage is produced on a macOS
runner but imported by the Sonar scanner on a **Linux** runner, where those paths do not exist — Sonar
would silently report 0%. `scripts/coverage.sh` rewrites them to repository-relative paths; do not
remove that step.

---

## 5. Mandatory Pre-Push / Pre-PR Gate

Run and pass all of these before any `git push` (see `AGENTS.md` §4.4):

```bash
./scripts/format.sh
./scripts/format.sh --check
cargo clippy --locked --workspace --all-targets --manifest-path core/Cargo.toml -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --manifest-path core/Cargo.toml
cargo test --locked --workspace --manifest-path core/Cargo.toml
```

Useful extras (install via `brew install shellcheck gitleaks actionlint`):

```bash
shellcheck scripts/*.sh
gitleaks git --config .gitleaks.toml --redact --no-banner
actionlint .github/workflows/*.yml
```

---

## 6. CI Checks

`main` is protected (`enforce_admins: true`); all merges go through a PR. Required checks:

1. `Build and Test (macOS arm64)`
2. `Rust Advisories & Licenses`
3. `Gitleaks Secret Scan`
4. `ShellCheck`
5. `Dependency Review`
6. `SonarQube Cloud`

`Sonar Coverage (macOS arm64)` is a **new, non-required** job added by this branch. `SonarQube Cloud`
declares `needs: sonar-coverage` with `if: always()`, and its artifact download is
`continue-on-error`, so a coverage failure degrades to an analysis without coverage instead of
blocking the PR.

The Security workflow (and therefore the Sonar scan) runs on `push` to `main`, on PRs targeting
`main`, weekly on cron, and via `workflow_dispatch` — so **merging a PR into `main` re-runs the scan
and refreshes coverage** once §3.2 is done.

---

## 7. Known Non-Blocking Observations

- `.gitleaks.toml` must use the **singular `[allowlist]` table**, not the plural
  `[[allowlists]]` form. The `gitleaks-action` pinned in CI installs **gitleaks 8.24.3**, which
  loads the config but **silently ignores** `[[allowlists]]` — the result is a config that passes
  locally on a newer gitleaks and still fails CI. Verified against 8.24.3 and 8.30.1: the singular
  form works on both. Keep every entry in that one table, and prefer `regexes` over `paths` so an
  entry cannot allowlist a whole file. The Rust entry matches exactly two code lines repo-wide
  (`decode_hex(&secret_key.…_hex)` call sites) and cannot mask key material.
- When reproducing a Gitleaks failure locally, match the CI version and commit range:
  `gitleaks detect --config .gitleaks.toml --log-opts="--no-merges --first-parent <base>^..HEAD"`.
  Note that synthetic "fake secret" probes usually do **not** trip the default rules, so they are
  useless as a control; compare an allowlisted config against `[extend] useDefault = true` instead.
- `cargo llvm-cov` prints `warning: 5 functions have mismatched data`. This is benign stale-profile
  noise from mixed debug/coverage builds and does not affect the emitted LCOV.
- `scripts/verify-release.sh` targets `#!/usr/bin/env bash` but must stay **bash 3.2 compatible**
  (macOS system bash): guard every array expansion with a `${#arr[@]}` check, since `set -u` treats
  an empty array expansion as unbound in 3.2.
