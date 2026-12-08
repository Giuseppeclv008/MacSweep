# Settings Layout Fix (#18) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Settings fits both hosts and its buttons are readable.
**Architecture:** A shared `MacSweepButtonStyle` plus an explicit presentation parameter on `SettingsSheetView`.
**Tech Stack:** Swift 6, SwiftUI, Swift Testing.
**Spec:** `docs/superpowers/specs/2026-12-08-ui-i18n-redesign-design.md`
**Branch:** `fix/settings-sheet-layout` from `docs/ui-i18n-redesign-spec`.

## Global Constraints
- macOS 14, zero third-party dependencies, `///` docs on every function, CLT `State` typealias.
- Popover stays `396`pt wide; sheet is `460`pt.
- No AI co-author or session trailers. Commit message drafted by `python3 scripts/ollama-commit-msg.py --stdout`, reviewed, then `git commit -m`.
- Before any push: the gate in AGENTS.md §4.4. Push and PR only after the owner says so.
- Tests: `swift test --package-path app --arch arm64 --disable-automatic-resolution` (baseline 49 passing).

## Review Focus
- Update section showing both action buttons plus a long failure message: wraps, footer stays visible.
- `telemetryStore == nil` / `updateStore == nil`: no empty gaps.
- Popover on a short screen: content scrolls, footer reachable.
- Keyboard: Return triggers "Fine" in the sheet.
- Disabled primary button: label still legible.

---

### Task 1: Shared button styles
**Files:** Create `app/Sources/MacSweepKit/UI/MacSweepButtonStyle.swift`; modify `UI/MacSweepDesignSystem.swift`; test `app/Tests/MacSweepAppTests/ButtonStyleTests.swift`.

**Interfaces (produces):**
- `struct MacSweepRGB: Equatable { let red, green, blue: Double; init(hex: UInt32); var color: Color; func contrast(against: MacSweepRGB) -> Double; func composited(opacity: Double, over: MacSweepRGB) -> MacSweepRGB }`
- `public struct MacSweepButtonStyle: ButtonStyle { public enum Kind: CaseIterable { case primary, secondary, destructive }; public init(_ kind: Kind, compact: Bool = false); static func colors(_ kind: Kind, isEnabled: Bool) -> (foreground: MacSweepRGB, background: MacSweepRGB) }`
- `ButtonStyle` statics: `.macSweepPrimary`, `.macSweepSecondary`, `.macSweepDestructive`.
- `MacSweepPalette.primaryAction` (initial value `#6BE4FF`; the #19 plan changes it).

`colors` returns opaque values already composited over the backdrop. Primary foreground `#04130E`; secondary and destructive foreground white. Read `isEnabled` inside the style's body view; never dim on window inactivity.

- [ ] **Step 1: Failing test**
```swift
@Test("button colors stay legible", arguments: MacSweepButtonStyle.Kind.allCases)
func legible(kind: MacSweepButtonStyle.Kind) {
    let on = MacSweepButtonStyle.colors(kind, isEnabled: true)
    #expect(on.foreground.contrast(against: on.background) >= 4.5)
    let off = MacSweepButtonStyle.colors(kind, isEnabled: false)
    #expect(off.foreground.contrast(against: off.background) >= 3.0)
}
@Test func contrastExtremes() {
    let ratio = MacSweepRGB(hex: 0xFFFFFF).contrast(against: MacSweepRGB(hex: 0x000000))
    #expect(abs(ratio - 21.0) < 0.01)
}
```
- [ ] **Step 2:** Run tests; expect compile failure (type missing).
- [ ] **Step 3:** Implement (WCAG relative luminance).
- [ ] **Step 4:** Run tests; expect pass.
- [ ] **Step 5:** Commit.

### Task 2: Settings layout
**Files:** Modify `UI/SettingsSheetView.swift`, `UI/MenuBarPopoverView.swift:64`; test `Tests/MacSweepAppTests/UIViewTests.swift`.

**Interfaces:** `public enum SettingsPresentation { case inline, sheet; var width: CGFloat }` (396 / 460); `SettingsSheetView.init(..., presentation: SettingsPresentation = .sheet)`.

- [ ] **Step 1: Failing test** — build the view with the fixtures used by the existing construct test, host in `NSHostingView`, and for each presentation:
```swift
#expect(host.fittingSize.width == presentation.width)
```
- [ ] **Step 2:** Run; expect failure.
- [ ] **Step 3:** Replace the `minWidth/idealWidth/maxWidth` frame with `presentation.width`; content in a `ScrollView`; divider and footer outside it; footer buttons use `.macSweepDestructive` ("Esci da MacSweep") and `.macSweepPrimary` ("Fine", `.keyboardShortcut(.defaultAction)`); other Settings buttons use `.macSweepSecondary`/compact. Popover passes `.inline`. If the popover collapses the scroll view, give it an explicit height.
- [ ] **Step 4:** Run tests; expect pass.
- [ ] **Step 5:** `./scripts/build-app.sh`; owner checks popover and sheet visually.
- [ ] **Step 6:** Update README (Settings location), commit.
