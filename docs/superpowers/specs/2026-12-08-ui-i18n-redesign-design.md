# Settings fix, i18n, redesign, local-model delegation

Issues: #18, #29, #19. Date: 2026-12-08.

## Intent
Make MacSweep readable and calmer to use, switchable between Italian and English, and keep both
properties as agents keep adding features. Use the local `qwen2.5-coder:3b` wherever its output
holds up, to spend fewer hosted-model tokens.

## Goals
1. #18: Settings bottom buttons render cleanly in the popover and in the main-window sheet.
2. #29: System / Italiano / English, persisted, switching live.
3. #19: Prototype D palette and icons, Prototype A minimalism, sidebar in Expert mode, and buttons
   that stay readable in every state (reported: dark text on dark "Scansione Sistema").
4. Permanent rules so new features ship with both languages and agents use the local model.

## Non-goals
- Languages beyond `it` and `en`; light theme; new `.icns` app icon.
- Popover layout changes (stays 396pt, 2x3 grid; colors and button styles only).
- Other open issues (#17, #21, #22, #23, #27, #7).
- Translating logs, audit records, or Rust-side messages shown verbatim.

## Anti-goals
- Weakening any safety gate (auth, Trash by default, permanent-delete confirmation, dry run).
- Unreviewed model output reaching the repository.
- Third-party dependencies.

## Constraints
- AGENTS.md invariants (CLT `State` typealias, `///` docs on every function, Info.plist keys,
  formatting gate).
- Local `swift build` is broken; it must work before any Swift change.
- Every merge to `main` with code publishes a release.
- No commit carries an AI co-author or session trailer. Commit messages come from
  `scripts/ollama-commit-msg.py`, reviewed before use.
- PR #34 is open and unrelated; new branches start from `origin/main`.

## Approaches
| Topic | Chosen | Rejected |
| --- | --- | --- |
| i18n | `it.lproj` / `en.lproj` `.strings` + `L10n` helper: matches #29, works with CLT; completeness checked by test | Swift enum tables (compiler-checked, but translations live in code); `.xcstrings` (needs Xcode tooling) |
| Expert layout | Sidebar with native `NavigationSplitView`: platform behavior and accessibility | Custom sidebar (exact look, more code); keeping top tabs (less minimal) |
| Local model | Script with output validation | Rule text only (applied inconsistently) |

## Delivery
One PR each, in order: #18, then #29 (plus the permanent rules), then #19.

## #18 Settings
- No fixed minimum wider than the host: fill 396pt inline, 460pt as a sheet.
- Footer pinned at the bottom: quit (destructive, left, popover only), "Fine" (primary, right).

## #29 i18n
- `defaultLocalization: "it"`, resources under `Sources/MacSweepKit/Resources/`.
- `build-app.sh` copies the resource bundle to `Contents/Resources/`. SwiftPM's `Bundle.module`
  does not look there, so `L10n` checks `Bundle.main.resourceURL` first, then `Bundle.module`.
- `L10n` is usable from views, stores, models and providers. Semantic keys (`settings.title`).
- `AppSettingsStore` persists `AppLanguage` (`system`, `it`, `en`). `system` uses Italian if macOS
  prefers it, otherwise English. Missing key falls back to Italian.
- Locale is injected into popover, detail panels and main window; formatters follow it.
- Messages already stored as text update on their next refresh.
- Tests: persistence, fallback, identical key sets, matching placeholders, and no new user-facing
  literal in `UI/`. Existing tests that assert Italian text pin the language to `it`.

## #19 Redesign
**Tokens** (`MacSweepPalette`): backdrop `#132624` to `#0A1212`, selection `#34D399`, accent
`#5EEAD4`, primary `#10B981`, tip `#F59E0B`, healthy `#4ADE80`. Brand icon and laptop glyph recolored.
Main window forces dark appearance, like the popover.

**Buttons:** shared primary, secondary and destructive styles with explicit text color when enabled,
disabled and in an inactive window. Primary text is near-black on `#10B981` (the prototype's white
text is too low in contrast). One primary button per screen.

**Expert mode**
```
Sidebar        | Title            summary   [Scansiona]
 Pulizia File  | rows, no decorative cards
 Sicurezza     |
 Temperature   |
 Docker        |
 [Semplice|Esperto]  Impostazioni
               | Selezionati: x              [Pulisci]
```
Banners (update, Full Disk Access, errors, warnings, progress) sit above the content column.
The bottom bar appears only where there is something to act on.

**Simple mode:** no sidebar. Header holds the mode switch and Settings. The single action sits
centered under the content; review state also offers a secondary rescan.

**Popover, detail panels, Settings, Docker, thermal:** new tokens and button styles.

## Permanent rules (AGENTS.md)
1. **i18n:** every user-facing string goes through `L10n` with keys in all locales, in the same
   change. Replaces the "UI strings in Italian" rule. Enforced by the tests above.
2. **Local model first**, through `scripts/local-llm.py` (new) and `ollama-commit-msg.py`:
   - Use it for: commit message drafts, translation drafts, `///` comment drafts, short summaries.
   - Not for: production logic, safety-related code or copy review, design, code review.
   - The script rejects missing or extra keys and changed placeholders, and sends a context note
     per string. The calling agent reviews every output before it is used.
   - If Ollama is unavailable or output fails twice, the agent writes it and says so.
3. **No AI co-author trailers** in commits.

Probe on 12 real strings (2026-12-08): placeholders kept, 9 good, 3 wrong for lack of context
("Pressione" to "Press", "Nel Cestino" to "Trash", "Collegata" (wired memory) to "Connected").

## Left to the builder
Key names, file split, `L10n` API shape, script CLI, spacing and type sizes, Settings scrolling.

## Verification
Swift and Rust tests, formatting gate, `build-app.sh`, then a visual pass in both languages and both
modes. README updated with feature locations.
