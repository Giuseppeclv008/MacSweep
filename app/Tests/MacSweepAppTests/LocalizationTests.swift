import Foundation
import Testing

@testable import MacSweepKit

@Suite("LocalizationTests")
@MainActor
struct LocalizationTests {
    @Test("system language resolves to Italian only when macOS prefers it")
    func languageResolution() {
        #expect(AppLanguage.system.code(preferred: ["it-IT"]) == "it")
        #expect(AppLanguage.system.code(preferred: ["fr-FR", "it-IT"]) == "en")
        #expect(AppLanguage.system.code(preferred: []) == "en")
        #expect(AppLanguage.en.code(preferred: ["it-IT"]) == "en")
        #expect(AppLanguage.it.code(preferred: ["en-US"]) == "it")
    }

    @Test("language choice persists, reports changes, and ignores unknown stored values")
    func languagePersistence() {
        let suiteName = "local.macsweep.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = AppSettingsStore(userDefaults: defaults)
        #expect(store.language == .system)
        var reported: [AppLanguage] = []
        store.onLanguageChange = { reported.append($0) }
        store.language = .en
        #expect(reported == [.en])
        #expect(AppSettingsStore(userDefaults: defaults).language == .en)

        defaults.set("fr", forKey: AppSettingsStore.languageStorageKey)
        #expect(AppSettingsStore(userDefaults: defaults).language == .system)
    }

    @Test("every locale has the same keys and format specifiers")
    func tableParity() {
        let italian = L10n.table("it")
        let english = L10n.table("en")
        #expect(!italian.isEmpty)
        #expect(Set(italian.keys) == Set(english.keys))
        for (key, value) in italian {
            #expect(specifiers(value) == specifiers(english[key] ?? ""), "specifiers differ for \(key)")
            #expect(!(english[key] ?? "").isEmpty, "empty English value for \(key)")
        }
    }

    @Test("lookup follows the active language and falls back to the key")
    func lookup() {
        #expect(L10n.$languageOverride.withValue("it") { L10n.tr("settings.title") } == "Impostazioni")
        #expect(L10n.$languageOverride.withValue("en") { L10n.tr("settings.title") } == "Settings")
        #expect(L10n.$languageOverride.withValue("de") { L10n.tr("settings.title") } == "Impostazioni")
        #expect(L10n.tr("missing.key") == "missing.key")
    }

    @Test("formatting keeps the user's own locale when it speaks the chosen language")
    func regionIsPreserved() {
        let british = Locale(identifier: "en_GB")
        #expect(L10n.locale(for: "en", current: british) == british)
        let englishInItaly = Locale(identifier: "en_IT")
        #expect(L10n.locale(for: "en", current: englishInItaly) == englishInItaly)
        #expect(L10n.locale(for: "it", current: british) == Locale(identifier: "it_IT"))
        #expect(L10n.locale(for: "en", current: Locale(identifier: "it_IT")) == Locale(identifier: "en_US"))
    }

    /// Returns the sorted printf-style specifiers found in `value`.
    private func specifiers(_ value: String) -> [String] {
        let pattern = /%(?:\d+\$)?(?:\.\d+)?(?:ll|l)?[@dfus%]/
        return value.matches(of: pattern).map { String($0.output) }.sorted()
    }
}

@Suite("LocalizedCopyTests")
@MainActor
struct LocalizedCopyTests {
    @Test("interface modes and health labels follow the language")
    func modesAndHealth() {
        L10n.$languageOverride.withValue("en") {
            #expect(UIMode.simple.shortTitle == "Simple")
            #expect(UIMode.expert.title == "Expert Mode")
            #expect(MacHealthStatus.good.label == "Excellent")
        }
        L10n.$languageOverride.withValue("it") {
            #expect(UIMode.simple.shortTitle == "Semplice")
            #expect(MacHealthStatus.good.label == "Ottimo")
        }
    }
}

@Suite("HardcodedCopyTests")
struct HardcodedCopyTests {
    /// Brand, technical and unit strings that are identical in every language.
    private static let allowed: Set<String> = [
        "Italiano", "English", "Macintosh HD", "Wi-Fi", "Bluetooth", "USB", "Docker", "SHA-256",
    ]

    @Test("user-facing copy goes through L10n")
    func noHardcodedUserFacingLiterals() throws {
        let sources = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/MacSweepKit")
        let files = try #require(FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil))
        let patterns = [
            #"\b(?:Text|Button|Label|Picker|Toggle|Section|ContentUnavailableView)\(\s*"((?:\\.|[^"\\])*)""#,
            #"\.(?:help|accessibilityLabel|navigationTitle)\(\s*"((?:\\.|[^"\\])*)""#,
            #"\b(?:title|subtitle|actionLabel|statusText|reason):\s*"((?:\\.|[^"\\])*)""#,
            #"\berrorMessage = "((?:\\.|[^"\\])*)""#,
            #"\?\?\s*"((?:\\.|[^"\\])*)""#,
        ].map { try! NSRegularExpression(pattern: $0) }

        var findings: [String] = []
        for case let url as URL in files where url.pathExtension == "swift" {
            // Lookup keys are removed first so they are not mistaken for copy, including nested ones.
            let text = try String(contentsOf: url, encoding: .utf8)
                .replacing(/L10n\.tr\("[^"]*"/, with: "L10n.tr(key")
            for pattern in patterns {
                for match in pattern.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                    guard let range = Range(match.range(at: 1), in: text) else { continue }
                    let literal = String(text[range])
                    // Interpolated values are data; only the surrounding words need translating.
                    let words = literal.replacing(/\\\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)/, with: "")
                        // Product names, units and severity levels read the same everywhere.
                        .replacing(/\b(?:MacSweep|CPU|App|Mbps|Min|Max|High|Medium|Info)\b/, with: "")
                    if words.contains(/[A-Za-zÀ-ÿ]{2}/) && !Self.allowed.contains(literal) {
                        findings.append("\(url.lastPathComponent): \(literal)")
                    }
                }
            }
        }
        #expect(findings.isEmpty, "move to Localizable.strings: \(findings.joined(separator: " | "))")
    }
}
