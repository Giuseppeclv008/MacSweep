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
