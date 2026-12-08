import Foundation
import os

/// Looks up user-facing copy in the bundled `*.lproj/Localizable.strings` tables.
///
/// Italian is the source and fallback language. The app sets the active language at launch and
/// whenever the user changes it; tests scope a language with `$languageOverride` instead, because
/// suites run in parallel.
public enum L10n {
    static let fallbackCode = "it"

    @TaskLocal static var languageOverride: String?

    private static let selected = OSAllocatedUnfairLock(initialState: fallbackCode)
    private static let cache = OSAllocatedUnfairLock(initialState: [String: [String: String]]())

    /// Resource bundle: inside the packaged `.app` first, because `Bundle.module` does not look there.
    private static let bundle: Bundle = {
        let name = "MacSweep_MacSweepKit.bundle"
        if let url = Bundle.main.resourceURL?.appendingPathComponent(name), let packaged = Bundle(url: url) {
            return packaged
        }
        return Bundle.module
    }()

    /// Sets the app-wide UI language to a table code such as `it` or `en`.
    public static func setLanguage(_ code: String) {
        selected.withLock { $0 = code }
    }

    /// The active localization table code.
    static var languageCode: String {
        languageOverride ?? selected.withLock { $0 }
    }

    /// Locale used to format numbers and dates in the active language.
    public static var locale: Locale {
        locale(for: languageCode, current: .current)
    }

    /// Keeps the user's own locale (region, clock, date order) when it already speaks `code`;
    /// otherwise uses that language's usual locale.
    static func locale(for code: String, current: Locale) -> Locale {
        if current.language.languageCode?.identifier == code {
            return current
        }
        return Locale(identifier: code == "it" ? "it_IT" : "en_US")
    }

    /// Returns the copy for `key`, formatted with `args`; falls back to Italian, then to the key.
    public static func tr(_ key: String, _ args: any CVarArg...) -> String {
        let format = table(languageCode)[key] ?? table(fallbackCode)[key] ?? key
        guard !args.isEmpty else { return format }
        return String(format: format, locale: locale, arguments: args)
    }

    /// Loads and caches the string table for `code`; empty when the language is not bundled.
    static func table(_ code: String) -> [String: String] {
        cache.withLock { tables in
            if let cached = tables[code] {
                return cached
            }
            let url = bundle.url(
                forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: code)
            // `url(forResource:localization:)` falls back to another language, so check the folder.
            let matches = url?.deletingLastPathComponent().lastPathComponent.lowercased() == "\(code).lproj"
            let loaded = matches ? (url.flatMap { NSDictionary(contentsOf: $0) as? [String: String] } ?? [:]) : [:]
            tables[code] = loaded
            return loaded
        }
    }
}
