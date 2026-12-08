import Foundation

/// UI language chosen by the user.
public enum AppLanguage: String, CaseIterable, Identifiable, Sendable {
    case system
    case it
    case en

    public var id: Self { self }

    /// Resolves the localization table code, following `preferred` macOS languages for `system`.
    public func code(preferred: [String] = Locale.preferredLanguages) -> String {
        switch self {
        case .system:
            return preferred.first?.hasPrefix("it") == true ? "it" : "en"
        case .it, .en:
            return rawValue
        }
    }
}
