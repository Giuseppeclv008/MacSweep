import Foundation
import Observation

/// Controls the complexity and detail level of MacSweep's interface.
public enum UIMode: String, CaseIterable, Identifiable, Sendable {
    case simple
    case expert

    public var id: Self { self }

    public var title: String {
        switch self {
        case .simple:
            return "Modalità Semplice"
        case .expert:
            return "Modalità Esperto"
        }
    }

    public var shortTitle: String {
        switch self {
        case .simple:
            return "Semplice"
        case .expert:
            return "Esperto"
        }
    }

    public var subtitle: String {
        switch self {
        case .simple:
            return "Interfaccia chiara e guidata per uso quotidiano, senza termini tecnici."
        case .expert:
            return
                "Metriche dettagliate, percorsi file, dry-run, pulizia Docker, firme digitali, SHA-256 e Login Items."
        }
    }

    public var systemImage: String {
        switch self {
        case .simple:
            return "sparkles"
        case .expert:
            return "slider.horizontal.3"
        }
    }
}

/// Persists user UI preferences across app launches.
@MainActor
@Observable
public final class AppSettingsStore {
    public static let uiModeStorageKey = "macsweep.uiMode"

    public static let languageStorageKey = "macsweep.language"

    private let userDefaults: UserDefaults

    public var mode: UIMode {
        didSet {
            userDefaults.set(mode.rawValue, forKey: Self.uiModeStorageKey)
        }
    }

    public var language: AppLanguage {
        didSet {
            userDefaults.set(language.rawValue, forKey: Self.languageStorageKey)
            onLanguageChange?(language)
        }
    }

    /// Set by the composition root to apply a new language app-wide.
    @ObservationIgnored public var onLanguageChange: ((AppLanguage) -> Void)?

    public var isExpert: Bool {
        mode == .expert
    }

    public init(userDefaults: UserDefaults = .standard) {
        self.userDefaults = userDefaults
        self.language =
            userDefaults.string(forKey: Self.languageStorageKey).flatMap(AppLanguage.init(rawValue:)) ?? .system
        if let raw = userDefaults.string(forKey: Self.uiModeStorageKey),
            let parsed = UIMode(rawValue: raw)
        {
            self.mode = parsed
        } else {
            self.mode = .simple
        }
    }
}
