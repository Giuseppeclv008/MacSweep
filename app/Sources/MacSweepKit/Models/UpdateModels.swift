import Foundation

/// Semantic version (`MAJOR.MINOR.PATCH`) used to compare installed vs released app versions.
public struct SemanticVersion: Comparable, Sendable, Equatable, Hashable, CustomStringConvertible {
    public let major: Int
    public let minor: Int
    public let patch: Int

    /// Creates a semantic version from non-negative `major`, `minor`, and `patch` components.
    public init(major: Int, minor: Int, patch: Int) {
        self.major = max(0, major)
        self.minor = max(0, minor)
        self.patch = max(0, patch)
    }

    /// Parses `"v1.2.3"`, `"1.2.3"`, or `"1.2"` strings, ignoring trailing build suffixes (`+...`/`-...`).
    public init?(parsing raw: String) {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return nil }
        if cleaned.hasPrefix("v") || cleaned.hasPrefix("V") {
            cleaned.removeFirst()
        }
        if let buildIdx = cleaned.firstIndex(where: { $0 == "-" || $0 == "+" }) {
            cleaned = String(cleaned[..<buildIdx])
        }
        guard !cleaned.isEmpty else { return nil }

        let parts = cleaned.split(separator: ".", omittingEmptySubsequences: false)
        guard (2...3).contains(parts.count) else { return nil }
        guard let major = Int(parts[0]), major >= 0,
            let minor = Int(parts[1]), minor >= 0
        else {
            return nil
        }

        let patch: Int
        if parts.count == 3 {
            guard let parsedPatch = Int(parts[2]), parsedPatch >= 0 else { return nil }
            patch = parsedPatch
        } else {
            patch = 0
        }

        self.major = major
        self.minor = minor
        self.patch = patch
    }

    /// Dot-separated version string without a leading `"v"` prefix.
    public var description: String {
        "\(major).\(minor).\(patch)"
    }

    /// Tag-formatted version string prefixed with `"v"`.
    public var tagString: String {
        "v\(description)"
    }

    /// Compares two semantic versions lexicographically by major, minor, then patch.
    public static func < (lhs: SemanticVersion, rhs: SemanticVersion) -> Bool {
        if lhs.major != rhs.major {
            return lhs.major < rhs.major
        }
        if lhs.minor != rhs.minor {
            return lhs.minor < rhs.minor
        }
        return lhs.patch < rhs.patch
    }
}

/// Result of hybrid `Ed25519 + ML-DSA-65` verification for a release `SHA256SUMS.txt` manifest.
public struct ReleaseSignatureVerificationResult: Sendable, Codable, Equatable {
    public let valid: Bool
    public let scheme: String
    public let keyId: String
    public let ed25519Valid: Bool
    public let mlDsa65Valid: Bool
    public let reason: String?

    private enum CodingKeys: String, CodingKey {
        case valid
        case scheme
        case keyId = "key_id"
        case ed25519Valid = "ed25519_valid"
        case mlDsa65Valid = "ml_dsa_65_valid"
        case reason
    }

    /// Creates a hybrid release signature verification result.
    public init(
        valid: Bool,
        scheme: String,
        keyId: String,
        ed25519Valid: Bool,
        mlDsa65Valid: Bool,
        reason: String? = nil
    ) {
        self.valid = valid
        self.scheme = scheme
        self.keyId = keyId
        self.ed25519Valid = ed25519Valid
        self.mlDsa65Valid = mlDsa65Valid
        self.reason = reason
    }
}

/// Downloadable asset metadata published inside a GitHub Release.
public struct ReleaseAssetInfo: Sendable, Equatable {
    public let name: String
    public let downloadURL: URL
    public let sizeBytes: UInt64
    public let digestSHA256: String?

    /// Creates a release asset descriptor.
    public init(name: String, downloadURL: URL, sizeBytes: UInt64, digestSHA256: String? = nil) {
        self.name = name
        self.downloadURL = downloadURL
        self.sizeBytes = sizeBytes
        self.digestSHA256 = digestSHA256
    }
}

/// Latest GitHub Release metadata evaluated by `AppUpdateStore`.
public struct AppReleaseInfo: Sendable, Equatable {
    public let version: SemanticVersion
    public let tagName: String
    public let title: String
    public let releaseNotes: String?
    public let htmlURL: URL
    public let publishedAt: Date?
    public let archiveAsset: ReleaseAssetInfo?
    public let checksumsAsset: ReleaseAssetInfo?
    public let signatureAsset: ReleaseAssetInfo?

    /// Returns `true` when an archive asset and SHA-256 checksum source are present for auto-install.
    public var supportsAutomaticInstall: Bool {
        guard let archiveAsset else { return false }
        return checksumsAsset != nil || archiveAsset.digestSHA256 != nil
    }

    /// Creates release metadata returned by `AppUpdateProvider`.
    public init(
        version: SemanticVersion,
        tagName: String,
        title: String,
        releaseNotes: String? = nil,
        htmlURL: URL,
        publishedAt: Date? = nil,
        archiveAsset: ReleaseAssetInfo? = nil,
        checksumsAsset: ReleaseAssetInfo? = nil,
        signatureAsset: ReleaseAssetInfo? = nil
    ) {
        self.version = version
        self.tagName = tagName
        self.title = title
        self.releaseNotes = releaseNotes
        self.htmlURL = htmlURL
        self.publishedAt = publishedAt
        self.archiveAsset = archiveAsset
        self.checksumsAsset = checksumsAsset
        self.signatureAsset = signatureAsset
    }
}

/// Observable lifecycle state of in-app update checks and installation.
public enum AppUpdateStatus: Sendable, Equatable {
    case idle
    case checking
    case upToDate(checkedAt: Date)
    case available(AppReleaseInfo)
    case downloading(release: AppReleaseInfo, statusMessage: String)
    case installing(release: AppReleaseInfo)
    case failed(message: String, fallbackRelease: AppReleaseInfo?)
}

/// Typed errors raised while checking, verifying, extracting, or installing app updates.
public enum AppUpdateError: Error, LocalizedError, Sendable, Equatable {
    case networkUnavailable(String)
    case rateLimited
    case invalidResponse
    case missingAsset
    case missingChecksum
    case missingSignature
    case signatureVerificationFailed(String)
    case checksumMismatch(expected: String, actual: String)
    case unwritableInstallLocation(String)
    case invalidBundle(String)
    case extractionFailed(String)
    case relaunchFailed(String)

    public var errorDescription: String? {
        switch self {
        case .networkUnavailable(let detail):
            if detail.isEmpty {
                return "Connessione a GitHub non disponibile. Riprova o scarica manualmente."
            }
            return "Impossibile contattare GitHub: \(detail)"
        case .rateLimited:
            return "Limite richieste API GitHub raggiunto. Riprova tra qualche minuto o scarica da GitHub."
        case .invalidResponse:
            return "Risposta non valida dalle GitHub Releases."
        case .missingAsset:
            return "Nessun pacchetto arm64 compatibile trovato nella release."
        case .missingChecksum:
            return "Checksum SHA-256 non disponibile per verificare il pacchetto."
        case .missingSignature:
            return "Firma post-quantum ibrida mancante nella release (SHA256SUMS.txt.pqc.sig.json)."
        case .signatureVerificationFailed(let detail):
            return "Verifica firma post-quantum ibrida non riuscita: \(detail)"
        case .checksumMismatch:
            return "Verifica integrità SHA-256 non riuscita: file danneggiato o non valido."
        case .unwritableInstallLocation(let detail):
            return detail
        case .invalidBundle(let detail):
            return "Bundle scaricato non valido: \(detail)"
        case .extractionFailed(let detail):
            return "Estrazione dell'aggiornamento non riuscita: \(detail)"
        case .relaunchFailed(let detail):
            return "Impossibile avviare la sostituzione dell'app: \(detail)"
        }
    }
}
