import Foundation

/// Minimal HTTP transport abstraction enabling deterministic tests for GitHub Release API calls.
public protocol HTTPDataFetching: Sendable {
    /// Executes `request` and returns raw body data paired with the `HTTPURLResponse`.
    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// Verifies hybrid `Ed25519 + ML-DSA-65` release signatures over `SHA256SUMS.txt` manifests.
public protocol ReleaseSignatureVerifying: Sendable {
    /// Returns `true` when the app embeds a configured release signing public key.
    var isBundledPublicKeyConfigured: Bool { get }

    /// Verifies `payload` against `signatureJSON` using `publicKeyJSON` (or the bundled key if `nil`).
    func verifyReleaseSignature(
        payload: String,
        signatureJSON: String,
        publicKeyJSON: String?
    ) throws -> ReleaseSignatureVerificationResult
}

/// Checks GitHub Releases, verifies release archive SHA-256 checksums, and schedules bundle replacement.
public protocol AppUpdateProvider: Sendable {
    /// Fetches metadata for the latest published release from the configured remote source.
    func fetchLatestRelease() async throws -> AppReleaseInfo
    /// Downloads the release archive to a staging directory and verifies its SHA-256 digest.
    func downloadAndVerifyArchive(for release: AppReleaseInfo) async throws -> URL
    /// Validates the installed app destination, stages the new bundle, and launches a replacement helper.
    func installAndScheduleRelaunch(verifiedArchiveURL: URL, release: AppReleaseInfo) async throws
}
