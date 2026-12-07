import Foundation

/// Minimal HTTP transport abstraction enabling deterministic tests for GitHub Release API calls.
public protocol HTTPDataFetching: Sendable {
    /// Executes `request` and returns raw body data paired with the `HTTPURLResponse`.
    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse)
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
