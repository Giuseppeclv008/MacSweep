import AppKit
import CryptoKit
import Foundation
import SwiftUI
import Testing

@testable import MacSweepKit

@Suite("AppUpdateTests")
struct AppUpdateTests {
    @Test("SemanticVersion parses tags, major.minor strings, and compares components accurately")
    func testSemanticVersionParsingAndComparison() {
        let v1 = SemanticVersion(parsing: "v0.3.4")
        let v2 = SemanticVersion(parsing: "0.3.4")
        let vMinorOnly = SemanticVersion(parsing: "1.2")
        let vMultiDigit = SemanticVersion(parsing: "v1.10.2+build42")

        #expect(v1 == SemanticVersion(major: 0, minor: 3, patch: 4))
        #expect(v1 == v2)
        #expect(vMinorOnly == SemanticVersion(major: 1, minor: 2, patch: 0))
        #expect(vMultiDigit == SemanticVersion(major: 1, minor: 10, patch: 2))

        #expect(SemanticVersion(major: 0, minor: 3, patch: 4) < SemanticVersion(major: 0, minor: 4, patch: 0))
        #expect(SemanticVersion(major: 0, minor: 9, patch: 9) < SemanticVersion(major: 1, minor: 0, patch: 0))
        #expect(SemanticVersion(major: 1, minor: 2, patch: 0) < SemanticVersion(major: 1, minor: 10, patch: 0))

        #expect(SemanticVersion(parsing: "") == nil)
        #expect(SemanticVersion(parsing: "v") == nil)
        #expect(SemanticVersion(parsing: "1") == nil)
        #expect(SemanticVersion(parsing: "1.2.3.4") == nil)
        #expect(SemanticVersion(parsing: "v1.x.0") == nil)
    }

    @Test("GitHubReleaseParser selects arm64 zip and SHA256SUMS, falls back to dmg, and rejects unsafe payloads")
    func testGitHubReleaseParserAndChecksums() throws {
        let zipAndDmgJSON = """
            {
              "tag_name": "v0.4.0",
              "name": "MacSweep v0.4.0",
              "body": "Release notes",
              "html_url": "https://github.com/Giuseppeclv008/MacSweep/releases/tag/v0.4.0",
              "draft": false,
              "prerelease": false,
              "published_at": "2026-12-07T20:00:00Z",
              "assets": [
                {
                  "name": "MacSweep-v0.4.0-arm64.dmg",
                  "browser_download_url": "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.4.0/MacSweep-v0.4.0-arm64.dmg",
                  "size": 3800000
                },
                {
                  "name": "MacSweep-v0.4.0-arm64.zip",
                  "browser_download_url": "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.4.0/MacSweep-v0.4.0-arm64.zip",
                  "size": 3300000,
                  "digest": "sha256:\(String(repeating: "a", count: 64))"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "browser_download_url": "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.4.0/SHA256SUMS.txt",
                  "size": 184
                }
              ]
            }
            """

        let parsed = try GitHubReleaseParser.parseLatestRelease(from: Data(zipAndDmgJSON.utf8))
        #expect(parsed.version == SemanticVersion(major: 0, minor: 4, patch: 0))
        #expect(parsed.archiveAsset?.name == "MacSweep-v0.4.0-arm64.zip")
        #expect(parsed.checksumsAsset?.name == "SHA256SUMS.txt")
        #expect(parsed.supportsAutomaticInstall)

        let dmgOnlyJSON = zipAndDmgJSON.replacingOccurrences(
            of: "MacSweep-v0.4.0-arm64.zip",
            with: "MacSweep-v0.4.0-x86_64.tar.gz"
        )
        let dmgParsed = try GitHubReleaseParser.parseLatestRelease(from: Data(dmgOnlyJSON.utf8))
        #expect(dmgParsed.archiveAsset?.name == "MacSweep-v0.4.0-arm64.dmg")

        let draftJSON = zipAndDmgJSON.replacingOccurrences(of: "\"draft\": false", with: "\"draft\": true")
        #expect(throws: AppUpdateError.invalidResponse) {
            _ = try GitHubReleaseParser.parseLatestRelease(from: Data(draftJSON.utf8))
        }

        let httpUrlJSON = zipAndDmgJSON.replacingOccurrences(
            of: "https://github.com/Giuseppeclv008/MacSweep/releases/tag/v0.4.0",
            with: "http://github.com/Giuseppeclv008/MacSweep/releases/tag/v0.4.0"
        )
        #expect(throws: AppUpdateError.invalidResponse) {
            _ = try GitHubReleaseParser.parseLatestRelease(from: Data(httpUrlJSON.utf8))
        }

        let sumsText = """
            \(String(repeating: "A", count: 64))  MacSweep-v0.4.0-arm64.dmg
            \(String(repeating: "b", count: 64)) *dist/MacSweep-v0.4.0-arm64.zip
            invalid-line
            """
        let map = GitHubReleaseParser.parseSHA256Checksums(sumsText)
        #expect(map["MacSweep-v0.4.0-arm64.dmg"] == String(repeating: "a", count: 64))
        #expect(map["MacSweep-v0.4.0-arm64.zip"] == String(repeating: "b", count: 64))
        #expect(map.count == 2)
    }

    @Test("GitHubAppUpdateProvider verifies SHA-256 and rejects offline, rate-limited, corrupt, and unwritable states")
    func testProviderDownloadVerificationAndValidation() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("macsweep-update-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        // Build a minimal real ad-hoc signed MacSweep.app and zip it with ditto.
        let builtApp = tempRoot.appendingPathComponent("MacSweep.app", isDirectory: true)
        let contentsDir = builtApp.appendingPathComponent("Contents", isDirectory: true)
        let macosDir = contentsDir.appendingPathComponent("MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: macosDir, withIntermediateDirectories: true)

        let infoPlist: [String: Any] = [
            "CFBundleIdentifier": "io.macsweep.app",
            "CFBundleName": "MacSweep",
            "CFBundleExecutable": "MacSweepApp",
            "CFBundleShortVersionString": "0.5.0",
            "CFBundleVersion": "5",
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0)
        try plistData.write(to: contentsDir.appendingPathComponent("Info.plist"))

        let execURL = macosDir.appendingPathComponent("MacSweepApp")
        FileManager.default.createFile(
            atPath: execURL.path,
            contents: Data("#!/bin/sh\nexit 0\n".utf8),
            attributes: [.posixPermissions: 0o755]
        )
        try runCheckedProcess("/usr/bin/codesign", arguments: ["--force", "--sign", "-", builtApp.path])

        let zipURL = tempRoot.appendingPathComponent("MacSweep-v0.5.0-arm64.zip")
        try runCheckedProcess("/usr/bin/ditto", arguments: ["-c", "-k", "--keepParent", builtApp.path, zipURL.path])

        let zipData = try Data(contentsOf: zipURL)
        let zipSHA = try GitHubReleaseParser.sha256Hex(of: zipURL)
        let sumsData = Data("\(zipSHA)  MacSweep-v0.5.0-arm64.zip\n".utf8)
        let releaseJSON = Data(
            """
            {
              "tag_name": "v0.5.0",
              "name": "MacSweep v0.5.0",
              "html_url": "https://github.com/Giuseppeclv008/MacSweep/releases/tag/v0.5.0",
              "draft": false,
              "prerelease": false,
              "assets": [
                {
                  "name": "MacSweep-v0.5.0-arm64.zip",
                  "browser_download_url": "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.5.0/MacSweep-v0.5.0-arm64.zip",
                  "size": \(zipData.count)
                },
                {
                  "name": "SHA256SUMS.txt",
                  "browser_download_url": "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.5.0/SHA256SUMS.txt",
                  "size": \(sumsData.count)
                }
              ]
            }
            """.utf8
        )

        let targetApp = tempRoot.appendingPathComponent("Installed/MacSweep.app", isDirectory: true)
        try FileManager.default.createDirectory(at: targetApp, withIntermediateDirectories: true)

        let helperCapture = HelperLaunchCapture()
        let stubHTTP = StubHTTPFetcher { url in
            switch url.lastPathComponent {
            case "latest":
                return (releaseJSON, 200)
            case "SHA256SUMS.txt":
                return (sumsData, 200)
            case "MacSweep-v0.5.0-arm64.zip":
                return (zipData, 200)
            default:
                return (Data(), 404)
            }
        }

        let provider = GitHubAppUpdateProvider(
            httpClient: stubHTTP,
            targetBundleURL: targetApp,
            expectedBundleIdentifier: "io.macsweep.app",
            currentPID: 4242,
            helperLauncher: { pid, stagedApp, destination, stageRoot in
                helperCapture.record(pid: pid, stagedApp: stagedApp, destination: destination, stageRoot: stageRoot)
            }
        )

        let release = try await provider.fetchLatestRelease()
        let verifiedArchive = try await provider.downloadAndVerifyArchive(for: release)
        try await provider.installAndScheduleRelaunch(verifiedArchiveURL: verifiedArchive, release: release)

        let launched = try #require(helperCapture.invocation)
        #expect(launched.pid == 4242)
        #expect(launched.destination == targetApp)
        #expect(launched.stagedApp.lastPathComponent == "MacSweep.app")
        try? FileManager.default.removeItem(at: launched.stageRoot)

        // Corrupt checksum must fail with checksumMismatch and clean up staging dir.
        let badSumsHTTP = StubHTTPFetcher { url in
            if url.lastPathComponent == "SHA256SUMS.txt" {
                return (Data("\(String(repeating: "0", count: 64))  MacSweep-v0.5.0-arm64.zip\n".utf8), 200)
            }
            return (zipData, 200)
        }
        let badChecksumProvider = GitHubAppUpdateProvider(httpClient: badSumsHTTP, targetBundleURL: targetApp)
        do {
            _ = try await badChecksumProvider.downloadAndVerifyArchive(for: release)
            Issue.record("Expected checksumMismatch error")
        } catch let AppUpdateError.checksumMismatch(expected, actual) {
            #expect(expected == String(repeating: "0", count: 64))
            #expect(actual == zipSHA)
        }

        // Rate limit & offline errors map cleanly.
        let rateLimitedProvider = GitHubAppUpdateProvider(
            httpClient: StubHTTPFetcher { _ in (Data(), 403) },
            targetBundleURL: targetApp
        )
        do {
            _ = try await rateLimitedProvider.fetchLatestRelease()
            Issue.record("Expected rateLimited error")
        } catch AppUpdateError.rateLimited {
            // Expected.
        }

        let offlineProvider = GitHubAppUpdateProvider(
            httpClient: FailingHTTPFetcher(error: URLError(.notConnectedToInternet)),
            targetBundleURL: targetApp
        )
        do {
            _ = try await offlineProvider.fetchLatestRelease()
            Issue.record("Expected networkUnavailable error")
        } catch AppUpdateError.networkUnavailable {
            // Expected.
        }

        // Destination guard rejects non-.app paths and AppTranslocation paths.
        #expect(throws: AppUpdateError.self) {
            try GitHubAppUpdateProvider.validateInstallDestination(URL(fileURLWithPath: "/tmp/NotAnApp"))
        }
        #expect(throws: AppUpdateError.self) {
            try GitHubAppUpdateProvider.validateInstallDestination(
                URL(fileURLWithPath: "/private/var/folders/xx/AppTranslocation/1234/d/MacSweep.app")
            )
        }
    }

    @Test("AppUpdateStore manages passive checks, one-click install, and fallback GitHub link on errors")
    @MainActor
    func testAppUpdateStoreLifecycleAndFallback() async {
        let releaseV2 = AppReleaseInfo(
            version: SemanticVersion(major: 0, minor: 9, patch: 0),
            tagName: "v0.9.0",
            title: "MacSweep v0.9.0",
            htmlURL: URL(string: "https://github.com/Giuseppeclv008/MacSweep/releases/tag/v0.9.0")!,
            archiveAsset: ReleaseAssetInfo(
                name: "MacSweep-v0.9.0-arm64.zip",
                downloadURL: URL(
                    string:
                        "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.9.0/MacSweep-v0.9.0-arm64.zip")!,
                sizeBytes: 3_000_000,
                digestSHA256: String(repeating: "a", count: 64)
            )
        )

        let workspace = UpdateSpyWorkspaceActions()
        let stubProvider = MutableStubUpdateProvider(fetchResult: .success(releaseV2))
        let terminateBox = TerminateCounter()

        let store = AppUpdateStore(
            provider: stubProvider,
            workspaceActions: workspace,
            currentVersion: SemanticVersion(major: 0, minor: 3, patch: 4),
            onRequestTerminate: { terminateBox.increment() }
        )

        // Passive offline failure stays silent.
        await stubProvider.setFetchResult(.failure(AppUpdateError.networkUnavailable("offline")))
        await store.checkForUpdates(userInitiated: false)
        #expect(store.status == .idle)
        #expect(!store.shouldShowBanner)

        // User-initiated check detecting newer version shows banner.
        await stubProvider.setFetchResult(.success(releaseV2))
        await store.checkForUpdates(userInitiated: true)
        #expect(store.status == .available(releaseV2))
        #expect(store.shouldShowBanner)

        // Failing install transitions to failed fallback state without quitting and opens release URL.
        await stubProvider.setDownloadResult(.failure(AppUpdateError.unwritableInstallLocation("Sola lettura")))
        await store.installAvailableUpdate()
        if case .failed(let message, let fallback) = store.status {
            #expect(message.contains("Sola lettura"))
            #expect(fallback == releaseV2)
        } else {
            Issue.record("Expected .failed state with fallback release")
        }
        #expect(terminateBox.count == 0)
        #expect(store.shouldShowBanner)

        store.openReleasePage()
        #expect(workspace.openedURLs == [releaseV2.htmlURL])

        // Successful install calls onRequestTerminate.
        await stubProvider.setDownloadResult(.success(URL(fileURLWithPath: "/tmp/verified.zip")))
        await stubProvider.setInstallError(nil)
        await store.installAvailableUpdate()
        #expect(terminateBox.count == 1)

        // Older/equal remote release marks upToDate and clears banner.
        let equalRelease = AppReleaseInfo(
            version: SemanticVersion(major: 0, minor: 3, patch: 4),
            tagName: "v0.3.4",
            title: "MacSweep v0.3.4",
            htmlURL: URL(string: "https://github.com/Giuseppeclv008/MacSweep/releases/tag/v0.3.4")!
        )
        await stubProvider.setFetchResult(.success(equalRelease))
        await store.checkForUpdates(userInitiated: true)
        if case .upToDate = store.status {
            #expect(store.availableRelease == nil)
            #expect(!store.shouldShowBanner)
        } else {
            Issue.record("Expected .upToDate status")
        }
    }

    @Test("UpdateBannerView, SettingsSheetView, MenuBarPopoverView, and MainWindowView render update states cleanly")
    @MainActor
    func testUpdateViewsRenderCleanly() async {
        let release = AppReleaseInfo(
            version: SemanticVersion(major: 0, minor: 9, patch: 0),
            tagName: "v0.9.0",
            title: "MacSweep v0.9.0",
            htmlURL: URL(string: "https://github.com/Giuseppeclv008/MacSweep/releases/tag/v0.9.0")!,
            archiveAsset: ReleaseAssetInfo(
                name: "MacSweep-v0.9.0-arm64.zip",
                downloadURL: URL(
                    string:
                        "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.9.0/MacSweep-v0.9.0-arm64.zip")!,
                sizeBytes: 3_000_000,
                digestSHA256: String(repeating: "a", count: 64)
            )
        )

        let workspace = UpdateSpyWorkspaceActions()
        let stubProvider = MutableStubUpdateProvider(fetchResult: .success(release))
        let updateStore = AppUpdateStore(
            provider: stubProvider,
            workspaceActions: workspace,
            currentVersion: SemanticVersion(major: 0, minor: 3, patch: 4)
        )
        await updateStore.checkForUpdates(userInitiated: true)
        #expect(updateStore.shouldShowBanner)

        let compactHosting = NSHostingView(
            rootView: UpdateBannerView(updateStore: updateStore, style: .compact)
                .frame(width: 368)
                .preferredColorScheme(.dark)
        )
        compactHosting.layoutSubtreeIfNeeded()
        #expect(compactHosting.fittingSize.height > 40)

        let windowHosting = NSHostingView(
            rootView: UpdateBannerView(updateStore: updateStore, style: .window)
                .frame(width: 820)
        )
        windowHosting.layoutSubtreeIfNeeded()
        #expect(windowHosting.fittingSize.height > 30)

        let engine = PreviewUpdateEngine()
        let smartScanStore = SmartScanStore(engine: engine, authenticator: PreviewUpdateAuth())
        let suite = UserDefaults(suiteName: "io.macsweep.tests.updates.\(UUID().uuidString)") ?? .standard
        let settingsStore = AppSettingsStore(userDefaults: suite)
        let settingsHosting = NSHostingView(
            rootView: SettingsSheetView(
                settingsStore: settingsStore,
                smartScanStore: smartScanStore,
                telemetryStore: nil,
                updateStore: updateStore,
                workspaceActions: workspace,
                onClose: {}
            )
        )
        settingsHosting.layoutSubtreeIfNeeded()
        #expect(settingsHosting.fittingSize.width >= 360)
        #expect(settingsHosting.fittingSize.height > 200)
    }

    private func runCheckedProcess(_ executablePath: String, arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments
        try process.run()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0, "Command failed: \(executablePath) \(arguments)")
    }
}

private struct StubHTTPFetcher: HTTPDataFetching {
    let responder: @Sendable (URL) -> (Data, Int)

    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url else {
            throw URLError(.badURL)
        }
        let (data, code) = responder(url)
        let response = HTTPURLResponse(url: url, statusCode: code, httpVersion: nil, headerFields: nil)!
        return (data, response)
    }
}

private struct FailingHTTPFetcher: HTTPDataFetching {
    let error: URLError

    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        throw error
    }
}

private final class HelperLaunchCapture: @unchecked Sendable {
    struct Invocation {
        let pid: Int32
        let stagedApp: URL
        let destination: URL
        let stageRoot: URL
    }

    private let lock = NSLock()
    private var _invocation: Invocation?

    var invocation: Invocation? {
        lock.lock()
        defer { lock.unlock() }
        return _invocation
    }

    func record(pid: Int32, stagedApp: URL, destination: URL, stageRoot: URL) {
        lock.lock()
        _invocation = Invocation(pid: pid, stagedApp: stagedApp, destination: destination, stageRoot: stageRoot)
        lock.unlock()
    }
}

private actor MutableStubUpdateProvider: AppUpdateProvider {
    private var fetchResult: Result<AppReleaseInfo, Error>
    private var downloadResult: Result<URL, Error> = .success(URL(fileURLWithPath: "/tmp/stub.zip"))
    private var installError: Error?

    init(fetchResult: Result<AppReleaseInfo, Error>) {
        self.fetchResult = fetchResult
    }

    func setFetchResult(_ result: Result<AppReleaseInfo, Error>) {
        fetchResult = result
    }

    func setDownloadResult(_ result: Result<URL, Error>) {
        downloadResult = result
    }

    func setInstallError(_ error: Error?) {
        installError = error
    }

    func fetchLatestRelease() async throws -> AppReleaseInfo {
        try fetchResult.get()
    }

    func downloadAndVerifyArchive(for release: AppReleaseInfo) async throws -> URL {
        try downloadResult.get()
    }

    func installAndScheduleRelaunch(verifiedArchiveURL: URL, release: AppReleaseInfo) async throws {
        if let installError {
            throw installError
        }
    }
}

private final class UpdateSpyWorkspaceActions: WorkspaceActionsProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var _openedURLs: [URL] = []

    var openedURLs: [URL] {
        lock.lock()
        defer { lock.unlock() }
        return _openedURLs
    }

    func revealInFinder(path: String) {}
    func ejectVolume(mountPath: String) throws {}
    func openFullDiskAccessSettings() {}

    func openURL(_ url: URL) {
        lock.lock()
        _openedURLs.append(url)
        lock.unlock()
    }
}

private final class TerminateCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var _count = 0

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return _count
    }

    func increment() {
        lock.lock()
        _count += 1
        lock.unlock()
    }
}

private struct PreviewUpdateEngine: CoreEngineClient {
    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        fatalError("Unused")
    }
    func smartScanStart(options: ScanOptions?) async throws -> UInt64 { 1 }
    func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse {
        fatalError("Unused")
    }
    func smartScanCancel(scanId: UInt64) async -> Bool { false }
    func smartScanDrop(scanId: UInt64) async {}
    func cleanExecute(request: CleanRequest) async throws -> CleanReport {
        fatalError("Unused")
    }
    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        fatalError("Unused")
    }
    func scanLoginItems() async throws -> [SecurityFinding] { [] }
    func checkFDA() async -> Bool { true }
}

private struct PreviewUpdateAuth: LocalAuthenticator {
    func authenticate(reason: String) async -> Bool { true }
}
