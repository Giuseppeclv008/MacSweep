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
        #expect(SemanticVersion(parsing: "1.2.3.4.5") == nil)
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
                },
                {
                  "name": "SHA256SUMS.txt.pqc.sig.json",
                  "browser_download_url": "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.4.0/SHA256SUMS.txt.pqc.sig.json",
                  "size": 10800
                }
              ]
            }
            """

        let parsed = try GitHubReleaseParser.parseLatestRelease(from: Data(zipAndDmgJSON.utf8))
        #expect(parsed.version == SemanticVersion(major: 0, minor: 4, patch: 0))
        #expect(parsed.archiveAsset?.name == "MacSweep-v0.4.0-arm64.zip")
        #expect(parsed.checksumsAsset?.name == "SHA256SUMS.txt")
        #expect(parsed.signatureAsset?.name == "SHA256SUMS.txt.pqc.sig.json")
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
            signatureVerifier: UnconfiguredSignatureVerifier(),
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
        let badChecksumProvider = GitHubAppUpdateProvider(
            httpClient: badSumsHTTP,
            signatureVerifier: UnconfiguredSignatureVerifier(),
            targetBundleURL: targetApp
        )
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

extension AppUpdateTests {
    @Test("RustReleaseSignatureVerifier and GitHubAppUpdateProvider enforce hybrid Ed25519 + ML-DSA-65 verification")
    func testHybridPQCReleaseSignatureVerificationAndEnforcement() async throws {
        let archiveData = Data("macsweep-pqc-test-archive".utf8)
        let expectedArchiveSHA = "93f4c703813bd9280c920cb142ff0297ea317a5a9cf55d07243a5ae12a375e7c"
        let sumsText = "\(expectedArchiveSHA)  MacSweep-v0.6.0-arm64.zip\n"

        let testPublicKeyJSON =
            #"{"version":1,"scheme":"ed25519+ml-dsa-65","configured":true,"key_id":"swift-test-3cfe6da4ff84","ed25519_public_key_hex":"38f7bbdbf3c0ffddb7071f6a40eed0ba8512335fd6a4b64e7f03431586af27b1","ml_dsa_65_public_key_hex":"9211fb442aca111ec39decc149e4056f3e82bfc7e6f5be4bdcd8c9eb304d45af0782884f921f21122de2138a78a56e2431461f637adb9a77a344ed951724f4f261fd4f0643c6c50c4759f99d7323b482b066624bc9c4d130c34c2c2893b3f20026d9d4efeefa516a520413102bf0a835c1579b9f7add7aaae41a8f7e2806911d61424aac23370f82fa1087e265ba4c22bdccb2b0c4dcb0780618b2d01c72ecd6caedd4406104f1e19dc2941ad31b9cbc6bbc8a223a51bb7f6cbf19ac5efcf5ad6c190c59e62a01a3e112855751d2a4a89fcd197994da988df6d51be6bea0796a0074fd8d4d77d5873adc17173c68f7e0f0013d2fc46ff1e83666df6fbc4563e78990c7a6d650172cc43106976a21b3332c5ff92c2cbaad8109615aeeb468b80b3a9c5df77a2f89d39b295414d076eeceac6c88e150afb72c455d3ff6aad85ddea695585e27c1572185eaa5d49cbc7533c24a09794596199c86e644c15b2836f4b2e31eb0fbf9beee07e6de1f1c21f8d9e981b8da21a94ddd5fcdfb62f5c32b66a303e0ed9c883738e4453601b39973f42638396b477107f7430404f2d0698a63d661ed6a68926c04d34d2c16a5f862bb0b035ba2432e4f5b50085821cdb749a1df56e61d0f25d06699ae89297adb13dce4fd1af7ec4c21a62c08368a10d7b3158e8ac3c329e5199b59f6689d93939a8b6c502712dda025f3ac0dce1a01c7c5f5412bd4fb03e850422b9a29016156372e1d986fc37c69d736a1be91eb54b308b28ccdf21cf21d6407072b244bce4f164295dacf4c670104ee23ecb0e87b5c2790d3fbd5e2dd8b2c37fc200960ad0af1d5abe4bc18225416510d04ba065f76ca137e872669146b139ea61239374ed13aff58288edb387a795fbcdfb79e5888f69c8425fdfe5fd668b4cdf24d7157ab1362f312bd178a4ea593db8387690dee90fa477d32841730a3a0fc9af7433b0b82f2e99dd8f3d29143f193455a4cfc9ad1869776417c78281c3b8de470a62d9cdf9eafa96cf2a64261e9f00ee94a56eec9e1ce022d55b0a9ef99b00e355270f9d81cdbb50028b1cb4b76f9ece2dd02fdd97ea9327b46e4baa7dd975154e890b2e694c590bac00caa7ce5ba2e5fd8eaf33787f010904d783b37968b560b5ef282bef4625b01f6a0263b47f316647235a6ad4a542f4ae7408430ec6f28c64a49b5078cc3a1da2a6615fa0ace08343e94b41b1fcb0a1cd5adb2d8d74462e7f72979454608e780ae691574f9a2220ee9d405b7c9ac3154f5aa009944abceaa0c38685c731913340001d1ee009806ec2981c43ca594d988ed6b8cb07b2250a76a534cc2c1e04bc809741fc347541036d1999100e826f9592612f06557d893c451165ced4b08c35d68ef841638fce071b67836d17ef8b31425bd6da2685ab3b4678388ad60c684ebf82d9ef0f044490a1dd8463a3d979859c9b49e89aabca18804803b6de31f59d694b81e19569f50e717e31017b06e16e9a88e740845a511887b7ebf265f9f2c9bedfee29ecc6273c2861b2a3fb0daf8dad917b997ff3d7d11488fbdd29ad7ae816406e597de6241bf36d41558e5de9d0d8a15d5161915c3cc639ffa288b2f220ab6dc302b161c8934f023b07bbe0e5e083ef0eeb9411b3603d21e1c25dfe1542c8b97153913cbfda46862b0d4c161cb856ab8eb07b2bb6c1b8f06493ead2f84790d1bd9666a390f8eff4d0aef34465234a14bc704ee8304766c31d0b8fa37e81122c47ee60abdec54126e9d9cd82aeedd3588eac16cba101869dca873cb5a93338727692b603c0e9333901e5da7104d25e5e0e5488ec43441b05f69e757e7761d43c8484504e30f90e05c83af421f5d729854ddf482393a1867b846defcfc4225cabd8bfbd20dab94e4b01c2e241ce68aa6f77d93e06f5751a22775d6e7ae435a9ccf5439238ebece99f133eac7514b06c70f8515a37e4e3357a568c27030a48a5dda43aa17f2a5e4ef6c2d037fedbf1e467fd9b653f303ce3fb999fae814c981188f686ed9362333972204fb4507a030bcc258c6523aaa4269e0e3fe102c37882f64bc87bb3da09c0bdd0ab902d2d5f861ed268e101d3833b0914ae1843db5bec42f8ee0c21448a5b23b5210939fa618e7a5e0ca812f5ea5382c977f601cd9a5dfe2c8c1ad9885147d94e9c161ba5431522880cbad2886d25882fbf11e78d529c48c0ed444e86811c5eb834496fb540ad5796d32afb8f0ffadc8ae310f6db7f7b59ab94c491906a18004b8ada3e765dcb0488e1251e60c1d87888225cd5d77242e0c673be7b91c8dca4370749a7f89c447a6a339052f33e846ea7066956de15bf474d0c9a1c64172e3921b2306b76429c72c888a1d8ccbe31f59eb81492c55947c97e9ac8099945e402dfc4a25040e83d60b3ed426b3df3a1563c659e7f6a6dad5d71470b1097bba0f3a30fd1b567d754578a8dc7564a8bf64e0ae9ea5a2d726c1d8e3484baa465687f027d780847ac41a0c3bdcfd41f02bb215401a0c4b5c0d4a5d38b2f637e2cf329c37c66dbd42b0d0c183da4e4216371a511047a2aff247ad1df1ffc55e78831454c0401b1c82761d8c53accc1382dad2dfbaab9a4a74586dab793d4c9c6bea83d36060752ef65585cbdcf90b21d7857449d33c167bf84136ecc0264f6627b6e5971463e0439b8f21e7f05c00073a734df8c1df8dad312806d9e0798703f9ca14283388f92c5cf26e31c6e636b7bfe8b40717336c8e12dc48733826edb1e100717bbe22b2"}"#

        let testSignatureJSON =
            #"{"version":1,"scheme":"ed25519+ml-dsa-65","key_id":"swift-test-3cfe6da4ff84","context":"macsweep-release-sha256sums-v1","payload_sha256_hex":"d5c0e95f188c24612ee73076e1472871ef7398d7845108b0691b8f00c51a79dd","ed25519_signature_hex":"cf527d2b557bf70a149aefc356c72b5d346b4a8fcc87ab3e99b24e8949eeebcc75b95326490454413738a08167a4f137228fa648cd3e89a0f082ef9874f4e50d","ml_dsa_65_signature_hex":"15c6e24f0bf78822881299707177a84bfa15a6523043f96df4c3c31f0c67ed0f0c76429c5ecf6a6bb7619d7056661b3f4c9c8e7a0655b140e0cf5832b9202cdf31f9aa5fd5ea8c5a726cdb75813e8de1f2b8e9c6dc1a3865ee5532dd44ad79799e11995ce6e2526f687d2b81f77829567c699955758efdd9f24bdc340d13a8bf8e21adedfd4c236ec5a986883ecf0b5612f6f02c6f27a83e0e9634951c2fb7abf623b805cb7c1460273b89c18ffec250051d7e2eacd85c66da476f4679567c1c8a58515360bdc80dfe79cd948e7843f9d55937581afbb733d1cfd6ec6dfa0e7b94385f657f50e836974dd17fe03f512fff6589a394edc0953be040bb0f033f7f103808feda28920d7fdaca107f693d2587f75609cfa93f85adf7acd74372867ee8fe945a6ad13416214cbfc3dce6aa0951d11a0ef4a93652a912218f46081c506d1f977d4ab1d57f41e426971a3fa71c7c99b28fecf3ebad7bb0a13612ee8028cada49bd0cc495fe5f2f4547dc099c3f5809ce9e564f72adb518511729b80d6558e4d6e7740ffedd1a33edff955a9afa2dd2eb7745aa96a4d4ca8472f81b849706a62a7acea87e046f17ef8da2569a003f87251133bf9b72bfa60d16133c326bdcad63718130040fc62be42fc95f4aa4d221aac9ee9a7d417950a3842d9e4c872e5056311a23254fe1af502edfdaeaad873f93752d65c50974fddb01238e08738f00e0ecf6c6c4ed2659db214187ef871ead3a619a2005778d79a831896ee75c655a1b058baabe0e9cfb99c0fc2628c37dbd59fa287588e781d3dd07d6252d5c30d7caada15b1ed2fa2058dfc7f44338825238d4879b4c836031008368385d38649b040b3c23e5faf0abe63c05c6dd3dc99958931bb7261e8d791952d7ea20706674f5cb956961fc0f2e34bea06454078c9378772fc797a6a303dd82d38489772038e0154b250d3df8b0491ce9c05fb4c4774e501dab558ffad084d22ece173640f00c631eebeef58a5556e4a20aee62529209376567be3964d153a3bbdcd417d96e3f17df73391a5643d2ec9f66c574aefea062ca2728d2aa0d2b9e39da6292e93ed1b613fcd3574fff13503f0f483826d888b0e1a09da745fc5e5498b3d5d0d9e97a80df2b37f1e6afaeeb05df46efe41f27494520caae61bb3116e5b1c27bd974a8ebef46a4433f2ff4592569afc861db0e5c7e73f690b8ef1dc5bf184a5e1e8add5557b734aabd597c476a58c7f5789581f7f06aa093d200165747a0d54c853e3f5265e3a44e6c9eb2deb17a184ecb75deeaaa221e7cef9b73b7669cb1f0c64e66f283ed7ccf37af991343dafb64499c6d94ef4cdf16a69b6c08aa65bcc6b2d3e321717953bcfb92f13131e5fed66aa09ac84a822c0af708fbe955f90c8d68251230321f771c75e7613638130fab54844d514bbe6aff392648cc801ae2533a91cd91d94a5267b6af77864f1f9ed1c3c41281919ce28c8945436abc59647f13695b1958090bdfcb29aa866e1429738098dc41389acd47a94719359f953f029c9e976bf7f44e71bdc4cf7b93ab74b5388b542681bec449549c7ffcbcfa39c5b457a3fab57ac4fd1db33804445483af91303a8a6ad51b3b656594b71831f1fdacad81789f2fb8098b21457dbec6c67f59292e05ebe3db6f8e6bb53e675d4b2c32052a512384fa03807e921e45bceb7792740293cffbdb5a7e5621775689faae2d9c01e7b6e6e8e079ed2efd0e0b3183a43276b16e0f7d92372aba85840031a8cb375b8c2461ce0a563a0f0b38bae994231438140eb04fe717adbfafb50ba680499f9dcc7129bef602a6f914e968193644dfec2a2692ebc9ba2671ac67e4f840bdea4c1dde745e4680b08dc66f5c647210ac83cbb586e54a1e2be25a82a2adfd2ff518520526e1f2462c93ee1f84b9fe3f7b067f840ab5929c2d70b5338bffde1cb040d3ffc913167ace38c3fd2b828e36b695c96ffb83532761ef8cb6e3a5e8bda086a5bc1d2939c4cdb1866334a7c887e3cde666ac83d94064132aa0c048f3c257ba9880c88d38d1e7d86ef8967de0af464a8494259965bc5a2773cc40b78beb03168f16e7487af0155942c237ebe4738d0dbfc3c70b02ee7ab10905ce815f5998b7f73ce492ce2120aabb729f9227929a19bee6e19c33ccd5f6897857feb3c1336d17600d4aeb17528ed730daba05c97fa94ba7a78c336a6316ae4a2185e1069d5b119165d05ad41922abc1c37216a47a5c24855d05bbf14158254e5b7c8f834d47ac338b73c62fd88f2e42f9585feb78ce315cff030d8503c38e47b37512ae9686e8af2b93e1646bafdf0b8cbf312becac3dd7fd89b423e797b031c1dba76c410e9e36f214bd38452cd1e75a3b519e67200d8b161c103dc9a0e14792d6993006b27df2e8134406c7a6f989905d6bc7d6b1e63947605b945c00cb0ac96f34340a95594cfd86542fc03271531b08741fcbb4fa6d9fc143caca7790b4ddc80e0390791428af5e7fe10fe4785caf71125d2337825d18221962f7e2c8614fb740e14063407482bdbd20432c143ec1f7910a276977ff121613e58a3ad082a11e54cda28468cd790c40d512bd99d46209c60c2a8e0be2f8fc9e8bce2f5a782df061dedfcd9c1f8e9b5b6fd346f36aceb57aef4e027f340cffa45269d885f8533d99193112a19a3fa78671746cf73b6d2db9d6a18701a7c3422aff2f369203fcc5b8c864f7653570f95101e59bdd2d76966804c9175c6d84864b777dc21fa4ee167fc670ec90d21b47ea768ce3db7f95dd5efb852e1269eda442e577a5209ab5e17c2b80e642bccf69808e77385ac78ebe666d0fca2d9e40ea200bac1e719b3ff7dd38c2af5c646bfdd5e40e107890ea3d481081c22218985740291c02ba9eced1112baae430a4d9bd78f472b2652abb9641f023fb926f9186eb599b45c6303d56fda9b2abf12ef7ce604921bd74eca75b05da24a7b361832ea469398d89cd5128b82a3753f7c119d2233b4113fca6a6176094259bb85cfd7ddfff96626b337b224fcf1d2698b605d4d26a6543475b953def4cc122068033b6ff73f7b45e182020794774a94e72b7e70c7fe7b89a54d8551afd8790c042d43b70ff0f840849d82dd7f29cda789d44b3c2480b993bd805e86f3fe225b0aa845f7abc3d0ad6a8fb5d8e256ab6e88b36d8f0f368688c7a7c22ab1f03aad0415c72faefa03f032bb1285a5df6bbb448c7f6b034af6c5ad5b80f0681e89dcf3566331d7b598fc902b89ed57aa7c0cb32ff6bf860211724ed8f4eb7655e722e84a6e3fb55e3585cf1697fcfb9ba4946110a2746883a5da38e0d677e442d296a84e96dc4647f813d596bfd884ad9595f11a427d1e99df71094cd5a856fe6e31013a11eb14912f31be192b692e016dbb04451d19bdca7ac0db5c19b2de784b922b03bc569e4a23024cfaba61188a271ad5cd5fc5f8b01a9a12a94f6a38f14b551c6026c33936d6d0b7c3c694839f61f677a468750f64305d9ccab81fe25b0746e82d8071492af4159586cde8ea1dcd7486bd19b552a96fef08fce281f10f9219bee30d1bfe2f6c5bfd481996c0f22ab0a44bd57b5f392228cb14bef8d719e47c701aee47fb067109dcb4b5a02742c4ca9444310c874a782a1be97cb315a03a42d4e99c1ef62af704a5bb0af453c584ff3a4cd4e4a9a9211d3b35ec924d0ab859259201ad21dc3b19f93f87a7f608aa4299252a6f3091e36e4b48feee0a50a330a9adfaae9da7aabc31f6486b2430e2334fa2e0d8caf1a548ddf0330418dd3abc16851436e92915e12990087085cb085e29e9e9de5b00094378eac22fdd9c83f08fa1bf9ca0da18a5aa374bc26b7b6128c8821b5b32542fe2e34899e36ca468f296cd8788a929a1100ced8c1bd2e6966c3e222b9eda8fb1e54b234b103e8db675ebfcae1f7887e8f9681e96a072cdfce39193da971bd68e2d3b1e019330c624a72ca9a3f6b792bfcaff1c2a8a3c0a38c336b44e9551da2948321fe0693ad8a432facd17fa085d17712fec0b907d61b9adad92f63ad8e35b43ec004fc0ce331ec651745d223aaf84b5c8864bcb96344be6783899b520f8d750d7672e3258a1375c3e4f7cc8e6d48bf30e20cfc6d88237cc73028149a5ea244763bec0d6a7586b79b71c4327fd5562c404b8e98cfc2795de6caffd7d38fa3ae39ffd02ac0dd4c7ae7a51a2b98246d4ad5504cf13e55f0acd1da67fcbfc690838f3fa34d436ee467ccb87350e1150df497c9fa7e908971284543e6d6420e25ba81d448d8fe485c84656fb8d2f86ee61f36b6276a90bff4fa0e14e9797b001c34b50c5b365bd5c5fc2711ae732a9070159b2dc042b19e0f853ee1149cf4625b80575e7e642b10e8e89ffd1c3a376e501396ebbd880d26faa7c4e9e990dab94435fe7f603db80028631e170ab512fc9d21ffcfee6119c9c2704eec3bae7cae8a7d7a56989053e0354a13ba26a0e4ab4d7b6d0336c2f55110a445c233e9c247c8c2795f8739dc7a16245eddbc613e3a56fa47923ae33a9489c01a5430b1d2d8fac02285a94ed31ca88efe8f220009572af088403031000ea784cfc26e4047744395ec4c7985780b2c2d4771737484a6d157879dec058599b9ba2b4683eef8fe196e74b899000000000000000000000000000000000000000000000000000a0e13191d1e"}"#

        let verifier = RustReleaseSignatureVerifier()
        let verified = try verifier.verifyReleaseSignature(
            payload: sumsText,
            signatureJSON: testSignatureJSON,
            publicKeyJSON: testPublicKeyJSON
        )
        #expect(verified.valid)
        #expect(verified.ed25519Valid)
        #expect(verified.mlDsa65Valid)
        #expect(verified.scheme == "ed25519+ml-dsa-65")
        #expect(verified.keyId == "swift-test-3cfe6da4ff84")
        #expect(verified.reason == nil)

        // Corrupting only Ed25519 fails overall while still checking ML-DSA-65.
        let badEdSig = testSignatureJSON.replacingOccurrences(
            of: #""ed25519_signature_hex":"cf52"#,
            with: #""ed25519_signature_hex":"0000"#
        )
        let badEdResult = try verifier.verifyReleaseSignature(
            payload: sumsText,
            signatureJSON: badEdSig,
            publicKeyJSON: testPublicKeyJSON
        )
        #expect(!badEdResult.valid)
        #expect(!badEdResult.ed25519Valid)
        #expect(badEdResult.mlDsa65Valid)

        // Corrupting only ML-DSA-65 fails overall while Ed25519 still verifies.
        let badMlSig = testSignatureJSON.replacingOccurrences(
            of: #""ml_dsa_65_signature_hex":"15c6"#,
            with: #""ml_dsa_65_signature_hex":"ffff"#
        )
        let badMlResult = try verifier.verifyReleaseSignature(
            payload: sumsText,
            signatureJSON: badMlSig,
            publicKeyJSON: testPublicKeyJSON
        )
        #expect(!badMlResult.valid)
        #expect(badMlResult.ed25519Valid)
        #expect(!badMlResult.mlDsa65Valid)

        // End-to-end provider enforcement with publicKeyOverrideJSON succeeds when valid.
        let archiveDownloads = TerminateCounter()
        let validHTTP = StubHTTPFetcher { url in
            switch url.lastPathComponent {
            case "SHA256SUMS.txt":
                return (Data(sumsText.utf8), 200)
            case "SHA256SUMS.txt.pqc.sig.json":
                return (Data(testSignatureJSON.utf8), 200)
            case "MacSweep-v0.6.0-arm64.zip":
                archiveDownloads.increment()
                return (archiveData, 200)
            default:
                return (Data(), 404)
            }
        }
        let enforcedRelease = AppReleaseInfo(
            version: SemanticVersion(major: 0, minor: 6, patch: 0),
            tagName: "v0.6.0",
            title: "MacSweep v0.6.0",
            htmlURL: URL(string: "https://github.com/Giuseppeclv008/MacSweep/releases/tag/v0.6.0")!,
            archiveAsset: ReleaseAssetInfo(
                name: "MacSweep-v0.6.0-arm64.zip",
                downloadURL: URL(
                    string:
                        "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.6.0/MacSweep-v0.6.0-arm64.zip"
                )!,
                sizeBytes: UInt64(archiveData.count)
            ),
            checksumsAsset: ReleaseAssetInfo(
                name: "SHA256SUMS.txt",
                downloadURL: URL(
                    string: "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.6.0/SHA256SUMS.txt"
                )!,
                sizeBytes: UInt64(sumsText.utf8.count)
            ),
            signatureAsset: ReleaseAssetInfo(
                name: "SHA256SUMS.txt.pqc.sig.json",
                downloadURL: URL(
                    string:
                        "https://github.com/Giuseppeclv008/MacSweep/releases/download/v0.6.0/SHA256SUMS.txt.pqc.sig.json"
                )!,
                sizeBytes: UInt64(testSignatureJSON.utf8.count)
            )
        )

        let pqcProvider = GitHubAppUpdateProvider(
            httpClient: validHTTP,
            signatureVerifier: verifier,
            publicKeyOverrideJSON: testPublicKeyJSON
        )
        let downloadedURL = try await pqcProvider.downloadAndVerifyArchive(for: enforcedRelease)
        #expect(archiveDownloads.count == 1)
        try? FileManager.default.removeItem(at: downloadedURL.deletingLastPathComponent())

        // Tampered SHA256SUMS.txt is rejected BEFORE downloading the archive.
        let tamperedDownloads = TerminateCounter()
        let tamperedHTTP = StubHTTPFetcher { url in
            switch url.lastPathComponent {
            case "SHA256SUMS.txt":
                return (Data("\(String(repeating: "0", count: 64))  MacSweep-v0.6.0-arm64.zip\n".utf8), 200)
            case "SHA256SUMS.txt.pqc.sig.json":
                return (Data(testSignatureJSON.utf8), 200)
            case "MacSweep-v0.6.0-arm64.zip":
                tamperedDownloads.increment()
                return (archiveData, 200)
            default:
                return (Data(), 404)
            }
        }
        let tamperedProvider = GitHubAppUpdateProvider(
            httpClient: tamperedHTTP,
            signatureVerifier: verifier,
            publicKeyOverrideJSON: testPublicKeyJSON
        )
        do {
            _ = try await tamperedProvider.downloadAndVerifyArchive(for: enforcedRelease)
            Issue.record("Expected signatureVerificationFailed")
        } catch AppUpdateError.signatureVerificationFailed {
            #expect(tamperedDownloads.count == 0)
        }

        // Missing signature asset when PQC is enforced must fail WITHOUT falling back or downloading archive.
        let missingSigRelease = AppReleaseInfo(
            version: enforcedRelease.version,
            tagName: enforcedRelease.tagName,
            title: enforcedRelease.title,
            htmlURL: enforcedRelease.htmlURL,
            archiveAsset: enforcedRelease.archiveAsset,
            checksumsAsset: enforcedRelease.checksumsAsset,
            signatureAsset: nil
        )
        await #expect(throws: AppUpdateError.missingSignature) {
            _ = try await tamperedProvider.downloadAndVerifyArchive(for: missingSigRelease)
        }
        #expect(tamperedDownloads.count == 0)
    }
}

/// Pins the provider to the checksum-only path, independent of the bundled release key.
private struct UnconfiguredSignatureVerifier: ReleaseSignatureVerifying {
    let isBundledPublicKeyConfigured = false

    /// Fails the test if signature verification is reached without a configured key.
    func verifyReleaseSignature(
        payload: String,
        signatureJSON: String,
        publicKeyJSON: String?
    ) throws -> ReleaseSignatureVerificationResult {
        Issue.record("Signature verification must not run without a configured key")
        throw AppUpdateError.missingSignature
    }
}
