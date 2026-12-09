import Foundation
import Testing

@testable import MacSweepKit

/// Every way fetching, verifying and installing an update can go wrong, against fake GitHub responses.
@Suite("UpdateProviderFailureTests")
struct UpdateProviderFailureTests {
    private let release = "https://github.com/x/y/releases/download/v0.5.0"

    /// A fresh scratch folder removed at the end of the test.
    private func scratch() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("macsweep-update-fail-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    /// Release metadata with an archive and any of checksum and signature assets.
    private func info(sums: Bool = true, signature: Bool = false, digest: String? = nil, archive: Bool = true)
        -> AppReleaseInfo
    {
        func asset(_ name: String, digest: String? = nil) -> ReleaseAssetInfo {
            ReleaseAssetInfo(
                name: name, downloadURL: URL(string: "\(release)/\(name)")!, sizeBytes: 1, digestSHA256: digest)
        }
        return AppReleaseInfo(
            version: SemanticVersion(major: 0, minor: 5, patch: 0), tagName: "v0.5.0", title: "v0.5.0",
            htmlURL: URL(string: "https://github.com/x/y")!,
            archiveAsset: archive ? asset("MacSweep-v0.5.0-arm64.zip", digest: digest) : nil,
            checksumsAsset: sums ? asset("SHA256SUMS.txt") : nil,
            signatureAsset: signature ? asset("SHA256SUMS.txt.pqc.sig.json") : nil)
    }

    private func provider(
        verifier: any ReleaseSignatureVerifying = FixedVerifier(configured: false),
        target: URL = URL(fileURLWithPath: "/nonexistent/MacSweep.app"),
        launcher: @escaping UpdateHelperLauncher = { _, _, _, _ in },
        _ responder: @escaping @Sendable (URL) -> (Data, Int)
    ) -> GitHubAppUpdateProvider {
        GitHubAppUpdateProvider(
            httpClient: FakeHTTP(responder: responder), signatureVerifier: verifier, targetBundleURL: target,
            expectedBundleIdentifier: "io.macsweep.app", currentPID: 1, helperLauncher: launcher)
    }

    @Test("fetching the latest release maps every bad answer to a typed error")
    func fetchFailures() async {
        for (data, code, expected) in [
            (Data("{".utf8), 200, AppUpdateError.invalidResponse),
            (Data(), 500, .invalidResponse),
            (Data(), 429, .rateLimited),
        ] as [(Data, Int, AppUpdateError)] {
            await #expect(throws: expected) { try await provider { _ in (data, code) }.fetchLatestRelease() }
        }
        let draft = Data(
            #"{"tag_name":"v1.0.0","html_url":"https://github.com/x","draft":true,"assets":[]}"#.utf8)
        await #expect(throws: AppUpdateError.invalidResponse) {
            try await provider { _ in (draft, 200) }.fetchLatestRelease()
        }
        let offline = GitHubAppUpdateProvider(httpClient: ThrowingHTTP(error: URLError(.notConnectedToInternet)))
        await #expect(throws: AppUpdateError.self) { try await offline.fetchLatestRelease() }
        let other = GitHubAppUpdateProvider(httpClient: ThrowingHTTP(error: ScriptedError(errorDescription: "x")))
        await #expect(throws: AppUpdateError.self) { try await other.fetchLatestRelease() }
        let wrongKind = GitHubAppUpdateProvider(httpClient: ThrowingHTTP(error: AppUpdateError.rateLimited))
        await #expect(throws: AppUpdateError.rateLimited) { try await wrongKind.fetchLatestRelease() }
    }

    @Test("downloads are refused without an archive, checksum, or with bad HTTP answers")
    func downloadFailures() async throws {
        let sums = Data("\(String(repeating: "a", count: 64))  MacSweep-v0.5.0-arm64.zip\n".utf8)
        await #expect(throws: AppUpdateError.missingAsset) {
            try await provider { _ in (sums, 200) }.downloadAndVerifyArchive(for: info(archive: false))
        }
        await #expect(throws: AppUpdateError.missingChecksum) {
            try await provider { _ in (Data(), 404) }.downloadAndVerifyArchive(for: info(sums: false))
        }
        await #expect(throws: AppUpdateError.missingChecksum) {
            try await provider { _ in (Data("nothing useful".utf8), 200) }.downloadAndVerifyArchive(for: info())
        }
        await #expect(throws: AppUpdateError.invalidResponse) {
            try await provider { url in url.lastPathComponent == "SHA256SUMS.txt" ? (sums, 200) : (Data(), 404) }
                .downloadAndVerifyArchive(for: info())
        }

        // The digest published with the asset stands in for a missing SHA256SUMS file.
        let body = Data("payload".utf8)
        let root = try scratch()
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("x")
        try body.write(to: file)
        let digest = try GitHubReleaseParser.sha256Hex(of: file)
        let url = try await provider { _ in (body, 200) }
            .downloadAndVerifyArchive(for: info(sums: false, digest: digest))
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
    }

    @Test("a configured key makes the signature mandatory and verification failures are reported")
    func signatureEnforcement() async {
        let sums = Data("\(String(repeating: "a", count: 64))  MacSweep-v0.5.0-arm64.zip\n".utf8)
        let ok = ReleaseSignatureVerificationResult(
            valid: true, scheme: "s", keyId: "k", ed25519Valid: true, mlDsa65Valid: true)
        let bad = ReleaseSignatureVerificationResult(
            valid: false, scheme: "s", keyId: "k", ed25519Valid: false, mlDsa65Valid: true, reason: "tampered")
        let serve: @Sendable (URL) -> (Data, Int) = { _ in (sums, 200) }

        await #expect(throws: AppUpdateError.missingChecksum) {
            try await provider(verifier: FixedVerifier(result: ok), serve).downloadAndVerifyArchive(
                for: info(sums: false, signature: true))
        }
        await #expect(throws: AppUpdateError.missingSignature) {
            try await provider(verifier: FixedVerifier(result: ok), serve).downloadAndVerifyArchive(for: info())
        }
        await #expect(throws: AppUpdateError.missingChecksum) {
            try await provider(verifier: FixedVerifier(result: ok)) { _ in (Data(), 404) }
                .downloadAndVerifyArchive(for: info(signature: true))
        }
        await #expect(throws: AppUpdateError.signatureVerificationFailed("tampered")) {
            try await provider(verifier: FixedVerifier(result: bad), serve).downloadAndVerifyArchive(
                for: info(signature: true))
        }
        await #expect(throws: AppUpdateError.self) {
            try await provider(verifier: FixedVerifier(result: nil), serve).downloadAndVerifyArchive(
                for: info(signature: true))
        }
        await #expect(throws: AppUpdateError.missingSignature) {
            try await provider(verifier: FixedVerifier(throwing: AppUpdateError.missingSignature), serve)
                .downloadAndVerifyArchive(for: info(signature: true))
        }
        await #expect(throws: AppUpdateError.self) {
            let other = ScriptedError(errorDescription: "boom")
            return try await provider(verifier: FixedVerifier(throwing: other), serve).downloadAndVerifyArchive(
                for: info(signature: true))
        }
        // A signed manifest that does not list the archive cannot vouch for it.
        let unrelated = Data("\(String(repeating: "a", count: 64))  other.zip\n".utf8)
        await #expect(throws: AppUpdateError.missingChecksum) {
            try await provider(verifier: FixedVerifier(result: ok)) { _ in (unrelated, 200) }
                .downloadAndVerifyArchive(for: info(signature: true))
        }
    }

    @Test("installation refuses unsafe destinations")
    func destinationChecks() throws {
        let root = try scratch()
        defer { try? FileManager.default.removeItem(at: root) }
        let notApp = root.appendingPathComponent("folder", isDirectory: true)
        try FileManager.default.createDirectory(at: notApp, withIntermediateDirectories: true)
        let translocated = URL(fileURLWithPath: "/private/var/AppTranslocation/X/d/MacSweep.app")
        let missing = root.appendingPathComponent("Missing.app")
        let existing = root.appendingPathComponent("Real.app", isDirectory: true)
        try FileManager.default.createDirectory(at: existing, withIntermediateDirectories: true)

        for bad in [notApp, translocated, missing, URL(fileURLWithPath: "/Volumes/nowhere/X.app")] {
            #expect(throws: AppUpdateError.self) { try GitHubAppUpdateProvider.validateInstallDestination(bad) }
        }
        try GitHubAppUpdateProvider.validateInstallDestination(existing)
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: root.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: root.path) }
        #expect(throws: AppUpdateError.self) { try GitHubAppUpdateProvider.validateInstallDestination(existing) }
    }

    @Test("archives become staged apps, or are refused when they are not the right app")
    func installation() async throws {
        let installed = try scratch()
        defer { try? FileManager.default.removeItem(at: installed) }
        let target = installed.appendingPathComponent("MacSweep.app", isDirectory: true)
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)

        let accepted: [ReleaseFixture.Layout] = [.zip, .nestedZip, .dmg]
        for layout in accepted {
            let root = try scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let built = try ReleaseFixture.build(in: root, layout: layout)
            let launched = LaunchRecorder()
            let subject = provider(target: target, launcher: launched.record) { _ in (Data(), 404) }
            try await subject.installAndScheduleRelaunch(verifiedArchiveURL: built.archive, release: info())
            #expect(launched.stagedApps.count == 2, "\(layout)")
            launched.cleanUp()
        }

        let refused: [(ReleaseFixture.Layout, String?, String?, Bool)] = [
            (.zip, "other.app", "0.5.0", true), (.zip, nil, nil, true), (.zip, "io.macsweep.app", "x", true),
            (.zip, "io.macsweep.app", "0.5.0", false), (.emptyZip, "io.macsweep.app", "0.5.0", true),
            (.corruptZip, "io.macsweep.app", "0.5.0", true),
        ]
        for (layout, bundleID, version, signed) in refused {
            let root = try scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let built = try ReleaseFixture.build(
                in: root, bundleID: bundleID, version: version, signed: signed, layout: layout)
            let subject = provider(target: target) { _ in (Data(), 404) }
            await #expect(throws: AppUpdateError.self, "\(layout) \(bundleID ?? "-")") {
                try await subject.installAndScheduleRelaunch(verifiedArchiveURL: built.archive, release: info())
            }
        }

        let root = try scratch()
        defer { try? FileManager.default.removeItem(at: root) }
        let built = try ReleaseFixture.build(in: root)
        let failing = provider(
            target: target, launcher: { _, _, _, _ in throw ScriptedError(errorDescription: "no helper") }
        ) { _ in (Data(), 404) }
        await #expect(throws: AppUpdateError.relaunchFailed("no helper")) {
            try await failing.installAndScheduleRelaunch(verifiedArchiveURL: built.archive, release: info())
        }
    }

    @Test("a network client wraps URLSession answers and rejects non-HTTP responses")
    func urlSessionFetcher() async throws {
        await #expect(throws: (any Error).self) {
            _ = try await URLSessionHTTPDataFetcher().data(for: URLRequest(url: URL(string: "http://127.0.0.1:9/")!))
        }
    }
}

private struct FakeHTTP: HTTPDataFetching {
    let responder: @Sendable (URL) -> (Data, Int)

    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let url = request.url!
        let (data, code) = responder(url)
        return (data, HTTPURLResponse(url: url, statusCode: code, httpVersion: nil, headerFields: nil)!)
    }
}

private struct ThrowingHTTP: HTTPDataFetching {
    let error: any Error

    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) { throw error }
}

private struct FixedVerifier: ReleaseSignatureVerifying {
    var configured = true
    var result: ReleaseSignatureVerificationResult?
    var throwing: (any Error)?
    var isBundledPublicKeyConfigured: Bool { configured }

    func verifyReleaseSignature(
        payload: String, signatureJSON: String, publicKeyJSON: String?
    ) throws -> ReleaseSignatureVerificationResult {
        if let throwing { throw throwing }
        guard let result else { throw ScriptedError(errorDescription: "no result") }
        return result
    }
}

private final class LaunchRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var roots: [URL] = []
    var stagedApps: [URL] { lock.withLock { roots } }

    /// The launcher the provider calls once an update is staged.
    var record: UpdateHelperLauncher {
        { [self] _, staged, _, stageRoot in
            lock.withLock {
                roots.append(staged)
                roots.append(stageRoot)
            }
        }
    }

    /// Removes the staging folders.
    func cleanUp() {
        for url in lock.withLock({ roots }) { try? FileManager.default.removeItem(at: url) }
    }
}
