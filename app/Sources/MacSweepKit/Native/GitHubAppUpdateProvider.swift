import CryptoKit
import Foundation

/// Pure parsers and SHA-256 verification helpers for GitHub Releases payloads and checksums.
public enum GitHubReleaseParser {
    private struct GitHubReleaseDTO: Decodable {
        let tag_name: String
        let name: String?
        let body: String?
        let html_url: String
        let draft: Bool?
        let prerelease: Bool?
        let published_at: String?
        let assets: [GitHubAssetDTO]?
    }

    private struct GitHubAssetDTO: Decodable {
        let name: String
        let browser_download_url: String
        let size: UInt64?
        let digest: String?
    }

    /// Parses a GitHub `/releases/latest` JSON payload into validated `AppReleaseInfo`.
    public static func parseLatestRelease(from data: Data) throws -> AppReleaseInfo {
        let dto: GitHubReleaseDTO
        do {
            dto = try JSONDecoder().decode(GitHubReleaseDTO.self, from: data)
        } catch {
            throw AppUpdateError.invalidResponse
        }

        if dto.draft == true || dto.prerelease == true {
            throw AppUpdateError.invalidResponse
        }

        guard let version = SemanticVersion(parsing: dto.tag_name),
            let htmlURL = URL(string: dto.html_url),
            htmlURL.scheme?.lowercased() == "https",
            htmlURL.host?.lowercased() == "github.com"
        else {
            throw AppUpdateError.invalidResponse
        }

        let assets = (dto.assets ?? []).compactMap { asset -> ReleaseAssetInfo? in
            guard let downloadURL = URL(string: asset.browser_download_url),
                downloadURL.scheme?.lowercased() == "https"
            else {
                return nil
            }
            return ReleaseAssetInfo(
                name: asset.name,
                downloadURL: downloadURL,
                sizeBytes: asset.size ?? 0,
                digestSHA256: normalizedDigest(asset.digest)
            )
        }

        let archiveAsset = selectBestArm64Archive(from: assets)
        let checksumsAsset = assets.first { $0.name == "SHA256SUMS.txt" }
        let signatureAsset = assets.first { $0.name == "SHA256SUMS.txt.pqc.sig.json" }

        let trimmedTitle = dto.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let title = (trimmedTitle?.isEmpty == false) ? trimmedTitle! : "MacSweep \(version.tagString)"
        let publishedAt = dto.published_at.flatMap(parseISODate)

        return AppReleaseInfo(
            version: version,
            tagName: dto.tag_name.trimmingCharacters(in: .whitespacesAndNewlines),
            title: title,
            releaseNotes: dto.body,
            htmlURL: htmlURL,
            publishedAt: publishedAt,
            archiveAsset: archiveAsset,
            checksumsAsset: checksumsAsset,
            signatureAsset: signatureAsset
        )
    }

    /// Parses standard `shasum -a 256` output (`<hex>  <filename>`) into `[filename: lowercaseHex]`.
    public static func parseSHA256Checksums(_ text: String) -> [String: String] {
        var result: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let trimmed = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }

            let parts = trimmed.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count == 2 else { continue }

            let hex = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard isValidSHA256Hex(hex) else { continue }

            var rawFile = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            if rawFile.hasPrefix("*") {
                rawFile.removeFirst()
            }
            let fileName = URL(fileURLWithPath: rawFile).lastPathComponent
            if !fileName.isEmpty {
                result[fileName] = hex
            }
        }
        return result
    }

    /// Streams `fileURL` in 64 KiB chunks and returns its lowercase hex SHA-256 digest.
    public static func sha256Hex(of fileURL: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }

        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 64 * 1024), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Computes SHA-256 of `fileURL` and throws `checksumMismatch` if it differs from `expectedSHA256`.
    public static func verifyChecksum(fileURL: URL, expectedSHA256: String) throws {
        let normalizedExpected = expectedSHA256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidSHA256Hex(normalizedExpected) else {
            throw AppUpdateError.missingChecksum
        }
        let actual = try sha256Hex(of: fileURL)
        guard actual == normalizedExpected else {
            throw AppUpdateError.checksumMismatch(expected: normalizedExpected, actual: actual)
        }
    }

    /// Selects the preferred Apple Silicon archive asset (`arm64.zip` first, falling back to `arm64.dmg`).
    private static func selectBestArm64Archive(from assets: [ReleaseAssetInfo]) -> ReleaseAssetInfo? {
        if let zip = assets.first(where: { $0.name.lowercased().hasSuffix("-arm64.zip") }) {
            return zip
        }
        return assets.first(where: { $0.name.lowercased().hasSuffix("-arm64.dmg") })
    }

    /// Normalizes a `"sha256:<hex>"` asset digest string when well-formed.
    private static func normalizedDigest(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let hex: String
        if trimmed.hasPrefix("sha256:") {
            hex = String(trimmed.dropFirst("sha256:".count))
        } else {
            hex = trimmed
        }
        return isValidSHA256Hex(hex) ? hex : nil
    }

    /// Validates that `candidate` consists of exactly 64 lowercase ASCII hexadecimal characters.
    private static func isValidSHA256Hex(_ candidate: String) -> Bool {
        candidate.count == 64
            && candidate.utf8.allSatisfy { b in
                (b >= 48 && b <= 57) || (b >= 97 && b <= 102)
            }
    }

    /// Parses an ISO-8601 timestamp string emitted by GitHub's REST API.
    private static func parseISODate(_ raw: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let parsed = formatter.date(from: raw) {
            return parsed
        }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: raw)
    }
}

/// Production `HTTPDataFetching` adapter backed by `URLSession`.
public struct URLSessionHTTPDataFetcher: HTTPDataFetching, Sendable {
    private let session: URLSession

    /// Creates an HTTP fetcher using the provided `URLSession` (default `.shared`).
    public init(session: URLSession = .shared) {
        self.session = session
    }

    /// Executes `request` via `URLSession` and returns `(data, HTTPURLResponse)`.
    public func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw AppUpdateError.invalidResponse
        }
        return (data, http)
    }
}

/// Callback invoked to atomically replace the installed `.app` bundle once the current PID exits and relaunch.
public typealias UpdateHelperLauncher =
    @Sendable (
        _ pid: Int32,
        _ stagedAppURL: URL,
        _ targetBundleURL: URL,
        _ stagingRootURL: URL
    ) throws -> Void

/// Production `AppUpdateProvider` fetching releases from GitHub, verifying SHA-256, and staging safe updates.
public struct GitHubAppUpdateProvider: AppUpdateProvider, Sendable {
    public static let defaultLatestReleaseURL = URL(
        string: "https://api.github.com/repos/Giuseppeclv008/MacSweep/releases/latest"
    )!
    public static let defaultReleasesPageURL = URL(
        string: "https://github.com/Giuseppeclv008/MacSweep/releases/latest"
    )!

    private let latestReleaseURL: URL
    private let httpClient: any HTTPDataFetching
    private let signatureVerifier: any ReleaseSignatureVerifying
    private let publicKeyOverrideJSON: String?
    private let targetBundleURL: URL
    private let expectedBundleIdentifier: String?
    private let currentPID: Int32
    private let helperLauncher: UpdateHelperLauncher

    /// Creates a `GitHubAppUpdateProvider` with injectable transport, signature verifier, bundle path, and helper launcher.
    public init(
        latestReleaseURL: URL = GitHubAppUpdateProvider.defaultLatestReleaseURL,
        httpClient: any HTTPDataFetching = URLSessionHTTPDataFetcher(),
        signatureVerifier: any ReleaseSignatureVerifying = RustReleaseSignatureVerifier(),
        publicKeyOverrideJSON: String? = nil,
        targetBundleURL: URL = Bundle.main.bundleURL,
        expectedBundleIdentifier: String? = Bundle.main.bundleIdentifier,
        currentPID: Int32 = ProcessInfo.processInfo.processIdentifier,
        helperLauncher: @escaping UpdateHelperLauncher = GitHubAppUpdateProvider.defaultHelperLauncher
    ) {
        self.latestReleaseURL = latestReleaseURL
        self.httpClient = httpClient
        self.signatureVerifier = signatureVerifier
        self.publicKeyOverrideJSON = publicKeyOverrideJSON
        self.targetBundleURL = targetBundleURL
        self.expectedBundleIdentifier = expectedBundleIdentifier
        self.currentPID = currentPID
        self.helperLauncher = helperLauncher
    }

    /// Queries GitHub Releases `/latest` and returns validated `AppReleaseInfo`.
    public func fetchLatestRelease() async throws -> AppReleaseInfo {
        var request = URLRequest(url: latestReleaseURL)
        request.timeoutInterval = 15
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        request.setValue("MacSweep-Updater", forHTTPHeaderField: "User-Agent")

        let (data, response) = try await performHTTPRequest(request)
        if response.statusCode == 403 || response.statusCode == 429 {
            throw AppUpdateError.rateLimited
        }
        guard (200...299).contains(response.statusCode) else {
            throw AppUpdateError.invalidResponse
        }
        return try GitHubReleaseParser.parseLatestRelease(from: data)
    }

    /// Downloads the release archive and verifies hybrid PQC signature (when active) plus SHA-256 digest before returning its local path.
    public func downloadAndVerifyArchive(for release: AppReleaseInfo) async throws -> URL {
        guard let archiveAsset = release.archiveAsset else {
            throw AppUpdateError.missingAsset
        }

        let enforcePQC = (publicKeyOverrideJSON != nil) || signatureVerifier.isBundledPublicKeyConfigured
        let expectedHash: String
        if enforcePQC {
            expectedHash = try await resolveVerifiedPQCSHA256(for: archiveAsset, release: release)
        } else {
            expectedHash = try await resolveExpectedSHA256(for: archiveAsset, checksumsAsset: release.checksumsAsset)
        }

        var archiveRequest = URLRequest(url: archiveAsset.downloadURL)
        archiveRequest.timeoutInterval = 120
        archiveRequest.setValue("MacSweep-Updater", forHTTPHeaderField: "User-Agent")

        let (archiveData, archiveResponse) = try await performHTTPRequest(archiveRequest)
        guard (200...299).contains(archiveResponse.statusCode), !archiveData.isEmpty else {
            throw AppUpdateError.invalidResponse
        }

        let stagingRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("macsweep-update-\(UUID().uuidString)", isDirectory: true)
        let archiveFileName = URL(fileURLWithPath: archiveAsset.name).lastPathComponent
        let localArchiveURL = stagingRoot.appendingPathComponent(archiveFileName, isDirectory: false)

        var keepStaging = false
        defer {
            if !keepStaging {
                try? FileManager.default.removeItem(at: stagingRoot)
            }
        }

        do {
            try FileManager.default.createDirectory(at: stagingRoot, withIntermediateDirectories: true)
            try archiveData.write(to: localArchiveURL, options: .atomic)
            try GitHubReleaseParser.verifyChecksum(fileURL: localArchiveURL, expectedSHA256: expectedHash)
            keepStaging = true
            return localArchiveURL
        } catch let error as AppUpdateError {
            throw error
        } catch {
            throw AppUpdateError.extractionFailed(error.localizedDescription)
        }
    }

    /// Validates destination writability, extracts and codesign-verifies the update bundle, and schedules swap+relaunch.
    public func installAndScheduleRelaunch(verifiedArchiveURL: URL, release: AppReleaseInfo) async throws {
        let destination = targetBundleURL
        let expectedBundleID = expectedBundleIdentifier
        let pid = currentPID
        let launcher = helperLauncher

        try Self.validateInstallDestination(destination)

        let stagedResult = try await Task.detached(priority: .userInitiated) {
            try Self.extractAndValidateApp(
                from: verifiedArchiveURL,
                expectedBundleIdentifier: expectedBundleID
            )
        }.value

        do {
            try launcher(pid, stagedResult.appURL, destination, stagedResult.stagingRootURL)
        } catch {
            try? FileManager.default.removeItem(at: stagedResult.stagingRootURL)
            throw AppUpdateError.relaunchFailed(error.localizedDescription)
        }
    }

    /// Verifies that `bundleURL` is a writable, non-translocated `.app` bundle before attempting replacement.
    public static func validateInstallDestination(_ bundleURL: URL) throws {
        let normalized = bundleURL.standardizedFileURL
        guard normalized.pathExtension.lowercased() == "app" else {
            throw AppUpdateError.unwritableInstallLocation(
                "MacSweep non è in esecuzione da un pacchetto .app sostituibile. Scarica l'aggiornamento da GitHub."
            )
        }
        guard !normalized.path.contains("/AppTranslocation/") else {
            throw AppUpdateError.unwritableInstallLocation(
                "App in esecuzione con App Translocation (sola lettura). Sposta MacSweep.app in Applicazioni o scarica da GitHub."
            )
        }

        let fm = FileManager.default
        let parentDir = normalized.deletingLastPathComponent()
        if let volValues = try? normalized.resourceValues(forKeys: [.volumeIsReadOnlyKey]),
            volValues.volumeIsReadOnly == true
        {
            throw AppUpdateError.unwritableInstallLocation(
                "Il volume di installazione è in sola lettura. Scarica l'aggiornamento da GitHub."
            )
        }
        if let parentValues = try? parentDir.resourceValues(forKeys: [.volumeIsReadOnlyKey]),
            parentValues.volumeIsReadOnly == true
        {
            throw AppUpdateError.unwritableInstallLocation(
                "La cartella di destinazione è su un volume in sola lettura. Scarica da GitHub."
            )
        }

        guard fm.fileExists(atPath: normalized.path),
            fm.isWritableFile(atPath: normalized.path),
            fm.isWritableFile(atPath: parentDir.path)
        else {
            throw AppUpdateError.unwritableInstallLocation(
                "Permessi di scrittura insufficienti su \(parentDir.path). Scarica manualmente l'aggiornamento da GitHub."
            )
        }
    }

    /// Spawns a detached POSIX helper that waits for `pid` to exit, atomically swaps the bundle, and opens it.
    public static let defaultHelperLauncher: UpdateHelperLauncher = {
        pid, stagedAppURL, targetBundleURL, stagingRootURL in
        let script = """
            PID="$1"
            STAGED_APP="$2"
            TARGET_APP="$3"
            STAGE_ROOT="$4"
            WAIT_COUNT=0
            while kill -0 "$PID" 2>/dev/null; do
              WAIT_COUNT=$((WAIT_COUNT + 1))
              if [ "$WAIT_COUNT" -ge 150 ]; then
                exit 1
              fi
              /bin/sleep 0.1
            done
            BACKUP_APP="${TARGET_APP}.macsweep-backup"
            /bin/rm -rf "$BACKUP_APP"
            if ! /bin/mv "$TARGET_APP" "$BACKUP_APP"; then
              exit 1
            fi
            if ! /bin/mv "$STAGED_APP" "$TARGET_APP"; then
              /bin/mv "$BACKUP_APP" "$TARGET_APP" 2>/dev/null || true
              exit 1
            fi
            /bin/rm -rf "$BACKUP_APP" "$STAGE_ROOT" 2>/dev/null || true
            /usr/bin/open "$TARGET_APP"
            """

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [
            "-c",
            script,
            "macsweep-updater",
            String(pid),
            stagedAppURL.path,
            targetBundleURL.path,
            stagingRootURL.path,
        ]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
    }

    /// Performs `httpClient.data(for:)` while mapping `URLError` failures to `AppUpdateError.networkUnavailable`.
    private func performHTTPRequest(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            return try await httpClient.data(for: request)
        } catch let error as AppUpdateError {
            throw error
        } catch let urlError as URLError {
            throw AppUpdateError.networkUnavailable(urlError.localizedDescription)
        } catch {
            throw AppUpdateError.networkUnavailable(error.localizedDescription)
        }
    }

    /// Fetches `SHA256SUMS.txt` and `SHA256SUMS.txt.pqc.sig.json`, verifies `Ed25519 + ML-DSA-65`, and extracts the asset digest.
    private func resolveVerifiedPQCSHA256(
        for archiveAsset: ReleaseAssetInfo,
        release: AppReleaseInfo
    ) async throws -> String {
        guard let checksumsAsset = release.checksumsAsset else {
            throw AppUpdateError.missingChecksum
        }
        guard let signatureAsset = release.signatureAsset else {
            throw AppUpdateError.missingSignature
        }

        let checksumsText = try await downloadUTF8Text(from: checksumsAsset.downloadURL) {
            AppUpdateError.missingChecksum
        }
        let signatureJSON = try await downloadUTF8Text(from: signatureAsset.downloadURL) {
            AppUpdateError.missingSignature
        }

        let verification: ReleaseSignatureVerificationResult
        do {
            verification = try signatureVerifier.verifyReleaseSignature(
                payload: checksumsText,
                signatureJSON: signatureJSON,
                publicKeyJSON: publicKeyOverrideJSON
            )
        } catch let error as AppUpdateError {
            throw error
        } catch {
            throw AppUpdateError.signatureVerificationFailed(error.localizedDescription)
        }

        guard verification.valid else {
            let reason = verification.reason ?? "firma ibrida Ed25519 + ML-DSA-65 non valida"
            throw AppUpdateError.signatureVerificationFailed(reason)
        }

        let map = GitHubReleaseParser.parseSHA256Checksums(checksumsText)
        let assetFileName = URL(fileURLWithPath: archiveAsset.name).lastPathComponent
        guard let matched = map[assetFileName] else {
            throw AppUpdateError.missingChecksum
        }
        return matched
    }

    /// Downloads a small release metadata file (`SHA256SUMS.txt` or `.pqc.sig.json`) and decodes UTF-8 text.
    private func downloadUTF8Text(
        from url: URL,
        missingError: () -> AppUpdateError
    ) async throws -> String {
        var request = URLRequest(url: url)
        request.timeoutInterval = 15
        request.setValue("MacSweep-Updater", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await performHTTPRequest(request)
        guard (200...299).contains(response.statusCode),
            let text = String(data: data, encoding: .utf8)
        else {
            throw missingError()
        }
        return text
    }

    /// Resolves the expected lowercase SHA-256 digest from `SHA256SUMS.txt` or `archiveAsset.digestSHA256`.
    private func resolveExpectedSHA256(
        for archiveAsset: ReleaseAssetInfo,
        checksumsAsset: ReleaseAssetInfo?
    ) async throws -> String {
        if let checksumsAsset {
            var request = URLRequest(url: checksumsAsset.downloadURL)
            request.timeoutInterval = 15
            request.setValue("MacSweep-Updater", forHTTPHeaderField: "User-Agent")
            let (data, response) = try await performHTTPRequest(request)
            if (200...299).contains(response.statusCode),
                let text = String(data: data, encoding: .utf8)
            {
                let map = GitHubReleaseParser.parseSHA256Checksums(text)
                let assetFileName = URL(fileURLWithPath: archiveAsset.name).lastPathComponent
                if let matched = map[assetFileName] {
                    return matched
                }
            }
        }

        if let embedded = archiveAsset.digestSHA256 {
            return embedded
        }

        throw AppUpdateError.missingChecksum
    }

    private struct StagedAppResult: Sendable {
        let appURL: URL
        let stagingRootURL: URL
    }

    /// Extracts `.zip` or `.dmg` archive and verifies its `Info.plist` identity and `codesign` validity.
    private static func extractAndValidateApp(
        from archiveURL: URL,
        expectedBundleIdentifier: String?
    ) throws -> StagedAppResult {
        let stagingRoot = archiveURL.deletingLastPathComponent()
        let extractDir = stagingRoot.appendingPathComponent("extracted", isDirectory: true)
        let fm = FileManager.default
        var succeeded = false
        defer {
            if !succeeded {
                try? fm.removeItem(at: stagingRoot)
            }
        }

        try fm.createDirectory(at: extractDir, withIntermediateDirectories: true)

        let ext = archiveURL.pathExtension.lowercased()
        if ext == "zip" {
            let status = try runProcess(
                executablePath: "/usr/bin/ditto",
                arguments: ["-x", "-k", archiveURL.path, extractDir.path]
            )
            guard status.exitCode == 0 else {
                throw AppUpdateError.extractionFailed(
                    status.stderr.isEmpty ? "ditto ha restituito codice \(status.exitCode)" : status.stderr
                )
            }
        } else if ext == "dmg" {
            let mountPoint = stagingRoot.appendingPathComponent("dmg-mount", isDirectory: true)
            try fm.createDirectory(at: mountPoint, withIntermediateDirectories: true)
            let attach = try runProcess(
                executablePath: "/usr/bin/hdiutil",
                arguments: ["attach", archiveURL.path, "-nobrowse", "-readonly", "-mountpoint", mountPoint.path]
            )
            guard attach.exitCode == 0 else {
                throw AppUpdateError.extractionFailed(
                    attach.stderr.isEmpty ? "hdiutil attach fallito (\(attach.exitCode))" : attach.stderr
                )
            }
            defer {
                _ = try? runProcess(
                    executablePath: "/usr/bin/hdiutil",
                    arguments: ["detach", mountPoint.path, "-force"]
                )
            }

            let sourceApp = try findAppBundle(inside: mountPoint)
            let copiedApp = extractDir.appendingPathComponent(sourceApp.lastPathComponent, isDirectory: true)
            let copyResult = try runProcess(
                executablePath: "/usr/bin/ditto",
                arguments: [sourceApp.path, copiedApp.path]
            )
            guard copyResult.exitCode == 0 else {
                throw AppUpdateError.extractionFailed(
                    copyResult.stderr.isEmpty ? "copia dal DMG fallita" : copyResult.stderr
                )
            }
        } else {
            throw AppUpdateError.missingAsset
        }

        let stagedApp = try findAppBundle(inside: extractDir)
        try validateStagedBundle(stagedApp, expectedBundleIdentifier: expectedBundleIdentifier)
        succeeded = true
        return StagedAppResult(appURL: stagedApp, stagingRootURL: stagingRoot)
    }

    /// Searches `directory` (up to depth 2) for a `.app` bundle directory.
    private static func findAppBundle(inside directory: URL) throws -> URL {
        let fm = FileManager.default
        let direct = try fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.isDirectoryKey])
        if let preferred = direct.first(where: { $0.lastPathComponent == "MacSweep.app" }) {
            return preferred
        }
        if let anyApp = direct.first(where: { $0.pathExtension.lowercased() == "app" }) {
            return anyApp
        }
        for child in direct where (try? child.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true {
            if let nested = try? fm.contentsOfDirectory(at: child, includingPropertiesForKeys: nil),
                let app = nested.first(where: { $0.pathExtension.lowercased() == "app" })
            {
                return app
            }
        }
        throw AppUpdateError.invalidBundle("MacSweep.app non trovata nell'archivio")
    }

    /// Validates `Info.plist` metadata, optional bundle identifier equality, and `codesign --verify`.
    private static func validateStagedBundle(
        _ appURL: URL,
        expectedBundleIdentifier: String?
    ) throws {
        let infoPlistURL =
            appURL
            .appendingPathComponent("Contents", isDirectory: true)
            .appendingPathComponent("Info.plist", isDirectory: false)
        guard FileManager.default.fileExists(atPath: infoPlistURL.path),
            let plistData = try? Data(contentsOf: infoPlistURL),
            let plist = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any]
        else {
            throw AppUpdateError.invalidBundle("Info.plist mancante o corrotto")
        }

        if let expectedBundleIdentifier, !expectedBundleIdentifier.isEmpty {
            let actualID = plist["CFBundleIdentifier"] as? String
            guard actualID == expectedBundleIdentifier else {
                throw AppUpdateError.invalidBundle("Bundle identifier non corrispondente")
            }
        }

        guard let versionString = plist["CFBundleShortVersionString"] as? String,
            SemanticVersion(parsing: versionString) != nil
        else {
            throw AppUpdateError.invalidBundle("CFBundleShortVersionString mancante o non valido")
        }

        let codesign = try runProcess(
            executablePath: "/usr/bin/codesign",
            arguments: ["--verify", "--deep", "--strict", appURL.path]
        )
        guard codesign.exitCode == 0 else {
            throw AppUpdateError.invalidBundle(
                codesign.stderr.isEmpty ? "verifica firma digitale fallita" : codesign.stderr
            )
        }
    }

    private struct ProcessStatus: Sendable {
        let exitCode: Int32
        let stderr: String
    }

    /// Executes an external system utility with fixed argument arrays and drained stderr.
    private static func runProcess(executablePath: String, arguments: [String]) throws -> ProcessStatus {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        let stderrPipe = Pipe()
        process.standardError = stderrPipe

        try process.run()
        let stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let stderrText =
            String(data: stderrData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return ProcessStatus(exitCode: process.terminationStatus, stderr: stderrText)
    }
}
