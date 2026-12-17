import Foundation

/// Pure parsing utilities for `brew cleanup --dry-run` and `brew cleanup -s` CLI output.
public enum HomebrewOutputParser {
    /// Parsed candidate paths and estimated/reclaimed byte total from Homebrew cleanup output.
    public struct ParsedCleanupOutput: Sendable, Equatable {
        public let bytes: UInt64
        public let paths: [String]

        /// Creates a parsed Homebrew cleanup summary.
        public init(bytes: UInt64, paths: [String]) {
            self.bytes = bytes
            self.paths = paths
        }
    }

    /// Parses removable paths and total/estimated byte counts from `brew cleanup` stdout.
    public static func parseCleanupOutput(_ stdout: String) -> ParsedCleanupOutput {
        var paths: [String] = []
        var perItemBytes: UInt64 = 0
        var summaryBytes: UInt64 = 0

        for rawLine in stdout.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }

            if let entry = stripRemovalPrefix(from: line) {
                let (cleanPath, itemBytes) = splitTrailingSizeAnnotation(entry)
                if !cleanPath.isEmpty {
                    paths.append(cleanPath)
                }
                perItemBytes = perItemBytes &+ itemBytes
                continue
            }

            if let parsedSummary = parseSummaryFreeBytes(from: line) {
                summaryBytes = parsedSummary
            }
        }

        return ParsedCleanupOutput(
            bytes: summaryBytes > 0 ? summaryBytes : perItemBytes,
            paths: paths
        )
    }

    /// Removes `"Would remove: "` or `"Removing: "` prefixes from a Homebrew cleanup line.
    private static func stripRemovalPrefix(from line: String) -> String? {
        for prefix in ["Would remove: ", "Removing: "] {
            if line.hasPrefix(prefix) {
                return String(line.dropFirst(prefix.count))
                    .trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return nil
    }

    /// Extracts an optional trailing `(<size>)` annotation from a candidate path line.
    private static func splitTrailingSizeAnnotation(_ entry: String) -> (String, UInt64) {
        guard entry.hasSuffix(")"), let openParen = entry.lastIndex(of: "(") else {
            return (entry, 0)
        }
        let sizeStart = entry.index(after: openParen)
        let sizeEnd = entry.index(before: entry.endIndex)
        guard sizeStart < sizeEnd else {
            return (entry, 0)
        }

        let sizeText = String(entry[sizeStart..<sizeEnd])
        let parsedSize = DockerOutputParser.parseByteSize(sizeText)
        guard parsedSize > 0 else {
            return (entry, 0)
        }

        let pathPart = String(entry[..<openParen]).trimmingCharacters(in: .whitespacesAndNewlines)
        return (pathPart, parsedSize)
    }

    /// Parses Homebrew's `"would free approximately <size>"` / `"freed approximately <size>"` summary line.
    private static func parseSummaryFreeBytes(from line: String) -> UInt64? {
        let lower = line.lowercased()
        let markers = [
            "would free approximately ",
            "freed approximately ",
        ]
        for marker in markers {
            guard let range = lower.range(of: marker) else { continue }
            let remainder = String(line[range.upperBound...])
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let token =
                remainder
                .split(whereSeparator: \.isWhitespace)
                .first
                .map { String($0).trimmingCharacters(in: CharacterSet(charactersIn: ".!,")) }
                ?? ""
            let parsed = DockerOutputParser.parseByteSize(token)
            if parsed > 0 {
                return parsed
            }
        }
        return nil
    }
}

/// Production `HomebrewCleanupProvider` invoking `brew cleanup` directly without shell interpolation.
public struct MacOSHomebrewProvider: HomebrewCleanupProvider, Sendable {
    private let locateBinary: @Sendable () -> String?

    /// Creates a provider using `locateBinary` (override in unit tests to inject a stand-in executable).
    public init(
        locateBinary: @escaping @Sendable () -> String? = {
            MacOSHomebrewProvider.resolveHomebrewBinary()
        }
    ) {
        self.locateBinary = locateBinary
    }

    /// Locates an executable `brew` binary in standard Apple Silicon or Intel Homebrew prefixes.
    public static func resolveHomebrewBinary(fileManager: FileManager = .default) -> String? {
        let candidates = [
            "/opt/homebrew/bin/brew",
            "/usr/local/bin/brew",
        ]
        return candidates.first { fileManager.isExecutableFile(atPath: $0) }
    }

    /// Previews reclaimable Homebrew caches and stale downloads using `brew cleanup --dry-run`.
    public func previewCleanup() async -> HomebrewCleanupPreview {
        guard let binaryPath = locateBinary() else {
            return HomebrewCleanupPreview(
                availability: .notInstalled,
                reclaimableBytes: 0,
                removablePaths: [],
                detail: L10n.tr("homebrew.error.noCli")
            )
        }

        let result = await MacOSDockerProvider.runProcess(
            executablePath: binaryPath,
            arguments: ["cleanup", "--dry-run"]
        )
        guard result.exitCode == 0 else {
            let trimmedError = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            let detail =
                trimmedError.isEmpty
                ? L10n.tr("homebrew.error.command", "\(result.exitCode)")
                : trimmedError
            return HomebrewCleanupPreview(
                availability: .available(binaryPath: binaryPath),
                reclaimableBytes: 0,
                removablePaths: [],
                detail: detail
            )
        }

        let parsed = HomebrewOutputParser.parseCleanupOutput(result.stdout)
        let trimmedStdout = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return HomebrewCleanupPreview(
            availability: .available(binaryPath: binaryPath),
            reclaimableBytes: parsed.bytes,
            removablePaths: parsed.paths,
            detail: trimmedStdout.isEmpty ? nil : trimmedStdout
        )
    }

    /// Executes `brew cleanup -s` to reclaim stale Homebrew downloads and caches.
    public func runCleanup() async -> HomebrewCleanupResult {
        guard let binaryPath = locateBinary() else {
            return HomebrewCleanupResult(
                succeeded: false,
                reclaimedBytes: 0,
                error: L10n.tr("homebrew.error.noCli")
            )
        }

        let result = await MacOSDockerProvider.runProcess(
            executablePath: binaryPath,
            arguments: ["cleanup", "-s"]
        )
        guard result.exitCode == 0 else {
            let trimmedError = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            let error =
                trimmedError.isEmpty
                ? L10n.tr("homebrew.error.command", "\(result.exitCode)")
                : trimmedError
            return HomebrewCleanupResult(
                succeeded: false,
                reclaimedBytes: 0,
                error: error
            )
        }

        let parsed = HomebrewOutputParser.parseCleanupOutput(result.stdout)
        let trimmedStdout = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return HomebrewCleanupResult(
            succeeded: true,
            reclaimedBytes: parsed.bytes,
            detail: trimmedStdout.isEmpty ? nil : trimmedStdout
        )
    }
}
