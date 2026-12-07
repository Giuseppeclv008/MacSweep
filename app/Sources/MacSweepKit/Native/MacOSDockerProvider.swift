import Foundation

/// Pure parsing utilities for `docker system df`, `docker network ls`, and `docker ... prune` CLI output.
public enum DockerOutputParser {
    private struct SystemDfRow: Decodable {
        let type: String
        let totalCount: FlexibleInt
        let active: FlexibleInt
        let size: String
        let reclaimable: String

        enum CodingKeys: String, CodingKey {
            case type = "Type"
            case totalCount = "TotalCount"
            case active = "Active"
            case size = "Size"
            case reclaimable = "Reclaimable"
        }
    }

    private struct FlexibleInt: Decodable {
        let value: Int

        /// Decodes an integer encoded either as a JSON number or numeric string.
        init(from decoder: any Decoder) throws {
            let container = try decoder.singleValueContainer()
            if let intValue = try? container.decode(Int.self) {
                self.value = intValue
                return
            }
            if let strValue = try? container.decode(String.self),
                let parsed = Int(strValue.trimmingCharacters(in: .whitespacesAndNewlines))
            {
                self.value = parsed
                return
            }
            self.value = 0
        }
    }

    /// Parses human-readable Docker byte strings such as `"1.42GB (85%)"` or `"256MiB"` into bytes.
    public static func parseByteSize(_ raw: String) -> UInt64 {
        let withoutPercent = raw.split(separator: "(", maxSplits: 1).first.map(String.init) ?? raw
        let cleaned = withoutPercent.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return 0 }

        var numberChars = ""
        var index = cleaned.startIndex
        while index < cleaned.endIndex {
            let ch = cleaned[index]
            if ch.isNumber || ch == "." || ch == "," {
                numberChars.append(ch == "," ? "." : ch)
                index = cleaned.index(after: index)
            } else {
                break
            }
        }

        guard !numberChars.isEmpty,
            let numericValue = Double(numberChars),
            numericValue.isFinite,
            numericValue >= 0
        else {
            return 0
        }

        let unit = cleaned[index...]
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()

        let multiplier: Double
        switch unit {
        case "", "b":
            multiplier = 1
        case "kb", "k":
            multiplier = 1_000
        case "kib":
            multiplier = 1_024
        case "mb", "m":
            multiplier = 1_000_000
        case "mib":
            multiplier = 1_048_576
        case "gb", "g":
            multiplier = 1_000_000_000
        case "gib":
            multiplier = 1_073_741_824
        case "tb", "t":
            multiplier = 1_000_000_000_000
        case "tib":
            multiplier = 1_099_511_627_776
        default:
            return 0
        }

        let product = (numericValue * multiplier).rounded()
        guard product.isFinite, product >= 0 else { return 0 }
        if product >= Double(UInt64.max) {
            return UInt64.max
        }
        return UInt64(product)
    }

    /// Parses `docker system df --format json` NDJSON/JSON output alongside custom network counts.
    public static func parseSystemDfOutput(
        _ raw: String,
        customNetworksCount: Int = 0
    ) -> [DockerCategoryUsage] {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let decoder = JSONDecoder()
        var decodedRows: [SystemDfRow] = []

        if trimmed.hasPrefix("["),
            let arrayData = trimmed.data(using: .utf8),
            let rows = try? decoder.decode([SystemDfRow].self, from: arrayData)
        {
            decodedRows = rows
        } else {
            for line in trimmed.split(whereSeparator: \.isNewline) {
                let candidate = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
                guard !candidate.isEmpty,
                    let lineData = candidate.data(using: .utf8),
                    let row = try? decoder.decode(SystemDfRow.self, from: lineData)
                else {
                    continue
                }
                decodedRows.append(row)
            }
        }

        var byKind: [DockerResourceKind: DockerCategoryUsage] = [:]
        for row in decodedRows {
            guard let kind = resourceKind(forSystemDfType: row.type) else { continue }
            byKind[kind] = DockerCategoryUsage(
                kind: kind,
                totalCount: row.totalCount.value,
                activeCount: row.active.value,
                totalBytes: parseByteSize(row.size),
                reclaimableBytes: parseByteSize(row.reclaimable)
            )
        }

        byKind[.unusedNetworks] = DockerCategoryUsage(
            kind: .unusedNetworks,
            totalCount: max(0, customNetworksCount),
            activeCount: 0,
            totalBytes: 0,
            reclaimableBytes: 0
        )

        return DockerResourceKind.allCases.map { kind in
            byKind[kind]
                ?? DockerCategoryUsage(
                    kind: kind,
                    totalCount: 0,
                    activeCount: 0,
                    totalBytes: 0,
                    reclaimableBytes: 0
                )
        }
    }

    /// Extracts `"Total reclaimed space: ..."` byte totals from `docker ... prune` standard output.
    public static func parseReclaimedBytes(from stdout: String) -> UInt64 {
        for line in stdout.split(whereSeparator: \.isNewline).reversed() {
            let text = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
            if let range = text.range(of: "total reclaimed space:", options: [.caseInsensitive]) {
                let valuePart = String(text[range.upperBound...])
                return parseByteSize(valuePart)
            }
        }
        return 0
    }

    /// Counts user-created Docker networks from `docker network ls --format {{.Name}}`, excluding built-ins.
    public static func parseCustomNetworkCount(from stdout: String) -> Int {
        let builtIn: Set<String> = ["bridge", "host", "none"]
        return
            stdout
            .split(whereSeparator: \.isNewline)
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !builtIn.contains($0) }
            .count
    }

    /// Returns `true` when Docker stderr text indicates the local daemon socket is unreachable or stopped.
    public static func isDaemonUnavailableError(_ stderr: String) -> Bool {
        let lower = stderr.lowercased()
        let indicators = [
            "cannot connect to the docker daemon",
            "failed to connect to the docker api",
            "is the docker daemon running",
            "connection refused",
            "docker.sock",
        ]
        return indicators.contains { lower.contains($0) }
    }

    /// Maps a Docker `Type` label from `docker system df` to the corresponding domain category.
    private static func resourceKind(forSystemDfType rawType: String) -> DockerResourceKind? {
        switch rawType.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "containers":
            return .stoppedContainers
        case "images":
            return .unusedImages
        case "build cache":
            return .buildCache
        case "local volumes", "volumes":
            return .unusedVolumes
        default:
            return nil
        }
    }
}

/// Production `DockerCleanupProvider` invoking the local Docker CLI directly without shell interpolation.
public struct MacOSDockerProvider: DockerCleanupProvider, Sendable {
    private struct ProcessExecutionResult: Sendable {
        let exitCode: Int32
        let stdout: String
        let stderr: String
    }

    public init() {}

    /// Locates an executable `docker` binary in standard macOS Docker Desktop, Homebrew, OrbStack, or Rancher paths.
    public static func resolveDockerBinary(
        fileManager: FileManager = .default,
        homeDirectory: String = NSHomeDirectory()
    ) -> String? {
        let candidates = [
            "/usr/local/bin/docker",
            "/opt/homebrew/bin/docker",
            "/Applications/Docker.app/Contents/Resources/bin/docker",
            "\(homeDirectory)/.orbstack/bin/docker",
            "\(homeDirectory)/.rd/bin/docker",
        ]
        return candidates.first { fileManager.isExecutableFile(atPath: $0) }
    }

    /// Inspects local Docker CLI/daemon state and reclaimable storage usage via `docker system df --format json`.
    public func inspectDiskUsage() async -> DockerDiskUsageSnapshot {
        guard let binaryPath = Self.resolveDockerBinary() else {
            return DockerDiskUsageSnapshot(availability: .cliNotInstalled, categories: [])
        }

        let dfResult = await Self.runProcess(
            executablePath: binaryPath,
            arguments: ["system", "df", "--format", "json"]
        )

        if dfResult.exitCode != 0 {
            let trimmedError = dfResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            let detail =
                trimmedError.isEmpty
                ? "Il demone Docker non ha risposto (codice \(dfResult.exitCode))."
                : trimmedError
            return DockerDiskUsageSnapshot(
                availability: .daemonNotRunning(detail: detail),
                categories: []
            )
        }

        let networkResult = await Self.runProcess(
            executablePath: binaryPath,
            arguments: ["network", "ls", "--format", "{{.Name}}"]
        )
        let customNetworksCount =
            networkResult.exitCode == 0
            ? DockerOutputParser.parseCustomNetworkCount(from: networkResult.stdout)
            : 0

        let categories = DockerOutputParser.parseSystemDfOutput(
            dfResult.stdout,
            customNetworksCount: customNetworksCount
        )
        return DockerDiskUsageSnapshot(
            availability: .available(binaryPath: binaryPath),
            categories: categories
        )
    }

    /// Executes the non-interactive prune command for `kind` and returns reclaimed byte counts and status.
    public func prune(kind: DockerResourceKind) async -> DockerPruneItemResult {
        guard let binaryPath = Self.resolveDockerBinary() else {
            return DockerPruneItemResult(
                kind: kind,
                succeeded: false,
                reclaimedBytes: 0,
                error: "Docker CLI non trovata."
            )
        }

        let result = await Self.runProcess(
            executablePath: binaryPath,
            arguments: Self.pruneArguments(for: kind)
        )

        guard result.exitCode == 0 else {
            let trimmedError = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            let message =
                trimmedError.isEmpty
                ? "Comando Docker terminato con errore (\(result.exitCode))."
                : trimmedError
            return DockerPruneItemResult(
                kind: kind,
                succeeded: false,
                reclaimedBytes: 0,
                error: message
            )
        }

        let reclaimed = DockerOutputParser.parseReclaimedBytes(from: result.stdout)
        let trimmedStdout = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return DockerPruneItemResult(
            kind: kind,
            succeeded: true,
            reclaimedBytes: reclaimed,
            detail: trimmedStdout.isEmpty ? nil : trimmedStdout
        )
    }

    /// Returns fixed CLI argument arrays for pruning each supported Docker resource kind.
    private static func pruneArguments(for kind: DockerResourceKind) -> [String] {
        switch kind {
        case .stoppedContainers:
            return ["container", "prune", "-f"]
        case .unusedImages:
            return ["image", "prune", "-a", "-f"]
        case .buildCache:
            return ["builder", "prune", "-a", "-f"]
        case .unusedNetworks:
            return ["network", "prune", "-f"]
        case .unusedVolumes:
            return ["volume", "prune", "-f"]
        }
    }

    /// Executes `executablePath` off the main thread while concurrently draining stdout and stderr pipes.
    private static func runProcess(
        executablePath: String,
        arguments: [String]
    ) async -> ProcessExecutionResult {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: executablePath)
                process.arguments = arguments

                let stdoutPipe = Pipe()
                let stderrPipe = Pipe()
                process.standardOutput = stdoutPipe
                process.standardError = stderrPipe

                do {
                    try process.run()
                } catch {
                    continuation.resume(
                        returning: ProcessExecutionResult(
                            exitCode: -1,
                            stdout: "",
                            stderr: error.localizedDescription
                        )
                    )
                    return
                }

                let group = DispatchGroup()
                let dataBox = PipeOutputBox()

                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    dataBox.setStdout(stdoutPipe.fileHandleForReading.readDataToEndOfFile())
                    group.leave()
                }

                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    dataBox.setStderr(stderrPipe.fileHandleForReading.readDataToEndOfFile())
                    group.leave()
                }

                process.waitUntilExit()
                group.wait()

                let stdoutText = String(data: dataBox.stdout, encoding: .utf8) ?? ""
                let stderrText = String(data: dataBox.stderr, encoding: .utf8) ?? ""
                continuation.resume(
                    returning: ProcessExecutionResult(
                        exitCode: process.terminationStatus,
                        stdout: stdoutText,
                        stderr: stderrText
                    )
                )
            }
        }
    }
}

/// Thread-safe accumulator collecting stdout and stderr pipe buffers across GCD queues.
private final class PipeOutputBox: @unchecked Sendable {
    private let lock = NSLock()
    private var _stdout = Data()
    private var _stderr = Data()

    /// Stores captured standard output bytes.
    func setStdout(_ data: Data) {
        lock.lock()
        _stdout = data
        lock.unlock()
    }

    /// Stores captured standard error bytes.
    func setStderr(_ data: Data) {
        lock.lock()
        _stderr = data
        lock.unlock()
    }

    /// Returns captured standard output bytes safely.
    var stdout: Data {
        lock.lock()
        defer { lock.unlock() }
        return _stdout
    }

    /// Returns captured standard error bytes safely.
    var stderr: Data {
        lock.lock()
        defer { lock.unlock() }
        return _stderr
    }
}
