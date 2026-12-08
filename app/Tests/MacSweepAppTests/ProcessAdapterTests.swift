import Foundation
import Testing

@testable import MacSweepKit

/// Drives the process-based adapters with small stand-in executables: no Docker, no network.
@Suite("ProcessAdapterTests")
struct ProcessAdapterTests {
    /// Writes an executable shell script and returns its path.
    private func standIn(_ body: String) throws -> String {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("stand-in-\(UUID().uuidString)")
        try "#!/bin/sh\n\(body)\n".write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
        return url.path
    }

    @Test("Docker: missing CLI, stopped daemon, usage report and every prune outcome")
    func docker() async throws {
        let absent = MacOSDockerProvider(locateBinary: { nil })
        #expect(await absent.inspectDiskUsage().availability == .cliNotInstalled)
        #expect(await absent.prune(kind: .buildCache).error == L10n.tr("docker.error.noCli"))

        let silentFailure = try standIn("exit 3")
        let down = MacOSDockerProvider(locateBinary: { silentFailure })
        #expect(
            await down.inspectDiskUsage().availability
                == .daemonNotRunning(detail: L10n.tr("docker.error.noResponse", "3")))
        #expect(await down.prune(kind: .unusedImages).error == L10n.tr("docker.error.command", "3"))

        let noisyFailure = try standIn("echo 'cannot connect' >&2; exit 1")
        let refused = MacOSDockerProvider(locateBinary: { noisyFailure })
        #expect(await refused.inspectDiskUsage().availability == .daemonNotRunning(detail: "cannot connect"))
        #expect(await refused.prune(kind: .unusedVolumes).error == "cannot connect")

        let healthy = try standIn(
            """
            case "$1 $2" in
              "system df") echo '{"Type":"Images","TotalCount":"2","Active":"1","Size":"2GB","Reclaimable":"1GB"}' ;;
              "network ls") printf 'bridge\\nhost\\nnone\\nmine\\n' ;;
              *) echo 'Total reclaimed space: 5MB' ;;
            esac
            """)
        let provider = MacOSDockerProvider(locateBinary: { healthy })
        let snapshot = await provider.inspectDiskUsage()
        #expect(snapshot.availability == .available(binaryPath: healthy))
        #expect(!snapshot.categories.isEmpty)
        for kind in DockerResourceKind.allCases {
            let result = await provider.prune(kind: kind)
            #expect(result.succeeded)
            #expect(result.reclaimedBytes == 5_000_000)
        }
    }

    @Test("speed test: parsed result, tool failure, bad output and missing tool")
    func speedTest() async throws {
        let good = try standIn(
            #"echo '{"dl_throughput":50000000,"ul_throughput":10000000,"base_rtt":12,"interface_name":"en0"}'"#)
        let result = try await MacOSNetworkQualitySpeedTestProvider(executablePath: good).runSpeedTest()
        #expect(result.downloadMbps == 50)
        #expect(result.uploadMbps == 10)

        for script in ["echo broken >&2; exit 1", "echo not-json"] {
            let path = try standIn(script)
            await #expect(throws: NetworkSpeedTestError.self) {
                try await MacOSNetworkQualitySpeedTestProvider(executablePath: path).runSpeedTest()
            }
        }
        await #expect(throws: NetworkSpeedTestError.self) {
            try await MacOSNetworkQualitySpeedTestProvider(executablePath: "/nonexistent").runSpeedTest()
        }
    }

    @Test("speed test stops when its task is cancelled")
    func speedTestCancellation() async throws {
        let slow = try standIn("exec /bin/sleep 5")
        let task = Task { try await MacOSNetworkQualitySpeedTestProvider(executablePath: slow).runSpeedTest() }
        try await Task.sleep(for: .milliseconds(300))
        task.cancel()
        await #expect(throws: (any Error).self) { try await task.value }
    }
}
