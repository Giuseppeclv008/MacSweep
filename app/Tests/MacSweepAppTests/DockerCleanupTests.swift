import AppKit
import Foundation
import SwiftUI
import Testing

@testable import MacSweepKit

@Suite("DockerCleanupTests")
@MainActor
struct DockerCleanupTests {
    @Test("DockerOutputParser parses SI and IEC byte sizes, percentages, and invalid strings cleanly")
    func testParseByteSize() {
        #expect(DockerOutputParser.parseByteSize("0B") == 0)
        #expect(DockerOutputParser.parseByteSize("512B") == 512)
        #expect(DockerOutputParser.parseByteSize("12.5kB") == 12_500)
        #expect(DockerOutputParser.parseByteSize("10KiB") == 10_240)
        #expect(DockerOutputParser.parseByteSize("150MiB") == 157_286_400)
        #expect(DockerOutputParser.parseByteSize("1.42GB (85%)") == 1_420_000_000)
        #expect(DockerOutputParser.parseByteSize("2GiB") == 2_147_483_648)
        #expect(DockerOutputParser.parseByteSize("invalid") == 0)
        #expect(DockerOutputParser.parseByteSize("") == 0)
    }

    @Test("DockerOutputParser decodes system df NDJSON and custom network counts in stable category order")
    func testParseSystemDfAndNetworkOutput() {
        let ndjson = """
            {"Active":"1","Reclaimable":"1.5GB (75%)","Size":"2GB","TotalCount":"4","Type":"Images"}
            {"Active":"2","Reclaimable":"300MB (100%)","Size":"300MB","TotalCount":"5","Type":"Containers"}
            {"Active":0,"Reclaimable":"450MB (100%)","Size":"450MB","TotalCount":2,"Type":"Local Volumes"}
            {"Active":"0","Reclaimable":"820MB","Size":"820MB","TotalCount":"14","Type":"Build Cache"}
            """
        let netStdout = """
            bridge
            host
            none
            my_app_net
            dev_backend
            """

        let customCount = DockerOutputParser.parseCustomNetworkCount(from: netStdout)
        #expect(customCount == 2)

        let categories = DockerOutputParser.parseSystemDfOutput(ndjson, customNetworksCount: customCount)
        #expect(categories.map(\.kind) == DockerResourceKind.allCases)

        let containers = categories.first { $0.kind == .stoppedContainers }
        #expect(containers?.totalCount == 5)
        #expect(containers?.activeCount == 2)
        #expect(containers?.reclaimableCount == 3)
        #expect(containers?.reclaimableBytes == 300_000_000)

        let images = categories.first { $0.kind == .unusedImages }
        #expect(images?.reclaimableBytes == 1_500_000_000)

        let cache = categories.first { $0.kind == .buildCache }
        #expect(cache?.totalCount == 14)
        #expect(cache?.reclaimableBytes == 820_000_000)

        let networks = categories.first { $0.kind == .unusedNetworks }
        #expect(networks?.totalCount == 2)

        let volumes = categories.first { $0.kind == .unusedVolumes }
        #expect(volumes?.totalCount == 2)
        #expect(volumes?.reclaimableBytes == 450_000_000)

        #expect(
            DockerOutputParser.parseReclaimedBytes(from: "Deleted Containers:\nabc\n\nTotal reclaimed space: 1.25GB\n")
                == 1_250_000_000)
        #expect(
            DockerOutputParser.isDaemonUnavailableError(
                "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"))
        #expect(!DockerOutputParser.isDaemonUnavailableError("permission denied on flag"))
    }

    @Test("DockerCleanupStore surfaces unavailability states and excludes volumes from default selection")
    func testStoreRefreshStatesAndSafeDefaults() async {
        let provider = StubDockerCleanupProvider(
            snapshots: [
                DockerDiskUsageSnapshot(availability: .cliNotInstalled, categories: []),
                DockerDiskUsageSnapshot(availability: .daemonNotRunning(detail: "docker.sock missing"), categories: []),
                Self.sampleAvailableSnapshot(),
            ]
        )
        let auth = DockerMockLocalAuthenticator(results: [true])
        let store = DockerCleanupStore(provider: provider, authenticator: auth)

        #expect(!store.isSelected(.unusedVolumes))
        #expect(store.isSelected(.stoppedContainers))
        #expect(store.isSelected(.unusedImages))
        #expect(store.isSelected(.buildCache))
        #expect(store.isSelected(.unusedNetworks))
        #expect(!store.hasSelectedVolumes)

        await store.refresh()
        #expect(store.snapshot?.availability == .cliNotInstalled)
        #expect(!store.isDockerAvailable)

        await store.refresh()
        #expect(store.snapshot?.availability == .daemonNotRunning(detail: "docker.sock missing"))
        #expect(!store.isDockerAvailable)

        await store.refresh()
        #expect(store.isDockerAvailable)
        #expect(store.selectedReclaimableBytes == 2_620_000_000)

        store.setSelected(.unusedVolumes, isSelected: true)
        #expect(store.hasSelectedVolumes)
        #expect(store.selectedReclaimableBytes == 3_070_000_000)

        store.selectRecommended()
        #expect(!store.hasSelectedVolumes)
    }

    @Test("DockerCleanupStore blocks prune when LocalAuthenticator denies and prunes with refresh on approval")
    func testPruneAuthGatingAndExecution() async {
        let provider = StubDockerCleanupProvider(
            snapshots: [
                Self.sampleAvailableSnapshot(),
                DockerDiskUsageSnapshot(
                    availability: .available(binaryPath: "/usr/local/bin/docker"),
                    categories: [
                        DockerCategoryUsage(
                            kind: .stoppedContainers, totalCount: 0, activeCount: 0, totalBytes: 0, reclaimableBytes: 0),
                        DockerCategoryUsage(
                            kind: .unusedImages, totalCount: 1, activeCount: 1, totalBytes: 500_000_000,
                            reclaimableBytes: 0),
                        DockerCategoryUsage(
                            kind: .buildCache, totalCount: 0, activeCount: 0, totalBytes: 0, reclaimableBytes: 0),
                        DockerCategoryUsage(
                            kind: .unusedNetworks, totalCount: 0, activeCount: 0, totalBytes: 0, reclaimableBytes: 0),
                        DockerCategoryUsage(
                            kind: .unusedVolumes, totalCount: 1, activeCount: 0, totalBytes: 450_000_000,
                            reclaimableBytes: 450_000_000),
                    ]
                ),
            ],
            pruneResults: [
                .stoppedContainers: DockerPruneItemResult(
                    kind: .stoppedContainers, succeeded: true, reclaimedBytes: 300_000_000),
                .unusedImages: DockerPruneItemResult(
                    kind: .unusedImages, succeeded: true, reclaimedBytes: 1_500_000_000),
                .buildCache: DockerPruneItemResult(
                    kind: .buildCache, succeeded: false, reclaimedBytes: 0, error: "cache locked"),
                .unusedNetworks: DockerPruneItemResult(kind: .unusedNetworks, succeeded: true, reclaimedBytes: 0),
            ]
        )
        let auth = DockerMockLocalAuthenticator(results: [false, true])
        let store = DockerCleanupStore(provider: provider, authenticator: auth)

        await store.refresh()
        await store.pruneSelected()

        #expect(await auth.recordedReasons.count == 1)
        #expect(await provider.prunedKinds.isEmpty)
        #expect(store.errorMessage != nil)
        #expect(store.lastReport == nil)

        await store.pruneSelected()
        #expect(await auth.recordedReasons.count == 2)
        #expect(await provider.prunedKinds == [.stoppedContainers, .unusedImages, .buildCache, .unusedNetworks])
        #expect(store.lastReport?.succeededCount == 3)
        #expect(store.lastReport?.failedCount == 1)
        #expect(store.lastReport?.reclaimedBytes == 1_800_000_000)
        #expect(store.snapshot?.totalReclaimableBytes == 450_000_000)
    }

    @Test("Concurrent pruneSelected calls do not stack LocalAuthenticator prompts or prune invocations")
    func testConcurrentPruneDoesNotStackAuth() async throws {
        let provider = StubDockerCleanupProvider(snapshots: [Self.sampleAvailableSnapshot()])
        let auth = SuspendingDockerAuthenticator()
        let store = DockerCleanupStore(provider: provider, authenticator: auth)

        await store.refresh()
        let firstTask = Task { await store.pruneSelected() }

        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(5)
        while clock.now < deadline, !(await auth.isSuspended) {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(await auth.isSuspended)

        let secondTask = Task { await store.pruneSelected() }
        await secondTask.value
        #expect(await auth.recordedReasons.count == 1)
        #expect(await provider.prunedKinds.isEmpty)

        await auth.resume(returning: true)
        await firstTask.value
        #expect(await provider.prunedKinds.count == 4)
    }

    @Test("Expert mode MainWindowView renders DockerCleanupView cleanly across availability states")
    func testExpertModeDockerViewRendersCleanly() async throws {
        let suiteName = "local.macsweep.docker.ui.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let settingsStore = AppSettingsStore(userDefaults: defaults)
        settingsStore.mode = .expert

        let engine = StubDockerEngineClient()
        let workspace = StubDockerWorkspaceActions()
        let smartScanStore = SmartScanStore(
            engine: engine, authenticator: DockerMockLocalAuthenticator(results: [true]))
        let provider = StubDockerCleanupProvider(
            snapshots: [
                Self.sampleAvailableSnapshot(),
                DockerDiskUsageSnapshot(
                    availability: .daemonNotRunning(detail: "Docker Desktop chiuso"), categories: []),
                DockerDiskUsageSnapshot(availability: .cliNotInstalled, categories: []),
            ]
        )
        let dockerStore = DockerCleanupStore(
            provider: provider,
            authenticator: DockerMockLocalAuthenticator(results: [true])
        )

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("macsweep-docker-ui-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let window = MainWindowView(
            smartScanStore: smartScanStore,
            workspaceActions: workspace,
            settingsStore: settingsStore,
            dockerStore: dockerStore,
            initialTab: .docker,
            onWindowAppear: {},
            onWindowDisappear: {},
            onOpenLog: { _ in },
            onCopyText: { _ in }
        )

        await dockerStore.refresh()
        try renderDockerViewPNG(
            window, size: CGSize(width: 920, height: 660),
            outputURL: tmpDir.appendingPathComponent("docker-available.png"))
        await Task.yield()

        await dockerStore.refresh()
        try renderDockerViewPNG(
            window, size: CGSize(width: 920, height: 660),
            outputURL: tmpDir.appendingPathComponent("docker-daemon-down.png"))
        await Task.yield()

        await dockerStore.refresh()
        try renderDockerViewPNG(
            window, size: CGSize(width: 920, height: 660),
            outputURL: tmpDir.appendingPathComponent("docker-missing.png"))
        await Task.yield()

        settingsStore.mode = .simple
        try renderDockerViewPNG(
            window, size: CGSize(width: 920, height: 660), outputURL: tmpDir.appendingPathComponent("simple-mode.png"))
        await Task.yield()

        #expect(FileManager.default.fileExists(atPath: tmpDir.appendingPathComponent("docker-available.png").path))
        #expect(FileManager.default.fileExists(atPath: tmpDir.appendingPathComponent("docker-daemon-down.png").path))
        #expect(FileManager.default.fileExists(atPath: tmpDir.appendingPathComponent("docker-missing.png").path))
        #expect(FileManager.default.fileExists(atPath: tmpDir.appendingPathComponent("simple-mode.png").path))
    }

    private static func sampleAvailableSnapshot() -> DockerDiskUsageSnapshot {
        DockerDiskUsageSnapshot(
            availability: .available(binaryPath: "/usr/local/bin/docker"),
            categories: [
                DockerCategoryUsage(
                    kind: .stoppedContainers, totalCount: 5, activeCount: 2, totalBytes: 300_000_000,
                    reclaimableBytes: 300_000_000),
                DockerCategoryUsage(
                    kind: .unusedImages, totalCount: 4, activeCount: 1, totalBytes: 2_000_000_000,
                    reclaimableBytes: 1_500_000_000),
                DockerCategoryUsage(
                    kind: .buildCache, totalCount: 14, activeCount: 0, totalBytes: 820_000_000,
                    reclaimableBytes: 820_000_000),
                DockerCategoryUsage(
                    kind: .unusedNetworks, totalCount: 2, activeCount: 0, totalBytes: 0, reclaimableBytes: 0),
                DockerCategoryUsage(
                    kind: .unusedVolumes, totalCount: 2, activeCount: 0, totalBytes: 450_000_000,
                    reclaimableBytes: 450_000_000),
            ]
        )
    }
}

private actor StubDockerCleanupProvider: DockerCleanupProvider {
    private var snapshots: [DockerDiskUsageSnapshot]
    private var pruneResults: [DockerResourceKind: DockerPruneItemResult]
    private(set) var prunedKinds: [DockerResourceKind] = []

    init(
        snapshots: [DockerDiskUsageSnapshot],
        pruneResults: [DockerResourceKind: DockerPruneItemResult] = [:]
    ) {
        self.snapshots = snapshots
        self.pruneResults = pruneResults
    }

    func inspectDiskUsage() async -> DockerDiskUsageSnapshot {
        if snapshots.count > 1 {
            return snapshots.removeFirst()
        }
        return snapshots.first ?? DockerDiskUsageSnapshot(availability: .cliNotInstalled, categories: [])
    }

    func prune(kind: DockerResourceKind) async -> DockerPruneItemResult {
        prunedKinds.append(kind)
        return pruneResults[kind]
            ?? DockerPruneItemResult(kind: kind, succeeded: true, reclaimedBytes: 100_000_000)
    }
}

private actor DockerMockLocalAuthenticator: LocalAuthenticator {
    private var results: [Bool]
    private(set) var recordedReasons: [String] = []

    init(results: [Bool]) {
        self.results = results
    }

    func authenticate(reason: String) async -> Bool {
        recordedReasons.append(reason)
        if results.isEmpty {
            return false
        }
        return results.removeFirst()
    }
}

private actor SuspendingDockerAuthenticator: LocalAuthenticator {
    private var continuation: CheckedContinuation<Bool, Never>?
    private(set) var recordedReasons: [String] = []
    private(set) var isSuspended = false

    func authenticate(reason: String) async -> Bool {
        recordedReasons.append(reason)
        isSuspended = true
        return await withCheckedContinuation { continuation in
            self.continuation = continuation
        }
    }

    func resume(returning value: Bool) {
        isSuspended = false
        let cont = continuation
        continuation = nil
        cont?.resume(returning: value)
    }
}

private actor StubDockerEngineClient: CoreEngineClient {
    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        TelemetrySnapshot(
            timestampMs: 1_765_000_000_000,
            cpu: CpuMetrics(totalPct: 12.0, userPct: 8.0, systemPct: 4.0, temperatureC: 45.0, tempSensorCount: 4),
            memory: MemoryMetrics(
                totalBytes: 16_000_000_000, availableBytes: 8_000_000_000, activeBytes: 4_000_000_000,
                wiredBytes: 2_000_000_000, compressedBytes: 1_000_000_000, swapUsedBytes: 0, swapTotalBytes: 0,
                pressure: .normal),
            storage: StorageMetrics(
                totalBytes: 500_000_000_000, freeBytes: 200_000_000_000, availableBytes: 200_000_000_000),
            battery: nil,
            network: NetworkMetrics(primaryInterface: "en0", rxBytesPerSec: 1024, txBytesPerSec: 512),
            usbDevices: [],
            externalVolumes: []
        )
    }

    func smartScanStart(options: ScanOptions?) async throws -> UInt64 { 1 }

    func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse {
        ScanPollResponse(
            scanId: scanId, status: .completed, phase: "Completed", itemsScanned: 0, bytesFound: 0,
            permissionDeniedCount: 0, junkGroups: [], securityFindings: [], warnings: [])
    }

    func smartScanCancel(scanId: UInt64) async -> Bool { true }
    func smartScanDrop(scanId: UInt64) async {}
    func cleanExecute(request: CleanRequest) async throws -> CleanReport {
        CleanReport(dryRun: request.dryRun, succeededCount: 0, failedCount: 0, bytesFreed: 0, logPath: "", results: [])
    }
    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        DisableAgentReport(plistPath: plistPath, bootedOut: false, movedToTrash: false, logPath: "")
    }
    func scanLoginItems() async throws -> [SecurityFinding] { [] }
    func checkFDA() async -> Bool { true }
}

private struct StubDockerWorkspaceActions: WorkspaceActionsProvider {
    func revealInFinder(path: String) {}
    func ejectVolume(mountPath: String) throws {}
    func openFullDiskAccessSettings() {}
    func openURL(_ url: URL) {}
}

@MainActor
private func renderDockerViewPNG<V: View>(_ view: V, size: CGSize, outputURL: URL) throws {
    let wrapped = ZStack {
        Color(nsColor: .windowBackgroundColor)
        view
    }
    .frame(width: size.width, height: size.height)
    .preferredColorScheme(.dark)

    let rect = NSRect(origin: .zero, size: size)
    let window = NSWindow(
        contentRect: rect,
        styleMask: [.borderless],
        backing: .buffered,
        defer: false
    )
    window.appearance = NSAppearance(named: .darkAqua)
    window.backgroundColor = .windowBackgroundColor
    window.isOpaque = true

    let hosting = NSHostingView(rootView: wrapped)
    hosting.frame = rect
    hosting.appearance = NSAppearance(named: .darkAqua)
    window.contentView = hosting

    hosting.layoutSubtreeIfNeeded()
    RunLoop.main.run(until: Date().addingTimeInterval(0.05))
    hosting.layoutSubtreeIfNeeded()

    let scale = 2
    guard
        let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: Int(size.width) * scale,
            pixelsHigh: Int(size.height) * scale,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )
    else {
        throw NSError(domain: "DockerScreenshot", code: 1)
    }
    rep.size = size
    hosting.cacheDisplay(in: rect, to: rep)

    guard let pngData = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "DockerScreenshot", code: 2)
    }
    try pngData.write(to: outputURL)
    window.orderOut(nil)
}
