import Foundation
import SwiftUI
import Testing

@testable import MacSweepKit

@Suite("DuplicateScanTests")
@MainActor
struct DuplicateScanTests {
    @Test("startScan polls Running -> Completed, auto-selects Remove entries, and drops scan handle")
    func testScanLifecycleAndRecommendedSelection() async {
        let engine = StubDuplicateEngine()
        let auth = StubDuplicateAuthenticator(results: [])
        let group = Self.sampleGroup(
            id: "grp-1",
            size: 2_097_152,
            files: [
                Self.sampleFile(
                    id: "f-keep",
                    path: "/Users/test/Documents/report.pdf",
                    name: "report.pdf",
                    folder: "~/Documents",
                    size: 2_097_152,
                    recommendation: .keep,
                    reason: .oldestOriginal
                ),
                Self.sampleFile(
                    id: "f-remove",
                    path: "/Users/test/Downloads/report (1).pdf",
                    name: "report (1).pdf",
                    folder: "~/Downloads",
                    size: 2_097_152,
                    recommendation: .remove,
                    reason: .copyNamePattern
                ),
            ]
        )

        await engine.setPollSequence([
            DuplicateScanPollResponse(
                scanId: 77,
                status: .running,
                phase: "PartialHash",
                filesScanned: 42,
                groupsFound: 0,
                reclaimableBytes: 0,
                permissionDeniedCount: 1,
                groups: [],
                warnings: []
            ),
            DuplicateScanPollResponse(
                scanId: 77,
                status: .completed,
                phase: "Completed",
                filesScanned: 120,
                groupsFound: 1,
                reclaimableBytes: 2_097_152,
                permissionDeniedCount: 2,
                groups: [group],
                warnings: []
            ),
        ])
        await engine.setNextScanId(77)

        let store = DuplicateScanStore(engine: engine, authenticator: auth, pollIntervalNanoseconds: 1_000_000)
        store.selectedMinSize = .mb1
        await store.startScan()

        #expect(store.phase == .scanned)
        #expect(store.filesScanned == 120)
        #expect(store.permissionDeniedCount == 2)
        #expect(store.groups == [group])
        #expect(store.selectedFileIDs == ["f-remove"])
        #expect(!store.selectedFileIDs.contains("f-keep"))
        #expect(store.selectedBytes == 2_097_152)
        #expect(store.totalReclaimableBytes == 2_097_152)
        #expect(store.groupsWithAllFilesSelected.isEmpty)

        let startedOptions = await engine.startedOptions
        #expect(startedOptions.count == 1)
        #expect(startedOptions[0]?.minFileBytes == DuplicateMinSizePreset.mb1.rawValue)
        #expect(startedOptions[0]?.roots == DuplicateScanStore.availableRoots)
        #expect(await engine.droppedScanIDs == [77])
    }

    @Test("cancelScan stops an active scan, resets to idle, and drops scan handle")
    func testCancelScan() async throws {
        let engine = StubDuplicateEngine()
        let auth = StubDuplicateAuthenticator(results: [])
        await engine.setNextScanId(88)
        await engine.setAutoCancelAfterCancelCall(true)
        await engine.setPollSequence([
            DuplicateScanPollResponse(
                scanId: 88,
                status: .running,
                phase: "Collecting",
                filesScanned: 15,
                groupsFound: 0,
                reclaimableBytes: 0,
                permissionDeniedCount: 0,
                groups: [],
                warnings: []
            )
        ])

        let store = DuplicateScanStore(engine: engine, authenticator: auth, pollIntervalNanoseconds: 5_000_000)
        let task = Task { await store.startScan() }

        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(5)
        while clock.now < deadline, await engine.pollCount(for: 88) == 0 {
            try await Task.sleep(for: .milliseconds(2))
        }
        #expect(store.phase == .scanning)

        await store.cancelScan()
        await task.value

        #expect(store.phase == .idle)
        #expect(await engine.cancelledScanIDs == [88])
        #expect(await engine.droppedScanIDs == [88])
    }

    @Test("toggleRoot keeps at least one root, and selection helpers detect all-selected groups")
    func testRootTogglingAndSelectionSafety() async {
        let engine = StubDuplicateEngine()
        let auth = StubDuplicateAuthenticator(results: [])
        let group = Self.sampleGroup(
            id: "grp-warn",
            size: 500_000,
            files: [
                Self.sampleFile(
                    id: "k1",
                    path: "/Users/test/Documents/photo.jpg",
                    name: "photo.jpg",
                    folder: "~/Documents",
                    size: 500_000,
                    recommendation: .keep,
                    reason: .preferredFolder
                ),
                Self.sampleFile(
                    id: "r1",
                    path: "/Users/test/Downloads/photo copy.jpg",
                    name: "photo copy.jpg",
                    folder: "~/Downloads",
                    size: 500_000,
                    recommendation: .remove,
                    reason: .downloadsCopy
                ),
            ]
        )
        await engine.setPollSequence([
            DuplicateScanPollResponse(
                scanId: 1,
                status: .completed,
                phase: "Completed",
                filesScanned: 20,
                groupsFound: 1,
                reclaimableBytes: 500_000,
                permissionDeniedCount: 0,
                groups: [group],
                warnings: []
            )
        ])

        let store = DuplicateScanStore(engine: engine, authenticator: auth, pollIntervalNanoseconds: 1_000_000)

        for root in DuplicateScanStore.availableRoots {
            store.toggleRoot(root)
        }
        #expect(store.selectedRoots.count == 1)
        #expect(store.selectedRoots == ["Music"])

        store.toggleRoot("UnknownFolder")
        #expect(store.selectedRoots == ["Music"])

        store.toggleRoot("Downloads")
        #expect(store.selectedRoots == ["Music", "Downloads"])

        await store.startScan()
        #expect(store.selectedFileIDs == ["r1"])
        #expect(store.groupsWithAllFilesSelected.isEmpty)

        store.toggleSelection(fileID: "k1")
        #expect(store.groupsWithAllFilesSelected == ["grp-warn"])

        store.deselectAll()
        #expect(store.selectedFileIDs.isEmpty)
        #expect(store.groupsWithAllFilesSelected.isEmpty)

        store.selectRecommended()
        #expect(store.selectedFileIDs == ["r1"])
    }

    @Test("cleanSelected gates on Touch ID and safely trashes copies while pruning resolved groups")
    func testCleanSelectedAuthAndGroupPruning() async {
        let engine = StubDuplicateEngine()
        let auth = StubDuplicateAuthenticator(results: [false, true])

        let twoFileGroup = Self.sampleGroup(
            id: "grp-two",
            size: 1_000_000,
            files: [
                Self.sampleFile(
                    id: "two-keep",
                    path: "/Users/test/Documents/a.zip",
                    name: "a.zip",
                    folder: "~/Documents",
                    size: 1_000_000,
                    recommendation: .keep,
                    reason: .oldestOriginal
                ),
                Self.sampleFile(
                    id: "two-rem",
                    path: "/Users/test/Downloads/a.zip",
                    name: "a.zip",
                    folder: "~/Downloads",
                    size: 1_000_000,
                    recommendation: .remove,
                    reason: .downloadsCopy
                ),
            ]
        )
        let threeFileGroup = Self.sampleGroup(
            id: "grp-three",
            size: 2_000_000,
            files: [
                Self.sampleFile(
                    id: "three-keep",
                    path: "/Users/test/Documents/b.mov",
                    name: "b.mov",
                    folder: "~/Documents",
                    size: 2_000_000,
                    recommendation: .keep,
                    reason: .cleanerFilename
                ),
                Self.sampleFile(
                    id: "three-rem-1",
                    path: "/Users/test/Downloads/b copy.mov",
                    name: "b copy.mov",
                    folder: "~/Downloads",
                    size: 2_000_000,
                    recommendation: .remove,
                    reason: .newerCopy
                ),
                Self.sampleFile(
                    id: "three-rem-2",
                    path: "/Users/test/Desktop/b (2).mov",
                    name: "b (2).mov",
                    folder: "~/Desktop",
                    size: 2_000_000,
                    recommendation: .remove,
                    reason: .copyNamePattern
                ),
            ]
        )

        await engine.setPollSequence([
            DuplicateScanPollResponse(
                scanId: 1,
                status: .completed,
                phase: "Completed",
                filesScanned: 50,
                groupsFound: 2,
                reclaimableBytes: 5_000_000,
                permissionDeniedCount: 0,
                groups: [twoFileGroup, threeFileGroup],
                warnings: []
            )
        ])

        let store = DuplicateScanStore(engine: engine, authenticator: auth, pollIntervalNanoseconds: 1_000_000)
        await store.startScan()
        // Keep one copy in the 3-file group unselected so that group retains 2 files after cleanup.
        store.toggleSelection(fileID: "three-rem-2")

        await store.cleanSelected()
        #expect(await auth.recordedReasons == [L10n.tr("duplicates.auth.reason")])
        #expect(await engine.cleanRequests.isEmpty)
        #expect(store.errorMessage == L10n.tr("error.authCancelled"))
        #expect(store.phase == .scanned)
        #expect(store.groups.count == 2)

        await store.cleanSelected()
        #expect(await auth.recordedReasons.count == 2)
        let requests = await engine.cleanRequests
        #expect(requests.count == 1)
        #expect(requests[0].dryRun == false)
        #expect(requests[0].confirmPermanentTrash == false)
        #expect(requests[0].targets.allSatisfy { $0.category == .duplicateFiles })
        #expect(
            Set(requests[0].targets.map(\.path))
                == Set(["/Users/test/Downloads/a.zip", "/Users/test/Downloads/b copy.mov"]))

        #expect(store.phase == .cleaned)
        #expect(store.errorMessage == nil)
        #expect(store.lastCleanReport?.succeededCount == 2)
        // grp-two dropped (< 2 copies left); grp-three remains with 2 copies.
        #expect(store.groups.map(\.id) == ["grp-three"])
        #expect(store.groups.first?.files.map(\.id) == ["three-keep", "three-rem-2"])
        #expect(store.groups.first?.reclaimableBytes == 2_000_000)
        #expect(store.selectedFileIDs.isEmpty)
    }

    @Test("Formatters and Codable DTOs cover DuplicateFiles, reason codes, and phases")
    func testFormattersAndCodableDTOs() throws {
        #expect(!MacSweepFormatters.junkCategoryTitle(.duplicateFiles).isEmpty)
        #expect(!MacSweepFormatters.junkCategorySubtitle(.duplicateFiles).isEmpty)
        #expect(MacSweepFormatters.junkCategorySymbol(.duplicateFiles) == "doc.on.doc")

        for reason in DuplicateReasonCode.allCases {
            #expect(!MacSweepFormatters.duplicateReasonLabel(reason).isEmpty)
        }

        for rawPhase in ["", "Starting", "Collecting", "PartialHash", "FullHash", "Completed", "Cancelled", "Failed"] {
            #expect(!MacSweepFormatters.duplicatePhaseLabel(rawPhase).isEmpty)
        }

        let json = """
            {
              "scan_id": 9,
              "status": "Completed",
              "phase": "Completed",
              "files_scanned": 64,
              "groups_found": 1,
              "reclaimable_bytes": 1048576,
              "permission_denied_count": 0,
              "groups": [
                {
                  "id": "dup-abc",
                  "sha256": "deadbeef",
                  "file_size_bytes": 1048576,
                  "reclaimable_bytes": 1048576,
                  "files": [
                    {
                      "id": "f1",
                      "path": "/Users/test/Documents/spec.pdf",
                      "display_name": "spec.pdf",
                      "parent_folder": "~/Documents",
                      "size_bytes": 1048576,
                      "modified_epoch_s": 1733400000,
                      "recommendation": "Keep",
                      "reason_code": "OldestOriginal"
                    },
                    {
                      "id": "f2",
                      "path": "/Users/test/Downloads/spec copy.pdf",
                      "display_name": "spec copy.pdf",
                      "parent_folder": "~/Downloads",
                      "size_bytes": 1048576,
                      "modified_epoch_s": null,
                      "recommendation": "Remove",
                      "reason_code": "DownloadsCopy"
                    }
                  ]
                }
              ],
              "warnings": []
            }
            """
        let decoded = try JSONDecoder().decode(DuplicateScanPollResponse.self, from: Data(json.utf8))
        #expect(decoded.scanId == 9)
        #expect(decoded.groups.first?.files.first?.recommendation == .keep)
        #expect(decoded.groups.first?.files.last?.reasonCode == .downloadsCopy)
    }

    @Test("DuplicateScannerView and MainWindowView render cleanly across idle, scanned, warning, and cleaned states")
    func testViewRenderingSmoke() async {
        let engine = StubDuplicateEngine()
        let auth = StubDuplicateAuthenticator(results: [true])
        let workspace = SilentWorkspaceActions()
        let scratch = ScratchDefaults()
        let settings = AppSettingsStore(userDefaults: scratch.defaults)
        settings.mode = .expert

        let group = Self.sampleGroup(
            id: "grp-ui",
            size: 2_097_152,
            files: [
                Self.sampleFile(
                    id: "ui-keep",
                    path: "/Users/test/Documents/deck.key",
                    name: "deck.key",
                    folder: "~/Documents",
                    size: 2_097_152,
                    recommendation: .keep,
                    reason: .preferredFolder
                ),
                Self.sampleFile(
                    id: "ui-rem",
                    path: "/Users/test/Downloads/deck copy.key",
                    name: "deck copy.key",
                    folder: "~/Downloads",
                    size: 2_097_152,
                    recommendation: .remove,
                    reason: .copyNamePattern
                ),
            ]
        )
        await engine.setPollSequence([
            DuplicateScanPollResponse(
                scanId: 3,
                status: .completed,
                phase: "Completed",
                filesScanned: 24,
                groupsFound: 1,
                reclaimableBytes: 2_097_152,
                permissionDeniedCount: 1,
                groups: [group],
                warnings: []
            )
        ])

        let dupStore = DuplicateScanStore(engine: engine, authenticator: auth, pollIntervalNanoseconds: 1_000_000)
        let smartStore = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))

        await expectRenders(DuplicateScannerView(store: dupStore, workspaceActions: workspace))

        await dupStore.startScan()
        await expectRenders(DuplicateScannerView(store: dupStore, workspaceActions: workspace))

        // Select every copy in the group to trigger the all-selected safety banner.
        dupStore.toggleSelection(fileID: "ui-keep")
        #expect(!dupStore.groupsWithAllFilesSelected.isEmpty)
        await expectRenders(
            MainWindowView(
                smartScanStore: smartStore,
                workspaceActions: workspace,
                settingsStore: settings,
                duplicateStore: dupStore,
                initialTab: .duplicates,
                onWindowAppear: {},
                onWindowDisappear: {}
            )
        )

        dupStore.selectRecommended()
        await dupStore.cleanSelected()
        #expect(dupStore.phase == .cleaned)
        #expect(dupStore.groups.isEmpty)
        await expectRenders(DuplicateScannerView(store: dupStore, workspaceActions: workspace))
    }

    @Test("RustBridge duplicate scan FFI handles unknown scan IDs safely")
    func testRustBridgeDuplicateUnknownScanId() async {
        let bridge = RustBridge()
        do {
            _ = try await bridge.duplicateScanPoll(scanId: 999_999)
            Issue.record("Expected unknownScanId error from RustBridge.duplicateScanPoll")
        } catch let RustBridgeError.ffi(err) {
            #expect(err.code == .unknownScanId)
        } catch {
            Issue.record("Unexpected error: \(error)")
        }

        #expect(await bridge.duplicateScanCancel(scanId: 999_999) == false)
        await bridge.duplicateScanDrop(scanId: 999_999)
    }

    private static func sampleFile(
        id: String,
        path: String,
        name: String,
        folder: String,
        size: UInt64,
        recommendation: DuplicateRecommendation,
        reason: DuplicateReasonCode
    ) -> DuplicateFileEntry {
        DuplicateFileEntry(
            id: id,
            path: path,
            displayName: name,
            parentFolder: folder,
            sizeBytes: size,
            modifiedEpochS: 1_733_400_000,
            recommendation: recommendation,
            reasonCode: reason
        )
    }

    private static func sampleGroup(
        id: String,
        size: UInt64,
        files: [DuplicateFileEntry]
    ) -> DuplicateGroup {
        let reclaimable = files.count > 1 ? UInt64(files.count - 1) * size : 0
        return DuplicateGroup(
            id: id,
            sha256: String(repeating: "a", count: 64),
            fileSizeBytes: size,
            reclaimableBytes: reclaimable,
            files: files
        )
    }
}

private actor StubDuplicateEngine: CoreEngineClient {
    private var nextScanId: UInt64 = 1
    private var pollSequence: [DuplicateScanPollResponse] = []
    private var pollCounts: [UInt64: Int] = [:]
    private var autoCancelAfterCancelCall = false
    private(set) var startedOptions: [DuplicateScanOptions?] = []
    private(set) var cancelledScanIDs: [UInt64] = []
    private(set) var droppedScanIDs: [UInt64] = []
    private(set) var cleanRequests: [CleanRequest] = []

    func setNextScanId(_ id: UInt64) {
        nextScanId = id
    }

    func setPollSequence(_ sequence: [DuplicateScanPollResponse]) {
        pollSequence = sequence
    }

    func setAutoCancelAfterCancelCall(_ enabled: Bool) {
        autoCancelAfterCancelCall = enabled
    }

    func pollCount(for scanId: UInt64) -> Int {
        pollCounts[scanId, default: 0]
    }

    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        throw ScriptedError(errorDescription: "unused")
    }

    func smartScanStart(options: ScanOptions?) async throws -> UInt64 { 1 }

    func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse {
        ScanPollResponse(
            scanId: scanId,
            status: .completed,
            phase: "Completed",
            itemsScanned: 0,
            bytesFound: 0,
            permissionDeniedCount: 0,
            junkGroups: [],
            securityFindings: [],
            warnings: []
        )
    }

    func smartScanCancel(scanId: UInt64) async -> Bool { true }
    func smartScanDrop(scanId: UInt64) async {}

    func duplicateScanStart(options: DuplicateScanOptions?) async throws -> UInt64 {
        startedOptions.append(options)
        return nextScanId
    }

    func duplicateScanPoll(scanId: UInt64) async throws -> DuplicateScanPollResponse {
        let index = pollCounts[scanId, default: 0]
        pollCounts[scanId] = index + 1

        if autoCancelAfterCancelCall, cancelledScanIDs.contains(scanId) {
            return DuplicateScanPollResponse(
                scanId: scanId,
                status: .cancelled,
                phase: "Cancelled",
                filesScanned: 0,
                groupsFound: 0,
                reclaimableBytes: 0,
                permissionDeniedCount: 0,
                groups: [],
                warnings: []
            )
        }

        guard !pollSequence.isEmpty else {
            return DuplicateScanPollResponse(
                scanId: scanId,
                status: .completed,
                phase: "Completed",
                filesScanned: 0,
                groupsFound: 0,
                reclaimableBytes: 0,
                permissionDeniedCount: 0,
                groups: [],
                warnings: []
            )
        }
        return pollSequence[min(index, pollSequence.count - 1)]
    }

    func duplicateScanCancel(scanId: UInt64) async -> Bool {
        cancelledScanIDs.append(scanId)
        return true
    }

    func duplicateScanDrop(scanId: UInt64) async {
        droppedScanIDs.append(scanId)
    }

    func cleanExecute(request: CleanRequest) async throws -> CleanReport {
        cleanRequests.append(request)
        let results = request.targets.map { target in
            CleanItemResult(
                path: target.path,
                category: target.category,
                status: request.dryRun ? .dryRun : .succeeded,
                bytes: 1_000_000,
                error: nil
            )
        }
        return CleanReport(
            dryRun: request.dryRun,
            succeededCount: UInt64(results.count),
            failedCount: 0,
            bytesFreed: results.reduce(0) { $0 + $1.bytes },
            logPath: "/tmp/macsweep-dup-test.log",
            results: results
        )
    }

    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        DisableAgentReport(plistPath: plistPath, bootedOut: true, movedToTrash: true, logPath: "")
    }

    func scanLoginItems() async throws -> [SecurityFinding] { [] }
    func checkFDA() async -> Bool { true }
}

private actor StubDuplicateAuthenticator: LocalAuthenticator {
    private var results: [Bool]
    private(set) var recordedReasons: [String] = []

    init(results: [Bool]) {
        self.results = results
    }

    func authenticate(reason: String) async -> Bool {
        recordedReasons.append(reason)
        guard !results.isEmpty else { return false }
        return results.removeFirst()
    }
}
