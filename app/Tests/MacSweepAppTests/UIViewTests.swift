import Foundation
import SwiftUI
import Testing
@testable import MacSweepKit

@Suite("UIViewTests")
@MainActor
struct UIViewTests {
    @Test("MacSweepFormatters handles edge cases, Italian labels, and safe clamping")
    func testFormattersAndItalianCopy() {
        #expect(MacSweepFormatters.throughput(0) == "0 B/s")
        #expect(MacSweepFormatters.throughput(2048).hasSuffix("/s"))

        #expect(MacSweepFormatters.temperature(nil) == "N/D")
        #expect(MacSweepFormatters.temperature(.nan) == "N/D")
        #expect(MacSweepFormatters.temperature(.infinity) == "N/D")
        #expect(MacSweepFormatters.temperature(51.25) == "51.2 °C" || MacSweepFormatters.temperature(51.25) == "51.3 °C")

        #expect(MacSweepFormatters.watts(nil) == "N/D")
        #expect(MacSweepFormatters.watts(.nan) == "N/D")
        #expect(MacSweepFormatters.watts(11.4) == "11.4 W")

        #expect(MacSweepFormatters.percent(.nan) == "N/D")
        #expect(MacSweepFormatters.percent(140.0) == "100%")
        #expect(MacSweepFormatters.percent(-5.0) == "0%")

        #expect(MacSweepFormatters.durationMinutes(nil) == nil)
        #expect(MacSweepFormatters.durationMinutes(0) == nil)
        #expect(MacSweepFormatters.durationMinutes(45) == "45m")
        #expect(MacSweepFormatters.durationMinutes(125) == "2h 5m")

        #expect(!MacSweepFormatters.fileBytes(UInt64.max).isEmpty)
        #expect(!MacSweepFormatters.memoryBytes(17_179_869_184).isEmpty)

        #expect(MacSweepFormatters.memoryPressureLabel(.normal) == "Normale")
        #expect(MacSweepFormatters.memoryPressureLabel(.warning) == "Attenzione")
        #expect(MacSweepFormatters.memoryPressureLabel(.critical) == "Critica")

        #expect(MacSweepFormatters.batteryStateLabel(.charging) == "In carica")
        #expect(MacSweepFormatters.batteryStateLabel(.discharging) == "A batteria")
        #expect(MacSweepFormatters.batteryStateLabel(.charged) == "Carica completa")
        #expect(MacSweepFormatters.batteryStateLabel(.acPower) == "Alimentazione AC")
        #expect(MacSweepFormatters.batteryStateLabel(.unknown) == "Stato sconosciuto")

        for category in JunkCategory.allCases {
            #expect(!MacSweepFormatters.junkCategoryTitle(category).isEmpty)
            #expect(!MacSweepFormatters.junkCategorySubtitle(category).isEmpty)
            #expect(!MacSweepFormatters.junkCategorySymbol(category).isEmpty)
        }

        #expect(MacSweepFormatters.severityLabel(.high) == "High")
        #expect(MacSweepFormatters.severityLabel(.medium) == "Medium")
        #expect(MacSweepFormatters.severityLabel(.info) == "Info")

        #expect(MacSweepFormatters.scanPhaseLabel("") == "Preparazione scansione...")
        #expect(MacSweepFormatters.scanPhaseLabel("Starting") == "Preparazione scansione...")
        #expect(MacSweepFormatters.scanPhaseLabel("Scanning DevJunk") == "Scansione: DevJunk")
        #expect(MacSweepFormatters.scanPhaseLabel("Auditing LaunchAgents") == "Controllo sicurezza: LaunchAgents")
        #expect(MacSweepFormatters.scanPhaseLabel("Completed") == "Scansione completata")

        let clampedMem = MemoryMetrics(
            totalBytes: 8_000_000_000,
            availableBytes: 1_000_000_000,
            activeBytes: UInt64.max,
            wiredBytes: 2_000_000_000,
            compressedBytes: 1_000_000_000,
            swapUsedBytes: 0,
            swapTotalBytes: 0,
            pressure: .critical
        )
        #expect(MacSweepFormatters.usedMemoryBytes(clampedMem) == 8_000_000_000)
        #expect(MacSweepFormatters.usedFraction(used: 100, total: 0) == 0)
    }

    @Test("MenuBarPopoverView and MainWindowView construct cleanly with stores")
    func testViewConstructionAndTabMetadata() {
        let engine = StubCoreEngineClient()
        let auth = StubLocalAuthenticator()
        let workspace = StubWorkspaceActionsProvider()
        let telemetryStore = TelemetryStore(
            engine: engine,
            wifiProvider: StubWiFiProvider(),
            storagePurgeableProvider: StubStorageProvider(),
            bluetoothProvider: StubBluetoothProvider(),
            locationPermissionProvider: StubLocationProvider(),
            workspaceActions: workspace,
            startImmediately: false
        )
        let smartScanStore = SmartScanStore(engine: engine, authenticator: auth)

        let popover = MenuBarPopoverView(
            telemetryStore: telemetryStore,
            smartScanStore: smartScanStore,
            onActivateMainWindow: {},
            onQuit: {}
        )
        let mainWindow = MainWindowView(
            smartScanStore: smartScanStore,
            workspaceActions: workspace,
            onWindowAppear: {},
            onWindowDisappear: {},
            onOpenLog: { _ in },
            onCopyText: { _ in }
        )

        _ = popover
        _ = mainWindow
        #expect(MainWindowTab.junk.title == "Pulizia File")
        #expect(MainWindowTab.security.title == "Controllo Sicurezza")
    }
}

private actor StubCoreEngineClient: CoreEngineClient {
    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        TelemetrySnapshot(
            timestampMs: 0,
            cpu: CpuMetrics(totalPct: 0, userPct: 0, systemPct: 0, temperatureC: nil, tempSensorCount: 0),
            memory: MemoryMetrics(
                totalBytes: 16_000_000_000,
                availableBytes: 8_000_000_000,
                activeBytes: 4_000_000_000,
                wiredBytes: 2_000_000_000,
                compressedBytes: 1_000_000_000,
                swapUsedBytes: 0,
                swapTotalBytes: 0,
                pressure: .normal
            ),
            storage: StorageMetrics(totalBytes: 500_000_000_000, freeBytes: 200_000_000_000, availableBytes: 200_000_000_000),
            battery: nil,
            network: NetworkMetrics(primaryInterface: nil, rxBytesPerSec: 0, txBytesPerSec: 0),
            usbDevices: [],
            externalVolumes: []
        )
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

    func cleanExecute(request: CleanRequest) async throws -> CleanReport {
        CleanReport(dryRun: request.dryRun, succeededCount: 0, failedCount: 0, bytesFreed: 0, logPath: "", results: [])
    }

    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        DisableAgentReport(plistPath: plistPath, bootedOut: true, movedToTrash: true, logPath: "")
    }

    func scanLoginItems() async throws -> [SecurityFinding] { [] }
    func checkFDA() async -> Bool { true }
}

private struct StubLocalAuthenticator: LocalAuthenticator {
    func authenticate(reason: String) async -> Bool { false }
}

private struct StubWiFiProvider: WiFiInfoProvider {
    func currentWiFiInfo() -> WiFiInfo { WiFiInfo() }
}

private struct StubStorageProvider: StoragePurgeableProvider {
    func purgeableInfo(for volumeURL: URL) -> StoragePurgeableInfo { StoragePurgeableInfo() }
}

private struct StubBluetoothProvider: BluetoothDeviceProvider {
    func connectedDevices() -> [BluetoothDeviceInfo] { [] }
}

private struct StubLocationProvider: LocationPermissionProvider {
    func currentStatus() -> LocationPermissionStatus { .notDetermined }
    func requestPermission() {}
}

private struct StubWorkspaceActionsProvider: WorkspaceActionsProvider {
    func revealInFinder(path: String) {}
    func ejectVolume(mountPath: String) throws {}
    func openFullDiskAccessSettings() {}
}
