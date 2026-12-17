import AppKit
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
        #expect(
            MacSweepFormatters.temperature(51.25) == "51,2 °C" || MacSweepFormatters.temperature(51.25) == "51,3 °C")

        #expect(MacSweepFormatters.watts(nil) == "N/D")
        #expect(MacSweepFormatters.watts(.nan) == "N/D")
        #expect(MacSweepFormatters.watts(11.4) == "11,4 W")
        L10n.$languageOverride.withValue("en") {
            #expect(
                MacSweepFormatters.watts(11.4) == String(format: "%.1f W", locale: L10n.locale, 11.4))
            #expect(MacSweepFormatters.temperature(nil) == "N/A")
            #expect(MacSweepFormatters.batteryStateLabel(.charging) == "Charging")
        }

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
        #expect(MacSweepFormatters.memoryPressurePercent(clampedMem) == 100)
        #expect(MacSweepFormatters.appMemoryBytes(clampedMem) == UInt64.max)

        let kernelPressureMem = MemoryMetrics(
            totalBytes: 16_000_000_000,
            availableBytes: 4_000_000_000,
            activeBytes: 9_000_000_000,
            wiredBytes: 2_000_000_000,
            compressedBytes: 1_000_000_000,
            swapUsedBytes: 0,
            swapTotalBytes: 2_000_000_000,
            pressure: .normal,
            pressurePct: 48,
            appBytes: 5_000_000_000,
            cachedFilesBytes: 3_500_000_000
        )
        #expect(MacSweepFormatters.memoryPressurePercent(kernelPressureMem) == 48)
        #expect(MacSweepFormatters.appMemoryBytes(kernelPressureMem) == 5_000_000_000)
        #expect(MacSweepFormatters.usedMemoryBytes(kernelPressureMem) == 8_000_000_000)
    }

    @Test("MacSweepFormatters formats uptime durations in Italian and English")
    func testUptimeDurationFormatting() {
        let underOneMinute: UInt64 = 45
        let minutesOnly: UInt64 = 2_700
        let hoursAndMinutes: UInt64 = 5_400
        let multiDaySeconds: UInt64 = 225_120  // 2d 14h 32m

        let italian: [String] = L10n.$languageOverride.withValue("it") {
            [
                MacSweepFormatters.uptimeDuration(underOneMinute),
                MacSweepFormatters.uptimeDuration(minutesOnly),
                MacSweepFormatters.uptimeDuration(hoursAndMinutes),
                MacSweepFormatters.uptimeDuration(multiDaySeconds),
            ]
        }
        #expect(italian == ["< 1m", "45m", "1h 30m", "2g 14h 32m"])

        let english: [String] = L10n.$languageOverride.withValue("en") {
            [
                MacSweepFormatters.uptimeDuration(underOneMinute),
                MacSweepFormatters.uptimeDuration(minutesOnly),
                MacSweepFormatters.uptimeDuration(hoursAndMinutes),
                MacSweepFormatters.uptimeDuration(multiDaySeconds),
            ]
        }
        #expect(english == ["< 1m", "45m", "1h 30m", "2d 14h 32m"])
    }

    @Test("MenuBarPopoverView and MainWindowView construct cleanly with stores")
    func testViewConstructionAndTabMetadata() {
        let stores = StubStores()
        let workspace = stores.workspace
        let telemetryStore = stores.telemetry
        let smartScanStore = stores.scan
        let settingsStore = stores.settings

        let popover = MenuBarPopoverView(
            telemetryStore: telemetryStore,
            smartScanStore: smartScanStore,
            settingsStore: settingsStore,
            workspaceActions: workspace,
            onActivateMainWindow: {},
            onQuit: {}
        )
        let mainWindow = MainWindowView(
            smartScanStore: smartScanStore,
            workspaceActions: workspace,
            settingsStore: settingsStore,
            telemetryStore: telemetryStore,
            onWindowAppear: {},
            onWindowDisappear: {},
            onOpenLog: { _ in },
            onCopyText: { _ in }
        )

        _ = popover
        _ = mainWindow
        #expect(MainWindowTab.junk.title == "Pulizia File")
        #expect(MainWindowTab.security.title == "Controllo Sicurezza")
        #expect(MainWindowTab.temperatures.title == "Temperature")
    }

    @Test("SettingsSheetView takes exactly the width of its host", arguments: [SettingsPresentation.inline, .sheet])
    func testSettingsWidthMatchesPresentation(presentation: SettingsPresentation) {
        let engine = StubCoreEngineClient()
        let suiteName = "local.macsweep.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let view = SettingsSheetView(
            settingsStore: AppSettingsStore(userDefaults: defaults),
            smartScanStore: SmartScanStore(engine: engine, authenticator: StubLocalAuthenticator()),
            workspaceActions: StubWorkspaceActionsProvider(),
            presentation: presentation,
            onClose: {},
            onQuit: {}
        )
        let size = NSHostingView(rootView: view).fittingSize

        #expect(size.width == presentation.width)
        #expect(size.height >= 300)
    }

    @Test("SettingsSheetView scrolls instead of outgrowing the screen, keeping the footer")
    func testSettingsRespectsMaximumContentHeight() {
        let engine = StubCoreEngineClient()
        let suiteName = "local.macsweep.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let view = SettingsSheetView(
            settingsStore: AppSettingsStore(userDefaults: defaults),
            smartScanStore: SmartScanStore(engine: engine, authenticator: StubLocalAuthenticator()),
            workspaceActions: StubWorkspaceActionsProvider(),
            presentation: .inline,
            maxContentHeight: 200,
            onClose: {},
            onQuit: {}
        )
        let height = NSHostingView(rootView: view).fittingSize.height

        // 200pt of content plus the pinned footer.
        #expect(height > 200)
        #expect(height < 290)
    }

    @Test(
        "expert sections have sidebar icons and lay out at the minimum window size", arguments: MainWindowTab.allCases)
    func testExpertSidebarSections(tab: MainWindowTab) {
        #expect(!tab.systemImage.isEmpty)
        let engine = StubCoreEngineClient()
        let suiteName = "local.macsweep.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let settingsStore = AppSettingsStore(userDefaults: defaults)
        settingsStore.mode = .expert
        let view = MainWindowView(
            smartScanStore: SmartScanStore(engine: engine, authenticator: StubLocalAuthenticator()),
            workspaceActions: StubWorkspaceActionsProvider(),
            settingsStore: settingsStore,
            initialTab: tab,
            onWindowAppear: {},
            onWindowDisappear: {}
        )
        let host = NSHostingView(rootView: view)
        host.frame = NSRect(x: 0, y: 0, width: 780, height: 560)
        host.layoutSubtreeIfNeeded()
        #expect(host.fittingSize.width <= 780)
    }

    @Test("AppSettingsStore defaults to simple mode and persists expert selection")
    func testAppSettingsStorePersistence() {
        let suiteName = "local.macsweep.settings.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let first = AppSettingsStore(userDefaults: defaults)
        #expect(first.mode == .simple)
        #expect(!first.isExpert)

        first.mode = .expert
        let reloaded = AppSettingsStore(userDefaults: defaults)
        #expect(reloaded.mode == .expert)
        #expect(reloaded.isExpert)
    }

    @Test("MacHealthStatus evaluates good, fair, and attention states accurately")
    func testMacHealthStatusEvaluation() {
        let normalSnap = TelemetrySnapshot(
            timestampMs: 0,
            cpu: CpuMetrics(totalPct: 18, userPct: 12, systemPct: 6, temperatureC: 48, tempSensorCount: 16),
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
            storage: StorageMetrics(
                totalBytes: 500_000_000_000, freeBytes: 250_000_000_000, availableBytes: 250_000_000_000),
            battery: nil,
            network: NetworkMetrics(primaryInterface: "en0", rxBytesPerSec: 0, txBytesPerSec: 0),
            usbDevices: [],
            externalVolumes: []
        )
        let normalMetrics = SystemMetrics(
            snapshot: normalSnap,
            storagePurgeable: StoragePurgeableInfo(),
            wifi: WiFiInfo(),
            bluetoothDevices: [],
            locationPermission: .notDetermined
        )
        #expect(MacHealthStatus.evaluate(metrics: normalMetrics, highSecurityCount: 0) == .good)
        #expect(MacHealthStatus.evaluate(metrics: normalMetrics, highSecurityCount: 1) == .attention)

        let warmSnap = TelemetrySnapshot(
            timestampMs: 0,
            cpu: CpuMetrics(totalPct: 80, userPct: 60, systemPct: 20, temperatureC: 60, tempSensorCount: 16),
            memory: normalSnap.memory,
            storage: normalSnap.storage,
            battery: nil,
            network: normalSnap.network,
            usbDevices: [],
            externalVolumes: []
        )
        let warmMetrics = SystemMetrics(
            snapshot: warmSnap,
            storagePurgeable: StoragePurgeableInfo(),
            wifi: WiFiInfo(),
            bluetoothDevices: [],
            locationPermission: .notDetermined
        )
        #expect(MacHealthStatus.evaluate(metrics: warmMetrics, highSecurityCount: 0) == .fair)
    }

    @Test("Export README screenshots when MACSWEEP_SCREENSHOT_DIR is set")
    func testExportReadmeScreenshots() async throws {
        guard let outputDir = ProcessInfo.processInfo.environment["MACSWEEP_SCREENSHOT_DIR"],
            !outputDir.isEmpty
        else {
            return
        }

        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)

        let dirURL = URL(fileURLWithPath: outputDir, isDirectory: true)
        try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)

        let demoEngine = DemoScreenshotEngineClient()
        let workspace = StubWorkspaceActionsProvider()
        let telemetryStore = TelemetryStore(
            engine: demoEngine,
            wifiProvider: DemoWiFiProvider(),
            storagePurgeableProvider: DemoStorageProvider(),
            bluetoothProvider: DemoBluetoothProvider(),
            locationPermissionProvider: StubLocationProvider(),
            workspaceActions: workspace,
            startImmediately: false
        )
        let smartScanStore = SmartScanStore(engine: demoEngine, authenticator: StubLocalAuthenticator())

        let suiteName = "local.macsweep.screenshots.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let settingsStore = AppSettingsStore(userDefaults: defaults)

        await demoEngine.setFDAGranted(false)
        await smartScanStore.refreshFDAStatus()
        telemetryStore.setPopoverOpen(true)
        await telemetryStore.refreshNow()

        let popover = MenuBarPopoverView(
            telemetryStore: telemetryStore,
            smartScanStore: smartScanStore,
            settingsStore: settingsStore,
            workspaceActions: workspace,
            onActivateMainWindow: {},
            onQuit: {}
        )
        try renderViewPNG(
            popover,
            size: CGSize(width: 396, height: 610),
            outputURL: dirURL.appendingPathComponent("menubar-overlay.png")
        )
        telemetryStore.stopPolling()

        await demoEngine.setFDAGranted(true)
        await smartScanStore.refreshFDAStatus()
        await smartScanStore.startSmartScan()

        settingsStore.mode = .simple
        let simpleWindow = MainWindowView(
            smartScanStore: smartScanStore,
            workspaceActions: workspace,
            settingsStore: settingsStore,
            telemetryStore: telemetryStore,
            initialTab: .junk,
            onWindowAppear: {},
            onWindowDisappear: {},
            onOpenLog: { _ in },
            onCopyText: { _ in }
        )
        try renderViewPNG(
            simpleWindow,
            size: CGSize(width: 920, height: 660),
            outputURL: dirURL.appendingPathComponent("main-simple.png")
        )

        settingsStore.mode = .expert
        let junkWindow = MainWindowView(
            smartScanStore: smartScanStore,
            workspaceActions: workspace,
            settingsStore: settingsStore,
            telemetryStore: telemetryStore,
            initialTab: .junk,
            onWindowAppear: {},
            onWindowDisappear: {},
            onOpenLog: { _ in },
            onCopyText: { _ in }
        )
        try renderViewPNG(
            junkWindow,
            size: CGSize(width: 920, height: 660),
            outputURL: dirURL.appendingPathComponent("smart-scan-junk.png")
        )

        let securityWindow = MainWindowView(
            smartScanStore: smartScanStore,
            workspaceActions: workspace,
            settingsStore: settingsStore,
            telemetryStore: telemetryStore,
            initialTab: .security,
            onWindowAppear: {},
            onWindowDisappear: {},
            onOpenLog: { _ in },
            onCopyText: { _ in }
        )
        try renderViewPNG(
            securityWindow,
            size: CGSize(width: 920, height: 660),
            outputURL: dirURL.appendingPathComponent("security-audit.png")
        )
        telemetryStore.stopPolling()
    }

    @Test("build-app.sh embeds mandatory macOS TCC privacy keys and app icon in Info.plist")
    func testBuildAppScriptEmbedsRequiredPrivacyKeys() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let scriptURL = repoRoot.appendingPathComponent("scripts/build-app.sh")
        let scriptText = try String(contentsOf: scriptURL, encoding: .utf8)

        #expect(scriptText.contains("<key>NSBluetoothAlwaysUsageDescription</key>"))
        #expect(scriptText.contains("<key>NSLocationWhenInUseUsageDescription</key>"))
        #expect(scriptText.contains("<key>CFBundleIconFile</key>"))
        #expect(scriptText.contains("AppIcon.icns"))
        #expect(scriptText.contains("<key>LSUIElement</key>"))
    }

    @Test("MenuBarPopoverView renders Wi-Fi speed test states cleanly without layout failures")
    func testPopoverSpeedTestRenderingAcrossStates() async throws {
        let demoEngine = DemoScreenshotEngineClient()
        let workspace = StubWorkspaceActionsProvider()
        let speedProvider = ControlledSpeedTestProvider()
        let telemetryStore = TelemetryStore(
            engine: demoEngine,
            wifiProvider: DemoWiFiProvider(),
            storagePurgeableProvider: DemoStorageProvider(),
            bluetoothProvider: DemoBluetoothProvider(),
            locationPermissionProvider: StubLocationProvider(),
            workspaceActions: workspace,
            speedTestProvider: speedProvider,
            startImmediately: false
        )
        let smartScanStore = SmartScanStore(engine: demoEngine, authenticator: StubLocalAuthenticator())

        let suiteName = "local.macsweep.speedtest.ui.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let settingsStore = AppSettingsStore(userDefaults: defaults)

        telemetryStore.setPopoverOpen(true)
        await telemetryStore.refreshNow()

        let popover = MenuBarPopoverView(
            telemetryStore: telemetryStore,
            smartScanStore: smartScanStore,
            settingsStore: settingsStore,
            workspaceActions: workspace,
            onActivateMainWindow: {},
            onQuit: {}
        )

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("macsweep-speedtest-ui-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        // Render idle
        try renderViewPNG(
            popover, size: CGSize(width: 396, height: 610), outputURL: tmpDir.appendingPathComponent("idle.png"))

        // Render running
        await speedProvider.setMode(.suspend)
        telemetryStore.startSpeedTest()
        for _ in 0..<20 where !(await speedProvider.isSuspended) {
            try await Task.sleep(for: .milliseconds(5))
        }
        try renderViewPNG(
            popover, size: CGSize(width: 396, height: 610), outputURL: tmpDir.appendingPathComponent("running.png"))

        // Render completed in Expert mode
        settingsStore.mode = .expert
        let completed = NetworkSpeedTestResult(
            downloadMbps: 471.9,
            uploadMbps: 193.0,
            baseRttMs: 24,
            responsivenessRpm: 551,
            interfaceName: "en0"
        )
        await speedProvider.resume(with: .success(completed))
        for _ in 0..<40 where telemetryStore.speedTestState == .running {
            try await Task.sleep(for: .milliseconds(5))
        }
        #expect(telemetryStore.speedTestState == .completed(completed))
        try renderViewPNG(
            popover, size: CGSize(width: 396, height: 610), outputURL: tmpDir.appendingPathComponent("completed.png"))
        telemetryStore.stopPolling()
    }

    /// Verifies Expert component thermal grouping, category filtering, and view construction.
    @Test("ThermalSensorsView and ThermalComponentGroupSummary group, filter, and render hardware temps cleanly")
    func testThermalSensorsGroupingAndViewConstruction() async throws {
        let sensors = [
            ThermalSensorReading(
                id: "smc:Tp02",
                label: "CPU Performance Core (Tp02)",
                key: "Tp02",
                category: .cpu,
                temperatureC: 60.0
            ),
            ThermalSensorReading(
                id: "smc:Te06",
                label: "CPU Efficiency Core (Te06)",
                key: "Te06",
                category: .cpu,
                temperatureC: 44.0
            ),
            ThermalSensorReading(
                id: "smc:Tg0D",
                label: "GPU Core (Tg0D)",
                key: "Tg0D",
                category: .gpu,
                temperatureC: 39.0
            ),
            ThermalSensorReading(
                id: "smc:TB0T",
                label: "Batteria (TB0T)",
                key: "TB0T",
                category: .battery,
                temperatureC: 24.8
            ),
        ]

        let groups = ThermalComponentGroupSummary.build(from: sensors)
        #expect(groups.map(\.category) == [.cpu, .gpu, .battery])
        let cpuGroup = try #require(groups.first)
        #expect(cpuGroup.sensors.count == 2)
        #expect(abs(cpuGroup.averageC - 52.0) < 0.01)
        #expect(abs(cpuGroup.maxC - 60.0) < 0.01)
        #expect(abs(cpuGroup.minC - 44.0) < 0.01)

        let gpuOnly = ThermalComponentGroupSummary.build(from: sensors, filter: .gpu)
        #expect(gpuOnly.count == 1)
        #expect(gpuOnly.first?.category == .gpu)

        let emptyGroups = ThermalComponentGroupSummary.build(from: [])
        #expect(emptyGroups.isEmpty)

        let stores = StubStores()
        let engine = stores.engine
        let workspace = stores.workspace
        let telemetryStore = stores.telemetry
        let smartScanStore = stores.scan
        let settingsStore = stores.settings
        settingsStore.mode = .expert

        let thermalViewEmpty = ThermalSensorsView(telemetryStore: telemetryStore)
        let mainWindow = MainWindowView(
            smartScanStore: smartScanStore,
            workspaceActions: workspace,
            settingsStore: settingsStore,
            telemetryStore: telemetryStore,
            initialTab: .temperatures,
            onWindowAppear: {},
            onWindowDisappear: {},
            onOpenLog: { _ in },
            onCopyText: { _ in }
        )

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("macsweep-thermal-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        try renderViewPNG(
            thermalViewEmpty, size: CGSize(width: 780, height: 520),
            outputURL: tmpDir.appendingPathComponent("thermal-empty.png"))
        await engine.setThermalSensors(sensors)
        await telemetryStore.refreshNow()
        let thermalViewPopulated = ThermalSensorsView(telemetryStore: telemetryStore)
        try renderViewPNG(
            thermalViewPopulated, size: CGSize(width: 780, height: 520),
            outputURL: tmpDir.appendingPathComponent("thermal-populated.png"))
        try renderViewPNG(
            mainWindow, size: CGSize(width: 920, height: 660),
            outputURL: tmpDir.appendingPathComponent("main-temperatures.png"))
        telemetryStore.stopPolling()
    }
    @Test("All six OverlayDetailSection side-by-side detail panels render cleanly without layout failures")
    func testAllSixDetailPanelsRenderCleanly() async throws {
        let demoEngine = DemoScreenshotEngineClient()
        let workspace = StubWorkspaceActionsProvider()
        let telemetryStore = TelemetryStore(
            engine: demoEngine,
            wifiProvider: DemoWiFiProvider(),
            storagePurgeableProvider: DemoStorageProvider(),
            bluetoothProvider: DemoBluetoothProvider(),
            locationPermissionProvider: StubLocationProvider(),
            workspaceActions: workspace,
            processMonitorProvider: DemoProcessMonitorProvider(),
            batteryExtraProvider: DemoBatteryExtraProvider(),
            startImmediately: false
        )
        let smartScanStore = SmartScanStore(engine: demoEngine, authenticator: StubLocalAuthenticator())
        let suiteName = "local.macsweep.details.ui.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let settingsStore = AppSettingsStore(userDefaults: defaults)

        telemetryStore.setPopoverOpen(true)
        await telemetryStore.refreshNow()
        await telemetryStore.refreshNow()

        let tmpDir: URL
        if let previewDir = ProcessInfo.processInfo.environment["MACSWEEP_DETAIL_PREVIEW_DIR"], !previewDir.isEmpty {
            tmpDir = URL(fileURLWithPath: previewDir, isDirectory: true)
            try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        } else {
            tmpDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("macsweep-details-ui-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        }

        for section in OverlayDetailSection.allCases {
            let selectedPopover = MenuBarPopoverView(
                telemetryStore: telemetryStore,
                smartScanStore: smartScanStore,
                settingsStore: settingsStore,
                workspaceActions: workspace,
                initialSelectedSection: section,
                onActivateMainWindow: {},
                onQuit: {}
            )
            let popoverOutURL = tmpDir.appendingPathComponent("popover-\(section.rawValue).png")
            try renderViewPNG(selectedPopover, size: CGSize(width: 396, height: 610), outputURL: popoverOutURL)
            #expect(FileManager.default.fileExists(atPath: popoverOutURL.path))
            await Task.yield()

            let detailView = OverlaySectionDetailView(
                section: section,
                telemetryStore: telemetryStore,
                smartScanStore: smartScanStore,
                settingsStore: settingsStore,
                workspaceActions: workspace,
                onOpenMainWindowAndScan: {},
                onOpenMainWindow: {},
                onClose: {}
            )
            let detailOutURL = tmpDir.appendingPathComponent("detail-\(section.rawValue).png")
            try renderViewPNG(detailView, size: CGSize(width: 376, height: 610), outputURL: detailOutURL)
            #expect(FileManager.default.fileExists(atPath: detailOutURL.path))
            await Task.yield()
        }

        if ProcessInfo.processInfo.environment["MACSWEEP_DETAIL_PREVIEW_DIR"] == nil {
            try? FileManager.default.removeItem(at: tmpDir)
        }
        telemetryStore.stopPolling()
    }

    @Test("OverlayDetailPanelController positions floating panel cleanly beside host window")
    func testOverlayDetailPanelControllerFramePlacement() {
        let screen = NSRect(x: 0, y: 0, width: 1440, height: 875)

        // Plenty of space on the left -> prefers left side, top-aligned with 10pt gap.
        let rightSideHost = NSRect(x: 980, y: 240, width: 396, height: 610)
        let leftPanel = OverlayDetailPanelController.computePanelFrame(
            hostFrame: rightSideHost,
            screenVisibleFrame: screen
        )
        #expect(leftPanel.width == 376)
        #expect(leftPanel.height == 610)
        #expect(leftPanel.maxX == rightSideHost.minX - 10)
        #expect(leftPanel.maxY == rightSideHost.maxY)

        // Host flush against left edge -> falls back to right side of host window.
        let leftEdgeHost = NSRect(x: 20, y: 240, width: 396, height: 610)
        let rightPanel = OverlayDetailPanelController.computePanelFrame(
            hostFrame: leftEdgeHost,
            screenVisibleFrame: screen
        )
        #expect(rightPanel.minX == leftEdgeHost.maxX + 10)
        #expect(rightPanel.width == 376)

        // Short display height -> clamps height and vertical origin within visible screen bounds.
        let shortScreen = NSRect(x: 0, y: 0, width: 1280, height: 500)
        let clampedPanel = OverlayDetailPanelController.computePanelFrame(
            hostFrame: NSRect(x: 800, y: 50, width: 396, height: 420),
            screenVisibleFrame: shortScreen
        )
        #expect(clampedPanel.height == 484)
        #expect(clampedPanel.minY >= shortScreen.minY)
        #expect(clampedPanel.maxY <= shortScreen.maxY)
    }

    @Test(
        "PreCleanPreviewDisclosure, CleanProgressDetailView, and CleanResultsBreakdownDisclosure render across states")
    func testCleanupDisclosureAndProgressViewsRenderCleanly() {
        let groups = [
            JunkCategoryGroup(
                category: .userCaches,
                items: [
                    JunkItem(
                        id: "c1", path: "/Users/test/Library/Caches/App", displayName: "App",
                        sizeBytes: 1_048_576, modifiedEpochS: nil, confidence: .high, defaultSelected: true)
                ]
            ),
            JunkCategoryGroup(
                category: .userTrash,
                items: [
                    JunkItem(
                        id: "t1", path: "/Users/test/.Trash/Archive.zip", displayName: "Archive.zip",
                        sizeBytes: 2_097_152, modifiedEpochS: nil, confidence: .high, defaultSelected: true)
                ]
            ),
        ]

        let previewHost = NSHostingView(
            rootView: PreCleanPreviewDisclosure(groups: groups, selectedCount: 2).frame(width: 560)
        )
        #expect(previewHost.fittingSize.height > 0)

        let progress = CleanProgress(
            totalItems: 2,
            processedItems: 1,
            bytesFreedSoFar: 1_048_576,
            currentCategory: .userTrash,
            currentItemName: "Archive.zip",
            currentItemPath: "/Users/test/.Trash/Archive.zip"
        )
        let expandedProgressHost = NSHostingView(
            rootView: CleanProgressDetailView(progress: progress, compact: false).frame(width: 440)
        )
        let compactProgressHost = NSHostingView(
            rootView: CleanProgressDetailView(progress: progress, compact: true).frame(width: 440)
        )
        let nilProgressHost = NSHostingView(
            rootView: CleanProgressDetailView(progress: nil, compact: false).frame(width: 440)
        )
        #expect(expandedProgressHost.fittingSize.height > 0)
        #expect(compactProgressHost.fittingSize.height > 0)
        #expect(nilProgressHost.fittingSize.height > 0)

        let results = [
            CleanItemResult(
                path: "/Users/test/Library/Caches/App", category: .userCaches, status: .succeeded,
                bytes: 1_048_576, error: nil),
            CleanItemResult(
                path: "/Users/test/.Trash/Archive.zip", category: .userTrash, status: .succeeded,
                bytes: 2_097_152, error: nil),
            CleanItemResult(
                path: "/System/forbidden", category: .userCaches, status: .rejected,
                bytes: 0, error: "outside allowed root"),
            CleanItemResult(
                path: "/Users/test/Library/Logs/locked.log", category: .userLogs, status: .failed,
                bytes: 0, error: "permission denied"),
        ]
        let breakdownHost = NSHostingView(
            rootView: CleanResultsBreakdownDisclosure(results: results).frame(width: 560)
        )
        #expect(breakdownHost.fittingSize.height > 0)
    }
}

/// Engine behaviour that does nothing, shared by the stub and demo clients.
private protocol InertEngineClient: CoreEngineClient {}

extension InertEngineClient {
    func smartScanCancel(scanId: UInt64) async -> Bool { true }
    func smartScanDrop(scanId: UInt64) async {}
    func scanLoginItems() async throws -> [SecurityFinding] { [] }

    /// Reports an empty, successful cleanup.
    func cleanExecute(request: CleanRequest) async throws -> CleanReport {
        CleanReport(dryRun: request.dryRun, succeededCount: 0, failedCount: 0, bytesFreed: 0, logPath: "", results: [])
    }

    /// Reports a successful disable.
    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        DisableAgentReport(plistPath: plistPath, bootedOut: true, movedToTrash: true, logPath: "")
    }
}

private actor DemoScreenshotEngineClient: InertEngineClient {
    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        TelemetrySnapshot(
            timestampMs: 1_765_000_000_000,
            cpu: CpuMetrics(totalPct: 24.0, userPct: 18.0, systemPct: 6.0, temperatureC: 46.2, tempSensorCount: 32),
            memory: MemoryMetrics(
                totalBytes: 17_179_869_184,
                availableBytes: 6_012_954_214,
                activeBytes: 6_657_199_308,
                wiredBytes: 2_576_980_377,
                compressedBytes: 1_932_735_283,
                swapUsedBytes: 0,
                swapTotalBytes: 0,
                pressure: .normal
            ),
            storage: StorageMetrics(
                totalBytes: 549_755_813_888,
                freeBytes: 283_467_841_536,
                availableBytes: 302_795_194_368
            ),
            battery: BatteryMetrics(
                present: true,
                chargePct: 84.0,
                state: .charging,
                healthPct: 88.0,
                cycleCount: 142,
                powerWatts: 22.4,
                timeRemainingMins: 42
            ),
            network: NetworkMetrics(
                primaryInterface: "en0",
                rxBytesPerSec: 14_889_779,
                txBytesPerSec: 1_887_436
            ),
            usbDevices: includeDevices
                ? [UsbDevice(name: "Samsung T7 Shield", vendor: "Samsung", speedMbps: 10_000, isInternal: false)]
                : [],
            externalVolumes: includeDevices
                ? [
                    ExternalVolume(
                        name: "T7 Shield",
                        mountPath: "/Volumes/T7 Shield",
                        totalBytes: 1_000_204_886_016,
                        freeBytes: 612_032_839_680
                    )
                ]
                : []
        )
    }

    func smartScanStart(options: ScanOptions?) async throws -> UInt64 { 1 }

    func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse {
        ScanPollResponse(
            scanId: scanId,
            status: .completed,
            phase: "Completed",
            itemsScanned: 1842,
            bytesFound: 10_822_565_888,
            permissionDeniedCount: 0,
            junkGroups: [
                JunkCategoryGroup(
                    category: .devJunk,
                    items: [
                        JunkItem(
                            id: "dev-derived",
                            path: "~/Library/Developer/Xcode/DerivedData",
                            displayName: "Xcode DerivedData",
                            sizeBytes: 5_153_960_755,
                            modifiedEpochS: 1_764_800_000,
                            confidence: .high,
                            defaultSelected: true
                        ),
                        JunkItem(
                            id: "dev-brew",
                            path: "~/Library/Caches/Homebrew",
                            displayName: "Homebrew Downloads",
                            sizeBytes: 1_288_490_188,
                            modifiedEpochS: 1_764_700_000,
                            confidence: .high,
                            defaultSelected: true
                        ),
                    ]),
                JunkCategoryGroup(
                    category: .userCaches,
                    items: [
                        JunkItem(
                            id: "cache-spotify",
                            path: "~/Library/Caches/com.spotify.client",
                            displayName: "Spotify Cache",
                            sizeBytes: 713_031_680,
                            modifiedEpochS: 1_764_900_000,
                            confidence: .high,
                            defaultSelected: true
                        )
                    ]),
                JunkCategoryGroup(
                    category: .userLogs,
                    items: [
                        JunkItem(
                            id: "log-diag",
                            path: "~/Library/Logs/DiagnosticReports",
                            displayName: "DiagnosticReports",
                            sizeBytes: 148_897_792,
                            modifiedEpochS: 1_764_600_000,
                            confidence: .high,
                            defaultSelected: true
                        )
                    ]),
                JunkCategoryGroup(
                    category: .appLeftovers,
                    items: [
                        JunkItem(
                            id: "leftover-editor",
                            path: "~/Library/Application Support/OldEditor",
                            displayName: "OldEditor",
                            sizeBytes: 325_058_560,
                            modifiedEpochS: 1_760_000_000,
                            confidence: .ambiguous,
                            defaultSelected: false
                        )
                    ]),
                JunkCategoryGroup(
                    category: .largeAndOldFiles,
                    items: [
                        JunkItem(
                            id: "large-iso",
                            path: "~/Downloads/ubuntu-24.04-desktop-arm64.iso",
                            displayName: "ubuntu-24.04-desktop-arm64.iso",
                            sizeBytes: 3_113_851_289,
                            modifiedEpochS: 1_755_000_000,
                            confidence: .high,
                            defaultSelected: false
                        )
                    ]),
                JunkCategoryGroup(
                    category: .userTrash,
                    items: [
                        JunkItem(
                            id: "trash-backup",
                            path: "~/.Trash/archive-backup.zip",
                            displayName: "archive-backup.zip",
                            sizeBytes: 566_231_040,
                            modifiedEpochS: 1_764_000_000,
                            confidence: .high,
                            defaultSelected: false
                        )
                    ]),
            ],
            securityFindings: [
                SecurityFinding(
                    id: "sec-agent-1",
                    kind: .launchAgent,
                    severity: .high,
                    title: "com.example.updater.plist",
                    reason: "LaunchAgent utente punta a un eseguibile non firmato in /tmp.",
                    itemPath: "~/Library/LaunchAgents/com.example.updater.plist",
                    executablePath: "/tmp/updater-helper",
                    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    iocMatch: nil,
                    signatureStatus: .unsigned,
                    signingAuthority: nil,
                    teamId: nil,
                    canDisableUserAgent: true
                ),
                SecurityFinding(
                    id: "sec-quarantine-1",
                    kind: .quarantinedFile,
                    severity: .medium,
                    title: "UnknownInstaller.dmg",
                    reason: "File scaricato da internet con attributo com.apple.quarantine e firma ad-hoc.",
                    itemPath: "~/Downloads/UnknownInstaller.dmg",
                    executablePath: "~/Downloads/UnknownInstaller.dmg",
                    sha256: nil,
                    iocMatch: nil,
                    signatureStatus: .adHoc,
                    signingAuthority: nil,
                    teamId: nil,
                    canDisableUserAgent: false
                ),
                SecurityFinding(
                    id: "sec-btm-1",
                    kind: .loginItem,
                    severity: .info,
                    title: "Docker Desktop",
                    reason: "Elemento di login verificato con firma sviluppatore valida.",
                    itemPath: "/Applications/Docker.app",
                    executablePath: "/Applications/Docker.app/Contents/MacOS/Docker",
                    sha256: nil,
                    iocMatch: nil,
                    signatureStatus: .valid,
                    signingAuthority: "Developer ID Application: Docker Inc (9BNSXJN65R)",
                    teamId: "9BNSXJN65R",
                    canDisableUserAgent: false
                ),
            ],
            warnings: []
        )
    }

    private var fdaGranted = false

    func setFDAGranted(_ granted: Bool) {
        fdaGranted = granted
    }

    func checkFDA() async -> Bool { fdaGranted }
}

private struct DemoWiFiProvider: WiFiInfoProvider {
    func currentWiFiInfo() -> WiFiInfo {
        WiFiInfo(
            interfaceName: "en0",
            isPoweredOn: true,
            isConnected: true,
            ssid: nil,
            rssiDbm: -54,
            txRateMbps: 866
        )
    }
}

private struct DemoStorageProvider: StoragePurgeableProvider {
    func purgeableInfo(for volumeURL: URL) -> StoragePurgeableInfo {
        StoragePurgeableInfo(
            purgeableBytes: 19_327_352_832,
            importantAvailableBytes: 302_795_194_368,
            regularAvailableBytes: 283_467_841_536
        )
    }
}

private struct DemoBluetoothProvider: BluetoothDeviceProvider {
    func connectedDevices() -> [BluetoothDeviceInfo] {
        [
            BluetoothDeviceInfo(
                id: "bt-1", name: "AirPods Pro", address: "AA:BB:CC:DD:EE:01", isConnected: true, batteryPercent: 92),
            BluetoothDeviceInfo(
                id: "bt-2", name: "Keychron K3", address: "AA:BB:CC:DD:EE:02", isConnected: true, batteryPercent: 78),
        ]
    }
}

/// Stores wired to stubs, as most view tests need them.
@MainActor
private struct StubStores {
    let engine = StubCoreEngineClient()
    let workspace = StubWorkspaceActionsProvider()
    private let scratch = ScratchDefaults()
    let telemetry: TelemetryStore
    let scan: SmartScanStore
    let settings: AppSettingsStore

    init() {
        telemetry = TelemetryStore(
            engine: engine,
            wifiProvider: StubWiFiProvider(),
            storagePurgeableProvider: StubStorageProvider(),
            bluetoothProvider: StubBluetoothProvider(),
            locationPermissionProvider: StubLocationProvider(),
            workspaceActions: workspace,
            startImmediately: false
        )
        scan = SmartScanStore(engine: engine, authenticator: StubLocalAuthenticator())
        settings = AppSettingsStore(userDefaults: scratch.defaults)
    }
}

private actor StubCoreEngineClient: InertEngineClient {
    private var thermalSensors: [ThermalSensorReading] = []

    func setThermalSensors(_ sensors: [ThermalSensorReading]) {
        thermalSensors = sensors
    }

    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        TelemetrySnapshot(
            timestampMs: 0,
            cpu: CpuMetrics(
                totalPct: 0,
                userPct: 0,
                systemPct: 0,
                temperatureC: thermalSensors.isEmpty ? nil : 52.0,
                tempSensorCount: UInt32(thermalSensors.filter { $0.category == .cpu }.count)
            ),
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
            storage: StorageMetrics(
                totalBytes: 500_000_000_000, freeBytes: 200_000_000_000, availableBytes: 200_000_000_000),
            battery: nil,
            network: NetworkMetrics(primaryInterface: nil, rxBytesPerSec: 0, txBytesPerSec: 0),
            usbDevices: [],
            externalVolumes: [],
            thermalSensors: thermalSensors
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

    private var fdaGranted = false

    func setFDAGranted(_ granted: Bool) {
        fdaGranted = granted
    }

    func checkFDA() async -> Bool { fdaGranted }
}

private struct StubLocalAuthenticator: LocalAuthenticator {
    func authenticate(reason: String) async -> Bool { false }
}

struct StubWiFiProvider: WiFiInfoProvider {
    var info = WiFiInfo()
    func currentWiFiInfo() -> WiFiInfo { info }
}

struct StubStorageProvider: StoragePurgeableProvider {
    var info = StoragePurgeableInfo()
    func purgeableInfo(for volumeURL: URL) -> StoragePurgeableInfo { info }
}

struct StubBluetoothProvider: BluetoothDeviceProvider {
    var devices: [BluetoothDeviceInfo] = []
    func connectedDevices() -> [BluetoothDeviceInfo] { devices }
}

struct StubLocationProvider: LocationPermissionProvider {
    func currentStatus() -> LocationPermissionStatus { .notDetermined }
    func requestPermission() {}
}

private struct StubWorkspaceActionsProvider: WorkspaceActionsProvider {
    func revealInFinder(path: String) {}
    func ejectVolume(mountPath: String) throws {}
    func openFullDiskAccessSettings() {}
    func openURL(_ url: URL) {}
}

actor ControlledSpeedTestProvider: NetworkSpeedTestProvider {
    enum Mode: Sendable {
        case suspend
        case fail
    }

    private var mode: Mode = .suspend
    private var continuation: CheckedContinuation<NetworkSpeedTestResult, Error>?

    var isSuspended: Bool {
        continuation != nil
    }

    func setMode(_ mode: Mode) {
        self.mode = mode
    }

    func resume(with result: Result<NetworkSpeedTestResult, Error>) {
        guard let cont = continuation else { return }
        continuation = nil
        cont.resume(with: result)
    }

    func runSpeedTest() async throws -> NetworkSpeedTestResult {
        switch mode {
        case .suspend:
            return try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
            }
        case .fail:
            throw NetworkSpeedTestError.executionFailed("offline")
        }
    }
}

private struct DemoProcessMonitorProvider: ProcessMonitorProvider, Sendable {
    func sampleRunningApps() -> [RunningAppUsage] {
        [
            RunningAppUsage(
                pid: 1001, name: "Brave Browser", bundleIdentifier: "com.brave.Browser", memoryBytes: 5_200_000_000,
                cpuPercent: 18.6, canTerminate: true),
            RunningAppUsage(
                pid: 1002, name: "Xcode", bundleIdentifier: "com.apple.dt.Xcode", memoryBytes: 2_450_000_000,
                cpuPercent: 12.1, canTerminate: true),
            RunningAppUsage(
                pid: 1003, name: "Antigravity", bundleIdentifier: "local.antigravity", memoryBytes: 1_820_000_000,
                cpuPercent: 7.4, canTerminate: true),
            RunningAppUsage(
                pid: 1004, name: "Notion", bundleIdentifier: "notion.id", memoryBytes: 1_100_000_000, cpuPercent: 2.3,
                canTerminate: true),
            RunningAppUsage(
                pid: 1005, name: "Finder", bundleIdentifier: "com.apple.finder", memoryBytes: 420_000_000,
                cpuPercent: 0.4, canTerminate: false),
        ]
    }

    func terminateApp(pid: Int32) -> Bool { true }
}

private struct DemoBatteryExtraProvider: BatteryExtraInfoProvider, Sendable {
    func readBatteryExtraInfo() -> BatteryExtraInfo {
        BatteryExtraInfo(temperatureC: 29.0, designCycleCount: 1000)
    }
}
