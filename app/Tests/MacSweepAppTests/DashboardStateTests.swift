import Foundation
import SwiftUI
import Testing

@testable import MacSweepKit

/// Renders the menu bar popover and every detail panel for healthy, stressed and empty machines.
@Suite("DashboardStateTests")
@MainActor
struct DashboardStateTests {
    struct Machine: Sendable, CustomTestStringConvertible {
        let testDescription: String
        let freeBytes: UInt64
        let pressure: MemoryPressure
        let temperature: Double?
        let battery: BatteryState?
        let wifi: WiFiInfo
        let devices: Bool
        let fda: Bool
    }

    nonisolated static let machines = [
        Machine(
            testDescription: "healthy laptop", freeBytes: 400_000, pressure: .normal, temperature: 45,
            battery: .charging,
            wifi: WiFiInfo(
                interfaceName: "en0", isPoweredOn: true, isConnected: true, ssid: "Net", rssiDbm: -50, txRateMbps: 800),
            devices: true, fda: true),
        Machine(
            testDescription: "stressed laptop", freeBytes: 10_000, pressure: .critical, temperature: 95,
            battery: .discharging, wifi: WiFiInfo(interfaceName: "en0", isPoweredOn: true, isConnected: true),
            devices: true, fda: false),
        Machine(
            testDescription: "full battery", freeBytes: 150_000, pressure: .warning, temperature: 80,
            battery: .charged, wifi: WiFiInfo(), devices: false, fda: true),
        Machine(
            testDescription: "desktop without sensors", freeBytes: 400_000, pressure: .normal, temperature: nil,
            battery: nil, wifi: WiFiInfo(), devices: false, fda: true),
    ]

    @Test("popover, detail panels and speed test states", arguments: machines)
    func dashboard(machine: Machine) async throws {
        let engine = ScriptedEngine()
        await engine.script {
            $0.fdaGranted = machine.fda
            $0.telemetry = Self.snapshot(machine)
        }
        let speed = ControlledSpeedTestProvider()
        let telemetry = TelemetryStore(
            engine: engine,
            wifiProvider: StubWiFiProvider(info: machine.wifi),
            storagePurgeableProvider: StubStorageProvider(info: StoragePurgeableInfo(purgeableBytes: 5_000)),
            bluetoothProvider: StubBluetoothProvider(
                devices: machine.devices
                    ? [
                        BluetoothDeviceInfo(
                            id: "1", name: "Pods", address: "aa", isConnected: true, batteryPercent: 15),
                        BluetoothDeviceInfo(id: "2", name: "Keys", address: "bb", isConnected: true),
                    ] : []),
            locationPermissionProvider: StubLocationProvider(),
            workspaceActions: SilentWorkspaceActions(),
            speedTestProvider: speed,
            startImmediately: false)
        await telemetry.refreshNow()
        let scan = SmartScanStore(engine: engine, authenticator: ScriptedAuthenticator())
        await scan.refreshFDAStatus()
        let scratch = ScratchDefaults()
        let settings = AppSettingsStore(userDefaults: scratch.defaults)

        /// Renders the popover and all six panels in both modes.
        func renderAll() async {
            for mode in UIMode.allCases {
                settings.mode = mode
                await expectRenders(
                    MenuBarPopoverView(
                        telemetryStore: telemetry, smartScanStore: scan, settingsStore: settings,
                        workspaceActions: SilentWorkspaceActions(), onActivateMainWindow: {}, onQuit: {}),
                    width: 396, height: 720)
                for section in OverlayDetailSection.allCases {
                    await expectRenders(
                        OverlaySectionDetailView(
                            section: section, telemetryStore: telemetry, smartScanStore: scan, settingsStore: settings,
                            workspaceActions: SilentWorkspaceActions(), onOpenMainWindowAndScan: {},
                            onOpenMainWindow: {}, onClose: {}), width: 376, height: 900)
                }
            }
        }

        await renderAll()

        telemetry.startSpeedTest()
        await renderAll()
        for _ in 0..<200 {
            await speed.resume(
                with: .success(
                    NetworkSpeedTestResult(downloadMbps: 120, uploadMbps: 9.5, baseRttMs: 20, responsivenessRpm: 900)))
            if case .completed = telemetry.speedTestState { break }
            try await Task.sleep(for: .milliseconds(5))
        }
        await renderAll()

        telemetry.startSpeedTest()
        for _ in 0..<200 {
            await speed.resume(with: .failure(ScriptedError(errorDescription: "offline")))
            if case .failed = telemetry.speedTestState { break }
            try await Task.sleep(for: .milliseconds(5))
        }
        await renderAll()
        telemetry.requestWiFiSSIDPermission()
        telemetry.stopPolling()
    }

    /// Builds the telemetry a machine would report.
    private nonisolated static func snapshot(_ machine: Machine) -> TelemetrySnapshot {
        TelemetrySnapshot(
            timestampMs: 1,
            cpu: CpuMetrics(
                totalPct: 40, userPct: 30, systemPct: 10, temperatureC: machine.temperature,
                tempSensorCount: machine.temperature == nil ? 0 : 8),
            memory: MemoryMetrics(
                totalBytes: 16_000, availableBytes: 4_000, activeBytes: 6_000, wiredBytes: 3_000,
                compressedBytes: 2_000, swapUsedBytes: 100, swapTotalBytes: 200, pressure: machine.pressure),
            storage: StorageMetrics(
                totalBytes: 500_000, freeBytes: machine.freeBytes, availableBytes: machine.freeBytes),
            battery: machine.battery.map {
                BatteryMetrics(
                    present: true, chargePct: $0 == .discharging ? 12 : 88, state: $0, healthPct: 70, cycleCount: 900,
                    powerWatts: 20, timeRemainingMins: 75)
            },
            network: NetworkMetrics(primaryInterface: "en0", rxBytesPerSec: 2_000_000, txBytesPerSec: 0),
            usbDevices: machine.devices
                ? [UsbDevice(name: "Disk", vendor: nil, speedMbps: 480, isInternal: false)] : [],
            externalVolumes: machine.devices
                ? [ExternalVolume(name: "T7", mountPath: "/Volumes/T7", totalBytes: 900, freeBytes: 300)] : [])
    }
}
