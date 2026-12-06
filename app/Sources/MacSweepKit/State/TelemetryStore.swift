import Foundation
import Observation

/// Coordinates adaptive background and popover telemetry polling by merging Rust core
/// snapshots with macOS native Wi-Fi, APFS purgeable storage, and Bluetooth providers.
@MainActor
@Observable
public final class TelemetryStore {
    private static let historyCapacity = 30

    public private(set) var metrics: SystemMetrics?
    public private(set) var isPopoverOpen: Bool = false
    public private(set) var lastError: String?
    public private(set) var speedTestState: NetworkSpeedTestState = .idle
    public private(set) var runningApps: [RunningAppUsage] = []
    public private(set) var batteryExtra: BatteryExtraInfo = BatteryExtraInfo()
    public private(set) var networkRxHistory: [UInt64] = []
    public private(set) var networkTxHistory: [UInt64] = []
    public private(set) var cpuHistory: [Double] = []
    public private(set) var sessionRxBytes: UInt64 = 0
    public private(set) var sessionTxBytes: UInt64 = 0

    /// Top 5 GUI applications ranked by physical footprint memory consumption.
    public var topMemoryApps: [RunningAppUsage] {
        runningApps
            .sorted {
                if $0.memoryBytes != $1.memoryBytes {
                    return $0.memoryBytes > $1.memoryBytes
                }
                return $0.cpuPercent > $1.cpuPercent
            }
            .prefix(5)
            .map { $0 }
    }

    /// Top 5 GUI applications ranked by CPU utilization with memory tie-breaker.
    public var topCpuApps: [RunningAppUsage] {
        runningApps
            .sorted {
                if abs($0.cpuPercent - $1.cpuPercent) > 0.05 {
                    return $0.cpuPercent > $1.cpuPercent
                }
                return $0.memoryBytes > $1.memoryBytes
            }
            .prefix(5)
            .map { $0 }
    }

    private let engine: any CoreEngineClient
    private let wifiProvider: any WiFiInfoProvider
    private let storagePurgeableProvider: any StoragePurgeableProvider
    private let bluetoothProvider: any BluetoothDeviceProvider
    private let locationPermissionProvider: any LocationPermissionProvider
    private let workspaceActions: any WorkspaceActionsProvider
    private let speedTestProvider: any NetworkSpeedTestProvider
    private let processMonitorProvider: any ProcessMonitorProvider
    private let batteryExtraProvider: any BatteryExtraInfoProvider
    private let fullInterval: Duration
    private let minimalInterval: Duration

    private let pollingBox = PollingTaskBox()
    private var pollingGeneration: UInt64 = 0
    private let speedTestBox = PollingTaskBox()
    private var speedTestGeneration: UInt64 = 0
    private var lastSampleTimestampMs: UInt64?
    private var lastErrorOrigin: ErrorOrigin?

    private enum ErrorOrigin {
        case telemetry
        case action
    }

    public init(
        engine: any CoreEngineClient,
        wifiProvider: any WiFiInfoProvider,
        storagePurgeableProvider: any StoragePurgeableProvider,
        bluetoothProvider: any BluetoothDeviceProvider,
        locationPermissionProvider: any LocationPermissionProvider,
        workspaceActions: any WorkspaceActionsProvider,
        speedTestProvider: any NetworkSpeedTestProvider = MacOSNetworkQualitySpeedTestProvider(),
        processMonitorProvider: any ProcessMonitorProvider = MacOSProcessMonitorProvider(),
        batteryExtraProvider: any BatteryExtraInfoProvider = MacOSBatteryExtraInfoProvider(),
        fullInterval: Duration = .seconds(2),
        minimalInterval: Duration = .seconds(15),
        startImmediately: Bool = true
    ) {
        self.engine = engine
        self.wifiProvider = wifiProvider
        self.storagePurgeableProvider = storagePurgeableProvider
        self.bluetoothProvider = bluetoothProvider
        self.locationPermissionProvider = locationPermissionProvider
        self.workspaceActions = workspaceActions
        self.speedTestProvider = speedTestProvider
        self.processMonitorProvider = processMonitorProvider
        self.batteryExtraProvider = batteryExtraProvider
        self.fullInterval = fullInterval
        self.minimalInterval = minimalInterval

        if startImmediately {
            startPolling()
        }
    }

    /// Starts adaptive telemetry polling if not already active.
    public func startPolling() {
        guard !pollingBox.hasActiveTask() else { return }
        schedulePollingLoop(immediateFirstPoll: isPopoverOpen || metrics == nil)
    }

    /// Cancels active adaptive polling and any running speed test.
    public func stopPolling() {
        pollingGeneration &+= 1
        pollingBox.replace(with: nil)
        speedTestGeneration &+= 1
        speedTestBox.replace(with: nil)
    }

    /// Updates popover visibility, switching immediately to full device polling when opened
    /// and reverting to minimal polling when closed.
    public func setPopoverOpen(_ open: Bool) {
        let changed = isPopoverOpen != open
        isPopoverOpen = open
        guard changed || !pollingBox.hasActiveTask() else { return }
        schedulePollingLoop(immediateFirstPoll: open || metrics == nil)
    }

    /// Triggers a single immediate telemetry refresh matching the current popover mode.
    public func refreshNow() async {
        await performRefresh(expectedGeneration: pollingGeneration, includeDevices: isPopoverOpen)
    }

    /// Explicitly prompts for CoreLocation permission so Wi-Fi SSID can become visible.
    public func requestWiFiSSIDPermission() {
        locationPermissionProvider.requestPermission()
    }

    /// Safely unmounts and ejects an external volume mounted at `mountPath`.
    public func ejectVolume(mountPath: String) {
        do {
            try workspaceActions.ejectVolume(mountPath: mountPath)
            if lastErrorOrigin == .action {
                lastError = nil
                lastErrorOrigin = nil
            }
            if isPopoverOpen {
                let generation = pollingGeneration
                Task { [weak self] in
                    await self?.performRefresh(expectedGeneration: generation, includeDevices: true)
                }
            }
        } catch {
            lastError = error.localizedDescription
            lastErrorOrigin = .action
        }
    }

    /// Clears the last recorded telemetry or volume action error.
    public func clearError() {
        lastError = nil
        lastErrorOrigin = nil
    }

    /// Starts an asynchronous Wi-Fi / network speed test using `speedTestProvider`.
    public func startSpeedTest() {
        speedTestGeneration &+= 1
        let generation = speedTestGeneration
        speedTestState = .running

        let provider = self.speedTestProvider
        let task = Task { [weak self] in
            do {
                let result = try await provider.runSpeedTest()
                guard let self, !Task.isCancelled, self.speedTestGeneration == generation else {
                    return
                }
                self.speedTestState = .completed(result)
            } catch is CancellationError {
                guard let self, self.speedTestGeneration == generation else { return }
                if case .running = self.speedTestState {
                    self.speedTestState = .idle
                }
            } catch {
                guard let self, !Task.isCancelled, self.speedTestGeneration == generation else {
                    return
                }
                self.speedTestState = .failed(error.localizedDescription)
            }
        }
        speedTestBox.replace(with: task)
    }

    /// Cancels an active speed test and returns to `.idle`.
    public func cancelSpeedTest() {
        speedTestGeneration &+= 1
        speedTestBox.replace(with: nil)
        speedTestState = .idle
    }

    /// Resets a completed or failed speed test result back to `.idle`.
    public func clearSpeedTestResult() {
        guard case .running = speedTestState else {
            speedTestState = .idle
            return
        }
    }

    /// Requests graceful termination of a running GUI application by PID and refreshes process list.
    @discardableResult
    public func terminateApp(pid: Int32) -> Bool {
        let terminated = processMonitorProvider.terminateApp(pid: pid)
        if terminated {
            runningApps.removeAll { $0.pid == pid }
            let generation = pollingGeneration
            Task { [weak self] in
                try? await Task.sleep(for: .milliseconds(400))
                guard let self, !Task.isCancelled, self.pollingGeneration == generation else { return }
                await self.performRefresh(expectedGeneration: generation, includeDevices: self.isPopoverOpen)
            }
        }
        return terminated
    }

    /// Cancels any prior polling loop and schedules periodic telemetry refreshes for the active cadence.
    private func schedulePollingLoop(immediateFirstPoll: Bool) {
        pollingGeneration &+= 1
        let generation = pollingGeneration
        let includeDevices = isPopoverOpen
        let interval = includeDevices ? fullInterval : minimalInterval

        let task = Task { [weak self] in
            var shouldWaitFirst = !immediateFirstPoll
            while !Task.isCancelled {
                if shouldWaitFirst {
                    do {
                        try await Task.sleep(for: interval)
                    } catch {
                        break
                    }
                }
                shouldWaitFirst = true

                guard let self, !Task.isCancelled, self.pollingGeneration == generation else {
                    break
                }
                await self.performRefresh(expectedGeneration: generation, includeDevices: includeDevices)
            }
        }
        pollingBox.replace(with: task)
    }

    /// Executes a single telemetry refresh off the main actor while guarding against stale polling generations.
    private func performRefresh(expectedGeneration: UInt64, includeDevices: Bool) async {
        // Read on MainActor so CLLocationManager refreshes its cached authorization status safely.
        let locationPermission = locationPermissionProvider.currentStatus()
        let engine = self.engine
        let wifiProvider = self.wifiProvider
        let storagePurgeableProvider = self.storagePurgeableProvider
        let bluetoothProvider = self.bluetoothProvider
        let processMonitorProvider = self.processMonitorProvider
        let batteryExtraProvider = self.batteryExtraProvider

        do {
            let payload = try await Self.fetchMetrics(
                includeDevices: includeDevices,
                locationPermission: locationPermission,
                engine: engine,
                wifiProvider: wifiProvider,
                storagePurgeableProvider: storagePurgeableProvider,
                bluetoothProvider: bluetoothProvider,
                processMonitorProvider: processMonitorProvider,
                batteryExtraProvider: batteryExtraProvider
            )
            guard !Task.isCancelled, pollingGeneration == expectedGeneration else { return }
            metrics = payload.metrics
            if includeDevices {
                if let apps = payload.runningApps {
                    runningApps = apps
                }
                if let extra = payload.batteryExtra {
                    batteryExtra = extra
                }
            }
            recordHistory(from: payload.metrics.snapshot)
            if lastErrorOrigin == .telemetry {
                lastError = nil
                lastErrorOrigin = nil
            }
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled, pollingGeneration == expectedGeneration else { return }
            lastError = error.localizedDescription
            lastErrorOrigin = .telemetry
        }
    }

    /// Appends network RX/TX throughput and CPU usage samples into bounded history ring buffers.
    private func recordHistory(from snapshot: TelemetrySnapshot) {
        networkRxHistory.append(snapshot.network.rxBytesPerSec)
        if networkRxHistory.count > Self.historyCapacity {
            networkRxHistory.removeFirst(networkRxHistory.count - Self.historyCapacity)
        }

        networkTxHistory.append(snapshot.network.txBytesPerSec)
        if networkTxHistory.count > Self.historyCapacity {
            networkTxHistory.removeFirst(networkTxHistory.count - Self.historyCapacity)
        }

        cpuHistory.append(snapshot.cpu.totalPct)
        if cpuHistory.count > Self.historyCapacity {
            cpuHistory.removeFirst(cpuHistory.count - Self.historyCapacity)
        }

        if let prevMs = lastSampleTimestampMs, snapshot.timestampMs > prevMs {
            let dtSec = min(30.0, Double(snapshot.timestampMs - prevMs) / 1000.0)
            let deltaRx = UInt64((Double(snapshot.network.rxBytesPerSec) * dtSec).rounded())
            let deltaTx = UInt64((Double(snapshot.network.txBytesPerSec) * dtSec).rounded())
            sessionRxBytes &+= deltaRx
            sessionTxBytes &+= deltaTx
        }
        if snapshot.timestampMs > 0 {
            lastSampleTimestampMs = snapshot.timestampMs
        }
    }

    private struct FetchedTelemetryPayload: Sendable {
        let metrics: SystemMetrics
        let runningApps: [RunningAppUsage]?
        let batteryExtra: BatteryExtraInfo?
    }

    nonisolated private static func fetchMetrics(
        includeDevices: Bool,
        locationPermission: LocationPermissionStatus,
        engine: any CoreEngineClient,
        wifiProvider: any WiFiInfoProvider,
        storagePurgeableProvider: any StoragePurgeableProvider,
        bluetoothProvider: any BluetoothDeviceProvider,
        processMonitorProvider: any ProcessMonitorProvider,
        batteryExtraProvider: any BatteryExtraInfoProvider
    ) async throws -> FetchedTelemetryPayload {
        if includeDevices {
            return try await Task.detached(priority: .userInitiated) {
                let snapshot = try await engine.telemetrySnapshot(includeDevices: true)
                let purgeable = storagePurgeableProvider.purgeableInfo()
                let wifi = wifiProvider.currentWiFiInfo()
                let bluetooth = bluetoothProvider.connectedDevices()
                let apps = processMonitorProvider.sampleRunningApps()
                let extra = batteryExtraProvider.readBatteryExtraInfo()
                let sys = SystemMetrics(
                    snapshot: snapshot,
                    storagePurgeable: purgeable,
                    wifi: wifi,
                    bluetoothDevices: bluetooth,
                    locationPermission: locationPermission
                )
                return FetchedTelemetryPayload(metrics: sys, runningApps: apps, batteryExtra: extra)
            }.value
        } else {
            let snapshot = try await engine.telemetrySnapshot(includeDevices: false)
            let sys = SystemMetrics(
                snapshot: snapshot,
                storagePurgeable: StoragePurgeableInfo(),
                wifi: WiFiInfo(),
                bluetoothDevices: [],
                locationPermission: locationPermission
            )
            return FetchedTelemetryPayload(metrics: sys, runningApps: nil, batteryExtra: nil)
        }
    }
}

/// Thread-safe cancellation owner so `TelemetryStore` deallocation cancels active polling cleanly.
private final class PollingTaskBox: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<Void, Never>?

    /// Atomically swaps the tracked task and cancels the previous task if present.
    func replace(with newTask: Task<Void, Never>?) {
        lock.lock()
        let oldTask = task
        task = newTask
        lock.unlock()
        oldTask?.cancel()
    }

    /// Returns `true` when the currently tracked polling task exists and has not been cancelled.
    func hasActiveTask() -> Bool {
        lock.lock()
        let active = task.map { !$0.isCancelled } ?? false
        lock.unlock()
        return active
    }

    deinit {
        lock.lock()
        let current = task
        task = nil
        lock.unlock()
        current?.cancel()
    }
}
