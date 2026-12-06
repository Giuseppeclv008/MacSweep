import Foundation
import Observation

/// Coordinates adaptive background and popover telemetry polling by merging Rust core
/// snapshots with macOS native Wi-Fi, APFS purgeable storage, and Bluetooth providers.
@MainActor
@Observable
public final class TelemetryStore {
    public private(set) var metrics: SystemMetrics?
    public private(set) var isPopoverOpen: Bool = false
    public private(set) var lastError: String?
    public private(set) var speedTestState: NetworkSpeedTestState = .idle

    private let engine: any CoreEngineClient
    private let wifiProvider: any WiFiInfoProvider
    private let storagePurgeableProvider: any StoragePurgeableProvider
    private let bluetoothProvider: any BluetoothDeviceProvider
    private let locationPermissionProvider: any LocationPermissionProvider
    private let workspaceActions: any WorkspaceActionsProvider
    private let speedTestProvider: any NetworkSpeedTestProvider
    private let fullInterval: Duration
    private let minimalInterval: Duration

    private let pollingBox = PollingTaskBox()
    private var pollingGeneration: UInt64 = 0
    private let speedTestBox = PollingTaskBox()
    private var speedTestGeneration: UInt64 = 0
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

    private func performRefresh(expectedGeneration: UInt64, includeDevices: Bool) async {
        // Read on MainActor so CLLocationManager refreshes its cached authorization status safely.
        let locationPermission = locationPermissionProvider.currentStatus()
        let engine = self.engine
        let wifiProvider = self.wifiProvider
        let storagePurgeableProvider = self.storagePurgeableProvider
        let bluetoothProvider = self.bluetoothProvider

        do {
            let fetched = try await Self.fetchMetrics(
                includeDevices: includeDevices,
                locationPermission: locationPermission,
                engine: engine,
                wifiProvider: wifiProvider,
                storagePurgeableProvider: storagePurgeableProvider,
                bluetoothProvider: bluetoothProvider
            )
            guard !Task.isCancelled, pollingGeneration == expectedGeneration else { return }
            metrics = fetched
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

    nonisolated private static func fetchMetrics(
        includeDevices: Bool,
        locationPermission: LocationPermissionStatus,
        engine: any CoreEngineClient,
        wifiProvider: any WiFiInfoProvider,
        storagePurgeableProvider: any StoragePurgeableProvider,
        bluetoothProvider: any BluetoothDeviceProvider
    ) async throws -> SystemMetrics {
        if includeDevices {
            return try await Task.detached(priority: .userInitiated) {
                let snapshot = try await engine.telemetrySnapshot(includeDevices: true)
                let purgeable = storagePurgeableProvider.purgeableInfo()
                let wifi = wifiProvider.currentWiFiInfo()
                let bluetooth = bluetoothProvider.connectedDevices()
                return SystemMetrics(
                    snapshot: snapshot,
                    storagePurgeable: purgeable,
                    wifi: wifi,
                    bluetoothDevices: bluetooth,
                    locationPermission: locationPermission
                )
            }.value
        } else {
            let snapshot = try await engine.telemetrySnapshot(includeDevices: false)
            return SystemMetrics(
                snapshot: snapshot,
                storagePurgeable: StoragePurgeableInfo(),
                wifi: WiFiInfo(),
                bluetoothDevices: [],
                locationPermission: locationPermission
            )
        }
    }
}

/// Thread-safe cancellation owner so `TelemetryStore` deallocation cancels active polling cleanly.
private final class PollingTaskBox: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<Void, Never>?

    func replace(with newTask: Task<Void, Never>?) {
        lock.lock()
        let oldTask = task
        task = newTask
        lock.unlock()
        oldTask?.cancel()
    }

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
