import AppKit
import CoreLocation
import CoreWLAN
import Darwin
import Foundation
import IOBluetooth
import IOKit

// MARK: - Location Permission & CoreWLAN Wi-Fi

/// Internal adapter over `CLLocationManager` so tests can verify prompt isolation deterministically.
protocol LocationManagerAdapting: AnyObject {
    var authorizationStatus: CLAuthorizationStatus { get }
    var delegate: CLLocationManagerDelegate? { get set }
    /// Requests temporary When-In-Use location authorization from macOS CoreLocation.
    func requestWhenInUseAuthorization()
}

extension CLLocationManager: LocationManagerAdapting {}

/// Click-only Location Services permission provider (`requestWhenInUseAuthorization` is never
/// called during initialization or passive status/Wi-Fi reads).
public final class MacOSLocationPermissionProvider: LocationPermissionProvider, @unchecked Sendable {
    private final class DelegateProxy: NSObject, CLLocationManagerDelegate {
        weak var owner: MacOSLocationPermissionProvider?

        /// Relays `CLLocationManager` authorization state changes to the enclosing provider.
        func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
            owner?.handleAuthorizationChange(fromCallbackManager: manager)
        }
    }

    private let lock = NSLock()
    private let requiresMainThread: Bool
    private let managerFactory: @Sendable () -> any LocationManagerAdapting
    private var manager: (any LocationManagerAdapting)?
    private let delegateProxy: DelegateProxy
    private let onAuthorizationChange: (@Sendable (LocationPermissionStatus) -> Void)?
    private var cachedStatus: LocationPermissionStatus

    public convenience init(
        onAuthorizationChange: (@Sendable (LocationPermissionStatus) -> Void)? = nil
    ) {
        self.init(
            requiresMainThread: true,
            managerFactory: { CLLocationManager() },
            onAuthorizationChange: onAuthorizationChange
        )
    }

    init(
        manager: any LocationManagerAdapting,
        onAuthorizationChange: (@Sendable (LocationPermissionStatus) -> Void)? = nil
    ) {
        self.requiresMainThread = false
        self.managerFactory = {
            preconditionFailure("managerFactory should not be called when manager is injected")
        }
        self.manager = manager
        self.delegateProxy = DelegateProxy()
        self.onAuthorizationChange = onAuthorizationChange
        self.cachedStatus = Self.mapStatus(manager.authorizationStatus)
        self.delegateProxy.owner = self
        manager.delegate = self.delegateProxy
    }

    init(
        requiresMainThread: Bool,
        managerFactory: @escaping @Sendable () -> any LocationManagerAdapting,
        onAuthorizationChange: (@Sendable (LocationPermissionStatus) -> Void)? = nil
    ) {
        self.requiresMainThread = requiresMainThread
        self.managerFactory = managerFactory
        self.delegateProxy = DelegateProxy()
        self.onAuthorizationChange = onAuthorizationChange
        self.cachedStatus = .notDetermined
        self.delegateProxy.owner = self

        // CLLocationManager delivers delegate callbacks on its creation thread's RunLoop,
        // so live instances must be created and prompted on the main thread.
        if !requiresMainThread || Thread.isMainThread {
            configureManagerOnCurrentThread()
        } else {
            DispatchQueue.main.async {
                self.configureManagerOnCurrentThread()
            }
        }
    }

    /// Returns the cached or live CoreLocation authorization status without triggering a prompt.
    public func currentStatus() -> LocationPermissionStatus {
        lock.lock()
        let mgr = manager
        let canReadLive = mgr != nil && (!requiresMainThread || Thread.isMainThread)
        if let mgr, canReadLive {
            let status = Self.mapStatus(mgr.authorizationStatus)
            cachedStatus = status
            lock.unlock()
            return status
        }
        let status = cachedStatus
        lock.unlock()
        return status
    }

    /// Initiates a user-triggered Location Services authorization request on the main thread.
    public func requestPermission() {
        if requiresMainThread && !Thread.isMainThread {
            DispatchQueue.main.async {
                self.performRequestPermissionOnCurrentThread()
            }
        } else {
            performRequestPermissionOnCurrentThread()
        }
    }

    /// Lazily instantiates the `CLLocationManager` adapter on the active thread.
    private func configureManagerOnCurrentThread() {
        lock.lock()
        let alreadyConfigured = manager != nil
        lock.unlock()
        guard !alreadyConfigured else { return }

        let created = managerFactory()
        lock.lock()
        if manager == nil {
            manager = created
            created.delegate = delegateProxy
            cachedStatus = Self.mapStatus(created.authorizationStatus)
        }
        lock.unlock()
    }

    /// Ensures the manager exists and prompts the user for location authorization.
    private func performRequestPermissionOnCurrentThread() {
        configureManagerOnCurrentThread()
        lock.lock()
        let target = manager
        lock.unlock()
        target?.requestWhenInUseAuthorization()
    }

    /// Synchronizes cached authorization status and notifies observers after a delegate callback.
    private func handleAuthorizationChange(fromCallbackManager cbManager: CLLocationManager) {
        lock.lock()
        let effectiveRawStatus: CLAuthorizationStatus
        if let storedManager = manager, !(storedManager is CLLocationManager) {
            effectiveRawStatus = storedManager.authorizationStatus
        } else {
            effectiveRawStatus = cbManager.authorizationStatus
        }
        let mapped = Self.mapStatus(effectiveRawStatus)
        cachedStatus = mapped
        let callback = onAuthorizationChange
        lock.unlock()
        callback?(mapped)
    }

    /// Maps macOS `CLAuthorizationStatus` constants to domain `LocationPermissionStatus` cases.
    private static func mapStatus(_ status: CLAuthorizationStatus) -> LocationPermissionStatus {
        switch status {
        case .authorizedAlways:
            return .authorized
        case .denied:
            return .denied
        case .restricted:
            return .restricted
        case .notDetermined:
            return .notDetermined
        @unknown default:
            return .notDetermined
        }
    }
}

/// Raw snapshot extracted from `CWInterface` prior to Location-permission gating.
struct RawWiFiReading: Sendable, Equatable {
    let interfaceName: String?
    let isPoweredOn: Bool
    let isConnected: Bool
    let ssid: String?
    let rssiDbm: Int?
    let txRateMbps: Double?
}

/// CoreWLAN provider returning RSSI & Tx rate freely and revealing SSID only when authorized.
public struct MacOSWiFiInfoProvider: WiFiInfoProvider, Sendable {
    private let locationPermissionProvider: any LocationPermissionProvider
    private let reader: @Sendable () -> RawWiFiReading

    public init(locationPermissionProvider: any LocationPermissionProvider) {
        self.init(
            locationPermissionProvider: locationPermissionProvider,
            reader: Self.readCurrentCoreWLANInterface
        )
    }

    init(
        locationPermissionProvider: any LocationPermissionProvider,
        reader: @escaping @Sendable () -> RawWiFiReading
    ) {
        self.locationPermissionProvider = locationPermissionProvider
        self.reader = reader
    }

    /// Reads current Wi-Fi interface state, redacting SSID when Location Services are unauthorized.
    public func currentWiFiInfo() -> WiFiInfo {
        let isAuthorized = locationPermissionProvider.isAuthorized
        let raw = reader()
        return WiFiInfo(
            interfaceName: raw.interfaceName,
            isPoweredOn: raw.isPoweredOn,
            isConnected: raw.isConnected,
            ssid: isAuthorized ? raw.ssid : nil,
            rssiDbm: raw.rssiDbm,
            txRateMbps: raw.txRateMbps
        )
    }

    /// Queries `CWWiFiClient.shared().interface()` for raw power, RSSI, TX rate, and SSID metrics.
    private static func readCurrentCoreWLANInterface() -> RawWiFiReading {
        guard let iface = CWWiFiClient.shared().interface() else {
            return RawWiFiReading(
                interfaceName: nil,
                isPoweredOn: false,
                isConnected: false,
                ssid: nil,
                rssiDbm: nil,
                txRateMbps: nil
            )
        }
        let powered = iface.powerOn()
        let txRate = iface.transmitRate()
        let rssi = iface.rssiValue()
        let connected = powered && (iface.wlanChannel() != nil || txRate > 0 || rssi != 0)
        return RawWiFiReading(
            interfaceName: iface.interfaceName,
            isPoweredOn: powered,
            isConnected: connected,
            ssid: iface.ssid(),
            rssiDbm: connected ? rssi : nil,
            txRateMbps: connected && txRate > 0 ? txRate : nil
        )
    }
}

// MARK: - APFS Purgeable Storage

/// Queries `URL.resourceValues` to compute APFS purgeable space without elevated privileges.
public struct MacOSStoragePurgeableProvider: StoragePurgeableProvider, Sendable {
    public init() {}

    /// Fetches APFS purgeable and available capacity metadata for `volumeURL`.
    public func purgeableInfo(for volumeURL: URL) -> StoragePurgeableInfo {
        let keys: Set<URLResourceKey> = [
            .volumeAvailableCapacityForImportantUsageKey,
            .volumeAvailableCapacityKey,
        ]
        var url = volumeURL
        url.removeAllCachedResourceValues()
        guard let values = try? url.resourceValues(forKeys: keys) else {
            return StoragePurgeableInfo()
        }

        return Self.compute(
            importantRaw: values.volumeAvailableCapacityForImportantUsage,
            regularRaw: values.volumeAvailableCapacity
        )
    }

    /// Computes purgeable byte delta from important-usage and regular available volume capacities.
    static func compute(importantRaw: Int64?, regularRaw: Int?) -> StoragePurgeableInfo {
        let rawImportant = UInt64(max(0, importantRaw ?? 0))
        let regular = UInt64(max(0, regularRaw ?? 0))
        // CacheDelete XPC can return 0 in restricted contexts while regular capacity succeeds.
        let important = max(rawImportant, regular)
        let purgeable = rawImportant > regular ? rawImportant - regular : 0

        return StoragePurgeableInfo(
            purgeableBytes: purgeable,
            importantAvailableBytes: important,
            regularAvailableBytes: regular
        )
    }
}

// MARK: - IOBluetooth & IORegistry Battery

/// Snapshot of a paired Bluetooth peripheral prior to HID battery lookup enrichment.
struct RawBluetoothDevice: Sendable, Equatable {
    let name: String?
    let nameOrAddress: String?
    let address: String?
    let isConnected: Bool

    /// Creates a raw Bluetooth device descriptor.
    init(
        name: String?,
        nameOrAddress: String?,
        address: String?,
        isConnected: Bool
    ) {
        self.name = name
        self.nameOrAddress = nameOrAddress
        self.address = address
        self.isConnected = isConnected
    }
}

/// HID battery percentages indexed by normalized MAC address and lowercase product name.
struct BatteryLookup: Sendable, Equatable {
    var byAddress: [String: Int] = [:]
    var byProduct: [String: Int] = [:]

    /// Creates an address/product HID battery lookup table.
    init(byAddress: [String: Int] = [:], byProduct: [String: Int] = [:]) {
        self.byAddress = byAddress
        self.byProduct = byProduct
    }
}

/// Thread-safe value container used to pass results back from bounded background queries.
private final class LockedResultBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?

    /// Stores `newValue` atomically inside the lock.
    func set(_ newValue: T) {
        lock.lock()
        value = newValue
        lock.unlock()
    }

    /// Reads the stored value atomically.
    func get() -> T? {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

/// Circuit-breaking timeout gate preventing `IOBluetoothCoreBluetoothCoordinator` XPC deadlocks
/// from hanging callers or stacking blocked background threads in sandboxed environments.
final class BluetoothQueryGate: @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "local.macsweep.bluetooth.query", qos: .utility)
    private var inFlight = false

    /// Creates an isolated query gate instance.
    init() {}

    /// Executes `work` on a background queue bounded by `timeoutSeconds`, returning `nil` on timeout
    /// or when a previous stalled query is still in flight.
    func runBounded<T: Sendable>(
        timeoutSeconds: TimeInterval,
        work: @escaping @Sendable () -> T
    ) -> T? {
        lock.lock()
        guard !inFlight else {
            lock.unlock()
            return nil
        }
        inFlight = true
        lock.unlock()

        let semaphore = DispatchSemaphore(value: 0)
        let resultBox = LockedResultBox<T>()

        queue.async { [weak self] in
            let output = work()
            resultBox.set(output)
            if let self {
                self.lock.lock()
                self.inFlight = false
                self.lock.unlock()
            }
            semaphore.signal()
        }

        let deadline = DispatchTime.now() + max(0.01, timeoutSeconds)
        guard semaphore.wait(timeout: deadline) == .success else {
            return nil
        }
        return resultBox.get()
    }
}

/// Enumerates connected paired Bluetooth peripherals enriched with IORegistry HID battery %.
public struct MacOSBluetoothDeviceProvider: BluetoothDeviceProvider, Sendable {
    private static let defaultQueryTimeoutSeconds: TimeInterval = 1.5
    private static let liveQueryGate = BluetoothQueryGate()

    private let timeoutSeconds: TimeInterval
    private let queryGate: BluetoothQueryGate
    private let pairedDevicesReader: @Sendable () -> [RawBluetoothDevice]
    private let batteryLookupReader: @Sendable () -> BatteryLookup

    /// Creates a production Bluetooth peripheral provider backed by `IOBluetooth` and `IOKit` HID.
    public init() {
        self.init(
            timeoutSeconds: Self.defaultQueryTimeoutSeconds,
            queryGate: Self.liveQueryGate,
            pairedDevicesReader: Self.readLivePairedDevices,
            batteryLookupReader: Self.readHIDBatteryLevels
        )
    }

    /// Creates a testable Bluetooth peripheral provider with injectable query gate and readers.
    init(
        timeoutSeconds: TimeInterval = MacOSBluetoothDeviceProvider.defaultQueryTimeoutSeconds,
        queryGate: BluetoothQueryGate = BluetoothQueryGate(),
        pairedDevicesReader: @escaping @Sendable () -> [RawBluetoothDevice],
        batteryLookupReader: @escaping @Sendable () -> BatteryLookup
    ) {
        self.timeoutSeconds = timeoutSeconds
        self.queryGate = queryGate
        self.pairedDevicesReader = pairedDevicesReader
        self.batteryLookupReader = batteryLookupReader
    }

    /// Returns connected paired Bluetooth devices paired with available HID battery percentages,
    /// returning `[]` safely if the underlying Bluetooth coordinator query times out.
    public func connectedDevices() -> [BluetoothDeviceInfo] {
        guard
            let paired = queryGate.runBounded(
                timeoutSeconds: timeoutSeconds,
                work: pairedDevicesReader
            )
        else {
            return []
        }

        let connected = paired.filter(\.isConnected)
        guard !connected.isEmpty else {
            return []
        }

        let batteryMap = batteryLookupReader()
        return connected.compactMap { device in
            let rawName = device.name?.trimmingCharacters(in: .whitespacesAndNewlines)
            let rawAddress = device.address?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let trimmedNameOrAddress = device.nameOrAddress?.trimmingCharacters(in: .whitespacesAndNewlines)
            let displayName =
                (rawName?.isEmpty == false ? rawName : nil)
                ?? (trimmedNameOrAddress?.isEmpty == false ? trimmedNameOrAddress : nil)
                ?? (rawAddress.isEmpty ? "Bluetooth Device" : rawAddress)

            let normalizedAddr = Self.normalizeAddress(rawAddress)
            let battery =
                batteryMap.byAddress[normalizedAddr]
                ?? batteryMap.byProduct[displayName.lowercased()]
            let identifier = normalizedAddr.isEmpty ? displayName : normalizedAddr

            return BluetoothDeviceInfo(
                id: identifier,
                name: displayName,
                address: rawAddress,
                isConnected: true,
                batteryPercent: battery
            )
        }
        .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Reads currently paired Bluetooth devices from `IOBluetoothDevice.pairedDevices()`.
    static func readLivePairedDevices() -> [RawBluetoothDevice] {
        guard let paired = IOBluetoothDevice.pairedDevices() as? [IOBluetoothDevice] else {
            return []
        }
        return paired.map { device in
            RawBluetoothDevice(
                name: device.name,
                nameOrAddress: device.nameOrAddress,
                address: device.addressString,
                isConnected: device.isConnected()
            )
        }
    }

    /// Scans IORegistry HID services to build a battery-percentage lookup by address and product name.
    static func readHIDBatteryLevels() -> BatteryLookup {
        var lookup = BatteryLookup()
        let serviceClasses = ["AppleDeviceManagementHIDEventService", "IOBluetoothHIDDriver"]

        for className in serviceClasses {
            guard let matching = IOServiceMatching(className) else { continue }
            var iterator: io_iterator_t = 0
            let status = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator)
            guard status == KERN_SUCCESS else { continue }
            defer { IOObjectRelease(iterator) }

            while case let entry = IOIteratorNext(iterator), entry != 0 {
                defer { IOObjectRelease(entry) }
                var propertiesRef: Unmanaged<CFMutableDictionary>?
                guard
                    IORegistryEntryCreateCFProperties(
                        entry,
                        &propertiesRef,
                        kCFAllocatorDefault,
                        0
                    ) == KERN_SUCCESS,
                    let dict = propertiesRef?.takeRetainedValue() as? [String: Any],
                    let rawBattery = dict["BatteryPercent"] as? NSNumber
                else {
                    continue
                }

                let percent = rawBattery.intValue
                guard (0...100).contains(percent) else { continue }

                if let addr = dict["DeviceAddress"] as? String {
                    let normalized = normalizeAddress(addr)
                    if !normalized.isEmpty {
                        lookup.byAddress[normalized] = percent
                    }
                }
                if let product = dict["Product"] as? String {
                    let key = product.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if !key.isEmpty {
                        lookup.byProduct[key] = percent
                    }
                }
            }
        }

        return lookup
    }

    /// Normalizes a Bluetooth MAC address to lowercase alphanumeric characters for matching.
    private static func normalizeAddress(_ raw: String) -> String {
        raw.lowercased()
            .replacingOccurrences(of: ":", with: "")
            .replacingOccurrences(of: "-", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

// MARK: - NSWorkspace Actions

/// Executes Finder reveal, safe volume ejection, and Full Disk Access System Settings deep link.
public struct MacOSWorkspaceActionsProvider: WorkspaceActionsProvider, Sendable {
    private static let fullDiskAccessSettingsURL = URL(
        string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
    )!

    public init() {}

    /// Opens Finder and selects the filesystem item at `path`.
    public func revealInFinder(path: String) {
        let url = URL(fileURLWithPath: path)
        if Thread.isMainThread {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            DispatchQueue.main.async {
                NSWorkspace.shared.activateFileViewerSelecting([url])
            }
        }
    }

    /// Unmounts and ejects the external device mounted at `mountPath`.
    public func ejectVolume(mountPath: String) throws {
        let url = URL(fileURLWithPath: mountPath)
        try NSWorkspace.shared.unmountAndEjectDevice(at: url)
    }

    /// Launches System Settings directly to Privacy & Security -> Full Disk Access.
    public func openFullDiskAccessSettings() {
        let url = Self.fullDiskAccessSettingsURL
        if Thread.isMainThread {
            NSWorkspace.shared.open(url)
        } else {
            DispatchQueue.main.async {
                NSWorkspace.shared.open(url)
            }
        }
    }

    /// Opens an external `https://` URL in the user's default browser.
    public func openURL(_ url: URL) {
        guard url.scheme?.lowercased() == "https" else { return }
        if Thread.isMainThread {
            NSWorkspace.shared.open(url)
        } else {
            DispatchQueue.main.async {
                NSWorkspace.shared.open(url)
            }
        }
    }
}

// MARK: - macOS networkQuality Speed Test

/// Errors raised while running or parsing `/usr/bin/networkQuality`.
public enum NetworkSpeedTestError: Error, LocalizedError, Sendable, Equatable {
    case toolUnavailable
    case executionFailed(String)
    case invalidOutput

    public var errorDescription: String? {
        switch self {
        case .toolUnavailable:
            return L10n.tr("speed.error.unavailable")
        case .executionFailed(let detail):
            if detail.isEmpty {
                return L10n.tr("speed.error.generic")
            }
            return L10n.tr("speed.error.detail", "\(detail)")
        case .invalidOutput:
            return L10n.tr("speed.error.invalid")
        }
    }
}

/// Runs macOS's built-in `/usr/bin/networkQuality -c` asynchronously without elevated privileges.
public struct MacOSNetworkQualitySpeedTestProvider: NetworkSpeedTestProvider, Sendable {
    private let executablePath: String

    /// Runs the system `networkQuality` tool; tests pass a stand-in executable.
    public init(executablePath: String = "/usr/bin/networkQuality") {
        self.executablePath = executablePath
    }

    /// Executes `/usr/bin/networkQuality -c` asynchronously and decodes throughput/RTT metrics.
    public func runSpeedTest() async throws -> NetworkSpeedTestResult {
        guard FileManager.default.isExecutableFile(atPath: executablePath) else {
            throw NetworkSpeedTestError.toolUnavailable
        }

        let box = SpeedTestProcessBox()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                box.setContinuation(continuation)

                DispatchQueue.global(qos: .userInitiated).async {
                    if box.isCancelled {
                        box.resume(with: .failure(CancellationError()))
                        return
                    }

                    let process = Process()
                    process.executableURL = URL(fileURLWithPath: executablePath)
                    process.arguments = ["-c"]

                    let stdoutPipe = Pipe()
                    let stderrPipe = Pipe()
                    process.standardOutput = stdoutPipe
                    process.standardError = stderrPipe

                    box.attachProcess(process)
                    if box.isCancelled {
                        box.resume(with: .failure(CancellationError()))
                        return
                    }

                    do {
                        try process.run()
                    } catch {
                        box.resume(with: .failure(error))
                        return
                    }

                    // Drain stdout and stderr concurrently before waitUntilExit() to avoid pipe deadlocks.
                    let group = DispatchGroup()
                    let pipeData = ProcessPipeBox()

                    group.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                        pipeData.setStdout(data)
                        group.leave()
                    }

                    group.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        let data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                        pipeData.setStderr(data)
                        group.leave()
                    }

                    process.waitUntilExit()
                    group.wait()

                    if box.isCancelled {
                        box.resume(with: .failure(CancellationError()))
                        return
                    }

                    guard process.terminationStatus == 0 else {
                        let errText =
                            String(data: pipeData.stderr, encoding: .utf8)?
                            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        box.resume(with: .failure(NetworkSpeedTestError.executionFailed(errText)))
                        return
                    }

                    do {
                        let parsed = try Self.parseNetworkQualityJSON(pipeData.stdout)
                        box.resume(with: .success(parsed))
                    } catch {
                        box.resume(with: .failure(error))
                    }
                }
            }
        } onCancel: {
            box.cancel()
        }
    }

    /// Parses the JSON output produced by `/usr/bin/networkQuality -c`.
    public static func parseNetworkQualityJSON(
        _ data: Data,
        measuredAt: Date = Date()
    ) throws -> NetworkSpeedTestResult {
        struct RawPayload: Decodable {
            let dl_throughput: Double?
            let ul_throughput: Double?
            let base_rtt: Double?
            let responsiveness: Double?
            let interface_name: String?
        }

        let payload: RawPayload
        do {
            payload = try JSONDecoder().decode(RawPayload.self, from: data)
        } catch {
            throw NetworkSpeedTestError.invalidOutput
        }

        guard let dlBps = payload.dl_throughput,
            let ulBps = payload.ul_throughput,
            dlBps.isFinite, dlBps >= 0,
            ulBps.isFinite, ulBps >= 0
        else {
            throw NetworkSpeedTestError.invalidOutput
        }

        let rtt = payload.base_rtt.flatMap { $0.isFinite && $0 >= 0 ? $0 : nil }
        let rpm = payload.responsiveness.flatMap { $0.isFinite && $0 >= 0 ? $0 : nil }
        let iface = payload.interface_name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanInterface = (iface?.isEmpty == false) ? iface : nil

        return NetworkSpeedTestResult(
            downloadMbps: dlBps / 1_000_000.0,
            uploadMbps: ulBps / 1_000_000.0,
            baseRttMs: rtt,
            responsivenessRpm: rpm,
            interfaceName: cleanInterface,
            measuredAt: measuredAt
        )
    }
}

private final class SpeedTestProcessBox: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var continuation: CheckedContinuation<NetworkSpeedTestResult, Error>?
    private var cancelled = false
    private var resumed = false

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    /// Registers the async continuation or fails immediately if cancellation already occurred.
    func setContinuation(_ continuation: CheckedContinuation<NetworkSpeedTestResult, Error>) {
        lock.lock()
        self.continuation = continuation
        let alreadyCancelled = cancelled
        lock.unlock()
        if alreadyCancelled {
            resume(with: .failure(CancellationError()))
        }
    }

    /// Attaches the launched `Process` instance and terminates it immediately if pre-cancelled.
    func attachProcess(_ process: Process) {
        lock.lock()
        self.process = process
        let shouldTerminate = cancelled
        lock.unlock()
        if shouldTerminate && process.isRunning {
            process.terminate()
        }
    }

    /// Terminates any active `networkQuality` subprocess and fails the continuation with cancellation.
    func cancel() {
        lock.lock()
        cancelled = true
        let currentProcess = process
        let shouldResume = !resumed
        let cont = shouldResume ? continuation : nil
        if shouldResume {
            resumed = true
            continuation = nil
        }
        lock.unlock()

        if let currentProcess, currentProcess.isRunning {
            currentProcess.terminate()
        }
        cont?.resume(throwing: CancellationError())
    }

    /// Resumes the stored continuation exactly once with the completed or failed result.
    func resume(with result: Result<NetworkSpeedTestResult, Error>) {
        lock.lock()
        guard !resumed else {
            lock.unlock()
            return
        }
        resumed = true
        let cont = continuation
        continuation = nil
        lock.unlock()

        switch result {
        case .success(let value):
            cont?.resume(returning: value)
        case .failure(let error):
            cont?.resume(throwing: error)
        }
    }
}

// MARK: - Process Monitor (Per-App RAM & CPU)

/// Samples GUI and menu-bar apps plus their helper/child process trees via `NSWorkspace` and `libproc`.
public final class MacOSProcessMonitorProvider: ProcessMonitorProvider, @unchecked Sendable {
    /// Activation policy classification mapped from `NSApplication.ActivationPolicy`.
    public enum AppActivationKind: Sendable, Equatable {
        case regular
        case accessory
        case prohibited
    }

    /// Running application metadata resolved from `NSWorkspace`.
    public struct WorkspaceAppRecord: Sendable, Equatable {
        public let pid: Int32
        public let name: String
        public let bundleIdentifier: String?
        public let bundlePath: String?
        public let activationPolicy: AppActivationKind

        /// Creates a workspace application descriptor for process-tree attribution.
        public init(
            pid: Int32,
            name: String,
            bundleIdentifier: String?,
            bundlePath: String?,
            activationPolicy: AppActivationKind
        ) {
            self.pid = pid
            self.name = name
            self.bundleIdentifier = bundleIdentifier
            self.bundlePath = bundlePath
            self.activationPolicy = activationPolicy
        }
    }

    /// Kernel snapshot for a single running process PID.
    public struct ProcessSnapshot: Sendable, Equatable {
        public let pid: Int32
        public let ppid: Int32
        public let executablePath: String?
        public let memoryBytes: UInt64
        public let cpuNs: UInt64

        /// Creates a single-process snapshot used during per-application aggregation.
        public init(
            pid: Int32,
            ppid: Int32,
            executablePath: String?,
            memoryBytes: UInt64,
            cpuNs: UInt64
        ) {
            self.pid = pid
            self.ppid = ppid
            self.executablePath = executablePath
            self.memoryBytes = memoryBytes
            self.cpuNs = cpuNs
        }
    }

    /// Cumulative CPU timestamp sample captured for a single PID.
    public struct ProcessCpuSample: Sendable, Equatable {
        public let cpuNs: UInt64
        public let sampledAt: Date

        /// Creates a cumulative CPU nanosecond sample at `sampledAt`.
        public init(cpuNs: UInt64, sampledAt: Date) {
            self.cpuNs = cpuNs
            self.sampledAt = sampledAt
        }
    }

    private struct AppAccumulator {
        let owner: WorkspaceAppRecord
        var memoryBytes: UInt64
        var cpuPercent: Double
    }

    private let lock = NSLock()
    private var previousSamples: [Int32: ProcessCpuSample] = [:]

    public init() {}

    /// Samples regular and accessory apps, aggregating helper and child process RAM and CPU per bundle.
    public func sampleRunningApps() -> [RunningAppUsage] {
        let now = Date()
        let selfPid = ProcessInfo.processInfo.processIdentifier
        let workspaceApps: [WorkspaceAppRecord] = NSWorkspace.shared.runningApplications.compactMap { app in
            guard !app.isTerminated, app.processIdentifier > 0 else { return nil }
            let policy = Self.mapActivationPolicy(app.activationPolicy)
            guard policy == .regular || policy == .accessory else { return nil }
            let pid = app.processIdentifier
            let rawName = app.localizedName?.trimmingCharacters(in: .whitespacesAndNewlines)
            let fallbackName = app.bundleURL?.deletingPathExtension().lastPathComponent
            let name = (rawName?.isEmpty == false ? rawName : nil) ?? fallbackName ?? "App (\(pid))"
            return WorkspaceAppRecord(
                pid: pid,
                name: name,
                bundleIdentifier: app.bundleIdentifier,
                bundlePath: app.bundleURL?.path,
                activationPolicy: policy
            )
        }

        let maxPercent = Double(max(1, ProcessInfo.processInfo.activeProcessorCount) * 100)
        var timebase = mach_timebase_info_data_t()
        let timebaseValid = mach_timebase_info(&timebase) == KERN_SUCCESS && timebase.denom > 0

        let pids = Self.listAllPids()
        let snapshots = pids.compactMap { pid in
            Self.readProcessSnapshot(pid: pid, timebase: timebase, timebaseValid: timebaseValid)
        }

        lock.lock()
        let oldSamples = previousSamples
        lock.unlock()

        let aggregated = Self.aggregateRunningApps(
            workspaceApps: workspaceApps,
            processes: snapshots,
            previousSamples: oldSamples,
            now: now,
            selfPid: selfPid,
            maxPercent: maxPercent
        )

        lock.lock()
        previousSamples = aggregated.nextSamples
        lock.unlock()

        return aggregated.apps
    }

    /// Sends a graceful terminate request to the running GUI or accessory app with `pid` (excluding Finder and self).
    public func terminateApp(pid: Int32) -> Bool {
        let selfPid = ProcessInfo.processInfo.processIdentifier
        guard pid > 0, pid != selfPid else { return false }
        guard let app = NSRunningApplication(processIdentifier: pid),
            app.activationPolicy == .regular || app.activationPolicy == .accessory,
            app.bundleIdentifier != "com.apple.finder"
        else {
            return false
        }
        return app.terminate()
    }

    /// Extracts the outermost `.app` bundle path enclosing `executablePath`, if any.
    public static func enclosingAppBundlePath(for executablePath: String) -> String? {
        guard !executablePath.isEmpty else { return nil }
        let standardized = URL(fileURLWithPath: executablePath).standardized.path
        let components = (standardized as NSString).pathComponents
        var prefix = ""
        for component in components {
            if component == "/" {
                prefix = "/"
            } else if prefix == "/" {
                prefix = "/\(component)"
            } else if prefix.isEmpty {
                prefix = component
            } else {
                prefix = "\(prefix)/\(component)"
            }

            if component.lowercased().hasSuffix(".app") {
                return prefix
            }
        }
        return nil
    }

    /// Aggregates per-process memory and CPU deltas into owning GUI and menu-bar applications.
    public static func aggregateRunningApps(
        workspaceApps: [WorkspaceAppRecord],
        processes: [ProcessSnapshot],
        previousSamples: [Int32: ProcessCpuSample],
        now: Date,
        selfPid: Int32,
        maxPercent: Double
    ) -> (apps: [RunningAppUsage], nextSamples: [Int32: ProcessCpuSample]) {
        let eligibleApps = workspaceApps.filter {
            ($0.activationPolicy == .regular || $0.activationPolicy == .accessory) && $0.pid > 0
        }

        var appByPid: [Int32: WorkspaceAppRecord] = [:]
        var appByBundlePath: [String: WorkspaceAppRecord] = [:]
        for app in eligibleApps {
            appByPid[app.pid] = app
            if let rawBundlePath = app.bundlePath,
                let bundleKey = enclosingAppBundlePath(for: rawBundlePath)
            {
                if let existing = appByBundlePath[bundleKey] {
                    if Self.prefers(app, over: existing) {
                        appByBundlePath[bundleKey] = app
                    }
                } else {
                    appByBundlePath[bundleKey] = app
                }
            }
        }

        var procByPid: [Int32: ProcessSnapshot] = [:]
        procByPid.reserveCapacity(processes.count)
        for proc in processes where proc.pid > 0 {
            procByPid[proc.pid] = proc
        }

        var nextSamples: [Int32: ProcessCpuSample] = [:]
        nextSamples.reserveCapacity(processes.count)
        var accumulators: [Int32: AppAccumulator] = [:]

        for proc in processes where proc.pid > 0 {
            let prev = previousSamples[proc.pid]
            let elapsed = prev.map { now.timeIntervalSince($0.sampledAt) } ?? 0
            let procCpuPct = Self.computeCpuPercent(
                previousCpuNs: prev?.cpuNs,
                currentCpuNs: proc.cpuNs,
                elapsedSeconds: elapsed,
                maxPercent: maxPercent
            )
            nextSamples[proc.pid] = ProcessCpuSample(cpuNs: proc.cpuNs, sampledAt: now)

            guard
                let owner = resolveOwner(
                    for: proc,
                    appByPid: appByPid,
                    appByBundlePath: appByBundlePath,
                    procByPid: procByPid
                )
            else {
                continue
            }

            if var existing = accumulators[owner.pid] {
                let (sum, overflow) = existing.memoryBytes.addingReportingOverflow(proc.memoryBytes)
                existing.memoryBytes = overflow ? UInt64.max : sum
                existing.cpuPercent += procCpuPct
                accumulators[owner.pid] = existing
            } else {
                accumulators[owner.pid] = AppAccumulator(
                    owner: owner,
                    memoryBytes: proc.memoryBytes,
                    cpuPercent: procCpuPct
                )
            }
        }

        let boundedMax = maxPercent.isFinite && maxPercent > 0 ? maxPercent : 0
        let apps = accumulators.values
            .map { acc in
                let owner = acc.owner
                let canTerminate = (owner.pid != selfPid) && (owner.bundleIdentifier != "com.apple.finder")
                return RunningAppUsage(
                    pid: owner.pid,
                    name: owner.name,
                    bundleIdentifier: owner.bundleIdentifier,
                    memoryBytes: acc.memoryBytes,
                    cpuPercent: min(boundedMax, max(0, acc.cpuPercent)),
                    canTerminate: canTerminate
                )
            }
            .sorted { $0.pid < $1.pid }

        return (apps, nextSamples)
    }

    /// Computes bounded CPU percentage delta from cumulative nanosecond totals.
    public static func computeCpuPercent(
        previousCpuNs: UInt64?,
        currentCpuNs: UInt64,
        elapsedSeconds: Double,
        maxPercent: Double
    ) -> Double {
        guard let previousCpuNs,
            currentCpuNs >= previousCpuNs,
            elapsedSeconds.isFinite,
            elapsedSeconds > 0.05,
            maxPercent.isFinite,
            maxPercent > 0
        else {
            return 0
        }
        let deltaNs = Double(currentCpuNs - previousCpuNs)
        let rawPct = (deltaNs / (elapsedSeconds * 1_000_000_000.0)) * 100.0
        return min(maxPercent, max(0, rawPct))
    }

    /// Maps `NSApplication.ActivationPolicy` to `AppActivationKind`.
    private static func mapActivationPolicy(_ policy: NSApplication.ActivationPolicy) -> AppActivationKind {
        switch policy {
        case .regular:
            return .regular
        case .accessory:
            return .accessory
        case .prohibited:
            return .prohibited
        @unknown default:
            return .prohibited
        }
    }

    /// Chooses the preferred owner when multiple running applications share the same bundle path.
    private static func prefers(_ candidate: WorkspaceAppRecord, over current: WorkspaceAppRecord) -> Bool {
        if candidate.activationPolicy != current.activationPolicy {
            return candidate.activationPolicy == .regular
        }
        return candidate.pid < current.pid
    }

    /// Resolves the owning workspace application for `proc` via PID, bundle path, or `ppid` ancestry walk.
    private static func resolveOwner(
        for proc: ProcessSnapshot,
        appByPid: [Int32: WorkspaceAppRecord],
        appByBundlePath: [String: WorkspaceAppRecord],
        procByPid: [Int32: ProcessSnapshot]
    ) -> WorkspaceAppRecord? {
        if let direct = appByPid[proc.pid] {
            return direct
        }
        if let path = proc.executablePath,
            let bundle = enclosingAppBundlePath(for: path),
            let owner = appByBundlePath[bundle]
        {
            return owner
        }

        var visited: Set<Int32> = [proc.pid]
        var cursor = proc.ppid
        for _ in 0..<16 {
            guard cursor > 1, visited.insert(cursor).inserted else { break }
            if let direct = appByPid[cursor] {
                return direct
            }
            guard let parentProc = procByPid[cursor] else { break }
            if let path = parentProc.executablePath,
                let bundle = enclosingAppBundlePath(for: path),
                let owner = appByBundlePath[bundle]
            {
                return owner
            }
            cursor = parentProc.ppid
        }
        return nil
    }

    /// Enumerates all live kernel PIDs using `proc_listallpids`.
    private static func listAllPids() -> [Int32] {
        let initialBytes = proc_listallpids(nil, 0)
        guard initialBytes > 0 else { return [] }
        let estimatedCount = Int(initialBytes) / MemoryLayout<Int32>.stride + 64
        var pids = [Int32](repeating: 0, count: estimatedCount)
        let actualBytes = pids.withUnsafeMutableBufferPointer { buffer in
            proc_listallpids(buffer.baseAddress, Int32(buffer.count * MemoryLayout<Int32>.stride))
        }
        guard actualBytes > 0 else { return [] }
        let count = min(pids.count, Int(actualBytes) / MemoryLayout<Int32>.stride)
        return pids.prefix(count).filter { $0 > 0 }
    }

    /// Captures footprint RAM, CPU nanoseconds, `ppid`, and executable path for a single PID.
    private static func readProcessSnapshot(
        pid: Int32,
        timebase: mach_timebase_info_data_t,
        timebaseValid: Bool
    ) -> ProcessSnapshot? {
        var rusage = rusage_info_v4()
        let rusageResult = withUnsafeMutablePointer(to: &rusage) { ptr -> Int32 in
            ptr.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { rusagePtr in
                proc_pid_rusage(pid, RUSAGE_INFO_V4, rusagePtr)
            }
        }
        guard rusageResult == 0 else { return nil }

        let totalTicks = rusage.ri_user_time &+ rusage.ri_system_time
        let cpuNs: UInt64 = {
            guard timebaseValid else { return totalTicks }
            let denom = UInt64(timebase.denom)
            let numer = UInt64(timebase.numer)
            let quotient = (totalTicks / denom).multipliedReportingOverflow(by: numer)
            let remainder = ((totalTicks % denom) * numer) / denom
            if quotient.overflow {
                return UInt64.max
            }
            let (total, addOverflow) = quotient.partialValue.addingReportingOverflow(remainder)
            return addOverflow ? UInt64.max : total
        }()

        var bsdInfo = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let bsdBytes = withUnsafeMutablePointer(to: &bsdInfo) { ptr in
            proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ptr, bsdSize)
        }
        let ppid: Int32 = bsdBytes == bsdSize ? Int32(bitPattern: bsdInfo.pbi_ppid) : 0

        let maxPathLen = Int(MAXPATHLEN) * 4
        var pathBuffer = [CChar](repeating: 0, count: maxPathLen)
        let pathLen = pathBuffer.withUnsafeMutableBufferPointer { buffer in
            proc_pidpath(pid, buffer.baseAddress, UInt32(buffer.count))
        }
        let executablePath: String? =
            pathLen > 0
            ? String(decoding: pathBuffer.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            : nil

        return ProcessSnapshot(
            pid: pid,
            ppid: ppid,
            executablePath: executablePath,
            memoryBytes: rusage.ri_phys_footprint,
            cpuNs: cpuNs
        )
    }
}

// MARK: - AppleSmartBattery Extra Metadata

/// Reads non-privileged temperature and design cycle count from IOKit `AppleSmartBattery`.
public struct MacOSBatteryExtraInfoProvider: BatteryExtraInfoProvider, Sendable {
    public init() {}

    /// Queries IORegistry `AppleSmartBattery` for battery temperature and design cycle count.
    public func readBatteryExtraInfo() -> BatteryExtraInfo {
        guard let matching = IOServiceMatching("AppleSmartBattery") else {
            return BatteryExtraInfo()
        }
        var iterator: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator) == KERN_SUCCESS else {
            return BatteryExtraInfo()
        }
        defer { IOObjectRelease(iterator) }

        let service = IOIteratorNext(iterator)
        guard service != 0 else {
            return BatteryExtraInfo()
        }
        defer { IOObjectRelease(service) }

        var propsRef: Unmanaged<CFMutableDictionary>?
        guard
            IORegistryEntryCreateCFProperties(
                service,
                &propsRef,
                kCFAllocatorDefault,
                0
            ) == KERN_SUCCESS,
            let dict = propsRef?.takeRetainedValue() as? [String: Any]
        else {
            return BatteryExtraInfo()
        }

        let batteryData = dict["BatteryData"] as? [String: Any]
        let rawTemp =
            (dict["Temperature"] as? NSNumber)?.int64Value
            ?? (batteryData?["Temperature"] as? NSNumber)?.int64Value
        let rawDesignCycles =
            (dict["DesignCycleCount9C"] as? NSNumber)?.intValue
            ?? (batteryData?["DesignCycleCount9C"] as? NSNumber)?.intValue

        let parsedTemp = Self.parseBatteryTemperatureC(rawTemp)
        let designCycles: UInt32 = {
            if let raw = rawDesignCycles, (100...5000).contains(raw) {
                return UInt32(raw)
            }
            return 1000
        }()

        return BatteryExtraInfo(temperatureC: parsedTemp, designCycleCount: designCycles)
    }

    /// Parses AppleSmartBattery `Temperature` in either centi-Kelvin (`27000...35000`) or centi-Celsius (`1000...7500`).
    public static func parseBatteryTemperatureC(_ raw: Int64?) -> Double? {
        guard let raw else { return nil }
        if (27_000...35_000).contains(raw) {
            return (Double(raw) / 100.0) - 273.15
        }
        if (1_000...7_500).contains(raw) {
            return Double(raw) / 100.0
        }
        return nil
    }
}
