import AppKit
import CoreLocation
import CoreWLAN
import Foundation
import IOBluetooth
import IOKit

// MARK: - Location Permission & CoreWLAN Wi-Fi

/// Internal adapter over `CLLocationManager` so tests can verify prompt isolation deterministically.
protocol LocationManagerAdapting: AnyObject {
    var authorizationStatus: CLAuthorizationStatus { get }
    var delegate: CLLocationManagerDelegate? { get set }
    func requestWhenInUseAuthorization()
}

extension CLLocationManager: LocationManagerAdapting {}

/// Click-only Location Services permission provider (`requestWhenInUseAuthorization` is never
/// called during initialization or passive status/Wi-Fi reads).
public final class MacOSLocationPermissionProvider: LocationPermissionProvider, @unchecked Sendable {
    private final class DelegateProxy: NSObject, CLLocationManagerDelegate {
        weak var owner: MacOSLocationPermissionProvider?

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

    public func requestPermission() {
        if requiresMainThread && !Thread.isMainThread {
            DispatchQueue.main.async {
                self.performRequestPermissionOnCurrentThread()
            }
        } else {
            performRequestPermissionOnCurrentThread()
        }
    }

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

    private func performRequestPermissionOnCurrentThread() {
        configureManagerOnCurrentThread()
        lock.lock()
        let target = manager
        lock.unlock()
        target?.requestWhenInUseAuthorization()
    }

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

/// Enumerates connected paired Bluetooth peripherals enriched with IORegistry HID battery %.
public struct MacOSBluetoothDeviceProvider: BluetoothDeviceProvider, Sendable {
    public init() {}

    public func connectedDevices() -> [BluetoothDeviceInfo] {
        guard let paired = IOBluetoothDevice.pairedDevices() as? [IOBluetoothDevice] else {
            return []
        }

        let connected = paired.filter { $0.isConnected() }
        guard !connected.isEmpty else {
            return []
        }

        let batteryMap = Self.readHIDBatteryLevels()
        return connected.compactMap { device in
            let rawName = device.name?.trimmingCharacters(in: .whitespacesAndNewlines)
            let rawAddress = device.addressString?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let displayName = (rawName?.isEmpty == false ? rawName : nil)
                ?? device.nameOrAddress
                ?? (rawAddress.isEmpty ? "Bluetooth Device" : rawAddress)

            let normalizedAddr = Self.normalizeAddress(rawAddress)
            let battery = batteryMap.byAddress[normalizedAddr]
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

    private struct BatteryLookup {
        var byAddress: [String: Int] = [:]
        var byProduct: [String: Int] = [:]
    }

    private static func readHIDBatteryLevels() -> BatteryLookup {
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
                guard IORegistryEntryCreateCFProperties(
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

    public func ejectVolume(mountPath: String) throws {
        let url = URL(fileURLWithPath: mountPath)
        try NSWorkspace.shared.unmountAndEjectDevice(at: url)
    }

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
            return "Strumento networkQuality di macOS non disponibile."
        case .executionFailed(let detail):
            if detail.isEmpty {
                return "Test di velocità non riuscito. Verifica la connessione."
            }
            return "Test di velocità non riuscito: \(detail)"
        case .invalidOutput:
            return "Risultato del test di velocità non valido."
        }
    }
}

/// Runs macOS's built-in `/usr/bin/networkQuality -c` asynchronously without elevated privileges.
public struct MacOSNetworkQualitySpeedTestProvider: NetworkSpeedTestProvider, Sendable {
    private static let executablePath = "/usr/bin/networkQuality"

    public init() {}

    public func runSpeedTest() async throws -> NetworkSpeedTestResult {
        guard FileManager.default.isExecutableFile(atPath: Self.executablePath) else {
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
                    process.executableURL = URL(fileURLWithPath: Self.executablePath)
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
                    let pipeData = PipeDataBox()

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
                        let errText = String(data: pipeData.stderr, encoding: .utf8)?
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

private final class PipeDataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var _stdout = Data()
    private var _stderr = Data()

    func setStdout(_ data: Data) {
        lock.lock()
        _stdout = data
        lock.unlock()
    }

    func setStderr(_ data: Data) {
        lock.lock()
        _stderr = data
        lock.unlock()
    }

    var stdout: Data {
        lock.lock()
        defer { lock.unlock() }
        return _stdout
    }

    var stderr: Data {
        lock.lock()
        defer { lock.unlock() }
        return _stderr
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

    func setContinuation(_ continuation: CheckedContinuation<NetworkSpeedTestResult, Error>) {
        lock.lock()
        self.continuation = continuation
        let alreadyCancelled = cancelled
        lock.unlock()
        if alreadyCancelled {
            resume(with: .failure(CancellationError()))
        }
    }

    func attachProcess(_ process: Process) {
        lock.lock()
        self.process = process
        let shouldTerminate = cancelled
        lock.unlock()
        if shouldTerminate && process.isRunning {
            process.terminate()
        }
    }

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
