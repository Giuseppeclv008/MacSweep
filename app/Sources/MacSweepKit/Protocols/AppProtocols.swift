import Foundation

/// Abstracts all Rust C-ABI engine operations so stores and views remain testable.
public protocol CoreEngineClient: Sendable {
    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot
    func smartScanStart(options: ScanOptions?) async throws -> UInt64
    func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse
    func smartScanCancel(scanId: UInt64) async -> Bool
    func smartScanDrop(scanId: UInt64) async
    func cleanExecute(request: CleanRequest) async throws -> CleanReport
    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport
    func scanLoginItems() async throws -> [SecurityFinding]
    func checkFDA() async -> Bool
}

public extension CoreEngineClient {
    func smartScanStart() async throws -> UInt64 {
        try await smartScanStart(options: nil)
    }
}

/// Abstracts Touch ID / macOS account password gating before destructive mutations.
public protocol LocalAuthenticator: Sendable {
    func authenticate(reason: String) async -> Bool
}

/// Abstracts passive status reads and explicit user-triggered CoreLocation permission requests.
public protocol LocationPermissionProvider: Sendable {
    func currentStatus() -> LocationPermissionStatus
    func requestPermission()
}

public extension LocationPermissionProvider {
    var isAuthorized: Bool {
        currentStatus().isAuthorized
    }
}

/// Abstracts CoreWLAN interface inspection without auto-prompting for Location permission.
public protocol WiFiInfoProvider: Sendable {
    func currentWiFiInfo() -> WiFiInfo
}

/// Abstracts APFS purgeable space inspection via Foundation volume resource values.
public protocol StoragePurgeableProvider: Sendable {
    func purgeableInfo(for volumeURL: URL) -> StoragePurgeableInfo
}

public extension StoragePurgeableProvider {
    func purgeableInfo() -> StoragePurgeableInfo {
        purgeableInfo(for: URL(fileURLWithPath: "/"))
    }
}

/// Abstracts connected Bluetooth device enumeration and HID battery lookup.
public protocol BluetoothDeviceProvider: Sendable {
    func connectedDevices() -> [BluetoothDeviceInfo]
}

/// Abstracts macOS workspace actions (Finder reveal, volume eject, System Settings deep link).
public protocol WorkspaceActionsProvider: Sendable {
    func revealInFinder(path: String)
    func ejectVolume(mountPath: String) throws
    func openFullDiskAccessSettings()
}

/// Runs an on-demand network throughput and latency measurement (e.g. via macOS `networkQuality`).
public protocol NetworkSpeedTestProvider: Sendable {
    func runSpeedTest() async throws -> NetworkSpeedTestResult
}

/// Samples live per-app RAM and CPU utilization for user GUI applications and allows graceful termination.
public protocol ProcessMonitorProvider: Sendable {
    func sampleRunningApps() -> [RunningAppUsage]
    func terminateApp(pid: Int32) -> Bool
}

/// Reads supplementary non-privileged macOS battery IORegistry metadata (temperature, design cycles).
public protocol BatteryExtraInfoProvider: Sendable {
    func readBatteryExtraInfo() -> BatteryExtraInfo
}
