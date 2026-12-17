import Foundation

/// Abstracts all Rust C-ABI engine operations so stores and views remain testable.
public protocol CoreEngineClient: Sendable {
    /// Captures a point-in-time system telemetry snapshot, optionally including connected devices.
    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot
    /// Starts an asynchronous Smart Scan with optional configuration overrides and returns its scan ID.
    func smartScanStart(options: ScanOptions?) async throws -> UInt64
    /// Polls progress and intermediate findings for an active or finished Smart Scan.
    func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse
    /// Requests cancellation of an in-flight Smart Scan and returns whether cancellation succeeded.
    func smartScanCancel(scanId: UInt64) async -> Bool
    /// Releases native state associated with a finished or cancelled Smart Scan ID.
    func smartScanDrop(scanId: UInt64) async
    /// Starts an asynchronous duplicate file scan with optional configuration overrides and returns its scan ID.
    func duplicateScanStart(options: DuplicateScanOptions?) async throws -> UInt64
    /// Polls progress and duplicate groups for an active or finished duplicate scan.
    func duplicateScanPoll(scanId: UInt64) async throws -> DuplicateScanPollResponse
    /// Requests cancellation of an in-flight duplicate scan and returns whether cancellation succeeded.
    func duplicateScanCancel(scanId: UInt64) async -> Bool
    /// Releases native state associated with a finished or cancelled duplicate scan ID.
    func duplicateScanDrop(scanId: UInt64) async
    /// Executes trash/permanent deletion (or dry-run simulation) for the requested junk items.
    func cleanExecute(request: CleanRequest) async throws -> CleanReport
    /// Boots out and trashes a user LaunchAgent plist after safety checks.
    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport
    /// Scans Login Items, LaunchAgents/Daemons, and quarantine findings.
    func scanLoginItems() async throws -> [SecurityFinding]
    /// Checks whether the process currently holds Full Disk Access permission.
    func checkFDA() async -> Bool
}

extension CoreEngineClient {
    /// Starts a Smart Scan using default scan options.
    public func smartScanStart() async throws -> UInt64 {
        try await smartScanStart(options: nil)
    }

    /// Starts a duplicate file scan using default scan options.
    public func duplicateScanStart() async throws -> UInt64 {
        try await duplicateScanStart(options: nil)
    }

    /// Default stub implementation returning `0` when a test double does not override duplicate scan start.
    public func duplicateScanStart(options: DuplicateScanOptions?) async throws -> UInt64 {
        0
    }

    /// Default stub implementation returning an empty completed response when a test double does not override polling.
    public func duplicateScanPoll(scanId: UInt64) async throws -> DuplicateScanPollResponse {
        DuplicateScanPollResponse(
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

    /// Default stub implementation returning `true` when a test double does not override duplicate scan cancellation.
    public func duplicateScanCancel(scanId: UInt64) async -> Bool {
        true
    }

    /// Default no-op stub implementation when a test double does not override duplicate scan cleanup.
    public func duplicateScanDrop(scanId: UInt64) async {}
}

/// Abstracts Touch ID / macOS account password gating before destructive mutations.
public protocol LocalAuthenticator: Sendable {
    /// Prompts the user via Touch ID or account password before destructive operations.
    func authenticate(reason: String) async -> Bool
}

/// Abstracts passive status reads and explicit user-triggered CoreLocation permission requests.
public protocol LocationPermissionProvider: Sendable {
    /// Returns the current CoreLocation authorization state without triggering a prompt.
    func currentStatus() -> LocationPermissionStatus
    /// Initiates a user-driven CoreLocation authorization prompt when status is undecided.
    func requestPermission()
}

extension LocationPermissionProvider {
    public var isAuthorized: Bool {
        currentStatus().isAuthorized
    }
}

/// Abstracts CoreWLAN interface inspection without auto-prompting for Location permission.
public protocol WiFiInfoProvider: Sendable {
    /// Reads current Wi-Fi interface name, SSID, and security summary.
    func currentWiFiInfo() -> WiFiInfo
}

/// Abstracts APFS purgeable space inspection via Foundation volume resource values.
public protocol StoragePurgeableProvider: Sendable {
    /// Reads APFS purgeable space estimates for the volume containing `volumeURL`.
    func purgeableInfo(for volumeURL: URL) -> StoragePurgeableInfo
}

extension StoragePurgeableProvider {
    /// Reads APFS purgeable space estimates for the root startup volume (`/`).
    public func purgeableInfo() -> StoragePurgeableInfo {
        purgeableInfo(for: URL(fileURLWithPath: "/"))
    }
}

/// Abstracts connected Bluetooth device enumeration and HID battery lookup.
public protocol BluetoothDeviceProvider: Sendable {
    /// Lists currently connected Bluetooth peripherals alongside available battery percentages.
    func connectedDevices() -> [BluetoothDeviceInfo]
}

/// Abstracts macOS workspace actions (Finder reveal, volume eject, System Settings deep link).
public protocol WorkspaceActionsProvider: Sendable {
    /// Highlights the file or directory at `path` in Finder.
    func revealInFinder(path: String)
    /// Unmounts and ejects an external volume at `mountPath`.
    func ejectVolume(mountPath: String) throws
    /// Opens System Settings directly to the Full Disk Access privacy pane.
    func openFullDiskAccessSettings()
    /// Opens an external `https://` URL in the user's default browser.
    func openURL(_ url: URL)
}

/// Runs an on-demand network throughput and latency measurement (e.g. via macOS `networkQuality`).
public protocol NetworkSpeedTestProvider: Sendable {
    /// Executes an on-demand network throughput and responsiveness test.
    func runSpeedTest() async throws -> NetworkSpeedTestResult
}

/// Samples live per-app RAM and CPU utilization for user GUI applications and allows graceful termination.
public protocol ProcessMonitorProvider: Sendable {
    /// Samples active GUI processes sorted or attributable by resource consumption.
    func sampleRunningApps() -> [RunningAppUsage]
    /// Attempts graceful termination of the application identified by `pid`.
    func terminateApp(pid: Int32) -> Bool
}

/// Reads supplementary non-privileged macOS battery IORegistry metadata (temperature, design cycles).
public protocol BatteryExtraInfoProvider: Sendable {
    /// Reads supplementary non-privileged battery metadata such as temperature and cycle limits.
    func readBatteryExtraInfo() -> BatteryExtraInfo
}

/// Inspects and reclaims outdated Homebrew caches and kegs via the local `brew` CLI.
public protocol HomebrewCleanupProvider: Sendable {
    /// Runs `brew cleanup --dry-run` and reports estimated reclaimable bytes and candidate paths.
    func previewCleanup() async -> HomebrewCleanupPreview
    /// Executes `brew cleanup -s` to prune stale Homebrew caches and downloads.
    func runCleanup() async -> HomebrewCleanupResult
}
