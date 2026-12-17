import Foundation

/// Machine-readable error codes returned across the C-ABI boundary.
public enum FfiErrorCode: String, Codable, Sendable, Equatable {
    case invalidInput = "InvalidInput"
    case unknownScanId = "UnknownScanId"
    case safetyRejected = "SafetyRejected"
    case confirmationRequired = "ConfirmationRequired"
    case ioError = "IoError"
    case internalPanic = "InternalPanic"
}

/// Structured error payload inside `FfiResponse`.
public struct FfiError: Codable, Sendable, Equatable, Error {
    public let code: FfiErrorCode
    public let message: String

    public init(code: FfiErrorCode, message: String) {
        self.code = code
        self.message = message
    }
}

/// Envelope returned by JSON-returning Rust FFI entrypoints.
public struct FfiResponse<T: Decodable & Sendable>: Decodable, Sendable {
    public let ok: Bool
    public let data: T?
    public let error: FfiError?

    public init(ok: Bool, data: T? = nil, error: FfiError? = nil) {
        self.ok = ok
        self.data = data
        self.error = error
    }
}

extension FfiResponse: Encodable where T: Encodable {}
extension FfiResponse: Equatable where T: Equatable {}

/// Hardware component category associated with a thermal sensor.
public enum ThermalComponentCategory: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case cpu = "Cpu"
    case gpu = "Gpu"
    case battery = "Battery"
    case storage = "Storage"
    case memory = "Memory"
    case network = "Network"
    case chassis = "Chassis"

    /// Human-readable Italian group title displayed in Expert Mode.
    public var title: String {
        switch self {
        case .cpu:
            return "CPU"
        case .gpu:
            return "GPU"
        case .battery:
            return L10n.tr("common.battery")
        case .storage:
            return L10n.tr("sensor.storage")
        case .memory:
            return L10n.tr("common.memory")
        case .network:
            return L10n.tr("sensor.network")
        case .chassis:
            return L10n.tr("sensor.chassis")
        }
    }

    /// SF Symbol name representing the hardware component category.
    public var symbol: String {
        switch self {
        case .cpu:
            return "cpu"
        case .gpu:
            return "display"
        case .battery:
            return "battery.100"
        case .storage:
            return "internaldrive"
        case .memory:
            return "memorychip"
        case .network:
            return "wifi"
        case .chassis:
            return "desktopcomputer"
        }
    }
}

/// Single hardware thermal sensor reading decoded from the Rust telemetry snapshot.
public struct ThermalSensorReading: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let label: String
    public let key: String
    public let category: ThermalComponentCategory
    public let temperatureC: Double

    /// Creates a thermal sensor reading model.
    public init(
        id: String,
        label: String,
        key: String,
        category: ThermalComponentCategory,
        temperatureC: Double
    ) {
        self.id = id
        self.label = label
        self.key = key
        self.category = category
        self.temperatureC = temperatureC
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case label
        case key
        case category
        case temperatureC = "temperature_c"
    }
}

/// Combined hardware and system telemetry snapshot produced by Rust.
public struct TelemetrySnapshot: Codable, Sendable, Equatable {
    public let timestampMs: UInt64
    public let cpu: CpuMetrics
    public let memory: MemoryMetrics
    public let storage: StorageMetrics
    public let battery: BatteryMetrics?
    public let network: NetworkMetrics
    public let usbDevices: [UsbDevice]
    public let externalVolumes: [ExternalVolume]
    public let thermalSensors: [ThermalSensorReading]

    /// Creates a telemetry snapshot value with optional hardware thermal sensor breakdown.
    public init(
        timestampMs: UInt64,
        cpu: CpuMetrics,
        memory: MemoryMetrics,
        storage: StorageMetrics,
        battery: BatteryMetrics?,
        network: NetworkMetrics,
        usbDevices: [UsbDevice],
        externalVolumes: [ExternalVolume],
        thermalSensors: [ThermalSensorReading] = []
    ) {
        self.timestampMs = timestampMs
        self.cpu = cpu
        self.memory = memory
        self.storage = storage
        self.battery = battery
        self.network = network
        self.usbDevices = usbDevices
        self.externalVolumes = externalVolumes
        self.thermalSensors = thermalSensors
    }

    private enum CodingKeys: String, CodingKey {
        case timestampMs = "timestamp_ms"
        case cpu
        case memory
        case storage
        case battery
        case network
        case usbDevices = "usb_devices"
        case externalVolumes = "external_volumes"
        case thermalSensors = "thermal_sensors"
    }

    /// Decodes a telemetry snapshot while defaulting `thermalSensors` when omitted by older payloads.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.timestampMs = try container.decode(UInt64.self, forKey: .timestampMs)
        self.cpu = try container.decode(CpuMetrics.self, forKey: .cpu)
        self.memory = try container.decode(MemoryMetrics.self, forKey: .memory)
        self.storage = try container.decode(StorageMetrics.self, forKey: .storage)
        self.battery = try container.decodeIfPresent(BatteryMetrics.self, forKey: .battery)
        self.network = try container.decode(NetworkMetrics.self, forKey: .network)
        self.usbDevices = try container.decode([UsbDevice].self, forKey: .usbDevices)
        self.externalVolumes = try container.decode([ExternalVolume].self, forKey: .externalVolumes)
        self.thermalSensors = try container.decodeIfPresent([ThermalSensorReading].self, forKey: .thermalSensors) ?? []
    }
}

/// Aggregate CPU utilization, system uptime, and Apple Silicon thermal sensor reading.
public struct CpuMetrics: Codable, Sendable, Equatable {
    public let totalPct: Double
    public let userPct: Double
    public let systemPct: Double
    public let temperatureC: Double?
    public let tempSensorCount: UInt32
    public let uptimeSeconds: UInt64

    /// Creates CPU telemetry metrics with optional thermal sensor reading and system uptime.
    public init(
        totalPct: Double,
        userPct: Double,
        systemPct: Double,
        temperatureC: Double?,
        tempSensorCount: UInt32,
        uptimeSeconds: UInt64 = 0
    ) {
        self.totalPct = totalPct
        self.userPct = userPct
        self.systemPct = systemPct
        self.temperatureC = temperatureC
        self.tempSensorCount = tempSensorCount
        self.uptimeSeconds = uptimeSeconds
    }

    private enum CodingKeys: String, CodingKey {
        case totalPct = "total_pct"
        case userPct = "user_pct"
        case systemPct = "system_pct"
        case temperatureC = "temperature_c"
        case tempSensorCount = "temp_sensor_count"
        case uptimeSeconds = "uptime_seconds"
    }

    /// Decodes CPU metrics while defaulting `uptimeSeconds` to `0` for older JSON payloads.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.totalPct = try container.decode(Double.self, forKey: .totalPct)
        self.userPct = try container.decode(Double.self, forKey: .userPct)
        self.systemPct = try container.decode(Double.self, forKey: .systemPct)
        self.temperatureC = try container.decodeIfPresent(Double.self, forKey: .temperatureC)
        self.tempSensorCount = try container.decode(UInt32.self, forKey: .tempSensorCount)
        self.uptimeSeconds = try container.decodeIfPresent(UInt64.self, forKey: .uptimeSeconds) ?? 0
    }
}

/// macOS virtual memory pressure level.
public enum MemoryPressure: String, Codable, Sendable, Equatable {
    case normal = "Normal"
    case warning = "Warning"
    case critical = "Critical"
}

/// Physical and swap memory telemetry.
public struct MemoryMetrics: Codable, Sendable, Equatable {
    public let totalBytes: UInt64
    public let availableBytes: UInt64
    public let activeBytes: UInt64
    public let wiredBytes: UInt64
    public let compressedBytes: UInt64
    public let swapUsedBytes: UInt64
    public let swapTotalBytes: UInt64
    public let pressure: MemoryPressure
    public let pressurePct: UInt8?
    public let appBytes: UInt64
    public let cachedFilesBytes: UInt64

    /// Creates memory telemetry metrics with optional kernel pressure percentage and Activity Monitor breakdown.
    public init(
        totalBytes: UInt64,
        availableBytes: UInt64,
        activeBytes: UInt64,
        wiredBytes: UInt64,
        compressedBytes: UInt64,
        swapUsedBytes: UInt64,
        swapTotalBytes: UInt64,
        pressure: MemoryPressure,
        pressurePct: UInt8? = nil,
        appBytes: UInt64 = 0,
        cachedFilesBytes: UInt64 = 0
    ) {
        self.totalBytes = totalBytes
        self.availableBytes = availableBytes
        self.activeBytes = activeBytes
        self.wiredBytes = wiredBytes
        self.compressedBytes = compressedBytes
        self.swapUsedBytes = swapUsedBytes
        self.swapTotalBytes = swapTotalBytes
        self.pressure = pressure
        self.pressurePct = pressurePct
        self.appBytes = appBytes
        self.cachedFilesBytes = cachedFilesBytes
    }

    private enum CodingKeys: String, CodingKey {
        case totalBytes = "total_bytes"
        case availableBytes = "available_bytes"
        case activeBytes = "active_bytes"
        case wiredBytes = "wired_bytes"
        case compressedBytes = "compressed_bytes"
        case swapUsedBytes = "swap_used_bytes"
        case swapTotalBytes = "swap_total_bytes"
        case pressure
        case pressurePct = "pressure_pct"
        case appBytes = "app_bytes"
        case cachedFilesBytes = "cached_files_bytes"
    }

    /// Decodes memory metrics while defaulting new kernel-pressure and app-memory fields when omitted.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.totalBytes = try container.decode(UInt64.self, forKey: .totalBytes)
        self.availableBytes = try container.decode(UInt64.self, forKey: .availableBytes)
        self.activeBytes = try container.decode(UInt64.self, forKey: .activeBytes)
        self.wiredBytes = try container.decode(UInt64.self, forKey: .wiredBytes)
        self.compressedBytes = try container.decode(UInt64.self, forKey: .compressedBytes)
        self.swapUsedBytes = try container.decode(UInt64.self, forKey: .swapUsedBytes)
        self.swapTotalBytes = try container.decode(UInt64.self, forKey: .swapTotalBytes)
        self.pressure = try container.decode(MemoryPressure.self, forKey: .pressure)
        self.pressurePct = try container.decodeIfPresent(UInt8.self, forKey: .pressurePct)
        self.appBytes = try container.decodeIfPresent(UInt64.self, forKey: .appBytes) ?? 0
        self.cachedFilesBytes = try container.decodeIfPresent(UInt64.self, forKey: .cachedFilesBytes) ?? 0
    }
}

/// Root volume capacity metrics from Rust `statvfs`.
public struct StorageMetrics: Codable, Sendable, Equatable {
    public let totalBytes: UInt64
    public let freeBytes: UInt64
    public let availableBytes: UInt64

    public init(totalBytes: UInt64, freeBytes: UInt64, availableBytes: UInt64) {
        self.totalBytes = totalBytes
        self.freeBytes = freeBytes
        self.availableBytes = availableBytes
    }

    private enum CodingKeys: String, CodingKey {
        case totalBytes = "total_bytes"
        case freeBytes = "free_bytes"
        case availableBytes = "available_bytes"
    }
}

/// Internal battery power state.
public enum BatteryState: String, Codable, Sendable, Equatable {
    case charging = "Charging"
    case discharging = "Discharging"
    case charged = "Charged"
    case acPower = "AcPower"
    case unknown = "Unknown"
}

/// Internal battery telemetry (`nil` on desktop Macs without an internal battery).
public struct BatteryMetrics: Codable, Sendable, Equatable {
    public let present: Bool
    public let chargePct: Double
    public let state: BatteryState
    public let healthPct: Double?
    public let cycleCount: UInt32?
    public let powerWatts: Double?
    public let timeRemainingMins: UInt32?

    public init(
        present: Bool,
        chargePct: Double,
        state: BatteryState,
        healthPct: Double?,
        cycleCount: UInt32?,
        powerWatts: Double?,
        timeRemainingMins: UInt32?
    ) {
        self.present = present
        self.chargePct = chargePct
        self.state = state
        self.healthPct = healthPct
        self.cycleCount = cycleCount
        self.powerWatts = powerWatts
        self.timeRemainingMins = timeRemainingMins
    }

    private enum CodingKeys: String, CodingKey {
        case present
        case chargePct = "charge_pct"
        case state
        case healthPct = "health_pct"
        case cycleCount = "cycle_count"
        case powerWatts = "power_watts"
        case timeRemainingMins = "time_remaining_mins"
    }
}

/// Primary interface network throughput delta.
public struct NetworkMetrics: Codable, Sendable, Equatable {
    public let primaryInterface: String?
    public let rxBytesPerSec: UInt64
    public let txBytesPerSec: UInt64

    public init(primaryInterface: String?, rxBytesPerSec: UInt64, txBytesPerSec: UInt64) {
        self.primaryInterface = primaryInterface
        self.rxBytesPerSec = rxBytesPerSec
        self.txBytesPerSec = txBytesPerSec
    }

    private enum CodingKeys: String, CodingKey {
        case primaryInterface = "primary_interface"
        case rxBytesPerSec = "rx_bytes_per_sec"
        case txBytesPerSec = "tx_bytes_per_sec"
    }
}

/// Attached USB peripheral descriptor.
public struct UsbDevice: Codable, Sendable, Equatable, Hashable {
    public let name: String
    public let vendor: String?
    public let speedMbps: UInt32?
    public let isInternal: Bool

    public init(name: String, vendor: String?, speedMbps: UInt32?, isInternal: Bool) {
        self.name = name
        self.vendor = vendor
        self.speedMbps = speedMbps
        self.isInternal = isInternal
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case vendor
        case speedMbps = "speed_mbps"
        case isInternal = "is_internal"
    }
}

/// Mounted external or removable volume descriptor.
public struct ExternalVolume: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let name: String
    public let mountPath: String
    public let totalBytes: UInt64
    public let freeBytes: UInt64

    public var id: String { mountPath }

    public init(name: String, mountPath: String, totalBytes: UInt64, freeBytes: UInt64) {
        self.name = name
        self.mountPath = mountPath
        self.totalBytes = totalBytes
        self.freeBytes = freeBytes
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case mountPath = "mount_path"
        case totalBytes = "total_bytes"
        case freeBytes = "free_bytes"
    }
}

/// Configuration options supplied when starting a Smart Scan.
public struct ScanOptions: Codable, Sendable, Equatable {
    public static let defaultLargeFileMinBytes: UInt64 = 104_857_600
    public static let defaultLargeFileMinAgeDays: UInt32 = 90

    public var enableJunk: Bool
    public var enableSecurity: Bool
    public var largeFileMinBytes: UInt64
    public var largeFileMinAgeDays: UInt32
    public var homeOverride: String?
    public var applicationsOverride: [String]?
    public var iocPathOverride: String?

    public init(
        enableJunk: Bool = true,
        enableSecurity: Bool = true,
        largeFileMinBytes: UInt64 = Self.defaultLargeFileMinBytes,
        largeFileMinAgeDays: UInt32 = Self.defaultLargeFileMinAgeDays,
        homeOverride: String? = nil,
        applicationsOverride: [String]? = nil,
        iocPathOverride: String? = nil
    ) {
        self.enableJunk = enableJunk
        self.enableSecurity = enableSecurity
        self.largeFileMinBytes = largeFileMinBytes
        self.largeFileMinAgeDays = largeFileMinAgeDays
        self.homeOverride = homeOverride
        self.applicationsOverride = applicationsOverride
        self.iocPathOverride = iocPathOverride
    }

    private enum CodingKeys: String, CodingKey {
        case enableJunk = "enable_junk"
        case enableSecurity = "enable_security"
        case largeFileMinBytes = "large_file_min_bytes"
        case largeFileMinAgeDays = "large_file_min_age_days"
        case homeOverride = "home_override"
        case applicationsOverride = "applications_override"
        case iocPathOverride = "ioc_path_override"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.enableJunk = try container.decodeIfPresent(Bool.self, forKey: .enableJunk) ?? true
        self.enableSecurity = try container.decodeIfPresent(Bool.self, forKey: .enableSecurity) ?? true
        self.largeFileMinBytes =
            try container.decodeIfPresent(UInt64.self, forKey: .largeFileMinBytes)
            ?? Self.defaultLargeFileMinBytes
        self.largeFileMinAgeDays =
            try container.decodeIfPresent(UInt32.self, forKey: .largeFileMinAgeDays)
            ?? Self.defaultLargeFileMinAgeDays
        self.homeOverride = try container.decodeIfPresent(String.self, forKey: .homeOverride)
        self.applicationsOverride = try container.decodeIfPresent([String].self, forKey: .applicationsOverride)
        self.iocPathOverride = try container.decodeIfPresent(String.self, forKey: .iocPathOverride)
    }
}

/// Lifecycle state of an asynchronous Smart Scan.
public enum ScanStatus: String, Codable, Sendable, Equatable {
    case running = "Running"
    case completed = "Completed"
    case cancelled = "Cancelled"
    case failed = "Failed"
}

/// Response returned when polling an asynchronous Smart Scan job.
public struct ScanPollResponse: Codable, Sendable, Equatable {
    public let scanId: UInt64
    public let status: ScanStatus
    public let phase: String
    public let itemsScanned: UInt64
    public let bytesFound: UInt64
    public let permissionDeniedCount: UInt64
    public let junkGroups: [JunkCategoryGroup]
    public let securityFindings: [SecurityFinding]
    public let warnings: [String]

    public init(
        scanId: UInt64,
        status: ScanStatus,
        phase: String,
        itemsScanned: UInt64,
        bytesFound: UInt64,
        permissionDeniedCount: UInt64,
        junkGroups: [JunkCategoryGroup],
        securityFindings: [SecurityFinding],
        warnings: [String]
    ) {
        self.scanId = scanId
        self.status = status
        self.phase = phase
        self.itemsScanned = itemsScanned
        self.bytesFound = bytesFound
        self.permissionDeniedCount = permissionDeniedCount
        self.junkGroups = junkGroups
        self.securityFindings = securityFindings
        self.warnings = warnings
    }

    private enum CodingKeys: String, CodingKey {
        case scanId = "scan_id"
        case status
        case phase
        case itemsScanned = "items_scanned"
        case bytesFound = "bytes_found"
        case permissionDeniedCount = "permission_denied_count"
        case junkGroups = "junk_groups"
        case securityFindings = "security_findings"
        case warnings
    }
}

/// Cleanable file categories ordered by ownership precedence.
public enum JunkCategory: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case devJunk = "DevJunk"
    case projectBuildArtifacts = "ProjectBuildArtifacts"
    case userCaches = "UserCaches"
    case userLogs = "UserLogs"
    case installersAndUpdaters = "InstallersAndUpdaters"
    case appLeftovers = "AppLeftovers"
    case largeAndOldFiles = "LargeAndOldFiles"
    case userTrash = "UserTrash"
    case duplicateFiles = "DuplicateFiles"
}

/// Junk items grouped under a single category.
public struct JunkCategoryGroup: Codable, Sendable, Equatable, Identifiable {
    public let category: JunkCategory
    public let items: [JunkItem]

    public var id: JunkCategory { category }

    public var totalBytes: UInt64 {
        items.reduce(0) { acc, item in
            let (sum, overflow) = acc.addingReportingOverflow(item.sizeBytes)
            return overflow ? UInt64.max : sum
        }
    }

    public init(category: JunkCategory, items: [JunkItem]) {
        self.category = category
        self.items = items
    }
}

/// Attribution confidence for discovered junk entries.
public enum Confidence: String, Codable, Sendable, Equatable {
    case high = "High"
    case ambiguous = "Ambiguous"
}

/// Individual cleanable filesystem entry discovered during a scan.
public struct JunkItem: Codable, Sendable, Equatable, Identifiable, Hashable {
    public let id: String
    public let path: String
    public let displayName: String
    public let sizeBytes: UInt64
    public let modifiedEpochS: UInt64?
    public let confidence: Confidence
    public let defaultSelected: Bool

    public init(
        id: String,
        path: String,
        displayName: String,
        sizeBytes: UInt64,
        modifiedEpochS: UInt64?,
        confidence: Confidence,
        defaultSelected: Bool
    ) {
        self.id = id
        self.path = path
        self.displayName = displayName
        self.sizeBytes = sizeBytes
        self.modifiedEpochS = modifiedEpochS
        self.confidence = confidence
        self.defaultSelected = defaultSelected
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case path
        case displayName = "display_name"
        case sizeBytes = "size_bytes"
        case modifiedEpochS = "modified_epoch_s"
        case confidence
        case defaultSelected = "default_selected"
    }
}

/// Category of security audit finding.
public enum FindingKind: String, Codable, Sendable, Equatable {
    case launchAgent = "LaunchAgent"
    case launchDaemon = "LaunchDaemon"
    case loginItem = "LoginItem"
    case quarantinedFile = "QuarantinedFile"
    case iocHashMatch = "IocHashMatch"
}

/// Risk severity associated with a security finding.
public enum Severity: String, Codable, Sendable, Equatable, Comparable {
    case info = "Info"
    case medium = "Medium"
    case high = "High"

    private var rank: Int {
        switch self {
        case .info: return 0
        case .medium: return 1
        case .high: return 2
        }
    }

    public static func < (lhs: Severity, rhs: Severity) -> Bool {
        lhs.rank < rhs.rank
    }
}

/// Code-signing validation result from Apple Security framework checks.
public enum SignatureStatus: String, Codable, Sendable, Equatable {
    case valid = "Valid"
    case adHoc = "AdHoc"
    case unsigned = "Unsigned"
    case invalid = "Invalid"
    case missingBinary = "MissingBinary"
}

/// Local SHA-256 indicator-of-compromise match metadata.
public struct IocMatch: Codable, Sendable, Equatable, Hashable {
    public let family: String
    public let description: String?

    public init(family: String, description: String?) {
        self.family = family
        self.description = description
    }
}

/// Single security finding emitted by an audit check.
public struct SecurityFinding: Codable, Sendable, Equatable, Identifiable, Hashable {
    public let id: String
    public let kind: FindingKind
    public let severity: Severity
    public let title: String
    public let reason: String
    public let itemPath: String
    public let executablePath: String?
    public let sha256: String?
    public let iocMatch: IocMatch?
    public let signatureStatus: SignatureStatus?
    public let signingAuthority: String?
    public let teamId: String?
    public let canDisableUserAgent: Bool

    public init(
        id: String,
        kind: FindingKind,
        severity: Severity,
        title: String,
        reason: String,
        itemPath: String,
        executablePath: String?,
        sha256: String?,
        iocMatch: IocMatch?,
        signatureStatus: SignatureStatus?,
        signingAuthority: String?,
        teamId: String?,
        canDisableUserAgent: Bool
    ) {
        self.id = id
        self.kind = kind
        self.severity = severity
        self.title = title
        self.reason = reason
        self.itemPath = itemPath
        self.executablePath = executablePath
        self.sha256 = sha256
        self.iocMatch = iocMatch
        self.signatureStatus = signatureStatus
        self.signingAuthority = signingAuthority
        self.teamId = teamId
        self.canDisableUserAgent = canDisableUserAgent
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case kind
        case severity
        case title
        case reason
        case itemPath = "item_path"
        case executablePath = "executable_path"
        case sha256
        case iocMatch = "ioc_match"
        case signatureStatus = "signature_status"
        case signingAuthority = "signing_authority"
        case teamId = "team_id"
        case canDisableUserAgent = "can_disable_user_agent"
    }
}

/// Target path queued for cleanup or dry-run evaluation.
public struct CleanTarget: Codable, Sendable, Equatable {
    public let category: JunkCategory
    public let path: String

    public init(category: JunkCategory, path: String) {
        self.category = category
        self.path = path
    }
}

/// Cleanup execution request passed across the FFI layer.
public struct CleanRequest: Codable, Sendable, Equatable {
    public let dryRun: Bool
    public let confirmPermanentTrash: Bool
    public let targets: [CleanTarget]

    public init(dryRun: Bool, confirmPermanentTrash: Bool, targets: [CleanTarget]) {
        self.dryRun = dryRun
        self.confirmPermanentTrash = confirmPermanentTrash
        self.targets = targets
    }

    private enum CodingKeys: String, CodingKey {
        case dryRun = "dry_run"
        case confirmPermanentTrash = "confirm_permanent_trash"
        case targets
    }
}

/// Outcome status for an individual cleanup target.
public enum CleanItemStatus: String, Codable, Sendable, Equatable {
    case succeeded = "Succeeded"
    case dryRun = "DryRun"
    case rejected = "Rejected"
    case failed = "Failed"
}

/// Per-target result entry included in `CleanReport`.
public struct CleanItemResult: Codable, Sendable, Equatable {
    public let path: String
    public let category: JunkCategory
    public let status: CleanItemStatus
    public let bytes: UInt64
    public let error: String?

    public init(
        path: String,
        category: JunkCategory,
        status: CleanItemStatus,
        bytes: UInt64,
        error: String?
    ) {
        self.path = path
        self.category = category
        self.status = status
        self.bytes = bytes
        self.error = error
    }
}

/// Aggregate result report returned after executing or previewing cleanup.
public struct CleanReport: Codable, Sendable, Equatable {
    public let dryRun: Bool
    public let succeededCount: UInt64
    public let failedCount: UInt64
    public let bytesFreed: UInt64
    public let logPath: String
    public let results: [CleanItemResult]

    public init(
        dryRun: Bool,
        succeededCount: UInt64,
        failedCount: UInt64,
        bytesFreed: UInt64,
        logPath: String,
        results: [CleanItemResult]
    ) {
        self.dryRun = dryRun
        self.succeededCount = succeededCount
        self.failedCount = failedCount
        self.bytesFreed = bytesFreed
        self.logPath = logPath
        self.results = results
    }

    private enum CodingKeys: String, CodingKey {
        case dryRun = "dry_run"
        case succeededCount = "succeeded_count"
        case failedCount = "failed_count"
        case bytesFreed = "bytes_freed"
        case logPath = "log_path"
        case results
    }
}

/// Result returned when disabling a user-level LaunchAgent plist.
public struct DisableAgentReport: Codable, Sendable, Equatable {
    public let plistPath: String
    public let bootedOut: Bool
    public let movedToTrash: Bool
    public let logPath: String

    public init(plistPath: String, bootedOut: Bool, movedToTrash: Bool, logPath: String) {
        self.plistPath = plistPath
        self.bootedOut = bootedOut
        self.movedToTrash = movedToTrash
        self.logPath = logPath
    }

    private enum CodingKeys: String, CodingKey {
        case plistPath = "plist_path"
        case bootedOut = "booted_out"
        case movedToTrash = "moved_to_trash"
        case logPath = "log_path"
    }
}

// MARK: - Swift Native Enrichments & Merged SystemMetrics

/// Authorization state for CoreLocation SSID visibility.
public enum LocationPermissionStatus: String, Sendable, Equatable {
    case notDetermined
    case authorized
    case denied
    case restricted

    public var isAuthorized: Bool {
        self == .authorized
    }
}

/// Native CoreWLAN details; `ssid` is strictly `nil` when Location permission is not granted.
public struct WiFiInfo: Sendable, Equatable {
    public let interfaceName: String?
    public let isPoweredOn: Bool
    public let isConnected: Bool
    public let ssid: String?
    public let rssiDbm: Int?
    public let txRateMbps: Double?

    public init(
        interfaceName: String? = nil,
        isPoweredOn: Bool = false,
        isConnected: Bool = false,
        ssid: String? = nil,
        rssiDbm: Int? = nil,
        txRateMbps: Double? = nil
    ) {
        self.interfaceName = interfaceName
        self.isPoweredOn = isPoweredOn
        self.isConnected = isConnected
        self.ssid = ssid
        self.rssiDbm = rssiDbm
        self.txRateMbps = txRateMbps
    }
}

/// APFS purgeable capacity details from `URL.resourceValues`.
public struct StoragePurgeableInfo: Sendable, Equatable {
    public let purgeableBytes: UInt64
    public let importantAvailableBytes: UInt64
    public let regularAvailableBytes: UInt64

    public init(
        purgeableBytes: UInt64 = 0,
        importantAvailableBytes: UInt64 = 0,
        regularAvailableBytes: UInt64 = 0
    ) {
        self.purgeableBytes = purgeableBytes
        self.importantAvailableBytes = importantAvailableBytes
        self.regularAvailableBytes = regularAvailableBytes
    }
}

/// Connected Bluetooth peripheral enriched with optional HID battery percentage.
public struct BluetoothDeviceInfo: Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let name: String
    public let address: String
    public let isConnected: Bool
    public let batteryPercent: Int?

    public init(
        id: String,
        name: String,
        address: String,
        isConnected: Bool,
        batteryPercent: Int? = nil
    ) {
        self.id = id
        self.name = name
        self.address = address
        self.isConnected = isConnected
        self.batteryPercent = batteryPercent
    }
}

/// Merged telemetry model combining Rust snapshot with Swift native providers.
public struct SystemMetrics: Sendable, Equatable {
    public let snapshot: TelemetrySnapshot
    public let storagePurgeable: StoragePurgeableInfo
    public let wifi: WiFiInfo
    public let bluetoothDevices: [BluetoothDeviceInfo]
    public let locationPermission: LocationPermissionStatus

    public init(
        snapshot: TelemetrySnapshot,
        storagePurgeable: StoragePurgeableInfo,
        wifi: WiFiInfo,
        bluetoothDevices: [BluetoothDeviceInfo],
        locationPermission: LocationPermissionStatus
    ) {
        self.snapshot = snapshot
        self.storagePurgeable = storagePurgeable
        self.wifi = wifi
        self.bluetoothDevices = bluetoothDevices
        self.locationPermission = locationPermission
    }
}

/// Result of an on-demand macOS `networkQuality` bandwidth and responsiveness measurement.
public struct NetworkSpeedTestResult: Sendable, Equatable {
    public let downloadMbps: Double
    public let uploadMbps: Double
    public let baseRttMs: Double?
    public let responsivenessRpm: Double?
    public let interfaceName: String?
    public let measuredAt: Date

    public init(
        downloadMbps: Double,
        uploadMbps: Double,
        baseRttMs: Double? = nil,
        responsivenessRpm: Double? = nil,
        interfaceName: String? = nil,
        measuredAt: Date = Date()
    ) {
        self.downloadMbps = downloadMbps
        self.uploadMbps = uploadMbps
        self.baseRttMs = baseRttMs
        self.responsivenessRpm = responsivenessRpm
        self.interfaceName = interfaceName
        self.measuredAt = measuredAt
    }
}

/// Lifecycle state for an on-demand Wi-Fi / network speed test.
public enum NetworkSpeedTestState: Sendable, Equatable {
    case idle
    case running
    case completed(NetworkSpeedTestResult)
    case failed(String)
}

/// Interactive detail panel section selectable from the menu bar overlay grid.
public enum OverlayDetailSection: String, CaseIterable, Identifiable, Sendable {
    case storage
    case memory
    case battery
    case cpu
    case network
    case devices

    public var id: String { rawValue }
}

/// Live RAM and CPU consumption snapshot for a regular macOS GUI application.
public struct RunningAppUsage: Sendable, Equatable, Hashable, Identifiable {
    public let pid: Int32
    public let name: String
    public let bundleIdentifier: String?
    public let memoryBytes: UInt64
    public let cpuPercent: Double
    public let canTerminate: Bool

    public var id: Int32 { pid }

    public init(
        pid: Int32,
        name: String,
        bundleIdentifier: String? = nil,
        memoryBytes: UInt64,
        cpuPercent: Double,
        canTerminate: Bool = true
    ) {
        self.pid = pid
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.memoryBytes = memoryBytes
        self.cpuPercent = cpuPercent
        self.canTerminate = canTerminate
    }
}

/// Supplementary non-privileged battery metadata read from IOKit `AppleSmartBattery`.
public struct BatteryExtraInfo: Sendable, Equatable {
    public let temperatureC: Double?
    public let designCycleCount: UInt32?

    public init(temperatureC: Double? = nil, designCycleCount: UInt32? = nil) {
        self.temperatureC = temperatureC
        self.designCycleCount = designCycleCount
    }
}

/// Suitability verdict for a common network workload derived from speed test throughput and latency.
public struct NetworkSuitabilityItem: Sendable, Equatable, Identifiable {
    public let id: String
    public let label: String
    public let isSuitable: Bool

    public init(id: String, label: String, isSuitable: Bool) {
        self.id = id
        self.label = label
        self.isSuitable = isSuitable
    }

    /// Evaluates connection suitability across common workloads from measured download throughput and base RTT.
    public static func evaluate(result: NetworkSpeedTestResult) -> [NetworkSuitabilityItem] {
        let dl = result.downloadMbps.isFinite ? max(0, result.downloadMbps) : 0
        let rtt = result.baseRttMs.flatMap { $0.isFinite && $0 >= 0 ? $0 : nil } ?? 0
        return [
            NetworkSuitabilityItem(id: "gaming", label: L10n.tr("workload.gaming"), isSuitable: dl >= 25 && rtt <= 60),
            NetworkSuitabilityItem(id: "video-stream", label: L10n.tr("workload.video"), isSuitable: dl >= 25),
            NetworkSuitabilityItem(id: "video-calls", label: L10n.tr("workload.videoCalls"), isSuitable: dl >= 10),
            NetworkSuitabilityItem(id: "music-stream", label: L10n.tr("workload.music"), isSuitable: dl >= 2),
            NetworkSuitabilityItem(id: "audio-calls", label: L10n.tr("workload.audioCalls"), isSuitable: dl >= 1),
            NetworkSuitabilityItem(id: "messaging", label: L10n.tr("workload.messaging"), isSuitable: dl >= 0.5),
        ]
    }
}

/// User-configurable options for an on-demand duplicate file scan.
public struct DuplicateScanOptions: Codable, Sendable, Equatable {
    public var minFileBytes: UInt64?
    public var roots: [String]?
    public var maxGroups: Int?

    /// Creates duplicate scan options.
    public init(minFileBytes: UInt64? = nil, roots: [String]? = nil, maxGroups: Int? = nil) {
        self.minFileBytes = minFileBytes
        self.roots = roots
        self.maxGroups = maxGroups
    }

    private enum CodingKeys: String, CodingKey {
        case minFileBytes = "min_file_bytes"
        case roots
        case maxGroups = "max_groups"
    }
}

/// Recommendation advising whether to preserve or remove a duplicate file copy.
public enum DuplicateRecommendation: String, Codable, Sendable, Equatable {
    case keep = "Keep"
    case remove = "Remove"
}

/// Machine-readable rationale behind a `DuplicateRecommendation` for UI localization.
public enum DuplicateReasonCode: String, Codable, Sendable, Equatable, CaseIterable {
    case oldestOriginal = "OldestOriginal"
    case preferredFolder = "PreferredFolder"
    case cleanerFilename = "CleanerFilename"
    case newerCopy = "NewerCopy"
    case copyNamePattern = "CopyNamePattern"
    case downloadsCopy = "DownloadsCopy"
}

/// Single file participating in a content-identical `DuplicateGroup`.
public struct DuplicateFileEntry: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let path: String
    public let displayName: String
    public let parentFolder: String
    public let sizeBytes: UInt64
    public let modifiedEpochS: UInt64?
    public let recommendation: DuplicateRecommendation
    public let reasonCode: DuplicateReasonCode

    /// Creates a duplicate file entry model.
    public init(
        id: String,
        path: String,
        displayName: String,
        parentFolder: String,
        sizeBytes: UInt64,
        modifiedEpochS: UInt64?,
        recommendation: DuplicateRecommendation,
        reasonCode: DuplicateReasonCode
    ) {
        self.id = id
        self.path = path
        self.displayName = displayName
        self.parentFolder = parentFolder
        self.sizeBytes = sizeBytes
        self.modifiedEpochS = modifiedEpochS
        self.recommendation = recommendation
        self.reasonCode = reasonCode
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case path
        case displayName = "display_name"
        case parentFolder = "parent_folder"
        case sizeBytes = "size_bytes"
        case modifiedEpochS = "modified_epoch_s"
        case recommendation
        case reasonCode = "reason_code"
    }
}

/// Set of two or more distinct files sharing identical SHA-256 content.
public struct DuplicateGroup: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let sha256: String
    public let fileSizeBytes: UInt64
    public let reclaimableBytes: UInt64
    public let files: [DuplicateFileEntry]

    /// Creates a duplicate group model.
    public init(
        id: String,
        sha256: String,
        fileSizeBytes: UInt64,
        reclaimableBytes: UInt64,
        files: [DuplicateFileEntry]
    ) {
        self.id = id
        self.sha256 = sha256
        self.fileSizeBytes = fileSizeBytes
        self.reclaimableBytes = reclaimableBytes
        self.files = files
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case sha256
        case fileSizeBytes = "file_size_bytes"
        case reclaimableBytes = "reclaimable_bytes"
        case files
    }
}

/// Response returned when polling an asynchronous duplicate file scan job.
public struct DuplicateScanPollResponse: Codable, Sendable, Equatable {
    public let scanId: UInt64
    public let status: ScanStatus
    public let phase: String
    public let filesScanned: UInt64
    public let groupsFound: UInt64
    public let reclaimableBytes: UInt64
    public let permissionDeniedCount: UInt64
    public let groups: [DuplicateGroup]
    public let warnings: [String]

    /// Creates a duplicate scan poll response model.
    public init(
        scanId: UInt64,
        status: ScanStatus,
        phase: String,
        filesScanned: UInt64,
        groupsFound: UInt64,
        reclaimableBytes: UInt64,
        permissionDeniedCount: UInt64,
        groups: [DuplicateGroup],
        warnings: [String]
    ) {
        self.scanId = scanId
        self.status = status
        self.phase = phase
        self.filesScanned = filesScanned
        self.groupsFound = groupsFound
        self.reclaimableBytes = reclaimableBytes
        self.permissionDeniedCount = permissionDeniedCount
        self.groups = groups
        self.warnings = warnings
    }

    private enum CodingKeys: String, CodingKey {
        case scanId = "scan_id"
        case status
        case phase
        case filesScanned = "files_scanned"
        case groupsFound = "groups_found"
        case reclaimableBytes = "reclaimable_bytes"
        case permissionDeniedCount = "permission_denied_count"
        case groups
        case warnings
    }
}

/// Installation status of the local Homebrew CLI.
public enum HomebrewAvailability: Sendable, Equatable {
    case notInstalled
    case available(binaryPath: String)
}

/// Preview snapshot returned by `brew cleanup --dry-run`.
public struct HomebrewCleanupPreview: Sendable, Equatable {
    public let availability: HomebrewAvailability
    public let reclaimableBytes: UInt64
    public let removablePaths: [String]
    public let detail: String?

    /// Creates a Homebrew cleanup preview model.
    public init(
        availability: HomebrewAvailability,
        reclaimableBytes: UInt64,
        removablePaths: [String],
        detail: String? = nil
    ) {
        self.availability = availability
        self.reclaimableBytes = reclaimableBytes
        self.removablePaths = removablePaths
        self.detail = detail
    }
}

/// Result returned after executing `brew cleanup -s`.
public struct HomebrewCleanupResult: Sendable, Equatable {
    public let succeeded: Bool
    public let reclaimedBytes: UInt64
    public let detail: String?
    public let error: String?

    /// Creates a Homebrew cleanup execution result model.
    public init(
        succeeded: Bool,
        reclaimedBytes: UInt64,
        detail: String? = nil,
        error: String? = nil
    ) {
        self.succeeded = succeeded
        self.reclaimedBytes = reclaimedBytes
        self.detail = detail
        self.error = error
    }
}
