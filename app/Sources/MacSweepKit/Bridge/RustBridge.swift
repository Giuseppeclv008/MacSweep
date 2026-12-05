import CMacSweepCore
import Foundation

/// Errors thrown at the Swift <-> Rust C-ABI boundary.
public enum RustBridgeError: Error, Sendable, Equatable, LocalizedError {
    case nullPointer(function: String)
    case invalidInput(message: String)
    case ffi(FfiError)
    case missingData(function: String)
    case scanStartFailed
    case initFailed(code: Int32)

    public var errorDescription: String? {
        switch self {
        case .nullPointer(let function):
            return "\(function) returned a NULL string pointer."
        case .invalidInput(let message):
            return message
        case .ffi(let err):
            return "[\(err.code.rawValue)] \(err.message)"
        case .missingData(let function):
            return "\(function) succeeded without returning a payload."
        case .scanStartFailed:
            return "Failed to start Smart Scan."
        case .initFailed(let code):
            return "macsweep_init failed with status code \(code)."
        }
    }
}

/// Production `CoreEngineClient` invoking `CMacSweepCore` off `@MainActor`.
public struct RustBridge: CoreEngineClient, Sendable {
    public init() {}

    /// Initializes optional global Rust core overrides (`macsweep_init`).
    public func initialize(configJson: String? = nil) async throws {
        let rc: Int32 = await Task.detached(priority: .userInitiated) {
            if let configJson {
                return configJson.withCString { macsweep_init($0) }
            }
            return macsweep_init(nil)
        }.value
        if rc != 0 {
            throw RustBridgeError.initFailed(code: rc)
        }
    }

    public func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        try await Task.detached(priority: .userInitiated) {
            let ptr = macsweep_telemetry_snapshot(includeDevices ? 1 : 0)
            return try Self.decodeAndFree(ptr, function: "macsweep_telemetry_snapshot")
        }.value
    }

    public func smartScanStart(options: ScanOptions? = nil) async throws -> UInt64 {
        try await Task.detached(priority: .userInitiated) {
            let scanId: UInt64
            if let options {
                let data = try JSONEncoder().encode(options)
                guard let json = String(data: data, encoding: .utf8) else {
                    throw RustBridgeError.invalidInput(message: "Failed to encode ScanOptions as UTF-8.")
                }
                scanId = json.withCString { macsweep_smart_scan_start($0) }
            } else {
                scanId = macsweep_smart_scan_start(nil)
            }
            guard scanId > 0 else {
                throw RustBridgeError.scanStartFailed
            }
            return scanId
        }.value
    }

    public func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse {
        try await Task.detached(priority: .userInitiated) {
            let ptr = macsweep_smart_scan_poll(scanId)
            return try Self.decodeAndFree(ptr, function: "macsweep_smart_scan_poll")
        }.value
    }

    public func smartScanCancel(scanId: UInt64) async -> Bool {
        await Task.detached(priority: .userInitiated) {
            macsweep_smart_scan_cancel(scanId) == 0
        }.value
    }

    public func smartScanDrop(scanId: UInt64) async {
        await Task.detached(priority: .userInitiated) {
            macsweep_smart_scan_drop(scanId)
        }.value
    }

    public func cleanExecute(request: CleanRequest) async throws -> CleanReport {
        try await Task.detached(priority: .userInitiated) {
            let data = try JSONEncoder().encode(request)
            guard let json = String(data: data, encoding: .utf8) else {
                throw RustBridgeError.invalidInput(message: "Failed to encode CleanRequest as UTF-8.")
            }
            let ptr = json.withCString { macsweep_clean_execute($0) }
            return try Self.decodeAndFree(ptr, function: "macsweep_clean_execute")
        }.value
    }

    public func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        try await Task.detached(priority: .userInitiated) {
            let ptr = plistPath.withCString { macsweep_disable_user_agent($0) }
            return try Self.decodeAndFree(ptr, function: "macsweep_disable_user_agent")
        }.value
    }

    public func scanLoginItems() async throws -> [SecurityFinding] {
        try await Task.detached(priority: .userInitiated) {
            let ptr = macsweep_scan_login_items()
            return try Self.decodeAndFree(ptr, function: "macsweep_scan_login_items")
        }.value
    }

    public func checkFDA() async -> Bool {
        await Task.detached(priority: .userInitiated) {
            macsweep_check_fda() == 1
        }.value
    }

    private static func decodeAndFree<T: Decodable & Sendable>(
        _ ptr: UnsafeMutablePointer<CChar>?,
        function: String
    ) throws -> T {
        guard let ptr else {
            throw RustBridgeError.nullPointer(function: function)
        }
        defer { macsweep_free_string(ptr) }

        let json = String(cString: ptr)
        let response = try JSONDecoder().decode(FfiResponse<T>.self, from: Data(json.utf8))
        if response.ok {
            guard let data = response.data else {
                throw RustBridgeError.missingData(function: function)
            }
            return data
        }
        if let err = response.error {
            throw RustBridgeError.ffi(err)
        }
        throw RustBridgeError.missingData(function: function)
    }
}
