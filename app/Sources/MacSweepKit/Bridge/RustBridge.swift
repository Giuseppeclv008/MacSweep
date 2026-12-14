import CMacSweepCore
import Foundation

/// Errors thrown at the Swift <-> Rust C-ABI boundary.
public enum RustBridgeError: Error, Sendable, Equatable, LocalizedError {
    case nullPointer(function: String)
    case invalidInput(message: String)
    case ffi(FfiError)
    case missingData(function: String)
    case scanStartFailed
    case duplicateScanStartFailed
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
        case .duplicateScanStartFailed:
            return "Failed to start Duplicate Scan."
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

    /// Fetches a point-in-time system telemetry snapshot from the Rust FFI layer.
    public func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        try await Task.detached(priority: .userInitiated) {
            let ptr = macsweep_telemetry_snapshot(includeDevices ? 1 : 0)
            return try Self.decodeAndFree(ptr, function: "macsweep_telemetry_snapshot")
        }.value
    }

    /// Encodes optional scan settings, starts a Rust Smart Scan worker, and returns its scan ID.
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

    /// Polls progress and current findings for `scanId` from the Rust registry.
    public func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse {
        try await Task.detached(priority: .userInitiated) {
            let ptr = macsweep_smart_scan_poll(scanId)
            return try Self.decodeAndFree(ptr, function: "macsweep_smart_scan_poll")
        }.value
    }

    /// Signals cancellation for an active Rust Smart Scan ID.
    public func smartScanCancel(scanId: UInt64) async -> Bool {
        await Task.detached(priority: .userInitiated) {
            macsweep_smart_scan_cancel(scanId) == 0
        }.value
    }

    /// Drops Rust-side state associated with `scanId`.
    public func smartScanDrop(scanId: UInt64) async {
        await Task.detached(priority: .userInitiated) {
            macsweep_smart_scan_drop(scanId)
        }.value
    }

    /// Encodes optional duplicate scan settings, starts a Rust duplicate worker, and returns its scan ID.
    public func duplicateScanStart(options: DuplicateScanOptions? = nil) async throws -> UInt64 {
        try await Task.detached(priority: .userInitiated) {
            let scanId: UInt64
            if let options {
                let data = try JSONEncoder().encode(options)
                guard let json = String(data: data, encoding: .utf8) else {
                    throw RustBridgeError.invalidInput(message: "Failed to encode DuplicateScanOptions as UTF-8.")
                }
                scanId = json.withCString { macsweep_duplicate_scan_start($0) }
            } else {
                scanId = macsweep_duplicate_scan_start(nil)
            }
            guard scanId > 0 else {
                throw RustBridgeError.duplicateScanStartFailed
            }
            return scanId
        }.value
    }

    /// Polls progress and duplicate groups for `scanId` from the Rust registry.
    public func duplicateScanPoll(scanId: UInt64) async throws -> DuplicateScanPollResponse {
        try await Task.detached(priority: .userInitiated) {
            let ptr = macsweep_duplicate_scan_poll(scanId)
            return try Self.decodeAndFree(ptr, function: "macsweep_duplicate_scan_poll")
        }.value
    }

    /// Signals cancellation for an active Rust duplicate scan ID.
    public func duplicateScanCancel(scanId: UInt64) async -> Bool {
        await Task.detached(priority: .userInitiated) {
            macsweep_duplicate_scan_cancel(scanId) == 0
        }.value
    }

    /// Drops Rust-side duplicate scan state associated with `scanId`.
    public func duplicateScanDrop(scanId: UInt64) async {
        await Task.detached(priority: .userInitiated) {
            macsweep_duplicate_scan_drop(scanId)
        }.value
    }

    /// Encodes a clean request and executes deletion or dry-run evaluation via Rust FFI.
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

    /// Disables and trashes the specified user LaunchAgent plist via Rust FFI.
    public func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        try await Task.detached(priority: .userInitiated) {
            let ptr = plistPath.withCString { macsweep_disable_user_agent($0) }
            return try Self.decodeAndFree(ptr, function: "macsweep_disable_user_agent")
        }.value
    }

    /// Executes security checks for Login Items, LaunchAgents/Daemons, and quarantine flags via Rust FFI.
    public func scanLoginItems() async throws -> [SecurityFinding] {
        try await Task.detached(priority: .userInitiated) {
            let ptr = macsweep_scan_login_items()
            return try Self.decodeAndFree(ptr, function: "macsweep_scan_login_items")
        }.value
    }

    /// Checks Full Disk Access status through the Rust FFI probe.
    public func checkFDA() async -> Bool {
        await Task.detached(priority: .userInitiated) {
            macsweep_check_fda() == 1
        }.value
    }

    /// Decodes a Rust-allocated JSON `FfiResponse<T>` C string and always frees the native pointer.
    internal static func decodeAndFree<T: Decodable & Sendable>(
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

/// FFI verifier validating hybrid `Ed25519 + ML-DSA-65` release signatures via `macsweep_core`.
public struct RustReleaseSignatureVerifier: ReleaseSignatureVerifying, Sendable {
    private struct VerifyRequest: Encodable {
        let payload: String
        let signature_json: String
        let public_key_json: String?
    }

    /// Creates a Rust-backed hybrid release signature verifier.
    public init() {}

    /// Returns `true` when `resources/release-signing-pub.json` embeds an active public key.
    public var isBundledPublicKeyConfigured: Bool {
        macsweep_release_pqc_key_configured() == 1
    }

    /// Verifies `payload` against `signatureJSON` via the Rust `Ed25519 + ML-DSA-65` FFI verifier.
    public func verifyReleaseSignature(
        payload: String,
        signatureJSON: String,
        publicKeyJSON: String? = nil
    ) throws -> ReleaseSignatureVerificationResult {
        let request = VerifyRequest(
            payload: payload,
            signature_json: signatureJSON,
            public_key_json: publicKeyJSON
        )
        let requestData = try JSONEncoder().encode(request)
        guard let requestString = String(data: requestData, encoding: .utf8) else {
            throw RustBridgeError.invalidInput(
                message: "Failed to encode verify_release_signature request as UTF-8."
            )
        }

        let ptr = requestString.withCString { cStr in
            macsweep_verify_release_signature(cStr)
        }
        return try RustBridge.decodeAndFree(ptr, function: "macsweep_verify_release_signature")
    }
}
