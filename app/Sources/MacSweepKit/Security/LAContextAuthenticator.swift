import Foundation
import LocalAuthentication

/// Production `LocalAuthenticator` gating destructive actions via Touch ID or macOS password.
public struct LAContextAuthenticator: LocalAuthenticator, Sendable {
    public init() {}

    /// Evaluates device owner authentication via Touch ID or macOS password for the given reason.
    public func authenticate(reason: String) async -> Bool {
        let context = LAContext()
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            return false
        }
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }
}
