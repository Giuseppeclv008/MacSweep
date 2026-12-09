import AppKit
import Foundation
import SwiftUI
import Testing

@testable import MacSweepKit

/// Configurable fakes shared by the state and rendering tests.

struct ScriptedError: Error, LocalizedError {
    let errorDescription: String?
}

/// Engine whose answers are set by each test.
actor ScriptedEngine: CoreEngineClient {
    var fdaGranted = true
    var scanId: UInt64 = 7
    var poll = ScriptedData.completedPoll
    var startError: ScriptedError?
    var pollError: ScriptedError?
    var cleanReport: CleanReport?
    var cleanError: ScriptedError?
    var disableError: ScriptedError?
    var loginItemsError: ScriptedError?
    var telemetry: TelemetrySnapshot?

    /// Applies a change to the scripted answers.
    func script(_ change: @Sendable (isolated ScriptedEngine) -> Void) {
        change(self)
    }

    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        guard let telemetry else { throw ScriptedError(errorDescription: "no telemetry") }
        return telemetry
    }

    func smartScanStart(options: ScanOptions?) async throws -> UInt64 {
        if let startError { throw startError }
        return scanId
    }

    func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse {
        if let pollError { throw pollError }
        return poll
    }

    func smartScanCancel(scanId: UInt64) async -> Bool { true }
    func smartScanDrop(scanId: UInt64) async {}

    func cleanExecute(request: CleanRequest) async throws -> CleanReport {
        if let cleanError { throw cleanError }
        return cleanReport ?? ScriptedData.report(dryRun: request.dryRun)
    }

    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        if let disableError { throw disableError }
        return DisableAgentReport(plistPath: plistPath, bootedOut: true, movedToTrash: true, logPath: "/tmp/log")
    }

    func scanLoginItems() async throws -> [SecurityFinding] {
        if let loginItemsError { throw loginItemsError }
        return [ScriptedData.finding(id: "login", kind: .loginItem, severity: .info)]
    }

    func checkFDA() async -> Bool { fdaGranted }
}

struct ScriptedAuthenticator: LocalAuthenticator {
    var allows = true
    func authenticate(reason: String) async -> Bool { allows }
}

struct SilentWorkspaceActions: WorkspaceActionsProvider {
    func revealInFinder(path: String) {}
    func ejectVolume(mountPath: String) throws {}
    func openFullDiskAccessSettings() {}
    func openURL(_ url: URL) {}
}

/// Sample scan, security and cleanup data covering every kind of row.
enum ScriptedData {
    /// A finding of the given kind and severity with all optional fields filled.
    static func finding(
        id: String, kind: FindingKind, severity: Severity, signature: SignatureStatus = .valid
    ) -> SecurityFinding {
        SecurityFinding(
            id: id, kind: kind, severity: severity, title: "item-\(id).plist", reason: "reason",
            itemPath: "/Users/test/Library/LaunchAgents/\(id).plist", executablePath: "/tmp/\(id)",
            sha256: String(repeating: "a", count: 64), iocMatch: IocMatch(family: "family", description: nil),
            signatureStatus: signature, signingAuthority: "Developer ID", teamId: "TEAM",
            canDisableUserAgent: kind == .launchAgent)
    }

    static let groups: [JunkCategoryGroup] = JunkCategory.allCases.map { category in
        JunkCategoryGroup(
            category: category,
            items: [
                JunkItem(
                    id: "\(category)-a", path: "/tmp/\(category)/a", displayName: "a", sizeBytes: 1_000_000,
                    modifiedEpochS: 1_700_000_000, confidence: .high, defaultSelected: category != .userTrash),
                JunkItem(
                    id: "\(category)-b", path: "/tmp/\(category)/b", displayName: "b", sizeBytes: 5,
                    modifiedEpochS: nil, confidence: .ambiguous, defaultSelected: false),
            ])
    }

    static let findings: [SecurityFinding] = [
        finding(id: "agent", kind: .launchAgent, severity: .high, signature: .unsigned),
        finding(id: "daemon", kind: .launchDaemon, severity: .medium, signature: .invalid),
        finding(id: "quarantine", kind: .quarantinedFile, severity: .medium, signature: .adHoc),
        finding(id: "ioc", kind: .iocHashMatch, severity: .info, signature: .missingBinary),
    ]

    /// A poll response with the given status and the sample results.
    static func poll(_ status: ScanStatus, warnings: [String] = ["warning"]) -> ScanPollResponse {
        ScanPollResponse(
            scanId: 7, status: status, phase: "Scanning DevJunk", itemsScanned: 12, bytesFound: 2_000_010,
            permissionDeniedCount: 2, junkGroups: groups, securityFindings: findings, warnings: warnings)
    }

    static let completedPoll = poll(.completed)

    /// A cleanup report with one success and one refusal.
    static func report(dryRun: Bool) -> CleanReport {
        CleanReport(
            dryRun: dryRun, succeededCount: 1, failedCount: 1, bytesFreed: 1_000_000, logPath: "/tmp/log",
            results: [
                CleanItemResult(path: "/tmp/a", category: .devJunk, status: .succeeded, bytes: 1_000_000, error: nil),
                CleanItemResult(path: "/tmp/b", category: .userLogs, status: .rejected, bytes: 0, error: "refused"),
            ])
    }
}

/// Lays out and draws `view` offscreen, failing the test if nothing can be rendered.
/// Yields afterwards so parallel suites waiting on the main actor are not starved (AGENTS.md §4.3).
@MainActor
func expectRenders<V: View>(
    _ view: V, width: CGFloat = 920, height: CGFloat = 660, sourceLocation: SourceLocation = #_sourceLocation
) async {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("render-\(UUID().uuidString).png")
    defer { try? FileManager.default.removeItem(at: url) }
    #expect(throws: Never.self, sourceLocation: sourceLocation) {
        try renderViewPNG(view, size: CGSize(width: width, height: height), outputURL: url)
    }
    await Task.yield()
}
