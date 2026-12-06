import Foundation
import Observation

/// Lifecycle phases for the Smart Scan, review, cleanup, and summary workflow.
public enum SmartScanPhase: String, Sendable, Equatable {
    case idle
    case scanning
    case review
    case cleaning
    case summary
    case error
}

/// Coordinates Smart Scan polling, FDA status checks, item selection, dry-run previews,
/// Touch ID/password-gated mutations, and on-demand Login Items inspection.
@MainActor
@Observable
public final class SmartScanStore {
    public private(set) var phase: SmartScanPhase = .idle
    public private(set) var fdaGranted: Bool = false
    public var selectedItemIDs: Set<String> = []

    public private(set) var progressPhase: String = ""
    public private(set) var itemsScanned: UInt64 = 0
    public private(set) var bytesFound: UInt64 = 0
    public private(set) var permissionDeniedCount: UInt64 = 0
    public private(set) var junkGroups: [JunkCategoryGroup] = []
    public private(set) var securityFindings: [SecurityFinding] = []
    public private(set) var warnings: [String] = []
    public private(set) var dryRunReport: CleanReport?
    public private(set) var cleanReport: CleanReport?
    public private(set) var lastDisableReport: DisableAgentReport?
    public private(set) var errorMessage: String?
    public private(set) var isScanningLoginItems: Bool = false
    public private(set) var loginItemsScanned: Bool = false

    private let engine: any CoreEngineClient
    private let authenticator: any LocalAuthenticator
    private let pollInterval: Duration

    private var activeScanId: UInt64?
    private var isCancellationRequested: Bool = false
    private var cancelSentForActiveScan: Bool = false
    private var isExecutingClean: Bool = false
    private var isAuthenticating: Bool = false
    private var disablingFindingIDs: Set<String> = []
    private var scanGeneration: UInt64 = 0

    public init(
        engine: any CoreEngineClient,
        authenticator: any LocalAuthenticator,
        pollInterval: Duration = .milliseconds(100)
    ) {
        self.engine = engine
        self.authenticator = authenticator
        self.pollInterval = pollInterval
    }

    /// Cleanup targets corresponding to currently checked `JunkItem`s.
    public var selectedTargets: [CleanTarget] {
        junkGroups.flatMap { group in
            group.items.compactMap { item in
                guard selectedItemIDs.contains(item.id) else { return nil }
                return CleanTarget(category: group.category, path: item.path)
            }
        }
    }

    /// Total projected bytes across all currently checked `JunkItem`s.
    public var selectedBytes: UInt64 {
        var total: UInt64 = 0
        for group in junkGroups {
            for item in group.items where selectedItemIDs.contains(item.id) {
                let (sum, overflow) = total.addingReportingOverflow(item.sizeBytes)
                total = overflow ? UInt64.max : sum
            }
        }
        return total
    }

    /// Indicates whether any item under `UserTrash` (permanent deletion) is currently selected.
    public var hasSelectedUserTrash: Bool {
        junkGroups.contains { group in
            group.category == .userTrash
                && group.items.contains { selectedItemIDs.contains($0.id) }
        }
    }

    /// Returns whether the junk item identified by `id` is currently selected for cleanup.
    public func isItemSelected(_ id: String) -> Bool {
        selectedItemIDs.contains(id)
    }

    /// Toggles cleanup selection state for the junk item identified by `id`.
    public func toggleItemSelection(_ id: String) {
        if selectedItemIDs.contains(id) {
            selectedItemIDs.remove(id)
        } else {
            selectedItemIDs.insert(id)
        }
    }

    /// Explicitly sets whether the junk item identified by `id` is selected for cleanup.
    public func setItemSelected(_ id: String, isSelected: Bool) {
        if isSelected {
            selectedItemIDs.insert(id)
        } else {
            selectedItemIDs.remove(id)
        }
    }

    /// Selects or deselects every junk item belonging to `category`.
    public func setCategorySelected(_ category: JunkCategory, isSelected: Bool) {
        guard let group = junkGroups.first(where: { $0.category == category }) else { return }
        for item in group.items {
            setItemSelected(item.id, isSelected: isSelected)
        }
    }

    /// Checks Full Disk Access availability passively (zero OS prompts).
    public func refreshFDAStatus() async {
        fdaGranted = await engine.checkFDA()
    }

    /// Starts an asynchronous Smart Scan, polling until terminal state and always dropping `scanId`.
    public func startSmartScan(options: ScanOptions? = nil) async {
        guard phase != .scanning, phase != .cleaning, !isExecutingClean, !isAuthenticating else { return }

        resetForNewScan()
        await refreshFDAStatus()
        if isCancellationRequested || Task.isCancelled {
            phase = .idle
            return
        }

        let scanId: UInt64
        do {
            scanId = try await engine.smartScanStart(options: options)
        } catch is CancellationError {
            phase = .idle
            return
        } catch {
            errorMessage = error.localizedDescription
            phase = .error
            return
        }

        guard scanId > 0 else {
            errorMessage = "Impossibile avviare la scansione."
            phase = .error
            return
        }

        activeScanId = scanId
        if isCancellationRequested || Task.isCancelled {
            await sendCancelOnceIfNeeded(scanId: scanId)
            await dropActiveScanIfNeeded(scanId: scanId)
            phase = .idle
            return
        }

        await pollUntilTerminal(scanId: scanId)
    }

    /// Signals cancellation for the currently active Smart Scan job.
    public func cancelSmartScan() async {
        guard phase == .scanning else { return }
        isCancellationRequested = true
        progressPhase = "Annullamento..."
        if let scanId = activeScanId {
            await sendCancelOnceIfNeeded(scanId: scanId)
        }
    }

    /// Evaluates selected cleanup targets in dry-run mode without requiring authentication.
    public func previewDryRun() async {
        guard phase != .scanning, phase != .cleaning, !isExecutingClean, !isAuthenticating else { return }
        let request = CleanRequest(
            dryRun: true,
            confirmPermanentTrash: false,
            targets: selectedTargets
        )
        do {
            dryRunReport = try await engine.cleanExecute(request: request)
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Executes cleanup after enforcing permanent Trash confirmation and mandatory `LocalAuthenticator`.
    public func executeClean(confirmPermanentTrash: Bool) async {
        guard phase != .scanning, phase != .cleaning, !isExecutingClean, !isAuthenticating else { return }
        if hasSelectedUserTrash && !confirmPermanentTrash {
            errorMessage = "Conferma prima l'eliminazione definitiva del Cestino."
            return
        }

        let capturedGeneration = scanGeneration
        let targets = selectedTargets
        isExecutingClean = true
        isAuthenticating = true
        defer {
            isExecutingClean = false
            isAuthenticating = false
        }

        let authenticated = await authenticator.authenticate(
            reason: "Autorizza la pulizia dei file selezionati"
        )
        isAuthenticating = false
        guard authenticated, scanGeneration == capturedGeneration, phase != .scanning else { return }

        phase = .cleaning
        errorMessage = nil

        let request = CleanRequest(
            dryRun: false,
            confirmPermanentTrash: confirmPermanentTrash,
            targets: targets
        )
        do {
            let report = try await engine.cleanExecute(request: request)
            cleanReport = report
            dryRunReport = nil
            removeSucceededItemsFromSelection(using: report)
            phase = .summary
        } catch {
            errorMessage = error.localizedDescription
            phase = .error
        }
    }

    /// Boots out and trashes a user-level LaunchAgent plist after mandatory `LocalAuthenticator` verification.
    public func disableUserAgent(_ finding: SecurityFinding) async {
        guard phase != .cleaning, !isExecutingClean, !isAuthenticating else { return }
        guard !disablingFindingIDs.contains(finding.id) else { return }
        guard finding.canDisableUserAgent else {
            errorMessage = "Solo gli elementi LaunchAgent dell'utente possono essere disabilitati."
            return
        }

        let capturedGeneration = scanGeneration
        disablingFindingIDs.insert(finding.id)
        isAuthenticating = true
        defer {
            disablingFindingIDs.remove(finding.id)
            isAuthenticating = false
        }

        let authenticated = await authenticator.authenticate(
            reason: "Autorizza la disabilitazione dell'elemento di avvio"
        )
        isAuthenticating = false
        guard authenticated, scanGeneration == capturedGeneration, phase != .scanning else { return }

        do {
            let report = try await engine.disableUserAgent(plistPath: finding.itemPath)
            lastDisableReport = report
            securityFindings.removeAll { $0.id == finding.id }
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Runs the explicit on-demand BTM Login Items check and merges unique findings by ID.
    public func scanLoginItems() async {
        guard !isScanningLoginItems else { return }
        isScanningLoginItems = true
        defer { isScanningLoginItems = false }

        do {
            let incoming = try await engine.scanLoginItems()
            var seenIDs = Set(securityFindings.map(\.id))
            for finding in incoming where seenIDs.insert(finding.id).inserted {
                securityFindings.append(finding)
            }
            loginItemsScanned = true
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Clears previous scan/clean results and bumps `scanGeneration` ahead of a new Smart Scan.
    private func resetForNewScan() {
        scanGeneration &+= 1
        phase = .scanning
        isCancellationRequested = false
        cancelSentForActiveScan = false
        errorMessage = nil
        dryRunReport = nil
        cleanReport = nil
        lastDisableReport = nil
        junkGroups = []
        securityFindings = []
        selectedItemIDs = []
        warnings = []
        progressPhase = ""
        itemsScanned = 0
        bytesFound = 0
        permissionDeniedCount = 0
        loginItemsScanned = false
    }

    /// Polls the Rust scan registry at `pollInterval` until completion, cancellation, or error.
    private func pollUntilTerminal(scanId: UInt64) async {
        do {
            while true {
                let poll = try await engine.smartScanPoll(scanId: scanId)
                progressPhase = poll.phase
                itemsScanned = poll.itemsScanned
                bytesFound = poll.bytesFound
                permissionDeniedCount = poll.permissionDeniedCount
                warnings = poll.warnings

                switch poll.status {
                case .running:
                    if isCancellationRequested || Task.isCancelled {
                        await sendCancelOnceIfNeeded(scanId: scanId)
                    }
                    try await Task.sleep(for: pollInterval)
                case .completed:
                    junkGroups = poll.junkGroups
                    securityFindings = poll.securityFindings
                    selectedItemIDs = Self.defaultSelectedIDs(from: poll.junkGroups)
                    await dropActiveScanIfNeeded(scanId: scanId)
                    phase = .review
                    return
                case .cancelled:
                    await dropActiveScanIfNeeded(scanId: scanId)
                    phase = .idle
                    return
                case .failed:
                    await dropActiveScanIfNeeded(scanId: scanId)
                    errorMessage = poll.warnings.first ?? "Scansione non riuscita."
                    phase = .error
                    return
                }
            }
        } catch is CancellationError {
            if activeScanId == scanId {
                activeScanId = nil
                let shouldSendCancel = !cancelSentForActiveScan
                cancelSentForActiveScan = true
                await Task { [engine] in
                    if shouldSendCancel {
                        _ = await engine.smartScanCancel(scanId: scanId)
                    }
                    await engine.smartScanDrop(scanId: scanId)
                }.value
            }
            phase = .idle
        } catch {
            await dropActiveScanIfNeeded(scanId: scanId)
            errorMessage = error.localizedDescription
            phase = .error
        }
    }

    /// Dispatches at most one native cancellation call for the active scan ID.
    private func sendCancelOnceIfNeeded(scanId: UInt64) async {
        guard !cancelSentForActiveScan else { return }
        cancelSentForActiveScan = true
        _ = await engine.smartScanCancel(scanId: scanId)
    }

    /// Releases native scan registry resources once `scanId` reaches a terminal state.
    private func dropActiveScanIfNeeded(scanId: UInt64) async {
        guard activeScanId == scanId else { return }
        activeScanId = nil
        await engine.smartScanDrop(scanId: scanId)
    }

    /// Deselects items that were successfully removed according to `report`.
    private func removeSucceededItemsFromSelection(using report: CleanReport) {
        struct SucceededKey: Hashable {
            let category: JunkCategory
            let path: String
        }

        let succeededKeys = Set(
            report.results
                .filter { $0.status == .succeeded }
                .map { SucceededKey(category: $0.category, path: $0.path) }
        )
        guard !succeededKeys.isEmpty else { return }

        for group in junkGroups {
            for item in group.items
            where succeededKeys.contains(SucceededKey(category: group.category, path: item.path)) {
                selectedItemIDs.remove(item.id)
            }
        }
    }

    /// Collects the IDs of items marked `defaultSelected` across scanned junk groups.
    private static func defaultSelectedIDs(from groups: [JunkCategoryGroup]) -> Set<String> {
        var ids = Set<String>()
        for group in groups {
            for item in group.items where item.defaultSelected {
                ids.insert(item.id)
            }
        }
        return ids
    }
}
