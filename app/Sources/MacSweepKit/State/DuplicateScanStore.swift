import Foundation
import Observation

/// Lifecycle states for the on-demand Duplicate File Scanner workflow.
public enum DuplicateScanPhase: Sendable, Equatable {
    case idle
    case scanning
    case scanned
    case cleaning
    case cleaned
    case error
}

/// Minimum file size thresholds offered in the Duplicate File Scanner toolbar.
public enum DuplicateMinSizePreset: UInt64, CaseIterable, Identifiable, Sendable {
    case kb100 = 102_400
    case mb1 = 1_048_576
    case mb10 = 10_485_760

    public var id: UInt64 { rawValue }

    /// Localized compact size label for the segmented preset control.
    public var label: String {
        switch self {
        case .kb100:
            return L10n.tr("duplicates.minSize.kb100")
        case .mb1:
            return L10n.tr("duplicates.minSize.mb1")
        case .mb10:
            return L10n.tr("duplicates.minSize.mb10")
        }
    }
}

/// Coordinates on-demand duplicate file scanning, safe copy selection, and Touch ID-gated Trash cleanup.
@MainActor
@Observable
public final class DuplicateScanStore {
    /// Allowed home-relative user folders exposed for duplicate scanning.
    public static let availableRoots: [String] = [
        "Downloads",
        "Desktop",
        "Documents",
        "Movies",
        "Pictures",
        "Music",
    ]

    public private(set) var phase: DuplicateScanPhase = .idle
    public var selectedMinSize: DuplicateMinSizePreset = .kb100
    public var selectedRoots: Set<String> = Set(availableRoots)
    public private(set) var groups: [DuplicateGroup] = []
    public var selectedFileIDs: Set<String> = []
    public private(set) var filesScanned: UInt64 = 0
    public private(set) var permissionDeniedCount: UInt64 = 0
    public private(set) var progressPhase: String = ""
    public private(set) var warnings: [String] = []
    public private(set) var lastCleanReport: CleanReport?
    public private(set) var errorMessage: String?
    public var pollIntervalNanoseconds: UInt64

    private let engine: any CoreEngineClient
    private let authenticator: any LocalAuthenticator

    private var activeScanId: UInt64?
    private var isCancellationRequested: Bool = false
    private var cancelSentForActiveScan: Bool = false
    private var isExecutingClean: Bool = false
    private var isAuthenticating: Bool = false
    private var scanGeneration: UInt64 = 0

    /// Creates a duplicate scan store backed by `engine` and `authenticator`.
    public init(
        engine: any CoreEngineClient,
        authenticator: any LocalAuthenticator,
        pollIntervalNanoseconds: UInt64 = 250_000_000
    ) {
        self.engine = engine
        self.authenticator = authenticator
        self.pollIntervalNanoseconds = pollIntervalNanoseconds
    }

    /// Returns `true` when a scan, authentication prompt, or Trash cleanup is in progress.
    public var isBusy: Bool {
        phase == .scanning || phase == .cleaning || isExecutingClean || isAuthenticating
    }

    /// Total reclaimable bytes across all discovered duplicate groups, saturating on overflow.
    public var totalReclaimableBytes: UInt64 {
        groups.reduce(UInt64(0)) { acc, group in
            let (sum, overflow) = acc.addingReportingOverflow(group.reclaimableBytes)
            return overflow ? UInt64.max : sum
        }
    }

    /// Duplicate file entries currently selected for moving to Trash.
    public var selectedFiles: [DuplicateFileEntry] {
        groups.flatMap(\.files).filter { selectedFileIDs.contains($0.id) }
    }

    /// Total bytes across all currently selected duplicate file copies, saturating on overflow.
    public var selectedBytes: UInt64 {
        selectedFiles.reduce(UInt64(0)) { acc, file in
            let (sum, overflow) = acc.addingReportingOverflow(file.sizeBytes)
            return overflow ? UInt64.max : sum
        }
    }

    /// Group IDs where the user manually selected every copy, leaving none preserved.
    public var groupsWithAllFilesSelected: Set<String> {
        var flagged = Set<String>()
        for group in groups where !group.files.isEmpty {
            if group.files.allSatisfy({ selectedFileIDs.contains($0.id) }) {
                flagged.insert(group.id)
            }
        }
        return flagged
    }

    /// Toggles inclusion of `root` in future scans while always keeping at least one folder active.
    public func toggleRoot(_ root: String) {
        guard Self.availableRoots.contains(root) else { return }
        if selectedRoots.contains(root) {
            guard selectedRoots.count > 1 else { return }
            selectedRoots.remove(root)
        } else {
            selectedRoots.insert(root)
        }
    }

    /// Starts an asynchronous duplicate file scan, polling until terminal state and always dropping `scanId`.
    public func startScan() async {
        guard !isBusy else { return }

        resetForNewScan()
        let orderedRoots = Self.availableRoots.filter { selectedRoots.contains($0) }
        let options = DuplicateScanOptions(
            minFileBytes: selectedMinSize.rawValue,
            roots: orderedRoots.isEmpty ? Self.availableRoots : orderedRoots,
            maxGroups: nil
        )

        let scanId: UInt64
        do {
            scanId = try await engine.duplicateScanStart(options: options)
        } catch is CancellationError {
            phase = .idle
            return
        } catch {
            errorMessage = error.localizedDescription
            phase = .error
            return
        }

        guard scanId > 0 else {
            errorMessage = L10n.tr("scan.error.start")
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

    /// Requests cancellation of the currently active duplicate file scan.
    public func cancelScan() async {
        guard phase == .scanning else { return }
        isCancellationRequested = true
        progressPhase = L10n.tr("scan.cancelling")
        if let scanId = activeScanId {
            await sendCancelOnceIfNeeded(scanId: scanId)
        }
    }

    /// Toggles Trash selection state for the duplicate file entry identified by `fileID`.
    public func toggleSelection(fileID: String) {
        if selectedFileIDs.contains(fileID) {
            selectedFileIDs.remove(fileID)
        } else {
            selectedFileIDs.insert(fileID)
        }
    }

    /// Selects every file marked `.remove` while keeping every `.keep` original unselected.
    public func selectRecommended() {
        var recommended = Set<String>()
        for group in groups {
            for file in group.files where file.recommendation == .remove {
                recommended.insert(file.id)
            }
        }
        selectedFileIDs = recommended
    }

    /// Clears all selected duplicate file entries.
    public func deselectAll() {
        selectedFileIDs.removeAll()
    }

    /// Authenticates via Touch ID / macOS password and moves selected duplicate copies to Trash.
    public func cleanSelected() async {
        let filesToClean = selectedFiles
        guard !isBusy, !filesToClean.isEmpty else { return }

        let capturedGeneration = scanGeneration
        isExecutingClean = true
        isAuthenticating = true
        defer {
            isExecutingClean = false
            isAuthenticating = false
        }

        let authenticated = await authenticator.authenticate(
            reason: L10n.tr("duplicates.auth.reason")
        )
        isAuthenticating = false
        guard scanGeneration == capturedGeneration, phase != .scanning else { return }
        guard authenticated else {
            errorMessage = L10n.tr("error.authCancelled")
            return
        }

        phase = .cleaning
        errorMessage = nil

        let targets = filesToClean.map { CleanTarget(category: .duplicateFiles, path: $0.path) }
        let request = CleanRequest(
            dryRun: false,
            confirmPermanentTrash: false,
            targets: targets
        )

        do {
            let report = try await engine.cleanExecute(request: request)
            lastCleanReport = report
            applyCleanReport(report, cleanedFiles: filesToClean)
            phase = .cleaned
        } catch {
            errorMessage = error.localizedDescription
            phase = .error
        }
    }

    /// Clears prior scan results and advances `scanGeneration` before starting a new duplicate scan.
    private func resetForNewScan() {
        scanGeneration &+= 1
        phase = .scanning
        isCancellationRequested = false
        cancelSentForActiveScan = false
        groups = []
        selectedFileIDs = []
        filesScanned = 0
        permissionDeniedCount = 0
        progressPhase = ""
        warnings = []
        lastCleanReport = nil
        errorMessage = nil
    }

    /// Polls the Rust duplicate scan registry until completion, cancellation, or error.
    private func pollUntilTerminal(scanId: UInt64) async {
        do {
            while true {
                let poll = try await engine.duplicateScanPoll(scanId: scanId)
                progressPhase = poll.phase
                filesScanned = poll.filesScanned
                permissionDeniedCount = poll.permissionDeniedCount
                warnings = poll.warnings

                switch poll.status {
                case .running:
                    if isCancellationRequested || Task.isCancelled {
                        await sendCancelOnceIfNeeded(scanId: scanId)
                    }
                    try await Task.sleep(nanoseconds: pollIntervalNanoseconds)
                case .completed:
                    groups = poll.groups
                    selectRecommended()
                    await dropActiveScanIfNeeded(scanId: scanId)
                    phase = .scanned
                    return
                case .cancelled:
                    await dropActiveScanIfNeeded(scanId: scanId)
                    phase = .idle
                    return
                case .failed:
                    await dropActiveScanIfNeeded(scanId: scanId)
                    errorMessage = poll.warnings.first ?? L10n.tr("scan.error.failed")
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
                        _ = await engine.duplicateScanCancel(scanId: scanId)
                    }
                    await engine.duplicateScanDrop(scanId: scanId)
                }.value
            }
            phase = .idle
        } catch {
            await dropActiveScanIfNeeded(scanId: scanId)
            errorMessage = error.localizedDescription
            phase = .error
        }
    }

    /// Signals cancellation to Rust at most once per active scan ID.
    private func sendCancelOnceIfNeeded(scanId: UInt64) async {
        guard !cancelSentForActiveScan else { return }
        cancelSentForActiveScan = true
        _ = await engine.duplicateScanCancel(scanId: scanId)
    }

    /// Releases native duplicate scan state for `scanId` if still active.
    private func dropActiveScanIfNeeded(scanId: UInt64) async {
        guard activeScanId == scanId else { return }
        activeScanId = nil
        await engine.duplicateScanDrop(scanId: scanId)
    }

    /// Removes successfully trashed paths from `groups`, drops groups under 2 copies, and prunes selection.
    private func applyCleanReport(_ report: CleanReport, cleanedFiles: [DuplicateFileEntry]) {
        let trashedPaths = Set(
            report.results
                .filter { $0.status == .succeeded }
                .map(\.path)
        )
        guard !trashedPaths.isEmpty else { return }

        groups = groups.compactMap { group in
            let remainingFiles = group.files.filter { !trashedPaths.contains($0.path) }
            guard remainingFiles.count >= 2 else { return nil }
            let extraCopies = UInt64(remainingFiles.count - 1)
            let (reclaimable, overflow) = extraCopies.multipliedReportingOverflow(by: group.fileSizeBytes)
            return DuplicateGroup(
                id: group.id,
                sha256: group.sha256,
                fileSizeBytes: group.fileSizeBytes,
                reclaimableBytes: overflow ? UInt64.max : reclaimable,
                files: remainingFiles
            )
        }

        let remainingIDs = Set(groups.flatMap(\.files).map(\.id))
        let trashedIDs = Set(cleanedFiles.filter { trashedPaths.contains($0.path) }.map(\.id))
        selectedFileIDs.subtract(trashedIDs)
        selectedFileIDs.formIntersection(remainingIDs)
    }
}
