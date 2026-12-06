import Foundation
import Observation

/// Observable state machine coordinating Docker usage inspection, safe category selection, Touch ID gating, and pruning.
@MainActor
@Observable
public final class DockerCleanupStore {
    private let provider: any DockerCleanupProvider
    private let authenticator: any LocalAuthenticator

    public private(set) var snapshot: DockerDiskUsageSnapshot?
    public private(set) var isLoading: Bool = false
    public private(set) var isPruning: Bool = false
    public private(set) var isAuthenticating: Bool = false
    public private(set) var activePruneKind: DockerResourceKind?
    public var selectedKinds: Set<DockerResourceKind> = Set(
        DockerResourceKind.allCases.filter(\.defaultSelected)
    )
    public private(set) var lastReport: DockerPruneReport?
    public private(set) var errorMessage: String?

    /// Creates a Docker cleanup store backed by `provider` and `authenticator`.
    public init(
        provider: any DockerCleanupProvider,
        authenticator: any LocalAuthenticator
    ) {
        self.provider = provider
        self.authenticator = authenticator
    }

    /// Returns `true` when an inspection refresh, Touch ID prompt, or prune operation is in flight.
    public var isBusy: Bool {
        isLoading || isPruning || isAuthenticating
    }

    /// Returns `true` when the latest Docker availability check succeeded.
    public var isDockerAvailable: Bool {
        if case .available = snapshot?.availability {
            return true
        }
        return false
    }

    /// Computes total reclaimable bytes across currently selected categories, saturating on overflow.
    public var selectedReclaimableBytes: UInt64 {
        guard let categories = snapshot?.categories else { return 0 }
        return categories.reduce(UInt64(0)) { acc, item in
            guard selectedKinds.contains(item.kind) else { return acc }
            let (sum, overflow) = acc.addingReportingOverflow(item.reclaimableBytes)
            return overflow ? UInt64.max : sum
        }
    }

    /// Returns `true` when the user explicitly opted into pruning unused Docker volumes.
    public var hasSelectedVolumes: Bool {
        selectedKinds.contains(.unusedVolumes)
    }

    /// Queries current Docker CLI/daemon availability and disk usage.
    public func refresh() async {
        guard !isBusy else { return }
        isLoading = true
        errorMessage = nil
        let latest = await provider.inspectDiskUsage()
        snapshot = latest
        isLoading = false
    }

    /// Returns whether `kind` is currently checked for pruning.
    public func isSelected(_ kind: DockerResourceKind) -> Bool {
        selectedKinds.contains(kind)
    }

    /// Sets selection state for `kind`.
    public func setSelected(_ kind: DockerResourceKind, isSelected: Bool) {
        if isSelected {
            selectedKinds.insert(kind)
        } else {
            selectedKinds.remove(kind)
        }
    }

    /// Restores the safe default selection (all non-volume categories checked, volumes unchecked).
    public func selectRecommended() {
        selectedKinds = Set(DockerResourceKind.allCases.filter(\.defaultSelected))
    }

    /// Unchecks every Docker resource category.
    public func clearSelection() {
        selectedKinds.removeAll()
    }

    /// Authenticates via Touch ID / macOS password, prunes selected Docker categories sequentially, and refreshes usage.
    public func pruneSelected() async {
        guard !isBusy, !selectedKinds.isEmpty else { return }
        guard isDockerAvailable else {
            errorMessage = "Docker non disponibile. Avvia il demone Docker e riprova."
            return
        }

        errorMessage = nil
        lastReport = nil
        isAuthenticating = true
        let authorized = await authenticator.authenticate(
            reason: "Conferma la pulizia delle risorse Docker inutilizzate con MacSweep."
        )
        isAuthenticating = false

        guard authorized else {
            errorMessage = "Autenticazione annullata. Nessuna risorsa Docker è stata rimossa."
            return
        }

        let orderedSelection = DockerResourceKind.allCases.filter { selectedKinds.contains($0) }
        isPruning = true
        var results: [DockerPruneItemResult] = []
        results.reserveCapacity(orderedSelection.count)

        for kind in orderedSelection {
            activePruneKind = kind
            let outcome = await provider.prune(kind: kind)
            results.append(outcome)
        }

        activePruneKind = nil
        isPruning = false
        lastReport = DockerPruneReport(results: results, completedAt: Date())

        isLoading = true
        snapshot = await provider.inspectDiskUsage()
        isLoading = false
    }
}
