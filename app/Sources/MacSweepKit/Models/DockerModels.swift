import Foundation

/// Categories of unused Docker resources surfaced in MacSweep Expert mode.
public enum DockerResourceKind: String, CaseIterable, Identifiable, Sendable, Hashable {
    case stoppedContainers
    case unusedImages
    case buildCache
    case unusedNetworks
    case unusedVolumes

    public var id: Self { self }

    /// Localized Italian display title shown in the Docker cleanup list.
    public var title: String {
        switch self {
        case .stoppedContainers:
            return "Container inattivi"
        case .unusedImages:
            return "Immagini inutilizzate"
        case .buildCache:
            return "Build cache"
        case .unusedNetworks:
            return "Reti inutilizzate"
        case .unusedVolumes:
            return "Volumi inutilizzati"
        }
    }

    /// Localized Italian description explaining what gets removed when pruning this category.
    public var subtitle: String {
        switch self {
        case .stoppedContainers:
            return "Container arrestati o usciti che occupano spazio su disco."
        case .unusedImages:
            return "Immagini dangling e immagini non usate da alcun container esistente."
        case .buildCache:
            return "Cache dei layer di compilazione BuildKit non più necessaria."
        case .unusedNetworks:
            return "Reti bridge/overlay personalizzate non collegate ad alcun container."
        case .unusedVolumes:
            return "Volumi locali scollegati (attenzione: possono contenere dati persistenti di database o app)."
        }
    }

    /// SF Symbol representing this Docker resource category.
    public var symbol: String {
        switch self {
        case .stoppedContainers:
            return "shippingbox"
        case .unusedImages:
            return "square.stack.3d.up"
        case .buildCache:
            return "hammer.fill"
        case .unusedNetworks:
            return "network"
        case .unusedVolumes:
            return "externaldrive.badge.exclamationmark"
        }
    }

    /// Safe default selection state (opt-in only for volumes to protect persistent data).
    public var defaultSelected: Bool {
        switch self {
        case .unusedVolumes:
            return false
        case .stoppedContainers, .unusedImages, .buildCache, .unusedNetworks:
            return true
        }
    }

    /// Indicates whether pruning this resource category may delete persistent user or database data.
    public var isPersistentDataRisk: Bool {
        self == .unusedVolumes
    }
}

/// Availability status of the local Docker CLI and daemon.
public enum DockerAvailability: Sendable, Equatable {
    case available(binaryPath: String)
    case cliNotInstalled
    case daemonNotRunning(detail: String)
}

/// Aggregated space and object counts for a single Docker resource category.
public struct DockerCategoryUsage: Identifiable, Sendable, Equatable {
    public var id: DockerResourceKind { kind }
    public let kind: DockerResourceKind
    public let totalCount: Int
    public let activeCount: Int
    public let totalBytes: UInt64
    public let reclaimableBytes: UInt64

    /// Number of inactive or unused resources eligible for cleanup.
    public var reclaimableCount: Int {
        max(0, totalCount - activeCount)
    }

    /// Creates a Docker category usage summary.
    public init(
        kind: DockerResourceKind,
        totalCount: Int,
        activeCount: Int,
        totalBytes: UInt64,
        reclaimableBytes: UInt64
    ) {
        self.kind = kind
        self.totalCount = max(0, totalCount)
        self.activeCount = max(0, activeCount)
        self.totalBytes = totalBytes
        self.reclaimableBytes = reclaimableBytes
    }
}

/// Point-in-time snapshot of local Docker availability and disk usage across categories.
public struct DockerDiskUsageSnapshot: Sendable, Equatable {
    public let availability: DockerAvailability
    public let categories: [DockerCategoryUsage]
    public let fetchedAt: Date

    /// Creates a Docker disk usage snapshot.
    public init(
        availability: DockerAvailability,
        categories: [DockerCategoryUsage],
        fetchedAt: Date = Date()
    ) {
        self.availability = availability
        self.categories = categories
        self.fetchedAt = fetchedAt
    }

    /// Total disk space allocated across all reported Docker categories, saturating on overflow.
    public var totalBytes: UInt64 {
        categories.reduce(UInt64(0)) { acc, entry in
            let (sum, overflow) = acc.addingReportingOverflow(entry.totalBytes)
            return overflow ? UInt64.max : sum
        }
    }

    /// Total space reclaimable across all reported Docker categories, saturating on overflow.
    public var totalReclaimableBytes: UInt64 {
        categories.reduce(UInt64(0)) { acc, entry in
            let (sum, overflow) = acc.addingReportingOverflow(entry.reclaimableBytes)
            return overflow ? UInt64.max : sum
        }
    }

    /// Returns the usage record matching `kind`, if present in the snapshot.
    public func usage(for kind: DockerResourceKind) -> DockerCategoryUsage? {
        categories.first { $0.kind == kind }
    }
}

/// Result returned after pruning a single Docker resource category.
public struct DockerPruneItemResult: Identifiable, Sendable, Equatable {
    public var id: DockerResourceKind { kind }
    public let kind: DockerResourceKind
    public let succeeded: Bool
    public let reclaimedBytes: UInt64
    public let detail: String?
    public let error: String?

    /// Creates a prune outcome record for a Docker resource category.
    public init(
        kind: DockerResourceKind,
        succeeded: Bool,
        reclaimedBytes: UInt64,
        detail: String? = nil,
        error: String? = nil
    ) {
        self.kind = kind
        self.succeeded = succeeded
        self.reclaimedBytes = reclaimedBytes
        self.detail = detail
        self.error = error
    }
}

/// Consolidated summary after running a batch of Docker prune commands.
public struct DockerPruneReport: Sendable, Equatable {
    public let results: [DockerPruneItemResult]
    public let completedAt: Date

    /// Creates a consolidated Docker prune report.
    public init(results: [DockerPruneItemResult], completedAt: Date = Date()) {
        self.results = results
        self.completedAt = completedAt
    }

    /// Number of selected categories pruned without errors.
    public var succeededCount: Int {
        results.filter(\.succeeded).count
    }

    /// Number of selected categories that failed during pruning.
    public var failedCount: Int {
        results.filter { !$0.succeeded }.count
    }

    /// Total space reclaimed across all successful prune steps, saturating on overflow.
    public var reclaimedBytes: UInt64 {
        results.reduce(UInt64(0)) { acc, item in
            guard item.succeeded else { return acc }
            let (sum, overflow) = acc.addingReportingOverflow(item.reclaimedBytes)
            return overflow ? UInt64.max : sum
        }
    }
}
