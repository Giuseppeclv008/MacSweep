import Foundation

/// Abstracts inspection and pruning of local Docker resources so stores remain testable without a live daemon.
public protocol DockerCleanupProvider: Sendable {
    /// Inspects Docker CLI/daemon availability and current reclaimable disk usage across resource categories.
    func inspectDiskUsage() async -> DockerDiskUsageSnapshot

    /// Prunes a single unused Docker resource category and returns reclaimed space and status.
    func prune(kind: DockerResourceKind) async -> DockerPruneItemResult
}
