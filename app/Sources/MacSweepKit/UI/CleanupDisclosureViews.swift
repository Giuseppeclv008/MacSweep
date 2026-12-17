import Foundation
import SwiftUI

/// Collapsible pre-clean preview listing selected categories, items, sizes, and deletion destination.
struct PreCleanPreviewDisclosure: View {
    let groups: [JunkCategoryGroup]
    let selectedCount: Int

    var body: some View {
        DisclosureGroup(L10n.tr("clean.preview.disclosure", "\(selectedCount)")) {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(groups) { group in
                        categorySection(group)
                    }
                }
                .padding(.top, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 180)
        }
        .font(.callout)
    }

    /// Renders a single category header and its selected items inside the preview list.
    @ViewBuilder
    private func categorySection(_ group: JunkCategoryGroup) -> some View {
        let groupBytes = group.items.reduce(0 as UInt64) { partial, item in
            let (sum, overflow) = partial.addingReportingOverflow(item.sizeBytes)
            return overflow ? UInt64.max : sum
        }
        let destinationKey =
            group.category == .userTrash ? "clean.destination.permanent" : "clean.destination.trash"

        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Image(systemName: MacSweepFormatters.junkCategorySymbol(group.category))
                    .foregroundStyle(group.category == .userTrash ? .red : MacSweepPalette.accent)
                Text(MacSweepFormatters.junkCategoryTitle(group.category))
                    .font(.caption)
                    .fontWeight(.semibold)
                Text(L10n.tr(destinationKey))
                    .font(.caption2)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(
                        Capsule()
                            .fill(
                                (group.category == .userTrash ? Color.red : Color.secondary).opacity(0.16)
                            )
                    )
                    .foregroundStyle(group.category == .userTrash ? .red : .secondary)
                Spacer()
                Text(MacSweepFormatters.fileBytes(groupBytes))
                    .font(.caption)
                    .fontWeight(.semibold)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }

            ForEach(group.items) { item in
                HStack(spacing: 8) {
                    Text(item.displayName)
                        .font(.caption2)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                    Text(MacSweepFormatters.fileBytes(item.sizeBytes))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
                .padding(.leading, 18)
            }
        }
    }
}

/// Real-time determinate cleanup progress showing current category, item, counts, and bytes freed.
struct CleanProgressDetailView: View {
    let progress: CleanProgress?
    var compact: Bool = false

    var body: some View {
        if let progress {
            VStack(alignment: compact ? .leading : .center, spacing: compact ? 4 : 8) {
                ProgressView(
                    value: Double(progress.processedItems),
                    total: Double(max(1, progress.totalItems))
                )
                .progressViewStyle(.linear)

                if let category = progress.currentCategory, let itemName = progress.currentItemName {
                    Text(
                        L10n.tr(
                            "clean.progress.activeItem",
                            "\(MacSweepFormatters.junkCategoryTitle(category))",
                            "\(itemName)"
                        )
                    )
                    .font(compact ? .caption : .callout)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                }

                if !compact, let path = progress.currentItemPath, !path.isEmpty {
                    Text(path)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Text(
                    L10n.tr(
                        "clean.progress.counts",
                        "\(progress.processedItems)",
                        "\(progress.totalItems)",
                        "\(MacSweepFormatters.fileBytes(progress.bytesFreedSoFar))"
                    )
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                .monospacedDigit()
            }
        } else if !compact {
            ProgressView()
                .controlSize(.regular)
        }
    }
}

/// Collapsible post-cleanup report listing moved/deleted, rejected, and failed items.
struct CleanResultsBreakdownDisclosure: View {
    let results: [CleanItemResult]

    var body: some View {
        DisclosureGroup(L10n.tr("clean.breakdown.title", "\(results.count)")) {
            ScrollView {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(Array(results.enumerated()), id: \.offset) { _, item in
                        resultRow(item)
                    }
                }
                .padding(.top, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 180)
        }
        .font(.caption)
    }

    /// Renders a single cleanup item outcome row with status icon, destination label, and size or error.
    @ViewBuilder
    private func resultRow(_ item: CleanItemResult) -> some View {
        let name = URL(fileURLWithPath: item.path).lastPathComponent
        let iconName: String =
            item.status == .succeeded || item.status == .dryRun
            ? "checkmark.circle.fill"
            : "exclamationmark.triangle.fill"
        let iconColor: Color =
            item.status == .succeeded || item.status == .dryRun ? .green : .orange

        HStack(alignment: .top, spacing: 8) {
            Image(systemName: iconName)
                .font(.caption)
                .foregroundStyle(iconColor)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 1) {
                Text(name.isEmpty ? item.path : name)
                    .font(.caption)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text("\(MacSweepFormatters.junkCategoryTitle(item.category)) • \(statusText(item))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer()

            if item.bytes > 0 {
                Text(MacSweepFormatters.fileBytes(item.bytes))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
        .textSelection(.enabled)
    }

    /// Builds a localized outcome description for `item`.
    private func statusText(_ item: CleanItemResult) -> String {
        switch item.status {
        case .succeeded:
            return item.category == .userTrash
                ? L10n.tr("clean.breakdown.deletedPermanently")
                : L10n.tr("clean.breakdown.movedToTrash")
        case .dryRun:
            return L10n.tr("clean.breakdown.movedToTrash")
        case .rejected:
            let detail = item.error ?? L10n.tr("clean.breakdown.rejected")
            return "\(L10n.tr("clean.breakdown.rejected")): \(detail)"
        case .failed:
            let detail = item.error ?? L10n.tr("clean.breakdown.failed")
            return "\(L10n.tr("clean.breakdown.failed")): \(detail)"
        }
    }
}
