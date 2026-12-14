import SwiftUI

private typealias DuplicateViewState = SwiftUI.State

/// Expert-mode tab view for scanning user folders for byte-identical duplicate files and safely trashing copies.
@MainActor
public struct DuplicateScannerView: View {
    private let store: DuplicateScanStore
    private let workspaceActions: any WorkspaceActionsProvider

    /// Creates the duplicate scanner view bound to `store` and `workspaceActions`.
    public init(store: DuplicateScanStore, workspaceActions: any WorkspaceActionsProvider) {
        self.store = store
        self.workspaceActions = workspaceActions
    }

    public var body: some View {
        VStack(spacing: 0) {
            topControlBar

            Divider()

            folderFilterBar

            Divider()

            BannerArea {
                bannersContent
            }

            mainContent

            if !store.groups.isEmpty {
                Divider()
                footerBar
            }
        }
    }

    /// Renders summary stats, minimum file size segmented picker, and Scan / Cancel control.
    private var topControlBar: some View {
        let minSizeBinding = Binding(
            get: { store.selectedMinSize },
            set: { store.selectedMinSize = $0 }
        )

        return AdaptiveRow {
            HStack(spacing: 12) {
                Image(systemName: "doc.on.doc.fill")
                    .font(.title3)
                    .foregroundStyle(MacSweepPalette.accent)

                VStack(alignment: .leading, spacing: 2) {
                    Text(topSummaryTitle)
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .monospacedDigit()
                    Text(L10n.tr("duplicates.top.subtitle"))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        } trailing: {
            HStack(spacing: 10) {
                Picker(L10n.tr("duplicates.minSize.label"), selection: minSizeBinding) {
                    ForEach(DuplicateMinSizePreset.allCases) { preset in
                        Text(preset.label).tag(preset)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 210)
                .disabled(store.isBusy)

                if store.phase == .scanning {
                    Button(L10n.tr("common.cancel")) {
                        Task { @MainActor in
                            await store.cancelScan()
                        }
                    }
                    .buttonStyle(MacSweepButtonStyle(.secondary))
                } else {
                    Button {
                        Task { @MainActor in
                            await store.startScan()
                        }
                    } label: {
                        Label(L10n.tr("duplicates.scan"), systemImage: "magnifyingglass")
                    }
                    .buttonStyle(MacSweepButtonStyle(store.groups.isEmpty ? .primary : .secondary))
                    .disabled(store.isBusy)
                }
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(.quaternary.opacity(0.22))
    }

    /// Formats the top summary headline based on current duplicate groups.
    private var topSummaryTitle: String {
        if store.groups.isEmpty {
            return L10n.tr("duplicates.top.ready")
        }
        return L10n.tr(
            "duplicates.summary", "\(store.groups.count)",
            "\(MacSweepFormatters.fileBytes(store.totalReclaimableBytes))")
    }

    /// Renders toggleable user folder chips scoped to the safe home-relative scan roots.
    private var folderFilterBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                Text(L10n.tr("duplicates.folders.label"))
                    .font(.caption)
                    .foregroundStyle(.secondary)

                ForEach(DuplicateScanStore.availableRoots, id: \.self) { root in
                    let isSelected = store.selectedRoots.contains(root)
                    Button {
                        store.toggleRoot(root)
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                .font(.caption2)
                            Text(MacSweepFormatters.duplicateFolderLabel(root))
                        }
                    }
                    .buttonStyle(MacSweepButtonStyle(isSelected ? .primary : .secondary, compact: true))
                    .disabled(store.isBusy)
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 9)
        }
    }

    /// Renders error, cleanup report, permission-denied, and all-copies-selected warning banners.
    @ViewBuilder
    private var bannersContent: some View {
        if let errorMessage = store.errorMessage {
            statusBanner(
                symbol: "xmark.octagon.fill",
                color: .red,
                message: errorMessage,
                background: Color.red.opacity(0.10)
            )
        }

        if let report = store.lastCleanReport {
            cleanReportBanner(report)
        }

        if store.permissionDeniedCount > 0 {
            statusBanner(
                symbol: "lock.shield",
                color: .secondary,
                message: L10n.tr("duplicates.banner.permissionDenied", "\(store.permissionDeniedCount)"),
                background: Color.secondary.opacity(0.10)
            )
        }

        if !store.groupsWithAllFilesSelected.isEmpty {
            statusBanner(
                symbol: "exclamationmark.triangle.fill",
                color: MacSweepPalette.amberWarning,
                message: L10n.tr("duplicates.banner.allSelected", "\(store.groupsWithAllFilesSelected.count)"),
                background: MacSweepPalette.amberWarning.opacity(0.14)
            )
        }
    }

    /// Renders a single-line status or warning banner.
    private func statusBanner(symbol: String, color: Color, message: String, background: Color) -> some View {
        HStack(spacing: 10) {
            Image(systemName: symbol)
                .foregroundStyle(color)
            Text(message)
                .font(.caption)
                .textSelection(.enabled)
            Spacer()
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 9)
        .background(background)
    }

    /// Renders a post-cleanup summary banner showing reclaimed bytes and moved item counts.
    private func cleanReportBanner(_ report: CleanReport) -> some View {
        HStack(spacing: 10) {
            Image(systemName: report.failedCount == 0 ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(report.failedCount == 0 ? .green : .orange)
                .font(.title3)

            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.tr("clean.completedFreed", "\(MacSweepFormatters.fileBytes(report.bytesFreed))"))
                    .font(.subheadline)
                    .fontWeight(.semibold)
                Text(
                    report.failedCount == 0
                        ? L10n.tr("clean.succeeded", "\(report.succeededCount)")
                        : L10n.tr("clean.succeededFailed", "\(report.succeededCount)", "\(report.failedCount)")
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            Spacer()
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .background(Color.green.opacity(0.10))
    }

    /// Routes the main canvas between idle, scanning, empty results, and duplicate group cards.
    @ViewBuilder
    private var mainContent: some View {
        switch store.phase {
        case .idle:
            idleEmptyState
        case .scanning:
            scanningState
        case .cleaning:
            cleaningState
        case .scanned, .cleaned:
            if store.groups.isEmpty {
                noDuplicatesState
            } else {
                groupsList
            }
        case .error:
            if store.groups.isEmpty {
                errorEmptyState
            } else {
                groupsList
            }
        }
    }

    /// Renders the initial idle call-to-action explaining how duplicate scanning works.
    private var idleEmptyState: some View {
        VStack(spacing: 14) {
            Spacer()
            ContentUnavailableView(
                L10n.tr("duplicates.empty.idle.title"),
                systemImage: "doc.on.doc",
                description: Text(L10n.tr("duplicates.empty.idle.body"))
            )
            Button {
                Task { @MainActor in
                    await store.startScan()
                }
            } label: {
                Label(L10n.tr("duplicates.empty.scanCta"), systemImage: "magnifyingglass")
            }
            .buttonStyle(MacSweepButtonStyle(.primary))
            .disabled(store.isBusy)
            Spacer()
        }
        .padding(24)
    }

    /// Renders live scan progress including localized stage and file counter.
    private var scanningState: some View {
        VStack(spacing: 14) {
            Spacer()
            ProgressView()
                .controlSize(.large)
            Text(MacSweepFormatters.duplicatePhaseLabel(store.progressPhase))
                .font(.headline)
            Text(L10n.tr("duplicates.scanning.files", "\(store.filesScanned)"))
                .font(.callout)
                .foregroundStyle(.secondary)
                .monospacedDigit()
            Button(L10n.tr("common.cancel")) {
                Task { @MainActor in
                    await store.cancelScan()
                }
            }
            .buttonStyle(MacSweepButtonStyle(.secondary))
            Spacer()
        }
        .padding(24)
    }

    /// Renders progress feedback while moving selected duplicate copies to Trash.
    private var cleaningState: some View {
        VStack(spacing: 14) {
            Spacer()
            ProgressView()
                .controlSize(.large)
            Text(L10n.tr("main.progress.cleaning"))
                .font(.headline)
            Spacer()
        }
        .padding(24)
    }

    /// Renders the empty state when a completed scan or cleanup leaves zero duplicate groups.
    private var noDuplicatesState: some View {
        VStack(spacing: 14) {
            Spacer()
            ContentUnavailableView(
                L10n.tr("duplicates.empty.none.title"),
                systemImage: "checkmark.circle",
                description: Text(L10n.tr("duplicates.empty.none.body"))
            )
            Spacer()
        }
        .padding(24)
    }

    /// Renders the fallback error state with a retry button when no previous groups are present.
    private var errorEmptyState: some View {
        VStack(spacing: 14) {
            Spacer()
            ContentUnavailableView(
                L10n.tr("simple.error.title"),
                systemImage: "exclamationmark.triangle",
                description: Text(store.errorMessage ?? L10n.tr("scan.error.failed"))
            )
            Button {
                Task { @MainActor in
                    await store.startScan()
                }
            } label: {
                Label(L10n.tr("common.retry"), systemImage: "arrow.clockwise")
            }
            .buttonStyle(MacSweepButtonStyle(.primary))
            Spacer()
        }
        .padding(24)
    }

    /// Renders the scrollable stack of duplicate group cards.
    private var groupsList: some View {
        ScrollView {
            LazyVStack(spacing: 12) {
                ForEach(store.groups) { group in
                    duplicateGroupCard(group)
                }
            }
            .padding(18)
        }
    }

    /// Renders a card displaying one SHA-256 duplicate group and its selectable file entries.
    private func duplicateGroupCard(_ group: DuplicateGroup) -> some View {
        let allSelected = store.groupsWithAllFilesSelected.contains(group.id)

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "doc.on.doc")
                    .foregroundStyle(allSelected ? MacSweepPalette.amberWarning : MacSweepPalette.accent)

                Text(MacSweepFormatters.fileBytes(group.fileSizeBytes))
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .monospacedDigit()

                Text(L10n.tr("duplicates.group.copies", "\(group.files.count)"))
                    .font(.caption)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(MacSweepPalette.pillFill, in: Capsule())
                    .foregroundStyle(.secondary)
                    .monospacedDigit()

                if allSelected {
                    Text(L10n.tr("duplicates.group.allSelectedBadge"))
                        .font(.caption2)
                        .fontWeight(.semibold)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(MacSweepPalette.amberWarning.opacity(0.18), in: Capsule())
                        .foregroundStyle(MacSweepPalette.amberWarning)
                }

                Spacer()

                Text(
                    L10n.tr(
                        "duplicates.group.reclaimable", "\(MacSweepFormatters.fileBytes(group.reclaimableBytes))")
                )
                .font(.caption)
                .fontWeight(.medium)
                .foregroundStyle(.secondary)
                .monospacedDigit()
            }
            .padding(12)

            Divider()

            LazyVStack(spacing: 0) {
                ForEach(group.files) { entry in
                    duplicateEntryRow(entry)
                    if entry.id != group.files.last?.id {
                        Divider()
                            .padding(.leading, 38)
                    }
                }
            }
        }
        .background(MacSweepPalette.cardFill, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(
                    allSelected ? MacSweepPalette.amberWarning.opacity(0.7) : Color.primary.opacity(0.08),
                    lineWidth: 1
                )
        )
    }

    /// Renders a single file row with selection checkbox, path/date details, keep/remove badge, and Finder reveal.
    private func duplicateEntryRow(_ entry: DuplicateFileEntry) -> some View {
        let isSelectedBinding = Binding(
            get: { store.selectedFileIDs.contains(entry.id) },
            set: { _ in store.toggleSelection(fileID: entry.id) }
        )
        let isKeep = entry.recommendation == .keep
        let badgeColor = isKeep ? MacSweepPalette.mintGood : MacSweepPalette.amberWarning

        return HStack(spacing: 10) {
            Toggle(isOn: isSelectedBinding) {
                EmptyView()
            }
            .toggleStyle(.checkbox)
            .labelsHidden()
            .disabled(store.isBusy)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(entry.displayName)
                        .font(.callout)
                        .fontWeight(.medium)
                        .lineLimit(1)

                    Text(isKeep ? L10n.tr("duplicates.badge.keep") : L10n.tr("duplicates.badge.remove"))
                        .font(.caption2)
                        .fontWeight(.semibold)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(badgeColor.opacity(0.16), in: Capsule())
                        .foregroundStyle(badgeColor)

                    Text(MacSweepFormatters.duplicateReasonLabel(entry.reasonCode))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                HStack(spacing: 8) {
                    Text(entry.parentFolder)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(entry.path)

                    if let epoch = entry.modifiedEpochS {
                        Text("• \(MacSweepFormatters.epochDate(epoch))")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
            }

            Spacer()

            Button {
                workspaceActions.revealInFinder(path: entry.path)
            } label: {
                Image(systemName: "folder")
                    .font(.caption)
            }
            .buttonStyle(.borderless)
            .help(L10n.tr("common.showInFinder"))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    /// Renders the bottom action bar with selected counts, selection presets, and Move to Trash button.
    private var footerBar: some View {
        let selectedCount = store.selectedFiles.count
        let selectedBytes = store.selectedBytes

        return AdaptiveRow {
            HStack(spacing: 10) {
                Button(L10n.tr("duplicates.footer.selectRecommended")) {
                    store.selectRecommended()
                }
                .buttonStyle(MacSweepButtonStyle(.secondary))
                .disabled(store.isBusy)

                Button(L10n.tr("duplicates.footer.deselectAll")) {
                    store.deselectAll()
                }
                .buttonStyle(MacSweepButtonStyle(.secondary))
                .disabled(store.isBusy || store.selectedFileIDs.isEmpty)
            }
        } trailing: {
            HStack(spacing: 12) {
                Text(
                    L10n.tr(
                        "duplicates.footer.selected", "\(selectedCount)",
                        "\(MacSweepFormatters.fileBytes(selectedBytes))")
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                .monospacedDigit()

                Button {
                    Task { @MainActor in
                        await store.cleanSelected()
                    }
                } label: {
                    Label(L10n.tr("duplicates.footer.moveToTrash"), systemImage: "trash")
                }
                .buttonStyle(MacSweepButtonStyle(.primary))
                .disabled(selectedCount == 0 || store.isBusy)
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }
}
