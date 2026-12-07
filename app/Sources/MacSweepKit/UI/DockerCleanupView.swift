import SwiftUI

private typealias DockerViewState = SwiftUI.State

/// Expert-mode tab view for inspecting and safely pruning unused Docker containers, images, caches, networks, and opt-in volumes.
@MainActor
public struct DockerCleanupView: View {
    private let dockerStore: DockerCleanupStore

    @DockerViewState private var showPruneConfirmation = false

    /// Creates the Docker cleanup view bound to `dockerStore`.
    public init(dockerStore: DockerCleanupStore) {
        self.dockerStore = dockerStore
    }

    public var body: some View {
        VStack(spacing: 0) {
            if let errorMessage = dockerStore.errorMessage {
                errorBanner(errorMessage)
            }

            if let report = dockerStore.lastReport {
                pruneReportBanner(report)
            }

            if let snapshot = dockerStore.snapshot {
                switch snapshot.availability {
                case .available(let binaryPath):
                    availableContent(snapshot: snapshot, binaryPath: binaryPath)
                case .cliNotInstalled:
                    unavailableState(
                        title: "Docker CLI non rilevata",
                        systemImage: "shippingbox.circle",
                        description:
                            "Installa Docker Desktop, OrbStack o Rancher Desktop per analizzare e pulire container, immagini e build cache da MacSweep."
                    )
                case .daemonNotRunning(let detail):
                    unavailableState(
                        title: "Demone Docker non attivo",
                        systemImage: "powerplug.portrait",
                        description:
                            "Avvia Docker Desktop o il tuo runtime Docker locale e premi Riprova.\n\nDettaglio: \(detail)"
                    )
                }
            } else {
                Spacer()
                ProgressView("Analisi risorse Docker...")
                    .controlSize(.regular)
                Spacer()
            }
        }
        .task {
            if dockerStore.snapshot == nil && !dockerStore.isBusy {
                await dockerStore.refresh()
            }
        }
        .sheet(isPresented: $showPruneConfirmation) {
            pruneConfirmationSheet
        }
    }

    /// Renders the top summary bar, scrollable Docker categories list, and bottom action footer.
    private func availableContent(snapshot: DockerDiskUsageSnapshot, binaryPath: String) -> some View {
        VStack(spacing: 0) {
            topSummaryBar(snapshot: snapshot, binaryPath: binaryPath)

            Divider()

            ScrollView {
                LazyVStack(spacing: 10) {
                    ForEach(snapshot.categories) { category in
                        categoryRow(category)
                    }
                }
                .padding(18)
            }

            Divider()

            footerBar
        }
    }

    /// Renders aggregate Docker storage totals, binary path caption, and refresh button.
    private func topSummaryBar(snapshot: DockerDiskUsageSnapshot, binaryPath: String) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "shippingbox.fill")
                .font(.title3)
                .foregroundStyle(MacSweepPalette.actionCyan)

            VStack(alignment: .leading, spacing: 2) {
                Text(
                    "Spazio occupato: \(MacSweepFormatters.fileBytes(snapshot.totalBytes)) • Recuperabili: \(MacSweepFormatters.fileBytes(snapshot.totalReclaimableBytes))"
                )
                .font(.subheadline)
                .fontWeight(.semibold)
                .monospacedDigit()
                Text("CLI: \(binaryPath)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button {
                Task { @MainActor in
                    await dockerStore.refresh()
                }
            } label: {
                Label("Aggiorna", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(dockerStore.isBusy)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(.quaternary.opacity(0.22))
    }

    /// Renders a selectable card for one Docker resource category with active/unused counts and reclaimable size.
    private func categoryRow(_ usage: DockerCategoryUsage) -> some View {
        let isSelectedBinding = Binding(
            get: { dockerStore.isSelected(usage.kind) },
            set: { dockerStore.setSelected(usage.kind, isSelected: $0) }
        )
        let isActiveStep = dockerStore.isPruning && dockerStore.activePruneKind == usage.kind

        return HStack(spacing: 12) {
            Toggle(isOn: isSelectedBinding) {
                EmptyView()
            }
            .toggleStyle(.checkbox)
            .labelsHidden()
            .disabled(dockerStore.isBusy)

            Image(systemName: usage.kind.symbol)
                .font(.title3)
                .foregroundStyle(
                    usage.kind.isPersistentDataRisk
                        ? MacSweepPalette.amberWarning
                        : MacSweepPalette.actionCyan
                )
                .frame(width: 24)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(usage.kind.title)
                        .font(.headline)

                    if usage.kind.isPersistentDataRisk {
                        Text("Dati persistenti")
                            .font(.caption2)
                            .fontWeight(.semibold)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(MacSweepPalette.amberWarning.opacity(0.16), in: Capsule())
                            .foregroundStyle(MacSweepPalette.amberWarning)
                    }

                    if isActiveStep {
                        ProgressView()
                            .controlSize(.mini)
                    }
                }

                Text(usage.kind.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Text(categoryCountSummary(usage))
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .monospacedDigit()
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 2) {
                Text(reclaimableLabel(for: usage))
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .monospacedDigit()
                if usage.totalBytes > 0 {
                    Text("su \(MacSweepFormatters.fileBytes(usage.totalBytes))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(
                    usage.kind.isPersistentDataRisk && dockerStore.isSelected(.unusedVolumes)
                        ? MacSweepPalette.amberWarning.opacity(0.6)
                        : Color.primary.opacity(0.08),
                    lineWidth: 1
                )
        )
    }

    /// Renders an informative empty/unavailable view when the Docker CLI is missing or the daemon is stopped.
    private func unavailableState(
        title: String,
        systemImage: String,
        description: String
    ) -> some View {
        VStack(spacing: 14) {
            Spacer()
            ContentUnavailableView(
                title,
                systemImage: systemImage,
                description: Text(description)
            )
            Button {
                Task { @MainActor in
                    await dockerStore.refresh()
                }
            } label: {
                Label("Riprova", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.borderedProminent)
            .disabled(dockerStore.isBusy)
            Spacer()
        }
        .padding(24)
    }

    /// Renders the bottom toolbar with preset selection helpers, selected byte totals, and the prune button.
    private var footerBar: some View {
        HStack(spacing: 12) {
            Button("Seleziona consigliati") {
                dockerStore.selectRecommended()
            }
            .buttonStyle(.bordered)
            .disabled(dockerStore.isBusy)

            Button("Deseleziona tutto") {
                dockerStore.clearSelection()
            }
            .buttonStyle(.bordered)
            .disabled(dockerStore.isBusy || dockerStore.selectedKinds.isEmpty)

            Spacer()

            if dockerStore.isPruning, let active = dockerStore.activePruneKind {
                HStack(spacing: 6) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Pulizia: \(active.title)...")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } else if dockerStore.selectedReclaimableBytes > 0 {
                Text("Selezionati: \(MacSweepFormatters.fileBytes(dockerStore.selectedReclaimableBytes))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }

            Button {
                showPruneConfirmation = true
            } label: {
                Label("Pulisci Docker", systemImage: "trash.fill")
            }
            .buttonStyle(.borderedProminent)
            .tint(dockerStore.hasSelectedVolumes ? .red : nil)
            .disabled(dockerStore.selectedKinds.isEmpty || dockerStore.isBusy)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    /// Renders an inline red error banner when authentication cancels or Docker execution fails.
    private func errorBanner(_ message: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "xmark.octagon.fill")
                .foregroundStyle(.red)
            Text(message)
                .font(.caption)
                .textSelection(.enabled)
            Spacer()
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 9)
        .background(Color.red.opacity(0.10))
    }

    /// Renders a post-prune summary banner reporting reclaimed bytes and expandable per-category errors.
    private func pruneReportBanner(_ report: DockerPruneReport) -> some View {
        let failed = report.results.filter { !$0.succeeded }

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Image(systemName: report.failedCount == 0 ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(report.failedCount == 0 ? .green : .orange)
                    .font(.title3)

                VStack(alignment: .leading, spacing: 2) {
                    Text("Pulizia Docker completata: \(MacSweepFormatters.fileBytes(report.reclaimedBytes)) recuperati")
                        .font(.subheadline)
                        .fontWeight(.semibold)
                    Text(
                        report.failedCount == 0
                            ? "\(report.succeededCount) categorie Docker elaborate con successo."
                            : "\(report.succeededCount) riuscite • \(report.failedCount) con errori."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }

                Spacer()
            }

            if !failed.isEmpty {
                DisclosureGroup("Dettagli errori (\(failed.count))") {
                    VStack(alignment: .leading, spacing: 3) {
                        ForEach(failed) { item in
                            Text("• \(item.kind.title): \(item.error ?? "Errore sconosciuto")")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.caption)
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .background(Color.green.opacity(0.10))
    }

    /// Builds the explicit confirmation sheet displayed before triggering Touch ID and Docker pruning.
    private var pruneConfirmationSheet: some View {
        let selected = DockerResourceKind.allCases.filter { dockerStore.selectedKinds.contains($0) }

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: dockerStore.hasSelectedVolumes ? "exclamationmark.triangle.fill" : "shippingbox.fill")
                    .font(.title2)
                    .foregroundStyle(dockerStore.hasSelectedVolumes ? .red : MacSweepPalette.actionCyan)
                Text("Conferma pulizia risorse Docker")
                    .font(.headline)
            }

            Text(
                "Verranno rimosse definitivamente le risorse Docker inutilizzate per \(selected.count) categorie selezionate:"
            )
            .font(.callout)
            .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 4) {
                ForEach(selected) { kind in
                    HStack(spacing: 6) {
                        Image(systemName: kind.symbol)
                            .foregroundStyle(kind.isPersistentDataRisk ? MacSweepPalette.amberWarning : .secondary)
                            .frame(width: 16)
                        Text(kind.title)
                            .font(.caption)
                            .fontWeight(.medium)
                    }
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            if dockerStore.hasSelectedVolumes {
                Text(
                    "Attenzione: hai selezionato i volumi inutilizzati. Eventuali dati persistenti non montati verranno eliminati irreversibilmente."
                )
                .font(.caption)
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
            }

            Text("Dopo la conferma, macOS richiederà l'autenticazione tramite Touch ID o password utente.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack {
                Spacer()
                Button("Annulla") {
                    showPruneConfirmation = false
                }
                .keyboardShortcut(.cancelAction)

                Button(dockerStore.hasSelectedVolumes ? "Pulisci inclusi volumi" : "Conferma e Pulisci") {
                    showPruneConfirmation = false
                    Task { @MainActor in
                        await dockerStore.pruneSelected()
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(dockerStore.hasSelectedVolumes ? .red : nil)
            }
        }
        .padding(20)
        .frame(width: 470)
    }

    /// Formats total and active object counts into a concise Italian summary caption.
    private func categoryCountSummary(_ usage: DockerCategoryUsage) -> String {
        switch usage.kind {
        case .unusedNetworks:
            return "\(usage.totalCount) reti personalizzate rilevate"
        case .buildCache:
            return "\(usage.totalCount) voci cache (\(usage.activeCount) attive)"
        default:
            return "\(usage.reclaimableCount) inutilizzati su \(usage.totalCount) totali (\(usage.activeCount) attivi)"
        }
    }

    /// Formats the reclaimable metric for `usage`, showing custom network count when bytes are unspecified.
    private func reclaimableLabel(for usage: DockerCategoryUsage) -> String {
        if usage.kind == .unusedNetworks && usage.reclaimableBytes == 0 {
            return "\(usage.totalCount) reti"
        }
        return MacSweepFormatters.fileBytes(usage.reclaimableBytes)
    }
}
