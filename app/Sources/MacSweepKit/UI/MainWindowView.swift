import AppKit
import SwiftUI

// CommandLineTools MacOSX27.2.sdk declares `@State` as a macro backed by `SwiftUIMacros`
// without bundling `libSwiftUIMacros.dylib`; aliasing `SwiftUI.State` resolves to the
// underlying `@propertyWrapper struct State` so builds succeed across all SDKs.
private typealias ViewState = SwiftUI.State

/// Primary segmented tab in `MainWindowView`.
public enum MainWindowTab: String, CaseIterable, Identifiable, Sendable {
    case junk
    case duplicates
    case security
    case temperatures
    case docker

    public var id: Self { self }

    var title: String {
        switch self {
        case .junk:
            return L10n.tr("tab.junk")
        case .duplicates:
            return L10n.tr("tab.duplicates")
        case .security:
            return L10n.tr("tab.security")
        case .temperatures:
            return L10n.tr("tab.temperatures")
        case .docker:
            return "Docker"
        }
    }

    var systemImage: String {
        switch self {
        case .junk:
            return "sparkles"
        case .duplicates:
            return "doc.on.doc"
        case .security:
            return "checkmark.shield"
        case .temperatures:
            return "thermometer.medium"
        case .docker:
            return "shippingbox"
        }
    }
}

/// Primary Smart Scan, Junk Cleanup, and Security Audit window.
@MainActor
public struct MainWindowView: View {
    private let smartScanStore: SmartScanStore
    private let workspaceActions: any WorkspaceActionsProvider
    private let settingsStore: AppSettingsStore
    private let telemetryStore: TelemetryStore?
    private let dockerStore: DockerCleanupStore?
    private let duplicateStore: DuplicateScanStore?
    private let updateStore: AppUpdateStore?
    private let onWindowAppear: @MainActor @Sendable () -> Void
    private let onWindowDisappear: @MainActor @Sendable () -> Void
    private let onOpenLog: (@MainActor @Sendable (String) -> Void)?
    private let onCopyText: @MainActor @Sendable (String) -> Void

    @ViewState private var selectedTab: MainWindowTab = .junk
    @ViewState private var selectedSeverityFilter: Severity?
    @ViewState private var expandedCategories: Set<JunkCategory> = Set(JunkCategory.allCases)
    @ViewState private var showPermanentTrashSheet = false
    @ViewState private var showSettingsSheet = false
    @ViewState private var pendingDisableFinding: SecurityFinding?
    @ViewState private var copiedFeedbackID: String?

    public init(
        smartScanStore: SmartScanStore,
        workspaceActions: any WorkspaceActionsProvider,
        settingsStore: AppSettingsStore = AppSettingsStore(),
        telemetryStore: TelemetryStore? = nil,
        dockerStore: DockerCleanupStore? = nil,
        duplicateStore: DuplicateScanStore? = nil,
        updateStore: AppUpdateStore? = nil,
        initialTab: MainWindowTab = .junk,
        onWindowAppear: @escaping @MainActor @Sendable () -> Void = {
            NSApp.setActivationPolicy(.regular)
            NSApp.activate()
        },
        onWindowDisappear: @escaping @MainActor @Sendable () -> Void = {},
        onOpenLog: (@MainActor @Sendable (String) -> Void)? = nil,
        onCopyText: @escaping @MainActor @Sendable (String) -> Void = { text in
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        }
    ) {
        self.smartScanStore = smartScanStore
        self.workspaceActions = workspaceActions
        self.settingsStore = settingsStore
        self.telemetryStore = telemetryStore
        self.dockerStore = dockerStore
        self.duplicateStore = duplicateStore
        self.updateStore = updateStore
        self._selectedTab = ViewState(initialValue: initialTab)
        self.onWindowAppear = onWindowAppear
        self.onWindowDisappear = onWindowDisappear
        self.onOpenLog = onOpenLog
        self.onCopyText = onCopyText
    }

    private var isBusy: Bool {
        smartScanStore.phase == .scanning || smartScanStore.phase == .cleaning
    }

    public var body: some View {
        VStack(spacing: 0) {
            if settingsStore.isExpert {
                expertModeContent
            } else {
                simpleHeaderBar
                BannerArea {
                    statusBanners
                }
                // Scroll rather than clip the actions when banners leave too little room.
                GeometryReader { geometry in
                    ScrollView {
                        simpleModeContent
                            .frame(minHeight: geometry.size.height)
                    }
                }
            }
        }
        .background(MacSweepPalette.backdropGradient)
        // Unstyled buttons would otherwise use the system style, whose label can be unreadable.
        .buttonStyle(.macSweepSecondary)
        .tint(MacSweepPalette.accent)
        .preferredColorScheme(.dark)
        // Rebuild the content when the language changes; selection state lives on this view.
        .id(settingsStore.language)
        .environment(\.locale, L10n.locale)
        .frame(minWidth: 780, minHeight: 560)
        .onAppear {
            onWindowAppear()
        }
        .onDisappear {
            onWindowDisappear()
        }
        .task {
            await smartScanStore.refreshFDAStatus()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { @MainActor in
                await smartScanStore.refreshFDAStatus()
            }
        }
        .sheet(isPresented: $showPermanentTrashSheet) {
            permanentTrashConfirmationSheet
                .buttonStyle(.macSweepSecondary)
        }
        .sheet(isPresented: $showSettingsSheet) {
            SettingsSheetView(
                settingsStore: settingsStore,
                smartScanStore: smartScanStore,
                telemetryStore: telemetryStore,
                updateStore: updateStore,
                workspaceActions: workspaceActions,
                onClose: {
                    showSettingsSheet = false
                }
            )
            .id(settingsStore.language)
            .environment(\.locale, L10n.locale)
        }
        .sheet(item: $pendingDisableFinding) { finding in
            disableAgentConfirmationSheet(for: finding)
                .buttonStyle(.macSweepSecondary)
        }
    }

    // MARK: - Header & Banners

    /// Title, mode switch and Settings; Simple mode keeps its actions in the content.
    private var simpleHeaderBar: some View {
        HStack(spacing: 14) {
            MacSweepBrandIcon(size: 30)

            VStack(alignment: .leading, spacing: 2) {
                Text("MacSweep")
                    .font(.title3)
                    .fontWeight(.semibold)
                Text(L10n.tr("main.header.simple"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            UIModeSwitch(settingsStore: settingsStore)
                .frame(width: 180)

            Button {
                showSettingsSheet = true
            } label: {
                Image(systemName: "gearshape")
            }
            .help(L10n.tr("settings.title"))
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    /// Update, permission, error, warning and progress banners shared by both modes.
    @ViewBuilder
    private var statusBanners: some View {
        if let updateStore, updateStore.shouldShowBanner {
            UpdateBannerView(updateStore: updateStore, style: .window)
        }

        if !smartScanStore.fdaGranted {
            fdaBanner
        }

        if let errorMessage = smartScanStore.errorMessage {
            errorBanner(errorMessage)
        }

        if !smartScanStore.warnings.isEmpty {
            warningsBanner(smartScanStore.warnings)
        }

        if smartScanStore.phase == .scanning || smartScanStore.phase == .cleaning {
            liveProgressBanner
        }
    }

    // MARK: - Modalità Esperto

    private var expertModeContent: some View {
        let hasResults = !smartScanStore.junkGroups.isEmpty || !smartScanStore.securityFindings.isEmpty
        let scansHere = selectedTab == .junk || selectedTab == .security
        // The scan is the main action only until there are results to act on.
        let scanStyle: MacSweepButtonStyle.Kind? = scansHere ? (hasResults ? .secondary : .primary) : nil

        return ExpertModeView(
            selectedTab: $selectedTab,
            settingsStore: settingsStore,
            tabLabel: tabLabel(for:),
            summary: sectionSummary,
            protectedSkipped: smartScanStore.permissionDeniedCount > 0
                ? L10n.tr("main.header.protectedSkipped", "\(smartScanStore.permissionDeniedCount)") : nil,
            scanStyle: scanStyle,
            isBusy: isBusy,
            onScan: {
                Task { @MainActor in
                    await smartScanStore.startSmartScan()
                }
            },
            onOpenSettings: {
                showSettingsSheet = true
            }
        ) {
            statusBanners

            if let cleanReport = smartScanStore.cleanReport {
                summaryBanner(cleanReport)
            } else if let disableReport = smartScanStore.lastDisableReport {
                disableSummaryBanner(disableReport)
            }

            let highCount = smartScanStore.securityFindings.filter { $0.severity == .high }.count
            if highCount > 0 && selectedTab == .junk {
                highSecurityAlertStrip(count: highCount)
            }
        } content: {
            switch selectedTab {
            case .junk:
                junkTabContent
            case .duplicates:
                if let duplicateStore {
                    DuplicateScannerView(store: duplicateStore, workspaceActions: workspaceActions)
                } else {
                    ContentUnavailableView(
                        L10n.tr("main.duplicates.unavailable.title"),
                        systemImage: "doc.on.doc",
                        description: Text(L10n.tr("main.duplicates.unavailable.body"))
                    )
                }
            case .security:
                securityTabContent
            case .temperatures:
                if let telemetryStore {
                    ThermalSensorsView(telemetryStore: telemetryStore)
                } else {
                    ContentUnavailableView(
                        L10n.tr("main.thermal.unavailable.title"),
                        systemImage: "thermometer.slash",
                        description: Text(L10n.tr("main.thermal.unavailable.body"))
                    )
                }
            case .docker:
                if let dockerStore {
                    DockerCleanupView(dockerStore: dockerStore)
                } else {
                    ContentUnavailableView(
                        L10n.tr("main.docker.unavailable.title"),
                        systemImage: "shippingbox",
                        description: Text(L10n.tr("main.docker.unavailable.body"))
                    )
                }
            }
        }
    }

    // MARK: - Modalità Semplice

    private var simpleModeContent: some View {
        ZStack {
            MacSweepPalette.backdropGradient
                .opacity(0.42)
                .ignoresSafeArea()

            VStack(spacing: 24) {
                Spacer(minLength: 10)

                switch smartScanStore.phase {
                case .idle:
                    simpleIdleCard
                case .scanning, .cleaning:
                    simpleProgressCard
                case .review:
                    simpleReviewCard
                case .summary:
                    simpleSummaryCard
                case .error:
                    simpleErrorCard
                }

                Spacer(minLength: 10)
            }
            .padding(28)
        }
    }

    private var simpleIdleCard: some View {
        VStack(spacing: 18) {
            MacSweepBrandIcon(size: 84)

            VStack(spacing: 8) {
                Text(L10n.tr("simple.idle.title"))
                    .font(.title2)
                    .fontWeight(.bold)

                Text(
                    L10n.tr("simple.idle.body")
                )
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 520)
            }

            Button {
                Task { @MainActor in
                    await smartScanStore.startSmartScan()
                }
            } label: {
                Label(L10n.tr("simple.idle.scan"), systemImage: "sparkles")
                    .font(.headline)
                    .padding(.horizontal, 18)
                    .padding(.vertical, 8)
            }
            .buttonStyle(MacSweepButtonStyle(.primary))
        }
    }

    private var simpleProgressCard: some View {
        VStack(spacing: 16) {
            if smartScanStore.phase == .cleaning {
                Image(systemName: "sparkles")
                    .font(.system(size: 30))
                    .foregroundStyle(MacSweepPalette.accent)

                Text(L10n.tr("simple.progress.cleaning"))
                    .font(.title3)
                    .fontWeight(.semibold)

                CleanProgressDetailView(progress: smartScanStore.cleanProgress, compact: false)
            } else {
                ProgressView()
                    .controlSize(.large)

                Text(L10n.tr("simple.progress.scanning"))
                    .font(.title3)
                    .fontWeight(.semibold)

                Text(
                    L10n.tr(
                        "simple.progress.counts", "\(smartScanStore.itemsScanned)",
                        "\(MacSweepFormatters.fileBytes(smartScanStore.bytesFound))")
                )
                .font(.callout)
                .foregroundStyle(.secondary)
                .monospacedDigit()

                Button(L10n.tr("common.cancel")) {
                    Task { @MainActor in
                        await smartScanStore.cancelSmartScan()
                    }
                }
                .buttonStyle(MacSweepButtonStyle(.secondary))
            }
        }
        .padding(28)
        .frame(maxWidth: 480)
        .background(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .fill(MacSweepPalette.cardFill)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(MacSweepPalette.cardStroke, lineWidth: 1)
        )
    }

    private var simpleReviewCard: some View {
        let selectedBytes = smartScanStore.selectedBytes
        let selectedCount = smartScanStore.selectedTargets.count
        let highCount = smartScanStore.securityFindings.filter { $0.severity == .high }.count

        return VStack(spacing: 20) {
            VStack(spacing: 6) {
                Text(L10n.tr("scan.completed"))
                    .font(.title2)
                    .fontWeight(.bold)
                Text(L10n.tr("simple.review.subtitle"))
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 14) {
                simpleSummaryStatCard(
                    title: L10n.tr("simple.review.space"),
                    value: MacSweepFormatters.fileBytes(selectedBytes),
                    subtitle: L10n.tr("simple.review.selected", "\(selectedCount)"),
                    symbol: "trash.slash.fill",
                    accent: MacSweepPalette.accent
                )

                simpleSummaryStatCard(
                    title: L10n.tr("simple.review.security"),
                    value: highCount > 0
                        ? L10n.tr("simple.review.warnings", "\(highCount)") : L10n.tr("simple.review.allSafe"),
                    subtitle: highCount > 0
                        ? L10n.tr("simple.review.suspicious")
                        : L10n.tr("simple.review.checks", "\(smartScanStore.securityFindings.count)"),
                    symbol: highCount > 0 ? "exclamationmark.triangle.fill" : "checkmark.shield.fill",
                    accent: highCount > 0 ? MacSweepPalette.amberWarning : MacSweepPalette.mintGood
                )

                simpleSummaryStatCard(
                    title: L10n.tr("simple.review.protection"),
                    value: smartScanStore.hasSelectedUserTrash
                        ? L10n.tr("simple.review.trashAndConfirm") : L10n.tr("simple.review.inTrash"),
                    subtitle: L10n.tr("simple.review.needsAuth"),
                    symbol: "lock.fill",
                    accent: MacSweepPalette.accent
                )
            }
            .frame(maxWidth: 740)

            if selectedCount > 0 {
                PreCleanPreviewDisclosure(
                    groups: smartScanStore.selectedJunkGroups,
                    selectedCount: selectedCount
                )
                .padding(14)
                .frame(maxWidth: 740)
                .background(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(MacSweepPalette.cardFill)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(MacSweepPalette.cardStroke, lineWidth: 1)
                )
            }

            HStack(spacing: 14) {
                Button {
                    if smartScanStore.hasSelectedUserTrash {
                        showPermanentTrashSheet = true
                    } else {
                        Task { @MainActor in
                            await smartScanStore.executeClean(confirmPermanentTrash: false)
                        }
                    }
                } label: {
                    Label(
                        L10n.tr("simple.review.clean", "\(MacSweepFormatters.fileBytes(selectedBytes))"),
                        systemImage: "sparkles"
                    )
                    .font(.headline)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 6)
                }
                .buttonStyle(MacSweepButtonStyle(.primary))
                .disabled(selectedCount == 0 || isBusy)

                Button(L10n.tr("simple.summary.newScan")) {
                    Task { @MainActor in
                        await smartScanStore.startSmartScan()
                    }
                }
                .disabled(isBusy)
            }

            Button(L10n.tr("simple.review.details")) {
                settingsStore.mode = .expert
            }
            .buttonStyle(.plain)
            .foregroundStyle(MacSweepPalette.accent)
        }
    }

    private var simpleSummaryCard: some View {
        let report = smartScanStore.cleanReport
        let freed = report?.bytesFreed ?? 0
        let count = report?.succeededCount ?? 0

        return VStack(spacing: 16) {
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 52))
                .foregroundStyle(MacSweepPalette.mintGood)

            Text(L10n.tr("clean.completedFreed", "\(MacSweepFormatters.fileBytes(freed))"))
                .font(.title2)
                .fontWeight(.bold)

            Text(L10n.tr("simple.summary.moved", "\(count)"))
                .font(.callout)
                .foregroundStyle(.secondary)

            if let report, !report.results.isEmpty {
                CleanResultsBreakdownDisclosure(results: report.results)
            }

            HStack(spacing: 12) {
                Button(L10n.tr("simple.summary.newScan")) {
                    Task { @MainActor in
                        await smartScanStore.startSmartScan()
                    }
                }
                .buttonStyle(MacSweepButtonStyle(.primary))

                Button(L10n.tr("simple.summary.expert")) {
                    settingsStore.mode = .expert
                }
                .buttonStyle(MacSweepButtonStyle(.secondary))
            }

            if let logPath = report?.logPath, !logPath.isEmpty {
                Button {
                    openLogFile(logPath)
                } label: {
                    Label(L10n.tr("clean.openLog"), systemImage: "doc.text.magnifyingglass")
                }
                .buttonStyle(.link)
                .font(.caption)
            }
        }
        .padding(28)
        .frame(maxWidth: 560)
        .background(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .fill(MacSweepPalette.cardFill)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(MacSweepPalette.cardStroke, lineWidth: 1)
        )
    }

    private var simpleErrorCard: some View {
        VStack(spacing: 14) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 42))
                .foregroundStyle(MacSweepPalette.amberWarning)
            Text(L10n.tr("simple.error.title"))
                .font(.title3)
                .fontWeight(.semibold)
            if let message = smartScanStore.errorMessage {
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 440)
            }
            Button(L10n.tr("simple.error.retry")) {
                Task { @MainActor in
                    await smartScanStore.startSmartScan()
                }
            }
            .buttonStyle(MacSweepButtonStyle(.primary))
        }
    }

    /// Renders a summary metric card used in Simple mode's post-scan overview.
    private func simpleSummaryStatCard(
        title: String,
        value: String,
        subtitle: String,
        symbol: String,
        accent: Color
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: symbol)
                    .font(.title3)
                    .foregroundStyle(accent)
                Text(title)
                    .font(.subheadline)
                    .fontWeight(.semibold)
            }

            Text(value)
                .font(.title2)
                .fontWeight(.bold)
                .monospacedDigit()

            Text(subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: 120, alignment: .topLeading)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(MacSweepPalette.cardFill)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(MacSweepPalette.cardStroke, lineWidth: 1)
        )
    }

    private var fdaBanner: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.shield.fill")
                .foregroundStyle(.orange)
                .font(.title3)

            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.tr("main.fda.title"))
                    .font(.subheadline)
                    .fontWeight(.semibold)
                Text(
                    L10n.tr("main.fda.body")
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            Spacer()

            Button(L10n.tr("main.fda.open")) {
                workspaceActions.openFullDiskAccessSettings()
            }
            .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .background(Color.orange.opacity(0.12))
    }

    /// Displays a red inline banner describing a scan or cleanup error.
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

    /// Displays a collapsible list of non-fatal warnings collected during scanning.
    private func warningsBanner(_ warnings: [String]) -> some View {
        DisclosureGroup {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(Array(warnings.enumerated()), id: \.offset) { _, warning in
                    Text("• \(warning)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 4)
        } label: {
            Label(
                L10n.tr("main.warnings.count", "\(warnings.count)"),
                systemImage: "info.circle.fill"
            )
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 8)
        .background(Color.yellow.opacity(0.08))
    }

    private var liveProgressBanner: some View {
        HStack(spacing: 12) {
            ProgressView()
                .controlSize(.small)

            VStack(alignment: .leading, spacing: 4) {
                Text(
                    smartScanStore.phase == .cleaning
                        ? L10n.tr("main.progress.cleaning")
                        : MacSweepFormatters.scanPhaseLabel(smartScanStore.progressPhase)
                )
                .font(.subheadline)
                .fontWeight(.medium)

                if smartScanStore.phase == .cleaning {
                    CleanProgressDetailView(progress: smartScanStore.cleanProgress, compact: true)
                } else if smartScanStore.phase == .scanning {
                    Text(
                        L10n.tr(
                            "main.progress.counts", "\(smartScanStore.itemsScanned)",
                            "\(MacSweepFormatters.fileBytes(smartScanStore.bytesFound))")
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                }
            }

            Spacer()

            if smartScanStore.phase == .scanning {
                Button(L10n.tr("common.cancel")) {
                    Task { @MainActor in
                        await smartScanStore.cancelSmartScan()
                    }
                }
                .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .background(.quaternary.opacity(0.45))
    }

    /// Summarizes freed disk space, item counts, per-item breakdown, and log link after a cleanup run.
    private func summaryBanner(_ report: CleanReport) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 12) {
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

                if !report.logPath.isEmpty {
                    Button {
                        openLogFile(report.logPath)
                    } label: {
                        Label(L10n.tr("clean.openLog"), systemImage: "doc.text.magnifyingglass")
                    }
                    .buttonStyle(.link)
                }
            }

            if !report.results.isEmpty {
                CleanResultsBreakdownDisclosure(results: report.results)
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .background(Color.green.opacity(0.10))
    }

    /// Summarizes launchctl bootout and trash status after disabling a user LaunchAgent.
    private func disableSummaryBanner(_ report: DisableAgentReport) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "checkmark.shield.fill")
                .foregroundStyle(.green)

            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.tr("main.disable.done", "\(URL(fileURLWithPath: report.plistPath).lastPathComponent)"))
                    .font(.caption)
                    .fontWeight(.semibold)
                Text(
                    L10n.tr(
                        "main.disable.result",
                        "\(report.bootedOut ? L10n.tr("main.disable.executed") : L10n.tr("main.disable.notActive"))",
                        "\(report.movedToTrash ? L10n.tr("common.yes") : L10n.tr("common.no"))")
                )
                .font(.caption2)
                .foregroundStyle(.secondary)
            }

            Spacer()

            if !report.logPath.isEmpty {
                Button(L10n.tr("clean.openLog")) {
                    openLogFile(report.logPath)
                }
                .buttonStyle(.link)
                .font(.caption)
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 9)
        .background(Color.green.opacity(0.08))
    }

    // MARK: - Section summary

    /// One-line total shown under the section title, when the section has data.
    private var sectionSummary: String? {
        switch selectedTab {
        case .junk:
            guard !smartScanStore.junkGroups.isEmpty else { return nil }
            return L10n.tr(
                "main.junk.totals", "\(smartScanStore.junkGroups.reduce(0) { $0 + $1.items.count })",
                "\(MacSweepFormatters.fileBytes(smartScanStore.bytesFound))")
        case .duplicates:
            guard let duplicateStore, !duplicateStore.groups.isEmpty else { return nil }
            return L10n.tr(
                "duplicates.summary", "\(duplicateStore.groups.count)",
                "\(MacSweepFormatters.fileBytes(duplicateStore.totalReclaimableBytes))")
        case .security:
            guard !smartScanStore.securityFindings.isEmpty else { return nil }
            return L10n.tr("main.security.totals", "\(smartScanStore.securityFindings.count)")
        case .temperatures:
            guard let snapshot = telemetryStore?.metrics?.snapshot else { return nil }
            let cpuPart =
                snapshot.cpu.temperatureC.map { "CPU \(MacSweepFormatters.temperature($0))" }
                ?? "CPU \(L10n.tr("common.notAvailable"))"
            return L10n.tr("main.thermal.summary", "\(cpuPart)", "\(snapshot.thermalSensors.count)")
        case .docker:
            guard let snapshot = dockerStore?.snapshot, case .available = snapshot.availability else { return nil }
            return L10n.tr("docker.reclaimable", "\(MacSweepFormatters.fileBytes(snapshot.totalReclaimableBytes))")
        }
    }

    /// Builds a tab title appended with item count or reclaimable Docker bytes.
    private func tabLabel(for tab: MainWindowTab) -> String {
        switch tab {
        case .junk:
            let count = smartScanStore.junkGroups.reduce(0) { $0 + $1.items.count }
            return count > 0 ? "\(tab.title) (\(count))" : tab.title
        case .duplicates:
            let count = duplicateStore?.groups.count ?? 0
            return count > 0 ? "\(tab.title) (\(count))" : tab.title
        case .security:
            let count = smartScanStore.securityFindings.count
            return count > 0 ? "\(tab.title) (\(count))" : tab.title
        case .temperatures:
            return tab.title
        case .docker:
            guard let dockerSnapshot = dockerStore?.snapshot,
                case .available = dockerSnapshot.availability,
                dockerSnapshot.totalReclaimableBytes > 0
            else {
                return tab.title
            }
            return "\(tab.title) (\(MacSweepFormatters.fileBytes(dockerSnapshot.totalReclaimableBytes)))"
        }
    }

    // MARK: - Pulizia File Tab

    private var junkTabContent: some View {
        VStack(spacing: 0) {
            if smartScanStore.junkGroups.isEmpty {
                junkEmptyState
            } else {
                ScrollView {
                    LazyVStack(spacing: 12) {
                        ForEach(smartScanStore.junkGroups) { group in
                            junkGroupCard(group)
                        }
                    }
                    .padding(18)
                }
            }

            if let dryRun = smartScanStore.dryRunReport {
                dryRunPreviewBanner(dryRun)
            }

            Divider()

            junkFooterBar
        }
    }

    @ViewBuilder
    private var junkEmptyState: some View {
        if smartScanStore.phase == .idle {
            ContentUnavailableView(
                L10n.tr("junk.empty.ready.title"),
                systemImage: "sparkles",
                description: Text(
                    L10n.tr("junk.empty.ready.body")
                )
            )
        } else if smartScanStore.phase == .scanning {
            ContentUnavailableView(
                L10n.tr("junk.empty.scanning.title"),
                systemImage: "magnifyingglass",
                description: Text(L10n.tr("junk.empty.scanning.body"))
            )
        } else {
            ContentUnavailableView(
                L10n.tr("junk.empty.none.title"),
                systemImage: "checkmark.circle",
                description: Text(L10n.tr("junk.empty.none.body"))
            )
        }
    }

    /// Renders an expandable card for a junk category with tri-state selection controls.
    private func junkGroupCard(_ group: JunkCategoryGroup) -> some View {
        let selectedInGroup = group.items.filter { smartScanStore.isItemSelected($0.id) }.count
        let allSelected = !group.items.isEmpty && selectedInGroup == group.items.count
        let partiallySelected = selectedInGroup > 0 && selectedInGroup < group.items.count
        let isExpanded = Binding(
            get: { expandedCategories.contains(group.category) },
            set: { expanded in
                if expanded {
                    expandedCategories.insert(group.category)
                } else {
                    expandedCategories.remove(group.category)
                }
            }
        )

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Button {
                    smartScanStore.setCategorySelected(group.category, isSelected: !allSelected)
                } label: {
                    Image(
                        systemName: allSelected
                            ? "checkmark.square.fill"
                            : (partiallySelected ? "minus.square.fill" : "square")
                    )
                    .foregroundStyle(allSelected || partiallySelected ? MacSweepPalette.accent : .secondary)
                    .font(.body)
                }
                .buttonStyle(.borderless)
                .help(allSelected ? L10n.tr("junk.category.deselect") : L10n.tr("junk.category.selectAll"))

                Image(systemName: MacSweepFormatters.junkCategorySymbol(group.category))
                    .foregroundStyle(.tint)
                    .frame(width: 20)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(MacSweepFormatters.junkCategoryTitle(group.category))
                            .font(.subheadline)
                            .fontWeight(.semibold)

                        if group.category == .userTrash {
                            Text(L10n.tr("junk.permanentDelete"))
                                .font(.caption2)
                                .fontWeight(.semibold)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.red.opacity(0.14), in: Capsule())
                                .foregroundStyle(.red)
                        }
                    }

                    Text(MacSweepFormatters.junkCategorySubtitle(group.category))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Text("\(selectedInGroup)/\(group.items.count)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()

                Text(MacSweepFormatters.fileBytes(group.totalBytes))
                    .font(.subheadline)
                    .fontWeight(.medium)
                    .monospacedDigit()

                Button {
                    isExpanded.wrappedValue.toggle()
                } label: {
                    Image(systemName: isExpanded.wrappedValue ? "chevron.up" : "chevron.down")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
            }
            .padding(12)

            if isExpanded.wrappedValue {
                Divider()
                LazyVStack(spacing: 0) {
                    ForEach(group.items) { item in
                        junkItemRow(item)
                        if item.id != group.items.last?.id {
                            Divider()
                                .padding(.leading, 38)
                        }
                    }
                }
            }
        }
        .background(MacSweepPalette.cardFill, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    /// Renders a selectable junk item row with path, modification date, size, and Finder reveal action.
    private func junkItemRow(_ item: JunkItem) -> some View {
        let isSelectedBinding = Binding(
            get: { smartScanStore.isItemSelected(item.id) },
            set: { smartScanStore.setItemSelected(item.id, isSelected: $0) }
        )

        return HStack(spacing: 10) {
            Toggle(isOn: isSelectedBinding) {
                EmptyView()
            }
            .toggleStyle(.checkbox)
            .labelsHidden()

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(item.displayName)
                        .font(.callout)
                        .lineLimit(1)

                    if item.confidence == .ambiguous {
                        Text(L10n.tr("junk.ambiguous"))
                            .font(.caption2)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Color.orange.opacity(0.14), in: Capsule())
                            .foregroundStyle(.orange)
                    }
                }

                HStack(spacing: 8) {
                    Text(item.path)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(item.path)

                    if let epoch = item.modifiedEpochS {
                        Text("• \(MacSweepFormatters.epochDate(epoch))")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
            }

            Spacer()

            Text(MacSweepFormatters.fileBytes(item.sizeBytes))
                .font(.callout)
                .monospacedDigit()
                .foregroundStyle(.secondary)

            Button {
                workspaceActions.revealInFinder(path: item.path)
            } label: {
                Image(systemName: "folder")
                    .font(.caption)
            }
            .buttonStyle(.borderless)
            .help(L10n.tr("common.showInFinder"))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
    }

    /// Shows a blue preview banner summarizing recoverable space from a dry-run cleanup.
    private func dryRunPreviewBanner(_ report: CleanReport) -> some View {
        let failedResults = report.results.filter { $0.status == .failed || $0.status == .rejected }

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Image(systemName: "eye.fill")
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        L10n.tr(
                            "dryRun.summary", "\(MacSweepFormatters.fileBytes(report.bytesFreed))",
                            "\(report.succeededCount)")
                    )
                    .font(.caption)
                    .fontWeight(.semibold)
                    if report.failedCount > 0 {
                        Text(L10n.tr("dryRun.rejected", "\(report.failedCount)"))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if !report.logPath.isEmpty {
                    Button(L10n.tr("clean.openLog")) {
                        openLogFile(report.logPath)
                    }
                    .buttonStyle(.link)
                    .font(.caption)
                }
            }

            if !failedResults.isEmpty {
                failedResultsDisclosure(
                    title: L10n.tr("dryRun.rejectedDetails", "\(failedResults.count)"),
                    results: failedResults
                )
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 8)
        .background(Color.blue.opacity(0.08))
    }

    /// Renders a disclosure group listing paths and error reasons for failed or rejected cleanup items.
    private func failedResultsDisclosure(title: String, results: [CleanItemResult]) -> some View {
        DisclosureGroup(title) {
            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(results.enumerated()), id: \.offset) { _, item in
                    Text("• \(item.path): \(item.error ?? item.status.rawValue)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.caption)
    }

    /// Displays a red alert strip linking directly to High-severity findings in the Security tab.
    private func highSecurityAlertStrip(count: Int) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
            Text(
                count == 1
                    ? L10n.tr("security.highAlert.one")
                    : L10n.tr("security.highAlert.many", "\(count)")
            )
            .font(.caption)
            .fontWeight(.medium)
            Spacer()
            Button(L10n.tr("security.goToTab")) {
                selectedTab = .security
                selectedSeverityFilter = .high
            }
            .buttonStyle(MacSweepButtonStyle(.destructive, compact: true))
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 7)
        .background(Color.red.opacity(0.08))
    }

    private var junkFooterBar: some View {
        let selectedCount = smartScanStore.selectedTargets.count
        let selectedBytes = smartScanStore.selectedBytes

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.tr("junk.bar.selected", "\(selectedCount)"))
                    .font(.subheadline)
                    .fontWeight(.medium)
                Text(L10n.tr("junk.bar.estimated", "\(MacSweepFormatters.fileBytes(selectedBytes))"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }

            Spacer()

            Button(L10n.tr("junk.bar.dryRun")) {
                Task { @MainActor in
                    await smartScanStore.previewDryRun()
                }
            }
            .buttonStyle(MacSweepButtonStyle(.secondary))
            .disabled(selectedCount == 0 || isBusy)

            Button(L10n.tr("junk.bar.clean")) {
                if smartScanStore.hasSelectedUserTrash {
                    showPermanentTrashSheet = true
                } else {
                    Task { @MainActor in
                        await smartScanStore.executeClean(confirmPermanentTrash: false)
                    }
                }
            }
            .buttonStyle(MacSweepButtonStyle(.primary))
            .disabled(selectedCount == 0 || isBusy)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    // MARK: - Controllo Sicurezza Tab

    private var filteredSecurityFindings: [SecurityFinding] {
        let sorted = smartScanStore.securityFindings.sorted { lhs, rhs in
            if lhs.severity != rhs.severity {
                return lhs.severity > rhs.severity
            }
            return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
        }
        guard let filter = selectedSeverityFilter else {
            return sorted
        }
        return sorted.filter { $0.severity == filter }
    }

    private var securityTabContent: some View {
        VStack(spacing: 0) {
            securityControlsBar

            Divider()

            if filteredSecurityFindings.isEmpty {
                securityEmptyState
            } else {
                ScrollView {
                    LazyVStack(spacing: 10) {
                        ForEach(filteredSecurityFindings) { finding in
                            securityFindingCard(finding)
                        }
                    }
                    .padding(18)
                }
            }
        }
    }

    private var securityControlsBar: some View {
        AdaptiveRow {
            HStack(spacing: 10) {
                severityFilterButtons
            }
        } trailing: {
            HStack(spacing: 10) {
                if smartScanStore.isScanningLoginItems {
                    ProgressView()
                        .controlSize(.small)
                } else if smartScanStore.loginItemsScanned {
                    Label(L10n.tr("security.loginItems.checked"), systemImage: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                }

                Button {
                    Task { @MainActor in
                        await smartScanStore.scanLoginItems()
                    }
                } label: {
                    Label(L10n.tr("security.loginItems.scan"), systemImage: "key.fill")
                }
                .buttonStyle(MacSweepButtonStyle(.secondary))
                .disabled(smartScanStore.isScanningLoginItems || isBusy)
                .help(L10n.tr("security.loginItems.help"))
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
    }

    private var severityFilterButtons: some View {
        HStack(spacing: 6) {
            filterChip(title: L10n.tr("security.filter.all", "\(smartScanStore.securityFindings.count)"), severity: nil)
            filterChip(
                title: "High (\(smartScanStore.securityFindings.filter { $0.severity == .high }.count))",
                severity: .high
            )
            filterChip(
                title: "Medium (\(smartScanStore.securityFindings.filter { $0.severity == .medium }.count))",
                severity: .medium
            )
            filterChip(
                title: "Info (\(smartScanStore.securityFindings.filter { $0.severity == .info }.count))",
                severity: .info
            )
        }
    }

    /// Renders a selectable severity filter pill button for security findings.
    private func filterChip(title: String, severity: Severity?) -> some View {
        let isSelected = selectedSeverityFilter == severity
        return Button(title) {
            selectedSeverityFilter = severity
        }
        .buttonStyle(MacSweepButtonStyle(isSelected ? .primary : .secondary, compact: true))
    }

    @ViewBuilder
    private var securityEmptyState: some View {
        if smartScanStore.phase == .scanning {
            ContentUnavailableView(
                L10n.tr("security.empty.scanning.title"),
                systemImage: "lock.shield",
                description: Text(L10n.tr("security.empty.scanning.body"))
            )
        } else if smartScanStore.phase == .idle && !smartScanStore.loginItemsScanned {
            ContentUnavailableView(
                L10n.tr("security.empty.ready.title"),
                systemImage: "lock.shield",
                description: Text(
                    L10n.tr("security.empty.ready.body")
                )
            )
        } else {
            ContentUnavailableView(
                L10n.tr("security.empty.none.title"),
                systemImage: "checkmark.shield",
                description: Text(L10n.tr("security.empty.none.body"))
            )
        }
    }

    /// Renders a detailed card for a single security finding with severity badge and remediation actions.
    private func securityFindingCard(_ finding: SecurityFinding) -> some View {
        let severityColor = MacSweepFormatters.severityColor(finding.severity)

        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Text(MacSweepFormatters.severityLabel(finding.severity))
                    .font(.caption)
                    .fontWeight(.bold)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(severityColor.opacity(0.16), in: Capsule())
                    .foregroundStyle(severityColor)

                Text(MacSweepFormatters.findingKindLabel(finding.kind))
                    .font(.caption)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(Color.secondary.opacity(0.14), in: Capsule())
                    .foregroundStyle(.secondary)

                Text(finding.title)
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .textSelection(.enabled)

                Spacer()
            }

            Text(finding.reason)
                .font(.callout)
                .foregroundStyle(.primary)

            if let ioc = finding.iocMatch {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(L10n.tr("security.finding.ioc", "\(ioc.family)"))
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(.red)
                        if let desc = ioc.description, !desc.isEmpty {
                            Text(desc)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.09), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            }

            VStack(alignment: .leading, spacing: 3) {
                metadataRow(label: L10n.tr("security.finding.path"), value: finding.itemPath)
                if let exec = finding.executablePath {
                    metadataRow(label: L10n.tr("security.finding.executable"), value: exec)
                }
                if let sig = finding.signatureStatus {
                    let details = [
                        MacSweepFormatters.signatureStatusLabel(sig),
                        finding.signingAuthority,
                        finding.teamId.map { "Team ID: \($0)" },
                    ]
                    .compactMap { $0 }
                    .joined(separator: " • ")
                    metadataRow(label: L10n.tr("security.finding.signature"), value: details)
                }
                if let sha = finding.sha256 {
                    metadataRow(label: "SHA-256", value: sha)
                }
            }

            HStack(spacing: 8) {
                Button(L10n.tr("common.showInFinder")) {
                    workspaceActions.revealInFinder(path: finding.itemPath)
                }
                .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))

                Button(copiedFeedbackID == finding.id ? L10n.tr("common.copied") : L10n.tr("security.finding.copyPath"))
                {
                    copyText(finding.itemPath, feedbackKey: finding.id)
                }
                .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))

                if let sha = finding.sha256 {
                    Button(
                        copiedFeedbackID == "\(finding.id):sha"
                            ? L10n.tr("security.finding.shaCopied") : L10n.tr("security.finding.copySha")
                    ) {
                        copyText(sha, feedbackKey: "\(finding.id):sha")
                    }
                    .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))
                }

                Spacer()

                if finding.canDisableUserAgent {
                    Button(L10n.tr("security.finding.disable")) {
                        pendingDisableFinding = finding
                    }
                    .buttonStyle(MacSweepButtonStyle(.destructive, compact: true))
                    .disabled(isBusy)
                }
            }
        }
        .padding(12)
        .background(MacSweepPalette.cardFill, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(
                    finding.severity == .high ? Color.red.opacity(0.28) : Color.primary.opacity(0.08),
                    lineWidth: 1
                )
        )
    }

    /// Renders a monospaced key-value metadata row inside a security finding card.
    private func metadataRow(label: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text("\(label):")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .frame(width: 68, alignment: .leading)
            Text(value)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .lineLimit(2)
        }
    }

    // MARK: - Confirmation Sheets

    private var selectedTrashStats: (count: Int, bytes: UInt64) {
        guard let trashGroup = smartScanStore.junkGroups.first(where: { $0.category == .userTrash }) else {
            return (0, 0)
        }
        let items = trashGroup.items.filter { smartScanStore.isItemSelected($0.id) }
        let bytes = items.reduce(UInt64(0)) { acc, item in
            let (sum, overflow) = acc.addingReportingOverflow(item.sizeBytes)
            return overflow ? UInt64.max : sum
        }
        return (items.count, bytes)
    }

    private var permanentTrashConfirmationSheet: some View {
        let stats = selectedTrashStats

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "trash.fill")
                    .font(.title2)
                    .foregroundStyle(.red)
                Text(L10n.tr("confirm.trash.title"))
                    .font(.headline)
            }

            Text(
                L10n.tr("confirm.trash.body", "\(stats.count)", "\(MacSweepFormatters.fileBytes(stats.bytes))")
            )
            .font(.callout)
            .foregroundStyle(.secondary)

            Text(L10n.tr("confirm.trash.auth"))
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack {
                Spacer()
                Button(L10n.tr("common.cancel")) {
                    showPermanentTrashSheet = false
                }
                .keyboardShortcut(.cancelAction)

                Button(L10n.tr("confirm.trash.delete")) {
                    showPermanentTrashSheet = false
                    Task { @MainActor in
                        await smartScanStore.executeClean(confirmPermanentTrash: true)
                    }
                }
                .buttonStyle(MacSweepButtonStyle(.destructive))
            }
        }
        .padding(20)
        .frame(width: 460)
    }

    /// Presents a confirmation dialog before unloading and trashing a user LaunchAgent plist.
    private func disableAgentConfirmationSheet(for finding: SecurityFinding) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(.red)
                Text(L10n.tr("confirm.disable.title"))
                    .font(.headline)
            }

            Text(
                L10n.tr("confirm.disable.body")
            )
            .font(.callout)
            .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 4) {
                Text(finding.title)
                    .font(.subheadline)
                    .fontWeight(.semibold)
                Text(finding.itemPath)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            Text(L10n.tr("confirm.disable.auth"))
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack {
                Spacer()
                Button(L10n.tr("common.cancel")) {
                    pendingDisableFinding = nil
                }
                .keyboardShortcut(.cancelAction)

                Button(L10n.tr("security.finding.disable")) {
                    pendingDisableFinding = nil
                    Task { @MainActor in
                        await smartScanStore.disableUserAgent(finding)
                    }
                }
                .buttonStyle(MacSweepButtonStyle(.destructive))
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    // MARK: - Actions

    /// Opens a JSONL audit log in the default viewer, falling back to revealing it in Finder.
    private func openLogFile(_ path: String) {
        if let onOpenLog {
            onOpenLog(path)
            return
        }
        let url = URL(fileURLWithPath: path)
        if !NSWorkspace.shared.open(url) {
            workspaceActions.revealInFinder(path: path)
        }
    }

    /// Copies text to the pasteboard via `onCopyText` and displays brief confirmation feedback.
    private func copyText(_ value: String, feedbackKey: String) {
        onCopyText(value)
        copiedFeedbackID = feedbackKey
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(1.5))
            if copiedFeedbackID == feedbackKey {
                copiedFeedbackID = nil
            }
        }
    }
}
