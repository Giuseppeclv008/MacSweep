import AppKit
import SwiftUI

/// Where Settings is shown, which fixes its width.
public enum SettingsPresentation: Sendable {
    /// Inside the menu bar popover.
    case inline
    /// As a sheet over the main window.
    case sheet

    var width: CGFloat {
        switch self {
        case .inline:
            return 396
        case .sheet:
            return 460
        }
    }
}

/// Graphical Settings panel allowing users to switch between Simple and Expert modes
/// and manage macOS privacy permissions (Full Disk Access and opt-in Wi-Fi SSID).
@MainActor
public struct SettingsSheetView: View {
    @Bindable private var settingsStore: AppSettingsStore
    private let smartScanStore: SmartScanStore
    private let telemetryStore: TelemetryStore?
    private let updateStore: AppUpdateStore?
    private let workspaceActions: any WorkspaceActionsProvider
    private let presentation: SettingsPresentation
    private let maxContentHeight: CGFloat
    private let onClose: () -> Void
    private let onQuit: (() -> Void)?

    public init(
        settingsStore: AppSettingsStore,
        smartScanStore: SmartScanStore,
        telemetryStore: TelemetryStore? = nil,
        updateStore: AppUpdateStore? = nil,
        workspaceActions: any WorkspaceActionsProvider,
        presentation: SettingsPresentation = .sheet,
        maxContentHeight: CGFloat? = nil,
        onClose: @escaping () -> Void,
        onQuit: (() -> Void)? = nil
    ) {
        self.settingsStore = settingsStore
        self.smartScanStore = smartScanStore
        self.telemetryStore = telemetryStore
        self.updateStore = updateStore
        self.workspaceActions = workspaceActions
        self.presentation = presentation
        // Leaves room on screen for the menu bar, window chrome and the pinned footer.
        self.maxContentHeight = maxContentHeight ?? (NSScreen.main?.visibleFrame.height ?? 800) - 140
        self.onClose = onClose
        self.onQuit = onQuit
    }

    private var wifiAuthorized: Bool {
        telemetryStore?.metrics?.locationPermission.isAuthorized == true
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 12) {
                MacSweepBrandIcon(size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("settings.title"))
                        .font(.headline)
                    Text(L10n.tr("settings.subtitle"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    onClose()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }

            Divider()

            VStack(alignment: .leading, spacing: 10) {
                Text(L10n.tr("settings.mode.section"))
                    .font(.subheadline)
                    .fontWeight(.semibold)

                HStack(alignment: .top, spacing: 10) {
                    ForEach(UIMode.allCases) { modeOption in
                        modeCard(modeOption)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
            }

            VStack(alignment: .leading, spacing: 10) {
                Text(L10n.tr("settings.privacy.section"))
                    .font(.subheadline)
                    .fontWeight(.semibold)

                VStack(spacing: 8) {
                    permissionRow(
                        title: L10n.tr("settings.fda.title"),
                        statusText: smartScanStore.fdaGranted
                            ? L10n.tr("settings.fda.active") : L10n.tr("settings.fda.inactive"),
                        isActive: smartScanStore.fdaGranted,
                        actionLabel: L10n.tr("settings.fda.open")
                    ) {
                        workspaceActions.openFullDiskAccessSettings()
                    }

                    if let telemetryStore {
                        permissionRow(
                            title: L10n.tr("settings.wifi.title"),
                            statusText: wifiAuthorized
                                ? L10n.tr("settings.wifi.visible") : L10n.tr("settings.wifi.hidden"),
                            isActive: wifiAuthorized,
                            actionLabel: wifiAuthorized ? nil : L10n.tr("settings.wifi.show")
                        ) {
                            telemetryStore.requestWiFiSSIDPermission()
                        }
                    }
                }
            }

            languageSection

            if let updateStore {
                updatesSection(updateStore)
            }
        }
        .padding(18)
    }

    public var body: some View {
        VStack(spacing: 0) {
            // Popover and sheet size themselves to their content, so the height limit below is what
            // makes the scrolling variant apply on short screens.
            ViewThatFits(in: .vertical) {
                content
                ScrollView {
                    content
                }
            }
            .frame(maxHeight: maxContentHeight)

            Divider()

            footer
        }
        .frame(width: presentation.width)
    }

    /// Quit and done actions, kept visible below the scrolling content.
    private var footer: some View {
        HStack {
            if let onQuit {
                Button(L10n.tr("settings.quit"), role: .destructive) {
                    onQuit()
                }
                .buttonStyle(.macSweepDestructive)
            }

            Spacer()

            Button(L10n.tr("common.done")) {
                onClose()
            }
            .buttonStyle(.macSweepPrimary)
            .keyboardShortcut(.defaultAction)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    /// System, Italian or English. Language names are written in their own language.
    private var languageSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L10n.tr("settings.language.section"))
                .font(.subheadline)
                .fontWeight(.semibold)

            Picker(L10n.tr("settings.language.section"), selection: $settingsStore.language) {
                Text(L10n.tr("settings.language.system")).tag(AppLanguage.system)
                Text(verbatim: "Italiano").tag(AppLanguage.it)
                Text(verbatim: "English").tag(AppLanguage.en)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
        }
    }

    /// Renders a selectable card representing either Simple or Expert interface mode.
    private func modeCard(_ option: UIMode) -> some View {
        let selected = settingsStore.mode == option

        return Button {
            settingsStore.mode = option
        } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: option.systemImage)
                        .font(.title3)
                        .foregroundStyle(selected ? MacSweepPalette.actionCyan : .secondary)
                    Spacer()
                    Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(selected ? MacSweepPalette.actionCyan : .secondary)
                }

                Text(option.title)
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .foregroundStyle(.primary)

                Text(option.subtitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .multilineTextAlignment(.leading)
            }
            .padding(12)
            .frame(maxWidth: .infinity, minHeight: 110, maxHeight: .infinity, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(selected ? Color.accentColor.opacity(0.16) : Color.secondary.opacity(0.08))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(
                        selected ? MacSweepPalette.actionCyan : Color.secondary.opacity(0.22),
                        lineWidth: selected ? 1.5 : 1)
            )
        }
        .buttonStyle(.plain)
    }

    /// Renders a macOS permission status row with optional quick-action button.
    private func permissionRow(
        title: String,
        statusText: String,
        isActive: Bool,
        actionLabel: String?,
        action: @escaping () -> Void
    ) -> some View {
        HStack(spacing: 10) {
            Circle()
                .fill(isActive ? MacSweepPalette.mintGood : MacSweepPalette.amberWarning)
                .frame(width: 8, height: 8)

            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption)
                    .fontWeight(.medium)
                Text(statusText)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            if let actionLabel {
                Button(actionLabel, action: action)
                    .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color.secondary.opacity(0.08))
        )
    }

    /// Renders version metadata, manual update check trigger, and one-click/fallback update actions.
    private func updatesSection(_ updateStore: AppUpdateStore) -> some View {
        let statusInfo = updateStatusSummary(for: updateStore)

        return VStack(alignment: .leading, spacing: 10) {
            Text(L10n.tr("settings.updates.section"))
                .font(.subheadline)
                .fontWeight(.semibold)

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    Circle()
                        .fill(statusInfo.color)
                        .frame(width: 8, height: 8)

                    VStack(alignment: .leading, spacing: 1) {
                        Text("MacSweep \(updateStore.currentVersion.tagString)")
                            .font(.caption)
                            .fontWeight(.medium)
                        Text(statusInfo.text)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    Spacer()

                    if updateStore.isBusy {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Button(L10n.tr("settings.updates.check")) {
                            Task { @MainActor in
                                await updateStore.checkForUpdates(userInitiated: true)
                            }
                        }
                        .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))
                    }
                }

                if !updateStore.isBusy, let release = updateStore.availableRelease {
                    HStack(spacing: 8) {
                        if case .available = updateStore.status, release.supportsAutomaticInstall {
                            Button {
                                Task { @MainActor in
                                    await updateStore.installAvailableUpdate()
                                }
                            } label: {
                                Label(L10n.tr("update.installAndRelaunch"), systemImage: "arrow.down.circle.fill")
                                    .font(.caption)
                            }
                            .buttonStyle(MacSweepButtonStyle(.primary, compact: true))
                        }

                        Button(L10n.tr("update.downloadFromGitHub")) {
                            updateStore.openReleasePage()
                        }
                        .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.secondary.opacity(0.08))
            )
        }
    }

    /// Formats a localized status message and accent color for `updateStore.status`.
    private func updateStatusSummary(for updateStore: AppUpdateStore) -> (text: String, color: Color) {
        switch updateStore.status {
        case .idle:
            return (L10n.tr("settings.updates.idle"), .secondary)
        case .checking:
            return (L10n.tr("settings.updates.checking"), MacSweepPalette.actionCyan)
        case .upToDate(let checkedAt):
            let timeText = checkedAt.formatted(Date.FormatStyle(date: .omitted, time: .shortened).locale(L10n.locale))
            return (L10n.tr("settings.updates.upToDate", "\(timeText)"), MacSweepPalette.mintGood)
        case .available(let release):
            return (L10n.tr("settings.updates.available", "\(release.version.tagString)"), MacSweepPalette.actionCyan)
        case .downloading(let release, _):
            if release.signatureAsset != nil {
                return (
                    L10n.tr("settings.updates.downloadingSigned", "\(release.version.tagString)"),
                    MacSweepPalette.actionCyan
                )
            }
            return (L10n.tr("settings.updates.downloading", "\(release.version.tagString)"), MacSweepPalette.actionCyan)
        case .installing(let release):
            return (L10n.tr("settings.updates.installing", "\(release.version.tagString)"), MacSweepPalette.actionCyan)
        case .failed(let message, _):
            return (message, MacSweepPalette.amberWarning)
        }
    }
}
