import SwiftUI

/// Graphical Settings panel allowing users to switch between Simple and Expert modes
/// and manage macOS privacy permissions (Full Disk Access and opt-in Wi-Fi SSID).
@MainActor
public struct SettingsSheetView: View {
    @Bindable private var settingsStore: AppSettingsStore
    private let smartScanStore: SmartScanStore
    private let telemetryStore: TelemetryStore?
    private let workspaceActions: any WorkspaceActionsProvider
    private let onClose: () -> Void
    private let onQuit: (() -> Void)?

    public init(
        settingsStore: AppSettingsStore,
        smartScanStore: SmartScanStore,
        telemetryStore: TelemetryStore? = nil,
        workspaceActions: any WorkspaceActionsProvider,
        onClose: @escaping () -> Void,
        onQuit: (() -> Void)? = nil
    ) {
        self.settingsStore = settingsStore
        self.smartScanStore = smartScanStore
        self.telemetryStore = telemetryStore
        self.workspaceActions = workspaceActions
        self.onClose = onClose
        self.onQuit = onQuit
    }

    private var wifiAuthorized: Bool {
        telemetryStore?.metrics?.locationPermission.isAuthorized == true
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 12) {
                MacSweepBrandIcon(size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Impostazioni")
                        .font(.headline)
                    Text("Personalizza interfaccia e permessi macOS")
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
                Text("Modalità interfaccia")
                    .font(.subheadline)
                    .fontWeight(.semibold)

                LazyVGrid(
                    columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10
                ) {
                    ForEach(UIMode.allCases) { modeOption in
                        modeCard(modeOption)
                    }
                }
            }

            VStack(alignment: .leading, spacing: 10) {
                Text("Privacy & Permessi macOS")
                    .font(.subheadline)
                    .fontWeight(.semibold)

                VStack(spacing: 8) {
                    permissionRow(
                        title: "Accesso completo al disco",
                        statusText: smartScanStore.fdaGranted ? "Attivo" : "Non attivo",
                        isActive: smartScanStore.fdaGranted,
                        actionLabel: "Apri Impostazioni..."
                    ) {
                        workspaceActions.openFullDiskAccessSettings()
                    }

                    if let telemetryStore {
                        permissionRow(
                            title: "Nome rete Wi-Fi (SSID)",
                            statusText: wifiAuthorized ? "Visibile" : "Nascosto",
                            isActive: wifiAuthorized,
                            actionLabel: wifiAuthorized ? nil : "Mostra nome Wi-Fi"
                        ) {
                            telemetryStore.requestWiFiSSIDPermission()
                        }
                    }
                }
            }

            Divider()

            HStack {
                if let onQuit {
                    Button(role: .destructive) {
                        onQuit()
                    } label: {
                        Text("Esci da MacSweep")
                    }
                    .buttonStyle(.bordered)
                }

                Spacer()

                Button("Fine") {
                    onClose()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(18)
        .frame(minWidth: 360, idealWidth: 460, maxWidth: 480)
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
            .frame(maxWidth: .infinity, minHeight: 110, alignment: .topLeading)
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
                    .buttonStyle(.bordered)
                    .controlSize(.small)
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
