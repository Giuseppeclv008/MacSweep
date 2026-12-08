import SwiftUI

/// Expert mode shell: section sidebar on the left, title row and content on the right.
struct ExpertModeView<Banners: View, Content: View>: View {
    @Binding var selectedTab: MainWindowTab
    @Bindable var settingsStore: AppSettingsStore
    let tabLabel: (MainWindowTab) -> String
    let summary: String?
    let protectedSkipped: String?
    /// `nil` hides the scan button on sections a system scan does not affect.
    let scanStyle: MacSweepButtonStyle.Kind?
    let isBusy: Bool
    let onScan: () -> Void
    let onOpenSettings: () -> Void
    @ViewBuilder let banners: Banners
    @ViewBuilder let content: Content

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 190, ideal: 210, max: 260)
        } detail: {
            VStack(spacing: 0) {
                titleRow
                banners
                Divider()
                content
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .background(MacSweepPalette.backdropGradient)
        }
    }

    /// The four sections, with the mode switch and Settings pinned underneath.
    private var sidebar: some View {
        List(selection: Binding<MainWindowTab?>(get: { selectedTab }, set: { selectedTab = $0 ?? selectedTab })) {
            ForEach(MainWindowTab.allCases) { tab in
                Label(tabLabel(tab), systemImage: tab.systemImage)
                    .tag(tab)
            }
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 8) {
                UIModeSwitch(settingsStore: settingsStore)

                Button {
                    onOpenSettings()
                } label: {
                    Label(L10n.tr("settings.title"), systemImage: "gearshape")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))
            }
            .padding(12)
        }
    }

    /// Section title and summary on the left, scan action on the right.
    private var titleRow: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(selectedTab.title)
                    .font(.title3)
                    .fontWeight(.semibold)
                if let summary {
                    Text(summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }

            Spacer()

            if let protectedSkipped {
                Label(protectedSkipped, systemImage: "lock.shield")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let scanStyle {
                Button {
                    onScan()
                } label: {
                    Label(L10n.tr("main.scanSystem"), systemImage: "magnifyingglass")
                }
                .buttonStyle(MacSweepButtonStyle(scanStyle))
                .disabled(isBusy)
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }
}

/// Segmented switch between Simple and Expert mode.
struct UIModeSwitch: View {
    @Bindable var settingsStore: AppSettingsStore

    var body: some View {
        Picker(L10n.tr("settings.mode.section"), selection: $settingsStore.mode) {
            ForEach(UIMode.allCases) { mode in
                Text(mode.shortTitle).tag(mode)
            }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .help(L10n.tr("main.header.modeHelp"))
    }
}
