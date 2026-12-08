import SwiftUI

// Same workaround as `MainWindowView` for the missing `SwiftUIMacros` plugin in CLT.
private typealias SplitState = SwiftUI.State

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

    @SplitState private var columnVisibility = NavigationSplitViewVisibility.all

    var body: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebar
                .navigationSplitViewColumnWidth(min: 210, ideal: 230, max: 280)
        } detail: {
            VStack(spacing: 0) {
                titleRow
                BannerArea {
                    banners
                }
                Divider()
                content
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .background(MacSweepPalette.backdropGradient)
            // In the detail column so they keep working while the sidebar is hidden.
            .background(sectionShortcuts)
        }
    }

    /// Invisible buttons providing ⌘1–⌘4.
    private var sectionShortcuts: some View {
        ForEach(Array(MainWindowTab.allCases.enumerated()), id: \.element) { index, tab in
            Button(tab.title) {
                selectedTab = tab
            }
            .keyboardShortcut(KeyEquivalent(Character("\(index + 1)")), modifiers: .command)
        }
        .opacity(0)
        .accessibilityHidden(true)
    }

    /// The four sections, with the mode switch and Settings pinned underneath. Rows draw their own
    /// colors: system sidebar vibrancy left labels unreadable against the dark theme.
    private var sidebar: some View {
        VStack(spacing: 4) {
            ForEach(MainWindowTab.allCases) { tab in
                sidebarRow(tab)
            }

            Spacer()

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
        .background(MacSweepPalette.backdropBottom)
    }

    /// One selectable section row.
    private func sidebarRow(_ tab: MainWindowTab) -> some View {
        let selected = tab == selectedTab
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)

        return Button {
            selectedTab = tab
        } label: {
            Label(tabLabel(tab), systemImage: tab.systemImage)
                .lineLimit(1)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .foregroundStyle(selected ? MacSweepPalette.accent : Color.white.opacity(0.82))
                .background(shape.fill(selected ? MacSweepPalette.primaryAction.opacity(0.18) : .clear))
                .overlay(shape.strokeBorder(selected ? MacSweepPalette.selectionStroke.opacity(0.6) : .clear))
                .contentShape(shape)
        }
        .buttonStyle(.plain)
        .help(tabLabel(tab))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    /// Section title and summary on the left, scan action on the right.
    private var titleRow: some View {
        HStack(spacing: 12) {
            if columnVisibility == .detailOnly {
                Button {
                    columnVisibility = .all
                } label: {
                    Image(systemName: "sidebar.left")
                }
                .help(L10n.tr("main.sidebar.show"))
            }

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
