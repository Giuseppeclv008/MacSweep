import AppKit
import SwiftUI

private typealias PopoverState = SwiftUI.State

/// CleanMyMac-inspired dark-violet 2-column Bento system monitor overlay for `MenuBarExtra(.window)`.
@MainActor
public struct MenuBarPopoverView: View {
    private let telemetryStore: TelemetryStore
    private let smartScanStore: SmartScanStore
    private let settingsStore: AppSettingsStore
    private let updateStore: AppUpdateStore?
    private let workspaceActions: any WorkspaceActionsProvider
    private let onActivateMainWindow: @MainActor @Sendable () -> Void
    private let onQuit: @MainActor @Sendable () -> Void

    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    @PopoverState private var showInlineSettings: Bool = false
    @PopoverState private var selectedSection: OverlayDetailSection?
    @PopoverState private var hostWindow: NSWindow?
    @PopoverState private var panelController = OverlayDetailPanelController()

    public init(
        telemetryStore: TelemetryStore,
        smartScanStore: SmartScanStore,
        settingsStore: AppSettingsStore = AppSettingsStore(),
        updateStore: AppUpdateStore? = nil,
        workspaceActions: any WorkspaceActionsProvider,
        initialSelectedSection: OverlayDetailSection? = nil,
        onActivateMainWindow: @escaping @MainActor @Sendable () -> Void = {
            NSApp.setActivationPolicy(.regular)
            NSApp.activate()
        },
        onQuit: @escaping @MainActor @Sendable () -> Void = {
            NSApp.terminate(nil)
        }
    ) {
        self.telemetryStore = telemetryStore
        self.smartScanStore = smartScanStore
        self.settingsStore = settingsStore
        self.updateStore = updateStore
        self.workspaceActions = workspaceActions
        self._selectedSection = PopoverState(initialValue: initialSelectedSection)
        self.onActivateMainWindow = onActivateMainWindow
        self.onQuit = onQuit
    }

    private var highSecurityCount: Int {
        smartScanStore.securityFindings.filter { $0.severity == .high }.count
    }

    private var healthStatus: MacHealthStatus {
        MacHealthStatus.evaluate(metrics: telemetryStore.metrics, highSecurityCount: highSecurityCount)
    }

    public var body: some View {
        ZStack {
            MacSweepPalette.backdropGradient
                .ignoresSafeArea()

            if showInlineSettings {
                SettingsSheetView(
                    settingsStore: settingsStore,
                    smartScanStore: smartScanStore,
                    telemetryStore: telemetryStore,
                    updateStore: updateStore,
                    workspaceActions: workspaceActions,
                    presentation: .inline,
                    onClose: {
                        showInlineSettings = false
                    },
                    onQuit: onQuit
                )
            } else {
                dashboardBody
            }
        }
        // Rebuild the content when the language changes.
        .id(settingsStore.language)
        .environment(\.locale, L10n.locale)
        .frame(width: 396)
        .background(
            PopoverWindowHostBridge { window in
                if hostWindow !== window {
                    hostWindow = window
                }
            }
        )
        .preferredColorScheme(.dark)
        .onAppear {
            telemetryStore.setPopoverOpen(true)
            Task { @MainActor in
                await smartScanStore.refreshFDAStatus()
            }
            syncDetailPanel()
        }
        .onChange(of: selectedSection) { _, _ in
            syncDetailPanel()
        }
        .onChange(of: showInlineSettings) { _, _ in
            syncDetailPanel()
        }
        .onChange(of: settingsStore.language) { _, _ in
            syncDetailPanel()
        }
        .onChange(of: hostWindow) { _, _ in
            syncDetailPanel()
        }
        .onDisappear {
            telemetryStore.setPopoverOpen(false)
            panelController.dismiss()
            showInlineSettings = false
            selectedSection = nil
        }
    }

    /// Synchronizes the detached side-by-side detail panel with the active section and host window.
    private func syncDetailPanel() {
        let activeSection = showInlineSettings ? nil : selectedSection
        panelController.sync(
            section: activeSection,
            hostWindow: hostWindow,
            onHostDismissed: {
                selectedSection = nil
            },
            makeContent: { section in
                AnyView(
                    OverlaySectionDetailView(
                        section: section,
                        telemetryStore: telemetryStore,
                        smartScanStore: smartScanStore,
                        settingsStore: settingsStore,
                        workspaceActions: workspaceActions,
                        onOpenMainWindowAndScan: openMainWindowAndStartScan,
                        onOpenMainWindow: openMainWindow,
                        onClose: {
                            withAnimation(.easeInOut(duration: 0.15)) {
                                selectedSection = nil
                            }
                        }
                    )
                    .id(settingsStore.language)
                    .environment(\.locale, L10n.locale)
                )
            }
        )
    }

    // MARK: - Dashboard

    private var dashboardBody: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerRow

            if let updateStore, updateStore.shouldShowBanner {
                UpdateBannerView(updateStore: updateStore, style: .compact)
            }

            if let error = telemetryStore.lastError {
                errorBanner(error)
            }

            bentoGrid

            tipOfTodaySection

            Divider()
                .overlay(Color.white.opacity(0.12))

            footerBar
        }
        .padding(.horizontal, 14)
        .padding(.top, 14)
        .padding(.bottom, 12)
    }

    private var headerRow: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 5) {
                    Text(L10n.tr("popover.health.title"))
                        .font(.system(size: 17, weight: .bold))
                        .foregroundStyle(.white)
                    Text(healthStatus.label)
                        .font(.system(size: 17, weight: .bold))
                        .foregroundStyle(healthStatus.color)
                }

                HStack(spacing: 6) {
                    Text(MacDeviceInfo.modelDisplayName)
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.70))

                    if settingsStore.isExpert {
                        Text(L10n.tr("mode.expert.short"))
                            .font(.caption2)
                            .fontWeight(.semibold)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(Capsule().fill(MacSweepPalette.accent.opacity(0.20)))
                            .foregroundStyle(MacSweepPalette.accent)
                    }
                }
            }

            Spacer()

            MacModelGlyphView()
        }
    }

    private var bentoGrid: some View {
        let columns = [
            GridItem(.flexible(), spacing: 10),
            GridItem(.flexible(), spacing: 10),
        ]

        return LazyVGrid(columns: columns, spacing: 10) {
            storageCard
            memoryCard
            batteryCard
            cpuCard
            wifiCard
            connectedDevicesCard
        }
    }

    // MARK: - Bento Cards

    private var storageCard: some View {
        let storage = telemetryStore.metrics?.snapshot.storage
        let purgeable = telemetryStore.metrics?.storagePurgeable
        let availableBytes = storage.map { max($0.availableBytes, purgeable?.importantAvailableBytes ?? 0) }
        let lowSpace: Bool = {
            guard let storage, storage.totalBytes > 0 else { return false }
            return Double(storage.freeBytes) / Double(storage.totalBytes) < 0.20
        }()

        return BentoGlassCard(minHeight: 84, isSelected: selectedSection == .storage) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: "internaldrive.fill")
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.85))
                    Text("Macintosh HD")
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                        .lineLimit(1)
                }

                Text(
                    availableBytes.map { L10n.tr("popover.disk.available", "\(MacSweepFormatters.fileBytes($0))") }
                        ?? L10n.tr("popover.disk.availableUnknown")
                )
                .font(.caption)
                .foregroundStyle(lowSpace ? MacSweepPalette.amberWarning : .white.opacity(0.80))
                .lineLimit(1)

                if settingsStore.isExpert, let storage {
                    let used = storage.totalBytes >= storage.freeBytes ? storage.totalBytes - storage.freeBytes : 0
                    Text(
                        L10n.tr(
                            "popover.disk.purgeableUsed",
                            "\(MacSweepFormatters.fileBytes(purgeable?.purgeableBytes ?? 0))",
                            "\(MacSweepFormatters.fileBytes(used))")
                    )
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .lineLimit(1)
                }

                Spacer(minLength: 2)

                HStack {
                    Spacer()
                    Button(L10n.tr("common.freeUpDisk")) {
                        openMainWindowAndStartScan()
                    }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .fontWeight(.semibold)
                    .foregroundStyle(MacSweepPalette.accent)
                }
            }
        }
        .onTapGesture {
            toggleSection(.storage)
        }
    }

    private var memoryCard: some View {
        let memory = telemetryStore.metrics?.snapshot.memory
        let usedBytes = memory.map { MacSweepFormatters.usedMemoryBytes($0) }
        let pressurePct: Int? = memory.flatMap { mem in
            guard mem.totalBytes > 0 else { return nil }
            let pct = Int(
                ((Double(MacSweepFormatters.usedMemoryBytes(mem)) / Double(mem.totalBytes)) * 100.0).rounded())
            return min(100, max(0, pct))
        }
        let pressureColor: Color = {
            guard let pressure = memory?.pressure else { return .white.opacity(0.80) }
            switch pressure {
            case .normal: return .white.opacity(0.85)
            case .warning: return MacSweepPalette.amberWarning
            case .critical: return MacSweepPalette.critical
            }
        }()

        return BentoGlassCard(minHeight: 84, isSelected: selectedSection == .memory) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: "memorychip.fill")
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.85))
                    Text(L10n.tr("common.memory"))
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                }

                Text(
                    pressurePct.map { L10n.tr("popover.memory.pressure", "\($0)") }
                        ?? L10n.tr("popover.memory.pressureUnknown")
                )
                .font(.caption)
                .foregroundStyle(pressureColor)

                if settingsStore.isExpert, let memory, let usedBytes {
                    Text(
                        L10n.tr(
                            "popover.memory.summary", "\(MacSweepFormatters.memoryBytes(usedBytes))",
                            "\(MacSweepFormatters.memoryBytes(memory.totalBytes))",
                            "\(MacSweepFormatters.memoryBytes(memory.swapUsedBytes))")
                    )
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .lineLimit(1)
                }

                Spacer(minLength: 2)

                HStack {
                    Spacer()
                    Button(L10n.tr("common.freeUpDisk")) {
                        Task { @MainActor in
                            await telemetryStore.refreshNow()
                        }
                        openMainWindow()
                    }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .fontWeight(.semibold)
                    .foregroundStyle(MacSweepPalette.accent)
                }
            }
        }
        .onTapGesture {
            toggleSection(.memory)
        }
    }

    private var batteryCard: some View {
        let battery = telemetryStore.metrics?.snapshot.battery

        return BentoGlassCard(minHeight: 62, isSelected: selectedSection == .battery) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: batterySymbol(battery))
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.85))
                    Text(L10n.tr("common.battery"))
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                    Spacer()
                    if let battery, battery.present {
                        Text(MacSweepFormatters.percent(battery.chargePct))
                            .font(.subheadline)
                            .fontWeight(.semibold)
                            .foregroundStyle(.white)
                            .monospacedDigit()
                    }
                }

                Text(batteryHeadline(battery))
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.75))
                    .lineLimit(1)

                if settingsStore.isExpert, let battery, battery.present {
                    let health =
                        battery.healthPct.map { MacSweepFormatters.percent($0) } ?? L10n.tr("common.notAvailable")
                    let cycles = battery.cycleCount.map { L10n.tr("popover.battery.cycles", "\($0)") } ?? "—"
                    let watts = MacSweepFormatters.watts(battery.powerWatts)
                    Text(L10n.tr("popover.battery.summary", "\(health)", "\(cycles)", "\(watts)"))
                        .font(.caption2)
                        .foregroundStyle(.white.opacity(0.55))
                        .lineLimit(1)
                }
            }
        }
        .onTapGesture {
            toggleSection(.battery)
        }
    }

    private var cpuCard: some View {
        let cpu = telemetryStore.metrics?.snapshot.cpu

        return BentoGlassCard(minHeight: 62, isSelected: selectedSection == .cpu) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: "cpu")
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.85))
                    Text("CPU")
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                    Spacer()
                    if let temp = cpu?.temperatureC, temp.isFinite {
                        Text("\(Int(temp.rounded()))°C")
                            .font(.subheadline)
                            .fontWeight(.semibold)
                            .foregroundStyle(temp >= 75 ? MacSweepPalette.amberWarning : MacSweepPalette.limeFair)
                            .monospacedDigit()
                    }
                }

                Text(
                    cpu.map { L10n.tr("popover.cpu.usage", "\(MacSweepFormatters.percent($0.totalPct))") }
                        ?? L10n.tr("popover.cpu.usageUnknown")
                )
                .font(.caption)
                .foregroundStyle(.white.opacity(0.75))
                .monospacedDigit()

                if settingsStore.isExpert, let cpu {
                    Text(
                        L10n.tr(
                            "popover.cpu.split", "\(MacSweepFormatters.percent(cpu.userPct))",
                            "\(MacSweepFormatters.percent(cpu.systemPct))")
                    )
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.55))
                    .lineLimit(1)
                }
            }
        }
        .onTapGesture {
            toggleSection(.cpu)
        }
    }

    private var wifiCard: some View {
        let metrics = telemetryStore.metrics
        let net = metrics?.snapshot.network
        let wifi = metrics?.wifi
        let isAuthorized = metrics?.locationPermission.isAuthorized == true
        let speedState = telemetryStore.speedTestState

        return BentoGlassCard(minHeight: 96, isSelected: selectedSection == .network) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: (wifi?.isConnected ?? true) ? "wifi" : "network")
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.85))
                    Text(isAuthorized ? (wifi?.ssid ?? "Wi-Fi") : "Wi-Fi")
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Spacer()
                    if !isAuthorized {
                        Button {
                            telemetryStore.requestWiFiSSIDPermission()
                        } label: {
                            Image(systemName: "eye.slash")
                                .font(.caption2)
                                .foregroundStyle(MacSweepPalette.accent.opacity(0.85))
                        }
                        .buttonStyle(.plain)
                        .help(L10n.tr("settings.wifi.show"))
                    }
                }

                HStack(spacing: 5) {
                    Text("↑")
                        .foregroundStyle(.white.opacity(0.65))
                    Text(net.map { formatRate($0.txBytesPerSec) } ?? "—")
                        .foregroundStyle(.white.opacity(0.90))
                        .monospacedDigit()
                }
                .font(.caption)

                HStack(spacing: 5) {
                    Text("↓")
                        .foregroundStyle(.white.opacity(0.65))
                    Text(net.map { formatRate($0.rxBytesPerSec) } ?? "—")
                        .foregroundStyle(.white.opacity(0.90))
                        .monospacedDigit()
                }
                .font(.caption)

                if settingsStore.isExpert, let wifi {
                    let iface = net?.primaryInterface ?? wifi.interfaceName ?? "—"
                    let rssi = wifi.rssiDbm.map { "\($0) dBm" } ?? L10n.tr("common.notAvailable")
                    let txRate = wifi.txRateMbps.map { "\(Int($0.rounded())) Mbps" } ?? L10n.tr("common.notAvailable")
                    Text("\(iface) · \(rssi) · \(txRate)")
                        .font(.caption2)
                        .foregroundStyle(.white.opacity(0.55))
                        .lineLimit(1)
                }

                switch speedState {
                case .idle:
                    Spacer(minLength: 2)
                    HStack {
                        Spacer()
                        Button(L10n.tr("common.speedTest")) {
                            selectedSection = .network
                            telemetryStore.startSpeedTest()
                        }
                        .buttonStyle(.plain)
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(MacSweepPalette.accent)
                    }

                case .running:
                    Spacer(minLength: 2)
                    HStack(spacing: 6) {
                        ProgressView()
                            .controlSize(.mini)
                            .tint(MacSweepPalette.accent)
                        Text(L10n.tr("popover.speedTest.running"))
                            .font(.caption2)
                            .foregroundStyle(.white.opacity(0.75))
                            .lineLimit(1)
                        Spacer()
                        Button(L10n.tr("common.cancel")) {
                            telemetryStore.cancelSpeedTest()
                        }
                        .buttonStyle(.plain)
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(MacSweepPalette.accent)
                    }

                case .completed(let result):
                    VStack(alignment: .leading, spacing: 2) {
                        Text("↓ \(formatMbps(result.downloadMbps)) · ↑ \(formatMbps(result.uploadMbps))")
                            .font(.caption2)
                            .fontWeight(.semibold)
                            .foregroundStyle(MacSweepPalette.mintGood)
                            .monospacedDigit()
                            .lineLimit(1)

                        HStack(spacing: 4) {
                            if let rtt = result.baseRttMs {
                                let pingText = L10n.tr("popover.speedTest.ping", "\(Int(rtt.rounded()))")
                                if settingsStore.isExpert, let rpm = result.responsivenessRpm {
                                    Text(L10n.tr("popover.speedTest.pingRpm", "\(pingText)", "\(Int(rpm.rounded()))"))
                                        .font(.caption2)
                                        .foregroundStyle(.white.opacity(0.60))
                                        .monospacedDigit()
                                        .lineLimit(1)
                                } else {
                                    Text(pingText)
                                        .font(.caption2)
                                        .foregroundStyle(.white.opacity(0.60))
                                        .monospacedDigit()
                                        .lineLimit(1)
                                }
                            }
                            Spacer()
                            Button(L10n.tr("popover.speedTest.repeat")) {
                                telemetryStore.startSpeedTest()
                            }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(MacSweepPalette.accent)
                        }
                    }
                    .padding(.top, 2)

                case .failed(let message):
                    VStack(alignment: .leading, spacing: 2) {
                        Text(message)
                            .font(.caption2)
                            .foregroundStyle(MacSweepPalette.amberWarning)
                            .lineLimit(2)
                        HStack {
                            Spacer()
                            Button(L10n.tr("common.retry")) {
                                selectedSection = .network
                                telemetryStore.startSpeedTest()
                            }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(MacSweepPalette.accent)
                        }
                    }
                    .padding(.top, 2)
                }
            }
        }
        .onTapGesture {
            toggleSection(.network)
        }
    }

    private var connectedDevicesCard: some View {
        let bluetooth = telemetryStore.metrics?.bluetoothDevices ?? []
        let volumes = telemetryStore.metrics?.snapshot.externalVolumes ?? []
        let usb = telemetryStore.metrics?.snapshot.usbDevices ?? []
        let maxVisible = settingsStore.isExpert ? 4 : 2

        return BentoGlassCard(minHeight: 96, isSelected: selectedSection == .devices) {
            VStack(alignment: .leading, spacing: 5) {
                Text(L10n.tr("common.connectedDevices"))
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)
                    .lineLimit(1)

                if bluetooth.isEmpty && volumes.isEmpty && usb.isEmpty {
                    Text(L10n.tr("popover.devices.none"))
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.60))
                } else {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(Array(bluetooth.prefix(maxVisible))) { device in
                            HStack(spacing: 6) {
                                Image(systemName: "dot.radiowaves.left.and.right")
                                    .font(.caption2)
                                    .foregroundStyle(.white.opacity(0.72))
                                Text(device.name)
                                    .font(.caption)
                                    .foregroundStyle(.white.opacity(0.92))
                                    .lineLimit(1)
                                Spacer()
                                if let pct = device.batteryPercent {
                                    Text("\(pct)%")
                                        .font(.caption)
                                        .foregroundStyle(.white.opacity(0.85))
                                        .monospacedDigit()
                                }
                            }
                        }

                        ForEach(Array(volumes.prefix(maxVisible))) { vol in
                            HStack(spacing: 6) {
                                Image(systemName: "externaldrive.fill")
                                    .font(.caption2)
                                    .foregroundStyle(.white.opacity(0.72))
                                Text(vol.name)
                                    .font(.caption)
                                    .foregroundStyle(.white.opacity(0.92))
                                    .lineLimit(1)
                                Spacer()
                                Button {
                                    telemetryStore.ejectVolume(mountPath: vol.mountPath)
                                } label: {
                                    Image(systemName: "eject.fill")
                                        .font(.caption2)
                                        .foregroundStyle(MacSweepPalette.accent)
                                }
                                .buttonStyle(.plain)
                                .help(L10n.tr("popover.devices.eject", "\(vol.name)"))
                            }
                        }

                        if bluetooth.isEmpty && volumes.isEmpty {
                            ForEach(Array(usb.prefix(maxVisible).enumerated()), id: \.offset) { _, dev in
                                HStack(spacing: 6) {
                                    Image(systemName: "cable.connector")
                                        .font(.caption2)
                                        .foregroundStyle(.white.opacity(0.72))
                                    Text(dev.name)
                                        .font(.caption)
                                        .foregroundStyle(.white.opacity(0.92))
                                        .lineLimit(1)
                                    Spacer()
                                }
                            }
                        }
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .onTapGesture {
            toggleSection(.devices)
        }
    }

    // MARK: - Il consiglio di oggi

    private var tipOfTodaySection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L10n.tr("popover.tip.title"))
                .font(.subheadline)
                .fontWeight(.semibold)
                .foregroundStyle(.white.opacity(0.92))

            if !smartScanStore.fdaGranted {
                tipCard(
                    badgeColor: MacSweepPalette.amberWarning,
                    badgeSymbol: "lock.fill",
                    title: L10n.tr("popover.tip.fda.title"),
                    body:
                        L10n.tr("popover.tip.fda.body"),
                    buttonTitle: L10n.tr("popover.tip.fda.action")
                ) {
                    workspaceActions.openFullDiskAccessSettings()
                }
            } else if highSecurityCount > 0 {
                tipCard(
                    badgeColor: MacSweepPalette.amberWarning,
                    badgeSymbol: "exclamationmark.triangle.fill",
                    title: L10n.tr("popover.tip.security.title", "\(highSecurityCount)"),
                    body: L10n.tr("popover.tip.security.body"),
                    buttonTitle: L10n.tr("popover.tip.security.action")
                ) {
                    openMainWindow()
                }
            } else {
                tipCard(
                    badgeColor: MacSweepPalette.mintGood,
                    badgeSymbol: "sparkles",
                    title: L10n.tr("popover.tip.fast.title"),
                    body: L10n.tr("popover.tip.fast.body"),
                    buttonTitle: L10n.tr("common.quickScan")
                ) {
                    openMainWindowAndStartScan()
                }
            }
        }
    }

    /// Renders a recommendation banner card in the overlay footer with a quick action button.
    private func tipCard(
        badgeColor: Color,
        badgeSymbol: String,
        title: String,
        body: String,
        buttonTitle: String,
        action: @escaping () -> Void
    ) -> some View {
        TipCard(
            badgeColor: badgeColor, badgeSymbol: badgeSymbol, title: title, message: body,
            buttonTitle: buttonTitle, action: action)
    }

    // MARK: - Footer Bar

    private var footerBar: some View {
        HStack {
            Button {
                openMainWindowAndStartScan()
            } label: {
                Image(systemName: "sparkles")
                    .font(.system(size: 13, weight: .medium))
                    .frame(width: 28, height: 26)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(MacSweepPalette.pillFill)
                    )
                    .foregroundStyle(.white.opacity(0.9))
            }
            .buttonStyle(.plain)
            .help(L10n.tr("common.quickScan"))

            Spacer()

            Button(L10n.tr("common.openMacSweep")) {
                openMainWindow()
            }
            .buttonStyle(.plain)
            .font(.subheadline)
            .fontWeight(.medium)
            .foregroundStyle(.white)

            Spacer()

            Button {
                selectedSection = nil
                showInlineSettings = true
            } label: {
                Image(systemName: "gearshape.fill")
                    .font(.system(size: 13, weight: .medium))
                    .frame(width: 28, height: 26)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(MacSweepPalette.pillFill)
                    )
                    .foregroundStyle(.white.opacity(0.9))
            }
            .buttonStyle(.plain)
            .help(L10n.tr("popover.settings.help"))
        }
    }

    /// Displays a dismissible inline error banner for telemetry or action failures.
    private func errorBanner(_ message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(MacSweepPalette.amberWarning)
                .font(.caption)
            Text(message)
                .font(.caption)
                .foregroundStyle(.white)
                .lineLimit(2)
            Spacer()
            Button {
                telemetryStore.clearError()
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.white.opacity(0.65))
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(MacSweepPalette.amberWarning.opacity(0.18))
        )
    }

    // MARK: - Helpers

    /// Toggles the expanded detail panel next to the overlay for the chosen dashboard tile.
    private func toggleSection(_ section: OverlayDetailSection) {
        withAnimation(.easeInOut(duration: 0.15)) {
            if selectedSection == section {
                selectedSection = nil
            } else {
                selectedSection = section
            }
        }
    }

    /// Opens the main MacSweep window, brings it forward, and dismisses the popover.
    private func openMainWindow() {
        openWindow(id: "main")
        onActivateMainWindow()
        dismiss()
    }

    /// Opens the main window and kicks off an immediate Smart Scan.
    private func openMainWindowAndStartScan() {
        openWindow(id: "main")
        onActivateMainWindow()
        dismiss()
        Task { @MainActor in
            await smartScanStore.startSmartScan()
        }
    }

    /// Selects the SF Symbol representing current battery charge and AC/charging state.
    private func batterySymbol(_ battery: BatteryMetrics?) -> String {
        guard let battery, battery.present else {
            return "powerplug.fill"
        }
        if battery.state == .charging {
            return "battery.100.bolt"
        }
        switch battery.chargePct {
        case 75...: return "battery.100"
        case 50..<75: return "battery.75"
        case 25..<50: return "battery.50"
        default: return "battery.25"
        }
    }

    /// Builds a short Italian status headline describing battery charge state and ETA.
    private func batteryHeadline(_ battery: BatteryMetrics?) -> String {
        guard let battery else { return L10n.tr("popover.battery.unknown") }
        guard battery.present else { return L10n.tr("common.acPower") }
        if battery.state == .charged {
            return L10n.tr("common.fullyCharged")
        }
        let base = MacSweepFormatters.batteryStateLabel(battery.state)
        if let eta = MacSweepFormatters.durationMinutes(battery.timeRemainingMins) {
            return "\(base) (\(eta))"
        }
        return base
    }

    /// Formats a byte-per-second rate string for overlay Wi-Fi tile readouts.
    private func formatRate(_ bytesPerSec: UInt64) -> String {
        let formatted = MacSweepFormatters.fileBytes(bytesPerSec)
        return "\(formatted)/sec"
    }

    /// Formats Mbps throughput values cleanly for compact overlay pills.
    private func formatMbps(_ mbps: Double) -> String {
        guard mbps.isFinite, mbps >= 0 else { return "0 Mbps" }
        if mbps >= 100 {
            return "\(Int(mbps.rounded())) Mbps"
        }
        return String(format: "%.1f Mbps", locale: L10n.locale, mbps)
    }
}

private struct BentoGlassCard<Content: View>: View {
    let minHeight: CGFloat
    var isSelected: Bool = false
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(11)
            .frame(maxWidth: .infinity, minHeight: minHeight, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .fill(isSelected ? MacSweepPalette.cardSelectedFill : MacSweepPalette.cardFill)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .strokeBorder(
                        isSelected ? MacSweepPalette.selectionStroke : MacSweepPalette.cardStroke,
                        lineWidth: isSelected ? 2 : 1
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
    }
}

/// "Tip of today" card: badge, title, explanation and one action.
struct TipCard: View {
    let badgeColor: Color
    let badgeSymbol: String
    let title: String
    let message: String
    let buttonTitle: String
    let action: () -> Void

    var body: some View {
        BentoGlassCard(minHeight: 88) {
            HStack(alignment: .top, spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(badgeColor)
                        .frame(width: 28, height: 28)
                    Image(systemName: badgeSymbol)
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(.white)
                }
                .padding(.top, 2)

                VStack(alignment: .leading, spacing: 6) {
                    Text(title)
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)

                    Text(message)
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.75))
                        .fixedSize(horizontal: false, vertical: true)

                    HStack {
                        Spacer()
                        Button(buttonTitle, action: action)
                            .buttonStyle(.plain)
                            .font(.caption)
                            .fontWeight(.semibold)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 5)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(MacSweepPalette.pillFill)
                            )
                            .foregroundStyle(.white)
                    }
                    .padding(.top, 2)
                }
            }
        }
        // Without this the popover may shrink the card to its minimum height while the text and
        // button keep their size and spill over the border.
        .fixedSize(horizontal: false, vertical: true)
    }
}
