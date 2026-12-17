import AppKit
import SwiftUI

/// Left-hand detail panel matching CleanMyMac's interactive section drilldowns.
@MainActor
struct OverlaySectionDetailView: View {
    let section: OverlayDetailSection
    let telemetryStore: TelemetryStore
    let smartScanStore: SmartScanStore
    let settingsStore: AppSettingsStore
    let workspaceActions: any WorkspaceActionsProvider
    let onOpenMainWindowAndScan: () -> Void
    let onOpenMainWindow: () -> Void
    let onClose: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(sectionTitle)
                    .font(.system(size: 16, weight: .bold))
                    .foregroundStyle(.white)
                Spacer()
                Button(action: onClose) {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 15))
                        .foregroundStyle(.white.opacity(0.45))
                }
                .buttonStyle(.plain)
                .help(L10n.tr("detail.close"))
            }

            ScrollView(.vertical, showsIndicators: false) {
                switch section {
                case .storage:
                    storageDetail
                case .memory:
                    memoryDetail
                case .battery:
                    batteryDetail
                case .cpu:
                    cpuDetail
                case .network:
                    networkDetail
                case .devices:
                    devicesDetail
                }
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .padding(16)
        .frame(width: 376)
        .frame(minHeight: 540, maxHeight: .infinity, alignment: .topLeading)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(MacSweepPalette.backdropGradient)
        )
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
        )
        .preferredColorScheme(.dark)
    }

    private var sectionTitle: String {
        switch section {
        case .storage: return "Macintosh HD"
        case .memory: return L10n.tr("common.memory")
        case .battery: return L10n.tr("common.battery")
        case .cpu: return "CPU"
        case .network: return L10n.tr("detail.network.title")
        case .devices: return L10n.tr("common.connectedDevices")
        }
    }

    // MARK: - Storage Detail

    private var storageDetail: some View {
        let storage = telemetryStore.metrics?.snapshot.storage
        let purgeable = telemetryStore.metrics?.storagePurgeable
        let total = storage?.totalBytes ?? 0
        let available = storage.map { max($0.availableBytes, purgeable?.importantAvailableBytes ?? 0) } ?? 0
        let usedFraction =
            total > 0 && total >= available
            ? Double(total - available) / Double(total)
            : 0
        let freePct = total > 0 ? Int(((Double(available) / Double(total)) * 100.0).rounded()) : 0
        let lowSpace = freePct < 20

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 16) {
                SegmentedDonutChart(
                    segments: [
                        DonutSegment(value: usedFraction, color: .white.opacity(0.92))
                    ],
                    trackColor: .white.opacity(0.16),
                    lineWidth: 16,
                    size: 132
                ) {
                    VStack(spacing: 2) {
                        Text(MacSweepFormatters.fileBytes(available))
                            .font(.system(size: 17, weight: .bold))
                            .foregroundStyle(
                                lowSpace ? MacSweepPalette.critical : MacSweepPalette.mintGood
                            )
                            .monospacedDigit()
                            .minimumScaleFactor(0.75)
                            .lineLimit(1)
                        Text(L10n.tr("detail.disk.ofTotalAvailable", "\(MacSweepFormatters.fileBytes(total))"))
                            .font(.caption2)
                            .foregroundStyle(.white.opacity(0.72))
                            .multilineTextAlignment(.center)
                    }
                    .padding(.horizontal, 14)
                }

                VStack(alignment: .leading, spacing: 10) {
                    if !smartScanStore.fdaGranted {
                        Text(
                            L10n.tr("detail.disk.fdaHint")
                        )
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.84))
                        .fixedSize(horizontal: false, vertical: true)

                        Button {
                            workspaceActions.openFullDiskAccessSettings()
                        } label: {
                            Text(L10n.tr("common.allowAccess"))
                                .font(.caption)
                                .fontWeight(.semibold)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 6)
                                .background(
                                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                                        .fill(MacSweepPalette.highlightYellow)
                                )
                                .foregroundStyle(Color.black.opacity(0.88))
                        }
                        .buttonStyle(.plain)
                    } else {
                        Text(
                            L10n.tr("detail.disk.fdaActive")
                        )
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.84))
                        .fixedSize(horizontal: false, vertical: true)

                        Button {
                            onOpenMainWindowAndScan()
                        } label: {
                            Text(L10n.tr("common.quickScan"))
                                .font(.caption)
                                .fontWeight(.semibold)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 6)
                                .background(
                                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                                        .fill(MacSweepPalette.accent)
                                )
                                .foregroundStyle(Color.black.opacity(0.88))
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            HStack(spacing: 10) {
                DetailInfoCard(
                    symbol: "sparkles",
                    title: L10n.tr("detail.disk.purgeable"),
                    valueText: MacSweepFormatters.fileBytes(purgeable?.purgeableBytes ?? 0),
                    valueColor: .white,
                    description: L10n.tr("detail.disk.purgeableHint"),
                    ctaTitle: L10n.tr("detail.disk.freeUp"),
                    onCta: onOpenMainWindowAndScan
                )

                DetailInfoCard(
                    symbol: "internaldrive.fill",
                    title: L10n.tr("common.available"),
                    valueText: "\(freePct)%",
                    valueColor: lowSpace ? MacSweepPalette.amberWarning : MacSweepPalette.mintGood,
                    description: lowSpace
                        ? L10n.tr("detail.disk.low")
                        : L10n.tr("detail.disk.ok")
                )
            }

            VStack(alignment: .leading, spacing: 8) {
                Text(L10n.tr("detail.disk.components"))
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)

                DetailGlassCard {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            Image(systemName: "trash.fill")
                                .foregroundStyle(.white.opacity(0.85))
                            Text(L10n.tr("common.trash"))
                                .font(.subheadline)
                                .fontWeight(.semibold)
                                .foregroundStyle(.white)
                        }

                        if !smartScanStore.fdaGranted {
                            Text(L10n.tr("detail.disk.trashNeedsFDA"))
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.76))
                                .fixedSize(horizontal: false, vertical: true)

                            HStack {
                                Spacer()
                                Button(L10n.tr("detail.disk.allowShort")) {
                                    workspaceActions.openFullDiskAccessSettings()
                                }
                                .buttonStyle(.plain)
                                .font(.caption)
                                .fontWeight(.semibold)
                                .foregroundStyle(MacSweepPalette.accent)
                            }
                        } else {
                            Text(L10n.tr("detail.disk.trashReady"))
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.76))
                                .fixedSize(horizontal: false, vertical: true)

                            HStack {
                                Spacer()
                                Button(L10n.tr("detail.disk.openCleanup")) {
                                    onOpenMainWindowAndScan()
                                }
                                .buttonStyle(.plain)
                                .font(.caption)
                                .fontWeight(.semibold)
                                .foregroundStyle(MacSweepPalette.accent)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Memory Detail

    private var memoryDetail: some View {
        let memory = telemetryStore.metrics?.snapshot.memory
        let total = memory?.totalBytes ?? 0
        let available = memory?.availableBytes ?? 0
        let hasAppBreakdown = (memory?.appBytes ?? 0) > 0
        let appOrActive = memory.map { MacSweepFormatters.appMemoryBytes($0) } ?? 0
        let wired = memory?.wiredBytes ?? 0
        let compressed = memory?.compressedBytes ?? 0
        let cachedFiles = memory?.cachedFilesBytes ?? 0
        let swapUsed = memory?.swapUsedBytes ?? 0

        let appFrac = total > 0 ? Double(appOrActive) / Double(total) : 0
        let wiredFrac = total > 0 ? Double(wired) / Double(total) : 0
        let compressedFrac = total > 0 ? Double(compressed) / Double(total) : 0

        let pressurePct = memory.flatMap { MacSweepFormatters.memoryPressurePercent($0) }
        let isPressureHigh = (memory?.pressure != nil && memory?.pressure != .normal) || ((pressurePct ?? 0) >= 75)
        let pressureColor: Color = {
            switch memory?.pressure {
            case .warning: return MacSweepPalette.amberWarning
            case .critical: return MacSweepPalette.critical
            default: return MacSweepPalette.mintGood
            }
        }()

        let activeColor = MacSweepPalette.accent
        let wiredColor = MacSweepPalette.mintGood
        let compressedColor = MacSweepPalette.amberWarning

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 16) {
                SegmentedDonutChart(
                    segments: [
                        DonutSegment(value: appFrac, color: activeColor),
                        DonutSegment(value: wiredFrac, color: wiredColor),
                        DonutSegment(value: compressedFrac, color: compressedColor),
                    ],
                    trackColor: .white.opacity(0.12),
                    lineWidth: 16,
                    size: 132
                ) {
                    VStack(spacing: 2) {
                        Text(MacSweepFormatters.memoryBytes(available))
                            .font(.system(size: 17, weight: .bold))
                            .foregroundStyle(.white)
                            .monospacedDigit()
                            .minimumScaleFactor(0.75)
                            .lineLimit(1)
                        Text(L10n.tr("detail.memory.ofTotalAvailable", "\(MacSweepFormatters.memoryBytes(total))"))
                            .font(.caption2)
                            .foregroundStyle(.white.opacity(0.72))
                            .multilineTextAlignment(.center)
                    }
                    .padding(.horizontal, 14)
                }

                VStack(alignment: .leading, spacing: 8) {
                    legendRow(
                        color: activeColor,
                        label: hasAppBreakdown ? L10n.tr("detail.memory.app") : L10n.tr("detail.memory.active"),
                        value: MacSweepFormatters.memoryBytes(appOrActive))
                    legendRow(
                        color: wiredColor, label: L10n.tr("detail.memory.wired"),
                        value: MacSweepFormatters.memoryBytes(wired))
                    legendRow(
                        color: compressedColor, label: L10n.tr("detail.memory.compressed"),
                        value: MacSweepFormatters.memoryBytes(compressed))
                    if cachedFiles > 0 {
                        legendRow(
                            color: .white.opacity(0.40), label: L10n.tr("detail.memory.cachedFiles"),
                            value: MacSweepFormatters.memoryBytes(cachedFiles))
                    }
                }
            }

            HStack(spacing: 10) {
                DetailInfoCard(
                    symbol: "gauge.with.dots.needle.33percent",
                    title: L10n.tr("detail.memory.pressure"),
                    valueText: pressurePct.map { "\($0)%" } ?? "—",
                    valueColor: pressureColor,
                    description: isPressureHigh
                        ? L10n.tr("detail.memory.pressureHigh")
                        : L10n.tr("detail.memory.pressureOk"),
                    ctaTitle: L10n.tr("detail.refresh"),
                    onCta: {
                        Task { @MainActor in
                            await telemetryStore.refreshNow()
                        }
                    }
                )

                DetailInfoCard(
                    symbol: "arrow.left.arrow.right.square",
                    title: L10n.tr("detail.memory.swap"),
                    valueText: MacSweepFormatters.memoryBytes(swapUsed),
                    valueColor: .white,
                    description: L10n.tr("detail.memory.swapHint"),
                    ctaTitle: L10n.tr("detail.openMacSweepLink"),
                    onCta: onOpenMainWindow
                )
            }

            TopResourceAppsList(
                apps: telemetryStore.topMemoryApps,
                metricMode: .memory,
                onTerminate: { pid in
                    telemetryStore.terminateApp(pid: pid)
                }
            )
        }
    }

    // MARK: - Battery Detail

    private var batteryDetail: some View {
        let battery = telemetryStore.metrics?.snapshot.battery
        let chargePct = battery?.chargePct ?? 0
        let extra = telemetryStore.batteryExtra
        let cycles = battery?.cycleCount
        let designCycles = extra.designCycleCount ?? 1000
        let tempText =
            extra.temperatureC.map { "\(Int($0.rounded()))°C" }
            ?? battery?.powerWatts.map { MacSweepFormatters.watts($0) }
            ?? L10n.tr("common.notAvailable")

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 16) {
                SegmentedTickGauge(
                    fraction: battery?.present == true ? max(0, min(1, chargePct / 100.0)) : 0,
                    activeColor: MacSweepPalette.mintGood,
                    inactiveColor: .white.opacity(0.14),
                    size: 132
                ) {
                    if let battery, battery.present {
                        Text("\(Int(battery.chargePct.rounded())) %")
                            .font(.system(size: 20, weight: .bold))
                            .foregroundStyle(.white)
                            .monospacedDigit()
                    } else {
                        Image(systemName: "powerplug.fill")
                            .font(.title2)
                            .foregroundStyle(.white.opacity(0.85))
                    }
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text(batteryHeadlineText(battery))
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)

                    Text(batterySourceSubtitle(battery))
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.75))
                        .fixedSize(horizontal: false, vertical: true)

                    if let cycles {
                        VStack(alignment: .leading, spacing: 1) {
                            Text("\(cycles) / \(designCycles)")
                                .font(.subheadline)
                                .fontWeight(.bold)
                                .foregroundStyle(.white)
                                .monospacedDigit()
                            Text(L10n.tr("detail.battery.cycles"))
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.70))
                        }
                    }
                }
            }

            HStack(spacing: 10) {
                let healthValue = battery?.healthPct.map { "\(Int($0.rounded()))%" } ?? L10n.tr("common.notAvailable")
                DetailInfoCard(
                    symbol: "heart.fill",
                    title: L10n.tr("common.status"),
                    valueText: healthValue,
                    valueColor: .white,
                    description: battery?.healthPct.map {
                        $0 >= 80
                            ? L10n.tr("detail.battery.healthGood")
                            : L10n.tr("detail.battery.healthWorn")
                    } ?? L10n.tr("detail.battery.noBattery")
                )

                let isHot = (extra.temperatureC ?? 0) >= 40.0
                DetailInfoCard(
                    symbol: "thermometer.medium",
                    title: extra.temperatureC != nil ? L10n.tr("common.temperature") : L10n.tr("detail.battery.power"),
                    valueText: tempText,
                    valueColor: isHot ? MacSweepPalette.amberWarning : MacSweepPalette.mintGood,
                    description: isHot
                        ? L10n.tr("detail.battery.hot")
                        : L10n.tr("detail.battery.tempOk")
                )
            }

            TopResourceAppsList(
                apps: telemetryStore.topCpuApps,
                metricMode: .cpu,
                onTerminate: { pid in
                    telemetryStore.terminateApp(pid: pid)
                }
            )
        }
    }

    // MARK: - CPU Detail

    private var cpuDetail: some View {
        let cpu = telemetryStore.metrics?.snapshot.cpu
        let userPct = cpu?.userPct ?? 0
        let sysPct = cpu?.systemPct ?? 0
        let totalPct = cpu?.totalPct ?? 0
        let idlePct = max(0, 100.0 - totalPct)
        let userColor = MacSweepPalette.accent
        let sysColor = MacSweepPalette.amberWarning

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 16) {
                SegmentedDonutChart(
                    segments: [
                        DonutSegment(value: userPct / 100.0, color: userColor),
                        DonutSegment(value: sysPct / 100.0, color: sysColor),
                    ],
                    trackColor: .white.opacity(0.12),
                    lineWidth: 16,
                    size: 132
                ) {
                    VStack(spacing: 2) {
                        Text(MacSweepFormatters.percent(totalPct))
                            .font(.system(size: 20, weight: .bold))
                            .foregroundStyle(.white)
                            .monospacedDigit()
                        Text(L10n.tr("detail.cpu.usage"))
                            .font(.caption2)
                            .foregroundStyle(.white.opacity(0.72))
                    }
                }

                VStack(alignment: .leading, spacing: 10) {
                    legendRow(
                        color: userColor, label: L10n.tr("detail.cpu.user"),
                        value: MacSweepFormatters.percent(userPct, decimals: 1))
                    legendRow(
                        color: sysColor, label: L10n.tr("detail.cpu.system"),
                        value: MacSweepFormatters.percent(sysPct, decimals: 1))
                    legendRow(
                        color: .white.opacity(0.35), label: L10n.tr("detail.cpu.idle"),
                        value: MacSweepFormatters.percent(idlePct, decimals: 1))
                }
            }

            DetailGlassCard {
                HStack(spacing: 8) {
                    Image(systemName: "clock")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.82))
                    Text(L10n.tr("detail.cpu.uptime"))
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                    Spacer()
                    let uptimeText =
                        cpu.flatMap { $0.uptimeSeconds > 0 ? MacSweepFormatters.uptimeDuration($0.uptimeSeconds) : nil }
                        ?? L10n.tr("common.notAvailable")
                    Text(uptimeText)
                        .font(.caption)
                        .fontWeight(.bold)
                        .foregroundStyle(MacSweepPalette.mintGood)
                        .monospacedDigit()
                }
            }

            HStack(alignment: .top, spacing: 10) {
                let temp = cpu?.temperatureC
                let tempColor: Color = {
                    guard let temp else { return .white.opacity(0.75) }
                    return temp >= 75 ? MacSweepPalette.amberWarning : MacSweepPalette.mintGood
                }()
                DetailInfoCard(
                    symbol: "thermometer.high",
                    title: L10n.tr("common.temperature"),
                    valueText: temp.map { "\(Int($0.rounded()))°C" } ?? L10n.tr("common.notAvailable"),
                    valueColor: tempColor,
                    description: temp.map {
                        $0 >= 75
                            ? L10n.tr("detail.cpu.hot")
                            : L10n.tr("detail.cpu.tempOk", "\(cpu?.tempSensorCount ?? 0)")
                    } ?? L10n.tr("detail.cpu.noSensors")
                )

                DetailGlassCard(minHeight: 112) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Image(systemName: "waveform.path.ecg")
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.8))
                            Text(L10n.tr("detail.cpu.trend"))
                                .font(.caption)
                                .fontWeight(.semibold)
                                .foregroundStyle(.white)
                            Spacer()
                            Text(MacSweepFormatters.percent(totalPct))
                                .font(.caption)
                                .fontWeight(.bold)
                                .foregroundStyle(MacSweepPalette.accent)
                                .monospacedDigit()
                        }

                        Spacer(minLength: 2)

                        SparklineChart(
                            values: telemetryStore.cpuHistory,
                            lineColor: MacSweepPalette.accent,
                            minUpperBound: 100
                        )
                        .frame(height: 60)
                    }
                }
            }

            TopResourceAppsList(
                apps: telemetryStore.topCpuApps,
                metricMode: .cpu,
                onTerminate: { pid in
                    telemetryStore.terminateApp(pid: pid)
                }
            )
        }
    }

    // MARK: - Network Detail

    private var networkDetail: some View {
        let metrics = telemetryStore.metrics
        let net = metrics?.snapshot.network
        let wifi = metrics?.wifi
        let isAuthorized = metrics?.locationPermission.isAuthorized == true
        let speedState = telemetryStore.speedTestState

        return VStack(alignment: .leading, spacing: 12) {
            DetailGlassCard {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        Image(systemName: (wifi?.isConnected ?? true) ? "wifi" : "network")
                            .font(.title3)
                            .foregroundStyle(.white.opacity(0.9))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(isAuthorized ? (wifi?.ssid ?? "Wi-Fi") : "Wi-Fi")
                                .font(.subheadline)
                                .fontWeight(.semibold)
                                .foregroundStyle(.white)
                            Text(networkSubtitle(net: net, wifi: wifi))
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.70))
                        }
                        Spacer()
                    }

                    if !isAuthorized {
                        Text(
                            L10n.tr("detail.wifi.locationHint")
                        )
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.76))
                        .fixedSize(horizontal: false, vertical: true)

                        HStack {
                            Spacer()
                            Button(L10n.tr("common.allowAccess")) {
                                telemetryStore.requestWiFiSSIDPermission()
                            }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(MacSweepPalette.accent)
                        }
                    }
                }
            }

            HStack(spacing: 10) {
                LiveSparklineCard(
                    title: L10n.tr("detail.network.download"),
                    sessionTotal: MacSweepFormatters.fileBytes(telemetryStore.sessionRxBytes),
                    liveRate: "\(MacSweepFormatters.fileBytes(net?.rxBytesPerSec ?? 0))/sec",
                    values: telemetryStore.networkRxHistory.map(Double.init),
                    lineColor: MacSweepPalette.accent
                )

                LiveSparklineCard(
                    title: L10n.tr("detail.network.upload"),
                    sessionTotal: MacSweepFormatters.fileBytes(telemetryStore.sessionTxBytes),
                    liveRate: "\(MacSweepFormatters.fileBytes(net?.txBytesPerSec ?? 0))/sec",
                    values: telemetryStore.networkTxHistory.map(Double.init),
                    lineColor: MacSweepPalette.amberWarning
                )
            }

            VStack(alignment: .leading, spacing: 10) {
                Text(L10n.tr("detail.network.test"))
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)

                HStack(alignment: .center, spacing: 16) {
                    Button {
                        switch speedState {
                        case .running:
                            telemetryStore.cancelSpeedTest()
                        case .idle, .completed, .failed:
                            telemetryStore.startSpeedTest()
                        }
                    } label: {
                        SegmentedTickGauge(
                            fraction: speedGaugeFraction(speedState),
                            activeColor: MacSweepPalette.accent,
                            inactiveColor: .white.opacity(0.16),
                            size: 108
                        ) {
                            speedGaugeCenter(speedState)
                        }
                    }
                    .buttonStyle(.plain)

                    VStack(alignment: .leading, spacing: 6) {
                        switch speedState {
                        case .idle:
                            Text(L10n.tr("detail.network.ready"))
                                .font(.subheadline)
                                .fontWeight(.bold)
                                .foregroundStyle(.white)
                            Text(L10n.tr("detail.network.explain"))
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.75))
                                .fixedSize(horizontal: false, vertical: true)
                            Button(L10n.tr("detail.network.start")) {
                                telemetryStore.startSpeedTest()
                            }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(MacSweepPalette.accent)

                        case .running:
                            Text(L10n.tr("detail.network.measuring"))
                                .font(.subheadline)
                                .fontWeight(.bold)
                                .foregroundStyle(MacSweepPalette.accent)
                            Text(L10n.tr("detail.network.running"))
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.75))
                                .fixedSize(horizontal: false, vertical: true)
                            Button(L10n.tr("common.cancel")) {
                                telemetryStore.cancelSpeedTest()
                            }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(MacSweepPalette.amberWarning)

                        case .completed(let result):
                            Text("\(formatMbpsValue(result.downloadMbps)) Mbps")
                                .font(.subheadline)
                                .fontWeight(.bold)
                                .foregroundStyle(.white)
                                .monospacedDigit()

                            let uploadText = "↑ \(formatMbpsValue(result.uploadMbps)) Mbps"
                            let pingText = result.baseRttMs.map { " · Ping \(Int($0.rounded())) ms" } ?? ""
                            Text("\(uploadText)\(pingText)")
                                .font(.caption2)
                                .foregroundStyle(MacSweepPalette.accent)
                                .monospacedDigit()

                            Text(L10n.tr("detail.network.suitableFor"))
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.75))

                            ForEach(NetworkSuitabilityItem.evaluate(result: result)) { item in
                                HStack(spacing: 5) {
                                    Image(systemName: item.isSuitable ? "checkmark" : "xmark")
                                        .font(.system(size: 10, weight: .bold))
                                        .foregroundStyle(
                                            item.isSuitable ? MacSweepPalette.mintGood : .white.opacity(0.45))
                                    Text(item.label)
                                        .font(.caption2)
                                        .foregroundStyle(item.isSuitable ? .white.opacity(0.90) : .white.opacity(0.50))
                                }
                            }

                        case .failed(let message):
                            Text(L10n.tr("detail.network.failed"))
                                .font(.subheadline)
                                .fontWeight(.bold)
                                .foregroundStyle(MacSweepPalette.amberWarning)
                            Text(message)
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.75))
                                .lineLimit(3)
                            Button(L10n.tr("common.retry")) {
                                telemetryStore.startSpeedTest()
                            }
                            .buttonStyle(.plain)
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(MacSweepPalette.accent)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Devices Detail

    private var devicesDetail: some View {
        let bluetooth = telemetryStore.metrics?.bluetoothDevices ?? []
        let volumes = telemetryStore.metrics?.snapshot.externalVolumes ?? []
        let usb = (telemetryStore.metrics?.snapshot.usbDevices ?? []).filter { !$0.isInternal }

        return VStack(alignment: .leading, spacing: 14) {
            if bluetooth.isEmpty && usb.isEmpty {
                DetailGlassCard {
                    Text(L10n.tr("detail.devices.none"))
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.70))
                }
            } else {
                let columns = [
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10),
                ]
                LazyVGrid(columns: columns, spacing: 10) {
                    ForEach(bluetooth) { device in
                        DetailGlassCard {
                            VStack(alignment: .leading, spacing: 10) {
                                HStack(spacing: 8) {
                                    if let pct = device.batteryPercent {
                                        ZStack {
                                            Circle()
                                                .stroke(.white.opacity(0.15), lineWidth: 3)
                                                .frame(width: 28, height: 28)
                                            Circle()
                                                .trim(from: 0, to: max(0, min(1, Double(pct) / 100.0)))
                                                .stroke(
                                                    MacSweepPalette.mintGood,
                                                    style: StrokeStyle(lineWidth: 3, lineCap: .round)
                                                )
                                                .rotationEffect(.degrees(-90))
                                                .frame(width: 28, height: 28)
                                            Image(systemName: "dot.radiowaves.left.and.right")
                                                .font(.system(size: 10))
                                                .foregroundStyle(.white.opacity(0.85))
                                        }
                                        Spacer()
                                        Text("\(pct)%")
                                            .font(.headline)
                                            .fontWeight(.bold)
                                            .foregroundStyle(.white)
                                            .monospacedDigit()
                                    } else {
                                        Circle()
                                            .fill(MacSweepPalette.primaryAction.opacity(0.55))
                                            .frame(width: 26, height: 26)
                                            .overlay(
                                                Image(systemName: "antenna.radiowaves.left.and.right")
                                                    .font(.system(size: 11, weight: .semibold))
                                                    .foregroundStyle(.white)
                                            )
                                        Text(L10n.tr("detail.devices.noBatteryData"))
                                            .font(.caption2)
                                            .foregroundStyle(.white.opacity(0.68))
                                            .lineLimit(2)
                                    }
                                }

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(device.name)
                                        .font(.subheadline)
                                        .fontWeight(.semibold)
                                        .foregroundStyle(.white)
                                        .lineLimit(1)
                                    Text("Bluetooth")
                                        .font(.caption2)
                                        .foregroundStyle(.white.opacity(0.65))
                                }
                            }
                        }
                    }

                    ForEach(Array(usb.enumerated()), id: \.offset) { _, dev in
                        DetailGlassCard {
                            VStack(alignment: .leading, spacing: 10) {
                                HStack {
                                    Image(systemName: "cable.connector")
                                        .foregroundStyle(MacSweepPalette.accent)
                                    Spacer()
                                    if let speed = dev.speedMbps {
                                        Text("\(speed) Mbps")
                                            .font(.caption2)
                                            .foregroundStyle(.white.opacity(0.75))
                                            .monospacedDigit()
                                    }
                                }
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(dev.name)
                                        .font(.subheadline)
                                        .fontWeight(.semibold)
                                        .foregroundStyle(.white)
                                        .lineLimit(1)
                                    Text(dev.vendor ?? "USB")
                                        .font(.caption2)
                                        .foregroundStyle(.white.opacity(0.65))
                                        .lineLimit(1)
                                }
                            }
                        }
                    }
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                Text(L10n.tr("detail.devices.externalDrives"))
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)

                if volumes.isEmpty {
                    Text(L10n.tr("detail.devices.externalDrivesHint"))
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.65))
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 20)
                } else {
                    ForEach(volumes) { vol in
                        DetailGlassCard {
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Image(systemName: "externaldrive.fill")
                                        .foregroundStyle(.white.opacity(0.85))
                                    Text(vol.name)
                                        .font(.subheadline)
                                        .fontWeight(.semibold)
                                        .foregroundStyle(.white)
                                    Spacer()
                                    Button(L10n.tr("detail.devices.eject")) {
                                        telemetryStore.ejectVolume(mountPath: vol.mountPath)
                                    }
                                    .buttonStyle(.plain)
                                    .font(.caption)
                                    .fontWeight(.semibold)
                                    .foregroundStyle(MacSweepPalette.accent)
                                }

                                let used = vol.totalBytes >= vol.freeBytes ? vol.totalBytes - vol.freeBytes : 0
                                let frac = MacSweepFormatters.usedFraction(used: used, total: vol.totalBytes)
                                GeometryReader { geo in
                                    ZStack(alignment: .leading) {
                                        Capsule().fill(.white.opacity(0.14))
                                        Capsule()
                                            .fill(MacSweepPalette.accent)
                                            .frame(width: geo.size.width * frac)
                                    }
                                }
                                .frame(height: 5)

                                Text(
                                    L10n.tr(
                                        "detail.devices.volumeSpace", "\(MacSweepFormatters.fileBytes(vol.freeBytes))",
                                        "\(MacSweepFormatters.fileBytes(vol.totalBytes))")
                                )
                                .font(.caption2)
                                .foregroundStyle(.white.opacity(0.70))
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Small UI Helpers

    /// Renders a colored ring-chart legend row showing a metric label and formatted value.
    private func legendRow(color: Color, label: String, value: String) -> some View {
        HStack(spacing: 8) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 1) {
                Text(label)
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.72))
                Text(value)
                    .font(.caption)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)
                    .monospacedDigit()
            }
        }
    }

    /// Returns the Italian battery status heading for the Battery detail view.
    private func batteryHeadlineText(_ battery: BatteryMetrics?) -> String {
        guard let battery else { return L10n.tr("popover.battery.unknown") }
        guard battery.present else { return L10n.tr("detail.battery.desktop") }
        if battery.state == .charged { return L10n.tr("common.fullyCharged") }
        return MacSweepFormatters.batteryStateLabel(battery.state)
    }

    /// Returns a contextual subtitle explaining current AC adapter or battery runtime state.
    private func batterySourceSubtitle(_ battery: BatteryMetrics?) -> String {
        guard let battery, battery.present else {
            return L10n.tr("detail.battery.externalPower")
        }
        switch battery.state {
        case .discharging:
            if let eta = MacSweepFormatters.durationMinutes(battery.timeRemainingMins) {
                return L10n.tr("detail.battery.onBatteryEta", "\(eta)")
            }
            return L10n.tr("detail.battery.onBattery")
        case .charging, .charged, .acPower:
            return L10n.tr("detail.battery.onAdapter")
        case .unknown:
            return L10n.tr("detail.battery.monitoring")
        }
    }

    /// Formats the network header subtitle from interface name and expert Wi-Fi radio metrics.
    private func networkSubtitle(net: NetworkMetrics?, wifi: WiFiInfo?) -> String {
        var parts: [String] = []
        if let iface = net?.primaryInterface ?? wifi?.interfaceName {
            parts.append(iface)
        }
        if settingsStore.isExpert, let rssi = wifi?.rssiDbm {
            parts.append("\(rssi) dBm")
        }
        if settingsStore.isExpert, let tx = wifi?.txRateMbps {
            parts.append("\(Int(tx.rounded())) Mbps link")
        }
        if parts.isEmpty {
            return (wifi?.isConnected ?? true) ? L10n.tr("detail.wifi.connection") : L10n.tr("detail.wifi.lan")
        }
        return parts.joined(separator: " · ")
    }

    /// Formats numeric Mbps speeds without unit suffix for the center of the speed gauge.
    private func formatMbpsValue(_ mbps: Double) -> String {
        guard mbps.isFinite, mbps >= 0 else { return "0" }
        if mbps >= 100 {
            return "\(Int(mbps.rounded()))"
        }
        return String(format: "%.1f", locale: L10n.locale, mbps)
    }

    /// Maps the speed test lifecycle state to a normalized gauge progress fraction.
    private func speedGaugeFraction(_ state: NetworkSpeedTestState) -> Double {
        switch state {
        case .idle, .failed: return 0.25
        case .running: return 0.65
        case .completed: return 1.0
        }
    }

    /// Builds the interactive center content inside the network speed test tick gauge.
    @ViewBuilder
    private func speedGaugeCenter(_ state: NetworkSpeedTestState) -> some View {
        switch state {
        case .idle:
            VStack(spacing: 4) {
                Image(systemName: "play.fill")
                    .font(.system(size: 16))
                    .foregroundStyle(MacSweepPalette.accent)
                Text(L10n.tr("detail.speed.start"))
                    .font(.caption2)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)
            }
        case .running:
            VStack(spacing: 5) {
                ProgressView()
                    .controlSize(.small)
                    .tint(MacSweepPalette.accent)
                Text(L10n.tr("detail.speed.testing"))
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.8))
            }
        case .completed:
            VStack(spacing: 4) {
                Image(systemName: "checkmark.circle")
                    .font(.system(size: 20))
                    .foregroundStyle(MacSweepPalette.mintGood)
                Text(L10n.tr("common.done"))
                    .font(.caption2)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)
            }
        case .failed:
            VStack(spacing: 4) {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 16))
                    .foregroundStyle(MacSweepPalette.amberWarning)
                Text(L10n.tr("common.retry"))
                    .font(.caption2)
                    .foregroundStyle(.white)
            }
        }
    }
}

// MARK: - Reusable Visual Components

private struct DonutSegment {
    let value: Double
    let color: Color
}

private struct SegmentedDonutChart<CenterContent: View>: View {
    let segments: [DonutSegment]
    let trackColor: Color
    let lineWidth: CGFloat
    let size: CGFloat
    @ViewBuilder let center: () -> CenterContent

    var body: some View {
        ZStack {
            Circle()
                .stroke(trackColor, lineWidth: lineWidth)

            let normalized = normalizedSegments()
            ForEach(Array(normalized.enumerated()), id: \.offset) { _, seg in
                Circle()
                    .trim(from: seg.start, to: seg.end)
                    .stroke(seg.color, style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                    .rotationEffect(.degrees(-90))
            }

            center()
        }
        .frame(width: size, height: size)
        .padding(lineWidth / 2)
    }

    /// Clamps and accumulates segment fractions into sequential `[start, end]` ring ranges.
    private func normalizedSegments() -> [(start: CGFloat, end: CGFloat, color: Color)] {
        var cursor: CGFloat = 0
        var out: [(CGFloat, CGFloat, Color)] = []
        for seg in segments {
            let clamped = CGFloat(max(0, min(1, seg.value)))
            guard clamped > 0.005 else { continue }
            let next = min(1.0, cursor + clamped)
            if next > cursor {
                out.append((cursor, next, seg.color))
                cursor = next
            }
        }
        return out
    }
}

private struct SegmentedTickGauge<CenterContent: View>: View {
    let fraction: Double
    let activeColor: Color
    let inactiveColor: Color
    let size: CGFloat
    @ViewBuilder let center: () -> CenterContent

    private let tickCount = 36

    var body: some View {
        let clamped = max(0, min(1, fraction))
        let activeTicks = Int((clamped * Double(tickCount)).rounded())

        ZStack {
            ForEach(0..<tickCount, id: \.self) { index in
                RoundedRectangle(cornerRadius: 1.5, style: .continuous)
                    .fill(index < activeTicks ? activeColor : inactiveColor)
                    .frame(width: 4, height: size * 0.115)
                    .offset(y: -(size * 0.43))
                    .rotationEffect(.degrees(Double(index) * (360.0 / Double(tickCount))))
            }

            center()
        }
        .frame(width: size, height: size)
    }
}

private struct LiveSparklineCard: View {
    let title: String
    let sessionTotal: String
    let liveRate: String
    let values: [Double]
    let lineColor: Color

    var body: some View {
        DetailGlassCard(minHeight: 112) {
            VStack(alignment: .leading, spacing: 6) {
                Text(title)
                    .font(.caption)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)

                HStack {
                    Text(sessionTotal)
                        .foregroundStyle(.white.opacity(0.68))
                    Spacer()
                    Text(liveRate)
                        .foregroundStyle(.white.opacity(0.92))
                }
                .font(.caption2)
                .monospacedDigit()

                SparklineChart(values: values, lineColor: lineColor, minUpperBound: 1024)
                    .frame(height: 44)
            }
        }
    }
}

private struct SparklineChart: View {
    let values: [Double]
    let lineColor: Color
    let minUpperBound: Double

    var body: some View {
        GeometryReader { geo in
            let w = max(1, geo.size.width)
            let h = max(1, geo.size.height)
            let series: [Double] = values.isEmpty ? [0, 0] : (values.count == 1 ? [values[0], values[0]] : values)
            let upper = max(minUpperBound, (series.max() ?? 0) * 1.15)

            ZStack {
                Path { path in
                    for (idx, raw) in series.enumerated() {
                        let x = w * CGFloat(idx) / CGFloat(max(1, series.count - 1))
                        let yRatio = CGFloat(min(1.0, max(0.0, raw / upper)))
                        let y = h - (yRatio * (h - 4)) - 2
                        if idx == 0 {
                            path.move(to: CGPoint(x: x, y: h))
                            path.addLine(to: CGPoint(x: x, y: y))
                        } else {
                            path.addLine(to: CGPoint(x: x, y: y))
                        }
                    }
                    path.addLine(to: CGPoint(x: w, y: h))
                    path.closeSubpath()
                }
                .fill(
                    LinearGradient(
                        colors: [lineColor.opacity(0.28), lineColor.opacity(0.02)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )

                Path { path in
                    for (idx, raw) in series.enumerated() {
                        let x = w * CGFloat(idx) / CGFloat(max(1, series.count - 1))
                        let yRatio = CGFloat(min(1.0, max(0.0, raw / upper)))
                        let y = h - (yRatio * (h - 4)) - 2
                        if idx == 0 {
                            path.move(to: CGPoint(x: x, y: y))
                        } else {
                            path.addLine(to: CGPoint(x: x, y: y))
                        }
                    }
                }
                .stroke(lineColor, style: StrokeStyle(lineWidth: 1.6, lineCap: .round, lineJoin: .round))
            }
        }
    }
}

private struct DetailInfoCard: View {
    let symbol: String
    let title: String
    let valueText: String
    let valueColor: Color
    let description: String
    var ctaTitle: String? = nil
    var onCta: (() -> Void)? = nil

    var body: some View {
        DetailGlassCard(minHeight: 112) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Image(systemName: symbol)
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.82))
                    Text(title)
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Spacer()
                    Text(valueText)
                        .font(.caption)
                        .fontWeight(.bold)
                        .foregroundStyle(valueColor)
                        .monospacedDigit()
                        .lineLimit(1)
                }

                Text(description)
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.75))
                    .fixedSize(horizontal: false, vertical: true)

                Spacer(minLength: 2)

                if let ctaTitle, let onCta {
                    HStack {
                        Spacer()
                        Button(ctaTitle, action: onCta)
                            .buttonStyle(.plain)
                            .font(.caption2)
                            .fontWeight(.semibold)
                            .foregroundStyle(MacSweepPalette.accent)
                    }
                }
            }
        }
    }
}

private struct TopResourceAppsList: View {
    enum MetricMode {
        case memory
        case cpu
    }

    let apps: [RunningAppUsage]
    let metricMode: MetricMode
    let onTerminate: (Int32) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L10n.tr("detail.processes.title"))
                .font(.subheadline)
                .fontWeight(.semibold)
                .foregroundStyle(.white)

            HStack {
                Text(L10n.tr("detail.processes.name"))
                Spacer()
                Text(L10n.tr("detail.processes.usage"))
                    .padding(.trailing, 34)
            }
            .font(.caption2)
            .foregroundStyle(.white.opacity(0.60))

            if apps.isEmpty {
                Text(L10n.tr("detail.processes.sampling"))
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.65))
                    .padding(.vertical, 8)
            } else {
                VStack(spacing: 7) {
                    ForEach(apps) { app in
                        HStack(spacing: 8) {
                            appIcon(pid: app.pid)
                            Text(app.name)
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.95))
                                .lineLimit(1)
                            Spacer()
                            Text(formattedMetric(app))
                                .font(.caption)
                                .foregroundStyle(metricColor(app))
                                .monospacedDigit()
                            if app.canTerminate {
                                Button(L10n.tr("detail.processes.quit")) {
                                    onTerminate(app.pid)
                                }
                                .buttonStyle(.plain)
                                .font(.caption)
                                .fontWeight(.semibold)
                                .foregroundStyle(MacSweepPalette.accent)
                                .frame(width: 28, alignment: .trailing)
                            } else {
                                Color.clear.frame(width: 28, height: 1)
                            }
                        }
                    }
                }
            }
        }
    }

    /// Resolves the macOS app icon for `pid`, falling back to a generic symbol when unavailable.
    @ViewBuilder
    private func appIcon(pid: Int32) -> some View {
        if let nsImage = NSRunningApplication(processIdentifier: pid)?.icon {
            Image(nsImage: nsImage)
                .resizable()
                .aspectRatio(contentMode: .fit)
                .frame(width: 18, height: 18)
                .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
        } else {
            Image(systemName: "app.fill")
                .font(.system(size: 14))
                .foregroundStyle(.white.opacity(0.75))
                .frame(width: 18, height: 18)
        }
    }

    /// Formats a top-consumer app's usage metric in RAM bytes or CPU percentage mode.
    private func formattedMetric(_ app: RunningAppUsage) -> String {
        switch metricMode {
        case .memory:
            return MacSweepFormatters.memoryBytes(app.memoryBytes)
        case .cpu:
            return String(format: "%.1f%%", locale: L10n.locale, app.cpuPercent)
        }
    }

    /// Highlights high RAM or CPU consumer values in amber warning color above threshold.
    private func metricColor(_ app: RunningAppUsage) -> Color {
        switch metricMode {
        case .memory:
            return app.memoryBytes >= 2_000_000_000 ? MacSweepPalette.amberWarning : .white.opacity(0.90)
        case .cpu:
            return app.cpuPercent >= 25.0 ? MacSweepPalette.amberWarning : .white.opacity(0.90)
        }
    }
}

private struct DetailGlassCard<Content: View>: View {
    var minHeight: CGFloat = 0
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(10)
            .frame(maxWidth: .infinity, minHeight: minHeight, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(MacSweepPalette.cardFill)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(MacSweepPalette.cardStroke, lineWidth: 1)
            )
    }
}
