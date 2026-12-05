import AppKit
import SwiftUI

/// Compact 360pt MenuBarExtra popover displaying live hardware, network, and peripheral telemetry.
@MainActor
public struct MenuBarPopoverView: View {
    private let telemetryStore: TelemetryStore
    private let smartScanStore: SmartScanStore
    private let onActivateMainWindow: @MainActor @Sendable () -> Void
    private let onQuit: @MainActor @Sendable () -> Void

    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    public init(
        telemetryStore: TelemetryStore,
        smartScanStore: SmartScanStore,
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
        self.onActivateMainWindow = onActivateMainWindow
        self.onQuit = onQuit
    }

    public var body: some View {
        VStack(spacing: 0) {
            headerBar

            if let error = telemetryStore.lastError {
                errorBanner(error)
            }

            Divider()

            ScrollView {
                VStack(spacing: 10) {
                    if let metrics = telemetryStore.metrics {
                        storageCard(metrics)
                        memoryCard(metrics.snapshot.memory)
                        batteryCard(metrics.snapshot.battery)
                        cpuCard(metrics.snapshot.cpu)
                        wifiAndNetworkCard(metrics)
                        connectedDevicesCard(metrics)
                    } else {
                        ProgressView("Caricamento telemetria...")
                            .controlSize(.small)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 36)
                    }
                }
                .padding(12)
            }
            .frame(maxHeight: 540)

            Divider()

            footerActions
        }
        .frame(width: 360)
        .background(.regularMaterial)
        .onAppear {
            telemetryStore.setPopoverOpen(true)
        }
        .onDisappear {
            telemetryStore.setPopoverOpen(false)
        }
    }

    private var headerBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.headline)
                .foregroundStyle(.tint)
            VStack(alignment: .leading, spacing: 1) {
                Text("MacSweep")
                    .font(.headline)
                Text("Monitor di sistema")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                Task { @MainActor in
                    await telemetryStore.refreshNow()
                }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.caption)
            }
            .buttonStyle(.borderless)
            .help("Aggiorna telemetria")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .font(.caption)
            Text(message)
                .font(.caption)
                .lineLimit(2)
            Spacer()
            Button {
                telemetryStore.clearError()
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(Color.orange.opacity(0.12))
    }

    // MARK: - 6 Telemetry Cards

    private func storageCard(_ metrics: SystemMetrics) -> some View {
        let storage = metrics.snapshot.storage
        let purgeable = metrics.storagePurgeable
        let available = max(storage.availableBytes, purgeable.importantAvailableBytes)
        let used = storage.totalBytes >= storage.freeBytes ? storage.totalBytes - storage.freeBytes : 0
        let fraction = MacSweepFormatters.usedFraction(used: used, total: storage.totalBytes)

        return TelemetryCard(
            title: "Archiviazione",
            systemImage: "internaldrive",
            trailingText: "\(MacSweepFormatters.fileBytes(used)) / \(MacSweepFormatters.fileBytes(storage.totalBytes))"
        ) {
            ProgressView(value: fraction)
                .tint(fraction > 0.9 ? .red : .accentColor)

            HStack(spacing: 12) {
                MetricValueColumn(
                    label: "Libero",
                    value: MacSweepFormatters.fileBytes(storage.freeBytes)
                )
                MetricValueColumn(
                    label: "Disponibile",
                    value: MacSweepFormatters.fileBytes(available)
                )
                MetricValueColumn(
                    label: "Purgabile",
                    value: MacSweepFormatters.fileBytes(purgeable.purgeableBytes)
                )
            }
        }
    }

    private func memoryCard(_ memory: MemoryMetrics) -> some View {
        let used = MacSweepFormatters.usedMemoryBytes(memory)
        let fraction = MacSweepFormatters.usedFraction(used: used, total: memory.totalBytes)
        let pressureColor = MacSweepFormatters.memoryPressureColor(memory.pressure)
        let pressureLabel = MacSweepFormatters.memoryPressureLabel(memory.pressure)

        return TelemetryCard(title: "Memoria", systemImage: "memorychip") {
            HStack {
                HStack(spacing: 6) {
                    Circle()
                        .fill(pressureColor)
                        .frame(width: 8, height: 8)
                    Text("Pressione RAM: \(pressureLabel)")
                        .font(.caption)
                        .fontWeight(.medium)
                }
                Spacer()
                Text("\(MacSweepFormatters.memoryBytes(used)) / \(MacSweepFormatters.memoryBytes(memory.totalBytes))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }

            ProgressView(value: fraction)
                .tint(pressureColor)

            HStack(spacing: 12) {
                MetricValueColumn(
                    label: "Usata",
                    value: MacSweepFormatters.memoryBytes(used)
                )
                MetricValueColumn(
                    label: "Compressa",
                    value: MacSweepFormatters.memoryBytes(memory.compressedBytes)
                )
                MetricValueColumn(
                    label: "Swap",
                    value: MacSweepFormatters.memoryBytes(memory.swapUsedBytes)
                )
            }
        }
    }

    private func batteryCard(_ battery: BatteryMetrics?) -> some View {
        let isPresent = battery?.present == true
        let trailing = isPresent ? battery.map { MacSweepFormatters.percent($0.chargePct) } : nil

        return TelemetryCard(
            title: "Batteria",
            systemImage: batterySymbol(battery),
            trailingText: trailing
        ) {
            if let battery, battery.present {
                HStack(spacing: 12) {
                    MetricValueColumn(
                        label: "Stato",
                        value: batteryStateWithEta(battery)
                    )
                    MetricValueColumn(
                        label: "Salute",
                        value: battery.healthPct.map { MacSweepFormatters.percent($0) } ?? "N/D"
                    )
                    MetricValueColumn(
                        label: "Cicli",
                        value: battery.cycleCount.map { "\($0)" } ?? "N/D"
                    )
                    MetricValueColumn(
                        label: "Potenza",
                        value: MacSweepFormatters.watts(battery.powerWatts)
                    )
                }
            } else {
                HStack(spacing: 6) {
                    Image(systemName: "powerplug.fill")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text("Alimentazione AC (Desktop)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func cpuCard(_ cpu: CpuMetrics) -> some View {
        let fraction = min(1.0, max(0.0, cpu.totalPct / 100.0))

        return TelemetryCard(
            title: "CPU & Temperatura",
            systemImage: "cpu",
            trailingText: MacSweepFormatters.percent(cpu.totalPct, decimals: 1)
        ) {
            ProgressView(value: fraction)
                .tint(fraction > 0.85 ? .orange : .accentColor)

            HStack(spacing: 12) {
                MetricValueColumn(
                    label: "Utente",
                    value: MacSweepFormatters.percent(cpu.userPct, decimals: 1)
                )
                MetricValueColumn(
                    label: "Sistema",
                    value: MacSweepFormatters.percent(cpu.systemPct, decimals: 1)
                )
                MetricValueColumn(
                    label: "Temperatura",
                    value: MacSweepFormatters.temperature(cpu.temperatureC)
                )
            }
        }
    }

    private func wifiAndNetworkCard(_ metrics: SystemMetrics) -> some View {
        let net = metrics.snapshot.network
        let wifi = metrics.wifi
        let interfaceLabel = net.primaryInterface ?? wifi.interfaceName

        return TelemetryCard(
            title: "Wi-Fi & Rete",
            systemImage: wifi.isConnected ? "wifi" : "network",
            trailingText: interfaceLabel
        ) {
            HStack(spacing: 12) {
                MetricValueColumn(
                    label: "Download ↓",
                    value: MacSweepFormatters.throughput(net.rxBytesPerSec)
                )
                MetricValueColumn(
                    label: "Upload ↑",
                    value: MacSweepFormatters.throughput(net.txBytesPerSec)
                )
                MetricValueColumn(
                    label: "RSSI",
                    value: wifi.rssiDbm.map { "\($0) dBm" } ?? "N/D"
                )
                MetricValueColumn(
                    label: "Tx Rate",
                    value: wifi.txRateMbps.map { "\(Int($0.rounded())) Mbps" } ?? "N/D"
                )
            }

            Divider()
                .padding(.vertical, 2)

            if metrics.locationPermission.isAuthorized {
                HStack(spacing: 6) {
                    Text("SSID:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(wifi.ssid ?? (wifi.isConnected ? "Rete sconosciuta" : "Wi-Fi non connesso"))
                        .font(.caption)
                        .fontWeight(.medium)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer()
                }
            } else {
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("SSID nascosto")
                            .font(.caption)
                            .fontWeight(.medium)
                        if metrics.locationPermission == .denied || metrics.locationPermission == .restricted {
                            Text("Permesso Posizione disattivato in Impostazioni")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button("Mostra nome Wi-Fi") {
                        telemetryStore.requestWiFiSSIDPermission()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }
        }
    }

    private func connectedDevicesCard(_ metrics: SystemMetrics) -> some View {
        let volumes = metrics.snapshot.externalVolumes
        let bluetooth = metrics.bluetoothDevices
        let usb = metrics.snapshot.usbDevices
        let hasAny = !volumes.isEmpty || !bluetooth.isEmpty || !usb.isEmpty

        return TelemetryCard(title: "Dispositivi Connessi", systemImage: "cable.connector") {
            if !hasAny {
                Text("Nessun dispositivo esterno connesso")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    if !volumes.isEmpty {
                        deviceGroupSection(title: "Volumi esterni") {
                            ForEach(volumes) { volume in
                                HStack(spacing: 8) {
                                    Image(systemName: "externaldrive")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(volume.name)
                                            .font(.caption)
                                            .fontWeight(.medium)
                                            .lineLimit(1)
                                        Text("\(MacSweepFormatters.fileBytes(volume.freeBytes)) liberi su \(MacSweepFormatters.fileBytes(volume.totalBytes))")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Button("Espelli") {
                                        telemetryStore.ejectVolume(mountPath: volume.mountPath)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                        }
                    }

                    if !bluetooth.isEmpty {
                        deviceGroupSection(title: "Bluetooth") {
                            ForEach(bluetooth) { device in
                                HStack(spacing: 8) {
                                    Image(systemName: "dot.radiowaves.left.and.right")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Text(device.name)
                                        .font(.caption)
                                        .lineLimit(1)
                                    Spacer()
                                    if let battery = device.batteryPercent {
                                        Text("\(battery)%")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .monospacedDigit()
                                    } else {
                                        Text("Connesso")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }

                    if !usb.isEmpty {
                        deviceGroupSection(title: "USB") {
                            ForEach(Array(usb.enumerated()), id: \.offset) { _, device in
                                HStack(spacing: 8) {
                                    Image(systemName: "cable.connector")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(device.name)
                                            .font(.caption)
                                            .lineLimit(1)
                                        if let subtitle = usbSubtitle(device) {
                                            Text(subtitle)
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                        }
                                    }
                                    Spacer()
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func deviceGroupSection<Content: View>(
        title: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.caption2)
                .fontWeight(.semibold)
                .foregroundStyle(.secondary)
            content()
        }
    }

    // MARK: - Footer

    private var footerActions: some View {
        HStack(spacing: 8) {
            Button {
                openWindow(id: "main")
                onActivateMainWindow()
                dismiss()
                Task { @MainActor in
                    await smartScanStore.startSmartScan()
                }
            } label: {
                Label("Scansione Rapida", systemImage: "bolt.shield")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)

            Button("Apri MacSweep") {
                openWindow(id: "main")
                onActivateMainWindow()
                dismiss()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button("Esci") {
                onQuit()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }

    // MARK: - Small View Helpers

    private func batterySymbol(_ battery: BatteryMetrics?) -> String {
        guard let battery, battery.present else {
            return "powerplug"
        }
        if battery.state == .charging {
            return "battery.100.bolt"
        }
        switch battery.chargePct {
        case 75...:
            return "battery.100"
        case 50..<75:
            return "battery.75"
        case 25..<50:
            return "battery.50"
        default:
            return "battery.25"
        }
    }

    private func batteryStateWithEta(_ battery: BatteryMetrics) -> String {
        let base = MacSweepFormatters.batteryStateLabel(battery.state)
        if let eta = MacSweepFormatters.durationMinutes(battery.timeRemainingMins) {
            return "\(base) (\(eta))"
        }
        return base
    }

    private func usbSubtitle(_ device: UsbDevice) -> String? {
        var parts: [String] = []
        if let vendor = device.vendor?.trimmingCharacters(in: .whitespacesAndNewlines), !vendor.isEmpty {
            parts.append(vendor)
        }
        if let speed = device.speedMbps {
            if speed >= 1000 && speed % 1000 == 0 {
                parts.append("\(speed / 1000) Gbps")
            } else {
                parts.append("\(speed) Mbps")
            }
        }
        if device.isInternal {
            parts.append("Interno")
        }
        return parts.isEmpty ? nil : parts.joined(separator: " • ")
    }
}

private struct TelemetryCard<Content: View>: View {
    let title: String
    let systemImage: String
    var trailingText: String? = nil
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: systemImage)
                    .font(.subheadline)
                    .foregroundStyle(.tint)
                Text(title)
                    .font(.subheadline)
                    .fontWeight(.semibold)
                Spacer()
                if let trailingText {
                    Text(trailingText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
            content()
        }
        .padding(10)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }
}

private struct MetricValueColumn: View {
    let label: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption)
                .fontWeight(.medium)
                .monospacedDigit()
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
