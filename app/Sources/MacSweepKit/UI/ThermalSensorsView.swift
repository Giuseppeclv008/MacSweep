import SwiftUI

private typealias ThermalViewState = SwiftUI.State

/// Pure aggregated thermal statistics for a single hardware component category.
public struct ThermalComponentGroupSummary: Identifiable, Equatable, Sendable {
    public let category: ThermalComponentCategory
    public let sensors: [ThermalSensorReading]
    public let averageC: Double
    public let maxC: Double
    public let minC: Double

    public var id: ThermalComponentCategory { category }

    /// Creates a summarized thermal group for `category` from precomputed bounds.
    public init(
        category: ThermalComponentCategory,
        sensors: [ThermalSensorReading],
        averageC: Double,
        maxC: Double,
        minC: Double
    ) {
        self.category = category
        self.sensors = sensors
        self.averageC = averageC
        self.maxC = maxC
        self.minC = minC
    }

    /// Groups raw sensor readings in canonical `ThermalComponentCategory` order, optionally filtering by category.
    public static func build(
        from sensors: [ThermalSensorReading],
        filter: ThermalComponentCategory? = nil
    ) -> [ThermalComponentGroupSummary] {
        let grouped = Dictionary(grouping: sensors, by: \.category)
        var summaries: [ThermalComponentGroupSummary] = []

        for category in ThermalComponentCategory.allCases {
            if let filter, category != filter {
                continue
            }
            guard let items = grouped[category], !items.isEmpty else {
                continue
            }

            let sorted = items.sorted { lhs, rhs in
                if lhs.label != rhs.label {
                    return lhs.label.localizedCaseInsensitiveCompare(rhs.label) == .orderedAscending
                }
                return lhs.key.localizedCaseInsensitiveCompare(rhs.key) == .orderedAscending
            }

            var sum = 0.0
            var minTemp = Double.greatestFiniteMagnitude
            var maxTemp = -Double.greatestFiniteMagnitude
            var validCount = 0

            for item in sorted where item.temperatureC.isFinite {
                let value = item.temperatureC
                sum += value
                minTemp = min(minTemp, value)
                maxTemp = max(maxTemp, value)
                validCount += 1
            }

            guard validCount > 0 else { continue }
            let average = sum / Double(validCount)

            summaries.append(
                ThermalComponentGroupSummary(
                    category: category,
                    sensors: sorted,
                    averageC: average,
                    maxC: maxTemp,
                    minC: minTemp
                )
            )
        }

        return summaries
    }
}

/// Expert-mode tab displaying per-component hardware thermal sensors and CPU-only summary telemetry.
@MainActor
public struct ThermalSensorsView: View {
    private static let defaultExpandedCategories: Set<ThermalComponentCategory> = [
        .cpu, .gpu, .battery, .storage, .memory, .network,
    ]

    private let telemetryStore: TelemetryStore

    @ThermalViewState private var selectedCategory: ThermalComponentCategory?
    @ThermalViewState private var expandedCategories: Set<ThermalComponentCategory> = Self.defaultExpandedCategories
    @ThermalViewState private var isRefreshing = false

    /// Creates the Expert-mode thermal inspector bound to `telemetryStore`.
    public init(telemetryStore: TelemetryStore) {
        self.telemetryStore = telemetryStore
    }

    /// Maps a Celsius temperature to a semantic status color for badges and meters.
    public static func thermalColor(for celsius: Double) -> Color {
        if celsius >= 80.0 {
            return Color(red: 1.0, green: 0.42, blue: 0.45)
        }
        if celsius >= 60.0 {
            return MacSweepPalette.amberWarning
        }
        return MacSweepPalette.mintGood
    }

    public var body: some View {
        let snapshot = telemetryStore.metrics?.snapshot
        let allSensors = snapshot?.thermalSensors ?? []
        let presentCategories = Set(allSensors.map(\.category))
        let groups = ThermalComponentGroupSummary.build(
            from: allSensors,
            filter: selectedCategory
        )

        VStack(spacing: 0) {
            topSummaryBar(snapshot: snapshot, allSensors: allSensors)

            Divider()

            if allSensors.isEmpty {
                emptyState
            } else {
                filterBar(presentCategories: presentCategories, allSensors: allSensors)

                Divider()

                ScrollView {
                    LazyVStack(spacing: 12) {
                        ForEach(groups) { group in
                            categoryGroupCard(group)
                        }
                    }
                    .padding(18)
                }
            }
        }
        .task {
            await performManualRefresh()
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(3))
                guard !Task.isCancelled else { break }
                await telemetryStore.refreshNow()
            }
        }
    }

    /// Renders the top thermal overview bar highlighting CPU-only temperature, peak reading, sensor total, and refresh button.
    private func topSummaryBar(
        snapshot: TelemetrySnapshot?,
        allSensors: [ThermalSensorReading]
    ) -> some View {
        let cpuTemp = snapshot?.cpu.temperatureC
        let cpuSensorCount = snapshot?.cpu.tempSensorCount ?? 0
        let peakSensor = allSensors.max(by: { $0.temperatureC < $1.temperatureC })

        return HStack(spacing: 16) {
            Image(systemName: "thermometer.medium")
                .font(.title3)
                .foregroundStyle(
                    cpuTemp.map { Self.thermalColor(for: $0) } ?? MacSweepPalette.accent
                )

            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        cpuTemp.map { L10n.tr("thermal.cpu", "\(MacSweepFormatters.temperature($0))") }
                            ?? L10n.tr("thermal.cpuUnknown")
                    )
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .monospacedDigit()

                    Text(
                        cpuSensorCount > 0
                            ? L10n.tr("thermal.cpu.average", "\(cpuSensorCount)")
                            : L10n.tr("thermal.cpu.none")
                    )
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }

                if let peak = peakSensor {
                    Divider()
                        .frame(height: 26)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(L10n.tr("thermal.peak", "\(MacSweepFormatters.temperature(peak.temperatureC))"))
                            .font(.subheadline)
                            .fontWeight(.semibold)
                            .foregroundStyle(Self.thermalColor(for: peak.temperatureC))
                            .monospacedDigit()

                        Text("\(peak.category.title) • \(peak.key)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }

            Spacer()

            if !allSensors.isEmpty {
                Text(L10n.tr("thermal.activeSensors", "\(allSensors.count)"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }

            Button {
                Task { @MainActor in
                    await performManualRefresh()
                }
            } label: {
                Label(L10n.tr("common.refresh"), systemImage: "arrow.clockwise")
            }
            .buttonStyle(MacSweepButtonStyle(.secondary, compact: true))
            .disabled(isRefreshing)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(.quaternary.opacity(0.22))
    }

    /// Renders horizontal category filter pills so users can inspect all hardware or isolate one subsystem.
    private func filterBar(
        presentCategories: Set<ThermalComponentCategory>,
        allSensors: [ThermalSensorReading]
    ) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                filterPill(
                    title: L10n.tr("thermal.filter.all", "\(allSensors.count)"),
                    category: nil
                )

                ForEach(ThermalComponentCategory.allCases, id: \.self) { category in
                    if presentCategories.contains(category) {
                        let count = allSensors.filter { $0.category == category }.count
                        filterPill(
                            title: "\(category.title) (\(count))",
                            category: category
                        )
                    }
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 10)
        }
    }

    /// Renders an individual selectable category filter button.
    private func filterPill(
        title: String,
        category: ThermalComponentCategory?
    ) -> some View {
        let isSelected = selectedCategory == category

        return Button {
            selectedCategory = category
        } label: {
            Text(title)
                .font(.caption)
                .fontWeight(isSelected ? .semibold : .regular)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(
                    Capsule(style: .continuous)
                        .fill(isSelected ? MacSweepPalette.accent.opacity(0.20) : Color.primary.opacity(0.06))
                )
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(
                            isSelected ? MacSweepPalette.accent.opacity(0.65) : Color.primary.opacity(0.08),
                            lineWidth: 1
                        )
                )
        }
        .buttonStyle(.plain)
    }

    /// Renders a collapsible component card with group summary stats and individual sensor meters.
    private func categoryGroupCard(_ group: ThermalComponentGroupSummary) -> some View {
        let isExpanded = selectedCategory == group.category || expandedCategories.contains(group.category)

        return VStack(spacing: 0) {
            Button {
                toggleCategory(group.category)
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 14)

                    Image(systemName: group.category.symbol)
                        .font(.title3)
                        .foregroundStyle(Self.thermalColor(for: group.maxC))
                        .frame(width: 24)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text(group.category.title)
                                .font(.headline)
                                .foregroundStyle(.primary)

                            Text("\(group.sensors.count)")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.primary.opacity(0.08), in: Capsule())
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                        }

                        Text("Min \(MacSweepFormatters.temperature(group.minC))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }

                    Spacer()

                    HStack(spacing: 8) {
                        metricBadge(
                            title: L10n.tr("thermal.average"),
                            value: MacSweepFormatters.temperature(group.averageC),
                            color: Self.thermalColor(for: group.averageC)
                        )
                        metricBadge(
                            title: "Max",
                            value: MacSweepFormatters.temperature(group.maxC),
                            color: Self.thermalColor(for: group.maxC)
                        )
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                Divider()

                VStack(spacing: 0) {
                    ForEach(Array(group.sensors.enumerated()), id: \.element.id) { idx, sensor in
                        sensorRow(sensor)

                        if idx < group.sensors.count - 1 {
                            Divider()
                                .padding(.leading, 14)
                        }
                    }
                }
            }
        }
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    /// Renders a compact summary badge for group average or maximum temperature.
    private func metricBadge(title: String, value: String, color: Color) -> some View {
        HStack(spacing: 4) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold))
                .foregroundStyle(color)
                .monospacedDigit()
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(color.opacity(0.12), in: Capsule())
    }

    /// Renders a single sensor row with label, SMC/HID key badge, 0–100°C meter bar, and reading.
    private func sensorRow(_ sensor: ThermalSensorReading) -> some View {
        let color = Self.thermalColor(for: sensor.temperatureC)
        let fraction = min(1.0, max(0.0, sensor.temperatureC / 100.0))

        return HStack(spacing: 12) {
            Text(sensor.label)
                .font(.callout)
                .lineLimit(1)

            Spacer(minLength: 8)

            Text(sensor.key)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 4, style: .continuous))

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule(style: .continuous)
                        .fill(Color.primary.opacity(0.10))
                    Capsule(style: .continuous)
                        .fill(color)
                        .frame(width: max(4, geo.size.width * fraction))
                }
            }
            .frame(width: 84, height: 6)

            Text(MacSweepFormatters.temperature(sensor.temperatureC))
                .font(.callout.weight(.semibold))
                .foregroundStyle(color)
                .monospacedDigit()
                .frame(width: 68, alignment: .trailing)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }

    /// Renders an empty-state view when thermal sensors have not been sampled yet.
    private var emptyState: some View {
        VStack(spacing: 14) {
            Spacer()
            ContentUnavailableView(
                L10n.tr("thermal.empty.title"),
                systemImage: "thermometer.slash",
                description: Text(L10n.tr("thermal.empty.body"))
            )
            Button {
                Task { @MainActor in
                    await performManualRefresh()
                }
            } label: {
                Label(L10n.tr("common.refresh"), systemImage: "arrow.clockwise")
            }
            .buttonStyle(MacSweepButtonStyle(.primary))
            .disabled(isRefreshing)
            Spacer()
        }
        .padding(24)
    }

    /// Toggles expansion state for a component card in the scrollable list.
    private func toggleCategory(_ category: ThermalComponentCategory) {
        if selectedCategory == category {
            selectedCategory = nil
        }
        if expandedCategories.contains(category) {
            expandedCategories.remove(category)
        } else {
            expandedCategories.insert(category)
        }
    }

    /// Runs an on-demand telemetry refresh while preventing concurrent duplicate refresh triggers.
    private func performManualRefresh() async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }
        await telemetryStore.refreshNow()
    }
}
