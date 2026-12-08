import Foundation
import SwiftUI

/// Visual tokens and reusable brand graphics inspired by macOS dark-violet utility design.
public enum MacSweepPalette {
    public static let backdropTop = Color(red: 0.180, green: 0.090, blue: 0.341)  // #2E1757
    public static let backdropMid = Color(red: 0.118, green: 0.063, blue: 0.239)  // #1E103D
    public static let backdropBottom = Color(red: 0.075, green: 0.043, blue: 0.157)  // #130B28

    public static let cardFill = Color.white.opacity(0.085)
    public static let cardSelectedFill = Color.white.opacity(0.135)
    public static let cardStroke = Color.white.opacity(0.13)
    public static let selectionStroke = Color(red: 0.365, green: 0.569, blue: 1.000)  // #5D91FF
    public static let pillFill = Color.white.opacity(0.12)

    public static let actionCyan = Color(red: 0.420, green: 0.894, blue: 1.000)  // #6BE4FF
    public static let mintGood = Color(red: 0.490, green: 0.961, blue: 0.659)  // #7DF5A8
    public static let limeFair = Color(red: 0.863, green: 0.949, blue: 0.541)  // #DCF28A
    public static let amberWarning = Color(red: 1.000, green: 0.722, blue: 0.361)  // #FFB85C
    public static let magentaAccent = Color(red: 0.910, green: 0.180, blue: 0.588)  // #E82E96
    public static let highlightYellow = Color(red: 0.996, green: 0.859, blue: 0.365)  // #FEDB5D

    static let primaryAction = MacSweepRGB(hex: 0x6BE4FF)
    static let primaryActionLabel = MacSweepRGB(hex: 0x04130E)
    static let buttonBackdrop = MacSweepRGB(hex: 0x1E103D)

    public static var backdropGradient: LinearGradient {
        LinearGradient(
            colors: [backdropTop, backdropMid, backdropBottom],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }
}

/// High-level summary of Mac health derived from telemetry and security findings.
public enum MacHealthStatus: String, Equatable, Sendable {
    case good
    case fair
    case attention

    public var label: String {
        switch self {
        case .good:
            return L10n.tr("health.good")
        case .fair:
            return L10n.tr("health.fair")
        case .attention:
            return L10n.tr("health.attention")
        }
    }

    public var color: Color {
        switch self {
        case .good:
            return MacSweepPalette.mintGood
        case .fair:
            return MacSweepPalette.limeFair
        case .attention:
            return MacSweepPalette.amberWarning
        }
    }

    /// Evaluates overall Mac health from live telemetry thresholds and high-severity security findings.
    public static func evaluate(metrics: SystemMetrics?, highSecurityCount: Int) -> MacHealthStatus {
        if highSecurityCount > 0 {
            return .attention
        }
        guard let snapshot = metrics?.snapshot else {
            return .good
        }

        let storageFreeRatio: Double =
            snapshot.storage.totalBytes > 0
            ? Double(snapshot.storage.freeBytes) / Double(snapshot.storage.totalBytes)
            : 1.0
        let tempC = snapshot.cpu.temperatureC ?? 0

        if snapshot.memory.pressure == .critical || storageFreeRatio < 0.10 || tempC >= 90.0 {
            return .attention
        }
        if snapshot.memory.pressure == .warning
            || storageFreeRatio < 0.20
            || snapshot.cpu.totalPct >= 75.0
            || tempC >= 75.0
        {
            return .fair
        }
        return .good
    }
}

/// Resolves friendly Apple hardware model names without shell subprocesses.
public enum MacDeviceInfo {
    public static var modelDisplayName: String {
        displayName(forHardwareModel: rawHardwareModel())
    }

    /// Maps an Apple hardware identifier (e.g. `Mac15,12`) to a user-friendly Mac family name.
    static func displayName(forHardwareModel hwModel: String) -> String {
        let m = hwModel.trimmingCharacters(in: .whitespacesAndNewlines)
        if m.hasPrefix("MacBookAir")
            || ["Mac14,2", "Mac14,15", "Mac15,12", "Mac15,13", "Mac16,12", "Mac16,13"].contains(m)
        {
            return "MacBook Air"
        }
        if m.hasPrefix("MacBookPro")
            || [
                "Mac14,5", "Mac14,6", "Mac14,7", "Mac14,9", "Mac14,10",
                "Mac15,3", "Mac15,6", "Mac15,7", "Mac15,8", "Mac15,9", "Mac15,10", "Mac15,11",
                "Mac16,1", "Mac16,5", "Mac16,6", "Mac16,7", "Mac16,8",
            ].contains(m)
        {
            return "MacBook Pro"
        }
        if m.hasPrefix("Macmini")
            || ["Mac14,3", "Mac14,12", "Mac16,10", "Mac16,11"].contains(m)
        {
            return "Mac mini"
        }
        if m.hasPrefix("MacStudio") || ["Mac14,13", "Mac14,14"].contains(m) {
            return "Mac Studio"
        }
        if m.hasPrefix("iMac") || ["Mac15,4", "Mac15,5", "Mac16,2", "Mac16,3"].contains(m) {
            return "iMac"
        }
        return "Mac"
    }

    /// Reads the raw `hw.model` sysctl string for the current Mac.
    private static func rawHardwareModel() -> String {
        var size = 0
        sysctlbyname("hw.model", nil, &size, nil, 0)
        guard size > 0 else { return "" }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctlbyname("hw.model", &buffer, &size, nil, 0) == 0 else { return "" }
        let trimmed = buffer.prefix { $0 != 0 }
        return String(decoding: trimmed, as: UTF8.self)
    }
}

/// Custom vibrant MacSweep vector brand icon (magenta-violet squircle + sweep crescent + 4-point sparkle).
public struct MacSweepBrandIcon: View {
    public let size: CGFloat

    public init(size: CGFloat = 32) {
        self.size = size
    }

    public var body: some View {
        let radius = size * 0.24
        ZStack {
            RoundedRectangle(cornerRadius: radius, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.93, green: 0.24, blue: 0.64),
                            Color(red: 0.45, green: 0.22, blue: 0.88),
                            Color(red: 0.14, green: 0.72, blue: 0.95),
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .overlay(
                    RoundedRectangle(cornerRadius: radius, style: .continuous)
                        .stroke(Color.white.opacity(0.28), lineWidth: max(1, size * 0.03))
                )
                .shadow(
                    color: Color(red: 0.55, green: 0.22, blue: 0.95).opacity(0.45), radius: size * 0.16, y: size * 0.06)

            // Sweep crescent arc
            Circle()
                .trim(from: 0.12, to: 0.78)
                .stroke(
                    LinearGradient(
                        colors: [.white.opacity(0.95), MacSweepPalette.actionCyan.opacity(0.85)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    style: StrokeStyle(lineWidth: max(2, size * 0.10), lineCap: .round)
                )
                .frame(width: size * 0.60, height: size * 0.60)
                .rotationEffect(.degrees(-25))

            // 4-point star sparkle in center-top-right
            FourPointSparkleShape()
                .fill(Color.white)
                .frame(width: size * 0.38, height: size * 0.38)
                .offset(x: size * 0.04, y: -size * 0.04)
                .shadow(color: .white.opacity(0.6), radius: size * 0.08)
        }
        .frame(width: size, height: size)
    }
}

private struct FourPointSparkleShape: Shape {
    /// Traces a symmetric four-point sparkle curve inside `rect`.
    func path(in rect: CGRect) -> Path {
        let cx = rect.midX
        let cy = rect.midY
        let rx = rect.width * 0.5
        let ry = rect.height * 0.5
        let inner = rect.width * 0.14

        var path = Path()
        path.move(to: CGPoint(x: cx, y: cy - ry))
        path.addQuadCurve(to: CGPoint(x: cx + rx, y: cy), control: CGPoint(x: cx + inner, y: cy - inner))
        path.addQuadCurve(to: CGPoint(x: cx, y: cy + ry), control: CGPoint(x: cx + inner, y: cy + inner))
        path.addQuadCurve(to: CGPoint(x: cx - rx, y: cy), control: CGPoint(x: cx - inner, y: cy + inner))
        path.addQuadCurve(to: CGPoint(x: cx, y: cy - ry), control: CGPoint(x: cx - inner, y: cy - inner))
        path.closeSubpath()
        return path
    }
}

/// Sleek glowing laptop illustration shown in the top-right corner of the menu bar overlay.
public struct MacModelGlyphView: View {
    public init() {}

    public var body: some View {
        VStack(spacing: 1.5) {
            RoundedRectangle(cornerRadius: 4, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.72, green: 0.99, blue: 0.89),
                            Color(red: 0.76, green: 0.88, blue: 1.00),
                            Color(red: 0.64, green: 0.68, blue: 0.98),
                        ],
                        startPoint: .top,
                        endPoint: .bottomTrailing
                    )
                )
                .frame(width: 46, height: 30)
                .overlay(
                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                        .stroke(Color.white.opacity(0.65), lineWidth: 1.4)
                )
                .shadow(color: MacSweepPalette.actionCyan.opacity(0.35), radius: 8, y: 2)

            RoundedRectangle(cornerRadius: 2, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [Color.white.opacity(0.65), Color.white.opacity(0.28)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
                .frame(width: 56, height: 4)
        }
    }
}
