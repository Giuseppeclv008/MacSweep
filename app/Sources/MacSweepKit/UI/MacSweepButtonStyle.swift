import SwiftUI

/// Opaque sRGB color with the WCAG math needed to keep button labels legible.
struct MacSweepRGB: Equatable, Sendable {
    let red: Double
    let green: Double
    let blue: Double

    /// Creates a color from normalized sRGB components.
    init(red: Double, green: Double, blue: Double) {
        self.red = red
        self.green = green
        self.blue = blue
    }

    /// Creates a color from a `0xRRGGBB` literal.
    init(hex: UInt32) {
        self.init(
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255
        )
    }

    /// The SwiftUI color for this value.
    var color: Color {
        Color(.sRGB, red: red, green: green, blue: blue)
    }

    /// WCAG relative luminance in `[0, 1]`.
    private var luminance: Double {
        /// Converts one gamma-encoded sRGB channel to linear light.
        func linear(_ channel: Double) -> Double {
            channel <= 0.04045 ? channel / 12.92 : pow((channel + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)
    }

    /// WCAG contrast ratio against `other`, from 1 (identical) to 21 (black on white).
    func contrast(against other: MacSweepRGB) -> Double {
        let lighter = max(luminance, other.luminance)
        let darker = min(luminance, other.luminance)
        return (lighter + 0.05) / (darker + 0.05)
    }

    /// The opaque color seen when this color is drawn at `opacity` over `backdrop`.
    func composited(opacity: Double, over backdrop: MacSweepRGB) -> MacSweepRGB {
        /// Alpha-blends one channel.
        func blend(_ top: Double, _ bottom: Double) -> Double {
            top * opacity + bottom * (1 - opacity)
        }
        return MacSweepRGB(
            red: blend(red, backdrop.red),
            green: blend(green, backdrop.green),
            blue: blend(blue, backdrop.blue)
        )
    }
}

/// Shared MacSweep button look. Unlike the system styles it keeps an explicit, legible label color
/// when disabled and does not dim when the window is inactive.
public struct MacSweepButtonStyle: ButtonStyle {
    public enum Kind: CaseIterable, Sendable {
        case primary
        case secondary
        case destructive
    }

    private let kind: Kind
    private let compact: Bool

    public init(_ kind: Kind, compact: Bool = false) {
        self.kind = kind
        self.compact = compact
    }

    /// Opaque label and fill colors for `kind`, already composited over the window backdrop.
    static func colors(_ kind: Kind, isEnabled: Bool) -> (foreground: MacSweepRGB, background: MacSweepRGB) {
        let backdrop = MacSweepPalette.buttonBackdrop
        let white = MacSweepRGB(hex: 0xFFFFFF)
        let foreground: MacSweepRGB
        let background: MacSweepRGB
        switch kind {
        case .primary:
            foreground = MacSweepPalette.primaryActionLabel
            background = MacSweepPalette.primaryAction
        case .secondary:
            foreground = white
            background = white.composited(opacity: 0.14, over: backdrop)
        case .destructive:
            foreground = white
            background = MacSweepRGB(hex: 0xB3261E)
        }
        if isEnabled {
            return (foreground, background)
        }
        // A disabled button becomes a faint neutral fill with a dimmed white label.
        let fill = white.composited(opacity: 0.08, over: backdrop)
        return (white.composited(opacity: 0.55, over: fill), fill)
    }

    /// Builds the styled button body.
    public func makeBody(configuration: Configuration) -> some View {
        StyledLabel(configuration: configuration, kind: kind, compact: compact)
    }

    /// Nested view so `isEnabled` can be read from the environment.
    private struct StyledLabel: View {
        let configuration: Configuration
        let kind: Kind
        let compact: Bool
        @Environment(\.isEnabled) private var isEnabled

        var body: some View {
            let colors = MacSweepButtonStyle.colors(kind, isEnabled: isEnabled)
            let shape = RoundedRectangle(cornerRadius: compact ? 6 : 8, style: .continuous)

            configuration.label
                .font(compact ? .caption.weight(.medium) : .body.weight(.medium))
                .foregroundStyle(colors.foreground.color)
                .padding(.horizontal, compact ? 9 : 14)
                .padding(.vertical, compact ? 4 : 7)
                .background(shape.fill(colors.background.color))
                .overlay(shape.strokeBorder(Color.white.opacity(0.14), lineWidth: 1))
                .opacity(configuration.isPressed ? 0.75 : 1)
                .contentShape(shape)
        }
    }
}

extension ButtonStyle where Self == MacSweepButtonStyle {
    /// The single most important action on a screen.
    public static var macSweepPrimary: MacSweepButtonStyle { MacSweepButtonStyle(.primary) }
    /// Any other action.
    public static var macSweepSecondary: MacSweepButtonStyle { MacSweepButtonStyle(.secondary) }
    /// Quitting or removing something.
    public static var macSweepDestructive: MacSweepButtonStyle { MacSweepButtonStyle(.destructive) }
}
