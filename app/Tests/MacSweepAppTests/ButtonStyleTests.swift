import Foundation
import Testing

@testable import MacSweepKit

@Suite("ButtonStyleTests")
@MainActor
struct ButtonStyleTests {
    @Test("button colors stay legible", arguments: MacSweepButtonStyle.Kind.allCases)
    func legible(kind: MacSweepButtonStyle.Kind) {
        let enabled = MacSweepButtonStyle.colors(kind, isEnabled: true)
        #expect(enabled.foreground.contrast(against: enabled.background) >= 4.5)
        let disabled = MacSweepButtonStyle.colors(kind, isEnabled: false)
        #expect(disabled.foreground.contrast(against: disabled.background) >= 3.0)
    }

    @Test("contrast ratio of white on black is 21")
    func contrastExtremes() {
        let ratio = MacSweepRGB(hex: 0xFFFFFF).contrast(against: MacSweepRGB(hex: 0x000000))
        #expect(abs(ratio - 21.0) < 0.01)
    }

    @Test("palette uses the Smoked Forest Graphite tokens")
    func forestGraphiteTokens() {
        #expect(MacSweepTokens.backdropTop == MacSweepRGB(hex: 0x132624))
        #expect(MacSweepTokens.backdropMid == MacSweepRGB(hex: 0x0E1C1B))
        #expect(MacSweepTokens.backdropBottom == MacSweepRGB(hex: 0x0A1212))
        #expect(MacSweepTokens.selection == MacSweepRGB(hex: 0x34D399))
        #expect(MacSweepTokens.accent == MacSweepRGB(hex: 0x5EEAD4))
        #expect(MacSweepTokens.primaryAction == MacSweepRGB(hex: 0x10B981))
        #expect(MacSweepTokens.good == MacSweepRGB(hex: 0x4ADE80))
        #expect(MacSweepTokens.warning == MacSweepRGB(hex: 0xF59E0B))
    }

    @Test("views use the shared button styles, not the system bordered ones")
    func noSystemBorderedButtons() throws {
        let ui = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/MacSweepKit/UI")
        for name in try FileManager.default.contentsOfDirectory(atPath: ui.path) where name.hasSuffix(".swift") {
            let text = try String(contentsOf: ui.appendingPathComponent(name), encoding: .utf8)
            #expect(!text.contains(".buttonStyle(.bordered"), "\(name) uses a system bordered style")
        }
    }
}
