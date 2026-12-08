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
}
