import AppKit
import SwiftUI

/// Helpers shared by the test suites. Reuse these instead of copying them into a test file.

/// Renders `view` offscreen in dark appearance at 2x and writes it as a PNG.
@MainActor
func renderViewPNG<V: View>(_ view: V, size: CGSize, outputURL: URL) throws {
    let wrapped = ZStack {
        Color(nsColor: .windowBackgroundColor)
        view
    }
    .frame(width: size.width, height: size.height)
    .preferredColorScheme(.dark)

    let rect = NSRect(origin: .zero, size: size)
    let window = NSWindow(contentRect: rect, styleMask: [.borderless], backing: .buffered, defer: false)
    window.appearance = NSAppearance(named: .darkAqua)
    window.backgroundColor = .windowBackgroundColor
    window.isOpaque = true

    let hosting = NSHostingView(rootView: wrapped)
    hosting.frame = rect
    hosting.appearance = NSAppearance(named: .darkAqua)
    window.contentView = hosting

    hosting.layoutSubtreeIfNeeded()
    RunLoop.main.run(until: Date().addingTimeInterval(0.08))
    hosting.layoutSubtreeIfNeeded()

    let scale = 2
    guard
        let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: Int(size.width) * scale,
            pixelsHigh: Int(size.height) * scale,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )
    else {
        throw NSError(domain: "ScreenshotExport", code: 1)
    }
    rep.size = size
    hosting.cacheDisplay(in: rect, to: rep)

    guard let pngData = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "ScreenshotExport", code: 2)
    }
    try pngData.write(to: outputURL)
    window.orderOut(nil)
}

/// A throwaway `UserDefaults` suite that removes itself when released.
final class ScratchDefaults {
    private let suiteName = "local.macsweep.tests.\(UUID().uuidString)"
    let defaults: UserDefaults

    /// Creates an empty suite.
    init() {
        defaults = UserDefaults(suiteName: suiteName)!
    }

    deinit {
        defaults.removePersistentDomain(forName: suiteName)
    }
}
