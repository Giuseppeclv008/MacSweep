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

/// Builds real (ad-hoc signed) app bundles and archives for the update tests.
enum ReleaseFixture {
    enum Layout {
        case zip, dmg, nestedZip, emptyZip, corruptZip
    }

    struct Built {
        let archive: URL
        let app: URL
    }

    /// Runs a system tool and fails if it exits non-zero.
    static func run(_ executable: String, _ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw NSError(domain: "ReleaseFixture", code: Int(process.terminationStatus))
        }
    }

    /// Creates `MacSweep.app` in `root`, archives it as `layout`, and returns both paths.
    static func build(
        in root: URL, bundleID: String? = "io.macsweep.app", version: String? = "0.5.0", signed: Bool = true,
        layout: Layout = .zip, name: String = "MacSweep-v0.5.0-arm64"
    ) throws -> Built {
        let fm = FileManager.default
        let app = root.appendingPathComponent("MacSweep.app", isDirectory: true)
        let contents = app.appendingPathComponent("Contents", isDirectory: true)
        let macOS = contents.appendingPathComponent("MacOS", isDirectory: true)
        try fm.createDirectory(at: macOS, withIntermediateDirectories: true)

        var plist: [String: Any] = ["CFBundleName": "MacSweep", "CFBundleExecutable": "MacSweepApp"]
        plist["CFBundleIdentifier"] = bundleID
        plist["CFBundleShortVersionString"] = version
        if bundleID != nil || version != nil {
            try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
                .write(to: contents.appendingPathComponent("Info.plist"))
        }
        fm.createFile(
            atPath: macOS.appendingPathComponent("MacSweepApp").path, contents: Data("#!/bin/sh\nexit 0\n".utf8),
            attributes: [.posixPermissions: 0o755])
        // A bundle without Info.plist cannot be signed at all.
        if signed && (bundleID != nil || version != nil) {
            try run("/usr/bin/codesign", ["--force", "--sign", "-", app.path])
        }

        let archive: URL
        switch layout {
        case .zip:
            archive = root.appendingPathComponent("\(name).zip")
            try run("/usr/bin/ditto", ["-c", "-k", "--keepParent", app.path, archive.path])
        case .nestedZip:
            let wrapper = root.appendingPathComponent("wrapper", isDirectory: true)
            try fm.createDirectory(at: wrapper, withIntermediateDirectories: true)
            try fm.copyItem(at: app, to: wrapper.appendingPathComponent("MacSweep.app"))
            archive = root.appendingPathComponent("\(name).zip")
            try run("/usr/bin/ditto", ["-c", "-k", "--keepParent", wrapper.path, archive.path])
        case .dmg:
            let folder = root.appendingPathComponent("dmg-src", isDirectory: true)
            try fm.createDirectory(at: folder, withIntermediateDirectories: true)
            try fm.copyItem(at: app, to: folder.appendingPathComponent("MacSweep.app"))
            archive = root.appendingPathComponent("\(name).dmg")
            try run("/usr/bin/hdiutil", ["create", "-srcfolder", folder.path, "-fs", "HFS+", "-quiet", archive.path])
        case .emptyZip:
            let empty = root.appendingPathComponent("empty", isDirectory: true)
            try fm.createDirectory(at: empty, withIntermediateDirectories: true)
            fm.createFile(atPath: empty.appendingPathComponent("readme.txt").path, contents: Data("x".utf8))
            archive = root.appendingPathComponent("\(name).zip")
            try run("/usr/bin/ditto", ["-c", "-k", empty.path, archive.path])
        case .corruptZip:
            archive = root.appendingPathComponent("\(name).zip")
            try Data("not a zip".utf8).write(to: archive)
        }
        return Built(archive: archive, app: app)
    }
}
