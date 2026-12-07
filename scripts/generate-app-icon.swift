#!/usr/bin/env swift
import AppKit
import Foundation

// Renders the MacSweep gradient squircle + sweep crescent + 4-point sparkle icon
// across all macOS .icns resolutions and packs resources/AppIcon.icns via iconutil.

let fileManager = FileManager.default
let scriptURL = URL(fileURLWithPath: #filePath)
let repoRoot = scriptURL.deletingLastPathComponent().deletingLastPathComponent()
let resourcesDir = repoRoot.appendingPathComponent("resources", isDirectory: true)
let icnsOutputURL = resourcesDir.appendingPathComponent("AppIcon.icns")

try fileManager.createDirectory(at: resourcesDir, withIntermediateDirectories: true)

let tempDir = fileManager.temporaryDirectory.appendingPathComponent(
    "macsweep-iconset-\(UUID().uuidString)", isDirectory: true)
let iconsetDir = tempDir.appendingPathComponent("AppIcon.iconset", isDirectory: true)
try fileManager.createDirectory(at: iconsetDir, withIntermediateDirectories: true)
defer { try? fileManager.removeItem(at: tempDir) }

/// Renders the MacSweep gradient icon with squircle backdrop, crescent arc, and sparkle to a PNG file.
func drawIcon(pixelSize: Int, to url: URL) throws {
    let s = CGFloat(pixelSize)
    guard
        let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pixelSize,
            pixelsHigh: pixelSize,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )
    else {
        throw NSError(domain: "IconGen", code: 1)
    }
    rep.size = NSSize(width: s, height: s)

    NSGraphicsContext.saveGraphicsState()
    guard let nsCtx = NSGraphicsContext(bitmapImageRep: rep) else {
        NSGraphicsContext.restoreGraphicsState()
        throw NSError(domain: "IconGen", code: 2)
    }
    NSGraphicsContext.current = nsCtx
    let ctx = nsCtx.cgContext

    ctx.clear(CGRect(x: 0, y: 0, width: s, height: s))

    let margin = s * 0.08
    let cardRect = CGRect(x: margin, y: margin, width: s - margin * 2, height: s - margin * 2)
    let cornerRadius = cardRect.width * 0.225
    let squirclePath = CGPath(
        roundedRect: cardRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

    // Outer shadow for macOS icon depth
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -s * 0.02),
        blur: s * 0.05,
        color: NSColor(calibratedRed: 0.08, green: 0.02, blue: 0.18, alpha: 0.55).cgColor
    )
    ctx.addPath(squirclePath)
    ctx.setFillColor(NSColor(calibratedRed: 0.24, green: 0.10, blue: 0.48, alpha: 1.0).cgColor)
    ctx.fillPath()
    ctx.restoreGState()

    // Diagonal vibrant magenta -> violet -> cyan gradient inside squircle
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.clip()

    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let colors =
        [
            NSColor(calibratedRed: 0.93, green: 0.22, blue: 0.64, alpha: 1.0).cgColor,
            NSColor(calibratedRed: 0.44, green: 0.20, blue: 0.88, alpha: 1.0).cgColor,
            NSColor(calibratedRed: 0.13, green: 0.72, blue: 0.96, alpha: 1.0).cgColor,
        ] as CFArray
    let locations: [CGFloat] = [0.0, 0.52, 1.0]
    if let grad = CGGradient(colorsSpace: colorSpace, colors: colors, locations: locations) {
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: cardRect.minX, y: cardRect.maxY),
            end: CGPoint(x: cardRect.maxX, y: cardRect.minY),
            options: []
        )
    }

    // Subtle top-left glass highlight
    if let glow = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            NSColor(white: 1.0, alpha: 0.28).cgColor,
            NSColor(white: 1.0, alpha: 0.0).cgColor,
        ] as CFArray,
        locations: [0.0, 1.0]
    ) {
        ctx.drawRadialGradient(
            glow,
            startCenter: CGPoint(x: cardRect.minX + cardRect.width * 0.25, y: cardRect.maxY - cardRect.height * 0.22),
            startRadius: 0,
            endCenter: CGPoint(x: cardRect.minX + cardRect.width * 0.25, y: cardRect.maxY - cardRect.height * 0.22),
            endRadius: cardRect.width * 0.55,
            options: []
        )
    }
    ctx.restoreGState()

    // Inner glass border
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.setStrokeColor(NSColor(white: 1.0, alpha: 0.28).cgColor)
    ctx.setLineWidth(max(1.0, s * 0.018))
    ctx.strokePath()
    ctx.restoreGState()

    // Sweep crescent arc
    let cx = s * 0.5
    let cy = s * 0.5
    let arcRadius = cardRect.width * 0.285
    ctx.saveGState()
    ctx.setLineCap(.round)
    ctx.setLineWidth(max(1.5, s * 0.075))
    ctx.setStrokeColor(NSColor(white: 1.0, alpha: 0.92).cgColor)
    ctx.setShadow(
        offset: .zero,
        blur: s * 0.03,
        color: NSColor(calibratedRed: 0.42, green: 0.90, blue: 1.0, alpha: 0.7).cgColor
    )
    ctx.addArc(
        center: CGPoint(x: cx, y: cy),
        radius: arcRadius,
        startAngle: CGFloat.pi * 0.85,
        endAngle: CGFloat.pi * 2.15,
        clockwise: false
    )
    ctx.strokePath()
    ctx.restoreGState()

    // Central 4-point sparkle
    let sx = cx + s * 0.03
    let sy = cy + s * 0.03
    let sr = cardRect.width * 0.21
    let ctrl = sr * 0.28
    let star = CGMutablePath()
    star.move(to: CGPoint(x: sx, y: sy + sr))
    star.addQuadCurve(to: CGPoint(x: sx + sr, y: sy), control: CGPoint(x: sx + ctrl, y: sy + ctrl))
    star.addQuadCurve(to: CGPoint(x: sx, y: sy - sr), control: CGPoint(x: sx + ctrl, y: sy - ctrl))
    star.addQuadCurve(to: CGPoint(x: sx - sr, y: sy), control: CGPoint(x: sx - ctrl, y: sy - ctrl))
    star.addQuadCurve(to: CGPoint(x: sx, y: sy + sr), control: CGPoint(x: sx - ctrl, y: sy + ctrl))
    star.closeSubpath()

    ctx.saveGState()
    ctx.setShadow(offset: .zero, blur: s * 0.04, color: NSColor(white: 1.0, alpha: 0.75).cgColor)
    ctx.addPath(star)
    ctx.setFillColor(NSColor.white.cgColor)
    ctx.fillPath()
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()

    guard let png = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "IconGen", code: 3)
    }
    try png.write(to: url)
}

let specs: [(Int, String)] = [
    (16, "icon_16x16.png"),
    (32, "icon_16x16@2x.png"),
    (32, "icon_32x32.png"),
    (64, "icon_32x32@2x.png"),
    (128, "icon_128x128.png"),
    (256, "icon_128x128@2x.png"),
    (256, "icon_256x256.png"),
    (512, "icon_256x256@2x.png"),
    (512, "icon_512x512.png"),
    (1024, "icon_512x512@2x.png"),
]

for (px, filename) in specs {
    try drawIcon(pixelSize: px, to: iconsetDir.appendingPathComponent(filename))
}

let previewURL = URL(fileURLWithPath: "/tmp/macsweep-icon-preview.png")
try? fileManager.removeItem(at: previewURL)
try fileManager.copyItem(at: iconsetDir.appendingPathComponent("icon_256x256@2x.png"), to: previewURL)

let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", iconsetDir.path, "-o", icnsOutputURL.path]
try proc.run()
proc.waitUntilExit()
guard proc.terminationStatus == 0 else {
    throw NSError(domain: "IconGen", code: Int(proc.terminationStatus))
}

print("Generated \(icnsOutputURL.path)")
