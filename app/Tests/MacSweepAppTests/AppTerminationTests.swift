import AppKit
import Testing

@testable import MacSweepKit

@Suite("AppTerminationTests")
@MainActor
struct AppTerminationTests {
    @Test("an open sheet no longer blocks termination when relaunching for an update")
    func sheetDoesNotBlockUpdateRelaunch() throws {
        let frame = NSRect(x: 0, y: 0, width: 200, height: 200)
        let parent = NSWindow(contentRect: frame, styleMask: [.titled], backing: .buffered, defer: false)
        let sheet = NSWindow(contentRect: frame, styleMask: [.titled], backing: .buffered, defer: false)
        parent.isReleasedWhenClosed = false
        sheet.isReleasedWhenClosed = false
        parent.beginSheet(sheet) { _ in }
        defer { parent.endSheet(sheet) }
        let attached = try #require(parent.attachedSheet)
        #expect(attached.preventsApplicationTerminationWhenModal)

        var blockedAtTermination: Bool?
        AppTermination.terminateForRelaunch(windows: [parent]) {
            blockedAtTermination = attached.preventsApplicationTerminationWhenModal
        }

        #expect(blockedAtTermination == false)
    }
}
