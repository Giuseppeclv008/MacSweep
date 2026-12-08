import AppKit
import SwiftUI
import Testing

@testable import MacSweepKit

@Suite("LayoutTests")
@MainActor
struct LayoutTests {
    @Test("banner area takes its content height up to the cap, then scrolls")
    func bannerAreaIsCapped() {
        let short = NSHostingView(
            rootView: BannerArea(maxHeight: 150) { Color.red.frame(height: 40) }.frame(width: 300))
        let tall = NSHostingView(
            rootView: BannerArea(maxHeight: 150) { Color.red.frame(height: 600) }.frame(width: 300))

        #expect(short.fittingSize.height == 40)
        #expect(tall.fittingSize.height == 150)
    }

    @Test("controls wrap onto a second row when they do not fit side by side")
    func adaptiveRowWraps() {
        /// Fitting height of two 200pt-wide blocks in a row of the given width.
        func height(width: CGFloat) -> CGFloat {
            let row = AdaptiveRow {
                Color.red.frame(width: 200, height: 20)
            } trailing: {
                Color.blue.frame(width: 200, height: 20)
            }
            return NSHostingView(rootView: row.frame(width: width)).fittingSize.height
        }

        #expect(height(width: 500) == 20)
        #expect(height(width: 300) > 40)
    }
}
