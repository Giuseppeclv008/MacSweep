import SwiftUI

/// Gives its content its natural height, never more than `maxHeight`.
private struct CappedHeightLayout: Layout {
    let maxHeight: CGFloat

    /// Measures the content unconstrained, then clamps the height.
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard let content = subviews.first else { return .zero }
        let ideal = content.sizeThatFits(ProposedViewSize(width: proposal.width, height: nil))
        return CGSize(width: proposal.width ?? ideal.width, height: min(ideal.height, maxHeight))
    }

    /// Places the content in the clamped bounds so it can switch to scrolling.
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        subviews.first?.place(
            at: bounds.origin, proposal: ProposedViewSize(width: bounds.width, height: bounds.height))
    }
}

/// Stack of status banners that scrolls once it would crowd out the content and actions below.
struct BannerArea<Content: View>: View {
    var maxHeight: CGFloat = 180
    @ViewBuilder let content: Content

    var body: some View {
        CappedHeightLayout(maxHeight: maxHeight) {
            // The first variant is the measured content; scrolling applies only when it is taller.
            ViewThatFits(in: .vertical) {
                VStack(spacing: 0) { content }
                ScrollView {
                    VStack(spacing: 0) { content }
                }
            }
        }
    }
}

/// Two control groups side by side, or stacked when the width is too small.
struct AdaptiveRow<Leading: View, Trailing: View>: View {
    @ViewBuilder let leading: Leading
    @ViewBuilder let trailing: Trailing

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                leading
                Spacer(minLength: 12)
                trailing
            }
            VStack(alignment: .leading, spacing: 8) {
                leading
                trailing
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
