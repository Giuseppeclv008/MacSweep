import AppKit
import SwiftUI

/// Non-activating borderless floating panel used to present section details beside `MenuBarExtra`.
private final class DetailFloatingPanel: NSPanel {
    /// Creates the floating transparent detail panel without activating or stealing key focus.
    init() {
        super.init(
            contentRect: .zero,
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        isFloatingPanel = true
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
    }

    /// Prevents the side detail panel from stealing key window status from `MenuBarExtra`.
    override var canBecomeKey: Bool { false }

    /// Prevents the side detail panel from becoming the application's main window.
    override var canBecomeMain: Bool { false }
}

/// Hosting view that delivers clicks on the very first mouse-down even inside a non-key panel.
private final class FirstMouseHostingView<Content: View>: NSHostingView<Content> {
    /// Accepts first-mouse clicks so buttons in the non-key detail panel trigger immediately.
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool {
        true
    }
}

/// Thread-safe holder ensuring `NotificationCenter` observer tokens are always removed on deinit.
private final class NotificationTokenBox: @unchecked Sendable {
    private let lock = NSLock()
    private var tokens: [any NSObjectProtocol] = []

    /// Replaces currently stored notification tokens after unregistering prior ones.
    func replace(with newTokens: [any NSObjectProtocol]) {
        lock.lock()
        let oldTokens = tokens
        tokens = newTokens
        lock.unlock()
        for token in oldTokens {
            NotificationCenter.default.removeObserver(token)
        }
    }

    /// Unregisters and discards all active notification tokens.
    func clear() {
        replace(with: [])
    }

    deinit {
        for token in tokens {
            NotificationCenter.default.removeObserver(token)
        }
    }
}

/// Manages the lifecycle and anchored geometry of the detached side-by-side overlay detail panel.
@MainActor
public final class OverlayDetailPanelController {
    public static let defaultPanelWidth: CGFloat = 376
    public static let defaultGap: CGFloat = 10
    public static let minimumPanelHeight: CGFloat = 540

    private var panel: DetailFloatingPanel?
    private var hostingView: FirstMouseHostingView<AnyView>?
    private weak var attachedHostWindow: NSWindow?
    private var currentSection: OverlayDetailSection?
    private var onHostDismissedCallback: (@MainActor () -> Void)?
    private let tokenBox = NotificationTokenBox()

    /// Creates a detached overlay detail panel controller.
    public init() {}

    /// Computes a clamped screen frame anchored immediately beside `hostFrame`, preferring the left side.
    public static func computePanelFrame(
        hostFrame: NSRect,
        screenVisibleFrame: NSRect,
        panelWidth: CGFloat = defaultPanelWidth,
        gap: CGFloat = defaultGap,
        minimumHeight: CGFloat = minimumPanelHeight
    ) -> NSRect {
        let maxHeight = max(240, screenVisibleFrame.height - 16)
        let height = min(max(hostFrame.height, minimumHeight), maxHeight)

        let leftX = hostFrame.minX - gap - panelWidth
        let minAllowedX = screenVisibleFrame.minX + 8
        let maxAllowedX = max(minAllowedX, screenVisibleFrame.maxX - panelWidth - 8)
        let x: CGFloat
        if leftX >= minAllowedX {
            x = leftX
        } else {
            x = min(hostFrame.maxX + gap, maxAllowedX)
        }

        let rawY = hostFrame.maxY - height
        let minAllowedY = screenVisibleFrame.minY + 8
        let maxAllowedY = max(minAllowedY, screenVisibleFrame.maxY - height)
        let y = min(max(rawY, minAllowedY), maxAllowedY)

        return NSRect(
            x: x.rounded(),
            y: y.rounded(),
            width: panelWidth,
            height: height.rounded()
        )
    }

    /// Synchronizes visibility, hosted SwiftUI content, and anchored screen geometry for `section`.
    func sync(
        section: OverlayDetailSection?,
        hostWindow: NSWindow?,
        onHostDismissed: @escaping @MainActor () -> Void,
        makeContent: (OverlayDetailSection) -> AnyView
    ) {
        guard let section, let hostWindow else {
            dismiss()
            return
        }

        onHostDismissedCallback = onHostDismissed

        if attachedHostWindow !== hostWindow {
            detachFromCurrentHost()
            attachedHostWindow = hostWindow

            let center = NotificationCenter.default
            let closeToken = center.addObserver(
                forName: NSWindow.willCloseNotification,
                object: hostWindow,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleHostDismissed()
                }
            }
            let resignToken = center.addObserver(
                forName: NSWindow.didResignKeyNotification,
                object: hostWindow,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleHostDismissed()
                }
            }
            tokenBox.replace(with: [closeToken, resignToken])
        }

        let panel = ensurePanel()
        panel.level = NSWindow.Level(rawValue: max(hostWindow.level.rawValue, NSWindow.Level.popUpMenu.rawValue))

        let visibleFrame =
            (hostWindow.screen ?? NSScreen.main)?.visibleFrame
            ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let frame = Self.computePanelFrame(hostFrame: hostWindow.frame, screenVisibleFrame: visibleFrame)

        if hostingView == nil || currentSection != section {
            let root = makeContent(section)
            if let existingHosting = hostingView {
                existingHosting.rootView = root
            } else {
                let hv = FirstMouseHostingView(rootView: root)
                hv.wantsLayer = true
                hv.layer?.backgroundColor = NSColor.clear.cgColor
                panel.contentView = hv
                hostingView = hv
            }
            currentSection = section
        }

        if panel.frame != frame {
            panel.setFrame(frame, display: true)
        }
        if panel.parent !== hostWindow {
            hostWindow.addChildWindow(panel, ordered: .above)
        }
        if !panel.isVisible {
            panel.orderFront(nil)
        }
        panel.invalidateShadow()
    }

    /// Detaches and hides the floating detail panel while clearing host window observers.
    func dismiss() {
        detachFromCurrentHost()
        panel?.orderOut(nil)
        currentSection = nil
        onHostDismissedCallback = nil
    }

    /// Lazily instantiates the floating detail panel instance.
    private func ensurePanel() -> DetailFloatingPanel {
        if let panel {
            return panel
        }
        let created = DetailFloatingPanel()
        panel = created
        return created
    }

    /// Removes the panel as a child window of the previous host and clears notification observers.
    private func detachFromCurrentHost() {
        if let panel, let attachedHostWindow, panel.parent === attachedHostWindow {
            attachedHostWindow.removeChildWindow(panel)
        }
        tokenBox.clear()
        attachedHostWindow = nil
    }

    /// Dismisses the floating panel and notifies the SwiftUI host view when the popover closes or resigns key.
    private func handleHostDismissed() {
        let callback = onHostDismissedCallback
        dismiss()
        callback?()
    }
}

/// Bridges the enclosing `NSWindow` of a SwiftUI `MenuBarExtra(.window)` view to its parent state.
struct PopoverWindowHostBridge: NSViewRepresentable {
    let onWindowChange: @MainActor (NSWindow?) -> Void

    /// Helper `NSView` that notifies its callback whenever its enclosing `NSWindow` changes.
    final class HostProbeView: NSView {
        var onWindowChange: (@MainActor (NSWindow?) -> Void)?
        private weak var lastReportedWindow: NSWindow?

        /// Reports window attachment changes asynchronously to avoid mutating SwiftUI state mid-layout.
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            reportCurrentWindowIfNeeded()
        }

        /// Emits `onWindowChange` only when the resolved `window` pointer differs from the last reported one.
        func reportCurrentWindowIfNeeded() {
            let current = window
            guard lastReportedWindow !== current else { return }
            lastReportedWindow = current
            let callback = onWindowChange
            DispatchQueue.main.async {
                callback?(current)
            }
        }
    }

    /// Creates the AppKit probe view that tracks the `MenuBarExtra` host window.
    func makeNSView(context: Context) -> HostProbeView {
        let view = HostProbeView(frame: .zero)
        view.onWindowChange = onWindowChange
        return view
    }

    /// Updates the callback closure and checks whether the enclosing window changed during re-evaluation.
    func updateNSView(_ nsView: HostProbeView, context: Context) {
        nsView.onWindowChange = onWindowChange
        nsView.reportCurrentWindowIfNeeded()
    }
}
