import AppKit
import MacSweepKit
import Observation
import SwiftUI

// Referencing `SwiftUI.State` via typealias bypasses the missing `SwiftUIMacros` plugin in CLT 27.2.
private typealias AppState = SwiftUI.State

@main
struct MacSweepApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @AppState private var container = AppContainer()

    var body: some Scene {
        let currentContainer = container

        MenuBarExtra("MacSweep", systemImage: "sparkles") {
            MenuBarPopoverView(
                telemetryStore: currentContainer.telemetryStore,
                smartScanStore: currentContainer.smartScanStore,
                settingsStore: currentContainer.settingsStore,
                workspaceActions: currentContainer.workspaceActions,
                onActivateMainWindow: {
                    WindowPolicyCoordinator.activateMainWindow()
                },
                onQuit: {
                    NSApp.terminate(nil)
                }
            )
        }
        .menuBarExtraStyle(.window)

        Window("MacSweep", id: "main") {
            MainWindowView(
                smartScanStore: currentContainer.smartScanStore,
                workspaceActions: currentContainer.workspaceActions,
                settingsStore: currentContainer.settingsStore,
                telemetryStore: currentContainer.telemetryStore,
                dockerStore: currentContainer.dockerStore,
                onWindowAppear: {
                    WindowPolicyCoordinator.activateMainWindow()
                },
                onWindowDisappear: {
                    DispatchQueue.main.async {
                        WindowPolicyCoordinator.deactivateIfNoNormalWindows()
                    }
                }
            )
        }
        .defaultSize(width: 920, height: 660)
    }
}

/// Composition Root constructing all production Rust FFI, native macOS providers, and stores.
@MainActor
@Observable
private final class AppContainer {
    let workspaceActions: MacOSWorkspaceActionsProvider
    let telemetryStore: TelemetryStore
    let smartScanStore: SmartScanStore
    let dockerStore: DockerCleanupStore
    let settingsStore: AppSettingsStore

    init() {
        let bridge = RustBridge()
        let authenticator = LAContextAuthenticator()
        let workspaceActions = MacOSWorkspaceActionsProvider()
        let storeRef = WeakTelemetryStoreRef()

        let locationProvider = MacOSLocationPermissionProvider { _ in
            Task { @MainActor in
                await storeRef.store?.refreshNow()
            }
        }
        let wifiProvider = MacOSWiFiInfoProvider(locationPermissionProvider: locationProvider)
        let storagePurgeableProvider = MacOSStoragePurgeableProvider()
        let bluetoothProvider = MacOSBluetoothDeviceProvider()
        let speedTestProvider = MacOSNetworkQualitySpeedTestProvider()

        let telemetryStore = TelemetryStore(
            engine: bridge,
            wifiProvider: wifiProvider,
            storagePurgeableProvider: storagePurgeableProvider,
            bluetoothProvider: bluetoothProvider,
            locationPermissionProvider: locationProvider,
            workspaceActions: workspaceActions,
            speedTestProvider: speedTestProvider
        )
        let smartScanStore = SmartScanStore(
            engine: bridge,
            authenticator: authenticator
        )
        let dockerStore = DockerCleanupStore(
            provider: MacOSDockerProvider(),
            authenticator: authenticator
        )
        let settingsStore = AppSettingsStore()

        storeRef.store = telemetryStore
        self.workspaceActions = workspaceActions
        self.telemetryStore = telemetryStore
        self.smartScanStore = smartScanStore
        self.dockerStore = dockerStore
        self.settingsStore = settingsStore

        Task {
            try? await bridge.initialize()
            await smartScanStore.refreshFDAStatus()
        }

        NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak telemetryStore] _ in
            MainActor.assumeIsolated {
                telemetryStore?.stopPolling()
            }
        }
    }
}

@MainActor
private final class WeakTelemetryStoreRef {
    weak var store: TelemetryStore?
}

/// Manages `.accessory` vs `.regular` Dock activation policy based on open standard windows.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var windowWillCloseObserver: (any NSObjectProtocol)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        windowWillCloseObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { notification in
            let closingWindow = notification.object as? NSWindow
            MainActor.assumeIsolated {
                WindowPolicyCoordinator.handleWindowWillClose(closingWindow)
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if flag {
            WindowPolicyCoordinator.activateMainWindow()
        }
        return true
    }
}

@MainActor
private enum WindowPolicyCoordinator {
    static func isNormalWindow(_ window: NSWindow) -> Bool {
        !(window is NSPanel)
            && window.level == .normal
            && window.styleMask.contains(.titled)
            && window.sheetParent == nil
    }

    static func hasOpenNormalWindows(excluding closingWindow: NSWindow? = nil) -> Bool {
        NSApp.windows.contains { window in
            guard window !== closingWindow else { return false }
            guard isNormalWindow(window) else { return false }
            return window.isVisible || window.isMiniaturized
        }
    }

    static func activateMainWindow() {
        NSApp.setActivationPolicy(.regular)
        for window in NSApp.windows where isNormalWindow(window) && window.isMiniaturized {
            window.deminiaturize(nil)
        }
        NSApp.activate()
    }

    static func handleWindowWillClose(_ closingWindow: NSWindow?) {
        if let closingWindow, !isNormalWindow(closingWindow) {
            return
        }
        if !hasOpenNormalWindows(excluding: closingWindow) {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    static func deactivateIfNoNormalWindows() {
        if !hasOpenNormalWindows(excluding: nil) {
            NSApp.setActivationPolicy(.accessory)
        }
    }
}
