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
                updateStore: currentContainer.updateStore,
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
                duplicateStore: currentContainer.duplicateStore,
                updateStore: currentContainer.updateStore,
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
        .commands {
            SidebarCommands()
        }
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
    let duplicateStore: DuplicateScanStore
    let updateStore: AppUpdateStore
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
        let processMonitorProvider = MacOSProcessMonitorProvider()
        let batteryExtraProvider = MacOSBatteryExtraInfoProvider()

        let telemetryStore = TelemetryStore(
            engine: bridge,
            wifiProvider: wifiProvider,
            storagePurgeableProvider: storagePurgeableProvider,
            bluetoothProvider: bluetoothProvider,
            locationPermissionProvider: locationProvider,
            workspaceActions: workspaceActions,
            speedTestProvider: speedTestProvider,
            processMonitorProvider: processMonitorProvider,
            batteryExtraProvider: batteryExtraProvider
        )
        let smartScanStore = SmartScanStore(
            engine: bridge,
            authenticator: authenticator
        )
        let dockerStore = DockerCleanupStore(
            provider: MacOSDockerProvider(),
            authenticator: authenticator
        )
        let duplicateStore = DuplicateScanStore(
            engine: bridge,
            authenticator: authenticator
        )
        let updateStore = AppUpdateStore(
            provider: GitHubAppUpdateProvider(),
            workspaceActions: workspaceActions
        )
        let settingsStore = AppSettingsStore()
        L10n.setLanguage(settingsStore.language.code())
        settingsStore.onLanguageChange = { L10n.setLanguage($0.code()) }

        storeRef.store = telemetryStore
        self.workspaceActions = workspaceActions
        self.telemetryStore = telemetryStore
        self.smartScanStore = smartScanStore
        self.dockerStore = dockerStore
        self.duplicateStore = duplicateStore
        self.updateStore = updateStore
        self.settingsStore = settingsStore

        updateStore.startPeriodicChecks()

        Task {
            try? await bridge.initialize()
            await smartScanStore.refreshFDAStatus()
        }

        NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak telemetryStore, weak updateStore] _ in
            MainActor.assumeIsolated {
                telemetryStore?.stopPolling()
                updateStore?.stopPeriodicChecks()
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

    /// Sets initial `.accessory` activation policy and observes normal window closures.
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

    /// Brings existing normal windows forward when the user reopens the app from Dock or Finder.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if flag {
            WindowPolicyCoordinator.activateMainWindow()
        }
        return true
    }
}

@MainActor
private enum WindowPolicyCoordinator {
    /// Returns `true` when `window` is a standard titled top-level window rather than a panel or sheet.
    static func isNormalWindow(_ window: NSWindow) -> Bool {
        !(window is NSPanel)
            && window.level == .normal
            && window.styleMask.contains(.titled)
            && window.sheetParent == nil
    }

    /// Returns `true` if any visible or miniaturized standard window remains open.
    static func hasOpenNormalWindows(excluding closingWindow: NSWindow? = nil) -> Bool {
        NSApp.windows.contains { window in
            guard window !== closingWindow else { return false }
            guard isNormalWindow(window) else { return false }
            return window.isVisible || window.isMiniaturized
        }
    }

    /// Switches activation policy to `.regular`, restores minimized windows, and focuses the app.
    static func activateMainWindow() {
        NSApp.setActivationPolicy(.regular)
        for window in NSApp.windows where isNormalWindow(window) && window.isMiniaturized {
            window.deminiaturize(nil)
        }
        NSApp.activate()
    }

    /// Reverts activation policy to `.accessory` once the last standard window closes.
    static func handleWindowWillClose(_ closingWindow: NSWindow?) {
        if let closingWindow, !isNormalWindow(closingWindow) {
            return
        }
        if !hasOpenNormalWindows(excluding: closingWindow) {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    /// Ensures Dock icon visibility stays hidden when no standard windows are active.
    static func deactivateIfNoNormalWindows() {
        if !hasOpenNormalWindows(excluding: nil) {
            NSApp.setActivationPolicy(.accessory)
        }
    }
}
