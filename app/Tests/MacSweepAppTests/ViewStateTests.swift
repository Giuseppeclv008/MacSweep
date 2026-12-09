import Foundation
import SwiftUI
import Testing

@testable import MacSweepKit

/// Puts the main window, Settings and Docker views through each state a user can reach.
@Suite("ViewStateTests")
@MainActor
struct ViewStateTests {
    private let engine = ScriptedEngine()
    private let scratch = ScratchDefaults()

    /// A scan store on the scripted engine.
    private func makeScanStore(authenticator: ScriptedAuthenticator = .init()) -> SmartScanStore {
        SmartScanStore(engine: engine, authenticator: authenticator, pollInterval: .milliseconds(5))
    }

    /// Renders both interface modes, and every Expert section, for the store's current state.
    private func renderMainWindow(_ store: SmartScanStore, update: AppUpdateStore? = nil) async {
        let settings = AppSettingsStore(userDefaults: scratch.defaults)
        for mode in UIMode.allCases {
            settings.mode = mode
            let tabs: [MainWindowTab] = mode == .expert ? MainWindowTab.allCases : [.junk]
            for tab in tabs {
                await expectRenders(
                    MainWindowView(
                        smartScanStore: store, workspaceActions: SilentWorkspaceActions(), settingsStore: settings,
                        updateStore: update, initialTab: tab, onWindowAppear: {}, onWindowDisappear: {}))
            }
        }
    }

    @Test("main window before any scan, without Full Disk Access")
    func idleState() async {
        await engine.script { $0.fdaGranted = false }
        let store = makeScanStore()
        await store.refreshFDAStatus()
        #expect(store.phase == .idle)
        await renderMainWindow(store)
    }

    @Test("main window with results, dry run, login items, disable and cleanup summaries")
    func resultStates() async {
        let store = makeScanStore()
        await store.startSmartScan()
        #expect(store.phase == .review)
        await renderMainWindow(store)

        await store.previewDryRun()
        await store.scanLoginItems()
        #expect(store.dryRunReport != nil)
        #expect(store.loginItemsScanned)
        await renderMainWindow(store)

        await store.disableUserAgent(ScriptedData.findings[0])
        #expect(store.lastDisableReport != nil)
        await renderMainWindow(store)

        await store.executeClean(confirmPermanentTrash: true)
        #expect(store.cleanReport != nil)
        await renderMainWindow(store)
    }

    @Test("main window while scanning and after a failure")
    func scanningAndErrorStates() async {
        await engine.script { $0.poll = ScriptedData.poll(.running) }
        let store = makeScanStore()
        let scan = Task { await store.startSmartScan() }
        while store.itemsScanned == 0 { await Task.yield() }
        #expect(store.phase == .scanning)
        await renderMainWindow(store)
        await store.cancelSmartScan()
        await engine.script { $0.poll = ScriptedData.poll(.cancelled) }
        await scan.value
        #expect(store.phase == .idle)

        await engine.script { $0.poll = ScriptedData.poll(.failed) }
        await store.startSmartScan()
        #expect(store.phase == .error)
        #expect(store.errorMessage == "warning")
        await renderMainWindow(store)
    }

    @Test("engine failures surface as error messages")
    func engineFailures() async {
        let store = makeScanStore()
        await engine.script { $0.startError = ScriptedError(errorDescription: "cannot start") }
        await store.startSmartScan()
        #expect(store.errorMessage == "cannot start")

        await engine.script {
            $0.startError = nil
            $0.scanId = 0
        }
        await store.startSmartScan()
        #expect(store.phase == .error)

        await engine.script {
            $0.scanId = 7
            $0.pollError = ScriptedError(errorDescription: "poll failed")
        }
        await store.startSmartScan()
        #expect(store.errorMessage == "poll failed")

        await engine.script { $0.pollError = nil }
        await store.startSmartScan()
        await engine.script {
            $0.cleanError = ScriptedError(errorDescription: "clean failed")
            $0.disableError = ScriptedError(errorDescription: "disable failed")
            $0.loginItemsError = ScriptedError(errorDescription: "login failed")
        }
        await store.previewDryRun()
        #expect(store.errorMessage == "clean failed")
        await store.executeClean(confirmPermanentTrash: true)
        await store.disableUserAgent(ScriptedData.findings[0])
        await store.scanLoginItems()
        #expect(store.errorMessage == "login failed")
        await store.disableUserAgent(ScriptedData.findings[1])
        #expect(store.errorMessage == L10n.tr("security.error.userAgentsOnly"))
    }

    @Test("selection changes and the permanent-delete guard")
    func selectionAndTrashGuard() async {
        let store = makeScanStore(authenticator: ScriptedAuthenticator(allows: false))
        await store.startSmartScan()
        let first = ScriptedData.groups[0].items[0].id

        store.toggleItemSelection(first)
        #expect(!store.isItemSelected(first))
        store.setItemSelected(first, isSelected: true)
        #expect(store.isItemSelected(first))

        store.setCategorySelected(.userTrash, isSelected: true)
        #expect(store.hasSelectedUserTrash)
        await store.executeClean(confirmPermanentTrash: false)
        #expect(store.errorMessage == L10n.tr("scan.error.confirmTrash"))

        await store.executeClean(confirmPermanentTrash: true)
        #expect(store.cleanReport == nil, "refused authentication must not clean")
    }

    @Test("Docker view across availability, selection and cleanup report")
    func dockerStates() async {
        let usage = DockerResourceKind.allCases.map {
            DockerCategoryUsage(kind: $0, totalCount: 3, activeCount: 1, totalBytes: 900, reclaimableBytes: 600)
        }
        let availabilities: [DockerAvailability] = [
            .cliNotInstalled, .daemonNotRunning(detail: "down"), .available(binaryPath: "/usr/local/bin/docker"),
        ]
        for availability in availabilities {
            let store = DockerCleanupStore(
                provider: ScriptedDocker(snapshot: .init(availability: availability, categories: usage)),
                authenticator: ScriptedAuthenticator())
            await expectRenders(DockerCleanupView(dockerStore: store))
            await store.refresh()
            await expectRenders(DockerCleanupView(dockerStore: store))
            store.selectRecommended()
            for kind in DockerResourceKind.allCases { store.setSelected(kind, isSelected: true) }
            await store.pruneSelected()
            await expectRenders(DockerCleanupView(dockerStore: store))
            store.clearSelection()
            #expect(DockerResourceKind.allCases.allSatisfy { !store.isSelected($0) })
        }
    }

    @Test("update banner and Settings across the update lifecycle")
    func updateStates() async {
        let release = AppReleaseInfo(
            version: SemanticVersion(major: 9, minor: 0, patch: 0), tagName: "v9.0.0", title: "MacSweep v9.0.0",
            htmlURL: URL(string: "https://github.com/x/y")!,
            archiveAsset: ReleaseAssetInfo(
                name: "a-arm64.zip", downloadURL: URL(string: "https://example.com/a.zip")!, sizeBytes: 1,
                digestSHA256: String(repeating: "a", count: 64)))
        let providers = [
            ScriptedUpdates(release: release),
            ScriptedUpdates(release: release, installError: ScriptedError(errorDescription: "install failed")),
            ScriptedUpdates(release: nil),
        ]
        let settings = AppSettingsStore(userDefaults: scratch.defaults)
        let scan = makeScanStore()

        for provider in providers {
            let update = AppUpdateStore(
                provider: provider, workspaceActions: SilentWorkspaceActions(),
                currentVersion: SemanticVersion(major: 1, minor: 0, patch: 0), onRequestTerminate: {})
            /// Renders every place that shows update state.
            func renderAll() async {
                for style in [UpdateBannerStyle.compact, .window] {
                    await expectRenders(UpdateBannerView(updateStore: update, style: style), width: 600, height: 120)
                }
                await expectRenders(
                    SettingsSheetView(
                        settingsStore: settings, smartScanStore: scan, updateStore: update,
                        workspaceActions: SilentWorkspaceActions(), onClose: {}, onQuit: {}), width: 460)
            }
            await renderAll()
            await update.checkForUpdates()
            await renderAll()
            await renderMainWindow(scan, update: update)
            await update.installAvailableUpdate()
            await renderAll()
            update.openReleasePage()
            update.dismissBanner()
            update.startPeriodicChecks()
            update.stopPeriodicChecks()
        }
    }
}

private struct ScriptedDocker: DockerCleanupProvider {
    let snapshot: DockerDiskUsageSnapshot

    func inspectDiskUsage() async -> DockerDiskUsageSnapshot { snapshot }

    func prune(kind: DockerResourceKind) async -> DockerPruneItemResult {
        let fails = kind == .unusedVolumes
        return DockerPruneItemResult(
            kind: kind, succeeded: !fails, reclaimedBytes: fails ? 0 : 600, error: fails ? "denied" : nil)
    }
}

private struct ScriptedUpdates: AppUpdateProvider {
    let release: AppReleaseInfo?
    var installError: ScriptedError?

    func fetchLatestRelease() async throws -> AppReleaseInfo {
        guard let release else { throw ScriptedError(errorDescription: "offline") }
        return release
    }

    func downloadAndVerifyArchive(for release: AppReleaseInfo) async throws -> URL {
        URL(fileURLWithPath: "/tmp/archive.zip")
    }

    func installAndScheduleRelaunch(verifiedArchiveURL: URL, release: AppReleaseInfo) async throws {
        if let installError { throw installError }
    }
}
