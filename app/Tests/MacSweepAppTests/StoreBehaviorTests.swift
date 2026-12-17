import Foundation
import Testing

@testable import MacSweepKit

@Suite("StoreBehaviorTests")
@MainActor
struct StoreBehaviorTests {
    @Test("executeClean aborts immediately without calling CleanExecute when LocalAuthenticator denies")
    func testCleanAbortsWhenLocalAuthDenied() async {
        let engine = MockCoreEngineClient()
        let auth = MockLocalAuthenticator(results: [false, false])
        await engine.setScanPollSequence([
            TestFixtures.completedScanPoll(
                scanId: 10,
                junkGroups: [
                    JunkCategoryGroup(
                        category: .userCaches,
                        items: [
                            TestFixtures.junkItem(
                                id: "cache:1", path: "/Users/test/Library/Caches/demo", defaultSelected: true)
                        ]
                    ),
                    JunkCategoryGroup(
                        category: .userTrash,
                        items: [
                            TestFixtures.junkItem(
                                id: "trash:1", path: "/Users/test/.Trash/old.zip", defaultSelected: false)
                        ]
                    ),
                ]
            )
        ])

        let store = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))
        await store.startSmartScan()
        #expect(store.phase == .review)
        #expect(store.selectedItemIDs == ["cache:1"])

        await store.executeClean(confirmPermanentTrash: false)
        #expect(await auth.recordedReasons.count == 1)
        #expect(await engine.cleanRequests.isEmpty)
        #expect(store.cleanReport == nil)
        #expect(store.phase == .review)

        store.toggleItemSelection("trash:1")
        #expect(store.hasSelectedUserTrash)
        await store.executeClean(confirmPermanentTrash: true)
        #expect(await auth.recordedReasons.count == 2)
        #expect(await engine.cleanRequests.isEmpty)
        #expect(store.cleanReport == nil)
        #expect(store.phase == .review)
    }

    @Test("previewDryRun executes CleanRequest(dryRun: true) without invoking LocalAuthenticator")
    func testDryRunSkipsLocalAuth() async {
        let engine = MockCoreEngineClient()
        let auth = MockLocalAuthenticator(results: [false])
        await engine.setScanPollSequence([
            TestFixtures.completedScanPoll(
                scanId: 11,
                junkGroups: [
                    JunkCategoryGroup(
                        category: .devJunk,
                        items: [
                            TestFixtures.junkItem(
                                id: "dev:1", path: "/Users/test/Library/Developer/Xcode/DerivedData/App",
                                defaultSelected: true),
                            TestFixtures.junkItem(
                                id: "dev:archive", path: "/Users/test/Library/Developer/Xcode/Archives/Old.xcarchive",
                                defaultSelected: false),
                        ]
                    )
                ]
            )
        ])

        let store = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))
        await store.startSmartScan()
        #expect(store.selectedItemIDs == ["dev:1"])

        await store.previewDryRun()
        #expect(await auth.recordedReasons.isEmpty)

        let requests = await engine.cleanRequests
        #expect(requests.count == 1)
        #expect(requests[0].dryRun == true)
        #expect(requests[0].confirmPermanentTrash == false)
        #expect(
            requests[0].targets == [
                CleanTarget(category: .devJunk, path: "/Users/test/Library/Developer/Xcode/DerivedData/App")
            ])
        #expect(store.dryRunReport?.dryRun == true)
        #expect(store.phase == .review)
    }

    @Test("disableUserAgent blocks mutation when LocalAuthenticator denies and succeeds when approved")
    func testDisableUserAgentRequiresLocalAuth() async {
        let userAgent = TestFixtures.securityFinding(
            id: "sec:agent:user",
            kind: .launchAgent,
            path: "/Users/test/Library/LaunchAgents/com.example.agent.plist",
            canDisableUserAgent: true
        )
        let systemDaemon = TestFixtures.securityFinding(
            id: "sec:daemon:sys",
            kind: .launchDaemon,
            path: "/Library/LaunchDaemons/com.example.daemon.plist",
            canDisableUserAgent: false
        )

        let engine = MockCoreEngineClient()
        let auth = MockLocalAuthenticator(results: [false, true])
        await engine.setScanPollSequence([
            TestFixtures.completedScanPoll(scanId: 12, securityFindings: [userAgent, systemDaemon])
        ])

        let store = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))
        await store.startSmartScan()

        // Non-disableable system daemon is rejected before prompting or calling FFI.
        await store.disableUserAgent(systemDaemon)
        #expect(await auth.recordedReasons.isEmpty)
        #expect(await engine.disabledPlistPaths.isEmpty)

        // Denied LocalAuthentication aborts without calling engine.disableUserAgent.
        await store.disableUserAgent(userAgent)
        #expect(await auth.recordedReasons.count == 1)
        #expect(await engine.disabledPlistPaths.isEmpty)
        #expect(store.securityFindings.map(\.id) == ["sec:agent:user", "sec:daemon:sys"])

        // Approved LocalAuthentication disables user LaunchAgent and removes it from findings.
        await store.disableUserAgent(userAgent)
        #expect(await auth.recordedReasons.count == 2)
        #expect(await engine.disabledPlistPaths == ["/Users/test/Library/LaunchAgents/com.example.agent.plist"])
        #expect(store.lastDisableReport?.movedToTrash == true)
        #expect(store.securityFindings.map(\.id) == ["sec:daemon:sys"])
    }

    @Test("TelemetryStore switches between minimal (closed) and full (open) adaptive polling")
    func testTelemetrySwitchesPollingModeOnPopoverToggle() async throws {
        let engine = MockCoreEngineClient()
        let wifiProvider = SpyWiFiInfoProvider(
            info: WiFiInfo(
                interfaceName: "en0",
                isPoweredOn: true,
                isConnected: true,
                ssid: "StudioWiFi",
                rssiDbm: -48,
                txRateMbps: 1200
            ))
        let storageProvider = SpyStoragePurgeableProvider(
            info: StoragePurgeableInfo(
                purgeableBytes: 4_000_000_000,
                importantAvailableBytes: 124_000_000_000,
                regularAvailableBytes: 120_000_000_000
            ))
        let bluetoothProvider = SpyBluetoothDeviceProvider(devices: [
            BluetoothDeviceInfo(
                id: "aa-bb", name: "Magic Mouse", address: "aa:bb", isConnected: true, batteryPercent: 87)
        ])
        let locationProvider = SpyLocationPermissionProvider(status: .authorized)
        let workspaceProvider = SpyWorkspaceActionsProvider()

        let store = TelemetryStore(
            engine: engine,
            wifiProvider: wifiProvider,
            storagePurgeableProvider: storageProvider,
            bluetoothProvider: bluetoothProvider,
            locationPermissionProvider: locationProvider,
            workspaceActions: workspaceProvider,
            fullInterval: .milliseconds(20),
            minimalInterval: .milliseconds(20)
        )
        defer { store.stopPolling() }

        // Closed popover starts in minimal mode (includeDevices == false) and skips heavy providers.
        try await waitUntil {
            await engine.telemetryCallFlags.count >= 1 && store.metrics != nil
        }
        #expect(store.isPopoverOpen == false)
        let initialFlags = await engine.telemetryCallFlags
        #expect(!initialFlags.isEmpty)
        #expect(initialFlags.allSatisfy { $0 == false })
        #expect(wifiProvider.callCount == 0)
        #expect(storageProvider.callCount == 0)
        #expect(bluetoothProvider.callCount == 0)
        #expect(store.metrics?.bluetoothDevices.isEmpty == true)
        #expect(store.metrics?.wifi == WiFiInfo())

        // Opening popover triggers immediate full refresh (includeDevices == true) + native providers.
        store.setPopoverOpen(true)
        #expect(store.isPopoverOpen == true)
        try await waitUntil {
            await engine.telemetryCallFlags.contains(true)
                && store.metrics?.bluetoothDevices.count == 1
        }
        #expect(wifiProvider.callCount >= 1)
        #expect(storageProvider.callCount >= 1)
        #expect(bluetoothProvider.callCount >= 1)
        #expect(store.metrics?.wifi.ssid == "StudioWiFi")
        #expect(store.metrics?.storagePurgeable.purgeableBytes == 4_000_000_000)
        #expect(store.metrics?.locationPermission == .authorized)

        // Closing popover switches back to minimal mode (includeDevices == false) and skips device providers.
        let callsBeforeClose = await engine.telemetryCallFlags.count
        store.setPopoverOpen(false)
        #expect(store.isPopoverOpen == false)
        try await waitUntil {
            let flags = await engine.telemetryCallFlags
            return flags.count > callsBeforeClose && flags.last == false
        }
        let wifiCountAtMinimal = wifiProvider.callCount
        let storageCountAtMinimal = storageProvider.callCount
        let btCountAtMinimal = bluetoothProvider.callCount
        let totalCallsAtMinimal = await engine.telemetryCallFlags.count

        try await waitUntil {
            await engine.telemetryCallFlags.count > totalCallsAtMinimal
        }
        let trailingFlags = Array((await engine.telemetryCallFlags).dropFirst(totalCallsAtMinimal))
        #expect(!trailingFlags.isEmpty)
        #expect(trailingFlags.allSatisfy { $0 == false })
        #expect(wifiProvider.callCount == wifiCountAtMinimal)
        #expect(storageProvider.callCount == storageCountAtMinimal)
        #expect(bluetoothProvider.callCount == btCountAtMinimal)
    }

    @Test("SmartScanStore polls until Completed, initializes default selections, and drops handle once")
    func testSmartScanDropsHandleOnCompletion() async {
        let engine = MockCoreEngineClient()
        let auth = MockLocalAuthenticator(results: [])
        await engine.setNextScanId(42)
        await engine.setScanPollSequence([
            ScanPollResponse(
                scanId: 42,
                status: .running,
                phase: "Scanning DevJunk",
                itemsScanned: 3,
                bytesFound: 1024,
                permissionDeniedCount: 1,
                junkGroups: [],
                securityFindings: [],
                warnings: []
            ),
            TestFixtures.completedScanPoll(
                scanId: 42,
                junkGroups: [
                    JunkCategoryGroup(
                        category: .devJunk,
                        items: [
                            TestFixtures.junkItem(
                                id: "dev:1", path: "/Users/test/Library/Caches/Homebrew/x", defaultSelected: true),
                            TestFixtures.junkItem(
                                id: "dev:archive", path: "/Users/test/Library/Developer/Xcode/Archives/a.xcarchive",
                                defaultSelected: false),
                        ]
                    ),
                    JunkCategoryGroup(
                        category: .appLeftovers,
                        items: [
                            TestFixtures.junkItem(
                                id: "left:high", path: "/Users/test/Library/Application Support/com.dead.app",
                                confidence: .high, defaultSelected: true),
                            TestFixtures.junkItem(
                                id: "left:amb", path: "/Users/test/Library/Application Support/RandomTool",
                                confidence: .ambiguous, defaultSelected: false),
                        ]
                    ),
                    JunkCategoryGroup(
                        category: .largeAndOldFiles,
                        items: [
                            TestFixtures.junkItem(
                                id: "large:1", path: "/Users/test/Downloads/iso.dmg", defaultSelected: false)
                        ]
                    ),
                    JunkCategoryGroup(
                        category: .userTrash,
                        items: [
                            TestFixtures.junkItem(
                                id: "trash:1", path: "/Users/test/.Trash/old.zip", defaultSelected: false)
                        ]
                    ),
                ]
            ),
        ])

        let store = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))
        await store.startSmartScan()

        #expect(store.phase == .review)
        #expect(await engine.pollCount(for: 42) == 2)
        #expect(await engine.droppedScanIDs == [42])
        #expect(store.selectedItemIDs == Set(["dev:1", "left:high"]))
    }

    @Test("scanLoginItems appends LoginItem findings cleanly without duplicating existing IDs")
    func testScanLoginItemsMergesIntoSecurityFindings() async {
        let existingAgent = TestFixtures.securityFinding(
            id: "sec:agent:1",
            kind: .launchAgent,
            path: "/Users/test/Library/LaunchAgents/com.example.plist",
            canDisableUserAgent: true
        )
        let existingLogin = TestFixtures.securityFinding(
            id: "sec:login:1",
            kind: .loginItem,
            path: "/Applications/Helper.app",
            canDisableUserAgent: false
        )
        let newLogin = TestFixtures.securityFinding(
            id: "sec:login:2",
            kind: .loginItem,
            path: "/Applications/Updater.app",
            canDisableUserAgent: false
        )

        let engine = MockCoreEngineClient()
        let auth = MockLocalAuthenticator(results: [])
        await engine.setScanPollSequence([
            TestFixtures.completedScanPoll(scanId: 15, securityFindings: [existingAgent, existingLogin])
        ])
        await engine.setLoginItemFindings([existingLogin, newLogin, newLogin])

        let store = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))
        await store.startSmartScan()
        await store.scanLoginItems()

        #expect(await auth.recordedReasons.isEmpty)
        #expect(store.loginItemsScanned == true)
        #expect(store.securityFindings.map(\.id) == ["sec:agent:1", "sec:login:1", "sec:login:2"])
    }

    @Test("TelemetryStore delegates Wi-Fi permission request and volume eject with error surfacing")
    func testTelemetryDelegatesWiFiPermissionAndVolumeEject() async {
        enum SampleError: LocalizedError {
            case busy
            var errorDescription: String? { "Volume busy" }
        }

        let engine = MockCoreEngineClient()
        let locationProvider = SpyLocationPermissionProvider(status: .notDetermined)
        let workspaceProvider = SpyWorkspaceActionsProvider()
        let store = TelemetryStore(
            engine: engine,
            wifiProvider: SpyWiFiInfoProvider(info: WiFiInfo()),
            storagePurgeableProvider: SpyStoragePurgeableProvider(info: StoragePurgeableInfo()),
            bluetoothProvider: SpyBluetoothDeviceProvider(devices: []),
            locationPermissionProvider: locationProvider,
            workspaceActions: workspaceProvider,
            fullInterval: .seconds(2),
            minimalInterval: .seconds(15),
            startImmediately: false
        )

        #expect(locationProvider.requestPermissionCount == 0)
        store.requestWiFiSSIDPermission()
        #expect(locationProvider.requestPermissionCount == 1)

        store.ejectVolume(mountPath: "/Volumes/BackupDrive")
        #expect(workspaceProvider.ejectedMountPaths == ["/Volumes/BackupDrive"])
        #expect(store.lastError == nil)

        workspaceProvider.nextEjectError = SampleError.busy
        store.ejectVolume(mountPath: "/Volumes/BusyDrive")
        #expect(workspaceProvider.ejectedMountPaths == ["/Volumes/BackupDrive", "/Volumes/BusyDrive"])
        #expect(store.lastError == "Volume busy")
    }

    @Test("SmartScanStore checks FDA and drops scan handle on cancellation and failure")
    func testSmartScanChecksFDAAndDropsOnCancelAndFailure() async throws {
        // 1. Cancellation path
        let cancelEngine = MockCoreEngineClient()
        await cancelEngine.setFDAStatus(false)
        await cancelEngine.setNextScanId(77)
        await cancelEngine.setAutoCancelAfterCancelCall(true, runningPollsAfterCancel: 1)
        await cancelEngine.setScanPollSequence([
            ScanPollResponse(
                scanId: 77,
                status: .running,
                phase: "Scanning",
                itemsScanned: 1,
                bytesFound: 512,
                permissionDeniedCount: 0,
                junkGroups: [],
                securityFindings: [],
                warnings: []
            ),
            ScanPollResponse(
                scanId: 77,
                status: .running,
                phase: "Scanning",
                itemsScanned: 2,
                bytesFound: 1024,
                permissionDeniedCount: 0,
                junkGroups: [],
                securityFindings: [],
                warnings: []
            ),
        ])

        let store = SmartScanStore(
            engine: cancelEngine,
            authenticator: MockLocalAuthenticator(results: []),
            pollInterval: .milliseconds(15)
        )
        await store.refreshFDAStatus()
        #expect(store.fdaGranted == false)

        await cancelEngine.setFDAStatus(true)
        let scanTask = Task {
            await store.startSmartScan()
        }
        try await waitUntil {
            await cancelEngine.pollCount(for: 77) >= 1
        }
        #expect(store.fdaGranted == true)
        await store.cancelSmartScan()
        await store.cancelSmartScan()
        await scanTask.value

        #expect(store.phase == .idle)
        #expect(await cancelEngine.cancelledScanIDs == [77])
        #expect(await cancelEngine.droppedScanIDs == [77])

        // 2. Failure path
        let failEngine = MockCoreEngineClient()
        await failEngine.setNextScanId(88)
        await failEngine.setScanPollSequence([
            ScanPollResponse(
                scanId: 88,
                status: .failed,
                phase: "Failed",
                itemsScanned: 0,
                bytesFound: 0,
                permissionDeniedCount: 0,
                junkGroups: [],
                securityFindings: [],
                warnings: ["worker panicked"]
            )
        ])
        let failStore = SmartScanStore(
            engine: failEngine,
            authenticator: MockLocalAuthenticator(results: []),
            pollInterval: .milliseconds(5)
        )
        await failStore.startSmartScan()
        #expect(failStore.phase == .error)
        #expect(failStore.errorMessage == "worker panicked")
        #expect(await failEngine.droppedScanIDs == [88])
    }

    @Test("executeClean forwards permanent trash confirmation after LocalAuthenticator approval")
    func testExecuteCleanSucceedsAfterLocalAuthAndForwardsPermanentTrashConfirmation() async {
        let engine = MockCoreEngineClient()
        let auth = MockLocalAuthenticator(results: [true])
        let cachePath = "/Users/test/Library/Caches/demo"
        let trashPath = "/Users/test/.Trash/old.zip"
        await engine.setScanPollSequence([
            TestFixtures.completedScanPoll(
                scanId: 91,
                junkGroups: [
                    JunkCategoryGroup(
                        category: .userCaches,
                        items: [
                            TestFixtures.junkItem(id: "cache:1", path: cachePath, sizeBytes: 100, defaultSelected: true)
                        ]
                    ),
                    JunkCategoryGroup(
                        category: .userTrash,
                        items: [
                            TestFixtures.junkItem(
                                id: "trash:1", path: trashPath, sizeBytes: 200, defaultSelected: false)
                        ]
                    ),
                ]
            )
        ])

        let store = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))
        await store.startSmartScan()
        store.toggleItemSelection("trash:1")
        #expect(store.selectedItemIDs == ["cache:1", "trash:1"])
        #expect(store.hasSelectedUserTrash)
        #expect(store.selectedBytes == 300)

        await store.executeClean(confirmPermanentTrash: true)

        #expect(await auth.recordedReasons.count == 1)
        let requests = await engine.cleanRequests
        #expect(requests.count == 2)
        #expect(requests.allSatisfy { !$0.dryRun && $0.confirmPermanentTrash })
        #expect(requests.flatMap(\.targets).count == 2)
        #expect(store.phase == .summary)
        #expect(store.cleanReport?.bytesFreed == 300)
        #expect(store.cleanProgress == nil)
        #expect(store.selectedItemIDs.isEmpty)
    }

    @Test("executeClean rejects unconfirmed UserTrash selection before invoking LocalAuthenticator")
    func testExecuteCleanRejectsUnconfirmedUserTrashBeforeAuth() async {
        let engine = MockCoreEngineClient()
        let auth = MockLocalAuthenticator(results: [true])
        await engine.setScanPollSequence([
            TestFixtures.completedScanPoll(
                scanId: 92,
                junkGroups: [
                    JunkCategoryGroup(
                        category: .userCaches,
                        items: [
                            TestFixtures.junkItem(
                                id: "cache:1", path: "/Users/test/Library/Caches/demo", sizeBytes: 100,
                                defaultSelected: true)
                        ]
                    ),
                    JunkCategoryGroup(
                        category: .userTrash,
                        items: [
                            TestFixtures.junkItem(
                                id: "trash:1", path: "/Users/test/.Trash/old.zip", sizeBytes: 200,
                                defaultSelected: false)
                        ]
                    ),
                ]
            )
        ])

        let store = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))
        await store.startSmartScan()
        store.toggleItemSelection("trash:1")
        #expect(store.hasSelectedUserTrash)

        await store.executeClean(confirmPermanentTrash: false)

        #expect(await auth.recordedReasons.isEmpty)
        #expect(await engine.cleanRequests.isEmpty)
        #expect(store.errorMessage == "Conferma prima l'eliminazione definitiva del Cestino.")
        #expect(store.phase == .review)
    }

    @Test("Concurrent executeClean and disableUserAgent calls do not stack auth or mutations while suspended")
    func testConcurrentExecuteCleanAndDisableUserAgentPreventReentrancyDuringAuth() async throws {
        let userAgent = TestFixtures.securityFinding(
            id: "sec:agent:reentrant",
            kind: .launchAgent,
            path: "/Users/test/Library/LaunchAgents/com.example.reentrant.plist",
            canDisableUserAgent: true
        )

        // 1. Concurrent executeClean & startSmartScan while LocalAuthenticator is suspended
        let engine1 = MockCoreEngineClient()
        let auth1 = SuspendingLocalAuthenticator()
        await engine1.setScanPollSequence([
            TestFixtures.completedScanPoll(
                scanId: 93,
                junkGroups: [
                    JunkCategoryGroup(
                        category: .userCaches,
                        items: [
                            TestFixtures.junkItem(
                                id: "cache:1", path: "/Users/test/Library/Caches/demo", defaultSelected: true)
                        ]
                    )
                ],
                securityFindings: [userAgent]
            )
        ])

        let store1 = SmartScanStore(engine: engine1, authenticator: auth1, pollInterval: .milliseconds(5))
        await store1.startSmartScan()
        #expect(store1.phase == .review)

        let cleanTask1 = Task { await store1.executeClean(confirmPermanentTrash: false) }
        try await waitUntil {
            await auth1.isSuspended
        }

        let cleanTask2 = Task { await store1.executeClean(confirmPermanentTrash: false) }
        let scanTaskDuringAuth = Task { await store1.startSmartScan() }
        await cleanTask2.value
        await scanTaskDuringAuth.value

        #expect(await auth1.recordedReasons.count == 1)
        #expect(store1.phase == .review)
        #expect(await engine1.cleanRequests.isEmpty)

        await auth1.resume(returning: true)
        await cleanTask1.value

        #expect(await engine1.cleanRequests.count == 1)
        #expect(store1.phase == .summary)

        // 2. Concurrent disableUserAgent for the same finding while LocalAuthenticator is suspended
        let engine2 = MockCoreEngineClient()
        let auth2 = SuspendingLocalAuthenticator()
        await engine2.setScanPollSequence([
            TestFixtures.completedScanPoll(scanId: 94, securityFindings: [userAgent])
        ])

        let store2 = SmartScanStore(engine: engine2, authenticator: auth2, pollInterval: .milliseconds(5))
        await store2.startSmartScan()

        let disableTask1 = Task { await store2.disableUserAgent(userAgent) }
        try await waitUntil {
            await auth2.isSuspended
        }

        let disableTask2 = Task { await store2.disableUserAgent(userAgent) }
        await disableTask2.value
        #expect(await auth2.recordedReasons.count == 1)
        #expect(await engine2.disabledPlistPaths.isEmpty)

        await auth2.resume(returning: true)
        await disableTask1.value

        #expect(await engine2.disabledPlistPaths == [userAgent.itemPath])
        #expect(store2.securityFindings.isEmpty)
    }

    @Test(
        "TelemetryStore speed test transitions idle -> running -> completed, supports cancellation, and surfaces failures"
    )
    func testTelemetryStoreSpeedTestLifecycle() async throws {
        let engine = MockCoreEngineClient()
        let speedProvider = StubNetworkSpeedTestProvider()
        let store = TelemetryStore(
            engine: engine,
            wifiProvider: SpyWiFiInfoProvider(info: WiFiInfo()),
            storagePurgeableProvider: SpyStoragePurgeableProvider(info: StoragePurgeableInfo()),
            bluetoothProvider: SpyBluetoothDeviceProvider(devices: []),
            locationPermissionProvider: SpyLocationPermissionProvider(status: .notDetermined),
            workspaceActions: SpyWorkspaceActionsProvider(),
            speedTestProvider: speedProvider,
            startImmediately: false
        )

        #expect(store.speedTestState == .idle)

        // 1. Start -> running -> completed.
        let expectedResult = NetworkSpeedTestResult(
            downloadMbps: 420.5,
            uploadMbps: 180.2,
            baseRttMs: 19.0,
            responsivenessRpm: 620.0,
            interfaceName: "en0",
            measuredAt: Date(timeIntervalSince1970: 1_765_000_000)
        )
        await speedProvider.setMode(.suspend)
        store.startSpeedTest()
        #expect(store.speedTestState == .running)
        try await waitUntil {
            await speedProvider.isSuspended
        }
        await speedProvider.resume(with: .success(expectedResult))
        try await waitUntil {
            store.speedTestState == .completed(expectedResult)
        }

        // 2. Start -> cancel ignores stale completion and stays idle.
        await speedProvider.setMode(.suspend)
        store.startSpeedTest()
        #expect(store.speedTestState == .running)
        try await waitUntil {
            await speedProvider.isSuspended
        }
        store.cancelSpeedTest()
        #expect(store.speedTestState == .idle)
        await speedProvider.resume(with: .success(expectedResult))
        try await Task.sleep(for: .milliseconds(25))
        #expect(store.speedTestState == .idle)

        // 3. Failure transitions to .failed(message) and clearSpeedTestResult resets to .idle.
        await speedProvider.setMode(.immediate(.failure(NetworkSpeedTestError.executionFailed("offline"))))
        store.startSpeedTest()
        try await waitUntil {
            if case .failed = store.speedTestState { return true }
            return false
        }
        store.clearSpeedTestResult()
        #expect(store.speedTestState == .idle)
    }

    @Test("TelemetryStore records history, ranks top CPU/memory apps on open popover, and supports graceful terminate")
    func testTelemetryStoreAppsAndHistory() async {
        let engine = MockCoreEngineClient()
        let processProvider = SpyProcessMonitorProvider(apps: [
            RunningAppUsage(
                pid: 101, name: "Finder", bundleIdentifier: "com.apple.finder", memoryBytes: 500_000_000,
                cpuPercent: 1.2, canTerminate: false),
            RunningAppUsage(
                pid: 202, name: "Brave Browser", bundleIdentifier: "com.brave.Browser", memoryBytes: 4_500_000_000,
                cpuPercent: 18.5, canTerminate: true),
            RunningAppUsage(
                pid: 303, name: "Xcode", bundleIdentifier: "com.apple.dt.Xcode", memoryBytes: 3_100_000_000,
                cpuPercent: 42.0, canTerminate: true),
        ])
        let batteryProvider = SpyBatteryExtraInfoProvider(
            info: BatteryExtraInfo(temperatureC: 31.4, designCycleCount: 1000))

        let store = TelemetryStore(
            engine: engine,
            wifiProvider: SpyWiFiInfoProvider(info: WiFiInfo()),
            storagePurgeableProvider: SpyStoragePurgeableProvider(info: StoragePurgeableInfo()),
            bluetoothProvider: SpyBluetoothDeviceProvider(devices: []),
            locationPermissionProvider: SpyLocationPermissionProvider(status: .notDetermined),
            workspaceActions: SpyWorkspaceActionsProvider(),
            speedTestProvider: StubNetworkSpeedTestProvider(),
            processMonitorProvider: processProvider,
            batteryExtraProvider: batteryProvider,
            startImmediately: false
        )

        // Closed refresh skips runningApps sampling while still recording history
        await store.refreshNow()
        #expect(processProvider.sampleCount == 0)
        #expect(store.runningApps.isEmpty)
        #expect(store.networkRxHistory.count == 1)
        #expect(store.cpuHistory.count == 1)

        // Open popover samples runningApps + batteryExtra
        store.setPopoverOpen(true)
        await store.refreshNow()
        #expect(processProvider.sampleCount >= 1)
        #expect(store.batteryExtra.designCycleCount == 1000)
        #expect(store.topMemoryApps.first?.name == "Brave Browser")
        #expect(store.topCpuApps.first?.name == "Xcode")

        // Graceful termination removes PID immediately and forwards to provider
        #expect(store.terminateApp(pid: 202))
        #expect(processProvider.terminatedPids == [202])
        #expect(!store.runningApps.contains { $0.pid == 202 })
        store.stopPolling()
    }

    @Test("executeClean exposes selectedJunkGroups and per-item live progress transitions with single auth")
    func testExecuteCleanEmitsPerItemProgressAndSelectedGroups() async throws {
        let engine = MockCoreEngineClient()
        let auth = MockLocalAuthenticator(results: [true])
        await engine.setScanPollSequence([
            TestFixtures.completedScanPoll(
                scanId: 94,
                junkGroups: [
                    JunkCategoryGroup(
                        category: .userCaches,
                        items: [
                            TestFixtures.junkItem(
                                id: "cache:1", path: "/Users/test/Library/Caches/alpha", sizeBytes: 100,
                                defaultSelected: true),
                            TestFixtures.junkItem(
                                id: "cache:2", path: "/Users/test/Library/Caches/beta", sizeBytes: 250,
                                defaultSelected: false),
                        ]
                    ),
                    JunkCategoryGroup(
                        category: .userLogs,
                        items: [
                            TestFixtures.junkItem(
                                id: "log:1", path: "/Users/test/Library/Logs/app.log", sizeBytes: 100,
                                defaultSelected: true)
                        ]
                    ),
                ]
            )
        ])
        await engine.setPauseClean(true)

        let store = SmartScanStore(engine: engine, authenticator: auth, pollInterval: .milliseconds(5))
        await store.startSmartScan()
        #expect(store.phase == .review)

        // selectedJunkGroups excludes unselected cache:2
        #expect(store.selectedJunkGroups.count == 2)
        #expect(store.selectedJunkGroups[0].items.map(\.id) == ["cache:1"])
        #expect(store.selectedJunkGroups[1].items.map(\.id) == ["log:1"])

        let cleanTask = Task {
            await store.executeClean(confirmPermanentTrash: false)
        }

        // Wait for item 1 in-flight
        try await waitUntil {
            await engine.isCleanSuspended
        }
        #expect(store.phase == .cleaning)
        #expect(store.cleanProgress?.totalItems == 2)
        #expect(store.cleanProgress?.processedItems == 0)
        #expect(store.cleanProgress?.bytesFreedSoFar == 0)
        #expect(store.cleanProgress?.currentCategory == .userCaches)
        #expect(store.cleanProgress?.currentItemName == "alpha")

        await engine.resumeNextClean()

        // Wait for item 2 in-flight
        try await waitUntil {
            await engine.isCleanSuspended && store.cleanProgress?.processedItems == 1
        }
        #expect(store.cleanProgress?.bytesFreedSoFar == 100)
        #expect(store.cleanProgress?.currentCategory == .userLogs)
        #expect(store.cleanProgress?.currentItemName == "app.log")

        await engine.resumeNextClean()
        await cleanTask.value

        #expect(await auth.recordedReasons.count == 1)
        #expect(store.phase == .summary)
        #expect(store.cleanProgress == nil)
        #expect(store.cleanReport?.succeededCount == 2)
        #expect(store.cleanReport?.bytesFreed == 200)
        #expect(store.selectedItemIDs.isEmpty)
    }
}

// MARK: - Test Helpers & Mocks

private func waitUntil(
    timeout: Duration = .seconds(10),
    condition: @escaping @MainActor () async -> Bool
) async throws {
    let clock = ContinuousClock()
    let deadline = clock.now + timeout
    while clock.now < deadline {
        if await condition() {
            return
        }
        try await Task.sleep(for: .milliseconds(5))
    }
    Issue.record("Timed out waiting for async store condition")
}

private enum TestFixtures {
    static func snapshot(includeDevices: Bool) -> TelemetrySnapshot {
        TelemetrySnapshot(
            timestampMs: 1_733_432_100_000,
            cpu: CpuMetrics(totalPct: 18.5, userPct: 12.0, systemPct: 6.5, temperatureC: 49.0, tempSensorCount: 4),
            memory: MemoryMetrics(
                totalBytes: 16_000_000_000,
                availableBytes: 6_000_000_000,
                activeBytes: 5_000_000_000,
                wiredBytes: 2_000_000_000,
                compressedBytes: 1_000_000_000,
                swapUsedBytes: 0,
                swapTotalBytes: 2_000_000_000,
                pressure: .normal
            ),
            storage: StorageMetrics(
                totalBytes: 500_000_000_000, freeBytes: 120_000_000_000, availableBytes: 120_000_000_000),
            battery: BatteryMetrics(
                present: true,
                chargePct: 85.0,
                state: .discharging,
                healthPct: 95.0,
                cycleCount: 80,
                powerWatts: 9.5,
                timeRemainingMins: 320
            ),
            network: NetworkMetrics(
                primaryInterface: includeDevices ? "en0" : nil,
                rxBytesPerSec: includeDevices ? 4096 : 0,
                txBytesPerSec: includeDevices ? 1024 : 0
            ),
            usbDevices: includeDevices
                ? [UsbDevice(name: "SSD", vendor: "Samsung", speedMbps: 10_000, isInternal: false)]
                : [],
            externalVolumes: includeDevices
                ? [
                    ExternalVolume(
                        name: "BackupDrive", mountPath: "/Volumes/BackupDrive", totalBytes: 1_000_000_000_000,
                        freeBytes: 400_000_000_000)
                ]
                : []
        )
    }

    static func junkItem(
        id: String,
        path: String,
        sizeBytes: UInt64 = 1024,
        confidence: Confidence = .high,
        defaultSelected: Bool
    ) -> JunkItem {
        JunkItem(
            id: id,
            path: path,
            displayName: URL(fileURLWithPath: path).lastPathComponent,
            sizeBytes: sizeBytes,
            modifiedEpochS: 1_733_400_000,
            confidence: confidence,
            defaultSelected: defaultSelected
        )
    }

    static func securityFinding(
        id: String,
        kind: FindingKind,
        path: String,
        canDisableUserAgent: Bool
    ) -> SecurityFinding {
        SecurityFinding(
            id: id,
            kind: kind,
            severity: .medium,
            title: URL(fileURLWithPath: path).lastPathComponent,
            reason: "Test finding",
            itemPath: path,
            executablePath: "/usr/bin/true",
            sha256: nil,
            iocMatch: nil,
            signatureStatus: .unsigned,
            signingAuthority: nil,
            teamId: nil,
            canDisableUserAgent: canDisableUserAgent
        )
    }

    static func completedScanPoll(
        scanId: UInt64,
        junkGroups: [JunkCategoryGroup] = [],
        securityFindings: [SecurityFinding] = [],
        warnings: [String] = []
    ) -> ScanPollResponse {
        ScanPollResponse(
            scanId: scanId,
            status: .completed,
            phase: "Completed",
            itemsScanned: UInt64(junkGroups.reduce(0) { $0 + $1.items.count }),
            bytesFound: junkGroups.reduce(0) { $0 + $1.totalBytes },
            permissionDeniedCount: 0,
            junkGroups: junkGroups,
            securityFindings: securityFindings,
            warnings: warnings
        )
    }
}

private actor MockCoreEngineClient: CoreEngineClient {
    private(set) var telemetryCallFlags: [Bool] = []
    private(set) var cleanRequests: [CleanRequest] = []
    private(set) var disabledPlistPaths: [String] = []
    private(set) var cancelledScanIDs: [UInt64] = []
    private(set) var droppedScanIDs: [UInt64] = []

    private var nextScanId: UInt64 = 1
    private var pollSequences: [UInt64: [ScanPollResponse]] = [:]
    private var defaultPollSequence: [ScanPollResponse] = []
    private var pollCounts: [UInt64: Int] = [:]
    private var loginItemFindings: [SecurityFinding] = []
    private var fdaStatus = true
    private var autoCancelAfterCancelCall = false
    private var runningPollsAfterCancel = 0
    private var postCancelPollsSeen: [UInt64: Int] = [:]
    private var pauseClean = false
    private var cleanContinuation: CheckedContinuation<Void, Never>?

    var isCleanSuspended: Bool {
        cleanContinuation != nil
    }

    func setPauseClean(_ enabled: Bool) {
        pauseClean = enabled
    }

    func resumeNextClean() {
        guard let cont = cleanContinuation else { return }
        cleanContinuation = nil
        cont.resume()
    }

    func setNextScanId(_ id: UInt64) {
        nextScanId = id
    }

    func setScanPollSequence(_ sequence: [ScanPollResponse]) {
        defaultPollSequence = sequence
        for resp in sequence {
            pollSequences[resp.scanId, default: []].append(resp)
        }
    }

    func setLoginItemFindings(_ findings: [SecurityFinding]) {
        loginItemFindings = findings
    }

    func setFDAStatus(_ granted: Bool) {
        fdaStatus = granted
    }

    func setAutoCancelAfterCancelCall(_ enabled: Bool, runningPollsAfterCancel: Int = 0) {
        autoCancelAfterCancelCall = enabled
        self.runningPollsAfterCancel = runningPollsAfterCancel
    }

    func pollCount(for scanId: UInt64) -> Int {
        pollCounts[scanId, default: 0]
    }

    func telemetrySnapshot(includeDevices: Bool) async throws -> TelemetrySnapshot {
        telemetryCallFlags.append(includeDevices)
        return TestFixtures.snapshot(includeDevices: includeDevices)
    }

    func smartScanStart(options: ScanOptions?) async throws -> UInt64 {
        nextScanId
    }

    func smartScanPoll(scanId: UInt64) async throws -> ScanPollResponse {
        let index = pollCounts[scanId, default: 0]
        pollCounts[scanId] = index + 1

        if autoCancelAfterCancelCall, cancelledScanIDs.contains(scanId) {
            let postCount = postCancelPollsSeen[scanId, default: 0]
            postCancelPollsSeen[scanId] = postCount + 1
            if postCount >= runningPollsAfterCancel {
                return ScanPollResponse(
                    scanId: scanId,
                    status: .cancelled,
                    phase: "Cancelled",
                    itemsScanned: 0,
                    bytesFound: 0,
                    permissionDeniedCount: 0,
                    junkGroups: [],
                    securityFindings: [],
                    warnings: []
                )
            }
        }

        let seq = pollSequences[scanId] ?? defaultPollSequence
        guard !seq.isEmpty else {
            return TestFixtures.completedScanPoll(scanId: scanId)
        }
        let clampedIndex = min(index, seq.count - 1)
        return seq[clampedIndex]
    }

    func smartScanCancel(scanId: UInt64) async -> Bool {
        cancelledScanIDs.append(scanId)
        return true
    }

    func smartScanDrop(scanId: UInt64) async {
        droppedScanIDs.append(scanId)
    }

    func cleanExecute(request: CleanRequest) async throws -> CleanReport {
        cleanRequests.append(request)
        if pauseClean {
            await withCheckedContinuation { continuation in
                cleanContinuation = continuation
            }
        }
        let results = request.targets.map { target in
            CleanItemResult(
                path: target.path,
                category: target.category,
                status: request.dryRun ? .dryRun : .succeeded,
                bytes: target.category == .userTrash ? 200 : 100,
                error: nil
            )
        }
        return CleanReport(
            dryRun: request.dryRun,
            succeededCount: UInt64(results.count),
            failedCount: 0,
            bytesFreed: results.reduce(0) { $0 + $1.bytes },
            logPath: "/tmp/macsweep-test.log",
            results: results
        )
    }

    func disableUserAgent(plistPath: String) async throws -> DisableAgentReport {
        disabledPlistPaths.append(plistPath)
        return DisableAgentReport(
            plistPath: plistPath,
            bootedOut: true,
            movedToTrash: true,
            logPath: "/tmp/macsweep-test.log"
        )
    }

    func scanLoginItems() async throws -> [SecurityFinding] {
        loginItemFindings
    }

    func checkFDA() async -> Bool {
        fdaStatus
    }
}

private actor MockLocalAuthenticator: LocalAuthenticator {
    private var results: [Bool]
    private(set) var recordedReasons: [String] = []

    init(results: [Bool]) {
        self.results = results
    }

    func authenticate(reason: String) async -> Bool {
        recordedReasons.append(reason)
        guard !results.isEmpty else { return false }
        return results.removeFirst()
    }
}

private actor SuspendingLocalAuthenticator: LocalAuthenticator {
    private(set) var recordedReasons: [String] = []
    private var continuation: CheckedContinuation<Bool, Never>?

    var isSuspended: Bool {
        continuation != nil
    }

    func authenticate(reason: String) async -> Bool {
        recordedReasons.append(reason)
        if continuation != nil {
            // Do not deadlock if buggy code stacks a re-entrant auth call while suspended.
            return false
        }
        return await withCheckedContinuation { continuation in
            self.continuation = continuation
        }
    }

    func resume(returning value: Bool) {
        guard let current = continuation else { return }
        continuation = nil
        current.resume(returning: value)
    }
}

private final class SpyWiFiInfoProvider: WiFiInfoProvider, @unchecked Sendable {
    private let lock = NSLock()
    private let info: WiFiInfo
    private var _callCount = 0

    init(info: WiFiInfo) {
        self.info = info
    }

    var callCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _callCount
    }

    func currentWiFiInfo() -> WiFiInfo {
        lock.lock()
        _callCount += 1
        lock.unlock()
        return info
    }
}

private final class SpyStoragePurgeableProvider: StoragePurgeableProvider, @unchecked Sendable {
    private let lock = NSLock()
    private let info: StoragePurgeableInfo
    private var _callCount = 0

    init(info: StoragePurgeableInfo) {
        self.info = info
    }

    var callCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _callCount
    }

    func purgeableInfo(for volumeURL: URL) -> StoragePurgeableInfo {
        lock.lock()
        _callCount += 1
        lock.unlock()
        return info
    }
}

private final class SpyBluetoothDeviceProvider: BluetoothDeviceProvider, @unchecked Sendable {
    private let lock = NSLock()
    private let devices: [BluetoothDeviceInfo]
    private var _callCount = 0

    init(devices: [BluetoothDeviceInfo]) {
        self.devices = devices
    }

    var callCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _callCount
    }

    func connectedDevices() -> [BluetoothDeviceInfo] {
        lock.lock()
        _callCount += 1
        lock.unlock()
        return devices
    }
}

private final class SpyLocationPermissionProvider: LocationPermissionProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var _status: LocationPermissionStatus
    private var _requestPermissionCount = 0

    init(status: LocationPermissionStatus) {
        self._status = status
    }

    var requestPermissionCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _requestPermissionCount
    }

    func currentStatus() -> LocationPermissionStatus {
        lock.lock()
        defer { lock.unlock() }
        return _status
    }

    func requestPermission() {
        lock.lock()
        _requestPermissionCount += 1
        lock.unlock()
    }
}

private final class SpyWorkspaceActionsProvider: WorkspaceActionsProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var _ejectedMountPaths: [String] = []
    private var _openedURLs: [URL] = []
    private var _nextEjectError: Error?

    var nextEjectError: Error? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _nextEjectError
        }
        set {
            lock.lock()
            _nextEjectError = newValue
            lock.unlock()
        }
    }

    var ejectedMountPaths: [String] {
        lock.lock()
        defer { lock.unlock() }
        return _ejectedMountPaths
    }

    var openedURLs: [URL] {
        lock.lock()
        defer { lock.unlock() }
        return _openedURLs
    }

    func revealInFinder(path: String) {}

    func ejectVolume(mountPath: String) throws {
        lock.lock()
        _ejectedMountPaths.append(mountPath)
        let err = _nextEjectError
        _nextEjectError = nil
        lock.unlock()
        if let err {
            throw err
        }
    }

    func openFullDiskAccessSettings() {}

    func openURL(_ url: URL) {
        lock.lock()
        _openedURLs.append(url)
        lock.unlock()
    }
}

private actor StubNetworkSpeedTestProvider: NetworkSpeedTestProvider {
    enum Mode: Sendable {
        case immediate(Result<NetworkSpeedTestResult, Error>)
        case suspend
    }

    private var mode: Mode = .suspend
    private var continuation: CheckedContinuation<NetworkSpeedTestResult, Error>?

    var isSuspended: Bool {
        continuation != nil
    }

    func setMode(_ mode: Mode) {
        self.mode = mode
    }

    func resume(with result: Result<NetworkSpeedTestResult, Error>) {
        guard let cont = continuation else { return }
        continuation = nil
        cont.resume(with: result)
    }

    func runSpeedTest() async throws -> NetworkSpeedTestResult {
        switch mode {
        case .immediate(let result):
            return try result.get()
        case .suspend:
            return try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
            }
        }
    }
}

private final class SpyProcessMonitorProvider: ProcessMonitorProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var apps: [RunningAppUsage]
    private var _sampleCount = 0
    private var _terminatedPids: [Int32] = []

    init(apps: [RunningAppUsage]) {
        self.apps = apps
    }

    var sampleCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _sampleCount
    }

    var terminatedPids: [Int32] {
        lock.lock()
        defer { lock.unlock() }
        return _terminatedPids
    }

    func sampleRunningApps() -> [RunningAppUsage] {
        lock.lock()
        _sampleCount += 1
        let snapshot = apps
        lock.unlock()
        return snapshot
    }

    func terminateApp(pid: Int32) -> Bool {
        lock.lock()
        _terminatedPids.append(pid)
        apps.removeAll { $0.pid == pid }
        lock.unlock()
        return true
    }
}

private struct SpyBatteryExtraInfoProvider: BatteryExtraInfoProvider, Sendable {
    let info: BatteryExtraInfo

    func readBatteryExtraInfo() -> BatteryExtraInfo {
        info
    }
}
