import CoreLocation
import Foundation
import Testing

@testable import MacSweepKit

@Suite("BridgeAndNativeTests")
struct BridgeAndNativeTests {
    @Test("Decodes snake_case Rust telemetry, scan poll, and error JSON payloads cleanly")
    func testDecodeTelemetryAndScanPollJson() throws {
        let telemetryJson = """
            {
              "ok": true,
              "data": {
                "timestamp_ms": 1733432100123,
                "cpu": {
                  "total_pct": 24.5,
                  "user_pct": 16.0,
                  "system_pct": 8.5,
                  "temperature_c": 51.25,
                  "temp_sensor_count": 4
                },
                "memory": {
                  "total_bytes": 17179869184,
                  "available_bytes": 6442450944,
                  "active_bytes": 5368709120,
                  "wired_bytes": 2147483648,
                  "compressed_bytes": 1073741824,
                  "swap_used_bytes": 536870912,
                  "swap_total_bytes": 2147483648,
                  "pressure": "Warning"
                },
                "storage": {
                  "total_bytes": 494384795648,
                  "free_bytes": 120000000000,
                  "available_bytes": 150000000000
                },
                "battery": {
                  "present": true,
                  "charge_pct": 82.5,
                  "state": "Discharging",
                  "health_pct": 94.2,
                  "cycle_count": 118,
                  "power_watts": 11.4,
                  "time_remaining_mins": 285
                },
                "network": {
                  "primary_interface": "en0",
                  "rx_bytes_per_sec": 204800,
                  "tx_bytes_per_sec": 65536
                },
                "usb_devices": [
                  {
                    "name": "USB-C SSD",
                    "vendor": "Samsung",
                    "speed_mbps": 10000,
                    "is_internal": false
                  }
                ],
                "external_volumes": [
                  {
                    "name": "BackupDrive",
                    "mount_path": "/Volumes/BackupDrive",
                    "total_bytes": 1000000000000,
                    "free_bytes": 400000000000
                  }
                ]
              }
            }
            """

        let decoder = JSONDecoder()
        let telemetryResp = try decoder.decode(
            FfiResponse<TelemetrySnapshot>.self,
            from: Data(telemetryJson.utf8)
        )
        #expect(telemetryResp.ok)
        #expect(telemetryResp.error == nil)

        let snap = try #require(telemetryResp.data)
        #expect(snap.timestampMs == 1_733_432_100_123)
        #expect(abs(snap.cpu.totalPct - 24.5) < 0.01)
        #expect(abs((snap.cpu.temperatureC ?? 0) - 51.25) < 0.01)
        #expect(snap.cpu.tempSensorCount == 4)
        #expect(snap.memory.totalBytes == 17_179_869_184)
        #expect(snap.memory.pressure == .warning)
        #expect(snap.storage.availableBytes == 150_000_000_000)
        #expect(snap.battery?.state == .discharging)
        #expect(snap.battery?.cycleCount == 118)
        #expect(snap.network.primaryInterface == "en0")
        #expect(snap.usbDevices.count == 1)
        #expect(snap.usbDevices.first?.speedMbps == 10_000)
        #expect(snap.externalVolumes.first?.mountPath == "/Volumes/BackupDrive")
        #expect(snap.thermalSensors.isEmpty)

        let scanPollJson = """
            {
              "ok": true,
              "data": {
                "scan_id": 7,
                "status": "Completed",
                "phase": "Completed",
                "items_scanned": 42,
                "bytes_found": 8388608,
                "permission_denied_count": 3,
                "junk_groups": [
                  {
                    "category": "DevJunk",
                    "items": [
                      {
                        "id": "dev:derived",
                        "path": "/Users/test/Library/Developer/Xcode/DerivedData/Demo",
                        "display_name": "Demo",
                        "size_bytes": 8388608,
                        "modified_epoch_s": 1733400000,
                        "confidence": "High",
                        "default_selected": true
                      }
                    ]
                  }
                ],
                "security_findings": [
                  {
                    "id": "sec:agent:1",
                    "kind": "LaunchAgent",
                    "severity": "High",
                    "title": "Suspicious LaunchAgent",
                    "reason": "Executable in /tmp matches local IOC",
                    "item_path": "/Users/test/Library/LaunchAgents/com.evil.plist",
                    "executable_path": "/tmp/evil",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "ioc_match": {
                      "family": "TestTrojan",
                      "description": "Synthetic test signature"
                    },
                    "signature_status": "Unsigned",
                    "signing_authority": null,
                    "team_id": null,
                    "can_disable_user_agent": true
                  }
                ],
                "warnings": ["ioc override malformed"]
              }
            }
            """

        let pollResp = try decoder.decode(
            FfiResponse<ScanPollResponse>.self,
            from: Data(scanPollJson.utf8)
        )
        #expect(pollResp.ok)
        let poll = try #require(pollResp.data)
        #expect(poll.scanId == 7)
        #expect(poll.status == .completed)
        #expect(poll.permissionDeniedCount == 3)
        #expect(poll.junkGroups.first?.category == .devJunk)
        #expect(poll.junkGroups.first?.totalBytes == 8_388_608)
        #expect(poll.junkGroups.first?.items.first?.defaultSelected == true)
        #expect(poll.securityFindings.first?.kind == .launchAgent)
        #expect(poll.securityFindings.first?.severity == .high)
        #expect(poll.securityFindings.first?.iocMatch?.family == "TestTrojan")
        #expect(poll.securityFindings.first?.signatureStatus == .unsigned)
        #expect(poll.securityFindings.first?.canDisableUserAgent == true)
        #expect(poll.warnings == ["ioc override malformed"])

        let errorJson = """
            {
              "ok": false,
              "error": {
                "code": "UnknownScanId",
                "message": "unknown scan_id 99"
              }
            }
            """
        let errResp = try decoder.decode(
            FfiResponse<ScanPollResponse>.self,
            from: Data(errorJson.utf8)
        )
        #expect(!errResp.ok)
        #expect(errResp.data == nil)
        #expect(errResp.error?.code == .unknownScanId)

        let cleanReq = CleanRequest(
            dryRun: true,
            confirmPermanentTrash: false,
            targets: [CleanTarget(category: .userCaches, path: "/tmp/demo")]
        )
        let encoded = try JSONEncoder().encode(cleanReq)
        let rawObj = try #require(
            try JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        )
        #expect(rawObj["dry_run"] as? Bool == true)
        #expect(rawObj["confirm_permanent_trash"] as? Bool == false)
    }

    /// Verifies decoding of per-component `thermal_sensors` entries in `TelemetrySnapshot`.
    @Test("Decodes TelemetrySnapshot thermal_sensors array across component categories")
    func testDecodeTelemetryThermalSensors() throws {
        let json = """
            {
              "ok": true,
              "data": {
                "timestamp_ms": 1733432100999,
                "cpu": {
                  "total_pct": 18.2,
                  "user_pct": 12.1,
                  "system_pct": 6.1,
                  "temperature_c": 57.5,
                  "temp_sensor_count": 2
                },
                "memory": {
                  "total_bytes": 17179869184,
                  "available_bytes": 8000000000,
                  "active_bytes": 4000000000,
                  "wired_bytes": 2000000000,
                  "compressed_bytes": 1000000000,
                  "swap_used_bytes": 0,
                  "swap_total_bytes": 2147483648,
                  "pressure": "Normal"
                },
                "storage": {
                  "total_bytes": 494384795648,
                  "free_bytes": 120000000000,
                  "available_bytes": 150000000000
                },
                "battery": null,
                "network": {
                  "primary_interface": "en0",
                  "rx_bytes_per_sec": 0,
                  "tx_bytes_per_sec": 0
                },
                "usb_devices": [],
                "external_volumes": [],
                "thermal_sensors": [
                  {
                    "id": "smc:Tp02",
                    "label": "CPU Performance Core (Tp02)",
                    "key": "Tp02",
                    "category": "Cpu",
                    "temperature_c": 59.0
                  },
                  {
                    "id": "smc:Tg0D",
                    "label": "GPU Core (Tg0D)",
                    "key": "Tg0D",
                    "category": "Gpu",
                    "temperature_c": 41.5
                  },
                  {
                    "id": "smc:TB0T",
                    "label": "Batteria (TB0T)",
                    "key": "TB0T",
                    "category": "Battery",
                    "temperature_c": 24.8
                  },
                  {
                    "id": "smc:TH0T",
                    "label": "Archivio SSD (TH0T)",
                    "key": "TH0T",
                    "category": "Storage",
                    "temperature_c": 28.5
                  },
                  {
                    "id": "smc:TCHP",
                    "label": "PMU / Alimentazione (TCHP)",
                    "key": "TCHP",
                    "category": "Chassis",
                    "temperature_c": 29.3
                  }
                ]
              }
            }
            """

        let resp = try JSONDecoder().decode(
            FfiResponse<TelemetrySnapshot>.self,
            from: Data(json.utf8)
        )
        let snap = try #require(resp.data)
        #expect(snap.thermalSensors.count == 5)
        #expect(snap.thermalSensors.map(\.category) == [.cpu, .gpu, .battery, .storage, .chassis])
        #expect(abs(snap.thermalSensors[0].temperatureC - 59.0) < 0.01)
        #expect(snap.thermalSensors[1].key == "Tg0D")
    }

    @Test("RustBridge telemetry, FDA check, Smart Scan, and dry-run/safety boundaries succeed off MainActor")
    func testRustBridgeTelemetrySmokeAndFda() async throws {
        let bridge = RustBridge()
        let sharedRoot = try await SharedFfiTestEnvironment.shared.ensureInitialized(using: bridge)

        let minimal = try await bridge.telemetrySnapshot(includeDevices: false)
        #expect(minimal.memory.totalBytes > 0)
        #expect(minimal.storage.totalBytes > 0)
        #expect(minimal.usbDevices.isEmpty)
        #expect(minimal.externalVolumes.isEmpty)
        #expect(minimal.network.primaryInterface == nil)

        let full = try await bridge.telemetrySnapshot(includeDevices: true)
        #expect(full.memory.totalBytes > 0)
        #expect((0.0...100.0).contains(full.cpu.totalPct))

        _ = await bridge.checkFDA()

        // Create only a per-test cache fixture inside the shared root; never delete the OnceLock log/home root mid-suite.
        let cacheDir = sharedRoot.appendingPathComponent(
            "Library/Caches/com.example.swift.\(UUID().uuidString)",
            isDirectory: true
        )
        try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: cacheDir) }

        let cacheFile = cacheDir.appendingPathComponent("item.bin")
        try Data(repeating: 0xAB, count: 2048).write(to: cacheFile)

        let options = ScanOptions(
            enableJunk: true,
            enableSecurity: false,
            homeOverride: sharedRoot.path,
            applicationsOverride: []
        )
        let scanId = try await bridge.smartScanStart(options: options)
        #expect(scanId > 0)

        var terminal: ScanPollResponse?
        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline {
            let poll = try await bridge.smartScanPoll(scanId: scanId)
            if poll.status != .running {
                terminal = poll
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }

        let completed = try #require(terminal)
        #expect(completed.status == .completed)
        #expect(completed.junkGroups.contains { $0.category == .userCaches && !$0.items.isEmpty })

        await bridge.smartScanDrop(scanId: scanId)
        #expect(await bridge.smartScanCancel(scanId: scanId) == false)

        do {
            _ = try await bridge.smartScanPoll(scanId: scanId)
            Issue.record("Polling after smartScanDrop should throw UnknownScanId")
        } catch let RustBridgeError.ffi(err) {
            #expect(err.code == .unknownScanId)
        }

        let cleanReport = try await bridge.cleanExecute(
            request: CleanRequest(
                dryRun: true,
                confirmPermanentTrash: false,
                targets: [
                    CleanTarget(category: .userCaches, path: cacheFile.path),
                    CleanTarget(category: .userCaches, path: "/"),
                ]
            )
        )
        #expect(cleanReport.dryRun)
        #expect(cleanReport.succeededCount == 1)
        #expect(cleanReport.failedCount == 1)
        #expect(cleanReport.bytesFreed == 2048)
        #expect(cleanReport.results.first?.status == .dryRun)
        #expect(cleanReport.results.last?.status == .rejected)
        #expect(cleanReport.logPath.hasPrefix(sharedRoot.path))
        #expect(FileManager.default.fileExists(atPath: cleanReport.logPath))
        #expect(FileManager.default.fileExists(atPath: cacheFile.path))

        do {
            _ = try await bridge.disableUserAgent(plistPath: "/Library/LaunchDaemons/com.example.daemon.plist")
            Issue.record("System LaunchDaemon disable should be rejected by Rust safety guard")
        } catch let RustBridgeError.ffi(err) {
            #expect(err.code == .safetyRejected)
        }
    }

    @Test("Wi-Fi and Location providers never auto-prompt until requestPermission() is called")
    func testWiFiProviderDoesNotAutoPromptLocation() {
        let spyManager = SpyLocationManager(status: .notDetermined)
        let permissionProvider = MacOSLocationPermissionProvider(manager: spyManager)

        #expect(spyManager.requestWhenInUseAuthorizationCount == 0)
        #expect(permissionProvider.currentStatus() == .notDetermined)
        #expect(!permissionProvider.isAuthorized)
        #expect(spyManager.requestWhenInUseAuthorizationCount == 0)

        let wifiProvider = MacOSWiFiInfoProvider(
            locationPermissionProvider: permissionProvider,
            reader: {
                RawWiFiReading(
                    interfaceName: "en0",
                    isPoweredOn: true,
                    isConnected: true,
                    ssid: "SecretHomeWiFi",
                    rssiDbm: -55,
                    txRateMbps: 866.0
                )
            }
        )

        let info = wifiProvider.currentWiFiInfo()
        #expect(spyManager.requestWhenInUseAuthorizationCount == 0)
        #expect(info.ssid == nil)
        #expect(info.rssiDbm == -55)
        #expect(info.txRateMbps == 866.0)
        #expect(info.isConnected)

        permissionProvider.requestPermission()
        #expect(spyManager.requestWhenInUseAuthorizationCount == 1)

        spyManager.setStatus(.authorizedAlways)
        let authorizedInfo = wifiProvider.currentWiFiInfo()
        #expect(authorizedInfo.ssid == "SecretHomeWiFi")
    }

    @Test("Location provider runs live manager work on MainActor/main thread and updates on DelegateProxy callback")
    func testLocationProviderMainThreadAffinityAndDelegateCallback() async {
        let spyManager = SpyLocationManager(status: .notDetermined)
        let received = LockedBox<[LocationPermissionStatus]>([])

        // Spawn provider creation off MainActor to verify main-thread RunLoop affinity.
        let permissionProvider = await Task.detached(priority: .userInitiated) {
            MacOSLocationPermissionProvider(
                requiresMainThread: true,
                managerFactory: {
                    spyManager.recordFactoryThread(isMain: Thread.isMainThread)
                    return spyManager
                },
                onAuthorizationChange: { status in
                    received.withLock { $0.append(status) }
                }
            )
        }.value

        await MainActor.run {}
        #expect(spyManager.factoryCalledOnMainThread == true)
        #expect(spyManager.requestWhenInUseAuthorizationCount == 0)

        await Task.detached(priority: .userInitiated) {
            permissionProvider.requestPermission()
        }.value

        await MainActor.run {}
        #expect(spyManager.requestWhenInUseAuthorizationCount == 1)
        #expect(spyManager.requestCalledOnMainThread == true)

        spyManager.setStatus(.authorizedAlways)
        await MainActor.run {
            spyManager.delegate?.locationManagerDidChangeAuthorization?(CLLocationManager())
        }
        #expect(permissionProvider.currentStatus() == .authorized)
        #expect(received.withLock { $0 } == [.authorized])
    }

    @Test("Storage purgeable and Bluetooth native providers return bounded data without crashing")
    func testStoragePurgeableAndBluetoothSmoke() {
        let storageProvider = MacOSStoragePurgeableProvider()
        let reusedURL = URL(fileURLWithPath: "/")
        _ = try? reusedURL.resourceValues(forKeys: [
            .volumeAvailableCapacityKey, .volumeAvailableCapacityForImportantUsageKey,
        ])

        let purgeable = storageProvider.purgeableInfo(for: reusedURL)
        let secondRead = storageProvider.purgeableInfo(for: reusedURL)
        #expect(purgeable.regularAvailableBytes > 0)
        #expect(purgeable.importantAvailableBytes >= purgeable.regularAvailableBytes)
        #expect(secondRead.regularAvailableBytes > 0)

        let calculated = MacOSStoragePurgeableProvider.compute(
            importantRaw: 15_000_000_000,
            regularRaw: 10_000_000_000
        )
        #expect(calculated.purgeableBytes == 5_000_000_000)
        #expect(calculated.importantAvailableBytes == 15_000_000_000)
        #expect(calculated.regularAvailableBytes == 10_000_000_000)

        let fallback = MacOSStoragePurgeableProvider.compute(
            importantRaw: 0,
            regularRaw: 10_000_000_000
        )
        #expect(fallback.purgeableBytes == 0)
        #expect(fallback.importantAvailableBytes == 10_000_000_000)

        let btProvider = MacOSBluetoothDeviceProvider(
            pairedDevicesReader: {
                [
                    RawBluetoothDevice(
                        name: "  ",
                        nameOrAddress: "Keychron K3",
                        address: "11:22:33:44:55:66",
                        isConnected: true
                    ),
                    RawBluetoothDevice(
                        name: "AirPods Pro",
                        nameOrAddress: nil,
                        address: "AA-BB-CC-DD-EE-01",
                        isConnected: true
                    ),
                    RawBluetoothDevice(
                        name: "Offline Mouse",
                        nameOrAddress: nil,
                        address: "CC:DD:EE:FF:00:11",
                        isConnected: false
                    ),
                    RawBluetoothDevice(
                        name: "",
                        nameOrAddress: "  ",
                        address: "",
                        isConnected: true
                    ),
                ]
            },
            batteryLookupReader: {
                BatteryLookup(
                    byAddress: ["aabbccddee01": 88],
                    byProduct: ["keychron k3": 72]
                )
            }
        )
        let devices = btProvider.connectedDevices()
        #expect(devices.map(\.name) == ["AirPods Pro", "Bluetooth Device", "Keychron K3"])
        #expect(devices.first(where: { $0.name == "AirPods Pro" })?.batteryPercent == 88)
        #expect(devices.first(where: { $0.name == "Keychron K3" })?.batteryPercent == 72)
        #expect(devices.first(where: { $0.name == "Bluetooth Device" })?.batteryPercent == nil)
        #expect(!devices.contains(where: { $0.name == "Offline Mouse" }))

        // IORegistry HID scan is non-blocking even when IOBluetooth XPC is sandboxed.
        _ = MacOSBluetoothDeviceProvider.readHIDBatteryLevels()
    }

    @Test("MacOSBluetoothDeviceProvider times out cleanly and short-circuits subsequent polls when reader stalls")
    func testBluetoothProviderTimeoutAndCircuitBreaker() {
        let blockSemaphore = DispatchSemaphore(value: 0)
        let enteredSemaphore = DispatchSemaphore(value: 0)
        let invocations = LockedBox(0)

        defer {
            blockSemaphore.signal()
        }

        let provider = MacOSBluetoothDeviceProvider(
            timeoutSeconds: 0.05,
            queryGate: BluetoothQueryGate(),
            pairedDevicesReader: {
                let count = invocations.withLock { current -> Int in
                    current += 1
                    return current
                }
                if count == 1 {
                    enteredSemaphore.signal()
                    _ = blockSemaphore.wait(timeout: .now() + 5.0)
                }
                return [
                    RawBluetoothDevice(
                        name: "Magic Trackpad",
                        nameOrAddress: nil,
                        address: "00:11:22:33:44:55",
                        isConnected: true
                    )
                ]
            },
            batteryLookupReader: { BatteryLookup() }
        )

        let startedAt = Date()
        let firstPoll = provider.connectedDevices()
        let firstElapsed = Date().timeIntervalSince(startedAt)

        #expect(enteredSemaphore.wait(timeout: .now() + 1.0) == .success)
        #expect(firstPoll.isEmpty)
        #expect(firstElapsed < 1.0)
        #expect(invocations.withLock { $0 } == 1)

        // While the first call is still stalled, a second poll must short-circuit immediately.
        let secondPoll = provider.connectedDevices()
        #expect(secondPoll.isEmpty)
        #expect(invocations.withLock { $0 } == 1)

        // Release the stalled reader and verify recovery once in-flight clears.
        blockSemaphore.signal()
        var recovered: [BluetoothDeviceInfo] = []
        for _ in 0..<40 {
            Thread.sleep(forTimeInterval: 0.025)
            let result = provider.connectedDevices()
            if !result.isEmpty {
                recovered = result
                break
            }
        }
        #expect(recovered.map(\.name) == ["Magic Trackpad"])
        #expect(invocations.withLock { $0 } == 2)
    }

    @Test("MacOSNetworkQualitySpeedTestProvider parses valid macOS networkQuality JSON and rejects malformed payloads")
    func testParseNetworkQualityJson() throws {
        let validJson = """
            {
              "base_rtt": 23.786787,
              "dl_throughput": 471909504,
              "interface_name": "en0",
              "responsiveness": 551.4111,
              "ul_throughput": 193035888
            }
            """
        let fixedDate = Date(timeIntervalSince1970: 1_765_000_000)
        let parsed = try MacOSNetworkQualitySpeedTestProvider.parseNetworkQualityJSON(
            Data(validJson.utf8),
            measuredAt: fixedDate
        )

        #expect(abs(parsed.downloadMbps - 471.909504) < 0.0001)
        #expect(abs(parsed.uploadMbps - 193.035888) < 0.0001)
        #expect(abs((parsed.baseRttMs ?? 0) - 23.786787) < 0.0001)
        #expect(abs((parsed.responsivenessRpm ?? 0) - 551.4111) < 0.0001)
        #expect(parsed.interfaceName == "en0")
        #expect(parsed.measuredAt == fixedDate)

        // Missing ul_throughput throws invalidOutput.
        let incompleteJson = #"{"dl_throughput": 100000000}"#
        #expect(throws: NetworkSpeedTestError.invalidOutput) {
            try MacOSNetworkQualitySpeedTestProvider.parseNetworkQualityJSON(Data(incompleteJson.utf8))
        }

        // Malformed JSON throws invalidOutput.
        #expect(throws: NetworkSpeedTestError.invalidOutput) {
            try MacOSNetworkQualitySpeedTestProvider.parseNetworkQualityJSON(Data("not json".utf8))
        }
    }

    @Test(
        "NetworkSuitabilityItem, ProcessMonitor CPU calculation, and Battery temperature parsing handle boundaries accurately"
    )
    func testDetailHelpersAndParsers() {
        // High speed + low ping -> all 6 workloads suitable
        let fast = NetworkSpeedTestResult(downloadMbps: 629.0, uploadMbps: 180.0, baseRttMs: 18.0)
        let fastItems = NetworkSuitabilityItem.evaluate(result: fast)
        #expect(fastItems.count == 6)
        #expect(fastItems.allSatisfy { $0.isSuitable })

        // High latency -> gaming unsuitable while video streaming remains suitable
        let laggy = NetworkSpeedTestResult(downloadMbps: 120.0, uploadMbps: 40.0, baseRttMs: 95.0)
        let laggyMap = Dictionary(
            uniqueKeysWithValues: NetworkSuitabilityItem.evaluate(result: laggy).map { ($0.id, $0.isSuitable) })
        #expect(laggyMap["gaming"] == false)
        #expect(laggyMap["video-stream"] == true)

        // Slow link -> only audio calls and messaging suitable
        let slow = NetworkSpeedTestResult(downloadMbps: 1.5, uploadMbps: 0.8, baseRttMs: 35.0)
        let slowMap = Dictionary(
            uniqueKeysWithValues: NetworkSuitabilityItem.evaluate(result: slow).map { ($0.id, $0.isSuitable) })
        #expect(slowMap["gaming"] == false)
        #expect(slowMap["music-stream"] == false)
        #expect(slowMap["audio-calls"] == true)
        #expect(slowMap["messaging"] == true)

        // CPU % delta computation
        #expect(
            MacOSProcessMonitorProvider.computeCpuPercent(
                previousCpuNs: nil, currentCpuNs: 500_000_000, elapsedSeconds: 2.0, maxPercent: 800) == 0)
        let pct = MacOSProcessMonitorProvider.computeCpuPercent(
            previousCpuNs: 1_000_000_000, currentCpuNs: 2_000_000_000, elapsedSeconds: 2.0, maxPercent: 800)
        #expect(abs(pct - 50.0) < 0.01)
        let clamped = MacOSProcessMonitorProvider.computeCpuPercent(
            previousCpuNs: 0, currentCpuNs: 50_000_000_000, elapsedSeconds: 0.2, maxPercent: 400)
        #expect(clamped == 400.0)

        // Battery temperature parsing (centi-Kelvin vs centi-Celsius vs out-of-range)
        #expect(abs((MacOSBatteryExtraInfoProvider.parseBatteryTemperatureC(30015) ?? 0) - 27.0) < 0.01)
        #expect(abs((MacOSBatteryExtraInfoProvider.parseBatteryTemperatureC(2950) ?? 0) - 29.5) < 0.01)
        #expect(MacOSBatteryExtraInfoProvider.parseBatteryTemperatureC(0) == nil)
        #expect(MacOSBatteryExtraInfoProvider.parseBatteryTemperatureC(nil) == nil)
    }

    @Test("ProcessMonitor extracts outermost .app bundle paths and aggregates helpers plus accessory apps")
    func testProcessTreeAndHelperAggregation() {
        #expect(
            MacOSProcessMonitorProvider.enclosingAppBundlePath(
                for:
                    "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Renderer).app/Contents/MacOS/Code Helper (Renderer)"
            ) == "/Applications/Visual Studio Code.app"
        )
        #expect(
            MacOSProcessMonitorProvider.enclosingAppBundlePath(
                for: "/Applications/Safari.app/Contents/MacOS/Safari"
            ) == "/Applications/Safari.app"
        )
        #expect(MacOSProcessMonitorProvider.enclosingAppBundlePath(for: "/usr/sbin/syslogd") == nil)
        #expect(MacOSProcessMonitorProvider.enclosingAppBundlePath(for: "") == nil)

        let t0 = Date(timeIntervalSince1970: 1_765_000_000)
        let t1 = t0.addingTimeInterval(2.0)

        let workspaceApps: [MacOSProcessMonitorProvider.WorkspaceAppRecord] = [
            .init(
                pid: 100,
                name: "Code",
                bundleIdentifier: "com.microsoft.VSCode",
                bundlePath: "/Applications/Visual Studio Code.app",
                activationPolicy: .regular
            ),
            .init(
                pid: 200,
                name: "MacSweep",
                bundleIdentifier: "com.macsweep.app",
                bundlePath: "/Applications/MacSweep.app",
                activationPolicy: .accessory
            ),
            .init(
                pid: 300,
                name: "Finder",
                bundleIdentifier: "com.apple.finder",
                bundlePath: "/System/Library/CoreServices/Finder.app",
                activationPolicy: .regular
            ),
            .init(
                pid: 400,
                name: "BackgroundDaemon",
                bundleIdentifier: "com.example.bg",
                bundlePath: nil,
                activationPolicy: .prohibited
            ),
        ]

        let processes: [MacOSProcessMonitorProvider.ProcessSnapshot] = [
            // Main VS Code process
            .init(
                pid: 100,
                ppid: 1,
                executablePath: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
                memoryBytes: 500_000_000,
                cpuNs: 2_000_000_000
            ),
            // Nested helper matched via enclosing .app bundle path
            .init(
                pid: 101,
                ppid: 100,
                executablePath:
                    "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Renderer).app/Contents/MacOS/Code Helper (Renderer)",
                memoryBytes: 3_500_000_000,
                cpuNs: 4_000_000_000
            ),
            // Spawned language-server child matched via ppid chain -> 101 -> 100
            .init(
                pid: 102,
                ppid: 101,
                executablePath: "/usr/local/bin/rust-analyzer",
                memoryBytes: 1_000_000_000,
                cpuNs: 1_000_000_000
            ),
            // Self menu-bar accessory app
            .init(
                pid: 200,
                ppid: 1,
                executablePath: "/Applications/MacSweep.app/Contents/MacOS/MacSweep",
                memoryBytes: 120_000_000,
                cpuNs: 500_000_000
            ),
            // Finder
            .init(
                pid: 300,
                ppid: 1,
                executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                memoryBytes: 250_000_000,
                cpuNs: 200_000_000
            ),
            // Prohibited or cyclic orphan processes should be safely ignored without infinite looping
            .init(
                pid: 500,
                ppid: 501,
                executablePath: "/usr/sbin/orphan-a",
                memoryBytes: 50_000_000,
                cpuNs: 100_000_000
            ),
            .init(
                pid: 501,
                ppid: 500,
                executablePath: "/usr/sbin/orphan-b",
                memoryBytes: 50_000_000,
                cpuNs: 100_000_000
            ),
        ]

        let previousSamples: [Int32: MacOSProcessMonitorProvider.ProcessCpuSample] = [
            100: .init(cpuNs: 1_600_000_000, sampledAt: t0),  // +0.4s / 2s = 20%
            101: .init(cpuNs: 3_000_000_000, sampledAt: t0),  // +1.0s / 2s = 50%
            102: .init(cpuNs: 400_000_000, sampledAt: t0),  // +0.6s / 2s = 30%
            200: .init(cpuNs: 300_000_000, sampledAt: t0),  // +0.2s / 2s = 10%
        ]

        let aggregated = MacOSProcessMonitorProvider.aggregateRunningApps(
            workspaceApps: workspaceApps,
            processes: processes,
            previousSamples: previousSamples,
            now: t1,
            selfPid: 200,
            maxPercent: 800
        )

        #expect(aggregated.apps.count == 3)
        let byPid = Dictionary(uniqueKeysWithValues: aggregated.apps.map { ($0.pid, $0) })

        let vscode = byPid[100]
        #expect(vscode?.memoryBytes == 5_000_000_000)
        #expect(abs((vscode?.cpuPercent ?? 0) - 100.0) < 0.01)
        #expect(vscode?.canTerminate == true)

        let macsweep = byPid[200]
        #expect(macsweep?.memoryBytes == 120_000_000)
        #expect(abs((macsweep?.cpuPercent ?? 0) - 10.0) < 0.01)
        #expect(macsweep?.canTerminate == false)

        let finder = byPid[300]
        #expect(finder?.canTerminate == false)
        #expect(aggregated.nextSamples.count == processes.count)
    }

    @Test("CpuMetrics and MemoryMetrics decode legacy JSON payloads with backward-compatible defaults")
    func testCpuAndMemoryMetricsBackwardCompatibilityDecoding() throws {
        let legacyCpu = Data(
            #"{"total_pct":15.0,"user_pct":10.0,"system_pct":5.0,"temperature_c":48.0,"temp_sensor_count":8}"#.utf8
        )
        let decodedCpu = try JSONDecoder().decode(CpuMetrics.self, from: legacyCpu)
        #expect(decodedCpu.uptimeSeconds == 0)

        let legacyMemory = Data(
            """
            {
              "total_bytes": 17179869184,
              "available_bytes": 4294967296,
              "active_bytes": 6442450944,
              "wired_bytes": 2147483648,
              "compressed_bytes": 1073741824,
              "swap_used_bytes": 0,
              "swap_total_bytes": 2147483648,
              "pressure": "Normal"
            }
            """.utf8
        )
        let decodedMem = try JSONDecoder().decode(MemoryMetrics.self, from: legacyMemory)
        #expect(decodedMem.pressurePct == nil)
        #expect(decodedMem.appBytes == 0)
        #expect(decodedMem.cachedFilesBytes == 0)
    }

    @Test("New Phase 1 JunkCategory raw values decode cleanly and map to non-empty formatter metadata")
    func testJunkCategoryRoundTripsNewPhase1Cases() throws {
        let jsonData = Data(#"["ProjectBuildArtifacts","InstallersAndUpdaters"]"#.utf8)
        let decoded = try JSONDecoder().decode([JunkCategory].self, from: jsonData)
        #expect(decoded == [.projectBuildArtifacts, .installersAndUpdaters])

        for category in decoded {
            #expect(!MacSweepFormatters.junkCategoryTitle(category).isEmpty)
            #expect(!MacSweepFormatters.junkCategorySubtitle(category).isEmpty)
            #expect(!MacSweepFormatters.junkCategorySymbol(category).isEmpty)
        }
    }

    @Test("HomebrewOutputParser extracts paths/summary bytes and MacOSHomebrewProvider handles missing CLI")
    func testHomebrewOutputParserAndProviderFallback() async {
        let dryRunText = """
            Would remove: /opt/homebrew/Caches/foo--1.0.arm64_sonoma.bottle.tar.gz (12.5MB)
            Would remove: /opt/homebrew/Caches/bar--2.0.tar.gz (500KB)
            ==> This operation would free approximately 1.5GB of disk space.
            """
        let summaryParsed = HomebrewOutputParser.parseCleanupOutput(dryRunText)
        #expect(summaryParsed.paths.count == 2)
        #expect(summaryParsed.paths[0] == "/opt/homebrew/Caches/foo--1.0.arm64_sonoma.bottle.tar.gz")
        #expect(summaryParsed.bytes == 1_500_000_000)

        let itemOnlyText = "Removing: /opt/homebrew/Caches/pkg.tar.gz (10MB)\n"
        let itemParsed = HomebrewOutputParser.parseCleanupOutput(itemOnlyText)
        #expect(itemParsed.paths == ["/opt/homebrew/Caches/pkg.tar.gz"])
        #expect(itemParsed.bytes == 10_000_000)

        let emptyParsed = HomebrewOutputParser.parseCleanupOutput("")
        #expect(emptyParsed.paths.isEmpty)
        #expect(emptyParsed.bytes == 0)

        let absentProvider = MacOSHomebrewProvider(locateBinary: { nil })
        let preview = await absentProvider.previewCleanup()
        #expect(preview.availability == .notInstalled)
        #expect(preview.reclaimableBytes == 0)
        #expect(preview.removablePaths.isEmpty)
        #expect(preview.detail != nil)

        let runResult = await absentProvider.runCleanup()
        #expect(!runResult.succeeded)
        #expect(runResult.reclaimedBytes == 0)
        #expect(runResult.error != nil)
    }
}

actor SharedFfiTestEnvironment {
    static let shared = SharedFfiTestEnvironment()

    private let rootURL: URL
    private var initialized = false

    private init() {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "macsweep-swift-ffi-\(ProcessInfo.processInfo.processIdentifier)", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: root.appendingPathComponent("Library/Caches", isDirectory: true),
            withIntermediateDirectories: true
        )
        try? FileManager.default.createDirectory(
            at: root.appendingPathComponent("Library/Logs/MacSweep", isDirectory: true),
            withIntermediateDirectories: true
        )
        try? FileManager.default.createDirectory(
            at: root.appendingPathComponent("Library/LaunchAgents", isDirectory: true),
            withIntermediateDirectories: true
        )
        self.rootURL = root
    }

    func ensureInitialized(using bridge: RustBridge) async throws -> URL {
        if !initialized {
            let logDir = rootURL.appendingPathComponent("Library/Logs/MacSweep", isDirectory: true)
            let payload: [String: Any] = [
                "home_override": rootURL.path,
                "applications_override": [String](),
                "log_dir_override": logDir.path,
            ]
            let data = try JSONSerialization.data(withJSONObject: payload)
            let json = String(decoding: data, as: UTF8.self)
            try await bridge.initialize(configJson: json)
            initialized = true
        }
        return rootURL
    }
}

private final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) {
        self.value = value
    }

    func withLock<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

private final class SpyLocationManager: LocationManagerAdapting, @unchecked Sendable {
    private let lock = NSLock()
    private var _status: CLAuthorizationStatus
    private var _requestCount = 0
    private var _factoryOnMainThread: Bool?
    private var _requestOnMainThread: Bool?
    weak var delegate: CLLocationManagerDelegate?

    init(status: CLAuthorizationStatus) {
        self._status = status
    }

    var authorizationStatus: CLAuthorizationStatus {
        lock.lock()
        defer { lock.unlock() }
        return _status
    }

    var requestWhenInUseAuthorizationCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _requestCount
    }

    var factoryCalledOnMainThread: Bool? {
        lock.lock()
        defer { lock.unlock() }
        return _factoryOnMainThread
    }

    var requestCalledOnMainThread: Bool? {
        lock.lock()
        defer { lock.unlock() }
        return _requestOnMainThread
    }

    func recordFactoryThread(isMain: Bool) {
        lock.lock()
        _factoryOnMainThread = isMain
        lock.unlock()
    }

    func setStatus(_ newStatus: CLAuthorizationStatus) {
        lock.lock()
        _status = newStatus
        lock.unlock()
    }

    func requestWhenInUseAuthorization() {
        let isMain = Thread.isMainThread
        lock.lock()
        _requestCount += 1
        _requestOnMainThread = isMain
        lock.unlock()
    }
}
