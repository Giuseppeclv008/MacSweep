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

    @Test("RustBridge telemetry, FDA check, Smart Scan, and dry-run/safety boundaries succeed off MainActor")
    func testRustBridgeTelemetrySmokeAndFda() async throws {
        let bridge = RustBridge()
        let tempHome = FileManager.default.temporaryDirectory
            .appendingPathComponent("macsweep-swift-bridge-\(UUID().uuidString)", isDirectory: true)
        let cacheDir = tempHome.appendingPathComponent("Library/Caches/com.example.swift", isDirectory: true)
        let logDir = tempHome.appendingPathComponent("Library/Logs/MacSweep", isDirectory: true)
        try FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: logDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempHome) }

        let initPayload: [String: Any] = [
            "home_override": tempHome.path,
            "applications_override": [String](),
            "log_dir_override": logDir.path,
        ]
        let initData = try JSONSerialization.data(withJSONObject: initPayload)
        let initJson = try #require(String(data: initData, encoding: .utf8))
        try await bridge.initialize(configJson: initJson)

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

        let cacheFile = cacheDir.appendingPathComponent("item.bin")
        try Data(repeating: 0xAB, count: 2048).write(to: cacheFile)

        let options = ScanOptions(
            enableJunk: true,
            enableSecurity: false,
            homeOverride: tempHome.path,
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

    @Test("Storage purgeable and Bluetooth native providers return bounded data without crashing")
    func testStoragePurgeableAndBluetoothSmoke() {
        let storageProvider = MacOSStoragePurgeableProvider()
        let purgeable = storageProvider.purgeableInfo()
        #expect(purgeable.regularAvailableBytes > 0)
        #expect(purgeable.importantAvailableBytes >= purgeable.regularAvailableBytes)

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

        let btProvider = MacOSBluetoothDeviceProvider()
        _ = btProvider.connectedDevices()
    }
}

private final class SpyLocationManager: LocationManagerAdapting, @unchecked Sendable {
    private let lock = NSLock()
    private var _status: CLAuthorizationStatus
    private var _requestCount = 0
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

    func setStatus(_ newStatus: CLAuthorizationStatus) {
        lock.lock()
        _status = newStatus
        lock.unlock()
    }

    func requestWhenInUseAuthorization() {
        lock.lock()
        _requestCount += 1
        lock.unlock()
    }
}
