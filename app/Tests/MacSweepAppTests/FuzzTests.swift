import Foundation
import Testing

@testable import MacSweepKit

private let defaultFuzzSeed: UInt64 = 0x4D41_4353_5745_4550
private let defaultFuzzIters = 500

/// Deterministic SplitMix64 PRNG and mutators for reproducible Swift fuzz tests.
private struct FuzzRng {
    private var state: UInt64

    /// Initializes the PRNG from a 64-bit `seed`.
    init(seed: UInt64) {
        self.state = seed
    }

    /// Resolves seed and iteration count from `MACSWEEP_FUZZ_SEED` and `MACSWEEP_FUZZ_ITERS`.
    static func config(
        env: [String: String] = ProcessInfo.processInfo.environment
    ) -> (seed: UInt64, iters: Int) {
        let seed: UInt64
        if let rawSeed = env["MACSWEEP_FUZZ_SEED"]?.trimmingCharacters(in: .whitespacesAndNewlines) {
            if rawSeed.caseInsensitiveCompare("random") == .orderedSame {
                let nanos = UInt64(bitPattern: Int64(Date().timeIntervalSince1970 * 1_000_000_000))
                let pid = UInt64(ProcessInfo.processInfo.processIdentifier)
                seed = nanos ^ pid ^ 0xA076_1D64_78BD_642F
            } else if let parsed = UInt64(rawSeed) {
                seed = parsed
            } else {
                seed = defaultFuzzSeed
            }
        } else {
            seed = defaultFuzzSeed
        }

        let iters: Int
        if let rawIters = env["MACSWEEP_FUZZ_ITERS"]?.trimmingCharacters(in: .whitespacesAndNewlines),
            let parsed = Int(rawIters),
            parsed > 0
        {
            iters = parsed
        } else {
            iters = defaultFuzzIters
        }

        return (seed, iters)
    }

    /// Advances SplitMix64 state and returns the next pseudo-random `UInt64`.
    mutating func nextUInt64() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    /// Returns an integer in `0..<upper`.
    mutating func nextInt(upper: Int) -> Int {
        guard upper > 0 else { return 0 }
        return Int(nextUInt64() % UInt64(upper))
    }

    /// Picks a random element from a non-empty array.
    mutating func pick<T>(_ items: [T]) -> T {
        items[nextInt(upper: items.count)]
    }

    /// Generates `count` arbitrary bytes.
    mutating func randomBytes(count: Int) -> Data {
        var bytes = [UInt8]()
        bytes.reserveCapacity(count)
        for _ in 0..<count {
            bytes.append(UInt8(truncatingIfNeeded: nextUInt64()))
        }
        return Data(bytes)
    }

    /// Generates a pseudo-random finite or non-finite `Double`.
    mutating func fuzzDouble() -> Double {
        let edges: [Double] = [
            0, -0.0, 1, -1, 0.0001, 50.5, 99.999, 100.0, 100.1,
            -273.15, 1e12, -1e12, .greatestFiniteMagnitude, -.greatestFiniteMagnitude,
            .nan, .infinity, -.infinity,
        ]
        if nextInt(upper: 2) == 0 {
            return pick(edges)
        }
        return Double(bitPattern: nextUInt64())
    }

    /// Mutates a base `Data` buffer with bit flips, replacements, insertions, and truncations.
    mutating func mutateData(_ base: Data, maxLen: Int) -> Data {
        var bytes = [UInt8](base)
        let rounds = 1 + nextInt(upper: 6)
        for _ in 0..<rounds {
            switch nextInt(upper: 5) {
            case 0 where !bytes.isEmpty:
                let idx = nextInt(upper: bytes.count)
                bytes[idx] ^= UInt8(1 << nextInt(upper: 8))
            case 1 where !bytes.isEmpty:
                let idx = nextInt(upper: bytes.count)
                bytes[idx] = UInt8(truncatingIfNeeded: nextUInt64())
            case 2 where bytes.count < maxLen:
                let idx = nextInt(upper: bytes.count + 1)
                bytes.insert(UInt8(truncatingIfNeeded: nextUInt64()), at: idx)
            case 3 where !bytes.isEmpty:
                let idx = nextInt(upper: bytes.count)
                bytes.remove(at: idx)
            default:
                if !bytes.isEmpty {
                    bytes = Array(bytes.prefix(nextInt(upper: bytes.count + 1)))
                }
            }
        }
        return Data(bytes)
    }

    /// Mutates a base string via UTF-8 byte mutation and lossy decoding.
    mutating func mutateString(_ base: String, maxLen: Int = 512) -> String {
        let mutated = mutateData(Data(base.utf8), maxLen: maxLen)
        return String(decoding: mutated, as: UTF8.self)
    }
}

@Suite("FuzzTests")
struct FuzzTests {
    @Test("Fuzzes DockerOutputParser byte, NDJSON, prune, network, and daemon error parsing")
    func testFuzzDockerOutputParser() {
        let (seed, iters) = FuzzRng.config()
        var rng = FuzzRng(seed: seed)

        let byteCorpus = [
            "",
            "0B",
            "1.42GB (85%)",
            "256MiB",
            "999999999999999999999TB",
            "18446744073709551615B",
            "12,5 GiB (50%)",
            "NaN GB",
            "Infinity MiB",
            "-42MB",
            "(",
            "100XB",
        ]
        let dfCorpus = [
            "",
            "[]",
            #"{"Type":"Images","TotalCount":"12","Active":3,"Size":"4.5GB","Reclaimable":"3.2GB (71%)"}"#,
            #"[{"Type":"Containers","TotalCount":4,"Active":"1","Size":"512MB","Reclaimable":"400MB"},{"Type":"Build Cache","TotalCount":"99","Active":0,"Size":"2.1GiB","Reclaimable":"2.1GiB"}]"#,
            "{\"Type\":\"Local Volumes\",\"TotalCount\":\"bad\",\"Active\":null,\"Size\":\"0B\",\"Reclaimable\":\"0B\"}\nnot-json\n{\"Type\":\"Images\",\"TotalCount\":1,\"Active\":0,\"Size\":\"1KB\",\"Reclaimable\":\"1KB\"}",
        ]
        let pruneCorpus = [
            "",
            "Deleted Containers:\nabc\nTotal reclaimed space: 1.5GB\n",
            "Total reclaimed space: 0B",
            "total RECLAIMED space: 420.5 MiB (100%)",
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
        ]
        let netCorpus = [
            "",
            "bridge\nhost\nnone\n",
            "bridge\napp_net\n  \ncustom_mesh\nhost\n",
        ]

        for iter in 0..<iters {
            let byteInput: String =
                switch iter % 3 {
                case 0: rng.pick(byteCorpus)
                case 1: rng.mutateString(rng.pick(byteCorpus), maxLen: 128)
                default: String(decoding: rng.randomBytes(count: rng.nextInt(upper: 64)), as: UTF8.self)
                }
            _ = DockerOutputParser.parseByteSize(byteInput)

            let dfInput =
                iter % 2 == 0
                ? rng.mutateString(rng.pick(dfCorpus), maxLen: 1024)
                : String(decoding: rng.randomBytes(count: rng.nextInt(upper: 256)), as: UTF8.self)
            let customNetCount = rng.nextInt(upper: 3) == 0 ? -42 : rng.nextInt(upper: 1000)
            let usages = DockerOutputParser.parseSystemDfOutput(dfInput, customNetworksCount: customNetCount)
            #expect(
                usages.map(\.kind) == DockerResourceKind.allCases,
                "seed=\(seed) iter=\(iter) unexpected categories for dfInput=\(dfInput.debugDescription)"
            )
            for usage in usages {
                #expect(usage.totalCount >= 0, "seed=\(seed) iter=\(iter) negative totalCount")
                #expect(usage.activeCount >= 0, "seed=\(seed) iter=\(iter) negative activeCount")
            }

            let pruneInput = rng.mutateString(rng.pick(pruneCorpus), maxLen: 512)
            _ = DockerOutputParser.parseReclaimedBytes(from: pruneInput)
            _ = DockerOutputParser.isDaemonUnavailableError(pruneInput)

            let netInput = rng.mutateString(rng.pick(netCorpus), maxLen: 256)
            let netCount = DockerOutputParser.parseCustomNetworkCount(from: netInput)
            #expect(netCount >= 0, "seed=\(seed) iter=\(iter) negative network count")
        }
    }

    @Test("Fuzzes networkQuality -c JSON parser against malformed and boundary inputs")
    func testFuzzNetworkQualityJSONParser() {
        let (seed, iters) = FuzzRng.config()
        var rng = FuzzRng(seed: seed ^ 0x1111_2222_3333_4444)

        let corpus = [
            #"{"dl_throughput":125000000,"ul_throughput":42000000,"base_rtt":18.4,"responsiveness":1200,"interface_name":"en0"}"#,
            #"{"dl_throughput":-1,"ul_throughput":100}"#,
            #"{"dl_throughput":1e309,"ul_throughput":100}"#,
            #"{"dl_throughput":0,"ul_throughput":0,"base_rtt":-5,"responsiveness":-1,"interface_name":"   "}"#,
            #"{}"#,
        ]

        for iter in 0..<iters {
            let payload: Data =
                switch iter % 3 {
                case 0: Data(rng.pick(corpus).utf8)
                case 1: rng.mutateData(Data(rng.pick(corpus).utf8), maxLen: 512)
                default: rng.randomBytes(count: rng.nextInt(upper: 256))
                }

            if let parsed = try? MacOSNetworkQualitySpeedTestProvider.parseNetworkQualityJSON(payload) {
                #expect(
                    parsed.downloadMbps.isFinite && parsed.downloadMbps >= 0,
                    "seed=\(seed) iter=\(iter) invalid downloadMbps=\(parsed.downloadMbps)"
                )
                #expect(
                    parsed.uploadMbps.isFinite && parsed.uploadMbps >= 0,
                    "seed=\(seed) iter=\(iter) invalid uploadMbps=\(parsed.uploadMbps)"
                )
                if let rtt = parsed.baseRttMs {
                    #expect(rtt.isFinite && rtt >= 0, "seed=\(seed) iter=\(iter) invalid rtt=\(rtt)")
                }
                if let rpm = parsed.responsivenessRpm {
                    #expect(rpm.isFinite && rpm >= 0, "seed=\(seed) iter=\(iter) invalid rpm=\(rpm)")
                }
                if let iface = parsed.interfaceName {
                    #expect(
                        !iface.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                        "seed=\(seed) iter=\(iter) blank interfaceName"
                    )
                }
            }
        }
    }

    @Test("Fuzzes FfiResponse Decodable envelopes for Rust-to-Swift payloads")
    func testFuzzFfiResponseDecoding() {
        let (seed, iters) = FuzzRng.config()
        var rng = FuzzRng(seed: seed ^ 0x3333_4444_5555_6666)
        let decoder = JSONDecoder()

        let telemetrySeed =
            #"{"ok":true,"data":{"timestamp_ms":1,"cpu":{"total_pct":1.0,"user_pct":0.5,"system_pct":0.5,"temperature_c":42.0,"temp_sensor_count":2},"memory":{"total_bytes":100,"available_bytes":50,"active_bytes":20,"wired_bytes":10,"compressed_bytes":5,"swap_used_bytes":0,"swap_total_bytes":0,"pressure":"Normal"},"storage":{"total_bytes":1000,"free_bytes":500,"available_bytes":500},"battery":null,"network":{"primary_interface":"en0","rx_bytes_per_sec":0,"tx_bytes_per_sec":0},"usb_devices":[],"external_volumes":[]}}"#
        let pollSeed =
            #"{"ok":true,"data":{"scan_id":1,"status":"Completed","phase":"Completed","items_scanned":0,"bytes_found":0,"permission_denied_count":0,"junk_groups":[],"security_findings":[],"warnings":[]}}"#
        let cleanSeed =
            #"{"ok":true,"data":{"dry_run":true,"succeeded_count":0,"failed_count":0,"bytes_freed":0,"log_path":"","results":[]}}"#
        let agentSeed = #"{"ok":false,"error":{"code":"SafetyRejected","message":"denied"}}"#
        let findingsSeed =
            #"{"ok":true,"data":[{"id":"x","kind":"LaunchAgent","severity":"Info","title":"t","reason":"r","item_path":"/tmp/a.plist","executable_path":null,"sha256":null,"ioc_match":null,"signature_status":null,"signing_authority":null,"team_id":null,"can_disable_user_agent":false}]}"#

        let seeds = [telemetrySeed, pollSeed, cleanSeed, agentSeed, findingsSeed]

        for iter in 0..<iters {
            let base = Data(rng.pick(seeds).utf8)
            let data =
                iter % 2 == 0
                ? rng.mutateData(base, maxLen: 2048)
                : rng.randomBytes(count: rng.nextInt(upper: 512))

            switch iter % 5 {
            case 0:
                _ = try? decoder.decode(FfiResponse<TelemetrySnapshot>.self, from: data)
            case 1:
                _ = try? decoder.decode(FfiResponse<ScanPollResponse>.self, from: data)
            case 2:
                _ = try? decoder.decode(FfiResponse<CleanReport>.self, from: data)
            case 3:
                _ = try? decoder.decode(FfiResponse<DisableAgentReport>.self, from: data)
            default:
                _ = try? decoder.decode(FfiResponse<[SecurityFinding]>.self, from: data)
            }
        }
    }

    @Test("Fuzzes MacSweepFormatters pure numeric, date, phase, and memory invariants")
    func testFuzzMacSweepFormatters() {
        let (seed, iters) = FuzzRng.config()
        var rng = FuzzRng(seed: seed ^ 0x7777_8888_9999_AAAA)

        let uintEdges: [UInt64] = [0, 1, 1024, 1_048_576, 1_000_000_000, UInt64.max / 2, UInt64.max]
        let phaseSeeds = [
            "", "   ", "Starting", "Completed", "Cancelled", "Failed", "Scanning DevJunk", "Auditing launch_plists",
        ]

        for iter in 0..<iters {
            let bytes = iter % 3 == 0 ? rng.pick(uintEdges) : rng.nextUInt64()
            #expect(!MacSweepFormatters.fileBytes(bytes).isEmpty, "seed=\(seed) iter=\(iter) empty fileBytes")
            #expect(!MacSweepFormatters.memoryBytes(bytes).isEmpty, "seed=\(seed) iter=\(iter) empty memoryBytes")
            #expect(!MacSweepFormatters.throughput(bytes).isEmpty, "seed=\(seed) iter=\(iter) empty throughput")

            let d = rng.fuzzDouble()
            let decimals = rng.nextInt(upper: 6)
            let pct = MacSweepFormatters.percent(d, decimals: decimals)
            let temp = MacSweepFormatters.temperature(iter % 9 == 0 ? nil : d)
            let watts = MacSweepFormatters.watts(iter % 9 == 0 ? nil : d)
            if !d.isFinite {
                #expect(pct == "N/D", "seed=\(seed) iter=\(iter) non-finite percent should be N/D")
                if iter % 9 != 0 {
                    #expect(temp == "N/D", "seed=\(seed) iter=\(iter) non-finite temperature should be N/D")
                    #expect(watts == "N/D", "seed=\(seed) iter=\(iter) non-finite watts should be N/D")
                }
            }

            let mins: UInt32? =
                switch iter % 4 {
                case 0: nil
                case 1: 0
                case 2: UInt32.max
                default: UInt32(truncatingIfNeeded: rng.nextUInt64())
                }
            if let mins, mins > 0 {
                #expect(
                    MacSweepFormatters.durationMinutes(mins) != nil,
                    "seed=\(seed) iter=\(iter) nil duration for \(mins)")
            } else {
                #expect(
                    MacSweepFormatters.durationMinutes(mins) == nil,
                    "seed=\(seed) iter=\(iter) non-nil duration for \(String(describing: mins))")
            }

            let epoch = iter % 3 == 0 ? rng.pick(uintEdges) : rng.nextUInt64()
            #expect(!MacSweepFormatters.epochDate(epoch).isEmpty, "seed=\(seed) iter=\(iter) empty epochDate")

            let phaseInput = rng.mutateString(rng.pick(phaseSeeds), maxLen: 128)
            _ = MacSweepFormatters.scanPhaseLabel(phaseInput)

            let totalRam = rng.pick(uintEdges)
            let mem = MemoryMetrics(
                totalBytes: totalRam,
                availableBytes: rng.nextUInt64(),
                activeBytes: rng.nextUInt64(),
                wiredBytes: rng.nextUInt64(),
                compressedBytes: rng.nextUInt64(),
                swapUsedBytes: rng.nextUInt64(),
                swapTotalBytes: rng.nextUInt64(),
                pressure: rng.pick([.normal, .warning, .critical])
            )
            let used = MacSweepFormatters.usedMemoryBytes(mem)
            #expect(used <= totalRam, "seed=\(seed) iter=\(iter) usedMemoryBytes exceeded totalRam")

            let frac = MacSweepFormatters.usedFraction(used: rng.nextUInt64(), total: totalRam)
            #expect((0.0...1.0).contains(frac), "seed=\(seed) iter=\(iter) fraction out of range: \(frac)")
        }
    }

    @Test("Fuzzes RustBridge C-ABI round-trips safely without disk mutation")
    func testFuzzRustBridgeFfiCalls() async throws {
        let (seed, iters) = FuzzRng.config()
        var rng = FuzzRng(seed: seed ^ 0xBBBB_CCCC_DDDD_EEEE)
        let bridge = RustBridge()
        _ = try await SharedFfiTestEnvironment.shared.ensureInitialized(using: bridge)
        let bridgeIters = min(iters, 200)

        let adversarialPaths = [
            "/System/Library",
            "/Library/LaunchDaemons/com.apple.sshd.plist",
            "/usr/bin/true",
            "relative/target",
            "/nonexistent/../../etc/passwd",
            "/tmp/not-a-plist.txt",
            "",
        ]

        for iter in 0..<bridgeIters {
            let badScanId = iter == 0 ? 0 : (iter == 1 ? UInt64.max : (rng.nextUInt64() | 0x8000_0000_0000_0000))
            do {
                _ = try await bridge.smartScanPoll(scanId: badScanId)
                Issue.record("seed=\(seed) iter=\(iter) expected unknownScanId error for \(badScanId)")
            } catch let RustBridgeError.ffi(ffiErr) {
                #expect(ffiErr.code == .unknownScanId)
            } catch {
                Issue.record("seed=\(seed) iter=\(iter) unexpected poll error: \(error)")
            }

            let cancelled = await bridge.smartScanCancel(scanId: badScanId)
            #expect(!cancelled, "seed=\(seed) iter=\(iter) unknown scanId cancelled unexpectedly")
            await bridge.smartScanDrop(scanId: badScanId)

            let category = rng.pick(JunkCategory.allCases)
            let path = rng.pick(adversarialPaths)
            let req = CleanRequest(
                dryRun: true,
                confirmPermanentTrash: iter % 2 == 0,
                targets: [CleanTarget(category: category, path: path)]
            )
            do {
                let report = try await bridge.cleanExecute(request: req)
                #expect(report.dryRun, "seed=\(seed) iter=\(iter) dryRun mismatch")
                #expect(report.results.count == 1, "seed=\(seed) iter=\(iter) unexpected results count")
            } catch {
                Issue.record("seed=\(seed) iter=\(iter) cleanExecute(dryRun: true) threw: \(error)")
            }

            let rejectedAgentPath =
                path.hasPrefix("/System") || path.hasPrefix("/Library/LaunchDaemons")
                ? path
                : "/System/NonExistent/\(iter).plist"
            do {
                _ = try await bridge.disableUserAgent(plistPath: rejectedAgentPath)
                Issue.record("seed=\(seed) iter=\(iter) adversarial disableUserAgent unexpectedly succeeded")
            } catch RustBridgeError.ffi(_) {
                // Expected safe rejection across C-ABI boundary.
            } catch {
                Issue.record("seed=\(seed) iter=\(iter) unexpected disableUserAgent error: \(error)")
            }
        }
    }
}
