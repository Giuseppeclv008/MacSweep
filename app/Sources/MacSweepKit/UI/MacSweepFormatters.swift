import Foundation
import SwiftUI

/// Pure formatting and Italian localization helpers shared by MacSweep SwiftUI views.
enum MacSweepFormatters {
    /// Formats a byte count using decimal file-size units (e.g. MB, GB).
    static func fileBytes(_ bytes: UInt64) -> String {
        Int64(clamping: bytes).formatted(.byteCount(style: .file).locale(L10n.locale))
    }

    /// Formats a byte count using binary memory units (e.g. MiB/GiB display style).
    static func memoryBytes(_ bytes: UInt64) -> String {
        Int64(clamping: bytes).formatted(.byteCount(style: .memory).locale(L10n.locale))
    }

    /// Formats network throughput in human-readable bytes per second.
    static func throughput(_ bytesPerSec: UInt64) -> String {
        if bytesPerSec == 0 {
            return "0 B/s"
        }
        return "\(fileBytes(bytesPerSec))/s"
    }

    /// Clamps `value` to `[0, 100]` and formats it as a percentage string.
    static func percent(_ value: Double, decimals: Int = 0) -> String {
        guard value.isFinite else { return L10n.tr("common.notAvailable") }
        let clamped = max(0.0, min(100.0, value))
        return String(format: "%.\(decimals)f%%", locale: L10n.locale, clamped)
    }

    /// Formats an optional Celsius temperature reading, returning `"N/D"` when unavailable.
    static func temperature(_ celsius: Double?) -> String {
        guard let celsius, celsius.isFinite else { return L10n.tr("common.notAvailable") }
        return String(format: "%.1f °C", locale: L10n.locale, celsius)
    }

    /// Formats an optional wattage reading in watts, returning `"N/D"` when unavailable.
    static func watts(_ watts: Double?) -> String {
        guard let watts, watts.isFinite else { return L10n.tr("common.notAvailable") }
        return String(format: "%.1f W", locale: L10n.locale, watts)
    }

    /// Formats a positive minute count into `Xh Ym` or `Ym` duration text.
    static func durationMinutes(_ mins: UInt32?) -> String? {
        guard let mins, mins > 0 else { return nil }
        let hours = mins / 60
        let remaining = mins % 60
        if hours > 0 {
            return "\(hours)h \(remaining)m"
        }
        return "\(remaining)m"
    }

    /// Formats a Unix epoch timestamp in seconds using an abbreviated local date and shortened time.
    static func epochDate(_ epochSeconds: UInt64) -> String {
        Date(timeIntervalSince1970: TimeInterval(epochSeconds))
            .formatted(Date.FormatStyle(date: .abbreviated, time: .shortened).locale(L10n.locale))
    }

    /// Returns the Italian display label for a `BatteryState` value.
    static func batteryStateLabel(_ state: BatteryState) -> String {
        switch state {
        case .charging:
            return L10n.tr("battery.charging")
        case .discharging:
            return L10n.tr("battery.discharging")
        case .charged:
            return L10n.tr("battery.charged")
        case .acPower:
            return L10n.tr("common.acPower")
        case .unknown:
            return L10n.tr("battery.unknownState")
        }
    }

    /// Returns the Italian display label for a `MemoryPressure` level.
    static func memoryPressureLabel(_ pressure: MemoryPressure) -> String {
        switch pressure {
        case .normal:
            return L10n.tr("pressure.normal")
        case .warning:
            return L10n.tr("pressure.warning")
        case .critical:
            return L10n.tr("pressure.critical")
        }
    }

    /// Returns the semantic status color associated with a `MemoryPressure` level.
    static func memoryPressureColor(_ pressure: MemoryPressure) -> Color {
        switch pressure {
        case .normal:
            return .green
        case .warning:
            return .yellow
        case .critical:
            return .red
        }
    }

    /// Returns the localized Italian heading for a `JunkCategory`.
    static func junkCategoryTitle(_ category: JunkCategory) -> String {
        switch category {
        case .devJunk:
            return L10n.tr("junk.devJunk.title")
        case .projectBuildArtifacts:
            return L10n.tr("junk.projectArtifacts.title")
        case .userCaches:
            return L10n.tr("junk.userCaches.title")
        case .userLogs:
            return L10n.tr("junk.userLogs.title")
        case .installersAndUpdaters:
            return L10n.tr("junk.installersUpdaters.title")
        case .appLeftovers:
            return L10n.tr("junk.appLeftovers.title")
        case .largeAndOldFiles:
            return L10n.tr("junk.largeOld.title")
        case .userTrash:
            return L10n.tr("junk.userTrash.title")
        case .duplicateFiles:
            return L10n.tr("category.duplicateFiles.title")
        }
    }

    /// Returns a concise Italian description explaining what a `JunkCategory` contains.
    static func junkCategorySubtitle(_ category: JunkCategory) -> String {
        switch category {
        case .devJunk:
            return L10n.tr("junk.devJunk.subtitle")
        case .projectBuildArtifacts:
            return L10n.tr("junk.projectArtifacts.subtitle")
        case .userCaches:
            return L10n.tr("junk.userCaches.subtitle")
        case .userLogs:
            return L10n.tr("junk.userLogs.subtitle")
        case .installersAndUpdaters:
            return L10n.tr("junk.installersUpdaters.subtitle")
        case .appLeftovers:
            return L10n.tr("junk.appLeftovers.subtitle")
        case .largeAndOldFiles:
            return L10n.tr("junk.largeOld.subtitle")
        case .userTrash:
            return L10n.tr("junk.userTrash.subtitle")
        case .duplicateFiles:
            return L10n.tr("category.duplicateFiles.subtitle")
        }
    }

    /// Returns the SF Symbol icon name for a `JunkCategory`.
    static func junkCategorySymbol(_ category: JunkCategory) -> String {
        switch category {
        case .devJunk:
            return "hammer"
        case .projectBuildArtifacts:
            return "shippingbox"
        case .userCaches:
            return "tray.full"
        case .userLogs:
            return "doc.text"
        case .installersAndUpdaters:
            return "arrow.down.circle"
        case .appLeftovers:
            return "puzzlepiece.extension"
        case .largeAndOldFiles:
            return "doc.badge.clock"
        case .userTrash:
            return "trash"
        case .duplicateFiles:
            return "doc.on.doc"
        }
    }

    /// Returns the display label for a security `FindingKind`.
    static func findingKindLabel(_ kind: FindingKind) -> String {
        switch kind {
        case .launchAgent:
            return "LaunchAgent"
        case .launchDaemon:
            return "LaunchDaemon"
        case .loginItem:
            return "Login Item"
        case .quarantinedFile:
            return L10n.tr("finding.quarantined")
        case .iocHashMatch:
            return L10n.tr("finding.iocMatch")
        }
    }

    /// Returns the display string for a security finding `Severity`.
    static func severityLabel(_ severity: Severity) -> String {
        severity.rawValue
    }

    /// Maps a security `Severity` to its UI accent color.
    static func severityColor(_ severity: Severity) -> Color {
        switch severity {
        case .high:
            return .red
        case .medium:
            return .orange
        case .info:
            return .blue
        }
    }

    /// Returns the localized Italian label for a code-signing `SignatureStatus`.
    static func signatureStatusLabel(_ status: SignatureStatus) -> String {
        switch status {
        case .valid:
            return L10n.tr("signature.valid")
        case .adHoc:
            return L10n.tr("signature.adHoc")
        case .unsigned:
            return L10n.tr("signature.unsigned")
        case .invalid:
            return L10n.tr("signature.invalid")
        case .missingBinary:
            return L10n.tr("signature.missing")
        }
    }

    /// Translates raw Rust scan phase identifiers into localized Italian status strings.
    static func scanPhaseLabel(_ rawPhase: String) -> String {
        let trimmed = rawPhase.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed == "Starting" {
            return L10n.tr("scan.preparing")
        }
        if trimmed == "Completed" {
            return L10n.tr("scan.completed")
        }
        if trimmed == "Cancelled" {
            return L10n.tr("scan.cancelled")
        }
        if trimmed == "Failed" {
            return L10n.tr("scan.failed")
        }
        if trimmed.hasPrefix("Scanning ") {
            let subject = String(trimmed.dropFirst("Scanning ".count))
            return L10n.tr("scan.scanning", "\(subject)")
        }
        if trimmed.hasPrefix("Auditing ") {
            let subject = String(trimmed.dropFirst("Auditing ".count))
            return L10n.tr("scan.auditing", "\(subject)")
        }
        return trimmed
    }

    /// Returns kernel-aligned memory pressure percentage (`0...100`), falling back to used RAM ratio when unavailable.
    static func memoryPressurePercent(_ memory: MemoryMetrics) -> Int? {
        if let pct = memory.pressurePct {
            return min(100, Int(pct))
        }
        guard memory.totalBytes > 0 else { return nil }
        let pct = Int(
            ((Double(usedMemoryBytes(memory)) / Double(memory.totalBytes)) * 100.0).rounded()
        )
        return min(100, max(0, pct))
    }

    /// Returns Activity Monitor-aligned app memory bytes when populated, falling back to `activeBytes`.
    static func appMemoryBytes(_ memory: MemoryMetrics) -> UInt64 {
        memory.appBytes > 0 ? min(memory.appBytes, memory.totalBytes) : memory.activeBytes
    }

    /// Formats elapsed uptime seconds into localized compact days/hours/minutes text.
    static func uptimeDuration(_ seconds: UInt64) -> String {
        if seconds < 60 {
            return L10n.tr("uptime.lessThanMinute")
        }
        let totalMinutes = seconds / 60
        if totalMinutes < 60 {
            return L10n.tr("uptime.minutes", "\(totalMinutes)")
        }
        let totalHours = totalMinutes / 60
        let minutes = totalMinutes % 60
        if totalHours < 24 {
            return L10n.tr("uptime.hoursMinutes", "\(totalHours)", "\(minutes)")
        }
        let days = totalHours / 24
        let hours = totalHours % 24
        return L10n.tr("uptime.daysHoursMinutes", "\(days)", "\(hours)", "\(minutes)")
    }

    /// Computes app (or active) + wired + compressed memory capped at total physical RAM.
    /// Returns the localized rationale label for a `DuplicateReasonCode`.
    static func duplicateReasonLabel(_ reason: DuplicateReasonCode) -> String {
        switch reason {
        case .oldestOriginal:
            return L10n.tr("duplicates.reason.oldestOriginal")
        case .preferredFolder:
            return L10n.tr("duplicates.reason.preferredFolder")
        case .cleanerFilename:
            return L10n.tr("duplicates.reason.cleanerFilename")
        case .newerCopy:
            return L10n.tr("duplicates.reason.newerCopy")
        case .copyNamePattern:
            return L10n.tr("duplicates.reason.copyNamePattern")
        case .downloadsCopy:
            return L10n.tr("duplicates.reason.downloadsCopy")
        }
    }

    /// Translates raw Rust duplicate scan phase identifiers into localized status strings.
    static func duplicatePhaseLabel(_ phase: String) -> String {
        let trimmed = phase.trimmingCharacters(in: .whitespacesAndNewlines)
        switch trimmed {
        case "", "Starting":
            return L10n.tr("duplicates.phase.starting")
        case "Collecting":
            return L10n.tr("duplicates.phase.collecting")
        case "PartialHash":
            return L10n.tr("duplicates.phase.partialHash")
        case "FullHash":
            return L10n.tr("duplicates.phase.fullHash")
        case "Completed":
            return L10n.tr("scan.completed")
        case "Cancelled":
            return L10n.tr("scan.cancelled")
        case "Failed":
            return L10n.tr("scan.failed")
        default:
            return trimmed
        }
    }

    /// Returns the localized display name for an allowed duplicate scan root folder.
    static func duplicateFolderLabel(_ root: String) -> String {
        switch root {
        case "Downloads":
            return L10n.tr("duplicates.folder.downloads")
        case "Desktop":
            return L10n.tr("duplicates.folder.desktop")
        case "Documents":
            return L10n.tr("duplicates.folder.documents")
        case "Movies":
            return L10n.tr("duplicates.folder.movies")
        case "Pictures":
            return L10n.tr("duplicates.folder.pictures")
        case "Music":
            return L10n.tr("duplicates.folder.music")
        default:
            return root
        }
    }

    /// Computes active + wired + compressed memory capped at total physical RAM.
    static func usedMemoryBytes(_ memory: MemoryMetrics) -> UInt64 {
        let appOrActivePlusWired = appMemoryBytes(memory).saturatingAdd(memory.wiredBytes)
        let used = appOrActivePlusWired.saturatingAdd(memory.compressedBytes)
        return min(used, memory.totalBytes)
    }

    /// Computes a clamped `[0, 1]` utilization ratio from `used` and `total` byte counts.
    static func usedFraction(used: UInt64, total: UInt64) -> Double {
        guard total > 0 else { return 0 }
        return min(1.0, max(0.0, Double(used) / Double(total)))
    }
}

extension UInt64 {
    /// Adds `rhs` to `self`, saturating at `UInt64.max` on unsigned overflow.
    fileprivate func saturatingAdd(_ rhs: UInt64) -> UInt64 {
        let (sum, overflow) = addingReportingOverflow(rhs)
        return overflow ? UInt64.max : sum
    }
}
