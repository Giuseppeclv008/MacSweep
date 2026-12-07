import Foundation
import SwiftUI

/// Pure formatting and Italian localization helpers shared by MacSweep SwiftUI views.
enum MacSweepFormatters {
    /// Formats a byte count using decimal file-size units (e.g. MB, GB).
    static func fileBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }

    /// Formats a byte count using binary memory units (e.g. MiB/GiB display style).
    static func memoryBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .memory)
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
        guard value.isFinite else { return "N/D" }
        let clamped = max(0.0, min(100.0, value))
        return String(format: "%.\(decimals)f%%", clamped)
    }

    /// Formats an optional Celsius temperature reading, returning `"N/D"` when unavailable.
    static func temperature(_ celsius: Double?) -> String {
        guard let celsius, celsius.isFinite else { return "N/D" }
        return String(format: "%.1f °C", celsius)
    }

    /// Formats an optional wattage reading in watts, returning `"N/D"` when unavailable.
    static func watts(_ watts: Double?) -> String {
        guard let watts, watts.isFinite else { return "N/D" }
        return String(format: "%.1f W", watts)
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
            .formatted(date: .abbreviated, time: .shortened)
    }

    /// Returns the Italian display label for a `BatteryState` value.
    static func batteryStateLabel(_ state: BatteryState) -> String {
        switch state {
        case .charging:
            return "In carica"
        case .discharging:
            return "A batteria"
        case .charged:
            return "Carica completa"
        case .acPower:
            return "Alimentazione AC"
        case .unknown:
            return "Stato sconosciuto"
        }
    }

    /// Returns the Italian display label for a `MemoryPressure` level.
    static func memoryPressureLabel(_ pressure: MemoryPressure) -> String {
        switch pressure {
        case .normal:
            return "Normale"
        case .warning:
            return "Attenzione"
        case .critical:
            return "Critica"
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
            return "File di Sviluppo"
        case .userCaches:
            return "Cache Utente e App"
        case .userLogs:
            return "Log Utente e Diagnostica"
        case .appLeftovers:
            return "Residui di App Rimosse"
        case .largeAndOldFiles:
            return "File Grandi e Vecchi"
        case .userTrash:
            return "Cestino Utente"
        }
    }

    /// Returns a concise Italian description explaining what a `JunkCategory` contains.
    static func junkCategorySubtitle(_ category: JunkCategory) -> String {
        switch category {
        case .devJunk:
            return "DerivedData, simulatori, cache pacchetti e archivi Xcode"
        case .userCaches:
            return "Cache applicative rigenerabili automaticamente"
        case .userLogs:
            return "Log applicativi e report diagnostici"
        case .appLeftovers:
            return "Cartelle di supporto e preferenze orfane"
        case .largeAndOldFiles:
            return "File superiori a 100 MB non modificati da oltre 90 giorni"
        case .userTrash:
            return "Contenuto di ~/.Trash (eliminazione definitiva)"
        }
    }

    /// Returns the SF Symbol icon name for a `JunkCategory`.
    static func junkCategorySymbol(_ category: JunkCategory) -> String {
        switch category {
        case .devJunk:
            return "hammer"
        case .userCaches:
            return "tray.full"
        case .userLogs:
            return "doc.text"
        case .appLeftovers:
            return "puzzlepiece.extension"
        case .largeAndOldFiles:
            return "doc.badge.clock"
        case .userTrash:
            return "trash"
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
            return "File in Quarantena"
        case .iocHashMatch:
            return "Corrispondenza IOC"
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
            return "Firma valida"
        case .adHoc:
            return "Firma ad-hoc"
        case .unsigned:
            return "Non firmato"
        case .invalid:
            return "Firma non valida"
        case .missingBinary:
            return "Eseguibile mancante"
        }
    }

    /// Translates raw Rust scan phase identifiers into localized Italian status strings.
    static func scanPhaseLabel(_ rawPhase: String) -> String {
        let trimmed = rawPhase.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed == "Starting" {
            return "Preparazione scansione..."
        }
        if trimmed == "Completed" {
            return "Scansione completata"
        }
        if trimmed == "Cancelled" {
            return "Scansione annullata"
        }
        if trimmed == "Failed" {
            return "Scansione non riuscita"
        }
        if trimmed.hasPrefix("Scanning ") {
            let subject = String(trimmed.dropFirst("Scanning ".count))
            return "Scansione: \(subject)"
        }
        if trimmed.hasPrefix("Auditing ") {
            let subject = String(trimmed.dropFirst("Auditing ".count))
            return "Controllo sicurezza: \(subject)"
        }
        return trimmed
    }

    /// Computes active + wired + compressed memory capped at total physical RAM.
    static func usedMemoryBytes(_ memory: MemoryMetrics) -> UInt64 {
        let activePlusWired = memory.activeBytes.saturatingAdd(memory.wiredBytes)
        let used = activePlusWired.saturatingAdd(memory.compressedBytes)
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
