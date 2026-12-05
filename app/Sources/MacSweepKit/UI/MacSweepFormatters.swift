import Foundation
import SwiftUI

/// Pure formatting and Italian localization helpers shared by MacSweep SwiftUI views.
enum MacSweepFormatters {
    static func fileBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }

    static func memoryBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .memory)
    }

    static func throughput(_ bytesPerSec: UInt64) -> String {
        if bytesPerSec == 0 {
            return "0 B/s"
        }
        return "\(fileBytes(bytesPerSec))/s"
    }

    static func percent(_ value: Double, decimals: Int = 0) -> String {
        guard value.isFinite else { return "N/D" }
        let clamped = max(0.0, min(100.0, value))
        return String(format: "%.\(decimals)f%%", clamped)
    }

    static func temperature(_ celsius: Double?) -> String {
        guard let celsius, celsius.isFinite else { return "N/D" }
        return String(format: "%.1f °C", celsius)
    }

    static func watts(_ watts: Double?) -> String {
        guard let watts, watts.isFinite else { return "N/D" }
        return String(format: "%.1f W", watts)
    }

    static func durationMinutes(_ mins: UInt32?) -> String? {
        guard let mins, mins > 0 else { return nil }
        let hours = mins / 60
        let remaining = mins % 60
        if hours > 0 {
            return "\(hours)h \(remaining)m"
        }
        return "\(remaining)m"
    }

    static func epochDate(_ epochSeconds: UInt64) -> String {
        Date(timeIntervalSince1970: TimeInterval(epochSeconds))
            .formatted(date: .abbreviated, time: .shortened)
    }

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

    static func severityLabel(_ severity: Severity) -> String {
        severity.rawValue
    }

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

    static func usedMemoryBytes(_ memory: MemoryMetrics) -> UInt64 {
        let activePlusWired = memory.activeBytes.saturatingAdd(memory.wiredBytes)
        let used = activePlusWired.saturatingAdd(memory.compressedBytes)
        return min(used, memory.totalBytes)
    }

    static func usedFraction(used: UInt64, total: UInt64) -> Double {
        guard total > 0 else { return 0 }
        return min(1.0, max(0.0, Double(used) / Double(total)))
    }
}

private extension UInt64 {
    func saturatingAdd(_ rhs: UInt64) -> UInt64 {
        let (sum, overflow) = addingReportingOverflow(rhs)
        return overflow ? UInt64.max : sum
    }
}
