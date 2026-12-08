import AppKit
import Foundation
import Observation

/// Manages periodic and manual GitHub Release update checks, verified installation, and fallback links.
@MainActor
@Observable
public final class AppUpdateStore {
    public let currentVersion: SemanticVersion
    public private(set) var status: AppUpdateStatus = .idle
    public private(set) var lastCheckedAt: Date?
    public private(set) var availableRelease: AppReleaseInfo?
    public private(set) var dismissedTag: String?

    private let provider: any AppUpdateProvider
    private let workspaceActions: any WorkspaceActionsProvider
    private let checkIntervalSeconds: UInt64
    private let onRequestTerminate: @MainActor @Sendable () -> Void
    private var periodicTask: Task<Void, Never>?

    /// Creates an `AppUpdateStore` with configurable update provider, workspace actions, and quit hook.
    public init(
        provider: any AppUpdateProvider,
        workspaceActions: any WorkspaceActionsProvider,
        currentVersion: SemanticVersion = AppUpdateStore.resolveCurrentBundleVersion(),
        checkIntervalSeconds: UInt64 = 6 * 3600,
        onRequestTerminate: @escaping @MainActor @Sendable () -> Void = {
            AppTermination.terminateForRelaunch(windows: NSApp.windows) {
                NSApp.terminate(nil)
            }
        }
    ) {
        self.provider = provider
        self.workspaceActions = workspaceActions
        self.currentVersion = currentVersion
        self.checkIntervalSeconds = checkIntervalSeconds
        self.onRequestTerminate = onRequestTerminate
    }

    /// Returns `true` when a newer semantic version release has been detected.
    public var hasAvailableUpdate: Bool {
        availableRelease != nil
    }

    /// Returns `true` when an in-app update banner should remain visible in the overlay and main window.
    public var shouldShowBanner: Bool {
        switch status {
        case .available(let release):
            return dismissedTag != release.tagName
        case .downloading, .installing:
            return true
        case .failed(_, let fallback):
            guard let fallback else { return false }
            return dismissedTag != fallback.tagName
        case .idle, .checking, .upToDate:
            return false
        }
    }

    /// Returns `true` while an update check, download, or bundle replacement is in flight.
    public var isBusy: Bool {
        switch status {
        case .checking, .downloading, .installing:
            return true
        case .idle, .upToDate, .available, .failed:
            return false
        }
    }

    /// Reads `CFBundleShortVersionString` from `bundle`, defaulting to `0.0.0` outside packaged bundles.
    public static func resolveCurrentBundleVersion(from bundle: Bundle = .main) -> SemanticVersion {
        if let raw = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
            let parsed = SemanticVersion(parsing: raw)
        {
            return parsed
        }
        return SemanticVersion(major: 0, minor: 0, patch: 0)
    }

    /// Starts periodic non-intrusive background update checks every `checkIntervalSeconds`.
    public func startPeriodicChecks() {
        guard periodicTask == nil else { return }
        let interval = checkIntervalSeconds
        periodicTask = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.checkForUpdates(userInitiated: false)
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: interval.saturatingMultipliedByBillion())
                guard !Task.isCancelled else { break }
                await self.checkForUpdates(userInitiated: false)
            }
        }
    }

    /// Stops periodic background update checks on termination.
    public func stopPeriodicChecks() {
        periodicTask?.cancel()
        periodicTask = nil
    }

    /// Queries GitHub Releases for a newer version; passive checks suppress transient network errors.
    public func checkForUpdates(userInitiated: Bool = true) async {
        guard !isBusy else { return }

        if userInitiated || availableRelease == nil {
            status = .checking
        }

        do {
            let latest = try await provider.fetchLatestRelease()
            let now = Date()
            lastCheckedAt = now
            if latest.version > currentVersion {
                if availableRelease?.tagName != latest.tagName {
                    dismissedTag = nil
                }
                availableRelease = latest
                status = .available(latest)
            } else {
                availableRelease = nil
                dismissedTag = nil
                status = .upToDate(checkedAt: now)
            }
        } catch {
            if userInitiated {
                status = .failed(message: error.localizedDescription, fallbackRelease: availableRelease)
            } else if let existing = availableRelease {
                status = .available(existing)
            } else {
                status = .idle
            }
        }
    }

    /// Downloads and verifies the release archive, schedules atomic swap/relaunch, or falls back safely on error.
    public func installAvailableUpdate() async {
        guard let release = availableRelease, !isBusy else { return }
        dismissedTag = nil
        status = .downloading(release: release, statusMessage: "Download e verifica SHA-256 in corso...")

        do {
            let verifiedURL = try await provider.downloadAndVerifyArchive(for: release)
            status = .installing(release: release)
            try await provider.installAndScheduleRelaunch(verifiedArchiveURL: verifiedURL, release: release)
            onRequestTerminate()
            if case .installing = status {
                status = .available(release)
            }
        } catch {
            status = .failed(message: error.localizedDescription, fallbackRelease: release)
        }
    }

    /// Opens the detected GitHub Release page (or latest releases URL) in the default browser.
    public func openReleasePage() {
        let url = availableRelease?.htmlURL ?? GitHubAppUpdateProvider.defaultReleasesPageURL
        workspaceActions.openURL(url)
    }

    /// Dismisses the non-intrusive update banner for the currently detected release tag.
    public func dismissBanner() {
        if let tag = availableRelease?.tagName {
            dismissedTag = tag
        } else if case .failed = status {
            status = .idle
        }
    }
}

extension UInt64 {
    /// Converts seconds to nanoseconds saturating at `UInt64.max`.
    fileprivate func saturatingMultipliedByBillion() -> UInt64 {
        let (product, overflow) = multipliedReportingOverflow(by: 1_000_000_000)
        return overflow ? UInt64.max : product
    }
}
