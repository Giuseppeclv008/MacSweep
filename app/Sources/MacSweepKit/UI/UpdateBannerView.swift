import SwiftUI

/// Visual density preset for `UpdateBannerView` across the overlay and main window.
public enum UpdateBannerStyle: Sendable {
    case compact
    case window
}

/// Non-intrusive banner announcing an available GitHub Release with one-click install or fallback link.
@MainActor
public struct UpdateBannerView: View {
    private let updateStore: AppUpdateStore
    private let style: UpdateBannerStyle

    /// Creates an update banner bound to `updateStore` using the specified layout style.
    public init(updateStore: AppUpdateStore, style: UpdateBannerStyle) {
        self.updateStore = updateStore
        self.style = style
    }

    public var body: some View {
        Group {
            switch style {
            case .compact:
                compactContent
            case .window:
                windowContent
            }
        }
    }

    @ViewBuilder
    private var compactContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: statusSymbolName)
                    .font(.subheadline)
                    .foregroundStyle(accentColor)
                    .padding(.top, 1)

                VStack(alignment: .leading, spacing: 2) {
                    Text(headlineText)
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(.white)
                    Text(detailText)
                        .font(.caption2)
                        .foregroundStyle(.white.opacity(0.75))
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 4)

                if !updateStore.isBusy {
                    Button {
                        updateStore.dismissBanner()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2)
                            .foregroundStyle(.white.opacity(0.65))
                    }
                    .buttonStyle(.plain)
                    .help(L10n.tr("update.hide"))
                }
            }

            if !updateStore.isBusy {
                HStack(spacing: 8) {
                    if canAttemptAutomaticInstall {
                        Button {
                            Task { @MainActor in
                                await updateStore.installAvailableUpdate()
                            }
                        } label: {
                            Label(L10n.tr("update.installAndRelaunch"), systemImage: "arrow.down.circle.fill")
                                .font(.caption2)
                                .fontWeight(.semibold)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }

                    Button {
                        updateStore.openReleasePage()
                    } label: {
                        Text(L10n.tr("update.downloadFromGitHub"))
                            .font(.caption2)
                            .fontWeight(.medium)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            } else {
                ProgressView()
                    .controlSize(.small)
                    .tint(accentColor)
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color.white.opacity(0.08))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(accentColor.opacity(0.35), lineWidth: 1)
                )
        )
    }

    @ViewBuilder
    private var windowContent: some View {
        HStack(spacing: 12) {
            Image(systemName: statusSymbolName)
                .foregroundStyle(accentColor)

            VStack(alignment: .leading, spacing: 2) {
                Text(headlineText)
                    .font(.caption)
                    .fontWeight(.semibold)
                Text(detailText)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer()

            if updateStore.isBusy {
                ProgressView()
                    .controlSize(.small)
            } else {
                if canAttemptAutomaticInstall {
                    Button {
                        Task { @MainActor in
                            await updateStore.installAvailableUpdate()
                        }
                    } label: {
                        Label(L10n.tr("update.installAndRelaunch"), systemImage: "arrow.down.circle.fill")
                            .font(.caption)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                Button(L10n.tr("update.downloadFromGitHub")) {
                    updateStore.openReleasePage()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    updateStore.dismissBanner()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help(L10n.tr("update.hide"))
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 9)
        .background(accentColor.opacity(0.11))
    }

    private var canAttemptAutomaticInstall: Bool {
        if case .available(let release) = updateStore.status {
            return release.supportsAutomaticInstall
        }
        return false
    }

    private var isFailureState: Bool {
        if case .failed = updateStore.status {
            return true
        }
        return false
    }

    private var accentColor: Color {
        isFailureState ? MacSweepPalette.amberWarning : MacSweepPalette.actionCyan
    }

    private var statusSymbolName: String {
        switch updateStore.status {
        case .failed:
            return "exclamationmark.triangle.fill"
        case .downloading, .installing:
            return "arrow.triangle.2.circlepath.circle.fill"
        default:
            return "sparkles.rectangle.stack.fill"
        }
    }

    private var headlineText: String {
        switch updateStore.status {
        case .available(let release):
            return L10n.tr("update.available", "\(release.version.tagString)")
        case .downloading(let release, _):
            return L10n.tr("update.downloading", "\(release.version.tagString)")
        case .installing(let release):
            return L10n.tr("update.installing", "\(release.version.tagString)")
        case .failed(_, let fallback):
            if let fallback {
                return L10n.tr("update.notInstalled", "\(fallback.version.tagString)")
            }
            return L10n.tr("update.checkFailed")
        case .idle, .checking, .upToDate:
            return ""
        }
    }

    private var detailText: String {
        switch updateStore.status {
        case .available(let release):
            if release.supportsAutomaticInstall {
                if release.signatureAsset != nil {
                    return
                        L10n.tr("update.detail.signed", "\(updateStore.currentVersion.tagString)")
                }
                return
                    L10n.tr("update.detail.checksum", "\(updateStore.currentVersion.tagString)")
            }
            return L10n.tr("update.detail.manual", "\(updateStore.currentVersion.tagString)")
        case .downloading(_, let message):
            return message
        case .installing:
            return L10n.tr("update.detail.replacing")
        case .failed(let message, _):
            return message
        case .idle, .checking, .upToDate:
            return ""
        }
    }
}
