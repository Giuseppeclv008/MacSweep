import AppKit

/// Quits the app so the update helper can replace the bundle and relaunch it.
@MainActor
public enum AppTermination {
    /// Terminates after letting any open sheet be dismissed by the quit. AppKit otherwise refuses
    /// to terminate while a modal sheet (such as Settings) is up, and the update never installs.
    public static func terminateForRelaunch(windows: [NSWindow], terminate: () -> Void) {
        for window in windows {
            window.attachedSheet?.preventsApplicationTerminationWhenModal = false
        }
        terminate()
    }
}
