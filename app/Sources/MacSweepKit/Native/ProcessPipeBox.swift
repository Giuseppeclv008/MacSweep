import Foundation

/// Thread-safe accumulator for a child process's stdout and stderr read on GCD queues.
final class ProcessPipeBox: @unchecked Sendable {
    private let lock = NSLock()
    private var _stdout = Data()
    private var _stderr = Data()

    /// Stores captured standard output bytes.
    func setStdout(_ data: Data) {
        lock.lock()
        _stdout = data
        lock.unlock()
    }

    /// Stores captured standard error bytes.
    func setStderr(_ data: Data) {
        lock.lock()
        _stderr = data
        lock.unlock()
    }

    /// Captured standard output bytes.
    var stdout: Data {
        lock.lock()
        defer { lock.unlock() }
        return _stdout
    }

    /// Captured standard error bytes.
    var stderr: Data {
        lock.lock()
        defer { lock.unlock() }
        return _stderr
    }
}
