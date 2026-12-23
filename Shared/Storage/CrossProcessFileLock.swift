import Darwin
import Foundation
import os

/// Lightweight non-blocking POSIX `flock` wrapper for coordinating App Group file mutations
/// between the main app and the PacketTunnel extension without risking iOS `0xdead10cc`
/// background lock termination or indefinite packet-pipeline stalls.
enum CrossProcessFileLock {
    private static let logger = Logger(subsystem: AppIdentity.diagnosticsSubsystem, category: "FileLock")
    /// Acquires an exclusive advisory lock using `LOCK_EX | LOCK_NB` with bounded short backoff.
    /// Returns `nil` if the lock cannot be acquired within `timeoutMs`.
    @discardableResult
    static func tryWithLock<T>(at lockURL: URL, timeoutMs: Int = 40, _ body: () throws -> T) rethrows -> T? {
        var created = false
        var fd = Darwin.open(lockURL.path, O_CREAT | O_EXCL | O_RDWR, mode_t(0o600))
        if fd >= 0 {
            created = true
        } else if errno == EEXIST {
            fd = Darwin.open(lockURL.path, O_RDWR, mode_t(0o600))
        }
        guard fd >= 0 else {
            logger.warning("CrossProcessFileLock failed to open \(lockURL.lastPathComponent, privacy: .public) errno=\(errno)")
            return nil
        }
        defer {
            Darwin.close(fd)
        }
        if created {
            _ = try? FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                ofItemAtPath: lockURL.path
            )
        }
        var acquired = false
        let maxAttempts = max(1, timeoutMs / 2)
        for attempt in 0..<maxAttempts {
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                acquired = true
                break
            }
            let err = errno
            if err != EWOULDBLOCK && err != EAGAIN && err != EINTR {
                break
            }
            if attempt + 1 < maxAttempts {
                usleep(2_000)
            }
        }
        guard acquired else { return nil }
        defer { flock(fd, LOCK_UN) }
        return try body()
    }

    /// Best-effort bounded lock: waits up to `timeoutMs` via non-blocking retries, then proceeds
    /// so critical atomic-rename writes never deadlock or trigger `0xdead10cc`.
    @discardableResult
    static func withLock<T>(at lockURL: URL, timeoutMs: Int = 40, _ body: () throws -> T) rethrows -> T {
        if let result = try tryWithLock(at: lockURL, timeoutMs: timeoutMs, body) {
            return result
        }
        logger.warning("CrossProcessFileLock timed out after \(timeoutMs)ms for \(lockURL.lastPathComponent, privacy: .public); proceeding with atomic fallback")
        return try body()
    }

    /// Non-fallback RMW lock: returns `nil` on timeout so callers can skip/retry non-critical flushes
    /// rather than performing an unprotected lock-free read-modify-write.
    @discardableResult
    static func tryWithRMWLock<T>(at lockURL: URL, timeoutMs: Int = 250, _ body: () throws -> T) rethrows -> T? {
        if let result = try tryWithLock(at: lockURL, timeoutMs: timeoutMs, body) {
            return result
        }
        logger.warning("CrossProcessFileLock RMW timed out after \(timeoutMs)ms for \(lockURL.lastPathComponent, privacy: .public); skipping unprotected RMW")
        return nil
    }

    /// Extended bounded lock for read-modify-write sequences (e.g. traffic stats, preferences, account lists)
    /// to reduce lost updates across main app and PacketTunnel extension without blocking indefinitely.
    @discardableResult
    static func withRMWLock<T>(at lockURL: URL, timeoutMs: Int = 250, _ body: () throws -> T) rethrows -> T {
        if let result = try tryWithLock(at: lockURL, timeoutMs: timeoutMs, body) {
            return result
        }
        logger.warning("CrossProcessFileLock RMW timed out after \(timeoutMs)ms for \(lockURL.lastPathComponent, privacy: .public); proceeding with atomic fallback")
        return try body()
    }

    /// Strict RMW lock for throwing read-modify-write sequences: throws `EWOULDBLOCK` on timeout
    /// instead of silently executing an unprotected lock-free RMW.
    @discardableResult
    static func withRMWLockStrict<T>(at lockURL: URL, timeoutMs: Int = 500, _ body: () throws -> T) throws -> T {
        if let result = try tryWithLock(at: lockURL, timeoutMs: timeoutMs, body) {
            return result
        }
        logger.warning("CrossProcessFileLock strict RMW timed out after \(timeoutMs)ms for \(lockURL.lastPathComponent, privacy: .public)")
        throw NSError(
            domain: "DSVPN.CrossProcessFileLock",
            code: Int(EWOULDBLOCK),
            userInfo: [NSLocalizedDescriptionKey: "跨进程存储锁争用超时，请重试。"]
        )
    }
}
