import Foundation
import os

/// App Group JSON-backed key-value store for user preferences that must survive
/// p12 Bundle ID resigning (where sandbox `UserDefaults.standard` is wiped).
/// Transparently migrates legacy keys from `UserDefaults.standard` on first read,
/// reloads on external modification (`mtime`), and performs lock-protected read-modify-write.
final class AppGroupPreferences: @unchecked Sendable {
    static let shared = AppGroupPreferences()

    private let lock = NSLock()
    private let filename = "app-preferences.json"
    private let lockFilename = ".app-preferences.lock"
    private static let logger = Logger(subsystem: AppIdentity.effectiveBundleID, category: "AppGroupPreferences")
    private static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
    private struct FileFingerprint: Equatable {
        let inode: UInt64?
        let size: Int?
        let modDate: Date?
    }
    private var cache: [String: String]?
    private var cachedFingerprint: FileFingerprint?

    private func fileURL() throws -> URL {
        try WARPConfiguration.container().appendingPathComponent(filename)
    }

    private func lockURL() throws -> URL {
        try WARPConfiguration.container().appendingPathComponent(lockFilename)
    }

    private func diskFingerprint(at url: URL) -> FileFingerprint? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return FileFingerprint(
            inode: (attrs[.systemFileNumber] as? NSNumber)?.uint64Value,
            size: (attrs[.size] as? NSNumber)?.intValue,
            modDate: attrs[.modificationDate] as? Date
        )
    }

    private func readFromDiskUnlocked(at url: URL) -> [String: String]? {
        if !FileManager.default.fileExists(atPath: url.path) {
            cache = [:]
            cachedFingerprint = diskFingerprint(at: url)
            return [:]
        }
        let preFP = diskFingerprint(at: url)
        guard let data = try? Data(contentsOf: url) else {
            return nil
        }
        let postFP = diskFingerprint(at: url)
        if let decoded = try? JSONDecoder().decode([String: String].self, from: data) {
            cache = decoded
            cachedFingerprint = (preFP != nil && preFP == postFP) ? postFP : nil
            return decoded
        }
        // Corrupt JSON on disk: back it up once and recover to empty map so future writes are not bricked.
        if !data.isEmpty {
            let corruptURL = url.appendingPathExtension("corrupt")
            try? FileManager.default.removeItem(at: corruptURL)
            try? data.write(to: corruptURL, options: Self.writeOptions)
        }
        cache = [:]
        cachedFingerprint = (preFP != nil && preFP == postFP) ? postFP : nil
        return [:]
    }

    private func loadUnlocked() -> [String: String] {
        guard let url = try? fileURL() else {
            return cache ?? [:]
        }
        let fp = diskFingerprint(at: url)
        if let cache, fp == cachedFingerprint {
            return cache
        }
        return readFromDiskUnlocked(at: url) ?? cache ?? [:]
    }

    @discardableResult
    private func mutateUnlocked(_ update: (inout [String: String]) -> Bool) -> Bool {
        guard let url = try? fileURL() else {
            Self.logger.error("AppGroupPreferences unavailable: failed to resolve storage path")
            return false
        }
        func apply() -> Bool {
            guard var map = readFromDiskUnlocked(at: url) else { return false }
            guard update(&map) else { return true }
            do {
                let data = try JSONEncoder().encode(map)
                try data.write(to: url, options: Self.writeOptions)
                cache = map
                cachedFingerprint = diskFingerprint(at: url)
                return true
            } catch {
                // Preserve prior cache/fingerprint on write failure so reads stay consistent with disk.
                Self.logger.error("AppGroupPreferences write failed: \(error.localizedDescription, privacy: .public)")
                return false
            }
        }
        if let lurl = try? lockURL() {
            for attempt in 0..<3 {
                if let result = CrossProcessFileLock.tryWithRMWLock(at: lurl, timeoutMs: 250, { apply() }) {
                    return result
                }
                if attempt < 2 {
                    Thread.sleep(forTimeInterval: 0.015)
                }
            }
            Self.logger.error("AppGroupPreferences RMW lock timed out after 3 attempts; aborting write to prevent lost updates")
            return false
        } else {
            return apply()
        }
    }

    private static let deletedTombstonePrefix = "__deleted__:"

    func string(forKey key: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        let map = loadUnlocked()
        if let value = map[key] { return value }
        if map[Self.deletedTombstonePrefix + key] != nil { return nil }
        if let legacy = UserDefaults.standard.string(forKey: key) {
            var authoritative: String? = legacy
            let migratedOrAuthoritative = mutateUnlocked { latest in
                if let existing = latest[key] {
                    authoritative = existing
                    return false
                }
                if latest[Self.deletedTombstonePrefix + key] != nil {
                    authoritative = nil
                    return false
                }
                latest[key] = legacy
                return true
            }
            if migratedOrAuthoritative {
                UserDefaults.standard.removeObject(forKey: key)
            }
            return authoritative
        }
        return nil
    }

    func set(_ value: String, forKey key: String) {
        lock.lock(); defer { lock.unlock() }
        let persisted = mutateUnlocked { map in
            let removedTombstone = map.removeValue(forKey: Self.deletedTombstonePrefix + key) != nil
            if map[key] == value && !removedTombstone { return false }
            map[key] = value
            return true
        }
        if persisted {
            UserDefaults.standard.removeObject(forKey: key)
        }
    }

    func bool(forKey key: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let map = loadUnlocked()
        if let raw = map[key] { return raw == "1" || raw == "true" }
        if map[Self.deletedTombstonePrefix + key] != nil { return false }
        if UserDefaults.standard.object(forKey: key) != nil {
            let legacy = UserDefaults.standard.bool(forKey: key)
            let encoded = legacy ? "1" : "0"
            var authoritativeRaw: String? = encoded
            let migratedOrAuthoritative = mutateUnlocked { latest in
                if let existing = latest[key] {
                    authoritativeRaw = existing
                    return false
                }
                if latest[Self.deletedTombstonePrefix + key] != nil {
                    authoritativeRaw = nil
                    return false
                }
                latest[key] = encoded
                return true
            }
            if migratedOrAuthoritative {
                UserDefaults.standard.removeObject(forKey: key)
            }
            guard let raw = authoritativeRaw else { return false }
            return raw == "1" || raw == "true"
        }
        return false
    }

    func set(_ value: Bool, forKey key: String) {
        set(value ? "1" : "0", forKey: key)
    }

    func double(forKey key: String) -> Double {
        lock.lock(); defer { lock.unlock() }
        let map = loadUnlocked()
        if let raw = map[key] { return Double(raw) ?? 0 }
        if map[Self.deletedTombstonePrefix + key] != nil { return 0 }
        if UserDefaults.standard.object(forKey: key) != nil {
            let legacy = UserDefaults.standard.double(forKey: key)
            let encoded = String(legacy)
            var authoritativeRaw: String? = encoded
            let migratedOrAuthoritative = mutateUnlocked { latest in
                if let existing = latest[key] {
                    authoritativeRaw = existing
                    return false
                }
                if latest[Self.deletedTombstonePrefix + key] != nil {
                    authoritativeRaw = nil
                    return false
                }
                latest[key] = encoded
                return true
            }
            if migratedOrAuthoritative {
                UserDefaults.standard.removeObject(forKey: key)
            }
            guard let raw = authoritativeRaw, let v = Double(raw) else { return 0 }
            return v
        }
        return 0
    }

    func set(_ value: Double, forKey key: String) {
        set(String(value), forKey: key)
    }

    func removeObject(forKey key: String) {
        lock.lock(); defer { lock.unlock() }
        let persisted = mutateUnlocked { map in
            let removed = map.removeValue(forKey: key) != nil
            let tombstoneKey = Self.deletedTombstonePrefix + key
            let addedTombstone = map[tombstoneKey] == nil
            map[tombstoneKey] = "1"
            return removed || addedTombstone
        }
        if persisted {
            UserDefaults.standard.removeObject(forKey: key)
        }
    }
}
