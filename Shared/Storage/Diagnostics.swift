import Foundation
import os

enum Diagnostics {
    private static let ioQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).diagnostics.io", qos: .utility)
    private static let logger = Logger(subsystem: AppIdentity.diagnosticsSubsystem, category: "WARP")
    /// Total ring-buffer disk cap per process (active + single rotated archive = 256 KiB).
    static let ringBufferLimitBytes: UInt64 = 256 * 1024
    private static let maxBytes: UInt64 = ringBufferLimitBytes / 2
    private static let maxEntryBytes = 4096

    private static func sanitizeProcess(_ raw: String) -> String {
        let clean = raw.unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "_" }
        let result = String(String.UnicodeScalarView(clean))
        return result.isEmpty ? "app" : result
    }

    private static func truncateEntry(_ message: String) -> String {
        guard message.utf8.count > maxEntryBytes else { return message }
        let suffix = "…[truncated]"
        let limit = max(0, maxEntryBytes - suffix.utf8.count)
        var bytes = 0
        var out = ""
        for ch in message {
            let chBytes = ch.utf8.count
            if bytes + chBytes > limit { break }
            out.append(ch)
            bytes += chBytes
        }
        return out + suffix
    }
    private static var lastRecordedByProcess: [String: (message: String, timestamp: Date)] = [:]
    private static let duplicateCoalesceWindow: TimeInterval = 2.0

    private static func tryWithFileLock<T>(root: URL, process: String, _ body: () -> T) -> T? {
        let safe = sanitizeProcess(process)
        return CrossProcessFileLock.tryWithLock(at: root.appendingPathComponent(".\(safe).log.lock"), body)
    }

    static let defaultProcesses = ["app", "probe", "tunnel", "shared"]

    static func resetAll(_ processes: [String] = defaultProcesses) {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return }
            let fm = FileManager.default
            for process in processes {
                let safe = sanitizeProcess(process)
                _ = tryWithFileLock(root: root, process: safe) {
                    try? fm.removeItem(at: root.appendingPathComponent("\(safe).log"))
                    try? fm.removeItem(at: root.appendingPathComponent("\(safe).log.1"))
                }
            }
            _ = tryWithFileLock(root: root, process: "snapshot") {
                try? fm.removeItem(at: root.appendingPathComponent("last-tunnel-snapshot.txt"))
            }
        }
    }

    static func hasLogs(_ processes: [String] = defaultProcesses) -> Bool {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return false }
            let fm = FileManager.default
            for process in processes {
                let safe = sanitizeProcess(process)
                for suffix in ["\(safe).log", "\(safe).log.1"] {
                    let url = root.appendingPathComponent(suffix)
                    if fm.fileExists(atPath: url.path),
                       let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize),
                       size > 0 {
                        return true
                    }
                }
            }
            let snapshotURL = root.appendingPathComponent("last-tunnel-snapshot.txt")
            if fm.fileExists(atPath: snapshotURL.path),
               let size = (try? snapshotURL.resourceValues(forKeys: [.fileSizeKey]).fileSize),
               size > 0 {
                return true
            }
            return false
        }
    }

    static func rotatePreservingTail(_ process: String, maxLines: Int = 200) {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return }
            let safe = sanitizeProcess(process)
            _ = tryWithFileLock(root: root, process: safe) {
                let url = root.appendingPathComponent("\(safe).log")
                let archive = root.appendingPathComponent("\(safe).log.1")
                let previous = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
                try? FileManager.default.removeItem(at: archive)
                let lines = previous.split(separator: "\n", omittingEmptySubsequences: true)
                if lines.isEmpty {
                    try? FileManager.default.removeItem(at: url)
                    return
                }
                let ts = formatISO(Date())
                let budget = max(1024, maxBytes - 256)
                var kept: [Substring] = []
                var keptBytes = 0
                for line in lines.suffix(maxLines).reversed() {
                    let lineBytes = line.utf8.count + (kept.isEmpty ? 0 : 1)
                    if !kept.isEmpty && keptBytes + lineBytes > budget { break }
                    kept.append(line)
                    keptBytes += lineBytes
                }
                kept.reverse()
                let tail = kept.joined(separator: "\n")
                let header = "\(ts) --- previous \(safe) tail (\(kept.count) lines) ---\n\(tail)\n\(ts) --- new \(safe) session ---\n"
                if let data = header.data(using: .utf8) {
                    try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                }
            }
        }
    }

    static func saveLastTunnelSnapshot(_ text: String) {
        ioQueue.async {
            guard let root = try? WARPConfiguration.container() else { return }
            _ = tryWithFileLock(root: root, process: "snapshot") {
                let url = root.appendingPathComponent("last-tunnel-snapshot.txt")
                let header = "\(formatISO(Date())) "
                var payload = header + text
                let maxBytes = 64 * 1024
                if payload.utf8.count > maxBytes {
                    let utf8 = payload.utf8
                    var endIdx = utf8.index(utf8.startIndex, offsetBy: maxBytes)
                    while endIdx > utf8.startIndex, String.Index(endIdx, within: payload) == nil {
                        endIdx = utf8.index(before: endIdx)
                    }
                    payload = String(payload[..<endIdx])
                }
                if let data = payload.data(using: .utf8), data.count <= maxBytes {
                    try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                }
            }
        }
    }

    static func loadLastTunnelSnapshot() -> String? {
        ioQueue.sync {
            guard let root = try? WARPConfiguration.container() else { return nil }
            let raw = tryWithFileLock(root: root, process: "snapshot") { () -> String in
                let url = root.appendingPathComponent("last-tunnel-snapshot.txt")
                return (try? String(contentsOf: url, encoding: .utf8)) ?? ""
            }
            let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return trimmed.isEmpty ? nil : trimmed
        }
    }

    static func record(_ message: String, process: String) {
        // Never log configuration or key material.
        logger.notice("\(process, privacy: .public): \(message, privacy: .public)")
        let timestamp = Date()
        ioQueue.async {
            let safeProcess = sanitizeProcess(process)
            if let previous = lastRecordedByProcess[safeProcess],
               previous.message == message,
               timestamp.timeIntervalSince(previous.timestamp) < duplicateCoalesceWindow {
                return
            }
            lastRecordedByProcess[safeProcess] = (message, timestamp)
            guard let root = try? WARPConfiguration.container() else { return }
            _ = tryWithFileLock(root: root, process: safeProcess) {
                let boundedMessage = truncateEntry(message)
                let url = root.appendingPathComponent("\(safeProcess).log")
                let archive = root.appendingPathComponent("\(safeProcess).log.1")
                let line = "\(formatISO(timestamp)) \(boundedMessage)\n"
                guard let data = line.data(using: .utf8) else { return }
                let fm = FileManager.default
                if fm.fileExists(atPath: url.path) {
                    let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(UInt64.init) ?? 0
                    if size >= maxBytes {
                        try? fm.removeItem(at: archive)
                        try? fm.moveItem(at: url, to: archive)
                        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                        return
                    }
                    if let file = try? FileHandle(forWritingTo: url) {
                        defer { try? file.close() }
                        _ = try? file.seekToEnd()
                        try? file.write(contentsOf: data)
                        return
                    }
                }
                try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
        }
    }

    static func read(_ process: String) -> String {
        ioQueue.sync {
            readUnlocked(process)
        }
    }

    static func readMerged(_ processes: [String]) -> String {
        ioQueue.sync {
            var entries: [(timestamp: String, order: Int, text: String)] = []
            var order = 0
            for process in processes {
                let content = readUnlocked(process)
                guard !content.isEmpty else { continue }
                var currentTS = ""
                var currentLines: [String] = []
                for rawLine in content.split(separator: "\n", omittingEmptySubsequences: true) {
                    let line = String(rawLine)
                    if let ts = isoTimestampPrefix(line) {
                        if !currentLines.isEmpty {
                            entries.append((currentTS, order, currentLines.joined(separator: "\n")))
                            order += 1
                            currentLines.removeAll(keepingCapacity: true)
                        }
                        currentTS = ts
                        currentLines.append(line)
                    } else {
                        currentLines.append(line)
                    }
                }
                if !currentLines.isEmpty {
                    entries.append((currentTS, order, currentLines.joined(separator: "\n")))
                    order += 1
                }
            }
            entries.sort {
                if $0.timestamp != $1.timestamp {
                    if $0.timestamp.isEmpty { return false }
                    if $1.timestamp.isEmpty { return true }
                    return $0.timestamp < $1.timestamp
                }
                return $0.order < $1.order
            }
            return entries.map(\.text).joined(separator: "\n")
        }
    }

    private static func readUnlocked(_ process: String) -> String {
        guard let root = try? WARPConfiguration.container() else { return "" }
        let safe = sanitizeProcess(process)
        let lockURL = root.appendingPathComponent(".\(safe).log.lock")
        let combined: String = CrossProcessFileLock.withLock(at: lockURL) {
            let archive = (try? String(contentsOf: root.appendingPathComponent("\(safe).log.1"), encoding: .utf8)) ?? ""
            let current = (try? String(contentsOf: root.appendingPathComponent("\(safe).log"), encoding: .utf8)) ?? ""
            return archive + current
        }
        if combined.utf8.count > Int(maxBytes) {
            let tail = String(decoding: combined.utf8.suffix(Int(maxBytes)), as: UTF8.self)
            if let nl = tail.firstIndex(of: "\n") {
                return String(tail[tail.index(after: nl)...])
            }
            return tail
        }
        return combined
    }


    private static let formatterLock = NSLock()
    private static let cachedISOFormatter = ISO8601DateFormatter()

    private static func formatISO(_ date: Date) -> String {
        formatterLock.lock()
        defer { formatterLock.unlock() }
        return cachedISOFormatter.string(from: date)
    }
    private static let cachedLocalFormatter: DateFormatter = {
        let df = DateFormatter()
        df.calendar = Calendar(identifier: .gregorian)
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return df
    }()

    static func formatLocalTimestamp(_ date: Date, timeZone: TimeZone = .autoupdatingCurrent) -> String {
        formatterLock.lock()
        defer { formatterLock.unlock() }
        if cachedLocalFormatter.timeZone != timeZone {
            cachedLocalFormatter.timeZone = timeZone
        }
        return cachedLocalFormatter.string(from: date)
    }

    static func localizeTimestamps(in text: String, timeZone: TimeZone = .autoupdatingCurrent) -> String {
        guard !text.isEmpty else { return text }
        formatterLock.lock()
        defer { formatterLock.unlock() }
        if cachedLocalFormatter.timeZone != timeZone {
            cachedLocalFormatter.timeZone = timeZone
        }
        return text
            .components(separatedBy: "\n")
            .map { line -> String in
                guard let ts = isoTimestampPrefix(line), let date = cachedISOFormatter.date(from: ts) else {
                    return line
                }
                let rest = line[line.index(line.startIndex, offsetBy: 20)...]
                return cachedLocalFormatter.string(from: date) + rest
            }
            .joined(separator: "\n")
    }

    private static func isoTimestampPrefix(_ line: String) -> String? {
        guard line.count >= 20 else { return nil }
        let idx4 = line.index(line.startIndex, offsetBy: 4)
        let idx7 = line.index(line.startIndex, offsetBy: 7)
        let idx10 = line.index(line.startIndex, offsetBy: 10)
        let idx13 = line.index(line.startIndex, offsetBy: 13)
        let idx16 = line.index(line.startIndex, offsetBy: 16)
        let idx19 = line.index(line.startIndex, offsetBy: 19)
        let idx20 = line.index(line.startIndex, offsetBy: 20)
        guard line[idx4] == "-", line[idx7] == "-", line[idx10] == "T",
              line[idx13] == ":", line[idx16] == ":", line[idx19] == "Z" else { return nil }
        return String(line[..<idx20])
    }
}
