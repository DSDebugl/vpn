import Foundation

private extension UInt64 {
    func saturatingAdd(_ rhs: UInt64) -> UInt64 {
        let (sum, overflow) = addingReportingOverflow(rhs)
        return overflow ? UInt64.max : sum
    }

    mutating func saturatingAddAssign(_ rhs: UInt64) {
        self = saturatingAdd(rhs)
    }
}

struct DailyTrafficRecord: Codable, Equatable, Identifiable, Sendable {
    var dayKey: String
    var rxBytes: UInt64
    var txBytes: UInt64
    var wifiBytes: UInt64
    var cellularBytes: UInt64

    var id: String { dayKey }
    var totalBytes: UInt64 { rxBytes.saturatingAdd(txBytes) }
}

struct TrafficSummary: Equatable, Sendable {
    let rxBytes: UInt64
    let txBytes: UInt64
    let wifiBytes: UInt64
    let cellularBytes: UInt64

    var totalBytes: UInt64 { rxBytes.saturatingAdd(txBytes) }
    var networkTotalBytes: UInt64 { wifiBytes.saturatingAdd(cellularBytes) }

    var downloadRatio: Double {
        guard totalBytes > 0 else { return 0 }
        return Double(rxBytes) / Double(totalBytes)
    }

    var wifiRatio: Double {
        guard networkTotalBytes > 0 else { return 0 }
        return Double(wifiBytes) / Double(networkTotalBytes)
    }

}

struct TrafficStats: Codable, Equatable, Sendable {
    static let maxHistoryDays = 90

    var dayKey: String
    var todayBytes: UInt64
    var todayRxBytes: UInt64
    var todayTxBytes: UInt64
    var totalBytes: UInt64
    var totalRxBytes: UInt64
    var totalTxBytes: UInt64
    var totalWifiBytes: UInt64
    var totalCellularBytes: UInt64
    var dailyHistory: [DailyTrafficRecord]

    enum CodingKeys: String, CodingKey {
        case dayKey, todayBytes, todayRxBytes, todayTxBytes
        case totalBytes, totalRxBytes, totalTxBytes, totalWifiBytes, totalCellularBytes
        case dailyHistory
    }

    init(
        dayKey: String,
        todayBytes: UInt64,
        todayRxBytes: UInt64 = 0,
        todayTxBytes: UInt64 = 0,
        totalBytes: UInt64,
        totalRxBytes: UInt64 = 0,
        totalTxBytes: UInt64 = 0,
        totalWifiBytes: UInt64 = 0,
        totalCellularBytes: UInt64 = 0,
        dailyHistory: [DailyTrafficRecord] = []
    ) {
        self.dayKey = dayKey
        self.todayBytes = todayBytes
        self.todayRxBytes = todayRxBytes
        self.todayTxBytes = todayTxBytes
        self.totalBytes = totalBytes
        self.totalRxBytes = totalRxBytes
        self.totalTxBytes = totalTxBytes
        self.totalWifiBytes = totalWifiBytes
        self.totalCellularBytes = totalCellularBytes
        self.dailyHistory = dailyHistory
    }

    /// Backward-compatible decoder that seamlessly migrates legacy v1 traffic-stats.json files.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedDayKey = try c.decodeIfPresent(String.self, forKey: .dayKey) ?? Self.dayKey(for: Date())
        let decodedToday = try c.decodeIfPresent(UInt64.self, forKey: .todayBytes) ?? 0
        let decodedTotal = try c.decodeIfPresent(UInt64.self, forKey: .totalBytes) ?? decodedToday

        let decodedTodayRx = try c.decodeIfPresent(UInt64.self, forKey: .todayRxBytes) ?? decodedToday
        let decodedTodayTx = try c.decodeIfPresent(UInt64.self, forKey: .todayTxBytes) ?? 0
        let decodedTotalRx = try c.decodeIfPresent(UInt64.self, forKey: .totalRxBytes) ?? decodedTotal
        let decodedTotalTx = try c.decodeIfPresent(UInt64.self, forKey: .totalTxBytes) ?? 0
        let decodedWifi = try c.decodeIfPresent(UInt64.self, forKey: .totalWifiBytes) ?? decodedTotal
        let decodedCellular = try c.decodeIfPresent(UInt64.self, forKey: .totalCellularBytes) ?? 0
        var history = try c.decodeIfPresent([DailyTrafficRecord].self, forKey: .dailyHistory) ?? []

        if history.isEmpty && decodedToday > 0 {
            history.append(DailyTrafficRecord(
                dayKey: decodedDayKey,
                rxBytes: decodedTodayRx,
                txBytes: decodedTodayTx,
                wifiBytes: decodedToday,
                cellularBytes: 0
            ))
        }

        self.dayKey = decodedDayKey
        self.todayBytes = decodedToday
        self.todayRxBytes = decodedTodayRx
        self.todayTxBytes = decodedTodayTx
        self.totalBytes = decodedTotal
        self.totalRxBytes = decodedTotalRx
        self.totalTxBytes = decodedTotalTx
        self.totalWifiBytes = decodedWifi
        self.totalCellularBytes = decodedCellular
        self.dailyHistory = history
    }

    private static let gregorianLocalCalendar: Calendar = {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = .autoupdatingCurrent
        return cal
    }()

    static func dayKey(for date: Date) -> String {
        let comps = gregorianLocalCalendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", comps.year ?? 0, comps.month ?? 0, comps.day ?? 0)
    }

    static func date(from dayKey: String) -> Date? {
        let parts = dayKey.split(separator: "-")
        guard parts.count == 3,
              let year = Int(parts[0]),
              let month = Int(parts[1]),
              let day = Int(parts[2]) else { return nil }
        return gregorianLocalCalendar.date(from: DateComponents(year: year, month: month, day: day))
    }

    static func empty(now: Date = Date()) -> Self {
        Self(dayKey: dayKey(for: now), todayBytes: 0, totalBytes: 0)
    }

    func normalized(now: Date = Date()) -> Self {
        let currentKey = Self.dayKey(for: now)
        let needsTrim = dailyHistory.count > Self.maxHistoryDays
        if dayKey == currentKey && !needsTrim { return self }
        var copy = self
        if needsTrim {
            copy.dailyHistory.sort { $0.dayKey < $1.dayKey }
            copy.dailyHistory.removeFirst(copy.dailyHistory.count - Self.maxHistoryDays)
        }
        if copy.dayKey != currentKey {
            copy.dayKey = currentKey
            if let existing = copy.dailyHistory.first(where: { $0.dayKey == currentKey }) {
                copy.todayRxBytes = existing.rxBytes
                copy.todayTxBytes = existing.txBytes
                copy.todayBytes = existing.totalBytes
            } else {
                copy.todayBytes = 0
                copy.todayRxBytes = 0
                copy.todayTxBytes = 0
            }
        }
        return copy
    }

    mutating func add(rxDelta: UInt64, txDelta: UInt64, isCellular: Bool, now: Date = Date()) {
        let currentKey = Self.dayKey(for: now)
        if dayKey != currentKey {
            dayKey = currentKey
            if let existing = dailyHistory.first(where: { $0.dayKey == currentKey }) {
                todayRxBytes = existing.rxBytes
                todayTxBytes = existing.txBytes
                todayBytes = existing.totalBytes
            } else {
                todayBytes = 0
                todayRxBytes = 0
                todayTxBytes = 0
            }
        }
        let deltaTotal = rxDelta.saturatingAdd(txDelta)
        guard deltaTotal > 0 else { return }

        todayRxBytes.saturatingAddAssign(rxDelta)
        todayTxBytes.saturatingAddAssign(txDelta)
        todayBytes.saturatingAddAssign(deltaTotal)

        totalRxBytes.saturatingAddAssign(rxDelta)
        totalTxBytes.saturatingAddAssign(txDelta)
        totalBytes.saturatingAddAssign(deltaTotal)
        if isCellular {
            totalCellularBytes.saturatingAddAssign(deltaTotal)
        } else {
            totalWifiBytes.saturatingAddAssign(deltaTotal)
        }

        if let idx = dailyHistory.firstIndex(where: { $0.dayKey == currentKey }) {
            dailyHistory[idx].rxBytes.saturatingAddAssign(rxDelta)
            dailyHistory[idx].txBytes.saturatingAddAssign(txDelta)
            if isCellular {
                dailyHistory[idx].cellularBytes.saturatingAddAssign(deltaTotal)
            } else {
                dailyHistory[idx].wifiBytes.saturatingAddAssign(deltaTotal)
            }
        } else {
            dailyHistory.append(DailyTrafficRecord(
                dayKey: currentKey,
                rxBytes: rxDelta,
                txBytes: txDelta,
                wifiBytes: isCellular ? 0 : deltaTotal,
                cellularBytes: isCellular ? deltaTotal : 0
            ))
            dailyHistory.sort { $0.dayKey < $1.dayKey }
            if dailyHistory.count > Self.maxHistoryDays {
                dailyHistory.removeFirst(dailyHistory.count - Self.maxHistoryDays)
            }
        }
    }

    mutating func clearToday(now: Date = Date()) {
        self = normalized(now: now)
        let currentKey = Self.dayKey(for: now)
        if let idx = dailyHistory.firstIndex(where: { $0.dayKey == currentKey }) {
            let rec = dailyHistory.remove(at: idx)
            totalRxBytes = totalRxBytes >= rec.rxBytes ? totalRxBytes - rec.rxBytes : 0
            totalTxBytes = totalTxBytes >= rec.txBytes ? totalTxBytes - rec.txBytes : 0
            totalWifiBytes = totalWifiBytes >= rec.wifiBytes ? totalWifiBytes - rec.wifiBytes : 0
            totalCellularBytes = totalCellularBytes >= rec.cellularBytes ? totalCellularBytes - rec.cellularBytes : 0
            totalBytes = totalRxBytes.saturatingAdd(totalTxBytes)
        } else {
            let removedTotal = todayRxBytes.saturatingAdd(todayTxBytes)
            let wifiDeduction = min(totalWifiBytes, removedTotal)
            let cellDeduction = min(totalCellularBytes, removedTotal - wifiDeduction)
            totalWifiBytes -= wifiDeduction
            totalCellularBytes -= cellDeduction
            totalRxBytes = totalRxBytes >= todayRxBytes ? totalRxBytes - todayRxBytes : 0
            totalTxBytes = totalTxBytes >= todayTxBytes ? totalTxBytes - todayTxBytes : 0
            totalBytes = totalRxBytes.saturatingAdd(totalTxBytes)
        }
        dayKey = currentKey
        todayBytes = 0
        todayRxBytes = 0
        todayTxBytes = 0
    }

    mutating func clearCurrentMonth(billingDay: Int, now: Date = Date()) {
        self = normalized(now: now)
        let startKey = Self.billingCycleStartDayKey(billingDay: billingDay, now: now)
        let currentKey = Self.dayKey(for: now)
        var removedRx: UInt64 = 0
        var removedTx: UInt64 = 0
        var removedWifi: UInt64 = 0
        var removedCell: UInt64 = 0
        dailyHistory.removeAll { rec in
            if rec.dayKey >= startKey && rec.dayKey <= currentKey {
                removedRx.saturatingAddAssign(rec.rxBytes)
                removedTx.saturatingAddAssign(rec.txBytes)
                removedWifi.saturatingAddAssign(rec.wifiBytes)
                removedCell.saturatingAddAssign(rec.cellularBytes)
                return true
            }
            return false
        }
        totalRxBytes = totalRxBytes >= removedRx ? totalRxBytes - removedRx : 0
        totalTxBytes = totalTxBytes >= removedTx ? totalTxBytes - removedTx : 0
        totalWifiBytes = totalWifiBytes >= removedWifi ? totalWifiBytes - removedWifi : 0
        totalCellularBytes = totalCellularBytes >= removedCell ? totalCellularBytes - removedCell : 0
        totalBytes = totalRxBytes.saturatingAdd(totalTxBytes)
        dayKey = currentKey
        todayBytes = 0
        todayRxBytes = 0
        todayTxBytes = 0
    }

    static func billingCycleStartDate(billingDay: Int, now: Date = Date()) -> Date {
        let cal = gregorianLocalCalendar
        let clamped = max(1, min(28, billingDay))
        let comps = cal.dateComponents([.year, .month, .day], from: now)
        let year = comps.year ?? 2026
        let month = comps.month ?? 1
        let day = comps.day ?? 1
        if day >= clamped {
            return cal.date(from: DateComponents(year: year, month: month, day: clamped)) ?? now
        }
        let thisMonthStart = cal.date(from: DateComponents(year: year, month: month, day: clamped)) ?? now
        return cal.date(byAdding: .month, value: -1, to: thisMonthStart) ?? now
    }

    static func billingCycleStartDayKey(billingDay: Int, now: Date = Date()) -> String {
        dayKey(for: billingCycleStartDate(billingDay: billingDay, now: now))
    }

    func summary(for period: UserSettings.TrafficDisplayPeriod, billingDay: Int, now: Date = Date()) -> TrafficSummary {
        let current = normalized(now: now)
        let currentKey = Self.dayKey(for: now)

        switch period {
        case .today:
            if let rec = current.dailyHistory.first(where: { $0.dayKey == currentKey }) {
                return TrafficSummary(rxBytes: rec.rxBytes, txBytes: rec.txBytes, wifiBytes: rec.wifiBytes, cellularBytes: rec.cellularBytes)
            }
            return TrafficSummary(rxBytes: current.todayRxBytes, txBytes: current.todayTxBytes, wifiBytes: current.todayBytes, cellularBytes: 0)

        case .week7:
            let cal = Self.gregorianLocalCalendar
            let startDate = cal.date(byAdding: .day, value: -6, to: cal.startOfDay(for: now)) ?? now
            let startKey = Self.dayKey(for: startDate)
            return aggregate(from: startKey, to: currentKey, in: current.dailyHistory)

        case .month:
            let startKey = Self.billingCycleStartDayKey(billingDay: billingDay, now: now)
            return aggregate(from: startKey, to: currentKey, in: current.dailyHistory)

        case .total:
            return TrafficSummary(
                rxBytes: current.totalRxBytes,
                txBytes: current.totalTxBytes,
                wifiBytes: current.totalWifiBytes,
                cellularBytes: current.totalCellularBytes
            )
        }
    }

    /// Returns a continuous daily series for chart rendering (zero-filled for empty days).
    func dailySeries(for period: UserSettings.TrafficDisplayPeriod, billingDay: Int, now: Date = Date()) -> [DailyTrafficRecord] {
        let cal = Self.gregorianLocalCalendar
        let todayStart = cal.startOfDay(for: now)
        let map = Dictionary(dailyHistory.map { ($0.dayKey, $0) }, uniquingKeysWith: { _, latest in latest })

        let dayCount: Int
        let startDate: Date
        switch period {
        case .today, .week7:
            dayCount = 7
            startDate = cal.date(byAdding: .day, value: -(dayCount - 1), to: todayStart) ?? todayStart
        case .month:
            let cycleStart = Self.billingCycleStartDate(billingDay: billingDay, now: now)
            let diff = cal.dateComponents([.day], from: cycleStart, to: todayStart).day ?? 0
            dayCount = max(1, min(31, diff + 1))
            startDate = cal.date(byAdding: .day, value: -(dayCount - 1), to: todayStart) ?? cycleStart
        case .total:
            dayCount = 14
            startDate = cal.date(byAdding: .day, value: -(dayCount - 1), to: todayStart) ?? todayStart
        }

        var series: [DailyTrafficRecord] = []
        series.reserveCapacity(dayCount)
        for offset in 0..<dayCount {
            guard let d = cal.date(byAdding: .day, value: offset, to: startDate) else { continue }
            let key = Self.dayKey(for: d)
            if let existing = map[key] {
                series.append(existing)
            } else {
                series.append(DailyTrafficRecord(dayKey: key, rxBytes: 0, txBytes: 0, wifiBytes: 0, cellularBytes: 0))
            }
        }
        return series
    }

    private func aggregate(from startKey: String, to endKey: String, in history: [DailyTrafficRecord]) -> TrafficSummary {
        var rx: UInt64 = 0
        var tx: UInt64 = 0
        var wifi: UInt64 = 0
        var cell: UInt64 = 0
        for rec in history where rec.dayKey >= startKey && rec.dayKey <= endKey {
            rx.saturatingAddAssign(rec.rxBytes)
            tx.saturatingAddAssign(rec.txBytes)
            wifi.saturatingAddAssign(rec.wifiBytes)
            cell.saturatingAddAssign(rec.cellularBytes)
        }
        return TrafficSummary(rxBytes: rx, txBytes: tx, wifiBytes: wifi, cellularBytes: cell)
    }
}

final class TrafficStatsStore: @unchecked Sendable {
    static let shared = TrafficStatsStore()
    private let lock = NSLock()
    private let filename = "traffic-stats.json"
    private let resetTokenFilename = "traffic-reset.token"
    private let viewerActiveFilename = "traffic-viewer-active.ts"
    private static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]

    private func fileURL(_ name: String) throws -> URL {
        try WARPConfiguration.container().appendingPathComponent(name)
    }

    func load(now: Date = Date()) -> TrafficStats {
        lock.lock()
        defer { lock.unlock() }
        return withCrossProcessLock { loadLocked(now: now) }
    }

    @discardableResult
    private func withCrossProcessLock<T>(timeoutMs: Int = 250, _ body: () -> T) -> T {
        if let lockURL = try? fileURL(".traffic-stats.lock") {
            return CrossProcessFileLock.withRMWLock(at: lockURL, timeoutMs: timeoutMs, body)
        }
        return body()
    }

    private func tryWithCrossProcessLock<T>(timeoutMs: Int = 250, _ body: () -> T) -> T? {
        if let lockURL = try? fileURL(".traffic-stats.lock") {
            return CrossProcessFileLock.tryWithRMWLock(at: lockURL, timeoutMs: timeoutMs, body)
        }
        return body()
    }

    /// P1-7: Atomically checks resetToken and applies incremental extension traffic deltas
    /// inside `.traffic-stats.lock`. Returns `didPersist == false` if the lock timed out so
    /// the caller retains pending deltas for the next flush instead of executing an unprotected RMW.
    func commitExtensionDeltasAtomically(
        expectedResetToken: String?,
        wifiRx: UInt64,
        wifiTx: UInt64,
        cellRx: UInt64,
        cellTx: UInt64,
        now: Date = Date()
    ) -> (stats: TrafficStats?, currentToken: String?, resetDetected: Bool, didPersist: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard let lockURL = try? fileURL(".traffic-stats.lock") else {
            return (nil, expectedResetToken, false, false)
        }
        guard let outcome = CrossProcessFileLock.tryWithRMWLock(at: lockURL, timeoutMs: 250, {
            () -> (TrafficStats?, String?, Bool, Bool) in
            let currentToken = readResetTokenLocked()
            if currentToken != expectedResetToken {
                guard let fresh = loadLockedOrNilOnTransientError(now: now) else {
                    return (nil, expectedResetToken, false, false)
                }
                return (fresh, currentToken, true, true)
            }
            guard var stats = loadLockedOrNilOnTransientError(now: now) else {
                return (nil, currentToken, false, false)
            }
            var changed = false
            if wifiRx > 0 || wifiTx > 0 {
                stats.add(rxDelta: wifiRx, txDelta: wifiTx, isCellular: false, now: now)
                changed = true
            }
            if cellRx > 0 || cellTx > 0 {
                stats.add(rxDelta: cellRx, txDelta: cellTx, isCellular: true, now: now)
                changed = true
            }
            if changed {
                guard saveLocked(stats) else {
                    return (nil, currentToken, false, false)
                }
            }
            return (stats, currentToken, false, true)
        }) else {
            return (nil, expectedResetToken, false, false)
        }
        return outcome
    }

    private func readResetTokenLocked() -> String? {
        guard let url = try? fileURL(resetTokenFilename),
              let raw = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    @discardableResult
    func clearToday(now: Date = Date()) -> TrafficStats {
        lock.lock()
        defer { lock.unlock() }
        return tryWithCrossProcessLock(timeoutMs: 320) {
            guard var stats = loadLockedOrNilOnTransientError(now: now) else {
                return .empty(now: now)
            }
            stats.clearToday(now: now)
            if saveLocked(stats) {
                writeResetTokenLocked()
            }
            return stats
        } ?? loadLocked(now: now)
    }

    @discardableResult
    func clearCurrentMonth(billingDay: Int, now: Date = Date()) -> TrafficStats {
        lock.lock()
        defer { lock.unlock() }
        return tryWithCrossProcessLock(timeoutMs: 320) {
            guard var stats = loadLockedOrNilOnTransientError(now: now) else {
                return .empty(now: now)
            }
            stats.clearCurrentMonth(billingDay: billingDay, now: now)
            if saveLocked(stats) {
                writeResetTokenLocked()
            }
            return stats
        } ?? loadLocked(now: now)
    }

    @discardableResult
    func clearAll(now: Date = Date()) -> TrafficStats {
        lock.lock()
        defer { lock.unlock() }
        return tryWithCrossProcessLock(timeoutMs: 320) {
            let stats = TrafficStats.empty(now: now)
            if saveLocked(stats) {
                writeResetTokenLocked()
            }
            return stats
        } ?? loadLocked(now: now)
    }

    func resetTokenModDate() -> Date? {
        guard let url = try? fileURL(resetTokenFilename),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return attrs[.modificationDate] as? Date
    }

    func readResetToken() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return withCrossProcessLock { readResetTokenLocked() }
    }

    func touchViewerHeartbeat() {
        lock.lock()
        defer { lock.unlock() }
        guard let url = try? fileURL(viewerActiveFilename) else { return }
        let payload = Data(String(Int(Date().timeIntervalSince1970)).utf8)
        try? payload.write(to: url, options: Self.writeOptions)
    }

    func isViewerActive(within seconds: TimeInterval = 6) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let url = try? fileURL(viewerActiveFilename),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let mod = attrs[.modificationDate] as? Date else { return false }
        return Date().timeIntervalSince(mod) <= seconds
    }

    private func writeResetTokenLocked() {
        guard let url = try? fileURL(resetTokenFilename) else { return }
        let token = Data(UUID().uuidString.utf8)
        try? token.write(to: url, options: Self.writeOptions)
    }

    private func loadLocked(now: Date) -> TrafficStats {
        loadLockedOrNilOnTransientError(now: now) ?? .empty(now: now)
    }

    private func loadLockedOrNilOnTransientError(now: Date) -> TrafficStats? {
        guard let url = try? fileURL(filename) else {
            return nil
        }
        guard FileManager.default.fileExists(atPath: url.path) else {
            return .empty(now: now)
        }
        guard let data = try? Data(contentsOf: url) else {
            Diagnostics.record("traffic-stats.json transiently unreadable; preserving existing file", process: "shared")
            return nil
        }
        if let decoded = try? JSONDecoder().decode(TrafficStats.self, from: data) {
            return decoded.normalized(now: now)
        }
        if !data.isEmpty {
            let corruptURL = url.appendingPathExtension("corrupt")
            try? FileManager.default.removeItem(at: corruptURL)
            try? data.write(to: corruptURL, options: Self.writeOptions)
            Diagnostics.record("traffic-stats.json corrupt (\(data.count)B), backed up to .corrupt and reset", process: "shared")
        }
        return .empty(now: now)
    }

    @discardableResult
    private func saveLocked(_ stats: TrafficStats) -> Bool {
        guard let url = try? fileURL(filename),
              let data = try? JSONEncoder().encode(stats) else { return false }
        do {
            try data.write(to: url, options: Self.writeOptions)
            return true
        } catch {
            return false
        }
    }
}
