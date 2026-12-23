import Foundation

struct NodeCache: Codable, Equatable, Sendable {
    static let lifetime: TimeInterval = 6 * 60 * 60
    static let historyLifetime: TimeInterval = 7 * UserSettings.secondsPerDay
    let schema: Int
    let kind: WARPProtocol
    let accountFingerprint: String
    let createdAt: Date
    let expiresAt: Date
    let results: [ProbeResult]
    private var oldestRetainedMeasurement: Date?
    private var family: IPAddressFamily?
    private var measurementFingerprint: String?
    private var sampleCount: Int?
    private var strength: UserSettings.Strength?
    private var qualityProfile: ProbeQualityProfile?
    var addressFamily: IPAddressFamily { family ?? .ipv4 }
    private var measuredStrength: UserSettings.Strength? { UserSettings.Strength.allCases.first { $0.rounds == sampleCount } }

    init(account: WARPAccount, results: [ProbeResult], now: Date, family: IPAddressFamily = .ipv4, settings: UserSettings? = nil, previous: NodeCache? = nil) throws {
        var dedupSeen = Set<String>()
        let usable = results.filter { result in
            result.endpoint.kind == account.kind && result.endpoint.family == family && result.endpoint.isValid && result.median != nil
                && (settings.map { result.qualifies(settings: $0) } ?? (result.samples.count == 3))
        }.sorted(by: ProbeResult.isBetter)
        .filter { dedupSeen.insert($0.endpoint.id).inserted }
        guard account.isRegistered, !usable.isEmpty else { throw WARPError.message("没有通过完整验证的节点，未更新缓存。") }
        schema = settings == nil ? 1 : 5
        kind = account.kind; accountFingerprint = account.fingerprint
        self.results = ProbeResult.selectDiverseTop(
            usable,
            limit: settings?.strength.cacheSize ?? usable.count,
            preference: settings?.popPreference ?? .asia,
            excludedPoPs: settings?.excludedPoPCodes ?? []
        )
        if let previous, previous.accountFingerprint == account.fingerprint {
            oldestRetainedMeasurement = self.results.filter { previous.results.contains($0) }.map(\.testedAt).min().map { min($0, now) }
        }
        createdAt = now
        expiresAt = settings?.cacheExpiry(from: oldestRetainedMeasurement ?? now) ?? now.addingTimeInterval(Self.lifetime)
        self.family = family; qualityProfile = nil
        measurementFingerprint = settings?.measurementFingerprint; sampleCount = settings?.strength.minimumRounds; strength = settings?.strength
    }

    static func isRecentHistory(_ result: ProbeResult, now: Date) -> Bool {
        let age = now.timeIntervalSince(result.testedAt)
        return age >= 0 && age < historyLifetime
    }

    fileprivate var optimizationStrength: UserSettings.Strength? {
        if let strength { return strength }
        if schema == 5 { return UserSettings.Strength.allCases.first { $0.minimumRounds == sampleCount } }
        return qualityProfile?.strength ?? measuredStrength
    }

    func expiry(settings: UserSettings) -> Date { settings.cacheExpiry(from: oldestRetainedMeasurement ?? createdAt) }

    private var hasValidRecordedExpiry: Bool {
        if expiresAt == .distantFuture { return true }
        let duration = expiresAt.timeIntervalSince(oldestRetainedMeasurement ?? createdAt)
        if abs(duration - 6 * 3600) < 1.0 || abs(duration - 12 * 3600) < 1.0 { return true }
        let days = duration / UserSettings.secondsPerDay
        return days >= 0.9999 && days <= Double(UserSettings.validCacheDays.upperBound) + 1e-4 && abs(days.rounded() - days) < 1e-4
    }

    func canExport(for account: WARPAccount, family: IPAddressFamily) -> Bool {
        guard [3, 4, 5].contains(schema), account.isRegistered, account.kind == kind, account.fingerprint == accountFingerprint,
              addressFamily == family, !results.isEmpty,
              Set(results.map { $0.endpoint.id }).count == results.count else { return false }
        return results.allSatisfy { result in
            guard result.endpoint.kind == kind, result.endpoint.family == family, result.endpoint.isValid else { return false }
            if schema == 5 { return result.qualityVersion == 4 && result.samples.count == sampleCount && result.passedTraceVerification }
            if schema == 4 { return qualityProfile.map { result.qualifies($0) } == true }
            return result.qualityVersion == 2 && measuredStrength.map { result.qualifies($0) } == true
        }
    }

    func isValid(for account: WARPAccount, now: Date, family: IPAddressFamily = .ipv4, settings: UserSettings? = nil) -> Bool {
        var configuration = (settings ?? UserSettings()).forProtocol(kind); configuration.addressFamily = family
        guard account.isRegistered, account.kind == kind, account.fingerprint == accountFingerprint, addressFamily == family else { return false }
        if settings == nil && schema == 1 {
            return expiresAt.timeIntervalSince(createdAt) == Self.lifetime && now >= createdAt && now < expiresAt
                && !results.isEmpty && results.allSatisfy { $0.endpoint.kind == kind && $0.endpoint.family == family && $0.endpoint.isValid && $0.samples.count == 3 && $0.median != nil }
        }
        guard canExport(for: account, family: family), hasValidRecordedExpiry else { return false }
        if configuration.cacheNeverExpires { return true }
        guard schema == 5,
              measurementFingerprint == configuration.measurementFingerprint,
              sampleCount == configuration.strength.minimumRounds else { return false }
        return now >= createdAt && now < expiry(settings: configuration)
    }
}

protocol NodeCacheStoring: Sendable {
    func load(_ kind: WARPProtocol) throws -> NodeCache?
    func load(_ kind: WARPProtocol, family: IPAddressFamily) throws -> NodeCache?
    func save(_ cache: NodeCache) throws
}

extension NodeCacheStoring {
    func load(_ kind: WARPProtocol, family: IPAddressFamily) throws -> NodeCache? {
        let cache = try load(kind)
        return cache?.addressFamily == family ? cache : nil
    }
    func load(for settings: UserSettings) throws -> NodeCache? {
        try load(settings.tunnelProtocol, family: settings.addressFamily)
    }
}

struct NodeCacheStore: NodeCacheStoring {
    var root: URL?
    private func directory() throws -> URL {
        try root ?? WARPConfiguration.container().appendingPathComponent("node-cache")
    }

    private func url(_ kind: WARPProtocol, family: IPAddressFamily) throws -> URL {
        let directory = try directory()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        return directory.appendingPathComponent("\(kind.storageKey())\(family == .ipv6 ? "-ipv6" : "").json")
    }
    func load(_ kind: WARPProtocol) throws -> NodeCache? {
        try load(kind, family: .ipv4)
    }
    func load(_ kind: WARPProtocol, family: IPAddressFamily) throws -> NodeCache? {
        let path = try url(kind, family: family)
        guard FileManager.default.fileExists(atPath: path.path) else { return nil }
        guard let data = try? Data(contentsOf: path), let cache = try? JSONDecoder().decode(NodeCache.self, from: data),
              cache.kind == kind, cache.addressFamily == family else { return nil }
        return cache
    }
    func save(_ cache: NodeCache) throws {
        try write(cache)
        guard cache.schema == 5, let strength = cache.optimizationStrength else { return }
        do { try historyStore(strength: strength).write(cache) }
        catch { Diagnostics.record("could not save node optimization history: \(error.localizedDescription)", process: "app") }
        pruneExpiredHistoryFiles()
    }

    private func pruneExpiredHistoryFiles(maxAge: TimeInterval = 7 * 24 * 3600) {
        guard let historyRoot = try? directory().appendingPathComponent("history") else { return }
        let fm = FileManager.default
        guard let tiers = try? fm.contentsOfDirectory(at: historyRoot, includingPropertiesForKeys: nil) else { return }
        let cutoff = Date().addingTimeInterval(-maxAge)
        for tierDir in tiers {
            guard let files = try? fm.contentsOfDirectory(at: tierDir, includingPropertiesForKeys: [.contentModificationDateKey]) else { continue }
            for file in files where file.pathExtension == "json" {
                if let modDate = (try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate),
                   modDate < cutoff {
                    try? fm.removeItem(at: file)
                }
            }
        }
    }

    private func flockURL() throws -> URL {
        try directory().appendingPathComponent(".node-cache.lock")
    }

    private func write(_ cache: NodeCache) throws {
        let target = try url(cache.kind, family: cache.addressFamily)
        let encoded = try JSONEncoder().encode(cache)
        var writeError: Error?
        if let lurl = try? flockURL() {
            CrossProcessFileLock.withLock(at: lurl) {
                do {
                    try encoded.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                } catch {
                    writeError = error
                }
            }
        } else {
            try encoded.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        if let writeError { throw writeError }
    }

    private func historyStore(strength: UserSettings.Strength) throws -> Self {
        NodeCacheStore(root: try directory().appendingPathComponent("history").appendingPathComponent(strength.rawValue))
    }

    func optimizationHints(for account: WARPAccount, family: IPAddressFamily, strength: UserSettings.Strength,
                           previous: NodeCache?, now: Date = Date()) -> [WARPEndpoint] {
        let tiers = [strength] + UserSettings.Strength.allCases.filter { $0 != strength }
        var seen = Set<String>()
        var hints: [WARPEndpoint] = []
        for tier in tiers {
            let archived = try? historyStore(strength: tier).load(account.kind, family: family)
            var snapshots = [archived].compactMap { $0 }
            if let previous, previous.optimizationStrength == tier || (tier == strength && previous.optimizationStrength == nil) {
                snapshots.insert(previous, at: 0)
            }
            for snapshot in snapshots where snapshot.canExport(for: account, family: family) {
                for result in snapshot.results where NodeCache.isRecentHistory(result, now: now) {
                    if seen.insert(result.endpoint.id).inserted { hints.append(result.endpoint) }
                }
            }
        }
        return hints
    }
}
