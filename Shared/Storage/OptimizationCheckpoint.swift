import Foundation
import Network

/// Contains measurements, never registration credentials. Its age starts with the original scan.
struct OptimizationCheckpoint: Codable, Equatable, Sendable {
    let schema: Int
    let id: UUID
    let kind: WARPProtocol
    let family: IPAddressFamily
    let accountFingerprint: String
    let measurementFingerprint: String
    let startedAt: Date
    let candidates: [WARPEndpoint]
    var cursor = 0
    var pending: [WARPEndpoint] = []
    var completed: [ProbeResult] = []
    var progress: PreparationProgress
    var userInitiated: Bool?
    var didResetCursorForSupplement: Bool?

    init(account: WARPAccount, settings: UserSettings, candidates: [WARPEndpoint], now: Date = Date(), userInitiated: Bool = false) {
        schema = 2; id = UUID(); kind = account.kind; family = settings.addressFamily
        accountFingerprint = account.fingerprint; measurementFingerprint = settings.measurementFingerprint
        startedAt = now; self.candidates = candidates
        self.userInitiated = userInitiated
        progress = .init(stage: .candidates, fraction: 0.36, title: "生成候选端点",
            detail: "已汇总 \(candidates.count) 个 \(family.label) 端点，准备分批检查")
    }

    func isValid(account: WARPAccount, settings: UserSettings, now: Date) -> Bool {
        guard schema == 2, account.isRegistered, account.kind == kind, settings.tunnelProtocol == kind,
              family == settings.addressFamily, account.fingerprint == accountFingerprint,
              settings.measurementFingerprint == measurementFingerprint,
              (settings.cacheNeverExpires || now >= startedAt && now < settings.cacheExpiry(from: startedAt)),
              !candidates.isEmpty, candidates.count <= settings.strength.candidates,
              Set(candidates.map(\.id)).count == candidates.count,
              candidates.allSatisfy({ EndpointCatalog.allowed($0, kind: kind, family: family) }),
              progress.fraction.isFinite, (0...1).contains(progress.fraction) else { return false }
        guard (0...candidates.count).contains(cursor) else { return false }
        let allowedPool = (didResetCursorForSupplement ?? false) ? candidates[...] : candidates.prefix(cursor)
        let screened = Dictionary(allowedPool.map { ($0.id, $0) }, uniquingKeysWith: { _, latest in latest })
        let all = completed.map(\.endpoint) + pending
        return Set(all.map(\.id)).count == all.count && all.allSatisfy { screened[$0.id] == $0 }
            && completed.count <= settings.strength.desiredResults
            && completed.allSatisfy { $0.qualifies(settings: settings) }
    }
}

protocol OptimizationCheckpointStoring: Sendable {
    func load(_ kind: WARPProtocol, family: IPAddressFamily) throws -> OptimizationCheckpoint?
    func save(_ checkpoint: OptimizationCheckpoint) throws
    func remove(_ kind: WARPProtocol, family: IPAddressFamily) throws
    func load(for settings: UserSettings) throws -> OptimizationCheckpoint?
    func remove(for settings: UserSettings) throws
}

extension OptimizationCheckpointStoring {
    func load(for settings: UserSettings) throws -> OptimizationCheckpoint? {
        try load(settings.tunnelProtocol, family: settings.addressFamily)
    }
    func remove(for settings: UserSettings) throws {
        try remove(settings.tunnelProtocol, family: settings.addressFamily)
    }
}

struct OptimizationCheckpointStore: OptimizationCheckpointStoring {
    var root: URL?
    private func url(_ kind: WARPProtocol, family: IPAddressFamily) throws -> URL {
        let directory = try root ?? WARPConfiguration.container().appendingPathComponent("optimization-checkpoints")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        return directory.appendingPathComponent("\(kind.storageKey())-\(family.rawValue).json")
    }
    func load(_ kind: WARPProtocol, family: IPAddressFamily) throws -> OptimizationCheckpoint? {
        try load(at: url(kind, family: family))
    }
    private func load(at path: URL) throws -> OptimizationCheckpoint? {
        guard FileManager.default.fileExists(atPath: path.path), let data = try? Data(contentsOf: path) else { return nil }
        return try? JSONDecoder().decode(OptimizationCheckpoint.self, from: data)
    }
    func save(_ checkpoint: OptimizationCheckpoint) throws {
        try JSONEncoder().encode(checkpoint).write(to: url(checkpoint.kind, family: checkpoint.family),
            options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
    func remove(_ kind: WARPProtocol, family: IPAddressFamily) throws {
        try remove(at: url(kind, family: family))
    }
    private func remove(at path: URL) throws {
        if FileManager.default.fileExists(atPath: path.path) { try FileManager.default.removeItem(at: path) }
    }
}

enum EndpointCatalog {
    static let wireguardNetworks = ["8.6.112", "8.34.70", "8.34.146", "8.35.211", "8.39.125", "8.39.204",
        "8.39.214", "8.47.69", "162.159.192", "162.159.193", "162.159.195", "162.159.197", "162.159.198", "162.159.199",
        "188.114.96", "188.114.97", "188.114.98", "188.114.99"]
    static let wgPorts = [2408, 854, 880, 500, 1701, 859, 4500, 864]

    static func allowed(_ endpoint: WARPEndpoint, kind: WARPProtocol, family: IPAddressFamily) -> Bool {
        guard endpoint.kind == kind, endpoint.family == family, endpoint.isValid else { return false }
        guard wgPorts.contains(endpoint.port) else { return false }
        if family == .ipv6 {
            guard let bytes = IPv6Address(endpoint.host)?.rawValue else { return false }
            return bytes.prefix(4).elementsEqual([0x26, 0x06, 0x47, 0x00])
        }
        let octets = endpoint.host.split(separator: ".")
        return octets.count == 4 && (0...255).contains(Int(octets[3]) ?? -1)
            && wireguardNetworks.contains(octets.prefix(3).joined(separator: "."))
    }

    static func candidates(account: WARPAccount, history: [WARPEndpoint] = [], family: IPAddressFamily = .ipv4,
                           strength: UserSettings.Strength = .medium, limit: Int? = nil, preferred: [WARPEndpoint] = []) -> [WARPEndpoint] {
        let kind = account.kind
        let cap = min(max(0, limit ?? strength.candidates), UserSettings.Strength.high.candidates)
        var result: [WARPEndpoint] = []
        var seen = Set<String>()
        func add(_ node: WARPEndpoint) {
            if result.count < cap, allowed(node, kind: kind, family: family), seen.insert(node.id).inserted { result.append(node) }
        }
        func add(_ host: String, _ port: Int) { add(WARPEndpoint(host: host, port: port, kind: kind)) }
        for node in history {
            if result.count >= strength.historyHints { break }
            add(node)
        }
        for node in preferred { add(node) }
        if family == .ipv6 {
            for node in account.endpoints { add(node) }
            let prefixes = ["2606:4700:d0", "2606:4700:d1"]
            for port in wgPorts {
                for prefix in prefixes {
                    for suffix in ["a29f:c001", "1"] { add("\(prefix)::\(suffix)", port) }
                }
            }
            for i in 0..<cap where result.count < cap {
                let suffix = (0..<4).map { _ in String(UInt16.random(in: 1 ... .max), radix: 16) }.joined(separator: ":")
                add("\(prefixes[i % 2]):0:\(suffix)", wgPorts[i % wgPorts.count])
            }
        } else {
            for node in account.endpoints { add(node) }
            let seeds = kind == .wg ? ["8.39.214.93:854", "8.39.214.182:854", "8.39.214.178:859", "8.39.125.29:854"]
                                     : ["8.35.211.66:880", "8.35.211.128:854", "8.35.211.113:854", "8.35.211.25:859"]
            let prefixes = wireguardNetworks.shuffled()
            let offset = Int.random(in: wgPorts.indices)
            for i in 0..<(2 * cap) where result.count < cap {
                if i < seeds.count, let node = WARPEndpoint.parse(seeds[i], kind: kind) { add(node) }
                if i == seeds.count { add("162.159.192.1", 2408) }
                let subnet = i % prefixes.count
                add("\(prefixes[subnet]).\(Int.random(in: 1...254))", wgPorts[(offset + subnet + i / prefixes.count) % wgPorts.count])
            }
        }
        return result
    }
}
