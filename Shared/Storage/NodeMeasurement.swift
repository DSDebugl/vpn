import Foundation

struct NodeMeasurement: Codable, Equatable, Sendable {
    var latencyMS: Int?
    var exitCountry: String? = nil
    var exitColo: String? = nil
    var exitIP: String? = nil
}

struct NodeMeasurementStore {
    var root: URL?
    private struct Snapshot: Codable {
        let accountFingerprint: String
        let cacheCreatedAt: Date
        let values: [String: NodeMeasurement]
    }
    private func url(_ cache: NodeCache) throws -> URL {
        let root = try root ?? WARPConfiguration.container()
        return root.appendingPathComponent("measurements-\(cache.kind.storageKey())-\(cache.addressFamily.rawValue).json")
    }
    func load(for cache: NodeCache) -> [String: NodeMeasurement] {
        guard let target = try? url(cache) else { return [:] }
        return CrossProcessFileLock.withLock(at: target.appendingPathExtension("lock")) {
            guard let data = try? Data(contentsOf: target),
                  let stored = try? JSONDecoder().decode(Snapshot.self, from: data),
                  stored.accountFingerprint == cache.accountFingerprint, stored.cacheCreatedAt == cache.createdAt else { return [:] }
            let ids = Set(cache.results.map { $0.endpoint.id })
            return stored.values.filter { ids.contains($0.key) }
        }
    }
    func save(_ values: [String: NodeMeasurement], for cache: NodeCache) throws {
        let target = try url(cache)
        let data = try JSONEncoder().encode(Snapshot(accountFingerprint: cache.accountFingerprint, cacheCreatedAt: cache.createdAt, values: values))
        try CrossProcessFileLock.withLock(at: target.appendingPathExtension("lock")) {
            try data.write(to: target, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
}
