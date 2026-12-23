import Foundation
import Network

/// Persist the requirements used for a measurement, including intentionally skipped downloads.
struct ProbeQualityProfile: Codable, Equatable, Sendable {
    let strength: UserSettings.Strength
    let downloadEnabled: Bool
    let minimumMbps: Double
    var isValid: Bool { minimumMbps.isFinite && (downloadEnabled ? (0.1...1000).contains(minimumMbps) : minimumMbps == 0) }
}

struct ProbeResult: Codable, Equatable, Sendable {
    let endpoint: WARPEndpoint
    let samples: [Int32]
    let testedAt: Date
    var downloadMbps: [Double]? = nil
    var googleSuccesses: Int? = nil
    var qualityVersion: Int? = nil
    var qualityProfile: ProbeQualityProfile? = nil
    var exitCountry: String? = nil
    var exitColo: String? = nil
    var exitIP: String? = nil
    static let minimumMbps = 3.0
    var speedMbps: Double? {
        guard let values = downloadMbps, !values.isEmpty else { return nil }
        return values.min()
    }
    var jitter: Int32 {
        let window = samples.enumerated().filter { $0.offset >= qualityWindowStart }
        let groups = [window.filter { $0.offset % 2 == 0 && $0.element > 0 }.map(\.element),
                      window.filter { $0.offset % 2 == 1 && $0.element > 0 }.map(\.element)]
        return groups.map { ($0.max() ?? 0) - ($0.min() ?? 0) }.max() ?? 0
    }
    func passesStability(_ strength: UserSettings.Strength) -> Bool {
        if qualityVersion == 3, let qualityProfile, qualityProfile.strength == strength { return passesStability(qualityProfile) }
        guard qualityVersion == 2, samples.count == strength.rounds, successes.count >= strength.requiredSuccesses,
              (googleSuccesses ?? 0) >= max(1, strength.rounds / 2 - 1), let median, median <= 1500,
              Double(jitter) <= max(200, Double(median) * strength.jitterFactor) else { return false }
        return true
    }
    func qualifies(_ strength: UserSettings.Strength) -> Bool {
        if qualityVersion == 3, let qualityProfile, qualityProfile.strength == strength { return qualifies(qualityProfile) }
        guard passesStability(strength),
              let speeds = downloadMbps, speeds.count == strength.downloadRounds,
              speeds.allSatisfy({ $0.isFinite && $0 >= Self.minimumMbps }),
              let minimum = speeds.min(), let maximum = speeds.max(), minimum / maximum >= strength.speedConsistency else { return false }
        return true
    }
    func passesStability(_ profile: ProbeQualityProfile) -> Bool {
        let window = Array(samples.suffix(profile.strength.minimumRounds))
        return qualityVersion == 3 && qualityProfile == profile && profile.isValid
            && samples.count <= profile.strength.maximumRounds && window.count == profile.strength.minimumRounds
            && samples.allSatisfy { $0 > 0 || $0 == -1 } && window.allSatisfy { $0 > 0 }
            && googleSuccesses == samples.enumerated().filter { $0.offset % 2 == 1 && $0.element > 0 }.count
            && median.map { $0 <= 1500 && Double(jitter) <= max(200, Double($0) * profile.strength.jitterFactor) } == true
    }
    func qualifies(_ profile: ProbeQualityProfile) -> Bool {
        guard passesStability(profile), let speeds = downloadMbps else { return false }
        return profile.downloadEnabled ? speeds.count == 1 && speeds.allSatisfy { $0.isFinite && $0 >= profile.minimumMbps } : speeds.isEmpty
    }
    func qualifies(settings: UserSettings) -> Bool {
        qualityVersion == 4 && samples.count == settings.strength.minimumRounds && passedTraceVerification
    }
    var passedTraceVerification: Bool {
        (2...5).contains(samples.count) && samples.allSatisfy { $0 == -1 || (1...120_000).contains($0) }
            && successes.count >= 2 && (samples.last ?? -1) > 0
    }
    private var jitterBand: Int {
        let values = successes.sorted().map(Double.init)
        func median(_ v: [Double]) -> Double { (v[(v.count - 1) / 2] + v[v.count / 2]) / 2 }
        guard values.count >= 2 else { return .max }
        let center = median(values)
        return Int(median(values.map { abs($0 - center) }.sorted()) / 25)
    }
    private var p90: Int32 {
        let values = successes.sorted()
        return values.isEmpty ? .max : values[(9 * values.count + 9) / 10 - 1]
    }
    private var mean: Int32 {
        let ok = successes
        guard !ok.isEmpty else { return .max }
        let rounded = (Double(ok.reduce(Int64(0)) { $0 + Int64($1) }) / Double(ok.count)).rounded()
        guard rounded.isFinite else { return .max }
        let clamped = min(Double(Int32.max), max(Double(Int32.min), rounded))
        return Int32(clamping: Int64(clamped))
    }
    private var qualityWindowStart: Int { qualityVersion == 3 ? max(0, samples.count - (qualityProfile?.strength.minimumRounds ?? samples.count)) : 0 }
    var successes: [Int32] { samples.filter { $0 > 0 } }
    var median: Int32? {
        let values = samples.dropFirst(qualityWindowStart).filter { $0 > 0 }.sorted()
        guard !values.isEmpty else { return nil }
        if qualityVersion == 4 {
            let middle = Int64(values[(values.count - 1) / 2]) + Int64(values[values.count / 2])
            return Int32((middle + 1) / 2)
        }
        return values[values.count / 2]
    }
    var localizedLabel: LocalizedText {
        let latency: LocalizedText = median.map { "\($0) ms · \(successes.count)/\(samples.count)" } ?? "无法连通"
        if qualityProfile?.downloadEnabled == false { return "\(latency) · 未测下载" }
        if let speedMbps { return "\(latency) · \(String(format: "%.1f", speedMbps)) Mbps" }
        return latency
    }
    var label: String { localizedLabel.source }

    /// Asian nearby Cloudflare PoP IATA codes receiving a -15 ms preference bonus.
    static let asianPreferredPoPs: Set<String> = ["HKG", "NRT", "SIN", "TPE", "KIX", "ICN"]
    /// North American Cloudflare PoP IATA codes.
    static let northAmericaPreferredPoPs: Set<String> = ["LAX", "SJC", "SEA", "DFW", "ORD", "IAD", "EWR", "YYZ"]
    /// European Cloudflare PoP IATA codes receiving a +80 ms detour penalty under Asia-first preference.
    static let europePenaltyPoPs: Set<String> = ["AMS", "FRA", "LHR", "CDG", "MAD", "WAW", "ARN", "ZRH"]

    var normalizedColo: String? {
        guard let raw = exitColo?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(), !raw.isEmpty else {
            return nil
        }
        return raw
    }

    var popGeoPenaltyMs: Double {
        popGeoPenaltyMs(preference: .asia)
    }

    func popGeoPenaltyMs(preference: UserSettings.PoPPreference) -> Double {
        guard let colo = normalizedColo else { return 0.0 }
        switch preference {
        case .asia:
            if Self.asianPreferredPoPs.contains(colo) { return -15.0 }
            if Self.europePenaltyPoPs.contains(colo) { return 80.0 }
            return 0.0
        case .northAmerica:
            if Self.northAmericaPreferredPoPs.contains(colo) { return -15.0 }
            if Self.europePenaltyPoPs.contains(colo) || Self.asianPreferredPoPs.contains(colo) { return 60.0 }
            return 0.0
        case .europe:
            if Self.europePenaltyPoPs.contains(colo) { return -15.0 }
            if Self.asianPreferredPoPs.contains(colo) || Self.northAmericaPreferredPoPs.contains(colo) { return 60.0 }
            return 0.0
        case .latencyOnly:
            return 0.0
        }
    }

    func isExcluded(by excludedPoPs: Set<String>) -> Bool {
        guard !excludedPoPs.isEmpty, let colo = normalizedColo else { return false }
        return excludedPoPs.contains(colo)
    }

    var p95Ms: Int32 {
        let values = successes.sorted()
        guard !values.isEmpty else { return .max }
        let idx = min(values.count - 1, max(0, Int(ceil(Double(values.count) * 0.95)) - 1))
        return values[idx]
    }

    var lossRate: Double {
        guard !samples.isEmpty else { return 1.0 }
        return Double(samples.count - successes.count) / Double(samples.count)
    }

    /// M3 3-round composite quality score (lower is better):
    /// `0.50 * RTT_p50 + 0.30 * Jitter_(p95 - p50) + 0.20 * (LossRate * 1000) + PoPGeoPenalty`
    var compositeScoreMs: Double {
        compositeScoreMs(preference: .asia)
    }

    func compositeScoreMs(preference: UserSettings.PoPPreference) -> Double {
        guard let p50 = median else { return Double.greatestFiniteMagnitude }
        let jitterSpread = Double(max(0, Int(p95Ms) - Int(p50)))
        return 0.50 * Double(p50)
            + 0.30 * jitterSpread
            + 0.20 * (lossRate * 1000.0)
            + popGeoPenaltyMs(preference: preference)
    }

    var isDetourPoP: Bool {
        guard let colo = normalizedColo else { return false }
        return Self.europePenaltyPoPs.contains(colo)
    }

    var isNearbyPoP: Bool {
        guard let colo = normalizedColo else { return false }
        return Self.asianPreferredPoPs.contains(colo)
    }

    private func quantizedCompositeScore(preference: UserSettings.PoPPreference) -> Int64 {
        let score = compositeScoreMs(preference: preference)
        guard score.isFinite else { return Int64.max }
        let scaled = (score * 1000.0).rounded()
        guard scaled.isFinite, scaled < Double(Int64.max), scaled > Double(Int64.min) else {
            return scaled >= 0 ? Int64.max : Int64.min
        }
        return Int64(scaled)
    }

    private func geoPenaltyOffsetMs(preference: UserSettings.PoPPreference) -> Int64 {
        Int64(popGeoPenaltyMs(preference: preference).rounded())
    }

    static func isBetter(_ lhs: ProbeResult, _ rhs: ProbeResult) -> Bool {
        isBetter(lhs, rhs, preference: .asia, excludedPoPs: [])
    }

    /// Strict weak ordering with configurable PoP region preference and soft-exclusion.
    /// Soft-excluded PoPs always rank after non-excluded reachable PoPs while remaining available as fallback.
    static func isBetter(
        _ lhs: ProbeResult,
        _ rhs: ProbeResult,
        preference: UserSettings.PoPPreference,
        excludedPoPs: Set<String>
    ) -> Bool {
        let lhsReachable = lhs.median != nil
        let rhsReachable = rhs.median != nil
        if lhsReachable != rhsReachable { return lhsReachable }

        // Soft exclusion: non-excluded PoPs strictly precede excluded PoPs, never dropping to 0 nodes.
        if !excludedPoPs.isEmpty {
            let lhsExcluded = lhs.isExcluded(by: excludedPoPs)
            let rhsExcluded = rhs.isExcluded(by: excludedPoPs)
            if lhsExcluded != rhsExcluded { return !lhsExcluded }
        }

        // Exact rational comparison of Laplace-smoothed reliability: (successes + 1) / (samples + 2).
        let leftRel = Int64(lhs.successes.count + 1) * Int64(rhs.samples.count + 2)
        let rightRel = Int64(rhs.successes.count + 1) * Int64(lhs.samples.count + 2)
        if leftRel != rightRel { return leftRel > rightRel }

        let lhsGeo = lhs.geoPenaltyOffsetMs(preference: preference)
        let rhsGeo = rhs.geoPenaltyOffsetMs(preference: preference)
        let leftBand = lhs.median.map { max(Int64(0), Int64($0) + lhsGeo) / 100 } ?? Int64.max
        let rightBand = rhs.median.map { max(Int64(0), Int64($0) + rhsGeo) / 100 } ?? Int64.max
        if leftBand != rightBand { return leftBand < rightBand }

        if lhs.jitterBand != rhs.jitterBand { return lhs.jitterBand < rhs.jitterBand }

        let lhsP90 = lhs.p90 == .max ? Int64.max : Int64(lhs.p90) + lhsGeo
        let rhsP90 = rhs.p90 == .max ? Int64.max : Int64(rhs.p90) + rhsGeo
        if lhsP90 != rhsP90 { return lhsP90 < rhsP90 }

        let lhsQuant = lhs.quantizedCompositeScore(preference: preference)
        let rhsQuant = rhs.quantizedCompositeScore(preference: preference)
        if lhsQuant != rhsQuant { return lhsQuant < rhsQuant }

        let lhsMean = lhs.mean == .max ? Int64.max : Int64(lhs.mean) + lhsGeo
        let rhsMean = rhs.mean == .max ? Int64.max : Int64(rhs.mean) + rhsGeo
        if lhsMean != rhsMean { return lhsMean < rhsMean }

        return lhs.endpoint.id < rhs.endpoint.id
    }
    static func fastest(_ results: [ProbeResult]) -> WARPEndpoint? {
        let reachable = results.filter { $0.median != nil }
        if reachable.contains(where: { $0.normalizedColo != nil }) {
            return reachable.min { isBetter($0, $1) }?.endpoint
        }
        return reachable.min {
            if $0.median != $1.median { return ($0.median ?? .max) < ($1.median ?? .max) }
            return isBetter($0, $1)
        }?.endpoint
    }

    /// Selects up to `limit` top results with 3-pass subnet/host diversity so cached failover
    /// slots span distinct `/24` (IPv4) or `/48` (IPv6) networks instead of clustering on one subnet:
    /// 1. Pass 1: unique host AND unique subnet (at most 1 best node per `/24` or `/48`).
    /// 2. Pass 2: unique host backfill (allows a second IP in the same subnet before reusing a host).
    /// 3. Pass 3: score-order backfill (never leaves a slot empty when fewer subnets pass).
    /// Final winners are re-sorted by `isBetter` so slot #1 is always the globally best node.
    static func selectDiverseTop(
        _ results: [ProbeResult],
        limit: Int,
        preference: UserSettings.PoPPreference = .asia,
        excludedPoPs: [String] = []
    ) -> [ProbeResult] {
        guard limit > 0, !results.isEmpty else { return [] }
        let excludedSet = Set(UserSettings.PoPCatalog.sanitizeExcludedPoPs(excludedPoPs))
        let compare: (ProbeResult, ProbeResult) -> Bool = { lhs, rhs in
            isBetter(lhs, rhs, preference: preference, excludedPoPs: excludedSet)
        }
        let sorted = results.sorted(by: compare)
        if sorted.count <= 1 { return Array(sorted.prefix(limit)) }

        var chosen: [ProbeResult] = []
        chosen.reserveCapacity(min(limit, sorted.count))
        var chosenIDs = Set<String>()
        var usedHosts = Set<String>()
        var usedSubnets = Set<String>()

        // Pass 1: strict host + subnet diversity
        for item in sorted {
            guard chosen.count < limit else { break }
            let host = item.endpoint.host
            let subnet = item.endpoint.subnetDiversityKey
            guard !chosenIDs.contains(item.endpoint.id), !usedHosts.contains(host), !usedSubnets.contains(subnet) else { continue }
            chosen.append(item)
            chosenIDs.insert(item.endpoint.id)
            usedHosts.insert(host)
            usedSubnets.insert(subnet)
        }

        // Pass 2: unique host backfill
        if chosen.count < limit {
            for item in sorted {
                guard chosen.count < limit else { break }
                let host = item.endpoint.host
                guard !chosenIDs.contains(item.endpoint.id), !usedHosts.contains(host) else { continue }
                chosen.append(item)
                chosenIDs.insert(item.endpoint.id)
                usedHosts.insert(host)
            }
        }

        // Pass 3: pure score backfill
        if chosen.count < limit {
            for item in sorted {
                guard chosen.count < limit else { break }
                guard !chosenIDs.contains(item.endpoint.id) else { continue }
                chosen.append(item)
                chosenIDs.insert(item.endpoint.id)
            }
        }

        return chosen.sorted(by: compare)
    }
}

extension WARPEndpoint {
    /// Coarse subnet bucket used to diversify cached failover nodes: `/24` for IPv4, `/48` for IPv6.
    /// Uses binary IP parsing so compressed IPv6 notations (`::`, leading zeros, uppercase) normalize identically.
    var subnetDiversityKey: String {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if family == .ipv6 {
            if let raw = IPv6Address(trimmed)?.rawValue, raw.count == 16 {
                let b = Array(raw.prefix(6))
                return String(format: "%02x%02x:%02x%02x:%02x%02x", b[0], b[1], b[2], b[3], b[4], b[5])
            }
            return trimmed.lowercased()
        }
        if let raw = IPv4Address(trimmed)?.rawValue, raw.count == 4 {
            let b = Array(raw.prefix(3))
            return "\(b[0]).\(b[1]).\(b[2])"
        }
        let octets = trimmed.split(separator: ".")
        if octets.count == 4 {
            return octets.prefix(3).joined(separator: ".")
        }
        return trimmed
    }

    /// Reorders pre-sorted screening winners so distinct `/24` (IPv4) / `/48` (IPv6) subnets
    /// are verified first before early-stopping at `targetCount`, while preserving all candidates.
    static func prioritizeSubnetDiversity(_ endpoints: [WARPEndpoint]) -> [WARPEndpoint] {
        guard endpoints.count > 1 else { return endpoints }
        var primary: [WARPEndpoint] = []
        var secondaryHost: [WARPEndpoint] = []
        var remainder: [WARPEndpoint] = []
        primary.reserveCapacity(endpoints.count)

        var seenIDs = Set<String>()
        var usedHosts = Set<String>()
        var usedSubnets = Set<String>()

        for ep in endpoints {
            guard seenIDs.insert(ep.id).inserted else { continue }
            let subnet = ep.subnetDiversityKey
            if !usedHosts.contains(ep.host) && !usedSubnets.contains(subnet) {
                primary.append(ep)
                usedHosts.insert(ep.host)
                usedSubnets.insert(subnet)
            } else if !usedHosts.contains(ep.host) {
                secondaryHost.append(ep)
                usedHosts.insert(ep.host)
            } else {
                remainder.append(ep)
            }
        }
        return primary + secondaryHost + remainder
    }
}
