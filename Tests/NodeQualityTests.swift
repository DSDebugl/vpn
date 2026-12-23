import Foundation
import XCTest
@testable import DSVPN

final class NodeQualityTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_790_000_000)
    private func result(samples: [Int32] = [100, 110, 100, 110, 105], speeds: [Double] = [12, 11], google: Int = 2, node: Int = 0) -> ProbeResult {
        ProbeResult(endpoint: WARPEndpoint.fixtures(for: .wg)[node], samples: samples, testedAt: now,
            downloadMbps: speeds, googleSuccesses: google, qualityVersion: 2)
    }
    private func account() -> WARPAccount {
        var value = WARPAccount.make(kind: .wg)
        value.id = "quality-test"; value.token = "test"; value.peerPublicKey = WARPConfiguration.peerKey
        value.ipv4 = "172.16.0.2"; value.state = .registered
        return value
    }
    func testFastButMostlyFailingNodeCannotEnterCache() throws {
        let fast = result(samples: [10, -1, -1, -1, -1], google: 0)
        let stable = ProbeResult(endpoint: WARPEndpoint.fixtures[1], samples: [180, 175], testedAt: now, qualityVersion: 4)
        var settings = UserSettings(); settings.strength = .low
        let cache = try NodeCache(account: account(), results: [fast, stable], now: now, settings: settings)
        XCTAssertEqual(cache.results.map(\.endpoint), [stable.endpoint])
        XCTAssertEqual(ProbeResult.fastest(cache.results), stable.endpoint)
    }
    func testSpeedFloorAndSlowestRoundAreEnforced() {
        XCTAssertFalse(result(speeds: [20, 1]).qualifies(.low))
        XCTAssertFalse(result(speeds: [3.1, 30]).qualifies(.low))
        XCTAssertTrue(result(speeds: [12, 11]).qualifies(.low))
        XCTAssertEqual(result(speeds: [12, 11]).speedMbps, 11)
        XCTAssertFalse(result(speeds: [.infinity, 20]).qualifies(.low))
    }
    func testYouTubeAndStabilityCannotBeReplacedByFastDownload() {
        XCTAssertFalse(result(google: 0).qualifies(.low))
        XCTAssertFalse(result(samples: [100, 110, 900, 115, 110]).qualifies(.low))
        XCTAssertTrue(result(samples: [100, 300, 110, 310, 105]).qualifies(.low))
    }
    func testEveryStrengthRequiresCompleteLatencyAndDownloadMeasurements() {
        for strength in UserSettings.Strength.allCases {
            let value = ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: Array(repeating: 100, count: strength.rounds), testedAt: now,
                downloadMbps: Array(repeating: 10, count: strength.downloadRounds), googleSuccesses: strength.rounds / 2, qualityVersion: 2)
            XCTAssertTrue(value.qualifies(strength))
            var missing = value; missing.downloadMbps = []
            XCTAssertFalse(missing.qualifies(strength))
        }
    }
    func testOldDelayOnlyCacheIsInvalidForNewPreparation() throws {
        let identity = account()
        let old = try NodeCache(account: identity, results: [ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: [10, 10, 10], testedAt: now)], now: now)
        XCTAssertFalse(old.isValid(for: identity, now: now, settings: UserSettings()))
    }

    func testSelectDiverseTopSpreadsSubnetsAndBackfillsGracefully() {
        func makeRes(_ ip: String, _ port: Int, _ ms: Int) -> ProbeResult {
            ProbeResult(endpoint: WARPEndpoint(host: ip, port: port, kind: .wg),
                samples: [ms, ms, ms], testedAt: now, downloadMbps: [20], googleSuccesses: 2, qualityVersion: 2)
        }
        // 4 nodes clustered in 188.114.97.0/24 plus 3 nodes from distinct /24 subnets.
        let input = [
            makeRes("188.114.97.10", 2408, 60),
            makeRes("188.114.97.10", 854, 62),
            makeRes("188.114.97.20", 2408, 65),
            makeRes("188.114.97.30", 880, 68),
            makeRes("8.39.125.29", 854, 75),
            makeRes("162.159.195.10", 2408, 82),
            makeRes("8.35.211.193", 2408, 88),
        ]
        let top4 = ProbeResult.selectDiverseTop(input, limit: 4)
        XCTAssertEqual(top4.count, 4)
        XCTAssertEqual(Set(top4.map(\.endpoint.subnetDiversityKey)).count, 4)
        XCTAssertEqual(top4.first?.endpoint.host, "188.114.97.10")

        // Backfill to 6: Pass 2 picks distinct hosts (.20 and .30) before reusing .10 on another port.
        let top6 = ProbeResult.selectDiverseTop(input, limit: 6)
        XCTAssertEqual(top6.count, 6)
        XCTAssertEqual(Set(top6.map(\.endpoint.host)).count, 6)

        // Prioritized screening order puts distinct /24 subnets ahead of duplicate-subnet entries.
        let ordered = WARPEndpoint.prioritizeSubnetDiversity(input.map(\.endpoint))
        XCTAssertEqual(ordered.count, 7)
        XCTAssertEqual(Set(ordered.prefix(4).map(\.subnetDiversityKey)).count, 4)

        // Canonical IPv6 /48 normalization across leading zeros and `::` compressions.
        XCTAssertEqual(
            WARPEndpoint(host: "2606:4700:d0::1", port: 2408, kind: .wg).subnetDiversityKey,
            WARPEndpoint(host: "2606:4700:00d0::2", port: 2408, kind: .wg).subnetDiversityKey
        )
        XCTAssertEqual(
            WARPEndpoint(host: "2606:4700::1", port: 2408, kind: .wg).subnetDiversityKey,
            WARPEndpoint(host: "2606:4700:0::2", port: 2408, kind: .wg).subnetDiversityKey
        )
        XCTAssertEqual(
            WARPEndpoint(host: "2606::1", port: 2408, kind: .wg).subnetDiversityKey,
            WARPEndpoint(host: "2606::2", port: 2408, kind: .wg).subnetDiversityKey
        )
    }

    func testPoPPreferenceSoftExclusionAndFallback() {
        func makePoP(_ ip: String, _ ms: Int, _ colo: String) -> ProbeResult {
            var r = ProbeResult(endpoint: WARPEndpoint(host: ip, port: 2408, kind: .wg),
                samples: [ms, ms, ms], testedAt: now, downloadMbps: [20], googleSuccesses: 2, qualityVersion: 2)
            r.exitColo = colo
            return r
        }
        let fra = makePoP("162.159.192.1", 60, "FRA")
        let sin = makePoP("8.39.125.29", 80, "SIN")
        let lax = makePoP("8.35.211.10", 90, "LAX")

        let euTop = ProbeResult.selectDiverseTop([fra, sin, lax], limit: 3, preference: .europe, excludedPoPs: [])
        XCTAssertEqual(euTop.first?.normalizedColo, "FRA")
        let asiaTop = ProbeResult.selectDiverseTop([fra, sin, lax], limit: 3, preference: .asia, excludedPoPs: [])
        XCTAssertEqual(asiaTop.first?.normalizedColo, "SIN")

        let exclSin = ProbeResult.selectDiverseTop([fra, sin, lax], limit: 3, preference: .asia, excludedPoPs: ["SIN"])
        XCTAssertNotEqual(exclSin.first?.normalizedColo, "SIN")
        XCTAssertEqual(exclSin.last?.normalizedColo, "SIN")

        let allExcl = ProbeResult.selectDiverseTop([fra, sin], limit: 2, preference: .asia, excludedPoPs: ["FRA", "SIN"])
        XCTAssertEqual(allExcl.count, 2)
    }

    func testAWGI1PresetsProduceValidPacketsAndBackwardCompatibleDecode() throws {
        let dns = UserSettings.AWGI1Preset.dns.makeI1Packet()
        XCTAssertEqual(dns.count, 44)
        XCTAssertEqual(dns[2], 0x85)
        let quic = UserSettings.AWGI1Preset.quic.makeI1Packet()
        XCTAssertTrue((48...64).contains(quic.count))
        XCTAssertEqual(quic[0], 0xc3)
        let stun = UserSettings.AWGI1Preset.stun.makeI1Packet()
        XCTAssertEqual(stun.count, 20)
        XCTAssertEqual(Array(stun[4..<8]), [0x21, 0x12, 0xa4, 0x42])
        let rand = UserSettings.AWGI1Preset.random.makeI1Packet()
        XCTAssertTrue((36...64).contains(rand.count))

        let decoded = try JSONDecoder().decode(UserSettings.self, from: Data("{}".utf8))
        XCTAssertEqual(decoded.awgI1Preset, .dns)
        XCTAssertEqual(decoded.popPreference, .asia)
        XCTAssertEqual(decoded.excludedPoPCodes, [])
    }
}
