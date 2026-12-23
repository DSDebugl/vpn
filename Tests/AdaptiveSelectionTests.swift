import Foundation
import XCTest
@testable import DSVPN

final class AdaptiveSelectionTests: XCTestCase {
    func testProtocolPoolsAndTierBudgets() {
        for tier in UserSettings.Strength.allCases {
            for kind in WARPProtocol.singleHopCases {
                for family in IPAddressFamily.allCases {
                    let plan = EndpointCatalog.candidates(account: .make(kind: kind), family: family, strength: tier)
                    XCTAssertEqual(plan.count, tier.candidates)
                    XCTAssertEqual(Set(plan.map(\.id)).count, plan.count)
                    XCTAssertTrue(plan.allSatisfy { EndpointCatalog.allowed($0, kind: kind, family: family) })
                }
            }
        }
        XCTAssertEqual(UserSettings.Strength.allCases.map(\.budgetSeconds), [30, 65, 130])
        XCTAssertEqual(UserSettings.Strength.allCases.map(\.desiredResults), [3, 6, 10])
    }
    func testCandidateHistoryUsesSevenDayAgeAcrossStrengths() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = NodeCacheStore(root: root)
        var account = WARPAccount.make(kind: .wg)
        account.state = .registered; account.id = "history"; account.token = "test"
        account.ipv4 = "172.16.0.2"; account.peerPublicKey = WARPConfiguration.peerKey
        let now = Date(timeIntervalSince1970: 1_790_000_000)
        let day = UserSettings.secondsPerDay
        let medium = WARPEndpoint(host: "8.35.211.100", port: 864)
        let high = WARPEndpoint(host: "8.35.211.101", port: 864)
        let expired = WARPEndpoint(host: "8.35.211.102", port: 864)
        let future = WARPEndpoint(host: "8.35.211.103", port: 864)
        func cache(strength: UserSettings.Strength, endpoints: [(WARPEndpoint, Date)], permanent: Bool) throws -> NodeCache {
            var settings = UserSettings(); settings.tunnelProtocol = .wg
            settings.strength = strength; settings.cacheDays = 1; settings.cacheNeverExpires = permanent
            let values = endpoints.map { endpoint, time in
                ProbeResult(endpoint: endpoint, samples: Array(repeating: 100, count: strength.minimumRounds),
                            testedAt: time, qualityVersion: 4)
            }
            return try NodeCache(account: account, results: values, now: endpoints[0].1, settings: settings)
        }
        let original = try cache(strength: .medium, endpoints: [(medium, now.addingTimeInterval(-3 * day))], permanent: false)
        try store.save(original)
        let replacement = try cache(strength: .high, endpoints: [
            (high, now.addingTimeInterval(-2 * day)), (expired, now.addingTimeInterval(-7 * day)), (future, now.addingTimeInterval(1))
        ], permanent: true)
        try store.save(replacement)
        XCTAssertLessThan(original.expiresAt, now)
        let hints = store.optimizationHints(for: account, family: .ipv4, strength: .medium, previous: replacement, now: now)
        XCTAssertEqual(hints, [medium, high])
        XCTAssertTrue(store.optimizationHints(for: account, family: .ipv6, strength: .medium, previous: replacement, now: now).isEmpty)
        let first = EndpointCatalog.candidates(account: account, history: hints)
        let second = EndpointCatalog.candidates(account: account, history: hints)
        XCTAssertEqual(Array(first.prefix(2)), hints)
        XCTAssertEqual(Array(second.prefix(2)), hints)
        XCTAssertEqual(first.count, UserSettings.Strength.medium.candidates)
        XCTAssertNotEqual(first, second)
    }

    func testVerificationNeedsTwoSuccessesAndDelayedLastSuccess() async throws {
        let ep = WARPEndpoint.fixtures[0]
        for (values, passes) in [([20, -1, 25], true), ([20, 30, -1], false), ([-1, -1, 15], false)] {
            var time = 0.0
            var starts: [Double] = []
            let result = try await EndpointProbe.verify(endpoint: ep, tier: .high, configured: 30, deadline: 30,
                clock: { time }, pause: { time += $0 }) { round, timeout in
                starts.append(time)
                XCTAssertLessThanOrEqual(timeout, 7)
                time += 0.02
                return Int32(values[round - 1])
            }
            XCTAssertEqual(result != nil, passes)
            if values[0] > 0 { XCTAssertGreaterThanOrEqual(starts[2], EndpointProbe.confirmDelay + 0.02) }
            else { XCTAssertEqual(starts.count, 2) }
        }
    }
    func testBudgetTruncationLeavesCandidatePending() async throws {
        do {
            _ = try await EndpointProbe.verify(endpoint: WARPEndpoint.fixtures[0], tier: .low, configured: 5, deadline: 0.3,
                clock: { 0 }, pause: { _ in }) { _, _ in 20 }
            XCTFail("Delayed confirmation cannot finish before the deadline")
        } catch is EndpointProbe.BudgetReached {}
    }
    func testOnlyMASQUERetriesTransientCoarseFailures() async throws {
        for kind in WARPProtocol.allCases {
            var calls = 0
            let result = try await EndpointProbe.handshake(index: 0, kind: kind, configured: 15,
                deadline: ProcessInfo.processInfo.systemUptime + 30) { timeout in
                calls += 1
                XCTAssertEqual(timeout, 15)
                if calls == 1 { throw NodeQualityProbe.Failure.transport }
                return 10
            }
            XCTAssertEqual(calls, 1)
            XCTAssertNil(result?.retried)
        }
    }
    func testRankingPrefersReliabilityThenJitterBandThenTailLatency() {
        func result(_ ms: [Int32]) -> ProbeResult {
            ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: ms, testedAt: Date(), qualityVersion: 4)
        }
        XCTAssertTrue(ProbeResult.isBetter(result([200, 201, 202]), result([10, -1, 12])))
        XCTAssertTrue(ProbeResult.isBetter(result([120, 121, 122]), result([100, 150, 199])))
        XCTAssertTrue(ProbeResult.isBetter(result([30, 49, 50]), result([20, 21, 65])))
    }
    func testTraceRequiresHTTP200AndExactlyOneVerifiedMarker() {
        func reply(_ status: Int, _ body: String) -> Data { Data("HTTP/1.1 \(status) Result\r\n\r\n\(body)".utf8) }
        XCTAssertTrue(NodeQualityProbe.verified(reply(200, "warp=plus\r\n")))
        XCTAssertFalse(NodeQualityProbe.verified(reply(302, "warp=on\n")))
        XCTAssertFalse(NodeQualityProbe.verified(reply(200, "warp=on\nwarp=off\n")))
        XCTAssertFalse(NodeQualityProbe.verified(reply(200, "warp=off\n")))
    }
    func testRetainingAnOlderNodeDoesNotRestartItsLifetime() throws {
        var account = WARPAccount.make(kind: .wg)
        account.id = "test"; account.token = "test"; account.ipv4 = "172.16.0.2"
        account.state = .registered; account.peerPublicKey = WARPConfiguration.peerKey
        var settings = UserSettings(); settings.cacheDays = 7
        let first = Date(timeIntervalSince1970: 1_790_000_000)
        let old = ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: [20, 22], testedAt: first, qualityVersion: 4)
        let previous = try NodeCache(account: account, results: [old], now: first, settings: settings)
        let later = first.addingTimeInterval(86_400)
        let new = ProbeResult(endpoint: WARPEndpoint.fixtures[1], samples: [30, 32], testedAt: later, qualityVersion: 4)
        let updated = try NodeCache(account: account, results: [old, new], now: later, settings: settings, previous: previous)
        XCTAssertEqual(updated.createdAt, later)
        XCTAssertEqual(updated.expiry(settings: settings), previous.expiresAt)
        XCTAssertTrue(updated.isValid(for: account, now: later, settings: settings))
        XCTAssertFalse(updated.isValid(for: account, now: previous.expiresAt, settings: settings))
    }
    func testLegacyPermanentCacheRemainsUsableUntilManualRefresh() throws {
        var account = WARPAccount.make(kind: .wg)
        account.id = "legacy"; account.token = "test"; account.ipv4 = "172.16.0.2"
        account.state = .registered; account.peerPublicKey = WARPConfiguration.peerKey
        var settings = UserSettings(); settings.strength = .low
        let now = Date()
        let seed = ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: [40, 39], testedAt: now, qualityVersion: 4)
        let cache = try NodeCache(account: account, results: [seed], now: now, settings: settings)
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(cache)) as? [String: Any])
        let profile: [String: Any] = ["strength":"low", "downloadEnabled":true, "minimumMbps":3]
        var row = try XCTUnwrap((json["results"] as? [[String: Any]])?.first)
        row["qualityVersion"] = 3; row["googleSuccesses"] = 1; row["downloadMbps"] = [12]; row["qualityProfile"] = profile
        json["schema"] = 4; json["qualityProfile"] = profile; json["results"] = [row]
        let legacy = try JSONDecoder().decode(NodeCache.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertFalse(legacy.isValid(for: account, now: now, settings: settings))
        settings.cacheNeverExpires = true
        XCTAssertTrue(legacy.isValid(for: account, now: now, settings: settings))
    }
    func testRemovedDownloadPreferencesAreIgnoredOnUpgrade() throws {
        let old = Data(#"{"strength":"high","downloadTestEnabled":true,"minimumDownloadMbps":9001,"probeTimeout":7}"#.utf8)
        let settings = try JSONDecoder().decode(UserSettings.self, from: old).validated()
        XCTAssertEqual(settings.strength, .high)
        XCTAssertEqual(settings.probeTimeout, 7)
        let saved = String(decoding: try JSONEncoder().encode(settings), as: UTF8.self)
        XCTAssertFalse(saved.contains("downloadTestEnabled"))
        XCTAssertFalse(saved.contains("minimumDownloadMbps"))
    }
}
