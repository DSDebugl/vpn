import CryptoKit
import XCTest
@testable import DSVPN

final class SplitRuleIndexTests: XCTestCase {
    private func group(_ action: RuleAction, exact: [String] = [], suffix: [String] = [], keyword: [String] = []) -> SplitDomainGroup {
        .init(action: action, exact: exact, suffix: suffix, keyword: keyword)
    }
    private func policy(_ groups: [SplitDomainGroup], ips: [[IPv4CIDR]] = [[], [], []], final: RuleAction = .proxy) -> CompiledPacketFilter {
        .make(finalAction: final, ips: ips, groups: groups, names: [nil,nil,nil], revision: "")
    }
    private func index(_ policy: CompiledPacketFilter) throws -> SplitRuleIndex { try SplitRuleIndex(data: SplitRuleIndex.encode(policy)) }

    func testOrderedQueriesAndRevision() throws {
        let d = group(.direct, exact: ["only.test"], keyword: ["localkey"])
        let p = group(.proxy, exact: ["ai.qq.com"], suffix: ["ai.test"], keyword: ["proxykey"])
        let r = group(.reject, suffix: ["qq.com"])
        let i = try index(policy([d,p,r]))
        XCTAssertEqual(i.domainMatch("ONLY.TEST.")?.action, .direct)
        XCTAssertNil(i.domainMatch("sub.only.test"))
        XCTAssertEqual(i.domainMatch("www.localkey.io")?.action, .direct)
        XCTAssertEqual(i.domainMatch("ai.qq.com")?.action, .proxy)
        XCTAssertEqual(i.domainMatch("other.qq.com")?.action, .reject)
        XCTAssertEqual(i.domainMatch("www.ai.test")?.action, .proxy)
        XCTAssertNil(i.domainMatch("notai.test"))
        XCTAssertEqual(i.domainMatch("proxykey.io")?.action, .proxy)
        XCTAssertEqual(try index(policy([r,p,d])).domainMatch("ai.qq.com")?.action, .reject)
        for other in [policy([d,r]), policy([p,r]), policy([r,p,d]), policy([d,p,r], final: .direct)] {
            XCTAssertNotEqual(try index(other).revision, i.revision)
        }
        XCTAssertEqual(try index(i.materialize()).revision, i.revision)
    }

    func testLosslessCIDRsEvenOverBudgetAndAtBoundaries() throws {
        let sparse = (0..<1601).map { IPv4CIDR(network: UInt32(2*$0), prefix: 32) } + [IPv4CIDR(network: UInt32.max, prefix: 32)]
        let compact = IPv4CIDR.compact(sparse, maxCount: 800)
        XCTAssertEqual(compact, sparse)
        let i = try index(policy([], ips: [sparse,[],[]]))
        XCTAssertTrue(i.contains(3200, action: .direct)); XCTAssertFalse(i.contains(3199, action: .direct))
        XCTAssertTrue(i.contains(UInt32.max, action: .direct)); XCTAssertThrowsError(try i.cidrs(for: .direct, limit: 800))
        XCTAssertEqual(i.safeDirectCIDRs(limit: 2), Array(sparse.prefix(2)))
        XCTAssertTrue(try index(policy([group(.proxy, exact:["ai.test"])], ips:[sparse,[],[]])).safeDirectCIDRs(limit: 2).isEmpty)
        XCTAssertEqual(IPv4CIDR.compact([IPv4CIDR(network: 0, prefix: 1), IPv4CIDR(network: 1<<31, prefix: 1)], maxCount: 1), [IPv4CIDR(network: 0,prefix: 0)])
        for bad in ["/", "1.2.3.4/", "1..2.3.4", "1.2.3.4/33"] { XCTAssertNil(IPv4CIDR(cidrString: bad)) }
    }

    func testMappedReaderSurvivesPublishAndFailedCompilation() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = SplitRuleStore(home: dir)
        XCTAssertThrowsError(try store.loadIndex())
        var sub = RuleSubscription.defaultGeoIPCN(); sub.isBuiltIn = false
        let config = SplitRuleConfig(subscriptions: [sub], finalAction: .proxy)
        func save(_ name: String) throws { try store.saveParsedChecked(.init(ipv4CIDRs: [], exactDomains: [name], domainSuffixes: [], domainKeywords: []), id: sub.id) }
        try save("old.test"); let oldRevision = try store.compileAndPublish(config: config).revision
        let old = try store.loadIndex(); try save("new.test"); let newRevision = try store.compileAndPublish(config: config).revision
        XCTAssertNotEqual(oldRevision,newRevision); XCTAssertEqual(try store.currentRevision(), newRevision)
        XCTAssertEqual(old.domainMatch("old.test")?.action, .direct); XCTAssertNil(old.domainMatch("new.test"))
        let new = try store.loadIndex(); XCTAssertNil(new.domainMatch("old.test")); XCTAssertEqual(new.domainMatch("new.test")?.action, .direct)
        var overflowSubs: [RuleSubscription] = []
        for idx in 0..<(SplitRuleIndex.maxGroups + 1) {
            let s = RuleSubscription(
                id: UUID(),
                name: "g\(idx)",
                url: "https://example.invalid/\(idx).list",
                action: .direct,
                enabled: true,
                updateInterval: .days3,
                customIntervalHours: 72,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 1,
                lastError: nil
            )
            try store.saveParsedChecked(.init(ipv4CIDRs: [], exactDomains: ["g\(idx).test"], domainSuffixes: [], domainKeywords: []), id: s.id)
            overflowSubs.append(s)
        }
        XCTAssertThrowsError(try store.compileAndPublish(config: SplitRuleConfig(subscriptions: overflowSubs, finalAction: .proxy)))
        XCTAssertEqual(try store.loadIndex().revision, newRevision)
    }

    func testCorruptAndTruncatedIndexRejectedEvenWithValidBodyChecksum() throws {
        let raw = try SplitRuleIndex.encode(policy([]))
        for length in 0..<raw.count { XCTAssertThrowsError(try SplitRuleIndex(data: Data(raw.prefix(length)))) }
        var damaged = raw; damaged[40] ^= 1; XCTAssertThrowsError(try SplitRuleIndex(data: damaged))
        // Corrupt first string length while keeping checksum valid: parser must reject before slicing.
        damaged.replaceSubrange(41..<45, with: [255,255,255,255]); let hash = SHA256.hash(data: damaged[40...]); damaged.replaceSubrange(8..<40,with:Array(hash))
        XCTAssertThrowsError(try SplitRuleIndex(data: damaged))
    }

    private func query(_ host: String) -> Data {
        var p = Data(repeating: 0, count: 40); p[0] = 0x45; p[9] = 17; p[16] = 1; p[19] = 1; p[23] = 53; p[33] = 1
        for label in host.split(separator:".") { p.append(UInt8(label.utf8.count)); p.append(contentsOf:label.utf8) }
        p.append(contentsOf:[0,0,1,0,1]); p[3] = UInt8(p.count); p[25] = UInt8(p.count-20); return p
    }
    func testUDP53UsesVisibleDomainOnlyAndStrictFinalHasNoBroadAllow() throws {
        let gs = [group(.direct, exact:["bare.test"]),group(.proxy,suffix:["qq.com"]),group(.reject,keyword:["ad-key"])]
        let runtime = L3PacketFilterRuntime(index:try index(policy(gs)))
        if case .directDNS = runtime.evaluateOutbound(query("bare.test")) {} else { XCTFail("exact direct not honored") }
        if case .allow = runtime.evaluateOutbound(query("x.bare.test")) {} else { XCTFail("exact was widened") }
        if case .allow = runtime.evaluateOutbound(query("ai.qq.com")) {} else { XCTFail("proxy DNS unexpectedly bypassed") }
        if case .localReply(let reply, _) = runtime.evaluateOutbound(query("ad-key.test")) { XCTAssertEqual(reply[31]&15,3) } else { XCTFail("missing NXDOMAIN") }
        let strict = L3PacketFilterRuntime(index:try index(policy([],final:.reject)))
        for p in [query("unmatched.test"), Data()] { if case .drop = strict.evaluateOutbound(p) {} else { XCTFail("unexpected strict allow") } }
        XCTAssertTrue(runtime.currentDirectIPv4s().isEmpty)
    }

    func testL4FakeIPAllocationAndRoutingDecisions() throws {
        let gs = [group(.direct, suffix: ["cn-site.com"]), group(.proxy, suffix: ["ai.example"]), group(.reject, suffix: ["ads.example"])]
        let runtime = L3PacketFilterRuntime(index: try index(policy(gs)), useFakeIP: true)
        guard case .localReply(let dnsReply, _) = runtime.evaluateOutbound(query("www.cn-site.com")) else {
            return XCTFail("expected FakeIP A reply")
        }
        let fakeIP = (UInt32(dnsReply[dnsReply.count - 4]) << 24) | (UInt32(dnsReply[dnsReply.count - 3]) << 16) | (UInt32(dnsReply[dnsReply.count - 2]) << 8) | UInt32(dnsReply[dnsReply.count - 1])
        XCTAssertTrue(FakeIPPool.isFakeIP(fakeIP))

        var syn = Data(repeating: 0, count: 40)
        syn[0] = 0x45; syn[3] = 40; syn[9] = 6
        syn[12] = 172; syn[13] = 16; syn[14] = 0; syn[15] = 2
        syn[16] = dnsReply[dnsReply.count - 4]; syn[17] = dnsReply[dnsReply.count - 3]
        syn[18] = dnsReply[dnsReply.count - 2]; syn[19] = dnsReply[dnsReply.count - 1]
        syn[20] = 0xC0; syn[21] = 0x01; syn[22] = 0x01; syn[23] = 0xBB
        syn[32] = 0x50; syn[33] = 0x02
        if case .directTCP(let host, let targetIP, let port, _, _) = runtime.evaluateOutbound(syn) {
            XCTAssertEqual(host, "www.cn-site.com")
            XCTAssertEqual(targetIP, fakeIP)
            XCTAssertEqual(port, 443)
        } else { XCTFail("expected directTCP for cn-site.com") }

        if case .localReply(let rejReply, _) = runtime.evaluateOutbound(query("tracker.ads.example")) {
            XCTAssertEqual(rejReply[31] & 15, 3)
        } else { XCTFail("expected NXDOMAIN for ads.example") }
    }

    func testPrefixFirstCIDRBudgetAndOverlaps() throws {
        func c(_ s: String) -> IPv4CIDR { IPv4CIDR(cidrString: s)! }
        let leaves = (0..<10).map { IPv4CIDR(network: 0x01000000 + UInt32($0 * 2), prefix: 32) }
        let supernets = [c("8.0.0.0/8"), c("198.51.100.0/24"), c("203.0.113.0/24")]
        let idx = try index(policy([], ips: [[], leaves + supernets, [c("192.0.2.0/24")]]))

        let res = idx.cidrs(for: .proxy, maxCount: 5)
        XCTAssertEqual(res.truncated, 8)
        XCTAssertEqual(res.cidrs.count, 5)
        XCTAssertEqual(res.cidrs[0], c("8.0.0.0/8"))
        XCTAssertEqual(res.cidrs[1], c("198.51.100.0/24"))
        XCTAssertEqual(res.cidrs[2], c("203.0.113.0/24"))
        XCTAssertTrue(res.cidrs[3].prefix == 32 && res.cidrs[4].prefix == 32)

        XCTAssertTrue(idx.overlaps(c("8.8.8.0/24"), action: .proxy))
        XCTAssertTrue(idx.overlaps(c("192.0.2.128/25"), action: .reject))
        XCTAssertFalse(idx.overlaps(c("172.16.0.0/16"), action: .proxy))
    }
}
