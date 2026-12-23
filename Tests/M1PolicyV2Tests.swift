import XCTest
@testable import DSVPN

final class M1PolicyV2Tests: XCTestCase {
    func testPolicyV3BinaryRoundtripWithPinnedOutboundIDsAndIPGroups() throws {
        var compiled = CompiledPacketFilter.make(
            finalAction: .proxy,
            ips: [[], [IPv4CIDR(cidrString: "104.16.0.0/16")!], []],
            groups: [
                SplitDomainGroup(action: .proxy, outboundID: 2, fallbackPolicy: 1, exact: ["youtube.com"], suffix: ["googlevideo.com"], keyword: []),
                SplitDomainGroup(action: .direct, outboundID: 0, fallbackPolicy: 0, exact: ["apple.com"], suffix: ["cn"], keyword: [])
            ],
            names: ["直连", "代理", "拦截"],
            revision: ""
        )
        compiled.ipGroups = [
            SplitIPGroup(
                action: .proxy,
                outboundID: 512,
                fallbackPolicy: 1,
                ipv4: [IPv4CIDR(cidrString: "104.16.0.0/16")!],
                ipv6: []
            )
        ]

        let raw = try SplitRuleIndex.encode(compiled)
        XCTAssertTrue(raw.starts(with: Data("DSVPNR03".utf8)))
        XCTAssertEqual(SplitRuleIndex.filename, "policy-v2.idx")

        let idx = try SplitRuleIndex(data: raw, verifyDigest: true)
        XCTAssertEqual(idx.formatVersion, 3)

        let yt = idx.domainMatchDecision("www.googlevideo.com")
        XCTAssertEqual(yt?.action, .proxy)
        XCTAssertEqual(yt?.outboundID, 2)
        XCTAssertEqual(yt?.outboundSlot, 2)
        XCTAssertEqual(yt?.fallbackPolicy, 1)

        let cn = idx.domainMatchDecision("www.baidu.cn")
        XCTAssertEqual(cn?.action, .direct)
        XCTAssertEqual(cn?.outboundID, 0)
        XCTAssertEqual(cn?.fallbackPolicy, 0)

        let ipDecision = idx.ipMatchDecision(IPv4CIDR(cidrString: "104.16.1.1/32")!.network)
        XCTAssertEqual(ipDecision?.action, .proxy)
        XCTAssertEqual(ipDecision?.outboundID, 512)
        XCTAssertEqual(ipDecision?.fallbackPolicy, 1)

        let materialized = try idx.materialize()
        XCTAssertEqual(materialized.effectiveDomainGroups.first?.outboundID, 2)
        XCTAssertEqual(materialized.effectiveDomainGroups.first?.fallbackPolicy, 1)
    }

    func testPolicyV3SupportsUnlimitedOutboundIDsBeyondLegacyFourSlotCap() throws {
        let compiled = CompiledPacketFilter.make(
            finalAction: .direct,
            ips: [[], [], []],
            groups: [
                SplitDomainGroup(action: .proxy, outboundID: 300, fallbackPolicy: 1, exact: ["unlimited.example.com"], suffix: [], keyword: [])
            ],
            names: [nil, nil, nil],
            revision: ""
        )
        let raw = try SplitRuleIndex.encode(compiled)
        let idx = try SplitRuleIndex(data: raw, verifyDigest: true)
        let hit = idx.domainMatchDecision("unlimited.example.com")
        XCTAssertEqual(hit?.action, .proxy)
        XCTAssertEqual(hit?.outboundID, 300)
        XCTAssertEqual(hit?.fallbackPolicy, 1)
    }
}
