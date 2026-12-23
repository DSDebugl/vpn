import XCTest
@testable import DSVPN

final class HardeningV30Tests: XCTestCase {
    func testSmartPathMTUAutoSelectionAndExplicitOverride() {
        var settings = UserSettings()
        settings.mtu = 0
        // Backward-compatible property defaults to 1380 (Wi-Fi / desktop-class default)
        XCTAssertEqual(settings.effectiveMTU, 1380)
        // Smart path MTU: 1380 on Wi-Fi for higher throughput, 1280 on cellular to avoid carrier fragmentation
        XCTAssertEqual(settings.effectiveMTU(for: .ipv4, isWiFi: true), 1380)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv4, isWiFi: false), 1280)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv6, isWiFi: true), 1380)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv6, isWiFi: false), 1280)

        settings.mtu = 1420
        XCTAssertEqual(settings.effectiveMTU, 1420)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv4, isWiFi: true), 1420)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv4, isWiFi: false), 1420)
        XCTAssertEqual(settings.effectiveMTU(for: .ipv6, isWiFi: true), 1420)
    }

    func testOnDemandEnabledDefaultLegacyDecodeAndPersistence() throws {
        let legacyJSON = #"{"autoFailover":true,"mtu":0}"#
        let decoded = try JSONDecoder().decode(UserSettings.self, from: Data(legacyJSON.utf8))
        XCTAssertFalse(decoded.onDemandEnabled)

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-v30-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        var settings = UserSettings()
        settings.onDemandEnabled = true
        try settings.save(root: dir)

        let reloaded = try UserSettings.load(root: dir)
        XCTAssertTrue(reloaded.onDemandEnabled)
    }

    @MainActor
    func testBackgroundRefreshTaskIdentifierFallback() {
        let id = BackgroundRefreshManager.resolvedTaskIdentifier(from: Bundle(for: HardeningV30Tests.self))
        XCTAssertFalse(id.isEmpty)
        XCTAssertTrue(id.hasSuffix(".refresh"))
    }

    func testReleasePeerKeyAndEndpointHostFormat() {
        let keyData = Data(base64Encoded: WARPConfiguration.peerKey)
        XCTAssertEqual(keyData?.count, 32)
        let ep = WARPEndpoint(host: "162.159.192.1", port: 2408, kind: .awg)
        XCTAssertEqual(ep.host, "162.159.192.1")
        XCTAssertFalse(ep.host.contains(":"))
    }

    func testLiveNodeProbeWARPOffRejected() {
        let warpOffTrace = Data("fl=12f34\nh=www.cloudflare.com\nip=203.0.113.10\nloc=JP\nwarp=off\n".utf8)
        XCTAssertFalse(LiveNodeProbe.confirmsWARP(warpOffTrace))
        XCTAssertTrue(LiveNodeProbe.confirmsReachableTrace(warpOffTrace))

        let warpTrace = Data("fl=12f34\nip=104.28.1.2\nloc=US\nwarp=on\n".utf8)
        XCTAssertTrue(LiveNodeProbe.confirmsWARP(warpTrace))
        XCTAssertTrue(LiveNodeProbe.confirmsReachableTrace(warpTrace))
    }

    func testFakeIPv6SliceWithNonZeroStartIndex() {
        var raw = Data([0xAA, 0xBB, 0xCC, 0xDD])
        let fakeBytes: [UInt8] = [0xFD, 0x00, 0x01, 0x98, 0x00, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        raw.append(contentsOf: fakeBytes)
        let slice = raw.dropFirst(4)
        XCTAssertNotEqual(slice.startIndex, 0)
        XCTAssertTrue(FakeIPv6Pool.isFakeIPv6(slice))
    }

    func testGlobalModeAllowsConfiguredPlainDNSIPsWhileBlockingOthers() {
        let googleDNS: UInt32 = (8 << 24) | (8 << 16) | (8 << 8) | 8
        let filter = L3PacketFilterRuntime(
            compiled: .globalPassThrough(),
            isGlobalMode: true,
            useFakeIP: false,
            blockExternalDNS: true,
            allowedPlainDNSIPs: [googleDNS]
        )

        func makeUDPDNS(dst: [UInt8]) -> Data {
            var pkt = [UInt8](repeating: 0, count: 40)
            pkt[0] = 0x45
            pkt[2] = 0; pkt[3] = 40
            pkt[9] = 17
            pkt[12] = 172; pkt[13] = 16; pkt[14] = 0; pkt[15] = 2
            pkt[16] = dst[0]; pkt[17] = dst[1]; pkt[18] = dst[2]; pkt[19] = dst[3]
            pkt[20] = 0xC0; pkt[21] = 0x01 // src port 49153
            pkt[22] = 0x00; pkt[23] = 0x35 // dst port 53
            pkt[24] = 0x00; pkt[25] = 20
            return Data(pkt)
        }

        if case .allow = filter.evaluateOutbound(makeUDPDNS(dst: [8, 8, 8, 8])) {
            // Expected: user-configured plain DNS IP is allowed
        } else {
            XCTFail("Configured plain DNS 8.8.8.8 should be allowed in global mode")
        }

        if case .allow = filter.evaluateOutbound(makeUDPDNS(dst: [1, 1, 1, 1])) {
            XCTFail("Unconfigured external plain DNS 1.1.1.1 should still be blocked")
        }
    }

    func testDirectDefaultSplitPresetsUseOverseasWhitelist() {
        let cfg = SplitRuleConfig.default()
        XCTAssertEqual(cfg.finalAction, .direct)
        let ids = Set(cfg.subscriptions.map(\.id))
        XCTAssertTrue(ids.contains(RuleSubscription.presetOverseasProxyID))
        XCTAssertTrue(ids.contains(RuleSubscription.presetTelegramCIDRID))
        XCTAssertTrue(ids.contains(RuleSubscription.presetAIRulesID))
        XCTAssertTrue(ids.contains(RuleSubscription.presetAppleID))
        XCTAssertTrue(ids.contains(RuleSubscription.presetAdBlockID))
        XCTAssertFalse(ids.contains(RuleSubscription.presetCNDirectDomainID))
        XCTAssertFalse(ids.contains(RuleSubscription.builtInGeoIPCNID))
        let byID = Dictionary(uniqueKeysWithValues: cfg.subscriptions.map { ($0.id, $0.url) })
        XCTAssertEqual(byID[RuleSubscription.presetAdBlockID], "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash-Classical.yaml")
        XCTAssertEqual(byID[RuleSubscription.presetAIRulesID], "https://ruleset-mirror.skk.moe/Clash/non_ip/ai.txt")
        XCTAssertEqual(byID[RuleSubscription.presetAppleID], "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt")
        XCTAssertEqual(byID[RuleSubscription.presetOverseasProxyID], "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt")
        XCTAssertEqual(byID[RuleSubscription.presetTelegramCIDRID], "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/telegramcidr.txt")
    }

    func testKernelBypassSplitRoutesCaptureOnlyFakeIPDNSAndProxyCIDRs() throws {
        let tg = IPv4CIDR(cidrString: "91.108.56.0/22")!
        let compiled = CompiledPacketFilter(
            revision: "",
            finalAction: .direct,
            directIPv4: [],
            proxyIPv4: [tg],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: [],
            proxyDomainSuffixes: ["google.com"]
        )
        let index = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        var prefs = UserSettings()
        prefs.routing.mode = .split
        prefs.addressFamily = .ipv4
        prefs.privacyMode = .standard
        var account = WARPAccount.make(kind: .wg)
        account.ipv4 = "172.16.0.2"
        account.ipv6 = "2001:db8::1"

        let plan = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: prefs, policy: .split(index), useL4FakeIP: true
        )
        let included = plan.ipv4Settings?.includedRoutes ?? []
        let addrs = Set(included.map(\.destinationAddress))
        XCTAssertTrue(addrs.contains("198.18.0.0"))
        XCTAssertTrue(addrs.contains("91.108.56.0"))
        XCTAssertFalse(included.contains { $0.destinationAddress == "0.0.0.0" && $0.destinationSubnetMask == "0.0.0.0" })
    }

    func testDirectDefaultDNSReturnsRealIPForDomesticAndFakeIPForProxy() throws {
        let compiled = CompiledPacketFilter(
            revision: "",
            finalAction: .direct,
            directIPv4: [],
            proxyIPv4: [],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: [],
            proxyDomainSuffixes: ["google.com"]
        )
        let index = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        let filter = L3PacketFilterRuntime(index: index, useFakeIP: true, blockExternalDNS: true)

        func makeDNSQueryPacket(domain: String) -> Data {
            var dns = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            for label in domain.split(separator: ".") {
                dns.append(UInt8(label.utf8.count))
                dns.append(contentsOf: label.utf8)
            }
            dns.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01]) // QTYPE=A, QCLASS=IN
            let totalLen = 20 + 8 + dns.count
            var pkt = [UInt8](repeating: 0, count: 28)
            pkt[0] = 0x45
            pkt[2] = UInt8((totalLen >> 8) & 0xFF); pkt[3] = UInt8(totalLen & 0xFF)
            pkt[9] = 17
            pkt[12] = 172; pkt[13] = 16; pkt[14] = 0; pkt[15] = 2
            pkt[16] = 9; pkt[17] = 9; pkt[18] = 9; pkt[19] = 9
            pkt[20] = 0xC0; pkt[21] = 0x02
            pkt[22] = 0x00; pkt[23] = 0x35
            let udpLen = 8 + dns.count
            pkt[24] = UInt8((udpLen >> 8) & 0xFF); pkt[25] = UInt8(udpLen & 0xFF)
            var out = Data(pkt)
            out.append(dns)
            return out
        }

        if case .directDNS(let qname, _, _) = filter.evaluateOutbound(makeDNSQueryPacket(domain: "www.taobao.com")) {
            XCTAssertEqual(qname, "www.taobao.com")
        } else {
            XCTFail("Unmatched domestic domain should resolve via directDNS for kernel bypass")
        }

        if case .localReply(_, let af) = filter.evaluateOutbound(makeDNSQueryPacket(domain: "www.google.com")) {
            XCTAssertEqual(af, AF_INET)
        } else {
            XCTFail("Proxy-matched overseas domain should receive FakeIP localReply")
        }
    }

    func testIPv6DirectDefaultDNSBypassesFakeIPv6AndCachesProxyDecision() throws {
        let compiled = CompiledPacketFilter(
            revision: "",
            finalAction: .direct,
            directIPv4: [],
            proxyIPv4: [],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: [],
            proxyDomainSuffixes: ["google.com"]
        )
        let index = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        let filter = L3PacketFilterRuntime(index: index, useFakeIP: true, useIPv6FakeIP: true, blockExternalDNS: true)

        func makeIPv6AAAAQuery(domain: String) -> Data {
            var dns = Data([0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            for label in domain.split(separator: ".") {
                dns.append(UInt8(label.utf8.count))
                dns.append(contentsOf: label.utf8)
            }
            dns.append(contentsOf: [0x00, 0x00, 0x1C, 0x00, 0x01]) // QTYPE=AAAA, QCLASS=IN
            let udpLen = 8 + dns.count
            var pkt = [UInt8](repeating: 0, count: 48)
            pkt[0] = 0x60
            pkt[4] = UInt8((udpLen >> 8) & 0xFF); pkt[5] = UInt8(udpLen & 0xFF)
            pkt[6] = 17; pkt[7] = 64
            pkt[8] = 0x20; pkt[9] = 0x01; pkt[23] = 0x02
            pkt[24] = 0x26; pkt[25] = 0x06; pkt[39] = 0x11
            pkt[40] = 0xC0; pkt[41] = 0x05
            pkt[42] = 0x00; pkt[43] = 0x35
            pkt[44] = UInt8((udpLen >> 8) & 0xFF); pkt[45] = UInt8(udpLen & 0xFF)
            var out = Data(pkt)
            out.append(dns)
            return out
        }

        // Domestic domain over IPv6 DNS should forward via directDNS (no FakeIPv6 allocated)
        if case .directDNS(let qname, _, let ihl) = filter.evaluateOutbound(makeIPv6AAAAQuery(domain: "www.taobao.com")) {
            XCTAssertEqual(qname, "www.taobao.com")
            XCTAssertEqual(ihl, 40)
        } else {
            XCTFail("Direct IPv6 DNS query should forward via directDNS")
        }
        XCTAssertEqual(filter.fakeIPv6Pool.count, 0)

        // Overseas proxy domain should allocate FakeIPv6
        if case .localReply(_, let af) = filter.evaluateOutbound(makeIPv6AAAAQuery(domain: "www.google.com")) {
            XCTAssertEqual(af, AF_INET6)
        } else {
            XCTFail("Proxy IPv6 DNS query should return FakeIPv6 localReply")
        }
        XCTAssertEqual(filter.fakeIPv6Pool.count, 1)

        // P0-1: In IPv4-only mode (useIPv6FakeIP == false), domestic AAAA must return NODATA localReply
        // rather than forwarding real IPv6 into utun's IPv6 default capture.
        let v4OnlyFilter = L3PacketFilterRuntime(index: index, useFakeIP: true, useIPv6FakeIP: false, blockExternalDNS: true)
        if case .localReply(_, let af) = v4OnlyFilter.evaluateOutbound(makeIPv6AAAAQuery(domain: "www.taobao.com")) {
            XCTAssertEqual(af, AF_INET6)
        } else {
            XCTFail("Direct AAAA query in IPv4-only mode should return NODATA localReply")
        }
    }

    func testRuleFetcherFallbackMirrors() {
        let jsd = SplitRuleFetcher.fallbackURLs(for: "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt")
        XCTAssertEqual(jsd.count, 2)
        XCTAssertTrue(jsd[0].hasPrefix("https://fastly.jsdelivr.net/gh/"))
        XCTAssertTrue(jsd[1].hasPrefix("https://testingcf.jsdelivr.net/gh/"))

        let skk = SplitRuleFetcher.fallbackURLs(for: "https://ruleset-mirror.skk.moe/Clash/non_ip/ai.txt")
        XCTAssertEqual(skk, ["https://ruleset.skk.moe/Clash/non_ip/ai.txt"])
    }

    func testEmptyDirectDefaultSplitConfigTriggersInitialSyncNeed() {
        let cfg = SplitRuleConfig.default()
        XCTAssertEqual(cfg.finalAction, .direct)
        XCTAssertEqual(cfg.enabledRuleCount, 0)
    }

    func testVersion308Identity() {
        XCTAssertEqual(AppIdentity.fallbackVersion, "8.1.2")
    }

    func testSplitRuleIndexSkipDigestMatchesFullVerification() throws {
        let compiled = CompiledPacketFilter.make(
            finalAction: .proxy,
            ips: [[], [], []],
            groups: [SplitDomainGroup(action: .direct, exact: ["example.cn"], suffix: ["cn"], keyword: [])],
            names: ["直连", "代理", "拦截"],
            revision: ""
        )
        let raw = try SplitRuleIndex.encode(compiled)
        let full = try SplitRuleIndex(data: raw, verifyDigest: true)
        let fast = try SplitRuleIndex(data: raw, verifyDigest: false)
        XCTAssertEqual(fast.revision, full.revision)
        XCTAssertEqual(fast.domainMatch("example.cn")?.action, .direct)
    }

    func testStrictSplitAndGlobalIPv4PrivacyHardening() throws {
        var account = WARPAccount.make(kind: .wg)
        account.ipv4 = "172.16.0.2"
        account.ipv6 = "2001:db8::1"

        var globalV4 = UserSettings()
        globalV4.routing.mode = .global
        globalV4.addressFamily = .ipv4
        let globalSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: globalV4, policy: .global, useL4FakeIP: true
        )
        XCTAssertNotNil(globalSettings.ipv6Settings, "Global+IPv4 should capture IPv6 to prevent dual-stack bypass")

        var strictSplit = UserSettings()
        strictSplit.routing.mode = .split
        strictSplit.addressFamily = .ipv4
        strictSplit.privacyMode = .strict
        let compiled = CompiledPacketFilter.make(finalAction: .proxy, ips: [[], [], []], groups: [], names: [nil, nil, nil], revision: "")
        let idx = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        let strictSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: strictSplit, policy: .split(idx), useL4FakeIP: true
        )
        let excluded = strictSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertTrue(excluded.contains("127.0.0.0"))
        XCTAssertFalse(excluded.contains("223.5.5.5"))
        XCTAssertFalse(excluded.contains("119.29.29.29"))

        // Split mode with FINAL = DIRECT in strict privacy mode enforces full-capture Kill Switch
        // (no domestic DNS bypass); standard privacy mode uses kernel-bypass and excludes domestic DNS.
        let directCompiled = CompiledPacketFilter.make(finalAction: .direct, ips: [[], [], []], groups: [], names: [nil, nil, nil], revision: "")
        let directIdx = try SplitRuleIndex(data: SplitRuleIndex.encode(directCompiled))
        let strictDirectSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: strictSplit, policy: .split(directIdx), useL4FakeIP: true
        )
        let directExcluded = strictDirectSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertTrue(directExcluded.contains("127.0.0.0"))
        XCTAssertFalse(directExcluded.contains("223.5.5.5"))
        XCTAssertFalse(directExcluded.contains("119.29.29.29"))

        var stdSplit = strictSplit
        stdSplit.privacyMode = .standard
        let stdDirectSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: stdSplit, policy: .split(directIdx), useL4FakeIP: true
        )
        let stdDirectIncluded = stdDirectSettings.ipv4Settings?.includedRoutes?.map(\.destinationAddress) ?? []
        let stdDirectExcluded = stdDirectSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertTrue(stdDirectIncluded.contains("198.18.0.0"))
        XCTAssertTrue(stdDirectExcluded.contains("223.5.5.5"))
        XCTAssertTrue(stdDirectExcluded.contains("119.29.29.29"))

        // P1-2: Custom DNS set to 223.5.5.5 must not be excluded by direct DNS bypass routes.
        var customDirectDNS = UserSettings()
        customDirectDNS.routing.mode = .split
        customDirectDNS.addressFamily = .ipv4
        customDirectDNS.privacyMode = .standard
        customDirectDNS.customDNS = "223.5.5.5"
        let customDNSSettings = try TunnelNetworkSettings.makeNativeL3(
            endpoint: WARPEndpoint.fixtures[0], account: account, mtu: 1280,
            preferences: customDirectDNS, policy: .split(idx), useL4FakeIP: true
        )
        let customExcluded = customDNSSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? []
        XCTAssertFalse(customExcluded.contains("223.5.5.5"))
        XCTAssertTrue(customExcluded.contains("119.29.29.29"))
        XCTAssertTrue(customExcluded.contains("223.6.6.6"))
    }

    func testDomesticFamousDomainsFallbackDirectWithoutIPv6Leak() throws {
        let compiled = CompiledPacketFilter.make(finalAction: .direct, ips: [[], [], []], groups: [], names: [nil, nil, nil], revision: "r1")
        let index = try SplitRuleIndex(data: SplitRuleIndex.encode(compiled))
        let filter = L3PacketFilterRuntime(index: index, isGlobalMode: false, useFakeIP: true, useIPv6FakeIP: false)

        func makeIPv6DNSQuery(domain: String, qtype: UInt16) -> Data {
            var dns = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            for label in domain.split(separator: ".") {
                dns.append(UInt8(label.utf8.count))
                dns.append(contentsOf: label.utf8)
            }
            dns.append(0x00)
            dns.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
            let udpLen = UInt16(8 + dns.count)
            var pkt = Data(repeating: 0, count: 40 + Int(udpLen))
            pkt[0] = 0x60
            pkt[4] = UInt8(udpLen >> 8); pkt[5] = UInt8(udpLen & 0xFF)
            pkt[6] = 17; pkt[7] = 64
            pkt[23] = 2; pkt[39] = 1
            pkt[40] = 0xD0; pkt[41] = 0x01; pkt[42] = 0x00; pkt[43] = 53
            pkt[44] = UInt8(udpLen >> 8); pkt[45] = UInt8(udpLen & 0xFF)
            pkt.replaceSubrange(48..<pkt.count, with: dns)
            return pkt
        }

        for domain in ["www.baidu.com", "www.taobao.com", "www.bilibili.com", "v.qq.com", "dl.hdslb.com"] {
            if case .directDNS(let q, _, _) = filter.evaluateOutbound(makeIPv6DNSQuery(domain: domain, qtype: 1)) {
                XCTAssertEqual(q, domain)
            } else {
                XCTFail("Expected .directDNS for A query on \(domain)")
            }
            if case .localReply = filter.evaluateOutbound(makeIPv6DNSQuery(domain: domain, qtype: 28)) {} else {
                XCTFail("Expected NODATA localReply for AAAA on \(domain)")
            }
            if case .localReply = filter.evaluateOutbound(makeIPv6DNSQuery(domain: domain, qtype: 65)) {} else {
                XCTFail("Expected NODATA localReply for HTTPS/SVCB on \(domain)")
            }
        }

        // Pure FINAL policy: .cn domains must NOT be hardcoded to direct when FINAL = .reject.
        let rejectCompiled = CompiledPacketFilter.make(finalAction: .reject, ips: [[], [], []], groups: [], names: [nil, nil, nil], revision: "r2")
        let rejectIdx = try SplitRuleIndex(data: SplitRuleIndex.encode(rejectCompiled))
        let rejectFilter = L3PacketFilterRuntime(index: rejectIdx, isGlobalMode: false, useFakeIP: true, useIPv6FakeIP: false)
        XCTAssertNil(rejectFilter.matchDomainForSNI("example.cn"))
        if case .localReply = rejectFilter.evaluateOutbound(makeIPv6DNSQuery(domain: "example.cn", qtype: 1)) {} else {
            XCTFail("Expected NXDOMAIN localReply for unmatched .cn when FINAL = .reject")
        }
    }

    func testIPv6ExtensionHeaderDNSBlocked() {
        let filter = L3PacketFilterRuntime(compiled: .globalPassThrough(), isGlobalMode: true, useFakeIP: false, blockExternalDNS: true)
        // IPv6 (40B) + Hop-by-Hop ext header (8B, nextHdr=6 TCP) + TCP header (20B, dstPort=853)
        var pkt = Data(repeating: 0, count: 68)
        pkt[0] = 0x60
        pkt[5] = 28 // payload length
        pkt[6] = 0  // Hop-by-Hop Options
        pkt[7] = 64
        pkt[40] = 6 // next header = TCP
        pkt[41] = 0 // ext header length = (0 + 1) * 8 = 8 bytes
        pkt[48] = 0xC0; pkt[49] = 0x01 // srcPort
        pkt[50] = 0x03; pkt[51] = 0x55 // dstPort 853
        switch filter.evaluateOutbound(pkt) {
        case .drop: break
        default: XCTFail("Expected IPv6 TCP 853 behind Hop-by-Hop extension header to be dropped")
        }
    }

    func testChunkedAndEarlyTraceResponseParsing() {
        let traceBody = "fl=21f123\nh=one.one.one.one\nip=104.28.0.1\ncol=SJC\ncolo=SJC\nloc=US\nwarp=on\nkex=X25519\n"
        let chunkHex = String(traceBody.utf8.count, radix: 16)
        let chunkedPayload = Data("\(chunkHex)\r\n\(traceBody)\r\n0\r\n\r\n".utf8)
        let decoded = NodeQualityProbe.decodeChunkedBody(chunkedPayload)
        XCTAssertNotNil(decoded)
        XCTAssertEqual(decoded?.body, Data(traceBody.utf8))
        XCTAssertEqual(decoded?.consumed, chunkedPayload.count)
        XCTAssertTrue(NodeQualityProbe.isCompleteTraceBody(Data(traceBody.utf8)))

        let fullHTTP = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".utf8) + chunkedPayload
        XCTAssertTrue(NodeQualityProbe.verified(fullHTTP))
        XCTAssertEqual(NodeQualityProbe.parseLocation(fullHTTP)?.colo, "SJC")
    }

    func testPrivacyModeToggleDoesNotInvalidateMeasurementFingerprint() {
        var s = UserSettings()
        s.privacyMode = .off
        let fpOff = s.measurementFingerprint
        s.privacyMode = .standard
        let fpStd = s.measurementFingerprint
        s.privacyMode = .strict
        let fpStrict = s.measurementFingerprint
        XCTAssertEqual(fpOff, fpStd)
        XCTAssertEqual(fpStd, fpStrict)
    }

    func testCompileAndPublishHasNoHiddenBuiltInProxyDomains() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-pure-final-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        let store = SplitRuleStore(home: tmp)
        let compiled = try store.compileAndPublish(config: SplitRuleConfig.default())
        XCTAssertEqual(compiled.finalAction, .direct)
        XCTAssertTrue(compiled.effectiveDomainGroups.isEmpty)
        let index = try store.loadIndex()
        XCTAssertNil(index.domainMatch("www.youtube.com"))
        XCTAssertNil(index.domainMatch("googlevideo.com"))
    }

    func testPresetSeedV6MigratesProxyLiteToLoyalsoldierProxy() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-seed-v6-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        var legacy = SplitRuleConfig.default()
        legacy.presetSeedVersion = 5
        if let idx = legacy.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetOverseasProxyID }) {
            legacy.subscriptions[idx].url = "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/ProxyLite/ProxyLite.yaml"
            legacy.subscriptions[idx].lastUpdatedAt = Date()
        }
        let store = SplitRuleStore(home: tmp)
        try store.saveConfigChecked(legacy)
        let migrated = store.loadConfig()
        XCTAssertEqual(migrated.presetSeedVersion, SplitRuleConfig.currentPresetSeedVersion)
        let overseas = migrated.subscriptions.first(where: { $0.id == RuleSubscription.presetOverseasProxyID })
        XCTAssertEqual(overseas?.url, "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt")
        XCTAssertNil(overseas?.lastUpdatedAt)
    }

    func testPresetSeedV7MovesTopLogCustomGroupToBottomAboveFinal() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-seed-v7-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        var legacy = SplitRuleConfig.default()
        legacy.presetSeedVersion = 6
        let logGroup = RuleSubscription(
            id: RuleSubscription.logCustomGroupID,
            name: "日志自定义规则",
            url: "",
            action: .proxy,
            enabled: true,
            updateInterval: .manual,
            customIntervalHours: 24,
            isBuiltIn: false,
            lastUpdatedAt: Date(),
            ipCount: 0,
            domainCount: 1,
            lastError: nil,
            isCustom: true,
            customEntries: [CustomSplitRuleEntry(pattern: "example.com", matchType: .suffix, action: .proxy)]
        )
        legacy.subscriptions.insert(logGroup, at: 0)
        let store = SplitRuleStore(home: tmp)
        try store.saveConfigChecked(legacy)
        let migrated = store.loadConfig()
        XCTAssertEqual(migrated.presetSeedVersion, SplitRuleConfig.currentPresetSeedVersion)
        XCTAssertEqual(migrated.subscriptions.first?.id, RuleSubscription.presetAdBlockID)
        XCTAssertEqual(migrated.subscriptions.dropFirst().first?.id, RuleSubscription.logCustomGroupID)
    }

    func testPresetSeedV8RestoresAppleDirectBeforeOverseasProxy() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-seed-v8-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        var legacy = SplitRuleConfig.default()
        legacy.presetSeedVersion = 7
        legacy.subscriptions.removeAll { $0.id == RuleSubscription.presetAppleID }
        let store = SplitRuleStore(home: tmp)
        try store.saveConfigChecked(legacy)
        let migrated = store.loadConfig()
        XCTAssertEqual(migrated.presetSeedVersion, SplitRuleConfig.currentPresetSeedVersion)
        let appleIdx = try XCTUnwrap(migrated.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetAppleID }))
        let overseasIdx = try XCTUnwrap(migrated.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetOverseasProxyID }))
        XCTAssertLessThan(appleIdx, overseasIdx)
        XCTAssertEqual(migrated.subscriptions[appleIdx].action, .direct)
        XCTAssertEqual(migrated.subscriptions[appleIdx].url, "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt")
    }

    func testV3084MemoryBudgetsAndAsyncSwitchTransaction() throws {
        XCTAssertEqual(SplitRuleIndex.maxBytes, 16 * 1024 * 1024)
        var events: [String] = []
        let tx = TunnelSwitchTransaction(
            installUnionRoutes: {},
            closeConnections: { events.append("close") },
            reloadTarget: { events.append("reload") },
            installTargetRoutes: {},
            saveTarget: { events.append("save") },
            reloadPrevious: { events.append("rollback") },
            installPreviousRoutes: {},
            savePrevious: {}
        )
        let exp = expectation(description: "async tx")
        var txErr: Error?
        tx.performAsync(
            installUnionRoutesAsync: { cb in events.append("union"); cb(nil) },
            installTargetRoutesAsync: { cb in events.append("target"); cb(nil) },
            installPreviousRoutesAsync: { cb in events.append("prev"); cb(nil) },
            completion: { err in txErr = err; exp.fulfill() }
        )
        wait(for: [exp], timeout: 2.0)
        XCTAssertNil(txErr)
        XCTAssertEqual(events, ["union", "close", "reload", "close", "target", "save"])
    }

    func testV310RouteCaptureModeSummaryAndCounts() {
        XCTAssertEqual(RouteCaptureMode.global.summary, "global")
        XCTAssertEqual(RouteCaptureMode.kernelBypass(included: 120, budget: 1500, truncatedReject: 0).summary, "kernel-bypass(included=120/1500)")
        XCTAssertEqual(RouteCaptureMode.kernelBypass(included: 1500, budget: 1500, truncatedReject: 14).summary, "kernel-bypass(included=1500/1500, truncatedReject=14)")
        XCTAssertEqual(RouteCaptureMode.fullCapture(reason: "proxy-cidr-overflow").summary, "full-capture(reason=proxy-cidr-overflow)")
    }

    func testApplePresetOptionalPushDirectIncludesPushSubdomain() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-apple-push-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = SplitRuleStore(home: dir)
        var appleWithoutPush = RuleSubscription.defaultAppleDirect()
        appleWithoutPush.includeApplePushDirect = false
        let cfgOff = SplitRuleConfig(subscriptions: [appleWithoutPush], finalAction: .proxy, presetSeedVersion: SplitRuleConfig.currentPresetSeedVersion)
        let compiledOff = try store.compileAndPublish(config: cfgOff)
        XCTAssertFalse(compiledOff.effectiveDomainGroups.contains { $0.suffix.contains("push.apple.com") })

        var appleWithPush = RuleSubscription.defaultAppleDirect()
        appleWithPush.includeApplePushDirect = true
        let cfgOn = SplitRuleConfig(subscriptions: [appleWithPush], finalAction: .proxy, presetSeedVersion: SplitRuleConfig.currentPresetSeedVersion)
        let compiledOn = try store.compileAndPublish(config: cfgOn)
        XCTAssertTrue(compiledOn.effectiveDomainGroups.contains { group in group.action == RuleAction.direct && group.suffix.contains("push.apple.com") })
    }

    func testCustomDirectDNSLoopProtectionAndSingleSourceOfTruth() throws {
        var settings = UserSettings()
        XCTAssertEqual(settings.effectiveDirectDNSServers(excludingProxyV4: ["9.9.9.9"]), UserSettings.defaultDirectDNSServers)
        XCTAssertTrue(settings.effectiveDirectDNSPort53Escape(excludingProxyV4: ["9.9.9.9"]))

        // Custom LAN + public direct DNS filters loopback, FakeIP, tunnel-local, and proxy-DNS conflict.
        let parsed = UserSettings.parseCustomDirectDNS(
            "192.168.1.1, 127.0.0.1, 198.18.0.1, 172.16.0.2, 9.9.9.9, 223.5.5.5, 114.114.114.114, 119.29.29.29, 8.8.8.8",
            excludingProxyV4: ["9.9.9.9"]
        )
        XCTAssertEqual(parsed.valid, ["192.168.1.1", "223.5.5.5", "114.114.114.114", "119.29.29.29"])
        XCTAssertEqual(parsed.rejected, ["127.0.0.1", "198.18.0.1", "172.16.0.2", "9.9.9.9", "8.8.8.8"])

        settings.customDirectDNS = "192.168.1.1, 223.5.5.5"
        XCTAssertEqual(settings.effectiveDirectDNSServers(excludingProxyV4: ["9.9.9.9"]), ["192.168.1.1", "223.5.5.5"])
        XCTAssertFalse(settings.effectiveDirectDNSPort53Escape(excludingProxyV4: ["9.9.9.9"]))
        // If custom direct DNS completely conflicts with proxy DNS, fallback to default pool re-enables DoH escape.
        settings.customDirectDNS = "9.9.9.9"
        XCTAssertEqual(settings.effectiveDirectDNSServers(excludingProxyV4: ["9.9.9.9"]), UserSettings.defaultDirectDNSServers)
        XCTAssertTrue(settings.effectiveDirectDNSPort53Escape(excludingProxyV4: ["9.9.9.9"]))

        // Strict privacy mode disables direct DNS and DoH escape completely.
        settings.privacyMode = .strict
        XCTAssertEqual(settings.effectiveDirectDNSServers(excludingProxyV4: ["9.9.9.9"]), [])
        XCTAssertFalse(settings.effectiveDirectDNSPort53Escape(excludingProxyV4: ["9.9.9.9"]))

        // Backward-compatible Codable decoding when new fields are absent.
        let legacyJSON = Data("{}".utf8)
        let decoded = try JSONDecoder().decode(UserSettings.self, from: legacyJSON)
        XCTAssertEqual(decoded.customDirectDNS, "")
        XCTAssertTrue(decoded.directDNSPort53Escape)
    }

    func testWakeRebindPolicyRefreshesStaleNatAcrossShortSleepsWithCooldown() {
        // Fresh RX (< 50s) during short sleep (< 45s) on same interface -> skip rebind
        let fresh = WakeRebindPolicy.decide(
            reason: "wake",
            forceRebind: false,
            prevIfIndex: 23,
            currentIfIndex: 23,
            sleepSeconds: 18,
            nowBootSeconds: 1000,
            lastObservedRxBootSeconds: 960,
            lastWakeRebindBootSeconds: 0
        )
        XCTAssertEqual(fresh, .skipShortSleep)

        // Cumulative short wakes caused RX idle >= 50s -> proactively rebind
        let stale = WakeRebindPolicy.decide(
            reason: "wake",
            forceRebind: false,
            prevIfIndex: 23,
            currentIfIndex: 23,
            sleepSeconds: 18,
            nowBootSeconds: 1050,
            lastObservedRxBootSeconds: 960,
            lastWakeRebindBootSeconds: 800
        )
        XCTAssertEqual(stale, .rebind(staleRxSeconds: 90))

        // Within 30s wake rebind cooldown -> skip to avoid wake-storm thrashing
        let cooled = WakeRebindPolicy.decide(
            reason: "wake",
            forceRebind: false,
            prevIfIndex: 23,
            currentIfIndex: 23,
            sleepSeconds: 12,
            nowBootSeconds: 1065,
            lastObservedRxBootSeconds: 960,
            lastWakeRebindBootSeconds: 1050
        )
        XCTAssertEqual(cooled, .skipShortSleep)

        // Interface switch always rebinds
        let switched = WakeRebindPolicy.decide(
            reason: "wake",
            forceRebind: false,
            prevIfIndex: 23,
            currentIfIndex: 24,
            sleepSeconds: 5,
            nowBootSeconds: 1065,
            lastObservedRxBootSeconds: 1060,
            lastWakeRebindBootSeconds: 1060
        )
        XCTAssertEqual(switched, .rebind(staleRxSeconds: nil))

        // Clock skew (now < lastWakeRebind) must fail open rather than suppressing stale-RX rebind
        let skewed = WakeRebindPolicy.decide(
            reason: "wake",
            forceRebind: false,
            prevIfIndex: 23,
            currentIfIndex: 23,
            sleepSeconds: 10,
            nowBootSeconds: 1050,
            lastObservedRxBootSeconds: 960,
            lastWakeRebindBootSeconds: 1200
        )
        XCTAssertEqual(skewed, .rebind(staleRxSeconds: 90))

        // 55s RX idle across short sleep exceeds 50s router NAT threshold -> proactively rebind
        let routerNatStale = WakeRebindPolicy.decide(
            reason: "wake",
            forceRebind: false,
            prevIfIndex: 23,
            currentIfIndex: 23,
            sleepSeconds: 18,
            nowBootSeconds: 1015,
            lastObservedRxBootSeconds: 960,
            lastWakeRebindBootSeconds: 800
        )
        XCTAssertEqual(routerNatStale, .rebind(staleRxSeconds: 55))

        // Non-finite rxIdleSeconds must clamp safely to Int.max without IEEE-754 Int(Double(Int.max)) trap
        let nonFinite = WakeRebindPolicy.decide(
            reason: "wake",
            forceRebind: false,
            prevIfIndex: 23,
            currentIfIndex: 23,
            sleepSeconds: 10,
            nowBootSeconds: .infinity,
            lastObservedRxBootSeconds: 960,
            lastWakeRebindBootSeconds: 0
        )
        XCTAssertEqual(nonFinite, .rebind(staleRxSeconds: Int.max))
    }

    func testWatchdogFlappingPolicyDualWindowEscalation() {
        // Burst flapping: 2 prior rebuilds within 180s -> 3rd escalates immediately
        var history: [TimeInterval] = [1000, 1077]
        WatchdogFlappingPolicy.prune(&history, now: 1150)
        XCTAssertTrue(WatchdogFlappingPolicy.shouldEscalateToStage2(priorRebuildUptimes: history, now: 1150))

        // Evening-peak chronic flapping: spaced >180s apart (short window has <2),
        // but 3 prior rebuilds within 600s -> 4th escalates to Stage-2 failover
        var chronic: [TimeInterval] = [1000, 1077, 1322]
        WatchdogFlappingPolicy.prune(&chronic, now: 1511)
        XCTAssertEqual(chronic.count, 3)
        XCTAssertTrue(WatchdogFlappingPolicy.shouldEscalateToStage2(priorRebuildUptimes: chronic, now: 1511))

        // Non-finite `now` must not wipe valid history
        WatchdogFlappingPolicy.prune(&chronic, now: .infinity)
        XCTAssertEqual(chronic.count, 3)

        // Rebuilds older than 600s are pruned and do not trigger false escalation
        WatchdogFlappingPolicy.prune(&chronic, now: 2200)
        XCTAssertTrue(chronic.isEmpty)
        XCTAssertFalse(WatchdogFlappingPolicy.shouldEscalateToStage2(priorRebuildUptimes: chronic, now: 2200))
    }

    func testStallIdleGapPolicyResetsStaleAnchorAfterQuietPeriod() {
        XCTAssertFalse(StallIdleGapPolicy.shouldResetStaleAnchor(nowMs: 25_000, lastTxActivityMs: 10_000))
        XCTAssertTrue(StallIdleGapPolicy.shouldResetStaleAnchor(nowMs: 293_000, lastTxActivityMs: 10_000))
        XCTAssertFalse(StallIdleGapPolicy.shouldResetStaleAnchor(nowSeconds: 120.0, lastTxActivitySeconds: 95.0))
        XCTAssertTrue(StallIdleGapPolicy.shouldResetStaleAnchor(nowSeconds: 380.0, lastTxActivitySeconds: 95.0))
    }

    func testRestoredTunnelFastPathPolicyEnforcesProxyHealthAndGuards() {
        let healthy = RestoredTunnelHealth(
            proxyRxPackets: 12,
            lastRxAgeMs: 4_500,
            txStalled: false,
            isNetworkSuspended: false,
            isEngineSleeping: false
        )
        XCTAssertTrue(RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: healthy, restoredVerifyFailCount: 0))
        XCTAssertFalse(RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: healthy, restoredVerifyFailCount: 1))

        let zeroProxyRx = RestoredTunnelHealth(proxyRxPackets: 0, lastRxAgeMs: 1_000, txStalled: false, isNetworkSuspended: false, isEngineSleeping: false)
        XCTAssertFalse(RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: zeroProxyRx, restoredVerifyFailCount: 0))

        let staleRx = RestoredTunnelHealth(proxyRxPackets: 50, lastRxAgeMs: 45_000, txStalled: false, isNetworkSuspended: false, isEngineSleeping: false)
        XCTAssertFalse(RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: staleRx, restoredVerifyFailCount: 0))

        let stalled = RestoredTunnelHealth(proxyRxPackets: 50, lastRxAgeMs: 2_000, txStalled: true, isNetworkSuspended: false, isEngineSleeping: false)
        XCTAssertFalse(RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: stalled, restoredVerifyFailCount: 0))

        let suspended = RestoredTunnelHealth(proxyRxPackets: 50, lastRxAgeMs: 2_000, txStalled: false, isNetworkSuspended: true, isEngineSleeping: false)
        XCTAssertFalse(RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: suspended, restoredVerifyFailCount: 0))

        let sleeping = RestoredTunnelHealth(proxyRxPackets: 50, lastRxAgeMs: 2_000, txStalled: false, isNetworkSuspended: false, isEngineSleeping: true)
        XCTAssertFalse(RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: sleeping, restoredVerifyFailCount: 0))
    }

    func testAnyTLSReadinessStateTransitions() {
        let empty = AnyTLSReadinessState.evaluate(
            usableNodeCount: 0, subscriptionCount: 0, manualNodeCount: 0, hasRemoteSubscriptionURL: false
        )
        XCTAssertEqual(empty, .empty)
        XCTAssertFalse(empty.canConnect)
        XCTAssertFalse(empty.canRefreshRemote)
        XCTAssertFalse(empty.canTriggerHomeRefresh)
        XCTAssertFalse(empty.canMeasure)

        let remoteEmpty = AnyTLSReadinessState.evaluate(
            usableNodeCount: 0, subscriptionCount: 1, manualNodeCount: 0, hasRemoteSubscriptionURL: true
        )
        XCTAssertEqual(remoteEmpty, .remoteEmpty)
        XCTAssertFalse(remoteEmpty.canConnect)
        XCTAssertTrue(remoteEmpty.canRefreshRemote)
        XCTAssertTrue(remoteEmpty.canTriggerHomeRefresh)
        XCTAssertFalse(remoteEmpty.canMeasure)

        let localEmpty = AnyTLSReadinessState.evaluate(
            usableNodeCount: 0, subscriptionCount: 1, manualNodeCount: 0, hasRemoteSubscriptionURL: false
        )
        XCTAssertEqual(localEmpty, .localEmpty)
        XCTAssertFalse(localEmpty.canConnect)
        XCTAssertFalse(localEmpty.canRefreshRemote)
        XCTAssertFalse(localEmpty.canTriggerHomeRefresh)
        XCTAssertFalse(localEmpty.canMeasure)

        let localReady = AnyTLSReadinessState.evaluate(
            usableNodeCount: 2, subscriptionCount: 0, manualNodeCount: 2, hasRemoteSubscriptionURL: false
        )
        XCTAssertEqual(localReady, .localOnlyReady(nodeCount: 2))
        XCTAssertTrue(localReady.canConnect)
        XCTAssertFalse(localReady.canRefreshRemote)
        XCTAssertTrue(localReady.canTriggerHomeRefresh)
        XCTAssertTrue(localReady.canMeasure)

        let remoteReady = AnyTLSReadinessState.evaluate(
            usableNodeCount: 5, subscriptionCount: 1, manualNodeCount: 0, hasRemoteSubscriptionURL: true
        )
        XCTAssertEqual(remoteReady, .remoteReady(nodeCount: 5))
        XCTAssertTrue(remoteReady.canConnect)
        XCTAssertTrue(remoteReady.canRefreshRemote)
        XCTAssertTrue(remoteReady.canTriggerHomeRefresh)
        XCTAssertTrue(remoteReady.canMeasure)
    }

    func testTunnelRuntimeTelemetryRestoredHealthFallback() throws {
        let sid = UUID()
        let base = Date(timeIntervalSince1970: 1_700_000_000)
        let fresh = TunnelRuntimeTelemetry(
            updatedAt: base,
            rssMiB: 7.2,
            endpointLabel: "wg:8.39.125.131:854",
            anytlsOutbounds: [],
            sessionID: sid,
            proxyRxPackets: 120,
            lastRxAgeMs: 1_200,
            txStalled: false,
            isNetworkSuspended: false,
            isEngineSleeping: false
        )
        let h = fresh.restoredHealth(for: sid, now: base.addingTimeInterval(10.0))
        XCTAssertNotNil(h)
        XCTAssertEqual(h?.proxyRxPackets, 120)
        XCTAssertEqual(h?.lastRxAgeMs, 11_200)
        XCTAssertTrue(RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: h!, restoredVerifyFailCount: 0))

        // Session mismatch must fail closed.
        XCTAssertNil(fresh.restoredHealth(for: UUID(), now: base.addingTimeInterval(5.0)))

        // Stale telemetry (>60s old) must fail closed.
        XCTAssertNil(fresh.restoredHealth(for: sid, now: base.addingTimeInterval(65.0)))

        // Overflow-safe addition when lastRxAgeMs is UInt64.max.
        let hugeAge = TunnelRuntimeTelemetry(
            updatedAt: base,
            rssMiB: 7.0,
            endpointLabel: "wg:1.2.3.4:443",
            anytlsOutbounds: [],
            sessionID: sid,
            proxyRxPackets: 10,
            lastRxAgeMs: UInt64.max,
            txStalled: false,
            isNetworkSuspended: false,
            isEngineSleeping: false
        )
        XCTAssertEqual(hugeAge.restoredHealth(for: sid, now: base.addingTimeInterval(3.0))?.lastRxAgeMs, UInt64.max)

        // Legacy payload without optional health fields decodes cleanly and returns nil restoredHealth.
        let legacy = TunnelRuntimeTelemetry(updatedAt: base, rssMiB: 6.5, endpointLabel: "wg:1.2.3.4:443", anytlsOutbounds: [])
        let data = try JSONEncoder().encode(legacy)
        let decoded = try JSONDecoder().decode(TunnelRuntimeTelemetry.self, from: data)
        XCTAssertNil(decoded.restoredHealth(for: sid, now: base))
    }

    func testAdaptiveWaveControllerTiersAndHysteresis() {
        // Wi-Fi starts at Tier 0 (64, 200us)
        var wifi = AdaptiveWaveController(isCellular: false)
        XCTAssertEqual(wifi.currentProfile.tier, 0)
        XCTAssertEqual(wifi.currentProfile.batchSize, 64)

        // 0 passed with elapsed >= 500ms drops 2 tiers -> Tier 2 (16) and requests cooldown
        XCTAssertTrue(wifi.recordWave(tested: 64, passed: 0, elapsedMs: 900))
        XCTAssertEqual(wifi.currentProfile.tier, 2)
        XCTAssertEqual(wifi.currentProfile.batchSize, 16)

        // Single healthy wave (>= 25%) does NOT step back up yet (hysteresis = 2)
        XCTAssertFalse(wifi.recordWave(tested: 16, passed: 6, elapsedMs: 300))
        XCTAssertEqual(wifi.currentProfile.tier, 2)

        // Second consecutive healthy wave steps up by 1 -> Tier 1 (32)
        XCTAssertFalse(wifi.recordWave(tested: 16, passed: 5, elapsedMs: 280))
        XCTAssertEqual(wifi.currentProfile.tier, 1)

        // Cellular starts at Tier 1 (32) and never steps above Tier 1
        var cell = AdaptiveWaveController(isCellular: true)
        XCTAssertEqual(cell.currentProfile.tier, 1)
        XCTAssertFalse(cell.recordWave(tested: 32, passed: 16, elapsedMs: 250))
        XCTAssertFalse(cell.recordWave(tested: 32, passed: 16, elapsedMs: 250))
        XCTAssertEqual(cell.currentProfile.tier, 1)

        // Low pass rate (< 10%) drops 1 tier -> Tier 2
        XCTAssertFalse(cell.recordWave(tested: 32, passed: 2, elapsedMs: 400))
        XCTAssertEqual(cell.currentProfile.tier, 2)

        // Negative passed must clamp to 0 and back off safely
        XCTAssertTrue(cell.recordWave(tested: 16, passed: -5, elapsedMs: 600))
        XCTAssertEqual(cell.currentProfile.tier, 3)
    }

    func testNodeDegradationTrackerGuardsAndEscalation() {
        var tracker = NodeDegradationTracker()
        tracker.recordHandoverOrWake(bootNow: 100.0)

        // Within 12s post-handover grace window -> must not trigger
        let graceSample = NodeDegradationSample(
            bootNow: 108.0, endpointKey: "wg:1.2.3.4:443", isAnyTLS: false,
            proxyRxPackets: 0, proxyRxBytes: 0, wgHandshakeFailures: 5,
            dnsProxyTimeouts: 0, proxyErrors: 0, anytlsPrimaryBreakerOpen: false, anytlsHandshakeFailures: 0
        )
        XCTAssertEqual(tracker.evaluate(sample: graceSample, autoFailoverEnabled: true, physicalNetworkSatisfied: true), .none)

        // Anchor at t=120
        let anchor = NodeDegradationSample(
            bootNow: 120.0, endpointKey: "wg:1.2.3.4:443", isAnyTLS: false,
            proxyRxPackets: 10, proxyRxBytes: 2048, wgHandshakeFailures: 0,
            dnsProxyTimeouts: 0, proxyErrors: 0, anytlsPrimaryBreakerOpen: false, anytlsHandshakeFailures: 0
        )
        XCTAssertEqual(tracker.evaluate(sample: anchor, autoFailoverEnabled: true, physicalNetworkSatisfied: true), .none)

        // WG handshake failure burst (+3 within 20s, 0 RX delta) -> direct stage2Failover
        let burst = NodeDegradationSample(
            bootNow: 132.0, endpointKey: "wg:1.2.3.4:443", isAnyTLS: false,
            proxyRxPackets: 10, proxyRxBytes: 2048, wgHandshakeFailures: 3,
            dnsProxyTimeouts: 0, proxyErrors: 0, anytlsPrimaryBreakerOpen: false, anytlsHandshakeFailures: 0
        )
        if case .stage2Failover = tracker.evaluate(sample: burst, autoFailoverEnabled: true, physicalNetworkSatisfied: true) {
            // expected
        } else {
            XCTFail("Expected direct stage2Failover on WG handshake failure burst")
        }

        // Disabled autoFailover must never trigger
        let anytlsAnchor = NodeDegradationSample(
            bootNow: 200.0, endpointKey: "glados:TW-01", isAnyTLS: true,
            proxyRxPackets: 20, proxyRxBytes: 4096, wgHandshakeFailures: 0,
            dnsProxyTimeouts: 0, proxyErrors: 0, anytlsPrimaryBreakerOpen: false, anytlsHandshakeFailures: 0
        )
        XCTAssertEqual(tracker.evaluate(sample: anytlsAnchor, autoFailoverEnabled: true, physicalNetworkSatisfied: true), .none)
        let breakerOpen = NodeDegradationSample(
            bootNow: 205.0, endpointKey: "glados:TW-01", isAnyTLS: true,
            proxyRxPackets: 20, proxyRxBytes: 4096, wgHandshakeFailures: 0,
            dnsProxyTimeouts: 0, proxyErrors: 0, anytlsPrimaryBreakerOpen: true, anytlsHandshakeFailures: 3
        )
        XCTAssertEqual(tracker.evaluate(sample: breakerOpen, autoFailoverEnabled: false, physicalNetworkSatisfied: true), .none)
        if case .stage2Failover = tracker.evaluate(sample: breakerOpen, autoFailoverEnabled: true, physicalNetworkSatisfied: true) {
            // expected
        } else {
            XCTFail("Expected direct stage2Failover when AnyTLS primary breaker is open with >=3 failures")
        }

        // Fresh tracker with bootNow < 12.0 (no prior handover) must NOT be suppressed by grace window
        var fresh = NodeDegradationTracker()
        let t1 = NodeDegradationSample(
            bootNow: 2.0, endpointKey: "wg:1.2.3.4:443", isAnyTLS: false,
            proxyRxPackets: 0, proxyRxBytes: 0, wgHandshakeFailures: 0,
            dnsProxyTimeouts: 0, proxyErrors: 0, anytlsPrimaryBreakerOpen: false, anytlsHandshakeFailures: 0
        )
        XCTAssertEqual(fresh.evaluate(sample: t1, autoFailoverEnabled: true, physicalNetworkSatisfied: true), .none)
        let t2 = NodeDegradationSample(
            bootNow: 6.0, endpointKey: "wg:1.2.3.4:443", isAnyTLS: false,
            proxyRxPackets: 0, proxyRxBytes: 0, wgHandshakeFailures: 3,
            dnsProxyTimeouts: 0, proxyErrors: 0, anytlsPrimaryBreakerOpen: false, anytlsHandshakeFailures: 0
        )
        if case .stage2Failover = fresh.evaluate(sample: t2, autoFailoverEnabled: true, physicalNetworkSatisfied: true) {
            // expected
        } else {
            XCTFail("Expected fresh tracker without handover to evaluate immediately even when bootNow < 12s")
        }
    }

    func testSubscriptionCountQuotaGuardrailAllowsUpdateButRejectsOverflow() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-sub-quota-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = GLaDOSSubscriptionStore(home: dir, secretStore: InMemorySecretStore())
        let sample = "anytls://secret@example.com:443#NodeA"
        var firstID: String?
        for i in 0..<GLaDOSSubscriptionStore.maxSubscriptionCount {
            let bundle = try store.importContent(sample, name: "Sub\(i)")
            if firstID == nil { firstID = bundle.id }
        }
        // Updating an existing subscription at the cap must still succeed
        XCTAssertNoThrow(try store.importContent(sample, subscriptionID: firstID, name: "Sub0-Updated"))
        // Adding a brand-new subscription beyond the cap must throw -101
        XCTAssertThrowsError(try store.importContent(sample, name: "SubOverflow")) { err in
            let ns = err as NSError
            XCTAssertEqual(ns.domain, "GLaDOSSubscriptionStore")
            XCTAssertEqual(ns.code, -101)
        }
    }
}
