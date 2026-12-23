import XCTest
@testable import DSVPN

final class M4ReleaseReadinessTests: XCTestCase {
    func testRustOutboundSlotConfigJSONMatchesRustSchema() throws {
        let slot = RustOutboundSlotConfig(
            slot: 1,
            id: "node-1",
            label: "JP-Express-X5-01",
            kind: "anytls",
            server: "jp.example.net",
            port: 2577,
            password: "secret",
            sni: "152734.default.cloudflare.systems",
            alpn: ["h2", "http/1.1"],
            insecure: true,
            udp: true,
            idleCheckSecs: 30,
            idleTimeoutSecs: 30,
            minIdleSession: 0
        )
        let data = try JSONEncoder().encode(slot)
        let dict = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(dict["slot"] as? Int, 1)
        XCTAssertEqual(dict["idle_check_secs"] as? Int, 30)
        XCTAssertEqual(dict["idle_timeout_secs"] as? Int, 30)
        XCTAssertEqual(dict["min_idle_session"] as? Int, 0)
        XCTAssertNil(dict["idleCheckSecs"])
    }

    func testGLaDOSBypassDomainsIncludeCoreInfra() {
        XCTAssertEqual(
            Set(GLaDOSBypassDomains.all),
            Set([".dnsbot.net", ".gladns.com", ".gladns.net", ".glados-config.com", ".glados-config.net"])
        )
    }

    func testSplitRuleIndexV2EncodesPinnedSlotAndFallbackPolicy() throws {
        let group = SplitDomainGroup(
            action: .proxy,
            outboundSlot: 3,
            fallbackPolicy: 1,
            exact: ["api.openai.com"],
            suffix: ["openai.com"],
            keyword: []
        )
        let compiled = CompiledPacketFilter.make(
            finalAction: .direct,
            ips: [[], [], []],
            groups: [group],
            names: [nil, "AI 专线", nil],
            revision: ""
        )
        let data = try SplitRuleIndex.encode(compiled)
        let index = try SplitRuleIndex(data: data, verifyDigest: true)
        let decision = index.domainMatchDecision("chat.openai.com")
        XCTAssertEqual(decision?.action, .proxy)
        XCTAssertEqual(decision?.outboundSlot, 3)
        XCTAssertEqual(decision?.fallbackPolicy, 1)
    }

    func testDiagnosticsRingBufferCapIs256KiB() {
        XCTAssertEqual(Diagnostics.ringBufferLimitBytes, 256 * 1024)
    }

    func testTunnelRuntimeTelemetryDecodesRustSchemaAndMemoryTiers() throws {
        let json = """
        [{"outbound_id":0,"label":"TW-Balancer-03","active_tls_sessions":2,"active_mux_streams":5,"active_uot_nat":1,"icmp443_rejects":12,"uot_tx_packets":40,"uot_rx_packets":38,"breaker_state":"closed","uot_downgrade_state":"v2"}]
        """
        let items = try JSONDecoder().decode([AnyTLSOutboundMetrics].self, from: Data(json.utf8))
        XCTAssertEqual(items.count, 1)
        XCTAssertEqual(items[0].outboundID, 0)
        XCTAssertEqual(items[0].activeTLSSessions, 2)
        XCTAssertEqual(items[0].icmp443Rejects, 12)
        XCTAssertEqual(items[0].uotDowngradeState, "v2")

        let normal = TunnelRuntimeTelemetry(updatedAt: Date(), rssMiB: 14.5, endpointLabel: "glados:TW-Balancer-03", anytlsOutbounds: items)
        let elevated = TunnelRuntimeTelemetry(updatedAt: Date(), rssMiB: 28.0, endpointLabel: "glados:TW-Balancer-03", anytlsOutbounds: items)
        let critical = TunnelRuntimeTelemetry(updatedAt: Date(), rssMiB: 34.0, endpointLabel: "glados:TW-Balancer-03", anytlsOutbounds: items)
        XCTAssertEqual(normal.memoryTier, .normal)
        XCTAssertEqual(elevated.memoryTier, .elevated)
        XCTAssertEqual(critical.memoryTier, .critical)
    }

    func testConnectionLocationNeverEmitsFlagEmojiScalars() throws {
        let loc = try XCTUnwrap(ConnectionLocation(trace: Data("loc=JP\ncolo=NRT\nwarp=on\n".utf8)))
        for lang in [AppLanguage.simplifiedChinese, .traditionalChinese, .english, .persian] {
            let text = loc.localizedLabel(in: lang)
            XCTAssertFalse(text.unicodeScalars.contains { (0x1F1E6...0x1F1FF).contains($0.value) })
        }
    }
}
