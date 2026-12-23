import XCTest
@testable import DSVPN

final class M2SubscriptionTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("M2SubscriptionTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    func testParseSingboxJSONMixedCertAndGroups() throws {
        let json = """
        {
          "outbounds": [
            {
              "type": "selector",
              "tag": "Default Proxy",
              "outbounds": ["Auto", "JP-Express-X5-01", "US Fixed IP 01"],
              "default": "Auto"
            },
            {
              "type": "urltest",
              "tag": "Auto",
              "outbounds": ["JP-Express-X5-01", "US Fixed IP 01"],
              "url": "https://www.gstatic.com/generate_204",
              "interval": "3m",
              "tolerance": 50
            },
            {
              "type": "anytls",
              "tag": "JP-Express-X5-01",
              "server": "jp-node.example.net",
              "server_port": 2577,
              "password": "secret-password-1",
              "idle_session_check_interval": "30s",
              "idle_session_timeout": "30s",
              "min_idle_session": 0,
              "tls": {
                "enabled": true,
                "server_name": "152734.default.cloudflare.systems",
                "insecure": true,
                "alpn": ["h2", "http/1.1"]
              }
            },
            {
              "type": "anytls",
              "tag": "US Fixed IP 01",
              "server": "us-node.example.net",
              "server_port": 443,
              "password": "secret-password-2",
              "idle_session_check_interval": "30s",
              "idle_session_timeout": "30s",
              "min_idle_session": 0,
              "tls": {
                "enabled": true,
                "server_name": "framedump.net",
                "insecure": false,
                "alpn": ["h2", "http/1.1"]
              }
            }
          ]
        }
        """

        let bundle = try GLaDOSSubscriptionParser.parse(
            text: json,
            userinfoHeader: "upload=1024; download=2048; total=107374182400; expire=1893456000"
        )
        XCTAssertEqual(bundle.format, .singbox)
        XCTAssertEqual(bundle.nodes.count, 2)
        XCTAssertEqual(bundle.groups.count, 2)
        XCTAssertEqual(bundle.bypassDomains, GLaDOSBypassDomains.all)
        XCTAssertEqual(bundle.uploadBytes, 1024)
        XCTAssertEqual(bundle.downloadBytes, 2048)
        XCTAssertEqual(bundle.totalBytes, 107_374_182_400)
        XCTAssertEqual(bundle.remainingBytes, 107_374_182_400 - 3072)

        let jp = bundle.nodes[0]
        XCTAssertEqual(jp.port, 2577)
        XCTAssertTrue(jp.insecure)
        XCTAssertEqual(jp.trafficMultiplier, 5.0)
        XCTAssertEqual(jp.regionCode, "JP")
        XCTAssertFalse(jp.isFixedIP)
        XCTAssertEqual(jp.keepaliveCheckIntervalSeconds, 30)
        XCTAssertEqual(jp.sni, "152734.default.cloudflare.systems")

        let us = bundle.nodes[1]
        XCTAssertEqual(us.port, 443)
        XCTAssertFalse(us.insecure)
        XCTAssertEqual(us.trafficMultiplier, 1.0)
        XCTAssertEqual(us.regionCode, "US")
        XCTAssertTrue(us.isFixedIP)
        XCTAssertEqual(us.sni, "framedump.net")

        XCTAssertEqual(bundle.groups[0].type, .select)
        XCTAssertEqual(bundle.groups[0].defaultProxy, "Auto")
        XCTAssertEqual(bundle.groups[1].type, .urlTest)
        XCTAssertEqual(bundle.groups[1].intervalSeconds, 180)
    }

    func testParseMihomoYAMLFlowAndBlockStyles() throws {
        let yaml = """
        mixed-port: 7890
        proxies:
          - { name: "SG-Express-X5-01", type: anytls, server: sg.example.net, port: 2577, password: "pw1", udp: true, udp-over-tcp: true, idle-session-check-interval: 30, idle-session-timeout: 30, min-idle-session: 0, sni: "152734.default.cloudflare.systems", alpn: [h2, http/1.1], skip-cert-verify: true }
          - name: "TW-Node-02"
            type: anytls
            server: tw.example.net
            port: 443
            password: "pw2"
            udp: true
            udp-over-tcp: true
            idle-session-check-interval: 45
            idle-session-timeout: 60
            min-idle-session: 1
            sni: framedump.net
            alpn:
              - h2
              - http/1.1
            skip-cert-verify: false
        proxy-groups:
          - name: "Default Proxy"
            type: select
            proxies:
              - "Auto"
              - "SG-Express-X5-01"
              - "TW-Node-02"
          - name: "Auto"
            type: url-test
            proxies: ["SG-Express-X5-01", "TW-Node-02"]
            url: "https://www.gstatic.com/generate_204"
            interval: 300
        """

        let bundle = try GLaDOSSubscriptionParser.parse(text: yaml)
        XCTAssertEqual(bundle.format, .mihomo)
        XCTAssertEqual(bundle.nodes.count, 2)
        XCTAssertEqual(bundle.groups.count, 2)

        let sg = bundle.nodes[0]
        XCTAssertEqual(sg.tag, "SG-Express-X5-01")
        XCTAssertEqual(sg.port, 2577)
        XCTAssertTrue(sg.insecure)
        XCTAssertEqual(sg.trafficMultiplier, 5.0)
        XCTAssertEqual(sg.regionCode, "SG")
        XCTAssertEqual(sg.alpn, ["h2", "http/1.1"])

        let tw = bundle.nodes[1]
        XCTAssertEqual(tw.tag, "TW-Node-02")
        XCTAssertEqual(tw.port, 443)
        XCTAssertFalse(tw.insecure)
        XCTAssertEqual(tw.keepaliveCheckIntervalSeconds, 45)
        XCTAssertEqual(tw.keepaliveTimeoutSeconds, 60)
        XCTAssertEqual(tw.minIdleSession, 1)
        XCTAssertEqual(tw.regionCode, "TW")

        XCTAssertEqual(bundle.groups[0].proxies, ["Auto", "SG-Express-X5-01", "TW-Node-02"])
        XCTAssertEqual(bundle.groups[1].type, .urlTest)
        XCTAssertEqual(bundle.groups[1].intervalSeconds, 300)
    }

    func testParseShadowrocketBase64AndURI() throws {
        let raw = """
        REMARKS=GLaDOS
        anytls://my-secret@hk1.example.net:2577?peer=152734.default.cloudflare.systems&insecure=1&alpn=h2,http/1.1&udp=1&keepalive=30,30,0#HK-Standard-01
        anytls://my-secret@jp1.example.net:443?peer=framedump.net&insecure=0&alpn=h2&udp=1&keepalive=20,40,1#JP-Express-X5%20Pro
        """
        // Test unpadded URL-safe Base64 decoding
        let b64 = Data(raw.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        let bundle = try GLaDOSSubscriptionParser.parse(text: b64)
        XCTAssertEqual(bundle.format, .shadowrocket)
        XCTAssertEqual(bundle.name, "GLaDOS")
        XCTAssertEqual(bundle.nodes.count, 2)

        let hk = bundle.nodes[0]
        XCTAssertEqual(hk.tag, "HK-Standard-01")
        XCTAssertEqual(hk.password, "my-secret")
        XCTAssertTrue(hk.insecure)
        XCTAssertEqual(hk.regionCode, "HK")
        XCTAssertEqual(hk.trafficMultiplier, 1.0)

        let jp = bundle.nodes[1]
        XCTAssertEqual(jp.tag, "JP-Express-X5 Pro")
        XCTAssertFalse(jp.insecure)
        XCTAssertEqual(jp.keepaliveCheckIntervalSeconds, 20)
        XCTAssertEqual(jp.keepaliveTimeoutSeconds, 40)
        XCTAssertEqual(jp.minIdleSession, 1)
        XCTAssertEqual(jp.trafficMultiplier, 5.0)
    }

    func testStoreRedactsSecretsFromDiskAndPrunesDeletedSlot() throws {
        let secretStore = InMemorySecretStore()
        let store = GLaDOSSubscriptionStore(home: tempDir, secretStore: secretStore)

        let raw = """
        REMARKS=GLaDOS
        anytls://top-secret-pw@jp.example.net:2577?peer=152734.default.cloudflare.systems&insecure=1&alpn=h2,http/1.1&udp=1&keepalive=30,30,0#JP-Express-X5-01
        """
        let subURL = URL(string: "https://update.glados-config.com/mihomo/token123")!
        let bundle = try store.importContent(raw, subscriptionURL: subURL)
        let node = try XCTUnwrap(bundle.nodes.first)

        try store.assignSlot(1, nodeID: node.id)
        let slotConfigs = store.buildRustOutboundSlots()
        XCTAssertEqual(slotConfigs.count, 1)
        XCTAssertEqual(slotConfigs[0].slot, 1)
        XCTAssertEqual(slotConfigs[0].password, "top-secret-pw")

        // Verify disk JSON does NOT contain plaintext password or subscription URL.
        let diskText = try String(contentsOf: tempDir.appendingPathComponent(GLaDOSSubscriptionStore.filename), encoding: .utf8)
        XCTAssertFalse(diskText.contains("top-secret-pw"))
        XCTAssertFalse(diskText.contains("token123"))

        // Verify reloading from disk + SecretStore restores password and slot.
        let reloaded = GLaDOSSubscriptionStore(home: tempDir, secretStore: secretStore)
        XCTAssertEqual(reloaded.node(forSlot: 1)?.password, "top-secret-pw")
        XCTAssertEqual(reloaded.subscriptionURL(for: bundle.id), subURL)

        // Verify deleting pinned node clears Slot 1 (triggering Q5 fallback in OutboundPool).
        try reloaded.deleteNode(id: node.id)
        XCTAssertNil(reloaded.node(forSlot: 1))
        XCTAssertTrue(reloaded.buildRustOutboundSlots().isEmpty)
    }

    func testParserRejectsEmptyAndInvalidInputs() {
        XCTAssertThrowsError(try GLaDOSSubscriptionParser.parse(text: "   ")) { err in
            XCTAssertEqual(err as? GLaDOSParserError, .emptyInput)
        }
        XCTAssertThrowsError(try GLaDOSSubscriptionParser.parse(text: "{not json")) { err in
            XCTAssertEqual(err as? GLaDOSParserError, .invalidJSON)
        }
        XCTAssertThrowsError(try GLaDOSSubscriptionParser.parseSingleURI("vmess://abc")) { err in
            guard case .invalidURI = err as? GLaDOSParserError else {
                return XCTFail("Expected invalidURI, got \(err)")
            }
        }
    }

    func testImportRollsBackStateAndDiskWhenSecretStoreFails() throws {
        struct FailingSecretStore: SecretStoring {
            func readSecret(account: String) throws -> Data? { nil }
            func writeSecret(_ data: Data, account: String) throws {
                throw SecretStoreError.keychainStatus(-34018)
            }
            func deleteSecret(account: String) throws {}
        }

        let store = GLaDOSSubscriptionStore(home: tempDir, secretStore: FailingSecretStore())
        let raw = "anytls://pw123@jp.example.net:443?sni=example.com#JP-01"

        XCTAssertThrowsError(try store.importContent(raw)) { err in
            XCTAssertEqual(err as? SecretStoreError, .keychainStatus(-34018))
            XCTAssertTrue(err.localizedDescription.contains("-34018"))
        }

        XCTAssertTrue(store.snapshot.subscriptions.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: tempDir.appendingPathComponent(GLaDOSSubscriptionStore.filename).path))
    }

    func testKeychainSecretStorePersistsViaFallbackDirectoryWhenEntitlementMissing() throws {
        let fallbackDir = tempDir.appendingPathComponent("secret-fallback", isDirectory: true)
        let store = KeychainSecretStore(
            service: "com.DSVPN.test.\(UUID().uuidString)",
            fallbackDirectory: fallbackDir
        )
        let payload = Data("p12-resigned-secret".utf8)
        try store.writeSecret(payload, account: "glados.subscriptions.secrets.v1")
        XCTAssertEqual(try store.readSecret(account: "glados.subscriptions.secrets.v1"), payload)

        let updated = Data("p12-resigned-secret-v2".utf8)
        try store.writeSecret(updated, account: "glados.subscriptions.secrets.v1")
        XCTAssertEqual(try store.readSecret(account: "glados.subscriptions.secrets.v1"), updated)

        try store.deleteSecret(account: "glados.subscriptions.secrets.v1")
        XCTAssertNil(try store.readSecret(account: "glados.subscriptions.secrets.v1"))
    }

    func testAnyTLSNodeChineseDisplayNameAndPreGrouping() throws {
        let us = AnyTLSNode(tag: "US-Balancer", server: "us.example.com", port: 443, password: "pw")
        XCTAssertEqual(us.defaultGroupID, "region:US")
        XCTAssertEqual(us.localizedDisplayName, "美国 · 区域均衡")

        let jp = AnyTLSNode(tag: "JP-Express-X5-2", server: "jp.example.com", port: 443, password: "pw")
        XCTAssertEqual(jp.defaultGroupID, "region:JP")
        XCTAssertEqual(jp.localizedDisplayName, "日本 · 高速专线 2")
        XCTAssertEqual(jp.trafficMultiplier, 5.0)

        let fast = AnyTLSNode(tag: "Fast-B2-1", server: "fast.example.com", port: 443, password: "pw")
        XCTAssertEqual(fast.defaultGroupID, AnyTLSNode.pendingGroupID)
        XCTAssertEqual(fast.localizedDisplayName, "极速-B2-1")
    }

    func testCustomGroupMoveNodeAndDualSelectionModePersistence() throws {
        let secretStore = InMemorySecretStore()
        let store = GLaDOSSubscriptionStore(home: tempDir, secretStore: secretStore)
        let raw = """
        anytls://pw1@us.example.com:443#US-Balancer
        anytls://pw2@fast.example.com:443#Fast-B2-1
        """
        let bundle = try store.importContent(raw, name: "GLaDOS")

        let initialGroups = store.resolvedGroups()
        XCTAssertEqual(
            initialGroups.map(\.group.id),
            [
                AnyTLSNode.scopedRegionGroupID(scopeID: bundle.id, regionCode: "US"),
                AnyTLSNode.scopedPendingGroupID(scopeID: bundle.id),
            ]
        )

        let custom = try store.createCustomGroup(name: "流媒体专用")
        let fastNode = try XCTUnwrap(store.allNodes().first(where: { $0.tag == "Fast-B2-1" }))
        try store.moveNode(id: fastNode.id, toGroupID: custom.id)
        try store.setSelectionMode(.groupAutoFastest(groupID: custom.id))

        let reloaded = GLaDOSSubscriptionStore(home: tempDir, secretStore: secretStore)
        let reloadedGroups = reloaded.resolvedGroups()
        XCTAssertEqual(reloadedGroups.first(where: { $0.group.id == custom.id })?.nodes.map(\.tag), ["Fast-B2-1"])
        XCTAssertEqual(reloaded.snapshot.selectionMode, .groupAutoFastest(groupID: custom.id))

        try reloaded.setSelectionMode(.pinnedNode(nodeID: fastNode.id))
        XCTAssertEqual(reloaded.snapshot.selectionMode, .pinnedNode(nodeID: fastNode.id))
    }

    func testRuleBindingsAreStrictlyOneToOneAndTransferOnUpdate() throws {
        let secretStore = InMemorySecretStore()
        let store = GLaDOSSubscriptionStore(home: tempDir, secretStore: secretStore)
        let raw = """
        anytls://pw1@us.example.com:443#US-Balancer
        anytls://pw2@jp.example.com:443#JP-Fixed-1
        """
        try store.importContent(raw, name: "GLaDOS")
        let jpNode = try XCTUnwrap(store.allNodes().first(where: { $0.tag == "JP-Fixed-1" }))

        // Bind rule "streaming" to US group
        try store.updateRuleBindings(for: .group(id: "region:US"), selectedRuleIDs: ["streaming", "ai"])
        XCTAssertEqual(store.snapshot.ruleBindings["streaming"], .group(id: "region:US"))
        XCTAssertEqual(store.snapshot.ruleBindings["ai"], .group(id: "region:US"))

        // Updating "streaming" onto JP fixed node transfers it away from US group (1-to-1)
        try store.updateRuleBindings(for: .node(id: jpNode.id), selectedRuleIDs: ["streaming"])
        let reloaded = GLaDOSSubscriptionStore(home: tempDir, secretStore: secretStore)
        XCTAssertEqual(reloaded.snapshot.ruleBindings["streaming"], .node(id: jpNode.id))
        XCTAssertEqual(reloaded.snapshot.ruleBindings["ai"], .group(id: "region:US"))
    }

    func testUpdateSubscriptionPreservesGroupsAndHiddenNodesPersistAcrossRefresh() throws {
        let secretStore = InMemorySecretStore()
        let store = GLaDOSSubscriptionStore(home: tempDir, secretStore: secretStore)

        let raw = """
        REMARKS=Glados
        anytls://secret1@us1.example.net:443?sni=us1.cdn.net#US-01
        anytls://secret2@jp1.example.net:443?sni=jp1.cdn.net#JP-01
        """
        let oldURL = URL(string: "https://example.com/sub/old")!
        let bundle = try store.importContent(raw, name: "Glados", subscriptionURL: oldURL)
        let usNode = try XCTUnwrap(bundle.nodes.first(where: { $0.tag == "US-01" }))
        let jpNode = try XCTUnwrap(bundle.nodes.first(where: { $0.tag == "JP-01" }))

        let customGroup = try store.createCustomGroup(name: "常用高速", subscriptionID: bundle.id)
        try store.moveNodes(ids: [usNode.id], toGroupID: customGroup.id)
        try store.updateRuleBindings(for: .group(id: customGroup.id), selectedRuleIDs: ["rule-ai"])

        // Update subscription name & URL in place
        try store.updateSubscription(id: bundle.id, name: "主用机场", urlString: "https://example.com/sub/new")
        XCTAssertEqual(store.snapshot.subscriptions.first?.name, "主用机场")
        XCTAssertEqual(store.subscriptionURL(for: bundle.id)?.absoluteString, "https://example.com/sub/new")
        XCTAssertEqual(store.snapshot.customGroups.first?.id, customGroup.id)
        XCTAssertEqual(store.snapshot.ruleBindings["rule-ai"], .group(id: customGroup.id))

        // Hide JP node and re-import same subscription (simulating refresh)
        try store.hideSubscriptionNode(id: jpNode.id)
        XCTAssertEqual(store.allNodes().map(\.id), [usNode.id])
        _ = try store.importContent(raw, subscriptionID: bundle.id, name: "主用机场")
        XCTAssertEqual(store.allNodes().map(\.id), [usNode.id])

        // Restore hidden nodes
        try store.restoreHiddenNodes(forSubscriptionID: bundle.id)
        XCTAssertEqual(store.allNodes().count, 2)

        // Verify shareURI round-trip & manual node update
        let manual = try GLaDOSSubscriptionParser.parseSingleURI("anytls://pw99@sg1.example.net:8443?sni=sg.cdn.net&insecure=1#SG-Manual")
        try store.addManualNode(manual)
        let exported = manual.shareURI
        let reparsed = try GLaDOSSubscriptionParser.parseSingleURI(exported)
        XCTAssertEqual(reparsed.server, "sg1.example.net")
        XCTAssertEqual(reparsed.port, 8443)
        XCTAssertEqual(reparsed.sni, "sg.cdn.net")
        XCTAssertTrue(reparsed.insecure)

        let replacement = try GLaDOSSubscriptionParser.parseSingleURI("anytls://pw100@sg2.example.net:443?sni=sg2.cdn.net#SG-Updated")
        try store.updateManualNode(oldID: manual.id, replacement: replacement)
        XCTAssertEqual(store.snapshot.manualNodes.count, 1)
        XCTAssertEqual(store.snapshot.manualNodes.first?.tag, "SG-Updated")
    }
}
