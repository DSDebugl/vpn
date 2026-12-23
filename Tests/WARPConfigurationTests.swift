import XCTest
@testable import DSVPN

final class WARPConfigurationTests: XCTestCase {
    private func account(_ kind: WARPProtocol) -> WARPAccount {
        var value = WARPAccount.make(kind: kind)
        value.id = "test-id"; value.token = "test-token"; value.state = .registered
        value.peerPublicKey = WARPConfiguration.peerKey
        value.ipv4 = "172.16.0.2"; value.ipv6 = WARPConfiguration.defaultTunnelIPv6
        return value
    }

    func testAWGParametersArePreserved() throws {
        let endpoints = WARPEndpoint.fixtures(for: .awg)
        let text = try WARPConfiguration.render(endpoints: endpoints, selected: endpoints[0], account: account(.awg), tunnel: false)
        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let proxies = try XCTUnwrap(config["proxies"] as? [[String: Any]])
        XCTAssertEqual(proxies.count, 4)
        let options = try XCTUnwrap(proxies[0]["amnezia-wg-option"] as? [String: Any])
        XCTAssertEqual(options["jc"] as? Int, 6)
        XCTAssertEqual(options["jmin"] as? Int, 10)
        XCTAssertEqual(options["jmax"] as? Int, 50)
        XCTAssertEqual(options["s1"] as? Int, 0)
        XCTAssertEqual(options["s2"] as? Int, 0)
        for index in 1...4 { XCTAssertEqual(options["h\(index)"] as? Int, index) }
        XCTAssertEqual(options["i1"] as? String, WARPConfiguration.awgOptions["i1"] as? String)
        XCTAssertFalse(text.contains("dialer-proxy"))
    }



    func testProtocolIdentityAndLegacyNodeMigration() throws {
        let wg = WARPEndpoint(host: "8.6.112.26", port: 2408)
        let awg = WARPEndpoint(host: "8.6.112.26", port: 2408, kind: .awg)
        XCTAssertNotEqual(wg.id, awg.id)
        let legacy = try JSONDecoder().decode(WARPEndpoint.self, from: Data(#"{"host":"8.39.125.159","port":2408}"#.utf8))
        XCTAssertEqual(legacy.kind, .wg)
        XCTAssertEqual(WARPEndpoint.lookup("8.39.125.159:2408"), legacy)
        XCTAssertEqual(WARPProtocol.allCases, [.awg, .wg])
        XCTAssertEqual(UserSettings().tunnelProtocol, .awg)
        let saved = try? JSONDecoder().decode(UserSettings.self, from: Data(#"{"tunnelProtocol":"wg"}"#.utf8))
        XCTAssertEqual(saved?.tunnelProtocol, .wg)
        XCTAssertThrowsError(try WARPConfiguration.render(endpoints: [wg, awg], selected: awg, account: account(.awg), tunnel: false))
    }


    func testFailedSamplesNeverCountAsFastest() {
        let result = ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: [-1, 80, 20], testedAt: Date())
        XCTAssertEqual(result.successes.count, 2)
        XCTAssertEqual(result.median, 80)
        XCTAssertNil(ProbeResult(endpoint: WARPEndpoint.fixtures[0], samples: [-1, -1, -1], testedAt: Date()).median)
    }
}
