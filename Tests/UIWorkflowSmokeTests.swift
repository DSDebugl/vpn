import SwiftUI
import UIKit
import XCTest
@testable import DSVPN

@MainActor
final class UIWorkflowSmokeTests: XCTestCase {
    private func hostLayoutSmoke<V: View>(_ view: V, size: CGSize = CGSize(width: 390, height: 844)) {
        let controller = UIHostingController(rootView: view)
        controller.view.frame = CGRect(origin: .zero, size: size)
        controller.view.setNeedsLayout()
        controller.view.layoutIfNeeded()
        XCTAssertEqual(controller.view.bounds.size, size)
    }

    func testHomeBentoUISmokeAndControlStateTransitions() {
        let model = VPNModel()
        let originalProtocol = model.settings.protocolPreference
        let originalRouting = model.settings.routing.mode
        let originalAutoFailover = model.settings.autoFailover
        defer {
            model.settings.protocolPreference = originalProtocol
            model.settings.routing.mode = originalRouting
            model.settings.autoFailover = originalAutoFailover
        }

        hostLayoutSmoke(ContentView(model: model))

        model.settings.protocolPreference = .auto
        XCTAssertNil(model.settings.protocolPreference.concreteProtocol)
        model.settings.protocolPreference = .awg
        XCTAssertEqual(model.settings.protocolPreference.concreteProtocol, .awg)
        model.settings.protocolPreference = .wg
        XCTAssertEqual(model.settings.protocolPreference.concreteProtocol, .wg)
        model.settings.protocolPreference = .glados
        XCTAssertNil(model.settings.protocolPreference.concreteProtocol)
        XCTAssertEqual(UserSettings.ProtocolPreference.allCases.count, 4)

        model.settings.routing.mode = .split
        XCTAssertEqual(model.settings.routing.mode, .split)
        model.settings.routing.mode = .global
        XCTAssertEqual(model.settings.routing.mode, .global)

        model.settings.autoFailover = false
        XCTAssertFalse(model.settings.autoFailover)
        model.settings.autoFailover = true
        XCTAssertTrue(model.settings.autoFailover)

        hostLayoutSmoke(ContentView(model: model))

        let anytlsNode = AnyTLSNode(
            tag: "JP-Test",
            server: "1.2.3.4",
            port: 2577,
            password: "pw",
            sni: "example.com"
        )
        var gladosSettings = UserSettings()
        gladosSettings.protocolPreference = .glados
        gladosSettings.routing.mode = .global
        let plan = try? TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
            node: anytlsNode,
            mtu: 1280,
            preferences: gladosSettings,
            policy: .global,
            useL4FakeIP: true
        )
        XCTAssertNotNil(plan)
        XCTAssertEqual(plan?.settings.ipv4Settings?.addresses, ["172.16.0.2"])

        var gladosV6 = gladosSettings
        gladosV6.addressFamily = .ipv6
        let planV6 = try? TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
            node: anytlsNode,
            mtu: 1280,
            preferences: gladosV6,
            policy: .global,
            resolvedServerIPs: ["1.2.3.4", "2001:db8::1"],
            useL4FakeIP: true
        )
        XCTAssertNotNil(planV6)
        XCTAssertEqual(planV6?.settings.ipv6Settings?.addresses, ["fd00::2"])

        let domainNode = AnyTLSNode(
            tag: "SG-Domain",
            server: "263e0e7.y5.glados.dnsbot.net",
            port: 2577,
            password: "pw",
            sni: "263e0e7.y5.glados.dnsbot.net"
        )
        let domainPlan = try? TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
            node: domainNode,
            mtu: 1280,
            preferences: gladosSettings,
            policy: .global,
            resolvedServerIPs: ["203.0.113.10"],
            useL4FakeIP: true
        )
        XCTAssertEqual(domainPlan?.settings.tunnelRemoteAddress, "203.0.113.10")

        let fallbackAddr = TunnelNetworkSettings.resolveTunnelRemoteAddress(
            host: "263e0e7.y5.glados.dnsbot.net",
            resolvedIPs: [],
            family: .ipv4
        )
        XCTAssertEqual(fallbackAddr, "192.0.2.1")
    }

    func testSplitRulesViewOrderingAndToggleSmoke() {
        let model = VPNModel()
        let originalConfig = model.splitRuleConfig
        defer {
            model.splitRuleConfig = originalConfig
            try? SplitRuleStore.shared.saveConfigChecked(originalConfig)
        }

        if model.splitRuleConfig.subscriptions.count < 2 {
            let first = RuleSubscription.defaultGeoIPCN()
            let second = RuleSubscription(
                id: RuleSubscription.presetAppleID,
                name: "Apple 服务直连",
                url: "https://example.com/apple.list",
                action: .direct,
                enabled: true,
                updateInterval: .days3,
                customIntervalHours: 72,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 12,
                lastError: nil,
                includeApplePushDirect: true
            )
            model.splitRuleConfig = SplitRuleConfig(
                subscriptions: [first, second],
                finalAction: .proxy
            )
        }

        hostLayoutSmoke(NavigationStack { SplitRulesView(model: model) })

        let firstID = model.splitRuleConfig.subscriptions[0].id
        let secondID = model.splitRuleConfig.subscriptions[1].id
        let initialFirstEnabled = model.splitRuleConfig.subscriptions[0].enabled

        model.toggleSplitRule(id: firstID, enabled: !initialFirstEnabled)
        XCTAssertEqual(model.splitRuleConfig.subscriptions.first(where: { $0.id == firstID })?.enabled, !initialFirstEnabled)

        model.toggleSplitRule(id: firstID, enabled: initialFirstEnabled)
        XCTAssertEqual(model.splitRuleConfig.subscriptions.first(where: { $0.id == firstID })?.enabled, initialFirstEnabled)

        model.moveSplitRule(id: firstID, offset: 1)
        XCTAssertEqual(model.splitRuleConfig.subscriptions[0].id, secondID)
        XCTAssertEqual(model.splitRuleConfig.subscriptions[1].id, firstID)

        model.moveSplitRule(id: firstID, offset: -1)
        XCTAssertEqual(model.splitRuleConfig.subscriptions[0].id, firstID)
        XCTAssertEqual(model.splitRuleConfig.subscriptions[1].id, secondID)

        hostLayoutSmoke(NavigationStack { SplitRulesView(model: model) })
    }

    func testSettingsViewAndDiagnosticsReportSmoke() async throws {
        let model = VPNModel()
        hostLayoutSmoke(NavigationStack { SettingsView(model: model) })

        let report = await model.makeDiagnosticsReport()
        XCTAssertFalse(report.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        XCTAssertTrue(report.contains("App:"))
        XCTAssertTrue(report.contains("Core:"))
        XCTAssertTrue(report.contains("Split routing:"))

        let payload: [String: Any] = [
            "token": "secret-token-value",
            "privateKey": "base64-private-key",
            "password": "user-pass",
            "publicKey": "safe-public-key",
            "nested": [
                "jwt": "eyJhbGciOiJIUzI1NiJ9",
                "endpoint": "162.159.192.1:2408"
            ]
        ]
        let rawData = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        let redacted = VPNModel.redactSensitiveJSON(rawData)

        XCTAssertFalse(redacted.contains("secret-token-value"))
        XCTAssertFalse(redacted.contains("base64-private-key"))
        XCTAssertFalse(redacted.contains("user-pass"))
        XCTAssertFalse(redacted.contains("eyJhbGciOiJIUzI1NiJ9"))
        XCTAssertTrue(redacted.contains("safe-public-key"))
        XCTAssertTrue(redacted.contains("162.159.192.1:2408"))
        XCTAssertTrue(redacted.contains("<redacted>"))
    }
}
