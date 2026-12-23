import SwiftUI
import UIKit
import XCTest
@testable import DSVPN

final class MockNotificationDeliverer: NotificationDelivering, @unchecked Sendable {
    var authorizationResult = true
    var scheduleResult = true
    var delivered: [DeliveredNotificationRecord] = []

    func requestAuthorization() async -> Bool {
        authorizationResult
    }

    func schedule(identifier: String, title: String, body: String, sound: Bool) async -> Bool {
        delivered.append(DeliveredNotificationRecord(identifier: identifier, title: title, body: body, sound: sound))
        return scheduleResult
    }
}

final class M3NotificationAndUITests: XCTestCase {
    func testChannelBNotificationReplaceAndQuietHours() async {
        let mock = MockNotificationDeliverer()
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let service = NotificationCenterService(deliverer: mock, calendar: calendar)

        var settings = UserSettings.NotificationSettings()
        settings.isEnabled = false

        let dayDate = calendar.date(from: DateComponents(year: 2026, month: 12, day: 12, hour: 14, minute: 0))!
        let suppressedWhenDisabled = await service.postStatusReport(title: "T", body: "B", settings: settings, now: dayDate)
        XCTAssertFalse(suppressedWhenDisabled)
        XCTAssertTrue(mock.delivered.isEmpty)

        settings.isEnabled = true
        settings.replacePreviousReport = true
        settings.quietHoursEnabled = true
        settings.quietStartHour = 23
        settings.quietEndHour = 7

        let quietNight = calendar.date(from: DateComponents(year: 2026, month: 12, day: 12, hour: 2, minute: 30))!
        let suppressedQuiet = await service.postStatusReport(title: "T", body: "B", settings: settings, now: quietNight)
        XCTAssertFalse(suppressedQuiet)
        XCTAssertTrue(mock.delivered.isEmpty)

        let deliveredReplace = await service.postStatusReport(title: "状态", body: "100 MB", settings: settings, now: dayDate)
        XCTAssertTrue(deliveredReplace)
        XCTAssertEqual(mock.delivered.last?.identifier, NotificationCenterService.statusReportIdentifier)

        settings.replacePreviousReport = false
        let deliveredUnique = await service.postStatusReport(title: "状态", body: "200 MB", settings: settings, now: dayDate)
        XCTAssertTrue(deliveredUnique)
        XCTAssertNotEqual(mock.delivered.last?.identifier, NotificationCenterService.statusReportIdentifier)

        let alert1 = await service.postImportantAlert(
            key: "failover_switched",
            title: "节点已自动切换",
            body: "A -> B",
            settings: settings,
            cooldownSeconds: 60,
            now: dayDate
        )
        XCTAssertTrue(alert1)
        let alertThrottled = await service.postImportantAlert(
            key: "failover_switched",
            title: "节点已自动切换",
            body: "B -> C",
            settings: settings,
            cooldownSeconds: 60,
            now: dayDate.addingTimeInterval(30)
        )
        XCTAssertFalse(alertThrottled)
        let alertAfterCooldown = await service.postImportantAlert(
            key: "failover_switched",
            title: "节点已自动切换",
            body: "B -> C",
            settings: settings,
            cooldownSeconds: 60,
            now: dayDate.addingTimeInterval(61)
        )
        XCTAssertTrue(alertAfterCooldown)
    }

    func testUserSettingsDecodesLegacyJSONWithoutNotificationSettings() throws {
        let legacyJSON = #"{"theme":"dark","mtu":1280}"#.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(UserSettings.self, from: legacyJSON)
        XCTAssertEqual(decoded.theme, .dark)
        XCTAssertFalse(decoded.notificationSettings.isEnabled)
        XCTAssertTrue(decoded.notificationSettings.replacePreviousReport)
        XCTAssertEqual(decoded.notificationSettings.periodicIntervalMinutes, 30)
    }

    func testRuleSubscriptionPreservesOutboundSlotAndFallbackPolicy() throws {
        let sub = RuleSubscription(
            id: UUID(),
            name: "AI 专线",
            url: "https://example.com/ai.list",
            action: .proxy,
            enabled: true,
            updateInterval: .daily,
            customIntervalHours: 24,
            isBuiltIn: false,
            lastUpdatedAt: nil,
            ipCount: 0,
            domainCount: 1,
            lastError: nil,
            outboundSlot: 2,
            fallbackPolicy: 1
        )
        let data = try JSONEncoder().encode(sub)
        let decoded = try JSONDecoder().decode(RuleSubscription.self, from: data)
        XCTAssertEqual(decoded.outboundSlot, 2)
        XCTAssertEqual(decoded.fallbackPolicy, 1)
    }

    @MainActor
    func testM3ViewsLayoutSmoke() {
        let model = VPNModel()
        let size = CGSize(width: 390, height: 844)
        for view in [
            AnyView(NavigationStack { GLaDOSSubscriptionsView(model: model) }),
            AnyView(NavigationStack { SettingsView(model: model) }),
        ] {
            let vc = UIHostingController(rootView: view)
            vc.view.frame = CGRect(origin: .zero, size: size)
            vc.view.setNeedsLayout()
            vc.view.layoutIfNeeded()
            XCTAssertEqual(vc.view.bounds.size, size)
        }
    }
}
