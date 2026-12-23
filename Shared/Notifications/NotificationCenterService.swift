import Foundation
import UserNotifications

struct DeliveredNotificationRecord: Equatable, Sendable {
    let identifier: String
    let title: String
    let body: String
    let sound: Bool
}

protocol NotificationDelivering: Sendable {
    func requestAuthorization() async -> Bool
    func schedule(identifier: String, title: String, body: String, sound: Bool) async -> Bool
}

final class ForegroundNotificationDelegate: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    static let shared = ForegroundNotificationDelegate()

    static func installIfNeeded() {
        guard !Bundle.main.bundlePath.hasSuffix(".appex") else { return }
        let center = UNUserNotificationCenter.current()
        if center.delegate == nil {
            center.delegate = shared
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }
}

struct UNUserNotificationCenterAdapter: NotificationDelivering {
    func requestAuthorization() async -> Bool {
        guard !Bundle.main.bundlePath.hasSuffix(".appex") else {
            let status = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
            return status == .authorized || status == .provisional || status == .ephemeral
        }
        ForegroundNotificationDelegate.installIfNeeded()
        do {
            return try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            return false
        }
    }

    func schedule(identifier: String, title: String, body: String, sound: Bool) async -> Bool {
        let isExtension = Bundle.main.bundlePath.hasSuffix(".appex")
        if !isExtension {
            ForegroundNotificationDelegate.installIfNeeded()
        }
        let center = UNUserNotificationCenter.current()

        var authStatus = await center.notificationSettings().authorizationStatus
        if authStatus == .notDetermined && !isExtension {
            _ = await requestAuthorization()
            authStatus = await center.notificationSettings().authorizationStatus
        }
        guard authStatus == .authorized || authStatus == .provisional || authStatus == .ephemeral else {
            return false
        }

        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        if sound {
            content.sound = .default
        }
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        do {
            try await center.add(request)
            return true
        } catch {
            return false
        }
    }
}

final class NotificationCenterService: @unchecked Sendable {
    static let statusReportIdentifier = "dsvpn.status.report"
    static let importantAlertPrefix = "dsvpn.alert."
    static let tunnelShared = NotificationCenterService()

    private let deliverer: NotificationDelivering
    private let calendar: Calendar
    private let cooldownLock = NSLock()
    private var lastAlertDates: [String: Date] = [:]

    init(deliverer: NotificationDelivering = UNUserNotificationCenterAdapter(), calendar: Calendar = .current) {
        self.deliverer = deliverer
        self.calendar = calendar
    }

    func requestPermission() async -> Bool {
        await deliverer.requestAuthorization()
    }

    func isWithinQuietHours(date: Date, settings: UserSettings.NotificationSettings) -> Bool {
        guard settings.quietHoursEnabled else { return false }
        let hour = calendar.component(.hour, from: date)
        let start = ((settings.quietStartHour % 24) + 24) % 24
        let end = ((settings.quietEndHour % 24) + 24) % 24
        if start == end { return false }
        if start < end {
            return hour >= start && hour < end
        } else {
            return hour >= start || hour < end
        }
    }

    @discardableResult
    func postStatusReport(
        title: String,
        body: String,
        settings: UserSettings.NotificationSettings,
        now: Date = Date()
    ) async -> Bool {
        guard settings.isEnabled,
              settings.periodicReportEnabled || settings.trafficMilestoneEnabled,
              !isWithinQuietHours(date: now, settings: settings) else {
            return false
        }
        let id = settings.replacePreviousReport
            ? Self.statusReportIdentifier
            : "\(Self.statusReportIdentifier).\(Int(now.timeIntervalSince1970))"
        return await deliverer.schedule(identifier: id, title: title, body: body, sound: settings.soundEnabled)
    }

    @discardableResult
    func postImportantAlert(
        key: String,
        title: String,
        body: String,
        settings: UserSettings.NotificationSettings,
        cooldownSeconds: TimeInterval = 60,
        now: Date = Date()
    ) async -> Bool {
        guard settings.isEnabled, settings.importantAlertsEnabled else {
            return false
        }
        var previousDate: Date? = nil
        if cooldownSeconds > 0 {
            let allowed = cooldownLock.withLock { () -> Bool in
                if let lastDate = lastAlertDates[key], now.timeIntervalSince(lastDate) < cooldownSeconds {
                    return false
                }
                previousDate = lastAlertDates[key]
                lastAlertDates[key] = now
                return true
            }
            guard allowed else { return false }
        }
        let id = "\(Self.importantAlertPrefix)\(key)"
        let delivered = await deliverer.schedule(identifier: id, title: title, body: body, sound: settings.soundEnabled)
        if !delivered && cooldownSeconds > 0 {
            cooldownLock.withLock {
                if lastAlertDates[key] == now {
                    lastAlertDates[key] = previousDate
                }
            }
        }
        return delivered
    }

    static func postTunnelAlertIfEnabled(
        key: String,
        title: String,
        body: String,
        fallbackSettings: UserSettings.NotificationSettings? = nil,
        cooldownSeconds: TimeInterval = 90,
        timeoutSeconds: TimeInterval = 1.0,
        completion: (@Sendable () -> Void)? = nil
    ) {
        let loaded = (try? UserSettings.load())?.notificationSettings
        let notif = loaded ?? fallbackSettings ?? UserSettings.NotificationSettings()
        guard notif.isEnabled, notif.importantAlertsEnabled else {
            completion?()
            return
        }
        guard let completion else {
            Task {
                _ = await tunnelShared.postImportantAlert(
                    key: key,
                    title: title,
                    body: body,
                    settings: notif,
                    cooldownSeconds: cooldownSeconds
                )
            }
            return
        }
        final class OnceBox: @unchecked Sendable {
            private let lock = NSLock()
            private var action: (@Sendable () -> Void)?
            init(_ action: @escaping @Sendable () -> Void) { self.action = action }
            func fire() {
                let cb = lock.withLock { () -> (@Sendable () -> Void)? in
                    let pending = action
                    action = nil
                    return pending
                }
                cb?()
            }
        }
        let once = OnceBox(completion)
        let clampedTimeout = max(0.1, timeoutSeconds)
        let timeoutItem = DispatchWorkItem { once.fire() }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + clampedTimeout, execute: timeoutItem)
        Task {
            _ = await tunnelShared.postImportantAlert(
                key: key,
                title: title,
                body: body,
                settings: notif,
                cooldownSeconds: cooldownSeconds
            )
            timeoutItem.cancel()
            once.fire()
        }
    }
}
