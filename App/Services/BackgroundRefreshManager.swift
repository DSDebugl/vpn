import BackgroundTasks
import Foundation
import os

/// Manages native iOS `BGAppRefreshTask` scheduling so split rules stay fresh in the background
/// without requiring any special Apple entitlement (100% compatible with personal P12 / LCsign).
@MainActor
final class BackgroundRefreshManager {
    static let shared = BackgroundRefreshManager()

    private var registered = false

    private init() {}

    /// Reads the permitted refresh task identifier dynamically from `Info.plist` so it never
    /// mismatches if an external signer (e.g. LCsign) rewrites the app's Bundle ID.
    static func resolvedTaskIdentifier(from bundle: Bundle = .main) -> String {
        if let list = bundle.object(forInfoDictionaryKey: "BGTaskSchedulerPermittedIdentifiers") as? [String],
           let first = list.first?.trimmingCharacters(in: .whitespacesAndNewlines),
           !first.isEmpty {
            return first
        }
        return AppIdentity.effectiveBundleID + ".refresh"
    }

    /// Registers the background app refresh handler once during app launch (`App.init()`).
    func register(model: VPNModel) {
        guard !registered else { return }
        registered = true
        let identifier = Self.resolvedTaskIdentifier()
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: nil) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            struct RefreshLockState {
                var finished = false
                var expiring = false
                var workTask: Task<Void, Never>?
                var timeoutTask: Task<Void, Never>?
            }
            let stateLock = OSAllocatedUnfairLock<RefreshLockState>(initialState: RefreshLockState())
            let completeOnce: @Sendable (Bool) -> Void = { success in
                let shouldComplete = stateLock.withLock { state -> Bool in
                    if state.finished { return false }
                    state.finished = true
                    return true
                }
                if shouldComplete {
                    refreshTask.setTaskCompleted(success: success)
                }
            }
            refreshTask.expirationHandler = {
                let tasksToCancel = stateLock.withLock { state -> (Task<Void, Never>?, Task<Void, Never>?) in
                    state.expiring = true
                    return (state.workTask, state.timeoutTask)
                }
                tasksToCancel.0?.cancel()
                tasksToCancel.1?.cancel()
                Task { @MainActor in
                    model.cancelSplitRuleRefresh()
                    completeOnce(false)
                }
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.5) {
                    completeOnce(false)
                }
            }
            Task { @MainActor in
                let alreadyDone = stateLock.withLock { $0.finished || $0.expiring }
                guard !alreadyDone else { return }
                self.handleAppRefresh(
                    model: model,
                    isFinishedOrExpiring: { stateLock.withLock { $0.finished || $0.expiring } },
                    registerWorkTask: { task in
                        let cancelNow = stateLock.withLock { state -> Bool in
                            if state.finished || state.expiring { return true }
                            state.workTask = task
                            return false
                        }
                        if cancelNow { task.cancel() }
                    },
                    registerTimeoutTask: { task in
                        let cancelNow = stateLock.withLock { state -> Bool in
                            if state.finished || state.expiring { return true }
                            state.timeoutTask = task
                            return false
                        }
                        if cancelNow { task.cancel() }
                    },
                    completeOnce: completeOnce
                )
            }
        }
    }

    /// Schedules the next background app refresh window (default: earliest after 4 hours).
    func scheduleNextRefresh(earliestAfter interval: TimeInterval = 4 * 3600) {
        let request = BGAppRefreshTaskRequest(identifier: Self.resolvedTaskIdentifier())
        request.earliestBeginDate = Date(timeIntervalSinceNow: max(15 * 60, interval))
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            Diagnostics.record("bg refresh schedule skipped: \(error.localizedDescription)", process: "app")
        }
    }

    private func handleAppRefresh(
        model: VPNModel,
        isFinishedOrExpiring: @escaping @Sendable () -> Bool,
        registerWorkTask: @escaping @Sendable (Task<Void, Never>) -> Void,
        registerTimeoutTask: @escaping @Sendable (Task<Void, Never>) -> Void,
        completeOnce: @escaping @Sendable (Bool) -> Void
    ) {
        // Always chain the next refresh window immediately so periodic refreshes stay alive.
        scheduleNextRefresh()

        let workTask = Task { @MainActor in
            let result = await model.refreshAllSplitRules(onlyDue: true)
            guard !Task.isCancelled, !isFinishedOrExpiring() else {
                model.cancelSplitRuleRefresh()
                completeOnce(false)
                return
            }
            Diagnostics.record("bg refresh completed split rules check isIssue=\(result.isIssue)", process: "app")
            completeOnce(!result.isIssue)
        }
        registerWorkTask(workTask)

        // Enforce a 20s soft budget so iOS never kills the process for exceeding ~30s background limit.
        let timeoutTask = Task {
            try? await Task.sleep(for: .seconds(20))
            guard !Task.isCancelled, !isFinishedOrExpiring() else { return }
            workTask.cancel()
            await MainActor.run { model.cancelSplitRuleRefresh() }
            completeOnce(false)
        }
        registerTimeoutTask(timeoutTask)

        Task {
            await workTask.value
            timeoutTask.cancel()
        }
    }
}
