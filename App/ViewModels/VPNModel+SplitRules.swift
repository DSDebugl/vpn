import Foundation
import NetworkExtension

struct SplitRuleRefreshResult: Equatable, Sendable {
    let message: LocalizedText
    let isIssue: Bool
}

extension VPNModel {
    func scheduleRoutingSync() {
        routingSyncPending = true
        routingSyncDebounceTask?.cancel()
        routingSyncDebounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(350))
            guard !Task.isCancelled, let self else { return }
            self.routingSyncDebounceTask = nil
            self.resumeRoutingSync()
        }
    }

    func resumeRoutingSync() {
        guard routingSyncPending, routingSyncTask == nil, connected, !switching, !measuring, !hotSwitchInFlight else { return }
        routingSyncPending = false
        let token = UUID()
        routingSyncTaskToken = token
        routingSyncTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.routingSyncTaskToken == token {
                    self.routingSyncTask = nil
                    if !Task.isCancelled {
                        self.resumeRoutingSync()
                    }
                    self.endBackgroundExecution()
                }
            }
            do { try await self.applyRouting() }
            catch is CancellationError {
                if self.connected && !self.userInitiatedDisconnect {
                    self.routingSyncPending = true
                }
                return
            }
            catch {
                guard !Task.isCancelled else { return }
                Diagnostics.record("route reload failed: \(error.localizedDescription)", process: "app")
                if self.connected, let liveRouting = self.runtimeState?.settings.routing, self.settings.routing != liveRouting {
                    self.settings.routing = liveRouting
                    try? self.settings.save(root: self.offlineSettingsRoot)
                }
                self.fail(error)
            }
        }
    }

    func applyRouting() async throws {
        guard connected, !switching, !measuring, var current = runtimeState else { return }
        if let diskState = try? ActiveTunnelStore().load(),
           diskState.sessionID == current.sessionID,
           diskState.revision > current.revision {
            acceptRuntime(diskState, preservingVerification: true)
            current = diskState
        }
        let desired = settings.routing
        let desiredRevision: String?
        if desired.mode == .split {
            guard let revision = try? SplitRuleStore.shared.currentRevision() else {
                throw WARPError.message("分流索引尚未发布或损坏，拒绝切换路由。")
            }
            desiredRevision = revision
        } else { desiredRevision = nil }
        guard desired != current.settings.routing || desiredRevision != current.routingRevision else { return }
        let routeToken = UUID()
        switchingTaskToken = routeToken
        switching = true
        defer {
            if switchingTaskToken == routeToken {
                switching = false
                endBackgroundExecution()
            }
            refreshStatus()
        }
        if isRunningGLaDOS {
            let env = try TunnelControlChannel.shared.send(.reloadRules)
            let ack = await TunnelControlChannel.shared.waitForAck(seq: env.seq, timeout: 10.5)
            guard !Task.isCancelled, switchingTaskToken == routeToken, systemConnected, !stoppingConnection, !userInitiatedDisconnect else { return }
            guard let ack, ack.success else {
                throw WARPError.message((ack?.error).map { LocalizedText($0) } ?? "分流规则应用超时或失败，请稍后重试。")
            }
            if let live = try? ActiveTunnelStore().load() {
                acceptRuntime(live, preservingVerification: true)
            }
        } else {
            let routingUpdate = TunnelSwitchRequest.RoutingUpdate(preferences: desired, revision: desiredRevision)
            let state: ActiveTunnelState
            do {
                state = try await hotSwitch(to: current.endpoint, automatic: current.automatic, routing: routingUpdate)
            } catch {
                guard !Task.isCancelled, switchingTaskToken == routeToken, systemConnected, !stoppingConnection, !userInitiatedDisconnect else {
                    throw error
                }
                if let latest = runtimeState,
                   latest.sessionID == current.sessionID,
                   latest.revision > current.revision,
                   latest.endpoint == current.endpoint,
                   latest.automatic == current.automatic {
                    if latest.settings.routing == desired && latest.routingRevision == desiredRevision {
                        state = latest
                    } else {
                        state = try await hotSwitch(to: latest.endpoint, automatic: latest.automatic, routing: routingUpdate)
                    }
                } else {
                    throw error
                }
            }
            guard !Task.isCancelled, switchingTaskToken == routeToken, systemConnected, !stoppingConnection, !userInitiatedDisconnect else { return }
            acceptRuntime(state, preservingVerification: true)
        }
        let desiredLockdown = settings.privacyMode == .strict
            && (desired.mode == .global || splitRuleConfig.finalAction != .direct)
        if desiredLockdown != runningIncludeAllNetworks {
            message = "路由策略已切换；强力锁网级别变更将在重新连接后完全生效"
        }
    }

    // MARK: - Split Rule Subscriptions & FINAL Policy

    func fetchSplitRuleLogs() async -> SplitRuleLogSnapshot? {
        Task.detached(priority: .utility) { SplitRuleLogStore.shared.touchViewerHeartbeat() }
        if !splitLogsIPCUnavailable,
           let session = manager?.connection as? NETunnelProviderSession, session.status == .connected {
            if let data = try? await ProviderMessageClient.send(Data("split_logs".utf8), timeout: 0.6, using: {
                try session.sendProviderMessage($0, responseHandler: $1)
            }),
               let decoded = try? JSONDecoder().decode(SplitRuleLogSnapshot.self, from: data) {
                splitLogsIPCFailureCount = 0
                splitLogsIPCRetryAfterUptime = 0
                return decoded
            }
            splitLogsIPCFailureCount += 1
            if splitLogsIPCFailureCount >= 3 {
                splitLogsIPCRetryAfterUptime = ProcessInfo.processInfo.systemUptime + 30.0
            }
        }
        return await Task.detached(priority: .userInitiated) {
            SplitRuleLogStore.shared.loadSnapshot()
        }.value
    }

    func clearSplitRuleLogs() async {
        SplitRuleLogStore.shared.markCleared()
        guard let session = manager?.connection as? NETunnelProviderSession, session.status == .connected else { return }
        _ = try? await ProviderMessageClient.send(Data("split_logs_clear".utf8), timeout: 1.5) {
            try session.sendProviderMessage($0, responseHandler: $1)
        }
    }

    func reloadSplitRules() {
        guard splitPublishTask == nil, splitRefreshTask == nil else { return }
        splitRulesReloadGeneration &+= 1
        let loadedConfig = SplitRuleStore.shared.loadConfig()
        let loadedRevision = try? SplitRuleStore.shared.currentRevision()
        if splitRuleConfig != loadedConfig {
            splitRuleConfig = loadedConfig
        }
        if publishedSplitRevision != loadedRevision {
            publishedSplitRevision = loadedRevision
        }
        if publishedSplitRevision == nil || AppGroupPreferences.shared.bool(forKey: Self.pendingSplitKey) {
            _ = persistAndApplySplitRules()
        }
    }

    func reloadSplitRulesAsync() async {
        guard splitPublishTask == nil, splitRefreshTask == nil else { return }
        let gen = splitRulesReloadGeneration
        let pendingKey = Self.pendingSplitKey
        let loaded = await Task.detached(priority: .userInitiated) { () -> (SplitRuleConfig, String?, Bool) in
            let config = SplitRuleStore.shared.loadConfig()
            let revision = try? SplitRuleStore.shared.currentRevision()
            let pending = AppGroupPreferences.shared.bool(forKey: pendingKey)
            return (config, revision, pending)
        }.value
        guard splitRulesReloadGeneration == gen, splitPublishTask == nil, splitRefreshTask == nil else { return }
        if splitRuleConfig != loaded.0 {
            splitRuleConfig = loaded.0
        }
        if publishedSplitRevision != loaded.1 {
            publishedSplitRevision = loaded.1
        }
        if publishedSplitRevision == nil || loaded.2 {
            _ = persistAndApplySplitRules()
        }
    }

    func setFinalSplitAction(_ action: RuleAction) {
        guard splitRuleConfig.finalAction != action else { return }
        splitRuleConfig.finalAction = action
        persistAndApplySplitRules()
    }

    func toggleSplitRule(id: UUID, enabled: Bool) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }) else { return }
        splitRuleConfig.subscriptions[idx].enabled = enabled
        persistAndApplySplitRules()
    }

    func moveSplitRule(id: UUID, offset: Int) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }) else { return }
        let target = idx + offset
        guard splitRuleConfig.subscriptions.indices.contains(target) else { return }
        let item = splitRuleConfig.subscriptions.remove(at: idx)
        splitRuleConfig.subscriptions.insert(item, at: target)
        persistAndApplySplitRules()
    }

    func deleteSplitRule(id: UUID) {
        guard let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == id }),
              !splitRuleConfig.subscriptions[idx].isBuiltIn else { return }
        splitRuleConfig.subscriptions.remove(at: idx)
        SplitRuleStore.shared.removeParsed(id: id)
        if let target = gladosRuleBindings[id.uuidString] {
            updateRuleBindings(for: target, selectedRuleIDs: Set(boundRuleIDs(for: target)))
        }
        persistAndApplySplitRules()
    }

    @discardableResult
    func saveSplitRule(_ subscription: RuleSubscription, fetchNow: Bool) async -> String? {
        var sub = subscription
        if fetchNow {
            do {
                let parsed = try await SplitRuleFetcher.fetchAndParse(urlString: sub.url)
                let subID = sub.id
                try await Task.detached(priority: .utility) {
                    try SplitRuleStore.shared.saveParsedChecked(parsed, id: subID)
                }.value
                sub.ipCount = parsed.ipv4CIDRs.count
                sub.domainCount = parsed.domainCount
                sub.lastUpdatedAt = Date()
                sub.lastError = nil
            } catch {
                Diagnostics.record("split rule fetch failed name=\(sub.name) err=\(error.localizedDescription)", process: "app")
                return error.localizedDescription
            }
        }
        if fetchNow, let live = splitRuleConfig.subscriptions.first(where: { $0.id == sub.id }) {
            var merged = live
            merged.name = sub.name
            merged.url = sub.url
            merged.action = sub.action
            merged.enabled = sub.enabled
            merged.updateInterval = sub.updateInterval
            merged.customIntervalHours = sub.customIntervalHours
            merged.includeApplePushDirect = sub.includeApplePushDirect
            merged.fallbackPolicy = sub.fallbackPolicy
            if sub.action != .proxy {
                merged.outboundID = 0
            }
            merged.ipCount = sub.ipCount
            merged.domainCount = sub.domainCount
            merged.lastUpdatedAt = sub.lastUpdatedAt
            merged.lastError = sub.lastError
            sub = merged
        }
        upsertSplitSubscription(sub)
        return await persistAndApplySplitRules().value
    }

    func refreshAllSplitRules(onlyDue: Bool) async -> SplitRuleRefreshResult {
        while let activeTask = splitRefreshTask {
            if onlyDue || !splitRefreshOnlyDue {
                return await activeTask.value
            }
            _ = await activeTask.value
        }
        let targets = splitRuleConfig.subscriptions.filter { sub in
            guard !sub.isCustom else { return false }
            return onlyDue ? sub.isDueForUpdate : sub.enabled
        }
        guard !targets.isEmpty else { return SplitRuleRefreshResult(message: "所有规则均在有效期内", isIssue: false) }
        let refreshToken = UUID()
        splitRefreshTaskToken = refreshToken
        splitRefreshOnlyDue = onlyDue
        let task = Task<SplitRuleRefreshResult, Never> { @MainActor [self] in
            updatingSplitRules = true
            defer {
                if splitRefreshTaskToken == refreshToken {
                    updatingSplitRules = false
                    splitRefreshTask = nil
                }
            }
        var succeeded = 0
        var failed = 0
        for sub in targets {
            if Task.isCancelled { break }
            do {
                let parsed = try await SplitRuleFetcher.fetchAndParse(urlString: sub.url)
                guard var live = splitRuleConfig.subscriptions.first(where: { $0.id == sub.id }) else {
                    continue
                }
                let subID = sub.id
                try await Task.detached(priority: .utility) {
                    try SplitRuleStore.shared.saveParsedChecked(parsed, id: subID)
                }.value
                live.ipCount = parsed.ipv4CIDRs.count
                live.domainCount = parsed.domainCount
                live.lastUpdatedAt = Date()
                live.lastError = nil
                upsertSplitSubscription(live)
                succeeded += 1
            } catch {
                if Task.isCancelled || error is CancellationError { break }
                if var live = splitRuleConfig.subscriptions.first(where: { $0.id == sub.id }) {
                    live.lastError = error.localizedDescription
                    upsertSplitSubscription(live)
                }
                Diagnostics.record("split rule sync failed name=\(sub.name) err=\(error.localizedDescription)", process: "app")
                failed += 1
            }
        }
        if Task.isCancelled { return SplitRuleRefreshResult(message: "已取消", isIssue: false) }
        if let issue = await persistAndApplySplitRules().value {
            return SplitRuleRefreshResult(message: LocalizedText(issue), isIssue: true)
        }
            if failed == 0 {
                return SplitRuleRefreshResult(message: "已更新 \(succeeded) 组规则", isIssue: false)
            }
            return SplitRuleRefreshResult(message: "已更新 \(succeeded) 组，\(failed) 组失败", isIssue: true)
        }
        splitRefreshTask = task
        return await task.value
    }

    func cancelSplitRuleRefresh() {
        splitRefreshTaskToken = UUID()
        splitRefreshTask?.cancel()
        splitRefreshTask = nil
        updatingSplitRules = false
    }

    @discardableResult
    func saveCustomSplitRuleGroup(_ group: RuleSubscription) async -> String? {
        var sub = group
        sub.isCustom = true
        sub.url = ""
        sub.updateInterval = .manual
        sub.isBuiltIn = false
        sub.action = sub.customEntries.first?.action ?? sub.action
        sub.ipCount = sub.customEntries.filter { $0.matchType == .ip }.count
        sub.domainCount = sub.customEntries.filter { $0.matchType != .ip }.count
        sub.lastUpdatedAt = Date()
        sub.lastError = nil
        upsertSplitSubscription(sub)
        return await persistAndApplySplitRules().value
    }

    /// Quick-adds or overrides a single rule from SplitRuleLogView into the unified `日志自定义规则` group.
    func addRuleFromSplitLog(
        pattern: String,
        matchType: CustomRuleMatchType,
        action: RuleAction,
        originalAction: RuleAction? = nil,
        originalDetail: String? = nil
    ) async -> (ok: Bool, message: LocalizedText) {
        let normalized: String
        do {
            normalized = try CustomSplitRuleHelper.normalizePattern(pattern, matchType: matchType)
        } catch {
            return (false, LocalizedText(error.localizedDescription))
        }
        let newEntry = CustomSplitRuleEntry(pattern: normalized, matchType: matchType, action: action)
        if let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == RuleSubscription.logCustomGroupID }) {
            var group = splitRuleConfig.subscriptions[idx]
            group.isCustom = true
            group.enabled = true
            if let existingIdx = group.customEntries.firstIndex(where: { $0.pattern == normalized && $0.matchType == matchType }) {
                group.customEntries[existingIdx].action = action
            } else {
                group.customEntries.insert(newEntry, at: 0)
            }
            group.action = group.customEntries.first?.action ?? action
            group.ipCount = group.customEntries.filter { $0.matchType == .ip }.count
            group.domainCount = group.customEntries.filter { $0.matchType != .ip }.count
            group.lastUpdatedAt = Date()
            group.lastError = nil
            splitRuleConfig.subscriptions[idx] = group
        } else {
            let group = RuleSubscription(
                id: RuleSubscription.logCustomGroupID,
                name: "日志自定义规则",
                url: "",
                action: action,
                enabled: true,
                updateInterval: .manual,
                customIntervalHours: 24,
                isBuiltIn: false,
                lastUpdatedAt: Date(),
                ipCount: matchType == .ip ? 1 : 0,
                domainCount: matchType == .ip ? 0 : 1,
                lastError: nil,
                isCustom: true,
                customEntries: [newEntry]
            )
            // Place log custom rules right after AdBlock (above AI / Apple / Overseas Proxy) so user overrides work.
            if let adIdx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetAdBlockID }) {
                splitRuleConfig.subscriptions.insert(group, at: adIdx + 1)
            } else {
                splitRuleConfig.subscriptions.insert(group, at: 0)
            }
        }
        if let issue = await persistAndApplySplitRules().value {
            return (false, LocalizedText(issue))
        }
        let actionLabel = LocalizedText(action.label).localized(in: settings.language)
        let mayShadow = (originalDetail != nil && originalDetail != "FINAL" && originalAction != nil && originalAction != action)
            && (splitRuleConfig.subscriptions.firstIndex(where: { $0.id == RuleSubscription.logCustomGroupID }) ?? 0) > 0
        if connected && settings.routing.mode == .split {
            if mayShadow {
                return (true, "已将 \(normalized) 设为\(actionLabel)（若被上方规则先命中，可上移优先级）")
            }
            return (true, "已将 \(normalized) 设为\(actionLabel)并生效")
        }
        if settings.routing.mode == .global {
            return (true, "已保存 \(normalized)（切至分流模式后生效）")
        }
        return (true, "已将 \(normalized) 加入「日志自定义规则」")
    }

    func upsertSplitSubscription(_ sub: RuleSubscription) {
        if let idx = splitRuleConfig.subscriptions.firstIndex(where: { $0.id == sub.id }) {
            splitRuleConfig.subscriptions[idx] = sub
        } else {
            splitRuleConfig.subscriptions.append(sub)
        }
    }

    @discardableResult
    func persistAndApplySplitRules() -> Task<String?, Never> {
        splitRulesReloadGeneration &+= 1
        let snapshot = splitRuleConfig
        splitPublishTask?.cancel()
        let previous = splitPublishTask
        let id = UUID()
        splitPublishID = id
        compilingSplitRules = true
        splitRuleIssue = nil
        AppGroupPreferences.shared.set(true, forKey: Self.pendingSplitKey)
        do {
            try SplitRuleStore.shared.saveConfigChecked(snapshot)
        } catch {
            let reasonText: LocalizedText = "规则未保存：\(error.localizedDescription)"
            let reason = reasonText.localized(in: self.settings.language)
            splitRuleIssue = reason
            compilingSplitRules = false
            splitPublishTask = nil
            endBackgroundExecution()
            Diagnostics.record(reason, process: "app")
            return Task { reason }
        }
        let task = Task<String?, Never> { [self] in
            defer {
                if id == splitPublishID {
                    compilingSplitRules = false
                    splitPublishTask = nil
                    endBackgroundExecution()
                }
            }
            _ = await previous?.value
            guard id == splitPublishID else { return nil }
            guard !Task.isCancelled else { return nil }
            do {
                let revision = try await Task.detached(priority: .utility) {
                    let store = SplitRuleStore.shared
                    return try store.compileAndPublish(config: snapshot).revision
                }.value
                if id == splitPublishID {
                    publishedSplitRevision = revision
                    AppGroupPreferences.shared.removeObject(forKey: Self.pendingSplitKey)
                    if connected && settings.routing.mode == .split {
                        scheduleRoutingSync()
                    }
                }
                return nil
            } catch {
                let reasonText: LocalizedText = "规则未发布：\(error.localizedDescription)"
                let reason = reasonText.localized(in: self.settings.language)
                if id == splitPublishID { splitRuleIssue = reason }
                Diagnostics.record(reason, process: "app")
                return reason
            }
        }
        splitPublishTask = task
        return task
    }
}
