import os
import Foundation
import NetworkExtension

extension VPNModel {
    func nodeName(_ endpoint: WARPEndpoint) -> String {
        let index = endpoints.firstIndex(of: endpoint).map { $0 + 1 } ?? 1
        return "\(endpoint.kind.label)\(String(format: "%02d", index))"
    }
    var automaticEndpoint: WARPEndpoint {
        if active, displayAutomatic { return displaySelected }
        return cache.flatMap { preferredNode(in: $0) } ?? displaySelected
    }
    func latency(for endpoint: WARPEndpoint) -> Int? {
        if connected, !isRunningGLaDOS, endpoint == selected, let connectionLatency { return connectionLatency }
        return measurements[endpoint.id]?.latencyMS ?? results[endpoint.id]?.median.map(Int.init)
    }

    func syncConnectionLatency() {
        guard !isRunningGLaDOS, let cache, let connectionLatency, cache.results.contains(where: { $0.endpoint == selected }) else { return }
        let existing = measurements[selected.id]
        measurements[selected.id] = NodeMeasurement(
            latencyMS: connectionLatency,
            exitCountry: connectionLocation?.country ?? existing?.exitCountry,
            exitColo: connectionLocation?.colo ?? existing?.exitColo,
            exitIP: connectionLocation?.ip ?? existing?.exitIP
        )
        do { try NodeMeasurementStore().save(measurements, for: cache) }
        catch { Diagnostics.record("could not save connected node latency: \(error.localizedDescription)", process: "app") }
    }
    func preferredNode(in cache: NodeCache) -> WARPEndpoint? {
        CachedNodeChoice.resolve(
            cache,
            stored: "auto",
            measurements: measurements,
            preference: settings.popPreference,
            excludedPoPs: settings.excludedPoPCodes
        )?.endpoint
    }

    func awaitTaskWithTimeout<T: Sendable>(_ task: Task<T, Never>?, timeoutMs: UInt64 = 3_000, label: String) async {
        guard let task, !Task.isCancelled else { return }
        let resumed = OSAllocatedUnfairLock(initialState: false)
        let contBox = OSAllocatedUnfairLock<CheckedContinuation<Bool, Never>?>(initialState: nil)
        let timeoutBox = OSAllocatedUnfairLock<Task<Void, Never>?>(initialState: nil)
        @Sendable func finish(_ value: Bool) {
            let cont: CheckedContinuation<Bool, Never>? = resumed.withLock { already in
                guard !already else { return nil }
                already = true
                return contBox.withLock { c in
                    let out = c
                    c = nil
                    return out
                }
            }
            cont?.resume(returning: value)
        }
        let completed = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                let shouldCancelNow = resumed.withLock { already -> Bool in
                    if already { return true }
                    contBox.withLock { $0 = continuation }
                    return false
                }
                if shouldCancelNow {
                    continuation.resume(returning: false)
                    return
                }
                let tTask = Task {
                    try? await Task.sleep(for: .milliseconds(timeoutMs))
                    finish(false)
                }
                timeoutBox.withLock { $0 = tTask }
                if resumed.withLock({ $0 }) { tTask.cancel() }
                Task {
                    _ = await task.value
                    tTask.cancel()
                    finish(true)
                }
            }
        } onCancel: {
            timeoutBox.withLock { $0?.cancel() }
            finish(false)
        }
        if !completed && !Task.isCancelled {
            Diagnostics.record("task drain timed out label=\(label) timeoutMs=\(timeoutMs)", process: "app")
        }
    }

    func resetIdentity() {
        guard settings.accountMode != .personal, !disconnectingForOptimization else { return }
        let cooldown = WARPRegistration.remainingRateLimitSeconds()
        if cooldown > 0 {
            syncRegistrationCooldown()
            fail(WARPError.message("Cloudflare 暂时限制注册频率，请在 \(cooldown) 秒后重试。已保存的身份不会丢失。"))
            return
        }
        resetIdentityTask?.cancel()
        completionDismissTask?.cancel()
        completionDismissTask = nil
        let prevPreparationTask = preparationTask
        let prevSecondaryProtocolTask = secondaryProtocolTask
        let prevMeasurementTask = measurementTask
        let prevSwitchingTask = switchingTask
        let prevConnectionTask = connectionTask
        prevPreparationTask?.cancel()
        prevSecondaryProtocolTask?.cancel()
        secondaryProtocolTask = nil
        prevMeasurementTask?.cancel()
        prevSwitchingTask?.cancel()
        prevConnectionTask?.cancel()
        cancelSilentRestoredVerification()
        switchingTaskToken = UUID()
        generation = UUID()
        scanning = false
        completedOptimizationStage = nil
        resumablePreparation = false
        autoProtocolAttempted.removeAll()
        disconnectingForOptimization = true
        message = active ? "正在断开连接并重置设备身份…" : "正在重置设备身份…"
        Diagnostics.record("resetIdentity started active=\(active) status=\(status.rawValue)", process: "app")
        let resetToken = UUID()
        resetIdentityTaskToken = resetToken
        resetIdentityTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.resetIdentityTaskToken == resetToken {
                    self.disconnectingForOptimization = false
                    self.resetIdentityTask = nil
                }
            }
            await self.awaitTaskWithTimeout(prevPreparationTask, label: "reset.preparation")
            await self.awaitTaskWithTimeout(prevSecondaryProtocolTask, label: "reset.secondary")
            await self.awaitTaskWithTimeout(prevMeasurementTask, label: "reset.measurement")
            await self.awaitTaskWithTimeout(prevSwitchingTask, label: "reset.switching")
            await self.awaitTaskWithTimeout(prevConnectionTask, label: "reset.connection")
            self.preparationTask = nil
            self.switching = false
            self.switchingTargetID = nil
            self.switchingTask = nil
            if self.active || self.status == .connecting || self.status == .disconnecting || self.status == .reasserting {
                Diagnostics.record("resetIdentity disconnecting status=\(self.status.rawValue)", process: "app")
                self.disconnect()
                do {
                    try await self.waitUntilDisconnected()
                } catch {
                    if !Task.isCancelled {
                        self.fail(error)
                    }
                    return
                }
                await self.awaitTaskWithTimeout(self.connectionTask, label: "reset.pendingConnection")
                try? await Task.sleep(for: .milliseconds(300))
            }
            guard !Task.isCancelled, !self.active, self.connectionTask == nil else {
                Diagnostics.record("resetIdentity aborted cancelled=\(Task.isCancelled) active=\(self.active) hasConnTask=\(self.connectionTask != nil)", process: "app")
                return
            }
            try? self.accounts.deleteAll()
            if let stored = try? ActiveTunnelStore().load() {
                try? ActiveTunnelStore().remove(sessionID: stored.sessionID)
            }
            if let container = try? WARPConfiguration.container() {
                for sub in ["node-cache", "optimization-checkpoints"] {
                    try? FileManager.default.removeItem(at: container.appendingPathComponent(sub))
                }
            }
            self.cache = nil
            self.endpoints = []
            self.results = [:]
            self.measurements = [:]
            self.selected = WARPEndpoint.placeholder(for: self.settings)
            self.message = "已重置设备身份，正在重新准备线路"
            self.disconnectingForOptimization = false
            Diagnostics.record("resetIdentity cleared state -> startPreparation(force: true)", process: "app")
            self.startPreparation(force: true)
        }
    }

    func clearOptimizationCompletionBanner() {
        completionDismissTask?.cancel()
        completionDismissTask = nil
        completedOptimizationStage = nil
    }

    func holdOptimizationCompletionBanner(_ completed: PreparationProgress) {
        completionDismissTask?.cancel()
        completedOptimizationStage = completed
        completionDismissTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(650))
            guard let self, !Task.isCancelled else { return }
            self.completedOptimizationStage = nil
            self.completionDismissTask = nil
        }
    }

    var canRefreshFromNodePicker: Bool {
        guard initialized, !switching, !measuring, !scanning, !disconnectingForOptimization else { return false }
        if !endpoints.isEmpty { return canTestCachedNodes }
        return canOptimize
    }

    /// Node-picker speed test:
    /// - When cached nodes exist: tests all cached nodes directly (hot-tests via physical UDP when connected and switches if a non-retried node has strictly lower latency; probes cached nodes when disconnected and updates selection if automatic).
    /// - When no cached nodes exist yet: triggers full node optimization.
    func refreshFromNodePicker() {
        guard canRefreshFromNodePicker else { return }
        nodeSwitchError = nil
        nodeRefreshNotice = nil
        if !endpoints.isEmpty, canTestCachedNodes {
            testCachedNodes(switchIfLower: connected)
            return
        }
        startPreparation(force: true, allowOptimization: true, allowWhileConnected: connected)
    }

    func testCachedNodes(switchIfLower: Bool = false) {
        if measuring { measurementTask?.cancel(); return }
        guard canTestCachedNodes, let cached = cache, let account = try? accounts.load(selected.kind) else { return }
        let original = CachedNodeChoice(endpoint: selected, automatic: automaticSelection)
        let liveSession = connected ? runtimeState?.sessionID : nil
        let configuration = effectiveSettings
        measurementOrigin = original
        measuring = true; errorMessage = nil
        measurementTask = Task { [self] in
            defer {
                testingNodeIDs.removeAll(); measuring = false; measurementOrigin = nil; measurementTask = nil
                endBackgroundExecution()
                refreshStatus()
            }
            var udpMatchesByID: [String: FastHandshakeScreener.Match] = [:]
            do {
                if liveSession != nil {
                    // Connected: probe cached nodes via physical UDP, excluding the active WARP endpoint
                    // so a same-key WireGuard handshake never invalidates the live session counter.
                    let activeWARPEndpointID = (runtimeState?.target?.isGLaDOS == true) ? nil : runtimeState?.endpoint.id
                    let allNodes = cached.results.map(\.endpoint).filter { $0.id != activeWARPEndpointID }
                    await self.showLatencyWave(allNodes)
                    let matches = try await FastHandshakeScreener.screen(
                        endpoints: allNodes,
                        account: account,
                        timeout: 2.5,
                        maxWinners: allNodes.count,
                        bindInterface: currentPhysicalInterface,
                        awgI1Preset: configuration.awgI1Preset
                    )
                    udpMatchesByID = Dictionary(matches.map { ($0.endpoint.id, $0) }, uniquingKeysWith: { _, latest in latest })
                    for ep in allNodes {
                        try await self.recordLatency(endpoint: ep, delay: udpMatchesByID[ep.id]?.rttMS ?? -1, location: nil, cache: cached)
                    }
                } else {
                    try await EndpointProbe.measureLatency(nodes: cached.results.map(\.endpoint), account: account, settings: configuration,
                        started: { wave in await self.showLatencyWave(wave) },
                        measured: { endpoint, delay, location in try await self.recordLatency(endpoint: endpoint, delay: delay, location: location, cache: cached) })
                }
                message = "延迟测试完成"
            } catch {
                message = Task.isCancelled ? "测试已停止" : LocalizedText(error.localizedDescription)
                Diagnostics.record("cached latency stopped: \(error.localizedDescription)", process: "app")
            }
            if !Task.isCancelled, let liveSession, runtimeState?.sessionID == liveSession, systemConnected, !stoppingConnection {
                var didSwitch = false
                if switchIfLower {
                    // Compare same-protocol UDP handshake RTTs and exclude retried nodes to avoid false low RTTs.
                    // Because the active WARP endpoint is excluded from live UDP screening to protect the session counter,
                    // fall back to the active node's recorded latency as the baseline rather than switching unconditionally.
                    let baselineUDP: Int? = {
                        if let m = udpMatchesByID[original.endpoint.id], m.rttMS > 0 { return m.rttMS }
                        if let live = connectionLatency, live > 0 { return live }
                        if let measured = measurements[original.endpoint.id]?.latencyMS, measured > 0 { return measured }
                        if let med = results[original.endpoint.id]?.median, med > 0 { return Int(med) }
                        return nil
                    }()
                    let bestCandidate: (endpoint: WARPEndpoint, delay: Int)? = cached.results.compactMap { res in
                        guard let match = udpMatchesByID[res.endpoint.id], !match.retried, match.rttMS > 0 else { return nil }
                        return (res.endpoint, match.rttMS)
                    }.min(by: { $0.delay < $1.delay })

                    if let best = bestCandidate,
                       best.endpoint != original.endpoint,
                       let baseline = baselineUDP,
                       baseline > 0,
                       best.delay < baseline {
                        do {
                            let state = try await self.hotSwitch(to: best.endpoint, automatic: original.automatic, measurementCache: cached)
                            self.acceptRuntime(state, preservingVerification: false)
                            let trace = try await self.verifyCurrentTunnel()
                            self.markConnected(trace)
                            self.syncConnectionLatency()
                            if !original.automatic {
                                self.storeChoice(endpoint: best.endpoint, automatic: false)
                            }
                            didSwitch = true
                            let notice: LocalizedText = "已无感切换更低延迟节点 · \(best.delay) ms（原 \(baseline) ms）"
                            self.nodeRefreshNotice = notice
                            self.message = notice
                        } catch {
                            if Task.isCancelled || self.userInitiatedDisconnect || self.stoppingConnection { return }
                            // Never tear down or leave a working VPN stuck in "verifying" if opportunistic switch/verify failed.
                            if self.runtimeState?.endpoint != original.endpoint, self.systemConnected, !self.stoppingConnection {
                                if let rolledBack = try? await self.hotSwitch(to: original.endpoint, automatic: original.automatic, measurementCache: cached) {
                                    self.acceptRuntime(rolledBack, preservingVerification: false)
                                }
                            }
                            if self.systemConnected, !self.stoppingConnection,
                               let restoredTrace = try? await self.verifyCurrentTunnel() {
                                self.markConnected(restoredTrace)
                                self.syncConnectionLatency()
                            }
                            self.nodeRefreshNotice = "测速已完成（VPN 保持原节点连接）"
                            self.message = "测速已完成（VPN 保持原节点连接）"
                        }
                    } else {
                        let notice: LocalizedText = baselineUDP.map { "当前节点已是最低延迟，保持不变（\($0) ms）" }
                            ?? "当前节点已是最低延迟，保持不变"
                        self.nodeRefreshNotice = notice
                        self.message = notice
                    }
                }
                if !didSwitch, !Task.isCancelled, runtimeState?.sessionID == liveSession, systemConnected, !stoppingConnection {
                    if let trace = try? await self.verifyCurrentTunnel() {
                        self.connectionLocation = trace.location
                        if let loc = trace.location { self.nodeLocations[self.selected.id] = loc }
                        self.connectionLatency = trace.milliseconds
                        self.syncConnectionLatency()
                    }
                }
            } else if !Task.isCancelled, !active {
                if original.automatic, let first = preferredNode(in: cached) {
                    selected = first
                    if first != original.endpoint, let bestMS = self.measurements[first.id]?.latencyMS, bestMS > 0 {
                        let notice: LocalizedText = "已切换更低延迟节点 · \(bestMS) ms"
                        self.nodeRefreshNotice = notice
                        self.message = notice
                    } else if let curMS = self.measurements[first.id]?.latencyMS, curMS > 0 {
                        let notice: LocalizedText = "测速完成 · 当前最优 \(curMS) ms"
                        self.nodeRefreshNotice = notice
                        self.message = notice
                    } else {
                        self.nodeRefreshNotice = "延迟测试完成"
                    }
                } else {
                    self.nodeRefreshNotice = "延迟测试完成"
                }
            }
        }
    }

    func showLatencyWave(_ endpoints: [WARPEndpoint]) {
        testingNodeIDs = Set(endpoints.map(\.id))
        message = "延迟测试"
    }
    func recordLatency(endpoint: WARPEndpoint, delay: Int, location: ConnectionLocation? = nil, cache: NodeCache) throws {
        try Task.checkCancellation()
        testingNodeIDs.remove(endpoint.id)
        if let location { nodeLocations[endpoint.id] = location }
        let existing = measurements[endpoint.id]
        measurements[endpoint.id] = NodeMeasurement(
            latencyMS: delay,
            exitCountry: location?.country ?? existing?.exitCountry,
            exitColo: location?.colo ?? existing?.exitColo,
            exitIP: location?.ip ?? existing?.exitIP
        )
        try NodeMeasurementStore().save(measurements, for: cache)
        Diagnostics.record("cached latency \(endpoint.id) value=\(delay)", process: "app")
    }

    func location(for endpoint: WARPEndpoint) -> ConnectionLocation? {
        if connected && !isRunningGLaDOS && displaySelected == endpoint, let connectionLocation {
            return connectionLocation
        }
        if let live = nodeLocations[endpoint.id] {
            return live
        }
        if let m = measurements[endpoint.id], let country = m.exitCountry, let colo = m.exitColo {
            return ConnectionLocation(country: country, colo: colo, ip: m.exitIP)
        }
        if let pr = probeResult(for: endpoint), let country = pr.exitCountry, let colo = pr.exitColo {
            return ConnectionLocation(country: country, colo: colo, ip: pr.exitIP)
        }
        return nil
    }

    func cachedExportCount(kind: WARPProtocol, family: IPAddressFamily) throws -> Int {
        guard offlineSettingsRoot == nil else { return 0 }
        return try NodeExportService(accounts: accounts, caches: caches).count(kind: kind, family: family)
    }
    func exportCachedNodes(kind: WARPProtocol, family: IPAddressFamily, format: NodeExportFormat) throws -> NodeExportPayload {
        guard kind == settings.tunnelProtocol else { throw WARPError.message("请先在设置中选择需要导出的协议。") }
        return try NodeExportService(accounts: accounts, caches: caches).export(kind: kind, family: family, format: format,
            mtu: settings.effectiveMTU)
    }

    /// Read-only disk hydration of saved WARP node cache and `.ready` stage for an already-active tunnel.
    /// Safe to invoke during cold-start fast-path restore even while `connectionTask != nil`.
    func hydrateSavedCacheForActiveTunnelIfNeeded() {
        guard initialized, settings.protocolPreference != .glados, !isRunningGLaDOS, active else { return }
        let kind = selected.kind
        let family = addressFamily
        let configuration = effectiveSettings.forProtocol(kind)
        if cache == nil || cache?.kind != kind || cache?.addressFamily != family || !cacheIsFresh {
            if let loaded = try? caches.load(for: configuration) {
                cache = loaded
                apply(loaded)
            }
        }
        if cacheIsFresh, progress.stage != .ready {
            progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "节点缓存有效")
        }
    }

    func startPreparation(force requestedForce: Bool = false, allowOptimization: Bool = true, allowWhileConnected: Bool = false) {
        if initialized, settings.protocolPreference != .glados, !isRunningGLaDOS, active, connectionTask != nil {
            hydrateSavedCacheForActiveTunnelIfNeeded()
            return
        }
        guard initialized, settings.protocolPreference != .glados, !isRunningGLaDOS, foreground || !allowOptimization, connectionTask == nil, !switching, !measuring, !disconnectingForOptimization else { return }
        let kind = selected.kind
        let family = addressFamily
        let configuration = effectiveSettings
        let warpTunnelActive = active && (runtimeState?.target?.isGLaDOS != true)
        if active && (!allowWhileConnected || warpTunnelActive) {
            do {
                if cache == nil || cache?.kind != kind || cache?.addressFamily != family || !cacheIsFresh {
                    cache = try caches.load(for: configuration)
                    if let cache {
                        apply(cache)
                        if cacheIsFresh { progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "节点缓存有效") }
                    }
                }
                if warpTunnelActive {
                    message = "WARP 已连接，断开后可重新优选节点，避免同密钥握手导致当前连接卡顿"
                } else if !cacheIsFresh {
                    message = "当前 VPN 正在运行，断开后会自动注册并更新节点"
                }
            } catch { fail(error) }
            return
        }
        let force = requestedForce || restartOptimizationAfterDisconnect
        restartOptimizationAfterDisconnect = false
        if settings.protocolPreference == .auto {
            startDualProtocolPreparation(force: force, allowOptimization: allowOptimization)
            return
        }
        if scanning, taskPreference == settings.protocolPreference, taskKind == kind, taskFamily == family,
           taskFingerprint == configuration.measurementFingerprint, taskCacheLifetime == configuration.cacheLifetime,
           preparationTask?.isCancelled == false, !force { return }
        let pending: OptimizationCheckpoint?
        do { pending = force ? nil : try pendingCheckpoint(kind: kind, settings: configuration) }
        catch { fail(error); return }
        // A valid cache is already ready. Never publish .initial just to rediscover it asynchronously:
        // foregrounding and normal disconnects would briefly animate the green bar back to zero.
        if !force {
            do {
                if let account = try accounts.load(kind), let saved = try caches.load(for: configuration),
                   saved.isValid(for: account, now: Date(), family: family, settings: configuration) {
                    preparationTask?.cancel(); generation = UUID()
                    cache = saved; apply(saved)
                    scanning = false; resumablePreparation = false
                    progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "节点缓存有效")
                    message = "节点缓存有效"
                    try? checkpoints.remove(for: configuration)
                    return
                }
            } catch { fail(error); return }
        }
        if !connected && ((cache != nil && (cache?.kind != kind || cache?.addressFamily != family))
            || (endpoints.first != nil && (endpoints.first?.kind != kind || endpoints.first?.family != family))) {
            cache = nil
            results = [:]
            endpoints = []
            measurements = [:]
        }
        guard allowOptimization else { return }
        if connected && isIncludeAllNetworksActive {
            message = "全局强力锁网模式下请先断开 VPN 再重新优选"
            return
        }
        if (force && !connected) || cache?.kind != kind || cache?.addressFamily != family {
            if !connected { cache = nil; results = [:]; endpoints = []; measurements = [:] }
        }
        settingsDebounceTask?.cancel()
        settingsDebounceTask = nil
        let previousSecondary = secondaryProtocolTask
        previousSecondary?.cancel()
        secondaryProtocolTask = nil
        let previous = preparationTask
        previous?.cancel()
        pendingAutoConnect = nil
        let ticket = UUID(); generation = ticket; taskPreference = settings.protocolPreference; taskKind = kind; taskFamily = family; taskFingerprint = configuration.measurementFingerprint
        taskCacheLifetime = configuration.cacheLifetime
        clearOptimizationCompletionBanner()
        hideOptimizationStatus = false
        scanning = true
        resumablePreparation = pending != nil
        progress = pending?.progress ?? .initial
        message = pending.map { "继续上次优选 · 已保留 \($0.cursor) 轮初筛、\($0.completed.count) 个节点的质量复测" }
            ?? "正在检查 \(kind.label) · \(family.label) 注册与\(configuration.cacheDurationText)缓存"
        preparationTask = Task { [self] in
            defer {
                if generation == ticket {
                    scanning = false
                    endBackgroundExecution()
                    preparationTask = nil
                }
            }
            // The SDK owns process-global state. A protocol switch must await teardown first (bounded).
            await awaitTaskWithTimeout(previous, timeoutMs: 2_500, label: "prep.previous")
            await awaitTaskWithTimeout(previousSecondary, timeoutMs: 2_500, label: "prep.secondary")
            guard generation == ticket else { return }
            if Task.isCancelled { return }
            if !connected, let mgr = manager, (mgr.isOnDemandEnabled || onDemandSaveTask != nil || stopTask != nil) {
                onDemandSaveToken = UUID()
                let prevSave = onDemandSaveTask
                prevSave?.cancel()
                onDemandSaveTask = nil
                await awaitTaskWithTimeout(prevSave, timeoutMs: 2_000, label: "prep.onDemandSave")
                stopTaskToken = UUID()
                let prevStop = stopTask
                prevStop?.cancel()
                stopTask = nil
                await awaitTaskWithTimeout(prevStop, timeoutMs: 2_000, label: "prep.stopTask")
                guard generation == ticket, !Task.isCancelled else { return }
                if status != .invalid && mgr.isOnDemandEnabled {
                    mgr.isOnDemandEnabled = false
                    mgr.onDemandRules = nil
                    _ = await savePreferencesBounded(mgr, timeoutMs: 3_000, label: "prep.disableOnDemand")
                }
            }
            do {
                let activeCheckpoints: OptimizationCheckpointStore? = connected ? nil : checkpoints
                let preparation = NodePreparation(accounts: accounts, caches: caches,
                    registration: WARPRegistration(), optimizer: MihomoOptimizer(family: family, settings: configuration, checkpoints: activeCheckpoints ?? OptimizationCheckpointStore(root: FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-ephemeral-checkpoints")), userInitiated: force, bindInterface: connected ? currentPhysicalInterface : nil, isExpensiveNetwork: isCurrentPhysicalPathExpensive),
                    family: family, settings: configuration, checkpoints: activeCheckpoints)
                let ready = try await preparation.prepare(kind: kind, force: force) { [weak self] update in
                    await self?.receive(update, ticket: ticket, kind: kind)
                }
                try Task.checkCancellation()
                guard generation == ticket, selected.kind == kind, addressFamily == family else { return }
                cache = ready.cache
                resumablePreparation = false
                errorMessage = nil
                appFailedEndpoints.removeAll()
                apply(ready.cache)
                if !ready.reusedCache {
                        progress = .init(stage: .ready, fraction: 1, title: "优选已完成", detail: message)
                    holdOptimizationCompletionBanner(progress)
                    if settings.autoConnectAfterOptimization { pendingAutoConnect = ticket }
                }
                if connected {
                    if let currentEP = runtimeState?.endpoint { selected = currentEP }
                    message = "新缓存已就绪（VPN 保持连接），可在选择线路中切换"
                } else {
                    message = ready.reusedCache ? "已使用 \(kind.label) 节点缓存，无需重复注册或优选（\(family.label)）" : "\(kind.label) · \(family.label) 优选完成，缓存\(configuration.cacheDurationText)"
                }
                Diagnostics.record("cache \(ready.reusedCache ? "hit" : "saved") protocol=\(kind.rawValue) family=\(family.rawValue)", process: "app")
                applyRefreshBenchmarkIfNeeded(family: family, configuration: configuration)
            } catch {
                guard generation == ticket else { return }
                if Task.isCancelled || error is CancellationError {
                    pendingAutoConnect = nil
                    message = "已暂停，已完成的探测已保存；回来后会继续优选"
                    progress = progress.stopped(failed: false, detail: message)
                }
                else if error is EndpointProbe.BudgetReached {
                    pendingAutoConnect = nil
                    message = "本轮优选时间已到，已保存进度，可继续优选。"
                    progress = progress.stopped(failed: false, detail: message)
                } else if !(error is FastHandshakeScreener.ScreeningUnavailableError), settings.protocolPreference == .auto, let fallback = nextAutoProtocol(after: kind) {
                    autoProtocolAttempted.insert(kind)
                    Diagnostics.record("auto protocol fallback \(kind.rawValue) -> \(fallback.rawValue)", process: "app")
                    var updated = settings
                    updated.tunnelProtocol = fallback
                    if (try? applySettings(updated)) != nil, generation != ticket { return }
                    pendingAutoConnect = nil
                    fail(error)
                } else {
                    pendingAutoConnect = nil
                    fail(error)
                }
                resumablePreparation = (try? pendingCheckpoint(kind: kind, settings: configuration)) != nil
            }
            guard generation == ticket else { return }
            scanning = false
            endBackgroundExecution()
            preparationTask = nil
            if errorMessage == nil && cacheIsFresh {
                Task { @MainActor [weak self] in
                    await self?.connectAfterOptimizationIfReady()
                }
            } else {
                pendingAutoConnect = nil
            }
        }
    }

    func receive(_ update: PreparationUpdate, ticket: UUID, kind: WARPProtocol) {
        guard generation == ticket, selected.kind == kind else { return }
        switch update {
        case .status(let text): message = text
        case .progress(let value):
            if value.stage == .ready, progress.stage == .finalizing {
                completedOptimizationStage = progress
            }
            progress = value; message = value.detail
        case .sample(let result):
            resumablePreparation = true
            if !foreground { Diagnostics.record("background measurement saved endpoint=\(result.endpoint.id) rounds=\(result.samples.count)", process: "app") }
            // While VPN is connected, keep the live node list stable during background scan until the new cache commits.
            guard !connected else { return }
            results[result.endpoint.id] = result
            let cap = effectiveSettings.strength.cacheSize
            let ranked = Array(results.values.filter { $0.endpoint.kind == kind }.sorted(by: ProbeResult.isBetter).prefix(cap))
            endpoints = ranked.map(\.endpoint)
            // Fast-First: unlock in-memory connection immediately once the first verified node is ready,
            // without exceeding the final cacheSize cap so node count never inflates then drops.
            if let account = try? accounts.load(kind),
               let interim = try? NodeCache(account: account, results: ranked, now: Date(), family: addressFamily, settings: effectiveSettings) {
                cache = interim
                if !connected, automaticSelection, let best = endpoints.first { selected = best }
            }
        }
    }

    func startDualProtocolPreparation(force: Bool, allowOptimization: Bool) {
        let family = addressFamily
        let configuration = effectiveSettings
        let dualOrder: [WARPProtocol] = (selected.kind == .wg) ? [.wg, .awg] : [.awg, .wg]

        if scanning, taskPreference == .auto, taskFamily == family,
           taskFingerprint == configuration.measurementFingerprint, taskCacheLifetime == configuration.cacheLifetime,
           preparationTask?.isCancelled == false, !force { return }

        let protocolsToPrepare: [WARPProtocol]
        if force {
            protocolsToPrepare = dualOrder
        } else {
            protocolsToPrepare = dualOrder.filter { kind in
                !hasValidCache(for: kind, family: family, settings: configuration)
            }
        }

        // Both AWG and WG already have valid caches — pick the lower-latency protocol immediately.
        if !force, protocolsToPrepare.isEmpty || !allowOptimization {
            let winner = bestCachedProtocol(family: family)
            let winnerConfig = configuration.forProtocol(winner).connectionSettings
            if let account = try? accounts.load(winner),
               let saved = try? caches.load(for: winnerConfig),
               saved.isValid(for: account, now: Date(), family: family, settings: winnerConfig) {
                preparationTask?.cancel(); generation = UUID()
                if settings.tunnelProtocol != winner {
                    settings.tunnelProtocol = winner
                    try? settings.save(root: offlineSettingsRoot)
                    }
                if !connected, selected.kind != winner { selected = WARPEndpoint.placeholder(for: settings) }
                let displayCache = (connected && saved.kind != selected.kind)
                    ? (try? caches.load(for: configuration.forProtocol(selected.kind).connectionSettings))
                    : saved
                if let displayCache {
                    cache = displayCache; apply(displayCache)
                }
                scanning = false; resumablePreparation = false
                if allowOptimization {
                    for kind in WARPProtocol.allCases {
                        try? checkpoints.remove(for: configuration.forProtocol(kind).connectionSettings)
                    }
                }
                let detail = dualComparisonSummary(winner: winner, family: family, failed: [])
                progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: detail)
                message = detail
                return
            }
        }

        guard allowOptimization else { return }
        if connected && isIncludeAllNetworksActive {
            message = "全局强力锁网模式下请先断开 VPN 再重新优选"
            return
        }

        // If one protocol already has a valid cache (single-sided supplement), load it immediately
        // so the user keeps ready nodes and can connect without waiting for the second protocol.
        var preloadedKind: WARPProtocol? = nil
        if !force, let readyKind = dualOrder.first(where: { !protocolsToPrepare.contains($0) }),
           hasValidCache(for: readyKind, family: family, settings: configuration) {
            let readyConfig = configuration.forProtocol(readyKind).connectionSettings
            if let saved = try? caches.load(for: readyConfig) {
                if settings.tunnelProtocol != readyKind {
                    settings.tunnelProtocol = readyKind
                    try? settings.save(root: offlineSettingsRoot)
                        }
                if !connected && selected.kind != readyKind { selected = WARPEndpoint.placeholder(for: settings) }
                if !connected || saved.kind == selected.kind {
                    cache = saved; apply(saved)
                }
                preloadedKind = readyKind
            }
        } else if force && !connected {
            cache = nil; results = [:]; endpoints = []
        }

        settingsDebounceTask?.cancel()
        settingsDebounceTask = nil
        let previousSecondary = secondaryProtocolTask
        previousSecondary?.cancel()
        secondaryProtocolTask = nil
        let previous = preparationTask
        previous?.cancel()
        pendingAutoConnect = nil
        let ticket = UUID()
        generation = ticket
        taskPreference = .auto
        taskKind = protocolsToPrepare.first ?? selected.kind
        taskFamily = family
        taskFingerprint = configuration.measurementFingerprint
        taskCacheLifetime = configuration.cacheLifetime
        clearOptimizationCompletionBanner()
        hideOptimizationStatus = false
        scanning = true
        resumablePreparation = protocolsToPrepare.contains {
            (try? pendingCheckpoint(kind: $0, settings: configuration.forProtocol($0).connectionSettings)) != nil
        }
        progress = .initial
        if protocolsToPrepare.count == 2 {
            message = "自动模式 · 正在依次优选 AWG 与 WG 线路"
        } else if let missing = protocolsToPrepare.first {
            message = "自动模式 · 正在补测 \(missing.label) 线路以对比延迟"
        }

        preparationTask = Task { [self] in
            defer {
                if generation == ticket {
                    scanning = false
                    endBackgroundExecution()
                    preparationTask = nil
                }
            }
            await awaitTaskWithTimeout(previous, timeoutMs: 2_500, label: "dual.previous")
            await awaitTaskWithTimeout(previousSecondary, timeoutMs: 2_500, label: "dual.secondary")
            guard generation == ticket else { return }
            if Task.isCancelled { return }
            if !connected, let mgr = manager, (mgr.isOnDemandEnabled || onDemandSaveTask != nil || stopTask != nil) {
                onDemandSaveToken = UUID()
                let prevSave = onDemandSaveTask
                prevSave?.cancel()
                onDemandSaveTask = nil
                await awaitTaskWithTimeout(prevSave, timeoutMs: 2_000, label: "dual.onDemandSave")
                stopTaskToken = UUID()
                let prevStop = stopTask
                prevStop?.cancel()
                stopTask = nil
                await awaitTaskWithTimeout(prevStop, timeoutMs: 2_000, label: "dual.stopTask")
                guard generation == ticket, !Task.isCancelled else { return }
                if status != .invalid && mgr.isOnDemandEnabled {
                    mgr.isOnDemandEnabled = false
                    mgr.onDemandRules = nil
                    _ = await savePreferencesBounded(mgr, timeoutMs: 3_000, label: "dual.disableOnDemand")
                }
            }

            var failedProtocols: [WARPProtocol] = []
            var lastError: Error?
            var cancelledOrBudget = false
            var deferredSecondaryProtocol: WARPProtocol?

            for (idx, stepKind) in protocolsToPrepare.enumerated() {
                if Task.isCancelled || generation != ticket { cancelledOrBudget = true; break }
                let stepConfig = configuration.forProtocol(stepKind).connectionSettings
                do {
                    let activeCheckpoints: OptimizationCheckpointStore? = connected ? nil : checkpoints
                    let preparation = NodePreparation(
                        accounts: accounts,
                        caches: caches,
                        registration: WARPRegistration(),
                        optimizer: MihomoOptimizer(family: family, settings: stepConfig, checkpoints: activeCheckpoints ?? OptimizationCheckpointStore(root: FileManager.default.temporaryDirectory.appendingPathComponent("dsvpn-ephemeral-checkpoints")), userInitiated: force, bindInterface: connected ? currentPhysicalInterface : nil, isExpensiveNetwork: isCurrentPhysicalPathExpensive),
                        family: family,
                        settings: stepConfig,
                        checkpoints: activeCheckpoints
                    )
                    let ready = try await preparation.prepare(kind: stepKind, force: force) { [weak self] update in
                        await self?.receiveDualUpdate(update, ticket: ticket, kind: stepKind, stepIndex: idx, totalSteps: protocolsToPrepare.count)
                    }
                    try Task.checkCancellation()
                    guard generation == ticket, addressFamily == family else { cancelledOrBudget = true; break }
                    // Fast-First: if no cache is shown yet (e.g. step 1 of 2 finished), expose it immediately
                    // so the user can connect even while step 2 probes the second protocol.
                    if cache == nil || cache?.kind == stepKind {
                        if settings.tunnelProtocol != stepKind {
                            settings.tunnelProtocol = stepKind
                            try? settings.save(root: offlineSettingsRoot)
                        }
                        if !connected && selected.kind != stepKind { selected = WARPEndpoint.placeholder(for: settings) }
                        if !connected || ready.cache.kind == selected.kind {
                            cache = ready.cache
                            apply(ready.cache)
                        }
                    }
                    Diagnostics.record("dual-auto step=\(idx + 1)/\(protocolsToPrepare.count) protocol=\(stepKind.rawValue) cache=\(ready.reusedCache ? "hit" : "saved")", process: "app")
                    // Primary-First: only shortcut on initial unforced cold-start; explicit user-triggered
                    // resets/re-optimizations (force == true) run all protocols to 100% so progress stays honest.
                    if !force && idx == 0 && protocolsToPrepare.count == 2 {
                        deferredSecondaryProtocol = protocolsToPrepare[1]
                        break
                    }
                } catch {
                    guard generation == ticket else { cancelledOrBudget = true; break }
                    if Task.isCancelled || error is CancellationError {
                        message = "已暂停，已完成的探测已保存；回来后会继续优选"
                        progress = progress.stopped(failed: false, detail: message)
                        cancelledOrBudget = true
                        break
                    }
                    if error is EndpointProbe.BudgetReached {
                        if idx < protocolsToPrepare.count - 1 {
                            failedProtocols.append(stepKind)
                            lastError = error
                            Diagnostics.record("dual-auto protocol=\(stepKind.rawValue) budget reached; failing over to next protocol", process: "app")
                            continue
                        }
                        message = "本轮优选时间已到，已保存进度，可继续优选。"
                        progress = progress.stopped(failed: false, detail: message)
                        cancelledOrBudget = true
                        break
                    }
                    failedProtocols.append(stepKind)
                    lastError = error
                    Diagnostics.record("dual-auto protocol=\(stepKind.rawValue) failed: \(error.localizedDescription)", process: "app")
                }
            }

            guard generation == ticket else { return }
            if cancelledOrBudget {
                pendingAutoConnect = nil
                resumablePreparation = protocolsToPrepare.contains {
                    (try? pendingCheckpoint(kind: $0, settings: configuration.forProtocol($0).connectionSettings)) != nil
                }
                scanning = false
                endBackgroundExecution()
                return
            }

            let validKinds = [WARPProtocol.awg, .wg].filter {
                hasValidCache(for: $0, family: family, settings: configuration)
            }
            if validKinds.isEmpty {
                pendingAutoConnect = nil
                let fallbackMsg: LocalizedText = family == .ipv6
                    ? "AWG 与 WG 在 IPv6 下均未找到可用节点，当前网络可能不支持 IPv6 或节点不可达，请切回 IPv4 或更换网络后重试。"
                    : "AWG 与 WG 均未找到可用节点，请检查网络后重试。"
                fail(family == .ipv6 ? WARPError.message(fallbackMsg) : (lastError ?? WARPError.message(fallbackMsg)), logToDiagnostics: failedProtocols.isEmpty)
                resumablePreparation = protocolsToPrepare.contains {
                    (try? pendingCheckpoint(kind: $0, settings: configuration.forProtocol($0).connectionSettings)) != nil
                }
            } else {
                let winner: WARPProtocol
                if validKinds.count == 2 {
                    winner = bestCachedProtocol(family: family)
                } else {
                    winner = validKinds[0]
                }
                let winnerConfig = configuration.forProtocol(winner).connectionSettings
                if settings.tunnelProtocol != winner {
                    settings.tunnelProtocol = winner
                    try? settings.save(root: offlineSettingsRoot)
                    }
                if !connected && selected.kind != winner { selected = WARPEndpoint.placeholder(for: settings) }
                let displayConfig = connected ? configuration.forProtocol(selected.kind).connectionSettings : winnerConfig
                if let displayCache = try? caches.load(for: displayConfig) {
                    cache = displayCache
                    apply(displayCache)
                }
                resumablePreparation = false
                errorMessage = nil
                appFailedEndpoints.removeAll()
                if settings.autoConnectAfterOptimization && (preloadedKind == nil || force) {
                    pendingAutoConnect = ticket
                }
                let summary = dualComparisonSummary(winner: winner, family: family, failed: failedProtocols)
                message = summary
                progress = .init(stage: .ready, fraction: 1, title: "优选已完成", detail: summary)
                holdOptimizationCompletionBanner(progress)
                Diagnostics.record("dual-auto adjudicated winner=\(winner.rawValue) failed=\(failedProtocols.map(\.rawValue).joined(separator: ","))", process: "app")
                applyRefreshBenchmarkIfNeeded(family: family, configuration: configuration)
            }

            guard generation == ticket else { return }
            scanning = false
            endBackgroundExecution()
            preparationTask = nil
            let willAutoConnect = errorMessage == nil && cacheIsFresh
                && (pendingAutoConnect == ticket || settings.autoConnectAfterOptimization)
            if errorMessage == nil && cacheIsFresh {
                Task { @MainActor [weak self] in
                    await self?.connectAfterOptimizationIfReady()
                }
            } else {
                pendingAutoConnect = nil
            }
            if !willAutoConnect,
               let secondary = deferredSecondaryProtocol,
               !connected,
               !busy,
               generation == ticket,
               addressFamily == family,
               settings.protocolPreference == .auto {
                scheduleSilentSecondaryPreparation(
                    kind: secondary,
                    family: family,
                    configuration: configuration,
                    force: force,
                    ticket: ticket
                )
            }
        }
    }

    func receiveDualUpdate(_ update: PreparationUpdate, ticket: UUID, kind: WARPProtocol, stepIndex: Int, totalSteps: Int) {
        guard generation == ticket else { return }
        switch update {
        case .status(let text):
            message = totalSteps > 1 ? "[\(stepIndex + 1)/\(totalSteps)] \(kind.label) · \(text)" : "\(kind.label) · \(text)"
        case .progress(let value):
            let scaledFraction = (Double(stepIndex) + value.fraction) / Double(max(1, totalSteps))
            let stepTitle: LocalizedText = totalSteps > 1
                ? "[\(stepIndex + 1)/\(totalSteps)] \(kind.label) · \(value.title)"
                : "\(kind.label) · \(value.title)"
            let adjusted = PreparationProgress(
                stage: (stepIndex + 1 < totalSteps && value.stage == .ready) ? .finalizing : value.stage,
                fraction: min(0.99, scaledFraction),
                title: stepTitle,
                detail: value.detail,
                substep: value.substep,
                substepTotal: value.substepTotal,
                substepLabel: value.substepLabel,
                steps: value.steps
            )
            progress = adjusted
            message = value.detail
        case .sample(let result):
            resumablePreparation = true
            if !foreground { Diagnostics.record("background measurement saved endpoint=\(result.endpoint.id) rounds=\(result.samples.count)", process: "app") }
            // Keep live node list stable while VPN is connected until the new cache commits.
            guard !connected else { return }
            // Keep Fast-First unlock for the first protocol when no cache is loaded yet,
            // without wiping an already-ready sibling cache during step 2 / single-sided supplement.
            guard cache == nil || cache?.kind == kind else { return }
            if settings.tunnelProtocol != kind {
                settings.tunnelProtocol = kind
                try? settings.save(root: offlineSettingsRoot)
            }
            if selected.kind != kind { selected = WARPEndpoint.placeholder(for: settings) }
            results[result.endpoint.id] = result
            let cap = effectiveSettings.strength.cacheSize
            let ranked = Array(results.values.filter { $0.endpoint.kind == kind }.sorted(by: ProbeResult.isBetter).prefix(cap))
            endpoints = ranked.map(\.endpoint)
            if let account = try? accounts.load(kind),
               let interim = try? NodeCache(account: account, results: ranked, now: Date(), family: addressFamily, settings: effectiveSettings.forProtocol(kind)) {
                cache = interim
                if automaticSelection, let best = endpoints.first { selected = best }
            }
        }
    }

    private func scheduleSilentSecondaryPreparation(
        kind: WARPProtocol,
        family: IPAddressFamily,
        configuration: UserSettings,
        force: Bool,
        ticket: UUID
    ) {
        secondaryProtocolTask?.cancel()
        let secondaryToken = UUID()
        secondaryProtocolTaskToken = secondaryToken
        secondaryProtocolTask = Task(priority: .utility) { [weak self] in
            defer {
                if let self, self.secondaryProtocolTaskToken == secondaryToken {
                    self.secondaryProtocolTask = nil
                }
            }
            try? await Task.sleep(for: .milliseconds(1500))
            guard let self,
                  !Task.isCancelled,
                  self.generation == ticket,
                  !self.connected,
                  !self.busy,
                  !self.scanning,
                  self.addressFamily == family,
                  self.settings.protocolPreference == .auto else { return }

            let stepConfig = configuration.forProtocol(kind).connectionSettings
            let preparation = NodePreparation(
                accounts: self.accounts,
                caches: self.caches,
                registration: WARPRegistration(),
                optimizer: MihomoOptimizer(family: family, settings: stepConfig, checkpoints: self.checkpoints, userInitiated: false, isExpensiveNetwork: self.isCurrentPhysicalPathExpensive),
                family: family,
                settings: stepConfig,
                checkpoints: self.checkpoints
            )
            do {
                let ready = try await preparation.prepare(kind: kind, force: force) { _ in }
                guard !Task.isCancelled,
                      self.generation == ticket,
                      !self.connected,
                      !self.busy,
                      !self.scanning,
                      self.addressFamily == family,
                      self.settings.protocolPreference == .auto else { return }

                let winner = self.bestCachedProtocol(family: family)
                Diagnostics.record("dual-auto silent-secondary protocol=\(kind.rawValue) cache=\(ready.reusedCache ? "hit" : "saved") winner=\(winner.rawValue)", process: "app")
                if winner == kind, self.automaticSelection {
                    if self.settings.tunnelProtocol != winner {
                        self.settings.tunnelProtocol = winner
                        try? self.settings.save(root: self.offlineSettingsRoot)
                        }
                    if self.selected.kind != winner { self.selected = WARPEndpoint.placeholder(for: self.settings) }
                    self.cache = ready.cache
                    self.apply(ready.cache)
                }
                let summary = self.dualComparisonSummary(winner: winner, family: family, failed: [])
                self.message = summary
                self.progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: summary)
            } catch {
                if !(Task.isCancelled || error is CancellationError) {
                    Diagnostics.record("dual-auto silent-secondary protocol=\(kind.rawValue) skipped: \(error.localizedDescription)", process: "app")
                }
            }
        }
    }

    func dualComparisonSummary(winner: WARPProtocol, family: IPAddressFamily, failed: [WARPProtocol]) -> LocalizedText {
        let awgLat = lowestLatency(for: .awg, family: family)
        let wgLat = lowestLatency(for: .wg, family: family)
        if let a = awgLat, let w = wgLat {
            if winner == .wg {
                return "双协议择优完成 · WG \(w) ms 优于 AWG \(a) ms"
            } else if a == w {
                return "双协议择优完成 · AWG \(a) ms（与 WG 持平）"
            } else {
                return "双协议择优完成 · AWG \(a) ms 优于 WG \(w) ms"
            }
        }
        if let failedKind = failed.first, failedKind != winner {
            return "\(winner.label) 已就绪（\(failedKind.label) 当前网络不可用，已自动跳过）"
        }
        return "\(winner.label) 线路已就绪"
    }

    func applyRefreshBenchmarkIfNeeded(family: IPAddressFamily, configuration: UserSettings) {
        guard let benchmark = pendingRefreshBenchmark else { return }
        pendingRefreshBenchmark = nil

        let candidateEndpoint = (cache.flatMap { preferredNode(in: $0) }) ?? endpoints.first ?? selected
        let candidateLatency = latency(for: candidateEndpoint)

        if let newLat = candidateLatency, newLat > 0, newLat < benchmark.latencyMS {
            selected = candidateEndpoint
            if !automaticSelection {
                storeChoice(endpoint: candidateEndpoint, automatic: false)
            }
            let notice: LocalizedText = "已切换更低延迟节点 · \(newLat) ms（原 \(benchmark.latencyMS) ms）"
            nodeRefreshNotice = notice
            message = notice
            progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: notice)
            return
        }

        // No newly probed node beat the benchmark latency — preserve the previous node.
        let keepKind = benchmark.endpoint.kind
        let keepConfig = configuration.forProtocol(keepKind).connectionSettings
        if settings.tunnelProtocol != keepKind {
            settings.tunnelProtocol = keepKind
            try? settings.save(root: offlineSettingsRoot)
            }
        if selected.kind != keepKind { selected = WARPEndpoint.placeholder(for: settings) }
        if let existingCache = try? caches.load(for: keepConfig) {
            if !existingCache.results.contains(where: { $0.endpoint == benchmark.endpoint }),
               let savedProbe = benchmark.probeResult,
               let account = try? accounts.load(keepKind),
               let merged = try? NodeCache(
                   account: account,
                   results: [savedProbe] + existingCache.results,
                   now: Date(),
                   family: family,
                   settings: keepConfig,
                   previous: existingCache
               ) {
                try? caches.save(merged)
                cache = merged
                apply(merged)
            } else {
                cache = existingCache
                apply(existingCache)
            }
        }
        if let savedMeasurement = benchmark.measurement {
            measurements[benchmark.endpoint.id] = savedMeasurement
        }
        selected = benchmark.endpoint
        if !automaticSelection {
            storeChoice(endpoint: benchmark.endpoint, automatic: false)
        }
        let notice: LocalizedText = "当前节点已是最低延迟，保持不变（\(benchmark.latencyMS) ms）"
        nodeRefreshNotice = notice
        message = notice
        progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: notice)
    }

    func pendingCheckpoint(kind: WARPProtocol, settings: UserSettings) throws -> OptimizationCheckpoint? {
        try Self.pendingCheckpoint(kind: kind, settings: settings, accounts: accounts, caches: caches, checkpoints: checkpoints)
    }

    nonisolated static func pendingCheckpoint(kind: WARPProtocol, settings: UserSettings, accounts: KeychainAccountStore,
                                                      caches: NodeCacheStore, checkpoints: OptimizationCheckpointStore) throws -> OptimizationCheckpoint? {
        guard let account = try accounts.load(kind), let saved = try checkpoints.load(for: settings),
              saved.isValid(account: account, settings: settings, now: Date()) else { return nil }
        if let cached = try caches.load(for: settings),
           cached.isValid(for: account, now: Date(), family: settings.addressFamily, settings: settings),
           cached.createdAt >= saved.startedAt || settings.cacheNeverExpires && saved.userInitiated != true { return nil }
        return saved
    }

    func apply(_ cache: NodeCache) {
        guard cache.kind == selected.kind, cache.addressFamily == addressFamily else { return }
        results = Dictionary(cache.results.map { ($0.endpoint.id, $0) }, uniquingKeysWith: { _, new in new })
        endpoints = cache.results.map(\.endpoint)
        measurements = NodeMeasurementStore().load(for: cache)
        let stored = AppGroupPreferences.shared.string(forKey: choiceKey)
        automaticSelection = stored == nil || stored == "auto"
        if !active {
            if let stored, stored != "auto", let manual = endpoints.first(where: { $0.id == stored }) {
                automaticSelection = false; selected = manual
            } else {
                automaticSelection = true
                if let first = preferredNode(in: cache) { selected = first }
            }
        }
    }

    func pausePreparation() {
        guard scanning else { return }
        preparationTask?.cancel()
        scanning = false
        resumablePreparation = true
        message = "已暂停优选，点击继续可从当前进度恢复"
        progress = progress.stopped(failed: false, detail: message)
    }

    func resumePreparation() {
        guard !scanning, !disconnectingForOptimization else { return }
        startPreparation(force: !resumablePreparation)
    }

    func probeResult(for endpoint: WARPEndpoint) -> ProbeResult? {
        results[endpoint.id] ?? cache?.results.first(where: { $0.endpoint == endpoint })
    }

    func cacheExpiryShortText(at now: Date) -> LocalizedText {
        guard let cache else { return scanning ? "优选中…" : "待优选" }
        let policy = cacheValidationSettings
        if policy.cacheNeverExpires { return "永不过期" }
        let remaining = cache.expiry(settings: policy).timeIntervalSince(now)
        if remaining <= 0 { return "已过期" }
        let totalHours = Int(remaining) / 3600
        let days = totalHours / 24
        let hours = totalHours % 24
        if days >= 1 {
            return "剩余 \(days)天 \(hours)小时"
        }
        if hours >= 1 {
            return "剩余 \(hours)小时"
        }
        return "剩余不足 1小时"
    }

    func cacheRemainingRatio(at now: Date) -> Double {
        guard let cache else { return 0 }
        let policy = cacheValidationSettings
        if policy.cacheNeverExpires { return 1 }
        let lifetime = policy.cacheLifetime
        guard lifetime.isFinite, lifetime > 0 else { return 1 }
        let remaining = cache.expiry(settings: policy).timeIntervalSince(now)
        return max(0, min(1, remaining / lifetime))
    }

    func isCacheExpiringSoon(at now: Date) -> Bool {
        guard let cache else { return false }
        let policy = cacheValidationSettings
        if policy.cacheNeverExpires { return false }
        let remaining = cache.expiry(settings: policy).timeIntervalSince(now)
        return remaining > 0 && remaining < 86_400
    }

    func refreshFromHomeCard() {
        guard canOptimize, !scanning else { return }
        if connected && isIncludeAllNetworksActive {
            let text: LocalizedText = "全局强力锁网模式下请先断开 VPN 再重新优选"
            message = text
            errorMessage = text.localized(in: settings.language)
            return
        }
        if active {
            let text: LocalizedText
            if runtimeState?.target?.isGLaDOS != true {
                text = "WARP 已连接，断开后可重新优选节点，避免同密钥握手导致当前连接卡顿"
            } else {
                text = "当前 VPN 正在运行，断开后会自动注册并更新节点"
            }
            message = text
            errorMessage = text.localized(in: settings.language)
            return
        }
        autoProtocolAttempted.removeAll()
        errorMessage = nil
        startPreparation(force: true, allowOptimization: true, allowWhileConnected: false)
    }

    /// Confirms node reselection from the home cache card: disconnects cleanly if active,
    /// preserves the WARP identity keys, re-optimizes nodes, and reconnects automatically.
    func confirmReselectNodesFromHome() {
        guard canOptimize, !scanning, !disconnectingForOptimization else { return }
        if connected && isIncludeAllNetworksActive {
            let text: LocalizedText = "全局强力锁网模式下请先断开 VPN 再重新优选"
            message = text
            errorMessage = text.localized(in: settings.language)
            return
        }
        resetIdentityTask?.cancel()
        completionDismissTask?.cancel()
        completionDismissTask = nil
        let prevPreparationTask = preparationTask
        let prevSecondaryProtocolTask = secondaryProtocolTask
        let prevMeasurementTask = measurementTask
        let prevSwitchingTask = switchingTask
        let prevConnectionTask = connectionTask
        prevPreparationTask?.cancel()
        prevSecondaryProtocolTask?.cancel()
        secondaryProtocolTask = nil
        prevMeasurementTask?.cancel()
        prevSwitchingTask?.cancel()
        prevConnectionTask?.cancel()
        switchingTaskToken = UUID()
        generation = UUID()
        scanning = false
        completedOptimizationStage = nil
        resumablePreparation = false
        autoProtocolAttempted.removeAll()
        errorMessage = nil
        disconnectingForOptimization = true
        message = active ? "已发起节点重选，完成后将自动重连" : "正在重新优选节点，完成后将自动连接"
        Diagnostics.record("reselectNodes started active=\(active) status=\(status.rawValue)", process: "app")
        let resetToken = UUID()
        resetIdentityTaskToken = resetToken
        resetIdentityTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.resetIdentityTaskToken == resetToken {
                    self.disconnectingForOptimization = false
                    self.resetIdentityTask = nil
                }
            }
            await self.awaitTaskWithTimeout(prevPreparationTask, label: "reselect.preparation")
            await self.awaitTaskWithTimeout(prevSecondaryProtocolTask, label: "reselect.secondary")
            await self.awaitTaskWithTimeout(prevMeasurementTask, label: "reselect.measurement")
            await self.awaitTaskWithTimeout(prevSwitchingTask, label: "reselect.switching")
            await self.awaitTaskWithTimeout(prevConnectionTask, label: "reselect.connection")
            self.preparationTask = nil
            self.switching = false
            self.switchingTargetID = nil
            self.switchingTask = nil
            if self.active || self.status == .connecting || self.status == .disconnecting || self.status == .reasserting {
                Diagnostics.record("reselectNodes disconnecting status=\(self.status.rawValue)", process: "app")
                self.disconnect()
                do {
                    try await self.waitUntilDisconnected()
                } catch {
                    if !Task.isCancelled {
                        self.fail(error)
                    }
                    return
                }
                await self.awaitTaskWithTimeout(self.connectionTask, label: "reselect.pendingConnection")
                try? await Task.sleep(for: .milliseconds(300))
            }
            guard !Task.isCancelled, !self.active, self.connectionTask == nil else {
                Diagnostics.record("reselectNodes aborted cancelled=\(Task.isCancelled) active=\(self.active) hasConnTask=\(self.connectionTask != nil)", process: "app")
                return
            }
            self.disconnectingForOptimization = false
            Diagnostics.record("reselectNodes ready -> startPreparation(force: true)", process: "app")
            self.startPreparation(force: true, allowOptimization: true, allowWhileConnected: false)
        }
    }

    func hasValidCache(for kind: WARPProtocol, family: IPAddressFamily, settings: UserSettings) -> Bool {
        var config = settings.forProtocol(kind).connectionSettings
        config.addressFamily = family
        guard let account = try? accounts.load(kind),
              let saved = try? caches.load(for: config) else { return false }
        return saved.isValid(for: account, now: Date(), family: family, settings: config)
    }

    func lowestLatency(for kind: WARPProtocol, family: IPAddressFamily) -> Int? {
        var config = effectiveSettings.forProtocol(kind).connectionSettings
        config.addressFamily = family
        guard let account = try? accounts.load(kind),
              let cached = try? caches.load(for: config),
              cached.isValid(for: account, now: Date(), family: family, settings: config),
              !cached.results.isEmpty else { return nil }
        let savedMeasurements = NodeMeasurementStore().load(for: cached)
        return cached.results.compactMap { result -> Int? in
            if let live = savedMeasurements[result.endpoint.id]?.latencyMS {
                return live > 0 ? live : nil
            }
            if let med = result.median, med > 0 { return Int(med) }
            return nil
        }.min()
    }

    /// Compares both AWG and WG caches and picks the faster healthy protocol.
    /// Avoids locking Auto mode onto a crippled 1-2 node cache when the sibling protocol has >= 3 nodes.
    func bestCachedProtocol(family: IPAddressFamily? = nil) -> WARPProtocol {
        let targetFamily = family ?? settings.addressFamily
        let awgValid = hasValidCache(for: .awg, family: targetFamily, settings: effectiveSettings)
        let wgValid = hasValidCache(for: .wg, family: targetFamily, settings: effectiveSettings)
        var awgSettings = effectiveSettings; awgSettings.addressFamily = targetFamily
        var wgSettings = effectiveSettings; wgSettings.addressFamily = targetFamily
        let awgCount = awgValid ? ((try? caches.load(for: awgSettings.forProtocol(.awg).connectionSettings))?.results.count ?? 0) : 0
        let wgCount = wgValid ? ((try? caches.load(for: wgSettings.forProtocol(.wg).connectionSettings))?.results.count ?? 0) : 0
        let awgLatency = lowestLatency(for: .awg, family: targetFamily)
        let wgLatency = lowestLatency(for: .wg, family: targetFamily)
        switch (awgLatency, wgLatency) {
        case let (a?, w?):
            let awgComplete = awgCount >= 3
            let wgComplete = wgCount >= 3
            if awgComplete != wgComplete {
                return awgComplete ? .awg : .wg
            }
            return w < a ? .wg : .awg
        case (.some, nil):
            return .awg
        case (nil, .some):
            return .wg
        case (nil, nil):
            return .awg
        }
    }

}
