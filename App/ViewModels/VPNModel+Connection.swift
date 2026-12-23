import os
import Foundation
import NetworkExtension

extension VPNModel {
    func chooseAutomatic() {
        guard !nodeSwitchingUnavailable, let cache, let first = preferredNode(in: cache) else { return }
        nodeSwitchError = nil
        if scanning { preparationTask?.cancel(); generation = UUID(); scanning = false }
        if connected || restoredVerificationDegraded { beginNodeSwitch(to: first, automatic: true); return }
        automaticSelection = true; AppGroupPreferences.shared.set("auto", forKey: choiceKey)
        selected = first
    }
    func chooseNode(_ endpoint: WARPEndpoint) {
        guard !nodeSwitchingUnavailable else { return }
        let known = cache?.results.contains(where: { $0.endpoint == endpoint }) == true || endpoints.contains(endpoint)
        guard known else { return }
        nodeSwitchError = nil
        if scanning { preparationTask?.cancel(); generation = UUID(); scanning = false }
        if connected || restoredVerificationDegraded {
            if connected && !automaticSelection && selected == endpoint { return }
            beginNodeSwitch(to: endpoint, automatic: false)
            return
        }
        automaticSelection = false; selected = endpoint
        AppGroupPreferences.shared.set(endpoint.id, forKey: choiceKey)
    }

    func beginNodeSwitch(to endpoint: WARPEndpoint, automatic: Bool) {
        cancelSilentRestoredVerification()
        guard let cache else {
            let msg: LocalizedText = "暂无可用节点缓存，请先刷新节点。"
            nodeSwitchError = msg.localized(in: settings.language)
            fail(WARPError.message(msg))
            return
        }
        let previous = runtimeState
        let candidates = automatic ? CachedNodeChoice.rankedEndpoints(in: cache, measurements: measurements, preference: settings.popPreference, excludedPoPs: settings.excludedPoPCodes) : [endpoint]
        let switchToken = UUID()
        switchingTaskToken = switchToken
        switching = true
        switchingTargetID = endpoint.id
        nodeSwitchError = nil
        restoredVerifyRetryTask?.cancel()
        restoredVerifyRetryTask = nil
        invalidateVerification()
        switchingTask = Task { [weak self] in
            guard let self else { return }
            defer {
                if self.switchingTaskToken == switchToken {
                    self.switching = false
                    self.switchingTargetID = nil
                    self.switchingTask = nil
                    self.endBackgroundExecution()
                }
                self.refreshStatus()
            }
            do {
                try await verifyCandidates(candidates, automatic: automatic)
                guard !Task.isCancelled, self.switchingTaskToken == switchToken else { return }
                storeChoice(endpoint: selected, automatic: automatic)
                triggerConnectSuccessFeedback()
            } catch {
                if Task.isCancelled || error is CancellationError || self.switchingTaskToken != switchToken { return }
                if let previous, !automatic, systemConnected {
                    do { try await verifyCandidates([previous.endpoint], automatic: previous.automatic) }
                    catch {
                        if !Task.isCancelled, self.switchingTaskToken == switchToken, !self.userInitiatedDisconnect {
                            stopUnverifiedConnection()
                        }
                    }
                } else if !self.userInitiatedDisconnect {
                    stopUnverifiedConnection()
                }
                if !Task.isCancelled, self.switchingTaskToken == switchToken, !self.userInitiatedDisconnect {
                    nodeSwitchError = error.localizedDescription
                    fail(error)
                }
            }
        }
    }

    var isRunningGLaDOS: Bool {
        if let running = runningSettings {
            return running.protocolPreference == .glados
        }
        if let state = runtimeState {
            return state.settings.protocolPreference == .glados
        }
        return settings.protocolPreference == .glados
    }

    var runningGLaDOSDisplayName: String? {
        if let name = runtimeState?.gladosNodeName, !name.isEmpty { return name }
        return activeGLaDOSNode?.localizedDisplayName
    }

    var runningProtocolBadgeLabel: String {
        isRunningGLaDOS ? "AnyTLS" : (runtimeState?.endpoint.kind.label ?? selected.kind.label)
    }

    func beginGLaDOSSwitch(to node: AnyTLSNode) {
        guard !switching else { return }
        let switchToken = UUID()
        switchingTaskToken = switchToken
        switching = true
        invalidateVerification()
        message = "正在切换至 AnyTLS 节点 (\(node.localizedDisplayName))"
        switchingTask = Task { [weak self] in
            guard let self else { return }
            defer {
                if self.switchingTaskToken == switchToken {
                    self.switching = false
                    self.switchingTask = nil
                    self.endBackgroundExecution()
                }
                self.refreshStatus()
            }
            do {
                try await DisconnectedPreparation.run(
                    disconnect: { await self.stopTunnelDisablingOnDemand() },
                    waitUntilDisconnected: { try await self.waitUntilDisconnected() },
                    prepare: { }
                )
                try Task.checkCancellation()
                try await self.startGLaDOSTunnel(to: node)
                try await self.waitForTunnel()
                let expectedSessionID = ((self.manager?.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerConfiguration?["sessionID"] as? String)
                    .flatMap(UUID.init(uuidString:))
                for attempt in 0..<20 {
                    guard !Task.isCancelled, self.switchingTaskToken == switchToken,
                          !self.userInitiatedDisconnect, !self.stoppingConnection else { return }
                    self.refreshStatus()
                    if let expectedSessionID,
                       let stored = try? ActiveTunnelStore().load(),
                       stored.sessionID == expectedSessionID {
                        self.acceptRuntime(stored)
                        break
                    }
                    if self.runtimeState != nil,
                       expectedSessionID == nil || self.runtimeState?.sessionID == expectedSessionID {
                        break
                    }
                    if attempt >= 3, let session = self.manager?.connection as? NETunnelProviderSession,
                       let queried = try? await self.queryRuntime(session),
                       (expectedSessionID == nil || queried.sessionID == expectedSessionID) {
                        guard !Task.isCancelled, self.switchingTaskToken == switchToken,
                              !self.userInitiatedDisconnect, !self.stoppingConnection else { return }
                        self.acceptRuntime(queried)
                        break
                    }
                    try await Task.sleep(for: .milliseconds(150))
                }
                let trace = try await self.verifyCurrentTunnel(minimumTimeout: 9, allowFallback: true)
                guard !Task.isCancelled, self.switchingTaskToken == switchToken, !self.userInitiatedDisconnect, !self.stoppingConnection else { return }
                self.markConnected(trace)
                self.triggerConnectSuccessFeedback()
                self.progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "已切换至 AnyTLS 专线")
                self.message = "已切换至 \(node.localizedDisplayName)"
            } catch {
                if !Task.isCancelled && self.switchingTaskToken == switchToken {
                    if self.active || self.manager?.isOnDemandEnabled == true { self.stopUnverifiedConnection() }
                    self.fail(error)
                }
            }
        }
    }

    func beginWARPSwitchFromGLaDOS() {
        guard !switching else { return }
        let switchToken = UUID()
        switchingTaskToken = switchToken
        userInitiatedDisconnect = false
        switching = true
        invalidateVerification()
        message = "正在断开 AnyTLS 并切换至 \(settings.tunnelProtocol.label)"
        switchingTask = Task { [weak self] in
            guard let self else { return }
            var handedOffToConnect = false
            defer {
                if self.switchingTaskToken == switchToken {
                    self.switching = false
                    self.switchingTask = nil
                    if !handedOffToConnect && !self.active && self.connectionTask == nil && !self.scanning {
                        self.endBackgroundExecution()
                    }
                }
                self.refreshStatus()
            }
            do {
                try await DisconnectedPreparation.run(
                    disconnect: { await self.stopTunnelDisablingOnDemand() },
                    waitUntilDisconnected: { try await self.waitUntilDisconnected() },
                    prepare: { }
                )
                try Task.checkCancellation()
                guard self.switchingTaskToken == switchToken else {
                    return
                }
                if self.cache?.kind != self.settings.tunnelProtocol || !self.cacheIsFresh {
                    if let cached = try? CachedTunnelTarget.load(
                        kind: self.settings.tunnelProtocol,
                        running: self.settings.connectionSettings,
                        latest: self.settings,
                        accounts: self.accounts,
                        caches: self.caches
                    ) {
                        self.cache = cached
                        self.apply(cached)
                    } else {
                        self.cache = nil
                    }
                }
                guard !Task.isCancelled,
                      self.switchingTaskToken == switchToken,
                      !self.userInitiatedDisconnect,
                      !self.stoppingConnection,
                      self.stopTask == nil else { return }
                self.switching = false
                self.switchingTask = nil
                if self.cacheIsFresh, self.cache != nil {
                    handedOffToConnect = true
                    await self.connect()
                } else {
                    self.startPreparation(allowOptimization: true)
                    if self.scanning {
                        self.pendingAutoConnect = self.generation
                        handedOffToConnect = true
                    }
                }
            } catch {
                if !Task.isCancelled && self.switchingTaskToken == switchToken { self.fail(error) }
            }
        }
    }

    func beginProtocolSwitch(to kind: WARPProtocol, previousSettings: UserSettings, preferBestNode: Bool = false, userInitiated: Bool = true) {
        guard !switching else { return }
        let running = effectiveSettings
        let previousRuntime = runtimeState
        let switchToken = UUID()
        switchingTaskToken = switchToken
        switching = true; invalidateVerification(); message = "正在检查 \(kind.label) 本地缓存"
        switchingTask = Task { [weak self] in
            guard let self else { return }
            var disconnectingForPreparation = false
            var shouldRefreshStatus = true
            defer {
                if self.switchingTaskToken == switchToken {
                    self.switching = false
                    self.switchingTask = nil
                    self.endBackgroundExecution()
                }
                if shouldRefreshStatus {
                    self.refreshStatus()
                }
            }
            do {
                if let cached = try CachedTunnelTarget.load(kind: kind, running: running, latest: settings, accounts: accounts, caches: caches),
                   let savedMeasurements = Optional(NodeMeasurementStore().load(for: cached)),
                   let choice = CachedNodeChoice.resolve(
                    cached,
                    stored: preferBestNode ? "auto" : AppGroupPreferences.shared.string(forKey: nodeChoiceKey(kind, family: cached.addressFamily)),
                    measurements: savedMeasurements,
                    preference: settings.popPreference,
                    excludedPoPs: settings.excludedPoPCodes
                   ) {
                    let ranked = CachedNodeChoice.rankedEndpoints(in: cached, measurements: savedMeasurements, preference: settings.popPreference, excludedPoPs: settings.excludedPoPCodes)
                    let candidates: [WARPEndpoint] = choice.automatic
                        ? ranked
                        : (settings.autoFailover ? [choice.endpoint] + ranked.filter { $0 != choice.endpoint } : [choice.endpoint])
                    try await verifyCandidates(candidates, automatic: choice.automatic)
                    guard !Task.isCancelled, self.switchingTaskToken == switchToken else { return }
                    cache = cached; apply(cached)
                    syncConnectionLatency()
                    storeChoice(endpoint: selected, automatic: choice.automatic)
                    if userInitiated { triggerConnectSuccessFeedback() }
                    progress = .init(stage: .ready, fraction: 1, title: "连接已就绪", detail: "已使用本地缓存热切换协议")
                    message = "已热切换至 \(kind.label)，VPN 保持连接"
                } else {
                    disconnectingForPreparation = true
                    message = "\(kind.label) 暂无有效缓存，正在断开 VPN，随后注册和优选"
                    try await DisconnectedPreparation.run(disconnect: { await self.stopTunnelDisablingOnDemand() },
                        waitUntilDisconnected: { try await self.waitUntilDisconnected() }, prepare: {
                            self.selected = WARPEndpoint.placeholder(for: self.settings)
                            self.cache = nil; self.endpoints = []; self.results = [:]; self.trace = ""; self.errorMessage = nil
                            if self.switchingTaskToken == switchToken {
                                self.switching = false; self.switchingTask = nil
                            }
                            self.startPreparation()
                        })
                    shouldRefreshStatus = false
                    return
                }
            } catch {
                if Task.isCancelled || self.switchingTaskToken != switchToken {
                    shouldRefreshStatus = false
                    return
                }
                if !disconnectingForPreparation {
                    do {
                        try previousSettings.save(root: offlineSettingsRoot); settings = previousSettings
                    } catch { Diagnostics.record("switch preference rollback failed: \(error.localizedDescription)", process: "app") }
                    if systemConnected, let prev = previousRuntime {
                        if runtimeState?.endpoint != prev.endpoint || runtimeState?.automatic != prev.automatic {
                            do {
                                acceptRuntime(try await hotSwitch(to: prev.endpoint, automatic: prev.automatic))
                                let restoredTrace = try await verifyCurrentTunnel(minimumTimeout: 4, allowFallback: false)
                                guard !Task.isCancelled, !userInitiatedDisconnect, self.switchingTaskToken == switchToken else { return }
                                markConnected(restoredTrace)
                            } catch {
                                if !Task.isCancelled, !userInitiatedDisconnect, self.switchingTaskToken == switchToken {
                                    stopUnverifiedConnection()
                                }
                            }
                        } else if verifiedRuntime == nil, let restoredTrace = try? await verifyCurrentTunnel(minimumTimeout: 4, allowFallback: false) {
                            guard !Task.isCancelled, !userInitiatedDisconnect, self.switchingTaskToken == switchToken else { return }
                            markConnected(restoredTrace)
                        }
                    } else if !systemConnected {
                        stopUnverifiedConnection()
                    }
                }
                fail(error)
            }
        }
    }

    func recordAppFailedEndpoint(_ endpointID: String, now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        appFailedEndpoints = appFailedEndpoints.filter { now - $0.value < WatchdogFailedEndpointTable.defaultTTL }
        appFailedEndpoints[endpointID] = now
    }

    func clearAppFailedEndpoint(_ endpointID: String) {
        appFailedEndpoints.removeValue(forKey: endpointID)
    }

    func collectFailedEndpointIDs(excluding targetID: String, extra: [String] = [],
                                  now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> [String] {
        appFailedEndpoints = appFailedEndpoints.filter { now - $0.value < WatchdogFailedEndpointTable.defaultTTL }
        var seen: Set<String> = [targetID]
        var result: [String] = []
        func appendIfNew(_ id: String) {
            guard !id.isEmpty, seen.insert(id).inserted else { return }
            result.append(id)
        }
        for id in extra { appendIfNew(id) }
        for (id, _) in appFailedEndpoints { appendIfNew(id) }
        for (id, measurement) in measurements where (measurement.latencyMS ?? 0) < 0 {
            appendIfNew(id)
        }
        return Array(result.prefix(64))
    }

    func hotSwitch(to endpoint: WARPEndpoint, automatic: Bool, measurementCache: NodeCache? = nil,
        routing: TunnelSwitchRequest.RoutingUpdate? = nil, failedEndpointIDs: [String] = []) async throws -> ActiveTunnelState {
        var acquiredLock = false
        if hotSwitchInFlight {
            let waiterID = UUID()
            let receivedLock = await withTaskCancellationHandler {
                await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
                    hotSwitchWaiters.append((id: waiterID, continuation: cont))
                }
            } onCancel: {
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if let idx = self.hotSwitchWaiters.firstIndex(where: { $0.id == waiterID }) {
                        let cancelled = self.hotSwitchWaiters.remove(at: idx)
                        cancelled.continuation.resume(returning: false)
                    }
                }
            }
            // Record lock ownership BEFORE checking Task.isCancelled so defer releases or hands off
            // the lock if cancellation raced after the previous holder already resumed us with true.
            acquiredLock = receivedLock
        } else {
            hotSwitchInFlight = true
            acquiredLock = true
        }
        defer {
            if acquiredLock {
                if !hotSwitchWaiters.isEmpty {
                    let next = hotSwitchWaiters.removeFirst()
                    next.continuation.resume(returning: true)
                } else {
                    hotSwitchInFlight = false
                }
            }
        }
        if !acquiredLock || Task.isCancelled {
            throw CancellationError()
        }
        try Task.checkCancellation()
        guard systemConnected, let session = manager?.connection as? NETunnelProviderSession,
              var current = runtimeState else { throw WARPError.message("当前隧道不支持热切换，请重新连接一次。") }
        if let diskState = try? ActiveTunnelStore().load(),
           diskState.sessionID == current.sessionID,
           diskState.revision > current.revision {
            acceptRuntime(diskState, preservingVerification: true)
            current = diskState
        }
        let syncedFailed = collectFailedEndpointIDs(excluding: endpoint.id, extra: failedEndpointIDs)
        let request = TunnelSwitchRequest(id: UUID(), sessionID: current.sessionID, expectedRevision: current.revision,
            endpoint: endpoint, automatic: automatic, measurementCacheCreatedAt: measurementCache?.createdAt,
            routing: routing, failedEndpointIDs: syncedFailed.isEmpty ? nil : syncedFailed)
        do {
            let payload = try JSONEncoder().encode(request)
            let reply: TunnelSwitchReply
            if let data = try? await ProviderMessageClient.send(payload, timeout: 2.5, using: {
                try session.sendProviderMessage($0, responseHandler: $1)
            }), let decoded = try? JSONDecoder().decode(TunnelSwitchReply.self, from: data) {
                reply = decoded
            } else {
                // Fallback to App Group command channel when self-signed IPC returns nil.
                try TunnelSwitchCommandStore.shared.writeRequest(request)
                let deadline = ProcessInfo.processInfo.systemUptime + 6
                var fileReply: TunnelSwitchReply?
                while ProcessInfo.processInfo.systemUptime < deadline {
                    try Task.checkCancellation()
                    if let r = TunnelSwitchCommandStore.shared.loadReply(for: request.id) {
                        fileReply = r
                        break
                    }
                    guard [.connected, .reasserting].contains(session.status) else {
                        throw WARPError.message("VPN 已断开。")
                    }
                    try await Task.sleep(for: .milliseconds(150))
                }
                guard let resolved = fileReply else {
                    TunnelSwitchCommandStore.shared.removeRequest(id: request.id)
                    throw WARPError.message("隧道响应超时。")
                }
                reply = resolved
            }
            guard reply.requestID == request.id, reply.success, let state = reply.state,
                  request.isConfirmed(by: state) || request.isRoutingAlreadyConverged(by: state) else {
                throw WARPError.message(LocalizedText(reply.error ?? "无法确认热切换结果。"))
            }
            guard [.connected, .reasserting].contains(session.status) else { throw WARPError.message("VPN 已断开。") }
            Diagnostics.record("hot switch acknowledged session=\(state.sessionID) revision=\(state.revision) endpoint=\(state.endpoint.id) tunOpens=\(state.tunOpenCount)", process: "app")
            return state
        } catch {
            if Task.isCancelled || error is CancellationError { throw CancellationError() }
            // A lost acknowledgement must not make the UI claim a node the provider is no longer using.
            if let state = try? await queryRuntime(session), state.sessionID == request.sessionID, systemConnected {
                if (request.isConfirmed(by: state) || request.isRoutingAlreadyConverged(by: state)), [.connected, .reasserting].contains(session.status) { return state }
                let sameLiveTunnel = runtimeState?.sessionID == state.sessionID && runtimeState?.endpoint.id == state.endpoint.id
                acceptRuntime(state, preservingVerification: sameLiveTunnel)
            } else if let state = try? ActiveTunnelStore().load(), state.sessionID == request.sessionID, systemConnected {
                if (request.isConfirmed(by: state) || request.isRoutingAlreadyConverged(by: state)), [.connected, .reasserting].contains(session.status) { return state }
                let sameLiveTunnel = runtimeState?.sessionID == state.sessionID && runtimeState?.endpoint.id == state.endpoint.id
                acceptRuntime(state, preservingVerification: sameLiveTunnel)
            } else if routing == nil, !systemConnected, manager?.isOnDemandEnabled != true {
                stopUnverifiedConnection(disableOnDemand: false)
            }
            throw error
        }
    }

    func queryRuntime(_ session: NETunnelProviderSession) async throws -> ActiveTunnelState {
        try await queryRuntimeAndHealth(session).runtime
    }

    func queryRuntimeAndHealth(_ session: NETunnelProviderSession) async throws -> (runtime: ActiveTunnelState, health: RestoredTunnelHealth?) {
        let data = try await ProviderMessageClient.send(Data("status".utf8), timeout: 5) { try session.sendProviderMessage($0, responseHandler: $1) }
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        guard let runtimeObj = object?["runtime"] else { throw WARPError.message("无法读取运行中的隧道状态。") }
        let runtime = try JSONDecoder().decode(ActiveTunnelState.self, from: JSONSerialization.data(withJSONObject: runtimeObj))
        let parsedHealth: RestoredTunnelHealth? = {
            guard let object,
                  let proxyRx = (object["proxyRxPackets"] as? NSNumber)?.uint64Value,
                  let rxAge = (object["lastRxAgeMs"] as? NSNumber)?.uint64Value,
                  let txStalled = (object["txStalled"] as? NSNumber)?.boolValue,
                  let suspended = (object["isNetworkSuspended"] as? NSNumber)?.boolValue,
                  let sleeping = (object["isEngineSleeping"] as? NSNumber)?.boolValue else {
                return nil
            }
            return RestoredTunnelHealth(
                proxyRxPackets: proxyRx,
                lastRxAgeMs: rxAge,
                txStalled: txStalled,
                isNetworkSuspended: suspended,
                isEngineSleeping: sleeping
            )
        }()
        return (runtime, parsedHealth)
    }
    func waitUntilDisconnected() async throws {
        let deadline = ProcessInfo.processInfo.systemUptime + 20
        var waited = false
        while manager.map({ [.connected, .connecting, .reasserting, .disconnecting].contains($0.connection.status) }) == true {
            waited = true
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw WARPError.message("VPN 尚未断开，暂未开始注册和优选。") }
            try await Task.sleep(for: .milliseconds(100))
        }
        if waited {
            // Allow iOS nesessionmanager to finish tearing down the previous extension process
            // before an immediate startVPNTunnel() call (avoids silently dropped starts after global /1 route teardown).
            try await Task.sleep(for: .milliseconds(350))
        }
        refreshStatus()
    }
    func nodeChoiceKey(_ kind: WARPProtocol, family: IPAddressFamily) -> String {
        "node-choice.\(kind.storageKey()):\(family.rawValue)"
    }
    func storeChoice(endpoint: WARPEndpoint, automatic: Bool) {
        automaticSelection = automatic
        AppGroupPreferences.shared.set(automatic ? "auto" : endpoint.id,
            forKey: nodeChoiceKey(endpoint.kind, family: endpoint.family ?? addressFamily))
    }
    func acceptRuntime(_ state: ActiveTunnelState, preservingVerification: Bool = false, cancelSilentProbe: Bool = true) {
        guard state.isRunningGLaDOS || state.endpoint.matches(state.settings) else { return }
        if runtimeState != state {
            if preservingVerification, verifiedRuntime != nil, verifiedRuntime == runtimeState,
               runtimeState?.sessionID == state.sessionID, runtimeState?.endpoint == state.endpoint { verifiedRuntime = state }
            else { clearConnectionVerification(cancelSilentProbe: cancelSilentProbe) }
        }
        runtimeState = state; runningSettings = state.settings
        if state.settings.protocolPreference != .glados {
            selected = state.endpoint
        }
        automaticSelection = state.automatic
    }
    func invalidateVerification() { verificationID = UUID(); verifying = false; trace = "" }

    func cancelSilentRestoredVerification() {
        silentVerifyTaskToken = UUID()
        silentVerifyTask?.cancel()
        silentVerifyTask = nil
    }

    private func cacheVerifiedLocation(_ location: ConnectionLocation?, for runtime: ActiveTunnelState?) {
        guard let location, let runtime else { return }
        var payload: [String: String] = [
            "sessionID": runtime.sessionID.uuidString,
            "endpointID": runtime.effectiveEndpointID,
            "country": location.country,
            "colo": location.colo
        ]
        if let ip = location.ip {
            payload["ip"] = ip
        }
        UserDefaults.standard.set(payload, forKey: "dsvpn.lastVerifiedLocation")
    }

    private func cachedVerifiedLocation(for runtime: ActiveTunnelState) -> ConnectionLocation? {
        guard let payload = UserDefaults.standard.dictionary(forKey: "dsvpn.lastVerifiedLocation") as? [String: String],
              payload["sessionID"] == runtime.sessionID.uuidString,
              payload["endpointID"] == runtime.effectiveEndpointID,
              let country = payload["country"],
              let colo = payload["colo"] else {
            return nil
        }
        return ConnectionLocation(country: country, colo: colo, ip: payload["ip"])
    }

    func clearConnectionVerification(cancelSilentProbe: Bool = true) {
        isCheckingRestoredTunnelHealth = false
        if cancelSilentProbe {
            cancelSilentRestoredVerification()
        }
        verifiedRuntime = nil; connectionLocation = nil; connectionLatency = nil; connectedAt = nil
        stopTrafficPolling()
    }

    func verifyCurrentTunnel(minimumTimeout: Int = 6, allowFallback: Bool = true) async throws -> LiveNodeProbe.Trace {
        guard systemConnected, let runtime = runtimeState else { throw WARPError.message("无法读取隧道状态。") }
        let trace = try await LiveNodeProbe.verify(settings: runtime.settings, minimumTimeout: minimumTimeout, expectWARP: runtime.settings.protocolPreference != .glados, allowFallback: allowFallback)
        try Task.checkCancellation()
        guard manager?.connection.status == .connected, runtimeState == runtime, !stoppingConnection else {
            throw WARPError.message("VPN 已断开。")
        }
        return trace
    }

    func triggerConnectSuccessFeedback() {
        DSHaptics.success()
    }

    func markConnected(_ trace: LiveNodeProbe.Trace) {
        if userInitiatedConnectPending {
            userInitiatedConnectPending = false
            triggerConnectSuccessFeedback()
        }
        restoredVerifyFailCount = 0
        lastRestoredVerifyFailureUptime = 0
        restoredVerifyRetryTask?.cancel()
        restoredVerifyRetryTask = nil
        splitLogsIPCFailureCount = 0
        splitLogsIPCRetryAfterUptime = 0
        verifiedRuntime = runtimeState
        connectionLocation = trace.location
        cacheVerifiedLocation(trace.location, for: runtimeState)
        if let loc = trace.location, !isRunningGLaDOS { nodeLocations[selected.id] = loc }
        connectionLatency = trace.milliseconds
        connectedAt = manager?.connection.connectedDate ?? runtimeState?.startedAt ?? Date()
        errorMessage = nil
        message = "隧道已建立"
        autoProtocolAttempted.removeAll()
        rapidDisconnectTimestamps.removeAll()
        applyOnDemandPreferenceIfNeeded()
        if isRunningGLaDOS {
            let label = activeGLaDOSNode?.tag ?? runtimeState?.effectiveEndpointID ?? "anytls"
            Diagnostics.record("AnyTLS verified endpoint=glados:\(label) delay=\(trace.milliseconds)ms", process: "app")
        } else {
            hydrateSavedCacheForActiveTunnelIfNeeded()
            Diagnostics.record("WARP verified endpoint=\(selected.id) delay=\(trace.milliseconds)ms", process: "app")
        }
        scheduleRoutingSync()
        updateWatchdog()
        updateTrafficPolling()
    }

    func applyOnDemandPreferenceIfNeeded() {
        guard settings.onDemandEnabled, !stoppingConnection, !userInitiatedDisconnect, let manager, !manager.isOnDemandEnabled else { return }
        let prevTask = onDemandSaveTask
        prevTask?.cancel()
        let saveToken = UUID()
        onDemandSaveToken = saveToken
        onDemandSaveTask = Task { @MainActor [weak self] in
            defer {
                if self?.onDemandSaveToken == saveToken {
                    self?.onDemandSaveTask = nil
                    self?.endBackgroundExecution()
                }
            }
            await self?.awaitTaskWithTimeout(prevTask, timeoutMs: 2_000, label: "applyOD.prevTask")
            guard let self, !Task.isCancelled, self.onDemandSaveToken == saveToken,
                  self.settings.onDemandEnabled, !self.stoppingConnection, !self.userInitiatedDisconnect else { return }
            manager.isOnDemandEnabled = true
            manager.onDemandRules = [NEOnDemandRuleConnect()]
            let saved = await self.savePreferencesBounded(manager, timeoutMs: 3_000, label: "applyOnDemand")
            if !saved {
                guard !Task.isCancelled, self.onDemandSaveToken == saveToken else { return }
                manager.isOnDemandEnabled = false
                manager.onDemandRules = nil
                Diagnostics.record("save on-demand preferences failed or timed out", process: "app")
            }
        }
    }

    func verifyCandidates(_ candidates: [WARPEndpoint], automatic: Bool, startingConnection: Bool = false, silent: Bool = false) async throws {
        if !silent {
            clearConnectionVerification()
        }
        defer {
            if !silent || connectionProgress != nil {
                connectionProgress = nil
            }
        }
        let allowFailover = automatic || settings.autoFailover
        let maxAttempts = allowFailover ? (startingConnection ? 5 : 3) : 1
        let prioritized: [WARPEndpoint]
        if candidates.count > 1 && allowFailover {
            let nowUptime = ProcessInfo.processInfo.systemUptime
            let recentlyFailed = Set(appFailedEndpoints.compactMap { (id, ts) in
                nowUptime - ts < WatchdogFailedEndpointTable.defaultTTL ? id : nil
            })
            let healthy = candidates.filter { ep in
                if recentlyFailed.contains(ep.id) { return false }
                guard let ms = measurements[ep.id]?.latencyMS else { return true }
                return ms > 0 && ms <= 800
            }
            let slowOrDead = candidates.filter { ep in
                !healthy.contains(ep)
            }
            prioritized = healthy.isEmpty ? candidates : (healthy + slowOrDead)
        } else {
            prioritized = candidates
        }
        var seenAttemptIDs: Set<String> = []
        let deduped = prioritized.filter { seenAttemptIDs.insert($0.id).inserted }
        let attempts = Array(deduped.prefix(maxAttempts))
        var rejectedEndpointIDs: [String] = []
        for (index, endpoint) in attempts.enumerated() {
            try Task.checkCancellation()
            guard !stoppingConnection else { throw CancellationError() }
            if !startingConnection && !isPhysicalNetworkSatisfied {
                throw URLError(.notConnectedToInternet)
            }
            if !silent || index > 0 {
                let attempt: LocalizedText = "正在验证节点 \(index + 1)/\(attempts.count) · \(endpoint.address)"
                connectionProgress = attempt
                message = attempt
            }
            do {
                if startingConnection, index == 0 {
                    try await waitForTunnel()
                } else if startingConnection, allowFailover, !systemConnected {
                    try await waitUntilDisconnected()
                    try await startTunnel(to: endpoint, automatic: automatic)
                    try await waitForTunnel()
                } else if runtimeState?.endpoint != endpoint || runtimeState?.automatic != automatic {
                    do {
                        acceptRuntime(try await hotSwitch(to: endpoint, automatic: automatic, failedEndpointIDs: rejectedEndpointIDs), cancelSilentProbe: !silent)
                    } catch {
                        guard startingConnection, allowFailover else { throw error }
                        await stopTunnelDisablingOnDemand()
                        try await waitUntilDisconnected()
                        try await startTunnel(to: endpoint, automatic: automatic)
                        try await waitForTunnel()
                    }
                }
                let trace: LiveNodeProbe.Trace
                do {
                    trace = try await verifyCurrentTunnel(minimumTimeout: (startingConnection || (silent && index == 0)) ? 8 : 6, allowFallback: true)
                } catch {
                    try Task.checkCancellation()
                    if silent && index == 0 && !startingConnection && runtimeState?.endpoint == endpoint
                        && isPhysicalNetworkSatisfied && !Self.isOfflineNetworkError(error) {
                        Diagnostics.record("WARP silent restore probe retry endpoint=\(endpoint.id): \(error.localizedDescription)", process: "app")
                        try await Task.sleep(for: .seconds(1))
                        try Task.checkCancellation()
                        guard !stoppingConnection, runtimeState?.endpoint == endpoint else { throw CancellationError() }
                        trace = try await verifyCurrentTunnel(minimumTimeout: 8, allowFallback: true)
                    } else {
                        throw error
                    }
                }
                clearAppFailedEndpoint(endpoint.id)
                markConnected(trace)
                syncConnectionLatency()
                return
            } catch {
                try Task.checkCancellation()
                if !startingConnection && (!isPhysicalNetworkSatisfied || Self.isOfflineNetworkError(error)) {
                    throw error
                }
                recordAppFailedEndpoint(endpoint.id)
                rejectedEndpointIDs.append(endpoint.id)
                Diagnostics.record("WARP rejected endpoint=\(endpoint.id): \(error.localizedDescription)", process: "app")
            }
        }
        throw WARPError.message("尝试的节点均未通过 WARP 连通验证。")
    }

    func savePreferencesBounded(_ manager: NETunnelProviderManager, timeoutMs: UInt64 = 3_000, label: String) async -> Bool {
        let waitBudget = min(timeoutMs, 1_500)
        if let existing = inFlightPreferencesSaveTask {
            await awaitTaskWithTimeout(existing, timeoutMs: waitBudget, label: "\(label).inflight")
            if inFlightPreferencesSaveTask != nil {
                Diagnostics.record("\(label) skipped overlapping saveToPreferences while prior XPC is still in flight", process: "app")
                return false
            }
        }
        let succeeded = OSAllocatedUnfairLock(initialState: false)
        let saveToken = UUID()
        inFlightPreferencesSaveToken = saveToken
        let saveTask = Task { @MainActor [weak self] in
            defer {
                if self?.inFlightPreferencesSaveToken == saveToken {
                    self?.inFlightPreferencesSaveTask = nil
                }
            }
            do {
                try await manager.saveToPreferences()
                succeeded.withLock { $0 = true }
            } catch {
                Diagnostics.record("\(label) saveToPreferences failed: \(error.localizedDescription)", process: "app")
            }
        }
        inFlightPreferencesSaveTask = saveTask
        await awaitTaskWithTimeout(saveTask, timeoutMs: timeoutMs, label: label)
        saveTask.cancel()
        return succeeded.withLock { $0 }
    }

    func stopTunnelDisablingOnDemand() async {
        onDemandSaveToken = UUID()
        let prevSave = onDemandSaveTask
        prevSave?.cancel()
        onDemandSaveTask = nil
        await awaitTaskWithTimeout(prevSave, timeoutMs: 2_000, label: "stopOD.prevSave")
        guard let manager else { return }
        if status != .invalid && manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
            var saved = false
            for attempt in 0..<2 {
                if await savePreferencesBounded(manager, timeoutMs: 3_000, label: "disable On-Demand (attempt \(attempt + 1))") {
                    saved = true
                    break
                }
                if attempt < 1 { try? await Task.sleep(for: .milliseconds(250)) }
            }
            if !saved {
                let reloadTask = Task { _ = try? await manager.loadFromPreferences() }
                await awaitTaskWithTimeout(reloadTask, timeoutMs: 2_000, label: "stopOD.reload")
                reloadTask.cancel()
                errorMessage = "关闭按需连接失败，请重试断开或前往系统设置关闭。"
            }
        }
        manager.connection.stopVPNTunnel()
    }

    func stopUnverifiedConnection(disableOnDemand: Bool = true) {
        userInitiatedConnectPending = false
        watchdog.stop()
        connectionProgress = nil
        clearConnectionVerification()
        guard let manager else {
            if disableOnDemand {
                onDemandSaveToken = UUID()
                onDemandSaveTask?.cancel()
                onDemandSaveTask = nil
            }
            stoppingConnection = false
            userInitiatedDisconnect = false
            return
        }
        let prevStop = stopTask
        prevStop?.cancel()
        let stopToken = UUID()
        stopTaskToken = stopToken
        let alreadyStopped = manager.connection.status == .disconnected || manager.connection.status == .invalid
        stoppingConnection = !alreadyStopped
        if alreadyStopped {
            if status == .disconnected || status == .invalid {
                userInitiatedDisconnect = false
            } else {
                refreshStatus()
            }
        }
        if disableOnDemand && (manager.isOnDemandEnabled || onDemandSaveTask != nil || prevStop != nil) {
            onDemandSaveToken = UUID()
            let prevSave = onDemandSaveTask
            prevSave?.cancel()
            onDemandSaveTask = nil
            stopTask = Task { @MainActor [weak self] in
                if let self {
                    await self.awaitTaskWithTimeout(prevSave, timeoutMs: 2_000, label: "stopUnv.prevSave")
                    await self.awaitTaskWithTimeout(prevStop, timeoutMs: 2_000, label: "stopUnv.prevStop")
                }
                guard !Task.isCancelled else { return }
                defer {
                    if self?.stopTaskToken == stopToken {
                        self?.stopTask = nil
                        self?.endBackgroundExecution()
                    }
                }
                if let self, self.status != .invalid && manager.isOnDemandEnabled {
                    manager.isOnDemandEnabled = false
                    manager.onDemandRules = nil
                    var savedOnDemandOff = false
                    for attempt in 0..<2 {
                        guard !Task.isCancelled else { return }
                        if await self.savePreferencesBounded(manager, timeoutMs: 3_000, label: "stopUnverifiedConnection (attempt \(attempt + 1))") {
                            savedOnDemandOff = true
                            break
                        }
                        if attempt < 1 { try? await Task.sleep(for: .milliseconds(250)) }
                    }
                    guard !Task.isCancelled, self.stopTaskToken == stopToken else { return }
                    if !savedOnDemandOff {
                        let reloadTask = Task { _ = try? await manager.loadFromPreferences() }
                        await self.awaitTaskWithTimeout(reloadTask, timeoutMs: 2_000, label: "stopUnv.reload")
                        reloadTask.cancel()
                        guard !Task.isCancelled, self.stopTaskToken == stopToken else { return }
                        self.errorMessage = "关闭按需连接失败，请重试断开。"
                    }
                }
                guard !Task.isCancelled, let self, self.stopTaskToken == stopToken else { return }
                if !alreadyStopped {
                    manager.connection.stopVPNTunnel()
                    try? await Task.sleep(for: .seconds(5))
                    if !Task.isCancelled, self.stopTaskToken == stopToken, self.stoppingConnection {
                        self.stoppingConnection = false
                        try? await self.manager?.loadFromPreferences()
                        self.refreshStatus()
                    }
                } else {
                    self.stoppingConnection = false
                }
            }
        } else if !alreadyStopped {
            manager.connection.stopVPNTunnel()
            stopTask = Task { @MainActor [weak self] in
                defer {
                    if self?.stopTaskToken == stopToken {
                        self?.stopTask = nil
                        self?.endBackgroundExecution()
                    }
                }
                try? await Task.sleep(for: .seconds(5))
                if !Task.isCancelled, let self, self.stopTaskToken == stopToken, self.stoppingConnection {
                    self.stoppingConnection = false
                    try? await self.manager?.loadFromPreferences()
                    self.refreshStatus()
                }
            }
        } else {
            stopTask = nil
            stoppingConnection = false
        }
    }

    static func isOfflineNetworkError(_ error: Error) -> Bool {
        if let urlError = error as? URLError {
            switch urlError.code {
            case .notConnectedToInternet, .networkConnectionLost, .dataNotAllowed, .internationalRoamingOff, .callIsActive:
                return true
            default:
                return false
            }
        }
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain {
            return [
                NSURLErrorNotConnectedToInternet,
                NSURLErrorNetworkConnectionLost,
                NSURLErrorDataNotAllowed,
                NSURLErrorInternationalRoamingOff,
                NSURLErrorCallIsActive,
            ].contains(nsError.code)
        }
        return false
    }

    func verifyRestoredTunnel() {
        guard foreground, hasLoadedVPNStatus, isPhysicalNetworkSatisfied, systemConnected, !connected, !switching, !measuring, !stoppingConnection, connectionTask == nil, silentVerifyTask == nil,
              (runtimeState != nil || (manager?.connection as? NETunnelProviderSession) != nil) else {
            if connectionTask == nil {
                isCheckingRestoredTunnelHealth = false
            }
            return
        }
        if restoredVerifyFailCount > 0 {
            isCheckingRestoredTunnelHealth = false
            let cooldown = restoredVerifyFailCount == 1
                ? 3.0
                : min(60.0, 8.0 * pow(2.0, Double(min(restoredVerifyFailCount - 1, 3))))
            let remaining = cooldown - (ProcessInfo.processInfo.systemUptime - lastRestoredVerifyFailureUptime)
            if remaining > 0 {
                if restoredVerifyRetryTask == nil {
                    let retryToken = UUID()
                    restoredVerifyRetryToken = retryToken
                    restoredVerifyRetryTask = Task { @MainActor [weak self] in
                        defer {
                            if let self, self.restoredVerifyRetryToken == retryToken {
                                self.restoredVerifyRetryTask = nil
                            }
                        }
                        try? await Task.sleep(for: .seconds(remaining + 0.25))
                        guard let self, !Task.isCancelled, self.foreground, self.restoredVerifyRetryToken == retryToken else { return }
                        self.verifyRestoredTunnel()
                    }
                }
                return
            }
        }
        restoredVerifyRetryTask?.cancel()
        restoredVerifyRetryTask = nil
        if restoredVerifyFailCount == 0 && !restoredVerificationDegraded && !userInitiatedDisconnect && !authorizingVPN {
            isCheckingRestoredTunnelHealth = true
        }
        let connToken = UUID()
        connectionTaskToken = connToken
        connectionTask = Task { [weak self] in
            guard let self else { return }
            defer {
                self.isCheckingRestoredTunnelHealth = false
                if self.connectionTaskToken == connToken {
                    self.connectionTask = nil
                }
                self.endBackgroundExecution()
            }
            do {
                var liveHealth: RestoredTunnelHealth? = nil
                var healthSource = "ipc"
                // Only nudge PacketTunnel to rebuild sockets when recovering from a prior verification failure;
                // avoid tearing down healthy active sockets on normal foreground resume.
                if let session = manager?.connection as? NETunnelProviderSession {
                    if restoredVerifyFailCount > 0 {
                        _ = try? await ProviderMessageClient.send(Data("wake".utf8), timeout: 2) {
                            try session.sendProviderMessage($0, responseHandler: $1)
                        }
                        try? await Task.sleep(for: .milliseconds(450))
                    }
                    let expectedSessionID = ((manager?.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerConfiguration?["sessionID"] as? String).flatMap(UUID.init(uuidString:))
                    var ipcFailureNote: String? = nil
                    do {
                        let queried = try await queryRuntimeAndHealth(session)
                        if expectedSessionID == nil || queried.runtime.sessionID == expectedSessionID {
                            guard !Task.isCancelled, !userInitiatedDisconnect, !stoppingConnection else { return }
                            if runtimeState == nil || runtimeState != queried.runtime {
                                acceptRuntime(queried.runtime)
                            }
                            liveHealth = queried.health
                        } else {
                            ipcFailureNote = "sessionMismatch"
                        }
                    } catch {
                        ipcFailureNote = "ipcErr(\(error.localizedDescription))"
                    }
                    if liveHealth == nil {
                        if runtimeState == nil,
                           let disk = try? ActiveTunnelStore().load(),
                           (expectedSessionID == nil || disk.sessionID == expectedSessionID) {
                            guard !Task.isCancelled, !userInitiatedDisconnect, !stoppingConnection else { return }
                            acceptRuntime(disk)
                        }
                        // Fallback to App Group telemetry when self-signed IPC returns nil.
                        if let runtime = runtimeState,
                           let tel = TunnelTelemetryStore.shared.load(),
                           let agHealth = tel.restoredHealth(for: runtime.sessionID) {
                            liveHealth = agHealth
                            healthSource = "appGroup"
                        }
                    }
                    if liveHealth == nil, let note = ipcFailureNote {
                        Diagnostics.record("restored fast-path skipped reason=\(note)+noAppGroupHealth", process: "app")
                    }
                }
                // Optimistic fast-path: when PacketTunnel confirms recent upstream proxy RX with no stall/suspend,
                // display Connected immediately and run silent end-to-end verification in an independent cancellable task.
                if let runtime = runtimeState,
                   let liveHealth,
                   RestoredTunnelFastPathPolicy.canOptimisticallyTrust(health: liveHealth, restoredVerifyFailCount: restoredVerifyFailCount) {
                    isCheckingRestoredTunnelHealth = false
                    verifiedRuntime = runtime
                    connectedAt = manager?.connection.connectedDate ?? runtime.startedAt
                    if connectionLocation == nil {
                        connectionLocation = cachedVerifiedLocation(for: runtime)
                    }
                    if connectionLatency == nil {
                        if runtime.settings.protocolPreference == .glados {
                            if let activeNode = activeGLaDOSNode, let ms = gladosLatenciesMs[activeNode.id], ms > 0 {
                                connectionLatency = ms
                            }
                        } else if let ms = latency(for: runtime.endpoint), ms > 0 {
                            connectionLatency = ms
                        }
                    }
                    errorMessage = nil
                    message = "隧道已建立"
                    hydrateSavedCacheForActiveTunnelIfNeeded()
                    Diagnostics.record("restored fast-path connected source=\(healthSource) rxAge=\(liveHealth.lastRxAgeMs)ms proxyRx=\(liveHealth.proxyRxPackets)", process: "app")
                    scheduleRoutingSync()
                    updateWatchdog()
                    updateTrafficPolling()
                    startSilentRestoredVerification(for: runtime)
                    return
                }
                if let liveHealth {
                    Diagnostics.record(
                        "restored fast-path skipped rxAge=\(liveHealth.lastRxAgeMs)ms proxyRx=\(liveHealth.proxyRxPackets) stall=\(liveHealth.txStalled) susp=\(liveHealth.isNetworkSuspended) sleep=\(liveHealth.isEngineSleeping) fails=\(restoredVerifyFailCount)",
                        process: "app"
                    )
                }
                isCheckingRestoredTunnelHealth = false
                let fallbackLabel = statusLabel
                if lastLoggedVPNStatusLabel != fallbackLabel {
                    lastLoggedVPNStatusLabel = fallbackLabel
                    Diagnostics.record("VPN status=\(fallbackLabel)", process: "app")
                }
                try await performRestoredVerificationProbe(runtime: runtimeState)
            } catch {
                handleRestoredVerificationFailure(error)
            }
        }
    }

    private func startSilentRestoredVerification(for expectedRuntime: ActiveTunnelState) {
        cancelSilentRestoredVerification()
        let token = UUID()
        silentVerifyTaskToken = token
        silentVerifyTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.silentVerifyTaskToken == token {
                    self.silentVerifyTask = nil
                }
            }
            do {
                try await performRestoredVerificationProbe(runtime: expectedRuntime, expectedSilentToken: token)
            } catch {
                guard !Task.isCancelled, !(error is CancellationError),
                      self.silentVerifyTaskToken == token,
                      self.systemConnected, !self.stoppingConnection, !self.userInitiatedDisconnect, !self.switching,
                      self.runtimeState?.sessionID == expectedRuntime.sessionID else { return }
                if !isPhysicalNetworkSatisfied || !isCurrentPhysicalPathSatisfiedNow() || Self.isOfflineNetworkError(error) {
                    restoredVerifyFailCount = 0
                    lastRestoredVerifyFailureUptime = 0
                    return
                }
                // Demote optimistic connected state so UI reflects recovery/failover honestly.
                if self.verifiedRuntime?.sessionID == expectedRuntime.sessionID {
                    self.verifiedRuntime = nil
                }
                handleRestoredVerificationFailure(error)
            }
        }
    }

    private func isSilentRestoredProbeStillValid(token: UUID?, expectedRuntime: ActiveTunnelState?) -> Bool {
        guard let token else { return true }
        guard silentVerifyTaskToken == token,
              systemConnected, !stoppingConnection, !userInitiatedDisconnect, !switching else {
            return false
        }
        if let expectedRuntime, runtimeState != expectedRuntime {
            return false
        }
        return true
    }

    private func performRestoredVerificationProbe(runtime: ActiveTunnelState?, expectedSilentToken: UUID? = nil) async throws {
        guard let runtime else {
            let verified = try await verifyCurrentTunnel(minimumTimeout: 6, allowFallback: false)
            try Task.checkCancellation()
            guard isSilentRestoredProbeStillValid(token: expectedSilentToken, expectedRuntime: nil) else { return }
            restoredVerifyFailCount = 0
            lastRestoredVerifyFailureUptime = 0
            markConnected(verified)
            return
        }
        if runtime.settings.protocolPreference == .glados {
            let verified = try await verifyCurrentTunnel(minimumTimeout: expectedSilentToken != nil ? 8 : 6, allowFallback: false)
            try Task.checkCancellation()
            guard isSilentRestoredProbeStillValid(token: expectedSilentToken, expectedRuntime: runtime) else { return }
            restoredVerifyFailCount = 0
            lastRestoredVerifyFailureUptime = 0
            markConnected(verified)
            return
        }
        let cached = try CachedTunnelTarget.load(kind: runtime.endpoint.kind, running: runtime.settings, latest: settings,
                                                 accounts: accounts, caches: caches)
        // Try current endpoint once; on timeout with an active physical path, fail over immediately to healthy backups.
        var candidates = [runtime.endpoint]
        if (runtime.automatic || settings.autoFailover), let cached {
            candidates += CachedNodeChoice.rankedEndpoints(in: cached, measurements: NodeMeasurementStore().load(for: cached), preference: settings.popPreference, excludedPoPs: settings.excludedPoPCodes)
                .filter { $0 != runtime.endpoint }
        }
        try await verifyCandidates(candidates, automatic: runtime.automatic, silent: expectedSilentToken != nil)
        try Task.checkCancellation()
        guard isSilentRestoredProbeStillValid(token: expectedSilentToken, expectedRuntime: nil) else { return }
        restoredVerifyFailCount = 0
        lastRestoredVerifyFailureUptime = 0
        storeChoice(endpoint: selected, automatic: runtime.automatic)
    }

    private func handleRestoredVerificationFailure(_ error: Error) {
        guard !Task.isCancelled && !(error is CancellationError) else { return }
        if !isPhysicalNetworkSatisfied || !isCurrentPhysicalPathSatisfiedNow() || Self.isOfflineNetworkError(error) {
            // Device entered Airplane Mode or lost cellular/Wi-Fi signal; keep the tunnel alive
            // in silent suspend and let NWPathMonitor re-verify automatically when network returns.
            restoredVerifyFailCount = 0
            lastRestoredVerifyFailureUptime = 0
            return
        }
        restoredVerifyFailCount += 1
        lastRestoredVerifyFailureUptime = ProcessInfo.processInfo.systemUptime
        if manager?.isOnDemandEnabled != true && restoredVerifyFailCount >= 2 {
            stopUnverifiedConnection(disableOnDemand: false)
            fail(error)
        } else {
            let cooldown = restoredVerifyFailCount == 1
                ? 3.0
                : min(60.0, 8.0 * pow(2.0, Double(min(restoredVerifyFailCount - 1, 3))))
            restoredVerifyRetryTask?.cancel()
            let retryToken = UUID()
            restoredVerifyRetryToken = retryToken
            restoredVerifyRetryTask = Task { @MainActor [weak self] in
                defer {
                    if let self, self.restoredVerifyRetryToken == retryToken {
                        self.restoredVerifyRetryTask = nil
                    }
                }
                try? await Task.sleep(for: .seconds(cooldown + 0.25))
                guard let self, !Task.isCancelled, self.foreground, self.restoredVerifyRetryToken == retryToken else { return }
                self.verifyRestoredTunnel()
            }
            if restoredVerifyFailCount >= 2 {
                fail(error)
            }
        }
    }

    func refreshStatus() {
        let old = status
        let wasActive = active
        status = manager?.connection.status ?? .invalid
        if !wasActive && active {
            hideOptimizationStatus = true
            clearOptimizationCompletionBanner()
            measurementTask?.cancel()
        }
        if !systemConnected { clearConnectionVerification() }
        if active, let proto = manager?.protocolConfiguration as? NETunnelProviderProtocol {
            runningIncludeAllNetworks = proto.includeAllNetworks
        }
        if active, let config = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration {
            let configSessionID = (config["sessionID"] as? String).flatMap(UUID.init(uuidString:))
            if !switching || (configSessionID != nil && runtimeState?.sessionID != configSessionID) {
            if let id = (config["sessionID"] as? String).flatMap(UUID.init(uuidString:)),
               let state = try? ActiveTunnelStore().load(), state.sessionID == id {
                if stoppingConnection && status == .connected && runtimeState?.sessionID != state.sessionID {
                    stoppingConnection = false
                }
                acceptRuntime(state, preservingVerification: true)
            } else if runtimeState == nil {
                if let endpoint = WARPEndpoint.fromProviderConfiguration(config) {
                    selected = endpoint
                    automaticSelection = config["automatic"] as? Bool ?? true
                    if let data = config["settings"] as? Data, let value = try? JSONDecoder().decode(UserSettings.self, from: data) { runningSettings = value }
                    else {
                        var legacy = UserSettings(); legacy.tunnelProtocol = endpoint.kind
                        legacy.addressFamily = IPAddressFamily(rawValue: config["family"] as? String ?? "ipv4") ?? .ipv4
                        runningSettings = legacy
                    }
                } else if (config["primaryKind"] as? String) == "glados" {
                    automaticSelection = false
                    if let data = config["settings"] as? Data, let value = try? JSONDecoder().decode(UserSettings.self, from: data) {
                        runningSettings = value
                    }
                }
            }
            }
        }
        if !active {
            watchdog.stop()
            stopTrafficPolling()
            restoredVerifyFailCount = 0
            lastRestoredVerifyFailureUptime = 0
            runningSettings = nil; runtimeState = nil
            runningIncludeAllNetworks = false
            stoppingConnection = false
            if connectionTask == nil {
                let desiredKind = settings.tunnelProtocol
                let desiredFamily = settings.connectionSettings.addressFamily
                let cacheMismatched = (cache != nil && (cache?.kind != desiredKind || cache?.addressFamily != desiredFamily))
                    || (endpoints.first != nil && (endpoints.first?.kind != desiredKind || endpoints.first?.family != desiredFamily))
                if cacheMismatched {
                    cache = nil
                    endpoints = []
                    results = [:]
                    measurements = [:]
                    selected = WARPEndpoint.placeholder(for: settings)
                } else if selected.kind != desiredKind || (selected.family != desiredFamily && old != status) {
                    selected = WARPEndpoint.placeholder(for: settings)
                }
            }
        }
        if hasLoadedVPNStatus && systemConnected && !connected && restoredVerifyFailCount == 0 && runtimeState != nil
            && !switching && !measuring && !stoppingConnection && !userInitiatedDisconnect && !authorizingVPN
            && isPhysicalNetworkSatisfied && foreground && connectionTask == nil && silentVerifyTask == nil {
            isCheckingRestoredTunnelHealth = true
        } else if connectionTask == nil {
            isCheckingRestoredTunnelHealth = false
        }
        if old != status {
            let currentStatusLabel = statusLabel
            if lastLoggedVPNStatusLabel != currentStatusLabel {
                lastLoggedVPNStatusLabel = currentStatusLabel
                Diagnostics.record("VPN status=\(currentStatusLabel)", process: "app")
            }
            if status == .connected && !stoppingConnection {
                userInitiatedDisconnect = false
            }
            if [.invalid, .disconnected].contains(status) {
                trace = ""
                let wasUserDisconnect = userInitiatedDisconnect
                userInitiatedDisconnect = false
                if connectionTask == nil && !switching && !authorizingVPN && !stoppingConnection && manager?.isOnDemandEnabled == true {
                    let now = ProcessInfo.processInfo.systemUptime
                    rapidDisconnectTimestamps = rapidDisconnectTimestamps.filter { now - $0 < 10.0 }
                    rapidDisconnectTimestamps.append(now)
                    if rapidDisconnectTimestamps.count >= 3 {
                        rapidDisconnectTimestamps.removeAll()
                        Diagnostics.record("On-Demand rapid disconnect loop detected; disabling On-Demand", process: "app")
                        stopUnverifiedConnection(disableOnDemand: true)
                        errorMessage = "VPN 启动失败，已自动暂停断网重连以防止循环重试。"
                    }
                }
                if foreground && !switching && !scanning && !disconnectingForOptimization && connectionTask == nil && !authorizingVPN && errorMessage == nil && settings.protocolPreference != .glados {
                    startPreparation(allowOptimization: !wasUserDisconnect && settings.autoConnectAfterOptimization)
                }
            }
        }
        if foreground { verifyRestoredTunnel() }
        resumeRoutingSync()
    }

    func connectAfterOptimizationIfReady() async {
        guard foreground, pendingAutoConnect == generation, !Task.isCancelled else { return }
        pendingAutoConnect = nil
        guard cacheIsFresh, errorMessage == nil else { return }
        await connect()
    }


    func connect() async {
        cancelSilentRestoredVerification()
        guard !preparingApp, !authorizingVPN, connectionTask == nil, !measuring, !switching, !disconnectingForOptimization, !active else { return }
        userInitiatedDisconnect = false
        settingsDebounceTask?.cancel()
        settingsDebounceTask = nil
        if let secondary = secondaryProtocolTask {
            secondary.cancel()
            secondaryProtocolTask = nil
            await awaitTaskWithTimeout(secondary, timeoutMs: 2_500, label: "connect.secondary")
        }
        if let task = preparationTask {
            task.cancel()
            preparationTask = nil
            await awaitTaskWithTimeout(task, timeoutMs: 2_500, label: "connect.preparation")
        }
        guard !Task.isCancelled, !userInitiatedDisconnect, !preparingApp, !authorizingVPN, connectionTask == nil, !measuring, !switching, !disconnectingForOptimization, !active else { return }
        errorMessage = nil
        if settings.protocolPreference == .glados {
            if activeGLaDOSNode == nil {
                reloadGLaDOSState()
            }
            guard let gladosNode = activeGLaDOSNode else {
                errorMessage = "请先在「设置 -> AnyTLS 节点」导入订阅或添加节点。"
                return
            }
            hideOptimizationStatus = true
            clearOptimizationCompletionBanner()
            connectionProgress = "正在连接"
            userInitiatedConnectPending = true
            stoppingConnection = false
            authorizingVPN = true
            let connToken = UUID()
            connectionTaskToken = connToken
            connectionTask = Task { [weak self] in
                guard let self else { return }
                defer {
                    if self.connectionTaskToken == connToken {
                        self.authorizingVPN = false
                        self.connectionTask = nil
                        self.connectionProgress = nil
                        self.userInitiatedConnectPending = false
                    }
                    self.endBackgroundExecution()
                }
                do {
                    if needsInitialSplitRuleSync {
                        connectionProgress = "正在同步分流规则"
                        _ = await refreshAllSplitRules(onlyDue: true)
                    }
                    try Task.checkCancellation()
                    try await startGLaDOSTunnel(to: gladosNode)
                    authorizingVPN = false
                    try await waitForTunnel()
                    let expectedSessionID = ((manager?.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerConfiguration?["sessionID"] as? String).flatMap(UUID.init(uuidString:))
                    for attempt in 0..<20 {
                        try Task.checkCancellation()
                        guard !userInitiatedDisconnect, !stoppingConnection else { throw CancellationError() }
                        refreshStatus()
                        if let rt = runtimeState, expectedSessionID == nil || rt.sessionID == expectedSessionID { break }
                        if attempt >= 3, let session = manager?.connection as? NETunnelProviderSession,
                           let queried = try? await queryRuntime(session),
                           expectedSessionID == nil || queried.sessionID == expectedSessionID {
                            guard !Task.isCancelled, !userInitiatedDisconnect, !stoppingConnection else { throw CancellationError() }
                            acceptRuntime(queried)
                            break
                        }
                        try await Task.sleep(for: .milliseconds(150))
                    }
                    let trace = try await verifyCurrentTunnel(minimumTimeout: 9, allowFallback: true)
                    guard !Task.isCancelled, !userInitiatedDisconnect, !stoppingConnection else { throw CancellationError() }
                    markConnected(trace)
                } catch {
                    if !Task.isCancelled && !(error is CancellationError) && !userInitiatedDisconnect && !stoppingConnection && (active || manager?.isOnDemandEnabled == true) {
                        stopUnverifiedConnection()
                    }
                    if !Task.isCancelled && !(error is CancellationError) { fail(error) }
                }
            }
            await connectionTask?.value
            return
        }
        guard cacheIsFresh, let cache else {
            startPreparation()
            if scanning {
                pendingAutoConnect = generation
            } else {
                pendingAutoConnect = nil
            }
            return
        }
        // Ensure the fast-first in-memory cache is persisted before the PacketTunnel extension reads it.
        if let diskCache = try? caches.load(for: effectiveSettings) {
            if diskCache.createdAt < cache.createdAt || diskCache.results != cache.results {
                try? caches.save(cache)
            }
        } else {
            try? caches.save(cache)
        }
        let automatic = automaticSelection
        let ranked = CachedNodeChoice.rankedEndpoints(in: cache, measurements: measurements, preference: settings.popPreference, excludedPoPs: settings.excludedPoPCodes)
        let candidates: [WARPEndpoint] = automatic
            ? ranked
            : (settings.autoFailover ? [selected] + ranked.filter { $0 != selected } : [selected])
        guard let first = candidates.first else { return }
        selected = first
        hideOptimizationStatus = true
        clearOptimizationCompletionBanner()
        connectionProgress = "正在连接"
        userInitiatedConnectPending = true
        stoppingConnection = false
        authorizingVPN = true
        let connToken = UUID()
        connectionTaskToken = connToken
        connectionTask = Task { [weak self] in
            guard let self else { return }
            defer {
                if self.connectionTaskToken == connToken {
                    self.authorizingVPN = false
                    self.connectionTask = nil
                    self.connectionProgress = nil
                    self.userInitiatedConnectPending = false
                }
                self.endBackgroundExecution()
                if self.connectionTaskToken == connToken && !Task.isCancelled && !userInitiatedDisconnect && !stoppingConnection && !active && errorMessage == nil {
                    startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization)
                }
            }
            do {
                if needsInitialSplitRuleSync {
                    connectionProgress = "正在同步分流规则"
                    _ = await refreshAllSplitRules(onlyDue: true)
                }
                try Task.checkCancellation()
                try await startTunnel(to: first, automatic: automatic)
                authorizingVPN = false
                try await verifyCandidates(candidates, automatic: automatic, startingConnection: true)
                guard !Task.isCancelled, self.connectionTaskToken == connToken, !self.userInitiatedDisconnect else { return }
                storeChoice(endpoint: selected, automatic: automatic)
            } catch {
                if !Task.isCancelled && !(error is CancellationError) && !userInitiatedDisconnect && !stoppingConnection && (active || manager?.isOnDemandEnabled == true) {
                    stopUnverifiedConnection()
                }
                if !Task.isCancelled && !(error is CancellationError) { fail(error) }
            }
        }
        await connectionTask?.value
    }

    func waitForTunnel() async throws {
        try await VPNConnectionAwaiter.wait(
            status: { self.manager?.connection.status ?? .invalid },
            refresh: { self.refreshStatus() },
            retryStart: { attempt in
                guard !self.userInitiatedDisconnect, !self.stoppingConnection, let manager = self.manager else { return }
                Diagnostics.record("waitForTunnel: status stuck at disconnected; retrying startVPNTunnel (attempt=\(attempt))", process: "app")
                do {
                    try manager.connection.startVPNTunnel()
                } catch {
                    Diagnostics.record("waitForTunnel: retry startVPNTunnel failed (attempt=\(attempt)): \(error.localizedDescription)", process: "app")
                }
            },
            onTimeout: { status, started in
                Diagnostics.record("waitForTunnel: timeout status=\(status.rawValue) started=\(started)", process: "app")
            }
        )
    }

    func startGLaDOSTunnel(to node: AnyTLSNode) async throws {
        try Task.checkCancellation()
        onDemandSaveToken = UUID()
        let prevSave = onDemandSaveTask
        prevSave?.cancel()
        onDemandSaveTask = nil
        await awaitTaskWithTimeout(prevSave, timeoutMs: 2_000, label: "startTunnel.prevSave")
        try Task.checkCancellation()
        stopTaskToken = UUID()
        let prevStop = stopTask
        prevStop?.cancel()
        stopTask = nil
        await awaitTaskWithTimeout(prevStop, timeoutMs: 2_000, label: "startTunnel.prevStop")
        try Task.checkCancellation()
        trace = ""
        let preferences = settings.connectionSettings
        let encodedSettings = try JSONEncoder().encode(preferences)
        let encodedNode = try JSONEncoder().encode(node)

        func configure(_ target: NETunnelProviderManager) {
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = WARPConfiguration.providerID
            config.serverAddress = "\(node.server):\(node.port)"
            config.providerConfiguration = [
                "primaryKind": "glados",
                "gladosNode": encodedNode,
                "family": preferences.addressFamily.rawValue,
                "settings": encodedSettings,
                "sessionID": UUID().uuidString,
                "automatic": false,
                "appGroup": AppIdentity.effectiveAppGroup
            ]
            config.disconnectOnSleep = false
            let strictLockdown = preferences.privacyMode == .strict
                && (preferences.routing.mode == .global || splitRuleConfig.finalAction != .direct)
            self.runningIncludeAllNetworks = strictLockdown
            config.includeAllNetworks = strictLockdown
            config.excludeLocalNetworks = !strictLockdown
            target.protocolConfiguration = config
            target.localizedDescription = AppIdentity.vpnDisplayDescription
            target.isEnabled = true
            target.isOnDemandEnabled = false
            target.onDemandRules = nil
        }

        if self.manager == nil && self.managersLoadTimedOut {
            if let existing = try? await Self.loadManagersWithTimeout(seconds: 6.0),
               let found = existing.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == WARPConfiguration.providerID }) {
                self.manager = found
                self.managersLoadTimedOut = false
            }
        }
        let manager = self.manager ?? NETunnelProviderManager()
        configure(manager)
        do {
            try await VPNAuthorizationFlow.start(save: { try await manager.saveToPreferences() },
                reload: { try await manager.loadFromPreferences(); self.manager = manager },
                start: { try Task.checkCancellation(); try manager.connection.startVPNTunnel() })
        } catch let err as NEVPNError where err.code == .configurationInvalid || err.code == .configurationStale {
            let fresh = await recoverStaleManager()
            configure(fresh)
            try await VPNAuthorizationFlow.start(save: { try await fresh.saveToPreferences() },
                reload: { try await fresh.loadFromPreferences(); self.manager = fresh },
                start: { try Task.checkCancellation(); try fresh.connection.startVPNTunnel() })
        }
        message = "正在建立 AnyTLS 隧道 (\(node.localizedDisplayName))"
        refreshStatus()
    }

    func startTunnel(to endpoint: WARPEndpoint, automatic: Bool) async throws {
        try Task.checkCancellation()
        onDemandSaveToken = UUID()
        let prevSave = onDemandSaveTask
        prevSave?.cancel()
        onDemandSaveTask = nil
        await awaitTaskWithTimeout(prevSave, timeoutMs: 2_000, label: "startTunnel.prevSave")
        try Task.checkCancellation()
        stopTaskToken = UUID()
        let prevStop = stopTask
        prevStop?.cancel()
        stopTask = nil
        await awaitTaskWithTimeout(prevStop, timeoutMs: 2_000, label: "startTunnel.prevStop")
        try Task.checkCancellation()
        trace = ""
        let preferences = settings.connectionSettings
        guard endpoint.matches(preferences) else { throw WARPError.message("隧道设置与节点不匹配。") }
        let encodedSettings = try JSONEncoder().encode(preferences)
        let encodedEndpoint = try JSONEncoder().encode(endpoint)

        func configure(_ target: NETunnelProviderManager) {
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = WARPConfiguration.providerID
            config.serverAddress = endpoint.transportEndpoint.address
            var providerConfig: [String: Any] = ["host": endpoint.host, "port": endpoint.port, "kind": endpoint.kind.rawValue,
                "family": preferences.addressFamily.rawValue, "settings": encodedSettings, "endpoint": encodedEndpoint,
                "sessionID": UUID().uuidString, "automatic": automatic, "appGroup": AppIdentity.effectiveAppGroup]
            let initialFailed = collectFailedEndpointIDs(excluding: endpoint.id)
            if !initialFailed.isEmpty {
                providerConfig["failedEndpointIDs"] = initialFailed
            }
            config.providerConfiguration = providerConfig
            config.disconnectOnSleep = false
            let strictLockdown = preferences.privacyMode == .strict
                && (preferences.routing.mode == .global || splitRuleConfig.finalAction != .direct)
            self.runningIncludeAllNetworks = strictLockdown
            config.includeAllNetworks = strictLockdown
            config.excludeLocalNetworks = !strictLockdown
            target.protocolConfiguration = config
            target.localizedDescription = AppIdentity.vpnDisplayDescription
            target.isEnabled = true
            target.isOnDemandEnabled = false
            target.onDemandRules = nil
        }

        if self.manager == nil && self.managersLoadTimedOut {
            if let existing = try? await Self.loadManagersWithTimeout(seconds: 6.0),
               let found = existing.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == WARPConfiguration.providerID }) {
                self.manager = found
                self.managersLoadTimedOut = false
            }
        }
        let manager = self.manager ?? NETunnelProviderManager()
        configure(manager)
        do {
            try await VPNAuthorizationFlow.start(save: { try await manager.saveToPreferences() },
                reload: { try await manager.loadFromPreferences(); self.manager = manager },
                start: { try Task.checkCancellation(); try manager.connection.startVPNTunnel() })
        } catch let err as NEVPNError where err.code == .configurationInvalid || err.code == .configurationStale {
            // Recover automatically by refreshing an existing profile first to avoid leaving duplicates.
            Diagnostics.record("VPN profile stale/invalid (code=\(err.code.rawValue)); recovering manager", process: "app")
            let fresh = await recoverStaleManager()
            configure(fresh)
            try await VPNAuthorizationFlow.start(save: { try await fresh.saveToPreferences() },
                reload: { try await fresh.loadFromPreferences(); self.manager = fresh },
                start: { try Task.checkCancellation(); try fresh.connection.startVPNTunnel() })
        }
        message = "正在建立 \(endpoint.kind.detail) 隧道"
        refreshStatus()
    }

    private func recoverStaleManager() async -> NETunnelProviderManager {
        if let all = try? await Self.loadManagersWithTimeout(seconds: 6.0) {
            let targetBundleID = AppIdentity.effectiveProviderID
            if let existing = all.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == targetBundleID
            }) ?? all.first(where: {
                $0.localizedDescription == AppIdentity.vpnDisplayDescription
            }) {
                _ = try? await existing.loadFromPreferences()
                return existing
            }
        }
        return NETunnelProviderManager()
    }

    func disconnect() {
        userInitiatedDisconnect = true
        userInitiatedConnectPending = false
        pendingAutoConnect = nil
        authorizingVPN = false
        restoredVerifyRetryToken = UUID()
        restoredVerifyRetryTask?.cancel(); restoredVerifyRetryTask = nil
        restoredVerifyFailCount = 0; lastRestoredVerifyFailureUptime = 0
        routingSyncTaskToken = UUID(); routingSyncTask?.cancel(); routingSyncTask = nil
        policyReloadTaskToken = UUID(); policyReloadTask?.cancel(); policyReloadTask = nil
        routingSyncDebounceTask?.cancel(); routingSyncDebounceTask = nil
        settingsDebounceTask?.cancel(); settingsDebounceTask = nil
        cancelSplitRuleRefresh()
        cancelAnyTLSWork()
        generation = UUID(); preparationTask?.cancel(); scanning = false
        secondaryProtocolTaskToken = UUID()
        secondaryProtocolTask?.cancel()
        secondaryProtocolTask = nil
        clearOptimizationCompletionBanner()
        switchingTaskToken = UUID(); switchingTask?.cancel(); switchingTask = nil; switching = false; switchingTargetID = nil
        cancelSilentRestoredVerification(); measurementTask?.cancel(); connectionTaskToken = UUID(); connectionTask?.cancel(); connectionTask = nil
        invalidateVerification(); stopUnverifiedConnection()
        if stopTask == nil {
            endBackgroundExecution(force: true)
        }
        message = "正在断开隧道"
    }

}
