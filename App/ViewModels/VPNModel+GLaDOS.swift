import Foundation
import UserNotifications
import Network

@MainActor
extension VPNModel {
    func reloadGLaDOSState() {
        gladosReloadGeneration &+= 1
        gladosStore.reloadFromDisk()
        let snap = gladosStore.snapshot
        let subSections = gladosStore.resolvedSubscriptionSections().map { sec in
            GLaDOSSubscriptionGroupSection(
                scopeID: sec.scopeID,
                title: sec.title,
                isManual: sec.isManual,
                groups: sec.groups.map { GLaDOSGroupSection(group: $0.group, nodes: $0.nodes) }
            )
        }
        let persisted = gladosStore.loadLatencies()
        applyGLaDOSSnapshot(snap, subSections: subSections, persistedLatencies: persisted)
    }

    func reloadGLaDOSStateAsync() async {
        let gen = gladosReloadGeneration
        let store = gladosStore
        let loaded = await Task.detached(priority: .userInitiated) { () -> (GLaDOSStoreSnapshot, [GLaDOSSubscriptionGroupSection], [String: Int]) in
            store.reloadFromDisk()
            let snap = store.snapshot
            let subSections = store.resolvedSubscriptionSections().map { sec in
                GLaDOSSubscriptionGroupSection(
                    scopeID: sec.scopeID,
                    title: sec.title,
                    isManual: sec.isManual,
                    groups: sec.groups.map { GLaDOSGroupSection(group: $0.group, nodes: $0.nodes) }
                )
            }
            let persisted = store.loadLatencies()
            return (snap, subSections, persisted)
        }.value
        guard gladosReloadGeneration == gen else { return }
        applyGLaDOSSnapshot(loaded.0, subSections: loaded.1, persistedLatencies: loaded.2)
    }

    private func applyGLaDOSSnapshot(
        _ snap: GLaDOSStoreSnapshot,
        subSections: [GLaDOSSubscriptionGroupSection],
        persistedLatencies: [String: Int]
    ) {
        if gladosSubscriptions != snap.subscriptions {
            gladosSubscriptions = snap.subscriptions
        }
        let nextActiveSubID = snap.activeSubscriptionID ?? snap.subscriptions.first?.id
        if gladosActiveSubscriptionID != nextActiveSubID {
            gladosActiveSubscriptionID = nextActiveSubID
        }
        if gladosManualNodes != snap.manualNodes {
            gladosManualNodes = snap.manualNodes
        }
        if gladosSlotAssignments != snap.slotAssignments {
            gladosSlotAssignments = snap.slotAssignments
        }
        if gladosSelectionMode != snap.selectionMode {
            gladosSelectionMode = snap.selectionMode
        }
        if gladosRuleBindings != snap.ruleBindings {
            gladosRuleBindings = snap.ruleBindings
        }
        if gladosHiddenNodeIDs != snap.hiddenNodeIDs {
            gladosHiddenNodeIDs = snap.hiddenNodeIDs
        }
        if gladosSubscriptionSections != subSections {
            gladosSubscriptionSections = subSections
        }
        let nextGroups = subSections.flatMap(\.groups)
        if gladosGroups != nextGroups {
            gladosGroups = nextGroups
        }
        let validNodeIDs = Set(
            (gladosSubscriptions.flatMap(\.nodes).filter { !gladosHiddenNodeIDs.contains($0.id) } + gladosManualNodes).map(\.id)
        )
        var mergedLatencies = gladosLatenciesMs.filter { validNodeIDs.contains($0.key) }
        for (id, ms) in persistedLatencies where validNodeIDs.contains(id) && mergedLatencies[id] == nil {
            mergedLatencies[id] = ms
        }
        if gladosLatenciesMs != mergedLatencies {
            gladosLatenciesMs = mergedLatencies
        }
        syncSelectedGLaDOSNodeFromMode()
        syncRuleOutboundSlots()
    }

    var activeGLaDOSSubscription: GLaDOSSubscriptionBundle? {
        if let id = gladosActiveSubscriptionID,
           let match = gladosSubscriptions.first(where: { $0.id == id }) {
            return match
        }
        return gladosSubscriptions.first
    }

    var allGLaDOSNodes: [AnyTLSNode] {
        let subNodes = (activeGLaDOSSubscription?.nodes ?? []).filter { !gladosHiddenNodeIDs.contains($0.id) }
        return subNodes + gladosManualNodes
    }

    var hasRefreshableGLaDOSSubscription: Bool {
        guard let activeSub = activeGLaDOSSubscription else { return false }
        return gladosStore.subscriptionURL(for: activeSub.id) != nil
    }

    var anytlsReadiness: AnyTLSReadinessState {
        AnyTLSReadinessState.evaluate(
            usableNodeCount: allGLaDOSNodes.count,
            subscriptionCount: gladosSubscriptions.count,
            manualNodeCount: gladosManualNodes.count,
            hasRemoteSubscriptionURL: hasRefreshableGLaDOSSubscription
        )
    }

    /// True when AnyTLS is selected, tunnel is not active, and there are no usable nodes to connect.
    var isAnyTLSConnectBlocked: Bool {
        settings.protocolPreference == .glados && !active && !anytlsReadiness.canConnect
    }

    var activeGLaDOSNode: AnyTLSNode? {
        switch gladosSelectionMode {
        case .groupAutoFastest(let groupID):
            if let best = fastestNode(inGroupID: groupID)?.node {
                return best
            }
        case .pinnedNode(let nodeID):
            if let found = allGLaDOSNodes.first(where: { $0.id == nodeID }) {
                return found
            }
        case nil:
            break
        }
        if let id = settings.selectedGLaDOSNodeID,
           let found = allGLaDOSNodes.first(where: { $0.id == id }) {
            return found
        }
        return allGLaDOSNodes.first
    }

    var activeGLaDOSSubscriptionRemark: String {
        if let bundle = activeGLaDOSSubscription {
            let trimmed = bundle.name.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? "AnyTLS 订阅" : trimmed
        }
        if !gladosManualNodes.isEmpty {
            return "自建节点"
        }
        return "AnyTLS"
    }

    func setActiveGLaDOSSubscription(id: String) {
        guard !switching, !nodeSwitchingUnavailable else { return }
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.setActiveSubscription(id: id)
            reloadGLaDOSState()
            if (connected || restoredVerificationDegraded) && gladosSlotAssignments != previousSlots {
                notifyTunnelOutboundsReloaded()
            }
            if (connected || restoredVerificationDegraded) && isRunningGLaDOS, let target = activeGLaDOSNode {
                hotSwitchAnyTLSNode(target)
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func groupName(for node: AnyTLSNode) -> String {
        if let section = gladosGroups.first(where: { $0.nodes.contains(where: { $0.id == node.id }) }) {
            return section.group.name
        }
        if let code = node.effectiveRegionCode {
            return AnyTLSNode.regionDisplayName(for: code)
        }
        return "待定分组"
    }

    var gladosSummaryLabel: String {
        let total = allGLaDOSNodes.count
        guard total > 0 else { return "未导入" }
        switch gladosSelectionMode {
        case .groupAutoFastest(let groupID):
            let gName = gladosGroups.first(where: { $0.group.id == groupID })?.group.name ?? "分组"
            return "\(total) 节点 · \(gName)自动最快"
        case .pinnedNode(let nodeID):
            if let node = allGLaDOSNodes.first(where: { $0.id == nodeID }) {
                return "\(total) 节点 · \(node.localizedDisplayName)"
            }
        case nil:
            break
        }
        return "\(total) 节点 · \(gladosGroups.count) 分组"
    }

    func fastestNode(inGroupID groupID: String) -> (node: AnyTLSNode, latencyMs: Int?)? {
        guard let section = gladosGroups.first(where: { $0.group.id == groupID }), !section.nodes.isEmpty else {
            return nil
        }
        let measured = section.nodes.compactMap { node -> (AnyTLSNode, Int)? in
            guard let ms = gladosLatenciesMs[node.id], ms > 0 else { return nil }
            return (node, ms)
        }
        if let best = measured.min(by: { $0.1 < $1.1 }) {
            return (best.0, best.1)
        }
        return (section.nodes[0], nil)
    }

    func selectGLaDOSGroupAutoFastest(_ groupID: String) {
        guard !nodeSwitchingUnavailable else { return }
        gladosError = nil
        nodeSwitchError = nil
        do {
            let mode = AnyTLSSelectionMode.groupAutoFastest(groupID: groupID)
            try gladosStore.setSelectionMode(mode)
            gladosSelectionMode = mode
            syncSelectedGLaDOSNodeFromMode()
        } catch {
            gladosError = error.localizedDescription
            return
        }
        if (connected || restoredVerificationDegraded) && isRunningGLaDOS,
           let target = activeGLaDOSNode,
           target.id != runtimeState?.gladosNodeID {
            hotSwitchAnyTLSNode(target)
        }
        if gladosLatenciesMs.isEmpty && !isAnyTLSWorking && isPhysicalNetworkSatisfied {
            Task { await measureGLaDOSNodes() }
        }
    }

    func selectGLaDOSNode(_ node: AnyTLSNode) {
        guard !nodeSwitchingUnavailable else { return }
        gladosError = nil
        nodeSwitchError = nil
        var value = settings
        value.selectedGLaDOSNodeID = node.id
        do {
            try applySettings(value)
        } catch {
            nodeSwitchError = error.localizedDescription
            fail(error)
            return
        }
        do {
            let mode = AnyTLSSelectionMode.pinnedNode(nodeID: node.id)
            try gladosStore.setSelectionMode(mode)
            gladosSelectionMode = mode
        } catch {
            gladosError = error.localizedDescription
        }
        if (connected || restoredVerificationDegraded) && isRunningGLaDOS && node.id != runtimeState?.gladosNodeID {
            hotSwitchAnyTLSNode(node)
        }
    }

    /// Attempts sub-300ms in-tunnel AnyTLS primary hot-switch via dynamic Darwin control channel,
    /// falling back gracefully to full tunnel restart only if the extension does not ACK.
    func hotSwitchAnyTLSNode(_ node: AnyTLSNode) {
        cancelSilentRestoredVerification()
        switchingTask?.cancel()
        let switchToken = UUID()
        switchingTaskToken = switchToken
        switching = true
        switchingTargetID = node.id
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
            }
            do {
                let env = try TunnelControlChannel.shared.send(.switchAnyTLS(nodeID: node.id))
                if let ack = await TunnelControlChannel.shared.waitForAck(seq: env.seq, timeout: 2.5), ack.success {
                    try Task.checkCancellation()
                    guard self.switchingTaskToken == switchToken else { return }
                    if let updated = try? ActiveTunnelStore().load() {
                        self.acceptRuntime(updated, preservingVerification: true)
                    }
                    Diagnostics.record("app AnyTLS in-tunnel hot-switch ack seq=\(env.seq) node=\(node.tag)", process: "app")
                    if !self.isPhysicalNetworkSatisfied {
                        self.triggerConnectSuccessFeedback()
                        self.nodeRefreshNotice = "已无缝热切换至 \(node.localizedDisplayName)"
                        self.refreshStatus()
                        return
                    }
                    do {
                        let trace = try await self.verifyCurrentTunnel(minimumTimeout: 8, allowFallback: true)
                        guard self.switchingTaskToken == switchToken else { return }
                        self.markConnected(trace)
                        self.triggerConnectSuccessFeedback()
                        self.nodeRefreshNotice = "已无缝热切换至 \(node.localizedDisplayName)"
                        return
                    } catch {
                        if Task.isCancelled || self.switchingTaskToken != switchToken { return }
                        Diagnostics.record("app AnyTLS hot-switch post-ack verify failed node=\(node.tag): \(error.localizedDescription)", process: "app")
                    }
                }
            } catch {
                if Task.isCancelled || self.switchingTaskToken != switchToken { return }
                Diagnostics.record("app AnyTLS hot-switch control channel error: \(error.localizedDescription)", process: "app")
            }
            guard !Task.isCancelled, self.switchingTaskToken == switchToken else { return }
            self.switching = false
            self.switchingTargetID = nil
            self.switchingTask = nil
            self.beginGLaDOSSwitch(to: node)
        }
    }

    /// Triggers in-tunnel non-primary outbound hot-reload (`dsvpn_v4_reload_outbounds`) regardless of
    /// whether the active primary tunnel is Cloudflare WG/AWG or GLaDOS AnyTLS ([A-03]).
    func notifyTunnelOutboundsReloaded() {
        guard connected else { return }
        let pendingPublish = splitPublishTask
        Task { [weak self] in
            _ = await pendingPublish?.value
            guard let self, self.connected else { return }
            do {
                let env = try TunnelControlChannel.shared.send(.reloadOutbounds)
                let ack = await TunnelControlChannel.shared.waitForAck(seq: env.seq, timeout: 5.5)
                if let ack, ack.success {
                    self.nodeRefreshNotice = "分流出站已热更新"
                    Diagnostics.record("app outbounds hot-reload ack seq=\(env.seq)", process: "app")
                } else {
                    Diagnostics.record("app outbounds hot-reload failed seq=\(env.seq) err=\(ack?.error ?? "timeout")", process: "app")
                }
            } catch {
                Diagnostics.record("app outbounds hot-reload send error: \(error.localizedDescription)", process: "app")
            }
        }
    }

    private func syncSelectedGLaDOSNodeFromMode() {
        guard initialized, let target = activeGLaDOSNode else { return }
        if settings.selectedGLaDOSNodeID != target.id {
            var value = settings
            value.selectedGLaDOSNodeID = target.id
            try? applySettings(value)
        }
    }

    var activeGLaDOSSubscriptionTitle: String {
        let raw = activeGLaDOSSubscriptionRemark.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.isEmpty || raw == "AnyTLS 订阅" || raw == "AnyTLS" {
            return "订阅节点"
        }
        return raw
    }

    func cancelAnyTLSWork() {
        gladosWorkTaskToken = UUID()
        gladosMeasureToken = UUID()
        gladosImportToken = UUID()
        gladosWorkTask?.cancel()
        gladosWorkTask = nil
        gladosImporting = false
        gladosMeasuring = false
        gladosRefreshProgress = AnyTLSRefreshProgress()
    }

    func startAnyTLSSubscriptionRefreshFromHome() {
        guard !isAnyTLSBusy, !switching, !authorizingVPN, connectionTask == nil, !measuring, !disconnectingForOptimization else { return }
        let readiness = anytlsReadiness
        guard readiness.canTriggerHomeRefresh else { return }
        if !readiness.canRefreshRemote {
            startAnyTLSMeasureFromHome()
            return
        }
        gladosWorkTask?.cancel()
        let workToken = UUID()
        gladosWorkTaskToken = workToken
        gladosWorkTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.gladosWorkTaskToken == workToken {
                    self.gladosWorkTask = nil
                }
                self.endBackgroundExecution()
            }
            let wasConnected = self.active
            self.gladosError = nil
            self.gladosRefreshProgress = AnyTLSRefreshProgress(
                stage: .fetching,
                fraction: 0.15,
                measuredCount: 0,
                totalCount: self.allGLaDOSNodes.count,
                bestLatencyMs: nil,
                detail: "正在拉取最新订阅…",
                isMeasureOnly: false
            )

            if wasConnected {
                self.disconnectingForOptimization = true
                self.userInitiatedDisconnect = true
                defer { self.disconnectingForOptimization = false }
                await self.stopTunnelDisablingOnDemand()
                do {
                    try await self.waitUntilDisconnected()
                } catch {
                    if self.active && !Task.isCancelled && !(error is CancellationError) && !self.stoppingConnection {
                        self.userInitiatedDisconnect = false
                    }
                    if self.gladosWorkTaskToken == workToken {
                        self.gladosRefreshProgress = AnyTLSRefreshProgress()
                        self.gladosError = "断开当前隧道超时，已取消订阅刷新。"
                    }
                    return
                }
            }
            if Task.isCancelled || self.gladosWorkTaskToken != workToken {
                if self.gladosWorkTaskToken == workToken {
                    self.gladosRefreshProgress = AnyTLSRefreshProgress()
                }
                return
            }

            let targetSubs: [GLaDOSSubscriptionBundle]
            if let activeSub = self.activeGLaDOSSubscription,
               self.gladosStore.subscriptionURL(for: activeSub.id) != nil {
                targetSubs = [activeSub]
            } else {
                targetSubs = []
            }
            var fetchFailed = false
            for sub in targetSubs {
                if Task.isCancelled || self.gladosWorkTaskToken != workToken {
                    if self.gladosWorkTaskToken == workToken {
                        self.gladosRefreshProgress = AnyTLSRefreshProgress()
                    }
                    return
                }
                await self.refreshGLaDOSSubscription(id: sub.id)
                if self.gladosError != nil {
                    fetchFailed = true
                }
            }
            if Task.isCancelled || self.gladosWorkTaskToken != workToken {
                if self.gladosWorkTaskToken == workToken {
                    self.gladosRefreshProgress = AnyTLSRefreshProgress()
                }
                return
            }
            if fetchFailed && self.allGLaDOSNodes.isEmpty {
                self.gladosRefreshProgress = AnyTLSRefreshProgress(
                    stage: .failed,
                    fraction: 0.15,
                    measuredCount: 0,
                    totalCount: 0,
                    bestLatencyMs: nil,
                    detail: self.gladosError.map { LocalizedText($0) } ?? "订阅拉取失败",
                    isMeasureOnly: false
                )
                return
            }

            self.reloadGLaDOSState()
            let total = self.allGLaDOSNodes.count
            self.gladosRefreshProgress = AnyTLSRefreshProgress(
                stage: .parsing,
                fraction: 0.35,
                measuredCount: 0,
                totalCount: total,
                bestLatencyMs: nil,
                detail: "已解析 \(total) 条节点并更新分组",
                isMeasureOnly: false
            )
            try? await Task.sleep(for: .milliseconds(250))
            if Task.isCancelled || self.gladosWorkTaskToken != workToken {
                if self.gladosWorkTaskToken == workToken {
                    self.gladosRefreshProgress = AnyTLSRefreshProgress()
                }
                return
            }

            await self.measureGLaDOSNodes(updateHomeProgress: true)
            if Task.isCancelled || self.gladosWorkTaskToken != workToken {
                if self.gladosWorkTaskToken == workToken {
                    self.gladosRefreshProgress = AnyTLSRefreshProgress()
                }
                return
            }

            let bestMs = self.gladosRefreshProgress.bestLatencyMs
            let readyDetail: LocalizedText = bestMs.map { "已择优完成 · 最快 \($0) ms" } ?? "节点列表已更新"
            self.gladosRefreshProgress = AnyTLSRefreshProgress(
                stage: .ready,
                fraction: 1.0,
                measuredCount: total,
                totalCount: total,
                bestLatencyMs: bestMs,
                detail: readyDetail,
                isMeasureOnly: false
            )
            self.message = readyDetail
            try? await Task.sleep(for: .milliseconds(900))
            if !Task.isCancelled && self.gladosWorkTaskToken == workToken && self.gladosRefreshProgress.stage == .ready {
                self.gladosRefreshProgress = AnyTLSRefreshProgress()
            }
            if wasConnected && !Task.isCancelled && self.gladosWorkTaskToken == workToken && self.settings.protocolPreference == .glados {
                await self.connect()
            }
        }
    }

    func startAnyTLSMeasureFromHome() {
        guard !isAnyTLSBusy, !allGLaDOSNodes.isEmpty else { return }
        gladosWorkTask?.cancel()
        let workToken = UUID()
        gladosWorkTaskToken = workToken
        gladosWorkTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.gladosWorkTaskToken == workToken {
                    self.gladosWorkTask = nil
                }
                self.endBackgroundExecution()
            }
            let total = self.allGLaDOSNodes.count
            self.gladosError = nil
            self.gladosRefreshProgress = AnyTLSRefreshProgress(
                stage: .measuring,
                fraction: 0.38,
                measuredCount: 0,
                totalCount: total,
                bestLatencyMs: nil,
                detail: "并发测速 0/\(total)",
                isMeasureOnly: true
            )
            await self.measureGLaDOSNodes(updateHomeProgress: true)
            if Task.isCancelled || self.gladosWorkTaskToken != workToken {
                if self.gladosWorkTaskToken == workToken {
                    self.gladosRefreshProgress = AnyTLSRefreshProgress()
                }
                return
            }
            let bestMs = self.gladosRefreshProgress.bestLatencyMs
            let readyDetail: LocalizedText = bestMs.map { "测速完成 · 最快 \($0) ms" } ?? "节点测速完成"
            self.gladosRefreshProgress = AnyTLSRefreshProgress(
                stage: .ready,
                fraction: 1.0,
                measuredCount: total,
                totalCount: total,
                bestLatencyMs: bestMs,
                detail: readyDetail,
                isMeasureOnly: true
            )
            self.message = readyDetail
            try? await Task.sleep(for: .milliseconds(850))
            if !Task.isCancelled && self.gladosWorkTaskToken == workToken && self.gladosRefreshProgress.stage == .ready {
                self.gladosRefreshProgress = AnyTLSRefreshProgress()
            }
        }
    }

    func measureGLaDOSNodes(nodes customNodes: [AnyTLSNode]? = nil, updateHomeProgress: Bool = false) async {
        let nodes = customNodes ?? allGLaDOSNodes
        guard !nodes.isEmpty, !gladosMeasuring else { return }
        let measureToken = UUID()
        gladosMeasureToken = measureToken
        gladosMeasuring = true
        defer {
            if gladosMeasureToken == measureToken {
                gladosMeasuring = false
            }
            endBackgroundExecution()
        }

        let batchSize = 8
        var completedCount = 0
        var bestMs: Int?
        let isMeasureOnly = gladosRefreshProgress.isMeasureOnly
        if updateHomeProgress {
            gladosRefreshProgress = AnyTLSRefreshProgress(
                stage: .measuring,
                fraction: 0.38,
                measuredCount: 0,
                totalCount: nodes.count,
                bestLatencyMs: nil,
                detail: "并发测速 0/\(nodes.count)",
                isMeasureOnly: isMeasureOnly
            )
        }
        for start in stride(from: 0, to: nodes.count, by: batchSize) {
            if Task.isCancelled || gladosMeasureToken != measureToken { break }
            let batch = Array(nodes[start..<min(start + batchSize, nodes.count)])
            let batchResults = await withTaskGroup(of: (String, Int).self) { group in
                for node in batch {
                    group.addTask {
                        let ms = await Self.probeTCPNodeLatency(host: node.server, port: node.port)
                        return (node.id, ms)
                    }
                }
                var collected: [(String, Int)] = []
                for await pair in group {
                    collected.append(pair)
                }
                return collected
            }
            if Task.isCancelled || gladosMeasureToken != measureToken { break }
            let liveValidIDs = Set(
                (gladosSubscriptions.flatMap(\.nodes).filter { !gladosHiddenNodeIDs.contains($0.id) } + gladosManualNodes).map(\.id)
            )
            var mergedMap = gladosLatenciesMs.filter { liveValidIDs.contains($0.key) }
            for (id, ms) in batchResults {
                if liveValidIDs.contains(id) {
                    mergedMap[id] = ms
                }
                if ms > 0 {
                    if let currentBest = bestMs {
                        if ms < currentBest { bestMs = ms }
                    } else {
                        bestMs = ms
                    }
                }
            }
            completedCount = min(nodes.count, completedCount + batch.count)
            gladosLatenciesMs = mergedMap
            if updateHomeProgress && !Task.isCancelled && gladosMeasureToken == measureToken {
                let ratio = Double(completedCount) / Double(max(1, nodes.count))
                let frac = 0.38 + ratio * 0.54
                let detailText: LocalizedText = bestMs.map { "并发测速 \(completedCount)/\(nodes.count) · 最快 \($0) ms" } ?? "并发测速 \(completedCount)/\(nodes.count)"
                gladosRefreshProgress = AnyTLSRefreshProgress(
                    stage: .measuring,
                    fraction: min(0.92, frac),
                    measuredCount: completedCount,
                    totalCount: nodes.count,
                    bestLatencyMs: bestMs,
                    detail: detailText,
                    isMeasureOnly: isMeasureOnly
                )
            }
        }
        if !Task.isCancelled && gladosMeasureToken == measureToken {
            gladosStore.saveLatencies(gladosLatenciesMs)
            syncSelectedGLaDOSNodeFromMode()
            let previousSlots = gladosStore.buildRustOutboundSlots(nonBlocking: true)
            syncRuleOutboundSlots()
            let updatedSlots = gladosStore.buildRustOutboundSlots(nonBlocking: true)
            if connected && previousSlots != updatedSlots {
                notifyTunnelOutboundsReloaded()
            }
            if case .groupAutoFastest = gladosSelectionMode,
               (connected || restoredVerificationDegraded),
               isRunningGLaDOS,
               !switching,
               !nodeSwitchingUnavailable,
               let target = activeGLaDOSNode,
               target.id != runtimeState?.gladosNodeID {
                hotSwitchAnyTLSNode(target)
            }
        }
    }

    private static let tcpProbeQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).anytls.probe")

    private static func probeTCPNodeLatency(host: String, port: Int) async -> Int {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)),
              !Task.isCancelled else { return -1 }
        final class ProbeState: @unchecked Sendable {
            private let lock = NSLock()
            private var finished = false
            private var onCancel: (@Sendable () -> Void)?
            private var timeoutWork: DispatchWorkItem?

            func setTimeoutWork(_ work: DispatchWorkItem) {
                lock.lock()
                let alreadyFinished = finished
                if !alreadyFinished { timeoutWork = work }
                lock.unlock()
                if alreadyFinished { work.cancel() }
            }

            func setCancelHandler(_ handler: @escaping @Sendable () -> Void) {
                let runNow: Bool
                lock.lock()
                if finished {
                    runNow = true
                } else {
                    onCancel = handler
                    runNow = false
                }
                lock.unlock()
                if runNow { handler() }
            }

            func claim() -> Bool {
                lock.lock()
                guard !finished else {
                    lock.unlock()
                    return false
                }
                finished = true
                onCancel = nil
                let work = timeoutWork
                timeoutWork = nil
                lock.unlock()
                work?.cancel()
                return true
            }

            func cancel() {
                lock.lock()
                let handler = onCancel
                onCancel = nil
                lock.unlock()
                handler?()
            }
        }
        let state = ProbeState()
        return await withTaskCancellationHandler(operation: {
            await withCheckedContinuation { continuation in
                let params = NWParameters.tcp
                params.prohibitedInterfaceTypes = [.other]
                let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
                let queue = tcpProbeQueue
                let start = DispatchTime.now().uptimeNanoseconds

                @Sendable func complete(_ value: Int) {
                    guard state.claim() else { return }
                    connection.stateUpdateHandler = nil
                    connection.cancel()
                    continuation.resume(returning: value)
                }

                state.setCancelHandler {
                    complete(-1)
                }
                if Task.isCancelled {
                    complete(-1)
                    return
                }

                connection.stateUpdateHandler = { connState in
                    switch connState {
                    case .ready:
                        let elapsed = Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
                        complete(max(1, elapsed))
                    case .failed, .cancelled:
                        complete(-1)
                    default:
                        break
                    }
                }

                let timeoutWork = DispatchWorkItem {
                    complete(-1)
                }
                state.setTimeoutWork(timeoutWork)
                queue.asyncAfter(deadline: .now() + 2.5, execute: timeoutWork)
                connection.start(queue: queue)
            }
        }, onCancel: {
            state.cancel()
        })
    }


    // MARK: - 1-to-1 Rule Bindings & Auto Slot Mapping

    func boundRuleIDs(for target: AnyTLSRuleTarget) -> [String] {
        splitRuleConfig.subscriptions
            .filter { gladosRuleBindings[$0.id.uuidString] == target }
            .map { $0.id.uuidString }
    }

    func boundRuleNames(for target: AnyTLSRuleTarget) -> [String] {
        splitRuleConfig.subscriptions
            .filter { gladosRuleBindings[$0.id.uuidString] == target }
            .map(\.name)
    }

    func ruleBindingDisplayLabel(forRuleID ruleID: String) -> String? {
        guard let target = gladosRuleBindings[ruleID] else { return nil }
        switch target {
        case .group(let gid):
            if let grp = gladosGroups.first(where: { $0.group.id == gid })?.group {
                return grp.name
            }
            return "AnyTLS 分组"
        case .node(let nid):
            let knownNodes = gladosSubscriptions.flatMap(\.nodes) + gladosManualNodes
            if let node = knownNodes.first(where: { $0.id == nid }) {
                return node.localizedDisplayName
            }
            return "AnyTLS 节点"
        }
    }

    func updateRuleBindings(for target: AnyTLSRuleTarget, selectedRuleIDs: Set<String>) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.updateRuleBindings(for: target, selectedRuleIDs: selectedRuleIDs)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && gladosSlotAssignments != previousSlots {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func syncRuleOutboundSlots() {
        var nodeToSlot: [String: UInt16] = [:]
        var nextSlot: UInt16 = 1
        var slotAssignments: [UInt16: String] = [:]
        var splitChanged = false

        let knownNodes = gladosSubscriptions.flatMap(\.nodes) + gladosManualNodes
        for idx in splitRuleConfig.subscriptions.indices {
            let sub = splitRuleConfig.subscriptions[idx]
            let resolvedNodeID: String? = {
                guard let target = gladosRuleBindings[sub.id.uuidString] else { return nil }
                switch target {
                case .node(let nid):
                    return knownNodes.first(where: { $0.id == nid })?.id
                case .group(let gid):
                    return fastestNode(inGroupID: gid)?.node.id
                }
            }()

            let desiredOutboundID: UInt16
            if let nodeID = resolvedNodeID {
                if let existing = nodeToSlot[nodeID] {
                    desiredOutboundID = existing
                } else if nextSlot < UInt16.max {
                    let s = nextSlot
                    nextSlot += 1
                    nodeToSlot[nodeID] = s
                    slotAssignments[s] = nodeID
                    desiredOutboundID = s
                } else {
                    desiredOutboundID = 0
                }
            } else {
                desiredOutboundID = 0
            }

            if splitRuleConfig.subscriptions[idx].outboundID != desiredOutboundID {
                splitRuleConfig.subscriptions[idx].outboundID = desiredOutboundID
                splitChanged = true
            }
        }

        if gladosSlotAssignments != slotAssignments {
            do {
                try gladosStore.replaceSlotAssignments(slotAssignments)
                gladosSlotAssignments = slotAssignments
            } catch {
                gladosError = error.localizedDescription
            }
        }
        if splitChanged {
            persistAndApplySplitRules()
        }
    }

    @discardableResult
    func createGLaDOSCustomGroup(name: String, subscriptionID: String? = nil) -> AnyTLSNodeGroup? {
        gladosError = nil
        do {
            let group = try gladosStore.createCustomGroup(name: name, subscriptionID: subscriptionID)
            reloadGLaDOSState()
            return group
        } catch {
            gladosError = error.localizedDescription
            return nil
        }
    }

    func renameGLaDOSCustomGroup(id: String, name: String) {
        gladosError = nil
        do {
            try gladosStore.renameCustomGroup(id: id, name: name)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func deleteGLaDOSCustomGroup(id: String) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.deleteCustomGroup(id: id)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && gladosSlotAssignments != previousSlots {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func moveGLaDOSNode(id: String, toGroupID groupID: String?) {
        moveGLaDOSNodes(ids: [id], toGroupID: groupID)
    }

    func moveGLaDOSNodes(ids: [String], toGroupID groupID: String?) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.moveNodes(ids: ids, toGroupID: groupID)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && gladosSlotAssignments != previousSlots {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func importGLaDOSSubscription(urlString: String, name: String?) async {
        guard !gladosImporting else { return }
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = url.host, !host.isEmpty else {
            gladosError = "请输入有效的 http/https 订阅链接。"
            return
        }
        let importToken = UUID()
        gladosImportToken = importToken
        gladosImporting = true
        gladosError = nil
        defer {
            if gladosImportToken == importToken {
                gladosImporting = false
            }
            endBackgroundExecution()
        }
        do {
            _ = try await gladosStore.fetchAndImport(
                url: url,
                name: name?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? name : nil
            )
            guard !Task.isCancelled, gladosImportToken == importToken else { return }
            reloadGLaDOSState()
        } catch {
            guard !Task.isCancelled, gladosImportToken == importToken else { return }
            gladosError = error.localizedDescription
        }
    }

    func importGLaDOSContent(_ rawContent: String, name: String?) {
        gladosError = nil
        do {
            let cleanName = name?.trimmingCharacters(in: .whitespacesAndNewlines)
            _ = try gladosStore.importContent(
                rawContent,
                name: (cleanName?.isEmpty == false) ? cleanName : nil
            )
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func addManualAnyTLSNode(uri: String) {
        gladosError = nil
        do {
            let node = try GLaDOSSubscriptionParser.parseSingleURI(uri)
            try gladosStore.addManualNode(node)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func refreshGLaDOSSubscription(id: String) async {
        guard !gladosImporting else { return }
        guard let url = gladosStore.subscriptionURL(for: id) else {
            gladosError = "该订阅为本地文本导入，未保存远程更新链接。"
            return
        }
        let existingName = gladosSubscriptions.first(where: { $0.id == id })?.name
        let previousSlots = gladosSlotAssignments
        let importToken = UUID()
        gladosImportToken = importToken
        gladosImporting = true
        gladosError = nil
        defer {
            if gladosImportToken == importToken {
                gladosImporting = false
            }
            endBackgroundExecution()
        }
        do {
            _ = try await gladosStore.fetchAndImport(url: url, subscriptionID: id, name: existingName)
            guard !Task.isCancelled, gladosImportToken == importToken else { return }
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && (gladosSlotAssignments != previousSlots || !gladosSlotAssignments.isEmpty) {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            if Task.isCancelled || error is CancellationError || gladosImportToken != importToken { return }
            gladosError = error.localizedDescription
            await notifyImportantEvent(
                key: "sub_update_fail_\(id)",
                title: "AnyTLS 订阅更新失败",
                body: error.localizedDescription
            )
        }
    }

    func deleteGLaDOSNode(id: String) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.deleteNode(id: id)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && gladosSlotAssignments != previousSlots {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func updateGLaDOSSubscription(id: String, name: String, urlString: String?) {
        gladosError = nil
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty else {
            gladosError = "订阅名称不能为空。"
            return
        }
        let normalizedURL: String?
        if let rawURL = urlString {
            let trimmedURL = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedURL.isEmpty {
                normalizedURL = ""
            } else {
                guard let url = URL(string: trimmedURL),
                      let scheme = url.scheme?.lowercased(),
                      scheme == "https" || scheme == "http",
                      let host = url.host, !host.isEmpty else {
                    gladosError = "请输入有效的 http/https 订阅链接。"
                    return
                }
                normalizedURL = trimmedURL
            }
        } else {
            normalizedURL = nil
        }
        do {
            try gladosStore.updateSubscription(id: id, name: cleanName, urlString: normalizedURL)
            reloadGLaDOSState()
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func hideGLaDOSNode(id: String) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.hideSubscriptionNode(id: id)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && gladosSlotAssignments != previousSlots {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func restoreHiddenGLaDOSNodes(forSubscriptionID subscriptionID: String? = nil) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.restoreHiddenNodes(forSubscriptionID: subscriptionID)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && gladosSlotAssignments != previousSlots {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    var activeSubscriptionHiddenNodeCount: Int {
        guard let sub = activeGLaDOSSubscription else { return 0 }
        return sub.nodes.filter { gladosHiddenNodeIDs.contains($0.id) }.count
    }

    func isManualAnyTLSNode(_ node: AnyTLSNode) -> Bool {
        gladosManualNodes.contains(where: { $0.id == node.id })
    }

    func updateManualAnyTLSNode(oldID: String, uri: String) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            let parsed = try GLaDOSSubscriptionParser.parseSingleURI(uri)
            try gladosStore.updateManualNode(oldID: oldID, replacement: parsed)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            let affectedAssignedSlot = gladosSlotAssignments.values.contains(parsed.id) || previousSlots.values.contains(oldID)
            if connected && (gladosSlotAssignments != previousSlots || affectedAssignedSlot) {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func measureGLaDOSGroup(id groupID: String) async {
        guard let section = gladosGroups.first(where: { $0.group.id == groupID }), !section.nodes.isEmpty else { return }
        await measureGLaDOSNodes(nodes: section.nodes)
    }

    func refreshAllGLaDOSSubscriptions() async {
        guard !gladosImporting else { return }
        let cancelToken = gladosWorkTaskToken
        gladosError = nil
        let subs = gladosSubscriptions
        var firstError: String?
        for sub in subs {
            if Task.isCancelled || gladosWorkTaskToken != cancelToken { break }
            if gladosStore.subscriptionURL(for: sub.id) != nil {
                await refreshGLaDOSSubscription(id: sub.id)
                if Task.isCancelled || gladosWorkTaskToken != cancelToken { break }
                if firstError == nil, let err = gladosError {
                    firstError = err
                }
            }
        }
        guard !Task.isCancelled, gladosWorkTaskToken == cancelToken else { return }
        if gladosError == nil, let firstError {
            gladosError = firstError
        }
    }

    func deleteGLaDOSSubscription(id: String) {
        gladosError = nil
        let previousSlots = gladosSlotAssignments
        do {
            try gladosStore.deleteSubscription(id: id)
            reloadGLaDOSState()
            syncRuleOutboundSlots()
            if connected && gladosSlotAssignments != previousSlots {
                notifyTunnelOutboundsReloaded()
            }
        } catch {
            gladosError = error.localizedDescription
        }
    }

    func requestNotificationPermissionOnLaunchIfNeeded() async {
        guard offlineSettingsRoot == nil else { return }
        let center = UNUserNotificationCenter.current()
        let authSettings = await center.notificationSettings()
        if authSettings.authorizationStatus == .notDetermined {
            let granted = await notificationService.requestPermission()
            if !granted && settings.notificationSettings.isEnabled {
                var updated = settings
                updated.notificationSettings.isEnabled = false
                try? applySettings(updated)
            }
        } else if authSettings.authorizationStatus == .denied && settings.notificationSettings.isEnabled {
            var updated = settings
            updated.notificationSettings.isEnabled = false
            try? applySettings(updated)
        }
    }

    func enableNotificationsAndRequestPermission() async -> Bool {
        await notificationService.requestPermission()
    }

    func notifyImportantEvent(key: String, title: String, body: String, now: Date = Date()) async {
        let notif = settings.notificationSettings
        guard notif.isEnabled else { return }
        _ = await notificationService.postImportantAlert(
            key: key,
            title: LocalizedText(title).localized(in: settings.language),
            body: body,
            settings: notif,
            now: now
        )
    }

}
