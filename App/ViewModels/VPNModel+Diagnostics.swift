import Foundation
import Network
import NetworkExtension
import UIKit

extension VPNModel {
    func verify() async {
        guard (connected || restoredVerificationDegraded), !switching, !verifying else { return }
        let ticket = UUID(); verificationID = ticket
        verifying = true; trace = ""; defer { if verificationID == ticket { verifying = false } }
        do {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 15
            config.timeoutIntervalForResource = 20
            config.waitsForConnectivity = false
            config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            let session = URLSession(configuration: config, delegate: effectiveSettings.doNotSetDNS ? NoRedirectDelegate() : nil, delegateQueue: nil)
            defer { session.invalidateAndCancel() }
            let target = effectiveSettings.doNotSetDNS
                ? (addressFamily == .ipv6 ? "https://[2606:4700:4700::1111]/cdn-cgi/trace" : "https://1.1.1.1/cdn-cgi/trace")
                : "https://www.cloudflare.com/cdn-cgi/trace"
            guard let primaryURL = URL(string: target + "?dsvpn=\(UUID().uuidString)") else {
                throw WARPError.message("验证地址无效。")
            }
            var request = URLRequest(url: primaryURL)
            if effectiveSettings.doNotSetDNS { request.setValue("one.one.one.one", forHTTPHeaderField: "Host") }
            let started = ProcessInfo.processInfo.systemUptime
            var (data, response) = try await session.data(for: request)
            if effectiveSettings.doNotSetDNS, (response as? HTTPURLResponse)?.statusCode != 200 {
                guard let fallbackURL = URL(string: "https://one.one.one.one/cdn-cgi/trace?dsvpn=\(UUID().uuidString)") else {
                    throw WARPError.message("验证地址无效。")
                }
                (data, response) = try await session.data(from: fallbackURL)
            }
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw WARPError.message("出口验证 HTTP 状态异常") }
            let text = String(decoding: data, as: UTF8.self)
            let fields = Dictionary(text.split(separator: "\n").compactMap { line -> (String, String)? in
                let parts = line.split(separator: "=", maxSplits: 1); return parts.count == 2 ? (String(parts[0]), String(parts[1])) : nil
            }, uniquingKeysWith: { _, new in new })
            if !isRunningGLaDOS {
                guard fields["warp"] == "on" || fields["warp"] == "plus" else { throw WARPError.message("HTTPS 可达，但出口未确认 WARP。") }
            }
            var verifiedExitIP = fields["ip"] ?? ""
            if !isRunningGLaDOS && addressFamily == .ipv6 {
                // IP literals exercise both packet families without DNS or redirects.
                let literalSession = URLSession(configuration: config, delegate: NoRedirectDelegate(), delegateQueue: nil)
                defer { literalSession.invalidateAndCancel() }
                for (label, url) in [("IPv4", "https://1.1.1.1/cdn-cgi/trace"),
                                     ("IPv6", "https://[2606:4700:4700::1111]/cdn-cgi/trace")] {
                    guard let literalURL = URL(string: url) else {
                        throw WARPError.message("验证地址无效。")
                    }
                    let (literalData, response) = try await literalSession.data(from: literalURL)
                    guard let code = (response as? HTTPURLResponse)?.statusCode, (200..<400).contains(code) else {
                        throw WARPError.message("IPv6 验证失败：\(label) HTTPS 不可达，请重试验证或切换节点。")
                    }
                    if label == "IPv6" {
                        let literalText = String(decoding: literalData, as: UTF8.self)
                        let literalFields = Dictionary(literalText.split(separator: "\n").compactMap { line -> (String, String)? in
                            let parts = line.split(separator: "=", maxSplits: 1); return parts.count == 2 ? (String(parts[0]), String(parts[1])) : nil
                        }, uniquingKeysWith: { _, new in new })
                        if let v6IP = literalFields["ip"], IPAddressFamily.ipv6.contains(v6IP) {
                            verifiedExitIP = v6IP
                        }
                    }
                }
                guard IPAddressFamily.ipv6.contains(verifiedExitIP) else {
                    throw WARPError.message("WARP 已连通，但尚未验证到 IPv6 出口。请重试验证或切换节点。")
                }
            }
            guard verificationID == ticket else { return }
            let tierTag = effectiveSettings.accountMode == .personal ? (personalAccount?.origin.label ?? "专属账号") : (fields["warp"] == "plus" ? "WARP+" : "自动免费")
            let traceHeader = isRunningGLaDOS ? "AnyTLS 已验证" : "WARP 已验证（\(tierTag)）"
            let verifiedIPv6 = !isRunningGLaDOS && addressFamily == .ipv6
            trace = "\(traceHeader) · \(fields["loc"] ?? "")\n\(verifiedIPv6 ? "IPv6 出口" : "出口 IP")：\(verifiedExitIP)"
                + (verifiedIPv6 ? "\nIPv4 HTTPS 可达 · IPv6 HTTPS 可达" : "")
            let probeTrace = LiveNodeProbe.Trace(
                milliseconds: max(1, Int((ProcessInfo.processInfo.systemUptime - started) * 1000)),
                location: ConnectionLocation(trace: data, requireWARP: !isRunningGLaDOS)
            )
            message = "\(isRunningGLaDOS ? "AnyTLS" : selected.kind.detail) 数据链路验证成功"
            if restoredVerificationDegraded {
                if runtimeState == nil {
                    let expectedSessionID = ((manager?.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerConfiguration?["sessionID"] as? String)
                        .flatMap(UUID.init(uuidString:))
                    if let tunnelSession = manager?.connection as? NETunnelProviderSession,
                       let live = try? await queryRuntime(tunnelSession),
                       (expectedSessionID == nil || live.sessionID == expectedSessionID) {
                        guard verificationID == ticket, systemConnected, !stoppingConnection else { return }
                        acceptRuntime(live)
                    } else if let stored = try? ActiveTunnelStore().load(),
                              expectedSessionID == nil || stored.sessionID == expectedSessionID {
                        guard verificationID == ticket, systemConnected, !stoppingConnection else { return }
                        acceptRuntime(stored)
                    }
                }
                guard verificationID == ticket, systemConnected, !stoppingConnection else { return }
                if runtimeState != nil {
                    restoredVerifyFailCount = 0
                    lastRestoredVerifyFailureUptime = 0
                    restoredVerifyRetryTask?.cancel()
                    restoredVerifyRetryTask = nil
                    markConnected(probeTrace)
                    message = "\(isRunningGLaDOS ? "AnyTLS" : selected.kind.detail) 数据链路验证成功"
                } else {
                    verifyRestoredTunnel()
                }
            }
            let verifiedProto = isRunningGLaDOS ? "anytls" : selected.kind.rawValue
            let verifiedEndpoint = isRunningGLaDOS ? (runningGLaDOSDisplayName ?? activeGLaDOSNode?.tag ?? "anytls") : selected.address
            Diagnostics.record("verification passed protocol=\(verifiedProto) family=\(addressFamily.rawValue) endpoint=\(verifiedEndpoint) warp=\(fields["warp"] ?? "") exit=\(fields["ip"] ?? "")", process: "app")
        } catch { if verificationID == ticket { trace = "验证失败"; fail(error) } }
    }

    var diagnosticsOverview: String {
        let gladosActive = isRunningGLaDOS
        let acctMode = gladosActive
            ? "glados (nodes=\(allGLaDOSNodes.count))"
            : (effectiveSettings.accountMode == .personal ? (personalAccount?.displaySummary ?? "personal-unbound") : "auto-free")
        let cacheDesc = effectiveSettings.cacheNeverExpires ? "never" : "\(effectiveSettings.cacheDays)d"
        let coreLine = gladosActive
            ? "Rust-lwIP-V4 (AnyTLS + lwIP 0.3) · Probe: TCP/NWConnection"
            : "Rust-lwIP-V4 (BoringTun 0.6.0 + lwIP 0.3) · Probe: smoltcp 0.12.0"
        let protoLine = gladosActive ? "anytls" : selected.kind.rawValue
        var text = "App: v\(versionLabel) · iOS \(UIDevice.current.systemVersion) · Net: \(networkTypeLabel)\nMTU: \(effectiveSettings.effectiveMTU)\nAccount: \(acctMode)\nDNS issued: \(!effectiveSettings.doNotSetDNS) (\(effectiveSettings.selectedDNSID))\nPrivacy mode: \(effectiveSettings.privacyMode.rawValue) · DNS leak guard: \(effectiveSettings.dnsLeakProtection ? "on" : "off")\nSettings: pref=\(effectiveSettings.protocolPreference.rawValue) autoSelect=\(automaticSelection) autoFailover=\(effectiveSettings.autoFailover) onDemand=\(effectiveSettings.onDemandEnabled) cache=\(cacheDesc)\nStage: \(progress.stage.rawValue) \(progress.fraction)\nCore: \(coreLine)\nVPN: \(statusLabel)\nProtocol: \(protoLine)\nFamily: \(addressFamily.rawValue)\n"
        if gladosActive, let nodeName = runningGLaDOSDisplayName {
            text += "AnyTLS node: \(nodeName)\n"
        }
        if let connectionLocation { text += "Connection location: \(connectionLocation.country) \(connectionLocation.colo)\n" }
        return text
    }

    func diagnosticsReport() async -> String {
        if offlineSettingsRoot != nil { return diagnosticsOverview }
        if let diagnosticsReportTask { return await diagnosticsReportTask.value }
        let token = UUID()
        diagnosticsReportToken = token
        let task = Task { await makeDiagnosticsReport() }
        diagnosticsReportTask = task
        defer {
            if diagnosticsReportToken == token {
                diagnosticsReportTask = nil
            }
        }
        return await task.value
    }

    func hasDiagnosticsLogs() async -> Bool {
        if offlineSettingsRoot != nil { return false }
        return await Task.detached(priority: .utility) {
            Diagnostics.hasLogs()
        }.value
    }

    func clearDiagnosticsLogs() async -> String {
        diagnosticsReportToken = UUID()
        diagnosticsReportTask?.cancel()
        diagnosticsReportTask = nil
        if offlineSettingsRoot == nil {
            await Task.detached(priority: .utility) {
                Diagnostics.resetAll()
            }.value
        }
        return await diagnosticsReport()
    }

    func makeDiagnosticsReport() async -> String {
        let overview = diagnosticsOverview
        let language = settings.language
        let effectiveSettings = effectiveSettings
        let cacheValidationSettings = cacheValidationSettings
        let (kind, family, cache, scanning) = (selected.kind, addressFamily, cache, scanning)
        let isGLaDOSDiag = isRunningGLaDOS
        let gladosSummaryDiag = gladosSummaryLabel
        let splitConfig = splitRuleConfig
        let splitRev = publishedSplitRevision ?? "-"
        let routingMode = effectiveSettings.routing.mode.rawValue
        let (accounts, caches, checkpoints) = (accounts, caches, checkpoints)
        #if DEBUG
        let settings = settings
        let measurements = measurements
        let measurementStatus = "Cached test: \(measuring ? "latency" : "none") nodes=\(testingNodeIDs.sorted().joined(separator: ","))\n"
        #endif
        let local = Task.detached(priority: .utility) {
            let cacheStatus: String
            let tr: (String) -> String = { LocalizedText($0).localized(in: language) }
            if isGLaDOSDiag {
                cacheStatus = "\(tr("AnyTLS 订阅节点")) · \(gladosSummaryDiag)"
            } else if let cache, cache.kind == kind {
                if let account = try? accounts.load(kind),
                   cache.isValid(for: account, now: Date(), family: family, settings: cacheValidationSettings) {
                    if cacheValidationSettings.cacheNeverExpires {
                        cacheStatus = "\(tr("节点缓存永不过期")) · \(tr(family.label))"
                    } else {
                        let expiry = cache.expiry(settings: cacheValidationSettings).formatted(date: .abbreviated, time: .shortened)
                        cacheStatus = "\(tr("缓存有效至")) \(expiry) · \(tr(family.label))"
                    }
                } else {
                    cacheStatus = tr("节点缓存已过期")
                }
            } else {
                cacheStatus = scanning ? tr("正在准备节点") : tr("暂无有效节点缓存")
            }
            var text = overview + "Cache: \(cacheStatus)\n"
            #if DEBUG
            if let data = try? JSONEncoder().encode(measurements) {
                text += "Cached measurements: " + String(decoding: data, as: UTF8.self) + "\n"
            }
            text += measurementStatus
            if let encoded = try? JSONEncoder().encode(settings) {
                text += "Settings snapshot: " + String(decoding: encoded, as: UTF8.self) + "\n"
            }
            let counts = Dictionary(WARPProtocol.allCases.map { kind in
                (kind.rawValue, (try? CachedTunnelTarget.load(kind: kind, running: effectiveSettings, latest: settings, accounts: accounts, caches: caches))?.results.count ?? 0)
            }, uniquingKeysWith: { _, latest in latest })
            if let data = try? JSONSerialization.data(withJSONObject: counts, options: [.sortedKeys]) {
                text += "Local caches: " + String(decoding: data, as: UTF8.self) + "\n"
            }
            #endif
            if let cache {
                let quality: [String: Any] = ["schema": cache.schema, "nodes": cache.results.count,
                    "latencyRounds": cache.results.map { $0.samples.count }]
                if let data = try? JSONSerialization.data(withJSONObject: quality, options: [.sortedKeys]) {
                    text += "Quality cache: " + String(decoding: data, as: UTF8.self) + "\n"
                }
            }
            if let saved = try? Self.pendingCheckpoint(kind: kind, settings: effectiveSettings,
                                                        accounts: accounts, caches: caches, checkpoints: checkpoints) {
                let summary: [String: Any] = ["id": saved.id.uuidString, "screeningRounds": saved.cursor,
                    "completedNodes": saved.completed.count, "pendingNodes": saved.pending.count, "fraction": saved.progress.fraction,
                    "startedAt": Diagnostics.formatLocalTimestamp(saved.startedAt)]
                if let data = try? JSONSerialization.data(withJSONObject: summary, options: [.sortedKeys]) {
                    text += "Checkpoint: " + String(decoding: data, as: UTF8.self) + "\n"
                }
            }
            let subSummary = splitConfig.subscriptions.filter(\.enabled).map { sub in
                let err = sub.lastError.map { " [err=\($0)]" } ?? ""
                return "\(sub.name)(\(sub.action.rawValue):\(sub.totalRuleCount))\(err)"
            }.joined(separator: ", ")
            text += "Split routing: mode=\(routingMode) final=\(splitConfig.finalAction.rawValue) rev=\(splitRev.prefix(12))\n"
            if !subSummary.isEmpty {
                text += "Split rules: \(subSummary)\n"
            }
            let logSnap = SplitRuleLogStore.shared.loadSnapshot()
            if logSnap.totalCount > 0 {
                text += "Split hits: total=\(logSnap.totalCount) proxy=\(logSnap.proxyCount) direct=\(logSnap.directCount) reject=\(logSnap.rejectCount)\n"
            }
            if let lastSnap = Diagnostics.loadLastTunnelSnapshot() {
                text += "Last tunnel snapshot: \(Diagnostics.localizeTimestamps(in: lastSnap))\n"
            }
            let logs = Diagnostics.localizeTimestamps(in: Diagnostics.readMerged(Diagnostics.defaultProcesses))
            return (text, logs)
        }
        let provider = await providerDiagnostics()
        let (report, logs) = await local.value
        let body = logs.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? LocalizedText("暂无历史日志").localized(in: language)
            : logs
        return report + provider + "\n" + body
    }

    func providerDiagnostics() async -> String {
        var text = ""
        if connected, let session = manager?.connection as? NETunnelProviderSession {
            let reply = try? await ProviderMessageClient.send(Data("status".utf8), timeout: 5) { try session.sendProviderMessage($0, responseHandler: $1) }
            if let reply, let object = try? JSONSerialization.jsonObject(with: reply) as? [String: Any] {
                text += "Provider MTU: \(object["mtu"] ?? "") · DNS issued: \(object["dnsIssued"] ?? "")\nEndpoint: \(object["endpoint"] ?? "")\nPackets up: \(object["packetsFromSystem"] ?? 0) · down: \(object["packetsToSystem"] ?? 0)\nMemory: \((object["memoryBytes"] as? Int64 ?? 0) / 1024 / 1024) MB\nEngine errors: \(object["engineErrors"] ?? "none")\nEngine telemetry: \(object["engineTelemetry"] ?? "")\n"
                if let tel = TunnelTelemetryStore.shared.load(), tel.isFresh, !tel.anytlsOutbounds.isEmpty {
                    let anytlsLine = tel.anytlsOutbounds.prefix(3).map { ob in
                        let hs = ob.lastHandshakeMs.map { "\($0)ms" } ?? "-"
                        return "\(ob.label)(tls=\(ob.activeTLSSessions),mux=\(ob.activeMuxStreams),hs=\(hs)[\(ob.handshakesTotal ?? 0)/\(ob.handshakeFailures ?? 0)],brk=\(ob.breakerState),uot=\(ob.uotDowngradeState))"
                    }.joined(separator: "; ")
                    text += "AnyTLS telemetry: \(anytlsLine)\n"
                }
                if let routeMode = object["routeMode"] as? String {
                    let inc = object["includedRoutes"] as? Int ?? 0
                    let exc = object["excludedRoutes"] as? Int ?? 0
                    text += "Route posture: \(routeMode) · included: \(inc) · excluded: \(exc)\n"
                }
                if let runtime = object["runtime"], let data = try? JSONSerialization.data(withJSONObject: runtime),
                   let state = try? JSONDecoder().decode(ActiveTunnelState.self, from: data) {
                    text += "Live tunnel: session=\(state.sessionID) revision=\(state.revision) tunOpens=\(state.tunOpenCount) endpoint=\(state.endpoint.id) started=\(Diagnostics.formatLocalTimestamp(state.startedAt))\n"
                    text += "Live snapshot: " + Diagnostics.localizeTimestamps(in: Self.redactSensitiveJSON(data)) + "\n"
                }
            } else if let tel = TunnelTelemetryStore.shared.load(), tel.isFresh {
                let rxAgeStr = tel.lastRxAgeMs.map { "\($0)ms" } ?? "-"
                let proxyRxStr = tel.proxyRxPackets.map(String.init) ?? "-"
                text += "AppGroup telemetry: endpoint=\(tel.endpointLabel) rss=\(String(format: "%.1f", tel.rssMiB))MiB rxAge=\(rxAgeStr) proxyRx=\(proxyRxStr)\n"
                if !tel.anytlsOutbounds.isEmpty {
                    let anytlsLine = tel.anytlsOutbounds.prefix(3).map { ob in
                        let hs = ob.lastHandshakeMs.map { "\($0)ms" } ?? "-"
                        return "\(ob.label)(tls=\(ob.activeTLSSessions),mux=\(ob.activeMuxStreams),hs=\(hs)[\(ob.handshakesTotal ?? 0)/\(ob.handshakeFailures ?? 0)],brk=\(ob.breakerState),uot=\(ob.uotDowngradeState))"
                    }.joined(separator: "; ")
                    text += "AnyTLS telemetry: \(anytlsLine)\n"
                }
            }
        }
        return text
    }
    func nextAutoProtocol(after failed: WARPProtocol) -> WARPProtocol? {
        let order: [WARPProtocol] = [.awg, .wg]
        var tried = autoProtocolAttempted
        tried.insert(failed)
        return order.first { !tried.contains($0) }
    }

    func updateWatchdog() {
        guard foreground, connected, !isRunningGLaDOS, settings.autoFailover else {
            watchdog.stop()
            return
        }
        watchdog.start(
            probe: { [weak self] in
                guard let self, self.connected else { return true }
                let currentSettings = self.effectiveSettings
                return (try? await LiveNodeProbe.verify(settings: currentSettings, minimumTimeout: 10)) != nil
            },
            onFailoverNeeded: { [weak self] in
                await self?.performAutoFailover()
            }
        )
    }

    func performAutoFailover() async {
        guard connected, !isRunningGLaDOS, isPhysicalNetworkSatisfied, settings.autoFailover, !switching, !measuring, !userInitiatedDisconnect, !stoppingConnection, let cache else { return }
        let previous = runtimeState
        if let diskState = try? ActiveTunnelStore().load(),
           let previous,
           diskState.sessionID == previous.sessionID,
           diskState.revision > previous.revision {
            acceptRuntime(diskState, preservingVerification: true)
            if let trace = try? await LiveNodeProbe.verify(settings: effectiveSettings, minimumTimeout: 8) {
                guard !Task.isCancelled, !switching, !userInitiatedDisconnect, !stoppingConnection, systemConnected else { return }
                markConnected(trace)
                return
            }
            guard !Task.isCancelled, systemConnected, isPhysicalNetworkSatisfied, settings.autoFailover,
                  !switching, !measuring, !userInitiatedDisconnect, !stoppingConnection else { return }
        }
        let alternatives = CachedNodeChoice.rankedEndpoints(in: cache, measurements: measurements, preference: settings.popPreference, excludedPoPs: settings.excludedPoPCodes)
            .filter { $0 != selected }
        guard !alternatives.isEmpty else { return }
        Diagnostics.record("watchdog initiating seamless failover from \(selected.id)", process: "app")
        let failoverToken = UUID()
        switchingTaskToken = failoverToken
        switching = true
        invalidateVerification()
        defer {
            if switchingTaskToken == failoverToken {
                switching = false
                switchingTargetID = nil
                endBackgroundExecution()
            }
            refreshStatus()
            updateWatchdog()
        }
        let preserveAutomatic = previous?.automatic ?? automaticSelection
        do {
            try await verifyCandidates(alternatives, automatic: preserveAutomatic)
            guard !Task.isCancelled, !userInitiatedDisconnect, switchingTaskToken == failoverToken else { return }
            storeChoice(endpoint: selected, automatic: preserveAutomatic)
        } catch {
            if Task.isCancelled || userInitiatedDisconnect || switchingTaskToken != failoverToken { return }
            if !isPhysicalNetworkSatisfied || !isCurrentPhysicalPathSatisfiedNow() || Self.isOfflineNetworkError(error) {
                Diagnostics.record("watchdog failover paused: physical network offline (keeping tunnel suspended)", process: "app")
                return
            }
            Diagnostics.record("watchdog failover failed: \(error.localizedDescription)", process: "app")
            if let previous, systemConnected {
                do {
                    try await verifyCandidates([previous.endpoint], automatic: previous.automatic)
                } catch {
                    if Task.isCancelled || userInitiatedDisconnect || switchingTaskToken != failoverToken { return }
                    if !isPhysicalNetworkSatisfied || !isCurrentPhysicalPathSatisfiedNow() || Self.isOfflineNetworkError(error) {
                        return
                    }
                    stopUnverifiedConnection()
                    fail(WARPError.message("当前线路已断开，请重新连接。"))
                }
            } else {
                stopUnverifiedConnection()
            }
        }
    }

    func fail(_ error: Error, logToDiagnostics: Bool = true) {
        syncRegistrationCooldown()
        errorMessage = error.localizedDescription; message = LocalizedText(error.localizedDescription); DSHaptics.error()
        if scanning { progress = progress.stopped(failed: true, detail: message) }
        if logToDiagnostics {
            Diagnostics.record(error.localizedDescription, process: "app")
        }
        let isWARPExitVerifyFailure: Bool = {
            if case let WARPError.message(text) = error {
                return text.key.contains("WARP 出口验证")
            }
            return error.localizedDescription.contains("WARP 出口验证")
        }()
        if settings.accountMode == .personal && isWARPExitVerifyFailure {
            Task { [weak self] in await self?.syncPersonalAccountStatusIfNeeded(force: true) }
        }
    }
}

extension VPNModel {
    static func redactSensitiveJSON(_ data: Data) -> String {
        guard let obj = try? JSONSerialization.jsonObject(with: data) else {
            return String(decoding: data, as: UTF8.self)
        }
        let cleaned = redactObject(obj)
        guard let out = try? JSONSerialization.data(withJSONObject: cleaned, options: [.sortedKeys]) else {
            return "{}"
        }
        return String(decoding: out, as: UTF8.self)
    }

    private static let sensitiveDiagnosticKeys: Set<String> = [
        "password", "privatekey", "token", "licensekey", "jwt", "secret"
    ]

    private static func redactObject(_ value: Any) -> Any {
        if let dict = value as? [String: Any] {
            var copy: [String: Any] = [:]
            copy.reserveCapacity(dict.count)
            for (k, v) in dict {
                if sensitiveDiagnosticKeys.contains(k.lowercased()) {
                    if let s = v as? String, !s.isEmpty {
                        copy[k] = "<redacted>"
                    } else {
                        copy[k] = ""
                    }
                } else {
                    copy[k] = redactObject(v)
                }
            }
            return copy
        }
        if let arr = value as? [Any] {
            return arr.map { redactObject($0) }
        }
        return value
    }
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}
