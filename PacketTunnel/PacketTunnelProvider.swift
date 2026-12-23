import Darwin
import Foundation
import CoreFoundation
import NetworkExtension

/// Pure Native L3 PacketTunnelProvider powered by Rust Tokio + meow-lwip + BoringTun / AnyTLS.
/// Zero Go runtime, zero Mihomo, zero gVisor: ~3-9 MiB RSS at full line rate.
private final class ControlObserverBox: @unchecked Sendable {
    private let lock = NSLock()
    private weak var provider: PacketTunnelProvider?

    init(_ provider: PacketTunnelProvider) {
        self.provider = provider
    }

    func invalidate() {
        lock.lock()
        provider = nil
        lock.unlock()
    }

    func activeProvider() -> PacketTunnelProvider? {
        lock.lock()
        let p = provider
        lock.unlock()
        return p
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let queue = DispatchQueue(label: AppIdentity.tunnelQueueLabel)
    private var nativeL3: RustV4Tunnel?
    private var selected: WARPEndpoint?
    private var started: Date?
    private var preferences = UserSettings()
    private var appliedMTU: Int?

    private func effectiveTunnelMTU(for prefs: UserSettings, family: IPAddressFamily? = nil, isCellular: Bool) -> Int {
        let fam = family ?? prefs.addressFamily
        return isCellular
            ? min(prefs.effectiveMTU(for: fam, isWiFi: false), 1280)
            : prefs.effectiveMTU(for: fam, isWiFi: true)
    }
    private var tunOpenCount = 0
    private var runtimeState: ActiveTunnelState?
    private var runningCache: NodeCache?
    private let runtimeStore = ActiveTunnelStore()
    private var lastFlushedSessionRx: UInt64 = 0
    private var lastFlushedSessionTx: UInt64 = 0
    private var cachedTrafficStats = TrafficStats.empty()
    private var hasUnpersistedTrafficBytes = false
    private var pendingPersistWifiRx: UInt64 = 0
    private var pendingPersistWifiTx: UInt64 = 0
    private var pendingPersistCellRx: UInt64 = 0
    private var pendingPersistCellTx: UInt64 = 0
    private var lastTrafficResetToken: String?
    private var lastTrafficFlushUptime: TimeInterval = 0
    private var defaultPathObs: NSKeyValueObservation?
    private var pathDebounceItem: DispatchWorkItem?
    private var unsatisfiedDebounceItem: DispatchWorkItem?
    private var lastPathStatus: NWPathStatus = .invalid
    private var lastPathExpensive: Bool?
    private var trafficFlushTimer: DispatchSourceTimer?
    private var maintenanceTimer: DispatchSourceTimer?
    private var maintenanceIntervalMs: Int = 2_000
    private var maintenanceTickCount: UInt64 = 0
    private var switchDirWatcher: DispatchSourceFileSystemObject?
    private var watchdogLastTxPackets: UInt64 = 0
    private var watchdogLastRxPackets: UInt64 = 0
    private var watchdogLastTxBytes: UInt64 = 0
    private var watchdogLastRxBytes: UInt64 = 0
    private var watchdogLastUdpIOErrors: UInt64 = 0
    private var watchdogUdpErrorsAtStallStart: UInt64 = 0
    private var watchdogLastWgHandshakeFailures: UInt64 = 0
    private var watchdogWgHandshakeFailuresAtStallStart: UInt64 = 0
    private var watchdogLastProxyErrors: UInt64 = 0
    private var watchdogProxyErrorsAtStallStart: UInt64 = 0
    private var watchdogTxAtStallStart: UInt64 = 0
    private var watchdogTxBytesAtStallStart: UInt64 = 0
    private var watchdogStallSinceUptime: TimeInterval?
    private var watchdogLastTxActivityUptime: TimeInterval = 0
    private var watchdogPostWakeGraceUptime: TimeInterval?
    /// Monotonic clock including iOS deep sleep (immune to NTP jumps and sleep pause).
    private static func monotonicBootSeconds() -> TimeInterval {
        let ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        if ns > 0 {
            return TimeInterval(ns) / 1_000_000_000.0
        }
        return ProcessInfo.processInfo.systemUptime
    }

    private var watchdogLastFailoverUptime: TimeInterval = 0
    private var watchdogStage1RebuiltForStall = false
    private var watchdogStage1HistoryEndpointID: String = ""
    private var watchdogStage1RebuildUptimes: [TimeInterval] = []
    private var watchdogConsecutiveZeroRxFailovers: Int = 0
    private var watchdogLastZeroRxFailoverBootTime: TimeInterval = 0
    private var watchdogFailedEndpoints = WatchdogFailedEndpointTable(ttl: PacketTunnelProvider.watchdogFailedTTL, useExponentialBackoff: true)
    private var degradationTracker = NodeDegradationTracker()
    private var controlObserverRegistered = false
    private var controlObserverToken: Unmanaged<ControlObserverBox>?
    private var pendingControlEnvelopes: [TunnelControlEnvelope] = []
    private var lastProcessedControlSeq: UInt64 = 0
    private var lastSwitchAnyTLSControlSeq: UInt64 = 0
    private var memoryPressureSource: DispatchSourceMemoryPressure?
    private var isNetworkSuspended = false
    private var isEngineSleeping = false
    private var lastReportedErrorStats = RustV4Tunnel.EngineErrorStats.zero
    private var lastReportedTxStalled = false
    private var lastHealthAnomalyLogUptime: TimeInterval = 0
    private var lastHealthSnapshotSaveUptime: TimeInterval = 0
    private var lastTelemetrySaveUptime: TimeInterval = 0
    private var lastTelemetrySavedHadProxyRx = false
    private var lastRSSAlertUptime: TimeInterval = 0
    private var lastRSSCriticalAlertUptime: TimeInterval = 0
    private var wakeRouteRefreshInFlight = false
    private static let watchdogFailedTTL: TimeInterval = 600
    private var lastFlushedLogVersion: UInt64 = 0
    private var lastLogFlushUptime: TimeInterval = 0
    private var lastClearToken: String?
    private var lastClearTokenModDate: Date?
    private var lastTrafficResetTokenModDate: Date?
    private var lastCompiledModDate: Date?
    private var lastSettingsModDate: Date?
    private var isResolvingExternalRouting = false
    private var externalRoutingFailCount = 0
    private var externalRoutingNextRetryUptime: TimeInterval = 0
    private var externalRoutingLastModKey: String = ""
    private var isSleeping = false
    private var activeAccount: WARPAccount?
    private var activeGLaDOSNode: AnyTLSNode?
    private var activePolicyMode: RoutingMode = .global
    private var activePolicyRevision: String? = nil
    /// P1-17: Extract live physical system DNS servers from `/etc/resolv.conf`,
    /// filtering out loopback, Fake-IP ranges, and our own tunnel DNS servers.
    private func currentSystemDNSServers(for prefs: UserSettings? = nil) -> [String] {
        guard let content = try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8) else { return [] }
        let ownDNS = Set(TunnelNetworkSettings.effectiveDNSServers(for: prefs ?? preferences).map { $0.lowercased() })
        var result: [String] = []
        var seen = Set<String>()
        for rawLine in content.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            let parts = trimmed.split(whereSeparator: \.isWhitespace)
            guard parts.count >= 2, parts[0] == "nameserver" else { continue }
            var ip = String(parts[1])
            if let pct = ip.firstIndex(of: "%") { ip = String(ip[..<pct]) }
            let lowerIP = ip.lowercased()
            if ip.hasPrefix("127.") || ip == "0.0.0.0" || ip == "::1" || ip == "::" { continue }
            if lowerIP.hasPrefix("fe8") || lowerIP.hasPrefix("fe9") || lowerIP.hasPrefix("fea") || lowerIP.hasPrefix("feb") { continue }
            if ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.") || lowerIP.hasPrefix("fd00:198:18:") { continue }
            if ownDNS.contains(lowerIP) { continue }
            guard IPAddressFamily.ipv4.contains(ip) || IPAddressFamily.ipv6.contains(ip) else { continue }
            if seen.insert(lowerIP).inserted { result.append(ip) }
        }
        return result
    }

    private func loadActivePolicy() throws -> ProviderRoutingPolicy {
        guard activePolicyMode == .split else { return .global }
        return try ProviderRoutingPolicy.load(mode: .split, verifyDigest: false)
    }

    private func setActivePolicy(_ newValue: ProviderRoutingPolicy) {
        switch newValue {
        case .global:
            activePolicyMode = .global
            activePolicyRevision = nil
        case .split(let index):
            activePolicyMode = .split
            activePolicyRevision = index.revision
        }
    }
    private var installedSettings: NEPacketTunnelNetworkSettings?
    private var activeRouteMode: RouteCaptureMode = .global
    private var activeIncludedRoutes: Int = 1
    private var activeExcludedRoutes: Int = 0
    private var settingsOutcomeUnknown = false
    private var settingsOutcomeUnknownSince: TimeInterval = 0
    private var settingsTimeoutStreak = 0
    private var lifecycleGeneration: UInt64 = 0
    private var settingsGeneration: UInt64 = 0
    private var isApplyingSettingsOrSwitching = false
    private var pendingFileSwitchRetry = false
    private var pendingNERouteRefresh = false
    private var hasCancelledTunnel = false
    private var hasClearedRapidStartFailures = false
    private static let rapidFailureDefaultsKey = "dsvpn.tunnel.rapidFailureTimestamps"

    private func onDemandBackoffDefaults() -> UserDefaults? {
        UserDefaults(suiteName: AppIdentity.effectiveAppGroup)
    }

    private func recordRapidStartFailure(now: TimeInterval = Date().timeIntervalSince1970) {
        guard let defaults = onDemandBackoffDefaults() else { return }
        var stamps = (defaults.array(forKey: Self.rapidFailureDefaultsKey) as? [Double] ?? [])
            .filter { now - $0 <= 60.0 }
        stamps.append(now)
        if stamps.count > 10 { stamps = Array(stamps.suffix(10)) }
        defaults.set(stamps, forKey: Self.rapidFailureDefaultsKey)
    }

    private func clearRapidStartFailures() {
        onDemandBackoffDefaults()?.removeObject(forKey: Self.rapidFailureDefaultsKey)
    }

    private func computeRapidStartBackoffDelay(now: TimeInterval = Date().timeIntervalSince1970) -> TimeInterval {
        guard let defaults = onDemandBackoffDefaults() else { return 0 }
        let raw = defaults.array(forKey: Self.rapidFailureDefaultsKey) as? [Double] ?? []
        let stamps = raw.filter { now - $0 <= 60.0 }
        if stamps.count != raw.count {
            defaults.set(stamps, forKey: Self.rapidFailureDefaultsKey)
        }
        guard stamps.count >= 3 else { return 0 }
        // Bounded exponential backoff (< 15s) to prevent On-Demand crash loops without hitting iOS launch watchdog.
        return min(12.0, 2.0 * pow(2.0, Double(stamps.count - 3)))
    }

    private func postTunnelAlert(
        key: String,
        title: LocalizedText,
        body: LocalizedText,
        cooldownSeconds: TimeInterval = 90,
        timeoutSeconds: TimeInterval = 1.0,
        completion: (@Sendable () -> Void)? = nil
    ) {
        let latest = try? UserSettings.load()
        let lang = latest?.language ?? preferences.language
        let fallbackNotif = latest?.notificationSettings ?? preferences.notificationSettings
        NotificationCenterService.postTunnelAlertIfEnabled(
            key: key,
            title: title.localized(in: lang),
            body: body.localized(in: lang),
            fallbackSettings: fallbackNotif,
            cooldownSeconds: cooldownSeconds,
            timeoutSeconds: timeoutSeconds,
            completion: completion
        )
    }

    private func cancelTunnelOnce(_ error: Error) {
        guard !hasCancelledTunnel else { return }
        hasCancelledTunnel = true
        let gen = lifecycleGeneration
        if let startedAt = started {
            if Date().timeIntervalSince(startedAt) < 20.0 {
                recordRapidStartFailure()
            }
        } else {
            recordRapidStartFailure()
        }
        postTunnelAlert(
            key: "tunnel_error_stop",
            title: "VPN 隧道异常断开",
            body: LocalizedText(stringLiteral: error.localizedDescription),
            cooldownSeconds: 120,
            timeoutSeconds: 1.0
        ) { [weak self] in
            guard let self else { return }
            self.queue.async {
                guard self.lifecycleGeneration == gen else { return }
                self.cancelTunnelWithError(error)
            }
        }
    }

    private static func describeNWPath(_ path: NetworkExtension.NWPath) -> String {
        var ifList: [String] = []
        var hasV4 = false
        var hasV6 = false
        var ifap: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifap) == 0, let first = ifap {
            defer { freeifaddrs(ifap) }
            var seen = Set<String>()
            var ptr: UnsafeMutablePointer<ifaddrs>? = first
            while let cur = ptr {
                defer { ptr = cur.pointee.ifa_next }
                let flags = cur.pointee.ifa_flags
                let upRunning = (flags & UInt32(IFF_UP)) != 0 && (flags & UInt32(IFF_RUNNING)) != 0
                let isLoopback = (flags & UInt32(IFF_LOOPBACK)) != 0
                guard upRunning, !isLoopback, let cName = cur.pointee.ifa_name else { continue }
                let name = String(cString: cName)
                if name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("awdl") || name.hasPrefix("llw") {
                    continue
                }
                if let sa = cur.pointee.ifa_addr {
                    let family = Int32(sa.pointee.sa_family)
                    if family == AF_INET { hasV4 = true }
                    else if family == AF_INET6 { hasV6 = true }
                    else { continue }
                    if seen.insert(name).inserted {
                        let idx = if_nametoindex(cName)
                        ifList.append("\(name)#\(idx)")
                    }
                }
            }
        }
        let ifText = ifList.isEmpty ? "none" : ifList.joined(separator: ",")
        return "[if=\(ifText) v4=\(hasV4) v6=\(hasV6) exp=\(path.isExpensive) con=\(path.isConstrained)]"
    }

    private static func summarizeAnyTLSMetrics(_ nativeL3: RustV4Tunnel?) -> String {
        guard let raw = nativeL3?.anytlsMetricsJSON(),
              let data = raw.data(using: .utf8),
              let items = try? JSONDecoder().decode([AnyTLSOutboundMetrics].self, from: data),
              !items.isEmpty else { return "" }
        let isIdle: (AnyTLSOutboundMetrics) -> Bool = { item in
            item.activeTLSSessions == 0 && item.activeMuxStreams == 0
                && (item.handshakesTotal ?? 0) == 0 && (item.handshakeFailures ?? 0) == 0
        }
        let prioritized = items.filter { !isIdle($0) } + items.filter { isIdle($0) }
        var seenLabels = Set<String>()
        let filtered = prioritized.filter { item in
            if seenLabels.contains(item.label) && isIdle(item) {
                return false
            }
            seenLabels.insert(item.label)
            return true
        }
        let desc = filtered.prefix(3).map { item in
            let hs = item.lastHandshakeMs.map { "\($0)ms" } ?? "-"
            let ok = item.handshakesTotal ?? 0
            let fail = item.handshakeFailures ?? 0
            return "\(item.label)(tls=\(item.activeTLSSessions),mux=\(item.activeMuxStreams),hs=\(hs)[\(ok)/\(fail)],brk=\(item.breakerState),uot=\(item.uotDowngradeState))"
        }.joined(separator: ";")
        return " anytls=[\(desc)]"
    }

    private static func processMemoryFootprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size) / 4
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? info.phys_footprint : 0
    }

    deinit {
        if let token = controlObserverToken {
            token.takeUnretainedValue().invalidate()
            controlObserverToken = nil
            controlObserverRegistered = false
            DispatchQueue.main.async {
                CFNotificationCenterRemoveObserver(
                    CFNotificationCenterGetDarwinNotifyCenter(),
                    token.toOpaque(),
                    nil,
                    nil
                )
                token.release()
            }
        }
        memoryPressureSource?.cancel()
        memoryPressureSource = nil
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async { [self] in
            signal(SIGPIPE, SIG_IGN)
            if let earlyConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration {
                let candidateGroup = earlyConfig["appGroup"] as? String
                AppIdentity.adoptProviderAppGroup(candidateGroup)
                if AppIdentity.appGroupMismatchDetected {
                    Diagnostics.record("WARNING: App Group mismatch — host group '\(candidateGroup ?? "")' unavailable in extension; falling back to '\(AppIdentity.effectiveAppGroup)'", process: "tunnel")
                }
            }
            let backoffDelay = computeRapidStartBackoffDelay()
            if backoffDelay > 0 {
                let backoffGen = self.lifecycleGeneration
                Diagnostics.record("On-Demand rapid-failure backoff sleeping \(String(format: "%.1f", backoffDelay))s", process: "tunnel")
                queue.asyncAfter(deadline: .now() + backoffDelay) { [weak self] in
                    guard let self, self.lifecycleGeneration == backoffGen else {
                        completionHandler(WARPError.message("隧道已停止。"))
                        return
                    }
                    self.performStartTunnelLocked(completionHandler: completionHandler)
                }
                return
            }
            performStartTunnelLocked(completionHandler: completionHandler)
        }
    }

    private func performStartTunnelLocked(completionHandler: @escaping (Error?) -> Void) {
            do {
                hasCancelledTunnel = false
                Diagnostics.rotatePreservingTail("tunnel", maxLines: 200)
                guard let config = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration else {
                    throw WARPError.message("缺少节点配置。")
                }
                if (config["primaryKind"] as? String) == "glados" {
                    try startGLaDOSTunnelLocked(config: config, completionHandler: completionHandler)
                    return
                }
                guard let endpoint = WARPEndpoint.fromProviderConfiguration(config),
                      let family = IPAddressFamily(rawValue: config["family"] as? String ?? "ipv4") else {
                    throw WARPError.message("缺少节点配置。")
                }
                let kind = endpoint.kind
                var preferences = UserSettings(); preferences.addressFamily = family; preferences.tunnelProtocol = kind
                if let data = config["settings"] as? Data { preferences = try JSONDecoder().decode(UserSettings.self, from: data).validated() }
                guard preferences.addressFamily == family, endpoint.matches(preferences) else { throw WARPError.message("隧道设置与节点不匹配。") }
                let settingsStamp = SplitRuleLogStore.shared.settingsModDate()
                let indexStamp = SplitRuleLogStore.shared.compiledModDate()
                settingsOutcomeUnknown = false
        settingsTimeoutStreak = 0
        lifecycleGeneration &+= 1
        let startGen = lifecycleGeneration
        settingsGeneration &+= 1
        isApplyingSettingsOrSwitching = false
        isResolvingExternalRouting = false
        isEngineSleeping = false
        pendingFileSwitchRetry = false
        pendingNERouteRefresh = false
        clearPendingControlEnvelopes(reason: "superseded")
                let latest = try UserSettings.load()
                preferences.routing = latest.routing
                preferences.mtu = latest.mtu
                preferences.privacyMode = latest.privacyMode
                preferences.customDNS = latest.customDNS
                preferences.customDNSEntries = latest.customDNSEntries
                preferences.customDirectDNS = latest.customDirectDNS
                preferences.directDNSPort53Escape = latest.directDNSPort53Escape
                preferences.selectedDNSID = latest.selectedDNSID
                preferences.doNotSetDNS = latest.doNotSetDNS
                preferences.anytlsQUICPolicy = latest.anytlsQUICPolicy
                preferences.awgI1Preset = latest.awgI1Preset
                preferences.autoFailover = latest.autoFailover
                preferences.onDemandEnabled = latest.onDemandEnabled
                preferences.trafficStatsEnabled = latest.trafficStatsEnabled
                preferences.trafficDisplayPeriod = latest.trafficDisplayPeriod
                preferences.trafficBillingDay = latest.trafficBillingDay
                preferences.trafficSplitNetworkType = latest.trafficSplitNetworkType
                preferences.language = latest.language
                preferences.notificationSettings = latest.notificationSettings
                self.preferences = preferences
                self.activeGLaDOSNode = nil
                guard let account = try KeychainAccountStore.forSettings(preferences).load(kind), account.isRegistered,
                      let cache = try NodeCacheStore().load(for: preferences), cache.canExport(for: account, family: family),
                      cache.results.contains(where: { $0.endpoint == endpoint }) else {
                    throw WARPError.message("注册身份或节点缓存无效，请打开应用自动更新。")
                }
                selected = endpoint
                let buildNum = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") ?? "?"
                Diagnostics.record("start build=\(buildNum) endpoint=\(endpoint.id) engine=rust-v4", process: "tunnel")

                let isCellularStart = self.defaultPath?.isExpensive ?? false
                let mtu = effectiveTunnelMTU(for: preferences, family: family, isCellular: isCellularStart)
                let policy = try autoreleasepool { try ProviderRoutingPolicy.load(mode: preferences.routing.mode, verifyDigest: false) }
                let startPreferences = preferences
                TunnelNetworkSettings.prewarmStartupDNSCacheAsync(preferences: startPreferences, timeout: 2.0, callbackQueue: queue) { [weak self] in
                    guard let self else {
                        completionHandler(WARPError.message("隧道已释放。"))
                        return
                    }
                    guard self.lifecycleGeneration == startGen else {
                        completionHandler(WARPError.message("隧道已停止。"))
                        return
                    }
                    do {
                        let routePlan = try autoreleasepool {
                            try TunnelNetworkSettings.makeNativeL3Plan(endpoint: endpoint, account: account, mtu: mtu,
                                preferences: startPreferences, policy: policy, systemDNS: self.currentSystemDNSServers(for: startPreferences), useL4FakeIP: true)
                        }
                        let settings = routePlan.settings
                        self.applyNetworkSettings(settings) { [weak self] result in
                            guard let self else {
                                completionHandler(WARPError.message("隧道已释放。"))
                                return
                            }
                            guard self.lifecycleGeneration == startGen else {
                                completionHandler(WARPError.message("隧道已停止。"))
                                return
                            }
                            switch result {
                            case .failure(let error):
                                self.recordRapidStartFailure()
                                self.cleanup()
                                Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                                completionHandler(error)
                            case .success:
                                self.finishStartTunnelLocked(
                                    config: config,
                                    endpoint: endpoint,
                                    preferences: startPreferences,
                                    account: account,
                                    cache: cache,
                                    mtu: mtu,
                                    policy: policy,
                                    routePlan: routePlan,
                                    indexStamp: indexStamp,
                                    settingsStamp: settingsStamp,
                                    completionHandler: completionHandler
                                )
                            }
                        }
                    } catch {
                        self.recordRapidStartFailure()
                        self.cleanup()
                        Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                        completionHandler(error)
                    }
                }
            } catch {
                recordRapidStartFailure()
                cleanup()
                Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                completionHandler(error)
            }
    }

    private func startGLaDOSTunnelLocked(
        config: [String: Any],
        completionHandler: @escaping (Error?) -> Void
    ) throws {
        var preferences = UserSettings()
        if let data = config["settings"] as? Data {
            preferences = try JSONDecoder().decode(UserSettings.self, from: data).validated()
        }
        let settingsStamp = SplitRuleLogStore.shared.settingsModDate()
        let indexStamp = SplitRuleLogStore.shared.compiledModDate()
        settingsOutcomeUnknown = false
        settingsTimeoutStreak = 0
        lifecycleGeneration &+= 1
        let startGen = lifecycleGeneration
        settingsGeneration &+= 1
        isApplyingSettingsOrSwitching = false
        isResolvingExternalRouting = false
        isEngineSleeping = false
        pendingFileSwitchRetry = false
        pendingNERouteRefresh = false
        clearPendingControlEnvelopes(reason: "superseded")
        let latest = try UserSettings.load()
        preferences.routing = latest.routing
        preferences.mtu = latest.mtu
        preferences.privacyMode = latest.privacyMode
        preferences.customDNS = latest.customDNS
        preferences.customDNSEntries = latest.customDNSEntries
        preferences.customDirectDNS = latest.customDirectDNS
        preferences.directDNSPort53Escape = latest.directDNSPort53Escape
        preferences.selectedDNSID = latest.selectedDNSID
        preferences.doNotSetDNS = latest.doNotSetDNS
        preferences.anytlsQUICPolicy = latest.anytlsQUICPolicy
        preferences.autoFailover = latest.autoFailover
        preferences.onDemandEnabled = latest.onDemandEnabled
        preferences.trafficStatsEnabled = latest.trafficStatsEnabled
        preferences.trafficDisplayPeriod = latest.trafficDisplayPeriod
        preferences.trafficBillingDay = latest.trafficBillingDay
        preferences.trafficSplitNetworkType = latest.trafficSplitNetworkType
        preferences.language = latest.language
        preferences.notificationSettings = latest.notificationSettings
        self.preferences = preferences

        let gladosNode: AnyTLSNode
        if let nodeData = config["gladosNode"] as? Data,
           let decoded = try? JSONDecoder().decode(AnyTLSNode.self, from: nodeData) {
            gladosNode = decoded
        } else if let targetID = preferences.selectedGLaDOSNodeID,
                  let found = GLaDOSSubscriptionStore().allNodes().first(where: { $0.id == targetID }) {
            gladosNode = found
        } else if let first = GLaDOSSubscriptionStore().allNodes().first {
            gladosNode = first
        } else {
            throw WARPError.message("未找到可用的 GLaDOS AnyTLS 节点，请先导入订阅。")
        }

        selected = nil
        activeAccount = nil
        activeGLaDOSNode = gladosNode
        let buildNum = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") ?? "?"
        Diagnostics.record("start build=\(buildNum) endpoint=glados:\(gladosNode.tag) engine=rust-v4-anytls", process: "tunnel")

        let isCellularStart = self.defaultPath?.isExpensive ?? false
        let mtu = effectiveTunnelMTU(for: preferences, isCellular: isCellularStart)
        let policy = try autoreleasepool { try ProviderRoutingPolicy.load(mode: preferences.routing.mode, verifyDigest: false) }
        let startPreferences = preferences
        TunnelNetworkSettings.prewarmStartupDNSCacheAsync(preferences: startPreferences, extraHosts: [gladosNode.server], timeout: 2.0, callbackQueue: queue) { [weak self] in
            guard let self else {
                completionHandler(WARPError.message("隧道已释放。"))
                return
            }
            guard self.lifecycleGeneration == startGen else {
                completionHandler(WARPError.message("隧道已停止。"))
                return
            }
            TunnelNetworkSettings.resolveServerIPsAsync(gladosNode.server, timeout: 2.5, callbackQueue: self.queue) { [weak self] resolvedIPs in
            guard let self else {
                completionHandler(WARPError.message("隧道已释放。"))
                return
            }
            guard self.lifecycleGeneration == startGen else {
                completionHandler(WARPError.message("隧道已停止。"))
                return
            }
            do {
                let routePlan = try autoreleasepool {
                    try TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
                        node: gladosNode, mtu: mtu, preferences: startPreferences, policy: policy, systemDNS: self.currentSystemDNSServers(for: startPreferences),
                        resolvedServerIPs: resolvedIPs, useL4FakeIP: true
                    )
                }
                self.applyNetworkSettings(routePlan.settings) { [weak self] result in
                    guard let self else {
                        completionHandler(WARPError.message("隧道已释放。"))
                        return
                    }
                    guard self.lifecycleGeneration == startGen else {
                        completionHandler(WARPError.message("隧道已停止。"))
                        return
                    }
                    switch result {
                    case .failure(let error):
                        self.recordRapidStartFailure()
                        self.cleanup()
                        Diagnostics.record("start glados failed: \(error.localizedDescription)", process: "tunnel")
                        completionHandler(error)
                    case .success:
                        self.finishStartGLaDOSTunnelLocked(
                            node: gladosNode,
                            resolvedIPs: resolvedIPs,
                            preferences: startPreferences,
                            mtu: mtu,
                            policy: policy,
                            routePlan: routePlan,
                            indexStamp: indexStamp,
                            settingsStamp: settingsStamp,
                            completionHandler: completionHandler
                        )
                    }
                }
            } catch {
                self.recordRapidStartFailure()
                self.cleanup()
                Diagnostics.record("start glados failed: \(error.localizedDescription)", process: "tunnel")
                completionHandler(error)
            }
        }
        }
    }

    private func finishStartGLaDOSTunnelLocked(
        node: AnyTLSNode,
        resolvedIPs: [String],
        preferences: UserSettings,
        mtu: Int,
        policy: ProviderRoutingPolicy,
        routePlan: TunnelRoutePlan,
        indexStamp: Date?,
        settingsStamp: Date?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        do {
            installedSettings = routePlan.settings
            activeRouteMode = routePlan.mode
            activeIncludedRoutes = routePlan.includedCount
            activeExcludedRoutes = routePlan.excludedCount
            activeAccount = nil
            activeGLaDOSNode = node
            setActivePolicy(policy)
            appliedMTU = mtu
            tunOpenCount += 1

            lastFlushedSessionRx = 0
            lastFlushedSessionTx = 0
            cachedTrafficStats = TrafficStatsStore.shared.load()
            hasUnpersistedTrafficBytes = false
            pendingPersistWifiRx = 0; pendingPersistWifiTx = 0; pendingPersistCellRx = 0; pendingPersistCellTx = 0
            lastTrafficResetToken = TrafficStatsStore.shared.readResetToken()
            lastTrafficResetTokenModDate = TrafficStatsStore.shared.resetTokenModDate()
            lastTrafficFlushUptime = 0
            lastFlushedLogVersion = 0
            lastLogFlushUptime = 0
            TunnelSwitchCommandStore.shared.clearAll()
            lastClearToken = SplitRuleLogStore.shared.readClearToken()
            lastClearTokenModDate = SplitRuleLogStore.shared.clearTokenModDate()
            lastCompiledModDate = indexStamp
            lastSettingsModDate = settingsStamp
            isSleeping = false
            watchdogLastTxPackets = 0
            watchdogLastRxPackets = 0
            watchdogLastTxBytes = 0
            watchdogLastRxBytes = 0
            watchdogLastUdpIOErrors = 0
            watchdogLastWgHandshakeFailures = 0
            watchdogLastProxyErrors = 0
            watchdogStallSinceUptime = nil
            watchdogLastTxActivityUptime = 0
            watchdogPostWakeGraceUptime = nil
            watchdogLastFailoverUptime = 0
            watchdogStage1RebuiltForStall = false
            watchdogStage1HistoryEndpointID = ""
            watchdogStage1RebuildUptimes.removeAll(keepingCapacity: false)
            watchdogFailedEndpoints.reset(); degradationTracker.reset(); watchdogConsecutiveZeroRxFailovers = 0; watchdogLastZeroRxFailoverBootTime = 0
            lastTelemetrySaveUptime = 0
            lastTelemetrySavedHadProxyRx = false

            let engine = RustV4Tunnel(provider: self)
            let anytlsHandlerGen = self.lifecycleGeneration
            engine.setPhysicalInterfaceChangeHandler { [weak self] isExpensive in
                self?.handlePhysicalTierChange(isExpensive: isExpensive, generation: anytlsHandlerGen)
            }
            engine.setPhysicalPathSatisfiedHandler { [weak self] _ in
                self?.handlePhysicalPathSatisfiedWhileSuspended(generation: anytlsHandlerGen)
            }
            engine.configureMTU(mtu)
            engine.configurePrivacy(preferences: preferences)
            engine.installPolicy(policy, preferences: preferences)
            try engine.start(anyTLSNode: node, resolvedIPs: resolvedIPs)
            nativeL3 = engine
            startTrafficFlushTimer()
            startMaintenanceTimer()
            startSwitchDirectoryWatcher()
            startControlChannelObserver()
            startMemoryPressureMonitor()
            isNetworkSuspended = !self.livePhysicalNetworkState().satisfied
            if isNetworkSuspended {
                self.isEngineSleeping = true
                engine.enterSleep()
                Diagnostics.record("started offline -> silent suspend (anytls)", process: "tunnel")
            }
            lastPathStatus = self.defaultPath?.status ?? .unsatisfied
            lastPathExpensive = self.defaultPath?.isExpensive
            defaultPathObs?.invalidate()
            let obsGen = self.lifecycleGeneration
            defaultPathObs = self.observe(\.defaultPath, options: [.new]) { [weak self] provider, _ in
                guard let self else { return }
                let path = provider.defaultPath
                let pathStatus: NWPathStatus = path?.status ?? .unsatisfied
                self.queue.async {
                    guard self.lifecycleGeneration == obsGen else { return }
                    let prevStatus = self.lastPathStatus
                    let prevExpensive = self.lastPathExpensive
                    self.lastPathStatus = pathStatus
                    guard let path, pathStatus == .satisfied else {
                        self.pathDebounceItem?.cancel()
                        self.pathDebounceItem = nil
                        self.watchdogStallSinceUptime = nil
                        self.watchdogLastTxActivityUptime = 0
                        guard !self.isNetworkSuspended else { return }
                        self.unsatisfiedDebounceItem?.cancel()
                        let delayMs = self.isApplyingSettingsOrSwitching ? 1_500 : 600
                        let suspendWork = DispatchWorkItem { [weak self] in
                            guard let self, self.lifecycleGeneration == obsGen, !self.isSleeping, !self.isNetworkSuspended else { return }
                            guard !self.livePhysicalNetworkState().satisfied else { return }
                            self.isNetworkSuspended = true
                            self.isEngineSleeping = true
                            self.nativeL3?.enterSleep()
                            Diagnostics.record("network unsatisfied -> silent suspend (anytls)", process: "tunnel")
                        }
                        self.unsatisfiedDebounceItem = suspendWork
                        self.queue.asyncAfter(deadline: .now() + .milliseconds(delayMs), execute: suspendWork)
                        return
                    }
                    self.unsatisfiedDebounceItem?.cancel()
                    self.unsatisfiedDebounceItem = nil
                    if self.lastPathExpensive == nil {
                        self.lastPathExpensive = path.isExpensive
                    }
                    let wasSuspended = self.isNetworkSuspended
                    let recoveredFromOffline = wasSuspended || (!self.isApplyingSettingsOrSwitching && prevStatus != .invalid && prevStatus != .satisfied)
                    let interfaceTypeChanged = prevExpensive != nil && prevExpensive != path.isExpensive
                    // Do NOT tear down a live 5G/Wi-Fi tunnel on minor same-type NWPath KVO jitter (e.g. 5G tower
                    // handover or setTunnelNetworkSettings echo); genuine Wi-Fi <-> 5G switches always trigger (800ms debounce).
                    if !self.isSleeping, (recoveredFromOffline || interfaceTypeChanged) {
                        let reason = recoveredFromOffline ? "pathRecovered" : "interfaceSwitch"
                        let debounceMs = recoveredFromOffline ? 1500 : 800
                        self.pathDebounceItem?.cancel()
                        let work = DispatchWorkItem { [weak self] in
                            guard let self, self.lifecycleGeneration == obsGen, !self.isSleeping else { return }
                            let curPhys = self.livePhysicalNetworkState()
                            guard curPhys.satisfied else { return }
                            let netDesc = self.defaultPath.map { Self.describeNWPath($0) } ?? "phys(exp=\(curPhys.isExpensive))"
                            let wasSuspended = self.isNetworkSuspended
                            self.externalRoutingFailCount = 0
                            self.externalRoutingNextRetryUptime = 0
                            if wasSuspended {
                                self.isNetworkSuspended = false
                                Diagnostics.record("network satisfied -> resumed (anytls) net=\(netDesc)", process: "tunnel")
                            }
                            if self.trafficFlushTimer == nil {
                                self.startTrafficFlushTimer()
                            }
                            if self.maintenanceIntervalMs > 2_000 {
                                self.startMaintenanceTimer(intervalMs: 2_000)
                            }
                            let performWakeReconnect: () -> Void = { [weak self] in
                                guard let self, self.lifecycleGeneration == obsGen, !self.isSleeping, !self.isNetworkSuspended else { return }
                                let livePhys = self.livePhysicalNetworkState()
                                guard livePhys.satisfied else { return }
                                if wasSuspended || self.isEngineSleeping {
                                    self.isEngineSleeping = false
                                    self.nativeL3?.exitSleepAndWake(reason: reason, isExpensive: livePhys.isExpensive)
                                } else {
                                    self.nativeL3?.reconnectForWake(reason: reason, isExpensive: livePhys.isExpensive)
                                }
                                self.nativeL3?.configurePrivacy(preferences: self.preferences)
                                self.watchdogPostWakeGraceUptime = ProcessInfo.processInfo.systemUptime
                                self.degradationTracker.recordHandoverOrWake(bootNow: Self.monotonicBootSeconds())
                                if let h = self.nativeL3?.healthSnapshot() {
                                    let now = ProcessInfo.processInfo.systemUptime
                                    if self.watchdogStallSinceUptime == nil || h.proxyRxPackets > self.watchdogLastRxPackets || h.proxyRxBytes > self.watchdogLastRxBytes {
                                        self.watchdogLastTxPackets = h.proxyTxPackets
                                        self.watchdogLastRxPackets = h.proxyRxPackets
                                        self.watchdogLastTxBytes = h.proxyTxBytes
                                        self.watchdogLastRxBytes = h.proxyRxBytes
                                        self.watchdogLastUdpIOErrors = h.udpIOErrors
                                        self.watchdogLastWgHandshakeFailures = h.wgHandshakeFailures
                                        self.watchdogLastProxyErrors = h.proxyErrors
                                        self.watchdogStallSinceUptime = nil
                                        self.watchdogLastTxActivityUptime = 0
                                        self.watchdogStage1RebuiltForStall = false
                                    } else if let existingStall = self.watchdogStallSinceUptime {
                                        // Preserve ongoing stall across rapid NWPath handovers with a 2s post-switch grace window
                                        // so the blackhole watchdog triggers instead of resetting forever.
                                        self.watchdogStallSinceUptime = max(existingStall, now - 2.0)
                                    }
                                }
                            }
                            self.lastPathExpensive = curPhys.isExpensive
                            let desiredMTU = self.effectiveTunnelMTU(for: self.preferences, isCellular: curPhys.isExpensive)
                            let isKernelBypassSplit: Bool
                            if case .kernelBypass = self.activeRouteMode { isKernelBypassSplit = true } else { isKernelBypassSplit = false }
                            let needsSettingsRefresh = (recoveredFromOffline && !isKernelBypassSplit) || self.installedSettings == nil || self.appliedMTU != desiredMTU || (self.preferences.doNotSetDNS && self.activeRouteMode == .global)
                            // In kernel-bypass split mode, skip setTunnelNetworkSettings on pure interfaceSwitch when MTU is unchanged
                            // so iOS does not tear down utun routes & mDNSResponder on transient NWPath KVO jitter.
                            if recoveredFromOffline || reason == "interfaceSwitch" {
                                TunnelNetworkSettings.invalidateDNSCache()
                            }
                            if needsSettingsRefresh, !self.isSettingsOutcomeBlocked(), !self.isApplyingSettingsOrSwitching, self.activeGLaDOSNode != nil, self.nativeL3 != nil {
                                let gen = self.lifecycleGeneration
                                self.refreshInstalledNERoutesIfIdle { [weak self] in
                                    guard let self, self.lifecycleGeneration == gen else { return }
                                    Diagnostics.record("AnyTLS network settings refresh completed on \(reason) (mtu=\(self.appliedMTU ?? desiredMTU), pending=\(self.pendingNERouteRefresh)) net=\(netDesc)", process: "tunnel")
                                    self.queue.asyncAfter(deadline: .now() + .milliseconds(250)) {
                                        performWakeReconnect()
                                    }
                                }
                            } else {
                                if needsSettingsRefresh {
                                    self.pendingNERouteRefresh = true
                                }
                                if !wasSuspended {
                                    Diagnostics.record("AnyTLS path switched (\(reason)) net=\(netDesc)", process: "tunnel")
                                }
                                performWakeReconnect()
                            }
                        }
                        self.pathDebounceItem = work
                        self.queue.asyncAfter(deadline: .now() + .milliseconds(debounceMs), execute: work)
                    } else if path.isExpensive == self.lastPathExpensive {
                        self.pathDebounceItem?.cancel()
                        self.pathDebounceItem = nil
                    }
                }
            }
            started = Date()
            let placeholderEP = WARPEndpoint.placeholder(for: preferences)
            var state = ActiveTunnelState(
                sessionID: (protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerConfiguration?["sessionID"].flatMap { ($0 as? String).flatMap(UUID.init(uuidString:)) } ?? UUID(),
                startedAt: started ?? Date(),
                endpoint: placeholderEP,
                settings: preferences,
                automatic: false
            )
            state.tunOpenCount = tunOpenCount
            state.routingRevision = policy.revision
            state.gladosNodeID = node.id
            state.gladosNodeName = node.localizedDisplayName
            state.gladosServer = node.server
            state.gladosPort = node.port
            state.target = .glados(nodeID: node.id, nodeName: node.localizedDisplayName, server: node.server, port: node.port)
            try? runtimeStore.save(state)
            runtimeState = state
            runningCache = nil
            let rssMB = Self.processMemoryFootprint() / 1_048_576
            Diagnostics.record("tunnel started core=Rust-lwIP-V4-AnyTLS mtu=\(mtu) node=\(node.tag) routing=\(preferences.routing.mode.rawValue) route=\(routePlan.mode.summary) included=\(routePlan.includedCount) excluded=\(routePlan.excludedCount) rss=\(rssMB)MiB", process: "tunnel")
            completionHandler(nil)
            let activeNodeID = node.id
            DispatchQueue.global(qos: .utility).async {
                let store = GLaDOSSubscriptionStore()
                let sameGroup = store.resolvedGroups()
                    .first(where: { $0.nodes.contains(where: { $0.id == activeNodeID }) })?.nodes ?? []
                var seenHosts = Set<String>()
                var backupHosts: [String] = []
                for candidate in sameGroup where candidate.id != activeNodeID {
                    let host = candidate.server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if !host.isEmpty, seenHosts.insert(host).inserted {
                        backupHosts.append(candidate.server)
                        if backupHosts.count >= 3 { break }
                    }
                }
                for host in backupHosts {
                    TunnelNetworkSettings.resolveServerIPsAsync(
                        host,
                        timeout: 2.0,
                        forceRefresh: false,
                        callbackQueue: DispatchQueue.global(qos: .utility)
                    ) { _ in }
                }
            }
        } catch {
            recordRapidStartFailure()
            cleanup()
            Diagnostics.record("start glados failed: \(error.localizedDescription)", process: "tunnel")
            completionHandler(error)
        }
    }

    private func finishStartTunnelLocked(
        config: [String: Any],
        endpoint: WARPEndpoint,
        preferences: UserSettings,
        account: WARPAccount,
        cache: NodeCache,
        mtu: Int,
        policy: ProviderRoutingPolicy,
        routePlan: TunnelRoutePlan,
        indexStamp: Date?,
        settingsStamp: Date?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        do {
                installedSettings = routePlan.settings
                activeRouteMode = routePlan.mode
                activeIncludedRoutes = routePlan.includedCount
                activeExcludedRoutes = routePlan.excludedCount
                activeAccount = account
                setActivePolicy(policy)
                appliedMTU = mtu
                tunOpenCount += 1

                lastFlushedSessionRx = 0
                lastFlushedSessionTx = 0
                cachedTrafficStats = TrafficStatsStore.shared.load()
                hasUnpersistedTrafficBytes = false
                pendingPersistWifiRx = 0; pendingPersistWifiTx = 0; pendingPersistCellRx = 0; pendingPersistCellTx = 0
                lastTrafficResetToken = TrafficStatsStore.shared.readResetToken()
                lastTrafficResetTokenModDate = TrafficStatsStore.shared.resetTokenModDate()
                lastTrafficFlushUptime = 0
                lastFlushedLogVersion = 0
                lastLogFlushUptime = 0
                TunnelSwitchCommandStore.shared.clearAll()
                lastClearToken = SplitRuleLogStore.shared.readClearToken()
                lastClearTokenModDate = SplitRuleLogStore.shared.clearTokenModDate()
                lastCompiledModDate = indexStamp
                lastSettingsModDate = settingsStamp
                isSleeping = false
                watchdogLastTxPackets = 0
                watchdogLastRxPackets = 0
                watchdogLastTxBytes = 0
                watchdogLastRxBytes = 0
                watchdogLastUdpIOErrors = 0
            watchdogLastWgHandshakeFailures = 0
            watchdogLastProxyErrors = 0
                watchdogStallSinceUptime = nil
                watchdogLastTxActivityUptime = 0
                watchdogPostWakeGraceUptime = nil
                watchdogLastFailoverUptime = 0
                watchdogStage1RebuiltForStall = false
                watchdogStage1HistoryEndpointID = ""
                watchdogStage1RebuildUptimes.removeAll(keepingCapacity: false)
                watchdogFailedEndpoints.reset(); degradationTracker.reset(); watchdogConsecutiveZeroRxFailovers = 0; watchdogLastZeroRxFailoverBootTime = 0
                lastTelemetrySaveUptime = 0
                lastTelemetrySavedHadProxyRx = false
                if let initialFailed = config["failedEndpointIDs"] as? [String], !initialFailed.isEmpty {
                    watchdogFailedEndpoints.markFailed(initialFailed, now: Self.monotonicBootSeconds(), excluding: endpoint.id)
                }
                let engine = RustV4Tunnel(provider: self)
                let warpHandlerGen = self.lifecycleGeneration
                engine.setPhysicalInterfaceChangeHandler { [weak self] isExpensive in
                    self?.handlePhysicalTierChange(isExpensive: isExpensive, generation: warpHandlerGen)
                }
                engine.setPhysicalPathSatisfiedHandler { [weak self] _ in
                    self?.handlePhysicalPathSatisfiedWhileSuspended(generation: warpHandlerGen)
                }
                engine.configureMTU(mtu)
                engine.configurePrivacy(preferences: preferences)
                engine.installPolicy(policy, preferences: preferences)
                try engine.start(endpoint: endpoint, account: account)
                nativeL3 = engine
                startTrafficFlushTimer()
                startMaintenanceTimer()
                startSwitchDirectoryWatcher()
                startControlChannelObserver()
                startMemoryPressureMonitor()
                isNetworkSuspended = !self.livePhysicalNetworkState().satisfied
                if isNetworkSuspended {
                    self.isEngineSleeping = true
                    engine.enterSleep()
                    Diagnostics.record("started offline -> silent suspend (warp)", process: "tunnel")
                }
                lastPathStatus = self.defaultPath?.status ?? .unsatisfied
                lastPathExpensive = self.defaultPath?.isExpensive
                defaultPathObs?.invalidate()
                let obsGen = self.lifecycleGeneration
                defaultPathObs = self.observe(\.defaultPath, options: [.new]) { [weak self] provider, _ in
                    guard let self else { return }
                    let path = provider.defaultPath
                    let pathStatus: NWPathStatus = path?.status ?? .unsatisfied
                    self.queue.async {
                        guard self.lifecycleGeneration == obsGen else { return }
                        let prevStatus = self.lastPathStatus
                        let prevExpensive = self.lastPathExpensive
                        self.lastPathStatus = pathStatus
                        guard let path, pathStatus == .satisfied else {
                            self.pathDebounceItem?.cancel()
                            self.pathDebounceItem = nil
                            self.watchdogStallSinceUptime = nil
                            self.watchdogLastTxActivityUptime = 0
                            guard !self.isNetworkSuspended else { return }
                            self.unsatisfiedDebounceItem?.cancel()
                            let delayMs = self.isApplyingSettingsOrSwitching ? 1_500 : 600
                            let suspendWork = DispatchWorkItem { [weak self] in
                                guard let self, self.lifecycleGeneration == obsGen, !self.isSleeping, !self.isNetworkSuspended else { return }
                                guard !self.livePhysicalNetworkState().satisfied else { return }
                                self.isNetworkSuspended = true
                                self.isEngineSleeping = true
                                self.nativeL3?.enterSleep()
                                Diagnostics.record("network unsatisfied -> silent suspend (warp)", process: "tunnel")
                            }
                            self.unsatisfiedDebounceItem = suspendWork
                            self.queue.asyncAfter(deadline: .now() + .milliseconds(delayMs), execute: suspendWork)
                            return
                        }
                        self.unsatisfiedDebounceItem?.cancel()
                        self.unsatisfiedDebounceItem = nil
                        if self.lastPathExpensive == nil {
                            self.lastPathExpensive = path.isExpensive
                        }
                        let wasSuspended = self.isNetworkSuspended
                        let recoveredFromOffline = wasSuspended || (!self.isApplyingSettingsOrSwitching && prevStatus != .invalid && prevStatus != .satisfied)
                        let interfaceTypeChanged = prevExpensive != nil && prevExpensive != path.isExpensive
                        // Do NOT tear down a live 5G/Wi-Fi tunnel on minor same-type NWPath KVO jitter (e.g. 5G tower
                        // handover or setTunnelNetworkSettings echo); genuine Wi-Fi <-> 5G switches always trigger (800ms debounce).
                        if !self.isSleeping, (recoveredFromOffline || interfaceTypeChanged) {
                            let reason = recoveredFromOffline ? "pathRecovered" : "interfaceSwitch"
                            let debounceMs = recoveredFromOffline ? 1500 : 800
                            self.pathDebounceItem?.cancel()
                            let work = DispatchWorkItem { [weak self] in
                                guard let self, self.lifecycleGeneration == obsGen, !self.isSleeping else { return }
                                let curPhys = self.livePhysicalNetworkState()
                                guard curPhys.satisfied else { return }
                                let netDesc = self.defaultPath.map { Self.describeNWPath($0) } ?? "phys(exp=\(curPhys.isExpensive))"
                                let wasSuspended = self.isNetworkSuspended
                                if wasSuspended {
                                    self.isNetworkSuspended = false
                                    Diagnostics.record("network satisfied -> resumed (warp) net=\(netDesc)", process: "tunnel")
                                }
                                if self.trafficFlushTimer == nil {
                                    self.startTrafficFlushTimer()
                                }
                                if self.maintenanceIntervalMs > 2_000 {
                                    self.startMaintenanceTimer(intervalMs: 2_000)
                                }
                                let performWakeReconnect: () -> Void = { [weak self] in
                                    guard let self, self.lifecycleGeneration == obsGen, !self.isSleeping, !self.isNetworkSuspended else { return }
                                    let livePhys = self.livePhysicalNetworkState()
                                    guard livePhys.satisfied else { return }
                                    if wasSuspended || self.isEngineSleeping {
                                        self.isEngineSleeping = false
                                        self.nativeL3?.exitSleepAndWake(reason: reason, isExpensive: livePhys.isExpensive)
                                    } else {
                                        self.nativeL3?.reconnectForWake(reason: reason, isExpensive: livePhys.isExpensive)
                                    }
                                    self.nativeL3?.configurePrivacy(preferences: self.preferences)
                                    self.watchdogPostWakeGraceUptime = ProcessInfo.processInfo.systemUptime
                                    self.degradationTracker.recordHandoverOrWake(bootNow: Self.monotonicBootSeconds())
                                    if let h = self.nativeL3?.healthSnapshot() {
                                        let now = ProcessInfo.processInfo.systemUptime
                                        if self.watchdogStallSinceUptime == nil || h.proxyRxPackets > self.watchdogLastRxPackets || h.proxyRxBytes > self.watchdogLastRxBytes {
                                            self.watchdogLastTxPackets = h.proxyTxPackets
                                            self.watchdogLastRxPackets = h.proxyRxPackets
                                            self.watchdogLastTxBytes = h.proxyTxBytes
                                            self.watchdogLastRxBytes = h.proxyRxBytes
                                            self.watchdogLastUdpIOErrors = h.udpIOErrors
                                        self.watchdogLastWgHandshakeFailures = h.wgHandshakeFailures
                                        self.watchdogLastProxyErrors = h.proxyErrors
                                            self.watchdogStallSinceUptime = nil
                                            self.watchdogLastTxActivityUptime = 0
                                            self.watchdogStage1RebuiltForStall = false
                                        } else if let existingStall = self.watchdogStallSinceUptime {
                                            self.watchdogStallSinceUptime = max(existingStall, now - 2.0)
                                        }
                                    }
                                }
                                self.lastPathExpensive = curPhys.isExpensive
                                let desiredMTU = self.effectiveTunnelMTU(for: self.preferences, isCellular: curPhys.isExpensive)
                                let isKernelBypassSplit: Bool
                                if case .kernelBypass = self.activeRouteMode { isKernelBypassSplit = true } else { isKernelBypassSplit = false }
                                let needsSettingsRefresh = (recoveredFromOffline && !isKernelBypassSplit) || self.installedSettings == nil || self.appliedMTU != desiredMTU || (self.preferences.doNotSetDNS && self.activeRouteMode == .global)
                                // In kernel-bypass split mode, skip setTunnelNetworkSettings on pure interfaceSwitch when MTU is unchanged
                                // so iOS does not tear down utun routes & mDNSResponder on transient NWPath KVO jitter.
                                if recoveredFromOffline || reason == "interfaceSwitch" {
                                    TunnelNetworkSettings.invalidateDNSCache()
                                }
                                if needsSettingsRefresh, !self.isSettingsOutcomeBlocked(), !self.isApplyingSettingsOrSwitching, let state = self.runtimeState, let account = self.activeAccount, let engine = self.nativeL3 {
                                    let nextPlan: TunnelRoutePlan? = autoreleasepool {
                                        try? TunnelNetworkSettings.makeNativeL3Plan(
                                            endpoint: state.endpoint, account: account, mtu: desiredMTU,
                                            preferences: self.preferences, policy: try self.loadActivePolicy(), systemDNS: self.currentSystemDNSServers(for: self.preferences),
                                            dynamicDirectIPv4s: engine.directRouteIPs(), useL4FakeIP: true
                                        )
                                    }
                                    let settingsToApply = nextPlan?.settings ?? self.installedSettings
                                    if let settingsToApply {
                                        let gen = self.lifecycleGeneration
                                        self.isApplyingSettingsOrSwitching = true
                                        self.applyNetworkSettings(settingsToApply) { [weak self] result in
                                            guard let self, self.lifecycleGeneration == gen else { return }
                                            self.finishApplyingSettingsOrSwitching()
                                            switch result {
                                            case .success:
                                                if let nextPlan {
                                                    self.nativeL3?.configureMTU(desiredMTU)
                                                    self.installedSettings = nextPlan.settings
                                                    self.activeRouteMode = nextPlan.mode
                                                    self.activeIncludedRoutes = nextPlan.includedCount
                                                    self.activeExcludedRoutes = nextPlan.excludedCount
                                                    self.appliedMTU = desiredMTU
                                                } else if self.appliedMTU != desiredMTU {
                                                    self.pendingNERouteRefresh = true
                                                }
                                                Diagnostics.record("WARP network settings refreshed on \(reason) (mtu=\(desiredMTU)) net=\(netDesc)", process: "tunnel")
                                            case .failure(let error):
                                                self.pendingNERouteRefresh = true
                                                Diagnostics.record("WARP network settings refresh failed: \(error.localizedDescription)", process: "tunnel")
                                            }
                                            self.queue.asyncAfter(deadline: .now() + .milliseconds(250)) {
                                                performWakeReconnect()
                                            }
                                        }
                                    } else {
                                        performWakeReconnect()
                                    }
                                } else {
                                    if needsSettingsRefresh {
                                        self.pendingNERouteRefresh = true
                                    }
                                    if !wasSuspended {
                                        Diagnostics.record("WARP path switched (\(reason)) net=\(netDesc)", process: "tunnel")
                                    }
                                    performWakeReconnect()
                                }
                            }
                            self.pathDebounceItem = work
                            self.queue.asyncAfter(deadline: .now() + .milliseconds(debounceMs), execute: work)
                        } else if path.isExpensive == self.lastPathExpensive {
                            self.pathDebounceItem?.cancel()
                            self.pathDebounceItem = nil
                        }
                    }
                }

                let startedAt = Date()
                started = startedAt
                var state = ActiveTunnelState(sessionID: (config["sessionID"] as? String).flatMap(UUID.init(uuidString:)) ?? UUID(),
                    startedAt: startedAt, endpoint: endpoint, settings: preferences, automatic: config["automatic"] as? Bool ?? true)
                state.tunOpenCount = tunOpenCount
                state.routingRevision = policy.revision
                try runtimeStore.save(state)
                runtimeState = state
                runningCache = cache
                let rssMB = Self.processMemoryFootprint() / 1_048_576
                Diagnostics.record("tunnel started core=Rust-lwIP-V4 mtu=\(mtu) routing=\(preferences.routing.mode.rawValue) route=\(routePlan.mode.summary) included=\(routePlan.includedCount) excluded=\(routePlan.excludedCount) rss=\(rssMB)MiB", process: "tunnel")
                completionHandler(nil)
            } catch {
                recordRapidStartFailure()
                cleanup()
                Diagnostics.record("start failed: \(error.localizedDescription)", process: "tunnel")
                completionHandler(error)
            }
    }

    private func startTrafficFlushTimer() {
        trafficFlushTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 30, repeating: 30, leeway: .seconds(5))
        timer.setEventHandler { [weak self] in
            guard let self, !self.isSleeping else { return }
            if let s = self.nativeL3?.snapshot(),
               s.rxBytes == self.lastFlushedSessionRx,
               s.txBytes == self.lastFlushedSessionTx,
               !self.hasUnpersistedTrafficBytes {
                return
            }
            _ = self.currentTrafficStats(persist: true)
        }
        timer.resume()
        trafficFlushTimer = timer
    }

    private func startMaintenanceTimer(intervalMs: Int = 2_000) {
        maintenanceTimer?.cancel()
        guard !isSleeping else {
            maintenanceTimer = nil
            return
        }
        maintenanceIntervalMs = intervalMs
        let leewayMs = intervalMs <= 2_000 ? 300 : 2_000
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(intervalMs), repeating: .milliseconds(intervalMs), leeway: .milliseconds(leewayMs))
        timer.setEventHandler { [weak self] in
            self?.runMaintenanceTick()
        }
        timer.resume()
        maintenanceTimer = timer
    }

    private func livePhysicalNetworkState() -> (satisfied: Bool, isExpensive: Bool) {
        if let curPath = defaultPath, curPath.status == .satisfied {
            return (true, curPath.isExpensive)
        }
        if let phys = nativeL3?.physicalNetworkStatus(), phys.isSatisfied {
            return (true, phys.isExpensive)
        }
        return (false, lastPathExpensive ?? (defaultPath?.isExpensive ?? false))
    }

    private func handlePhysicalTierChange(isExpensive: Bool, generation: UInt64) {
        queue.async { [weak self] in
            guard let self, self.lifecycleGeneration == generation, !self.isSleeping else { return }
            let desiredMTU = self.effectiveTunnelMTU(for: self.preferences, isCellular: isExpensive)
            let tierChanged = self.lastPathExpensive != isExpensive
            let mtuChanged = self.appliedMTU != desiredMTU
            guard tierChanged || mtuChanged else { return }
            self.watchdogPostWakeGraceUptime = ProcessInfo.processInfo.systemUptime
            self.degradationTracker.recordHandoverOrWake(bootNow: Self.monotonicBootSeconds())

            self.lastPathExpensive = isExpensive
            self.pathDebounceItem?.cancel()
            self.pathDebounceItem = nil
            TunnelNetworkSettings.invalidateDNSCache()

            guard !self.isNetworkSuspended else {
                self.pendingNERouteRefresh = true
                return
            }
            let isAnyTLS = self.activeGLaDOSNode != nil
            let needsSettingsRefresh = self.installedSettings == nil || mtuChanged || (self.preferences.doNotSetDNS && self.activeRouteMode == .global)

            if needsSettingsRefresh, !self.isSettingsOutcomeBlocked(), !self.isApplyingSettingsOrSwitching {
                self.pendingNERouteRefresh = false
                let gen = self.lifecycleGeneration
                self.refreshInstalledNERoutesIfIdle { [weak self] in
                    guard let self, self.lifecycleGeneration == gen, !self.isSleeping, !self.isNetworkSuspended else { return }
                    let modeTag = isAnyTLS ? "AnyTLS" : "WARP"
                    Diagnostics.record("\(modeTag) network settings refresh completed on pathMonitor (mtu=\(self.appliedMTU ?? desiredMTU), pending=\(self.pendingNERouteRefresh)) exp=\(isExpensive)", process: "tunnel")
                    if isAnyTLS {
                        self.queue.asyncAfter(deadline: .now() + .milliseconds(250)) { [weak self] in
                            guard let self, self.lifecycleGeneration == gen, !self.isSleeping, !self.isNetworkSuspended else { return }
                            self.nativeL3?.reconnectForWake(reason: "interfaceSwitch", isExpensive: isExpensive)
                            self.nativeL3?.configurePrivacy(preferences: self.preferences)
                        }
                    }
                }
            } else {
                if needsSettingsRefresh {
                    self.pendingNERouteRefresh = true
                }
                if isAnyTLS {
                    Diagnostics.record("AnyTLS path switched (pathMonitor) exp=\(isExpensive)", process: "tunnel")
                    self.nativeL3?.reconnectForWake(reason: "interfaceSwitch", isExpensive: isExpensive)
                    self.nativeL3?.configurePrivacy(preferences: self.preferences)
                }
                self.drainNextPendingWorkIfIdle()
            }
        }
    }

    private func handlePhysicalPathSatisfiedWhileSuspended(generation: UInt64) {
        queue.async { [weak self] in
            guard let self, self.lifecycleGeneration == generation, !self.isSleeping, !self.isApplyingSettingsOrSwitching else { return }
            guard self.isNetworkSuspended || self.isEngineSleeping else { return }
            if self.resumeIfSuspendedWithLivePhysicalNetwork(reason: "pathMonitor-resume") {
                self.drainNextPendingWorkIfIdle()
            }
        }
    }

    @discardableResult
    private func resumeIfSuspendedWithLivePhysicalNetwork(reason: String) -> Bool {
        guard !isSleeping, (isNetworkSuspended || isEngineSleeping), let nativeL3 else { return false }
        let phys = livePhysicalNetworkState()
        guard phys.satisfied else { return false }
        let wasNetSuspended = isNetworkSuspended
        isNetworkSuspended = false
        isEngineSleeping = false
        unsatisfiedDebounceItem?.cancel()
        unsatisfiedDebounceItem = nil
        pathDebounceItem?.cancel()
        pathDebounceItem = nil
        watchdogStallSinceUptime = nil
        watchdogLastTxActivityUptime = 0
        watchdogStage1RebuiltForStall = false
        watchdogPostWakeGraceUptime = ProcessInfo.processInfo.systemUptime
        degradationTracker.recordHandoverOrWake(bootNow: Self.monotonicBootSeconds())
        lastPathStatus = defaultPath?.status ?? .satisfied
        let desiredMTU = effectiveTunnelMTU(for: preferences, isCellular: phys.isExpensive)
        if lastPathExpensive != phys.isExpensive || appliedMTU != desiredMTU {
            pendingNERouteRefresh = true
        }
        lastPathExpensive = phys.isExpensive
        if trafficFlushTimer == nil {
            startTrafficFlushTimer()
        }
        if maintenanceIntervalMs > 2_000 {
            startMaintenanceTimer(intervalMs: 2_000)
        }
        Diagnostics.record("\(reason) resumed suspended=\(wasNetSuspended) exp=\(phys.isExpensive) defaultPath=\(defaultPath?.status.rawValue ?? -1)", process: "tunnel")
        nativeL3.exitSleepAndWake(reason: reason, isExpensive: phys.isExpensive, forceRebind: true)
        return true
    }

    private func runMaintenanceTick() {
        guard !isSleeping, let nativeL3 else { return }
        maintenanceTickCount &+= 1

        // Self-heal: if path is satisfied while the tunnel stayed suspended or sleeping
        // (e.g., coalesced KVO after setTunnelNetworkSettings), resume immediately.
        if (isNetworkSuspended || isEngineSleeping), !isApplyingSettingsOrSwitching, !wakeRouteRefreshInFlight {
            _ = resumeIfSuspendedWithLivePhysicalNetwork(reason: "maintenance-sleep-heal")
        }

        // 0. Process pending App Group hot-switch and Darwin control channel requests
        processPendingFileSwitchRequest()
        processPendingControlEnvelope()
        drainNextPendingWorkIfIdle()

        let logViewerActive = SplitRuleLogStore.shared.isViewerActive()
        let statsViewerActive = TrafficStatsStore.shared.isViewerActive()

        // 1. Honor cross-process clear token before flushing logs (stat()-gated to avoid 2s disk reads)
        let clearMod = SplitRuleLogStore.shared.clearTokenModDate()
        var clearTokenChanged = false
        if clearMod != lastClearTokenModDate {
            lastClearTokenModDate = clearMod
            let currentToken = SplitRuleLogStore.shared.readClearToken()
            if currentToken != lastClearToken {
                lastClearToken = currentToken
                clearTokenChanged = true
            }
        }
        if clearTokenChanged {
            nativeL3.clearRoutingLogs()
            lastFlushedLogVersion = nativeL3.routingLogVersion()
            SplitRuleLogStore.shared.saveSnapshot(.empty)
        } else {
            // 2. Dual-rate dirty log flush (0.8s when SplitRuleLogView is open; 5.0s lazy background flush)
            let ver = nativeL3.routingLogVersion()
            if ver != lastFlushedLogVersion {
                let now = ProcessInfo.processInfo.systemUptime
                let interval: TimeInterval = logViewerActive ? 0.8 : 5.0
                if now - lastLogFlushUptime >= interval {
                    let snapshot = nativeL3.routingLogSnapshot()
                    SplitRuleLogStore.shared.saveSnapshot(snapshot)
                    lastFlushedLogVersion = ver
                    lastLogFlushUptime = now
                }
            }
        }

        // 2.5 Dual-rate traffic flush & reset-token sync (stat()-gated; 2s when viewer active, 30s in background)
        let resetMod = TrafficStatsStore.shared.resetTokenModDate()
        var resetTokenChanged = false
        var newResetToken: String?
        if resetMod != lastTrafficResetTokenModDate {
            lastTrafficResetTokenModDate = resetMod
            let currentResetToken = TrafficStatsStore.shared.readResetToken()
            if currentResetToken != lastTrafficResetToken {
                resetTokenChanged = true
                newResetToken = currentResetToken
            }
        }
        if resetTokenChanged {
            syncTrafficResetToken(newResetToken)
        } else if statsViewerActive {
            let now = ProcessInfo.processInfo.systemUptime
            if now - lastTrafficFlushUptime >= 1.8 {
                _ = currentTrafficStats(persist: true)
                lastTrafficFlushUptime = now
            }
        }

        // 3. Lightweight stat()-only check for split rules or mode updates
        if maintenanceIntervalMs >= 10_000 || maintenanceTickCount % 2 == 0 {
            checkAndApplyExternalRoutingChanges()
        }

        // 3.5 Direct traffic is routed in-engine by Rust L3 over the bound physical interface;
        // do NOT periodically re-apply setTunnelNetworkSettings (which tears down utun and flushes mDNSResponder every 60s).

        // 4. In-extension blackhole watchdog (TX rising + 0 RX for >= 15s pure-TX / 10s transport error / 7s post-wake / 2s fast transport fail -> auto-failover)
        let health = nativeL3.healthSnapshot()
        let errStats = nativeL3.errorStats()
        let cachedAnyTLSOutbounds: [AnyTLSOutboundMetrics]? = {
            guard activeGLaDOSNode != nil,
                  let raw = nativeL3.anytlsMetricsJSON(),
                  let data = raw.data(using: .utf8) else { return nil }
            return try? JSONDecoder().decode([AnyTLSOutboundMetrics].self, from: data)
        }()
        checkBlackholeWatchdog(health: health, errStats: errStats, anytlsOutbounds: cachedAnyTLSOutbounds)
        recordPeriodicHealthIfNeeded(
            nativeL3: nativeL3,
            uiViewerActive: logViewerActive || statsViewerActive,
            health: health,
            errStats: errStats,
            cachedAnyTLSOutbounds: cachedAnyTLSOutbounds
        )

        // 5. Adaptive timer scaling: 2s when active or UI viewer open, 15s when idle in background
        let desiredInterval = (health.isRecentlyActive || logViewerActive || statsViewerActive) ? 2_000 : 15_000
        if desiredInterval != maintenanceIntervalMs {
            startMaintenanceTimer(intervalMs: desiredInterval)
        }
    }

    private func startSwitchDirectoryWatcher() {
        switchDirWatcher?.cancel()
        switchDirWatcher = nil
        guard let dir = try? TunnelSwitchCommandStore.shared.switchDirectoryURL() else { return }
        let fd = open(dir.path, O_EVTONLY)
        guard fd >= 0 else { return }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .rename], queue: queue)
        source.setEventHandler { [weak self] in
            self?.processPendingFileSwitchRequest()
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }
        source.resume()
        switchDirWatcher = source
    }

    private func clearPendingControlEnvelopes(reason: String) {
        guard !pendingControlEnvelopes.isEmpty else { return }
        let dropped = pendingControlEnvelopes
        pendingControlEnvelopes.removeAll()
        for env in dropped {
            writeControlAckIfCurrent(seq: env.seq, success: false, error: reason)
        }
    }

    private func enqueuePendingSwitchAnyTLS(_ envelope: TunnelControlEnvelope) {
        var remaining: [TunnelControlEnvelope] = []
        remaining.reserveCapacity(pendingControlEnvelopes.count + 1)
        for existing in pendingControlEnvelopes {
            if case .switchAnyTLS = existing.command {
                writeControlAckIfCurrent(seq: existing.seq, success: false, error: "superseded")
            } else {
                remaining.append(existing)
            }
        }
        remaining.append(envelope)
        pendingControlEnvelopes = remaining
    }

    private func enqueuePendingReloadRules(_ envelope: TunnelControlEnvelope) {
        var remaining: [TunnelControlEnvelope] = []
        remaining.reserveCapacity(pendingControlEnvelopes.count + 1)
        for existing in pendingControlEnvelopes {
            if case .reloadRules = existing.command {
                writeControlAckIfCurrent(seq: existing.seq, success: false, error: "superseded")
            } else {
                remaining.append(existing)
            }
        }
        remaining.append(envelope)
        pendingControlEnvelopes = remaining
    }

    private func drainNextPendingWorkIfIdle() {
        guard !isApplyingSettingsOrSwitching else { return }
        if !isSleeping,
           pendingControlEnvelopes.contains(where: { env in
               if case .reloadRules = env.command { return !isResolvingExternalRouting }
               return true
           }) {
            queue.async { [weak self] in
                guard let self, !self.isSleeping, !self.isApplyingSettingsOrSwitching else { return }
                guard let idx = self.pendingControlEnvelopes.firstIndex(where: { env in
                    if case .reloadRules = env.command { return !self.isResolvingExternalRouting }
                    return true
                }) else { return }
                guard let nativeL3 = self.nativeL3 else {
                    self.clearPendingControlEnvelopes(reason: "stopped")
                    return
                }
                let nextEnvelope = self.pendingControlEnvelopes.remove(at: idx)
                self.processControlEnvelope(nextEnvelope, nativeL3: nativeL3)
            }
            return
        }
        if pendingFileSwitchRetry {
            pendingFileSwitchRetry = false
            queue.async { [weak self] in
                self?.processPendingFileSwitchRequest()
            }
            return
        }
        if pendingNERouteRefresh, !isSleeping, !isNetworkSuspended, !isSettingsOutcomeBlocked() {
            pendingNERouteRefresh = false
            queue.async { [weak self] in
                self?.refreshInstalledNERoutesIfIdle()
            }
        }
    }

    private func finishApplyingSettingsOrSwitching() {
        isApplyingSettingsOrSwitching = false
        drainNextPendingWorkIfIdle()
    }

    private func refreshInstalledNERoutesIfIdle(completion: (() -> Void)? = nil) {
        guard let nativeL3 else {
            completion?()
            return
        }
        guard !isSleeping, !isNetworkSuspended, !isSettingsOutcomeBlocked(), !isApplyingSettingsOrSwitching else {
            pendingNERouteRefresh = true
            completion?()
            return
        }
        let gen = lifecycleGeneration
        let isCellular = lastPathExpensive ?? (defaultPath?.isExpensive ?? false)
        let mtu = effectiveTunnelMTU(for: preferences, isCellular: isCellular)
        if let gladosNode = activeGLaDOSNode {
            let targetID = gladosNode.id
            TunnelNetworkSettings.resolveServerIPsAsync(gladosNode.server, forceRefresh: true, callbackQueue: queue) { [weak self] resolvedIPs in
                guard let self, self.lifecycleGeneration == gen,
                      let l3 = self.nativeL3,
                      self.activeGLaDOSNode?.id == targetID else {
                    completion?()
                    return
                }
                guard !self.isSleeping, !self.isNetworkSuspended, !self.isSettingsOutcomeBlocked(),
                      !self.isApplyingSettingsOrSwitching else {
                    self.pendingNERouteRefresh = true
                    completion?()
                    return
                }
                let plan = autoreleasepool {
                    try? TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
                        node: gladosNode, mtu: mtu, preferences: self.preferences, policy: try self.loadActivePolicy(), systemDNS: self.currentSystemDNSServers(for: self.preferences),
                        resolvedServerIPs: resolvedIPs,
                        dynamicDirectIPv4s: l3.directRouteIPs(), useL4FakeIP: true
                    )
                }
                guard let plan else {
                    self.pendingNERouteRefresh = true
                    completion?()
                    return
                }
                self.isApplyingSettingsOrSwitching = true
                self.applyNetworkSettings(plan.settings) { [weak self] result in
                    guard let self, self.lifecycleGeneration == gen else {
                        completion?()
                        return
                    }
                    self.finishApplyingSettingsOrSwitching()
                    if case .success = result {
                        self.nativeL3?.configureMTU(mtu)
                        self.installedSettings = plan.settings
                        self.appliedMTU = mtu
                        self.activeRouteMode = plan.mode
                        self.activeIncludedRoutes = plan.includedCount
                        self.activeExcludedRoutes = plan.excludedCount
                    } else {
                        self.pendingNERouteRefresh = true
                    }
                    completion?()
                }
            }
            return
        }
        guard let account = activeAccount, let ep = selected else {
            completion?()
            return
        }
        let nextPlan: TunnelRoutePlan? = autoreleasepool {
            try? TunnelNetworkSettings.makeNativeL3Plan(
                endpoint: ep, account: account, mtu: mtu,
                preferences: preferences, policy: try loadActivePolicy(), systemDNS: currentSystemDNSServers(for: preferences),
                dynamicDirectIPv4s: nativeL3.directRouteIPs(), useL4FakeIP: true
            )
        }
        if let plan = nextPlan {
            isApplyingSettingsOrSwitching = true
            applyNetworkSettings(plan.settings) { [weak self] result in
                guard let self, self.lifecycleGeneration == gen else {
                    completion?()
                    return
                }
                self.finishApplyingSettingsOrSwitching()
                if case .success = result {
                    self.nativeL3?.configureMTU(mtu)
                    self.installedSettings = plan.settings
                    self.appliedMTU = mtu
                    self.activeRouteMode = plan.mode
                    self.activeIncludedRoutes = plan.includedCount
                    self.activeExcludedRoutes = plan.excludedCount
                } else {
                    self.pendingNERouteRefresh = true
                }
                completion?()
            }
        } else {
            pendingNERouteRefresh = true
            completion?()
        }
    }

    private func processPendingFileSwitchRequest() {
        if !isSleeping && (isNetworkSuspended || isEngineSleeping) {
            _ = resumeIfSuspendedWithLivePhysicalNetwork(reason: "file-switch-resume")
        }
        guard !isSleeping, !isNetworkSuspended, nativeL3 != nil, let req = TunnelSwitchCommandStore.shared.loadRequest() else { return }
        if isApplyingSettingsOrSwitching {
            pendingFileSwitchRetry = true
            return
        }
        TunnelSwitchCommandStore.shared.removeRequest(id: req.id)
        switchNode(req) { [weak self] result in
            guard let self else { return }
            let reply: TunnelSwitchReply
            switch result {
            case .success(let state):
                reply = TunnelSwitchReply(requestID: req.id, success: true, state: state, error: nil)
            case .failure(let error):
                let fatal = (error as? TunnelSwitchFailure)?.restored == false
                reply = TunnelSwitchReply(requestID: req.id, success: false, state: fatal ? nil : self.runtimeState, error: error.localizedDescription)
                Diagnostics.record("file hot switch failed restored=\(!fatal): \(error.localizedDescription)", process: "tunnel")
                if fatal { self.cancelTunnelOnce(error) }
            }
            TunnelSwitchCommandStore.shared.writeReply(reply)
        }
    }

    private func recordPeriodicHealthIfNeeded(
        nativeL3: RustV4Tunnel,
        uiViewerActive: Bool,
        health: RustV4Tunnel.HealthSnapshot? = nil,
        errStats preloadedErrStats: RustV4Tunnel.EngineErrorStats? = nil,
        cachedAnyTLSOutbounds: [AnyTLSOutboundMetrics]? = nil
    ) {
        let now = ProcessInfo.processInfo.systemUptime
        let errStats = preloadedErrStats ?? nativeL3.errorStats()
        let rssBytes = Self.processMemoryFootprint()
        let rssMB = rssBytes / 1_048_576
        if !errStats.txStalled {
            lastReportedTxStalled = false
        }
        let stallTransition = errStats.txStalled && !lastReportedTxStalled
        if (errStats.anomalyCountersEqualKey != lastReportedErrorStats.anomalyCountersEqualKey || stallTransition) && (now - lastHealthAnomalyLogUptime) >= 15.0 {
            lastReportedErrorStats = errStats
            lastReportedTxStalled = errStats.txStalled
            lastHealthAnomalyLogUptime = now
            let details = nativeL3.drainErrorLogs().suffix(4).map { "[\($0.category): \($0.detail)]" }.joined(separator: " ")
            let detailSuffix = details.isEmpty ? "" : " details=\(details)"
            Diagnostics.record("engine anomaly \(errStats.summaryString) rss=\(rssMB)MiB\(detailSuffix)", process: "tunnel")
        }
        if rssMB >= 40 && (now - lastRSSCriticalAlertUptime) >= 30.0 {
            lastRSSCriticalAlertUptime = now
            lastRSSAlertUptime = now
            nativeL3.trimMemory()
            Diagnostics.record("tunnel memory critical rss=\(rssMB)MiB trimmed", process: "tunnel")
        } else if rssMB >= 32 && (now - lastRSSAlertUptime) >= 60.0 {
            lastRSSAlertUptime = now
            nativeL3.trimMemory()
            Diagnostics.record("tunnel memory high rss=\(rssMB)MiB trimmed", process: "tunnel")
        }
        let telemetryInterval: TimeInterval = uiViewerActive ? 5.0 : 15.0
        let health = health ?? nativeL3.healthSnapshot()
        let firstProxyRxArrived = !lastTelemetrySavedHadProxyRx && health.proxyRxPackets > 0
        if firstProxyRxArrived || (now - lastTelemetrySaveUptime) >= telemetryInterval {
            lastTelemetrySaveUptime = now
            if health.proxyRxPackets > 0 {
                lastTelemetrySavedHadProxyRx = true
            }
            let exactRssMiB = Double(rssBytes) / 1_048_576.0
            let ep = activeGLaDOSNode.map { "glados:\($0.tag)" } ?? runtimeState?.effectiveEndpointID ?? "-" 
            let outbounds: [AnyTLSOutboundMetrics] = cachedAnyTLSOutbounds ?? {
                guard let raw = nativeL3.anytlsMetricsJSON(),
                      let data = raw.data(using: .utf8),
                      let decoded = try? JSONDecoder().decode([AnyTLSOutboundMetrics].self, from: data) else {
                    return []
                }
                return decoded
            }()
            let liveTraffic = currentTrafficStats(persist: false)
            TunnelTelemetryStore.shared.save(
                TunnelRuntimeTelemetry(
                    updatedAt: Date(),
                    rssMiB: exactRssMiB,
                    endpointLabel: ep,
                    anytlsOutbounds: outbounds,
                    sessionID: runtimeState?.sessionID,
                    proxyRxPackets: health.proxyRxPackets,
                    lastRxAgeMs: errStats.lastRxAgeMs,
                    txStalled: errStats.txStalled,
                    isNetworkSuspended: isNetworkSuspended,
                    isEngineSleeping: isEngineSleeping,
                    todayTrafficBytes: liveTraffic.todayBytes,
                    todayRxBytes: liveTraffic.todayRxBytes,
                    todayTxBytes: liveTraffic.todayTxBytes,
                    totalTrafficBytes: liveTraffic.totalBytes
                )
            )
        }
        if (now - lastHealthSnapshotSaveUptime) >= 60.0 {
            lastHealthSnapshotSaveUptime = now
            let snap = nativeL3.snapshot()
            let ep = activeGLaDOSNode.map { "glados:\($0.tag)" } ?? runtimeState?.effectiveEndpointID ?? "-"
            Diagnostics.saveLastTunnelSnapshot("endpoint=\(ep) in=\(snap.packetsFromSystem) out=\(snap.packetsToSystem) tx=\(snap.txBytes)B rx=\(snap.rxBytes)B rss=\(rssMB)MiB \(errStats.telemetryString) errors=\(errStats.summaryString)")
        }
    }

    private func startControlChannelObserver() {
        guard !controlObserverRegistered else { return }
        lastProcessedControlSeq = TunnelControlChannel.shared.loadLatestEnvelope()?.seq ?? 0
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let token = Unmanaged.passRetained(ControlObserverBox(self))
        controlObserverToken = token
        let observer = token.toOpaque()
        let name = CFNotificationName(TunnelControlChannel.darwinNotificationName as CFString)
        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observerPtr, _, _, _ in
                guard let observerPtr else { return }
                let box = Unmanaged<ControlObserverBox>.fromOpaque(observerPtr).takeUnretainedValue()
                guard let provider = box.activeProvider() else { return }
                provider.queue.async { [weak provider] in
                    provider?.processPendingControlEnvelope()
                }
            },
            name.rawValue,
            nil,
            .deliverImmediately
        )
        controlObserverRegistered = true
    }

    private func stopControlChannelObserver() {
        guard controlObserverRegistered, let token = controlObserverToken else { return }
        token.takeUnretainedValue().invalidate()
        controlObserverToken = nil
        controlObserverRegistered = false
        DispatchQueue.main.async {
            CFNotificationCenterRemoveObserver(
                CFNotificationCenterGetDarwinNotifyCenter(),
                token.toOpaque(),
                nil,
                nil
            )
            token.release()
        }
    }

    private func startMemoryPressureMonitor() {
        memoryPressureSource?.cancel()
        let source = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: queue)
        source.setEventHandler { [weak self, weak source] in
            guard let self, let source, let nativeL3 = self.nativeL3 else { return }
            let event = source.data
            nativeL3.trimMemory()
            let rssMB = Self.processMemoryFootprint() / 1_048_576
            let level = event.contains(.critical) ? "critical" : "warning"
            Diagnostics.record("memory pressure event=\(level) rss=\(rssMB)MiB trimmed", process: "tunnel")
        }
        source.resume()
        memoryPressureSource = source
    }

    private func writeControlAckIfCurrent(seq: UInt64, success: Bool, error: String?) {
        TunnelControlChannel.shared.writeAck(
            TunnelControlAck(seq: seq, success: success, error: error, completedAt: Date())
        )
    }

    private func processPendingControlEnvelope() {
        guard !isSleeping, let nativeL3 else { return }
        let pending = TunnelControlChannel.shared.loadPendingEnvelopes(after: lastProcessedControlSeq)
        guard !pending.isEmpty else { return }
        for envelope in pending {
            lastProcessedControlSeq = envelope.seq
            processControlEnvelope(envelope, nativeL3: nativeL3)
        }
    }

    private func processControlEnvelope(_ envelope: TunnelControlEnvelope, nativeL3: RustV4Tunnel) {
        switch envelope.command {
        case .reloadOutbounds:
            let seq = envelope.seq
            let gen = lifecycleGeneration
            DispatchQueue.global(qos: .utility).async { [weak self, weak nativeL3] in
                guard let nativeL3 else {
                    TunnelControlChannel.shared.writeAck(
                        TunnelControlAck(seq: seq, success: false, error: "engine_stopped", completedAt: Date())
                    )
                    return
                }
                _ = GLaDOSSubscriptionStore.sharedForRoutingRead.refreshOutboundHostSnapshotFromDisk()
                let rc = nativeL3.reloadOutboundsFromStore()
                guard let self else {
                    TunnelControlChannel.shared.writeAck(
                        TunnelControlAck(seq: seq, success: false, error: "provider_deallocated", completedAt: Date())
                    )
                    return
                }
                self.queue.async { [weak self] in
                    guard let self else {
                        TunnelControlChannel.shared.writeAck(
                            TunnelControlAck(seq: seq, success: false, error: "stopped", completedAt: Date())
                        )
                        return
                    }
                    guard self.lifecycleGeneration == gen else {
                        self.writeControlAckIfCurrent(seq: seq, success: false, error: "superseded")
                        return
                    }
                    guard rc == 0 else {
                        Diagnostics.record("control reload_outbounds seq=\(seq) rc=\(rc)", process: "tunnel")
                        self.writeControlAckIfCurrent(seq: seq, success: false, error: "rc=\(rc)")
                        return
                    }
                    let settingsGenBeforeRouting = self.settingsGeneration
                    self.checkAndApplyExternalRoutingChanges(forceHeaderCheck: true) { [weak self] routingResult in
                        guard let self else {
                            TunnelControlChannel.shared.writeAck(
                                TunnelControlAck(seq: seq, success: false, error: "stopped", completedAt: Date())
                            )
                            return
                        }
                        guard self.lifecycleGeneration == gen else {
                            self.writeControlAckIfCurrent(seq: seq, success: false, error: "superseded")
                            return
                        }
                        if case .failure(let err) = routingResult {
                            let desc = err.localizedDescription
                            if desc == "busy_or_suspended" || desc.contains("backoff") || desc.contains("busy") {
                                self.pendingNERouteRefresh = true
                                Diagnostics.record("control reload_outbounds seq=\(seq) rc=\(rc) neRefreshDeferred=true reason=\(desc)", process: "tunnel")
                                self.writeControlAckIfCurrent(seq: seq, success: true, error: nil)
                                return
                            }
                            Diagnostics.record("control reload_outbounds routing err seq=\(seq) err=\(desc)", process: "tunnel")
                            self.writeControlAckIfCurrent(seq: seq, success: false, error: desc)
                            return
                        }
                        let routeRefreshDeferred: Bool
                        if self.settingsGeneration != settingsGenBeforeRouting {
                            routeRefreshDeferred = false
                        } else if !self.isApplyingSettingsOrSwitching && !self.isResolvingExternalRouting {
                            routeRefreshDeferred = false
                            self.refreshInstalledNERoutesIfIdle()
                        } else {
                            routeRefreshDeferred = true
                            self.pendingNERouteRefresh = true
                        }
                        // ACK confirms Rust outbound reload + routing-index check; NE route refresh runs asynchronously.
                        Diagnostics.record("control reload_outbounds seq=\(seq) rc=\(rc) neRefreshDeferred=\(routeRefreshDeferred)", process: "tunnel")
                        self.writeControlAckIfCurrent(seq: seq, success: true, error: nil)
                    }
                }
            }
        case .switchAnyTLS(let nodeID):
            let seq = envelope.seq
            guard activeGLaDOSNode != nil else {
                Diagnostics.record("control switch_anytls rejected seq=\(seq) reason=not_anytls_mode", process: "tunnel")
                writeControlAckIfCurrent(seq: seq, success: false, error: "not_anytls_mode")
                drainNextPendingWorkIfIdle()
                return
            }
            guard seq >= lastSwitchAnyTLSControlSeq else {
                writeControlAckIfCurrent(seq: seq, success: false, error: "superseded")
                drainNextPendingWorkIfIdle()
                return
            }
            lastSwitchAnyTLSControlSeq = seq
            if isApplyingSettingsOrSwitching {
                enqueuePendingSwitchAnyTLS(envelope)
                return
            }
            let store = GLaDOSSubscriptionStore()
            guard let targetNode = store.node(withID: nodeID) else {
                writeControlAckIfCurrent(seq: seq, success: false, error: "node_not_found")
                drainNextPendingWorkIfIdle()
                return
            }
            let gen = lifecycleGeneration
            TunnelNetworkSettings.resolveServerIPsAsync(targetNode.server, callbackQueue: queue) { [weak self] resolvedIPs in
                guard let self else {
                    TunnelControlChannel.shared.writeAck(
                        TunnelControlAck(seq: seq, success: false, error: "stopped", completedAt: Date())
                    )
                    return
                }
                guard !self.isSleeping else {
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "sleeping")
                    return
                }
                guard !self.isNetworkSuspended else {
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "network_suspended")
                    self.drainNextPendingWorkIfIdle()
                    return
                }
                guard self.lastSwitchAnyTLSControlSeq == seq else {
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "superseded")
                    self.drainNextPendingWorkIfIdle()
                    return
                }
                guard self.lifecycleGeneration == gen, let nativeL3 = self.nativeL3, self.activeGLaDOSNode != nil else {
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "superseded")
                    self.drainNextPendingWorkIfIdle()
                    return
                }
                let trimmedHost = targetNode.server.trimmingCharacters(in: .whitespacesAndNewlines)
                let isLiteralIP = IPAddressFamily.ipv4.contains(trimmedHost) || IPAddressFamily.ipv6.contains(trimmedHost)
                guard isLiteralIP || !resolvedIPs.isEmpty else {
                    Diagnostics.record("control switch_anytls aborted seq=\(seq) reason=dns_empty host=\(trimmedHost)", process: "tunnel")
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "dns_unresolved")
                    self.drainNextPendingWorkIfIdle()
                    return
                }
                if self.isApplyingSettingsOrSwitching {
                    guard seq >= self.lastSwitchAnyTLSControlSeq else {
                        self.writeControlAckIfCurrent(seq: seq, success: false, error: "superseded")
                        return
                    }
                    self.enqueuePendingSwitchAnyTLS(envelope)
                    return
                }
                guard !self.isSettingsOutcomeBlocked() else {
                    Diagnostics.record("control switch_anytls deferred seq=\(seq) reason=settings_blocked", process: "tunnel")
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "settings_busy")
                    self.drainNextPendingWorkIfIdle()
                    return
                }
                let isCellular = self.lastPathExpensive ?? (self.defaultPath?.isExpensive ?? false)
                let mtu = self.effectiveTunnelMTU(for: self.preferences, isCellular: isCellular)
                let switchPlan: TunnelRoutePlan? = autoreleasepool {
                    try? TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
                        node: targetNode, mtu: mtu, preferences: self.preferences, policy: try self.loadActivePolicy(), systemDNS: self.currentSystemDNSServers(for: self.preferences),
                        resolvedServerIPs: resolvedIPs,
                        dynamicDirectIPv4s: nativeL3.directRouteIPs(), useL4FakeIP: true
                    )
                }
                guard let plan = switchPlan else {
                    Diagnostics.record("control switch_anytls aborted seq=\(seq) reason=plan_failed", process: "tunnel")
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "plan_failed")
                    self.drainNextPendingWorkIfIdle()
                    return
                }
                let previousSettings = self.installedSettings
                self.isApplyingSettingsOrSwitching = true
                self.applyNetworkSettings(plan.settings) { [weak self] result in
                    guard let self else {
                        TunnelControlChannel.shared.writeAck(
                            TunnelControlAck(seq: seq, success: false, error: "stopped", completedAt: Date())
                        )
                        return
                    }
                    guard self.lifecycleGeneration == gen else {
                        self.writeControlAckIfCurrent(seq: seq, success: false, error: "stopped")
                        return
                    }
                    guard let l3 = self.nativeL3 else {
                        self.finishApplyingSettingsOrSwitching()
                        self.writeControlAckIfCurrent(seq: seq, success: false, error: "stopped")
                        return
                    }
                    guard case .success = result else {
                        self.finishApplyingSettingsOrSwitching()
                        Diagnostics.record("control switch_anytls aborted seq=\(seq) reason=apply_settings_failed", process: "tunnel")
                        self.writeControlAckIfCurrent(seq: seq, success: false, error: "apply_settings_failed")
                        return
                    }
                    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                        let rc = l3.switchAnyTLSNode(targetNode, resolvedIPs: resolvedIPs)
                        guard let self else {
                            TunnelControlChannel.shared.writeAck(
                                TunnelControlAck(seq: seq, success: false, error: "stopped", completedAt: Date())
                            )
                            return
                        }
                        self.queue.async { [weak self] in
                            guard let self else {
                                TunnelControlChannel.shared.writeAck(
                                    TunnelControlAck(seq: seq, success: false, error: "stopped", completedAt: Date())
                                )
                                return
                            }
                            guard self.lifecycleGeneration == gen else {
                                self.writeControlAckIfCurrent(seq: seq, success: false, error: "stopped")
                                return
                            }
                            if rc == 0 {
                                l3.configureMTU(mtu)
                                self.appliedMTU = mtu
                                self.installedSettings = plan.settings
                                self.activeRouteMode = plan.mode
                                self.activeIncludedRoutes = plan.includedCount
                                self.activeExcludedRoutes = plan.excludedCount
                                self.activeGLaDOSNode = targetNode
                                if let current = self.runtimeState {
                                    let next = current.selectingGLaDOS(targetNode, requestID: UUID(), settings: self.preferences)
                                    self.runtimeState = next
                                    try? self.runtimeStore.save(next)
                                }
                                let h = l3.healthSnapshot()
                                self.watchdogLastTxPackets = h.proxyTxPackets
                                self.watchdogLastRxPackets = h.proxyRxPackets
                                self.watchdogLastTxBytes = h.proxyTxBytes
                                self.watchdogLastRxBytes = h.proxyRxBytes
                                self.watchdogLastUdpIOErrors = h.udpIOErrors
                                        self.watchdogLastWgHandshakeFailures = h.wgHandshakeFailures
                                        self.watchdogLastProxyErrors = h.proxyErrors
                                self.watchdogStallSinceUptime = nil
                                self.watchdogLastTxActivityUptime = 0
                                self.watchdogStage1RebuiltForStall = false
                                self.watchdogFailedEndpoints.clear(targetNode.id); self.degradationTracker.recordHandoverOrWake(bootNow: Self.monotonicBootSeconds()); self.watchdogConsecutiveZeroRxFailovers = 0; self.watchdogLastZeroRxFailoverBootTime = 0
                                self.finishApplyingSettingsOrSwitching()
                                Diagnostics.record("control switch_anytls seq=\(seq) node=glados:\(targetNode.tag) ips=\(resolvedIPs.count)", process: "tunnel")
                                self.writeControlAckIfCurrent(seq: seq, success: true, error: nil)
                            } else {
                                Diagnostics.record("control switch_anytls failed seq=\(seq) rc=\(rc), rolling back OS routes", process: "tunnel")
                                if let previousSettings {
                                    self.applyNetworkSettings(previousSettings) { [weak self] rollbackResult in
                                        guard let self else {
                                            TunnelControlChannel.shared.writeAck(
                                                TunnelControlAck(seq: seq, success: false, error: "stopped", completedAt: Date())
                                            )
                                            return
                                        }
                                        guard self.lifecycleGeneration == gen else {
                                            self.writeControlAckIfCurrent(seq: seq, success: false, error: "stopped")
                                            return
                                        }
                                        self.finishApplyingSettingsOrSwitching()
                                        if case .failure(let rbErr) = rollbackResult {
                                            self.settingsOutcomeUnknown = true
                                            self.settingsOutcomeUnknownSince = ProcessInfo.processInfo.systemUptime
                                            Diagnostics.record("control switch_anytls route rollback failed: \(rbErr.localizedDescription)", process: "tunnel")
                                            self.writeControlAckIfCurrent(seq: seq, success: false, error: "rollback_failed")
                                            self.cancelTunnelOnce(WARPError.message("AnyTLS 路由回滚失败，隧道已安全断开。"))
                                            return
                                        }
                                        self.writeControlAckIfCurrent(seq: seq, success: false, error: "rc=\(rc)")
                                    }
                                } else {
                                    self.finishApplyingSettingsOrSwitching()
                                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "rc=\(rc)")
                                }
                            }
                        }
                    }
                }
            }
        case .reloadRules:
            let seq = envelope.seq
            if isApplyingSettingsOrSwitching || isResolvingExternalRouting {
                enqueuePendingReloadRules(envelope)
                return
            }
            let gen = lifecycleGeneration
            checkAndApplyExternalRoutingChanges(forceHeaderCheck: true) { [weak self] result in
                guard let self else {
                    TunnelControlChannel.shared.writeAck(
                        TunnelControlAck(seq: seq, success: false, error: "stopped", completedAt: Date())
                    )
                    return
                }
                guard self.lifecycleGeneration == gen else {
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: "superseded")
                    return
                }
                switch result {
                case .success:
                    self.writeControlAckIfCurrent(seq: seq, success: true, error: nil)
                case .failure(let err):
                    self.writeControlAckIfCurrent(seq: seq, success: false, error: err.localizedDescription)
                }
                self.drainNextPendingWorkIfIdle()
            }
        case .updateQUICPolicy(let policy):
            let rc = nativeL3.updateAnyTLSQUICPolicy(policy)
            if rc == 0 {
                self.preferences.anytlsQUICPolicy = policy
                if var state = self.runtimeState {
                    state.settings.anytlsQUICPolicy = policy
                    self.runtimeState = state
                    try? self.runtimeStore.save(state)
                }
            }
            Diagnostics.record("control update_quic_policy seq=\(envelope.seq) policy=\(policy.rawValue) rc=\(rc)", process: "tunnel")
            TunnelControlChannel.shared.writeAck(
                TunnelControlAck(seq: envelope.seq, success: rc == 0, error: rc == 0 ? nil : "rc=\(rc)", completedAt: Date())
            )
        }
    }

    private func recordZeroRxFailover(now: TimeInterval) {
        if watchdogConsecutiveZeroRxFailovers > 0 && now - watchdogLastZeroRxFailoverBootTime > 900.0 {
            watchdogConsecutiveZeroRxFailovers = 0
        }
        watchdogConsecutiveZeroRxFailovers = min(watchdogConsecutiveZeroRxFailovers + 1, 10)
        watchdogLastZeroRxFailoverBootTime = now
    }

    private func checkBlackholeWatchdog(
        health: RustV4Tunnel.HealthSnapshot,
        errStats: RustV4Tunnel.EngineErrorStats? = nil,
        anytlsOutbounds: [AnyTLSOutboundMetrics]? = nil
    ) {
        guard !isSleeping, !isNetworkSuspended,
              let current = runtimeState,
              livePhysicalNetworkState().satisfied else {
            watchdogLastRxPackets = health.proxyRxPackets
            watchdogLastTxPackets = health.proxyTxPackets
            watchdogLastRxBytes = health.proxyRxBytes
            watchdogLastTxBytes = health.proxyTxBytes
            watchdogLastUdpIOErrors = health.udpIOErrors
            watchdogLastWgHandshakeFailures = health.wgHandshakeFailures
            watchdogLastProxyErrors = health.proxyErrors
            watchdogStallSinceUptime = nil
            watchdogLastTxActivityUptime = 0
            watchdogStage1RebuiltForStall = false
            watchdogStage1RebuildUptimes.removeAll(keepingCapacity: true)
            degradationTracker.reset(preservingHandoverGrace: true)
            return
        }
        guard !isApplyingSettingsOrSwitching, !isSettingsOutcomeBlocked() else {
            watchdogStallSinceUptime = nil
            watchdogLastTxActivityUptime = 0
            watchdogStage1RebuiltForStall = false
            return
        }
        let now = ProcessInfo.processInfo.systemUptime
        if !hasClearedRapidStartFailures, let startedAt = started, Date().timeIntervalSince(startedAt) >= 20.0 {
            hasClearedRapidStartFailures = true
            clearRapidStartFailures()
        }
        if evaluateNodeDegradationIfNeeded(health: health, current: current, errStats: errStats, anytlsOutbounds: anytlsOutbounds) {
            return
        }
        // P1-8: Drive blackhole detection strictly from upstream proxy (WARP/AnyTLS) counters
        // so local Fake-IP DNS replies, lwIP RSTs, or direct split traffic cannot mask a dead upstream.
        if health.proxyRxPackets > watchdogLastRxPackets || health.proxyRxBytes > watchdogLastRxBytes {
            watchdogLastRxPackets = health.proxyRxPackets
            watchdogLastTxPackets = health.proxyTxPackets
            watchdogLastRxBytes = health.proxyRxBytes
            watchdogLastTxBytes = health.proxyTxBytes
            watchdogLastUdpIOErrors = health.udpIOErrors
            watchdogLastWgHandshakeFailures = health.wgHandshakeFailures
            watchdogLastProxyErrors = health.proxyErrors
            watchdogStallSinceUptime = nil
            watchdogLastTxActivityUptime = 0
            watchdogPostWakeGraceUptime = nil
            watchdogStage1RebuiltForStall = false
            watchdogConsecutiveZeroRxFailovers = 0
            watchdogLastZeroRxFailoverBootTime = 0
            return
        }
        let prevUdpErrors = watchdogLastUdpIOErrors
        let udpErrorsIncreased = health.udpIOErrors > prevUdpErrors
        let prevWgHandshakeFailures = watchdogLastWgHandshakeFailures
        let wgHandshakeFailuresIncreased = health.wgHandshakeFailures > prevWgHandshakeFailures
        let prevProxyErrors = watchdogLastProxyErrors
        let proxyErrorsIncreased = activeGLaDOSNode != nil && health.proxyErrors > prevProxyErrors
        let txIncreased = health.proxyTxPackets > watchdogLastTxPackets
            || health.proxyTxBytes > watchdogLastTxBytes
        if watchdogStallSinceUptime == nil {
            guard txIncreased || udpErrorsIncreased || wgHandshakeFailuresIncreased || proxyErrorsIncreased else { return }
            watchdogStallSinceUptime = now
            watchdogLastTxActivityUptime = txIncreased ? now : 0
            watchdogTxAtStallStart = watchdogLastTxPackets
            watchdogTxBytesAtStallStart = watchdogLastTxBytes
            watchdogUdpErrorsAtStallStart = prevUdpErrors
            watchdogWgHandshakeFailuresAtStallStart = prevWgHandshakeFailures
            watchdogProxyErrorsAtStallStart = prevProxyErrors
            watchdogLastTxPackets = health.proxyTxPackets
            watchdogLastTxBytes = health.proxyTxBytes
            watchdogLastUdpIOErrors = health.udpIOErrors
            watchdogLastWgHandshakeFailures = health.wgHandshakeFailures
            watchdogLastProxyErrors = health.proxyErrors
            watchdogStage1RebuiltForStall = false
            return
        }
        let hadPriorTransportError = (health.udpIOErrors > watchdogUdpErrorsAtStallStart)
            || (health.wgHandshakeFailures > watchdogWgHandshakeFailuresAtStallStart)
            || (activeGLaDOSNode != nil && health.proxyErrors >= watchdogProxyErrorsAtStallStart + 3)
        if !watchdogStage1RebuiltForStall && !hadPriorTransportError
            && StallIdleGapPolicy.shouldResetStaleAnchor(nowSeconds: now, lastTxActivitySeconds: watchdogLastTxActivityUptime) {
            if txIncreased {
                watchdogStallSinceUptime = now
                watchdogLastTxActivityUptime = now
                watchdogTxAtStallStart = watchdogLastTxPackets
                watchdogTxBytesAtStallStart = watchdogLastTxBytes
                watchdogUdpErrorsAtStallStart = prevUdpErrors
                watchdogWgHandshakeFailuresAtStallStart = prevWgHandshakeFailures
                watchdogProxyErrorsAtStallStart = prevProxyErrors
                watchdogLastTxPackets = health.proxyTxPackets
                watchdogLastTxBytes = health.proxyTxBytes
                watchdogLastUdpIOErrors = health.udpIOErrors
                watchdogLastWgHandshakeFailures = health.wgHandshakeFailures
                watchdogLastProxyErrors = health.proxyErrors
            } else {
                watchdogStallSinceUptime = nil
                watchdogLastTxActivityUptime = 0
            }
            return
        }
        if txIncreased || udpErrorsIncreased || wgHandshakeFailuresIncreased || proxyErrorsIncreased {
            if txIncreased {
                watchdogLastTxActivityUptime = now
            }
            watchdogLastTxPackets = health.proxyTxPackets
            watchdogLastTxBytes = health.proxyTxBytes
            watchdogLastUdpIOErrors = health.udpIOErrors
            watchdogLastWgHandshakeFailures = health.wgHandshakeFailures
            watchdogLastProxyErrors = health.proxyErrors
        }
        let txDeltaSinceStall = health.proxyTxPackets >= watchdogTxAtStallStart ? (health.proxyTxPackets - watchdogTxAtStallStart) : 0
        let txBytesDeltaSinceStall = health.proxyTxBytes >= watchdogTxBytesAtStallStart ? (health.proxyTxBytes - watchdogTxBytesAtStallStart) : 0
        let udpErrorsSinceStall = health.udpIOErrors >= watchdogUdpErrorsAtStallStart ? (health.udpIOErrors - watchdogUdpErrorsAtStallStart) : 0
        let wgHandshakeFailuresSinceStall = health.wgHandshakeFailures >= watchdogWgHandshakeFailuresAtStallStart ? (health.wgHandshakeFailures - watchdogWgHandshakeFailuresAtStallStart) : 0
        let proxyErrorsSinceStall = (activeGLaDOSNode != nil && health.proxyErrors >= watchdogProxyErrorsAtStallStart) ? (health.proxyErrors - watchdogProxyErrorsAtStallStart) : 0
        let inPostWakeWindow = watchdogPostWakeGraceUptime.map { now - $0 <= 25.0 } ?? false
        let hasTransportError = udpErrorsSinceStall >= 1 || wgHandshakeFailuresSinceStall >= 1 || proxyErrorsSinceStall >= 3
        let fastTransportFail = udpErrorsSinceStall >= 2 || proxyErrorsSinceStall >= 3
        let requiredStallDuration: TimeInterval = fastTransportFail ? 2.0 : (inPostWakeWindow ? (watchdogStage1RebuiltForStall ? 7.0 : 5.0) : (hasTransportError ? 10.0 : 15.0))
        let minTxDelta: UInt64 = watchdogStage1RebuiltForStall ? 6 : (inPostWakeWindow ? 5 : 10)
        let minTxBytesDelta: UInt64 = watchdogStage1RebuiltForStall ? 768 : (inPostWakeWindow ? 640 : 1536)
        let txStallSatisfied = (txDeltaSinceStall >= minTxDelta && txBytesDeltaSinceStall >= minTxBytesDelta)
            || txDeltaSinceStall >= (minTxDelta * 2)
        let bootNow = Self.monotonicBootSeconds()
        let effectiveZeroRxCount = (watchdogConsecutiveZeroRxFailovers > 0 && bootNow - watchdogLastZeroRxFailoverBootTime <= 900.0)
            ? watchdogConsecutiveZeroRxFailovers
            : 0
        let requiredFailoverCooldown: TimeInterval
        switch effectiveZeroRxCount {
        case 0: requiredFailoverCooldown = 20.0
        case 1: requiredFailoverCooldown = 60.0
        case 2: requiredFailoverCooldown = 180.0
        default: requiredFailoverCooldown = 600.0
        }
        guard let stallSince = watchdogStallSinceUptime,
              (txStallSatisfied || hasTransportError),
              now - stallSince >= requiredStallDuration,
              bootNow - watchdogLastFailoverUptime >= requiredFailoverCooldown else { return }

        let endpointKey = current.effectiveEndpointID
        if watchdogStage1HistoryEndpointID != endpointKey {
            watchdogStage1HistoryEndpointID = endpointKey
            watchdogStage1RebuildUptimes.removeAll(keepingCapacity: true)
        }
        WatchdogFlappingPolicy.prune(&watchdogStage1RebuildUptimes, now: bootNow)
        let flappingEscalation = preferences.autoFailover && WatchdogFlappingPolicy.shouldEscalateToStage2(
            priorRebuildUptimes: watchdogStage1RebuildUptimes,
            now: bootNow
        )

        // Stage 1: in-place transport rebuild before failing over to another node.
        // If the same endpoint already required >=2 rebuilds in the last 3 minutes (flapping),
        // escalate directly to Stage 2 auto-failover.
        if !watchdogStage1RebuiltForStall && !flappingEscalation {
            watchdogStage1RebuiltForStall = true
            watchdogStage1RebuildUptimes.append(bootNow)
            watchdogStallSinceUptime = now
            watchdogLastTxActivityUptime = now
            watchdogTxAtStallStart = health.proxyTxPackets
            watchdogTxBytesAtStallStart = health.proxyTxBytes
            watchdogUdpErrorsAtStallStart = health.udpIOErrors
            watchdogWgHandshakeFailuresAtStallStart = health.wgHandshakeFailures
            watchdogProxyErrorsAtStallStart = health.proxyErrors
            watchdogLastTxPackets = health.proxyTxPackets
            watchdogLastTxBytes = health.proxyTxBytes
            watchdogLastUdpIOErrors = health.udpIOErrors
            watchdogLastWgHandshakeFailures = health.wgHandshakeFailures
            watchdogLastProxyErrors = health.proxyErrors
            nativeL3?.reconnectForWake(reason: "watchdog-stage1", isExpensive: livePhysicalNetworkState().isExpensive, forceRebind: true)
            Diagnostics.record("watchdog stage-1 transport rebuild endpoint=\(endpointKey) recent=\(watchdogStage1RebuildUptimes.count)", process: "tunnel")
            return
        }

        // Stage 2: dual-primary failover (AnyTLS or Cloudflare WG/AWG) with exponential backoff (60s/180s/600s).
        if flappingEscalation {
            Diagnostics.record("watchdog stage-2 flapping escalation endpoint=\(endpointKey) stage1Count=\(watchdogStage1RebuildUptimes.count + 1)", process: "tunnel")
        }
        watchdogStage1RebuiltForStall = false
        watchdogStage1RebuildUptimes.removeAll(keepingCapacity: true)
        if let gladosNode = activeGLaDOSNode {
            if preferences.autoFailover {
                performAnyTLSInExtensionFailover(now: bootNow, currentNode: gladosNode, currentState: current)
            } else {
                watchdogStallSinceUptime = nil
                watchdogLastTxActivityUptime = 0
                watchdogLastFailoverUptime = bootNow
                recordZeroRxFailover(now: bootNow)
                nativeL3?.reconnectForWake(reason: "manual-anytls-blackhole", isExpensive: livePhysicalNetworkState().isExpensive)
                Diagnostics.record("in-extension manual AnyTLS blackhole reconnect node=glados:\(gladosNode.tag)", process: "tunnel")
            }
            return
        }
        if preferences.autoFailover {
            performInExtensionFailover(now: bootNow, current: current)
        } else {
            watchdogStallSinceUptime = nil
            watchdogLastTxActivityUptime = 0
            watchdogLastFailoverUptime = bootNow
            recordZeroRxFailover(now: bootNow)
            nativeL3?.reconnectForWake(reason: "manual-blackhole", isExpensive: livePhysicalNetworkState().isExpensive)
            Diagnostics.record("in-extension manual blackhole UDP reconnect endpoint=\(current.endpoint.id)", process: "tunnel")
        }
    }

    /// Evaluates sustained weak-network / node degradation (handshake failure bursts, open AnyTLS breaker,
    /// or persistent proxy DNS/error timeouts even when keepalive packets trickle through).
    private func evaluateNodeDegradationIfNeeded(
        health: RustV4Tunnel.HealthSnapshot,
        current: ActiveTunnelState,
        errStats preloadedErrStats: RustV4Tunnel.EngineErrorStats? = nil,
        anytlsOutbounds preloadedOutbounds: [AnyTLSOutboundMetrics]? = nil
    ) -> Bool {
        guard preferences.autoFailover else { return false }
        let bootNow = Self.monotonicBootSeconds()
        let errStats = preloadedErrStats ?? nativeL3?.errorStats() ?? .zero
        var anytlsBreakerOpen = false
        var anytlsHandshakeFailures: UInt64 = 0
        if let gladosNode = activeGLaDOSNode {
            let outbounds: [AnyTLSOutboundMetrics] = preloadedOutbounds ?? {
                guard let raw = nativeL3?.anytlsMetricsJSON(),
                      let data = raw.data(using: .utf8),
                      let decoded = try? JSONDecoder().decode([AnyTLSOutboundMetrics].self, from: data) else {
                    return []
                }
                return decoded
            }()
            let primary = outbounds.first(where: { $0.outboundID == 0 }) ?? outbounds.first(where: { $0.label == gladosNode.tag }) ?? outbounds.first
            if let primary {
                anytlsBreakerOpen = primary.breakerState.lowercased() == "open"
                anytlsHandshakeFailures = primary.handshakeFailures ?? 0
            }
        }
        let sample = NodeDegradationSample(
            bootNow: bootNow,
            endpointKey: current.effectiveEndpointID,
            isAnyTLS: activeGLaDOSNode != nil,
            proxyRxPackets: health.proxyRxPackets,
            proxyRxBytes: health.proxyRxBytes,
            wgHandshakeFailures: health.wgHandshakeFailures,
            dnsProxyTimeouts: errStats.dnsProxyTimeouts,
            proxyErrors: health.proxyErrors,
            anytlsPrimaryBreakerOpen: anytlsBreakerOpen,
            anytlsHandshakeFailures: anytlsHandshakeFailures
        )
        switch degradationTracker.evaluate(
            sample: sample,
            autoFailoverEnabled: preferences.autoFailover,
            physicalNetworkSatisfied: true
        ) {
        case .none:
            return false
        case .stage1Rebuild(let reason):
            let now = ProcessInfo.processInfo.systemUptime
            let endpointKey = current.effectiveEndpointID
            if watchdogStage1HistoryEndpointID != endpointKey {
                watchdogStage1HistoryEndpointID = endpointKey
                watchdogStage1RebuildUptimes.removeAll(keepingCapacity: true)
            }
            WatchdogFlappingPolicy.prune(&watchdogStage1RebuildUptimes, now: bootNow)
            if bootNow - watchdogLastFailoverUptime >= 20.0 && WatchdogFlappingPolicy.shouldEscalateToStage2(priorRebuildUptimes: watchdogStage1RebuildUptimes, now: bootNow) {
                watchdogStage1RebuiltForStall = false
                watchdogStage1RebuildUptimes.removeAll(keepingCapacity: true)
                Diagnostics.record("watchdog degradation stage-2 flapping escalation endpoint=\(endpointKey) reason=\(reason)", process: "tunnel")
                if let gladosNode = activeGLaDOSNode {
                    performAnyTLSInExtensionFailover(now: bootNow, currentNode: gladosNode, currentState: current)
                } else {
                    performInExtensionFailover(now: bootNow, current: current)
                }
                return true
            }
            watchdogStage1RebuiltForStall = true
            watchdogStage1RebuildUptimes.append(bootNow)
            watchdogStallSinceUptime = now
            watchdogLastTxActivityUptime = now
            watchdogTxAtStallStart = health.proxyTxPackets
            watchdogTxBytesAtStallStart = health.proxyTxBytes
            watchdogUdpErrorsAtStallStart = health.udpIOErrors
            watchdogWgHandshakeFailuresAtStallStart = health.wgHandshakeFailures
            watchdogProxyErrorsAtStallStart = health.proxyErrors
            watchdogLastTxPackets = health.proxyTxPackets
            watchdogLastTxBytes = health.proxyTxBytes
            watchdogLastUdpIOErrors = health.udpIOErrors
            watchdogLastWgHandshakeFailures = health.wgHandshakeFailures
            watchdogLastProxyErrors = health.proxyErrors
            nativeL3?.reconnectForWake(reason: "degradation-stage1", isExpensive: livePhysicalNetworkState().isExpensive, forceRebind: true)
            Diagnostics.record("watchdog degradation stage-1 rebuild endpoint=\(endpointKey) reason=\(reason) recent=\(watchdogStage1RebuildUptimes.count)", process: "tunnel")
            return true
        case .stage2Failover(let reason):
            watchdogStage1RebuiltForStall = false
            watchdogStage1RebuildUptimes.removeAll(keepingCapacity: true)
            Diagnostics.record("watchdog degradation stage-2 failover endpoint=\(current.effectiveEndpointID) reason=\(reason)", process: "tunnel")
            if let gladosNode = activeGLaDOSNode {
                performAnyTLSInExtensionFailover(now: bootNow, currentNode: gladosNode, currentState: current)
            } else {
                performInExtensionFailover(now: bootNow, current: current)
            }
            return true
        }
    }

    private func performAnyTLSInExtensionFailover(
        now: TimeInterval,
        currentNode: AnyTLSNode,
        currentState: ActiveTunnelState,
        attemptsRemaining: Int = 2
    ) {
        guard !isSleeping, !isNetworkSuspended, !isApplyingSettingsOrSwitching, livePhysicalNetworkState().satisfied, let nativeL3 else { return }
        let store = GLaDOSSubscriptionStore()
        let nodes = store.allNodes()
        let savedLatencies = store.loadLatencies()
        watchdogFailedEndpoints.pruneExpired(now: now)
        let sameGroupNodes: [AnyTLSNode] = store.resolvedGroups()
            .first(where: { $0.nodes.contains(where: { $0.id == currentNode.id }) })?.nodes ?? []
        let hasHealthySameGroupBackup = sameGroupNodes.contains {
            $0.id != currentNode.id && watchdogFailedEndpoints.entries[$0.id] == nil
        }
        let candidatePool = hasHealthySameGroupBackup ? sameGroupNodes : nodes
        guard let pick = watchdogFailedEndpoints.peekFailoverAnyTLSNode(
            in: candidatePool,
            currentID: currentNode.id,
            latencies: savedLatencies,
            now: now
        ) else {
            watchdogStallSinceUptime = nil
            watchdogLastTxActivityUptime = 0
            watchdogLastFailoverUptime = now
            recordZeroRxFailover(now: now)
            postTunnelAlert(
                key: "node_blackhole_exhausted",
                title: "当前节点疑似阻断",
                body: "未找到可用备用节点，正在尝试重连；若持续无法访问请手动切换。",
                cooldownSeconds: 300
            )
            nativeL3.reconnectForWake(reason: "anytls-single-node-blackhole", isExpensive: livePhysicalNetworkState().isExpensive)
            return
        }
        let nextNode = pick.node
        let exhaustedHealthyPool = pick.exhaustedHealthyPool
        watchdogStallSinceUptime = nil
        watchdogLastTxActivityUptime = 0
        let expectedCurrentID = currentNode.id
        let gen = self.lifecycleGeneration
        let scheduleCascadeRetry: () -> Void = { [weak self] in
            guard let self, attemptsRemaining > 1 else { return }
            self.queue.asyncAfter(deadline: .now() + .milliseconds(300)) { [weak self] in
                guard let self, self.lifecycleGeneration == gen, !self.isSleeping, !self.isNetworkSuspended,
                      self.livePhysicalNetworkState().satisfied,
                      self.activeGLaDOSNode?.id == expectedCurrentID else { return }
                self.performAnyTLSInExtensionFailover(
                    now: Self.monotonicBootSeconds(),
                    currentNode: currentNode,
                    currentState: currentState,
                    attemptsRemaining: attemptsRemaining - 1
                )
            }
        }
        TunnelNetworkSettings.resolveServerIPsAsync(nextNode.server, callbackQueue: queue) { [weak self] resolvedIPs in
            guard let self, self.lifecycleGeneration == gen, !self.isSleeping, !self.isNetworkSuspended,
                  self.livePhysicalNetworkState().satisfied, let nativeL3 = self.nativeL3,
                  self.activeGLaDOSNode?.id == expectedCurrentID else { return }
            let trimmedNextHost = nextNode.server.trimmingCharacters(in: .whitespacesAndNewlines)
            let isLiteralNextIP = IPAddressFamily.ipv4.contains(trimmedNextHost) || IPAddressFamily.ipv6.contains(trimmedNextHost)
            guard isLiteralNextIP || !resolvedIPs.isEmpty else {
                // DNS resolution failure (especially in global mode during handover or primary outage)
                // reflects local DNS reachability rather than a broken backup node; do not blacklist
                // healthy backup nodes or cascade-poison the entire group.
                Diagnostics.record("in-extension AnyTLS failover deferred: dns_unresolved host=\(trimmedNextHost)", process: "tunnel")
                nativeL3.reconnectForWake(reason: "anytls-failover-dns-recover", isExpensive: self.livePhysicalNetworkState().isExpensive)
                return
            }
            guard !self.isSettingsOutcomeBlocked() else {
                Diagnostics.record("in-extension AnyTLS failover aborted: settings_blocked", process: "tunnel")
                return
            }
            guard !self.isApplyingSettingsOrSwitching else {
                Diagnostics.record("in-extension AnyTLS failover deferred: settings_busy", process: "tunnel")
                scheduleCascadeRetry()
                return
            }
            let isCellular = self.lastPathExpensive ?? (self.defaultPath?.isExpensive ?? false)
            let mtu = self.effectiveTunnelMTU(for: self.preferences, isCellular: isCellular)
            guard let nextPlan = autoreleasepool(invoking: {
                try? TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
                    node: nextNode, mtu: mtu, preferences: self.preferences,
                    policy: try self.loadActivePolicy(), systemDNS: self.currentSystemDNSServers(for: self.preferences), resolvedServerIPs: resolvedIPs,
                    dynamicDirectIPv4s: nativeL3.directRouteIPs(), useL4FakeIP: true
                )
            }) else {
                self.watchdogFailedEndpoints.markFailed([nextNode.id], now: Self.monotonicBootSeconds())
                Diagnostics.record("in-extension AnyTLS failover aborted: plan_failed", process: "tunnel")
                scheduleCascadeRetry()
                return
            }
            let previousSettings = self.installedSettings
            self.isApplyingSettingsOrSwitching = true
            self.applyNetworkSettings(nextPlan.settings) { [weak self] result in
                guard let self, self.lifecycleGeneration == gen else { return }
                guard let l3 = self.nativeL3 else {
                    self.finishApplyingSettingsOrSwitching()
                    return
                }
                guard case .success = result else {
                    self.finishApplyingSettingsOrSwitching()
                    Diagnostics.record("in-extension AnyTLS failover aborted: apply_settings_failed", process: "tunnel")
                    return
                }
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    let rc = l3.switchAnyTLSNode(nextNode, resolvedIPs: resolvedIPs)
                    guard let self else { return }
                    self.queue.async { [weak self] in
                        guard let self, self.lifecycleGeneration == gen else { return }
                        if rc == 0 {
                            l3.configureMTU(mtu)
                            self.appliedMTU = mtu
                            let switchNow = Self.monotonicBootSeconds()
                            if exhaustedHealthyPool {
                                self.watchdogFailedEndpoints.reset()
                            }
                            self.watchdogFailedEndpoints.markFailed([currentNode.id], now: switchNow)
                            self.watchdogLastFailoverUptime = switchNow
                            self.watchdogPostWakeGraceUptime = nil
                            self.degradationTracker.recordHandoverOrWake(bootNow: switchNow)
                            self.recordZeroRxFailover(now: switchNow)
                            self.installedSettings = nextPlan.settings
                            self.activeRouteMode = nextPlan.mode
                            self.activeIncludedRoutes = nextPlan.includedCount
                            self.activeExcludedRoutes = nextPlan.excludedCount
                            self.activeGLaDOSNode = nextNode
                            let h = l3.healthSnapshot()
                            self.watchdogLastTxPackets = h.proxyTxPackets
                            self.watchdogLastRxPackets = h.proxyRxPackets
                            self.watchdogLastTxBytes = h.proxyTxBytes
                            self.watchdogLastRxBytes = h.proxyRxBytes
                            self.watchdogLastUdpIOErrors = h.udpIOErrors
                                        self.watchdogLastWgHandshakeFailures = h.wgHandshakeFailures
                                        self.watchdogLastProxyErrors = h.proxyErrors
                            self.watchdogStallSinceUptime = nil
                            self.watchdogLastTxActivityUptime = 0
                            self.watchdogStage1RebuiltForStall = false
                            let baseState = self.runtimeState ?? currentState
                            let nextState = baseState.selectingGLaDOS(nextNode, requestID: UUID(), settings: self.preferences)
                            self.runtimeState = nextState
                            try? self.runtimeStore.save(nextState)
                            self.finishApplyingSettingsOrSwitching()
                            self.postTunnelAlert(
                                key: "failover_switched",
                                title: "节点已自动切换",
                                body: "原节点 \(currentNode.tag) 不可用，已切换至 \(nextNode.tag)",
                                cooldownSeconds: 120
                            )
                            Diagnostics.record("in-extension AnyTLS blackhole failover glados:\(currentNode.tag) -> glados:\(nextNode.tag) ips=\(resolvedIPs.count)", process: "tunnel")
                        } else {
                            if !self.isSleeping && !self.isNetworkSuspended && self.livePhysicalNetworkState().satisfied {
                                self.watchdogFailedEndpoints.markFailed([nextNode.id], now: Self.monotonicBootSeconds())
                            }
                            Diagnostics.record("in-extension AnyTLS blackhole failover failed rc=\(rc), rolling back OS routes", process: "tunnel")
                            if let previousSettings {
                                self.applyNetworkSettings(previousSettings) { [weak self] rollbackResult in
                                    guard let self, self.lifecycleGeneration == gen else { return }
                                    self.finishApplyingSettingsOrSwitching()
                                    if case .failure(let rbErr) = rollbackResult {
                                        self.settingsOutcomeUnknown = true
                                        self.settingsOutcomeUnknownSince = ProcessInfo.processInfo.systemUptime
                                        Diagnostics.record("in-extension AnyTLS failover route rollback failed: \(rbErr.localizedDescription)", process: "tunnel")
                                        self.cancelTunnelOnce(WARPError.message("AnyTLS 故障转移路由回滚失败，隧道已安全断开。"))
                                        return
                                    }
                                    scheduleCascadeRetry()
                                }
                            } else {
                                self.finishApplyingSettingsOrSwitching()
                                scheduleCascadeRetry()
                            }
                        }
                    }
                }
            }
        }
    }

    private func performInExtensionFailover(now: TimeInterval, current: ActiveTunnelState, attemptsRemaining: Int = 2) {
        guard !isSleeping, !isNetworkSuspended, livePhysicalNetworkState().satisfied, let account = activeAccount else { return }
        if let fresh = try? NodeCacheStore().load(for: preferences),
           fresh.canExport(for: account, family: preferences.addressFamily),
           !fresh.results.isEmpty {
            runningCache = fresh
        }
        guard !isApplyingSettingsOrSwitching else { return }
        guard let livePolicy = try? loadActivePolicy() else { return }
        let currentID = current.endpoint.id
        guard let cache = runningCache,
              let nextEndpoint = watchdogFailedEndpoints.selectFailoverCandidate(
                  in: cache.results.map(\.endpoint),
                  current: current.endpoint,
                  preferences: preferences,
                  now: now
              ) else {
            watchdogStallSinceUptime = nil
            watchdogLastTxActivityUptime = 0
            watchdogLastFailoverUptime = now
            recordZeroRxFailover(now: now)
            Diagnostics.record("in-extension blackhole: no alternate WARP candidate; forcing socket reconnect", process: "tunnel")
            postTunnelAlert(
                key: "node_blackhole_exhausted",
                title: "当前节点疑似阻断",
                body: "未找到可用备用节点，正在尝试重连；若持续无法访问请手动切换。",
                cooldownSeconds: 300
            )
            nativeL3?.reconnectForWake(reason: "warp-single-node-blackhole", isExpensive: livePhysicalNetworkState().isExpensive)
            return
        }
        watchdogStallSinceUptime = nil
        watchdogLastTxActivityUptime = 0
        let nextState = current.selecting(nextEndpoint, automatic: current.automatic, requestID: UUID(), settings: preferences)
        let gen = self.lifecycleGeneration
        commit(nextState, policy: livePolicy, targetAccount: account) { [weak self] result in
            guard let self, self.lifecycleGeneration == gen else { return }
            switch result {
            case .success:
                let switchNow = Self.monotonicBootSeconds()
                self.watchdogFailedEndpoints.touchFailed(currentID, now: switchNow)
                self.watchdogLastFailoverUptime = switchNow
                self.watchdogPostWakeGraceUptime = nil
                self.degradationTracker.recordHandoverOrWake(bootNow: switchNow)
                self.recordZeroRxFailover(now: switchNow)
                self.postTunnelAlert(
                    key: "failover_switched",
                    title: "节点已自动切换",
                    body: "原节点 \(currentID) 异常，已切换至 \(nextEndpoint.id)",
                    cooldownSeconds: 120
                )
                Diagnostics.record("in-extension blackhole failover \(currentID) -> \(nextEndpoint.id)", process: "tunnel")
            case .failure(let error):
                Diagnostics.record("in-extension blackhole failover failed: \(error.localizedDescription)", process: "tunnel")
                if (error as? TunnelSwitchFailure)?.restored == false {
                    self.cancelTunnelOnce(error)
                    return
                }
                guard !self.isSleeping, !self.isNetworkSuspended, self.livePhysicalNetworkState().satisfied else { return }
                let failNow = Self.monotonicBootSeconds()
                self.watchdogFailedEndpoints.markFailed([nextEndpoint.id], now: failNow)
                if attemptsRemaining > 1 {
                    let liveState = self.runtimeState ?? current
                    self.queue.asyncAfter(deadline: .now() + .milliseconds(300)) { [weak self] in
                        guard let self, self.lifecycleGeneration == gen,
                              !self.isSleeping, !self.isNetworkSuspended, self.livePhysicalNetworkState().satisfied else { return }
                        self.performInExtensionFailover(
                            now: Self.monotonicBootSeconds(),
                            current: self.runtimeState ?? liveState,
                            attemptsRemaining: attemptsRemaining - 1
                        )
                    }
                }
            }
        }
    }

    private func checkAndApplyExternalRoutingChanges(forceHeaderCheck: Bool = false, completion: ((Result<Void, Error>) -> Void)? = nil) {
        if !isSleeping && (isNetworkSuspended || isEngineSleeping) && !isApplyingSettingsOrSwitching {
            _ = resumeIfSuspendedWithLivePhysicalNetwork(reason: "routing-change-resume")
        }
        if let gladosNode = activeGLaDOSNode {
            guard !isSleeping, !isNetworkSuspended, !isSettingsOutcomeBlocked(), !isApplyingSettingsOrSwitching, !isResolvingExternalRouting, let nativeL3 else {
                completion?(.failure(WARPError.message("busy_or_suspended")))
                return
            }
            let compiledMod = SplitRuleLogStore.shared.compiledModDate()
            let settingsMod = SplitRuleLogStore.shared.settingsModDate()
            let shouldCheckHeader = preferences.routing.mode == .split
                && (forceHeaderCheck || compiledMod != lastCompiledModDate || maintenanceTickCount % 15 == 0)
            let headerChanged = shouldCheckHeader && (try? SplitRuleStore.shared.currentRevision()) != activePolicyRevision
            guard headerChanged || compiledMod != lastCompiledModDate || settingsMod != lastSettingsModDate else {
                completion?(.success(()))
                return
            }
            let modKey = "\(compiledMod?.timeIntervalSince1970 ?? 0)|\(settingsMod?.timeIntervalSince1970 ?? 0)|\(headerChanged)"
            if modKey != externalRoutingLastModKey {
                externalRoutingFailCount = 0
                externalRoutingNextRetryUptime = 0
            }
            let nowUptime = ProcessInfo.processInfo.systemUptime
            if !forceHeaderCheck && externalRoutingFailCount > 0 && nowUptime < externalRoutingNextRetryUptime {
                completion?(.failure(WARPError.message("backoff")))
                return
            }
            if let latest = try? UserSettings.load() {
                var desired = preferences
                desired.routing = latest.routing
                desired.mtu = latest.mtu
                desired.privacyMode = latest.privacyMode
                desired.customDNS = latest.customDNS
                desired.customDNSEntries = latest.customDNSEntries
                desired.customDirectDNS = latest.customDirectDNS
                desired.directDNSPort53Escape = latest.directDNSPort53Escape
                desired.selectedDNSID = latest.selectedDNSID
                desired.doNotSetDNS = latest.doNotSetDNS
                desired.autoFailover = latest.autoFailover
                desired.trafficStatsEnabled = latest.trafficStatsEnabled
                desired.trafficDisplayPeriod = latest.trafficDisplayPeriod
                desired.trafficBillingDay = latest.trafficBillingDay
                desired.trafficSplitNetworkType = latest.trafficSplitNetworkType
                desired.anytlsQUICPolicy = latest.anytlsQUICPolicy
                desired.awgI1Preset = latest.awgI1Preset
                desired.language = latest.language
                desired.notificationSettings = latest.notificationSettings
                let compiledRelevant = desired.routing.mode != .global || preferences.routing.mode != .global
                if !headerChanged, (!compiledRelevant || compiledMod == lastCompiledModDate),
                   desired.routing == preferences.routing,
                   desired.mtu == preferences.mtu,
                   desired.privacyMode == preferences.privacyMode,
                   desired.customDNS == preferences.customDNS,
                   desired.customDNSEntries == preferences.customDNSEntries,
                   desired.customDirectDNS == preferences.customDirectDNS,
                   desired.directDNSPort53Escape == preferences.directDNSPort53Escape,
                   desired.selectedDNSID == preferences.selectedDNSID,
                   desired.doNotSetDNS == preferences.doNotSetDNS {
                    if !compiledRelevant {
                        self.lastCompiledModDate = compiledMod
                    }
                    if desired.anytlsQUICPolicy != preferences.anytlsQUICPolicy {
                        let rc = nativeL3.updateAnyTLSQUICPolicy(desired.anytlsQUICPolicy)
                        if rc != 0 {
                            desired.anytlsQUICPolicy = preferences.anytlsQUICPolicy
                        }
                    }
                    nativeL3.updatePreferences(desired)
                    self.preferences = desired
                    if var state = self.runtimeState {
                        state.settings = desired
                        self.runtimeState = state
                        try? self.runtimeStore.save(state)
                    }
                    self.lastSettingsModDate = settingsMod
                    completion?(.success(()))
                    return
                }
                let gen = lifecycleGeneration
                let desiredSettings = desired
                isResolvingExternalRouting = true
                TunnelNetworkSettings.resolveServerIPsAsync(gladosNode.server, callbackQueue: queue) { [weak self] resolvedIPs in
                    guard let self else {
                        completion?(.failure(WARPError.message("superseded")))
                        return
                    }
                    guard self.lifecycleGeneration == gen,
                          !self.isSleeping,
                          !self.isNetworkSuspended,
                          !self.isSettingsOutcomeBlocked(),
                          !self.isApplyingSettingsOrSwitching,
                          self.activeGLaDOSNode?.id == gladosNode.id,
                          let currentL3 = self.nativeL3 else {
                        if self.lifecycleGeneration == gen {
                            self.isResolvingExternalRouting = false
                            self.drainNextPendingWorkIfIdle()
                        }
                        completion?(.failure(WARPError.message("superseded_or_busy")))
                        return
                    }
                    let scheduleBackoff: () -> Void = {
                        self.externalRoutingFailCount += 1
                        let delays: [TimeInterval] = [4.0, 12.0, 30.0]
                        let delay = delays[min(self.externalRoutingFailCount - 1, delays.count - 1)]
                        self.externalRoutingNextRetryUptime = ProcessInfo.processInfo.systemUptime + delay
                        self.externalRoutingLastModKey = modKey
                    }
                    let applyPlan: () -> Void = { [weak self] in
                        guard let self, self.lifecycleGeneration == gen else {
                            completion?(.failure(WARPError.message("superseded")))
                            return
                        }
                        self.isResolvingExternalRouting = false
                        guard
                              !self.isSleeping,
                              !self.isNetworkSuspended,
                              !self.isSettingsOutcomeBlocked(),
                              !self.isApplyingSettingsOrSwitching,
                              self.activeGLaDOSNode?.id == gladosNode.id,
                              let currentL3 = self.nativeL3 else {
                            self.drainNextPendingWorkIfIdle()
                            completion?(.failure(WARPError.message("busy_or_suspended")))
                            return
                        }
                        let loaded: (ProviderRoutingPolicy, TunnelRoutePlan, Int)? = autoreleasepool {
                            guard let policy = try? ProviderRoutingPolicy.load(mode: desiredSettings.routing.mode, verifyDigest: false) else { return nil }
                            let isCellular = self.lastPathExpensive ?? (self.defaultPath?.isExpensive ?? false)
                            let mtu = self.effectiveTunnelMTU(for: desiredSettings, isCellular: isCellular)
                            guard let plan = try? TunnelNetworkSettings.makeAnyTLSNativeL3Plan(
                                node: gladosNode, mtu: mtu, preferences: desiredSettings, policy: policy, systemDNS: self.currentSystemDNSServers(for: desiredSettings),
                                resolvedServerIPs: resolvedIPs,
                                dynamicDirectIPv4s: currentL3.directRouteIPs(), useL4FakeIP: true
                            ) else { return nil }
                            return (policy, plan, mtu)
                        }
                        guard let (policy, plan, mtu) = loaded else {
                            scheduleBackoff()
                            self.drainNextPendingWorkIfIdle()
                            completion?(.failure(WARPError.message("plan_failed")))
                            return
                        }
                        let oldDNS = TunnelNetworkSettings.effectiveDNSServers(for: self.preferences)
                        let previousMode = self.preferences.routing.mode
                        let modeChanged = previousMode != desiredSettings.routing.mode
                        let previousSettings = self.installedSettings
                        // Allow union(oldDNS, newDNS) BEFORE applying NE settings so Rust never REFUSEs queries during transition.
                        currentL3.configurePrivacy(preferences: desiredSettings, extraAllowedDNS: oldDNS)
                        self.isApplyingSettingsOrSwitching = true
                        self.applyNetworkSettingsWithOptionalReset(plan.settings, resetFirst: modeChanged) { [weak self] result in
                            guard let self, self.lifecycleGeneration == gen else {
                                completion?(.failure(WARPError.message("superseded")))
                                return
                            }
                            switch result {
                            case .success:
                                self.finishApplyingSettingsOrSwitching()
                                guard let l3 = self.nativeL3 else {
                                    completion?(.failure(WARPError.message("stopped")))
                                    return
                                }
                                self.externalRoutingFailCount = 0
                                self.externalRoutingNextRetryUptime = 0
                                self.externalRoutingLastModKey = ""
                                self.preferences = desiredSettings
                                if modeChanged {
                                    Diagnostics.record("AnyTLS routing mode changed \(previousMode.rawValue) -> \(desiredSettings.routing.mode.rawValue) route=\(plan.mode.summary)", process: "tunnel")
                                }
                                self.setActivePolicy(policy)
                                l3.configureMTU(mtu)
                                self.appliedMTU = mtu
                                self.installedSettings = plan.settings
                                self.activeRouteMode = plan.mode
                                self.activeIncludedRoutes = plan.includedCount
                                self.activeExcludedRoutes = plan.excludedCount
                                if var state = self.runtimeState {
                                    state.settings = desiredSettings
                                    state.routingRevision = policy.revision
                                    state.revision &+= 1
                                    self.runtimeState = state
                                    try? self.runtimeStore.save(state)
                                }
                                l3.installPolicy(policy, preferences: desiredSettings)
                                l3.configurePrivacy(preferences: desiredSettings)
                                self.lastCompiledModDate = compiledMod
                                self.lastSettingsModDate = settingsMod
                                completion?(.success(()))
                            case .failure(let error):
                                self.nativeL3?.configurePrivacy(preferences: self.preferences)
                                self.externalRoutingFailCount += 1
                                let delays: [TimeInterval] = [4.0, 12.0, 30.0]
                                let delay = delays[min(self.externalRoutingFailCount - 1, delays.count - 1)]
                                self.externalRoutingNextRetryUptime = ProcessInfo.processInfo.systemUptime + delay
                                self.externalRoutingLastModKey = modKey
                                if modeChanged, !self.isSettingsOutcomeBlocked(), let previousSettings {
                                    self.applyNetworkSettings(previousSettings) { [weak self] rollbackResult in
                                        guard let self, self.lifecycleGeneration == gen else {
                                            completion?(.failure(error))
                                            return
                                        }
                                        self.finishApplyingSettingsOrSwitching()
                                        if case .failure(let rbErr) = rollbackResult {
                                            self.settingsOutcomeUnknown = true
                                            self.settingsOutcomeUnknownSince = ProcessInfo.processInfo.systemUptime
                                            Diagnostics.record("AnyTLS mode-switch route rollback failed: \(rbErr.localizedDescription)", process: "tunnel")
                                            self.cancelTunnelOnce(WARPError.message("AnyTLS 路由模式回滚失败，隧道已安全断开。"))
                                        }
                                        completion?(.failure(error))
                                    }
                                } else {
                                    self.finishApplyingSettingsOrSwitching()
                                    if modeChanged && self.isSettingsOutcomeBlocked() {
                                        Diagnostics.record("AnyTLS mode-switch left OS routing unknown; recycling tunnel safely", process: "tunnel")
                                        self.cancelTunnelOnce(WARPError.message("AnyTLS 路由模式切换超时，隧道已安全断开。"))
                                    }
                                    completion?(.failure(error))
                                }
                            }
                        }
                    }
                    if let customDNSHost = desiredSettings.unresolvedCustomDNSHostname,
                       TunnelNetworkSettings.cachedServerIPs(customDNSHost).isEmpty {
                        TunnelNetworkSettings.resolveServerIPsAsync(customDNSHost, callbackQueue: self.queue) { _ in
                            applyPlan()
                        }
                    } else {
                        applyPlan()
                    }
                }
            } else {
                completion?(.failure(WARPError.message("settings_load_failed")))
            }
            return
        }
        guard !isSleeping, !isNetworkSuspended, !isSettingsOutcomeBlocked(), !isApplyingSettingsOrSwitching, !isResolvingExternalRouting, let current = runtimeState else {
            completion?(.failure(WARPError.message("busy_or_suspended")))
            return
        }
        let compiledMod = SplitRuleLogStore.shared.compiledModDate()
        let settingsMod = SplitRuleLogStore.shared.settingsModDate()
        do {
            // Gate 40-byte header reads on mtime change with a low-frequency fallback (~30s active)
            // to catch same-second atomic replacements without opening policy-v1.idx every 2s.
            let shouldCheckHeader = preferences.routing.mode == .split
                && (forceHeaderCheck || compiledMod != lastCompiledModDate || maintenanceTickCount % 15 == 0)
            let headerChanged = shouldCheckHeader && (try? SplitRuleStore.shared.currentRevision()) != activePolicyRevision
            guard headerChanged || compiledMod != lastCompiledModDate || settingsMod != lastSettingsModDate else {
                completion?(.success(()))
                return
            }
            // Defer periodic maintenance auto-reload for 1.2s after a fresh settings.json write
            // so the foreground App's 350ms debounced hotSwitch IPC owns the switch without racing.
            if !forceHeaderCheck, !headerChanged, compiledMod == lastCompiledModDate,
               let sm = settingsMod {
                let age = Date().timeIntervalSince(sm)
                if age >= 0 && age < 1.2 {
                    completion?(.success(()))
                    return
                }
            }
            let modKey = "warp|\(compiledMod?.timeIntervalSince1970 ?? 0)|\(settingsMod?.timeIntervalSince1970 ?? 0)|\(headerChanged)"
            if modKey != externalRoutingLastModKey {
                externalRoutingFailCount = 0
                externalRoutingNextRetryUptime = 0
            }
            if !forceHeaderCheck && externalRoutingFailCount > 0 && ProcessInfo.processInfo.systemUptime < externalRoutingNextRetryUptime {
                completion?(.failure(WARPError.message("backoff")))
                return
            }
            let latest = try UserSettings.load()
            var desired = preferences
            desired.routing = latest.routing
            desired.mtu = latest.mtu
            desired.privacyMode = latest.privacyMode
            desired.customDNS = latest.customDNS
            desired.customDNSEntries = latest.customDNSEntries
            desired.customDirectDNS = latest.customDirectDNS
            desired.directDNSPort53Escape = latest.directDNSPort53Escape
            desired.selectedDNSID = latest.selectedDNSID
            desired.doNotSetDNS = latest.doNotSetDNS
            desired.autoFailover = latest.autoFailover
            desired.trafficStatsEnabled = latest.trafficStatsEnabled
            desired.trafficDisplayPeriod = latest.trafficDisplayPeriod
            desired.trafficBillingDay = latest.trafficBillingDay
            desired.trafficSplitNetworkType = latest.trafficSplitNetworkType
            desired.anytlsQUICPolicy = latest.anytlsQUICPolicy
            desired.awgI1Preset = latest.awgI1Preset
            desired.language = latest.language
            desired.notificationSettings = latest.notificationSettings
            if !headerChanged, compiledMod == lastCompiledModDate,
               desired.routing == preferences.routing,
               desired.mtu == preferences.mtu,
               desired.privacyMode == preferences.privacyMode,
               desired.customDNS == preferences.customDNS,
               desired.customDNSEntries == preferences.customDNSEntries,
               desired.customDirectDNS == preferences.customDirectDNS,
               desired.directDNSPort53Escape == preferences.directDNSPort53Escape,
               desired.selectedDNSID == preferences.selectedDNSID,
               desired.doNotSetDNS == preferences.doNotSetDNS {
                if desired.anytlsQUICPolicy != preferences.anytlsQUICPolicy, let l3 = nativeL3 {
                    let rc = l3.updateAnyTLSQUICPolicy(desired.anytlsQUICPolicy)
                    if rc != 0 {
                        desired.anytlsQUICPolicy = preferences.anytlsQUICPolicy
                    }
                }
                nativeL3?.updatePreferences(desired)
                self.preferences = desired
                if var state = self.runtimeState {
                    state.settings = desired
                    self.runtimeState = state
                    try? self.runtimeStore.save(state)
                }
                self.lastSettingsModDate = settingsMod
                completion?(.success(()))
                return
            }
            let policy = try autoreleasepool { try headerChanged ? ProviderRoutingPolicy.load(mode: desired.routing.mode, verifyDigest: false) : policyForUpdate(desired.routing, indexStamp: compiledMod) }
            if current.settings != desired || current.routingRevision != policy.revision {
                let gen = lifecycleGeneration
                let desiredSettings = desired
                let runCommit: () -> Void = { [weak self] in
                    guard let self, self.lifecycleGeneration == gen else {
                        completion?(.failure(WARPError.message("superseded")))
                        return
                    }
                    self.isResolvingExternalRouting = false
                    guard
                          !self.isSleeping,
                          !self.isNetworkSuspended,
                          !self.isSettingsOutcomeBlocked(),
                          !self.isApplyingSettingsOrSwitching,
                          let liveCurrent = self.runtimeState else {
                        self.drainNextPendingWorkIfIdle()
                        completion?(.failure(WARPError.message("busy_or_suspended")))
                        return
                    }
                    let next = ActiveTunnelState(sessionID: liveCurrent.sessionID, startedAt: liveCurrent.startedAt,
                        endpoint: liveCurrent.endpoint, settings: desiredSettings, automatic: liveCurrent.automatic,
                        revision: liveCurrent.revision + 1, lastRequestID: liveCurrent.lastRequestID,
                        tunOpenCount: liveCurrent.tunOpenCount, routingRevision: policy.revision)
                    self.commit(next, policy: policy) { [weak self] result in
                        guard let self, self.lifecycleGeneration == gen else {
                            completion?(.failure(WARPError.message("superseded")))
                            return
                        }
                        switch result {
                        case .success:
                            self.externalRoutingFailCount = 0
                            self.externalRoutingNextRetryUptime = 0
                            self.externalRoutingLastModKey = ""
                            self.lastCompiledModDate = compiledMod
                            self.lastSettingsModDate = settingsMod
                            completion?(.success(()))
                        case .failure(let error):
                            self.externalRoutingFailCount += 1
                            let delays: [TimeInterval] = [4.0, 12.0, 30.0]
                            let delay = delays[min(self.externalRoutingFailCount - 1, delays.count - 1)]
                            self.externalRoutingNextRetryUptime = ProcessInfo.processInfo.systemUptime + delay
                            self.externalRoutingLastModKey = modKey
                            if (error as? TunnelSwitchFailure)?.restored == false { self.cancelTunnelOnce(error) }
                            Diagnostics.record("auto-reload routing failed: \(error.localizedDescription)", process: "tunnel")
                            completion?(.failure(error))
                        }
                        if !self.isApplyingSettingsOrSwitching {
                            self.drainNextPendingWorkIfIdle()
                        }
                    }
                }
                if let customDNSHost = desired.unresolvedCustomDNSHostname,
                   TunnelNetworkSettings.cachedServerIPs(customDNSHost).isEmpty {
                    isResolvingExternalRouting = true
                    TunnelNetworkSettings.resolveServerIPsAsync(customDNSHost, callbackQueue: queue) { _ in
                        runCommit()
                    }
                } else {
                    runCommit()
                }
            } else {
                externalRoutingFailCount = 0
                externalRoutingNextRetryUptime = 0
                externalRoutingLastModKey = ""
                lastCompiledModDate = compiledMod
                lastSettingsModDate = settingsMod
                completion?(.success(()))
            }
        } catch {
            externalRoutingFailCount += 1
            let delays: [TimeInterval] = [4.0, 12.0, 30.0]
            let delay = delays[min(externalRoutingFailCount - 1, delays.count - 1)]
            let shouldCheckHeaderCatch = preferences.routing.mode == .split
                && (compiledMod != lastCompiledModDate || maintenanceTickCount % 15 == 0)
            let headerChangedCatch = shouldCheckHeaderCatch && (try? SplitRuleStore.shared.currentRevision()) != activePolicyRevision
            externalRoutingNextRetryUptime = ProcessInfo.processInfo.systemUptime + delay
            externalRoutingLastModKey = "warp|\(compiledMod?.timeIntervalSince1970 ?? 0)|\(settingsMod?.timeIntervalSince1970 ?? 0)|\(headerChangedCatch)"
            if (error as? TunnelSwitchFailure)?.restored == false { cancelTunnelOnce(error) }
            Diagnostics.record("auto-reload routing failed: \(error.localizedDescription)", process: "tunnel")
            completion?(.failure(error))
        }
    }

    private func policyForUpdate(_ desired: RoutingPreferences, indexStamp: Date?) throws -> ProviderRoutingPolicy {
        if desired.mode == preferences.routing.mode && (desired.mode == .global || indexStamp == lastCompiledModDate) {
            return try loadActivePolicy()
        }
        return try ProviderRoutingPolicy.load(mode: desired.mode, verifyDigest: false)
    }

    private func syncTrafficResetToken(_ token: String?) {
        lastTrafficResetToken = token
        let s = nativeL3?.snapshot()
        lastFlushedSessionRx = s?.rxBytes ?? 0
        lastFlushedSessionTx = s?.txBytes ?? 0
        cachedTrafficStats = TrafficStatsStore.shared.load()
        hasUnpersistedTrafficBytes = false
        pendingPersistWifiRx = 0; pendingPersistWifiTx = 0; pendingPersistCellRx = 0; pendingPersistCellTx = 0
    }

    @discardableResult
    private func currentTrafficStats(persist: Bool) -> TrafficStats {
        let resetMod = TrafficStatsStore.shared.resetTokenModDate()
        if resetMod != lastTrafficResetTokenModDate {
            lastTrafficResetTokenModDate = resetMod
            let currentResetToken = TrafficStatsStore.shared.readResetToken()
            if currentResetToken != lastTrafficResetToken {
                syncTrafficResetToken(currentResetToken)
            }
        }
        let s = nativeL3?.snapshot()
        let sessionRx = s?.rxBytes ?? 0
        let sessionTx = s?.txBytes ?? 0
        let rxDelta = sessionRx >= lastFlushedSessionRx ? sessionRx - lastFlushedSessionRx : 0
        let txDelta = sessionTx >= lastFlushedSessionTx ? sessionTx - lastFlushedSessionTx : 0
        lastFlushedSessionRx = sessionRx
        lastFlushedSessionTx = sessionTx
        cachedTrafficStats = cachedTrafficStats.normalized()
        if preferences.trafficStatsEnabled && (rxDelta > 0 || txDelta > 0) {
            let isCellular = lastPathExpensive ?? (defaultPath?.isExpensive ?? false)
            cachedTrafficStats.add(rxDelta: rxDelta, txDelta: txDelta, isCellular: isCellular)
            if isCellular {
                pendingPersistCellRx &+= rxDelta
                pendingPersistCellTx &+= txDelta
            } else {
                pendingPersistWifiRx &+= rxDelta
                pendingPersistWifiTx &+= txDelta
            }
            hasUnpersistedTrafficBytes = true
        }
        if persist && hasUnpersistedTrafficBytes {
            let res = TrafficStatsStore.shared.commitExtensionDeltasAtomically(
                expectedResetToken: lastTrafficResetToken,
                wifiRx: pendingPersistWifiRx,
                wifiTx: pendingPersistWifiTx,
                cellRx: pendingPersistCellRx,
                cellTx: pendingPersistCellTx
            )
            if res.didPersist {
                if let fresh = res.stats { cachedTrafficStats = fresh }
                if res.resetDetected {
                    lastTrafficResetToken = res.currentToken
                    lastTrafficResetTokenModDate = TrafficStatsStore.shared.resetTokenModDate()
                }
                pendingPersistWifiRx = 0
                pendingPersistWifiTx = 0
                pendingPersistCellRx = 0
                pendingPersistCellTx = 0
                hasUnpersistedTrafficBytes = false
            }
        }
        return cachedTrafficStats
    }

    private func isSettingsOutcomeBlocked() -> Bool {
        guard settingsOutcomeUnknown else { return false }
        let elapsed = ProcessInfo.processInfo.systemUptime - settingsOutcomeUnknownSince
        if elapsed >= 15.0 {
            settingsOutcomeUnknown = false
            Diagnostics.record("setTunnelNetworkSettings cooldown elapsed; attempting recovery probe", process: "tunnel")
            return false
        }
        return true
    }

    private func applyNetworkSettingsWithOptionalReset(
        _ settings: NEPacketTunnelNetworkSettings,
        resetFirst: Bool,
        timeoutSeconds: TimeInterval = 6,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        guard resetFirst else {
            applyNetworkSettings(settings, timeoutSeconds: timeoutSeconds, completion: completion)
            return
        }
        let gen = lifecycleGeneration
        applyNetworkSettings(nil, timeoutSeconds: 3) { [weak self] resetResult in
            guard let self, self.lifecycleGeneration == gen else {
                completion(.failure(WARPError.message("隧道已停止。")))
                return
            }
            if case .failure(let resetErr) = resetResult {
                completion(.failure(resetErr))
                return
            }
            self.queue.asyncAfter(deadline: .now() + .milliseconds(80)) { [weak self] in
                guard let self, self.lifecycleGeneration == gen else {
                    completion(.failure(WARPError.message("隧道已停止。")))
                    return
                }
                if self.isSleeping {
                    self.pendingNERouteRefresh = true
                    completion(.failure(WARPError.message("设备已休眠，延迟恢复网络设置。")))
                    return
                }
                self.applyNetworkSettings(settings, timeoutSeconds: timeoutSeconds, completion: completion)
            }
        }
    }

    private func applyNetworkSettings(
        _ settings: NEPacketTunnelNetworkSettings?,
        timeoutSeconds: TimeInterval = 6,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        if isSettingsOutcomeBlocked() {
            completion(.failure(WARPError.message("上一次系统路由设置状态未知，正在等待系统恢复。")))
            return
        }
        settingsGeneration &+= 1
        let gen = settingsGeneration
        let targetQueue = self.queue
        let settledBox = LockedBox(false)
        let timeoutItemBox = LockedBox<DispatchWorkItem?>(nil)
        func finishOnce(_ result: Result<Void, Error>) {
            guard !settledBox.get() else { return }
            settledBox.set(true)
            timeoutItemBox.get()?.cancel()
            timeoutItemBox.set(nil)
            completion(result)
        }
        let work = DispatchWorkItem { [weak self] in
            guard let self else {
                finishOnce(.failure(WARPError.message("隧道已释放。")))
                return
            }
            guard !settledBox.get() else { return }
            guard self.settingsGeneration == gen else {
                finishOnce(.failure(WARPError.message("隧道已停止。")))
                return
            }
            let isOfflineNow = self.isNetworkSuspended || !self.livePhysicalNetworkState().satisfied
            self.settingsOutcomeUnknown = !isOfflineNow
            self.settingsOutcomeUnknownSince = ProcessInfo.processInfo.systemUptime
            if !isOfflineNow {
                self.settingsTimeoutStreak &+= 1
            }
            let timeoutError = WARPError.message("应用隧道网络设置超时。")
            Diagnostics.record("setTunnelNetworkSettings timed out (>\(Int(timeoutSeconds))s streak=\(self.settingsTimeoutStreak) offline=\(isOfflineNow))", process: "tunnel")
            finishOnce(.failure(timeoutError))
            if !isOfflineNow && self.settingsTimeoutStreak >= 2 {
                self.cancelTunnelOnce(timeoutError)
            }
        }
        timeoutItemBox.set(work)
        targetQueue.asyncAfter(deadline: .now() + timeoutSeconds, execute: work)
        setTunnelNetworkSettings(settings) { [weak self] error in
            targetQueue.async { [weak self] in
                guard let self else {
                    finishOnce(.failure(WARPError.message("隧道已释放。")))
                    return
                }
                guard self.settingsGeneration == gen else {
                    finishOnce(.failure(WARPError.message("隧道已停止。")))
                    return
                }
                if settledBox.get() {
                    if self.settingsOutcomeUnknown {
                        self.settingsOutcomeUnknown = false
                        if error == nil {
                            self.settingsTimeoutStreak = 0
                        }
                        Diagnostics.record("setTunnelNetworkSettings late-settled (err=\(error?.localizedDescription ?? "none")); state recovered", process: "tunnel")
                        self.drainNextPendingWorkIfIdle()
                    }
                    return
                }
                if let error {
                    finishOnce(.failure(error))
                } else {
                    self.settingsOutcomeUnknown = false
                    self.settingsTimeoutStreak = 0
                    finishOnce(.success(()))
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            Diagnostics.record("stop reason=\(reason.rawValue)", process: "tunnel")
            let shouldNotifyUnexpectedStop = !hasCancelledTunnel && (
                reason == .providerFailed ||
                reason == .connectionFailed ||
                reason == .configurationFailed ||
                reason == .authenticationCanceled
            )
            cleanup()
            if shouldNotifyUnexpectedStop {
                postTunnelAlert(
                    key: "tunnel_unexpected_stop",
                    title: "VPN 连接已中断",
                    body: "隧道因系统或网络异常停止 (code=\(reason.rawValue))，请重新连接。",
                    cooldownSeconds: 120,
                    timeoutSeconds: 1.0
                ) {
                    completionHandler()
                }
                return
            }
            completionHandler()
        }
    }

    private func cleanup() {
        stopControlChannelObserver()
        memoryPressureSource?.cancel()
        memoryPressureSource = nil
        isNetworkSuspended = false
        isResolvingExternalRouting = false
        externalRoutingFailCount = 0
        externalRoutingNextRetryUptime = 0
        externalRoutingLastModKey = ""
        hasClearedRapidStartFailures = false
        watchdogStage1RebuiltForStall = false
        watchdogStage1HistoryEndpointID = ""
        watchdogStage1RebuildUptimes.removeAll(keepingCapacity: false)
        pathDebounceItem?.cancel()
        pathDebounceItem = nil
        unsatisfiedDebounceItem?.cancel()
        unsatisfiedDebounceItem = nil
        defaultPathObs?.invalidate()
        defaultPathObs = nil
        lastPathStatus = .invalid
        lastPathExpensive = nil
        watchdogLastUdpIOErrors = 0
            watchdogLastWgHandshakeFailures = 0
            watchdogLastProxyErrors = 0
        watchdogStallSinceUptime = nil
        watchdogLastTxActivityUptime = 0
        watchdogPostWakeGraceUptime = nil
        watchdogFailedEndpoints.reset(); degradationTracker.reset(); watchdogConsecutiveZeroRxFailovers = 0; watchdogLastZeroRxFailoverBootTime = 0
        lastProcessedControlSeq = 0
        lastSwitchAnyTLSControlSeq = 0
        lastReportedErrorStats = .zero
        lastReportedTxStalled = false
        lastHealthAnomalyLogUptime = 0
        lastHealthSnapshotSaveUptime = 0
        lastTelemetrySaveUptime = 0
        lastTelemetrySavedHadProxyRx = false
        lastRSSAlertUptime = 0
        lastRSSCriticalAlertUptime = 0
        trafficFlushTimer?.cancel()
        trafficFlushTimer = nil
        maintenanceTimer?.cancel()
        maintenanceTimer = nil
        _ = currentTrafficStats(persist: true)
        if let nativeL3, nativeL3.routingLogVersion() != lastFlushedLogVersion {
            SplitRuleLogStore.shared.saveSnapshot(nativeL3.routingLogSnapshot())
            lastFlushedLogVersion = nativeL3.routingLogVersion()
        }
        if let snap = nativeL3?.snapshot() {
            let rssMB = Self.processMemoryFootprint() / 1_048_576
            let errStats = nativeL3?.errorStats() ?? .zero
            let ep = activeGLaDOSNode.map { "glados:\($0.tag)" } ?? runtimeState?.endpoint.id ?? "-"
            let anytlsSuffix = Self.summarizeAnyTLSMetrics(nativeL3)
            Diagnostics.record("tunnel stats in=\(snap.packetsFromSystem) out=\(snap.packetsToSystem) tx=\(snap.txBytes)B rx=\(snap.rxBytes)B rss=\(rssMB)MiB \(errStats.telemetryString)\(anytlsSuffix) errors=\(errStats.summaryString)", process: "tunnel")
            Diagnostics.saveLastTunnelSnapshot("endpoint=\(ep) in=\(snap.packetsFromSystem) out=\(snap.packetsToSystem) tx=\(snap.txBytes)B rx=\(snap.rxBytes)B rss=\(rssMB)MiB \(errStats.telemetryString)\(anytlsSuffix) errors=\(errStats.summaryString)")
        }
        if let errEntries = nativeL3?.drainErrorLogs(), !errEntries.isEmpty {
            for entry in errEntries.suffix(4) {
                Diagnostics.record("engine err [\(entry.category)] \(entry.detail)", process: "tunnel")
            }
        }
        nativeL3?.stop()
        nativeL3 = nil
        lastFlushedSessionRx = 0
        lastFlushedSessionTx = 0
        cachedTrafficStats = TrafficStats.empty()
        hasUnpersistedTrafficBytes = false
        pendingPersistWifiRx = 0; pendingPersistWifiTx = 0; pendingPersistCellRx = 0; pendingPersistCellTx = 0
        TunnelSwitchCommandStore.shared.clearAll()
        if let runtimeState {
            try? runtimeStore.remove(sessionID: runtimeState.sessionID)
        }
        switchDirWatcher?.cancel()
        switchDirWatcher = nil
        lifecycleGeneration &+= 1
        settingsGeneration &+= 1
        isApplyingSettingsOrSwitching = false
        isResolvingExternalRouting = false
        isEngineSleeping = false
        pendingFileSwitchRetry = false
        pendingNERouteRefresh = false
        wakeRouteRefreshInFlight = false
        clearPendingControlEnvelopes(reason: "stopped")
        settingsOutcomeUnknown = false
        settingsTimeoutStreak = 0
        installedSettings = nil; activeRouteMode = .global; activeIncludedRoutes = 1; activeExcludedRoutes = 0; activeAccount = nil; activeGLaDOSNode = nil; setActivePolicy(.global)
        selected = nil; appliedMTU = nil
        runtimeState = nil; runningCache = nil; tunOpenCount = 0; started = nil
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async { [self] in
            if messageData == Data("traffic".utf8) {
                // Zero disk I/O on 1-second foreground polling; disk persistence runs every 30s and on sleep/stop.
                let stats = currentTrafficStats(persist: false)
                let reply: [String: Any] = [
                    "today": stats.todayBytes,
                    "todayRx": stats.todayRxBytes,
                    "todayTx": stats.todayTxBytes,
                    "total": stats.totalBytes
                ]
                completionHandler?(try? JSONSerialization.data(withJSONObject: reply))
                return
            }
            if messageData == Data("wake".utf8) {
                if !isSleeping, !isApplyingSettingsOrSwitching {
                    let phys = livePhysicalNetworkState()
                    if phys.satisfied {
                        if isNetworkSuspended || isEngineSleeping {
                            _ = resumeIfSuspendedWithLivePhysicalNetwork(reason: "ipc-wake-heal")
                        } else {
                            nativeL3?.reconnectForWake(reason: "ipc-wake", isExpensive: phys.isExpensive)
                        }
                    }
                }
                completionHandler?(Data("ok".utf8))
                return
            }
            if messageData == Data("split_logs".utf8) {
                let snapshot = nativeL3?.routingLogSnapshot() ?? .empty
                completionHandler?(try? JSONEncoder().encode(snapshot))
                return
            }
            if messageData == Data("split_logs_clear".utf8) {
                nativeL3?.clearRoutingLogs()
                lastFlushedLogVersion = nativeL3?.routingLogVersion() ?? 0
                SplitRuleLogStore.shared.saveSnapshot(.empty)
                completionHandler?(Data("ok".utf8))
                return
            }
            if messageData != Data("status".utf8) {
                guard messageData.count <= 16 * 1024, let request = try? JSONDecoder().decode(TunnelSwitchRequest.self, from: messageData) else {
                    completionHandler?(try? JSONSerialization.data(withJSONObject: ["error": LocalizedText("无效的切换请求。").localized()])); return
                }
                if !isSleeping && (isNetworkSuspended || isEngineSleeping) {
                    _ = resumeIfSuspendedWithLivePhysicalNetwork(reason: "ipc-switch-resume")
                }
                switchNode(request) { [weak self] result in
                    guard let self else {
                        completionHandler?(nil)
                        return
                    }
                    let reply: TunnelSwitchReply
                    switch result {
                    case .success(let state):
                        reply = TunnelSwitchReply(requestID: request.id, success: true, state: state, error: nil)
                    case .failure(let error):
                        let fatal = (error as? TunnelSwitchFailure)?.restored == false
                        reply = TunnelSwitchReply(requestID: request.id, success: false, state: fatal ? nil : self.runtimeState, error: error.localizedDescription)
                        Diagnostics.record("hot switch failed restored=\(!fatal): \(error.localizedDescription)", process: "tunnel")
                        if fatal { self.cancelTunnelOnce(error) }
                    }
                    completionHandler?(try? JSONEncoder().encode(reply))
                }
                return
            }
            let s = nativeL3?.snapshot()
            let errStats = nativeL3?.errorStats()
            let health = nativeL3?.healthSnapshot()
            var reply: [String: Any] = [
                "core": "Rust-lwIP-V4",
                "endpoint": activeGLaDOSNode.map { "glados:\($0.tag)" } ?? selected?.id ?? "",
                "family": selected?.family?.rawValue ?? (activeGLaDOSNode != nil ? preferences.addressFamily.rawValue : ""),
                "started": started?.timeIntervalSince1970 ?? 0,
                "mtu": appliedMTU ?? 0,
                "dnsIssued": !preferences.doNotSetDNS,
                "dnsLeakProtection": preferences.dnsLeakProtection,
                "privacyMode": preferences.privacyMode.rawValue,
                "routeMode": activeRouteMode.summary,
                "includedRoutes": activeIncludedRoutes,
                "excludedRoutes": activeExcludedRoutes,
                "packetsFromSystem": s?.packetsFromSystem ?? 0,
                "packetsToSystem": s?.packetsToSystem ?? 0,
                "memoryBytes": Self.processMemoryFootprint(),
                "engineErrors": errStats?.summaryString ?? "none",
                "engineTelemetry": errStats?.telemetryString ?? "",
                "lastRxAgeMs": errStats?.lastRxAgeMs ?? UInt64(Int64.max),
                "txStalled": errStats?.txStalled ?? false,
                "proxyRxPackets": health?.proxyRxPackets ?? 0,
                "isNetworkSuspended": isNetworkSuspended,
                "isEngineSleeping": isEngineSleeping,
                "logs": Diagnostics.read("tunnel")
            ]
            if let runtimeState, let data = try? JSONEncoder().encode(runtimeState), let object = try? JSONSerialization.jsonObject(with: data) {
                reply["runtime"] = object
            }
            completionHandler?(try? JSONSerialization.data(withJSONObject: reply))
        }
    }

    private func switchNode(_ request: TunnelSwitchRequest, completion: @escaping (Result<ActiveTunnelState, Error>) -> Void) {
        do {
            guard !isSleeping, !isSettingsOutcomeBlocked(), !isApplyingSettingsOrSwitching, let previous = runtimeState, nativeL3 != nil else {
                throw WARPError.message("隧道尚未就绪。")
            }
            if request.isRoutingAlreadyConverged(by: previous) {
                completion(.success(previous))
                return
            }
            try request.validate(current: previous)
            if previous.lastRequestID == request.id {
                completion(.success(previous))
                return
            }
            let target = request.endpoint
            var nextPreferences = preferences.forProtocol(target.kind).withCachePolicy(from: try? UserSettings.load())
            if let routing = request.routing { nextPreferences.routing = routing.preferences }
            guard let account = try KeychainAccountStore.forSettings(nextPreferences).load(target.kind) else {
                throw WARPError.message("目标协议或节点缓存已失效，请断开 VPN 后重新优选。")
            }
            let cache = try request.routing == nil ? NodeCacheStore().load(for: nextPreferences) : runningCache
            guard let cache,
                  cache.canExport(for: account, family: nextPreferences.addressFamily)
                  || request.usesMeasurementCache(cache, runningCache: runningCache, account: account, current: previous)
                  || cache.isValid(for: account, now: Date(), family: nextPreferences.addressFamily, settings: nextPreferences),
                  cache.results.contains(where: { $0.endpoint == target }) else {
                throw WARPError.message("目标协议或节点缓存已失效，请断开 VPN 后重新优选。")
            }

            var next = previous.selecting(target, automatic: request.automatic, requestID: request.id, settings: nextPreferences)
            let indexStamp = SplitRuleLogStore.shared.compiledModDate()
            // A node-only switch is pinned to the live mapping even if another process has published a new file.
            let policy: ProviderRoutingPolicy
            if let routing = request.routing {
                policy = try autoreleasepool {
                    if routing.preferences.mode == .split && routing.revision != activePolicyRevision {
                        return try ProviderRoutingPolicy.load(mode: .split, verifyDigest: false)
                    } else {
                        return try policyForUpdate(routing.preferences, indexStamp: indexStamp)
                    }
                }
                try policy.validate(requestedRevision: routing.revision)
            } else {
                policy = try loadActivePolicy()
            }
            next.routingRevision = request.routing != nil ? policy.revision : (activePolicyRevision ?? policy.revision)
            commit(next, policy: policy, targetAccount: account) { [weak self] result in
                guard let self else {
                    completion(.failure(WARPError.message("隧道已释放。")))
                    return
                }
                switch result {
                case .success:
                    self.runningCache = cache
                    if request.routing != nil { self.lastCompiledModDate = indexStamp }
                    let now = Self.monotonicBootSeconds()
                    self.watchdogFailedEndpoints.clear(target.id); self.watchdogConsecutiveZeroRxFailovers = 0; self.watchdogLastZeroRxFailoverBootTime = 0
                    let syncedFailed = request.failedEndpointIDs?.filter { $0 != target.id } ?? []
                    if !syncedFailed.isEmpty {
                        self.watchdogFailedEndpoints.markFailed(syncedFailed, now: now, excluding: target.id)
                    }
                    let failedSuffix = syncedFailed.isEmpty ? "" : " syncedFailed=\(syncedFailed.count)"
                    Diagnostics.record("hot switch session=\(next.sessionID) revision=\(next.revision) endpoint=\(target.id) engine=rust-v4\(failedSuffix)", process: "tunnel")
                    completion(.success(next))
                case .failure(let error):
                    completion(.failure(error))
                }
            }
        } catch {
            completion(.failure(error))
        }
    }

    // Coordinator is confined to the provider serial queue; packetFlow batches are independently
    // gated while NE and the data plane change. Keep the actual installed NE object and runtime
    // for rollback: rebuilding old rules from disk could accidentally install a newer generation.
    private func commit(_ next: ActiveTunnelState, policy: ProviderRoutingPolicy, targetAccount: WARPAccount? = nil, completion: @escaping (Result<Void, Error>) -> Void) {
        do {
            guard !isSettingsOutcomeBlocked(), !isApplyingSettingsOrSwitching, let previous = runtimeState, let nativeL3,
                  let previousSettings = installedSettings else {
                throw WARPError.message("隧道尚未就绪。")
            }
            let changeEndpoint = previous.endpoint != next.endpoint
            let modeChanged = previous.settings.routing.mode != next.settings.routing.mode
            let changeRouting = previous.routingRevision != next.routingRevision
                || previous.settings.routing != next.settings.routing
            let changePolicy = changeRouting
                || previous.settings.mtu != next.settings.mtu
                || previous.settings.privacyMode != next.settings.privacyMode
                || previous.settings.customDNS != next.settings.customDNS
                || previous.settings.customDNSEntries != next.settings.customDNSEntries
                || previous.settings.customDirectDNS != next.settings.customDirectDNS
                || previous.settings.directDNSPort53Escape != next.settings.directDNSPort53Escape
                || previous.settings.selectedDNSID != next.settings.selectedDNSID
                || previous.settings.doNotSetDNS != next.settings.doNotSetDNS
            if changeEndpoint || changePolicy {
                guard let oldAccount = activeAccount else { throw WARPError.message("隧道身份不可用。") }
                let account = changeEndpoint ? (targetAccount ?? oldAccount) : oldAccount
                let isCellularCommit = lastPathExpensive ?? (defaultPath?.isExpensive ?? false)
                let mtu = effectiveTunnelMTU(for: next.settings, isCellular: isCellularCommit)
                let previousMTU = appliedMTU
                let previousPolicy: ProviderRoutingPolicy? = changePolicy ? (try? autoreleasepool {
                    try ProviderRoutingPolicy.load(mode: previous.settings.routing.mode, verifyDigest: false)
                }) : nil
                let learned = nativeL3.directRouteIPs()
                let sysDNS = self.currentSystemDNSServers(for: next.settings)
                let targetPlan: TunnelRoutePlan = try autoreleasepool {
                    try TunnelNetworkSettings.makeNativeL3Plan(endpoint: next.endpoint, account: account, mtu: mtu,
                        preferences: next.settings, policy: policy, systemDNS: sysDNS, dynamicDirectIPv4s: learned, useL4FakeIP: true)
                }
                let union: NEPacketTunnelNetworkSettings? = changeEndpoint ? try autoreleasepool {
                    try TunnelNetworkSettings.makeNativeL3(endpoint: previous.endpoint, account: account, mtu: mtu,
                        preferences: next.settings, policy: policy, systemDNS: sysDNS, additionalEndpoints: [next.endpoint], dynamicDirectIPv4s: learned, useL4FakeIP: true)
                } : nil
                let target = targetPlan.settings
                let gen = lifecycleGeneration
                let didReloadTargetBox = LockedBox(false)
                isApplyingSettingsOrSwitching = true
                nativeL3.setPolicyTransition(true)
                let tx = TunnelSwitchTransaction(
                    installUnionRoutes: {},
                    closeConnections: {},
                    reloadTarget: { [weak self] in
                        guard let self, self.lifecycleGeneration == gen else { throw WARPError.message("隧道生命周期已变更。") }
                        didReloadTargetBox.set(true)
                        nativeL3.configureMTU(mtu)
                        if changeEndpoint { try nativeL3.switchEndpoint(to: next.endpoint, account: account, preferences: next.settings) }
                        if changePolicy {
                            let oldDNS = TunnelNetworkSettings.effectiveDNSServers(for: previous.settings)
                            nativeL3.configurePrivacy(preferences: next.settings, extraAllowedDNS: oldDNS)
                            if changeRouting {
                                nativeL3.installPolicy(policy, preferences: next.settings)
                            }
                        }
                    },
                    installTargetRoutes: {},
                    saveTarget: { [weak self] in
                        guard let self, self.lifecycleGeneration == gen else { throw WARPError.message("隧道生命周期已变更。") }
                        try self.runtimeStore.save(next)
                    },
                    reloadPrevious: { [weak self] in
                        guard let self, self.lifecycleGeneration == gen else { return }
                        if let previousMTU { nativeL3.configureMTU(previousMTU) }
                        if changePolicy {
                            if changeRouting, let rollbackPolicy = previousPolicy ?? (try? autoreleasepool { try self.loadActivePolicy() }) {
                                nativeL3.installPolicy(rollbackPolicy, preferences: previous.settings)
                            }
                            nativeL3.configurePrivacy(preferences: previous.settings)
                        }
                        if changeEndpoint { try nativeL3.switchEndpoint(to: previous.endpoint, account: oldAccount, preferences: previous.settings) }
                    },
                    installPreviousRoutes: {},
                    savePrevious: { [weak self] in
                        guard let self, self.lifecycleGeneration == gen else { return }
                        try self.runtimeStore.save(previous)
                    }
                )
                tx.performAsync(
                    installUnionRoutesAsync: { [weak self] cb in
                        guard let self, self.lifecycleGeneration == gen else { cb(WARPError.message("隧道已停止。")); return }
                        guard let union else { cb(nil); return }
                        self.applyNetworkSettings(union) { res in
                            cb(res.err)
                        }
                    },
                    installTargetRoutesAsync: { [weak self] cb in
                        guard let self, self.lifecycleGeneration == gen else { cb(WARPError.message("隧道已停止。")); return }
                        self.applyNetworkSettingsWithOptionalReset(target, resetFirst: modeChanged) { res in
                            cb(res.err)
                        }
                    },
                    installPreviousRoutesAsync: { [weak self] cb in
                        guard let self, self.lifecycleGeneration == gen else { cb(WARPError.message("隧道已停止。")); return }
                        if !didReloadTargetBox.get() {
                            Diagnostics.record("pre-switch route install failed before core switch; preserving live tunnel", process: "tunnel")
                            cb(nil)
                            return
                        }
                        self.applyNetworkSettings(previousSettings) { res in
                            cb(res.err)
                        }
                    },
                    completion: { [weak self] error in
                        guard let self, self.lifecycleGeneration == gen else {
                            completion(.failure(error ?? WARPError.message("隧道已停止。")))
                            return
                        }
                        self.finishApplyingSettingsOrSwitching()
                        if let error {
                            if (error as? TunnelSwitchFailure)?.restored != false {
                                nativeL3.setPolicyTransition(false)
                            } else {
                                self.settingsOutcomeUnknown = true
                                self.settingsOutcomeUnknownSince = ProcessInfo.processInfo.systemUptime
                                self.cancelTunnelOnce(error)
                            }
                            completion(.failure(error))
                            return
                        }
                        if changePolicy {
                            nativeL3.configurePrivacy(preferences: next.settings)
                            nativeL3.clearRoutingLogs()
                            self.lastFlushedLogVersion = 0
                            SplitRuleLogStore.shared.saveSnapshot(.empty)
                        }
                        nativeL3.setPolicyTransition(false)
                        if changeEndpoint {
                            let h = nativeL3.healthSnapshot()
                            self.watchdogLastTxPackets = h.proxyTxPackets
                            self.watchdogLastRxPackets = h.proxyRxPackets
                            self.watchdogLastTxBytes = h.proxyTxBytes
                            self.watchdogLastRxBytes = h.proxyRxBytes
                            self.watchdogLastUdpIOErrors = h.udpIOErrors
                                        self.watchdogLastWgHandshakeFailures = h.wgHandshakeFailures
                                        self.watchdogLastProxyErrors = h.proxyErrors
                            self.watchdogStallSinceUptime = nil
                            self.watchdogLastTxActivityUptime = 0
                            self.watchdogStage1RebuiltForStall = false
                            self.degradationTracker.recordHandoverOrWake(bootNow: Self.monotonicBootSeconds())
                        }
                        self.activeAccount = account
                        self.installedSettings = target
                        self.activeRouteMode = targetPlan.mode
                        self.activeIncludedRoutes = targetPlan.includedCount
                        self.activeExcludedRoutes = targetPlan.excludedCount
                        self.appliedMTU = mtu
                        self.selected = next.endpoint
                        self.preferences = next.settings
                        self.setActivePolicy(policy)
                        self.runtimeState = next
                        self.lastSettingsModDate = SplitRuleLogStore.shared.settingsModDate()
                        self.lastCompiledModDate = SplitRuleLogStore.shared.compiledModDate()
                        if modeChanged {
                            Diagnostics.record("WARP routing mode changed \(previous.settings.routing.mode.rawValue) -> \(next.settings.routing.mode.rawValue) route=\(targetPlan.mode.summary)", process: "tunnel")
                            let phys = self.livePhysicalNetworkState()
                            if !self.isSleeping && !self.isNetworkSuspended && phys.satisfied {
                                nativeL3.reconnectForWake(reason: "mode_change_post_route", isExpensive: phys.isExpensive)
                            }
                        }
                        completion(.success(()))
                    }
                )
                return
            } else {
                var committedNext = next
                var didUpdateQUICPolicy = false
                if committedNext.settings.anytlsQUICPolicy != preferences.anytlsQUICPolicy {
                    let rc = nativeL3.updateAnyTLSQUICPolicy(committedNext.settings.anytlsQUICPolicy)
                    if rc == 0 {
                        didUpdateQUICPolicy = true
                    } else {
                        committedNext.settings.anytlsQUICPolicy = preferences.anytlsQUICPolicy
                    }
                }
                do {
                    try runtimeStore.save(committedNext)
                } catch {
                    if didUpdateQUICPolicy {
                        _ = nativeL3.updateAnyTLSQUICPolicy(preferences.anytlsQUICPolicy)
                    }
                    throw error
                }
                nativeL3.updatePreferences(committedNext.settings)
                selected = committedNext.endpoint
                preferences = committedNext.settings
                setActivePolicy(policy)
                runtimeState = committedNext
                completion(.success(()))
            }
        } catch {
            completion(.failure(error))
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            isSleeping = true
            clearPendingControlEnvelopes(reason: "sleeping")
            pathDebounceItem?.cancel()
            pathDebounceItem = nil
            unsatisfiedDebounceItem?.cancel()
            unsatisfiedDebounceItem = nil
            trafficFlushTimer?.cancel()
            trafficFlushTimer = nil
            maintenanceTimer?.cancel()
            maintenanceTimer = nil
            _ = currentTrafficStats(persist: true)
            if let nativeL3, nativeL3.routingLogVersion() != lastFlushedLogVersion {
                SplitRuleLogStore.shared.saveSnapshot(nativeL3.routingLogSnapshot())
                lastFlushedLogVersion = nativeL3.routingLogVersion()
            }
            isEngineSleeping = true
            nativeL3?.enterSleep()
            completionHandler()
        }
    }
    override func wake() {
        queue.async { [self] in
            isSleeping = false
            pathDebounceItem?.cancel()
            pathDebounceItem = nil
            unsatisfiedDebounceItem?.cancel()
            unsatisfiedDebounceItem = nil
            watchdogStallSinceUptime = nil
            watchdogLastTxActivityUptime = 0
            watchdogStage1RebuiltForStall = false
            watchdogPostWakeGraceUptime = ProcessInfo.processInfo.systemUptime
            if let snap = nativeL3?.healthSnapshot() {
                watchdogLastRxPackets = snap.proxyRxPackets
                watchdogLastTxPackets = snap.proxyTxPackets
                watchdogLastRxBytes = snap.proxyRxBytes
                watchdogLastTxBytes = snap.proxyTxBytes
                watchdogLastUdpIOErrors = snap.udpIOErrors
                watchdogLastWgHandshakeFailures = snap.wgHandshakeFailures
                watchdogLastProxyErrors = snap.proxyErrors
            }
            degradationTracker.recordHandoverOrWake(bootNow: Self.monotonicBootSeconds())
            guard let engine = nativeL3 else {
                Diagnostics.record("device wake (no-engine)", process: "tunnel")
                return
            }
            let wakePhys = livePhysicalNetworkState()
            if wakePhys.satisfied {
                let wasSuspended = isNetworkSuspended
                isNetworkSuspended = false
                lastPathStatus = defaultPath?.status ?? .satisfied
                let desiredMTU = effectiveTunnelMTU(for: preferences, isCellular: wakePhys.isExpensive)
                let interfaceChanged = lastPathExpensive != wakePhys.isExpensive || appliedMTU != desiredMTU
                lastPathExpensive = wakePhys.isExpensive
                let gen = lifecycleGeneration
                if interfaceChanged {
                    TunnelNetworkSettings.invalidateDNSCache()
                    if !isApplyingSettingsOrSwitching {
                        wakeRouteRefreshInFlight = true
                        refreshInstalledNERoutesIfIdle { [weak self] in
                            guard let self else { return }
                            guard self.lifecycleGeneration == gen,
                                  !self.isSleeping, !self.isNetworkSuspended else {
                                self.wakeRouteRefreshInFlight = false
                                return
                            }
                            self.queue.asyncAfter(deadline: .now() + .milliseconds(250)) { [weak self] in
                                guard let self else { return }
                                self.wakeRouteRefreshInFlight = false
                                guard self.lifecycleGeneration == gen,
                                      !self.isSleeping, !self.isNetworkSuspended else { return }
                                let livePhys = self.livePhysicalNetworkState()
                                guard livePhys.satisfied else { return }
                                self.isEngineSleeping = false
                                self.nativeL3?.exitSleepAndWake(reason: "wake", isExpensive: livePhys.isExpensive, forceRebind: true)
                            }
                        }
                    } else {
                        pendingNERouteRefresh = true
                        isEngineSleeping = false
                        engine.exitSleepAndWake(reason: "wake", isExpensive: wakePhys.isExpensive, forceRebind: true)
                    }
                } else {
                    if isEngineSleeping {
                        isEngineSleeping = false
                        engine.exitSleepAndWake(reason: "wake", isExpensive: wakePhys.isExpensive, forceRebind: wasSuspended)
                    } else {
                        engine.reconnectForWake(reason: "wake-no-sleep", isExpensive: wakePhys.isExpensive)
                    }
                }
                startTrafficFlushTimer()
                startMaintenanceTimer(intervalMs: 2_000)
            } else {
                Diagnostics.record("device wake (unsatisfied)", process: "tunnel")
                isNetworkSuspended = true
                lastPathStatus = defaultPath?.status ?? .unsatisfied
                startMaintenanceTimer(intervalMs: 15_000)
            }
            self.processPendingControlEnvelope()
        }
    }
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ newValue: T) { lock.lock(); value = newValue; lock.unlock() }
}

private extension Result where Success == Void {
    var err: Failure? {
        if case .failure(let error) = self { return error }
        return nil
    }
}
