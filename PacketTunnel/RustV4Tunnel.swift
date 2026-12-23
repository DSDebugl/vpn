import Darwin
import DSVPNL3
import Foundation
import Network
import NetworkExtension

private final class RustV4CallbackBox: @unchecked Sendable {
    private let lock = NSLock()
    private weak var tunnel: RustV4Tunnel?

    init(_ tunnel: RustV4Tunnel) {
        self.tunnel = tunnel
    }

    func invalidate() {
        lock.lock()
        tunnel = nil
        lock.unlock()
    }

    func activeTunnel() -> RustV4Tunnel? {
        lock.lock()
        let t = tunnel
        lock.unlock()
        return t
    }
}

private final class RustV4EngineHandle: @unchecked Sendable {
    let ptr: OpaquePointer
    private let callbackBox: Unmanaged<RustV4CallbackBox>

    init(ptr: OpaquePointer, callbackBox: Unmanaged<RustV4CallbackBox>) {
        self.ptr = ptr
        self.callbackBox = callbackBox
    }

    func invalidateCallback() {
        callbackBox.takeUnretainedValue().invalidate()
    }

    deinit {
        invalidateCallback()
        dsvpn_v4_stop(ptr)
        callbackBox.release()
    }
}

private func rustV4TunTxCallback(
    _ ctx: UnsafeMutableRawPointer?,
    _ data: UnsafePointer<UInt8>,
    _ len: Int,
    _ family: UInt8
) {
    guard let ctx, len > 0 else { return }
    let box = Unmanaged<RustV4CallbackBox>.fromOpaque(ctx).takeUnretainedValue()
    guard let tunnel = box.activeTunnel() else { return }
    let pkt = Data(bytes: data, count: len)
    let proto = NSNumber(value: family == 6 ? AF_INET6 : AF_INET)
    tunnel.writePacketToFlow(pkt, proto: proto)
}

/// Pure-Rust v4.0.0 PacketTunnel data plane powered by single-thread Tokio + meow-lwip + BoringTun + daachorse.
final class RustV4Tunnel: @unchecked Sendable {
    struct TrafficSnapshot {
        let packetsFromSystem: UInt64
        let packetsToSystem: UInt64
        let rxBytes: UInt64
        let txBytes: UInt64
    }

    struct HealthSnapshot {
        let txPackets: UInt64
        let rxPackets: UInt64
        let txBytes: UInt64
        let rxBytes: UInt64
        let proxyTxPackets: UInt64
        let proxyRxPackets: UInt64
        let proxyTxBytes: UInt64
        let proxyRxBytes: UInt64
        let isRecentlyActive: Bool
        let udpIOErrors: UInt64
        let wgHandshakeFailures: UInt64
        let proxyErrors: UInt64
    }

    private struct RustEngineConfigJSON: Encodable {
        let private_key_b64: String
        let peer_public_key_b64: String
        let reserved: [UInt8]
        let endpoint_host: String
        let endpoint_port: UInt16
        let is_awg: Bool
        let awg_i1_preset: String
        let warp_ipv4: String
        let warp_ipv6: String?
        let mtu: UInt16
        let is_global_mode: Bool
        let final_action: UInt8
        let use_ipv6_fakeip: Bool
        let block_external_dns: Bool
        let allowed_dns_ipv4s: [String]
        let allowed_dns_ipv6s: [String]
        let direct_dns_servers: [String]
        let direct_dns_doh_fallback: Bool
        let proxy_doh_url: String
        let idx_path: String?
        let if_index: UInt32
        let socks5_host: String?
        let socks5_port: UInt16
        let socks5_user: String?
        let socks5_pass: String?
        let primary_slot_kind: String
        let primary_anytls: RustOutboundSlotConfig?
        let outbound_slots: [RustOutboundSlotConfig]
        let anytls_quic_policy: String
    }

    private struct RustLogItem: Decodable {
        let timestamp: Double
        let host: String
        let action: String
        let match_type: String
    }

    private weak var provider: NEPacketTunnelProvider?
    private let lock = NSLock()
    private var engineHandle: RustV4EngineHandle?
    private var currentMTU: UInt16 = 1280
    private var preferences = UserSettings()
    private var isGlobalMode = true
    private var finalActionCode: UInt8 = 1
    private var running = false
    private var readLoopStarted = false
    private var policyTransition = false
    private var lastRxPacketsObserved: UInt64 = 0
    private var lastTxPacketsObserved: UInt64 = 0
    private var lastRxActivityUptime: TimeInterval = 0
    private var lastErrorStatsUptimeMs: UInt64 = 0
    private var lastErrorStatsProxyTx: UInt64 = 0
    private var lastErrorStatsProxyRx: UInt64 = 0
    private var errorStatsStallSinceMs: UInt64?
    private var errorStatsTxAtStallStart: UInt64 = 0
    private var errorStatsNeedsBaselineResync = false

    private let pathMonitor = NWPathMonitor()
    private let pathMonitorQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).RustV4Tunnel.pathMonitor", qos: .utility)
    private var sameExpensiveHandoverWork: DispatchWorkItem?
    private var pendingTierChange: Bool = false
    private var satisfiedResumeWork: DispatchWorkItem?
    private var lastSameExpensiveReconnectUptime: TimeInterval = 0
    private var lastPathMonitorRebindUptime: TimeInterval = 0
    private var lastPathMonitorRebindUdpErrors: UInt64 = 0
    private var lastPathMonitorRebindRxPackets: UInt64 = 0
    private var physicalInterfaceChangeHandler: ((Bool) -> Void)?
    private var physicalPathSatisfiedHandler: ((Bool) -> Void)?
    private static func monotonicBootSeconds() -> TimeInterval {
        let ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        if ns > 0 {
            return TimeInterval(ns) / 1_000_000_000.0
        }
        return ProcessInfo.processInfo.systemUptime
    }

    private var sleeping = false
    private var lastSleepBootSeconds: TimeInterval?
    private var lastSameIfWakeLogBootSeconds: TimeInterval = 0
    private var suppressedSameIfWakeCount: Int = 0
    private var lastObservedRxBootSeconds: TimeInterval?
    private var lastObservedRxPacketsForBoot: UInt64 = 0
    private var lastWakeRebindBootSeconds: TimeInterval = 0
    private var errorStatsLastTxActivityMs: UInt64 = 0
    private var cachedWifiIfIndex: UInt32 = 0
    private var cachedCellularIfIndex: UInt32 = 0
    private var cachedOtherIfIndex: UInt32 = 0
    private var monitorActiveIfIndex: UInt32 = 0
    private var lastDispatchedIfIndex: UInt32 = 0
    private var monitorPathSatisfied: Bool = false
    private var monitorIsExpensive: Bool = false
    private var monitorUsesWifi: Bool = false
    private var monitorUsesCellular: Bool = false
    private let writeLock = NSLock()
    private let tunWriteQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).RustV4Tunnel.tunWrite", qos: .userInteractive)
    private static let maxPendingWritePackets = 4096
    private static let maxPendingWriteBytes = 3 * 1024 * 1024
    private var pendingWritePackets: [Data] = []
    private var pendingWriteProtos: [NSNumber] = []
    private var pendingWriteHead = 0
    private var pendingWriteBytes = 0
    private var writeQueueDrops: UInt64 = 0
    private var writeFlowFailures: UInt64 = 0
    private var writeFlushScheduled = false
    private var writeStopped = false

    init(provider: NEPacketTunnelProvider) {
        self.provider = provider
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let wifiIdx = UInt32(clamping: max(0, path.availableInterfaces.first(where: { $0.type == .wifi })?.index ?? 0))
            let rawCellIdx = UInt32(clamping: max(0, (path.availableInterfaces.first(where: { $0.type == .cellular && $0.name == "pdp_ip0" })
                ?? path.availableInterfaces.first(where: { $0.type == .cellular && !$0.name.hasPrefix("pdp_ip") }))?.index ?? 0))
            let cellIdx = rawCellIdx > 0 ? rawCellIdx : (Self.activeCellularInterfaceIndex() ?? 0)
            let otherIdx = UInt32(clamping: max(0, (path.availableInterfaces.first(where: { $0.type == .wiredEthernet })
                ?? path.availableInterfaces.first(where: {
                    $0.type != .loopback && $0.type != .wifi && $0.type != .cellular
                        && !$0.name.hasPrefix("utun") && !$0.name.hasPrefix("ipsec")
                        && !$0.name.hasPrefix("awdl") && !$0.name.hasPrefix("llw")
                }))?.index ?? 0))
            let usesCell = path.usesInterfaceType(.cellular)
            let usesWifi = path.usesInterfaceType(.wifi)
            let usesWired = path.usesInterfaceType(.wiredEthernet)
            let activeIdx: UInt32
            if !path.isExpensive {
                // Non-expensive path (Wi-Fi / Ethernet): match currentInterfaceIndex(isExpensive: false)
                // so a standby cellular interface never preempts en0 and triggers if_index ping-pong
                // that aborts split-rule AnyTLS cold dials.
                if usesWifi, wifiIdx > 0 {
                    activeIdx = wifiIdx
                } else if usesWired, otherIdx > 0 {
                    activeIdx = otherIdx
                } else if wifiIdx > 0 {
                    activeIdx = wifiIdx
                } else if otherIdx > 0 {
                    activeIdx = otherIdx
                } else {
                    activeIdx = cellIdx
                }
            } else {
                if usesCell, cellIdx > 0 {
                    activeIdx = cellIdx
                } else if usesWifi, wifiIdx > 0 {
                    activeIdx = wifiIdx
                } else {
                    activeIdx = cellIdx > 0 ? cellIdx : (wifiIdx > 0 ? wifiIdx : otherIdx)
                }
            }
            self.lock.lock()
            let prevActive = self.monitorActiveIfIndex
            let prevExpensive = self.monitorIsExpensive
            let isRunningNow = self.running
            let isSleepingNow = self.sleeping
            self.cachedWifiIfIndex = wifiIdx
            self.cachedCellularIfIndex = cellIdx
            self.cachedOtherIfIndex = otherIdx
            self.monitorActiveIfIndex = activeIdx
            self.monitorPathSatisfied = (path.status == .satisfied)
            self.monitorIsExpensive = path.isExpensive
            self.monitorUsesWifi = usesWifi
            self.monitorUsesCellular = usesCell
            self.lock.unlock()

            if path.status != .satisfied {
                self.satisfiedResumeWork?.cancel()
                self.satisfiedResumeWork = nil
                self.sameExpensiveHandoverWork?.cancel()
                self.sameExpensiveHandoverWork = nil
                self.pendingTierChange = false
            } else if isRunningNow && isSleepingNow && activeIdx > 0 {
                self.satisfiedResumeWork?.cancel()
                let resumeWork = DispatchWorkItem { [weak self] in
                    guard let self else { return }
                    self.lock.lock()
                    let shouldNotify = self.running && self.sleeping && self.monitorPathSatisfied
                    let exp = self.monitorIsExpensive
                    let handler = self.physicalPathSatisfiedHandler
                    self.lock.unlock()
                    if shouldNotify {
                        handler?(exp)
                    }
                }
                self.satisfiedResumeWork = resumeWork
                self.pathMonitorQueue.asyncAfter(deadline: .now() + .milliseconds(300), execute: resumeWork)
            }

            let isTierChange = prevExpensive != path.isExpensive
            if isRunningNow && !isSleepingNow && path.status == .satisfied
                && activeIdx > 0 && (activeIdx != prevActive || isTierChange) {
                self.sameExpensiveHandoverWork?.cancel()
                self.pendingTierChange = self.pendingTierChange || isTierChange
                let effectiveTierChange = self.pendingTierChange
                let targetIdx = activeIdx
                let debounceMs = effectiveTierChange ? (path.isExpensive ? 550 : 350) : 1_500
                let minCooldown: TimeInterval = effectiveTierChange ? 0.5 : 3.0
                let work = DispatchWorkItem { [weak self] in
                    guard let self else { return }
                    self.pendingTierChange = false
                    let now = Self.monotonicBootSeconds()
                    var shouldReconnect = false
                    var shouldNotifyTierChange = false
                    var reconnectHandle: RustV4EngineHandle?
                    var reconnectIdx: UInt32 = 0
                    var prevDispatched: UInt32 = 0
                    var monExpensive = false
                    var monUsesWifiNow = false
                    var monUsesCellNow = false
                    var changeHandler: ((Bool) -> Void)?
                    self.lock.lock()
                    let latestIdx = self.monitorActiveIfIndex > 0 ? self.monitorActiveIfIndex : targetIdx
                    prevDispatched = self.lastDispatchedIfIndex
                    monExpensive = self.monitorIsExpensive
                    monUsesWifiNow = self.monitorUsesWifi
                    monUsesCellNow = self.monitorUsesCellular
                    if self.running && !self.sleeping && self.monitorPathSatisfied {
                        if let handle = self.engineHandle,
                           latestIdx > 0, latestIdx != prevDispatched,
                           (now - self.lastSameExpensiveReconnectUptime) >= minCooldown {
                            shouldReconnect = true
                            reconnectHandle = handle
                            reconnectIdx = latestIdx
                            changeHandler = self.physicalInterfaceChangeHandler
                            shouldNotifyTierChange = effectiveTierChange
                        } else if effectiveTierChange {
                            changeHandler = self.physicalInterfaceChangeHandler
                            shouldNotifyTierChange = true
                        }
                    }
                    self.lock.unlock()
                    if shouldReconnect, let handle = reconnectHandle {
                        let isHotspotWifi = monExpensive && monUsesWifiNow && !monUsesCellNow
                        if monExpensive && !isHotspotWifi {
                            let liveCell = Self.liveCellularInterfaces()
                            if !liveCell.all.contains(reconnectIdx) {
                                if let preferred = liveCell.preferred {
                                    reconnectIdx = preferred
                                    self.lock.lock()
                                    self.cachedCellularIfIndex = preferred
                                    self.lock.unlock()
                                    if reconnectIdx == prevDispatched {
                                        shouldReconnect = false
                                    }
                                } else {
                                    shouldReconnect = false
                                }
                            }
                        }
                        if shouldReconnect && reconnectIdx > 0 {
                        self.lock.lock()
                        self.lastSameExpensiveReconnectUptime = now
                        self.lastWakeRebindBootSeconds = now
                        self.lastDispatchedIfIndex = reconnectIdx
                        self.errorStatsStallSinceMs = nil
                        self.errorStatsLastTxActivityMs = 0
                        self.errorStatsNeedsBaselineResync = true
                        self.lock.unlock()
                        var stBefore = DSVPNV4Stats()
                        dsvpn_v4_get_stats(handle.ptr, &stBefore)
                        self.lock.lock()
                        self.lastPathMonitorRebindUptime = now
                        self.lastPathMonitorRebindUdpErrors = stBefore.udp_io_errors
                        self.lastPathMonitorRebindRxPackets = stBefore.rx_packets
                        self.lock.unlock()
                        let tag = effectiveTierChange ? "cross-tier interface change" : "same-tier interface change"
                        Diagnostics.record("\(tag) if=\(prevDispatched)->\(reconnectIdx) exp=\(monExpensive)", process: "tunnel")
                        _ = dsvpn_v4_reconnect_udp(handle.ptr, reconnectIdx)
                        }
                    }
                    if shouldNotifyTierChange {
                        changeHandler?(monExpensive)
                    }
                }
                self.sameExpensiveHandoverWork = work
                self.pathMonitorQueue.asyncAfter(deadline: .now() + .milliseconds(debounceMs), execute: work)
            }
        }
        pathMonitor.start(queue: pathMonitorQueue)
    }

    deinit {
        sameExpensiveHandoverWork?.cancel()
        sameExpensiveHandoverWork = nil
        satisfiedResumeWork?.cancel()
        satisfiedResumeWork = nil
        pathMonitor.cancel()
        stop()
    }

    func configureMTU(_ mtu: Int) {
        let clamped = UInt16(max(1200, min(1500, mtu)))
        lock.lock()
        currentMTU = clamped
        let handle = engineHandle
        lock.unlock()
        if let handle {
            _ = dsvpn_v4_set_mtu(handle.ptr, clamped)
        }
    }

    func setPhysicalInterfaceChangeHandler(_ handler: ((Bool) -> Void)?) {
        lock.lock()
        physicalInterfaceChangeHandler = handler
        lock.unlock()
    }

    func setPhysicalPathSatisfiedHandler(_ handler: ((Bool) -> Void)?) {
        lock.lock()
        physicalPathSatisfiedHandler = handler
        lock.unlock()
    }

    private func currentEngineHandle() -> RustV4EngineHandle? {
        lock.lock()
        let handle = engineHandle
        lock.unlock()
        return handle
    }

    private struct RustDnsPolicyUpdateJSON: Encodable {
        let block_external_dns: Bool
        let allowed_dns_ipv4s: [String]
        let allowed_dns_ipv6s: [String]
        let direct_dns_servers: [String]
        let direct_dns_doh_fallback: Bool
        let proxy_doh_url: String
    }

    static func effectiveProxyDoHURL(for preferences: UserSettings, isGlobal: Bool = true) -> String {
        guard !(isGlobal && preferences.doNotSetDNS) else { return "" }
        if let customDoH = preferences.preferredProxyDoHURL()?.absoluteString {
            return customDoH
        }
        if preferences.privacyMode != .off,
           preferences.customDNSIPs().isEmpty,
           preferences.preferredProxyDoTServerName() == nil {
            return UserSettings.defaultProxyDoHURL
        }
        return ""
    }

    static func safeDirectDNSServers(for preferences: UserSettings, allowedV4: [String]) -> [String] {
        let effective = preferences.effectiveDirectDNSServers(excludingProxyV4: allowedV4)
        return Array(effective.prefix(2))
    }

    static func effectiveDirectDNSDohFallback(for preferences: UserSettings, isGlobal: Bool, allowedV4: [String] = []) -> Bool {
        !isGlobal && preferences.effectiveDirectDNSPort53Escape(excludingProxyV4: allowedV4)
    }

    func configurePrivacy(preferences: UserSettings, extraAllowedDNS: [String] = []) {
        lock.lock()
        self.preferences = preferences
        let isGlobal = self.isGlobalMode
        let handle = self.engineHandle
        lock.unlock()
        if let handle {
            preferences.anytlsQUICPolicy.rawValue.withCString { cstr in
                _ = dsvpn_v4_update_quic_policy(handle.ptr, cstr)
            }
            let effectiveDNS = TunnelNetworkSettings.effectiveDNSServers(for: preferences) + extraAllowedDNS
            var seenV4 = Set<String>()
            var seenV6 = Set<String>()
            let allowedV4 = effectiveDNS.filter { IPAddressFamily.ipv4.contains($0) && seenV4.insert($0).inserted }
            let allowedV6 = effectiveDNS.filter { IPAddressFamily.ipv6.contains($0) && seenV6.insert($0).inserted }
            let finalV4 = (allowedV4.isEmpty && allowedV6.isEmpty) ? ["1.1.1.1", "1.0.0.1"] : allowedV4
            let payload = RustDnsPolicyUpdateJSON(
                block_external_dns: preferences.privacyMode != .off && !(isGlobal && preferences.doNotSetDNS),
                allowed_dns_ipv4s: finalV4,
                allowed_dns_ipv6s: allowedV6,
                direct_dns_servers: Self.safeDirectDNSServers(for: preferences, allowedV4: finalV4),
                direct_dns_doh_fallback: Self.effectiveDirectDNSDohFallback(for: preferences, isGlobal: isGlobal, allowedV4: finalV4),
                proxy_doh_url: Self.effectiveProxyDoHURL(for: preferences, isGlobal: isGlobal)
            )
            if let data = try? JSONEncoder().encode(payload),
               let jsonStr = String(data: data, encoding: .utf8) {
                jsonStr.withCString { cstr in
                    _ = dsvpn_v4_update_dns_policy(handle.ptr, cstr)
                }
            }
        }
    }

    @discardableResult
    func updateAnyTLSQUICPolicy(_ policy: UserSettings.AnyTLSQUICPolicy) -> Int32 {
        lock.lock()
        let handle = self.engineHandle
        if handle == nil {
            self.preferences.anytlsQUICPolicy = policy
        }
        lock.unlock()
        guard let handle else { return 0 }
        let rc = policy.rawValue.withCString { cstr in
            dsvpn_v4_update_quic_policy(handle.ptr, cstr)
        }
        if rc == 0 {
            lock.lock()
            if self.engineHandle === handle {
                self.preferences.anytlsQUICPolicy = policy
            }
            lock.unlock()
        }
        return rc
    }

    func updatePreferences(_ preferences: UserSettings) {
        lock.lock()
        self.preferences = preferences
        lock.unlock()
    }

    func anytlsMetricsJSON() -> String? {
        guard let handle = currentEngineHandle(),
              let ptr = dsvpn_v4_get_anytls_metrics(handle.ptr) else { return nil }
        defer { dsvpn_v4_free_cstr(ptr) }
        return String(cString: ptr)
    }

    func installPolicy(_ policy: ProviderRoutingPolicy, preferences: UserSettings) {
        lock.lock()
        self.preferences = preferences
        switch policy {
        case .global:
            self.isGlobalMode = true
            self.finalActionCode = 1
        case .split(let index):
            self.isGlobalMode = false
            self.finalActionCode = index.finalAction == .direct ? 0 : (index.finalAction == .reject ? 2 : 1)
        }
        let handle = self.engineHandle
        let isGlobal = self.isGlobalMode
        let fa = self.finalActionCode
        lock.unlock()

        if let handle {
            let idxPath = isGlobal ? nil : (try? SplitRuleStore.shared.indexURL().path)
            if let idxPath {
                idxPath.withCString { cstr in
                    _ = dsvpn_v4_reload_rules(handle.ptr, cstr, isGlobal ? 1 : 0, fa)
                }
            } else {
                _ = dsvpn_v4_reload_rules(handle.ptr, nil, isGlobal ? 1 : 0, fa)
            }
        }
    }

    func setPolicyTransition(_ active: Bool) {
        lock.lock()
        policyTransition = active
        lock.unlock()
    }

    func start(endpoint: WARPEndpoint, account: WARPAccount) throws {
        let jsonStr = try buildConfigJSON(endpoint: endpoint, account: account)
        try startEngine(withConfigJSON: jsonStr)
    }

    func start(anyTLSNode: AnyTLSNode, resolvedIPs: [String] = []) throws {
        let jsonStr = try buildAnyTLSConfigJSON(node: anyTLSNode, resolvedIPs: resolvedIPs)
        try startEngine(withConfigJSON: jsonStr)
    }

    private func startEngine(withConfigJSON jsonStr: String) throws {
        let cbBox = Unmanaged.passRetained(RustV4CallbackBox(self))
        let ptr: OpaquePointer? = jsonStr.withCString { cstr in
            dsvpn_v4_start(cstr, rustV4TunTxCallback, cbBox.toOpaque())
        }
        guard let ptr else {
            cbBox.takeUnretainedValue().invalidate()
            cbBox.release()
            throw WARPError.message("Rust v4.0 引擎启动失败。")
        }
        let newHandle = RustV4EngineHandle(ptr: ptr, callbackBox: cbBox)
        writeLock.lock()
        writeStopped = false
        pendingWritePackets.removeAll(keepingCapacity: false)
        pendingWriteProtos.removeAll(keepingCapacity: false)
        pendingWriteHead = 0
        pendingWriteBytes = 0
        writeFlushScheduled = false
        writeQueueDrops = 0
        writeFlowFailures = 0
        writeLock.unlock()
        lock.lock()
        let oldHandle = engineHandle
        engineHandle = newHandle
        running = true
        lastRxPacketsObserved = 0
        lastTxPacketsObserved = 0
        lastRxActivityUptime = ProcessInfo.processInfo.systemUptime
        lastErrorStatsUptimeMs = 0
        lastErrorStatsProxyTx = 0
        lastErrorStatsProxyRx = 0
        errorStatsStallSinceMs = nil
        errorStatsLastTxActivityMs = 0
        errorStatsTxAtStallStart = 0
        errorStatsNeedsBaselineResync = false
        lastSleepBootSeconds = nil
        lastSameIfWakeLogBootSeconds = 0
        suppressedSameIfWakeCount = 0
        lastObservedRxBootSeconds = nil
        lastObservedRxPacketsForBoot = 0
        lastWakeRebindBootSeconds = 0
        lastPathMonitorRebindUptime = 0
        lastPathMonitorRebindUdpErrors = 0
        lastPathMonitorRebindRxPackets = 0
        lock.unlock()

        oldHandle?.invalidateCallback()
        _ = oldHandle

        lock.lock()
        let shouldStartRead = !readLoopStarted
        if shouldStartRead { readLoopStarted = true }
        lock.unlock()
        if shouldStartRead {
            startReadingPacketFlow()
        }
    }

    func stop() {
        pathMonitor.cancel()
        lock.lock()
        running = false
        readLoopStarted = false
        lastErrorStatsUptimeMs = 0
        lastErrorStatsProxyTx = 0
        lastErrorStatsProxyRx = 0
        errorStatsStallSinceMs = nil
        errorStatsTxAtStallStart = 0
        errorStatsNeedsBaselineResync = false
        lastSleepBootSeconds = nil
        lastSameIfWakeLogBootSeconds = 0
        suppressedSameIfWakeCount = 0
        lastDispatchedIfIndex = 0
        lastPathMonitorRebindUptime = 0
        lastPathMonitorRebindUdpErrors = 0
        lastPathMonitorRebindRxPackets = 0
        lastSameExpensiveReconnectUptime = 0
        physicalInterfaceChangeHandler = nil
        physicalPathSatisfiedHandler = nil
        let oldHandle = engineHandle
        engineHandle = nil
        lock.unlock()
        pathMonitorQueue.async { [weak self] in
            self?.sameExpensiveHandoverWork?.cancel()
            self?.sameExpensiveHandoverWork = nil
            self?.pendingTierChange = false
            self?.satisfiedResumeWork?.cancel()
            self?.satisfiedResumeWork = nil
        }
        oldHandle?.invalidateCallback()
        writeLock.lock()
        writeStopped = true
        pendingWritePackets.removeAll(keepingCapacity: false)
        pendingWriteProtos.removeAll(keepingCapacity: false)
        pendingWriteHead = 0
        pendingWriteBytes = 0
        writeFlushScheduled = false
        writeLock.unlock()
        _ = oldHandle
    }

    func switchEndpoint(to endpoint: WARPEndpoint, account: WARPAccount, preferences: UserSettings? = nil) throws {
        let jsonStr = try buildConfigJSON(endpoint: endpoint, account: account, preferences: preferences)
        guard let handle = currentEngineHandle() else {
            throw WARPError.message("引擎未运行。")
        }
        let rc = jsonStr.withCString { cstr in
            dsvpn_v4_switch_endpoint(handle.ptr, cstr)
        }
        if rc != 0 {
            throw TunnelReloadFailure(message: "切换节点失败。", mayHaveChangedCore: rc != -2)
        }
        lock.lock()
        if let preferences {
            self.preferences = preferences
        }
        errorStatsStallSinceMs = nil
        errorStatsLastTxActivityMs = 0
        errorStatsNeedsBaselineResync = true
        lastObservedRxBootSeconds = nil
        lastObservedRxPacketsForBoot = 0
        lastWakeRebindBootSeconds = 0
        lastPathMonitorRebindUptime = 0
        lastPathMonitorRebindUdpErrors = 0
        lastPathMonitorRebindRxPackets = 0
        lock.unlock()
    }

    func reconnectForWake(reason: String, isExpensive: Bool? = nil, forceRebind: Bool = false) {
        guard let handle = currentEngineHandle() else { return }
        let now = Self.monotonicBootSeconds()
        lock.lock()
        errorStatsStallSinceMs = nil
        errorStatsLastTxActivityMs = 0
        errorStatsNeedsBaselineResync = true
        let recentPathRebind = lastPathMonitorRebindUptime > 0 && (now - lastPathMonitorRebindUptime) < 5.0
        let pmBaselineUdpErr = lastPathMonitorRebindUdpErrors
        let pmBaselineRxPkts = lastPathMonitorRebindRxPackets
        lock.unlock()
        pathMonitorQueue.async { [weak self] in
            self?.sameExpensiveHandoverWork?.cancel()
            self?.sameExpensiveHandoverWork = nil
            self?.pendingTierChange = false
        }
        let prevIdx = currentDispatchedIfIndex()
        let idx = currentInterfaceIndex(isExpensive: isExpensive)
        if idx == 0 {
            Diagnostics.record("tunnel reconnect reason=\(reason) if=\(prevIdx)->0 exp=\(isExpensive.map(String.init) ?? "auto") rebind=skipped_no_if", process: "tunnel")
            return
        }
        recordDispatchedIfIndex(idx)
        if (reason == "interfaceSwitch" || reason == "pathRecovered") && !forceRebind && prevIdx == idx && idx > 0 && recentPathRebind {
            var stNow = DSVPNV4Stats()
            dsvpn_v4_get_stats(handle.ptr, &stNow)
            let pathRebindHealthy = stNow.udp_io_errors == pmBaselineUdpErr && stNow.rx_packets > pmBaselineRxPkts
            if pathRebindHealthy {
                Diagnostics.record("tunnel reconnect reason=\(reason) if=\(prevIdx)->\(idx) exp=\(isExpensive.map(String.init) ?? "auto") rebind=deduped", process: "tunnel")
                return
            }
        }
        lock.lock()
        lastWakeRebindBootSeconds = now
        lock.unlock()
        Diagnostics.record("tunnel reconnect reason=\(reason) if=\(prevIdx)->\(idx) exp=\(isExpensive.map(String.init) ?? "auto")", process: "tunnel")
        _ = dsvpn_v4_reconnect_udp(handle.ptr, idx)
    }

    func enterSleep() {
        lock.lock()
        sleeping = true
        lastSleepBootSeconds = Self.monotonicBootSeconds()
        errorStatsStallSinceMs = nil
        errorStatsLastTxActivityMs = 0
        errorStatsNeedsBaselineResync = true
        lock.unlock()
        pathMonitorQueue.async { [weak self] in
            self?.sameExpensiveHandoverWork?.cancel()
            self?.sameExpensiveHandoverWork = nil
            self?.pendingTierChange = false
            self?.satisfiedResumeWork?.cancel()
            self?.satisfiedResumeWork = nil
        }
        if let handle = currentEngineHandle() {
            dsvpn_v4_set_sleep(handle.ptr, 1)
        }
    }

    func exitSleepAndWake(reason: String, isExpensive: Bool? = nil, forceRebind: Bool = true) {
        let nowBoot = Self.monotonicBootSeconds()
        lock.lock()
        sleeping = false
        let sleptSinceBoot = lastSleepBootSeconds
        lastSleepBootSeconds = nil
        errorStatsStallSinceMs = nil
        errorStatsLastTxActivityMs = 0
        errorStatsNeedsBaselineResync = true
        let observedRxBoot = lastObservedRxBootSeconds
        let lastRebindBoot = lastWakeRebindBootSeconds
        lock.unlock()
        pathMonitorQueue.async { [weak self] in
            self?.sameExpensiveHandoverWork?.cancel()
            self?.sameExpensiveHandoverWork = nil
            self?.pendingTierChange = false
        }
        if let handle = currentEngineHandle() {
            dsvpn_v4_set_sleep(handle.ptr, 0)
            let prevIdx = currentDispatchedIfIndex()
            let idx = currentInterfaceIndex(isExpensive: isExpensive)
            if idx == 0 {
                Diagnostics.record("tunnel wake reason=\(reason) if=\(prevIdx)->0 exp=\(isExpensive.map(String.init) ?? "auto") rebind=skipped_no_if", process: "tunnel")
                return
            }
            recordDispatchedIfIndex(idx)
            let sleepSeconds = sleptSinceBoot.map { nowBoot - $0 } ?? .infinity
            let decision = WakeRebindPolicy.decide(
                reason: reason,
                forceRebind: forceRebind,
                prevIfIndex: prevIdx,
                currentIfIndex: idx,
                sleepSeconds: sleepSeconds,
                nowBootSeconds: nowBoot,
                lastObservedRxBootSeconds: observedRxBoot,
                lastWakeRebindBootSeconds: lastRebindBoot
            )
            let skipShortSameIfRebind: Bool
            let staleRxSeconds: Int?
            switch decision {
            case .skipShortSleep:
                skipShortSameIfRebind = true
                staleRxSeconds = nil
            case .rebind(let staleSec):
                skipShortSameIfRebind = false
                staleRxSeconds = staleSec
            }
            let isRoutineSameIfWake = (reason == "wake" && !forceRebind && prevIdx == idx && idx != 0 && staleRxSeconds == nil)
            var shouldLog = true
            var suppressedBeforeLog = 0
            lock.lock()
            if !skipShortSameIfRebind {
                lastWakeRebindBootSeconds = nowBoot
            }
            if isRoutineSameIfWake && lastSameIfWakeLogBootSeconds > 0 && (nowBoot - lastSameIfWakeLogBootSeconds) < 600.0 {
                suppressedSameIfWakeCount += 1
                shouldLog = false
            } else {
                suppressedBeforeLog = suppressedSameIfWakeCount
                suppressedSameIfWakeCount = 0
                if isRoutineSameIfWake {
                    lastSameIfWakeLogBootSeconds = nowBoot
                }
            }
            lock.unlock()
            if shouldLog {
                let rebindTag = skipShortSameIfRebind ? " rebind=skipped" : (staleRxSeconds.map { " staleRx=\($0)s" } ?? "")
                let suppressedTag = suppressedBeforeLog > 0 ? " suppressed=\(suppressedBeforeLog)" : ""
                Diagnostics.record("tunnel wake reason=\(reason) if=\(prevIdx)->\(idx) exp=\(isExpensive.map(String.init) ?? "auto")\(rebindTag)\(suppressedTag)", process: "tunnel")
            }
            if !skipShortSameIfRebind {
                _ = dsvpn_v4_reconnect_udp(handle.ptr, idx)
            }
        }
    }

    func trimMemory() {
        if let handle = currentEngineHandle() {
            dsvpn_v4_trim_memory(handle.ptr)
        }
        writeLock.lock()
        let unread = pendingWritePackets.count - pendingWriteHead
        if unread > 128 {
            let dropped = unread - 128
            let keepStart = pendingWritePackets.count - 128
            pendingWritePackets = Array(pendingWritePackets[keepStart...])
            pendingWriteProtos = Array(pendingWriteProtos[keepStart...])
            pendingWriteHead = 0
            pendingWriteBytes = pendingWritePackets.reduce(0) { $0 + $1.count }
            writeQueueDrops &+= UInt64(dropped)
        } else if unread <= 0 && pendingWritePackets.capacity > 128 {
            pendingWritePackets.removeAll(keepingCapacity: false)
            pendingWriteProtos.removeAll(keepingCapacity: false)
            pendingWriteHead = 0
            pendingWriteBytes = 0
        }
        writeLock.unlock()
    }

    /// Hot-reloads non-primary (`outbound_id > 0`) AnyTLS rule-bound outbounds without touching primary slot 0.
    @discardableResult
    func reloadOutboundsFromStore() -> Int32 {
        guard let handle = currentEngineHandle() else { return -1 }
        let slots = GLaDOSSubscriptionStore().buildRustOutboundSlots()
        guard let data = try? JSONEncoder().encode(slots),
              let jsonStr = String(data: data, encoding: .utf8) else {
            return -1
        }
        return jsonStr.withCString { cstr in
            dsvpn_v4_reload_outbounds(handle.ptr, cstr)
        }
    }

    /// Hot-switches the primary AnyTLS node (`outbound_id == 0`) in-tunnel without dropping UTUN or non-primary pools.
    @discardableResult
    func switchAnyTLSNode(_ node: AnyTLSNode, resolvedIPs: [String] = []) -> Int32 {
        guard let handle = currentEngineHandle() else { return -1 }
        let ips = resolvedIPs.isEmpty ? TunnelNetworkSettings.cachedServerIPs(node.server) : resolvedIPs
        let primarySlot = RustOutboundSlotConfig(
            slot: 0,
            id: node.id,
            label: node.tag,
            kind: "anytls",
            server: node.server,
            port: UInt16(clamping: node.port),
            password: node.password,
            sni: node.sni,
            alpn: node.alpn,
            insecure: node.insecure,
            udp: node.udp,
            idleCheckSecs: UInt64(max(1, node.keepaliveCheckIntervalSeconds)),
            idleTimeoutSecs: UInt64(max(1, node.keepaliveTimeoutSeconds)),
            minIdleSession: UInt32(clamping: min(64, max(0, node.minIdleSession))),
            resolvedIPs: ips
        )
        guard let data = try? JSONEncoder().encode(primarySlot),
              let jsonStr = String(data: data, encoding: .utf8) else {
            return -1
        }
        let rc = jsonStr.withCString { cstr in
            dsvpn_v4_switch_anytls(handle.ptr, cstr)
        }
        if rc == 0 {
            lock.lock()
            errorStatsStallSinceMs = nil
            errorStatsLastTxActivityMs = 0
            errorStatsNeedsBaselineResync = true
            lastObservedRxBootSeconds = nil
            lastObservedRxPacketsForBoot = 0
            lastWakeRebindBootSeconds = 0
            lastPathMonitorRebindUptime = 0
            lastPathMonitorRebindUdpErrors = 0
            lastPathMonitorRebindRxPackets = 0
            lock.unlock()
        }
        return rc
    }

    struct EngineErrorStats: Equatable {
        let wgHandshakeFailures: UInt64
        let wgDecryptErrors: UInt64
        let udpIOErrors: UInt64
        let dnsDirectFallbacks: UInt64
        let dnsDirectTimeouts: UInt64
        let dnsProxyTimeouts: UInt64
        let tcpPoolDrops: UInt64
        let udpNatDrops: UInt64
        let socks5Errors: UInt64
        let ingestDrops: UInt64
        let writeQueueDrops: UInt64
        let writeFlowFailures: UInt64
        let dnsDirectQueries: UInt64
        let dnsProxyQueries: UInt64
        let uptimeMs: UInt64
        let lastRxAgeMs: UInt64
        let txStalled: Bool
        let txStallDurationMs: UInt64

        static let zero = EngineErrorStats(
            wgHandshakeFailures: 0,
            wgDecryptErrors: 0,
            udpIOErrors: 0,
            dnsDirectFallbacks: 0,
            dnsDirectTimeouts: 0,
            dnsProxyTimeouts: 0,
            tcpPoolDrops: 0,
            udpNatDrops: 0,
            socks5Errors: 0,
            ingestDrops: 0,
            writeQueueDrops: 0,
            writeFlowFailures: 0,
            dnsDirectQueries: 0,
            dnsProxyQueries: 0,
            uptimeMs: 0,
            lastRxAgeMs: 0,
            txStalled: false,
            txStallDurationMs: 0
        )

        var anomalyCountersEqualKey: [UInt64] {
            let significantDnsFb: UInt64 = dnsDirectTimeouts > 0 ? dnsDirectFallbacks : 0
            return [wgHandshakeFailures, wgDecryptErrors, udpIOErrors, significantDnsFb, dnsDirectTimeouts,
                    dnsProxyTimeouts, tcpPoolDrops, udpNatDrops, socks5Errors,
                    ingestDrops, writeQueueDrops, writeFlowFailures]
        }

        var telemetryString: String {
            let upSec = uptimeMs / 1000
            return "uptime=\(upSec)s lastRxAge=\(lastRxAgeMs)ms dnsDirect=\(dnsDirectQueries)(fb=\(dnsDirectFallbacks),to=\(dnsDirectTimeouts)) dnsProxy=\(dnsProxyQueries)(to=\(dnsProxyTimeouts))"
        }

        var summaryString: String {
            var parts: [String] = []
            if wgHandshakeFailures > 0 { parts.append("wg_encap_err=\(wgHandshakeFailures)") }
            if wgDecryptErrors > 0 { parts.append("wg_decap_err=\(wgDecryptErrors)") }
            if udpIOErrors > 0 { parts.append("udp_err=\(udpIOErrors)") }
            if dnsDirectTimeouts > 0 && dnsDirectFallbacks > 0 { parts.append("dns_fb=\(dnsDirectFallbacks)") }
            if dnsDirectTimeouts > 0 { parts.append("dns_direct_to=\(dnsDirectTimeouts)") }
            if dnsProxyTimeouts > 0 { parts.append("dns_proxy_to=\(dnsProxyTimeouts)") }
            if tcpPoolDrops > 0 { parts.append("tcp_drop=\(tcpPoolDrops)") }
            if udpNatDrops > 0 { parts.append("udp_drop=\(udpNatDrops)") }
            if socks5Errors > 0 { parts.append("proxy_err=\(socks5Errors)") }
            if ingestDrops > 0 { parts.append("ingest_drop=\(ingestDrops)") }
            if writeQueueDrops > 0 { parts.append("txq_drop=\(writeQueueDrops)") }
            if writeFlowFailures > 0 { parts.append("flow_err=\(writeFlowFailures)") }
            if txStalled { parts.append("tx_stall=\(txStallDurationMs / 1000)s") }
            return parts.isEmpty ? "none" : parts.joined(separator: " ")
        }
    }

    func errorStats() -> EngineErrorStats {
        guard let handle = currentEngineHandle() else { return .zero }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(handle.ptr, &st)
        var pTxPkts: UInt64 = 0
        var pRxPkts: UInt64 = 0
        var pTxBytes: UInt64 = 0
        var pRxBytes: UInt64 = 0
        dsvpn_v4_get_proxy_stats(handle.ptr, &pTxPkts, &pRxPkts, &pTxBytes, &pRxBytes)
        let rxAge = (st.rx_packets > 0 && st.uptime_ms >= st.last_rx_uptime_ms)
            ? (st.uptime_ms - st.last_rx_uptime_ms)
            : st.uptime_ms
        let nowBoot = Self.monotonicBootSeconds()
        lock.lock()
        if st.rx_packets > lastObservedRxPacketsForBoot {
            lastObservedRxPacketsForBoot = st.rx_packets
            lastObservedRxBootSeconds = nowBoot
        }
        if sleeping {
            lastErrorStatsProxyRx = pRxPkts
            lastErrorStatsProxyTx = pTxPkts
            errorStatsStallSinceMs = nil
            errorStatsLastTxActivityMs = 0
            errorStatsTxAtStallStart = pTxPkts
            errorStatsNeedsBaselineResync = true
        } else if errorStatsNeedsBaselineResync || st.uptime_ms < lastErrorStatsUptimeMs || pRxPkts > lastErrorStatsProxyRx {
            errorStatsNeedsBaselineResync = false
            lastErrorStatsProxyRx = pRxPkts
            lastErrorStatsProxyTx = pTxPkts
            errorStatsStallSinceMs = nil
            errorStatsLastTxActivityMs = 0
            errorStatsTxAtStallStart = pTxPkts
        } else if pTxPkts > lastErrorStatsProxyTx {
            let priorDelta: UInt64 = lastErrorStatsProxyTx >= errorStatsTxAtStallStart ? (lastErrorStatsProxyTx - errorStatsTxAtStallStart) : 0
            if errorStatsStallSinceMs == nil
                || (priorDelta < 8 && StallIdleGapPolicy.shouldResetStaleAnchor(nowMs: st.uptime_ms, lastTxActivityMs: errorStatsLastTxActivityMs)) {
                errorStatsStallSinceMs = st.uptime_ms
                errorStatsTxAtStallStart = lastErrorStatsProxyTx
            }
            lastErrorStatsProxyTx = pTxPkts
            errorStatsLastTxActivityMs = st.uptime_ms
        } else if errorStatsStallSinceMs != nil {
            let currentDelta: UInt64 = pTxPkts >= errorStatsTxAtStallStart ? (pTxPkts - errorStatsTxAtStallStart) : 0
            if currentDelta < 8 && StallIdleGapPolicy.shouldResetStaleAnchor(nowMs: st.uptime_ms, lastTxActivityMs: errorStatsLastTxActivityMs) {
                errorStatsStallSinceMs = nil
                errorStatsLastTxActivityMs = 0
            }
        }
        lastErrorStatsUptimeMs = st.uptime_ms
        let txDeltaDuringStall: UInt64 = pTxPkts >= errorStatsTxAtStallStart ? (pTxPkts - errorStatsTxAtStallStart) : 0
        let stallDurationMs: UInt64 = errorStatsStallSinceMs.map { st.uptime_ms >= $0 ? (st.uptime_ms - $0) : 0 } ?? 0
        let isProxyTxStalled = errorStatsStallSinceMs != nil && txDeltaDuringStall >= 8 && stallDurationMs >= 15_000
        lock.unlock()
        writeLock.lock()
        let qDrops = writeQueueDrops
        let fFails = writeFlowFailures
        writeLock.unlock()
        return EngineErrorStats(
            wgHandshakeFailures: st.wg_handshake_failures,
            wgDecryptErrors: st.wg_decrypt_errors,
            udpIOErrors: st.udp_io_errors,
            dnsDirectFallbacks: st.dns_direct_fallbacks,
            dnsDirectTimeouts: st.dns_direct_timeouts,
            dnsProxyTimeouts: st.dns_proxy_timeouts,
            tcpPoolDrops: st.tcp_pool_drops,
            udpNatDrops: st.udp_nat_drops,
            socks5Errors: st.socks5_errors,
            ingestDrops: st.ingest_drops,
            writeQueueDrops: qDrops,
            writeFlowFailures: fFails,
            dnsDirectQueries: st.dns_direct_queries,
            dnsProxyQueries: st.dns_proxy_queries,
            uptimeMs: st.uptime_ms,
            lastRxAgeMs: rxAge,
            txStalled: isProxyTxStalled,
            txStallDurationMs: isProxyTxStalled ? stallDurationMs : 0
        )
    }

    func snapshot() -> TrafficSnapshot {
        guard let handle = currentEngineHandle() else {
            return TrafficSnapshot(packetsFromSystem: 0, packetsToSystem: 0, rxBytes: 0, txBytes: 0)
        }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(handle.ptr, &st)
        return TrafficSnapshot(
            packetsFromSystem: st.packets_from_system,
            packetsToSystem: st.packets_to_system,
            rxBytes: st.rx_bytes,
            txBytes: st.tx_bytes
        )
    }

    func healthSnapshot() -> HealthSnapshot {
        guard let handle = currentEngineHandle() else {
            return HealthSnapshot(
                txPackets: 0, rxPackets: 0, txBytes: 0, rxBytes: 0,
                proxyTxPackets: 0, proxyRxPackets: 0, proxyTxBytes: 0, proxyRxBytes: 0,
                isRecentlyActive: false,
                udpIOErrors: 0,
                wgHandshakeFailures: 0,
                proxyErrors: 0
            )
        }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(handle.ptr, &st)
        var pTxPkts: UInt64 = 0
        var pRxPkts: UInt64 = 0
        var pTxBytes: UInt64 = 0
        var pRxBytes: UInt64 = 0
        dsvpn_v4_get_proxy_stats(handle.ptr, &pTxPkts, &pRxPkts, &pTxBytes, &pRxBytes)
        let now = ProcessInfo.processInfo.systemUptime
        let nowBoot = Self.monotonicBootSeconds()
        lock.lock()
        if st.rx_packets > lastObservedRxPacketsForBoot {
            lastObservedRxPacketsForBoot = st.rx_packets
            lastObservedRxBootSeconds = nowBoot
        }
        if st.rx_packets > lastRxPacketsObserved || st.tx_packets > lastTxPacketsObserved {
            lastRxPacketsObserved = max(lastRxPacketsObserved, st.rx_packets)
            lastTxPacketsObserved = max(lastTxPacketsObserved, st.tx_packets)
            lastRxActivityUptime = now
        }
        let active = (now - lastRxActivityUptime) < 12.0
        lock.unlock()
        return HealthSnapshot(
            txPackets: st.tx_packets,
            rxPackets: st.rx_packets,
            txBytes: st.tx_bytes,
            rxBytes: st.rx_bytes,
            proxyTxPackets: pTxPkts,
            proxyRxPackets: pRxPkts,
            proxyTxBytes: pTxBytes,
            proxyRxBytes: pRxBytes,
            isRecentlyActive: active,
            udpIOErrors: st.udp_io_errors,
            wgHandshakeFailures: st.wg_handshake_failures,
            proxyErrors: st.socks5_errors
        )
    }

    func routingLogVersion() -> UInt64 {
        guard let handle = currentEngineHandle() else { return 0 }
        var st = DSVPNV4Stats()
        dsvpn_v4_get_stats(handle.ptr, &st)
        return st.routing_log_version
    }

    func routingLogSnapshot() -> SplitRuleLogSnapshot {
        guard let handle = currentEngineHandle() else { return .empty }
        var buf = [UInt8](repeating: 0, count: 64 * 1024)
        let n = buf.withUnsafeMutableBufferPointer { ptr in
            dsvpn_v4_copy_routing_logs(handle.ptr, ptr.baseAddress, ptr.count)
        }
        guard n > 0 else { return .empty }
        guard let items = try? JSONDecoder().decode([RustLogItem].self, from: Data(buf.prefix(n))) else {
            return .empty
        }
        var proxyCount = 0
        var directCount = 0
        var rejectCount = 0
        var entries: [SplitRuleLogEntry] = []
        entries.reserveCapacity(items.count)
        for (idx, item) in items.enumerated().reversed() {
            let act: RuleAction = item.action == "direct" ? .direct : (item.action == "reject" ? .reject : .proxy)
            switch act {
            case .proxy: proxyCount += 1
            case .direct: directCount += 1
            case .reject: rejectCount += 1
            }
            entries.append(SplitRuleLogEntry(
                id: UInt64(idx + 1),
                timestamp: item.timestamp,
                proto: "DNS",
                host: item.host,
                port: 53,
                resolvedIP: "",
                action: act,
                ruleDetail: item.match_type,
                rxBytes: 0,
                txBytes: 0,
                note: ""
            ))
        }
        return SplitRuleLogSnapshot(
            entries: entries,
            proxyCount: proxyCount,
            directCount: directCount,
            rejectCount: rejectCount,
            totalCount: entries.count
        )
    }

    func clearRoutingLogs() {
        if let handle = currentEngineHandle() {
            dsvpn_v4_clear_routing_logs(handle.ptr)
        }
    }

    struct EngineErrorLogEntry: Decodable, Sendable {
        let timestamp: Double
        let category: String
        let detail: String
    }

    func drainErrorLogs() -> [EngineErrorLogEntry] {
        guard let handle = currentEngineHandle() else { return [] }
        var buf = [UInt8](repeating: 0, count: 16 * 1024)
        let n = buf.withUnsafeMutableBufferPointer { ptr in
            dsvpn_v4_copy_error_logs(handle.ptr, ptr.baseAddress, ptr.count)
        }
        guard n > 0 else { return [] }
        let decoded = (try? JSONDecoder().decode([EngineErrorLogEntry].self, from: Data(buf.prefix(n)))) ?? []
        dsvpn_v4_clear_error_logs(handle.ptr)
        return decoded
    }

    func directRouteIPs() -> [IPv4CIDR] {
        guard let handle = currentEngineHandle() else { return [] }
        var rawIPs = [UInt32](repeating: 0, count: 512)
        let count = rawIPs.withUnsafeMutableBufferPointer { ptr in
            dsvpn_v4_copy_direct_ips(handle.ptr, ptr.baseAddress, ptr.count)
        }
        return rawIPs.prefix(count).map { IPv4CIDR(network: $0, prefix: 32) }
    }

    fileprivate func writePacketToFlow(_ pkt: Data, proto: NSNumber) {
        writeLock.lock()
        if writeStopped {
            writeLock.unlock()
            return
        }
        let unreadCount = pendingWritePackets.count - pendingWriteHead
        if unreadCount >= Self.maxPendingWritePackets || pendingWriteBytes + pkt.count > Self.maxPendingWriteBytes {
            // Tail-drop newest packet under extreme backpressure so already-queued
            // contiguous TCP segments deliver in order without head-of-line holes.
            writeQueueDrops &+= 1
            writeLock.unlock()
            return
        }
        pendingWritePackets.append(pkt)
        pendingWriteProtos.append(proto)
        pendingWriteBytes += pkt.count
        let shouldSchedule = !writeFlushScheduled
        if shouldSchedule {
            writeFlushScheduled = true
        }
        writeLock.unlock()

        if shouldSchedule {
            tunWriteQueue.async { [weak self] in
                self?.flushWriteQueue()
            }
        }
    }

    private func flushWriteQueue() {
        while true {
            let shouldContinue: Bool = autoreleasepool {
                writeLock.lock()
                let remaining = pendingWritePackets.count - pendingWriteHead
                if writeStopped || remaining <= 0 {
                    let keepCap = pendingWritePackets.capacity <= 1024
                    pendingWritePackets.removeAll(keepingCapacity: keepCap)
                    pendingWriteProtos.removeAll(keepingCapacity: keepCap)
                    pendingWriteHead = 0
                    pendingWriteBytes = 0
                    writeFlushScheduled = false
                    writeLock.unlock()
                    return false
                }
                let batchCount = min(256, remaining)
                let end = pendingWriteHead + batchCount
                let pkts = Array(pendingWritePackets[pendingWriteHead..<end])
                let protos = Array(pendingWriteProtos[pendingWriteHead..<end])
                var batchBytes = 0
                for p in pkts { batchBytes += p.count }
                pendingWriteHead = end
                if pendingWriteHead >= pendingWritePackets.count {
                    let keepCap = pendingWritePackets.capacity <= 1024
                    pendingWritePackets.removeAll(keepingCapacity: keepCap)
                    pendingWriteProtos.removeAll(keepingCapacity: keepCap)
                    pendingWriteHead = 0
                    pendingWriteBytes = 0
                } else {
                    pendingWriteBytes = max(0, pendingWriteBytes - batchBytes)
                    if pendingWriteHead >= 256 && pendingWriteHead * 2 >= pendingWritePackets.count {
                        pendingWritePackets.removeFirst(pendingWriteHead)
                        pendingWriteProtos.removeFirst(pendingWriteHead)
                        pendingWriteHead = 0
                    }
                }
                writeLock.unlock()

                let wrote = provider?.packetFlow.writePackets(pkts, withProtocols: protos) ?? false
                if !wrote {
                    writeLock.lock()
                    if !writeStopped {
                        writeFlowFailures &+= 1
                    }
                    writeLock.unlock()
                }
                return true
            }
            if !shouldContinue {
                return
            }
        }
    }

    private func startReadingPacketFlow() {
        guard let provider else { return }
        provider.packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            let shouldContinue: Bool = autoreleasepool {
                self.lock.lock()
                let isRunning = self.running
                let handle = self.engineHandle
                let inTransition = self.policyTransition
                self.lock.unlock()
                guard isRunning, let handle else { return false }

                if !inTransition {
                    for pkt in packets where !pkt.isEmpty {
                        pkt.withUnsafeBytes { raw in
                            if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                                _ = dsvpn_v4_ingest_packet(handle.ptr, base, pkt.count)
                            }
                        }
                    }
                }
                return true
            }
            if shouldContinue {
                self.startReadingPacketFlow()
            }
        }
    }

    /// Returns live physical-interface reachability independent of `NEProvider.defaultPath`.
    /// On iOS 26/27, installing Global default routes (`NEIPv4Route.default()` / `NEIPv6Route.default()`)
    /// on `utun` can temporarily lag `NEProvider.defaultPath.status` even while `en0` / `pdp_ip*`
    /// remain online with routable IP addresses.
    func physicalNetworkStatus() -> (isSatisfied: Bool, isExpensive: Bool) {
        lock.lock()
        let monSat = monitorPathSatisfied
        let monExp = monitorIsExpensive
        let wifiIdx = cachedWifiIfIndex
        let cellIdx = cachedCellularIfIndex
        let otherIdx = cachedOtherIfIndex
        lock.unlock()
        if monSat && (wifiIdx > 0 || cellIdx > 0 || otherIdx > 0) {
            return (true, monExp)
        }
        let live = Self.activePhysicalAddressState()
        if live.hasWifiOrWired {
            return (true, false)
        }
        if live.hasCellular {
            return (true, true)
        }
        return (false, monExp)
    }

    private static func activePhysicalAddressState() -> (hasWifiOrWired: Bool, hasCellular: Bool) {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return (false, false) }
        defer { freeifaddrs(ifaddrPtr) }
        var hasWifiOrWired = false
        var hasCellular = false
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let flags = cur.pointee.ifa_flags
            let isUpRunning = (flags & UInt32(IFF_UP | IFF_RUNNING)) == UInt32(IFF_UP | IFF_RUNNING)
            let isLoopback = (flags & UInt32(IFF_LOOPBACK)) != 0
            if isUpRunning && !isLoopback,
               let namePtr = cur.pointee.ifa_name,
               let addrPtr = cur.pointee.ifa_addr {
                let name = String(cString: namePtr)
                let isCellularIf = name == "pdp_ip0"
                let isWifiOrWiredIf = name.hasPrefix("en")
                if isCellularIf || isWifiOrWiredIf {
                    let family = Int32(addrPtr.pointee.sa_family)
                    var routable = false
                    if family == AF_INET {
                        var sin = sockaddr_in()
                        memcpy(&sin, addrPtr, MemoryLayout<sockaddr_in>.size)
                        let hostIP = UInt32(bigEndian: sin.sin_addr.s_addr)
                        let firstOctet = (hostIP >> 24) & 0xFF
                        let secondOctet = (hostIP >> 16) & 0xFF
                        if hostIP != 0 && firstOctet != 127 && !(firstOctet == 169 && secondOctet == 254) {
                            routable = true
                        }
                    } else if family == AF_INET6 {
                        var sin6 = sockaddr_in6()
                        memcpy(&sin6, addrPtr, MemoryLayout<sockaddr_in6>.size)
                        let bytes: [UInt8] = withUnsafeBytes(of: sin6.sin6_addr) { Array($0) }
                        let isUnspecified = bytes.allSatisfy { $0 == 0 }
                        let isLoopback6 = bytes[0..<15].allSatisfy { $0 == 0 } && bytes[15] == 1
                        let isLinkLocal6 = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
                        if !isUnspecified && !isLoopback6 && !isLinkLocal6 {
                            routable = true
                        }
                    }
                    if routable {
                        if isCellularIf { hasCellular = true }
                        if isWifiOrWiredIf { hasWifiOrWired = true }
                        if hasWifiOrWired && hasCellular { break }
                    }
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return (hasWifiOrWired, hasCellular)
    }

    private func currentDispatchedIfIndex() -> UInt32 {
        lock.lock()
        let v = lastDispatchedIfIndex
        lock.unlock()
        return v
    }

    private func recordDispatchedIfIndex(_ idx: UInt32) {
        guard idx > 0 else { return }
        lock.lock()
        lastDispatchedIfIndex = idx
        lock.unlock()
    }

    private func currentInterfaceIndex(isExpensive: Bool? = nil) -> UInt32 {
        lock.lock()
        let wifiIdx = cachedWifiIfIndex
        let cellIdx = cachedCellularIfIndex
        let otherIdx = cachedOtherIfIndex
        let activeIdx = monitorActiveIfIndex
        let monExpensive = monitorIsExpensive
        let monUsesWifi = monitorUsesWifi
        let monUsesCell = monitorUsesCellular
        lock.unlock()
        let providerExpensive: Bool? = (provider?.defaultPath?.status == .satisfied) ? provider?.defaultPath?.isExpensive : nil
        let expensive = isExpensive ?? providerExpensive ?? physicalNetworkStatus().isExpensive
        if expensive {
            if monExpensive && monUsesWifi && !monUsesCell && wifiIdx > 0 && Self.activeWifiOrWiredInterfaceIndex() != nil {
                return wifiIdx
            }
            let liveCell = Self.liveCellularInterfaces()
            if cellIdx > 0 && liveCell.all.contains(cellIdx) { return cellIdx }
            if let preferred = liveCell.preferred { return preferred }
            if activeIdx > 0 && activeIdx != cellIdx { return activeIdx }
            return 0
        } else {
            let liveWifiOrWired = Self.activeWifiOrWiredInterfaceIndex()
            if monUsesWifi && wifiIdx > 0 && liveWifiOrWired != nil { return wifiIdx }
            if activeIdx > 0 && activeIdx != cellIdx && liveWifiOrWired != nil { return activeIdx }
            if let liveWifiOrWired { return liveWifiOrWired }
            if otherIdx > 0 && otherIdx != cellIdx { return otherIdx }
            let liveCell = Self.liveCellularInterfaces()
            if cellIdx > 0 && liveCell.all.contains(cellIdx) { return cellIdx }
            if let preferred = liveCell.preferred { return preferred }
            return 0
        }
    }

    /// Finds an active Wi-Fi/wired `en*` interface that is UP, RUNNING, and holds a routable IPv4/IPv6 address.
    /// Prevents falling back to a stale `en0` index when Wi-Fi is turned off.
    private static func activeWifiOrWiredInterfaceIndex() -> UInt32? {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return nil }
        defer { freeifaddrs(ifaddrPtr) }
        var en0Candidate: UInt32?
        var ipv4Candidate: UInt32?
        var ipv6Candidate: UInt32?
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            let flags = current.pointee.ifa_flags
            let upRunningMask = UInt32(IFF_UP | IFF_RUNNING)
            let isUpRunning = (flags & upRunningMask) == upRunningMask
            if isUpRunning,
               let namePtr = current.pointee.ifa_name,
               let addr = current.pointee.ifa_addr {
                let name = String(cString: namePtr)
                if name.hasPrefix("en") {
                    let family = Int32(addr.pointee.sa_family)
                    if family == AF_INET {
                        var sin = sockaddr_in(); memcpy(&sin, addr, MemoryLayout<sockaddr_in>.size)
                        let hostIP = UInt32(bigEndian: sin.sin_addr.s_addr)
                        let firstOctet = (hostIP >> 24) & 0xFF
                        let top16 = (hostIP >> 16) & 0xFFFF
                        let isUsableV4 = hostIP != 0 && firstOctet != 127 && top16 != 0xA9FE
                        if isUsableV4 {
                            let idx = if_nametoindex(name)
                            if idx > 0 {
                                if name == "en0" { en0Candidate = idx }
                                ipv4Candidate = ipv4Candidate ?? idx
                            }
                        }
                    } else if family == AF_INET6 {
                        var sin6 = sockaddr_in6(); memcpy(&sin6, addr, MemoryLayout<sockaddr_in6>.size)
                        var a = sin6.sin6_addr
                        let bytes = withUnsafeBytes(of: &a) { Array($0) }
                        let isUnspecified = bytes.allSatisfy { $0 == 0 }
                        let isLoopback = bytes.prefix(15).allSatisfy { $0 == 0 } && bytes.last == 1
                        let isLinkLocal = bytes.count >= 2 && bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
                        if !isUnspecified && !isLoopback && !isLinkLocal {
                            let idx = if_nametoindex(name)
                            if idx > 0 {
                                if name == "en0" { en0Candidate = en0Candidate ?? idx }
                                ipv6Candidate = ipv6Candidate ?? idx
                            }
                        }
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }
        return en0Candidate ?? ipv4Candidate ?? ipv6Candidate
    }

    /// Finds the active primary cellular data interface (`pdp_ip0`, excluding auxiliary IMS/VoLTE
    /// `pdp_ip1+` contexts that have no public internet route) that is UP+RUNNING with a routable IP.
    private static func liveCellularInterfaces() -> (preferred: UInt32?, all: Set<UInt32>) {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return (nil, []) }
        defer { freeifaddrs(ifaddrPtr) }
        var pdp0Candidate: UInt32?
        var ipv4Candidate: UInt32?
        var ipv6Candidate: UInt32?
        var allLive = Set<UInt32>()
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            let flags = current.pointee.ifa_flags
            let upRunningMask = UInt32(IFF_UP | IFF_RUNNING)
            let isUpRunning = (flags & upRunningMask) == upRunningMask
            if isUpRunning,
               let namePtr = current.pointee.ifa_name,
               let addr = current.pointee.ifa_addr {
                let name = String(cString: namePtr)
                if name == "pdp_ip0" {
                    let family = Int32(addr.pointee.sa_family)
                    if family == AF_INET {
                        var sin = sockaddr_in(); memcpy(&sin, addr, MemoryLayout<sockaddr_in>.size)
                        let hostIP = UInt32(bigEndian: sin.sin_addr.s_addr)
                        let firstOctet = (hostIP >> 24) & 0xFF
                        let top16 = (hostIP >> 16) & 0xFFFF
                        let isUsableV4 = hostIP != 0 && firstOctet != 127 && top16 != 0xA9FE
                        if isUsableV4 {
                            let idx = if_nametoindex(name)
                            if idx > 0 {
                                allLive.insert(idx)
                                if name == "pdp_ip0" { pdp0Candidate = idx }
                                ipv4Candidate = ipv4Candidate ?? idx
                            }
                        }
                    } else if family == AF_INET6 {
                        var sin6 = sockaddr_in6(); memcpy(&sin6, addr, MemoryLayout<sockaddr_in6>.size)
                        var a = sin6.sin6_addr
                        let bytes = withUnsafeBytes(of: &a) { Array($0) }
                        let isUnspecified = bytes.allSatisfy { $0 == 0 }
                        let isLoopback = bytes.prefix(15).allSatisfy { $0 == 0 } && bytes.last == 1
                        let isLinkLocal = bytes.count >= 2 && bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
                        if !isUnspecified && !isLoopback && !isLinkLocal {
                            let idx = if_nametoindex(name)
                            if idx > 0 {
                                allLive.insert(idx)
                                if name == "pdp_ip0" { pdp0Candidate = pdp0Candidate ?? idx }
                                ipv6Candidate = ipv6Candidate ?? idx
                            }
                        }
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }
        return (pdp0Candidate ?? ipv4Candidate ?? ipv6Candidate, allLive)
    }

    private static func activeCellularInterfaceIndex() -> UInt32? {
        liveCellularInterfaces().preferred
    }

    private func buildConfigJSON(endpoint: WARPEndpoint, account: WARPAccount, preferences overridePreferences: UserSettings? = nil) throws -> String {
        lock.lock()
        let mtu = currentMTU
        let prefs = overridePreferences ?? preferences
        let isGlobal = isGlobalMode
        let finalAct = finalActionCode
        lock.unlock()

        let r0: UInt8 = account.reserved.count > 0 ? account.reserved[0] : 0
        let r1: UInt8 = account.reserved.count > 1 ? account.reserved[1] : 0
        let r2: UInt8 = account.reserved.count > 2 ? account.reserved[2] : 0
        let idxPath = isGlobal ? nil : (try? SplitRuleStore.shared.indexURL().path)
        let effectiveDNS = TunnelNetworkSettings.effectiveDNSServers(for: prefs)
        var seenV4 = Set<String>()
        var seenV6 = Set<String>()
        let allowedV4 = effectiveDNS.filter { IPAddressFamily.ipv4.contains($0) && seenV4.insert($0).inserted }
        let allowedV6 = effectiveDNS.filter { IPAddressFamily.ipv6.contains($0) && seenV6.insert($0).inserted }
        let allowedDNSV4 = (allowedV4.isEmpty && allowedV6.isEmpty) ? ["1.1.1.1", "1.0.0.1"] : allowedV4

        let cfg = RustEngineConfigJSON(
            private_key_b64: account.privateKey,
            peer_public_key_b64: account.peerPublicKey,
            reserved: [r0, r1, r2],
            endpoint_host: endpoint.transportEndpoint.host,
            endpoint_port: UInt16(clamping: endpoint.transportEndpoint.port),
            is_awg: endpoint.kind == .awg,
            awg_i1_preset: prefs.awgI1Preset.rawValue,
            warp_ipv4: account.ipv4,
            warp_ipv6: account.ipv6,
            mtu: mtu,
            is_global_mode: isGlobal,
            final_action: finalAct,
            use_ipv6_fakeip: prefs.addressFamily == .ipv6,
            block_external_dns: prefs.privacyMode != .off && !(isGlobal && prefs.doNotSetDNS),
            allowed_dns_ipv4s: allowedDNSV4,
            allowed_dns_ipv6s: allowedV6,
            direct_dns_servers: Self.safeDirectDNSServers(for: prefs, allowedV4: allowedDNSV4),
            direct_dns_doh_fallback: Self.effectiveDirectDNSDohFallback(for: prefs, isGlobal: isGlobal, allowedV4: allowedDNSV4),
            proxy_doh_url: Self.effectiveProxyDoHURL(for: prefs, isGlobal: isGlobal),
            idx_path: idxPath,
            if_index: { let idx = currentInterfaceIndex(); recordDispatchedIfIndex(idx); return idx }(),
            socks5_host: nil,
            socks5_port: 0,
            socks5_user: nil,
            socks5_pass: nil,
            primary_slot_kind: "warp",
            primary_anytls: nil,
            outbound_slots: GLaDOSSubscriptionStore().buildRustOutboundSlots(nonBlocking: true),
            anytls_quic_policy: prefs.anytlsQUICPolicy.rawValue
        )
        let data = try JSONEncoder().encode(cfg)
        guard let str = String(data: data, encoding: .utf8) else {
            throw WARPError.message("配置编码失败。")
        }
        return str
    }

    private func buildAnyTLSConfigJSON(node: AnyTLSNode, resolvedIPs: [String] = []) throws -> String {
        lock.lock()
        let mtu = currentMTU
        let prefs = preferences
        let isGlobal = isGlobalMode
        let finalAct = finalActionCode
        lock.unlock()

        let idxPath = isGlobal ? nil : (try? SplitRuleStore.shared.indexURL().path)
        let effectiveDNS = TunnelNetworkSettings.effectiveDNSServers(for: prefs)
        var seenV4 = Set<String>()
        var seenV6 = Set<String>()
        let allowedV4 = effectiveDNS.filter { IPAddressFamily.ipv4.contains($0) && seenV4.insert($0).inserted }
        let allowedV6 = effectiveDNS.filter { IPAddressFamily.ipv6.contains($0) && seenV6.insert($0).inserted }
        let allowedDNSV4 = (allowedV4.isEmpty && allowedV6.isEmpty) ? ["1.1.1.1", "1.0.0.1"] : allowedV4

        let primarySlot = RustOutboundSlotConfig(
            slot: 0,
            id: node.id,
            label: node.tag,
            kind: "anytls",
            server: node.server,
            port: UInt16(clamping: node.port),
            password: node.password,
            sni: node.sni,
            alpn: node.alpn,
            insecure: node.insecure,
            udp: node.udp,
            idleCheckSecs: UInt64(max(1, node.keepaliveCheckIntervalSeconds)),
            idleTimeoutSecs: UInt64(max(1, node.keepaliveTimeoutSeconds)),
            minIdleSession: UInt32(clamping: min(64, max(0, node.minIdleSession))),
            resolvedIPs: resolvedIPs.isEmpty ? TunnelNetworkSettings.cachedServerIPs(node.server) : resolvedIPs
        )

        let cfg = RustEngineConfigJSON(
            private_key_b64: "",
            peer_public_key_b64: "",
            reserved: [0, 0, 0],
            endpoint_host: "127.0.0.1",
            endpoint_port: 0,
            is_awg: false,
            awg_i1_preset: UserSettings.AWGI1Preset.dns.rawValue,
            warp_ipv4: "172.16.0.2",
            warp_ipv6: "fd00::2",
            mtu: mtu,
            is_global_mode: isGlobal,
            final_action: finalAct,
            use_ipv6_fakeip: prefs.addressFamily == .ipv6,
            block_external_dns: prefs.privacyMode != .off && !(isGlobal && prefs.doNotSetDNS),
            allowed_dns_ipv4s: allowedDNSV4,
            allowed_dns_ipv6s: allowedV6,
            direct_dns_servers: Self.safeDirectDNSServers(for: prefs, allowedV4: allowedDNSV4),
            direct_dns_doh_fallback: Self.effectiveDirectDNSDohFallback(for: prefs, isGlobal: isGlobal, allowedV4: allowedDNSV4),
            proxy_doh_url: Self.effectiveProxyDoHURL(for: prefs, isGlobal: isGlobal),
            idx_path: idxPath,
            if_index: { let idx = currentInterfaceIndex(); recordDispatchedIfIndex(idx); return idx }(),
            socks5_host: nil,
            socks5_port: 0,
            socks5_user: nil,
            socks5_pass: nil,
            primary_slot_kind: "anytls",
            primary_anytls: primarySlot,
            outbound_slots: GLaDOSSubscriptionStore().buildRustOutboundSlots(nonBlocking: true),
            anytls_quic_policy: prefs.anytlsQUICPolicy.rawValue
        )
        let data = try JSONEncoder().encode(cfg)
        guard let str = String(data: data, encoding: .utf8) else {
            throw WARPError.message("配置编码失败。")
        }
        return str
    }
}
