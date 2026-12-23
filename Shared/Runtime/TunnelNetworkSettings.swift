import Darwin
import Foundation
import NetworkExtension
import os

/// One immutable policy per provider generation. A split policy can never silently become global.
enum ProviderRoutingPolicy {
    case global
    case split(SplitRuleIndex)

    var revision: String? {
        if case .split(let index) = self { return index.revision }
        return nil
    }

    static func load(mode: RoutingMode, verifyDigest: Bool = true, using loader: (() throws -> SplitRuleIndex)? = nil) throws -> Self {
        switch mode {
        case .global: return .global
        case .split:
            if let loader {
                return .split(try loader())
            }
            return .split(try SplitRuleStore.shared.loadIndex(verifyDigest: verifyDigest))
        }
    }

    func validate(requestedRevision: String?) throws {
        guard revision == requestedRevision else { throw WARPError.message("规则版本已变化，请重新应用。") }
    }
}

enum RouteCaptureMode: Equatable, Sendable {
    case global
    case kernelBypass(included: Int, budget: Int, truncatedReject: Int)
    case fullCapture(reason: String)

    var summary: String {
        switch self {
        case .global:
            return "global"
        case .kernelBypass(let included, let budget, let truncatedReject):
            if truncatedReject > 0 {
                return "kernel-bypass(included=\(included)/\(budget), truncatedReject=\(truncatedReject))"
            }
            return "kernel-bypass(included=\(included)/\(budget))"
        case .fullCapture(let reason):
            return "full-capture(reason=\(reason))"
        }
    }
}

struct TunnelRoutePlan: @unchecked Sendable {
    let settings: NEPacketTunnelNetworkSettings
    let mode: RouteCaptureMode
    let includedCount: Int
    let excludedCount: Int
}

enum TunnelNetworkSettings {
    static let routeBudget = 350
    static let includedRouteBudget = 1500
    static let excludedRouteBudget = 350

    static func makeNativeL3(endpoint: WARPEndpoint, account: WARPAccount, mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = [],
        dynamicDirectIPv4s: [IPv4CIDR] = [], useL4FakeIP: Bool = false) throws -> NEPacketTunnelNetworkSettings {
        try makeNativeL3Plan(
            endpoint: endpoint, account: account, mtu: mtu, preferences: preferences,
            policy: policy, systemDNS: systemDNS, additionalEndpoints: additionalEndpoints,
            dynamicDirectIPv4s: dynamicDirectIPv4s, useL4FakeIP: useL4FakeIP
        ).settings
    }

    static func makeNativeL3Plan(endpoint: WARPEndpoint, account: WARPAccount, mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = [],
        dynamicDirectIPv4s: [IPv4CIDR] = [], useL4FakeIP: Bool = false) throws -> TunnelRoutePlan {
        guard endpoint.isValid, additionalEndpoints.allSatisfy(\.isValid) else { throw WARPError.message("无效的隧道端点。") }
        guard IPAddressFamily.ipv4.contains(account.ipv4) else { throw WARPError.message("WARP 账号缺少有效的 IPv4 隧道地址。") }
        return try buildNativeL3Plan(
            tunnelRemoteAddress: endpoint.transportEndpoint.host,
            localIPv4: account.ipv4,
            localIPv6: account.ipv6,
            endpointHosts: Array(Set(([endpoint] + additionalEndpoints).map { $0.transportEndpoint.host } + GLaDOSSubscriptionStore.sharedForRoutingRead.boundOutboundServerIPsNonBlocking())),
            mtu: mtu,
            preferences: preferences,
            policy: policy,
            systemDNS: systemDNS,
            dynamicDirectIPv4s: dynamicDirectIPv4s,
            useL4FakeIP: useL4FakeIP
        )
    }

    private static let dnsCache = OSAllocatedUnfairLock<[String: (ips: [String], updatedAt: TimeInterval)]>(initialState: [:])
    private static let inFlightDNSWaiters = OSAllocatedUnfairLock<[String: [@Sendable ([String]) -> Void]]>(initialState: [:])
    private static let dnsCacheTTL: TimeInterval = 600

    /// Monotonic clock including iOS deep sleep so DNS cache TTL advances during overnight standby.
    private static func monotonicBootSeconds() -> TimeInterval {
        let ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
        if ns > 0 {
            return TimeInterval(ns) / 1_000_000_000.0
        }
        return ProcessInfo.processInfo.systemUptime
    }
    private static let dnsResolveQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).dns.resolve", qos: .userInitiated, attributes: .concurrent)

    private static func resolveServerIPsBlocking(_ host: String) -> [String] {
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: IPPROTO_TCP,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else {
            return []
        }
        defer { freeaddrinfo(res) }
        var ips: [String] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            if let sa = info.pointee.ai_addr {
                var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, info.pointee.ai_addrlen, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: hostBuf)
                    if !ip.isEmpty && !ips.contains(ip) {
                        ips.append(ip)
                    }
                }
            }
            cur = info.pointee.ai_next
        }
        return ips
    }

    private static func storeDNSCache(host: String, ips: [String]) {
        let key = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !key.isEmpty, !ips.isEmpty else { return }
        let now = monotonicBootSeconds()
        dnsCache.withLock { cache in
            if cache.count >= 128 {
                cache = cache.filter { now - $0.value.updatedAt < dnsCacheTTL }
                if cache.count >= 128 {
                    let oldestKeys = cache.sorted { $0.value.updatedAt < $1.value.updatedAt }
                        .prefix(cache.count - 95)
                        .map(\.key)
                    for oldKey in oldestKeys {
                        cache.removeValue(forKey: oldKey)
                    }
                }
            }
            cache[key] = (ips: ips, updatedAt: now)
        }
    }

    /// Concurrently prewarms `dnsCache` for custom DoH/DoT hosts and bound AnyTLS outbound hosts
    /// before cold-start route construction so encrypted DNS and excludedRoutes are populated immediately.
    static func prewarmStartupDNSCacheAsync(
        preferences: UserSettings,
        extraHosts: [String] = [],
        timeout: TimeInterval = 2.0,
        callbackQueue: DispatchQueue,
        completion: @escaping @Sendable () -> Void
    ) {
        GLaDOSSubscriptionStore.sharedForRoutingRead.refreshOutboundHostSnapshotAsync(callbackQueue: dnsResolveQueue) { outboundHosts in
            var rawHosts: [String] = extraHosts + outboundHosts
            if let dohHost = preferences.preferredProxyDoHURL()?.host {
                rawHosts.append(dohHost)
            }
            if let dotHost = preferences.preferredProxyDoTServerName() {
                rawHosts.append(dotHost)
            }
            var seen = Set<String>()
            let hostsToResolve: [String] = rawHosts.compactMap { raw in
                let h = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard !h.isEmpty,
                      !IPAddressFamily.ipv4.contains(h),
                      !IPAddressFamily.ipv6.contains(h),
                      seen.insert(h).inserted else { return nil }
                let now = monotonicBootSeconds()
                let cachedFresh = dnsCache.withLock { cache in
                    cache[h].map { now - $0.updatedAt < dnsCacheTTL } ?? false
                }
                return cachedFresh ? nil : h
            }
            guard !hostsToResolve.isEmpty else {
                callbackQueue.async { completion() }
                return
            }
            let settledLock = OSAllocatedUnfairLock(initialState: false)
            let finishOnce: @Sendable () -> Void = {
                let shouldFire = settledLock.withLock { settled -> Bool in
                    guard !settled else { return false }
                    settled = true
                    return true
                }
                if shouldFire {
                    callbackQueue.async { completion() }
                }
            }
            let group = DispatchGroup()
            for host in hostsToResolve {
                group.enter()
                resolveServerIPsAsync(host, timeout: timeout, forceRefresh: true, callbackQueue: dnsResolveQueue) { _ in
                    group.leave()
                }
            }
            group.notify(queue: dnsResolveQueue) {
                finishOnce()
            }
            dnsResolveQueue.asyncAfter(deadline: .now() + timeout) {
                finishOnce()
            }
        }
    }

    /// Synchronous DNS helper strictly for explicitly gated non-UI callers (see `GLaDOSSubscriptionStore` `!nonBlocking`).
    static func resolveServerIPs(_ host: String) -> [String] {
        resolveServerIPs(host, timeout: 2.0)
    }

    private static let inFlightDNSRefreshes = OSAllocatedUnfairLock<Set<String>>(initialState: [])

    private static func refreshDNSCacheInBackground(_ host: String) {
        let shouldStart = inFlightDNSRefreshes.withLock { $0.insert(host).inserted }
        guard shouldStart else { return }
        dnsResolveQueue.async {
            defer { inFlightDNSRefreshes.withLock { _ = $0.remove(host) } }
            let fresh = resolveServerIPsBlocking(host)
            storeDNSCache(host: host, ips: fresh)
        }
    }

    /// Soft-expires all cached DNS entries so the next lookup refreshes in the background while retaining fallback IPs.
    static func invalidateDNSCache() {
        dnsCache.withLock { cache in
            for key in cache.keys {
                if let entry = cache[key] {
                    cache[key] = (entry.ips, -dnsCacheTTL)
                }
            }
        }
    }

    /// Non-blocking DNS resolver for serial control queues: returns immediately if literal IP or cached,
    /// otherwise resolves on `dnsResolveQueue` with a 2.0s deadline and invokes `completion` on `callbackQueue`.
    static func resolveServerIPsAsync(
        _ host: String,
        timeout: TimeInterval = 2.0,
        forceRefresh: Bool = false,
        callbackQueue: DispatchQueue,
        completion: @escaping @Sendable ([String]) -> Void
    ) {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else {
            callbackQueue.async { completion([]) }
            return
        }
        if IPAddressFamily.ipv4.contains(trimmed) || IPAddressFamily.ipv6.contains(trimmed) {
            callbackQueue.async { completion([trimmed]) }
            return
        }
        let now = monotonicBootSeconds()
        let cached = dnsCache.withLock { $0[trimmed] }
        let fallbackIPs = cached?.ips ?? []
        if !forceRefresh, let cached, !cached.ips.isEmpty {
            if now - cached.updatedAt >= dnsCacheTTL {
                refreshDNSCacheInBackground(trimmed)
            }
            callbackQueue.async { completion(cached.ips) }
            return
        }
        let completedLock = OSAllocatedUnfairLock(initialState: false)
        let finishOnce: @Sendable ([String]) -> Void = { ips in
            let shouldFire = completedLock.withLock { completed -> Bool in
                guard !completed else { return false }
                completed = true
                return true
            }
            if shouldFire {
                callbackQueue.async { completion(ips) }
            }
        }
        let shouldStart = inFlightDNSWaiters.withLock { map -> Bool in
            if map[trimmed] != nil {
                map[trimmed]?.append(finishOnce)
                return false
            }
            map[trimmed] = [finishOnce]
            return true
        }
        if shouldStart {
            dnsResolveQueue.async {
                let ips = resolveServerIPsBlocking(trimmed)
                if !ips.isEmpty {
                    storeDNSCache(host: trimmed, ips: ips)
                }
                let waiters = inFlightDNSWaiters.withLock { $0.removeValue(forKey: trimmed) } ?? []
                let resolved = ips.isEmpty ? fallbackIPs : ips
                for waiter in waiters {
                    waiter(resolved)
                }
            }
        }
        dnsResolveQueue.asyncAfter(deadline: .now() + max(0.2, timeout)) {
            finishOnce(fallbackIPs)
        }
    }

    /// Non-blocking DNS lookup for control-plane queues: returns literal or cached IPs immediately
    /// and warms missing/stale entries asynchronously on `dnsResolveQueue`.
    static func cachedServerIPs(_ host: String) -> [String] {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return [] }
        if IPAddressFamily.ipv4.contains(trimmed) || IPAddressFamily.ipv6.contains(trimmed) {
            return [trimmed]
        }
        let now = monotonicBootSeconds()
        let cached = dnsCache.withLock { $0[trimmed] }
        if let cached, !cached.ips.isEmpty {
            if now - cached.updatedAt >= dnsCacheTTL {
                refreshDNSCacheInBackground(trimmed)
            }
            return cached.ips
        }
        refreshDNSCacheInBackground(trimmed)
        return []
    }

    /// Synchronous DNS helper strictly for explicitly gated non-UI callers (see `WARPRegistration` `allowBlockingDNS`).
    static func resolveServerIPs(_ host: String, timeout: TimeInterval) -> [String] {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return [] }
        if IPAddressFamily.ipv4.contains(trimmed) || IPAddressFamily.ipv6.contains(trimmed) {
            return [trimmed]
        }
        let now = monotonicBootSeconds()
        let cached = dnsCache.withLock { $0[trimmed] }
        if let cached, !cached.ips.isEmpty {
            if now - cached.updatedAt >= dnsCacheTTL {
                refreshDNSCacheInBackground(trimmed)
            }
            return cached.ips
        }
        let shouldStart = inFlightDNSRefreshes.withLock { $0.insert(trimmed).inserted }
        if !shouldStart {
            // Another resolution for this host is already in flight; poll cache briefly without spawning duplicate getaddrinfo threads.
            let deadline = monotonicBootSeconds() + max(0.1, timeout)
            while monotonicBootSeconds() < deadline {
                if let fresh = dnsCache.withLock({ $0[trimmed]?.ips }), !fresh.isEmpty {
                    return fresh
                }
                if !inFlightDNSRefreshes.withLock({ $0.contains(trimmed) }) {
                    break
                }
                Thread.sleep(forTimeInterval: 0.02)
            }
            return dnsCache.withLock { $0[trimmed]?.ips ?? [] }
        }
        let sem = DispatchSemaphore(value: 0)
        let resolvedLock = OSAllocatedUnfairLock<[String]>(initialState: [])
        dnsResolveQueue.async {
            defer { inFlightDNSRefreshes.withLock { _ = $0.remove(trimmed) } }
            let ips = resolveServerIPsBlocking(trimmed)
            storeDNSCache(host: trimmed, ips: ips)
            resolvedLock.withLock { $0 = ips }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + max(0.1, timeout))
        return resolvedLock.withLock { $0 }
    }

    static func resolveTunnelRemoteAddress(host: String, resolvedIPs: [String], family: IPAddressFamily) -> String {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if IPAddressFamily.ipv4.contains(trimmed) || IPAddressFamily.ipv6.contains(trimmed) {
            return trimmed
        }
        let preferred = resolvedIPs.first { family.contains($0) }
        let anyValid = resolvedIPs.first { IPAddressFamily.ipv4.contains($0) || IPAddressFamily.ipv6.contains($0) }
        return preferred ?? anyValid ?? "192.0.2.1"
    }

    static func makeAnyTLSNativeL3Plan(node: AnyTLSNode, mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [],
        resolvedServerIPs: [String]? = nil,
        dynamicDirectIPv4s: [IPv4CIDR] = [], useL4FakeIP: Bool = false) throws -> TunnelRoutePlan {
        let host = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, (1...65535).contains(node.port) else {
            throw WARPError.message("无效的 GLaDOS AnyTLS 节点地址或端口。")
        }
        let isLiteralHost = IPAddressFamily.ipv4.contains(host) || IPAddressFamily.ipv6.contains(host)
        let rawExtraIPs: [String] = resolvedServerIPs ?? (isLiteralHost ? [host] : cachedServerIPs(host))
        let extraIPs: [String] = rawExtraIPs.compactMap {
            let trimmed = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return (IPAddressFamily.ipv4.contains(trimmed) || IPAddressFamily.ipv6.contains(trimmed)) ? trimmed : nil
        }
        // In split (kernel-bypass) mode, server IPs are not inside utun includedRoutes so there is no routing loop;
        // in any full-capture configuration (.global, strict privacy, or split with non-direct final action),
        // unresolved server domains would loop back into utun and must abort startup.
        let willUseFullCapture: Bool = {
            if preferences.routing.mode == .global || preferences.privacyMode == .strict { return true }
            if case .split(let idx) = policy, idx.finalAction != .direct { return true }
            return false
        }()
        if willUseFullCapture {
            guard isLiteralHost || !extraIPs.isEmpty else {
                throw WARPError.message("无法解析节点服务器地址，已中止路由应用以避免回环。")
            }
        }
        let remoteAddress = resolveTunnelRemoteAddress(host: host, resolvedIPs: extraIPs, family: preferences.addressFamily)
        let hosts = Array(Set([host] + extraIPs + GLaDOSSubscriptionStore.sharedForRoutingRead.boundOutboundServerIPsNonBlocking()))
        let plan = try buildNativeL3Plan(
            tunnelRemoteAddress: remoteAddress,
            localIPv4: "172.16.0.2",
            localIPv6: "fd00::2",
            endpointHosts: hosts,
            mtu: mtu,
            preferences: preferences,
            policy: policy,
            systemDNS: systemDNS,
            dynamicDirectIPv4s: dynamicDirectIPv4s,
            useL4FakeIP: useL4FakeIP
        )
        if case .fullCapture = plan.mode, !isLiteralHost, extraIPs.isEmpty {
            throw WARPError.message("无法解析节点服务器地址，已中止路由应用以避免回环。")
        }
        return plan
    }

    static func effectiveDNSServers(for preferences: UserSettings) -> [String] {
        let customIPs = preferences.resolvedCustomDNSBootstrapIPs(resolver: Self.cachedServerIPs)
        if !customIPs.isEmpty {
            return customIPs
        }
        if preferences.privacyMode != .off {
            return preferences.addressFamily == .ipv6
                ? ["9.9.9.9", "2620:fe::fe"]
                : UserSettings.defaultProxyDoHBootstrapIPs
        }
        return preferences.addressFamily == .ipv6
            ? ["1.1.1.1", "2606:4700:4700::1111"]
            : ["1.1.1.1", "1.0.0.1"]
    }

    private static func buildNativeL3Plan(tunnelRemoteAddress: String, localIPv4: String, localIPv6: String,
        endpointHosts: [String], mtu: Int, preferences: UserSettings,
        policy: ProviderRoutingPolicy, systemDNS: [String] = [],
        dynamicDirectIPv4s: [IPv4CIDR] = [], useL4FakeIP: Bool = false) throws -> TunnelRoutePlan {
        guard (policy.revision != nil) == (preferences.routing.mode == .split) else { throw WARPError.message("路由索引与模式不匹配。") }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        settings.mtu = NSNumber(value: mtu)
        let v4 = NEIPv4Settings(addresses: [localIPv4], subnetMasks: ["255.255.255.255"])
        let dnsServers = Self.effectiveDNSServers(for: preferences)
        // Split routing relies on FakeIP virtual DNS; ignore doNotSetDNS when split mode is active.
        let isGlobalPolicy: Bool
        if case .global = policy { isGlobalPolicy = true } else { isGlobalPolicy = false }
        let effectiveDoNotSetDNS = (isGlobalPolicy || !useL4FakeIP) ? preferences.doNotSetDNS : false
        let dnsHosts = effectiveDoNotSetDNS ? systemDNS : dnsServers
        let dnsV4 = dnsHosts.compactMap { IPv4CIDR(cidrString: $0) }
        var v6Includes: [NEIPv6Route] = [NEIPv6Route.default()]
        var v6Excludes: [NEIPv6Route] = []
        v4.includedRoutes = [NEIPv4Route.default()]
        var routeMode: RouteCaptureMode = .global
        switch policy {
        case .global:
            // Global keeps LAN exceptions unless strict Kill Switch is enabled, and never leaks
            // domestic DNS resolvers (223.5.5.5 / 119.29.29.29) when privacy protection is active.
            // Use native default routes (/0) so iOS keeps NEProvider.defaultPath and Wi-Fi <-> 5G
            // handover reachability probes intact while routing user IPv4/IPv6 traffic through utun.
            v4.includedRoutes = [NEIPv4Route.default()]
            v6Includes = [NEIPv6Route.default()]
            var seenV4 = Set<String>()
            var seenV6 = Set<String>()
            var exclusions: [NEIPv4Route] = []
            // Always add endpoint hosts first so they are never trimmed by excludedRouteBudget.
            for host in Set(endpointHosts) {
                if let cidr = IPv4CIDR(cidrString: host) {
                    let route = cidr.neIPv4Route
                    let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                    if seenV4.insert(key).inserted { exclusions.append(route) }
                } else if IPAddressFamily.ipv6.contains(host), seenV6.insert(host).inserted {
                    v6Excludes.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128))
                }
            }
            let optionalRoutes = preferences.privacyMode == .strict
                ? [NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0")]
                : CNExcludedRoutes.lanRoutes()
            for route in optionalRoutes {
                guard exclusions.count + v6Excludes.count < excludedRouteBudget else { break }
                let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                if seenV4.insert(key).inserted { exclusions.append(route) }
            }
            if effectiveDoNotSetDNS {
                for host in Set(systemDNS) {
                    guard exclusions.count + v6Excludes.count < excludedRouteBudget else { break }
                    if let cidr = IPv4CIDR(cidrString: host) {
                        let route = cidr.neIPv4Route
                        let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                        if seenV4.insert(key).inserted { exclusions.append(route) }
                    } else if IPAddressFamily.ipv6.contains(host), seenV6.insert(host).inserted {
                        v6Excludes.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128))
                    }
                }
            }
            v4.excludedRoutes = exclusions
        case .split(let index):
            if useL4FakeIP {
                let endpointExclusions: [NEIPv4Route] = Set(endpointHosts).compactMap { host in
                    if let cidr = IPv4CIDR(cidrString: host) { return cidr.neIPv4Route }
                    if IPAddressFamily.ipv6.contains(host) { v6Excludes.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128)) }
                    return nil
                }
                // Kernel-bypass whitelist fast path: when finalAction == .direct, capture ONLY
                // P0 (FakeIP + DNS), P1 (.proxy CIDRs), and P2 (.reject CIDRs up to remaining budget)
                // so domestic traffic flows natively through iOS Wi-Fi/5G without touching utun.
                var appliedKernelBypass = false
                if index.finalAction == .direct, preferences.privacyMode != .strict {
                    let fakeIPv4PoolCIDR = IPv4CIDR(network: 0xC612_0000, prefix: 15) // 198.18.0.0/15
                    var p0CIDRs = Set<IPv4CIDR>([fakeIPv4PoolCIDR])
                    p0CIDRs.formUnion(dnsV4)
                    var v6BypassSeen = Set<String>()
                    var v6BypassIncludes: [NEIPv6Route] = []
                    func appendV6Bypass(_ dest: String, prefix: Int) {
                        let key = "\(dest.lowercased())/\(prefix)"
                        if v6BypassSeen.insert(key).inserted {
                            v6BypassIncludes.append(NEIPv6Route(destinationAddress: dest, networkPrefixLength: NSNumber(value: prefix)))
                        }
                    }
                    for host in dnsHosts where IPAddressFamily.ipv6.contains(host) {
                        appendV6Bypass(host, prefix: 128)
                    }
                    var v6ProxyOverflow = false
                    if preferences.addressFamily == .ipv6 {
                        appendV6Bypass("fd00:198:18::", prefix: 48)
                    }
                    // In FINAL=.direct non-strict kernelBypass mode, narrow IPv6 capture to DNS + .proxy/.reject
                    // CIDRs even when addressFamily == .ipv4 so domestic dual-stack IPv6 bypasses utun natively
                    // (foreign domains already receive AAAA NODATA from FakeIP DNS, preventing IPv6 leaks).
                    let v6RuleBudget = max(0, includedRouteBudget - p0CIDRs.count - v6BypassIncludes.count)
                    let v6ProxyList = index.ipv6Cidrs(for: .proxy, maxCount: v6RuleBudget + 1)
                    if v6ProxyList.count > v6RuleBudget {
                        v6ProxyOverflow = true
                    } else {
                        for cidr6 in v6ProxyList {
                            if let dest = cidr6.destinationAddressString {
                                appendV6Bypass(dest, prefix: Int(cidr6.prefix))
                            }
                        }
                    }
                    let remainingAfterP0 = includedRouteBudget - p0CIDRs.count - v6BypassIncludes.count
                    let proxySlice = index.cidrs(for: .proxy, maxCount: max(0, remainingAfterP0))
                    var includeCIDRs = p0CIDRs
                    includeCIDRs.formUnion(proxySlice.cidrs)
                    if !v6ProxyOverflow && proxySlice.truncated == 0 && (includeCIDRs.count + v6BypassIncludes.count <= includedRouteBudget) {
                        let remainingForReject = max(0, includedRouteBudget - includeCIDRs.count - v6BypassIncludes.count)
                        let rejectSlice = index.cidrs(for: .reject, maxCount: remainingForReject)
                        includeCIDRs.formUnion(rejectSlice.cidrs)
                        while includeCIDRs.count + v6BypassIncludes.count > includedRouteBudget,
                              let extra = rejectSlice.cidrs.last(where: { !p0CIDRs.contains($0) && !proxySlice.cidrs.contains($0) && includeCIDRs.contains($0) }) {
                            includeCIDRs.remove(extra)
                        }
                        let remainingForV6Reject = max(0, includedRouteBudget - includeCIDRs.count - v6BypassIncludes.count)
                        for cidr6 in index.ipv6Cidrs(for: .reject, maxCount: remainingForV6Reject) {
                            if let dest = cidr6.destinationAddressString {
                                appendV6Bypass(dest, prefix: Int(cidr6.prefix))
                            }
                        }
                        v4.includedRoutes = includeCIDRs.sorted { ($0.network, $0.prefix) < ($1.network, $1.prefix) }.map(\.neIPv4Route)
                        let directDNSExclusions: [NEIPv4Route] = preferences.effectiveDirectDNSServers(excludingProxyV4: dnsHosts).compactMap { ip -> NEIPv4Route? in
                            guard let cidr = IPv4CIDR(cidrString: ip), !dnsV4.contains(where: { cidr.overlaps($0) }) else { return nil }
                            return cidr.neIPv4Route
                        }
                        var kbSeen = Set<String>()
                        let kbDeduped = (directDNSExclusions + endpointExclusions).filter { route in
                            let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                            return kbSeen.insert(key).inserted
                        }
                        if kbDeduped.count + v6Excludes.count > excludedRouteBudget {
                            let mandatoryKeys = Set(endpointExclusions.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" })
                            let mandatory = kbDeduped.filter { mandatoryKeys.contains("\($0.destinationAddress)/\($0.destinationSubnetMask)") }
                            let optional = kbDeduped.filter { !mandatoryKeys.contains("\($0.destinationAddress)/\($0.destinationSubnetMask)") }
                            let keepOptional = max(0, excludedRouteBudget - mandatory.count - v6Excludes.count)
                            v4.excludedRoutes = Array(optional.prefix(keepOptional)) + mandatory
                        } else {
                            v4.excludedRoutes = kbDeduped
                        }
                        v6Includes = v6BypassIncludes
                        routeMode = .kernelBypass(
                            included: includeCIDRs.count + v6BypassIncludes.count,
                            budget: includedRouteBudget,
                            truncatedReject: rejectSlice.truncated
                        )
                        appliedKernelBypass = true
                    } else {
                        routeMode = .fullCapture(reason: "proxy-cidr-overflow")
                        Logger(subsystem: AppIdentity.diagnosticsSubsystem, category: "TunnelNetworkSettings")
                            .warning("Split proxy CIDRs exceeded includedRouteBudget (\(includedRouteBudget)); falling back to full-capture FakeIP mode.")
                    }
                } else {
                    let reason = preferences.privacyMode == .strict ? "strict-privacy" : "final-\(index.finalAction.rawValue)"
                    routeMode = .fullCapture(reason: reason)
                }
                if !appliedKernelBypass {
                    // Full-capture FakeIP mode (for finalAction == .proxy/.reject or strict Kill Switch).
                    // Use native default routes (/0) so iOS Wi-Fi <-> 5G handover and defaultPath remain healthy.
                    v4.includedRoutes = [NEIPv4Route.default()]
                    v6Includes = [NEIPv6Route.default()]
                    var exclusions = preferences.privacyMode == .strict ? [NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0")] : CNExcludedRoutes.lanRoutes()
                    if preferences.privacyMode != .strict {
                        let directDNSExclusions: [NEIPv4Route] = preferences.effectiveDirectDNSServers(excludingProxyV4: dnsHosts).compactMap { ip -> NEIPv4Route? in
                            guard let cidr = IPv4CIDR(cidrString: ip), !dnsV4.contains(where: { cidr.overlaps($0) }) else { return nil }
                            return cidr.neIPv4Route
                        }
                        exclusions.append(contentsOf: directDNSExclusions)
                        if preferences.addressFamily == .ipv6, preferences.routing.region == .cn {
                            for v6DNS in ["2400:3200::1", "2402:4e00::"] where !dnsHosts.contains(v6DNS) && !endpointHosts.contains(v6DNS) {
                                v6Excludes.append(NEIPv6Route(destinationAddress: v6DNS, networkPrefixLength: 128))
                            }
                        }
                        if index.finalAction == .proxy {
                            let staticCN = preferences.routing.region == .cn ? CNExcludedRoutes.cnRoutes(limit: 200) : []
                            let cnAndDynamic = staticCN + dynamicDirectIPv4s.map(\.neIPv4Route)
                            let safeBypass = cnAndDynamic.filter { route in
                                guard let cidr = Self.cidr(from: route), cidr.prefix > 0 else { return false }
                                return !dnsV4.contains(where: { cidr.overlaps($0) })
                                    && !index.overlaps(cidr, action: .proxy)
                                    && !index.overlaps(cidr, action: .reject)
                            }
                            exclusions.append(contentsOf: safeBypass)
                        }
                    }
                    exclusions.append(contentsOf: endpointExclusions)
                    var seen = Set<String>()
                    let deduped = exclusions.filter { route in
                        let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                        return seen.insert(key).inserted
                    }
                    if deduped.count + v6Excludes.count > excludedRouteBudget {
                        let mandatoryKeys = Set(endpointExclusions.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" })
                        let mandatory = deduped.filter { mandatoryKeys.contains("\($0.destinationAddress)/\($0.destinationSubnetMask)") }
                        let optional = deduped.filter { !mandatoryKeys.contains("\($0.destinationAddress)/\($0.destinationSubnetMask)") }
                        let keepOptional = max(0, excludedRouteBudget - mandatory.count - v6Excludes.count)
                        v4.excludedRoutes = Array(optional.prefix(keepOptional)) + mandatory
                    } else {
                        v4.excludedRoutes = deduped
                    }
                }
            } else if index.finalAction == .direct {
                guard !index.hasProtectedDomainRules, !effectiveDoNotSetDNS || !systemDNS.isEmpty else {
                    throw WARPError.message("直连兜底无法安全表达域名保护规则或未知系统 DNS。")
                }
                var routes: Set<IPv4CIDR> = Set(dnsV4)
                for action in [RuleAction.reject, .proxy] {
                    routes.formUnion(try index.cidrs(for: action, limit: routeBudget))
                }
                v6Includes = dnsHosts.filter { IPAddressFamily.ipv6.contains($0) }.map { NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128) }
                guard routes.count + v6Includes.count <= routeBudget else { throw WARPError.message("受保护路由超过系统预算，已拒绝应用。") }
                v4.includedRoutes = routes.sorted { ($0.network, $0.prefix) < ($1.network, $1.prefix) }.map { $0.neIPv4Route }
            } else if index.finalAction == .proxy {
                guard !effectiveDoNotSetDNS || !systemDNS.isEmpty else {
                    throw WARPError.message("当前分流模式无法安全排除未知系统 DNS。")
                }
                // Static CN aggregates + stable learned domestic /32s bypass the tunnel at kernel
                // level. The full rule index remains in the data plane.
                // Endpoint server /32 exclusions are preserved unconditionally to prevent routing loops.
                var endpointExclusions: [NEIPv4Route] = []
                var seen = Set<String>()
                for host in Set(endpointHosts) {
                    if let cidr = IPv4CIDR(cidrString: host) {
                        let route = cidr.neIPv4Route
                        let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                        if seen.insert(key).inserted { endpointExclusions.append(route) }
                    } else if IPAddressFamily.ipv6.contains(host) {
                        v6Excludes.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128))
                    }
                }
                var optionalCandidates = CNExcludedRoutes.lanRoutes() + (preferences.routing.region == .cn ? CNExcludedRoutes.cnRoutes(limit: 100) : [])
                optionalCandidates.append(contentsOf: dynamicDirectIPv4s.map(\.neIPv4Route))
                optionalCandidates = optionalCandidates.filter { route in
                    let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
                    guard seen.insert(key).inserted, let cidr = Self.cidr(from: route) else { return false }
                    return cidr.prefix > 0
                        && !dnsV4.contains { cidr.overlaps($0) }
                        && !index.overlaps(cidr, action: .proxy)
                        && !index.overlaps(cidr, action: .reject)
                }
                let optionalBudget = max(0, routeBudget - endpointExclusions.count - v6Excludes.count)
                if optionalCandidates.count > optionalBudget {
                    optionalCandidates = Array(optionalCandidates.prefix(optionalBudget))
                }
                v4.excludedRoutes = endpointExclusions + optionalCandidates
            } else {
                // finalAction == .reject: capture both stacks via native default routes without LAN, endpoint, or DNS bypass.
                v4.includedRoutes = [NEIPv4Route.default()]
                v6Includes = [NEIPv6Route.default()]
                v4.excludedRoutes = []
            }
        }
        settings.ipv4Settings = v4
        if preferences.addressFamily == .ipv6 {
            guard IPAddressFamily.ipv6.contains(localIPv6) else { throw WARPError.message("无法安全设置 IPv6 路由，账号缺少 IPv6 隧道地址。") }
            let v6 = NEIPv6Settings(addresses: [localIPv6], networkPrefixLengths: [128])
            v6.includedRoutes = v6Includes
            v6.excludedRoutes = v6Excludes
            settings.ipv6Settings = v6
        } else if (preferences.routing.mode == .split && !v6Includes.isEmpty) || preferences.routing.mode == .global {
            // Capture targeted IPv6 routes in Split+IPv4 or full IPv6 in Global+IPv4 even on IPv4-only accounts.
            let v6Addr = IPAddressFamily.ipv6.contains(localIPv6) ? localIPv6 : "fd00::1"
            let v6 = NEIPv6Settings(addresses: [v6Addr], networkPrefixLengths: [128])
            v6.includedRoutes = v6Includes
            v6.excludedRoutes = v6Excludes
            settings.ipv6Settings = v6
        }
        if !effectiveDoNotSetDNS {
            settings.dnsSettings = makeDNSSettings(preferences: preferences, policy: policy, fallbackServers: dnsServers)
        }
        return TunnelRoutePlan(
            settings: settings,
            mode: routeMode,
            includedCount: (v4.includedRoutes?.count ?? 0) + (settings.ipv6Settings?.includedRoutes?.count ?? 0),
            excludedCount: (v4.excludedRoutes?.count ?? 0) + (settings.ipv6Settings?.excludedRoutes?.count ?? 0)
        )
    }

    private static func makeDNSSettings(
        preferences: UserSettings,
        policy: ProviderRoutingPolicy,
        fallbackServers: [String]
    ) -> NEDNSSettings {
        // In Global mode with privacy protection active, configure native iOS encrypted DNS
        // (DoH / DoT). mDNSResponder sends this TLS 1.3 stream through utun -> WireGuard,
        // preventing both the local ISP and Cloudflare WARP from observing plaintext DNS.
        if case .global = policy, preferences.privacyMode != .off {
            let customBootstrap = preferences.resolvedCustomDNSBootstrapIPs(resolver: Self.cachedServerIPs)
            if let customDoH = preferences.preferredProxyDoHURL() {
                if !customBootstrap.isEmpty {
                    let doh = NEDNSOverHTTPSSettings(servers: customBootstrap)
                    doh.serverURL = customDoH
                    doh.matchDomains = [""]
                    doh.matchDomainsNoSearch = true
                    return doh
                }
                // Bootstrap DNS resolution timed out: fall back to Quad9 encrypted DoH
                // (never plaintext DNS in privacy mode, and never empty servers list).
                return Self.makeDefaultPrivacyFallbackDNS(fallbackServers: fallbackServers, addressFamily: preferences.addressFamily)
            }
            if let customDoT = preferences.preferredProxyDoTServerName() {
                if !customBootstrap.isEmpty {
                    let dot = NEDNSOverTLSSettings(servers: customBootstrap)
                    dot.serverName = customDoT
                    dot.matchDomains = [""]
                    dot.matchDomainsNoSearch = true
                    return dot
                }
                return Self.makeDefaultPrivacyFallbackDNS(fallbackServers: fallbackServers, addressFamily: preferences.addressFamily)
            }
            if preferences.privacyMode == .strict || customBootstrap.isEmpty {
                return Self.makeDefaultPrivacyFallbackDNS(fallbackServers: fallbackServers, addressFamily: preferences.addressFamily)
            }
        }
        let dns = NEDNSSettings(servers: fallbackServers)
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        return dns
    }

    private static func makeDefaultPrivacyFallbackDNS(fallbackServers: [String], addressFamily: IPAddressFamily) -> NEDNSSettings {
        if let defaultDoH = URL(string: UserSettings.defaultProxyDoHURL) {
            // Always pair Quad9's DoH serverURL with Quad9's own bootstrap IPs so TLS SNI/cert verification
            // never mismatches when the user configured a plaintext custom IP (e.g. 8.8.8.8) in Global + Strict mode.
            let quad9Servers = addressFamily == .ipv6 ? ["9.9.9.9", "2620:fe::fe"] : UserSettings.defaultProxyDoHBootstrapIPs
            let doh = NEDNSOverHTTPSSettings(servers: quad9Servers)
            doh.serverURL = defaultDoH
            doh.matchDomains = [""]
            doh.matchDomainsNoSearch = true
            return doh
        }
        let dns = NEDNSSettings(servers: fallbackServers)
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        return dns
    }

    // Legacy Clash TUN callers supply the in-tunnel DNS listener rather than a WARP account.
    // Clash evaluates policy in userspace; unlike Native L3 it uses synthetic interface addresses.
    static func make(endpoint: WARPEndpoint, mtu: Int, dnsAddress: String, preferences: UserSettings = UserSettings(),
        systemDNS: [String] = [], additionalEndpoints: [WARPEndpoint] = []) throws -> NEPacketTunnelNetworkSettings {
        guard endpoint.isValid, additionalEndpoints.allSatisfy(\.isValid) else { throw WARPError.message("无效的隧道端点。") }
        let result = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: endpoint.transportEndpoint.host)
        result.mtu = NSNumber(value: mtu)
        let v4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.252"])
        let v6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [126])
        v4.includedRoutes = [.default()]
        v6.includedRoutes = [.default()]
        let hosts = ([endpoint] + additionalEndpoints).map { $0.transportEndpoint.host } + (preferences.doNotSetDNS ? systemDNS : [])
        var seen = Set<String>()
        let unique = hosts.filter { seen.insert($0).inserted }
        v4.excludedRoutes = unique.filter { IPAddressFamily.ipv4.contains($0) }.map { NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255") }
        v6.excludedRoutes = unique.filter { IPAddressFamily.ipv6.contains($0) }.map { NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128) }
        result.ipv4Settings = v4; result.ipv6Settings = v6
        if !preferences.doNotSetDNS {
            let dns = NEDNSSettings(servers: [dnsAddress]); dns.matchDomains = [""]; dns.matchDomainsNoSearch = true
            result.dnsSettings = dns
        }
        return result
    }

    private static func cidr(from route: NEIPv4Route) -> IPv4CIDR? {
        let octets = route.destinationSubnetMask.split(separator: ".").compactMap { UInt8(String($0)) }
        guard octets.count == 4 else { return nil }
        let mask = octets.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let prefix = mask.nonzeroBitCount
        guard prefix <= 32,
              mask == (prefix == 0 ? 0 : (~UInt32(0) << (32 - UInt32(prefix)))) else { return nil }
        return IPv4CIDR(cidrString: route.destinationAddress + "/" + String(prefix))
    }

}
