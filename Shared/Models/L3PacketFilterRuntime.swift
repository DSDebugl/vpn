import DSVPNL3
import Foundation
import os

/// Native L3 packet filter with a read-only policy mapping and bounded diagnostic caches.
final class L3PacketFilterRuntime: @unchecked Sendable {
    enum Decision {
        case allow
        case drop
        case localReply(Data, Int32)
        case directDNS(qname: String, originalPacket: Data, ihl: Int)
        case directUDP(host: String?, targetIP: UInt32, targetPort: UInt16, originalPacket: Data, ihl: Int)
        case directTCP(host: String?, targetIP: UInt32, targetPort: UInt16, originalPacket: Data, ihl: Int)
        case proxyFakeIP(qname: String, fakeIP: UInt32, proto: UInt8, srcPort: UInt16, dstPort: UInt16, originalPacket: Data, ihl: Int)
        case directTCPv6(host: String?, targetIPv6: Data, targetPort: UInt16, originalPacket: Data)
        case proxyFakeIPv6(qname: String, fakeIPv6: Data, proto: UInt8, srcPort: UInt16, dstPort: UInt16, originalPacket: Data)
    }


    private struct FlowKey: Hashable {
        let proto: UInt8
        let ip: UInt32
        let port: UInt16
    }

    private struct LogState {
        var nextSeqID: UInt64 = 1
        var logEntries: [SplitRuleLogEntry] = []
        var activeFlows: [FlowKey: UInt64] = [:]
        var flowKeyByEntryID: [UInt64: FlowKey] = [:]
        var flowBytes: [UInt64: (rx: UInt64, tx: UInt64)] = [:]
        // Stable set of domestic IPs learned from in-tunnel traffic. Kernel excludedRoutes
        // consumes this bounded list; the full rule index stays in the data plane.
        var directIPSet: [UInt32] = []
        var directIPSetLookup = Set<UInt32>()
        var directIPCandidateHits: [UInt32: Int] = [:]
        // O(1) per-FakeIP policy decision caches (safe because `index` is immutable per runtime instance).
        var fakeIPv4DecisionCache: [UInt32: (action: RuleAction, detail: String)] = [:]
        var fakeIPv6DecisionCache: [Data: (action: RuleAction, detail: String)] = [:]
    }

    let finalAction: RuleAction
    let isGlobalMode: Bool
    let useFakeIP: Bool
    let useIPv6FakeIP: Bool
    let blockExternalDNS: Bool
    let allowedPlainDNSIPs: Set<UInt32>
    let allowedPlainDNSIPv6s: Set<Data>
    let allowedDoTIPv4s: Set<UInt32>
    let allowedDoTIPv6s: Set<Data>
    let fakeIPPool = FakeIPPool()
    let fakeIPv6Pool = FakeIPv6Pool()
    private let index: SplitRuleIndex?
    private let stateLock = OSAllocatedUnfairLock(initialState: LogState())
    private let maxLogEntries = 200
    private let maxDirectIPSet = 235
    private let maxDirectIPCandidateHits = 1024
    private let directIPEvictHits = 3

    init(index: SplitRuleIndex, isGlobalMode: Bool = false, useFakeIP: Bool = false, useIPv6FakeIP: Bool = false, blockExternalDNS: Bool = false, allowedPlainDNSIPs: Set<UInt32> = [], allowedPlainDNSIPv6s: Set<Data> = [], allowedDoTIPv4s: Set<UInt32> = [], allowedDoTIPv6s: Set<Data> = []) {
        self.index = index
        self.finalAction = index.finalAction
        self.isGlobalMode = isGlobalMode
        self.useFakeIP = useFakeIP && !isGlobalMode
        self.useIPv6FakeIP = useIPv6FakeIP && useFakeIP && !isGlobalMode
        self.blockExternalDNS = blockExternalDNS
        self.allowedPlainDNSIPs = allowedPlainDNSIPs
        self.allowedPlainDNSIPv6s = allowedPlainDNSIPv6s
        self.allowedDoTIPv4s = allowedDoTIPv4s
        self.allowedDoTIPv6s = allowedDoTIPv6s
    }

    /// Compatibility for small in-memory callers. Production split mode opens the file mapping.
    init(compiled: CompiledPacketFilter, isGlobalMode: Bool = false, useFakeIP: Bool = false, useIPv6FakeIP: Bool = false, blockExternalDNS: Bool = false, allowedPlainDNSIPs: Set<UInt32> = [], allowedPlainDNSIPv6s: Set<Data> = [], allowedDoTIPv4s: Set<UInt32> = [], allowedDoTIPv6s: Set<Data> = []) {
        let loaded = isGlobalMode ? nil : (try? SplitRuleIndex(data: SplitRuleIndex.encode(compiled)))
        self.index = loaded
        self.finalAction = isGlobalMode ? .proxy : (loaded?.finalAction ?? .reject)
        self.isGlobalMode = isGlobalMode
        self.useFakeIP = useFakeIP && !isGlobalMode
        self.useIPv6FakeIP = useIPv6FakeIP && useFakeIP && !isGlobalMode
        self.blockExternalDNS = blockExternalDNS
        self.allowedPlainDNSIPs = allowedPlainDNSIPs
        self.allowedPlainDNSIPv6s = allowedPlainDNSIPv6s
        self.allowedDoTIPv4s = allowedDoTIPv4s
        self.allowedDoTIPv6s = allowedDoTIPv6s
    }

    private func cacheFakeIPv4Decision(_ fakeIP: UInt32, action: RuleAction, detail: String) {
        stateLock.withLock { st in
            if st.fakeIPv4DecisionCache.count >= 4096 {
                st.fakeIPv4DecisionCache.removeAll(keepingCapacity: true)
            }
            st.fakeIPv4DecisionCache[fakeIP] = (action, detail)
        }
    }

    private func cachedOrEvaluateFakeIPv4(_ fakeIP: UInt32, qname: String, index: SplitRuleIndex) -> (action: RuleAction, detail: String) {
        if let hit = stateLock.withLock({ $0.fakeIPv4DecisionCache[fakeIP] }) {
            return hit
        }
        let match = index.domainMatch(qname)
        let decision = (action: match?.action ?? finalAction, detail: match?.kind ?? "FINAL")
        cacheFakeIPv4Decision(fakeIP, action: decision.action, detail: decision.detail)
        return decision
    }

    private func cacheFakeIPv6Decision(_ fakeIPv6: Data, action: RuleAction, detail: String) {
        stateLock.withLock { st in
            if st.fakeIPv6DecisionCache.count >= 4096 {
                st.fakeIPv6DecisionCache.removeAll(keepingCapacity: true)
            }
            st.fakeIPv6DecisionCache[fakeIPv6] = (action, detail)
        }
    }

    private func cachedOrEvaluateFakeIPv6(_ fakeIPv6: Data, qname: String) -> (action: RuleAction, detail: String) {
        if let hit = stateLock.withLock({ $0.fakeIPv6DecisionCache[fakeIPv6] }) {
            return hit
        }
        let match = index?.domainMatch(qname)
        let decision = (action: match?.action ?? finalAction, detail: match?.kind ?? "FINAL")
        cacheFakeIPv6Decision(fakeIPv6, action: decision.action, detail: decision.detail)
        return decision
    }

    func matchDomainForSNI(_ host: String) -> (action: RuleAction, kind: String)? {
        guard let index else { return nil }
        return index.domainMatch(host)
    }

    func isLearnedDirectIP(_ ip: UInt32) -> Bool {
        stateLock.withLock { $0.directIPSetLookup.contains(ip) }
    }

    /// Snapshot of stable learned domestic /32s for kernel `excludedRoutes`.
    func currentDirectIPv4s() -> [IPv4CIDR] {
        stateLock.withLock { st in st.directIPSet.map { IPv4CIDR(network: $0, prefix: 32) } }
    }
    /// Adds learned domestic IPs to the stable set. Called with `stateLock` already held.
    /// Once full, a new IP must be observed `directIPEvictHits` times before it replaces
    /// the oldest entry; this removes the per-packet add/evict churn seen in earlier builds.
    private func learnDirectIPsLocked(_ ips: [UInt32], st: inout LogState) {
        guard !ips.isEmpty else { return }
        for ip in ips {
            if st.directIPSetLookup.contains(ip) { st.directIPCandidateHits.removeValue(forKey: ip); continue }
            if st.directIPSet.count < maxDirectIPSet {
                st.directIPSet.append(ip)
                st.directIPSetLookup.insert(ip)
                continue
            }
            let hits = (st.directIPCandidateHits[ip] ?? 0) + 1
            if hits >= directIPEvictHits {
                let removed = st.directIPSet.removeFirst()
                st.directIPSetLookup.remove(removed)
                st.directIPSet.append(ip)
                st.directIPSetLookup.insert(ip)
                st.directIPCandidateHits.removeValue(forKey: ip)
            } else {
                if st.directIPCandidateHits[ip] == nil && st.directIPCandidateHits.count >= maxDirectIPCandidateHits {
                    st.directIPCandidateHits.removeAll(keepingCapacity: true)
                }
                st.directIPCandidateHits[ip] = hits
            }
        }
    }

    /// Reclaims bounded runtime caches and FakeIP mappings when iOS signals memory pressure.
    @discardableResult
    func trimUnderPressure(maxFakeIPs: Int = 512, maxLogs: Int = 40) -> Int {
        let trimmedV4 = fakeIPPool.trimUnderPressure(maxEntries: maxFakeIPs)
        let trimmedV6 = fakeIPv6Pool.trimUnderPressure(maxEntries: maxFakeIPs)
        let trimmedCaches = stateLock.withLock { st -> Int in
            var freed = 0
            if st.logEntries.count > maxLogs {
                let dropCount = st.logEntries.count - maxLogs
                st.logEntries.removeFirst(dropCount)
                freed += dropCount
            }
            if st.activeFlows.count > 64 {
                freed += st.activeFlows.count
                st.activeFlows.removeAll(keepingCapacity: false)
                st.flowKeyByEntryID.removeAll(keepingCapacity: false)
                st.flowBytes.removeAll(keepingCapacity: false)
            }
            if !st.fakeIPv4DecisionCache.isEmpty {
                freed += st.fakeIPv4DecisionCache.count
                st.fakeIPv4DecisionCache.removeAll(keepingCapacity: false)
            }
            if !st.fakeIPv6DecisionCache.isEmpty {
                freed += st.fakeIPv6DecisionCache.count
                st.fakeIPv6DecisionCache.removeAll(keepingCapacity: false)
            }
            if !st.directIPCandidateHits.isEmpty {
                freed += st.directIPCandidateHits.count
                st.directIPCandidateHits.removeAll(keepingCapacity: false)
            }
            return freed
        }
        return trimmedV4 + trimmedV6 + trimmedCaches
    }

    private static func extractIPv6TransportHeader(packet: Data) -> (proto: UInt8, offset: Int)? {
        guard packet.count >= 40 else { return nil }
        var nextHdr = packet[6]
        var offset = 40
        for _ in 0..<8 {
            switch nextHdr {
            case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
                guard packet.count >= offset + 2 else { return nil }
                let hdrNext = packet[offset]
                let hdrLen = (Int(packet[offset + 1]) + 1) * 8
                guard hdrLen > 0, packet.count >= offset + hdrLen else { return nil }
                nextHdr = hdrNext
                offset += hdrLen
            case 44: // Fragment header (fixed 8 bytes)
                guard packet.count >= offset + 8 else { return nil }
                let fragOffset = (UInt16(packet[offset + 2]) << 8) | UInt16(packet[offset + 3] & 0xF8)
                let moreFrags = (packet[offset + 3] & 0x01) != 0
                guard fragOffset == 0 && !moreFrags else { return nil }
                nextHdr = packet[offset]
                offset += 8
            case 51: // Authentication Header
                guard packet.count >= offset + 2 else { return nil }
                let hdrNext = packet[offset]
                let hdrLen = (Int(packet[offset + 1]) + 2) * 4
                guard hdrLen > 0, packet.count >= offset + hdrLen else { return nil }
                nextHdr = hdrNext
                offset += hdrLen
            default:
                return (nextHdr, offset)
            }
        }
        return nil
    }

    func evaluateOutbound(_ rawPacket: Data) -> Decision {
        let packet = rawPacket.startIndex == 0 ? rawPacket : Data(rawPacket)
        guard packet.count >= 20 else { return .drop }
        if packet[0] >> 4 == 6 {
            guard packet.count >= 40 else { return .drop }
            let v6Transport = Self.extractIPv6TransportHeader(packet: packet)
            if v6Transport == nil && (blockExternalDNS || (!isGlobalMode && useFakeIP)) {
                return .drop
            }
            if blockExternalDNS, let (nextHdr, l4Offset) = v6Transport, packet.count >= l4Offset + 4 {
                let v6DstPort = (UInt16(packet[l4Offset + 2]) << 8) | UInt16(packet[l4Offset + 3])
                if nextHdr == 6 && (v6DstPort == 53 || v6DstPort == 853) {
                    if isGlobalMode {
                        if v6DstPort == 853 && !allowedDoTIPv6s.isEmpty {
                            let dstV6 = Data(packet[24..<40])
                            if allowedDoTIPv6s.contains(dstV6) {
                                return .allow
                            }
                        } else if v6DstPort == 53 && !allowedPlainDNSIPv6s.isEmpty {
                            let dstV6 = Data(packet[24..<40])
                            if allowedPlainDNSIPv6s.contains(dstV6) {
                                return .allow
                            }
                        }
                    }
                    if let rst = Self.buildTCPRstResponse(request: packet) {
                        return .localReply(rst, AF_INET6)
                    }
                    return .drop
                }
                if nextHdr == 17 && v6DstPort == 853 {
                    return .drop
                }
                if isGlobalMode && nextHdr == 17 && v6DstPort == 53 {
                    if !allowedPlainDNSIPv6s.isEmpty {
                        let dstV6 = Data(packet[24..<40])
                        if allowedPlainDNSIPv6s.contains(dstV6) {
                            return .allow
                        }
                    }
                    if packet.count >= l4Offset + 20, let reply = Self.buildIPv6NXDomainResponse(request: packet, l4Offset: l4Offset) {
                        return .localReply(reply, AF_INET6)
                    }
                    return .drop
                }
            }
            if !isGlobalMode, let (dnsNextHdr, dnsL4Offset) = v6Transport,
               dnsNextHdr == 17, packet.count >= dnsL4Offset + 20,
               packet[dnsL4Offset + 2] == 0, packet[dnsL4Offset + 3] == 53,
               let (q, qtype) = Self.extractDNSQuery(packet: packet, dnsOffset: dnsL4Offset + 8) {
                let match = index?.domainMatch(q)
                let effective = match?.action ?? finalAction
                let detail = match?.kind ?? "FINAL"
                if effective == .reject {
                    recordLog(proto: "DNS", host: q, port: 53, resolvedIP: "", action: .reject, ruleDetail: detail, txDelta: UInt64(packet.count), note: "明文 DNS 已拦截 (IPv6)")
                    if let reply = Self.buildIPv6NXDomainResponse(request: packet, l4Offset: dnsL4Offset) { return .localReply(reply, AF_INET6) }
                    return .drop
                }
                if useFakeIP {
                    if FakeIPPool.shouldBypassFakeIP(q) {
                        return .directDNS(qname: q, originalPacket: packet, ihl: dnsL4Offset)
                    }
                    // Direct domains over IPv6 DNS: in IPv4-only mode, suppress AAAA (return NODATA)
                    // so domestic clients use IPv4 kernel bypass instead of hitting utun's IPv6 default capture.
                    if finalAction == .direct && effective == .direct {
                        if !useIPv6FakeIP && (qtype == 28 || qtype == 65) {
                            if let reply = Self.buildIPv6NoDataResponse(request: packet, l4Offset: dnsL4Offset) { return .localReply(reply, AF_INET6) }
                            return .drop
                        }
                        recordLog(proto: "DNS", host: q, port: 53, resolvedIP: "", action: .direct, ruleDetail: detail, txDelta: UInt64(packet.count), note: "直连真实 IP 解析 (IPv6)")
                        return .directDNS(qname: q, originalPacket: packet, ihl: dnsL4Offset)
                    }
                    // Decouple transport (IPv6 UDP:53) from record type (A vs AAAA).
                    if qtype == 1 {
                        let fakeV4 = fakeIPPool.allocate(domain: q)
                        cacheFakeIPv4Decision(fakeV4, action: effective, detail: detail)
                        if let reply = Self.buildIPv6AFakeIPResponse(request: packet, l4Offset: dnsL4Offset, fakeIP: fakeV4) {
                            return .localReply(reply, AF_INET6)
                        }
                        return .drop
                    }
                    if useIPv6FakeIP, qtype == 28 {
                        let fakeV6 = fakeIPv6Pool.allocate(domain: q)
                        cacheFakeIPv6Decision(fakeV6, action: effective, detail: detail)
                        if let reply = Self.buildIPv6AAAAFakeIPResponse(request: packet, l4Offset: dnsL4Offset, fakeIPv6: fakeV6) {
                            return .localReply(reply, AF_INET6)
                        }
                        return .drop
                    }
                    // Return NODATA for unsupported/AAAA-when-IPv4-only queries so clients fall back to FakeIPv4.
                    if let reply = Self.buildIPv6NoDataResponse(request: packet, l4Offset: dnsL4Offset) { return .localReply(reply, AF_INET6) }
                    return .drop
                }
                if blockExternalDNS {
                    let dstV6 = Data(packet[24..<40])
                    if !allowedPlainDNSIPv6s.contains(dstV6) {
                        recordLog(proto: "DNS", host: q, port: 53, resolvedIP: "", action: .reject, ruleDetail: "PRIVACY-DNS", txDelta: UInt64(packet.count), note: "隐私保护已拦截明文 DNS (IPv6)")
                        if let reply = Self.buildIPv6NXDomainResponse(request: packet, l4Offset: dnsL4Offset) { return .localReply(reply, AF_INET6) }
                        return .drop
                    }
                }
            } else if !isGlobalMode, (useFakeIP || blockExternalDNS),
                      let (dnsNextHdr, dnsL4Offset) = v6Transport,
                      dnsNextHdr == 17, packet.count >= dnsL4Offset + 4,
                      packet[dnsL4Offset + 2] == 0, packet[dnsL4Offset + 3] == 53 {
                return .drop
            }
            if useIPv6FakeIP, packet.count >= 44 {
                let dstV6 = Data(packet[24..<40])
                if FakeIPv6Pool.isFakeIPv6(dstV6) {
                    guard let (nextHdr, l4Offset) = v6Transport, packet.count >= l4Offset + 4 else {
                        return .drop
                    }
                    guard let qname = fakeIPv6Pool.domain(for: dstV6) else {
                        if nextHdr == 6, let rst = Self.buildTCPRstResponse(request: packet) {
                            return .localReply(rst, AF_INET6)
                        }
                        return .drop
                    }
                    let v6SrcPort = (UInt16(packet[l4Offset]) << 8) | UInt16(packet[l4Offset + 1])
                    let v6DstPort = (UInt16(packet[l4Offset + 2]) << 8) | UInt16(packet[l4Offset + 3])
                    let cached = cachedOrEvaluateFakeIPv6(dstV6, qname: qname)
                    let effective = cached.action
                    let detail = cached.detail
                    switch effective {
                    case .reject:
                        recordLog(proto: nextHdr == 6 ? "TCP6" : "UDP6", host: qname, port: v6DstPort, resolvedIP: "", action: .reject, ruleDetail: detail, txDelta: UInt64(packet.count), note: "FakeIPv6 已拦截")
                        if nextHdr == 6, let rst = Self.buildTCPRstResponse(request: packet) {
                            return .localReply(rst, AF_INET6)
                        }
                        return .drop
                    case .direct:
                        if nextHdr == 6, v6DstPort != 0, packet.count >= l4Offset + 20 {
                            recordLog(proto: "TCP6", host: qname, port: v6DstPort, resolvedIP: "", action: .direct, ruleDetail: detail, txDelta: UInt64(packet.count), note: "L4 IPv6 直连")
                            return .directTCPv6(host: qname, targetIPv6: dstV6, targetPort: v6DstPort, originalPacket: packet)
                        }
                        if nextHdr == 17, v6DstPort != 0 {
                            recordLog(proto: "UDP6", host: qname, port: v6DstPort, resolvedIP: "", action: .direct, ruleDetail: detail, txDelta: UInt64(packet.count), note: "FakeIPv6 UDP 直连回退")
                            return .proxyFakeIPv6(qname: qname, fakeIPv6: dstV6, proto: nextHdr, srcPort: v6SrcPort, dstPort: v6DstPort, originalPacket: packet)
                        }
                        return .drop
                    case .proxy:
                        if (nextHdr == 6 || nextHdr == 17), v6DstPort != 0 {
                            recordLog(proto: nextHdr == 6 ? "TCP6" : "UDP6", host: qname, port: v6DstPort, resolvedIP: "", action: .proxy, ruleDetail: detail, txDelta: UInt64(packet.count), note: "FakeIPv6 代理")
                            return .proxyFakeIPv6(qname: qname, fakeIPv6: dstV6, proto: nextHdr, srcPort: v6SrcPort, dstPort: v6DstPort, originalPacket: packet)
                        }
                        return .drop
                    }
                }
            }
            // Evaluate IPv6 CIDR rules for non-FakeIPv6 packets before falling through to finalAction.
            if !isGlobalMode, let index, packet.count >= 40 {
                let dstV6 = Data(packet[24..<40])
                if let ipDecision = index.ipMatchDecision(ipv6: dstV6) {
                    if ipDecision.action == .reject {
                        if let (nextHdr, _) = v6Transport, nextHdr == 6, let rst = Self.buildTCPRstResponse(request: packet) {
                            return .localReply(rst, AF_INET6)
                        }
                        return .drop
                    }
                    if ipDecision.action == .direct {
                        if !useIPv6FakeIP {
                            return .drop
                        }
                        if let (nextHdr, l4Offset) = v6Transport, nextHdr == 6, packet.count >= l4Offset + 20 {
                            let dstPort = (UInt16(packet[l4Offset + 2]) << 8) | UInt16(packet[l4Offset + 3])
                            if dstPort != 0 {
                                return .directTCPv6(host: nil, targetIPv6: dstV6, targetPort: dstPort, originalPacket: packet)
                            }
                        }
                        return .drop
                    }
                    return .allow
                }
            }
            // In IPv4-only split mode, drop non-FakeIPv6 traffic so iOS Happy Eyeballs falls back to IPv4 split routing.
            if !isGlobalMode && !useIPv6FakeIP {
                if let (nextHdr, _) = v6Transport, nextHdr == 6, let rst = Self.buildTCPRstResponse(request: packet) {
                    return .localReply(rst, AF_INET6)
                }
                return .drop
            }
            if !isGlobalMode && useIPv6FakeIP && finalAction == .direct, packet.count >= 40 {
                if let (nextHdr, l4Offset) = v6Transport, nextHdr == 6, packet.count >= l4Offset + 20 {
                    let dstV6 = Data(packet[24..<40])
                    let dstPort = (UInt16(packet[l4Offset + 2]) << 8) | UInt16(packet[l4Offset + 3])
                    if dstPort != 0 {
                        return .directTCPv6(host: nil, targetIPv6: dstV6, targetPort: dstPort, originalPacket: packet)
                    }
                }
                return .drop
            }
            return finalAction == .reject ? .drop : .allow
        }
        let ihl = Int(packet[0] & 15) * 4
        guard packet[0] >> 4 == 4, ihl >= 20, packet.count >= ihl else { return .drop }
        let proto = packet[9], ip = (UInt32(packet[16]) << 24) | (UInt32(packet[17]) << 16) | (UInt32(packet[18]) << 8) | UInt32(packet[19])
        let whole = (packet[6] & 0x3F) == 0 && packet[7] == 0
        if !whole && (blockExternalDNS || (!isGlobalMode && useFakeIP)) {
            return .drop
        }
        let srcPort: UInt16 = whole && (proto == 6 || proto == 17) && packet.count >= ihl+4 ? UInt16(packet[ihl]) << 8 | UInt16(packet[ihl+1]) : 0
        let port: UInt16 = whole && (proto == 6 || proto == 17) && packet.count >= ihl+4 ? UInt16(packet[ihl+2]) << 8 | UInt16(packet[ihl+3]) : 0
        let size = UInt64(packet.count)
        func log(_ action: RuleAction, _ detail: String, _ note: String, hostOverride: String? = nil) {
            recordFlowOutbound(protoNum: proto, dstIP: ip, dstPort: port, action: action, ruleDetail: detail, bytes: size, note: note, hostOverride: hostOverride)
        }
        if isGlobalMode {
            if blockExternalDNS, whole {
                let isAllowedUserDNS = (port == 53 && allowedPlainDNSIPs.contains(ip))
                    || (proto == 6 && port == 853 && allowedDoTIPv4s.contains(ip))
                if !isAllowedUserDNS && proto == 17 && (port == 53 || port == 853) {
                    log(.reject, "PRIVACY-DNS", "隐私保护已拦截明文 DNS")
                    if port == 53, packet.count >= ihl + 20, let reply = Self.buildNXDomainResponse(request: packet, ihl: ihl) {
                        return .localReply(reply, AF_INET)
                    }
                    return .drop
                }
                if !isAllowedUserDNS && proto == 6 && (port == 53 || port == 853) {
                    log(.reject, "PRIVACY-DNS", "隐私保护已拦截外置 DNS")
                    if let rst = Self.buildTCPRstResponse(request: packet) { return .localReply(rst, AF_INET) }
                    return .drop
                }
            }
            if proto == 6 || proto == 17 { log(.proxy, "GLOBAL", "") }
            return .allow
        }
        guard let index else { return .drop }

        // L4 FakeIP + Userspace TCP/UDP mode
        if useFakeIP {
            if blockExternalDNS, whole, (proto == 6 && (port == 53 || port == 853)) || (proto == 17 && port == 853) {
                log(.reject, "PRIVACY-DNS", "隐私保护已拦截外置 DNS")
                if proto == 6, let rst = Self.buildTCPRstResponse(request: packet) { return .localReply(rst, AF_INET) }
                return .drop
            }
            if proto == 17, port == 53, whole, packet.count >= ihl+20,
               let (q, qtype) = Self.extractDNSQuery(packet: packet, dnsOffset: ihl+8) {
                if FakeIPPool.shouldBypassFakeIP(q) {
                    return .directDNS(qname: q, originalPacket: packet, ihl: ihl)
                }
                let match = index.domainMatch(q)
                let effective = match?.action ?? finalAction
                let detail = match?.kind ?? "FINAL"
                if effective == .reject {
                    recordLog(proto: "DNS", host: q, port: 53, resolvedIP: "", action: .reject, ruleDetail: detail, txDelta: size, note: "DNS 已拦截")
                    if let reply = Self.buildNXDomainResponse(request: packet, ihl: ihl) { return .localReply(reply, AF_INET) }
                    return .drop
                }
                // Kernel-bypass fast path: when finalAction == .direct, resolve direct domains via domestic DNS
                // returning real IPs so all domestic flows bypass utun/PacketTunnel at the iOS kernel layer.
                // In IPv4-only mode, return NODATA for AAAA so domestic traffic stays on IPv4 kernel bypass.
                if finalAction == .direct && effective == .direct {
                    if !useIPv6FakeIP && (qtype == 28 || qtype == 65) {
                        if let reply = Self.buildIPv4NoDataResponse(request: packet, ihl: ihl) {
                            return .localReply(reply, AF_INET)
                        }
                        return .drop
                    }
                    recordLog(proto: "DNS", host: q, port: 53, resolvedIP: "", action: .direct, ruleDetail: detail, txDelta: size, note: "直连真实 IP 解析")
                    return .directDNS(qname: q, originalPacket: packet, ihl: ihl)
                }
                if qtype == 1 {
                    let fakeIP = fakeIPPool.allocate(domain: q)
                    cacheFakeIPv4Decision(fakeIP, action: effective, detail: detail)
                    if let reply = Self.buildFakeIPAResponse(request: packet, ihl: ihl, fakeIP: fakeIP) {
                        return .localReply(reply, AF_INET)
                    }
                    return .drop
                }
                if qtype == 28, useIPv6FakeIP {
                    let fakeV6 = fakeIPv6Pool.allocate(domain: q)
                    cacheFakeIPv6Decision(fakeV6, action: effective, detail: detail)
                    if let reply = Self.buildFakeIPv4AAAAResponse(request: packet, ihl: ihl, fakeIPv6: fakeV6) {
                        return .localReply(reply, AF_INET)
                    }
                    return .drop
                }
                if let reply = Self.buildIPv4NoDataResponse(request: packet, ihl: ihl) {
                    return .localReply(reply, AF_INET)
                }
                return .drop
            }
            if proto == 17, port == 53, whole {
                if blockExternalDNS {
                    recordLog(proto: "DNS", host: "", port: 53, resolvedIP: Self.ipString(ip), action: .reject, ruleDetail: "PRIVACY-DNS", txDelta: UInt64(packet.count), note: "隐私保护已拦截异常 DNS")
                }
                return .drop
            }

            if FakeIPPool.isFakeIP(ip) {
                guard let qname = fakeIPPool.domain(for: ip) else {
                    if proto == 6, let rst = Self.buildTCPRstResponse(request: packet) {
                        return .localReply(rst, AF_INET)
                    }
                    return .drop
                }
                let cached = cachedOrEvaluateFakeIPv4(ip, qname: qname, index: index)
                let effective = cached.action
                let detail = cached.detail
                switch effective {
                case .reject:
                    log(.reject, detail, "FakeIP 已拦截", hostOverride: qname)
                    if proto == 6, let rst = Self.buildTCPRstResponse(request: packet) {
                        return .localReply(rst, AF_INET)
                    }
                    return .drop
                case .direct:
                    if proto == 6, whole, port != 0, packet.count >= ihl+20 {
                        log(.direct, detail, "L4 直连", hostOverride: qname)
                        return .directTCP(host: qname, targetIP: ip, targetPort: port, originalPacket: packet, ihl: ihl)
                    }
                    if proto == 17, whole, port != 0, packet.count >= ihl+8 {
                        log(.direct, detail, "UDP 直连", hostOverride: qname)
                        return .directUDP(host: qname, targetIP: ip, targetPort: port, originalPacket: packet, ihl: ihl)
                    }
                    return .drop
                case .proxy:
                    if (proto == 6 || proto == 17), whole, port != 0 {
                        log(.proxy, detail, "FakeIP 代理", hostOverride: qname)
                        return .proxyFakeIP(qname: qname, fakeIP: ip, proto: proto, srcPort: srcPort, dstPort: port, originalPacket: packet, ihl: ihl)
                    }
                    return .drop
                }
            }

            // Real IP (HTTPDNS or direct IP literal)
            if index.contains(ip, action: .reject) {
                log(.reject, "IP-CIDR", "已拦截")
                if proto == 6, let rst = Self.buildTCPRstResponse(request: packet) { return .localReply(rst, AF_INET) }
                return .drop
            }
            if port == 443 && (ip == 0x0101_0101 || ip == 0x0100_0001) {
                if proto == 6 || proto == 17 { log(.proxy, "WARP-PROBE", "隧道连通验证") }
                return .allow
            }
            if index.contains(ip, action: .proxy) {
                if proto == 6 || proto == 17 { log(.proxy, "IP-CIDR", "") }
                return .allow
            }
            let directIP = index.contains(ip, action: .direct)
            let learnedDirect = !directIP && isLearnedDirectIP(ip)
            if directIP || learnedDirect || finalAction == .direct {
                let detail = directIP ? "IP-CIDR" : (learnedDirect ? "SNI-DIRECT" : "FINAL")
                if proto == 6, whole, port != 0, packet.count >= ihl+20 {
                    log(.direct, detail, "L4 直连")
                    return .directTCP(host: nil, targetIP: ip, targetPort: port, originalPacket: packet, ihl: ihl)
                }
                if proto == 17, whole, port != 0, packet.count >= ihl+8 {
                    log(.direct, detail, "UDP 直连")
                    return .directUDP(host: nil, targetIP: ip, targetPort: port, originalPacket: packet, ihl: ihl)
                }
                return .allow
            }
            if finalAction == .reject {
                log(.reject, "FINAL", "已拦截")
                if proto == 6, let rst = Self.buildTCPRstResponse(request: packet) { return .localReply(rst, AF_INET) }
                return .drop
            }
            if proto == 6 || proto == 17 { log(.proxy, "FINAL", "经隧道") }
            return .allow
        }

        // Legacy L3 path (preserved for unit-test compatibility)
        if blockExternalDNS, whole, (proto == 6 && (port == 53 || port == 853)) || (proto == 17 && port == 853) {
            let isAllowedUserDNS = (proto == 6 && port == 853 && allowedDoTIPv4s.contains(ip))
            if !isAllowedUserDNS {
                log(.reject, "PRIVACY-DNS", "隐私保护已拦截外置 DNS")
                if proto == 6, let rst = Self.buildTCPRstResponse(request: packet) { return .localReply(rst, AF_INET) }
                return .drop
            }
        }
        if index.contains(ip, action: .reject) { log(.reject, "IP-CIDR", "已拦截"); return .drop }
        let explicitProxy = index.contains(ip, action: .proxy)
        if proto == 17, port == 53, packet.count >= ihl+20,
           let q = Self.extractDNSQueryName(packet: packet, dnsOffset: ihl+8), let match = index.domainMatch(q) {
            switch match.action {
            case .reject:
                recordLog(proto: "DNS", host: q, port: 53, resolvedIP: "", action: .reject, ruleDetail: match.kind, txDelta: size, note: "明文 DNS 已拦截")
                if let reply = Self.buildNXDomainResponse(request: packet, ihl: ihl) { return .localReply(reply, AF_INET) }
                return .drop
            case .direct where !explicitProxy && finalAction != .reject && !index.contains(0xDF050505, action: .reject) && !index.contains(0xDF050505, action: .proxy):
                return .directDNS(qname: q.lowercased(), originalPacket: packet, ihl: ihl)
            case .proxy where finalAction != .reject || explicitProxy:
                log(.proxy, match.kind, "仅此明文 DNS 查询经隧道"); return .allow
            default: break
            }
        }
        if explicitProxy { log(.proxy, "IP-CIDR", ""); return .allow }
        if finalAction == .reject { log(.reject,"FINAL", "已拦截"); return .drop }
        let direct = index.contains(ip, action: .direct)
        if direct && !explicitProxy {
            stateLock.withLock { st in learnDirectIPsLocked([ip], st: &st) }
        }
        if proto == 17, port != 0, port != 53, whole, packet.count >= ihl+8, !index.hasProtectedDomainRules,
           direct || finalAction == .direct {
            log(.direct, direct ? "IP-CIDR" : "FINAL", "UDP 用户态直连")
            return .directUDP(host: nil, targetIP: ip, targetPort: port, originalPacket: packet, ihl: ihl)
        }
        if proto == 6 || proto == 17 {
            log(.proxy, direct || finalAction == .direct ? "直连未由系统旁路" : "FINAL", "经隧道")
        }
        return .allow
    }

    private func recordFlowOutbound(protoNum: UInt8, dstIP: UInt32, dstPort: UInt16, action: RuleAction, ruleDetail: String, bytes: UInt64, note: String, hostOverride: String? = nil) {
        let key = FlowKey(proto: protoNum, ip: dstIP, port: dstPort)
        stateLock.withLock { st in
            if let id = st.activeFlows[key], var b = st.flowBytes[id] {
                b.tx &+= bytes; st.flowBytes[id] = b; return
            }
            let ip = Self.ipString(dstIP), host = hostOverride ?? ip
            let id = appendEntry(state: &st, proto: protoNum == 6 ? "TCP" : protoNum == 17 ? "UDP" : "IP", host: host, port: dstPort, ip: ip, action: action, detail: ruleDetail, bytes: bytes, note: note)
            if st.activeFlows.count >= 256 {
                st.activeFlows.removeAll(keepingCapacity: true)
                st.flowKeyByEntryID.removeAll(keepingCapacity: true)
            }
            st.activeFlows[key] = id; st.flowKeyByEntryID[id] = key; st.flowBytes[id] = (0, bytes)
        }
    }
    private func recordLog(proto: String, host: String, port: UInt16, resolvedIP: String, action: RuleAction, ruleDetail: String, txDelta: UInt64, note: String) {
        stateLock.withLock { st in _ = appendEntry(state: &st, proto: proto, host: host, port: port, ip: resolvedIP, action: action, detail: ruleDetail, bytes: txDelta, note: note) }
    }
    private func appendEntry(state st: inout LogState, proto: String, host: String, port: UInt16, ip: String, action: RuleAction, detail: String, bytes: UInt64, note: String) -> UInt64 {
        let id = st.nextSeqID; st.nextSeqID &+= 1
        st.logEntries.append(SplitRuleLogEntry(id: id, timestamp: Date().timeIntervalSince1970, proto: proto, host: host, port: port, resolvedIP: ip, action: action, ruleDetail: detail, rxBytes: 0, txBytes: bytes, note: note))
        if st.logEntries.count > maxLogEntries {
            let old = st.logEntries.removeFirst()
            st.flowBytes.removeValue(forKey: old.id)
            if let key = st.flowKeyByEntryID.removeValue(forKey: old.id), st.activeFlows[key] == old.id {
                st.activeFlows.removeValue(forKey: key)
            }
        }
        return id
    }
    private static func ipString(_ ip: UInt32) -> String { "\(ip >> 24).\((ip >> 16) & 255).\((ip >> 8) & 255).\(ip & 255)" }
    private static func word(_ p: Data, _ i: Int) -> Int { Int(p[i]) << 8 | Int(p[i+1]) }

    /// Accept a single complete, uncompressed question. Do not classify multi-question or
    /// ambiguous DNS as a match; the enclosing IP/FINAL policy remains authoritative.
    private static func question(_ p: Data, at d: Int) -> (host: String, end: Int)? {
        guard p.count >= d+12, word(p,d+4) == 1 else { return nil }
        var i = d+12, labels = [String]()
        while i < p.count, i-(d+12) <= 255 {
            let len = Int(p[i]); i += 1
            if len == 0 {
                guard !labels.isEmpty, i+4 <= p.count else { return nil }
                let host = labels.joined(separator: ".").lowercased()
                return host.utf8.count <= 253 ? (host, i+4) : nil
            }
            guard len <= 63, i+len <= p.count else { return nil }
            let bytes = p[i..<i+len]
            guard bytes.allSatisfy({ (33...126).contains($0) && $0 != 46 }) else { return nil }
            labels.append(String(decoding: bytes, as: UTF8.self)); i += len
        }; return nil
    }
    private static func findDNSQuestionEnd(packet: Data, dnsOffset: Int) -> Int? { question(packet,at:dnsOffset)?.end }
    private static func extractDNSQueryName(packet: Data, dnsOffset: Int) -> String? {
        guard packet.count >= dnsOffset+12, packet[dnsOffset+2] & 0xf8 == 0 else { return nil }
        return question(packet, at: dnsOffset)?.host
    }
    private static func extractDNSQuery(packet: Data, dnsOffset: Int) -> (host: String, qtype: UInt16)? {
        guard packet.count >= dnsOffset + 12, (packet[dnsOffset + 2] & 0xf8) == 0,
              let q = question(packet, at: dnsOffset), q.end >= dnsOffset + 16 else { return nil }
        let qtype = (UInt16(packet[q.end - 4]) << 8) | UInt16(packet[q.end - 3])
        return (q.host, qtype)
    }

    private static func buildFakeIPAResponse(request: Data, ihl: Int, fakeIP: UInt32) -> Data? {
        let d = ihl + 8
        guard let end = findDNSQuestionEnd(packet: request, dnsOffset: d) else { return nil }
        var dns = Data(request[d..<end])
        dns[2] = 0x80 | (dns[2] & 0x01) // QR=1, preserve RD
        dns[3] = 0x80                // NOERROR
        dns[6] = 0; dns[7] = 1       // ANCOUNT = 1
        dns[8] = 0; dns[9] = 0; dns[10] = 0; dns[11] = 0
        // Answer RR: pointer to question name (0xC00C), TYPE A(1), CLASS IN(1), TTL=1s, RDLEN=4, IP
        dns.append(contentsOf: [
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x04,
            UInt8((fakeIP >> 24) & 0xFF),
            UInt8((fakeIP >> 16) & 0xFF),
            UInt8((fakeIP >> 8) & 0xFF),
            UInt8(fakeIP & 0xFF)
        ])
        return wrapIPv4UDPResponse(request: request, ihl: ihl, udpPayload: dns)
    }

    private static func buildIPv4NoDataResponse(request: Data, ihl: Int) -> Data? {
        let d = ihl + 8
        guard let end = findDNSQuestionEnd(packet: request, dnsOffset: d) else { return nil }
        var dns = Data(request[d..<end])
        dns[2] = 0x80 | (dns[2] & 0x01)
        dns[3] = 0x80
        for i in 6..<12 { dns[i] = 0 }
        return wrapIPv4UDPResponse(request: request, ihl: ihl, udpPayload: dns)
    }

    private static func buildIPv6NoDataResponse(request: Data, l4Offset: Int = 40) -> Data? {
        let dnsOffset = l4Offset + 8
        guard let questionEnd = findDNSQuestionEnd(packet: request, dnsOffset: dnsOffset) else { return nil }
        var dns = Data(request[dnsOffset..<questionEnd])
        dns[2] = 0x80 | (dns[2] & 0x01)
        dns[3] = 0x80 // RCODE=0 (NOERROR)
        for j in 6..<12 { dns[j] = 0 }
        return wrapIPv6UDPResponse(request: request, l4Offset: l4Offset, udpPayload: dns)
    }

    static func buildTCPRstResponse(request: Data) -> Data? {
        var out = [UInt8](repeating: 0, count: 60)
        let n = request.withUnsafeBytes { reqBuf -> Int in
            guard let base = reqBuf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
            return dsvpn_l4_build_tcp_rst(base, request.count, &out, 60)
        }
        return (n == 40 || n == 60) ? Data(out.prefix(n)) : nil
    }

    private static func buildNXDomainResponse(request: Data, ihl: Int) -> Data? {
        let d = ihl+8
        guard let end = findDNSQuestionEnd(packet: request,dnsOffset:d) else { return nil }
        var dns = Data(request[d..<end]); dns[2] = 0x80 | (dns[2] & 1); dns[3] = 0x83
        for i in 6..<12 { dns[i] = 0 }
        return wrapIPv4UDPResponse(request: request, ihl: ihl, udpPayload: dns)
    }
    /// Wraps a raw UDP payload (received from a user-space UDP NAT session) back into a valid
    /// IPv4 + UDP reply packet addressed to the original flow source. Generalized from the
    /// domestic-DNS forwarder: swaps src/dst IP + ports and recomputes the IPv4 header checksum.
    static func wrapIPv4UDPResponse(request rawRequest: Data, ihl: Int, udpPayload: Data) -> Data? {
        let request = rawRequest.startIndex == 0 ? rawRequest : Data(rawRequest)
        let totalCount = ihl + 8 + udpPayload.count
        guard request.count >= ihl + 8, totalCount <= Int(UInt16.max) else { return nil }
        var reply = Data(capacity: totalCount)
        reply.append(request.prefix(ihl + 8))
        reply.append(udpPayload)

        let totalLen = UInt16(totalCount)
        reply[2] = UInt8(totalLen >> 8)
        reply[3] = UInt8(totalLen & 0xFF)
        reply[6] = 0x40
        reply[7] = 0x00

        for i in 0..<4 {
            let tmp = reply[12 + i]
            reply[12 + i] = reply[16 + i]
            reply[16 + i] = tmp
        }
        reply[8] = 64
        reply[10] = 0
        reply[11] = 0
        var sum: UInt32 = 0
        var i = 0
        while i < ihl {
            sum += (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
            i += 2
        }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let csum = ~UInt16(sum & 0xFFFF)
        reply[10] = UInt8(csum >> 8)
        reply[11] = UInt8(csum & 0xFF)

        let s0 = reply[ihl]; let s1 = reply[ihl + 1]
        reply[ihl] = reply[ihl + 2]; reply[ihl + 1] = reply[ihl + 3]
        reply[ihl + 2] = s0; reply[ihl + 3] = s1
        let udpLen = UInt16(8 + udpPayload.count)
        reply[ihl + 4] = UInt8(udpLen >> 8)
        reply[ihl + 5] = UInt8(udpLen & 0xFF)
        reply[ihl + 6] = 0
        reply[ihl + 7] = 0
        return reply
    }

    /// Unified IPv6 + UDP response wrapper with mandatory RFC 8200 pseudo-header checksum.
    /// Strips any IPv6 extension headers from the request and emits a clean 40-byte IPv6 header (Next Header = 17).
    static func wrapIPv6UDPResponse(request rawRequest: Data, l4Offset: Int = 40, udpPayload: Data) -> Data? {
        let request = rawRequest.startIndex == 0 ? rawRequest : Data(rawRequest)
        guard l4Offset >= 40, request.count >= l4Offset + 8 else { return nil }
        let payloadLenInt = 8 + udpPayload.count
        guard payloadLenInt <= Int(UInt16.max) else { return nil }
        let payloadLen = UInt16(payloadLenInt)
        var reply = Data(capacity: 40 + payloadLenInt)
        reply.append(request.prefix(40))
        reply[4] = UInt8(payloadLen >> 8)
        reply[5] = UInt8(payloadLen & 0xFF)
        reply[6] = 17 // UDP
        reply[7] = 64
        for i in 0..<16 {
            let tmp = reply[8 + i]
            reply[8 + i] = reply[24 + i]
            reply[24 + i] = tmp
        }
        // Swapped UDP src/dst ports from request[l4Offset..<(l4Offset+4)]
        reply.append(request[l4Offset + 2])
        reply.append(request[l4Offset + 3])
        reply.append(request[l4Offset])
        reply.append(request[l4Offset + 1])
        reply.append(UInt8(payloadLen >> 8))
        reply.append(UInt8(payloadLen & 0xFF))
        reply.append(0)
        reply.append(0)
        reply.append(udpPayload)

        var sum: UInt32 = 0
        var i = 8
        while i < 40 {
            sum += (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
            i += 2
        }
        sum += UInt32(payloadLen)
        sum += 17
        i = 40
        while i + 1 < reply.count {
            sum += (UInt32(reply[i]) << 8) | UInt32(reply[i + 1])
            i += 2
        }
        if i < reply.count { sum += UInt32(reply[i]) << 8 }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        var csum = ~UInt16(sum & 0xFFFF)
        if csum == 0 { csum = 0xFFFF }
        reply[46] = UInt8(csum >> 8)
        reply[47] = UInt8(csum & 0xFF)
        return reply
    }

    /// Builds an IPv6/UDP DNS Type-A reply carrying a 4-byte IPv4 FakeIP (TTL=1s).
    private static func buildIPv6AFakeIPResponse(request: Data, l4Offset: Int = 40, fakeIP: UInt32) -> Data? {
        let dnsOffset = l4Offset + 8
        guard let questionEnd = findDNSQuestionEnd(packet: request, dnsOffset: dnsOffset) else { return nil }
        var dns = Data(request[dnsOffset..<questionEnd])
        dns[2] = 0x80 | (dns[2] & 0x01)
        dns[3] = 0x80
        dns[6] = 0; dns[7] = 1
        dns[8] = 0; dns[9] = 0
        dns[10] = 0; dns[11] = 0
        dns.append(contentsOf: [
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x04,
            UInt8((fakeIP >> 24) & 0xFF),
            UInt8((fakeIP >> 16) & 0xFF),
            UInt8((fakeIP >> 8) & 0xFF),
            UInt8(fakeIP & 0xFF)
        ])
        return wrapIPv6UDPResponse(request: request, l4Offset: l4Offset, udpPayload: dns)
    }

    /// Builds a valid IPv6 + UDP NXDOMAIN reply with mandatory RFC 8200 IPv6 UDP pseudo-header checksum.
    private static func buildIPv6NXDomainResponse(request: Data, l4Offset: Int = 40) -> Data? {
        let dnsOffset = l4Offset + 8
        guard let questionEnd = findDNSQuestionEnd(packet: request, dnsOffset: dnsOffset) else { return nil }
        var dns = Data(request[dnsOffset..<questionEnd])
        dns[2] = 0x80 | (dns[2] & 0x01)
        dns[3] = 0x83
        for j in 6..<12 { dns[j] = 0 }
        return wrapIPv6UDPResponse(request: request, l4Offset: l4Offset, udpPayload: dns)
    }

    /// Builds a DNS AAAA reply carrying a 16-byte IPv6 FakeIP (TTL=1s) wrapped in IPv4/UDP.
    private static func buildFakeIPv4AAAAResponse(request: Data, ihl: Int, fakeIPv6: Data) -> Data? {
        guard fakeIPv6.count == 16 else { return nil }
        let d = ihl + 8
        guard let end = findDNSQuestionEnd(packet: request, dnsOffset: d) else { return nil }
        var dns = Data(request[d..<end])
        dns[2] = 0x80 | (dns[2] & 1)
        dns[3] = 0x80
        dns[6] = 0; dns[7] = 1
        dns[8] = 0; dns[9] = 0
        dns[10] = 0; dns[11] = 0
        dns.append(contentsOf: [
            0xC0, 0x0C,             // Name pointer -> offset 12
            0x00, 0x1C,             // Type AAAA (28)
            0x00, 0x01,             // Class IN
            0x00, 0x00, 0x00, 0x01, // TTL = 1s
            0x00, 0x10              // RDLENGTH = 16
        ])
        dns.append(fakeIPv6)
        return wrapIPv4UDPResponse(request: request, ihl: ihl, udpPayload: dns)
    }

    /// Builds an IPv6/UDP DNS AAAA reply carrying a 16-byte IPv6 FakeIP (TTL=1s) with RFC 8200 checksum.
    private static func buildIPv6AAAAFakeIPResponse(request: Data, l4Offset: Int = 40, fakeIPv6: Data) -> Data? {
        guard fakeIPv6.count == 16 else { return nil }
        let dnsOffset = l4Offset + 8
        guard let questionEnd = findDNSQuestionEnd(packet: request, dnsOffset: dnsOffset) else { return nil }
        var dns = Data(request[dnsOffset..<questionEnd])
        dns[2] = 0x80 | (dns[2] & 0x01)
        dns[3] = 0x80
        dns[6] = 0; dns[7] = 1
        dns[8] = 0; dns[9] = 0
        dns[10] = 0; dns[11] = 0
        dns.append(contentsOf: [
            0xC0, 0x0C,
            0x00, 0x1C,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x10
        ])
        dns.append(fakeIPv6)
        return wrapIPv6UDPResponse(request: request, l4Offset: l4Offset, udpPayload: dns)
    }
}
