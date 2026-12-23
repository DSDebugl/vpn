import Darwin
import DSVPNL3
import Foundation
import Network

/// Pure-Rust in-process WARP TCP bridge (BoringTun L3 + smoltcp L4 + BSD UDP) that exposes a
/// local 127.0.0.1 TCP port forwarding directly to `1.1.1.1:443` inside the WARP tunnel.
/// Completely replaces legacy Go/Mihomo for foreground node latency & exit-location probing.
final class RustWARPProbeBridge: @unchecked Sendable {
    // 1.1.1.1 and 1.0.0.1 both serve one.one.one.one /cdn-cgi/trace over HTTPS (TLS SNI one.one.one.one).
    private static let traceTargetPrimaryIPv4: UInt32 = 0x0101_0101
    private static let traceTargetFallbackIPv4: UInt32 = 0x0100_0001
    private static let traceTargetPort: UInt16 = 443

    private static let queueKey = DispatchSpecificKey<ObjectIdentifier>()
    private let queue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).rust.probe.bridge")
    private var startContinuation: CheckedContinuation<UInt16, Error>?
    private var l3Handle: OpaquePointer?
    private var l4Stack: OpaquePointer?
    private var udpFD: Int32 = -1
    private var udpReadSource: DispatchSourceRead?
    private var pollTimer: DispatchSourceTimer?
    private var listener: NWListener?
    private var localConn: NWConnection?
    private var tcpFlowID: UInt64 = 0
    private var pendingFromLocal = Data()
    private var sentLocalEOF = false
    private var handshakeCompleted = false
    private var handshakeStartedAt: TimeInterval = 0
    private var handshakeRetriesSent = 0
    private var warpRxPackets = 0
    private var warpTxPackets = 0
    private var localToTunnelBytes = 0
    private var tunnelToLocalBytes = 0
    private var pendingTunnelConnect = false
    private var warpLocalIP: UInt32 = 0xAC10_0002
    private var nextLocalPort: UInt16 = 52000
    private var scratchL3 = [UInt8](repeating: 0, count: 4096)
    private var scratchL4 = [UInt8](repeating: 0, count: 16_384)
    private var rxBuf = [UInt8](repeating: 0, count: 4096)
    private var connectAttempt = 0
    private var lastRxPacketSummary = "none"
    private var closed = false
    private let endpoint: WARPEndpoint
    private let awgI1Preset: UserSettings.AWGI1Preset

    private init(endpoint: WARPEndpoint, l3: OpaquePointer, l4: OpaquePointer, udpFD: Int32, warpLocalIP: UInt32, awgI1Preset: UserSettings.AWGI1Preset = .dns) {
        self.endpoint = endpoint
        self.awgI1Preset = awgI1Preset
        self.l3Handle = l3
        self.l4Stack = l4
        self.udpFD = udpFD
        self.warpLocalIP = warpLocalIP
        self.queue.setSpecific(key: Self.queueKey, value: ObjectIdentifier(self))
    }

    deinit {
        // Safe to tear down directly in deinit: no queue closure holds a strong reference to self,
        // and avoiding queue.sync prevents re-entrant serial-queue deadlock crashes.
        closeLocked()
    }

    private func onQueueSync<T>(_ work: () -> T) -> T {
        if DispatchQueue.getSpecific(key: Self.queueKey) == ObjectIdentifier(self) {
            return work()
        }
        return queue.sync(execute: work)
    }

    var diagnosticSummary: String {
        onQueueSync {
            let tcpState: Int32 = (tcpFlowID != 0) ? (l4Stack.map { dsvpn_l4_tcp_state($0, tcpFlowID) } ?? -1) : -1
            let localStr = Self.formatIPv4(warpLocalIP)
            return "hs=\(handshakeCompleted ? 1 : 0) retries=\(handshakeRetriesSent) tx=\(warpTxPackets) rx=\(warpRxPackets) tcp=\(tcpState) l2t=\(localToTunnelBytes)B t2l=\(tunnelToLocalBytes)B local=\(localStr) rxPkt=\(lastRxPacketSummary)"
        }
    }

    /// Starts a pure-Rust WARP probe bridge and returns the bound `127.0.0.1` listener port.
    static func start(endpoint: WARPEndpoint, account: WARPAccount, bindInterface: String? = nil, awgI1Preset: UserSettings.AWGI1Preset = .dns) async throws -> (bridge: RustWARPProbeBridge, port: UInt16) {
        guard let privData = Data(base64Encoded: account.privateKey), privData.count == 32,
              let pubData = Data(base64Encoded: account.peerPublicKey), pubData.count == 32 else {
            throw WARPError.message("WARP 密钥格式无效，无法创建探测通道。")
        }
        let resBytes = account.reserved
        let r0: UInt8 = resBytes.count > 0 ? resBytes[0] : 0
        let r1: UInt8 = resBytes.count > 1 ? resBytes[1] : 0
        let r2: UInt8 = resBytes.count > 2 ? resBytes[2] : 0
        let index = UInt32.random(in: 1...0x00FF_FFFF)
        let l3 = privData.withUnsafeBytes { privBuf -> OpaquePointer? in
            pubData.withUnsafeBytes { pubBuf in
                guard let p1 = privBuf.bindMemory(to: UInt8.self).baseAddress,
                      let p2 = pubBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
                return dsvpn_l3_new(p1, p2, 0, index, r0, r1, r2)
            }
        }
        guard let l3 else { throw WARPError.message("Rust BoringTun 实例创建失败。") }
        guard let l4 = dsvpn_l4_new(1280) else {
            dsvpn_l3_free(l3)
            throw WARPError.message("Rust L4 协议栈创建失败。")
        }
        let fd: Int32
        do {
            fd = try await Self.makeConnectedUDPSocketAsync(host: endpoint.host, port: UInt16(clamping: endpoint.port), bindInterface: bindInterface)
        } catch {
            dsvpn_l4_free(l4)
            dsvpn_l3_free(l3)
            throw error
        }

        let localIP = Self.parseIPv4(account.ipv4) ?? 0xAC10_0002
        let bridge = RustWARPProbeBridge(endpoint: endpoint, l3: l3, l4: l4, udpFD: fd, warpLocalIP: localIP, awgI1Preset: awgI1Preset)
        do {
            let port = try await bridge.startListenerAndTunnel()
            return (bridge, port)
        } catch {
            bridge.close()
            throw error
        }
    }

    func close() {
        onQueueSync {
            closeLocked()
        }
    }

    private func closeLocked() {
        guard !closed else { return }
        closed = true
        finishStartLocked(.failure(CancellationError()))
        pollTimer?.cancel(); pollTimer = nil
        if let src = udpReadSource {
            udpReadSource = nil
            udpFD = -1
            src.cancel()
        } else if udpFD >= 0 {
            Darwin.close(udpFD)
            udpFD = -1
        }
        localConn?.stateUpdateHandler = nil
        localConn?.cancel(); localConn = nil
        listener?.stateUpdateHandler = nil
        listener?.newConnectionHandler = nil
        listener?.cancel(); listener = nil
        if let l4 = l4Stack { dsvpn_l4_free(l4); l4Stack = nil }
        if let l3 = l3Handle { dsvpn_l3_free(l3); l3Handle = nil }
    }

    private func finishStartLocked(_ result: Result<UInt16, Error>) {
        guard let cont = startContinuation else { return }
        startContinuation = nil
        cont.resume(with: result)
    }

    private func startListenerAndTunnel() async throws -> UInt16 {
        try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { cont in
                queue.async { [weak self] in
                    guard let self, !self.closed else {
                        cont.resume(throwing: CancellationError())
                        return
                    }
                    self.startContinuation = cont
                    do {
                        let tcpParams = NWParameters.tcp
                        tcpParams.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
                        let listener = try NWListener(using: tcpParams, on: .any)
                        self.listener = listener
                        listener.stateUpdateHandler = { [weak self] state in
                            guard let self else { return }
                            switch state {
                            case .ready:
                                if !self.closed, let port = listener.port?.rawValue, port > 0 {
                                    self.startUDPAndTimerLocked()
                                    self.initiateHandshakeLocked()
                                    self.finishStartLocked(.success(port))
                                } else {
                                    self.finishStartLocked(.failure(CancellationError()))
                                }
                            case .failed(let err):
                                self.finishStartLocked(.failure(err))
                            case .cancelled:
                                self.finishStartLocked(.failure(CancellationError()))
                            default:
                                break
                            }
                        }
                        listener.newConnectionHandler = { [weak self] conn in
                            self?.acceptLocalConnectionLocked(conn)
                        }
                        listener.start(queue: self.queue)
                    } catch {
                        self.finishStartLocked(.failure(error))
                    }
                }
            }
        }, onCancel: {
            self.queue.async { [weak self] in
                self?.closeLocked()
            }
        })
    }

    private func acceptLocalConnectionLocked(_ conn: NWConnection) {
        guard !closed, let l4 = l4Stack else { conn.cancel(); return }
        localConn?.stateUpdateHandler = nil
        localConn?.cancel()
        if tcpFlowID != 0 {
            dsvpn_l4_tcp_abort(l4, tcpFlowID)
            tcpFlowID = 0
        }
        pendingFromLocal.removeAll(keepingCapacity: true)
        sentLocalEOF = false
        localConn = conn
        if handshakeCompleted {
            pendingTunnelConnect = false
            openTunnelFlowLocked()
        } else {
            pendingTunnelConnect = true
        }
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            if case .ready = state {
                self.readFromLocalLocked(conn)
                self.pumpLocked()
            }
        }
        conn.start(queue: queue)
        pumpLocked()
    }

    private func openTunnelFlowLocked() {
        guard !closed, let l4 = l4Stack, tcpFlowID == 0 else { return }
        nextLocalPort = nextLocalPort >= 58000 ? 52000 : (nextLocalPort &+ 1)
        let targetIP = (connectAttempt % 2 == 0) ? Self.traceTargetPrimaryIPv4 : Self.traceTargetFallbackIPv4
        connectAttempt += 1
        tcpFlowID = dsvpn_l4_connect_tcp(l4, warpLocalIP, nextLocalPort, targetIP, Self.traceTargetPort)
    }

    private func readFromLocalLocked(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] data, _, isComplete, error in
            guard let self, !self.closed, self.localConn === conn else { return }
            if let data, !data.isEmpty {
                self.pendingFromLocal.append(data)
                self.pumpLocked()
            }
            if isComplete || error != nil {
                if let l4 = self.l4Stack, self.tcpFlowID != 0 {
                    dsvpn_l4_tcp_close(l4, self.tcpFlowID)
                    self.pumpLocked()
                }
                return
            }
            self.readFromLocalLocked(conn)
        }
    }

    private func startUDPAndTimerLocked() {
        guard udpFD >= 0 else { return }
        let fdToClose = udpFD
        let src = DispatchSource.makeReadSource(fileDescriptor: fdToClose, queue: queue)
        src.setEventHandler { [weak self] in
            self?.drainUDPLocked()
        }
        src.setCancelHandler {
            Darwin.close(fdToClose)
        }
        src.resume()
        udpReadSource = src

        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(15), repeating: .milliseconds(15), leeway: .milliseconds(5))
        timer.setEventHandler { [weak self] in
            self?.tickLocked()
        }
        timer.resume()
        pollTimer = timer
    }

    private func initiateHandshakeLocked() {
        guard let l3 = l3Handle, udpFD >= 0 else { return }
        if handshakeStartedAt == 0 {
            handshakeStartedAt = ProcessInfo.processInfo.systemUptime
        }
        if endpoint.kind == .awg {
            let i1 = awgI1Preset.makeI1Packet()
            _ = i1.withUnsafeBytes { Darwin.send(udpFD, $0.baseAddress, i1.count, 0) }
            for _ in 0..<6 {
                let len = Int.random(in: 10...50)
                let junk = (0..<len).map { _ in UInt8.random(in: 0...255) }
                _ = junk.withUnsafeBytes { Darwin.send(udpFD, $0.baseAddress, junk.count, 0) }
            }
        }
        let cap = scratchL3.count
        let res = scratchL3.withUnsafeMutableBufferPointer { dst in
            dsvpn_l3_force_handshake(l3, dst.baseAddress, cap)
        }
        if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
            _ = scratchL3.withUnsafeBytes { Darwin.send(udpFD, $0.baseAddress, res.len, 0) }
        }
    }

    private func drainUDPLocked() {
        guard !closed, udpFD >= 0, let l3 = l3Handle, let l4 = l4Stack else { return }
        let cap = scratchL3.count
        var ingested = false
        for _ in 0..<32 {
            let n = rxBuf.withUnsafeMutableBytes { Darwin.recv(udpFD, $0.baseAddress, 4096, 0) }
            if n <= 0 { break }
            let isHandshakeResp = rxBuf[0] == 2
            var res = rxBuf.withUnsafeBufferPointer { src in
                scratchL3.withUnsafeMutableBufferPointer { dst in
                    dsvpn_l3_decapsulate(l3, src.baseAddress, n, dst.baseAddress, cap)
                }
            }
            if isHandshakeResp && res.action != DSVPN_L3_ERR {
                handshakeCompleted = true
            }
            var guardCount = 0
            while guardCount < 16 {
                guardCount += 1
                switch res.action {
                case DSVPN_L3_WRITE_TO_NETWORK:
                    if res.len > 0 {
                        _ = scratchL3.withUnsafeBytes { Darwin.send(udpFD, $0.baseAddress, res.len, 0) }
                        if res.len > 32 { warpTxPackets += 1 }
                    }
                    res = scratchL3.withUnsafeMutableBufferPointer { dst in
                        dsvpn_l3_decapsulate(l3, nil, 0, dst.baseAddress, cap)
                    }
                case DSVPN_L3_WRITE_TO_TUNNEL_V4:
                    handshakeCompleted = true
                    if res.len > 0 {
                        warpRxPackets += 1
                        lastRxPacketSummary = Self.summarizeIPv4Packet(scratchL3, length: res.len)
                        _ = scratchL3.withUnsafeBufferPointer { src in
                            dsvpn_l4_ingest_packet(l4, src.baseAddress, res.len)
                        }
                        ingested = true
                    }
                    guardCount = 16
                default:
                    guardCount = 16
                }
            }
        }
        if handshakeCompleted && pendingTunnelConnect {
            pendingTunnelConnect = false
            openTunnelFlowLocked()
            ingested = true
        }
        if ingested { pumpLocked() }
    }

    private func tickLocked() {
        guard !closed, let l3 = l3Handle, udpFD >= 0 else { return }
        if !handshakeCompleted, handshakeStartedAt > 0, handshakeRetriesSent < 3 {
            let elapsed = ProcessInfo.processInfo.systemUptime - handshakeStartedAt
            let nextThreshold = Double(handshakeRetriesSent + 1) * 0.75
            if elapsed >= nextThreshold {
                handshakeRetriesSent += 1
                initiateHandshakeLocked()
            }
        }
        let cap = scratchL3.count
        let res = scratchL3.withUnsafeMutableBufferPointer { dst in
            dsvpn_l3_tick(l3, dst.baseAddress, cap)
        }
        if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
            _ = scratchL3.withUnsafeBytes { Darwin.send(udpFD, $0.baseAddress, res.len, 0) }
        }
        pumpLocked()
    }

    private func pumpLocked() {
        guard !closed, let l3 = l3Handle, let l4 = l4Stack, udpFD >= 0 else { return }
        let nowMs = Int64(ProcessInfo.processInfo.systemUptime * 1000)
        _ = dsvpn_l4_poll(l4, nowMs)

        if tcpFlowID != 0 {
            if !pendingFromLocal.isEmpty {
                let sent = pendingFromLocal.withUnsafeBytes { buf -> Int in
                    guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                    return dsvpn_l4_tcp_send(l4, tcpFlowID, base, buf.count)
                }
                if sent > 0 {
                    localToTunnelBytes += sent
                    pendingFromLocal.removeFirst(sent)
                }
            }
            while true {
                let rcv = scratchL4.withUnsafeMutableBufferPointer { buf in
                    dsvpn_l4_tcp_recv(l4, tcpFlowID, buf.baseAddress, buf.count)
                }
                if rcv > 0, let conn = localConn {
                    tunnelToLocalBytes += rcv
                    let chunk = Data(scratchL4.prefix(rcv))
                    conn.send(content: chunk, completion: .contentProcessed { _ in })
                } else {
                    if rcv == -2, !sentLocalEOF, let conn = localConn {
                        sentLocalEOF = true
                        conn.send(content: nil, isComplete: true, completion: .contentProcessed { _ in })
                    }
                    break
                }
            }
            _ = dsvpn_l4_poll(l4, nowMs)
        }

        let cap = scratchL3.count
        while true {
            let n = scratchL4.withUnsafeMutableBufferPointer { buf in
                dsvpn_l4_pop_packet(l4, buf.baseAddress, buf.count)
            }
            guard n > 0 else { break }
            let res = scratchL4.withUnsafeBufferPointer { src in
                scratchL3.withUnsafeMutableBufferPointer { dst in
                    dsvpn_l3_encapsulate(l3, src.baseAddress, n, dst.baseAddress, cap)
                }
            }
            if res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 {
                _ = scratchL3.withUnsafeBytes { Darwin.send(udpFD, $0.baseAddress, res.len, 0) }
                if res.len > 32 { warpTxPackets += 1 }
            }
        }
    }

    private static let dnsResolveQueue = DispatchQueue(
        label: "\(AppIdentity.effectiveBundleID).RustEndpointProber.dns",
        qos: .userInitiated,
        attributes: .concurrent
    )

    private final class OnceUDPSocketBox: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Int32, Error>?
        private var cancelled = false
        private var finished = false

        func attach(_ continuation: CheckedContinuation<Int32, Error>) {
            lock.lock()
            if cancelled {
                finished = true
                lock.unlock()
                continuation.resume(throwing: CancellationError())
                return
            }
            self.continuation = continuation
            lock.unlock()
        }

        func cancel() {
            lock.lock()
            cancelled = true
            let cont = finished ? nil : continuation
            if cont != nil {
                finished = true
                continuation = nil
            }
            lock.unlock()
            cont?.resume(throwing: CancellationError())
        }

        func resolve(_ result: Result<Int32, Error>) {
            lock.lock()
            let cont = finished ? nil : continuation
            if cont != nil {
                finished = true
                continuation = nil
            }
            lock.unlock()
            if let cont {
                cont.resume(with: result)
            } else if case .success(let fd) = result, fd >= 0 {
                Darwin.close(fd)
            }
        }
    }

    private static func makeConnectedUDPSocketAsync(host: String, port: UInt16, bindInterface: String? = nil) async throws -> Int32 {
        let box = OnceUDPSocketBox()
        return try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { continuation in
                box.attach(continuation)
                dnsResolveQueue.async {
                    do {
                        let fd = try makeConnectedUDPSocket(host: host, port: port, bindInterface: bindInterface)
                        box.resolve(.success(fd))
                    } catch {
                        box.resolve(.failure(error))
                    }
                }
            }
        }, onCancel: {
            box.cancel()
        })
    }

    private static func makeConnectedUDPSocket(host: String, port: UInt16, bindInterface: String? = nil) throws -> Int32 {
        var hints = addrinfo(
            ai_flags: AI_DEFAULT,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_DGRAM,
            ai_protocol: IPPROTO_UDP,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &res)
        guard status == 0, let first = res else {
            throw WARPError.message("节点地址解析失败：\(host)")
        }
        defer { freeaddrinfo(res) }
        let boundIfIndex: UInt32 = {
            guard let name = bindInterface, !name.isEmpty else { return 0 }
            return if_nametoindex(name)
        }()
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let info = cursor {
            cursor = info.pointee.ai_next
            let fd = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            guard fd >= 0 else { continue }
            let flags = Darwin.fcntl(fd, F_GETFL, 0)
            if flags >= 0 { _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
            var noSigPipe: Int32 = 1
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
            if boundIfIndex > 0 {
                var idx = boundIfIndex
                if info.pointee.ai_family == AF_INET6 {
                    _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                } else {
                    _ = Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                }
            }
            if Darwin.connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 || errno == EINPROGRESS {
                return fd
            }
            Darwin.close(fd)
        }
        throw WARPError.message("探测 UDP 套接字连接失败。")
    }

    private static func parseIPv4(_ s: String) -> UInt32? {
        let raw = s.split(separator: "/").first.map(String.init) ?? s
        let parts = raw.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4 else { return nil }
        return (UInt32(parts[0]) << 24) | (UInt32(parts[1]) << 16) | (UInt32(parts[2]) << 8) | UInt32(parts[3])
    }

    private static func formatIPv4(_ ip: UInt32) -> String {
        "\((ip >> 24) & 0xFF).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }

    private static func summarizeIPv4Packet(_ buf: [UInt8], length: Int) -> String {
        guard length >= 20, (buf[0] >> 4) == 4 else { return "len=\(length)" }
        let ihl = Int(buf[0] & 0x0F) * 4
        let proto = buf[9]
        let src = "\(buf[12]).\(buf[13]).\(buf[14]).\(buf[15])"
        let dst = "\(buf[16]).\(buf[17]).\(buf[18]).\(buf[19])"
        if proto == 6, ihl >= 20, length >= ihl + 14 {
            let sport = (UInt16(buf[ihl]) << 8) | UInt16(buf[ihl + 1])
            let dport = (UInt16(buf[ihl + 2]) << 8) | UInt16(buf[ihl + 3])
            let flags = buf[ihl + 13]
            return "tcp:\(src):\(sport)->\(dst):\(dport):f\(String(format: "%02x", flags))"
        }
        if proto == 1, ihl >= 20, length >= ihl + 2 {
            return "icmp:\(src)->\(dst):t\(buf[ihl])c\(buf[ihl + 1])"
        }
        return "p\(proto):\(src)->\(dst):\(length)B"
    }
}
