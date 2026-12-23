import Darwin
import DSVPNL3
import Foundation

/// Ultra-fast single-process concurrent WireGuard / AmneziaWG UDP handshake screener powered by Rust BoringTun.
/// Probes up to 64 candidate endpoints simultaneously in a single `poll()` loop (~1.5s total) and returns
/// cryptographically verified Cloudflare WARP endpoints sorted by authentic UDP handshake RTT.
enum FastHandshakeScreener {
    struct Match: Sendable {
        let endpoint: WARPEndpoint
        let rttMS: Int
        let retried: Bool
    }

    struct ScreeningUnavailableError: LocalizedError, Sendable {
        let errnoCode: Int32
        var errorDescription: String? {
            let text: LocalizedText = "当前网络未就绪或未授予网络权限（UDP errno \(errnoCode)）"
            return text.localized()
        }
    }

    private final class Slot {
        let endpoint: WARPEndpoint
        let fd: Int32
        let handle: OpaquePointer
        let initPacket: [UInt8]
        let firstSentAt: TimeInterval
        var retrySentAt: TimeInterval?
        var verifiedRTT: Int?
        var failed = false

        var retried: Bool { retrySentAt != nil }

        init(endpoint: WARPEndpoint, fd: Int32, handle: OpaquePointer, initPacket: [UInt8], sentAt: TimeInterval) {
            self.endpoint = endpoint
            self.fd = fd
            self.handle = handle
            self.initPacket = initPacket
            self.firstSentAt = sentAt
        }

        deinit {
            Darwin.close(fd)
            dsvpn_l3_free(handle)
        }
    }

    /// Screens a wave of candidate endpoints concurrently via authentic Noise_IK WireGuard/AWG handshakes.
    static func screen(
        endpoints: [WARPEndpoint],
        account: WARPAccount,
        timeout: TimeInterval = 1.8,
        maxWinners: Int = 12,
        bindInterface: String? = nil,
        pacingMicroseconds: useconds_t = 200,
        awgI1Preset: UserSettings.AWGI1Preset = .dns
    ) async throws -> [Match] {
        guard !endpoints.isEmpty else { return [] }
        guard let privData = Data(base64Encoded: account.privateKey), privData.count == 32,
              let pubData = Data(base64Encoded: account.peerPublicKey), pubData.count == 32 else {
            return []
        }

        final class ScreenerCancelFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func cancel() { lock.lock(); value = true; lock.unlock() }
            var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return value }
        }
        let cancelFlag = ScreenerCancelFlag()
        let workQueue = DispatchQueue(label: "\(AppIdentity.effectiveBundleID).fast-screener", qos: .userInitiated)

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                workQueue.async {
                    if cancelFlag.isCancelled {
                        continuation.resume(throwing: CancellationError())
                        return
                    }
            let r0: UInt8 = account.reserved.count == 3 ? account.reserved[0] : 0
            let r1: UInt8 = account.reserved.count == 3 ? account.reserved[1] : 0
            let r2: UInt8 = account.reserved.count == 3 ? account.reserved[2] : 0
            let ifIndex: UInt32 = bindInterface.flatMap { name in
                let idx = if_nametoindex(name)
                return idx > 0 ? idx : nil
            } ?? 0

            var slots: [Slot] = []
            slots.reserveCapacity(endpoints.count)
            var scratch = [UInt8](repeating: 0, count: 2048)
            var attemptedCount = 0
            var lastSocketErrno: Int32 = 0

            let startUptime = ProcessInfo.processInfo.systemUptime

            for endpoint in endpoints {
                if cancelFlag.isCancelled {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                guard endpoint.kind == .wg || endpoint.kind == .awg else { continue }
                attemptedCount += 1
                let sockResult = makeConnectedUDPSocket(host: endpoint.host, port: UInt16(clamping: endpoint.port), isIPv6: endpoint.family == .ipv6, ifIndex: ifIndex)
                guard let fd = sockResult.fd else {
                    if sockResult.errnoCode != 0 { lastSocketErrno = sockResult.errnoCode }
                    continue
                }
                let index = UInt32.random(in: 1...0x00FF_FFFF)
                let handlePtr: OpaquePointer? = privData.withUnsafeBytes { privBuf in
                    pubData.withUnsafeBytes { pubBuf in
                        guard let privBase = privBuf.bindMemory(to: UInt8.self).baseAddress,
                              let pubBase = pubBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
                        return dsvpn_l3_new(privBase, pubBase, 0, index, r0, r1, r2)
                    }
                }
                guard let handle = handlePtr else {
                    Darwin.close(fd)
                    continue
                }
                let cap = scratch.count
                let res = scratch.withUnsafeMutableBufferPointer { buf in
                    dsvpn_l3_force_handshake(handle, buf.baseAddress, cap)
                }
                guard res.action == DSVPN_L3_WRITE_TO_NETWORK, res.len > 0 else {
                    dsvpn_l3_free(handle)
                    Darwin.close(fd)
                    continue
                }
                let initPkt = Array(scratch.prefix(res.len))
                let sentAt = ProcessInfo.processInfo.systemUptime
                sendInitiation(fd: fd, kind: endpoint.kind, initPacket: initPkt, awgI1Preset: awgI1Preset)
                slots.append(Slot(endpoint: endpoint, fd: fd, handle: handle, initPacket: initPkt, sentAt: sentAt))
                if pacingMicroseconds > 500 {
                    Darwin.usleep(pacingMicroseconds)
                } else if slots.count % 4 == 0 {
                    Darwin.usleep(pacingMicroseconds)
                }
            }

            if slots.isEmpty {
                if attemptedCount > 0 && lastSocketErrno != 0 {
                    continuation.resume(throwing: ScreeningUnavailableError(errnoCode: lastSocketErrno))
                    return
                }
                continuation.resume(returning: [])
                return
            }

            let deadline = startUptime + max(0.8, timeout)
            let retryAt = startUptime + min(0.85, timeout * 0.45)
            var graceDeadline: TimeInterval?
            var winnersCount = 0
            var recvBuf = [UInt8](repeating: 0, count: 2048)
            var outBuf = [UInt8](repeating: 0, count: 2048)
            var pfds = [pollfd]()
            pfds.reserveCapacity(slots.count)
            var activeIndices = [Int]()
            activeIndices.reserveCapacity(slots.count)

            while true {
                if cancelFlag.isCancelled {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                let now = ProcessInfo.processInfo.systemUptime
                if now >= deadline { break }
                if let g = graceDeadline, now >= g { break }

                pfds.removeAll(keepingCapacity: true)
                activeIndices.removeAll(keepingCapacity: true)

                for (i, slot) in slots.enumerated() where slot.verifiedRTT == nil && !slot.failed {
                    if slot.retrySentAt == nil && now >= retryAt {
                        slot.retrySentAt = now
                        sendInitiation(fd: slot.fd, kind: slot.endpoint.kind, initPacket: slot.initPacket, awgI1Preset: awgI1Preset)
                    }
                    pfds.append(pollfd(fd: slot.fd, events: Int16(POLLIN), revents: 0))
                    activeIndices.append(i)
                }

                if pfds.isEmpty { break }

                let remainingMS = Int32(max(10, min(60, (deadline - now) * 1000)))
                let ready = pfds.withUnsafeMutableBufferPointer { buf in
                    Darwin.poll(buf.baseAddress, nfds_t(buf.count), remainingMS)
                }
                if ready <= 0 { continue }

                let recvNow = ProcessInfo.processInfo.systemUptime
                for (pIdx, pfd) in pfds.enumerated() {
                    let hasIn = (pfd.revents & Int16(POLLIN)) != 0
                    let hasErr = (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0
                    guard hasIn || hasErr else { continue }
                    let slot = slots[activeIndices[pIdx]]
                    if hasErr && !hasIn {
                        var errCode: Int32 = 0
                        var errLen = socklen_t(MemoryLayout<Int32>.size)
                        _ = Darwin.getsockopt(slot.fd, SOL_SOCKET, SO_ERROR, &errCode, &errLen)
                        slot.failed = true
                        continue
                    }
                    let n = recvBuf.withUnsafeMutableBufferPointer { buf in
                        Darwin.recv(slot.fd, buf.baseAddress, buf.count, 0)
                    }
                    if n < 0 {
                        let e = errno
                        if hasErr || e == ECONNREFUSED || e == EHOSTUNREACH || e == ENETUNREACH || e == EBADF {
                            slot.failed = true
                        }
                        continue
                    }
                    guard n >= 92 else { continue }
                    // WireGuard Handshake Response message type is 2 in byte 0.
                    guard recvBuf[0] == 2 else { continue }

                    let outCap = outBuf.count
                    let dec = recvBuf.withUnsafeBufferPointer { srcBuf in
                        outBuf.withUnsafeMutableBufferPointer { dstBuf in
                            dsvpn_l3_decapsulate(slot.handle, srcBuf.baseAddress, n, dstBuf.baseAddress, outCap)
                        }
                    }
                    if dec.action != DSVPN_L3_ERR {
                        // Never misclassify a late 1st-packet reply right after retry as a fake low RTT.
                        let elapsedSec: TimeInterval
                        if let retryAt = slot.retrySentAt {
                            let sinceRetry = recvNow - retryAt
                            elapsedSec = sinceRetry < 0.045 ? (recvNow - slot.firstSentAt) : sinceRetry
                        } else {
                            elapsedSec = recvNow - slot.firstSentAt
                        }
                        let rtt = max(1, Int(elapsedSec * 1000))
                        slot.verifiedRTT = rtt
                        winnersCount += 1
                        if winnersCount >= maxWinners && graceDeadline == nil {
                            graceDeadline = recvNow + 0.15
                        }
                    }
                }
            }

            if cancelFlag.isCancelled {
                continuation.resume(throwing: CancellationError())
                return
            }
            // Always rank first-try (non-retried) low-RTT nodes strictly ahead of retried nodes.
            let ranked = slots.compactMap { slot -> Match? in
                guard let rtt = slot.verifiedRTT else { return nil }
                return Match(endpoint: slot.endpoint, rttMS: rtt, retried: slot.retried)
            }.sorted {
                if $0.retried != $1.retried { return !$0.retried }
                return $0.rttMS < $1.rttMS
            }
            continuation.resume(returning: ranked)
                }
            }
        } onCancel: {
            cancelFlag.cancel()
        }
    }

    private static func makeConnectedUDPSocket(host: String, port: UInt16, isIPv6: Bool, ifIndex: UInt32) -> (fd: Int32?, errnoCode: Int32) {
        var hints = addrinfo(
            ai_flags: AI_DEFAULT,
            ai_family: isIPv6 ? AF_INET6 : AF_UNSPEC,
            ai_socktype: SOCK_DGRAM,
            ai_protocol: IPPROTO_UDP,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &res)
        guard status == 0, let first = res else { return (nil, EINVAL) }
        defer { freeaddrinfo(res) }

        var lastErrno: Int32 = EINVAL
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let info = cursor {
            cursor = info.pointee.ai_next
            let fd = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            guard fd >= 0 else {
                lastErrno = errno
                continue
            }
            // Non-blocking + prevent SIGPIPE
            let flags = fcntl(fd, F_GETFL, 0)
            if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
            var noSigPipe: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            if ifIndex > 0 {
                var idx = ifIndex
                if info.pointee.ai_family == AF_INET6 {
                    _ = setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                } else {
                    _ = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                }
            }

            let connected = Darwin.connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen)
            if connected == 0 || errno == EINPROGRESS {
                return (fd, 0)
            }
            lastErrno = errno
            Darwin.close(fd)
        }
        return (nil, lastErrno)
    }

    private static func sendInitiation(fd: Int32, kind: WARPProtocol, initPacket: [UInt8], awgI1Preset: UserSettings.AWGI1Preset) {
        if kind == .awg {
            let i1 = awgI1Preset.makeI1Packet()
            _ = i1.withUnsafeBytes { buf in Darwin.send(fd, buf.baseAddress, buf.count, 0) }
            for _ in 0..<6 {
                let len = Int.random(in: 10...50)
                var junk = [UInt8](repeating: 0, count: len)
                for j in 0..<len { junk[j] = UInt8.random(in: 0...255) }
                _ = junk.withUnsafeBytes { buf in Darwin.send(fd, buf.baseAddress, buf.count, 0) }
            }
        }
        _ = initPacket.withUnsafeBytes { buf in Darwin.send(fd, buf.baseAddress, buf.count, 0) }
    }
}
