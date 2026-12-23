import Foundation
import Network
import Security

/// A new TLS connection for each measurement, through a pure-Rust WARP probe bridge to 1.1.1.1:443.
final class NodeQualityProbe: @unchecked Sendable {
    enum Failure: Error { case transport, invalidResponse }
    struct TraceOutcome: Sendable {
        let latencyMS: Int32
        let location: ConnectionLocation?
    }

    private static let tlsVerifyQueue = DispatchQueue(label: AppIdentity.traceQueueLabel + ".tls-verify", attributes: .concurrent)

    fileprivate static func makeTLSOptions(hostname: String) -> NWProtocolTLS.Options {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, hostname)
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
            let reference = sec_trust_copy_ref(trust).takeRetainedValue()
            let policy = SecPolicyCreateSSL(true, hostname as CFString)
            guard SecTrustSetPolicies(reference, policy) == errSecSuccess else {
                complete(false)
                return
            }
            // Prevent iOS trustd from stalling on external OCSP/AIA network fetches while VPN is disconnected.
            _ = SecTrustSetNetworkFetchAllowed(reference, false)
            let status = SecTrustEvaluateAsyncWithError(reference, Self.tlsVerifyQueue) { _, result, _ in
                complete(result)
            }
            if status != errSecSuccess {
                complete(false)
            }
        }, Self.tlsVerifyQueue)
        return tls
    }

    private let queue = DispatchQueue(label: AppIdentity.traceQueueLabel)
    private let connection: NWConnection?
    private var continuation: CheckedContinuation<TraceOutcome, Error>?
    private var timer: DispatchWorkItem?
    private var cancelled = false
    private var response = Data()
    private let handshakeOnly: Bool
    private var started: TimeInterval = 0
    private let diagBox = LockedBox<(ready: Bool, rxBytes: Int)>((false, 0))

    var diagnosticSnapshot: (ready: Bool, rxBytes: Int) { diagBox.get() }

    init(port: UInt16, handshakeOnly: Bool) {
        self.handshakeOnly = handshakeOnly
        let tls = Self.makeTLSOptions(hostname: "one.one.one.one")
        if let nwPort = NWEndpoint.Port(rawValue: port) {
            connection = NWConnection(host: "127.0.0.1", port: nwPort,
                                      using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()))
        } else {
            connection = nil
        }
    }

    func runWithLocation(timeout: TimeInterval) async throws -> TraceOutcome {
        try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { continuation in
                queue.async { self.start(continuation, timeout: timeout) }
            }
        }, onCancel: {
            self.queue.async {
                self.cancelled = true
                self.finish(.failure(CancellationError()))
            }
        })
    }

    private func start(_ callback: CheckedContinuation<TraceOutcome, Error>, timeout: TimeInterval) {
        guard !cancelled else { callback.resume(throwing: CancellationError()); return }
        guard let connection else { callback.resume(throwing: Failure.transport); return }
        continuation = callback
        started = ProcessInfo.processInfo.systemUptime
        let timer = DispatchWorkItem { [weak self] in self?.finish(.failure(Failure.transport)) }
        self.timer = timer
        queue.asyncAfter(deadline: .now() + timeout, execute: timer)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, self.continuation != nil else { return }
            switch state {
            case .ready:
                let cur = self.diagBox.get()
                self.diagBox.set((true, cur.rxBytes))
                if self.handshakeOnly { self.succeed(location: nil); return }
                let request = "GET /cdn-cgi/trace HTTP/1.0\r\nHost: one.one.one.one\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n"
                connection.send(content: Data(request.utf8), completion: .contentProcessed { [weak self] error in
                    guard let self else { return }
                    if let error { self.finish(.failure(error)) } else { self.read() }
                })
            case .failed(let error), .waiting(let error): self.finish(.failure(error))
            default: break
            }
        }
        connection.start(queue: queue)
    }

    private func read() {
        guard continuation != nil, let connection else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, complete, error in
            guard let self else { return }
            if let data {
                self.response.append(data)
                let cur = self.diagBox.get()
                self.diagBox.set((cur.ready, self.response.count))
            }
            if self.response.count > 32_768 { self.finish(.failure(Failure.invalidResponse)); return }
            if Self.verified(self.response),
               complete || Self.responseBody(self.response).map(Self.isCompleteTraceBody) == true {
                self.succeed(location: Self.parseLocation(self.response))
                return
            }
            if let error { self.finish(.failure(error)); return }
            if complete { self.finish(.failure(Failure.invalidResponse)); return }
            self.read()
        }
    }

    static func verified(_ response: Data) -> Bool {
        guard let body = responseBody(response) else { return false }
        return LiveNodeProbe.confirmsWARP(body)
    }

    static func parseLocation(_ response: Data) -> ConnectionLocation? {
        guard let body = responseBody(response) else { return nil }
        return ConnectionLocation(trace: body)
    }

    fileprivate static func responseBody(_ response: Data) -> Data? {
        guard let boundary = response.range(of: Data("\r\n\r\n".utf8)),
              let headers = String(data: response[..<boundary.lowerBound], encoding: .utf8),
              headers.hasPrefix("HTTP/1.0 200 ") || headers.hasPrefix("HTTP/1.1 200 ") else { return nil }
        let rawBody = Data(response[boundary.upperBound...])
        let isChunked = headers.split(separator: "\r\n").contains { line in
            let lower = line.lowercased()
            return lower.hasPrefix("transfer-encoding:") && lower.contains("chunked")
        }
        if isChunked {
            return decodeChunkedBody(rawBody)?.body
        }
        return rawBody
    }

    /// Returns true once a `/cdn-cgi/trace` payload contains `warp=on`/`warp=plus`, a location/kex line, and a trailing newline.
    static func isCompleteTraceBody(_ body: Data) -> Bool {
        guard body.last == 0x0A, LiveNodeProbe.confirmsWARP(body) else { return false }
        let text = String(decoding: body, as: UTF8.self)
        return text.contains("kex=") || text.contains("loc=") || text.contains("colo=")
    }

    /// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body. Returns `(decodedBody, totalBytesConsumed)` when
    /// the terminating `0\r\n...\r\n` chunk has been fully received, or `nil` if more bytes are needed.
    static func decodeChunkedBody(_ data: Data) -> (body: Data, consumed: Int)? {
        let crlf = Data("\r\n".utf8)
        var cursor = data.startIndex
        var decoded = Data()
        while cursor < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: cursor..<data.endIndex) else { return nil }
            let sizeLine = String(decoding: data[cursor..<lineEnd.lowerBound], as: UTF8.self)
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first.map(String.init) ?? sizeLine
            guard let chunkSize = Int(hexPart.trimmingCharacters(in: .whitespaces), radix: 16), chunkSize >= 0 else {
                return nil
            }
            let payloadStart = lineEnd.upperBound
            if chunkSize == 0 {
                // Consume optional trailer headers up to final CRLF.
                if data.endIndex - payloadStart >= 2,
                   data[payloadStart] == 0x0D, data[payloadStart + 1] == 0x0A {
                    return (decoded, (payloadStart + 2) - data.startIndex)
                }
                let trailerEndSep = Data("\r\n\r\n".utf8)
                guard let trailerEnd = data.range(of: trailerEndSep, in: payloadStart..<data.endIndex) else {
                    return nil
                }
                return (decoded, trailerEnd.upperBound - data.startIndex)
            }
            let remaining = data.endIndex - payloadStart
            guard remaining >= 2, chunkSize <= remaining - 2 else { return nil }
            let payloadEnd = payloadStart + chunkSize
            guard data[payloadEnd] == 0x0D, data[payloadEnd + 1] == 0x0A else { return nil }
            decoded.append(data[payloadStart..<payloadEnd])
            cursor = payloadEnd + 2
        }
        return nil
    }

    static func transient(_ error: Error) -> Bool {
        if error as? Failure == .transport { return true }
        guard let error = error as? NWError else { return false }
        switch error {
        case .posix(let code): return [.ECONNRESET, .ETIMEDOUT, .EPIPE, .ECONNABORTED].contains(code)
        case .tls(let code): return [errSSLClosedAbort, errSSLClosedGraceful, errSSLClosedNoNotify].contains(code)
        default: return false
        }
    }

    private func succeed(location: ConnectionLocation?) {
        let elapsed = max(1, Int32(clamping: Int64((ProcessInfo.processInfo.systemUptime - started) * 1000)))
        finish(.success(TraceOutcome(latencyMS: elapsed, location: location)))
    }

    private func finish(_ result: Result<TraceOutcome, Error>) {
        guard let callback = continuation else { return }
        continuation = nil
        timer?.cancel()
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        callback.resume(with: result)
    }
}

/// Reusable warm HTTP/1.1 Keep-Alive TLS session over a single `RustWARPProbeBridge` port.
/// Eliminates redundant TCP + TLS 1.3 handshakes on round 2/3 of WARP exit verification while
/// falling back cleanly to a fresh `NodeQualityProbe` if the server closes the connection early.
final class NodeQualityProbeSession: @unchecked Sendable {
    private let port: UInt16
    private let queue = DispatchQueue(label: AppIdentity.traceQueueLabel + ".session")
    private var connection: NWConnection?
    private var isReady = false
    private var closed = false
    private var buffer = Data()
    private var continuation: CheckedContinuation<NodeQualityProbe.TraceOutcome, Error>?
    private var timer: DispatchWorkItem?
    private var started: TimeInterval = 0
    private let diagnosticBox = LockedBox<String?>(nil)
    private let kaDiagBox = LockedBox<(ready: Bool, rxBytes: Int)>((false, 0))

    var lastDiagnosticNote: String? { diagnosticBox.get() }

    init(port: UInt16) {
        self.port = port
    }

    deinit {
        // Tear down directly in deinit without forming [weak self], which would crash Swift runtime.
        timer?.cancel()
        timer = nil
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        connection = nil
        let cont = continuation
        continuation = nil
        cont?.resume(throwing: CancellationError())
    }

    func close() {
        queue.async { [weak self] in
            guard let self else { return }
            self.closed = true
            self.teardownLocked(error: CancellationError())
        }
    }

    func runWithLocation(timeout: TimeInterval) async throws -> NodeQualityProbe.TraceOutcome {
        let startedAt = ProcessInfo.processInfo.systemUptime
        let kaTimeout = min(timeout, max(3.2, timeout * 0.72))
        do {
            return try await runKeepAlive(timeout: kaTimeout)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            try Task.checkCancellation()
            let kaSnap = kaDiagBox.get()
            let elapsed = ProcessInfo.processInfo.systemUptime - startedAt
            let fbTimeout = min(timeout, max(1.5, timeout - elapsed))
            // Seamless fallback to a fresh one-shot probe if keep-alive was reset or closed by peer.
            let fallback = NodeQualityProbe(port: port, handshakeOnly: false)
            do {
                return try await fallback.runWithLocation(timeout: fbTimeout)
            } catch let fallbackError {
                let fbSnap = fallback.diagnosticSnapshot
                diagnosticBox.set("ka=\(error)@r\(kaSnap.ready ? 1 : 0):\(kaSnap.rxBytes)B fb=\(fallbackError)@r\(fbSnap.ready ? 1 : 0):\(fbSnap.rxBytes)B")
                throw fallbackError
            }
        }
    }

    private func runKeepAlive(timeout: TimeInterval) async throws -> NodeQualityProbe.TraceOutcome {
        let cancelled = LockedBox<Bool>(false)
        return try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { cont in
                queue.async { [weak self] in
                    guard let self, !self.closed, !cancelled.get() else {
                        cont.resume(throwing: CancellationError())
                        return
                    }
                    self.startRequestLocked(cont, timeout: timeout)
                }
            }
        }, onCancel: {
            cancelled.set(true)
            self.queue.async { [weak self] in
                self?.teardownLocked(error: CancellationError())
            }
        })
    }

    private func startRequestLocked(_ cont: CheckedContinuation<NodeQualityProbe.TraceOutcome, Error>, timeout: TimeInterval) {
        continuation = cont
        started = ProcessInfo.processInfo.systemUptime
        buffer.removeAll(keepingCapacity: true)
        kaDiagBox.set((isReady, 0))

        let t = DispatchWorkItem { [weak self] in
            self?.teardownLocked(error: NodeQualityProbe.Failure.transport)
        }
        timer?.cancel()
        timer = t
        queue.asyncAfter(deadline: .now() + timeout, execute: t)

        if let conn = connection, isReady {
            sendHTTPRequestLocked(on: conn)
            return
        }

        let tls = NodeQualityProbe.makeTLSOptions(hostname: "one.one.one.one")
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            teardownLocked(error: NodeQualityProbe.Failure.transport)
            return
        }
        let conn = NWConnection(host: "127.0.0.1", port: nwPort,
                                using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()))
        connection = conn
        isReady = false
        conn.stateUpdateHandler = { [weak self] state in
            guard let self, self.connection === conn else { return }
            switch state {
            case .ready:
                self.isReady = true
                let cur = self.kaDiagBox.get()
                self.kaDiagBox.set((true, cur.rxBytes))
                if self.continuation != nil {
                    self.sendHTTPRequestLocked(on: conn)
                }
            case .failed(let err), .waiting(let err):
                self.teardownLocked(error: err)
            case .cancelled:
                self.teardownLocked(error: NodeQualityProbe.Failure.transport)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func sendHTTPRequestLocked(on conn: NWConnection) {
        let req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: keep-alive\r\nCache-Control: no-cache\r\n\r\n"
        conn.send(content: Data(req.utf8), completion: .contentProcessed { [weak self] error in
            guard let self, self.connection === conn else { return }
            if let error {
                self.teardownLocked(error: error)
                return
            }
            self.receiveLoopLocked(on: conn)
        })
    }

    private func receiveLoopLocked(on conn: NWConnection) {
        guard continuation != nil, connection === conn else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            guard let self, self.connection === conn else { return }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                let cur = self.kaDiagBox.get()
                self.kaDiagBox.set((cur.ready, cur.rxBytes + data.count))
            }
            if self.buffer.count > 32_768 {
                self.teardownLocked(error: NodeQualityProbe.Failure.invalidResponse)
                return
            }
            if let parsed = self.tryExtractResponseLocked(isComplete: isComplete) {
                switch parsed {
                case .success(let body, let keepAlive):
                    guard LiveNodeProbe.confirmsWARP(body) else {
                        self.teardownLocked(error: NodeQualityProbe.Failure.invalidResponse)
                        return
                    }
                    let elapsed = max(1, Int32(clamping: Int64((ProcessInfo.processInfo.systemUptime - self.started) * 1000)))
                    let outcome = NodeQualityProbe.TraceOutcome(latencyMS: elapsed, location: ConnectionLocation(trace: body))
                    self.finishRequestSuccessLocked(outcome, keepAlive: keepAlive)
                case .failure(let err):
                    self.teardownLocked(error: err)
                }
                return
            }
            if let error {
                self.teardownLocked(error: error)
                return
            }
            if isComplete {
                self.teardownLocked(error: NodeQualityProbe.Failure.invalidResponse)
                return
            }
            self.receiveLoopLocked(on: conn)
        }
    }

    private enum ParseResult {
        case success(Data, keepAlive: Bool)
        case failure(Error)
    }

    private func tryExtractResponseLocked(isComplete: Bool) -> ParseResult? {
        let sep = Data("\r\n\r\n".utf8)
        guard let boundary = buffer.range(of: sep) else {
            return isComplete ? .failure(NodeQualityProbe.Failure.invalidResponse) : nil
        }
        guard let headerStr = String(data: buffer[..<boundary.lowerBound], encoding: .utf8),
              headerStr.hasPrefix("HTTP/1.1 200 ") || headerStr.hasPrefix("HTTP/1.0 200 ") else {
            return .failure(NodeQualityProbe.Failure.invalidResponse)
        }
        let lines = headerStr.split(separator: "\r\n")
        var contentLength: Int?
        var isChunked = false
        var connectionClose = false
        for line in lines.dropFirst() {
            let lower = line.lowercased()
            if lower.hasPrefix("content-length:") {
                let rawLen = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                guard let parsedLen = Int(rawLen), parsedLen >= 0, parsedLen <= 4 * 1024 * 1024 else {
                    return .failure(NodeQualityProbe.Failure.invalidResponse)
                }
                contentLength = parsedLen
            } else if lower.hasPrefix("transfer-encoding:") && lower.contains("chunked") {
                isChunked = true
            } else if lower.hasPrefix("connection:") && lower.contains("close") {
                connectionClose = true
            }
        }
        let bodyStart = boundary.upperBound
        let available = buffer.endIndex - bodyStart
        if isChunked {
            if let decoded = NodeQualityProbe.decodeChunkedBody(buffer[bodyStart...]) {
                buffer.removeFirst(bodyStart - buffer.startIndex + decoded.consumed)
                if buffer.isEmpty { buffer = Data() }
                return .success(decoded.body, keepAlive: !connectionClose && !isComplete)
            }
            return isComplete ? .failure(NodeQualityProbe.Failure.invalidResponse) : nil
        }
        if let contentLength {
            guard available >= contentLength else {
                return isComplete ? .failure(NodeQualityProbe.Failure.invalidResponse) : nil
            }
            let body = Data(buffer[bodyStart..<(bodyStart + contentLength)])
            buffer.removeFirst(bodyStart - buffer.startIndex + contentLength)
            if buffer.isEmpty { buffer = Data() }
            return .success(body, keepAlive: !connectionClose && !isComplete)
        }
        let body = Data(buffer[bodyStart...])
        if isComplete {
            buffer = Data()
            return .success(body, keepAlive: false)
        }
        if NodeQualityProbe.isCompleteTraceBody(body) {
            buffer = Data()
            return .success(body, keepAlive: false)
        }
        return nil
    }

    private func finishRequestSuccessLocked(_ outcome: NodeQualityProbe.TraceOutcome, keepAlive: Bool) {
        timer?.cancel()
        timer = nil
        let cont = continuation
        continuation = nil
        if !keepAlive {
            connection?.stateUpdateHandler = nil
            connection?.cancel()
            connection = nil
            isReady = false
        }
        cont?.resume(returning: outcome)
    }

    private func teardownLocked(error: Error) {
        if !(error is CancellationError) {
            diagnosticBox.set("err=\(error) rxBytes=\(buffer.count)")
        }
        timer?.cancel()
        timer = nil
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        connection = nil
        isReady = false
        buffer.removeAll(keepingCapacity: false)
        let cont = continuation
        continuation = nil
        cont?.resume(throwing: error)
    }
}
