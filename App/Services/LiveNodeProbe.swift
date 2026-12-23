import Foundation

/// Measures a fresh HTTPS request through the system VPN.
enum LiveNodeProbe {
    struct Trace: Sendable {
        let milliseconds: Int
        let location: ConnectionLocation?
    }

    static func verify(settings: UserSettings, minimumTimeout: Int = 6, expectWARP: Bool = true, allowFallback: Bool = true) async throws -> Trace {
        let timeout = allowFallback ? max(minimumTimeout, min(12, settings.probeTimeout)) : max(3, min(minimumTimeout, settings.probeTimeout))
        let requireWARP = expectWARP
        let primary = settings.doNotSetDNS ? "1.1.1.1" : "www.cloudflare.com"
        let fallbackHost = primary == "1.1.1.1" ? "www.cloudflare.com" : "1.1.1.1"
        do { return try await traceWarm(host: primary, timeout: timeout, expectWARP: requireWARP) }
        catch {
            guard allowFallback else { throw error }
            try Task.checkCancellation()
            try await Task.sleep(for: .milliseconds(400))
            return try await traceWarm(host: fallbackHost, timeout: timeout, expectWARP: requireWARP)
        }
    }

    /// Performs a cold-start verification request followed by a warm keep-alive request on the same URLSession
    /// so reported latency reflects authentic steady-state RTT instead of WireGuard + DNS + TLS cold-start overhead.
    private static func traceWarm(host: String, timeout: Int, expectWARP: Bool) async throws -> Trace {
        let options = URLSessionConfiguration.ephemeral
        options.connectionProxyDictionary = [:]
        options.urlCredentialStorage = nil
        options.timeoutIntervalForResource = TimeInterval(timeout)
        let session = URLSession(configuration: options)
        defer { session.invalidateAndCancel() }

        let first = try await performTrace(host: host, timeout: timeout, session: session, expectWARP: expectWARP)
        try Task.checkCancellation()
        // Best-effort 2nd warm request on the already-established TLS connection to measure true RTT.
        if let warm = try? await performTrace(host: host, timeout: min(3, timeout), session: session, expectWARP: expectWARP) {
            return Trace(milliseconds: warm.milliseconds, location: warm.location ?? first.location)
        }
        try Task.checkCancellation()
        return first
    }

    private static func performTrace(host: String, timeout: Int, session: URLSession, expectWARP: Bool) async throws -> Trace {
        guard let url = URL(string: "https://\(host)/cdn-cgi/trace?dsvpn=\(UUID().uuidString)") else {
            throw WARPError.message("无效的探测主机地址。")
        }
        var request = URLRequest(url: url)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.timeoutInterval = TimeInterval(timeout)
        let started = ProcessInfo.processInfo.systemUptime
        let (data, response) = try await session.data(for: request)
        let passed = expectWARP ? confirmsWARP(data) : confirmsReachableTrace(data)
        guard (response as? HTTPURLResponse)?.statusCode == 200, passed else {
            throw WARPError.message(expectWARP ? "所选节点未通过 WARP 连通验证。" : "所选节点未通过连通验证。")
        }
        return Trace(milliseconds: max(1, Int((ProcessInfo.processInfo.systemUptime - started) * 1000)),
                     location: ConnectionLocation(trace: data, requireWARP: expectWARP))
    }

    static func confirmsWARP(_ data: Data) -> Bool {
        let lines = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline).filter { $0.hasPrefix("warp=") }
        return lines == ["warp=on"] || lines == ["warp=plus"]
    }

    static func confirmsReachableTrace(_ data: Data) -> Bool {
        let lines = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline)
        let hasIP = lines.contains { $0.hasPrefix("ip=") && $0.count > 3 }
        let hasLoc = lines.contains { $0.hasPrefix("loc=") && $0.count > 4 }
        return hasIP && hasLoc
    }
}
