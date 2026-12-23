import CryptoKit
import Foundation
import Network
import Security
import os

protocol WARPRegistering: Sendable {
    func ensureRegistered(kind: WARPProtocol, existing: WARPAccount?,
        checkpoint: @escaping @Sendable (WARPAccount) throws -> Void,
        progress: @escaping @Sendable (PreparationProgress) async -> Void) async throws -> WARPAccount
}

extension WARPRegistering {
    func ensureRegistered(kind: WARPProtocol, existing: WARPAccount?, checkpoint: @escaping @Sendable (WARPAccount) throws -> Void) async throws -> WARPAccount {
        try await ensureRegistered(kind: kind, existing: existing, checkpoint: checkpoint, progress: { _ in })
    }
}

struct WARPRegistration: WARPRegistering {
    enum DeviceSyncResult: Sendable, Equatable {
        case skipped
        case active(WARPAccount, changed: Bool)
        case revoked(statusCode: Int)
    }

    private static let baseURL = URL(string: "https://api.cloudflareclient.com/v0a4005/reg")!
    private static let rateLimitLock = OSAllocatedUnfairLock<TimeInterval>(initialState: 0)

    private static let sharedSession: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 8
        configuration.timeoutIntervalForResource = 25
        configuration.waitsForConnectivity = false
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: configuration)
    }()

    let session: URLSession
    let maxRetries: Int

    init(session: URLSession? = nil, maxRetries: Int = 2) {
        self.session = session ?? Self.sharedSession
        self.maxRetries = max(0, maxRetries)
    }

    static func remainingRateLimitSeconds(now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Int {
        let cooldownUntil = rateLimitLock.withLock { $0 }
        guard cooldownUntil > now else { return 0 }
        return max(1, Int(ceil(cooldownUntil - now)))
    }

    static func resetRateLimitCooldownForTesting() {
        rateLimitLock.withLock { $0 = 0 }
    }

    func ensureRegistered(kind: WARPProtocol, existing: WARPAccount?,
        checkpoint: @escaping @Sendable (WARPAccount) throws -> Void,
        progress: @escaping @Sendable (PreparationProgress) async -> Void = { _ in }) async throws -> WARPAccount {
        guard existing == nil || existing?.kind == kind else { throw WARPError.message("注册协议不匹配。") }
        if let existing, existing.isRegistered {
            await progress(.init(stage: .registered, fraction: PreparationProgress.registrationMilestone, title: "注册身份已就绪", detail: "复用已注册的 \(kind.label) 身份"))
            return existing
        }
        return try await registerDevice(kind: kind, existing: existing, checkpoint: checkpoint, progress: progress)
    }

    // MARK: - Personal Account Enrollment (Zero Trust / WARP+ / Manual Import)

    /// Enrolls this device into the user's Cloudflare Zero Trust (Teams) organization
    /// using the short-lived `CF-Access-Jwt-Assertion` obtained via official browser login.
    func registerZeroTrust(teamName: String, jwtToken: String, kind: WARPProtocol = .awg) async throws -> WARPAccount {
        let cleanTeam = teamName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanJWT = jwtToken.trimmingCharacters(in: .whitespacesAndNewlines)
        let jwtHasIllegalChars = cleanJWT.unicodeScalars.contains { scalar in
            scalar.value < 0x21 || scalar.value > 0x7E
        }
        guard !cleanTeam.isEmpty, !jwtHasIllegalChars, cleanJWT.split(separator: ".").count == 3 else {
            throw WARPError.message("Zero Trust 登录令牌无效，请重新登录。")
        }
        var account = WARPAccount.make(kind: kind, origin: .zeroTrust)
        account.teamName = cleanTeam
        account.accountLabel = cleanTeam

        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let payload: [String: Any] = [
            "key": account.publicKey,
            "tos": iso.string(from: Date()),
            "model": "iOS",
            "name": "DSVPN"
        ]
        let regData = try await request(
            url: Self.baseURL,
            method: "POST",
            token: nil,
            payload: payload,
            extraHeaders: ["CF-Access-Jwt-Assertion": cleanJWT]
        )
        account = try await Self.applyAsync(regData, to: account, requireIdentity: true)
        account.state = .enrolling

        do {
            let patchData = try await request(
                url: Self.baseURL.appendingPathComponent(account.id),
                method: "PATCH",
                token: account.token,
                payload: ["warp_enabled": true]
            )
            account = try await Self.applyAsync(patchData, to: account, requireIdentity: false)
            try Self.validateRegistered(account)
            account.state = .registered
            account.origin = .zeroTrust
            account.teamName = cleanTeam
            account.accountLabel = cleanTeam
            return account
        } catch {
            if !Task.isCancelled {
                try? await revokeDevice(account)
            }
            throw error
        }
    }

    /// Registers a dedicated device identity and binds the user's official WARP+ License Key.
    func registerWarpPlus(licenseKey rawKey: String, kind: WARPProtocol = .awg) async throws -> WARPAccount {
        let license = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard license.count >= 20, license.count <= 36,
              license.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }) else {
            throw WARPError.message("WARP+ 密钥格式无效，请输入官方 26 位密钥（如 XXXXXXXX-XXXXXXXX-XXXXXXXX）。")
        }
        var account = WARPAccount.make(kind: kind, origin: .warpPlus)
        let regData = try await request(url: Self.baseURL, method: "POST", token: nil, payload: ["key": account.publicKey])
        account = try await Self.applyAsync(regData, to: account, requireIdentity: true)
        account.state = .enrolling

        do {
            let accountURL = Self.baseURL.appendingPathComponent(account.id).appendingPathComponent("account")
            _ = try await request(url: accountURL, method: "PUT", token: account.token, payload: ["license": license])

            let patchData = try await request(
                url: Self.baseURL.appendingPathComponent(account.id),
                method: "PATCH",
                token: account.token,
                payload: ["warp_enabled": true]
            )
            account = try await Self.applyAsync(patchData, to: account, requireIdentity: false)
            try Self.validateRegistered(account)
            account.state = .registered
            account.origin = .warpPlus
            account.licenseKey = license
            account.accountLabel = Self.maskLicenseKey(license)
            return account
        } catch {
            if !Task.isCancelled {
                try? await revokeDevice(account)
            }
            throw error
        }
    }

    /// Imports an existing WireGuard / WARP credential manually without contacting Cloudflare's registration API.
    static func importManualAccount(
        privateKey rawPrivateKey: String,
        ipv4 rawIPv4: String = "172.16.0.2",
        ipv6 rawIPv6: String = "",
        reservedText rawReserved: String = "",
        peerPublicKey rawPeerKey: String = "",
        label rawLabel: String = "",
        kind: WARPProtocol = .awg
    ) throws -> WARPAccount {
        let privStr = rawPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let privData = Data(base64Encoded: privStr), privData.count == 32,
              let privKey = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privData) else {
            throw WARPError.message("私钥格式无效，请输入有效的 32 字节 Base64 WireGuard 私钥。")
        }
        let cleanV4 = rawIPv4.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "/").first ?? ""
        let ipv4 = cleanV4.isEmpty ? "172.16.0.2" : cleanV4
        guard IPv4Address(ipv4) != nil else {
            throw WARPError.message("IPv4 地址格式无效（例如 172.16.0.2）。")
        }
        let cleanV6 = rawIPv6.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "/").first ?? ""
        let ipv6 = cleanV6.isEmpty ? WARPConfiguration.defaultTunnelIPv6 : cleanV6
        guard IPv6Address(ipv6) != nil else {
            throw WARPError.message("IPv6 地址格式无效。")
        }
        let cleanPeer = rawPeerKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let peerPublicKey = cleanPeer.isEmpty ? WARPConfiguration.peerKey : cleanPeer
        guard let peerData = Data(base64Encoded: peerPublicKey), peerData.count == 32 else {
            throw WARPError.message("对端公钥格式无效，留空将使用 Cloudflare 默认公钥。")
        }
        let reserved = try parseReserved(rawReserved)
        let label = rawLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        return WARPAccount(
            kind: kind,
            id: "manual-\(UUID().uuidString.prefix(8))",
            token: "",
            privateKey: privStr,
            publicKey: privKey.publicKey.rawRepresentation.base64EncodedString(),
            peerPublicKey: peerPublicKey,
            ipv4: ipv4,
            ipv6: ipv6,
            reserved: reserved,
            endpoints: [],
            state: .registered,
            createdAt: Date(),
            origin: .imported,
            accountLabel: label.isEmpty ? "自定义凭证" : label
        )
    }

    /// Revokes a registered device on Cloudflare's backend to free up a device seat.
    func revokeDevice(_ account: WARPAccount) async throws {
        guard !account.id.isEmpty, !account.token.isEmpty else { return }
        _ = try await request(
            url: Self.baseURL.appendingPathComponent(account.id),
            method: "DELETE",
            token: account.token,
            payload: nil
        )
    }

    /// Queries `GET /reg/{id}` to detect remote device revocation (401/403/404)
    /// and hot-sync any updated tunnel IP, peer public key, or reserved bytes.
    func syncDeviceStatus(_ account: WARPAccount) async throws -> DeviceSyncResult {
        guard !account.id.isEmpty, !account.token.isEmpty, account.origin != .imported else {
            return .skipped
        }
        let url = Self.baseURL.appendingPathComponent(account.id)
        let req = try buildRequest(url: url, method: "GET", token: account.token, payload: nil)
        let pathLabel = Self.sanitizedPathLabel(url)
        let started = ProcessInfo.processInfo.systemUptime
        let (data, response) = try await executeWithRetry(req, method: "GET", pathLabel: pathLabel)
        let elapsedMs = max(1, Int((ProcessInfo.processInfo.systemUptime - started) * 1000))
        Diagnostics.record("warp-api GET \(pathLabel) status=\(response.statusCode) elapsed=\(elapsedMs)ms", process: "app")

        if response.statusCode == 401 || response.statusCode == 403 || response.statusCode == 404 {
            return .revoked(statusCode: response.statusCode)
        }
        try Self.validateStatus(response)
        guard data.count <= 128 * 1024 else { throw WARPError.message("注册服务响应过大。") }

        var updated = try await Self.applyAsync(data, to: account, requireIdentity: false)
        try Self.validateRegistered(updated)
        updated.state = .registered
        return .active(updated, changed: updated != account)
    }

    static func parseReserved(_ raw: String) throws -> [UInt8] {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return [] }
        let parts = trimmed
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .split(whereSeparator: { $0 == "," || $0 == "，" || $0.isWhitespace })
        if parts.count == 3, parts.allSatisfy({ UInt8($0) != nil }) {
            return parts.compactMap { UInt8($0) }
        }
        if let decoded = Data(base64Encoded: trimmed), decoded.count == 3 {
            return Array(decoded)
        }
        throw WARPError.message("Reserved / Client ID 格式无效，请留空或填写 3 个 0–255 数字（如 12,34,56）或 4 位 Base64。")
    }

    static func maskLicenseKey(_ key: String) -> String {
        guard key.count >= 10 else { return key }
        return "\(key.prefix(4))-****-\(key.suffix(4))"
    }

    private static func validateRegistered(_ account: WARPAccount) throws {
        guard !account.peerPublicKey.isEmpty, !account.ipv4.isEmpty else {
            throw WARPError.message("Cloudflare 返回的节点身份不完整，注册未完成。")
        }
        let validPeer = Data(base64Encoded: account.peerPublicKey)?.count == 32
        guard validPeer, IPv4Address(account.ipv4) != nil else {
            throw WARPError.message("Cloudflare 未返回有效的 \(account.kind.label) 对端身份，注册尚未完成。")
        }
    }

    // MARK: - Anonymous Device Registration (Default Auto Mode)

    private func registerDevice(kind: WARPProtocol, existing: WARPAccount?,
        checkpoint: @escaping @Sendable (WARPAccount) throws -> Void,
        progress: @escaping @Sendable (PreparationProgress) async -> Void) async throws -> WARPAccount {
        if let existing, existing.hasDeviceRegistration { return existing }
        await progress(.init(stage: .credentials, fraction: 0.06, title: existing == nil ? "生成本机密钥" : "恢复未完成的注册", detail: "密钥只保存在本机共享钥匙串"))
        var account = existing ?? .make(kind: kind)
        guard account.kind == kind else { throw WARPError.message("注册协议不匹配。") }
        try checkpoint(account)
        if account.state == .created {
            try Task.checkCancellation()
            let payload: [String: Any] = ["key": account.publicKey]
            await progress(.init(stage: .registering, fraction: 0.12, title: "向 Cloudflare 创建注册", detail: "正在提交 \(kind.label) 设备公钥"))
            let response = try await request(url: Self.baseURL, method: "POST", token: nil, payload: payload)
            account = try await Self.applyAsync(response, to: account, requireIdentity: true)
            account.state = .enrolling
            try checkpoint(account)
        }
        try Task.checkCancellation()
        await progress(.init(stage: .enrolling, fraction: 0.18, title: "激活隧道身份", detail: "正在启用 WireGuard 设备身份"))
        let response = try await request(url: Self.baseURL.appendingPathComponent(account.id), method: "PATCH",
            token: account.token, payload: ["warp_enabled": true])
        account = try await Self.applyAsync(response, to: account, requireIdentity: false)
        await progress(.init(stage: .validating, fraction: 0.22, title: "校验注册结果", detail: "检查分配地址、对端公钥与设备身份"))
        try Self.validateRegistered(account)
        account.state = .registered
        try checkpoint(account)
        await progress(.init(stage: .registered, fraction: PreparationProgress.registrationMilestone, title: "注册完成", detail: "身份已安全保存，开始准备优选"))
        return account
    }

    private func request(
        url: URL,
        method: String,
        token: String?,
        payload: [String: Any]?,
        extraHeaders: [String: String] = [:]
    ) async throws -> Data {
        let now = ProcessInfo.processInfo.systemUptime
        let cooldownUntil = Self.rateLimitLock.withLock { $0 }
        if method == "POST", cooldownUntil > now {
            let remaining = max(1, Int(ceil(cooldownUntil - now)))
            throw WARPError.message("Cloudflare 暂时限制注册频率，请在 \(remaining) 秒后重试。已保存的身份不会丢失。")
        }

        let request = try buildRequest(url: url, method: method, token: token, payload: payload, extraHeaders: extraHeaders)
        let pathLabel = Self.sanitizedPathLabel(url)
        let started = ProcessInfo.processInfo.systemUptime
        Diagnostics.record("warp-api \(method) \(pathLabel) started", process: "app")
        let (data, response) = try await executeWithRetry(request, method: method, pathLabel: pathLabel)
        let elapsedMs = max(1, Int((ProcessInfo.processInfo.systemUptime - started) * 1000))
        Diagnostics.record("warp-api \(method) \(pathLabel) status=\(response.statusCode) elapsed=\(elapsedMs)ms", process: "app")

        try Self.validateStatus(response)
        guard data.count <= 128 * 1024 else { throw WARPError.message("注册服务响应过大。") }
        return data
    }

    private func buildRequest(
        url: URL,
        method: String,
        token: String?,
        payload: [String: Any]?,
        extraHeaders: [String: String] = [:]
    ) throws -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = method
        if let payload {
            request.httpBody = try JSONSerialization.data(withJSONObject: payload)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        request.setValue("okhttp/3.12.1", forHTTPHeaderField: "User-Agent")
        request.setValue("a-6.11-2223", forHTTPHeaderField: "CF-Client-Version")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        for (k, v) in extraHeaders { request.setValue(v, forHTTPHeaderField: k) }
        return request
    }

    private func executeWithRetry(_ request: URLRequest, method: String, pathLabel: String) async throws -> (Data, HTTPURLResponse) {
        let backoffNS: [UInt64] = [800_000_000, 2_000_000_000]
        var attempt = 0
        var lastError: Error?

        while true {
            try Task.checkCancellation()
            do {
                let (data, response) = try await performTransport(request)
                guard let http = response as? HTTPURLResponse else {
                    throw WARPError.message("注册服务响应无效。")
                }
                if attempt < maxRetries, Self.shouldRetryHTTP(statusCode: http.statusCode, method: method) {
                    let delay = backoffNS[min(attempt, backoffNS.count - 1)]
                    Diagnostics.record("warp-api retry \(attempt + 1) \(method) \(pathLabel) status=\(http.statusCode)", process: "app")
                    attempt += 1
                    try await Task.sleep(for: .nanoseconds(delay))
                    continue
                }
                return (data, http)
            } catch {
                if Task.isCancelled { throw CancellationError() }
                lastError = error
                if attempt < maxRetries, Self.shouldRetryError(error, method: method) {
                    let delay = backoffNS[min(attempt, backoffNS.count - 1)]
                    Diagnostics.record("warp-api retry \(attempt + 1) \(method) \(pathLabel) err=\(error.localizedDescription)", process: "app")
                    attempt += 1
                    try await Task.sleep(for: .nanoseconds(delay))
                    continue
                }
                throw lastError ?? error
            }
        }
    }

    private func performTransport(_ request: URLRequest) async throws -> (Data, URLResponse) {
        do {
            return try await session.data(for: request)
        } catch {
            if Task.isCancelled { throw CancellationError() }
            if session === Self.sharedSession,
               let url = request.url,
               url.host == "api.cloudflareclient.com",
               Self.isDNSOrConnectFailure(error),
               let resolvedIP = await Self.resolveHostViaDoH("api.cloudflareclient.com") {
                Diagnostics.record("warp-api doh-fallback host=api.cloudflareclient.com ip=\(resolvedIP)", process: "app")
                return try await Self.performDirectHTTPSRequest(request, resolvedIP: resolvedIP)
            }
            throw error
        }
    }

    private static func shouldRetryHTTP(statusCode: Int, method: String) -> Bool {
        guard method != "POST" else { return false }
        return (500...504).contains(statusCode)
    }

    private static func shouldRetryError(_ error: Error, method: String) -> Bool {
        guard let urlError = error as? URLError else { return false }
        if method == "POST" {
            return urlError.code == .dnsLookupFailed
                || urlError.code == .cannotFindHost
                || urlError.code == .cannotConnectToHost
        }
        return urlError.code == .timedOut
            || urlError.code == .networkConnectionLost
            || urlError.code == .cannotConnectToHost
            || urlError.code == .dnsLookupFailed
            || urlError.code == .cannotFindHost
    }

    private static func isDNSOrConnectFailure(_ error: Error) -> Bool {
        guard let urlError = error as? URLError else { return false }
        return urlError.code == .cannotFindHost
            || urlError.code == .dnsLookupFailed
            || urlError.code == .cannotConnectToHost
            || urlError.code == .timedOut
    }

    private static func validateStatus(_ response: HTTPURLResponse) throws {
        guard (200..<300).contains(response.statusCode) else {
            if response.statusCode == 401 || response.statusCode == 403 {
                throw WARPError.message("身份验证失败或令牌已过期（HTTP \(response.statusCode)），请重新登录或检查密钥。")
            }
            if response.statusCode == 409 {
                throw WARPError.message("密钥或设备数量已达上限（HTTP 409），请先清理闲置设备后重试。")
            }
            if response.statusCode == 429 {
                let retryAfter = (response.value(forHTTPHeaderField: "Retry-After")).flatMap(Double.init) ?? 60.0
                let clamped = min(300.0, max(5.0, retryAfter))
                rateLimitLock.withLock { $0 = ProcessInfo.processInfo.systemUptime + clamped }
                let waitSeconds = max(1, Int(ceil(clamped)))
                throw WARPError.message("Cloudflare 暂时限制注册频率，请在 \(waitSeconds) 秒后重试。已保存的身份不会丢失。")
            }
            throw WARPError.message("Cloudflare 请求失败（HTTP \(response.statusCode)）。请稍后重试。")
        }
    }

    private static func sanitizedPathLabel(_ url: URL) -> String {
        let comps = url.pathComponents
        if comps.contains("account") { return "/reg/{id}/account" }
        if comps.count >= 4 { return "/reg/{id}" }
        return "/reg"
    }

    // MARK: - DoH Fallback Transport (Phase 3)

    private static func resolveHostViaDoH(_ host: String) async -> String? {
        let providers = [
            "https://223.5.5.5/resolve?name=\(host)&type=A",
            "https://1.1.1.1/dns-query?name=\(host)&type=A"
        ]
        for rawURL in providers {
            guard let url = URL(string: rawURL) else { continue }
            var req = URLRequest(url: url)
            req.timeoutInterval = 3.0
            req.setValue("application/dns-json", forHTTPHeaderField: "Accept")
            guard let (data, resp) = try? await sharedSession.data(for: req),
                  (resp as? HTTPURLResponse)?.statusCode == 200,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let answers = json["Answer"] as? [[String: Any]] else {
                continue
            }
            for ans in answers {
                if let type = ans["type"] as? Int, type == 1,
                   let ip = ans["data"] as? String,
                   IPv4Address(ip) != nil {
                    return ip
                }
            }
        }
        return nil
    }

    private static let directTLSVerifyQueue = DispatchQueue(label: AppIdentity.effectiveBundleID + ".reg.tls.verify")
    private static let directDoHHTTPQueue = DispatchQueue(label: AppIdentity.effectiveBundleID + ".reg.doh.http")

    private static func performDirectHTTPSRequest(_ request: URLRequest, resolvedIP: String) async throws -> (Data, URLResponse) {
        guard let url = request.url, let host = url.host else {
            throw WARPError.message("无效的请求地址。")
        }
        let portNum = UInt16(clamping: url.port ?? 443)
        guard let nwPort = NWEndpoint.Port(rawValue: portNum) else {
            throw WARPError.message("无效的端口。")
        }

        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
        let verifyQueue = Self.directTLSVerifyQueue
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
            let ref = sec_trust_copy_ref(trust).takeRetainedValue()
            let policy = SecPolicyCreateSSL(true, host as CFString)
            guard SecTrustSetPolicies(ref, policy) == errSecSuccess else {
                complete(false)
                return
            }
            _ = SecTrustSetNetworkFetchAllowed(ref, false)
            let status = SecTrustEvaluateAsyncWithError(ref, verifyQueue) { _, result, _ in
                complete(result)
            }
            if status != errSecSuccess {
                complete(false)
            }
        }, verifyQueue)

        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        let conn = NWConnection(host: NWEndpoint.Host(resolvedIP), port: nwPort, using: params)
        let queue = Self.directDoHHTTPQueue

        var path = url.path.isEmpty ? "/" : url.path
        if let query = url.query, !query.isEmpty { path += "?\(query)" }
        let method = request.httpMethod ?? "GET"
        var head = "\(method) \(path) HTTP/1.1\r\nHost: \(host)\r\nConnection: close\r\n"
        let body = request.httpBody ?? Data()
        if !body.isEmpty {
            head += "Content-Length: \(body.count)\r\n"
        }
        for (k, v) in request.allHTTPHeaderFields ?? [:] {
            if k.lowercased() == "host" || k.lowercased() == "connection" || k.lowercased() == "content-length" {
                continue
            }
            let invalidKey = k.unicodeScalars.contains { $0.value < 0x21 || $0.value > 0x7E || $0 == ":" }
            let invalidVal = v.unicodeScalars.contains { $0 == "\r" || $0 == "\n" || $0.value == 0 }
            if invalidKey || invalidVal {
                throw WARPError.message("请求头包含非法字符。")
            }
            head += "\(k): \(v)\r\n"
        }
        head += "\r\n"
        var rawReq = Data(head.utf8)
        rawReq.append(body)

        struct DirectRequestState: @unchecked Sendable {
            var finished = false
            var timeoutWorkItem: DispatchWorkItem?
            var continuation: CheckedContinuation<(Data, URLResponse), Error>?
            var pendingResult: Result<(Data, URLResponse), Error>?
        }
        let state = OSAllocatedUnfairLock<DirectRequestState>(initialState: DirectRequestState())
        let finish: @Sendable (Result<(Data, URLResponse), Error>) -> Void = { result in
            let (work, cont) = state.withLock { s -> (DispatchWorkItem?, CheckedContinuation<(Data, URLResponse), Error>?) in
                if s.finished { return (nil, nil) }
                s.finished = true
                let w = s.timeoutWorkItem
                s.timeoutWorkItem = nil
                if let c = s.continuation {
                    s.continuation = nil
                    return (w, c)
                } else {
                    s.pendingResult = result
                    return (w, nil)
                }
            }
            work?.cancel()
            conn.stateUpdateHandler = nil
            conn.cancel()
            cont?.resume(with: result)
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let earlyResult = state.withLock { s -> Result<(Data, URLResponse), Error>? in
                    if let pending = s.pendingResult {
                        s.pendingResult = nil
                        return pending
                    }
                    s.continuation = continuation
                    return nil
                }
                if let earlyResult {
                    continuation.resume(with: earlyResult)
                    return
                }

                let timeoutWork = DispatchWorkItem {
                    finish(.failure(URLError(.timedOut)))
                }
                let scheduled = state.withLock { s -> Bool in
                    if s.finished { return false }
                    s.timeoutWorkItem = timeoutWork
                    return true
                }
                guard scheduled else { return }
                queue.asyncAfter(deadline: .now() + 10, execute: timeoutWork)

                var buffer = Data()
                func receiveLoop() {
                    conn.receive(minimumIncompleteLength: 1, maximumLength: 32_768) { data, _, isComplete, error in
                        if let data, !data.isEmpty {
                            buffer.append(data)
                            if buffer.count > 256 * 1024 {
                                finish(.failure(WARPError.message("注册服务响应过大。")))
                                return
                            }
                        }
                        if let error {
                            finish(.failure(error))
                            return
                        }
                        if isComplete {
                            do {
                                let parsed = try parseHTTP1Response(buffer, url: url)
                                finish(.success(parsed))
                            } catch {
                                finish(.failure(error))
                            }
                            return
                        }
                        receiveLoop()
                    }
                }

                conn.stateUpdateHandler = { connState in
                    switch connState {
                    case .ready:
                        conn.send(content: rawReq, completion: .contentProcessed { sendErr in
                            if let sendErr {
                                finish(.failure(sendErr))
                                return
                            }
                            receiveLoop()
                        })
                    case .failed(let err):
                        finish(.failure(err))
                    case .cancelled:
                        finish(.failure(CancellationError()))
                    default:
                        break
                    }
                }
                if Task.isCancelled {
                    finish(.failure(CancellationError()))
                    return
                }
                conn.start(queue: queue)
            }
        } onCancel: {
            finish(.failure(CancellationError()))
        }
    }

    private static func parseHTTP1Response(_ raw: Data, url: URL) throws -> (Data, HTTPURLResponse) {
        let sep = Data("\r\n\r\n".utf8)
        guard let range = raw.range(of: sep) else {
            throw WARPError.message("注册服务响应格式无效。")
        }
        let headerStr = String(decoding: raw[..<range.lowerBound], as: UTF8.self)
        let lines = headerStr.split(separator: "\r\n", omittingEmptySubsequences: false)
        guard let statusLine = lines.first else {
            throw WARPError.message("注册服务响应缺少状态行。")
        }
        let parts = statusLine.split(separator: " ")
        guard parts.count >= 2, let statusCode = Int(parts[1]) else {
            throw WARPError.message("注册服务响应状态码无效。")
        }
        var headers: [String: String] = [:]
        var isChunked = false
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
                let val = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                headers[name] = val
                if name.lowercased() == "transfer-encoding" && val.lowercased().contains("chunked") {
                    isChunked = true
                }
            }
        }
        let rawBody = Data(raw[range.upperBound...])
        let body: Data
        if isChunked {
            guard let decoded = decodeChunkedBody(rawBody) else {
                throw WARPError.message("注册服务分块响应不完整或格式无效。")
            }
            body = decoded
        } else {
            body = rawBody
        }
        guard let http = HTTPURLResponse(url: url, statusCode: statusCode, httpVersion: "HTTP/1.1", headerFields: headers) else {
            throw WARPError.message("无法构造 HTTP 响应。")
        }
        return (body, http)
    }

    private static func decodeChunkedBody(_ data: Data) -> Data? {
        var out = Data()
        var idx = data.startIndex
        let crlf = Data("\r\n".utf8)
        while idx < data.endIndex {
            guard let lineEnd = data[idx...].range(of: crlf) else { return nil }
            let sizeHex = String(decoding: data[idx..<lineEnd.lowerBound], as: UTF8.self)
                .split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkLen = Int(sizeHex, radix: 16), chunkLen >= 0 else { return nil }
            idx = lineEnd.upperBound
            if chunkLen == 0 {
                if data.endIndex - idx >= 2, data[idx] == 0x0D, data[idx + 1] == 0x0A {
                    return out
                }
                if data[idx...].range(of: Data("\r\n\r\n".utf8)) != nil {
                    return out
                }
                return nil
            }
            let remaining = data.endIndex - idx
            guard chunkLen <= remaining else { return nil }
            out.append(data[idx..<(idx + chunkLen)])
            idx += chunkLen
            guard data.endIndex - idx >= 2, data[idx] == 0x0D, data[idx + 1] == 0x0A else { return nil }
            idx += 2
        }
        return nil
    }

    static func applyAsync(_ data: Data, to existing: WARPAccount, requireIdentity: Bool) async throws -> WARPAccount {
        let base = try apply(data, to: existing, requireIdentity: requireIdentity, allowBlockingDNS: false)
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return base
        }
        let object = root["result"] as? [String: Any] ?? root
        guard let config = object["config"] as? [String: Any],
              let peer = (config["peers"] as? [[String: Any]])?.first,
              let endpoint = peer["endpoint"] as? [String: Any] else {
            return base
        }
        var parsed: [WARPEndpoint] = []
        for key in ["v4", "v6"] {
            guard let address = endpoint[key] as? String else { continue }
            if let direct = WARPEndpoint.parse(address, kind: base.kind) {
                parsed.append(direct)
            } else if let resolved = await Self.resolveHostnameEndpointAsync(address, kind: base.kind) {
                parsed.append(resolved)
            }
        }
        var updated = base
        if !parsed.isEmpty { updated.endpoints = parsed }
        return updated
    }

    static func apply(_ data: Data, to existing: WARPAccount, requireIdentity: Bool) throws -> WARPAccount {
        try apply(data, to: existing, requireIdentity: requireIdentity, allowBlockingDNS: true)
    }

    private static func apply(_ data: Data, to existing: WARPAccount, requireIdentity: Bool, allowBlockingDNS: Bool) throws -> WARPAccount {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw WARPError.message("Cloudflare 注册响应无法解析。")
        }
        let object = root["result"] as? [String: Any] ?? root
        var account = existing
        if let id = object["id"] as? String, !id.isEmpty { account.id = id }
        if let token = object["token"] as? String, !token.isEmpty { account.token = token }
        if requireIdentity && (account.id.isEmpty || account.token.isEmpty) {
            throw WARPError.message("Cloudflare 未返回完整注册身份。")
        }
        let configObj = object["config"] as? [String: Any]
        if let clientID = (object["client_id"] as? String) ?? (configObj?["client_id"] as? String),
           let bytes = Data(base64Encoded: clientID), bytes.count == 3 {
            account.reserved = Array(bytes)
        }
        if let config = object["config"] as? [String: Any] {
            if let interface = config["interface"] as? [String: Any], let addresses = interface["addresses"] as? [String: Any] {
                if let v4 = addresses["v4"] as? String { account.ipv4 = v4.components(separatedBy: "/")[0] }
                if let v6 = addresses["v6"] as? String { account.ipv6 = v6.components(separatedBy: "/")[0] }
            }
            if let peer = (config["peers"] as? [[String: Any]])?.first {
                if let key = peer["public_key"] as? String, !key.isEmpty { account.peerPublicKey = key }
                if let endpoint = peer["endpoint"] as? [String: Any] {
                    let parsed = ["v4", "v6"].compactMap { key -> WARPEndpoint? in
                        guard let address = endpoint[key] as? String else { return nil }
                        if let direct = WARPEndpoint.parse(address, kind: account.kind) {
                            return direct
                        }
                        return allowBlockingDNS ? Self.resolveHostnameEndpoint(address, kind: account.kind) : nil
                    }
                    if !parsed.isEmpty { account.endpoints = parsed }
                }
            }
        }
        return account
    }

    private static func resolveHostnameEndpoint(_ address: String, kind: WARPProtocol) -> WARPEndpoint? {
        guard let parts = URLComponents(string: "udp://\(address)"),
              let rawHost = parts.host,
              let port = parts.port,
              (1...65535).contains(port) else {
            return nil
        }
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let resolvedIPs = TunnelNetworkSettings.resolveServerIPs(host, timeout: 2.5)
        for ip in resolvedIPs {
            let ep = WARPEndpoint(host: ip, port: port, kind: kind)
            if ep.isValid {
                return ep
            }
        }
        return nil
    }

    private static func resolveHostnameEndpointAsync(_ address: String, kind: WARPProtocol) async -> WARPEndpoint? {
        guard let parts = URLComponents(string: "udp://\(address)"),
              let rawHost = parts.host,
              let port = parts.port,
              (1...65535).contains(port) else {
            return nil
        }
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let resolvedIPs: [String] = await withCheckedContinuation { continuation in
            TunnelNetworkSettings.resolveServerIPsAsync(
                host,
                timeout: 2.5,
                callbackQueue: DispatchQueue.global(qos: .userInitiated)
            ) { ips in
                continuation.resume(returning: ips)
            }
        }
        for ip in resolvedIPs {
            let ep = WARPEndpoint(host: ip, port: port, kind: kind)
            if ep.isValid {
                return ep
            }
        }
        return nil
    }
}
