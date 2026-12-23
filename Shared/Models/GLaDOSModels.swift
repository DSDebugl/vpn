import CryptoKit
import Foundation

enum GLaDOSSubscriptionFormat: String, Codable, CaseIterable, Sendable {
    case shadowrocket
    case singbox
    case mihomo

    var displayName: String {
        switch self {
        case .shadowrocket: return "Shadowrocket"
        case .singbox: return "Sing-box"
        case .mihomo: return "Mihomo (Clash)"
        }
    }
}

enum GLaDOSBypassDomains {
    /// GLaDOS subscription/DNS infrastructure domains that should bypass proxy or use direct DNS
    /// to prevent subscription update & DNS resolution loops.
    static let all: [String] = [
        ".dnsbot.net",
        ".gladns.com",
        ".gladns.net",
        ".glados-config.com",
        ".glados-config.net",
    ]
}

struct AnyTLSNode: Codable, Equatable, Identifiable, Sendable {
    let id: String
    var tag: String
    var server: String
    var port: Int
    var password: String
    var sni: String
    var alpn: [String]
    var insecure: Bool
    var udp: Bool
    var udpOverTcp: Bool
    var keepaliveCheckIntervalSeconds: Int
    var keepaliveTimeoutSeconds: Int
    var minIdleSession: Int
    var trafficMultiplier: Double
    var regionCode: String?
    var isFixedIP: Bool
    var sourceFormat: GLaDOSSubscriptionFormat

    init(
        id: String? = nil,
        tag: String,
        server: String,
        port: Int,
        password: String,
        sni: String? = nil,
        alpn: [String] = ["h2", "http/1.1"],
        insecure: Bool = false,
        udp: Bool = true,
        udpOverTcp: Bool = true,
        keepaliveCheckIntervalSeconds: Int = 30,
        keepaliveTimeoutSeconds: Int = 30,
        minIdleSession: Int = 0,
        trafficMultiplier: Double? = nil,
        regionCode: String? = nil,
        isFixedIP: Bool? = nil,
        sourceFormat: GLaDOSSubscriptionFormat = .singbox
    ) {
        let cleanServer = server.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        self.tag = tag
        self.server = cleanServer
        self.port = port
        self.password = password
        self.sni = sni.flatMap { $0.isEmpty ? nil : $0 } ?? cleanServer
        self.alpn = alpn.isEmpty ? ["h2", "http/1.1"] : alpn
        self.insecure = insecure
        self.udp = udp
        self.udpOverTcp = udpOverTcp
        self.keepaliveCheckIntervalSeconds = min(86_400, max(1, keepaliveCheckIntervalSeconds))
        self.keepaliveTimeoutSeconds = min(86_400, max(1, keepaliveTimeoutSeconds))
        self.minIdleSession = min(64, max(0, minIdleSession))
        let validMultiplier = trafficMultiplier.flatMap { ($0.isFinite && $0 >= 0) ? $0 : nil }
        self.trafficMultiplier = validMultiplier ?? Self.inferMultiplier(from: tag)
        self.regionCode = regionCode ?? Self.inferRegionCode(from: tag)
        self.isFixedIP = isFixedIP ?? Self.inferFixedIP(from: tag)
        self.sourceFormat = sourceFormat
        self.id = id ?? Self.stableID(tag: tag, server: cleanServer, port: port, sni: self.sni)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let id = try c.decodeIfPresent(String.self, forKey: .id)
        let tag = try c.decode(String.self, forKey: .tag)
        let server = try c.decode(String.self, forKey: .server)
        let port = try c.decode(Int.self, forKey: .port)
        let password = try c.decode(String.self, forKey: .password)
        let sni = try c.decodeIfPresent(String.self, forKey: .sni)
        let alpn = try c.decodeIfPresent([String].self, forKey: .alpn) ?? ["h2", "http/1.1"]
        let insecure = try c.decodeIfPresent(Bool.self, forKey: .insecure) ?? false
        let udp = try c.decodeIfPresent(Bool.self, forKey: .udp) ?? true
        let udpOverTcp = try c.decodeIfPresent(Bool.self, forKey: .udpOverTcp) ?? true
        let keepaliveCheckIntervalSeconds = try c.decodeIfPresent(Int.self, forKey: .keepaliveCheckIntervalSeconds) ?? 30
        let keepaliveTimeoutSeconds = try c.decodeIfPresent(Int.self, forKey: .keepaliveTimeoutSeconds) ?? 30
        let minIdleSession = try c.decodeIfPresent(Int.self, forKey: .minIdleSession) ?? 0
        let trafficMultiplier = try c.decodeIfPresent(Double.self, forKey: .trafficMultiplier)
        let regionCode = try c.decodeIfPresent(String.self, forKey: .regionCode)
        let isFixedIP = try c.decodeIfPresent(Bool.self, forKey: .isFixedIP)
        let sourceFormat = try c.decodeIfPresent(GLaDOSSubscriptionFormat.self, forKey: .sourceFormat) ?? .singbox
        self.init(
            id: id,
            tag: tag,
            server: server,
            port: port,
            password: password,
            sni: sni,
            alpn: alpn,
            insecure: insecure,
            udp: udp,
            udpOverTcp: udpOverTcp,
            keepaliveCheckIntervalSeconds: keepaliveCheckIntervalSeconds,
            keepaliveTimeoutSeconds: keepaliveTimeoutSeconds,
            minIdleSession: minIdleSession,
            trafficMultiplier: trafficMultiplier,
            regionCode: regionCode,
            isFixedIP: isFixedIP,
            sourceFormat: sourceFormat
        )
    }

    static func stableID(tag: String, server: String, port: Int, sni: String) -> String {
        let seed = "\(tag)|\(server)|\(port)|\(sni)"
        let digest = SHA256.hash(data: Data(seed.utf8))
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    static func inferMultiplier(from tag: String) -> Double {
        let upper = tag.uppercased()
        if upper.contains("-X5") || upper.contains(" X5") || upper.hasSuffix("X5") || upper.contains("X5-") {
            return 5.0
        }
        if upper.contains("-X2") || upper.contains(" X2") || upper.hasSuffix("X2") || upper.contains("X2-") {
            return 2.0
        }
        return 1.0
    }

    static func inferFixedIP(from tag: String) -> Bool {
        let lower = tag.lowercased()
        return lower.contains("fixed ip") || lower.contains("fixed-ip") || lower.contains("固定")
    }

    static func inferRegionCode(from tag: String) -> String? {
        let upper = tag.uppercased()
        let known = ["JP", "SG", "US", "TW", "HK", "KR", "DE", "UK", "GB", "FR", "CA", "AU", "NL"]
        let tokens = upper.split { !$0.isLetter }
        for token in tokens {
            let s = String(token)
            if known.contains(s) {
                return s == "GB" ? "UK" : s
            }
        }
        return nil
    }


    // MARK: - 分组与中文命名转换（依据 GLaDOS 节点命名规则）

    static let pendingGroupID = "pending"

    static func regionGroupID(for code: String) -> String {
        "region:\(code.uppercased() == "GB" ? "UK" : code.uppercased())"
    }

    static func regionDisplayName(for code: String) -> String {
        switch code.uppercased() {
        case "US": return "美国"
        case "JP": return "日本"
        case "SG": return "新加坡"
        case "TW": return "中国台湾"
        case "HK": return "中国香港"
        case "KR": return "韩国"
        case "UK", "GB": return "英国"
        case "DE": return "德国"
        case "FR": return "法国"
        case "CA": return "加拿大"
        case "AU": return "澳大利亚"
        case "NL": return "荷兰"
        default: return code.uppercased()
        }
    }

    static func regionSortOrder(for code: String) -> Int {
        switch code.uppercased() {
        case "US": return 10
        case "JP": return 20
        case "SG": return 30
        case "TW": return 40
        case "HK": return 50
        case "KR": return 60
        case "UK", "GB": return 70
        case "DE": return 80
        case "FR": return 90
        case "CA": return 100
        case "AU": return 110
        case "NL": return 120
        default: return 200
        }
    }

    var regionBadgeCode: String {
        let code = effectiveRegionCode?.uppercased() ?? ""
        if code == "UK" { return "GB" }
        return code.isEmpty ? "GL" : code
    }

    var effectiveRegionCode: String? {
        regionCode ?? Self.inferRegionCode(from: tag)
    }

    var defaultGroupID: String {
        if let code = effectiveRegionCode {
            return Self.regionGroupID(for: code)
        }
        return Self.pendingGroupID
    }

    /// 按 GLaDOS 节点命名规则转换为中文名称（保留序号与区分标识）
    var localizedDisplayName: String {
        let raw = tag.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return raw }

        let parts = raw.split(separator: "-").map { String($0) }
        guard !parts.isEmpty else { return raw }

        var regionPrefix: String?
        var bodyParts: [String] = []

        for (idx, part) in parts.enumerated() {
            let upper = part.uppercased()
            if idx == 0, let inferred = Self.inferRegionCode(from: upper), upper.count <= 3 {
                regionPrefix = Self.regionDisplayName(for: inferred)
                continue
            }
            if upper == "TLS" || upper == "ANYTLS" || upper == "X5" || upper == "X2" {
                continue
            }
            switch upper {
            case "EXPRESS":
                bodyParts.append("高速专线")
            case "BALANCER":
                bodyParts.append(regionPrefix != nil ? "区域均衡" : "流媒体均衡")
            case "FIXED":
                bodyParts.append("固定IP")
            case "DOWNLOAD":
                bodyParts.append("下载专线")
            case "FAST":
                bodyParts.append("极速")
            default:
                bodyParts.append(part)
            }
        }

        let body: String
        if bodyParts.isEmpty {
            body = regionPrefix != nil ? "标准线路" : raw
        } else {
            // 将相邻纯文本与编号自然拼接，例如 ["高速专线", "2"] -> "高速专线 2"，["极速", "B2", "1"] -> "极速-B2-1"
            var combined = ""
            for (i, token) in bodyParts.enumerated() {
                if i == 0 {
                    combined = token
                } else if token.allSatisfy(\.isNumber) && bodyParts[i - 1].contains(where: { $0 >= "\u{4e00}" && $0 <= "\u{9fff}" }) {
                    combined += " " + token
                } else {
                    combined += "-" + token
                }
            }
            body = combined
        }

        if let regionPrefix {
            return "\(regionPrefix) · \(body)"
        }
        return body
    }

    /// Exports a standard `anytls://` URI suitable for clipboard sharing or re-import.
    var shareURI: String {
        let rfc3986Unreserved = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        let userPart = password.addingPercentEncoding(withAllowedCharacters: rfc3986Unreserved) ?? password
        let cleanHost = server.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let hostPart = cleanHost.contains(":") ? "[\(cleanHost)]" : cleanHost
        var queryItems: [String] = []
        if !sni.isEmpty, sni != cleanHost {
            let encoded = sni.addingPercentEncoding(withAllowedCharacters: rfc3986Unreserved) ?? sni
            queryItems.append("sni=\(encoded)")
        }
        if insecure {
            queryItems.append("insecure=1")
        }
        if !alpn.isEmpty, alpn != ["h2", "http/1.1"] {
            let joined = alpn.joined(separator: ",")
            let encoded = joined.addingPercentEncoding(withAllowedCharacters: rfc3986Unreserved) ?? joined
            queryItems.append("alpn=\(encoded)")
        }
        let querySuffix = queryItems.isEmpty ? "" : "?\(queryItems.joined(separator: "&"))"
        let encodedTag = tag.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? tag
        let fragmentSuffix = encodedTag.isEmpty ? "" : "#\(encodedTag)"
        return "anytls://\(userPart)@\(hostPart):\(port)\(querySuffix)\(fragmentSuffix)"
    }

    func redactedForDisk() -> AnyTLSNode {
        var copy = self
        copy.password = ""
        return copy
    }
}

struct GLaDOSProxyGroup: Codable, Equatable, Identifiable, Sendable {
    enum GroupType: String, Codable, Sendable {
        case select
        case urlTest = "url-test"
        case loadBalance = "load-balance"
        case fallback

        init(raw: String) {
            switch raw.lowercased() {
            case "select", "selector":
                self = .select
            case "url-test", "urltest":
                self = .urlTest
            case "load-balance", "loadbalance":
                self = .loadBalance
            case "fallback":
                self = .fallback
            default:
                self = .select
            }
        }
    }

    var id: String { name }
    var name: String
    var type: GroupType
    var proxies: [String]
    var defaultProxy: String?
    var testURL: String?
    var intervalSeconds: Int?
    var toleranceMs: Int?
}

struct GLaDOSSubscriptionBundle: Codable, Equatable, Identifiable, Sendable {
    let id: String
    var name: String
    var format: GLaDOSSubscriptionFormat
    var nodes: [AnyTLSNode]
    var groups: [GLaDOSProxyGroup]
    var bypassDomains: [String]
    var updatedAt: Date
    var uploadBytes: Int64?
    var downloadBytes: Int64?
    var totalBytes: Int64?
    var expireTimestamp: TimeInterval?

    var usedBytes: Int64? {
        guard uploadBytes != nil || downloadBytes != nil else { return nil }
        let up = max(0, uploadBytes ?? 0)
        let down = max(0, downloadBytes ?? 0)
        let (sum, overflow) = up.addingReportingOverflow(down)
        return overflow ? Int64.max : sum
    }

    var remainingBytes: Int64? {
        guard let total = totalBytes, let used = usedBytes else { return nil }
        let safeTotal = max(0, total)
        let (diff, overflow) = safeTotal.subtractingReportingOverflow(used)
        return (overflow || diff < 0) ? 0 : diff
    }
}

struct RustOutboundSlotConfig: Codable, Equatable, Sendable {
    var slot: UInt16
    var id: String
    var label: String
    var kind: String // "anytls"
    var server: String
    var port: UInt16
    var password: String
    var sni: String
    var alpn: [String]
    var insecure: Bool
    var udp: Bool
    var idleCheckSecs: UInt64
    var idleTimeoutSecs: UInt64
    var minIdleSession: UInt32
    var resolvedIPs: [String] = []

    enum CodingKeys: String, CodingKey {
        case slot, id, label, kind, server, port, password, sni, alpn, insecure, udp
        case idleCheckSecs = "idle_check_secs"
        case idleTimeoutSecs = "idle_timeout_secs"
        case minIdleSession = "min_idle_session"
        case resolvedIPs = "resolved_ips"
    }
}

extension AnyTLSNode {
    static let manualScopeID = "__manual__"

    static func scopedRegionGroupID(scopeID: String, regionCode: String) -> String {
        "sub:\(scopeID):region:\(regionCode)"
    }

    static func scopedPendingGroupID(scopeID: String) -> String {
        "sub:\(scopeID):pending"
    }
}

struct AnyTLSNodeGroup: Codable, Equatable, Identifiable, Sendable {
    let id: String
    var name: String
    var isSystem: Bool
    var regionCode: String?
    var sortOrder: Int
    var subscriptionID: String? = nil

    var isPendingGroup: Bool {
        id == AnyTLSNode.pendingGroupID || id.hasSuffix(":pending")
    }

    static func pendingGroup(scopeID: String? = nil) -> AnyTLSNodeGroup {
        AnyTLSNodeGroup(
            id: scopeID.map { AnyTLSNode.scopedPendingGroupID(scopeID: $0) } ?? AnyTLSNode.pendingGroupID,
            name: "待定分组",
            isSystem: true,
            regionCode: nil,
            sortOrder: 9000,
            subscriptionID: scopeID
        )
    }

    static var pendingGroup: AnyTLSNodeGroup {
        pendingGroup(scopeID: nil)
    }
}

enum AnyTLSSelectionMode: Codable, Equatable, Sendable {
    case groupAutoFastest(groupID: String)
    case pinnedNode(nodeID: String)
}

enum AnyTLSRuleTarget: Codable, Equatable, Hashable, Sendable, Identifiable {
    case group(id: String)
    case node(id: String)

    var id: String {
        switch self {
        case .group(let id): return "group:\(id)"
        case .node(let id): return "node:\(id)"
        }
    }
}

/// Unified readiness state for AnyTLS mode across home, sheets, and ViewModel guards.
enum AnyTLSReadinessState: Equatable, Sendable {
    /// No subscriptions and no manual nodes have been imported.
    case empty
    /// At least one remote subscription URL exists, but 0 visible/usable nodes are currently available.
    case remoteEmpty
    /// Only local/text subscriptions exist with 0 visible/usable nodes (cannot remote-refresh).
    case localEmpty
    /// At least one usable node exists, but no remote subscription URL is available (manual / local text only).
    case localOnlyReady(nodeCount: Int)
    /// At least one usable node and at least one remote subscription URL exist.
    case remoteReady(nodeCount: Int)

    static func evaluate(
        usableNodeCount: Int,
        subscriptionCount: Int,
        manualNodeCount: Int,
        hasRemoteSubscriptionURL: Bool
    ) -> AnyTLSReadinessState {
        if usableNodeCount > 0 {
            return hasRemoteSubscriptionURL
                ? .remoteReady(nodeCount: usableNodeCount)
                : .localOnlyReady(nodeCount: usableNodeCount)
        }
        if hasRemoteSubscriptionURL {
            return .remoteEmpty
        }
        if subscriptionCount > 0 || manualNodeCount > 0 {
            return .localEmpty
        }
        return .empty
    }

    var hasUsableNodes: Bool {
        switch self {
        case .localOnlyReady, .remoteReady: return true
        case .empty, .remoteEmpty, .localEmpty: return false
        }
    }

    var canConnect: Bool { hasUsableNodes }

    var canRefreshRemote: Bool {
        switch self {
        case .remoteEmpty, .remoteReady: return true
        case .empty, .localEmpty, .localOnlyReady: return false
        }
    }

    var canTriggerHomeRefresh: Bool {
        switch self {
        case .remoteEmpty, .remoteReady, .localOnlyReady: return true
        case .empty, .localEmpty: return false
        }
    }

    var canMeasure: Bool { hasUsableNodes }

    var usableNodeCount: Int {
        switch self {
        case .localOnlyReady(let n), .remoteReady(let n): return n
        case .empty, .remoteEmpty, .localEmpty: return 0
        }
    }
}
