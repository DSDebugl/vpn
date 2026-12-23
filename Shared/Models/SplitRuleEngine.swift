import Foundation
import NetworkExtension

enum RuleAction: String, Codable, CaseIterable, Identifiable, Sendable {
    case proxy, direct, reject
    var id: String { rawValue }
    var label: String {
        switch self {
        case .proxy: return "代理"
        case .direct: return "直连"
        case .reject: return "拒绝"
        }
    }
}

enum RuleUpdateInterval: String, Codable, CaseIterable, Identifiable, Sendable {
    case hours12, daily, days3, weekly, manual, custom
    var id: String { rawValue }
    var label: String {
        switch self {
        case .hours12: return "每 12 小时"
        case .daily: return "每天"
        case .days3: return "每 3 天"
        case .weekly: return "每周"
        case .manual: return "仅手动"
        case .custom: return "自定义"
        }
    }

    func seconds(customHours: Int) -> TimeInterval? {
        switch self {
        case .hours12: return 12 * 3600
        case .daily: return 24 * 3600
        case .days3: return 72 * 3600
        case .weekly: return 168 * 3600
        case .manual: return nil
        case .custom: return TimeInterval(max(1, min(720, customHours))) * 3600
        }
    }

    func shortDescription(customHours: Int) -> LocalizedText {
        switch self {
        case .hours12: return "每 12 小时自动更新"
        case .daily: return "每天自动更新"
        case .days3: return "每 3 天自动更新"
        case .weekly: return "每周自动更新"
        case .manual: return "仅手动更新"
        case .custom: return "自定义 \(max(1, min(720, customHours))) 小时"
        }
    }
}

struct IPv4CIDR: Codable, Hashable, Sendable {
    let network: UInt32
    let prefix: UInt8

    enum CodingKeys: String, CodingKey {
        case network, prefix
    }

    init(network: UInt32, prefix: UInt8) {
        let p = min(prefix, 32)
        let mask: UInt32 = p == 0 ? 0 : (~UInt32(0) << (32 - UInt32(p)))
        self.network = network & mask
        self.prefix = p
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let rawNetwork = try c.decode(UInt32.self, forKey: .network)
        let rawPrefix = try c.decode(UInt8.self, forKey: .prefix)
        guard rawPrefix <= 32 else {
            throw DecodingError.dataCorruptedError(forKey: .prefix, in: c, debugDescription: "Invalid IPv4CIDR prefix: \(rawPrefix)")
        }
        self.init(network: rawNetwork, prefix: rawPrefix)
    }

    init?(cidrString: String) {
        let trimmed = cidrString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let ipPart = String(parts[0])
        let octets = ipPart.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in octets {
            guard let byte = UInt8(part) else { return nil }
            value = (value << 8) | UInt32(byte)
        }
        let prefix: UInt8
        if parts.count == 2 {
            guard let p = UInt8(parts[1]), p <= 32 else { return nil }
            prefix = p
        } else {
            prefix = 32
        }
        self.init(network: value, prefix: prefix)
    }

    var mask: UInt32 {
        prefix == 0 ? 0 : (~UInt32(0) << (32 - UInt32(prefix)))
    }

    var start: UInt32 { network }
    var end: UInt32 { network | ~mask }

    var addressString: String {
        "\((network >> 24) & 0xFF).\((network >> 16) & 0xFF).\((network >> 8) & 0xFF).\(network & 0xFF)"
    }

    var maskString: String {
        let m = mask
        return "\((m >> 24) & 0xFF).\((m >> 16) & 0xFF).\((m >> 8) & 0xFF).\(m & 0xFF)"
    }

    var neIPv4Route: NEIPv4Route {
        NEIPv4Route(destinationAddress: addressString, subnetMask: maskString)
    }

    @inline(__always)
    func contains(_ ip: UInt32) -> Bool {
        (ip & mask) == network
    }

    func overlaps(_ other: IPv4CIDR) -> Bool { start <= other.end && other.start <= end }

    /// Converts CIDRs into sorted, non-overlapping, coalesced closed intervals `[start, end]`.
    static func normalizedIntervals(from cidrs: [IPv4CIDR]) -> [(UInt32, UInt32)] {
        mergeIntervals(cidrs.map { ($0.start, $0.end) })
    }

    /// Merges overlapping or adjacent closed intervals `[start, end]`.
    static func mergeIntervals(_ raw: [(UInt32, UInt32)]) -> [(UInt32, UInt32)] {
        guard !raw.isEmpty else { return [] }
        // Subtraction output must be canonical before another priority layer consumes it.
        let sorted = raw.sorted { $0.0 < $1.0 || ($0.0 == $1.0 && $0.1 > $1.1) }
        var merged: [(UInt32, UInt32)] = []
        merged.reserveCapacity(sorted.count)
        for (s, e) in sorted {
            if let last = merged.last {
                if s <= last.1 || (last.1 < UInt32.max && s == last.1 + 1) {
                    if e > last.1 { merged[merged.count - 1].1 = e }
                    continue
                }
            }
            merged.append((s, e))
        }
        return merged
    }

    /// Subtracts sorted non-overlapping `removing` intervals from sorted non-overlapping `base` intervals.
    /// Guarantees higher-priority rule subscriptions override lower-priority ones cleanly.
    static func subtract(_ base: [(UInt32, UInt32)], removing: [(UInt32, UInt32)]) -> [(UInt32, UInt32)] {
        guard !base.isEmpty, !removing.isEmpty else { return base }
        var result: [(UInt32, UInt32)] = []
        result.reserveCapacity(base.count)
        var rIdx = 0
        for (bStart, bEnd) in base {
            var curStart = UInt64(bStart)
            let curEnd = UInt64(bEnd)
            while rIdx < removing.count && UInt64(removing[rIdx].1) < curStart {
                rIdx += 1
            }
            var k = rIdx
            while k < removing.count && curStart <= curEnd {
                let rStart = UInt64(removing[k].0)
                let rEnd = UInt64(removing[k].1)
                if rStart > curEnd { break }
                if rStart > curStart {
                    result.append((UInt32(curStart), UInt32(rStart - 1)))
                }
                if rEnd >= curEnd {
                    curStart = curEnd + 1
                    break
                }
                curStart = rEnd + 1
                k += 1
            }
            if curStart <= curEnd {
                result.append((UInt32(curStart), UInt32(curEnd)))
            }
        }
        return result
    }

    /// Route budgets belong at installation. Never widen across a gap or discard a rule.
    static func compact(_ cidrs: [IPv4CIDR], maxCount: Int) -> [IPv4CIDR] {
        compactIntervals(normalizedIntervals(from: cidrs), maxCount: maxCount)
    }

    static func compactIntervals(_ intervals: [(UInt32, UInt32)], maxCount: Int) -> [IPv4CIDR] {
        intervalsToCIDRs(mergeIntervals(intervals))
    }

    private static func intervalsToCIDRs(_ intervals: [(UInt32, UInt32)]) -> [IPv4CIDR] {
        var result: [IPv4CIDR] = []
        result.reserveCapacity(intervals.count * 2)
        for (start, end) in intervals {
            var cur = UInt64(start)
            let limit = UInt64(end)
            while cur <= limit {
                let trailingZeros = cur == 0 ? 32 : cur.trailingZeroBitCount
                var maxPrefix = 32 - min(32, trailingZeros)
                let remaining = limit - cur + 1
                while maxPrefix < 32 {
                    let blockSize = UInt64(1) << UInt64(32 - maxPrefix)
                    if blockSize <= remaining { break }
                    maxPrefix += 1
                }
                result.append(IPv4CIDR(network: UInt32(cur), prefix: UInt8(maxPrefix)))
                cur += UInt64(1) << UInt64(32 - maxPrefix)
            }
        }
        return result
    }
}

enum CustomRuleMatchType: String, Codable, CaseIterable, Identifiable, Sendable {
    case suffix, exact, keyword, ip
    var id: String { rawValue }
    var label: String {
        switch self {
        case .suffix: return "域名后缀"
        case .exact: return "精确域名"
        case .keyword: return "关键词"
        case .ip: return "IP / CIDR"
        }
    }
}

struct CustomSplitRuleEntry: Codable, Equatable, Hashable, Identifiable, Sendable {
    var id: UUID = UUID()
    var pattern: String
    var matchType: CustomRuleMatchType
    var action: RuleAction
}

enum CustomSplitRuleHelper {
    private static let multiPartSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.hk", "org.hk", "edu.hk", "gov.hk",
        "com.tw", "org.tw", "edu.tw", "gov.tw", "idv.tw",
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "com.sg", "org.sg", "edu.sg", "gov.sg",
        "co.kr", "or.kr", "go.kr", "ac.kr",
        "com.br", "com.mx", "com.in", "co.in", "co.nz", "co.za"
    ]

    static func detectIPv4(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(":") else { return false }
        return IPv4CIDR(cidrString: trimmed) != nil
    }

    static func isIPv6Literal(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.contains(":") && !trimmed.contains("://")
    }

    static func normalizePattern(_ raw: String, matchType: CustomRuleMatchType) throws -> String {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            throw WARPError.message("规则内容不能为空。")
        }
        switch matchType {
        case .ip:
            if text.contains(":") {
                guard let cidr6 = SplitIPv6CIDR(cidrString: text),
                      let addr = cidr6.destinationAddressString else {
                    throw WARPError.message("IPv6 / CIDR 格式无效：\(text)")
                }
                return cidr6.prefix == 128 ? addr : "\(addr)/\(cidr6.prefix)"
            }
            guard let cidr = IPv4CIDR(cidrString: text) else {
                throw WARPError.message("IP / CIDR 格式无效：\(text)")
            }
            return cidr.prefix == 32 ? cidr.addressString : "\(cidr.addressString)/\(cidr.prefix)"
        case .keyword:
            let kw = text.lowercased()
            guard !kw.contains(where: \.isWhitespace), kw.utf8.count <= 253 else {
                throw WARPError.message("关键词格式无效：\(text)")
            }
            return kw
        case .suffix, .exact:
            if let range = text.range(of: "://") {
                if let host = URLComponents(string: text)?.host, !host.isEmpty {
                    text = host
                } else {
                    text = String(text[range.upperBound...])
                }
            }
            let hostPart = text.firstIndex(of: "/").map { String(text[..<$0]) } ?? text
            if text.hasPrefix("[") || hostPart.filter({ $0 == ":" }).count >= 2 || SplitIPv6CIDR(cidrString: text) != nil {
                throw WARPError.message("检测到 IPv6 地址 \(text)，请将匹配方式切换为「IP / CIDR」。")
            }
            if let slash = text.firstIndex(of: "/") {
                text = String(text[..<slash])
            }
            if let colon = text.firstIndex(of: ":") {
                text = String(text[..<colon])
            }
            while text.hasPrefix("*.") { text.removeFirst(2) }
            while text.hasPrefix(".") { text.removeFirst() }
            while text.hasSuffix(".") { text.removeLast() }
            text = text.lowercased()
            guard !text.isEmpty, text.utf8.count <= 253, !text.contains(where: \.isWhitespace) else {
                throw WARPError.message("域名格式无效：\(raw)")
            }
            if IPv4CIDR(cidrString: text) != nil {
                throw WARPError.message("检测到 IP 地址 \(text)，请将匹配方式切换为「IP / CIDR」。")
            }
            let labels = text.split(separator: ".", omittingEmptySubsequences: false)
            let valid = labels.allSatisfy { label in
                !label.isEmpty && label.count <= 63 && label.first != "-" && label.last != "-"
                    && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
            }
            guard valid else {
                throw WARPError.message("域名格式无效：\(raw)")
            }
            return text
        }
    }

    /// Extracts eTLD+1 root domain for log quick-add (e.g. `api.openai.com` -> `openai.com`, `api.bbc.co.uk` -> `bbc.co.uk`).
    /// Returns `nil` if `host` is an IP, single-label name, or already the root domain itself.
    static func extractRootDomain(from rawHost: String) -> String? {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty, !host.contains(":"), IPv4CIDR(cidrString: host) == nil else { return nil }
        let parts = host.split(separator: ".").map(String.init)
        guard parts.count >= 3 else { return nil }
        let lastTwo = parts.suffix(2).joined(separator: ".")
        let root: String
        if multiPartSuffixes.contains(lastTwo) {
            guard parts.count >= 4 else { return nil }
            root = parts.suffix(3).joined(separator: ".")
        } else {
            root = lastTwo
        }
        return root == host ? nil : root
    }
}

struct RuleSubscription: Codable, Equatable, Identifiable, Sendable {
    var id: UUID
    var name: String
    var url: String
    var action: RuleAction
    var enabled: Bool
    var updateInterval: RuleUpdateInterval
    var customIntervalHours: Int
    var isBuiltIn: Bool
    var lastUpdatedAt: Date?
    var ipCount: Int
    var domainCount: Int
    var lastError: String?
    var isCustom: Bool
    var customEntries: [CustomSplitRuleEntry]
    var includeApplePushDirect: Bool? = nil
    /// 0 = 跟随当前主通道；1...65535 = 动态 OutboundRegistry 出站 ID
    var outboundID: UInt16 = 0
    /// Legacy compatibility bridge for views/tests still accessing `outboundSlot: UInt8`.
    var outboundSlot: UInt8 {
        get { UInt8(clamping: outboundID) }
        set { outboundID = UInt16(newValue) }
    }
    var fallbackPolicy: UInt8 = 0

    init(
        id: UUID,
        name: String,
        url: String,
        action: RuleAction,
        enabled: Bool,
        updateInterval: RuleUpdateInterval,
        customIntervalHours: Int,
        isBuiltIn: Bool,
        lastUpdatedAt: Date?,
        ipCount: Int,
        domainCount: Int,
        lastError: String?,
        isCustom: Bool = false,
        customEntries: [CustomSplitRuleEntry] = [],
        includeApplePushDirect: Bool? = nil,
        outboundID: UInt16? = nil,
        outboundSlot: UInt8 = 0,
        fallbackPolicy: UInt8 = 0
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.action = action
        self.enabled = enabled
        self.updateInterval = updateInterval
        self.customIntervalHours = customIntervalHours
        self.isBuiltIn = isBuiltIn
        self.lastUpdatedAt = lastUpdatedAt
        self.ipCount = ipCount
        self.domainCount = domainCount
        self.lastError = lastError
        self.isCustom = isCustom
        self.customEntries = customEntries
        self.includeApplePushDirect = includeApplePushDirect
        self.outboundID = outboundID ?? UInt16(outboundSlot)
        self.fallbackPolicy = fallbackPolicy
    }

    enum CodingKeys: String, CodingKey {
        case id, name, url, action, enabled, updateInterval, customIntervalHours, isBuiltIn, lastUpdatedAt, ipCount, domainCount, lastError, isCustom, customEntries, includeApplePushDirect, outboundID, outboundSlot, fallbackPolicy
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        url = try c.decode(String.self, forKey: .url)
        action = try c.decode(RuleAction.self, forKey: .action)
        enabled = try c.decode(Bool.self, forKey: .enabled)
        updateInterval = try c.decode(RuleUpdateInterval.self, forKey: .updateInterval)
        customIntervalHours = try c.decode(Int.self, forKey: .customIntervalHours)
        isBuiltIn = try c.decode(Bool.self, forKey: .isBuiltIn)
        lastUpdatedAt = try c.decodeIfPresent(Date.self, forKey: .lastUpdatedAt)
        ipCount = try c.decode(Int.self, forKey: .ipCount)
        domainCount = try c.decode(Int.self, forKey: .domainCount)
        lastError = try c.decodeIfPresent(String.self, forKey: .lastError)
        isCustom = try c.decodeIfPresent(Bool.self, forKey: .isCustom) ?? false
        customEntries = try c.decodeIfPresent([CustomSplitRuleEntry].self, forKey: .customEntries) ?? []
        includeApplePushDirect = try c.decodeIfPresent(Bool.self, forKey: .includeApplePushDirect)
        if let oid = try c.decodeIfPresent(UInt16.self, forKey: .outboundID) {
            outboundID = oid
        } else {
            outboundID = UInt16(try c.decodeIfPresent(UInt8.self, forKey: .outboundSlot) ?? 0)
        }
        fallbackPolicy = try c.decodeIfPresent(UInt8.self, forKey: .fallbackPolicy) ?? 0
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(name, forKey: .name)
        try c.encode(url, forKey: .url)
        try c.encode(action, forKey: .action)
        try c.encode(enabled, forKey: .enabled)
        try c.encode(updateInterval, forKey: .updateInterval)
        try c.encode(customIntervalHours, forKey: .customIntervalHours)
        try c.encode(isBuiltIn, forKey: .isBuiltIn)
        try c.encodeIfPresent(lastUpdatedAt, forKey: .lastUpdatedAt)
        try c.encode(ipCount, forKey: .ipCount)
        try c.encode(domainCount, forKey: .domainCount)
        try c.encodeIfPresent(lastError, forKey: .lastError)
        try c.encode(isCustom, forKey: .isCustom)
        try c.encode(customEntries, forKey: .customEntries)
        try c.encodeIfPresent(includeApplePushDirect, forKey: .includeApplePushDirect)
        try c.encode(outboundID, forKey: .outboundID)
        try c.encode(UInt8(clamping: outboundID), forKey: .outboundSlot)
        try c.encode(fallbackPolicy, forKey: .fallbackPolicy)
    }

    var effectiveIncludeApplePushDirect: Bool { includeApplePushDirect ?? false }

    var totalRuleCount: Int { isCustom ? customEntries.count : (ipCount + domainCount) }

    var hasMixedActions: Bool {
        guard isCustom else { return false }
        return Set(customEntries.map(\.action)).count > 1
    }

    var effectivePrimaryAction: RuleAction {
        guard isCustom, let first = customEntries.first else { return action }
        return first.action
    }

    var isDueForUpdate: Bool {
        guard !isCustom, enabled, let interval = updateInterval.seconds(customHours: customIntervalHours) else { return false }
        guard let lastUpdatedAt else { return true }
        return Date().timeIntervalSince(lastUpdatedAt) >= interval
    }

    static let logCustomGroupID       = UUID(uuidString: "C101A001-7B22-4B39-A9D0-112233445566")!

    static let presetAdBlockID        = UUID(uuidString: "B101A001-7B22-4B39-A9D0-112233445566")!
    static let presetAIRulesID        = UUID(uuidString: "B101A002-7B22-4B39-A9D0-112233445566")!
    static let presetWeChatID         = UUID(uuidString: "B101A003-7B22-4B39-A9D0-112233445566")!
    static let presetAppleID          = UUID(uuidString: "B101A004-7B22-4B39-A9D0-112233445566")!
    static let presetCNDirectDomainID = UUID(uuidString: "B101A005-7B22-4B39-A9D0-112233445566")!
    static let presetOverseasProxyID  = UUID(uuidString: "B101A006-7B22-4B39-A9D0-112233445566")!
    static let presetTelegramCIDRID   = UUID(uuidString: "B101A007-7B22-4B39-A9D0-112233445566")!
    static let builtInGeoIPCNID       = UUID(uuidString: "A54E2C11-7B22-4B39-A9D0-112233445566")!

    static let legacyGeoIPCNURL = "https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/CN-ip-cidr.txt"
    static let mirrorGeoIPCNURL = "https://cdn.jsdelivr.net/gh/Hackl0us/GeoIP2-CN@release/CN-ip-cidr.txt"

    static func defaultGeoIPCN() -> RuleSubscription {
        RuleSubscription(
            id: builtInGeoIPCNID,
            name: "GeoIP2-CN 中国直连",
            url: mirrorGeoIPCNURL,
            action: .direct,
            enabled: true,
            updateInterval: .days3,
            customIntervalHours: 72,
            isBuiltIn: true,
            lastUpdatedAt: nil,
            ipCount: 0,
            domainCount: 0,
            lastError: nil
        )
    }

    static func defaultAppleDirect() -> RuleSubscription {
        RuleSubscription(
            id: presetAppleID,
            name: "Apple 直连",
            url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt",
            action: .direct,
            enabled: true,
            updateInterval: .days3,
            customIntervalHours: 72,
            isBuiltIn: false,
            lastUpdatedAt: nil,
            ipCount: 0,
            domainCount: 0,
            lastError: nil
        )
    }

    static func defaultPresets() -> [RuleSubscription] {
        [
            RuleSubscription(
                id: presetAdBlockID,
                name: "广告过滤",
                url: "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash-Classical.yaml",
                action: .reject,
                enabled: true,
                updateInterval: .daily,
                customIntervalHours: 24,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            ),
            RuleSubscription(
                id: presetAIRulesID,
                name: "AI 规则",
                url: "https://ruleset-mirror.skk.moe/Clash/non_ip/ai.txt",
                action: .proxy,
                enabled: true,
                updateInterval: .weekly,
                customIntervalHours: 168,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            ),
            defaultAppleDirect(),
            RuleSubscription(
                id: presetOverseasProxyID,
                name: "海外代理",
                url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt",
                action: .proxy,
                enabled: true,
                updateInterval: .days3,
                customIntervalHours: 72,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            ),
            RuleSubscription(
                id: presetTelegramCIDRID,
                name: "Telegram IP",
                url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/telegramcidr.txt",
                action: .proxy,
                enabled: true,
                updateInterval: .weekly,
                customIntervalHours: 168,
                isBuiltIn: false,
                lastUpdatedAt: nil,
                ipCount: 0,
                domainCount: 0,
                lastError: nil
            )
        ]
    }
}

struct ParsedRuleSet: Codable, Sendable {
    let ipv4CIDRs: [IPv4CIDR]
    let ipv6CIDRs: [SplitIPv6CIDR]
    let exactDomains: [String]
    let domainSuffixes: [String]
    let domainKeywords: [String]

    enum CodingKeys: String, CodingKey {
        case ipv4CIDRs, ipv6CIDRs, exactDomains, domainSuffixes, domainKeywords
    }

    init(
        ipv4CIDRs: [IPv4CIDR],
        ipv6CIDRs: [SplitIPv6CIDR] = [],
        exactDomains: [String],
        domainSuffixes: [String],
        domainKeywords: [String]
    ) {
        self.ipv4CIDRs = ipv4CIDRs
        self.ipv6CIDRs = ipv6CIDRs
        self.exactDomains = exactDomains
        self.domainSuffixes = domainSuffixes
        self.domainKeywords = domainKeywords
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ipv4CIDRs = try c.decodeIfPresent([IPv4CIDR].self, forKey: .ipv4CIDRs) ?? []
        ipv6CIDRs = try c.decodeIfPresent([SplitIPv6CIDR].self, forKey: .ipv6CIDRs) ?? []
        exactDomains = try c.decodeIfPresent([String].self, forKey: .exactDomains) ?? []
        domainSuffixes = try c.decodeIfPresent([String].self, forKey: .domainSuffixes) ?? []
        domainKeywords = try c.decodeIfPresent([String].self, forKey: .domainKeywords) ?? []
    }

    var domainCount: Int { exactDomains.count + domainSuffixes.count + domainKeywords.count }
    var totalCount: Int { ipv4CIDRs.count + ipv6CIDRs.count + domainCount }
}

struct SplitRuleConfig: Codable, Equatable, Sendable {
    static let currentPresetSeedVersion = 9

    var subscriptions: [RuleSubscription]
    var finalAction: RuleAction
    var presetSeedVersion: Int?

    static func `default`() -> SplitRuleConfig {
        SplitRuleConfig(
            subscriptions: RuleSubscription.defaultPresets(),
            finalAction: .direct,
            presetSeedVersion: currentPresetSeedVersion
        )
    }

    var enabledGroupCount: Int { subscriptions.filter(\.enabled).count }
    var enabledRuleCount: Int {
        subscriptions.filter(\.enabled).reduce(0) { sum, sub in
            if sub.totalRuleCount > 0 { return sum + sub.totalRuleCount }
            return sum + (sub.isBuiltIn ? CNExcludedRoutes.cnCIDRs.count : 0)
        }
    }
}

struct CompiledPacketFilter: Codable, Sendable {
    /// Valid 64-char lowercase hex SHA-256 fallback digest (satisfies `RoutingManifest.isDigest`).
    static let defaultRevision = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    var revision: String
    let finalAction: RuleAction
    let directIPv4: [IPv4CIDR]
    let proxyIPv4: [IPv4CIDR]
    let rejectIPv4: [IPv4CIDR]
    let rejectExactDomains: [String]
    let rejectDomainSuffixes: [String]
    let rejectDomainKeywords: [String]
    var directRuleName: String? = nil
    var proxyRuleName: String? = nil
    var rejectRuleName: String? = nil
    var directDomainSuffixes: [String]? = nil

    var directExactDomains: [String]? = nil
    var directDomainKeywords: [String]? = nil
    var proxyExactDomains: [String]? = nil
    var proxyDomainSuffixes: [String]? = nil
    var proxyDomainKeywords: [String]? = nil
    var domainGroups: [SplitDomainGroup]? = nil
    var ipGroups: [SplitIPGroup]? = nil

    var effectiveIPGroups: [SplitIPGroup] {
        if let ipGroups {
            return ipGroups
        }
        return [
            SplitIPGroup(action: .direct, outboundID: 0, fallbackPolicy: 0, ipv4: directIPv4, ipv6: []),
            SplitIPGroup(action: .proxy, outboundID: 0, fallbackPolicy: 0, ipv4: proxyIPv4, ipv6: []),
            SplitIPGroup(action: .reject, outboundID: 0, fallbackPolicy: 0, ipv4: rejectIPv4, ipv6: [])
        ].filter { !$0.ipv4.isEmpty || !$0.ipv6.isEmpty }
    }

    var effectiveDomainGroups: [SplitDomainGroup] {
        domainGroups ?? [
            SplitDomainGroup(action: .reject, exact: rejectExactDomains, suffix: rejectDomainSuffixes, keyword: rejectDomainKeywords),
            SplitDomainGroup(action: .proxy, exact: proxyExactDomains ?? [], suffix: proxyDomainSuffixes ?? [], keyword: proxyDomainKeywords ?? []),
            SplitDomainGroup(action: .direct, exact: directExactDomains ?? [], suffix: directDomainSuffixes ?? [], keyword: directDomainKeywords ?? [])
        ].filter { !$0.exact.isEmpty || !$0.suffix.isEmpty || !$0.keyword.isEmpty }
    }

    static func make(finalAction: RuleAction, ips: [[IPv4CIDR]], groups: [SplitDomainGroup], names: [String?], revision: String) -> Self {
        let direct = groups.filter { $0.action == .direct }, proxy = groups.filter { $0.action == .proxy }, reject = groups.filter { $0.action == .reject }
        return Self(revision: revision, finalAction: finalAction, directIPv4: ips[0], proxyIPv4: ips[1], rejectIPv4: ips[2],
                    rejectExactDomains: reject.flatMap(\.exact), rejectDomainSuffixes: reject.flatMap(\.suffix), rejectDomainKeywords: reject.flatMap(\.keyword),
                    directRuleName: names[0], proxyRuleName: names[1], rejectRuleName: names[2], directDomainSuffixes: direct.flatMap(\.suffix),
                    directExactDomains: direct.flatMap(\.exact), directDomainKeywords: direct.flatMap(\.keyword), proxyExactDomains: proxy.flatMap(\.exact),
                    proxyDomainSuffixes: proxy.flatMap(\.suffix), proxyDomainKeywords: proxy.flatMap(\.keyword), domainGroups: groups)
    }

    static func globalPassThrough() -> CompiledPacketFilter {
        CompiledPacketFilter(
            revision: defaultRevision,
            finalAction: .proxy,
            directIPv4: [],
            proxyIPv4: [],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: []
        )
    }

}

struct SplitRuleLogEntry: Codable, Identifiable, Equatable, Sendable {
    let id: UInt64
    var timestamp: TimeInterval
    let proto: String
    let host: String
    let port: UInt16
    let resolvedIP: String
    let action: RuleAction
    let ruleDetail: String
    var rxBytes: UInt64
    var txBytes: UInt64
    let note: String

    var displayTarget: String {
        port > 0 ? "\(host):\(port)" : host
    }
}

struct SplitRuleLogSnapshot: Codable, Equatable, Sendable {
    let entries: [SplitRuleLogEntry]
    let proxyCount: Int
    let directCount: Int
    let rejectCount: Int
    let totalCount: Int

    static let empty = SplitRuleLogSnapshot(entries: [], proxyCount: 0, directCount: 0, rejectCount: 0, totalCount: 0)
}

/// Cross-process App Group backing store for split-routing logs & config-change detection.
/// Works reliably even in self-signed environments where `sendProviderMessage` IPC returns nil.
final class SplitRuleLogStore: @unchecked Sendable {
    static let shared = SplitRuleLogStore()
    private let lock = NSLock()
    private static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]

    private func directory() throws -> URL {
        let dir = try WARPConfiguration.container().appendingPathComponent("split-rules", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        return dir
    }

    private func flockURL() throws -> URL {
        try directory().appendingPathComponent(".split-logs.lock")
    }

    func saveSnapshot(_ snapshot: SplitRuleLogSnapshot) {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs.json"),
              let data = try? JSONEncoder().encode(snapshot) else { return }
        if let lurl = try? flockURL() {
            CrossProcessFileLock.withLock(at: lurl) {
                try? data.write(to: url, options: Self.writeOptions)
            }
        } else {
            try? data.write(to: url, options: Self.writeOptions)
        }
    }

    func loadSnapshot() -> SplitRuleLogSnapshot {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs.json"),
              let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(SplitRuleLogSnapshot.self, from: data) else {
            return .empty
        }
        return decoded
    }

    /// Writes a unique clear token and removes the persisted snapshot so PacketTunnel clears its ring buffer too.
    func markCleared() {
        lock.lock(); defer { lock.unlock() }
        guard let dir = try? directory() else { return }
        let token = Data(UUID().uuidString.utf8)
        func writeClear() {
            try? token.write(to: dir.appendingPathComponent("split-logs-clear.token"), options: Self.writeOptions)
            try? FileManager.default.removeItem(at: dir.appendingPathComponent("split-logs.json"))
        }
        if let lurl = try? flockURL() {
            CrossProcessFileLock.withLock(at: lurl) { writeClear() }
        } else {
            writeClear()
        }
    }

    func clearTokenModDate() -> Date? {
        guard let url = try? directory().appendingPathComponent("split-logs-clear.token"),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return attrs[.modificationDate] as? Date
    }

    func readClearToken() -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs-clear.token"),
              let data = try? Data(contentsOf: url) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    /// Called by SplitRuleLogView while visible so PacketTunnel flushes at 1.5s cadence (otherwise 15s).
    func touchViewerHeartbeat() {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs-active.ts") else { return }
        let payload = Data(String(Int(Date().timeIntervalSince1970)).utf8)
        try? payload.write(to: url, options: Self.writeOptions)
    }

    func isViewerActive(within seconds: TimeInterval = 6) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let url = try? directory().appendingPathComponent("split-logs-active.ts"),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let mod = attrs[.modificationDate] as? Date else { return false }
        return Date().timeIntervalSince(mod) <= seconds
    }

    func compiledModDate() -> Date? {
        guard let url = try? directory().appendingPathComponent(SplitRuleIndex.filename),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return attrs[.modificationDate] as? Date
    }

    func settingsModDate() -> Date? {
        guard let url = try? WARPConfiguration.container().appendingPathComponent("settings.json"),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else { return nil }
        return attrs[.modificationDate] as? Date
    }
}

final class SplitRuleStore: @unchecked Sendable {
    static let shared = SplitRuleStore()
    private let home: URL?
    init(home: URL? = nil) { self.home = home }
    func indexURL() throws -> URL {
        try (home ?? WARPConfiguration.container().appendingPathComponent("split-rules", isDirectory: true)).appendingPathComponent(SplitRuleIndex.filename)
    }
    func loadIndex(verifyDigest: Bool = true) throws -> SplitRuleIndex { try SplitRuleIndex(url: indexURL(), verifyDigest: verifyDigest) }
    func currentRevision() throws -> String { try SplitRuleIndex.currentRevision(at: indexURL()) }
    private let lock = NSLock()

    private func directory() throws -> URL {
        let dir = try indexURL().deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        return dir
    }

    func loadConfig() -> SplitRuleConfig {
        lock.lock(); defer { lock.unlock() }
        if let lurl = try? flockURL() {
            return CrossProcessFileLock.withLock(at: lurl) { loadConfigUnlocked() }
        }
        return loadConfigUnlocked()
    }

    private func loadConfigUnlocked() -> SplitRuleConfig {
        guard let dir = try? directory() else { return SplitRuleConfig.default() }
        let url = dir.appendingPathComponent("config.json")
        var config: SplitRuleConfig
        if FileManager.default.fileExists(atPath: url.path) {
            do {
                let data = try Data(contentsOf: url)
                config = try JSONDecoder().decode(SplitRuleConfig.self, from: data)
            } catch is DecodingError {
                let fresh = SplitRuleConfig.default()
                if Bundle.main.bundleURL.pathExtension != "appex" {
                    let backup = dir.appendingPathComponent("config.json.corrupt")
                    try? FileManager.default.removeItem(at: backup)
                    try? FileManager.default.moveItem(at: url, to: backup)
                    Diagnostics.record("split-rules config.json corrupt; backed up to config.json.corrupt", process: "app")
                    if let encoded = try? JSONEncoder().encode(fresh) {
                        try? encoded.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                    }
                }
                return fresh
            } catch {
                // Transient filesystem I/O error: do NOT overwrite or quarantine user's config.json.
                return SplitRuleConfig.default()
            }
        } else {
            let fresh = SplitRuleConfig.default()
            if Bundle.main.bundleURL.pathExtension != "appex",
               let encoded = try? JSONEncoder().encode(fresh) {
                try? encoded.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
            return fresh
        }

        // One-time gentle upgrade migration: seed missing built-in presets & switch legacy GeoIP2-CN URL to jsDelivr mirror
        // without deleting any user-added subscriptions. Never re-adds presets if the user deletes them later.
        let previousSeedVersion = config.presetSeedVersion ?? 0
        if previousSeedVersion < SplitRuleConfig.currentPresetSeedVersion {
            for i in config.subscriptions.indices {
                if config.subscriptions[i].id == RuleSubscription.builtInGeoIPCNID
                    && config.subscriptions[i].url == RuleSubscription.legacyGeoIPCNURL {
                    config.subscriptions[i].url = RuleSubscription.mirrorGeoIPCNURL
                }
            }
            if previousSeedVersion < 2 {
                let existingIDs = Set(config.subscriptions.map(\.id))
                let existingURLs = Set(config.subscriptions.map { $0.url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
                let missing = RuleSubscription.defaultPresets().filter { preset in
                    !existingIDs.contains(preset.id) && !existingURLs.contains(preset.url.lowercased())
                }
                if !missing.isEmpty {
                    if let geoIdx = config.subscriptions.firstIndex(where: { $0.id == RuleSubscription.builtInGeoIPCNID }) {
                        config.subscriptions.insert(contentsOf: missing, at: geoIdx)
                    } else {
                        config.subscriptions.append(contentsOf: missing)
                    }
                }
            }
            if previousSeedVersion < 4 {
                // v3.0.3 whitelist migration: switch default CN-heavy blacklist to direct-default + overseas proxy rules
                // while preserving any user-added custom subscriptions untouched.
                let legacyDirectPresetIDs: Set<UUID> = [
                    RuleSubscription.presetCNDirectDomainID,
                    RuleSubscription.presetAppleID,
                    RuleSubscription.presetWeChatID,
                    RuleSubscription.builtInGeoIPCNID
                ]
                config.subscriptions.removeAll { legacyDirectPresetIDs.contains($0.id) }
                let existingIDs = Set(config.subscriptions.map(\.id))
                let existingURLs = Set(config.subscriptions.map { $0.url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
                let missing = RuleSubscription.defaultPresets().filter { preset in
                    !existingIDs.contains(preset.id) && !existingURLs.contains(preset.url.lowercased())
                }
                if !missing.isEmpty {
                    config.subscriptions.append(contentsOf: missing)
                }
                if config.finalAction == .proxy {
                    config.finalAction = .direct
                }
            }
            if previousSeedVersion < 5 {
                // v3.0.4 rule-source refinement: upgrade built-in preset URLs to zero-regex / low-false-positive sources
                // only when they still match the previous built-in defaults (never overwriting user-edited URLs).
                let urlUpgrades: [UUID: (old: String, new: String)] = [
                    RuleSubscription.presetAdBlockID: (
                        "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash.yaml",
                        "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash-Classical.yaml"
                    ),
                    RuleSubscription.presetAIRulesID: (
                        "https://cdn.jsdelivr.net/gh/DustinWin/ruleset_geodata@clash-ruleset/ai.list",
                        "https://ruleset-mirror.skk.moe/Clash/non_ip/ai.txt"
                    ),
                    RuleSubscription.presetOverseasProxyID: (
                        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt",
                        "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/ProxyLite/ProxyLite.yaml"
                    )
                ]
                for i in config.subscriptions.indices {
                    if let pair = urlUpgrades[config.subscriptions[i].id],
                       config.subscriptions[i].url.trimmingCharacters(in: .whitespacesAndNewlines) == pair.old {
                        config.subscriptions[i].url = pair.new
                    }
                }
            }
            if previousSeedVersion < 6 {
                // v3.0.74 rule-source upgrade: switch built-in Overseas Proxy preset from ProxyLite (which excludes Google/YouTube)
                // to Loyalsoldier/clash-rules proxy.txt (pure domain-suffix, 0 keywords, daily updated), and clear lastUpdatedAt
                // so the new full list syncs immediately without overwriting any user-edited URL.
                let oldProxyLite = "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/ProxyLite/ProxyLite.yaml"
                let newLoyalsoldier = "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt"
                for i in config.subscriptions.indices {
                    if config.subscriptions[i].id == RuleSubscription.presetOverseasProxyID,
                       config.subscriptions[i].url.trimmingCharacters(in: .whitespacesAndNewlines) == oldProxyLite {
                        config.subscriptions[i].url = newLoyalsoldier
                        config.subscriptions[i].lastUpdatedAt = nil
                        config.subscriptions[i].lastError = nil
                    }
                }
            }
            if previousSeedVersion < 7 {
                // v3.0.78: keep all custom rules at the bottom of the rule list (right above FINAL fallback)
                // so AdBlock and built-in subscriptions run before custom rules by default.
                if let first = config.subscriptions.first, first.id == RuleSubscription.logCustomGroupID {
                    let moved = config.subscriptions.removeFirst()
                    config.subscriptions.append(moved)
                }
            }
            if previousSeedVersion < 8 {
                // v4.0.11: restore Apple 直连 above 海外代理 so Apple CDN/App Store/time/push domains
                // stay direct instead of hitting +.apple.com in Loyalsoldier proxy.txt.
                let applePreset = RuleSubscription.defaultAppleDirect()
                let alreadyHasApple = config.subscriptions.contains {
                    $0.id == RuleSubscription.presetAppleID ||
                    $0.url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == applePreset.url.lowercased()
                }
                if !alreadyHasApple {
                    if let overseasIdx = config.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetOverseasProxyID }) {
                        config.subscriptions.insert(applePreset, at: overseasIdx)
                    } else if let customIdx = config.subscriptions.firstIndex(where: { $0.id == RuleSubscription.logCustomGroupID }) {
                        config.subscriptions.insert(applePreset, at: customIdx)
                    } else {
                        config.subscriptions.append(applePreset)
                    }
                }
            }
            if previousSeedVersion < 9 {
                // v4.0.12: place logCustomGroupID right after AdBlock (above AI / Apple / Overseas Proxy)
                // so user overrides added from SplitRuleLogView take precedence over built-in subscriptions.
                if let customIdx = config.subscriptions.firstIndex(where: { $0.id == RuleSubscription.logCustomGroupID }) {
                    let moved = config.subscriptions.remove(at: customIdx)
                    if let adIdx = config.subscriptions.firstIndex(where: { $0.id == RuleSubscription.presetAdBlockID }) {
                        config.subscriptions.insert(moved, at: adIdx + 1)
                    } else {
                        config.subscriptions.insert(moved, at: 0)
                    }
                }
            }
            config.presetSeedVersion = SplitRuleConfig.currentPresetSeedVersion
            if Bundle.main.bundleURL.pathExtension != "appex",
               let encoded = try? JSONEncoder().encode(config) {
                try? encoded.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            }
        }
        return config
    }

    private func flockURL() throws -> URL {
        try directory().appendingPathComponent(".split-rules.lock")
    }

    func saveConfigChecked(_ config: SplitRuleConfig) throws {
        lock.lock(); defer { lock.unlock() }
        try CrossProcessFileLock.withRMWLockStrict(at: try flockURL()) {
            try JSONEncoder().encode(config).write(to: directory().appendingPathComponent("config.json"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
    private func parsedChecked(id: UUID) throws -> ParsedRuleSet? {
        let url = try directory().appendingPathComponent("sub-\(id.uuidString).json")
        do {
            let data = try Data(contentsOf: url, options: .alwaysMapped)
            guard data.count <= SplitRuleIndex.maxBytes else { throw SplitRuleIndex.Failure.budget }
            return try JSONDecoder().decode(ParsedRuleSet.self, from: data)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile { return nil }
    }
    func saveParsedChecked(_ parsed: ParsedRuleSet, id: UUID) throws {
        guard parsed.totalCount <= SplitRuleIndex.maxRules else { throw SplitRuleIndex.Failure.budget }
        let data = try JSONEncoder().encode(parsed)
        guard data.count <= SplitRuleIndex.maxBytes else { throw SplitRuleIndex.Failure.budget }
        lock.lock(); defer { lock.unlock() }
        try CrossProcessFileLock.withRMWLockStrict(at: try flockURL()) {
            try data.write(to: directory().appendingPathComponent("sub-\(id.uuidString).json"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }

    func removeParsed(id: UUID) {
        lock.lock(); defer { lock.unlock() }
        if let lockFile = try? flockURL() {
            CrossProcessFileLock.withLock(at: lockFile) {
                if let url = try? directory().appendingPathComponent("sub-\(id.uuidString).json") {
                    try? FileManager.default.removeItem(at: url)
                }
            }
        }
    }

    @discardableResult
    func compileAndPublish(config: SplitRuleConfig) throws -> CompiledPacketFilter {
        lock.lock(); defer { lock.unlock() }
        let enabled = config.subscriptions.filter(\.enabled)
        var intervals = Array(repeating: [(UInt32, UInt32)](), count: 3), claimed: [(UInt32, UInt32)] = []
        var groups: [SplitDomainGroup] = [], ipGroups: [SplitIPGroup] = [], names: [String?] = [nil, nil, nil], records = 0, keywords = 0, sourceBytes = 0
        for sub in enabled {
            if sub.isCustom {
                // Compile custom entries in strict user order:
                // - Adjacent domain entries with the same action are run-length grouped into one SplitDomainGroup
                // - IPv4 CIDR entries subtract against claimed intervals in exact entry order
                var runAction: RuleAction?
                var runExact: [String] = []
                var runSuffix: [String] = []
                var runKeyword: [String] = []

                func flushDomainRun() throws {
                    guard let action = runAction, !(runExact.isEmpty && runSuffix.isEmpty && runKeyword.isEmpty) else {
                        runAction = nil; runExact.removeAll(); runSuffix.removeAll(); runKeyword.removeAll()
                        return
                    }
                    groups.append(SplitDomainGroup(action: action, outboundID: action == .proxy ? sub.outboundID : 0, fallbackPolicy: sub.fallbackPolicy, exact: runExact, suffix: runSuffix, keyword: runKeyword))
                    guard groups.count <= SplitRuleIndex.maxGroups else { throw SplitRuleIndex.Failure.budget }
                    runAction = nil; runExact.removeAll(); runSuffix.removeAll(); runKeyword.removeAll()
                }

                var ipRunAction: RuleAction?
                var ipRunV4: [IPv4CIDR] = []
                var ipRunV6: [SplitIPv6CIDR] = []
                func flushIPRun() throws {
                    guard let action = ipRunAction, (!ipRunV4.isEmpty || !ipRunV6.isEmpty) else {
                        ipRunAction = nil; ipRunV4.removeAll(); ipRunV6.removeAll()
                        return
                    }
                    ipGroups.append(SplitIPGroup(
                        action: action,
                        outboundID: action == .proxy ? sub.outboundID : 0,
                        fallbackPolicy: sub.fallbackPolicy,
                        ipv4: ipRunV4,
                        ipv6: ipRunV6
                    ))
                    guard ipGroups.count <= SplitRuleIndex.maxGroups else { throw SplitRuleIndex.Failure.budget }
                    ipRunAction = nil; ipRunV4.removeAll(); ipRunV6.removeAll()
                }

                for entry in sub.customEntries {
                    let slot = entry.action == .direct ? 0 : entry.action == .proxy ? 1 : 2
                    if names[slot] == nil { names[slot] = sub.name }
                    switch entry.matchType {
                    case .ip:
                        if let currentIPAction = ipRunAction, currentIPAction != entry.action {
                            try flushIPRun()
                        }
                        if let cidr = IPv4CIDR(cidrString: entry.pattern), cidr.prefix <= 32 {
                            records += 1
                            guard records <= SplitRuleIndex.maxRules else { throw SplitRuleIndex.Failure.budget }
                            let effective = IPv4CIDR.subtract(IPv4CIDR.normalizedIntervals(from: [cidr]), removing: claimed)
                            intervals[slot].append(contentsOf: effective)
                            claimed = IPv4CIDR.mergeIntervals(claimed + effective)
                            let compacted = IPv4CIDR.compactIntervals(effective, maxCount: .max)
                            if !compacted.isEmpty {
                                ipRunAction = entry.action
                                ipRunV4.append(contentsOf: compacted)
                            }
                        } else if let cidr6 = SplitIPv6CIDR(cidrString: entry.pattern) {
                            records += 1
                            guard records <= SplitRuleIndex.maxRules else { throw SplitRuleIndex.Failure.budget }
                            ipRunAction = entry.action
                            ipRunV6.append(cidr6)
                        }
                    case .exact, .suffix, .keyword:
                        let normalized = entry.pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                        guard !normalized.isEmpty, normalized.utf8.count <= 253 else { continue }
                        if let current = runAction, current != entry.action {
                            try flushDomainRun()
                        }
                        runAction = entry.action
                        records += 1
                        sourceBytes += normalized.utf8.count + 4
                        switch entry.matchType {
                        case .exact: runExact.append(normalized)
                        case .suffix: runSuffix.append(normalized)
                        case .keyword:
                            runKeyword.append(normalized)
                            keywords += 1
                        case .ip: break
                        }
                        guard records <= SplitRuleIndex.maxRules, keywords <= SplitRuleIndex.maxKeywords, sourceBytes <= SplitRuleIndex.maxBytes else {
                            throw SplitRuleIndex.Failure.budget
                        }
                    }
                }
                try flushIPRun()
                try flushDomainRun()
                continue
            }

            let slot = sub.action == .direct ? 0 : sub.action == .proxy ? 1 : 2
            let parsed = try parsedChecked(id: sub.id)
            if parsed == nil, sub.totalRuleCount > 0 { throw SplitRuleIndex.Failure.invalid }
            let ips = parsed?.ipv4CIDRs ?? (sub.isBuiltIn ? CNExcludedRoutes.cnCIDRs.compactMap { IPv4CIDR(cidrString: "\($0.0)/\($0.1)") } : [])
            let ips6 = parsed?.ipv6CIDRs ?? []
            records += ips.count + ips6.count + (parsed?.domainCount ?? 0); keywords += parsed?.domainKeywords.count ?? 0
            guard records <= SplitRuleIndex.maxRules, keywords <= SplitRuleIndex.maxKeywords, ips.allSatisfy({ $0.prefix <= 32 }) else { throw SplitRuleIndex.Failure.budget }
            if let parsed {
                sourceBytes += parsed.exactDomains.reduce(0) { $0 + $1.utf8.count + 4 }
                    + parsed.domainSuffixes.reduce(0) { $0 + $1.utf8.count + 4 }
                    + parsed.domainKeywords.reduce(0) { $0 + $1.utf8.count + 4 }
                guard sourceBytes <= SplitRuleIndex.maxBytes else { throw SplitRuleIndex.Failure.budget }
            }
            let effective = IPv4CIDR.subtract(IPv4CIDR.normalizedIntervals(from: ips), removing: claimed)
            intervals[slot].append(contentsOf: effective)
            claimed = IPv4CIDR.mergeIntervals(claimed + effective)
            let compactedIPs = IPv4CIDR.compactIntervals(effective, maxCount: .max)
            if !compactedIPs.isEmpty || !ips6.isEmpty {
                ipGroups.append(SplitIPGroup(action: sub.action, outboundID: sub.action == .proxy ? sub.outboundID : 0, fallbackPolicy: sub.fallbackPolicy, ipv4: compactedIPs, ipv6: ips6))
                guard ipGroups.count <= SplitRuleIndex.maxGroups else { throw SplitRuleIndex.Failure.budget }
            }
            if names[slot] == nil { names[slot] = sub.name }
            var suffixList = (parsed?.domainSuffixes ?? []).filter { !$0.isEmpty && $0.utf8.count <= 253 }
            if sub.id == RuleSubscription.presetAppleID && sub.effectiveIncludeApplePushDirect {
                if !suffixList.contains("push.apple.com") {
                    records += 1
                    sourceBytes += "push.apple.com".utf8.count + 4
                    guard records <= SplitRuleIndex.maxRules, sourceBytes <= SplitRuleIndex.maxBytes else { throw SplitRuleIndex.Failure.budget }
                    suffixList.append("push.apple.com")
                }
            }
            let exactList = (parsed?.exactDomains ?? []).filter { !$0.isEmpty && $0.utf8.count <= 253 }
            let keywordList = (parsed?.domainKeywords ?? []).filter { !$0.isEmpty && $0.utf8.count <= 253 }
            if !exactList.isEmpty || !suffixList.isEmpty || !keywordList.isEmpty {
                groups.append(SplitDomainGroup(action: sub.action, outboundID: sub.action == .proxy ? sub.outboundID : 0, fallbackPolicy: sub.fallbackPolicy, exact: exactList, suffix: suffixList, keyword: keywordList))
                guard groups.count <= SplitRuleIndex.maxGroups else { throw SplitRuleIndex.Failure.budget }
            }
        }
        var compiled = CompiledPacketFilter.make(finalAction: config.finalAction, ips: intervals.map { IPv4CIDR.compactIntervals($0, maxCount: .max) }, groups: groups, names: names, revision: "")
        compiled.ipGroups = ipGroups
        let data = try SplitRuleIndex.encode(compiled)
        let validated = try SplitRuleIndex(data: data)

        compiled.revision = validated.revision
        let dir = try directory()
        try CrossProcessFileLock.withRMWLockStrict(at: try flockURL()) {
            try SplitRuleIndex.writeAtomically(data, to: dir.appendingPathComponent(SplitRuleIndex.filename))
            // Prune orphaned sub-<UUID>.json files that no longer belong to any subscription.
            let activeFilenames = Set(config.subscriptions.map { "sub-\($0.id.uuidString).json" })
            if let files = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
                for file in files {
                    let name = file.lastPathComponent
                    if name.hasPrefix("sub-"), name.hasSuffix(".json"), !activeFilenames.contains(name) {
                        try? FileManager.default.removeItem(at: file)
                    }
                }
            }
        }
        return compiled
    }

}
