import CryptoKit
import Foundation

struct UserSettings: Codable, Equatable, Sendable {
    enum AccountMode: String, Codable, CaseIterable, Identifiable, Sendable {
        case auto, personal
        var id: String { rawValue }
        var label: String {
            switch self {
            case .auto: return "自动获取"
            case .personal: return "我的账号"
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .auto
        }
    }
    enum Theme: String, Codable, CaseIterable, Identifiable, Sendable {
        case system, light, dark
        var id: String { rawValue }
        var label: String { switch self { case .system: return "跟随系统"; case .light: return "浅色"; case .dark: return "深色" } }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .system
        }
    }
    enum PrivacyProtectionMode: String, Codable, CaseIterable, Identifiable, Sendable {
        case off, standard, strict
        var id: String { rawValue }
        var label: String {
            switch self {
            case .off: return "关闭"
            case .standard: return "标准"
            case .strict: return "强力"
            }
        }
        var homeShortCaption: String {
            switch self {
            case .off: return "普通连接 · 追求极致兼容"
            case .standard: return "日常推荐 · 安全流畅兼顾"
            case .strict: return "高度防护 · 严密保护隐私"
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .standard
        }
    }
    enum ProtocolPreference: String, Codable, CaseIterable, Identifiable, Sendable {
        case auto, awg, wg, glados
        var id: String { rawValue }
        var label: String {
            switch self {
            case .auto: return "自动推荐"
            case .awg: return "AmneziaWG"
            case .wg: return "WireGuard"
            case .glados: return "AnyTLS"
            }
        }
        var concreteProtocol: WARPProtocol? {
            switch self {
            case .auto, .glados: return nil
            case .awg: return .awg
            case .wg: return .wg
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .auto
        }
    }
    struct NotificationSettings: Codable, Equatable, Sendable {
        var isEnabled: Bool = false
        var periodicReportEnabled: Bool = true
        var periodicIntervalMinutes: Int = 30
        var trafficMilestoneEnabled: Bool = true
        var trafficMilestoneMB: Int = 500
        var replacePreviousReport: Bool = true
        var importantAlertsEnabled: Bool = true
        var quietHoursEnabled: Bool = false
        var quietStartHour: Int = 23
        var quietEndHour: Int = 7
        var soundEnabled: Bool = true

        init() {}

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            isEnabled = try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? false
            periodicReportEnabled = try c.decodeIfPresent(Bool.self, forKey: .periodicReportEnabled) ?? true
            periodicIntervalMinutes = min(max(try c.decodeIfPresent(Int.self, forKey: .periodicIntervalMinutes) ?? 30, 5), 1_440)
            trafficMilestoneEnabled = try c.decodeIfPresent(Bool.self, forKey: .trafficMilestoneEnabled) ?? true
            trafficMilestoneMB = min(max(try c.decodeIfPresent(Int.self, forKey: .trafficMilestoneMB) ?? 500, 10), 100_000)
            replacePreviousReport = try c.decodeIfPresent(Bool.self, forKey: .replacePreviousReport) ?? true
            importantAlertsEnabled = try c.decodeIfPresent(Bool.self, forKey: .importantAlertsEnabled) ?? true
            quietHoursEnabled = try c.decodeIfPresent(Bool.self, forKey: .quietHoursEnabled) ?? false
            quietStartHour = min(max(try c.decodeIfPresent(Int.self, forKey: .quietStartHour) ?? 23, 0), 23)
            quietEndHour = min(max(try c.decodeIfPresent(Int.self, forKey: .quietEndHour) ?? 7, 0), 23)
            soundEnabled = try c.decodeIfPresent(Bool.self, forKey: .soundEnabled) ?? true
        }
    }

    enum TrafficDisplayPeriod: String, Codable, CaseIterable, Identifiable, Sendable {
        case today, week7, month, total
        var id: String { rawValue }
        var label: String {
            switch self {
            case .today: return "今日"
            case .week7: return "近 7 天"
            case .month: return "本月"
            case .total: return "累计"
            }
        }
        var heroTitle: String {
            switch self {
            case .today: return "今日总流量"
            case .week7: return "近 7 天总流量"
            case .month: return "本月总流量"
            case .total: return "累计总流量"
            }
        }
        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .month
        }
    }
    enum Strength: String, Codable, CaseIterable, Identifiable, Sendable {
        case low, medium, high
        var id: String { rawValue }
        var label: String { switch self { case .low: return "低"; case .medium: return "中"; case .high: return "高" } }
        var candidates: Int { switch self { case .low: return 48; case .medium: return 112; case .high: return 224 } }
        var workers: Int { switch self { case .low: return 6; case .medium: return 8; case .high: return 10 } }
        var desiredResults: Int { switch self { case .low: return 3; case .medium: return 6; case .high: return 10 } }
        var budgetSeconds: Int { switch self { case .low: return 30; case .medium: return 65; case .high: return 130 } }
        var historyHints: Int { switch self { case .low: return 1; case .medium: return 2; case .high: return 4 } }
        var cacheSize: Int { switch self { case .low: return 3; case .medium: return 6; case .high: return 10 } }
        var minimumRounds: Int { switch self { case .low: return 2; case .medium: return 2; case .high: return 3 } }

        // Only used to validate records persisted by older app versions.
        var rounds: Int { switch self { case .low: return 5; case .medium: return 8; case .high: return 12 } }
        var requiredSuccesses: Int { switch self { case .low: return 4; case .medium: return 7; case .high: return 11 } }
        var downloadRounds: Int { switch self { case .low: return 2; case .medium: return 3; case .high: return 4 } }
        var jitterFactor: Double { switch self { case .low: return 0.75; case .medium: return 0.6; case .high: return 0.5 } }
        var speedConsistency: Double { switch self { case .low: return 0.4; case .medium: return 0.55; case .high: return 0.7 } }
        var maximumRounds: Int { minimumRounds + 2 }
    }
    static let defaultCacheDays = 7
    static let validCacheDays = 1...36_500
    static let secondsPerDay: TimeInterval = 86_400
    static let defaultProxyDoHURL = "https://dns.quad9.net/dns-query"
    static let defaultProxyDoHBootstrapIPs = ["9.9.9.9", "149.112.112.112"]

    var protocolPreference: ProtocolPreference = .auto
    var tunnelProtocol: WARPProtocol = .awg
    var autoFailover = true
    var onDemandEnabled = false
    var routing = RoutingPreferences()
    var theme: Theme = .system
    var language: AppLanguage = AppLanguage.system.resolved
    var addressFamily: IPAddressFamily = .ipv4
    var mtu = 0
    struct CustomDNSEntry: Codable, Equatable, Identifiable, Sendable {
        var id: UUID = UUID()
        var name: String
        var addresses: [String]

        var joinedValue: String {
            addresses.joined(separator: "\n")
        }
    }

    var customDNS = ""
    var customDNSEntries: [CustomDNSEntry] = []
    /// Optional user-specified split-mode direct DNS IPv4 list (comma/whitespace separated, 1-4 IPs).
    /// Empty string uses the built-in low-latency direct DNS pool.
    var customDirectDNS: String = ""
    /// Automatic DoH-443 escape when port 53 (UDP+TCP) is blocked or repeatedly times out on the physical network.
    var directDNSPort53Escape: Bool = true
    var selectedDNSID: String = "quad9"
    var privacyMode: PrivacyProtectionMode = .standard
    var accountMode: AccountMode = .auto
    var doNotSetDNS = false
    var strength: Strength = .medium
    var autoConnectAfterOptimization = false
    var cacheDays = Self.defaultCacheDays
    var cacheNeverExpires = false
    var probeTimeout = 5
    var trafficStatsEnabled = true
    var trafficDisplayPeriod: TrafficDisplayPeriod = .month
    var trafficBillingDay = 1
    var trafficSplitNetworkType = true
    var notificationSettings = NotificationSettings()
    enum AnyTLSQUICPolicy: String, Codable, CaseIterable, Identifiable, Equatable, Sendable {
        case fastFallbackTCP = "fast_fallback_tcp"
        case udpOverTCP = "udp_over_tcp"
        case drop = "drop"

        var id: String { rawValue }

        var shortLabel: String {
            switch self {
            case .fastFallbackTCP: return "智能推荐"
            case .udpOverTCP: return "完整 UDP"
            case .drop: return "仅 TCP"
            }
        }

        var detailDescription: String {
            switch self {
            case .fastFallbackTCP:
                return "默认推荐：自动让油管、Safari 改走更稳的常规通道，减少视频卡顿断流，同时保留语音和游戏转发。"
            case .udpOverTCP:
                return "全部 UDP 流量（含视频加速、语音通话、联机游戏）都经由节点转发；若节点不支持会自动降级兼容。"
            case .drop:
                return "关闭所有 UDP 转发，只保留普通网页与常规视频连接，适合极弱网环境或不支持 UDP 的节点。"
            }
        }

        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .fastFallbackTCP
        }
    }

    enum AWGI1Preset: String, Codable, CaseIterable, Identifiable, Sendable {
        case dns
        case quic
        case stun
        case random

        var id: String { rawValue }

        var shortLabel: String {
            switch self {
            case .dns: return "DNS（默认）"
            case .quic: return "QUIC"
            case .stun: return "STUN"
            case .random: return "随机"
            }
        }

        /// Canonical DNS response suffix (`icloud.com`) shared with Rust `v4_engine.rs`.
        static let dnsI1Suffix: [UInt8] = [
            0x85, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x06, 0x69, 0x63, 0x6c, 0x6f, 0x75,
            0x64, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01,
            0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x10, 0x5a, 0x00, 0x04, 0x4d, 0x58,
            0x37, 0x37
        ]

        /// Builds a single decoy I1 preamble packet sent before WireGuard handshake initiation.
        func makeI1Packet() -> [UInt8] {
            switch self {
            case .dns:
                var pkt = [UInt8]()
                pkt.reserveCapacity(2 + Self.dnsI1Suffix.count)
                pkt.append(UInt8.random(in: 0...255))
                pkt.append(UInt8.random(in: 0...255))
                pkt.append(contentsOf: Self.dnsI1Suffix)
                return pkt
            case .quic:
                // RFC 9000 QUIC v1 Initial-like long header (0xc3 + version 0x00000001 + 8B DCID + 8B SCID + random payload)
                let totalLen = Int.random(in: 48...64)
                var pkt = [UInt8](repeating: 0, count: totalLen)
                pkt[0] = 0xc3
                pkt[1] = 0x00; pkt[2] = 0x00; pkt[3] = 0x00; pkt[4] = 0x01
                pkt[5] = 0x08
                for i in 6..<14 { pkt[i] = UInt8.random(in: 0...255) }
                pkt[14] = 0x08
                for i in 15..<totalLen { pkt[i] = UInt8.random(in: 0...255) }
                return pkt
            case .stun:
                // RFC 5389 STUN Binding Request (0x0001, len=0x0000, magic cookie 0x2112A442, 12B transaction ID)
                var pkt = [UInt8](repeating: 0, count: 20)
                pkt[0] = 0x00; pkt[1] = 0x01
                pkt[2] = 0x00; pkt[3] = 0x00
                pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xa4; pkt[7] = 0x42
                for i in 8..<20 { pkt[i] = UInt8.random(in: 0...255) }
                return pkt
            case .random:
                let totalLen = Int.random(in: 36...64)
                return (0..<totalLen).map { _ in UInt8.random(in: 0...255) }
            }
        }

        /// AmneziaWG CPS `i1` string representation for exported configs.
        var cpsString: String {
            switch self {
            case .dns:
                return "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>"
            case .quic:
                return "<b 0xc30000000108><r 8><b 0x08><r 36>"
            case .stun:
                return "<b 0x000100002112a442><r 12>"
            case .random:
                return "<r 48>"
            }
        }

        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .dns
        }
    }

    enum PoPPreference: String, Codable, CaseIterable, Identifiable, Sendable {
        case asia
        case northAmerica
        case europe
        case latencyOnly

        var id: String { rawValue }

        var shortLabel: String {
            switch self {
            case .asia: return "亚太优先"
            case .northAmerica: return "北美优先"
            case .europe: return "欧洲优先"
            case .latencyOnly: return "纯延迟"
            }
        }

        init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Self(rawValue: raw) ?? .asia
        }
    }

    struct PoPItem: Identifiable, Hashable, Sendable {
        let code: String
        let cityName: String
        var id: String { code }
    }

    struct PoPGroup: Identifiable, Sendable {
        let id: String
        let title: String
        let items: [PoPItem]
    }

    enum PoPCatalog {
        static let groups: [PoPGroup] = [
            PoPGroup(id: "asia", title: "亚太地区", items: [
                PoPItem(code: "HKG", cityName: "香港"),
                PoPItem(code: "SIN", cityName: "新加坡"),
                PoPItem(code: "NRT", cityName: "东京"),
                PoPItem(code: "KIX", cityName: "大阪"),
                PoPItem(code: "TPE", cityName: "台北"),
                PoPItem(code: "ICN", cityName: "首尔"),
            ]),
            PoPGroup(id: "na", title: "北美地区", items: [
                PoPItem(code: "LAX", cityName: "洛杉矶"),
                PoPItem(code: "SJC", cityName: "圣何塞"),
                PoPItem(code: "SEA", cityName: "西雅图"),
                PoPItem(code: "DFW", cityName: "达拉斯"),
                PoPItem(code: "ORD", cityName: "芝加哥"),
                PoPItem(code: "IAD", cityName: "华盛顿"),
            ]),
            PoPGroup(id: "eu", title: "欧洲地区", items: [
                PoPItem(code: "FRA", cityName: "法兰克福"),
                PoPItem(code: "AMS", cityName: "阿姆斯特丹"),
                PoPItem(code: "LHR", cityName: "伦敦"),
                PoPItem(code: "CDG", cityName: "巴黎"),
                PoPItem(code: "MAD", cityName: "马德里"),
                PoPItem(code: "WAW", cityName: "华沙"),
                PoPItem(code: "ARN", cityName: "斯德哥尔摩"),
                PoPItem(code: "ZRH", cityName: "苏黎世"),
            ]),
            PoPGroup(id: "other", title: "其它地区", items: [
                PoPItem(code: "DME", cityName: "莫斯科"),
                PoPItem(code: "BOM", cityName: "孟买"),
                PoPItem(code: "DXB", cityName: "迪拜"),
                PoPItem(code: "SYD", cityName: "悉尼"),
            ]),
        ]

        static let knownCodes: Set<String> = Set(groups.flatMap { $0.items.map(\.code) })
        static let europeCodes: [String] = ["FRA", "AMS", "LHR", "CDG", "MAD", "WAW", "ARN", "ZRH"]

        static func sanitizeExcludedPoPs(_ codes: [String]) -> [String] {
            var seen = Set<String>()
            var out: [String] = []
            for raw in codes {
                let norm = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
                guard norm.count == 3, norm.unicodeScalars.allSatisfy({ (65...90).contains($0.value) }) else { continue }
                if seen.insert(norm).inserted {
                    out.append(norm)
                    if out.count >= 24 { break }
                }
            }
            return out
        }
    }

    var selectedGLaDOSNodeID: String? = nil
    var anytlsQUICPolicy: AnyTLSQUICPolicy = .fastFallbackTCP
    var awgI1Preset: AWGI1Preset = .dns
    var popPreference: PoPPreference = .asia
    var excludedPoPCodes: [String] = []

    /// Backward-compatible view onto `privacyMode` (true for `.standard` and `.strict`, false for `.off`).
    var dnsLeakProtection: Bool {
        get { privacyMode != .off }
        set {
            if newValue {
                if privacyMode == .off { privacyMode = .standard }
            } else {
                privacyMode = .off
            }
        }
    }

    init() {}
    enum CodingKeys: String, CodingKey {
        case protocolPreference, tunnelProtocol, autoFailover, onDemandEnabled, theme, language, addressFamily, mtu, customDNS, privacyMode, accountMode, doNotSetDNS, strength, cacheDays, cacheNeverExpires, probeTimeout
        case autoConnectAfterOptimization, routing
        case trafficStatsEnabled, trafficDisplayPeriod, trafficBillingDay, trafficSplitNetworkType
        case customDNSEntries, selectedDNSID, customDirectDNS, directDNSPort53Escape
        case notificationSettings
        case selectedGLaDOSNodeID
        case anytlsQUICPolicy
        case awgI1Preset, popPreference, excludedPoPCodes
    }
    private enum LegacyCodingKeys: String, CodingKey { case cacheHours, dnsLeakProtection }
    init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let legacy = try decoder.container(keyedBy: LegacyCodingKeys.self)
        protocolPreference = try c.decodeIfPresent(ProtocolPreference.self, forKey: .protocolPreference) ?? protocolPreference
        tunnelProtocol = try c.decodeIfPresent(WARPProtocol.self, forKey: .tunnelProtocol) ?? tunnelProtocol
        autoFailover = try c.decodeIfPresent(Bool.self, forKey: .autoFailover) ?? autoFailover
        onDemandEnabled = try c.decodeIfPresent(Bool.self, forKey: .onDemandEnabled) ?? onDemandEnabled
        routing = try c.decodeIfPresent(RoutingPreferences.self, forKey: .routing) ?? routing
        theme = try c.decodeIfPresent(Theme.self, forKey: .theme) ?? theme
        language = try c.decodeIfPresent(AppLanguage.self, forKey: .language) ?? .system
        addressFamily = try c.decodeIfPresent(IPAddressFamily.self, forKey: .addressFamily) ?? addressFamily
        mtu = try c.decodeIfPresent(Int.self, forKey: .mtu) ?? mtu
        customDNS = try c.decodeIfPresent(String.self, forKey: .customDNS) ?? customDNS
        customDNSEntries = try c.decodeIfPresent([CustomDNSEntry].self, forKey: .customDNSEntries) ?? []
        customDirectDNS = try c.decodeIfPresent(String.self, forKey: .customDirectDNS) ?? ""
        directDNSPort53Escape = try c.decodeIfPresent(Bool.self, forKey: .directDNSPort53Escape) ?? true
        if let decodedDNSID = try c.decodeIfPresent(String.self, forKey: .selectedDNSID), !decodedDNSID.isEmpty {
            selectedDNSID = decodedDNSID
        } else {
            let trimmed = customDNS.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                selectedDNSID = "quad9"
            } else if trimmed == "https://dns.adguard-dns.com/dns-query" {
                selectedDNSID = "adguard"
            } else if trimmed == "https://dns.google/dns-query" {
                selectedDNSID = "google"
            } else {
                let parts = trimmed.split(whereSeparator: { $0.isWhitespace || $0 == "," || $0 == "，" }).map(String.init).filter { !$0.isEmpty }
                let firstHost = parts.first.flatMap { URLComponents(string: $0)?.host }.flatMap { $0.isEmpty ? nil : $0 }
                let digest = Array(SHA256.hash(data: Data(trimmed.utf8)))
                let deterministicID = UUID(uuid: (
                    digest[0], digest[1], digest[2], digest[3],
                    digest[4], digest[5], (digest[6] & 0x0F) | 0x50, digest[7],
                    (digest[8] & 0x3F) | 0x80, digest[9], digest[10], digest[11],
                    digest[12], digest[13], digest[14], digest[15]
                ))
                let migrated = CustomDNSEntry(id: deterministicID, name: firstHost ?? parts.first ?? "自定义解析", addresses: parts.isEmpty ? [trimmed] : parts)
                customDNSEntries.append(migrated)
                selectedDNSID = migrated.id.uuidString
            }
        }
        accountMode = try c.decodeIfPresent(AccountMode.self, forKey: .accountMode) ?? accountMode
        doNotSetDNS = try c.decodeIfPresent(Bool.self, forKey: .doNotSetDNS) ?? doNotSetDNS
        if let decodedPrivacy = try c.decodeIfPresent(PrivacyProtectionMode.self, forKey: .privacyMode) {
            privacyMode = doNotSetDNS ? .off : decodedPrivacy
        } else if let legacyLeak = try legacy.decodeIfPresent(Bool.self, forKey: .dnsLeakProtection) {
            privacyMode = (legacyLeak && !doNotSetDNS) ? .standard : .off
        } else if doNotSetDNS {
            privacyMode = .off
        }
        strength = try c.decodeIfPresent(Strength.self, forKey: .strength) ?? strength
        autoConnectAfterOptimization = try c.decodeIfPresent(Bool.self, forKey: .autoConnectAfterOptimization) ?? autoConnectAfterOptimization
        let legacyHours = try legacy.decodeIfPresent(Int.self, forKey: .cacheHours)
        cacheDays = try c.decodeIfPresent(Int.self, forKey: .cacheDays) ?? Self.daysForLegacyCache(hours: legacyHours)
        cacheNeverExpires = try c.decodeIfPresent(Bool.self, forKey: .cacheNeverExpires) ?? (legacyHours == 0)
        probeTimeout = try c.decodeIfPresent(Int.self, forKey: .probeTimeout) ?? probeTimeout
        trafficStatsEnabled = try c.decodeIfPresent(Bool.self, forKey: .trafficStatsEnabled) ?? trafficStatsEnabled
        trafficDisplayPeriod = try c.decodeIfPresent(TrafficDisplayPeriod.self, forKey: .trafficDisplayPeriod) ?? trafficDisplayPeriod
        trafficBillingDay = try c.decodeIfPresent(Int.self, forKey: .trafficBillingDay) ?? trafficBillingDay
        trafficSplitNetworkType = try c.decodeIfPresent(Bool.self, forKey: .trafficSplitNetworkType) ?? trafficSplitNetworkType
        notificationSettings = try c.decodeIfPresent(NotificationSettings.self, forKey: .notificationSettings) ?? notificationSettings
        selectedGLaDOSNodeID = try c.decodeIfPresent(String.self, forKey: .selectedGLaDOSNodeID)
        anytlsQUICPolicy = try c.decodeIfPresent(AnyTLSQUICPolicy.self, forKey: .anytlsQUICPolicy) ?? .fastFallbackTCP
        awgI1Preset = try c.decodeIfPresent(AWGI1Preset.self, forKey: .awgI1Preset) ?? .dns
        popPreference = try c.decodeIfPresent(PoPPreference.self, forKey: .popPreference) ?? .asia
        excludedPoPCodes = PoPCatalog.sanitizeExcludedPoPs(try c.decodeIfPresent([String].self, forKey: .excludedPoPCodes) ?? [])
    }
    private static func daysForLegacyCache(hours: Int?) -> Int {
        switch hours {
        case 12, 24: return 1
        case 48: return 2
        default: return defaultCacheDays
        }
    }
    var effectiveMTU: Int { mtu == 0 ? 1380 : mtu }
    /// Path-aware auto MTU: 1380 on Wi-Fi for higher throughput, 1280 on cellular to avoid carrier PMTU blackholes.
    func effectiveMTU(for family: IPAddressFamily, isWiFi: Bool) -> Int {
        guard mtu == 0 else { return mtu }
        return isWiFi ? 1380 : 1280
    }
    var protocolKey: String { tunnelProtocol.rawValue }
    var connectionSettings: Self { self }
    var cacheDurationLabel: String { cacheDurationText.source }
    var cacheDurationText: LocalizedText {
        if cacheNeverExpires { return "永不过期" }
        return cacheDays == 1 ? "1 天" : "\(cacheDays) 天"
    }
    var cacheLifetime: TimeInterval { cacheNeverExpires ? .infinity : TimeInterval(cacheDays) * Self.secondsPerDay }
    func cacheExpiry(from start: Date) -> Date { cacheNeverExpires ? .distantFuture : start.addingTimeInterval(cacheLifetime) }
    func withCachePolicy(from latest: Self?) -> Self {
        guard let latest else { return self }
        var value = self
        value.cacheDays = latest.cacheDays
        value.cacheNeverExpires = latest.cacheNeverExpires
        return value
    }

    static let defaultDirectDNSServers: [String] = [
        "223.5.5.5",
        "119.29.29.29",
        "223.6.6.6",
        "119.28.28.28"
    ]

    /// Parses and sanitizes 1-4 user-specified IPv4 direct DNS servers while rejecting
    /// loopback, unspecified, link-local, FakeIP, tunnel-local, multicast/reserved,
    /// and proxy-DNS-conflicting addresses to prevent routing loops.
    static func parseCustomDirectDNS(_ raw: String, excludingProxyV4: [String] = []) -> (valid: [String], rejected: [String]) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return ([], []) }
        let separators = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: ",，;；"))
        let tokens = trimmed.components(separatedBy: separators)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let excludedCIDRs = excludingProxyV4.compactMap { IPv4CIDR(cidrString: $0.trimmingCharacters(in: .whitespacesAndNewlines)) }
        let excludedRaw = Set(excludingProxyV4.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        let isExcludedProxyV4: (String) -> Bool = { ip in
            if excludedRaw.contains(ip) { return true }
            if let cidr = IPv4CIDR(cidrString: ip) {
                return excludedCIDRs.contains(where: { $0.contains(cidr.network) })
            }
            return false
        }
        var valid: [String] = []
        var rejected: [String] = []
        var seen = Set<String>()
        for token in tokens {
            guard IPAddressFamily.ipv4.contains(token) else {
                rejected.append(token)
                continue
            }
            let parts = token.split(separator: ".")
            guard parts.count == 4 else {
                rejected.append(token)
                continue
            }
            let octets = parts.compactMap { UInt8($0) }
            guard octets.count == 4 else {
                rejected.append(token)
                continue
            }
            let canonical = "\(octets[0]).\(octets[1]).\(octets[2]).\(octets[3])"
            let isForbidden =
                octets[0] == 0 ||
                octets[0] == 127 ||
                (octets[0] == 169 && octets[1] == 254) ||
                (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)) ||
                octets[0] >= 224 ||
                canonical == "172.16.0.2" ||
                isExcludedProxyV4(canonical)
            if isForbidden {
                rejected.append(token)
                continue
            }
            if seen.insert(canonical).inserted {
                if valid.count < 4 {
                    valid.append(canonical)
                } else {
                    rejected.append(token)
                }
            }
        }
        return (valid, rejected)
    }

    /// Single source of truth for split-mode direct DNS servers shared by both
    /// TunnelNetworkSettings (excludedRoutes) and RustV4Tunnel (engine config/policy).
    func effectiveDirectDNSServers(excludingProxyV4: [String] = []) -> [String] {
        guard privacyMode != .strict else { return [] }
        let excludedCIDRs = excludingProxyV4.compactMap { IPv4CIDR(cidrString: $0.trimmingCharacters(in: .whitespacesAndNewlines)) }
        let excludedRaw = Set(excludingProxyV4.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        let isExcludedProxyV4: (String) -> Bool = { ip in
            if excludedRaw.contains(ip) { return true }
            if let cidr = IPv4CIDR(cidrString: ip) {
                return excludedCIDRs.contains(where: { $0.contains(cidr.network) })
            }
            return false
        }
        let trimmed = customDirectDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            let parsed = Self.parseCustomDirectDNS(trimmed, excludingProxyV4: excludingProxyV4).valid
            if !parsed.isEmpty {
                return parsed
            }
        }
        return Self.defaultDirectDNSServers.filter { !isExcludedProxyV4($0) }
    }

    /// Direct DoH-443 escape is enabled only in non-strict split mode when no active custom direct DNS
    /// is in use (if custom direct DNS is empty or fully conflicts with proxy DNS and falls back to the default pool,
    /// port-53 escape remains eligible; active custom intranet/LAN DNS is never silently escaped to public DoH).
    func effectiveDirectDNSPort53Escape(excludingProxyV4: [String] = []) -> Bool {
        guard privacyMode != .strict, directDNSPort53Escape else { return false }
        let trimmed = customDirectDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        return Self.parseCustomDirectDNS(trimmed, excludingProxyV4: excludingProxyV4).valid.isEmpty
    }

    func validated() throws -> Self {
        guard mtu == 0 || (1280...1500).contains(mtu) else { throw WARPError.message("MTU 请填写 0（自动），或 1280–1500 的整数。") }
        guard Self.validCacheDays.contains(cacheDays) else { throw WARPError.message("缓存有效期请输入 1 至 36500 天的整数。") }
        guard (1...30).contains(probeTimeout) else { throw WARPError.message("探测超时应为 1–30 秒。") }
        guard !(doNotSetDNS && dnsLeakProtection) else { throw WARPError.message("保留系统 DNS 时无法同时启用 DNS 防泄漏。") }
        if !doNotSetDNS { _ = try dnsServers() }
        var value = self
        value.trafficBillingDay = max(1, min(28, trafficBillingDay))
        value.language = language.resolved
        value.customDirectDNS = customDirectDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        return value
    }

    func dnsServers() throws -> [String] {
        let entries = customDNS.split(whereSeparator: { $0.isWhitespace || $0 == "," || $0 == "，" || $0 == ";" || $0 == "；" }).map(String.init)
        guard entries.count <= 8 else { throw WARPError.message("自定义 DNS 最多填写 8 个地址。") }
        var result: [String] = []
        for entry in entries {
            let text = entry.contains("://") ? entry : IPAddressFamily.ipv6.contains(entry) ? "udp://[\(entry)]" : "udp://\(entry)"
            guard let url = URLComponents(string: text), let scheme = url.scheme?.lowercased(),
                  ["udp", "tcp", "tls", "https", "quic"].contains(scheme), let rawHost = url.host,
                  !rawHost.isEmpty, url.user == nil, url.password == nil, url.fragment == nil, url.query == nil,
                  url.port.map({ (1...65535).contains($0) }) ?? true,
                  scheme == "https" || url.path.isEmpty else { throw WARPError.message("DNS 地址无效：\(entry)。支持 IP、IP:端口，以及 udp/tcp/tls/https/quic 地址。") }
            let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let validHost = IPAddressFamily.allCases.contains { $0.contains(host) }
                || (host.count <= 253 && host.contains(".") && !host.allSatisfy { $0.isNumber || $0 == "." } && host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy {
                    !$0.isEmpty && $0.count <= 63 && $0.first != "-" && $0.last != "-"
                    && $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
                })
            guard validHost, !host.contains("%") else { throw WARPError.message("DNS 服务器地址无效：\(entry)") }
            var normalized = url
            normalized.scheme = scheme
            if scheme == "https" && url.path.isEmpty { normalized.path = "/dns-query" }
            guard let value = normalized.string else { throw WARPError.message("DNS 地址无法解析。") }
            if !result.contains(value) { result.append(value) }
        }
        return result
    }

    static func validateDNSAddressList(_ rawAddresses: [String]) throws -> [String] {
        let cleaned = rawAddresses
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !cleaned.isEmpty else {
            throw WARPError.message("请至少填写 1 个解析地址。")
        }
        var probe = UserSettings()
        probe.customDNS = cleaned.joined(separator: "\n")
        _ = try probe.dnsServers()
        var seen = Set<String>()
        var ordered: [String] = []
        for item in cleaned where !seen.contains(item) {
            seen.insert(item)
            ordered.append(item)
        }
        return ordered
    }

    /// User-configured DoH (`https://...`) endpoint, if any.
    func preferredProxyDoHURL() -> URL? {
        guard let servers = try? dnsServers() else { return nil }
        for entry in servers where entry.lowercased().hasPrefix("https://") {
            if let url = URL(string: entry) { return url }
        }
        return nil
    }

    /// User-configured DoT (`tls://...`) server hostname, if any.
    func preferredProxyDoTServerName() -> String? {
        guard let servers = try? dnsServers() else { return nil }
        for entry in servers where entry.lowercased().hasPrefix("tls://") {
            if let host = URLComponents(string: entry)?.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]")), !host.isEmpty {
                return host
            }
        }
        return nil
    }

    /// All IPv4/IPv6 literal addresses extracted from `customDNS`.
    func customDNSIPs() -> [String] {
        ((try? dnsServers()) ?? []).compactMap { entry -> String? in
            guard let raw = URLComponents(string: entry)?.host else { return nil }
            let host = raw.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            return IPAddressFamily.allCases.contains { $0.contains(host) } ? host : nil
        }
    }

    /// Resolves bootstrap IP addresses for custom DoH/DoT hostnames when no literal IP is supplied,
    /// avoiding mismatched fallback IPs (e.g., Quad9 9.9.9.9 paired with dns.google SNI).
    func resolvedCustomDNSBootstrapIPs(resolver: ((String) -> [String])? = nil) -> [String] {
        let encryptedHost = (preferredProxyDoHURL()?.host ?? preferredProxyDoTServerName())?
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        if let host = encryptedHost, !host.isEmpty {
            if IPAddressFamily.ipv4.contains(host) || IPAddressFamily.ipv6.contains(host) {
                return [host]
            }
        } else {
            let explicit = customDNSIPs()
            if !explicit.isEmpty {
                if addressFamily == .ipv4 {
                    let v4 = explicit.filter { IPAddressFamily.ipv4.contains($0) }
                    return v4.isEmpty ? explicit : v4
                }
                return explicit
            }
            return []
        }
        guard let host = encryptedHost, !host.isEmpty else { return [] }
        let knownV4: [String: [String]] = [
            "dns.quad9.net": Self.defaultProxyDoHBootstrapIPs,
            "dns9.quad9.net": ["9.9.9.9", "149.112.112.9"],
            "dns10.quad9.net": ["9.9.9.10", "149.112.112.10"],
            "dns11.quad9.net": ["9.9.9.11", "149.112.112.11"],
            "dns.adguard-dns.com": ["94.140.14.14", "94.140.15.15"],
            "dns.adguard.com": ["94.140.14.14", "94.140.15.15"],
            "d.adguard-dns.com": ["94.140.14.49", "94.140.14.59"],
            "unfiltered.adguard-dns.com": ["94.140.14.140", "94.140.14.141"],
            "family.adguard-dns.com": ["94.140.14.15", "94.140.15.16"],
            "dns.nextdns.io": ["45.90.28.0", "45.90.30.0"],
            "freedns.controld.com": ["76.76.2.0", "76.76.10.0"],
            "dns.mullvad.net": ["194.242.2.2"],
            "dns.google": ["8.8.8.8", "8.8.4.4"],
            "dns.google.com": ["8.8.8.8", "8.8.4.4"],
            "8888.google": ["8.8.8.8", "8.8.4.4"],
            "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
            "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
            "mozilla.cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
            "security.cloudflare-dns.com": ["1.1.1.2", "1.0.0.2"],
            "family.cloudflare-dns.com": ["1.1.1.3", "1.0.0.3"],
            "dns.alidns.com": ["223.5.5.5", "223.6.6.6"],
            "doh.pub": ["1.12.12.12", "120.53.53.53"],
            "dot.pub": ["1.12.12.12", "120.53.53.53"],
            "doh.360.cn": ["101.226.4.6", "218.30.118.6"],
            "dot.360.cn": ["101.226.4.6", "218.30.118.6"]
        ]
        if let mapped = knownV4[host], !mapped.isEmpty {
            return mapped
        }
        if let resolved = resolver?(host), !resolved.isEmpty {
            if addressFamily == .ipv4 {
                let v4 = resolved.filter { IPAddressFamily.ipv4.contains($0) }
                if !v4.isEmpty { return v4 }
            }
            return resolved
        }
        return []
    }

    /// Returns a custom DoH/DoT hostname that requires async DNS bootstrap resolution (not a literal IP and not in built-in presets).
    var unresolvedCustomDNSHostname: String? {
        guard !doNotSetDNS else { return nil }
        guard let host = (preferredProxyDoHURL()?.host ?? preferredProxyDoTServerName())?
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased(),
            !host.isEmpty,
            !IPAddressFamily.ipv4.contains(host),
            !IPAddressFamily.ipv6.contains(host) else { return nil }
        if !resolvedCustomDNSBootstrapIPs(resolver: nil).isEmpty { return nil }
        return host
    }

    var measurementFingerprint: String {
        let components = ["warp-trace-v6", connectionSettings.addressFamily.rawValue, String(effectiveMTU),
            strength.rawValue, String(probeTimeout)]
        return SHA256.hash(data: Data(components.joined(separator: "|").utf8)).map { String(format: "%02x", $0) }.joined()
    }
    static func load(root: URL? = nil, persistResolvedLanguage: Bool = false) throws -> Self {
        let directory = try root ?? WARPConfiguration.container()
        let url = directory.appendingPathComponent("settings.json")
        if FileManager.default.fileExists(atPath: url.path) {
            let rawData = try CrossProcessFileLock.withLock(at: directory.appendingPathComponent(".settings.lock")) {
                try Data(contentsOf: url)
            }
            let decoded = try JSONDecoder().decode(Self.self, from: rawData)
            let validated = try decoded.validated()
            if persistResolvedLanguage && decoded.language == .system {
                try? validated.save(root: root)
            }
            return validated
        }
        var value = Self()
        let legacy = directory.appendingPathComponent("network-preferences.json")
        if let data = try? Data(contentsOf: legacy), let preferences = try? JSONDecoder().decode(NetworkPreferences.self, from: data) {
            value.addressFamily = preferences.addressFamily
        }
        if let raw = AppGroupPreferences.shared.string(forKey: "selectedProtocol"), let kind = WARPProtocol(rawValue: raw) { value.tunnelProtocol = kind }
        if Bundle.main.bundleURL.pathExtension != "appex" {
            try value.save(root: root)
        }
        return value
    }
    func save(root: URL? = nil) throws {
        let validated = try validated()
        let directory = try root ?? WARPConfiguration.container()
        try CrossProcessFileLock.withLock(at: directory.appendingPathComponent(".settings.lock")) {
            try JSONEncoder().encode(validated).write(to: directory.appendingPathComponent("settings.json"), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        if root == nil { validated.language.persistSelection() }
    }


    /// Preferred in-tunnel DNS-over-TLS endpoint (IP, SNI host, port) for split-mode encrypted fallback.
    func preferredInTunnelDoTEndpoint() -> (ip: String, sni: String, port: UInt16) {
        let servers = (try? dnsServers()) ?? []
        if let entry = servers.first(where: { $0.lowercased().hasPrefix("tls://") })
            ?? servers.first(where: { $0.lowercased().hasPrefix("https://") }),
           let comp = URLComponents(string: entry),
           let host = comp.host {
            let cleanHost = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
            let scheme = (comp.scheme ?? "").lowercased()
            let port: UInt16 = scheme == "tls" ? UInt16(clamping: comp.port ?? 853) : 853
            if IPAddressFamily.ipv4.contains(cleanHost) {
                return (cleanHost, cleanHost, port)
            }
            var single = self
            single.customDNS = entry
            if let ip = single.resolvedCustomDNSBootstrapIPs(resolver: nil).first(where: { IPAddressFamily.ipv4.contains($0) }) {
                return (ip, cleanHost, port)
            }
        }
        return ("9.9.9.9", "dns.quad9.net", 853)
    }
}

