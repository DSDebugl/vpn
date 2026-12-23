import Foundation
import Network

enum WARPProtocol: String, CaseIterable, Codable, Identifiable, Sendable {
    case awg, wg
    static let singleHopCases = allCases
    var id: String { rawValue }
    var label: String { rawValue.uppercased() }
    func storageKey() -> String { rawValue }
    var detail: String {
        switch self {
        case .wg: return "WireGuard"
        case .awg: return "AmneziaWG"
        }
    }

    init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? .awg
    }
}

struct WARPEndpoint: Identifiable, Codable, Equatable, Sendable {
    let host: String
    let port: Int
    var kind: WARPProtocol = .wg
    var address: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
    var id: String { "\(kind.rawValue):\(address)" }
    var name: String { "\(kind.label) \(address)" }
    var transportEndpoint: WARPEndpoint { self }
    var family: IPAddressFamily? { IPAddressFamily.allCases.first { $0.contains(host) } }
    var isValid: Bool { family != nil && (1...65535).contains(port) }

    func matches(_ settings: UserSettings) -> Bool {
        isValid && kind == settings.tunnelProtocol && family == settings.addressFamily
    }

    static func parse(_ address: String, kind: WARPProtocol) -> Self? {
        // IPv6 endpoints must be bracketed, otherwise the last hextet is ambiguous with a port.
        guard let parts = URLComponents(string: "udp://\(address)"), let rawHost = parts.host,
              let port = parts.port, parts.user == nil, parts.password == nil, parts.path.isEmpty,
              parts.query == nil, parts.fragment == nil else { return nil }
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let endpoint = Self(host: host, port: port, kind: kind)
        return endpoint.isValid ? endpoint : nil
    }

    private enum CodingKeys: String, CodingKey { case host, port, kind }
    init(host: String, port: Int, kind: WARPProtocol = .wg) {
        self.host = host
        self.port = port
        self.kind = kind
    }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        host = try values.decode(String.self, forKey: .host)
        port = try values.decode(Int.self, forKey: .port)
        kind = try values.decodeIfPresent(WARPProtocol.self, forKey: .kind) ?? .wg
    }

    static func lookup(_ id: String) -> WARPEndpoint? {
        fixtures.first { $0.id == id } ?? fixtures.first { $0.kind == .wg && $0.address == id }
    }
    static func fixtures(for kind: WARPProtocol) -> [WARPEndpoint] { fixtures.filter { $0.kind == kind } }

    static func placeholder(for settings: UserSettings) -> Self {
        if settings.addressFamily == .ipv6 {
            return WARPEndpoint(host: "2606:4700:d0::a29f:c001", port: 2408, kind: settings.tunnelProtocol)
        }
        let fallback = WARPEndpoint(host: "8.39.125.159", port: 2408, kind: settings.tunnelProtocol)
        return fixtures(for: settings.tunnelProtocol).first ?? fallback
    }

    static func fromProviderConfiguration(_ values: [String: Any]) -> Self? {
        guard let host = values["host"] as? String, let port = values["port"] as? Int,
              let kind = WARPProtocol(rawValue: values["kind"] as? String ?? "wg") else { return nil }
        let endpoint = Self(host: host, port: port, kind: kind)
        return endpoint.isValid ? endpoint : nil
    }

    static let fixtures = [
        WARPEndpoint(host: "8.39.125.159", port: 2408),
        WARPEndpoint(host: "8.6.112.85", port: 2408),
        WARPEndpoint(host: "8.6.112.7", port: 500),
        WARPEndpoint(host: "8.6.112.26", port: 2408, kind: .awg),
        WARPEndpoint(host: "8.6.112.125", port: 2408, kind: .awg),
        WARPEndpoint(host: "8.6.112.93", port: 2408, kind: .awg),
        WARPEndpoint(host: "8.35.211.176", port: 2408, kind: .awg)
    ]
}

enum WARPConfiguration {
    static var group: String { AppIdentity.effectiveAppGroup }
    static var providerID: String { AppIdentity.effectiveProviderID }
    static let testURL = "https://cp.cloudflare.com/generate_204"
    static let defaultTunnelIPv6 = "fd01:5ca1:ab1e::2"
    static let peerKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    static var awgOptions: [String: Any] {
        awgOptions(preset: .dns)
    }

    static func awgOptions(preset: UserSettings.AWGI1Preset) -> [String: Any] {
        [
            "jc": 6, "jmin": 10, "jmax": 50, "s1": 0, "s2": 0,
            "h1": 1, "h2": 2, "h3": 3, "h4": 4,
            "i1": preset.cpsString
        ]
    }

    static func container() throws -> URL {
        guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            throw WARPError.message("无法访问 VPN 共享容器，请检查 App Group 签名。")
        }
        return url
    }

    static func proxyDefinitions(
        endpoints: [WARPEndpoint],
        account: WARPAccount,
        family: IPAddressFamily,
        mtu: Int,
        awgI1Preset: UserSettings.AWGI1Preset = .dns
    ) throws -> [[String: Any]] {
        guard account.isRegistered, !endpoints.isEmpty, (1280...1500).contains(mtu),
              IPAddressFamily.ipv4.contains(account.ipv4),
              endpoints.allSatisfy({ $0.kind == account.kind && $0.isValid && $0.family == family }),
              family != .ipv6 || IPv6Address(account.ipv6) != nil else {
            throw WARPError.message("节点身份、地址族或 MTU 无效。")
        }
        let ipv6 = family == .ipv6
        return endpoints.map { endpoint in
            wireguardProxy(endpoint, account: account, name: endpoint.name, ipv6: ipv6, mtu: mtu, awgI1Preset: awgI1Preset)
        }
    }

    private static func wireguardProxy(
        _ endpoint: WARPEndpoint,
        account: WARPAccount,
        name: String,
        ipv6: Bool,
        mtu: Int,
        keepalive: Int = 25,
        awgI1Preset: UserSettings.AWGI1Preset = .dns
    ) -> [String: Any] {
        var proxy: [String: Any] = ["name": name, "type": "wireguard", "server": endpoint.host, "port": endpoint.port,
            "ip": account.ipv4, "private-key": account.privateKey, "public-key": account.peerPublicKey,
            "allowed-ips": ipv6 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"], "persistent-keepalive": keepalive,
            "mtu": mtu, "udp": true, "workers": 1, "remote-dns-resolve": false]
        if account.reserved.count == 3 { proxy["reserved"] = account.reserved.map(Int.init) }
        if ipv6 { proxy["ipv6"] = account.ipv6 }
        if endpoint.kind == .awg { proxy["amnezia-wg-option"] = awgOptions(preset: awgI1Preset) }
        return proxy
    }

    static func render(endpoints: [WARPEndpoint], selected: WARPEndpoint, account: WARPAccount, tunnel: Bool,
        family: IPAddressFamily = .ipv4, settings: UserSettings? = nil, probePorts: [UInt16] = [],
        routingDownloadPort: UInt16? = nil, interfaceName: String? = nil) throws -> String {
        var configuration = try (settings ?? UserSettings()).validated()
        configuration.addressFamily = family
        configuration.tunnelProtocol = selected.kind
        guard account.isRegistered, account.kind == selected.kind, !endpoints.isEmpty, endpoints.contains(selected),
              endpoints.allSatisfy({ $0.matches(configuration) }) else {
            throw WARPError.message("测试配置必须使用同一种协议的有效节点。")
        }
        let ipv6 = family == .ipv6
        guard !ipv6 || IPv6Address(account.ipv6) != nil else {
            throw WARPError.message("Cloudflare 注册身份缺少有效的 IPv6 地址，无法建立 IPv6 隧道。")
        }
        let custom = configuration.doNotSetDNS ? [] : try configuration.dnsServers()
        let servers = custom.isEmpty ? ["1.1.1.1"] : custom
        let protectedDNS = configuration.doNotSetDNS || configuration.dnsLeakProtection
        let routed: (String) -> String = { protectedDNS ? $0 + "#" + selected.name : $0 }
        var proxies = try proxyDefinitions(endpoints: endpoints, account: account, family: family, mtu: configuration.effectiveMTU, awgI1Preset: configuration.awgI1Preset)
        var config: [String: Any] = [
            "mode": "rule", "log-level": {
                #if DEBUG
                return "debug"
                #else
                return "warning"
                #endif
            }(), "ipv6": ipv6,
            "allow-lan": false, "bind-address": "127.0.0.1", "mixed-port": 0, "socks-port": 0, "port": 0,
            "authentication": [], "skip-auth-prefixes": [],
            "external-controller": tunnel ? "" : "127.0.0.1:0",
            "secret": UUID().uuidString,
            "find-process-mode": "off", "geo-auto-update": false, "tcp-concurrent": false, "unified-delay": true, "keep-alive-idle": 15, "keep-alive-interval": 15,
            "profile": ["store-selected": false, "store-fake-ip": tunnel],
            "dns": ["enable": true, "ipv6": ipv6, "cache-max-size": tunnel ? 256 : 1024, "enhanced-mode": configuration.doNotSetDNS ? "redir-host" : "fake-ip",
                    "fake-ip-range": "198.18.0.1/16",
                    "fake-ip-range6": "fc00::/18",
                    "nameserver": servers.map(routed),
                    "default-nameserver": protectedDNS ? [routed("1.1.1.1")] : ["system"],
                    "proxy-server-nameserver": protectedDNS ? [routed("1.1.1.1")] : ["system"]],
            "tun": ["enable": tunnel, "stack": "gvisor", "auto-route": false,
                    "auto-detect-interface": false, "mtu": configuration.effectiveMTU,
                    "inet4-address": ["198.18.0.1/30"], "inet6-address": ["fdfe:dcba:9876::1/126"],
                    "udp-timeout": 15, "dns-hijack": configuration.doNotSetDNS ? [] : ["any:53"]],
            "proxies": proxies, "rules": ["MATCH,\(selected.name)"]
        ]
        if let routingDownloadPort {
            guard !tunnel, routingDownloadPort != 0, probePorts.isEmpty, endpoints.count == 1 else {
                throw WARPError.message("无效的规则下载代理配置。")
            }
            config["mixed-port"] = Int(routingDownloadPort)
            config["rules"] = ["DOMAIN,\(RoutingManifest.host),\(selected.name)", "MATCH,REJECT"]
        }
        if !probePorts.isEmpty {
            guard !tunnel, probePorts.count == endpoints.count, probePorts.count <= 10,
                  !probePorts.contains(0), Set(probePorts).count == probePorts.count else {
                throw WARPError.message("测试配置必须使用同一种协议的有效节点。")
            }
            let targets = Set(endpoints.map(\.name))
            for i in proxies.indices where (proxies[i]["name"] as? String).map(targets.contains) == true {
                proxies[i]["remote-dns-resolve"] = true
                proxies[i]["dns"] = [servers.first ?? "1.1.1.1"]
                if let iface = interfaceName, !iface.isEmpty {
                    proxies[i]["interface-name"] = iface
                }
            }
            config["proxies"] = proxies
            config["listeners"] = zip(probePorts, endpoints).enumerated().map { i, pair -> [String: Any] in
                ["name": "trace-\(i)", "type": "tunnel", "listen": "127.0.0.1", "port": Int(pair.0),
                 "network": ["tcp"], "target": "www.cloudflare.com:443", "proxy": pair.1.name]
            }
            config["rules"] = ["MATCH,REJECT"]
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self)
    }
}

enum WARPError: LocalizedError {
    case message(LocalizedText)
    var errorDescription: String? { if case let .message(message) = self { return message.localized() }; return nil }
}
