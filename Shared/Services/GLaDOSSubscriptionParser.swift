import Foundation

enum GLaDOSParserError: LocalizedError, Equatable {
    case emptyInput
    case unrecognizedFormat
    case noValidNodes
    case invalidURI(String)
    case invalidJSON

    var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "订阅内容为空。"
        case .unrecognizedFormat:
            return "无法识别的订阅格式，仅支持 Sing-box JSON、Mihomo YAML 或 Shadowrocket Base64/anytls://。"
        case .noValidNodes:
            return "订阅中未找到有效的 AnyTLS 节点。"
        case .invalidURI(let detail):
            return "AnyTLS 节点链接格式无效：\(detail)"
        case .invalidJSON:
            return "Sing-box JSON 解析失败。"
        }
    }
}

struct GLaDOSSubscriptionUserinfo: Equatable, Sendable {
    var uploadBytes: Int64?
    var downloadBytes: Int64?
    var totalBytes: Int64?
    var expireTimestamp: TimeInterval?

    static func parse(_ header: String?) -> GLaDOSSubscriptionUserinfo? {
        guard let header, !header.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }
        var info = GLaDOSSubscriptionUserinfo()
        var foundAny = false
        for part in header.split(separator: ";") {
            let kv = part.split(separator: "=", maxSplits: 1).map {
                $0.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            guard kv.count == 2 else { continue }
            let key = kv[0].lowercased()
            let valStr = kv[1]
            switch key {
            case "upload":
                if let v = Int64(valStr) { info.uploadBytes = max(0, v); foundAny = true }
            case "download":
                if let v = Int64(valStr) { info.downloadBytes = max(0, v); foundAny = true }
            case "total":
                if let v = Int64(valStr) { info.totalBytes = max(0, v); foundAny = true }
            case "expire":
                if let v = TimeInterval(valStr), v.isFinite, v >= 0 { info.expireTimestamp = v; foundAny = true }
            default:
                break
            }
        }
        return foundAny ? info : nil
    }
}

enum GLaDOSSubscriptionParser {
    private static let bracketCharacterSet = CharacterSet(charactersIn: "[]")
    static let maxInputBytes = 4 * 1024 * 1024
    static let maxNodesPerSubscription = 512

    static func parse(
        text: String,
        subscriptionID: String = UUID().uuidString,
        subscriptionName: String? = nil,
        formatHint: GLaDOSSubscriptionFormat? = nil,
        userinfoHeader: String? = nil
    ) throws -> GLaDOSSubscriptionBundle {
        guard text.utf8.count <= maxInputBytes else {
            throw GLaDOSParserError.invalidURI("订阅体积超过 4 MiB 安全上限")
        }
        let cleanedText = text.hasPrefix("\u{FEFF}") ? String(text.dropFirst()) : text
        let trimmed = cleanedText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw GLaDOSParserError.emptyInput }

        let userinfo = GLaDOSSubscriptionUserinfo.parse(userinfoHeader)
        let detected = formatHint.map { ($0, nil as String?) } ?? detectFormatWithDecoded(trimmed)
        let format = detected.0

        var bundle: GLaDOSSubscriptionBundle
        switch format {
        case .singbox:
            bundle = try parseSingbox(
                trimmed,
                subscriptionID: subscriptionID,
                subscriptionName: subscriptionName ?? "GLaDOS (Sing-box)",
                userinfo: userinfo
            )
        case .mihomo:
            bundle = try parseMihomo(
                trimmed,
                subscriptionID: subscriptionID,
                subscriptionName: subscriptionName ?? "GLaDOS (Mihomo)",
                userinfo: userinfo
            )
        case .shadowrocket:
            bundle = try parseShadowrocket(
                detected.1 ?? trimmed,
                subscriptionID: subscriptionID,
                subscriptionName: subscriptionName,
                userinfo: userinfo
            )
        }
        if bundle.nodes.count > maxNodesPerSubscription {
            bundle.nodes = Array(bundle.nodes.prefix(maxNodesPerSubscription))
        }
        return bundle
    }

    private static func hasNonCommentLinePrefix(_ text: String, prefixes: [String]) -> Bool {
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let lowerLine = line.lowercased()
            if prefixes.contains(where: { lowerLine.hasPrefix($0.lowercased()) }) {
                return true
            }
        }
        return false
    }

    private static func detectFormatWithDecoded(_ text: String) -> (GLaDOSSubscriptionFormat, String?) {
        let cleaned = text.hasPrefix("\u{FEFF}") ? String(text.dropFirst()) : text
        let trimmed = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
            return (.singbox, nil)
        }
        if hasNonCommentLinePrefix(trimmed, prefixes: ["proxies:", "proxy-groups:"]) {
            return (.mihomo, nil)
        }
        if hasNonCommentLinePrefix(trimmed, prefixes: ["anytls://", "REMARKS="]) {
            return (.shadowrocket, nil)
        }
        if let decoded = decodeBase64Flexible(trimmed),
           hasNonCommentLinePrefix(decoded, prefixes: ["anytls://", "REMARKS="]) {
            return (.shadowrocket, decoded)
        }
        return (.mihomo, nil)
    }

    // MARK: - Sing-box JSON

    private static func parseSingbox(
        _ text: String,
        subscriptionID: String,
        subscriptionName: String,
        userinfo: GLaDOSSubscriptionUserinfo?
    ) throws -> GLaDOSSubscriptionBundle {
        guard let data = text.data(using: .utf8),
              let rawObj = try? JSONSerialization.jsonObject(with: data) else {
            throw GLaDOSParserError.invalidJSON
        }

        let outbounds: [[String: Any]]
        if let root = rawObj as? [String: Any], let list = root["outbounds"] as? [[String: Any]] {
            outbounds = list
        } else if let list = rawObj as? [[String: Any]] {
            outbounds = list
        } else {
            throw GLaDOSParserError.invalidJSON
        }

        var nodes: [AnyTLSNode] = []
        var groups: [GLaDOSProxyGroup] = []

        for item in outbounds {
            guard let type = (item["type"] as? String)?.lowercased() else { continue }
            let tag = (item["tag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if type == "anytls" {
                guard let rawServer = item["server"] as? String,
                      let port = intValue(item["server_port"] ?? item["port"]),
                      (1...65535).contains(port),
                      let password = item["password"] as? String, !password.isEmpty else {
                    continue
                }
                let server = rawServer.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: bracketCharacterSet)
                guard !server.isEmpty, server.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
                    continue
                }
                let tls = item["tls"] as? [String: Any]
                let sni = (tls?["server_name"] as? String) ?? (item["sni"] as? String)
                let insecure = boolValue(tls?["insecure"]) ?? boolValue(item["insecure"]) ?? false
                let alpn = stringArray(tls?["alpn"]) ?? ["h2", "http/1.1"]
                let checkSecs = parseDurationSeconds(item["idle_session_check_interval"]) ?? 30
                let timeoutSecs = parseDurationSeconds(item["idle_session_timeout"]) ?? 30
                let minIdle = intValue(item["min_idle_session"]) ?? 0

                nodes.append(
                    AnyTLSNode(
                        tag: tag.isEmpty ? "\(server):\(port)" : tag,
                        server: server,
                        port: port,
                        password: password,
                        sni: sni,
                        alpn: alpn,
                        insecure: insecure,
                        udp: true,
                        udpOverTcp: true,
                        keepaliveCheckIntervalSeconds: checkSecs,
                        keepaliveTimeoutSeconds: timeoutSecs,
                        minIdleSession: minIdle,
                        sourceFormat: .singbox
                    )
                )
            } else if type == "selector" || type == "urltest" {
                guard !tag.isEmpty else { continue }
                let members = stringArray(item["outbounds"]) ?? []
                groups.append(
                    GLaDOSProxyGroup(
                        name: tag,
                        type: GLaDOSProxyGroup.GroupType(raw: type),
                        proxies: members,
                        defaultProxy: item["default"] as? String,
                        testURL: item["url"] as? String,
                        intervalSeconds: parseDurationSeconds(item["interval"]),
                        toleranceMs: intValue(item["tolerance"])
                    )
                )
            }
        }

        guard !nodes.isEmpty else { throw GLaDOSParserError.noValidNodes }

        return GLaDOSSubscriptionBundle(
            id: subscriptionID,
            name: subscriptionName,
            format: .singbox,
            nodes: nodes,
            groups: groups,
            bypassDomains: GLaDOSBypassDomains.all,
            updatedAt: Date(),
            uploadBytes: userinfo?.uploadBytes,
            downloadBytes: userinfo?.downloadBytes,
            totalBytes: userinfo?.totalBytes,
            expireTimestamp: userinfo?.expireTimestamp
        )
    }

    // MARK: - Shadowrocket Base64 / URI

    private static func parseShadowrocket(
        _ text: String,
        subscriptionID: String,
        subscriptionName: String?,
        userinfo: GLaDOSSubscriptionUserinfo?
    ) throws -> GLaDOSSubscriptionBundle {
        let decoded: String
        if hasNonCommentLinePrefix(text, prefixes: ["anytls://", "REMARKS="]) {
            decoded = text
        } else if let b64 = decodeBase64Flexible(text) {
            decoded = b64
        } else {
            throw GLaDOSParserError.unrecognizedFormat
        }

        var resolvedName = subscriptionName
        var nodes: [AnyTLSNode] = []

        for rawLine in decoded.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.range(of: "REMARKS=", options: [.caseInsensitive, .anchored]) != nil {
                if resolvedName == nil {
                    let remark = String(line.dropFirst("REMARKS=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !remark.isEmpty {
                        resolvedName = remark
                    }
                }
                continue
            }
            if line.lowercased().hasPrefix("anytls://") {
                if let node = try? parseSingleURI(line) {
                    nodes.append(node)
                }
            }
        }

        guard !nodes.isEmpty else { throw GLaDOSParserError.noValidNodes }

        return GLaDOSSubscriptionBundle(
            id: subscriptionID,
            name: resolvedName ?? "GLaDOS (Shadowrocket)",
            format: .shadowrocket,
            nodes: nodes,
            groups: [],
            bypassDomains: GLaDOSBypassDomains.all,
            updatedAt: Date(),
            uploadBytes: userinfo?.uploadBytes,
            downloadBytes: userinfo?.downloadBytes,
            totalBytes: userinfo?.totalBytes,
            expireTimestamp: userinfo?.expireTimestamp
        )
    }

    static func parseSingleURI(_ uriString: String) throws -> AnyTLSNode {
        let trimmed = uriString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix("anytls://") else {
            throw GLaDOSParserError.invalidURI("必须以 anytls:// 开头")
        }
        guard let components = URLComponents(string: trimmed) else {
            throw GLaDOSParserError.invalidURI("URL 结构无法解析")
        }
        let host = (components.host ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: bracketCharacterSet)
        guard !host.isEmpty, host.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            throw GLaDOSParserError.invalidURI("缺少服务器地址")
        }
        let port = components.port ?? 443
        guard (1...65535).contains(port) else {
            throw GLaDOSParserError.invalidURI("端口超出合法范围 (1-65535)")
        }
        guard let rawUser = components.user, !rawUser.isEmpty else {
            throw GLaDOSParserError.invalidURI("缺少认证密码")
        }
        let password = components.password.map { "\(rawUser):\($0)" } ?? rawUser

        var sni: String?
        var alpn: [String] = ["h2", "http/1.1"]
        var insecure = false
        var udp = true
        var checkSecs = 30
        var timeoutSecs = 30
        var minIdle = 0

        for item in components.queryItems ?? [] {
            let key = item.name.lowercased()
            let val = item.value ?? ""
            switch key {
            case "peer", "sni":
                if !val.isEmpty { sni = val }
            case "insecure", "allowinsecure", "skip-cert-verify":
                insecure = parseBoolString(val)
            case "alpn":
                let parts = val.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                if !parts.isEmpty { alpn = parts }
            case "udp":
                udp = parseBoolString(val)
            case "keepalive":
                let nums = val.split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
                if nums.count >= 1 { checkSecs = max(1, min(86_400, nums[0])) }
                if nums.count >= 2 { timeoutSecs = max(1, min(86_400, nums[1])) }
                if nums.count >= 3 { minIdle = max(0, min(64, nums[2])) }
            default:
                break
            }
        }

        let fragment = components.fragment ?? ""
        let tag = fragment.isEmpty ? "\(host):\(port)" : fragment

        return AnyTLSNode(
            tag: tag,
            server: host,
            port: port,
            password: password,
            sni: sni,
            alpn: alpn,
            insecure: insecure,
            udp: udp,
            udpOverTcp: udp,
            keepaliveCheckIntervalSeconds: checkSecs,
            keepaliveTimeoutSeconds: timeoutSecs,
            minIdleSession: minIdle,
            sourceFormat: .shadowrocket
        )
    }

    // MARK: - Mihomo YAML (Block + Flow Support)

    private static func parseMihomo(
        _ text: String,
        subscriptionID: String,
        subscriptionName: String,
        userinfo: GLaDOSSubscriptionUserinfo?
    ) throws -> GLaDOSSubscriptionBundle {
        let lines = text.components(separatedBy: .newlines)
        let proxyEntries = extractYAMLSectionItems(lines: lines, sectionName: "proxies")
        let groupEntries = extractYAMLSectionItems(lines: lines, sectionName: "proxy-groups")

        var nodes: [AnyTLSNode] = []
        for dict in proxyEntries {
            guard let type = (dict["type"] as? String)?.lowercased(), type == "anytls" else {
                continue
            }
            guard let rawServer = stringValue(dict["server"]),
                  let port = intValue(dict["port"]),
                  (1...65535).contains(port),
                  let password = stringValue(dict["password"]), !password.isEmpty else {
                continue
            }
            let server = rawServer.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: bracketCharacterSet)
            guard !server.isEmpty, server.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
                continue
            }
            let rawTag = stringValue(dict["name"])?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let tag = rawTag.isEmpty ? "\(server):\(port)" : rawTag
            let sni = stringValue(dict["sni"]) ?? stringValue(dict["servername"])
            let insecure = boolValue(dict["skip-cert-verify"]) ?? boolValue(dict["insecure"]) ?? false
            let udp = boolValue(dict["udp"]) ?? true
            let udpOverTcp = boolValue(dict["udp-over-tcp"]) ?? udp
            let alpn = stringArray(dict["alpn"]) ?? ["h2", "http/1.1"]
            let checkSecs = parseDurationSeconds(dict["idle-session-check-interval"]) ?? 30
            let timeoutSecs = parseDurationSeconds(dict["idle-session-timeout"]) ?? 30
            let minIdle = intValue(dict["min-idle-session"]) ?? 0

            nodes.append(
                AnyTLSNode(
                    tag: tag,
                    server: server,
                    port: port,
                    password: password,
                    sni: sni,
                    alpn: alpn,
                    insecure: insecure,
                    udp: udp,
                    udpOverTcp: udpOverTcp,
                    keepaliveCheckIntervalSeconds: checkSecs,
                    keepaliveTimeoutSeconds: timeoutSecs,
                    minIdleSession: minIdle,
                    sourceFormat: .mihomo
                )
            )
        }

        var groups: [GLaDOSProxyGroup] = []
        for dict in groupEntries {
            guard let name = stringValue(dict["name"]), !name.isEmpty,
                  let rawType = dict["type"] as? String else {
                continue
            }
            let members = stringArray(dict["proxies"]) ?? []
            groups.append(
                GLaDOSProxyGroup(
                    name: name,
                    type: GLaDOSProxyGroup.GroupType(raw: rawType),
                    proxies: members,
                    defaultProxy: nil,
                    testURL: dict["url"] as? String,
                    intervalSeconds: parseDurationSeconds(dict["interval"]),
                    toleranceMs: intValue(dict["tolerance"])
                )
            )
        }

        guard !nodes.isEmpty else { throw GLaDOSParserError.noValidNodes }

        return GLaDOSSubscriptionBundle(
            id: subscriptionID,
            name: subscriptionName,
            format: .mihomo,
            nodes: nodes,
            groups: groups,
            bypassDomains: GLaDOSBypassDomains.all,
            updatedAt: Date(),
            uploadBytes: userinfo?.uploadBytes,
            downloadBytes: userinfo?.downloadBytes,
            totalBytes: userinfo?.totalBytes,
            expireTimestamp: userinfo?.expireTimestamp
        )
    }

    private static func extractYAMLSectionItems(lines: [String], sectionName: String) -> [[String: Any]] {
        var inSection = false
        var sectionIndent = 0
        var items: [[String: Any]] = []
        var currentItem: [String: Any]?
        var itemIndent: Int?
        var itemFieldIndent: Int?
        var activeListKey: String?

        func flushCurrent() {
            if let item = currentItem, !item.isEmpty {
                items.append(item)
            }
            currentItem = nil
            itemIndent = nil
            itemFieldIndent = nil
            activeListKey = nil
        }

        for rawLine in lines {
            let stripped = stripYAMLComment(rawLine)
            let trimmed = stripped.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }

            let indent = rawLine.prefix(while: { $0 == " " }).count

            if !inSection {
                if indent == 0 && trimmed == "\(sectionName):" {
                    inSection = true
                    sectionIndent = indent
                }
                continue
            }

            if indent <= sectionIndent && !trimmed.hasPrefix("-") {
                flushCurrent()
                break
            }

            if trimmed.hasPrefix("- ") || trimmed == "-" {
                let isSubListItem: Bool
                if let activeListKey, let baseIndent = itemIndent, indent > baseIndent,
                   currentItem != nil, !trimmed.dropFirst(2).trimmingCharacters(in: .whitespaces).hasPrefix("{") {
                    // Indented list entries under an active string-array key (e.g., proxy-groups `proxies:`)
                    // can legitimately contain colons in node tags (e.g., "🇭🇰 HK: 01").
                    isSubListItem = currentItem?[activeListKey] is [String]
                } else {
                    isSubListItem = false
                }

                if isSubListItem, let key = activeListKey {
                    let val = unquoteYAML(String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces))
                    var arr = currentItem?[key] as? [String] ?? []
                    arr.append(val)
                    currentItem?[key] = arr
                    continue
                }

                flushCurrent()
                itemIndent = indent
                let rest = trimmed == "-" ? "" : String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("{") && rest.hasSuffix("}") {
                    let parsed = parseYAMLFlowMap(rest)
                    if !parsed.isEmpty {
                        items.append(parsed)
                    }
                    currentItem = nil
                    activeListKey = nil
                } else {
                    var dict: [String: Any] = [:]
                    if let (k, v) = splitYAMLKeyValue(rest) {
                        if v.isEmpty {
                            dict[k] = [String]()
                            activeListKey = k
                        } else {
                            dict[k] = parseYAMLScalarOrInlineArray(v)
                            activeListKey = nil
                        }
                    }
                    currentItem = dict
                }
                continue
            }

            if currentItem != nil {
                if itemFieldIndent == nil {
                    itemFieldIndent = indent
                }
                if let expectedIndent = itemFieldIndent, indent > expectedIndent {
                    continue
                }
                if let (k, v) = splitYAMLKeyValue(trimmed) {
                    if v.isEmpty {
                        currentItem?[k] = [String]()
                        activeListKey = k
                    } else {
                        currentItem?[k] = parseYAMLScalarOrInlineArray(v)
                        activeListKey = nil
                    }
                }
            }
        }
        flushCurrent()
        return items
    }

    private static func parseYAMLFlowMap(_ text: String) -> [String: Any] {
        let inner = String(text.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
        var result: [String: Any] = [:]
        for pair in splitTopLevelCommas(inner) {
            if let (k, v) = splitYAMLKeyValue(pair) {
                result[k] = parseYAMLScalarOrInlineArray(v)
            }
        }
        return result
    }

    private static func splitTopLevelCommas(_ text: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var bracketDepth = 0
        var quoteChar: Character?
        var escaped = false

        var idx = text.startIndex
        while idx < text.endIndex {
            let ch = text[idx]
            if escaped {
                current.append(ch)
                escaped = false
                idx = text.index(after: idx)
                continue
            }
            if ch == "\\" && quoteChar == "\"" {
                current.append(ch)
                escaped = true
                idx = text.index(after: idx)
                continue
            }
            if let q = quoteChar {
                current.append(ch)
                if q == "'" && ch == "'" {
                    let next = text.index(after: idx)
                    if next < text.endIndex && text[next] == "'" {
                        current.append("'")
                        idx = text.index(after: next)
                        continue
                    }
                    quoteChar = nil
                } else if ch == q {
                    quoteChar = nil
                }
                idx = text.index(after: idx)
                continue
            }
            if (ch == "\"" || ch == "'") && (current.isEmpty || current.last?.isWhitespace == true || current.last == ":" || current.last == "," || current.last == "[" || current.last == "{") {
                quoteChar = ch
                current.append(ch)
                idx = text.index(after: idx)
                continue
            }
            if ch == "[" || ch == "{" {
                bracketDepth += 1
                current.append(ch)
                idx = text.index(after: idx)
                continue
            }
            if ch == "]" || ch == "}" {
                bracketDepth = max(0, bracketDepth - 1)
                current.append(ch)
                idx = text.index(after: idx)
                continue
            }
            if ch == "," && bracketDepth == 0 {
                parts.append(current.trimmingCharacters(in: .whitespaces))
                current = ""
                idx = text.index(after: idx)
                continue
            }
            current.append(ch)
            idx = text.index(after: idx)
        }
        let tail = current.trimmingCharacters(in: .whitespaces)
        if !tail.isEmpty { parts.append(tail) }
        return parts
    }

    private static func splitYAMLKeyValue(_ line: String) -> (String, String)? {
        var inSingle = false
        var inDouble = false
        var escaped = false
        var colonIdx: String.Index?
        var idx = line.startIndex
        while idx < line.endIndex {
            let ch = line[idx]
            if escaped {
                escaped = false
            } else if inDouble {
                if ch == "\\" { escaped = true }
                else if ch == "\"" { inDouble = false }
            } else if inSingle {
                if ch == "'" {
                    let next = line.index(after: idx)
                    if next < line.endIndex && line[next] == "'" {
                        idx = next
                    } else {
                        inSingle = false
                    }
                }
            } else {
                if ch == "\"" { inDouble = true }
                else if ch == "'" { inSingle = true }
                else if ch == ":" {
                    colonIdx = idx
                    break
                }
            }
            idx = line.index(after: idx)
        }
        guard let colonIdx else { return nil }
        let rawKey = String(line[..<colonIdx]).trimmingCharacters(in: .whitespaces)
        let key = unquoteYAML(rawKey)
        guard !key.isEmpty else { return nil }
        let val = String(line[line.index(after: colonIdx)...]).trimmingCharacters(in: .whitespaces)
        return (key, val)
    }

    private static func parseYAMLScalarOrInlineArray(_ raw: String) -> Any {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
            let inner = String(trimmed.dropFirst().dropLast())
            return splitTopLevelCommas(inner).map { unquoteYAML($0) }.filter { !$0.isEmpty }
        }
        if (trimmed.hasPrefix("\"") && trimmed.hasSuffix("\"")) ||
           (trimmed.hasPrefix("'") && trimmed.hasSuffix("'")) {
            return unquoteYAML(trimmed)
        }
        if trimmed.lowercased() == "true" { return true }
        if trimmed.lowercased() == "false" { return false }
        if let intVal = Int(trimmed) { return intVal }
        return trimmed
    }

    private static func unquoteYAML(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespaces)
        if t.count >= 2, t.hasPrefix("\""), t.hasSuffix("\"") {
            let inner = String(t.dropFirst().dropLast())
            var out = ""
            out.reserveCapacity(inner.count)
            var escaped = false
            for ch in inner {
                if escaped {
                    switch ch {
                    case "\"": out.append("\"")
                    case "\\": out.append("\\")
                    case "n": out.append("\n")
                    case "r": out.append("\r")
                    case "t": out.append("\t")
                    default: out.append(ch)
                    }
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else {
                    out.append(ch)
                }
            }
            if escaped { out.append("\\") }
            return out
        }
        if t.count >= 2, t.hasPrefix("'"), t.hasSuffix("'") {
            return String(t.dropFirst().dropLast()).replacingOccurrences(of: "''", with: "'")
        }
        return t
    }

    private static func stripYAMLComment(_ line: String) -> String {
        var quote: Character?
        var escaped = false
        var prevSpace = true
        var canStartQuote = true
        var idx = line.startIndex
        while idx < line.endIndex {
            let ch = line[idx]
            if let q = quote {
                if q == "\"" {
                    if escaped {
                        escaped = false
                    } else if ch == "\\" {
                        escaped = true
                    } else if ch == "\"" {
                        quote = nil
                    }
                } else if ch == "'" {
                    let next = line.index(after: idx)
                    if next < line.endIndex && line[next] == "'" {
                        idx = line.index(after: next)
                        prevSpace = false
                        canStartQuote = false
                        continue
                    }
                    quote = nil
                }
                prevSpace = false
                canStartQuote = false
                idx = line.index(after: idx)
                continue
            }
            if canStartQuote && (ch == "\"" || ch == "'") {
                quote = ch
                escaped = false
                prevSpace = false
                canStartQuote = false
                idx = line.index(after: idx)
                continue
            }
            if ch == "#" && prevSpace {
                return String(line[..<idx])
            }
            prevSpace = ch.isWhitespace
            canStartQuote = ch.isWhitespace || ch == ":" || ch == "," || ch == "[" || ch == "{"
            idx = line.index(after: idx)
        }
        return line
    }

    // MARK: - Helpers

    private static func decodeBase64Flexible(_ raw: String) -> String? {
        var clean = raw
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            .trimmingCharacters(in: .whitespaces)
        let rem = clean.count % 4
        if rem != 0 {
            clean += String(repeating: "=", count: 4 - rem)
        }
        guard let data = Data(base64Encoded: clean) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func intValue(_ raw: Any?) -> Int? {
        if let n = raw as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() { return nil }
        if let i = raw as? Int { return i }
        if let n = raw as? NSNumber {
            let d = n.doubleValue
            guard d.isFinite, d >= Double(Int.min), d < Double(Int.max) else { return nil }
            return Int(d)
        }
        if let s = raw as? String { return Int(s.trimmingCharacters(in: .whitespaces)) }
        return nil
    }

    private static func stringValue(_ raw: Any?) -> String? {
        if let s = raw as? String { return s }
        if let b = raw as? Bool { return b ? "true" : "false" }
        if let i = raw as? Int { return String(i) }
        if let n = raw as? NSNumber { return n.stringValue }
        return nil
    }

    private static func boolValue(_ raw: Any?) -> Bool? {
        if let b = raw as? Bool { return b }
        if let n = raw as? NSNumber { return n.boolValue }
        if let s = raw as? String { return parseOptionalBoolString(s) }
        return nil
    }

    private static func parseOptionalBoolString(_ s: String) -> Bool? {
        switch s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "1", "true", "yes", "on": return true
        case "0", "false", "no", "off": return false
        default: return nil
        }
    }

    private static func parseBoolString(_ s: String) -> Bool {
        parseOptionalBoolString(s) ?? false
    }

    private static func stringArray(_ raw: Any?) -> [String]? {
        if let arr = raw as? [String] { return arr }
        if let arr = raw as? [Any] {
            return arr.compactMap { $0 as? String }
        }
        return nil
    }

    static func parseDurationSeconds(_ raw: Any?) -> Int? {
        let maxDuration = 86_400
        func clampPositive(_ value: Int) -> Int? {
            guard value > 0 else { return nil }
            return min(value, maxDuration)
        }
        if let n = raw as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() { return nil }
        if let i = raw as? Int { return clampPositive(i) }
        if let n = raw as? NSNumber {
            let d = n.doubleValue
            guard d.isFinite, d > 0 else { return nil }
            return d >= Double(maxDuration) ? maxDuration : clampPositive(Int(d))
        }
        guard let s = (raw as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !s.isEmpty else {
            return nil
        }
        if let i = Int(s) { return clampPositive(i) }
        if s.hasSuffix("ms"), let ms = Int(s.dropLast(2)), ms > 0 {
            return clampPositive(max(1, ms / 1000))
        }
        if s.hasSuffix("s"), let secs = Int(s.dropLast(1)) {
            return clampPositive(secs)
        }
        if s.hasSuffix("m"), let mins = Int(s.dropLast(1)), mins > 0 {
            let (prod, overflow) = mins.multipliedReportingOverflow(by: 60)
            return overflow ? maxDuration : clampPositive(prod)
        }
        if s.hasSuffix("h"), let hrs = Int(s.dropLast(1)), hrs > 0 {
            let (prod, overflow) = hrs.multipliedReportingOverflow(by: 3600)
            return overflow ? maxDuration : clampPositive(prod)
        }
        return nil
    }
}
