import Foundation

/// Downloads and parses remote split-routing rule subscriptions in multiple formats:
/// - Single-region MaxMind Country.mmdb (e.g. Hackl0us/GeoIP2-CN/Country.mmdb) with multi-country circuit breaker
/// - Clash classical YAML (payload: - DOMAIN-SUFFIX,xxx / - IP-CIDR,xxx)
/// - Quantumult X .list / .conf (HOST, HOST-SUFFIX, HOST-KEYWORD, IP-CIDR)
/// - Plain-text CIDR / domain lists (e.g. CN-ip-cidr.txt)
enum SplitRuleFetcher {
    static let maxBytes = 15 * 1024 * 1024
    /// Safety circuit-breaker: reject any single MMDB rule subscription covering > 50% of the entire IPv4 space.
    private static let maxSafeIPv4Addresses: UInt64 = 1 << 31

    /// Returns ordered fallback mirror URLs for well-known CDNs when the primary host fails to connect or returns non-2xx.
    static func fallbackURLs(for urlString: String) -> [String] {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("https://cdn.jsdelivr.net/gh/") {
            let suffix = String(trimmed.dropFirst("https://cdn.jsdelivr.net/gh/".count))
            return [
                "https://fastly.jsdelivr.net/gh/\(suffix)",
                "https://testingcf.jsdelivr.net/gh/\(suffix)"
            ]
        }
        if trimmed.hasPrefix("https://ruleset-mirror.skk.moe/") {
            let suffix = String(trimmed.dropFirst("https://ruleset-mirror.skk.moe/".count))
            return ["https://ruleset.skk.moe/\(suffix)"]
        }
        return []
    }

    private static func downloadBounded(url: URL) async throws -> Data {
        var request = URLRequest(url: url)
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        // Bounded streaming: the byte limit is enforced while the body arrives, so an
        // oversized or endless response can never be fully buffered first.
        let holder = LockedBox<BoundedRuleDownload?>(nil)
        return try await withTaskCancellationHandler(operation: {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                let download = BoundedRuleDownload(limit: maxBytes) { result in
                    holder.set(nil)
                    continuation.resume(with: result)
                }
                holder.set(download)
                if Task.isCancelled {
                    download.cancel()
                } else {
                    download.start(request: request)
                }
            }
        }, onCancel: {
            holder.get()?.cancel()
        })
    }

    static func fetchAndParse(urlString: String) async throws -> ParsedRuleSet {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let primaryURL = URL(string: trimmed),
              let scheme = primaryURL.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else {
            throw WARPError.message("请输入有效的 http 或 https 规则链接。")
        }

        let candidates = [primaryURL] + fallbackURLs(for: trimmed).compactMap { URL(string: $0) }
        var downloaded: Data?
        var lastError: Error?
        for candidate in candidates {
            do {
                downloaded = try await downloadBounded(url: candidate)
                break
            } catch {
                if Task.isCancelled || error is CancellationError {
                    throw CancellationError()
                }
                lastError = error
            }
        }
        guard let data = downloaded else {
            throw lastError ?? WARPError.message("规则下载失败。")
        }

        let parsed: ParsedRuleSet
        if hasMMDBMarker(data) {
            parsed = try parseMaxMindMMDB(data)
        } else {
            parsed = try parseTextRules(data)
        }
        guard parsed.totalCount > 0 else {
            throw WARPError.message("订阅不包含可识别的分流规则，保留旧版。")
        }
        return parsed
    }

    // MARK: - Multi-format Text Parser (.list / .conf / .yaml / .txt)
    static func parseTextRules(_ data: Data) throws -> ParsedRuleSet {
        guard data.count <= SplitRuleIndex.maxBytes else { throw WARPError.message("规则订阅超过编译字节预算。") }
        let text = String(decoding: data, as: UTF8.self)
        var cidrs: [IPv4CIDR] = []
        var cidrs6: [SplitIPv6CIDR] = []
        var exact = Set<String>()
        var suffix = Set<String>()
        var keyword = Set<String>()
        var whitelist = Set<String>()

        var lines = 0
        var sourceRecords = 0
        var sourceBytes = 0
        var overflow = false
        text.enumerateLines { rawLine, stop in
            // Process one line at a time instead of allocating a substring array for the entire file.
            lines += 1
            if lines > 600_000 || rawLine.utf8.count > 16_384 { stop = true; overflow = true; return }
            sourceBytes += rawLine.utf8.count
            if sourceBytes > SplitRuleIndex.maxBytes { stop = true; overflow = true; return }
            let before = cidrs.count + cidrs6.count + exact.count + suffix.count + keyword.count
            Self.parseLine(rawLine, cidrs: &cidrs, cidrs6: &cidrs6, exact: &exact, suffix: &suffix, keyword: &keyword, whitelist: &whitelist)
            let after = cidrs.count + cidrs6.count + exact.count + suffix.count + keyword.count
            sourceRecords += after - before
            if sourceRecords > SplitRuleIndex.maxRules || keyword.count > SplitRuleIndex.maxKeywords || sourceBytes > SplitRuleIndex.maxBytes {
                stop = true; overflow = true
            }
        }
        guard !overflow else { throw WARPError.message("规则订阅超出行数、规则数、关键词数或字节预算。") }
        if !whitelist.isEmpty {
            exact.subtract(whitelist)
            suffix.subtract(whitelist)
        }
        return ParsedRuleSet(ipv4CIDRs: cidrs, ipv6CIDRs: cidrs6, exactDomains: Array(exact), domainSuffixes: Array(suffix), domainKeywords: Array(keyword))
    }

    private static func parseLine(_ rawLine: String, cidrs: inout [IPv4CIDR], cidrs6: inout [SplitIPv6CIDR], exact: inout Set<String>, suffix: inout Set<String>, keyword: inout Set<String>, whitelist: inout Set<String>) {
        var line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") || line.hasPrefix("//") || line.hasPrefix("!") || line.hasPrefix("[") {
            return
        }
        if line == "payload:" || line.hasPrefix("payload:") { return }

        // AdGuard / EasyList whitelist exception: @@||example.com^
        if line.hasPrefix("@@") {
            let rest = String(line.dropFirst(2))
            if let dom = parseAdGuardDomain(rest) { whitelist.insert(dom) }
            return
        }

        // Strip inline comments (space or tab prefixed; preserves :// URLs)
        if let commentIdx = [" #", "\t#"].compactMap({ line.range(of: $0)?.lowerBound }).min() {
            line = String(line[..<commentIdx])
        }
        if line.hasPrefix("//") { return }
        if let commentIdx = [" //", "\t//"].compactMap({ line.range(of: $0)?.lowerBound }).min() {
            line = String(line[..<commentIdx])
        }
        line = line.trimmingCharacters(in: .whitespacesAndNewlines)

        // Strip Clash YAML list prefix "- " and quotes
        if line.hasPrefix("- ") {
            line = String(line.dropFirst(2)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        line = line.trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
        if line.isEmpty { return }

        // AdGuard domain rule: ||ads.example.com^ (or ||ads.example.com^$important)
        if line.hasPrefix("||") {
            if let dom = parseAdGuardDomain(line) { suffix.insert(dom) }
            return
        }

        let parts = line.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        if parts.count >= 2 {
            let kind = parts[0].uppercased()
            let value = parts[1].trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
            switch kind {
            case "IP-CIDR", "IP-CIDR4":
                if let cidr = IPv4CIDR(cidrString: value) { cidrs.append(cidr) }
            case "IP-CIDR6", "IP6-CIDR":
                if let cidr6 = SplitIPv6CIDR(cidrString: value) { cidrs6.append(cidr6) }
            case "HOST", "DOMAIN":
                let clean = normalizeDomain(value)
                if !clean.isEmpty { exact.insert(clean) }
            case "HOST-SUFFIX", "DOMAIN-SUFFIX":
                let clean = normalizeDomain(value)
                if !clean.isEmpty { suffix.insert(clean) }
            case "HOST-KEYWORD", "DOMAIN-KEYWORD":
                let clean = value.lowercased()
                if !clean.isEmpty, clean.utf8.count <= 253 { keyword.insert(clean) }
            default:
                return
            }
        } else {
            // Hosts format: "0.0.0.0 ads.example.com" / "127.0.0.1 ads.example.com" / ":: ads.example.com"
            let tokens = line.split(whereSeparator: \.isWhitespace)
            if tokens.count >= 2, (tokens[0] == "0.0.0.0" || tokens[0] == "127.0.0.1" || tokens[0] == "::") {
                let clean = normalizeDomain(String(tokens[1]))
                if !clean.isEmpty && clean != "localhost" && clean != "localhost.localdomain" && clean != "broadcasthost" {
                    suffix.insert(clean)
                }
                return
            }
            // Bare CIDR (e.g., CN-ip-cidr.txt) or +.domain.com or bare domain (DOMAIN-SET)
            if let cidr = IPv4CIDR(cidrString: line) {
                cidrs.append(cidr)
            } else if line.contains(":"), let cidr6 = SplitIPv6CIDR(cidrString: line) {
                cidrs6.append(cidr6)
            } else if line.hasPrefix("+.") || line.hasPrefix(".") || line.hasPrefix("*.") {
                let clean = normalizeDomain(line.trimmingCharacters(in: CharacterSet(charactersIn: "+.*")))
                if !clean.isEmpty { suffix.insert(clean) }
            } else {
                let clean = normalizeDomain(line)
                if !clean.isEmpty { suffix.insert(clean) }
            }
        }
    }

    private static func parseAdGuardDomain(_ raw: String) -> String? {
        var s = raw
        if s.hasPrefix("||") { s = String(s.dropFirst(2)) }
        if let dollar = s.firstIndex(of: "$") { s = String(s[..<dollar]) }
        if let caret = s.firstIndex(of: "^") { s = String(s[..<caret]) }
        guard !s.contains("/"), !s.contains("*"), !s.contains(":") else { return nil }
        let clean = normalizeDomain(s)
        return clean.isEmpty ? nil : clean
    }

    private static func normalizeDomain(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        guard s.count >= 3, s.utf8.count <= 253, s.contains("."), !s.contains(" "), !s.contains("/"), !s.contains(":") else { return "" }
        // Exclude bare IPv4 strings from being treated as domains
        if s.allSatisfy({ $0.isNumber || $0 == "." }) { return "" }
        return s
    }

    // MARK: - Lightweight MaxMind MMDB IPv4 Extractor with Multi-Country Circuit Breaker

    private static let mmdbMarker: [UInt8] = [0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8)

    private static func findMMDBMetadataOffset(_ bytes: UnsafeBufferPointer<UInt8>) -> Int? {
        guard bytes.count > 64, bytes.count >= mmdbMarker.count else { return nil }
        let searchStart = max(0, bytes.count - 131_072)
        var i = bytes.count - mmdbMarker.count
        while i >= searchStart {
            if bytes[i] == 0xAB && bytes[i + 1] == 0xCD && bytes[i + 2] == 0xEF {
                var matched = true
                for j in 3..<mmdbMarker.count where bytes[i + j] != mmdbMarker[j] {
                    matched = false; break
                }
                if matched { return i + mmdbMarker.count }
            }
            i -= 1
        }
        return nil
    }

    private static func hasMMDBMarker(_ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return findMMDBMetadataOffset(bytes) != nil
        }
    }

    private static func parseMaxMindMMDB(_ data: Data) throws -> ParsedRuleSet {
        return try data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return try parseMaxMindMMDBBytes(bytes)
        }
    }

    private static func parseMaxMindMMDBBytes(_ bytes: UnsafeBufferPointer<UInt8>) throws -> ParsedRuleSet {
        guard let metaStart = findMMDBMetadataOffset(bytes) else {
            throw WARPError.message("不是有效的 MMDB 文件。")
        }

        let (nodeCount, recordSize, ipVersion) = parseMMDBMetadata(bytes: bytes, offset: metaStart)
        guard nodeCount > 0, nodeCount <= 4_000_000, recordSize == 24 || recordSize == 28 || recordSize == 32 else {
            throw WARPError.message("不支持的 MMDB 元数据格式。")
        }
        let nodeByteSize = (recordSize * 2) / 8
        let (treeSize, mulOverflow) = nodeCount.multipliedReportingOverflow(by: nodeByteSize)
        let (dataSectionStart, addOverflow) = treeSize.addingReportingOverflow(16)
        guard !mulOverflow, !addOverflow, dataSectionStart <= bytes.count else {
            throw WARPError.message("MMDB 文件结构损坏。")
        }

        // If IPv6 tree (ipVersion == 6), strictly walk 96 zero bits to reach IPv4-mapped root (::/96).
        // Never break early onto a shallower subtree.
        var rootNode = 0
        if ipVersion == 6 {
            for _ in 0..<96 {
                guard let next = readRecord(bytes: bytes, node: rootNode, bit: 0, recordSize: recordSize, nodeByteSize: nodeByteSize, dataSectionStart: dataSectionStart) else {
                    throw WARPError.message("MMDB 节点索引越界，规则文件可能已损坏。")
                }
                if next == nodeCount {
                    return ParsedRuleSet(ipv4CIDRs: [], exactDomains: [], domainSuffixes: [], domainKeywords: [])
                }
                if next > nodeCount {
                    throw WARPError.message("不支持的 MMDB 树结构（IPv4 映射区异常）。")
                }
                rootNode = next
            }
        }

        var cidrs: [IPv4CIDR] = []
        var totalIPCount: UInt64 = 0
        var leafISOCache: [Int: String] = [:]
        var distinctISOs = Set<String>()
        var stack: [(node: Int, prefix: UInt8, addr: UInt32)] = [(rootNode, 0, 0)]
        stack.reserveCapacity(128)

        var visits = 0
        while let (node, prefix, addr) = stack.popLast() {
            visits += 1
            guard visits <= 2_000_000, cidrs.count <= 600_000 else { throw WARPError.message("MMDB 遍历或结果数量超出预算。") }
            if node == nodeCount { continue } // empty leaf
            if node > nodeCount {
                if let iso = leafISOCache[node] {
                    if !iso.isEmpty { distinctISOs.insert(iso) }
                } else {
                    let relOffset = (node - nodeCount) - 16
                    let iso = extractISOCode(bytes: bytes, dataSectionStart: dataSectionStart, relativeOffset: relOffset) ?? ""
                    leafISOCache[node] = iso
                    if !iso.isEmpty { distinctISOs.insert(iso) }
                }
                if distinctISOs.count > 1 {
                    throw WARPError.message("检测到多国家全量 MMDB 库，已触发安全保护防止全网误走直连，请改用单地区规则链接（如 CN-ip-cidr.txt 或 GeoIP2-CN）。")
                }
                if prefix > 0 {
                    cidrs.append(IPv4CIDR(network: addr, prefix: prefix))
                    totalIPCount &+= UInt64(1) << UInt64(32 - prefix)
                    if totalIPCount > maxSafeIPv4Addresses {
                        throw WARPError.message("该 MMDB 规则覆盖超过 50% 的全网 IPv4 地址，已触发安全保护拦截，请改用单地区规则链接。")
                    }
                }
                continue
            }
            guard prefix < 32 else { continue }
            guard let left = readRecord(bytes: bytes, node: node, bit: 0, recordSize: recordSize, nodeByteSize: nodeByteSize, dataSectionStart: dataSectionStart),
                  let right = readRecord(bytes: bytes, node: node, bit: 1, recordSize: recordSize, nodeByteSize: nodeByteSize, dataSectionStart: dataSectionStart) else {
                throw WARPError.message("MMDB 节点索引越界，规则文件可能已损坏。")
            }
            let bitVal: UInt32 = UInt32(1) << UInt32(31 - prefix)
            stack.append((right, prefix + 1, addr | bitVal))
            stack.append((left, prefix + 1, addr))
        }

        return ParsedRuleSet(ipv4CIDRs: cidrs, exactDomains: [], domainSuffixes: [], domainKeywords: [])
    }

    /// Lightweight MMDB data-section walker that extracts the `iso_code` string for a data leaf.
    private static func extractISOCode(bytes: UnsafeBufferPointer<UInt8>, dataSectionStart: Int, relativeOffset: Int, depth: Int = 0) -> String? {
        var budget = 10_000
        return extractISOCode(bytes: bytes, dataSectionStart: dataSectionStart, relativeOffset: relativeOffset, depth: depth, budget: &budget)
    }

    private static func extractISOCode(bytes: UnsafeBufferPointer<UInt8>, dataSectionStart: Int, relativeOffset: Int, depth: Int, budget: inout Int) -> String? {
        guard depth < 6, relativeOffset >= 0, budget > 0 else { return nil }
        let (pos, overflow) = dataSectionStart.addingReportingOverflow(relativeOffset)
        guard !overflow, pos >= 0, pos < bytes.count else { return nil }
        let (iso, _) = scanForISOCode(bytes: bytes, dataSectionStart: dataSectionStart, pos: pos, depth: depth, budget: &budget)
        return iso
    }

    private static func scanForISOCode(bytes: UnsafeBufferPointer<UInt8>, dataSectionStart: Int, pos: Int, depth: Int, budget: inout Int) -> (String?, Int) {
        guard depth < 6, pos >= 0, pos < bytes.count, budget > 0 else { return (nil, bytes.count) }
        budget -= 1
        let ctrl = bytes[pos]
        var typeNum = Int(ctrl >> 5)
        var cursor = pos + 1

        if typeNum == 1 {
            // Pointer
            let ptrSize = Int((ctrl >> 3) & 0x03)
            let baseVal = Int(ctrl & 0x07)
            let targetRel: Int
            switch ptrSize {
            case 0:
                guard cursor < bytes.count else { return (nil, bytes.count) }
                targetRel = (baseVal << 8) | Int(bytes[cursor])
                cursor += 1
            case 1:
                guard cursor + 1 < bytes.count else { return (nil, bytes.count) }
                targetRel = (((baseVal << 16) | (Int(bytes[cursor]) << 8) | Int(bytes[cursor + 1])) + 2048)
                cursor += 2
            case 2:
                guard cursor + 2 < bytes.count else { return (nil, bytes.count) }
                targetRel = (((baseVal << 24) | (Int(bytes[cursor]) << 16) | (Int(bytes[cursor + 1]) << 8) | Int(bytes[cursor + 2])) + 526_336)
                cursor += 3
            default:
                guard cursor + 3 < bytes.count else { return (nil, bytes.count) }
                targetRel = (Int(bytes[cursor]) << 24) | (Int(bytes[cursor + 1]) << 16) | (Int(bytes[cursor + 2]) << 8) | Int(bytes[cursor + 3])
                cursor += 4
            }
            let iso = extractISOCode(bytes: bytes, dataSectionStart: dataSectionStart, relativeOffset: targetRel, depth: depth + 1, budget: &budget)
            return (iso, cursor)
        }

        if typeNum == 0 {
            guard cursor < bytes.count else { return (nil, bytes.count) }
            typeNum = Int(bytes[cursor]) + 7
            cursor += 1
        }

        var size = Int(ctrl & 0x1F)
        if size == 29 {
            guard cursor < bytes.count else { return (nil, bytes.count) }
            size = 29 + Int(bytes[cursor]); cursor += 1
        } else if size == 30 {
            guard cursor + 1 < bytes.count else { return (nil, bytes.count) }
            size = 285 + ((Int(bytes[cursor]) << 8) | Int(bytes[cursor + 1])); cursor += 2
        } else if size == 31 {
            guard cursor + 2 < bytes.count else { return (nil, bytes.count) }
            size = 65_821 + ((Int(bytes[cursor]) << 16) | (Int(bytes[cursor + 1]) << 8) | Int(bytes[cursor + 2])); cursor += 3
        }

        switch typeNum {
        case 7: // Map
            for _ in 0..<size {
                guard cursor < bytes.count, budget > 0 else { break }
                let (keyStr, afterKey) = readStringValue(bytes: bytes, dataSectionStart: dataSectionStart, pos: cursor, depth: depth + 1, budget: &budget)
                cursor = afterKey
                if keyStr == "iso_code" {
                    let (valStr, afterVal) = readStringValue(bytes: bytes, dataSectionStart: dataSectionStart, pos: cursor, depth: depth + 1, budget: &budget)
                    if let valStr, !valStr.isEmpty { return (valStr.uppercased(), afterVal) }
                    cursor = afterVal
                } else {
                    let (nestedISO, afterVal) = scanForISOCode(bytes: bytes, dataSectionStart: dataSectionStart, pos: cursor, depth: depth + 1, budget: &budget)
                    if let nestedISO { return (nestedISO, afterVal) }
                    cursor = afterVal
                }
            }
            return (nil, cursor)
        case 11: // Array
            for _ in 0..<size {
                guard cursor < bytes.count, budget > 0 else { break }
                let (nestedISO, nextPos) = scanForISOCode(bytes: bytes, dataSectionStart: dataSectionStart, pos: cursor, depth: depth + 1, budget: &budget)
                if let nestedISO { return (nestedISO, nextPos) }
                cursor = nextPos
            }
            return (nil, cursor)
        case 14: // Boolean (size encodes value, 0 payload bytes)
            return (nil, cursor)
        default:
            let safeNext = (size >= 0 && size <= bytes.count - cursor) ? (cursor + size) : bytes.count
            return (nil, safeNext)
        }
    }

    private static func readStringValue(bytes: UnsafeBufferPointer<UInt8>, dataSectionStart: Int, pos: Int, depth: Int, budget: inout Int) -> (String?, Int) {
        guard depth < 6, pos >= 0, pos < bytes.count, budget > 0 else { return (nil, bytes.count) }
        budget -= 1
        let ctrl = bytes[pos]
        var typeNum = Int(ctrl >> 5)
        var cursor = pos + 1
        if typeNum == 1 {
            let ptrSize = Int((ctrl >> 3) & 0x03)
            let baseVal = Int(ctrl & 0x07)
            let targetRel: Int
            switch ptrSize {
            case 0:
                guard cursor < bytes.count else { return (nil, bytes.count) }
                targetRel = (baseVal << 8) | Int(bytes[cursor]); cursor += 1
            case 1:
                guard cursor + 1 < bytes.count else { return (nil, bytes.count) }
                targetRel = (((baseVal << 16) | (Int(bytes[cursor]) << 8) | Int(bytes[cursor + 1])) + 2048); cursor += 2
            case 2:
                guard cursor + 2 < bytes.count else { return (nil, bytes.count) }
                targetRel = (((baseVal << 24) | (Int(bytes[cursor]) << 16) | (Int(bytes[cursor + 1]) << 8) | Int(bytes[cursor + 2])) + 526_336); cursor += 3
            default:
                guard cursor + 3 < bytes.count else { return (nil, bytes.count) }
                targetRel = (Int(bytes[cursor]) << 24) | (Int(bytes[cursor + 1]) << 16) | (Int(bytes[cursor + 2]) << 8) | Int(bytes[cursor + 3]); cursor += 4
            }
            guard targetRel >= 0 else { return (nil, cursor) }
            let (targetPos, overflow) = dataSectionStart.addingReportingOverflow(targetRel)
            guard !overflow, targetPos >= 0, targetPos < bytes.count else { return (nil, cursor) }
            let (s, _) = readStringValue(bytes: bytes, dataSectionStart: dataSectionStart, pos: targetPos, depth: depth + 1, budget: &budget)
            return (s, cursor)
        }
        if typeNum == 0 {
            guard cursor < bytes.count else { return (nil, bytes.count) }
            typeNum = Int(bytes[cursor]) + 7; cursor += 1
        }
        var size = Int(ctrl & 0x1F)
        if size == 29 {
            guard cursor < bytes.count else { return (nil, bytes.count) }
            size = 29 + Int(bytes[cursor]); cursor += 1
        } else if size == 30 {
            guard cursor + 1 < bytes.count else { return (nil, bytes.count) }
            size = 285 + ((Int(bytes[cursor]) << 8) | Int(bytes[cursor + 1])); cursor += 2
        } else if size == 31 {
            guard cursor + 2 < bytes.count else { return (nil, bytes.count) }
            size = 65_821 + ((Int(bytes[cursor]) << 16) | (Int(bytes[cursor + 1]) << 8) | Int(bytes[cursor + 2])); cursor += 3
        }
        if typeNum == 2, size >= 0, size <= bytes.count - cursor {
            let str = String(decoding: bytes[cursor..<(cursor + size)], as: UTF8.self)
            return (str, cursor + size)
        }
        if typeNum == 14 { return (nil, cursor) }
        let safeNext = (size >= 0 && size <= bytes.count - cursor) ? (cursor + size) : bytes.count
        return (nil, safeNext)
    }

    private static func readRecord(bytes: UnsafeBufferPointer<UInt8>, node: Int, bit: Int, recordSize: Int, nodeByteSize: Int, dataSectionStart: Int) -> Int? {
        guard node >= 0, nodeByteSize > 0 else { return nil }
        let (base, overflow) = node.multipliedReportingOverflow(by: nodeByteSize)
        guard !overflow, base >= 0, base + nodeByteSize <= dataSectionStart, base + nodeByteSize <= bytes.count else { return nil }
        switch recordSize {
        case 24:
            let o = base + bit * 3
            return (Int(bytes[o]) << 16) | (Int(bytes[o + 1]) << 8) | Int(bytes[o + 2])
        case 28:
            let mid = Int(bytes[base + 3])
            if bit == 0 {
                return ((mid & 0xF0) << 20) | (Int(bytes[base]) << 16) | (Int(bytes[base + 1]) << 8) | Int(bytes[base + 2])
            } else {
                return ((mid & 0x0F) << 24) | (Int(bytes[base + 4]) << 16) | (Int(bytes[base + 5]) << 8) | Int(bytes[base + 6])
            }
        case 32:
            let o = base + bit * 4
            return (Int(bytes[o]) << 24) | (Int(bytes[o + 1]) << 16) | (Int(bytes[o + 2]) << 8) | Int(bytes[o + 3])
        default:
            return nil
        }
    }

    /// Minimal MMDB metadata extractor for `node_count`, `record_size`, and `ip_version`.
    private static func parseMMDBMetadata(bytes: UnsafeBufferPointer<UInt8>, offset: Int) -> (Int, Int, Int) {
        var nodeCount = 0
        var recordSize = 0
        var ipVersion = 4
        let keys: [(String, (Int) -> Void)] = [
            ("node_count", { nodeCount = $0 }),
            ("record_size", { recordSize = $0 }),
            ("ip_version", { ipVersion = $0 })
        ]
        for (key, setter) in keys {
            let keyBytes = Array(key.utf8)
            var i = offset
            while i + keyBytes.count + 2 < bytes.count {
                var match = true
                for j in 0..<keyBytes.count where bytes[i + j] != keyBytes[j] {
                    match = false; break
                }
                if match {
                    let valPos = i + keyBytes.count
                    let ctrl = bytes[valPos]
                    let typeNum = ctrl >> 5
                    let size = Int(ctrl & 0x1F)
                    // uint16 (5), uint32 (6)
                    if (typeNum == 5 || typeNum == 6), size <= 4, valPos + 1 + size <= bytes.count {
                        var v = 0
                        for k in 0..<size { v = (v << 8) | Int(bytes[valPos + 1 + k]) }
                        setter(v)
                    }
                    break
                }
                i += 1
            }
        }
        return (nodeCount, recordSize, ipVersion)
    }
}

/// Streams a rule subscription body while enforcing a hard byte ceiling.
/// Uses a data delegate rather than `URLSession.bytes`, because consuming that
/// AsyncSequence element-by-element suspends once per byte.
private final class BoundedRuleDownload: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let limit: Int
    private let completion: (Result<Data, Error>) -> Void
    private var session: URLSession?
    private var buffer = Data()
    private var status = -1
    private var settled = false
    private let lock = NSLock()

    init(limit: Int, completion: @escaping (Result<Data, Error>) -> Void) {
        self.limit = limit
        self.completion = completion
    }

    func start(request: URLRequest) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 45
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        lock.lock()
        if settled {
            lock.unlock()
            session.invalidateAndCancel()
            return
        }
        self.session = session
        lock.unlock()
        session.dataTask(with: request).resume()
    }

    func cancel() {
        settle(.failure(CancellationError()))
    }

    private var tooLarge: Error { WARPError.message("规则文件超过 15 MB 限制。") }

    /// Invalidates the session exactly once; the session strongly retains this delegate,
    /// so this call is also what releases the download.
    private func settle(_ result: Result<Data, Error>) {
        lock.lock()
        if settled { lock.unlock(); return }
        settled = true
        let session = self.session
        self.session = nil
        self.buffer = Data()
        lock.unlock()
        session?.invalidateAndCancel()
        completion(result)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let code = (response as? HTTPURLResponse)?.statusCode ?? -1
        lock.lock()
        status = code
        lock.unlock()
        guard (200..<300).contains(code) else {
            completionHandler(.cancel)
            settle(.failure(WARPError.message("规则下载失败（HTTP \(code)）。")))
            return
        }
        if response.expectedContentLength > Int64(limit) {
            completionHandler(.cancel)
            settle(.failure(tooLarge))
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        let overflowing = settled || data.count > limit - buffer.count
        if !overflowing { buffer.append(data) }
        lock.unlock()
        if overflowing { settle(.failure(tooLarge)) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error { settle(.failure(error)); return }
        lock.lock()
        let code = status
        let body = buffer
        lock.unlock()
        guard (200..<300).contains(code) else {
            settle(.failure(WARPError.message("规则下载失败（HTTP \(code)）。")))
            return
        }
        if body.isEmpty {
            settle(.failure(WARPError.message("规则文件为空或超过 15 MB 限制。")))
        } else {
            settle(.success(body))
        }
    }
}
