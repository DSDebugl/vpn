import CryptoKit
import Darwin
import Foundation

/// IPv6 CIDR entry stored in big-endian network byte order (16 bytes + 1 byte prefix).
struct SplitIPv6CIDR: Codable, Equatable, Hashable, Sendable {
    let addressBytes: [UInt8]
    let prefix: UInt8

    private static func maskedBytes(_ bytes: [UInt8], prefix: UInt8) -> [UInt8] {
        var out = bytes
        let fullBytes = Int(prefix / 8)
        let remBits = Int(prefix % 8)
        if fullBytes < 16 {
            if remBits > 0 {
                let mask = UInt8(0xFF) << UInt8(8 - remBits)
                out[fullBytes] &= mask
                for idx in (fullBytes + 1)..<16 { out[idx] = 0 }
            } else {
                for idx in fullBytes..<16 { out[idx] = 0 }
            }
        }
        return out
    }

    init?(addressBytes: [UInt8], prefix: UInt8) {
        guard addressBytes.count == 16, prefix <= 128 else { return nil }
        self.addressBytes = Self.maskedBytes(addressBytes, prefix: prefix)
        self.prefix = prefix
    }

    init?(cidrString: String) {
        let trimmed = cidrString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return nil }
        let ipStr = String(parts[0])
        guard !ipStr.isEmpty else { return nil }
        let prefixVal: UInt8
        if parts.count == 2 {
            guard !parts[1].isEmpty, let p = UInt8(parts[1]), p <= 128 else { return nil }
            prefixVal = p
        } else {
            prefixVal = 128
        }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, ipStr, &addr) == 1 else { return nil }
        let raw = withUnsafeBytes(of: &addr) { Array($0) }
        self.init(addressBytes: raw, prefix: prefixVal)
    }

    enum CodingKeys: String, CodingKey {
        case addressBytes, prefix
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let raw = try c.decode([UInt8].self, forKey: .addressBytes)
        let p = try c.decode(UInt8.self, forKey: .prefix)
        guard raw.count == 16, p <= 128 else {
            throw DecodingError.dataCorruptedError(forKey: .addressBytes, in: c, debugDescription: "Invalid SplitIPv6CIDR bytes or prefix")
        }
        self.addressBytes = Self.maskedBytes(raw, prefix: p)
        self.prefix = p
    }

    var destinationAddressString: String? {
        guard addressBytes.count == 16 else { return nil }
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { dst in
            dst.copyBytes(from: addressBytes)
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(buf.count)) != nil else { return nil }
        return String(cString: buf)
    }

    func contains(_ ipv6: Data) -> Bool {
        guard ipv6.count == 16, addressBytes.count == 16, prefix <= 128 else { return false }
        let fullBytes = Int(prefix / 8)
        let remBits = Int(prefix % 8)
        let base = ipv6.startIndex
        for idx in 0..<fullBytes {
            if ipv6[ipv6.index(base, offsetBy: idx)] != addressBytes[idx] { return false }
        }
        if remBits > 0 && fullBytes < 16 {
            let mask = UInt8(0xFF) << UInt8(8 - remBits)
            if (ipv6[ipv6.index(base, offsetBy: fullBytes)] & mask) != (addressBytes[fullBytes] & mask) {
                return false
            }
        }
        return true
    }
}

/// Ordered IP/CIDR rule group carrying native `outboundID: UInt16` and `fallbackPolicy` in DSVPNR03.
struct SplitIPGroup: Codable, Equatable, Sendable {
    let action: RuleAction
    var outboundID: UInt16 = 0
    var fallbackPolicy: UInt8 = 0
    let ipv4: [IPv4CIDR]
    let ipv6: [SplitIPv6CIDR]

    init(
        action: RuleAction,
        outboundID: UInt16 = 0,
        fallbackPolicy: UInt8 = 0,
        ipv4: [IPv4CIDR] = [],
        ipv6: [SplitIPv6CIDR] = []
    ) {
        self.action = action
        self.outboundID = outboundID
        self.fallbackPolicy = fallbackPolicy
        self.ipv4 = ipv4
        self.ipv6 = ipv6
    }
}

/// Subscription order is policy: an earlier suffix can beat a later exact match.
struct SplitDomainGroup: Codable, Sendable {
    let action: RuleAction
    var outboundID: UInt16 = 0
    var fallbackPolicy: UInt8 = 0
    let exact: [String]
    let suffix: [String]
    let keyword: [String]

    /// Legacy compatibility bridge for views/tests referencing `outboundSlot: UInt8`.
    var outboundSlot: UInt8 {
        get { UInt8(clamping: outboundID) }
        set { outboundID = UInt16(newValue) }
    }

    enum CodingKeys: String, CodingKey {
        case action, outboundID, outboundSlot, fallbackPolicy, exact, suffix, keyword
    }

    init(
        action: RuleAction,
        outboundID: UInt16 = 0,
        fallbackPolicy: UInt8 = 0,
        exact: [String],
        suffix: [String],
        keyword: [String]
    ) {
        self.action = action
        self.outboundID = outboundID
        self.fallbackPolicy = fallbackPolicy
        self.exact = exact
        self.suffix = suffix
        self.keyword = keyword
    }

    init(
        action: RuleAction,
        outboundSlot: UInt8,
        fallbackPolicy: UInt8 = 0,
        exact: [String],
        suffix: [String],
        keyword: [String]
    ) {
        self.action = action
        self.outboundID = UInt16(outboundSlot)
        self.fallbackPolicy = fallbackPolicy
        self.exact = exact
        self.suffix = suffix
        self.keyword = keyword
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        action = try c.decode(RuleAction.self, forKey: .action)
        if let oid = try c.decodeIfPresent(UInt16.self, forKey: .outboundID) {
            outboundID = oid
        } else if let legacySlot = try c.decodeIfPresent(UInt8.self, forKey: .outboundSlot) {
            outboundID = UInt16(legacySlot)
        } else {
            outboundID = 0
        }
        fallbackPolicy = try c.decodeIfPresent(UInt8.self, forKey: .fallbackPolicy) ?? 0
        exact = try c.decode([String].self, forKey: .exact)
        suffix = try c.decode([String].self, forKey: .suffix)
        keyword = try c.decode([String].self, forKey: .keyword)
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(action, forKey: .action)
        try c.encode(outboundID, forKey: .outboundID)
        try c.encode(UInt8(clamping: outboundID), forKey: .outboundSlot)
        try c.encode(fallbackPolicy, forKey: .fallbackPolicy)
        try c.encode(exact, forKey: .exact)
        try c.encode(suffix, forKey: .suffix)
        try c.encode(keyword, forKey: .keyword)
    }
}

/// One immutable file. Scalar integers are little endian; DSVPNR03 IPv4/IPv6 CIDR addresses are big endian.
/// Header = magic (`DSVPNR03` or legacy `DSVPNR02`) + raw SHA256(body).
/// Body = FINAL, 3 length-prefixed (`u32 LE`) display names, IP groups (R03) or 3 CIDR tables (R02), then ordered domain groups.
/// Each domain table has N+1 relative offsets followed by a contiguous UTF8 blob.
/// Readers own the old mapping across atomic renames; never mutate published inodes.
final class SplitRuleIndex: @unchecked Sendable {
    static let filename = "policy-v2.idx"
    static let maxRules = 2_000_000
    static let maxGroups = 1024
    static let maxBytes = 16 * 1024 * 1024
    static let maxKeywords = 65_536
    private static let magicR02 = Data("DSVPNR02".utf8)
    private static let magicR03 = Data("DSVPNR03".utf8)
    private static let actions: [RuleAction] = [.direct, .proxy, .reject]
    private static func slot(_ a: RuleAction) -> Int { a == .direct ? 0 : a == .proxy ? 1 : 2 }
    private struct Table { let count: Int; let offsets: Int; let blob: Int }
    private struct Group { let action: RuleAction; let outboundID: UInt16; let fallbackPolicy: UInt8; let tables: [Table] }

    private let bytes: Data
    let revision: String
    let finalAction: RuleAction
    let names: [String]
    let formatVersion: UInt8
    private let ipv4ByAction: [[IPv4CIDR]]
    private let ipGroups: [SplitIPGroup]
    private let groups: [Group]
    let hasProtectedDomainRules: Bool

    enum Failure: LocalizedError {
        case invalid, budget
        var errorDescription: String? { self == .invalid ? "分流索引损坏或版本不兼容。" : "规则超过索引容量或路由预算；保留原策略。" }
    }

    private static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func currentRevision(at url: URL) throws -> String {
        let f = try FileHandle(forReadingFrom: url); defer { try? f.close() }
        guard let header = try f.read(upToCount: 40),
              header.count == 40,
              header.starts(with: magicR03) || header.starts(with: magicR02)
        else { throw Failure.invalid }
        return hex(header.dropFirst(8))
    }

    /// Durable crash-safe atomic write (`temp` -> `write` -> `fsync` -> `rename` -> dir `fsync`).
    static func writeAtomically(_ data: Data, to destination: URL) throws {
        let dir = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        let tmpURL = dir.appendingPathComponent(".\(destination.lastPathComponent).tmp-\(UUID().uuidString)")
        let fd = open(tmpURL.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var writeSucceeded = false
        defer {
            close(fd)
            if !writeSucceeded {
                try? FileManager.default.removeItem(at: tmpURL)
            }
        }
        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var written = 0
            while written < rawBuf.count {
                let n = Darwin.write(fd, base.advanced(by: written), rawBuf.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
                }
                written += n
            }
        }
        if fsync(fd) != 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        if rename(tmpURL.path, destination.path) != 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        writeSucceeded = true
        try? FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: destination.path
        )
        let dirFD = open(dir.path, O_RDONLY)
        if dirFD >= 0 {
            _ = fsync(dirFD)
            close(dirFD)
        }
    }

    convenience init(url: URL, verifyDigest: Bool = true) throws {
        try self.init(data: Data(contentsOf: url, options: .alwaysMapped), verifyDigest: verifyDigest)
    }

    private static func word16(_ data: Data, _ i: Int) -> UInt16 {
        data.withUnsafeBytes { UInt16(littleEndian: $0.loadUnaligned(fromByteOffset: i, as: UInt16.self)) }
    }

    private static func word(_ data: Data, _ i: Int) -> UInt32 {
        data.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: i, as: UInt32.self)) }
    }

    private static func wordBE(_ data: Data, _ i: Int) -> UInt32 {
        data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: i, as: UInt32.self)) }
    }

    init(data: Data, verifyDigest: Bool = true) throws {
        guard data.startIndex == 0, data.count >= 40, data.count <= Self.maxBytes else { throw Failure.invalid }
        let isR03: Bool
        if data.starts(with: Self.magicR03) {
            isR03 = true
        } else if data.starts(with: Self.magicR02) {
            isR03 = false
        } else {
            throw Failure.invalid
        }
        formatVersion = isR03 ? 3 : 2

        if verifyDigest {
            var h = SHA256()
            data.withUnsafeBytes { h.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[40...])) }
            let digest = h.finalize()
            guard data[8..<40].elementsEqual(digest) else { throw Failure.invalid }
            revision = Self.hex(digest)
        } else {
            revision = Self.hex(data[8..<40])
        }
        bytes = data
        var p = 40, records = 0, keywords = 0
        func take(_ n: Int) throws -> Int {
            guard n >= 0, n <= data.count - p else { throw Failure.invalid }
            defer { p += n }; return p
        }
        func u16() throws -> UInt16 { Self.word16(data, try take(2)) }
        func u32() throws -> Int { Int(Self.word(data, try take(4))) }
        func action() throws -> RuleAction {
            let v = Int(data[try take(1)]); guard v < 3 else { throw Failure.invalid }; return Self.actions[v]
        }
        func count() throws -> Int {
            let n = try u32(); records += n; guard records <= Self.maxRules * 2 else { throw Failure.budget }; return n
        }

        finalAction = try action()
        names = try (0..<3).map { _ in
            let n = try u32(); guard n <= 1024 else { throw Failure.invalid }
            let s = try take(n); guard let name = String(bytes: data[s..<s+n], encoding: .utf8) else { throw Failure.invalid }; return name
        }

        var parsedIPGroups: [SplitIPGroup] = []
        var byActionIntervals: [[(UInt32, UInt32)]] = [[], [], []]

        if isR03 {
            let ipGroupCount = try u32()
            guard ipGroupCount <= Self.maxGroups else { throw Failure.budget }
            for _ in 0..<ipGroupCount {
                let a = try action()
                let outboundID = try u16()
                let fallbackPolicy = data[try take(1)]

                let v4Count = try count()
                let v4Start = try take(v4Count * 5)
                var v4List: [IPv4CIDR] = []
                v4List.reserveCapacity(v4Count)
                for j in 0..<v4Count {
                    let i = v4Start + j * 5
                    let ip = Self.wordBE(data, i)
                    let prefix = data[i + 4]
                    guard prefix <= 32 else { throw Failure.invalid }
                    v4List.append(IPv4CIDR(network: ip, prefix: prefix))
                }

                let v6Count = try count()
                let v6Start = try take(v6Count * 17)
                var v6List: [SplitIPv6CIDR] = []
                v6List.reserveCapacity(v6Count)
                for j in 0..<v6Count {
                    let i = v6Start + j * 17
                    let raw = Array(data[i..<(i + 16)])
                    let prefix = data[i + 16]
                    guard let c6 = SplitIPv6CIDR(addressBytes: raw, prefix: prefix) else { throw Failure.invalid }
                    v6List.append(c6)
                }

                parsedIPGroups.append(SplitIPGroup(
                    action: a,
                    outboundID: a == .proxy ? outboundID : 0,
                    fallbackPolicy: fallbackPolicy,
                    ipv4: v4List,
                    ipv6: v6List
                ))

                if !v4List.isEmpty {
                    byActionIntervals[Self.slot(a)].append(contentsOf: IPv4CIDR.normalizedIntervals(from: v4List))
                }
            }
            ipv4ByAction = byActionIntervals.map { IPv4CIDR.compactIntervals($0, maxCount: .max) }
        } else {
            var legacyPerAction: [[IPv4CIDR]] = []
            for actIdx in 0..<3 {
                let n = try count(), s = try take(n * 5)
                var last: UInt32?
                var list: [IPv4CIDR] = []
                list.reserveCapacity(n)
                for j in 0..<n {
                    let i = s + j * 5, ip = Self.word(data, i), prefix = data[i + 4]
                    guard prefix <= 32 else { throw Failure.invalid }
                    let c = IPv4CIDR(network: ip, prefix: prefix)
                    guard c.network == ip, last.map({ $0 < ip }) ?? true else { throw Failure.invalid }
                    last = c.end
                    list.append(c)
                }
                legacyPerAction.append(list)
                if !list.isEmpty {
                    parsedIPGroups.append(SplitIPGroup(
                        action: Self.actions[actIdx],
                        outboundID: 0,
                        fallbackPolicy: 0,
                        ipv4: list,
                        ipv6: []
                    ))
                }
            }
            ipv4ByAction = legacyPerAction
        }
        ipGroups = parsedIPGroups

        let n = try u32(); guard n <= Self.maxGroups else { throw Failure.budget }
        var parsed: [Group] = []
        for _ in 0..<n {
            let a = try action()
            let outboundID: UInt16
            if isR03 {
                outboundID = try u16()
            } else {
                let legacySlot = data[try take(1)]
                guard legacySlot < 5 else { throw Failure.invalid }
                outboundID = UInt16(legacySlot)
            }
            let fallbackPolicy = data[try take(1)]
            var tables: [Table] = []
            for kind in 0..<3 {
                let rows = try count(), offsets = try take((rows + 1) * 4)
                if kind == 2 { keywords += rows; guard keywords <= Self.maxKeywords else { throw Failure.budget } }
                let size = Int(Self.word(data, offsets + 4 * rows)), blob = try take(size)
                guard Self.word(data, offsets) == 0 else { throw Failure.invalid }
                var prev = 0
                var prevStart = 0
                for j in 0..<rows {
                    let end = Int(Self.word(data, offsets + (j + 1) * 4))
                    guard end > prev, end <= size, end - prev <= 253 else { throw Failure.invalid }
                    if verifyDigest && (kind == 0 || kind == 1) && j > 0 {
                        let prevSlice = data[(blob + prevStart)..<(blob + prev)]
                        let curSlice = data[(blob + prev)..<(blob + end)]
                        guard !curSlice.lexicographicallyPrecedes(prevSlice) else { throw Failure.invalid }
                    }
                    prevStart = prev
                    prev = end
                }
                tables.append(Table(count: rows, offsets: offsets, blob: blob))
            }
            parsed.append(Group(action: a, outboundID: outboundID, fallbackPolicy: fallbackPolicy, tables: tables))
        }
        guard p == data.count else { throw Failure.invalid }
        groups = parsed
        hasProtectedDomainRules = parsed.contains { group in
            group.action != .direct && group.tables.contains { $0.count > 0 }
        }
    }

    /// Encodes a compiled rule policy into the `DSVPNR03` binary format.
    static func encode(_ policy: CompiledPacketFilter) throws -> Data {
        var d = magicR03; d.append(Data(repeating: 0, count: 32))
        func put16(_ n: UInt16) { var v = n.littleEndian; withUnsafeBytes(of: &v) { d.append(contentsOf: $0) } }
        func put32(_ n: UInt32) { var v = n.littleEndian; withUnsafeBytes(of: &v) { d.append(contentsOf: $0) } }
        func put32BE(_ n: UInt32) { var v = n.bigEndian; withUnsafeBytes(of: &v) { d.append(contentsOf: $0) } }
        func room(_ n: Int) throws { guard n <= maxBytes - d.count else { throw Failure.budget } }

        d.append(UInt8(slot(policy.finalAction)))
        for name in [policy.directRuleName, policy.proxyRuleName, policy.rejectRuleName] {
            let s = (name ?? "").utf8; guard s.count <= 1024 else { throw Failure.budget }; put32(UInt32(s.count)); d.append(contentsOf: s)
        }

        var totalRecords = 0
        var totalKeywords = 0
        let effectiveIPs = policy.effectiveIPGroups
        guard effectiveIPs.count <= maxGroups else { throw Failure.budget }
        try room(4)
        put32(UInt32(effectiveIPs.count))
        for g in effectiveIPs {
            let groupIPCount = g.ipv4.count + g.ipv6.count
            guard groupIPCount <= maxRules * 2 - totalRecords else { throw Failure.budget }
            totalRecords += groupIPCount
            try room(4 + 4 + g.ipv4.count * 5 + 4 + g.ipv6.count * 17)
            d.append(UInt8(slot(g.action)))
            put16(g.action == .proxy ? g.outboundID : 0)
            d.append(g.fallbackPolicy)

            put32(UInt32(g.ipv4.count))
            for c in g.ipv4 {
                guard c.prefix <= 32 else { throw Failure.invalid }
                put32BE(c.network)
                d.append(c.prefix)
            }

            put32(UInt32(g.ipv6.count))
            for c6 in g.ipv6 {
                guard c6.addressBytes.count == 16, c6.prefix <= 128 else { throw Failure.invalid }
                d.append(contentsOf: c6.addressBytes)
                d.append(c6.prefix)
            }
        }

        let groups = policy.effectiveDomainGroups
        guard groups.count <= maxGroups else { throw Failure.budget }
        try room(4); put32(UInt32(groups.count))
        for g in groups {
            let groupDomainCount = g.exact.count + g.suffix.count + g.keyword.count
            guard groupDomainCount <= maxRules,
                  groupDomainCount <= maxRules * 2 - totalRecords,
                  g.keyword.count <= maxKeywords - totalKeywords else { throw Failure.budget }
            totalRecords += groupDomainCount
            totalKeywords += g.keyword.count
            try room(4)
            d.append(UInt8(slot(g.action)))
            put16(g.action == .proxy ? g.outboundID : 0)
            d.append(g.fallbackPolicy)
            for list in [g.exact, g.suffix, g.keyword] {
                let sorted = list.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
                try room(8 + sorted.count * 4); put32(UInt32(sorted.count)); put32(0)
                var n = 0
                for s in sorted {
                    let len = s.utf8.count; guard (1...253).contains(len) else { throw Failure.invalid }
                    n += len; try room(n + 4); put32(UInt32(n))
                }
                for s in sorted { d.append(contentsOf: s.utf8) }
            }
        }
        var h = SHA256(); d.withUnsafeBytes { h.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[40...])) }
        d.replaceSubrange(8..<40, with: Array(h.finalize())); return d
    }

    func cidrs(for action: RuleAction, limit: Int) throws -> [IPv4CIDR] {
        let list = ipv4ByAction[Self.slot(action)]
        guard list.count <= limit else { throw Failure.budget }
        return list
    }

    /// Non-throwing prefix-first reader: prioritizes broader supernets (/8~/24) over /32 leaves
    /// so kernel route tables never overflow or drop broad proxy/reject blocks due to fine-grained leaves.
    func cidrs(for action: RuleAction, maxCount: Int) -> (cidrs: [IPv4CIDR], truncated: Int) {
        let list = ipv4ByAction[Self.slot(action)]
        let n = list.count
        guard maxCount > 0 else { return ([], n) }
        guard n > maxCount else { return (list, 0) }
        let sorted = list.sorted {
            if $0.prefix != $1.prefix { return $0.prefix < $1.prefix }
            return $0.network < $1.network
        }
        return (Array(sorted.prefix(maxCount)), n - maxCount)
    }

    func ipv6Cidrs(for action: RuleAction, maxCount: Int) -> [SplitIPv6CIDR] {
        guard maxCount > 0 else { return [] }
        var seen = Set<SplitIPv6CIDR>()
        var result: [SplitIPv6CIDR] = []
        for group in ipGroups where group.action == action {
            for cidr in group.ipv6 where seen.insert(cidr).inserted {
                result.append(cidr)
                if result.count >= maxCount { return result }
            }
        }
        return result
    }

    func safeDirectCIDRs(limit: Int) -> [IPv4CIDR] {
        guard limit > 0, !hasProtectedDomainRules, finalAction != .reject else { return [] }
        let directList = ipv4ByAction[0]
        var result: [IPv4CIDR] = []
        let scanLimit = limit > Int.max / 4 ? directList.count : min(directList.count, limit * 4)
        for i in 0..<scanLimit {
            let c = directList[i]
            guard c.prefix > 0, !overlaps(c, .reject), !overlaps(c, .proxy) else { continue }
            result.append(c)
            if result.count == max(0, limit) { break }
        }
        return result
    }

    func overlaps(_ c: IPv4CIDR, action a: RuleAction) -> Bool { overlaps(c, a) }
    private func overlaps(_ c: IPv4CIDR, _ a: RuleAction) -> Bool {
        let list = ipv4ByAction[Self.slot(a)]
        var lo = 0, hi = list.count
        while lo < hi { let m = (lo + hi) / 2; if list[m].end < c.start { lo = m + 1 } else { hi = m } }
        return lo < list.count && list[lo].start <= c.end
    }

    func contains(_ ip: UInt32, action: RuleAction) -> Bool { overlaps(IPv4CIDR(network: ip, prefix: 32), action) }

    /// Evaluates ordered DSVPNR03 IP groups in priority order (first match wins), returning outboundID & fallbackPolicy.
    func ipMatchDecision(_ ipv4: UInt32) -> (action: RuleAction, outboundID: UInt16, fallbackPolicy: UInt8)? {
        for g in ipGroups {
            for c in g.ipv4 {
                if ipv4 >= c.start && ipv4 <= c.end {
                    return (g.action, g.outboundID, g.fallbackPolicy)
                }
            }
        }
        return nil
    }

    /// Evaluates ordered DSVPNR03 IPv6 CIDR groups in priority order (first match wins).
    func ipMatchDecision(ipv6: Data) -> (action: RuleAction, outboundID: UInt16, fallbackPolicy: UInt8)? {
        guard ipv6.count == 16 else { return nil }
        for g in ipGroups {
            for c in g.ipv6 {
                if c.contains(ipv6) {
                    return (g.action, g.outboundID, g.fallbackPolicy)
                }
            }
        }
        return nil
    }

    private func chars(_ t: Table, _ j: Int) -> Data.SubSequence {
        let i = t.offsets + j * 4, start = Int(Self.word(bytes, i)), end = Int(Self.word(bytes, i + 4))
        return bytes[t.blob + start..<t.blob + end]
    }

    private func find(_ key: ArraySlice<UInt8>, in t: Table) -> Bool {
        var lo = 0, hi = t.count
        while lo < hi { let m = (lo + hi) / 2, s = chars(t, m)
            if s.elementsEqual(key) { return true }; if s.lexicographicallyPrecedes(key) { lo = m + 1 } else { hi = m }
        }; return false
    }

    func domainMatchDecision(_ host: String) -> (action: RuleAction, kind: String, outboundID: UInt16, outboundSlot: UInt8, fallbackPolicy: UInt8)? {
        let key = Array(host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")).utf8)[...]
        guard !key.isEmpty, key.count <= 253 else { return nil }
        for g in groups {
            if find(key, in: g.tables[0]) { return (g.action, "DOMAIN", g.outboundID, UInt8(clamping: g.outboundID), g.fallbackPolicy) }
            if g.tables[1].count != 0 {
                var suffix = key
                while !suffix.isEmpty {
                    if find(suffix, in: g.tables[1]) { return (g.action, "DOMAIN-SUFFIX", g.outboundID, UInt8(clamping: g.outboundID), g.fallbackPolicy) }
                    guard let dot = suffix.firstIndex(of: 46) else { break }; suffix = suffix[(dot + 1)...]
                }
            }
            for i in 0..<g.tables[2].count {
                let k = chars(g.tables[2], i)
                if k.count <= key.count, key.indices.prefix(key.count - k.count + 1).contains(where: { key[$0...].starts(with: k) }) {
                    return (g.action, "DOMAIN-KEYWORD", g.outboundID, UInt8(clamping: g.outboundID), g.fallbackPolicy)
                }
            }
        }
        return nil
    }

    func domainMatch(_ host: String) -> (action: RuleAction, kind: String)? {
        domainMatchDecision(host).map { ($0.action, $0.kind) }
    }

    // Compatibility only: App-side callers needing the old materialized representation.
    func materialize() throws -> CompiledPacketFilter {
        let gs = groups.map { g -> SplitDomainGroup in
            func strings(_ i: Int) -> [String] { let t = g.tables[i]; return (0..<t.count).map { String(decoding: chars(t, $0), as: UTF8.self) } }
            return SplitDomainGroup(action: g.action, outboundID: g.outboundID, fallbackPolicy: g.fallbackPolicy, exact: strings(0), suffix: strings(1), keyword: strings(2))
        }
        var compiled = CompiledPacketFilter.make(
            finalAction: finalAction,
            ips: ipv4ByAction,
            groups: gs,
            names: names.map { $0.isEmpty ? nil : $0 },
            revision: revision
        )
        compiled.ipGroups = ipGroups
        return compiled
    }
}
