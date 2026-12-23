import Foundation
import os

/// O(1) bounded FakeIP allocator in 198.18.0.0/15 (RFC 2544 benchmark space) with 1s DNS TTL.
final class FakeIPPool: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock(initialState: State())
    private static let capacity = 8192
    private static let baseIP: UInt32 = 0xC612_0002 // 198.18.0.2
    private static let endIP: UInt32 = 0xC613_FFFE  // 198.19.255.254

    private struct State {
        var cursor: UInt32 = baseIP
        var ipToDomain: [UInt32: String] = [:]
        var domainToIP: [String: UInt32] = [:]
        var ring: [UInt32] = []
        var ringHead: Int = 0
        var activeCount: Int { ring.count - ringHead }
        mutating func popOldest() -> UInt32? {
            guard ringHead < ring.count else { return nil }
            let val = ring[ringHead]
            ringHead += 1
            if ringHead >= 1024 && ringHead * 2 >= ring.count {
                ring.removeFirst(ringHead)
                ringHead = 0
            }
            return val
        }
    }

    static func isFakeIP(_ ip: UInt32) -> Bool {
        (ip & 0xFFFE_0000) == 0xC612_0000
    }

    static func shouldBypassFakeIP(_ rawHost: String) -> Bool {
        let h = rawHost
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if h == "localhost" || h.hasSuffix(".local") || h.hasSuffix(".arpa") || h.hasSuffix(".internal") {
            return true
        }
        switch h {
        case "captive.apple.com", "time.apple.com", "time.asia.apple.com",
             "gsp-ssl.ls.apple.com", "configuration.apple.com":
            return true
        default:
            return false
        }
    }

    func allocate(domain raw: String) -> UInt32 {
        let host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return lock.withLock { st in
            if let existing = st.domainToIP[host] {
                return existing
            }
            var candidate = st.cursor
            while candidate == 0xC612_0000 || candidate == 0xC612_0001 || candidate == 0xC613_0001 || (candidate & 0xFF) == 0 || (candidate & 0xFF) == 0xFF {
                candidate = candidate >= Self.endIP ? Self.baseIP : candidate &+ 1
            }
            st.cursor = candidate >= Self.endIP ? Self.baseIP : candidate &+ 1

            if st.activeCount >= Self.capacity, let evicted = st.popOldest() {
                if let oldDomain = st.ipToDomain.removeValue(forKey: evicted) {
                    st.domainToIP.removeValue(forKey: oldDomain)
                }
            }
            if let prevDomain = st.ipToDomain.removeValue(forKey: candidate) {
                st.domainToIP.removeValue(forKey: prevDomain)
                if let idx = st.ring[st.ringHead...].firstIndex(of: candidate) {
                    st.ring.remove(at: idx)
                }
            }
            st.ipToDomain[candidate] = host
            st.domainToIP[host] = candidate
            st.ring.append(candidate)
            return candidate
        }
    }

    func domain(for ip: UInt32) -> String? {
        lock.withLock { $0.ipToDomain[ip] }
    }


    var count: Int {
        lock.withLock { $0.activeCount }
    }

    @discardableResult
    func trimUnderPressure(maxEntries: Int) -> Int {
        let target = max(0, maxEntries)
        return lock.withLock { st in
            guard st.activeCount > target else { return 0 }
            let removeCount = st.activeCount - target
            for _ in 0..<removeCount {
                if let evicted = st.popOldest(),
                   let oldDomain = st.ipToDomain.removeValue(forKey: evicted) {
                    st.domainToIP.removeValue(forKey: oldDomain)
                }
            }
            if st.ringHead > 0 {
                st.ring.removeFirst(st.ringHead)
                st.ringHead = 0
            }
            return removeCount
        }
    }

    func copyState(from other: FakeIPPool) {
        guard self !== other else { return }
        let snapshot = other.lock.withLock { $0 }
        lock.withLock { $0 = snapshot }
    }

    func clear() {
        lock.withLock { st in
            st.ipToDomain.removeAll(keepingCapacity: true)
            st.domainToIP.removeAll(keepingCapacity: true)
            st.ring.removeAll(keepingCapacity: true)
            st.ringHead = 0
        }
    }
}

/// O(1) bounded IPv6 FakeIP allocator in fd00:198:18::/48 (ULA space) with 1s DNS TTL.
final class FakeIPv6Pool: @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock(initialState: State())
    private static let capacity = 8192
    private static let prefixBytes: [UInt8] = [0xFD, 0x00, 0x01, 0x98, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]

    private struct State {
        var cursor: UInt32 = 2
        var ipToDomain: [Data: String] = [:]
        var domainToIP: [String: Data] = [:]
        var ring: [Data] = []
        var ringHead: Int = 0
        var activeCount: Int { ring.count - ringHead }
        mutating func popOldest() -> Data? {
            guard ringHead < ring.count else { return nil }
            let val = ring[ringHead]
            ringHead += 1
            if ringHead >= 1024 && ringHead * 2 >= ring.count {
                ring.removeFirst(ringHead)
                ringHead = 0
            }
            return val
        }
    }

    static func isFakeIPv6(_ ip16: Data) -> Bool {
        guard ip16.count == 16 else { return false }
        let b = ip16.startIndex
        return ip16[b] == 0xFD && ip16[b + 1] == 0x00 && ip16[b + 2] == 0x01 && ip16[b + 3] == 0x98 && ip16[b + 4] == 0x00 && ip16[b + 5] == 0x18
    }

    func allocate(domain raw: String) -> Data {
        let host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return lock.withLock { st in
            if let existing = st.domainToIP[host] { return existing }
            let slot = st.cursor
            st.cursor = slot >= 0xFFFE ? 2 : slot &+ 1
            var bytes = Self.prefixBytes
            bytes.append(UInt8((slot >> 24) & 0xFF))
            bytes.append(UInt8((slot >> 16) & 0xFF))
            bytes.append(UInt8((slot >> 8) & 0xFF))
            bytes.append(UInt8(slot & 0xFF))
            let addr = Data(bytes)
            if st.activeCount >= Self.capacity, let evicted = st.popOldest() {
                if let oldDomain = st.ipToDomain.removeValue(forKey: evicted) {
                    st.domainToIP.removeValue(forKey: oldDomain)
                }
            }
            if let prevDomain = st.ipToDomain.removeValue(forKey: addr) {
                st.domainToIP.removeValue(forKey: prevDomain)
                if let idx = st.ring[st.ringHead...].firstIndex(of: addr) {
                    st.ring.remove(at: idx)
                }
            }
            st.ipToDomain[addr] = host
            st.domainToIP[host] = addr
            st.ring.append(addr)
            return addr
        }
    }

    func domain(for ip16: Data) -> String? {
        lock.withLock { $0.ipToDomain[ip16] }
    }


    var count: Int {
        lock.withLock { $0.activeCount }
    }

    @discardableResult
    func trimUnderPressure(maxEntries: Int) -> Int {
        let target = max(0, maxEntries)
        return lock.withLock { st in
            guard st.activeCount > target else { return 0 }
            let removeCount = st.activeCount - target
            for _ in 0..<removeCount {
                if let evicted = st.popOldest(),
                   let oldDomain = st.ipToDomain.removeValue(forKey: evicted) {
                    st.domainToIP.removeValue(forKey: oldDomain)
                }
            }
            if st.ringHead > 0 {
                st.ring.removeFirst(st.ringHead)
                st.ringHead = 0
            }
            return removeCount
        }
    }

    func copyState(from other: FakeIPv6Pool) {
        guard self !== other else { return }
        let snapshot = other.lock.withLock { $0 }
        lock.withLock { $0 = snapshot }
    }

    func clear() {
        lock.withLock { st in
            st.ipToDomain.removeAll(keepingCapacity: true)
            st.domainToIP.removeAll(keepingCapacity: true)
            st.ring.removeAll(keepingCapacity: true)
            st.ringHead = 0
        }
    }
}

