import Foundation
import XCTest
@testable import DSVPN

final class HardeningV24Tests: XCTestCase {
    func testFakeIPv4PoolAllocationLookupAndPressureTrim() {
        let pool = FakeIPPool()
        let first = pool.allocate(domain: "Alpha.Example.COM.")
        let same = pool.allocate(domain: "alpha.example.com")
        XCTAssertEqual(first, same)
        XCTAssertTrue(FakeIPPool.isFakeIP(first))
        XCTAssertEqual(pool.domain(for: first), "alpha.example.com")

        var allocated: [(String, UInt32)] = [("alpha.example.com", first)]
        for idx in 1..<20 {
            let host = "host\(idx).example.com"
            allocated.append((host, pool.allocate(domain: host)))
        }
        XCTAssertEqual(pool.count, 20)

        let evicted = pool.trimUnderPressure(maxEntries: 5)
        XCTAssertEqual(evicted, 15)
        XCTAssertEqual(pool.count, 5)
        // Oldest entry evicted, newest entry preserved
        XCTAssertNil(pool.domain(for: first))
        XCTAssertEqual(pool.domain(for: allocated.last!.1), allocated.last!.0)
    }

    func testFakeIPv6PoolAllocationLookupAndPressureTrim() {
        let pool = FakeIPv6Pool()
        let first = pool.allocate(domain: "IPv6.Example.ORG.")
        let same = pool.allocate(domain: "ipv6.example.org")
        XCTAssertEqual(first, same)
        XCTAssertEqual(first.count, 16)
        XCTAssertTrue(FakeIPv6Pool.isFakeIPv6(first))
        XCTAssertEqual(pool.domain(for: first), "ipv6.example.org")

        var newest: Data = first
        for idx in 1..<15 {
            newest = pool.allocate(domain: "v6-\(idx).example.org")
        }
        XCTAssertEqual(pool.count, 15)

        let evicted = pool.trimUnderPressure(maxEntries: 4)
        XCTAssertEqual(evicted, 11)
        XCTAssertEqual(pool.count, 4)
        XCTAssertNil(pool.domain(for: first))
        XCTAssertEqual(pool.domain(for: newest), "v6-14.example.org")
    }

    func testL3PacketFilterRuntimeTrimUnderPressure() {
        let compiled = CompiledPacketFilter(
            revision: CompiledPacketFilter.defaultRevision,
            finalAction: .proxy,
            directIPv4: [],
            proxyIPv4: [],
            rejectIPv4: [],
            rejectExactDomains: [],
            rejectDomainSuffixes: [],
            rejectDomainKeywords: [],
            directDomainSuffixes: ["baidu.com"],
            proxyDomainSuffixes: ["openai.com"]
        )
        let runtime = L3PacketFilterRuntime(compiled: compiled, isGlobalMode: false, useFakeIP: true, useIPv6FakeIP: true)
        for idx in 0..<30 {
            _ = runtime.fakeIPPool.allocate(domain: "s\(idx).openai.com")
            _ = runtime.fakeIPv6Pool.allocate(domain: "s\(idx).openai.com")
        }
        XCTAssertEqual(runtime.fakeIPPool.count, 30)
        XCTAssertEqual(runtime.fakeIPv6Pool.count, 30)

        let freed = runtime.trimUnderPressure(maxFakeIPs: 8, maxLogs: 10)
        XCTAssertGreaterThanOrEqual(freed, 44)
        XCTAssertEqual(runtime.fakeIPPool.count, 8)
        XCTAssertEqual(runtime.fakeIPv6Pool.count, 8)
        XCTAssertEqual(runtime.matchDomainForSNI("api.openai.com")?.action, .proxy)
        XCTAssertEqual(runtime.matchDomainForSNI("www.baidu.com")?.action, .direct)
    }



}
