import DSVPNL3
import Foundation
import XCTest
@testable import DSVPN

final class RustV4CrossLanguageTests: XCTestCase {
    private struct ConfigPayload: Encodable {
        let private_key_b64: String
        let peer_public_key_b64: String
        let reserved: [UInt8]
        let endpoint_host: String
        let endpoint_port: UInt16
        let is_awg: Bool
        let warp_ipv4: String
        let warp_ipv6: String?
        let mtu: UInt16
        let is_global_mode: Bool
        let final_action: UInt8
        let use_ipv6_fakeip: Bool
        let block_external_dns: Bool
        let allowed_dns_ipv4s: [String]
        let direct_dns_servers: [String]
        let idx_path: String?
        let if_index: UInt32
        let socks5_host: String?
        let socks5_port: UInt16
        let socks5_user: String?
        let socks5_pass: String?
    }

    private func buildIPv4UDPDNSQuery(domain: String) -> Data {
        var dns = Data([
            0x12, 0x34, // ID
            0x01, 0x00, // Standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00  // ARCOUNT=0
        ])
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8)
            dns.append(UInt8(bytes.count))
            dns.append(contentsOf: bytes)
        }
        dns.append(0x00)
        dns.append(contentsOf: [0x00, 0x01]) // QTYPE=A
        dns.append(contentsOf: [0x00, 0x01]) // QCLASS=IN

        let udpLen = UInt16(8 + dns.count)
        let totalLen = UInt16(20 + Int(udpLen))

        var pkt = Data([
            0x45, 0x00,
            UInt8(totalLen >> 8), UInt8(totalLen & 0xFF),
            0x00, 0x01, 0x40, 0x00,
            64, 17, 0x00, 0x00,
            172, 16, 0, 2,
            1, 1, 1, 1
        ])
        // UDP header: sport=53000, dport=53
        pkt.append(contentsOf: [
            0xCF, 0x08,
            0x00, 0x35,
            UInt8(udpLen >> 8), UInt8(udpLen & 0xFF),
            0x00, 0x00
        ])
        pkt.append(dns)
        return pkt
    }

    func testRustV4EngineNullPointerSafety() {
        dsvpn_v4_stop(nil)
        dsvpn_v4_set_sleep(nil, 1)
        dsvpn_v4_trim_memory(nil)
        dsvpn_v4_clear_routing_logs(nil)
        dsvpn_v4_clear_error_logs(nil)
        var errBuf = [UInt8](repeating: 0, count: 64)
        let errCopied = errBuf.withUnsafeMutableBufferPointer { ptr in
            dsvpn_v4_copy_error_logs(nil, ptr.baseAddress, ptr.count)
        }
        XCTAssertEqual(errCopied, 0)
        XCTAssertEqual(dsvpn_v4_ingest_packet(nil, nil, 0), -1)
        XCTAssertEqual(dsvpn_v4_reload_rules(nil, nil, 0, 1), -1)
        XCTAssertEqual(dsvpn_v4_update_dns_policy(nil, nil), -1)
        XCTAssertEqual(dsvpn_v4_set_mtu(nil, 1280), -1)
        var stats = DSVPNV4Stats()
        dsvpn_v4_get_stats(nil, &stats)
        XCTAssertEqual(stats.packets_from_system, 0)
        XCTAssertEqual(stats.wg_handshake_failures, 0)
        XCTAssertEqual(stats.udp_io_errors, 0)
        XCTAssertEqual(stats.dns_direct_fallbacks, 0)
        XCTAssertEqual(stats.dns_direct_timeouts, 0)
        XCTAssertEqual(stats.dns_proxy_timeouts, 0)
        XCTAssertEqual(stats.tcp_pool_drops, 0)
        XCTAssertEqual(stats.udp_nat_drops, 0)
        XCTAssertEqual(stats.socks5_errors, 0)
        XCTAssertEqual(stats.dns_direct_queries, 0)
        XCTAssertEqual(stats.dns_proxy_queries, 0)
        XCTAssertEqual(stats.uptime_ms, 0)
        XCTAssertEqual(stats.wg_decrypt_errors, 0)
    }

    func testSwiftCompiledSplitRuleIndexLoadsInRustV4Engine() throws {
        let directGroup = SplitDomainGroup(action: .direct, exact: ["direct.example.com"], suffix: ["cn"], keyword: [])
        let rejectGroup = SplitDomainGroup(action: .reject, exact: [], suffix: ["ads.example"], keyword: [])
        let proxyGroup = SplitDomainGroup(action: .proxy, exact: ["proxy.example.com"], suffix: [], keyword: [])
        let cidr = IPv4CIDR(cidrString: "10.20.0.0/16")!
        let compiled = CompiledPacketFilter.make(
            finalAction: .proxy,
            ips: [[cidr], [], []],
            groups: [directGroup, rejectGroup, proxyGroup],
            names: [nil, nil, nil],
            revision: ""
        )
        let idxData = try SplitRuleIndex.encode(compiled)

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("dsvpn-v4-cross-\(UUID().uuidString).idx")
        defer { try? FileManager.default.removeItem(at: tempURL) }
        try idxData.write(to: tempURL, options: .atomic)

        let zeroKey = Data(repeating: 1, count: 32).base64EncodedString()
        let peerKey = Data(repeating: 2, count: 32).base64EncodedString()
        let cfg = ConfigPayload(
            private_key_b64: zeroKey,
            peer_public_key_b64: peerKey,
            reserved: [0, 0, 0],
            endpoint_host: "127.0.0.1",
            endpoint_port: 51820,
            is_awg: false,
            warp_ipv4: "172.16.0.2/32",
            warp_ipv6: nil,
            mtu: 1280,
            is_global_mode: false,
            final_action: 1,
            use_ipv6_fakeip: false,
            block_external_dns: true,
            allowed_dns_ipv4s: ["1.1.1.1"],
            direct_dns_servers: ["223.5.5.5"],
            idx_path: tempURL.path,
            if_index: 0,
            socks5_host: "127.0.0.1",
            socks5_port: 10808,
            socks5_user: "u",
            socks5_pass: "p"
        )
        let jsonData = try JSONEncoder().encode(cfg)
        let jsonStr = try XCTUnwrap(String(data: jsonData, encoding: .utf8))

        let engine = jsonStr.withCString { cstr in
            dsvpn_v4_start(cstr, nil, nil)
        }
        XCTAssertNotNil(engine)
        defer { dsvpn_v4_stop(engine) }

        let dnsRejectPkt = buildIPv4UDPDNSQuery(domain: "tracker.ads.example")
        let rc = dnsRejectPkt.withUnsafeBytes { raw -> Int32 in
            guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return dsvpn_v4_ingest_packet(engine, ptr, dnsRejectPkt.count)
        }
        XCTAssertEqual(rc, 0)

        // Poll up to 2.0s for the Tokio runtime thread to process the ingested packet and flush logs
        var stats = DSVPNV4Stats()
        let cap = 16 * 1024
        var buf = [UInt8](repeating: 0, count: cap)
        var logText = ""
        let deadline = ProcessInfo.processInfo.systemUptime + 2.0
        while ProcessInfo.processInfo.systemUptime < deadline {
            dsvpn_v4_get_stats(engine, &stats)
            let copied = buf.withUnsafeMutableBytes { raw -> Int in
                guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return dsvpn_v4_copy_routing_logs(engine, ptr, cap)
            }
            if copied > 0 {
                logText += String(bytes: buf.prefix(copied), encoding: .utf8) ?? ""
            }
            if stats.packets_from_system >= 1 && logText.contains("tracker.ads.example") {
                break
            }
            Thread.sleep(forTimeInterval: 0.02)
        }
        XCTAssertGreaterThanOrEqual(stats.packets_from_system, 1)
        XCTAssertTrue(logText.contains("tracker.ads.example"), "Expected routing log to contain tracker.ads.example, got: \(logText)")
        XCTAssertTrue(logText.contains("reject"), "Expected routing log action reject, got: \(logText)")

        let reloadRc = tempURL.path.withCString { cpath in
            dsvpn_v4_reload_rules(engine, cpath, 0, 1)
        }
        XCTAssertEqual(reloadRc, 0)

        let dnsPolicyJSON = #"{"block_external_dns":false,"allowed_dns_ipv4s":["8.8.8.8"],"allowed_dns_ipv6s":["2001:4860:4860::8888"]}"#
        let dnsPolicyRc = dnsPolicyJSON.withCString { cjson in
            dsvpn_v4_update_dns_policy(engine, cjson)
        }
        XCTAssertEqual(dnsPolicyRc, 0)
    }
}
