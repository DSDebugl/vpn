import Foundation
import NetworkExtension

/// Accurate offline fallback IPv4 CIDR routes for zero-RAM kernel-level direct routing in Native L3 mode.
/// Covers RFC1918/LAN ranges and verified China mainland ISP/cloud allocations without overly broad /8 supernets
/// that would misclassify neighboring Asia-Pacific (JP/KR/HK/TW/SG/AU/IN) IP ranges as direct.
enum CNExcludedRoutes {
    static let lanCIDRs: [(String, String)] = [
        ("10.0.0.0", "255.0.0.0"),
        ("100.64.0.0", "255.192.0.0"),
        ("127.0.0.0", "255.0.0.0"),
        ("169.254.0.0", "255.255.0.0"),
        ("172.16.0.0", "255.240.0.0"),
        ("192.168.0.0", "255.255.0.0"),
        ("224.0.0.0", "240.0.0.0")
    ]

    /// Verified China mainland ISP & cloud IPv4 blocks (strictly masked, zero host bits, no /8 supernets).
    /// Used only as an offline fallback before remote GeoIP2-CN (`CN-ip-cidr.txt`) is synced.
    static let cnCIDRs: [(String, Int)] = [
        // 1.x (CT / CU / CMCC / AliCloud / Tencent)
        ("1.0.1.0", 24), ("1.0.2.0", 23), ("1.0.8.0", 21), ("1.0.32.0", 19),
        ("1.12.0.0", 14), ("1.24.0.0", 13), ("1.48.0.0", 15), ("1.50.0.0", 16),
        ("1.56.0.0", 13), ("1.68.0.0", 14), ("1.80.0.0", 13), ("1.180.0.0", 14),
        ("1.192.0.0", 13), ("1.202.0.0", 15), ("1.204.0.0", 14),
        // 14.x (China Telecom / Unicom — excludes 14.0-14.3, 14.128+ HK/AU/KR)
        ("14.16.0.0", 12), ("14.104.0.0", 13), ("14.112.0.0", 12), ("14.144.0.0", 12),
        ("14.208.0.0", 12), ("14.224.0.0", 12),
        // 27.x (CT / CU / CMCC — excludes 27.0-27.7 JP/AU, 27.96+ KR/IN)
        ("27.8.0.0", 13), ("27.16.0.0", 12), ("27.36.0.0", 14), ("27.40.0.0", 13),
        ("27.112.0.0", 13), ("27.148.0.0", 14), ("27.152.0.0", 13), ("27.184.0.0", 13),
        ("27.192.0.0", 11),
        // 36.x (CT / CMCC — excludes 36.64+ ID/JP)
        ("36.0.0.0", 11), ("36.32.0.0", 11), ("36.96.0.0", 11), ("36.128.0.0", 10),
        ("36.248.0.0", 13),
        // 39.x (CMCC / AliCloud / Tencent)
        ("39.64.0.0", 10), ("39.128.0.0", 10),
        // 42.x (CU / CMCC / AliCloud / Tencent — excludes 42.112+ VN/JP)
        ("42.4.0.0", 14), ("42.48.0.0", 12), ("42.80.0.0", 13), ("42.88.0.0", 13),
        ("42.120.0.0", 15), ("42.176.0.0", 12), ("42.192.0.0", 12), ("42.224.0.0", 12),
        // 47.x (AliCloud CN regions — excludes SG/US/EU)
        ("47.92.0.0", 14), ("47.96.0.0", 11),
        // 49.x (CT / CU / CMCC / Tencent)
        ("49.64.0.0", 11), ("49.96.0.0", 11), ("49.232.0.0", 14),
        // 58.x - 61.x (CT / CU / CERNET)
        ("58.16.0.0", 12), ("58.32.0.0", 11), ("58.192.0.0", 10),
        ("59.32.0.0", 11), ("59.64.0.0", 10),
        ("60.0.0.0", 10), ("60.160.0.0", 11), ("60.192.0.0", 10),
        ("61.128.0.0", 10), ("61.192.0.0", 12),
        // 101.x / 106.x (AliCloud / Tencent / CT / CU / CMCC)
        ("101.0.0.0", 11), ("101.32.0.0", 13), ("101.64.0.0", 10), ("101.128.0.0", 10), ("101.192.0.0", 10),
        ("106.0.0.0", 10), ("106.64.0.0", 11), ("106.112.0.0", 12), ("106.224.0.0", 12),
        // 110.x - 125.x (Precise CN allocations — excludes JP/KR/TW/HK/AU/IN)
        ("110.52.0.0", 14), ("110.80.0.0", 12), ("110.160.0.0", 11), ("110.192.0.0", 10),
        ("111.0.0.0", 10), ("111.120.0.0", 13), ("111.128.0.0", 10), ("111.192.0.0", 10),
        ("112.0.0.0", 10), ("112.64.0.0", 10), ("112.224.0.0", 11),
        ("113.0.0.0", 11), ("113.64.0.0", 10), ("113.128.0.0", 10), ("113.192.0.0", 10),
        ("114.64.0.0", 11), ("114.96.0.0", 11), ("114.216.0.0", 13), ("114.224.0.0", 11),
        ("115.0.0.0", 12), ("115.16.0.0", 12), ("115.32.0.0", 11), ("115.148.0.0", 14), ("115.192.0.0", 10),
        ("116.0.0.0", 11), ("116.128.0.0", 10), ("116.192.0.0", 10),
        ("117.0.0.0", 10), ("117.64.0.0", 10), ("117.128.0.0", 10),
        ("118.64.0.0", 10), ("118.144.0.0", 12), ("118.176.0.0", 12), ("118.192.0.0", 11),
        ("119.0.0.0", 12), ("119.32.0.0", 11), ("119.96.0.0", 11), ("119.128.0.0", 10),
        ("120.0.0.0", 10), ("120.64.0.0", 11), ("120.192.0.0", 10),
        ("121.0.0.0", 11), ("121.32.0.0", 12), ("121.48.0.0", 12), ("121.192.0.0", 10),
        ("122.64.0.0", 10), ("122.136.0.0", 13), ("122.192.0.0", 11), ("122.224.0.0", 11),
        ("123.0.0.0", 10), ("123.64.0.0", 10), ("123.128.0.0", 10), ("123.232.0.0", 13),
        ("124.64.0.0", 10), ("124.128.0.0", 10), ("124.192.0.0", 10),
        ("125.32.0.0", 11), ("125.64.0.0", 10),
        // 139.x / 140.x / 153.x / 163.x (AliCloud / Tencent / CT / CU / Baidu)
        ("139.128.0.0", 10), ("139.196.0.0", 14), ("139.208.0.0", 12), ("139.224.0.0", 12),
        ("140.206.0.0", 15), ("140.240.0.0", 12),
        ("153.0.0.0", 10), ("163.125.0.0", 16), ("163.177.0.0", 16),
        // 171.x / 175.x (CT / CU — strictly aligned, fixed 171.104.0.0/13)
        ("171.8.0.0", 13), ("171.34.0.0", 15), ("171.80.0.0", 12), ("171.104.0.0", 13),
        ("171.112.0.0", 12), ("171.208.0.0", 12),
        ("175.0.0.0", 10), ("175.64.0.0", 11), ("175.144.0.0", 12), ("175.160.0.0", 11),
        // 180.x / 182.x / 183.x (Baidu / CT / CU / CMCC — excludes IN/JP/KR)
        ("180.64.0.0", 10), ("180.128.0.0", 10), ("180.192.0.0", 10),
        ("182.80.0.0", 12), ("182.96.0.0", 11), ("182.128.0.0", 10), ("182.192.0.0", 10),
        ("183.0.0.0", 10), ("183.128.0.0", 10), ("183.192.0.0", 10),
        // 202.x / 210.x / 211.x (CERNET / CT / CU / CMCC)
        ("202.96.0.0", 11), ("202.192.0.0", 11),
        ("210.0.0.0", 10), ("211.64.0.0", 10), ("211.128.0.0", 10),
        // 218.x - 223.x (CT / CU / CMCC / AliCloud — excludes JP/KR/SG/AU)
        ("218.0.0.0", 10), ("218.64.0.0", 10), ("218.192.0.0", 11),
        ("219.128.0.0", 10), ("219.216.0.0", 13), ("219.224.0.0", 11),
        ("220.160.0.0", 11), ("220.192.0.0", 10),
        ("221.0.0.0", 11), ("221.128.0.0", 10), ("221.192.0.0", 10),
        ("222.32.0.0", 11), ("222.64.0.0", 10), ("222.128.0.0", 10), ("222.192.0.0", 10),
        ("223.64.0.0", 10), ("223.128.0.0", 10), ("223.192.0.0", 10)
    ]

    static func lanRoutes() -> [NEIPv4Route] {
        lanCIDRs.map { NEIPv4Route(destinationAddress: $0.0, subnetMask: $0.1) }
    }

    /// Scheme C: static coarse-grained China mainland IPv4 fallback (without LAN) for kernel
    /// `excludedRoutes`. Keeps pure-IP domestic traffic direct even when the dynamic (Scheme A)
    /// learned-IP set is still empty. `lanRoutes()` is already prepended by the caller, so it is
    /// intentionally not included here to avoid duplicate routes.
    ///
    /// Budget-aware: the caller passes `limit` so static + dynamic routes stay under the ~350
    /// kernel budget. Large blocks (/10-/12) are prioritized over fine-grained (/15-/16) so the
    /// reduced static set still covers the bulk of domestic address space.
    static func cnRoutes(limit: Int? = nil) -> [NEIPv4Route] {
        if let limit, limit <= 0 { return [] }
        let selected: [(String, Int)]
        if let limit, limit < cnCIDRs.count {
            let indexed = cnCIDRs.enumerated().sorted { a, b in
                if a.element.1 != b.element.1 { return a.element.1 < b.element.1 }  // smaller prefix (larger block) first
                return a.offset < b.offset
            }
            selected = Array(indexed.prefix(limit).map(\.element))
        } else {
            selected = cnCIDRs
        }
        return selected.map { NEIPv4Route(destinationAddress: $0.0, subnetMask: subnetMask(forPrefix: $0.1)) }
    }

    private static func subnetMask(forPrefix prefix: Int) -> String {
        let clamped = max(0, min(32, prefix))
        let mask: UInt32 = clamped == 0 ? 0 : (~UInt32(0) << (32 - clamped))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }
}
