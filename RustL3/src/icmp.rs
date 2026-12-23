//! RFC 792 (ICMPv4) & RFC 4443 (ICMPv6) Port Unreachable packet synthesis.
//!
//! Used to fast-reject QUIC (UDP/443) destined for TCP-only proxy outbounds (AnyTLS / SOCKS5)
//! so iOS Cronet / NSURLSession immediately falls back to HTTP/2 over TCP in <5 ms instead of
//! stalling 2-4 seconds waiting for QUIC handshake timeout.

#[inline]
pub(crate) fn sum_words(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

#[inline]
pub(crate) fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
pub(crate) fn ipv4_checksum(hdr: &[u8]) -> u16 {
    fold_checksum(sum_words(hdr))
}

/// Synthesizes an RFC 792 ICMPv4 Destination Unreachable / Port Unreachable (Type 3, Code 3)
/// carrying the original IPv4 header + first 8 bytes of the original UDP datagram.
pub fn wrap_ipv4_icmp_port_unreach(orig_pkt: &[u8]) -> Option<Vec<u8>> {
    if orig_pkt.len() < 28 || (orig_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((orig_pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || orig_pkt.len() < ihl + 8 {
        return None;
    }
    let quote_len = orig_pkt.len().min(ihl + 8);
    let total_len = 20 + 8 + quote_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1; // ICMP
    // Source = original destination IP, Destination = original source IP
    pkt[12..16].copy_from_slice(&orig_pkt[16..20]);
    pkt[16..20].copy_from_slice(&orig_pkt[12..16]);
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    // ICMP header: Type=3 (Destination Unreachable), Code=3 (Port Unreachable)
    pkt[20] = 3;
    pkt[21] = 3;
    pkt[28..28 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
    let icmp_csum = fold_checksum(sum_words(&pkt[20..]));
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(pkt)
}

/// Synthesizes an RFC 4443 ICMPv6 Destination Unreachable / Port Unreachable (Type 1, Code 4),
/// capped at 1280 bytes (IPv6 minimum MTU).
pub fn wrap_ipv6_icmp_port_unreach(orig_pkt: &[u8]) -> Option<Vec<u8>> {
    if orig_pkt.len() < 48 || (orig_pkt[0] >> 4) != 6 {
        return None;
    }
    // 40B IPv6 header + 8B ICMPv6 header + <= 1232B quoted original packet = <= 1280B
    let quote_len = orig_pkt.len().min(1232);
    let payload_len = (8 + quote_len) as u16;
    let total_len = 40 + (payload_len as usize);
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
    pkt[6] = 58; // ICMPv6
    pkt[7] = 64;
    // Source = original destination IPv6, Destination = original source IPv6
    pkt[8..24].copy_from_slice(&orig_pkt[24..40]);
    pkt[24..40].copy_from_slice(&orig_pkt[8..24]);
    pkt[40] = 1; // Destination Unreachable
    pkt[41] = 4; // Port Unreachable
    pkt[48..48 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
    let mut sum = sum_words(&pkt[8..24]) + sum_words(&pkt[24..40]);
    sum += 58u32 + (payload_len as u32);
    sum += sum_words(&pkt[40..]);
    let icmp6_csum = fold_checksum(sum);
    pkt[42..44].copy_from_slice(&icmp6_csum.to_be_bytes());
    Some(pkt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_udp_v4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total_len = 20 + 8 + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    fn sample_udp_v6(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let mut pkt = vec![0u8; 40 + udp_len as usize];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
        pkt[48..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn ipv4_icmp_port_unreach_has_valid_header_and_icmp_checksums() {
        let udp = sample_udp_v4(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(198, 18, 0, 42),
            51234,
            443,
            b"quic-initial",
        );
        let icmp = wrap_ipv4_icmp_port_unreach(&udp).expect("icmpv4");
        assert_eq!(icmp.len(), 20 + 8 + 28);
        assert_eq!(icmp[9], 1);
        assert_eq!(icmp[20], 3);
        assert_eq!(icmp[21], 3);
        assert_eq!(&icmp[12..16], &[198, 18, 0, 42]);
        assert_eq!(&icmp[16..20], &[172, 16, 0, 2]);
        assert_eq!(ipv4_checksum(&icmp[..20]), 0);
        assert_eq!(fold_checksum(sum_words(&icmp[20..])), 0);
    }

    #[test]
    fn ipv6_icmp_port_unreach_has_valid_checksum_and_respects_1280_mtu() {
        let big_payload = vec![0xABu8; 1400];
        let udp6 = sample_udp_v6(
            Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 2),
            Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1),
            51234,
            443,
            &big_payload,
        );
        let icmp6 = wrap_ipv6_icmp_port_unreach(&udp6).expect("icmpv6");
        assert_eq!(icmp6.len(), 1280);
        assert_eq!(icmp6[6], 58);
        assert_eq!(icmp6[40], 1);
        assert_eq!(icmp6[41], 4);
        assert_eq!(&icmp6[8..24], &udp6[24..40]);
        assert_eq!(&icmp6[24..40], &udp6[8..24]);
        let plen = u16::from_be_bytes([icmp6[4], icmp6[5]]) as u32;
        let sum = sum_words(&icmp6[8..24])
            + sum_words(&icmp6[24..40])
            + 58u32
            + plen
            + sum_words(&icmp6[40..]);
        assert_eq!(fold_checksum(sum), 0);
    }

    #[test]
    fn rejects_truncated_or_wrong_version_packets() {
        assert!(wrap_ipv4_icmp_port_unreach(&[0x45; 10]).is_none());
        assert!(wrap_ipv4_icmp_port_unreach(&[0x60; 48]).is_none());
        assert!(wrap_ipv6_icmp_port_unreach(&[0x60; 40]).is_none());
        assert!(wrap_ipv6_icmp_port_unreach(&[0x45; 60]).is_none());
    }
}
