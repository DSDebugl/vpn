use crate::l4_stack::MAX_L4_PACKET;
use std::slice;

// MARK: - RFC 1624 Incremental IPv4/IPv6 DNAT & TCP RST Builder

#[inline]
fn csum_update_u32(old_csum: u16, old_val: u32, new_val: u32) -> u16 {
    let mut sum: u32 = (!old_csum) as u32;
    let o_hi = (old_val >> 16) as u32;
    let o_lo = (old_val & 0xFFFF) as u32;
    let n_hi = (new_val >> 16) as u32;
    let n_lo = (new_val & 0xFFFF) as u32;
    sum = sum.wrapping_add((!o_hi) & 0xFFFF).wrapping_add((!o_lo) & 0xFFFF);
    sum = sum.wrapping_add(n_hi).wrapping_add(n_lo);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_rewrite_ipv4(
    pkt: *mut u8,
    pkt_len: usize,
    new_src_ip: u32,
    new_dst_ip: u32,
) -> i32 {
    if pkt.is_null() || pkt_len < 20 || pkt_len > MAX_L4_PACKET {
        return -1;
    }
    let b = slice::from_raw_parts_mut(pkt, pkt_len);
    if (b[0] >> 4) != 4 {
        return -1;
    }
    let ihl = ((b[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt_len < ihl {
        return -1;
    }
    let proto = b[9];
    let is_frag = (b[6] & 0x1F) != 0 || b[7] != 0;

    if new_src_ip != 0 {
        let old_src = u32::from_be_bytes([b[12], b[13], b[14], b[15]]);
        if old_src != new_src_ip {
            b[12..16].copy_from_slice(&new_src_ip.to_be_bytes());
            let ip_csum = u16::from_be_bytes([b[10], b[11]]);
            b[10..12].copy_from_slice(&csum_update_u32(ip_csum, old_src, new_src_ip).to_be_bytes());
            if !is_frag {
                if proto == 6 && pkt_len >= ihl + 18 {
                    let tcp_csum = u16::from_be_bytes([b[ihl + 16], b[ihl + 17]]);
                    b[ihl + 16..ihl + 18]
                        .copy_from_slice(&csum_update_u32(tcp_csum, old_src, new_src_ip).to_be_bytes());
                } else if proto == 17 && pkt_len >= ihl + 8 {
                    let udp_csum = u16::from_be_bytes([b[ihl + 6], b[ihl + 7]]);
                    if udp_csum != 0 {
                        let mut updated = csum_update_u32(udp_csum, old_src, new_src_ip);
                        if updated == 0 {
                            updated = 0xFFFF;
                        }
                        b[ihl + 6..ihl + 8].copy_from_slice(&updated.to_be_bytes());
                    }
                }
            }
        }
    }

    if new_dst_ip != 0 {
        let old_dst = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
        if old_dst != new_dst_ip {
            b[16..20].copy_from_slice(&new_dst_ip.to_be_bytes());
            let ip_csum = u16::from_be_bytes([b[10], b[11]]);
            b[10..12].copy_from_slice(&csum_update_u32(ip_csum, old_dst, new_dst_ip).to_be_bytes());
            if !is_frag {
                if proto == 6 && pkt_len >= ihl + 18 {
                    let tcp_csum = u16::from_be_bytes([b[ihl + 16], b[ihl + 17]]);
                    b[ihl + 16..ihl + 18]
                        .copy_from_slice(&csum_update_u32(tcp_csum, old_dst, new_dst_ip).to_be_bytes());
                } else if proto == 17 && pkt_len >= ihl + 8 {
                    let udp_csum = u16::from_be_bytes([b[ihl + 6], b[ihl + 7]]);
                    if udp_csum != 0 {
                        let mut updated = csum_update_u32(udp_csum, old_dst, new_dst_ip);
                        if updated == 0 {
                            updated = 0xFFFF;
                        }
                        b[ihl + 6..ihl + 8].copy_from_slice(&updated.to_be_bytes());
                    }
                }
            }
        }
    }
    0
}

/// Walks up to 8 IPv6 extension headers (Hop-by-Hop, Routing, Destination Options, Fragment)
/// and returns `(upper_layer_proto, l4_offset, is_non_first_fragment)`.
pub(crate) fn parse_ipv6_l4(b: &[u8]) -> Option<(u8, usize, bool)> {
    if b.len() < 40 || (b[0] >> 4) != 6 {
        return None;
    }
    let mut proto = b[6];
    let mut l4_off = 40usize;
    let mut is_non_first_frag = false;
    for _ in 0..8 {
        match proto {
            0 | 43 | 60 => {
                if l4_off + 2 > b.len() {
                    break;
                }
                let next_hdr = b[l4_off];
                let ext_len = ((b[l4_off + 1] as usize) + 1) * 8;
                if l4_off + ext_len > b.len() {
                    break;
                }
                proto = next_hdr;
                l4_off += ext_len;
            }
            44 => {
                if l4_off + 8 > b.len() {
                    break;
                }
                let next_hdr = b[l4_off];
                let frag_off = ((b[l4_off + 2] as u16) << 5) | ((b[l4_off + 3] as u16) >> 3);
                if frag_off != 0 {
                    is_non_first_frag = true;
                    break;
                }
                proto = next_hdr;
                l4_off += 8;
            }
            _ => break,
        }
    }
    Some((proto, l4_off, is_non_first_frag))
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_rewrite_ipv6(
    pkt: *mut u8,
    pkt_len: usize,
    new_src_16: *const u8,
    new_dst_16: *const u8,
) -> i32 {
    if pkt.is_null() || pkt_len < 40 || pkt_len > MAX_L4_PACKET {
        return -1;
    }
    let b = slice::from_raw_parts_mut(pkt, pkt_len);
    let Some((proto, l4_off, is_non_first_frag)) = parse_ipv6_l4(b) else {
        return -1;
    };
    let update_l4 = |buf: &mut [u8], old_addr: &[u8; 16], new_addr: &[u8; 16]| {
        if is_non_first_frag {
            return;
        }
        if proto == 6 && buf.len() >= l4_off + 18 {
            let mut csum = u16::from_be_bytes([buf[l4_off + 16], buf[l4_off + 17]]);
            for i in (0..16).step_by(4) {
                let o = u32::from_be_bytes([old_addr[i], old_addr[i + 1], old_addr[i + 2], old_addr[i + 3]]);
                let n = u32::from_be_bytes([new_addr[i], new_addr[i + 1], new_addr[i + 2], new_addr[i + 3]]);
                csum = csum_update_u32(csum, o, n);
            }
            buf[l4_off + 16..l4_off + 18].copy_from_slice(&csum.to_be_bytes());
        } else if proto == 17 && buf.len() >= l4_off + 8 {
            let mut csum = u16::from_be_bytes([buf[l4_off + 6], buf[l4_off + 7]]);
            for i in (0..16).step_by(4) {
                let o = u32::from_be_bytes([old_addr[i], old_addr[i + 1], old_addr[i + 2], old_addr[i + 3]]);
                let n = u32::from_be_bytes([new_addr[i], new_addr[i + 1], new_addr[i + 2], new_addr[i + 3]]);
                csum = csum_update_u32(csum, o, n);
            }
            if csum == 0 {
                csum = 0xFFFF;
            }
            buf[l4_off + 6..l4_off + 8].copy_from_slice(&csum.to_be_bytes());
        } else if proto == 58 && buf.len() >= l4_off + 4 {
            let mut csum = u16::from_be_bytes([buf[l4_off + 2], buf[l4_off + 3]]);
            for i in (0..16).step_by(4) {
                let o = u32::from_be_bytes([old_addr[i], old_addr[i + 1], old_addr[i + 2], old_addr[i + 3]]);
                let n = u32::from_be_bytes([new_addr[i], new_addr[i + 1], new_addr[i + 2], new_addr[i + 3]]);
                csum = csum_update_u32(csum, o, n);
            }
            buf[l4_off + 2..l4_off + 4].copy_from_slice(&csum.to_be_bytes());
        }
    };

    if !new_src_16.is_null() {
        let mut old_src = [0u8; 16];
        let mut new_src = [0u8; 16];
        old_src.copy_from_slice(&b[8..24]);
        new_src.copy_from_slice(slice::from_raw_parts(new_src_16, 16));
        if old_src != new_src {
            b[8..24].copy_from_slice(&new_src);
            update_l4(b, &old_src, &new_src);
        }
    }

    if !new_dst_16.is_null() {
        let mut old_dst = [0u8; 16];
        let mut new_dst = [0u8; 16];
        old_dst.copy_from_slice(&b[24..40]);
        new_dst.copy_from_slice(slice::from_raw_parts(new_dst_16, 16));
        if old_dst != new_dst {
            b[24..40].copy_from_slice(&new_dst);
            update_l4(b, &old_dst, &new_dst);
        }
    }
    0
}

pub(crate) fn internet_checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Safe Rust wrapper around `dsvpn_l4_build_tcp_rst` for synthesizing an IPv4 (40B) or IPv6 (60B) TCP RST.
pub fn build_tcp_rst_packet(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 40 {
        return None;
    }
    let mut buf = [0u8; 64];
    let n = unsafe { dsvpn_l4_build_tcp_rst(orig.as_ptr(), orig.len(), buf.as_mut_ptr(), buf.len()) };
    if n >= 40 && n <= buf.len() {
        Some(buf[..n].to_vec())
    } else {
        None
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_build_tcp_rst(
    req: *const u8,
    req_len: usize,
    dst: *mut u8,
    dst_cap: usize,
) -> usize {
    if req.is_null() || dst.is_null() || req_len < 40 || req_len > MAX_L4_PACKET || dst_cap < 40 {
        return 0;
    }
    let r = slice::from_raw_parts(req, req_len);
    let version = r[0] >> 4;
    if version == 4 {
        if r[9] != 6 {
            return 0;
        }
        if (r[6] & 0x1F) != 0 || r[7] != 0 {
            return 0; // Non-first IPv4 fragment has no TCP header
        }
        let ihl = ((r[0] & 0x0F) as usize) * 4;
        if ihl < 20 || req_len < ihl + 20 {
            return 0;
        }
        let flags = r[ihl + 13];
        if (flags & 0x04) != 0 {
            return 0; // Never RST a RST
        }
        let tcp_hdr_len = ((r[ihl + 12] >> 4) as usize) * 4;
        let ip_len = (u16::from_be_bytes([r[2], r[3]]) as usize).min(req_len);
        if tcp_hdr_len < 20 || ip_len < ihl + tcp_hdr_len {
            return 0;
        }
        let payload_len = ip_len.saturating_sub(ihl + tcp_hdr_len);
        let seq = u32::from_be_bytes([r[ihl + 4], r[ihl + 5], r[ihl + 6], r[ihl + 7]]);
        let ack = u32::from_be_bytes([r[ihl + 8], r[ihl + 9], r[ihl + 10], r[ihl + 11]]);
        let has_syn = (flags & 0x02) != 0;
        let has_fin = (flags & 0x01) != 0;
        let has_ack = (flags & 0x10) != 0;

        let out = slice::from_raw_parts_mut(dst, 40);
        out.fill(0);
        out[0] = 0x45;
        out[2..4].copy_from_slice(&40u16.to_be_bytes());
        out[8] = 64;
        out[9] = 6;
        out[12..16].copy_from_slice(&r[16..20]); // swap src/dst IP
        out[16..20].copy_from_slice(&r[12..16]);
        let ip_csum = internet_checksum(&out[0..20], 0);
        out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        out[20..22].copy_from_slice(&r[ihl + 2..ihl + 4]); // swap src/dst port
        out[22..24].copy_from_slice(&r[ihl..ihl + 2]);
        let ack_num = seq
            .wrapping_add(payload_len as u32)
            .wrapping_add(if has_syn { 1 } else { 0 })
            .wrapping_add(if has_fin { 1 } else { 0 });
        if has_ack {
            out[24..28].copy_from_slice(&ack.to_be_bytes());
            out[33] = 0x04; // RST
        } else {
            out[24..28].copy_from_slice(&0u32.to_be_bytes());
            out[28..32].copy_from_slice(&ack_num.to_be_bytes());
            out[33] = 0x14; // RST | ACK
        }
        out[32] = 0x50; // data offset = 5 (20 bytes)
        let mut pseudo: u32 = 0;
        pseudo += u16::from_be_bytes([out[12], out[13]]) as u32;
        pseudo += u16::from_be_bytes([out[14], out[15]]) as u32;
        pseudo += u16::from_be_bytes([out[16], out[17]]) as u32;
        pseudo += u16::from_be_bytes([out[18], out[19]]) as u32;
        pseudo += 6u32 + 20u32;
        let tcp_csum = internet_checksum(&out[20..40], pseudo);
        out[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        return 40;
    }

    if version == 6 {
        if req_len < 60 || dst_cap < 60 {
            return 0;
        }
        let Some((proto, l4_off, is_non_first_frag)) = parse_ipv6_l4(r) else {
            return 0;
        };
        if proto != 6 || is_non_first_frag || req_len < l4_off + 20 {
            return 0;
        }
        let flags = r[l4_off + 13];
        if (flags & 0x04) != 0 {
            return 0; // Never RST a RST
        }
        let tcp_hdr_len = ((r[l4_off + 12] >> 4) as usize) * 4;
        let ip_len = (40usize.saturating_add(u16::from_be_bytes([r[4], r[5]]) as usize)).min(req_len);
        if tcp_hdr_len < 20 || ip_len < l4_off + tcp_hdr_len {
            return 0;
        }
        let payload_len = ip_len.saturating_sub(l4_off + tcp_hdr_len);
        let seq = u32::from_be_bytes([r[l4_off + 4], r[l4_off + 5], r[l4_off + 6], r[l4_off + 7]]);
        let ack = u32::from_be_bytes([r[l4_off + 8], r[l4_off + 9], r[l4_off + 10], r[l4_off + 11]]);
        let has_syn = (flags & 0x02) != 0;
        let has_fin = (flags & 0x01) != 0;
        let has_ack = (flags & 0x10) != 0;

        let out = slice::from_raw_parts_mut(dst, 60);
        out.fill(0);
        out[0] = 0x60;
        out[4..6].copy_from_slice(&20u16.to_be_bytes());
        out[6] = 6;
        out[7] = 64;
        out[8..24].copy_from_slice(&r[24..40]); // swap src/dst IPv6
        out[24..40].copy_from_slice(&r[8..24]);

        out[40..42].copy_from_slice(&r[l4_off + 2..l4_off + 4]); // swap src/dst port
        out[42..44].copy_from_slice(&r[l4_off..l4_off + 2]);
        let ack_num = seq
            .wrapping_add(payload_len as u32)
            .wrapping_add(if has_syn { 1 } else { 0 })
            .wrapping_add(if has_fin { 1 } else { 0 });
        if has_ack {
            out[44..48].copy_from_slice(&ack.to_be_bytes());
            out[53] = 0x04; // RST
        } else {
            out[44..48].copy_from_slice(&0u32.to_be_bytes());
            out[48..52].copy_from_slice(&ack_num.to_be_bytes());
            out[53] = 0x14; // RST | ACK
        }
        out[52] = 0x50;
        let mut pseudo: u32 = 0;
        let mut i = 8usize;
        while i < 40 {
            pseudo += u16::from_be_bytes([out[i], out[i + 1]]) as u32;
            i += 2;
        }
        pseudo += 20u32 + 6u32;
        let tcp_csum = internet_checksum(&out[40..60], pseudo);
        out[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
        return 60;
    }

    0
}

/// Rewrites the embedded original IPv4 destination IP inside an ICMP Type 3 Code 4 (Fragmentation Needed)
/// error packet back to `fake_ip`, updating the embedded IPv4 header checksum and outer ICMP checksum.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_rewrite_icmp_v4_pmtud(
    pkt: *mut u8,
    pkt_len: usize,
    fake_ip: u32,
) -> i32 {
    if pkt.is_null() || pkt_len < 56 || pkt_len > MAX_L4_PACKET || fake_ip == 0 {
        return -1;
    }
    let b = slice::from_raw_parts_mut(pkt, pkt_len);
    if (b[0] >> 4) != 4 || b[9] != 1 {
        return -1;
    }
    if (u16::from_be_bytes([b[6], b[7]]) & 0x1FFF) != 0 {
        return -1;
    }
    let ihl = ((b[0] & 0x0F) as usize) * 4;
    let ip_total_len = u16::from_be_bytes([b[2], b[3]]) as usize;
    if ihl < 20 || ip_total_len > pkt_len || ip_total_len < ihl + 8 + 20 + 8 {
        return -1;
    }
    if b[ihl] != 3 || b[ihl + 1] != 4 {
        return -1;
    }
    let inner = ihl + 8;
    if (b[inner] >> 4) != 4 {
        return -1;
    }
    let inner_ihl = ((b[inner] & 0x0F) as usize) * 4;
    if inner_ihl < 20 || ip_total_len < inner + inner_ihl + 4 {
        return -1;
    }
    let old_dst = u32::from_be_bytes([b[inner + 16], b[inner + 17], b[inner + 18], b[inner + 19]]);
    if old_dst != fake_ip {
        b[inner + 16..inner + 20].copy_from_slice(&fake_ip.to_be_bytes());
        let inner_csum = u16::from_be_bytes([b[inner + 10], b[inner + 11]]);
        b[inner + 10..inner + 12]
            .copy_from_slice(&csum_update_u32(inner_csum, old_dst, fake_ip).to_be_bytes());
        // Recompute outer ICMP checksum over the IPv4 Total Length slice
        b[ihl + 2] = 0;
        b[ihl + 3] = 0;
        let icmp_csum = internet_checksum(&b[ihl..ip_total_len], 0);
        b[ihl + 2..ihl + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    }
    0
}

/// Rewrites the embedded original IPv6 destination address inside an ICMPv6 Type 2 (Packet Too Big)
/// error packet back to `fake_ip_16`, recomputing the RFC 8200 ICMPv6 checksum.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_rewrite_icmp_v6_pmtud(
    pkt: *mut u8,
    pkt_len: usize,
    fake_ip_16: *const u8,
) -> i32 {
    if pkt.is_null() || fake_ip_16.is_null() || pkt_len < 96 || pkt_len > MAX_L4_PACKET {
        return -1;
    }
    let b = slice::from_raw_parts_mut(pkt, pkt_len);
    if (b[0] >> 4) != 6 {
        return -1;
    }
    let payload_len = u16::from_be_bytes([b[4], b[5]]) as usize;
    let ip_total_len = 40usize.saturating_add(payload_len);
    if ip_total_len > pkt_len {
        return -1;
    }
    let Some((proto, l4_off, is_non_first_frag)) = parse_ipv6_l4(&b[..ip_total_len]) else {
        return -1;
    };
    if is_non_first_frag || proto != 58 || l4_off + 56 > ip_total_len || b[l4_off] != 2 {
        return -1;
    }
    let inner = l4_off + 8;
    if (b[inner] >> 4) != 6 {
        return -1;
    }
    let fake = slice::from_raw_parts(fake_ip_16, 16);
    if &b[inner + 24..inner + 40] != fake {
        b[inner + 24..inner + 40].copy_from_slice(fake);
        b[l4_off + 2] = 0;
        b[l4_off + 3] = 0;
        let icmp_len = (ip_total_len - l4_off) as u32;
        let mut pseudo: u32 = 0;
        let mut i = 8usize;
        while i < 40 {
            pseudo += u16::from_be_bytes([b[i], b[i + 1]]) as u32;
            i += 2;
        }
        pseudo += icmp_len + 58u32;
        let csum = internet_checksum(&b[l4_off..ip_total_len], pseudo);
        b[l4_off + 2..l4_off + 4].copy_from_slice(&csum.to_be_bytes());
    }
    0
}
