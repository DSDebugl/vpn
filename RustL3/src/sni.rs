use std::slice;

// MARK: - Zero-panic TLS SNI, QUIC Initial SNI & HTTP Host Sniffer

/// Parses a TLS ClientHello Handshake message starting at handshake type `0x01`
/// (used directly by QUIC CRYPTO frames and after stripping the 5-byte TLS record header).
pub(crate) fn sniff_tls_handshake_sni(hs: &[u8]) -> Option<&str> {
    if hs.len() < 39 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let end = (4 + hs_len).min(hs.len());
    let mut pos = 4;
    if pos + 34 > end {
        return None;
    }
    pos += 2 + 32; // client_version + random
    let sid_len = *hs.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > end {
        return None;
    }
    let comp_len = *hs.get(pos)? as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
            let mut sp = pos + 2;
            let s_end = (sp + list_len).min(pos + ext_len);
            while sp + 3 <= s_end {
                let name_type = hs[sp];
                let name_len = u16::from_be_bytes([hs[sp + 1], hs[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > s_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 && name_len <= 253 {
                    if let Ok(host) = std::str::from_utf8(&hs[sp..sp + name_len]) {
                        return Some(host);
                    }
                }
                sp += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn sniff_tls_sni(payload: &[u8]) -> Option<&str> {
    if payload.len() < 44 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let end = (5 + record_len).min(payload.len());
    sniff_tls_handshake_sni(&payload[5..end])
}

fn sniff_http_host(payload: &[u8]) -> Option<&str> {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let head = &payload[..payload.len().min(2048)];
    let mut pos = 0usize;
    let mut first_line = true;
    while pos < head.len() {
        let rem = &head[pos..];
        let line_end = rem
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(rem.len());
        let hdr_bytes = &rem[..line_end];
        let next_pos = if line_end + 2 <= rem.len() {
            pos + line_end + 2
        } else {
            head.len()
        };
        if first_line {
            first_line = false;
            pos = next_pos;
            continue;
        }
        if hdr_bytes.is_empty() {
            break;
        }
        if hdr_bytes.len() > 5 && hdr_bytes[..5].eq_ignore_ascii_case(b"host:") {
            if let Ok(raw_val) = std::str::from_utf8(&hdr_bytes[5..]) {
                let mut val = raw_val.trim();
                if let Some(colon) = val.rfind(':') {
                    if !val.starts_with('[') && val[colon + 1..].bytes().all(|b| b.is_ascii_digit()) {
                        val = &val[..colon];
                    }
                }
                if !val.is_empty() && val.len() <= 253 {
                    return Some(val);
                }
            }
            break;
        }
        pos = next_pos;
    }
    None
}

pub(crate) fn tls_client_hello_expected_len(payload: &[u8]) -> Option<usize> {
    if payload.len() >= 5 && payload[0] == 0x16 && payload[1] == 0x03 {
        let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
        if rec_len > 0 {
            return Some((5usize.saturating_add(rec_len)).min(4096));
        }
    }
    None
}

pub(crate) fn sniff_valid_domain_host(payload: &[u8]) -> Option<String> {
    let raw = sniff_tls_sni(payload).or_else(|| sniff_http_host(payload))?;
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return None;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return None;
        }
        if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return None;
        }
    }
    const LOCAL_SUFFIXES: [&str; 6] = [
        ".local",
        ".arpa",
        ".lan",
        ".home",
        ".internal",
        ".localhost",
    ];
    if LOCAL_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return None;
    }
    Some(lower)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_sniff_host(
    payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if payload.is_null() || out_buf.is_null() || payload_len == 0 || out_cap == 0 {
        return 0;
    }
    let data = slice::from_raw_parts(payload, payload_len.min(4096));
    let host = sniff_tls_sni(data).or_else(|| sniff_http_host(data));
    let Some(h) = host else {
        return 0;
    };
    let bytes = h.as_bytes();
    if bytes.len() > out_cap {
        return 0;
    }
    let out = slice::from_raw_parts_mut(out_buf, out_cap);
    out[..bytes.len()].copy_from_slice(bytes);
    bytes.len()
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_sniff_quic_sni(
    udp_payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if udp_payload.is_null() || out_buf.is_null() || payload_len < 64 || out_cap == 0 {
        return 0;
    }
    let data = slice::from_raw_parts(udp_payload, payload_len.min(4096));
    let Some(host) = crate::quic_sni::sniff_quic_initial_sni(data) else {
        return 0;
    };
    let bytes = host.as_bytes();
    if bytes.len() > out_cap {
        return 0;
    }
    let out = slice::from_raw_parts_mut(out_buf, out_cap);
    out[..bytes.len()].copy_from_slice(bytes);
    bytes.len()
}

/// Merges a QUIC Initial packet's CRYPTO frames into caller-owned `crypto_buf` and extracts SNI if complete.
/// Returns >0 (SNI byte length) on match, 0 if valid Initial fragment merged but SNI incomplete, -1 if not a QUIC Initial.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_quic_reassemble_sni(
    udp_payload: *const u8,
    payload_len: usize,
    crypto_buf: *mut u8,
    crypto_cap: usize,
    crypto_max: *mut usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> isize {
    if udp_payload.is_null()
        || crypto_buf.is_null()
        || crypto_max.is_null()
        || out_buf.is_null()
        || payload_len < 64
        || crypto_cap < 64
        || out_cap == 0
    {
        return -1;
    }
    let data = slice::from_raw_parts(udp_payload, payload_len.min(4096));
    let cbuf = slice::from_raw_parts_mut(crypto_buf, crypto_cap.min(4096));
    let cmax = &mut *crypto_max;
    if *cmax > cbuf.len() {
        *cmax = cbuf.len();
    }
    match crate::quic_sni::reassemble_quic_initial_sni(data, cbuf, cmax) {
        Err(()) => -1,
        Ok(None) => 0,
        Ok(Some(host)) => {
            let bytes = host.as_bytes();
            if bytes.len() > out_cap {
                return -1;
            }
            let out = slice::from_raw_parts_mut(out_buf, out_cap);
            out[..bytes.len()].copy_from_slice(bytes);
            bytes.len() as isize
        }
    }
}
