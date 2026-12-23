use std::collections::VecDeque;
use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};

use crate::anytls_probe::build_rustls_config;

const DOH_TCP_BUF_SIZE: usize = 16 * 1024;
const DOH_MAX_QUEUE: usize = 32;
const DOH_MAX_TX_PKTS: usize = 64;
const DOH_MAX_HTTP_RX: usize = 64 * 1024;
const DOH_LOCAL_PORT_START: u16 = 61_100;
const DOH_LOCAL_PORT_SPAN: u16 = 800;
const DOH_IN_FLIGHT_TIMEOUT: Duration = Duration::from_millis(2_500);
const DOH_CONNECT_TIMEOUT: Duration = Duration::from_millis(3_000);
const DOH_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DohEndpoint {
    pub url: String,
    pub server_ip: Ipv4Addr,
    pub server_port: u16,
    pub sni_host: String,
    pub host_header: String,
    pub path: String,
}

impl DohEndpoint {
    /// Parses an `https://` DoH URL together with resolved IPv4 bootstrap addresses.
    pub fn parse(raw_url: &str, bootstrap_v4: &[Ipv4Addr]) -> Option<Self> {
        let trimmed = raw_url.trim();
        let rest = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("HTTPS://"))?;
        let rest = rest.split('#').next().unwrap_or("");
        if rest.is_empty() {
            return None;
        }
        let split_idx = [rest.find('/'), rest.find('?')].into_iter().flatten().min();
        let (authority, path_part) = match split_idx {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/dns-query"),
        };
        if authority.is_empty() || authority.starts_with('[') {
            // IPv6 literal DoH authority is not supported over IPv4 WARP internal socket.
            return None;
        }
        let (host_str, port) = match authority.rsplit_once(':') {
            Some((h, p_str)) if !h.is_empty() => match p_str.parse::<u16>() {
                Ok(p) if p > 0 => (h, p),
                _ => return None,
            },
            _ => (authority, 443u16),
        };
        let sni_host = host_str.to_ascii_lowercase();
        let server_ip = sni_host
            .parse::<Ipv4Addr>()
            .ok()
            .or_else(|| bootstrap_v4.first().copied())?;
        let host_header = if port == 443 {
            sni_host.clone()
        } else {
            format!("{}:{}", sni_host, port)
        };
        let path = if path_part.is_empty() {
            "/dns-query".to_string()
        } else if path_part.starts_with('?') {
            format!("/dns-query{}", path_part)
        } else {
            path_part.to_string()
        };
        if !path.starts_with('/')
            || path.len() > 2048
            || path.bytes().any(|b| b <= 0x20 || b == 0x7F)
        {
            return None;
        }
        // Validate ServerName early so we never construct an unusable endpoint.
        ServerName::try_from(sni_host.clone()).ok()?;
        Some(Self {
            url: trimmed.to_string(),
            server_ip,
            server_port: port,
            sni_host,
            host_header,
            path,
        })
    }
}

struct DohDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl DohDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(16),
            tx_queue: VecDeque::with_capacity(16),
            mtu: mtu.clamp(576, 1500),
        }
    }
}

struct DohRxToken {
    buf: Vec<u8>,
}

impl RxToken for DohRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buf)
    }
}

struct DohTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl<'a> TxToken for DohTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        if self.tx_queue.len() < DOH_MAX_TX_PKTS {
            self.tx_queue.push_back(buf);
        }
        res
    }
}

impl Device for DohDevice {
    type RxToken<'a> = DohRxToken where Self: 'a;
    type TxToken<'a> = DohTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            DohRxToken { buf: pkt },
            DohTxToken {
                tx_queue: &mut self.tx_queue,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= DOH_MAX_TX_PKTS {
            return None;
        }
        Some(DohTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct ActiveDohConn {
    iface: Interface,
    device: DohDevice,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    local_port: u16,
    tls: ClientConnection,
    tls_tx_buf: Vec<u8>,
    http_rx_buf: Vec<u8>,
    in_flight: Option<(u16, Instant)>,
    connected_at: Instant,
    last_activity: Instant,
}

enum HttpParseResult {
    Incomplete,
    Complete {
        body: Vec<u8>,
        consumed: usize,
        close: bool,
    },
    Error,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

enum ChunkParse {
    Complete(Vec<u8>, usize),
    Incomplete,
    Error,
}

fn parse_chunked_body(data: &[u8]) -> ChunkParse {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(line_end) = find_subslice(&data[pos..], b"\r\n") else {
            return if data.len().saturating_sub(pos) > 128 {
                ChunkParse::Error
            } else {
                ChunkParse::Incomplete
            };
        };
        let Ok(size_line) = std::str::from_utf8(&data[pos..pos + line_end]) else {
            return ChunkParse::Error;
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || hex_part.len() > 16 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ChunkParse::Error;
        }
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            return ChunkParse::Error;
        };
        pos += line_end + 2;
        if chunk_len == 0 {
            // Consume optional trailer lines ending in CRLF (or immediate CRLF).
            if data.len() < pos + 2 {
                return ChunkParse::Incomplete;
            }
            if &data[pos..pos + 2] == b"\r\n" {
                pos += 2;
                return ChunkParse::Complete(out, pos);
            }
            let Some(trailer_end) = find_subslice(&data[pos..], b"\r\n\r\n") else {
                return if data.len().saturating_sub(pos) > 4096 {
                    ChunkParse::Error
                } else {
                    ChunkParse::Incomplete
                };
            };
            pos += trailer_end + 4;
            return ChunkParse::Complete(out, pos);
        }
        if chunk_len > DOH_MAX_HTTP_RX || out.len().saturating_add(chunk_len) > DOH_MAX_HTTP_RX {
            return ChunkParse::Error;
        }
        let Some(chunk_end) = pos.checked_add(chunk_len).and_then(|v| v.checked_add(2)) else {
            return ChunkParse::Error;
        };
        if data.len() < chunk_end {
            return ChunkParse::Incomplete;
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len;
        if &data[pos..pos + 2] != b"\r\n" {
            return ChunkParse::Error;
        }
        pos += 2;
    }
}

fn parse_http_doh_response(buf: &[u8]) -> HttpParseResult {
    let Some(hdr_end) = find_subslice(buf, b"\r\n\r\n") else {
        return if buf.len() > 8192 {
            HttpParseResult::Error
        } else {
            HttpParseResult::Incomplete
        };
    };
    let Ok(hdr_str) = std::str::from_utf8(&buf[..hdr_end]) else {
        return HttpParseResult::Error;
    };
    let mut lines = hdr_str.split("\r\n");
    let Some(status_line) = lines.next() else {
        return HttpParseResult::Error;
    };
    let mut status_parts = status_line.split_ascii_whitespace();
    let status_ok = match (status_parts.next(), status_parts.next()) {
        (Some(ver), Some(code)) => ver.starts_with("HTTP/1.") && code == "200",
        _ => false,
    };
    if !status_ok {
        return HttpParseResult::Error;
    }

    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut is_chunked = false;
    let mut close = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "content-length" {
                let Ok(n) = vl.parse::<usize>() else {
                    return HttpParseResult::Error;
                };
                if n > DOH_MAX_HTTP_RX {
                    return HttpParseResult::Error;
                }
                if let Some(prev) = content_length {
                    if prev != n {
                        return HttpParseResult::Error;
                    }
                } else {
                    content_length = Some(n);
                }
            } else if kl == "transfer-encoding" {
                has_transfer_encoding = true;
                if vl.contains("chunked") {
                    is_chunked = true;
                }
            } else if kl == "connection" && vl.contains("close") {
                close = true;
            }
        }
    }
    if has_transfer_encoding && (content_length.is_some() || !is_chunked) {
        return HttpParseResult::Error;
    }

    let body_start = hdr_end + 4;
    if is_chunked {
        return match parse_chunked_body(&buf[body_start..]) {
            ChunkParse::Complete(body, consumed_body) => HttpParseResult::Complete {
                body,
                consumed: body_start + consumed_body,
                close,
            },
            ChunkParse::Incomplete => HttpParseResult::Incomplete,
            ChunkParse::Error => HttpParseResult::Error,
        };
    }
    if let Some(cl) = content_length {
        if buf.len() < body_start + cl {
            return HttpParseResult::Incomplete;
        }
        let body = buf[body_start..body_start + cl].to_vec();
        return HttpParseResult::Complete {
            body,
            consumed: body_start + cl,
            close,
        };
    }
    HttpParseResult::Error
}

/// Persistent HTTP/1.1 Keep-Alive DoH (RFC 8484) client running over WARP IPv4 via smoltcp + rustls.
pub struct WarpDohClient {
    endpoint: Option<DohEndpoint>,
    tls_cfg: Option<Arc<ClientConfig>>,
    local_v4: Ipv4Addr,
    mtu: usize,
    next_port_offset: u16,
    queue: VecDeque<(u16, Vec<u8>)>,
    conn: Option<ActiveDohConn>,
    last_poll_ms: i64,
}

impl WarpDohClient {
    pub fn new(raw_url: &str, bootstrap_v4: &[Ipv4Addr], local_v4: Ipv4Addr, mtu: u16) -> Self {
        let tls_cfg = build_rustls_config(false, &["http/1.1"]).ok();
        let endpoint = if tls_cfg.is_some() {
            DohEndpoint::parse(raw_url, bootstrap_v4)
        } else {
            None
        };
        Self {
            endpoint,
            tls_cfg,
            local_v4,
            mtu: (mtu as usize).clamp(576, 1500),
            next_port_offset: 0,
            queue: VecDeque::with_capacity(DOH_MAX_QUEUE),
            conn: None,
            last_poll_ms: 0,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.endpoint.is_some() && self.tls_cfg.is_some()
    }

    pub fn needs_poll(&self) -> bool {
        self.conn.is_some() || !self.queue.is_empty()
    }

    pub fn reconfigure(&mut self, raw_url: &str, bootstrap_v4: &[Ipv4Addr], local_v4: Ipv4Addr, mtu: u16) {
        let next_ep = if self.tls_cfg.is_some() {
            DohEndpoint::parse(raw_url, bootstrap_v4)
        } else {
            None
        };
        let next_mtu = (mtu as usize).clamp(576, 1500);
        if self.endpoint != next_ep || self.local_v4 != local_v4 || self.mtu != next_mtu {
            self.endpoint = next_ep;
            self.local_v4 = local_v4;
            self.mtu = next_mtu;
            self.reset();
        }
    }

    pub fn reset(&mut self) {
        if let Some(mut c) = self.conn.take() {
            let sock = c.sockets.get_mut::<tcp::Socket>(c.handle);
            sock.abort();
        }
        self.queue.clear();
    }

    /// Enqueues a wire-format DNS query keyed by `sport_key` (matching `pending_proxy_dns`).
    pub fn enqueue_query(&mut self, sport_key: u16, dns_payload: Vec<u8>) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if dns_payload.is_empty() || dns_payload.len() > 4096 || self.queue.len() >= DOH_MAX_QUEUE {
            return false;
        }
        self.queue.push_back((sport_key, dns_payload));
        true
    }

    /// Retains only queued DNS queries whose `sport_key` satisfies `keep`, preventing
    /// already-resolved (via UDP/53 fallback) or timed-out queries from blocking newer lookups.
    pub fn retain_queries<F: FnMut(u16) -> bool>(&mut self, mut keep: F) {
        self.queue.retain(|(k, _)| keep(*k));
    }

    /// Returns true if an inbound decrypted WARP IPv4 packet belongs to the active DoH TCP flow.
    pub fn matches_inbound_v4(&self, plain: &[u8]) -> bool {
        let (Some(ep), Some(c)) = (&self.endpoint, &self.conn) else {
            return false;
        };
        if plain.len() < 40 || (plain[0] >> 4) != 4 || plain[9] != 6 {
            return false;
        }
        if (u16::from_be_bytes([plain[6], plain[7]]) & 0x1FFF) != 0 {
            return false;
        }
        let ihl = ((plain[0] & 0x0F) as usize) * 4;
        if ihl < 20 || plain.len() < ihl + 20 {
            return false;
        }
        let src_ip = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
        let sport = u16::from_be_bytes([plain[ihl], plain[ihl + 1]]);
        let dport = u16::from_be_bytes([plain[ihl + 2], plain[ihl + 3]]);
        src_ip == ep.server_ip && sport == ep.server_port && dport == c.local_port
    }

    pub fn ingest_v4(&mut self, plain: &[u8]) {
        if let Some(ref mut c) = self.conn {
            if c.device.rx_queue.len() < DOH_MAX_TX_PKTS {
                c.device.rx_queue.push_back(plain.to_vec());
            }
        }
    }

    fn ensure_connected(&mut self, now_ms: i64, now_inst: Instant) {
        if self.conn.is_some() || self.queue.is_empty() {
            return;
        }
        let (Some(ep), Some(tls_cfg)) = (&self.endpoint, &self.tls_cfg) else {
            return;
        };
        let Ok(server_name) = ServerName::try_from(ep.sni_host.clone()) else {
            return;
        };
        let Ok(tls) = ClientConnection::new(Arc::clone(tls_cfg), server_name) else {
            return;
        };

        let mut device = DohDevice::new(self.mtu);
        let mut config = Config::new(HardwareAddress::Ip);
        let seed = (now_ms as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (self.next_port_offset as u64);
        config.random_seed = seed;
        let ts = SmolInstant::from_millis(now_ms.max(self.last_poll_ms));
        let mut iface = Interface::new(config, &mut device, ts);
        let local_octets = self.local_v4.octets();
        let local_smol = Ipv4Address::new(local_octets[0], local_octets[1], local_octets[2], local_octets[3]);
        iface.update_ip_addrs(|ip_addrs| {
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv4(local_smol), 0));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(local_smol);
        iface.set_any_ip(true);

        let rx_buf = tcp::SocketBuffer::new(vec![0u8; DOH_TCP_BUF_SIZE]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; DOH_TCP_BUF_SIZE]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        let local_port = DOH_LOCAL_PORT_START + (self.next_port_offset % DOH_LOCAL_PORT_SPAN);
        self.next_port_offset = self.next_port_offset.wrapping_add(1);

        let remote_octets = ep.server_ip.octets();
        let remote_smol = Ipv4Address::new(remote_octets[0], remote_octets[1], remote_octets[2], remote_octets[3]);
        if sock
            .connect(
                iface.context(),
                (IpAddress::Ipv4(remote_smol), ep.server_port),
                (IpAddress::Ipv4(local_smol), local_port),
            )
            .is_err()
        {
            return;
        }
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(sock);
        self.conn = Some(ActiveDohConn {
            iface,
            device,
            sockets,
            handle,
            local_port,
            tls,
            tls_tx_buf: Vec::with_capacity(4096),
            http_rx_buf: Vec::with_capacity(2048),
            in_flight: None,
            connected_at: now_inst,
            last_activity: now_inst,
        });
    }

    /// Drives the smoltcp TCP + rustls TLS + HTTP/1.1 DoH state machine.
    /// Returns `(outbound_ipv4_packets, completed_dns_responses)`.
    pub fn poll(&mut self, now_ms: i64, now_inst: Instant) -> (Vec<Vec<u8>>, Vec<(u16, Vec<u8>)>) {
        let clamped_ms = now_ms.max(self.last_poll_ms);
        self.last_poll_ms = clamped_ms;

        self.ensure_connected(clamped_ms, now_inst);

        let mut out_pkts: Vec<Vec<u8>> = Vec::new();
        let mut completed: Vec<(u16, Vec<u8>)> = Vec::new();
        let Some(ep) = self.endpoint.as_ref() else {
            return (out_pkts, completed);
        };

        let mut drop_conn = false;
        if let Some(ref mut c) = self.conn {
            let ts = SmolInstant::from_millis(clamped_ms);
            let _ = c.iface.poll(ts, &mut c.device, &mut c.sockets);

            let sock = c.sockets.get_mut::<tcp::Socket>(c.handle);
            let state = sock.state();
            if matches!(
                state,
                tcp::State::Closed
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::TimeWait
            ) {
                drop_conn = true;
            } else {
                // 1. Read encrypted TLS bytes from TCP socket into rustls.
                let mut rx_tmp = [0u8; 4096];
                while sock.can_recv() {
                    match sock.recv_slice(&mut rx_tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            c.last_activity = now_inst;
                            let mut cur = Cursor::new(&rx_tmp[..n]);
                            while (cur.position() as usize) < n {
                                match c.tls.read_tls(&mut cur) {
                                    Ok(0) => break,
                                    Ok(_) => {
                                        if c.tls.process_new_packets().is_err() {
                                            drop_conn = true;
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        drop_conn = true;
                                        break;
                                    }
                                }
                            }
                            if drop_conn {
                                break;
                            }
                        }
                        Err(_) => {
                            drop_conn = true;
                            break;
                        }
                    }
                }

                // 2. Drain decrypted HTTP response bytes from rustls.
                if !drop_conn {
                    let mut plain_tmp = [0u8; 4096];
                    loop {
                        match c.tls.reader().read(&mut plain_tmp) {
                            Ok(0) => break,
                            Ok(n) => {
                                c.last_activity = now_inst;
                                if c.http_rx_buf.len().saturating_add(n) > DOH_MAX_HTTP_RX {
                                    drop_conn = true;
                                    break;
                                }
                                c.http_rx_buf.extend_from_slice(&plain_tmp[..n]);
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                drop_conn = true;
                                break;
                            }
                        }
                    }
                }

                // 3. Parse HTTP/1.1 DoH response if a query is in flight.
                if !drop_conn && c.in_flight.is_some() && !c.http_rx_buf.is_empty() {
                    match parse_http_doh_response(&c.http_rx_buf) {
                        HttpParseResult::Complete { body, consumed, close } => {
                            c.http_rx_buf.drain(..consumed);
                            if let Some((sport_key, _)) = c.in_flight.take() {
                                if body.len() >= 12 {
                                    completed.push((sport_key, body));
                                }
                            }
                            c.last_activity = now_inst;
                            if close {
                                drop_conn = true;
                            }
                        }
                        HttpParseResult::Incomplete => {}
                        HttpParseResult::Error => {
                            drop_conn = true;
                        }
                    }
                }

                if !drop_conn && state == tcp::State::CloseWait && !sock.can_recv() {
                    drop_conn = true;
                }

                // 4. Send next queued DoH POST request when TCP is Established and no request is in flight.
                if !drop_conn && state == tcp::State::Established && c.in_flight.is_none() {
                    if let Some((sport_key, dns_query)) = self.queue.pop_front() {
                        let req_hdr = format!(
                            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            ep.path,
                            ep.host_header,
                            dns_query.len()
                        );
                        if c.tls.writer().write_all(req_hdr.as_bytes()).is_ok()
                            && c.tls.writer().write_all(&dns_query).is_ok()
                        {
                            c.in_flight = Some((sport_key, now_inst));
                            c.last_activity = now_inst;
                        } else {
                            self.queue.push_front((sport_key, dns_query));
                            drop_conn = true;
                        }
                    }
                }

                // 5. Flush encrypted TLS records into smoltcp TCP TX buffer.
                if !drop_conn && state == tcp::State::Established {
                    while c.tls.wants_write() {
                        if c.tls_tx_buf.len() >= 64 * 1024 || c.tls.write_tls(&mut c.tls_tx_buf).is_err() {
                            drop_conn = true;
                            break;
                        }
                    }
                    if !drop_conn && !c.tls_tx_buf.is_empty() && sock.can_send() {
                        match sock.send_slice(&c.tls_tx_buf) {
                            Ok(n) if n > 0 => {
                                c.tls_tx_buf.drain(..n);
                                c.last_activity = now_inst;
                            }
                            Ok(_) => {}
                            Err(_) => {
                                drop_conn = true;
                            }
                        }
                    }
                }

                // 6. Enforce connect, in-flight, and idle timeouts.
                if !drop_conn {
                    if state != tcp::State::Established
                        && now_inst.duration_since(c.connected_at) >= DOH_CONNECT_TIMEOUT
                    {
                        drop_conn = true;
                    } else if let Some((_, sent_at)) = c.in_flight {
                        if now_inst.duration_since(sent_at) >= DOH_IN_FLIGHT_TIMEOUT {
                            drop_conn = true;
                        }
                    } else if self.queue.is_empty()
                        && now_inst.duration_since(c.last_activity) >= DOH_IDLE_TIMEOUT
                    {
                        drop_conn = true;
                    }
                }
            }

            // Poll once more to emit any newly queued TCP segments.
            let _ = c.iface.poll(ts, &mut c.device, &mut c.sockets);
            while let Some(pkt) = c.device.tx_queue.pop_front() {
                out_pkts.push(pkt);
            }
        }

        if drop_conn {
            if let Some(mut c) = self.conn.take() {
                let sock = c.sockets.get_mut::<tcp::Socket>(c.handle);
                sock.abort();
            }
        }

        (out_pkts, completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_doh_endpoint_parse() {
        let ep = DohEndpoint::parse(
            "https://dns.nextdns.io/a1b2c3",
            &[Ipv4Addr::new(45, 90, 28, 0)],
        )
        .expect("nextdns doh");
        assert_eq!(ep.server_ip, Ipv4Addr::new(45, 90, 28, 0));
        assert_eq!(ep.server_port, 443);
        assert_eq!(ep.sni_host, "dns.nextdns.io");
        assert_eq!(ep.host_header, "dns.nextdns.io");
        assert_eq!(ep.path, "/a1b2c3");

        let custom_port = DohEndpoint::parse(
            "https://1.1.1.1:8443/dns-query",
            &[],
        )
        .expect("literal ip doh");
        assert_eq!(custom_port.server_ip, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(custom_port.server_port, 8443);
        assert_eq!(custom_port.host_header, "1.1.1.1:8443");
    }

    #[test]
    fn test_http_doh_content_length_and_chunked() {
        let wire = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            wire.len()
        )
        .into_bytes();
        resp.extend_from_slice(&wire);
        match parse_http_doh_response(&resp) {
            HttpParseResult::Complete { body, consumed, close } => {
                assert_eq!(body, wire);
                assert_eq!(consumed, resp.len());
                assert!(!close);
            }
            _ => panic!("expected complete content-length response"),
        }

        let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nc\r\n".to_vec();
        chunked.extend_from_slice(&wire);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        match parse_http_doh_response(&chunked) {
            HttpParseResult::Complete { body, consumed, close } => {
                assert_eq!(body, wire);
                assert_eq!(consumed, chunked.len());
                assert!(close);
            }
            _ => panic!("expected complete chunked response"),
        }
    }
}
