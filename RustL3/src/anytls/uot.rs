//! sing-box UDP-over-TCP (UoT v2) client transport over AnyTLS multiplexed streams.
//!
//! Wire format (sing-box UoT v2 multi-destination mode):
//! - Stream target: `TargetAddr::Domain("sp.v2.udp-over-tcp.arpa", 0)`
//! - Stream prelude: `[isConnect: u8 = 0][UoT AddrParser destination: ATYP=0x00, 0.0.0.0, port=0]` (8 bytes)
//! - Each datagram: `[UoT AddrParser (0x00=IPv4, 0x01=IPv6, 0x02=Domain + addr + port u16 BE)][length: u16 BE][payload]`
//!
//! Graceful downgrade:
//! - If the server rejects UoT v2 (SYNACK error / immediate close with zero replies),
//!   the outbound transitions from `V2` -> `V1Fallback` (`sp.udp-over-tcp.arpa`, no `isConnect` byte)
//!   and if UoT v1 is also rejected -> `Drop`.
//!
//! Resource bounds:
//! - Strictly bounded NAT table (`MAX_UOT_NAT_SESSIONS = 32`)
//! - Strictly bounded per-session uplink queue (`UOT_UPLINK_QUEUE_CAP = 64`)
//! - Strict 60-second idle NAT expiry (`UOT_IDLE_TIMEOUT = 60s`)

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::anytls::mux::DownlinkEvent;
use crate::anytls::pool::AnyTlsSessionPool;
use crate::anytls::proto::TargetAddr;

pub const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
pub use crate::anytls::proto::UOT_MAGIC_HOST as UOT_V1_MAGIC_HOST;
pub const MAX_UOT_NAT_SESSIONS: usize = 32;
pub const UOT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UOT_UPLINK_QUEUE_CAP: usize = 64;
const UOT_MAX_SESSION_QUEUE_BYTES: usize = 256 * 1024;
const UOT_MAX_GLOBAL_QUEUE_BYTES: usize = 2 * 1024 * 1024;
const UOT_MAX_READ_BUF_BYTES: usize = 128 * 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UotDowngradeState {
    V2 = 0,
    V1Fallback = 1,
    Drop = 2,
}

impl UotDowngradeState {
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::V1Fallback,
            2 => Self::Drop,
            _ => Self::V2,
        }
    }

    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V2 => "v2",
            Self::V1Fallback => "v1_fallback",
            Self::Drop => "drop",
        }
    }
}

/// sing-box UoT AddrParser ATYP constants (distinct from SOCKS5 ATYP).
const UOT_ATYP_IPV4: u8 = 0x00;
const UOT_ATYP_IPV6: u8 = 0x01;
const UOT_ATYP_DOMAIN: u8 = 0x02;

/// Encodes the 8-byte sing-box UoT v2 request prelude:
/// `[isConnect: u8][ATYP=0x00 (IPv4)][0.0.0.0][port=0]`.
#[inline]
pub fn encode_uot_v2_header(is_connect: bool) -> [u8; 8] {
    [if is_connect { 1 } else { 0 }, UOT_ATYP_IPV4, 0, 0, 0, 0, 0, 0]
}

fn encode_uot_addr(target: &TargetAddr, out: &mut Vec<u8>) -> Result<(), String> {
    match target {
        TargetAddr::V4(ip, port) => {
            out.push(UOT_ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::V6(ip, port) => {
            out.push(UOT_ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(format!("invalid uot domain length: {}", bytes.len()));
            }
            out.push(UOT_ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

fn decode_uot_addr(buf: &[u8]) -> Result<Option<(TargetAddr, usize)>, String> {
    if buf.is_empty() {
        return Ok(None);
    }
    match buf[0] {
        UOT_ATYP_IPV4 => {
            if buf.len() < 7 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some((TargetAddr::V4(ip, port), 7)))
        }
        UOT_ATYP_IPV6 => {
            if buf.len() < 19 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some((TargetAddr::V6(ip, port), 19)))
        }
        UOT_ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let dlen = buf[1] as usize;
            if dlen == 0 {
                return Err("invalid empty uot domain".to_string());
            }
            let total = 4 + dlen;
            if buf.len() < total {
                return Ok(None);
            }
            let host = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|_| "invalid utf-8 uot domain".to_string())?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            Ok(Some((TargetAddr::Domain(host, port), total)))
        }
        other => Err(format!("invalid uot atyp 0x{other:02x}")),
    }
}

/// Encodes a single sing-box UoT datagram: `[UoT AddrParser][len: u16 BE][payload]`.
pub fn encode_uot_packet(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > u16::MAX as usize {
        return Err(format!("uot payload too large: {}", payload.len()));
    }
    let mut out = Vec::with_capacity(24 + payload.len());
    encode_uot_addr(target, &mut out)?;
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes the next complete sing-box UoT datagram from `buf`, returning `Ok(None)` when incomplete.
pub fn decode_uot_packet(buf: &[u8]) -> Result<Option<(TargetAddr, Vec<u8>, usize)>, String> {
    let Some((target, addr_len)) = decode_uot_addr(buf)? else {
        return Ok(None);
    };
    if buf.len() < addr_len + 2 {
        return Ok(None);
    }
    let plen = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]) as usize;
    let total = addr_len + 2 + plen;
    if buf.len() < total {
        return Ok(None);
    }
    let payload = buf[addr_len + 2..total].to_vec();
    Ok(Some((target, payload, total)))
}

#[derive(Default, Debug)]
pub struct OutboundUdpTelemetry {
    pub active_uot_nat: AtomicUsize,
    pub icmp443_rejects: AtomicU64,
    pub uot_tx_packets: AtomicU64,
    pub uot_rx_packets: AtomicU64,
    pub uot_downgrade_state: AtomicU8,
}

impl OutboundUdpTelemetry {
    #[inline]
    pub fn downgrade_state(&self) -> UotDowngradeState {
        UotDowngradeState::from_u8(self.uot_downgrade_state.load(Ordering::Acquire))
    }

    #[inline]
    pub fn record_v2_rejected(&self) {
        let _ = self.uot_downgrade_state.compare_exchange(
            UotDowngradeState::V2 as u8,
            UotDowngradeState::V1Fallback as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    #[inline]
    pub fn record_v1_rejected(&self) {
        let _ = self.uot_downgrade_state.compare_exchange(
            UotDowngradeState::V1Fallback as u8,
            UotDowngradeState::Drop as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    #[inline]
    pub fn reset_downgrade(&self) {
        self.uot_downgrade_state
            .store(UotDowngradeState::V2 as u8, Ordering::Release);
    }
}

struct UotOutboundPacket {
    target: TargetAddr,
    orig_dst_ip: IpAddr,
    orig_dst_port: u16,
    payload: Vec<u8>,
    accounted_bytes: usize,
    session_bytes: Arc<AtomicUsize>,
    global_bytes: Arc<AtomicUsize>,
}

impl Drop for UotOutboundPacket {
    fn drop(&mut self) {
        if self.accounted_bytes > 0 {
            let n = self.accounted_bytes;
            let _ = self.session_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(n))
            });
            let _ = self.global_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(n))
            });
            self.accounted_bytes = 0;
        }
    }
}

struct UotNatHandle {
    tx: mpsc::Sender<UotOutboundPacket>,
    queued_bytes: Arc<AtomicUsize>,
    last_used_ms: u64,
}

/// Manages bounded UoT v2/v1 NAT sessions per `(outbound_id, client_src_ip, client_src_port, fake_dst_key)`.
pub struct UotManager {
    sessions: HashMap<(u16, IpAddr, u16, Option<(IpAddr, u16)>), UotNatHandle>,
    telemetry: Arc<Mutex<HashMap<u16, Arc<OutboundUdpTelemetry>>>>,
    global_queued_bytes: Arc<AtomicUsize>,
}

impl UotManager {
    pub fn new(telemetry: Arc<Mutex<HashMap<u16, Arc<OutboundUdpTelemetry>>>>) -> Self {
        Self {
            sessions: HashMap::new(),
            telemetry,
            global_queued_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn telemetry_for(&self, outbound_id: u16) -> Arc<OutboundUdpTelemetry> {
        if let Ok(mut map) = self.telemetry.lock() {
            return Arc::clone(
                map.entry(outbound_id)
                    .or_insert_with(|| Arc::new(OutboundUdpTelemetry::default())),
            );
        }
        Arc::new(OutboundUdpTelemetry::default())
    }

    pub fn record_icmp443_reject(&self, outbound_id: u16) {
        let tel = self.telemetry_for(outbound_id);
        tel.icmp443_rejects.fetch_add(1, Ordering::Relaxed);
    }

    pub fn evict_expired(&mut self) {
        let now_ms = crate::anytls::monotonic_boot_ms();
        let timeout_ms = UOT_IDLE_TIMEOUT.as_millis() as u64;
        self.sessions
            .retain(|_, h| now_ms.saturating_sub(h.last_used_ms) < timeout_ms && !h.tx.is_closed());
    }

    pub fn reset_all(&mut self) {
        self.sessions.clear();
        if let Ok(map) = self.telemetry.lock() {
            for tel in map.values() {
                tel.reset_downgrade();
            }
        }
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` if the outbound has already downgraded to `UotDowngradeState::Drop`.
    pub fn is_dropped(&self, outbound_id: u16) -> bool {
        if let Ok(map) = self.telemetry.lock() {
            if let Some(tel) = map.get(&outbound_id) {
                return tel.downgrade_state() == UotDowngradeState::Drop;
            }
        }
        false
    }

    /// Returns `true` if `send_packet` will take a fast path (existing open session or `Drop` downgrade)
    /// without dialing a new AnyTLS mux session, so callers can avoid acquiring a half-open probe lease.
    pub fn will_skip_dial(
        &self,
        outbound_id: u16,
        src_ip: IpAddr,
        src_port: u16,
        orig_dst_ip: IpAddr,
        orig_dst_port: u16,
    ) -> bool {
        if self.is_dropped(outbound_id) {
            return true;
        }
        let fake_dst_key = if is_fake_v4_addr(orig_dst_ip) || is_fake_v6_addr(orig_dst_ip) {
            Some((orig_dst_ip, orig_dst_port))
        } else {
            None
        };
        let key = (outbound_id, src_ip, src_port, fake_dst_key);
        self.sessions.get(&key).map_or(false, |s| !s.tx.is_closed())
    }

    /// Sends a UDP payload over the target AnyTLS pool using UoT v2 (with graceful v1/drop downgrade).
    /// Returns `false` if dropped due to policy/downgrade/capacity.
    #[allow(clippy::too_many_arguments)]
    pub fn send_packet<F>(
        &mut self,
        outbound_id: u16,
        pool: Arc<AnyTlsSessionPool>,
        breaker: Option<Arc<crate::outbound::CandidateCircuitBreaker>>,
        probe_token: Option<u64>,
        src_ip: IpAddr,
        src_port: u16,
        orig_dst_ip: IpAddr,
        orig_dst_port: u16,
        target: TargetAddr,
        payload: Vec<u8>,
        on_reply: F,
    ) -> bool
    where
        F: Fn(IpAddr, u16, IpAddr, u16, &[u8]) + Send + 'static,
    {
        let tel = self.telemetry_for(outbound_id);
        let state = tel.downgrade_state();
        if state == UotDowngradeState::Drop {
            if let Some(ref b) = breaker {
                b.release_probe(probe_token);
            }
            return false;
        }

        let fake_dst_key = if is_fake_v4_addr(orig_dst_ip) || is_fake_v6_addr(orig_dst_ip) {
            Some((orig_dst_ip, orig_dst_port))
        } else {
            None
        };
        let key = (outbound_id, src_ip, src_port, fake_dst_key);
        let now_ms = crate::anytls::monotonic_boot_ms();
        let pkt_bytes = payload.len().max(1);
        let global_now = self.global_queued_bytes.load(Ordering::Relaxed);
        if global_now.saturating_add(pkt_bytes) > UOT_MAX_GLOBAL_QUEUE_BYTES {
            if let Some(ref b) = breaker {
                b.release_probe(probe_token);
            }
            return false;
        }

        let mut payload_opt = Some(payload);
        let mut target_opt = Some(target);

        if let Some(existing) = self.sessions.get_mut(&key) {
            existing.last_used_ms = now_ms;
            let sess_now = existing.queued_bytes.load(Ordering::Relaxed);
            if sess_now.saturating_add(pkt_bytes) > UOT_MAX_SESSION_QUEUE_BYTES {
                if let Some(ref b) = breaker {
                    b.release_probe(probe_token);
                }
                return false;
            }
            let session_bytes = Arc::clone(&existing.queued_bytes);
            let global_bytes = Arc::clone(&self.global_queued_bytes);
            session_bytes.fetch_add(pkt_bytes, Ordering::Relaxed);
            global_bytes.fetch_add(pkt_bytes, Ordering::Relaxed);
            let pkt = UotOutboundPacket {
                target: target_opt.take().unwrap_or(TargetAddr::V4(Ipv4Addr::UNSPECIFIED, 0)),
                orig_dst_ip,
                orig_dst_port,
                payload: payload_opt.take().unwrap_or_default(),
                accounted_bytes: pkt_bytes,
                session_bytes,
                global_bytes,
            };
            match existing.tx.try_send(pkt) {
                Ok(()) => {
                    if let Some(ref b) = breaker {
                        b.release_probe(probe_token);
                    }
                    tel.uot_tx_packets.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Err(mpsc::error::TrySendError::Full(_dropped)) => {
                    if let Some(ref b) = breaker {
                        b.release_probe(probe_token);
                    }
                    // Channel full (backpressure); RAII Drop releases accounted bytes.
                    return false;
                }
                Err(mpsc::error::TrySendError::Closed(mut returned)) => {
                    target_opt = Some(std::mem::replace(&mut returned.target, TargetAddr::V4(Ipv4Addr::UNSPECIFIED, 0)));
                    payload_opt = Some(std::mem::take(&mut returned.payload));
                    drop(returned);
                    self.sessions.remove(&key);
                }
            }
        }

        if pkt_bytes > UOT_MAX_SESSION_QUEUE_BYTES
            || self.global_queued_bytes.load(Ordering::Relaxed).saturating_add(pkt_bytes) > UOT_MAX_GLOBAL_QUEUE_BYTES
        {
            if let Some(ref b) = breaker { b.release_probe(probe_token); }
            return false;
        }

        let Some(final_target) = target_opt.take() else {
            if let Some(ref b) = breaker { b.release_probe(probe_token); }
            return false;
        };
        let Some(final_payload) = payload_opt.take() else {
            if let Some(ref b) = breaker { b.release_probe(probe_token); }
            return false;
        };

        if self.sessions.len() >= MAX_UOT_NAT_SESSIONS {
            self.evict_expired();
            if self.sessions.len() >= MAX_UOT_NAT_SESSIONS {
                if let Some(oldest_key) = self
                    .sessions
                    .iter()
                    .min_by_key(|(_, h)| h.last_used_ms)
                    .map(|(k, _)| *k)
                {
                    self.sessions.remove(&oldest_key);
                }
            }
        }
        let session_bytes = Arc::new(AtomicUsize::new(pkt_bytes));
        let global_bytes = Arc::clone(&self.global_queued_bytes);
        global_bytes.fetch_add(pkt_bytes, Ordering::Relaxed);
        let pkt = UotOutboundPacket {
            target: final_target,
            orig_dst_ip,
            orig_dst_port,
            payload: final_payload,
            accounted_bytes: pkt_bytes,
            session_bytes: Arc::clone(&session_bytes),
            global_bytes,
        };
        let (tx, mut rx) = mpsc::channel::<UotOutboundPacket>(UOT_UPLINK_QUEUE_CAP);
        if tx.try_send(pkt).is_err() {
            if let Some(ref b) = breaker {
                b.release_probe(probe_token);
            }
            return false;
        }
        tel.uot_tx_packets.fetch_add(1, Ordering::Relaxed);
        self.sessions.insert(key, UotNatHandle { tx, queued_bytes: session_bytes, last_used_ms: now_ms });

        let tel_task = Arc::clone(&tel);
        tokio::task::spawn_local(async move {
            tel_task.active_uot_nat.fetch_add(1, Ordering::Relaxed);
            struct NatGuard(Arc<OutboundUdpTelemetry>);
            impl Drop for NatGuard {
                fn drop(&mut self) {
                    self.0.active_uot_nat.fetch_sub(1, Ordering::Relaxed);
                }
            }
            let _guard = NatGuard(Arc::clone(&tel_task));

            let mode = tel_task.downgrade_state();
            if mode == UotDowngradeState::Drop || rx.is_closed() {
                if let Some(ref b) = breaker {
                    b.release_probe(probe_token);
                }
                return;
            }
            let mux_sess = match pool.acquire_mux_session().await {
                Ok(sess) => sess,
                Err(ref e) => {
                    if let Some(ref b) = breaker {
                        if e.contains("network handoff") {
                            b.release_probe(probe_token);
                        } else {
                            b.record_failure_with_token(probe_token);
                        }
                    }
                    return;
                }
            };
            let magic_host = match mode {
                UotDowngradeState::V2 => UOT_V2_MAGIC_HOST,
                UotDowngradeState::V1Fallback => UOT_V1_MAGIC_HOST,
                UotDowngradeState::Drop => {
                    if let Some(ref b) = breaker {
                        b.release_probe(probe_token);
                    }
                    return;
                }
            };
            if rx.is_closed() {
                if let Some(ref b) = breaker {
                    b.release_probe(probe_token);
                }
                return;
            }
            let magic_target = TargetAddr::Domain(magic_host.to_string(), 0);
            let Ok(mut stream) = mux_sess.open_stream(&magic_target).await else {
                if let Some(ref b) = breaker {
                    b.record_failure_with_token(probe_token);
                }
                return;
            };

            let stream_opened_ms = crate::anytls::monotonic_boot_ms();
            if mode == UotDowngradeState::V2 {
                let hdr = encode_uot_v2_header(false);
                if stream.send_data(&hdr).await.is_err() {
                    if let Some(ref b) = breaker {
                        b.record_failure_with_token(probe_token);
                    }
                    return;
                }
            }
            if let Some(ref b) = breaker {
                b.record_success();
            }

            let mut read_buf: Vec<u8> = Vec::with_capacity(4096);
            let mut last_dst: (IpAddr, u16) = (orig_dst_ip, orig_dst_port);
            let mut received_any_reply = false;
            let mut last_activity_boot_ms = stream_opened_ms;
            let idle_timeout_ms = UOT_IDLE_TIMEOUT.as_millis() as u64;
            let idle_sleep = tokio::time::sleep(UOT_IDLE_TIMEOUT);
            tokio::pin!(idle_sleep);

            loop {
                if crate::anytls::monotonic_boot_ms().saturating_sub(last_activity_boot_ms) >= idle_timeout_ms {
                    stream.send_fin_best_effort();
                    break;
                }
                tokio::select! {
                    _ = &mut idle_sleep => {
                        stream.send_fin_best_effort();
                        break;
                    }
                    up = rx.recv() => {
                        match up {
                            Some(p) => {
                                last_activity_boot_ms = crate::anytls::monotonic_boot_ms();
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + UOT_IDLE_TIMEOUT);
                                last_dst = (p.orig_dst_ip, p.orig_dst_port);
                                if let Ok(frame) = encode_uot_packet(&p.target, &p.payload) {
                                    if stream.send_data(&frame).await.is_err() {
                                        if let Some(ref b) = breaker {
                                            b.record_failure();
                                        }
                                        break;
                                    }
                                }
                            }
                            None => {
                                stream.send_fin_best_effort();
                                break;
                            }
                        }
                    }
                    down = stream.recv() => {
                        match down {
                            Some(DownlinkEvent::Data(chunk)) => {
                                last_activity_boot_ms = crate::anytls::monotonic_boot_ms();
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + UOT_IDLE_TIMEOUT);
                                if read_buf.len().saturating_add(chunk.len()) > UOT_MAX_READ_BUF_BYTES {
                                    stream.send_fin_best_effort();
                                    break;
                                }
                                read_buf.extend_from_slice(&chunk);
                                loop {
                                    match decode_uot_packet(&read_buf) {
                                        Ok(Some((reply_target, payload, consumed))) => {
                                            read_buf.drain(..consumed);
                                            received_any_reply = true;
                                            tel_task.uot_rx_packets.fetch_add(1, Ordering::Relaxed);
                                            let (rep_ip, rep_port) = match reply_target {
                                                TargetAddr::V4(ip, port) => {
                                                    // Preserve FakeIP if client sent to a FakeIPv4 address.
                                                    if is_fake_v4_addr(last_dst.0) {
                                                        (last_dst.0, port)
                                                    } else {
                                                        (IpAddr::V4(ip), port)
                                                    }
                                                }
                                                TargetAddr::V6(ip, port) => {
                                                    if is_fake_v6_addr(last_dst.0) {
                                                        (last_dst.0, port)
                                                    } else {
                                                        (IpAddr::V6(ip), port)
                                                    }
                                                }
                                                TargetAddr::Domain(_, port) => (last_dst.0, port),
                                            };
                                            on_reply(rep_ip, rep_port, src_ip, src_port, &payload);
                                        }
                                        Ok(None) => break,
                                        Err(_) => {
                                            if !received_any_reply {
                                                match mode {
                                                    UotDowngradeState::V2 => tel_task.record_v2_rejected(),
                                                    UotDowngradeState::V1Fallback => tel_task.record_v1_rejected(),
                                                    UotDowngradeState::Drop => {}
                                                }
                                            }
                                            stream.send_fin_best_effort();
                                            return;
                                        }
                                    }
                                }
                                if read_buf.is_empty() && read_buf.capacity() > 8192 {
                                    read_buf.shrink_to(4096);
                                }
                            }
                            Some(DownlinkEvent::Error(_)) => {
                                if !received_any_reply {
                                    match mode {
                                        UotDowngradeState::V2 => tel_task.record_v2_rejected(),
                                        UotDowngradeState::V1Fallback => tel_task.record_v1_rejected(),
                                        UotDowngradeState::Drop => {}
                                    }
                                }
                                break;
                            }
                            Some(DownlinkEvent::Fin) => {
                                if !received_any_reply
                                    && !mux_sess.is_closed()
                                    && crate::anytls::monotonic_boot_ms().saturating_sub(stream_opened_ms) < 3_000
                                {
                                    match mode {
                                        UotDowngradeState::V2 => tel_task.record_v2_rejected(),
                                        UotDowngradeState::V1Fallback => tel_task.record_v1_rejected(),
                                        UotDowngradeState::Drop => {}
                                    }
                                }
                                break;
                            }
                            None => {
                                break;
                            }
                        }
                    }
                }
            }
        });

        true
    }
}

#[inline]
fn is_fake_v4_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => crate::v4_dns::FakeIpPool::is_fake_v4(v4),
        IpAddr::V6(_) => false,
    }
}

#[inline]
fn is_fake_v6_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => crate::v4_dns::FakeIpPool::is_fake_v6(v6),
        IpAddr::V4(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn uot_v2_header_and_packet_roundtrip_v4_v6_and_fakeip_domain() {
        assert_eq!(encode_uot_v2_header(false), [0u8, 0x00, 0, 0, 0, 0, 0, 0]);
        assert_eq!(encode_uot_v2_header(true), [1u8, 0x00, 0, 0, 0, 0, 0, 0]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&encode_uot_v2_header(false));

        let t1 = TargetAddr::Domain("stun.l.google.com".to_string(), 19302);
        let p1 = b"stun-binding-req";
        let f1 = encode_uot_packet(&t1, p1).expect("encode domain");
        stream.extend_from_slice(&f1);

        let t2 = TargetAddr::V4(Ipv4Addr::new(149, 154, 167, 50), 599);
        let p2 = b"tg-voice-pkt";
        let f2 = encode_uot_packet(&t2, p2).expect("encode v4");
        stream.extend_from_slice(&f2);

        let t3 = TargetAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), 53);
        let p3 = b"v6-udp";
        let f3 = encode_uot_packet(&t3, p3).expect("encode v6");
        stream.extend_from_slice(&f3);

        // Verify isConnect=0 + 0.0.0.0:0 prelude (8 bytes)
        assert_eq!(&stream[..8], &[0u8, 0x00, 0, 0, 0, 0, 0, 0]);
        let mut cursor = &stream[8..];

        let (d1, dp1, n1) = decode_uot_packet(cursor).unwrap().unwrap();
        assert_eq!(d1, t1);
        assert_eq!(dp1, p1);
        cursor = &cursor[n1..];

        // Partial slice must cleanly return Ok(None)
        assert!(decode_uot_packet(&cursor[..4]).unwrap().is_none());

        let (d2, dp2, n2) = decode_uot_packet(cursor).unwrap().unwrap();
        assert_eq!(d2, t2);
        assert_eq!(dp2, p2);
        cursor = &cursor[n2..];

        let (d3, dp3, n3) = decode_uot_packet(cursor).unwrap().unwrap();
        assert_eq!(d3, t3);
        assert_eq!(dp3, p3);
        assert_eq!(n3, cursor.len());
    }

    #[test]
    fn uot_graceful_downgrade_state_machine() {
        let tel = OutboundUdpTelemetry::default();
        assert_eq!(tel.downgrade_state(), UotDowngradeState::V2);
        tel.record_v2_rejected();
        assert_eq!(tel.downgrade_state(), UotDowngradeState::V1Fallback);
        assert_eq!(tel.downgrade_state().as_str(), "v1_fallback");
        tel.record_v1_rejected();
        assert_eq!(tel.downgrade_state(), UotDowngradeState::Drop);
        assert_eq!(tel.downgrade_state().as_str(), "drop");
    }

    #[test]
    fn uot_fake_ip_prefix_matches_fake_ip_pool() {
        assert!(is_fake_v4_addr(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(is_fake_v4_addr(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254))));
        assert!(!is_fake_v4_addr(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_fake_v6_addr(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0xc612, 0x0001))));
        assert!(!is_fake_v6_addr(IpAddr::V6(Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 1))));
    }
}
