use crate::v4_doh::WarpDohClient;
use crate::v4_dns::{
    build_a_response, build_aaaa_response, build_nodata, build_nxdomain, build_refused,
    extract_a_records, extract_aaaa_records, extract_min_dns_ttl_secs, parse_dns_question, FakeIpPool,
};
use crate::anytls::mux::MuxTelemetry;
use crate::anytls::pool::{resolve_host_via_bound_udp_dns, AnyTlsSessionPool};
use crate::anytls::proto::TargetAddr;
use crate::anytls::uot::{OutboundUdpTelemetry, UotManager};
use crate::anytls::AnyTlsConfig;
use crate::dnat::build_tcp_rst_packet;
use crate::icmp::{wrap_ipv4_icmp_port_unreach, wrap_ipv6_icmp_port_unreach};
use crate::lru_table::LruTable;
use crate::outbound::{
    OutboundBackend, OutboundPool, OutboundResolveError, OutboundSlot, RuleFallbackPolicy,
};
use crate::v4_rules::{RuleAction, RuleEngine};
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::raw::{c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::LocalSet;

const MAX_ROUTING_LOGS: usize = 256;
const MAX_DIRECT_TCP_CONNS: usize = 256;
const DIRECT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_UDP_NAT_SESSIONS: usize = 384;
const MAX_DNAT_ENTRIES: usize = 4096;
const MAX_DIRECT_DNS_CACHE: usize = 2048;
const MAX_DIRECT_IPS: usize = 1024;
const MAX_CONCURRENT_DIRECT_DNS: usize = 48;
const MAX_PENDING_FAKE_PER_IP: usize = 64;
const MAX_PENDING_FAKE_TOTAL: usize = 512;
const CMD_CHANNEL_CAP: usize = 128;

struct PendingProxyDns {
    fake_ip: Ipv4Addr,
    dns_payload: Vec<u8>,
    sent_at: Instant,
    retries: u8,
}
const INGEST_CHANNEL_CAP: usize = 1024;
const MAX_INGEST_QUEUED_BYTES: usize = 2 * 1024 * 1024;
const INTERNAL_DNS_SPORT_BASE: u16 = 61000;
const INTERNAL_DNS_SPORT_SPAN: u16 = 4096;

pub type TunTxCallback =
    Option<unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize, family: u8)>;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct DSVPNV4Stats {
    pub packets_from_system: u64,
    pub packets_to_system: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub last_rx_uptime_ms: u64,
    pub routing_log_version: u64,
    pub direct_route_version: u64,
    pub wg_handshake_failures: u64,
    pub udp_io_errors: u64,
    pub dns_direct_fallbacks: u64,
    pub dns_direct_timeouts: u64,
    pub dns_proxy_timeouts: u64,
    pub tcp_pool_drops: u64,
    pub udp_nat_drops: u64,
    pub socks5_errors: u64,
    pub dns_direct_queries: u64,
    pub dns_proxy_queries: u64,
    pub uptime_ms: u64,
    pub wg_decrypt_errors: u64,
    pub ingest_drops: u64,
}

#[derive(Deserialize, Clone)]
pub struct V4EngineConfig {
    pub private_key_b64: String,
    pub peer_public_key_b64: String,
    pub reserved: [u8; 3],
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub is_awg: bool,
    #[serde(default)]
    pub awg_i1_preset: String,
    pub warp_ipv4: String,
    pub warp_ipv6: Option<String>,
    pub mtu: u16,
    pub is_global_mode: bool,
    pub final_action: u8,
    pub use_ipv6_fakeip: bool,
    pub block_external_dns: bool,
    pub allowed_dns_ipv4s: Vec<String>,
    #[serde(default)]
    pub allowed_dns_ipv6s: Vec<String>,
    pub direct_dns_servers: Vec<String>,
    #[serde(default = "default_true")]
    pub direct_dns_doh_fallback: bool,
    #[serde(default)]
    pub proxy_doh_url: String,
    pub idx_path: Option<String>,
    pub if_index: u32,
    pub socks5_host: Option<String>,
    pub socks5_port: u16,
    pub socks5_user: Option<String>,
    pub socks5_pass: Option<String>,
    #[serde(default)]
    pub primary_slot_kind: String,
    #[serde(default)]
    pub primary_anytls: Option<V4OutboundSlotConfig>,
    #[serde(default)]
    pub outbound_slots: Vec<V4OutboundSlotConfig>,
    #[serde(default = "default_anytls_quic_policy")]
    pub anytls_quic_policy: String,
}

fn default_true() -> bool {
    true
}

fn default_anytls_quic_policy() -> String {
    "fast_fallback_tcp".to_string()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AnyTlsQuicPolicy {
    FastFallbackTcp,
    UdpOverTcp,
    Drop,
}

impl AnyTlsQuicPolicy {
    pub fn from_str_policy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "udp_over_tcp" | "udpotcp" | "uot" => Self::UdpOverTcp,
            "drop" | "tcp_only" => Self::Drop,
            _ => Self::FastFallbackTcp,
        }
    }
}

/// Decides how an AnyTLS-bound UDP packet should be handled; strictly NEVER falls through to WG.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AnyTlsUdpAction {
    IcmpPortUnreachable,
    SendViaUot,
    Drop,
}

#[inline]
pub fn decide_anytls_udp_action(policy: AnyTlsQuicPolicy, dport: u16) -> AnyTlsUdpAction {
    match policy {
        AnyTlsQuicPolicy::Drop => AnyTlsUdpAction::Drop,
        AnyTlsQuicPolicy::FastFallbackTcp => {
            if dport == 443 {
                AnyTlsUdpAction::IcmpPortUnreachable
            } else {
                AnyTlsUdpAction::SendViaUot
            }
        }
        AnyTlsQuicPolicy::UdpOverTcp => AnyTlsUdpAction::SendViaUot,
    }
}

fn default_keepalive_secs() -> u64 {
    30
}

#[derive(Deserialize, Clone, Debug)]
pub struct V4OutboundSlotConfig {
    #[serde(default, alias = "outbound_id")]
    pub slot: u16,
    pub id: String,
    pub label: String,
    pub kind: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default = "default_keepalive_secs")]
    pub idle_check_secs: u64,
    #[serde(default = "default_keepalive_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub min_idle_session: u32,
    #[serde(default)]
    pub resolved_ips: Vec<String>,
}

fn make_anytls_config(slot_cfg: &V4OutboundSlotConfig) -> AnyTlsConfig {
    AnyTlsConfig {
        server: slot_cfg.server.clone(),
        port: slot_cfg.port,
        password: slot_cfg.password.clone(),
        sni: slot_cfg.sni.clone(),
        alpn: if slot_cfg.alpn.is_empty() {
            vec!["h2".to_string(), "http/1.1".to_string()]
        } else {
            slot_cfg.alpn.clone()
        },
        insecure: slot_cfg.insecure,
        udp: slot_cfg.udp,
        idle_session_check_interval_secs: slot_cfg.idle_check_secs.clamp(1, u16::MAX as u64) as u16,
        idle_session_timeout_secs: slot_cfg.idle_timeout_secs.clamp(1, u16::MAX as u64) as u16,
        min_idle_session: slot_cfg.min_idle_session.max(2).min(u16::MAX as u32) as u16,
        resolved_ips: slot_cfg.resolved_ips.clone(),
    }
}

pub fn build_outbound_pool(cfg: &V4EngineConfig) -> OutboundPool {
    let mut pool = OutboundPool::new();
    if cfg.primary_slot_kind.eq_ignore_ascii_case("anytls") {
        if let Some(ref p_cfg) = cfg.primary_anytls {
            pool.set_single(
                0,
                Some(OutboundSlot::anytls(
                    p_cfg.id.clone(),
                    p_cfg.label.clone(),
                    make_anytls_config(p_cfg),
                )),
            );
        }
    } else {
        let primary_label = if cfg.is_awg { "AWG" } else { "WG" }.to_string();
        pool.set_single(
            0,
            Some(OutboundSlot::warp(
                "primary".to_string(),
                primary_label,
                cfg.is_awg,
                format!("{}:{}", cfg.endpoint_host, cfg.endpoint_port),
                cfg.socks5_host.is_some(),
            )),
        );
    }
    for slot_cfg in &cfg.outbound_slots {
        if slot_cfg.slot == 0 {
            continue;
        }
        if slot_cfg.kind.eq_ignore_ascii_case("anytls") {
            pool.set_single(
                slot_cfg.slot,
                Some(OutboundSlot::anytls(
                    slot_cfg.id.clone(),
                    slot_cfg.label.clone(),
                    make_anytls_config(slot_cfg),
                )),
            );
        }
    }
    pool.set_if_index(cfg.if_index);
    pool.set_global_mode(cfg.is_global_mode);
    pool
}

#[derive(Serialize, Clone)]
pub struct RoutingLogEntry {
    pub timestamp: f64,
    pub host: String,
    pub action: String,
    pub match_type: String,
}

const MAX_ERROR_LOG_ENTRIES: usize = 32;
const ERROR_LOG_COOLDOWN_MS: u64 = 2_000;

#[derive(Clone, Debug, serde::Serialize)]
pub struct ErrorLogEntry {
    pub timestamp: f64,
    pub category: String,
    pub detail: String,
}

fn push_error_log(
    logs: &Arc<Mutex<VecDeque<ErrorLogEntry>>>,
    throttle: &Arc<Mutex<LruTable<&'static str, u64>>>,
    start: Instant,
    category: &'static str,
    detail: String,
) {
    let elapsed_ms = start.elapsed().as_millis() as u64;
    if let Ok(mut map) = throttle.lock() {
        if let Some(&last_ms) = map.peek(&category) {
            if elapsed_ms.saturating_sub(last_ms) < ERROR_LOG_COOLDOWN_MS {
                return;
            }
        }
        map.insert(category, elapsed_ms);
    }
    let clean_detail: String = detail.chars().take(160).collect();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    if let Ok(mut guard) = logs.lock() {
        if guard.len() >= MAX_ERROR_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(ErrorLogEntry {
            timestamp: ts,
            category: category.to_string(),
            detail: clean_detail,
        });
    }
}

struct AtomicStats {
    packets_from_system: AtomicU64,
    packets_to_system: AtomicU64,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: AtomicU64,
    rx_packets: Arc<AtomicU64>,
    tx_packets: AtomicU64,
    proxy_rx_packets: Arc<AtomicU64>,
    proxy_rx_bytes: Arc<AtomicU64>,
    proxy_tx_packets: Arc<AtomicU64>,
    proxy_tx_bytes: Arc<AtomicU64>,
    last_rx_uptime_ms: Arc<AtomicU64>,
    routing_log_version: AtomicU64,
    direct_route_version: AtomicU64,
    wg_handshake_failures: AtomicU64,
    udp_io_errors: AtomicU64,
    dns_direct_fallbacks: AtomicU64,
    dns_direct_timeouts: AtomicU64,
    dns_proxy_timeouts: AtomicU64,
    tcp_pool_drops: AtomicU64,
    udp_nat_drops: AtomicU64,
    socks5_errors: AtomicU64,
    dns_direct_queries: AtomicU64,
    dns_proxy_queries: AtomicU64,
    wg_decrypt_errors: AtomicU64,
    ingest_drops: AtomicU64,
}

impl AtomicStats {
    fn new() -> Self {
        Self {
            packets_from_system: AtomicU64::new(0),
            packets_to_system: AtomicU64::new(0),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            tx_bytes: AtomicU64::new(0),
            rx_packets: Arc::new(AtomicU64::new(0)),
            tx_packets: AtomicU64::new(0),
            proxy_rx_packets: Arc::new(AtomicU64::new(0)),
            proxy_rx_bytes: Arc::new(AtomicU64::new(0)),
            proxy_tx_packets: Arc::new(AtomicU64::new(0)),
            proxy_tx_bytes: Arc::new(AtomicU64::new(0)),
            last_rx_uptime_ms: Arc::new(AtomicU64::new(0)),
            routing_log_version: AtomicU64::new(0),
            direct_route_version: AtomicU64::new(0),
            wg_handshake_failures: AtomicU64::new(0),
            udp_io_errors: AtomicU64::new(0),
            dns_direct_fallbacks: AtomicU64::new(0),
            dns_direct_timeouts: AtomicU64::new(0),
            dns_proxy_timeouts: AtomicU64::new(0),
            tcp_pool_drops: AtomicU64::new(0),
            udp_nat_drops: AtomicU64::new(0),
            socks5_errors: AtomicU64::new(0),
            dns_direct_queries: AtomicU64::new(0),
            dns_proxy_queries: AtomicU64::new(0),
            wg_decrypt_errors: AtomicU64::new(0),
            ingest_drops: AtomicU64::new(0),
        }
    }

    fn mux_telemetry(&self, start_instant: Instant) -> MuxTelemetry {
        MuxTelemetry {
            rx_bytes: Arc::clone(&self.rx_bytes),
            rx_packets: Arc::clone(&self.rx_packets),
            proxy_rx_packets: Arc::clone(&self.proxy_rx_packets),
            proxy_rx_bytes: Arc::clone(&self.proxy_rx_bytes),
            proxy_tx_packets: Arc::clone(&self.proxy_tx_packets),
            proxy_tx_bytes: Arc::clone(&self.proxy_tx_bytes),
            last_rx_uptime_ms: Arc::clone(&self.last_rx_uptime_ms),
            start_instant,
        }
    }
}

enum EngineCmd {
    ReloadRules {
        idx_path: Option<String>,
        is_global: bool,
        final_action: u8,
    },
    SwitchEndpoint {
        cfg: V4EngineConfig,
        ack: Option<std::sync::mpsc::SyncSender<i32>>,
    },
    ReconnectUdp { if_index: u32 },
    SetSleep(bool),
    SetMtu(u16),
    TrimMemory,
    UpdateQuicPolicy(AnyTlsQuicPolicy),
    UpdateDnsPolicy {
        block_external_dns: bool,
        allowed_v4: Vec<Ipv4Addr>,
        allowed_v6: Vec<Ipv6Addr>,
        direct_dns_servers: Option<Vec<String>>,
        direct_dns_doh_fallback: Option<bool>,
        proxy_doh_url: Option<String>,
    },
    ReloadOutbounds {
        slots: Vec<V4OutboundSlotConfig>,
        ack: Option<std::sync::mpsc::SyncSender<i32>>,
    },
    SwitchAnyTLS {
        node: V4OutboundSlotConfig,
        ack: Option<std::sync::mpsc::SyncSender<i32>>,
    },
    Shutdown,
}

pub struct DSVPNV4Engine {
    ingest_tx: mpsc::Sender<Vec<u8>>,
    ingest_queued_bytes: Arc<AtomicUsize>,
    cmd_tx: mpsc::Sender<EngineCmd>,
    trim_requested: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    stats: Arc<AtomicStats>,
    logs: Arc<Mutex<VecDeque<RoutingLogEntry>>>,
    error_logs: Arc<Mutex<VecDeque<ErrorLogEntry>>>,
    direct_ips: Arc<Mutex<LruTable<u32, ()>>>,
    outbound_pool: Arc<Mutex<OutboundPool>>,
    udp_telemetry: Arc<Mutex<HashMap<u16, Arc<OutboundUdpTelemetry>>>>,
    mtu_atomic: Arc<AtomicU16>,
    alive: Arc<AtomicBool>,
    tx_sender: Arc<TxSender>,
    start_instant: Instant,
    finished_signal: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

struct TxSender {
    target: RwLock<Option<(TunTxCallback, usize)>>,
    stats: Arc<AtomicStats>,
    alive: Arc<AtomicBool>,
    in_flight_cb: std::sync::atomic::AtomicUsize,
}

impl TxSender {
    #[inline]
    fn send_to_tun(&self, pkt: &[u8]) {
        if pkt.is_empty() || !self.alive.load(Ordering::Acquire) {
            return;
        }
        let ver = pkt[0] >> 4;
        let family: u8 = if ver == 6 { 6 } else { 4 };
        let target_copy = {
            let guard = match self.target.read() {
                Ok(g) => g,
                Err(_) => return,
            };
            let copy = *guard;
            if matches!(copy, Some((Some(_), _))) {
                self.in_flight_cb.fetch_add(1, Ordering::AcqRel);
            }
            copy
        };
        if let Some((Some(cb), ctx)) = target_copy {
            struct InFlightCbGuard<'a>(&'a std::sync::atomic::AtomicUsize);
            impl Drop for InFlightCbGuard<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::Release);
                }
            }
            let _cb_guard = InFlightCbGuard(&self.in_flight_cb);
            self.stats.packets_to_system.fetch_add(1, Ordering::Relaxed);
            self.stats
                .rx_bytes
                .fetch_add(pkt.len() as u64, Ordering::Relaxed);
            unsafe {
                cb(ctx as *mut c_void, pkt.as_ptr(), pkt.len(), family);
            }
        }
    }

    fn invalidate(&self) {
        if let Ok(mut guard) = self.target.write() {
            *guard = None;
        }
        let deadline = Instant::now() + Duration::from_millis(200);
        while self.in_flight_cb.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn decode_b64_32(s: &str) -> Option<[u8; 32]> {
    let bytes = base64_decode(s.trim())?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn bind_socket_if(sock: &Socket, is_v6: bool, if_index: u32) -> std::io::Result<()> {
    if if_index == 0 {
        return Ok(());
    }
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        use std::os::unix::io::AsRawFd;
        let fd = sock.as_raw_fd();
        let idx = if_index as libc::c_uint;
        let rc = unsafe {
            if is_v6 {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_BOUND_IF,
                    &idx as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                )
            } else {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_BOUND_IF,
                    &idx as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                )
            }
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    let _ = (sock, is_v6);
    Ok(())
}

fn parse_endpoint_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    format!("{}:{}", trimmed, port).parse::<SocketAddr>().ok()
}

static PHYSICAL_IPV6_ONLY_CACHE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub(crate) fn invalidate_nat64_cache() {
    // Invalidate cached physical-interface IPv6-only detection so next query refreshes cleanly.
    PHYSICAL_IPV6_ONLY_CACHE.store(0, Ordering::Release);
}

pub(crate) static ACTIVE_PHYSICAL_IF_INDEX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn probe_physical_network_is_ipv6_only() -> bool {
    let active_if = ACTIVE_PHYSICAL_IF_INDEX.load(Ordering::Relaxed);
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return false;
    }
    let mut has_phys_v4 = false;
    let mut has_phys_v6 = false;
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let flags = ifa.ifa_flags as i32;
        if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_RUNNING) == 0 || ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        if active_if > 0 {
            let cur_if = unsafe { libc::if_nametoindex(ifa.ifa_name) };
            if cur_if != active_if {
                continue;
            }
        }
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        if name.starts_with("lo")
            || name.starts_with("utun")
            || name.starts_with("ipsec")
            || name.starts_with("awdl")
            || name.starts_with("llw")
            || name.starts_with("anpi")
            || name.starts_with("bridge")
            || name.starts_with("gif")
            || name.starts_with("stf")
            || name.starts_with("ap")
            || (name.starts_with("pdp_ip") && name != "pdp_ip0")
        {
            continue;
        }
        let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        if family == libc::AF_INET {
            let sin = unsafe { std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip4 = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            if !ip4.is_loopback() && !ip4.is_link_local() && !ip4.is_unspecified() {
                has_phys_v4 = true;
            }
        } else if family == libc::AF_INET6 {
            let sin6 = unsafe { std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in6) };
            let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            if (ip6.segments()[0] & 0xe000) == 0x2000 {
                has_phys_v6 = true;
            }
        }
    }
    unsafe { libc::freeifaddrs(ifap) };
    !has_phys_v4 && has_phys_v6
}

/// Scans `getifaddrs` for a live physical internet interface (`en*` or primary `pdp_ip0`, never
/// auxiliary IMS/VoLTE `pdp_ip1+`, `utun*`, or `lo*`) that is UP+RUNNING with a routable IPv4 or
/// global IPv6 address, excluding `exclude_if`.
pub(crate) fn detect_live_physical_if_index(exclude_if: u32) -> Option<u32> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return None;
    }
    let mut en0_idx: Option<u32> = None;
    let mut en_other_idx: Option<u32> = None;
    let mut pdp0_idx: Option<u32> = None;
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let flags = ifa.ifa_flags as i32;
        if (flags & libc::IFF_UP) == 0
            || (flags & libc::IFF_RUNNING) == 0
            || ifa.ifa_addr.is_null()
            || ifa.ifa_name.is_null()
        {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        let is_en = name.starts_with("en");
        let is_pdp0 = name == "pdp_ip0";
        if !is_en && !is_pdp0 {
            continue;
        }
        let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        let routable = if family == libc::AF_INET {
            let sin = unsafe { std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip4 = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            !ip4.is_loopback() && !ip4.is_link_local() && !ip4.is_unspecified()
        } else if family == libc::AF_INET6 {
            let sin6 = unsafe { std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in6) };
            let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            (ip6.segments()[0] & 0xe000) == 0x2000
        } else {
            false
        };
        if !routable {
            continue;
        }
        let idx = unsafe { libc::if_nametoindex(ifa.ifa_name) };
        if idx == 0 || idx == exclude_if {
            continue;
        }
        if name == "en0" {
            en0_idx = Some(idx);
        } else if is_en && en_other_idx.is_none() {
            en_other_idx = Some(idx);
        } else if is_pdp0 {
            pdp0_idx = Some(idx);
        }
    }
    unsafe { libc::freeifaddrs(ifap) };
    en0_idx.or(en_other_idx).or(pdp0_idx)
}

/// Returns cached IPv6-only 5G/NAT64 detection, probing `getifaddrs` only when invalidated
/// (on `ReconnectUdp`, `SwitchEndpoint`, interface errors, or periodic `nat_gc_tick`).
#[inline]
pub(crate) fn physical_network_is_ipv6_only() -> bool {
    match PHYSICAL_IPV6_ONLY_CACHE.load(Ordering::Acquire) {
        1 => false,
        2 => true,
        _ => {
            let v6_only = probe_physical_network_is_ipv6_only();
            PHYSICAL_IPV6_ONLY_CACHE.store(if v6_only { 2 } else { 1 }, Ordering::Release);
            v6_only
        }
    }
}

#[inline]
fn refresh_physical_ipv6_only_cache() {
    let v6_only = probe_physical_network_is_ipv6_only();
    PHYSICAL_IPV6_ONLY_CACHE.store(if v6_only { 2 } else { 1 }, Ordering::Release);
}

/// Returns RFC 6052 Well-Known Prefix `64:ff9b::/96` purely in-memory.
/// NEVER call `libc::getaddrinfo("ipv4only.arpa")` inside PacketTunnel: with `matchDomains = [""]`,
/// system DNS routes right back into `utun`, deadlocking the single-threaded tokio engine loop.
#[inline]
fn resolve_nat64_prefix_cached() -> [u8; 12] {
    [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0]
}

pub(crate) fn synthesize_nat64_v6(v4: std::net::SocketAddrV4) -> SocketAddr {
    let prefix = resolve_nat64_prefix_cached();
    let mut octets = [0u8; 16];
    octets[..12].copy_from_slice(&prefix);
    octets[12..16].copy_from_slice(&v4.ip().octets());
    SocketAddr::V6(std::net::SocketAddrV6::new(Ipv6Addr::from(octets), v4.port(), 0, 0))
}

/// Synthesizes a carrier NAT64 IPv6 address on iOS IPv6-only 5G networks without `AI_ADDRCONFIG` bias.
pub(crate) fn synthesize_nat64_target(target: SocketAddr) -> SocketAddr {
    let SocketAddr::V4(v4) = target else {
        return target;
    };
    if physical_network_is_ipv6_only() {
        return synthesize_nat64_v6(v4);
    }
    target
}

async fn connect_udp_raw(
    target: SocketAddr,
    if_index: u32,
    rcv_buf: usize,
    snd_buf: usize,
    fallback_buf: Option<usize>,
) -> std::io::Result<UdpSocket> {
    let is_v6 = target.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    bind_socket_if(&sock, is_v6, if_index)?;
    let bind_addr: SocketAddr = if is_v6 {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    if sock.set_recv_buffer_size(rcv_buf).is_err() {
        if let Some(fb) = fallback_buf {
            if sock.set_recv_buffer_size(fb).is_err() && fb > 512 * 1024 {
                let _ = sock.set_recv_buffer_size(512 * 1024);
            }
        }
    }
    if sock.set_send_buffer_size(snd_buf).is_err() {
        if let Some(fb) = fallback_buf {
            let _ = sock.set_send_buffer_size(fb);
        }
    }
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let tokio_udp = UdpSocket::from_std(std_udp)?;
    tokio_udp.connect(target).await?;
    Ok(tokio_udp)
}

async fn connect_udp_with_buffers(
    target: SocketAddr,
    if_index: u32,
    rcv_buf: usize,
    snd_buf: usize,
    fallback_buf: Option<usize>,
) -> std::io::Result<UdpSocket> {
    let effective_target = synthesize_nat64_target(target);
    match connect_udp_raw(effective_target, if_index, rcv_buf, snd_buf, fallback_buf).await {
        Ok(sock) => Ok(sock),
        Err(e) if effective_target != target && is_interface_send_error(&e) => {
            invalidate_nat64_cache();
            connect_udp_raw(target, if_index, rcv_buf, snd_buf, fallback_buf).await
        }
        Err(e) if matches!(effective_target, SocketAddr::V4(_)) && is_interface_send_error(&e) => {
            invalidate_nat64_cache();
            if let SocketAddr::V4(v4) = effective_target {
                connect_udp_raw(synthesize_nat64_v6(v4), if_index, rcv_buf, snd_buf, fallback_buf).await
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    }
}

async fn connect_direct_udp(target: SocketAddr, if_index: u32, _is_global_mode: bool) -> std::io::Result<UdpSocket> {
    if if_index == 0 && !target.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "direct udp blocked without physical if_index",
        ));
    }
    connect_udp_with_buffers(target, if_index, 64 * 1024, 64 * 1024, None).await
}

async fn connect_dns_udp(target: SocketAddr, if_index: u32) -> std::io::Result<UdpSocket> {
    connect_udp_with_buffers(target, if_index, 16 * 1024, 16 * 1024, None).await
}

pub(crate) fn is_interface_send_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOBUFS)
            | Some(libc::ENETUNREACH)
            | Some(libc::ENETDOWN)
            | Some(libc::EHOSTUNREACH)
            | Some(libc::EADDRNOTAVAIL)
            | Some(libc::EPIPE)
            | Some(libc::ECONNRESET)
            | Some(libc::ENXIO)
    )
}

// Matches WARPConfiguration.awgOptions & FastHandshakeScreener: jc=6, jmin=10, jmax=50, i1=<r 2><b 0x8580...>
const AWG_I1_SUFFIX: [u8; 42] = [
    0x85, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x06, 0x69, 0x63, 0x6c, 0x6f, 0x75,
    0x64, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01,
    0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
    0x00, 0x00, 0x10, 0x5a, 0x00, 0x04, 0x4d, 0x58,
    0x37, 0x37,
];

/// Builds a stack-allocated decoy I1 packet matching `UserSettings.AWGI1Preset` (`dns` / `quic` / `stun` / `random`).
fn build_awg_i1_packet(preset: &str, next_u8: &mut impl FnMut() -> u8, out: &mut [u8; 64]) -> usize {
    match preset {
        "quic" => {
            let len = 48 + (next_u8() as usize % 17); // 48..=64
            out[0] = 0xc3;
            out[1] = 0x00;
            out[2] = 0x00;
            out[3] = 0x00;
            out[4] = 0x01;
            out[5] = 0x08;
            for b in out[6..14].iter_mut() {
                *b = next_u8();
            }
            out[14] = 0x08;
            for b in out[15..len].iter_mut() {
                *b = next_u8();
            }
            len
        }
        "stun" => {
            out[0] = 0x00;
            out[1] = 0x01;
            out[2] = 0x00;
            out[3] = 0x00;
            out[4] = 0x21;
            out[5] = 0x12;
            out[6] = 0xa4;
            out[7] = 0x42;
            for b in out[8..20].iter_mut() {
                *b = next_u8();
            }
            20
        }
        "random" => {
            let len = 36 + (next_u8() as usize % 29); // 36..=64
            for b in out[..len].iter_mut() {
                *b = next_u8();
            }
            len
        }
        _ => {
            out[0] = next_u8();
            out[1] = next_u8();
            out[2..44].copy_from_slice(&AWG_I1_SUFFIX);
            44
        }
    }
}

async fn send_awg_handshake_preamble(sock: &UdpSocket, is_awg: bool, preset: &str) {
    if !is_awg {
        return;
    }
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mut next_u8 = || -> u8 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed & 0xFF) as u8
    };
    let mut i1 = [0u8; 64];
    let i1_len = build_awg_i1_packet(preset, &mut next_u8, &mut i1);
    let _ = sock.send(&i1[..i1_len]).await;
    for _ in 0..6 {
        let len = 10 + (next_u8() as usize % 41); // 10..=50
        let mut junk = [0u8; 50];
        for b in junk[..len].iter_mut() {
            *b = next_u8();
        }
        let _ = sock.send(&junk[..len]).await;
    }
}

/// Non-blocking AWG handshake preamble for inline `WireGuardError::ConnectionExpired` re-handshakes.
fn send_awg_handshake_preamble_try(sock: &UdpSocket, is_awg: bool, preset: &str) {
    if !is_awg {
        return;
    }
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mut next_u8 = || -> u8 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed & 0xFF) as u8
    };
    let mut i1 = [0u8; 64];
    let i1_len = build_awg_i1_packet(preset, &mut next_u8, &mut i1);
    let _ = sock.try_send(&i1[..i1_len]);
    for _ in 0..6 {
        let len = 10 + (next_u8() as usize % 41); // 10..=50
        let mut junk = [0u8; 50];
        for b in junk[..len].iter_mut() {
            *b = next_u8();
        }
        let _ = sock.try_send(&junk[..len]);
    }
}

/// Connects a WARP/AWG UDP socket, rebuilds the WireGuard session, and sends the initial handshake.
/// If the first `send()` fails with an interface error (e.g. `EADDRNOTAVAIL (49)` or `EPIPE (32)`
/// on iOS 5G right after Airplane Mode OFF) on an IPv4 socket, immediately falls back to RFC 6052
/// IPv6 NAT64 (`64:ff9b::/96`) and resends the handshake so recovery never stalls.
async fn connect_and_handshake_tunnel_udp_he(
    target: SocketAddr,
    if_index: u32,
    is_global_mode: bool,
    cfg: &V4EngineConfig,
    tunn: &mut Option<Box<Tunn>>,
) -> std::io::Result<(UdpSocket, bool, bool)> {
    if is_global_mode && if_index == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "global mode requires physical if_index",
        ));
    }
    // Bind to the active physical interface in both global and split modes so Wi-Fi <-> 5G / Airplane Mode
    // transitions never latch onto a stale default route; split mode still falls back to effective_if = 0 below.
    let effective_if = if_index;
    if let Some(fresh) = build_tunn(cfg) {
        *tunn = Some(fresh);
    }
    let SocketAddr::V4(v4) = target else {
        let sock = match connect_udp_raw(target, effective_if, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)).await {
            Ok(s) => s,
            Err(first_err) if effective_if > 0 => {
                if let Some(alt_if) = detect_live_physical_if_index(effective_if) {
                    match connect_udp_raw(target, alt_if, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)).await {
                        Ok(s) => {
                            ACTIVE_PHYSICAL_IF_INDEX.store(alt_if, Ordering::Relaxed);
                            invalidate_nat64_cache();
                            s
                        }
                        Err(_) if !is_global_mode => {
                            connect_udp_raw(target, 0, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)).await?
                        }
                        Err(e) => return Err(e),
                    }
                } else if !is_global_mode {
                    connect_udp_raw(target, 0, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)).await?
                } else {
                    return Err(first_err);
                }
            }
            Err(e) => return Err(e),
        };
        let Some(ref mut t) = tunn else {
            return Ok((sock, false, false));
        };
        send_awg_handshake_preamble(&sock, cfg.is_awg, &cfg.awg_i1_preset).await;
        let mut hs = [0u8; 256];
        let pkt_len = match t.format_handshake_initiation(&mut hs, true) {
            TunnResult::WriteToNetwork(pkt) => {
                stamp_reserved(pkt, cfg.reserved);
                pkt.len()
            }
            _ => return Ok((sock, false, false)),
        };
        sock.send(&hs[..pkt_len]).await?;
        return Ok((sock, true, false));
    };

    let v6_target = synthesize_nat64_v6(v4);
    let (res_v4, res_v6) = tokio::join!(
        connect_udp_raw(target, effective_if, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)),
        connect_udp_raw(v6_target, effective_if, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024))
    );
    let err_v4 = res_v4.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
    let err_v6 = res_v6.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
    let (mut sock_v4, mut sock_v6) = (res_v4.ok(), res_v6.ok());
    let mut alt_diag = String::new();
    if sock_v4.is_none() && sock_v6.is_none() && effective_if > 0 {
        // First fallback (loop-free in both global & split modes): switch to another live physical interface
        // (e.g. pdp_ip1 or en0 when pdp_ip0 just tore down during Wi-Fi <-> Cellular handover).
        if let Some(alt_if) = detect_live_physical_if_index(effective_if) {
            let (alt_v4, alt_v6) = tokio::join!(
                connect_udp_raw(target, alt_if, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)),
                connect_udp_raw(v6_target, alt_if, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024))
            );
            let alt_e4 = alt_v4.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
            sock_v4 = alt_v4.ok();
            sock_v6 = alt_v6.ok();
            if sock_v4.is_some() || sock_v6.is_some() {
                ACTIVE_PHYSICAL_IF_INDEX.store(alt_if, Ordering::Relaxed);
                invalidate_nat64_cache();
            } else {
                alt_diag = format!(" alt_if={alt_if}({alt_e4})");
            }
        }
        // Second fallback: split mode tries unbound v4+v6; global mode tries unbound exact IPv4 endpoint only
        // (safe because PacketTunnelProvider explicitly places the WARP endpoint IPv4/32 in excludedRoutes).
        if sock_v4.is_none() && sock_v6.is_none() {
            if !is_global_mode {
                let (fb_v4, fb_v6) = tokio::join!(
                    connect_udp_raw(target, 0, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)),
                    connect_udp_raw(v6_target, 0, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024))
                );
                sock_v4 = fb_v4.ok();
                sock_v6 = fb_v6.ok();
            } else {
                sock_v4 = connect_udp_raw(target, 0, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)).await.ok();
            }
        }
    }
    if sock_v4.is_none() && sock_v6.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            format!("both ipv4 and nat64 ipv6 udp connect failed (if={effective_if} v4={err_v4} v6={err_v6}{alt_diag})"),
        ));
    }

    let Some(ref mut t) = tunn else {
        let chosen = if physical_network_is_ipv6_only() {
            sock_v6.or(sock_v4)
        } else {
            sock_v4.or(sock_v6)
        };
        let Some(sock) = chosen else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no udp socket available",
            ));
        };
        return Ok((sock, false, false));
    };

    let mut hs = [0u8; 256];
    let pkt_len = match t.format_handshake_initiation(&mut hs, true) {
        TunnResult::WriteToNetwork(pkt) => {
            stamp_reserved(pkt, cfg.reserved);
            pkt.len()
        }
        _ => {
            let chosen = if physical_network_is_ipv6_only() {
                sock_v6.or(sock_v4)
            } else {
                sock_v4.or(sock_v6)
            };
            let Some(sock) = chosen else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "no udp socket available",
                ));
            };
            return Ok((sock, false, false));
        }
    };

    let mut sent_v4 = false;
    let mut sent_v6 = false;
    let mut send_err_v4 = String::new();
    let mut send_err_v6 = String::new();
    if let Some(ref s4) = sock_v4 {
        send_awg_handshake_preamble(s4, cfg.is_awg, &cfg.awg_i1_preset).await;
        match s4.send(&hs[..pkt_len]).await {
            Ok(_) => sent_v4 = true,
            Err(e) => send_err_v4 = e.to_string(),
        }
    }
    if let Some(ref s6) = sock_v6 {
        send_awg_handshake_preamble(s6, cfg.is_awg, &cfg.awg_i1_preset).await;
        match s6.send(&hs[..pkt_len]).await {
            Ok(_) => sent_v6 = true,
            Err(e) => send_err_v6 = e.to_string(),
        }
    }
    if !sent_v4 && !sent_v6 && effective_if > 0 {
        // First send fallback (loop-free in both global & split modes): switch to another live physical
        // interface when connect() succeeded just before the old interface tore down (EADDRNOTAVAIL).
        if let Some(alt_if) = detect_live_physical_if_index(effective_if) {
            let (alt_v4, alt_v6) = tokio::join!(
                connect_udp_raw(target, alt_if, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)),
                connect_udp_raw(v6_target, alt_if, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024))
            );
            let mut alt_se = String::new();
            let alt_s4 = match alt_v4 {
                Ok(s4) => {
                    send_awg_handshake_preamble(&s4, cfg.is_awg, &cfg.awg_i1_preset).await;
                    match s4.send(&hs[..pkt_len]).await {
                        Ok(_) => {
                            sent_v4 = true;
                            Some(s4)
                        }
                        Err(e) => {
                            alt_se = e.to_string();
                            None
                        }
                    }
                }
                Err(e) => {
                    alt_se = e.to_string();
                    None
                }
            };
            let alt_s6 = match alt_v6 {
                Ok(s6) => {
                    send_awg_handshake_preamble(&s6, cfg.is_awg, &cfg.awg_i1_preset).await;
                    match s6.send(&hs[..pkt_len]).await {
                        Ok(_) => {
                            sent_v6 = true;
                            Some(s6)
                        }
                        Err(e) => {
                            if alt_se.is_empty() {
                                alt_se = e.to_string();
                            }
                            None
                        }
                    }
                }
                Err(e) => {
                    if alt_se.is_empty() {
                        alt_se = e.to_string();
                    }
                    None
                }
            };
            if sent_v4 || sent_v6 {
                sock_v4 = alt_s4;
                sock_v6 = alt_s6;
                ACTIVE_PHYSICAL_IF_INDEX.store(alt_if, Ordering::Relaxed);
                invalidate_nat64_cache();
            } else {
                alt_diag = format!(" alt_if={alt_if}({alt_se})");
            }
        }
        // Second send fallback: split mode tries unbound v4+v6; global mode tries unbound exact IPv4
        // endpoint only (safe via excludedRoutes, never unbound NAT64 IPv6).
        if !sent_v4 && !sent_v6 {
            if !is_global_mode {
                let (fb_v4, fb_v6) = tokio::join!(
                    connect_udp_raw(target, 0, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)),
                    connect_udp_raw(v6_target, 0, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024))
                );
                let fb_s4 = if let Ok(s4) = fb_v4 {
                    send_awg_handshake_preamble(&s4, cfg.is_awg, &cfg.awg_i1_preset).await;
                    if s4.send(&hs[..pkt_len]).await.is_ok() {
                        sent_v4 = true;
                        Some(s4)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let fb_s6 = if let Ok(s6) = fb_v6 {
                    send_awg_handshake_preamble(&s6, cfg.is_awg, &cfg.awg_i1_preset).await;
                    if s6.send(&hs[..pkt_len]).await.is_ok() {
                        sent_v6 = true;
                        Some(s6)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if sent_v4 || sent_v6 {
                    sock_v4 = fb_s4;
                    sock_v6 = fb_s6;
                }
            } else if let Ok(fb_s4) = connect_udp_raw(target, 0, 2 * 1024 * 1024, 512 * 1024, Some(1024 * 1024)).await {
                send_awg_handshake_preamble(&fb_s4, cfg.is_awg, &cfg.awg_i1_preset).await;
                if fb_s4.send(&hs[..pkt_len]).await.is_ok() {
                    sent_v4 = true;
                    sock_v4 = Some(fb_s4);
                    sock_v6 = None;
                }
            }
        }
    }
    if !sent_v4 && !sent_v6 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            format!("both ipv4 and nat64 ipv6 handshake send failed (if={effective_if} v4={send_err_v4} v6={send_err_v6}{alt_diag})"),
        ));
    }

    // Happy Eyeballs: if both families sent the handshake initiation, race up to 1200ms
    // for the first UDP reply so iOS 5G silent IPv4 blackholes are bypassed immediately.
    if sent_v4 && sent_v6 {
        let (Some(s4), Some(s6)) = (sock_v4, sock_v6) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "missing dual-stack udp socket",
            ));
        };
        let mut buf4 = [0u8; 2048];
        let mut buf6 = [0u8; 2048];
        let mut dec_buf = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
        enum Winner { V4(usize), V6(usize), Timeout }
        loop {
            let winner = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => Winner::Timeout,
                n = async {
                    match s6.recv(&mut buf6).await {
                        Ok(n) if n > 0 => n,
                        _ => std::future::pending::<usize>().await,
                    }
                } => Winner::V6(n),
                n = async {
                    match s4.recv(&mut buf4).await {
                        Ok(n) if n > 0 => n,
                        _ => std::future::pending::<usize>().await,
                    }
                } => Winner::V4(n),
            };
            match winner {
                Winner::V6(n) => {
                    if n >= 4 && (buf6[1] | buf6[2] | buf6[3]) != 0 {
                        buf6[1] = 0;
                        buf6[2] = 0;
                        buf6[3] = 0;
                    }
                    let dec_res = t.decapsulate(None, &buf6[..n], &mut dec_buf);
                    if matches!(dec_res, TunnResult::Err(_)) {
                        continue;
                    }
                    if let TunnResult::WriteToNetwork(rep) = dec_res {
                        stamp_reserved(rep, cfg.reserved);
                        let _ = s6.send(rep).await;
                    }
                    return Ok((s6, true, true));
                }
                Winner::V4(n) => {
                    if n >= 4 && (buf4[1] | buf4[2] | buf4[3]) != 0 {
                        buf4[1] = 0;
                        buf4[2] = 0;
                        buf4[3] = 0;
                    }
                    let dec_res = t.decapsulate(None, &buf4[..n], &mut dec_buf);
                    if matches!(dec_res, TunnResult::Err(_)) {
                        continue;
                    }
                    if let TunnResult::WriteToNetwork(rep) = dec_res {
                        stamp_reserved(rep, cfg.reserved);
                        let _ = s4.send(rep).await;
                    }
                    return Ok((s4, true, true));
                }
                Winner::Timeout => {
                    let chosen = if physical_network_is_ipv6_only() { s6 } else { s4 };
                    return Ok((chosen, true, false));
                }
            }
        }
    }

    let chosen = if sent_v6 && !sent_v4 {
        sock_v6.or(sock_v4)
    } else {
        sock_v4.or(sock_v6)
    };
    let Some(sock) = chosen else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "no udp socket available",
        ));
    };
    Ok((sock, true, false))
}

async fn connect_and_handshake_tunnel_udp(
    target: SocketAddr,
    if_index: u32,
    is_global_mode: bool,
    cfg: &V4EngineConfig,
    tunn: &mut Option<Box<Tunn>>,
) -> std::io::Result<(UdpSocket, bool, bool)> {
    connect_and_handshake_tunnel_udp_he(target, if_index, is_global_mode, cfg, tunn).await
}

enum UdpRebindOutcome {
    Connected {
        seq: u64,
        sock: UdpSocket,
        tunn: Option<Box<Tunn>>,
        sent_hs: bool,
        early_rx: bool,
        reason: &'static str,
        ack: Option<std::sync::mpsc::SyncSender<i32>>,
    },
    Failed {
        seq: u64,
        addr: SocketAddr,
        err: String,
        ack: Option<std::sync::mpsc::SyncSender<i32>>,
    },
}

fn spawn_async_tunnel_rebind(
    tx: mpsc::Sender<UdpRebindOutcome>,
    seq: u64,
    addr: SocketAddr,
    if_index: u32,
    cfg: V4EngineConfig,
    reason: &'static str,
    ack: Option<std::sync::mpsc::SyncSender<i32>>,
) {
    tokio::task::spawn_local(async move {
        let mut fresh_tunn: Option<Box<Tunn>> = None;
        match connect_and_handshake_tunnel_udp_he(addr, if_index, cfg.is_global_mode, &cfg, &mut fresh_tunn).await {
            Ok((sock, sent_hs, early_rx)) => {
                let _ = tx.send(UdpRebindOutcome::Connected {
                    seq,
                    sock,
                    tunn: fresh_tunn,
                    sent_hs,
                    early_rx,
                    reason,
                    ack,
                }).await;
            }
            Err(e) => {
                let _ = tx.send(UdpRebindOutcome::Failed {
                    seq,
                    addr,
                    err: e.to_string(),
                    ack,
                }).await;
            }
        }
    });
}

async fn connect_dns_udp_resilient(
    target: SocketAddr,
    if_index: u32,
    _is_global_mode: bool,
) -> std::io::Result<UdpSocket> {
    if if_index == 0 && !target.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "direct dns blocked without physical if_index",
        ));
    }
    connect_dns_udp(target, if_index).await
}

const MAX_DIRECT_DNS_WAITERS_PER_KEY: usize = 16;
const DIRECT_DNS_STAGGER_MS: u64 = 120;
const DIRECT_DNS_UDP_BUDGET_MS: u64 = 900;
const DIRECT_DNS_TCP_BUDGET_MS: u64 = 800;

enum DirectDnsWaiter {
    V4 {
        dst_ip: Ipv4Addr,
        src_ip: Ipv4Addr,
        dst_port: u16,
        src_port: u16,
        tx_id: [u8; 2],
    },
    V6 {
        dst_ip: Ipv6Addr,
        src_ip: Ipv6Addr,
        dst_port: u16,
        src_port: u16,
        tx_id: [u8; 2],
    },
}

type DirectDnsInflightMap = Arc<Mutex<HashMap<(String, u16), Vec<DirectDnsWaiter>>>>;

#[inline]
fn rewrite_dns_tx_id(resp: &[u8], tx_id: [u8; 2]) -> Vec<u8> {
    let mut out = resp.to_vec();
    if out.len() >= 2 {
        out[0] = tx_id[0];
        out[1] = tx_id[1];
    }
    out
}

#[inline]
fn encode_tcp_dns_frame(query: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(query.len()).ok()?;
    if len == 0 {
        return None;
    }
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(query);
    Some(frame)
}

async fn query_direct_dns_tcp(
    upstream: SocketAddr,
    if_index: u32,
    query: &[u8],
    qend: Option<usize>,
) -> Option<Vec<u8>> {
    if query.len() < 12 || (if_index == 0 && !upstream.ip().is_loopback()) {
        return None;
    }
    let frame = encode_tcp_dns_frame(query)?;
    tokio::time::timeout(Duration::from_millis(DIRECT_DNS_TCP_BUDGET_MS), async move {
        let mut stream = connect_direct_tcp_once(upstream, if_index).await.ok()?;
        stream.write_all(&frame).await.ok()?;
        stream.flush().await.ok()?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.ok()?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len < 12 || resp_len > 4096 {
            return None;
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await.ok()?;
        if !is_valid_dns_response(query, qend, &resp) {
            return None;
        }
        Some(resp)
    })
    .await
    .ok()
    .flatten()
}

const DIRECT_DNS_DOH_BUDGET_MS: u64 = 1200;
const DIRECT_DNS_DOH_MAX_HTTP_BYTES: usize = 8192;
const PORT53_BREAKER_THRESHOLD: u32 = 3;
const PORT53_BREAKER_HALF_OPEN_SECS: u64 = 600;
const DIRECT_DNS_DOH_PRIMARY: IpAddr = IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5));
const DIRECT_DNS_DOH_SECONDARY: IpAddr = IpAddr::V4(Ipv4Addr::new(223, 6, 6, 6));

static DIRECT_DOH_CONNECTOR: OnceLock<Option<tokio_rustls::TlsConnector>> = OnceLock::new();

fn direct_doh_connector() -> Option<tokio_rustls::TlsConnector> {
    DIRECT_DOH_CONNECTOR
        .get_or_init(|| {
            crate::anytls_probe::build_rustls_config(false, &["http/1.1"])
                .ok()
                .map(tokio_rustls::TlsConnector::from)
        })
        .clone()
}

struct DirectDnsPort53Breaker {
    if_index: u32,
    consecutive_failures: u32,
    tripped_at: Option<Instant>,
}

impl DirectDnsPort53Breaker {
    fn new(if_index: u32) -> Self {
        Self {
            if_index,
            consecutive_failures: 0,
            tripped_at: None,
        }
    }

    fn is_open(&mut self, cur_if: u32, now: Instant) -> bool {
        if self.if_index != cur_if {
            self.if_index = cur_if;
            self.consecutive_failures = 0;
            self.tripped_at = None;
            return false;
        }
        if let Some(ts) = self.tripped_at {
            if now.saturating_duration_since(ts) >= Duration::from_secs(PORT53_BREAKER_HALF_OPEN_SECS) {
                // Half-open probe: allow one port-53 attempt; re-trip immediately if it fails.
                self.tripped_at = None;
                self.consecutive_failures = PORT53_BREAKER_THRESHOLD.saturating_sub(1);
                return false;
            }
            return true;
        }
        false
    }

    fn record_port53_success(&mut self, cur_if: u32) {
        self.if_index = cur_if;
        self.consecutive_failures = 0;
        self.tripped_at = None;
    }

    /// Records a complete port-53 (UDP + TCP) timeout on `cur_if`.
    /// Returns `true` on the transition that opens the breaker.
    fn record_port53_failure(&mut self, cur_if: u32, now: Instant) -> bool {
        if self.if_index != cur_if {
            self.if_index = cur_if;
            self.consecutive_failures = 0;
            self.tripped_at = None;
        }
        let was_open = self.tripped_at.is_some();
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= PORT53_BREAKER_THRESHOLD {
            self.tripped_at = Some(now);
            return !was_open;
        }
        false
    }

    fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.tripped_at = None;
    }
}

fn build_direct_doh_http_request(host_ip: IpAddr, query: &[u8]) -> Vec<u8> {
    let header = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        host_ip,
        query.len()
    );
    let mut req = Vec::with_capacity(header.len() + query.len());
    req.extend_from_slice(header.as_bytes());
    req.extend_from_slice(query);
    req
}

fn decode_http_chunked_body(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let rel = body[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&body[pos..pos + rel]).ok()?;
        let hex_part = size_line.split(';').next()?.trim();
        if hex_part.is_empty() || hex_part.len() > 16 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let chunk_len = usize::from_str_radix(hex_part, 16).ok()?;
        pos += rel + 2;
        if chunk_len == 0 {
            let tail = &body[pos..];
            if tail.starts_with(b"\r\n") || tail.windows(4).any(|w| w == b"\r\n\r\n") {
                return Some(out);
            }
            return None;
        }
        if out.len().saturating_add(chunk_len) > 4096 || pos.saturating_add(chunk_len) > body.len() {
            return None;
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= body.len() && &body[pos..pos + 2] == b"\r\n" {
            pos += 2;
        } else {
            return None;
        }
    }
    None
}

fn parse_direct_doh_http_response(raw: &[u8], eof: bool) -> Option<Vec<u8>> {
    let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header_str = std::str::from_utf8(&raw[..hdr_end]).ok()?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next()?;
    let mut status_parts = status_line.split_whitespace();
    let proto = status_parts.next()?;
    let code = status_parts.next()?;
    if !proto.starts_with("HTTP/1.") || code != "200" {
        return None;
    }
    let mut has_transfer_encoding = false;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding") {
                has_transfer_encoding = true;
                if v.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            } else if k.eq_ignore_ascii_case("content-length") {
                let len = v.trim().parse::<usize>().ok()?;
                if let Some(prev) = content_length {
                    if prev != len {
                        return None;
                    }
                }
                content_length = Some(len);
            }
        }
    }
    if (has_transfer_encoding && content_length.is_some()) || (has_transfer_encoding && !is_chunked) {
        return None;
    }
    let body = &raw[hdr_end + 4..];
    let dns = if is_chunked {
        decode_http_chunked_body(body)?
    } else if let Some(cl) = content_length {
        if cl < 12 || cl > 4096 || body.len() < cl {
            return None;
        }
        body[..cl].to_vec()
    } else if eof {
        body.to_vec()
    } else {
        return None;
    };
    if dns.len() < 12 || dns.len() > 4096 {
        return None;
    }
    Some(dns)
}

async fn query_direct_dns_doh(
    upstream_ip: IpAddr,
    if_index: u32,
    query: &[u8],
    qend: Option<usize>,
) -> Option<Vec<u8>> {
    if query.len() < 12 || query.len() > 4096 || if_index == 0 {
        return None;
    }
    let connector = direct_doh_connector()?;
    let server_name = rustls::pki_types::ServerName::try_from(upstream_ip.to_string()).ok()?;
    let req = build_direct_doh_http_request(upstream_ip, query);
    tokio::time::timeout(Duration::from_millis(DIRECT_DNS_DOH_BUDGET_MS), async move {
        let tcp = connect_direct_tcp_once(SocketAddr::new(upstream_ip, 443), if_index).await.ok()?;
        let mut tls = connector.connect(server_name, tcp).await.ok()?;
        tls.write_all(&req).await.ok()?;
        tls.flush().await.ok()?;
        let mut raw = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        loop {
            let n = tls.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            let remaining = DIRECT_DNS_DOH_MAX_HTTP_BYTES.saturating_sub(raw.len());
            if remaining == 0 {
                break;
            }
            let take = n.min(remaining);
            raw.extend_from_slice(&chunk[..take]);
            if let Some(resp) = parse_direct_doh_http_response(&raw, false) {
                return is_valid_dns_response(query, qend, &resp).then_some(resp);
            }
            if raw.len() >= DIRECT_DNS_DOH_MAX_HTTP_BYTES {
                break;
            }
        }
        let resp = parse_direct_doh_http_response(&raw, true)?;
        if !is_valid_dns_response(query, qend, &resp) {
            return None;
        }
        Some(resp)
    })
    .await
    .ok()
    .flatten()
}

const DIRECT_DNS_ALT_IF_UDP_BUDGET_MS: u64 = 400;

enum DirectDnsOutcome {
    Resolved { response: Vec<u8>, used_fallback: bool },
    NoPhysicalRoute,
    Timeout,
}

async fn race_two_options<F1, F2>(f1: F1, f2: F2) -> Option<Vec<u8>>
where
    F1: std::future::Future<Output = Option<Vec<u8>>>,
    F2: std::future::Future<Output = Option<Vec<u8>>>,
{
    tokio::pin!(f1);
    tokio::pin!(f2);
    tokio::select! {
        r1 = &mut f1 => {
            if r1.is_some() { r1 } else { f2.await }
        }
        r2 = &mut f2 => {
            if r2.is_some() { r2 } else { f1.await }
        }
    }
}

async fn resolve_direct_dns_doh_pair(
    if_index: u32,
    query: &[u8],
    qend: Option<usize>,
) -> Option<Vec<u8>> {
    race_two_options(
        query_direct_dns_doh(DIRECT_DNS_DOH_PRIMARY, if_index, query, qend),
        query_direct_dns_doh(DIRECT_DNS_DOH_SECONDARY, if_index, query, qend),
    )
    .await
}

async fn resolve_direct_dns_tcp_race(
    primary: SocketAddr,
    secondary: Option<SocketAddr>,
    if_index: u32,
    query: &[u8],
    qend: Option<usize>,
) -> Option<Vec<u8>> {
    if let Some(sec) = secondary {
        race_two_options(
            query_direct_dns_tcp(primary, if_index, query, qend),
            query_direct_dns_tcp(sec, if_index, query, qend),
        )
        .await
    } else {
        query_direct_dns_tcp(primary, if_index, query, qend).await
    }
}

async fn query_direct_dns_udp_quick(
    primary: SocketAddr,
    secondary: Option<SocketAddr>,
    nat64_primary: Option<SocketAddr>,
    if_index: u32,
    is_global_mode: bool,
    query: &[u8],
    qend: Option<usize>,
    budget_ms: u64,
) -> Option<Vec<u8>> {
    if if_index == 0 {
        return None;
    }
    let s1 = match connect_dns_udp_resilient(primary, if_index, is_global_mode).await {
        Ok(s) if s.send(query).await.is_ok() => Some(s),
        _ => None,
    };
    let s2 = match secondary {
        Some(addr) => match connect_dns_udp_resilient(addr, if_index, is_global_mode).await {
            Ok(s) if s.send(query).await.is_ok() => Some(s),
            _ => None,
        },
        None => None,
    };
    let s3 = match nat64_primary {
        Some(addr) => match connect_dns_udp_resilient(addr, if_index, is_global_mode).await {
            Ok(s) if s.send(query).await.is_ok() => Some(s),
            _ => None,
        },
        None => None,
    };
    if s1.is_none() && s2.is_none() && s3.is_none() {
        return None;
    }
    let mut rbuf1 = [0u8; 1500];
    let mut rbuf2 = [0u8; 1500];
    let mut rbuf3 = [0u8; 1500];
    let mut winner: Option<Vec<u8>> = None;
    let _ = tokio::time::timeout(Duration::from_millis(budget_ms), async {
        tokio::select! {
            n = async {
                match s1.as_ref() {
                    Some(s) => match recv_valid_dns(s, &mut rbuf1, query, qend).await {
                        Some(n) if n >= 12 && (rbuf1[2] & 0x02) == 0 => n,
                        _ => std::future::pending::<usize>().await,
                    },
                    None => std::future::pending::<usize>().await,
                }
            } => {
                winner = Some(rbuf1[..n].to_vec());
            }
            n = async {
                match s2.as_ref() {
                    Some(s) => match recv_valid_dns(s, &mut rbuf2, query, qend).await {
                        Some(n) if n >= 12 && (rbuf2[2] & 0x02) == 0 => n,
                        _ => std::future::pending::<usize>().await,
                    },
                    None => std::future::pending::<usize>().await,
                }
            } => {
                winner = Some(rbuf2[..n].to_vec());
            }
            n = async {
                match s3.as_ref() {
                    Some(s) => match recv_valid_dns(s, &mut rbuf3, query, qend).await {
                        Some(n) if n >= 12 && (rbuf3[2] & 0x02) == 0 => n,
                        _ => std::future::pending::<usize>().await,
                    },
                    None => std::future::pending::<usize>().await,
                }
            } => {
                winner = Some(rbuf3[..n].to_vec());
            }
        }
    })
    .await;
    winner
}

async fn resolve_direct_dns_tiered(
    primary: SocketAddr,
    secondary: Option<SocketAddr>,
    nat64_primary: Option<SocketAddr>,
    if_index: u32,
    is_global_mode: bool,
    doh_fallback_enabled: bool,
    port53_breaker: &Arc<Mutex<DirectDnsPort53Breaker>>,
    sleeping: &Arc<AtomicBool>,
    err_logs: &Arc<Mutex<VecDeque<ErrorLogEntry>>>,
    err_throttle: &Arc<Mutex<LruTable<&'static str, u64>>>,
    start_instant: Instant,
    query: &[u8],
) -> DirectDnsOutcome {
    let qend = dns_question_end(query);
    let can_use_doh = doh_fallback_enabled && !is_global_mode && if_index != 0;
    if can_use_doh {
        let breaker_open = port53_breaker
            .lock()
            .ok()
            .map(|mut b| b.is_open(if_index, Instant::now()))
            .unwrap_or(false);
        if breaker_open {
            if let Some(resp) = resolve_direct_dns_doh_pair(if_index, query, qend).await {
                return DirectDnsOutcome::Resolved {
                    response: resp,
                    used_fallback: true,
                };
            }
            if let Some(alt) = detect_live_physical_if_index(if_index) {
                if let Some(resp) = query_direct_dns_udp_quick(
                    primary,
                    secondary,
                    nat64_primary,
                    alt,
                    is_global_mode,
                    query,
                    qend,
                    DIRECT_DNS_ALT_IF_UDP_BUDGET_MS,
                )
                .await
                {
                    return DirectDnsOutcome::Resolved {
                        response: resp,
                        used_fallback: true,
                    };
                }
            }
            return DirectDnsOutcome::Timeout;
        }
    }
    let mut rbuf1 = [0u8; 1500];
    let mut rbuf2 = [0u8; 1500];
    let mut rbuf3 = [0u8; 1500];

    let s1 = match connect_dns_udp_resilient(primary, if_index, is_global_mode).await {
        Ok(s) if s.send(query).await.is_ok() => Some(s),
        _ => None,
    };

    let mut udp_truncated = false;
    let mut got_primary: Option<Vec<u8>> = None;
    if let Some(ref sock1) = s1 {
        if let Ok(Some(n)) = tokio::time::timeout(
            Duration::from_millis(DIRECT_DNS_STAGGER_MS),
            recv_valid_dns(sock1, &mut rbuf1, query, qend),
        )
        .await
        {
            if n >= 12 && (rbuf1[2] & 0x02) != 0 {
                udp_truncated = true;
            } else {
                got_primary = Some(rbuf1[..n].to_vec());
            }
        }
    }
    if let Some(resp) = got_primary {
        if let Ok(mut b) = port53_breaker.lock() {
            b.record_port53_success(if_index);
        }
        return DirectDnsOutcome::Resolved {
            response: resp,
            used_fallback: false,
        };
    }

    // Staggered backup UDP race (only launched when primary did not answer within 120ms).
    let mut any_udp_connected = s1.is_some();
    if !udp_truncated {
        let s2 = match secondary {
            Some(addr) => match connect_dns_udp_resilient(addr, if_index, is_global_mode).await {
                Ok(s) if s.send(query).await.is_ok() => Some(s),
                _ => None,
            },
            None => None,
        };
        let s3 = match nat64_primary {
            Some(addr) => match connect_dns_udp_resilient(addr, if_index, is_global_mode).await {
                Ok(s) if s.send(query).await.is_ok() => Some(s),
                _ => None,
            },
            None => None,
        };
        any_udp_connected = s1.is_some() || s2.is_some() || s3.is_some();
        if any_udp_connected {
            let mut from_backup = false;
            let mut winner: Option<Vec<u8>> = None;
            let _ = tokio::time::timeout(
                Duration::from_millis(DIRECT_DNS_UDP_BUDGET_MS.saturating_sub(DIRECT_DNS_STAGGER_MS)),
                async {
                    tokio::select! {
                        n = async {
                            match s1.as_ref() {
                                Some(s) => match recv_valid_dns(s, &mut rbuf1, query, qend).await {
                                    Some(n) => n,
                                    None => std::future::pending::<usize>().await,
                                },
                                None => std::future::pending::<usize>().await,
                            }
                        } => {
                            if n >= 12 && (rbuf1[2] & 0x02) != 0 {
                                udp_truncated = true;
                            } else {
                                winner = Some(rbuf1[..n].to_vec());
                            }
                        }
                        n = async {
                            match s2.as_ref() {
                                Some(s) => match recv_valid_dns(s, &mut rbuf2, query, qend).await {
                                    Some(n) => n,
                                    None => std::future::pending::<usize>().await,
                                },
                                None => std::future::pending::<usize>().await,
                            }
                        } => {
                            from_backup = true;
                            if n >= 12 && (rbuf2[2] & 0x02) != 0 {
                                udp_truncated = true;
                            } else {
                                winner = Some(rbuf2[..n].to_vec());
                            }
                        }
                        n = async {
                            match s3.as_ref() {
                                Some(s) => match recv_valid_dns(s, &mut rbuf3, query, qend).await {
                                    Some(n) => n,
                                    None => std::future::pending::<usize>().await,
                                },
                                None => std::future::pending::<usize>().await,
                            }
                        } => {
                            from_backup = true;
                            if n >= 12 && (rbuf3[2] & 0x02) != 0 {
                                udp_truncated = true;
                            } else {
                                winner = Some(rbuf3[..n].to_vec());
                            }
                        }
                    }
                },
            )
            .await;
            if let Some(resp) = winner {
                if let Ok(mut b) = port53_breaker.lock() {
                    b.record_port53_success(if_index);
                }
                return DirectDnsOutcome::Resolved {
                    response: resp,
                    used_fallback: from_backup,
                };
            }
        }
    }

    // If all UDP connects failed on `if_index`, the physical interface has no route right now.
    // Attempt a loop-free alternate physical interface (en*/pdp_ip*, never if_index=0) before fast-failing
    // instead of burning 4s on serial TCP 53 + DoH 443 against a dead interface.
    let alt_if = if if_index > 0 {
        detect_live_physical_if_index(if_index)
    } else {
        None
    };
    if !any_udp_connected {
        if let Some(alt) = alt_if {
            if let Some(resp) = query_direct_dns_udp_quick(
                primary,
                secondary,
                nat64_primary,
                alt,
                is_global_mode,
                query,
                qend,
                DIRECT_DNS_ALT_IF_UDP_BUDGET_MS,
            )
            .await
            {
                return DirectDnsOutcome::Resolved {
                    response: resp,
                    used_fallback: true,
                };
            }
        }
        return DirectDnsOutcome::NoPhysicalRoute;
    }

    // Primary interface accepted UDP send but got no reply (e.g. freshly associated Wi-Fi whose
    // ARP/gateway is still warming up while cellular pdp_ip0 is still live, or UDP 53 is dropped).
    // Race TCP 53 on `if_index` against a quick UDP rescue on `alt_if` when available.
    if let Some(alt) = alt_if {
        let tcp_fut = resolve_direct_dns_tcp_race(primary, secondary, if_index, query, qend);
        let alt_fut = query_direct_dns_udp_quick(
            primary,
            secondary,
            nat64_primary,
            alt,
            is_global_mode,
            query,
            qend,
            DIRECT_DNS_ALT_IF_UDP_BUDGET_MS,
        );
        tokio::pin!(tcp_fut);
        tokio::pin!(alt_fut);
        let (winner_resp, from_primary_tcp) = tokio::select! {
            r_tcp = &mut tcp_fut => {
                if r_tcp.is_some() {
                    (r_tcp, true)
                } else {
                    (alt_fut.await, false)
                }
            }
            r_alt = &mut alt_fut => {
                if r_alt.is_some() {
                    (r_alt, false)
                } else {
                    (tcp_fut.await, true)
                }
            }
        };
        if let Some(resp) = winner_resp {
            if from_primary_tcp {
                if let Ok(mut b) = port53_breaker.lock() {
                    b.record_port53_success(if_index);
                }
            }
            return DirectDnsOutcome::Resolved {
                response: resp,
                used_fallback: true,
            };
        }
    } else if let Some(resp) = resolve_direct_dns_tcp_race(primary, secondary, if_index, query, qend).await {
        if let Ok(mut b) = port53_breaker.lock() {
            b.record_port53_success(if_index);
        }
        return DirectDnsOutcome::Resolved {
            response: resp,
            used_fallback: true,
        };
    }

    // Port 53 (UDP + TCP) completely failed. If enabled and not sleeping, attempt DoH 443 rescue first;
    // only trip the 600s port-53 breaker when DoH 443 actually succeeds so transient offline/dual-block states never blackhole port 53.
    if can_use_doh && !sleeping.load(Ordering::Acquire) {
        if let Some(resp) = resolve_direct_dns_doh_pair(if_index, query, qend).await {
            let just_tripped = port53_breaker
                .lock()
                .ok()
                .map(|mut b| b.record_port53_failure(if_index, Instant::now()))
                .unwrap_or(false);
            if just_tripped {
                push_error_log(
                    err_logs,
                    err_throttle,
                    start_instant,
                    "dns_direct_doh",
                    format!("port 53 breaker open (if={}) -> escaping via direct DoH 443", if_index),
                );
            }
            return DirectDnsOutcome::Resolved {
                response: resp,
                used_fallback: true,
            };
        }
    }
    DirectDnsOutcome::Timeout
}

#[allow(clippy::too_many_arguments)]
fn enqueue_direct_dns_query(
    inflight_map: &DirectDnsInflightMap,
    cache_key: (String, u16),
    waiter: DirectDnsWaiter,
    query_owned: Vec<u8>,
    primary: SocketAddr,
    secondary: Option<SocketAddr>,
    nat64_primary: Option<SocketAddr>,
    cur_if: u32,
    is_global_dns: bool,
    doh_fallback_enabled: bool,
    port53_breaker_c: Arc<Mutex<DirectDnsPort53Breaker>>,
    tx_dns: Arc<TxSender>,
    direct_ips_c: Arc<Mutex<LruTable<u32, ()>>>,
    direct_ips_v6_c: Arc<Mutex<LruTable<[u8; 16], ()>>>,
    stats_c: Arc<AtomicStats>,
    err_logs_c: Arc<Mutex<VecDeque<ErrorLogEntry>>>,
    err_throttle_c: Arc<Mutex<LruTable<&'static str, u64>>>,
    dns_cache_c: Arc<Mutex<LruTable<(String, u16), (Vec<u8>, Instant, u32)>>>,
    sleeping_c: Arc<AtomicBool>,
    mut sleep_gen_rx: tokio::sync::watch::Receiver<u64>,
    start_sleep_gen: u64,
    start_instant: Instant,
) {
    let should_spawn = {
        let Ok(mut map) = inflight_map.lock() else { return };
        if let Some(waiters) = map.get_mut(&cache_key) {
            if waiters.len() < MAX_DIRECT_DNS_WAITERS_PER_KEY {
                waiters.push(waiter);
            }
            false
        } else if map.len() >= MAX_CONCURRENT_DIRECT_DNS {
            push_error_log(
                &err_logs_c,
                &err_throttle_c,
                start_instant,
                "dns_direct_shed",
                "direct dns inflight cap reached".to_string(),
            );
            return;
        } else {
            map.insert(cache_key.clone(), vec![waiter]);
            true
        }
    };
    if !should_spawn {
        return;
    }

    let map_c = Arc::clone(inflight_map);
    let key_c = cache_key;
    tokio::task::spawn_local(async move {
        struct InflightGuard {
            map: DirectDnsInflightMap,
            key: (String, u16),
            cleared: bool,
        }
        impl Drop for InflightGuard {
            fn drop(&mut self) {
                if !self.cleared {
                    if let Ok(mut m) = self.map.lock() {
                        m.remove(&self.key);
                    }
                }
            }
        }
        let mut guard = InflightGuard {
            map: map_c,
            key: key_c,
            cleared: false,
        };

        let mut active_if = cur_if;
        let mut attempt_gen = start_sleep_gen;
        let mut outcome = DirectDnsOutcome::Timeout;
        for attempt in 0..2u8 {
            let resolve_fut = resolve_direct_dns_tiered(
                primary,
                secondary,
                nat64_primary,
                active_if,
                is_global_dns,
                doh_fallback_enabled,
                &port53_breaker_c,
                &sleeping_c,
                &err_logs_c,
                &err_throttle_c,
                start_instant,
                &query_owned,
            );
            let interrupted = tokio::select! {
                res = resolve_fut => {
                    outcome = res;
                    false
                }
                changed = sleep_gen_rx.changed() => {
                    changed.is_ok()
                }
            };
            if !interrupted {
                break;
            }
            if sleeping_c.load(Ordering::Acquire) {
                outcome = DirectDnsOutcome::NoPhysicalRoute;
                break;
            }
            let latest_if = ACTIVE_PHYSICAL_IF_INDEX.load(Ordering::Relaxed);
            if attempt == 0 && latest_if > 0 && latest_if != active_if {
                active_if = latest_if;
                attempt_gen = *sleep_gen_rx.borrow();
                continue;
            }
            outcome = DirectDnsOutcome::NoPhysicalRoute;
            break;
        }

        let waiters: Vec<DirectDnsWaiter> = guard
            .map
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&guard.key))
            .unwrap_or_default();
        guard.cleared = true;

        match outcome {
            DirectDnsOutcome::Resolved {
                response: resp_vec,
                used_fallback,
            } => {
            if used_fallback {
                stats_c.dns_direct_fallbacks.fetch_add(1, Ordering::Relaxed);
            }
            let resp_slice = resp_vec.as_slice();
            let is_clean_dns_ok = resp_slice.len() >= 12
                && (resp_slice[2] & 0x02) == 0
                && (resp_slice[3] & 0x0F) == 0;
            if is_clean_dns_ok {
                let addrs = extract_a_records(resp_slice);
                if !addrs.is_empty() {
                    if let Ok(mut g) = direct_ips_c.lock() {
                        for a in addrs {
                            let ip_u32 = u32::from(a);
                            let is_new = !g.contains_key(&ip_u32);
                            g.insert(ip_u32, ());
                            if is_new {
                                stats_c.direct_route_version.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                let addrs6 = extract_aaaa_records(resp_slice);
                if !addrs6.is_empty() {
                    if let Ok(mut g6) = direct_ips_v6_c.lock() {
                        for a6 in addrs6 {
                            g6.insert(a6.octets(), ());
                        }
                    }
                }
            }
            let cacheable = resp_slice.len() >= 12
                && (resp_slice[2] & 0x80) != 0
                && (resp_slice[2] & 0x02) == 0
                && (resp_slice[3] & 0x0F) == 0;
            if cacheable {
                if let Ok(mut dc) = dns_cache_c.lock() {
                    let ttl_secs = extract_min_dns_ttl_secs(&resp_vec).unwrap_or(60);
                    dc.insert(guard.key.clone(), (resp_vec.clone(), Instant::now(), ttl_secs));
                }
            }
            for w in waiters {
                match w {
                    DirectDnsWaiter::V4 { dst_ip, src_ip, dst_port, src_port, tx_id } => {
                        let patched = rewrite_dns_tx_id(&resp_vec, tx_id);
                        let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &patched);
                        tx_dns.send_to_tun(&reply);
                    }
                    DirectDnsWaiter::V6 { dst_ip, src_ip, dst_port, src_port, tx_id } => {
                        let patched = rewrite_dns_tx_id(&resp_vec, tx_id);
                        let reply = wrap_ipv6_udp(dst_ip, src_ip, dst_port, src_port, &patched);
                        tx_dns.send_to_tun(&reply);
                    }
                }
            }
            }
            DirectDnsOutcome::NoPhysicalRoute => {
                if !sleeping_c.load(Ordering::Acquire) && *sleep_gen_rx.borrow() == attempt_gen {
                    push_error_log(
                        &err_logs_c,
                        &err_throttle_c,
                        start_instant,
                        "dns_direct_offline",
                        "direct dns unavailable (no physical route)".to_string(),
                    );
                }
            }
            DirectDnsOutcome::Timeout => {
                if !sleeping_c.load(Ordering::Acquire) && *sleep_gen_rx.borrow() == attempt_gen {
                    stats_c.dns_direct_timeouts.fetch_add(1, Ordering::Relaxed);
                    push_error_log(
                        &err_logs_c,
                        &err_throttle_c,
                        start_instant,
                        "dns_direct",
                        "direct dns timeout (udp+backup+tcp)".to_string(),
                    );
                }
            }
        }
    });
}


async fn connect_direct_tcp_raw(target: SocketAddr, if_index: u32) -> std::io::Result<TcpStream> {
    let is_v6 = target.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    if sock.set_recv_buffer_size(128 * 1024).is_err() {
        let _ = sock.set_recv_buffer_size(64 * 1024);
    }
    if sock.set_send_buffer_size(128 * 1024).is_err() {
        let _ = sock.set_send_buffer_size(64 * 1024);
    }
    bind_socket_if(&sock, is_v6, if_index)?;
    match sock.connect(&target.into()) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) || e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    let std_tcp: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_tcp)?;
    tokio::time::timeout(Duration::from_secs(10), stream.writable())
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "direct tcp connect timeout"))??;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}

async fn connect_direct_tcp_once(target: SocketAddr, if_index: u32) -> std::io::Result<TcpStream> {
    let effective_target = synthesize_nat64_target(target);
    match connect_direct_tcp_raw(effective_target, if_index).await {
        Ok(stream) => Ok(stream),
        Err(e) if effective_target != target && is_interface_send_error(&e) => {
            invalidate_nat64_cache();
            connect_direct_tcp_raw(target, if_index).await
        }
        Err(e) if matches!(effective_target, SocketAddr::V4(_)) && is_interface_send_error(&e) => {
            invalidate_nat64_cache();
            if let SocketAddr::V4(v4) = effective_target {
                connect_direct_tcp_raw(synthesize_nat64_v6(v4), if_index).await
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    }
}

async fn connect_direct_tcp(target: SocketAddr, if_index: u32, _is_global_mode: bool) -> std::io::Result<TcpStream> {
    if if_index == 0 && !target.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "direct tcp blocked without physical if_index",
        ));
    }
    connect_direct_tcp_once(target, if_index).await
}

#[derive(Clone, Debug)]
struct Socks5Config {
    host: String,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
}

impl Socks5Config {
    fn from_cfg(cfg: &V4EngineConfig) -> Option<Self> {
        let host = cfg.socks5_host.as_deref()?.trim();
        if host.is_empty() || cfg.socks5_port == 0 {
            return None;
        }
        Some(Self {
            host: host.to_string(),
            port: cfg.socks5_port,
            user: cfg.socks5_user.clone().filter(|u| !u.is_empty()),
            pass: cfg.socks5_pass.clone().filter(|p| !p.is_empty()),
        })
    }
}

enum Socks5Target {
    Addr(SocketAddr),
    Domain(String, u16),
}

async fn connect_via_socks5(
    proxy: &Socks5Config,
    target: Socks5Target,
    if_index: u32,
    is_global_mode: bool,
) -> std::io::Result<TcpStream> {
    let proxy_ip = if let Ok(ip) = proxy.host.parse::<IpAddr>() {
        ip
    } else {
        if if_index == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::NetworkUnreachable, "socks5 dns blocked without physical interface"));
        }
        let resolved = resolve_host_via_bound_udp_dns(&proxy.host, if_index).await?;
        resolved.into_iter().next().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "socks5 proxy resolve failed")
        })?
    };
    let proxy_addr = SocketAddr::new(proxy_ip, proxy.port);

    let mut stream = tokio::time::timeout(
        Duration::from_secs(8),
        connect_direct_tcp(proxy_addr, if_index, is_global_mode),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socks5 connect timeout"))??;

    let handshake = async {
    let has_auth = proxy.user.is_some() && proxy.pass.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid socks5 version",
        ));
    }
    match method_resp[1] {
        0x00 => {}
        0x02 if has_auth => {
            let user = proxy.user.as_deref().unwrap_or("");
            let pass = proxy.pass.as_deref().unwrap_or("");
            let ub = user.as_bytes();
            let pb = pass.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "socks5 credentials too long",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
            auth_req.push(0x01);
            auth_req.push(ub.len() as u8);
            auth_req.extend_from_slice(ub);
            auth_req.push(pb.len() as u8);
            auth_req.extend_from_slice(pb);
            stream.write_all(&auth_req).await?;
            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "socks5 auth rejected",
                ));
            }
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "socks5 auth method unsupported",
            ));
        }
    }

    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        Socks5Target::Addr(SocketAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        Socks5Target::Addr(SocketAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
        Socks5Target::Domain(dom, port) => {
            let db = dom.as_bytes();
            if db.is_empty() || db.len() > 255 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "socks5 domain invalid",
                ));
            }
            req.push(0x03);
            req.push(db.len() as u8);
            req.extend_from_slice(db);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "socks5 connect failed",
        ));
    }
    match hdr[3] {
        0x01 => {
            let mut bnd = [0u8; 6];
            stream.read_exact(&mut bnd).await?;
        }
        0x04 => {
            let mut bnd = [0u8; 18];
            stream.read_exact(&mut bnd).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut bnd = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut bnd).await?;
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid socks5 atyp",
            ));
        }
    }
    Ok::<TcpStream, std::io::Error>(stream)
    };
    tokio::time::timeout(Duration::from_secs(10), handshake)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socks5 handshake timeout"))?
}

fn build_tunn(cfg: &V4EngineConfig) -> Option<Box<Tunn>> {
    let priv_b = decode_b64_32(&cfg.private_key_b64)?;
    let pub_b = decode_b64_32(&cfg.peer_public_key_b64)?;
    let static_priv = StaticSecret::from(priv_b);
    let peer_pub = PublicKey::from(pub_b);
    let index = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1))
        & 0x00FF_FFFF
        | 1;
    Tunn::new(static_priv, peer_pub, None, Some(25), index, None)
        .ok()
        .map(Box::new)
}

#[inline]
fn stamp_reserved(buf: &mut [u8], reserved: [u8; 3]) {
    if (reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0) && buf.len() >= 4 {
        buf[1] = reserved[0];
        buf[2] = reserved[1];
        buf[3] = reserved[2];
    }
}

/// Rewrites IPv4 source or destination address in place and updates IP + TCP/UDP checksums (RFC 1624).
fn rewrite_ipv4_addr(pkt: &mut [u8], new_src: Option<Ipv4Addr>, new_dst: Option<Ipv4Addr>) -> bool {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return false;
    }
    let old_src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let old_dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if let Some(s) = new_src {
        pkt[12..16].copy_from_slice(&s.octets());
    }
    if let Some(d) = new_dst {
        pkt[16..20].copy_from_slice(&d.octets());
    }
    pkt[10] = 0;
    pkt[11] = 0;
    let ip_csum = ipv4_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF;
    if frag_off != 0 {
        return true;
    }
    let proto = pkt[9];
    let cur_src = new_src.unwrap_or(old_src);
    let cur_dst = new_dst.unwrap_or(old_dst);
    let old_s = old_src.octets();
    let cur_s = cur_src.octets();
    let old_d = old_dst.octets();
    let cur_d = cur_dst.octets();
    if proto == 6 && pkt.len() >= ihl + 20 {
        let mut c = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
        if new_src.is_some() {
            c = rfc1624_update_u16(c, u16::from_be_bytes([old_s[0], old_s[1]]), u16::from_be_bytes([cur_s[0], cur_s[1]]));
            c = rfc1624_update_u16(c, u16::from_be_bytes([old_s[2], old_s[3]]), u16::from_be_bytes([cur_s[2], cur_s[3]]));
        }
        if new_dst.is_some() {
            c = rfc1624_update_u16(c, u16::from_be_bytes([old_d[0], old_d[1]]), u16::from_be_bytes([cur_d[0], cur_d[1]]));
            c = rfc1624_update_u16(c, u16::from_be_bytes([old_d[2], old_d[3]]), u16::from_be_bytes([cur_d[2], cur_d[3]]));
        }
        pkt[ihl + 16..ihl + 18].copy_from_slice(&c.to_be_bytes());
    } else if proto == 17 && pkt.len() >= ihl + 8 {
        let orig = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
        if orig != 0 {
            let mut c = orig;
            if new_src.is_some() {
                c = rfc1624_update_u16(c, u16::from_be_bytes([old_s[0], old_s[1]]), u16::from_be_bytes([cur_s[0], cur_s[1]]));
                c = rfc1624_update_u16(c, u16::from_be_bytes([old_s[2], old_s[3]]), u16::from_be_bytes([cur_s[2], cur_s[3]]));
            }
            if new_dst.is_some() {
                c = rfc1624_update_u16(c, u16::from_be_bytes([old_d[0], old_d[1]]), u16::from_be_bytes([cur_d[0], cur_d[1]]));
                c = rfc1624_update_u16(c, u16::from_be_bytes([old_d[2], old_d[3]]), u16::from_be_bytes([cur_d[2], cur_d[3]]));
            }
            if c == 0 {
                c = 0xFFFF;
            }
            pkt[ihl + 6..ihl + 8].copy_from_slice(&c.to_be_bytes());
        }
    }
    true
}

#[inline]
fn extract_v4_ports(pkt: &[u8]) -> Option<(u16, u16)> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF) != 0 {
        return None;
    }
    let proto = pkt[9];
    if proto != 6 && proto != 17 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 4 {
        return None;
    }
    let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some((sport, dport))
}

fn build_a_dns_query(domain: &str, txid: u16) -> Option<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    Some(pkt)
}

fn wrap_ipv4_udp(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    let udp_len = (8 + payload.len()) as u16;
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let udp_csum = udp_v4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

#[inline]
fn sum_words(data: &[u8]) -> u32 {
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
fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn ipv4_checksum(hdr: &[u8]) -> u16 {
    fold_checksum(sum_words(hdr))
}

#[inline]
fn udp_v4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_seg: &[u8]) -> u16 {
    let mut sum = sum_words(&src.octets()) + sum_words(&dst.octets());
    sum += 17u32 + (udp_seg.len() as u32);
    sum += sum_words(udp_seg);
    let c = fold_checksum(sum);
    if c == 0 { 0xFFFF } else { c }
}

#[inline]
fn udp_v6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp_seg: &[u8]) -> u16 {
    let mut sum = sum_words(&src.octets()) + sum_words(&dst.octets());
    sum += 17u32 + (udp_seg.len() as u32);
    sum += sum_words(udp_seg);
    let c = fold_checksum(sum);
    if c == 0 { 0xFFFF } else { c }
}

fn wrap_ipv6_udp(src_ip: Ipv6Addr, dst_ip: Ipv6Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 40 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    let udp_csum = udp_v6_checksum(src_ip, dst_ip, &pkt[40..]);
    pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

fn record_routing_log(
    logs: &Arc<Mutex<VecDeque<RoutingLogEntry>>>,
    stats: &Arc<AtomicStats>,
    host: &str,
    action: &str,
    match_type: &str,
) {
    if let Ok(mut guard) = logs.lock() {
        if guard.len() >= MAX_ROUTING_LOGS {
            guard.pop_front();
        }
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        guard.push_back(RoutingLogEntry {
            timestamp: ts,
            host: host.to_string(),
            action: action.to_string(),
            match_type: match_type.to_string(),
        });
        stats.routing_log_version.fetch_add(1, Ordering::Relaxed);
    }
}

struct UdpNatEntry {
    sock: Arc<UdpSocket>,
    last_used_ms: Arc<AtomicU64>,
    abort_handle: tokio::task::AbortHandle,
}

impl Drop for UdpNatEntry {
    fn drop(&mut self) {
        self.abort_handle.abort();
    }
}

fn evict_udp_nat_if_full(
    udp_nat: &mut HashMap<(IpAddr, u16, IpAddr, u16), UdpNatEntry>,
    limit: usize,
    now_ms: u64,
) {
    if udp_nat.len() < limit {
        return;
    }
    udp_nat.retain(|_, v| {
        !v.abort_handle.is_finished()
            && now_ms.saturating_sub(v.last_used_ms.load(Ordering::Relaxed)) < 30_000
    });
    if udp_nat.len() >= limit {
        if let Some(oldest_key) = udp_nat
            .iter()
            .min_by_key(|(_, v)| v.last_used_ms.load(Ordering::Relaxed))
            .map(|(k, _)| *k)
        {
            udp_nat.remove(&oldest_key);
        }
    }
}

#[cfg(unix)]
fn raise_nofile_limit(target: u64) {
    unsafe {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
            let desired = target.min(rlim.rlim_max as u64);
            if (rlim.rlim_cur as u64) < desired {
                rlim.rlim_cur = desired as libc::rlim_t;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rlim);
            }
        }
    }
}

#[cfg(not(unix))]
fn raise_nofile_limit(_target: u64) {}

async fn copy_bidirectional_with_idle_and_cancel<A, B>(
    client: &mut A,
    server: &mut B,
    idle_timeout: Duration,
    mut cancel_rx: watch::Receiver<u64>,
    mut trim_rx: watch::Receiver<u64>,
) where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut s_rd, mut s_wr) = tokio::io::split(server);
    let activity_epoch = Instant::now();
    let last_activity_ms = AtomicU64::new(0);
    let abort_notify = Notify::new();

    let c2s = async {
        let mut buf = vec![0u8; 8192];
        loop {
            match c_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = tokio::time::timeout(Duration::from_secs(1), s_wr.shutdown()).await;
                    break;
                }
                Ok(n) => {
                    last_activity_ms.store(activity_epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                    match tokio::time::timeout(Duration::from_secs(20), s_wr.write_all(&buf[..n])).await {
                        Ok(Ok(())) => {}
                        _ => {
                            abort_notify.notify_one();
                            break;
                        }
                    }
                }
                Err(_) => {
                    abort_notify.notify_one();
                    break;
                }
            }
        }
    };

    let s2c = async {
        let mut buf = vec![0u8; 8192];
        loop {
            match s_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = tokio::time::timeout(Duration::from_secs(1), c_wr.shutdown()).await;
                    break;
                }
                Ok(n) => {
                    last_activity_ms.store(activity_epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                    match tokio::time::timeout(Duration::from_secs(20), c_wr.write_all(&buf[..n])).await {
                        Ok(Ok(())) => {}
                        _ => {
                            abort_notify.notify_one();
                            break;
                        }
                    }
                }
                Err(_) => {
                    abort_notify.notify_one();
                    break;
                }
            }
        }
    };

    let idle_watcher = async {
        let check_interval = Duration::from_secs(5).min(idle_timeout.max(Duration::from_millis(500)));
        let idle_ms = idle_timeout.as_millis() as u64;
        loop {
            tokio::time::sleep(check_interval).await;
            let now_ms = activity_epoch.elapsed().as_millis() as u64;
            let last = last_activity_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) >= idle_ms {
                break;
            }
        }
    };

    let trim_watcher = async {
        while trim_rx.changed().await.is_ok() {
            let now_ms = activity_epoch.elapsed().as_millis() as u64;
            let last = last_activity_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) >= 15_000 {
                break;
            }
        }
    };

    let both = async {
        tokio::join!(c2s, s2c);
    };

    tokio::select! {
        biased;
        _ = cancel_rx.changed() => {}
        _ = abort_notify.notified() => {}
        _ = trim_watcher => {}
        _ = idle_watcher => {}
        _ = both => {}
    }
}

#[inline]
fn rfc1624_update_u16(old_cksum: u16, old_val: u16, new_val: u16) -> u16 {
    let sum = (!old_cksum as u32)
        .wrapping_add((!old_val) as u32)
        .wrapping_add(new_val as u32);
    let folded = (sum & 0xFFFF) + (sum >> 16);
    let folded = (folded & 0xFFFF) + (folded >> 16);
    !(folded as u16)
}

fn dns_question_end(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[4], pkt[5]]) == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut steps = 0usize;
    while off < pkt.len() && steps < 128 {
        steps += 1;
        let len = pkt[off] as usize;
        if len == 0 {
            let end = off + 1 + 4;
            return if end <= pkt.len() { Some(end) } else { None };
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        off = off.checked_add(1 + len)?;
    }
    None
}

fn is_valid_dns_response(query: &[u8], question_end: Option<usize>, resp: &[u8]) -> bool {
    if query.len() < 12 || resp.len() < 12 {
        return false;
    }
    if resp[0] != query[0] || resp[1] != query[1] {
        return false;
    }
    if (resp[2] & 0x80) == 0 {
        return false; // QR must be 1 (response)
    }
    if u16::from_be_bytes([resp[4], resp[5]]) == 0 {
        return false; // QDCOUNT >= 1
    }
    if let Some(qend) = question_end {
        if resp.len() < qend || qend < 17 {
            return false;
        }
        let qname_end = qend - 4;
        if !query[12..qname_end]
            .iter()
            .zip(&resp[12..qname_end])
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return false;
        }
        if resp[qname_end..qend] != query[qname_end..qend] {
            return false;
        }
    }
    true
}

async fn recv_valid_dns(
    sock: &UdpSocket,
    buf: &mut [u8],
    query: &[u8],
    qend: Option<usize>,
) -> Option<usize> {
    loop {
        match sock.recv(buf).await {
            Ok(n) if n >= 12 && is_valid_dns_response(query, qend, &buf[..n]) => return Some(n),
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

/// Clamps TCP SYN / SYN-ACK MSS option (Kind=2) to fit `mtu` (IPv4: mtu-40, IPv6: mtu-60)
/// and updates the TCP checksum incrementally via RFC 1624. Zero allocation, zero panic.
fn clamp_tcp_syn_mss(pkt: &mut [u8], mtu: u16) {
    if pkt.len() < 40 {
        return;
    }
    let version = pkt[0] >> 4;
    let (tcp_off, max_mss): (usize, u16) = match version {
        4 => {
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 {
                return;
            }
            // Only non-fragmented TCP packets (proto == 6, frag_off == 0)
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF;
            if pkt[9] != 6 || frag != 0 {
                return;
            }
            (ihl, mtu.saturating_sub(40).max(536))
        }
        6 => {
            let Some((proto6, l4_off6, is_non_first_frag6)) = crate::dnat::parse_ipv6_l4(pkt) else {
                return;
            };
            if is_non_first_frag6 || proto6 != 6 || pkt.len() < l4_off6 + 20 {
                return;
            }
            (l4_off6, mtu.saturating_sub((l4_off6 + 20) as u16).max(1220))
        }
        _ => return,
    };
    let flags = pkt[tcp_off + 13];
    if (flags & 0x02) == 0 {
        return; // Not SYN / SYN-ACK
    }
    let data_off = (((pkt[tcp_off + 12] >> 4) & 0x0F) as usize) * 4;
    if data_off <= 20 || tcp_off + data_off > pkt.len() {
        return;
    }
    let opt_end = tcp_off + data_off;
    let mut off = tcp_off + 20;
    while off < opt_end {
        let kind = pkt[off];
        if kind == 0 {
            break; // EOL
        }
        if kind == 1 {
            off += 1; // NOP
            continue;
        }
        if off + 2 > opt_end {
            break;
        }
        let olen = pkt[off + 1] as usize;
        if olen < 2 || off + olen > opt_end {
            break;
        }
        if kind == 2 && olen == 4 {
            let val_pos = off + 2;
            let cur_mss = u16::from_be_bytes([pkt[val_pos], pkt[val_pos + 1]]);
            if cur_mss > max_mss {
                let new_bytes = max_mss.to_be_bytes();
                let mut cksum = u16::from_be_bytes([pkt[tcp_off + 16], pkt[tcp_off + 17]]);
                if ((val_pos - tcp_off) & 1) == 0 {
                    cksum = rfc1624_update_u16(cksum, cur_mss, max_mss);
                    pkt[val_pos] = new_bytes[0];
                    pkt[val_pos + 1] = new_bytes[1];
                } else if val_pos + 2 < pkt.len() {
                    let prev_b = pkt[val_pos - 1];
                    let next_b = pkt[val_pos + 2];
                    let old_w1 = u16::from_be_bytes([prev_b, pkt[val_pos]]);
                    let new_w1 = u16::from_be_bytes([prev_b, new_bytes[0]]);
                    let old_w2 = u16::from_be_bytes([pkt[val_pos + 1], next_b]);
                    let new_w2 = u16::from_be_bytes([new_bytes[1], next_b]);
                    cksum = rfc1624_update_u16(cksum, old_w1, new_w1);
                    cksum = rfc1624_update_u16(cksum, old_w2, new_w2);
                    pkt[val_pos] = new_bytes[0];
                    pkt[val_pos + 1] = new_bytes[1];
                }
                let ck_bytes = cksum.to_be_bytes();
                pkt[tcp_off + 16] = ck_bytes[0];
                pkt[tcp_off + 17] = ck_bytes[1];
            }
            break;
        }
        off += olen;
    }
}

#[inline]
fn is_wg_control_packet(pkt: &[u8]) -> bool {
    matches!(pkt.first(), Some(1 | 2 | 3))
}

static ACTIVE_WG_HS_RETRIES: AtomicUsize = AtomicUsize::new(0);

/// Retries a WireGuard handshake/control packet (`type 1/2/3`) asynchronously when `try_send`
/// hits `WouldBlock` under heavy download load, avoiding a 5-second BoringTun rekey stall.
/// Strictly bounded (`<= 4` concurrent tasks, `250ms` timeout, non-blocking `spawn_local`).
fn spawn_wg_handshake_retry(sock: &Arc<UdpSocket>, pkt: &[u8], stats: Option<&Arc<AtomicStats>>) {
    if pkt.is_empty() || pkt.len() > 256 {
        return;
    }
    let acquired = ACTIVE_WG_HS_RETRIES.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        if cur < 4 {
            Some(cur + 1)
        } else {
            None
        }
    });
    if acquired.is_err() {
        return;
    }
    struct RetryGuard;
    impl Drop for RetryGuard {
        fn drop(&mut self) {
            ACTIVE_WG_HS_RETRIES.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let guard = RetryGuard;
    let sock_c = Arc::clone(sock);
    let stats_c = stats.map(Arc::clone);
    let buf = pkt.to_vec();
    tokio::task::spawn_local(async move {
        let _guard = guard;
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(250), sock_c.send(&buf)).await {
            if let Some(st) = stats_c {
                st.tx_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
}

#[inline]
fn send_warp_raw_pkt_tunn(
    t: &mut Tunn,
    warp_udp: &Option<Arc<UdpSocket>>,
    cfg: &V4EngineConfig,
    wg_enc_buf: &mut [u8],
    stats: &Arc<AtomicStats>,
    pkt: &[u8],
) {
    if let Some(ref sock) = warp_udp {
        if let TunnResult::WriteToNetwork(enc) = t.encapsulate(pkt, wg_enc_buf) {
            stamp_reserved(enc, cfg.reserved);
            if cfg.is_awg && enc.first() == Some(&1) {
                send_awg_handshake_preamble_try(sock, true, &cfg.awg_i1_preset);
            }
            match sock.try_send(enc) {
                Ok(_) => {
                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                    stats.tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                    stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                    stats.proxy_tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                }
                Err(ref e) if e.kind() != std::io::ErrorKind::WouldBlock => {
                    stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    if is_wg_control_packet(enc) {
                        spawn_wg_handshake_retry(sock, enc, Some(stats));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_resolved_proxy_dns(
    sport: u16,
    resp_dns: &[u8],
    pending_proxy_dns: &mut HashMap<u16, PendingProxyDns>,
    dnat_v4: &mut HashMap<u32, Ipv4Addr>,
    dnat_order: &mut VecDeque<(u32, Ipv4Addr)>,
    dnat_port_v4: &mut LruTable<(u32, u16, u16), Ipv4Addr>,
    fake_to_real_v4: &mut HashMap<u32, Ipv4Addr>,
    fake_real_shared: &Arc<Mutex<HashMap<u32, Ipv4Addr>>>,
    pending_fake_pkts: &mut HashMap<u32, VecDeque<Vec<u8>>>,
    pending_fake_pkt_total: &mut usize,
    t: &mut Tunn,
    warp_udp: &Option<Arc<UdpSocket>>,
    cfg: &V4EngineConfig,
    wg_enc_buf: &mut [u8],
    stats: &Arc<AtomicStats>,
) -> bool {
    let valid = pending_proxy_dns.get(&sport).map_or(false, |pe| {
        is_valid_dns_response(&pe.dns_payload, dns_question_end(&pe.dns_payload), resp_dns)
    });
    if !valid {
        return false;
    }
    let Some(pending_entry) = pending_proxy_dns.remove(&sport) else {
        return false;
    };
    let fip = pending_entry.fake_ip;
    let addrs = if resp_dns.len() >= 12 && (resp_dns[2] & 0x02) == 0 && (resp_dns[3] & 0x0F) == 0 {
        extract_a_records(resp_dns)
    } else {
        Vec::new()
    };
    if let Some(&real_ip) = addrs.iter().find(|ip| !ip.is_unspecified()) {
        let fkey = u32::from(fip);
        let real_u32 = u32::from(real_ip);
        if dnat_v4.insert(real_u32, fip) != Some(fip) {
            dnat_order.push_back((real_u32, fip));
        }
        fake_to_real_v4.insert(fkey, real_ip);
        if let Ok(mut g) = fake_real_shared.lock() {
            g.insert(fkey, real_ip);
        }
        while dnat_order.len() > MAX_DNAT_ENTRIES {
            if let Some((old_real, old_fake)) = dnat_order.pop_front() {
                if dnat_v4.get(&old_real) == Some(&old_fake) {
                    dnat_v4.remove(&old_real);
                    let old_fake_u32 = u32::from(old_fake);
                    fake_to_real_v4.remove(&old_fake_u32);
                    if let Ok(mut g) = fake_real_shared.lock() {
                        g.remove(&old_fake_u32);
                    }
                }
            }
        }
        if let Some(mut queued) = pending_fake_pkts.remove(&fkey) {
            *pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(queued.len());
            while let Some(mut qpkt) = queued.pop_front() {
                if let Some((q_sport, q_dport)) = extract_v4_ports(&qpkt) {
                    dnat_port_v4.insert((real_u32, q_dport, q_sport), fip);
                }
                rewrite_ipv4_addr(&mut qpkt, None, Some(real_ip));
                clamp_tcp_syn_mss(&mut qpkt, cfg.mtu);
                send_warp_raw_pkt_tunn(t, warp_udp, cfg, wg_enc_buf, stats, &qpkt);
            }
        }
    } else if let Some(queued) = pending_fake_pkts.remove(&u32::from(fip)) {
        *pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(queued.len());
    }
    true
}

fn rules_file_fingerprint(idx_path: Option<&str>) -> Option<(u64, u64, u64, u128)> {
    let p = idx_path?;
    let meta = std::fs::metadata(p).ok()?;
    Some(RuleEngine::fingerprint_from_metadata(&meta))
}

async fn run_engine_loop(
    mut cfg: V4EngineConfig,
    mut ingest_rx: mpsc::Receiver<Vec<u8>>,
    ingest_queued_bytes: Arc<AtomicUsize>,
    mut cmd_rx: mpsc::Receiver<EngineCmd>,
    trim_requested: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    tx: Arc<TxSender>,
    stats: Arc<AtomicStats>,
    logs: Arc<Mutex<VecDeque<RoutingLogEntry>>>,
    error_logs: Arc<Mutex<VecDeque<ErrorLogEntry>>>,
    direct_ips: Arc<Mutex<LruTable<u32, ()>>>,
    outbound_pool: Arc<Mutex<OutboundPool>>,
    udp_telemetry: Arc<Mutex<HashMap<u16, Arc<OutboundUdpTelemetry>>>>,
    mtu_atomic: Arc<AtomicU16>,
    alive: Arc<AtomicBool>,
    start_instant: Instant,
) {
    let error_throttle: Arc<Mutex<LruTable<&'static str, u64>>> = Arc::new(Mutex::new(LruTable::new(32)));
    raise_nofile_limit(2048);
    let mut allowed_dns_v4: Vec<Ipv4Addr> = cfg
        .allowed_dns_ipv4s
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .collect();
    let mut direct_dns_ips: Vec<IpAddr> = cfg
        .direct_dns_servers
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();
    let mut allowed_dns_v6: Vec<Ipv6Addr> = cfg
        .allowed_dns_ipv6s
        .iter()
        .filter_map(|s| s.parse::<Ipv6Addr>().ok())
        .collect();
    for s in &cfg.allowed_dns_ipv4s {
        if let Ok(v6) = s.parse::<Ipv6Addr>() {
            if !allowed_dns_v6.contains(&v6) {
                allowed_dns_v6.push(v6);
            }
        }
    }
    let (tcp_gen_tx, _) = watch::channel(0u64);
    let (dns_net_gen_tx, _) = watch::channel(0u64);
    let (tcp_trim_tx, _) = watch::channel(0u64);
    let mut uot_mgr = UotManager::new(Arc::clone(&udp_telemetry));
    let mut quic_policy = AnyTlsQuicPolicy::from_str_policy(&cfg.anytls_quic_policy);
    let if_idx_atomic = Arc::new(AtomicU64::new(cfg.if_index as u64));
    let mut if_index = cfg.if_index;
    ACTIVE_PHYSICAL_IF_INDEX.store(cfg.if_index, Ordering::Relaxed);
    invalidate_nat64_cache();
    let mut is_sleeping = false;
    let sleeping_flag = Arc::new(AtomicBool::new(false));
    let mut udp_send_err_streak: u32 = 0;
    let mut last_auto_rebind = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(Instant::now);
    let mut post_rebind_verify_deadline: Option<Instant> = None;
    let mut post_rebind_rx_baseline: u64 = 0;
    let mut post_rebind_retry_count: u32 = 0;
    let mut last_expired_handshake = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(Instant::now);
    let active_direct_conns = Arc::new(AtomicU64::new(0));
    let mut warp_local_v4: Ipv4Addr = cfg.warp_ipv4.parse().unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
    let mut doh_client = WarpDohClient::new(&cfg.proxy_doh_url, &allowed_dns_v4, warp_local_v4, cfg.mtu);

    if !alive.load(Ordering::Acquire) {
        return;
    }
    let initial_final = RuleAction::from_u8(cfg.final_action).unwrap_or(RuleAction::Proxy);
    let mut initial_loaded_fp = None;
    let mut initial_rules_ok = true;
    let mut rules = Arc::new(if cfg.is_global_mode {
        RuleEngine::global(RuleAction::Proxy)
    } else if let Some(ref p) = cfg.idx_path {
        match RuleEngine::from_idx_file_with_fingerprint(p, false) {
            Ok((engine, fp)) => {
                initial_loaded_fp = Some(fp);
                engine
            }
            Err(e) => {
                initial_rules_ok = false;
                push_error_log(&error_logs, &error_throttle, start_instant, "rules_reload", format!("init {p}: {e}"));
                RuleEngine::global(initial_final)
            }
        }
    } else {
        RuleEngine::global(initial_final)
    });
    let mut loaded_rules_key = if initial_rules_ok {
        Some((cfg.is_global_mode, cfg.final_action, cfg.idx_path.clone(), initial_loaded_fp))
    } else {
        None
    };
    let rules_snapshot = Arc::new(RwLock::new(Arc::clone(&rules)));
    let is_global_atomic = Arc::new(AtomicBool::new(cfg.is_global_mode));
    let (rebind_tx, mut rebind_rx) = mpsc::channel::<UdpRebindOutcome>(8);
    let mut rebind_seq: u64 = 0;
    let mut rebind_in_flight: bool = false;

    let mut fake_pool = FakeIpPool::new();
    let mut dnat_v4: HashMap<u32, Ipv4Addr> = HashMap::with_capacity(256);
    let mut dnat_port_v4: LruTable<(u32, u16, u16), Ipv4Addr> = LruTable::new(MAX_DNAT_ENTRIES * 2);
    let mut dnat_order: VecDeque<(u32, Ipv4Addr)> = VecDeque::with_capacity(256);
    let mut fake_to_real_v4: HashMap<u32, Ipv4Addr> = HashMap::with_capacity(256);
    let mut pending_proxy_dns: HashMap<u16, PendingProxyDns> = HashMap::with_capacity(64);
    let mut pending_fake_pkts: HashMap<u32, VecDeque<Vec<u8>>> = HashMap::with_capacity(64);
    let direct_dns_cache: Arc<Mutex<LruTable<(String, u16), (Vec<u8>, Instant, u32)>>> =
        Arc::new(Mutex::new(LruTable::new(MAX_DIRECT_DNS_CACHE)));
    let direct_ips_v6: Arc<Mutex<LruTable<[u8; 16], ()>>> =
        Arc::new(Mutex::new(LruTable::new(MAX_DIRECT_IPS)));
    let direct_dns_inflight_map: DirectDnsInflightMap = Arc::new(Mutex::new(HashMap::with_capacity(MAX_CONCURRENT_DIRECT_DNS)));
    let direct_dns_port53_breaker: Arc<Mutex<DirectDnsPort53Breaker>> = Arc::new(Mutex::new(DirectDnsPort53Breaker::new(if_index)));
    let mut pending_fake_pkt_total: usize = 0;
    let mut next_dns_sport: u16 = 0;

    let mut is_primary_anytls =
        cfg.primary_slot_kind.eq_ignore_ascii_case("anytls") && cfg.primary_anytls.is_some();
    if is_primary_anytls {
        if let Ok(pool) = outbound_pool.lock() {
            pool.prewarm_primary_anytls(2);
        }
    }
    let mut tunn = if is_primary_anytls {
        None
    } else {
        build_tunn(&cfg)
    };
    let endpoint_addr: Option<SocketAddr> = if is_primary_anytls {
        None
    } else {
        parse_endpoint_socket_addr(&cfg.endpoint_host, cfg.endpoint_port)
    };
    if !alive.load(Ordering::Acquire) {
        return;
    }
    let mut warp_udp: Option<Arc<UdpSocket>> = match endpoint_addr {
        Some(addr) => {
            let init_res = tokio::select! {
                biased;
                _ = shutdown_notify.notified() => {
                    if !alive.load(Ordering::Acquire) {
                        return;
                    }
                    Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "shutdown"))
                }
                res = connect_and_handshake_tunnel_udp(addr, if_index, cfg.is_global_mode, &cfg, &mut tunn) => res,
            };
            match init_res {
                Ok((u, sent_hs, early_rx)) => {
                    if sent_hs {
                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                    }
                    if early_rx {
                        // Handshake response only (control plane); do not increment proxy_rx_packets
                        // until actual decrypted tunnel data arrives.
                        stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.last_rx_uptime_ms.store(start_instant.elapsed().as_millis() as u64, Ordering::Relaxed);
                    } else if !is_primary_anytls {
                        post_rebind_rx_baseline = stats.rx_packets.load(Ordering::Relaxed);
                        post_rebind_verify_deadline = Some(Instant::now() + Duration::from_millis(1200));
                    }
                    Some(Arc::new(u))
                }
                Err(_) => None,
            }
        }
        None => None,
    };

    if !alive.load(Ordering::Acquire) {
        return;
    }
    let lwip_parts = lwip::NetStack::new().ok();
    let (lwip_tx, mut lwip_stream_opt, mut lwip_listener_opt) = match lwip_parts {
        Some((stack, tcp_listener, _udp)) => {
            let (mut sink, stream) = stack.split();
            let (tx_ch, mut rx_ch) = mpsc::channel::<Vec<u8>>(1024);
            let mtu_in = Arc::clone(&mtu_atomic);
            tokio::task::spawn_local(async move {
                while let Some(mut pkt) = rx_ch.recv().await {
                    clamp_tcp_syn_mss(&mut pkt, mtu_in.load(Ordering::Relaxed));
                    if sink.send(pkt).await.is_err() {
                        break;
                    }
                }
            });
            (Some(tx_ch), Some(stream), Some(tcp_listener))
        }
        None => (None, None, None),
    };

    if let Some(mut lwip_stream) = lwip_stream_opt.take() {
        let tx_clone = Arc::clone(&tx);
        let mtu_out = Arc::clone(&mtu_atomic);
        tokio::task::spawn_local(async move {
            while let Some(res) = lwip_stream.next().await {
                if let Ok(mut pkt) = res {
                    clamp_tcp_syn_mss(&mut pkt, mtu_out.load(Ordering::Relaxed));
                    tx_clone.send_to_tun(&pkt);
                }
            }
        });
    }

    let fake_real_shared = Arc::new(Mutex::new(HashMap::<u32, Ipv4Addr>::new()));
    let fake_domain_shared = Arc::new(Mutex::new(LruTable::<u32, String>::new(MAX_DNAT_ENTRIES)));
    let fake_domain_v6_shared = Arc::new(Mutex::new(LruTable::<[u8; 16], String>::new(MAX_DNAT_ENTRIES)));
    let initial_socks5 = Socks5Config::from_cfg(&cfg);
    let mut has_socks5_cfg = initial_socks5.is_some();
    let socks5_shared = Arc::new(Mutex::new(initial_socks5));
    let socks5_flow_set = Arc::new(Mutex::new(LruTable::<(u16, SocketAddr), ()>::new(MAX_DIRECT_TCP_CONNS * 2)));
    let anytls_flow_map = Arc::new(Mutex::new(LruTable::<(u16, SocketAddr), u16>::new(MAX_DIRECT_TCP_CONNS * 2)));
    let direct_flow_set = Arc::new(Mutex::new(LruTable::<(u16, SocketAddr), ()>::new(MAX_DIRECT_TCP_CONNS * 2)));
    let active_lwip_flows = Arc::new(Mutex::new(std::collections::HashMap::<(u16, SocketAddr), usize>::new()));
    if let Some(mut listener) = lwip_listener_opt.take() {
        let conns_counter = Arc::clone(&active_direct_conns);
        let if_idx_tcp = Arc::clone(&if_idx_atomic);
        let fake_real_map = Arc::clone(&fake_real_shared);
        let fake_domain_map = Arc::clone(&fake_domain_shared);
        let fake_domain_v6_map = Arc::clone(&fake_domain_v6_shared);
        let socks5_cfg_ref = Arc::clone(&socks5_shared);
        let socks5_flows_ref = Arc::clone(&socks5_flow_set);
        let anytls_flows_ref = Arc::clone(&anytls_flow_map);
        let direct_flows_ref = Arc::clone(&direct_flow_set);
        let active_lwip_flows_ref = Arc::clone(&active_lwip_flows);
        let outbound_pool_ref = Arc::clone(&outbound_pool);
        let rules_snap_ref = Arc::clone(&rules_snapshot);
        let direct_ips_ref = Arc::clone(&direct_ips);
        let direct_ips_v6_ref = Arc::clone(&direct_ips_v6);
        let is_global_ref = Arc::clone(&is_global_atomic);
        let tcp_stats = Arc::clone(&stats);
        let tcp_err_logs = Arc::clone(&error_logs);
        let tcp_err_throttle = Arc::clone(&error_throttle);
        let tcp_gen_sub = tcp_gen_tx.clone();
        let tcp_trim_sub = tcp_trim_tx.clone();
        let sleeping_tcp = Arc::clone(&sleeping_flag);
        tokio::task::spawn_local(async move {
            while let Some((mut client_stream, local_addr, remote_addr)) = listener.next().await {
                if sleeping_tcp.load(Ordering::Acquire) {
                    drop(client_stream);
                    continue;
                }
                if conns_counter.load(Ordering::Relaxed) >= MAX_DIRECT_TCP_CONNS as u64 {
                    tcp_stats.tcp_pool_drops.fetch_add(1, Ordering::Relaxed);
                    drop(client_stream);
                    continue;
                }
                let anytls_slot_opt = anytls_flows_ref
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&(local_addr.port(), remote_addr)));
                let use_socks5_hint = anytls_slot_opt.is_none()
                    && socks5_flows_ref
                        .lock()
                        .map(|mut s| s.remove(&(local_addr.port(), remote_addr)).is_some())
                        .unwrap_or(false);
                let is_explicit_direct_hint = anytls_slot_opt.is_none()
                    && !use_socks5_hint
                    && direct_flows_ref
                        .lock()
                        .map(|mut d| d.remove(&(local_addr.port(), remote_addr)).is_some())
                        .unwrap_or(false);

                // Resolve FakeIP BEFORE acquiring any half-open circuit breaker probe slot
                // so stale/unresolved FakeIP flows never consume or leak a probe token.
                let mut target = remote_addr;
                let mut fake_domain: Option<(String, u16)> = None;
                let mut is_unresolved_fake = false;
                if let SocketAddr::V4(v4) = target {
                    if FakeIpPool::is_fake_v4(*v4.ip()) {
                        let key = u32::from(*v4.ip());
                        if let Ok(mut dg) = fake_domain_map.lock() {
                            if let Some(dom) = dg.get(&key) {
                                fake_domain = Some((dom.clone(), v4.port()));
                            }
                        }
                        if let Ok(g) = fake_real_map.lock() {
                            if let Some(&real_ip) = g.get(&key) {
                                target = SocketAddr::V4(std::net::SocketAddrV4::new(real_ip, v4.port()));
                            }
                        }
                        if fake_domain.is_none() && matches!(target, SocketAddr::V4(t4) if FakeIpPool::is_fake_v4(*t4.ip())) {
                            is_unresolved_fake = true;
                        }
                    }
                } else if let SocketAddr::V6(v6) = target {
                    if FakeIpPool::is_fake_v6(*v6.ip()) {
                        if let Ok(mut dg6) = fake_domain_v6_map.lock() {
                            if let Some(dom) = dg6.get(&v6.ip().octets()) {
                                fake_domain = Some((dom.clone(), v6.port()));
                            }
                        }
                        if fake_domain.is_none() {
                            is_unresolved_fake = true;
                        }
                    }
                }
                if is_unresolved_fake {
                    // Stale FakeIP SYN/retransmit from a previous tunnel session; drop quietly without anomaly noise.
                    drop(client_stream);
                    continue;
                }

                let anytls_pool_opt: Option<(Arc<AnyTlsSessionPool>, Arc<crate::outbound::CandidateCircuitBreaker>, Option<u64>)> = anytls_slot_opt.and_then(|slot_id| {
                    outbound_pool_ref.lock().ok().and_then(|pool| {
                        pool.acquire(slot_id).and_then(|(s, tok)| match &s.backend {
                            OutboundBackend::AnyTls { pool } => Some((Arc::clone(pool), Arc::clone(&s.breaker), tok)),
                            _ => {
                                s.breaker.release_probe(tok);
                                None
                            }
                        })
                    })
                });
                let socks5_opt = if anytls_pool_opt.is_none() && use_socks5_hint {
                    socks5_cfg_ref.lock().ok().and_then(|g| g.clone())
                } else {
                    None
                };
                let is_explicit_direct = anytls_pool_opt.is_none() && socks5_opt.is_none() && is_explicit_direct_hint;

                // Fallback-resolve against rules_snapshot + fake_domain_map before dropping
                // so LRU eviction or TrimMemory never causes spurious tcp_drop=1 stalls.
                let (anytls_pool_opt, socks5_opt, is_explicit_direct) =
                    if anytls_pool_opt.is_none() && socks5_opt.is_none() && !is_explicit_direct {
                        let mut fb_anytls: Option<(Arc<AnyTlsSessionPool>, Arc<crate::outbound::CandidateCircuitBreaker>, Option<u64>)> = None;
                        let mut fb_socks5: Option<Socks5Config> = None;
                        let mut fb_direct = false;
                        let snap_guard = rules_snap_ref.read().ok().map(|g| Arc::clone(&*g));
                        let (fb_act, fb_out, fb_pol) = if is_global_ref.load(Ordering::Relaxed) {
                            (RuleAction::Proxy, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                        } else if let Some(ref re) = snap_guard {
                            if let Some((ref dom, _)) = fake_domain {
                                let d = re.match_domain_decision(dom);
                                let safe_act = if d.action == RuleAction::Direct { RuleAction::Proxy } else { d.action };
                                (safe_act, d.outbound_id, d.fallback)
                            } else {
                                let d = re.match_ip_decision(remote_addr.ip());
                                if d.match_kind == "final" {
                                    match remote_addr.ip() {
                                        IpAddr::V4(v4) if direct_ips_ref.lock().map(|g| g.contains_key(&u32::from(v4))).unwrap_or(false) => {
                                            (RuleAction::Direct, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                                        }
                                        IpAddr::V6(v6) if direct_ips_v6_ref.lock().map(|g| g.contains_key(&v6.octets())).unwrap_or(false) => {
                                            (RuleAction::Direct, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                                        }
                                        _ => (d.action, d.outbound_id, d.fallback),
                                    }
                                } else {
                                    (d.action, d.outbound_id, d.fallback)
                                }
                            }
                        } else {
                            (RuleAction::Reject, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                        };
                        match fb_act {
                            RuleAction::Direct => {
                                fb_direct = true;
                            }
                            RuleAction::Proxy => {
                                let mut is_warp_slot = false;
                                if let Ok(pool) = outbound_pool_ref.lock() {
                                    if let Ok(slot_id) = pool.resolve_outbound(fb_out, fb_pol) {
                                        if let Some((slot, tok)) = pool.acquire(slot_id) {
                                            if let OutboundBackend::AnyTls { pool: ref ap } = slot.backend {
                                                fb_anytls = Some((Arc::clone(ap), Arc::clone(&slot.breaker), tok));
                                            } else {
                                                is_warp_slot = true;
                                                slot.breaker.release_probe(tok);
                                            }
                                        } else if let Some(slot) = pool.get(slot_id) {
                                            is_warp_slot = matches!(slot.backend, OutboundBackend::Warp { .. });
                                        }
                                    }
                                }
                                if is_warp_slot && fb_anytls.is_none() {
                                    fb_socks5 = socks5_cfg_ref.lock().ok().and_then(|g| g.clone());
                                }
                            }
                            RuleAction::Reject => {}
                        }
                        (fb_anytls, fb_socks5, fb_direct)
                    } else {
                        (anytls_pool_opt, socks5_opt, is_explicit_direct)
                    };

                if anytls_pool_opt.is_none() && socks5_opt.is_none() && !is_explicit_direct {
                    tcp_stats.tcp_pool_drops.fetch_add(1, Ordering::Relaxed);
                    drop(client_stream);
                    continue;
                }
                let cur_if = if_idx_tcp.load(Ordering::Relaxed) as u32;
                let is_global_c = Arc::clone(&is_global_ref);
                let counter = Arc::clone(&conns_counter);
                let conn_stats = Arc::clone(&tcp_stats);
                let conn_err_logs = Arc::clone(&tcp_err_logs);
                let conn_err_throttle = Arc::clone(&tcp_err_throttle);
                let conn_sleeping = Arc::clone(&sleeping_tcp);
                let is_s5 = socks5_opt.is_some();
                let mut conn_cancel_rx = tcp_gen_sub.subscribe();
                let active_flow_key = (local_addr.port(), remote_addr);
                if let Ok(mut active) = active_lwip_flows_ref.lock() {
                    *active.entry(active_flow_key).or_insert(0) += 1;
                }
                let active_flows_drop = Arc::clone(&active_lwip_flows_ref);
                counter.fetch_add(1, Ordering::Relaxed);
                struct ActiveLwipConnGuard {
                    counter: Arc<AtomicU64>,
                    flows: Arc<Mutex<std::collections::HashMap<(u16, SocketAddr), usize>>>,
                    key: (u16, SocketAddr),
                }
                impl Drop for ActiveLwipConnGuard {
                    fn drop(&mut self) {
                        if let Ok(mut active) = self.flows.lock() {
                            if let Some(cnt) = active.get_mut(&self.key) {
                                if *cnt <= 1 {
                                    active.remove(&self.key);
                                } else {
                                    *cnt -= 1;
                                }
                            }
                        }
                        self.counter.fetch_sub(1, Ordering::Relaxed);
                    }
                }
                let conn_guard = ActiveLwipConnGuard {
                    counter,
                    flows: active_flows_drop,
                    key: active_flow_key,
                };
                let conn_trim_rx = tcp_trim_sub.subscribe();
                tokio::task::spawn_local(async move {
                    let _conn_guard = conn_guard;
                    if let Some((anytls_pool, anytls_breaker, probe_token)) = anytls_pool_opt {
                        let mut initial_payload: Vec<u8> = Vec::new();
                        let anytls_target = if let Some((dom, port)) = fake_domain {
                            TargetAddr::Domain(dom, port)
                        } else if matches!(target.port(), 80 | 443 | 8443) {
                            // Sniff TLS ClientHello SNI (including multi-segment PQ ClientHello) / HTTP Host
                            // on raw-IP connections (e.g. Global mode without FakeIP) so the AnyTLS server
                            // resolves the domain remotely and bypasses pre-cached poisoned or unreachable IPs.
                            const SNIFF_MAX_BYTES: usize = 4096;
                            let sniff_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
                            let mut sniffed_dom: Option<String> = None;
                            let mut tmp = [0u8; 2048];
                            let mut aborted_early = false;
                            loop {
                                if initial_payload.len() >= SNIFF_MAX_BYTES {
                                    break;
                                }
                                let rem = SNIFF_MAX_BYTES - initial_payload.len();
                                let read_cap = rem.min(tmp.len());
                                let read_res = tokio::select! {
                                    biased;
                                    _ = conn_cancel_rx.changed() => {
                                        aborted_early = true;
                                        break;
                                    }
                                    r = tokio::time::timeout_at(sniff_deadline, client_stream.read(&mut tmp[..read_cap])) => r,
                                };
                                match read_res {
                                    Ok(Ok(0)) | Ok(Err(_)) => {
                                        if initial_payload.is_empty() {
                                            aborted_early = true;
                                        }
                                        break;
                                    }
                                    Ok(Ok(n)) => {
                                        initial_payload.extend_from_slice(&tmp[..n]);
                                        if let Some(dom) = crate::sni::sniff_valid_domain_host(&initial_payload) {
                                            sniffed_dom = Some(dom);
                                            break;
                                        }
                                        // Only wait for a second TCP segment if this is an incomplete TLS ClientHello record.
                                        match crate::sni::tls_client_hello_expected_len(&initial_payload) {
                                            Some(expected) if initial_payload.len() < expected => continue,
                                            _ => break,
                                        }
                                    }
                                    Err(_) => break, // 250ms timeout -> fall back to raw IP with any buffered bytes
                                }
                            }
                            if aborted_early {
                                anytls_breaker.release_probe(probe_token);
                                return;
                            }
                            if let Some(dom) = sniffed_dom {
                                TargetAddr::Domain(dom, target.port())
                            } else {
                                match target {
                                    SocketAddr::V4(v4) => TargetAddr::V4(*v4.ip(), v4.port()),
                                    SocketAddr::V6(v6) => TargetAddr::V6(*v6.ip(), v6.port()),
                                }
                            }
                        } else {
                            match target {
                                SocketAddr::V4(v4) => TargetAddr::V4(*v4.ip(), v4.port()),
                                SocketAddr::V6(v6) => TargetAddr::V6(*v6.ip(), v6.port()),
                            }
                        };
                        let acq_res = tokio::select! {
                            biased;
                            _ = conn_cancel_rx.changed() => None,
                            r = anytls_pool.acquire_session() => Some(r),
                        };
                        match acq_res {
                            None => {
                                anytls_breaker.release_probe(probe_token);
                            }
                            Some(Ok(handle)) => {
                                anytls_breaker.record_success();
                                tokio::select! {
                                    biased;
                                    _ = conn_cancel_rx.changed() => {}
                                    res = handle.relay_bidirectional_with_prefix(client_stream, &anytls_target, &initial_payload, Some(&conn_stats.tx_bytes), Some(&conn_stats.tx_packets)) => {
                                        if let Err(e) = res {
                                            if !conn_sleeping.load(Ordering::Acquire) {
                                                conn_stats.socks5_errors.fetch_add(1, Ordering::Relaxed);
                                                push_error_log(&conn_err_logs, &conn_err_throttle, start_instant, "anytls", format!("{} ({}) -> {}", anytls_target, target, e));
                                            }
                                        }
                                    }
                                }
                            }
                            Some(Err(e)) => {
                                let is_sleep_or_handoff = conn_sleeping.load(Ordering::Acquire) || e.contains("network handoff");
                                if is_sleep_or_handoff {
                                    anytls_breaker.release_probe(probe_token);
                                } else {
                                    anytls_breaker.record_failure_with_token(probe_token);
                                    conn_stats.socks5_errors.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&conn_err_logs, &conn_err_throttle, start_instant, "anytls", format!("{} ({}) -> {}", anytls_target, target, e));
                                }
                            }
                        }
                    } else {
                        let dial_fut = async {
                            if let Some(proxy_cfg) = socks5_opt {
                                let s5_target = if let Some((ref dom, port)) = fake_domain {
                                    Socks5Target::Domain(dom.clone(), port)
                                } else {
                                    Socks5Target::Addr(target)
                                };
                                connect_via_socks5(&proxy_cfg, s5_target, cur_if, is_global_c.load(Ordering::Relaxed)).await
                            } else {
                                connect_direct_tcp(target, cur_if, is_global_c.load(Ordering::Relaxed)).await
                            }
                        };
                        let conn_res = tokio::select! {
                            biased;
                            _ = conn_cancel_rx.changed() => {
                                Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "tcp dial cancelled"))
                            }
                            r = dial_fut => r,
                        };
                        match conn_res {
                            Ok(mut server_stream) => {
                                let ka = TcpKeepalive::new()
                                    .with_time(Duration::from_secs(60))
                                    .with_interval(Duration::from_secs(15));
                                let _ = SockRef::from(&server_stream).set_tcp_keepalive(&ka);
                                copy_bidirectional_with_idle_and_cancel(
                                    &mut client_stream,
                                    &mut server_stream,
                                    DIRECT_TCP_IDLE_TIMEOUT,
                                    conn_cancel_rx,
                                    conn_trim_rx,
                                )
                                .await;
                            }
                            Err(ref e) if is_s5 && e.kind() != std::io::ErrorKind::Interrupted && !conn_sleeping.load(Ordering::Acquire) => {
                                conn_stats.socks5_errors.fetch_add(1, Ordering::Relaxed);
                                let detail = if let Some((ref dom, port)) = fake_domain {
                                    format!("{}:{} ({}) -> {}", dom, port, target, e)
                                } else {
                                    format!("{} -> {}", target, e)
                                };
                                push_error_log(&conn_err_logs, &conn_err_throttle, start_instant, "socks5", detail);
                            }
                            Err(_) => {}
                        }
                    }
                });
            }
        });
    }

    let mut udp_nat: HashMap<(IpAddr, u16, IpAddr, u16), UdpNatEntry> = HashMap::new();
    let mut wg_rx_buf = vec![0u8; 4096];
    let mut wg_dec_buf = vec![0u8; 4096];
    let mut wg_enc_buf = vec![0u8; 4096];
    let mut wg_tick = tokio::time::interval(Duration::from_millis(250));
    wg_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut dns_retry_tick = tokio::time::interval(Duration::from_millis(350));
    dns_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut doh_poll_tick = tokio::time::interval(Duration::from_millis(25));
    doh_poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut nat_gc_tick = tokio::time::interval(Duration::from_secs(15));
    nat_gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut udp_recv_err_streak: u32 = 0;
    let mut prefer_tx_next = false;
    let mut pending_tx_pkt: Option<Vec<u8>> = None;

    while alive.load(Ordering::Acquire) {
        if trim_requested.swap(false, Ordering::AcqRel) {
            uot_mgr.evict_expired();
            { let next_trim = tcp_trim_tx.borrow().wrapping_add(1); let _ = tcp_trim_tx.send(next_trim); }
            while let Ok(p) = ingest_rx.try_recv() {
                let plen = p.len();
                let _ = ingest_queued_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(plen)));
            }
            pending_tx_pkt = None;
            prefer_tx_next = false;
            if let Ok(pool) = outbound_pool.lock() {
                pool.trim_idle_anytls(Duration::from_secs(0));
            }
            let (evicted_v4, evicted_v6) = fake_pool.trim_to(MAX_DNAT_ENTRIES / 4);
            if !evicted_v4.is_empty() {
                let mut dg_opt = fake_domain_shared.lock().ok();
                let mut dg6_opt = fake_domain_v6_shared.lock().ok();
                let mut fr_opt = fake_real_shared.lock().ok();
                for ev in &evicted_v4 {
                    let ev_key = u32::from(*ev);
                    if let Some(ref mut dg) = dg_opt {
                        dg.remove(&ev_key);
                    }
                    if let Some(ref mut dg6) = dg6_opt {
                        let mut ev_oct = [0u8; 16];
                        ev_oct[0] = 0xfd;
                        ev_oct[1] = 0x00;
                        ev_oct[2] = 0x01;
                        ev_oct[3] = 0x98;
                        ev_oct[4] = 0x00;
                        ev_oct[5] = 0x18;
                        ev_oct[12..16].copy_from_slice(&ev_key.to_be_bytes());
                        dg6.remove(&ev_oct);
                    }
                    if let Some(ref mut fr) = fr_opt {
                        fr.remove(&ev_key);
                    }
                    if let Some(old_real) = fake_to_real_v4.remove(&ev_key) {
                        let old_real_key = u32::from(old_real);
                        if dnat_v4.get(&old_real_key) == Some(ev) {
                            dnat_v4.remove(&old_real_key);
                        }
                    }
                    if let Some(queued) = pending_fake_pkts.remove(&ev_key) {
                        pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(queued.len());
                    }
                    pending_proxy_dns.retain(|_, p| p.fake_ip != *ev);
                }
            }
            if !evicted_v6.is_empty() {
                if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                    for ev6 in &evicted_v6 {
                        dg6.remove(&ev6.octets());
                    }
                }
            }
            dnat_port_v4.trim_to(MAX_DNAT_ENTRIES / 2);
            let trim_now = Instant::now();
            pending_proxy_dns.retain(|_, v| trim_now.duration_since(v.sent_at) < Duration::from_secs(3));
            doh_client.retain_queries(|k| pending_proxy_dns.contains_key(&k));
            pending_fake_pkts.retain(|fkey, q| {
                let keep = pending_proxy_dns.values().any(|p| u32::from(p.fake_ip) == *fkey);
                if !keep {
                    pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(q.len());
                }
                keep
            });
            if udp_nat.len() > MAX_UDP_NAT_SESSIONS / 4 {
                let now_ms = start_instant.elapsed().as_millis() as u64;
                udp_nat.retain(|_, v| {
                    !v.abort_handle.is_finished()
                        && now_ms.saturating_sub(v.last_used_ms.load(Ordering::Relaxed)) < 30_000
                });
            }
            if let Ok(mut g) = socks5_flow_set.lock() {
                g.trim_to(MAX_DIRECT_TCP_CONNS / 2);
            }
            if let Ok(mut g) = anytls_flow_map.lock() {
                g.trim_to(MAX_DIRECT_TCP_CONNS / 2);
            }
            if let Ok(mut g) = direct_flow_set.lock() {
                g.trim_to(MAX_DIRECT_TCP_CONNS / 2);
            }
            if let Ok(mut g) = direct_dns_cache.lock() {
                g.trim_to(MAX_DIRECT_DNS_CACHE / 4);
            }
            if let Ok(mut g) = direct_ips.lock() {
                g.trim_to(256);
            }
            if let Ok(mut g) = direct_ips_v6.lock() {
                g.trim_to(256);
            }
            let dnat_target = MAX_DNAT_ENTRIES / 4;
            while dnat_order.len() > dnat_target {
                if let Some((old_real, old_fake)) = dnat_order.pop_front() {
                    if dnat_v4.get(&old_real) == Some(&old_fake) {
                        dnat_v4.remove(&old_real);
                        let fake_u32 = u32::from(old_fake);
                        fake_to_real_v4.remove(&fake_u32);
                    }
                }
            }
            if fake_to_real_v4.len() > MAX_DNAT_ENTRIES / 2 {
                fake_to_real_v4.retain(|_, real_ip| dnat_v4.contains_key(&u32::from(*real_ip)));
            }
            if let Ok(mut g) = fake_real_shared.lock() {
                g.retain(|k, _| fake_to_real_v4.contains_key(k));
                g.shrink_to(MAX_DNAT_ENTRIES / 2);
            }
            udp_nat.shrink_to(32);
            dnat_v4.shrink_to(MAX_DNAT_ENTRIES / 2);
            dnat_order.shrink_to(MAX_DNAT_ENTRIES / 2);
            fake_to_real_v4.shrink_to(MAX_DNAT_ENTRIES / 2);
            pending_fake_pkts.shrink_to(32);
            pending_proxy_dns.shrink_to(64);
        }
        if prefer_tx_next {
            prefer_tx_next = false;
            if pending_tx_pkt.is_none() {
                if let Ok(p) = ingest_rx.try_recv() {
                    let plen = p.len();
                    let _ = ingest_queued_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(plen)));
                    pending_tx_pkt = Some(p);
                }
            }
        }
        let has_pending_tx = pending_tx_pkt.is_some();
        tokio::select! {
            biased;
            _ = shutdown_notify.notified() => {
                if !alive.load(Ordering::Acquire) {
                    break;
                }
            }
            Some(outcome) = rebind_rx.recv() => {
                match outcome {
                    UdpRebindOutcome::Connected { seq, sock, tunn: new_tunn, sent_hs, early_rx, reason, ack } => {
                        let mut ack_rc = -1;
                        if seq == rebind_seq {
                            rebind_in_flight = false;
                        }
                        if seq == rebind_seq && !is_primary_anytls && !is_sleeping {
                            if let Some(ft) = new_tunn {
                                tunn = Some(ft);
                            }
                            warp_udp = Some(Arc::new(sock));
                            udp_recv_err_streak = 0;
                            udp_send_err_streak = 0;
                            let synced_if = ACTIVE_PHYSICAL_IF_INDEX.load(Ordering::Relaxed);
                            if synced_if > 0 {
                                if_index = synced_if;
                            }
                            if sent_hs {
                                stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                last_expired_handshake = Instant::now();
                                ack_rc = 0;
                            }
                            if early_rx {
                                // Handshake response only (control plane); do not increment proxy_rx_packets
                                // so a handshake-only blackhole endpoint still escalates from stage-1 to stage-2 failover.
                                stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.last_rx_uptime_ms.store(start_instant.elapsed().as_millis() as u64, Ordering::Relaxed);
                                post_rebind_verify_deadline = None;
                                post_rebind_retry_count = 0;
                            } else if !is_primary_anytls && !is_sleeping {
                                let delay_ms = match post_rebind_retry_count {
                                    0 => 1200,
                                    1 => 1500,
                                    2 => 2000,
                                    3 => 3000,
                                    4 | 5 => 5000,
                                    6 => 15_000,
                                    7 => 30_000,
                                    _ => 60_000,
                                };
                                post_rebind_rx_baseline = stats.rx_packets.load(Ordering::Relaxed);
                                post_rebind_verify_deadline = Some(Instant::now() + Duration::from_millis(delay_ms));
                            }
                            let peer_family = warp_udp
                                .as_ref()
                                .and_then(|s| s.peer_addr().ok())
                                .map(|a| if a.is_ipv6() { "v6" } else { "v4" })
                                .unwrap_or("?");
                            if !early_rx || (reason != "reconnect" && reason != "timer/expiry" && reason != "switch") {
                                push_error_log(
                                    &error_logs,
                                    &error_throttle,
                                    start_instant,
                                    "udp_rebind",
                                    format!("rebind ({reason}) fam={peer_family} early_rx={early_rx}"),
                                );
                            }
                        }
                        if let Some(tx_ack) = ack {
                            let _ = tx_ack.try_send(ack_rc);
                        }
                    }
                    UdpRebindOutcome::Failed { seq, addr, err, ack } => {
                        if seq == rebind_seq {
                            rebind_in_flight = false;
                        }
                        if seq == rebind_seq && !is_primary_anytls && !is_sleeping {
                            warp_udp = None;
                            if post_rebind_retry_count == 0 || post_rebind_retry_count % 3 == 0 {
                                stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                            }
                            push_error_log(&error_logs, &error_throttle, start_instant, "udp_rebind", format!("rebind {addr}: {err}"));
                            let delay_ms = match post_rebind_retry_count {
                                0 => 200,
                                1 => 500,
                                2 => 1000,
                                3 => 2000,
                                4 => 3500,
                                5 => 5000,
                                6 => 15_000,
                                7 => 30_000,
                                _ => 60_000,
                            };
                            post_rebind_rx_baseline = stats.rx_packets.load(Ordering::Relaxed);
                            post_rebind_verify_deadline = Some(Instant::now() + Duration::from_millis(delay_ms));
                        }
                        if let Some(tx_ack) = ack {
                            let _ = tx_ack.try_send(-1);
                        }
                    }
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    EngineCmd::Shutdown => {
                        alive.store(false, Ordering::Release);
                        { let next_gen = tcp_gen_tx.borrow().wrapping_add(1); let _ = tcp_gen_tx.send(next_gen); }
                        break;
                    }
                    EngineCmd::UpdateQuicPolicy(p) => {
                        quic_policy = p;
                    }
                    EngineCmd::UpdateDnsPolicy {
                        block_external_dns,
                        allowed_v4,
                        allowed_v6,
                        direct_dns_servers,
                        direct_dns_doh_fallback,
                        proxy_doh_url,
                    } => {
                        cfg.block_external_dns = block_external_dns;
                        allowed_dns_v4 = allowed_v4;
                        allowed_dns_v6 = allowed_v6;
                        cfg.allowed_dns_ipv4s = allowed_dns_v4.iter().map(|ip| ip.to_string()).collect();
                        cfg.allowed_dns_ipv6s = allowed_dns_v6.iter().map(|ip| ip.to_string()).collect();
                        if let Some(doh_url) = proxy_doh_url {
                            cfg.proxy_doh_url = doh_url;
                        }
                        doh_client.reconfigure(&cfg.proxy_doh_url, &allowed_dns_v4, warp_local_v4, cfg.mtu);
                        if let Some(direct_servers) = direct_dns_servers {
                            direct_dns_ips = direct_servers
                                .iter()
                                .filter_map(|s| s.parse::<IpAddr>().ok())
                                .collect();
                            cfg.direct_dns_servers = direct_servers;
                            if let Ok(mut dc) = direct_dns_cache.lock() {
                                dc.trim_to(0);
                            }
                            if let Ok(mut b) = direct_dns_port53_breaker.lock() {
                                b.reset();
                            }
                        }
                        if let Some(doh_fb) = direct_dns_doh_fallback {
                            cfg.direct_dns_doh_fallback = doh_fb;
                            if let Ok(mut b) = direct_dns_port53_breaker.lock() {
                                b.reset();
                            }
                        }
                    }
                    EngineCmd::SetMtu(new_mtu) => {
                        let clamped = new_mtu.clamp(1200, 1500);
                        cfg.mtu = clamped;
                        mtu_atomic.store(clamped, Ordering::Relaxed);
                        doh_client.reconfigure(&cfg.proxy_doh_url, &allowed_dns_v4, warp_local_v4, cfg.mtu);
                    }
                    EngineCmd::SetSleep(s) => {
                        let was_sleeping = is_sleeping;
                        is_sleeping = s;
                        sleeping_flag.store(s, Ordering::Release);
                        if s != was_sleeping {
                            uot_mgr.reset_all();
                            doh_client.reset();
                            if let Ok(mut b) = direct_dns_port53_breaker.lock() {
                                b.reset();
                            }
                            udp_send_err_streak = 0;
                        }
                        if s && !was_sleeping {
                            // Drop stale UDP socket during Airplane Mode / offline suspend so outbound
                            // packets cannot trigger EADDRNOTAVAIL(49) storms while no bearer exists.
                            rebind_seq = rebind_seq.wrapping_add(1);
                            rebind_in_flight = false;
                            warp_udp = None;
                            post_rebind_verify_deadline = None;
                            post_rebind_retry_count = 0;
                            udp_nat.clear();
                            udp_nat.shrink_to(32);
                            pending_proxy_dns.clear();
                            pending_fake_pkts.clear();
                            pending_fake_pkt_total = 0;
                            if let Ok(mut dc) = direct_dns_cache.lock() {
                                dc.trim_to(0);
                            }
                            { let next_gen = tcp_gen_tx.borrow().wrapping_add(1); let _ = tcp_gen_tx.send(next_gen); }
                            { let next_gen = dns_net_gen_tx.borrow().wrapping_add(1); let _ = dns_net_gen_tx.send(next_gen); }
                            while let Ok(p) = ingest_rx.try_recv() {
                                let plen = p.len();
                                let _ = ingest_queued_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(plen)));
                            }
                            pending_tx_pkt = None;
                            prefer_tx_next = false;
                        }
                        if let Ok(pool) = outbound_pool.lock() {
                            if s && !was_sleeping {
                                pool.trim_idle_anytls(Duration::from_secs(0));
                            } else if !s && was_sleeping {
                                invalidate_nat64_cache();
                                // Defer split AnyTLS pool invalidation to ReconnectUdp (which checks prev_if != new_if)
                                // so periodic iOS wakes on an unchanged Wi-Fi interface do not abort in-flight cold dials.
                                if is_primary_anytls {
                                    pool.invalidate_all_anytls(false);
                                }
                            }
                        }
                    }
                    EngineCmd::TrimMemory => {
                        // Pure wakeup hint: dsvpn_v4_trim_memory already set trim_requested before try_send.
                    }
                    EngineCmd::ReconnectUdp { if_index: new_if } => {
                        let prev_if = if_index;
                        if_index = new_if;
                        if_idx_atomic.store(new_if as u64, Ordering::Relaxed);
                        ACTIVE_PHYSICAL_IF_INDEX.store(new_if, Ordering::Relaxed);
                        invalidate_nat64_cache();
                        if let Ok(mut dc) = direct_dns_cache.lock() {
                            dc.trim_to(0);
                        }
                        if let Ok(mut b) = direct_dns_port53_breaker.lock() {
                            b.reset();
                        }
                        if new_if != prev_if {
                            let next_gen = dns_net_gen_tx.borrow().wrapping_add(1);
                            let _ = dns_net_gen_tx.send(next_gen);
                        }
                        if let Ok(pool) = outbound_pool.lock() {
                            pool.set_if_index(new_if);
                            if is_primary_anytls || (prev_if > 0 && new_if > 0 && new_if != prev_if) {
                                pool.invalidate_all_anytls(false);
                                if is_primary_anytls && !is_sleeping {
                                    pool.prewarm_primary_anytls(2);
                                }
                            }
                        }
                        if !is_primary_anytls {
                            doh_client.reset();
                        }
                        uot_mgr.reset_all();
                        if new_if != prev_if || is_primary_anytls {
                            udp_nat.clear();
                            { let next_gen = tcp_gen_tx.borrow().wrapping_add(1); let _ = tcp_gen_tx.send(next_gen); }
                        }
                        udp_send_err_streak = 0;
                        post_rebind_retry_count = 0;
                        post_rebind_rx_baseline = stats.rx_packets.load(Ordering::Relaxed);
                        post_rebind_verify_deadline = if is_primary_anytls || is_sleeping {
                            None
                        } else {
                            Some(Instant::now() + Duration::from_millis(1200))
                        };
                        if !is_primary_anytls && !is_sleeping {
                            if let Some(addr) = parse_endpoint_socket_addr(&cfg.endpoint_host, cfg.endpoint_port) {
                                rebind_seq = rebind_seq.wrapping_add(1);
                                last_auto_rebind = Instant::now();
                                rebind_in_flight = true;
                                spawn_async_tunnel_rebind(
                                    rebind_tx.clone(),
                                    rebind_seq,
                                    addr,
                                    if_index,
                                    cfg.clone(),
                                    "reconnect",
                                    None,
                                );
                            }
                        }
                    }
                    EngineCmd::SwitchEndpoint { cfg: new_cfg, ack } => {
                        let next_is_primary_anytls = new_cfg.primary_slot_kind.eq_ignore_ascii_case("anytls")
                            && new_cfg.primary_anytls.is_some();
                        let (prevalidated_tunn, prevalidated_addr) = if next_is_primary_anytls {
                            (None, None)
                        } else {
                            let Some(next_tunn) = build_tunn(&new_cfg) else {
                                push_error_log(
                                    &error_logs,
                                    &error_throttle,
                                    start_instant,
                                    "switch",
                                    "invalid wireguard keys; keeping current endpoint".to_string(),
                                );
                                if let Some(tx_ack) = ack {
                                    let _ = tx_ack.send(-1);
                                }
                                continue;
                            };
                            let next_addr = if is_sleeping {
                                parse_endpoint_socket_addr(&new_cfg.endpoint_host, new_cfg.endpoint_port)
                            } else {
                                match parse_endpoint_socket_addr(&new_cfg.endpoint_host, new_cfg.endpoint_port) {
                                    Some(addr) => Some(addr),
                                    None => {
                                        push_error_log(
                                            &error_logs,
                                            &error_throttle,
                                            start_instant,
                                            "switch",
                                            format!(
                                                "invalid endpoint {}:{}; keeping current endpoint",
                                                new_cfg.endpoint_host, new_cfg.endpoint_port
                                            ),
                                        );
                                        if let Some(tx_ack) = ack {
                                            let _ = tx_ack.send(-1);
                                        }
                                        continue;
                                    }
                                }
                            };
                            (Some(next_tunn), next_addr)
                        };
                        rebind_seq = rebind_seq.wrapping_add(1);
                        rebind_in_flight = false;
                        is_global_atomic.store(new_cfg.is_global_mode, Ordering::Relaxed);
                        invalidate_nat64_cache();
                        if let Ok(mut dc) = direct_dns_cache.lock() {
                            dc.trim_to(0);
                        }
                        if let Ok(mut b) = direct_dns_port53_breaker.lock() {
                            b.reset();
                        }
                        cfg = new_cfg;
                        mtu_atomic.store(cfg.mtu.clamp(1200, 1500), Ordering::Relaxed);
                        is_primary_anytls = next_is_primary_anytls;
                        if let Ok(ip) = cfg.warp_ipv4.parse::<Ipv4Addr>() {
                            warp_local_v4 = ip;
                        }
                        allowed_dns_v4 = cfg
                            .allowed_dns_ipv4s
                            .iter()
                            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
                            .collect();
                        direct_dns_ips = cfg
                            .direct_dns_servers
                            .iter()
                            .filter_map(|s| s.parse::<IpAddr>().ok())
                            .collect();
                        allowed_dns_v6 = cfg
                            .allowed_dns_ipv6s
                            .iter()
                            .filter_map(|s| s.parse::<Ipv6Addr>().ok())
                            .collect();
                        for s in &cfg.allowed_dns_ipv4s {
                            if let Ok(v6) = s.parse::<Ipv6Addr>() {
                                if !allowed_dns_v6.contains(&v6) {
                                    allowed_dns_v6.push(v6);
                                }
                            }
                        }
                        doh_client.reconfigure(&cfg.proxy_doh_url, &allowed_dns_v4, warp_local_v4, cfg.mtu);
                        doh_client.reset();
                        pending_proxy_dns.clear();
                        pending_fake_pkts.clear();
                        pending_fake_pkt_total = 0;
                        let next_rules_key = (
                            cfg.is_global_mode,
                            cfg.final_action,
                            cfg.idx_path.clone(),
                            rules_file_fingerprint(cfg.idx_path.as_deref()),
                        );
                        if loaded_rules_key.as_ref() != Some(&next_rules_key) {
                            let switch_final = RuleAction::from_u8(cfg.final_action).unwrap_or(RuleAction::Proxy);
                            let placeholder = Arc::new(RuleEngine::global(switch_final));
                            let _ = std::mem::replace(&mut rules, Arc::clone(&placeholder));
                            if let Ok(mut snap) = rules_snapshot.write() {
                                *snap = Arc::clone(&placeholder);
                            }
                            drop(placeholder);
                            let mut switch_rules_ok = true;
                            let mut switch_loaded_fp = None;
                            rules = Arc::new(if cfg.is_global_mode {
                                RuleEngine::global(RuleAction::Proxy)
                            } else if let Some(ref p) = cfg.idx_path {
                                match RuleEngine::from_idx_file_with_fingerprint(p, false) {
                                    Ok((engine, fp)) => {
                                        switch_loaded_fp = Some(fp);
                                        engine
                                    }
                                    Err(e) => {
                                        switch_rules_ok = false;
                                        push_error_log(&error_logs, &error_throttle, start_instant, "rules_reload", format!("switch {p}: {e}"));
                                        RuleEngine::global(switch_final)
                                    }
                                }
                            } else {
                                RuleEngine::global(switch_final)
                            });
                            if let Ok(mut snap) = rules_snapshot.write() {
                                *snap = Arc::clone(&rules);
                            }
                            loaded_rules_key = if switch_rules_ok {
                                Some((cfg.is_global_mode, cfg.final_action, cfg.idx_path.clone(), switch_loaded_fp))
                            } else {
                                None
                            };
                            if let Ok(mut g) = direct_ips.lock() {
                                g.trim_to(0);
                            }
                            if let Ok(mut g6) = direct_ips_v6.lock() {
                                g6.trim_to(0);
                            }
                            stats.direct_route_version.fetch_add(1, Ordering::Relaxed);
                        }
                        if cfg.is_global_mode {
                            dnat_v4.clear();
                            dnat_order.clear();
                            dnat_port_v4.trim_to(0);
                            fake_to_real_v4.clear();
                            fake_pool.trim_to(0);
                            if let Ok(mut g) = fake_real_shared.lock() {
                                g.clear();
                            }
                            if let Ok(mut g) = fake_domain_shared.lock() {
                                g.trim_to(0);
                            }
                            if let Ok(mut g) = fake_domain_v6_shared.lock() {
                                g.trim_to(0);
                            }
                        }
                        post_rebind_verify_deadline = None;
                        post_rebind_retry_count = 0;
                        udp_send_err_streak = 0;
                        quic_policy = AnyTlsQuicPolicy::from_str_policy(&cfg.anytls_quic_policy);
                        let next_s5 = Socks5Config::from_cfg(&cfg);
                        has_socks5_cfg = next_s5.is_some();
                        if let Ok(mut g) = socks5_shared.lock() {
                            *g = next_s5;
                        }
                        uot_mgr.reset_all();
                        udp_nat.clear();
                        if let Ok(mut m) = anytls_flow_map.lock() { m.trim_to(0); }
                        if let Ok(mut s) = socks5_flow_set.lock() { s.trim_to(0); }
                        if let Ok(mut d) = direct_flow_set.lock() { d.trim_to(0); }
                        { let next_gen = tcp_gen_tx.borrow().wrapping_add(1); let _ = tcp_gen_tx.send(next_gen); }
                        pending_tx_pkt = None;
                        prefer_tx_next = false;
                        if cfg.if_index > 0 {
                            if_index = cfg.if_index;
                            if_idx_atomic.store(cfg.if_index as u64, Ordering::Relaxed);
                            ACTIVE_PHYSICAL_IF_INDEX.store(cfg.if_index, Ordering::Relaxed);
                        }
                        invalidate_nat64_cache();
                        if let Ok(mut pool) = outbound_pool.lock() {
                            pool.invalidate_all_anytls(false);
                            let new_pool = build_outbound_pool(&cfg);
                            new_pool.set_if_index(if_index);
                            new_pool.set_telemetry(stats.mux_telemetry(start_instant));
                            *pool = new_pool;
                        }
                        if is_primary_anytls {
                            tunn = None;
                            warp_udp = None;
                            if let Some(tx_ack) = ack {
                                let _ = tx_ack.send(0);
                            }
                        } else {
                            warp_udp = None;
                            tunn = prevalidated_tunn;
                            if is_sleeping {
                                if let Some(tx_ack) = ack {
                                    let _ = tx_ack.send(0);
                                }
                            } else if let Some(addr) = prevalidated_addr {
                                last_auto_rebind = Instant::now();
                                rebind_in_flight = true;
                                spawn_async_tunnel_rebind(
                                    rebind_tx.clone(),
                                    rebind_seq,
                                    addr,
                                    if_index,
                                    cfg.clone(),
                                    "switch",
                                    ack,
                                );
                            } else if let Some(tx_ack) = ack {
                                let _ = tx_ack.send(-1);
                            }
                        }
                    }
                    EngineCmd::ReloadRules { idx_path, is_global, final_action } => {
                        let mode_changed = cfg.is_global_mode != is_global;
                        cfg.is_global_mode = is_global;
                        cfg.final_action = final_action;
                        cfg.idx_path = idx_path.clone();
                        is_global_atomic.store(is_global, Ordering::Relaxed);
                        if let Ok(pool) = outbound_pool.lock() {
                            pool.set_global_mode(is_global);
                            if mode_changed {
                                pool.invalidate_all_anytls(false);
                            }
                        }
                        let next_rules_key = (
                            is_global,
                            final_action,
                            idx_path.clone(),
                            rules_file_fingerprint(idx_path.as_deref()),
                        );
                        if loaded_rules_key.as_ref() != Some(&next_rules_key) {
                            let fa = RuleAction::from_u8(final_action).unwrap_or(RuleAction::Proxy);
                            let placeholder = Arc::new(RuleEngine::global(fa));
                            let _ = std::mem::replace(&mut rules, Arc::clone(&placeholder));
                            if let Ok(mut snap) = rules_snapshot.write() {
                                *snap = Arc::clone(&placeholder);
                            }
                            drop(placeholder);
                            let mut reload_ok = true;
                            let mut reload_loaded_fp = None;
                            rules = Arc::new(if is_global {
                                RuleEngine::global(RuleAction::Proxy)
                            } else if let Some(ref p) = idx_path {
                                match RuleEngine::from_idx_file_with_fingerprint(p, false) {
                                    Ok((engine, fp)) => {
                                        reload_loaded_fp = Some(fp);
                                        engine
                                    }
                                    Err(e) => {
                                        reload_ok = false;
                                        push_error_log(&error_logs, &error_throttle, start_instant, "rules_reload", format!("reload {p}: {e}"));
                                        RuleEngine::global(fa)
                                    }
                                }
                            } else {
                                RuleEngine::global(fa)
                            });
                            if let Ok(mut snap) = rules_snapshot.write() {
                                *snap = Arc::clone(&rules);
                            }
                            loaded_rules_key = if reload_ok {
                                Some((is_global, final_action, idx_path.clone(), reload_loaded_fp))
                            } else {
                                None
                            };
                            if let Ok(mut g) = direct_ips.lock() {
                                g.trim_to(0);
                            }
                            if let Ok(mut g6) = direct_ips_v6.lock() {
                                g6.trim_to(0);
                            }
                            stats.direct_route_version.fetch_add(1, Ordering::Relaxed);
                        }
                        if is_global {
                            let _ = fake_pool.trim_to(0);
                            if let Ok(mut g) = fake_domain_shared.lock() {
                                g.trim_to(0);
                            }
                            if let Ok(mut g6) = fake_domain_v6_shared.lock() {
                                g6.trim_to(0);
                            }
                            dnat_v4.clear();
                            dnat_order.clear();
                            dnat_port_v4.trim_to(0);
                            fake_to_real_v4.clear();
                            if let Ok(mut g) = fake_real_shared.lock() {
                                g.clear();
                            }
                            pending_proxy_dns.clear();
                            doh_client.reset();
                            pending_fake_pkts.clear();
                            pending_fake_pkt_total = 0;
                        }
                        uot_mgr.reset_all();
                        udp_nat.clear();
                        if let Ok(mut m) = anytls_flow_map.lock() { m.trim_to(0); }
                        if let Ok(mut s) = socks5_flow_set.lock() { s.trim_to(0); }
                        if let Ok(mut d) = direct_flow_set.lock() { d.trim_to(0); }
                        { let next_gen = tcp_gen_tx.borrow().wrapping_add(1); let _ = tcp_gen_tx.send(next_gen); }
                        pending_tx_pkt = None;
                        prefer_tx_next = false;
                        if mode_changed {
                            post_rebind_retry_count = 0;
                        }
                    }
                    EngineCmd::ReloadOutbounds { slots, ack } => {
                        cfg.outbound_slots = slots.clone();
                        let mapped: Vec<(u16, String, String, AnyTlsConfig)> = slots
                            .iter()
                            .filter(|s| s.slot > 0 && s.kind.eq_ignore_ascii_case("anytls"))
                            .map(|s| (s.slot, s.id.clone(), s.label.clone(), make_anytls_config(s)))
                            .collect();
                        if let Ok(mut pool) = outbound_pool.lock() {
                            pool.reload_non_primary_anytls(
                                mapped,
                                if_index,
                                cfg.is_global_mode,
                                None,
                            );
                        }
                        if let Ok(mut m) = anytls_flow_map.lock() { m.retain(|_, slot| *slot == 0); }
                        if let Some(tx_ack) = ack {
                            let _ = tx_ack.send(0);
                        }
                    }
                    EngineCmd::SwitchAnyTLS { node, ack } => {
                        cfg.primary_slot_kind = "anytls".to_string();
                        cfg.primary_anytls = Some(node.clone());
                        is_primary_anytls = true;
                        tunn = None;
                        warp_udp = None;
                        rebind_seq = rebind_seq.wrapping_add(1);
                        rebind_in_flight = false;
                        pending_proxy_dns.clear();
                        doh_client.reset();
                        pending_fake_pkts.clear();
                        pending_fake_pkt_total = 0;
                        post_rebind_verify_deadline = None;
                        post_rebind_retry_count = 0;
                        uot_mgr.reset_all();
                        udp_nat.clear();
                        if let Ok(mut m) = anytls_flow_map.lock() { m.trim_to(0); }
                        if let Ok(mut s) = socks5_flow_set.lock() { s.trim_to(0); }
                        if let Ok(mut d) = direct_flow_set.lock() { d.trim_to(0); }
                        { let next_gen = tcp_gen_tx.borrow().wrapping_add(1); let _ = tcp_gen_tx.send(next_gen); }
                        pending_tx_pkt = None;
                        prefer_tx_next = false;
                        if let Ok(mut pool) = outbound_pool.lock() {
                            pool.switch_primary_anytls(
                                node.id.clone(),
                                node.label.clone(),
                                make_anytls_config(&node),
                                if_index,
                                cfg.is_global_mode,
                                Some(stats.mux_telemetry(start_instant)),
                            );
                            if !is_sleeping {
                                pool.prewarm_primary_anytls(2);
                            }
                        }
                        if let Some(tx_ack) = ack {
                            let _ = tx_ack.send(0);
                        }
                    }
                }
            }

            _ = wg_tick.tick(), if !is_sleeping && tunn.is_some() => {
                if !is_sleeping {
                    let mut trigger_auto_rebind = false;
                    let mut drop_dead_udp = false;
                    if let Some(deadline) = post_rebind_verify_deadline {
                        if warp_udp.is_some() && stats.rx_packets.load(Ordering::Relaxed) > post_rebind_rx_baseline {
                            post_rebind_verify_deadline = None;
                            post_rebind_retry_count = 0;
                        } else if Instant::now() >= deadline {
                            post_rebind_verify_deadline = None;
                            if !is_primary_anytls && !rebind_in_flight {
                                if warp_udp.is_some() {
                                    stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                }
                                post_rebind_retry_count = post_rebind_retry_count.saturating_add(1);
                                invalidate_nat64_cache();
                                trigger_auto_rebind = true;
                            }
                        }
                    } else if !is_primary_anytls && warp_udp.is_none() && !rebind_in_flight && last_auto_rebind.elapsed() >= Duration::from_secs(3) {
                        invalidate_nat64_cache();
                        trigger_auto_rebind = true;
                    }
                    if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                        match t.update_timers(&mut wg_enc_buf) {
                            TunnResult::WriteToNetwork(enc) => {
                                stamp_reserved(enc, cfg.reserved);
                                if cfg.is_awg && enc.first() == Some(&1) {
                                    send_awg_handshake_preamble_try(sock, true, &cfg.awg_i1_preset);
                                }
                                if let Err(ref e) = sock.try_send(enc) {
                                    if e.kind() == std::io::ErrorKind::WouldBlock {
                                        if is_wg_control_packet(enc) {
                                            spawn_wg_handshake_retry(sock, enc, Some(&stats));
                                        }
                                    } else {
                                        stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                                        push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", format!("send: {e}"));
                                        if is_interface_send_error(e) {
                                            let step: u32 = if matches!(e.raw_os_error(), Some(libc::EADDRNOTAVAIL) | Some(libc::EPIPE) | Some(libc::ENETDOWN) | Some(libc::ENETUNREACH)) { 2 } else { 1 };
                                            udp_send_err_streak = udp_send_err_streak.saturating_add(step);
                                            if udp_send_err_streak >= 2 {
                                                drop_dead_udp = true;
                                                invalidate_nat64_cache();
                                                if last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                                                    trigger_auto_rebind = true;
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    udp_send_err_streak = 0;
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            TunnResult::Err(ref e) => {
                                if matches!(e, WireGuardError::ConnectionExpired) {
                                    if last_expired_handshake.elapsed() >= Duration::from_secs(2) {
                                        last_expired_handshake = Instant::now();
                                        if !rebind_in_flight && last_auto_rebind.elapsed() >= Duration::from_secs(5) {
                                            // Routine idle session expiry: rebind silently first; only count as
                                            // a handshake failure if the post-rebind handshake fails to receive RX.
                                            trigger_auto_rebind = true;
                                        } else {
                                            stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                            push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                                            let mut hs = [0u8; 256];
                                            if let TunnResult::WriteToNetwork(hpkt) = t.format_handshake_initiation(&mut hs, true) {
                                                send_awg_handshake_preamble_try(sock, cfg.is_awg, &cfg.awg_i1_preset);
                                                stamp_reserved(hpkt, cfg.reserved);
                                                match sock.try_send(hpkt) {
                                                    Ok(_) => {
                                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                                    }
                                                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                                        spawn_wg_handshake_retry(sock, hpkt, Some(&stats));
                                                    }
                                                    Err(_) => {}
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                                }
                            }
                            _ => {}
                        }
                    }
                    if drop_dead_udp {
                        warp_udp = None;
                    }
                    if trigger_auto_rebind && !rebind_in_flight {
                        udp_send_err_streak = 0;
                        last_auto_rebind = Instant::now();
                        if let Some(addr) = parse_endpoint_socket_addr(&cfg.endpoint_host, cfg.endpoint_port) {
                            rebind_seq = rebind_seq.wrapping_add(1);
                            rebind_in_flight = true;
                            // Always keep physical interface binding when known to prevent split-mode self-loops.
                            let retry_if = if_index;
                            spawn_async_tunnel_rebind(rebind_tx.clone(), rebind_seq, addr, retry_if, cfg.clone(), "timer/expiry", None);
                        }
                    }
                }
            }

            _ = doh_poll_tick.tick(), if !is_sleeping && !is_primary_anytls && doh_client.needs_poll() => {
                let now_inst = Instant::now();
                let now_ms = now_inst.duration_since(start_instant).as_millis() as i64;
                let (doh_tx_pkts, doh_resps) = doh_client.poll(now_ms, now_inst);
                if let Some(ref mut t) = tunn {
                    for dpkt in doh_tx_pkts {
                        send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &dpkt);
                    }
                    for (sport_key, resp_dns) in doh_resps {
                        let _ = apply_resolved_proxy_dns(
                            sport_key,
                            &resp_dns,
                            &mut pending_proxy_dns,
                            &mut dnat_v4,
                            &mut dnat_order,
                            &mut dnat_port_v4,
                            &mut fake_to_real_v4,
                            &fake_real_shared,
                            &mut pending_fake_pkts,
                            &mut pending_fake_pkt_total,
                            t,
                            &warp_udp,
                            &cfg,
                            &mut wg_enc_buf,
                            &stats,
                        );
                    }
                }
            }

            _ = dns_retry_tick.tick(), if !is_sleeping && !pending_proxy_dns.is_empty() => {
                if !is_sleeping && !pending_proxy_dns.is_empty() {
                    let now = Instant::now();
                    let mut to_retry: Vec<u16> = Vec::new();
                    let mut to_prune: Vec<u16> = Vec::new();
                    let initial_retry_ms = if doh_client.is_enabled() { 2700 } else { 600 };
                    for (&sport, entry) in pending_proxy_dns.iter() {
                        let age = now.duration_since(entry.sent_at);
                        let retry_threshold = if entry.retries == 0 {
                            Duration::from_millis(initial_retry_ms)
                        } else {
                            Duration::from_millis(600)
                        };
                        if entry.retries < 2 && age >= retry_threshold {
                            to_retry.push(sport);
                        } else if entry.retries >= 2 && age >= Duration::from_secs(4) {
                            to_prune.push(sport);
                        }
                    }
                    for sport in to_retry {
                        if let Some(entry) = pending_proxy_dns.get_mut(&sport) {
                            entry.retries += 1;
                            entry.sent_at = now;
                            let mut v4_dns = allowed_dns_v4.iter().copied();
                            let primary_proxy = v4_dns.next().unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
                            let secondary_proxy = v4_dns
                                .find(|ip| *ip != primary_proxy)
                                .unwrap_or(if primary_proxy == Ipv4Addr::new(1, 1, 1, 1) {
                                    Ipv4Addr::new(1, 0, 0, 1)
                                } else {
                                    Ipv4Addr::new(1, 1, 1, 1)
                                });
                            let dns_srv = if entry.retries == 1 {
                                secondary_proxy
                            } else if primary_proxy != Ipv4Addr::new(1, 1, 1, 1) && secondary_proxy != Ipv4Addr::new(1, 1, 1, 1) {
                                // Final retry fallback to Cloudflare WARP-internal 1.1.1.1 inside the encrypted tunnel
                                // when custom upstream DNS (e.g. AdGuard) times out over WARP.
                                Ipv4Addr::new(1, 1, 1, 1)
                            } else {
                                primary_proxy
                            };
                            let qpkt = wrap_ipv4_udp(warp_local_v4, dns_srv, sport, 53, &entry.dns_payload);
                            if let Some(ref mut t) = tunn {
                                send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &qpkt);
                            }
                        }
                    }
                    if !to_prune.is_empty() {
                        for sport in to_prune {
                            if let Some(entry) = pending_proxy_dns.remove(&sport) {
                                stats.dns_proxy_timeouts.fetch_add(1, Ordering::Relaxed);
                                push_error_log(&error_logs, &error_throttle, start_instant, "dns_proxy", "proxy dns query timeout".to_string());
                                if let Some(q) = pending_fake_pkts.remove(&u32::from(entry.fake_ip)) {
                                    pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(q.len());
                                }
                            }
                        }
                        doh_client.retain_queries(|k| pending_proxy_dns.contains_key(&k));
                    }
                }
            }

            _ = nat_gc_tick.tick(), if !is_sleeping => {
                refresh_physical_ipv6_only_cache();
                let now_ms = start_instant.elapsed().as_millis() as u64;
                udp_nat.retain(|_, v| {
                    !v.abort_handle.is_finished()
                        && now_ms.saturating_sub(v.last_used_ms.load(Ordering::Relaxed)) < 60_000
                });
                uot_mgr.evict_expired();
                if let Ok(pool) = outbound_pool.lock() {
                    pool.trim_idle_anytls(Duration::from_secs(90));
                }
                if dnat_order.len() > MAX_DNAT_ENTRIES || fake_to_real_v4.len() > MAX_DNAT_ENTRIES {
                    while dnat_order.len() > MAX_DNAT_ENTRIES / 2 {
                        if let Some((old_real, old_fake)) = dnat_order.pop_front() {
                            if dnat_v4.get(&old_real) == Some(&old_fake) {
                                dnat_v4.remove(&old_real);
                                let fake_u32 = u32::from(old_fake);
                                fake_to_real_v4.remove(&fake_u32);
                                if let Ok(mut g) = fake_real_shared.lock() {
                                    g.remove(&fake_u32);
                                }
                            }
                        }
                    }
                    if fake_to_real_v4.len() > MAX_DNAT_ENTRIES * 2 {
                        fake_to_real_v4.retain(|_, real_ip| dnat_v4.contains_key(&u32::from(*real_ip)));
                        if let Ok(mut g) = fake_real_shared.lock() {
                            g.retain(|k, _| fake_to_real_v4.contains_key(k));
                        }
                    }
                }
                if !pending_fake_pkts.is_empty() {
                    pending_fake_pkts.retain(|fkey, q| {
                        let keep = fake_to_real_v4.contains_key(fkey)
                            || pending_proxy_dns.values().any(|p| u32::from(p.fake_ip) == *fkey);
                        if !keep {
                            pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(q.len());
                        }
                        keep
                    });
                }
            }

            recv_res = async {
                match warp_udp {
                    Some(ref sock) => sock.recv(&mut wg_rx_buf).await,
                    None => std::future::pending().await,
                }
            }, if !has_pending_tx => {
                let mut cur_rx = recv_res;
                for _ in 0..32 {
                    match cur_rx {
                        Ok(n) if n > 0 => {
                        udp_recv_err_streak = 0;
                        if n >= 4 && (wg_rx_buf[1] | wg_rx_buf[2] | wg_rx_buf[3]) != 0 {
                            wg_rx_buf[1] = 0;
                            wg_rx_buf[2] = 0;
                            wg_rx_buf[3] = 0;
                        }
                        if let Some(ref mut t) = tunn {
                            let mut res = t.decapsulate(None, &wg_rx_buf[..n], &mut wg_dec_buf);
                            if !matches!(res, TunnResult::Err(_)) {
                                stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.last_rx_uptime_ms.store(start_instant.elapsed().as_millis() as u64, Ordering::Relaxed);
                                post_rebind_retry_count = 0;
                            }
                            loop {
                                match res {
                                    TunnResult::WriteToNetwork(enc) => {
                                        stamp_reserved(enc, cfg.reserved);
                                        if let Some(ref sock) = warp_udp {
                                            if cfg.is_awg && enc.first() == Some(&1) {
                                                send_awg_handshake_preamble_try(sock, true, &cfg.awg_i1_preset);
                                            }
                                            match sock.try_send(enc) {
                                                Ok(_) => {
                                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                                }
                                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock && is_wg_control_packet(enc) => {
                                                    spawn_wg_handshake_retry(sock, enc, Some(&stats));
                                                }
                                                Err(_) => {}
                                            }
                                        }
                                        res = t.decapsulate(None, &[], &mut wg_dec_buf);
                                    }
                                    TunnResult::WriteToTunnelV4(plain, _) => {
                                        stats.proxy_rx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.proxy_rx_bytes.fetch_add(plain.len() as u64, Ordering::Relaxed);
                                        // Check if this is an internal WARP DoH TCP packet or UDP 53 pre-resolution reply
                                        let mut consumed_internal = false;
                                        if doh_client.matches_inbound_v4(plain) {
                                            doh_client.ingest_v4(plain);
                                            let now_inst = Instant::now();
                                            let now_ms = now_inst.duration_since(start_instant).as_millis() as i64;
                                            let (doh_tx_pkts, doh_resps) = doh_client.poll(now_ms, now_inst);
                                            for dpkt in doh_tx_pkts {
                                                send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &dpkt);
                                            }
                                            for (sport_key, resp_dns) in doh_resps {
                                                let _ = apply_resolved_proxy_dns(
                                                    sport_key,
                                                    &resp_dns,
                                                    &mut pending_proxy_dns,
                                                    &mut dnat_v4,
                                                    &mut dnat_order,
                                                    &mut dnat_port_v4,
                                                    &mut fake_to_real_v4,
                                                    &fake_real_shared,
                                                    &mut pending_fake_pkts,
                                                    &mut pending_fake_pkt_total,
                                                    t,
                                                    &warp_udp,
                                                    &cfg,
                                                    &mut wg_enc_buf,
                                                    &stats,
                                                );
                                            }
                                            consumed_internal = true;
                                        }
                                        if !consumed_internal
                                            && plain.len() >= 28
                                            && (plain[0] >> 4) == 4
                                            && plain[9] == 17
                                            && (u16::from_be_bytes([plain[6], plain[7]]) & 0x1FFF) == 0
                                        {
                                            let ihl = ((plain[0] & 0x0F) as usize) * 4;
                                            if ihl >= 20 && plain.len() >= ihl + 20 && (plain[ihl + 10] & 0x80) != 0 {
                                                let sport = u16::from_be_bytes([plain[ihl], plain[ihl + 1]]);
                                                let dport = u16::from_be_bytes([plain[ihl + 2], plain[ihl + 3]]);
                                                let dns_src = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                                                let is_allowed_dns_src = dns_src == Ipv4Addr::new(1, 1, 1, 1)
                                                    || dns_src == Ipv4Addr::new(1, 0, 0, 1)
                                                    || allowed_dns_v4.contains(&dns_src);
                                                let resp_dns = &plain[ihl + 8..];
                                                if is_allowed_dns_src
                                                    && sport == 53
                                                    && dport >= INTERNAL_DNS_SPORT_BASE
                                                    && apply_resolved_proxy_dns(
                                                        dport,
                                                        resp_dns,
                                                        &mut pending_proxy_dns,
                                                        &mut dnat_v4,
                                                        &mut dnat_order,
                                                        &mut dnat_port_v4,
                                                        &mut fake_to_real_v4,
                                                        &fake_real_shared,
                                                        &mut pending_fake_pkts,
                                                        &mut pending_fake_pkt_total,
                                                        t,
                                                        &warp_udp,
                                                        &cfg,
                                                        &mut wg_enc_buf,
                                                        &stats,
                                                    )
                                                {
                                                    doh_client.retain_queries(|k| k != dport);
                                                    consumed_internal = true;
                                                }
                                            }
                                        }
                                        if !consumed_internal {
                                            if plain.len() >= 20 && (plain[0] >> 4) == 4 {
                                                let real_src = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                                                let mapped = if let Some((sport, dport)) = extract_v4_ports(plain) {
                                                    dnat_port_v4
                                                        .get(&(u32::from(real_src), sport, dport))
                                                        .copied()
                                                        .or_else(|| dnat_v4.get(&u32::from(real_src)).copied())
                                                } else {
                                                    dnat_v4.get(&u32::from(real_src)).copied()
                                                };
                                                if let Some(fip) = mapped {
                                                    rewrite_ipv4_addr(plain, Some(fip), None);
                                                }
                                                if plain[9] == 1 && (u16::from_be_bytes([plain[6], plain[7]]) & 0x1FFF) == 0 {
                                                    let ihl = ((plain[0] & 0x0F) as usize) * 4;
                                                    if ihl >= 20
                                                        && plain.len() >= ihl + 8 + 20 + 8
                                                        && plain[ihl] == 3
                                                        && plain[ihl + 1] == 4
                                                    {
                                                        let inner = ihl + 8;
                                                        if (plain[inner] >> 4) == 4 {
                                                            let inner_ihl = ((plain[inner] & 0x0F) as usize) * 4;
                                                            if inner_ihl >= 20 && plain.len() >= inner + inner_ihl + 4 {
                                                                let inner_dst = u32::from_be_bytes([
                                                                    plain[inner + 16],
                                                                    plain[inner + 17],
                                                                    plain[inner + 18],
                                                                    plain[inner + 19],
                                                                ]);
                                                                let inner_proto = plain[inner + 9];
                                                                let pmtud_fake = if inner_proto == 6 || inner_proto == 17 {
                                                                    let inner_sport = u16::from_be_bytes([
                                                                        plain[inner + inner_ihl],
                                                                        plain[inner + inner_ihl + 1],
                                                                    ]);
                                                                    let inner_dport = u16::from_be_bytes([
                                                                        plain[inner + inner_ihl + 2],
                                                                        plain[inner + inner_ihl + 3],
                                                                    ]);
                                                                    dnat_port_v4
                                                                        .get(&(inner_dst, inner_dport, inner_sport))
                                                                        .copied()
                                                                        .or_else(|| dnat_v4.get(&inner_dst).copied())
                                                                } else {
                                                                    dnat_v4.get(&inner_dst).copied()
                                                                };
                                                                if let Some(fip) = pmtud_fake {
                                                                    unsafe {
                                                                        let _ = crate::dnat::dsvpn_l4_rewrite_icmp_v4_pmtud(
                                                                            plain.as_mut_ptr(),
                                                                            plain.len(),
                                                                            u32::from(fip),
                                                                        );
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            clamp_tcp_syn_mss(plain, cfg.mtu);
                                            tx.send_to_tun(plain);
                                        }
                                        res = t.decapsulate(None, &[], &mut wg_dec_buf);
                                    }
                                    TunnResult::WriteToTunnelV6(plain, _) => {
                                        stats.proxy_rx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.proxy_rx_bytes.fetch_add(plain.len() as u64, Ordering::Relaxed);
                                        clamp_tcp_syn_mss(plain, cfg.mtu);
                                        tx.send_to_tun(plain);
                                        res = t.decapsulate(None, &[], &mut wg_dec_buf);
                                    }
                                    TunnResult::Err(ref e) => {
                                        stats.wg_decrypt_errors.fetch_add(1, Ordering::Relaxed);
                                        push_error_log(&error_logs, &error_throttle, start_instant, "wg_decap", format!("{e:?}"));
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                        }
                        }
                        Ok(_) => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            udp_recv_err_streak = 0;
                            break;
                        }
                        Err(ref e) => {
                            stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                            push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", format!("recv: {e}"));
                            udp_recv_err_streak = udp_recv_err_streak.saturating_add(1);
                            if is_interface_send_error(e) || udp_recv_err_streak >= 3 {
                                udp_recv_err_streak = 0;
                                warp_udp = None;
                                invalidate_nat64_cache();
                                if !is_sleeping && !is_primary_anytls && !rebind_in_flight && last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                                    last_auto_rebind = Instant::now();
                                    if let Some(addr) = parse_endpoint_socket_addr(&cfg.endpoint_host, cfg.endpoint_port) {
                                        rebind_seq = rebind_seq.wrapping_add(1);
                                        rebind_in_flight = true;
                                        spawn_async_tunnel_rebind(rebind_tx.clone(), rebind_seq, addr, if_index, cfg.clone(), "recv_err", None);
                                    }
                                }
                            }
                            break;
                        }
                    }
                    cur_rx = match warp_udp {
                        Some(ref sock) => sock.try_recv(&mut wg_rx_buf),
                        None => break,
                    };
                }
                prefer_tx_next = true;
            }

            Some((first_pkt, already_accounted)) = async {
                if let Some(p) = pending_tx_pkt.take() {
                    Some((p, true))
                } else {
                    ingest_rx.recv().await.map(|p| (p, false))
                }
            } => {
                if !already_accounted {
                    let first_len = first_pkt.len();
                    let _ = ingest_queued_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(first_len)));
                }
                let mut next_pkt = Some(first_pkt);
                for _ in 0..32 {
                    let mut pkt = match next_pkt.take() {
                        Some(p) => p,
                        None => match ingest_rx.try_recv() {
                            Ok(p) => {
                                let plen = p.len();
                                let _ = ingest_queued_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(plen)));
                                p
                            }
                            Err(_) => break,
                        },
                    };
                if pkt.len() < 20 || is_sleeping {
                    continue;
                }
                let ver = pkt[0] >> 4;
                if ver == 4 {
                    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                    if ihl < 20 || pkt.len() < ihl {
                        continue;
                    }
                    let proto = pkt[9];
                    let is_non_first_frag4 = (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF) != 0;
                    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

                    // P1-13: Block external TCP/53 and DoT TCP/853 whenever block_external_dns is enabled,
                    // and actively RST TCP/53 to allowed DNS servers when split DNS / FakeIP is active so TCP fallback cannot bypass rules.
                    if !is_non_first_frag4 && proto == 6 && pkt.len() >= ihl + 4 {
                        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        if cfg.block_external_dns
                            && (dst_port == 53 || dst_port == 853)
                            && !allowed_dns_v4.contains(&dst_ip)
                        {
                            record_routing_log(&logs, &stats, &dst_ip.to_string(), "reject", "ext-dns-tcp");
                            if let Some(rst) = build_tcp_rst_packet(&pkt) {
                                tx.send_to_tun(&rst);
                            }
                            continue;
                        }
                        if dst_port == 53 {
                            if !cfg.is_global_mode || is_primary_anytls || has_socks5_cfg {
                                record_routing_log(&logs, &stats, &dst_ip.to_string(), "reject", "dns-tcp-rst");
                                if let Some(rst) = build_tcp_rst_packet(&pkt) {
                                    tx.send_to_tun(&rst);
                                }
                                continue;
                            }
                        }
                    }

                    if !is_non_first_frag4 && proto == 17 && pkt.len() >= ihl + 8 {
                        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        if (dst_port == 53 || dst_port == 853) && cfg.block_external_dns {
                            let is_allowed = allowed_dns_v4.contains(&dst_ip);
                            if !is_allowed {
                                if dst_port == 53 {
                                    let dns_payload = &pkt[ihl + 8..];
                                    if let Some(q) = parse_dns_question(dns_payload) {
                                        record_routing_log(&logs, &stats, &q.qname, "reject", "ext-dns");
                                        let resp = build_refused(dns_payload, q.question_end);
                                        let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                    }
                                } else {
                                    record_routing_log(&logs, &stats, &dst_ip.to_string(), "reject", "ext-dns-udp853");
                                }
                                continue;
                            }
                        }
                        if dst_port == 53 && (!cfg.is_global_mode || is_primary_anytls || has_socks5_cfg) {
                            let dns_payload = &pkt[ihl + 8..];
                            if let Some(q) = parse_dns_question(dns_payload) {
                                let is_local_bypass = {
                                    let qlow = q.qname.as_str();
                                    qlow == "localhost"
                                        || qlow.ends_with(".local")
                                        || qlow.ends_with(".localhost")
                                        || qlow == "captive.apple.com"
                                };
                                let has_valid_direct_dns = !direct_dns_ips.is_empty();
                                let (mut action, dns_outbound, dns_fallback, mtype) = if cfg.is_global_mode {
                                    (RuleAction::Proxy, 0u16, RuleFallbackPolicy::FallbackToPrimary, "global")
                                } else if is_local_bypass && has_valid_direct_dns {
                                    (RuleAction::Direct, 0u16, RuleFallbackPolicy::FallbackToPrimary, "local-bypass")
                                } else {
                                    let d = rules.match_domain_decision(&q.qname);
                                    let forced_out = if !is_primary_anytls
                                        && q.qname.eq_ignore_ascii_case("www.cloudflare.com")
                                    {
                                        0u16
                                    } else {
                                        d.outbound_id
                                    };
                                    (d.action, forced_out, d.fallback, d.match_kind)
                                };
                                // P1-14: In strict privacy mode (no valid direct DNS configured), never leak plaintext DNS.
                                if action == RuleAction::Direct && !has_valid_direct_dns {
                                    action = RuleAction::Proxy;
                                }
                                record_routing_log(&logs, &stats, &q.qname, action.label(), mtype);
                                match action {
                                    RuleAction::Reject => {
                                        let resp = build_nxdomain(dns_payload, q.question_end);
                                        let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                        continue;
                                    }
                                    RuleAction::Proxy => {
                                        let resolved_dns_outbound = outbound_pool.lock().ok().map(|pool| {
                                            pool.resolve_outbound(dns_outbound, dns_fallback).map(|id| {
                                                pool.get(id)
                                                    .map(|s| matches!(s.backend, OutboundBackend::AnyTls { .. }))
                                                    .unwrap_or(false)
                                            })
                                        });
                                        let dns_uses_anytls = match resolved_dns_outbound {
                                            Some(Ok(is_anytls)) => is_anytls,
                                            Some(Err(_)) => {
                                                let resp = build_refused(dns_payload, q.question_end);
                                                let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &resp);
                                                tx.send_to_tun(&reply);
                                                continue;
                                            }
                                            None => false,
                                        };
                                        let resp = if q.qtype == 1 {
                                            let (fip, evicted_fip) = fake_pool.alloc_v4_with_evicted(&q.qname);
                                            if let Some(ev) = evicted_fip {
                                                let ev_key = u32::from(ev);
                                                if let Some(old_real) = fake_to_real_v4.remove(&ev_key) {
                                                    let old_real_key = u32::from(old_real);
                                                    if dnat_v4.get(&old_real_key) == Some(&ev) {
                                                        dnat_v4.remove(&old_real_key);
                                                    }
                                                }
                                                if let Some(queued) = pending_fake_pkts.remove(&ev_key) {
                                                    pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(queued.len());
                                                }
                                                pending_proxy_dns.retain(|_, p| p.fake_ip != ev);
                                doh_client.retain_queries(|k| pending_proxy_dns.contains_key(&k));
                                                if let Ok(mut g) = fake_real_shared.lock() {
                                                    g.remove(&ev_key);
                                                }
                                                if let Ok(mut dg) = fake_domain_shared.lock() {
                                                    dg.remove(&ev_key);
                                                }
                                                let mut ev_v6 = [0u8; 16];
                                                ev_v6[0] = 0xfd;
                                                ev_v6[1] = 0x00;
                                                ev_v6[2] = 0x01;
                                                ev_v6[3] = 0x98;
                                                ev_v6[4] = 0x00;
                                                ev_v6[5] = 0x18;
                                                ev_v6[12..16].copy_from_slice(&ev_key.to_be_bytes());
                                                if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                    dg6.remove(&ev_v6);
                                                }
                                            }
                                            if let Ok(mut dg) = fake_domain_shared.lock() {
                                                dg.insert(u32::from(fip), q.qname.clone());
                                            }
                                            if dns_uses_anytls || has_socks5_cfg {
                                                // AnyTLS / SOCKS5 forwards TargetAddr::Domain directly on TCP SYN; no redundant UDP DNS pre-resolution needed.
                                                stats.dns_proxy_queries.fetch_add(1, Ordering::Relaxed);
                                            } else if !fake_to_real_v4.contains_key(&u32::from(fip))
                                                && !pending_proxy_dns.values().any(|p| p.fake_ip == fip)
                                            {
                                                stats.dns_proxy_queries.fetch_add(1, Ordering::Relaxed);
                                                // Pre-resolve real IP over WARP 1.1.1.1:53 in background
                                                let mut found_sport: Option<u16> = None;
                                                for _ in 0..INTERNAL_DNS_SPORT_SPAN {
                                                    let cand = INTERNAL_DNS_SPORT_BASE.wrapping_add(next_dns_sport % INTERNAL_DNS_SPORT_SPAN);
                                                    next_dns_sport = next_dns_sport.wrapping_add(1);
                                                    if !pending_proxy_dns.contains_key(&cand) {
                                                        found_sport = Some(cand);
                                                        break;
                                                    }
                                                }
                                                if let Some(sport) = found_sport {
                                                    let query_vec = dns_payload.to_vec();
                                                    let doh_enqueued = doh_client.is_enabled()
                                                        && doh_client.enqueue_query(sport, query_vec.clone());
                                                    pending_proxy_dns.insert(
                                                        sport,
                                                        PendingProxyDns {
                                                            fake_ip: fip,
                                                            dns_payload: query_vec,
                                                            sent_at: Instant::now(),
                                                            retries: 0,
                                                        },
                                                    );
                                                    if doh_enqueued {
                                                        let now_inst = Instant::now();
                                                        let now_ms = now_inst.duration_since(start_instant).as_millis() as i64;
                                                        let (doh_tx_pkts, doh_resps) = doh_client.poll(now_ms, now_inst);
                                                        if let Some(ref mut t) = tunn {
                                                            for dpkt in doh_tx_pkts {
                                                                send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &dpkt);
                                                            }
                                                            for (sport_key, resp_dns) in doh_resps {
                                                                let _ = apply_resolved_proxy_dns(
                                                                    sport_key,
                                                                    &resp_dns,
                                                                    &mut pending_proxy_dns,
                                                                    &mut dnat_v4,
                                                                    &mut dnat_order,
                                                                    &mut dnat_port_v4,
                                                                    &mut fake_to_real_v4,
                                                                    &fake_real_shared,
                                                                    &mut pending_fake_pkts,
                                                                    &mut pending_fake_pkt_total,
                                                                    t,
                                                                    &warp_udp,
                                                                    &cfg,
                                                                    &mut wg_enc_buf,
                                                                    &stats,
                                                                );
                                                            }
                                                        }
                                                    } else {
                                                        let proxy_dns_v4 = allowed_dns_v4.first().copied().unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
                                                        let qpkt = wrap_ipv4_udp(warp_local_v4, proxy_dns_v4, sport, 53, dns_payload);
                                                        if let Some(ref mut t) = tunn {
                                                            send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &qpkt);
                                                        }
                                                    }
                                                } else {
                                                    stats.dns_proxy_timeouts.fetch_add(1, Ordering::Relaxed);
                                                }
                                            }
                                            build_a_response(dns_payload, q.question_end, fip, 60)
                                        } else if q.qtype == 28 && cfg.use_ipv6_fakeip && dns_uses_anytls {
                                            let (fip6, paired_fip4, evicted_fip6, evicted_fip4) = fake_pool.alloc_v6_with_evicted(&q.qname);
                                            if let Some(ev6) = evicted_fip6 {
                                                if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                    dg6.remove(&ev6.octets());
                                                }
                                            }
                                            if let Some(ev) = evicted_fip4 {
                                                let ev_key = u32::from(ev);
                                                if let Some(old_real) = fake_to_real_v4.remove(&ev_key) {
                                                    let old_real_key = u32::from(old_real);
                                                    if dnat_v4.get(&old_real_key) == Some(&ev) {
                                                        dnat_v4.remove(&old_real_key);
                                                    }
                                                }
                                                if let Some(queued) = pending_fake_pkts.remove(&ev_key) {
                                                    pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(queued.len());
                                                }
                                                pending_proxy_dns.retain(|_, p| p.fake_ip != ev);
                                doh_client.retain_queries(|k| pending_proxy_dns.contains_key(&k));
                                                if let Ok(mut g) = fake_real_shared.lock() {
                                                    g.remove(&ev_key);
                                                }
                                                if let Ok(mut dg) = fake_domain_shared.lock() {
                                                    dg.remove(&ev_key);
                                                }
                                                let mut ev_v6 = [0u8; 16];
                                                ev_v6[0] = 0xfd;
                                                ev_v6[1] = 0x00;
                                                ev_v6[2] = 0x01;
                                                ev_v6[3] = 0x98;
                                                ev_v6[4] = 0x00;
                                                ev_v6[5] = 0x18;
                                                ev_v6[12..16].copy_from_slice(&ev_key.to_be_bytes());
                                                if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                    dg6.remove(&ev_v6);
                                                }
                                            }
                                            if let Some(fip4) = paired_fip4 {
                                                if let Ok(mut dg) = fake_domain_shared.lock() {
                                                    dg.insert(u32::from(fip4), q.qname.clone());
                                                }
                                            }
                                            if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                dg6.insert(fip6.octets(), q.qname.clone());
                                            }
                                            build_aaaa_response(dns_payload, q.question_end, fip6, 60)
                                        } else {
                                            build_nodata(dns_payload, q.question_end)
                                        };
                                        let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                        continue;
                                    }
                                    RuleAction::Direct => {
                                        if is_sleeping {
                                            continue;
                                        }
                                        stats.dns_direct_queries.fetch_add(1, Ordering::Relaxed);
                                        let cache_key = (q.qname, q.qtype);
                                        if let Ok(dc) = direct_dns_cache.lock() {
                                            if let Some((cached, ts, ttl_secs)) = dc.peek(&cache_key) {
                                                if ts.elapsed() < Duration::from_secs((*ttl_secs) as u64) && cached.len() >= 2 && dns_payload.len() >= 2 {
                                                    let addrs = extract_a_records(cached);
                                                    if !addrs.is_empty() {
                                                        if let Ok(mut g) = direct_ips.lock() {
                                                            for a in addrs {
                                                                let ip_u32 = u32::from(a);
                                                                let is_new = !g.contains_key(&ip_u32);
                                                                g.insert(ip_u32, ());
                                                                if is_new {
                                                                    stats.direct_route_version.fetch_add(1, Ordering::Relaxed);
                                                                }
                                                            }
                                                        }
                                                    }
                                                    let addrs6 = extract_aaaa_records(cached);
                                                    if !addrs6.is_empty() {
                                                        if let Ok(mut g6) = direct_ips_v6.lock() {
                                                            for a6 in addrs6 {
                                                                g6.insert(a6.octets(), ());
                                                            }
                                                        }
                                                    }
                                                    let mut resp = cached.clone();
                                                    resp[0] = dns_payload[0];
                                                    resp[1] = dns_payload[1];
                                                    let reply = wrap_ipv4_udp(dst_ip, src_ip, dst_port, src_port, &resp);
                                                    tx.send_to_tun(&reply);
                                                    continue;
                                                }
                                            }
                                        }
                                        let Some(&upstream_ip) = direct_dns_ips.first() else {
                                            continue;
                                        };
                                        let secondary_ip: Option<IpAddr> = direct_dns_ips
                                            .iter()
                                            .copied()
                                            .find(|ip| *ip != upstream_ip);
                                        if dns_payload.len() < 12 {
                                            continue;
                                        }
                                        let nat64_primary = if physical_network_is_ipv6_only() {
                                            match upstream_ip {
                                                IpAddr::V4(v4) => Some(synthesize_nat64_v6(std::net::SocketAddrV4::new(v4, 53))),
                                                IpAddr::V6(_) => None,
                                            }
                                        } else {
                                            None
                                        };
                                        enqueue_direct_dns_query(
                                            &direct_dns_inflight_map,
                                            cache_key,
                                            DirectDnsWaiter::V4 {
                                                dst_ip,
                                                src_ip,
                                                dst_port,
                                                src_port,
                                                tx_id: [dns_payload[0], dns_payload[1]],
                                            },
                                            dns_payload.to_vec(),
                                            SocketAddr::from((upstream_ip, 53)),
                                            secondary_ip.map(|ip| SocketAddr::from((ip, 53))),
                                            nat64_primary,
                                            if_index,
                                            cfg.is_global_mode,
                                            cfg.direct_dns_doh_fallback,
                                            Arc::clone(&direct_dns_port53_breaker),
                                            Arc::clone(&tx),
                                            Arc::clone(&direct_ips),
                                            Arc::clone(&direct_ips_v6),
                                            Arc::clone(&stats),
                                            Arc::clone(&error_logs),
                                            Arc::clone(&error_throttle),
                                            Arc::clone(&direct_dns_cache),
                                            Arc::clone(&sleeping_flag),
                                            dns_net_gen_tx.subscribe(),
                                            *dns_net_gen_tx.borrow(),
                                            start_instant,
                                        );
                                        continue;
                                    }
                                }
                            }
                        }
                    }

                    // Deliver established non-SYN lwIP TCP flows directly without re-querying FakeIP/rules.
                    if !is_non_first_frag4 && proto == 6 && pkt.len() >= ihl + 14 {
                        let tcp_flags = pkt[ihl + 13];
                        if (tcp_flags & 0x02) == 0 {
                            let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                            let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                            let fkey = (sport, SocketAddr::from((dst_ip, dport)));
                            let in_lwip = (!cfg.is_global_mode || is_primary_anytls || has_socks5_cfg) && (
                                active_lwip_flows.lock().map(|g| g.contains_key(&fkey)).unwrap_or(false)
                                || anytls_flow_map.lock().map(|g| g.contains_key(&fkey)).unwrap_or(false)
                                || direct_flow_set.lock().map(|g| g.contains_key(&fkey)).unwrap_or(false)
                                || socks5_flow_set.lock().map(|g| g.contains_key(&fkey)).unwrap_or(false)
                            );
                            if in_lwip {
                                if let Some(ref ltx) = lwip_tx {
                                    let _ = ltx.try_send(pkt);
                                }
                                continue;
                            }
                        }
                    }

                    let (effective_action, requested_outbound, fallback_policy) = if cfg.is_global_mode {
                        (RuleAction::Proxy, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                    } else if FakeIpPool::is_fake_v4(dst_ip) {
                        if let Some(dom) = fake_pool.lookup_v4(dst_ip) {
                            let d = rules.match_domain_decision(dom);
                            let forced_out = if !is_primary_anytls
                                && dom.eq_ignore_ascii_case("www.cloudflare.com")
                            {
                                0u16
                            } else {
                                d.outbound_id
                            };
                            // P2-14: Already-allocated Fake-IP cannot be direct-dialed after a rule hot-reload.
                            let safe_act = if d.action == RuleAction::Direct { RuleAction::Proxy } else { d.action };
                            (safe_act, forced_out, d.fallback)
                        } else {
                            (RuleAction::Proxy, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                        }
                    } else if !is_primary_anytls && dst_ip == Ipv4Addr::new(1, 1, 1, 1) {
                        (RuleAction::Proxy, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                    } else {
                        let d = rules.match_ip_decision(IpAddr::V4(dst_ip));
                        if d.match_kind == "final" && direct_ips.lock().map(|g| g.contains_key(&u32::from(dst_ip))).unwrap_or(false) {
                            (RuleAction::Direct, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                        } else {
                            (d.action, d.outbound_id, d.fallback)
                        }
                    };

                    if effective_action == RuleAction::Reject {
                        continue;
                    }

                    let (resolved_slot, resolved_is_anytls) = if effective_action == RuleAction::Proxy {
                        let resolved = match outbound_pool.lock() {
                            Ok(pool) => match pool.resolve_outbound(requested_outbound, fallback_policy) {
                                Ok(s) => {
                                    let is_at = pool
                                        .get(s)
                                        .map(|e| matches!(e.backend, OutboundBackend::AnyTls { .. }))
                                        .unwrap_or(false);
                                    Some((s, is_at))
                                }
                                Err(OutboundResolveError::PinnedOutboundUnavailable(_))
                                | Err(OutboundResolveError::NoPrimaryConfigured) => None,
                            },
                            Err(_) => Some((0, false)),
                        };
                        let Some(pair) = resolved else {
                            continue;
                        };
                        pair
                    } else {
                        (0, false)
                    };

                    let socks5_active = !resolved_is_anytls && has_socks5_cfg;
                    if (effective_action == RuleAction::Direct
                        || (effective_action == RuleAction::Proxy && (resolved_is_anytls || socks5_active)))
                        && !is_non_first_frag4
                        && proto == 6
                    {
                        if pkt.len() >= ihl + 14 {
                            let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                            let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                            let tcp_flags = pkt[ihl + 13];
                            if (tcp_flags & 0x02) != 0 {
                                if effective_action == RuleAction::Proxy {
                                    if resolved_is_anytls {
                                        if resolved_slot == 0 {
                                            stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                        }
                                        if let Ok(mut am) = anytls_flow_map.lock() {
                                            am.insert((sport, SocketAddr::from((dst_ip, dport))), resolved_slot);
                                        }
                                    } else if socks5_active {
                                        if let Ok(mut fs) = socks5_flow_set.lock() {
                                            fs.insert((sport, SocketAddr::from((dst_ip, dport))), ());
                                        }
                                    }
                                } else if effective_action == RuleAction::Direct {
                                    if let Ok(mut ds) = direct_flow_set.lock() {
                                        ds.insert((sport, SocketAddr::from((dst_ip, dport))), ());
                                    }
                                }
                            }
                        }
                        if let Some(ref ltx) = lwip_tx {
                            let _ = ltx.try_send(pkt);
                        }
                        continue;
                    }

                    // Strict AnyTLS UDP isolation [A-05]: proxy UDP bound to an AnyTLS outbound NEVER
                    // falls through to WireGuard encapsulation or pending_fake_pkts.
                    if effective_action == RuleAction::Proxy
                        && resolved_is_anytls
                        && !is_non_first_frag4
                        && proto == 17
                        && pkt.len() >= ihl + 8
                    {
                        let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                        let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        match decide_anytls_udp_action(quic_policy, dport) {
                            AnyTlsUdpAction::IcmpPortUnreachable => {
                                uot_mgr.record_icmp443_reject(resolved_slot);
                                if let Some(icmp) = wrap_ipv4_icmp_port_unreach(&pkt) {
                                    tx.send_to_tun(&icmp);
                                }
                            }
                            AnyTlsUdpAction::SendViaUot => {
                                let target = if FakeIpPool::is_fake_v4(dst_ip) {
                                    if let Some(dom) = fake_pool.lookup_v4(dst_ip) {
                                        TargetAddr::Domain(dom.to_string(), dport)
                                    } else {
                                        continue;
                                    }
                                } else {
                                    TargetAddr::V4(dst_ip, dport)
                                };
                                let skip_dial = uot_mgr.will_skip_dial(
                                    resolved_slot,
                                    IpAddr::V4(src_ip),
                                    sport,
                                    IpAddr::V4(dst_ip),
                                    dport,
                                );
                                let maybe_pool_breaker = outbound_pool.lock().ok().and_then(|p| {
                                    if skip_dial {
                                        p.get(resolved_slot).and_then(|s| match &s.backend {
                                            OutboundBackend::AnyTls { pool } => {
                                                Some((Arc::clone(pool), Arc::clone(&s.breaker), None))
                                            }
                                            _ => None,
                                        })
                                    } else {
                                        p.acquire(resolved_slot).and_then(|(s, tok)| match &s.backend {
                                            OutboundBackend::AnyTls { pool } => {
                                                Some((Arc::clone(pool), Arc::clone(&s.breaker), tok))
                                            }
                                            _ => {
                                                s.breaker.release_probe(tok);
                                                None
                                            }
                                        })
                                    }
                                });
                                if let Some((pool, breaker, probe_token)) = maybe_pool_breaker {
                                    let payload = pkt[ihl + 8..].to_vec();
                                    let payload_len = payload.len() as u64;
                                    let tx_uot = Arc::clone(&tx);
                                    if uot_mgr.send_packet(
                                        resolved_slot,
                                        pool,
                                        Some(breaker),
                                        probe_token,
                                        IpAddr::V4(src_ip),
                                        sport,
                                        IpAddr::V4(dst_ip),
                                        dport,
                                        target,
                                        payload,
                                        move |rep_src_ip, rep_src_port, rep_dst_ip, rep_dst_port, data| {
                                            if data.len() <= 65_507 {
                                                if let (IpAddr::V4(s4), IpAddr::V4(d4)) = (rep_src_ip, rep_dst_ip) {
                                                    let reply = wrap_ipv4_udp(s4, d4, rep_src_port, rep_dst_port, data);
                                                    tx_uot.send_to_tun(&reply);
                                                }
                                            }
                                        },
                                    ) {
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.tx_bytes.fetch_add(payload_len, Ordering::Relaxed);
                                        if resolved_slot == 0 {
                                            stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                            stats.proxy_tx_bytes.fetch_add(payload_len, Ordering::Relaxed);
                                        }
                                    } else {
                                        stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                                        if dport == 443 && uot_mgr.is_dropped(resolved_slot) {
                                            uot_mgr.record_icmp443_reject(resolved_slot);
                                            if let Some(icmp) = wrap_ipv4_icmp_port_unreach(&pkt) {
                                                tx.send_to_tun(&icmp);
                                            }
                                        }
                                    }
                                }
                            }
                            AnyTlsUdpAction::Drop => {}
                        }
                        continue;
                    }

                    // Fast-reject QUIC (UDP/443) for SOCKS5 TCP-only double-hop as well.
                    if effective_action == RuleAction::Proxy
                        && socks5_active
                        && !is_non_first_frag4
                        && proto == 17
                        && pkt.len() >= ihl + 8
                    {
                        let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        if dport == 443 {
                            if let Some(icmp) = wrap_ipv4_icmp_port_unreach(&pkt) {
                                tx.send_to_tun(&icmp);
                            }
                        }
                        // P2-17: Drop all proxy UDP in SOCKS5 TCP-only mode to prevent non-443 UDP bleed.
                        continue;
                    }

                    if effective_action == RuleAction::Direct && !is_non_first_frag4 && proto == 17 && pkt.len() >= ihl + 8 {
                        let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                        let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        let key = (IpAddr::V4(src_ip), sport, IpAddr::V4(dst_ip), dport);
                        let payload = &pkt[ihl + 8..];
                        if udp_nat.get(&key).map(|e| e.abort_handle.is_finished()).unwrap_or(false) {
                            udp_nat.remove(&key);
                        }
                        let now_ms = start_instant.elapsed().as_millis() as u64;
                        if let Some(entry) = udp_nat.get_mut(&key) {
                            entry.last_used_ms.store(now_ms, Ordering::Relaxed);
                            let _ = entry.sock.try_send(payload);
                        } else {
                            evict_udp_nat_if_full(&mut udp_nat, MAX_UDP_NAT_SESSIONS, now_ms);
                            if udp_nat.len() < MAX_UDP_NAT_SESSIONS {
                            if let Ok(sock) = connect_direct_udp(SocketAddr::from((dst_ip, dport)), if_index, cfg.is_global_mode).await {
                                let sock_arc = Arc::new(sock);
                                let _ = sock_arc.try_send(payload);
                                let tx_udp = Arc::clone(&tx);
                                let mut udp_cancel_rx = tcp_gen_tx.subscribe();
                                let sock_recv = Arc::clone(&sock_arc);
                                let last_used_ms = Arc::new(AtomicU64::new(now_ms));
                                let last_used_recv = Arc::clone(&last_used_ms);
                                let jh = tokio::task::spawn_local(async move {
                                    let mut buf = [0u8; 4096];
                                    loop {
                                        tokio::select! {
                                            biased;
                                            _ = udp_cancel_rx.changed() => break,
                                            res = tokio::time::timeout(Duration::from_secs(60), sock_recv.recv(&mut buf)) => {
                                                match res {
                                                    Ok(Ok(n)) if n > 0 => {
                                                        last_used_recv.store(start_instant.elapsed().as_millis() as u64, Ordering::Relaxed);
                                                        let reply = wrap_ipv4_udp(dst_ip, src_ip, dport, sport, &buf[..n]);
                                                        tx_udp.send_to_tun(&reply);
                                                    }
                                                    _ => break,
                                                }
                                            }
                                        }
                                    }
                                });
                                udp_nat.insert(key, UdpNatEntry { sock: sock_arc, last_used_ms, abort_handle: jh.abort_handle() });
                            }
                            } else {
                                stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }

                    // Drop non-TCP/UDP packets (ICMP, other protos) routed to Direct / AnyTLS / SOCKS5
                    // so they never leak into the WireGuard tunnel.
                    if effective_action == RuleAction::Direct || resolved_is_anytls || socks5_active {
                        continue;
                    }

                    // Rewrite FakeIP -> RealIP before WireGuard encapsulation
                    if FakeIpPool::is_fake_v4(dst_ip) {
                        let fkey = u32::from(dst_ip);
                        if let Some(&real_ip) = fake_to_real_v4.get(&fkey) {
                            if let Some((sport, dport)) = extract_v4_ports(&pkt) {
                                dnat_port_v4.insert((u32::from(real_ip), dport, sport), dst_ip);
                            }
                            rewrite_ipv4_addr(&mut pkt, None, Some(real_ip));
                        } else {
                            if is_sleeping {
                                continue;
                            }
                            let Some(dom) = fake_pool.lookup_v4(dst_ip).map(|s| s.to_string()) else {
                                // Stale FakeIP from a prior tunnel session (e.g. AnyTLS <-> WARP switch):
                                // actively reject with TCP RST or ICMP Port Unreachable so apps immediately
                                // re-resolve DNS instead of hanging on SYN timeout or inflating udp_nat_drops.
                                if !is_non_first_frag4 {
                                    if proto == 6 {
                                        if let Some(rst) = build_tcp_rst_packet(&pkt) {
                                            tx.send_to_tun(&rst);
                                        }
                                    } else if proto == 17 {
                                        if let Some(icmp) = wrap_ipv4_icmp_port_unreach(&pkt) {
                                            tx.send_to_tun(&icmp);
                                        }
                                    }
                                }
                                continue;
                            };
                            if pending_fake_pkt_total < MAX_PENDING_FAKE_TOTAL {
                                let q = pending_fake_pkts.entry(fkey).or_insert_with(VecDeque::new);
                                if q.len() < MAX_PENDING_FAKE_PER_IP {
                                    q.push_back(pkt);
                                    pending_fake_pkt_total += 1;
                                } else {
                                    stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                            }
                            if !is_primary_anytls
                                && !pending_proxy_dns.values().any(|p| p.fake_ip == dst_ip)
                            {
                                {
                                    let mut found_sport: Option<u16> = None;
                                    for _ in 0..INTERNAL_DNS_SPORT_SPAN {
                                        let cand = INTERNAL_DNS_SPORT_BASE.wrapping_add(next_dns_sport % INTERNAL_DNS_SPORT_SPAN);
                                        next_dns_sport = next_dns_sport.wrapping_add(1);
                                        if !pending_proxy_dns.contains_key(&cand) {
                                            found_sport = Some(cand);
                                            break;
                                        }
                                    }
                                    if let Some(sport) = found_sport {
                                        if let Some(dns_query) = build_a_dns_query(&dom, sport) {
                                            stats.dns_proxy_queries.fetch_add(1, Ordering::Relaxed);
                                            let doh_enqueued = doh_client.is_enabled()
                                                && doh_client.enqueue_query(sport, dns_query.clone());
                                            pending_proxy_dns.insert(
                                                sport,
                                                PendingProxyDns {
                                                    fake_ip: dst_ip,
                                                    dns_payload: dns_query,
                                                    sent_at: Instant::now(),
                                                    retries: 0,
                                                },
                                            );
                                            if doh_enqueued {
                                                let now_inst = Instant::now();
                                                let now_ms = now_inst.duration_since(start_instant).as_millis() as i64;
                                                let (doh_tx_pkts, doh_resps) = doh_client.poll(now_ms, now_inst);
                                                if let Some(ref mut t) = tunn {
                                                    for dpkt in doh_tx_pkts {
                                                        send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &dpkt);
                                                    }
                                                    for (sport_key, resp_dns) in doh_resps {
                                                        let _ = apply_resolved_proxy_dns(
                                                            sport_key,
                                                            &resp_dns,
                                                            &mut pending_proxy_dns,
                                                            &mut dnat_v4,
                                                            &mut dnat_order,
                                                            &mut dnat_port_v4,
                                                            &mut fake_to_real_v4,
                                                            &fake_real_shared,
                                                            &mut pending_fake_pkts,
                                                            &mut pending_fake_pkt_total,
                                                            t,
                                                            &warp_udp,
                                                            &cfg,
                                                            &mut wg_enc_buf,
                                                            &stats,
                                                        );
                                                    }
                                                }
                                            } else if let Some(pe) = pending_proxy_dns.get(&sport) {
                                                let proxy_dns_v4 = allowed_dns_v4.first().copied().unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
                                                let qpkt = wrap_ipv4_udp(warp_local_v4, proxy_dns_v4, sport, 53, &pe.dns_payload);
                                                if let Some(ref mut t) = tunn {
                                                    send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &qpkt);
                                                }
                                            }
                                        }
                                    } else {
                                        stats.dns_proxy_timeouts.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            continue;
                        }
                    }

                    if is_sleeping {
                        continue;
                    }
                    let mut trigger_auto_rebind = false;
                    let mut drop_dead_udp = false;
                    if !is_primary_anytls && warp_udp.is_none() {
                        stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.proxy_tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        if !rebind_in_flight && last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                            trigger_auto_rebind = true;
                        }
                    }
                    if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                        clamp_tcp_syn_mss(&mut pkt, cfg.mtu);
                        match t.encapsulate(&pkt, &mut wg_enc_buf) {
                            TunnResult::WriteToNetwork(enc) => {
                                stamp_reserved(enc, cfg.reserved);
                                if cfg.is_awg && enc.first() == Some(&1) {
                                    send_awg_handshake_preamble_try(sock, true, &cfg.awg_i1_preset);
                                }
                                if let Err(ref e) = sock.try_send(enc) {
                                    if e.kind() == std::io::ErrorKind::WouldBlock {
                                        if is_wg_control_packet(enc) {
                                            spawn_wg_handshake_retry(sock, enc, Some(&stats));
                                        }
                                        continue;
                                    }
                                    stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", format!("send: {e}"));
                                    if is_interface_send_error(e) {
                                        let step: u32 = if matches!(e.raw_os_error(), Some(libc::EADDRNOTAVAIL) | Some(libc::EPIPE) | Some(libc::ENETDOWN) | Some(libc::ENETUNREACH)) { 2 } else { 1 };
                                        udp_send_err_streak = udp_send_err_streak.saturating_add(step);
                                        if udp_send_err_streak >= 2 {
                                            drop_dead_udp = true;
                                            invalidate_nat64_cache();
                                            if last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                                                trigger_auto_rebind = true;
                                            }
                                        }
                                    }
                                } else {
                                    udp_send_err_streak = 0;
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                                    stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.proxy_tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                                }
                            }
                            TunnResult::Err(ref e) => {
                                if matches!(e, WireGuardError::ConnectionExpired) {
                                    stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.proxy_tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                    if last_expired_handshake.elapsed() >= Duration::from_secs(2) {
                                        last_expired_handshake = Instant::now();
                                        if !rebind_in_flight && last_auto_rebind.elapsed() >= Duration::from_secs(5) {
                                            trigger_auto_rebind = true;
                                        } else {
                                            stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                            push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                                            let mut hs = [0u8; 256];
                                            if let TunnResult::WriteToNetwork(hpkt) = t.format_handshake_initiation(&mut hs, true) {
                                                send_awg_handshake_preamble_try(sock, cfg.is_awg, &cfg.awg_i1_preset);
                                                stamp_reserved(hpkt, cfg.reserved);
                                                match sock.try_send(hpkt) {
                                                    Ok(_) => {
                                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                                    }
                                                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                                        spawn_wg_handshake_retry(sock, hpkt, Some(&stats));
                                                    }
                                                    Err(_) => {}
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                                }
                            }
                            TunnResult::Done => {
                                stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.proxy_tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                    if drop_dead_udp {
                        warp_udp = None;
                    }
                    if trigger_auto_rebind && !rebind_in_flight {
                        udp_send_err_streak = 0;
                        last_auto_rebind = Instant::now();
                        if let Some(addr) = parse_endpoint_socket_addr(&cfg.endpoint_host, cfg.endpoint_port) {
                            rebind_seq = rebind_seq.wrapping_add(1);
                            rebind_in_flight = true;
                            spawn_async_tunnel_rebind(rebind_tx.clone(), rebind_seq, addr, if_index, cfg.clone(), "send/expiry", None);
                        }
                    }
                } else if ver == 6 && pkt.len() >= 40 {
                    let (proto6, l4_off6, is_non_first_frag6) =
                        crate::dnat::parse_ipv6_l4(&pkt).unwrap_or((pkt[6], 40, false));
                    let src_ip6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap_or([0; 16]));
                    let dst_ip6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap_or([0; 16]));

                    // P1-13: Block external IPv6 TCP/53 and DoT TCP/853 whenever block_external_dns is enabled,
                    // and actively RST IPv6 TCP/53 when split DNS / FakeIP is active so TCP fallback cannot bypass rules.
                    if !is_non_first_frag6 && proto6 == 6 && pkt.len() >= l4_off6 + 4 {
                        let dst_port = u16::from_be_bytes([pkt[l4_off6 + 2], pkt[l4_off6 + 3]]);
                        if cfg.block_external_dns
                            && (dst_port == 53 || dst_port == 853)
                            && !allowed_dns_v6.contains(&dst_ip6)
                        {
                            record_routing_log(&logs, &stats, &dst_ip6.to_string(), "reject", "ext-dns-tcp6");
                            if let Some(rst) = build_tcp_rst_packet(&pkt) {
                                tx.send_to_tun(&rst);
                            }
                            continue;
                        }
                        if dst_port == 53 {
                            if !cfg.is_global_mode || is_primary_anytls || has_socks5_cfg {
                                record_routing_log(&logs, &stats, &dst_ip6.to_string(), "reject", "dns-tcp6-rst");
                                if let Some(rst) = build_tcp_rst_packet(&pkt) {
                                    tx.send_to_tun(&rst);
                                }
                                continue;
                            }
                        }
                    }

                    if !is_non_first_frag6 && proto6 == 17 && pkt.len() >= l4_off6 + 8 {
                        let src_port = u16::from_be_bytes([pkt[l4_off6], pkt[l4_off6 + 1]]);
                        let dst_port = u16::from_be_bytes([pkt[l4_off6 + 2], pkt[l4_off6 + 3]]);
                        if (dst_port == 53 || dst_port == 853) && cfg.block_external_dns {
                            let is_allowed = allowed_dns_v6.contains(&dst_ip6);
                            if !is_allowed {
                                if dst_port == 53 {
                                    let dns_payload = &pkt[l4_off6 + 8..];
                                    if let Some(q) = parse_dns_question(dns_payload) {
                                        record_routing_log(&logs, &stats, &q.qname, "reject", "ext-dns");
                                        let resp = build_refused(dns_payload, q.question_end);
                                        let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                    }
                                } else {
                                    record_routing_log(&logs, &stats, &dst_ip6.to_string(), "reject", "ext-dns-udp853");
                                }
                                continue;
                            }
                        }
                        if dst_port == 53 && (!cfg.is_global_mode || is_primary_anytls || has_socks5_cfg) {
                            let dns_payload = &pkt[l4_off6 + 8..];
                            if let Some(q) = parse_dns_question(dns_payload) {
                                let is_local_bypass = {
                                    let qlow = q.qname.as_str();
                                    qlow == "localhost"
                                        || qlow.ends_with(".local")
                                        || qlow.ends_with(".localhost")
                                        || qlow == "captive.apple.com"
                                };
                                let has_valid_direct_dns = !direct_dns_ips.is_empty();
                                let (mut action, dns_outbound, dns_fallback, mtype) = if cfg.is_global_mode {
                                    (RuleAction::Proxy, 0u16, RuleFallbackPolicy::FallbackToPrimary, "global")
                                } else if is_local_bypass && has_valid_direct_dns {
                                    (RuleAction::Direct, 0u16, RuleFallbackPolicy::FallbackToPrimary, "local-bypass")
                                } else {
                                    let d = rules.match_domain_decision(&q.qname);
                                    let forced_out = if !is_primary_anytls
                                        && q.qname.eq_ignore_ascii_case("www.cloudflare.com")
                                    {
                                        0u16
                                    } else {
                                        d.outbound_id
                                    };
                                    (d.action, forced_out, d.fallback, d.match_kind)
                                };
                                // P1-14: In strict privacy mode (no valid direct DNS configured), never leak plaintext DNS.
                                if action == RuleAction::Direct && !has_valid_direct_dns {
                                    action = RuleAction::Proxy;
                                }
                                record_routing_log(&logs, &stats, &q.qname, action.label(), mtype);
                                match action {
                                    RuleAction::Reject => {
                                        let resp = build_nxdomain(dns_payload, q.question_end);
                                        let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                        continue;
                                    }
                                    RuleAction::Proxy => {
                                        let resolved_dns_outbound = outbound_pool.lock().ok().map(|pool| {
                                            pool.resolve_outbound(dns_outbound, dns_fallback).map(|id| {
                                                pool.get(id)
                                                    .map(|s| matches!(s.backend, OutboundBackend::AnyTls { .. }))
                                                    .unwrap_or(false)
                                            })
                                        });
                                        let dns_uses_anytls = match resolved_dns_outbound {
                                            Some(Ok(is_anytls)) => is_anytls,
                                            Some(Err(_)) => {
                                                let resp = build_refused(dns_payload, q.question_end);
                                                let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dst_port, src_port, &resp);
                                                tx.send_to_tun(&reply);
                                                continue;
                                            }
                                            None => false,
                                        };
                                        let resp = if q.qtype == 1 {
                                            let (fip, evicted_fip) = fake_pool.alloc_v4_with_evicted(&q.qname);
                                            if let Some(ev) = evicted_fip {
                                                let ev_key = u32::from(ev);
                                                if let Some(old_real) = fake_to_real_v4.remove(&ev_key) {
                                                    let old_real_key = u32::from(old_real);
                                                    if dnat_v4.get(&old_real_key) == Some(&ev) {
                                                        dnat_v4.remove(&old_real_key);
                                                    }
                                                }
                                                if let Some(queued) = pending_fake_pkts.remove(&ev_key) {
                                                    pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(queued.len());
                                                }
                                                pending_proxy_dns.retain(|_, p| p.fake_ip != ev);
                                doh_client.retain_queries(|k| pending_proxy_dns.contains_key(&k));
                                                if let Ok(mut g) = fake_real_shared.lock() {
                                                    g.remove(&ev_key);
                                                }
                                                if let Ok(mut dg) = fake_domain_shared.lock() {
                                                    dg.remove(&ev_key);
                                                }
                                                let mut ev_v6 = [0u8; 16];
                                                ev_v6[0] = 0xfd;
                                                ev_v6[1] = 0x00;
                                                ev_v6[2] = 0x01;
                                                ev_v6[3] = 0x98;
                                                ev_v6[4] = 0x00;
                                                ev_v6[5] = 0x18;
                                                ev_v6[12..16].copy_from_slice(&ev_key.to_be_bytes());
                                                if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                    dg6.remove(&ev_v6);
                                                }
                                            }
                                            if let Ok(mut dg) = fake_domain_shared.lock() {
                                                dg.insert(u32::from(fip), q.qname.clone());
                                            }
                                            if dns_uses_anytls || has_socks5_cfg {
                                                stats.dns_proxy_queries.fetch_add(1, Ordering::Relaxed);
                                            } else if !fake_to_real_v4.contains_key(&u32::from(fip))
                                                && !pending_proxy_dns.values().any(|p| p.fake_ip == fip)
                                            {
                                                stats.dns_proxy_queries.fetch_add(1, Ordering::Relaxed);
                                                let mut found_sport: Option<u16> = None;
                                                for _ in 0..INTERNAL_DNS_SPORT_SPAN {
                                                    let cand = INTERNAL_DNS_SPORT_BASE.wrapping_add(next_dns_sport % INTERNAL_DNS_SPORT_SPAN);
                                                    next_dns_sport = next_dns_sport.wrapping_add(1);
                                                    if !pending_proxy_dns.contains_key(&cand) {
                                                        found_sport = Some(cand);
                                                        break;
                                                    }
                                                }
                                                if let Some(sport) = found_sport {
                                                    let query_vec = dns_payload.to_vec();
                                                    let doh_enqueued = doh_client.is_enabled()
                                                        && doh_client.enqueue_query(sport, query_vec.clone());
                                                    pending_proxy_dns.insert(
                                                        sport,
                                                        PendingProxyDns {
                                                            fake_ip: fip,
                                                            dns_payload: query_vec,
                                                            sent_at: Instant::now(),
                                                            retries: 0,
                                                        },
                                                    );
                                                    if doh_enqueued {
                                                        let now_inst = Instant::now();
                                                        let now_ms = now_inst.duration_since(start_instant).as_millis() as i64;
                                                        let (doh_tx_pkts, doh_resps) = doh_client.poll(now_ms, now_inst);
                                                        if let Some(ref mut t) = tunn {
                                                            for dpkt in doh_tx_pkts {
                                                                send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &dpkt);
                                                            }
                                                            for (sport_key, resp_dns) in doh_resps {
                                                                let _ = apply_resolved_proxy_dns(
                                                                    sport_key,
                                                                    &resp_dns,
                                                                    &mut pending_proxy_dns,
                                                                    &mut dnat_v4,
                                                                    &mut dnat_order,
                                                                    &mut dnat_port_v4,
                                                                    &mut fake_to_real_v4,
                                                                    &fake_real_shared,
                                                                    &mut pending_fake_pkts,
                                                                    &mut pending_fake_pkt_total,
                                                                    t,
                                                                    &warp_udp,
                                                                    &cfg,
                                                                    &mut wg_enc_buf,
                                                                    &stats,
                                                                );
                                                            }
                                                        }
                                                    } else {
                                                        let proxy_dns_v4 = allowed_dns_v4.first().copied().unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
                                                        let qpkt = wrap_ipv4_udp(warp_local_v4, proxy_dns_v4, sport, 53, dns_payload);
                                                        if let Some(ref mut t) = tunn {
                                                            send_warp_raw_pkt_tunn(t, &warp_udp, &cfg, &mut wg_enc_buf, &stats, &qpkt);
                                                        }
                                                    }
                                                } else {
                                                    stats.dns_proxy_timeouts.fetch_add(1, Ordering::Relaxed);
                                                }
                                            }
                                            build_a_response(dns_payload, q.question_end, fip, 60)
                                        } else if q.qtype == 28 && cfg.use_ipv6_fakeip && dns_uses_anytls {
                                            let (fip6, paired_fip4, evicted_fip6, evicted_fip4) = fake_pool.alloc_v6_with_evicted(&q.qname);
                                            if let Some(ev6) = evicted_fip6 {
                                                if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                    dg6.remove(&ev6.octets());
                                                }
                                            }
                                            if let Some(ev) = evicted_fip4 {
                                                let ev_key = u32::from(ev);
                                                if let Some(old_real) = fake_to_real_v4.remove(&ev_key) {
                                                    let old_real_key = u32::from(old_real);
                                                    if dnat_v4.get(&old_real_key) == Some(&ev) {
                                                        dnat_v4.remove(&old_real_key);
                                                    }
                                                }
                                                if let Some(queued) = pending_fake_pkts.remove(&ev_key) {
                                                    pending_fake_pkt_total = pending_fake_pkt_total.saturating_sub(queued.len());
                                                }
                                                pending_proxy_dns.retain(|_, p| p.fake_ip != ev);
                                doh_client.retain_queries(|k| pending_proxy_dns.contains_key(&k));
                                                if let Ok(mut g) = fake_real_shared.lock() {
                                                    g.remove(&ev_key);
                                                }
                                                if let Ok(mut dg) = fake_domain_shared.lock() {
                                                    dg.remove(&ev_key);
                                                }
                                                let mut ev_v6 = [0u8; 16];
                                                ev_v6[0] = 0xfd;
                                                ev_v6[1] = 0x00;
                                                ev_v6[2] = 0x01;
                                                ev_v6[3] = 0x98;
                                                ev_v6[4] = 0x00;
                                                ev_v6[5] = 0x18;
                                                ev_v6[12..16].copy_from_slice(&ev_key.to_be_bytes());
                                                if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                    dg6.remove(&ev_v6);
                                                }
                                            }
                                            if let Some(fip4) = paired_fip4 {
                                                if let Ok(mut dg) = fake_domain_shared.lock() {
                                                    dg.insert(u32::from(fip4), q.qname.clone());
                                                }
                                            }
                                            if let Ok(mut dg6) = fake_domain_v6_shared.lock() {
                                                dg6.insert(fip6.octets(), q.qname.clone());
                                            }
                                            build_aaaa_response(dns_payload, q.question_end, fip6, 60)
                                        } else {
                                            build_nodata(dns_payload, q.question_end)
                                        };
                                        let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dst_port, src_port, &resp);
                                        tx.send_to_tun(&reply);
                                        continue;
                                    }
                                    RuleAction::Direct => {
                                        if is_sleeping {
                                            continue;
                                        }
                                        stats.dns_direct_queries.fetch_add(1, Ordering::Relaxed);
                                        let cache_key = (q.qname, q.qtype);
                                        if let Ok(dc) = direct_dns_cache.lock() {
                                            if let Some((cached, ts, ttl_secs)) = dc.peek(&cache_key) {
                                                if ts.elapsed() < Duration::from_secs((*ttl_secs) as u64) && cached.len() >= 2 && dns_payload.len() >= 2 {
                                                    let addrs = extract_a_records(cached);
                                                    if !addrs.is_empty() {
                                                        if let Ok(mut g) = direct_ips.lock() {
                                                            for a in addrs {
                                                                let ip_u32 = u32::from(a);
                                                                let is_new = !g.contains_key(&ip_u32);
                                                                g.insert(ip_u32, ());
                                                                if is_new {
                                                                    stats.direct_route_version.fetch_add(1, Ordering::Relaxed);
                                                                }
                                                            }
                                                        }
                                                    }
                                                    let addrs6 = extract_aaaa_records(cached);
                                                    if !addrs6.is_empty() {
                                                        if let Ok(mut g6) = direct_ips_v6.lock() {
                                                            for a6 in addrs6 {
                                                                g6.insert(a6.octets(), ());
                                                            }
                                                        }
                                                    }
                                                    let mut resp = cached.clone();
                                                    resp[0] = dns_payload[0];
                                                    resp[1] = dns_payload[1];
                                                    let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dst_port, src_port, &resp);
                                                    tx.send_to_tun(&reply);
                                                    continue;
                                                }
                                            }
                                        }
                                        if direct_dns_ips.is_empty() {
                                            continue;
                                        }
                                        const ALI_DNS_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1));
                                        const DNSPOD_DNS_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2402, 0x4e00, 0, 0, 0, 0, 0, 0));
                                        let has_v6 = direct_dns_ips.iter().any(|ip| ip.is_ipv6());
                                        let prepend_ali6 = !has_v6 && direct_dns_ips.contains(&IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)));
                                        let append_dnspod6 = !has_v6 && direct_dns_ips.contains(&IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)));
                                        let primary_up: IpAddr = if prepend_ali6 {
                                            ALI_DNS_V6
                                        } else {
                                            direct_dns_ips[0]
                                        };
                                        let secondary_up: Option<IpAddr> = direct_dns_ips
                                            .iter()
                                            .copied()
                                            .chain(append_dnspod6.then_some(DNSPOD_DNS_V6))
                                            .find(|ip| *ip != primary_up);
                                        if dns_payload.len() < 12 {
                                            continue;
                                        }
                                        enqueue_direct_dns_query(
                                            &direct_dns_inflight_map,
                                            cache_key,
                                            DirectDnsWaiter::V6 {
                                                dst_ip: dst_ip6,
                                                src_ip: src_ip6,
                                                dst_port,
                                                src_port,
                                                tx_id: [dns_payload[0], dns_payload[1]],
                                            },
                                            dns_payload.to_vec(),
                                            SocketAddr::from((primary_up, 53)),
                                            secondary_up.map(|ip| SocketAddr::from((ip, 53))),
                                            None,
                                            if_index,
                                            cfg.is_global_mode,
                                            cfg.direct_dns_doh_fallback,
                                            Arc::clone(&direct_dns_port53_breaker),
                                            Arc::clone(&tx),
                                            Arc::clone(&direct_ips),
                                            Arc::clone(&direct_ips_v6),
                                            Arc::clone(&stats),
                                            Arc::clone(&error_logs),
                                            Arc::clone(&error_throttle),
                                            Arc::clone(&direct_dns_cache),
                                            Arc::clone(&sleeping_flag),
                                            dns_net_gen_tx.subscribe(),
                                            *dns_net_gen_tx.borrow(),
                                            start_instant,
                                        );
                                        continue;
                                    }
                                }
                            }
                        }
                    }

                    // Deliver established non-SYN IPv6 lwIP TCP flows directly without re-querying FakeIP/rules.
                    if !is_non_first_frag6 && proto6 == 6 && pkt.len() >= l4_off6 + 14 {
                        let tcp_flags = pkt[l4_off6 + 13];
                        if (tcp_flags & 0x02) == 0 {
                            let sport = u16::from_be_bytes([pkt[l4_off6], pkt[l4_off6 + 1]]);
                            let dport = u16::from_be_bytes([pkt[l4_off6 + 2], pkt[l4_off6 + 3]]);
                            let fkey = (sport, SocketAddr::from((dst_ip6, dport)));
                            let in_lwip = (!cfg.is_global_mode || is_primary_anytls || has_socks5_cfg) && (
                                active_lwip_flows.lock().map(|g| g.contains_key(&fkey)).unwrap_or(false)
                                || anytls_flow_map.lock().map(|g| g.contains_key(&fkey)).unwrap_or(false)
                                || direct_flow_set.lock().map(|g| g.contains_key(&fkey)).unwrap_or(false)
                                || socks5_flow_set.lock().map(|g| g.contains_key(&fkey)).unwrap_or(false)
                            );
                            if in_lwip {
                                if let Some(ref ltx) = lwip_tx {
                                    let _ = ltx.try_send(pkt);
                                }
                                continue;
                            }
                        }
                    }

                    let (effective_action6, requested_outbound6, fallback_policy6) = if cfg.is_global_mode {
                        (RuleAction::Proxy, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                    } else if FakeIpPool::is_fake_v6(dst_ip6) {
                        if let Some(dom) = fake_pool.lookup_v6(dst_ip6) {
                            let d = rules.match_domain_decision(dom);
                            let forced_out = if !is_primary_anytls
                                && dom.eq_ignore_ascii_case("www.cloudflare.com")
                            {
                                0u16
                            } else {
                                d.outbound_id
                            };
                            let safe_act = if d.action == RuleAction::Direct { RuleAction::Proxy } else { d.action };
                            (safe_act, forced_out, d.fallback)
                        } else {
                            (RuleAction::Proxy, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                        }
                    } else {
                        let d = rules.match_ip_decision(IpAddr::V6(dst_ip6));
                        if d.match_kind == "final"
                            && direct_ips_v6.lock().map(|g| g.contains_key(&dst_ip6.octets())).unwrap_or(false)
                        {
                            (RuleAction::Direct, 0u16, RuleFallbackPolicy::FallbackToPrimary)
                        } else {
                            (d.action, d.outbound_id, d.fallback)
                        }
                    };

                    if effective_action6 == RuleAction::Reject {
                        continue;
                    }

                    let (resolved_slot6, resolved_is_anytls6) = if effective_action6 == RuleAction::Proxy {
                        let resolved = match outbound_pool.lock() {
                            Ok(pool) => match pool.resolve_outbound(requested_outbound6, fallback_policy6) {
                                Ok(s) => {
                                    let is_at = pool
                                        .get(s)
                                        .map(|e| matches!(e.backend, OutboundBackend::AnyTls { .. }))
                                        .unwrap_or(false);
                                    Some((s, is_at))
                                }
                                Err(OutboundResolveError::PinnedOutboundUnavailable(_))
                                | Err(OutboundResolveError::NoPrimaryConfigured) => None,
                            },
                            Err(_) => Some((0, false)),
                        };
                        let Some(pair) = resolved else {
                            continue;
                        };
                        pair
                    } else {
                        (0, false)
                    };
                    let socks5_active6 = !resolved_is_anytls6 && has_socks5_cfg;

                    if !is_non_first_frag6
                        && (effective_action6 == RuleAction::Direct
                            || (effective_action6 == RuleAction::Proxy && (resolved_is_anytls6 || socks5_active6)))
                        && proto6 == 6
                        && pkt.len() >= l4_off6 + 14
                    {
                        let sport = u16::from_be_bytes([pkt[l4_off6], pkt[l4_off6 + 1]]);
                        let dport = u16::from_be_bytes([pkt[l4_off6 + 2], pkt[l4_off6 + 3]]);
                        let tcp_flags = pkt[l4_off6 + 13];
                        if (tcp_flags & 0x02) != 0 {
                            if effective_action6 == RuleAction::Proxy {
                                if resolved_is_anytls6 {
                                    if resolved_slot6 == 0 {
                                        stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    }
                                    if let Ok(mut am) = anytls_flow_map.lock() {
                                        am.insert((sport, SocketAddr::from((dst_ip6, dport))), resolved_slot6);
                                    }
                                } else if socks5_active6 {
                                    if let Ok(mut fs) = socks5_flow_set.lock() {
                                        fs.insert((sport, SocketAddr::from((dst_ip6, dport))), ());
                                    }
                                }
                            } else if effective_action6 == RuleAction::Direct {
                                if let Ok(mut ds) = direct_flow_set.lock() {
                                    ds.insert((sport, SocketAddr::from((dst_ip6, dport))), ());
                                }
                            }
                        }
                        if let Some(ref ltx) = lwip_tx {
                            let _ = ltx.try_send(pkt);
                        }
                        continue;
                    }

                    // Strict AnyTLS IPv6 UDP isolation [A-05]: never leaks into WG.
                    if !is_non_first_frag6
                        && effective_action6 == RuleAction::Proxy
                        && resolved_is_anytls6
                        && proto6 == 17
                        && pkt.len() >= l4_off6 + 8
                    {
                        let sport = u16::from_be_bytes([pkt[l4_off6], pkt[l4_off6 + 1]]);
                        let dport = u16::from_be_bytes([pkt[l4_off6 + 2], pkt[l4_off6 + 3]]);
                        match decide_anytls_udp_action(quic_policy, dport) {
                            AnyTlsUdpAction::IcmpPortUnreachable => {
                                uot_mgr.record_icmp443_reject(resolved_slot6);
                                if let Some(icmp6) = wrap_ipv6_icmp_port_unreach(&pkt) {
                                    tx.send_to_tun(&icmp6);
                                }
                            }
                            AnyTlsUdpAction::SendViaUot => {
                                let target = if FakeIpPool::is_fake_v6(dst_ip6) {
                                    if let Some(dom) = fake_pool.lookup_v6(dst_ip6) {
                                        TargetAddr::Domain(dom.to_string(), dport)
                                    } else {
                                        continue;
                                    }
                                } else {
                                    TargetAddr::V6(dst_ip6, dport)
                                };
                                let skip_dial = uot_mgr.will_skip_dial(
                                    resolved_slot6,
                                    IpAddr::V6(src_ip6),
                                    sport,
                                    IpAddr::V6(dst_ip6),
                                    dport,
                                );
                                let maybe_pool_breaker = outbound_pool.lock().ok().and_then(|p| {
                                    if skip_dial {
                                        p.get(resolved_slot6).and_then(|s| match &s.backend {
                                            OutboundBackend::AnyTls { pool } => {
                                                Some((Arc::clone(pool), Arc::clone(&s.breaker), None))
                                            }
                                            _ => None,
                                        })
                                    } else {
                                        p.acquire(resolved_slot6).and_then(|(s, tok)| match &s.backend {
                                            OutboundBackend::AnyTls { pool } => {
                                                Some((Arc::clone(pool), Arc::clone(&s.breaker), tok))
                                            }
                                            _ => {
                                                s.breaker.release_probe(tok);
                                                None
                                            }
                                        })
                                    }
                                });
                                if let Some((pool, breaker, probe_token)) = maybe_pool_breaker {
                                    let payload = pkt[l4_off6 + 8..].to_vec();
                                    let payload_len = payload.len() as u64;
                                    let tx_uot = Arc::clone(&tx);
                                    if uot_mgr.send_packet(
                                        resolved_slot6,
                                        pool,
                                        Some(breaker),
                                        probe_token,
                                        IpAddr::V6(src_ip6),
                                        sport,
                                        IpAddr::V6(dst_ip6),
                                        dport,
                                        target,
                                        payload,
                                        move |rep_src_ip, rep_src_port, rep_dst_ip, rep_dst_port, data| {
                                            if data.len() <= 65_527 {
                                                if let (IpAddr::V6(s6), IpAddr::V6(d6)) = (rep_src_ip, rep_dst_ip) {
                                                    let reply = wrap_ipv6_udp(s6, d6, rep_src_port, rep_dst_port, data);
                                                    tx_uot.send_to_tun(&reply);
                                                }
                                            }
                                        },
                                    ) {
                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.tx_bytes.fetch_add(payload_len, Ordering::Relaxed);
                                        if resolved_slot6 == 0 {
                                            stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                            stats.proxy_tx_bytes.fetch_add(payload_len, Ordering::Relaxed);
                                        }
                                    } else {
                                        stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                                        if dport == 443 && uot_mgr.is_dropped(resolved_slot6) {
                                            uot_mgr.record_icmp443_reject(resolved_slot6);
                                            if let Some(icmp6) = wrap_ipv6_icmp_port_unreach(&pkt) {
                                                tx.send_to_tun(&icmp6);
                                            }
                                        }
                                    }
                                }
                            }
                            AnyTlsUdpAction::Drop => {}
                        }
                        continue;
                    }

                    if !is_non_first_frag6
                        && effective_action6 == RuleAction::Proxy
                        && socks5_active6
                        && proto6 == 17
                        && pkt.len() >= l4_off6 + 8
                    {
                        let dport = u16::from_be_bytes([pkt[l4_off6 + 2], pkt[l4_off6 + 3]]);
                        if dport == 443 {
                            if let Some(icmp6) = wrap_ipv6_icmp_port_unreach(&pkt) {
                                tx.send_to_tun(&icmp6);
                            }
                        }
                        // P2-17: Drop all proxy UDP in SOCKS5 TCP-only mode to prevent non-443 UDP bleed.
                        continue;
                    }

                    if !is_non_first_frag6 && effective_action6 == RuleAction::Direct && proto6 == 17 && pkt.len() >= l4_off6 + 8 {
                        let sport = u16::from_be_bytes([pkt[l4_off6], pkt[l4_off6 + 1]]);
                        let dport = u16::from_be_bytes([pkt[l4_off6 + 2], pkt[l4_off6 + 3]]);
                        let key = (IpAddr::V6(src_ip6), sport, IpAddr::V6(dst_ip6), dport);
                        let payload = &pkt[l4_off6 + 8..];
                        if udp_nat.get(&key).map(|e| e.abort_handle.is_finished()).unwrap_or(false) {
                            udp_nat.remove(&key);
                        }
                        let now_ms = start_instant.elapsed().as_millis() as u64;
                        if let Some(entry) = udp_nat.get_mut(&key) {
                            entry.last_used_ms.store(now_ms, Ordering::Relaxed);
                            let _ = entry.sock.try_send(payload);
                        } else {
                            evict_udp_nat_if_full(&mut udp_nat, MAX_UDP_NAT_SESSIONS, now_ms);
                            if udp_nat.len() < MAX_UDP_NAT_SESSIONS {
                            if let Ok(sock) = connect_direct_udp(SocketAddr::from((dst_ip6, dport)), if_index, cfg.is_global_mode).await {
                                let sock_arc = Arc::new(sock);
                                let _ = sock_arc.try_send(payload);
                                let tx_udp = Arc::clone(&tx);
                                let mut udp_cancel_rx = tcp_gen_tx.subscribe();
                                let sock_recv = Arc::clone(&sock_arc);
                                let last_used_ms = Arc::new(AtomicU64::new(now_ms));
                                let last_used_recv = Arc::clone(&last_used_ms);
                                let jh = tokio::task::spawn_local(async move {
                                    let mut buf = [0u8; 4096];
                                    loop {
                                        tokio::select! {
                                            biased;
                                            _ = udp_cancel_rx.changed() => break,
                                            res = tokio::time::timeout(Duration::from_secs(60), sock_recv.recv(&mut buf)) => {
                                                match res {
                                                    Ok(Ok(n)) if n > 0 => {
                                                        last_used_recv.store(start_instant.elapsed().as_millis() as u64, Ordering::Relaxed);
                                                        let reply = wrap_ipv6_udp(dst_ip6, src_ip6, dport, sport, &buf[..n]);
                                                        tx_udp.send_to_tun(&reply);
                                                    }
                                                    _ => break,
                                                }
                                            }
                                        }
                                    }
                                });
                                udp_nat.insert(key, UdpNatEntry { sock: sock_arc, last_used_ms, abort_handle: jh.abort_handle() });
                            }
                            } else {
                                stats.udp_nat_drops.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }

                    // Drop non-TCP/UDP or non-first-fragment IPv6 packets routed to Direct / AnyTLS / SOCKS5
                    // so they never leak into the WireGuard tunnel.
                    if effective_action6 == RuleAction::Direct || resolved_is_anytls6 || socks5_active6 {
                        continue;
                    }

                    // P1-15: Never leak unrewritten Fake-IPv6 (fd00:198:18::/48) into WireGuard.
                    if FakeIpPool::is_fake_v6(dst_ip6) {
                        if !is_sleeping && !is_non_first_frag6 {
                            if proto6 == 6 {
                                if let Some(rst) = build_tcp_rst_packet(&pkt) {
                                    tx.send_to_tun(&rst);
                                }
                            } else if proto6 == 17 {
                                if let Some(icmp6) = wrap_ipv6_icmp_port_unreach(&pkt) {
                                    tx.send_to_tun(&icmp6);
                                }
                            }
                        }
                        continue;
                    }
                    if is_sleeping {
                        continue;
                    }

                    let mut trigger_auto_rebind = false;
                    let mut drop_dead_udp = false;
                    if !is_primary_anytls && warp_udp.is_none() {
                        stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.proxy_tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        if !rebind_in_flight && last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                            trigger_auto_rebind = true;
                        }
                    }
                    if let (Some(ref mut t), Some(ref sock)) = (&mut tunn, &warp_udp) {
                        clamp_tcp_syn_mss(&mut pkt, cfg.mtu);
                        match t.encapsulate(&pkt, &mut wg_enc_buf) {
                            TunnResult::WriteToNetwork(enc) => {
                                stamp_reserved(enc, cfg.reserved);
                                if cfg.is_awg && enc.first() == Some(&1) {
                                    send_awg_handshake_preamble_try(sock, true, &cfg.awg_i1_preset);
                                }
                                if let Err(ref e) = sock.try_send(enc) {
                                    if e.kind() == std::io::ErrorKind::WouldBlock {
                                        if is_wg_control_packet(enc) {
                                            spawn_wg_handshake_retry(sock, enc, Some(&stats));
                                        }
                                        continue;
                                    }
                                    stats.udp_io_errors.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&error_logs, &error_throttle, start_instant, "udp_io", format!("send: {e}"));
                                    if is_interface_send_error(e) {
                                        let step: u32 = if matches!(e.raw_os_error(), Some(libc::EADDRNOTAVAIL) | Some(libc::EPIPE) | Some(libc::ENETDOWN) | Some(libc::ENETUNREACH)) { 2 } else { 1 };
                                        udp_send_err_streak = udp_send_err_streak.saturating_add(step);
                                        if udp_send_err_streak >= 2 {
                                            drop_dead_udp = true;
                                            invalidate_nat64_cache();
                                            if last_auto_rebind.elapsed() >= Duration::from_secs(2) {
                                                trigger_auto_rebind = true;
                                            }
                                        }
                                    }
                                } else {
                                    udp_send_err_streak = 0;
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                                    stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.proxy_tx_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                                }
                            }
                            TunnResult::Err(ref e) => {
                                if matches!(e, WireGuardError::ConnectionExpired) {
                                    stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.proxy_tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                    if last_expired_handshake.elapsed() >= Duration::from_secs(2) {
                                        last_expired_handshake = Instant::now();
                                        if !rebind_in_flight && last_auto_rebind.elapsed() >= Duration::from_secs(5) {
                                            trigger_auto_rebind = true;
                                        } else {
                                            stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                            push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                                            let mut hs = [0u8; 256];
                                            if let TunnResult::WriteToNetwork(hpkt) = t.format_handshake_initiation(&mut hs, true) {
                                                send_awg_handshake_preamble_try(sock, cfg.is_awg, &cfg.awg_i1_preset);
                                                stamp_reserved(hpkt, cfg.reserved);
                                                match sock.try_send(hpkt) {
                                                    Ok(_) => {
                                                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                                    }
                                                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                                        spawn_wg_handshake_retry(sock, hpkt, Some(&stats));
                                                    }
                                                    Err(_) => {}
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    stats.wg_handshake_failures.fetch_add(1, Ordering::Relaxed);
                                    push_error_log(&error_logs, &error_throttle, start_instant, "wg_encap", format!("{e:?}"));
                                }
                            }
                            TunnResult::Done => {
                                stats.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.proxy_tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                    if drop_dead_udp {
                        warp_udp = None;
                    }
                    if trigger_auto_rebind && !rebind_in_flight {
                        udp_send_err_streak = 0;
                        last_auto_rebind = Instant::now();
                        if let Some(addr) = parse_endpoint_socket_addr(&cfg.endpoint_host, cfg.endpoint_port) {
                            rebind_seq = rebind_seq.wrapping_add(1);
                            rebind_in_flight = true;
                            spawn_async_tunnel_rebind(rebind_tx.clone(), rebind_seq, addr, if_index, cfg.clone(), "send/expiry", None);
                        }
                    }
                }
                }
            }

        }
    }

    // Unified teardown on every exit path (shutdown_notify, EngineCmd::Shutdown, or alive == false).
    { let next_gen = tcp_gen_tx.borrow().wrapping_add(1); let _ = tcp_gen_tx.send(next_gen); }
    { let next_gen = dns_net_gen_tx.borrow().wrapping_add(1); let _ = dns_net_gen_tx.send(next_gen); }
    uot_mgr.reset_all();
    udp_nat.clear();
    if let Ok(pool) = outbound_pool.lock() {
        pool.invalidate_all_anytls(false);
    }
}

fn active_engine_gate() -> &'static (std::sync::Mutex<usize>, std::sync::Condvar) {
    static GATE: std::sync::OnceLock<(std::sync::Mutex<usize>, std::sync::Condvar)> = std::sync::OnceLock::new();
    GATE.get_or_init(|| (std::sync::Mutex::new(0), std::sync::Condvar::new()))
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_start(
    config_json: *const c_char,
    tx_cb: TunTxCallback,
    ctx: *mut c_void,
) -> *mut DSVPNV4Engine {
    if config_json.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(json_str) = CStr::from_ptr(config_json).to_str() else {
        return std::ptr::null_mut();
    };
    let Ok(cfg) = serde_json::from_str::<V4EngineConfig>(json_str) else {
        return std::ptr::null_mut();
    };
    // Wait briefly for any detaching previous engine instance to finish tearing down
    // so two lwIP/rule-table heaps never overlap inside the 50MB Extension budget.
    let gate = active_engine_gate();
    if let Ok(guard) = gate.0.lock() {
        let (mut count_guard, _) = gate
            .1
            .wait_timeout_while(guard, Duration::from_millis(1500), |cnt| *cnt > 0)
            .unwrap_or_else(|e| e.into_inner());
        if *count_guard > 0 {
            eprintln!("[DSVPNV4] dsvpn_v4_start: previous engine still tearing down after 1500ms; refusing concurrent C lwIP start");
            return std::ptr::null_mut();
        }
        *count_guard = count_guard.saturating_add(1);
    }

    let start_instant = Instant::now();
    let (ingest_tx, ingest_rx) = mpsc::channel::<Vec<u8>>(INGEST_CHANNEL_CAP);
    let ingest_queued_bytes = Arc::new(AtomicUsize::new(0));
    let ingest_queued_bytes_c = Arc::clone(&ingest_queued_bytes);
    let (cmd_tx, cmd_rx) = mpsc::channel::<EngineCmd>(CMD_CHANNEL_CAP);
    let trim_requested = Arc::new(AtomicBool::new(false));
    let trim_requested_c = Arc::clone(&trim_requested);
    let shutdown_notify = Arc::new(Notify::new());
    let stats = Arc::new(AtomicStats::new());
    let logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_ROUTING_LOGS)));
    let error_logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_ERROR_LOG_ENTRIES)));
    let direct_ips = Arc::new(Mutex::new(LruTable::new(MAX_DIRECT_IPS)));
    let initial_pool = build_outbound_pool(&cfg);
    initial_pool.set_telemetry(stats.mux_telemetry(start_instant));
    let outbound_pool = Arc::new(Mutex::new(initial_pool));
    let udp_telemetry: Arc<Mutex<HashMap<u16, Arc<OutboundUdpTelemetry>>>> =
        Arc::new(Mutex::new(HashMap::with_capacity(8)));
    let mtu_atomic = Arc::new(AtomicU16::new(cfg.mtu.clamp(1200, 1500)));
    let mtu_atomic_c = Arc::clone(&mtu_atomic);
    let alive = Arc::new(AtomicBool::new(true));

    let tx_sender = Arc::new(TxSender {
        target: RwLock::new(Some((tx_cb, ctx as usize))),
        stats: Arc::clone(&stats),
        alive: Arc::clone(&alive),
        in_flight_cb: std::sync::atomic::AtomicUsize::new(0),
    });
    let tx_sender_c = Arc::clone(&tx_sender);

    let stats_c = Arc::clone(&stats);
    let logs_c = Arc::clone(&logs);
    let error_logs_c = Arc::clone(&error_logs);
    let direct_c = Arc::clone(&direct_ips);
    let outbound_pool_c = Arc::clone(&outbound_pool);
    let udp_telemetry_c = Arc::clone(&udp_telemetry);
    let alive_c = Arc::clone(&alive);
    let shutdown_notify_c = Arc::clone(&shutdown_notify);
    let finished_signal = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let finished_signal_c = Arc::clone(&finished_signal);

    let handle = std::thread::Builder::new()
        .name("dsvpn-v4-core".to_string())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            struct FinishGuard(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
            impl Drop for FinishGuard {
                fn drop(&mut self) {
                    if let Ok(mut done) = self.0 .0.lock() {
                        *done = true;
                        self.0 .1.notify_all();
                    }
                    let gate = active_engine_gate();
                    if let Ok(mut cnt) = gate.0.lock() {
                        *cnt = cnt.saturating_sub(1);
                        gate.1.notify_all();
                    }
                }
            }
            let _guard = FinishGuard(finished_signal_c);
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let local = LocalSet::new();
                rt.block_on(local.run_until(run_engine_loop(
                    cfg, ingest_rx, ingest_queued_bytes_c, cmd_rx, trim_requested_c, shutdown_notify_c, tx_sender_c, stats_c, logs_c, error_logs_c, direct_c, outbound_pool_c, udp_telemetry_c, mtu_atomic_c, alive_c, start_instant,
                )));
            }
        })
        .ok();

    let Some(join_handle) = handle else {
        let gate = active_engine_gate();
        if let Ok(mut cnt) = gate.0.lock() {
            *cnt = cnt.saturating_sub(1);
            gate.1.notify_all();
        }
        return std::ptr::null_mut();
    };

    Box::into_raw(Box::new(DSVPNV4Engine {
        ingest_tx,
        ingest_queued_bytes,
        cmd_tx,
        trim_requested,
        shutdown_notify,
        stats,
        logs,
        error_logs,
        direct_ips,
        outbound_pool,
        udp_telemetry,
        mtu_atomic,
        alive,
        tx_sender,
        start_instant,
        finished_signal,
        join_handle: Some(join_handle),
    }))
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_stop(engine: *mut DSVPNV4Engine) {
    if engine.is_null() {
        return;
    }
    let mut boxed = Box::from_raw(engine);
    boxed.alive.store(false, Ordering::Release);
    boxed.tx_sender.invalidate();
    if let Ok(pool) = boxed.outbound_pool.lock() {
        pool.invalidate_all_anytls(false);
    }
    boxed.shutdown_notify.notify_one();
    let _ = boxed.cmd_tx.try_send(EngineCmd::Shutdown);
    let mut finished = false;
    if let Ok(guard) = boxed.finished_signal.0.lock() {
        let (done_guard, _) = boxed
            .finished_signal
            .1
            .wait_timeout_while(guard, Duration::from_millis(1500), |done| !*done)
            .unwrap_or_else(|e| e.into_inner());
        finished = *done_guard;
    }
    if finished || boxed.join_handle.as_ref().is_some_and(|h| h.is_finished()) {
        if let Some(h) = boxed.join_handle.take() {
            let _ = h.join();
        }
    } else {
        let elapsed_ms = boxed.start_instant.elapsed().as_millis() as u64;
        eprintln!("[DSVPNV4] dsvpn_v4_stop: worker thread did not exit within 1500ms (uptime={}ms); detaching", elapsed_ms);
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_ingest_packet(
    engine: *mut DSVPNV4Engine,
    pkt: *const u8,
    len: usize,
) -> i32 {
    if engine.is_null() || pkt.is_null() || len == 0 || len > 65_535 {
        return -1;
    }
    let eng = &*engine;
    eng.stats.packets_from_system.fetch_add(1, Ordering::Relaxed);
    if eng
        .ingest_queued_bytes
        .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
            let next = cur.saturating_add(len);
            if next <= MAX_INGEST_QUEUED_BYTES {
                Some(next)
            } else {
                None
            }
        })
        .is_err()
    {
        eng.stats.ingest_drops.fetch_add(1, Ordering::Relaxed);
        return -2;
    }
    let slice = std::slice::from_raw_parts(pkt, len);
    match eng.ingest_tx.try_send(slice.to_vec()) {
        Ok(()) => 0,
        Err(_) => {
            let _ = eng.ingest_queued_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(len)));
            eng.stats.ingest_drops.fetch_add(1, Ordering::Relaxed);
            -2
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_reload_rules(
    engine: *mut DSVPNV4Engine,
    idx_path: *const c_char,
    is_global: i32,
    final_action: u8,
) -> i32 {
    if engine.is_null() {
        return -1;
    }
    let eng = &*engine;
    let path = if idx_path.is_null() {
        None
    } else {
        CStr::from_ptr(idx_path).to_str().ok().map(str::to_string)
    };
    let global_flag = is_global != 0;
    match eng.cmd_tx.try_send(EngineCmd::ReloadRules {
        idx_path: path,
        is_global: global_flag,
        final_action,
    }) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_switch_endpoint(
    engine: *mut DSVPNV4Engine,
    config_json: *const c_char,
) -> i32 {
    if engine.is_null() || config_json.is_null() {
        return -1;
    }
    let Ok(json_str) = CStr::from_ptr(config_json).to_str() else {
        return -1;
    };
    let Ok(cfg) = serde_json::from_str::<V4EngineConfig>(json_str) else {
        return -1;
    };
    let eng = &*engine;
    let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel::<i32>(1);
    if eng.cmd_tx.try_send(EngineCmd::SwitchEndpoint { cfg, ack: Some(ack_tx) }).is_err() {
        return -2;
    }
    ack_rx.recv_timeout(Duration::from_millis(4500)).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_reconnect_udp(engine: *mut DSVPNV4Engine, if_index: u32) -> i32 {
    if engine.is_null() {
        return -1;
    }
    let effective_if = if if_index > 0 {
        if_index
    } else if let Some(live) = detect_live_physical_if_index(0) {
        live
    } else {
        // No routable Wi-Fi or primary cellular (pdp_ip0) interface is currently available
        // (e.g. cellular NWPath only lists auxiliary IMS/VoLTE pdp_ip1+ contexts).
        // Skip dispatching if_index=0 so ACTIVE_PHYSICAL_IF_INDEX and outbound_pool stay intact.
        return 0;
    };
    let eng = &*engine;
    match eng.cmd_tx.try_send(EngineCmd::ReconnectUdp { if_index: effective_if }) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

#[derive(Deserialize)]
struct OutboundsReloadWrapper {
    #[serde(default)]
    outbound_slots: Vec<V4OutboundSlotConfig>,
}

fn parse_outbounds_json(json_str: &str) -> Result<Vec<V4OutboundSlotConfig>, serde_json::Error> {
    if let Ok(list) = serde_json::from_str::<Vec<V4OutboundSlotConfig>>(json_str) {
        return Ok(list);
    }
    serde_json::from_str::<OutboundsReloadWrapper>(json_str).map(|w| w.outbound_slots)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_reload_outbounds(
    engine: *mut DSVPNV4Engine,
    outbounds_json: *const c_char,
) -> i32 {
    if engine.is_null() || outbounds_json.is_null() {
        return -10;
    }
    let Ok(json_str) = CStr::from_ptr(outbounds_json).to_str() else {
        return -11;
    };
    let Ok(slots) = parse_outbounds_json(json_str) else {
        return -12;
    };
    let eng = &*engine;
    let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel::<i32>(1);
    if eng
        .cmd_tx
        .try_send(EngineCmd::ReloadOutbounds {
            slots,
            ack: Some(ack_tx),
        })
        .is_err()
    {
        return -2;
    }
    match ack_rx.recv_timeout(Duration::from_millis(5000)) {
        Ok(rc) => rc,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => -3,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => -4,
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_switch_anytls(
    engine: *mut DSVPNV4Engine,
    node_json: *const c_char,
) -> i32 {
    if engine.is_null() || node_json.is_null() {
        return -10;
    }
    let Ok(json_str) = CStr::from_ptr(node_json).to_str() else {
        return -11;
    };
    let Ok(node) = serde_json::from_str::<V4OutboundSlotConfig>(json_str) else {
        return -12;
    };
    let eng = &*engine;
    let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel::<i32>(1);
    if eng
        .cmd_tx
        .try_send(EngineCmd::SwitchAnyTLS {
            node,
            ack: Some(ack_tx),
        })
        .is_err()
    {
        return -2;
    }
    match ack_rx.recv_timeout(Duration::from_millis(3000)) {
        Ok(rc) => rc,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => -3,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => -4,
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_set_sleep(engine: *mut DSVPNV4Engine, sleeping: i32) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    let _ = eng.cmd_tx.try_send(EngineCmd::SetSleep(sleeping != 0));
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_trim_memory(engine: *mut DSVPNV4Engine) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    eng.trim_requested.store(true, Ordering::Release);
    let _ = eng.cmd_tx.try_send(EngineCmd::TrimMemory);
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_get_stats(
    engine: *const DSVPNV4Engine,
    out: *mut DSVPNV4Stats,
) {
    if engine.is_null() || out.is_null() {
        return;
    }
    let eng = &*engine;
    *out = DSVPNV4Stats {
        packets_from_system: eng.stats.packets_from_system.load(Ordering::Relaxed),
        packets_to_system: eng.stats.packets_to_system.load(Ordering::Relaxed),
        rx_bytes: eng.stats.rx_bytes.load(Ordering::Relaxed),
        tx_bytes: eng.stats.tx_bytes.load(Ordering::Relaxed),
        rx_packets: eng.stats.rx_packets.load(Ordering::Relaxed),
        tx_packets: eng.stats.tx_packets.load(Ordering::Relaxed),
        last_rx_uptime_ms: eng.stats.last_rx_uptime_ms.load(Ordering::Relaxed),
        routing_log_version: eng.stats.routing_log_version.load(Ordering::Relaxed),
        direct_route_version: eng.stats.direct_route_version.load(Ordering::Relaxed),
        wg_handshake_failures: eng.stats.wg_handshake_failures.load(Ordering::Relaxed),
        udp_io_errors: eng.stats.udp_io_errors.load(Ordering::Relaxed),
        dns_direct_fallbacks: eng.stats.dns_direct_fallbacks.load(Ordering::Relaxed),
        dns_direct_timeouts: eng.stats.dns_direct_timeouts.load(Ordering::Relaxed),
        dns_proxy_timeouts: eng.stats.dns_proxy_timeouts.load(Ordering::Relaxed),
        tcp_pool_drops: eng.stats.tcp_pool_drops.load(Ordering::Relaxed),
        udp_nat_drops: eng.stats.udp_nat_drops.load(Ordering::Relaxed),
        socks5_errors: eng.stats.socks5_errors.load(Ordering::Relaxed),
        dns_direct_queries: eng.stats.dns_direct_queries.load(Ordering::Relaxed),
        dns_proxy_queries: eng.stats.dns_proxy_queries.load(Ordering::Relaxed),
        uptime_ms: eng.start_instant.elapsed().as_millis() as u64,
        wg_decrypt_errors: eng.stats.wg_decrypt_errors.load(Ordering::Relaxed),
        ingest_drops: eng.stats.ingest_drops.load(Ordering::Relaxed),
    };
}

fn serialize_tail_json_capped<T: Serialize>(deque: &VecDeque<T>, cap: usize) -> Vec<u8> {
    if deque.is_empty() || cap < 2 {
        return Vec::new();
    }
    let all: Vec<&T> = deque.iter().collect();
    if let Ok(full) = serde_json::to_vec(&all) {
        if full.len() <= cap {
            return full;
        }
    }
    // Binary-search the largest suffix of newest entries whose JSON array fits within `cap`.
    let mut lo = 0usize;
    let mut hi = all.len();
    let mut best = Vec::new();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if let Ok(bytes) = serde_json::to_vec(&all[mid..]) {
            if bytes.len() <= cap {
                best = bytes;
                hi = mid;
            } else {
                lo = mid + 1;
            }
        } else {
            lo = mid + 1;
        }
    }
    best
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_get_proxy_stats(
    engine: *const DSVPNV4Engine,
    out_tx_packets: *mut u64,
    out_rx_packets: *mut u64,
    out_tx_bytes: *mut u64,
    out_rx_bytes: *mut u64,
) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    if !out_tx_packets.is_null() {
        *out_tx_packets = eng.stats.proxy_tx_packets.load(Ordering::Relaxed);
    }
    if !out_rx_packets.is_null() {
        *out_rx_packets = eng.stats.proxy_rx_packets.load(Ordering::Relaxed);
    }
    if !out_tx_bytes.is_null() {
        *out_tx_bytes = eng.stats.proxy_tx_bytes.load(Ordering::Relaxed);
    }
    if !out_rx_bytes.is_null() {
        *out_rx_bytes = eng.stats.proxy_rx_bytes.load(Ordering::Relaxed);
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_copy_routing_logs(
    engine: *const DSVPNV4Engine,
    out_buf: *mut u8,
    cap: usize,
) -> usize {
    if engine.is_null() || out_buf.is_null() || cap == 0 {
        return 0;
    }
    let eng = &*engine;
    let Ok(guard) = eng.logs.lock() else {
        return 0;
    };
    let json = serialize_tail_json_capped(&guard, cap);
    if json.is_empty() {
        return 0;
    }
    std::ptr::copy_nonoverlapping(json.as_ptr(), out_buf, json.len());
    json.len()
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_clear_routing_logs(engine: *mut DSVPNV4Engine) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    if let Ok(mut guard) = eng.logs.lock() {
        guard.clear();
        eng.stats.routing_log_version.fetch_add(1, Ordering::Relaxed);
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_copy_error_logs(
    engine: *const DSVPNV4Engine,
    out_buf: *mut u8,
    cap: usize,
) -> usize {
    if engine.is_null() || out_buf.is_null() || cap == 0 {
        return 0;
    }
    let eng = &*engine;
    let Ok(guard) = eng.error_logs.lock() else {
        return 0;
    };
    if guard.is_empty() {
        return 0;
    }
    let json = serialize_tail_json_capped(&guard, cap);
    if json.is_empty() {
        return 0;
    }
    std::ptr::copy_nonoverlapping(json.as_ptr(), out_buf, json.len());
    json.len()
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_clear_error_logs(engine: *mut DSVPNV4Engine) {
    if engine.is_null() {
        return;
    }
    let eng = &*engine;
    if let Ok(mut guard) = eng.error_logs.lock() {
        guard.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_copy_direct_ips(
    engine: *const DSVPNV4Engine,
    out_ips: *mut u32,
    cap: usize,
) -> usize {
    if engine.is_null() || out_ips.is_null() || cap == 0 {
        return 0;
    }
    let eng = &*engine;
    let Ok(guard) = eng.direct_ips.lock() else {
        return 0;
    };
    let mut count = 0usize;
    for &ip in guard.keys() {
        if count >= cap {
            break;
        }
        *out_ips.add(count) = ip;
        count += 1;
    }
    count
}

#[derive(Serialize)]
struct AnyTlsOutboundMetricsItem {
    outbound_id: u16,
    label: String,
    active_tls_sessions: usize,
    active_mux_streams: usize,
    active_uot_nat: usize,
    icmp443_rejects: u64,
    uot_tx_packets: u64,
    uot_rx_packets: u64,
    breaker_state: &'static str,
    uot_downgrade_state: &'static str,
    global_write_queue_bytes: usize,
    global_downlink_queue_bytes: usize,
    ingest_drops: u64,
    last_handshake_ms: u64,
    handshakes_total: u64,
    handshake_failures: u64,
}

fn serialize_anytls_metrics_json(
    pool: &OutboundPool,
    udp_tel: &HashMap<u16, Arc<OutboundUdpTelemetry>>,
    ingest_drops: u64,
) -> String {
    let mut items: Vec<AnyTlsOutboundMetricsItem> = Vec::new();
    for (&oid, entry) in pool.iter_entries() {
        let Some(cand) = entry.active_candidate() else {
            continue;
        };
        let OutboundBackend::AnyTls { pool: anytls_pool } = &cand.backend else {
            continue;
        };
        let tel = udp_tel.get(&oid);
        let active_uot_nat = tel.map(|t| t.active_uot_nat.load(Ordering::Relaxed)).unwrap_or(0);
        let icmp443_rejects = tel.map(|t| t.icmp443_rejects.load(Ordering::Relaxed)).unwrap_or(0);
        let uot_tx_packets = tel.map(|t| t.uot_tx_packets.load(Ordering::Relaxed)).unwrap_or(0);
        let uot_rx_packets = tel.map(|t| t.uot_rx_packets.load(Ordering::Relaxed)).unwrap_or(0);
        let downgrade = tel
            .map(|t| t.downgrade_state().as_str())
            .unwrap_or("v2");
        let breaker_state = if cand.breaker.is_tripped() { "open" } else { "closed" };
        items.push(AnyTlsOutboundMetricsItem {
            outbound_id: oid,
            label: entry.label.clone(),
            active_tls_sessions: anytls_pool.active_session_count(),
            active_mux_streams: anytls_pool.active_stream_count(),
            active_uot_nat,
            icmp443_rejects,
            uot_tx_packets,
            uot_rx_packets,
            breaker_state,
            uot_downgrade_state: downgrade,
            global_write_queue_bytes: crate::anytls::mux::global_write_queue_bytes(),
            global_downlink_queue_bytes: crate::anytls::mux::global_downlink_queue_bytes(),
            ingest_drops,
            last_handshake_ms: anytls_pool.metrics.last_handshake_ms.load(Ordering::Relaxed),
            handshakes_total: anytls_pool.metrics.handshakes_total.load(Ordering::Relaxed),
            handshake_failures: anytls_pool.metrics.handshake_failures.load(Ordering::Relaxed),
        });
    }
    items.sort_by_key(|i| i.outbound_id);
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string())
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_update_quic_policy(
    engine: *mut DSVPNV4Engine,
    policy_str: *const c_char,
) -> i32 {
    if engine.is_null() || policy_str.is_null() {
        return -1;
    }
    let Ok(s) = CStr::from_ptr(policy_str).to_str() else {
        return -1;
    };
    let policy = AnyTlsQuicPolicy::from_str_policy(s);
    let eng = &*engine;
    match eng.cmd_tx.try_send(EngineCmd::UpdateQuicPolicy(policy)) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

#[derive(Deserialize)]
struct DnsPolicyUpdatePayload {
    block_external_dns: bool,
    #[serde(default)]
    allowed_dns_ipv4s: Vec<String>,
    #[serde(default)]
    allowed_dns_ipv6s: Vec<String>,
    #[serde(default)]
    direct_dns_servers: Option<Vec<String>>,
    #[serde(default)]
    direct_dns_doh_fallback: Option<bool>,
    #[serde(default)]
    proxy_doh_url: Option<String>,
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_update_dns_policy(
    engine: *mut DSVPNV4Engine,
    policy_json: *const c_char,
) -> i32 {
    if engine.is_null() || policy_json.is_null() {
        return -1;
    }
    let Ok(s) = CStr::from_ptr(policy_json).to_str() else {
        return -1;
    };
    let Ok(payload) = serde_json::from_str::<DnsPolicyUpdatePayload>(s) else {
        return -1;
    };
    let allowed_v4: Vec<Ipv4Addr> = payload
        .allowed_dns_ipv4s
        .iter()
        .filter_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .collect();
    let mut allowed_v6: Vec<Ipv6Addr> = payload
        .allowed_dns_ipv6s
        .iter()
        .filter_map(|ip| ip.parse::<Ipv6Addr>().ok())
        .collect();
    for ip in &payload.allowed_dns_ipv4s {
        if let Ok(v6) = ip.parse::<Ipv6Addr>() {
            if !allowed_v6.contains(&v6) {
                allowed_v6.push(v6);
            }
        }
    }
    let eng = &*engine;
    match eng.cmd_tx.try_send(EngineCmd::UpdateDnsPolicy {
        block_external_dns: payload.block_external_dns,
        allowed_v4,
        allowed_v6,
        direct_dns_servers: payload.direct_dns_servers,
        direct_dns_doh_fallback: payload.direct_dns_doh_fallback,
        proxy_doh_url: payload.proxy_doh_url,
    }) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_set_mtu(engine: *mut DSVPNV4Engine, mtu: u16) -> i32 {
    if engine.is_null() {
        return -1;
    }
    let eng = &*engine;
    let clamped = mtu.clamp(1200, 1500);
    eng.mtu_atomic.store(clamped, Ordering::Relaxed);
    let _ = eng.cmd_tx.try_send(EngineCmd::SetMtu(clamped));
    0
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_get_anytls_metrics(
    engine: *const DSVPNV4Engine,
) -> *mut c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    let eng = &*engine;
    let json = match (eng.outbound_pool.lock(), eng.udp_telemetry.lock()) {
        (Ok(pool), Ok(udp_tel)) => serialize_anytls_metrics_json(&pool, &udp_tel, eng.stats.ingest_drops.load(Ordering::Relaxed)),
        _ => "[]".to_string(),
    };
    CString::new(json)
        .map(|c| c.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_v4_free_cstr(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_dns_port53_breaker_trips_and_resets_on_if_change() {
        let mut b = DirectDnsPort53Breaker::new(10);
        let t0 = Instant::now();
        assert!(!b.is_open(10, t0));
        assert!(!b.record_port53_failure(10, t0));
        assert!(!b.record_port53_failure(10, t0));
        assert!(b.record_port53_failure(10, t0));
        assert!(b.is_open(10, t0));
        // Switching physical interface (Wi-Fi <-> 5G) resets breaker immediately.
        assert!(!b.is_open(23, t0));
        assert!(!b.record_port53_failure(23, t0));
        // Port-53 success clears failure streak.
        b.record_port53_success(23);
        assert!(!b.is_open(23, t0));
        // Half-open probe after 600s allows one port-53 retry.
        assert!(!b.record_port53_failure(23, t0));
        assert!(!b.record_port53_failure(23, t0));
        assert!(b.record_port53_failure(23, t0));
        assert!(b.is_open(23, t0 + Duration::from_secs(10)));
        assert!(!b.is_open(23, t0 + Duration::from_secs(PORT53_BREAKER_HALF_OPEN_SECS)));
        // Failing the half-open probe immediately re-trips.
        assert!(b.record_port53_failure(23, t0 + Duration::from_secs(PORT53_BREAKER_HALF_OPEN_SECS + 1)));
        assert!(b.is_open(23, t0 + Duration::from_secs(PORT53_BREAKER_HALF_OPEN_SECS + 2)));
    }

    #[test]
    fn direct_doh_http_request_and_response_parsing() {
        let dns_query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let req = build_direct_doh_http_request(DIRECT_DNS_DOH_PRIMARY, &dns_query);
        let req_str = String::from_utf8_lossy(&req);
        assert!(req_str.starts_with("POST /dns-query HTTP/1.1\r\nHost: 223.5.5.5\r\n"));
        assert!(req_str.contains("Content-Type: application/dns-message\r\n"));
        assert!(req_str.contains("Content-Length: 12\r\n"));
        assert!(req.ends_with(&dns_query));

        let dns_resp = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02];
        let mut raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", dns_resp.len()).into_bytes();
        raw.extend_from_slice(&dns_resp);
        assert_eq!(parse_direct_doh_http_response(&raw, true), Some(dns_resp.clone()));

        let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ne\r\n".to_vec();
        chunked.extend_from_slice(&dns_resp);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(parse_direct_doh_http_response(&chunked, false), Some(dns_resp));

        let bad_status = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\n123456789012";
        assert_eq!(parse_direct_doh_http_response(bad_status, true), None);
    }


    #[test]
    fn lwip_netstack_starts_on_current_thread_tokio() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio");
        rt.block_on(async {
            let (stack, _tcp, _udp) = lwip::NetStack::new().expect("lwip");
            let (_sink, _stream) = stack.split();
        });
    }

    #[test]
    fn ipv4_dnat_rewrite_preserves_valid_checksums() {
        let mut pkt = wrap_ipv4_udp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(198, 18, 0, 5),
            54321,
            443,
            b"hello",
        );
        assert!(rewrite_ipv4_addr(&mut pkt, None, Some(Ipv4Addr::new(1, 1, 1, 1))));
        assert_eq!(&pkt[16..20], &[1, 1, 1, 1]);
    }

    #[test]
    fn socks5_connect_handshake_works_with_local_mock() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = listener.local_addr().unwrap();

            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut greet = [0u8; 4];
                sock.read_exact(&mut greet).await.unwrap();
                assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
                sock.write_all(&[0x05, 0x02]).await.unwrap();

                let mut auth_hdr = [0u8; 2];
                sock.read_exact(&mut auth_hdr).await.unwrap();
                assert_eq!(auth_hdr[0], 0x01);
                let mut u = vec![0u8; auth_hdr[1] as usize];
                sock.read_exact(&mut u).await.unwrap();
                let mut plen = [0u8; 1];
                sock.read_exact(&mut plen).await.unwrap();
                let mut p = vec![0u8; plen[0] as usize];
                sock.read_exact(&mut p).await.unwrap();
                assert_eq!(u, b"dsuser");
                assert_eq!(p, b"dspass");
                sock.write_all(&[0x01, 0x00]).await.unwrap();

                let mut req_hdr = [0u8; 4];
                sock.read_exact(&mut req_hdr).await.unwrap();
                assert_eq!(req_hdr, [0x05, 0x01, 0x00, 0x03]);
                let mut dlen = [0u8; 1];
                sock.read_exact(&mut dlen).await.unwrap();
                let mut dom = vec![0u8; dlen[0] as usize + 2];
                sock.read_exact(&mut dom).await.unwrap();
                assert_eq!(&dom[..dlen[0] as usize], b"example.com");
                sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();
            });

            let cfg = Socks5Config {
                host: proxy_addr.ip().to_string(),
                port: proxy_addr.port(),
                user: Some("dsuser".to_string()),
                pass: Some("dspass".to_string()),
            };
            let res = connect_via_socks5(
                &cfg,
                Socks5Target::Domain("example.com".to_string(), 443),
                0,
                false,
            )
            .await;
            assert!(res.is_ok());
            server.await.unwrap();
        });
    }

    #[test]
    fn error_log_ring_buffer_caps_and_throttles() {
        let logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_ERROR_LOG_ENTRIES)));
        let throttle = Arc::new(Mutex::new(LruTable::new(32)));
        let start = Instant::now();
        push_error_log(&logs, &throttle, start, "socks5", "1.2.3.4:443 -> refused".to_string());
        push_error_log(&logs, &throttle, start, "socks5", "should be throttled".to_string());
        push_error_log(&logs, &throttle, start, "wg_decap", "InvalidMac".to_string());
        let guard = logs.lock().unwrap();
        assert_eq!(guard.len(), 2);
        assert_eq!(guard[0].category, "socks5");
        assert_eq!(guard[1].category, "wg_decap");
    }

    #[test]
    fn outbound_pool_builds_from_v4_engine_config() {
        let json = r#"{
            "private_key_b64": "AAAA",
            "peer_public_key_b64": "BBBB",
            "reserved": [0, 0, 0],
            "endpoint_host": "162.159.192.1",
            "endpoint_port": 2408,
            "is_awg": true,
            "warp_ipv4": "172.16.0.2",
            "warp_ipv6": null,
            "mtu": 1280,
            "is_global_mode": false,
            "final_action": 1,
            "use_ipv6_fakeip": false,
            "block_external_dns": true,
            "allowed_dns_ipv4s": ["1.1.1.1"],
            "direct_dns_servers": ["223.5.5.5"],
            "idx_path": null,
            "if_index": 0,
            "socks5_host": "127.0.0.1",
            "socks5_port": 1080,
            "socks5_user": null,
            "socks5_pass": null,
            "outbound_slots": [
                {
                    "slot": 1,
                    "id": "jp-x5",
                    "label": "JP-Express-X5-01",
                    "kind": "anytls",
                    "server": "jp.example.com",
                    "port": 2577,
                    "password": "pw",
                    "sni": "152734.default.cloudflare.systems",
                    "alpn": ["h2", "http/1.1"],
                    "insecure": true,
                    "udp": true,
                    "idle_check_secs": 30,
                    "idle_timeout_secs": 30,
                    "min_idle_session": 0
                }
            ]
        }"#;
        let cfg: V4EngineConfig = serde_json::from_str(json).expect("parse cfg");
        let pool = build_outbound_pool(&cfg);
        assert!(pool.get(0).unwrap().allows_socks5_double_hop());
        assert!(!pool.get(1).unwrap().allows_socks5_double_hop());
        assert_eq!(pool.resolve_slot(1, RuleFallbackPolicy::StrictReject), Ok(1));
        assert_eq!(
            pool.resolve_slot(2, RuleFallbackPolicy::StrictReject),
            Err(OutboundResolveError::PinnedOutboundUnavailable(2))
        );
        assert_eq!(pool.resolve_slot(2, RuleFallbackPolicy::FallbackToPrimary), Ok(0));
    }

    #[test]
    fn outbound_pool_builds_primary_anytls_slot_zero() {
        let json = r#"{
            "private_key_b64": "",
            "peer_public_key_b64": "",
            "reserved": [0, 0, 0],
            "endpoint_host": "127.0.0.1",
            "endpoint_port": 0,
            "is_awg": false,
            "warp_ipv4": "172.16.0.2",
            "warp_ipv6": null,
            "mtu": 1280,
            "is_global_mode": false,
            "final_action": 1,
            "use_ipv6_fakeip": false,
            "block_external_dns": true,
            "allowed_dns_ipv4s": ["1.1.1.1"],
            "direct_dns_servers": ["223.5.5.5"],
            "idx_path": null,
            "if_index": 0,
            "socks5_host": null,
            "socks5_port": 0,
            "socks5_user": null,
            "socks5_pass": null,
            "primary_slot_kind": "anytls",
            "primary_anytls": {
                "slot": 0,
                "id": "glados-us",
                "label": "US-GLaDOS-01",
                "kind": "anytls",
                "server": "us.example.com",
                "port": 2577,
                "password": "pw",
                "sni": "152734.default.cloudflare.systems",
                "alpn": ["h2", "http/1.1"],
                "insecure": true,
                "udp": true,
                "idle_check_secs": 30,
                "idle_timeout_secs": 30,
                "min_idle_session": 0
            },
            "outbound_slots": []
        }"#;
        let cfg: V4EngineConfig = serde_json::from_str(json).expect("parse primary anytls cfg");
        let pool = build_outbound_pool(&cfg);
        assert!(!pool.get(0).unwrap().allows_socks5_double_hop());
        assert_eq!(pool.get(0).unwrap().id, "glados-us");
        assert_eq!(pool.resolve_slot(0, RuleFallbackPolicy::FallbackToPrimary), Ok(0));
    }

    #[test]
    fn outbound_pool_accepts_unlimited_outbound_ids_beyond_four() {
        let json = r#"{
            "private_key_b64": "AAAA",
            "peer_public_key_b64": "BBBB",
            "reserved": [0, 0, 0],
            "endpoint_host": "162.159.192.1",
            "endpoint_port": 2408,
            "is_awg": true,
            "warp_ipv4": "172.16.0.2",
            "warp_ipv6": null,
            "mtu": 1280,
            "is_global_mode": false,
            "final_action": 1,
            "use_ipv6_fakeip": false,
            "block_external_dns": true,
            "allowed_dns_ipv4s": ["1.1.1.1"],
            "direct_dns_servers": ["223.5.5.5"],
            "idx_path": null,
            "if_index": 0,
            "socks5_host": null,
            "socks5_port": 0,
            "socks5_user": null,
            "socks5_pass": null,
            "outbound_slots": [
                {
                    "outbound_id": 300,
                    "id": "sg-node-300",
                    "label": "SG-300",
                    "kind": "anytls",
                    "server": "sg.example.com",
                    "port": 443,
                    "password": "pw",
                    "sni": "sg.example.com",
                    "resolved_ips": ["1.2.3.4"]
                }
            ]
        }"#;
        let cfg: V4EngineConfig = serde_json::from_str(json).expect("parse v6 cfg");
        let pool = build_outbound_pool(&cfg);
        assert_eq!(pool.resolve_outbound(300, RuleFallbackPolicy::StrictReject), Ok(300));
        assert_eq!(pool.get(300).unwrap().id, "sg-node-300");
    }

    #[test]
    fn interface_send_error_detection() {
        let enobufs = std::io::Error::from_raw_os_error(libc::ENOBUFS);
        let enetdown = std::io::Error::from_raw_os_error(libc::ENETDOWN);
        let other = std::io::Error::from_raw_os_error(libc::EAGAIN);
        assert!(is_interface_send_error(&enobufs));
        assert!(is_interface_send_error(&enetdown));
        assert!(!is_interface_send_error(&other));
    }

    #[test]
    fn icmp_port_unreach_quic_fast_reject_checksums_valid() {
        let udp4 = wrap_ipv4_udp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(198, 18, 0, 17),
            54321,
            443,
            b"quic-init",
        );
        let icmp4 = wrap_ipv4_icmp_port_unreach(&udp4).expect("icmp4");
        assert_eq!(icmp4[9], 1);
        assert_eq!(icmp4[20], 3);
        assert_eq!(icmp4[21], 3);
        assert_eq!(&icmp4[12..16], &[198, 18, 0, 17]);
        assert_eq!(&icmp4[16..20], &[172, 16, 0, 2]);
        assert_eq!(ipv4_checksum(&icmp4[..20]), 0);
        assert_eq!(fold_checksum(sum_words(&icmp4[20..])), 0);

        let udp6 = wrap_ipv6_udp(
            Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 2),
            Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1),
            54321,
            443,
            b"quic6-init",
        );
        let icmp6 = wrap_ipv6_icmp_port_unreach(&udp6).expect("icmp6");
        assert_eq!(icmp6[6], 58);
        assert_eq!(icmp6[40], 1);
        assert_eq!(icmp6[41], 4);
        assert_eq!(&icmp6[8..24], &udp6[24..40]);
        assert_eq!(&icmp6[24..40], &udp6[8..24]);
        let plen = u16::from_be_bytes([icmp6[4], icmp6[5]]) as u32;
        let s = sum_words(&icmp6[8..24]) + sum_words(&icmp6[24..40]) + 58u32 + plen + sum_words(&icmp6[40..]);
        assert_eq!(fold_checksum(s), 0);
    }

    #[test]
    fn anytls_udp_policy_isolates_from_wg_and_exports_metrics_json() {
        assert_eq!(
            decide_anytls_udp_action(AnyTlsQuicPolicy::FastFallbackTcp, 443),
            AnyTlsUdpAction::IcmpPortUnreachable
        );
        assert_eq!(
            decide_anytls_udp_action(AnyTlsQuicPolicy::FastFallbackTcp, 19302),
            AnyTlsUdpAction::SendViaUot
        );
        assert_eq!(
            decide_anytls_udp_action(AnyTlsQuicPolicy::UdpOverTcp, 443),
            AnyTlsUdpAction::SendViaUot
        );
        assert_eq!(
            decide_anytls_udp_action(AnyTlsQuicPolicy::Drop, 443),
            AnyTlsUdpAction::Drop
        );
        assert_eq!(
            decide_anytls_udp_action(AnyTlsQuicPolicy::Drop, 19302),
            AnyTlsUdpAction::Drop
        );

        let mut pool = OutboundPool::new();
        pool.set_single(
            0,
            Some(OutboundSlot::warp(
                "primary".to_string(),
                "AWG".to_string(),
                true,
                "162.159.192.1:2408".to_string(),
                false,
            )),
        );
        pool.set_single(
            101,
            Some(OutboundSlot::anytls(
                "sg-1".to_string(),
                "SG-AnyTLS".to_string(),
                AnyTlsConfig::default(),
            )),
        );
        let mut tel_map: HashMap<u16, Arc<OutboundUdpTelemetry>> = HashMap::new();
        let t = Arc::new(OutboundUdpTelemetry::default());
        t.icmp443_rejects.store(7, Ordering::Relaxed);
        t.record_v2_rejected();
        tel_map.insert(101, t);

        let json = serialize_anytls_metrics_json(&pool, &tel_map, 0);
        assert!(json.contains("\"outbound_id\":101"));
        assert!(json.contains("\"icmp443_rejects\":7"));
        assert!(json.contains("\"uot_downgrade_state\":\"v1_fallback\""));
        assert!(!json.contains("\"outbound_id\":0"));
    }

    #[test]
    fn parse_outbounds_json_accepts_array_and_wrapper() {
        let arr = r#"[{"slot":1,"id":"n1","label":"SG1","kind":"anytls","server":"sg1.test","port":443,"password":"pw","sni":"sg1.test"}]"#;
        let parsed_arr = parse_outbounds_json(arr).expect("array form");
        assert_eq!(parsed_arr.len(), 1);
        assert_eq!(parsed_arr[0].slot, 1);

        let wrapped = r#"{"outbound_slots":[{"outbound_id":2,"id":"n2","label":"JP1","kind":"anytls","server":"jp1.test","port":443,"password":"pw","sni":"jp1.test"}]}"#;
        let parsed_wrap = parse_outbounds_json(wrapped).expect("wrapped form");
        assert_eq!(parsed_wrap.len(), 1);
        assert_eq!(parsed_wrap[0].slot, 2);
    }

    #[test]
    fn direct_dns_helpers_rewrite_tx_id_and_frame_tcp() {
        let orig = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01];
        let patched = rewrite_dns_tx_id(&orig, [0xAB, 0xCD]);
        assert_eq!(&patched[..2], &[0xAB, 0xCD]);
        assert_eq!(&patched[2..], &orig[2..]);
        assert_eq!(rewrite_dns_tx_id(&[0x01], [0xAA, 0xBB]), vec![0x01]);

        let frame = encode_tcp_dns_frame(&orig).expect("valid frame");
        assert_eq!(&frame[..2], &[0x00, 0x06]);
        assert_eq!(&frame[2..], orig.as_slice());
        assert!(encode_tcp_dns_frame(&[]).is_none());
    }

    #[test]
    fn direct_dns_race_two_options_prefers_first_some_and_falls_back() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("tokio test rt");
        rt.block_on(async {
            let fast_win = race_two_options(
                async {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Some(vec![1u8, 2])
                },
                async { Some(vec![3u8, 4]) },
            )
            .await;
            assert_eq!(fast_win, Some(vec![3u8, 4]));

            let fallback_win = race_two_options(
                async { None },
                async {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Some(vec![5u8, 6])
                },
            )
            .await;
            assert_eq!(fallback_win, Some(vec![5u8, 6]));

            let both_none = race_two_options(async { None }, async { None }).await;
            assert_eq!(both_none, None);
        });
    }
}
