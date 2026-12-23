use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, Notify, Semaphore};
use tokio_rustls::TlsConnector;

use crate::anytls::mux::{
    global_active_mux_sessions, is_benign_local_disconnect, AnyTlsMuxSession, DownlinkEvent,
    MuxTelemetry,
};
use crate::anytls::proto::{build_auth_header, AnyTlsFrame, TargetAddr};
use crate::anytls::AnyTlsConfig;
use crate::anytls_probe::build_rustls_config;

/// Maximum concurrent active multiplexed TLS sessions per outbound node.
const MAX_MUX_SESSIONS_PER_POOL: usize = 6;
/// Global cap across all AnyTLS pools to bound TLS state memory under 50 MiB Jetsam.
const MAX_GLOBAL_MUX_SESSIONS: usize = 16;
/// Maximum concurrent cold-start dials per pool to eliminate TLS handshake thundering herd.
const MAX_CONCURRENT_COLD_DIALS_PER_POOL: usize = 2;
static GLOBAL_PENDING_DIALS: AtomicUsize = AtomicUsize::new(0);

#[derive(Default, Debug)]
pub struct AnyTlsPoolMetrics {
    pub handshakes_total: AtomicU64,
    pub handshake_failures: AtomicU64,
    pub last_handshake_ms: AtomicU64,
    pub pool_hits: AtomicU64,
    pub invalidations: AtomicU64,
    pub eaddrnotavail_resets: AtomicU64,
}

pub struct AnyTlsSessionPool {
    config: AnyTlsConfig,
    connector: Result<TlsConnector, String>,
    sessions: Mutex<Vec<Arc<AnyTlsMuxSession>>>,
    cached_resolved_ips: Mutex<Vec<IpAddr>>,
    generation: AtomicU64,
    last_invalidate_ms: AtomicU64,
    last_invalidate_reason: AtomicU8,
    gen_tx: watch::Sender<u64>,
    if_index: AtomicU32,
    is_global_mode: AtomicBool,
    pending_dials: AtomicUsize,
    cold_dial_sem: Arc<Semaphore>,
    telemetry: Mutex<Option<MuxTelemetry>>,
    pub metrics: Arc<AnyTlsPoolMetrics>,
}

impl AnyTlsSessionPool {
    pub fn new(config: AnyTlsConfig) -> Self {
        let alpn_refs: Vec<&str> = config.alpn.iter().map(String::as_str).collect();
        let connector = build_rustls_config(config.insecure, &alpn_refs)
            .map(TlsConnector::from)
            .map_err(|e| format!("anytls tls config init failed: {e}"));
        let (gen_tx, _) = watch::channel(1u64);
        let initial_ips: Vec<IpAddr> = config
            .resolved_ips
            .iter()
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .collect();
        Self {
            config,
            connector,
            sessions: Mutex::new(Vec::with_capacity(MAX_MUX_SESSIONS_PER_POOL)),
            cached_resolved_ips: Mutex::new(initial_ips),
            generation: AtomicU64::new(1),
            last_invalidate_ms: AtomicU64::new(0),
            last_invalidate_reason: AtomicU8::new(0),
            gen_tx,
            if_index: AtomicU32::new(0),
            is_global_mode: AtomicBool::new(false),
            pending_dials: AtomicUsize::new(0),
            cold_dial_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_COLD_DIALS_PER_POOL)),
            telemetry: Mutex::new(None),
            metrics: Arc::new(AnyTlsPoolMetrics::default()),
        }
    }

    pub fn set_telemetry(&self, tel: MuxTelemetry) {
        if let Ok(mut g) = self.telemetry.lock() {
            *g = Some(tel);
        }
    }

    pub fn set_if_index(&self, idx: u32) {
        self.if_index.store(idx, Ordering::Relaxed);
    }

    pub fn set_global_mode(&self, is_global: bool) {
        self.is_global_mode.store(is_global, Ordering::Relaxed);
    }

    pub fn config(&self) -> &AnyTlsConfig {
        &self.config
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions
            .lock()
            .map(|v| v.iter().filter(|s| !s.is_closed()).count())
            .unwrap_or(0)
    }

    pub fn active_stream_count(&self) -> usize {
        self.sessions
            .lock()
            .map(|v| {
                v.iter()
                    .filter(|s| !s.is_closed())
                    .map(|s| s.active_stream_count())
                    .sum()
            })
            .unwrap_or(0)
    }

    pub fn idle_count(&self) -> usize {
        self.sessions
            .lock()
            .map(|v| {
                v.iter()
                    .filter(|s| !s.is_closed() && s.active_stream_count() == 0)
                    .count()
            })
            .unwrap_or(0)
    }

    /// Immediately invalidates all active and idle sessions via `watch<u64>` generation broadcast
    /// (e.g. Wi-Fi <-> 5G handoff, wake from sleep, or EADDRNOTAVAIL).
    fn invalidate_all_with_reason(&self, is_eaddrnotavail: bool, reason_code: u8) {
        let mut list = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now_ms = crate::anytls::monotonic_boot_ms().saturating_add(1);
        let has_live = list.iter().any(|s| !s.is_closed());
        if !is_eaddrnotavail && reason_code != 1 && !has_live {
            let last_ms = self.last_invalidate_ms.load(Ordering::Acquire);
            if last_ms > 0 && now_ms.saturating_sub(last_ms) < 1_500 {
                return;
            }
        }
        self.last_invalidate_ms.store(now_ms, Ordering::Release);
        self.last_invalidate_reason.store(reason_code, Ordering::Release);
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.gen_tx.send_replace(next_gen);
        self.metrics.invalidations.fetch_add(1, Ordering::Relaxed);
        if is_eaddrnotavail {
            self.metrics
                .eaddrnotavail_resets
                .fetch_add(1, Ordering::Relaxed);
        }
        for s in list.drain(..) {
            s.mark_closed();
        }
    }

    fn last_invalidate_reason_str(&self) -> &'static str {
        match self.last_invalidate_reason.load(Ordering::Acquire) {
            1 => "handoff",
            2 => "eaddrnotavail(49)",
            3 => "enobufs(55)",
            _ => "none",
        }
    }

    /// Immediately invalidates all active and idle sessions via `watch<u64>` generation broadcast
    /// (e.g. Wi-Fi <-> 5G handoff, wake from sleep, or EADDRNOTAVAIL).
    pub fn invalidate_all(&self, is_eaddrnotavail: bool) {
        self.invalidate_all_with_reason(is_eaddrnotavail, if is_eaddrnotavail { 2 } else { 1 });
    }

    /// `EADDRNOTAVAIL` (os error 49) or `ENOBUFS` on an established socket triggers generation
    /// invalidation only when live (non-closed) sessions exist; avoids thrashing cold-dial waiters.
    pub fn handle_io_error(&self, err: &std::io::Error) {
        let is_49 = err.raw_os_error() == Some(libc::EADDRNOTAVAIL);
        let is_55 = err.raw_os_error() == Some(libc::ENOBUFS);
        if is_49 || is_55 {
            let now_ms = crate::anytls::monotonic_boot_ms().saturating_add(1);
            let last_ms = self.last_invalidate_ms.load(Ordering::Acquire);
            if last_ms > 0 && now_ms.saturating_sub(last_ms) < 1_500 {
                return;
            }
            let has_live = self
                .sessions
                .lock()
                .map(|l| l.iter().any(|s| !s.is_closed()))
                .unwrap_or(false);
            if has_live {
                self.invalidate_all_with_reason(is_49, if is_49 { 2 } else { 3 });
            }
        }
    }

    pub fn prune_expired(&self) -> usize {
        let timeout = Duration::from_secs(self.config.idle_session_timeout_secs.max(15) as u64);
        self.prune_expired_with_age(timeout)
    }

    pub fn prune_expired_with_age(&self, max_idle_age: Duration) -> usize {
        let cur_gen = self.generation.load(Ordering::Acquire);
        let min_keep = if max_idle_age.is_zero() {
            0
        } else {
            self.config.min_idle_session as usize
        };
        let mut removed = 0usize;
        if let Ok(mut list) = self.sessions.lock() {
            let before = list.len();
            let mut kept_idle = 0usize;
            // Iterate newest-first by sorting live idle sessions by ascending idle_duration
            // when min_keep > 0 so the freshest idle TLS sessions survive periodic pruning.
            if min_keep > 0 {
                list.sort_by_key(|s| s.idle_duration());
            }
            list.retain(|s| {
                if s.is_closed() || s.generation() != cur_gen {
                    s.mark_closed();
                    return false;
                }
                if s.active_stream_count() > 0 {
                    return true;
                }
                if s.idle_duration() < max_idle_age || kept_idle < min_keep {
                    kept_idle += 1;
                    return true;
                }
                s.mark_closed();
                false
            });
            removed = before.saturating_sub(list.len());
        }
        removed
    }

    async fn dial_authenticated_mux_session(&self) -> Result<Arc<AnyTlsMuxSession>, String> {
        let started = Instant::now();
        let cur_gen = self.generation.load(Ordering::Acquire);
        // Reserve a global dial slot so multi-node OutboundPools cannot overshoot MAX_GLOBAL_MUX_SESSIONS.
        loop {
            let pending = GLOBAL_PENDING_DIALS.load(Ordering::Acquire);
            if global_active_mux_sessions().saturating_add(pending) >= MAX_GLOBAL_MUX_SESSIONS {
                if let Some(existing) = self.pick_reusable_session(cur_gen).0 {
                    return Ok(existing);
                }
                return Err("anytls global mux session limit reached".to_string());
            }
            if GLOBAL_PENDING_DIALS
                .compare_exchange(pending, pending + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        struct GlobalDialGuard;
        impl Drop for GlobalDialGuard {
            fn drop(&mut self) {
                GLOBAL_PENDING_DIALS.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _global_dial_guard = GlobalDialGuard;
        let mut gen_rx = self.gen_tx.subscribe();
        if *gen_rx.borrow() != cur_gen {
            return Err("anytls dial aborted by network handoff".to_string());
        }
        let cur_if = self.if_index.load(Ordering::Relaxed);
        let is_global = self.is_global_mode.load(Ordering::Relaxed);
        let eff_if = cur_if;
        if is_global && eff_if == 0 {
            return Err("anytls dial deferred by network handoff (global mode awaiting bound interface)".to_string());
        }

        let initial_ips = self
            .cached_resolved_ips
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        let dial_fut = connect_bound_tcp_host_zero_loop(
            &self.config.server,
            self.config.port,
            &initial_ips,
            eff_if,
            is_global,
        );

        let (tcp, refreshed_ips, used_if) = tokio::select! {
            biased;
            _ = gen_rx.changed() => {
                return Err("anytls dial aborted by network handoff".to_string());
            }
            res = dial_fut => {
                res.map_err(|e| {
                    if is_local_interface_down_error(&e) {
                        // Strictly local physical interface tear-down (excluding remote TCP ECONNRESET & ENOBUFS):
                        // tag as network handoff so the node's circuit breaker and handshake_failures are not penalized.
                        format!("anytls tcp connect deferred by network handoff (if={eff_if}): {e}")
                    } else {
                        // Do not broadcast pool-wide invalidation on a single cold TCP connect failure
                        // (common on transient multi-PDP 5G interfaces); only live-session I/O resets the pool.
                        self.metrics.handshake_failures.fetch_add(1, Ordering::Relaxed);
                        format!("anytls tcp connect failed (if={eff_if}): {e}")
                    }
                })?
            }
        };

        if used_if > 0 && used_if != eff_if {
            let _ = self.if_index.compare_exchange(eff_if, used_if, Ordering::AcqRel, Ordering::Acquire);
            if crate::v4_engine::ACTIVE_PHYSICAL_IF_INDEX
                .compare_exchange(eff_if, used_if, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                crate::v4_engine::invalidate_nat64_cache();
            }
        }
        if let Some(new_ips) = refreshed_ips {
            if let Ok(mut g) = self.cached_resolved_ips.lock() {
                *g = new_ips;
            }
        }

        let sni_host = if self.config.sni.is_empty() {
            self.config.server.clone()
        } else {
            self.config.sni.clone()
        };
        let server_name = rustls::pki_types::ServerName::try_from(sni_host)
            .map_err(|_| "invalid anytls sni".to_string())?;

        let connector = self.connector.as_ref().map_err(|e| e.clone())?;
        let tls_fut = tokio::time::timeout(
            Duration::from_secs(6),
            connector.connect(server_name, tcp),
        );
        let mut tls = tokio::select! {
            biased;
            _ = gen_rx.changed() => {
                return Err("anytls tls handshake aborted by network handoff".to_string());
            }
            res = tls_fut => {
                res.map_err(|_| {
                    self.metrics.handshake_failures.fetch_add(1, Ordering::Relaxed);
                    "anytls tls handshake timeout".to_string()
                })?
                .map_err(|e| {
                    if is_local_interface_down_error(&e) {
                        format!("anytls tls handshake deferred by network handoff: {e}")
                    } else {
                        self.metrics.handshake_failures.fetch_add(1, Ordering::Relaxed);
                        format!("anytls tls handshake failed: {e}")
                    }
                })?
            }
        };

        let mut init_bytes = build_auth_header(&self.config.password, 30);
        AnyTlsFrame::Settings(
            "v=2\nclient=DSVPN/8.1.2\npadding-md5=75cff2ad89aadf5e257059ee571ebe11".to_string(),
        )
        .encode(&mut init_bytes)?;
        let auth_res: Result<(), String> = tokio::select! {
            biased;
            _ = gen_rx.changed() => Err("anytls dial aborted by network handoff".to_string()),
            _ = tokio::time::sleep(Duration::from_secs(6)) => {
                self.metrics.handshake_failures.fetch_add(1, Ordering::Relaxed);
                Err("anytls auth write timeout".to_string())
            }
            r = async {
                tls.write_all(&init_bytes).await.map_err(|e| {
                    self.handle_io_error(&e);
                    if is_local_interface_down_error(&e) {
                        format!("anytls auth write deferred by network handoff: {e}")
                    } else {
                        self.metrics.handshake_failures.fetch_add(1, Ordering::Relaxed);
                        format!("anytls auth write failed: {e}")
                    }
                })?;
                tls.flush().await.map_err(|e| {
                    self.handle_io_error(&e);
                    if is_local_interface_down_error(&e) {
                        format!("anytls auth flush deferred by network handoff: {e}")
                    } else {
                        self.metrics.handshake_failures.fetch_add(1, Ordering::Relaxed);
                        format!("anytls auth flush failed: {e}")
                    }
                })?;
                Ok::<(), String>(())
            } => r,
        };
        auth_res?;

        if self.generation.load(Ordering::Acquire) != cur_gen {
            return Err("anytls dial aborted by network handoff".to_string());
        }

        let elapsed = started.elapsed().as_millis() as u64;
        self.metrics
            .handshakes_total
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .last_handshake_ms
            .store(elapsed, Ordering::Relaxed);

        let tel = self.telemetry.lock().ok().and_then(|g| g.clone());
        let sess = AnyTlsMuxSession::spawn(tls, cur_gen, self.gen_tx.subscribe(), tel);

        {
            let mut list = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if self.generation.load(Ordering::Acquire) != cur_gen {
                sess.mark_closed();
                return Err("anytls dial aborted by network handoff".to_string());
            }
            list.retain(|s| !s.is_closed() && s.generation() == cur_gen);
            if list.len() < MAX_MUX_SESSIONS_PER_POOL {
                list.push(Arc::clone(&sess));
            } else {
                // Avoid leaking an orphaned unpooled TLS session when concurrent dials raced.
                sess.mark_closed();
                if let Some(existing) = list
                    .iter()
                    .filter(|s| s.can_accept_stream(cur_gen))
                    .min_by_key(|s| s.active_stream_count())
                    .cloned()
                {
                    return Ok(existing);
                }
                return Err("anytls mux session pool full".to_string());
            }
        }
        Ok(sess)
    }

    /// Pre-warms up to `count.min(2)` parallel TLS 1.3 mux sessions in the background so the
    /// first user requests after switching from WG/AWG to AnyTLS hit a warm pool immediately.
    pub fn prewarm(self: &Arc<Self>, count: usize) {
        if self.if_index.load(Ordering::Relaxed) == 0 {
            return;
        }
        let target = count.min(2).min(MAX_MUX_SESSIONS_PER_POOL);
        let cur_gen = self.generation.load(Ordering::Acquire);
        let (_, live_count) = self.pick_reusable_session(cur_gen);
        for _ in 0..target.saturating_sub(live_count) {
            self.spawn_background_scale_up(live_count);
        }
    }

    /// Spawns at most one non-blocking background TLS dial per call when headroom allows,
    /// using `pending_dials` with an RAII drop guard to eliminate thundering-herd handshake stalls.
    fn spawn_background_scale_up(self: &Arc<Self>, live_count: usize) {
        if self.is_global_mode.load(Ordering::Relaxed) && self.if_index.load(Ordering::Relaxed) == 0 {
            return;
        }
        if live_count >= MAX_MUX_SESSIONS_PER_POOL
            || global_active_mux_sessions() >= MAX_GLOBAL_MUX_SESSIONS
        {
            return;
        }
        let in_flight = self.pending_dials.load(Ordering::Acquire);
        let global_in_flight = GLOBAL_PENDING_DIALS.load(Ordering::Acquire);
        if live_count.saturating_add(in_flight) >= MAX_MUX_SESSIONS_PER_POOL
            || global_active_mux_sessions().saturating_add(global_in_flight) >= MAX_GLOBAL_MUX_SESSIONS
            || in_flight >= 2
        {
            return;
        }
        if self
            .pending_dials
            .compare_exchange(in_flight, in_flight + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        struct PendingDialGuard(Arc<AnyTlsSessionPool>);
        impl Drop for PendingDialGuard {
            fn drop(&mut self) {
                self.0.pending_dials.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let guard = PendingDialGuard(Arc::clone(self));
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                guard.0.dial_authenticated_mux_session(),
            )
            .await;
        });
    }

    fn pick_reusable_session(&self, cur_gen: u64) -> (Option<Arc<AnyTlsMuxSession>>, usize) {
        self.sessions
            .lock()
            .ok()
            .map(|list| {
                let live = list
                    .iter()
                    .filter(|s| s.can_accept_stream(cur_gen))
                    .count();
                let best = list
                    .iter()
                    .filter(|s| s.can_accept_stream(cur_gen))
                    .min_by_key(|s| s.active_stream_count())
                    .cloned();
                (best, live)
            })
            .unwrap_or((None, 0))
    }

    pub async fn acquire_mux_session(self: &Arc<Self>) -> Result<Arc<AnyTlsMuxSession>, String> {
        self.prune_expired();
        let deadline = Instant::now() + Duration::from_secs(8);
        let start_gen = self.generation.load(Ordering::Acquire);
        let mut last_handoff_err: Option<String> = None;
        for attempt in 0..12u32 {
            let cur_gen = self.generation.load(Ordering::Acquire);
            let (reusable, live_count) = self.pick_reusable_session(cur_gen);
            // Never block concurrent image/API/video requests on a 400-600ms cold TLS handshake when
            // a warm session is available; dispatch immediately and scale up in the background.
            if let Some(sess) = reusable {
                if sess.active_stream_count() >= 1 && live_count < MAX_MUX_SESSIONS_PER_POOL {
                    self.spawn_background_scale_up(live_count);
                }
                self.metrics.pool_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(sess);
            }
            // Cold-start / post-handoff gate: bound concurrent dials per pool to prevent Jetsam thundering herd.
            let mut gen_rx = self.gen_tx.subscribe();
            let permit = tokio::select! {
                biased;
                _ = gen_rx.wait_for(|&g| g != cur_gen) => {
                    if attempt < 11 && Instant::now() < deadline {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        continue;
                    }
                    return Err(format!(
                        "anytls cold dial aborted by network handoff (reason={}, gen={}->{}, if={})",
                        self.last_invalidate_reason_str(),
                        start_gen,
                        self.generation.load(Ordering::Acquire),
                        self.if_index.load(Ordering::Relaxed)
                    ));
                }
                res = tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), self.cold_dial_sem.acquire()) => {
                    match res {
                        Ok(Ok(p)) => p,
                        Ok(Err(_)) => return Err("anytls cold dial semaphore closed".to_string()),
                        Err(_) => return Err("anytls cold dial wait timed out".to_string()),
                    }
                }
            };
            // Double-check: an earlier cold dialer may have populated a warm session while we waited.
            let fresh_gen = self.generation.load(Ordering::Acquire);
            if fresh_gen != cur_gen {
                drop(permit);
                if attempt < 11 && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    continue;
                }
                return Err(format!(
                    "anytls cold dial aborted by network handoff (reason={}, gen={}->{}, if={})",
                    self.last_invalidate_reason_str(),
                    start_gen,
                    fresh_gen,
                    self.if_index.load(Ordering::Relaxed)
                ));
            }
            let (reusable2, live_count2) = self.pick_reusable_session(fresh_gen);
            if let Some(sess) = reusable2 {
                if sess.active_stream_count() >= 1 && live_count2 < MAX_MUX_SESSIONS_PER_POOL {
                    self.spawn_background_scale_up(live_count2);
                }
                self.metrics.pool_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(sess);
            }
            let dial_res = match tokio::time::timeout(
                Duration::from_secs(10),
                self.dial_authenticated_mux_session(),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => Err("anytls cold dial overall timeout (10s)".to_string()),
            };
            match dial_res {
                Ok(sess) => {
                    // Pre-warm a second parallel TLS connection in the background for bursty video + thumbnails.
                    self.spawn_background_scale_up(1);
                    return Ok(sess);
                }
                Err(e) if attempt < 11 && Instant::now() < deadline && e.contains("network handoff") => {
                    last_handoff_err = Some(e);
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_handoff_err.unwrap_or_else(|| {
            format!(
                "anytls cold dial aborted by network handoff (reason={}, gen={}->{}, if={})",
                self.last_invalidate_reason_str(),
                start_gen,
                self.generation.load(Ordering::Acquire),
                self.if_index.load(Ordering::Relaxed)
            )
        }))
    }

    pub async fn acquire_session(self: &Arc<Self>) -> Result<AnyTlsStreamHandle<'_>, String> {
        let session = self.acquire_mux_session().await?;
        Ok(AnyTlsStreamHandle {
            pool: self.as_ref(),
            session,
        })
    }
}

pub struct AnyTlsStreamHandle<'a> {
    pool: &'a AnyTlsSessionPool,
    session: Arc<AnyTlsMuxSession>,
}

impl<'a> AnyTlsStreamHandle<'a> {
    pub async fn relay_bidirectional<S>(
        self,
        client_stream: S,
        target: &TargetAddr,
        tx_counter: Option<&AtomicU64>,
        tx_packets_counter: Option<&AtomicU64>,
    ) -> Result<(), String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.relay_bidirectional_with_prefix(client_stream, target, &[], tx_counter, tx_packets_counter)
            .await
    }

    pub async fn relay_bidirectional_with_prefix<S>(
        self,
        client_stream: S,
        target: &TargetAddr,
        initial_payload: &[u8],
        tx_counter: Option<&AtomicU64>,
        tx_packets_counter: Option<&AtomicU64>,
    ) -> Result<(), String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut mux_stream = self.session.open_stream(target).await?;
        let mux_tx = mux_stream.sender();
        let (mut cli_rd, mut cli_wr) = tokio::io::split(client_stream);
        let mut gen_rx = self.pool.gen_tx.subscribe();
        let mut gen_rx_down = self.pool.gen_tx.subscribe();
        let expected_gen = self.session.generation();

        const ANYTLS_STREAM_IDLE_TIMEOUT_MS: u64 = 300_000;
        const ANYTLS_IDLE_POLL_INTERVAL: Duration = Duration::from_secs(30);
        let activity_notify = Notify::new();

        let res: Result<(), String> = {
            let idle_fut = async {
                let mut last_activity_boot_ms = crate::anytls::monotonic_boot_ms();
                let idle_sleep = tokio::time::sleep(ANYTLS_IDLE_POLL_INTERVAL);
                tokio::pin!(idle_sleep);
                loop {
                    tokio::select! {
                        _ = &mut idle_sleep => {
                            if crate::anytls::monotonic_boot_ms().saturating_sub(last_activity_boot_ms) >= ANYTLS_STREAM_IDLE_TIMEOUT_MS {
                                return;
                            }
                            idle_sleep.as_mut().reset(tokio::time::Instant::now() + ANYTLS_IDLE_POLL_INTERVAL);
                        }
                        _ = activity_notify.notified() => {
                            last_activity_boot_ms = crate::anytls::monotonic_boot_ms();
                            idle_sleep.as_mut().reset(tokio::time::Instant::now() + ANYTLS_IDLE_POLL_INTERVAL);
                        }
                    }
                }
            };

            let downlink_fut = async {
                while let Some(down_ev) = mux_stream.recv().await {
                    match down_ev {
                        DownlinkEvent::Data(data) => {
                            if !data.is_empty() {
                                activity_notify.notify_one();
                                let write_res = tokio::select! {
                                    biased;
                                    _ = gen_rx_down.wait_for(|&g| g != expected_gen) => {
                                        return Ok(());
                                    }
                                    _ = tokio::time::sleep(Duration::from_secs(20)) => {
                                        return Ok(());
                                    }
                                    res = cli_wr.write_all(&data) => res,
                                };
                                if let Err(e) = write_res {
                                    if is_benign_local_disconnect(&e) {
                                        return Ok(());
                                    }
                                    return Err(format!("client write failed: {e}"));
                                }
                            }
                        }
                        DownlinkEvent::Fin => return Ok(()),
                        DownlinkEvent::Error(err) => {
                            return Err(format!("anytls stream error: {err}"));
                        }
                    }
                }
                Ok(())
            };

            let uplink_fut = async {
                if !initial_payload.is_empty() {
                    activity_notify.notify_one();
                    mux_tx.send_data(initial_payload).await?;
                    if let Some(counter) = tx_counter {
                        counter.fetch_add(initial_payload.len() as u64, Ordering::Relaxed);
                    }
                    if let Some(pkt_counter) = tx_packets_counter {
                        pkt_counter.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let mut up_buf = vec![0u8; 32768];
                loop {
                    match cli_rd.read(&mut up_buf).await {
                        Ok(0) => {
                            mux_tx.send_half_close_fin().await;
                            return Ok(true);
                        }
                        Ok(n) => {
                            if n > 0 {
                                activity_notify.notify_one();
                            }
                            mux_tx.send_data(&up_buf[..n]).await?;
                            if n > 0 {
                                if let Some(counter) = tx_counter {
                                    counter.fetch_add(n as u64, Ordering::Relaxed);
                                }
                                if let Some(pkt_counter) = tx_packets_counter {
                                    pkt_counter.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        Err(e) => {
                            if is_benign_local_disconnect(&e) {
                                return Ok(false);
                            }
                            return Err(format!("client read failed: {e}"));
                        }
                    }
                }
            };

            tokio::pin!(idle_fut);
            tokio::pin!(downlink_fut);
            tokio::pin!(uplink_fut);

            enum MainLoopOutcome {
                Finished(Result<(), String>),
                HalfCloseDrain,
            }

            let outcome = tokio::select! {
                _ = gen_rx.wait_for(|&g| g != expected_gen) => MainLoopOutcome::Finished(Ok(())),
                _ = &mut idle_fut => MainLoopOutcome::Finished(Ok(())),
                down_res = &mut downlink_fut => MainLoopOutcome::Finished(down_res),
                up_res = &mut uplink_fut => match up_res {
                    Ok(true) => MainLoopOutcome::HalfCloseDrain,
                    Ok(false) => MainLoopOutcome::Finished(Ok(())),
                    Err(e) => MainLoopOutcome::Finished(Err(e)),
                },
            };

            match outcome {
                MainLoopOutcome::Finished(r) => r,
                MainLoopOutcome::HalfCloseDrain => {
                    // Client half-closed: drain trailing downlink frames for up to 5s.
                    tokio::select! {
                        biased;
                        _ = gen_rx.wait_for(|&g| g != expected_gen) => Ok(()),
                        _ = tokio::time::sleep(Duration::from_secs(5)) => Ok(()),
                        down_res = &mut downlink_fut => down_res,
                    }
                }
            }
        };

        mux_tx.send_fin_best_effort();
        let _ = tokio::time::timeout(Duration::from_secs(1), cli_wr.shutdown()).await;
        res
    }

    pub async fn exchange_tcp_dns(
        self,
        dns_server: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>, String> {
        if query.is_empty() || query.len() > u16::MAX as usize {
            return Err("invalid dns query length".to_string());
        }
        let target = match dns_server {
            SocketAddr::V4(v4) => TargetAddr::V4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => TargetAddr::V6(*v6.ip(), v6.port()),
        };
        let mut mux_stream = self.session.open_stream(&target).await?;
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(query);
        mux_stream.send_data(&framed).await?;

        let mut dns_payload_acc = Vec::with_capacity(1024);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, mux_stream.recv())
                .await
                .map_err(|_| "anytls dns timeout".to_string())?;
            match ev {
                Some(DownlinkEvent::Data(data)) => {
                    dns_payload_acc.extend_from_slice(&data);
                    if dns_payload_acc.len() >= 2 {
                        let msg_len =
                            u16::from_be_bytes([dns_payload_acc[0], dns_payload_acc[1]]) as usize;
                        if msg_len == 0 || msg_len > 16_384 {
                            mux_stream.send_fin_best_effort();
                            return Err("anytls dns invalid response length".to_string());
                        }
                        if dns_payload_acc.len() >= 2 + msg_len {
                            mux_stream.send_fin_best_effort();
                            return Ok(dns_payload_acc[2..2 + msg_len].to_vec());
                        }
                    }
                }
                Some(DownlinkEvent::Error(e)) => return Err(format!("anytls dns error: {e}")),
                Some(DownlinkEvent::Fin) | None => return Err("anytls dns eof".to_string()),
            }
        }
    }
}

fn bind_anytls_socket_if(sock: &Socket, is_v6: bool, if_index: u32) -> std::io::Result<()> {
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

#[inline]
fn is_if_bind_retryable(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EADDRNOTAVAIL)
            | Some(libc::ENETUNREACH)
            | Some(libc::EHOSTUNREACH)
            | Some(libc::ENETDOWN)
            | Some(libc::EPIPE)
            | Some(libc::ECONNRESET)
            | Some(libc::ENXIO)
    )
}

async fn connect_single_tcp_addr(
    addr: SocketAddr,
    if_index: u32,
    is_global_mode: bool,
) -> std::io::Result<TcpStream> {
    let try_once = |bind_if: u32, force_nat64: bool| async move {
        let addr = match addr {
            SocketAddr::V4(v4) if force_nat64 => crate::v4_engine::synthesize_nat64_v6(v4),
            _ => crate::v4_engine::synthesize_nat64_target(addr),
        };
        let is_v6 = addr.is_ipv6();
        let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        let _ = sock.set_nonblocking(true);
        let _ = sock.set_nodelay(true);
        let ka = TcpKeepalive::new()
            .with_time(Duration::from_secs(60))
            .with_interval(Duration::from_secs(15));
        let _ = sock.set_tcp_keepalive(&ka);
        if sock.set_recv_buffer_size(256 * 1024).is_err() {
            let _ = sock.set_recv_buffer_size(128 * 1024);
        }
        if sock.set_send_buffer_size(256 * 1024).is_err() {
            let _ = sock.set_send_buffer_size(128 * 1024);
        }
        bind_anytls_socket_if(&sock, is_v6, bind_if)?;
        match sock.connect(&addr.into()) {
            Ok(()) => {}
            Err(e)
                if e.raw_os_error() == Some(libc::EINPROGRESS)
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        let std_tcp: std::net::TcpStream = sock.into();
        let stream = TcpStream::from_std(std_tcp)?;
        match tokio::time::timeout(Duration::from_secs(6), stream.writable()).await {
            Ok(Ok(())) => {
                if let Ok(Some(err)) = stream.take_error() {
                    return Err(err);
                }
                Ok(stream)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "anytls tcp connect timeout",
            )),
        }
    };

    // Pin to the active physical interface in both global and split modes so Wi-Fi <-> 5G / Airplane Mode
    // transitions and cold-start transients never send unbound (if_index == 0) sockets into utun.
    let _ = is_global_mode;
    let effective_if = if if_index > 0 {
        if_index
    } else if let Some(live_if) = crate::v4_engine::detect_live_physical_if_index(0) {
        live_if
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NetworkUnreachable,
            "anytls requires bound physical interface (network handoff)",
        ));
    };
    match try_once(effective_if, false).await {
        Ok(s) => Ok(s),
        Err(e) if is_if_bind_retryable(&e) => {
            if addr.is_ipv4() {
                if let Ok(s) = try_once(effective_if, true).await {
                    return Ok(s);
                }
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

/// Zero-loop TCP host dialer:
/// 1. Uses literal IP or Swift-supplied `resolved_ips` first (zero DNS lookup).
/// 2. If empty or all cached IPs fail (IP drift self-healing), resolves A records
///    directly over physical-interface `IP_BOUND_IF` UDP DNS (never `lookup_host`).
/// Happy-Eyeballs staggered TCP race: gives candidate 0 a 150ms head start, then races
/// candidate 1 concurrently so a blackholed/slow IP on 5G never stalls AnyTLS handshake for 3s+.
async fn race_tcp_candidates(
    candidates: &[IpAddr],
    port: u16,
    if_index: u32,
    is_global_mode: bool,
) -> std::io::Result<TcpStream> {
    if candidates.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "anytls no candidates",
        ));
    }
    if candidates.len() == 1 {
        return connect_single_tcp_addr(SocketAddr::new(candidates[0], port), if_index, is_global_mode).await;
    }
    let addr0 = SocketAddr::new(candidates[0], port);
    let addr1 = SocketAddr::new(candidates[1], port);
    let total_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let fut0 = connect_single_tcp_addr(addr0, if_index, is_global_mode);
    tokio::pin!(fut0);
    let mut last_err: Option<std::io::Error>;
    let first_phase = tokio::select! {
        res0 = &mut fut0 => Some(res0),
        _ = tokio::time::sleep(Duration::from_millis(150)) => None,
    };
    if let Some(res0) = first_phase {
        match res0 {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
        for &ip in &candidates[1..] {
            let Some(rem) = total_deadline.checked_duration_since(tokio::time::Instant::now()) else {
                break;
            };
            match tokio::time::timeout(rem, connect_single_tcp_addr(SocketAddr::new(ip, port), if_index, is_global_mode)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => break,
            }
        }
    } else {
        let fut1 = connect_single_tcp_addr(addr1, if_index, is_global_mode);
        tokio::pin!(fut1);
        enum RaceWinner {
            First(std::io::Result<TcpStream>),
            Second(std::io::Result<TcpStream>),
        }
        let winner = tokio::select! {
            r0 = &mut fut0 => Some(RaceWinner::First(r0)),
            r1 = &mut fut1 => Some(RaceWinner::Second(r1)),
            _ = tokio::time::sleep_until(total_deadline) => None,
        };
        match winner {
            Some(RaceWinner::First(Ok(s))) | Some(RaceWinner::Second(Ok(s))) => return Ok(s),
            Some(RaceWinner::First(Err(e1))) => {
                last_err = Some(e1);
                if let Ok(r) = tokio::time::timeout_at(total_deadline, fut1).await {
                    match r {
                        Ok(s) => return Ok(s),
                        Err(e2) => last_err = Some(e2),
                    }
                }
            }
            Some(RaceWinner::Second(Err(e1))) => {
                last_err = Some(e1);
                if let Ok(r) = tokio::time::timeout_at(total_deadline, fut0).await {
                    match r {
                        Ok(s) => return Ok(s),
                        Err(e2) => last_err = Some(e2),
                    }
                }
            }
            None => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "anytls tcp race deadline exceeded",
                ));
            }
        }
        for &ip in &candidates[2..] {
            let Some(rem) = total_deadline.checked_duration_since(tokio::time::Instant::now()) else {
                break;
            };
            match tokio::time::timeout(rem, connect_single_tcp_addr(SocketAddr::new(ip, port), if_index, is_global_mode)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => break,
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "anytls no reachable address",
        )
    }))
}

/// Returns true ONLY for strictly local physical-interface tear-down errors during Wi-Fi <-> Cellular
/// handovers, explicitly excluding remote TCP resets (`ECONNRESET`) and transient buffer pressure (`ENOBUFS`)
/// so dead/blocked remote nodes still trigger IP-drift DNS self-healing and circuit-breaker failover.
fn is_local_interface_down_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::NetworkUnreachable
        || matches!(
            err.raw_os_error(),
            Some(libc::ENETDOWN)
                | Some(libc::ENETUNREACH)
                | Some(libc::EHOSTUNREACH)
                | Some(libc::EADDRNOTAVAIL)
                | Some(libc::EPIPE)
                | Some(libc::ENXIO)
        )
}

async fn connect_bound_tcp_host_zero_loop(
    server: &str,
    port: u16,
    resolved_ips: &[IpAddr],
    if_index: u32,
    is_global_mode: bool,
) -> std::io::Result<(TcpStream, Option<Vec<IpAddr>>, u32)> {
    let mut candidates: Vec<IpAddr> = Vec::new();
    if let Ok(literal) = server.trim().parse::<IpAddr>() {
        candidates.push(literal);
    } else {
        candidates.extend_from_slice(resolved_ips);
    }

    let mut last_err: Option<std::io::Error> = None;
    if !candidates.is_empty() {
        match race_tcp_candidates(&candidates, port, if_index, is_global_mode).await {
            Ok(stream) => return Ok((stream, None, if_index)),
            Err(e) => last_err = Some(e),
        }
    }

    let is_local_if_err = last_err
        .as_ref()
        .is_some_and(is_local_interface_down_error);

    // IP drift self-healing or missing `resolved_ips`: resolve via direct physical UDP DNS.
    // Anti-loop gate: in both global and split modes, NEVER send unbound (if_index == 0) UDP/53 probes into utun.
    if server.trim().parse::<IpAddr>().is_err() && !is_local_if_err {
        let dns_if = if if_index > 0 {
            Some(if_index)
        } else {
            crate::v4_engine::detect_live_physical_if_index(0)
        };
        if let Some(bound_dns_if) = dns_if {
            if let Ok(fresh_ips) = resolve_host_via_bound_udp_dns(server, bound_dns_if).await {
                let unseen: Vec<IpAddr> = fresh_ips
                    .iter()
                    .copied()
                    .filter(|ip| !candidates.contains(ip))
                    .collect();
                if !unseen.is_empty() {
                    match race_tcp_candidates(&unseen, port, bound_dns_if, is_global_mode).await {
                        Ok(stream) => return Ok((stream, Some(fresh_ips), bound_dns_if)),
                        Err(e) => last_err = Some(e),
                    }
                }
            }
        } else if last_err.is_none() {
            last_err = Some(std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "anytls requires bound physical interface (network handoff)",
            ));
        }
    }

    // Loop-free physical interface fallback: when `if_index` just tore down during Wi-Fi <-> Cellular
    // handover (or when `resolved_ips` was empty and primary-interface UDP DNS failed), switch
    // immediately to another live physical interface instead of tripping the node's circuit breaker.
    let retry_on_alt_if = if_index > 0
        && (last_err.as_ref().is_some_and(is_local_interface_down_error)
            || (candidates.is_empty() && last_err.is_none()));
    if retry_on_alt_if {
        if let Some(alt_if) = crate::v4_engine::detect_live_physical_if_index(if_index) {
            if !candidates.is_empty() {
                if let Ok(stream) = race_tcp_candidates(&candidates, port, alt_if, is_global_mode).await {
                    return Ok((stream, None, alt_if));
                }
            }
            if server.trim().parse::<IpAddr>().is_err() {
                if let Ok(fresh_ips) = resolve_host_via_bound_udp_dns(server, alt_if).await {
                    let unseen: Vec<IpAddr> = fresh_ips
                        .iter()
                        .copied()
                        .filter(|ip| !candidates.contains(ip))
                        .collect();
                    if !unseen.is_empty() {
                        if let Ok(stream) = race_tcp_candidates(&unseen, port, alt_if, is_global_mode).await {
                            return Ok((stream, Some(fresh_ips), alt_if));
                        }
                    }
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "anytls no reachable address",
        )
    }))
}

fn random_dns_txid() -> u16 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let h = RandomState::new().build_hasher().finish();
    let id = (h ^ (h >> 16) ^ (h >> 32)) as u16;
    if id == 0 { 1 } else { id }
}

/// Resolves IPv4 A (and IPv6 AAAA fallback) records over physical-interface-bound UDP DNS (zero utun loop).
async fn query_single_bound_udp_dns(
    host: &str,
    qtype: u16,
    srv: SocketAddr,
    if_index: u32,
    deadline: tokio::time::Instant,
) -> Option<Vec<IpAddr>> {
    if srv.ip().is_loopback() {
        return None;
    }
    let txid = random_dns_txid();
    let query = build_dns_query(host, txid, qtype)?;
    let is_v6 = srv.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    let _ = sock.set_nonblocking(true);
    bind_anytls_socket_if(&sock, is_v6, if_index).ok()?;
    let bind_addr: SocketAddr = if is_v6 {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    sock.bind(&bind_addr.into()).ok()?;
    let std_udp: std::net::UdpSocket = sock.into();
    let udp = UdpSocket::from_std(std_udp).ok()?;
    udp.send_to(&query, srv).await.ok()?;
    let mut resp = [0u8; 1232];
    let expected_q = &query[12..];
    loop {
        let Ok(Ok((n, from))) =
            tokio::time::timeout_at(deadline, udp.recv_from(&mut resp)).await
        else {
            return None;
        };
        if from != srv
            || n < 12 + expected_q.len()
            || u16::from_be_bytes([resp[0], resp[1]]) != txid
            || (resp[2] & 0x80) == 0
            || (resp[3] & 0x0F) != 0
            || u16::from_be_bytes([resp[4], resp[5]]) != 1
            || !resp[12..12 + expected_q.len()].eq_ignore_ascii_case(expected_q)
        {
            continue;
        }
        let ips = parse_dns_ip_answers(&resp[..n]);
        return if ips.is_empty() { None } else { Some(ips) };
    }
}

pub async fn resolve_host_via_bound_udp_dns(
    host: &str,
    if_index: u32,
) -> std::io::Result<Vec<IpAddr>> {
    use futures::stream::{FuturesUnordered, StreamExt};

    if build_dns_query(host, 1, 1).is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid dns host",
        ));
    }

    let v4_servers = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    ];
    let a_servers: Vec<SocketAddr> = v4_servers
        .iter()
        .map(|&s| crate::v4_engine::synthesize_nat64_target(s))
        .collect();
    let deadline_a = tokio::time::Instant::now() + Duration::from_millis(2500);
    let mut futs_a = FuturesUnordered::new();
    for srv in a_servers {
        futs_a.push(query_single_bound_udp_dns(host, 1, srv, if_index, deadline_a));
    }
    while let Some(res) = futs_a.next().await {
        if let Some(ips) = res {
            return Ok(ips);
        }
    }

    let v6_servers = [
        SocketAddr::new(
            "2400:3200::1"
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
            53,
        ),
        SocketAddr::new(
            "2606:4700:4700::1111"
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
            53,
        ),
    ];
    let deadline_aaaa = tokio::time::Instant::now() + Duration::from_millis(1500);
    let mut futs_aaaa = FuturesUnordered::new();
    for srv in v6_servers {
        futs_aaaa.push(query_single_bound_udp_dns(host, 28, srv, if_index, deadline_aaaa));
    }
    while let Some(res) = futs_aaaa.next().await {
        if let Some(ips) = res {
            return Ok(ips);
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "bound udp dns resolve failed",
    ))
}

#[cfg(test)]
fn build_dns_a_query(host: &str, txid: u16) -> Option<Vec<u8>> {
    build_dns_query(host, txid, 1)
}

fn build_dns_query(host: &str, txid: u16, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    Some(pkt)
}

fn parse_dns_ip_answers(resp: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if resp.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;

    let skip_name = |buf: &[u8], mut p: usize| -> Option<usize> {
        let mut hops = 0usize;
        while p < buf.len() && hops < 128 {
            let b = buf[p];
            if b == 0 {
                return Some(p + 1);
            }
            if (b & 0xC0) == 0xC0 {
                return if p + 2 <= buf.len() { Some(p + 2) } else { None };
            }
            if b > 63 {
                return None;
            }
            p += 1 + (b as usize);
            hops += 1;
        }
        None
    };

    for _ in 0..qdcount {
        let Some(next) = skip_name(resp, pos) else {
            return out;
        };
        pos = next + 4;
        if pos > resp.len() {
            return out;
        }
    }

    for _ in 0..ancount {
        let Some(next) = skip_name(resp, pos) else {
            break;
        };
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > resp.len() {
            break;
        }
        if rclass == 1 && rtype == 1 && rdlen == 4 {
            let v4 = Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            );
            if !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !crate::v4_dns::FakeIpPool::is_fake_v4(v4)
            {
                out.push(IpAddr::V4(v4));
            }
        } else if rclass == 1 && rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[rdata_start..rdata_start + 16]);
            let v6 = std::net::Ipv6Addr::from(octets);
            if !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !crate::v4_dns::FakeIpPool::is_fake_v6(v6)
            {
                out.push(IpAddr::V6(v6));
            }
        }
        pos = rdata_start + rdlen;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pool_invalidation_bumps_generation() {
        let pool = AnyTlsSessionPool::new(AnyTlsConfig {
            server: "127.0.0.1".to_string(),
            port: 443,
            password: "pw".to_string(),
            sni: "example.com".to_string(),
            insecure: true,
            ..AnyTlsConfig::default()
        });
        assert_eq!(pool.idle_count(), 0);
        pool.invalidate_all(true);
        assert_eq!(pool.metrics.invalidations.load(Ordering::Relaxed), 1);
        assert_eq!(pool.metrics.eaddrnotavail_resets.load(Ordering::Relaxed), 1);
        assert_eq!(pool.last_invalidate_reason_str(), "eaddrnotavail(49)");
    }

    #[test]
    fn test_handle_io_error_ignores_empty_pool() {
        let pool = AnyTlsSessionPool::new(AnyTlsConfig {
            server: "127.0.0.1".to_string(),
            port: 443,
            password: "pw".to_string(),
            sni: "example.com".to_string(),
            insecure: true,
            ..AnyTlsConfig::default()
        });
        let err = std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
        pool.handle_io_error(&err);
        assert_eq!(pool.metrics.invalidations.load(Ordering::Relaxed), 0);
        assert_eq!(pool.metrics.eaddrnotavail_resets.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_pool_invalidation_updates_watch_value_without_live_sessions() {
        let pool = AnyTlsSessionPool::new(AnyTlsConfig {
            server: "127.0.0.1".to_string(),
            port: 443,
            password: "pw".to_string(),
            sni: "example.com".to_string(),
            insecure: true,
            ..AnyTlsConfig::default()
        });
        assert_eq!(pool.generation.load(Ordering::Acquire), 1);
        assert_eq!(*pool.gen_tx.subscribe().borrow(), 1);
        pool.invalidate_all(false);
        let gen_after = pool.generation.load(Ordering::Acquire);
        let watch_after = *pool.gen_tx.subscribe().borrow();
        assert_eq!(gen_after, 2);
        assert_eq!(watch_after, gen_after);
    }

    #[test]
    fn test_dns_a_query_and_parse_roundtrip() {
        let q = build_dns_a_query("node.example.com", 0x1234).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        // Construct minimal A response for 1.2.3.4
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1
        resp.extend_from_slice(&[
            0xC0, 0x0C, // pointer to QNAME
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLEN 4
            1, 2, 3, 4,
        ]);
        let ips = parse_dns_ip_answers(&resp);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    }
}
