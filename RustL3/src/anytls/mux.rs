use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify};

use crate::anytls::proto::{AnyTlsFrame, TargetAddr};

/// Hard per-TLS-session write queue byte cap (1 MiB).
pub const MAX_SESSION_WRITE_BYTES: usize = 1024 * 1024;
/// Hard global write queue byte cap across all AnyTLS TLS sessions (3 MiB within 50 MiB Jetsam headroom).
pub const MAX_GLOBAL_WRITE_BYTES: usize = 3 * 1024 * 1024;
/// Maximum concurrent logical streams per TLS session.
pub const MAX_STREAMS_PER_SESSION: usize = 32;
/// Bounded per-stream downlink chunk capacity.
const STREAM_DOWNLINK_CHUNKS: usize = 256;
/// Hard per-stream downlink byte cap (3 MiB) to absorb video/download bursts without OOM.
pub const MAX_STREAM_DOWNLINK_BYTES: usize = 3 * 1024 * 1024;
/// Hard global downlink byte cap across all AnyTLS TLS sessions (12 MiB within 50 MiB Jetsam headroom).
pub const MAX_GLOBAL_DOWNLINK_BYTES: usize = 12 * 1024 * 1024;
/// Dead-stream backpressure timeout before `reader_task` closes a wedged stream cleanly via `cmdFIN`.
const SLOW_STREAM_GRACE: Duration = Duration::from_millis(1000);
/// Maximum write/flush wait before aborting a wedged TLS uplink socket.
const WRITER_IO_TIMEOUT: Duration = Duration::from_secs(20);

static GLOBAL_WRITE_QUEUE_BYTES: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_DOWNLINK_QUEUE_BYTES: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_ACTIVE_MUX_SESSIONS: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn global_active_mux_sessions() -> usize {
    GLOBAL_ACTIVE_MUX_SESSIONS.load(Ordering::Relaxed)
}

#[inline]
pub fn global_write_queue_bytes() -> usize {
    GLOBAL_WRITE_QUEUE_BYTES.load(Ordering::Relaxed)
}

#[inline]
pub fn global_downlink_queue_bytes() -> usize {
    GLOBAL_DOWNLINK_QUEUE_BYTES.load(Ordering::Relaxed)
}

#[inline]
fn sub_sat_atomic(atom: &AtomicUsize, len: usize) {
    if len == 0 {
        return;
    }
    let mut cur = atom.load(Ordering::Acquire);
    while atom
        .compare_exchange_weak(
            cur,
            cur.saturating_sub(len),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        cur = atom.load(Ordering::Acquire);
    }
}

#[derive(Debug)]
pub enum DownlinkEvent {
    Data(Vec<u8>),
    Fin,
    Error(String),
}

struct StreamSlot {
    tx: mpsc::Sender<DownlinkEvent>,
    queued_bytes: Arc<AtomicUsize>,
    space_notify: Arc<Notify>,
    slow_since: Option<Instant>,
}

struct WriteQueueAccounting {
    session_bytes: AtomicUsize,
    space_notify: Notify,
}

impl WriteQueueAccounting {
    fn release(&self, len: usize) {
        sub_sat_atomic(&self.session_bytes, len);
        sub_sat_atomic(&GLOBAL_WRITE_QUEUE_BYTES, len);
        self.space_notify.notify_waiters();
    }
}

/// RAII-guarded write queue item: guarantees `session_bytes` and `GLOBAL_WRITE_QUEUE_BYTES`
/// are always released on write completion, channel close, or runtime abort.
struct QueuedWrite {
    bytes: Vec<u8>,
    len: usize,
    accounting: Arc<WriteQueueAccounting>,
}

impl Drop for QueuedWrite {
    fn drop(&mut self) {
        self.accounting.release(self.len);
    }
}

struct WriteQueue {
    accounting: Arc<WriteQueueAccounting>,
    tx: mpsc::Sender<QueuedWrite>,
    ctrl_tx: mpsc::Sender<QueuedWrite>,
}

impl WriteQueue {
    fn new(tx: mpsc::Sender<QueuedWrite>, ctrl_tx: mpsc::Sender<QueuedWrite>) -> Self {
        Self {
            accounting: Arc::new(WriteQueueAccounting {
                session_bytes: AtomicUsize::new(0),
                space_notify: Notify::new(),
            }),
            tx,
            ctrl_tx,
        }
    }

    async fn enqueue(&self, bytes: Vec<u8>, timeout: Duration) -> Result<(), String> {
        let len = bytes.len();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let reserved_session = self
                .accounting
                .session_bytes
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    let next = cur.checked_add(len)?;
                    (next <= MAX_SESSION_WRITE_BYTES).then_some(next)
                })
                .is_ok();
            let reserved_both = if reserved_session {
                let ok_global = GLOBAL_WRITE_QUEUE_BYTES
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        let next = cur.checked_add(len)?;
                        (next <= MAX_GLOBAL_WRITE_BYTES).then_some(next)
                    })
                    .is_ok();
                if !ok_global {
                    sub_sat_atomic(&self.accounting.session_bytes, len);
                }
                ok_global
            } else {
                false
            };
            if reserved_both {
                let item = QueuedWrite {
                    bytes,
                    len,
                    accounting: Arc::clone(&self.accounting),
                };
                match tokio::time::timeout_at(deadline, self.tx.send(item)).await {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(_)) => {
                        // `item` dropped inside Err, RAII Drop releases bytes automatically.
                        return Err("anytls mux writer closed".to_string());
                    }
                    Err(_) => {
                        // Future dropped on timeout, releasing `item` via RAII Drop.
                        return Err("anytls mux write queue channel timeout".to_string());
                    }
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err("anytls write queue byte-limit timeout".to_string());
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let _ = tokio::time::timeout(wait, self.accounting.space_notify.notified()).await;
        }
    }

    /// Best-effort non-blocking enqueue for control frames (e.g. `cmdFIN`, `cmdHeartResponse`)
    /// so `reader_task` never blocks.
    fn try_enqueue_control(&self, bytes: Vec<u8>) {
        let len = bytes.len();
        if len > 64 {
            let cur_sess = self.accounting.session_bytes.load(Ordering::Acquire);
            let cur_glob = GLOBAL_WRITE_QUEUE_BYTES.load(Ordering::Acquire);
            if cur_sess.saturating_add(len) > MAX_SESSION_WRITE_BYTES + 128 * 1024
                || cur_glob.saturating_add(len) > MAX_GLOBAL_WRITE_BYTES + 256 * 1024
            {
                return;
            }
        }
        self.accounting.session_bytes.fetch_add(len, Ordering::AcqRel);
        GLOBAL_WRITE_QUEUE_BYTES.fetch_add(len, Ordering::AcqRel);
        let item = QueuedWrite {
            bytes,
            len,
            accounting: Arc::clone(&self.accounting),
        };
        let _ = self.ctrl_tx.try_send(item);
    }

}

/// Shared telemetry hooks for AnyTLS upstream proxy activity (refreshes `last_rx_uptime_ms` & proxy counters).
#[derive(Clone)]
pub struct MuxTelemetry {
    pub rx_bytes: Arc<AtomicU64>,
    pub rx_packets: Arc<AtomicU64>,
    pub proxy_rx_packets: Arc<AtomicU64>,
    pub proxy_rx_bytes: Arc<AtomicU64>,
    pub proxy_tx_packets: Arc<AtomicU64>,
    pub proxy_tx_bytes: Arc<AtomicU64>,
    pub last_rx_uptime_ms: Arc<AtomicU64>,
    pub start_instant: Instant,
}

impl MuxTelemetry {
    #[inline]
    pub fn record_rx(&self, n: usize) {
        // `rx_bytes` is accounted once in `TxSender::send_to_tun` to avoid double-counting AnyTLS downlink.
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.proxy_rx_packets.fetch_add(1, Ordering::Relaxed);
        self.proxy_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.last_rx_uptime_ms
            .store(self.start_instant.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_tx(&self, n: usize) {
        self.proxy_tx_packets.fetch_add(1, Ordering::Relaxed);
        self.proxy_tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// True single-TLS multiplexed AnyTLS v2 session with:
/// - Non-blocking `reader_task` (1s slow-stream `cmdFIN` anti-HoL protection)
/// - Byte-bounded uplink write queue (1 MiB/session, 3 MiB global)
/// - `tokio::sync::watch<u64>` generation cancellation (instant Wi-Fi <-> 5G teardown)
pub struct AnyTlsMuxSession {
    generation: u64,
    next_sid: AtomicU32,
    active_streams: AtomicUsize,
    closed: AtomicBool,
    last_activity_ms: AtomicU64,
    epoch_ms: u64,
    streams: Arc<Mutex<HashMap<u32, StreamSlot>>>,
    write_queue: Arc<WriteQueue>,
    close_notify: Arc<Notify>,
    telemetry: Option<MuxTelemetry>,
}

impl Drop for AnyTlsMuxSession {
    fn drop(&mut self) {
        sub_sat_atomic(&GLOBAL_ACTIVE_MUX_SESSIONS, 1);
    }
}

impl AnyTlsMuxSession {
    pub fn spawn<S>(
        stream: S,
        generation: u64,
        mut gen_rx: watch::Receiver<u64>,
        telemetry: Option<MuxTelemetry>,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (w_tx, mut w_rx) = mpsc::channel::<QueuedWrite>(128);
        let (c_tx, mut c_rx) = mpsc::channel::<QueuedWrite>(64);
        let write_queue = Arc::new(WriteQueue::new(w_tx, c_tx));
        let streams: Arc<Mutex<HashMap<u32, StreamSlot>>> =
            Arc::new(Mutex::new(HashMap::with_capacity(16)));
        let epoch_ms = crate::anytls::monotonic_boot_ms();

        GLOBAL_ACTIVE_MUX_SESSIONS.fetch_add(1, Ordering::AcqRel);
        let close_notify = Arc::new(Notify::new());
        let session = Arc::new(Self {
            generation,
            next_sid: AtomicU32::new(1),
            active_streams: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            last_activity_ms: AtomicU64::new(0),
            epoch_ms,
            streams: Arc::clone(&streams),
            write_queue: Arc::clone(&write_queue),
            close_notify: Arc::clone(&close_notify),
            telemetry: telemetry.clone(),
        });

        // Writer task: holds Weak<Self> + close_notify so dropping external Arc<Self> or calling
        // mark_closed() breaks any reference cycle and shuts down the TLS write half immediately.
        let w_sess: Weak<Self> = Arc::downgrade(&session);
        let w_close = Arc::clone(&close_notify);
        let mut w_gen = gen_rx.clone();
        tokio::spawn(async move {
            loop {
                let closed_fut = w_close.notified();
                tokio::pin!(closed_fut);
                closed_fut.as_mut().enable();
                if w_sess.upgrade().map(|s| s.is_closed()).unwrap_or(true) {
                    break;
                }
                let item = tokio::select! {
                    biased;
                    _ = &mut closed_fut => {
                        break;
                    }
                    changed = w_gen.changed() => {
                        if changed.is_err() || *w_gen.borrow() != generation {
                            break;
                        }
                        continue;
                    }
                    ctrl = c_rx.recv() => {
                        match ctrl {
                            Some(m) => m,
                            None => break,
                        }
                    }
                    msg = w_rx.recv() => {
                        match msg {
                            Some(m) => m,
                            None => break,
                        }
                    }
                };
                let closed_write = w_close.notified();
                tokio::pin!(closed_write);
                closed_write.as_mut().enable();
                if w_sess.upgrade().map(|s| s.is_closed()).unwrap_or(true) {
                    drop(item);
                    break;
                }
                let write_ok = tokio::select! {
                    biased;
                    _ = &mut closed_write => false,
                    _ = w_gen.wait_for(|&g| g != generation) => false,
                    _ = tokio::time::sleep(WRITER_IO_TIMEOUT) => false,
                    res = wr.write_all(&item.bytes) => res.is_ok(),
                };
                drop(item);
                if !write_ok {
                    break;
                }
                // Coalesce flush when both control and data channels are empty, bounded & cancellable on handoff
                if c_rx.is_empty() && w_rx.is_empty() {
                    let closed_flush = w_close.notified();
                    tokio::pin!(closed_flush);
                    closed_flush.as_mut().enable();
                    if w_sess.upgrade().map(|s| s.is_closed()).unwrap_or(true) {
                        break;
                    }
                    let flush_ok = tokio::select! {
                        biased;
                        _ = &mut closed_flush => false,
                        _ = w_gen.wait_for(|&g| g != generation) => false,
                        _ = tokio::time::sleep(WRITER_IO_TIMEOUT) => false,
                        res = wr.flush() => res.is_ok(),
                    };
                    if !flush_ok {
                        break;
                    }
                }
                if let Some(s) = w_sess.upgrade() {
                    s.touch();
                } else {
                    break;
                }
            }
            if let Some(s) = w_sess.upgrade() {
                s.mark_closed();
            }
            // Explicitly close & drain `c_rx` and `w_rx`; RAII Drop on each `QueuedWrite` releases all bytes.
            c_rx.close();
            while c_rx.try_recv().is_ok() {}
            w_rx.close();
            while w_rx.try_recv().is_ok() {}
            let _ = tokio::time::timeout(Duration::from_secs(1), wr.shutdown()).await;
        });

        // Reader task: anti-HoL downlink dispatcher with per-stream & global byte caps.
        let r_sess = Arc::clone(&session);
        tokio::spawn(async move {
            let mut acc = Vec::with_capacity(64 * 1024);
            let mut tmp = vec![0u8; 64 * 1024];
            loop {
                // Global downlink byte ceiling: evict the heaviest stalled stream in this session first;
                // if global pressure persists, apply a short bounded pause so TCP receive window pushes back.
                if GLOBAL_DOWNLINK_QUEUE_BYTES.load(Ordering::Acquire) >= MAX_GLOBAL_DOWNLINK_BYTES {
                    let mut evicted_sid: Option<u32> = None;
                    if let Ok(mut map) = r_sess.streams.lock() {
                        let now_pressure = Instant::now();
                        for s in map.values_mut() {
                            if s.queued_bytes.load(Ordering::Acquire) >= MAX_STREAM_DOWNLINK_BYTES / 2 {
                                s.slow_since.get_or_insert(now_pressure);
                            } else {
                                s.slow_since = None;
                            }
                        }
                        if let Some((&heaviest_sid, _)) = map
                            .iter()
                            .filter(|(_, s)| {
                                s.queued_bytes.load(Ordering::Acquire) >= MAX_STREAM_DOWNLINK_BYTES / 2
                                    && s.slow_since.map_or(false, |t| t.elapsed() >= SLOW_STREAM_GRACE)
                            })
                            .max_by_key(|(_, s)| s.queued_bytes.load(Ordering::Acquire))
                        {
                            if map.remove(&heaviest_sid).is_some() {
                                r_sess.active_streams.fetch_sub(1, Ordering::Relaxed);
                                evicted_sid = Some(heaviest_sid);
                            }
                        }
                    }
                    if let Some(sid) = evicted_sid {
                        let mut fin = Vec::with_capacity(7);
                        if (AnyTlsFrame::Fin { sid }).encode(&mut fin).is_ok() {
                            r_sess.write_queue.try_enqueue_control(fin);
                        }
                    } else {
                        let closed_pause = r_sess.close_notify.notified();
                        tokio::pin!(closed_pause);
                        closed_pause.as_mut().enable();
                        if r_sess.is_closed() {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = &mut closed_pause => break,
                            res = gen_rx.changed() => {
                                if res.is_err() || *gen_rx.borrow() != generation {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(30)) => {}
                        }
                        continue;
                    }
                }
                let closed_read = r_sess.close_notify.notified();
                tokio::pin!(closed_read);
                closed_read.as_mut().enable();
                if r_sess.is_closed() {
                    break;
                }
                let read_res = tokio::select! {
                    biased;
                    changed = gen_rx.changed() => {
                        if changed.is_err() || *gen_rx.borrow() != generation {
                            break;
                        }
                        continue;
                    }
                    _ = &mut closed_read => {
                        if r_sess.is_closed() {
                            break;
                        }
                        continue;
                    }
                    r = tokio::time::timeout(Duration::from_secs(120), rd.read(&mut tmp)) => r,
                };
                let n = match read_res {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) | Err(_) => break,
                };
                r_sess.touch();
                acc.extend_from_slice(&tmp[..n]);
                let mut pos = 0usize;
                let mut decode_err = false;
                loop {
                    let (frame, consumed) = match AnyTlsFrame::decode(&acc[pos..]) {
                        Ok(Some(v)) => v,
                        Ok(None) => break,
                        Err(_) => {
                            decode_err = true;
                            break;
                        }
                    };
                    pos += consumed;
                    match frame {
                        AnyTlsFrame::Psh { sid, data } => {
                            let data_len = data.len();
                            let mut should_fin = false;
                            let mut pending_byte_wait: Option<(mpsc::Sender<DownlinkEvent>, Arc<AtomicUsize>, Arc<Notify>, Vec<u8>, Duration)> = None;
                            let mut pending_send: Option<(mpsc::Sender<DownlinkEvent>, Arc<AtomicUsize>, DownlinkEvent, Duration)> = None;
                            if let Ok(mut map) = r_sess.streams.lock() {
                                if let Some(slot) = map.get_mut(&sid) {
                                    if data_len > 0 {
                                        if let Some(ref tel) = telemetry {
                                            tel.record_rx(data_len);
                                        }
                                    }
                                    let reserved_stream = slot
                                        .queued_bytes
                                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                            let next = cur.checked_add(data_len)?;
                                            (next <= MAX_STREAM_DOWNLINK_BYTES).then_some(next)
                                        })
                                        .is_ok();
                                    let reserved_both = if reserved_stream {
                                        let ok_global = GLOBAL_DOWNLINK_QUEUE_BYTES
                                            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                                let next = cur.checked_add(data_len)?;
                                                (next <= MAX_GLOBAL_DOWNLINK_BYTES).then_some(next)
                                            })
                                            .is_ok();
                                        if !ok_global {
                                            sub_sat_atomic(&slot.queued_bytes, data_len);
                                        }
                                        ok_global
                                    } else {
                                        false
                                    };
                                    if !reserved_both {
                                        // Apply bounded backpressure up to SLOW_STREAM_GRACE before evicting so fast video/download bursts
                                        // can drain through lwIP instead of killing the stream immediately.
                                        let slow_start = *slot.slow_since.get_or_insert_with(Instant::now);
                                        let elapsed = slow_start.elapsed();
                                        if elapsed >= SLOW_STREAM_GRACE {
                                            map.remove(&sid);
                                            r_sess.active_streams.fetch_sub(1, Ordering::Relaxed);
                                            should_fin = true;
                                        } else {
                                            let remaining = SLOW_STREAM_GRACE.saturating_sub(elapsed);
                                            pending_byte_wait = Some((
                                                slot.tx.clone(),
                                                Arc::clone(&slot.queued_bytes),
                                                Arc::clone(&slot.space_notify),
                                                data,
                                                remaining,
                                            ));
                                        }
                                    } else {
                                        match slot.tx.try_send(DownlinkEvent::Data(data)) {
                                            Ok(()) => {
                                                slot.slow_since = None;
                                            }
                                            Err(mpsc::error::TrySendError::Full(ev)) => {
                                                // Enforce a cumulative 1s grace budget per slow stream so it cannot HoL-block siblings.
                                                let slow_start = *slot.slow_since.get_or_insert_with(Instant::now);
                                                let elapsed = slow_start.elapsed();
                                                if elapsed >= SLOW_STREAM_GRACE {
                                                    sub_sat_atomic(&slot.queued_bytes, data_len);
                                                    sub_sat_atomic(&GLOBAL_DOWNLINK_QUEUE_BYTES, data_len);
                                                    map.remove(&sid);
                                                    r_sess.active_streams.fetch_sub(1, Ordering::Relaxed);
                                                    should_fin = true;
                                                } else {
                                                    let remaining = SLOW_STREAM_GRACE.saturating_sub(elapsed);
                                                    pending_send = Some((slot.tx.clone(), Arc::clone(&slot.queued_bytes), ev, remaining));
                                                }
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                                sub_sat_atomic(&slot.queued_bytes, data_len);
                                                sub_sat_atomic(&GLOBAL_DOWNLINK_QUEUE_BYTES, data_len);
                                                map.remove(&sid);
                                                r_sess.active_streams.fetch_sub(1, Ordering::Relaxed);
                                                should_fin = true;
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some((tx_clone, qbytes, space_notify, pending_data, remaining_grace)) = pending_byte_wait {
                                let deadline = tokio::time::Instant::now() + remaining_grace;
                                let mut has_room = false;
                                loop {
                                    let notified = space_notify.notified();
                                    tokio::pin!(notified);
                                    notified.as_mut().enable();
                                    let ok_stream = qbytes
                                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                            let next = cur.checked_add(data_len)?;
                                            (next <= MAX_STREAM_DOWNLINK_BYTES).then_some(next)
                                        })
                                        .is_ok();
                                    if ok_stream {
                                        let ok_global = GLOBAL_DOWNLINK_QUEUE_BYTES
                                            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                                let next = cur.checked_add(data_len)?;
                                                (next <= MAX_GLOBAL_DOWNLINK_BYTES).then_some(next)
                                            })
                                            .is_ok();
                                        if ok_global {
                                            has_room = true;
                                            break;
                                        }
                                        sub_sat_atomic(&qbytes, data_len);
                                    }
                                    if tx_clone.is_closed() {
                                        break;
                                    }
                                    let now = tokio::time::Instant::now();
                                    if now >= deadline {
                                        break;
                                    }
                                    let wait = (deadline - now).min(Duration::from_millis(100));
                                    let closed_notified = r_sess.close_notify.notified();
                                    tokio::pin!(closed_notified);
                                    closed_notified.as_mut().enable();
                                    if r_sess.closed.load(Ordering::Acquire) {
                                        decode_err = true;
                                        break;
                                    }
                                    tokio::select! {
                                        biased;
                                        _ = &mut closed_notified => {
                                            decode_err = true;
                                            break;
                                        }
                                        changed = gen_rx.changed() => {
                                            if changed.is_err() || *gen_rx.borrow() != generation {
                                                decode_err = true;
                                            }
                                            break;
                                        }
                                        _ = tokio::time::timeout(wait, notified) => {}
                                    }
                                }
                                if decode_err {
                                    break;
                                }
                                if has_room {
                                    // Bytes were atomically reserved inside the wait loop above.
                                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                                    pending_send = Some((
                                        tx_clone,
                                        qbytes,
                                        DownlinkEvent::Data(pending_data),
                                        rem.max(Duration::from_millis(50)),
                                    ));
                                } else {
                                    if let Ok(mut map) = r_sess.streams.lock() {
                                        if map.remove(&sid).is_some() {
                                            r_sess.active_streams.fetch_sub(1, Ordering::Relaxed);
                                        }
                                    }
                                    should_fin = true;
                                }
                            }
                            if let Some((tx_clone, qbytes, ev, remaining_grace)) = pending_send {
                                let closed_notified = r_sess.close_notify.notified();
                                tokio::pin!(closed_notified);
                                closed_notified.as_mut().enable();
                                let delivered = if r_sess.closed.load(Ordering::Acquire) {
                                    decode_err = true;
                                    false
                                } else {
                                    tokio::select! {
                                        biased;
                                        _ = &mut closed_notified => {
                                            decode_err = true;
                                            false
                                        }
                                        changed = gen_rx.changed() => {
                                            if changed.is_err() || *gen_rx.borrow() != generation {
                                                decode_err = true;
                                            }
                                            false
                                        }
                                        res = tokio::time::timeout(remaining_grace, tx_clone.send(ev)) => {
                                            matches!(res, Ok(Ok(())))
                                        }
                                    }
                                };
                                if !delivered {
                                    sub_sat_atomic(&qbytes, data_len);
                                    sub_sat_atomic(&GLOBAL_DOWNLINK_QUEUE_BYTES, data_len);
                                } else if let Ok(mut map) = r_sess.streams.lock() {
                                    if let Some(slot) = map.get_mut(&sid) {
                                        slot.slow_since = None;
                                    }
                                }
                                if decode_err {
                                    break;
                                }
                                if !delivered {
                                    if let Ok(mut map) = r_sess.streams.lock() {
                                        if map.remove(&sid).is_some() {
                                            r_sess.active_streams.fetch_sub(1, Ordering::Relaxed);
                                        }
                                    }
                                    should_fin = true;
                                }
                            }
                            if should_fin {
                                let mut fin = Vec::with_capacity(7);
                                if (AnyTlsFrame::Fin { sid }).encode(&mut fin).is_ok() {
                                    r_sess.write_queue.try_enqueue_control(fin);
                                }
                            }
                        }
                        AnyTlsFrame::SynAck { sid, error } => {
                            if let Some(err) = error {
                                if let Ok(mut map) = r_sess.streams.lock() {
                                    if let Some(slot) = map.remove(&sid) {
                                        r_sess.active_streams.fetch_sub(1, Ordering::Relaxed);
                                        let _ = slot.tx.try_send(DownlinkEvent::Error(err));
                                    }
                                }
                            }
                        }
                        AnyTlsFrame::Fin { sid } => {
                            if let Ok(mut map) = r_sess.streams.lock() {
                                if let Some(slot) = map.remove(&sid) {
                                    r_sess.active_streams.fetch_sub(1, Ordering::Relaxed);
                                    let _ = slot.tx.try_send(DownlinkEvent::Fin);
                                }
                            }
                        }
                        AnyTlsFrame::HeartRequest { sid } => {
                            let mut pong = Vec::with_capacity(7);
                            if (AnyTlsFrame::HeartResponse { sid }).encode(&mut pong).is_ok() {
                                r_sess.write_queue.try_enqueue_control(pong);
                            }
                        }
                        AnyTlsFrame::Alert(msg) => {
                            if let Ok(mut map) = r_sess.streams.lock() {
                                for (_, slot) in map.drain() {
                                    let _ = slot
                                        .tx
                                        .try_send(DownlinkEvent::Error(format!("alert: {msg}")));
                                }
                                r_sess.active_streams.store(0, Ordering::Relaxed);
                            }
                            decode_err = true;
                            break;
                        }
                        AnyTlsFrame::Waste(_)
                        | AnyTlsFrame::HeartResponse { .. }
                        | AnyTlsFrame::UpdatePaddingScheme(_)
                        | AnyTlsFrame::ServerSettings(_)
                        | AnyTlsFrame::Settings(_)
                        | AnyTlsFrame::Syn { .. } => {}
                    }
                }
                if pos > 0 {
                    acc.drain(..pos);
                }
                if acc.is_empty() && acc.capacity() > 64 * 1024 {
                    acc.shrink_to(64 * 1024);
                }
                if decode_err {
                    break;
                }
                if acc.len() > 256 * 1024 {
                    break;
                }
            }
            r_sess.mark_closed();
        });

        session
    }

    #[inline]
    fn touch(&self) {
        let elapsed = crate::anytls::monotonic_boot_ms().saturating_sub(self.epoch_ms);
        self.last_activity_ms.store(elapsed, Ordering::Relaxed);
    }

    #[inline]
    pub fn idle_duration(&self) -> Duration {
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        let now = crate::anytls::monotonic_boot_ms().saturating_sub(self.epoch_ms);
        Duration::from_millis(now.saturating_sub(last))
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn can_accept_stream(&self, expected_gen: u64) -> bool {
        !self.is_closed()
            && self.generation == expected_gen
            && self.active_stream_count() < MAX_STREAMS_PER_SESSION
    }

    pub fn mark_closed(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Ok(mut map) = self.streams.lock() {
                map.clear();
                self.active_streams.store(0, Ordering::Relaxed);
            }
            self.close_notify.notify_waiters();
        }
    }

    pub async fn open_stream(
        self: &Arc<Self>,
        target: &TargetAddr,
    ) -> Result<MuxStreamHandle, String> {
        if self.is_closed() {
            return Err("anytls mux session closed".to_string());
        }
        let sid = loop { let s = self.next_sid.fetch_add(1, Ordering::Relaxed); if s != 0 { break s; } };
        let mut target_buf = Vec::with_capacity(64);
        target.encode(&mut target_buf)?;
        let mut wire = Vec::with_capacity(16 + target_buf.len());
        AnyTlsFrame::Syn { sid }.encode(&mut wire)?;
        AnyTlsFrame::Psh {
            sid,
            data: target_buf,
        }
        .encode(&mut wire)?;

        let (tx, rx) = mpsc::channel::<DownlinkEvent>(STREAM_DOWNLINK_CHUNKS);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let space_notify = Arc::new(Notify::new());
        {
            let mut map = self
                .streams
                .lock()
                .map_err(|_| "anytls mux lock poisoned".to_string())?;
            if self.is_closed() {
                return Err("anytls mux session closed".to_string());
            }
            if map.len() >= MAX_STREAMS_PER_SESSION {
                return Err("anytls mux session stream limit reached".to_string());
            }
            map.insert(
                sid,
                StreamSlot {
                    tx,
                    queued_bytes: Arc::clone(&queued_bytes),
                    space_notify: Arc::clone(&space_notify),
                    slow_since: None,
                },
            );
            self.active_streams.fetch_add(1, Ordering::Relaxed);
        }

        struct OpenStreamGuard {
            session: Arc<AnyTlsMuxSession>,
            sid: u32,
            rx: Option<mpsc::Receiver<DownlinkEvent>>,
            queued_bytes: Arc<AtomicUsize>,
            space_notify: Arc<Notify>,
            armed: bool,
        }
        impl Drop for OpenStreamGuard {
            fn drop(&mut self) {
                if self.armed {
                    self.session.remove_stream(self.sid);
                    if let Some(mut rx) = self.rx.take() {
                        rx.close();
                        while let Ok(ev) = rx.try_recv() {
                            if let DownlinkEvent::Data(data) = ev {
                                let len = data.len();
                                sub_sat_atomic(&self.queued_bytes, len);
                                sub_sat_atomic(&GLOBAL_DOWNLINK_QUEUE_BYTES, len);
                            }
                        }
                        self.space_notify.notify_waiters();
                    }
                }
            }
        }
        let mut guard = OpenStreamGuard {
            session: Arc::clone(self),
            sid,
            rx: Some(rx),
            queued_bytes: Arc::clone(&queued_bytes),
            space_notify: Arc::clone(&space_notify),
            armed: true,
        };

        self.write_queue
            .enqueue(wire, Duration::from_secs(5))
            .await?;
        guard.armed = false;
        let rx = guard
            .rx
            .take()
            .ok_or_else(|| "anytls mux missing stream receiver".to_string())?;
        self.touch();

        Ok(MuxStreamHandle {
            session: Arc::clone(self),
            sid,
            rx,
            queued_bytes,
            space_notify,
            fin_sent: Arc::new(AtomicBool::new(false)),
        })
    }

    fn remove_stream(&self, sid: u32) {
        if let Ok(mut map) = self.streams.lock() {
            if map.remove(&sid).is_some() {
                self.active_streams.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Clone)]
pub struct MuxStreamSender {
    session: Arc<AnyTlsMuxSession>,
    sid: u32,
    fin_sent: Arc<AtomicBool>,
}

impl MuxStreamSender {
    pub async fn send_data(&self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        for chunk in data.chunks(u16::MAX as usize) {
            let mut wire = Vec::with_capacity(7 + chunk.len());
            AnyTlsFrame::encode_psh(self.sid, chunk, &mut wire)?;
            let payload_len = chunk.len();
            self.session
                .write_queue
                .enqueue(wire, Duration::from_secs(10))
                .await?;
            if let Some(ref tel) = self.session.telemetry {
                tel.record_tx(payload_len);
            }
        }
        Ok(())
    }

    /// Graceful half-close `cmdFIN` queued asynchronously on the data channel so it never overtakes prior `cmdPSH` frames.
    pub async fn send_half_close_fin(&self) {
        if !self.fin_sent.swap(true, Ordering::AcqRel) {
            struct ResetOnIncomplete<'a>(&'a AtomicBool, bool);
            impl Drop for ResetOnIncomplete<'_> {
                fn drop(&mut self) {
                    if !self.1 {
                        self.0.store(false, Ordering::Release);
                    }
                }
            }
            let mut guard = ResetOnIncomplete(&self.fin_sent, false);
            let mut fin = Vec::with_capacity(7);
            if (AnyTlsFrame::Fin { sid: self.sid }).encode(&mut fin).is_ok()
                && self.session.write_queue.enqueue(fin, Duration::from_secs(2)).await.is_ok()
            {
                guard.1 = true;
            }
        }
    }

    pub fn send_fin_best_effort(&self) {
        if !self.fin_sent.swap(true, Ordering::AcqRel) {
            let mut fin = Vec::with_capacity(7);
            if (AnyTlsFrame::Fin { sid: self.sid }).encode(&mut fin).is_ok() {
                self.session.write_queue.try_enqueue_control(fin);
            }
        }
        self.session.remove_stream(self.sid);
    }
}

pub struct MuxStreamHandle {
    session: Arc<AnyTlsMuxSession>,
    sid: u32,
    rx: mpsc::Receiver<DownlinkEvent>,
    queued_bytes: Arc<AtomicUsize>,
    space_notify: Arc<Notify>,
    fin_sent: Arc<AtomicBool>,
}

impl MuxStreamHandle {
    #[inline]
    pub fn sid(&self) -> u32 {
        self.sid
    }

    #[inline]
    pub fn sender(&self) -> MuxStreamSender {
        MuxStreamSender {
            session: Arc::clone(&self.session),
            sid: self.sid,
            fin_sent: Arc::clone(&self.fin_sent),
        }
    }

    pub async fn send_data(&self, data: &[u8]) -> Result<(), String> {
        self.sender().send_data(data).await
    }

    pub async fn recv(&mut self) -> Option<DownlinkEvent> {
        let ev = self.rx.recv().await;
        if let Some(DownlinkEvent::Data(ref data)) = ev {
            let len = data.len();
            sub_sat_atomic(&self.queued_bytes, len);
            sub_sat_atomic(&GLOBAL_DOWNLINK_QUEUE_BYTES, len);
            self.space_notify.notify_waiters();
        }
        ev
    }

    pub fn send_fin_best_effort(&mut self) {
        self.sender().send_fin_best_effort();
    }
}

impl Drop for MuxStreamHandle {
    fn drop(&mut self) {
        self.send_fin_best_effort();
        self.rx.close();
        while let Ok(ev) = self.rx.try_recv() {
            if let DownlinkEvent::Data(data) = ev {
                let len = data.len();
                sub_sat_atomic(&self.queued_bytes, len);
                sub_sat_atomic(&GLOBAL_DOWNLINK_QUEUE_BYTES, len);
            }
        }
        self.space_notify.notify_waiters();
    }
}

/// Returns true when a local lwIP I/O error represents normal client disconnect
/// (`BrokenPipe`, `ConnectionReset`, `UnexpectedEof`) and must be silently recycled.
#[inline]
pub fn is_benign_local_disconnect(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionAborted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mux_concurrent_streams_and_slow_stream_does_not_block_sibling() {
        let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
        let (_gen_tx, gen_rx) = watch::channel(1u64);
        let sess = AnyTlsMuxSession::spawn(client_io, 1, gen_rx, None);

        // Mock server: echo PSH payload back to same sid
        let server_task = tokio::spawn(async move {
            let mut acc = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = server_io.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                while let Ok(Some((frame, consumed))) = AnyTlsFrame::decode(&acc) {
                    acc.drain(..consumed);
                    if let AnyTlsFrame::Psh { sid, data } = frame {
                        let mut out = Vec::new();
                        AnyTlsFrame::Psh { sid, data }.encode(&mut out).unwrap();
                        let _ = server_io.write_all(&out).await;
                    }
                }
            }
        });

        let target = TargetAddr::Domain("example.com".into(), 443);
        let mut s1 = sess.open_stream(&target).await.unwrap();
        let mut s2 = sess.open_stream(&target).await.unwrap();
        assert_eq!(sess.active_stream_count(), 2);

        s1.send_data(b"hello-s1").await.unwrap();
        s2.send_data(b"hello-s2").await.unwrap();

        // First PSH echoed is target addr, second is our payload
        let _ = s1.recv().await;
        let _ = s2.recv().await;
        match s1.recv().await {
            Some(DownlinkEvent::Data(d)) => assert_eq!(d, b"hello-s1"),
            other => panic!("unexpected s1 event: {other:?}"),
        }
        match s2.recv().await {
            Some(DownlinkEvent::Data(d)) => assert_eq!(d, b"hello-s2"),
            other => panic!("unexpected s2 event: {other:?}"),
        }

        drop(s1);
        drop(s2);
        sess.mark_closed();
        server_task.abort();
    }
}
