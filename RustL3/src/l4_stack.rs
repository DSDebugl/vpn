use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::slice;

pub(crate) const MAX_L4_PACKET: usize = 65_535;
const MAX_TCP_FLOWS: usize = 128;
const TCP_BUF_SIZE: usize = 64 * 1024;
const TCP_BUF_SIZE_LOW_MEM: usize = 32 * 1024;
const MAX_TX_QUEUE: usize = 512;
const MAX_BUF_POOL: usize = 128;

struct TunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    free_pool: Vec<Vec<u8>>,
    rx_free_pool: Vec<Vec<u8>>,
    mtu: usize,
}

impl TunDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            free_pool: Vec::with_capacity(MAX_BUF_POOL),
            rx_free_pool: Vec::with_capacity(MAX_BUF_POOL),
            mtu,
        }
    }

    #[inline]
    fn alloc_copy(&mut self, data: &[u8]) -> Vec<u8> {
        let mut buf = self
            .rx_free_pool
            .pop()
            .or_else(|| self.free_pool.pop())
            .unwrap_or_else(|| Vec::with_capacity(data.len().max(1500)));
        buf.clear();
        buf.extend_from_slice(data);
        buf
    }

    #[inline]
    fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.free_pool.len() < MAX_BUF_POOL && buf.capacity() <= 4096 {
            buf.clear();
            self.free_pool.push(buf);
        }
    }
}

struct TunRxToken<'a> {
    buf: Vec<u8>,
    rx_free_pool: &'a mut Vec<Vec<u8>>,
}

impl<'a> RxToken for TunRxToken<'a> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&self.buf);
        if self.rx_free_pool.len() < MAX_BUF_POOL && self.buf.capacity() <= 4096 {
            self.buf.clear();
            self.rx_free_pool.push(self.buf);
        }
        res
    }
}

struct TunTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    free_pool: &'a mut Vec<Vec<u8>>,
}

impl<'a> TxToken for TunTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self
            .free_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(len.max(1500)));
        buf.clear();
        buf.resize(len, 0);
        let res = f(&mut buf);
        if self.tx_queue.len() < MAX_TX_QUEUE {
            self.tx_queue.push_back(buf);
        } else if self.free_pool.len() < MAX_BUF_POOL && buf.capacity() <= 4096 {
            buf.clear();
            self.free_pool.push(buf);
        }
        res
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRxToken<'a> where Self: 'a;
    type TxToken<'a> = TunTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            TunRxToken {
                buf: pkt,
                rx_free_pool: &mut self.rx_free_pool,
            },
            TunTxToken {
                tx_queue: &mut self.tx_queue,
                free_pool: &mut self.free_pool,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_TX_QUEUE {
            return None;
        }
        Some(TunTxToken {
            tx_queue: &mut self.tx_queue,
            free_pool: &mut self.free_pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub struct DSVPNL4Stack {
    iface: Interface,
    device: TunDevice,
    sockets: SocketSet<'static>,
    flows: HashMap<u64, SocketHandle>,
    next_flow_id: u64,
    low_memory_mode: bool,
    last_poll_ms: i64,
    local_v4: Ipv4Address,
}

impl DSVPNL4Stack {
    #[inline]
    fn tcp_buf_size(&self) -> usize {
        if self.low_memory_mode { TCP_BUF_SIZE_LOW_MEM } else { TCP_BUF_SIZE }
    }

    fn build_interface(device: &mut TunDevice, now: Instant, local_v4: Ipv4Address) -> Interface {
        let mut config = Config::new(HardwareAddress::Ip);
        let time_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x4453_5650_4E5F_4C34);
        let stack_addr = (device as *const TunDevice) as u64;
        config.random_seed = time_nanos ^ stack_addr.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
        let mut iface = Interface::new(config, device, now);
        let default_v6 = Ipv6Address::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1);
        iface.update_ip_addrs(|ip_addrs| {
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv4(local_v4), 0));
            let _ = ip_addrs.push(IpCidr::new(IpAddress::Ipv6(default_v6), 0));
        });
        // smoltcp AnyIP only accepts packets for non-local destination IPs when a route
        // prefix in `routes` specifies one of the interface's own `ip_addrs` as its gateway.
        let _ = iface.routes_mut().add_default_ipv4_route(local_v4);
        let _ = iface.routes_mut().add_default_ipv6_route(default_v6);
        iface.set_any_ip(true);
        iface
    }

    fn new(mtu: usize) -> Self {
        let clamped_mtu = mtu.clamp(576, 4096);
        let mut device = TunDevice::new(clamped_mtu);
        let default_v4 = Ipv4Address::new(198, 18, 0, 1);
        let iface = Self::build_interface(&mut device, Instant::from_millis(0), default_v4);

        Self {
            iface,
            device,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::with_capacity(64),
            next_flow_id: 1,
            low_memory_mode: false,
            last_poll_ms: 0,
            local_v4: default_v4,
        }
    }
}

#[no_mangle]
pub extern "C" fn dsvpn_l4_new(mtu: u16) -> *mut DSVPNL4Stack {
    Box::into_raw(Box::new(DSVPNL4Stack::new(mtu as usize)))
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_free(stack: *mut DSVPNL4Stack) {
    if !stack.is_null() {
        drop(Box::from_raw(stack));
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_open_tcp(
    stack: *mut DSVPNL4Stack,
    dst_ip: u32,
    dst_port: u16,
) -> u64 {
    if stack.is_null() || dst_port == 0 {
        return 0;
    }
    let st = &mut *stack;
    if st.flows.len() >= MAX_TCP_FLOWS {
        return 0;
    }
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; st.tcp_buf_size()]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; st.tcp_buf_size()]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    let ip = Ipv4Address::from_bits(dst_ip);
    if sock.listen((IpAddress::Ipv4(ip), dst_port)).is_err() {
        return 0;
    }
    let handle = st.sockets.add(sock);
    let id = st.next_flow_id;
    st.next_flow_id = st.next_flow_id.wrapping_add(1).max(1);
    st.flows.insert(id, handle);
    id
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_open_tcp_v6(
    stack: *mut DSVPNL4Stack,
    dst_ip_16: *const u8,
    dst_port: u16,
) -> u64 {
    if stack.is_null() || dst_ip_16.is_null() || dst_port == 0 {
        return 0;
    }
    let st = &mut *stack;
    if st.flows.len() >= MAX_TCP_FLOWS {
        return 0;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(slice::from_raw_parts(dst_ip_16, 16));
    let ip = Ipv6Address::from(octets);
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; st.tcp_buf_size()]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; st.tcp_buf_size()]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    if sock.listen((IpAddress::Ipv6(ip), dst_port)).is_err() {
        return 0;
    }
    let handle = st.sockets.add(sock);
    let id = st.next_flow_id;
    st.next_flow_id = st.next_flow_id.wrapping_add(1).max(1);
    st.flows.insert(id, handle);
    id
}

/// Active outbound IPv4 TCP client connection (used for in-tunnel DoT, double-hop SOCKS5, and pure-Rust probing).
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_connect_tcp(
    stack: *mut DSVPNL4Stack,
    local_ip: u32,
    local_port: u16,
    remote_ip: u32,
    remote_port: u16,
) -> u64 {
    if stack.is_null() || local_port == 0 || remote_port == 0 {
        return 0;
    }
    let st = &mut *stack;
    if st.flows.len() >= MAX_TCP_FLOWS {
        return 0;
    }
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; st.tcp_buf_size()]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; st.tcp_buf_size()]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    let local_v4 = Ipv4Address::from_bits(local_ip);
    if local_ip != 0 {
        // Use /0 on-link CIDR on the point-to-point TUN interface (matching DSVPNL4Stack::new)
        // so smoltcp routes all IPv4 destinations directly without gateway indirection while
        // still owning `local_v4` as the interface source address.
        let v4_cidr = IpCidr::new(IpAddress::Ipv4(local_v4), 0);
        st.iface.update_ip_addrs(|ip_addrs| {
            if let Some(slot) = ip_addrs.iter_mut().find(|c| matches!(c, IpCidr::Ipv4(_))) {
                *slot = v4_cidr;
            } else {
                let _ = ip_addrs.push(v4_cidr);
            }
        });
        let _ = st.iface.routes_mut().add_default_ipv4_route(local_v4);
        st.local_v4 = local_v4;
    }
    let local = (IpAddress::Ipv4(local_v4), local_port);
    let remote = (IpAddress::Ipv4(Ipv4Address::from_bits(remote_ip)), remote_port);
    if sock.connect(st.iface.context(), remote, local).is_err() {
        return 0;
    }
    let handle = st.sockets.add(sock);
    let id = st.next_flow_id;
    st.next_flow_id = st.next_flow_id.wrapping_add(1).max(1);
    st.flows.insert(id, handle);
    id
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_ingest_packet(
    stack: *mut DSVPNL4Stack,
    pkt: *const u8,
    pkt_len: usize,
) -> i32 {
    if stack.is_null() || pkt.is_null() || pkt_len == 0 || pkt_len > MAX_L4_PACKET {
        return -1;
    }
    let st = &mut *stack;
    let slice = slice::from_raw_parts(pkt, pkt_len);
    if st.device.rx_queue.len() >= MAX_TX_QUEUE {
        return -2;
    }
    let buf = st.device.alloc_copy(slice);
    st.device.rx_queue.push_back(buf);
    0
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_poll(stack: *mut DSVPNL4Stack, now_ms: i64) -> i32 {
    if stack.is_null() {
        return 0;
    }
    let st = &mut *stack;
    let clamped = now_ms.max(st.last_poll_ms);
    st.last_poll_ms = clamped;
    let ts = Instant::from_millis(clamped);
    let _ = st.iface.poll(ts, &mut st.device, &mut st.sockets);
    if st.flows.is_empty() && st.device.tx_queue.is_empty() && st.device.rx_queue.is_empty() {
        if st.device.free_pool.len() > 8 {
            st.device.free_pool.truncate(8);
            st.device.free_pool.shrink_to_fit();
        }
        if st.device.rx_free_pool.len() > 8 {
            st.device.rx_free_pool.truncate(8);
            st.device.rx_free_pool.shrink_to_fit();
        }
    }
    st.device.tx_queue.len() as i32
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_pop_packet(
    stack: *mut DSVPNL4Stack,
    dst: *mut u8,
    dst_cap: usize,
) -> isize {
    if stack.is_null() || dst.is_null() || dst_cap == 0 {
        return -1;
    }
    let st = &mut *stack;
    let Some(front) = st.device.tx_queue.front() else {
        return 0;
    };
    if front.len() > dst_cap {
        if let Some(oversized) = st.device.tx_queue.pop_front() {
            st.device.recycle(oversized);
        }
        return -2;
    }
    let Some(pkt) = st.device.tx_queue.pop_front() else {
        return 0;
    };
    let out = slice::from_raw_parts_mut(dst, dst_cap);
    let len = pkt.len();
    out[..len].copy_from_slice(&pkt);
    st.device.recycle(pkt);
    len as isize
}

/// Pops multiple queued TX packets into a flat `[u16_le len][payload...]` batch buffer in a single FFI call.
/// Returns total bytes written (>= 0), or -1 on invalid args. Sets `*out_count` to packets popped.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_pop_batch(
    stack: *mut DSVPNL4Stack,
    dst: *mut u8,
    dst_cap: usize,
    out_count: *mut usize,
) -> isize {
    if stack.is_null() || dst.is_null() || out_count.is_null() || dst_cap < 2 {
        return -1;
    }
    let st = &mut *stack;
    let out = slice::from_raw_parts_mut(dst, dst_cap);
    let mut pos: usize = 0;
    let mut count: usize = 0;
    while let Some(front) = st.device.tx_queue.front() {
        let len = front.len();
        if len > u16::MAX as usize {
            if let Some(bad) = st.device.tx_queue.pop_front() {
                st.device.recycle(bad);
            }
            continue;
        }
        if pos.saturating_add(2).saturating_add(len) > dst_cap {
            if pos == 0 {
                if let Some(bad) = st.device.tx_queue.pop_front() {
                    st.device.recycle(bad);
                }
                continue;
            }
            break;
        }
        let Some(pkt) = st.device.tx_queue.pop_front() else {
            break;
        };
        out[pos..pos + 2].copy_from_slice(&(len as u16).to_le_bytes());
        out[pos + 2..pos + 2 + len].copy_from_slice(&pkt);
        pos += 2 + len;
        count += 1;
        st.device.recycle(pkt);
    }
    *out_count = count;
    pos as isize
}

/// Returns >0 bytes read, 0 if no data ready yet, -2 if peer sent FIN (EOF), -1 on invalid flow.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_recv(
    stack: *mut DSVPNL4Stack,
    flow_id: u64,
    dst: *mut u8,
    dst_cap: usize,
) -> isize {
    if stack.is_null() || dst.is_null() || dst_cap == 0 {
        return -1;
    }
    let st = &mut *stack;
    let Some(&handle) = st.flows.get(&flow_id) else {
        return -1;
    };
    let sock = st.sockets.get_mut::<tcp::Socket>(handle);
    if !sock.can_recv() {
        return match sock.state() {
            tcp::State::CloseWait
            | tcp::State::Closing
            | tcp::State::LastAck
            | tcp::State::TimeWait
            | tcp::State::Closed => -2,
            _ => 0,
        };
    }
    let out = slice::from_raw_parts_mut(dst, dst_cap);
    match sock.recv_slice(out) {
        Ok(n) => n as isize,
        Err(tcp::RecvError::Finished) => -2,
        Err(tcp::RecvError::InvalidState) => 0,
    }
}

/// Returns >=0 bytes queued, -1 on error / closed.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_send(
    stack: *mut DSVPNL4Stack,
    flow_id: u64,
    src: *const u8,
    src_len: usize,
) -> isize {
    if stack.is_null() || src.is_null() {
        return -1;
    }
    if src_len == 0 {
        return 0;
    }
    let st = &mut *stack;
    let Some(&handle) = st.flows.get(&flow_id) else {
        return -1;
    };
    let sock = st.sockets.get_mut::<tcp::Socket>(handle);
    if !sock.may_send() {
        return -1;
    }
    if !sock.can_send() {
        return 0;
    }
    let data = slice::from_raw_parts(src, src_len);
    match sock.send_slice(data) {
        Ok(n) => n as isize,
        Err(_) => -1,
    }
}

/// Returns: 0 = Closed, 1 = Handshaking, 2 = Established, 3 = Closing, -1 = Missing.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_state(stack: *mut DSVPNL4Stack, flow_id: u64) -> i32 {
    if stack.is_null() {
        return -1;
    }
    let st = &*stack;
    let Some(&handle) = st.flows.get(&flow_id) else {
        return -1;
    };
    let sock = st.sockets.get::<tcp::Socket>(handle);
    match sock.state() {
        tcp::State::Closed => 0,
        tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived => 1,
        tcp::State::Established => 2,
        tcp::State::FinWait1
        | tcp::State::FinWait2
        | tcp::State::CloseWait
        | tcp::State::Closing
        | tcp::State::LastAck
        | tcp::State::TimeWait => 3,
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_close(stack: *mut DSVPNL4Stack, flow_id: u64) {
    if stack.is_null() {
        return;
    }
    let st = &mut *stack;
    if let Some(&handle) = st.flows.get(&flow_id) {
        let sock = st.sockets.get_mut::<tcp::Socket>(handle);
        sock.close();
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_abort(stack: *mut DSVPNL4Stack, flow_id: u64) {
    if stack.is_null() {
        return;
    }
    let st = &mut *stack;
    if let Some(handle) = st.flows.remove(&flow_id) {
        {
            let sock = st.sockets.get_mut::<tcp::Socket>(handle);
            sock.abort();
        }
        let _ = st.iface.poll(Instant::from_millis(st.last_poll_ms), &mut st.device, &mut st.sockets);
        st.sockets.remove(handle);
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_tcp_remove(stack: *mut DSVPNL4Stack, flow_id: u64) {
    if stack.is_null() {
        return;
    }
    let st = &mut *stack;
    if let Some(handle) = st.flows.remove(&flow_id) {
        st.sockets.remove(handle);
    }
}

/// Returns the current number of allocated smoltcp TCP flows.
#[no_mangle]
pub extern "C" fn dsvpn_l4_max_tcp_flows() -> usize {
    MAX_TCP_FLOWS
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_active_flow_count(stack: *const DSVPNL4Stack) -> usize {
    if stack.is_null() {
        return 0;
    }
    (&*stack).flows.len()
}

/// Reclaims smoltcp TCP buffers and excess queued TX packets under iOS memory pressure.
/// Removes closed/time-wait flows first, then aborts oldest flows until at most `max_flows_keep` remain.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_purge_under_pressure(
    stack: *mut DSVPNL4Stack,
    max_flows_keep: usize,
) -> usize {
    if stack.is_null() {
        return 0;
    }
    let st = &mut *stack;
    let mut reclaimed: usize = 0;

    // Pass 1: remove already-closed or closing flows first.
    let closed_ids: Vec<u64> = st
        .flows
        .iter()
        .filter_map(|(&fid, &handle)| {
            let sock = st.sockets.get::<tcp::Socket>(handle);
            match sock.state() {
                tcp::State::Closed | tcp::State::TimeWait | tcp::State::Closing => Some(fid),
                _ => None,
            }
        })
        .collect();
    for fid in closed_ids {
        if let Some(handle) = st.flows.remove(&fid) {
            st.sockets.remove(handle);
            reclaimed += 1;
        }
    }

    // Pass 2: if still above target budget, abort oldest flows (smallest flow_id) and poll once to emit RSTs.
    if st.flows.len() > max_flows_keep {
        let mut ids: Vec<u64> = st.flows.keys().copied().collect();
        ids.sort_unstable();
        let excess = st.flows.len() - max_flows_keep;
        let mut aborted_handles: Vec<SocketHandle> = Vec::with_capacity(excess);
        for fid in ids.into_iter().take(excess) {
            if let Some(handle) = st.flows.remove(&fid) {
                {
                    let sock = st.sockets.get_mut::<tcp::Socket>(handle);
                    sock.abort();
                }
                aborted_handles.push(handle);
                reclaimed += 1;
            }
        }
        if !aborted_handles.is_empty() {
            let _ = st.iface.poll(
                Instant::from_millis(st.last_poll_ms),
                &mut st.device,
                &mut st.sockets,
            );
            for handle in aborted_handles {
                st.sockets.remove(handle);
            }
        }
    }

    // Trim oversized pending queues under pressure, dropping oldest entries at front
    // so freshly emitted RST frames at the back are preserved.
    if st.device.tx_queue.len() > 64 {
        let excess = st.device.tx_queue.len() - 64;
        st.device.tx_queue.drain(..excess);
        st.device.tx_queue.shrink_to_fit();
    }
    if st.device.rx_queue.len() > 64 {
        let excess = st.device.rx_queue.len() - 64;
        st.device.rx_queue.drain(..excess);
        st.device.rx_queue.shrink_to_fit();
    }
    st.device.free_pool.clear();
    st.device.free_pool.shrink_to_fit();
    st.device.rx_free_pool.clear();
    st.device.rx_free_pool.shrink_to_fit();
    reclaimed
}


/// Toggles dynamic low-memory mode (32 KiB per-direction / 64 KiB per-flow under iOS Jetsam pressure vs 64 KiB / 128 KiB full-bandwidth).
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_set_low_memory(stack: *mut DSVPNL4Stack, enabled: i32) {
    if stack.is_null() {
        return;
    }
    (&mut *stack).low_memory_mode = enabled != 0;
}

/// Dynamically updates the smoltcp TunDevice MTU (e.g. Wi-Fi 1380 -> Cellular 1280 downshift).
/// Intentionally rebuilds `smoltcp::iface::Interface` so updated `DeviceCapabilities` take effect.
#[no_mangle]
pub unsafe extern "C" fn dsvpn_l4_set_mtu(stack: *mut DSVPNL4Stack, mtu: u16) {
    if stack.is_null() {
        return;
    }
    let st = &mut *stack;
    let clamped = (mtu as usize).clamp(576, 4096);
    if st.device.mtu != clamped {
        st.device.mtu = clamped;
        st.iface = DSVPNL4Stack::build_interface(&mut st.device, Instant::from_millis(st.last_poll_ms), st.local_v4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnat::*;
    use crate::sni::*;

    #[test]
    fn test_l4_stack_lifecycle_and_memory_pressure_purge() {
        unsafe {
            assert_eq!(dsvpn_l4_active_flow_count(std::ptr::null()), 0);
            assert_eq!(dsvpn_l4_purge_under_pressure(std::ptr::null_mut(), 0), 0);

            let stack = dsvpn_l4_new(1280);
            assert!(!stack.is_null());

            let dst_v4 = u32::from_be_bytes([198, 18, 0, 10]);
            let f1 = dsvpn_l4_open_tcp(stack, dst_v4, 443);
            let f2 = dsvpn_l4_open_tcp(stack, dst_v4, 8443);
            let dst_v6: [u8; 16] = [0xfd, 0x00, 0x01, 0x98, 0x00, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
            let f3 = dsvpn_l4_open_tcp_v6(stack, dst_v6.as_ptr(), 443);
            assert!(f1 > 0 && f2 > f1 && f3 > f2);
            assert_eq!(dsvpn_l4_active_flow_count(stack), 3);

            // Purge down to 1 flow -> should reclaim oldest 2 flows (f1, f2), keeping f3.
            let reclaimed = dsvpn_l4_purge_under_pressure(stack, 1);
            assert_eq!(reclaimed, 2);
            assert_eq!(dsvpn_l4_active_flow_count(stack), 1);

            // Purge all remaining flows.
            let reclaimed_all = dsvpn_l4_purge_under_pressure(stack, 0);
            assert_eq!(reclaimed_all, 1);
            assert_eq!(dsvpn_l4_active_flow_count(stack), 0);

            dsvpn_l4_free(stack);
        }
    }

    #[test]
    fn test_ipv4_dnat_rewrite_and_checksum() {
        // Minimal 20-byte IPv4 + 20-byte TCP SYN packet
        let mut pkt = [0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&[198, 18, 0, 5]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02; // SYN
        // Seed valid initial IPv4 header checksum before incremental DNAT update
        let init_csum = internet_checksum(&pkt[0..20], 0);
        pkt[10..12].copy_from_slice(&init_csum.to_be_bytes());

        let new_dst = u32::from_be_bytes([1, 1, 1, 1]);
        unsafe {
            let rc = dsvpn_l4_rewrite_ipv4(pkt.as_mut_ptr(), pkt.len(), 0, new_dst);
            assert_eq!(rc, 0);
        }
        assert_eq!(&pkt[12..16], &[172, 16, 0, 2]);
        assert_eq!(&pkt[16..20], &[1, 1, 1, 1]);
        // Verifying IPv4 header checksum sums to 0 when including checksum field
        assert_eq!(internet_checksum(&pkt[0..20], 0), 0);
    }

    #[test]
    fn test_ipv6_dnat_rewrite_and_checksum() {
        // 40-byte IPv6 + 20-byte TCP SYN packet
        let mut pkt = [0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = 6; // Next Header = TCP
        pkt[7] = 64;
        let src6: [u8; 16] = [0xfd, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let fake6: [u8; 16] = [0xfd, 0x00, 0x01, 0x98, 0x00, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let real6: [u8; 16] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
        pkt[8..24].copy_from_slice(&src6);
        pkt[24..40].copy_from_slice(&fake6);
        pkt[40..42].copy_from_slice(&51234u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = 0x02;
        pkt[56..58].copy_from_slice(&0x1234u16.to_be_bytes());

        unsafe {
            let rc = dsvpn_l4_rewrite_ipv6(pkt.as_mut_ptr(), pkt.len(), std::ptr::null(), real6.as_ptr());
            assert_eq!(rc, 0);
        }
        assert_eq!(&pkt[8..24], &src6);
        assert_eq!(&pkt[24..40], &real6);
        assert_ne!(u16::from_be_bytes([pkt[56], pkt[57]]), 0);
    }

    #[test]
    fn test_sniff_http_host_and_build_tcp_rst() {
        let http_req = b"GET / HTTP/1.1\r\nHost: example.org:8080\r\nUser-Agent: test\r\n\r\n";
        let mut out = [0u8; 128];
        unsafe {
            let n = dsvpn_l4_sniff_host(http_req.as_ptr(), http_req.len(), out.as_mut_ptr(), out.len());
            assert_eq!(std::str::from_utf8(&out[..n]).unwrap(), "example.org");
        }

        // Build SYN and verify RST|ACK reply swaps endpoints and sets ack = seq + 1
        let mut syn = [0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[9] = 6;
        syn[12..16].copy_from_slice(&[10, 0, 0, 2]);
        syn[16..20].copy_from_slice(&[93, 184, 216, 34]);
        syn[20..22].copy_from_slice(&40000u16.to_be_bytes());
        syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        syn[24..28].copy_from_slice(&1000u32.to_be_bytes());
        syn[32] = 0x50;
        syn[33] = 0x02; // SYN

        let mut rst = [0u8; 64];
        unsafe {
            let n = dsvpn_l4_build_tcp_rst(syn.as_ptr(), syn.len(), rst.as_mut_ptr(), rst.len());
            assert_eq!(n, 40);
        }
        assert_eq!(&rst[12..16], &[93, 184, 216, 34]);
        assert_eq!(&rst[16..20], &[10, 0, 0, 2]);
        assert_eq!(u16::from_be_bytes([rst[20], rst[21]]), 443);
        assert_eq!(u16::from_be_bytes([rst[22], rst[23]]), 40000);
        assert_eq!(u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]), 1001);
        assert_eq!(rst[33], 0x14); // RST | ACK
    }

    #[test]
    fn test_l4_low_memory_mode_toggle() {
        unsafe {
            dsvpn_l4_set_low_memory(std::ptr::null_mut(), 1);
            let stack = dsvpn_l4_new(1380);
            assert!(!stack.is_null());
            assert_eq!((*stack).tcp_buf_size(), TCP_BUF_SIZE);
            dsvpn_l4_set_low_memory(stack, 1);
            assert_eq!((*stack).tcp_buf_size(), TCP_BUF_SIZE_LOW_MEM);
            let dst_v4 = u32::from_be_bytes([198, 18, 0, 22]);
            let fid = dsvpn_l4_open_tcp(stack, dst_v4, 443);
            assert!(fid > 0);
            dsvpn_l4_set_low_memory(stack, 0);
            assert_eq!((*stack).tcp_buf_size(), TCP_BUF_SIZE);
            dsvpn_l4_free(stack);
        }
    }

    #[test]
    fn test_l4_active_connect_tcp_handshake_and_data() {
        unsafe {
            let client = dsvpn_l4_new(1280);
            let server = dsvpn_l4_new(1280);
            assert!(!client.is_null() && !server.is_null());

            let client_ip = u32::from_be_bytes([172, 16, 0, 2]);
            let server_ip = u32::from_be_bytes([1, 1, 1, 1]);
            let s_flow = dsvpn_l4_open_tcp(server, server_ip, 443);
            let c_flow = dsvpn_l4_connect_tcp(client, client_ip, 52001, server_ip, 443);
            assert!(s_flow > 0 && c_flow > 0);

            let mut buf = [0u8; 2048];
            let mut now_ms: i64 = 1000;
            let mut c_tx = 0usize;
            let mut s_tx = 0usize;
            for _ in 0..8 {
                now_ms += 15;
                dsvpn_l4_poll(client, now_ms);
                while {
                    let n = dsvpn_l4_pop_packet(client, buf.as_mut_ptr(), buf.len());
                    if n > 0 {
                        c_tx += 1;
                        assert_eq!(dsvpn_l4_ingest_packet(server, buf.as_ptr(), n as usize), 0);
                        true
                    } else {
                        false
                    }
                } {}
                dsvpn_l4_poll(server, now_ms);
                while {
                    let n = dsvpn_l4_pop_packet(server, buf.as_mut_ptr(), buf.len());
                    if n > 0 {
                        s_tx += 1;
                        assert_eq!(dsvpn_l4_ingest_packet(client, buf.as_ptr(), n as usize), 0);
                        true
                    } else {
                        false
                    }
                } {}
                if dsvpn_l4_tcp_state(client, c_flow) == 2 && dsvpn_l4_tcp_state(server, s_flow) == 2 {
                    break;
                }
            }
            let c_state = dsvpn_l4_tcp_state(client, c_flow);
            let s_state = dsvpn_l4_tcp_state(server, s_flow);
            assert_eq!(c_state, 2, "client state={c_state}, server state={s_state}, c_tx={c_tx}, s_tx={s_tx}");
            assert_eq!(s_state, 2, "client state={c_state}, server state={s_state}, c_tx={c_tx}, s_tx={s_tx}");

            let req = b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\n\r\n";
            assert_eq!(dsvpn_l4_tcp_send(client, c_flow, req.as_ptr(), req.len()), req.len() as isize);

            now_ms += 15;
            dsvpn_l4_poll(client, now_ms);
            while {
                let n = dsvpn_l4_pop_packet(client, buf.as_mut_ptr(), buf.len());
                if n > 0 {
                    dsvpn_l4_ingest_packet(server, buf.as_ptr(), n as usize);
                    true
                } else {
                    false
                }
            } {}
            dsvpn_l4_poll(server, now_ms);
            let mut rx = [0u8; 256];
            let got = dsvpn_l4_tcp_recv(server, s_flow, rx.as_mut_ptr(), rx.len());
            assert_eq!(got, req.len() as isize);
            assert_eq!(&rx[..got as usize], req);

            dsvpn_l4_free(client);
            dsvpn_l4_free(server);
        }
    }

    #[test]
    fn idle_free_pools_shrink_to_budget() {
        unsafe {
            let stack = dsvpn_l4_new(1380);
            assert!(!stack.is_null());
            for _ in 0..24 {
                (&mut *stack).device.free_pool.push(vec![0u8; 1500]);
                (&mut *stack).device.rx_free_pool.push(vec![0u8; 1500]);
            }
            let _ = dsvpn_l4_poll(stack, 1000);
            assert!((&*stack).device.free_pool.len() <= 8);
            assert!((&*stack).device.rx_free_pool.len() <= 8);
            dsvpn_l4_free(stack);
        }
    }
}
