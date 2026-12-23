pub mod icmp;
pub mod lru_table;
pub mod outbound;
pub mod anytls;
pub mod anytls_probe;
pub mod v4_rules;
pub mod v4_engine;
pub mod v4_dns;
pub mod v4_doh;
pub mod l4_stack;
pub mod dnat;
pub mod quic_sni;
pub mod sni;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::slice;

const MAX_PACKET_LEN: usize = 65_535;

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DSVPNL3Action {
    Done = 0,
    Err = 1,
    WriteToNetwork = 2,
    WriteToTunnelV4 = 3,
    WriteToTunnelV6 = 4,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct DSVPNL3Result {
    pub action: DSVPNL3Action,
    pub len: usize,
}

pub struct DSVPNL3Tunnel {
    tunn: Box<Tunn>,
    reserved: [u8; 3],
    inbound_scratch: Vec<u8>,
}

impl DSVPNL3Tunnel {
    #[inline]
    fn stamp_reserved(&self, buf: &mut [u8]) {
        if (self.reserved[0] != 0 || self.reserved[1] != 0 || self.reserved[2] != 0) && buf.len() >= 4 {
            buf[1] = self.reserved[0];
            buf[2] = self.reserved[1];
            buf[3] = self.reserved[2];
        }
    }

    #[inline]
    fn map_result(&self, res: TunnResult<'_>) -> DSVPNL3Result {
        match res {
            TunnResult::Done => DSVPNL3Result {
                action: DSVPNL3Action::Done,
                len: 0,
            },
            TunnResult::Err(_) => DSVPNL3Result {
                action: DSVPNL3Action::Err,
                len: 0,
            },
            TunnResult::WriteToNetwork(buf) => {
                self.stamp_reserved(buf);
                DSVPNL3Result {
                    action: DSVPNL3Action::WriteToNetwork,
                    len: buf.len(),
                }
            }
            TunnResult::WriteToTunnelV4(buf, _) => DSVPNL3Result {
                action: DSVPNL3Action::WriteToTunnelV4,
                len: buf.len(),
            },
            TunnResult::WriteToTunnelV6(buf, _) => DSVPNL3Result {
                action: DSVPNL3Action::WriteToTunnelV6,
                len: buf.len(),
            },
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l3_new(
    private_key_32: *const u8,
    peer_public_key_32: *const u8,
    keepalive_secs: u16,
    index: u32,
    reserved0: u8,
    reserved1: u8,
    reserved2: u8,
) -> *mut DSVPNL3Tunnel {
    if private_key_32.is_null() || peer_public_key_32.is_null() {
        return std::ptr::null_mut();
    }
    let priv_slice = slice::from_raw_parts(private_key_32, 32);
    let pub_slice = slice::from_raw_parts(peer_public_key_32, 32);
    let mut priv_bytes = [0u8; 32];
    let mut pub_bytes = [0u8; 32];
    priv_bytes.copy_from_slice(priv_slice);
    pub_bytes.copy_from_slice(pub_slice);

    let static_private = StaticSecret::from(priv_bytes);
    let peer_static_public = PublicKey::from(pub_bytes);
    let keepalive = if keepalive_secs > 0 {
        Some(keepalive_secs)
    } else {
        None
    };

    match Tunn::new(
        static_private,
        peer_static_public,
        None,
        keepalive,
        index,
        None,
    ) {
        Ok(tunn) => Box::into_raw(Box::new(DSVPNL3Tunnel {
            tunn: Box::new(tunn),
            reserved: [reserved0, reserved1, reserved2],
            inbound_scratch: Vec::with_capacity(2048),
        })),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l3_free(tunnel: *mut DSVPNL3Tunnel) {
    if !tunnel.is_null() {
        drop(Box::from_raw(tunnel));
    }
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l3_encapsulate(
    tunnel: *mut DSVPNL3Tunnel,
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_cap: usize,
) -> DSVPNL3Result {
    if tunnel.is_null()
        || src.is_null()
        || dst.is_null()
        || src_len == 0
        || src_len > MAX_PACKET_LEN
        || dst_cap == 0
        || dst_cap > MAX_PACKET_LEN
    {
        return DSVPNL3Result {
            action: DSVPNL3Action::Err,
            len: 0,
        };
    }
    let state = &mut *tunnel;
    let src_slice = slice::from_raw_parts(src, src_len);
    let dst_slice = slice::from_raw_parts_mut(dst, dst_cap);
    let res = state.tunn.encapsulate(src_slice, dst_slice);
    state.map_result(res)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l3_decapsulate(
    tunnel: *mut DSVPNL3Tunnel,
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_cap: usize,
) -> DSVPNL3Result {
    if tunnel.is_null()
        || dst.is_null()
        || src_len > MAX_PACKET_LEN
        || dst_cap == 0
        || dst_cap > MAX_PACKET_LEN
    {
        return DSVPNL3Result {
            action: DSVPNL3Action::Err,
            len: 0,
        };
    }
    let state = &mut *tunnel;
    let dst_slice = slice::from_raw_parts_mut(dst, dst_cap);

    if src.is_null() || src_len == 0 {
        let res = state.tunn.decapsulate(None, &[], dst_slice);
        return state.map_result(res);
    }

    let raw_src = slice::from_raw_parts(src, src_len);
    let res = if raw_src.len() < 4 || (raw_src[1] == 0 && raw_src[2] == 0 && raw_src[3] == 0) {
        state.tunn.decapsulate(None, raw_src, dst_slice)
    } else {
        state.inbound_scratch.clear();
        state.inbound_scratch.extend_from_slice(raw_src);
        state.inbound_scratch[1] = 0;
        state.inbound_scratch[2] = 0;
        state.inbound_scratch[3] = 0;
        state
            .tunn
            .decapsulate(None, &state.inbound_scratch, dst_slice)
    };
    state.map_result(res)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l3_tick(
    tunnel: *mut DSVPNL3Tunnel,
    dst: *mut u8,
    dst_cap: usize,
) -> DSVPNL3Result {
    if tunnel.is_null() || dst.is_null() || dst_cap == 0 || dst_cap > MAX_PACKET_LEN {
        return DSVPNL3Result {
            action: DSVPNL3Action::Err,
            len: 0,
        };
    }
    let state = &mut *tunnel;
    let dst_slice = slice::from_raw_parts_mut(dst, dst_cap);
    let res = state.tunn.update_timers(dst_slice);
    state.map_result(res)
}

#[no_mangle]
pub unsafe extern "C" fn dsvpn_l3_force_handshake(
    tunnel: *mut DSVPNL3Tunnel,
    dst: *mut u8,
    dst_cap: usize,
) -> DSVPNL3Result {
    if tunnel.is_null() || dst.is_null() || dst_cap == 0 || dst_cap > MAX_PACKET_LEN {
        return DSVPNL3Result {
            action: DSVPNL3Action::Err,
            len: 0,
        };
    }
    let state = &mut *tunnel;
    let dst_slice = slice::from_raw_parts_mut(dst, dst_cap);
    let res = state.tunn.format_handshake_initiation(dst_slice, true);
    state.map_result(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_l3_tunnel_null_safety_and_handshake() {
        unsafe {
            assert!(dsvpn_l3_new(std::ptr::null(), std::ptr::null(), 25, 1, 0, 0, 0).is_null());

            let priv_key = [0x42u8; 32];
            let peer_pub = [0x24u8; 32];
            let tunn = dsvpn_l3_new(priv_key.as_ptr(), peer_pub.as_ptr(), 25, 1, 10, 20, 30);
            assert!(!tunn.is_null());

            let mut out = [0u8; 256];
            let res = dsvpn_l3_force_handshake(tunn, out.as_mut_ptr(), out.len());
            assert_eq!(res.action, DSVPNL3Action::WriteToNetwork);
            assert_eq!(res.len, 148);
            // Verify WireGuard reserved bytes injection (bytes 1..=3)
            assert_eq!(&out[1..4], &[10, 20, 30]);

            dsvpn_l3_free(tunn);
        }
    }
}
