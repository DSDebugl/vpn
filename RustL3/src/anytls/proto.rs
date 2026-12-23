use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const UOT_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetAddr {
    V4(Ipv4Addr, u16),
    V6(Ipv6Addr, u16),
    Domain(String, u16),
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V4(ip, port) => write!(f, "{ip}:{port}"),
            Self::V6(ip, port) => write!(f, "[{ip}]:{port}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

impl TargetAddr {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::V4(ip, port) => {
                out.push(0x01);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::V6(ip, port) => {
                out.push(0x04);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Domain(host, port) => {
                let b = host.as_bytes();
                if b.is_empty() || b.len() > 255 {
                    return Err("anytls domain length out of range".to_string());
                }
                out.push(0x03);
                out.push(b.len() as u8);
                out.extend_from_slice(b);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, usize), String> {
        if buf.is_empty() {
            return Err("empty target addr".to_string());
        }
        match buf[0] {
            0x01 => {
                if buf.len() < 7 {
                    return Err("truncated ipv4 target".to_string());
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::V4(ip, port), 7))
            }
            0x04 => {
                if buf.len() < 19 {
                    return Err("truncated ipv6 target".to_string());
                }
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::V6(Ipv6Addr::from(oct), port), 19))
            }
            0x03 => {
                if buf.len() < 2 {
                    return Err("truncated domain len".to_string());
                }
                let dlen = buf[1] as usize;
                if dlen == 0 || buf.len() < 2 + dlen + 2 {
                    return Err("truncated domain target".to_string());
                }
                let host = std::str::from_utf8(&buf[2..2 + dlen])
                    .map_err(|_| "invalid utf8 domain".to_string())?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
                Ok((Self::Domain(host, port), 4 + dlen))
            }
            other => Err(format!("unsupported atyp 0x{other:02x}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyTlsFrame {
    Waste(Vec<u8>),
    Syn { sid: u32 },
    Psh { sid: u32, data: Vec<u8> },
    Fin { sid: u32 },
    Settings(String),
    Alert(String),
    UpdatePaddingScheme(Vec<u8>),
    SynAck { sid: u32, error: Option<String> },
    HeartRequest { sid: u32 },
    HeartResponse { sid: u32 },
    ServerSettings(String),
}

impl AnyTlsFrame {
    /// Encodes an AnyTLS frame using the official uniform 7-byte header:
    /// `command [1B] || streamId [4B BE] || data_length [2B BE] || data [data_length B]`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), String> {
        let (cmd, sid, payload): (u8, u32, &[u8]) = match self {
            Self::Waste(pad) => (CMD_WASTE, 0, pad.as_slice()),
            Self::Syn { sid } => (CMD_SYN, *sid, &[]),
            Self::Psh { sid, data } => (CMD_PSH, *sid, data.as_slice()),
            Self::Fin { sid } => (CMD_FIN, *sid, &[]),
            Self::Settings(s) => (CMD_SETTINGS, 0, s.as_bytes()),
            Self::Alert(s) => (CMD_ALERT, 0, s.as_bytes()),
            Self::UpdatePaddingScheme(raw) => (CMD_UPDATE_PADDING_SCHEME, 0, raw.as_slice()),
            Self::SynAck { sid, error } => {
                (CMD_SYNACK, *sid, error.as_deref().unwrap_or("").as_bytes())
            }
            Self::HeartRequest { sid } => (CMD_HEART_REQUEST, *sid, &[]),
            Self::HeartResponse { sid } => (CMD_HEART_RESPONSE, *sid, &[]),
            Self::ServerSettings(s) => (CMD_SERVER_SETTINGS, 0, s.as_bytes()),
        };
        if payload.len() > u16::MAX as usize {
            return Err(format!("anytls frame payload too large for cmd {cmd}: {}", payload.len()));
        }
        out.push(cmd);
        out.extend_from_slice(&sid.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        Ok(())
    }

    /// Encodes a borrowed `CMD_PSH` frame directly into `out` without cloning the payload slice.
    pub fn encode_psh(sid: u32, payload: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        if payload.len() > u16::MAX as usize {
            return Err(format!("anytls frame payload too large for cmd {CMD_PSH}: {}", payload.len()));
        }
        out.push(CMD_PSH);
        out.extend_from_slice(&sid.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        Ok(())
    }

    /// Decodes an AnyTLS frame from the official uniform 7-byte header:
    /// `command [1B] || streamId [4B BE] || data_length [2B BE] || data [data_length B]`.
    pub fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>, String> {
        if buf.len() < 7 {
            return Ok(None);
        }
        let cmd = buf[0];
        let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
        if buf.len() < 7 + len {
            return Ok(None);
        }
        let payload = &buf[7..7 + len];
        let total = 7 + len;
        let frame = match cmd {
            CMD_WASTE => Self::Waste(payload.to_vec()),
            CMD_SYN => Self::Syn { sid },
            CMD_PSH => Self::Psh {
                sid,
                data: payload.to_vec(),
            },
            CMD_FIN => Self::Fin { sid },
            CMD_SETTINGS => Self::Settings(String::from_utf8_lossy(payload).into_owned()),
            CMD_ALERT => Self::Alert(String::from_utf8_lossy(payload).into_owned()),
            CMD_UPDATE_PADDING_SCHEME => Self::UpdatePaddingScheme(payload.to_vec()),
            CMD_SYNACK => {
                let error = if payload.is_empty() {
                    None
                } else {
                    Some(String::from_utf8_lossy(payload).into_owned())
                };
                Self::SynAck { sid, error }
            }
            CMD_HEART_REQUEST => Self::HeartRequest { sid },
            CMD_HEART_RESPONSE => Self::HeartResponse { sid },
            CMD_SERVER_SETTINGS => {
                Self::ServerSettings(String::from_utf8_lossy(payload).into_owned())
            }
            other => return Err(format!("unknown anytls cmd {other}")),
        };
        Ok(Some((frame, total)))
    }
}

/// Builds the AnyTLS client authentication header:
/// `sha256(password) [32B] || padding_len [2B BE] || padding [padding_len B]`.
pub fn build_auth_header(password: &str, padding_len: u16) -> Vec<u8> {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = Vec::with_capacity(34 + padding_len as usize);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&padding_len.to_be_bytes());
    out.resize(34 + padding_len as usize, 0u8);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_header_digest_and_padding() {
        let hdr = build_auth_header("glados-secret", 16);
        assert_eq!(hdr.len(), 50);
        let expected = Sha256::digest(b"glados-secret");
        assert_eq!(&hdr[0..32], expected.as_slice());
        assert_eq!(u16::from_be_bytes([hdr[32], hdr[33]]), 16);
    }

    #[test]
    fn test_target_addr_roundtrip() {
        let cases = [
            TargetAddr::V4(Ipv4Addr::new(1, 1, 1, 1), 443),
            TargetAddr::V6(Ipv6Addr::LOCALHOST, 8443),
            TargetAddr::Domain("www.youtube.com".to_string(), 443),
            TargetAddr::Domain(UOT_MAGIC_HOST.to_string(), 0),
        ];
        for c in cases {
            let mut buf = Vec::new();
            c.encode(&mut buf).unwrap();
            let (decoded, consumed) = TargetAddr::decode(&buf).unwrap();
            assert_eq!(consumed, buf.len());
            assert_eq!(decoded, c);
        }
    }

    #[test]
    fn test_frame_roundtrip_all_variants() {
        let frames = [
            AnyTlsFrame::Waste(vec![0xAA; 8]),
            AnyTlsFrame::Syn { sid: 1 },
            AnyTlsFrame::Psh {
                sid: 1,
                data: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            },
            AnyTlsFrame::Fin { sid: 1 },
            AnyTlsFrame::Settings("v=2\nclient=dsvpn\n".to_string()),
            AnyTlsFrame::Alert("quota".to_string()),
            AnyTlsFrame::UpdatePaddingScheme(vec![1, 2, 3]),
            AnyTlsFrame::SynAck {
                sid: 1,
                error: None,
            },
            AnyTlsFrame::SynAck {
                sid: 2,
                error: Some("dial failed".to_string()),
            },
            AnyTlsFrame::HeartRequest { sid: 9 },
            AnyTlsFrame::HeartResponse { sid: 9 },
            AnyTlsFrame::ServerSettings("idle=30".to_string()),
        ];

        let mut wire = Vec::new();
        for f in &frames {
            f.encode(&mut wire).unwrap();
        }

        let mut offset = 0usize;
        for expected in &frames {
            let (decoded, n) = AnyTlsFrame::decode(&wire[offset..]).unwrap().unwrap();
            assert_eq!(&decoded, expected);
            offset += n;
        }
        assert_eq!(offset, wire.len());
        assert_eq!(AnyTlsFrame::decode(&wire[..6]).unwrap(), None);
    }

    #[test]
    fn test_uniform_7_byte_header_wire_layout() {
        let mut syn_buf = Vec::new();
        AnyTlsFrame::Syn { sid: 1 }.encode(&mut syn_buf).unwrap();
        assert_eq!(syn_buf, vec![CMD_SYN, 0, 0, 0, 1, 0, 0]);

        let mut fin_buf = Vec::new();
        AnyTlsFrame::Fin { sid: 2 }.encode(&mut fin_buf).unwrap();
        assert_eq!(fin_buf, vec![CMD_FIN, 0, 0, 0, 2, 0, 0]);

        let mut settings_buf = Vec::new();
        AnyTlsFrame::Settings("v=2".to_string()).encode(&mut settings_buf).unwrap();
        assert_eq!(settings_buf, vec![CMD_SETTINGS, 0, 0, 0, 0, 0, 3, b'v', b'=', b'2']);

        let mut srv_buf = Vec::new();
        AnyTlsFrame::ServerSettings("v=2".to_string()).encode(&mut srv_buf).unwrap();
        assert_eq!(srv_buf, vec![CMD_SERVER_SETTINGS, 0, 0, 0, 0, 0, 3, b'v', b'=', b'2']);
    }
}
