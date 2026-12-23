//! Zero-panic RFC 9000 / RFC 9001 QUIC v1 & v2 Initial packet SNI sniffer.
//! Decrypts only client Initial packets using the well-known public QUIC Initial salt,
//! reassembles CRYPTO frames, and extracts the TLS 1.3 ClientHello SNI hostname.

use aes::cipher::BlockEncrypt;
use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if *pos + len > buf.len() {
        return None;
    }
    let mut val = (first & 0x3F) as u64;
    for i in 1..len {
        val = (val << 8) | (buf[*pos + i] as u64);
    }
    *pos += len;
    Some(val)
}

fn hkdf_expand_label(prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    let full_len = 6 + label.len();
    if full_len > 64 {
        return None;
    }
    let mut info = [0u8; 72];
    let out_len = out.len() as u16;
    info[0] = (out_len >> 8) as u8;
    info[1] = (out_len & 0xFF) as u8;
    info[2] = full_len as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    let idx = 9 + label.len();
    info[idx] = 0; // empty context
    prk.expand(&info[..=idx], out).ok()
}

fn decrypt_quic_initial_plaintext(udp_payload: &[u8]) -> Option<Vec<u8>> {
    if udp_payload.len() < 64 || udp_payload.len() > 4096 {
        return None;
    }
    let first = udp_payload[0];
    // Long header (bit 7 = 1) and fixed bit (bit 6 = 1)
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([
        udp_payload[1],
        udp_payload[2],
        udp_payload[3],
        udp_payload[4],
    ]);
    let pkt_type = (first & 0x30) >> 4;
    let (salt, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
        QUIC_V1 if pkt_type == 0x00 => (&QUIC_V1_INITIAL_SALT, b"quic key", b"quic iv", b"quic hp"),
        QUIC_V2 if pkt_type == 0x01 => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key",
            b"quicv2 iv",
            b"quicv2 hp",
        ),
        _ => return None,
    };

    let mut pos = 5usize;
    let dcid_len = *udp_payload.get(pos)? as usize;
    pos += 1;
    if dcid_len == 0 || dcid_len > 20 || pos + dcid_len > udp_payload.len() {
        return None;
    }
    let dcid = &udp_payload[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = *udp_payload.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > udp_payload.len() {
        return None;
    }
    pos += scid_len;

    let token_len = usize::try_from(read_varint(udp_payload, &mut pos)?).ok()?;
    if token_len > 2048 || pos.checked_add(token_len).map_or(true, |end| end > udp_payload.len()) {
        return None;
    }
    pos += token_len;

    let payload_len = usize::try_from(read_varint(udp_payload, &mut pos)?).ok()?;
    let pn_offset = pos;
    if payload_len < 20 || pn_offset.checked_add(payload_len).map_or(true, |end| end > udp_payload.len()) {
        return None;
    }
    let sample_offset = pn_offset.checked_add(4)?;
    if sample_offset.checked_add(16).map_or(true, |end| end > udp_payload.len()) {
        return None;
    }

    // RFC 9001 Section 5.2 Initial Secrets
    let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client_initial_secret = [0u8; 32];
    hkdf_expand_label(&initial_hkdf, b"client in", &mut client_initial_secret)?;

    let client_hkdf = Hkdf::<Sha256>::from_prk(&client_initial_secret).ok()?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp_key = [0u8; 16];
    hkdf_expand_label(&client_hkdf, key_label, &mut key)?;
    hkdf_expand_label(&client_hkdf, iv_label, &mut iv)?;
    hkdf_expand_label(&client_hkdf, hp_label, &mut hp_key)?;

    // Header protection removal (AES-128-ECB)
    let hp_cipher = Aes128::new_from_slice(&hp_key).ok()?;
    let mut sample_arr = [0u8; 16];
    sample_arr.copy_from_slice(&udp_payload[sample_offset..sample_offset + 16]);
    let mut mask_block = aes::Block::from(sample_arr);
    hp_cipher.encrypt_block(&mut mask_block);

    let unmasked_first = first ^ (mask_block[0] & 0x0F);
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    if pn_len > 4 || pn_offset + pn_len > udp_payload.len() || payload_len <= pn_len + 16 {
        return None;
    }

    // Build unprotected AAD header & decode packet number
    let mut aad = Vec::with_capacity(pn_offset + pn_len);
    aad.extend_from_slice(&udp_payload[..pn_offset]);
    aad[0] = unmasked_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = udp_payload[pn_offset + i] ^ mask_block[1 + i];
        aad.push(b);
        pn = (pn << 8) | (b as u64);
    }

    // Nonce = IV XOR left-padded packet number
    let mut nonce_bytes = iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let ciphertext = &udp_payload[pn_offset + pn_len..pn_offset + payload_len];
    let aead = Aes128Gcm::new_from_slice(&key).ok()?;
    let plaintext = aead
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .ok()?;

    Some(plaintext)
}

fn extract_crypto_frames_into(plaintext: &[u8], crypto_buf: &mut [u8], crypto_max: &mut usize) -> bool {
    let mut wrote_any = false;
    let mut fp = 0usize;
    'frames: while fp < plaintext.len() {
        let ftype = plaintext[fp];
        fp += 1;
        match ftype {
            0x00 | 0x01 => continue, // PADDING / PING
            0x06 => {
                let Some(offset) = read_varint(plaintext, &mut fp).and_then(|v| usize::try_from(v).ok()) else {
                    break;
                };
                let Some(len) = read_varint(plaintext, &mut fp).and_then(|v| usize::try_from(v).ok()) else {
                    break;
                };
                if fp.checked_add(len).map_or(true, |end| end > plaintext.len()) {
                    break;
                }
                if offset < crypto_buf.len() {
                    let copy_len = len.min(crypto_buf.len() - offset);
                    crypto_buf[offset..offset + copy_len]
                        .copy_from_slice(&plaintext[fp..fp + copy_len]);
                    *crypto_max = (*crypto_max).max(offset + copy_len);
                    wrote_any = true;
                }
                fp += len;
            }
            0x02 | 0x03 => {
                if read_varint(plaintext, &mut fp).is_none()
                    || read_varint(plaintext, &mut fp).is_none()
                {
                    break;
                }
                let Some(range_count) = read_varint(plaintext, &mut fp) else {
                    break;
                };
                if read_varint(plaintext, &mut fp).is_none() {
                    break;
                }
                for _ in 0..range_count {
                    if fp >= plaintext.len() {
                        break 'frames;
                    }
                    if read_varint(plaintext, &mut fp).is_none()
                        || read_varint(plaintext, &mut fp).is_none()
                    {
                        break 'frames;
                    }
                }
                if ftype == 0x03 {
                    if read_varint(plaintext, &mut fp).is_none()
                        || read_varint(plaintext, &mut fp).is_none()
                        || read_varint(plaintext, &mut fp).is_none()
                    {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    wrote_any
}

/// Decrypts a QUIC v1/v2 Initial packet, merges its CRYPTO frames into `crypto_buf`, and attempts SNI extraction.
/// Returns `Ok(Some(sni))` if SNI extracted, `Ok(None)` if valid QUIC Initial CRYPTO was merged (awaiting next fragment),
/// or `Err(())` if not a valid QUIC Initial packet.
pub fn reassemble_quic_initial_sni(
    udp_payload: &[u8],
    crypto_buf: &mut [u8],
    crypto_max: &mut usize,
) -> Result<Option<String>, ()> {
    let Some(plaintext) = decrypt_quic_initial_plaintext(udp_payload) else {
        return Err(());
    };
    if !extract_crypto_frames_into(&plaintext, crypto_buf, crypto_max) {
        return Ok(None);
    }
    *crypto_max = (*crypto_max).min(crypto_buf.len());
    if *crypto_max < 40 {
        return Ok(None);
    }
    Ok(crate::sni::sniff_tls_handshake_sni(&crypto_buf[..*crypto_max]).map(|s| s.to_string()))
}

/// Extracts the SNI hostname from a single QUIC v1/v2 Initial UDP datagram payload.
pub fn sniff_quic_initial_sni(udp_payload: &[u8]) -> Option<String> {
    let mut crypto_buf = [0u8; 4096];
    let mut crypto_max = 0usize;
    reassemble_quic_initial_sni(udp_payload, &mut crypto_buf, &mut crypto_max)
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tls_client_hello_handshake(sni: &str) -> Vec<u8> {
        let host = sni.as_bytes();
        // SNI extension (0x0000): list_len(2) + type(1=0) + name_len(2) + host
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes()); // ext type = server_name
        let list_len = (1 + 2 + host.len()) as u16;
        let ext_len = 2 + list_len;
        sni_ext.extend_from_slice(&ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0x00); // session_id_len = 0
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // compression_methods_len
        body.push(0x00); // null compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.push(((blen >> 16) & 0xFF) as u8);
        hs.push(((blen >> 8) & 0xFF) as u8);
        hs.push((blen & 0xFF) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn build_encrypted_quic_initial(version: u32, dcid: &[u8], sni: &str) -> Vec<u8> {
        let (first_unmasked, salt, key_label, iv_label, hp_label): (u8, &[u8], &[u8], &[u8], &[u8]) =
            if version == QUIC_V2 {
                (0xD1, &QUIC_V2_INITIAL_SALT, b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
            } else {
                (0xC1, &QUIC_V1_INITIAL_SALT, b"quic key", b"quic iv", b"quic hp")
            };

        let ch = build_tls_client_hello_handshake(sni);
        // Plaintext: CRYPTO frame (0x06) + offset(0) + len(2-byte varint) + ClientHello + padding
        let mut plaintext = Vec::new();
        plaintext.push(0x06);
        plaintext.push(0x00); // offset = 0
        let ch_len = ch.len() as u16;
        plaintext.extend_from_slice(&(0x4000u16 | ch_len).to_be_bytes());
        plaintext.extend_from_slice(&ch);
        while plaintext.len() < 96 {
            plaintext.push(0x00); // PADDING
        }

        let pn: u16 = 0x0001;
        let pn_bytes = pn.to_be_bytes(); // 2 bytes (matches first_unmasked & 0x03 == 1)
        let payload_len = (pn_bytes.len() + plaintext.len() + 16) as u16;

        let mut header = Vec::new();
        header.push(first_unmasked);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0x00); // scid_len = 0
        header.push(0x00); // token_len = 0
        header.extend_from_slice(&(0x4000u16 | payload_len).to_be_bytes());
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
        let mut client_secret = [0u8; 32];
        hkdf_expand_label(&initial_hkdf, b"client in", &mut client_secret).unwrap();
        let client_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).unwrap();

        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp_key = [0u8; 16];
        hkdf_expand_label(&client_hkdf, key_label, &mut key).unwrap();
        hkdf_expand_label(&client_hkdf, iv_label, &mut iv).unwrap();
        hkdf_expand_label(&client_hkdf, hp_label, &mut hp_key).unwrap();

        let mut nonce = iv;
        let pn_be = (pn as u64).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }

        let aead = Aes128Gcm::new_from_slice(&key).unwrap();
        let ciphertext = aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &header,
                },
            )
            .unwrap();

        let mut pkt = header;
        pkt.extend_from_slice(&ciphertext);

        // Apply header protection
        let sample_offset = pn_offset + 4;
        let hp_cipher = Aes128::new_from_slice(&hp_key).unwrap();
        let mut sample_arr = [0u8; 16];
        sample_arr.copy_from_slice(&pkt[sample_offset..sample_offset + 16]);
        let mut mask_block = aes::Block::from(sample_arr);
        hp_cipher.encrypt_block(&mut mask_block);

        pkt[0] ^= mask_block[0] & 0x0F;
        for i in 0..pn_bytes.len() {
            pkt[pn_offset + i] ^= mask_block[1 + i];
        }
        pkt
    }

    #[test]
    fn test_read_varint_widths_and_truncation() {
        let mut p = 0;
        assert_eq!(read_varint(&[0x25], &mut p), Some(37));
        assert_eq!(p, 1);

        p = 0;
        assert_eq!(read_varint(&[0x7B, 0xBD], &mut p), Some(15293));
        assert_eq!(p, 2);

        p = 0;
        assert_eq!(read_varint(&[0x9D, 0x7F, 0x3E, 0x7D], &mut p), Some(494_878_333));
        assert_eq!(p, 4);

        p = 0;
        assert_eq!(read_varint(&[0x80, 0x01], &mut p), None); // truncated 4-byte varint
    }

    #[test]
    fn test_sniff_quic_v1_and_v2_initial_sni() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let v1_pkt = build_encrypted_quic_initial(QUIC_V1, &dcid, "api.openai.com");
        assert_eq!(sniff_quic_initial_sni(&v1_pkt).as_deref(), Some("api.openai.com"));

        let v2_pkt = build_encrypted_quic_initial(QUIC_V2, &dcid, "gemini.google.com");
        assert_eq!(sniff_quic_initial_sni(&v2_pkt).as_deref(), Some("gemini.google.com"));
    }

    #[test]
    fn test_sniff_quic_rejects_malformed_inputs() {
        assert_eq!(sniff_quic_initial_sni(&[]), None);
        assert_eq!(sniff_quic_initial_sni(&[0u8; 32]), None);
        assert_eq!(sniff_quic_initial_sni(&[0x40; 128]), None); // Short header
    }
}
