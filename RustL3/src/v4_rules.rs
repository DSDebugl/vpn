use crate::outbound::RuleFallbackPolicy;
use daachorse::DoubleArrayAhoCorasick;
use ip_network::{IpNetwork, Ipv4Network, Ipv6Network};
use ip_network_table::IpNetworkTable;
use memmap2::Mmap;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

const MAGIC_R02: &[u8; 8] = b"DSVPNR02";
const MAGIC_R03: &[u8; 8] = b"DSVPNR03";
const MAX_IDX_BYTES: usize = 16 * 1024 * 1024;
const MAX_GROUPS: usize = 1024;
const MAX_TOTAL_RULES: usize = 150_000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleAction {
    Direct = 0,
    Proxy = 1,
    Reject = 2,
}

impl RuleAction {
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Direct),
            1 => Some(Self::Proxy),
            2 => Some(Self::Reject),
            _ => None,
        }
    }

    #[inline]
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxy => "proxy",
            Self::Reject => "reject",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MatchKind {
    Exact = 0,
    Suffix = 1,
    Keyword = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RuleDecision {
    pub action: RuleAction,
    /// `0` = Follow Primary, `1..=65535` = Dynamic OutboundRegistry entry (node or node group).
    pub outbound_id: u16,
    pub fallback: RuleFallbackPolicy,
    pub match_kind: &'static str,
}

#[derive(Copy, Clone, Debug)]
struct RuleTarget {
    group_idx: u16,
    kind: MatchKind,
    action: RuleAction,
    outbound_id: u16,
    fallback: RuleFallbackPolicy,
}

pub struct RuleEngine {
    pub final_action: RuleAction,
    pub revision: String,
    ip_table: IpNetworkTable<(u16, RuleDecision)>,
    ac: Option<DoubleArrayAhoCorasick<u32>>,
    /// Flattened target list indexed by (start, len) per unique pattern ID.
    target_spans: Vec<(u32, u16)>,
    targets: Vec<RuleTarget>,
}

impl RuleEngine {
    pub fn global(final_action: RuleAction) -> Self {
        Self {
            final_action,
            revision: String::new(),
            ip_table: IpNetworkTable::new(),
            ac: None,
            target_spans: Vec::new(),
            targets: Vec::new(),
        }
    }

    pub fn fingerprint_from_metadata(meta: &std::fs::Metadata) -> (u64, u64, u64, u128) {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let (dev, ino) = (0u64, 0u64);
        (dev, ino, meta.len(), mtime)
    }

    pub fn from_idx_file_with_fingerprint<P: AsRef<Path>>(
        path: P,
        verify_digest: bool,
    ) -> Result<(Self, (u64, u64, u64, u128)), String> {
        let file = File::open(path.as_ref()).map_err(|e| format!("open idx failed: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("stat idx failed: {e}"))?;
        let fp = Self::fingerprint_from_metadata(&meta);
        let len = meta.len() as usize;
        if !(40..=MAX_IDX_BYTES).contains(&len) {
            return Err("idx size out of bounds".to_string());
        }
        // SAFETY: The file is immutable once atomically renamed by SplitRuleStore.
        let mmap = unsafe { Mmap::map(&file).map_err(|e| format!("mmap failed: {e}"))? };
        let engine = Self::from_bytes(&mmap, verify_digest)?;
        Ok((engine, fp))
    }

    pub fn from_idx_file<P: AsRef<Path>>(path: P, verify_digest: bool) -> Result<Self, String> {
        Self::from_idx_file_with_fingerprint(path, verify_digest).map(|(engine, _)| engine)
    }

    pub fn from_bytes(data: &[u8], verify_digest: bool) -> Result<Self, String> {
        if data.len() < 40 || data.len() > MAX_IDX_BYTES {
            return Err("invalid idx header".to_string());
        }
        let is_r03 = if &data[0..8] == MAGIC_R03 {
            true
        } else if &data[0..8] == MAGIC_R02 {
            false
        } else {
            return Err("invalid idx magic".to_string());
        };

        if verify_digest {
            let mut hasher = Sha256::new();
            hasher.update(&data[40..]);
            let digest = hasher.finalize();
            if &data[8..40] != digest.as_slice() {
                return Err("idx sha256 mismatch".to_string());
            }
        }
        use std::fmt::Write as _;
        let mut rev = String::with_capacity(64);
        for b in &data[8..40] {
            let _ = write!(rev, "{:02x}", b);
        }

        let mut p = 40usize;
        let take = |p: &mut usize, n: usize| -> Result<usize, String> {
            if n > data.len().saturating_sub(*p) {
                return Err("idx truncated".to_string());
            }
            let start = *p;
            *p += n;
            Ok(start)
        };
        let read_u16 = |p: &mut usize| -> Result<u16, String> {
            let s = take(p, 2)?;
            Ok(u16::from_le_bytes([data[s], data[s + 1]]))
        };
        let read_u32 = |p: &mut usize| -> Result<u32, String> {
            let s = take(p, 4)?;
            Ok(u32::from_le_bytes([
                data[s],
                data[s + 1],
                data[s + 2],
                data[s + 3],
            ]))
        };
        let read_action = |p: &mut usize| -> Result<RuleAction, String> {
            let s = take(p, 1)?;
            RuleAction::from_u8(data[s]).ok_or_else(|| "invalid rule action".to_string())
        };

        // Common header shared byte-for-byte between DSVPNR02 and DSVPNR03:
        // final_action: u8, followed by 3 display names with label_len: u32 LE.
        let final_action = read_action(&mut p)?;
        for _ in 0..3 {
            let n = read_u32(&mut p)? as usize;
            if n > 1024 {
                return Err("name too long".to_string());
            }
            let _ = take(&mut p, n)?;
        }

        let mut total_rules: usize = 0;
        let mut ip_table = IpNetworkTable::new();
        if is_r03 {
            // DSVPNR03 IP/CIDR rule groups (high priority first; insert in reverse so higher priority wins).
            let ip_group_count = read_u32(&mut p)? as usize;
            if ip_group_count > MAX_GROUPS {
                return Err("too many ip groups".to_string());
            }
            struct ParsedIpGroup {
                decision: RuleDecision,
                v4: Vec<(Ipv4Addr, u8)>,
                v6: Vec<(Ipv6Addr, u8)>,
            }
            let mut parsed_ip_groups = Vec::with_capacity(ip_group_count);
            for _ in 0..ip_group_count {
                let action = read_action(&mut p)?;
                let outbound_id = read_u16(&mut p)?;
                let fb_byte = data[take(&mut p, 1)?];
                let fallback = RuleFallbackPolicy::from_u8(fb_byte);
                let decision = RuleDecision {
                    action,
                    outbound_id: if action == RuleAction::Proxy { outbound_id } else { 0 },
                    fallback,
                    match_kind: "ip-cidr",
                };

                let v4_count = read_u32(&mut p)? as usize;
                total_rules = total_rules.saturating_add(v4_count);
                if total_rules > MAX_TOTAL_RULES {
                    return Err("too many rules".to_string());
                }
                let v4_bytes = v4_count.checked_mul(5).ok_or_else(|| "ipv4 rule offset overflow".to_string())?;
                let v4_start = take(&mut p, v4_bytes)?;
                let mut v4 = Vec::with_capacity(v4_count);
                for j in 0..v4_count {
                    let off = v4_start + j * 5;
                    // Strictly Big-Endian network byte order in DSVPNR03
                    let ip = Ipv4Addr::new(data[off], data[off + 1], data[off + 2], data[off + 3]);
                    let prefix = data[off + 4];
                    if prefix > 32 {
                        return Err("invalid ipv4 prefix".to_string());
                    }
                    v4.push((ip, prefix));
                }

                let v6_count = read_u32(&mut p)? as usize;
                total_rules = total_rules.saturating_add(v6_count);
                if total_rules > MAX_TOTAL_RULES {
                    return Err("too many rules".to_string());
                }
                let v6_bytes = v6_count.checked_mul(17).ok_or_else(|| "ipv6 rule offset overflow".to_string())?;
                let v6_start = take(&mut p, v6_bytes)?;
                let mut v6 = Vec::with_capacity(v6_count);
                for j in 0..v6_count {
                    let off = v6_start + j * 17;
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(&data[off..off + 16]);
                    let prefix = data[off + 16];
                    if prefix > 128 {
                        return Err("invalid ipv6 prefix".to_string());
                    }
                    v6.push((Ipv6Addr::from(oct), prefix));
                }

                parsed_ip_groups.push(ParsedIpGroup { decision, v4, v6 });
            }
            // Insert lowest-priority groups first with their group_idx so higher-priority groups overwrite exact
            // duplicates AND match_ip_decision picks the smallest group_idx across all overlapping prefixes.
            for (idx, grp) in parsed_ip_groups.into_iter().enumerate().rev() {
                let gidx = idx.min(u16::MAX as usize) as u16;
                for (ip, prefix) in grp.v4 {
                    if let Ok(net) = Ipv4Network::new_truncate(ip, prefix) {
                        let _ = ip_table.insert(IpNetwork::V4(net), (gidx, grp.decision));
                    }
                }
                for (ip, prefix) in grp.v6 {
                    if let Ok(net) = Ipv6Network::new_truncate(ip, prefix) {
                        let _ = ip_table.insert(IpNetwork::V6(net), (gidx, grp.decision));
                    }
                }
            }
        } else {
            // Legacy DSVPNR02: 3 fixed action tables with u32 LE IPv4 addresses.
            for slot in 0..3u8 {
                let action = RuleAction::from_u8(slot).unwrap_or(RuleAction::Direct);
                let n = read_u32(&mut p)? as usize;
                total_rules = total_rules.saturating_add(n);
                if total_rules > MAX_TOTAL_RULES {
                    return Err("too many rules".to_string());
                }
                let s = take(&mut p, n.checked_mul(5).ok_or("idx v4_r02 overflow")?)?;
                let decision = RuleDecision {
                    action,
                    outbound_id: 0,
                    fallback: RuleFallbackPolicy::FallbackToPrimary,
                    match_kind: "ip-cidr",
                };
                for j in 0..n {
                    let off = s + j * 5;
                    let ip_u32 = u32::from_le_bytes([
                        data[off],
                        data[off + 1],
                        data[off + 2],
                        data[off + 3],
                    ]);
                    let prefix = data[off + 4];
                    if prefix > 32 {
                        return Err("invalid ipv4 prefix".to_string());
                    }
                    if let Ok(net) = Ipv4Network::new_truncate(Ipv4Addr::from(ip_u32), prefix) {
                        let _ = ip_table.insert(IpNetwork::V4(net), (slot as u16, decision));
                    }
                }
            }
        }

        let group_count = read_u32(&mut p)? as usize;
        if group_count > MAX_GROUPS {
            return Err("too many groups".to_string());
        }

        // Deduplicate patterns for daachorse while preserving group_idx priority order.
        let mut pat_map: HashMap<&str, Vec<RuleTarget>> = HashMap::new();
        let mut unique_pats: Vec<&str> = Vec::new();

        for g_idx in 0..group_count {
            let action = read_action(&mut p)?;
            let outbound_id: u16 = if is_r03 {
                read_u16(&mut p)?
            } else {
                data[take(&mut p, 1)?] as u16
            };
            let fb_byte = data[take(&mut p, 1)?];
            let fallback = RuleFallbackPolicy::from_u8(fb_byte);
            let kinds = [MatchKind::Exact, MatchKind::Suffix, MatchKind::Keyword];
            for kind in kinds {
                let rows = read_u32(&mut p)? as usize;
                total_rules = total_rules.saturating_add(rows);
                if total_rules > MAX_TOTAL_RULES {
                    return Err("too many rules".to_string());
                }
                let offset_bytes = rows.checked_add(1).and_then(|n| n.checked_mul(4)).ok_or_else(|| "domain offset overflow".to_string())?;
                let offsets_start = take(&mut p, offset_bytes)?;
                let end_word_off = offsets_start + rows * 4;
                let blob_size = u32::from_le_bytes([
                    data[end_word_off],
                    data[end_word_off + 1],
                    data[end_word_off + 2],
                    data[end_word_off + 3],
                ]) as usize;
                let blob_start = take(&mut p, blob_size)?;

                let mut prev = 0usize;
                for j in 0..rows {
                    let w_off = offsets_start + (j + 1) * 4;
                    let end = u32::from_le_bytes([
                        data[w_off],
                        data[w_off + 1],
                        data[w_off + 2],
                        data[w_off + 3],
                    ]) as usize;
                    if end <= prev || end > blob_size {
                        return Err("corrupt domain offset table".to_string());
                    }
                    let slice = &data[blob_start + prev..blob_start + end];
                    prev = end;
                    if let Ok(pat) = std::str::from_utf8(slice) {
                        if !pat.is_empty() {
                            let target = RuleTarget {
                                group_idx: g_idx as u16,
                                kind,
                                action,
                                outbound_id: if action == RuleAction::Proxy {
                                    outbound_id
                                } else {
                                    0
                                },
                                fallback,
                            };
                            if let Some(list) = pat_map.get_mut(pat) {
                                list.push(target);
                            } else {
                                unique_pats.push(pat);
                                pat_map.insert(pat, vec![target]);
                            }
                        }
                    }
                }
            }
        }

        let mut target_spans = Vec::with_capacity(unique_pats.len());
        let mut targets = Vec::with_capacity(unique_pats.len());
        for pat in &unique_pats {
            let start = targets.len() as u32;
            if let Some(list) = pat_map.get(pat) {
                targets.extend_from_slice(list);
                target_spans.push((start, list.len().min(u16::MAX as usize) as u16));
            } else {
                target_spans.push((start, 0));
            }
        }

        drop(pat_map);
        let ac = if unique_pats.is_empty() {
            None
        } else {
            let built = DoubleArrayAhoCorasick::<u32>::new(unique_pats.iter().copied())
                .map_err(|e| format!("daachorse build failed: {e}"))?;
            Some(built)
        };
        drop(unique_pats);

        Ok(Self {
            final_action,
            revision: rev,
            ip_table,
            ac,
            target_spans,
            targets,
        })
    }

    #[inline]
    pub fn match_ip_decision(&self, ip: IpAddr) -> RuleDecision {
        if let Some((_, &(_, dec))) = self.ip_table.matches(ip).min_by_key(|(_, (gidx, _))| *gidx) {
            return dec;
        }
        RuleDecision {
            action: self.final_action,
            outbound_id: 0,
            fallback: RuleFallbackPolicy::FallbackToPrimary,
            match_kind: "final",
        }
    }

    #[inline]
    pub fn match_ip(&self, ip: IpAddr) -> RuleAction {
        self.match_ip_decision(ip).action
    }

    /// Evaluates a normalized (lowercase, no trailing dot) domain against all groups in O(domain_len).
    #[inline]
    pub fn match_domain(&self, domain: &str) -> (RuleAction, &'static str) {
        let d = self.match_domain_decision(domain);
        (d.action, d.match_kind)
    }

    #[inline]
    pub fn match_domain_decision(&self, domain: &str) -> RuleDecision {
        let default_decision = RuleDecision {
            action: self.final_action,
            outbound_id: 0,
            fallback: RuleFallbackPolicy::FallbackToPrimary,
            match_kind: "final",
        };
        let Some(ac) = &self.ac else {
            return default_decision;
        };
        let norm = domain.trim_end_matches('.');
        if norm.is_empty() {
            return default_decision;
        }
        // Stack buffer for lowercase normalization (avoid heap alloc for normal hostnames <= 255 bytes)
        let mut buf = [0u8; 256];
        let owned_lower: String;
        let lower: &str = if norm.len() <= buf.len() {
            for (i, b) in norm.bytes().enumerate() {
                buf[i] = b.to_ascii_lowercase();
            }
            // SAFETY: input was valid UTF-8 and only ASCII uppercase bytes were lowercased.
            unsafe { std::str::from_utf8_unchecked(&buf[..norm.len()]) }
        } else {
            owned_lower = norm.to_ascii_lowercase();
            &owned_lower
        };

        let bytes = lower.as_bytes();
        let dlen = bytes.len();
        let mut best: Option<RuleTarget> = None;

        for m in ac.find_overlapping_iter(lower) {
            let pat_id = m.value() as usize;
            let Some(&(span_start, span_len)) = self.target_spans.get(pat_id) else {
                continue;
            };
            let start = m.start();
            let end = m.end();
            let is_exact = start == 0 && end == dlen;
            let is_suffix = end == dlen && (start == 0 || bytes[start - 1] == b'.');

            let slice =
                &self.targets[span_start as usize..(span_start as usize + span_len as usize)];
            for &t in slice {
                let valid = match t.kind {
                    MatchKind::Exact => is_exact,
                    MatchKind::Suffix => is_suffix,
                    MatchKind::Keyword => true,
                };
                if !valid {
                    continue;
                }
                match best {
                    None => best = Some(t),
                    Some(prev) => {
                        if (t.group_idx, t.kind) < (prev.group_idx, prev.kind) {
                            best = Some(t);
                        }
                    }
                }
            }
        }

        match best {
            Some(t) => {
                let kind_str = match t.kind {
                    MatchKind::Exact => "exact",
                    MatchKind::Suffix => "suffix",
                    MatchKind::Keyword => "keyword",
                };
                RuleDecision {
                    action: t.action,
                    outbound_id: t.outbound_id,
                    fallback: t.fallback,
                    match_kind: kind_str,
                }
            }
            None => default_decision,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_r03_test_idx(
        final_action: RuleAction,
        ip_groups: &[(RuleAction, u16, RuleFallbackPolicy, &[(Ipv4Addr, u8)], &[(Ipv6Addr, u8)])],
        domain_groups: &[(RuleAction, u16, RuleFallbackPolicy, &[&str], &[&str], &[&str])],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(final_action as u8);
        for label in ["Direct", "Proxy", "Reject"] {
            body.extend_from_slice(&(label.len() as u32).to_le_bytes());
            body.extend_from_slice(label.as_bytes());
        }
        body.extend_from_slice(&(ip_groups.len() as u32).to_le_bytes());
        for &(action, outbound_id, fallback, v4s, v6s) in ip_groups {
            body.push(action as u8);
            body.extend_from_slice(&outbound_id.to_le_bytes());
            body.push(fallback as u8);
            body.extend_from_slice(&(v4s.len() as u32).to_le_bytes());
            for &(ip, prefix) in v4s {
                body.extend_from_slice(&ip.octets()); // Big-Endian
                body.push(prefix);
            }
            body.extend_from_slice(&(v6s.len() as u32).to_le_bytes());
            for &(ip, prefix) in v6s {
                body.extend_from_slice(&ip.octets()); // Big-Endian
                body.push(prefix);
            }
        }
        body.extend_from_slice(&(domain_groups.len() as u32).to_le_bytes());
        for &(action, outbound_id, fallback, exact, suffix, keyword) in domain_groups {
            body.push(action as u8);
            body.extend_from_slice(&outbound_id.to_le_bytes());
            body.push(fallback as u8);
            for list in [exact, suffix, keyword] {
                body.extend_from_slice(&(list.len() as u32).to_le_bytes());
                let mut offsets = vec![0u32];
                let mut blob = Vec::new();
                for s in list {
                    blob.extend_from_slice(s.as_bytes());
                    offsets.push(blob.len() as u32);
                }
                for o in offsets {
                    body.extend_from_slice(&o.to_le_bytes());
                }
                body.extend_from_slice(&blob);
            }
        }
        let digest = Sha256::digest(&body);
        let mut out = Vec::with_capacity(40 + body.len());
        out.extend_from_slice(MAGIC_R03);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn r03_parses_ip_outbound_id_reverse_priority_and_unlimited_ids() {
        let raw = build_r03_test_idx(
            RuleAction::Direct,
            &[
                // High priority group: Telegram CIDR -> outbound_id 42 (StrictReject)
                (
                    RuleAction::Proxy,
                    42,
                    RuleFallbackPolicy::StrictReject,
                    &[(Ipv4Addr::new(91, 108, 4, 0), 22)],
                    &[],
                ),
                // Lower priority overlapping CIDR -> outbound_id 9
                (
                    RuleAction::Proxy,
                    9,
                    RuleFallbackPolicy::FallbackToPrimary,
                    &[(Ipv4Addr::new(91, 108, 4, 0), 22)],
                    &[],
                ),
            ],
            &[(
                RuleAction::Proxy,
                128,
                RuleFallbackPolicy::StrictReject,
                &[],
                &["openai.com"],
                &[],
            )],
        );
        let engine = RuleEngine::from_bytes(&raw, true).expect("valid R03 idx");
        let tg = engine.match_ip_decision(IpAddr::V4(Ipv4Addr::new(91, 108, 5, 1)));
        assert_eq!(tg.action, RuleAction::Proxy);
        assert_eq!(tg.outbound_id, 42);
        assert_eq!(tg.fallback, RuleFallbackPolicy::StrictReject);

        let ai = engine.match_domain_decision("api.openai.com");
        assert_eq!(ai.action, RuleAction::Proxy);
        assert_eq!(ai.outbound_id, 128);
        assert_eq!(ai.fallback, RuleFallbackPolicy::StrictReject);
    }
}
