use crate::anytls::pool::AnyTlsSessionPool;
use crate::anytls::AnyTlsConfig;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::Arc;
use std::time::Duration;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleFallbackPolicy {
    FallbackToPrimary = 0,
    StrictReject = 1,
}

impl RuleFallbackPolicy {
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::StrictReject,
            _ => Self::FallbackToPrimary,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OutboundResolveError {
    NoPrimaryConfigured,
    PinnedOutboundUnavailable(u16),
}

/// Circuit breaker for an individual outbound node candidate with exponential backoff:
/// 60s -> 180s -> 600s + half-open probe recovery.
#[derive(Debug)]
struct BreakerState {
    consecutive_failures: u32,
    backoff_tier: u32,
    open_until_ms: u64,
    active_probe_token: Option<u64>,
    next_probe_token: u64,
}

#[derive(Debug)]
pub struct CandidateCircuitBreaker {
    state: Mutex<BreakerState>,
    epoch_ms: u64,
}

impl CandidateCircuitBreaker {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BreakerState {
                consecutive_failures: 0,
                backoff_tier: 0,
                open_until_ms: 0,
                active_probe_token: None,
                next_probe_token: 0,
            }),
            epoch_ms: crate::anytls::monotonic_boot_ms(),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        crate::anytls::monotonic_boot_ms().saturating_sub(self.epoch_ms)
    }

    /// Pure read-only availability check (closed or cooldown elapsed). Safe for telemetry and pre-routing checks.
    #[inline]
    pub fn is_available(&self) -> bool {
        let Ok(st) = self.state.lock() else {
            return true;
        };
        st.open_until_ms == 0 || self.now_ms() >= st.open_until_ms
    }

    /// Dial-time availability check: returns `Some(None)` if closed, `Some(Some(token))` when granting a single
    /// 20s half-open probe lease (exceeding the 18s AnyTLS dial timeout), or `None` if currently tripped.
    #[inline]
    pub fn try_acquire_availability(&self) -> Option<Option<u64>> {
        let Ok(mut st) = self.state.lock() else {
            return Some(None);
        };
        if st.open_until_ms == 0 {
            return Some(None);
        }
        let now = self.now_ms();
        if now < st.open_until_ms {
            return None;
        }
        let token = st.next_probe_token.wrapping_add(1).max(1);
        st.next_probe_token = token;
        st.active_probe_token = Some(token);
        st.open_until_ms = now.saturating_add(20_000);
        Some(Some(token))
    }

    /// Releases an unused/cancelled half-open probe lease so another caller can probe immediately.
    #[inline]
    pub fn release_probe(&self, probe_token: Option<u64>) {
        let Some(tok) = probe_token else {
            return;
        };
        if let Ok(mut st) = self.state.lock() {
            if st.active_probe_token == Some(tok) {
                st.active_probe_token = None;
                st.open_until_ms = self.now_ms().max(1);
            }
        }
    }

    #[inline]
    pub fn record_success(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.consecutive_failures = 0;
            st.backoff_tier = 0;
            st.open_until_ms = 0;
            st.active_probe_token = None;
        }
    }

    /// Records a transport failure correlated with an optional half-open probe token.
    /// Opens circuit after 3 consecutive failures (or 1 failure on the matching active probe) with 60s -> 180s -> 600s backoff.
    pub fn record_failure_with_token(&self, probe_token: Option<u64>) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let was_probe = probe_token.is_some() && st.active_probe_token == probe_token;
        if was_probe {
            st.active_probe_token = None;
        } else if st.open_until_ms != 0 {
            // Circuit is open or half-open awaiting a correlated probe: ignore stale/non-probe failures.
            return;
        }
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.consecutive_failures >= 3 || was_probe {
            let tier = st.backoff_tier.min(2);
            st.backoff_tier = st.backoff_tier.saturating_add(1);
            let cooldown_secs: u64 = match tier {
                0 => 60,
                1 => 180,
                _ => 600,
            };
            st.open_until_ms = self.now_ms().saturating_add(cooldown_secs * 1000);
            st.consecutive_failures = 0;
            st.active_probe_token = None;
        }
    }

    pub fn record_failure(&self) {
        self.record_failure_with_token(None);
    }

    pub fn reset(&self) {
        self.record_success();
    }

    #[inline]
    pub fn is_tripped(&self) -> bool {
        !self.is_available()
    }
}

impl Default for CandidateCircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

pub enum OutboundBackend {
    Warp {
        is_awg: bool,
        endpoint: String,
        socks5_enabled: bool,
    },
    AnyTls {
        pool: Arc<AnyTlsSessionPool>,
    },
}

pub struct OutboundCandidate {
    pub id: String,
    pub label: String,
    pub backend: OutboundBackend,
    pub breaker: Arc<CandidateCircuitBreaker>,
}

impl OutboundCandidate {
    pub fn warp(
        id: String,
        label: String,
        is_awg: bool,
        endpoint: String,
        socks5_enabled: bool,
    ) -> Self {
        Self {
            id,
            label,
            backend: OutboundBackend::Warp {
                is_awg,
                endpoint,
                socks5_enabled,
            },
            breaker: Arc::new(CandidateCircuitBreaker::new()),
        }
    }

    pub fn anytls(id: String, label: String, config: AnyTlsConfig) -> Self {
        Self {
            id,
            label,
            backend: OutboundBackend::AnyTls {
                pool: Arc::new(AnyTlsSessionPool::new(config)),
            },
            breaker: Arc::new(CandidateCircuitBreaker::new()),
        }
    }

    /// SOCKS5 double-hop applies ONLY to WARP WG/AWG outbounds; AnyTLS always bypasses SOCKS5.
    #[inline]
    pub fn allows_socks5_double_hop(&self) -> bool {
        match &self.backend {
            OutboundBackend::Warp { socks5_enabled, .. } => *socks5_enabled,
            OutboundBackend::AnyTls { .. } => false,
        }
    }
}

/// An entry in `OutboundRegistry` representing either a single node or a node group
/// with an ordered candidate list and native in-group failover.
pub struct OutboundEntry {
    pub outbound_id: u16,
    pub label: String,
    pub is_group: bool,
    pub candidates: Vec<OutboundCandidate>,
}

impl OutboundEntry {
    pub fn single(outbound_id: u16, candidate: OutboundCandidate) -> Self {
        let label = candidate.label.clone();
        Self {
            outbound_id,
            label,
            is_group: false,
            candidates: vec![candidate],
        }
    }

    pub fn group(outbound_id: u16, label: String, candidates: Vec<OutboundCandidate>) -> Self {
        Self {
            outbound_id,
            label,
            is_group: true,
            candidates,
        }
    }

    /// Selects the highest-priority healthy candidate (read-only); if all are tripped, returns the first
    /// candidate as fallback.
    #[inline]
    pub fn active_candidate(&self) -> Option<&OutboundCandidate> {
        self.candidates
            .iter()
            .find(|c| c.breaker.is_available())
            .or_else(|| self.candidates.first())
    }

    /// Dial-time candidate selection that acquires at most one correlated half-open probe lease per tripped candidate.
    #[inline]
    pub fn acquire_candidate(&self) -> Option<(&OutboundCandidate, Option<u64>)> {
        for c in &self.candidates {
            if let Some(token) = c.breaker.try_acquire_availability() {
                return Some((c, token));
            }
        }
        None
    }

    #[inline]
    pub fn allows_socks5_double_hop(&self) -> bool {
        self.active_candidate()
            .map(|c| c.allows_socks5_double_hop())
            .unwrap_or(false)
    }
}

/// Legacy alias kept for minimal churn in callers during M1 -> M3 migration.
pub type OutboundSlot = OutboundCandidate;

/// Dynamic `OutboundRegistry` replacing the legacy 5-slot array:
/// - `outbound_id == 0`: Primary active tunnel outbound (Cloudflare WG/AWG or GLaDOS AnyTLS)
/// - `outbound_id == 1..=65535`: Unlimited per-rule pinned nodes or node groups
pub struct OutboundPool {
    entries: HashMap<u16, OutboundEntry>,
}

impl Default for OutboundPool {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundPool {
    pub fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(8),
        }
    }

    pub fn set_outbound(&mut self, outbound_id: u16, entry: Option<OutboundEntry>) {
        let displaced = match entry {
            Some(e) => self.entries.insert(outbound_id, e),
            None => self.entries.remove(&outbound_id),
        };
        if let Some(old_entry) = displaced {
            for cand in &old_entry.candidates {
                if let OutboundBackend::AnyTls { pool } = &cand.backend {
                    pool.invalidate_all(false);
                }
            }
        }
    }

    /// Convenience helper for single-node registration (unlimited `outbound_id: u16`).
    pub fn set_single(&mut self, outbound_id: u16, candidate: Option<OutboundCandidate>) {
        self.set_outbound(
            outbound_id,
            candidate.map(|c| OutboundEntry::single(outbound_id, c)),
        );
    }

    pub fn get_entry(&self, outbound_id: u16) -> Option<&OutboundEntry> {
        self.entries.get(&outbound_id)
    }

    pub fn iter_entries(&self) -> impl Iterator<Item = (&u16, &OutboundEntry)> {
        self.entries.iter()
    }

    pub fn anytls_pool_for(&self, outbound_id: u16) -> Option<Arc<AnyTlsSessionPool>> {
        let entry = self.entries.get(&outbound_id)?;
        let cand = entry.active_candidate()?;
        match &cand.backend {
            OutboundBackend::AnyTls { pool } => Some(Arc::clone(pool)),
            OutboundBackend::Warp { .. } => None,
        }
    }

    /// Returns the currently active healthy candidate for `outbound_id` (read-only).
    pub fn get(&self, outbound_id: u16) -> Option<&OutboundCandidate> {
        self.entries
            .get(&outbound_id)
            .and_then(|e| e.active_candidate())
    }

    /// Dial-time candidate acquisition for `outbound_id` (enforces single-prober correlated half-open lease).
    pub fn acquire(&self, outbound_id: u16) -> Option<(&OutboundCandidate, Option<u64>)> {
        self.entries
            .get(&outbound_id)
            .and_then(|e| e.acquire_candidate())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Resolves a rule's requested `outbound_id` (`0` = Follow Primary, `1..=65535` = Pinned Node/Group)
    /// applying `RuleFallbackPolicy` when a pinned outbound is unavailable/deleted.
    #[inline]
    pub fn resolve_outbound(
        &self,
        requested_id: u16,
        fallback: RuleFallbackPolicy,
    ) -> Result<u16, OutboundResolveError> {
        if requested_id == 0 {
            return if self.entries.get(&0).map(|e| !e.candidates.is_empty()).unwrap_or(false) {
                Ok(0)
            } else {
                Err(OutboundResolveError::NoPrimaryConfigured)
            };
        }
        if let Some(entry) = self.entries.get(&requested_id) {
            if !entry.candidates.is_empty() {
                // Reuse primary slot 0 when a single-node pinned slot targets the exact same AnyTLS node
                // so rule traffic shares the already-warm TLS/mux pool instead of spinning up a duplicate pool.
                if entry.candidates.len() == 1 {
                    if let (Some(primary_slot), Some(pinned_slot)) = (self.get(0), self.get(requested_id)) {
                        if primary_slot.id == pinned_slot.id
                            && primary_slot.breaker.is_available()
                            && matches!(primary_slot.backend, OutboundBackend::AnyTls { .. })
                            && matches!(pinned_slot.backend, OutboundBackend::AnyTls { .. })
                        {
                            return Ok(0);
                        }
                    }
                }
                return Ok(requested_id);
            }
        }
        match fallback {
            RuleFallbackPolicy::FallbackToPrimary => {
                if self.entries.get(&0).map(|e| !e.candidates.is_empty()).unwrap_or(false) {
                    Ok(0)
                } else {
                    Err(OutboundResolveError::NoPrimaryConfigured)
                }
            }
            RuleFallbackPolicy::StrictReject => {
                Err(OutboundResolveError::PinnedOutboundUnavailable(requested_id))
            }
        }
    }

    /// Legacy compatibility wrapper for M1 -> M3 transition.
    #[inline]
    pub fn resolve_slot(
        &self,
        requested_slot: u8,
        fallback: RuleFallbackPolicy,
    ) -> Result<u8, OutboundResolveError> {
        self.resolve_outbound(requested_slot as u16, fallback)
            .map(|id| id.min(u8::MAX as u16) as u8)
    }

    pub fn set_if_index(&self, if_index: u32) {
        for entry in self.entries.values() {
            for cand in &entry.candidates {
                if let OutboundBackend::AnyTls { pool } = &cand.backend {
                    pool.set_if_index(if_index);
                }
            }
        }
    }

    pub fn set_global_mode(&self, is_global: bool) {
        for entry in self.entries.values() {
            for cand in &entry.candidates {
                if let OutboundBackend::AnyTls { pool } = &cand.backend {
                    pool.set_global_mode(is_global);
                }
            }
        }
    }

    pub fn invalidate_all_anytls(&self, is_eaddrnotavail: bool) {
        for entry in self.entries.values() {
            for cand in &entry.candidates {
                cand.breaker.reset();
                if let OutboundBackend::AnyTls { pool } = &cand.backend {
                    pool.invalidate_all(is_eaddrnotavail);
                }
            }
        }
    }

    pub fn prewarm_primary_anytls(&self, count: usize) {
        if let Some(entry) = self.entries.get(&0) {
            if let Some(cand) = entry.active_candidate() {
                if let OutboundBackend::AnyTls { pool } = &cand.backend {
                    pool.prewarm(count);
                }
            }
        }
    }

    /// Attaches primary-tunnel telemetry ONLY to the primary outbound (`outbound_id == 0`).
    /// Non-primary rule-bound outbounds (`outbound_id > 0`) must never increment primary
    /// `proxy_rx_packets` / `last_rx_uptime_ms`, otherwise split-rule AnyTLS traffic masks
    /// a blackholed WARP primary tunnel and traps the watchdog in repeated stage-1 rebuilds.
    pub fn set_telemetry(&self, tel: crate::anytls::mux::MuxTelemetry) {
        if let Some(entry) = self.entries.get(&0) {
            for cand in &entry.candidates {
                if let OutboundBackend::AnyTls { pool } = &cand.backend {
                    pool.set_telemetry(tel.clone());
                }
            }
        }
    }

    pub fn trim_idle_anytls(&self, max_idle_age: Duration) {
        for entry in self.entries.values() {
            for cand in &entry.candidates {
                if let OutboundBackend::AnyTls { pool } = &cand.backend {
                    pool.prune_expired_with_age(max_idle_age);
                }
            }
        }
    }

    /// Hot-reloads non-primary outbounds (`outbound_id > 0`) while preserving:
    /// 1. Primary outbound (`outbound_id == 0`) completely untouched.
    /// 2. Existing `AnyTlsSessionPool` instances for unchanged `(outbound_id, id, config)` entries
    ///    so active TLS/mux connections on unaffected rule-bound outbounds are never interrupted.
    /// Removed or modified outbounds have their previous AnyTLS pools invalidated cleanly.
    pub fn reload_non_primary_anytls(
        &mut self,
        slots: Vec<(u16, String, String, AnyTlsConfig)>,
        if_index: u32,
        is_global: bool,
        _tel: Option<crate::anytls::mux::MuxTelemetry>,
    ) {
        let mut next_ids: std::collections::HashSet<u16> = std::collections::HashSet::with_capacity(slots.len());
        for (outbound_id, id, label, cfg) in slots {
            if outbound_id == 0 {
                continue;
            }
            next_ids.insert(outbound_id);
            let unchanged = self
                .entries
                .get(&outbound_id)
                .filter(|e| !e.is_group && e.candidates.len() == 1)
                .and_then(|e| e.candidates.first())
                .map(|c| {
                    c.id == id
                        && matches!(&c.backend, OutboundBackend::AnyTls { pool } if pool.config() == &cfg)
                })
                .unwrap_or(false);
            if unchanged {
                if let Some(entry) = self.entries.get(&outbound_id) {
                    for cand in &entry.candidates {
                        if let OutboundBackend::AnyTls { pool } = &cand.backend {
                            pool.set_if_index(if_index);
                            pool.set_global_mode(is_global);
                        }
                    }
                }
                continue;
            }
            if let Some(old_entry) = self.entries.remove(&outbound_id) {
                for cand in &old_entry.candidates {
                    if let OutboundBackend::AnyTls { pool } = &cand.backend {
                        pool.invalidate_all(false);
                    }
                }
            }
            let cand = OutboundCandidate::anytls(id, label, cfg);
            if let OutboundBackend::AnyTls { ref pool } = cand.backend {
                pool.set_if_index(if_index);
                pool.set_global_mode(is_global);
                // Non-primary rule-bound outbounds (outbound_id > 0) intentionally omit primary
                // MuxTelemetry so split-rule AnyTLS RX cannot reset the primary tunnel watchdog.
            }
            self.entries.insert(outbound_id, OutboundEntry::single(outbound_id, cand));
        }

        let stale_ids: Vec<u16> = self
            .entries
            .keys()
            .copied()
            .filter(|id| *id != 0 && !next_ids.contains(id))
            .collect();
        for stale_id in stale_ids {
            if let Some(old_entry) = self.entries.remove(&stale_id) {
                for cand in &old_entry.candidates {
                    if let OutboundBackend::AnyTls { pool } = &cand.backend {
                        pool.invalidate_all(false);
                    }
                }
            }
        }
    }

    /// Hot-switches primary outbound (`outbound_id == 0`) to a new AnyTLS node in-tunnel
    /// without disrupting non-primary (`outbound_id > 0`) rule-bound pools.
    pub fn switch_primary_anytls(
        &mut self,
        id: String,
        label: String,
        cfg: AnyTlsConfig,
        if_index: u32,
        is_global: bool,
        tel: Option<crate::anytls::mux::MuxTelemetry>,
    ) {
        if let Some(old_primary) = self.entries.remove(&0) {
            for cand in &old_primary.candidates {
                if let OutboundBackend::AnyTls { pool } = &cand.backend {
                    pool.invalidate_all(false);
                }
            }
        }
        let cand = OutboundCandidate::anytls(id, label, cfg);
        if let OutboundBackend::AnyTls { ref pool } = cand.backend {
            pool.set_if_index(if_index);
            pool.set_global_mode(is_global);
            if let Some(ref t) = tel {
                pool.set_telemetry(t.clone());
            }
        }
        self.entries.insert(0, OutboundEntry::single(0, cand));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dynamic_outbound_registry_unlimited_ids_and_group_failover() {
        let mut pool = OutboundPool::new();
        assert_eq!(
            pool.resolve_outbound(0, RuleFallbackPolicy::FallbackToPrimary),
            Err(OutboundResolveError::NoPrimaryConfigured)
        );

        pool.set_single(
            0,
            Some(OutboundCandidate::warp(
                "primary".into(),
                "AWG".into(),
                true,
                "162.159.192.1:2408".into(),
                true,
            )),
        );

        // Register 8 distinct outbounds (proves abolition of 5-slot cap)
        for id in 1u16..=8 {
            pool.set_single(
                id,
                Some(OutboundCandidate::anytls(
                    format!("node-{id}"),
                    format!("Node {id}"),
                    AnyTlsConfig {
                        server: format!("n{id}.example.com"),
                        port: 443,
                        password: "pw".into(),
                        sni: format!("n{id}.example.com"),
                        insecure: true,
                        ..AnyTlsConfig::default()
                    },
                )),
            );
        }
        assert_eq!(
            pool.resolve_outbound(8, RuleFallbackPolicy::StrictReject),
            Ok(8)
        );

        // Group with 2 candidates: trip first -> second automatically becomes active
        let c1 = OutboundCandidate::anytls(
            "tw-1".into(),
            "TW-01".into(),
            AnyTlsConfig::default(),
        );
        let c2 = OutboundCandidate::anytls(
            "tw-2".into(),
            "TW-02".into(),
            AnyTlsConfig::default(),
        );
        pool.set_outbound(100, Some(OutboundEntry::group(100, "TW Group".into(), vec![c1, c2])));
        assert_eq!(pool.get(100).unwrap().id, "tw-1");
        for _ in 0..3 {
            pool.get_entry(100).unwrap().candidates[0].breaker.record_failure();
        }
        assert_eq!(pool.get(100).unwrap().id, "tw-2");

        // Unconfigured outbound_id respects fallback policy
        assert_eq!(
            pool.resolve_outbound(999, RuleFallbackPolicy::FallbackToPrimary),
            Ok(0)
        );
        assert_eq!(
            pool.resolve_outbound(999, RuleFallbackPolicy::StrictReject),
            Err(OutboundResolveError::PinnedOutboundUnavailable(999))
        );
    }

    #[test]
    fn reload_non_primary_preserves_unchanged_anytls_pool_and_primary() {
        let mut pool = OutboundPool::new();
        pool.set_single(
            0,
            Some(OutboundCandidate::warp(
                "primary".into(),
                "AWG".into(),
                true,
                "162.159.192.1:2408".into(),
                false,
            )),
        );
        let cfg1 = AnyTlsConfig {
            server: "sg1.example.com".into(),
            port: 443,
            password: "pw1".into(),
            sni: "sg1.example.com".into(),
            ..Default::default()
        };
        let cfg2 = AnyTlsConfig {
            server: "jp1.example.com".into(),
            port: 443,
            password: "pw2".into(),
            sni: "jp1.example.com".into(),
            ..Default::default()
        };
        pool.reload_non_primary_anytls(
            vec![
                (1, "node-sg1".into(), "SG1".into(), cfg1.clone()),
                (2, "node-jp1".into(), "JP1".into(), cfg2.clone()),
            ],
            0,
            false,
            None,
        );
        let sg1_pool_before = pool.anytls_pool_for(1).expect("slot 1 pool");
        assert!(pool.anytls_pool_for(2).is_some());

        // Reload: keep slot 1 unchanged, drop slot 2, add slot 3.
        let cfg3 = AnyTlsConfig {
            server: "hk1.example.com".into(),
            port: 443,
            password: "pw3".into(),
            sni: "hk1.example.com".into(),
            ..Default::default()
        };
        pool.reload_non_primary_anytls(
            vec![
                (1, "node-sg1".into(), "SG1".into(), cfg1),
                (3, "node-hk1".into(), "HK1".into(), cfg3),
            ],
            5,
            false,
            None,
        );
        let sg1_pool_after = pool.anytls_pool_for(1).expect("slot 1 preserved");
        assert!(Arc::ptr_eq(&sg1_pool_before, &sg1_pool_after));
        assert!(pool.anytls_pool_for(2).is_none());
        assert!(pool.anytls_pool_for(3).is_some());
        // Primary slot 0 must remain WARP untouched
        assert!(pool.get(0).is_some());
        assert!(pool.anytls_pool_for(0).is_none());
    }

    #[test]
    fn switch_primary_anytls_replaces_slot_zero_only() {
        let mut pool = OutboundPool::new();
        let cfg1 = AnyTlsConfig {
            server: "sg1.example.com".into(),
            port: 443,
            password: "pw1".into(),
            sni: "sg1.example.com".into(),
            ..Default::default()
        };
        let cfg_rule = AnyTlsConfig {
            server: "us1.example.com".into(),
            port: 443,
            password: "pw-us".into(),
            sni: "us1.example.com".into(),
            ..Default::default()
        };
        pool.switch_primary_anytls("p1".into(), "SG1".into(), cfg1, 0, false, None);
        pool.reload_non_primary_anytls(
            vec![(1, "r1".into(), "US1".into(), cfg_rule)],
            0,
            false,
            None,
        );
        let p1_before = pool.anytls_pool_for(0).expect("primary 1");
        let r1_before = pool.anytls_pool_for(1).expect("rule 1");

        let cfg2 = AnyTlsConfig {
            server: "sg2.example.com".into(),
            port: 443,
            password: "pw2".into(),
            sni: "sg2.example.com".into(),
            ..Default::default()
        };
        pool.switch_primary_anytls("p2".into(), "SG2".into(), cfg2, 0, false, None);
        let p2_after = pool.anytls_pool_for(0).expect("primary 2");
        let r1_after = pool.anytls_pool_for(1).expect("rule 1 intact");
        assert!(!Arc::ptr_eq(&p1_before, &p2_after));
        assert!(Arc::ptr_eq(&r1_before, &r1_after));
        assert_eq!(pool.get(0).unwrap().id, "p2");
    }

    #[test]
    fn acquire_candidate_returns_none_when_all_tripped() {
        let mut pool = OutboundPool::new();
        let cfg = AnyTlsConfig {
            server: "sg1.example.com".into(),
            port: 443,
            password: "pw1".into(),
            sni: "sg1.example.com".into(),
            ..Default::default()
        };
        pool.switch_primary_anytls("p1".into(), "SG1".into(), cfg, 0, false, None);
        let (cand, tok) = pool.acquire(0).expect("healthy candidate");
        assert!(tok.is_none());
        let brk = Arc::clone(&cand.breaker);
        // Trip the circuit breaker (3 consecutive failures).
        brk.record_failure();
        brk.record_failure();
        brk.record_failure();
        assert!(!brk.is_available());
        // acquire() must fail closed (return None) while cooldown is active.
        assert!(pool.acquire(0).is_none());
        // Read-only get() still exposes the entry for slot backend inspection.
        assert_eq!(pool.get(0).unwrap().id, "p1");
    }
}
