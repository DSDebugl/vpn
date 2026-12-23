pub mod mux;
pub mod pool;
pub mod proto;
pub mod uot;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyTlsConfig {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub udp: bool,
    pub idle_session_check_interval_secs: u16,
    pub idle_session_timeout_secs: u16,
    pub min_idle_session: u16,
    /// Pre-resolved server IPs supplied by Swift to eliminate system `lookup_host` loops.
    #[serde(default)]
    pub resolved_ips: Vec<String>,
}

impl Default for AnyTlsConfig {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 443,
            password: String::new(),
            sni: String::new(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            insecure: false,
            udp: true,
            idle_session_check_interval_secs: 30,
            idle_session_timeout_secs: 45,
            min_idle_session: 0,
            resolved_ips: Vec::new(),
        }
    }
}

/// Sleep-aware monotonic clock in milliseconds.
/// Uses `CLOCK_MONOTONIC` on Apple platforms (tracks `mach_continuous_time` across iOS sleep)
/// and `CLOCK_BOOTTIME` on Linux so idle timeouts and circuit breakers advance during suspend.
#[inline]
pub(crate) fn monotonic_boot_ms() -> u64 {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a valid aligned `libc::timespec` pointer.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
            let secs = (ts.tv_sec.max(0) as u64).saturating_mul(1000);
            let nsecs = (ts.tv_nsec.max(0) as u64) / 1_000_000;
            return secs.saturating_add(nsecs);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a valid aligned `libc::timespec` pointer.
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } == 0 {
            let secs = (ts.tv_sec.max(0) as u64).saturating_mul(1000);
            let nsecs = (ts.tv_nsec.max(0) as u64) / 1_000_000;
            return secs.saturating_add(nsecs);
        }
    }
    use std::sync::OnceLock;
    use std::time::Instant;
    static FALLBACK_EPOCH: OnceLock<Instant> = OnceLock::new();
    FALLBACK_EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}
