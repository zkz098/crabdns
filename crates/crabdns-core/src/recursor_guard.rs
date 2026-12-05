use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use foldhash::fast::RandomState;
use hickory_proto::dnssec::TrustAnchors;
use hickory_resolver::net::runtime::{RuntimeProvider, TokioRuntimeProvider};
use hickory_resolver::recursor::{DnssecConfig, DnssecPolicy, Recursor};
use moka::sync::Cache;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{RecursiveConfig, build_recursor_options, build_root_hints};
use crate::error::{CoreError, Result};

pub(super) struct RecursorPair<P: RuntimeProvider = TokioRuntimeProvider> {
    pub(super) validating: Option<Recursor<P>>,
    non_validating: Recursor<P>,
}

impl<P: RuntimeProvider> RecursorPair<P> {
    pub(super) fn build_with_provider(
        config: &RecursiveConfig,
        use_v4: bool,
        use_v6: bool,
        trust_anchors: Option<Arc<TrustAnchors>>,
        oe_state_path: Option<&PathBuf>,
        provider: P,
    ) -> Result<Self> {
        let roots = build_root_hints(config, use_v4, use_v6)?;
        let options = build_recursor_options(config, use_v4, use_v6, oe_state_path)?;
        let validating = if config.dnssec_validate {
            let mut dnssec_cfg = DnssecConfig::default();
            dnssec_cfg.trust_anchor = trust_anchors;
            let rec = Recursor::new(
                &roots,
                DnssecPolicy::ValidateWithStaticKey(dnssec_cfg),
                None,
                options.clone(),
                provider.clone(),
            )
            .map_err(|e| {
                CoreError::Upstream(format!("failed to initialize validating recursor: {e}"))
            })?;
            Some(rec)
        } else {
            None
        };
        let non_validating_policy = if config.dnssec_validate {
            DnssecPolicy::ValidationDisabled
        } else {
            DnssecPolicy::SecurityUnaware
        };
        let non_validating = Recursor::new(&roots, non_validating_policy, None, options, provider)
            .map_err(|e| {
                CoreError::Upstream(format!("failed to initialize recursive resolver: {e}"))
            })?;
        Ok(Self {
            validating,
            non_validating,
        })
    }

    pub(super) fn select(&self, skip_validation: bool) -> &Recursor<P> {
        match (&self.validating, skip_validation) {
            (Some(v), false) => v,
            _ => &self.non_validating,
        }
    }
}

const DEFAULT_MAX_RECURSIVE_INFLIGHT: usize = 128;
const DEFAULT_PERMIT_WAIT_MS: u64 = 500;
const DEFAULT_V6_TIMEOUT_THRESHOLD: u32 = 3;
const DEFAULT_V6_SUPPRESS_SECS: u64 = 300;
const DEFAULT_ZONE_FAILURE_THRESHOLD: u8 = 3;
const DEFAULT_ZONE_OPEN_SECS: u64 = 30;
const ZONE_CACHE_CAPACITY: u64 = 2048;

#[derive(Debug, Clone, Copy)]
pub(crate) struct GuardConfig {
    pub(crate) max_inflight: usize,
    pub(crate) permit_wait: Duration,
    pub(crate) zone_failure_threshold: u8,
    pub(crate) zone_open_duration: Duration,
    pub(crate) v6_timeout_threshold: u32,
    pub(crate) v6_suppress_secs: u64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            max_inflight: DEFAULT_MAX_RECURSIVE_INFLIGHT,
            permit_wait: Duration::from_millis(DEFAULT_PERMIT_WAIT_MS),
            zone_failure_threshold: DEFAULT_ZONE_FAILURE_THRESHOLD,
            zone_open_duration: Duration::from_secs(DEFAULT_ZONE_OPEN_SECS),
            v6_timeout_threshold: DEFAULT_V6_TIMEOUT_THRESHOLD,
            v6_suppress_secs: DEFAULT_V6_SUPPRESS_SECS,
        }
    }
}

impl GuardConfig {
    pub(crate) fn from_recursive_config(config: &RecursiveConfig) -> Self {
        Self {
            max_inflight: config
                .max_inflight
                .unwrap_or(DEFAULT_MAX_RECURSIVE_INFLIGHT)
                .clamp(16, 4096),
            permit_wait: Duration::from_millis(
                config
                    .permit_wait_ms
                    .unwrap_or(DEFAULT_PERMIT_WAIT_MS)
                    .clamp(50, 10_000),
            ),
            zone_failure_threshold: config
                .zone_failure_threshold
                .unwrap_or(DEFAULT_ZONE_FAILURE_THRESHOLD)
                .clamp(1, 32),
            zone_open_duration: Duration::from_secs(
                config
                    .zone_open_secs
                    .unwrap_or(DEFAULT_ZONE_OPEN_SECS)
                    .clamp(5, 600),
            ),
            v6_timeout_threshold: config
                .v6_timeout_threshold
                .unwrap_or(DEFAULT_V6_TIMEOUT_THRESHOLD)
                .clamp(1, 32),
            v6_suppress_secs: config
                .v6_suppress_secs
                .unwrap_or(DEFAULT_V6_SUPPRESS_SECS)
                .clamp(10, 3600),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ZoneBreakerState {
    Closed { consecutive_failures: u8 },
    Open { open_until: Instant },
    HalfOpen { probe_inflight: bool },
}

pub(crate) struct RecursorPermit {
    _fg: OwnedSemaphorePermit,
    _bg: Option<OwnedSemaphorePermit>,
    active_counter: Arc<AtomicUsize>,
}

impl Drop for RecursorPermit {
    fn drop(&mut self) {
        self.active_counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Runtime reliability guard for [`super::BuiltinRecursor`]:
/// - Enforces an in-flight concurrency budget with foreground/background isolation.
/// - Trips short-lived half-open circuit breakers for consistently failing/timing-out zones.
/// - Temporarily falls back to IPv4-only in `Auto` mode on consecutive timeouts.
pub(crate) struct RecursorReliabilityGuard {
    config: GuardConfig,
    limiter: Arc<Semaphore>,
    bg_limiter: Arc<Semaphore>,
    fg_reserve: usize,
    active_inflight: Arc<AtomicUsize>,
    zone_breakers: Cache<String, ZoneBreakerState, RandomState>,
    auto_v6_fallback: bool,
    consecutive_timeouts: AtomicU32,
    v6_suppressed_until_secs: AtomicU64,
    v6_backoff_shift: AtomicU32,
    circuit_breaker_rejects: AtomicU64,
    concurrency_rejects: AtomicU64,
}

impl RecursorReliabilityGuard {
    #[cfg(test)]
    pub(crate) fn new(auto_v6_fallback: bool) -> Self {
        Self::with_config(auto_v6_fallback, GuardConfig::default())
    }

    pub(crate) fn with_config(auto_v6_fallback: bool, config: GuardConfig) -> Self {
        let bg_cap = (config.max_inflight / 4).max(4);
        let fg_reserve = (config.max_inflight / 4)
            .max(4)
            .min(config.max_inflight.saturating_sub(1));
        Self {
            config,
            limiter: Arc::new(Semaphore::new(config.max_inflight)),
            bg_limiter: Arc::new(Semaphore::new(bg_cap)),
            fg_reserve,
            active_inflight: Arc::new(AtomicUsize::new(0)),
            zone_breakers: Cache::builder()
                .max_capacity(ZONE_CACHE_CAPACITY)
                .time_to_live(Duration::from_secs(300))
                .build_with_hasher(RandomState::default()),
            auto_v6_fallback,
            consecutive_timeouts: AtomicU32::new(0),
            v6_suppressed_until_secs: AtomicU64::new(0),
            v6_backoff_shift: AtomicU32::new(0),
            circuit_breaker_rejects: AtomicU64::new(0),
            concurrency_rejects: AtomicU64::new(0),
        }
    }

    pub(crate) async fn acquire_permit(&self, is_background: bool) -> Option<RecursorPermit> {
        if is_background {
            if self.limiter.available_permits() <= self.fg_reserve {
                self.concurrency_rejects.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let Ok(bg) = Arc::clone(&self.bg_limiter).try_acquire_owned() else {
                self.concurrency_rejects.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            let Ok(fg) = Arc::clone(&self.limiter).try_acquire_owned() else {
                self.concurrency_rejects.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            self.active_inflight.fetch_add(1, Ordering::Relaxed);
            return Some(RecursorPermit {
                _fg: fg,
                _bg: Some(bg),
                active_counter: Arc::clone(&self.active_inflight),
            });
        }

        let Ok(Ok(fg)) = tokio::time::timeout(
            self.config.permit_wait,
            Arc::clone(&self.limiter).acquire_owned(),
        )
        .await
        else {
            self.concurrency_rejects.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        self.active_inflight.fetch_add(1, Ordering::Relaxed);
        Some(RecursorPermit {
            _fg: fg,
            _bg: None,
            active_counter: Arc::clone(&self.active_inflight),
        })
    }

    pub(crate) fn is_v6_suppressed(&self) -> bool {
        self.v6_suppress_remaining_secs() > 0
    }

    pub(crate) fn v6_suppress_remaining_secs(&self) -> u64 {
        if !self.auto_v6_fallback {
            return 0;
        }
        let until = self.v6_suppressed_until_secs.load(Ordering::Relaxed);
        until.saturating_sub(now_unix_secs())
    }

    /// Checks whether `fqdn`'s zone circuit breaker allows a request to proceed.
    ///
    /// Transitions expired `Open` circuits into `HalfOpen` for a single probe request.
    pub(crate) fn try_enter_zone(&self, fqdn: &str) -> bool {
        let key = zone_isolation_key(fqdn);
        let Some(state) = self.zone_breakers.get(&key) else {
            return true;
        };
        match state {
            ZoneBreakerState::Closed { .. } => true,
            ZoneBreakerState::Open { open_until } => {
                if Instant::now() < open_until {
                    self.circuit_breaker_rejects.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                self.zone_breakers.insert(
                    key,
                    ZoneBreakerState::HalfOpen {
                        probe_inflight: true,
                    },
                );
                true
            }
            ZoneBreakerState::HalfOpen { probe_inflight } => {
                if probe_inflight {
                    self.circuit_breaker_rejects.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                self.zone_breakers.insert(
                    key,
                    ZoneBreakerState::HalfOpen {
                        probe_inflight: true,
                    },
                );
                true
            }
        }
    }

    pub(crate) fn record_success(&self, fqdn: &str) {
        self.consecutive_timeouts.store(0, Ordering::Relaxed);
        if !self.is_v6_suppressed() {
            self.v6_backoff_shift.store(0, Ordering::Relaxed);
        }
        let key = zone_isolation_key(fqdn);
        self.zone_breakers.invalidate(&key);
    }

    pub(crate) fn record_failure(&self, fqdn: &str, is_timeout: bool) {
        let key = zone_isolation_key(fqdn);
        let now = Instant::now();
        let next_state = match self.zone_breakers.get(&key) {
            Some(ZoneBreakerState::HalfOpen { .. }) => ZoneBreakerState::Open {
                open_until: now + self.config.zone_open_duration,
            },
            Some(ZoneBreakerState::Open { open_until }) if now < open_until => {
                ZoneBreakerState::Open { open_until }
            }
            Some(ZoneBreakerState::Closed {
                consecutive_failures,
            }) => {
                let next = consecutive_failures.saturating_add(1);
                if next >= self.config.zone_failure_threshold {
                    ZoneBreakerState::Open {
                        open_until: now + self.config.zone_open_duration,
                    }
                } else {
                    ZoneBreakerState::Closed {
                        consecutive_failures: next,
                    }
                }
            }
            _ => {
                if self.config.zone_failure_threshold <= 1 {
                    ZoneBreakerState::Open {
                        open_until: now + self.config.zone_open_duration,
                    }
                } else {
                    ZoneBreakerState::Closed {
                        consecutive_failures: 1,
                    }
                }
            }
        };
        self.zone_breakers.insert(key, next_state);

        if is_timeout && self.auto_v6_fallback && !self.is_v6_suppressed() {
            let global_timeouts = self.consecutive_timeouts.fetch_add(1, Ordering::Relaxed) + 1;
            if global_timeouts >= self.config.v6_timeout_threshold {
                let shift = self
                    .v6_backoff_shift
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |s| {
                        Some((s + 1).min(4))
                    })
                    .unwrap_or(0)
                    .min(4);
                let suppress_secs = self
                    .config
                    .v6_suppress_secs
                    .saturating_mul(1_u64 << shift)
                    .min(3_600);
                let until = now_unix_secs().saturating_add(suppress_secs);
                self.v6_suppressed_until_secs
                    .store(until, Ordering::Relaxed);
                self.consecutive_timeouts.store(0, Ordering::Relaxed);
                tracing::warn!(
                    suppress_secs,
                    backoff_shift = shift,
                    "recursive resolver hit consecutive timeouts; temporarily falling back to IPv4-only"
                );
            }
        }
    }

    pub(crate) fn active_inflight(&self) -> usize {
        self.active_inflight.load(Ordering::Relaxed)
    }

    pub(crate) fn open_zones_count(&self) -> usize {
        let now = Instant::now();
        self.zone_breakers
            .iter()
            .filter(|(_, state)| match state {
                ZoneBreakerState::Open { open_until } => now < *open_until,
                ZoneBreakerState::HalfOpen { .. } => true,
                ZoneBreakerState::Closed { .. } => false,
            })
            .count()
    }

    pub(crate) fn open_zone_names(&self) -> Vec<String> {
        let now = Instant::now();
        let mut zones: Vec<String> = self
            .zone_breakers
            .iter()
            .filter_map(|(zone, state)| match state {
                ZoneBreakerState::Open { open_until } if now < open_until => Some((*zone).clone()),
                ZoneBreakerState::HalfOpen { .. } => Some((*zone).clone()),
                _ => None,
            })
            .collect();
        zones.sort();
        zones
    }

    pub(crate) fn circuit_breaker_rejects(&self) -> u64 {
        self.circuit_breaker_rejects.load(Ordering::Relaxed)
    }

    pub(crate) fn concurrency_rejects(&self) -> u64 {
        self.concurrency_rejects.load(Ordering::Relaxed)
    }
}

/// Returns `true` if `sld.tld` is a multi-label public suffix where zone isolation
/// should group at `label.sld.tld.` rather than `sld.tld.`.
fn is_multi_label_public_suffix(sld: &str, tld: &str) -> bool {
    if matches!(
        (sld, tld),
        ("github" | "gitlab", "io")
            | ("pages" | "workers" | "r2", "dev")
            | (
                "herokuapp" | "appspot" | "blogspot" | "wordpress" | "amazonaws",
                "com"
            )
            | ("cloudfront" | "azurewebsites" | "fastly", "net")
            | ("netlify" | "vercel" | "fly", "app" | "dev")
    ) {
        return true;
    }

    // Standard ccTLD second-level domains (e.g. co.uk, com.cn, com.au, co.jp).
    if tld.len() == 2
        && matches!(
            sld,
            "co" | "com"
                | "net"
                | "org"
                | "edu"
                | "gov"
                | "mil"
                | "ac"
                | "ne"
                | "or"
                | "go"
                | "gr"
                | "ed"
                | "lg"
                | "ad"
                | "id"
                | "biz"
                | "info"
                | "name"
                | "pro"
                | "gen"
                | "nom"
                | "ind"
                | "firm"
                | "web"
        )
    {
        return true;
    }

    // Chinese provincial ccTLD SLDs (e.g. bj.cn, sh.cn, gd.cn).
    if tld == "cn"
        && matches!(
            sld,
            "bj" | "sh"
                | "tj"
                | "cq"
                | "he"
                | "sx"
                | "nm"
                | "ln"
                | "jl"
                | "hl"
                | "js"
                | "zj"
                | "ah"
                | "fj"
                | "jx"
                | "sd"
                | "ha"
                | "hb"
                | "hn"
                | "gd"
                | "gx"
                | "hi"
                | "sc"
                | "gz"
                | "yn"
                | "xz"
                | "sn"
                | "gs"
                | "qh"
                | "nx"
                | "xj"
                | "tw"
                | "hk"
                | "mo"
        )
    {
        return true;
    }

    false
}

pub(crate) fn zone_isolation_key(fqdn: &str) -> String {
    let trimmed = fqdn.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() >= 3
        && is_multi_label_public_suffix(labels[labels.len() - 2], labels[labels.len() - 1])
    {
        format!(
            "{}.{}.{}.",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        )
    } else if labels.len() >= 2 {
        format!("{}.{}.", labels[labels.len() - 2], labels[labels.len() - 1])
    } else if labels.len() == 1 {
        format!("{}.", labels[0])
    } else {
        ".".to_string()
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zone_breaker_trips_half_open_and_resets() {
        let cfg = GuardConfig {
            zone_open_duration: Duration::from_millis(20),
            ..GuardConfig::default()
        };
        let guard = RecursorReliabilityGuard::with_config(true, cfg);
        assert!(guard.try_enter_zone("a.slow.example."));
        guard.record_failure("a.slow.example.", true);
        guard.record_failure("b.slow.example.", true);
        assert!(guard.try_enter_zone("c.slow.example."));
        guard.record_failure("c.slow.example.", true);
        assert!(!guard.try_enter_zone("d.slow.example."));
        assert!(guard.is_v6_suppressed());
        assert_eq!(guard.circuit_breaker_rejects(), 1);

        // Wait for open duration to expire -> transitions to HalfOpen, allowing exactly one probe.
        std::thread::sleep(Duration::from_millis(30));
        assert!(guard.try_enter_zone("d.slow.example."));
        assert!(!guard.try_enter_zone("e.slow.example."));

        // Probe failure immediately re-opens without needing 3 failures.
        guard.record_failure("d.slow.example.", false);
        assert!(!guard.try_enter_zone("e.slow.example."));

        // Success resets the breaker.
        guard.record_success("d.slow.example.");
        assert!(guard.try_enter_zone("d.slow.example."));
    }

    #[test]
    fn test_zone_breaker_non_timeout_failure_trips() {
        let guard = RecursorReliabilityGuard::new(true);
        guard.record_failure("a.lame.example.", false);
        guard.record_failure("b.lame.example.", false);
        guard.record_failure("c.lame.example.", false);
        assert!(!guard.try_enter_zone("d.lame.example."));
        // Non-timeout failures must not suppress IPv6.
        assert!(!guard.is_v6_suppressed());
    }

    #[test]
    fn test_zone_isolation_key_extraction_with_public_suffix() {
        assert_eq!(
            zone_isolation_key("sub.domain.example.com."),
            "example.com."
        );
        assert_eq!(zone_isolation_key("a.tenant1.co.uk."), "tenant1.co.uk.");
        assert_eq!(zone_isolation_key("b.tenant2.com.cn."), "tenant2.com.cn.");
        assert_eq!(zone_isolation_key("my.app.github.io."), "app.github.io.");
        assert_eq!(zone_isolation_key("www.test.gd.cn."), "test.gd.cn.");
        assert_eq!(zone_isolation_key("com."), "com.");
        assert_eq!(zone_isolation_key("."), ".");
    }

    #[tokio::test]
    async fn test_background_budget_isolation() {
        let cfg = GuardConfig {
            max_inflight: 16,
            permit_wait: Duration::from_millis(20),
            ..GuardConfig::default()
        };
        let guard = RecursorReliabilityGuard::with_config(false, cfg);
        let mut fg_permits = Vec::new();
        // Acquire 13 foreground permits, leaving only 3 <= fg_reserve (4).
        for _ in 0..13 {
            fg_permits.push(guard.acquire_permit(false).await.unwrap());
        }
        // Background permit must be rejected immediately to protect foreground reserve.
        assert!(guard.acquire_permit(true).await.is_none());
        // Foreground can still acquire the remaining 3 reserved permits.
        for _ in 0..3 {
            assert!(guard.acquire_permit(false).await.is_some());
        }
    }

    #[test]
    fn test_v6_suppression_exponential_backoff() {
        let cfg = GuardConfig {
            v6_timeout_threshold: 2,
            v6_suppress_secs: 60,
            ..GuardConfig::default()
        };
        let guard = RecursorReliabilityGuard::with_config(true, cfg);

        // First suppression -> 60s (shift 0).
        guard.record_failure("a.example.", true);
        guard.record_failure("b.example.", true);
        assert!(guard.is_v6_suppressed());
        let rem1 = guard.v6_suppress_remaining_secs();
        assert!(rem1 > 0 && rem1 <= 60);
        assert_eq!(guard.v6_backoff_shift.load(Ordering::Relaxed), 1);

        // Success while suppressed must NOT reset backoff shift.
        guard.record_success("ok.example.");
        assert_eq!(guard.v6_backoff_shift.load(Ordering::Relaxed), 1);

        // Simulate suppression window expiration -> second suppression doubles to 120s (shift 1).
        guard.v6_suppressed_until_secs.store(0, Ordering::Relaxed);
        guard.record_failure("c.example.", true);
        guard.record_failure("d.example.", true);
        let rem2 = guard.v6_suppress_remaining_secs();
        assert!(rem2 > 60 && rem2 <= 120);
        assert_eq!(guard.v6_backoff_shift.load(Ordering::Relaxed), 2);

        // Success when NOT suppressed resets backoff shift to 0.
        guard.v6_suppressed_until_secs.store(0, Ordering::Relaxed);
        guard.record_success("ok.example.");
        assert_eq!(guard.v6_backoff_shift.load(Ordering::Relaxed), 0);
    }
}
