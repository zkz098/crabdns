use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use foldhash::fast::RandomState;
use hickory_proto::dnssec::TrustAnchors;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::recursor::{DnssecConfig, DnssecPolicy, Recursor};
use moka::sync::Cache;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{RecursiveConfig, build_recursor_options, build_root_hints};
use crate::error::{CoreError, Result};

pub(super) struct RecursorPair {
    pub(super) validating: Option<Recursor<TokioRuntimeProvider>>,
    non_validating: Recursor<TokioRuntimeProvider>,
}

impl RecursorPair {
    pub(super) fn build(
        config: &RecursiveConfig,
        use_v4: bool,
        use_v6: bool,
        trust_anchors: Option<Arc<TrustAnchors>>,
        oe_state_path: Option<&PathBuf>,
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
                TokioRuntimeProvider::default(),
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
        let non_validating = Recursor::new(
            &roots,
            non_validating_policy,
            None,
            options,
            TokioRuntimeProvider::default(),
        )
        .map_err(|e| {
            CoreError::Upstream(format!("failed to initialize recursive resolver: {e}"))
        })?;
        Ok(Self {
            validating,
            non_validating,
        })
    }

    pub(super) fn select(&self, skip_validation: bool) -> &Recursor<TokioRuntimeProvider> {
        match (&self.validating, skip_validation) {
            (Some(v), false) => v,
            _ => &self.non_validating,
        }
    }
}

const MAX_RECURSIVE_INFLIGHT: usize = 128;
const PERMIT_WAIT_TIMEOUT: Duration = Duration::from_millis(500);
const V6_TIMEOUT_THRESHOLD: u32 = 3;
const V6_SUPPRESS_SECS: u64 = 300;
const ZONE_TIMEOUT_THRESHOLD: u8 = 3;
const ZONE_OPEN_DURATION: Duration = Duration::from_secs(30);
const ZONE_CACHE_CAPACITY: u64 = 2048;

#[derive(Debug, Clone, Copy)]
struct ZoneBreakerEntry {
    consecutive_timeouts: u8,
    open_until: Option<Instant>,
}

/// Runtime reliability guard for [`super::BuiltinRecursor`]:
/// - Enforces an in-flight concurrency budget.
/// - Trips short-lived circuit breakers for consistently timing-out zones.
/// - Temporarily falls back to IPv4-only in `Auto` mode on consecutive timeouts.
pub(crate) struct RecursorReliabilityGuard {
    limiter: std::sync::Arc<Semaphore>,
    zone_breakers: Cache<String, ZoneBreakerEntry, RandomState>,
    auto_v6_fallback: bool,
    consecutive_timeouts: AtomicU32,
    v6_suppressed_until_secs: AtomicU64,
}

impl RecursorReliabilityGuard {
    pub(crate) fn new(auto_v6_fallback: bool) -> Self {
        Self {
            limiter: std::sync::Arc::new(Semaphore::new(MAX_RECURSIVE_INFLIGHT)),
            zone_breakers: Cache::builder()
                .max_capacity(ZONE_CACHE_CAPACITY)
                .time_to_live(Duration::from_secs(300))
                .build_with_hasher(RandomState::default()),
            auto_v6_fallback,
            consecutive_timeouts: AtomicU32::new(0),
            v6_suppressed_until_secs: AtomicU64::new(0),
        }
    }

    pub(crate) async fn acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        tokio::time::timeout(
            PERMIT_WAIT_TIMEOUT,
            std::sync::Arc::clone(&self.limiter).acquire_owned(),
        )
        .await
        .ok()
        .and_then(std::result::Result::ok)
    }

    pub(crate) fn is_v6_suppressed(&self) -> bool {
        if !self.auto_v6_fallback {
            return false;
        }
        let until = self.v6_suppressed_until_secs.load(Ordering::Relaxed);
        until > now_unix_secs()
    }

    pub(crate) fn is_zone_open(&self, fqdn: &str) -> bool {
        let key = zone_isolation_key(fqdn);
        if let Some(entry) = self.zone_breakers.get(&key)
            && let Some(until) = entry.open_until
        {
            if Instant::now() < until {
                return true;
            }
            self.zone_breakers.invalidate(&key);
        }
        false
    }

    pub(crate) fn record_success(&self, fqdn: &str) {
        self.consecutive_timeouts.store(0, Ordering::Relaxed);
        let key = zone_isolation_key(fqdn);
        self.zone_breakers.invalidate(&key);
    }

    pub(crate) fn record_timeout(&self, fqdn: &str) {
        let key = zone_isolation_key(fqdn);
        let prev = self
            .zone_breakers
            .get(&key)
            .map_or(0, |e| e.consecutive_timeouts);
        let next = prev.saturating_add(1);
        let open_until =
            (next >= ZONE_TIMEOUT_THRESHOLD).then(|| Instant::now() + ZONE_OPEN_DURATION);
        self.zone_breakers.insert(
            key,
            ZoneBreakerEntry {
                consecutive_timeouts: next,
                open_until,
            },
        );

        if self.auto_v6_fallback && !self.is_v6_suppressed() {
            let global_timeouts = self.consecutive_timeouts.fetch_add(1, Ordering::Relaxed) + 1;
            if global_timeouts >= V6_TIMEOUT_THRESHOLD {
                let until = now_unix_secs().saturating_add(V6_SUPPRESS_SECS);
                self.v6_suppressed_until_secs
                    .store(until, Ordering::Relaxed);
                self.consecutive_timeouts.store(0, Ordering::Relaxed);
                tracing::warn!(
                    suppress_secs = V6_SUPPRESS_SECS,
                    "recursive resolver hit consecutive timeouts; temporarily falling back to IPv4-only"
                );
            }
        }
    }
}

pub(crate) fn zone_isolation_key(fqdn: &str) -> String {
    let trimmed = fqdn.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() >= 2 {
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
    fn test_zone_breaker_trips_and_resets() {
        let guard = RecursorReliabilityGuard::new(true);
        assert!(!guard.is_zone_open("a.slow.example."));
        guard.record_timeout("a.slow.example.");
        guard.record_timeout("b.slow.example.");
        assert!(!guard.is_zone_open("c.slow.example."));
        guard.record_timeout("c.slow.example.");
        assert!(guard.is_zone_open("d.slow.example."));
        assert!(guard.is_v6_suppressed());

        guard.record_success("d.slow.example.");
        assert!(!guard.is_zone_open("d.slow.example."));
    }

    #[test]
    fn test_zone_isolation_key_extraction() {
        assert_eq!(
            zone_isolation_key("sub.domain.example.com."),
            "example.com."
        );
        assert_eq!(zone_isolation_key("com."), "com.");
        assert_eq!(zone_isolation_key("."), ".");
    }
}
