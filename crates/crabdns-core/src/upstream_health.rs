#[cfg(feature = "loom")]
use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
#[cfg(not(feature = "loom"))]
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) const UNHEALTHY_FAILURE_THRESHOLD: u32 = 3;
pub(crate) const UNHEALTHY_BASE_COOLDOWN_MS: u64 = 5_000;
pub(crate) const UNHEALTHY_MAX_COOLDOWN_MS: u64 = 120_000;
const MAX_BACKOFF_EXPONENT: u32 = 6;
/// After this idle window without a successful request, old EWMA weight is halved on the next sample.
pub(crate) const EWMA_IDLE_DECAY_MS: u64 = 60_000;
/// After this idle window without a successful request, old EWMA is treated as expired and reset.
pub(crate) const EWMA_IDLE_RESET_MS: u64 = 300_000;
/// Single-sample upward spike multiplier for outlier winsorization.
pub(crate) const EWMA_OUTLIER_FACTOR: u64 = 4;
/// Minimum cap (200 ms) for upward spike winsorization so fast endpoints still track moderate slowdowns.
pub(crate) const EWMA_OUTLIER_FLOOR_US: u64 = 200_000;

fn clamp_sample_us(elapsed_us: u64, timeout_us: u64) -> u64 {
    let max_us = timeout_us.max(1);
    elapsed_us.clamp(1, max_us)
}

fn compute_next_ewma_us(prev: u64, sample_us: u64, idle_ms: u64) -> u64 {
    if prev == 0 || idle_ms >= EWMA_IDLE_RESET_MS {
        return sample_us;
    }
    if idle_ms >= EWMA_IDLE_DECAY_MS {
        return prev.saturating_add(sample_us) / 2;
    }
    let outlier_cap = prev
        .saturating_mul(EWMA_OUTLIER_FACTOR)
        .max(EWMA_OUTLIER_FLOOR_US);
    let effective = sample_us.min(outlier_cap);
    prev.saturating_mul(7).saturating_add(effective) / 8
}

pub(crate) fn compute_backoff_cooldown_ms(exponent: u32, entropy: u64) -> u64 {
    let shift = exponent.min(MAX_BACKOFF_EXPONENT);
    let base = UNHEALTHY_BASE_COOLDOWN_MS
        .saturating_mul(1_u64 << shift)
        .min(UNHEALTHY_MAX_COOLDOWN_MS);
    let jitter_span = base / 5;
    if jitter_span == 0 {
        return base;
    }
    // SplitMix64 finalizer for fast, safe ±20% jitter.
    let mut x = entropy.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    let window = jitter_span.saturating_mul(2).saturating_add(1);
    let offset = x % window;
    base.saturating_sub(jitter_span)
        .saturating_add(offset)
        .clamp(1_000, UNHEALTHY_MAX_COOLDOWN_MS)
}

/// Returns true if the DNS wire header carries an upstream server error RCODE
/// (`FORMERR=1`, `SERVFAIL=2`, `NOTIMP=4`, `REFUSED=5`).
pub(crate) fn is_upstream_error_rcode(resp: &[u8]) -> bool {
    resp.len() >= 12 && matches!(resp[3] & 0x0F, 1 | 2 | 4 | 5)
}

pub(crate) fn wire_rcode(resp: &[u8]) -> u8 {
    if resp.len() >= 4 { resp[3] & 0x0F } else { 0 }
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct UpstreamStatus {
    pub endpoint: String,
    pub healthy: bool,
    pub consecutive_failures: u32,
    #[ts(type = "number")]
    pub ewma_latency_ms: u64,
    #[ts(type = "number")]
    pub total_requests: u64,
    #[ts(type = "number")]
    pub total_failures: u64,
}

#[derive(Debug, Default)]
pub(crate) struct EndpointHealth {
    pub(crate) consecutive_failures: AtomicU32,
    pub(crate) unhealthy_until_ms: AtomicU64,
    pub(crate) backoff_exponent: AtomicU32,
    pub(crate) probe_inflight: AtomicBool,
    pub(crate) ewma_latency_us: AtomicU64,
    pub(crate) last_success_ms: AtomicU64,
    pub(crate) total_requests: AtomicU64,
    pub(crate) total_failures: AtomicU64,
}

pub(crate) struct ProbeGuard<'a> {
    pub(crate) health: &'a EndpointHealth,
    pub(crate) defused: bool,
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if !self.defused {
            self.health.probe_inflight.store(false, Ordering::Release);
        }
    }
}

impl EndpointHealth {
    pub(crate) fn is_healthy(&self, now_ms: u64) -> bool {
        let until = self.unhealthy_until_ms.load(Ordering::Relaxed);
        until == 0 || now_ms >= until
    }

    pub(crate) fn try_select(&self, now_ms: u64) -> (bool, Option<ProbeGuard<'_>>) {
        let until = self.unhealthy_until_ms.load(Ordering::Relaxed);
        if until == 0 {
            return (true, None);
        }
        if now_ms < until {
            return (false, None);
        }
        if self
            .probe_inflight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return (
                true,
                Some(ProbeGuard {
                    health: self,
                    defused: false,
                }),
            );
        }
        (false, None)
    }

    fn advance_last_success_ms(&self, now_ms: u64) -> u64 {
        #[cfg(feature = "loom")]
        let res = self
            .last_success_ms
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if now_ms > cur { Some(now_ms) } else { None }
            });
        #[cfg(not(feature = "loom"))]
        let res = self
            .last_success_ms
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if now_ms > cur { Some(now_ms) } else { None }
            });
        match res {
            Ok(prev) | Err(prev) => prev,
        }
    }

    pub(crate) fn effective_ewma_us(&self, now_ms: u64) -> u64 {
        let ewma = self.ewma_latency_us.load(Ordering::Relaxed);
        if ewma == 0 {
            return 0;
        }
        let last = self.last_success_ms.load(Ordering::Relaxed);
        if last == 0 {
            return ewma;
        }
        let idle_ms = now_ms.saturating_sub(last);
        if idle_ms >= EWMA_IDLE_RESET_MS {
            0
        } else if idle_ms >= EWMA_IDLE_DECAY_MS {
            ewma / 2
        } else {
            ewma
        }
    }

    pub(crate) fn record_success(&self, elapsed_us: u64, timeout_us: u64, now_ms: u64) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.unhealthy_until_ms.store(0, Ordering::Relaxed);
        self.backoff_exponent.store(0, Ordering::Relaxed);
        self.probe_inflight.store(false, Ordering::Release);

        let prev_ts = self.advance_last_success_ms(now_ms);
        let idle_ms = if prev_ts == 0 {
            0
        } else {
            now_ms.saturating_sub(prev_ts)
        };
        let is_stalled_sample = timeout_us > 0 && elapsed_us > timeout_us;
        let sample_us = clamp_sample_us(elapsed_us, timeout_us);

        let update = |prev: u64| {
            if is_stalled_sample && prev > 0 {
                return None;
            }
            Some(compute_next_ewma_us(prev, sample_us, idle_ms))
        };

        #[cfg(feature = "loom")]
        let _ = self
            .ewma_latency_us
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, update);
        #[cfg(not(feature = "loom"))]
        let _ = self
            .ewma_latency_us
            .try_update(Ordering::AcqRel, Ordering::Acquire, update);
    }

    pub(crate) fn record_probe_success(&self, elapsed_us: u64, timeout_us: u64, now_ms: u64) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.unhealthy_until_ms.store(0, Ordering::Relaxed);
        self.backoff_exponent.store(0, Ordering::Relaxed);
        self.probe_inflight.store(false, Ordering::Release);

        let sample_us = clamp_sample_us(elapsed_us, timeout_us);
        self.ewma_latency_us.swap(sample_us, Ordering::AcqRel);
        let _ = self.advance_last_success_ms(now_ms);
    }

    pub(crate) fn record_failure(&self, now_ms: u64) {
        let reqs = self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.total_failures.fetch_add(1, Ordering::Relaxed);
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        let was_open = self.unhealthy_until_ms.load(Ordering::Relaxed) != 0;
        if was_open || fails >= UNHEALTHY_FAILURE_THRESHOLD {
            #[cfg(feature = "loom")]
            let exp = self
                .backoff_exponent
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                    Some(cur.saturating_add(1).min(MAX_BACKOFF_EXPONENT))
                })
                .unwrap_or(0);
            #[cfg(not(feature = "loom"))]
            let exp = self
                .backoff_exponent
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                    Some(cur.saturating_add(1).min(MAX_BACKOFF_EXPONENT))
                })
                .unwrap_or(0);
            let cooldown = compute_backoff_cooldown_ms(exp, now_ms ^ reqs);
            self.unhealthy_until_ms
                .store(now_ms.saturating_add(cooldown), Ordering::Relaxed);
        }
        self.probe_inflight.store(false, Ordering::Release);
    }

    pub(crate) fn record_error_response(&self, now_ms: u64) {
        self.record_failure(now_ms);
    }

    pub(crate) fn snapshot(&self, label: String, now_ms: u64) -> UpstreamStatus {
        UpstreamStatus {
            endpoint: label,
            healthy: self.is_healthy(now_ms),
            consecutive_failures: self.consecutive_failures.load(Ordering::Relaxed),
            ewma_latency_ms: self.ewma_latency_us.load(Ordering::Relaxed) / 1000,
            total_requests: self.total_requests.load(Ordering::Relaxed),
            total_failures: self.total_failures.load(Ordering::Relaxed),
        }
    }
}

#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::*;

    #[test]
    fn loom_half_open_single_probe_exclusivity() {
        loom::model(|| {
            let health = Arc::new(EndpointHealth::default());
            health.unhealthy_until_ms.store(100, Ordering::Release);

            let winners = Arc::new(AtomicU32::new(0));
            let mut handles = Vec::new();
            for _ in 0..2 {
                let h = Arc::clone(&health);
                let w = Arc::clone(&winners);
                handles.push(thread::spawn(move || {
                    let (selected, guard) = h.try_select(200);
                    if selected {
                        assert!(guard.is_some());
                        w.fetch_add(1, Ordering::SeqCst);
                        drop(guard);
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            assert!(winners.load(Ordering::SeqCst) >= 1);
            let (selected_after, guard_after) = health.try_select(200);
            assert!(selected_after);
            assert!(guard_after.is_some());
        });
    }

    #[test]
    fn loom_half_open_concurrent_probe_and_success() {
        loom::model(|| {
            let health = Arc::new(EndpointHealth::default());
            health.unhealthy_until_ms.store(100, Ordering::Release);

            let h1 = Arc::clone(&health);
            let t1 = thread::spawn(move || {
                let (selected, mut guard) = h1.try_select(200);
                if selected {
                    if let Some(ref mut g) = guard {
                        g.defused = true;
                    }
                    h1.record_success(500, 3_000_000, 200);
                }
            });

            let h2 = Arc::clone(&health);
            let t2 = thread::spawn(move || {
                let (_selected, _guard) = h2.try_select(200);
            });

            t1.join().unwrap();
            t2.join().unwrap();
            assert!(!health.probe_inflight.load(Ordering::Acquire));
        });
    }

    #[test]
    fn loom_refresh_inflight_cas_dedup() {
        loom::model(|| {
            let inflight = Arc::new(AtomicBool::new(false));
            let wins = Arc::new(AtomicU32::new(0));

            let i1 = Arc::clone(&inflight);
            let w1 = Arc::clone(&wins);
            let t1 = thread::spawn(move || {
                if i1
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    w1.fetch_add(1, Ordering::Relaxed);
                    i1.store(false, Ordering::Release);
                }
            });

            let i2 = Arc::clone(&inflight);
            let w2 = Arc::clone(&wins);
            let t2 = thread::spawn(move || {
                if i2
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    w2.fetch_add(1, Ordering::Relaxed);
                    i2.store(false, Ordering::Release);
                }
            });

            t1.join().unwrap();
            t2.join().unwrap();
            assert!(!inflight.load(Ordering::Acquire));
            assert!(wins.load(Ordering::Relaxed) >= 1);
        });
    }

    #[test]
    fn loom_cooldown_window_cas_gate() {
        loom::model(|| {
            let last_prune_ms = Arc::new(AtomicU64::new(100));
            let winners = Arc::new(AtomicU32::new(0));

            let l1 = Arc::clone(&last_prune_ms);
            let w1 = Arc::clone(&winners);
            let t1 = thread::spawn(move || {
                let now_ms = 5_000_u64;
                let prev = l1.load(Ordering::Relaxed);
                if now_ms.saturating_sub(prev) >= 1_000
                    && l1
                        .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                {
                    w1.fetch_add(1, Ordering::Relaxed);
                }
            });

            let l2 = Arc::clone(&last_prune_ms);
            let w2 = Arc::clone(&winners);
            let t2 = thread::spawn(move || {
                let now_ms = 5_000_u64;
                let prev = l2.load(Ordering::Relaxed);
                if now_ms.saturating_sub(prev) >= 1_000
                    && l2
                        .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                {
                    w2.fetch_add(1, Ordering::Relaxed);
                }
            });

            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(winners.load(Ordering::Relaxed), 1);
            assert_eq!(last_prune_ms.load(Ordering::Acquire), 5_000);
        });
    }

    #[test]
    fn loom_record_success_cas_preserves_both_updates() {
        loom::model(|| {
            let health = Arc::new(EndpointHealth::default());
            health.ewma_latency_us.store(80_000, Ordering::Release);
            health.last_success_ms.store(1_000, Ordering::Release);

            let h1 = Arc::clone(&health);
            let t1 = thread::spawn(move || {
                h1.record_success(16_000, 3_000_000, 1_010);
            });

            let h2 = Arc::clone(&health);
            let t2 = thread::spawn(move || {
                h2.record_success(80_000, 3_000_000, 1_020);
            });

            t1.join().unwrap();
            t2.join().unwrap();

            let final_ewma = health.ewma_latency_us.load(Ordering::Acquire);
            // Both serializable orders must apply both updates (no lost fast update):
            // Order A (t1 then t2): 80_000 -> 72_000 -> 73_000
            // Order B (t2 then t1): 80_000 -> 80_000 -> 72_000
            assert!(
                final_ewma == 72_000 || final_ewma == 73_000,
                "unexpected final_ewma={final_ewma} (lost update?)"
            );
            assert_eq!(health.last_success_ms.load(Ordering::Acquire), 1_020);
            assert_eq!(health.total_requests.load(Ordering::Acquire), 2);
        });
    }

    #[test]
    fn loom_record_success_skips_stalled_sample_and_keeps_monotonic_ts() {
        loom::model(|| {
            let health = Arc::new(EndpointHealth::default());
            health.ewma_latency_us.store(20_000, Ordering::Release);
            health.last_success_ms.store(1_000, Ordering::Release);

            let h1 = Arc::clone(&health);
            let t1 = thread::spawn(move || {
                // Stalled sample (> timeout_us) must be skipped when prev > 0.
                h1.record_success(20_000_000, 3_000_000, 1_500);
            });

            let h2 = Arc::clone(&health);
            let t2 = thread::spawn(move || {
                h2.record_success(28_000, 3_000_000, 2_000);
            });

            t1.join().unwrap();
            t2.join().unwrap();

            assert_eq!(health.ewma_latency_us.load(Ordering::Acquire), 21_000);
            assert_eq!(health.last_success_ms.load(Ordering::Acquire), 2_000);
            assert_eq!(health.total_requests.load(Ordering::Acquire), 2);
        });
    }

    #[test]
    fn loom_concurrent_record_success_and_probe_refresh() {
        loom::model(|| {
            let health = Arc::new(EndpointHealth::default());
            health.ewma_latency_us.store(2_000_000, Ordering::Release);
            health.last_success_ms.store(1_000, Ordering::Release);

            let h1 = Arc::clone(&health);
            let t1 = thread::spawn(move || {
                h1.record_probe_success(10_000, 3_000_000, 500_000);
            });

            let h2 = Arc::clone(&health);
            let t2 = thread::spawn(move || {
                h2.record_success(1_000_000, 3_000_000, 499_000);
            });

            t1.join().unwrap();
            t2.join().unwrap();

            let final_ewma = health.ewma_latency_us.load(Ordering::Acquire);
            assert!(
                (10_000..=1_000_000).contains(&final_ewma),
                "final_ewma out of expected range: {final_ewma}"
            );
            assert_eq!(health.last_success_ms.load(Ordering::Acquire), 500_000);
            assert_eq!(health.total_requests.load(Ordering::Acquire), 2);
        });
    }
}
