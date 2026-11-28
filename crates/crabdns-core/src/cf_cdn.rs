use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use arc_swap::ArcSwap;
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::svcb::{SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::rdata::{A, AAAA, HTTPS};
use hickory_proto::rr::{RData, Record, RecordType};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::cf_cdn_probe::{
    CLOUDFLARE_IPV4_RANGES, CLOUDFLARE_IPV6_RANGES, Ipv4Cidr, Ipv6Cidr, current_unix_ms,
    parse_v4_cidrs, parse_v6_cidrs, resolve_cidrs, speedtest_family,
};

pub use crate::cf_cdn_probe::{
    CfCdnConfig, CfCdnTestPhase, CfSpeedTestNode, DEFAULT_SPEEDTEST_URL,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct CfCdnStatus {
    pub enabled: bool,
    pub ipv6_enabled: bool,
    pub testing: bool,
    #[serde(default)]
    pub phase: CfCdnTestPhase,
    #[serde(default)]
    pub progress_current: usize,
    #[serde(default)]
    pub progress_total: usize,
    #[serde(default)]
    pub current_ip: Option<String>,
    #[ts(type = "number | null")]
    pub last_run_unix_ms: Option<u64>,
    pub last_error: Option<String>,
    pub best_ipv4: Option<String>,
    pub best_ipv4_latency_ms: Option<f64>,
    pub best_ipv4_throughput_mbps: Option<f64>,
    pub best_ipv6: Option<String>,
    pub best_ipv6_latency_ms: Option<f64>,
    pub best_ipv6_throughput_mbps: Option<f64>,
    pub ipv4_cidr_count: usize,
    pub ipv6_cidr_count: usize,
    pub candidates_v4: Vec<CfSpeedTestNode>,
    pub candidates_v6: Vec<CfSpeedTestNode>,
}

#[derive(Debug, Clone)]
pub struct CfCdnRuntime {
    pub config: CfCdnConfig,
    pub excluded_domains: Vec<String>,
    pub ipv4_cidrs: Vec<Ipv4Cidr>,
    pub ipv6_cidrs: Vec<Ipv6Cidr>,
    pub best_ipv4: Option<Ipv4Addr>,
    pub best_ipv6: Option<Ipv6Addr>,
    pub status: CfCdnStatus,
}

impl Default for CfCdnRuntime {
    fn default() -> Self {
        let config = CfCdnConfig::default();
        let ipv4_cidrs = parse_v4_cidrs(CLOUDFLARE_IPV4_RANGES.iter().copied());
        let ipv6_cidrs = parse_v6_cidrs(CLOUDFLARE_IPV6_RANGES.iter().copied());
        let status = CfCdnStatus {
            enabled: config.enabled,
            ipv6_enabled: config.ipv6_enabled,
            ipv4_cidr_count: ipv4_cidrs.len(),
            ipv6_cidr_count: ipv6_cidrs.len(),
            ..CfCdnStatus::default()
        };
        Self {
            config,
            excluded_domains: Vec::new(),
            ipv4_cidrs,
            ipv6_cidrs,
            best_ipv4: None,
            best_ipv6: None,
            status,
        }
    }
}

const PROGRESS_NOTIFY_INTERVAL_MS: u64 = 150;

#[derive(Debug, Clone, Default)]
struct CfCdnProgressSnapshot {
    phase: CfCdnTestPhase,
    current: usize,
    total: usize,
    current_ip: Option<String>,
}

pub struct CfCdnManager {
    runtime: ArcSwap<CfCdnRuntime>,
    testing: AtomicBool,
    run_lock: tokio::sync::Mutex<()>,
    status_tx: tokio::sync::watch::Sender<u64>,
    progress: std::sync::Mutex<CfCdnProgressSnapshot>,
    created_at: Instant,
    last_progress_notify_ms: std::sync::atomic::AtomicU64,
}

impl Default for CfCdnManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CfCdnManager {
    pub fn new() -> Self {
        let (status_tx, _) = tokio::sync::watch::channel(0);
        Self {
            runtime: ArcSwap::from_pointee(CfCdnRuntime::default()),
            testing: AtomicBool::new(false),
            run_lock: tokio::sync::Mutex::new(()),
            status_tx,
            progress: std::sync::Mutex::new(CfCdnProgressSnapshot::default()),
            created_at: Instant::now(),
            last_progress_notify_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn subscribe_status(&self) -> tokio::sync::watch::Receiver<u64> {
        self.status_tx.subscribe()
    }

    fn notify_status_changed(&self) {
        self.status_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    fn update_progress(
        &self,
        phase: CfCdnTestPhase,
        current: usize,
        total: usize,
        current_ip: Option<String>,
    ) {
        let phase_changed = {
            let mut p = self
                .progress
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = p.phase != phase || p.current_ip != current_ip;
            p.phase = phase;
            p.current = current;
            p.total = total;
            p.current_ip = current_ip;
            changed
        };
        let now_ms = u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let prev = self.last_progress_notify_ms.load(Ordering::Relaxed);
        let is_boundary = current == 0 || (total > 0 && current >= total);
        if phase_changed
            || ((is_boundary
                || prev == 0
                || now_ms.saturating_sub(prev) >= PROGRESS_NOTIFY_INTERVAL_MS)
                && self
                    .last_progress_notify_ms
                    .compare_exchange(prev, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok())
        {
            self.notify_status_changed();
        }
    }

    fn reset_progress(&self) {
        self.last_progress_notify_ms.store(0, Ordering::Relaxed);
        let mut p = self
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *p = CfCdnProgressSnapshot::default();
    }

    pub fn is_enabled(&self) -> bool {
        self.runtime.load().config.enabled
    }

    pub fn is_testing(&self) -> bool {
        self.testing.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> CfCdnStatus {
        let mut status = self.runtime.load().status.clone();
        let testing = self.is_testing();
        status.testing = testing;
        if testing {
            let p = self
                .progress
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            status.phase = p.phase;
            status.progress_current = p.current;
            status.progress_total = p.total;
            status.current_ip.clone_from(&p.current_ip);
        } else {
            status.phase = CfCdnTestPhase::Idle;
            status.progress_current = 0;
            status.progress_total = 0;
            status.current_ip = None;
        }
        status
    }

    pub fn reload_config(&self, config: CfCdnConfig) {
        let current = self.runtime.load_full();
        let excluded_domains = normalize_excluded_domains(&config.excluded_domains);

        let ipv4_cidrs = if config.custom_ipv4_cidrs.is_empty() {
            if current.config.custom_ipv4_cidrs.is_empty() && !current.ipv4_cidrs.is_empty() {
                current.ipv4_cidrs.clone()
            } else {
                parse_v4_cidrs(CLOUDFLARE_IPV4_RANGES.iter().copied())
            }
        } else {
            parse_v4_cidrs(config.custom_ipv4_cidrs.iter().map(String::as_str))
        };

        let ipv6_cidrs = if config.custom_ipv6_cidrs.is_empty() {
            if current.config.custom_ipv6_cidrs.is_empty() && !current.ipv6_cidrs.is_empty() {
                current.ipv6_cidrs.clone()
            } else {
                parse_v6_cidrs(CLOUDFLARE_IPV6_RANGES.iter().copied())
            }
        } else {
            parse_v6_cidrs(config.custom_ipv6_cidrs.iter().map(String::as_str))
        };

        let mut status = current.status.clone();
        status.enabled = config.enabled;
        status.ipv6_enabled = config.ipv6_enabled;
        status.ipv4_cidr_count = ipv4_cidrs.len();
        status.ipv6_cidr_count = ipv6_cidrs.len();

        let next = CfCdnRuntime {
            config,
            excluded_domains,
            ipv4_cidrs,
            ipv6_cidrs,
            best_ipv4: current.best_ipv4,
            best_ipv6: current.best_ipv6,
            status,
        };
        self.runtime.store(Arc::new(next));
        self.notify_status_changed();
    }

    /// Runs the two-phase Cloudflare CDN speed test (IPv4, and IPv6 if enabled)
    /// and atomically updates the active optimal IPs.
    pub async fn run_speedtest(&self) -> CfCdnStatus {
        let _guard = self.run_lock.lock().await;
        self.reset_progress();
        self.testing.store(true, Ordering::SeqCst);
        self.update_progress(CfCdnTestPhase::ResolvingCidrs, 0, 0, None);

        let res = self.run_speedtest_inner().await;

        self.testing.store(false, Ordering::SeqCst);
        self.reset_progress();
        self.notify_status_changed();
        res
    }

    async fn run_speedtest_inner(&self) -> CfCdnStatus {
        let rt_snapshot = self.runtime.load_full();
        let cfg = rt_snapshot.config.clone();

        self.update_progress(CfCdnTestPhase::ResolvingCidrs, 0, 0, None);
        let (ipv4_cidrs, ipv6_cidrs, fetch_err) = resolve_cidrs(&cfg).await;

        let samples_per_cidr = cfg.samples_per_cidr.clamp(1, 32);
        let concurrency = cfg.concurrency.clamp(1, 200);
        let top_n = cfg.top_n.clamp(1, 10);

        let v4_candidates: Vec<IpAddr> = ipv4_cidrs
            .iter()
            .flat_map(|c| c.sample(samples_per_cidr))
            .map(IpAddr::V4)
            .collect();

        let (best_v4_node, candidates_v4) = speedtest_family(
            &v4_candidates,
            concurrency,
            top_n,
            &cfg.speedtest_url,
            |done, total| {
                self.update_progress(CfCdnTestPhase::LatencyV4, done, total, None);
            },
            |done, total, ip| {
                self.update_progress(CfCdnTestPhase::ThroughputV4, done, total, ip);
            },
        )
        .await;

        let (best_v6_node, candidates_v6) = if cfg.ipv6_enabled {
            let v6_candidates: Vec<IpAddr> = ipv6_cidrs
                .iter()
                .flat_map(|c| c.sample(samples_per_cidr))
                .map(IpAddr::V6)
                .collect();
            speedtest_family(
                &v6_candidates,
                concurrency,
                top_n,
                &cfg.speedtest_url,
                |done, total| {
                    self.update_progress(CfCdnTestPhase::LatencyV6, done, total, None);
                },
                |done, total, ip| {
                    self.update_progress(CfCdnTestPhase::ThroughputV6, done, total, ip);
                },
            )
            .await
        } else {
            (None, Vec::new())
        };

        let best_ipv4 = best_v4_node
            .as_ref()
            .and_then(|n| n.ip.parse::<Ipv4Addr>().ok());
        let best_ipv6 = best_v6_node
            .as_ref()
            .and_then(|n| n.ip.parse::<Ipv6Addr>().ok());

        let last_error = if best_ipv4.is_none() && (!cfg.ipv6_enabled || best_ipv6.is_none()) {
            fetch_err.or_else(|| Some("No reachable Cloudflare CDN IPs found".to_string()))
        } else {
            fetch_err
        };

        let status = CfCdnStatus {
            enabled: cfg.enabled,
            ipv6_enabled: cfg.ipv6_enabled,
            testing: false,
            phase: CfCdnTestPhase::Idle,
            progress_current: 0,
            progress_total: 0,
            current_ip: None,
            last_run_unix_ms: Some(current_unix_ms()),
            last_error,
            best_ipv4: best_ipv4.map(|ip| ip.to_string()),
            best_ipv4_latency_ms: best_v4_node.as_ref().map(|n| n.latency_ms),
            best_ipv4_throughput_mbps: best_v4_node.as_ref().and_then(|n| n.throughput_mbps),
            best_ipv6: best_ipv6.map(|ip| ip.to_string()),
            best_ipv6_latency_ms: best_v6_node.as_ref().map(|n| n.latency_ms),
            best_ipv6_throughput_mbps: best_v6_node.as_ref().and_then(|n| n.throughput_mbps),
            ipv4_cidr_count: ipv4_cidrs.len(),
            ipv6_cidr_count: ipv6_cidrs.len(),
            candidates_v4,
            candidates_v6,
        };

        let next = CfCdnRuntime {
            config: cfg,
            excluded_domains: rt_snapshot.excluded_domains.clone(),
            ipv4_cidrs,
            ipv6_cidrs,
            best_ipv4,
            best_ipv6,
            status: status.clone(),
        };
        self.runtime.store(Arc::new(next));
        status
    }

    /// Rewrites DNS `A`, `AAAA`, and `HTTPS`/`SVCB` hint records in `msg` if the
    /// response contains Cloudflare CDN IPs and optimal IP(s) are available.
    ///
    /// Returns `true` if `msg` was modified.
    pub fn rewrite_message_if_cloudflare(&self, domain: &str, msg: &mut Message) -> bool {
        let rt = self.runtime.load();
        if !rt.config.enabled {
            return false;
        }
        if is_domain_excluded(domain, &rt.excluded_domains) {
            return false;
        }

        let ttl = rt.config.ttl_secs.max(1);
        let best_v4 = rt.best_ipv4;
        let best_v6 = if rt.config.ipv6_enabled {
            rt.best_ipv6
        } else {
            None
        };

        let mut modified = false;

        if let Some(target_v4) = best_v4 {
            modified |= rewrite_a_records(&mut msg.answers, &rt.ipv4_cidrs, target_v4, ttl);
            modified |= rewrite_a_records(&mut msg.additionals, &rt.ipv4_cidrs, target_v4, ttl);
        }

        if let Some(target_v6) = best_v6 {
            modified |= rewrite_aaaa_records(&mut msg.answers, &rt.ipv6_cidrs, target_v6, ttl);
            modified |= rewrite_aaaa_records(&mut msg.additionals, &rt.ipv6_cidrs, target_v6, ttl);
        }

        modified |= rewrite_svcb_hints(
            &mut msg.answers,
            &rt.ipv4_cidrs,
            &rt.ipv6_cidrs,
            best_v4,
            best_v6,
        );
        modified |= rewrite_svcb_hints(
            &mut msg.additionals,
            &rt.ipv4_cidrs,
            &rt.ipv6_cidrs,
            best_v4,
            best_v6,
        );

        if modified {
            msg.metadata.authentic_data = false;
            msg.answers
                .retain(|rec| rec.record_type() != RecordType::RRSIG);
            msg.additionals
                .retain(|rec| rec.record_type() != RecordType::RRSIG);
        }

        modified
    }
}

fn rewrite_a_records(
    records: &mut Vec<Record>,
    cidrs: &[Ipv4Cidr],
    best_v4: Ipv4Addr,
    ttl: u32,
) -> bool {
    let has_cf = records
        .iter()
        .any(|rec| matches!(rec.data, RData::A(A(ip)) if cidrs.iter().any(|c| c.contains(ip))));
    if !has_cf {
        return false;
    }

    let mut replaced_first = false;
    let mut next = Vec::with_capacity(records.len());
    for mut rec in records.drain(..) {
        if let RData::A(A(ip)) = rec.data
            && cidrs.iter().any(|c| c.contains(ip))
        {
            if !replaced_first {
                rec.data = RData::A(A(best_v4));
                rec.ttl = ttl;
                next.push(rec);
                replaced_first = true;
            }
            continue;
        }
        next.push(rec);
    }
    *records = next;
    true
}

fn rewrite_aaaa_records(
    records: &mut Vec<Record>,
    cidrs: &[Ipv6Cidr],
    best_v6: Ipv6Addr,
    ttl: u32,
) -> bool {
    let has_cf = records.iter().any(
        |rec| matches!(rec.data, RData::AAAA(AAAA(ip)) if cidrs.iter().any(|c| c.contains(ip))),
    );
    if !has_cf {
        return false;
    }

    let mut replaced_first = false;
    let mut next = Vec::with_capacity(records.len());
    for mut rec in records.drain(..) {
        if let RData::AAAA(AAAA(ip)) = rec.data
            && cidrs.iter().any(|c| c.contains(ip))
        {
            if !replaced_first {
                rec.data = RData::AAAA(AAAA(best_v6));
                rec.ttl = ttl;
                next.push(rec);
                replaced_first = true;
            }
            continue;
        }
        next.push(rec);
    }
    *records = next;
    true
}

fn rewrite_svcb_inner(
    svcb: &SVCB,
    v4_cidrs: &[Ipv4Cidr],
    v6_cidrs: &[Ipv6Cidr],
    best_v4: Option<Ipv4Addr>,
    best_v6: Option<Ipv6Addr>,
) -> Option<SVCB> {
    let mut changed = false;
    let mut next_params = Vec::with_capacity(svcb.svc_params.len());

    for (key, val) in &svcb.svc_params {
        match (key, val) {
            (SvcParamKey::Ipv4Hint, SvcParamValue::Ipv4Hint(hint))
                if hint
                    .0
                    .iter()
                    .any(|a| v4_cidrs.iter().any(|c| c.contains(a.0))) =>
            {
                changed = true;
                if let Some(v4) = best_v4 {
                    next_params.push((
                        *key,
                        SvcParamValue::Ipv4Hint(hickory_proto::rr::rdata::svcb::IpHint(vec![A(
                            v4,
                        )])),
                    ));
                }
            }
            (SvcParamKey::Ipv6Hint, SvcParamValue::Ipv6Hint(hint))
                if hint
                    .0
                    .iter()
                    .any(|a| v6_cidrs.iter().any(|c| c.contains(a.0))) =>
            {
                changed = true;
                if let Some(v6) = best_v6 {
                    next_params.push((
                        *key,
                        SvcParamValue::Ipv6Hint(hickory_proto::rr::rdata::svcb::IpHint(vec![
                            AAAA(v6),
                        ])),
                    ));
                }
            }
            _ => next_params.push((*key, val.clone())),
        }
    }

    if !changed {
        return None;
    }

    Some(SVCB::new(
        svcb.svc_priority,
        svcb.target_name.clone(),
        next_params,
    ))
}

fn rewrite_svcb_hints(
    records: &mut [Record],
    v4_cidrs: &[Ipv4Cidr],
    v6_cidrs: &[Ipv6Cidr],
    best_v4: Option<Ipv4Addr>,
    best_v6: Option<Ipv6Addr>,
) -> bool {
    let mut changed = false;
    for rec in records.iter_mut() {
        match &rec.data {
            RData::SVCB(svcb) => {
                if let Some(next) = rewrite_svcb_inner(svcb, v4_cidrs, v6_cidrs, best_v4, best_v6) {
                    rec.data = RData::SVCB(next);
                    changed = true;
                }
            }
            RData::HTTPS(https) => {
                if let Some(next) =
                    rewrite_svcb_inner(&https.0, v4_cidrs, v6_cidrs, best_v4, best_v6)
                {
                    rec.data = RData::HTTPS(HTTPS(next));
                    changed = true;
                }
            }
            _ => {}
        }
    }
    changed
}

const BUILTIN_EXCLUDED_DOMAINS: &[&str] = &[
    "letsencrypt.org",
    "zerossl.com",
    "buypass.com",
    "pki.goog",
    "api.cloudflare.com",
];

fn normalize_excluded_domains(domains: &[String]) -> Vec<String> {
    domains
        .iter()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect()
}

fn is_domain_excluded(domain: &str, excluded: &[String]) -> bool {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let matches_rule = |rule: &str| {
        clean == rule
            || (clean.len() > rule.len()
                && clean.ends_with(rule)
                && clean.as_bytes()[clean.len() - rule.len() - 1] == b'.')
    };
    BUILTIN_EXCLUDED_DOMAINS.iter().copied().any(matches_rule)
        || excluded.iter().any(|rule| matches_rule(rule))
}

#[cfg(test)]
#[path = "cf_cdn_tests.rs"]
mod tests;
