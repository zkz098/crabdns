use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::dnssec::{Proof, TrustAnchors};
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{RData, Record};
use hickory_resolver::net::runtime::{RuntimeProvider, TokioRuntimeProvider};
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::recursor::RecursorError;

use crate::dnssec_anchors::NtaList;
use crate::edns::{EDE_DNSSEC_BOGUS, EDE_NETWORK_ERROR, EDE_NO_REACHABLE_AUTHORITY, has_dnssec_ok};
use crate::error::{CoreError, Result};
use crate::wire::base_response;

#[path = "recursor_config.rs"]
mod config;
use config::resolve_ip_family_flags;
pub(crate) use config::{ROOT_SERVERS, build_recursor_options, build_root_hints};
pub use config::{RecursiveConfig, RecursiveIpMode, RecursiveQnameMinimization, RecursorStats};

const RECURSOR_LATENCY_BOUNDS_US: [u64; 14] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000, 5_000_000,
];

#[derive(Debug, Default)]
struct RecursorLatencyHistogram {
    buckets: [AtomicU64; 14],
    inf_bucket: AtomicU64,
    sum_us: AtomicU64,
    count: AtomicU64,
}

impl RecursorLatencyHistogram {
    fn record(&self, elapsed_us: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        if let Some(idx) = RECURSOR_LATENCY_BOUNDS_US
            .iter()
            .position(|&bound| elapsed_us <= bound)
        {
            self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        } else {
            self.inf_bucket.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn snapshot_raw(&self) -> (Vec<(f64, u64)>, u64, f64, u64) {
        let mut cumulative = 0_u64;
        let mut buckets = Vec::with_capacity(RECURSOR_LATENCY_BOUNDS_US.len());
        for (idx, bound_us) in RECURSOR_LATENCY_BOUNDS_US.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.buckets[idx].load(Ordering::Relaxed));
            #[allow(clippy::cast_precision_loss)]
            let bound_secs = *bound_us as f64 / 1_000_000.0;
            buckets.push((bound_secs, cumulative));
        }
        let inf = cumulative.saturating_add(self.inf_bucket.load(Ordering::Relaxed));
        let sum_us = self.sum_us.load(Ordering::Relaxed);
        let count = self.count.load(Ordering::Relaxed);
        #[allow(clippy::cast_precision_loss)]
        let sum_secs = sum_us as f64 / 1_000_000.0;
        (buckets, inf, sum_secs, count)
    }
}

#[derive(Debug, Default)]
#[allow(clippy::struct_field_names)]
struct RecursorCounters {
    queries_total: AtomicU64,
    queries_succeeded: AtomicU64,
    queries_nxdomain: AtomicU64,
    queries_nodata: AtomicU64,
    queries_dnssec_bogus: AtomicU64,
    queries_timeout: AtomicU64,
    queries_failed: AtomicU64,
    v4_fallback_queries: AtomicU64,
    nta_bypass_count: AtomicU64,
    relay_fallback_triggered: AtomicU64,
    relay_fallback_succeeded: AtomicU64,
}

/// Structured error returned by [`BuiltinRecursor::query_message`].
#[derive(Debug)]
pub enum RecursorQueryError {
    Timeout,
    CircuitOpen,
    ConcurrencyLimited,
    DnssecBogus(String),
    Protocol(String),
    Upstream(String),
}

impl RecursorQueryError {
    /// Maps this error to an RFC 8914 Extended DNS Error `(code, text)` pair.
    pub fn to_ede(&self) -> (u16, String) {
        match self {
            Self::Timeout => (
                EDE_NETWORK_ERROR,
                "Recursive resolution timed out".to_string(),
            ),
            Self::CircuitOpen => (
                EDE_NO_REACHABLE_AUTHORITY,
                "Recursive zone circuit breaker open".to_string(),
            ),
            Self::ConcurrencyLimited => (
                EDE_NETWORK_ERROR,
                "Recursive concurrency budget exhausted".to_string(),
            ),
            Self::DnssecBogus(msg) => (EDE_DNSSEC_BOGUS, msg.clone()),
            Self::Protocol(msg) => (EDE_NETWORK_ERROR, msg.clone()),
            Self::Upstream(msg) => (EDE_NO_REACHABLE_AUTHORITY, msg.clone()),
        }
    }
}

impl std::fmt::Display for RecursorQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("recursive resolution timed out"),
            Self::CircuitOpen => f.write_str("recursive zone circuit breaker open"),
            Self::ConcurrencyLimited => f.write_str("recursive concurrency budget exhausted"),
            Self::DnssecBogus(msg) => write!(f, "DNSSEC validation failed (bogus): {msg}"),
            Self::Protocol(msg) => f.write_str(msg),
            Self::Upstream(msg) => write!(f, "recursive resolution failed: {msg}"),
        }
    }
}

fn is_dnssec_bogus_error(err: &RecursorError) -> bool {
    if let RecursorError::Net(NetError::Dns(DnsError::Nsec { proof, .. })) = err {
        return *proof == Proof::Bogus;
    }
    let msg = err.to_string();
    msg.contains("bogus:")
        || msg.contains("Proof::Bogus")
        || msg.contains("dnskey")
        || msg.contains("rrsig")
        || msg.contains("ds record")
}

fn build_negative_response(
    request: &Message,
    rcode: ResponseCode,
    err: RecursorError,
) -> Result<Vec<u8>> {
    let mut resp = base_response(request, rcode);
    resp.metadata.recursion_available = true;
    match err {
        RecursorError::Negative(auth) => {
            if let Some(soa) = auth.soa {
                resp.add_authority(Record::from_rdata(soa.name, soa.ttl, RData::SOA(soa.data)));
            }
            if let Some(authorities) = auth.authorities {
                for rec in authorities.iter() {
                    resp.add_authority(rec.clone());
                }
            }
        }
        RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(no_records))) => {
            if let Some(soa) = no_records.soa {
                resp.add_authority(Record::from_rdata(soa.name, soa.ttl, RData::SOA(soa.data)));
            }
            if let Some(authorities) = no_records.authorities {
                for rec in authorities.iter() {
                    resp.add_authority(rec.clone());
                }
            }
        }
        other => {
            if let Some(soa) = other.into_soa() {
                resp.add_authority(Record::from_rdata(soa.name, soa.ttl, RData::SOA(soa.data)));
            }
        }
    }
    resp.to_vec()
        .map_err(|e| CoreError::Protocol(e.to_string()))
}

pub const RECURSIVE_UPSTREAM_LABEL: &str = "recursive://builtin";

#[path = "recursor_guard.rs"]
mod guard;
use guard::{GuardConfig, RecursorPair, RecursorReliabilityGuard};

/// Built-in iterative DNS resolver powered by `hickory_resolver::recursor::Recursor`.
#[allow(clippy::struct_excessive_bools)]
pub struct BuiltinRecursor<P: RuntimeProvider = TokioRuntimeProvider> {
    primary: RecursorPair<P>,
    v4_fallback: Option<RecursorPair<P>>,
    timeout: Duration,
    dnssec_validate: bool,
    ipv6_active: bool,
    relay_fallback_on_failure: bool,
    warmup_enabled: bool,
    warmup_domains: Vec<String>,
    ntas: Arc<NtaList>,
    stats: RecursorCounters,
    latency: RecursorLatencyHistogram,
    guard: RecursorReliabilityGuard,
}

impl BuiltinRecursor<TokioRuntimeProvider> {
    /// Builds a [`BuiltinRecursor`] from [`RecursiveConfig`] and per-query timeout.
    pub fn new(config: &RecursiveConfig, timeout_ms: u64) -> Result<Self> {
        Self::new_with_dnssec(config, timeout_ms, None, Arc::new(NtaList::default()), None)
    }

    /// Builds a [`BuiltinRecursor`] using raw trust anchor lines and NTA entries.
    pub fn new_with_dnssec_config(
        config: &RecursiveConfig,
        timeout_ms: u64,
        trust_anchor_lines: &[String],
        ntas: &[crate::dnssec_anchors::DnssecNta],
    ) -> Result<Self> {
        Self::new_with_dnssec_config_and_data_dir(
            config,
            timeout_ms,
            trust_anchor_lines,
            ntas,
            None,
        )
    }

    /// Builds a [`BuiltinRecursor`] with trust anchors, NTAs, and optional `data_dir`
    /// for persisting RFC 9539 opportunistic encryption state.
    pub fn new_with_dnssec_config_and_data_dir(
        config: &RecursiveConfig,
        timeout_ms: u64,
        trust_anchor_lines: &[String],
        ntas: &[crate::dnssec_anchors::DnssecNta],
        data_dir: Option<&std::path::Path>,
    ) -> Result<Self> {
        let anchors = if trust_anchor_lines.is_empty() {
            None
        } else {
            Some(Arc::new(crate::dnssec_anchors::parse_trust_anchors(
                trust_anchor_lines,
            )?))
        };
        let compiled_ntas = Arc::new(NtaList::compile(ntas)?);
        let oe_path = data_dir.map(|d| d.join("recursor_oe.toml"));
        Self::new_with_dnssec(config, timeout_ms, anchors, compiled_ntas, oe_path.as_ref())
    }

    /// Builds a [`BuiltinRecursor`] with optional custom DNSSEC trust anchors and NTAs.
    pub(crate) fn new_with_dnssec(
        config: &RecursiveConfig,
        timeout_ms: u64,
        trust_anchors: Option<Arc<TrustAnchors>>,
        ntas: Arc<NtaList>,
        oe_state_path: Option<&PathBuf>,
    ) -> Result<Self> {
        Self::new_with_runtime(
            config,
            timeout_ms,
            trust_anchors,
            ntas,
            oe_state_path,
            TokioRuntimeProvider::default(),
        )
    }
}

impl<P: RuntimeProvider> BuiltinRecursor<P> {
    /// Builds a [`BuiltinRecursor`] using a custom `hickory_resolver` [`RuntimeProvider`].
    pub(crate) fn new_with_runtime(
        config: &RecursiveConfig,
        timeout_ms: u64,
        trust_anchors: Option<Arc<TrustAnchors>>,
        ntas: Arc<NtaList>,
        oe_state_path: Option<&PathBuf>,
        provider: P,
    ) -> Result<Self> {
        let ip_mode = config.ipv6_mode.unwrap_or(RecursiveIpMode::Auto);
        let (use_v4, use_v6) = resolve_ip_family_flags(ip_mode);
        let primary = RecursorPair::build_with_provider(
            config,
            use_v4,
            use_v6,
            trust_anchors.clone(),
            oe_state_path,
            provider.clone(),
        )?;
        let auto_v6_fallback = ip_mode == RecursiveIpMode::Auto && use_v6;
        let v4_fallback = if auto_v6_fallback {
            RecursorPair::build_with_provider(
                config,
                true,
                false,
                trust_anchors,
                oe_state_path,
                provider,
            )
            .ok()
        } else {
            None
        };
        let has_v4_fallback = v4_fallback.is_some();
        let guard_cfg = GuardConfig::from_recursive_config(config);
        let warmup_domains = config
            .warmup_domains
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .collect();

        Ok(Self {
            primary,
            v4_fallback,
            timeout: Duration::from_millis(timeout_ms.max(8_000)),
            dnssec_validate: config.dnssec_validate,
            ipv6_active: use_v6,
            relay_fallback_on_failure: config.relay_fallback_on_failure.unwrap_or(false),
            warmup_enabled: config.warmup_enabled.unwrap_or(true),
            warmup_domains,
            ntas,
            stats: RecursorCounters::default(),
            latency: RecursorLatencyHistogram::default(),
            guard: RecursorReliabilityGuard::with_config(has_v4_fallback, guard_cfg),
        })
    }

    /// Returns the configured per-query timeout for iterative resolution.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Returns whether IPv6 root/authoritative queries are currently active.
    pub fn is_ipv6_active(&self) -> bool {
        self.ipv6_active && !self.guard.is_v6_suppressed()
    }

    /// Returns whether relay upstream fallback on recursive failure is enabled.
    pub fn relay_fallback_on_failure(&self) -> bool {
        self.relay_fallback_on_failure
    }

    /// Returns a snapshot of runtime query counters for this recursor.
    pub fn stats(&self) -> RecursorStats {
        let (_, _, sum_secs, count) = self.latency.snapshot_raw();
        #[allow(clippy::cast_precision_loss)]
        let avg_latency_ms = if count > 0 {
            Some((sum_secs / count as f64) * 1000.0)
        } else {
            None
        };
        let v6_suppress_remaining_secs = self.guard.v6_suppress_remaining_secs();
        RecursorStats {
            queries_total: self.stats.queries_total.load(Ordering::Relaxed),
            queries_succeeded: self.stats.queries_succeeded.load(Ordering::Relaxed),
            queries_nxdomain: self.stats.queries_nxdomain.load(Ordering::Relaxed),
            queries_nodata: self.stats.queries_nodata.load(Ordering::Relaxed),
            queries_dnssec_bogus: self.stats.queries_dnssec_bogus.load(Ordering::Relaxed),
            queries_timeout: self.stats.queries_timeout.load(Ordering::Relaxed),
            queries_failed: self.stats.queries_failed.load(Ordering::Relaxed),
            ipv6_active: self.is_ipv6_active(),
            v6_suppressed: v6_suppress_remaining_secs > 0,
            v6_suppress_remaining_secs,
            v4_fallback_queries: self.stats.v4_fallback_queries.load(Ordering::Relaxed),
            nta_bypass_count: self.stats.nta_bypass_count.load(Ordering::Relaxed),
            relay_fallback_triggered: self.stats.relay_fallback_triggered.load(Ordering::Relaxed),
            relay_fallback_succeeded: self.stats.relay_fallback_succeeded.load(Ordering::Relaxed),
            avg_latency_ms,
            active_inflight: self.guard.active_inflight(),
            open_zones_count: self.guard.open_zones_count(),
            circuit_breaker_rejects: self.guard.circuit_breaker_rejects(),
            concurrency_rejects: self.guard.concurrency_rejects(),
        }
    }

    /// Returns raw histogram snapshot `(buckets, inf_count, sum_secs, count)` of pure recursive latency.
    pub fn latency_raw(&self) -> (Vec<(f64, u64)>, u64, f64, u64) {
        self.latency.snapshot_raw()
    }

    /// Returns sorted list of zone names whose circuit breaker is currently open or half-open.
    pub fn open_zones(&self) -> Vec<String> {
        self.guard.open_zone_names()
    }

    /// Records a relay fallback attempt and whether it succeeded.
    pub(crate) fn record_relay_fallback(&self, succeeded: bool) {
        self.stats
            .relay_fallback_triggered
            .fetch_add(1, Ordering::Relaxed);
        if succeeded {
            self.stats
                .relay_fallback_succeeded
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Resolves a parsed DNS request iteratively from the root hints, honoring client
    /// `DO` and `CD` bits as well as configured Negative Trust Anchors.
    pub async fn query_message(
        &self,
        request: &Message,
    ) -> std::result::Result<(Vec<u8>, String), RecursorQueryError> {
        self.query_message_with_priority(request, false).await
    }

    /// Resolves a parsed DNS request with explicit foreground (`is_background = false`)
    /// or background (`is_background = true`) concurrency budget priority.
    pub async fn query_message_with_priority(
        &self,
        request: &Message,
        is_background: bool,
    ) -> std::result::Result<(Vec<u8>, String), RecursorQueryError> {
        let Some(question) = request.queries.first() else {
            return Err(RecursorQueryError::Protocol(
                "missing DNS question".to_string(),
            ));
        };

        self.stats.queries_total.fetch_add(1, Ordering::Relaxed);

        let mut fqdn_name = question.name().clone();
        fqdn_name.set_fqdn(true);
        let fqdn_str = fqdn_name.to_ascii();

        if !self.guard.try_enter_zone(&fqdn_str) {
            self.stats.queries_timeout.fetch_add(1, Ordering::Relaxed);
            return Err(RecursorQueryError::CircuitOpen);
        }

        let Some(_permit) = self.guard.acquire_permit(is_background).await else {
            self.stats.queries_failed.fetch_add(1, Ordering::Relaxed);
            return Err(RecursorQueryError::ConcurrencyLimited);
        };

        let query = Query::query(fqdn_name, question.query_type());
        let want_do = has_dnssec_ok(request);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let nta_hit = self.dnssec_validate && self.ntas.is_covered(&fqdn_str, now_unix);
        if nta_hit && !request.checking_disabled {
            self.stats.nta_bypass_count.fetch_add(1, Ordering::Relaxed);
        }
        let skip_validation = request.checking_disabled || nta_hit;

        let pair = if self.guard.is_v6_suppressed() {
            if self.v4_fallback.is_some() {
                self.stats
                    .v4_fallback_queries
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.v4_fallback.as_ref().unwrap_or(&self.primary)
        } else {
            &self.primary
        };
        let resolver = pair.select(skip_validation);

        let started_at = Instant::now();
        let resolve_res =
            tokio::time::timeout(self.timeout, resolver.resolve(query, started_at, want_do)).await;
        let elapsed_us = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.latency.record(elapsed_us);
        let Ok(res) = resolve_res else {
            self.guard.record_failure(&fqdn_str, true);
            self.stats.queries_timeout.fetch_add(1, Ordering::Relaxed);
            return Err(RecursorQueryError::Timeout);
        };

        match res {
            Ok(mut msg) => {
                self.guard.record_success(&fqdn_str);
                self.stats.queries_succeeded.fetch_add(1, Ordering::Relaxed);
                msg.metadata.id = request.id;
                msg.metadata.message_type = MessageType::Response;
                msg.metadata.recursion_desired = request.recursion_desired;
                msg.metadata.recursion_available = true;
                msg.metadata.checking_disabled = request.checking_disabled;
                if skip_validation {
                    msg.metadata.authentic_data = false;
                }
                msg.queries.clone_from(&request.queries);
                let wire = msg
                    .to_vec()
                    .map_err(|e| RecursorQueryError::Protocol(e.to_string()))?;
                Ok((wire, RECURSIVE_UPSTREAM_LABEL.to_string()))
            }
            Err(err) => {
                if err.is_nx_domain() {
                    self.guard.record_success(&fqdn_str);
                    self.stats.queries_nxdomain.fetch_add(1, Ordering::Relaxed);
                    let wire = build_negative_response(request, ResponseCode::NXDomain, err)
                        .map_err(|e| RecursorQueryError::Protocol(e.to_string()))?;
                    return Ok((wire, RECURSIVE_UPSTREAM_LABEL.to_string()));
                }
                if err.is_no_records_found() {
                    self.guard.record_success(&fqdn_str);
                    self.stats.queries_nodata.fetch_add(1, Ordering::Relaxed);
                    let wire = build_negative_response(request, ResponseCode::NoError, err)
                        .map_err(|e| RecursorQueryError::Protocol(e.to_string()))?;
                    return Ok((wire, RECURSIVE_UPSTREAM_LABEL.to_string()));
                }
                if self.dnssec_validate && !skip_validation && is_dnssec_bogus_error(&err) {
                    self.stats
                        .queries_dnssec_bogus
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(RecursorQueryError::DnssecBogus(err.to_string()));
                }
                if err.is_timeout() {
                    self.guard.record_failure(&fqdn_str, true);
                    self.stats.queries_timeout.fetch_add(1, Ordering::Relaxed);
                    return Err(RecursorQueryError::Timeout);
                }
                self.guard.record_failure(&fqdn_str, false);
                self.stats.queries_failed.fetch_add(1, Ordering::Relaxed);
                Err(RecursorQueryError::Upstream(err.to_string()))
            }
        }
    }

    /// Resolves a raw DNS wire query iteratively from the root hints.
    pub async fn query_raw(&self, query_bytes: &[u8]) -> Result<(Vec<u8>, String)> {
        self.query_raw_with_priority(query_bytes, false).await
    }

    /// Resolves a raw DNS wire query with background priority (for cache prefetch).
    pub async fn query_raw_background(&self, query_bytes: &[u8]) -> Result<(Vec<u8>, String)> {
        self.query_raw_with_priority(query_bytes, true).await
    }

    async fn query_raw_with_priority(
        &self,
        query_bytes: &[u8],
        is_background: bool,
    ) -> Result<(Vec<u8>, String)> {
        let request =
            Message::from_vec(query_bytes).map_err(|e| CoreError::Protocol(e.to_string()))?;
        self.query_message_with_priority(&request, is_background)
            .await
            .map_err(|err| match err {
                RecursorQueryError::Protocol(msg) => CoreError::Protocol(msg),
                other => CoreError::Upstream(other.to_string()),
            })
    }

    /// Spawns a non-blocking background warm-up task to prime root NS/DNSKEY and
    /// common TLD delegations in the internal recursor cache.
    pub fn spawn_warmup(self: &Arc<Self>) {
        if !self.warmup_enabled {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let rec = Arc::clone(self);
        handle.spawn(async move {
            use hickory_proto::op::OpCode;
            use hickory_proto::rr::{Name, RecordType};

            let mut targets: Vec<(&str, RecordType)> = vec![(".", RecordType::NS)];
            if rec.dnssec_validate {
                targets.push((".", RecordType::DNSKEY));
            }
            targets.extend([
                ("com.", RecordType::NS),
                ("net.", RecordType::NS),
                ("org.", RecordType::NS),
            ]);

            let mut warmed = 0usize;
            for (domain, qtype) in targets {
                if let Ok(name) = Name::from_str(domain) {
                    let mut req = Message::new(0, MessageType::Query, OpCode::Query);
                    req.metadata.recursion_desired = true;
                    req.add_query(Query::query(name, qtype));
                    if rec.query_message_with_priority(&req, true).await.is_ok() {
                        warmed += 1;
                    }
                }
            }

            for domain in &rec.warmup_domains {
                if let Ok(name) = Name::from_str(domain) {
                    let mut req = Message::new(0, MessageType::Query, OpCode::Query);
                    req.metadata.recursion_desired = true;
                    req.add_query(Query::query(name, RecordType::A));
                    if rec.query_message_with_priority(&req, true).await.is_ok() {
                        warmed += 1;
                    }
                }
            }
            tracing::debug!(warmed, "recursive resolver startup warm-up completed");
        });
    }
}

#[cfg(test)]
#[path = "recursor_tests.rs"]
mod tests;
