use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::dnssec::{Proof, TrustAnchors};
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{RData, Record};
use hickory_resolver::TtlConfig;
use hickory_resolver::config::{
    OpportunisticEncryption, OpportunisticEncryptionConfig, OpportunisticEncryptionPersistence,
    ResolverOpts,
};
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::recursor::{QNameMinimization, RecursorError, RecursorOptions};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::dnssec_anchors::NtaList;
use crate::edns::has_dnssec_ok;
use crate::error::{CoreError, Result};
use crate::wire::base_response;

const DEFAULT_EDNS_PAYLOAD_LEN: u16 = 1232;
const DEFAULT_RECURSION_LIMIT: u8 = 24;
const DEFAULT_NS_RECURSION_LIMIT: u8 = 24;
const DEFAULT_NS_CACHE_SIZE: usize = 2_048;

/// QNAME minimization mode (RFC 9156) for the built-in recursive resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum RecursiveQnameMinimization {
    Strict,
    #[default]
    Relaxed,
}

/// IP family selection mode for the built-in recursive resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum RecursiveIpMode {
    /// Detect local IPv6 egress availability at startup and skip IPv6 if unreachable.
    #[default]
    Auto,
    /// Query both IPv4 and IPv6 root/authoritative servers unconditionally.
    DualStack,
    /// Restrict recursive queries to IPv4 only.
    Ipv4Only,
    /// Restrict recursive queries to IPv6 only.
    Ipv6Only,
}

/// Configuration for the built-in recursive DNS resolver (`hickory-resolver::recursor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[allow(clippy::struct_excessive_bools)]
pub struct RecursiveConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub qname_minimization: RecursiveQnameMinimization,
    #[serde(default)]
    pub dnssec_validate: bool,
    #[serde(default)]
    pub case_randomization: bool,
    /// Enable RFC 9539 opportunistic encryption (`DoT`) to authoritative servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub opportunistic_encryption: Option<bool>,
    /// IPv4/IPv6 connectivity policy for iterative resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub ipv6_mode: Option<RecursiveIpMode>,
    /// EDNS0 UDP payload size for outgoing iterative queries (default: 1232).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub edns_payload_len: Option<u16>,
    /// Maximum recursion depth per query (default: 24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recursion_limit: Option<u8>,
    /// Maximum recursion depth for resolving nameserver addresses (default: 24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub ns_recursion_limit: Option<u8>,
    /// Maximum number of cached nameserver pools (default: 2048).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub ns_cache_size: Option<usize>,
    /// Internal recursor response cache capacity (default: 0, converged to outer `DnsCache`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    #[ts(type = "number | null")]
    pub response_cache_size: Option<u64>,
    /// Minimum cache TTL override (seconds) inside the recursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub min_ttl_secs: Option<u32>,
    /// Maximum cache TTL override (seconds) inside the recursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub max_ttl_secs: Option<u32>,
    /// Optional custom root hint IPs (uses IANA 13 root servers when empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub custom_root_hints: Option<Vec<String>>,
    /// CIDR ranges explicitly allowed as authoritative servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub allow_server: Option<Vec<String>>,
    /// Additional CIDR ranges denied as authoritative servers (appended to hickory defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub deny_server: Option<Vec<String>>,
    /// CIDR ranges filtered out from recursive answer records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub deny_answers: Option<Vec<String>>,
    /// Enable RFC 8806 local root zone serving & unknown-TLD NXDOMAIN synthesis (default: true when recursive enabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub local_root_zone: Option<bool>,
    /// Enable RFC 8198 aggressive DNSSEC NSEC negative caching (default: true when DNSSEC is enabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub aggressive_nsec: Option<bool>,
    /// Custom URL for fetching the RFC 8806 root zone file (defaults to `InterNIC` `root.zone`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub root_zone_url: Option<String>,
}

impl Default for RecursiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            qname_minimization: RecursiveQnameMinimization::Relaxed,
            dnssec_validate: false,
            case_randomization: false,
            opportunistic_encryption: None,
            ipv6_mode: None,
            edns_payload_len: None,
            recursion_limit: None,
            ns_recursion_limit: None,
            ns_cache_size: None,
            response_cache_size: None,
            min_ttl_secs: None,
            max_ttl_secs: None,
            custom_root_hints: None,
            allow_server: None,
            deny_server: None,
            deny_answers: None,
            local_root_zone: None,
            aggressive_nsec: None,
            root_zone_url: None,
        }
    }
}

/// Snapshot of runtime counters for [`BuiltinRecursor`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RecursorStats {
    #[ts(type = "number")]
    pub queries_total: u64,
    #[ts(type = "number")]
    pub queries_succeeded: u64,
    #[ts(type = "number")]
    pub queries_nxdomain: u64,
    #[ts(type = "number")]
    pub queries_nodata: u64,
    #[ts(type = "number")]
    pub queries_dnssec_bogus: u64,
    #[ts(type = "number")]
    pub queries_timeout: u64,
    #[ts(type = "number")]
    pub queries_failed: u64,
    pub ipv6_active: bool,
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
}

/// Structured error returned by [`BuiltinRecursor::query_message`].
#[derive(Debug)]
pub enum RecursorQueryError {
    Timeout,
    DnssecBogus(String),
    Protocol(String),
    Upstream(String),
}

impl std::fmt::Display for RecursorQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("recursive resolution timed out"),
            Self::DnssecBogus(msg) => write!(f, "DNSSEC validation failed (bogus): {msg}"),
            Self::Protocol(msg) => f.write_str(msg),
            Self::Upstream(msg) => write!(f, "recursive resolution failed: {msg}"),
        }
    }
}

pub(crate) const ROOT_SERVERS: &[(&str, Ipv4Addr, Ipv6Addr)] = &[
    (
        "a.root-servers.net",
        Ipv4Addr::new(198, 41, 0, 4),
        Ipv6Addr::new(0x2001, 0x0503, 0xba3e, 0, 0, 0, 0x0002, 0x0030),
    ),
    (
        "b.root-servers.net",
        Ipv4Addr::new(170, 247, 170, 2),
        Ipv6Addr::new(0x2801, 0x01b8, 0x0010, 0, 0, 0, 0, 0x000b),
    ),
    (
        "c.root-servers.net",
        Ipv4Addr::new(192, 33, 4, 12),
        Ipv6Addr::new(0x2001, 0x0500, 0x0002, 0, 0, 0, 0, 0x000c),
    ),
    (
        "d.root-servers.net",
        Ipv4Addr::new(199, 7, 91, 13),
        Ipv6Addr::new(0x2001, 0x0500, 0x002d, 0, 0, 0, 0, 0x000d),
    ),
    (
        "e.root-servers.net",
        Ipv4Addr::new(192, 203, 230, 10),
        Ipv6Addr::new(0x2001, 0x0500, 0x00a8, 0, 0, 0, 0, 0x000e),
    ),
    (
        "f.root-servers.net",
        Ipv4Addr::new(192, 5, 5, 241),
        Ipv6Addr::new(0x2001, 0x0500, 0x002f, 0, 0, 0, 0, 0x000f),
    ),
    (
        "g.root-servers.net",
        Ipv4Addr::new(192, 112, 36, 4),
        Ipv6Addr::new(0x2001, 0x0500, 0x0012, 0, 0, 0, 0, 0x0d0d),
    ),
    (
        "h.root-servers.net",
        Ipv4Addr::new(198, 97, 190, 53),
        Ipv6Addr::new(0x2001, 0x0500, 0x0001, 0, 0, 0, 0, 0x0053),
    ),
    (
        "i.root-servers.net",
        Ipv4Addr::new(192, 36, 148, 17),
        Ipv6Addr::new(0x2001, 0x07fe, 0, 0, 0, 0, 0, 0x0053),
    ),
    (
        "j.root-servers.net",
        Ipv4Addr::new(192, 58, 128, 30),
        Ipv6Addr::new(0x2001, 0x0503, 0x0c27, 0, 0, 0, 0x0002, 0x0030),
    ),
    (
        "k.root-servers.net",
        Ipv4Addr::new(193, 0, 14, 129),
        Ipv6Addr::new(0x2001, 0x07fd, 0, 0, 0, 0, 0, 0x0001),
    ),
    (
        "l.root-servers.net",
        Ipv4Addr::new(199, 7, 83, 42),
        Ipv6Addr::new(0x2001, 0x0500, 0x009f, 0, 0, 0, 0, 0x0042),
    ),
    (
        "m.root-servers.net",
        Ipv4Addr::new(202, 12, 27, 33),
        Ipv6Addr::new(0x2001, 0x0dc3, 0, 0, 0, 0, 0, 0x0035),
    ),
];

/// Synchronous kernel routing-table probe to detect whether IPv6 egress is available.
fn detect_ipv6_egress() -> bool {
    let Ok(sock) = std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
    else {
        return false;
    };
    let a_root_v6 = SocketAddr::new(IpAddr::V6(ROOT_SERVERS[0].2), 53);
    sock.connect(a_root_v6).is_ok()
}

fn resolve_ip_family_flags(mode: RecursiveIpMode) -> (bool, bool) {
    match mode {
        RecursiveIpMode::Auto => (true, detect_ipv6_egress()),
        RecursiveIpMode::DualStack => (true, true),
        RecursiveIpMode::Ipv4Only => (true, false),
        RecursiveIpMode::Ipv6Only => (false, true),
    }
}

fn parse_ip_nets(raw: &[String], label: &str) -> Result<Vec<IpNet>> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let net = IpNet::from_str(trimmed).map_err(|e| {
            CoreError::Config(format!("invalid recursive {label} CIDR '{trimmed}': {e}"))
        })?;
        out.push(net);
    }
    Ok(out)
}

pub(super) fn build_root_hints(
    config: &RecursiveConfig,
    use_v4: bool,
    use_v6: bool,
) -> Result<Vec<IpAddr>> {
    if let Some(custom_hints) = config.custom_root_hints.as_ref().filter(|v| !v.is_empty()) {
        let mut ips = Vec::with_capacity(custom_hints.len());
        for entry in custom_hints {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip = IpAddr::from_str(trimmed).map_err(|e| {
                CoreError::Config(format!("invalid custom root hint IP '{trimmed}': {e}"))
            })?;
            if (ip.is_ipv4() && use_v4) || (ip.is_ipv6() && use_v6) {
                ips.push(ip);
            }
        }
        if ips.is_empty() {
            return Err(CoreError::Config(
                "custom_root_hints has no reachable IP matching the selected IPv4/IPv6 mode"
                    .to_string(),
            ));
        }
        return Ok(ips);
    }

    let mut ips = Vec::with_capacity(ROOT_SERVERS.len() * 2);
    for &(_, v4, v6) in ROOT_SERVERS {
        if use_v4 {
            ips.push(IpAddr::V4(v4));
        }
        if use_v6 {
            ips.push(IpAddr::V6(v6));
        }
    }
    Ok(ips)
}

pub(super) fn build_recursor_options(
    config: &RecursiveConfig,
    use_v4: bool,
    use_v6: bool,
    oe_state_path: Option<&PathBuf>,
) -> Result<RecursorOptions> {
    let mut options = RecursorOptions {
        case_randomization: config.case_randomization,
        qname_minimization: match config.qname_minimization {
            RecursiveQnameMinimization::Strict => QNameMinimization::Strict,
            RecursiveQnameMinimization::Relaxed => QNameMinimization::Relaxed,
        },
        edns_payload_len: config
            .edns_payload_len
            .unwrap_or(DEFAULT_EDNS_PAYLOAD_LEN)
            .clamp(512, 4096),
        recursion_limit: config
            .recursion_limit
            .unwrap_or(DEFAULT_RECURSION_LIMIT)
            .clamp(1, 64),
        ns_recursion_limit: config
            .ns_recursion_limit
            .unwrap_or(DEFAULT_NS_RECURSION_LIMIT)
            .clamp(1, 64),
        ns_cache_size: config
            .ns_cache_size
            .unwrap_or(DEFAULT_NS_CACHE_SIZE)
            .max(64),
        // Keep a compact internal recursor cache (default 4096) for intermediate NS/DNSSEC lookups.
        response_cache_size: config.response_cache_size.unwrap_or(4_096),
        opportunistic_encryption: if config.opportunistic_encryption.unwrap_or(false) {
            OpportunisticEncryption::Enabled {
                config: OpportunisticEncryptionConfig {
                    persistence: oe_state_path.map(|p| OpportunisticEncryptionPersistence {
                        path: p.clone(),
                        save_interval: Duration::from_secs(600),
                    }),
                    ..OpportunisticEncryptionConfig::default()
                },
            }
        } else {
            OpportunisticEncryption::Disabled
        },
        ..RecursorOptions::default()
    };

    if config.min_ttl_secs.is_some() || config.max_ttl_secs.is_some() {
        let mut resolver_opts = ResolverOpts::default();
        if let Some(min_ttl) = config.min_ttl_secs {
            let dur = Some(Duration::from_secs(u64::from(min_ttl)));
            resolver_opts.positive_min_ttl = dur;
            resolver_opts.negative_min_ttl = dur;
        }
        if let Some(max_ttl) = config.max_ttl_secs {
            let dur = Some(Duration::from_secs(u64::from(max_ttl)));
            resolver_opts.positive_max_ttl = dur;
            resolver_opts.negative_max_ttl = dur;
        }
        options.cache_policy = TtlConfig::from_opts(&resolver_opts);
    }

    if let Some(allow_raw) = config.allow_server.as_deref() {
        let allow_server = parse_ip_nets(allow_raw, "allow_server")?;
        if !allow_server.is_empty() {
            options.allow_server.extend(allow_server);
        }
    }

    if let Some(deny_raw) = config.deny_server.as_deref() {
        let deny_server = parse_ip_nets(deny_raw, "deny_server")?;
        if !deny_server.is_empty() {
            options.deny_server.extend(deny_server);
        }
    }
    if !use_v6 {
        options
            .deny_server
            .push(IpNet::new_assert(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0));
    }
    if !use_v4 {
        options
            .deny_server
            .push(IpNet::new_assert(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    }

    if let Some(deny_ans_raw) = config.deny_answers.as_deref() {
        let deny_answers = parse_ip_nets(deny_ans_raw, "deny_answers")?;
        if !deny_answers.is_empty() {
            options.deny_answers.extend(deny_answers);
        }
    }

    Ok(options)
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
use guard::{RecursorPair, RecursorReliabilityGuard};

/// Built-in iterative DNS resolver powered by `hickory_resolver::recursor::Recursor`.
pub struct BuiltinRecursor {
    primary: RecursorPair,
    v4_fallback: Option<RecursorPair>,
    timeout: Duration,
    dnssec_validate: bool,
    ipv6_active: bool,
    ntas: Arc<NtaList>,
    stats: RecursorCounters,
    guard: RecursorReliabilityGuard,
}

impl BuiltinRecursor {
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
        let ip_mode = config.ipv6_mode.unwrap_or(RecursiveIpMode::Auto);
        let (use_v4, use_v6) = resolve_ip_family_flags(ip_mode);
        let primary =
            RecursorPair::build(config, use_v4, use_v6, trust_anchors.clone(), oe_state_path)?;
        let auto_v6_fallback = ip_mode == RecursiveIpMode::Auto && use_v6;
        let v4_fallback = if auto_v6_fallback {
            RecursorPair::build(config, true, false, trust_anchors, oe_state_path).ok()
        } else {
            None
        };
        let has_v4_fallback = v4_fallback.is_some();

        Ok(Self {
            primary,
            v4_fallback,
            timeout: Duration::from_millis(timeout_ms.max(8_000)),
            dnssec_validate: config.dnssec_validate,
            ipv6_active: use_v6,
            ntas,
            stats: RecursorCounters::default(),
            guard: RecursorReliabilityGuard::new(has_v4_fallback),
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

    /// Returns a snapshot of runtime query counters for this recursor.
    pub fn stats(&self) -> RecursorStats {
        RecursorStats {
            queries_total: self.stats.queries_total.load(Ordering::Relaxed),
            queries_succeeded: self.stats.queries_succeeded.load(Ordering::Relaxed),
            queries_nxdomain: self.stats.queries_nxdomain.load(Ordering::Relaxed),
            queries_nodata: self.stats.queries_nodata.load(Ordering::Relaxed),
            queries_dnssec_bogus: self.stats.queries_dnssec_bogus.load(Ordering::Relaxed),
            queries_timeout: self.stats.queries_timeout.load(Ordering::Relaxed),
            queries_failed: self.stats.queries_failed.load(Ordering::Relaxed),
            ipv6_active: self.is_ipv6_active(),
        }
    }

    /// Resolves a parsed DNS request iteratively from the root hints, honoring client
    /// `DO` and `CD` bits as well as configured Negative Trust Anchors.
    pub async fn query_message(
        &self,
        request: &Message,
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

        if self.guard.is_zone_open(&fqdn_str) {
            self.stats.queries_timeout.fetch_add(1, Ordering::Relaxed);
            return Err(RecursorQueryError::Timeout);
        }

        let Some(_permit) = self.guard.acquire_permit().await else {
            self.stats.queries_failed.fetch_add(1, Ordering::Relaxed);
            return Err(RecursorQueryError::Upstream(
                "recursive concurrency budget exhausted".to_string(),
            ));
        };

        let query = Query::query(fqdn_name, question.query_type());
        let want_do = has_dnssec_ok(request);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let skip_validation = request.checking_disabled
            || (self.dnssec_validate && self.ntas.is_covered(&fqdn_str, now_unix));

        let pair = if self.guard.is_v6_suppressed() {
            self.v4_fallback.as_ref().unwrap_or(&self.primary)
        } else {
            &self.primary
        };
        let resolver = pair.select(skip_validation);

        let Ok(res) = tokio::time::timeout(
            self.timeout,
            resolver.resolve(query, Instant::now(), want_do),
        )
        .await
        else {
            self.guard.record_timeout(&fqdn_str);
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
                    self.guard.record_timeout(&fqdn_str);
                    self.stats.queries_timeout.fetch_add(1, Ordering::Relaxed);
                    return Err(RecursorQueryError::Timeout);
                }
                self.stats.queries_failed.fetch_add(1, Ordering::Relaxed);
                Err(RecursorQueryError::Upstream(err.to_string()))
            }
        }
    }

    /// Resolves a raw DNS wire query iteratively from the root hints.
    pub async fn query_raw(&self, query_bytes: &[u8]) -> Result<(Vec<u8>, String)> {
        let request =
            Message::from_vec(query_bytes).map_err(|e| CoreError::Protocol(e.to_string()))?;
        self.query_message(&request).await.map_err(|err| match err {
            RecursorQueryError::Protocol(msg) => CoreError::Protocol(msg),
            other => CoreError::Upstream(other.to_string()),
        })
    }
}

#[cfg(test)]
#[path = "recursor_tests.rs"]
mod tests;
