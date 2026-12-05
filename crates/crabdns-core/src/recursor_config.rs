use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use hickory_resolver::TtlConfig;
use hickory_resolver::config::{
    OpportunisticEncryption, OpportunisticEncryptionConfig, OpportunisticEncryptionPersistence,
    ResolverOpts,
};
use hickory_resolver::recursor::{QNameMinimization, RecursorOptions};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error::{CoreError, Result};

const DEFAULT_EDNS_PAYLOAD_LEN: u16 = 1232;
const DEFAULT_RECURSION_LIMIT: u8 = 24;
const DEFAULT_NS_RECURSION_LIMIT: u8 = 24;
const DEFAULT_NS_CACHE_SIZE: usize = 4_096;
const DEFAULT_RESPONSE_CACHE_SIZE: u64 = 16_384;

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
    /// Internal recursor response cache capacity (default: 16384).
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
    /// Optional local file path for loading the RFC 8806 root zone (useful for offline environments).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub root_zone_path: Option<String>,
    /// Optional DNS AXFR server addresses (e.g. `lax.xfr.dns.icann.org:53`) for RFC 8806 root zone sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub root_zone_xfr_servers: Option<Vec<String>>,
    /// Disable outbound network sync for RFC 8806 root zone and only use local/cached files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub root_zone_offline: Option<bool>,
    /// Maximum concurrent in-flight recursive queries (default: 128, range: 16..=4096).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub max_inflight: Option<usize>,
    /// Maximum wait time in milliseconds to acquire a recursive concurrency permit (default: 500).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    #[ts(type = "number | null")]
    pub permit_wait_ms: Option<u64>,
    /// Consecutive zone failures before opening the zone circuit breaker (default: 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub zone_failure_threshold: Option<u8>,
    /// Duration in seconds a tripped zone circuit breaker stays open (default: 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    #[ts(type = "number | null")]
    pub zone_open_secs: Option<u64>,
    /// Consecutive global timeouts before suppressing IPv6 in `Auto` mode (default: 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub v6_timeout_threshold: Option<u32>,
    /// Duration in seconds to suppress IPv6 after consecutive timeouts (default: 300).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    #[ts(type = "number | null")]
    pub v6_suppress_secs: Option<u64>,
    /// Fall back to configured encrypted/relay upstreams if recursive resolution fails due to network/timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub relay_fallback_on_failure: Option<bool>,
    /// Enable background startup warm-up of root and common TLD delegations (default: true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub warmup_enabled: Option<bool>,
    /// Additional domains to warm up on recursive startup/reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub warmup_domains: Option<Vec<String>>,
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
            root_zone_path: None,
            root_zone_xfr_servers: None,
            root_zone_offline: None,
            max_inflight: None,
            permit_wait_ms: None,
            zone_failure_threshold: None,
            zone_open_secs: None,
            v6_timeout_threshold: None,
            v6_suppress_secs: None,
            relay_fallback_on_failure: None,
            warmup_enabled: None,
            warmup_domains: None,
        }
    }
}

/// Snapshot of runtime counters for [`super::BuiltinRecursor`].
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
    pub v6_suppressed: bool,
    #[ts(type = "number")]
    pub v6_suppress_remaining_secs: u64,
    #[ts(type = "number")]
    pub v4_fallback_queries: u64,
    #[ts(type = "number")]
    pub nta_bypass_count: u64,
    #[ts(type = "number")]
    pub relay_fallback_triggered: u64,
    #[ts(type = "number")]
    pub relay_fallback_succeeded: u64,
    pub avg_latency_ms: Option<f64>,
    pub active_inflight: usize,
    pub open_zones_count: usize,
    #[ts(type = "number")]
    pub circuit_breaker_rejects: u64,
    #[ts(type = "number")]
    pub concurrency_rejects: u64,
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

pub(super) fn resolve_ip_family_flags(mode: RecursiveIpMode) -> (bool, bool) {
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

pub(crate) fn build_root_hints(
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

pub(crate) fn build_recursor_options(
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
        response_cache_size: config
            .response_cache_size
            .unwrap_or(DEFAULT_RESPONSE_CACHE_SIZE),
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
