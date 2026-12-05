pub mod acl;
pub mod blocked_services;
pub mod cache;
pub mod cf_cdn;
mod cf_cdn_probe;
pub mod clients;
mod clock;
pub mod config;
pub mod config_types;
pub mod cookies;
pub mod device_names;
pub mod dns64;
pub mod dnssec;
pub mod dnssec_anchors;
mod dnssec_nsec;
pub mod edns;
pub mod error;
pub mod filter;
pub mod filter_rules;
mod filter_trie;
pub mod ip_set;
pub mod lan;
pub mod llmnr;
pub mod local_root;
pub mod mdns;
pub mod neighbor;
mod nsec3_cache;
pub mod nsec_cache;
pub mod pipeline;
mod pipeline_cache;
mod pipeline_exec;
mod pipeline_fast;
mod pipeline_local;
mod pipeline_post;
mod pipeline_types;
pub mod recursor;
pub mod recursor_probe;
pub mod rrl;
pub mod safesearch;
pub mod security;
pub mod singleflight;
pub mod split_dns;
pub mod split_dns_config;
mod split_dns_exec;
mod split_dns_trie;
pub mod svcb;
pub mod upstream;
mod upstream_bootstrap;
pub mod upstream_groups;
mod upstream_health;
mod upstream_mux_pool;
pub mod upstream_probe;
mod upstream_probe_wire;
mod upstream_proxy;
mod upstream_transport;
pub mod wire;
pub mod wire_fast;

pub use acl::{AccessController, AclDecision, IpNet};
pub use blocked_services::{
    BlockedServiceInfo, BlockedServicesConfig, BlockedServicesMatcher, list_blocked_services,
    normalize_service_ids,
};
pub use cache::{CacheHit, CacheStats, DnsCache, PersistedCacheEntry};
pub use cf_cdn::{CfCdnConfig, CfCdnManager, CfCdnStatus, CfCdnTestPhase, CfSpeedTestNode};
pub use clients::{
    ClientGroup, ClientNameResolver, ClientProfile, ClientRegistry, ParsedClientIdentifier,
    ResolvedClientPolicy, ip_to_ptr_domain, validate_client_id, validate_client_identifier,
};
pub use config::{
    AcmeChallengeType, BlockMode, BootstrapConfig, CompiledUpstreamPolicy, Config, ResponseIpRule,
    RuntimeConfig, SplitDnsMatchMode, SplitDnsRule, StorageProfile, UpstreamGroup, UpstreamPolicy,
    UpstreamStrategy,
};
pub use cookies::{CookieCheck, DnsCookieEngine};
pub use device_names::{
    DEFAULT_DHCP_LEASES_PATH, DhcpLeaseTable, OPENWRT_DHCP_LEASES_PATH, default_dhcp_leases_path,
    resolve_dhcp_leases_path,
};
pub use dns64::{DEFAULT_DNS64_PREFIX, Dns64Config, Dns64Prefix};
pub use dnssec::{DnssecValidator, ValidationOutcome};
pub use dnssec_anchors::{DnssecNta, load_trust_anchors_from_file, parse_trust_anchors};
pub use edns::{DEFAULT_MAX_UDP_PAYLOAD, EcsConfig};
pub use error::{CoreError, Result, format_error_chain};
pub use filter::{FilterAction, FilterDecision, FilterEngine, FilterStats};
pub use filter_rules::{
    DnsRewriteEntry, DnsRewriteKind, FilterQueryContext, RewriteAction, validate_dns_rewrite,
};
pub use lan::{DdrConfig, HostsMatch, HostsTable, PrivatePtrRouter};
pub use llmnr::LlmnrNameResolver;
pub use local_root::{
    DEFAULT_ROOT_ZONE_URL, LOCAL_ROOT_UPSTREAM_LABEL, LocalRootStats, LocalRootZone,
    RootZoneDownloadProgress, fetch_and_store_root_zone, fetch_and_store_root_zone_axfr,
    fetch_and_store_root_zone_with_anchors, fetch_and_store_root_zone_with_bootstrap,
    fetch_and_store_root_zone_with_progress, load_root_zone_from_path_verified,
};
pub use mdns::MdnsNameResolver;
pub use neighbor::{NeighborTable, PROC_NET_ARP_PATH, normalize_mac};
pub use nsec_cache::{AggressiveNsecCache, NSEC_CACHE_UPSTREAM_LABEL, NsecCacheStats};
pub use pipeline::{
    DnsPipeline, LatencyHistogramSnapshot, PipelineRuntimeMetrics, QueryContext, QueryEvent,
    QueryOutcome, QueryProtocol,
};
pub use pipeline_fast::UdpFastOutcome;
pub use recursor::{
    BuiltinRecursor, RECURSIVE_UPSTREAM_LABEL, RecursiveConfig, RecursiveIpMode,
    RecursiveQnameMinimization, RecursorQueryError, RecursorStats,
};
pub use recursor_probe::{RootProbeReport, RootServerProbeResult, probe_root_servers};
pub use rrl::{ResponseRateLimiter, RrlCategory, RrlConfig, RrlDecision};
pub use safesearch::SafeSearchConfig;
pub use split_dns::SplitUpstreamRouter;
pub use svcb::SvcbSanitizeOptions;
pub use upstream::{UpstreamPool, UpstreamStatus};
pub use upstream_groups::UpstreamGroupRegistry;
pub use upstream_probe::{UpstreamCapabilities, UpstreamProtocol, probe_upstreams};
pub use wire::build_raw_formerr;

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their canonical IPv4 form.
#[must_use]
pub const fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
    }
}

/// Normalizes the IP address inside a [`std::net::SocketAddr`] using [`normalize_ip`].
#[must_use]
pub const fn normalize_socket_addr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    std::net::SocketAddr::new(normalize_ip(addr.ip()), addr.port())
}
