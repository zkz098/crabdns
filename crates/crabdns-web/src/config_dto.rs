use crabdns_core::{
    AcmeChallengeType, BlockMode, BlockedServicesConfig, CfCdnConfig, DnssecNta, RecursiveConfig,
    SafeSearchConfig, SplitDnsMatchMode, SplitDnsRule, StorageProfile, UpstreamGroup,
    UpstreamStrategy,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Serialize, Deserialize, TS)]
#[ts(export)]
#[allow(clippy::struct_excessive_bools)]
pub struct ConfigResponse {
    pub listen_dns: String,
    pub listen_web: String,
    pub listen_web_tls: Option<String>,
    pub listen_dot: Option<String>,
    pub listen_doq: Option<String>,
    pub listen_doh3: Option<String>,
    pub sni_client_id_hostnames: Vec<String>,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    pub data_dir: String,
    pub upstreams: Vec<String>,
    pub bootstrap_dns: Vec<String>,
    pub upstream_strategy: UpstreamStrategy,
    #[ts(type = "number")]
    pub cache_size: u64,
    pub optimistic_cache: bool,
    pub cache_min_ttl_secs: u32,
    pub cache_max_ttl_secs: u32,
    pub cache_prefetch_enabled: bool,
    pub cache_persist_enabled: bool,
    #[ts(type = "number")]
    pub upstream_timeout_ms: u64,
    #[ts(type = "number")]
    pub log_retention_hours: u64,
    #[ts(type = "number")]
    pub log_max_disk_mb: u64,
    pub block_mode: BlockMode,
    pub allow_cidrs: Vec<String>,
    pub deny_cidrs: Vec<String>,
    pub rate_limit_qps: u32,
    pub web_auth_enabled: bool,
    pub web_username: String,
    pub split_dns: Vec<SplitDnsRule>,
    pub upstream_groups: Vec<UpstreamGroup>,
    pub split_dns_match_mode: SplitDnsMatchMode,
    pub split_dns_before_client_upstreams: bool,
    #[ts(type = "number")]
    pub split_dns_refresh_interval_secs: u64,
    pub cname_cloaking_blocking: bool,
    pub doh_enabled: bool,
    pub allow_private_subscriptions: bool,
    pub ecs_enabled: bool,
    pub ecs_custom_ip: Option<String>,
    pub ecs_ipv4_prefix: u8,
    pub ecs_ipv6_prefix: u8,
    pub dnssec_enabled: bool,
    pub dnssec_trust_anchors: Vec<String>,
    pub dnssec_ntas: Vec<DnssecNta>,
    pub hosts_enabled: bool,
    pub hosts_path: Option<String>,
    pub dhcp_leases_enabled: bool,
    pub dhcp_leases_path: Option<String>,
    pub dhcp_leases_forward_enabled: bool,
    pub dhcp_leases_domain: String,
    pub mdns_enabled: bool,
    pub llmnr_enabled: bool,
    pub private_ptr_enabled: bool,
    pub private_ptr_upstreams: Vec<String>,
    pub block_local_domains: bool,
    pub suppress_local_domain_logs: bool,
    pub ddr_enabled: bool,
    pub ddr_hostname: Option<String>,
    pub dns_rebinding_protection: bool,
    pub block_any_queries: bool,
    pub trusted_proxies: Vec<String>,
    pub trusted_forwarders: Vec<String>,
    pub rdns_enabled: bool,
    pub safesearch: SafeSearchConfig,
    pub blocked_services: BlockedServicesConfig,
    pub dns64_enabled: bool,
    pub dns64_prefixes: Vec<String>,
    pub svcb_strip_ech: bool,
    pub svcb_strip_hints: bool,
    pub ede_enabled: bool,
    pub dns_cookies_enabled: bool,
    pub dns_cookies_require_valid: bool,
    pub max_udp_payload_size: u16,
    pub rrl_enabled: bool,
    pub rrl_responses_per_second: u32,
    pub rrl_slip: u32,
    #[ts(type = "number")]
    pub rrl_window_secs: u64,
    pub acme_enabled: bool,
    pub acme_domains: Vec<String>,
    pub acme_email: Option<String>,
    pub acme_directory_url: String,
    pub acme_challenge_type: AcmeChallengeType,
    pub acme_http_listen: Option<String>,
    pub acme_renew_before_days: u32,
    pub acme_cf_api_token: Option<String>,
    pub acme_cf_zone_id: Option<String>,
    pub acme_dnspod_secret_id: Option<String>,
    pub acme_dnspod_secret_key: Option<String>,
    pub cf_cdn: CfCdnConfig,
    pub storage_profile: StorageProfile,
    #[ts(type = "number")]
    pub disk_min_free_mb: u64,
    pub serve_stale_enabled: bool,
    pub dnssec_strict_clock: bool,
    pub dnssec_auto_rollover: bool,
    pub recursive: RecursiveConfig,
    #[ts(type = "number")]
    pub client_inactive_retention_days: u64,
    #[ts(type = "number")]
    pub config_backup_retention_days: u64,
    #[ts(type = "number")]
    pub config_backup_max_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
#[allow(clippy::struct_excessive_bools)]
pub struct ConfigUpdatePayload {
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub bootstrap_dns: Option<Vec<String>>,
    #[serde(default)]
    pub upstream_strategy: Option<UpstreamStrategy>,
    #[ts(type = "number")]
    pub cache_size: u64,
    pub optimistic_cache: bool,
    #[serde(default)]
    pub cache_min_ttl_secs: Option<u32>,
    #[serde(default)]
    pub cache_max_ttl_secs: Option<u32>,
    #[serde(default)]
    pub cache_prefetch_enabled: Option<bool>,
    #[serde(default)]
    pub cache_persist_enabled: Option<bool>,
    #[ts(type = "number")]
    pub upstream_timeout_ms: u64,
    #[ts(type = "number")]
    pub log_retention_hours: u64,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub log_max_disk_mb: Option<u64>,
    #[serde(default)]
    pub block_mode: Option<BlockMode>,
    #[serde(default)]
    pub allow_cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub deny_cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub rate_limit_qps: Option<u32>,
    #[serde(default)]
    pub split_dns: Option<Vec<SplitDnsRule>>,
    #[serde(default)]
    pub upstream_groups: Option<Vec<UpstreamGroup>>,
    #[serde(default)]
    pub split_dns_match_mode: Option<SplitDnsMatchMode>,
    #[serde(default)]
    pub split_dns_before_client_upstreams: Option<bool>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub split_dns_refresh_interval_secs: Option<u64>,
    #[serde(default)]
    pub cname_cloaking_blocking: Option<bool>,
    #[serde(default)]
    pub doh_enabled: Option<bool>,
    #[serde(default)]
    pub allow_private_subscriptions: Option<bool>,
    #[serde(default)]
    pub ecs_enabled: Option<bool>,
    #[serde(default)]
    pub ecs_custom_ip: Option<String>,
    #[serde(default)]
    pub ecs_ipv4_prefix: Option<u8>,
    #[serde(default)]
    pub ecs_ipv6_prefix: Option<u8>,
    #[serde(default)]
    pub dnssec_enabled: Option<bool>,
    #[serde(default)]
    pub dnssec_trust_anchors: Option<Vec<String>>,
    #[serde(default)]
    pub dnssec_ntas: Option<Vec<DnssecNta>>,
    #[serde(default)]
    pub hosts_enabled: Option<bool>,
    #[serde(default)]
    pub hosts_path: Option<String>,
    #[serde(default)]
    pub dhcp_leases_enabled: Option<bool>,
    #[serde(default)]
    pub dhcp_leases_path: Option<String>,
    #[serde(default)]
    pub dhcp_leases_forward_enabled: Option<bool>,
    #[serde(default)]
    pub dhcp_leases_domain: Option<String>,
    #[serde(default)]
    pub mdns_enabled: Option<bool>,
    #[serde(default)]
    pub llmnr_enabled: Option<bool>,
    #[serde(default)]
    pub sni_client_id_hostnames: Option<Vec<String>>,
    #[serde(default)]
    pub private_ptr_enabled: Option<bool>,
    #[serde(default)]
    pub private_ptr_upstreams: Option<Vec<String>>,
    #[serde(default)]
    pub block_local_domains: Option<bool>,
    #[serde(default)]
    pub suppress_local_domain_logs: Option<bool>,
    #[serde(default)]
    pub ddr_enabled: Option<bool>,
    #[serde(default)]
    pub ddr_hostname: Option<String>,
    #[serde(default)]
    pub dns_rebinding_protection: Option<bool>,
    #[serde(default)]
    pub block_any_queries: Option<bool>,
    #[serde(default)]
    pub trusted_proxies: Option<Vec<String>>,
    #[serde(default)]
    pub trusted_forwarders: Option<Vec<String>>,
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    #[serde(default)]
    pub tls_key_path: Option<String>,
    #[serde(default)]
    pub rdns_enabled: Option<bool>,
    #[serde(default)]
    pub safesearch: Option<SafeSearchConfig>,
    #[serde(default)]
    pub blocked_services: Option<BlockedServicesConfig>,
    #[serde(default)]
    pub dns64_enabled: Option<bool>,
    #[serde(default)]
    pub dns64_prefixes: Option<Vec<String>>,
    #[serde(default)]
    pub svcb_strip_ech: Option<bool>,
    #[serde(default)]
    pub svcb_strip_hints: Option<bool>,
    #[serde(default)]
    pub ede_enabled: Option<bool>,
    #[serde(default)]
    pub dns_cookies_enabled: Option<bool>,
    #[serde(default)]
    pub dns_cookies_require_valid: Option<bool>,
    #[serde(default)]
    pub max_udp_payload_size: Option<u16>,
    #[serde(default)]
    pub rrl_enabled: Option<bool>,
    #[serde(default)]
    pub rrl_responses_per_second: Option<u32>,
    #[serde(default)]
    pub rrl_slip: Option<u32>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub rrl_window_secs: Option<u64>,
    #[serde(default)]
    pub acme_enabled: Option<bool>,
    #[serde(default)]
    pub acme_domains: Option<Vec<String>>,
    #[serde(default)]
    pub acme_email: Option<String>,
    #[serde(default)]
    pub acme_directory_url: Option<String>,
    #[serde(default)]
    pub acme_challenge_type: Option<AcmeChallengeType>,
    #[serde(default)]
    pub acme_http_listen: Option<String>,
    #[serde(default)]
    pub acme_renew_before_days: Option<u32>,
    #[serde(default)]
    pub acme_cf_api_token: Option<String>,
    #[serde(default)]
    pub acme_cf_zone_id: Option<String>,
    #[serde(default)]
    pub acme_dnspod_secret_id: Option<String>,
    #[serde(default)]
    pub acme_dnspod_secret_key: Option<String>,
    #[serde(default)]
    pub cf_cdn: Option<CfCdnConfig>,
    #[serde(default)]
    pub storage_profile: Option<StorageProfile>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub disk_min_free_mb: Option<u64>,
    #[serde(default)]
    pub serve_stale_enabled: Option<bool>,
    #[serde(default)]
    pub dnssec_strict_clock: Option<bool>,
    #[serde(default)]
    pub dnssec_auto_rollover: Option<bool>,
    #[serde(default)]
    pub recursive: Option<RecursiveConfig>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub client_inactive_retention_days: Option<u64>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub config_backup_retention_days: Option<u64>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub config_backup_max_count: Option<u64>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub confirm_timeout_secs: Option<u64>,
}
