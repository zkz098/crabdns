use crabdns_core::{
    AccessController, ClientRegistry, Config, DdrConfig, DhcpLeaseTable, EcsConfig, HostsTable,
    PrivatePtrRouter, SplitUpstreamRouter, UpstreamGroupRegistry, UpstreamPool,
};

use crate::config_api::{ConfigResponse, ConfigUpdatePayload};
use crate::{RouterState, warn_err};

pub(crate) struct CompiledRuntime {
    pub(crate) acl: AccessController,
    pub(crate) ecs: EcsConfig,
    pub(crate) upstream: UpstreamPool,
    pub(crate) upstream_groups: UpstreamGroupRegistry,
    pub(crate) split_dns: SplitUpstreamRouter,
    pub(crate) private_ptr: PrivatePtrRouter,
    pub(crate) clients: ClientRegistry,
}

impl From<&Config> for ConfigResponse {
    fn from(cfg: &Config) -> Self {
        Self {
            listen_dns: cfg.bootstrap.listen_dns.to_string(),
            listen_web: cfg.bootstrap.listen_web.to_string(),
            listen_web_tls: cfg.bootstrap.listen_web_tls.map(|addr| addr.to_string()),
            listen_dot: cfg.bootstrap.listen_dot.map(|addr| addr.to_string()),
            listen_doq: cfg.bootstrap.listen_doq.map(|addr| addr.to_string()),
            listen_doh3: cfg.bootstrap.listen_doh3.map(|addr| addr.to_string()),
            sni_client_id_hostnames: cfg.sni_client_id_hostnames.clone(),
            tls_cert_path: cfg.tls_cert_path.as_ref().map(|p| p.display().to_string()),
            tls_key_path: cfg.tls_key_path.as_ref().map(|p| p.display().to_string()),
            data_dir: cfg.bootstrap.data_dir.display().to_string(),
            upstreams: cfg.upstreams.clone(),
            bootstrap_dns: cfg.bootstrap_dns.clone(),
            upstream_strategy: cfg.upstream_strategy,
            cache_size: cfg.cache_size,
            optimistic_cache: cfg.optimistic_cache,
            cache_min_ttl_secs: cfg.cache_min_ttl_secs,
            cache_max_ttl_secs: cfg.cache_max_ttl_secs,
            cache_prefetch_enabled: cfg.cache_prefetch_enabled,
            cache_persist_enabled: cfg.cache_persist_enabled,
            upstream_timeout_ms: cfg.upstream_timeout_ms,
            log_retention_hours: cfg.log_retention_hours,
            log_max_disk_mb: cfg.log_max_disk_mb,
            block_mode: cfg.block_mode,
            allow_cidrs: cfg.allow_cidrs.clone(),
            deny_cidrs: cfg.deny_cidrs.clone(),
            rate_limit_qps: cfg.rate_limit_qps,
            web_auth_enabled: cfg.web_auth_enabled,
            web_username: cfg.web_username.clone(),
            split_dns: cfg.split_dns.clone(),
            upstream_groups: cfg.upstream_groups.clone(),
            split_dns_match_mode: cfg.split_dns_match_mode,
            split_dns_before_client_upstreams: cfg.split_dns_before_client_upstreams,
            split_dns_refresh_interval_secs: cfg.split_dns_refresh_interval_secs,
            cname_cloaking_blocking: cfg.cname_cloaking_blocking,
            doh_enabled: cfg.doh_enabled,
            allow_private_subscriptions: cfg.allow_private_subscriptions,
            ecs_enabled: cfg.ecs_enabled,
            ecs_custom_ip: cfg.ecs_custom_ip.clone(),
            ecs_ipv4_prefix: cfg.ecs_ipv4_prefix,
            ecs_ipv6_prefix: cfg.ecs_ipv6_prefix,
            dnssec_enabled: cfg.dnssec_enabled,
            dnssec_trust_anchors: cfg.dnssec_trust_anchors.clone(),
            dnssec_ntas: cfg.dnssec_ntas.clone(),
            hosts_enabled: cfg.hosts_enabled,
            hosts_path: cfg.hosts_path.clone(),
            dhcp_leases_enabled: cfg.dhcp_leases_enabled,
            dhcp_leases_path: cfg.dhcp_leases_path.clone(),
            dhcp_leases_forward_enabled: cfg.dhcp_leases_forward_enabled,
            dhcp_leases_domain: cfg.dhcp_leases_domain.clone(),
            mdns_enabled: cfg.mdns_enabled,
            llmnr_enabled: cfg.llmnr_enabled,
            private_ptr_enabled: cfg.private_ptr_enabled,
            private_ptr_upstreams: cfg.private_ptr_upstreams.clone(),
            block_local_domains: cfg.block_local_domains,
            suppress_local_domain_logs: cfg.suppress_local_domain_logs,
            ddr_enabled: cfg.ddr_enabled,
            ddr_hostname: cfg.ddr_hostname.clone(),
            dns_rebinding_protection: cfg.dns_rebinding_protection,
            block_any_queries: cfg.block_any_queries,
            trusted_proxies: cfg.trusted_proxies.clone(),
            trusted_forwarders: cfg.trusted_forwarders.clone(),
            rdns_enabled: cfg.rdns_enabled,
            safesearch: cfg.safesearch.clone(),
            blocked_services: cfg.blocked_services.clone(),
            dns64_enabled: cfg.dns64_enabled,
            dns64_prefixes: cfg.dns64_prefixes.clone(),
            svcb_strip_ech: cfg.svcb_strip_ech,
            svcb_strip_hints: cfg.svcb_strip_hints,
            ede_enabled: cfg.ede_enabled,
            dns_cookies_enabled: cfg.dns_cookies_enabled,
            dns_cookies_require_valid: cfg.dns_cookies_require_valid,
            max_udp_payload_size: cfg.max_udp_payload_size,
            rrl_enabled: cfg.rrl_enabled,
            rrl_responses_per_second: cfg.rrl_responses_per_second,
            rrl_slip: cfg.rrl_slip,
            rrl_window_secs: cfg.rrl_window_secs,
            acme_enabled: cfg.acme_enabled,
            acme_domains: cfg.acme_domains.clone(),
            acme_email: cfg.acme_email.clone(),
            acme_directory_url: cfg.acme_directory_url.clone(),
            acme_challenge_type: cfg.acme_challenge_type,
            acme_http_listen: cfg.acme_http_listen.map(|addr| addr.to_string()),
            acme_renew_before_days: cfg.acme_renew_before_days,
            acme_cf_api_token: cfg.acme_cf_api_token.clone(),
            acme_cf_zone_id: cfg.acme_cf_zone_id.clone(),
            acme_dnspod_secret_id: cfg.acme_dnspod_secret_id.clone(),
            acme_dnspod_secret_key: cfg.acme_dnspod_secret_key.clone(),
            cf_cdn: cfg.cf_cdn.clone(),
            storage_profile: cfg.storage_profile,
            disk_min_free_mb: cfg.disk_min_free_mb,
            serve_stale_enabled: cfg.serve_stale_enabled,
            dnssec_strict_clock: cfg.dnssec_strict_clock,
            dnssec_auto_rollover: cfg.dnssec_auto_rollover,
            recursive: cfg.recursive.clone(),
            client_inactive_retention_days: cfg.client_inactive_retention_days,
            config_backup_retention_days: cfg.config_backup_retention_days,
            config_backup_max_count: cfg.config_backup_max_count,
        }
    }
}

pub(crate) fn config_to_update_payload(cfg: &Config) -> ConfigUpdatePayload {
    ConfigUpdatePayload {
        upstreams: cfg.upstreams.clone(),
        bootstrap_dns: Some(cfg.bootstrap_dns.clone()),
        upstream_strategy: Some(cfg.upstream_strategy),
        cache_size: cfg.cache_size,
        optimistic_cache: cfg.optimistic_cache,
        cache_min_ttl_secs: Some(cfg.cache_min_ttl_secs),
        cache_max_ttl_secs: Some(cfg.cache_max_ttl_secs),
        cache_prefetch_enabled: Some(cfg.cache_prefetch_enabled),
        cache_persist_enabled: Some(cfg.cache_persist_enabled),
        upstream_timeout_ms: cfg.upstream_timeout_ms,
        log_retention_hours: cfg.log_retention_hours,
        log_max_disk_mb: Some(cfg.log_max_disk_mb),
        block_mode: Some(cfg.block_mode),
        allow_cidrs: Some(cfg.allow_cidrs.clone()),
        deny_cidrs: Some(cfg.deny_cidrs.clone()),
        rate_limit_qps: Some(cfg.rate_limit_qps),
        split_dns: Some(cfg.split_dns.clone()),
        upstream_groups: Some(cfg.upstream_groups.clone()),
        split_dns_match_mode: Some(cfg.split_dns_match_mode),
        split_dns_before_client_upstreams: Some(cfg.split_dns_before_client_upstreams),
        split_dns_refresh_interval_secs: Some(cfg.split_dns_refresh_interval_secs),
        cname_cloaking_blocking: Some(cfg.cname_cloaking_blocking),
        doh_enabled: Some(cfg.doh_enabled),
        allow_private_subscriptions: Some(cfg.allow_private_subscriptions),
        ecs_enabled: Some(cfg.ecs_enabled),
        ecs_custom_ip: cfg.ecs_custom_ip.clone(),
        ecs_ipv4_prefix: Some(cfg.ecs_ipv4_prefix),
        ecs_ipv6_prefix: Some(cfg.ecs_ipv6_prefix),
        dnssec_enabled: Some(cfg.dnssec_enabled),
        dnssec_trust_anchors: Some(cfg.dnssec_trust_anchors.clone()),
        dnssec_ntas: Some(cfg.dnssec_ntas.clone()),
        hosts_enabled: Some(cfg.hosts_enabled),
        hosts_path: cfg.hosts_path.clone(),
        dhcp_leases_enabled: Some(cfg.dhcp_leases_enabled),
        dhcp_leases_path: cfg.dhcp_leases_path.clone(),
        dhcp_leases_forward_enabled: Some(cfg.dhcp_leases_forward_enabled),
        dhcp_leases_domain: Some(cfg.dhcp_leases_domain.clone()),
        mdns_enabled: Some(cfg.mdns_enabled),
        llmnr_enabled: Some(cfg.llmnr_enabled),
        sni_client_id_hostnames: Some(cfg.sni_client_id_hostnames.clone()),
        private_ptr_enabled: Some(cfg.private_ptr_enabled),
        private_ptr_upstreams: Some(cfg.private_ptr_upstreams.clone()),
        block_local_domains: Some(cfg.block_local_domains),
        suppress_local_domain_logs: Some(cfg.suppress_local_domain_logs),
        ddr_enabled: Some(cfg.ddr_enabled),
        ddr_hostname: cfg.ddr_hostname.clone(),
        dns_rebinding_protection: Some(cfg.dns_rebinding_protection),
        block_any_queries: Some(cfg.block_any_queries),
        trusted_proxies: Some(cfg.trusted_proxies.clone()),
        trusted_forwarders: Some(cfg.trusted_forwarders.clone()),
        tls_cert_path: cfg.tls_cert_path.as_ref().map(|p| p.display().to_string()),
        tls_key_path: cfg.tls_key_path.as_ref().map(|p| p.display().to_string()),
        rdns_enabled: Some(cfg.rdns_enabled),
        safesearch: Some(cfg.safesearch.clone()),
        blocked_services: Some(cfg.blocked_services.clone()),
        dns64_enabled: Some(cfg.dns64_enabled),
        dns64_prefixes: Some(cfg.dns64_prefixes.clone()),
        svcb_strip_ech: Some(cfg.svcb_strip_ech),
        svcb_strip_hints: Some(cfg.svcb_strip_hints),
        ede_enabled: Some(cfg.ede_enabled),
        dns_cookies_enabled: Some(cfg.dns_cookies_enabled),
        dns_cookies_require_valid: Some(cfg.dns_cookies_require_valid),
        max_udp_payload_size: Some(cfg.max_udp_payload_size),
        rrl_enabled: Some(cfg.rrl_enabled),
        rrl_responses_per_second: Some(cfg.rrl_responses_per_second),
        rrl_slip: Some(cfg.rrl_slip),
        rrl_window_secs: Some(cfg.rrl_window_secs),
        acme_enabled: Some(cfg.acme_enabled),
        acme_domains: Some(cfg.acme_domains.clone()),
        acme_email: cfg.acme_email.clone(),
        acme_directory_url: Some(cfg.acme_directory_url.clone()),
        acme_challenge_type: Some(cfg.acme_challenge_type),
        acme_http_listen: cfg.acme_http_listen.map(|a| a.to_string()),
        acme_renew_before_days: Some(cfg.acme_renew_before_days),
        acme_cf_api_token: cfg.acme_cf_api_token.clone(),
        acme_cf_zone_id: cfg.acme_cf_zone_id.clone(),
        acme_dnspod_secret_id: cfg.acme_dnspod_secret_id.clone(),
        acme_dnspod_secret_key: cfg.acme_dnspod_secret_key.clone(),
        cf_cdn: Some(cfg.cf_cdn.clone()),
        storage_profile: Some(cfg.storage_profile),
        disk_min_free_mb: Some(cfg.disk_min_free_mb),
        serve_stale_enabled: Some(cfg.serve_stale_enabled),
        dnssec_strict_clock: Some(cfg.dnssec_strict_clock),
        dnssec_auto_rollover: Some(cfg.dnssec_auto_rollover),
        recursive: Some(cfg.recursive.clone()),
        client_inactive_retention_days: Some(cfg.client_inactive_retention_days),
        config_backup_retention_days: Some(cfg.config_backup_retention_days),
        config_backup_max_count: Some(cfg.config_backup_max_count),
        confirm_timeout_secs: None,
    }
}

pub(crate) fn apply_compiled_to_pipeline(
    state: &RouterState,
    current: &Config,
    next: &Config,
    compiled: CompiledRuntime,
    hosts_table_opt: Option<HostsTable>,
    dhcp_table_opt: Option<DhcpLeaseTable>,
) {
    let pipe = &state.app.pipeline;
    pipe.swap_acl(compiled.acl);
    pipe.swap_ecs(compiled.ecs);
    pipe.swap_upstream(compiled.upstream);
    pipe.swap_upstream_groups(compiled.upstream_groups);
    pipe.set_split_dns_before_client_upstreams(next.split_dns_before_client_upstreams);
    pipe.swap_split_dns(compiled.split_dns);
    pipe.swap_private_ptr(compiled.private_ptr);
    pipe.swap_clients(compiled.clients);
    if let Some(table) = hosts_table_opt {
        pipe.reload_hosts_table(table);
    }
    if let Some(dhcp_table) = dhcp_table_opt {
        pipe.reload_dhcp_leases_table(dhcp_table);
    }
    pipe.set_block_mode(next.block_mode);
    pipe.set_cname_cloaking(next.cname_cloaking_blocking);
    pipe.set_dnssec_enabled(next.dnssec_enabled);
    pipe.dnssec_validator()
        .set_strict_clock(next.dnssec_strict_clock);
    pipe.dnssec_validator()
        .set_auto_rollover(next.dnssec_auto_rollover);
    pipe.set_serve_stale_enabled(next.serve_stale_enabled);
    warn_err(
        pipe.reload_dnssec_anchors(&next.dnssec_trust_anchors, &next.dnssec_ntas),
        "failed to reload DNSSEC anchors from backup",
    );
    pipe.set_hosts_enabled(next.hosts_enabled);
    pipe.set_dhcp_leases_enabled(next.dhcp_leases_enabled);
    pipe.set_dhcp_leases_forward(
        next.dhcp_leases_forward_enabled,
        next.dhcp_leases_domain.clone(),
    );
    pipe.set_mdns_enabled(next.mdns_enabled);
    pipe.set_llmnr_enabled(next.llmnr_enabled);
    pipe.set_dns_rebinding_protection(next.dns_rebinding_protection);
    pipe.set_block_any_queries(next.block_any_queries);
    pipe.set_block_local_domains(next.block_local_domains);
    pipe.set_suppress_local_domain_logs(next.suppress_local_domain_logs);
    pipe.set_rdns_enabled(next.rdns_enabled);
    pipe.set_safesearch(next.safesearch.clone());
    pipe.set_blocked_services(next.blocked_services.clone());
    if let Err(err) = pipe.set_recursive_for_config(next) {
        tracing::warn!(error = %err, "failed to apply recursive resolver config from backup");
    }
    warn_err(
        pipe.reload_dns64(next.dns64_enabled, &next.dns64_prefixes),
        "failed to reload DNS64 config from backup",
    );
    pipe.set_svcb_sanitization(next.svcb_strip_ech, next.svcb_strip_hints);
    pipe.reload_cf_cdn(next.cf_cdn.clone());
    pipe.set_ede_enabled(next.ede_enabled);
    warn_err(
        pipe.reload_trusted_forwarders(&next.trusted_forwarders),
        "failed to reload trusted forwarders from backup",
    );
    pipe.set_dns_cookies(next.dns_cookies_enabled, next.dns_cookies_require_valid);
    pipe.set_max_udp_payload_size(next.max_udp_payload_size);
    pipe.set_rrl(crabdns_core::RrlConfig {
        enabled: next.rrl_enabled,
        responses_per_second: next.rrl_responses_per_second,
        slip: next.rrl_slip,
        window_secs: next.rrl_window_secs,
    });
    let ddr_listen_addrs: Vec<std::net::SocketAddr> = current
        .bootstrap
        .listen_web_tls
        .into_iter()
        .chain(current.bootstrap.listen_dot)
        .chain(current.bootstrap.listen_doq)
        .chain(std::iter::once(current.bootstrap.listen_dns))
        .collect();
    pipe.reload_ddr(DdrConfig::from_listeners(
        next.ddr_enabled,
        next.ddr_hostname.clone(),
        next.doh_enabled,
        current.bootstrap.listen_dot.map(|a| a.port()),
        current.bootstrap.listen_doq.map(|a| a.port()),
        current.bootstrap.listen_web_tls.map(|a| a.port()),
        &ddr_listen_addrs,
    ));
    pipe.reload_cache_with_options(
        next.cache_size,
        next.optimistic_cache,
        next.cache_min_ttl_secs,
        next.cache_max_ttl_secs,
        next.cache_prefetch_enabled,
    );
}
