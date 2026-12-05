use crate::clock::monotonic_now_ms;
use crate::pipeline::{LatencyHistogramSnapshot, MAX_BG_REFRESHES, PipelineRuntimeMetrics};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use tokio::sync::Notify;

use crate::blocked_services::{BlockedServicesConfig, BlockedServicesMatcher};
use crate::clients::{ResolvedClientPolicy, ip_to_ptr_domain};
use crate::edns::has_dnssec_ok;
use crate::error::Result;
use crate::lan::{HostsMatch, build_hosts_response, is_local_domain};
use crate::llmnr::LlmnrNameResolver;
use crate::pipeline::{DnsPipeline, QueryOutcome};
use crate::pipeline_types::{LogMeta, PolicyFlags};
use crate::recursor::{BuiltinRecursor, RecursiveConfig};
use crate::security::is_private_or_special_ip;
use crate::upstream::UpstreamPool;
use crate::wire::{build_error_response, extract_answer_summaries};

impl DnsPipeline {
    pub(crate) fn build_policy_flags(
        &self,
        request: &Message,
        policy: Option<&ResolvedClientPolicy>,
    ) -> PolicyFlags {
        PolicyFlags {
            blocking_disabled: self.is_blocking_paused()
                || policy.is_some_and(|p| !p.blocking_enabled),
            explicitly_allowed: false,
            cname_cloaking_on: policy
                .and_then(|p| p.cname_cloaking_blocking)
                .unwrap_or_else(|| self.cname_cloaking()),
            block_mode: policy
                .and_then(|p| p.block_mode)
                .unwrap_or_else(|| self.block_mode()),
            dnssec_on: self.dnssec_enabled.load(Ordering::Relaxed),
            client_wants_do: has_dnssec_ok(request),
            client_cd: request.checking_disabled,
            dns_rebinding_on: self.dns_rebinding_protection.load(Ordering::Relaxed),
            dns64_on: self.dns64_enabled(),
            svcb_strip_ech: self.svcb_strip_ech.load(Ordering::Relaxed),
            svcb_strip_hints: self.svcb_strip_hints.load(Ordering::Relaxed),
            cf_cdn_on: self.cf_cdn.is_enabled(),
            disable_ipv6: false,
        }
    }

    pub(crate) fn resolve_unconfigured_client_name(
        &self,
        ip: IpAddr,
    ) -> (Option<String>, &'static str) {
        if self.hosts_enabled.load(Ordering::Relaxed)
            && let Some(HostsMatch::Ptr(name)) = self
                .hosts_table
                .load()
                .lookup(&ip_to_ptr_domain(ip), RecordType::PTR)
        {
            return (Some(name), "hosts");
        }

        if self.dhcp_leases_enabled.load(Ordering::Relaxed)
            && let Some(name) = self.dhcp_leases.load().lookup(ip)
        {
            return (Some(name.to_string()), "dhcp");
        }

        if self.mdns_enabled.load(Ordering::Relaxed) {
            match self.mdns_resolver.lookup_cached(ip) {
                Some(Some(name)) => return (Some(name), "mdns"),
                Some(None) => {}
                None => {
                    if is_private_or_special_ip(ip) {
                        self.mdns_resolver.spawn_lookup_if_needed(ip);
                    }
                }
            }
        }

        if self.llmnr_enabled.load(Ordering::Relaxed) {
            match self.llmnr_resolver.lookup_cached(ip) {
                Some(Some(name)) => return (Some(name), "llmnr"),
                Some(None) => {}
                None => {
                    if is_private_or_special_ip(ip) {
                        self.llmnr_resolver.spawn_lookup_if_needed(ip);
                    }
                }
            }
        }

        match self.name_resolver.lookup_cached(ip) {
            Some(Some(name)) => return (Some(name), "rdns"),
            Some(None) => return (None, "unknown"),
            None => {}
        }

        if self.rdns_enabled.load(Ordering::Relaxed)
            && let Some(pool) = self.rdns_upstream_for(ip)
        {
            self.name_resolver.spawn_rdns_if_needed(ip, pool);
        }
        (None, "unknown")
    }

    fn rdns_upstream_for(&self, ip: IpAddr) -> Option<Arc<UpstreamPool>> {
        if !is_private_or_special_ip(ip)
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
        {
            return None;
        }
        let ptr_router = self.private_ptr_router.load();
        if let Some(pool) = &ptr_router.pool {
            return Some(Arc::clone(pool));
        }
        if ptr_router.enabled {
            return None;
        }
        let upstream = self.upstream.load_full();
        upstream.has_private_endpoint().then_some(upstream)
    }

    pub fn set_blocked_services(&self, config: BlockedServicesConfig) {
        self.blocked_services_enabled.store(
            config.enabled && !config.services.is_empty(),
            Ordering::Relaxed,
        );
        self.blocked_services
            .store(Arc::new(BlockedServicesMatcher::new(config)));
    }

    pub fn build_recursor(
        &self,
        config: &RecursiveConfig,
        timeout_ms: u64,
    ) -> Result<BuiltinRecursor> {
        self.build_recursor_with_data_dir(config, timeout_ms, None)
    }

    pub fn build_recursor_with_data_dir(
        &self,
        config: &RecursiveConfig,
        timeout_ms: u64,
        data_dir: Option<&std::path::Path>,
    ) -> Result<BuiltinRecursor> {
        let oe_path = data_dir.map(|d| d.join("recursor_oe.toml"));
        BuiltinRecursor::new_with_dnssec(
            config,
            timeout_ms,
            Some(self.dnssec_validator.trust_anchors()),
            self.dnssec_validator.ntas(),
            oe_path.as_ref(),
        )
    }

    pub fn set_recursive(&self, config: &RecursiveConfig, timeout_ms: u64) -> Result<()> {
        self.set_recursive_with_data_dir(config, timeout_ms, None)
    }

    pub fn set_recursive_for_config(&self, cfg: &crate::config::Config) -> Result<()> {
        self.set_recursive_with_data_dir(
            &cfg.recursive,
            cfg.upstream_timeout_ms,
            Some(std::path::Path::new(&cfg.bootstrap.data_dir)),
        )
    }

    pub fn set_recursive_with_data_dir(
        &self,
        config: &RecursiveConfig,
        timeout_ms: u64,
        data_dir: Option<&std::path::Path>,
    ) -> Result<()> {
        self.local_root_enabled.store(
            config.enabled && config.local_root_zone.unwrap_or(true),
            Ordering::Relaxed,
        );
        self.aggressive_nsec_enabled
            .store(config.aggressive_nsec.unwrap_or(true), Ordering::Relaxed);
        if config.enabled {
            let built = Arc::new(self.build_recursor_with_data_dir(config, timeout_ms, data_dir)?);
            built.spawn_warmup();
            self.recursor.store(Some(built));
        } else {
            self.recursor.store(None);
        }
        Ok(())
    }

    pub fn swap_recursor(&self, recursor: Option<Arc<BuiltinRecursor>>) {
        if let Some(ref rec) = recursor {
            rec.spawn_warmup();
        }
        self.recursor.store(recursor);
    }

    pub fn swap_local_root(&self, root: Option<Arc<crate::local_root::LocalRootZone>>) {
        self.local_root.store(root);
    }

    pub fn spawn_local_root_preload(
        self: &Arc<Self>,
        config: &RecursiveConfig,
        data_dir: &std::path::Path,
        trust_anchor_lines: &[String],
    ) {
        if self.local_root.load().is_some() {
            return;
        }
        let custom_path = config
            .root_zone_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let check_expiry = custom_path.is_none();
        let root_zone_path =
            custom_path.map_or_else(|| data_dir.join("root.zone"), std::path::PathBuf::from);
        if !root_zone_path.is_file() {
            return;
        }
        let pipe_clone = Arc::clone(self);
        let anchors = (!trust_anchor_lines.is_empty())
            .then(|| crate::dnssec_anchors::parse_trust_anchors(trust_anchor_lines).ok())
            .flatten();
        let require_dnssec = config.dnssec_validate;
        tokio::spawn(async move {
            if let Ok(Ok(zone)) = tokio::task::spawn_blocking(move || {
                crate::local_root::load_root_zone_from_path_verified(
                    &root_zone_path,
                    anchors.as_ref(),
                    check_expiry,
                    require_dnssec,
                )
            })
            .await
            {
                pipe_clone.swap_local_root(Some(zone));
            }
        });
    }

    pub fn set_local_root_enabled(&self, enabled: bool) {
        self.local_root_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn set_aggressive_nsec_enabled(&self, enabled: bool) {
        self.aggressive_nsec_enabled
            .store(enabled, Ordering::Relaxed);
    }

    pub fn clear_nsec_cache(&self) {
        self.nsec_cache.clear();
    }

    pub fn recursive_status(
        &self,
    ) -> (
        Option<crate::recursor::RecursorStats>,
        Option<crate::local_root::LocalRootStats>,
        crate::nsec_cache::NsecCacheStats,
    ) {
        let rec = self.recursor.load_full().map(|r| r.stats());
        let root = self.local_root.load_full().map(|r| r.stats());
        let nsec = self.nsec_cache.stats();
        (rec, root, nsec)
    }

    pub fn recursor_latency_snapshot(&self) -> Option<LatencyHistogramSnapshot> {
        self.recursor.load_full().map(|r| {
            let (buckets, inf_count, sum_secs, count) = r.latency_raw();
            LatencyHistogramSnapshot {
                buckets,
                inf_count,
                sum_secs,
                count,
            }
        })
    }

    pub fn recursor_open_zones(&self) -> Vec<String> {
        self.recursor.load_full().map_or_default(|r| r.open_zones())
    }

    pub fn set_llmnr_enabled(&self, enabled: bool) {
        self.llmnr_enabled.store(enabled, Ordering::Relaxed);
        self.llmnr_notify.notify_waiters();
    }

    pub fn llmnr_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.llmnr_notify)
    }

    pub fn llmnr_resolver(&self) -> Arc<LlmnrNameResolver> {
        Arc::clone(&self.llmnr_resolver)
    }

    pub(crate) fn check_policy_interceptors(
        &self,
        request: &Message,
        meta: &LogMeta,
        policy: Option<&ResolvedClientPolicy>,
        flags: PolicyFlags,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(resp) = self.check_blocked_services_interceptor(
            request,
            meta,
            policy,
            flags.blocking_disabled,
            flags.block_mode,
        )? {
            return Ok(Some(resp));
        }
        self.check_safesearch_interceptor(request, meta, policy, flags.blocking_disabled)
    }

    pub(crate) async fn check_multicast_local_resolution(
        &self,
        request: &Message,
        meta: &LogMeta,
    ) -> Result<Option<Vec<u8>>> {
        if self.mdns_enabled.load(Ordering::Relaxed)
            && (is_local_domain(&meta.domain)
                || (meta.qtype == RecordType::PTR
                    && crate::lan::is_private_ptr_domain(&meta.domain)))
            && let Some(matched) = self
                .mdns_resolver
                .resolve_forward(&meta.domain, meta.qtype)
                .await
        {
            let resp = build_hosts_response(request, &matched)?;
            self.emit_log(
                meta,
                QueryOutcome::Rewritten,
                Some("mdns:local".to_string()),
                Some("mdns".to_string()),
                None,
                "NOERROR",
                extract_answer_summaries(&resp),
            );
            return Ok(Some(resp));
        }

        if self.llmnr_enabled.load(Ordering::Relaxed)
            && (!meta.domain.contains('.')
                || (meta.qtype == RecordType::PTR
                    && crate::lan::is_private_ptr_domain(&meta.domain)))
            && let Some(matched) = self
                .llmnr_resolver
                .resolve_forward(&meta.domain, meta.qtype)
                .await
        {
            let resp = build_hosts_response(request, &matched)?;
            self.emit_log(
                meta,
                QueryOutcome::Rewritten,
                Some("llmnr:local".to_string()),
                Some("llmnr".to_string()),
                None,
                "NOERROR",
                extract_answer_summaries(&resp),
            );
            return Ok(Some(resp));
        }

        Ok(None)
    }

    pub(crate) fn check_local_domain_block(
        &self,
        request: &Message,
        meta: &LogMeta,
    ) -> Result<Option<Vec<u8>>> {
        if self.block_local_domains.load(Ordering::Relaxed)
            && is_local_domain(&meta.domain)
            && self
                .split_router
                .load()
                .resolve_with_policy(&meta.domain)
                .is_none()
        {
            let resp = build_error_response(request, ResponseCode::NXDomain)?;
            if !self.suppress_local_domain_logs.load(Ordering::Relaxed) {
                self.emit_log(
                    meta,
                    QueryOutcome::Blocked,
                    Some("lan:local-mdns".to_string()),
                    Some("lan".to_string()),
                    None,
                    "NXDOMAIN",
                    Vec::new(),
                );
            }
            return Ok(Some(resp));
        }
        Ok(None)
    }
}

impl DnsPipeline {
    pub fn latency_snapshot(&self) -> LatencyHistogramSnapshot {
        self.latency.snapshot()
    }

    pub fn runtime_metrics(&self) -> PipelineRuntimeMetrics {
        PipelineRuntimeMetrics {
            log_dropped: self.log_dropped.load(Ordering::Relaxed),
            singleflight_inflight: self.inflight.inflight_count(),
            rdns_inflight: self.name_resolver.inflight_count(),
            acl_tracked_clients: self.acl.load().tracked_clients(),
            bg_refresh_inflight: MAX_BG_REFRESHES
                .saturating_sub(self.refresh_limiter.available_permits()),
            udp_dropped_inflight: self.counters.udp_dropped_inflight.load(Ordering::Relaxed),
            tcp_active_connections: self.counters.tcp_active_connections.load(Ordering::Relaxed),
            tcp_rejected_connections: self
                .counters
                .tcp_rejected_connections
                .load(Ordering::Relaxed),
            dot_active_connections: self.counters.dot_active_connections.load(Ordering::Relaxed),
            dot_rejected_connections: self
                .counters
                .dot_rejected_connections
                .load(Ordering::Relaxed),
            doq_active_connections: self.counters.doq_active_connections.load(Ordering::Relaxed),
            doq_rejected_connections: self
                .counters
                .doq_rejected_connections
                .load(Ordering::Relaxed),
            web_active_connections: self.counters.web_active_connections.load(Ordering::Relaxed),
            web_rejected_connections: self
                .counters
                .web_rejected_connections
                .load(Ordering::Relaxed),
            doh_rejected_inflight: self.counters.doh_rejected_inflight.load(Ordering::Relaxed),
            doh_timed_out: self.counters.doh_timed_out.load(Ordering::Relaxed),
            filter_reloads: self.counters.filter_reloads.load(Ordering::Relaxed),
            filter_last_reload_ms: self.counters.filter_last_reload_ms.load(Ordering::Relaxed),
        }
    }

    pub fn pause_blocking(&self, duration_secs: Option<u64>) {
        let until = match duration_secs {
            Some(secs) => monotonic_now_ms()
                .saturating_add(secs.saturating_mul(1000))
                .min(u64::MAX - 1),
            None => u64::MAX,
        };
        self.pause_until_ms.store(until, Ordering::Relaxed);
    }

    pub fn resume_blocking(&self) {
        self.pause_until_ms.store(0, Ordering::Relaxed);
    }

    pub fn blocking_status(&self) -> (bool, Option<u64>) {
        let until = self.pause_until_ms.load(Ordering::Relaxed);
        if until == 0 {
            return (false, None);
        }
        if until == u64::MAX {
            return (true, None);
        }
        let now = monotonic_now_ms();
        if now >= until {
            self.pause_until_ms.store(0, Ordering::Relaxed);
            return (false, None);
        }
        (true, Some((until - now).div_ceil(1000)))
    }

    pub(crate) fn is_blocking_paused(&self) -> bool {
        self.blocking_status().0
    }
}
