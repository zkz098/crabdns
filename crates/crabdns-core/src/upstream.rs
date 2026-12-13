use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use futures_util::future::select_ok;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::ClientConfig;

use crate::clock::monotonic_now_ms;
use crate::config_types::UpstreamStrategy;
use crate::error::{CoreError, Result};
pub use crate::upstream_bootstrap::probe_bootstrap_dns;
pub(crate) use crate::upstream_bootstrap::{BootstrapResolver, next_tx_id};
use crate::upstream_health::{EndpointHealth, ProbeGuard, is_upstream_error_rcode, wire_rcode};
use crate::upstream_proxy::{ParsedProxy, exchange_endpoint_via_proxy};
pub use crate::upstream_transport::UpstreamEndpoint;
pub use crate::upstream_transport::UpstreamStatus;
use crate::upstream_transport::{
    ConnPool, H3Session, MuxConnPool, SharedQuicEndpoints, UdpSocketPool, build_doh_http_client,
    build_doq_client_config, build_h3_client_config, exchange_doh_timed,
    exchange_doq_addrs_with_endpoints, exchange_dot_addrs, exchange_h3_addrs_with_endpoints,
    exchange_tcp_pooled, exchange_udp, is_udp_truncated, try_exchange_doq_pooled,
    try_exchange_dot_pooled, try_exchange_h3_pooled,
};
pub(crate) use crate::upstream_transport::{
    endpoint_label, read_tcp_framed, send_tcp_framed, split_host_port,
};

enum EndpointAttempt {
    Ok((Vec<u8>, String)),
    ErrorResponse((Vec<u8>, String)),
    TransportErr(CoreError),
}

pub struct UpstreamPool {
    endpoints: Vec<UpstreamEndpoint>,
    health: Vec<EndpointHealth>,
    udp_pools: Vec<UdpSocketPool>,
    tcp_pools: Vec<ConnPool<TcpStream>>,
    dot_pools: Vec<ConnPool<TlsStream<TcpStream>>>,
    doq_pools: Vec<MuxConnPool<quinn::Connection>>,
    h3_pools: Vec<MuxConnPool<H3Session>>,
    strategy: UpstreamStrategy,
    timeout: Duration,
    bootstrap: BootstrapResolver,
    http_client: reqwest::Client,
    tls_connector: TlsConnector,
    doq_client_config: quinn::ClientConfig,
    h3_client_config: quinn::ClientConfig,
    quic_endpoints: SharedQuicEndpoints,
    proxy: Option<ParsedProxy>,
}

impl UpstreamPool {
    pub fn new(specs: &[String], timeout_ms: u64) -> Result<Self> {
        Self::new_with_strategy(specs, timeout_ms, UpstreamStrategy::Failover)
    }

    pub fn new_with_strategy(
        specs: &[String],
        timeout_ms: u64,
        strategy: UpstreamStrategy,
    ) -> Result<Self> {
        Self::new_with_bootstrap(specs, timeout_ms, strategy, &[])
    }

    pub fn new_with_bootstrap(
        specs: &[String],
        timeout_ms: u64,
        strategy: UpstreamStrategy,
        bootstrap_dns: &[String],
    ) -> Result<Self> {
        Self::new_with_options(specs, timeout_ms, strategy, bootstrap_dns, None)
    }

    pub fn new_with_options(
        specs: &[String],
        timeout_ms: u64,
        strategy: UpstreamStrategy,
        bootstrap_dns: &[String],
        proxy_url: Option<&str>,
    ) -> Result<Self> {
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut endpoints = Vec::with_capacity(specs.len());
        for spec in specs {
            endpoints.push(UpstreamEndpoint::parse(spec)?);
        }
        if endpoints.is_empty() {
            return Err(CoreError::Config(
                "at least one upstream DNS server is required".to_string(),
            ));
        }

        let proxy = match proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let parsed = ParsedProxy::parse(raw)?;
                if endpoints.iter().any(|ep| {
                    matches!(
                        ep,
                        UpstreamEndpoint::Udp(_)
                            | UpstreamEndpoint::Doq { .. }
                            | UpstreamEndpoint::Doh3 { .. }
                    )
                }) {
                    return Err(CoreError::Config(
                        "proxy_url only supports tcp://, tls://, and https:// upstreams"
                            .to_string(),
                    ));
                }
                Some(parsed)
            }
            None => None,
        };

        let health = (0..endpoints.len())
            .map(|_| EndpointHealth::default())
            .collect();
        let udp_pools = (0..endpoints.len())
            .map(|_| UdpSocketPool::default())
            .collect();
        let tcp_pools = (0..endpoints.len()).map(|_| ConnPool::default()).collect();
        let dot_pools = (0..endpoints.len()).map(|_| ConnPool::default()).collect();
        let quic_pools = (0..endpoints.len())
            .map(|_| MuxConnPool::default())
            .collect();
        let h3_pools = (0..endpoints.len())
            .map(|_| MuxConnPool::default())
            .collect();
        let timeout = Duration::from_millis(timeout_ms);
        let bootstrap = BootstrapResolver::new(bootstrap_dns, timeout)?;

        let dns_resolver: Option<Arc<dyn reqwest::dns::Resolve>> = if bootstrap.is_empty() {
            None
        } else {
            Some(Arc::new(bootstrap.clone()))
        };
        let http_client = build_doh_http_client(timeout, dns_resolver)?;

        let tls_config = ClientConfig::builder()
            .with_root_certificates(crate::upstream_transport::shared_root_certs())
            .with_no_client_auth();
        let tls_connector = TlsConnector::from(Arc::new(tls_config));
        let doq_client_config = build_doq_client_config()?;
        let h3_client_config = build_h3_client_config()?;

        Ok(Self {
            endpoints,
            health,
            udp_pools,
            tcp_pools,
            dot_pools,
            doq_pools: quic_pools,
            h3_pools,
            strategy,
            timeout,
            bootstrap,
            http_client,
            tls_connector,
            doq_client_config,
            h3_client_config,
            quic_endpoints: SharedQuicEndpoints::default(),
            proxy,
        })
    }

    pub fn endpoint_labels(&self) -> Vec<String> {
        self.endpoints.iter().map(endpoint_label).collect()
    }

    pub fn strategy(&self) -> UpstreamStrategy {
        self.strategy
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn query_budget(&self) -> Duration {
        let mult = u32::try_from(self.endpoints.len().clamp(1, 3)).unwrap_or(3);
        self.timeout
            .saturating_mul(mult)
            .clamp(Duration::from_secs(3), Duration::from_secs(30))
    }

    pub fn has_private_endpoint(&self) -> bool {
        self.endpoints.iter().any(|ep| match ep {
            UpstreamEndpoint::Udp(addr) | UpstreamEndpoint::Tcp(addr) => {
                crate::security::is_private_or_special_ip(addr.ip())
            }
            UpstreamEndpoint::Dot { .. }
            | UpstreamEndpoint::Doh { .. }
            | UpstreamEndpoint::Doq { .. }
            | UpstreamEndpoint::Doh3 { .. } => false,
        })
    }

    pub fn health_snapshot(&self) -> Vec<UpstreamStatus> {
        let now_ms = monotonic_now_ms();
        self.endpoints
            .iter()
            .zip(&self.health)
            .map(|(ep, h)| h.snapshot(endpoint_label(ep), now_ms))
            .collect()
    }

    pub fn has_healthy_endpoint(&self) -> bool {
        let now_ms = monotonic_now_ms();
        self.health.iter().any(|h| h.is_healthy(now_ms))
    }

    pub async fn probe_all(&self) {
        // Minimal DNS query for root NS (ID=0x4242, RD=1, QDCOUNT=1, QNAME=., QTYPE=NS, QCLASS=IN)
        const PROBE_QUERY: [u8; 17] = [
            0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x01,
        ];
        for idx in 0..self.endpoints.len() {
            let _ = self.try_endpoint(idx, &PROBE_QUERY, None, true).await;
        }
    }

    pub async fn exchange(&self, query_wire: &[u8]) -> Result<(Vec<u8>, String)> {
        let candidates = self.ordered_candidates();
        if self.strategy == UpstreamStrategy::Parallel && candidates.len() > 1 {
            return self.exchange_parallel(candidates, query_wire).await;
        }
        self.exchange_sequential(candidates, query_wire).await
    }

    fn ordered_candidates(&self) -> Vec<(usize, Option<ProbeGuard<'_>>)> {
        let now_ms = monotonic_now_ms();
        let mut selected = Vec::with_capacity(self.endpoints.len());
        for (i, health) in self.health.iter().enumerate() {
            let (ok, guard) = health.try_select(now_ms);
            if ok {
                selected.push((i, guard));
            }
        }
        if selected.is_empty() {
            selected = (0..self.endpoints.len()).map(|i| (i, None)).collect();
        }
        if self.strategy == UpstreamStrategy::LeastLatency {
            selected.sort_by_key(|(i, _)| {
                let lat = self.health[*i].effective_ewma_us(now_ms);
                let fails = self.health[*i].consecutive_failures.load(Ordering::Relaxed);
                lat.saturating_add(u64::from(fails).saturating_mul(50_000))
            });
        }
        selected
    }

    async fn exchange_sequential(
        &self,
        candidates: Vec<(usize, Option<ProbeGuard<'_>>)>,
        query_wire: &[u8],
    ) -> Result<(Vec<u8>, String)> {
        let mut last_err = CoreError::Upstream("no upstream endpoints configured".to_string());
        let mut fallback_err_resp: Option<(Vec<u8>, String)> = None;
        for (idx, guard) in candidates {
            match self.try_endpoint(idx, query_wire, guard, false).await {
                EndpointAttempt::Ok(ok) => return Ok(ok),
                EndpointAttempt::ErrorResponse(resp) => {
                    if fallback_err_resp.is_none() {
                        fallback_err_resp = Some(resp);
                    }
                }
                EndpointAttempt::TransportErr(err) => last_err = err,
            }
        }
        if let Some(resp) = fallback_err_resp {
            return Ok(resp);
        }
        Err(last_err)
    }

    async fn exchange_parallel(
        &self,
        candidates: Vec<(usize, Option<ProbeGuard<'_>>)>,
        query_wire: &[u8],
    ) -> Result<(Vec<u8>, String)> {
        let fallback_err_resp: std::sync::Mutex<Option<(Vec<u8>, String)>> =
            std::sync::Mutex::new(None);
        let fallback_ref = &fallback_err_resp;
        let futs: Vec<_> = candidates
            .into_iter()
            .map(|(idx, guard)| {
                Box::pin(async move {
                    match self.try_endpoint(idx, query_wire, guard, false).await {
                        EndpointAttempt::Ok(ok) => Ok(ok),
                        EndpointAttempt::ErrorResponse(resp) => {
                            let label = resp.1.clone();
                            let rcode = wire_rcode(&resp.0);
                            let mut slot = fallback_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if slot.is_none() {
                                *slot = Some(resp);
                            }
                            Err(CoreError::Upstream(format!(
                                "upstream {label} returned error rcode {rcode}"
                            )))
                        }
                        EndpointAttempt::TransportErr(err) => Err(err),
                    }
                })
            })
            .collect();
        match select_ok(futs).await {
            Ok((res, _remaining)) => Ok(res),
            Err(err) => {
                if let Some(resp) = fallback_err_resp
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    return Ok(resp);
                }
                Err(err)
            }
        }
    }

    async fn try_endpoint(
        &self,
        idx: usize,
        query_wire: &[u8],
        mut probe_guard: Option<ProbeGuard<'_>>,
        is_probe: bool,
    ) -> EndpointAttempt {
        let endpoint = &self.endpoints[idx];
        let health = &self.health[idx];
        let label = endpoint_label(endpoint);

        match tokio::time::timeout(self.timeout, self.exchange_one(idx, endpoint, query_wire)).await
        {
            Ok(Ok((resp, attempt_elapsed))) => {
                if let Some(ref mut g) = probe_guard {
                    g.defused = true;
                }
                if is_upstream_error_rcode(&resp) {
                    let rcode = wire_rcode(&resp);
                    tracing::warn!(
                        upstream = %label,
                        rcode,
                        "upstream returned server error RCODE; marking unhealthy candidate"
                    );
                    health.record_error_response(monotonic_now_ms());
                    return EndpointAttempt::ErrorResponse((resp, label));
                }
                let elapsed_us = u64::try_from(attempt_elapsed.as_micros()).unwrap_or(u64::MAX);
                let timeout_us = u64::try_from(self.timeout.as_micros())
                    .unwrap_or(u64::MAX)
                    .max(1);
                let now_ms = monotonic_now_ms();
                if is_probe {
                    health.record_probe_success(elapsed_us, timeout_us, now_ms);
                } else {
                    health.record_success(elapsed_us, timeout_us, now_ms);
                }
                EndpointAttempt::Ok((resp, label))
            }
            Ok(Err(err)) => {
                tracing::warn!(upstream = %label, error = %err, "upstream query failed");
                if let Some(ref mut g) = probe_guard {
                    g.defused = true;
                }
                health.record_failure(monotonic_now_ms());
                EndpointAttempt::TransportErr(err)
            }
            Err(_) => {
                tracing::warn!(upstream = %label, "upstream query timed out");
                if let Some(ref mut g) = probe_guard {
                    g.defused = true;
                }
                health.record_failure(monotonic_now_ms());
                EndpointAttempt::TransportErr(CoreError::Upstream(format!(
                    "upstream {label} timed out"
                )))
            }
        }
    }

    async fn exchange_one(
        &self,
        idx: usize,
        endpoint: &UpstreamEndpoint,
        query_wire: &[u8],
    ) -> Result<(Vec<u8>, Duration)> {
        if let Some(proxy) = &self.proxy {
            return self
                .exchange_one_proxied(idx, endpoint, proxy, query_wire)
                .await;
        }
        match endpoint {
            UpstreamEndpoint::Udp(addr) => {
                let (resp, elapsed) = exchange_udp(*addr, &self.udp_pools[idx], query_wire).await?;
                if is_udp_truncated(&resp) {
                    match exchange_tcp_pooled(*addr, &self.tcp_pools[idx], query_wire, self.timeout)
                        .await
                    {
                        Ok(tcp_res) => return Ok(tcp_res),
                        Err(err) => {
                            tracing::debug!(
                                addr = %addr,
                                error = %err,
                                "UDP TC=1 fallback to TCP failed; returning truncated response"
                            );
                        }
                    }
                }
                Ok((resp, elapsed))
            }
            UpstreamEndpoint::Tcp(addr) => {
                exchange_tcp_pooled(*addr, &self.tcp_pools[idx], query_wire, self.timeout).await
            }
            UpstreamEndpoint::Dot { addr, server_name } => {
                if let Some(res) =
                    try_exchange_dot_pooled(&self.dot_pools[idx], query_wire, self.timeout).await
                {
                    return Ok(res);
                }
                let (host, port) = split_host_port(addr, 853);
                let addrs = self.bootstrap.resolve_socket_addrs(&host, port).await?;
                let attempt_start = Instant::now();
                let resp = exchange_dot_addrs(
                    &self.tls_connector,
                    &addrs,
                    &self.dot_pools[idx],
                    server_name,
                    query_wire,
                )
                .await?;
                Ok((resp, attempt_start.elapsed()))
            }
            UpstreamEndpoint::Doh { url } => {
                exchange_doh_timed(&self.http_client, url, query_wire).await
            }
            UpstreamEndpoint::Doq { addr, server_name } => {
                if let Some(res) =
                    try_exchange_doq_pooled(&self.doq_pools[idx], query_wire, self.timeout).await
                {
                    return Ok(res);
                }
                let (host, port) = split_host_port(addr, 853);
                let addrs = self.bootstrap.resolve_socket_addrs(&host, port).await?;
                let attempt_start = Instant::now();
                let resp = exchange_doq_addrs_with_endpoints(
                    Some(&self.quic_endpoints),
                    &self.doq_client_config,
                    &addrs,
                    &self.doq_pools[idx],
                    server_name,
                    query_wire,
                )
                .await?;
                Ok((resp, attempt_start.elapsed()))
            }
            UpstreamEndpoint::Doh3 { url, host, port } => {
                if let Some(res) =
                    try_exchange_h3_pooled(&self.h3_pools[idx], url, query_wire, self.timeout).await
                {
                    return Ok(res);
                }
                let addrs = self.bootstrap.resolve_socket_addrs(host, *port).await?;
                let attempt_start = Instant::now();
                let resp = exchange_h3_addrs_with_endpoints(
                    Some(&self.quic_endpoints),
                    &self.h3_client_config,
                    &addrs,
                    &self.h3_pools[idx],
                    host,
                    url,
                    query_wire,
                )
                .await?;
                Ok((resp, attempt_start.elapsed()))
            }
        }
    }

    async fn exchange_one_proxied(
        &self,
        idx: usize,
        endpoint: &UpstreamEndpoint,
        proxy: &ParsedProxy,
        query_wire: &[u8],
    ) -> Result<(Vec<u8>, Duration)> {
        let (proxy_host, proxy_port) = proxy.proxy_host_port();
        let proxy_addrs = self
            .bootstrap
            .resolve_socket_addrs(proxy_host, proxy_port)
            .await?;
        let resolve_locally = matches!(
            proxy,
            ParsedProxy::Socks5 {
                resolve_remote: false,
                ..
            }
        );
        let resolved_dot_ip =
            if resolve_locally && let UpstreamEndpoint::Dot { addr, .. } = endpoint {
                let (host, port) = split_host_port(addr, 853);
                self.bootstrap
                    .resolve_socket_addrs(&host, port)
                    .await?
                    .into_iter()
                    .next()
                    .map(|sa| sa.ip().to_string())
            } else {
                None
            };
        exchange_endpoint_via_proxy(
            proxy,
            &proxy_addrs,
            &self.tls_connector,
            &self.tcp_pools[idx],
            &self.dot_pools[idx],
            endpoint,
            resolved_dot_ip,
            query_wire,
            self.timeout,
        )
        .await
    }
}

#[cfg(test)]
#[path = "upstream_tests.rs"]
mod tests;
