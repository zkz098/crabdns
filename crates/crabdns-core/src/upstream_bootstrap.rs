use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use foldhash::fast::RandomState;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use moka::sync::Cache;
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::ClientConfig;

use crate::error::{CoreError, Result};
use crate::singleflight::{FlightRole, Singleflight, wait_follower};
use crate::upstream_transport::{
    ConnPool, H3Session, MuxConnPool, build_doq_client_config, build_h3_client_config,
    exchange_doh, exchange_doq_addrs, exchange_dot_addrs, exchange_h3_addrs, exchange_tcp,
    parse_h3_url, parse_socket_addr, shared_root_certs, split_host_port, try_exchange_doq_pooled,
    try_exchange_dot_pooled, try_exchange_h3_pooled,
};

const BOOTSTRAP_CACHE_CAPACITY: u64 = 256;

static TX_ID_SEQ: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

/// Generates a low-collision DNS transaction ID for internal queries (bootstrap, DNSSEC, rDNS).
pub(crate) fn next_tx_id() -> u16 {
    let nanos = u64::from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos()),
    );
    let seq = TX_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mixed = (seq ^ nanos).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    ((mixed >> 32) ^ mixed) as u16
}

#[derive(Clone)]
enum BootstrapEndpoint {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Dot {
        addr: SocketAddr,
        server_name: String,
        pool: Arc<ConnPool<TlsStream<TcpStream>>>,
    },
    Doh {
        url: String,
    },
    Doq {
        addr: SocketAddr,
        server_name: String,
        pool: Arc<MuxConnPool<quinn::Connection>>,
    },
    Doh3 {
        url: String,
        addr: SocketAddr,
        server_name: String,
        pool: Arc<MuxConnPool<H3Session>>,
    },
}

fn parse_bootstrap_ip_host_port(host: &str, port: u16, raw: &str) -> Result<(SocketAddr, String)> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = clean.parse().map_err(|_| {
        CoreError::Config(format!(
            "bootstrap_dns must use an IP address (not a hostname): {raw}"
        ))
    })?;
    Ok((SocketAddr::new(ip, port), ip.to_string()))
}

fn parse_bootstrap_endpoint(raw: &str) -> Result<BootstrapEndpoint> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("udp://") {
        return Ok(BootstrapEndpoint::Udp(parse_socket_addr(rest, 53)?));
    }
    if let Some(rest) = trimmed.strip_prefix("tcp://") {
        return Ok(BootstrapEndpoint::Tcp(parse_socket_addr(rest, 53)?));
    }
    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let (host, port) = split_host_port(rest, 853);
        let (addr, server_name) = parse_bootstrap_ip_host_port(&host, port, trimmed)?;
        return Ok(BootstrapEndpoint::Dot {
            addr,
            server_name,
            pool: Arc::new(ConnPool::default()),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("quic://") {
        let (host, port) = split_host_port(rest, 853);
        let (addr, server_name) = parse_bootstrap_ip_host_port(&host, port, trimmed)?;
        return Ok(BootstrapEndpoint::Doq {
            addr,
            server_name,
            pool: Arc::new(MuxConnPool::default()),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("h3://") {
        let (url, host, port) = parse_h3_url(rest)?;
        let (addr, server_name) = parse_bootstrap_ip_host_port(&host, port, trimmed)?;
        return Ok(BootstrapEndpoint::Doh3 {
            url,
            addr,
            server_name,
            pool: Arc::new(MuxConnPool::default()),
        });
    }
    if trimmed.starts_with("https://") {
        let url = reqwest::Url::parse(trimmed).map_err(|e| {
            CoreError::Config(format!(
                "invalid https:// bootstrap_dns URL '{trimmed}': {e}"
            ))
        })?;
        let host = url.host_str().ok_or_else(|| {
            CoreError::Config(format!("missing host in bootstrap_dns URL: {trimmed}"))
        })?;
        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        if clean_host.parse::<IpAddr>().is_err() {
            return Err(CoreError::Config(format!(
                "bootstrap_dns must use an IP address (not a hostname): {trimmed}"
            )));
        }
        return Ok(BootstrapEndpoint::Doh {
            url: url.to_string(),
        });
    }
    Ok(BootstrapEndpoint::Udp(parse_socket_addr(trimmed, 53)?))
}

#[derive(Debug, Clone)]
struct CachedIpEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

#[derive(Clone)]
pub(crate) struct BootstrapResolver {
    inner: Arc<BootstrapResolverInner>,
}

struct BootstrapResolverInner {
    endpoints: Vec<BootstrapEndpoint>,
    timeout: Duration,
    cache: Cache<String, CachedIpEntry, RandomState>,
    inflight: Singleflight<String, Vec<IpAddr>>,
    http_client: Option<reqwest::Client>,
    tls_connector: Option<TlsConnector>,
    doq_client_config: Option<quinn::ClientConfig>,
    h3_client_config: Option<quinn::ClientConfig>,
}

impl BootstrapResolver {
    pub(crate) fn new(specs: &[String], timeout: Duration) -> Result<Self> {
        let mut endpoints = Vec::with_capacity(specs.len());
        for spec in specs {
            let trimmed = spec.trim();
            if !trimmed.is_empty() {
                endpoints.push(parse_bootstrap_endpoint(trimmed)?);
            }
        }
        let has_encrypted = endpoints.iter().any(|ep| {
            matches!(
                ep,
                BootstrapEndpoint::Dot { .. }
                    | BootstrapEndpoint::Doh { .. }
                    | BootstrapEndpoint::Doq { .. }
                    | BootstrapEndpoint::Doh3 { .. }
            )
        });
        if has_encrypted {
            let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let http_client = if endpoints
            .iter()
            .any(|ep| matches!(ep, BootstrapEndpoint::Doh { .. }))
        {
            Some(
                reqwest::Client::builder()
                    .timeout(timeout)
                    .build()
                    .map_err(|e| CoreError::Upstream(e.to_string()))?,
            )
        } else {
            None
        };
        let tls_connector = if endpoints
            .iter()
            .any(|ep| matches!(ep, BootstrapEndpoint::Dot { .. }))
        {
            let tls_config = ClientConfig::builder()
                .with_root_certificates(shared_root_certs())
                .with_no_client_auth();
            Some(TlsConnector::from(Arc::new(tls_config)))
        } else {
            None
        };
        let doq_client_config = if endpoints
            .iter()
            .any(|ep| matches!(ep, BootstrapEndpoint::Doq { .. }))
        {
            Some(build_doq_client_config()?)
        } else {
            None
        };
        let h3_client_config = if endpoints
            .iter()
            .any(|ep| matches!(ep, BootstrapEndpoint::Doh3 { .. }))
        {
            Some(build_h3_client_config()?)
        } else {
            None
        };

        let cache = Cache::builder()
            .max_capacity(BOOTSTRAP_CACHE_CAPACITY)
            .time_to_live(Duration::from_hours(1))
            .build_with_hasher(RandomState::default());
        Ok(Self {
            inner: Arc::new(BootstrapResolverInner {
                endpoints,
                timeout,
                cache,
                inflight: Singleflight::new(),
                http_client,
                tls_connector,
                doq_client_config,
                h3_client_config,
            }),
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inner.endpoints.is_empty()
    }

    pub(crate) async fn resolve_ips(&self, host: &str) -> Result<Vec<IpAddr>> {
        let host_clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host_clean.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let key = host_clean.trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return Err(CoreError::Upstream("empty upstream hostname".to_string()));
        }

        if let Some(entry) = self.inner.cache.get(&key)
            && Instant::now() < entry.expires_at
        {
            return Ok(entry.ips);
        }

        match self.inner.inflight.acquire(key.clone()) {
            FlightRole::Leader(guard) => {
                if let Some(entry) = self.inner.cache.get(&key)
                    && Instant::now() < entry.expires_at
                {
                    guard.complete(Ok(entry.ips.clone()));
                    return Ok(entry.ips);
                }
                for endpoint in &self.inner.endpoints {
                    if let Ok((ips, ttl_secs)) = Box::pin(self.query_host(endpoint, &key)).await
                        && !ips.is_empty()
                    {
                        let ttl = Duration::from_secs(u64::from(ttl_secs).clamp(30, 3600));
                        self.inner.cache.insert(
                            key,
                            CachedIpEntry {
                                ips: ips.clone(),
                                expires_at: Instant::now() + ttl,
                            },
                        );
                        guard.complete(Ok(ips.clone()));
                        return Ok(ips);
                    }
                }
                let msg = format!("bootstrap DNS failed to resolve '{host_clean}'");
                guard.complete(Err(msg.clone()));
                Err(CoreError::Upstream(msg))
            }
            FlightRole::Follower(rx) => wait_follower(rx).await.map_err(CoreError::Upstream),
        }
    }

    pub(crate) async fn resolve_socket_addrs(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>> {
        let host_clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host_clean.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        if self.is_empty() {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_clean, port))
                .await
                .map_err(|e| {
                    CoreError::Upstream(format!("failed to resolve '{host_clean}:{port}': {e}"))
                })?
                .collect();
            if addrs.is_empty() {
                return Err(CoreError::Upstream(format!(
                    "DNS resolution returned no addresses for '{host_clean}'"
                )));
            }
            return Ok(addrs);
        }

        let ips = self.resolve_ips(host_clean).await?;
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    async fn query_host(
        &self,
        endpoint: &BootstrapEndpoint,
        host: &str,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let fqdn = format!("{host}.");
        let name = Name::from_ascii(&fqdn)
            .map_err(|e| CoreError::Upstream(format!("invalid hostname '{host}': {e}")))?;

        let (res_a, res_aaaa) = tokio::join!(
            self.query_record(endpoint, name.clone(), RecordType::A, next_tx_id()),
            self.query_record(endpoint, name, RecordType::AAAA, next_tx_id()),
        );

        let mut ips = Vec::new();
        let mut min_ttl = u32::MAX;
        for (found_ips, ttl) in [res_a, res_aaaa].into_iter().flatten() {
            ips.extend(found_ips);
            if let Some(t) = ttl {
                min_ttl = min_ttl.min(t);
            }
        }

        if ips.is_empty() {
            return Err(CoreError::Upstream(format!(
                "no A/AAAA records for '{host}'"
            )));
        }
        let ttl_secs = if min_ttl == u32::MAX { 60 } else { min_ttl };
        Ok((ips, ttl_secs))
    }

    async fn exchange_endpoint(
        &self,
        endpoint: &BootstrapEndpoint,
        wire: &[u8],
    ) -> Result<Vec<u8>> {
        match endpoint {
            BootstrapEndpoint::Udp(addr) => {
                let bind_addr = if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let sock = UdpSocket::bind(bind_addr).await?;
                sock.connect(*addr).await?;
                sock.send(wire).await?;
                let mut buf = vec![0_u8; 4096];
                let n = sock.recv(&mut buf).await?;
                buf.truncate(n);
                Ok(buf)
            }
            BootstrapEndpoint::Tcp(addr) => exchange_tcp(*addr, wire).await,
            BootstrapEndpoint::Dot {
                addr,
                server_name,
                pool,
            } => {
                if let Some(resp) = try_exchange_dot_pooled(pool, wire).await {
                    return Ok(resp);
                }
                let connector = self.inner.tls_connector.as_ref().ok_or_else(|| {
                    CoreError::Upstream("missing TLS connector for bootstrap DoT".to_string())
                })?;
                exchange_dot_addrs(connector, &[*addr], pool, server_name, wire).await
            }
            BootstrapEndpoint::Doh { url } => {
                let client = self.inner.http_client.as_ref().ok_or_else(|| {
                    CoreError::Upstream("missing HTTP client for bootstrap DoH".to_string())
                })?;
                exchange_doh(client, url, wire).await
            }
            BootstrapEndpoint::Doq {
                addr,
                server_name,
                pool,
            } => {
                if let Some(resp) = try_exchange_doq_pooled(pool, wire, self.inner.timeout).await {
                    return Ok(resp);
                }
                let cfg = self.inner.doq_client_config.as_ref().ok_or_else(|| {
                    CoreError::Upstream("missing QUIC config for bootstrap DoQ".to_string())
                })?;
                exchange_doq_addrs(cfg, &[*addr], pool, server_name, wire).await
            }
            BootstrapEndpoint::Doh3 {
                url,
                addr,
                server_name,
                pool,
            } => {
                if let Some(resp) =
                    try_exchange_h3_pooled(pool, url, wire, self.inner.timeout).await
                {
                    return Ok(resp);
                }
                let cfg = self.inner.h3_client_config.as_ref().ok_or_else(|| {
                    CoreError::Upstream("missing QUIC config for bootstrap DoH3".to_string())
                })?;
                exchange_h3_addrs(cfg, &[*addr], pool, server_name, url, wire).await
            }
        }
    }

    async fn query_record(
        &self,
        endpoint: &BootstrapEndpoint,
        name: Name,
        rtype: RecordType,
        tx_id: u16,
    ) -> Result<(Vec<IpAddr>, Option<u32>)> {
        let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(name, rtype));
        let wire = msg
            .to_vec()
            .map_err(|e| CoreError::Protocol(format!("failed to encode bootstrap query: {e}")))?;

        let raw_resp =
            tokio::time::timeout(self.inner.timeout, self.exchange_endpoint(endpoint, &wire))
                .await
                .map_err(|_| CoreError::Upstream("bootstrap DNS query timed out".to_string()))??;

        let resp = Message::from_vec(&raw_resp)
            .map_err(|e| CoreError::Protocol(format!("invalid bootstrap DNS response: {e}")))?;
        let check_tx_id = matches!(
            endpoint,
            BootstrapEndpoint::Udp(_) | BootstrapEndpoint::Tcp(_) | BootstrapEndpoint::Dot { .. }
        );
        if check_tx_id && resp.id != tx_id {
            return Err(CoreError::Upstream(
                "bootstrap DNS response transaction ID mismatch".to_string(),
            ));
        }
        if resp.response_code != ResponseCode::NoError {
            return Err(CoreError::Upstream(format!(
                "bootstrap DNS returned {}",
                resp.response_code
            )));
        }

        let mut ips = Vec::new();
        let mut min_ttl: Option<u32> = None;
        for rec in &resp.answers {
            match &rec.data {
                RData::A(v4) if rtype == RecordType::A => {
                    ips.push(IpAddr::V4(v4.0));
                    min_ttl = Some(min_ttl.map_or(rec.ttl, |cur| cur.min(rec.ttl)));
                }
                RData::AAAA(v6) if rtype == RecordType::AAAA => {
                    ips.push(IpAddr::V6(v6.0));
                    min_ttl = Some(min_ttl.map_or(rec.ttl, |cur| cur.min(rec.ttl)));
                }
                _ => {}
            }
        }
        Ok((ips, min_ttl))
    }
}

impl reqwest::dns::Resolve for BootstrapResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let this = self.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let ips = this
                .resolve_ips(&host)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let addrs: reqwest::dns::Addrs =
                Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// Probes a bootstrap DNS server specification by resolving `host` and returns the latency in ms.
pub async fn probe_bootstrap_dns(spec: &str, host: &str, timeout: Duration) -> Result<u64> {
    let resolver = BootstrapResolver::new(&[spec.to_string()], timeout)?;
    let started = Instant::now();
    resolver.resolve_ips(host).await?;
    Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
}
