use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

const TCP_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const THROUGHPUT_SEND_TIMEOUT: Duration = Duration::from_secs(8);
const THROUGHPUT_STREAM_DURATION: Duration = Duration::from_secs(5);

pub(crate) const fn default_true() -> bool {
    true
}

pub(crate) const fn default_interval_secs() -> u64 {
    1800
}

pub(crate) fn default_speedtest_url() -> String {
    DEFAULT_SPEEDTEST_URL.to_string()
}

pub(crate) const fn default_concurrency() -> usize {
    50
}

pub(crate) const fn default_top_n() -> usize {
    3
}

pub(crate) const fn default_samples_per_cidr() -> usize {
    3
}

pub(crate) const fn default_ttl_secs() -> u32 {
    60
}

pub(crate) async fn fetch_cidr_text(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let resp = timeout(FETCH_TIMEOUT, client.get(url).send())
        .await
        .map_err(|_| format!("fetch {url} timed out"))?
        .map_err(|e| format!("fetch {url} failed: {}", crate::format_error_chain(&e)))?;
    if !resp.status().is_success() {
        return Err(format!("fetch {url} returned HTTP {}", resp.status()));
    }
    resp.text()
        .await
        .map_err(|e| format!("read {url} body failed: {}", crate::format_error_chain(&e)))
}

pub(crate) async fn resolve_cidrs(
    cfg: &CfCdnConfig,
) -> (Vec<Ipv4Cidr>, Vec<Ipv6Cidr>, Option<String>) {
    let has_custom_v4 = !cfg.custom_ipv4_cidrs.is_empty();
    let has_custom_v6 = !cfg.custom_ipv6_cidrs.is_empty();

    let mut ipv4_cidrs = if has_custom_v4 {
        parse_v4_cidrs(cfg.custom_ipv4_cidrs.iter().map(String::as_str))
    } else {
        Vec::new()
    };

    let mut ipv6_cidrs = if has_custom_v6 {
        parse_v6_cidrs(cfg.custom_ipv6_cidrs.iter().map(String::as_str))
    } else {
        Vec::new()
    };

    let mut fetch_err = None;
    if (!has_custom_v4 || (cfg.ipv6_enabled && !has_custom_v6))
        && let Ok(client) = reqwest::Client::builder().timeout(FETCH_TIMEOUT).build()
    {
        if !has_custom_v4 {
            match fetch_cidr_text(&client, CF_IPS_V4_URL).await {
                Ok(body) => {
                    ipv4_cidrs = parse_v4_cidrs(body.lines());
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to fetch Cloudflare IPv4 CIDRs, using fallback");
                    fetch_err = Some(err);
                }
            }
        }
        if cfg.ipv6_enabled && !has_custom_v6 {
            match fetch_cidr_text(&client, CF_IPS_V6_URL).await {
                Ok(body) => {
                    ipv6_cidrs = parse_v6_cidrs(body.lines());
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to fetch Cloudflare IPv6 CIDRs, using fallback");
                    if fetch_err.is_none() {
                        fetch_err = Some(err);
                    }
                }
            }
        }
    }

    if ipv4_cidrs.is_empty() {
        ipv4_cidrs = parse_v4_cidrs(CLOUDFLARE_IPV4_RANGES.iter().copied());
    }
    if ipv6_cidrs.is_empty() {
        ipv6_cidrs = parse_v6_cidrs(CLOUDFLARE_IPV6_RANGES.iter().copied());
    }

    (ipv4_cidrs, ipv6_cidrs, fetch_err)
}

async fn measure_tcp_latency(addr: SocketAddr, connect_timeout: Duration) -> Option<Duration> {
    let start = Instant::now();
    match timeout(connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            Some(start.elapsed())
        }
        _ => None,
    }
}

async fn screen_candidates<F>(
    ips: &[IpAddr],
    concurrency: usize,
    connect_timeout: Duration,
    mut on_progress: F,
) -> Vec<(IpAddr, f64)>
where
    F: FnMut(usize, usize),
{
    let total = ips.len();
    on_progress(0, total);
    let mut join_set = JoinSet::new();
    let mut results = Vec::new();
    let mut ip_iter = ips.iter().copied();
    let mut completed = 0_usize;

    for _ in 0..concurrency {
        let Some(ip) = ip_iter.next() else {
            break;
        };
        join_set.spawn(async move {
            let latency = measure_tcp_latency(SocketAddr::new(ip, 443), connect_timeout).await;
            (ip, latency)
        });
    }

    while let Some(res) = join_set.join_next().await {
        completed += 1;
        if let Ok((ip, Some(latency))) = res {
            results.push((ip, latency.as_secs_f64() * 1000.0));
        }
        on_progress(completed, total);
        if let Some(ip) = ip_iter.next() {
            join_set.spawn(async move {
                let latency = measure_tcp_latency(SocketAddr::new(ip, 443), connect_timeout).await;
                (ip, latency)
            });
        }
    }

    results.sort_by(|a, b| a.1.total_cmp(&b.1));
    results
}

async fn measure_throughput(ip: IpAddr, speedtest_url: &str) -> Result<f64, String> {
    let parsed =
        reqwest::Url::parse(speedtest_url).map_err(|e| format!("invalid speedtest URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "speedtest URL has no host".to_string())?;
    let port = parsed.port_or_known_default().unwrap_or(443);

    let client = reqwest::Client::builder()
        .resolve_to_addrs(host, &[SocketAddr::new(ip, port)])
        .connect_timeout(Duration::from_secs(5))
        .user_agent("crabdns-cf-speedtest/1.0")
        .build()
        .map_err(|e| format!("build client failed: {e}"))?;

    let start = Instant::now();
    let resp = timeout(THROUGHPUT_SEND_TIMEOUT, client.get(speedtest_url).send())
        .await
        .map_err(|_| "HTTP request timed out".to_string())?
        .map_err(|e| format!("HTTP request failed: {}", crate::format_error_chain(&e)))?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let mut resp = resp;
    let bytes = Arc::new(AtomicU64::new(0));
    let bytes_ref = Arc::clone(&bytes);
    let download = async move {
        while let Ok(Some(data)) = resp.chunk().await {
            bytes_ref.fetch_add(data.len() as u64, Ordering::Relaxed);
        }
    };

    let _ = timeout(THROUGHPUT_STREAM_DURATION, download).await;
    let elapsed_secs = start.elapsed().as_secs_f64();
    #[allow(clippy::cast_precision_loss)]
    let total_bytes = bytes.load(Ordering::Relaxed) as f64;

    if elapsed_secs <= 0.0 || total_bytes <= 0.0 {
        return Err("no bytes received".to_string());
    }

    Ok((total_bytes / elapsed_secs) / 1_000_000.0)
}

pub(crate) async fn speedtest_family<FL, FT>(
    ips: &[IpAddr],
    concurrency: usize,
    top_n: usize,
    speedtest_url: &str,
    on_latency_progress: FL,
    mut on_throughput_progress: FT,
) -> (Option<CfSpeedTestNode>, Vec<CfSpeedTestNode>)
where
    FL: FnMut(usize, usize),
    FT: FnMut(usize, usize, Option<String>),
{
    if ips.is_empty() {
        return (None, Vec::new());
    }

    let screened =
        screen_candidates(ips, concurrency, TCP_PROBE_TIMEOUT, on_latency_progress).await;
    if screened.is_empty() {
        return (None, Vec::new());
    }

    let throughput_total = top_n.min(screened.len());
    let mut nodes = Vec::with_capacity(throughput_total);
    for (idx, &(ip, latency_ms)) in screened.iter().take(top_n).enumerate() {
        on_throughput_progress(idx, throughput_total, Some(ip.to_string()));
        let (throughput_mbps, error) = match measure_throughput(ip, speedtest_url).await {
            Ok(mbps) => (Some((mbps * 100.0).round() / 100.0), None),
            Err(err) => (None, Some(err)),
        };
        nodes.push(CfSpeedTestNode {
            ip: ip.to_string(),
            latency_ms: (latency_ms * 100.0).round() / 100.0,
            throughput_mbps,
            error,
        });
        on_throughput_progress(idx + 1, throughput_total, Some(ip.to_string()));
    }

    // Prefer the highest throughput node; never pick a node whose HTTPS probe failed.
    nodes.sort_by(|a, b| match (a.throughput_mbps, b.throughput_mbps) {
        (Some(ta), Some(tb)) => tb.total_cmp(&ta),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.latency_ms.total_cmp(&b.latency_ms),
    });

    let best = nodes.iter().find(|n| n.throughput_mbps.is_some()).cloned();
    (best, nodes)
}

pub(crate) fn current_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Static fallback list of Cloudflare IPv4 CIDR ranges.
/// Source: <https://www.cloudflare.com/ips-v4>
pub(crate) const CLOUDFLARE_IPV4_RANGES: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

/// Static fallback list of Cloudflare IPv6 CIDR ranges.
/// Source: <https://www.cloudflare.com/ips-v6>
pub(crate) const CLOUDFLARE_IPV6_RANGES: &[&str] = &[
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

pub(crate) const CF_IPS_V4_URL: &str = "https://www.cloudflare.com/ips-v4";
pub(crate) const CF_IPS_V6_URL: &str = "https://www.cloudflare.com/ips-v6";

pub const DEFAULT_SPEEDTEST_URL: &str = "https://speed.cloudflare.com/__down?bytes=99999999";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, TS)]
#[ts(export)]
pub struct CfCdnConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub ipv6_enabled: bool,
    #[serde(default = "default_interval_secs")]
    #[ts(type = "number")]
    pub interval_secs: u64,
    #[serde(default = "default_speedtest_url")]
    pub speedtest_url: String,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_top_n")]
    pub top_n: usize,
    #[serde(default = "default_samples_per_cidr")]
    pub samples_per_cidr: usize,
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u32,
    #[serde(default)]
    pub excluded_domains: Vec<String>,
    #[serde(default)]
    pub custom_ipv4_cidrs: Vec<String>,
    #[serde(default)]
    pub custom_ipv6_cidrs: Vec<String>,
}

impl Default for CfCdnConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv6_enabled: true,
            interval_secs: default_interval_secs(),
            speedtest_url: default_speedtest_url(),
            concurrency: default_concurrency(),
            top_n: default_top_n(),
            samples_per_cidr: default_samples_per_cidr(),
            ttl_secs: default_ttl_secs(),
            excluded_domains: Vec::new(),
            custom_ipv4_cidrs: Vec::new(),
            custom_ipv6_cidrs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct CfSpeedTestNode {
    pub ip: String,
    pub latency_ms: f64,
    pub throughput_mbps: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum CfCdnTestPhase {
    #[default]
    Idle,
    ResolvingCidrs,
    LatencyV4,
    ThroughputV4,
    LatencyV6,
    ThroughputV6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    pub fn parse(cidr: &str) -> Option<Self> {
        let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
        let prefix: u8 = prefix_str.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let mask = if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        };
        Some(Self {
            network: u32::from(ip) & mask,
            mask,
            prefix,
        })
    }

    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from_be_bytes(ip.octets()) & self.mask) == self.network
    }

    pub fn sample(self, count: usize) -> Vec<Ipv4Addr> {
        let max_offset = if self.prefix == 0 {
            u32::MAX - 1
        } else if self.prefix >= 32 {
            0u32
        } else {
            (1u32 << (32 - self.prefix)).saturating_sub(1)
        };
        let take = u32::try_from(count).unwrap_or(u32::MAX).min(max_offset);
        (1..=take)
            .map(|offset| Ipv4Addr::from(self.network + offset))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Cidr {
    network: u128,
    mask: u128,
    prefix: u8,
}

impl Ipv6Cidr {
    pub fn parse(cidr: &str) -> Option<Self> {
        let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
        let prefix: u8 = prefix_str.parse().ok()?;
        if prefix > 128 {
            return None;
        }
        let ip: Ipv6Addr = ip_str.parse().ok()?;
        let mask = if prefix == 0 {
            0u128
        } else {
            !0u128 << (128 - prefix)
        };
        Some(Self {
            network: u128::from(ip) & mask,
            mask,
            prefix,
        })
    }

    pub const fn contains(self, ip: Ipv6Addr) -> bool {
        (u128::from_be_bytes(ip.octets()) & self.mask) == self.network
    }

    pub fn sample(self, count: usize) -> Vec<Ipv6Addr> {
        let max_offset = if self.prefix == 0 {
            u128::MAX - 1
        } else if self.prefix >= 128 {
            0u128
        } else {
            (1u128 << (128 - self.prefix)).saturating_sub(1)
        };
        let take = (count as u128).min(max_offset);
        (1..=take)
            .map(|offset| Ipv6Addr::from(self.network + offset))
            .collect()
    }
}

pub(crate) fn parse_v4_cidrs<'a>(iter: impl IntoIterator<Item = &'a str>) -> Vec<Ipv4Cidr> {
    iter.into_iter().filter_map(Ipv4Cidr::parse).collect()
}

pub(crate) fn parse_v6_cidrs<'a>(iter: impl IntoIterator<Item = &'a str>) -> Vec<Ipv6Cidr> {
    iter.into_iter().filter_map(Ipv6Cidr::parse).collect()
}
