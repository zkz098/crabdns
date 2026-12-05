use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::dnssec::TrustAnchors;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, Record, RecordType};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use ts_rs::TS;

use crate::error::{CoreError, Result};
use crate::local_root::{DEFAULT_ROOT_ZONE_URL, FALLBACK_ROOT_ZONE_URLS, LocalRootZone};
use crate::upstream::next_tx_id;

const MAX_ROOT_ZONE_BYTES: usize = 32 * 1024 * 1024;

/// Progress snapshot for downloading the RFC 8806 root zone file.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RootZoneDownloadProgress {
    pub in_progress: bool,
    #[ts(type = "number")]
    pub downloaded_bytes: u64,
    #[ts(type = "number | null")]
    pub total_bytes: Option<u64>,
    pub attempt: u8,
    pub max_attempts: u8,
}

/// Fetches the root zone over HTTPS from `url`, validates it by parsing, and
/// atomically writes it to `cache_path`.
pub async fn fetch_and_store_root_zone(url: &str, cache_path: &Path) -> Result<Arc<LocalRootZone>> {
    fetch_and_store_root_zone_with_bootstrap(url, cache_path, &[]).await
}

/// Fetches the root zone over HTTPS using `bootstrap_dns` (falling back to public
/// bootstrap IPs when empty) to avoid self-referential DNS loops when system DNS
/// points to `CrabDNS` itself.
pub async fn fetch_and_store_root_zone_with_bootstrap(
    url: &str,
    cache_path: &Path,
    bootstrap_dns: &[String],
) -> Result<Arc<LocalRootZone>> {
    fetch_and_store_root_zone_with_progress(url, cache_path, bootstrap_dns, |_| {}).await
}

/// Fetches the root zone over HTTPS using `bootstrap_dns`, validating signatures
/// against `trust_anchors` (or the default IANA root trust anchors when `None`).
pub async fn fetch_and_store_root_zone_with_anchors(
    url: &str,
    cache_path: &Path,
    bootstrap_dns: &[String],
    trust_anchors: Option<&TrustAnchors>,
) -> Result<Arc<LocalRootZone>> {
    fetch_and_store_root_zone_with_progress_and_anchors(
        url,
        cache_path,
        bootstrap_dns,
        trust_anchors,
        |_| {},
    )
    .await
}

/// Fetches the root zone over HTTPS using `bootstrap_dns`, reporting download
/// progress via `on_progress`, validates it, and atomically writes `cache_path`.
pub async fn fetch_and_store_root_zone_with_progress<F>(
    url: &str,
    cache_path: &Path,
    bootstrap_dns: &[String],
    on_progress: F,
) -> Result<Arc<LocalRootZone>>
where
    F: FnMut(RootZoneDownloadProgress),
{
    fetch_and_store_root_zone_with_progress_and_anchors(
        url,
        cache_path,
        bootstrap_dns,
        None,
        on_progress,
    )
    .await
}

async fn fetch_and_store_root_zone_with_progress_and_anchors<F>(
    url: &str,
    cache_path: &Path,
    bootstrap_dns: &[String],
    trust_anchors: Option<&TrustAnchors>,
    mut on_progress: F,
) -> Result<Arc<LocalRootZone>>
where
    F: FnMut(RootZoneDownloadProgress),
{
    let client = build_root_zone_client(bootstrap_dns)?;
    let body = download_root_zone_text(&client, url, &mut on_progress).await?;
    let parsed = Arc::new(LocalRootZone::from_zone_text(&body)?);
    if parsed.root_soa.is_none() || parsed.known_tlds.len() < 100 {
        return Err(CoreError::Config(
            "downloaded root zone failed sanity check (missing SOA or insufficient TLDs)"
                .to_string(),
        ));
    }
    let default_anchors = TrustAnchors::default();
    parsed.verify_signatures(trust_anchors.unwrap_or(&default_anchors), false)?;
    atomic_write_root_zone(cache_path, &body);
    Ok(parsed)
}

/// Loads a root zone from a local file path, optionally checking SOA expiration and
/// verifying DNSSEC `DNSKEY`/`SOA` signatures against `trust_anchors`.
pub fn load_root_zone_from_path_verified(
    path: &Path,
    trust_anchors: Option<&TrustAnchors>,
    check_expiry: bool,
    require_dnssec: bool,
) -> Result<Arc<LocalRootZone>> {
    let zone = if check_expiry {
        LocalRootZone::load_from_file(path)?
    } else {
        let content = std::fs::read_to_string(path).map_err(|e| {
            CoreError::Config(format!("failed to read root zone {}: {e}", path.display()))
        })?;
        LocalRootZone::from_zone_text(&content)?
    };
    let default_anchors = TrustAnchors::default();
    let anchors = trust_anchors.unwrap_or(&default_anchors);
    zone.verify_signatures(anchors, require_dnssec)?;
    Ok(Arc::new(zone))
}

/// Fetches the RFC 8806 root zone via DNS AXFR over TCP (port 53) from the first
/// reachable server in `servers`, verifies its DNSSEC signatures, and stores it to `cache_path`.
pub async fn fetch_and_store_root_zone_axfr(
    servers: &[String],
    cache_path: &Path,
    bootstrap_dns: &[String],
    trust_anchors: Option<&TrustAnchors>,
) -> Result<Arc<LocalRootZone>> {
    if servers.is_empty() {
        return Err(CoreError::Config(
            "root_zone_xfr_servers is empty".to_string(),
        ));
    }
    let default_anchors = TrustAnchors::default();
    let anchors = trust_anchors.unwrap_or(&default_anchors);

    let mut last_err = None;
    for raw_server in servers {
        let trimmed = raw_server.trim();
        if trimmed.is_empty() {
            continue;
        }
        match axfr_single_server(trimmed, bootstrap_dns).await {
            Ok(records) => {
                let zone = LocalRootZone::from_records(&records)?;
                if zone.root_soa.is_none() || zone.known_tlds.len() < 100 {
                    last_err = Some(CoreError::Config(format!(
                        "AXFR from {trimmed} returned incomplete root zone"
                    )));
                    continue;
                }
                if let Err(err) = zone.verify_signatures(anchors, false) {
                    last_err = Some(err);
                    continue;
                }
                write_axfr_records_to_cache(cache_path, &records);
                return Ok(Arc::new(zone));
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| CoreError::Upstream("all AXFR root servers failed".to_string())))
}

fn write_axfr_records_to_cache(cache_path: &Path, records: &[Record]) {
    let mut text = String::with_capacity(records.len() * 80);
    let mut wrote_root_soa = false;
    for rec in records {
        if rec.name.is_root() && rec.record_type() == RecordType::SOA {
            if wrote_root_soa {
                continue;
            }
            wrote_root_soa = true;
        }
        let _ = writeln!(text, "{rec}");
    }
    atomic_write_root_zone(cache_path, &text);
}

fn atomic_write_root_zone(cache_path: &Path, body: &str) {
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = cache_path.with_extension("zone.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, cache_path);
    }
}

async fn resolve_xfr_addrs(server: &str, bootstrap_dns: &[String]) -> Result<Vec<SocketAddr>> {
    if let Ok(addr) = server.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, 53)]);
    }
    let (host, port) = if let Some((h, p)) = server.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port_num) = p.parse::<u16>()
    {
        (h.to_string(), port_num)
    } else {
        (server.trim_matches(['[', ']']).to_string(), 53)
    };

    if !bootstrap_dns.is_empty()
        && let Ok(resolver) =
            crate::upstream::BootstrapResolver::new(bootstrap_dns, Duration::from_secs(5))
        && let Ok(addrs) = resolver.resolve_socket_addrs(&host, port).await
        && !addrs.is_empty()
    {
        return Ok(addrs);
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| CoreError::Upstream(format!("failed to resolve AXFR host '{server}': {e}")))?
        .collect();
    if resolved.is_empty() {
        return Err(CoreError::Upstream(format!(
            "no addresses resolved for AXFR host '{server}'"
        )));
    }
    Ok(resolved)
}

async fn axfr_single_server(server: &str, bootstrap_dns: &[String]) -> Result<Vec<Record>> {
    let addrs = resolve_xfr_addrs(server, bootstrap_dns).await?;
    let mut stream = None;
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                stream = Some(s);
                break;
            }
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(_) => last_err = Some("TCP connect timeout".to_string()),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        CoreError::Upstream(format!(
            "failed to connect to AXFR server '{server}': {}",
            last_err.unwrap_or_default()
        ))
    })?;

    let tx_id = next_tx_id();
    let mut query = Message::new(tx_id, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(Name::root(), RecordType::AXFR));
    let wire = query
        .to_vec()
        .map_err(|e| CoreError::Protocol(format!("failed to encode AXFR query: {e}")))?;
    let len_prefix = u16::try_from(wire.len())
        .map_err(|_| CoreError::Protocol("AXFR query exceeds u16 length".to_string()))?;

    tokio::time::timeout(Duration::from_secs(10), async {
        stream.write_all(&len_prefix.to_be_bytes()).await?;
        stream.write_all(&wire).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| CoreError::Upstream(format!("AXFR write timeout to '{server}'")))?
    .map_err(|e| CoreError::Upstream(format!("AXFR write failed to '{server}': {e}")))?;

    let mut records = Vec::with_capacity(16_384);
    let mut soa_count: usize = 0;
    let mut total_bytes: usize = 0;
    let transfer_deadline = tokio::time::Instant::now() + Duration::from_secs(60);

    loop {
        let mut len_buf = [0_u8; 2];
        tokio::time::timeout_at(transfer_deadline, stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| CoreError::Upstream(format!("AXFR read timeout from '{server}'")))?
            .map_err(|e| CoreError::Upstream(format!("AXFR read failed from '{server}': {e}")))?;
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        total_bytes = total_bytes.saturating_add(msg_len);
        if total_bytes > MAX_ROOT_ZONE_BYTES {
            return Err(CoreError::Upstream(
                "AXFR root zone response exceeds 32 MiB safety limit".to_string(),
            ));
        }

        let mut msg_buf = vec![0_u8; msg_len];
        tokio::time::timeout_at(transfer_deadline, stream.read_exact(&mut msg_buf))
            .await
            .map_err(|_| CoreError::Upstream(format!("AXFR body timeout from '{server}'")))?
            .map_err(|e| CoreError::Upstream(format!("AXFR body failed from '{server}': {e}")))?;

        let msg = Message::from_vec(&msg_buf)
            .map_err(|e| CoreError::Protocol(format!("invalid AXFR DNS message: {e}")))?;
        if msg.id != tx_id {
            return Err(CoreError::Protocol(
                "AXFR transaction ID mismatch".to_string(),
            ));
        }
        if msg.response_code != ResponseCode::NoError {
            return Err(CoreError::Upstream(format!(
                "AXFR server '{server}' returned {}",
                msg.response_code
            )));
        }
        if msg.answers.is_empty() {
            return Err(CoreError::Upstream(format!(
                "AXFR server '{server}' returned empty answer frame"
            )));
        }

        for rec in msg.answers {
            if rec.name.is_root() && rec.record_type() == RecordType::SOA {
                soa_count += 1;
            }
            records.push(rec);
        }
        if soa_count >= 2 {
            break;
        }
    }

    Ok(records)
}

fn build_root_zone_client(bootstrap_dns: &[String]) -> Result<reqwest::Client> {
    let fallback_specs = [
        "1.1.1.1".to_string(),
        "8.8.8.8".to_string(),
        "223.5.5.5".to_string(),
    ];
    let specs = if bootstrap_dns.is_empty() {
        &fallback_specs[..]
    } else {
        bootstrap_dns
    };
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .read_timeout(std::time::Duration::from_secs(20))
        .timeout(std::time::Duration::from_secs(60))
        .user_agent(concat!("CrabDNS/", env!("CARGO_PKG_VERSION")));
    if let Ok(resolver) =
        crate::upstream::BootstrapResolver::new(specs, std::time::Duration::from_secs(5))
        && !resolver.is_empty()
    {
        builder = builder.dns_resolver(Arc::new(resolver));
    }
    builder
        .build()
        .map_err(|e| CoreError::Upstream(format!("failed to build HTTP client: {e}")))
}

async fn download_root_zone_text<F>(
    client: &reqwest::Client,
    url: &str,
    on_progress: &mut F,
) -> Result<String>
where
    F: FnMut(RootZoneDownloadProgress),
{
    let candidate_urls: Vec<&str> = if url == DEFAULT_ROOT_ZONE_URL {
        FALLBACK_ROOT_ZONE_URLS.to_vec()
    } else {
        vec![url]
    };
    let mut last_err = None;
    for candidate in candidate_urls {
        match download_single_url(client, candidate, on_progress).await {
            Ok(body) => return Ok(body),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| CoreError::Upstream("failed to download root zone".to_string())))
}

async fn download_single_url<F>(
    client: &reqwest::Client,
    url: &str,
    on_progress: &mut F,
) -> Result<String>
where
    F: FnMut(RootZoneDownloadProgress),
{
    const MAX_ATTEMPTS: u8 = 3;
    let mut force_identity = false;
    let mut last_err = None;

    for attempt in 1..=MAX_ATTEMPTS {
        if attempt > 1 {
            let delay_ms = 500 * u64::from(attempt - 1);
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        on_progress(RootZoneDownloadProgress {
            in_progress: true,
            downloaded_bytes: 0,
            total_bytes: None,
            attempt,
            max_attempts: MAX_ATTEMPTS,
        });
        match fetch_root_zone_once(
            client,
            url,
            force_identity,
            attempt,
            MAX_ATTEMPTS,
            on_progress,
        )
        .await
        {
            Ok(body) => return Ok(body),
            Err((err, should_fallback_identity)) => {
                if should_fallback_identity {
                    force_identity = true;
                }
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| CoreError::Upstream("failed to download root zone".to_string())))
}

async fn fetch_root_zone_once<F>(
    client: &reqwest::Client,
    url: &str,
    force_identity: bool,
    attempt: u8,
    max_attempts: u8,
    on_progress: &mut F,
) -> std::result::Result<String, (CoreError, bool)>
where
    F: FnMut(RootZoneDownloadProgress),
{
    let mut req = client.get(url);
    if force_identity {
        req = req.header(reqwest::header::ACCEPT_ENCODING, "identity");
    }
    let mut resp = req.send().await.map_err(|e| {
        (
            CoreError::Upstream(format!(
                "failed to download root zone: {}",
                format_error_chain(&e)
            )),
            false,
        )
    })?;
    if !resp.status().is_success() {
        return Err((
            CoreError::Upstream(format!(
                "root zone download returned HTTP {}",
                resp.status()
            )),
            false,
        ));
    }

    let total_bytes = resp.content_length();
    let mut buf = Vec::with_capacity(
        total_bytes
            .and_then(|n| usize::try_from(n).ok())
            .map_or(2 * 1024 * 1024, |n| n.min(MAX_ROOT_ZONE_BYTES)),
    );
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let is_decode = e.is_decode();
        (
            CoreError::Upstream(format!(
                "failed to read root zone body: {}",
                format_error_chain(&e)
            )),
            is_decode,
        )
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_ROOT_ZONE_BYTES {
            return Err((
                CoreError::Upstream("root zone response exceeds 32 MiB safety limit".to_string()),
                false,
            ));
        }
        buf.extend_from_slice(&chunk);
        on_progress(RootZoneDownloadProgress {
            in_progress: true,
            downloaded_bytes: buf.len() as u64,
            total_bytes,
            attempt,
            max_attempts,
        });
    }

    String::from_utf8(buf).map_err(|e| {
        (
            CoreError::Upstream(format!("root zone body is not valid UTF-8: {e}")),
            false,
        )
    })
}

fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(source) = current {
        parts.push(source.to_string());
        current = source.source();
    }
    parts.join(": ")
}
