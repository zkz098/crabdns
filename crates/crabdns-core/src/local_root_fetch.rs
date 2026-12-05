use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error::{CoreError, Result};
use crate::local_root::{DEFAULT_ROOT_ZONE_URL, FALLBACK_ROOT_ZONE_URLS, LocalRootZone};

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

/// Fetches the root zone over HTTPS using `bootstrap_dns`, reporting download
/// progress via `on_progress`, validates it, and atomically writes `cache_path`.
pub async fn fetch_and_store_root_zone_with_progress<F>(
    url: &str,
    cache_path: &Path,
    bootstrap_dns: &[String],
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
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = cache_path.with_extension("zone.tmp");
    if std::fs::write(&tmp, &body).is_ok() {
        let _ = std::fs::rename(&tmp, cache_path);
    }
    Ok(parsed)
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
    const MAX_ROOT_ZONE_BYTES: usize = 32 * 1024 * 1024;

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
