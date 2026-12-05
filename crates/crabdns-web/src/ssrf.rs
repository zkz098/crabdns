use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::http::StatusCode;
use crabdns_core::DnsPipeline;
use crabdns_storage::StorageEngine;
use serde::Serialize;

use crate::update_api::GH_PROXY_PREFIX;

const MAX_SUBSCRIPTION_BYTES: usize = 50 * 1024 * 1024;
const MAX_SUBSCRIPTION_REDIRECTS: usize = 5;
pub(crate) const DIRECT_GITHUB_TIMEOUT: Duration = Duration::from_secs(12);
pub(crate) const GITHUB_MIRROR_HOSTS: &[&str] = &[
    "github.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "objects.githubusercontent.com",
    "codeload.github.com",
    "release-assets.githubusercontent.com",
];

#[derive(Debug, Serialize)]
pub struct ApiError {
    pub error: String,
}

pub(crate) fn default_true() -> bool {
    true
}

pub(crate) type ApiResult<T> = std::result::Result<T, (StatusCode, Json<ApiError>)>;

pub(crate) fn err_response(
    status: StatusCode,
    msg: impl Into<String>,
) -> (StatusCode, Json<ApiError>) {
    (status, Json(ApiError { error: msg.into() }))
}

#[derive(Debug)]
struct SsrfSafeResolver;

pub(crate) async fn resolve_public_addrs(host: &str) -> std::io::Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 0)).await?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no IP addresses resolved for '{host}'"),
        ));
    }
    for addr in &addrs {
        if is_private_or_reserved_ip(addr.ip()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Subscription host '{host}' resolved to private IP {}",
                    addr.ip()
                ),
            ));
        }
    }
    Ok(addrs)
}

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolve_public_addrs(&host)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

pub fn build_subscription_http_client(allow_private: bool) -> reqwest::Client {
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_SUBSCRIPTION_REDIRECTS {
            return attempt.error("too many redirects");
        }
        match validate_subscription_url_with_policy(attempt.url().as_str(), allow_private) {
            Ok(_) => attempt.follow(),
            Err(err) => attempt.error(err),
        }
    });

    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(120))
        .user_agent("crabdns/0.1")
        .redirect(redirect_policy);
    if !allow_private {
        builder = builder.dns_resolver(Arc::new(SsrfSafeResolver));
    }
    builder.build().unwrap_or_default()
}

pub fn build_http_client() -> reqwest::Client {
    build_subscription_http_client(false)
}

pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0)
        }
    }
}

pub fn validate_subscription_url(raw: &str) -> Result<String, String> {
    validate_subscription_url_with_policy(raw, false)
}

pub fn validate_subscription_url_with_policy(
    raw: &str,
    allow_private: bool,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL cannot be empty".to_string());
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "Unsupported URL scheme '{other}'; use http or https"
            ));
        }
    }
    if !allow_private {
        let host = parsed
            .host_str()
            .ok_or_else(|| "URL must contain a host".to_string())?;
        let lower = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if lower == "localhost"
            || lower.ends_with(".localhost")
            || std::path::Path::new(&lower)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("local"))
        {
            return Err("Subscription URL host cannot be localhost or .local".to_string());
        }
        if let Ok(ip) = lower.parse::<IpAddr>()
            && is_private_or_reserved_ip(ip)
        {
            return Err(format!(
                "Subscription URL host '{ip}' is a private or reserved IP"
            ));
        }
    }
    Ok(trimmed.to_string())
}

pub async fn fetch_subscription_text(
    client: &reqwest::Client,
    url: &str,
) -> Result<String, String> {
    fetch_subscription_text_with_policy(client, url, false).await
}

pub(crate) async fn verify_url_ssrf_policy(url: &str, allow_private: bool) -> Result<(), String> {
    validate_subscription_url_with_policy(url, allow_private)?;

    if !allow_private
        && let Ok(parsed) = reqwest::Url::parse(url)
        && let Some(host) = parsed.host_str()
    {
        let port = parsed.port_or_known_default().unwrap_or(443);
        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        if clean_host.parse::<IpAddr>().is_err()
            && let Ok(addrs) = tokio::net::lookup_host((clean_host, port)).await
        {
            for addr in addrs {
                if is_private_or_reserved_ip(addr.ip()) {
                    return Err(format!(
                        "Subscription host '{clean_host}' resolved to private IP {}",
                        addr.ip()
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn github_mirror_url(raw_url: &str, mirror_prefix: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.starts_with(mirror_prefix) {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if !GITHUB_MIRROR_HOSTS
        .iter()
        .any(|candidate| host == *candidate)
    {
        return None;
    }
    let prefix = if mirror_prefix.ends_with('/') {
        mirror_prefix.to_string()
    } else {
        format!("{mirror_prefix}/")
    };
    Some(format!("{prefix}{trimmed}"))
}

struct AttemptError {
    message: String,
    retryable: bool,
    is_decode: bool,
}

fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(source) = current {
        let msg = source.to_string();
        if parts.last().is_none_or(|prev| prev != &msg) {
            parts.push(msg);
        }
        current = source.source();
    }
    parts.join(": ")
}

async fn fetch_single_subscription_once<F>(
    client: &reqwest::Client,
    url: &str,
    allow_private: bool,
    timeout_override: Option<Duration>,
    using_mirror: bool,
    force_identity: bool,
    on_progress: &mut F,
) -> Result<String, AttemptError>
where
    F: FnMut(u64, Option<u64>, bool),
{
    verify_url_ssrf_policy(url, allow_private)
        .await
        .map_err(|message| AttemptError {
            message,
            retryable: false,
            is_decode: false,
        })?;

    let mut req = client.get(url);
    if let Some(t) = timeout_override {
        req = req.timeout(t);
    }
    if force_identity {
        req = req.header(reqwest::header::ACCEPT_ENCODING, "identity");
    }

    let resp = req.send().await.map_err(|e| AttemptError {
        message: format!("Request failed: {}", format_error_chain(&e)),
        retryable: !e.is_redirect() && !e.is_builder(),
        is_decode: e.is_decode(),
    })?;

    if !resp.status().is_success() {
        let status = resp.status();
        return Err(AttemptError {
            message: format!("HTTP {status}"),
            retryable: status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS,
            is_decode: false,
        });
    }

    let total_bytes = resp.content_length().filter(|&v| v > 0);
    on_progress(0, total_bytes, using_mirror);
    let bytes =
        read_response_bounded_internal(resp, MAX_SUBSCRIPTION_BYTES, |downloaded, total| {
            on_progress(downloaded, total, using_mirror);
        })
        .await?;
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

async fn fetch_single_subscription_attempt<F>(
    client: &reqwest::Client,
    url: &str,
    allow_private: bool,
    timeout_override: Option<Duration>,
    using_mirror: bool,
    on_progress: &mut F,
) -> Result<String, String>
where
    F: FnMut(u64, Option<u64>, bool),
{
    const MAX_ATTEMPTS: u8 = 3;
    // Keep primary fast-fail when a mirror fallback is queued; retry fully otherwise.
    let max_attempts = if timeout_override.is_some() {
        1
    } else {
        MAX_ATTEMPTS
    };
    let mut force_identity = false;
    let mut last_err = None;

    for attempt in 1..=max_attempts {
        if attempt > 1 {
            let delay_ms = 500 * u64::from(attempt - 1);
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            on_progress(0, None, using_mirror);
        }
        match fetch_single_subscription_once(
            client,
            url,
            allow_private,
            timeout_override,
            using_mirror,
            force_identity,
            on_progress,
        )
        .await
        {
            Ok(text) => return Ok(text),
            Err(err) => {
                if !err.retryable || attempt == max_attempts {
                    return Err(err.message);
                }
                if err.is_decode {
                    force_identity = true;
                }
                tracing::info!(
                    url = %url,
                    attempt,
                    max_attempts,
                    force_identity,
                    error = %err.message,
                    "subscription fetch attempt failed, retrying"
                );
                last_err = Some(err.message);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| "Request failed".to_string()))
}

pub async fn fetch_subscription_text_with_policy(
    client: &reqwest::Client,
    url: &str,
    allow_private: bool,
) -> Result<String, String> {
    fetch_subscription_with_fallback_and_progress(
        client,
        url,
        allow_private,
        Some(GH_PROXY_PREFIX),
        |_, _, _| {},
    )
    .await
}

pub(crate) fn ordered_github_candidates(
    url: &str,
    mirror_prefix: Option<&str>,
    prefer_mirror: bool,
) -> Vec<(String, bool)> {
    let Some(mirror) = mirror_prefix.and_then(|prefix| github_mirror_url(url, prefix)) else {
        return vec![(url.to_string(), false)];
    };
    if prefer_mirror {
        vec![(mirror, true), (url.to_string(), false)]
    } else {
        vec![(url.to_string(), false), (mirror, true)]
    }
}

pub(crate) async fn fetch_subscription_with_fallback_and_progress<F>(
    client: &reqwest::Client,
    url: &str,
    allow_private: bool,
    mirror_prefix: Option<&str>,
    mut on_progress: F,
) -> Result<String, String>
where
    F: FnMut(u64, Option<u64>, bool),
{
    let candidates =
        ordered_github_candidates(url, mirror_prefix, crate::update_api::is_china_deployment());
    let has_fallback = candidates.len() > 1;
    let mut errors = Vec::new();

    for (idx, (candidate_url, using_mirror)) in candidates.iter().enumerate() {
        let is_last = idx + 1 == candidates.len();
        let timeout_override = if has_fallback && !is_last {
            Some(DIRECT_GITHUB_TIMEOUT)
        } else {
            None
        };
        if idx > 0 {
            on_progress(0, None, *using_mirror);
        }
        match fetch_single_subscription_attempt(
            client,
            candidate_url,
            allow_private,
            timeout_override,
            *using_mirror,
            &mut on_progress,
        )
        .await
        {
            Ok(text) => return Ok(text),
            Err(err) => {
                if !is_last {
                    tracing::info!(
                        url = %candidate_url,
                        using_mirror = *using_mirror,
                        error = %err,
                        "subscription fetch attempt failed, trying fallback"
                    );
                }
                errors.push(if *using_mirror {
                    format!("gh-proxy mirror failed: {err}")
                } else {
                    err
                });
            }
        }
    }

    Err(errors.join("; "))
}

pub(crate) async fn read_response_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    read_response_bounded_with_progress(resp, max_bytes, |_, _| {}).await
}

pub(crate) async fn read_response_bounded_with_progress<F>(
    resp: reqwest::Response,
    max_bytes: usize,
    on_progress: F,
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, Option<u64>),
{
    read_response_bounded_internal(resp, max_bytes, on_progress)
        .await
        .map_err(|e| e.message)
}

async fn read_response_bounded_internal<F>(
    mut resp: reqwest::Response,
    max_bytes: usize,
    mut on_progress: F,
) -> Result<Vec<u8>, AttemptError>
where
    F: FnMut(u64, Option<u64>),
{
    let total_len = resp.content_length().filter(|&v| v > 0);
    if let Some(len) = total_len
        && len > max_bytes as u64
    {
        return Err(AttemptError {
            message: "Subscription file exceeds 50 MB limit".to_string(),
            retryable: false,
            is_decode: false,
        });
    }

    let mut out = Vec::with_capacity(
        usize::try_from(total_len.unwrap_or(0))
            .unwrap_or(0)
            .min(max_bytes),
    );
    while let Some(chunk) = resp.chunk().await.map_err(|e| AttemptError {
        message: format!("Failed to read response body: {}", format_error_chain(&e)),
        retryable: true,
        is_decode: e.is_decode(),
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AttemptError {
                message: "Subscription file exceeds 50 MB limit".to_string(),
                retryable: false,
                is_decode: false,
            });
        }
        out.extend_from_slice(&chunk);
        on_progress(out.len() as u64, total_len);
    }
    Ok(out)
}

pub fn rebuild_filter_engine(
    storage: &StorageEngine,
    pipeline: &DnsPipeline,
) -> Result<(), String> {
    let start = Instant::now();
    let custom_rules = storage
        .load_custom_rules()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let custom_enabled = storage
        .load_custom_rules_enabled()
        .map_err(|e| e.to_string())?;
    let mut named_sources = storage
        .load_enabled_named_subscription_contents()
        .map_err(|e| e.to_string())?;
    let rewrites = storage.list_dns_rewrites().map_err(|e| e.to_string())?;
    let rewrite_lines: Vec<String> = rewrites
        .into_iter()
        .filter(|r| r.enabled)
        .map(|r| r.to_filter_rule())
        .collect();
    if !rewrite_lines.is_empty() {
        named_sources.push(("rewrites".to_string(), rewrite_lines.join("\n")));
    }

    pipeline
        .filter()
        .reload_from_named_sources(&custom_rules, custom_enabled, &named_sources);
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    pipeline.record_filter_reload(elapsed_ms);
    Ok(())
}

pub async fn rebuild_filter_engine_async(
    storage: &Arc<StorageEngine>,
    pipeline: &Arc<DnsPipeline>,
) -> Result<(), String> {
    let st = Arc::clone(storage);
    let pipe = Arc::clone(pipeline);
    tokio::task::spawn_blocking(move || rebuild_filter_engine(&st, &pipe))
        .await
        .map_err(|e| format!("filter rebuild task panicked: {e}"))?
}

pub(crate) async fn storage_blocking<T, F>(storage: &Arc<StorageEngine>, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&StorageEngine) -> crabdns_storage::Result<T> + Send + 'static,
{
    let st = Arc::clone(storage);
    tokio::task::spawn_blocking(move || f(&st))
        .await
        .map_err(|e| format!("storage task panicked: {e}"))?
        .map_err(|e| e.to_string())
}
