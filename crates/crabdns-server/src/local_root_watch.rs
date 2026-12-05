use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use crabdns_core::{
    Config, DEFAULT_ROOT_ZONE_URL, DnsPipeline, fetch_and_store_root_zone_axfr,
    fetch_and_store_root_zone_with_anchors, load_root_zone_from_path_verified, parse_trust_anchors,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

const ROOT_ZONE_REFRESH_INTERVAL: Duration = Duration::from_hours(12);
const ROOT_ZONE_POLL_INTERVAL: Duration = Duration::from_secs(15);
const ROOT_ZONE_RETRY_BACKOFFS: &[Duration] = &[
    Duration::from_mins(1),
    Duration::from_mins(5),
    Duration::from_mins(30),
];

pub fn spawn_local_root_watch_task(
    config: Arc<ArcSwap<Config>>,
    pipeline: Arc<DnsPipeline>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut next_refresh_at = Instant::now();
        let mut failure_streak: usize = 0;

        loop {
            let cfg = config.load();
            let active = cfg.recursive.enabled && cfg.recursive.local_root_zone.unwrap_or(true);

            if active {
                refresh_local_root_tick(&cfg, &pipeline, &mut next_refresh_at, &mut failure_streak)
                    .await;
            } else {
                failure_streak = 0;
                next_refresh_at = Instant::now();
            }

            let sleep_for = if active {
                next_refresh_at
                    .saturating_duration_since(Instant::now())
                    .min(ROOT_ZONE_POLL_INTERVAL)
            } else {
                ROOT_ZONE_POLL_INTERVAL
            };

            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(sleep_for) => {}
            }
        }
    })
}

async fn refresh_local_root_tick(
    cfg: &Config,
    pipeline: &Arc<DnsPipeline>,
    next_refresh_at: &mut Instant,
    failure_streak: &mut usize,
) {
    let unloaded = pipeline.recursive_status().1.is_none();
    let custom_path = cfg
        .recursive
        .root_zone_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let offline = cfg.recursive.root_zone_offline.unwrap_or(false);

    if unloaded {
        let load_target = custom_path
            .clone()
            .unwrap_or_else(|| PathBuf::from(&cfg.bootstrap.data_dir).join("root.zone"));
        let check_expiry = custom_path.is_none();
        if try_load_cached_root(
            &load_target,
            pipeline,
            &cfg.dnssec_trust_anchors,
            check_expiry,
            cfg.recursive.dnssec_validate,
        )
        .await
        {
            *next_refresh_at = (*next_refresh_at).min(Instant::now() + ROOT_ZONE_REFRESH_INTERVAL);
        }
    }

    let due = Instant::now() >= *next_refresh_at || (unloaded && *failure_streak == 0);
    if !due {
        return;
    }

    if let Some(ref path) = custom_path {
        if try_load_cached_root(
            path,
            pipeline,
            &cfg.dnssec_trust_anchors,
            false,
            cfg.recursive.dnssec_validate,
        )
        .await
        {
            *failure_streak = 0;
            *next_refresh_at = Instant::now() + ROOT_ZONE_REFRESH_INTERVAL;
        } else {
            let backoff = ROOT_ZONE_RETRY_BACKOFFS
                .get(*failure_streak)
                .copied()
                .unwrap_or(ROOT_ZONE_REFRESH_INTERVAL);
            *failure_streak = failure_streak.saturating_add(1);
            *next_refresh_at = Instant::now() + backoff;
            tracing::warn!(
                path = %path.display(),
                retry_in_secs = backoff.as_secs(),
                "failed to load custom local root_zone_path; scheduled retry"
            );
        }
        return;
    }

    if offline {
        *next_refresh_at = Instant::now() + ROOT_ZONE_REFRESH_INTERVAL;
        return;
    }

    sync_network_root_zone(cfg, pipeline, next_refresh_at, failure_streak).await;
}

async fn sync_network_root_zone(
    cfg: &Config,
    pipeline: &Arc<DnsPipeline>,
    next_refresh_at: &mut Instant,
    failure_streak: &mut usize,
) {
    let trust_anchors = (!cfg.dnssec_trust_anchors.is_empty())
        .then(|| parse_trust_anchors(&cfg.dnssec_trust_anchors).ok())
        .flatten();
    let cache_path = PathBuf::from(&cfg.bootstrap.data_dir).join("root.zone");
    let xfr_servers = cfg
        .recursive
        .root_zone_xfr_servers
        .as_deref()
        .unwrap_or(&[]);
    let xfr_res = if xfr_servers.is_empty() {
        None
    } else {
        Some(
            fetch_and_store_root_zone_axfr(
                xfr_servers,
                &cache_path,
                &cfg.bootstrap_dns,
                trust_anchors.as_ref(),
            )
            .await,
        )
    };

    let sync_res = match xfr_res {
        Some(Ok(zone)) => Ok(zone),
        Some(Err(xfr_err)) => {
            tracing::warn!(
                error = %xfr_err,
                "RFC 8806 AXFR root zone sync failed; falling back to HTTPS"
            );
            let url = resolve_root_zone_url(cfg);
            fetch_and_store_root_zone_with_anchors(
                &url,
                &cache_path,
                &cfg.bootstrap_dns,
                trust_anchors.as_ref(),
            )
            .await
        }
        None => {
            let url = resolve_root_zone_url(cfg);
            fetch_and_store_root_zone_with_anchors(
                &url,
                &cache_path,
                &cfg.bootstrap_dns,
                trust_anchors.as_ref(),
            )
            .await
        }
    };

    match sync_res {
        Ok(zone) => {
            let stats = zone.stats();
            tracing::info!(
                tlds = stats.tld_count,
                nsecs = stats.nsec_count,
                "RFC 8806 local root zone refreshed"
            );
            pipeline.swap_local_root(Some(zone));
            *failure_streak = 0;
            *next_refresh_at = Instant::now() + ROOT_ZONE_REFRESH_INTERVAL;
        }
        Err(err) => {
            let backoff = ROOT_ZONE_RETRY_BACKOFFS
                .get(*failure_streak)
                .copied()
                .unwrap_or(ROOT_ZONE_REFRESH_INTERVAL);
            *failure_streak = failure_streak.saturating_add(1);
            *next_refresh_at = Instant::now() + backoff;
            tracing::warn!(
                retry_in_secs = backoff.as_secs(),
                error = %err,
                "RFC 8806 local root zone refresh failed; scheduled retry"
            );
        }
    }
}

fn resolve_root_zone_url(cfg: &Config) -> String {
    cfg.recursive
        .root_zone_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_ROOT_ZONE_URL)
        .to_string()
}

async fn try_load_cached_root(
    cache_path: &Path,
    pipeline: &DnsPipeline,
    trust_anchor_lines: &[String],
    check_expiry: bool,
    require_dnssec: bool,
) -> bool {
    if !cache_path.is_file() {
        return false;
    }
    let path_clone = cache_path.to_path_buf();
    let lines = trust_anchor_lines.to_vec();
    match tokio::task::spawn_blocking(move || {
        let anchors = (!lines.is_empty())
            .then(|| parse_trust_anchors(&lines).ok())
            .flatten();
        load_root_zone_from_path_verified(
            &path_clone,
            anchors.as_ref(),
            check_expiry,
            require_dnssec,
        )
    })
    .await
    {
        Ok(Ok(zone)) => {
            pipeline.swap_local_root(Some(zone));
            true
        }
        Ok(Err(err)) => {
            tracing::warn!(
                path = %cache_path.display(),
                error = %err,
                "rejected local root zone file"
            );
            false
        }
        Err(_) => false,
    }
}
