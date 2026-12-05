use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use crabdns_core::{
    Config, DEFAULT_ROOT_ZONE_URL, DnsPipeline, LocalRootZone,
    fetch_and_store_root_zone_with_bootstrap,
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
                let unloaded = pipeline.recursive_status().1.is_none();
                if unloaded {
                    let cache_path = PathBuf::from(&cfg.bootstrap.data_dir).join("root.zone");
                    if try_load_cached_root(&cache_path, &pipeline).await {
                        next_refresh_at =
                            next_refresh_at.min(Instant::now() + ROOT_ZONE_REFRESH_INTERVAL);
                    }
                }
                let due = Instant::now() >= next_refresh_at || (unloaded && failure_streak == 0);
                if due {
                    let cache_path = PathBuf::from(&cfg.bootstrap.data_dir).join("root.zone");
                    let url = resolve_root_zone_url(&cfg);
                    match fetch_and_store_root_zone_with_bootstrap(
                        &url,
                        &cache_path,
                        &cfg.bootstrap_dns,
                    )
                    .await
                    {
                        Ok(zone) => {
                            let stats = zone.stats();
                            tracing::info!(
                                tlds = stats.tld_count,
                                nsecs = stats.nsec_count,
                                "RFC 8806 local root zone refreshed"
                            );
                            pipeline.swap_local_root(Some(zone));
                            failure_streak = 0;
                            next_refresh_at = Instant::now() + ROOT_ZONE_REFRESH_INTERVAL;
                        }
                        Err(err) => {
                            let backoff = ROOT_ZONE_RETRY_BACKOFFS
                                .get(failure_streak)
                                .copied()
                                .unwrap_or(ROOT_ZONE_REFRESH_INTERVAL);
                            failure_streak = failure_streak.saturating_add(1);
                            next_refresh_at = Instant::now() + backoff;
                            tracing::warn!(
                                url = %url,
                                retry_in_secs = backoff.as_secs(),
                                error = %err,
                                "RFC 8806 local root zone refresh failed; scheduled retry"
                            );
                        }
                    }
                }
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

fn resolve_root_zone_url(cfg: &Config) -> String {
    cfg.recursive
        .root_zone_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_ROOT_ZONE_URL)
        .to_string()
}

async fn try_load_cached_root(cache_path: &Path, pipeline: &DnsPipeline) -> bool {
    if !cache_path.is_file() {
        return false;
    }
    let path_clone = cache_path.to_path_buf();
    if let Ok(Ok(parsed)) =
        tokio::task::spawn_blocking(move || LocalRootZone::load_from_file(&path_clone)).await
    {
        pipeline.swap_local_root(Some(Arc::new(parsed)));
        return true;
    }
    false
}
