use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use crabdns_core::{
    Config, DEFAULT_ROOT_ZONE_URL, DnsPipeline, LocalRootZone,
    fetch_and_store_root_zone_with_bootstrap,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const ROOT_ZONE_REFRESH_INTERVAL: Duration = Duration::from_hours(12);

pub fn spawn_local_root_watch_task(
    config: Arc<ArcSwap<Config>>,
    pipeline: Arc<DnsPipeline>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut loaded_from_disk = false;
        let mut interval = tokio::time::interval(ROOT_ZONE_REFRESH_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let cfg = config.load();
                    let active = cfg.recursive.enabled
                        && cfg.recursive.local_root_zone.unwrap_or(true);
                    if !active {
                        continue;
                    }
                    let cache_path = PathBuf::from(&cfg.bootstrap.data_dir).join("root.zone");
                    if !loaded_from_disk && cache_path.is_file() {
                        let path_clone = cache_path.clone();
                        if let Ok(Ok(parsed)) = tokio::task::spawn_blocking(move || {
                            LocalRootZone::load_from_file(&path_clone)
                        })
                        .await
                        {
                            pipeline.swap_local_root(Some(Arc::new(parsed)));
                            loaded_from_disk = true;
                        }
                    }
                    let url = cfg
                        .recursive
                        .root_zone_url
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(DEFAULT_ROOT_ZONE_URL)
                        .to_string();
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
                            loaded_from_disk = true;
                        }
                        Err(err) => {
                            tracing::debug!(
                                url = %url,
                                error = %err,
                                "RFC 8806 local root zone refresh skipped or failed"
                            );
                        }
                    }
                }
            }
        }
    })
}
