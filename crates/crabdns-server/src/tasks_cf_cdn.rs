use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use crabdns_core::{Config, DnsPipeline};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

fn delay_interval(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

fn current_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

pub fn spawn_cf_cdn_speedtest_task(
    config: Arc<ArcSwap<Config>>,
    pipeline: Arc<DnsPipeline>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Short initial delay so listeners start up first.
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }

        let mut interval = delay_interval(Duration::from_secs(30));
        loop {
            let cf_cfg = config.load().cf_cdn.clone();
            if cf_cfg.enabled {
                let status = pipeline.cf_cdn_manager().status();
                let interval_ms = cf_cfg.interval_secs.max(60).saturating_mul(1000);
                let now_ms = current_unix_ms();
                let due = match status.last_run_unix_ms {
                    None => true,
                    Some(last) => now_ms.saturating_sub(last) >= interval_ms,
                };
                if due && !status.testing {
                    let result = pipeline.cf_cdn_manager().run_speedtest().await;
                    tracing::info!(
                        best_ipv4 = ?result.best_ipv4,
                        best_ipv6 = ?result.best_ipv6,
                        error = ?result.last_error,
                        "Cloudflare CDN speed test finished"
                    );
                }
            }

            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {}
            }
        }
    })
}
