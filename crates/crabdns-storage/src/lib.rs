use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crabdns_core::{
    ClientGroup, ClientProfile, DnsRewriteEntry, QueryEvent, QueryOutcome, RuntimeConfig,
    StorageProfile,
};

pub mod client_stats;
pub mod config_history;
mod log_sink;
mod maintenance;
mod models;
pub use client_stats::{ClientActivityStats, ClientProtocolCounts, ClientStatsTracker};
pub use config_history::{ConfigSnapshotMeta, SplitDnsListMeta};
use fjall::config::{BlockSizePolicy, FilterPolicy, PinningPolicy};
use fjall::{Database, Keyspace, KeyspaceCreateOptions};
pub use log_sink::spawn_log_sink;
use models::{
    BoundedCountMap, FjallPreset, HOUR_MS, KEY_CLIENT_GROUPS, KEY_CLIENTS, KEY_COUNTERS,
    KEY_CUSTOM_RULES, KEY_CUSTOM_RULES_ENABLED, KEY_DNS_REWRITES, KEY_RUNTIME_CONFIG,
    KEY_SUBSCRIPTIONS, KEY_TIMESERIES, MAX_LOG_SCAN, PersistedCounters, TIMESERIES_BUCKETS,
    TIMESERIES_RETENTION_MS, available_disk_bytes, detect_effective_memory_limit_bytes,
    evaluate_memory_pressure, read_process_rss_anon_bytes,
};
pub use models::{
    CompiledLogsFilter, FilterSubscription, LogsFilter, Result, StatsSnapshot, StorageError,
    StorageRuntimeMetrics, TimeSeriesPoint, TopItem,
};
use tokio::sync::Mutex;
pub struct StorageEngine {
    data_dir: PathBuf,
    effective_profile: StorageProfile,
    db: Database,
    logs: Keyspace,
    meta: Keyspace,
    sub_contents: Keyspace,
    dns_cache: Keyspace,
    seq: AtomicU64,
    pub(crate) total_queries: AtomicU64,
    pub(crate) blocked_queries: AtomicU64,
    pub(crate) cached_queries: AtomicU64,
    pub(crate) rewritten_queries: AtomicU64,
    pub(crate) error_queries: AtomicU64,
    pub(crate) domain_counts: BoundedCountMap,
    pub(crate) blocked_counts: BoundedCountMap,
    pub(crate) client_counts: BoundedCountMap,
    pub(crate) client_stats: ClientStatsTracker,
    pub(crate) hourly_buckets: std::sync::Mutex<HashMap<u64, TimeSeriesPoint>>,
    sub_lock: Mutex<()>,
    client_lock: Mutex<()>,
    config_lock: Mutex<()>,
    rewrite_lock: Mutex<()>,
    pub(crate) log_batches_written: AtomicU64,
    pub(crate) log_batch_failures: AtomicU64,
    pub(crate) log_batches_retried: AtomicU64,
    pub(crate) log_batches_degraded_dropped: AtomicU64,
    pub(crate) log_disk_degraded: AtomicBool,
    pub(crate) disk_pressure_active: AtomicBool,
    memory_limit_bytes: Option<u64>,
    pub(crate) memory_pressure_active: AtomicBool,
    pub(crate) log_quota_pressure_active: AtomicBool,
    pub(crate) log_flush_total_us: AtomicU64,
    log_pruned_total: AtomicU64,
}

fn open_keyspaces(
    db: &Database,
    preset: &FjallPreset,
) -> Result<(Keyspace, Keyspace, Keyspace, Keyspace)> {
    let logs = db.keyspace("logs", || {
        KeyspaceCreateOptions::default()
            .max_memtable_size(preset.logs_memtable_bytes)
            .filter_policy(FilterPolicy::disabled())
            .filter_block_pinning_policy(PinningPolicy::disabled())
            .index_block_pinning_policy(PinningPolicy::disabled())
            .data_block_size_policy(BlockSizePolicy::all(preset.logs_data_block_bytes))
    })?;
    let small_keyspace_opts = || {
        let opts = KeyspaceCreateOptions::default().max_memtable_size(preset.small_memtable_bytes);
        if preset.pin_small_blocks {
            opts
        } else {
            opts.index_block_pinning_policy(PinningPolicy::disabled())
                .filter_block_pinning_policy(PinningPolicy::disabled())
        }
    };
    let meta = db.keyspace("meta", small_keyspace_opts)?;
    let sub_contents = db.keyspace("sub_contents", small_keyspace_opts)?;
    let dns_cache = db.keyspace("dns_cache", small_keyspace_opts)?;
    Ok((logs, meta, sub_contents, dns_cache))
}

impl StorageEngine {
    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_with_profile(data_dir, StorageProfile::Auto)
    }

    pub fn open_with_profile(data_dir: &Path, profile: StorageProfile) -> Result<Self> {
        let preset = FjallPreset::from_profile(profile);
        let memory_limit_bytes = detect_effective_memory_limit_bytes();
        tracing::info!(
            requested = ?profile,
            effective = ?preset.effective_profile,
            cache_bytes = preset.cache_bytes,
            logs_memtable_bytes = preset.logs_memtable_bytes,
            max_journal_bytes = preset.max_journal_bytes,
            pin_small_blocks = preset.pin_small_blocks,
            logs_data_block_bytes = preset.logs_data_block_bytes,
            memory_limit_bytes,
            "opening fjall storage engine"
        );
        let db = Database::builder(data_dir.join("fjall"))
            .cache_size(preset.cache_bytes)
            .max_journaling_size(preset.max_journal_bytes)
            .max_cached_files(Some(preset.max_cached_files))
            .worker_threads(preset.worker_threads)
            .open()?;
        let (logs, meta, sub_contents, dns_cache) = open_keyspaces(&db, &preset)?;

        let persisted = match meta.get(KEY_COUNTERS)? {
            Some(bytes) => match serde_json::from_slice::<PersistedCounters>(&bytes) {
                Ok(counters) => counters,
                Err(err) => {
                    tracing::warn!(error = %err, "failed to decode persisted counters, resetting to default");
                    PersistedCounters::default()
                }
            },
            None => PersistedCounters::default(),
        };

        let restored_buckets = match meta.get(KEY_TIMESERIES)? {
            Some(bytes) => match serde_json::from_slice::<Vec<TimeSeriesPoint>>(&bytes) {
                Ok(points) => points.into_iter().map(|p| (p.timestamp_ms, p)).collect(),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to decode persisted timeseries, resetting to empty");
                    HashMap::new()
                }
            },
            None => HashMap::new(),
        };

        let initial_seq = match logs.iter().next_back() {
            Some(guard) => match guard.key() {
                Ok(key) if key.len() >= 16 => {
                    let mut buf = [0_u8; 8];
                    buf.copy_from_slice(&key[8..16]);
                    u64::from_be_bytes(buf).saturating_add(1)
                }
                _ => 0,
            },
            None => 0,
        };

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            effective_profile: preset.effective_profile,
            db,
            logs,
            meta,
            sub_contents,
            dns_cache,
            seq: AtomicU64::new(initial_seq),
            total_queries: AtomicU64::new(persisted.total),
            blocked_queries: AtomicU64::new(persisted.blocked),
            cached_queries: AtomicU64::new(persisted.cached),
            rewritten_queries: AtomicU64::new(persisted.rewritten),
            error_queries: AtomicU64::new(persisted.error),
            domain_counts: BoundedCountMap::new(),
            blocked_counts: BoundedCountMap::new(),
            client_counts: BoundedCountMap::new(),
            client_stats: ClientStatsTracker::new(),
            hourly_buckets: std::sync::Mutex::new(restored_buckets),
            sub_lock: Mutex::new(()),
            client_lock: Mutex::new(()),
            config_lock: Mutex::new(()),
            rewrite_lock: Mutex::new(()),
            log_batches_written: AtomicU64::new(0),
            log_batch_failures: AtomicU64::new(0),
            log_batches_retried: AtomicU64::new(0),
            log_batches_degraded_dropped: AtomicU64::new(0),
            log_disk_degraded: AtomicBool::new(false),
            disk_pressure_active: AtomicBool::new(false),
            memory_limit_bytes,
            memory_pressure_active: AtomicBool::new(false),
            log_quota_pressure_active: AtomicBool::new(false),
            log_flush_total_us: AtomicU64::new(0),
            log_pruned_total: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn effective_storage_profile(&self) -> StorageProfile {
        self.effective_profile
    }

    #[must_use]
    pub fn is_disk_pressure_active(&self) -> bool {
        self.disk_pressure_active.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn is_memory_pressure_active(&self) -> bool {
        self.memory_pressure_active.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn is_log_quota_pressure_active(&self) -> bool {
        self.log_quota_pressure_active.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn should_degrade_log_writes(&self) -> bool {
        self.is_disk_pressure_active()
            || self.is_memory_pressure_active()
            || self.is_log_quota_pressure_active()
    }

    pub fn refresh_memory_pressure(&self) -> bool {
        let Some(limit_bytes) = self.memory_limit_bytes else {
            return self.is_memory_pressure_active();
        };
        let Some(rss_anon_bytes) = read_process_rss_anon_bytes() else {
            return self.is_memory_pressure_active();
        };
        let prev = self.memory_pressure_active.load(Ordering::Relaxed);
        let next = evaluate_memory_pressure(prev, rss_anon_bytes, limit_bytes);
        if next != prev {
            self.memory_pressure_active.store(next, Ordering::Relaxed);
            if next {
                tracing::warn!(
                    rss_anon_bytes,
                    limit_bytes,
                    "memory pressure detected; degrading query log disk writes to in-memory stats"
                );
            } else {
                tracing::info!(
                    rss_anon_bytes,
                    limit_bytes,
                    "memory pressure cleared; resuming query log disk writes"
                );
            }
        }
        next
    }

    #[must_use]
    pub fn available_disk_bytes(&self) -> Option<u64> {
        available_disk_bytes(&self.data_dir)
    }

    pub fn runtime_metrics(&self) -> StorageRuntimeMetrics {
        StorageRuntimeMetrics {
            log_batches_written: self.log_batches_written.load(Ordering::Relaxed),
            log_batch_failures: self.log_batch_failures.load(Ordering::Relaxed),
            log_batches_retried: self.log_batches_retried.load(Ordering::Relaxed),
            log_batches_degraded_dropped: self.log_batches_degraded_dropped.load(Ordering::Relaxed),
            log_disk_degraded: self.log_disk_degraded.load(Ordering::Relaxed),
            disk_pressure_active: self.disk_pressure_active.load(Ordering::Relaxed),
            memory_pressure_active: self.memory_pressure_active.load(Ordering::Relaxed),
            log_quota_pressure_active: self.log_quota_pressure_active.load(Ordering::Relaxed),
            log_flush_total_us: self.log_flush_total_us.load(Ordering::Relaxed),
            log_pruned_total: self.log_pruned_total.load(Ordering::Relaxed),
        }
    }

    pub fn subscription_lock(&self) -> &Mutex<()> {
        &self.sub_lock
    }
    pub fn client_lock(&self) -> &Mutex<()> {
        &self.client_lock
    }
    pub fn config_lock(&self) -> &Mutex<()> {
        &self.config_lock
    }
    pub fn rewrite_lock(&self) -> &Mutex<()> {
        &self.rewrite_lock
    }

    pub fn record_batch(&self, events: &[QueryEvent]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }

        let mut delta_total = 0_u64;
        let mut delta_blocked = 0_u64;
        let mut delta_cached = 0_u64;
        let mut delta_rewritten = 0_u64;
        let mut delta_error = 0_u64;

        let mut batch = self.db.batch();
        for event in events {
            delta_total += 1;
            match event.outcome {
                QueryOutcome::Blocked => delta_blocked += 1,
                QueryOutcome::Cached => delta_cached += 1,
                QueryOutcome::Rewritten => delta_rewritten += 1,
                QueryOutcome::Error => delta_error += 1,
                QueryOutcome::Forwarded => {}
            }
            let ts_ms = event.timestamp.timestamp_millis().max(0).cast_unsigned();
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let key = encode_log_key(ts_ms, seq);
            let value = serde_json::to_vec(event)?;
            batch.insert(&self.logs, key, value);
        }

        let mut buckets_guard = self
            .hourly_buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (next_buckets, ts_bytes) = {
            let mut next_buckets = buckets_guard.clone();
            let mut max_bucket_ms = 0_u64;
            for event in events {
                let ts_ms = event.timestamp.timestamp_millis().max(0).cast_unsigned();
                let bucket_ms = (ts_ms / HOUR_MS) * HOUR_MS;
                max_bucket_ms = max_bucket_ms.max(bucket_ms);
                let point = next_buckets
                    .entry(bucket_ms)
                    .or_insert_with(|| TimeSeriesPoint {
                        timestamp_ms: bucket_ms,
                        ..TimeSeriesPoint::default()
                    });
                point.total = point.total.saturating_add(1);
                match event.outcome {
                    QueryOutcome::Blocked => point.blocked = point.blocked.saturating_add(1),
                    QueryOutcome::Cached => point.cached = point.cached.saturating_add(1),
                    QueryOutcome::Rewritten => point.rewritten = point.rewritten.saturating_add(1),
                    QueryOutcome::Error => point.error = point.error.saturating_add(1),
                    QueryOutcome::Forwarded => {}
                }
            }
            let cutoff_ms = max_bucket_ms.saturating_sub(TIMESERIES_RETENTION_MS);
            next_buckets.retain(|&k, _| k >= cutoff_ms);
            let list: Vec<&TimeSeriesPoint> = next_buckets.values().collect();
            let bytes = serde_json::to_vec(&list)?;
            (next_buckets, bytes)
        };

        let counters = PersistedCounters {
            total: self
                .total_queries
                .load(Ordering::Relaxed)
                .saturating_add(delta_total),
            blocked: self
                .blocked_queries
                .load(Ordering::Relaxed)
                .saturating_add(delta_blocked),
            cached: self
                .cached_queries
                .load(Ordering::Relaxed)
                .saturating_add(delta_cached),
            rewritten: self
                .rewritten_queries
                .load(Ordering::Relaxed)
                .saturating_add(delta_rewritten),
            error: self
                .error_queries
                .load(Ordering::Relaxed)
                .saturating_add(delta_error),
        };
        batch.insert(&self.meta, KEY_COUNTERS, serde_json::to_vec(&counters)?);
        batch.insert(&self.meta, KEY_TIMESERIES, ts_bytes);
        batch.commit()?;

        *buckets_guard = next_buckets;
        drop(buckets_guard);

        self.apply_in_memory_stats_without_buckets(
            events,
            (
                delta_total,
                delta_blocked,
                delta_cached,
                delta_rewritten,
                delta_error,
            ),
        );
        Ok(())
    }

    pub fn query_logs(
        &self,
        limit: usize,
        search: Option<&str>,
        outcome_filter: Option<&str>,
    ) -> Result<Vec<QueryEvent>> {
        self.query_logs_filtered(
            limit,
            &LogsFilter {
                search,
                outcome: outcome_filter,
                ..LogsFilter::default()
            },
        )
    }

    pub fn query_logs_filtered(
        &self,
        limit: usize,
        filter: &LogsFilter<'_>,
    ) -> Result<Vec<QueryEvent>> {
        let mut results = Vec::with_capacity(limit.min(500));
        let compiled = filter.compile();

        for (scanned, guard) in self.logs.iter().rev().enumerate() {
            if scanned >= MAX_LOG_SCAN {
                break;
            }
            let val = guard.value()?;
            let Ok(event) = serde_json::from_slice::<QueryEvent>(&val) else {
                continue;
            };
            if !compiled.matches(&event) {
                continue;
            }
            results.push(event);
            if results.len() >= limit {
                break;
            }
        }
        Ok(results)
    }

    pub fn clear_logs(&self) -> Result<usize> {
        const CHUNK_SIZE: usize = 4096;
        let mut removed = 0_usize;
        let mut cursor: Option<fjall::Slice> = None;
        loop {
            let mut keys = Vec::new();
            let iter = match cursor.as_ref() {
                Some(last) => self.logs.range::<&[u8], _>((
                    std::ops::Bound::Excluded(last.as_ref()),
                    std::ops::Bound::Unbounded,
                )),
                None => self.logs.iter(),
            };
            for guard in iter {
                keys.push(guard.key()?);
                if keys.len() >= CHUNK_SIZE {
                    break;
                }
            }
            if keys.is_empty() {
                break;
            }
            cursor = keys.last().cloned();
            let chunk_len = keys.len();
            let mut batch = self.db.batch();
            for k in keys {
                batch.remove(&self.logs, k);
            }
            batch.commit()?;
            removed += chunk_len;
            if chunk_len < CHUNK_SIZE {
                break;
            }
        }
        if removed > 0 {
            self.log_pruned_total.fetch_add(
                u64::try_from(removed).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
        Ok(removed)
    }

    pub fn reset_stats(&self) -> Result<()> {
        let mut buckets_guard = self
            .hourly_buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut batch = self.db.batch();
        let zero_counters = PersistedCounters::default();
        batch.insert(
            &self.meta,
            KEY_COUNTERS,
            serde_json::to_vec(&zero_counters)?,
        );
        batch.remove(&self.meta, KEY_TIMESERIES);
        batch.commit()?;

        self.total_queries.store(0, Ordering::Relaxed);
        self.blocked_queries.store(0, Ordering::Relaxed);
        self.cached_queries.store(0, Ordering::Relaxed);
        self.rewritten_queries.store(0, Ordering::Relaxed);
        self.error_queries.store(0, Ordering::Relaxed);
        self.domain_counts.clear();
        self.blocked_counts.clear();
        self.client_counts.clear();
        self.client_stats.clear();
        buckets_guard.clear();
        Ok(())
    }

    pub fn timeseries_24h_snapshot(&self, now_ms: u64) -> Vec<TimeSeriesPoint> {
        let current_hour_ms = (now_ms / HOUR_MS) * HOUR_MS;
        let buckets = self
            .hourly_buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut points = Vec::with_capacity(TIMESERIES_BUCKETS);
        for offset in (0..TIMESERIES_BUCKETS).rev() {
            let bucket_ms =
                current_hour_ms.saturating_sub(u64::try_from(offset).unwrap_or(0) * HOUR_MS);
            if let Some(existing) = buckets.get(&bucket_ms) {
                points.push(existing.clone());
            } else {
                points.push(TimeSeriesPoint {
                    timestamp_ms: bucket_ms,
                    ..TimeSeriesPoint::default()
                });
            }
        }
        points
    }

    pub fn stats_snapshot(&self) -> StatsSnapshot {
        let now_ms = chrono::Utc::now().timestamp_millis().max(0).cast_unsigned();
        StatsSnapshot {
            total_queries: self.total_queries.load(Ordering::Relaxed),
            blocked_queries: self.blocked_queries.load(Ordering::Relaxed),
            cached_queries: self.cached_queries.load(Ordering::Relaxed),
            rewritten_queries: self.rewritten_queries.load(Ordering::Relaxed),
            error_queries: self.error_queries.load(Ordering::Relaxed),
            top_domains: self.domain_counts.top_n(10),
            top_blocked: self.blocked_counts.top_n(10),
            top_clients: self.client_counts.top_n(10),
            timeseries_24h: self.timeseries_24h_snapshot(now_ms),
        }
    }

    pub fn tracked_stat_entries(&self) -> (usize, usize, usize) {
        (
            self.domain_counts.len(),
            self.blocked_counts.len(),
            self.client_counts.len(),
        )
    }

    pub fn save_custom_rules(&self, rules_text: &str) -> Result<()> {
        self.meta.insert(KEY_CUSTOM_RULES, rules_text.as_bytes())?;
        Ok(())
    }

    pub fn load_custom_rules(&self) -> Result<Option<String>> {
        match self.meta.get(KEY_CUSTOM_RULES)? {
            Some(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            None => Ok(None),
        }
    }

    pub fn save_custom_rules_enabled(&self, enabled: bool) -> Result<()> {
        let byte = [u8::from(enabled)];
        self.meta.insert(KEY_CUSTOM_RULES_ENABLED, byte)?;
        Ok(())
    }

    pub fn load_custom_rules_enabled(&self) -> Result<bool> {
        match self.meta.get(KEY_CUSTOM_RULES_ENABLED)? {
            Some(bytes) => Ok(bytes.first().copied().unwrap_or(1) != 0),
            None => Ok(true),
        }
    }

    pub fn list_subscriptions(&self) -> Result<Vec<FilterSubscription>> {
        match self.meta.get(KEY_SUBSCRIPTIONS)? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    pub fn save_subscriptions(&self, subs: &[FilterSubscription]) -> Result<()> {
        let bytes = serde_json::to_vec(subs)?;
        self.meta.insert(KEY_SUBSCRIPTIONS, bytes)?;
        Ok(())
    }

    pub fn save_subscription_content(&self, id: &str, content: &str) -> Result<()> {
        self.sub_contents
            .insert(id.as_bytes(), content.as_bytes())?;
        Ok(())
    }

    pub fn load_subscription_content(&self, id: &str) -> Result<Option<String>> {
        match self.sub_contents.get(id.as_bytes())? {
            Some(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            None => Ok(None),
        }
    }

    pub fn delete_subscription_content(&self, id: &str) -> Result<()> {
        self.sub_contents.remove(id.as_bytes())?;
        Ok(())
    }

    pub fn load_enabled_subscription_contents(&self) -> Result<Vec<String>> {
        let named = self.load_enabled_named_subscription_contents()?;
        Ok(named.into_iter().map(|(_, text)| text).collect())
    }

    pub fn load_enabled_named_subscription_contents(&self) -> Result<Vec<(String, String)>> {
        let subs = self.list_subscriptions()?;
        let mut contents = Vec::new();
        for sub in subs {
            if sub.enabled
                && let Some(text) = self.load_subscription_content(&sub.id)?
            {
                contents.push((sub.name, text));
            }
        }
        Ok(contents)
    }

    pub fn list_clients(&self) -> Result<Vec<ClientProfile>> {
        match self.meta.get(KEY_CLIENTS)? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    pub fn save_clients(&self, clients: &[ClientProfile]) -> Result<()> {
        let bytes = serde_json::to_vec(clients)?;
        self.meta.insert(KEY_CLIENTS, bytes)?;
        Ok(())
    }

    pub fn list_client_groups(&self) -> Result<Vec<ClientGroup>> {
        match self.meta.get(KEY_CLIENT_GROUPS)? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    pub fn save_client_groups(&self, groups: &[ClientGroup]) -> Result<()> {
        let bytes = serde_json::to_vec(groups)?;
        self.meta.insert(KEY_CLIENT_GROUPS, bytes)?;
        Ok(())
    }

    pub fn list_dns_rewrites(&self) -> Result<Vec<DnsRewriteEntry>> {
        match self.meta.get(KEY_DNS_REWRITES)? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    pub fn save_dns_rewrites(&self, rewrites: &[DnsRewriteEntry]) -> Result<()> {
        let bytes = serde_json::to_vec(rewrites)?;
        self.meta.insert(KEY_DNS_REWRITES, bytes)?;
        Ok(())
    }

    pub fn client_activity_list(&self) -> Vec<(String, ClientActivityStats)> {
        self.client_stats.list_ip_stats()
    }

    pub fn profile_activity_map(&self) -> HashMap<String, ClientActivityStats> {
        self.client_stats.profile_stats_map()
    }

    pub fn prune_inactive_clients(&self, cutoff: chrono::DateTime<chrono::Utc>) -> usize {
        self.client_stats.prune_inactive(cutoff)
    }

    pub fn client_query_counts(&self) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = self
            .client_counts
            .inner
            .iter()
            .map(|e| (e.key().clone(), *e.value()))
            .collect();
        out.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        out
    }

    pub fn save_config(&self, config: &RuntimeConfig) -> Result<()> {
        let bytes = serde_json::to_vec(config)?;
        self.meta.insert(KEY_RUNTIME_CONFIG, bytes)?;
        Ok(())
    }

    pub fn load_config(&self) -> Result<Option<RuntimeConfig>> {
        match self.meta.get(KEY_RUNTIME_CONFIG)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }
}

fn encode_log_key(ts_ms: u64, seq: u64) -> [u8; 16] {
    let mut key = [0_u8; 16];
    key[0..8].copy_from_slice(&ts_ms.to_be_bytes());
    key[8..16].copy_from_slice(&seq.to_be_bytes());
    key
}

#[cfg(test)]
#[path = "storage_tests.rs"]
mod tests;
