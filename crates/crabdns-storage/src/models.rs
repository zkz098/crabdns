use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crabdns_core::{QueryEvent, QueryOutcome, QueryProtocol, StorageProfile};
use dashmap::DashMap;
use foldhash::fast::RandomState;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use ts_rs::TS;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("fjall error: {0}")]
    Fjall(#[from] fjall::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct TopItem {
    pub name: String,
    #[ts(type = "number")]
    pub count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct TimeSeriesPoint {
    /// Hour bucket start timestamp in Unix milliseconds (UTC).
    #[ts(type = "number")]
    pub timestamp_ms: u64,
    #[ts(type = "number")]
    pub total: u64,
    #[ts(type = "number")]
    pub blocked: u64,
    #[ts(type = "number")]
    pub cached: u64,
    #[ts(type = "number")]
    pub rewritten: u64,
    #[ts(type = "number")]
    pub error: u64,
}

#[derive(Debug, Clone, Default)]
pub struct LogsFilter<'a> {
    pub search: Option<&'a str>,
    pub outcome: Option<&'a str>,
    pub protocol: Option<&'a str>,
    pub qtype: Option<&'a str>,
    pub client: Option<&'a str>,
}

impl LogsFilter<'_> {
    /// Compiles string filter options once for repeated matching against [`QueryEvent`] values.
    #[must_use]
    pub fn compile(&self) -> CompiledLogsFilter {
        CompiledLogsFilter {
            needle: normalize_filter_lower(self.search),
            outcome: normalize_filter_lower(self.outcome),
            protocol: normalize_filter_lower(self.protocol),
            qtype: self
                .qtype
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_uppercase),
            client: normalize_filter_lower(self.client),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledLogsFilter {
    pub needle: Option<String>,
    pub outcome: Option<String>,
    pub protocol: Option<String>,
    pub qtype: Option<String>,
    pub client: Option<String>,
}

impl CompiledLogsFilter {
    /// Returns `true` when `event` satisfies all active filter criteria.
    #[must_use]
    pub fn matches(&self, event: &QueryEvent) -> bool {
        if let Some(ref q) = self.needle
            && !event_matches_search(event, q)
        {
            return false;
        }
        if let Some(ref expected) = self.outcome
            && outcome_label(&event.outcome) != expected
        {
            return false;
        }
        if let Some(ref proto) = self.protocol
            && protocol_label(event.protocol) != proto
        {
            return false;
        }
        if let Some(ref qt) = self.qtype
            && !event.qtype.eq_ignore_ascii_case(qt)
        {
            return false;
        }
        if let Some(ref cli) = self.client
            && !event_matches_client(event, cli)
        {
            return false;
        }
        true
    }
}

fn normalize_filter_lower(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

fn protocol_label(protocol: QueryProtocol) -> &'static str {
    match protocol {
        QueryProtocol::Udp => "udp",
        QueryProtocol::Tcp => "tcp",
        QueryProtocol::Dot => "dot",
        QueryProtocol::Doq => "doq",
        QueryProtocol::Doh => "doh",
        QueryProtocol::Doh3 => "doh3",
    }
}

fn event_matches_search(event: &QueryEvent, needle: &str) -> bool {
    event.domain.to_ascii_lowercase().contains(needle)
        || event.client_ip.to_ascii_lowercase().contains(needle)
        || event
            .client_name
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().contains(needle))
        || event
            .matched_list
            .as_deref()
            .is_some_and(|l| l.to_ascii_lowercase().contains(needle))
        || event
            .answers
            .iter()
            .any(|a| a.to_ascii_lowercase().contains(needle))
        || protocol_label(event.protocol).contains(needle)
}

fn event_matches_client(event: &QueryEvent, client_needle: &str) -> bool {
    event.client_ip.to_ascii_lowercase().contains(client_needle)
        || event
            .client_name
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().contains(client_needle))
        || event
            .client_id
            .as_deref()
            .is_some_and(|id| id.to_ascii_lowercase().contains(client_needle))
}

fn outcome_label(outcome: &QueryOutcome) -> &'static str {
    match outcome {
        QueryOutcome::Forwarded => "forwarded",
        QueryOutcome::Cached => "cached",
        QueryOutcome::Blocked => "blocked",
        QueryOutcome::Rewritten => "rewritten",
        QueryOutcome::Error => "error",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct StatsSnapshot {
    #[ts(type = "number")]
    pub total_queries: u64,
    #[ts(type = "number")]
    pub blocked_queries: u64,
    #[ts(type = "number")]
    pub cached_queries: u64,
    #[ts(type = "number")]
    pub rewritten_queries: u64,
    #[ts(type = "number")]
    pub error_queries: u64,
    pub top_domains: Vec<TopItem>,
    pub top_blocked: Vec<TopItem>,
    pub top_clients: Vec<TopItem>,
    #[serde(default)]
    pub timeseries_24h: Vec<TimeSeriesPoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct FilterSubscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub rule_count: usize,
    pub last_updated: Option<chrono::DateTime<chrono::Utc>>,
    pub last_error: Option<String>,
}

pub(crate) const KEY_CUSTOM_RULES: &[u8] = b"custom_rules";
pub(crate) const KEY_CUSTOM_RULES_ENABLED: &[u8] = b"custom_rules_enabled";
pub(crate) const KEY_SUBSCRIPTIONS: &[u8] = b"subscriptions";
pub(crate) const KEY_COUNTERS: &[u8] = b"counters";
pub(crate) const KEY_TIMESERIES: &[u8] = b"timeseries";
pub(crate) const KEY_RUNTIME_CONFIG: &[u8] = b"runtime_config";
pub(crate) const KEY_CLIENTS: &[u8] = b"clients";
pub(crate) const KEY_CLIENT_GROUPS: &[u8] = b"client_groups";
pub(crate) const KEY_DNS_REWRITES: &[u8] = b"dns_rewrites";

pub(crate) const HOUR_MS: u64 = 3_600_000;
pub(crate) const TIMESERIES_BUCKETS: usize = 24;
pub(crate) const TIMESERIES_RETENTION_MS: u64 = 48 * HOUR_MS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FjallPreset {
    pub effective_profile: StorageProfile,
    pub cache_bytes: u64,
    pub max_journal_bytes: u64,
    pub max_cached_files: usize,
    pub worker_threads: usize,
    pub logs_memtable_bytes: u64,
    pub small_memtable_bytes: u64,
    pub pin_small_blocks: bool,
    pub logs_data_block_bytes: u32,
}

impl FjallPreset {
    #[must_use]
    pub fn from_profile(profile: StorageProfile) -> Self {
        let effective = resolve_storage_profile(profile);
        let cpu_threads =
            std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
        match effective {
            StorageProfile::Embedded | StorageProfile::Auto => Self {
                effective_profile: StorageProfile::Embedded,
                cache_bytes: 4 * 1024 * 1024,
                max_journal_bytes: 64 * 1024 * 1024,
                max_cached_files: 64,
                worker_threads: 2,
                logs_memtable_bytes: 4 * 1024 * 1024,
                small_memtable_bytes: 2 * 1024 * 1024,
                pin_small_blocks: false,
                logs_data_block_bytes: 16 * 1024,
            },
            StorageProfile::Balanced => Self {
                effective_profile: StorageProfile::Balanced,
                cache_bytes: 64 * 1024 * 1024,
                max_journal_bytes: 256 * 1024 * 1024,
                max_cached_files: 256,
                worker_threads: cpu_threads.clamp(2, 4),
                logs_memtable_bytes: 16 * 1024 * 1024,
                small_memtable_bytes: 4 * 1024 * 1024,
                pin_small_blocks: true,
                logs_data_block_bytes: 8 * 1024,
            },
            StorageProfile::Performance => Self {
                effective_profile: StorageProfile::Performance,
                cache_bytes: 256 * 1024 * 1024,
                max_journal_bytes: 1024 * 1024 * 1024,
                max_cached_files: 1024,
                worker_threads: (cpu_threads / 2).clamp(4, 8),
                logs_memtable_bytes: 64 * 1024 * 1024,
                small_memtable_bytes: 16 * 1024 * 1024,
                pin_small_blocks: true,
                logs_data_block_bytes: 8 * 1024,
            },
        }
    }
}

#[must_use]
pub fn resolve_storage_profile(profile: StorageProfile) -> StorageProfile {
    if profile != StorageProfile::Auto {
        return profile;
    }
    let total_mem_mib = detect_total_memory_mib();
    resolve_auto_profile(cfg!(target_arch = "x86_64"), total_mem_mib)
}

#[must_use]
pub fn resolve_auto_profile(is_x86_64: bool, total_mem_mib: Option<u64>) -> StorageProfile {
    let Some(mem_mib) = total_mem_mib else {
        return StorageProfile::Embedded;
    };
    if is_x86_64 && mem_mib >= 4096 {
        StorageProfile::Performance
    } else if mem_mib >= 1024 {
        StorageProfile::Balanced
    } else {
        StorageProfile::Embedded
    }
}

pub(crate) const MEMORY_PRESSURE_HIGH_PCT: u64 = 75;
pub(crate) const MEMORY_PRESSURE_LOW_PCT: u64 = 60;

#[must_use]
pub(crate) fn evaluate_memory_pressure(
    currently_active: bool,
    rss_anon_bytes: u64,
    limit_bytes: u64,
) -> bool {
    if limit_bytes == 0 {
        return false;
    }
    let threshold_pct = if currently_active {
        MEMORY_PRESSURE_LOW_PCT
    } else {
        MEMORY_PRESSURE_HIGH_PCT
    };
    rss_anon_bytes.saturating_mul(100) >= limit_bytes.saturating_mul(threshold_pct)
}

#[must_use]
pub(crate) fn detect_effective_memory_limit_bytes() -> Option<u64> {
    match (
        detect_meminfo_total_bytes(),
        detect_cgroup_memory_limit_bytes(),
    ) {
        (Some(host), Some(cgroup)) => Some(host.min(cgroup)),
        (Some(bytes), None) | (None, Some(bytes)) => Some(bytes),
        (None, None) => None,
    }
}

fn detect_total_memory_mib() -> Option<u64> {
    effective_total_memory_mib(
        detect_meminfo_total_bytes(),
        detect_cgroup_memory_limit_bytes(),
    )
}

#[cfg(target_os = "linux")]
#[must_use]
pub(crate) fn read_process_rss_anon_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("RssAnon:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub(crate) fn read_process_rss_anon_bytes() -> Option<u64> {
    None
}

#[must_use]
pub(crate) fn effective_total_memory_mib(
    meminfo_bytes: Option<u64>,
    cgroup_limit_bytes: Option<u64>,
) -> Option<u64> {
    let bytes = match (meminfo_bytes, cgroup_limit_bytes) {
        (Some(host), Some(cgroup)) => host.min(cgroup),
        (Some(bytes), None) | (None, Some(bytes)) => bytes,
        (None, None) => return None,
    };
    Some(bytes / (1024 * 1024))
}

#[must_use]
pub(crate) fn parse_meminfo_total_bytes(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

fn detect_meminfo_total_bytes() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_meminfo_total_bytes(&content)
}

#[must_use]
pub(crate) fn parse_cgroup_v2_rel_path(proc_cgroup: &str) -> Option<&str> {
    for line in proc_cgroup.lines() {
        let mut parts = line.splitn(3, ':');
        if parts.next() == Some("0") && parts.next() == Some("") {
            return parts.next().map(str::trim);
        }
    }
    None
}

#[must_use]
pub(crate) fn parse_cgroup_v1_memory_rel_path(proc_cgroup: &str) -> Option<&str> {
    for line in proc_cgroup.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(id) = parts.next() else {
            continue;
        };
        let Some(controllers) = parts.next() else {
            continue;
        };
        let Some(rel_path) = parts.next() else {
            continue;
        };
        if id != "0" && controllers.split(',').any(|c| c.trim() == "memory") {
            return Some(rel_path.trim());
        }
    }
    None
}

#[must_use]
pub(crate) fn parse_cgroup_memory_limit_bytes(content: &str) -> Option<u64> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let bytes: u64 = trimmed.parse().ok()?;
    // Ignore 0 and cgroup v1 kernel "unlimited" sentinels (>= 1 EiB).
    if bytes == 0 || bytes >= (1_u64 << 60) {
        return None;
    }
    Some(bytes)
}

#[must_use]
pub(crate) fn detect_cgroup_limit_bytes_under(
    cgroup_root: &Path,
    rel_path: &str,
    filename: &str,
) -> Option<u64> {
    let trimmed = rel_path.trim().trim_start_matches('/');
    let mut dir = if trimmed.is_empty() {
        cgroup_root.to_path_buf()
    } else {
        cgroup_root.join(trimmed)
    };
    let mut min_limit: Option<u64> = None;

    while dir.starts_with(cgroup_root) {
        if let Ok(content) = std::fs::read_to_string(dir.join(filename))
            && let Some(limit) = parse_cgroup_memory_limit_bytes(&content)
        {
            min_limit = Some(min_limit.map_or(limit, |prev| prev.min(limit)));
        }
        if dir == cgroup_root {
            break;
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => break,
        }
    }
    min_limit
}

#[cfg(target_os = "linux")]
fn detect_cgroup_memory_limit_bytes() -> Option<u64> {
    let proc_cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    if let Some(v2_rel) = parse_cgroup_v2_rel_path(&proc_cgroup)
        && let Some(limit) =
            detect_cgroup_limit_bytes_under(Path::new("/sys/fs/cgroup"), v2_rel, "memory.max")
    {
        return Some(limit);
    }
    if let Some(v1_rel) = parse_cgroup_v1_memory_rel_path(&proc_cgroup) {
        return detect_cgroup_limit_bytes_under(
            Path::new("/sys/fs/cgroup/memory"),
            v1_rel,
            "memory.limit_in_bytes",
        );
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn detect_cgroup_memory_limit_bytes() -> Option<u64> {
    None
}

/// Returns available free bytes on the filesystem containing `path`, if determinable.
#[must_use]
pub fn available_disk_bytes(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        let probe_path = if path.exists() {
            path
        } else {
            path.parent().filter(|p| p.exists())?
        };
        let output = std::process::Command::new("df")
            .arg("-Pk")
            .arg(probe_path)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let data_line = stdout.lines().nth(1)?;
        let cols: Vec<&str> = data_line.split_whitespace().collect();
        // POSIX df -Pk columns: Filesystem 1024-blocks Used Available Capacity Mounted-on
        let avail_kib: u64 = cols.get(3)?.parse().ok()?;
        Some(avail_kib.saturating_mul(1024))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

pub(crate) const MAX_STAT_KEYS: usize = 10_000;
pub(crate) const MAX_LOG_SCAN: usize = 50_000;
pub(crate) const BATCH_CHUNK_SIZE: usize = 1_024;

#[derive(Debug, Default)]
pub(crate) struct BoundedCountMap {
    pub(crate) inner: DashMap<String, u64, RandomState>,
    pruning: AtomicBool,
}

impl BoundedCountMap {
    pub(crate) fn new() -> Self {
        Self {
            inner: DashMap::with_hasher(RandomState::default()),
            pruning: AtomicBool::new(false),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.inner.len()
    }

    pub(crate) fn clear(&self) {
        self.inner.clear();
        self.inner.shrink_to_fit();
    }

    pub(crate) fn increment(&self, key: &str) {
        if let Some(mut entry) = self.inner.get_mut(key) {
            *entry = entry.saturating_add(1);
            return;
        }
        if self.inner.len() >= MAX_STAT_KEYS {
            self.decay_and_prune();
        }
        if self.inner.len() < MAX_STAT_KEYS {
            self.inner
                .entry(key.to_string())
                .and_modify(|v| *v = v.saturating_add(1))
                .or_insert(1);
        }
    }

    fn decay_and_prune(&self) {
        if self.pruning.swap(true, Ordering::AcqRel) {
            return;
        }
        let before = self.inner.len();
        self.inner.retain(|_, v| *v > 1);
        if self.inner.len() >= (MAX_STAT_KEYS * 9) / 10 {
            self.inner.retain(|_, v| {
                *v /= 2;
                *v > 0
            });
        }
        let after = self.inner.len();
        if after == 0 || after.saturating_mul(4) < before {
            self.inner.shrink_to_fit();
        }
        self.pruning.store(false, Ordering::Release);
    }

    pub(crate) fn top_n(&self, limit: usize) -> Vec<TopItem> {
        let mut items: Vec<TopItem> = self
            .inner
            .iter()
            .map(|entry| TopItem {
                name: entry.key().clone(),
                count: *entry.value(),
            })
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.count));
        items.truncate(limit);
        items
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageRuntimeMetrics {
    pub log_batches_written: u64,
    pub log_batch_failures: u64,
    pub log_batches_retried: u64,
    pub log_batches_degraded_dropped: u64,
    pub log_disk_degraded: bool,
    pub disk_pressure_active: bool,
    pub memory_pressure_active: bool,
    pub log_quota_pressure_active: bool,
    pub log_flush_total_us: u64,
    pub log_pruned_total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PersistedCounters {
    pub(crate) total: u64,
    pub(crate) blocked: u64,
    pub(crate) cached: u64,
    pub(crate) rewritten: u64,
    pub(crate) error: u64,
}
