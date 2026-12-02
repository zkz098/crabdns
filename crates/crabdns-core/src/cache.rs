use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use foldhash::fast::RandomState;
use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use moka::sync::Cache;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::security::contains_rebinding_ip_msg;
use crate::wire::{extract_answer_summaries_msg, patch_wire_ttls, scan_rr_ttl_offsets};

pub const DEFAULT_MIN_TTL_SECS: u32 = 10;
pub const DEFAULT_MAX_TTL_SECS: u32 = 86_400;
const PREFETCH_MIN_HITS: u32 = 2;
const PREFETCH_ELAPSED_RATIO: f64 = 0.85;
const STALE_RESPONSE_TTL_SECS: u32 = 30;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct CacheKey {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub ecs_subnet: Option<(IpAddr, u8)>,
    pub dnssec_do: bool,
    pub upstream_scope: Option<String>,
}

const INLINE_KEY_STR_CAP: usize = 63;

#[derive(Debug, Clone)]
enum FastKeyStr {
    Inline {
        len: u8,
        buf: [u8; INLINE_KEY_STR_CAP],
    },
    Heap(Arc<str>),
}

impl FastKeyStr {
    fn from_str(s: &str) -> Self {
        if s.len() <= INLINE_KEY_STR_CAP {
            let mut buf = [0_u8; INLINE_KEY_STR_CAP];
            buf[..s.len()].copy_from_slice(s.as_bytes());
            Self::Inline {
                len: s.len() as u8,
                buf,
            }
        } else {
            Self::Heap(Arc::from(s))
        }
    }

    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Inline { len, buf } => {
                std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or("")
            }
            Self::Heap(s) => s,
        }
    }
}

impl PartialEq for FastKeyStr {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for FastKeyStr {}

impl std::hash::Hash for FastKeyStr {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct InternalCacheKey {
    qname: FastKeyStr,
    qtype: u16,
    qclass: u16,
    ecs_subnet: Option<(IpAddr, u8)>,
    dnssec_do: bool,
    upstream_scope: Option<FastKeyStr>,
}

impl InternalCacheKey {
    fn from_cache_key(key: &CacheKey) -> Self {
        Self {
            qname: FastKeyStr::from_str(&key.qname),
            qtype: key.qtype,
            qclass: key.qclass,
            ecs_subnet: key.ecs_subnet,
            dnssec_do: key.dnssec_do,
            upstream_scope: key.upstream_scope.as_deref().map(FastKeyStr::from_str),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        qname: &str,
        qtype: u16,
        qclass: u16,
        ecs_subnet: Option<(IpAddr, u8)>,
        dnssec_do: bool,
        upstream_scope: Option<&str>,
    ) -> Self {
        Self {
            qname: FastKeyStr::from_str(qname),
            qtype,
            qclass,
            ecs_subnet,
            dnssec_do,
            upstream_scope: upstream_scope.map(FastKeyStr::from_str),
        }
    }
}

#[derive(Debug)]
pub struct CachedEntry {
    pub wire_bytes: Box<[u8]>,
    pub inserted_at: Instant,
    pub ttl: Duration,
    pub ttl_offsets: Box<[(usize, u32)]>,
    pub answer_summaries: Box<[String]>,
    pub cname_targets: Box<[Box<str>]>,
    pub rcode_str: &'static str,
    pub has_rebinding_ip: bool,
    pub hit_count: AtomicU32,
    pub refresh_inflight: AtomicBool,
}

fn rcode_from_wire(wire: &[u8]) -> &'static str {
    if wire.len() < 4 {
        return "NOERROR";
    }
    match wire[3] & 0x0F {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

struct ExtractedMeta {
    answer_summaries: Box<[String]>,
    cname_targets: Box<[Box<str>]>,
    rcode_str: &'static str,
    has_rebinding_ip: bool,
}

fn extract_cached_meta(wire: &[u8]) -> ExtractedMeta {
    let rcode_str = rcode_from_wire(wire);
    let Ok(msg) = Message::from_vec(wire) else {
        return ExtractedMeta {
            answer_summaries: Box::from([]),
            cname_targets: Box::from([]),
            rcode_str,
            has_rebinding_ip: false,
        };
    };
    extract_cached_meta_msg(wire, &msg)
}

fn extract_cached_meta_msg(wire: &[u8], msg: &Message) -> ExtractedMeta {
    let rcode_str = rcode_from_wire(wire);
    let answer_summaries = extract_answer_summaries_msg(msg).into_boxed_slice();
    let mut cnames = Vec::new();
    for answer in &msg.answers {
        if let RData::CNAME(cname) = &answer.data {
            let target = cname.to_utf8();
            let clean = target.trim_end_matches('.');
            if !clean.is_empty() {
                cnames.push(clean.to_string().into_boxed_str());
            }
        }
    }
    let has_rebinding_ip = contains_rebinding_ip_msg(msg);
    ExtractedMeta {
        answer_summaries,
        cname_targets: cnames.into_boxed_slice(),
        rcode_str,
        has_rebinding_ip,
    }
}

#[derive(Debug, Clone)]
pub struct CacheHit {
    pub wire_bytes: Vec<u8>,
    pub is_stale: bool,
    pub needs_refresh: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedCacheEntry {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub ecs_subnet: Option<(IpAddr, u8)>,
    pub dnssec_do: bool,
    #[serde(default)]
    pub upstream_scope: Option<String>,
    pub wire_bytes: Vec<u8>,
    pub expires_at_unix_secs: i64,
    pub ttl_secs: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct CacheStats {
    #[ts(type = "number")]
    pub entries: u64,
    #[ts(type = "number")]
    pub hits: u64,
    #[ts(type = "number")]
    pub optimistic_hits: u64,
    #[ts(type = "number")]
    pub prefetches: u64,
    #[ts(type = "number")]
    pub misses: u64,
    pub hit_rate: f64,
}

pub struct DnsCache {
    inner: Cache<InternalCacheKey, Arc<CachedEntry>, RandomState>,
    optimistic: bool,
    min_ttl_secs: u32,
    max_ttl_secs: u32,
    prefetch_enabled: bool,
    stale_grace: Duration,
    hits: AtomicU64,
    optimistic_hits: AtomicU64,
    prefetches: AtomicU64,
    misses: AtomicU64,
}

impl DnsCache {
    pub fn new(max_capacity: u64, optimistic: bool) -> Self {
        Self::with_options(
            max_capacity,
            optimistic,
            DEFAULT_MIN_TTL_SECS,
            DEFAULT_MAX_TTL_SECS,
            true,
        )
    }

    pub fn with_options(
        max_capacity: u64,
        optimistic: bool,
        min_ttl_secs: u32,
        max_ttl_secs: u32,
        prefetch_enabled: bool,
    ) -> Self {
        let clamped_min = min_ttl_secs.max(1);
        let clamped_max = max_ttl_secs.max(clamped_min);
        let ttl_window = if optimistic {
            Duration::from_hours(24).max(Duration::from_secs(u64::from(clamped_max)))
        } else {
            Duration::from_secs(u64::from(clamped_max)).max(Duration::from_hours(1))
        };

        let inner = Cache::builder()
            .max_capacity(max_capacity)
            .time_to_live(ttl_window)
            .build_with_hasher(RandomState::default());

        Self {
            inner,
            optimistic,
            min_ttl_secs: clamped_min,
            max_ttl_secs: clamped_max,
            prefetch_enabled,
            stale_grace: Duration::from_hours(24),
            hits: AtomicU64::new(0),
            optimistic_hits: AtomicU64::new(0),
            prefetches: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn stale_grace_secs(&self) -> i64 {
        i64::try_from(self.stale_grace.as_secs()).unwrap_or(86_400)
    }

    pub fn get(&self, key: &CacheKey, query_id: u16) -> Option<CacheHit> {
        let mut wire_bytes = Vec::new();
        let (is_stale, needs_refresh) = self.get_into(key, query_id, &mut wire_bytes)?;
        Some(CacheHit {
            wire_bytes,
            is_stale,
            needs_refresh,
        })
    }

    /// Looks up a cached entry and writes the patched wire response into `out`,
    /// returning `(is_stale, needs_refresh)` on hit.
    pub fn get_into(
        &self,
        key: &CacheKey,
        query_id: u16,
        out: &mut Vec<u8>,
    ) -> Option<(bool, bool)> {
        let (_entry, is_stale, needs_refresh) = self.get_entry_into(key, query_id, out)?;
        Some((is_stale, needs_refresh))
    }

    /// Looks up a cached entry, writes the patched wire response into `out`,
    /// and returns `(entry, is_stale, needs_refresh)` for zero-parse metadata access.
    pub fn get_entry_into(
        &self,
        key: &CacheKey,
        query_id: u16,
        out: &mut Vec<u8>,
    ) -> Option<(Arc<CachedEntry>, bool, bool)> {
        let internal = InternalCacheKey::from_cache_key(key);
        self.get_entry_into_internal(&internal, query_id, Instant::now(), out)
    }

    /// Zero-allocation cache lookup from borrowed key parts using a caller-supplied `now`.
    #[allow(clippy::too_many_arguments)]
    pub fn get_entry_into_parts_at(
        &self,
        qname: &str,
        qtype: u16,
        qclass: u16,
        ecs_subnet: Option<(IpAddr, u8)>,
        dnssec_do: bool,
        upstream_scope: Option<&str>,
        query_id: u16,
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Option<(Arc<CachedEntry>, bool, bool)> {
        let internal = InternalCacheKey::from_parts(
            qname,
            qtype,
            qclass,
            ecs_subnet,
            dnssec_do,
            upstream_scope,
        );
        self.get_entry_into_internal(&internal, query_id, now, out)
    }

    fn get_entry_into_internal(
        &self,
        key: &InternalCacheKey,
        query_id: u16,
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Option<(Arc<CachedEntry>, bool, bool)> {
        let Some(entry) = self.inner.get(key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let elapsed = now.saturating_duration_since(entry.inserted_at);

        if elapsed <= entry.ttl {
            self.hits.fetch_add(1, Ordering::Relaxed);
            let hits = entry.hit_count.fetch_add(1, Ordering::Relaxed) + 1;
            let mut needs_refresh = false;
            if self.prefetch_enabled
                && hits >= PREFETCH_MIN_HITS
                && elapsed >= entry.ttl.mul_f64(PREFETCH_ELAPSED_RATIO)
                && entry
                    .refresh_inflight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                needs_refresh = true;
                self.prefetches.fetch_add(1, Ordering::Relaxed);
            }
            out.clear();
            out.extend_from_slice(&entry.wire_bytes);
            patch_tx_id(out, query_id);
            let elapsed_secs = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
            patch_wire_ttls(out, &entry.ttl_offsets, elapsed_secs, None);
            return Some((entry, false, needs_refresh));
        }

        if self.optimistic && elapsed <= entry.ttl.saturating_add(self.stale_grace) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            self.optimistic_hits.fetch_add(1, Ordering::Relaxed);
            let needs_refresh = entry
                .refresh_inflight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok();
            out.clear();
            out.extend_from_slice(&entry.wire_bytes);
            patch_tx_id(out, query_id);
            patch_wire_ttls(out, &entry.ttl_offsets, 0, Some(STALE_RESPONSE_TTL_SECS));
            return Some((entry, true, needs_refresh));
        }

        if elapsed <= entry.ttl.saturating_add(self.stale_grace) {
            // Keep expired entries within `stale_grace` so RFC 8767 serve-stale can
            // fall back to them when all upstream servers fail.
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        self.inner.invalidate(key);
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// RFC 8767 serve-stale fallback: returns a stale cached response (with TTL clamped to
    /// `STALE_RESPONSE_TTL_SECS`) if the entry is still within `stale_grace`, regardless of
    /// whether optimistic caching is enabled.
    pub fn get_stale_fallback(&self, key: &CacheKey, query_id: u16) -> Option<Vec<u8>> {
        let internal = InternalCacheKey::from_cache_key(key);
        let entry = self.inner.get(&internal)?;
        let elapsed = entry.inserted_at.elapsed();
        if elapsed > entry.ttl.saturating_add(self.stale_grace) {
            self.inner.invalidate(&internal);
            return None;
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.optimistic_hits.fetch_add(1, Ordering::Relaxed);
        let mut out = Vec::with_capacity(entry.wire_bytes.len());
        out.extend_from_slice(&entry.wire_bytes);
        patch_tx_id(&mut out, query_id);
        patch_wire_ttls(
            &mut out,
            &entry.ttl_offsets,
            0,
            Some(STALE_RESPONSE_TTL_SECS),
        );
        Some(out)
    }

    #[allow(clippy::needless_pass_by_value)]
    pub fn insert(&self, key: CacheKey, wire_bytes: Vec<u8>, ttl_secs: u32) {
        let meta = extract_cached_meta(&wire_bytes);
        self.insert_with_meta(&key, wire_bytes, meta, ttl_secs);
    }

    /// Inserts an entry reusing an already-parsed `Message` to avoid double-parsing `wire_bytes`.
    #[allow(clippy::needless_pass_by_value)]
    pub fn insert_with_msg(
        &self,
        key: CacheKey,
        wire_bytes: Vec<u8>,
        msg: &Message,
        ttl_secs: u32,
    ) {
        let meta = extract_cached_meta_msg(&wire_bytes, msg);
        self.insert_with_meta(&key, wire_bytes, meta, ttl_secs);
    }

    fn insert_with_meta(
        &self,
        key: &CacheKey,
        wire_bytes: Vec<u8>,
        meta: ExtractedMeta,
        ttl_secs: u32,
    ) {
        let clamped_ttl = ttl_secs.clamp(self.min_ttl_secs, self.max_ttl_secs);
        let ttl_offsets: Box<[(usize, u32)]> =
            scan_rr_ttl_offsets(&wire_bytes, self.min_ttl_secs, clamped_ttl).into_boxed_slice();
        self.inner.insert(
            InternalCacheKey::from_cache_key(key),
            Arc::new(CachedEntry {
                wire_bytes: wire_bytes.into_boxed_slice(),
                inserted_at: Instant::now(),
                ttl: Duration::from_secs(u64::from(clamped_ttl)),
                ttl_offsets,
                answer_summaries: meta.answer_summaries,
                cname_targets: meta.cname_targets,
                rcode_str: meta.rcode_str,
                has_rebinding_ip: meta.has_rebinding_ip,
                hit_count: AtomicU32::new(0),
                refresh_inflight: AtomicBool::new(false),
            }),
        );
    }

    pub fn clear_refresh_inflight(&self, key: &CacheKey) {
        let internal = InternalCacheKey::from_cache_key(key);
        if let Some(entry) = self.inner.get(&internal) {
            entry.refresh_inflight.store(false, Ordering::Release);
        }
    }

    pub fn export_persisted(&self, now_unix_secs: i64) -> Vec<PersistedCacheEntry> {
        let stale_secs = self.stale_grace_secs();
        let cap = usize::try_from(self.inner.entry_count()).unwrap_or(0);
        let mut out = Vec::with_capacity(cap);
        for (key, entry) in &self.inner {
            let elapsed_secs = i64::try_from(entry.inserted_at.elapsed().as_secs()).unwrap_or(0);
            let ttl_secs = u32::try_from(entry.ttl.as_secs()).unwrap_or(self.max_ttl_secs);
            let expires_at = now_unix_secs + i64::from(ttl_secs) - elapsed_secs;
            if expires_at + stale_secs <= now_unix_secs {
                continue;
            }
            if !self.optimistic && expires_at <= now_unix_secs {
                continue;
            }
            out.push(PersistedCacheEntry {
                qname: key.qname.as_str().to_string(),
                qtype: key.qtype,
                qclass: key.qclass,
                ecs_subnet: key.ecs_subnet,
                dnssec_do: key.dnssec_do,
                upstream_scope: key.upstream_scope.as_ref().map(|s| s.as_str().to_string()),
                wire_bytes: entry.wire_bytes.to_vec(),
                expires_at_unix_secs: expires_at,
                ttl_secs,
            });
        }
        out
    }

    pub fn import_persisted(&self, entries: Vec<PersistedCacheEntry>, now_unix_secs: i64) -> usize {
        let stale_secs = self.stale_grace_secs();
        let mut imported = 0;
        for item in entries {
            if item.expires_at_unix_secs + stale_secs <= now_unix_secs {
                continue;
            }
            if !self.optimistic && item.expires_at_unix_secs <= now_unix_secs {
                continue;
            }
            let remaining = item.expires_at_unix_secs - now_unix_secs;
            let ttl = Duration::from_secs(u64::from(item.ttl_secs.max(1)));
            let inserted_at = if remaining >= 0 {
                let rem_dur = Duration::from_secs(remaining.cast_unsigned());
                let elapsed = ttl.saturating_sub(rem_dur);
                Instant::now()
                    .checked_sub(elapsed)
                    .unwrap_or_else(Instant::now)
            } else {
                let stale_elapsed = Duration::from_secs((-remaining).cast_unsigned());
                let total_elapsed = ttl.saturating_add(stale_elapsed);
                Instant::now()
                    .checked_sub(total_elapsed)
                    .unwrap_or_else(Instant::now)
            };
            let key = InternalCacheKey::from_parts(
                &item.qname,
                item.qtype,
                item.qclass,
                item.ecs_subnet,
                item.dnssec_do,
                item.upstream_scope.as_deref(),
            );
            let effective_ttl = item.ttl_secs.max(1);
            let ttl_offsets: Box<[(usize, u32)]> = scan_rr_ttl_offsets(
                &item.wire_bytes,
                self.min_ttl_secs.min(effective_ttl),
                effective_ttl,
            )
            .into_boxed_slice();
            let meta = extract_cached_meta(&item.wire_bytes);
            self.inner.insert(
                key,
                Arc::new(CachedEntry {
                    wire_bytes: item.wire_bytes.into_boxed_slice(),
                    inserted_at,
                    ttl,
                    ttl_offsets,
                    answer_summaries: meta.answer_summaries,
                    cname_targets: meta.cname_targets,
                    rcode_str: meta.rcode_str,
                    has_rebinding_ip: meta.has_rebinding_ip,
                    hit_count: AtomicU32::new(0),
                    refresh_inflight: AtomicBool::new(false),
                }),
            );
            imported += 1;
        }
        imported
    }

    pub fn flush(&self) {
        self.inner.invalidate_all();
        self.inner.run_pending_tasks();
    }

    pub fn run_pending_tasks(&self) {
        self.inner.run_pending_tasks();
    }

    pub fn entry_count(&self) -> u64 {
        self.inner.entry_count()
    }

    pub fn stats(&self) -> CacheStats {
        let hits = self.hits.load(Ordering::Relaxed);
        let optimistic_hits = self.optimistic_hits.load(Ordering::Relaxed);
        let prefetches = self.prefetches.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let total = hits + misses;
        #[allow(clippy::cast_precision_loss)]
        let hit_rate = if total == 0 {
            0.0
        } else {
            hits as f64 / total as f64
        };
        CacheStats {
            entries: self.entry_count(),
            hits,
            optimistic_hits,
            prefetches,
            misses,
            hit_rate,
        }
    }
}

pub fn patch_tx_id(wire: &mut [u8], query_id: u16) {
    if wire.len() >= 2 {
        let id_bytes = query_id.to_be_bytes();
        wire[0] = id_bytes[0];
        wire[1] = id_bytes[1];
    }
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
