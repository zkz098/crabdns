use std::sync::atomic::Ordering;

use crabdns_core::PersistedCacheEntry;

use crate::models::{BATCH_CHUNK_SIZE, Result};
use crate::{StorageEngine, encode_log_key};

impl StorageEngine {
    pub fn prune_older_than(&self, cutoff_ms: u64) -> Result<usize> {
        const CHUNK_SIZE: usize = 4096;
        let end_key = encode_log_key(cutoff_ms, 0);
        let mut removed = 0_usize;
        let mut cursor: Option<fjall::Slice> = None;
        loop {
            let mut keys = Vec::new();
            let iter = match cursor.as_ref() {
                Some(last) => self.logs.range::<&[u8], _>((
                    std::ops::Bound::Excluded(last.as_ref()),
                    std::ops::Bound::Excluded(end_key.as_slice()),
                )),
                None => self.logs.range(..end_key),
            };
            for guard in iter {
                keys.push(guard.key()?);
                if keys.len() >= CHUNK_SIZE {
                    break;
                }
            }
            let chunk_len = keys.len();
            if chunk_len == 0 {
                break;
            }
            cursor = keys.last().cloned();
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

    pub fn prune_oversized_logs(&self, max_disk_bytes: u64) -> Result<usize> {
        const PRUNE_CHUNK: usize = 4096;
        const MAX_KEYS_PER_PASS: usize = 131_072;
        let current_disk = self.logs.disk_space();
        let high_water = max_disk_bytes.saturating_add(max_disk_bytes / 2);
        if current_disk > high_water {
            if !self.log_quota_pressure_active.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    current_disk,
                    max_disk_bytes,
                    high_water,
                    "query log disk usage exceeded 1.5x quota; degrading log disk writes"
                );
            }
        } else if current_disk <= max_disk_bytes
            && self
                .log_quota_pressure_active
                .swap(false, Ordering::Relaxed)
        {
            tracing::info!(
                current_disk,
                max_disk_bytes,
                "query log disk usage recovered within quota; resuming log disk writes"
            );
        }
        if current_disk <= max_disk_bytes {
            return Ok(0);
        }
        // `disk_space()` reflects compacted, LZ4-compressed SSTable size and does not drop
        // synchronously when tombstones are written, so target 75% of quota with a 2x
        // uncompressed-to-compressed factor and then compact so space actually reclaims.
        let target_disk = max_disk_bytes.saturating_mul(3) / 4;
        let bytes_to_free = current_disk.saturating_sub(target_disk).saturating_mul(2);
        let mut freed_bytes = 0_u64;
        let mut removed = 0_usize;
        let mut cursor: Option<fjall::Slice> = None;
        while freed_bytes < bytes_to_free && removed < MAX_KEYS_PER_PASS {
            let remaining = MAX_KEYS_PER_PASS - removed;
            let chunk_cap = PRUNE_CHUNK.min(remaining);
            let mut keys = Vec::new();
            let iter = match cursor.as_ref() {
                Some(last) => self.logs.range::<&[u8], _>((
                    std::ops::Bound::Excluded(last.as_ref()),
                    std::ops::Bound::Unbounded,
                )),
                None => self.logs.iter(),
            };
            for guard in iter {
                let (k, v) = guard.into_inner()?;
                freed_bytes = freed_bytes.saturating_add(
                    u64::try_from(k.len().saturating_add(v.len())).unwrap_or(u64::MAX),
                );
                keys.push(k);
                if keys.len() >= chunk_cap || freed_bytes >= bytes_to_free {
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
            if chunk_len < chunk_cap {
                break;
            }
        }
        if removed > 0 {
            self.log_pruned_total.fetch_add(
                u64::try_from(removed).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
        let _ = self.logs.rotate_memtable_and_wait();
        let _ = self.logs.major_compact();
        let after_disk = self.logs.disk_space();
        if after_disk <= max_disk_bytes
            && self
                .log_quota_pressure_active
                .swap(false, Ordering::Relaxed)
        {
            tracing::info!(
                after_disk,
                max_disk_bytes,
                "query log disk usage recovered within quota after compaction; resuming log disk writes"
            );
        }
        Ok(removed)
    }

    /// Evaluates both the configured `max_disk_bytes` cap and filesystem free space (`min_free_bytes`).
    /// When available disk space drops below `min_free_bytes`, activates disk pressure mode and
    /// aggressively tightens the log quota by half until space recovers or logs are drained.
    pub fn prune_with_disk_quota(&self, max_disk_bytes: u64, min_free_bytes: u64) -> Result<usize> {
        let mut effective_cap = max_disk_bytes;
        if min_free_bytes > 0
            && let Some(free) = self.available_disk_bytes()
        {
            if free < min_free_bytes {
                self.disk_pressure_active.store(true, Ordering::Relaxed);
                let current_logs = self.logs.disk_space();
                let deficit = min_free_bytes.saturating_sub(free);
                let target = current_logs.saturating_sub(deficit).min(current_logs / 2);
                effective_cap = effective_cap.min(target);
                tracing::warn!(
                    free_bytes = free,
                    min_free_bytes,
                    effective_cap,
                    "low disk space detected; tightening log quota and pausing non-essential log writes"
                );
            } else {
                self.disk_pressure_active.store(false, Ordering::Relaxed);
            }
        }
        self.prune_oversized_logs(effective_cap)
    }

    pub fn clear_subscription_contents(&self) -> Result<()> {
        let mut cursor: Option<fjall::Slice> = None;
        loop {
            let mut keys = Vec::new();
            let iter = match cursor.as_ref() {
                Some(last) => self.sub_contents.range::<&[u8], _>((
                    std::ops::Bound::Excluded(last.as_ref()),
                    std::ops::Bound::Unbounded,
                )),
                None => self.sub_contents.iter(),
            };
            for guard in iter {
                keys.push(guard.key()?);
                if keys.len() >= BATCH_CHUNK_SIZE {
                    break;
                }
            }
            if keys.is_empty() {
                break;
            }
            cursor = keys.last().cloned();
            let chunk_len = keys.len();
            let mut batch = self.db.batch();
            for key in keys {
                batch.remove(&self.sub_contents, key);
            }
            batch.commit()?;
            if chunk_len < BATCH_CHUNK_SIZE {
                break;
            }
        }
        Ok(())
    }

    pub fn clear_dns_cache(&self) -> Result<()> {
        let mut cursor: Option<fjall::Slice> = None;
        loop {
            let mut keys = Vec::new();
            let iter = match cursor.as_ref() {
                Some(last) => self.dns_cache.range::<&[u8], _>((
                    std::ops::Bound::Excluded(last.as_ref()),
                    std::ops::Bound::Unbounded,
                )),
                None => self.dns_cache.iter(),
            };
            for guard in iter {
                keys.push(guard.key()?);
                if keys.len() >= BATCH_CHUNK_SIZE {
                    break;
                }
            }
            if keys.is_empty() {
                break;
            }
            cursor = keys.last().cloned();
            let chunk_len = keys.len();
            let mut batch = self.db.batch();
            for key in keys {
                batch.remove(&self.dns_cache, key);
            }
            batch.commit()?;
            if chunk_len < BATCH_CHUNK_SIZE {
                break;
            }
        }
        Ok(())
    }

    pub fn save_dns_cache(&self, entries: &[PersistedCacheEntry]) -> Result<usize> {
        self.clear_dns_cache()?;
        let mut saved: usize = 0;
        for chunk in entries.chunks(BATCH_CHUNK_SIZE) {
            let mut batch = self.db.batch();
            for entry in chunk {
                let key = saved.to_be_bytes();
                let val = serde_json::to_vec(entry)?;
                batch.insert(&self.dns_cache, key, val);
                saved += 1;
            }
            batch.commit()?;
        }
        Ok(saved)
    }

    pub fn load_dns_cache(
        &self,
        now_unix_secs: i64,
        stale_grace_secs: i64,
    ) -> Result<Vec<PersistedCacheEntry>> {
        let mut entries = Vec::new();
        for guard in self.dns_cache.iter() {
            let val = guard.value()?;
            if let Ok(entry) = serde_json::from_slice::<PersistedCacheEntry>(&val)
                && entry.expires_at_unix_secs.saturating_add(stale_grace_secs) > now_unix_secs
            {
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}
