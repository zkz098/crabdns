use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use crabdns_core::RootZoneDownloadProgress;
use tokio::sync::{Mutex, MutexGuard};

#[derive(Debug, Default)]
pub struct RootZoneProgressManager {
    in_progress: AtomicBool,
    downloaded_bytes: AtomicU64,
    total_bytes: AtomicU64,
    attempt: AtomicU8,
    max_attempts: AtomicU8,
    refresh_lock: Mutex<()>,
}

pub struct RootZoneProgressGuard<'a> {
    mgr: &'a RootZoneProgressManager,
}

impl Drop for RootZoneProgressGuard<'_> {
    fn drop(&mut self) {
        self.mgr.reset();
    }
}

impl RootZoneProgressManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_lock_refresh(&self) -> Option<MutexGuard<'_, ()>> {
        self.refresh_lock.try_lock().ok()
    }

    pub fn begin(&self) -> RootZoneProgressGuard<'_> {
        self.downloaded_bytes.store(0, Ordering::Relaxed);
        self.total_bytes.store(0, Ordering::Relaxed);
        self.attempt.store(1, Ordering::Relaxed);
        self.max_attempts.store(3, Ordering::Relaxed);
        self.in_progress.store(true, Ordering::Release);
        RootZoneProgressGuard { mgr: self }
    }

    pub fn update(&self, progress: RootZoneDownloadProgress) {
        self.downloaded_bytes
            .store(progress.downloaded_bytes, Ordering::Relaxed);
        self.total_bytes
            .store(progress.total_bytes.unwrap_or(0), Ordering::Relaxed);
        self.attempt.store(progress.attempt, Ordering::Relaxed);
        self.max_attempts
            .store(progress.max_attempts, Ordering::Relaxed);
        self.in_progress
            .store(progress.in_progress, Ordering::Release);
    }

    pub fn snapshot(&self) -> RootZoneDownloadProgress {
        let in_progress = self.in_progress.load(Ordering::Acquire);
        let total = self.total_bytes.load(Ordering::Relaxed);
        RootZoneDownloadProgress {
            in_progress,
            downloaded_bytes: self.downloaded_bytes.load(Ordering::Relaxed),
            total_bytes: (total > 0).then_some(total),
            attempt: self.attempt.load(Ordering::Relaxed),
            max_attempts: self.max_attempts.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.in_progress.store(false, Ordering::Release);
    }
}
