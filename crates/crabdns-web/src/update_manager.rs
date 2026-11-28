use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sigilup::manifest::{KeyPinFile, semver};
use sigilup::{TrustStore, UpdateEvaluator, UrlPolicy, VerificationPolicy};
use ts_rs::TS;

pub(crate) const EMBEDDED_PINS_JSON: &str = include_str!("sigilup-pins.json");
pub const EXPECTED_KIND: &str = "portable";
pub const RELEASE_REPO: &str = "zkz098/crabdns";
pub const GH_PROXY_PREFIX: &str = "https://v6.gh-proxy.org/";
pub const ALLOWED_DOWNLOAD_PREFIXES: &[&str] = &[
    "https://github.com/zkz098/crabdns/releases/download/",
    "https://v6.gh-proxy.org/https://github.com/zkz098/crabdns/releases/download/",
];
pub const MANIFEST_URLS: &[&str] = &[
    "https://github.com/zkz098/crabdns/releases/latest/download/latest.hsig.json",
    "https://v6.gh-proxy.org/https://github.com/zkz098/crabdns/releases/latest/download/latest.hsig.json",
];

fn is_china_tz_marker(value: &str) -> bool {
    const CN_ZONES: &[&str] = &[
        "Asia/Shanghai",
        "Asia/Chongqing",
        "Asia/Harbin",
        "Asia/Urumqi",
        "Asia/Kashgar",
        "PRC",
    ];
    let trimmed = value.trim().trim_start_matches(':');
    CN_ZONES
        .iter()
        .any(|zone| trimmed == *zone || trimmed.ends_with(&format!("/{zone}")))
}

pub(crate) fn is_china_timezone_or_locale(
    tz_env: Option<&str>,
    localtime_target: Option<&str>,
    etc_timezone: Option<&str>,
    locale_env: Option<&str>,
) -> bool {
    if tz_env.is_some_and(is_china_tz_marker)
        || localtime_target.is_some_and(is_china_tz_marker)
        || etc_timezone.is_some_and(is_china_tz_marker)
    {
        return true;
    }
    locale_env.is_some_and(|loc| {
        let lower = loc.trim().to_ascii_lowercase();
        lower.starts_with("zh_cn") || lower.starts_with("zh-cn")
    })
}

pub(crate) fn is_china_deployment() -> bool {
    static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        let tz_env = std::env::var("TZ").ok();
        let localtime_target = std::fs::read_link("/etc/localtime")
            .ok()
            .and_then(|p| p.into_os_string().into_string().ok());
        let etc_timezone = std::fs::read_to_string("/etc/timezone").ok();
        let locale_env = std::env::var("LC_ALL")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("LANG").ok());

        is_china_timezone_or_locale(
            tz_env.as_deref(),
            localtime_target.as_deref(),
            etc_timezone.as_deref(),
            locale_env.as_deref(),
        )
    })
}

pub(crate) fn default_manifest_urls(prefer_mirror: bool) -> Vec<String> {
    let mut urls: Vec<String> = MANIFEST_URLS.iter().map(|s| (*s).to_string()).collect();
    if prefer_mirror && let Some(pos) = urls.iter().position(|u| u.starts_with(GH_PROXY_PREFIX)) {
        let mirror = urls.remove(pos);
        urls.insert(0, mirror);
    }
    urls
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum UpdatePhase {
    #[default]
    Idle,
    Checking,
    Downloading,
    Installing,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct UpdateStatusResponse {
    pub current_version: String,
    pub update_available: bool,
    pub latest_version: Option<String>,
    pub notes: Option<String>,
    pub asset_url: Option<String>,
    #[ts(type = "number | null")]
    pub asset_size: Option<u64>,
    pub busy: bool,
    pub phase: UpdatePhase,
    #[ts(type = "number")]
    pub downloaded_bytes: u64,
    #[ts(type = "number | null")]
    pub total_bytes: Option<u64>,
    pub restart_pending: bool,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct RestartResponse {
    pub restarting: bool,
    pub message: String,
}

#[derive(Default)]
struct UpdateSnapshot {
    pending: Option<AvailableUpdate>,
    phase: UpdatePhase,
    restart_pending: bool,
    last_checked_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

const PROGRESS_NOTIFY_INTERVAL_MS: u64 = 150;

pub struct UpdateManager {
    busy: AtomicBool,
    downloaded_bytes: AtomicU64,
    total_bytes: AtomicU64,
    snapshot: Mutex<UpdateSnapshot>,
    config_override: Mutex<Option<UpdateConfig>>,
    restart_tx: tokio::sync::watch::Sender<bool>,
    status_tx: tokio::sync::watch::Sender<u64>,
    last_progress_notify_ms: AtomicU64,
    created_at: std::time::Instant,
}

impl Default for UpdateManager {
    fn default() -> Self {
        let (restart_tx, _) = tokio::sync::watch::channel(false);
        let (status_tx, _) = tokio::sync::watch::channel(0);
        Self {
            busy: AtomicBool::new(false),
            downloaded_bytes: AtomicU64::new(0),
            total_bytes: AtomicU64::new(0),
            snapshot: Mutex::new(UpdateSnapshot::default()),
            config_override: Mutex::new(None),
            restart_tx,
            status_tx,
            last_progress_notify_ms: AtomicU64::new(0),
            created_at: std::time::Instant::now(),
        }
    }
}

pub(crate) struct BusyGuard<'a>(&'a UpdateManager);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.reset_progress();
        self.0.busy.store(false, Ordering::SeqCst);
        self.0.notify_status_changed();
    }
}

impl UpdateManager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn subscribe_restart(&self) -> tokio::sync::watch::Receiver<bool> {
        self.restart_tx.subscribe()
    }

    #[must_use]
    pub fn subscribe_status(&self) -> tokio::sync::watch::Receiver<u64> {
        self.status_tx.subscribe()
    }

    fn notify_status_changed(&self) {
        self.status_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    pub fn trigger_restart(&self) {
        let _ = self.restart_tx.send(true);
    }

    /// Override the [`UpdateConfig`] used by Web API handlers (useful for tests or custom update servers).
    pub fn set_config_override(&self, cfg: UpdateConfig) {
        let mut guard = self
            .config_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(cfg);
    }

    pub(crate) fn effective_config(&self) -> Result<UpdateConfig, String> {
        let guard = self
            .config_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cfg) = guard.as_ref() {
            Ok(cfg.clone())
        } else {
            UpdateConfig::default_production()
        }
    }

    pub(crate) fn try_acquire_busy(&self) -> Option<BusyGuard<'_>> {
        if self.busy.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(BusyGuard(self))
        }
    }

    fn reset_progress(&self) {
        self.downloaded_bytes.store(0, Ordering::Relaxed);
        self.total_bytes.store(0, Ordering::Relaxed);
        let mut snap = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        snap.phase = UpdatePhase::Idle;
    }

    pub(crate) fn set_phase(&self, phase: UpdatePhase) {
        {
            let mut snap = self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            snap.phase = phase;
        }
        self.notify_status_changed();
    }

    pub(crate) fn begin_download(&self, expected_total: u64) {
        self.downloaded_bytes.store(0, Ordering::Relaxed);
        self.total_bytes.store(expected_total, Ordering::Relaxed);
        self.last_progress_notify_ms.store(0, Ordering::Relaxed);
        {
            let mut snap = self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            snap.phase = UpdatePhase::Downloading;
        }
        self.notify_status_changed();
    }

    pub(crate) fn update_download_progress(&self, downloaded: u64, total: Option<u64>) {
        self.downloaded_bytes.store(downloaded, Ordering::Relaxed);
        if let Some(t) = total.filter(|&v| v > 0) {
            self.total_bytes.store(t, Ordering::Relaxed);
        }
        let now_ms = u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let prev = self.last_progress_notify_ms.load(Ordering::Relaxed);
        let is_complete = total.is_some_and(|t| downloaded >= t);
        if (is_complete || prev == 0 || now_ms.saturating_sub(prev) >= PROGRESS_NOTIFY_INTERVAL_MS)
            && self
                .last_progress_notify_ms
                .compare_exchange(prev, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.notify_status_changed();
        }
    }

    pub(crate) fn begin_install(&self) {
        let total = self.total_bytes.load(Ordering::Relaxed);
        if total > 0 {
            self.downloaded_bytes.store(total, Ordering::Relaxed);
        }
        {
            let mut snap = self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            snap.phase = UpdatePhase::Installing;
        }
        self.notify_status_changed();
    }

    pub(crate) fn record_check_success(&self, pending: Option<AvailableUpdate>) {
        {
            let mut snap = self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            snap.pending = pending;
            snap.last_checked_at = Some(Utc::now());
            snap.last_error = None;
        }
        self.notify_status_changed();
    }

    pub(crate) fn record_error(&self, err: String, update_checked_at: bool) {
        {
            let mut snap = self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if update_checked_at {
                snap.last_checked_at = Some(Utc::now());
            }
            snap.last_error = Some(err);
        }
        self.notify_status_changed();
    }

    pub(crate) fn record_apply_success(&self) {
        {
            let mut snap = self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            snap.pending = None;
            snap.restart_pending = true;
            snap.last_error = None;
        }
        self.notify_status_changed();
    }

    pub(crate) fn cached_pending(&self) -> Option<AvailableUpdate> {
        let snap = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        snap.pending.clone()
    }

    #[must_use]
    pub fn status_snapshot(&self) -> UpdateStatusResponse {
        let busy = self.busy.load(Ordering::SeqCst);
        let downloaded_bytes = self.downloaded_bytes.load(Ordering::Relaxed);
        let total_raw = self.total_bytes.load(Ordering::Relaxed);
        let snap = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        UpdateStatusResponse {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            update_available: snap.pending.is_some(),
            latest_version: snap.pending.as_ref().map(|u| u.version.clone()),
            notes: snap.pending.as_ref().map(|u| u.notes.clone()),
            asset_url: snap.pending.as_ref().map(|u| u.asset_url.clone()),
            asset_size: snap.pending.as_ref().map(|u| u.asset_size),
            busy,
            phase: snap.phase,
            downloaded_bytes,
            total_bytes: (total_raw > 0).then_some(total_raw),
            restart_pending: snap.restart_pending,
            last_checked_at: snap.last_checked_at,
            last_error: snap.last_error.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AvailableUpdate {
    pub version: String,
    pub notes: String,
    pub asset_url: String,
    pub asset_size: u64,
    pub inner: sigilup::AvailableUpdate,
}

/// Target destination for installing a verified update.
#[derive(Debug, Clone, Default)]
pub enum InstallTarget {
    /// Atomically replace the currently running executable via `sigilup::replace::install_portable_update`.
    #[default]
    CurrentExe,
    /// Write the verified executable to a custom path (used in tests or custom target installations).
    CustomPath(PathBuf),
}

/// Configuration for `sigilup` update checking and installation.
#[derive(Debug, Clone)]
pub struct UpdateConfig {
    pub manifest_urls: Vec<String>,
    pub pins: KeyPinFile,
    pub url_policy: UrlPolicy,
    pub enforce_version_url_prefix: bool,
    pub verify_timestamp_unix: Option<u64>,
    pub install_target: InstallTarget,
}

impl UpdateConfig {
    /// Build the default production update configuration for `crabdns`.
    ///
    /// Automatically prioritizes the mirror manifest URL when deployed in mainland China.
    pub fn default_production() -> Result<Self, String> {
        let pins = load_embedded_pin_file()?;
        let url_policy = UrlPolicy::with_prefixes(ALLOWED_DOWNLOAD_PREFIXES.iter().copied());
        Ok(Self {
            manifest_urls: default_manifest_urls(is_china_deployment()),
            pins,
            url_policy,
            enforce_version_url_prefix: true,
            verify_timestamp_unix: None,
            install_target: InstallTarget::CurrentExe,
        })
    }

    /// Override the manifest URLs (e.g. from CLI `--manifest-url`).
    ///
    /// When a custom manifest URL outside official GitHub Releases is provided,
    /// the URL policy is widened to allow the custom origin's prefix if needed.
    #[must_use]
    pub fn with_custom_manifest_url(mut self, url: String) -> Self {
        let is_official = ALLOWED_DOWNLOAD_PREFIXES
            .iter()
            .any(|prefix| url.starts_with(prefix))
            || MANIFEST_URLS.iter().any(|&m| m == url);
        if !is_official && let Some((base, _)) = url.rsplit_once('/') {
            let prefix = format!("{base}/");
            let mut prefixes: Vec<String> = ALLOWED_DOWNLOAD_PREFIXES
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            prefixes.push(prefix);
            let mut policy = UrlPolicy::with_prefixes(prefixes);
            if url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:") {
                policy.require_https = false;
            }
            self.url_policy = policy;
            self.enforce_version_url_prefix = false;
        }
        self.manifest_urls = vec![url];
        self
    }
}

/// Load and parse the embedded `sigilup-pins.json` trust store.
pub fn load_embedded_pin_file() -> Result<KeyPinFile, String> {
    KeyPinFile::from_json_str(EMBEDDED_PINS_JSON)
        .map_err(|e| format!("failed to parse embedded sigilup-pins.json: {e}"))
}

/// Construct a `sigilup` [`UpdateEvaluator`] bound to `trust_store`, `current_version`, and `url_policy`.
#[must_use]
pub fn build_evaluator(
    trust_store: TrustStore,
    current_version: semver::Version,
    url_policy: UrlPolicy,
) -> UpdateEvaluator {
    UpdateEvaluator::new(trust_store, current_version)
        .with_policy(VerificationPolicy::strict())
        .with_url_policy(url_policy)
        .with_expected_kind(EXPECTED_KIND)
        .with_channel(EXPECTED_KIND)
}

/// Validate that a release artifact URL belongs to `zkz098/crabdns`'s release tag `v{version}`
/// and ends in a safe plain filename.
pub fn validate_asset_url(url: &str, version: &str) -> Result<(), String> {
    let github_prefix = format!("https://github.com/{RELEASE_REPO}/releases/download/v{version}/");
    let mirror_prefix = format!("{GH_PROXY_PREFIX}{github_prefix}");
    let file_name = url
        .strip_prefix(&github_prefix)
        .or_else(|| url.strip_prefix(&mirror_prefix))
        .ok_or_else(|| {
            format!("artifact URL '{url}' is not under '{github_prefix}' or '{mirror_prefix}'")
        })?;
    let sane = !file_name.is_empty()
        && file_name.len() <= 128
        && file_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'));
    if !sane {
        return Err(format!(
            "artifact URL '{url}' does not end in a valid release asset filename"
        ));
    }
    Ok(())
}

/// Return the parsed `CARGO_PKG_VERSION` of `crabdns`.
pub fn current_pkg_version() -> Result<semver::Version, String> {
    semver::Version::parse(env!("CARGO_PKG_VERSION"))
        .map_err(|e| format!("invalid CARGO_PKG_VERSION: {e}"))
}
