use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::Utc;
use crabdns_core::{DnsPipeline, FilterEngine};
use crabdns_storage::{FilterSubscription, StorageEngine};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use ts_rs::TS;

use crate::RouterState;
use crate::update_api::GH_PROXY_PREFIX;

pub(crate) const MAX_SUBSCRIPTION_BYTES: usize = 50 * 1024 * 1024;
const PROGRESS_NOTIFY_INTERVAL_MS: u64 = 150;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum SubscriptionLoadPhase {
    #[default]
    Idle,
    Downloading,
    Parsing,
    Rebuilding,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SubscriptionProgressStatus {
    pub active: bool,
    pub phase: SubscriptionLoadPhase,
    pub current_id: Option<String>,
    pub current_name: Option<String>,
    pub current_index: usize,
    pub total_count: usize,
    #[ts(type = "number")]
    pub downloaded_bytes: u64,
    #[ts(type = "number | null")]
    pub total_bytes: Option<u64>,
    pub using_mirror: bool,
}

#[derive(Debug)]
pub struct SubscriptionProgressManager {
    status: Mutex<SubscriptionProgressStatus>,
    status_tx: watch::Sender<u64>,
    created_at: Instant,
    last_notify_ms: AtomicU64,
}

impl Default for SubscriptionProgressManager {
    fn default() -> Self {
        let (status_tx, _) = watch::channel(0);
        Self {
            status: Mutex::new(SubscriptionProgressStatus::default()),
            status_tx,
            created_at: Instant::now(),
            last_notify_ms: AtomicU64::new(0),
        }
    }
}

impl SubscriptionProgressManager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn subscribe_status(&self) -> watch::Receiver<u64> {
        self.status_tx.subscribe()
    }

    #[must_use]
    pub fn status_snapshot(&self) -> SubscriptionProgressStatus {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn notify_changed(&self) {
        self.status_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    pub fn begin_batch(&self, total_count: usize) -> SubscriptionProgressGuard<'_> {
        self.last_notify_ms.store(0, Ordering::Relaxed);
        {
            let mut s = self
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *s = SubscriptionProgressStatus {
                active: true,
                phase: SubscriptionLoadPhase::Downloading,
                current_id: None,
                current_name: None,
                current_index: 0,
                total_count: total_count.max(1),
                downloaded_bytes: 0,
                total_bytes: None,
                using_mirror: false,
            };
        }
        self.notify_changed();
        SubscriptionProgressGuard(self)
    }

    pub fn begin_item(&self, index: usize, id: Option<&str>, name: &str) {
        self.last_notify_ms.store(0, Ordering::Relaxed);
        {
            let mut s = self
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            s.active = true;
            s.phase = SubscriptionLoadPhase::Downloading;
            s.current_id = id.map(ToString::to_string);
            s.current_name = Some(name.to_string());
            s.current_index = index;
            s.downloaded_bytes = 0;
            s.total_bytes = None;
            s.using_mirror = false;
        }
        self.notify_changed();
    }

    pub fn update_download(&self, downloaded: u64, total: Option<u64>, using_mirror: bool) {
        let mirror_changed = {
            let mut s = self
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = s.using_mirror != using_mirror;
            s.phase = SubscriptionLoadPhase::Downloading;
            s.downloaded_bytes = downloaded;
            s.total_bytes = total.filter(|&v| v > 0);
            s.using_mirror = using_mirror;
            changed
        };
        let now_ms = u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let prev = self.last_notify_ms.load(Ordering::Relaxed);
        let is_complete = total.is_some_and(|t| downloaded >= t);
        if mirror_changed
            || ((is_complete
                || prev == 0
                || now_ms.saturating_sub(prev) >= PROGRESS_NOTIFY_INTERVAL_MS)
                && self
                    .last_notify_ms
                    .compare_exchange(prev, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok())
        {
            self.notify_changed();
        }
    }

    pub fn set_phase(&self, phase: SubscriptionLoadPhase) {
        {
            let mut s = self
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            s.phase = phase;
        }
        self.notify_changed();
    }

    pub fn finish(&self) {
        {
            let mut s = self
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *s = SubscriptionProgressStatus::default();
        }
        self.notify_changed();
    }
}

pub struct SubscriptionProgressGuard<'a>(&'a SubscriptionProgressManager);

impl Drop for SubscriptionProgressGuard<'_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

#[derive(Debug, Deserialize, TS)]
#[ts(export)]
pub struct CreateSubscriptionPayload {
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Deserialize, TS)]
#[ts(export)]
pub struct UpdateSubscriptionPayload {
    pub name: Option<String>,
    pub url: Option<String>,
    pub enabled: Option<bool>,
}
pub use crate::ssrf::*;

fn generate_sub_id() -> String {
    let nanos = Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or(0)
        .cast_unsigned();
    format!("sub-{nanos:x}")
}

async fn fetch_and_store_subscription(
    client: &reqwest::Client,
    storage: &Arc<StorageEngine>,
    sub: &mut FilterSubscription,
    allow_private: bool,
    progress: Option<&SubscriptionProgressManager>,
) {
    let fetch_res = fetch_subscription_with_fallback_and_progress(
        client,
        &sub.url,
        allow_private,
        Some(GH_PROXY_PREFIX),
        |downloaded, total, using_mirror| {
            if let Some(mgr) = progress {
                mgr.update_download(downloaded, total, using_mirror);
            }
        },
    )
    .await;

    match fetch_res {
        Ok(text) => {
            if let Some(mgr) = progress {
                mgr.set_phase(SubscriptionLoadPhase::Parsing);
            }
            let st = Arc::clone(storage);
            let sub_id = sub.id.clone();
            let save_res = tokio::task::spawn_blocking(move || {
                let stats = FilterEngine::count_rules_in_text(&text);
                st.save_subscription_content(&sub_id, &text)?;
                Ok::<_, crabdns_storage::StorageError>(stats.total_rules)
            })
            .await;

            match save_res {
                Ok(Ok(total_rules)) => {
                    sub.rule_count = total_rules;
                    sub.last_updated = Some(Utc::now());
                    sub.last_error = None;
                }
                Ok(Err(err)) => {
                    sub.last_error = Some(err.to_string());
                }
                Err(err) => {
                    sub.last_error = Some(format!("save task panicked: {err}"));
                }
            }
        }
        Err(err) => {
            sub.last_error = Some(err);
        }
    }
}

pub async fn refresh_enabled_subscriptions_job(
    client: &reqwest::Client,
    storage: &Arc<StorageEngine>,
    pipeline: &Arc<DnsPipeline>,
) -> Result<Vec<FilterSubscription>, String> {
    refresh_enabled_subscriptions_job_with_policy(client, storage, pipeline, false).await
}

pub async fn refresh_enabled_subscriptions_job_with_policy(
    client: &reqwest::Client,
    storage: &Arc<StorageEngine>,
    pipeline: &Arc<DnsPipeline>,
    allow_private: bool,
) -> Result<Vec<FilterSubscription>, String> {
    refresh_enabled_subscriptions_job_with_progress(client, storage, pipeline, allow_private, None)
        .await
}

pub async fn refresh_enabled_subscriptions_job_with_progress(
    client: &reqwest::Client,
    storage: &Arc<StorageEngine>,
    pipeline: &Arc<DnsPipeline>,
    allow_private: bool,
    progress: Option<&SubscriptionProgressManager>,
) -> Result<Vec<FilterSubscription>, String> {
    let mut snapshot = {
        let _guard = storage.subscription_lock().lock().await;
        storage_blocking(storage, StorageEngine::list_subscriptions).await?
    };

    let enabled_total = snapshot.iter().filter(|s| s.enabled).count();
    let _progress_guard = (enabled_total > 0)
        .then(|| progress.map(|mgr| mgr.begin_batch(enabled_total)))
        .flatten();

    let mut idx = 0_usize;
    for sub in &mut snapshot {
        if sub.enabled {
            idx += 1;
            if let Some(mgr) = progress {
                mgr.begin_item(idx, Some(&sub.id), &sub.name);
            }
            fetch_and_store_subscription(client, storage, sub, allow_private, progress).await;
        }
    }

    let updated = {
        let _guard = storage.subscription_lock().lock().await;
        let mut latest = storage_blocking(storage, StorageEngine::list_subscriptions).await?;
        for fetched in snapshot {
            if fetched.enabled
                && let Some(cur) = latest.iter_mut().find(|s| s.id == fetched.id)
            {
                cur.rule_count = fetched.rule_count;
                cur.last_updated = fetched.last_updated;
                cur.last_error = fetched.last_error;
            }
        }
        let to_save = latest.clone();
        storage_blocking(storage, move |st| st.save_subscriptions(&to_save)).await?;
        latest
    };

    if let Some(mgr) = progress {
        mgr.set_phase(SubscriptionLoadPhase::Rebuilding);
    }
    rebuild_filter_engine_async(storage, pipeline).await?;
    Ok(updated)
}

pub async fn get_subscription_progress(
    State(state): State<RouterState>,
) -> Json<SubscriptionProgressStatus> {
    Json(state.subscription_progress.status_snapshot())
}

pub async fn list_subscriptions(
    State(state): State<RouterState>,
) -> ApiResult<Json<Vec<FilterSubscription>>> {
    let subs = storage_blocking(&state.app.storage, StorageEngine::list_subscriptions)
        .await
        .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(subs))
}

pub async fn create_subscription(
    State(state): State<RouterState>,
    Json(payload): Json<CreateSubscriptionPayload>,
) -> ApiResult<(StatusCode, Json<FilterSubscription>)> {
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Err(err_response(
            StatusCode::BAD_REQUEST,
            "Name cannot be empty",
        ));
    }
    let allow_private = state.app.config.load().allow_private_subscriptions;
    let url = validate_subscription_url_with_policy(&payload.url, allow_private)
        .map_err(|e| err_response(StatusCode::BAD_REQUEST, e))?;

    let mut sub = FilterSubscription {
        id: generate_sub_id(),
        name,
        url,
        enabled: payload.enabled,
        rule_count: 0,
        last_updated: None,
        last_error: None,
    };

    if sub.enabled {
        let _progress_guard = state.subscription_progress.begin_batch(1);
        state
            .subscription_progress
            .begin_item(1, Some(&sub.id), &sub.name);
        let client = state.subscription_client(allow_private);
        fetch_and_store_subscription(
            client,
            &state.app.storage,
            &mut sub,
            allow_private,
            Some(&state.subscription_progress),
        )
        .await;
        if sub.last_error.is_none() {
            state
                .subscription_progress
                .set_phase(SubscriptionLoadPhase::Rebuilding);
        }
    }

    let _guard = state.app.storage.subscription_lock().lock().await;
    let mut subs = storage_blocking(&state.app.storage, StorageEngine::list_subscriptions)
        .await
        .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    subs.push(sub.clone());
    storage_blocking(&state.app.storage, move |st| st.save_subscriptions(&subs))
        .await
        .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    if sub.enabled && sub.last_error.is_none() {
        let _progress_guard = state.subscription_progress.begin_batch(1);
        state
            .subscription_progress
            .begin_item(1, Some(&sub.id), &sub.name);
        state
            .subscription_progress
            .set_phase(SubscriptionLoadPhase::Rebuilding);
        rebuild_filter_engine_async(&state.app.storage, &state.app.pipeline)
            .await
            .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    Ok((StatusCode::CREATED, Json(sub)))
}

pub async fn update_subscription(
    State(state): State<RouterState>,
    Path(id): Path<String>,
    Json(payload): Json<UpdateSubscriptionPayload>,
) -> ApiResult<Json<FilterSubscription>> {
    let allow_private = state.app.config.load().allow_private_subscriptions;
    let next_url = match payload.url {
        Some(ref raw) => Some(
            validate_subscription_url_with_policy(raw, allow_private)
                .map_err(|e| err_response(StatusCode::BAD_REQUEST, e))?,
        ),
        None => None,
    };

    let mut should_fetch = false;
    let mut updated_sub = {
        let _guard = state.app.storage.subscription_lock().lock().await;
        let mut subs = storage_blocking(&state.app.storage, StorageEngine::list_subscriptions)
            .await
            .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let Some(sub) = subs.iter_mut().find(|s| s.id == id) else {
            return Err(err_response(
                StatusCode::NOT_FOUND,
                "Subscription not found",
            ));
        };

        if let Some(name) = payload.name {
            let trimmed = name.trim().to_string();
            if trimmed.is_empty() {
                return Err(err_response(
                    StatusCode::BAD_REQUEST,
                    "Name cannot be empty",
                ));
            }
            sub.name = trimmed;
        }
        if let Some(url) = next_url
            && sub.url != url
        {
            sub.url = url;
            should_fetch = sub.enabled;
        }
        if let Some(enabled) = payload.enabled {
            sub.enabled = enabled;
            if enabled && sub.last_updated.is_none() {
                should_fetch = true;
            }
        }

        let clone = sub.clone();
        storage_blocking(&state.app.storage, move |st| st.save_subscriptions(&subs))
            .await
            .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        clone
    };

    if should_fetch {
        let _progress_guard = state.subscription_progress.begin_batch(1);
        state
            .subscription_progress
            .begin_item(1, Some(&updated_sub.id), &updated_sub.name);
        let client = state.subscription_client(allow_private);
        fetch_and_store_subscription(
            client,
            &state.app.storage,
            &mut updated_sub,
            allow_private,
            Some(&state.subscription_progress),
        )
        .await;
    }

    let _guard = state.app.storage.subscription_lock().lock().await;
    if should_fetch {
        let mut subs = storage_blocking(&state.app.storage, StorageEngine::list_subscriptions)
            .await
            .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if let Some(sub) = subs.iter_mut().find(|s| s.id == id) {
            sub.rule_count = updated_sub.rule_count;
            sub.last_updated = updated_sub.last_updated;
            sub.last_error.clone_from(&updated_sub.last_error);
            storage_blocking(&state.app.storage, move |st| st.save_subscriptions(&subs))
                .await
                .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        }
    }

    rebuild_filter_engine_async(&state.app.storage, &state.app.pipeline)
        .await
        .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(updated_sub))
}

pub async fn delete_subscription(
    State(state): State<RouterState>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let _guard = state.app.storage.subscription_lock().lock().await;
    let mut subs = storage_blocking(&state.app.storage, StorageEngine::list_subscriptions)
        .await
        .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let before = subs.len();
    subs.retain(|s| s.id != id);
    if subs.len() == before {
        return Err(err_response(
            StatusCode::NOT_FOUND,
            "Subscription not found",
        ));
    }
    let del_id = id.clone();
    storage_blocking(&state.app.storage, move |st| {
        st.save_subscriptions(&subs)?;
        st.delete_subscription_content(&del_id)
    })
    .await
    .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    rebuild_filter_engine_async(&state.app.storage, &state.app.pipeline)
        .await
        .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn refresh_subscription(
    State(state): State<RouterState>,
    Path(id): Path<String>,
) -> ApiResult<Json<FilterSubscription>> {
    let mut target = {
        let _guard = state.app.storage.subscription_lock().lock().await;
        let subs = storage_blocking(&state.app.storage, StorageEngine::list_subscriptions)
            .await
            .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        subs.into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| err_response(StatusCode::NOT_FOUND, "Subscription not found"))?
    };

    let allow_private = state.app.config.load().allow_private_subscriptions;
    let client = state.subscription_client(allow_private);
    {
        let _progress_guard = state.subscription_progress.begin_batch(1);
        state
            .subscription_progress
            .begin_item(1, Some(&target.id), &target.name);
        fetch_and_store_subscription(
            client,
            &state.app.storage,
            &mut target,
            allow_private,
            Some(&state.subscription_progress),
        )
        .await;

        let _guard = state.app.storage.subscription_lock().lock().await;
        let mut subs = storage_blocking(&state.app.storage, StorageEngine::list_subscriptions)
            .await
            .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if let Some(sub) = subs.iter_mut().find(|s| s.id == id) {
            sub.rule_count = target.rule_count;
            sub.last_updated = target.last_updated;
            sub.last_error.clone_from(&target.last_error);
            storage_blocking(&state.app.storage, move |st| st.save_subscriptions(&subs))
                .await
                .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        }

        if target.enabled {
            state
                .subscription_progress
                .set_phase(SubscriptionLoadPhase::Rebuilding);
            rebuild_filter_engine_async(&state.app.storage, &state.app.pipeline)
                .await
                .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        }
    }

    Ok(Json(target))
}

pub async fn refresh_all_subscriptions(
    State(state): State<RouterState>,
) -> ApiResult<Json<Vec<FilterSubscription>>> {
    let allow_private = state.app.config.load().allow_private_subscriptions;
    let client = state.subscription_client(allow_private);
    let subs = refresh_enabled_subscriptions_job_with_progress(
        client,
        &state.app.storage,
        &state.app.pipeline,
        allow_private,
        Some(&state.subscription_progress),
    )
    .await
    .map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(subs))
}

#[cfg(test)]
#[path = "subscriptions_tests.rs"]
mod tests;
