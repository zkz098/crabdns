use std::fs;
use std::path::Path;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use sigilup::manifest::{FileEpochStore, semver};
use sigilup::transport::ReqwestUpdater;
use sigilup::{UpdateDecision, VerifyContext};

use crate::RouterState;
pub use crate::update_manager::*;

/// Primary manifest probe timeout when a fallback mirror URL is available.
const MANIFEST_PRIMARY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// If the primary GitHub manifest responds slower than this threshold, prefer the
/// mirror URL for downloading the much larger release binary.
const MANIFEST_SLOW_THRESHOLD: std::time::Duration = std::time::Duration::from_secs(2);

/// Upper bound for an update archive or executable (256 MiB).
pub const MAX_UPDATE_BYTES: u64 = 256 * 1024 * 1024;

/// Subdirectory under `data_dir` used for staging update downloads.
pub const UPDATE_STAGING_DIR: &str = "update-staging";

/// Filename under `data_dir` used by `FileEpochStore` for anti-rollback protection.
pub const EPOCH_STORE_FILE: &str = "sigilup-epoch";

#[cfg(windows)]
pub const EXPECTED_EXE_NAME: &str = "crabdns.exe";
#[cfg(not(windows))]
pub const EXPECTED_EXE_NAME: &str = "crabdns";

pub fn build_update_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(format!("crabdns/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(10))
        .read_timeout(std::time::Duration::from_secs(30))
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .unwrap_or_default()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Promote a `GH_PROXY_PREFIX` mirror URL from `asset.fallback_urls` to `asset.url`,
/// keeping the original `asset.url` as the first fallback.
fn prioritize_mirror_asset<M>(asset: &mut sigilup::manifest::PlatformAsset<M>) {
    if asset.url.starts_with(GH_PROXY_PREFIX) {
        return;
    }
    if let Some(pos) = asset
        .fallback_urls
        .iter()
        .position(|u| u.starts_with(GH_PROXY_PREFIX))
    {
        let mirror = asset.fallback_urls.remove(pos);
        let original = std::mem::replace(&mut asset.url, mirror);
        asset.fallback_urls.insert(0, original);
    }
}

/// Check for a newer signed release using `sigilup`.
pub async fn check_for_update_with_config(
    client: &reqwest::Client,
    data_dir: &Path,
    cfg: &UpdateConfig,
) -> Result<Option<AvailableUpdate>, String> {
    let current = current_pkg_version()?;
    check_for_update_from_version(client, data_dir, current, cfg).await
}

/// Check for a newer signed release relative to `current_version`.
#[allow(clippy::too_many_lines)]
pub async fn check_for_update_from_version(
    client: &reqwest::Client,
    data_dir: &Path,
    current_version: semver::Version,
    cfg: &UpdateConfig,
) -> Result<Option<AvailableUpdate>, String> {
    fs::create_dir_all(data_dir).map_err(|e| {
        format!(
            "failed to create data directory {}: {e}",
            data_dir.display()
        )
    })?;
    let mut evaluator = build_evaluator(
        cfg.pins.to_trust_store(),
        current_version,
        cfg.url_policy.clone(),
    );
    let mut epoch_store = FileEpochStore::new(data_dir.join(EPOCH_STORE_FILE));
    let updater = ReqwestUpdater::new(client.clone()).with_max_artifact_bytes(MAX_UPDATE_BYTES);
    let ts = cfg.verify_timestamp_unix.unwrap_or_else(unix_now);
    let mut ctx = VerifyContext::at_unix(ts);
    ctx.min_security_epoch = cfg.pins.min_security_epoch;

    let url_refs: Vec<&str> = cfg.manifest_urls.iter().map(String::as_str).collect();
    let (decision, prefer_mirror) = match url_refs.split_first() {
        Some((&primary, rest)) if !rest.is_empty() && !primary.starts_with(GH_PROXY_PREFIX) => {
            let started = std::time::Instant::now();
            match tokio::time::timeout(
                MANIFEST_PRIMARY_TIMEOUT,
                updater.check_for_update::<serde_json::Value, _>(
                    primary,
                    &mut evaluator,
                    &mut epoch_store,
                    ctx,
                ),
            )
            .await
            {
                Ok(Ok(decision)) => {
                    let slow = started.elapsed() >= MANIFEST_SLOW_THRESHOLD;
                    if slow {
                        tracing::info!(
                            elapsed_ms = started.elapsed().as_millis(),
                            "primary GitHub manifest was slow; prioritizing mirror for artifact download"
                        );
                    }
                    (decision, slow)
                }
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "primary manifest check failed; trying fallback URLs");
                    let decision = updater
                        .check_for_update_any::<serde_json::Value, _>(
                            rest,
                            &mut evaluator,
                            &mut epoch_store,
                            ctx,
                        )
                        .await
                        .map_err(|e| format!("sigilup update check failed: {e}"))?;
                    (
                        decision,
                        rest.iter().any(|u| u.starts_with(GH_PROXY_PREFIX)),
                    )
                }
                Err(_) => {
                    tracing::info!(
                        timeout_secs = MANIFEST_PRIMARY_TIMEOUT.as_secs(),
                        "primary GitHub manifest timed out; falling back to mirror"
                    );
                    let decision = updater
                        .check_for_update_any::<serde_json::Value, _>(
                            rest,
                            &mut evaluator,
                            &mut epoch_store,
                            ctx,
                        )
                        .await
                        .map_err(|e| format!("sigilup update check failed: {e}"))?;
                    (
                        decision,
                        rest.iter().any(|u| u.starts_with(GH_PROXY_PREFIX)),
                    )
                }
            }
        }
        _ => {
            let decision = updater
                .check_for_update_any::<serde_json::Value, _>(
                    &url_refs,
                    &mut evaluator,
                    &mut epoch_store,
                    ctx,
                )
                .await
                .map_err(|e| format!("sigilup update check failed: {e}"))?;
            let prefer_mirror = url_refs
                .first()
                .is_some_and(|u| u.starts_with(GH_PROXY_PREFIX));
            (decision, prefer_mirror)
        }
    };

    match decision {
        UpdateDecision::UpToDate => Ok(None),
        UpdateDecision::UpdateAvailable(mut inner) => {
            let version = inner.version.to_string();
            if cfg.enforce_version_url_prefix {
                for url in inner.asset.all_urls() {
                    validate_asset_url(url, &version)?;
                }
            }
            if prefer_mirror {
                prioritize_mirror_asset(&mut inner.asset);
            }
            let notes = inner.notes.clone();
            let asset_url = inner.asset.url.clone();
            let asset_size = inner.asset.digest.size;
            Ok(Some(AvailableUpdate {
                version,
                notes,
                asset_url,
                asset_size,
                inner: *inner,
            }))
        }
    }
}

/// Stream-download an [`AvailableUpdate`], verify `BLAKE3 + SHA-512 + size` in flight,
/// and install the replacement executable.
pub async fn download_and_install_update<F>(
    client: &reqwest::Client,
    data_dir: &Path,
    update: &AvailableUpdate,
    cfg: &UpdateConfig,
    on_progress: F,
) -> Result<(), String>
where
    F: FnMut(u64, Option<u64>),
{
    download_and_install_update_with_stage(client, data_dir, update, cfg, on_progress, || {}).await
}

/// Stream-download an [`AvailableUpdate`], verify `BLAKE3 + SHA-512 + size` in flight,
/// invoke `on_installing` right before replacing the executable, and install the update.
pub async fn download_and_install_update_with_stage<F, G>(
    client: &reqwest::Client,
    data_dir: &Path,
    update: &AvailableUpdate,
    cfg: &UpdateConfig,
    on_progress: F,
    on_installing: G,
) -> Result<(), String>
where
    F: FnMut(u64, Option<u64>),
    G: FnOnce(),
{
    let staging = data_dir.join(UPDATE_STAGING_DIR);
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)
        .map_err(|e| format!("failed to create update staging directory: {e}"))?;

    let updater = ReqwestUpdater::new(client.clone()).with_max_artifact_bytes(MAX_UPDATE_BYTES);
    let verified_path = updater
        .download_and_verify(&update.inner, &staging, on_progress)
        .await
        .map_err(|e| format!("download or cryptographic verification failed: {e}"))?;

    on_installing();

    let extract_dir = staging.join(format!("extracted-{}", update.version));
    let install_res = match &cfg.install_target {
        InstallTarget::CurrentExe => sigilup::replace::install_portable_update(
            &verified_path,
            &extract_dir,
            EXPECTED_EXE_NAME,
            MAX_UPDATE_BYTES,
        )
        .map_err(|e| format!("self-replace failed: {e}")),
        InstallTarget::CustomPath(dest) => {
            install_to_custom_path(&verified_path, &extract_dir, dest)
        }
    };

    let _ = fs::remove_dir_all(&staging);
    install_res
}

fn install_to_custom_path(
    verified_archive: &Path,
    _extract_dir: &Path,
    dest: &Path,
) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create target parent dir: {e}"))?;
    }
    fs::copy(verified_archive, dest)
        .map_err(|e| format!("failed to write updated binary to {}: {e}", dest.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dest, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to set executable permissions: {e}"))?;
    }
    Ok(())
}

// ── Web API State & Handlers ─────────────────────────────────────────────────

/// `GET /api/update/status` — return current version and cached update check state.
pub async fn get_update_status(State(state): State<RouterState>) -> Json<UpdateStatusResponse> {
    Json(state.updater.status_snapshot())
}

/// `POST /api/update/check` — query signed release manifest via `sigilup` and return updated status.
pub async fn check_update(
    State(state): State<RouterState>,
) -> Result<Json<UpdateStatusResponse>, (StatusCode, Json<serde_json::Value>)> {
    let Some(busy_guard) = state.updater.try_acquire_busy() else {
        return Err((
            StatusCode::CONFLICT,
            Json(
                serde_json::json!({ "error": "an update check or installation is already in progress" }),
            ),
        ));
    };
    state.updater.set_phase(UpdatePhase::Checking);

    let cfg = state.updater.effective_config().map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err })),
        )
    })?;
    let data_dir = state.app.config.load().bootstrap.data_dir.clone();

    match check_for_update_with_config(&state.update_http_client, &data_dir, &cfg).await {
        Ok(found) => {
            state.updater.record_check_success(found);
            drop(busy_guard);
            Ok(Json(state.updater.status_snapshot()))
        }
        Err(err) => {
            tracing::warn!(error = %err, "update check failed");
            state.updater.record_error(err.clone(), true);
            Err((
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": err })),
            ))
        }
    }
}

/// `POST /api/update/apply` — download, stream-verify (`BLAKE3 + SHA-512`), and replace the binary.
pub async fn apply_update(
    State(state): State<RouterState>,
) -> Result<Json<UpdateStatusResponse>, (StatusCode, Json<serde_json::Value>)> {
    let Some(busy_guard) = state.updater.try_acquire_busy() else {
        return Err((
            StatusCode::CONFLICT,
            Json(
                serde_json::json!({ "error": "an update check or installation is already in progress" }),
            ),
        ));
    };

    let cfg = state.updater.effective_config().map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err })),
        )
    })?;
    let data_dir = state.app.config.load().bootstrap.data_dir.clone();

    let update = if let Some(u) = state.updater.cached_pending() {
        u
    } else {
        state.updater.set_phase(UpdatePhase::Checking);
        match check_for_update_with_config(&state.update_http_client, &data_dir, &cfg).await {
            Ok(Some(u)) => {
                state.updater.record_check_success(Some(u.clone()));
                u
            }
            Ok(None) => {
                state.updater.record_check_success(None);
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "crabdns is already up to date" })),
                ));
            }
            Err(err) => {
                tracing::warn!(error = %err, "update check before apply failed");
                state.updater.record_error(err.clone(), true);
                return Err((
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({ "error": err })),
                ));
            }
        }
    };

    state.updater.begin_download(update.asset_size);
    if let Err(err) = download_and_install_update_with_stage(
        &state.update_http_client,
        &data_dir,
        &update,
        &cfg,
        |done, total| {
            state.updater.update_download_progress(done, total);
        },
        || {
            state.updater.begin_install();
        },
    )
    .await
    {
        tracing::warn!(version = %update.version, error = %err, "update download or install failed");
        state.updater.record_error(err.clone(), false);
        return Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": err })),
        ));
    }

    tracing::info!(
        version = %update.version,
        "crabdns binary updated via sigilup; restart required to apply"
    );
    state.updater.record_apply_success();
    drop(busy_guard);
    Ok(Json(state.updater.status_snapshot()))
}

pub async fn restart_service(State(state): State<RouterState>) -> Json<RestartResponse> {
    let updater = std::sync::Arc::clone(&state.updater);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        updater.trigger_restart();
    });
    Json(RestartResponse {
        restarting: true,
        message: "Service restart initiated".to_string(),
    })
}

#[cfg(test)]
#[path = "update_tests.rs"]
mod tests;
