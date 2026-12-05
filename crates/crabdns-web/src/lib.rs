use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Query, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use crabdns_core::{
    BlockedServiceInfo, CacheStats, Config, DEFAULT_ROOT_ZONE_URL, DnsPipeline, FilterStats,
    LocalRootStats, NsecCacheStats, QueryEvent, RecursorStats, RootProbeReport,
    RootZoneDownloadProgress, UpstreamCapabilities, UpstreamStatus,
    fetch_and_store_root_zone_with_progress, list_blocked_services, probe_root_servers,
    probe_upstreams as probe_upstream_caps,
};
use crabdns_storage::{LogsFilter, StatsSnapshot, StorageEngine};
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, broadcast};
use tower_http::cors::{Any, CorsLayer};
use ts_rs::TS;

pub mod acme_api;
pub mod acme_dns;
pub mod auth;
pub mod backup_api;
pub mod clients_api;
pub mod config_api;
mod config_dto;
mod config_helpers;
pub mod config_history_api;
pub mod controls;
pub mod diagnostics_api;
pub mod doh;
pub mod metrics;
pub mod proxy;
pub mod rewrites_api;
pub mod root_zone_progress;
pub mod setup_api;
pub mod split_dns_sync;
mod ssrf;
pub mod subscriptions;
pub mod tls_api;
pub mod update_api;
mod update_manager;
pub mod ws;

#[derive(Embed)]
#[folder = "../../webui/dist"]
struct WebAssets;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ArcSwap<Config>>,
    pub pipeline: Arc<DnsPipeline>,
    pub storage: Arc<StorageEngine>,
    pub live_tx: broadcast::Sender<QueryEvent>,
    pub tls_reloader: Option<Arc<dyn tls_api::TlsReloader>>,
}

const DOH_MAX_INFLIGHT: usize = 512;
const API_REQUEST_TIMEOUT: Duration = Duration::from_secs(45);
const UPDATE_APPLY_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct RouterState {
    pub app: AppState,
    pub http_client: reqwest::Client,
    pub http_client_private: reqwest::Client,
    pub update_http_client: reqwest::Client,
    pub sessions: Arc<auth::SessionStore>,
    pub login_limiter: Arc<auth::LoginRateLimiter>,
    pub doh_limiter: Arc<Semaphore>,
    pub updater: Arc<update_api::UpdateManager>,
    pub acme: Arc<acme_api::AcmeManager>,
    pub events: Arc<ws::WsEventHub>,
    pub subscription_progress: Arc<subscriptions::SubscriptionProgressManager>,
    pub root_zone_progress: Arc<root_zone_progress::RootZoneProgressManager>,
    pub config_confirm: Arc<config_history_api::ConfigConfirmManager>,
    pub shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
}

impl RouterState {
    pub fn subscription_client(&self, allow_private: bool) -> &reqwest::Client {
        if allow_private {
            &self.http_client_private
        } else {
            &self.http_client
        }
    }
}

#[derive(Debug, Serialize, TS)]
#[ts(export)]
struct HealthResponse {
    status: &'static str,
    #[ts(type = "number")]
    cache_entries: u64,
    filter_rules: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct StatsResponse {
    stats: StatsSnapshot,
    filter: FilterStats,
    #[ts(type = "number")]
    cache_entries: u64,
    cache_stats: CacheStats,
}

#[derive(Debug, Deserialize)]
struct LogsQuery {
    limit: Option<usize>,
    search: Option<String>,
    outcome: Option<String>,
    protocol: Option<String>,
    qtype: Option<String>,
    client: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize, TS)]
#[ts(export)]
struct RulesPayload {
    rules_text: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    stats: Option<FilterStats>,
}

#[derive(Debug, Deserialize, TS)]
#[ts(export)]
pub struct UpstreamProbePayload {
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub bootstrap_dns: Option<Vec<String>>,
    #[serde(default)]
    #[ts(type = "number | null")]
    pub timeout_ms: Option<u64>,
}

pub use config_api::{ConfigResponse, ConfigUpdatePayload};

pub fn build_router(state: AppState) -> Router {
    build_router_with_managers(
        state,
        Arc::new(update_api::UpdateManager::new()),
        Arc::new(acme_api::AcmeManager::new()),
    )
}

pub fn build_router_with_updater(
    state: AppState,
    updater: Arc<update_api::UpdateManager>,
) -> Router {
    build_router_with_managers(state, updater, Arc::new(acme_api::AcmeManager::new()))
}

#[allow(clippy::too_many_lines)]
pub fn build_router_with_managers(
    state: AppState,
    updater: Arc<update_api::UpdateManager>,
    acme: Arc<acme_api::AcmeManager>,
) -> Router {
    build_router_with_managers_and_shutdown(state, updater, acme, None)
}

#[allow(clippy::too_many_lines)]
pub fn build_router_with_managers_and_shutdown(
    state: AppState,
    updater: Arc<update_api::UpdateManager>,
    acme: Arc<acme_api::AcmeManager>,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Router {
    let router_state = RouterState {
        app: state,
        http_client: subscriptions::build_subscription_http_client(false),
        http_client_private: subscriptions::build_subscription_http_client(true),
        update_http_client: update_api::build_update_http_client(),
        sessions: Arc::new(auth::SessionStore::default()),
        login_limiter: Arc::new(auth::LoginRateLimiter::default()),
        doh_limiter: Arc::new(Semaphore::new(DOH_MAX_INFLIGHT)),
        updater,
        acme,
        events: Arc::new(ws::WsEventHub::default()),
        subscription_progress: Arc::new(subscriptions::SubscriptionProgressManager::new()),
        root_zone_progress: Arc::new(root_zone_progress::RootZoneProgressManager::new()),
        config_confirm: Arc::new(config_history_api::ConfigConfirmManager::default()),
        shutdown_rx,
    };

    let protected_api = Router::new()
        .route("/api/stats", get(get_stats))
        .route("/api/stats/reset", post(reset_stats))
        .route("/api/logs", get(get_logs).delete(clear_logs))
        .route(
            "/api/logs/ws",
            get(controls::ws_logs).connect(controls::ws_logs),
        )
        .route("/api/ws", get(ws::ws_events).connect(ws::ws_events))
        .route(
            "/api/backup",
            get(backup_api::export_backup)
                .post(backup_api::import_backup)
                .layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/api/config/history",
            get(config_history_api::list_config_history),
        )
        .route(
            "/api/config/rollback/{id}",
            post(config_history_api::rollback_config),
        )
        .route(
            "/api/config/confirm",
            post(config_history_api::confirm_config),
        )
        .route(
            "/api/config/pending-confirm",
            get(config_history_api::get_pending_confirm),
        )
        .route(
            "/api/maintenance/cleanup",
            post(config_history_api::run_retention_cleanup),
        )
        .route("/api/rules", get(get_rules).put(update_rules))
        .route("/api/rules/quick", post(controls::quick_rule))
        .route("/api/rules/test", post(controls::test_rule))
        .route("/api/blocked-services", get(get_blocked_services))
        .route(
            "/api/rewrites",
            get(rewrites_api::list_rewrites).post(rewrites_api::create_rewrite),
        )
        .route(
            "/api/rewrites/{id}",
            put(rewrites_api::update_rewrite).delete(rewrites_api::delete_rewrite),
        )
        .route("/api/cache/flush", post(controls::flush_cache))
        .route("/api/blocking/status", get(controls::get_blocking_status))
        .route("/api/blocking/pause", post(controls::pause_blocking))
        .route("/api/blocking/resume", post(controls::resume_blocking))
        .route(
            "/api/subscriptions",
            get(subscriptions::list_subscriptions).post(subscriptions::create_subscription),
        )
        .route(
            "/api/split-dns/refresh",
            post(split_dns_sync::refresh_split_dns),
        )
        .route(
            "/api/split-dns/status",
            get(split_dns_sync::get_split_dns_status),
        )
        .route(
            "/api/subscriptions/progress",
            get(subscriptions::get_subscription_progress),
        )
        .route(
            "/api/subscriptions/refresh",
            post(subscriptions::refresh_all_subscriptions),
        )
        .route(
            "/api/subscriptions/{id}",
            patch(subscriptions::update_subscription).delete(subscriptions::delete_subscription),
        )
        .route(
            "/api/subscriptions/{id}/refresh",
            post(subscriptions::refresh_subscription),
        )
        .route(
            "/api/clients",
            get(clients_api::list_clients_overview).post(clients_api::create_client),
        )
        .route(
            "/api/clients/{id}",
            put(clients_api::update_client).delete(clients_api::delete_client),
        )
        .route("/api/client-groups", post(clients_api::create_group))
        .route(
            "/api/client-groups/{id}",
            put(clients_api::update_group).delete(clients_api::delete_group),
        )
        .route("/api/tls/status", get(tls_api::get_tls_status))
        .route("/api/tls/reload", post(tls_api::reload_tls))
        .route("/api/acme/status", get(acme_api::get_acme_status))
        .route("/api/acme/issue", post(acme_api::issue_acme_certificate))
        .route(
            "/api/setup/mobileconfig",
            get(setup_api::download_mobileconfig),
        )
        .route("/api/setup/check-ports", post(setup_api::check_ports))
        .route(
            "/api/config",
            get(config_api::get_config).put(config_api::update_config),
        )
        .route(
            "/api/upstreams/health",
            get(get_upstream_health).post(probe_upstreams),
        )
        .route("/api/upstreams/probe", post(probe_upstream_capabilities))
        .route("/api/recursive/probe", post(probe_recursive_roots))
        .route("/api/recursive/stats", get(get_recursive_stats))
        .route(
            "/api/recursive/root-zone/refresh",
            post(refresh_recursive_root_zone),
        )
        .route(
            "/api/recursive/root-zone/progress",
            get(get_recursive_root_zone_progress),
        )
        .route("/api/auth/settings", put(auth::update_auth))
        .route("/api/update/status", get(update_api::get_update_status))
        .route("/api/update/check", post(update_api::check_update))
        .route("/api/update/apply", post(update_api::apply_update))
        .route("/api/system/restart", post(update_api::restart_service))
        .route(
            "/api/system/diagnostics",
            post(diagnostics_api::run_system_diagnostics),
        )
        .route(
            "/api/system/diagnostics/trace",
            post(diagnostics_api::trace_domain_resolution),
        )
        .route("/api/cf-cdn/status", get(controls::get_cf_cdn_status))
        .route("/api/cf-cdn/test", post(controls::trigger_cf_cdn_test))
        .route("/metrics", get(metrics::prometheus_metrics));

    #[cfg(all(feature = "prof-jemalloc", unix))]
    let protected_api = protected_api.route("/debug/pprof/heap", get(metrics::pprof_heap));

    let protected_api = protected_api
        .layer(middleware::from_fn_with_state(
            router_state.clone(),
            auth::csrf_protection,
        ))
        .layer(middleware::from_fn_with_state(
            router_state.clone(),
            auth::require_auth,
        ));

    let doh_cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::ACCEPT]);

    let doh_routes = Router::new()
        .route("/dns-query", get(doh::doh_get).post(doh::doh_post))
        .route(
            "/dns-query/{client_id}",
            get(doh::doh_get_client).post(doh::doh_post_client),
        )
        .layer(DefaultBodyLimit::max(doh::MAX_DOH_PACKET_BYTES))
        .layer(doh_cors);

    Router::new()
        .route("/api/health", get(health))
        .route(
            "/.well-known/acme-challenge/{token}",
            get(acme_api::serve_http01_challenge),
        )
        .merge(doh_routes)
        .route("/api/setup/status", get(setup_api::get_setup_status))
        .route("/api/setup/complete", post(setup_api::complete_setup))
        .route("/api/auth/status", get(auth::auth_status))
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/logout", post(auth::logout))
        .merge(protected_api)
        .fallback(serve_spa)
        .layer(middleware::from_fn_with_state(
            router_state.clone(),
            security_headers_middleware,
        ))
        .layer(middleware::from_fn(request_timeout_middleware))
        .with_state(router_state)
}

async fn security_headers_middleware(
    State(state): State<RouterState>,
    is_tls: Option<Extension<auth::IsTls>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let cfg = state.app.config.load();
    let is_https = auth::is_https_request(
        is_tls.is_some_and(|t| t.0.0),
        &cfg.trusted_proxies,
        connect_info.as_ref(),
        req.headers(),
    );
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if !path.starts_with("/dns-query") {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            ),
        );
    }
    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

async fn request_timeout_middleware(req: Request, next: Next) -> Response {
    if req.uri().path() == "/api/logs/ws" || req.uri().path() == "/api/ws" {
        return next.run(req).await;
    }
    let timeout = if req.uri().path() == "/api/update/apply" {
        UPDATE_APPLY_TIMEOUT
    } else {
        API_REQUEST_TIMEOUT
    };
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "request timed out").into_response(),
    }
}

async fn get_upstream_health(State(state): State<RouterState>) -> Json<Vec<UpstreamStatus>> {
    Json(state.app.pipeline.upstream().health_snapshot())
}

async fn probe_upstreams(State(state): State<RouterState>) -> Json<Vec<UpstreamStatus>> {
    let pool = state.app.pipeline.upstream();
    pool.probe_all().await;
    Json(pool.health_snapshot())
}

const MAX_PROBE_UPSTREAMS: usize = 16;

async fn probe_upstream_capabilities(
    State(state): State<RouterState>,
    Json(payload): Json<UpstreamProbePayload>,
) -> std::result::Result<Json<Vec<UpstreamCapabilities>>, (StatusCode, Json<serde_json::Value>)> {
    let upstreams: Vec<String> = payload
        .upstreams
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if upstreams.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "at least one upstream server is required" })),
        ));
    }
    if upstreams.len() > MAX_PROBE_UPSTREAMS {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("too many upstreams to probe at once (max {MAX_PROBE_UPSTREAMS})")
            })),
        ));
    }

    let cfg = state.app.config.load();
    let bootstrap_dns: Vec<String> = payload
        .bootstrap_dns
        .unwrap_or_else(|| cfg.bootstrap_dns.clone())
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let timeout_ms = payload
        .timeout_ms
        .unwrap_or(cfg.upstream_timeout_ms)
        .clamp(500, 10_000);

    let results = probe_upstream_caps(&upstreams, &bootstrap_dns, timeout_ms)
        .await
        .map_err(|err| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err.to_string() })),
            )
        })?;
    Ok(Json(results))
}

#[derive(Debug, Serialize, TS)]
#[ts(export)]
pub struct RecursiveStatsResponse {
    pub enabled: bool,
    pub recursor: Option<RecursorStats>,
    pub local_root: Option<LocalRootStats>,
    pub nsec_cache: NsecCacheStats,
}

async fn get_recursive_stats(State(state): State<RouterState>) -> Json<RecursiveStatsResponse> {
    let enabled = state.app.config.load().recursive.enabled;
    let (recursor, local_root, nsec_cache) = state.app.pipeline.recursive_status();
    Json(RecursiveStatsResponse {
        enabled,
        recursor,
        local_root,
        nsec_cache,
    })
}

async fn get_recursive_root_zone_progress(
    State(state): State<RouterState>,
) -> Json<RootZoneDownloadProgress> {
    Json(state.root_zone_progress.snapshot())
}

async fn refresh_recursive_root_zone(
    State(state): State<RouterState>,
) -> Result<Json<LocalRootStats>, (StatusCode, Json<subscriptions::ApiError>)> {
    let cfg = state.app.config.load();
    let cache_path = std::path::PathBuf::from(&cfg.bootstrap.data_dir).join("root.zone");
    let url = cfg
        .recursive
        .root_zone_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_ROOT_ZONE_URL);
    let Some(_refresh_lock) = state.root_zone_progress.try_lock_refresh() else {
        return Err((
            StatusCode::CONFLICT,
            Json(subscriptions::ApiError {
                error: "root zone refresh is already in progress".to_string(),
            }),
        ));
    };
    let _progress_guard = state.root_zone_progress.begin();
    let progress_mgr = Arc::clone(&state.root_zone_progress);
    let zone = fetch_and_store_root_zone_with_progress(
        url,
        &cache_path,
        &cfg.bootstrap_dns,
        move |progress| {
            progress_mgr.update(progress);
        },
    )
    .await
    .map_err(|err| {
        (
            StatusCode::BAD_GATEWAY,
            Json(subscriptions::ApiError {
                error: err.to_string(),
            }),
        )
    })?;
    let root_stats = zone.stats();
    state.app.pipeline.swap_local_root(Some(zone));
    Ok(Json(root_stats))
}

async fn probe_recursive_roots(State(state): State<RouterState>) -> Json<RootProbeReport> {
    let timeout_ms = state
        .app
        .config
        .load()
        .upstream_timeout_ms
        .clamp(500, 3_000);
    Json(probe_root_servers(timeout_ms).await)
}

async fn health(State(state): State<RouterState>) -> Json<HealthResponse> {
    let filter_stats = state.app.pipeline.filter().stats();
    Json(HealthResponse {
        status: "ok",
        cache_entries: state.app.pipeline.cache().entry_count(),
        filter_rules: filter_stats.total_rules,
    })
}

pub(crate) fn build_stats_response(state: &RouterState) -> StatsResponse {
    let cache_stats = state.app.pipeline.cache().stats();
    StatsResponse {
        stats: state.app.storage.stats_snapshot(),
        filter: state.app.pipeline.filter().stats(),
        cache_entries: cache_stats.entries,
        cache_stats,
    }
}

async fn get_stats(State(state): State<RouterState>) -> Json<StatsResponse> {
    Json(build_stats_response(&state))
}

async fn get_blocked_services() -> Json<Vec<BlockedServiceInfo>> {
    Json(list_blocked_services())
}

async fn get_logs(
    State(state): State<RouterState>,
    Query(params): Query<LogsQuery>,
) -> std::result::Result<Json<Vec<QueryEvent>>, StatusCode> {
    let limit = params.limit.unwrap_or(100).clamp(1, 1000);
    let storage = Arc::clone(&state.app.storage);
    let search = params.search;
    let outcome = params.outcome;
    let protocol = params.protocol;
    let qtype = params.qtype;
    let client = params.client;
    let logs = tokio::task::spawn_blocking(move || {
        storage.query_logs_filtered(
            limit,
            &LogsFilter {
                search: search.as_deref(),
                outcome: outcome.as_deref(),
                protocol: protocol.as_deref(),
                qtype: qtype.as_deref(),
                client: client.as_deref(),
            },
        )
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(logs))
}

async fn clear_logs(
    State(state): State<RouterState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let storage = Arc::clone(&state.app.storage);
    let removed = tokio::task::spawn_blocking(move || storage.clear_logs())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({ "removed": removed })))
}

async fn reset_stats(
    State(state): State<RouterState>,
) -> std::result::Result<Json<StatsResponse>, StatusCode> {
    let storage = Arc::clone(&state.app.storage);
    tokio::task::spawn_blocking(move || storage.reset_stats())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    state.events.notify_stats();
    Ok(Json(build_stats_response(&state)))
}

async fn get_rules(
    State(state): State<RouterState>,
) -> std::result::Result<Json<RulesPayload>, StatusCode> {
    let storage = Arc::clone(&state.app.storage);
    let enabled = tokio::task::spawn_blocking(move || storage.load_custom_rules_enabled())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(RulesPayload {
        rules_text: state.app.pipeline.filter().raw_rules_text(),
        enabled,
        stats: Some(state.app.pipeline.filter().stats()),
    }))
}

async fn update_rules(
    State(state): State<RouterState>,
    Json(payload): Json<RulesPayload>,
) -> std::result::Result<Json<RulesPayload>, StatusCode> {
    let _guard = state.app.storage.subscription_lock().lock().await;
    let storage = Arc::clone(&state.app.storage);
    let rules_text = payload.rules_text.clone();
    let enabled = payload.enabled;
    tokio::task::spawn_blocking(move || -> Result<(), crabdns_storage::StorageError> {
        storage.save_custom_rules(&rules_text)?;
        storage.save_custom_rules_enabled(enabled)?;
        Ok(())
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    subscriptions::rebuild_filter_engine_async(&state.app.storage, &state.app.pipeline)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    state.events.notify_stats();
    let filter_stats = state.app.pipeline.filter().stats();
    Ok(Json(RulesPayload {
        rules_text: payload.rules_text,
        enabled: payload.enabled,
        stats: Some(filter_stats),
    }))
}

async fn serve_spa(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let target = if path.is_empty() { "index.html" } else { path };

    if let Some(content) = WebAssets::get(target) {
        let mime = mime_guess::from_path(target).first_or_octet_stream();
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, mime.as_ref())],
            content.data,
        )
            .into_response();
    }

    if let Some(index) = WebAssets::get("index.html") {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            index.data,
        )
            .into_response();
    }

    (StatusCode::NOT_FOUND, "Web UI assets not built").into_response()
}

pub(crate) fn warn_err<T, E: std::fmt::Display>(res: std::result::Result<T, E>, context: &str) {
    if let Err(err) = res {
        tracing::warn!(error = %err, "{context}");
    }
}
