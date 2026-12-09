//! HTTP/JSON API 路由组装、共享应用状态、受控 CORS、同源 `/relay` 与 `/web/` 静态托管入口（`axum 0.8`）。
//!
//! @author kongweiguang

pub mod auth;
pub mod client_ip;
pub mod cors;
pub mod devices;
pub mod relay_proxy;
pub mod web_static;

pub use client_ip::ClientIp;

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequestParts, State},
    http::{header::AUTHORIZATION, request::Parts},
    middleware,
    routing::{any, get, patch, post},
};
use chrono::Utc;
use serde::Serialize;

use crate::{
    config::{RegistrationMode, ServerConfig},
    domain::{LoginRateLimiter, SessionRecord, UserRecord},
    error::ServerError,
    security::{PasswordHashParams, hash_bearer_token},
    storage::SqliteStore,
};

/// 单个 JSON 请求体最大允许字节数（64 KiB），防止超大请求体耗尽内存。
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

/// 跨 HTTP 处理函数共享的服务上下文。
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub store: SqliteStore,
    pub rate_limiter: Arc<LoginRateLimiter>,
    pub password_params: PasswordHashParams,
    pub dummy_password_hash: Arc<String>,
    pub advertised_relay_url: Option<String>,
    pub embedded_relay_enabled: bool,
    pub embedded_relay_proxy_addr: Option<SocketAddr>,
    pub relay_quic_port: Option<u16>,
    pub relay_quic_cert_pem: Arc<RwLock<Option<String>>>,
    pub web_dir: Option<Arc<PathBuf>>,
}

/// 经 `Authorization: Bearer <token>` 认证通过后的当前请求上下文。
#[derive(Clone, Debug)]
pub struct AuthenticatedSession {
    pub user: UserRecord,
    pub session: SessionRecord,
}

impl FromRequestParts<AppState> for AuthenticatedSession {
    type Rejection = ServerError;

    /// 从请求头提取 Bearer Token，计算 BLAKE3 摘要并核验会话有效性与账号状态。
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header_value = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|val| val.to_str().ok())
            .ok_or_else(|| {
                ServerError::Unauthorized("缺少 Authorization Bearer 令牌".to_owned())
            })?;

        let token = header_value
            .strip_prefix("Bearer ")
            .or_else(|| header_value.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                ServerError::Unauthorized("Authorization 头格式必须为 Bearer <token>".to_owned())
            })?;

        let token_hash = hash_bearer_token(token);
        let Some((session, user)) = state
            .store
            .authenticate_session(token_hash, Utc::now())
            .await?
        else {
            return Err(ServerError::Unauthorized(
                "登录令牌无效、已过期或已注销".to_owned(),
            ));
        };

        Ok(Self { user, session })
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    relay_url: Option<String>,
    embedded_relay_enabled: bool,
    relay_quic_port: Option<u16>,
    relay_quic_cert_pem: Option<String>,
    registration_mode: &'static str,
}

/// `GET /api/v1/health`：返回服务健康状态、版本、自发现中继地址、QAD UDP 端口/最新固定证书及注册策略。
async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    let mode: RegistrationMode = state.config.registration_mode;
    let relay_quic_cert_pem = state
        .relay_quic_cert_pem
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        relay_url: state.advertised_relay_url.clone(),
        embedded_relay_enabled: state.embedded_relay_enabled,
        relay_quic_port: state.relay_quic_port,
        relay_quic_cert_pem,
        registration_mode: mode.as_str(),
    })
}

/// 组装全部 `/api/v1/*`、`/web/*`、同源 `/relay` 路由，并附加受控 CORS 与安全请求体上限。
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/auth/register", post(auth::register))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/devices/register", post(devices::register_device))
        .route("/api/v1/devices/heartbeat", post(devices::heartbeat_device))
        .route("/api/v1/devices", get(devices::list_devices))
        .route(
            "/api/v1/devices/{endpoint_id}",
            patch(devices::patch_device).delete(devices::delete_device),
        )
        .route("/web", get(web_static::redirect_web_root))
        .route(
            "/web/",
            get(web_static::serve_web_index).head(web_static::serve_web_index),
        )
        .route(
            "/web/{*path}",
            get(web_static::serve_web_asset).head(web_static::serve_web_asset),
        )
        .route("/relay", any(relay_proxy::proxy_relay_request))
        .route("/relay/{*rest}", any(relay_proxy::proxy_relay_request))
        .route("/ping", get(relay_proxy::proxy_relay_request))
        .route("/generate_204", get(relay_proxy::proxy_relay_request))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            cors::cors_middleware,
        ))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(state)
}
