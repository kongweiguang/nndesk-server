//! HTTP/JSON API 路由组装、共享应用状态与 Bearer Token 认证提取器（`axum 0.8`）。
//!
//! @author kongweiguang

pub mod auth;
pub mod devices;

use std::{convert::Infallible, net::SocketAddr, sync::Arc};

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State},
    http::{header::AUTHORIZATION, request::Parts},
    routing::{get, patch, post},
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

/// 跨 HTTP 处理函数共享的不可变服务上下文。
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub store: SqliteStore,
    pub rate_limiter: Arc<LoginRateLimiter>,
    pub password_params: PasswordHashParams,
    pub advertised_relay_url: Option<String>,
    pub embedded_relay_enabled: bool,
    pub relay_quic_port: Option<u16>,
    pub relay_quic_cert_pem: Option<String>,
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

/// 从连接扩展中提取不可伪造的客户端 IP（未注入 `ConnectInfo` 时回退为 `"unknown"`）。
#[derive(Clone, Debug)]
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Infallible;

    /// 读取 Axum `ConnectInfo<SocketAddr>` 扩展并转换为客户端 IP 文本，供登录限流使用。
    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip().to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        Ok(Self(ip))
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

/// `GET /api/v1/health`：返回服务健康状态、版本、自发现中继地址、QAD UDP 端口/固定证书及注册策略。
async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    let mode: RegistrationMode = state.config.registration_mode;
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        relay_url: state.advertised_relay_url.clone(),
        embedded_relay_enabled: state.embedded_relay_enabled,
        relay_quic_port: state.relay_quic_port,
        relay_quic_cert_pem: state.relay_quic_cert_pem.clone(),
        registration_mode: mode.as_str(),
    })
}

/// 组装全部 `/api/v1/*` HTTP/JSON 路由并附加安全请求体上限。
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
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(state)
}
