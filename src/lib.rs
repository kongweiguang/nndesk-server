//! NNDesk 自托管单二进制服务端库入口：组合 SQLite 存储、内置 Iroh Relay 与 Axum HTTP API。
//!
//! @author kongweiguang

pub mod config;
pub mod domain;
pub mod error;
pub mod http;
pub mod relay;
mod relay_tls;
pub mod security;
pub mod storage;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};
use tracing::{info, warn};

use crate::{
    config::ServerConfig,
    domain::LoginRateLimiter,
    error::ServerError,
    http::{AppState, build_router},
    relay::EmbeddedRelay,
    security::PasswordHashParams,
    storage::SqliteStore,
};

const HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// 运行中的 `nndesk-server` 完整服务实例句柄，提供实际监听地址查询与有界优雅关闭。
pub struct RunningServer {
    http_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
    relay_quic_addr: Option<SocketAddr>,
    advertised_relay_url: Option<String>,
    embedded_relay_enabled: bool,
    relay: EmbeddedRelay,
    http_shutdown_tx: Option<oneshot::Sender<()>>,
    http_task: JoinHandle<Result<(), ServerError>>,
}

impl RunningServer {
    /// 按生产默认 Argon2id 参数启动完整服务端（SQLite 迁移 + 内置/外置 Relay + HTTP API）。
    pub async fn start(config: ServerConfig) -> Result<Self, ServerError> {
        Self::start_with_password_params(config, PasswordHashParams::default()).await
    }

    /// 使用指定 Argon2id 代价参数启动完整服务端（便于集成测试与自定义安全基线复用）。
    pub async fn start_with_password_params(
        config: ServerConfig,
        password_params: PasswordHashParams,
    ) -> Result<Self, ServerError> {
        config.validate()?;
        let checked_params = password_params.validated()?;
        let store = SqliteStore::open(&config.database_path())?;
        let relay = EmbeddedRelay::start(&config).await?;
        let relay_addr = relay.bound_addr();
        let relay_quic_addr = relay.quic_bound_addr();
        let advertised_relay_url = relay.advertised_url().map(str::to_owned);
        let embedded_relay_enabled = relay.is_embedded_enabled();
        let relay_quic_port = relay_quic_addr.map(|addr| addr.port());
        let relay_quic_cert_pem = relay.quic_cert_pem().map(str::to_owned);

        let state = AppState {
            config: Arc::new(config.clone()),
            store,
            rate_limiter: Arc::new(LoginRateLimiter::new()),
            password_params: checked_params,
            advertised_relay_url: advertised_relay_url.clone(),
            embedded_relay_enabled,
            relay_quic_port,
            relay_quic_cert_pem,
        };
        let router = build_router(state);

        let listener = match TcpListener::bind(config.bind).await {
            Ok(listener) => listener,
            Err(err) => {
                // HTTP 端口绑定失败时立即关闭已启动的内置中继，避免残留监听套接字。
                relay.shutdown().await;
                return Err(ServerError::Internal(format!(
                    "绑定 HTTP 监听地址 `{}` 失败：{err}",
                    config.bind
                )));
            }
        };
        let http_addr = match listener.local_addr() {
            Ok(addr) => addr,
            Err(err) => {
                relay.shutdown().await;
                return Err(ServerError::Internal(format!(
                    "读取 HTTP 本地监听地址失败：{err}"
                )));
            }
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let http_task = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .map_err(|err| ServerError::Internal(format!("HTTP 服务运行异常：{err}")))
        });

        info!(
            http_bind = %http_addr,
            relay_bind = ?relay_addr,
            relay_quic_bind = ?relay_quic_addr,
            relay_url = ?advertised_relay_url,
            registration_mode = config.registration_mode.as_str(),
            "nndesk-server 已就绪"
        );

        Ok(Self {
            http_addr,
            relay_addr,
            relay_quic_addr,
            advertised_relay_url,
            embedded_relay_enabled,
            relay,
            http_shutdown_tx: Some(shutdown_tx),
            http_task,
        })
    }

    /// 返回 HTTP JSON API 实际监听的套接字地址。
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// 返回 HTTP API 根地址（`http://<http_addr>`），便于测试客户端直连。
    pub fn http_base_url(&self) -> String {
        format!("http://{}", self.http_addr)
    }

    /// 返回内置 Iroh Relay 实际监听地址（禁用内置中继时返回 `None`）。
    pub fn relay_addr(&self) -> Option<SocketAddr> {
        self.relay_addr
    }

    /// 返回内置 Iroh Relay QUIC 地址发现（QAD）实际监听的 UDP 套接字地址（禁用时返回 `None`）。
    pub fn relay_quic_addr(&self) -> Option<SocketAddr> {
        self.relay_quic_addr
    }

    /// 返回健康检查对外通告的中继地址。
    pub fn advertised_relay_url(&self) -> Option<&str> {
        self.advertised_relay_url.as_deref()
    }

    /// 返回内置 Iroh Relay 是否处于启用状态。
    pub fn embedded_relay_enabled(&self) -> bool {
        self.embedded_relay_enabled
    }

    /// 在有界超时内依次优雅停止 HTTP 服务与内置 Iroh Relay，释放全部监听端口与任务。
    pub async fn shutdown(mut self) -> Result<(), ServerError> {
        if let Some(tx) = self.http_shutdown_tx.take() {
            let _ = tx.send(());
        }
        let abort_handle = self.http_task.abort_handle();
        let http_result = match tokio::time::timeout(HTTP_SHUTDOWN_TIMEOUT, self.http_task).await {
            Ok(Ok(res)) => res,
            Ok(Err(join_err)) => Err(ServerError::Internal(format!(
                "HTTP 服务任务异常终止：{join_err}"
            ))),
            Err(_) => {
                abort_handle.abort();
                warn!("HTTP 服务优雅停机超过 5 秒，已强制中止");
                Ok(())
            }
        };
        self.relay.shutdown().await;
        http_result
    }
}
