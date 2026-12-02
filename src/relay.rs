//! 内置真实 `iroh-relay 1.5` 中继服务封装：与客户端 `iroh 1.5.0` 协议完全兼容，端到端加密透传。
//!
//! 生产部署可直接配合 Nginx/Caddy 反向代理终止 HTTPS（并升级 WebSocket `/relay`），
//! 或通过 `--disable-embedded-relay` 关闭内置中继并仅对外通告 `--public-relay-url`。
//!
//! @author kongweiguang

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use iroh_relay::server::{
    RelayConfig as IrohRelayConfig, Server as IrohRelayServer,
    ServerConfig as IrohRelayServerConfig,
};
use tracing::{info, warn};

use crate::{
    config::{ServerConfig, validate_relay_url_str},
    error::ServerError,
};

const RELAY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// 运行期内置中继句柄，支持观测实际监听套接字、对外通告 URL 与有界优雅关闭。
pub struct EmbeddedRelay {
    server: Option<IrohRelayServer>,
    bound_addr: Option<SocketAddr>,
    advertised_url: Option<String>,
}

impl EmbeddedRelay {
    /// 根据服务端配置启动内置 `iroh-relay` 服务，或在禁用模式下仅保留外部通告地址。
    pub async fn start(config: &ServerConfig) -> Result<Self, ServerError> {
        let normalized_public_url = config
            .public_relay_url
            .as_deref()
            .map(validate_relay_url_str)
            .transpose()?;

        if config.disable_embedded_relay {
            info!(
                public_relay_url = ?normalized_public_url,
                "已禁用内置 Iroh Relay，仅对外通告配置的外部中继地址"
            );
            return Ok(Self {
                server: None,
                bound_addr: None,
                advertised_url: normalized_public_url,
            });
        }

        let relay_cfg = IrohRelayConfig::new(config.relay_bind);
        let mut server_cfg = IrohRelayServerConfig::default();
        server_cfg.relay = Some(relay_cfg);

        let server = IrohRelayServer::spawn(server_cfg)
            .await
            .map_err(|err| ServerError::Relay(format!("启动内置 Iroh Relay 失败：{err}")))?;

        let bound_addr = server
            .http_addr()
            .ok_or_else(|| ServerError::Relay("内置 Iroh Relay 未返回有效监听地址".to_owned()))?;

        let advertised_url = match normalized_public_url {
            Some(url) => Some(url),
            None => {
                let derived = derive_local_relay_url(bound_addr);
                if bound_addr.ip().is_unspecified() {
                    warn!(
                        relay_bind = %bound_addr,
                        derived_url = %derived,
                        "未指定 --public-relay-url，健康检查将临时通告本机推导地址；跨网部署请显式配置公网 HTTPS 地址"
                    );
                }
                Some(derived)
            }
        };

        info!(
            relay_bind = %bound_addr,
            advertised_url = ?advertised_url,
            "内置 Iroh Relay 中继服务已启动"
        );

        Ok(Self {
            server: Some(server),
            bound_addr: Some(bound_addr),
            advertised_url,
        })
    }

    /// 返回内置中继是否处于启用运行状态。
    pub fn is_embedded_enabled(&self) -> bool {
        self.server.is_some()
    }

    /// 返回内置中继实际绑定的本地 TCP 套接字地址（禁用时返回 `None`）。
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound_addr
    }

    /// 返回面向 `/api/v1/health` 与客户端自发现的对外中继 URL。
    pub fn advertised_url(&self) -> Option<&str> {
        self.advertised_url.as_deref()
    }

    /// 在有界超时预算内优雅关闭内置 `iroh-relay`，释放监听端口与后台任务。
    pub async fn shutdown(self) {
        let Some(server) = self.server else {
            return;
        };
        match tokio::time::timeout(RELAY_SHUTDOWN_TIMEOUT, server.shutdown()).await {
            Ok(Ok(())) => info!("内置 Iroh Relay 已优雅关闭"),
            Ok(Err(err)) => warn!(error = %err, "内置 Iroh Relay 关闭返回异常"),
            Err(_) => warn!("内置 Iroh Relay 关闭超过 5 秒上限，已放弃等待"),
        }
    }
}

/// 当未配置 `--public-relay-url` 时，基于监听地址推导可直连的 `http://` 中继地址。
fn derive_local_relay_url(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            format!("http://{}:{}", Ipv4Addr::LOCALHOST, addr.port())
        }
        IpAddr::V4(ip) => format!("http://{ip}:{}", addr.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => {
            format!("http://[{}]:{}", Ipv6Addr::LOCALHOST, addr.port())
        }
        IpAddr::V6(ip) => format!("http://[{ip}]:{}", addr.port()),
    }
}
