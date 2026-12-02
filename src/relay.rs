//! 内置真实 `iroh-relay 1.5` 中继与 QUIC 地址发现（QAD）服务封装。
//!
//! - HTTP/WebSocket `/relay` 与客户端 `iroh 1.5.0` 协议完全兼容，端到端加密透传；
//! - 默认同时启用 UDP QUIC 地址发现（QAD，默认 `0.0.0.0:7842`），帮助跨 NAT 客户端观测公网映射地址并完成 P2P 打洞；
//! - 支持 `--disable-embedded-relay` 关闭内置中继并仅对外通告 `--public-relay-url`，或 `--disable-relay-quic` 单独关闭 QAD。
//!
//! @author kongweiguang

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use iroh_relay::server::{
    QuicConfig as IrohQuicConfig, RelayConfig as IrohRelayConfig, Server as IrohRelayServer,
    ServerConfig as IrohRelayServerConfig,
};
use tracing::{info, warn};

use crate::{
    config::{ServerConfig, validate_relay_url_str},
    error::ServerError,
    relay_tls::load_or_generate_qad_tls,
};

const RELAY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// 运行期内置中继句柄，支持观测 HTTP/QUIC QAD 实际监听套接字、证书固定 PEM 与有界优雅关闭。
pub struct EmbeddedRelay {
    server: Option<IrohRelayServer>,
    bound_addr: Option<SocketAddr>,
    quic_bound_addr: Option<SocketAddr>,
    quic_cert_pem: Option<String>,
    advertised_url: Option<String>,
}

impl EmbeddedRelay {
    /// 根据服务端配置启动内置 `iroh-relay`（及可选 QUIC QAD）服务，或在禁用模式下仅保留外部通告地址。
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
                quic_bound_addr: None,
                quic_cert_pem: None,
                advertised_url: normalized_public_url,
            });
        }

        let relay_cfg = IrohRelayConfig::new(config.relay_bind);
        let mut server_cfg = IrohRelayServerConfig::default();
        server_cfg.relay = Some(relay_cfg);

        let mut quic_cert_pem = None;
        if !config.disable_relay_quic {
            let tls_material = load_or_generate_qad_tls(config, normalized_public_url.as_deref())?;
            let mut quic_cfg = IrohQuicConfig::new(config.relay_quic_bind);
            quic_cfg.server_config = Some(tls_material.server_config);
            server_cfg.quic = Some(quic_cfg);
            quic_cert_pem = Some(tls_material.cert_pem);
        }

        let server = IrohRelayServer::spawn(server_cfg)
            .await
            .map_err(|err| ServerError::Relay(format!("启动内置 Iroh Relay 失败：{err}")))?;

        let bound_addr = server
            .http_addr()
            .ok_or_else(|| ServerError::Relay("内置 Iroh Relay 未返回有效监听地址".to_owned()))?;
        let quic_bound_addr = server.quic_addr();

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
            relay_quic_bind = ?quic_bound_addr,
            advertised_url = ?advertised_url,
            "内置 Iroh Relay 中继服务已启动"
        );

        Ok(Self {
            server: Some(server),
            bound_addr: Some(bound_addr),
            quic_bound_addr,
            quic_cert_pem,
            advertised_url,
        })
    }

    /// 返回内置中继是否处于启用运行状态。
    pub fn is_embedded_enabled(&self) -> bool {
        self.server.is_some()
    }

    /// 返回内置中继 HTTP/WebSocket 实际绑定的本地 TCP 套接字地址（禁用时返回 `None`）。
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound_addr
    }

    /// 返回内置 QUIC 地址发现（QAD）实际绑定的 UDP 套接字地址（禁用时返回 `None`）。
    pub fn quic_bound_addr(&self) -> Option<SocketAddr> {
        self.quic_bound_addr
    }

    /// 返回 QUIC QAD 服务使用的公钥证书 PEM，供 `/api/v1/health` 下发给客户端做精确证书固定校验。
    pub fn quic_cert_pem(&self) -> Option<&str> {
        self.quic_cert_pem.as_deref()
    }

    /// 返回面向 `/api/v1/health` 与客户端自发现的对外中继 URL。
    pub fn advertised_url(&self) -> Option<&str> {
        self.advertised_url.as_deref()
    }

    /// 在有界超时预算内优雅关闭内置 `iroh-relay` 与 QUIC QAD，释放监听端口与后台任务。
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
