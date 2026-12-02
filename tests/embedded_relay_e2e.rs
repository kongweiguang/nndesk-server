//! 真实内置 `iroh-relay 1.5` 端到端集成测试：两个真实 `iroh 1.5` Endpoint 强制纯中继互联并互发 QUIC 数据。
//!
//! @author kongweiguang

use std::{fs, net::SocketAddr, str::FromStr, time::Duration};

use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, endpoint::presets};
use nndesk_server::{
    RunningServer,
    config::{CliArgs, RegistrationMode, ServerConfig},
    security::PasswordHashParams,
};
use reqwest::Client;
use serde_json::Value;
use tempfile::TempDir;

const TEST_ALPN: &[u8] = b"nndesk/1";

/// 真实启动 `nndesk-server` 内置 `iroh-relay`，通过 `/api/v1/health` 自发现中继地址，
/// 并让两个禁用 IP 直连的真实 `iroh 1.5` Endpoint 100% 经由该自建中继完成 QUIC 加密握手与双向收发。
#[tokio::test]
async fn embedded_iroh_relay_forwards_real_iroh_1_5_quic_traffic()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let config = ServerConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        relay_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        public_relay_url: None,
        disable_embedded_relay: false,
        registration_mode: RegistrationMode::Open,
        invite_code: None,
        heartbeat_ttl: Duration::from_secs(90),
        session_ttl: Duration::from_secs(3600),
    };
    let fast_params = PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    let server = RunningServer::start_with_password_params(config, fast_params).await?;
    assert!(server.embedded_relay_enabled());
    assert!(server.relay_addr().is_some());

    // 1) 模拟桌面端仅配置服务器地址，从 `/api/v1/health` 动态自发现内置中继 URL。
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = Client::builder().no_proxy().build()?;
    let health: Value = client
        .get(format!("{}/api/v1/health", server.http_base_url()))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["embedded_relay_enabled"], true);
    let discovered_relay_str = health["relay_url"]
        .as_str()
        .ok_or("健康检查响应缺少自发现 relay_url")?;
    let relay_url = RelayUrl::from_str(discovered_relay_str)?;
    let relay_map = RelayMap::from_iter([relay_url.clone()]);

    // 2) 创建两个真实 iroh 1.5 Endpoint：使用 `presets::Minimal` + 自定义本地中继 + 清空 IP 传输，
    // 确保绝不触碰公网 N0，且 100% 必须经由 `nndesk-server` 内置中继才能建链成功！
    let host_ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(relay_map.clone()))
        .clear_ip_transports()
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind()
        .await?;
    let viewer_ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(relay_map))
        .clear_ip_transports()
        .bind()
        .await?;

    tokio::time::timeout(Duration::from_secs(10), host_ep.online()).await?;
    tokio::time::timeout(Duration::from_secs(10), viewer_ep.online()).await?;

    let host_target = EndpointAddr::new(host_ep.id()).with_relay_url(relay_url);

    // 3) 真实 QUIC TLS 1.3 握手并完成双向流消息往返。
    let host_task = tokio::spawn(async move {
        let incoming = host_ep.accept().await.ok_or("host accept 返回 None")?;
        let conn = incoming.await?;
        let paths = conn.paths();
        let using_relay = paths.iter().any(|path| path.is_relay());
        assert!(using_relay, "强制纯中继模式下应存在 Relay 路径");

        let (mut send, mut recv) = conn.accept_bi().await?;
        let msg = recv.read_to_end(4096).await?;
        assert_eq!(msg, b"hello-via-nndesk-embedded-relay");
        send.write_all(b"ack-from-host-via-relay").await?;
        send.finish()?;
        let _ = tokio::time::timeout(Duration::from_secs(3), send.stopped()).await;
        conn.close(0u32.into(), b"done");
        host_ep.close().await;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let viewer_conn = tokio::time::timeout(
        Duration::from_secs(10),
        viewer_ep.connect(host_target, TEST_ALPN),
    )
    .await??;
    assert!(
        viewer_conn.paths().iter().any(|path| path.is_relay()),
        "客户端连接应经由自建中继路径传输"
    );

    let (mut send, mut recv) = viewer_conn.open_bi().await?;
    send.write_all(b"hello-via-nndesk-embedded-relay").await?;
    send.finish()?;
    let reply = recv.read_to_end(4096).await?;
    assert_eq!(reply, b"ack-from-host-via-relay");
    viewer_conn.close(0u32.into(), b"done");
    viewer_ep.close().await;

    host_task.await?.map_err(|err| err.to_string())?;
    server.shutdown().await?;
    Ok(())
}

/// 验证 TOML 配置文件加载、CLI 覆盖优先级、配置校验拒绝非法参数以及 `--disable-embedded-relay` 纯目录模式。
#[tokio::test]
async fn config_toml_precedence_and_disabled_embedded_relay_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let cfg_path = dir.path().join("server.toml");
    fs::write(
        &cfg_path,
        r#"
bind = "127.0.0.1:0"
relay_bind = "127.0.0.1:0"
public_relay_url = "https://external-relay.example.com/"
disable_embedded_relay = true
registration_mode = "invite"
invite_code = "FROM-TOML"
heartbeat_ttl_secs = 45
"#,
    )?;

    // CLI 显式传入 data_dir 与 invite_code 应覆盖 TOML 同名字段。
    let merged = ServerConfig::from_cli(CliArgs {
        config: Some(cfg_path),
        bind: None,
        data_dir: Some(dir.path().to_path_buf()),
        relay_bind: None,
        public_relay_url: None,
        disable_embedded_relay: false,
        registration_mode: None,
        invite_code: Some("FROM-CLI".to_owned()),
        heartbeat_ttl_secs: None,
        session_ttl_secs: None,
    })?;
    assert!(merged.disable_embedded_relay);
    assert_eq!(merged.registration_mode, RegistrationMode::Invite);
    assert_eq!(merged.invite_code.as_deref(), Some("FROM-CLI"));
    assert_eq!(merged.heartbeat_ttl, Duration::from_secs(45));

    // 启动禁用内置中继模式，核验不绑定本地中继端口且 `/health` 正确通告去除尾部斜杠的外部中继地址。
    let fast_params = PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    let server = RunningServer::start_with_password_params(merged, fast_params).await?;
    assert!(!server.embedded_relay_enabled());
    assert!(server.relay_addr().is_none());

    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = Client::builder().no_proxy().build()?;
    let health: Value = client
        .get(format!("{}/api/v1/health", server.http_base_url()))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["embedded_relay_enabled"], false);
    assert_eq!(health["relay_url"], "https://external-relay.example.com");
    assert_eq!(health["registration_mode"], "invite");
    server.shutdown().await?;

    // 非法配置（invite 缺少邀请码、heartbeat_ttl 为 0）必须在启动前直接拒绝。
    let missing_invite = ServerConfig {
        registration_mode: RegistrationMode::Invite,
        invite_code: None,
        ..ServerConfig::default()
    };
    assert!(missing_invite.validate().is_err());

    let zero_ttl = ServerConfig {
        heartbeat_ttl: Duration::from_secs(0),
        ..ServerConfig::default()
    };
    assert!(zero_ttl.validate().is_err());

    Ok(())
}
