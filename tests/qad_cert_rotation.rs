//! 自签名 QUIC 地址发现（QAD）证书有效期巡检、原子热轮换与过期重启自动重签集成测试。
//!
//! @author kongweiguang

use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use chrono::{TimeDelta, Utc};
use futures_util::StreamExt;
use iroh_relay::{
    quic::{QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON, QuicClient},
    tls::CaTlsConfig,
};
use nndesk_server::{
    RunningServer,
    config::ServerConfig,
    relay_tls::{AUTO_META_FILE, AutoCertMetadata},
    security::PasswordHashParams,
};
use reqwest::Client;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde_json::Value;
use tempfile::TempDir;

/// 辅助函数：构造快速测试 Argon2id 参数。
fn fast_params() -> PasswordHashParams {
    PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    }
}

/// 辅助函数：初始化 rustls 加密后端并构造禁用代理的测试 HTTP 客户端。
fn test_http_client() -> Result<Client, reqwest::Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder().no_proxy().build()
}

/// 验证自签 QAD 证书落盘 `not_after_unix` 元数据、运行期临期（`< 7 天`）原子热轮换同步更新
/// `/api/v1/health` 与真实 QUIC 握手证书，且重启加载已过期元数据时会立即自动重签。
#[tokio::test]
async fn qad_cert_hot_rotates_live_and_reissues_when_expired_on_disk()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let config = ServerConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        relay_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        public_relay_url: Some("http://127.0.0.1:3340".to_owned()),
        disable_embedded_relay: false,
        relay_quic_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        disable_relay_quic: false,
        ..ServerConfig::default()
    };

    let server = RunningServer::start_with_password_params(config.clone(), fast_params()).await?;
    let quic_addr = server.relay_quic_addr().ok_or("缺少 QAD UDP 监听地址")?;
    let client = test_http_client()?;

    // 1) 启动后元数据落盘且初始证书距离到期约 90 天，当前时刻不应触发轮换。
    let meta_path = dir.path().join(AUTO_META_FILE);
    assert!(meta_path.exists(), "自签 QAD 证书必须落盘元数据文件");
    let meta_v1: AutoCertMetadata = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;
    assert_eq!(
        server.relay_quic_cert_not_after_unix(),
        Some(meta_v1.not_after_unix)
    );
    assert!(meta_v1.not_after_unix > Utc::now().timestamp() + 80 * 24 * 3600);
    assert!(!server.check_and_rotate_qad_cert_at(Utc::now())?);

    let health_v1: Value = client
        .get(format!("{}/api/v1/health", server.http_base_url()))
        .send()
        .await?
        .json()
        .await?;
    let cert_pem_v1 = health_v1["relay_quic_cert_pem"]
        .as_str()
        .ok_or("缺少初始 relay_quic_cert_pem")?
        .to_owned();

    // 2) 模拟推进至距离到期仅剩 5 天（< 7 天阈值），触发运行期原子热轮换。
    let near_expiry = Utc::now() + TimeDelta::days(85);
    assert!(
        server.check_and_rotate_qad_cert_at(near_expiry)?,
        "剩余有效期不足 7 天时必须触发自动重签与原子热轮换"
    );
    let health_v2: Value = client
        .get(format!("{}/api/v1/health", server.http_base_url()))
        .send()
        .await?
        .json()
        .await?;
    let cert_pem_v2 = health_v2["relay_quic_cert_pem"]
        .as_str()
        .ok_or("轮换后缺少 relay_quic_cert_pem")?
        .to_owned();
    assert_ne!(
        cert_pem_v1, cert_pem_v2,
        "热轮换后健康检查必须同步返回新证书 PEM"
    );

    // 3) 真实 QUIC 客户端仅信任新证书 PEM（不重启服务！）向原 UDP 端口发起 QAD 握手必须成功。
    let extra_roots: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem_v2.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = CaTlsConfig::embedded()
        .with_extra_roots(extra_roots)
        .client_config(provider)?;
    let client_ep = noq::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let expected_local = client_ep.local_addr()?;
    let quic_client = QuicClient::new(client_ep.clone(), tls_cfg);

    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        quic_client.create_conn(quic_addr, "127.0.0.1"),
    )
    .await??;
    let mut stream = conn.observed_external_addr();
    let observed = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await?
        .ok_or("热轮换后 QAD 未返回观测地址")?;
    assert_eq!(
        SocketAddr::new(observed.ip().to_canonical(), observed.port()),
        expected_local
    );
    conn.close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
    client_ep.wait_idle().await;
    server.shutdown().await?;

    // 4) 将磁盘元数据篡改为已过期，重启后必须立即自动重签新证书并刷新元数据。
    let mut expired_meta = meta_v1;
    expired_meta.not_after_unix = Utc::now().timestamp() - 3600;
    fs::write(&meta_path, serde_json::to_vec_pretty(&expired_meta)?)?;

    let restarted = RunningServer::start_with_password_params(config, fast_params()).await?;
    let health_v3: Value = client
        .get(format!("{}/api/v1/health", restarted.http_base_url()))
        .send()
        .await?
        .json()
        .await?;
    let cert_pem_v3 = health_v3["relay_quic_cert_pem"]
        .as_str()
        .ok_or("重启后缺少 relay_quic_cert_pem")?;
    assert_ne!(
        cert_pem_v3, cert_pem_v2,
        "检测到磁盘证书过期时启动必须自动重签"
    );
    let meta_v3: AutoCertMetadata = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;
    assert!(meta_v3.not_after_unix > Utc::now().timestamp() + 80 * 24 * 3600);
    restarted.shutdown().await?;
    Ok(())
}
