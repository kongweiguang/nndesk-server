//! 零安装 Web 主控端（`/web`）静态托管、主端口同源 `/relay` 代理与受控 CORS 集成测试。
//!
//! @author kongweiguang

use std::{fs, net::SocketAddr, str::FromStr, time::Duration};

use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, endpoint::presets};
use nndesk_server::{
    RunningServer,
    config::{CliArgs, ServerConfig},
    security::PasswordHashParams,
};
use reqwest::{Client, Method, StatusCode, redirect::Policy};
use tempfile::TempDir;

const TEST_ALPN: &[u8] = b"nndesk/1";

/// 辅助函数：构造快速测试 Argon2id 参数。
fn fast_params() -> PasswordHashParams {
    PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    }
}

/// 辅助函数：初始化 rustls 加密后端并构造不自动跟随重定向的测试 HTTP 客户端。
fn no_redirect_client() -> Result<Client, reqwest::Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .build()
}

/// 验证 `/web` 静态文件托管的精准 MIME（`.wasm` / `.js` / `.webmanifest`）、缓存策略、`HEAD` 与目录穿越防护。
#[tokio::test]
async fn web_static_serves_wasm_js_manifest_mime_and_blocks_traversal()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let web_root = dir.path().join("web_dist");
    fs::create_dir_all(web_root.join("pkg"))?;
    fs::write(dir.path().join("secret.txt"), "top-secret-must-never-leak")?;
    fs::write(
        web_root.join("index.html"),
        "<!doctype html><html>NNDesk Web</html>",
    )?;
    fs::write(web_root.join("app.js"), "export const ok = true;")?;
    fs::write(
        web_root.join("sw.js"),
        "self.addEventListener('fetch', () => {});",
    )?;
    fs::write(
        web_root.join("manifest.webmanifest"),
        r#"{"name":"NNDesk Web"}"#,
    )?;
    let wasm_magic = b"\0asm\x01\0\0\0";
    fs::write(web_root.join("pkg/nndesk_web_bg.wasm"), wasm_magic)?;

    let server = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().join("data"),
            disable_embedded_relay: true,
            disable_relay_quic: true,
            web_dir: Some(web_root),
            ..ServerConfig::default()
        },
        fast_params(),
    )
    .await?;
    let base = server.http_base_url();
    let client = no_redirect_client()?;

    // 1) `/web` 永久重定向至 `/web/`。
    let redir = client.get(format!("{base}/web")).send().await?;
    assert_eq!(redir.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        redir
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("/web/")
    );

    // 2) `/web/` 返回 index.html 且带 no-cache 与 nosniff。
    let idx = client.get(format!("{base}/web/")).send().await?;
    assert_eq!(idx.status(), StatusCode::OK);
    assert_eq!(
        idx.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        idx.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        idx.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    // 3) `.wasm` 必须返回精确 `application/wasm` 并原样输出字节；HEAD 仅返回头部。
    let wasm = client
        .get(format!("{base}/web/pkg/nndesk_web_bg.wasm"))
        .send()
        .await?;
    assert_eq!(wasm.status(), StatusCode::OK);
    assert_eq!(
        wasm.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/wasm")
    );
    assert_eq!(wasm.bytes().await?.as_ref(), wasm_magic);

    let wasm_head = client
        .head(format!("{base}/web/pkg/nndesk_web_bg.wasm"))
        .send()
        .await?;
    assert_eq!(wasm_head.status(), StatusCode::OK);
    assert_eq!(
        wasm_head
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/wasm")
    );
    assert!(wasm_head.bytes().await?.is_empty());

    // 4) `.js` / `sw.js` / `.webmanifest` MIME 与缓存头校验。
    let js = client.get(format!("{base}/web/app.js")).send().await?;
    assert_eq!(
        js.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/javascript; charset=utf-8")
    );
    let sw = client.get(format!("{base}/web/sw.js")).send().await?;
    assert_eq!(
        sw.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    let manifest = client
        .get(format!("{base}/web/manifest.webmanifest"))
        .send()
        .await?;
    assert_eq!(
        manifest
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/manifest+json; charset=utf-8")
    );
    assert_eq!(
        manifest
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );

    // 5) 目录穿越必须被 404 拦截，绝不泄露父目录文件。
    let trav = client
        .get(format!("{base}/web/pkg/../../secret.txt"))
        .send()
        .await?;
    assert_eq!(trav.status(), StatusCode::NOT_FOUND);
    let trav_encoded = client
        .get(format!("{base}/web/..%2Fsecret.txt"))
        .send()
        .await?;
    assert_eq!(trav_encoded.status(), StatusCode::NOT_FOUND);

    server.shutdown().await?;
    Ok(())
}

/// 验证主 HTTP 端口同源挂载 `/relay`、`/relay/*`、`/ping`、`/generate_204`，
/// 并用两个真实 `iroh 1.5` Endpoint 经主 HTTP 端口（非 `:3340`）完成纯中继 QUIC 双向通信。
#[tokio::test]
async fn same_port_relay_proxy_forwards_http_and_real_iroh_websocket_traffic()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            relay_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            disable_embedded_relay: false,
            relay_quic_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            disable_relay_quic: true,
            ..ServerConfig::default()
        },
        fast_params(),
    )
    .await?;
    assert_ne!(
        Some(server.http_addr()),
        server.relay_addr(),
        "主 HTTP 端口与独立内置中继端口各自独立监听"
    );

    let base = server.http_base_url();
    let client = no_redirect_client()?;

    // 1) 普通 HTTP 探测路径经主端口透传成功。
    assert_eq!(
        client
            .get(format!("{base}/relay/ping"))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/relay/generate_204"))
            .send()
            .await?
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        client.get(format!("{base}/ping")).send().await?.status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/generate_204"))
            .send()
            .await?
            .status(),
        StatusCode::NO_CONTENT
    );

    // 2) 真实 `iroh 1.5` 双端将中继地址指向主 HTTP 端口（命中同源 `GET /relay` WebSocket Upgrade）。
    let same_origin_relay_url = RelayUrl::from_str(&base)?;
    verify_iroh_relay_roundtrip(same_origin_relay_url).await?;

    // 3) 真实 `iroh 1.5` 双端将中继地址指向 `http://<http_addr>/relay`（命中 `/relay/relay` 前缀路径）。
    let prefixed_relay_url = RelayUrl::from_str(&format!("{base}/relay"))?;
    verify_iroh_relay_roundtrip(prefixed_relay_url).await?;

    server.shutdown().await?;
    Ok(())
}

/// 验证两个禁用 IP 直连的真实 `iroh 1.5` Endpoint 经指定 `relay_url` 完成双向加密流通信。
async fn verify_iroh_relay_roundtrip(
    relay_url: RelayUrl,
) -> Result<(), Box<dyn std::error::Error>> {
    let relay_map = RelayMap::from_iter([relay_url.clone()]);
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

    let target = EndpointAddr::new(host_ep.id()).with_relay_url(relay_url);
    let host_task = tokio::spawn(async move {
        let incoming = host_ep.accept().await.ok_or("host accept 返回 None")?;
        let conn = incoming.await?;
        let (mut send, mut recv) = conn.accept_bi().await?;
        let data = recv.read_to_end(1024).await?;
        assert_eq!(data, b"ping-over-same-origin-relay");
        send.write_all(b"pong-over-same-origin-relay").await?;
        send.finish()?;
        let _ = tokio::time::timeout(Duration::from_secs(3), send.stopped()).await;
        conn.close(0u32.into(), b"ok");
        host_ep.close().await;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let viewer_conn = tokio::time::timeout(
        Duration::from_secs(10),
        viewer_ep.connect(target, TEST_ALPN),
    )
    .await??;
    let (mut send, mut recv) = viewer_conn.open_bi().await?;
    send.write_all(b"ping-over-same-origin-relay").await?;
    send.finish()?;
    let reply = recv.read_to_end(1024).await?;
    assert_eq!(reply, b"pong-over-same-origin-relay");
    viewer_conn.close(0u32.into(), b"ok");
    viewer_ep.close().await;
    host_task.await?.map_err(|err| err.to_string())?;
    Ok(())
}

/// 验证受控 CORS 预检/实际响应头过滤以及 TOML 对 `trusted_proxies` / `web_dir` / `cors_allow_origins` 的合并与校验。
#[tokio::test]
async fn controlled_cors_and_new_config_options_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let web_dir = dir.path().join("static_web");
    fs::create_dir_all(&web_dir)?;
    let cfg_path = dir.path().join("server.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
bind = "127.0.0.1:0"
disable_embedded_relay = true
disable_relay_quic = true
trusted_proxies = ["127.0.0.1/32", "10.0.0.0/8"]
web_dir = "{}"
cors_allow_origins = ["https://web.nndesk.example/"]
"#,
            web_dir.display().to_string().replace('\\', "\\\\")
        ),
    )?;

    let merged = ServerConfig::from_cli(CliArgs {
        config: Some(cfg_path),
        bind: None,
        data_dir: Some(dir.path().join("data")),
        relay_bind: None,
        stun_bind: None,
        stun_alt_bind: None,
        disable_embedded_stun: None,
        public_relay_url: None,
        disable_embedded_relay: false,
        relay_quic_bind: None,
        disable_relay_quic: false,
        relay_tls_cert: None,
        relay_tls_key: None,
        registration_mode: None,
        invite_code: None,
        heartbeat_ttl_secs: None,
        session_ttl_secs: None,
        trusted_proxies: Vec::new(),
        web_dir: None,
        cors_allow_origins: Vec::new(),
    })?;
    assert_eq!(merged.trusted_proxies.len(), 2);
    assert_eq!(
        merged.cors_allow_origins,
        vec!["https://web.nndesk.example"]
    );
    assert_eq!(merged.web_dir.as_deref(), Some(web_dir.as_path()));

    // 非法 CORS 源站（带路径）必须在配置校验阶段拒绝。
    let bad_cors = ServerConfig {
        cors_allow_origins: vec!["https://web.nndesk.example/bad/path".to_owned()],
        ..ServerConfig::default()
    };
    assert!(bad_cors.validate().is_err());

    let server = RunningServer::start_with_password_params(merged, fast_params()).await?;
    let base = server.http_base_url();
    let client = no_redirect_client()?;

    // 1) 白名单源站预检 OPTIONS 返回 204 并附带完整 CORS 头。
    let ok_preflight = client
        .request(Method::OPTIONS, format!("{base}/api/v1/auth/login"))
        .header("origin", "https://web.nndesk.example")
        .header("access-control-request-method", "POST")
        .send()
        .await?;
    assert_eq!(ok_preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        ok_preflight
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://web.nndesk.example")
    );
    assert_eq!(
        ok_preflight
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok()),
        Some("Origin")
    );

    // 2) 非白名单源站预检返回 403 且绝不附带 ACAO。
    let bad_preflight = client
        .request(Method::OPTIONS, format!("{base}/api/v1/auth/login"))
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "POST")
        .send()
        .await?;
    assert_eq!(bad_preflight.status(), StatusCode::FORBIDDEN);
    assert!(
        bad_preflight
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    // 3) 实际 GET 请求仅对允许源站附加 ACAO。
    let ok_get = client
        .get(format!("{base}/api/v1/health"))
        .header("origin", "https://web.nndesk.example")
        .send()
        .await?;
    assert_eq!(ok_get.status(), StatusCode::OK);
    assert_eq!(
        ok_get
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://web.nndesk.example")
    );

    let bad_get = client
        .get(format!("{base}/api/v1/health"))
        .header("origin", "https://evil.example")
        .send()
        .await?;
    assert_eq!(bad_get.status(), StatusCode::OK);
    assert!(
        bad_get
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    server.shutdown().await?;
    Ok(())
}
