//! 同源代理反代头清洗、`/web/*` 安全头与 ETag 协商、及 `/api/v1/health` 同源中继推导回归测试（`#86` P1-7 / P2-2）。
//!
//! @author kongweiguang

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, RwLock},
};

use axum::http::{HeaderMap, HeaderValue};
use nndesk_server::{
    RunningServer,
    config::ServerConfig,
    domain::{IpCidr, LoginRateLimiter, RegisterRateLimiter},
    http::{
        AppState, build_router, client_ip::derive_same_origin_relay_url,
        relay_proxy::sanitize_relay_proxy_headers, web_static::WEB_HTML_CSP,
    },
    security::{PasswordHashParams, build_dummy_password_hash},
    storage::SqliteStore,
};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

/// 辅助函数：构造快速测试 Argon2id 参数。
fn fast_params() -> PasswordHashParams {
    PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    }
}

/// 辅助函数：初始化 rustls 加密后端并构造禁用系统代理的测试 HTTP 客户端。
fn test_http_client() -> Result<Client, reqwest::Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder().no_proxy().build()
}

/// 验证同源 `/relay` 代理严格剥离未授权客户端伪造的 `X-Forwarded-For`/`X-Real-IP`/`Forwarded`，
/// 仅向上游写入经 `ClientIp` 核验后的真实客户端 IP。
#[tokio::test]
async fn relay_proxy_strips_forged_forwarded_headers_and_sets_verified_client_ip()
-> Result<(), Box<dyn std::error::Error>> {
    // 1) 纯函数验证头部清洗。
    let mut incoming = HeaderMap::new();
    incoming.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.2.3.4, 5.6.7.8"),
    );
    incoming.insert("x-real-ip", HeaderValue::from_static("9.9.9.9"));
    incoming.insert("forwarded", HeaderValue::from_static("for=6.6.6.6"));
    incoming.insert("upgrade", HeaderValue::from_static("websocket"));
    incoming.insert(
        "x-iroh-relay-client-auth-v1",
        HeaderValue::from_static("tok"),
    );
    let upstream_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 3340));
    let sanitized = sanitize_relay_proxy_headers(&incoming, upstream_addr, "203.0.113.88", true);
    assert_eq!(
        sanitized
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok()),
        Some("203.0.113.88")
    );
    assert_eq!(
        sanitized.get("x-real-ip").and_then(|v| v.to_str().ok()),
        Some("203.0.113.88")
    );
    assert!(sanitized.get("forwarded").is_none());
    assert_eq!(
        sanitized.get("upgrade").and_then(|v| v.to_str().ok()),
        Some("websocket")
    );
    assert_eq!(
        sanitized
            .get("x-iroh-relay-client-auth-v1")
            .and_then(|v| v.to_str().ok()),
        Some("tok")
    );

    // 2) 真实端到端：用本地回显 TCP 上游捕获 `/relay/ping` 代理发出的完整 HTTP 请求头。
    let upstream_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let mock_upstream_addr = upstream_listener.local_addr()?;
    let capture_task = tokio::spawn(async move {
        let mut captured = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = upstream_listener.accept().await?;
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await?;
            captured.push(String::from_utf8_lossy(&buf[..n]).to_lowercase());
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await?;
        }
        Ok::<Vec<String>, std::io::Error>(captured)
    });

    let dir = TempDir::new()?;
    let store = SqliteStore::open(&dir.path().join("test.db"))?;
    let params = fast_params();
    let dummy_hash = Arc::new(build_dummy_password_hash(params)?);

    // 场景 A：trusted_proxies 为空 -> 伪造 XFF/X-Real-IP/Forwarded 必须被覆盖为真实对端 127.0.0.1。
    let state_untrusted = AppState {
        config: Arc::new(ServerConfig {
            trusted_proxies: Vec::new(),
            ..ServerConfig::default()
        }),
        store: store.clone(),
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        register_limiter: Arc::new(RegisterRateLimiter::new()),
        password_params: params,
        dummy_password_hash: Arc::clone(&dummy_hash),
        advertised_relay_url: None,
        embedded_relay_enabled: true,
        embedded_relay_bound_addr: Some(mock_upstream_addr),
        embedded_relay_proxy_addr: Some(mock_upstream_addr),
        relay_quic_port: None,
        relay_stun_ports: None,
        relay_quic_cert_pem: Arc::new(RwLock::new(None)),
        web_dir: None,
    };
    let listener_a = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr_a = listener_a.local_addr()?;
    let srv_a = tokio::spawn(async move {
        let _ = axum::serve(
            listener_a,
            build_router(state_untrusted).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // 场景 B：trusted_proxies 含 127.0.0.1/32 -> 仅保留最右侧不可信 IP 203.0.113.88，剔除左侧伪造 9.9.9.9。
    let state_trusted = AppState {
        config: Arc::new(ServerConfig {
            trusted_proxies: vec!["127.0.0.1/32".parse()?],
            ..ServerConfig::default()
        }),
        store,
        rate_limiter: Arc::new(LoginRateLimiter::new()),
        register_limiter: Arc::new(RegisterRateLimiter::new()),
        password_params: params,
        dummy_password_hash: dummy_hash,
        advertised_relay_url: None,
        embedded_relay_enabled: true,
        embedded_relay_bound_addr: Some(mock_upstream_addr),
        embedded_relay_proxy_addr: Some(mock_upstream_addr),
        relay_quic_port: None,
        relay_stun_ports: None,
        relay_quic_cert_pem: Arc::new(RwLock::new(None)),
        web_dir: None,
    };
    let listener_b = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr_b = listener_b.local_addr()?;
    let srv_b = tokio::spawn(async move {
        let _ = axum::serve(
            listener_b,
            build_router(state_trusted).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = test_http_client()?;
    let resp_a = client
        .get(format!("http://{addr_a}/relay/ping"))
        .header("x-forwarded-for", "1.2.3.4")
        .header("x-real-ip", "5.6.7.8")
        .header("forwarded", "for=9.9.9.9")
        .send()
        .await?;
    assert_eq!(resp_a.status(), StatusCode::OK);

    let resp_b = client
        .get(format!("http://{addr_b}/relay/ping"))
        .header("x-forwarded-for", "9.9.9.9, 203.0.113.88")
        .header("forwarded", "for=6.6.6.6")
        .send()
        .await?;
    assert_eq!(resp_b.status(), StatusCode::OK);

    srv_a.abort();
    srv_b.abort();
    let captured = capture_task.await??;
    assert!(captured[0].contains("x-forwarded-for: 127.0.0.1\r\n"));
    assert!(captured[0].contains("x-real-ip: 127.0.0.1\r\n"));
    assert!(!captured[0].contains("1.2.3.4"));
    assert!(!captured[0].contains("5.6.7.8"));
    assert!(!captured[0].contains("\r\nforwarded:"));

    assert!(captured[1].contains("x-forwarded-for: 203.0.113.88\r\n"));
    assert!(captured[1].contains("x-real-ip: 203.0.113.88\r\n"));
    assert!(!captured[1].contains("9.9.9.9"));
    assert!(!captured[1].contains("\r\nforwarded:"));
    Ok(())
}

/// 验证 `/web/*` HTML 安全响应头（`X-Frame-Options`、`Referrer-Policy`、兼容 WASM 同源 CSP）与 `ETag` 304 协商。
#[tokio::test]
async fn web_static_attaches_security_headers_and_supports_etag_304()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let web_root = dir.path().join("web");
    fs::create_dir_all(web_root.join("pkg"))?;
    fs::write(
        web_root.join("index.html"),
        "<!doctype html><title>NNDesk</title>",
    )?;
    fs::write(
        web_root.join("popup.html"),
        "<!doctype html><title>Popup</title>",
    )?;
    fs::write(web_root.join("pkg/app.wasm"), b"\0asm\x01\0\0\0")?;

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
    let client = test_http_client()?;

    // 1) HTML 响应必须包含 X-Frame-Options: DENY、Referrer-Policy、兼容 WASM 同源 CSP 与 ETag。
    let html_resp = client.get(format!("{base}/web/")).send().await?;
    assert_eq!(html_resp.status(), StatusCode::OK);
    assert_eq!(
        html_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        html_resp
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let csp = html_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .ok_or("HTML 响应缺少 Content-Security-Policy")?;
    assert_eq!(csp, WEB_HTML_CSP);
    assert!(csp.contains("'wasm-unsafe-eval'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    let html_etag = html_resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .ok_or("HTML 响应缺少 ETag")?
        .to_owned();

    // 2) 携带匹配的 If-None-Match 必须返回 304 Not Modified 且响应体为空。
    let html_304 = client
        .get(format!("{base}/web/"))
        .header("if-none-match", &html_etag)
        .send()
        .await?;
    assert_eq!(html_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        html_304.headers().get("etag").and_then(|v| v.to_str().ok()),
        Some(html_etag.as_str())
    );
    assert!(html_304.bytes().await?.is_empty());

    // 3) popup.html 同样附带防点击劫持头，WASM 二进制附带 ETag + 304 支持。
    let popup = client.get(format!("{base}/web/popup.html")).send().await?;
    assert_eq!(
        popup
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );

    let wasm = client
        .get(format!("{base}/web/pkg/app.wasm"))
        .send()
        .await?;
    assert_eq!(wasm.status(), StatusCode::OK);
    let wasm_etag = wasm
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .ok_or("WASM 响应缺少 ETag")?
        .to_owned();
    let wasm_304 = client
        .get(format!("{base}/web/pkg/app.wasm"))
        .header("if-none-match", format!("W/{wasm_etag}"))
        .send()
        .await?;
    assert_eq!(wasm_304.status(), StatusCode::NOT_MODIFIED);

    server.shutdown().await?;
    Ok(())
}

/// 验证未显式配置 `--public-relay-url` 且内置中继监听通配地址（`0.0.0.0`）时，
/// `/api/v1/health` 结合可信反代 `Host`/`X-Forwarded-Proto` 推导同源 `http(s)://<host>/relay`，
/// 且拒绝不可信直连客户端伪造协议头。
#[tokio::test]
async fn health_derives_same_origin_relay_url_safely_when_public_url_unset()
-> Result<(), Box<dyn std::error::Error>> {
    // 1) 纯函数验证可信 vs 不可信请求头推导。
    let trusted: Vec<IpCidr> = vec!["127.0.0.1/32".parse()?];
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("internal.local:21116"));
    headers.insert(
        "x-forwarded-host",
        HeaderValue::from_static("desk.example.com"),
    );
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));

    assert_eq!(
        derive_same_origin_relay_url(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), &headers, &trusted),
        Some("https://desk.example.com/relay".to_owned())
    );
    assert_eq!(
        derive_same_origin_relay_url(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), &headers, &[]),
        Some("http://internal.local:21116/relay".to_owned()),
        "非可信代理连接不得采信伪造的 X-Forwarded-Host / X-Forwarded-Proto"
    );

    // 2) 真实服务端（relay_bind = 0.0.0.0:0，未设 public_relay_url）+ 可信反代。
    let dir_a = TempDir::new()?;
    let srv_a = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir_a.path().to_path_buf(),
            relay_bind: SocketAddr::from(([0, 0, 0, 0], 0)),
            public_relay_url: None,
            disable_embedded_relay: false,
            disable_relay_quic: true,
            trusted_proxies: trusted,
            ..ServerConfig::default()
        },
        fast_params(),
    )
    .await?;
    let client = test_http_client()?;

    let h_https: Value = client
        .get(format!("{}/api/v1/health", srv_a.http_base_url()))
        .header("host", "desk.example.com")
        .header("x-forwarded-proto", "https")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(h_https["relay_url"], "https://desk.example.com/relay");

    let h_lan: Value = client
        .get(format!("{}/api/v1/health", srv_a.http_base_url()))
        .header("host", "192.168.1.50:21116")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(h_lan["relay_url"], "http://192.168.1.50:21116/relay");
    srv_a.shutdown().await?;

    // 3) 未配置 trusted_proxies 时，伪造 X-Forwarded-Proto/Host 必须被忽略。
    let dir_b = TempDir::new()?;
    let srv_b = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir_b.path().to_path_buf(),
            relay_bind: SocketAddr::from(([0, 0, 0, 0], 0)),
            public_relay_url: None,
            disable_embedded_relay: false,
            disable_relay_quic: true,
            trusted_proxies: Vec::new(),
            ..ServerConfig::default()
        },
        fast_params(),
    )
    .await?;
    let h_spoof: Value = client
        .get(format!("{}/api/v1/health", srv_b.http_base_url()))
        .header("host", "192.168.1.50:21116")
        .header("x-forwarded-host", "evil.example")
        .header("x-forwarded-proto", "https")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(h_spoof["relay_url"], "http://192.168.1.50:21116/relay");
    srv_b.shutdown().await?;

    // 4) 显式配置了 --public-relay-url 时必须始终原样返回配置值。
    let dir_c = TempDir::new()?;
    let srv_c = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir_c.path().to_path_buf(),
            relay_bind: SocketAddr::from(([0, 0, 0, 0], 0)),
            public_relay_url: Some("https://relay-explicit.example".to_owned()),
            disable_embedded_relay: false,
            disable_relay_quic: true,
            ..ServerConfig::default()
        },
        fast_params(),
    )
    .await?;
    let h_explicit: Value = client
        .get(format!("{}/api/v1/health", srv_c.http_base_url()))
        .header("host", "desk.example.com")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(h_explicit["relay_url"], "https://relay-explicit.example");
    srv_c.shutdown().await?;

    // 5) 追加式反代链路下应采信最右侧 X-Forwarded-Host/Proto，且规范化双斜杠中继路径与升级头。
    let mut appended = HeaderMap::new();
    appended.insert(
        "x-forwarded-host",
        HeaderValue::from_static("evil.attacker, desk-real.example.com"),
    );
    appended.insert("x-forwarded-proto", HeaderValue::from_static("http, https"));
    let trusted_again: Vec<IpCidr> = vec!["127.0.0.1/32".parse()?];
    assert_eq!(
        derive_same_origin_relay_url(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            &appended,
            &trusted_again
        ),
        Some("https://desk-real.example.com/relay".to_owned()),
        "追加式反代头应取最右侧可信代理追加值"
    );

    assert_eq!(
        nndesk_server::http::relay_proxy::map_relay_upstream_path("/relay//evil.com/x", None),
        "/evil.com/x"
    );
    let mut upgrade_headers = HeaderMap::new();
    upgrade_headers.insert("upgrade", HeaderValue::from_static("websocket"));
    upgrade_headers.insert("connection", HeaderValue::from_static("Upgrade"));
    upgrade_headers.insert("content-length", HeaderValue::from_static("128"));
    let cleaned_upgrade = sanitize_relay_proxy_headers(
        &upgrade_headers,
        SocketAddr::from(([127, 0, 0, 1], 3340)),
        "203.0.113.10",
        true,
    );
    assert!(cleaned_upgrade.get("content-length").is_none());
    assert_eq!(
        cleaned_upgrade.get("upgrade").and_then(|v| v.to_str().ok()),
        Some("websocket")
    );
    assert_eq!(
        nndesk_server::http::web_static::cache_control_for_path(std::path::Path::new("ui.js")),
        "no-cache"
    );

    Ok(())
}
