//! 安全加固与长稳生命周期回归测试：
//! - 10,001 随机账号洪峰绝不冲掉已锁定账号；
//! - 未知用户名登录执行同等 Argon2id 校验消除时序枚举侧信道；
//! - 可信/不可信反代 `X-Forwarded-For` / `X-Real-IP` 安全提取与防伪造；
//! - `normalize_direct_addrs` Fake-IP / TUN IPv6 / 未指定 / 多播清洗；
//! - 过期与已吊销会话手动及服务启动自动回收。
//!
//! @author kongweiguang

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use axum::http::{HeaderMap, HeaderValue};
use chrono::{TimeDelta, Utc};
use nndesk_server::{
    RunningServer,
    config::{RegistrationMode, ServerConfig},
    domain::{IpCidr, LoginRateLimiter, MAX_BRUTE_FORCE_TRACKED_KEYS, normalize_direct_addrs},
    error::ServerError,
    http::client_ip::resolve_client_ip,
    security::{PasswordHashParams, hash_bearer_token},
    storage::SqliteStore,
};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;

/// 辅助函数：初始化 rustls 加密后端并返回禁用系统代理的测试 HTTP 客户端。
fn test_http_client() -> Result<Client, reqwest::Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder().no_proxy().build()
}

/// 辅助函数：构造快速测试 Argon2id 参数。
fn fast_password_params() -> PasswordHashParams {
    PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    }
}

/// 验证 10,001 个随机账号登录失败洪峰绝不触发全表清空，且已锁定的目标账号保持锁定、内存容量严守上限。
#[test]
fn rate_limiter_10001_random_accounts_do_not_evict_locked_victim() {
    let limiter = LoginRateLimiter::new();
    let t0 = Utc::now();

    // 1) 连续 5 次失败将目标账号锁定。
    for _ in 0..5 {
        limiter.record_failure("victim_admin", "203.0.113.10", t0);
    }
    assert!(matches!(
        limiter.check_allowed("victim_admin", "203.0.113.10", t0 + TimeDelta::seconds(1)),
        Err(ServerError::TooManyRequests { .. })
    ));

    // 2) 攻击者向同一限流器灌入 10,001 个随机账号，试图撑爆 10,000 上限并冲掉 victim_admin。
    let flood_time = t0 + TimeDelta::seconds(2);
    for idx in 0..=MAX_BRUTE_FORCE_TRACKED_KEYS {
        limiter.record_failure(&format!("rand_attacker_{idx}"), "198.51.100.7", flood_time);
    }

    assert_eq!(
        limiter.tracked_len(),
        MAX_BRUTE_FORCE_TRACKED_KEYS,
        "限流器总条目数必须稳定封顶于 10,000，严禁清零或无限膨胀"
    );
    assert!(
        matches!(
            limiter.check_allowed("victim_admin", "203.0.113.10", flood_time),
            Err(ServerError::TooManyRequests { .. })
        ),
        "10,001 随机账号洪峰绝不能冲掉已被锁定的目标账号"
    );

    // 3) 35 分钟后观察窗与锁定期均已过期，新失败写入应先清理全部过期条目。
    let later = flood_time + TimeDelta::minutes(35);
    limiter.record_failure("fresh_user", "203.0.113.99", later);
    assert_eq!(
        limiter.tracked_len(),
        1,
        "超过观察窗与锁定期的历史条目应在容量清理时被完整回收"
    );
}

/// 验证登录接口在用户名不存在时同样执行同参数 Argon2id 校验，消除用户名枚举时序与响应差异。
#[tokio::test]
async fn login_unknown_username_matches_existing_user_timing_and_error()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let config = ServerConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: dir.path().to_path_buf(),
        disable_embedded_relay: true,
        disable_relay_quic: true,
        ..ServerConfig::default()
    };
    // 使用生产级 Argon2id 内存代价（19 MiB）使单次派生耗时清晰可测。
    let prod_params = PasswordHashParams::default();
    let server = RunningServer::start_with_password_params(config, prod_params).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let reg = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "timing_alice", "password": "RealPassword!123" }))
        .send()
        .await?;
    assert_eq!(reg.status(), StatusCode::CREATED);

    // 各采样 3 次取中位数，消除调度抖动；不同用户名避免命中 5 次限流锁。
    let mut known_times = Vec::with_capacity(3);
    let mut unknown_times = Vec::with_capacity(3);
    let mut known_body: Option<Value> = None;
    let mut unknown_body: Option<Value> = None;

    for i in 0..3 {
        let t_known = Instant::now();
        let resp_known = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({ "username": "timing_alice", "password": "WrongPassword!999" }))
            .send()
            .await?;
        let d_known = t_known.elapsed();
        assert_eq!(resp_known.status(), StatusCode::UNAUTHORIZED);
        known_body = Some(resp_known.json().await?);
        known_times.push(d_known);

        let t_unknown = Instant::now();
        let resp_unknown = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({
                "username": format!("no_such_user_{i}"),
                "password": "WrongPassword!999"
            }))
            .send()
            .await?;
        let d_unknown = t_unknown.elapsed();
        assert_eq!(resp_unknown.status(), StatusCode::UNAUTHORIZED);
        unknown_body = Some(resp_unknown.json().await?);
        unknown_times.push(d_unknown);
    }

    assert_eq!(
        known_body, unknown_body,
        "存在与不存在账号失败响应体必须完全一致"
    );
    known_times.sort();
    unknown_times.sort();
    let median_known = known_times[1];
    let median_unknown = unknown_times[1];
    assert!(
        median_unknown.as_millis() * 3 >= median_known.as_millis(),
        "未知账号登录耗时 ({median_unknown:?}) 过短，疑似跳过同参数 Argon2id 校验（已知账号耗时 {median_known:?}）"
    );

    server.shutdown().await?;
    Ok(())
}

/// 验证 `resolve_client_ip` 纯函数与 HTTP 登录端到端在可信/不可信反代下的行为边界。
#[tokio::test]
async fn trusted_and_untrusted_proxy_headers_enforce_rate_limit_safely()
-> Result<(), Box<dyn std::error::Error>> {
    // 1) 纯函数边界覆盖：未信任直连、多跳可信代理从右向左剥离、IPv4-mapped IPv6 与 X-Real-IP 回退。
    let trusted: Vec<IpCidr> = vec!["127.0.0.1/32".parse()?, "10.0.0.0/8".parse()?];

    let mut spoof_headers = HeaderMap::new();
    spoof_headers.insert("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
    spoof_headers.insert("x-real-ip", HeaderValue::from_static("2.2.2.2"));
    assert_eq!(
        resolve_client_ip(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
            &spoof_headers,
            &trusted
        ),
        "198.51.100.20",
        "未命中 trusted_proxies 的直连客户端不得通过请求头伪造 IP"
    );

    let mut multi_hop = HeaderMap::new();
    multi_hop.insert(
        "x-forwarded-for",
        HeaderValue::from_static("9.9.9.9, 203.0.113.55, 10.1.2.3"),
    );
    assert_eq!(
        resolve_client_ip(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), &multi_hop, &trusted),
        "203.0.113.55",
        "命中可信反代时必须从右向左剥离可信代理取首个不可信客户端 IP，忽略左侧伪造 IP"
    );

    let mut real_ip_only = HeaderMap::new();
    real_ip_only.insert("x-real-ip", HeaderValue::from_static("203.0.113.77"));
    let mapped_v6 = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    assert_eq!(
        resolve_client_ip(Some(mapped_v6), &real_ip_only, &trusted),
        "203.0.113.77",
        "双栈 IPv4-mapped IPv6 命中可信代理后应正确回退解析 X-Real-IP"
    );
    assert_eq!(
        resolve_client_ip(Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), &real_ip_only, &[]),
        "::1",
        "trusted_proxies 为空时一律使用直连对端 IP"
    );

    let client = test_http_client()?;

    // 2) HTTP 端到端 A：未配置 trusted_proxies 时，直连客户端伪造不同 X-Forwarded-For 仍会被锁死。
    let dir_untrusted = TempDir::new()?;
    let srv_untrusted = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir_untrusted.path().to_path_buf(),
            disable_embedded_relay: true,
            disable_relay_quic: true,
            ..ServerConfig::default()
        },
        fast_password_params(),
    )
    .await?;
    let base_u = srv_untrusted.http_base_url();
    assert_eq!(
        client
            .post(format!("{base_u}/api/v1/auth/register"))
            .json(&json!({ "username": "proxy_bob", "password": "ValidPassword!1" }))
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    for i in 1..=5 {
        let resp = client
            .post(format!("{base_u}/api/v1/auth/login"))
            .header("x-forwarded-for", format!("198.51.100.{i}"))
            .json(&json!({ "username": "proxy_bob", "password": "BadPassword!1" }))
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked = client
        .post(format!("{base_u}/api/v1/auth/login"))
        .header("x-forwarded-for", "198.51.100.250")
        .json(&json!({ "username": "proxy_bob", "password": "ValidPassword!1" }))
        .send()
        .await?;
    assert_eq!(
        blocked.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "未信任反代模式下伪造 X-Forwarded-For 不得绕过防爆破锁定"
    );
    srv_untrusted.shutdown().await?;

    // 3) HTTP 端到端 B：配置 trusted_proxies 含 127.0.0.1/32 与 10.0.0.0/8 时，不同终端互不误锁。
    let dir_trusted = TempDir::new()?;
    let srv_trusted = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir_trusted.path().to_path_buf(),
            disable_embedded_relay: true,
            disable_relay_quic: true,
            trusted_proxies: trusted,
            ..ServerConfig::default()
        },
        fast_password_params(),
    )
    .await?;
    let base_t = srv_trusted.http_base_url();
    assert_eq!(
        client
            .post(format!("{base_t}/api/v1/auth/register"))
            .json(&json!({ "username": "proxy_bob", "password": "ValidPassword!1" }))
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    for _ in 0..5 {
        let resp = client
            .post(format!("{base_t}/api/v1/auth/login"))
            .header("x-forwarded-for", "8.8.8.8, 203.0.113.10, 10.0.0.8")
            .json(&json!({ "username": "proxy_bob", "password": "BadPassword!1" }))
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    // 攻击者尝试篡改最左侧伪造 IP，但真实客户端 IP 203.0.113.10 仍处于锁定态。
    let attacker_locked = client
        .post(format!("{base_t}/api/v1/auth/login"))
        .header("x-forwarded-for", "4.4.4.4, 203.0.113.10, 10.0.0.8")
        .json(&json!({ "username": "proxy_bob", "password": "ValidPassword!1" }))
        .send()
        .await?;
    assert_eq!(attacker_locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // 另一位真实用户（203.0.113.20）经同一反代登录同一账号不受影响。
    let other_user_ok = client
        .post(format!("{base_t}/api/v1/auth/login"))
        .header("x-forwarded-for", "203.0.113.20, 10.0.0.8")
        .json(&json!({ "username": "proxy_bob", "password": "ValidPassword!1" }))
        .send()
        .await?;
    assert_eq!(other_user_ok.status(), StatusCode::OK);
    srv_trusted.shutdown().await?;

    Ok(())
}

/// 验证 `normalize_direct_addrs` 清洗 Fake-IP（`198.18.0.0/15`）、TUN IPv6（`fdfe:dcba:9876::/48`）
/// 与未指定/多播地址，并在设备注册 API 链路中保持真实直连地址完好。
#[tokio::test]
async fn direct_addrs_cleanses_fake_ip_tun_unspecified_and_multicast()
-> Result<(), Box<dyn std::error::Error>> {
    let raw = vec![
        "198.18.0.1:21118".to_owned(),
        "198.19.255.254:21118".to_owned(),
        "[::ffff:198.18.0.9]:21118".to_owned(),
        "[fdfe:dcba:9876::1]:21118".to_owned(),
        "[fdfe:dcba:9876:abcd::42]:21118".to_owned(),
        "0.0.0.0:21118".to_owned(),
        "[::]:21118".to_owned(),
        "224.0.0.251:5353".to_owned(),
        "[ff02::1]:5353".to_owned(),
        "192.168.1.10:21118".to_owned(),
        "198.20.0.1:21118".to_owned(),
        "[2001:db8::1]:21118".to_owned(),
        "192.168.1.10:21118".to_owned(),
    ];
    let cleaned = normalize_direct_addrs(&raw)?;
    assert_eq!(
        cleaned,
        vec![
            "192.168.1.10:21118",
            "198.20.0.1:21118",
            "[2001:db8::1]:21118",
        ]
    );
    assert!(normalize_direct_addrs(&["not-a-valid-socket".to_owned()]).is_err());

    // 通过完整 HTTP 设备注册接口核实落盘结果不含 Fake-IP。
    let dir = TempDir::new()?;
    let server = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            disable_embedded_relay: true,
            disable_relay_quic: true,
            registration_mode: RegistrationMode::Open,
            ..ServerConfig::default()
        },
        fast_password_params(),
    )
    .await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let reg: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "clean_user", "password": "ValidPassword!1" }))
        .send()
        .await?
        .json()
        .await?;
    let token = reg["token"].as_str().ok_or("缺少 token")?;

    let dev_resp: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(token)
        .json(&json!({
            "endpoint_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "name": "Clash-Host",
            "os": "windows",
            "direct_addrs": [
                "198.18.0.2:21118",
                "[fdfe:dcba:9876::2]:21118",
                "192.168.50.8:21118"
            ]
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(dev_resp["direct_addrs"], json!(["192.168.50.8:21118"]));

    server.shutdown().await?;
    Ok(())
}

/// 验证 `purge_expired_and_revoked_sessions` 精确清理过期与已吊销会话，且 `RunningServer` 启动时自动执行回收。
#[tokio::test]
async fn expired_and_revoked_sessions_purged_by_store_and_on_server_boot()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("nndesk-server.db");
    let store = SqliteStore::open(&db_path)?;
    let now = Utc::now();
    let user = store
        .create_user(
            "cleanup_user".to_owned(),
            "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g".to_owned(),
            now,
        )
        .await?;

    let active_hash = hash_bearer_token("nnds_active_session_token");
    let expired_hash = hash_bearer_token("nnds_expired_session_token");
    let revoked_hash = hash_bearer_token("nnds_revoked_session_token");

    store
        .create_session(
            user.id.clone(),
            active_hash.clone(),
            now,
            Duration::from_secs(3600),
        )
        .await?;
    store
        .create_session(
            user.id.clone(),
            expired_hash.clone(),
            now - TimeDelta::hours(2),
            Duration::from_secs(60),
        )
        .await?;
    store
        .create_session(
            user.id.clone(),
            revoked_hash.clone(),
            now,
            Duration::from_secs(3600),
        )
        .await?;
    assert!(store.revoke_session(revoked_hash, now).await?);
    assert_eq!(store.count_sessions().await?, 3);

    // 1) 直接调用清理方法应删除 2 条（1 过期 + 1 已吊销），保留 1 条活跃会话。
    let deleted = store.purge_expired_and_revoked_sessions(now).await?;
    assert_eq!(deleted, 2);
    assert_eq!(store.count_sessions().await?, 1);
    assert!(
        store
            .authenticate_session(active_hash.clone(), now)
            .await?
            .is_some(),
        "有效未过期会话不得被误删"
    );

    // 2) 再写入过期与吊销会话，启动 RunningServer 时必须自动执行首轮清理。
    store
        .create_session(
            user.id.clone(),
            hash_bearer_token("nnds_boot_expired"),
            now - TimeDelta::hours(3),
            Duration::from_secs(60),
        )
        .await?;
    let boot_revoked = hash_bearer_token("nnds_boot_revoked");
    store
        .create_session(
            user.id.clone(),
            boot_revoked.clone(),
            now,
            Duration::from_secs(3600),
        )
        .await?;
    store.revoke_session(boot_revoked, now).await?;
    assert_eq!(store.count_sessions().await?, 3);
    drop(store);

    let server = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            disable_embedded_relay: true,
            disable_relay_quic: true,
            ..ServerConfig::default()
        },
        fast_password_params(),
    )
    .await?;

    let reopened = SqliteStore::open(&db_path)?;
    assert_eq!(
        reopened.count_sessions().await?,
        1,
        "服务端启动时必须自动回收已过期与已吊销的历史会话"
    );
    assert!(
        reopened
            .authenticate_session(active_hash, Utc::now())
            .await?
            .is_some()
    );

    server.shutdown().await?;
    Ok(())
}
