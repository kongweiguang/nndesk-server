//! 注册接口防爆破与单 IP 速率限制回归测试（对应 `#86` P1-6）：
//! - `Invite` 模式下连续输错邀请码触发按 `ClientIp` 的指数退避锁定（429 + `Retry-After`）；
//! - `Open` 模式下按单 IP 滑动时间窗限制注册速率并在容量打满时保护已限流桶，防 Argon2id CPU 洪泛。
//!
//! @author kongweiguang

use std::net::SocketAddr;

use chrono::{TimeDelta, Utc};
use nndesk_server::{
    RunningServer,
    config::{RegistrationMode, ServerConfig},
    domain::{DEFAULT_REGISTER_MAX_PER_WINDOW, IpCidr, RegisterRateLimiter},
    error::ServerError,
    security::PasswordHashParams,
};
use reqwest::{Client, StatusCode};
use serde_json::json;
use tempfile::TempDir;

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

/// 验证 `Invite` 模式下连续输错邀请码触发按 `ClientIp` 的防爆破退避锁定（429），且不影响其他正常来源 IP。
#[tokio::test]
async fn register_invite_mode_locks_out_brute_force_per_client_ip()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let trusted: Vec<IpCidr> = vec!["127.0.0.1/32".parse()?];
    let server = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            disable_embedded_relay: true,
            disable_relay_quic: true,
            registration_mode: RegistrationMode::Invite,
            invite_code: Some("INVITE-SECRET-2026".to_owned()),
            trusted_proxies: trusted,
            ..ServerConfig::default()
        },
        fast_params(),
    )
    .await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    // 1) 攻击者 IP 连续 5 次猜错邀请码，全部返回 403。
    for idx in 0..5 {
        let resp = client
            .post(format!("{base}/api/v1/auth/register"))
            .header("x-forwarded-for", "203.0.113.50")
            .json(&json!({
                "username": format!("attacker_{idx}"),
                "password": "ValidPassword!123",
                "invite_code": format!("WRONG-{idx}")
            }))
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // 2) 第 6 次尝试（即使换用正确邀请码）处于锁定期，必须返回 429 并附带 Retry-After。
    let locked = client
        .post(format!("{base}/api/v1/auth/register"))
        .header("x-forwarded-for", "203.0.113.50")
        .json(&json!({
            "username": "attacker_ok",
            "password": "ValidPassword!123",
            "invite_code": "INVITE-SECRET-2026"
        }))
        .send()
        .await?;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.headers().get("retry-after").is_some());

    // 3) 其他正常客户端 IP 持正确邀请码不受攻击者锁定影响。
    let ok = client
        .post(format!("{base}/api/v1/auth/register"))
        .header("x-forwarded-for", "203.0.113.51")
        .json(&json!({
            "username": "legit_invitee",
            "password": "ValidPassword!123",
            "invite_code": "INVITE-SECRET-2026"
        }))
        .send()
        .await?;
    assert_eq!(ok.status(), StatusCode::CREATED);

    server.shutdown().await?;
    Ok(())
}

/// 验证 `Open` 注册模式的单 IP 滑动窗口速率限制与满容量单条淘汰保护，防止 Argon2id CPU 洪泛。
#[tokio::test]
async fn register_open_mode_rate_limits_per_ip_and_preserves_throttled_bucket()
-> Result<(), Box<dyn std::error::Error>> {
    // 1) 纯领域限流器单元测试：验证窗口到期恢复与容量淘汰不冲掉已限流 IP。
    let limiter = RegisterRateLimiter::with_limits(2, 60, 4);
    let t0 = Utc::now();
    limiter.check_and_record("198.51.100.1", t0)?;
    limiter.check_and_record("198.51.100.1", t0 + TimeDelta::seconds(1))?;
    assert!(matches!(
        limiter.check_and_record("198.51.100.1", t0 + TimeDelta::seconds(2)),
        Err(ServerError::TooManyRequests { .. })
    ));
    // 用 5 个不同未满配额 IP 灌满容量上限 4，已限流 IP 仍应保留在桶中。
    for idx in 2..=6 {
        limiter.check_and_record(&format!("198.51.100.{idx}"), t0 + TimeDelta::seconds(3))?;
    }
    assert_eq!(limiter.tracked_len(), 4);
    assert!(matches!(
        limiter.check_allowed("198.51.100.1", t0 + TimeDelta::seconds(4)),
        Err(ServerError::TooManyRequests { .. })
    ));
    // 窗口过期后配额自动恢复。
    limiter.check_and_record("198.51.100.1", t0 + TimeDelta::seconds(65))?;

    // 2) HTTP 端到端验证：重名 409 不消耗单 IP 小时配额，仅真正创建新用户的请求计入配额；超过上限后返回 429。
    let dir = TempDir::new()?;
    let trusted: Vec<IpCidr> = vec!["127.0.0.1/32".parse()?];
    let server = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            disable_embedded_relay: true,
            disable_relay_quic: true,
            registration_mode: RegistrationMode::Open,
            trusted_proxies: trusted,
            ..ServerConfig::default()
        },
        fast_params(),
    )
    .await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    for idx in 0..DEFAULT_REGISTER_MAX_PER_WINDOW {
        let resp = client
            .post(format!("{base}/api/v1/auth/register"))
            .header("x-forwarded-for", "198.51.100.10")
            .json(&json!({
                "username": format!("open_user_{idx}"),
                "password": "ValidPassword!123"
            }))
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::CREATED);

        // 立即用刚注册的用户名重复提交，返回 409 Conflict 且不应耗掉后续正常新用户名的配额。
        if idx == 0 {
            for _ in 0..3 {
                let dup = client
                    .post(format!("{base}/api/v1/auth/register"))
                    .header("x-forwarded-for", "198.51.100.10")
                    .json(&json!({
                        "username": "open_user_0",
                        "password": "ValidPassword!123"
                    }))
                    .send()
                    .await?;
                assert_eq!(dup.status(), StatusCode::CONFLICT);
            }
        }
    }

    let throttled = client
        .post(format!("{base}/api/v1/auth/register"))
        .header("x-forwarded-for", "198.51.100.10")
        .json(&json!({
            "username": "open_user_overflow",
            "password": "ValidPassword!123"
        }))
        .send()
        .await?;
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.headers().get("retry-after").is_some());

    let other_ip = client
        .post(format!("{base}/api/v1/auth/register"))
        .header("x-forwarded-for", "198.51.100.11")
        .json(&json!({
            "username": "open_user_other_ip",
            "password": "ValidPassword!123"
        }))
        .send()
        .await?;
    assert_eq!(other_ip.status(), StatusCode::CREATED);

    server.shutdown().await?;
    Ok(())
}

/// 回归锁死：
/// 1. 登录接口传入非法格式用户名 `"__invite__"` 不得污染邀请码限流桶，且受自身固定非法桶限流；
/// 2. 限流器在 30 分钟观察窗过期且未处于活跃锁定时必须自动清零陈旧失败计数；
/// 3. 同一 `/64` IPv6 网段轮换主机后缀共享同一限流桶，阻断 IPv6 轮换绕过。
#[tokio::test]
async fn login_invalid_username_cannot_poison_invite_bucket_and_ipv6_uses_64_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    use chrono::{TimeDelta, Utc};
    use nndesk_server::domain::LoginRateLimiter;

    // 1) 限流器观察窗清零与 IPv6 /64 归并验证
    let limiter = LoginRateLimiter::new();
    let t0 = Utc::now();
    for _ in 0..4 {
        limiter.record_failure("login:alice", "2001:db8:abcd:0001::1", t0);
    }
    // 同一 /64 换后缀发起第 5 次失败即触发锁定
    limiter.record_failure("login:alice", "2001:db8:abcd:0001::dead:beef", t0);
    assert!(
        limiter
            .check_allowed("login:alice", "2001:db8:abcd:0001::9999", t0)
            .is_err(),
        "同一 /64 IPv6 网段轮换后缀必须共享防爆破锁定"
    );

    // 超过 30 分钟观察窗且已过锁定期后，陈旧计数应归零，单次误输不得直接触发锁定
    let t1 = t0 + TimeDelta::minutes(35);
    assert!(
        limiter
            .check_allowed("login:alice", "2001:db8:abcd:0001::1", t1)
            .is_ok()
    );
    limiter.record_failure("login:alice", "2001:db8:abcd:0001::1", t1);
    assert!(
        limiter
            .check_allowed("login:alice", "2001:db8:abcd:0001::1", t1)
            .is_ok(),
        "30 分钟观察窗过期后首次失败不应沿用旧计数立即锁死"
    );

    // 2) 端到端验证登录传入 "__invite__" 不会污染邀请注册桶
    let dir = TempDir::new()?;
    let trusted: Vec<IpCidr> = vec!["127.0.0.1/32".parse()?];
    let server = RunningServer::start_with_password_params(
        ServerConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: dir.path().to_path_buf(),
            registration_mode: RegistrationMode::Invite,
            invite_code: Some("INV-SAFE-2026".to_owned()),
            disable_embedded_relay: true,
            trusted_proxies: trusted,
            ..ServerConfig::default()
        },
        fast_params(),
    )
    .await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    for attempt in 0..6 {
        let resp = client
            .post(format!("{base}/api/v1/auth/login"))
            .header("x-forwarded-for", "198.51.100.77")
            .json(&json!({
                "username": "__invite__",
                "password": "x"
            }))
            .send()
            .await?;
        if attempt < 5 {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    // 同一客户端 IP 使用正确邀请码注册仍应成功，证明邀请码桶未被 login("__invite__") 污染
    let reg = client
        .post(format!("{base}/api/v1/auth/register"))
        .header("x-forwarded-for", "198.51.100.77")
        .json(&json!({
            "username": "clean_invitee",
            "password": "ValidPassword!123",
            "invite_code": "INV-SAFE-2026"
        }))
        .send()
        .await?;
    assert_eq!(reg.status(), StatusCode::CREATED);

    server.shutdown().await?;
    Ok(())
}
