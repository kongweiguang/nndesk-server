//! SQLite `v1 -> v2` 旧库平滑迁移、移动端 `Controller` 默认列表零污染隔离、
//! `controller_endpoint_ids` 免密白名单与退出 `DELETE` 吊销闭环集成测试。
//!
//! @author kongweiguang

use chrono::Utc;
use nndesk_server::{
    config::RegistrationMode, error::ServerError, security::hash_bearer_token, storage::SqliteStore,
};
use reqwest::StatusCode;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{start_test_server, test_http_client};

/// 构造真实的历史 `v1` 版 SQLite 数据库（`devices` 表不含 `role` 列），预置存量账号、会话与桌面设备，
/// 验证升级至 `v2` 后零数据丢失、存量设备自动归为 `role = "host"`、重复打开完全幂等，且拒绝更高未来版本。
#[tokio::test]
async fn sqlite_v1_to_v2_migration_preserves_legacy_devices_and_is_idempotent()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("nndesk-server.db");
    let legacy_token = "nnds_legacy_v1_valid_session_token_0123456789abcdef";
    let legacy_token_hash = hash_bearer_token(legacy_token);
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let expires_str = (now + chrono::TimeDelta::hours(2)).to_rfc3339();

    // 1) 严格按照 v1 历史 DDL（无 role 列）手工创建旧生产库并写入存量业务数据。
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );
            CREATE TABLE users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            );
            CREATE TABLE devices (
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                endpoint_id TEXT NOT NULL,
                name TEXT NOT NULL,
                os TEXT NOT NULL,
                favorite INTEGER NOT NULL DEFAULT 0,
                wol_mac TEXT,
                wol_broadcast TEXT,
                relay_url TEXT,
                direct_addrs_json TEXT NOT NULL DEFAULT '[]',
                last_seen_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, endpoint_id)
            );",
        )?;
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
            params![now_str],
        )?;
        conn.execute(
            "INSERT INTO users (id, username, password_hash, created_at, disabled)
             VALUES ('u-legacy-1', 'legacy_admin', '$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g', ?1, 0)",
            params![now_str],
        )?;
        conn.execute(
            "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at, revoked_at)
             VALUES ('s-legacy-1', 'u-legacy-1', ?1, ?2, ?3, NULL)",
            params![legacy_token_hash, now_str, expires_str],
        )?;
        conn.execute(
            "INSERT INTO devices (
                user_id, endpoint_id, name, os, favorite, wol_mac, wol_broadcast,
                relay_url, direct_addrs_json, last_seen_at, created_at, updated_at
             ) VALUES (
                'u-legacy-1', '11111111111111111111111111111111', '办公室台式机', 'windows',
                1, 'AA:BB:CC:DD:EE:01', '192.168.10.255',
                'https://relay.selfhosted.example', '[\"192.168.10.8:21118\"]', ?1, ?1, ?1
             )",
            params![now_str],
        )?;
        conn.execute(
            "INSERT INTO devices (
                user_id, endpoint_id, name, os, favorite, wol_mac, wol_broadcast,
                relay_url, direct_addrs_json, last_seen_at, created_at, updated_at
             ) VALUES (
                'u-legacy-1', '22222222222222222222222222222222', 'MacBook Pro', 'macos',
                0, NULL, NULL, NULL, '[]', ?1, ?1, ?1
             )",
            params![now_str],
        )?;
    }

    // 2) 连续两次打开 SqliteStore 验证 v1 -> v2 自动迁移与重入幂等性。
    let _store_first = SqliteStore::open(&db_path)?;
    drop(_store_first);
    let _store_second = SqliteStore::open(&db_path)?;
    drop(_store_second);

    {
        let conn = Connection::open(&db_path)?;
        let max_ver: i64 =
            conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })?;
        assert_eq!(max_ver, 2, "迁移后 schema_migrations 最高版本必须升至 2");
    }

    // 3) 启动真实 HTTP 服务并使用旧会话 Token 验证存量设备零丢失且默认具有 role = "host"。
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let me: Value = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(legacy_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me["username"], "legacy_admin");
    assert_eq!(me["device_count"], 2);
    assert_eq!(me["controller_count"], 0);

    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(legacy_token)
        .send()
        .await?
        .json()
        .await?;
    let devices = list["devices"].as_array().ok_or("devices 应为数组")?;
    assert_eq!(devices.len(), 2);
    assert_eq!(devices[0]["name"], "办公室台式机");
    assert_eq!(devices[0]["os"], "windows");
    assert_eq!(devices[0]["role"], "host");
    assert_eq!(devices[0]["wol_mac"], "AA:BB:CC:DD:EE:01");
    assert_eq!(devices[0]["direct_addrs"][0], "192.168.10.8:21118");
    assert_eq!(devices[1]["name"], "MacBook Pro");
    assert_eq!(devices[1]["os"], "macos");
    assert_eq!(devices[1]["role"], "host");
    assert_eq!(
        list["controller_endpoint_ids"].as_array().map(Vec::len),
        Some(0)
    );

    server.shutdown().await?;

    // 4) 未来版本保护：若数据库版本高于当前服务端最高版本（如 v99），必须拒绝打开防静默损坏。
    let future_dir = TempDir::new()?;
    let future_db = future_dir.path().join("future.db");
    {
        let conn = Connection::open(&future_db)?;
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations (version, applied_at) VALUES (99, '2026-12-05T00:00:00Z');",
        )?;
    }
    let future_err = match SqliteStore::open(&future_db) {
        Ok(_) => panic!("高于当前支持的未来 schema 版本必须返回错误"),
        Err(err) => err,
    };
    assert!(matches!(future_err, ServerError::Storage(_)));

    Ok(())
}

/// 验证移动端（Android/iOS）注册默认推导为 `controller`、拒绝伪报 `role = "host"`、
/// 默认 `GET /api/v1/devices` 绝不混入手机记录、`?include_controllers=true` 返回全量、
/// `controller_endpoint_ids` 精确返回、跨账号严格 404 隔离以及退出登录 `DELETE` 即时吊销闭环。
#[tokio::test]
async fn mobile_controller_isolation_whitelist_and_logout_revocation_loop()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 1).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    // 分别注册账号 Alice（拥有桌面主机 + 两台移动设备）与账号 Bob（验证跨账号隔离）。
    let reg_alice_desktop: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "alice_sync", "password": "StrongPassword!111" }))
        .send()
        .await?
        .json()
        .await?;
    let token_alice_desktop = reg_alice_desktop["token"]
        .as_str()
        .ok_or("缺少 token_alice_desktop")?
        .to_owned();

    // 模拟手机端独立登录同一账号获取专属会话 Token（退出手机登录不应踢掉桌面端会话）。
    let login_alice_mobile: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "alice_sync", "password": "StrongPassword!111" }))
        .send()
        .await?
        .json()
        .await?;
    let token_alice_mobile = login_alice_mobile["token"]
        .as_str()
        .ok_or("缺少 token_alice_mobile")?
        .to_owned();

    let reg_bob: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "bob_isolated", "password": "StrongPassword!222" }))
        .send()
        .await?
        .json()
        .await?;
    let token_bob = reg_bob["token"]
        .as_str()
        .ok_or("缺少 token_bob")?
        .to_owned();

    let ep_pc = "pc000000000000000000000000000001";
    let ep_android = "and00000000000000000000000000002";
    let ep_ios = "ios00000000000000000000000000003";

    // 1) 领域防污染门禁：拒绝 Android/iOS 伪报 role = "host"，拒绝未知 OS/role 与非法查询布尔参数（统一 400 JSON）。
    for bad_payload in [
        json!({ "endpoint_id": ep_android, "name": "伪造主机手机", "os": "android", "role": "host" }),
        json!({ "endpoint_id": ep_ios, "name": "伪造主机平板", "os": "ios", "role": "host" }),
        json!({ "endpoint_id": ep_pc, "name": "未知系统", "os": "freebsd" }),
        json!({ "endpoint_id": ep_pc, "name": "未知角色", "os": "windows", "role": "superadmin" }),
    ] {
        let resp = client
            .post(format!("{base}/api/v1/devices/register"))
            .bearer_auth(&token_alice_desktop)
            .json(&bad_payload)
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let err_body: Value = resp.json().await?;
        assert_eq!(err_body["error"]["code"], "invalid_input");
    }

    let bad_query = client
        .get(format!(
            "{base}/api/v1/devices?include_controllers=not_bool"
        ))
        .bearer_auth(&token_alice_desktop)
        .send()
        .await?;
    assert_eq!(bad_query.status(), StatusCode::BAD_REQUEST);

    // 2) 正常绑定：桌面端未传 role 默认为 host；Android 未传 role 默认为 controller；iOS 显式传 controller。
    let pc_view: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_alice_desktop)
        .json(&json!({
            "endpoint_id": ep_pc,
            "name": "家里主力 PC",
            "os": "windows",
            "direct_addrs": ["192.168.1.50:21118"]
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(pc_view["role"], "host");
    assert_eq!(pc_view["os"], "windows");

    let android_view: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_alice_mobile)
        .json(&json!({
            "endpoint_id": ep_android,
            "name": "Pixel 8",
            "os": "android"
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(android_view["role"], "controller");
    assert_eq!(android_view["os"], "android");

    let ios_view: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_alice_mobile)
        .json(&json!({
            "endpoint_id": ep_ios,
            "name": "iPad Pro",
            "os": "ios",
            "role": "controller"
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(ios_view["role"], "controller");
    assert_eq!(ios_view["os"], "ios");

    // 3) 验证心跳超时后（1.2s > 1s TTL），手机离线但仍保留在 controller_endpoint_ids 白名单中，保证解锁秒连免 PIN。
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;

    let default_list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_alice_desktop)
        .send()
        .await?
        .json()
        .await?;
    let default_devices = default_list["devices"]
        .as_array()
        .ok_or("缺少 devices 数组")?;
    assert_eq!(
        default_devices.len(),
        1,
        "默认 GET /api/v1/devices 严禁返回 controller 移动设备，防止污染旧桌面端与手机电脑列表"
    );
    assert_eq!(default_devices[0]["endpoint_id"], ep_pc);
    assert_eq!(default_devices[0]["os"], "windows");
    assert_eq!(default_devices[0]["role"], "host");

    let ctrl_ids: Vec<&str> = default_list["controller_endpoint_ids"]
        .as_array()
        .ok_or("缺少 controller_endpoint_ids 数组")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(ctrl_ids.len(), 2);
    assert!(ctrl_ids.contains(&ep_android));
    assert!(ctrl_ids.contains(&ep_ios));

    // 4) 携带 `?include_controllers=true` 时返回全量 3 台设备并携带各自 role；`/auth/me` 计数语义严格对齐。
    let full_list: Value = client
        .get(format!("{base}/api/v1/devices?include_controllers=true"))
        .bearer_auth(&token_alice_mobile)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(full_list["devices"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        full_list["controller_endpoint_ids"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    let me_alice: Value = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(&token_alice_mobile)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me_alice["device_count"], 1);
    assert_eq!(me_alice["controller_count"], 2);

    // 5) 跨账号隔离：Bob 无法看到 Alice 的主机或 controller_endpoint_ids，越权 DELETE/PATCH/heartbeat 一律 404。
    let bob_list: Value = client
        .get(format!("{base}/api/v1/devices?include_controllers=true"))
        .bearer_auth(&token_bob)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(bob_list["devices"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        bob_list["controller_endpoint_ids"].as_array().map(Vec::len),
        Some(0)
    );

    let bob_del = client
        .delete(format!("{base}/api/v1/devices/{ep_android}"))
        .bearer_auth(&token_bob)
        .send()
        .await?;
    assert_eq!(bob_del.status(), StatusCode::NOT_FOUND);

    let bob_hb = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token_bob)
        .json(&json!({ "endpoint_id": ep_android }))
        .send()
        .await?;
    assert_eq!(bob_hb.status(), StatusCode::NOT_FOUND);

    // 6) 移动端标准退出吊销闭环：先 DELETE 解绑该手机 controller，再 logout 吊销手机会话令牌。
    let revoke_android = client
        .delete(format!("{base}/api/v1/devices/{ep_android}"))
        .bearer_auth(&token_alice_mobile)
        .send()
        .await?;
    assert_eq!(revoke_android.status(), StatusCode::OK);

    // 重复删除已吊销节点应返回 404。
    let revoke_again = client
        .delete(format!("{base}/api/v1/devices/{ep_android}"))
        .bearer_auth(&token_alice_mobile)
        .send()
        .await?;
    assert_eq!(revoke_again.status(), StatusCode::NOT_FOUND);

    let logout_mobile = client
        .post(format!("{base}/api/v1/auth/logout"))
        .bearer_auth(&token_alice_mobile)
        .send()
        .await?;
    assert_eq!(logout_mobile.status(), StatusCode::OK);

    // 手机 Token 立即失效（401），而桌面端 Token 仍然有效，且拉取到的 controller_endpoint_ids 已立即剔除该手机！
    let mobile_after_logout = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_alice_mobile)
        .send()
        .await?;
    assert_eq!(mobile_after_logout.status(), StatusCode::UNAUTHORIZED);

    let after_revoke_list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_alice_desktop)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        after_revoke_list["controller_endpoint_ids"],
        json!([ep_ios]),
        "解绑退出的手机必须立即从免 PIN 白名单 controller_endpoint_ids 中移除"
    );

    let me_after: Value = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(&token_alice_desktop)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me_after["device_count"], 1);
    assert_eq!(me_after["controller_count"], 1);

    server.shutdown().await?;
    Ok(())
}
