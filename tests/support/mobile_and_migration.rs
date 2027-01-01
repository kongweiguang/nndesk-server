//! SQLite 规范化 Schema v1 初始化与 `CHECK` 约束、移动端 `Controller` 默认列表零污染隔离、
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

/// 验证规范化 Schema v1 通过 `PRAGMA user_version = 1` 幂等初始化，
/// 包含 `unbound_hosts` 表、会话清理索引及 `CHECK` 约束，并拒绝高于当前版本的未来 `user_version`。
#[tokio::test]
async fn sqlite_canonical_schema_v1_initializes_idempotently_with_checks()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("nndesk-server.db");

    // 1) 连续两次打开 SqliteStore 验证 Schema v1 初始化与重入幂等性。
    let _store_first = SqliteStore::open(&db_path)?;
    drop(_store_first);
    let _store_second = SqliteStore::open(&db_path)?;
    drop(_store_second);

    {
        let conn = Connection::open(&db_path)?;
        let user_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        assert_eq!(user_version, 1, "初始化后 PRAGMA user_version 必须为 1");

        let has_legacy_table: i64 = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(
            has_legacy_table, 0,
            "规范化 Schema v1 不再创建旧 schema_migrations 表"
        );

        let has_unbound_hosts: i64 = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'unbound_hosts')",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(has_unbound_hosts, 1);

        let columns: Vec<String> = {
            let mut stmt = conn.prepare("SELECT name FROM pragma_table_info('devices')")?;
            stmt.query_map([], |row| row.get(0))?
                .collect::<Result<_, _>>()?
        };
        for column in ["role", "wol_port", "host_endpoint_id", "client_kind"] {
            assert!(columns.iter().any(|name| name == column));
        }

        for index_name in [
            "idx_sessions_user_id",
            "idx_sessions_expires_at",
            "idx_sessions_revoked_at",
            "idx_devices_user_last_seen",
        ] {
            let exists: i64 = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?1)",
                params![index_name],
                |row| row.get(0),
            )?;
            assert_eq!(exists, 1, "缺少必需索引 {index_name}");
        }

        // 校验 CHECK 约束拦截非法布尔值与未知角色。
        assert!(
            conn.execute(
                "INSERT INTO users (id, username, password_hash, created_at, disabled)
                 VALUES ('u-bad', 'bad_user', 'hash', '2026-12-01T00:00:00.000000000Z', 2)",
                [],
            )
            .is_err(),
            "users.disabled CHECK 必须拒绝 0/1 以外的值"
        );
        conn.execute(
            "INSERT INTO users (id, username, password_hash, created_at, disabled)
             VALUES ('u-ok', 'ok_user', 'hash', '2026-12-01T00:00:00.000000000Z', 0)",
            [],
        )?;
        assert!(
            conn.execute(
                "INSERT INTO devices (
                    user_id, endpoint_id, name, os, role, favorite,
                    last_seen_at, created_at, updated_at
                 ) VALUES (
                    'u-ok', 'ep-bad-role', 'Bad', 'windows', 'admin', 0,
                    '2026-12-01T00:00:00.000000000Z', '2026-12-01T00:00:00.000000000Z',
                    '2026-12-01T00:00:00.000000000Z'
                 )",
                [],
            )
            .is_err(),
            "devices.role CHECK 必须拒绝非 host/controller 值"
        );
        assert!(
            conn.execute(
                "INSERT INTO devices (
                    user_id, endpoint_id, name, os, role, favorite,
                    last_seen_at, created_at, updated_at
                 ) VALUES (
                    'u-ok', 'ep-bad-fav', 'Bad', 'windows', 'host', 2,
                    '2026-12-01T00:00:00.000000000Z', '2026-12-01T00:00:00.000000000Z',
                    '2026-12-01T00:00:00.000000000Z'
                 )",
                [],
            )
            .is_err(),
            "devices.favorite CHECK 必须拒绝 0/1 以外的值"
        );

        // 校验持久化时间戳采用定宽 UTC RFC3339（纳秒 + Z）。
        let session_token = "nnds_schema_v1_valid_session_token_0123456789abcdef";
        let session_hash = hash_bearer_token(session_token);
        let now = Utc::now();
        let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let expires_str =
            (now + chrono::TimeDelta::hours(2)).to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        conn.execute(
            "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at, revoked_at)
             VALUES ('s-ok', 'u-ok', ?1, ?2, ?3, NULL)",
            params![session_hash, now_str, expires_str],
        )?;
        conn.execute(
            "INSERT INTO devices (
                user_id, endpoint_id, name, os, role, favorite, wol_mac, wol_broadcast, wol_port,
                relay_url, direct_addrs_json, last_seen_at, created_at, updated_at
             ) VALUES (
                'u-ok', '11111111111111111111111111111111', '办公室台式机', 'windows',
                'host', 1, 'AA:BB:CC:DD:EE:01', '192.168.10.255', 9,
                'https://relay.selfhosted.example', '[\"192.168.10.8:21118\"]', ?1, ?1, ?1
             )",
            params![now_str],
        )?;
    }

    // 2) 启动真实 HTTP 服务并验证已落盘数据可正常鉴权与读取。
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let session_token = "nnds_schema_v1_valid_session_token_0123456789abcdef";

    let me: Value = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(session_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me["username"], "ok_user");
    assert_eq!(me["device_count"], 1);
    assert_eq!(me["controller_count"], 0);

    let list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(session_token)
        .send()
        .await?
        .json()
        .await?;
    let devices = list["devices"].as_array().ok_or("devices 应为数组")?;
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["name"], "办公室台式机");
    assert_eq!(devices[0]["role"], "host");
    assert_eq!(devices[0]["wol_port"], 9);

    server.shutdown().await?;

    // 3) 未来版本保护：若 PRAGMA user_version 高于当前服务端最高版本（如 99），必须拒绝打开防静默损坏。
    let future_dir = TempDir::new()?;
    let future_db = future_dir.path().join("future.db");
    {
        let conn = Connection::open(&future_db)?;
        conn.execute_batch("PRAGMA user_version = 99;")?;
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
        json!({ "endpoint_id": ep_pc, "name": "Host 不能关联主机", "os": "windows", "host_endpoint_id": ep_android }),
        json!({ "endpoint_id": ep_android, "name": "自身关联", "os": "android", "role": "controller", "host_endpoint_id": ep_android }),
        json!({ "endpoint_id": ep_pc, "name": "未知客户端", "os": "windows", "client_kind": "server" }),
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
            "client_kind": "DeSkToP",
            "direct_addrs": ["192.168.1.50:21118"]
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(pc_view["role"], "host");
    assert_eq!(pc_view["os"], "windows");
    assert_eq!(pc_view["client_kind"], "desktop");

    let android_view: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_alice_mobile)
        .json(&json!({
            "endpoint_id": ep_android,
            "name": "Pixel 8",
            "os": "android",
            "host_endpoint_id": ep_pc,
            "client_kind": "MoBiLe"
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(android_view["role"], "controller");
    assert_eq!(android_view["os"], "android");
    assert_eq!(android_view["client_kind"], "mobile");
    assert_eq!(android_view["host_endpoint_id"], ep_pc);

    let ios_view: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_alice_mobile)
        .json(&json!({
            "endpoint_id": ep_ios,
            "name": "iPad Pro",
            "os": "ios",
            "role": "controller",
            "client_kind": "WEB"
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(ios_view["role"], "controller");
    assert_eq!(ios_view["os"], "ios");
    assert_eq!(ios_view["client_kind"], "web");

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
    let listed_android = full_list["devices"]
        .as_array()
        .and_then(|devices| {
            devices
                .iter()
                .find(|device| device["endpoint_id"] == ep_android)
        })
        .ok_or("include_controllers 响应缺少 Android controller")?;
    assert_eq!(listed_android["host_endpoint_id"], ep_pc);
    assert_eq!(listed_android["client_kind"], "mobile");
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

    // Controller 删除不产生 Host tombstone，同一节点可直接重新注册，无需 rebind。
    let android_re_register = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_alice_mobile)
        .json(&json!({
            "endpoint_id": ep_android,
            "name": "Pixel 8",
            "os": "android",
            "role": "controller"
        }))
        .send()
        .await?;
    assert_eq!(android_re_register.status(), StatusCode::OK);

    let revoke_android_again = client
        .delete(format!("{base}/api/v1/devices/{ep_android}"))
        .bearer_auth(&token_alice_mobile)
        .send()
        .await?;
    assert_eq!(revoke_android_again.status(), StatusCode::OK);

    // 重复删除已解绑节点应返回 404。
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

/// 验证重复 `register` 不得覆盖用户通过 `PATCH` 维护的收藏与 WoL 设置，避免旧客户端复活已清除配置。
#[tokio::test]
async fn register_does_not_overwrite_user_owned_favorite_or_wol()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let reg: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "wol_owner", "password": "StrongPassword!111" }))
        .send()
        .await?
        .json()
        .await?;
    let token = reg["token"].as_str().ok_or("缺少注册令牌")?.to_owned();
    let ep = "cccccccccccccccccccccccccccccccc";
    let old_payload = json!({
        "endpoint_id": ep,
        "name": "WoL PC",
        "os": "windows",
        "favorite": true,
        "wol_mac": "aa-bb-cc-dd-ee-ff",
        "wol_broadcast": "192.168.1.255",
        "wol_port": 7
    });

    let created: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token)
        .json(&old_payload)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(created["favorite"], true);
    assert_eq!(created["wol_mac"], "AA:BB:CC:DD:EE:FF");
    assert_eq!(created["wol_broadcast"], "192.168.1.255");
    assert_eq!(created["wol_port"], 7);

    let patched: Value = client
        .patch(format!("{base}/api/v1/devices/{ep}"))
        .bearer_auth(&token)
        .json(&json!({ "favorite": false, "wol_mac": null }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(patched["favorite"], false);
    assert!(patched["wol_mac"].is_null());
    assert!(patched["wol_broadcast"].is_null());
    assert!(patched["wol_port"].is_null());

    let re_registered: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token)
        .json(&old_payload)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        re_registered["favorite"], false,
        "重复注册不得覆盖用户取消收藏"
    );
    assert!(
        re_registered["wol_mac"].is_null(),
        "重复注册不得复活已清除 MAC"
    );
    assert!(
        re_registered["wol_broadcast"].is_null(),
        "重复注册不得复活已清除广播地址"
    );
    assert!(
        re_registered["wol_port"].is_null(),
        "重复注册不得复活已清除端口"
    );

    server.shutdown().await?;
    Ok(())
}

/// 验证首次注册在缺少 WoL MAC 时按整体约束丢弃孤立的广播地址与端口。
#[tokio::test]
async fn register_without_wol_mac_drops_orphan_wol_fields() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let reg: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "orphan_wol", "password": "StrongPassword!111" }))
        .send()
        .await?
        .json()
        .await?;
    let token = reg["token"].as_str().ok_or("缺少注册令牌")?.to_owned();

    let created: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token)
        .json(&json!({
            "endpoint_id": "dddddddddddddddddddddddddddddddd",
            "name": "No MAC PC",
            "os": "windows",
            "wol_mac": null,
            "wol_broadcast": "192.168.1.255",
            "wol_port": 7
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(created["wol_mac"].is_null());
    assert!(created["wol_broadcast"].is_null());
    assert!(created["wol_port"].is_null());

    server.shutdown().await?;
    Ok(())
}

/// 验证删除受控主机时会同步清理关联的桌面伴生 Controller，且不误删移动端主控设备。
#[tokio::test]
async fn delete_host_cascades_linked_desktop_controller_only()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let reg: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "cascade_del", "password": "StrongPassword!111" }))
        .send()
        .await?
        .json()
        .await?;
    let token = reg["token"].as_str().ok_or("缺少注册令牌")?.to_owned();

    let host_ep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let desktop_ctrl_ep = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mobile_ctrl_ep = "cccccccccccccccccccccccccccccccc";

    for body in [
        json!({
            "endpoint_id": host_ep,
            "name": "DESKTOP-L9FG31V",
            "os": "windows",
            "role": "host",
            "client_kind": "desktop"
        }),
        json!({
            "endpoint_id": desktop_ctrl_ep,
            "name": "DESKTOP-L9FG31V",
            "os": "windows",
            "role": "controller",
            "client_kind": "desktop",
            "host_endpoint_id": host_ep
        }),
        json!({
            "endpoint_id": mobile_ctrl_ep,
            "name": "iPhone",
            "os": "ios",
            "role": "controller",
            "client_kind": "mobile",
            "host_endpoint_id": host_ep
        }),
    ] {
        let resp = client
            .post(format!("{base}/api/v1/devices/register"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await?;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    let del_resp = client
        .delete(format!("{base}/api/v1/devices/{host_ep}"))
        .bearer_auth(&token)
        .send()
        .await?;
    assert_eq!(del_resp.status(), reqwest::StatusCode::OK);

    let full_list: Value = client
        .get(format!("{base}/api/v1/devices?include_controllers=true"))
        .bearer_auth(&token)
        .send()
        .await?
        .json()
        .await?;
    let remaining_ids: Vec<&str> = full_list["devices"]
        .as_array()
        .ok_or("缺少 devices 数组")?
        .iter()
        .filter_map(|item| item["endpoint_id"].as_str())
        .collect();
    assert_eq!(remaining_ids, vec![mobile_ctrl_ep]);

    server.shutdown().await?;
    Ok(())
}
