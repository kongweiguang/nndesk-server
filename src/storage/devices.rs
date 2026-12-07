//! SQLite 设备目录持久化实现：按 `(user_id, endpoint_id)` 复合主键严格隔离账号归属。
//!
//! @author kongweiguang

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{
    domain::{DeviceOs, DeviceRecord, DeviceRole, resolve_device_role},
    error::ServerError,
    storage::{SqliteStore, map_sqlite_err, parse_rfc3339},
};

/// 账号名下按设备角色分类的统计视图。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UserDeviceCounts {
    /// 可被远控的桌面主机（`role == 'host'`）数量。
    pub host_count: u64,
    /// 纯主控端节点（`role == 'controller'`）数量。
    pub controller_count: u64,
}

/// 注册或刷新设备归属记录所需的输入参数。
#[derive(Clone, Debug)]
pub struct RegisterDeviceInput {
    pub user_id: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub role: DeviceRole,
    pub favorite: Option<bool>,
    pub wol_mac: Option<String>,
    pub wol_broadcast: Option<String>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub now: DateTime<Utc>,
}

/// 心跳续期更新设备在线态与寻址信息所需的输入参数。
#[derive(Clone, Debug)]
pub struct HeartbeatDeviceInput {
    pub user_id: String,
    pub endpoint_id: String,
    pub relay_url: Option<String>,
    pub direct_addrs: Option<Vec<String>>,
    pub now: DateTime<Utc>,
}

/// 设备局部修改参数（仅修改显式传入的字段，未传入保持原值）。
#[derive(Clone, Debug, Default)]
pub struct PatchDeviceInput {
    pub name: Option<String>,
    pub favorite: Option<bool>,
    pub wol_mac: Option<Option<String>>,
    pub wol_broadcast: Option<Option<String>>,
}

impl SqliteStore {
    /// 绑定或更新当前账号下的设备记录（Upsert），并同步刷新最后在线时间、角色与寻址地址。
    ///
    /// 设计约束：在持久化入口再次执行 `resolve_device_role` 领域不变量核验，
    /// 确保任何调用路径都无法将移动端 OS 伪造写入为 `role = 'host'`。
    pub async fn upsert_device(
        &self,
        input: RegisterDeviceInput,
    ) -> Result<DeviceRecord, ServerError> {
        let checked_role = resolve_device_role(input.os, Some(input.role))?;
        let addrs_json = serde_json::to_string(&input.direct_addrs)
            .map_err(|err| ServerError::Internal(format!("序列化直连地址列表失败：{err}")))?;
        let now_str = input.now.to_rfc3339();
        let os_str = input.os.as_str().to_owned();
        let role_str = checked_role.as_str().to_owned();
        let fav_int = input.favorite.map(i64::from);

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let effective_name = match query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
            {
                Some(existing)
                    if is_placeholder_device_name(&input.name)
                        && !is_placeholder_device_name(&existing.name) =>
                {
                    existing.name
                }
                _ => input.name.clone(),
            };
            tx.execute(
                "INSERT INTO devices (
                    user_id, endpoint_id, name, os, role, favorite, wol_mac, wol_broadcast,
                    relay_url, direct_addrs_json, last_seen_at, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, COALESCE(?6, 0), ?7, ?8, ?9, ?10, ?11, ?11, ?11)
                 ON CONFLICT(user_id, endpoint_id) DO UPDATE SET
                    name = excluded.name,
                    os = excluded.os,
                    role = excluded.role,
                    favorite = COALESCE(?6, devices.favorite),
                    wol_mac = COALESCE(excluded.wol_mac, devices.wol_mac),
                    wol_broadcast = COALESCE(excluded.wol_broadcast, devices.wol_broadcast),
                    relay_url = excluded.relay_url,
                    direct_addrs_json = excluded.direct_addrs_json,
                    last_seen_at = excluded.last_seen_at,
                    updated_at = excluded.updated_at",
                params![
                    input.user_id,
                    input.endpoint_id,
                    effective_name,
                    os_str,
                    role_str,
                    fav_int,
                    input.wol_mac,
                    input.wol_broadcast,
                    input.relay_url,
                    addrs_json,
                    now_str,
                ],
            )
            .map_err(map_sqlite_err)?;

            let device = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
                .ok_or_else(|| ServerError::Storage("写入设备后回读记录缺失".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(device)
        })
        .await
    }

    /// 续期指定设备的在线心跳并按需刷新中继与直连地址；跨账号或未注册设备返回 `NotFound`。
    pub async fn heartbeat_device(
        &self,
        input: HeartbeatDeviceInput,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = input.now.to_rfc3339();
        let addrs_json = input
            .direct_addrs
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|err| ServerError::Internal(format!("序列化直连地址列表失败：{err}")))?;

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let Some(mut device) = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
            else {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {}",
                    input.endpoint_id
                )));
            };
            if let Some(relay_url) = input.relay_url {
                device.relay_url = Some(relay_url);
            }
            if let Some(addrs) = input.direct_addrs {
                device.direct_addrs = addrs;
            }
            let effective_json = addrs_json.unwrap_or_else(|| {
                serde_json::to_string(&device.direct_addrs).unwrap_or_else(|_| "[]".to_owned())
            });
            tx.execute(
                "UPDATE devices
                 SET relay_url = ?1, direct_addrs_json = ?2, last_seen_at = ?3, updated_at = ?3
                 WHERE user_id = ?4 AND endpoint_id = ?5",
                params![
                    device.relay_url,
                    effective_json,
                    now_str,
                    input.user_id,
                    input.endpoint_id
                ],
            )
            .map_err(map_sqlite_err)?;
            let updated = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
                .ok_or_else(|| ServerError::Storage("心跳更新后回读设备失败".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    /// 列出指定账号名下的全部设备（含 `Host` 与 `Controller`），按收藏优先、最近活跃倒序、名称与 ID 稳定排序。
    pub async fn list_devices_for_user(
        &self,
        user_id: String,
    ) -> Result<Vec<DeviceRecord>, ServerError> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT user_id, endpoint_id, name, os, role, favorite, wol_mac, wol_broadcast,
                            relay_url, direct_addrs_json, last_seen_at, created_at, updated_at
                     FROM devices
                     WHERE user_id = ?1
                     ORDER BY favorite DESC, last_seen_at DESC, LOWER(name) ASC, endpoint_id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![user_id], row_to_device)
                .map_err(map_sqlite_err)?;
            let mut devices = Vec::new();
            for row in rows {
                devices.push(row.map_err(map_sqlite_err)??);
            }
            Ok(devices)
        })
        .await
    }

    /// 局部更新当前账号下指定设备的名称、收藏态或 WoL 配置；跨账号严格返回 `NotFound`。
    pub async fn patch_device(
        &self,
        user_id: String,
        endpoint_id: String,
        patch: PatchDeviceInput,
        now: DateTime<Utc>,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = now.to_rfc3339();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let Some(mut device) = query_device_in_tx(&tx, &user_id, &endpoint_id)? else {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {endpoint_id}"
                )));
            };
            if let Some(name) = patch.name
                && !(is_placeholder_device_name(&name) && !is_placeholder_device_name(&device.name))
            {
                device.name = name;
            }
            if let Some(favorite) = patch.favorite {
                device.favorite = favorite;
            }
            if let Some(wol_mac) = patch.wol_mac {
                device.wol_mac = wol_mac;
            }
            if let Some(wol_broadcast) = patch.wol_broadcast {
                device.wol_broadcast = wol_broadcast;
            }
            tx.execute(
                "UPDATE devices
                 SET name = ?1, favorite = ?2, wol_mac = ?3, wol_broadcast = ?4, updated_at = ?5
                 WHERE user_id = ?6 AND endpoint_id = ?7",
                params![
                    device.name,
                    i64::from(device.favorite),
                    device.wol_mac,
                    device.wol_broadcast,
                    now_str,
                    user_id,
                    endpoint_id
                ],
            )
            .map_err(map_sqlite_err)?;
            let updated = query_device_in_tx(&tx, &user_id, &endpoint_id)?
                .ok_or_else(|| ServerError::Storage("更新设备后回读失败".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    /// 删除当前账号下指定设备；跨账号或不存在严格返回 `NotFound`。
    pub async fn delete_device(
        &self,
        user_id: String,
        endpoint_id: String,
    ) -> Result<(), ServerError> {
        self.with_conn(move |conn| {
            let affected = conn
                .execute(
                    "DELETE FROM devices WHERE user_id = ?1 AND endpoint_id = ?2",
                    params![user_id, endpoint_id],
                )
                .map_err(map_sqlite_err)?;
            if affected == 0 {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {endpoint_id}"
                )));
            }
            Ok(())
        })
        .await
    }
}

/// 统计指定账号名下 `host` 与 `controller` 两类设备的数量（单条聚合查询避免多次往返）。
pub(super) fn query_user_device_counts(
    conn: &Connection,
    user_id: &str,
) -> Result<UserDeviceCounts, ServerError> {
    let (hosts, controllers): (i64, i64) = conn
        .query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN role = 'host' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN role = 'controller' THEN 1 ELSE 0 END), 0)
             FROM devices
             WHERE user_id = ?1",
            params![user_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(map_sqlite_err)?;
    Ok(UserDeviceCounts {
        host_count: hosts.max(0) as u64,
        controller_count: controllers.max(0) as u64,
    })
}

/// 在事务内按 `(user_id, endpoint_id)` 复合主键读取单条设备记录。
fn query_device_in_tx(
    tx: &Transaction<'_>,
    user_id: &str,
    endpoint_id: &str,
) -> Result<Option<DeviceRecord>, ServerError> {
    tx.query_row(
        "SELECT user_id, endpoint_id, name, os, role, favorite, wol_mac, wol_broadcast,
                relay_url, direct_addrs_json, last_seen_at, created_at, updated_at
         FROM devices
         WHERE user_id = ?1 AND endpoint_id = ?2",
        params![user_id, endpoint_id],
        row_to_device,
    )
    .optional()
    .map_err(map_sqlite_err)?
    .transpose()
}

/// 将 SQLite 行映射为 `DeviceRecord`。
fn row_to_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<DeviceRecord, ServerError>> {
    let user_id: String = row.get(0)?;
    let endpoint_id: String = row.get(1)?;
    let name: String = row.get(2)?;
    let os_raw: String = row.get(3)?;
    let role_raw: String = row.get(4)?;
    let favorite: i64 = row.get(5)?;
    let wol_mac: Option<String> = row.get(6)?;
    let wol_broadcast: Option<String> = row.get(7)?;
    let relay_url: Option<String> = row.get(8)?;
    let direct_addrs_json: String = row.get(9)?;
    let last_seen_raw: String = row.get(10)?;
    let created_raw: String = row.get(11)?;
    let updated_raw: String = row.get(12)?;

    let parsed = (|| -> Result<DeviceRecord, ServerError> {
        let os = DeviceOs::parse(&os_raw)?;
        let role = DeviceRole::parse(&role_raw)?;
        let direct_addrs: Vec<String> = serde_json::from_str(&direct_addrs_json)
            .map_err(|err| ServerError::Storage(format!("解析设备直连地址 JSON 失败：{err}")))?;
        Ok(DeviceRecord {
            user_id,
            endpoint_id,
            name,
            os,
            role,
            favorite: favorite != 0,
            wol_mac,
            wol_broadcast,
            relay_url,
            direct_addrs,
            last_seen_at: parse_rfc3339(&last_seen_raw)?,
            created_at: parse_rfc3339(&created_raw)?,
            updated_at: parse_rfc3339(&updated_raw)?,
        })
    })();
    Ok(parsed)
}

/// 判断服务端收到的设备名是否为默认占位名、截断哈希短码或裸 UUID/长 hex ID，
/// 用于保护云端已有的真实设备名不被旧客户端或裸 ID 收藏的占位名倒退覆盖。
fn is_placeholder_device_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("NNDesk-Host")
        || trimmed.eq_ignore_ascii_case("nnDesk")
        || matches!(
            trimmed,
            "Windows 设备" | "macOS 设备" | "Linux 设备" | "未命名设备"
        )
    {
        return true;
    }
    let split_short = trimmed
        .split_once('…')
        .or_else(|| trimmed.split_once("..."));
    if let Some((head, tail)) = split_short
        && !head.is_empty()
        && !tail.is_empty()
        && head.chars().count() <= 16
        && tail.chars().count() <= 8
        && head.chars().all(|c| c.is_ascii_alphanumeric())
        && tail.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return true;
    }
    if trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        if bytes[8] == b'-'
            && bytes[13] == b'-'
            && bytes[18] == b'-'
            && bytes[23] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    false
}
