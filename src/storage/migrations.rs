//! SQLite 表结构初始化模块：通过 `PRAGMA user_version` 维护单一规范化 Schema v1。
//!
//! 设计说明：
//! - 预发布阶段收口历史 `V1 -> V2 -> V3` 增量 `ALTER TABLE` 链与启动期全表修复扫描，
//!   统一落到带 `CHECK` 约束的规范化 Schema v1，降低新库初始化与维护复杂度。
//! - 拒绝高于当前服务端支持版本的未来 `user_version`，防止旧版二进制静默损坏新版数据库。
//!
//! @author kongweiguang

use rusqlite::{Connection, TransactionBehavior};

use crate::{error::ServerError, storage::map_sqlite_err};

/// 当前服务端支持的规范化 SQLite Schema 版本号（存储在 `PRAGMA user_version`）。
pub(super) const CURRENT_SCHEMA_VERSION: i64 = 1;

/// 规范化 Schema v1 建表与索引 DDL。
///
/// 约束说明：
/// - `users.disabled` 与 `devices.favorite` 限定为 `0 | 1` 布尔整型；
/// - `devices.role` 限定为 `'host' | 'controller'`；
/// - `idx_sessions_expires_at` 与部分索引 `idx_sessions_revoked_at` 共同支撑
///   `purge_expired_and_revoked_sessions` 的索引加速清理（零全表扫描）。
const SCHEMA_V1_DDL: &str = "
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1))
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_revoked_at ON sessions(revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS devices (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL,
    name TEXT NOT NULL,
    os TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'host' CHECK (role IN ('host', 'controller')),
    favorite INTEGER NOT NULL DEFAULT 0 CHECK (favorite IN (0, 1)),
    wol_mac TEXT,
    wol_broadcast TEXT,
    wol_port INTEGER,
    host_endpoint_id TEXT,
    client_kind TEXT,
    relay_url TEXT,
    direct_addrs_json TEXT NOT NULL DEFAULT '[]',
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, endpoint_id)
);
CREATE INDEX IF NOT EXISTS idx_devices_user_last_seen
    ON devices(user_id, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS unbound_hosts (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL,
    unbound_at TEXT NOT NULL,
    PRIMARY KEY (user_id, endpoint_id)
);
";

/// 原子初始化规范化 Schema v1，并拒绝高于当前服务端版本的未来 `PRAGMA user_version`。
pub(super) fn run_migrations(conn: &mut Connection) -> Result<(), ServerError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;

    let current: i64 = tx
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(map_sqlite_err)?;

    if current > CURRENT_SCHEMA_VERSION {
        return Err(ServerError::Storage(format!(
            "数据库 schema 版本 v{current} 高于当前服务端支持的最高版本 v{CURRENT_SCHEMA_VERSION}"
        )));
    }

    if current < CURRENT_SCHEMA_VERSION {
        tx.execute_batch(SCHEMA_V1_DDL).map_err(map_sqlite_err)?;
        backfill_legacy_devices_columns(&tx)?;
        tx.execute_batch(&format!("PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"))
            .map_err(map_sqlite_err)?;
    }

    tx.commit().map_err(map_sqlite_err)?;
    Ok(())
}

/// 幂等补齐旧版 v1/v2 存量库缺失的 `devices` 列并归一化 WoL 字段约束。
///
/// 旧版服务端将版本号保存在 `schema_migrations` 而非 `PRAGMA user_version`，
/// 从更早版本直升 `user_version = 1` 时 `CREATE TABLE IF NOT EXISTS` 不会为既有表补列。
fn backfill_legacy_devices_columns(tx: &rusqlite::Transaction<'_>) -> Result<(), ServerError> {
    if !table_has_column(tx, "devices", "role")? {
        tx.execute_batch("ALTER TABLE devices ADD COLUMN role TEXT NOT NULL DEFAULT 'host';")
            .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE devices SET role = 'controller'
             WHERE LOWER(os) IN ('android', 'ios') AND role != 'controller'",
            [],
        )
        .map_err(map_sqlite_err)?;
    }
    for (column, definition) in [
        ("wol_port", "INTEGER"),
        ("host_endpoint_id", "TEXT"),
        ("client_kind", "TEXT"),
    ] {
        if !table_has_column(tx, "devices", column)? {
            tx.execute_batch(&format!(
                "ALTER TABLE devices ADD COLUMN {column} {definition};"
            ))
            .map_err(map_sqlite_err)?;
        }
    }
    tx.execute_batch(
        "UPDATE devices
         SET wol_port = 9
         WHERE wol_mac IS NOT NULL AND wol_port IS NULL;
         UPDATE devices
         SET wol_broadcast = NULL, wol_port = NULL
         WHERE wol_mac IS NULL AND (wol_broadcast IS NOT NULL OR wol_port IS NOT NULL);",
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

/// 在迁移事务内通过 `pragma_table_info` 安全检测目标表是否已包含指定列，确保 `ALTER TABLE` 幂等重入。
fn table_has_column(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    column: &str,
) -> Result<bool, ServerError> {
    let exists: i64 = tx
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info(?1) WHERE LOWER(name) = LOWER(?2)
             )",
            rusqlite::params![table, column],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(exists != 0)
}
