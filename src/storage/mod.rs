//! SQLite 账号、会话与设备归属持久化层（`rusqlite 0.43.0` bundled SQLite + WAL + 外键 + 规范化 Schema v1）。
//!
//! 并发模型：文件型 WAL 数据库采用「1 个写连接互斥锁 + 4 个只读连接池」，
//! 使 `authenticate_session`、`GET /api/v1/devices` 等热路径读取不被写事务 `fsync` 阻塞；
//! `:memory:` / 临时库无法跨连接共享，统一将读取路由回写连接。
//! 所有阻塞型数据库操作均通过 `tokio::task::spawn_blocking` 执行，避免阻塞 Tokio 异步网络线程。
//!
//! @author kongweiguang

mod devices;
mod migrations;

pub use devices::{HeartbeatDeviceInput, PatchDeviceInput, RegisterDeviceInput, UserDeviceCounts};

use std::{
    fs,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{
    Connection, Error as SqliteError, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior,
    params,
};
use tokio::task;
use uuid::Uuid;

use crate::{
    domain::{SessionRecord, UserRecord},
    error::ServerError,
};

/// 文件型 WAL 数据库的只读连接池大小。
///
/// 取舍说明：4 个独立只读连接在并发会话校验与设备列表查询下可充分消除写锁等待，
/// 同时把每实例文件描述符与 SQLite 页缓存开销控制在轻量范围。
const READ_POOL_SIZE: usize = 4;

/// 只读 SQLite 连接池：通过无锁轮询 + `try_lock` 优先避开繁忙槽位，避免引入 `Condvar` 复杂性。
struct ReadPool {
    conns: Box<[Mutex<Connection>]>,
    next_idx: AtomicUsize,
}

impl ReadPool {
    /// 打开 `size` 条独立的 `SQLITE_OPEN_READ_ONLY` 连接，并开启 `query_only` 防止误写。
    ///
    /// 约束说明：仅在路径以 `file:` 开头时启用 `SQLITE_OPEN_URI`，避免含 `#`/`?` 的普通
    /// 文件路径被 SQLite 按 URI 分隔符截断解析。
    fn open(db_path: &Path, size: usize) -> Result<Self, ServerError> {
        let mut conns = Vec::with_capacity(size);
        let mut flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if db_path.to_string_lossy().starts_with("file:") {
            flags |= OpenFlags::SQLITE_OPEN_URI;
        }
        for _ in 0..size {
            let conn = Connection::open_with_flags(db_path, flags).map_err(|err| {
                ServerError::Storage(format!(
                    "打开只读 SQLite 数据库 `{}` 失败：{err}",
                    db_path.display()
                ))
            })?;
            configure_read_connection(&conn)?;
            conns.push(Mutex::new(conn));
        }
        Ok(Self {
            conns: conns.into_boxed_slice(),
            next_idx: AtomicUsize::new(0),
        })
    }

    /// 安全检出一条只读连接；先扫一圈 `try_lock` 挑空闲槽位，全忙时退回起始槽位阻塞等待。
    fn checkout(&self) -> Result<MutexGuard<'_, Connection>, ServerError> {
        let len = self.conns.len();
        let start = self.next_idx.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            match self.conns[idx].try_lock() {
                Ok(guard) => return Ok(guard),
                Err(std::sync::TryLockError::WouldBlock) => continue,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(ServerError::Storage(
                        "SQLite 只读连接互斥锁已损坏".to_owned(),
                    ));
                }
            }
        }
        self.conns[start]
            .lock()
            .map_err(|_| ServerError::Storage("SQLite 只读连接互斥锁已损坏".to_owned()))
    }
}

/// 线程安全、支持读写分离与异步调用的 SQLite 持久化仓库。
#[derive(Clone)]
pub struct SqliteStore {
    writer: Arc<Mutex<Connection>>,
    readers: Option<Arc<ReadPool>>,
}

impl SqliteStore {
    /// 打开或初始化位于 `db_path` 的 SQLite 数据库，开启 WAL、外键约束并初始化 Schema v1。
    ///
    /// 顺序约束：必须先在写连接上完成 WAL 配置与表结构初始化，再创建只读连接池，
    /// 保证数据库文件与 WAL 头已落盘就绪。
    pub fn open(db_path: &Path) -> Result<Self, ServerError> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                ServerError::Storage(format!("创建数据库目录 `{}` 失败：{err}", parent.display()))
            })?;
        }
        let mut conn = Connection::open(db_path).map_err(|err| {
            ServerError::Storage(format!(
                "打开 SQLite 数据库 `{}` 失败：{err}",
                db_path.display()
            ))
        })?;
        configure_writer_connection(&conn)?;
        migrations::run_migrations(&mut conn)?;

        let readers = if is_shared_file_db(db_path) {
            Some(Arc::new(ReadPool::open(db_path, READ_POOL_SIZE)?))
        } else {
            None
        };

        Ok(Self {
            writer: Arc::new(Mutex::new(conn)),
            readers,
        })
    }

    /// 原子创建新用户账号；用户名已存在时返回 `ServerError::Conflict`。
    pub async fn create_user(
        &self,
        username: String,
        password_hash: String,
        now: DateTime<Utc>,
    ) -> Result<UserRecord, ServerError> {
        let user_id = Uuid::new_v4().to_string();
        let created_str = format_utc_rfc3339(now);
        let username_clone = username.clone();
        let password_hash_clone = password_hash.clone();
        let user_id_clone = user_id.clone();

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let res = tx.execute(
                "INSERT INTO users (id, username, password_hash, created_at, disabled)
                 VALUES (?1, ?2, ?3, ?4, 0)",
                params![
                    user_id_clone,
                    username_clone,
                    password_hash_clone,
                    created_str
                ],
            );
            match res {
                Ok(_) => {
                    tx.commit().map_err(map_sqlite_err)?;
                    Ok(())
                }
                Err(SqliteError::SqliteFailure(err, _))
                    if err.code == ErrorCode::ConstraintViolation =>
                {
                    Err(ServerError::Conflict("用户名已被占用".to_owned()))
                }
                Err(err) => Err(map_sqlite_err(err)),
            }
        })
        .await?;

        Ok(UserRecord {
            id: user_id,
            username,
            password_hash,
            created_at: now,
            disabled: false,
        })
    }

    /// 按规范化用户名查询账号记录（走只读连接池）。
    pub async fn find_user_by_username(
        &self,
        username: String,
    ) -> Result<Option<UserRecord>, ServerError> {
        self.with_read_conn(move |conn| {
            conn.query_row(
                "SELECT id, username, password_hash, created_at, disabled
                 FROM users WHERE username = ?1",
                params![username],
                row_to_user,
            )
            .optional()
            .map_err(map_sqlite_err)?
            .transpose()
        })
        .await
    }

    /// 按用户主键查询账号记录及受控主机（`Host`）与主控端（`Controller`）分类数量（走只读连接池）。
    ///
    /// 设计说明：将受控主机数与纯主控端数显式拆分统计，保证 `/api/v1/auth/me` 的 `device_count`
    /// 与默认 `GET /api/v1/devices` 返回的受控主机列表条数严格一致，不被移动端登录节点放大。
    pub async fn get_user_with_device_counts(
        &self,
        user_id: String,
    ) -> Result<Option<(UserRecord, UserDeviceCounts)>, ServerError> {
        self.with_read_conn(move |conn| {
            let Some(user) = conn
                .query_row(
                    "SELECT id, username, password_hash, created_at, disabled
                     FROM users WHERE id = ?1",
                    params![user_id],
                    row_to_user,
                )
                .optional()
                .map_err(map_sqlite_err)?
                .transpose()?
            else {
                return Ok(None);
            };
            let counts = devices::query_user_device_counts(conn, &user.id)?;
            Ok(Some((user, counts)))
        })
        .await
    }

    /// 持久化新会话记录（数据库仅存储 Bearer Token 的 BLAKE3 摘要，绝不存明文）。
    pub async fn create_session(
        &self,
        user_id: String,
        token_hash: String,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<SessionRecord, ServerError> {
        let session_id = Uuid::new_v4().to_string();
        let expires_at = now + chrono::TimeDelta::seconds(ttl.as_secs() as i64);
        let record = SessionRecord {
            id: session_id.clone(),
            user_id: user_id.clone(),
            token_hash: token_hash.clone(),
            created_at: now,
            expires_at,
            revoked_at: None,
        };
        let created_str = format_utc_rfc3339(now);
        let expires_str = format_utc_rfc3339(expires_at);

        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                params![session_id, user_id, token_hash, created_str, expires_str],
            )
            .map_err(map_sqlite_err)?;
            Ok(())
        })
        .await?;

        Ok(record)
    }

    /// 根据 Token BLAKE3 摘要校验当前会话是否有效（未吊销、未过期、所属账号未禁用；走只读连接池）。
    pub async fn authenticate_session(
        &self,
        token_hash: String,
        now: DateTime<Utc>,
    ) -> Result<Option<(SessionRecord, UserRecord)>, ServerError> {
        self.with_read_conn(move |conn| {
            let row_opt = conn
                .query_row(
                    "SELECT s.id, s.user_id, s.token_hash, s.created_at, s.expires_at, s.revoked_at,
                            u.id, u.username, u.password_hash, u.created_at, u.disabled
                     FROM sessions s
                     INNER JOIN users u ON u.id = s.user_id
                     WHERE s.token_hash = ?1",
                    params![token_hash],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, Option<String>>(5)?,
                            row.get::<_, String>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, String>(8)?,
                            row.get::<_, String>(9)?,
                            row.get::<_, i64>(10)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sqlite_err)?;

            let Some((
                s_id,
                s_user_id,
                s_token_hash,
                s_created,
                s_expires,
                s_revoked,
                u_id,
                u_name,
                u_hash,
                u_created,
                u_disabled,
            )) = row_opt
            else {
                return Ok(None);
            };

            let session = SessionRecord {
                id: s_id,
                user_id: s_user_id,
                token_hash: s_token_hash,
                created_at: parse_rfc3339(&s_created)?,
                expires_at: parse_rfc3339(&s_expires)?,
                revoked_at: s_revoked.as_deref().map(parse_rfc3339).transpose()?,
            };
            let user = UserRecord {
                id: u_id,
                username: u_name,
                password_hash: u_hash,
                created_at: parse_rfc3339(&u_created)?,
                disabled: u_disabled != 0,
            };

            if user.disabled || session.revoked_at.is_some() || session.expires_at <= now {
                return Ok(None);
            }
            Ok(Some((session, user)))
        })
        .await
    }

    /// 吊销指定会话令牌（写入 `revoked_at`），使后续携带该 Token 的请求立即失效。
    pub async fn revoke_session(
        &self,
        token_hash: String,
        now: DateTime<Utc>,
    ) -> Result<bool, ServerError> {
        let now_str = format_utc_rfc3339(now);
        self.with_conn(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE sessions SET revoked_at = ?1
                     WHERE token_hash = ?2 AND revoked_at IS NULL",
                    params![now_str, token_hash],
                )
                .map_err(map_sqlite_err)?;
            Ok(affected > 0)
        })
        .await
    }

    /// 清理所有已吊销或已过期会话，返回删除行数。
    ///
    /// 设计说明：
    /// - 所有持久化时间戳统一为定宽 UTC RFC3339（纳秒 + `Z`），字符串比较 `expires_at <= ?1`
    ///   与时间序严格等价，彻底消除旧版 `julianday()` 全表扫描与逐行 Rust `DELETE` 循环。
    /// - SQLite 的 `MULTI-INDEX OR` 优化不会拆分 `IS NOT NULL`，而 `rowid IN (... UNION ...)`
    ///   在无统计信息时可能退化为 `MERGE (UNION)` 双全表扫描；因此在单个 `Immediate` 事务内
    ///   拆为两条各自命中索引的 `DELETE`，保证原子性、零全表扫描、零临时 B 树与精确计数。
    pub async fn purge_expired_and_revoked_sessions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<u64, ServerError> {
        let now_str = format_utc_rfc3339(now);
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let revoked = tx
                .execute("DELETE FROM sessions WHERE revoked_at IS NOT NULL", [])
                .map_err(map_sqlite_err)?;
            let expired = tx
                .execute(
                    "DELETE FROM sessions WHERE expires_at <= ?1",
                    params![now_str],
                )
                .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok((revoked + expired) as u64)
        })
        .await
    }

    /// 统计当前 `sessions` 表中的总行数（走只读连接池），用于长期稳定性验证与清理后观测。
    pub async fn count_sessions(&self) -> Result<u64, ServerError> {
        self.with_read_conn(|conn| {
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0))
                .map_err(map_sqlite_err)?;
            Ok(count.max(0) as u64)
        })
        .await
    }

    /// 统一在阻塞线程池持有写连接互斥锁执行 SQLite 写入或事务。
    pub(super) async fn with_conn<F, R>(&self, work: F) -> Result<R, ServerError>
    where
        F: FnOnce(&mut Connection) -> Result<R, ServerError> + Send + 'static,
        R: Send + 'static,
    {
        let writer = Arc::clone(&self.writer);
        task::spawn_blocking(move || {
            let mut guard = writer
                .lock()
                .map_err(|_| ServerError::Storage("SQLite 写连接互斥锁已损坏".to_owned()))?;
            work(&mut guard)
        })
        .await
        .map_err(|err| ServerError::Internal(format!("SQLite 后台任务异常终止：{err}")))?
    }

    /// 统一在阻塞线程池从只读连接池执行查询；内存库无共享只读连接时自动回落至写连接。
    pub(super) async fn with_read_conn<F, R>(&self, work: F) -> Result<R, ServerError>
    where
        F: FnOnce(&Connection) -> Result<R, ServerError> + Send + 'static,
        R: Send + 'static,
    {
        match &self.readers {
            Some(pool) => {
                let pool = Arc::clone(pool);
                task::spawn_blocking(move || {
                    let guard = pool.checkout()?;
                    work(&guard)
                })
                .await
                .map_err(|err| ServerError::Internal(format!("SQLite 后台任务异常终止：{err}")))?
            }
            None => {
                let writer = Arc::clone(&self.writer);
                task::spawn_blocking(move || {
                    let guard = writer.lock().map_err(|_| {
                        ServerError::Storage("SQLite 写连接互斥锁已损坏".to_owned())
                    })?;
                    work(&guard)
                })
                .await
                .map_err(|err| ServerError::Internal(format!("SQLite 后台任务异常终止：{err}")))?
            }
        }
    }
}

/// 判断路径是否指向可跨只读连接共享的真实 WAL 文件数据库（排除 `:memory:` 与空路径临时库）。
fn is_shared_file_db(db_path: &Path) -> bool {
    let raw = db_path.to_string_lossy();
    !raw.is_empty()
        && raw != ":memory:"
        && !raw.starts_with("file::memory:")
        && !raw.contains("mode=memory")
}

/// 配置写连接级安全与并发参数（WAL 模式、`NORMAL` 同步、外键约束、5 秒忙等待超时）。
fn configure_writer_connection(conn: &Connection) -> Result<(), ServerError> {
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(map_sqlite_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

/// 配置只读连接池参数（5 秒忙等待超时 + `query_only` 只读保护）。
fn configure_read_connection(conn: &Connection) -> Result<(), ServerError> {
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(map_sqlite_err)?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(map_sqlite_err)?;
    Ok(())
}

/// 将 SQLite 行映射为 `UserRecord`。
fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<UserRecord, ServerError>> {
    let id: String = row.get(0)?;
    let username: String = row.get(1)?;
    let password_hash: String = row.get(2)?;
    let created_raw: String = row.get(3)?;
    let disabled: i64 = row.get(4)?;
    Ok(parse_rfc3339(&created_raw).map(|created_at| UserRecord {
        id,
        username,
        password_hash,
        created_at,
        disabled: disabled != 0,
    }))
}

/// 将 UTC 时刻格式化为定宽 RFC3339 字符串（纳秒精度 + `Z` 后缀）。
///
/// 设计说明：统一固定宽度后字典序与时间序严格等价，使 `expires_at <= ?1` 等范围条件
/// 无需包裹 SQLite 日期函数即可命中 `idx_sessions_expires_at` 索引。
pub(super) fn format_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

/// 解析 RFC3339 时间戳为 UTC `DateTime`。
pub(super) fn parse_rfc3339(raw: &str) -> Result<DateTime<Utc>, ServerError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| ServerError::Storage(format!("解析时间戳 `{raw}` 失败：{err}")))
}

/// 将底层 `rusqlite::Error` 统一包装为 `ServerError::Storage`。
pub(super) fn map_sqlite_err(err: SqliteError) -> ServerError {
    ServerError::Storage(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{DeviceOs, DeviceRole};
    use crate::storage::RegisterDeviceInput;
    use tempfile::TempDir;

    /// 验证 `EXPLAIN QUERY PLAN` 在过期条件与组合清理语句下均命中 `idx_sessions_expires_at` 索引，
    /// 防止未来重构意外退回全表扫描。
    #[test]
    fn session_gc_query_plan_uses_expires_at_index() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = SqliteStore::open(&dir.path().join("plan.db"))?;
        let conn = store.writer.lock().map_err(|_| "writer lock poisoned")?;

        let read_plan =
            |sql: &str, args: &[&dyn rusqlite::ToSql]| -> Result<Vec<String>, rusqlite::Error> {
                let mut stmt = conn.prepare(sql)?;
                let rows = stmt.query_map(args, |row| row.get::<_, String>(3))?;
                rows.collect()
            };

        let cutoff = "2027-01-01T00:00:00.000000000Z";
        let expiry_plan = read_plan(
            "EXPLAIN QUERY PLAN DELETE FROM sessions WHERE expires_at <= ?1",
            &[&cutoff],
        )?;
        assert!(
            expiry_plan
                .iter()
                .all(|detail| !detail.contains("SCAN sessions")),
            "expiry delete plan must not full-scan sessions, got: {expiry_plan:?}"
        );
        assert!(
            expiry_plan
                .iter()
                .any(|detail| detail.contains("idx_sessions_expires_at")),
            "expiry delete plan must use idx_sessions_expires_at, got: {expiry_plan:?}"
        );

        let revoked_plan = read_plan(
            "EXPLAIN QUERY PLAN DELETE FROM sessions WHERE revoked_at IS NOT NULL",
            &[],
        )?;
        assert!(
            revoked_plan
                .iter()
                .all(|detail| !detail.contains("SCAN sessions")),
            "revoked delete plan must not full-scan sessions, got: {revoked_plan:?}"
        );
        assert!(
            revoked_plan
                .iter()
                .any(|detail| detail.contains("idx_sessions_revoked_at")),
            "revoked delete plan must use idx_sessions_revoked_at, got: {revoked_plan:?}"
        );
        Ok(())
    }

    /// 验证文件型 WAL 数据库在写连接被长期占用时，只读连接池仍可并发完成会话鉴权与设备列表查询，
    /// 且 `:memory:` 模式能安全回落到写连接完成读写闭环。
    #[tokio::test]
    async fn wal_read_pool_reads_concurrently_while_writer_locked()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let store = SqliteStore::open(&dir.path().join("wal.db"))?;
        assert!(
            store.readers.is_some(),
            "file-backed DB must open read pool"
        );

        let now = Utc::now();
        let user = store
            .create_user("wal_user".to_owned(), "hash".to_owned(), now)
            .await?;
        let token_hash = "tok_hash_wal".to_owned();
        store
            .create_session(
                user.id.clone(),
                token_hash.clone(),
                now,
                Duration::from_secs(3600),
            )
            .await?;
        store
            .upsert_device(RegisterDeviceInput {
                user_id: user.id.clone(),
                endpoint_id: "ep_wal_1".to_owned(),
                name: "WAL Host".to_owned(),
                os: DeviceOs::Windows,
                role: DeviceRole::Host,
                favorite: Some(false),
                wol_mac: None,
                wol_broadcast: None,
                wol_port: None,
                host_endpoint_id: None,
                client_kind: None,
                rebind: false,
                relay_url: None,
                direct_addrs: Vec::new(),
                now,
            })
            .await?;

        // 在独立阻塞线程独占写锁以模拟写事务 fsync，验证读路径不会阻塞在写锁上。
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let writer = Arc::clone(&store.writer);
        let holder = std::thread::spawn(move || -> Result<(), &'static str> {
            let _guard = writer.lock().map_err(|_| "writer lock poisoned")?;
            let _ = locked_tx.send(());
            let _ = release_rx.blocking_recv();
            Ok(())
        });
        locked_rx.await?;
        let (auth_res, list_res) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                store.authenticate_session(token_hash, now),
                store.list_devices_for_user(user.id.clone()),
            )
        })
        .await?;
        assert!(auth_res?.is_some());
        assert_eq!(list_res?.len(), 1);
        let _ = release_tx.send(());
        holder
            .join()
            .map_err(|_| "writer holder thread panicked")??;

        // 验证只读连接确实拒绝写入操作。
        {
            let pool = store.readers.as_ref().ok_or("missing read pool")?;
            let ro_conn = pool.checkout()?;
            assert!(
                ro_conn.execute("DELETE FROM sessions", []).is_err(),
                "read-only pool connection must reject writes"
            );
        }

        // 验证含 `#` 的普通文件路径不会被 SQLite 当作 URI 分隔符解析。
        let hash_store = SqliteStore::open(&dir.path().join("wal#hash.db"))?;
        assert!(hash_store.readers.is_some());
        let hash_user = hash_store
            .create_user("hash_user".to_owned(), "hash".to_owned(), now)
            .await?;
        assert!(
            hash_store
                .find_user_by_username("hash_user".to_owned())
                .await?
                .is_some_and(|u| u.id == hash_user.id)
        );

        // 验证 :memory: 模式安全回落至写连接，读写行为一致。
        let mem = SqliteStore::open(Path::new(":memory:"))?;
        assert!(mem.readers.is_none(), ":memory: must route reads to writer");
        let mem_user = mem
            .create_user("mem_user".to_owned(), "hash".to_owned(), now)
            .await?;
        assert!(
            mem.find_user_by_username("mem_user".to_owned())
                .await?
                .is_some_and(|u| u.id == mem_user.id)
        );
        Ok(())
    }

    /// 验证旧版 v1/v2（`user_version = 0` 且缺 `role`/`wol_port`/`host_endpoint_id`/`client_kind`）
    /// 服务端数据库收敛至规范 Schema v1 时可自动补列、归一化 WoL 约束并正常读取设备列表。
    #[tokio::test]
    async fn migrates_legacy_pre_v1_server_database_missing_columns()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let db_path = dir.path().join("legacy-server.db");
        let now = "2026-12-01T00:00:00Z";
        {
            let conn = Connection::open(&db_path)?;
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                INSERT INTO schema_migrations (version, applied_at) VALUES (1, '2026-12-01T00:00:00Z');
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
                "INSERT INTO users (id, username, password_hash, created_at, disabled)
                 VALUES (?1, ?2, ?3, ?4, 0)",
                rusqlite::params!["u_legacy", "legacy_user", "hash", now],
            )?;
            conn.execute(
                "INSERT INTO devices (user_id, endpoint_id, name, os, favorite, wol_mac, wol_broadcast, last_seen_at, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?7, ?7)",
                rusqlite::params![
                    "u_legacy",
                    "ep_win",
                    "Legacy PC",
                    "windows",
                    "AA:BB:CC:DD:EE:FF",
                    "192.168.1.255",
                    now,
                ],
            )?;
            conn.execute(
                "INSERT INTO devices (user_id, endpoint_id, name, os, favorite, wol_mac, wol_broadcast, last_seen_at, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 0, NULL, ?5, ?6, ?6, ?6)",
                rusqlite::params![
                    "u_legacy",
                    "ep_android",
                    "Legacy Phone",
                    "android",
                    "192.168.1.255",
                    now,
                ],
            )?;
        }

        let store = SqliteStore::open(&db_path)?;
        {
            let conn = store.writer.lock().map_err(|_| "writer lock poisoned")?;
            let user_version: i64 =
                conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
            assert_eq!(user_version, 1);
        }

        let devices = store.list_devices_for_user("u_legacy".to_owned()).await?;
        assert_eq!(devices.len(), 2);
        let win = devices
            .iter()
            .find(|d| d.endpoint_id == "ep_win")
            .ok_or("missing windows device")?;
        assert_eq!(win.role, DeviceRole::Host);
        assert_eq!(win.wol_port, Some(9));
        let phone = devices
            .iter()
            .find(|d| d.endpoint_id == "ep_android")
            .ok_or("missing android device")?;
        assert_eq!(phone.role, DeviceRole::Controller);
        assert_eq!(phone.wol_broadcast, None);
        assert_eq!(phone.wol_port, None);
        Ok(())
    }
}
