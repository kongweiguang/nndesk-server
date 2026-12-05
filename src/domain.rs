//! 服务端核心领域模型、输入规范化校验与登录防爆破指数退避限流器。
//!
//! 严禁包含任何 SQLite、HTTP 或 Iroh 运行期耦合，保证所有业务不变量集中校验、可独立测试。
//!
//! @author kongweiguang

use std::{collections::HashMap, net::SocketAddr, str::FromStr, sync::Mutex, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::ServerError;

/// 用户名最小长度。
pub const MIN_USERNAME_LEN: usize = 3;
/// 用户名最大长度。
pub const MAX_USERNAME_LEN: usize = 32;
/// 密码最小长度。
pub const MIN_PASSWORD_LEN: usize = 8;
/// 密码最大长度（字节）。
pub const MAX_PASSWORD_BYTES: usize = 128;
/// 单台设备最多保存的直连候选地址条数，防止恶意超大 JSON 膨胀数据库。
pub const MAX_DIRECT_ADDRS: usize = 32;

const MAX_BRUTE_FORCE_TRACKED_KEYS: usize = 10_000;
const BRUTE_FORCE_FREE_ATTEMPTS: u32 = 5;
const BRUTE_FORCE_BASE_LOCK_SECS: u64 = 15;
const BRUTE_FORCE_MAX_LOCK_SECS: u64 = 900;

/// 规范化后的唯一用户名值对象（3–32 字符，小写 ASCII 字母/数字/`_`/`-`/`.`）。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct Username(String);

impl Username {
    /// 校验并规范化用户名：去除首尾空白并统一转为小写，防止大小写绕过唯一约束。
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        let trimmed = raw.trim();
        if trimmed.len() < MIN_USERNAME_LEN || trimmed.len() > MAX_USERNAME_LEN {
            return Err(ServerError::invalid_input(
                "username",
                format!("用户名长度必须在 {MIN_USERNAME_LEN} 到 {MAX_USERNAME_LEN} 个字符之间"),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        let valid_chars = lower
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
        if !valid_chars || !lower.as_bytes()[0].is_ascii_alphanumeric() {
            return Err(ServerError::invalid_input(
                "username",
                "用户名必须以字母或数字开头，仅允许 ASCII 字母、数字、'_'、'-' 与 '.'",
            ));
        }
        Ok(Self(lower))
    }

    /// 返回规范化后的用户名切片。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 校验账号密码长度边界，拒绝空密码、弱短密码与超长 DoS 输入。
pub fn validate_password(password: &str) -> Result<(), ServerError> {
    let char_count = password.chars().count();
    if char_count < MIN_PASSWORD_LEN {
        return Err(ServerError::invalid_input(
            "password",
            format!("密码长度不能少于 {MIN_PASSWORD_LEN} 个字符"),
        ));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ServerError::invalid_input(
            "password",
            format!("密码不能超过 {MAX_PASSWORD_BYTES} 字节"),
        ));
    }
    Ok(())
}

/// 规范化后的 Iroh `EndpointId` 文本标识（与桌面端 `EndpointIdentity` 规则严格对齐）。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct EndpointIdStr(String);

impl EndpointIdStr {
    /// 校验并规范化 `endpoint_id`：去除首尾空白、统一小写、校验长度与安全字符集。
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        let trimmed = raw.trim();
        if trimmed.len() < 8 || trimmed.len() > 128 {
            return Err(ServerError::invalid_input(
                "endpoint_id",
                "endpoint_id 长度必须在 8 到 128 个字符之间",
            ));
        }
        if !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(ServerError::invalid_input(
                "endpoint_id",
                "endpoint_id 仅允许 ASCII 字母、数字、'-' 与 '_'",
            ));
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// 返回规范化后的字符串切片。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 客户端设备操作系统枚举，序列化采用全小写契约（`windows` / `macos` / `linux` / `android` / `ios`）。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceOs {
    Windows,
    Macos,
    Linux,
    Android,
    Ios,
}

impl DeviceOs {
    /// 返回用于数据库持久化与 API 返回的小写标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Android => "android",
            Self::Ios => "ios",
        }
    }

    /// 判定当前操作系统是否为纯移动端系统（`Android` / `Ios`）。
    ///
    /// 设计约束：移动端在 NNDesk 架构中恒为纯主控端（`accept_incoming = false`），
    /// 不允许暴露被控主机能力，也不得进入旧版桌面端的默认受控主机目录。
    pub const fn is_mobile(self) -> bool {
        matches!(self, Self::Android | Self::Ios)
    }

    /// 根据操作系统推导未显式传入 `role` 时的默认设备角色：移动端默认 `Controller`，桌面端默认 `Host`。
    pub const fn default_role(self) -> DeviceRole {
        if self.is_mobile() {
            DeviceRole::Controller
        } else {
            DeviceRole::Host
        }
    }

    /// 从数据库或文本解析操作系统类型，忽略大小写并拒绝未知值。
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "windows" => Ok(Self::Windows),
            "macos" => Ok(Self::Macos),
            "linux" => Ok(Self::Linux),
            "android" => Ok(Self::Android),
            "ios" => Ok(Self::Ios),
            other => Err(ServerError::invalid_input(
                "os",
                format!(
                    "不支持的操作系统 `{other}`，仅支持 windows / macos / linux / android / ios"
                ),
            )),
        }
    }
}

/// 设备在远程桌面拓扑中的显式角色枚举（序列化全小写 `host` / `controller`）。
///
/// 设计原因：将受控桌面主机（`Host`）与纯主控端（`Controller`，如手机/平板）在领域层显式分离，
/// 既能让默认 `GET /api/v1/devices` 只返回 `Host` 以保护旧版桌面端不被未知移动端 OS 污染，
/// 又能通过 `controller_endpoint_ids` 为同账号主机合成免 PIN 信任白名单。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceRole {
    /// 可被远控的桌面主机（默认角色）。
    #[default]
    Host,
    /// 纯发起远控的主控端节点（如 Android / iOS 手机或纯主控客户端）。
    Controller,
}

impl DeviceRole {
    /// 返回用于 SQLite 存储与 JSON 响应的小写标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Controller => "controller",
        }
    }

    /// 从数据库或请求文本解析设备角色，忽略首尾空白与大小写，拒绝未知角色。
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "host" => Ok(Self::Host),
            "controller" => Ok(Self::Controller),
            other => Err(ServerError::invalid_input(
                "role",
                format!("不支持的设备角色 `{other}`，仅支持 host / controller"),
            )),
        }
    }
}

/// 综合操作系统与可选请求角色解析并校验最终 `DeviceRole`。
///
/// 校验不变量：
/// 1. 未传 `role` 时按 `os.default_role()` 自动推导（桌面端 `Host`，移动端 `Controller`）；
/// 2. 严禁 `Android | Ios` 伪报 `role = "host"`，从根源阻断移动端记录混入默认受控设备簿。
pub fn resolve_device_role(
    os: DeviceOs,
    requested_role: Option<DeviceRole>,
) -> Result<DeviceRole, ServerError> {
    let role = requested_role.unwrap_or_else(|| os.default_role());
    if os.is_mobile() && role == DeviceRole::Host {
        return Err(ServerError::invalid_input(
            "role",
            format!(
                "移动端操作系统 `{}` 仅支持注册为 controller 角色，禁止伪报为受控 host",
                os.as_str()
            ),
        ));
    }
    Ok(role)
}

/// 校验并裁剪设备显示名称（1–64 字符）。
pub fn normalize_device_name(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err(ServerError::invalid_input(
            "name",
            "设备名称长度必须在 1 到 64 个字符之间",
        ));
    }
    Ok(trimmed.to_owned())
}

/// 校验并规范化标准 6 字节以太网 MAC 地址为 `AA:BB:CC:DD:EE:FF` 格式。
pub fn normalize_mac_address(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    let sep = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return Err(ServerError::invalid_input(
            "wol_mac",
            "MAC 地址必须使用 ':' 或 '-' 分隔 6 组十六进制字节",
        ));
    };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 6 {
        return Err(ServerError::invalid_input(
            "wol_mac",
            "MAC 地址必须包含恰好 6 组字节",
        ));
    }
    let mut normalized = Vec::with_capacity(6);
    for part in parts {
        if part.len() != 2 {
            return Err(ServerError::invalid_input(
                "wol_mac",
                "MAC 地址每组必须为两位十六进制字符",
            ));
        }
        let value = u8::from_str_radix(part, 16)
            .map_err(|_| ServerError::invalid_input("wol_mac", "MAC 地址包含非法十六进制字符"))?;
        normalized.push(format!("{value:02X}"));
    }
    Ok(normalized.join(":"))
}

/// 校验可选 WoL 广播地址字符串（长度 1–64 且不含控制字符）。
pub fn normalize_wol_broadcast(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return Err(ServerError::invalid_input(
            "wol_broadcast",
            "WoL 广播地址格式无效",
        ));
    }
    Ok(trimmed.to_owned())
}

/// 校验可选单条中继 URL 格式，允许 `http://` 或 `https://`。
pub fn normalize_optional_relay_url(raw: Option<&str>) -> Result<Option<String>, ServerError> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = Url::parse(value)
        .map_err(|err| ServerError::invalid_input("relay_url", format!("非法中继地址：{err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ServerError::invalid_input(
            "relay_url",
            "relay_url 必须为合法的 http:// 或 https:// 地址",
        ));
    }
    Ok(Some(value.to_owned()))
}

/// 校验并保序去重直连套接字地址列表，强制数量与 `SocketAddr` 语法合法。
pub fn normalize_direct_addrs(addrs: &[String]) -> Result<Vec<String>, ServerError> {
    if addrs.len() > MAX_DIRECT_ADDRS {
        return Err(ServerError::invalid_input(
            "direct_addrs",
            format!("直连地址数量不能超过 {MAX_DIRECT_ADDRS} 条"),
        ));
    }
    let mut normalized = Vec::with_capacity(addrs.len());
    for entry in addrs {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = SocketAddr::from_str(trimmed).map_err(|err| {
            ServerError::invalid_input(
                "direct_addrs",
                format!("非法直连套接字地址 `{trimmed}`：{err}"),
            )
        })?;
        let canonical = parsed.to_string();
        if !normalized.contains(&canonical) {
            normalized.push(canonical);
        }
    }
    Ok(normalized)
}

/// 数据库持久化的账号记录视图。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub created_at: DateTime<Utc>,
    pub disabled: bool,
}

/// 数据库持久化的会话记录视图（仅持有 Token 的 BLAKE3 十六进制摘要）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionRecord {
    pub id: String,
    pub user_id: String,
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// 数据库持久化的设备记录视图，严格归属于单个 `user_id`。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceRecord {
    pub user_id: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub role: DeviceRole,
    pub favorite: bool,
    pub wol_mac: Option<String>,
    pub wol_broadcast: Option<String>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl DeviceRecord {
    /// 根据服务端当前时刻与 `heartbeat_ttl` 判定设备是否在线。
    pub fn is_online(&self, now: DateTime<Utc>, heartbeat_ttl: Duration) -> bool {
        let elapsed = now.signed_duration_since(self.last_seen_at);
        if elapsed.num_seconds() < 0 {
            return true;
        }
        elapsed
            .to_std()
            .is_ok_and(|duration| duration <= heartbeat_ttl)
    }
}

#[derive(Clone, Debug)]
struct LoginAttemptState {
    failures: u32,
    locked_until: Option<DateTime<Utc>>,
    last_attempt_at: DateTime<Utc>,
}

/// 基于 `(username, client_ip)` 的内存登录防爆破指数退避限流器，防止撞库攻击与无界内存膨胀。
#[derive(Debug, Default)]
pub struct LoginRateLimiter {
    entries: Mutex<HashMap<(String, String), LoginAttemptState>>,
}

impl LoginRateLimiter {
    /// 创建空的防爆破限流器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 核验指定 `(username, client_ip)` 当前是否允许尝试登录；处于锁定期返回 `TooManyRequests`。
    pub fn check_allowed(
        &self,
        username: &str,
        client_ip: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        let key = (username.to_ascii_lowercase(), client_ip.to_owned());
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(state) = guard.get(&key)
            && let Some(until) = state.locked_until
        {
            let remaining = until.signed_duration_since(now).num_seconds();
            if remaining > 0 {
                return Err(ServerError::TooManyRequests {
                    retry_after_secs: remaining as u64,
                });
            }
        }
        if guard.len() > MAX_BRUTE_FORCE_TRACKED_KEYS {
            prune_stale_entries(&mut guard, now);
        }
        Ok(())
    }

    /// 记录一次登录失败并在超过免费阈值后施加指数退避锁定（15s → 30s → 60s … 上限 900s）。
    pub fn record_failure(&self, username: &str, client_ip: &str, now: DateTime<Utc>) {
        let key = (username.to_ascii_lowercase(), client_ip.to_owned());
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_BRUTE_FORCE_TRACKED_KEYS && !guard.contains_key(&key) {
            prune_stale_entries(&mut guard, now);
            if guard.len() >= MAX_BRUTE_FORCE_TRACKED_KEYS {
                guard.clear();
            }
        }
        let entry = guard.entry(key).or_insert(LoginAttemptState {
            failures: 0,
            locked_until: None,
            last_attempt_at: now,
        });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_attempt_at = now;
        if entry.failures >= BRUTE_FORCE_FREE_ATTEMPTS {
            let exponent = (entry.failures - BRUTE_FORCE_FREE_ATTEMPTS).min(10);
            let lock_secs = (BRUTE_FORCE_BASE_LOCK_SECS.saturating_mul(1u64 << exponent))
                .min(BRUTE_FORCE_MAX_LOCK_SECS);
            entry.locked_until = Some(now + chrono::TimeDelta::seconds(lock_secs as i64));
        }
    }

    /// 登录成功后立即清除该组合的失败计数。
    pub fn record_success(&self, username: &str, client_ip: &str) {
        let key = (username.to_ascii_lowercase(), client_ip.to_owned());
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&key);
    }
}

/// 清理超过 30 分钟未活跃且未锁定的限流记录，防止长时间运行内存泄漏。
fn prune_stale_entries(
    entries: &mut HashMap<(String, String), LoginAttemptState>,
    now: DateTime<Utc>,
) {
    let cutoff = now - chrono::TimeDelta::minutes(30);
    entries.retain(|_, state| {
        state.locked_until.is_some_and(|until| until > now) || state.last_attempt_at > cutoff
    });
}
