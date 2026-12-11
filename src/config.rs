//! 服务端启动配置：统一合并 CLI 参数、环境变量与可选 TOML 配置文件并执行启动前强校验。
//!
//! 优先级从高到低：命令行参数 > 环境变量（`NNDESK_SERVER_*`）> TOML 配置文件 > 安全默认值。
//!
//! @author kongweiguang

use std::{fs, net::SocketAddr, path::PathBuf, time::Duration};

use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{domain::IpCidr, error::ServerError};

/// 默认 HTTP API 监听地址。
pub const DEFAULT_HTTP_BIND: &str = "0.0.0.0:21116";
/// 默认内置 Iroh Relay 监听地址。
pub const DEFAULT_RELAY_BIND: &str = "0.0.0.0:3340";
/// 默认内置 Iroh Relay QUIC 地址发现（QAD）UDP 监听地址。
pub const DEFAULT_RELAY_QUIC_BIND: &str = "0.0.0.0:7842";
/// 默认内置 Iroh Relay QUIC 地址发现（QAD）UDP 端口。
pub const DEFAULT_RELAY_QUIC_PORT: u16 = 7842;
/// 默认数据目录（存放 SQLite 数据库文件与自动签发的 QAD 证书）。
pub const DEFAULT_DATA_DIR: &str = "./data";
/// 默认设备在线心跳有效期（秒）。
pub const DEFAULT_HEARTBEAT_TTL_SECS: u64 = 90;
/// 默认会话 Bearer Token 有效期（30 天）。
pub const DEFAULT_SESSION_TTL_SECS: u64 = 30 * 24 * 3600;
/// 最大允许加载的 TOML 配置文件字节数（1 MiB），防止恶意大文件消耗内存。
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// 账号注册准入模式。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RegistrationMode {
    /// 开放自由注册。
    #[default]
    Open,
    /// 关闭注册（仅允许已有账号登录）。
    Closed,
    /// 邀请码注册（必须提供与服务端匹配的 `invite_code`）。
    Invite,
}

impl RegistrationMode {
    /// 返回面向 API 与健康检查的规范化小写字符串。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Invite => "invite",
        }
    }
}

/// 命令行与环境变量参数定义（`clap`）。
#[derive(Clone, Debug, Parser)]
#[command(
    name = "nndesk-server",
    version,
    about = "NNDesk 自托管账号、设备目录与内置 Iroh Relay 中继服务"
)]
pub struct CliArgs {
    /// 可选 TOML 配置文件路径。
    #[arg(long, env = "NNDESK_SERVER_CONFIG")]
    pub config: Option<PathBuf>,

    /// HTTP JSON API 监听地址（默认 0.0.0.0:21116）。
    #[arg(long, env = "NNDESK_SERVER_BIND")]
    pub bind: Option<SocketAddr>,

    /// 数据目录路径，存放 SQLite 数据库（默认 ./data）。
    #[arg(long, env = "NNDESK_SERVER_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// 内置 Iroh Relay 监听地址（默认 0.0.0.0:3340）。
    #[arg(long, env = "NNDESK_SERVER_RELAY_BIND")]
    pub relay_bind: Option<SocketAddr>,

    /// 对外通告的中继地址（如 https://relay.example.com）；未填时按内置中继地址自动推导。
    #[arg(long, env = "NNDESK_SERVER_PUBLIC_RELAY_URL")]
    pub public_relay_url: Option<String>,

    /// 禁用内置 Iroh Relay（仅使用外部独立中继并通过 `--public-relay-url` 通告）。
    #[arg(
        long,
        env = "NNDESK_SERVER_DISABLE_EMBEDDED_RELAY",
        default_value_t = false
    )]
    pub disable_embedded_relay: bool,

    /// 内置 Iroh Relay QUIC 地址发现（QAD）UDP 监听地址（默认 0.0.0.0:7842）。
    #[arg(long, env = "NNDESK_SERVER_RELAY_QUIC_BIND")]
    pub relay_quic_bind: Option<SocketAddr>,

    /// STUN 主 UDP 地址，端口 0 由系统分配。
    #[arg(long, env = "NNDESK_SERVER_STUN_BIND")]
    pub stun_bind: Option<SocketAddr>,

    /// STUN 备用 UDP 地址，用于比较同一客户端的两次映射。
    #[arg(long, env = "NNDESK_SERVER_STUN_ALT_BIND")]
    pub stun_alt_bind: Option<SocketAddr>,

    /// 关闭两个 STUN 监听端口。
    #[arg(long, env = "NNDESK_SERVER_DISABLE_EMBEDDED_STUN", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub disable_embedded_stun: Option<bool>,

    /// 禁用内置 Iroh Relay 的 QUIC/UDP 地址发现（QAD）服务。
    #[arg(
        long,
        env = "NNDESK_SERVER_DISABLE_RELAY_QUIC",
        default_value_t = false
    )]
    pub disable_relay_quic: bool,

    /// 自定义 QUIC QAD 服务使用的 TLS 证书链 PEM 路径（须与 `--relay-tls-key` 成对配置）。
    #[arg(long, env = "NNDESK_SERVER_RELAY_TLS_CERT")]
    pub relay_tls_cert: Option<PathBuf>,

    /// 自定义 QUIC QAD 服务使用的 TLS 私钥 PEM 路径（须与 `--relay-tls-cert` 成对配置）。
    #[arg(long, env = "NNDESK_SERVER_RELAY_TLS_KEY")]
    pub relay_tls_key: Option<PathBuf>,

    /// 账号注册模式：open / closed / invite。
    #[arg(long, env = "NNDESK_SERVER_REGISTRATION_MODE", value_enum)]
    pub registration_mode: Option<RegistrationMode>,

    /// 邀请注册模式（`invite`）下校验的邀请码。
    #[arg(long, env = "NNDESK_SERVER_INVITE_CODE")]
    pub invite_code: Option<String>,

    /// 设备在线判定心跳超时（秒，默认 90）。
    #[arg(long, env = "NNDESK_SERVER_HEARTBEAT_TTL_SECS")]
    pub heartbeat_ttl_secs: Option<u64>,

    /// 登录会话 Token 有效期（秒，默认 2592000 即 30 天）。
    #[arg(long, env = "NNDESK_SERVER_SESSION_TTL_SECS")]
    pub session_ttl_secs: Option<u64>,

    /// 可信反向代理 IP 或 CIDR 列表（可重复传参或逗号分隔），仅命中时信任 `X-Forwarded-For` / `X-Real-IP`。
    #[arg(
        long = "trusted-proxy",
        env = "NNDESK_SERVER_TRUSTED_PROXIES",
        value_delimiter = ','
    )]
    pub trusted_proxies: Vec<IpCidr>,

    /// 零安装 Web 主控端静态文件目录（挂载于 `/web/`；未配置时自动探测 `./web` 与 `../nndesk-web/dist`）。
    #[arg(long, env = "NNDESK_SERVER_WEB_DIR")]
    pub web_dir: Option<PathBuf>,

    /// 允许跨域访问 `/api/v1/*` 的前端源站（如 `https://web.example.com` 或 `*`，可重复传参或逗号分隔）。
    #[arg(
        long = "cors-allow-origin",
        env = "NNDESK_SERVER_CORS_ALLOW_ORIGINS",
        value_delimiter = ','
    )]
    pub cors_allow_origins: Vec<String>,
}

/// 可选 TOML 配置文件结构，全部字段均为可选以便按需覆盖。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub stun_bind: Option<SocketAddr>,
    pub stun_alt_bind: Option<SocketAddr>,
    pub disable_embedded_stun: Option<bool>,
    pub bind: Option<SocketAddr>,
    pub data_dir: Option<PathBuf>,
    pub relay_bind: Option<SocketAddr>,
    pub public_relay_url: Option<String>,
    pub disable_embedded_relay: Option<bool>,
    pub relay_quic_bind: Option<SocketAddr>,
    pub disable_relay_quic: Option<bool>,
    pub relay_tls_cert: Option<PathBuf>,
    pub relay_tls_key: Option<PathBuf>,
    pub registration_mode: Option<RegistrationMode>,
    pub invite_code: Option<String>,
    pub heartbeat_ttl_secs: Option<u64>,
    pub session_ttl_secs: Option<u64>,
    pub trusted_proxies: Option<Vec<IpCidr>>,
    pub web_dir: Option<PathBuf>,
    pub cors_allow_origins: Option<Vec<String>>,
}

/// 经合并与校验后的最终服务端不可变运行配置。
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub stun_bind: SocketAddr,
    pub stun_alt_bind: SocketAddr,
    pub disable_embedded_stun: bool,
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    pub relay_bind: SocketAddr,
    pub public_relay_url: Option<String>,
    pub disable_embedded_relay: bool,
    pub relay_quic_bind: SocketAddr,
    pub disable_relay_quic: bool,
    pub relay_tls_cert: Option<PathBuf>,
    pub relay_tls_key: Option<PathBuf>,
    pub registration_mode: RegistrationMode,
    pub invite_code: Option<String>,
    pub heartbeat_ttl: Duration,
    pub session_ttl: Duration,
    pub trusted_proxies: Vec<IpCidr>,
    pub web_dir: Option<PathBuf>,
    pub cors_allow_origins: Vec<String>,
}

impl Default for ServerConfig {
    /// 默认开启内置发现服务，使客户端可从健康接口取得可用端口。
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([0, 0, 0, 0], 21116)),
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            relay_bind: SocketAddr::from(([0, 0, 0, 0], 3340)),
            stun_bind: SocketAddr::from(([0, 0, 0, 0], 3478)),
            stun_alt_bind: SocketAddr::from(([0, 0, 0, 0], 3479)),
            disable_embedded_stun: false,
            public_relay_url: None,
            disable_embedded_relay: false,
            relay_quic_bind: SocketAddr::from(([0, 0, 0, 0], DEFAULT_RELAY_QUIC_PORT)),
            disable_relay_quic: false,
            relay_tls_cert: None,
            relay_tls_key: None,
            registration_mode: RegistrationMode::Open,
            invite_code: None,
            heartbeat_ttl: Duration::from_secs(DEFAULT_HEARTBEAT_TTL_SECS),
            session_ttl: Duration::from_secs(DEFAULT_SESSION_TTL_SECS),
            trusted_proxies: Vec::new(),
            web_dir: None,
            cors_allow_origins: Vec::new(),
        }
    }
}

impl ServerConfig {
    /// 合并 CLI、环境变量和 TOML 后统一校验，使跨来源配置遵循同一组约束。
    pub fn from_cli(cli: CliArgs) -> Result<Self, ServerError> {
        let file_cfg = match cli.config {
            Some(ref path) => load_file_config(path)?,
            None => FileConfig::default(),
        };

        let defaults = Self::default();
        let bind = cli.bind.or(file_cfg.bind).unwrap_or(defaults.bind);
        let data_dir = cli
            .data_dir
            .or(file_cfg.data_dir)
            .unwrap_or(defaults.data_dir);
        let relay_bind = cli
            .relay_bind
            .or(file_cfg.relay_bind)
            .unwrap_or(defaults.relay_bind);
        let public_relay_url = cli
            .public_relay_url
            .or(file_cfg.public_relay_url)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .map(|value| validate_relay_url_str(&value))
            .transpose()?;
        let disable_embedded_relay =
            cli.disable_embedded_relay || file_cfg.disable_embedded_relay.unwrap_or(false);
        let relay_quic_bind = cli
            .relay_quic_bind
            .or(file_cfg.relay_quic_bind)
            .unwrap_or(defaults.relay_quic_bind);
        let disable_relay_quic =
            cli.disable_relay_quic || file_cfg.disable_relay_quic.unwrap_or(false);
        let relay_tls_cert = cli.relay_tls_cert.or(file_cfg.relay_tls_cert);
        let relay_tls_key = cli.relay_tls_key.or(file_cfg.relay_tls_key);
        let registration_mode = cli
            .registration_mode
            .or(file_cfg.registration_mode)
            .unwrap_or(defaults.registration_mode);
        let invite_code = cli
            .invite_code
            .or(file_cfg.invite_code)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let heartbeat_ttl_secs = cli
            .heartbeat_ttl_secs
            .or(file_cfg.heartbeat_ttl_secs)
            .unwrap_or(DEFAULT_HEARTBEAT_TTL_SECS);
        let session_ttl_secs = cli
            .session_ttl_secs
            .or(file_cfg.session_ttl_secs)
            .unwrap_or(DEFAULT_SESSION_TTL_SECS);
        let trusted_proxies = if !cli.trusted_proxies.is_empty() {
            cli.trusted_proxies
        } else {
            file_cfg.trusted_proxies.unwrap_or_default()
        };
        let web_dir = cli.web_dir.or(file_cfg.web_dir);
        let raw_cors = if !cli.cors_allow_origins.is_empty() {
            cli.cors_allow_origins
        } else {
            file_cfg.cors_allow_origins.unwrap_or_default()
        };
        let cors_allow_origins = normalize_cors_allow_origins(&raw_cors)?;

        let config = Self {
            stun_bind: cli
                .stun_bind
                .or(file_cfg.stun_bind)
                .unwrap_or(defaults.stun_bind),
            stun_alt_bind: cli
                .stun_alt_bind
                .or(file_cfg.stun_alt_bind)
                .unwrap_or(defaults.stun_alt_bind),
            disable_embedded_stun: cli
                .disable_embedded_stun
                .or(file_cfg.disable_embedded_stun)
                .unwrap_or(false),
            bind,
            data_dir,
            relay_bind,
            public_relay_url,
            disable_embedded_relay,
            relay_quic_bind,
            disable_relay_quic,
            relay_tls_cert,
            relay_tls_key,
            registration_mode,
            invite_code,
            heartbeat_ttl: Duration::from_secs(heartbeat_ttl_secs),
            session_ttl: Duration::from_secs(session_ttl_secs),
            trusted_proxies,
            web_dir,
            cors_allow_origins,
        };
        config.validate()?;
        Ok(config)
    }

    /// 提前拒绝互斥配置，保留双端口 0 供系统分别分配空闲端口。
    pub fn validate(&self) -> Result<(), ServerError> {
        if !self.disable_embedded_stun
            && !self.disable_embedded_relay
            && self.stun_bind.port() != 0
            && self.stun_bind == self.stun_alt_bind
        {
            return Err(ServerError::Config(
                "--stun-bind 与 --stun-alt-bind 不能使用相同的固定地址".to_owned(),
            ));
        }
        if let Some(raw_url) = &self.public_relay_url {
            validate_relay_url_str(raw_url)?;
        }
        if self.relay_tls_cert.is_some() != self.relay_tls_key.is_some() {
            return Err(ServerError::Config(
                "自定义 Relay TLS 证书与私钥（--relay-tls-cert / --relay-tls-key）必须成对配置或同时省略"
                    .to_owned(),
            ));
        }
        if self.registration_mode == RegistrationMode::Invite
            && self
                .invite_code
                .as_deref()
                .is_none_or(|code| code.trim().is_empty())
        {
            return Err(ServerError::Config(
                "注册模式为 invite 时必须配置非空 --invite-code".to_owned(),
            ));
        }
        let hb_secs = self.heartbeat_ttl.as_secs();
        if !(1..=86_400).contains(&hb_secs) {
            return Err(ServerError::Config(
                "heartbeat_ttl_secs 必须在 1 到 86400 秒之间".to_owned(),
            ));
        }
        let session_secs = self.session_ttl.as_secs();
        if !(60..=365 * 24 * 3600).contains(&session_secs) {
            return Err(ServerError::Config(
                "session_ttl_secs 必须在 60 秒到 365 天之间".to_owned(),
            ));
        }
        for origin in &self.cors_allow_origins {
            validate_cors_origin_str(origin)?;
        }
        Ok(())
    }

    /// 返回 SQLite 数据库文件路径（`<data_dir>/nndesk-server.db`）。
    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join("nndesk-server.db")
    }
}

/// 读取并解析 TOML 配置文件，限制最大字节数防止异常大文件撑爆内存。
fn load_file_config(path: &PathBuf) -> Result<FileConfig, ServerError> {
    let metadata = fs::metadata(path).map_err(|err| {
        ServerError::Config(format!("无法读取配置文件 `{}`：{err}", path.display()))
    })?;
    if metadata.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ServerError::Config(format!(
            "配置文件 `{}` 超过 1 MiB 大小上限",
            path.display()
        )));
    }
    let content = fs::read_to_string(path).map_err(|err| {
        ServerError::Config(format!("无法读取配置文件 `{}`：{err}", path.display()))
    })?;
    toml::from_str(&content).map_err(|err| {
        ServerError::Config(format!("解析配置文件 `{}` 失败：{err}", path.display()))
    })
}

/// 校验中继 URL 必须为合法的 `http://` 或 `https://` 地址且包含有效主机名。
pub fn validate_relay_url_str(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|err| ServerError::Config(format!("非法中继地址 `{trimmed}`：{err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ServerError::Config(format!(
            "中继地址必须使用 http:// 或 https:// 协议：`{trimmed}`"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(ServerError::Config(format!(
            "中继地址缺少主机名：`{trimmed}`"
        )));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

/// 规范化并去重 CORS 允许源站列表，过滤空项并逐条执行合法性校验。
fn normalize_cors_allow_origins(raw: &[String]) -> Result<Vec<String>, ServerError> {
    let mut normalized = Vec::with_capacity(raw.len());
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let valid = validate_cors_origin_str(trimmed)?;
        if !normalized.contains(&valid) {
            normalized.push(valid);
        }
    }
    Ok(normalized)
}

/// 校验单个 CORS 允许源站：仅允许 `*` 或不带路径/查询串的标准 `http(s)://host[:port]` 源站。
pub fn validate_cors_origin_str(raw: &str) -> Result<String, ServerError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed == "*" {
        return Ok("*".to_owned());
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| ServerError::Config(format!("非法 CORS 允许源站 `{raw}`：{err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ServerError::Config(format!(
            "CORS 允许源站必须为 `*` 或合法 `http(s)://host[:port]`：`{raw}`"
        )));
    }
    if (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(ServerError::Config(format!(
            "CORS 允许源站不能包含路径、查询参数或认证信息：`{raw}`"
        )));
    }
    Ok(parsed.origin().ascii_serialization())
}
