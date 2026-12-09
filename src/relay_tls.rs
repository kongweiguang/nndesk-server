//! 内置 QUIC 地址发现（QAD）TLS 证书加载、显式有效期签发与原子热轮换模块。
//!
//! 关键设计：
//! - 显式配置 `--relay-tls-cert` 与 `--relay-tls-key` 时，加载外部 PEM 证书链与私钥；
//! - 未配置外部证书时，使用 `rcgen` 签发带显式有效期（默认 90 天）的 SAN 自签名证书，并将
//!   `not_after_unix` 与 SAN 清单落盘至 `<data_dir>/relay-qad-meta.json`；
//! - 通过实现 `rustls::server::ResolvesServerCert` 的动态解析器与共享 `Arc<RwLock<Option<String>>>`，
//!   在启动加载与后台巡检发现剩余有效期不足 7 天或已过期时自动重签，同步原子切换 QUIC 握手证书
//!   与 `/api/v1/health` 返回的 `relay_quic_cert_pem`，杜绝过期断连与证书分裂。
//!
//! @author kongweiguang

use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use chrono::{DateTime, Datelike, TimeDelta, Utc};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, date_time_ymd};
use rustls::{
    ServerConfig as RustlsServerConfig,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use url::Url;
use zeroize::Zeroizing;

use crate::{config::ServerConfig, error::ServerError};

const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;
/// 自动签发 QAD 证书的有效期（天）。
pub const AUTO_CERT_VALIDITY_DAYS: i64 = 90;
/// 自动签发 QAD 证书提前续签阈值（剩余不足 7 天或已过期时立即重签）。
pub const AUTO_CERT_RENEW_BEFORE_SECS: i64 = 7 * 24 * 3600;

/// 自动签发 QAD 证书文件名称常量，供测试与运维核查落盘状态。
pub const AUTO_CERT_FILE: &str = "relay-qad-cert.pem";
pub const AUTO_KEY_FILE: &str = "relay-qad-key.pem";
pub const AUTO_SANS_FILE: &str = "relay-qad-sans.txt";
pub const AUTO_META_FILE: &str = "relay-qad-meta.json";

/// 持久化于磁盘的 QAD 自签证书元数据（记录精确到期 Unix 秒级时间戳与 SAN 列表）。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutoCertMetadata {
    pub not_after_unix: i64,
    pub sans: Vec<String>,
}

struct QadCertSnapshot {
    certified_key: Arc<CertifiedKey>,
    cert_pem: String,
    not_after_unix: Option<i64>,
}

impl std::fmt::Debug for QadCertSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QadCertSnapshot")
            .field("not_after_unix", &self.not_after_unix)
            .field("cert_pem_len", &self.cert_pem.len())
            .finish()
    }
}

/// 供 `rustls::ServerConfig` 持有的动态证书解析器：每次 QUIC 握手实时读取最新 `CertifiedKey`。
#[derive(Debug)]
struct DynamicQadCertResolver {
    snapshot: Arc<RwLock<QadCertSnapshot>>,
}

impl ResolvesServerCert for DynamicQadCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let guard = self
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Some(Arc::clone(&guard.certified_key))
    }
}

#[derive(Clone, Debug)]
struct AutoRenewalSpec {
    data_dir: PathBuf,
    expected_sans: Vec<String>,
    validity_days: i64,
    renew_before_secs: i64,
}

/// 运行期 QAD 证书原子热轮换控制器，统一同步 QUIC 握手证书与 `/api/v1/health` 公钥 PEM。
#[derive(Clone)]
pub(crate) struct QadCertRotator {
    snapshot: Arc<RwLock<QadCertSnapshot>>,
    health_cert_pem: Arc<RwLock<Option<String>>>,
    rotate_lock: Arc<Mutex<()>>,
    auto_spec: Option<AutoRenewalSpec>,
}

impl QadCertRotator {
    /// 读取当前生效证书的 PEM 副本。
    pub(crate) fn current_cert_pem(&self) -> String {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cert_pem
            .clone()
    }

    /// 读取当前自动签发证书的到期 Unix 时间戳（外部用户自管证书返回 `None`）。
    pub(crate) fn not_after_unix(&self) -> Option<i64> {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .not_after_unix
    }

    /// 在给定当前时刻检查自动签发 QAD 证书剩余有效期；不足阈值或已过期时重签并原子热切换。
    ///
    /// 返回 `Ok(true)` 表示本次确实完成了重签与切换，`Ok(false)` 表示当前证书仍充足或为外部证书。
    pub(crate) fn check_and_rotate_at(&self, now: DateTime<Utc>) -> Result<bool, ServerError> {
        let Some(spec) = &self.auto_spec else {
            return Ok(false);
        };
        let _rotate_guard = self
            .rotate_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let needs_rotate = {
            let guard = self
                .snapshot
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.not_after_unix {
                Some(not_after) => {
                    is_cert_renewal_due(not_after, now.timestamp(), spec.renew_before_secs)
                }
                None => true,
            }
        };
        if !needs_rotate {
            return Ok(false);
        }

        let issued = generate_and_persist_auto_cert(
            &spec.data_dir,
            &spec.expected_sans,
            now,
            spec.validity_days,
        )?;
        let new_not_after = issued.not_after_unix;
        let new_pem = issued.cert_pem.clone();
        {
            let mut snap_guard = self
                .snapshot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut health_guard = self
                .health_cert_pem
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *snap_guard = issued;
            *health_guard = Some(new_pem);
        }
        info!(
            not_after_unix = ?new_not_after,
            "QUIC QAD 自签名证书已完成原子热轮换并同步更新健康检查 PEM"
        );
        Ok(true)
    }
}

/// 已就绪的 QAD 服务端 TLS 配置与热轮换句柄。
pub(crate) struct QadTlsMaterial {
    pub server_config: RustlsServerConfig,
    pub rotator: QadCertRotator,
}

/// 按服务端配置加载外部 PEM 证书或在 `data_dir` 中加载/自动签发带有效期的 QAD 证书。
pub(crate) fn load_or_generate_qad_tls(
    config: &ServerConfig,
    normalized_public_url: Option<&str>,
    health_cert_pem: Arc<RwLock<Option<String>>>,
) -> Result<QadTlsMaterial, ServerError> {
    load_or_generate_qad_tls_at(config, normalized_public_url, Utc::now(), health_cert_pem)
}

/// 在指定时刻执行 QAD 证书加载、过期判定与必要时的自动重签。
pub(crate) fn load_or_generate_qad_tls_at(
    config: &ServerConfig,
    normalized_public_url: Option<&str>,
    now: DateTime<Utc>,
    health_cert_pem: Arc<RwLock<Option<String>>>,
) -> Result<QadTlsMaterial, ServerError> {
    let (initial_snapshot, auto_spec) = if let (Some(cert_path), Some(key_path)) =
        (&config.relay_tls_cert, &config.relay_tls_key)
    {
        let snap = load_custom_pem_pair(cert_path, key_path)?;
        (snap, None)
    } else {
        let expected_sans = collect_qad_sans(config, normalized_public_url);
        let spec = AutoRenewalSpec {
            data_dir: config.data_dir.clone(),
            expected_sans: expected_sans.clone(),
            validity_days: AUTO_CERT_VALIDITY_DAYS,
            renew_before_secs: AUTO_CERT_RENEW_BEFORE_SECS,
        };
        let snap = match try_load_persisted_auto_cert(
            &config.data_dir,
            &expected_sans,
            now,
            AUTO_CERT_RENEW_BEFORE_SECS,
        ) {
            Some(reused) => {
                info!(
                    cert = %config.data_dir.join(AUTO_CERT_FILE).display(),
                    not_after_unix = ?reused.not_after_unix,
                    san_count = expected_sans.len(),
                    "已复用持久化 QUIC QAD 自签名证书"
                );
                reused
            }
            None => generate_and_persist_auto_cert(
                &config.data_dir,
                &expected_sans,
                now,
                AUTO_CERT_VALIDITY_DAYS,
            )?,
        };
        (snap, Some(spec))
    };

    {
        let mut health_guard = health_cert_pem
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *health_guard = Some(initial_snapshot.cert_pem.clone());
    }

    let snapshot = Arc::new(RwLock::new(initial_snapshot));
    let resolver = Arc::new(DynamicQadCertResolver {
        snapshot: Arc::clone(&snapshot),
    });
    let server_config = build_dynamic_rustls_server_config(resolver)?;

    Ok(QadTlsMaterial {
        server_config,
        rotator: QadCertRotator {
            snapshot,
            health_cert_pem,
            rotate_lock: Arc::new(Mutex::new(())),
            auto_spec,
        },
    })
}

/// 判断给定 `not_after_unix` 在当前时刻是否已过期或剩余有效期低于续签阈值。
pub(crate) fn is_cert_renewal_due(
    not_after_unix: i64,
    now_unix: i64,
    renew_before_secs: i64,
) -> bool {
    not_after_unix.saturating_sub(now_unix) < renew_before_secs
}

/// 加载用户显式指定的外部 PEM 证书链与私钥文件并校验公私钥匹配。
fn load_custom_pem_pair(cert_path: &Path, key_path: &Path) -> Result<QadCertSnapshot, ServerError> {
    let cert_pem = read_bounded_pem_file(cert_path, "Relay TLS 证书")?;
    let key_pem = Zeroizing::new(read_bounded_pem_file(key_path, "Relay TLS 私钥")?);
    let certified_key = build_certified_key(&cert_pem, key_pem.as_str())?;
    info!(
        cert = %cert_path.display(),
        "已加载自定义 QUIC QAD TLS 证书与私钥"
    );
    Ok(QadCertSnapshot {
        certified_key,
        cert_pem,
        not_after_unix: None,
    })
}

/// 尝试复用 `<data_dir>` 中已持久化的自签名 QAD 证书；若 SAN 变更、缺元数据、临期或损坏则返回 `None`。
fn try_load_persisted_auto_cert(
    data_dir: &Path,
    expected_sans: &[String],
    now: DateTime<Utc>,
    renew_before_secs: i64,
) -> Option<QadCertSnapshot> {
    let cert_path = data_dir.join(AUTO_CERT_FILE);
    let key_path = data_dir.join(AUTO_KEY_FILE);
    let meta_path = data_dir.join(AUTO_META_FILE);
    if !cert_path.exists() || !key_path.exists() || !meta_path.exists() {
        return None;
    }

    let meta_raw = fs::read_to_string(&meta_path).ok()?;
    let meta: AutoCertMetadata = match serde_json::from_str(&meta_raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(error = %err, "持久化 QAD 证书元数据损坏，将自动重新签发");
            return None;
        }
    };
    if meta.sans != expected_sans {
        info!("检测到 QUIC QAD 证书 SAN 列表已变更，将自动重新签发并覆盖持久化证书");
        return None;
    }
    if is_cert_renewal_due(meta.not_after_unix, now.timestamp(), renew_before_secs) {
        info!(
            not_after_unix = meta.not_after_unix,
            now_unix = now.timestamp(),
            "检测到 QUIC QAD 证书已过期或剩余有效期不足 7 天，将自动重新签发"
        );
        return None;
    }

    let cert_pem = read_bounded_pem_file(&cert_path, "持久化 QAD 证书").ok()?;
    let key_pem = Zeroizing::new(read_bounded_pem_file(&key_path, "持久化 QAD 私钥").ok()?);
    match build_certified_key(&cert_pem, key_pem.as_str()) {
        Ok(certified_key) => Some(QadCertSnapshot {
            certified_key,
            cert_pem,
            not_after_unix: Some(meta.not_after_unix),
        }),
        Err(err) => {
            warn!(error = %err, "持久化 QAD 证书校验失败，将重新签发");
            None
        }
    }
}

/// 使用 `rcgen` 签发带显式有效期的 SAN 自签名证书，并持久化 PEM 与 `not_after_unix` 元数据。
fn generate_and_persist_auto_cert(
    data_dir: &Path,
    sans: &[String],
    now: DateTime<Utc>,
    validity_days: i64,
) -> Result<QadCertSnapshot, ServerError> {
    fs::create_dir_all(data_dir).map_err(|err| {
        ServerError::Relay(format!(
            "创建 QAD 证书数据目录 `{}` 失败：{err}",
            data_dir.display()
        ))
    })?;

    let not_before_date = (now.min(Utc::now()) - TimeDelta::days(1)).date_naive();
    let not_after_date = (now + TimeDelta::days(validity_days.max(2))).date_naive();
    let not_after_unix = not_after_date
        .and_hms_opt(0, 0, 0)
        .ok_or_else(|| ServerError::Relay("计算 QAD 证书到期时间戳失败".to_owned()))?
        .and_utc()
        .timestamp();

    let mut params = CertificateParams::new(sans.to_vec())
        .map_err(|err| ServerError::Relay(format!("构造 QAD 证书 SAN 参数失败：{err}")))?;
    params.not_before = date_time_ymd(
        not_before_date.year(),
        not_before_date.month() as u8,
        not_before_date.day() as u8,
    );
    params.not_after = date_time_ymd(
        not_after_date.year(),
        not_after_date.month() as u8,
        not_after_date.day() as u8,
    );
    params
        .distinguished_name
        .push(DnType::CommonName, "NNDesk Relay QAD");
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);

    let key_pair = KeyPair::generate()
        .map_err(|err| ServerError::Relay(format!("生成 QAD 证书密钥对失败：{err}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| ServerError::Relay(format!("签发 QAD 自签名证书失败：{err}")))?;

    let cert_pem = cert.pem();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());
    let certified_key = build_certified_key(&cert_pem, key_pem.as_str())?;

    let metadata = AutoCertMetadata {
        not_after_unix,
        sans: sans.to_vec(),
    };
    let meta_json = serde_json::to_vec_pretty(&metadata)
        .map_err(|err| ServerError::Relay(format!("序列化 QAD 证书元数据失败：{err}")))?;

    let cert_path = data_dir.join(AUTO_CERT_FILE);
    let key_path = data_dir.join(AUTO_KEY_FILE);
    let sans_path = data_dir.join(AUTO_SANS_FILE);
    let meta_path = data_dir.join(AUTO_META_FILE);

    write_file_checked(&cert_path, cert_pem.as_bytes(), false)?;
    write_file_checked(&key_path, key_pem.as_bytes(), true)?;
    write_file_checked(&sans_path, sans.join("\n").as_bytes(), false)?;
    write_file_checked(&meta_path, &meta_json, false)?;

    info!(
        cert = %cert_path.display(),
        not_after_unix,
        sans = ?sans,
        "已自动生成并持久化带显式有效期的 QUIC QAD 自签名证书"
    );
    Ok(QadCertSnapshot {
        certified_key,
        cert_pem,
        not_after_unix: Some(not_after_unix),
    })
}

/// 收集并去重排序 QAD 证书所需的全部 SAN（本地回环、监听 IP、对外通告中继主机名/IP）。
pub(crate) fn collect_qad_sans(
    config: &ServerConfig,
    normalized_public_url: Option<&str>,
) -> Vec<String> {
    let mut sans = BTreeSet::new();
    sans.insert("localhost".to_owned());
    sans.insert("127.0.0.1".to_owned());
    sans.insert("::1".to_owned());

    insert_bind_ip(&mut sans, config.relay_quic_bind.ip());
    insert_bind_ip(&mut sans, config.relay_bind.ip());

    if let Some(raw_url) = normalized_public_url
        && let Ok(parsed) = Url::parse(raw_url)
        && let Some(host) = parsed.host_str()
    {
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        if !stripped.is_empty() {
            sans.insert(stripped.to_owned());
        }
    }

    sans.into_iter().collect()
}

/// 当监听地址为具体单播/环回 IP（非 `0.0.0.0` / `::`）时将其纳入 SAN 集合。
fn insert_bind_ip(sans: &mut BTreeSet<String>, ip: IpAddr) {
    if !ip.is_unspecified() {
        sans.insert(ip.to_string());
    }
}

/// 从 PEM 文本解析证书链与私钥并校验匹配关系，构建可动态热切换的 `CertifiedKey`。
fn build_certified_key(cert_pem: &str, key_pem: &str) -> Result<Arc<CertifiedKey>, ServerError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| ServerError::Relay(format!("解析 QAD TLS 证书 PEM 失败：{err}")))?;
    if certs.is_empty() {
        return Err(ServerError::Relay(
            "QAD TLS 证书 PEM 中未包含任何有效证书".to_owned(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|err| ServerError::Relay(format!("解析 QAD TLS 私钥 PEM 失败：{err}")))?;

    let provider = rustls::crypto::ring::default_provider();
    let certified_key = CertifiedKey::from_der(certs, key, &provider)
        .map_err(|err| ServerError::Relay(format!("构造 QAD TLS CertifiedKey 失败：{err}")))?;
    certified_key
        .keys_match()
        .map_err(|err| ServerError::Relay(format!("校验 QAD TLS 证书与私钥匹配失败：{err}")))?;
    Ok(Arc::new(certified_key))
}

/// 使用动态 `ResolvesServerCert` 构造启用 `ring` 与安全默认协议版本的 `rustls::ServerConfig`。
fn build_dynamic_rustls_server_config(
    resolver: Arc<dyn ResolvesServerCert>,
) -> Result<RustlsServerConfig, ServerError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| ServerError::Relay(format!("初始化 QAD TLS 协议版本失败：{err}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver))
}

/// 有界读取磁盘上的 PEM 文本文件（上限 1 MiB），避免异常大文件耗尽内存。
fn read_bounded_pem_file(path: &Path, label: &str) -> Result<String, ServerError> {
    let meta = fs::metadata(path).map_err(|err| {
        ServerError::Relay(format!(
            "读取{label}文件 `{}` 元数据失败：{err}",
            path.display()
        ))
    })?;
    if meta.len() > MAX_PEM_FILE_BYTES {
        return Err(ServerError::Relay(format!(
            "{label}文件 `{}` 超过 1 MiB 上限",
            path.display()
        )));
    }
    fs::read_to_string(path).map_err(|err| {
        ServerError::Relay(format!("读取{label}文件 `{}` 失败：{err}", path.display()))
    })
}

/// 将证书/私钥/元数据以临时文件 + `sync_all` + 原子重命名安全落盘；
/// Unix 平台在创建私钥临时文件瞬间即施加 `0600` 权限，彻底消除先写后 `chmod` 的权限竞态窗口。
fn write_file_checked(path: &Path, bytes: &[u8], restricted_key: bool) -> Result<(), ServerError> {
    let target = PathBuf::from(path);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("qad-file");
    let tmp_path = target.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if restricted_key {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut file = open_opts.open(&tmp_path).map_err(|err| {
        ServerError::Relay(format!("创建临时文件 `{}` 失败：{err}", tmp_path.display()))
    })?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServerError::Relay(format!(
            "写入临时文件 `{}` 失败：{err}",
            tmp_path.display()
        )));
    }
    drop(file);

    #[cfg(unix)]
    if restricted_key {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        if let Err(err) = fs::set_permissions(&tmp_path, perms) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ServerError::Relay(format!(
                "设置私钥 `{}` 权限 0600 失败：{err}",
                tmp_path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = restricted_key;

    if let Err(err) = fs::rename(&tmp_path, &target) {
        // Windows 下若目标已存在，rename 在部分文件系统或锁竞争下可退化重试替换。
        #[cfg(windows)]
        {
            if target.exists() {
                let _ = fs::remove_file(&target);
            }
            if fs::rename(&tmp_path, &target).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(ServerError::Relay(format!(
            "原子替换 `{}` 失败：{err}",
            target.display()
        )));
    }
    Ok(())
}
