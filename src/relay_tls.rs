//! 内置 QUIC 地址发现（QAD）TLS 证书加载与自签发持久化模块。
//!
//! - 当显式配置 `--relay-tls-cert` 与 `--relay-tls-key` 时，加载外部 PEM 证书链与私钥；
//! - 当未配置外部证书时，自动使用 `rcgen` 签发包含回环地址、监听 IP 与 `--public-relay-url` 主机名/IP 的
//!   SAN 证书并持久化至 `<data_dir>/relay-qad-cert.pem` + `relay-qad-key.pem`，若 SAN 变化自动重新签发；
//! - 同时输出公钥证书 PEM，供 `/api/v1/health` 返回给客户端执行精确证书固定校验，绝不跳过 TLS 验证。
//!
//! @author kongweiguang

use std::{
    collections::BTreeSet,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tracing::{info, warn};
use url::Url;
use zeroize::Zeroizing;

use crate::{config::ServerConfig, error::ServerError};

const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;
const AUTO_CERT_FILE: &str = "relay-qad-cert.pem";
const AUTO_KEY_FILE: &str = "relay-qad-key.pem";
const AUTO_SANS_FILE: &str = "relay-qad-sans.txt";

/// 已就绪的 QAD 服务端 TLS 配置与对外通告的公钥证书 PEM。
pub(crate) struct QadTlsMaterial {
    pub server_config: RustlsServerConfig,
    pub cert_pem: String,
}

/// 按服务端配置加载外部 PEM 证书或在 `data_dir` 中加载/自动签发持久化 QAD 证书。
pub(crate) fn load_or_generate_qad_tls(
    config: &ServerConfig,
    normalized_public_url: Option<&str>,
) -> Result<QadTlsMaterial, ServerError> {
    if let (Some(cert_path), Some(key_path)) = (&config.relay_tls_cert, &config.relay_tls_key) {
        return load_custom_pem_pair(cert_path, key_path);
    }

    let expected_sans = collect_qad_sans(config, normalized_public_url);
    let cert_path = config.data_dir.join(AUTO_CERT_FILE);
    let key_path = config.data_dir.join(AUTO_KEY_FILE);
    let sans_path = config.data_dir.join(AUTO_SANS_FILE);

    if let Some(reused) =
        try_load_persisted_auto_cert(&cert_path, &key_path, &sans_path, &expected_sans)
    {
        info!(
            cert = %cert_path.display(),
            san_count = expected_sans.len(),
            "已复用持久化 QUIC QAD 自签名证书"
        );
        return Ok(reused);
    }

    generate_and_persist_auto_cert(
        &config.data_dir,
        &cert_path,
        &key_path,
        &sans_path,
        &expected_sans,
    )
}

/// 加载用户显式指定的外部 PEM 证书链与私钥文件并构造 TLS 1.3 服务端配置。
fn load_custom_pem_pair(cert_path: &Path, key_path: &Path) -> Result<QadTlsMaterial, ServerError> {
    let cert_pem = read_bounded_pem_file(cert_path, "Relay TLS 证书")?;
    let key_pem = Zeroizing::new(read_bounded_pem_file(key_path, "Relay TLS 私钥")?);
    let server_config = build_rustls_server_config(&cert_pem, key_pem.as_str())?;
    info!(
        cert = %cert_path.display(),
        "已加载自定义 QUIC QAD TLS 证书与私钥"
    );
    Ok(QadTlsMaterial {
        server_config,
        cert_pem,
    })
}

/// 尝试复用 `<data_dir>` 中已持久化的自签名 QAD 证书；若 SAN 变更或文件损坏则返回 `None` 触发重签。
fn try_load_persisted_auto_cert(
    cert_path: &Path,
    key_path: &Path,
    sans_path: &Path,
    expected_sans: &[String],
) -> Option<QadTlsMaterial> {
    if !cert_path.exists() || !key_path.exists() || !sans_path.exists() {
        return None;
    }
    let stored_sans = fs::read_to_string(sans_path).ok()?;
    let expected_manifest = format_sans_manifest(expected_sans);
    if stored_sans != expected_manifest {
        info!("检测到 QUIC QAD 证书 SAN 列表已变更，将自动重新签发并覆盖持久化证书");
        return None;
    }
    let cert_pem = read_bounded_pem_file(cert_path, "持久化 QAD 证书").ok()?;
    let key_pem = Zeroizing::new(read_bounded_pem_file(key_path, "持久化 QAD 私钥").ok()?);
    match build_rustls_server_config(&cert_pem, key_pem.as_str()) {
        Ok(server_config) => Some(QadTlsMaterial {
            server_config,
            cert_pem,
        }),
        Err(err) => {
            warn!(error = %err, "持久化 QAD 证书校验失败，将重新签发");
            None
        }
    }
}

/// 使用 `rcgen` 自动生成包含完整回环/监听/公网 SAN 的自签名证书并持久化至 `data_dir`。
fn generate_and_persist_auto_cert(
    data_dir: &Path,
    cert_path: &Path,
    key_path: &Path,
    sans_path: &Path,
    sans: &[String],
) -> Result<QadTlsMaterial, ServerError> {
    fs::create_dir_all(data_dir).map_err(|err| {
        ServerError::Relay(format!(
            "创建 QAD 证书数据目录 `{}` 失败：{err}",
            data_dir.display()
        ))
    })?;

    let mut params = CertificateParams::new(sans.to_vec())
        .map_err(|err| ServerError::Relay(format!("构造 QAD 证书 SAN 参数失败：{err}")))?;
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
    let server_config = build_rustls_server_config(&cert_pem, key_pem.as_str())?;

    write_pem_file(cert_path, cert_pem.as_bytes(), false)?;
    write_pem_file(key_path, key_pem.as_bytes(), true)?;
    write_pem_file(sans_path, format_sans_manifest(sans).as_bytes(), false)?;

    info!(
        cert = %cert_path.display(),
        sans = ?sans,
        "已自动生成并持久化 QUIC QAD 自签名证书"
    );
    Ok(QadTlsMaterial {
        server_config,
        cert_pem,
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

/// 将规范化排序后的 SAN 列表编码为换行清单，便于重启时快速检测 SAN 变更。
fn format_sans_manifest(sans: &[String]) -> String {
    sans.join("\n")
}

/// 从 PEM 文本解析证书链与私钥并构造启用 `ring` 与 TLS 1.3 的 `rustls::ServerConfig`。
fn build_rustls_server_config(
    cert_pem: &str,
    key_pem: &str,
) -> Result<RustlsServerConfig, ServerError> {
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

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| ServerError::Relay(format!("初始化 QAD TLS 协议版本失败：{err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| ServerError::Relay(format!("校验 QAD TLS 证书与私钥匹配失败：{err}")))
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

/// 将证书/私钥/SAN 清单持久化至磁盘，在 Unix 平台对私钥设置 `0600` 权限保护。
fn write_pem_file(path: &Path, bytes: &[u8], restricted_key: bool) -> Result<(), ServerError> {
    let target = PathBuf::from(path);
    fs::write(&target, bytes)
        .map_err(|err| ServerError::Relay(format!("写入 `{}` 失败：{err}", target.display())))?;
    #[cfg(unix)]
    if restricted_key {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(&target, perms).map_err(|err| {
            ServerError::Relay(format!(
                "设置私钥 `{}` 权限 0600 失败：{err}",
                target.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    let _ = restricted_key;
    Ok(())
}
