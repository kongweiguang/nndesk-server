//! 反代可信客户端 IP 安全提取与同源中继 URL 推导模块。
//!
//! 安全边界：
//! - 仅当直连 TCP 对端地址（`ConnectInfo<SocketAddr>`）命中 `trusted_proxies` CIDR 列表时，
//!   才解析 `X-Forwarded-For`、`X-Real-IP`、`X-Forwarded-Host` 与 `X-Forwarded-Proto` 请求头；
//! - 解析 `X-Forwarded-For` 时严格**从右向左**剥离可信代理 IP 并取首个不可信 IP，
//!   彻底防止直连或反代后端客户端伪造头部绕过限流或污染健康检查返回的中继地址。
//!
//! @author kongweiguang

use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, header::HOST, request::Parts},
};
use url::Url;

use crate::{domain::IpCidr, http::AppState};

/// 经可信代理边界校验后的客户端 IP 提取器（未注入 `ConnectInfo` 时回退为 `"unknown"`）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientIp(pub String);

/// 底层 TCP 直连对端 IP 提取器（未注入 `ConnectInfo` 时返回 `None`，绝不因缺失扩展拒绝请求）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerIp(pub Option<IpAddr>);

impl FromRequestParts<AppState> for PeerIp {
    type Rejection = Infallible;

    /// 从 Axum `ConnectInfo<SocketAddr>` 扩展中安全读取原始 TCP 对端 IP。
    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        Ok(Self(peer_ip))
    }
}

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Infallible;

    /// 根据 `ConnectInfo<SocketAddr>` 与 `config.trusted_proxies` 安全提取真实客户端 IP。
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        let resolved = resolve_client_ip(peer_ip, &parts.headers, &state.config.trusted_proxies);
        Ok(Self(resolved))
    }
}

/// 判断给定 TCP 对端 IP（经 IPv4-mapped IPv6 规范化）是否命中可信代理 CIDR 列表。
pub fn is_trusted_proxy_peer(peer_ip: Option<IpAddr>, trusted_proxies: &[IpCidr]) -> bool {
    let Some(raw_peer) = peer_ip else {
        return false;
    };
    if trusted_proxies.is_empty() {
        return false;
    }
    let peer = raw_peer.to_canonical();
    is_trusted_proxy(peer, trusted_proxies)
}

/// 纯函数：根据 TCP 对端 IP、HTTP 请求头与可信代理 CIDR 列表推导不可伪造的客户端 IP 文本。
///
/// 推导规则：
/// 1. 未取得 TCP 对端 IP 时返回 `"unknown"`；
/// 2. 若 `trusted_proxies` 为空或对端 IP 未命中任何可信代理网段，直接返回规范化后的对端 IP，
///    完全忽略客户端自行伪造的 `X-Forwarded-For` / `X-Real-IP`；
/// 3. 对端命中可信代理时，优先按顺序拼接全部 `X-Forwarded-For` 头并从右向左剥离可信代理，
///    取遇到的第一个非可信代理 IP；若所有条目均为可信代理，则回退取最左侧合法 IP；
/// 4. 若 `X-Forwarded-For` 缺失或无有效 IP，则回退解析 `X-Real-IP`；仍无效时回退对端 IP。
pub fn resolve_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[IpCidr],
) -> String {
    let Some(raw_peer) = peer_ip else {
        return "unknown".to_owned();
    };
    let peer = raw_peer.to_canonical();
    if trusted_proxies.is_empty() || !is_trusted_proxy(peer, trusted_proxies) {
        return peer.to_string();
    }

    if let Some(forwarded_ip) = extract_from_xff(headers, trusted_proxies) {
        return forwarded_ip.to_string();
    }

    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|val| val.to_str().ok())
        .and_then(parse_forwarded_ip_token)
    {
        return real_ip.to_string();
    }

    peer.to_string()
}

/// 根据当前请求 `Host` 与可信反代协议头（`X-Forwarded-Proto` / `X-Forwarded-Host`）推导同源 `/relay` 地址。
///
/// 安全约束：
/// - 仅当 TCP 对端命中 `trusted_proxies` 时才采信 `X-Forwarded-Proto` 与 `X-Forwarded-Host`；
/// - 对非可信直连请求仅读取 HTTP `Host` 头并固定使用 `http://`，严禁被未授权请求头劫持跳转协议或域名；
/// - 严格校验 authority 不含路径、认证信息、空白或控制字符，防止头注入污染健康检查响应。
pub fn derive_same_origin_relay_url(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[IpCidr],
) -> Option<String> {
    let trusted = is_trusted_proxy_peer(peer_ip, trusted_proxies);

    let raw_host = if trusted {
        last_csv_header_token(headers, "x-forwarded-host").or_else(|| {
            headers
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
        })
    } else {
        headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    }?;

    let authority = validate_http_authority(raw_host)?;
    let scheme = if trusted {
        match last_csv_header_token(headers, "x-forwarded-proto")
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("https") => "https",
            _ => "http",
        }
    } else {
        "http"
    };

    Some(format!("{scheme}://{authority}/relay"))
}

/// 判断给定 `http(s)://<authority>/...` 或裸 `authority` 的主机名是否为环回地址（`localhost` / `127.x` / `::1`）。
pub fn is_loopback_url_or_authority(value: &str) -> bool {
    let parsed = if value.contains("://") {
        Url::parse(value).ok()
    } else {
        Url::parse(&format!("http://{value}")).ok()
    };
    let Some(url) = parsed else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    IpAddr::from_str(bare)
        .ok()
        .is_some_and(|ip| ip.to_canonical().is_loopback())
}

/// 提取全部同名请求头中**最右侧**非空逗号分隔片段，与 `X-Forwarded-For` 从右向左语义一致，
/// 防止追加式反代链路下客户端前置伪造的 `X-Forwarded-Host` / `X-Forwarded-Proto` 胜出。
fn last_csv_header_token<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut last = None;
    for header_val in headers.get_all(name) {
        let Ok(raw) = header_val.to_str() else {
            continue;
        };
        for token in raw.split(',') {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                last = Some(trimmed);
            }
        }
    }
    last
}

/// 校验 HTTP `Host` / `X-Forwarded-Host` 仅为合法的 `host[:port]` authority，不含路径、凭据或控制字符。
fn validate_http_authority(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.bytes().any(|b| {
            b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b',')
        })
    {
        return None;
    }
    let parsed = Url::parse(&format!("http://{trimmed}")).ok()?;
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// 从全部 `X-Forwarded-For` 头中从右向左剥离可信代理并提取首个不可信客户端 IP。
fn extract_from_xff(headers: &HeaderMap, trusted_proxies: &[IpCidr]) -> Option<IpAddr> {
    let mut hops: Vec<IpAddr> = Vec::new();
    for header_val in headers.get_all("x-forwarded-for") {
        let Ok(raw) = header_val.to_str() else {
            continue;
        };
        for token in raw.split(',') {
            if let Some(ip) = parse_forwarded_ip_token(token) {
                hops.push(ip);
            }
        }
    }
    if hops.is_empty() {
        return None;
    }

    for &hop in hops.iter().rev() {
        if !is_trusted_proxy(hop, trusted_proxies) {
            return Some(hop);
        }
    }

    hops.first().copied()
}

/// 解析反代头中的单个 IP 片段，兼容裸 IPv4/IPv6、方括号包裹 IPv6 以及附带端口的 `SocketAddr`。
fn parse_forwarded_ip_token(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Some(ip.to_canonical());
    }
    if let Ok(sock) = SocketAddr::from_str(trimmed) {
        return Some(sock.ip().to_canonical());
    }
    let unbracketed = trimmed.trim_start_matches('[').trim_end_matches(']');
    IpAddr::from_str(unbracketed)
        .ok()
        .map(|ip| ip.to_canonical())
}

/// 判断指定规范化 IP 是否命中任一已配置的可信代理 CIDR。
fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpCidr]) -> bool {
    trusted_proxies.iter().any(|cidr| cidr.contains(ip))
}
