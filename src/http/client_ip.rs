//! 反代可信客户端 IP 安全提取器。
//!
//! 安全边界：
//! - 仅当直连 TCP 对端地址（`ConnectInfo<SocketAddr>`）命中 `trusted_proxies` CIDR 列表时，
//!   才解析 `X-Forwarded-For` 或 `X-Real-IP` 请求头；
//! - 解析 `X-Forwarded-For` 时严格**从右向左**剥离可信代理 IP 并取首个不可信 IP，
//!   彻底防止直连或反代后端客户端伪造头部绕过登录防爆破限流。
//!
//! @author kongweiguang

use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, request::Parts},
};

use crate::{domain::IpCidr, http::AppState};

/// 经可信代理边界校验后的客户端 IP 提取器（未注入 `ConnectInfo` 时回退为 `"unknown"`）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientIp(pub String);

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
