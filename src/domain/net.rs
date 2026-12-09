//! 网络地址规范化、Fake-IP/非法直连地址清洗与 CIDR 网段匹配值对象。
//!
//! 集中维护可信反向代理网段匹配（`IpCidr`）与设备直连候选地址清洗（剔除 Clash/Mihomo Fake-IP、
//! TUN IPv6、未指定及多播地址），避免脏地址污染设备簿或导致反代限流绕过。
//!
//! @author kongweiguang

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{domain::MAX_DIRECT_ADDRS, error::ServerError};

/// IPv4/IPv6 无类别域间路由（CIDR）网段值对象，支持单个 IP（自动按 `/32` 或 `/128` 解释）与网段匹配。
///
/// 设计说明：以纯标准库位掩码实现 CIDR 校验与包含判定，避免引入额外外部依赖；
/// 匹配时自动执行 `IpAddr::to_canonical()`，确保双栈套接字上的 IPv4-mapped IPv6（如 `::ffff:127.0.0.1`）
/// 能够正确命中 `127.0.0.1/32`。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// 构造规范化后的 `IpCidr`，自动校验前缀长度上限并将主机位清零。
    pub fn new(ip: IpAddr, prefix_len: u8) -> Result<Self, ServerError> {
        let canonical = ip.to_canonical();
        match canonical {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(ServerError::Config(format!(
                        "IPv4 CIDR 前缀长度 `{prefix_len}` 超出 0..=32 范围"
                    )));
                }
                let masked = Ipv4Addr::from(u32::from(v4) & ipv4_mask(prefix_len));
                Ok(Self {
                    network: IpAddr::V4(masked),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(ServerError::Config(format!(
                        "IPv6 CIDR 前缀长度 `{prefix_len}` 超出 0..=128 范围"
                    )));
                }
                let masked = Ipv6Addr::from(u128::from(v6) & ipv6_mask(prefix_len));
                Ok(Self {
                    network: IpAddr::V6(masked),
                    prefix_len,
                })
            }
        }
    }

    /// 判断给定 IP（自动规范化 IPv4-mapped IPv6）是否落在当前 CIDR 网段内。
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        match (self.network, canonical) {
            (IpAddr::V4(net), IpAddr::V4(target)) => {
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(target) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(target) & mask) == u128::from(net)
            }
            _ => false,
        }
    }

    /// 返回主机位已清零的网络地址。
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    /// 返回前缀位宽（IPv4 为 `0..=32`，IPv6 为 `0..=128`）。
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

impl FromStr for IpCidr {
    type Err = ServerError;

    /// 解析 `IP/PREFIX` 或单个 `IP`（自动视作 `/32` 或 `/128`）为 `IpCidr`。
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ServerError::Config("CIDR 网段不能为空".to_owned()));
        }
        if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
            let ip = IpAddr::from_str(ip_str.trim()).map_err(|err| {
                ServerError::Config(format!("非法 CIDR IP 地址 `{trimmed}`：{err}"))
            })?;
            let prefix_len = prefix_str
                .trim()
                .parse::<u8>()
                .map_err(|_| ServerError::Config(format!("非法 CIDR 前缀长度 `{trimmed}`")))?;
            Self::new(ip, prefix_len)
        } else {
            let ip = IpAddr::from_str(trimmed)
                .map_err(|err| ServerError::Config(format!("非法代理 IP `{trimmed}`：{err}")))?;
            let canonical = ip.to_canonical();
            let prefix_len = match canonical {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Self::new(canonical, prefix_len)
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl Serialize for IpCidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpCidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// 判断直连候选 IP 是否属于应被清洗剔除的污染/无效地址。
///
/// 过滤规则：
/// - 未指定地址（`0.0.0.0` / `::`）与多播地址（`224.0.0.0/4` / `ff00::/8`）；
/// - `198.18.0.0/15`（RFC 2544 基准测试段，Clash/Mihomo/Surge TUN Fake-IP 常用地址池）；
/// - `fdfe:dcba:9876::/48`（常见代理工具 TUN 虚拟网卡 IPv6 段）；
/// - 先执行 `to_canonical()`，避免 `::ffff:198.18.0.1` 等映射形式绕过清洗。
pub fn is_filtered_direct_ip(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if canonical.is_unspecified() || canonical.is_multicast() {
        return true;
    }
    match canonical {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0xfe) == 18
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfdfe && segs[1] == 0xdcba && segs[2] == 0x9876
        }
    }
}

/// 校验、清洗并保序去重直连套接字地址列表。
///
/// 设计约束：
/// - 语法非法的条目直接返回 `400 invalid_input`，阻止恶意脏格式入库；
/// - 语法合法但命中 Fake-IP（`198.18.0.0/15`）、TUN IPv6（`fdfe:dcba:9876::/48`）或未指定/多播的地址
///   会被静默清洗剔除，保障挂代理客户端上报混合候选列表时仍能保留其余真实直连地址。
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
        if is_filtered_direct_ip(parsed.ip()) {
            continue;
        }
        let canonical = parsed.to_string();
        if !normalized.contains(&canonical) {
            normalized.push(canonical);
        }
    }
    Ok(normalized)
}

/// 计算 IPv4 前缀位掩码，安全处理 `prefix_len == 0` 避免移位溢出。
const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

/// 计算 IPv6 前缀位掩码，安全处理 `prefix_len == 0` 避免移位溢出。
const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}
