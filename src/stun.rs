//! 内置双端口 RFC 5389 Binding 服务。两个端口共享同一来源额度，只回送观测到的地址。
//!
//! @author kongweiguang

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use tokio::{net::UdpSocket, task::JoinSet};
use tracing::warn;

use crate::config::ServerConfig;

const COOKIE: [u8; 4] = 0x2112_A442_u32.to_be_bytes();
const HEADER: usize = 20;
const MAX_REQUEST: usize = 548;
const MAX_RESPONSE: usize = 68;
const MAX_IPS: usize = 4096;
const TOKEN_INTERVAL: Duration = Duration::from_millis(50);
const BURST: u32 = 40;

/// 套接字由同一任务持有，确保限流和双端口生命周期一致。
#[derive(Default)]
pub struct EmbeddedStun {
    ports: Option<[u16; 2]>,
    tasks: JoinSet<()>,
}

impl EmbeddedStun {
    /// 两个监听都就绪才发布；可选发现服务绑定失败时仍允许 HTTP 和中继启动。
    pub async fn start(config: &ServerConfig) -> Self {
        let mut service = Self::default();
        if config.disable_embedded_stun || config.disable_embedded_relay {
            return service;
        }
        let pair = async {
            let primary = bind(config.stun_bind).await?;
            let secondary = bind(config.stun_alt_bind).await?;
            let ports = [primary.local_addr()?.port(), secondary.local_addr()?.port()];
            if ports[0] == ports[1] {
                return Err(io::Error::other("健康接口需要两个不同的 STUN 端口"));
            }
            Ok((primary, secondary, ports))
        }
        .await;
        match pair {
            Ok((primary, secondary, ports)) => {
                service.ports = Some(ports);
                service.tasks.spawn(serve(primary, secondary));
            }
            Err(error) => {
                warn!(%error, primary = %config.stun_bind, secondary = %config.stun_alt_bind, "内置 STUN 启动失败")
            }
        }
        service
    }

    /// 顺序始终为主、备，返回系统实际端口以支持临时绑定。
    pub fn ports(&self) -> Option<[u16; 2]> {
        self.ports
    }

    /// 每个数据报独立处理，可直接取消接收并等待任务释放套接字。
    pub async fn shutdown(mut self) {
        if tokio::time::timeout(Duration::from_secs(1), self.tasks.shutdown())
            .await
            .is_err()
        {
            warn!("等待 STUN 套接字释放超时");
        }
    }
}

/// 在交给接收循环前设置平台选项，确保失效对端的 ICMP 通知互不干扰。
async fn bind(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address).await?;
    #[cfg(windows)]
    {
        use std::{os::windows::io::AsRawSocket, ptr};
        use windows_sys::Win32::Networking::WinSock::{
            SIO_UDP_CONNRESET, WSAGetLastError, WSAIoctl,
        };
        let disabled = 0u32;
        let mut returned = 0;
        // SAFETY: 同步调用期间套接字及输入输出变量均有效，不使用重叠 I/O。
        if unsafe {
            WSAIoctl(
                socket.as_raw_socket() as usize,
                SIO_UDP_CONNRESET,
                (&raw const disabled).cast(),
                size_of_val(&disabled) as u32,
                ptr::null_mut(),
                0,
                &raw mut returned,
                ptr::null_mut(),
                None,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
    }
    Ok(socket)
}

/// 用同一个限流表轮询两个套接字，多读一个字节识别被系统截断的超大包。
async fn serve(primary: UdpSocket, secondary: UdpSocket) {
    let mut primary_buf = [0; MAX_REQUEST + 1];
    let mut secondary_buf = [0; MAX_REQUEST + 1];
    let mut limiter = Limiter::default();
    loop {
        let (received, socket, packet) = tokio::select! {
            result = primary.recv_from(&mut primary_buf) => (result, &primary, &primary_buf),
            result = secondary.recv_from(&mut secondary_buf) => (result, &secondary, &secondary_buf),
        };
        let (size, peer) = match received {
            Ok(received) => received,
            #[cfg(windows)]
            Err(err)
                if err.raw_os_error()
                    == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE) =>
            {
                continue;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionRefused
                ) =>
            {
                continue;
            }
            Err(error) => {
                warn!(%error, "STUN 接收失败，稍后重试");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(transaction) = binding_transaction(&packet[..size]) else {
            continue;
        };
        if limiter.allow(peer.ip(), Instant::now()) {
            let mut reply = [0; MAX_RESPONSE];
            let size = encode_response(&mut reply, transaction, peer);
            let _ = socket.send_to(&reply[..size], peer).await;
        }
    }
}

/// 只读取结构完整的 Binding 请求；按四字节对齐跳过未知属性及填充。
fn binding_transaction(packet: &[u8]) -> Option<&[u8; 12]> {
    if !(HEADER..=MAX_REQUEST).contains(&packet.len())
        || packet[..2] != [0, 1]
        || packet[4..8] != COOKIE
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len() - HEADER
    {
        return None;
    }
    let mut attrs = &packet[HEADER..];
    while !attrs.is_empty() {
        let length = u16::from_be_bytes(attrs.get(2..4)?.try_into().ok()?);
        attrs = attrs.get(4 + usize::from(length).next_multiple_of(4)..)?;
    }
    packet[8..HEADER].try_into().ok()
}

/// 两个属性都来自 UDP 源地址，异或掩码依次取 cookie 和事务 ID；响应长度仅取决于地址族。
fn encode_response(
    reply: &mut [u8; MAX_RESPONSE],
    transaction: &[u8; 12],
    peer: SocketAddr,
) -> usize {
    let mut address = [0; 16];
    let (family, ip_len) = match peer.ip().to_canonical() {
        IpAddr::V4(ip) => {
            address[..4].copy_from_slice(&ip.octets());
            (1, 4)
        }
        IpAddr::V6(ip) => {
            address = ip.octets();
            (2, 16)
        }
    };
    let attr_size = 8 + ip_len;
    let body_len = 2 * attr_size;
    reply[..2].copy_from_slice(&0x0101u16.to_be_bytes());
    reply[2..4].copy_from_slice(&(body_len as u16).to_be_bytes());
    reply[4..8].copy_from_slice(&COOKIE);
    reply[8..HEADER].copy_from_slice(transaction);
    for (offset, kind) in [(HEADER, 0x0020u16), (HEADER + attr_size, 0x0001)] {
        let attr = &mut reply[offset..offset + attr_size];
        attr[..2].copy_from_slice(&kind.to_be_bytes());
        attr[2..4].copy_from_slice(&((attr_size - 4) as u16).to_be_bytes());
        attr[5] = family;
        attr[6..8].copy_from_slice(&peer.port().to_be_bytes());
        attr[8..].copy_from_slice(&address[..ip_len]);
        if kind == 0x0020 {
            attr[6] ^= COOKIE[0];
            attr[7] ^= COOKIE[1];
            for (byte, mask) in attr[8..].iter_mut().zip(COOKIE.iter().chain(transaction)) {
                *byte ^= mask;
            }
        }
    }
    HEADER + body_len
}

#[derive(Default)]
struct Limiter {
    full_at: HashMap<IpAddr, Instant>,
    last_sweep: Option<Instant>,
}

impl Limiter {
    /// 以恢复满桶的时刻记录已消费额度；满表时至多每秒回收一次已满桶，保留活跃来源的欠额。
    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let ip = ip.to_canonical();
        if self.full_at.len() == MAX_IPS && !self.full_at.contains_key(&ip) {
            if self
                .last_sweep
                .is_none_or(|last| now - last >= Duration::from_secs(1))
            {
                self.full_at.retain(|_, full| *full > now);
                self.last_sweep = Some(now);
            }
            if self.full_at.len() == MAX_IPS {
                return false;
            }
        }
        let full = self.full_at.entry(ip).or_insert(now);
        let next = (*full).max(now) + TOKEN_INTERVAL;
        if next > now + TOKEN_INTERVAL * BURST {
            return false;
        }
        *full = next;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// 固定时钟精确检查跨地址表示共享的 40 个令牌，以及每 50 毫秒补充一个的边界。
    #[test]
    fn canonical_bucket_refills_one_token_at_a_time() {
        let mut limiter = Limiter::default();
        let now = Instant::now();
        let ip = Ipv4Addr::LOCALHOST;
        for _ in 0..40 {
            assert!(limiter.allow(ip.into(), now));
        }
        let mapped = ip.to_ipv6_mapped().into();
        assert!(!limiter.allow(mapped, now + Duration::from_millis(49)));
        assert!(limiter.allow(mapped, now + Duration::from_millis(50)));
        assert!(!limiter.allow(ip.into(), now + Duration::from_millis(50)));
    }

    /// 满表时拒绝新来源，等桶恢复后再回收，避免伪造来源挤掉仍欠额的桶。
    #[test]
    fn capped_table_reclaims_only_full_buckets() {
        let mut limiter = Limiter::default();
        let now = Instant::now();
        let active = Ipv4Addr::UNSPECIFIED.into();
        for _ in 0..40 {
            assert!(limiter.allow(active, now));
        }
        for index in 1..MAX_IPS {
            assert!(limiter.allow(Ipv4Addr::from(index as u32).into(), now));
        }
        let extra = Ipv4Addr::BROADCAST.into();
        assert!(!limiter.allow(extra, now));
        assert_eq!(limiter.full_at.len(), MAX_IPS);
        let later = now + Duration::from_secs(1);
        assert!(limiter.allow(extra, later));
        assert_eq!(limiter.full_at.len(), 2);
        for _ in 0..20 {
            assert!(limiter.allow(active, later));
        }
        assert!(!limiter.allow(active, later));
    }
}
