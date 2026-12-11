//! 从真实 UDP 与健康端点验证双端口发现契约。
//!
//! @author kongweiguang

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use clap::Parser;
use nndesk_server::{
    RunningServer,
    config::{CliArgs, ServerConfig},
    stun::EmbeddedStun,
};
use tokio::{net::UdpSocket, time::timeout};

const REQUEST: [u8; 20] = [
    0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
];
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// 回环临时端口使并行测试互相隔离。
fn config(ip: IpAddr) -> ServerConfig {
    let addr = SocketAddr::new(ip, 0);
    ServerConfig {
        stun_bind: addr,
        stun_alt_bind: addr,
        bind: addr,
        relay_bind: addr,
        disable_relay_quic: true,
        ..Default::default()
    }
}

/// 同一套接字发送和接收，检查响应来源以及事务标识，防止串包掩盖失败。
async fn probe(client: &UdpSocket, target: SocketAddr, request: &[u8]) -> Vec<u8> {
    client.send_to(request, target).await.unwrap();
    let mut buf = [0; 128];
    let (size, from) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, target);
    assert_eq!(&buf[..2], &[1, 1]);
    assert_eq!(&buf[4..20], &request[4..20]);
    assert_eq!(size, 20 + usize::from(u16::from_be_bytes([buf[2], buf[3]])));
    buf[..size].to_vec()
}

/// 使用独立的整型解码校验两种地址族与两种属性，含带填充的未知属性。
#[tokio::test]
async fn both_ports_return_both_address_attributes() {
    for ip in [LOCAL, IpAddr::V6(Ipv6Addr::LOCALHOST)] {
        let stun = EmbeddedStun::start(&config(ip)).await;
        let ports = stun.ports().unwrap();
        assert_ne!(ports[0], ports[1]);
        let client = UdpSocket::bind((ip, 0)).await.unwrap();
        let mut padded = REQUEST.to_vec();
        padded[3] = 8;
        padded.extend_from_slice(&[0x80, 0xfe, 0, 1, 31, 0, 0, 0]);
        for (port, request) in ports.into_iter().zip([REQUEST.as_slice(), &padded]) {
            let reply = probe(&client, (ip, port).into(), request).await;
            let (family, length) = if ip.is_ipv4() { (1, 8) } else { (2, 20) };
            assert_eq!(reply.len(), 20 + 2 * (length + 4));
            for (attr, kind) in reply[20..].chunks_exact(length + 4).zip([0x20, 1]) {
                assert_eq!(&attr[..6], &[0, kind, 0, length as u8, 0, family]);
                let xor = kind == 0x20;
                let port = u16::from_be_bytes(attr[6..8].try_into().unwrap())
                    ^ if xor { 0x2112 } else { 0 };
                let addr = if family == 1 {
                    let raw = u32::from_be_bytes(attr[8..].try_into().unwrap());
                    IpAddr::V4((raw ^ if xor { 0x2112_a442 } else { 0 }).into())
                } else {
                    let raw = u128::from_be_bytes(attr[8..].try_into().unwrap());
                    let mask = u128::from_be_bytes(REQUEST[4..].try_into().unwrap());
                    IpAddr::V6((raw ^ if xor { mask } else { 0 }).into())
                };
                assert_eq!(SocketAddr::new(addr, port), client.local_addr().unwrap());
            }
        }
        stun.shutdown().await;
    }
}

/// 坏包既不能获得响应，也不能让随后的合法请求失效。
#[tokio::test]
async fn malformed_and_oversize_packets_are_silently_dropped() {
    let stun = EmbeddedStun::start(&config(LOCAL)).await;
    let target = (LOCAL, stun.ports().unwrap()[0]).into();
    let client = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let mut invalid = vec![REQUEST[..19].to_vec()];
    for (index, value) in [(0, 1), (4, 0), (3, 4)] {
        let mut packet = REQUEST.to_vec();
        packet[index] = value;
        invalid.push(packet);
    }
    let mut truncated = REQUEST.to_vec();
    truncated[3] = 4;
    truncated.extend_from_slice(&[0x80, 1, 0, 12]);
    invalid.push(truncated);
    let mut limit = REQUEST.to_vec();
    limit[2..4].copy_from_slice(&528u16.to_be_bytes());
    limit.extend_from_slice(&[0x80, 1, 2, 12]);
    limit.resize(548, 0);
    let mut oversize = limit.clone();
    oversize.resize(4096, 0);
    invalid.push(oversize);
    for packet in invalid {
        client.send_to(&packet, target).await.unwrap();
    }
    assert!(
        timeout(Duration::from_millis(150), client.recv_from(&mut [0; 128]))
            .await
            .is_err()
    );
    assert_eq!(probe(&client, target, &limit).await.len(), 44);
    stun.shutdown().await;
}

/// 跨端口的总突发量受同一额度限制，冷却后再次接受合法请求。
#[tokio::test]
async fn excess_burst_drops_then_refills() {
    let stun = EmbeddedStun::start(&config(LOCAL)).await;
    let ports = stun.ports().unwrap();
    let client = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    for index in 0..80 {
        client
            .send_to(&REQUEST, (LOCAL, ports[index % 2]))
            .await
            .unwrap();
    }
    let mut received = 0;
    while timeout(Duration::from_millis(150), client.recv_from(&mut [0; 128]))
        .await
        .is_ok()
    {
        received += 1;
    }
    assert!((1..80).contains(&received), "received {received}");
    probe(&client, (LOCAL, ports[0]).into(), &REQUEST).await;
    stun.shutdown().await;
}

/// 第二次绑定失败也必须释放第一个套接字，允许随后在同一端口重启。
#[tokio::test]
async fn collision_degrades_and_shutdown_releases_both_sockets() {
    let mut cfg = config(LOCAL);
    let stun = EmbeddedStun::start(&cfg).await;
    let [primary, alt] = stun
        .ports()
        .unwrap()
        .map(|port| SocketAddr::new(LOCAL, port));
    timeout(Duration::from_secs(1), stun.shutdown())
        .await
        .unwrap();
    let occupied = UdpSocket::bind(alt).await.unwrap();
    cfg.stun_bind = primary;
    cfg.stun_alt_bind = alt;
    assert!(EmbeddedStun::start(&cfg).await.ports().is_none());
    let primary_again = UdpSocket::bind(primary).await.unwrap();
    drop((occupied, primary_again));
    let restarted = EmbeddedStun::start(&cfg).await;
    assert_eq!(restarted.ports(), Some([primary.port(), alt.port()]));
    restarted.shutdown().await;
}

/// 从 HTTP 读取发现结果并探测实际端口，验证禁用与占用时均序列化为显式 null。
#[tokio::test]
async fn health_advertises_only_the_live_pair() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let client = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    for (disable_stun, disable_relay, collide) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(LOCAL);
        cfg.data_dir = dir.path().into();
        cfg.disable_embedded_stun = disable_stun;
        cfg.disable_embedded_relay = disable_relay;
        if collide {
            cfg.stun_alt_bind = client.local_addr().unwrap();
        }
        let server = RunningServer::start(cfg).await.unwrap();
        let response: serde_json::Value = http
            .get(format!("{}/api/v1/health", server.http_base_url()))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let ports = response.get("relay_stun_ports").unwrap();
        if disable_stun || disable_relay || collide {
            assert!(ports.is_null());
        } else {
            let ports: [u16; 2] = serde_json::from_value(ports.clone()).unwrap();
            for port in ports {
                probe(&client, (LOCAL, port).into(), &REQUEST).await;
            }
        }
        server.shutdown().await.unwrap();
    }
}

/// 验证 TOML 与 CLI 合并顺序，以及启用、禁用和临时端口的校验边界。
#[test]
fn config_merges_and_validates_stun_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "stun_bind='127.0.0.1:3100'\nstun_alt_bind='127.0.0.1:3100'\ndisable_embedded_stun=true",
    )
    .unwrap();
    let parse = |args: &[&str]| {
        ServerConfig::from_cli(
            CliArgs::try_parse_from(
                ["server", "--config", path.to_str().unwrap()]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
            .unwrap(),
        )
    };
    assert!(parse(&[]).unwrap().disable_embedded_stun);
    assert!(parse(&["--disable-embedded-stun=false"]).is_err());
    let cfg = parse(&[
        "--disable-embedded-stun=false",
        "--stun-bind",
        "127.0.0.1:0",
        "--stun-alt-bind",
        "127.0.0.1:0",
    ])
    .unwrap();
    assert_eq!(cfg.stun_bind, cfg.stun_alt_bind);
    assert_eq!(cfg.stun_bind.port(), 0);
    assert!(
        parse(&["--disable-embedded-stun"])
            .unwrap()
            .disable_embedded_stun
    );
}
