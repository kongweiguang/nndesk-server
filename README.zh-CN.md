<!-- @author kongweiguang -->

<div align="center">
  <img src="docs/assets/nndesk-logo.svg" width="76" height="76" alt="nnDesk Server 图标" />
  <h1>nnDesk Server</h1>
  <p><strong><a href="https://github.com/kongweiguang/nndesk">nnDesk</a> 官方自托管单二进制服务端</strong></p>
  <p>零外置数据库 · 多端账号设备簿 · 内置 Iroh 1.5 中继与 QAD · 同源 Web 静态托管与 `/relay` 网关</p>
  <p><a href="README.md">English</a> · <strong>简体中文</strong></p>
  <p>
    <a href="#核心能力">核心能力</a> ·
    <a href="#快速启动">快速启动</a> ·
    <a href="#配置说明">配置说明</a> ·
    <a href="#https-反向代理部署">生产部署</a> ·
    <a href="#nndesk-产品生态">产品生态</a> ·
    <a href="docs/api.md">API 文档</a>
  </p>
</div>

**nnDesk Server**（`nndesk-server`）是开源远程桌面软件 [**nnDesk**](https://github.com/kongweiguang/nndesk) 的可选自建服务端。编译后仅一个可执行文件，内置 **SQLite** 与 **`iroh-relay`**，无需额外部署数据库或独立中继，即可在自有服务器或内网主机上提供账号管理、桌面/移动端多端设备目录同步与私有加密中继。

## 核心能力

- **账号与安全加固**：`Argon2id v19` 密码哈希、随机 32 字节 `nnds_` Bearer Token（仅落盘 `BLAKE3` 摘要并自动定期回收过期/吊销会话）、命名空间隔离与 IPv6 `/64` 归并的登录/注册防爆破限流（注册重名 `409` 前置校验免扣配额）、`open / closed / invite` 注册模式、可信反向代理 CIDR 白名单（`--trusted-proxy`）与受控 CORS（`--cors-allow-origin`）。
- **多端设备簿与跨端免密信任**：内置 SQLite（bundled WAL + 外键 + schema v2 自动迁移），同时支持桌面受控主机（`role = "host"`）与移动端/浏览器主控设备（`role = "controller"`）；基于 `heartbeat_ttl` 判定在线状态、严格隔离跨账号访问，下发 `controller_endpoint_ids` 实现 `nnDesk`、`nnDesk Web` 与 `nnDesk Mobile` 同账号免密信任，并防止占位名称或短哈希覆盖真实主机名。
- **同源 Web 托管与 `/relay` 代理网关**：通过 `--web-dir` 在 `/web/` 直接托管 [**nnDesk Web**](https://github.com/kongweiguang/nndesk-web) 静态 WASM 包（附严格安全头、`ETag / 304` 与防错配缓存控制），同时在主端口同源反代 `/relay` HTTP 与 WebSocket 流量并清洗伪造反代头，单域名单端口即可 HTTPS 开箱运行。
- **内置 Iroh 1.5 中继与 QAD 证书热轮换**：同时提供 HTTP/WebSocket `/relay`（默认 TCP `:3340`）与 QUIC/UDP 地址发现（`UDP :7842`），协助跨 NAT 客户端完成 P2P 打洞与加密中继兜底；支持自动签发、`0600` 原子落盘并在线热轮换 QAD 证书，客户端按 PEM 证书固定校验。
- **端到端零信任边界**：远程桌面的画面、音频、键鼠、终端与文件全程由客户端通过 Iroh QUIC（TLS 1.3）端到端加密，服务端与中继层**无法解密**任何内容。

> 客户端只需填入服务端地址，即可通过 `GET /api/v1/health` 自动发现 `relay_url`、`relay_quic_port` 与固定证书 `relay_quic_cert_pem`。完整接口契约见 [docs/api.md](docs/api.md)。

> [!IMPORTANT]
> **防火墙要求**：公网部署时，除 HTTP API（默认 TCP `21116`）与 Relay（默认 TCP `3340`）外，**必须放行 UDP `7842`**（或自定义的 `--relay-quic-bind` 端口），否则跨网客户端无法完成 QAD 打洞探测，只能退化为纯中继转发。

## 快速启动

### 方式一：下载预编译二进制

前往 [**GitHub Releases**](https://github.com/kongweiguang/nndesk-server/releases) 直接下载 **Linux (`x86_64`)**、**macOS (`aarch64`)** 或 **Windows (`x86_64`)** 预编译压缩包。

### 方式二：从源码编译

安装仓库锁定的 Rust 工具链（见 [rust-toolchain.toml](rust-toolchain.toml)，Edition `2024` / MSRV `1.98`）：

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server
cargo build --release
```

产物位于 `target/release/nndesk-server`（Windows 为 `target\release\nndesk-server.exe`）。

### 一键启动

```bash
# 邀请码注册 + 内置 Iroh Relay（HTTP :21116 / Relay TCP :3340 / QAD UDP :7842）
./target/release/nndesk-server \
  --bind 0.0.0.0:21116 \
  --relay-bind 0.0.0.0:3340 \
  --relay-quic-bind 0.0.0.0:7842 \
  --public-relay-url https://relay.example.com \
  --data-dir ./data \
  --registration-mode invite \
  --invite-code "CHANGE-ME-SECRET"
```

## 配置说明

支持通过 `--config ./nndesk-server.toml` 加载配置文件，优先级为：**命令行参数 > `NNDESK_SERVER_*` 环境变量 > TOML 文件 > 默认值**。

```toml
bind = "0.0.0.0:21116"
data_dir = "./data"
relay_bind = "0.0.0.0:3340"
relay_quic_bind = "0.0.0.0:7842"
public_relay_url = "https://relay.example.com"
disable_embedded_relay = false
disable_relay_quic = false
# 可选：自定义 QAD 证书链与私钥（留空则在 data_dir 自动签发并持久化）
# relay_tls_cert = "/etc/certs/fullchain.pem"
# relay_tls_key = "/etc/certs/privkey.pem"
registration_mode = "invite"
invite_code = "CHANGE-ME-SECRET"
heartbeat_ttl_secs = 90
session_ttl_secs = 2592000
# 可选：挂载 nnDesk Web 静态包至 /web/，并配置可信反代与受控 CORS
# web_dir = "./nndesk-web"
# trusted_proxies = ["127.0.0.1/32", "::1/128"]
# cors_allow_origins = ["https://web.example.com"]
```

<details>
<summary>查看全部支持的环境变量（<code>NNDESK_SERVER_*</code>）</summary>

- `NNDESK_SERVER_CONFIG`
- `NNDESK_SERVER_BIND`
- `NNDESK_SERVER_DATA_DIR`
- `NNDESK_SERVER_RELAY_BIND`
- `NNDESK_SERVER_RELAY_QUIC_BIND`
- `NNDESK_SERVER_PUBLIC_RELAY_URL`
- `NNDESK_SERVER_DISABLE_EMBEDDED_RELAY`
- `NNDESK_SERVER_DISABLE_RELAY_QUIC`
- `NNDESK_SERVER_RELAY_TLS_CERT`
- `NNDESK_SERVER_RELAY_TLS_KEY`
- `NNDESK_SERVER_REGISTRATION_MODE`
- `NNDESK_SERVER_INVITE_CODE`
- `NNDESK_SERVER_HEARTBEAT_TTL_SECS`
- `NNDESK_SERVER_SESSION_TTL_SECS`
- `NNDESK_SERVER_TRUSTED_PROXIES`
- `NNDESK_SERVER_WEB_DIR`
- `NNDESK_SERVER_CORS_ALLOW_ORIGINS`

</details>

## HTTPS 反向代理部署

服务端默认以纯 HTTP 监听 API（`:21116`）与内置中继（`:3340`），公网推荐前置 Caddy 或 Nginx 统一终止 TLS：

### Caddy（自动签发 HTTPS 证书）

```caddyfile
api.example.com {
    reverse_proxy 127.0.0.1:21116
}

relay.example.com {
    reverse_proxy 127.0.0.1:3340
}
```

<details>
<summary>查看 Nginx 反向代理示例（需为 <code>/relay</code> 开启 WebSocket 升级）</summary>

```nginx
server {
    listen 443 ssl http2;
    server_name api.example.com;

    location / {
        proxy_pass http://127.0.0.1:21116;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}

server {
    listen 443 ssl;
    server_name relay.example.com;

    location / {
        proxy_pass http://127.0.0.1:3340;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 3600s;
    }
}
```

</details>

启动服务端时配置 `--public-relay-url https://relay.example.com`，在 [**nnDesk**](https://github.com/kongweiguang/nndesk) 桌面端或 [**nnDesk Mobile**](https://github.com/kongweiguang/nndesk-mobile) 移动端填写 `https://api.example.com` 即可完成登录、设备同步与私有中继接入。

## 开发与验证

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
```

## nnDesk 产品生态

| 仓库 | 定位 |
| --- | --- |
| [**kongweiguang/nndesk**](https://github.com/kongweiguang/nndesk) | 桌面客户端（主控 + 被控）与无头被控服务 `nndesk-host`（Windows / macOS / Linux） |
| [**kongweiguang/nndesk-web**](https://github.com/kongweiguang/nndesk-web) | 官方零安装浏览器纯主控端（纯 Rust/WASM + WebRTC P2P + WebCodecs 硬解） |
| [**kongweiguang/nndesk-mobile**](https://github.com/kongweiguang/nndesk-mobile) | 官方原生移动端纯主控客户端（Android Jetpack Compose / iOS &amp; iPadOS SwiftUI） |
| [**kongweiguang/nndesk-server**](https://github.com/kongweiguang/nndesk-server) | 单二进制自建服务端（SQLite 账号/多端设备簿、内置 Iroh 1.5 加密中继、UDP QAD 与 `/web` 静态托管） |

## 开源协议

nnDesk Server 使用 **GPL-3.0-or-later** 协议开源。详见 [LICENSE](LICENSE)、桌面端 [nnDesk](https://github.com/kongweiguang/nndesk)、浏览器端 [nnDesk Web](https://github.com/kongweiguang/nndesk-web) 与移动端 [nnDesk Mobile](https://github.com/kongweiguang/nndesk-mobile)。
