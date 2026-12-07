<!-- @author kongweiguang -->

<div align="center">
  <h1>nnDesk Server</h1>
  <p><strong><a href="https://github.com/kongweiguang/nndesk">nnDesk</a> 官方自托管单二进制服务端</strong></p>
  <p>零外置数据库 · 多端账号设备簿 · 内置 Iroh 1.5 加密中继与 UDP QAD 打洞辅助</p>
  <p>
    <a href="#核心能力">核心能力</a> ·
    <a href="#快速启动">快速启动</a> ·
    <a href="#配置说明">配置说明</a> ·
    <a href="#https-反向代理部署">生产部署</a> ·
    <a href="docs/api.md">API 文档</a> ·
    <a href="https://github.com/kongweiguang/nndesk">nnDesk 桌面端</a> ·
    <a href="https://github.com/kongweiguang/nndesk-mobile">nnDesk Mobile</a>
  </p>
</div>

**nnDesk Server**（`nndesk-server`）是开源远程桌面软件 [**nnDesk**](https://github.com/kongweiguang/nndesk) 的可选自建服务端。编译后仅一个可执行文件，内置 SQLite 与 `iroh-relay`，无需额外部署数据库或独立中继，即可在自有服务器或内网主机上提供账号管理、设备目录同步与私有加密中继。

## 核心能力

- **账号与安全认证**：Argon2id v19 密码哈希、随机 32 字节 Bearer Token（仅落盘 BLAKE3 摘要）、`(username, ip)` 登录防爆破退避，支持 `open / closed / invite` 三种注册模式。
- **多端设备簿与在线心跳**：内置 SQLite（bundled WAL + 外键 + 自动迁移）持久化设备目录，基于 `heartbeat_ttl` 判定在线状态并严格隔离跨账号访问。
- **内置 Iroh 1.5 中继与 UDP QAD 打洞**：同时提供 HTTP/WebSocket `/relay`（`:3340`）与 QUIC/UDP 地址发现（`UDP :7842`），协助跨 NAT 客户端完成 P2P 打洞，打不通时自动加密中继兜底；支持自动签发并持久化裸 IP 证书，客户端按证书固定校验。
- **端到端零信任边界**：远程桌面的画面、音频、键鼠与文件全程由客户端通过 Iroh QUIC（TLS 1.3）端到端加密，服务端与中继层**无法解密**任何内容。

> 客户端只需填入服务端地址，即可通过 `GET /api/v1/health` 自动发现中继地址、`relay_quic_port` 与固定证书。完整接口契约见 [docs/api.md](docs/api.md)。

> [!IMPORTANT]
> **防火墙要求**：公网部署时，除 HTTP API（默认 TCP `21116`）与 Relay（默认 TCP `3340`）外，**必须放行 UDP `7842`**（或自定义的 `--relay-quic-bind` 端口），否则跨网客户端无法完成 QAD 打洞探测，只能退化为纯中继转发。

## 快速启动

### 1. 编译发布二进制

安装仓库锁定的 Rust 工具链（见 [rust-toolchain.toml](rust-toolchain.toml)，Edition `2024` / MSRV `1.98`）：

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server
cargo build --release
```

产物位于 `target/release/nndesk-server`（Windows 为 `target\release\nndesk-server.exe`）。

### 2. 一键启动

```powershell
# 邀请码注册 + 内置 Iroh Relay（HTTP :21116 / Relay TCP :3340 / QAD UDP :7842）
./target/release/nndesk-server `
  --bind 0.0.0.0:21116 `
  --relay-bind 0.0.0.0:3340 `
  --relay-quic-bind 0.0.0.0:7842 `
  --public-relay-url https://relay.example.com `
  --data-dir ./data `
  --registration-mode invite `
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

## 开源协议

nnDesk Server 使用 **GPL-3.0-or-later** 协议开源。详见 [LICENSE](LICENSE)、桌面端 [nnDesk](https://github.com/kongweiguang/nndesk) 与移动端 [nnDesk Mobile](https://github.com/kongweiguang/nndesk-mobile)。
