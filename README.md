<!-- @author kongweiguang -->

<div align="center">
  <h1>NNDesk Server</h1>
  <p><strong><a href="https://github.com/kongweiguang/nndesk">NNDesk</a> 官方自托管单二进制服务端：零外置数据库、多端账号设备簿、内置 Iroh 1.5 加密中继与 UDP QAD 打洞辅助。</strong></p>
  <p>
    <a href="#核心能力与安全边界">核心能力</a> ·
    <a href="#快速启动">快速启动</a> ·
    <a href="#生产部署反向代理-https">生产部署</a> ·
    <a href="docs/api.md">HTTP API 文档</a> ·
    <a href="#开发与验证">开发与验证</a> ·
    <a href="https://github.com/kongweiguang/nndesk">NNDesk 客户端</a>
  </p>
</div>

`nndesk-server` 是远程桌面软件 [**NNDesk**](https://github.com/kongweiguang/nndesk) 的官方可选自建服务端（`GPL-3.0-or-later`）。编译产物为单一可执行文件，内置 SQLite 与 `iroh-relay`，无需额外部署 PostgreSQL、Redis 或独立中继服务，开箱即可在自有云服务器或内网主机上提供账号管理、设备目录同步与私有加密中继。

## 核心能力与安全边界

- **账号与会话服务**：Argon2id v19 密码哈希、随机 32 字节 Bearer Token（`nnds_` 前缀，数据库仅落盘 BLAKE3 摘要）、`(username, ip)` 登录防爆破指数退避、`open / closed / invite` 三态注册控制；
- **多端设备簿与在线心跳**：内置 SQLite（bundled WAL + 外键约束 + 自动迁移表）持久化账号归属设备、`heartbeat_ttl` 实时在线判定与严格跨账号隔离（跨账号查询统一返回 `404` 防止存在性泄露）；
- **内置 Iroh 1.5 加密中继与 UDP QAD 打洞辅助（`iroh-relay`）**：默认同时开启 HTTP/WebSocket `/relay`（`:3340`）与 QUIC/UDP 地址发现 QAD（`UDP :7842`），协助跨 NAT 客户端观测公网映射地址并完成 P2P UDP 打洞；无法直连时自动接管端到端加密中继转发，同时支持 `--disable-embedded-relay` 对接外部独立中继或 `--disable-relay-quic` 关闭 QAD；
- **端到端零信任中继**：客户端之间的所有画面、音频、键鼠与文件数据均经过 Iroh QUIC（TLS 1.3）端到端加密，服务端与中继层**无法解密**任何远程桌面负载。

> 客户端只需配置一个服务端地址，即可通过 `GET /api/v1/health` 自动发现中继地址、`relay_quic_port` 与 `relay_quic_cert_pem`（裸 IP 自建也会自动签发并持久化 SAN 证书，客户端执行证书固定安全校验）。完整接口契约与联调示例见 [docs/api.md](docs/api.md)。

> [!IMPORTANT]
> **防火墙 / 安全组要求**：公网或云服务器部署时，除 HTTP API（默认 TCP `21116`）与 Relay（默认 TCP `3340`）外，**必须放行 UDP `7842`**（或自定义 `--relay-quic-bind` 端口），否则客户端无法完成 QUIC 地址发现（QAD）与跨网 P2P UDP 打洞，只能退化为纯中继转发。

## 快速启动

### 1. 环境准备与编译

安装仓库锁定的 Rust 工具链（见 [rust-toolchain.toml](rust-toolchain.toml)，Edition `2024` / MSRV `1.98`）：

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server
cargo build --release
```

产物位于 `target/release/nndesk-server`（Windows 为 `target\release\nndesk-server.exe`）。

### 2. 一键启动（单二进制、零外置依赖）

```powershell
# 邀请码注册 + 内置 Iroh Relay（默认监听 HTTP :21116，Relay TCP :3340，QAD UDP :7842）
./target/release/nndesk-server `
  --bind 0.0.0.0:21116 `
  --relay-bind 0.0.0.0:3340 `
  --relay-quic-bind 0.0.0.0:7842 `
  --public-relay-url https://relay.example.com `
  --data-dir ./data `
  --registration-mode invite `
  --invite-code "CHANGE-ME-SECRET"
```

### 3. 可选 TOML 配置文件与环境变量

通过 `--config ./nndesk-server.toml` 加载配置，优先级为：**命令行参数 > `NNDESK_SERVER_*` 环境变量 > TOML 配置文件 > 默认值**：

```toml
bind = "0.0.0.0:21116"
data_dir = "./data"
relay_bind = "0.0.0.0:3340"
relay_quic_bind = "0.0.0.0:7842"
public_relay_url = "https://relay.example.com"
disable_embedded_relay = false
disable_relay_quic = false
# 可选：显式指定 QAD 使用的 PEM 证书链与私钥（留空则自动在 data_dir 生成并持久化）
# relay_tls_cert = "/etc/certs/fullchain.pem"
# relay_tls_key = "/etc/certs/privkey.pem"
registration_mode = "invite"
invite_code = "CHANGE-ME-SECRET"
heartbeat_ttl_secs = 90
session_ttl_secs = 2592000
```

全部参数均支持 `NNDESK_SERVER_*` 环境变量（如 `NNDESK_SERVER_CONFIG`、`NNDESK_SERVER_BIND`、`NNDESK_SERVER_DATA_DIR`、`NNDESK_SERVER_RELAY_BIND`、`NNDESK_SERVER_RELAY_QUIC_BIND`、`NNDESK_SERVER_DISABLE_RELAY_QUIC`、`NNDESK_SERVER_RELAY_TLS_CERT`、`NNDESK_SERVER_RELAY_TLS_KEY`、`NNDESK_SERVER_PUBLIC_RELAY_URL`、`NNDESK_SERVER_REGISTRATION_MODE`、`NNDESK_SERVER_INVITE_CODE`、`NNDESK_SERVER_DISABLE_EMBEDDED_RELAY`、`NNDESK_SERVER_HEARTBEAT_TTL_SECS`、`NNDESK_SERVER_SESSION_TTL_SECS`）。

## 生产部署（反向代理 HTTPS）

`nndesk-server` 默认以纯 HTTP 监听 API（`:21116`）与内置 Iroh Relay（`:3340`），推荐在公网前置 Caddy 或 Nginx 统一终止 TLS 证书。

### Caddy 示例（自动签发 Let's Encrypt 证书）

```caddyfile
api.example.com {
    reverse_proxy 127.0.0.1:21116
}

relay.example.com {
    reverse_proxy 127.0.0.1:3340
}
```

### Nginx 示例（注意为 `/relay` 开启 HTTP/1.1 WebSocket 升级）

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

启动服务端时设置 `--public-relay-url https://relay.example.com`，在 [**NNDesk**](https://github.com/kongweiguang/nndesk) 客户端设置中填写 `https://api.example.com` 即可自动完成登录、设备同步与私有中继连接。

## 开发与验证

仓库内置跨平台（Linux / macOS / Windows）GitHub Actions CI（见 [.github/workflows/ci.yml](.github/workflows/ci.yml)），本地可执行以下命令验证：

```powershell
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
cargo build --release
```

## 开源协议

`nndesk-server` 使用 **GPL-3.0-or-later** 协议开源。详见 [LICENSE](LICENSE) 与客户端仓库 [NNDesk](https://github.com/kongweiguang/nndesk)。
