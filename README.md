<!-- @author kongweiguang -->
# NNDesk Server (`nndesk-server`)

NNDesk 官方自托管单二进制服务端（`GPL-3.0-or-later`），零外置数据库依赖，开箱提供：

- **账号与会话服务**：Argon2id v19 密码哈希、随机 32 字节 Bearer Token（数据库仅落盘 BLAKE3 摘要）、`(username, ip)` 登录防爆破指数退避、`open / closed / invite` 三态注册控制；
- **多端设备簿与在线心跳**：SQLite（bundled WAL + 外键 + 迁移表）持久化账号归属设备、`heartbeat_ttl` 实时在线判定与严格跨账号隔离；
- **内置 Iroh 1.5 加密中继与 UDP QAD 打洞辅助（`iroh-relay`）**：默认同时开启 HTTP/WebSocket `/relay`（`:3340`）与 QUIC/UDP 地址发现 QAD（`UDP :7842`），协助跨 NAT 客户端观测公网映射地址并完成 P2P UDP 打洞；无法直连时自动接管端到端加密中继转发，中继层无法解密客户端 QUIC TLS 1.3 负载；同时支持 `--disable-embedded-relay` 对接外部独立中继或 `--disable-relay-quic` 关闭 QAD。

> 客户端只需配置一个服务器地址，即可通过 `GET /api/v1/health` 自动发现中继地址、`relay_quic_port` 与 `relay_quic_cert_pem`（裸 IP 自建也自动签发并持久化 SAN 证书，客户端按证书固定安全校验）。完整接口契约见 [docs/api.md](docs/api.md)。

> **重要防火墙/安全组要求**：公网/云服务器部署时，除 HTTP API 与 Relay 端口外，**必须放行 UDP `7842`（或自定义 `--relay-quic-bind` 端口）**，以开启跨网 P2P UDP 打洞地址发现（QAD）。

## 快速启动

### 1. 编译发布二进制

```powershell
cargo build --release
```

产物位于 `target/release/nndesk-server`（Windows 为 `target\release\nndesk-server.exe`）。

### 2. 一键启动（单二进制、零外置依赖）

```powershell
# 开放注册 + 内置 Iroh Relay（默认监听 HTTP :21116，Relay TCP :3340，QAD UDP :7842）
./target/release/nndesk-server `
  --bind 0.0.0.0:21116 `
  --relay-bind 0.0.0.0:3340 `
  --relay-quic-bind 0.0.0.0:7842 `
  --public-relay-url https://relay.example.com `
  --data-dir ./data `
  --registration-mode invite `
  --invite-code "CHANGE-ME-SECRET"
```

### 3. 可选 TOML 配置文件

通过 `--config ./nndesk-server.toml` 加载（命令行与环境变量优先级高于文件）：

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

全部参数均支持 `NNDESK_SERVER_*` 环境变量（如 `NNDESK_SERVER_BIND`、`NNDESK_SERVER_RELAY_QUIC_BIND`、`NNDESK_SERVER_DISABLE_RELAY_QUIC`、`NNDESK_SERVER_RELAY_TLS_CERT`、`NNDESK_SERVER_RELAY_TLS_KEY`、`NNDESK_SERVER_PUBLIC_RELAY_URL`、`NNDESK_SERVER_REGISTRATION_MODE`、`NNDESK_SERVER_INVITE_CODE`、`NNDESK_SERVER_DISABLE_EMBEDDED_RELAY`）。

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

启动服务端时设置 `--public-relay-url https://relay.example.com`，客户端配置 `https://api.example.com` 即可自动完成登录、设备同步与私有中继连接。

## 开发与验证

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test -- --nocapture
cargo build --release
```
