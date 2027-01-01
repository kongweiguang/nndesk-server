<!-- @author kongweiguang -->

<div align="center">
  <img src="docs/assets/nndesk-logo.svg" width="76" height="76" alt="nnDesk Server 图标" />
  <h1>nnDesk Server</h1>
  <p><strong><a href="https://github.com/kongweiguang/nndesk">nnDesk</a> 官方自托管单二进制服务端</strong></p>
  <p>零外置数据库 · 多端账号设备簿 · 内置 Iroh 1.5 中继与 QAD · 同源 Web 静态托管与 Relay 网关</p>
  <p><a href="README.md">English</a> · <strong>简体中文</strong></p>
  <p>
    <a href="#核心能力">核心能力</a> ·
    <a href="#快速启动">快速启动</a> ·
    <a href="#端口与防火墙要求">端口与防火墙要求</a> ·
    <a href="#配置说明">配置说明</a> ·
    <a href="#注册模式与安全边界">注册模式与安全边界</a> ·
    <a href="#高级部署与故障排查">高级部署与故障排查</a> ·
    <a href="docs/api.md">API 文档</a>
  </p>
</div>

**nnDesk Server**（`nndesk-server`）是开源远程桌面软件 [**nnDesk**](https://github.com/kongweiguang/nndesk) 的可选自建服务端。编译后仅一个可执行文件，内置 **SQLite** 与 **`iroh-relay`**，无需额外部署数据库或独立中继，即可在自有服务器、容器主机或内网机器上提供账号管理、桌面/移动端多端设备目录同步与私有加密中继。

> [!IMPORTANT]
> **防火墙要求**：客户端需要访问 HTTP/HTTPS API、内置中继、**UDP QAD（`7842/udp`）** 与 **内置双端口 STUN（`3478/udp` 与 `3479/udp`）**。直连模式需放行 TCP `21116`，按需放行 TCP `3340`；单域名 Caddy 模式仅由 Caddy 对外暴露 TCP `80`/`443` 与 UDP `443`，并直接发布 UDP `7842`/`3478`/`3479`。普通 HTTP CDN 与 HTTPS 反向代理只能转发 TCP，**无法转发 UDP STUN/QAD**，详见 [端口与防火墙要求](#端口与防火墙要求)。

## 核心能力

- **容器化开箱部署**：`ghcr.io/kongweiguang/nndesk-server` 提供 `linux/amd64` 与 `linux/arm64` 多架构镜像，固定非 root 用户/组 `10001:10001`，内置 `--healthcheck`、持久化 `/data` 卷，并提供单域名自动 HTTPS 的 Compose + Caddy 覆盖方案。
- **账号与安全加固**：`Argon2id v19` 密码哈希、随机 32 字节 `nnds_` Bearer Token（仅落盘 `BLAKE3` 摘要并自动定期回收过期/吊销会话）、命名空间隔离与 IPv6 `/64` 归并的登录/注册防爆破限流（注册重名 `409` 前置校验免扣配额）、`open / closed / invite` 注册模式、可信反向代理 CIDR 白名单（`--trusted-proxy`）与受控 CORS（`--cors-allow-origin`）。
- **多端设备簿与跨端免密信任**：内置 SQLite（bundled WAL 读写并发：1 写连接 + 只读连接池、外键、`PRAGMA user_version` 规范化 Schema v1），同时支持桌面受控主机（`role = "host"`）与移动端/浏览器主控设备（`role = "controller"`）；基于 `heartbeat_ttl` 判定在线状态、严格隔离跨账号访问，实现服务端权威命名、持久解绑墓碑（防旧客户端心跳复活）、WoL 端口持久化与主机删除级联清理关联桌面主控，并下发 `controller_endpoint_ids` 实现 `nnDesk`、`nnDesk Web` 与 `nnDesk Mobile` 同账号免密信任。
- **同源 Web 托管与 `/relay` 代理网关**：通过 `--web-dir` 在 `/web/` 直接托管 [**nnDesk Web**](https://github.com/kongweiguang/nndesk-web) 静态 WASM 包（附严格安全头、`ETag / 304` 与防错配缓存控制），同时在主端口同源反代 `/relay` HTTP 与 WebSocket 流量（启用 `TCP_NODELAY` 并清洗伪造反代头），单域名单端口即可 HTTPS 开箱运行。
- **内置 Iroh 1.5 中继、双端口 STUN 与 QAD 证书热轮换**：同时提供 HTTP/WebSocket `/relay`（默认 TCP `:3340`）、QUIC/UDP 地址发现（`UDP :7842`）与内置双端口 STUN（`UDP :3478` / `:3479`，基础模式规范返回 RFC 5780 `420`，支持通过 `--stun-alt-ip` 启用可选 4-socket 完整 RFC 5780 模式），协助跨 NAT 客户端完成 P2P 打洞与加密中继兜底；支持自动签发、`0600` 原子落盘并在线热轮换 QAD 证书，客户端按 PEM 证书固定校验。
- **端到端零信任边界**：远程桌面的画面、音频、键鼠、终端与文件全程由客户端通过 Iroh QUIC（TLS 1.3）端到端加密，服务端与中继层**无法解密**任何内容。

> 客户端只需填入服务端地址，即可通过 `GET /api/v1/health` 自动发现 `relay_url`、`relay_quic_port` 与固定证书 `relay_quic_cert_pem`。完整接口契约见 [docs/api.md](docs/api.md)。

## 快速启动

### 方式一：Docker 部署（推荐）

镜像已发布至 GHCR：`ghcr.io/kongweiguang/nndesk-server`，同时支持 `linux/amd64` 与 `linux/arm64`。Docker Compose 从仓库目录下的 `.env` 读取配置（字段说明见 [.env.example](.env.example)）。

#### 单机 / 局域网快速启动

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server

# 使用 umask 077 创建仅当前用户可读的 .env，并生成强随机邀请码
umask 077
INVITE_CODE="$(openssl rand -hex 16)"
cat > .env <<EOF
REGISTRATION_MODE=invite
INVITE_CODE=${INVITE_CODE}
NNDESK_VERSION=latest
EOF

docker compose pull
docker compose up -d --wait

# 查看生成的邀请码，供客户端注册时填写
grep '^INVITE_CODE=' .env
```

- 本机访问地址为 `http://127.0.0.1:21116`（Compose 默认只把 HTTP 端口绑定在回环地址 `127.0.0.1:21116`）。客户端首次注册需填写上面生成的邀请码。
- **局域网访问**：在 `.env` 中同时配置 `NNDESK_HTTP_BIND` 与 `PUBLIC_RELAY_URL` 后重建服务；显式填写局域网地址可让健康接口与自动签发的 QAD 证书 SAN 保持一致：

  ```dotenv
  NNDESK_HTTP_BIND=0.0.0.0:21116
  PUBLIC_RELAY_URL=http://192.168.1.10:21116
  ```

  同时放行宿主机防火墙/安全组的 TCP `21116` 与 UDP `7842`、`3478`、`3479`，客户端填写 `http://192.168.1.10:21116` 即可。
- `NNDESK_VERSION=latest` 便于试用；生产环境请锁定具体版本（如 `NNDESK_VERSION=v0.1.12`，见 [升级与回滚](#数据目录备份恢复与升级回滚)）。
- 请妥善保管 `.env`（权限 `0600`）。该文件已在 `.gitignore` 中忽略，切勿提交到仓库。

#### 单域名自动 HTTPS（Caddy）

前置要求：Docker Compose **2.24.4+**（支持 `!override`）；`nndesk.example.com` 的 DNS `A`/`AAAA` 记录指向本机；公网放行 TCP `80`/`443`、UDP `443`（HTTP/3）以及 UDP `7842`、`3478`、`3479`。仅用 TCP `80`/`443` 也可以签发证书，UDP `443` 用于 Caddy HTTP/3。TLS 证书持久化在 `caddy_data` 卷中。

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server

umask 077
INVITE_CODE="$(openssl rand -hex 16)"
cat > .env <<EOF
REGISTRATION_MODE=invite
INVITE_CODE=${INVITE_CODE}
NNDESK_DOMAIN=nndesk.example.com
NNDESK_VERSION=latest
EOF

docker compose -f compose.yaml -f compose.caddy.yaml up -d --wait
```

覆盖文件做的事情：

- `compose.caddy.yaml` 使用 `ports: !override` **收回 `nndesk-server` 对宿主机的 `21116/tcp` 与 `3340/tcp` 直接暴露**，仅保留 UDP `7842`/`3478`/`3479`；对外 TCP 入口只剩 Caddy 的 `80`/`443`。
- Caddy 将 `https://nndesk.example.com` 反代至 `nndesk-server:21116`，同时自动设置 `NNDESK_SERVER_PUBLIC_RELAY_URL=https://nndesk.example.com`，并通过 `NNDESK_SERVER_TRUSTED_PROXIES` 信任 Caddy 固定代理 IP，安全还原真实客户端 IP 与 `X-Forwarded-Proto`。
- `Caddyfile` 将 HTTP `/generate_204` 直通 `nndesk-server:21116`，确保 Iroh 1.5 的 captive portal 探测拿到真实的 `204` 与 `X-Iroh-Response` 校验头；其余 HTTP 请求以 `308` 跳转 HTTPS。
- 客户端只需填写一个地址：**`https://nndesk.example.com`**。`ps`、`logs`、`pull`、`up -d --wait`、`down` 请统一带 `-f compose.yaml -f compose.caddy.yaml`。

#### 支持架构与 GHCR 镜像标签

- **架构**：`linux/amd64` 与 `linux/arm64`，合并为同一个多架构镜像索引。
- **标签策略**：
  - `vX.Y.Z` 与 `X.Y.Z`：每次发布都会生成，预发布版本同理（如 `v0.1.7-rc.1`、`0.1.7-rc.1`）。
  - `X.Y`：仅由该 `major.minor` 分支上最高的稳定补丁版本推进。
  - `latest`：仅由全仓库所有稳定 `v*` 标签中最高版本推进。
  - 预发布版本不会推进 `X.Y` 或 `latest`；重跑历史旧标签也不会让二者回退。
- **生产锁定版本**：将 `.env` 中 `NNDESK_VERSION` 固定为如 `v0.1.12`，并拉取 `ghcr.io/kongweiguang/nndesk-server:v0.1.12`。

### 方式二：下载预编译二进制

前往 [**GitHub Releases**](https://github.com/kongweiguang/nndesk-server/releases) 下载 **Linux (`x86_64`)**、**Linux (`aarch64`)**、**macOS (`aarch64`)** 或 **Windows (`x86_64`)** 预编译压缩包。每个归档均包含 `nndesk-server`、`README.md`、`docs/api.md` 与 `LICENSE`，请使用 `SHA256SUMS.txt` 校验完整性。Docker 用户也可以直接拉取多架构镜像：

```bash
docker pull ghcr.io/kongweiguang/nndesk-server:v0.1.12
```

### 方式三：从源码编译并运行

安装仓库锁定的 Rust 工具链（见 [rust-toolchain.toml](rust-toolchain.toml)，Edition `2024` / MSRV `1.98`）：

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server
cargo build --release
```

产物位于 `target/release/nndesk-server`（Windows 为 `target\release\nndesk-server.exe`）。使用自行生成的强邀请码与公网中继地址启动：

```bash
export INVITE_CODE="$(openssl rand -hex 16)"
./target/release/nndesk-server \
  --bind 0.0.0.0:21116 \
  --relay-bind 0.0.0.0:3340 \
  --relay-quic-bind 0.0.0.0:7842 \
  --public-relay-url https://nndesk.example.com \
  --data-dir ./data \
  --registration-mode invite \
  --invite-code "$INVITE_CODE"
```

内置双端口 STUN 默认监听 `0.0.0.0:3478/udp` 与 `0.0.0.0:3479/udp`。请按下方端口表放行全部所需 TCP/UDP 端口。

## 端口与防火墙要求

| 端口 | 协议 | 用途 | 暴露方式 |
| --- | --- | --- | --- |
| `21116` | TCP | HTTP API（`/api/v1/*`）、`/web/`、同源 `/relay`、`/ping`、`/generate_204` | 直连模式：对外发布（Compose 默认只绑定回环 `127.0.0.1:21116`；局域网可改 `NNDESK_HTTP_BIND=0.0.0.0:21116`）。Caddy 模式：仅容器内网，不向宿主机发布。 |
| `3340` | TCP | 内置 Iroh Relay 独立 HTTP/WebSocket 端点（兼容旧版直连中继） | 直连模式：按需对外暴露。Caddy 模式：仅容器内网，不向宿主机发布。 |
| `80` | TCP | Caddy HTTP-01 校验与 HTTP 跳转 | 仅 Caddy 模式，对外。 |
| `443` | TCP | Caddy 自动 HTTPS | 仅 Caddy 模式，对外。 |
| `443` | UDP | Caddy HTTP/3（QUIC） | 仅 Caddy 模式，建议对外放行。 |
| `7842` | UDP | 内置 Iroh QAD（QUIC 地址发现） | 两种模式都需对外放行，用于打洞探测。 |
| `3478` | UDP | 内置 STUN 主观测端口 | 两种模式都需对外放行，用于 NAT 发现。 |
| `3479` | UDP | 内置 STUN 备用观测端口 | 两种模式都需对外放行，与 `3478` 配对比较映射。 |

- **普通 HTTP CDN 或仅 TCP 的 HTTPS 反向代理无法转发 UDP。** Caddy/Nginx/Cloudflare 一类 HTTPS 代理可以终止 `443/tcp` 的 TLS，但 `7842/udp`、`3478/udp`、`3479/udp` 必须能直达服务端宿主机（或做 UDP 端口转发），且整条链路都要放行 UDP。
- 如果外部 NAT 映射了不同的 UDP 端口，请配置 `NNDESK_SERVER_PUBLIC_RELAY_QUIC_PORT` 与 `NNDESK_SERVER_PUBLIC_STUN_PORTS`（以及对应的对外主机配置），使 `/api/v1/health` 通告的端点与外部实际可达地址一致。
- Caddy 模式下 `21116/tcp` 与 `3340/tcp` 只在 Docker 内部 `proxy` 网络可达，不要在宿主机防火墙放行。
- Docker 端口发布与宿主机防火墙（如 `ufw`）可能相互影响；请同时核对云安全组与宿主机防火墙规则，并从外部客户端实测连通性。

## 配置说明

支持通过 `--config ./nndesk-server.toml` 加载配置文件，优先级为：**命令行参数 > `NNDESK_SERVER_*` 环境变量 > TOML 文件 > 默认值**。

```toml
bind = "0.0.0.0:21116"
data_dir = "./data"
relay_bind = "0.0.0.0:3340"
relay_quic_bind = "0.0.0.0:7842"
public_relay_url = "https://nndesk.example.com"
disable_embedded_relay = false
disable_relay_quic = false
# 可选：自定义 QAD 证书链与私钥（留空则在 data_dir 自动签发并持久化）
# relay_tls_cert = "/etc/certs/fullchain.pem"
# relay_tls_key = "/etc/certs/privkey.pem"
registration_mode = "invite"
# 使用 `openssl rand -hex 16` 生成后填入；留空会在 invite 模式下启动失败（安全默认）
invite_code = ""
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
- `NNDESK_SERVER_PUBLIC_STUN_HOST`
- `NNDESK_SERVER_PUBLIC_STUN_PORTS`
- `NNDESK_SERVER_PUBLIC_RELAY_QUIC_HOST`
- `NNDESK_SERVER_PUBLIC_RELAY_QUIC_PORT`
- `NNDESK_SERVER_EXTRA_STUN_SITES`
- `NNDESK_SERVER_STUN_BIND`
- `NNDESK_SERVER_STUN_ALT_BIND`
- `NNDESK_SERVER_STUN_ALT_IP`
- `NNDESK_SERVER_DISABLE_EMBEDDED_STUN`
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

## 注册模式与安全边界

### 账号同步与内置中继（同一实例）

自建 `nndesk-server` 同一实例同时提供两类服务：**多端账号/设备簿同步**（用户名 + 密码登录，Desktop / Web / Mobile 共享同一账号与设备目录）与**内置 Iroh 1.5 加密中继**（协助 P2P 打洞并在直连失败时转发端到端加密流量）。客户端只需填写服务端地址，`GET /api/v1/health` 会自动下发中继与注册模式配置。

- `REGISTRATION_MODE`（`NNDESK_SERVER_REGISTRATION_MODE` / TOML `registration_mode` / `--registration-mode`）：控制**新账号注册**，不影响已有账号登录或中继转发。
- `INVITE_CODE`（`NNDESK_SERVER_INVITE_CODE` / TOML `invite_code` / `--invite-code`）：仅在 `invite` 模式下作为注册邀请码。首次部署后可在服务端执行 `grep '^INVITE_CODE=' .env` 查看；在 Desktop / Web / Mobile 客户端注册界面填入该邀请码即可创建账号，已登录设备无需重复填写。
- 修改或轮换邀请码：在服务端 `umask 077` 下编辑 `.env` 的 `INVITE_CODE`，然后使用部署时完全相同的 Compose 文件**仅重建 `nndesk-server`**：独立部署执行 `docker compose up -d --force-recreate --wait nndesk-server`，Caddy 部署执行 `docker compose -f compose.yaml -f compose.caddy.yaml up -d --force-recreate --wait nndesk-server`。Caddy 部署绝不能省略 `compose.caddy.yaml`，否则服务会在缺少 `proxy` 网络的情况下被重建而离线。已有账号与会话保留在 `/data`。注册被拒时 HTTP 状态码为 `403`，`error.code` 为 `registration_closed`（关闭注册）或 `invite_code_invalid`（邀请码缺失/错误）。

| 模式 | 行为 | 默认值 |
| --- | --- | --- |
| `closed` | 仅已有账号可登录；`POST /api/v1/auth/register` 返回 `403`。 | **Docker Compose 默认**（`REGISTRATION_MODE=closed`）；裸二进制默认 `open`。 |
| `invite` | 注册必须提供与服务端一致的非空 `invite_code`；错误或缺失邀请码会触发限流。`invite` 模式下邀请码为空会在启动时直接失败。 | 私有部署推荐。 |
| `open` | 任何人可注册，按客户端 IP 限流。 | 裸二进制默认。 |

> [!NOTE]
> 全新 Docker 部署默认处于 `closed` 模式且尚无任何账号，因此首次启动前请在 `.env` 中设置 `REGISTRATION_MODE=invite` 并填入生成的 `INVITE_CODE`（推荐），或临时设为 `open` 完成注册。修改 `.env` 后执行 `docker compose up -d --wait` 生效。

> [!WARNING]
> **安全边界**：`registration_mode` 与 `invite_code` 只限制**账号注册**，**不会限制 Iroh Relay 中继转发访问**。任何知道中继地址的人都可以通过该中继转发流量（服务端只能看到端到端加密负载，但仍会消耗服务器带宽）。如确需限制中继使用范围，请结合防火墙、VPN 或网络白名单；不要把邀请码当作中继访问控制。

## 按需挂载 nnDesk Web

服务端可在 `/web/` 托管 [nnDesk Web](https://github.com/kongweiguang/nndesk-web) 静态产物。将构建产物放到 `compose.yaml` 同级的 `./web` 目录，然后添加只读挂载：

```yaml
    volumes:
      - nndesk_data:/data
      - ./web:/app/web:ro
```

重建服务即可：

```bash
docker compose up -d --force-recreate --wait
```

服务端会自动探测工作目录 `/app` 下的 `./web`（显式设置 `--web-dir` / `NNDESK_SERVER_WEB_DIR=/app/web` 亦可）。Caddy 模式访问 `https://<domain>/web/`，直连模式访问 `http://<server>:21116/web/`。

## 数据目录、备份恢复与升级回滚

命名卷 `nndesk_data` 挂载到 `/data`，包含 SQLite 数据库（`nndesk-server.db`，运行期间伴随 `-wal` / `-shm` 文件）以及自动签发的 QAD 证书组（`relay-qad-cert.pem`、权限 `0600` 的 `relay-qad-key.pem`、`relay-qad-sans.txt`、`relay-qad-meta.json`）。备份与恢复请覆盖**整个 `/data` 目录**而非仅数据库文件，并妥善保管备份（其中含有 QAD 私钥）。

使用 Caddy 模式部署时，请在下述命令中保留同样的 `-f compose.yaml -f compose.caddy.yaml` 参数。

```bash
# 推荐：停止服务，获得一致的 SQLite WAL 快照
docker compose stop nndesk-server
docker run --rm \
  --volumes-from "$(docker compose ps -aq nndesk-server)" \
  -v "$PWD":/backup alpine \
  tar -czf /backup/nndesk-data-backup.tar.gz -C /data .
docker compose start nndesk-server
```

```bash
# 恢复快照（先停止服务；保留属主与私钥 0600 权限）
docker compose stop nndesk-server
docker run --rm \
  --volumes-from "$(docker compose ps -aq nndesk-server)" \
  -v "$PWD":/backup alpine \
  sh -c 'rm -rf /data/* && tar -xzf /backup/nndesk-data-backup.tar.gz -C /data'
docker compose start nndesk-server
```

- 若无法停机，请复制整个 `/data` 目录（同时包含 `nndesk-server.db`、`-wal`、`-shm`）；WAL 活跃时只复制 `nndesk-server.db` 可能丢失近期写入或得到不一致快照。`.env` 请单独妥善备份并保持 `0600` 权限。
- **升级**：先备份；在 `.env` 中将 `NNDESK_VERSION` 锁定为目标版本（如 `vX.Y.Z`），再执行 `docker compose pull && docker compose up -d --wait`。镜像替换不会删除命名卷；除非明确要清空数据，不要使用 `down -v`。
- **回滚**：将 `NNDESK_VERSION` 改回上一个固定版本并执行 `docker compose up -d --wait`。若新版本对数据库结构做了不兼容变更，请先恢复升级前的 `/data` 备份再启动旧镜像。

## 高级部署与故障排查

### Linux 使用 `network_mode: host`

在 Linux 上使用 host 网络时，服务端会直接绑定宿主机端口 `21116/tcp`、`3340/tcp`、`7842/udp`、`3478/udp`、`3479/udp`，不经过 Docker 端口映射。仅在你理解以下差异时使用：

- host 模式下 `ports:` 会被忽略，且与 `compose.caddy.yaml` 使用的 `proxy` 网络不兼容；`Caddyfile` 里的上游 `nndesk-server:21116` 也无法解析（没有 Docker DNS）。请在宿主机上运行 Caddy/Nginx 并反代 `127.0.0.1:21116`。
- host 模式下请用 `NNDESK_SERVER_BIND` 控制服务端监听地址（例如本地反代前置时绑定 `127.0.0.1:21116`，局域网访问绑定 `0.0.0.0:21116`）。`NNDESK_HTTP_BIND` 仅控制 Compose 端口映射，在 host 模式下无效。Relay/QAD/STUN 若未单独配置仍会绑定通配地址。
- 最小覆盖示例（Compose 2.24.4+）：

  ```yaml
  services:
    nndesk-server:
      network_mode: host
      ports: !reset []
      environment:
        NNDESK_SERVER_BIND: 127.0.0.1:21116
  ```

  使用 `docker compose -f compose.yaml -f docker-compose.host.yaml up -d --wait` 启动；使用 `compose.caddy.yaml` 时请保持默认 bridge 网络。

### 现有双域名 Caddy/Nginx 反代

服务端默认以纯 HTTP 监听 API（`:21116`）与内置中继（`:3340`），同时在 `:21116` 同源挂载 `/relay`。若你已有双域名反向代理，可直接沿用并转发到这些端口：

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
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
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
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 3600s;
    }
}
```

</details>

启动服务端时配置 `--public-relay-url https://relay.example.com`（或 `NNDESK_SERVER_PUBLIC_RELAY_URL`），为反代来源网段配置 `trusted_proxies`，在 [**nnDesk**](https://github.com/kongweiguang/nndesk) 桌面端或 [**nnDesk Mobile**](https://github.com/kongweiguang/nndesk-mobile) 移动端填写 `https://api.example.com` 即可完成登录、设备同步与私有中继接入。两个域名都指向 `:21116` 也可通过同源 `/relay` 网关工作。TLS 反向代理无法承载 UDP：仍需在服务端宿主机放行 `7842/udp`、`3478/udp`、`3479/udp`，并确保中继域名解析到该主机；自动签发的 QAD 证书 SAN 已包含 `PUBLIC_RELAY_URL` 的主机名。

### 子网冲突调整

`compose.caddy.yaml` 使用 `${NNDESK_PROXY_SUBNET:-172.30.250.0/24}` 创建 `proxy` 网络，并为 Caddy 分配 `${NNDESK_CADDY_IP:-172.30.250.2}`。若该网段与局域网、VPC 或其他 Docker 网络冲突，请在 `.env` 中同时覆盖两个值（Caddy IP 必须位于所选子网内且未被占用）：

```dotenv
NNDESK_PROXY_SUBNET=172.31.250.0/24
NNDESK_CADDY_IP=172.31.250.2
```

可信代理 CIDR 会自动派生为 `${NNDESK_CADDY_IP}/32`。修改后执行 `docker compose -f compose.yaml -f compose.caddy.yaml down`（不要加 `-v`），再执行 `up -d --wait` 重建网络。

### 常见问题

- **提示 `请先在 .env 中设置 NNDESK_DOMAIN`**：`.env` 中 `NNDESK_DOMAIN` 为空，使用 `compose.caddy.yaml` 前请先填写。
- **Caddy 无法签发证书**：确认 `NNDESK_DOMAIN` 的 DNS `A`/`AAAA` 指向本机，TCP `80`/`443` 可达且未被其他 Web 服务占用，并查看 `docker compose -f compose.yaml -f compose.caddy.yaml logs caddy`。
- **注册返回 `403`**：查看响应体 `error.code`：`registration_closed` 表示当前关闭新账号注册（Compose 默认 `REGISTRATION_MODE=closed`），请在 `.env` 中改为 `invite` 并填入非空 `INVITE_CODE`（推荐）或改为 `open`，然后重建服务；`invite_code_invalid` 表示未填写或填错邀请码，可在服务端执行 `grep '^INVITE_CODE=' .env` 获取当前邀请码。已有账号登录不受影响。
- **客户端退化到纯中继 / 没有 QAD 或 STUN**：检查云安全组与宿主机防火墙的 UDP `7842`/`3478`/`3479`；确认 `curl https://<domain>/api/v1/health` 返回 `relay_url`、`relay_quic_port` 与 `nat_discovery`。将 `PUBLIC_RELAY_URL` 设为公网主机名，使自动签发的 QAD 证书 SAN 覆盖对外主机；如外部 UDP 端口有转换，配置 `NNDESK_SERVER_PUBLIC_RELAY_QUIC_PORT` 与 `NNDESK_SERVER_PUBLIC_STUN_PORTS`，并检查服务端日志中的 SAN 告警。
- **容器一直处于 `unhealthy`**：执行 `docker compose logs nndesk-server` 查看启动日志；健康检查通过 `/usr/local/bin/nndesk-server --healthcheck` 探测本地配置的 bind/端口，请检查端口占用与配置校验错误。
- **`/data` 权限错误**：容器固定以 `10001:10001` 运行，`/data` 权限为 `0700`。如使用 bind mount，请执行 `sudo chown -R 10001:10001 ./data && sudo chmod 0700 ./data`；命名卷会自动初始化。
- **`/web/` 返回 `404`**：确认已按 [按需挂载 nnDesk Web](#按需挂载-nndesk-web) 挂载 `/app/web:ro`，且 `./web` 中存在 `index.html`。
- **轮换邀请码**：在 `umask 077` 下修改 `.env` 的 `INVITE_CODE`，然后按上文「账号同步与内置中继（同一实例）」中的部署命令仅重建 `nndesk-server`；Caddy 部署务必保留 `compose.caddy.yaml`。已有账号与会话保留在 `/data` 中。
- **需要修改 HTTP/HTTPS 端口**：优先在现有反向代理后转发（见上文），或覆盖 Caddy 发布端口并由其他入口终止 TLS；直连模式请修改宿主机侧 `NNDESK_HTTP_BIND`，不要修改容器内端口。
- **Windows/macOS Docker Desktop**：UDP 端口发布与宿主机防火墙行为与 Linux 不同；如 STUN/QAD 不可用，请直接运行二进制，或在生产环境使用 Linux 主机/虚拟机。

## 开发与验证

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
python3 scripts/test-generate-release-notes.py
```

CI 还会构建 Docker 镜像并执行真实容器端到端验收（非 root UID/GID、Docker 健康检查、包含 `/generate_204` 的 HTTP 探测、容器重建后的 SQLite WAL 持久化、`/data/relay-qad-key.pem` 权限，以及 `SIGTERM` 优雅退出码）。

## nnDesk 产品生态

| 仓库 | 定位 |
| --- | --- |
| [**kongweiguang/nndesk**](https://github.com/kongweiguang/nndesk) | 桌面客户端（主控 + 被控）与无头被控服务 `nndesk-host`（Windows / macOS / Linux） |
| [**kongweiguang/nndesk-web**](https://github.com/kongweiguang/nndesk-web) | 官方零安装浏览器纯主控端（纯 Rust/WASM + WebRTC P2P + WebCodecs 硬解） |
| [**kongweiguang/nndesk-mobile**](https://github.com/kongweiguang/nndesk-mobile) | 官方原生移动端纯主控客户端（Android Jetpack Compose / iOS &amp; iPadOS SwiftUI） |
| [**kongweiguang/nndesk-server**](https://github.com/kongweiguang/nndesk-server) | 单二进制自建服务端（SQLite 账号/多端设备簿、内置 Iroh 1.5 加密中继、UDP QAD 与 `/web` 静态托管） |

## 开源协议

nnDesk Server 使用 **GPL-3.0-or-later** 协议开源。详见 [LICENSE](LICENSE)、桌面端 [nnDesk](https://github.com/kongweiguang/nndesk)、浏览器端 [nnDesk Web](https://github.com/kongweiguang/nndesk-web) 与移动端 [nnDesk Mobile](https://github.com/kongweiguang/nndesk-mobile)。
