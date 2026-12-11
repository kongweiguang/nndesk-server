<!-- @author kongweiguang -->
# NNDesk Server HTTP/JSON API 对接文档（v1，向后兼容移动端扩展）

本文档面向 `nndesk-desktop` / `nndesk-host` / `nndesk-mobile` 客户端开发与联调，自包含全部接口路径、认证规范、受控主机（`host`）与纯主控端（`controller`）角色模型、请求/响应字段语义、错误码与联调步骤，无需阅读服务端源码即可直接对接。

## 1. 职责与前置约定

- **职责边界**：`nndesk-server` 仅提供账号认证、当前账号名下设备目录同步、在线心跳与可选内置 Iroh Relay 加密中继转发；**所有远程桌面音视频、键鼠控制与文件传输均在客户端之间通过 Iroh QUIC（TLS 1.3）端到端加密传输，服务端无法解密任何远程桌面负载**。
- **基础地址**：默认监听 `http://0.0.0.0:21116`（生产建议前置 Caddy/Nginx 终止 HTTPS）。
- **数据编码**：全部请求与响应均为 `Content-Type: application/json; charset=utf-8`，单请求体上限 `64 KiB`。
- **时间格式**：所有时间戳均为 UTC RFC 3339 字符串（如 `"2026-12-02T11:30:00Z"`）。
- **认证头**：需鉴权的接口必须在 HTTP 头携带 `Authorization: Bearer <token>`；令牌由注册或登录接口返回（前缀 `nnds_`），服务端仅保存其 BLAKE3 哈希。

## 2. 客户端标准接入流程

### 2.1 桌面受控端 / 一体端（`nndesk-desktop` / `nndesk-host`，`role = "host"`）

1. 调用 `GET /api/v1/health` 探测连通性，读取 `relay_url`、`relay_quic_port`（UDP QAD 端口，默认 `7842`）、`relay_quic_cert_pem`（QAD 证书固定 PEM）与 `registration_mode`，自动配置 Iroh `RelayPolicy::Custom([relay_url])` 与自定义 QAD 端口/额外信任根证书（严禁跳过 TLS 校验）。
2. 调用 `POST /api/v1/auth/register` 或 `POST /api/v1/auth/login` 获取 `token` 与 `expires_at`（客户端将 `token` 存入加密 `SecretVault`）。
3. 应用启动后调用 `POST /api/v1/devices/register`（`os: "windows" | "macos" | "linux"`，`role` 可省略默认 `"host"`）将本机持久 `endpoint_id`、设备名、操作系统、当前中继与直连地址绑定到账号。
4. 按推荐周期（如每 `30s`，严格小于服务端默认 `heartbeat_ttl = 90s`）调用 `POST /api/v1/devices/heartbeat` 续期在线态并上报最新直连地址。
5. 调用 `GET /api/v1/devices` 拉取名下受控主机列表 `devices`（用于渲染本地设备簿），并读取响应顶层 `controller_endpoint_ids` 与 `devices[*].endpoint_id` 一并合成「同账号免 PIN 控制」`trusted_peers` 白名单。
6. 退出登录时调用 `POST /api/v1/auth/logout` 吊销当前会话令牌并清理本地缓存。

### 2.2 移动端纯主控端（`nndesk-mobile`，`role = "controller"`）

1. 探测 `GET /api/v1/health` 并登录获取移动端独立会话 `token`。
2. 调用 `POST /api/v1/devices/register` 上报手机持久 `endpoint_id`、`os: "android" | "ios"`、`role: "controller"`（未传 `role` 时服务端自动推导为 `"controller"`；若连接未升级的旧版 `v0.1.0` 服务端遇到 `400 invalid_input`，移动端可降级进入仅口令/PIN 辅助模式，仍正常拉取电脑列表）。
3. 调用 `GET /api/v1/devices` 拉取「我的电脑」列表：默认响应仅返回 `role == "host"` 的受控桌面主机，天然不含手机自身或其他平板节点，可直接按 `online` 与 `favorite` 渲染。
4. **退出登录 / 解绑吊销顺序（安全必守）**：
   - **第 1 步（令牌有效期内）**：先调用 `DELETE /api/v1/devices/{mobile_endpoint_id}` 立即从服务端移除该 `controller` 节点，使其立刻从同账号 `controller_endpoint_ids` 免密白名单中剔除（阻断已退出或丢失手机继续免 PIN 接入电脑的风险）；
   - **第 2 步**：再调用 `POST /api/v1/auth/logout` 吊销当前手机的 Bearer 会话令牌，最后清除本地加密凭据。
   > 注意：切勿先调用 `logout` 再调用 `DELETE`，否则令牌在 `logout` 后立即失效（`401`），会导致解绑请求被拒绝。

## 3. 统一错误格式与状态码

所有非 2xx 响应均返回如下结构（5xx 已做脱敏，不暴露内部 SQL 或堆栈）：

```json
{
  "error": {
    "code": "unauthorized",
    "message": "认证失败：登录令牌无效、已过期或已注销"
  }
}
```

当触发登录防爆破限流（HTTP `429`）时，响应头附带 `Retry-After: <seconds>`，响应体额外包含 `retry_after_secs`：

```json
{
  "error": {
    "code": "too_many_requests",
    "message": "请求过于频繁，请在 15 秒后重试",
    "retry_after_secs": 15
  }
}
```

| HTTP 状态码 | `error.code` | 业务语义 |
| --- | --- | --- |
| `400` | `invalid_input` | 字段缺失、格式非法（用户名/密码/MAC/URL/SocketAddr/OS/Role/查询布尔参数）或移动端伪报 `role = "host"` |
| `401` | `unauthorized` | 未带 Bearer 令牌、令牌无效/过期/已注销、用户名或密码错误、账号已禁用 |
| `403` | `forbidden` | 注册已关闭（`closed`）或邀请码错误/缺失（`invite`） |
| `404` | `not_found` | 设备不存在或**不属于当前登录账号**（跨账号统一 404 防存在性泄露） |
| `409` | `conflict` | 用户名已被占用（不区分大小写） |
| `429` | `too_many_requests` | 触发 `(username, client_ip)` 登录防爆破退避锁定 |
| `500` | `storage_error` / `internal_error` | 服务端内部故障 |

## 4. 接口明细

### 4.1 `GET /api/v1/health`（无需鉴权）

健康检查与中继地址自发现。

**响应（`200 OK`）**：

```json
{
  "status": "ok",
  "version": "0.1.0",
  "relay_url": "https://relay.example.com",
  "embedded_relay_enabled": true,
  "relay_quic_port": 7842,
  "relay_stun_ports": [3478, 3479],
  "relay_quic_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "registration_mode": "open"
}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `status` | `string` | 固定 `"ok"` |
| `version` | `string` | 服务端语义版本号 |
| `relay_url` | `string \| null` | 客户端应连接的自定义 Iroh Relay 地址；若禁用内置中继且未配置 `--public-relay-url` 则为 `null` |
| `embedded_relay_enabled` | `bool` | 是否启用了内置 `iroh-relay` |
| `relay_quic_port` | `u16 \| null` | 内置 QUIC 地址发现（QAD）实际监听的 UDP 端口（默认 `7842`）；禁用内置中继或 `--disable-relay-quic` 时为 `null` |
| `relay_stun_ports` | `[u16, u16] \| null` | RFC 5389 STUN 实际绑定的 `[主端口, 备用端口]`。关闭内置 STUN 或中继、或任一端口绑定失败时为 `null`。客户端应兼容旧版服务端缺少此字段。 |
| `relay_quic_cert_pem` | `string \| null` | 内置 QUIC QAD 服务公钥证书 PEM，供客户端通过 `CaTlsConfig::embedded().with_extra_roots(...)` 执行精确证书固定校验，支持裸 IP 自建部署安全完成 UDP 打洞探测 |
| `registration_mode` | `string` | `"open"` \| `"closed"` \| `"invite"` |

> **防火墙提示**：云服务器安全组/防火墙**必须放行 UDP 7842**（或自定义 `--relay-quic-bind` 端口），否则客户端无法通过自建服完成 QUIC 地址发现（QAD）与跨网 P2P UDP 打洞，只能退化为纯中继转发。

双端口 STUN 默认监听 `0.0.0.0:3478` 和 `0.0.0.0:3479`。防火墙和安全组需放行 **UDP 3478、3479**，如使用 NAT 转发，请保持对外端口号与通告值一致。客户端可从同一 UDP 套接字向服务端同一 IP 的两个端口发送 Binding 请求，比较观察到的映射端口差值。两次观测本身不足以确认 NAT 类型或预测下次分配。

| CLI 参数 | 环境变量 | TOML 字段 |
| --- | --- | --- |
| `--stun-bind` | `NNDESK_SERVER_STUN_BIND` | `stun_bind` |
| `--stun-alt-bind` | `NNDESK_SERVER_STUN_ALT_BIND` | `stun_alt_bind` |
| `--disable-embedded-stun` | `NNDESK_SERVER_DISABLE_EMBEDDED_STUN` | `disable_embedded_stun`（默认 `false`） |

每个有效请求最多收到一个响应，包含 `XOR-MAPPED-ADDRESS` 和 `MAPPED-ADDRESS`。IPv4 响应固定为 44 字节，IPv6 为 68 字节，均大于最短的 20 字节请求。两个端口共用每个源 IP 每秒 20 次、突发 40 次的限额。

---

### 4.2 `POST /api/v1/auth/register`（无需鉴权）

注册新账号并自动签发会话令牌。

**请求体**：

```json
{
  "username": "alice",
  "password": "StrongPassword!123",
  "invite_code": "OPTIONAL-WHEN-INVITE-MODE"
}
```

- `username`：3–32 字符，必须以 ASCII 字母或数字开头，仅允许字母、数字、`_`、`-`、`.`；服务端规范化为小写并强制唯一。
- `password`：至少 8 个字符，不超过 128 字节。
- `invite_code`：仅在 `registration_mode == "invite"` 时必填。

**响应（`201 Created`）**：

```json
{
  "token": "nnds_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "expires_at": "2027-01-01T11:30:00+00:00",
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "username": "alice"
  }
}
```

---

### 4.3 `POST /api/v1/auth/login`（无需鉴权）

使用账号密码登录并签发新会话令牌。同一 `(username, client_ip)` 连续失败 5 次后触发指数退避锁定（15s → 30s → 60s … 上限 900s）。

**请求体**：

```json
{
  "username": "alice",
  "password": "StrongPassword!123"
}
```

**响应（`200 OK`）**：与 `register` 响应结构完全一致。

---

### 4.4 `POST /api/v1/auth/logout`（需要 Bearer 鉴权）

吊销当前请求使用的会话令牌。

**响应（`200 OK`）**：

```json
{
  "status": "ok"
}
```

---

### 4.5 `GET /api/v1/auth/me`（需要 Bearer 鉴权）

获取当前登录账号概要与名下受控主机数、主控端节点数。

**响应（`200 OK`）**：

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "alice",
  "device_count": 2,
  "controller_count": 1
}
```

- `device_count`：当前账号名下已注册的受控主机（`role == "host"`）数量，与默认 `GET /api/v1/devices` 返回的 `devices` 数组长度严格一致。
- `controller_count`：当前账号名下已注册的纯主控端节点（`role == "controller"`）数量，与 `controller_endpoint_ids` 长度一致（旧版客户端自动忽略该扩展字段）。

---

### 4.6 `POST /api/v1/devices/register`（需要 Bearer 鉴权）

将本机受控主机或移动端主控节点绑定/刷新到当前登录账号（按 `(user_id, endpoint_id)` 幂等 Upsert，同时刷新 `last_seen_at` 与 `role`）。

**桌面受控端请求体示例**：

```json
{
  "endpoint_id": "7rutqynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxga",
  "name": "主力工作站",
  "os": "windows",
  "role": "host",
  "favorite": true,
  "wol_mac": "AA:BB:CC:DD:EE:FF",
  "wol_broadcast": "192.168.1.255",
  "relay_url": "https://relay.example.com",
  "direct_addrs": ["192.168.1.10:12345"]
}
```

**移动端主控端请求体示例**：

```json
{
  "endpoint_id": "m9x2qynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxgb",
  "name": "Pixel 8 Pro",
  "os": "android",
  "role": "controller",
  "relay_url": "https://relay.example.com",
  "direct_addrs": []
}
```

- `os`：全小写枚举 `"windows"` | `"macos"` | `"linux"` | `"android"` | `"ios"`。
- `role`：可选，全小写枚举 `"host"` | `"controller"`。
  - 省略 `role` 时：桌面系统（`windows` / `macos` / `linux`）默认推导为 `"host"`；移动系统（`android` / `ios`）默认推导为 `"controller"`。
  - **防污染校验**：当 `os` 为 `"android"` 或 `"ios"` 时，若显式传入 `role = "host"`，服务端直接拒绝并返回 `400 invalid_input`；桌面系统可按需显式传 `"controller"`（纯控制端模式）。
- `favorite`、`wol_mac`、`wol_broadcast`、`relay_url`：可选；`wol_mac` 自动规范化为大写冒号格式。
- `direct_addrs`：可选（默认 `[]`），每项须为合法 `SocketAddr`（`ip:port`），最多 32 条；服务端自动清洗剔除 `198.18.0.0/15`（Clash/Mihomo Fake-IP）、`fdfe:dcba:9876::/48`（TUN IPv6）以及未指定/多播地址。

**响应（`200 OK`）**：单条 `DeviceView`（含 `role` 与 `online: true`，字段见 4.8）。

---

### 4.7 `POST /api/v1/devices/heartbeat`（需要 Bearer 鉴权）

续期当前账号名下指定设备的在线心跳，并按需刷新 `relay_url` 与 `direct_addrs`。设备未注册或属于其他账号时返回 `404`。

**请求体**：

```json
{
  "endpoint_id": "7rutqynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxga",
  "relay_url": "https://relay.example.com",
  "direct_addrs": ["192.168.1.10:12345", "10.0.0.8:54321"]
}
```

**响应（`200 OK`）**：刷新后的 `DeviceView`（`online: true`）。

---

### 4.8 `GET /api/v1/devices`（需要 Bearer 鉴权）

获取当前账号名下设备目录与同账号主控端免密节点列表，按 `favorite DESC, last_seen_at DESC, LOWER(name) ASC, endpoint_id ASC` 稳定排序。

**查询参数**：

| 参数名 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `include_controllers` | `bool`（`true` / `false`） | `false` | 默认 `false` 时，`devices` 数组**仅返回 `role == "host"` 的受控桌面主机**（确保未升级的旧版 `nndesk-desktop` 绝不会遇到未知 `os: "android"` 或将手机写入本地可远控设备簿，同时让手机端拉取「我的电脑」列表天然干净）；传 `?include_controllers=true` 时，`devices` 返回包含 `host` 与 `controller` 在内的全部设备 |

**默认响应（`200 OK`，`GET /api/v1/devices`）**：

```json
{
  "devices": [
    {
      "endpoint_id": "7rutqynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxga",
      "name": "主力工作站",
      "os": "windows",
      "role": "host",
      "favorite": true,
      "wol_mac": "AA:BB:CC:DD:EE:FF",
      "wol_broadcast": "192.168.1.255",
      "relay_url": "https://relay.example.com",
      "direct_addrs": ["192.168.1.10:12345"],
      "last_seen_at": "2026-12-02T11:30:00+00:00",
      "online": true
    }
  ],
  "controller_endpoint_ids": [
    "m9x2qynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxgb"
  ]
}
```

- `devices[*].role`：`"host"` | `"controller"`。
- `devices[*].online`：服务端按 `now - last_seen_at <= heartbeat_ttl` 实时计算，客户端可直接展示在线/离线状态。
- `controller_endpoint_ids`：始终返回当前登录账号下所有已注册 `role == "controller"` 节点的 `endpoint_id` 列表（不受 `online` 心跳超时影响，移动端唤醒即可秒连免 PIN；仅在该节点调用 `DELETE /api/v1/devices/{endpoint_id}` 解绑后立即移除）。旧版 JSON 客户端自动忽略该顶层未知字段，新版桌面受控端可将其与 `devices[*].endpoint_id` 合并注入 `AccessPolicy.trusted_peers`。

---

### 4.9 `PATCH /api/v1/devices/{endpoint_id}`（需要 Bearer 鉴权）

局部更新当前账号名下设备的名称、收藏态或 WoL 配置；跨账号设备严格返回 `404`。

**请求体**（所有字段均可选；`wol_mac` / `wol_broadcast` 显式传 `null` 或空串可清除）：

```json
{
  "name": "书房工作站",
  "favorite": false,
  "wol_mac": null
}
```

**响应（`200 OK`）**：更新后的 `DeviceView`。

---

### 4.10 `DELETE /api/v1/devices/{endpoint_id}`（需要 Bearer 鉴权）

从当前账号解绑并删除指定设备（同时支持 `host` 受控主机与 `controller` 移动端主控节点）；跨账号或不存在设备严格返回 `404`。移动端退出登录或用户在管理端移除丢失手机时调用本接口，被移除的 `endpoint_id` 会立即从 `controller_endpoint_ids` 中消失，阻断其后续同账号免 PIN 接入。

**响应（`200 OK`）**：

```json
{
  "status": "ok"
}
```

## 5. 零安装 Web 托管、同源 `/relay` 路由与反代/CORS 配置

- **零安装 Web 主控端（`/web/`）**：通过 `--web-dir <PATH>` / `NNDESK_SERVER_WEB_DIR` / TOML `web_dir` 挂载静态产物（未显式配置时自动按序探测 `./web` 与 `../nndesk-web/dist`）。`GET /web` 永久重定向至 `/web/`；静态服务精确返回 `.wasm` (`application/wasm`)、`.js` (`text/javascript; charset=utf-8`)、`.webmanifest` (`application/manifest+json; charset=utf-8`)、`ETag`（支持 `If-None-Match` 304 协商）、`X-Content-Type-Options: nosniff` 与 `Referrer-Policy: no-referrer`，对 HTML 页面额外下发 `X-Frame-Options: DENY` 与兼容 `'wasm-unsafe-eval'` 的同源 CSP，并严防目录穿越。
- **主 HTTP 端口同源 `/relay` 代理**：当内置 `iroh-relay` 启用时，主 HTTP 端口自动挂载 `/relay`、`/relay/*`（含 WebSocket Upgrade 与 `/relay/ping`、`/relay/generate_204`）及 `/ping`、`/generate_204`，转发前剥离未授权客户端伪造的反代头并写入经 `trusted_proxies` 核验的真实客户端 IP；未显式配置 `--public-relay-url` 且中继监听通配地址时，`/api/v1/health` 自动结合请求 `Host` 与可信 `X-Forwarded-Proto` 推导同源 `http(s)://<host>/relay`，同时保留独立 `--relay-bind :3340` 100% 兼容桌面/移动端。
- **注册与登录限流及可信反代**：`POST /api/v1/auth/register` 与 `/login` 统一经 `--trusted-proxy` 校验真实 `ClientIp`；`invite` 模式对错误邀请码施加指数退避防爆破，`open` 模式按单 IP 滑动窗口限流（默认每 15 分钟最多 10 次）防 Argon2id CPU 洪泛。
- **受控 CORS**：通过 `--cors-allow-origin <ORIGIN|*>` / `NNDESK_SERVER_CORS_ALLOW_ORIGINS` / TOML `cors_allow_origins` 为独立静态 CDN 部署的 `nndesk-web` 放行 `/api/v1/*` 跨域与 `OPTIONS` 预检请求（默认关闭）。
- **后台自维**：服务端启动及后台周期任务自动回收过期/已吊销 `sessions` 记录（每 15 分钟），并巡检自签名 QAD 证书剩余有效期（`< 7 天` 或已过期时自动重签并原子同步至 QUIC 服务端与 `/api/v1/health`）。

## 6. 本地联调验证步骤

```powershell
# 1. 启动本地服务端（开放注册 + 内置 Iroh Relay）
cargo run -- --bind 127.0.0.1:21116 --relay-bind 127.0.0.1:3340 --data-dir ./tmp-data

# 2. 探测健康检查与自发现中继地址
curl.exe -s http://127.0.0.1:21116/api/v1/health

# 3. 注册账号并换取 Bearer Token
curl.exe -s -X POST http://127.0.0.1:21116/api/v1/auth/register `
  -H "Content-Type: application/json" `
  -d '{"username":"demo","password":"DemoPassword!123"}'
```

> 本接口文档中全部接口、SQLite `v1 -> v2` 平滑迁移、防爆破容量淘汰保护、时序侧信道防护、可信反代 IP 提取、Fake-IP 清洗、过期会话回收、QAD 证书热轮换、`/web/` WASM MIME 托管、同端口 `/relay` 代理与受控 CORS 均已由 `tests/` 全套集成测试实测覆盖。
