<!-- @author kongweiguang -->
# NNDesk Server HTTP/JSON API 对接文档（v1）

本文档面向 `nndesk-desktop` / `nndesk-host` 客户端开发与联调，自包含全部接口路径、认证规范、请求/响应字段语义、错误码与联调步骤，无需阅读服务端源码即可直接对接。

## 1. 职责与前置约定

- **职责边界**：`nndesk-server` 仅提供账号认证、当前账号名下设备目录同步、在线心跳与可选内置 Iroh Relay 加密中继转发；**所有远程桌面音视频、键鼠控制与文件传输均在客户端之间通过 Iroh QUIC（TLS 1.3）端到端加密传输，服务端无法解密任何远程桌面负载**。
- **基础地址**：默认监听 `http://0.0.0.0:21116`（生产建议前置 Caddy/Nginx 终止 HTTPS）。
- **数据编码**：全部请求与响应均为 `Content-Type: application/json; charset=utf-8`，单请求体上限 `64 KiB`。
- **时间格式**：所有时间戳均为 UTC RFC 3339 字符串（如 `"2026-12-02T11:30:00Z"`）。
- **认证头**：需鉴权的接口必须在 HTTP 头携带 `Authorization: Bearer <token>`；令牌由注册或登录接口返回（前缀 `nnds_`），服务端仅保存其 BLAKE3 哈希。

## 2. 客户端标准接入流程

1. 调用 `GET /api/v1/health` 探测连通性，读取 `relay_url`、`relay_quic_port`（UDP QAD 端口，默认 `7842`）、`relay_quic_cert_pem`（QAD 证书固定 PEM）与 `registration_mode`，自动配置 Iroh `RelayPolicy::Custom([relay_url])` 与自定义 QAD 端口/额外信任根证书（严禁跳过 TLS 校验）。
2. 调用 `POST /api/v1/auth/register` 或 `POST /api/v1/auth/login` 获取 `token` 与 `expires_at`（客户端将 `token` 存入加密 `SecretVault`）。
3. 应用启动后调用 `POST /api/v1/devices/register` 将本机持久 `endpoint_id`、设备名、操作系统、当前中继与直连地址绑定到账号。
4. 按推荐周期（如每 `30s`，严格小于服务端默认 `heartbeat_ttl = 90s`）调用 `POST /api/v1/devices/heartbeat` 续期在线态并上报最新直连地址。
5. 调用 `GET /api/v1/devices` 拉取当前账号全部设备列表，按 `online` 渲染在线/离线态，并使用 `endpoint_id` + `relay_url` + `direct_addrs` 发起 Iroh P2P 连接。
6. 退出登录时调用 `POST /api/v1/auth/logout` 吊销当前会话令牌并清理本地缓存。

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
| `400` | `invalid_input` | 字段缺失、格式非法（用户名/密码/MAC/URL/SocketAddr/OS） |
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
| `relay_quic_cert_pem` | `string \| null` | 内置 QUIC QAD 服务公钥证书 PEM，供客户端通过 `CaTlsConfig::embedded().with_extra_roots(...)` 执行精确证书固定校验，支持裸 IP 自建部署安全完成 UDP 打洞探测 |
| `registration_mode` | `string` | `"open"` \| `"closed"` \| `"invite"` |

> **防火墙提示**：云服务器安全组/防火墙**必须放行 UDP 7842**（或自定义 `--relay-quic-bind` 端口），否则客户端无法通过自建服完成 QUIC 地址发现（QAD）与跨网 P2P UDP 打洞，只能退化为纯中继转发。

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

获取当前登录账号概要与名下设备数量。

**响应（`200 OK`）**：

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "alice",
  "device_count": 2
}
```

---

### 4.6 `POST /api/v1/devices/register`（需要 Bearer 鉴权）

将本机设备绑定或刷新到当前登录账号（按 `(user_id, endpoint_id)` 幂等 Upsert，同时刷新 `last_seen_at`）。

**请求体**：

```json
{
  "endpoint_id": "7rutqynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxga",
  "name": "主力工作站",
  "os": "windows",
  "favorite": true,
  "wol_mac": "AA:BB:CC:DD:EE:FF",
  "wol_broadcast": "192.168.1.255",
  "relay_url": "https://relay.example.com",
  "direct_addrs": ["192.168.1.10:12345"]
}
```

- `os`：枚举 `"windows"` | `"macos"` | `"linux"`。
- `favorite`、`wol_mac`、`wol_broadcast`、`relay_url`：可选；`wol_mac` 自动规范化为大写冒号格式。
- `direct_addrs`：可选（默认 `[]`），每项须为合法 `SocketAddr`（`ip:port`），最多 32 条。

**响应（`200 OK`）**：单条 `DeviceView`（字段见 4.8）。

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

获取当前账号全部设备列表，按 `favorite DESC, last_seen_at DESC, LOWER(name) ASC` 排序。

**响应（`200 OK`）**：

```json
{
  "devices": [
    {
      "endpoint_id": "7rutqynuzu65fcdgoerbt4uoh3p62wuto2mp56x3uvhitqzssxga",
      "name": "主力工作站",
      "os": "windows",
      "favorite": true,
      "wol_mac": "AA:BB:CC:DD:EE:FF",
      "wol_broadcast": "192.168.1.255",
      "relay_url": "https://relay.example.com",
      "direct_addrs": ["192.168.1.10:12345"],
      "last_seen_at": "2026-12-02T11:30:00+00:00",
      "online": true
    }
  ]
}
```

- `online`：服务端按 `now - last_seen_at <= heartbeat_ttl` 实时计算，客户端可直接展示在线/离线状态。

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

从当前账号解绑并删除指定设备；跨账号设备严格返回 `404`。

**响应（`200 OK`）**：

```json
{
  "status": "ok"
}
```

## 5. 本地联调验证步骤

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

> 本接口文档中全部 10 个端点、防爆破锁定、TTL 在线翻转、跨账号 404 隔离以及内置 Iroh Relay 端到端转发均已由 `tests/auth_and_devices.rs` 与 `tests/embedded_relay_e2e.rs` 实测覆盖。
