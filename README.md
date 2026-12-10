<!-- @author kongweiguang -->

<div align="center">
  <img src="docs/assets/nndesk-logo.svg" width="76" height="76" alt="nnDesk Server logo" />
  <h1>nnDesk Server</h1>
  <p><strong>Official Self-Hosted Single-Binary Server for <a href="https://github.com/kongweiguang/nndesk">nnDesk</a></strong></p>
  <p>Zero external databases · Multi-device directory · Embedded Iroh 1.5 relay &amp; QAD · Same-origin Web &amp; Relay gateway</p>
  <p><strong>English</strong> · <a href="README.zh-CN.md">简体中文</a></p>
  <p>
    <a href="#core-capabilities">Core Capabilities</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#configuration">Configuration</a> ·
    <a href="#https-reverse-proxy-deployment">Production Deployment</a> ·
    <a href="#ecosystem">Ecosystem</a> ·
    <a href="docs/api.md">API Docs</a>
  </p>
</div>

**nnDesk Server** (`nndesk-server`) is the optional self-hosted companion server for the open-source remote desktop application [**nnDesk**](https://github.com/kongweiguang/nndesk). It compiles into a single self-contained binary with bundled **SQLite** and an embedded **`iroh-relay`** — no external database or separate relay daemon required — giving you account management, multi-device directory syncing across desktop and mobile, and a private encrypted relay on your own server or LAN host.

## Core Capabilities

- **Account Auth &amp; Hardened Security**: `Argon2id v19` password hashing, random 32-byte `nnds_` Bearer tokens (stored only as `BLAKE3` digests with automatic expired/revoked session purge), namespaced rate limiters with IPv6 `/64` grouping for login &amp; registration (checking duplicate username `409` before deducting quota), `open / closed / invite` registration modes, trusted reverse-proxy CIDR matching (`--trusted-proxy`), and controlled CORS (`--cors-allow-origin`).
- **Multi-Device Directory &amp; Cross-Client Trust**: Bundled SQLite (WAL + foreign keys + automatic schema v2 migrations) persists desktop hosts (`role = "host"`) and browser/mobile controllers (`role = "controller"`). Tracks online status via `heartbeat_ttl`, enforces strict cross-account isolation, distributes `controller_endpoint_ids` for passwordless same-account trust across `nnDesk`, `nnDesk Web`, and `nnDesk Mobile`, and protects real hostnames from placeholder overwrites.
- **Same-Origin Web Hosting &amp; `/relay` Gateway**: Mounts the static [**nnDesk Web**](https://github.com/kongweiguang/nndesk-web) WASM bundle under `/web/` via `--web-dir` with strict security headers, `ETag / 304`, and `no-cache` asset hygiene, while reverse-proxying HTTP &amp; WebSocket `/relay` on the same port with forged proxy-header stripping — enabling single-domain HTTPS deployment with zero CORS friction.
- **Embedded Iroh 1.5 Relay &amp; Hot-Rotating QAD TLS**: Serves both HTTP/WebSocket `/relay` (default TCP `:3340`) and QUIC/UDP Address Discovery (`UDP :7842`) for P2P hole-punching and encrypted relay fallback. Automatically generates, atomically persists (`0600`), and hot-rotates QAD TLS certificates with PEM pinning.
- **End-to-End Zero-Trust Boundary**: All remote desktop video, audio, input, terminal, and file traffic flows directly between clients over Iroh QUIC (TLS 1.3) end-to-end encryption — the server and relay layer **can never decrypt** session payloads.

> Clients only need the server URL: `GET /api/v1/health` automatically advertises `relay_url`, `relay_quic_port`, and the pinned `relay_quic_cert_pem`. See [docs/api.md](docs/api.md) for the complete HTTP/JSON API contract.

> [!IMPORTANT]
> **Firewall Requirement**: For public internet deployments, in addition to the HTTP API (default TCP `21116`) and Relay (default TCP `3340`), you **must open UDP `7842`** (or your custom `--relay-quic-bind` port). Otherwise remote clients cannot run QAD hole-punching probes and will fall back to relayed traffic.

## Quick Start

### Option 1: Download Prebuilt Binary

Download prebuilt release archives for **Linux (`x86_64`)**, **macOS (`aarch64`)**, and **Windows (`x86_64`)** from [**GitHub Releases**](https://github.com/kongweiguang/nndesk-server/releases).

### Option 2: Build from Source

Install the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (Edition `2024` / MSRV `1.98`):

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server
cargo build --release
```

The binary is built at `target/release/nndesk-server` (`target\release\nndesk-server.exe` on Windows).

### Launch the Server

```bash
# Invite-only registration + embedded Iroh Relay (HTTP :21116 / Relay TCP :3340 / QAD UDP :7842)
./target/release/nndesk-server \
  --bind 0.0.0.0:21116 \
  --relay-bind 0.0.0.0:3340 \
  --relay-quic-bind 0.0.0.0:7842 \
  --public-relay-url https://relay.example.com \
  --data-dir ./data \
  --registration-mode invite \
  --invite-code "CHANGE-ME-SECRET"
```

## Configuration

Load a TOML config file with `--config ./nndesk-server.toml`. Precedence order: **CLI flags > `NNDESK_SERVER_*` environment variables > TOML file > defaults**.

```toml
bind = "0.0.0.0:21116"
data_dir = "./data"
relay_bind = "0.0.0.0:3340"
relay_quic_bind = "0.0.0.0:7842"
public_relay_url = "https://relay.example.com"
disable_embedded_relay = false
disable_relay_quic = false
# Optional: custom QAD TLS cert chain & private key (auto-generated & persisted in data_dir if omitted)
# relay_tls_cert = "/etc/certs/fullchain.pem"
# relay_tls_key = "/etc/certs/privkey.pem"
registration_mode = "invite"
invite_code = "CHANGE-ME-SECRET"
heartbeat_ttl_secs = 90
session_ttl_secs = 2592000
# Optional: host nnDesk Web static bundle at /web/ and harden proxy/CORS boundaries
# web_dir = "./nndesk-web"
# trusted_proxies = ["127.0.0.1/32", "::1/128"]
# cors_allow_origins = ["https://web.example.com"]
```

<details>
<summary>View all supported environment variables (<code>NNDESK_SERVER_*</code>)</summary>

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

## HTTPS Reverse Proxy Deployment

The server listens over plain HTTP for the API (`:21116`) and embedded relay (`:3340`). For public deployments, place Caddy or Nginx in front to terminate TLS:

### Caddy (Automatic HTTPS)

```caddyfile
api.example.com {
    reverse_proxy 127.0.0.1:21116
}

relay.example.com {
    reverse_proxy 127.0.0.1:3340
}
```

<details>
<summary>View Nginx reverse proxy example (WebSocket upgrade required for <code>/relay</code>)</summary>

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

Start the server with `--public-relay-url https://relay.example.com`, then enter `https://api.example.com` in [**nnDesk**](https://github.com/kongweiguang/nndesk) or [**nnDesk Mobile**](https://github.com/kongweiguang/nndesk-mobile) to enable account login, multi-device syncing, and your private relay.

## Development &amp; Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
```

## Ecosystem

| Repository | Description |
| --- | --- |
| [**kongweiguang/nndesk**](https://github.com/kongweiguang/nndesk) | Desktop client (controller + host) and headless service `nndesk-host` (Windows / macOS / Linux) |
| [**kongweiguang/nndesk-web**](https://github.com/kongweiguang/nndesk-web) | Official zero-install browser controller (pure Rust/WASM + WebRTC P2P + WebCodecs hardware decode) |
| [**kongweiguang/nndesk-mobile**](https://github.com/kongweiguang/nndesk-mobile) | Official native mobile controller client for Android (Jetpack Compose) &amp; iOS / iPadOS (SwiftUI) |
| [**kongweiguang/nndesk-server**](https://github.com/kongweiguang/nndesk-server) | Single-binary self-hosted server with SQLite account/device sync, embedded Iroh 1.5 relay, UDP QAD &amp; `/web` hosting |

## License

nnDesk Server is licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE), [nnDesk](https://github.com/kongweiguang/nndesk), [nnDesk Web](https://github.com/kongweiguang/nndesk-web), and [nnDesk Mobile](https://github.com/kongweiguang/nndesk-mobile).
