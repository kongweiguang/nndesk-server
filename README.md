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
    <a href="#ports-and-firewall">Ports &amp; Firewall</a> ·
    <a href="#configuration">Configuration</a> ·
    <a href="#registration-modes-and-security-boundary">Registration &amp; Security</a> ·
    <a href="#advanced-deployment-and-troubleshooting">Advanced Deployment</a> ·
    <a href="docs/api.md">API Docs</a>
  </p>
</div>

**nnDesk Server** (`nndesk-server`) is the optional self-hosted companion server for the open-source remote desktop application [**nnDesk**](https://github.com/kongweiguang/nndesk). It compiles into a single self-contained binary with bundled **SQLite** and an embedded **`iroh-relay`** — no external database or separate relay daemon required — giving you account management, multi-device directory syncing across desktop and mobile, and a private encrypted relay on your own server, container host, or LAN machine.

> [!IMPORTANT]
> **Firewall Requirement**: Clients need the HTTP/HTTPS API, embedded relay, **UDP QAD (`7842/udp`)**, and the **built-in dual-port STUN (`3478/udp` and `3479/udp`)**. In direct mode open TCP `21116` and optionally TCP `3340`; in single-domain Caddy mode only TCP `80`/`443` and UDP `443` belong to Caddy, plus UDP `7842`/`3478`/`3479` exposed directly. Ordinary HTTP CDNs and HTTPS reverse proxies only forward TCP and **cannot forward UDP STUN/QAD** — see [Ports and Firewall](#ports-and-firewall).

## Core Capabilities

- **Container-First Self-Hosting**: Multi-architecture images (`linux/amd64`, `linux/arm64`) at `ghcr.io/kongweiguang/nndesk-server`, fixed non-root UID/GID `10001:10001`, built-in `--healthcheck`, persistent `/data` volume, and a single-domain automatic HTTPS Compose + Caddy overlay.
- **Account Auth &amp; Hardened Security**: `Argon2id v19` password hashing, random 32-byte `nnds_` Bearer tokens (stored only as `BLAKE3` digests with automatic expired/revoked session purge), namespaced rate limiters with IPv6 `/64` grouping for login &amp; registration (checking duplicate username `409` before deducting quota), `open / closed / invite` registration modes, trusted reverse-proxy CIDR matching (`--trusted-proxy`), and controlled CORS (`--cors-allow-origin`).
- **Multi-Device Directory &amp; Cross-Client Trust**: Bundled SQLite (WAL read/write concurrency with 1 writer + read-only pool, foreign keys, canonical schema v1 via `PRAGMA user_version`) persists desktop hosts (`role = "host"`) and browser/mobile controllers (`role = "controller"`). Tracks online status via `heartbeat_ttl`, enforces strict cross-account isolation, provides server-authoritative naming, persistent unlink tombstones (preventing stale heartbeat resurrection), WoL port persistence, cascade cleanup of linked desktop controllers on host delete, and distributes `controller_endpoint_ids` for passwordless same-account trust across `nnDesk`, `nnDesk Web`, and `nnDesk Mobile`.
- **Same-Origin Web Hosting &amp; `/relay` Gateway**: Mounts the static [**nnDesk Web**](https://github.com/kongweiguang/nndesk-web) WASM bundle under `/web/` via `--web-dir` with strict security headers, `ETag / 304`, and `no-cache` asset hygiene, while reverse-proxying HTTP &amp; WebSocket `/relay` on the same port with `TCP_NODELAY` and forged proxy-header stripping — enabling single-domain HTTPS deployment with zero CORS friction.
- **Embedded Iroh 1.5 Relay, Dual-Port STUN &amp; Hot-Rotating QAD TLS**: Serves HTTP/WebSocket `/relay` (default TCP `:3340`), QUIC/UDP Address Discovery (`UDP :7842`), and built-in dual-port STUN (`UDP :3478` / `:3479`, returning RFC 5780 `420` in basic mode and supporting an optional 4-socket full RFC 5780 mode via `--stun-alt-ip`) for P2P hole-punching and encrypted relay fallback. Automatically generates, atomically persists (`0600`), and hot-rotates QAD TLS certificates with PEM pinning.
- **End-to-End Zero-Trust Boundary**: All remote desktop video, audio, input, terminal, and file traffic flows directly between clients over Iroh QUIC (TLS 1.3) end-to-end encryption — the server and relay layer **can never decrypt** session payloads.

> Clients only need the server URL: `GET /api/v1/health` automatically advertises `relay_url`, `relay_quic_port`, and the pinned `relay_quic_cert_pem`. See [docs/api.md](docs/api.md) for the complete HTTP/JSON API contract.

## Quick Start

### Option 1: Docker (Recommended)

Images are published on GHCR as `ghcr.io/kongweiguang/nndesk-server` for both `linux/amd64` and `linux/arm64`. Docker Compose reads deployment settings from `.env` in the repository directory (see [.env.example](.env.example)).

#### Single Host / LAN

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server

# Create a private .env (0600 via umask) with a strong random invite code.
umask 077
INVITE_CODE="$(openssl rand -hex 16)"
cat > .env <<EOF
REGISTRATION_MODE=invite
INVITE_CODE=${INVITE_CODE}
NNDESK_VERSION=latest
EOF

docker compose pull
docker compose up -d --wait

# Print the invite code for client registration.
grep '^INVITE_CODE=' .env
```

- Local access uses `http://127.0.0.1:21116` (the default Compose HTTP bind is loopback-only `127.0.0.1:21116`). The generated invite code is required by clients when registering.
- For **LAN access**, set both variables in `.env` and recreate the service; using the server's LAN address explicitly keeps the health advertisement and the auto-generated QAD certificate SAN aligned:

  ```dotenv
  NNDESK_HTTP_BIND=0.0.0.0:21116
  PUBLIC_RELAY_URL=http://192.168.1.10:21116
  ```

  Then open TCP `21116` and UDP `7842`, `3478`, `3479` on the host firewall/security group, and enter `http://192.168.1.10:21116` in the client.
- `NNDESK_VERSION=latest` is convenient for a trial; pin a concrete release such as `NNDESK_VERSION=v0.1.12` for production (see [Upgrades and Rollback](#data-backup-recovery-and-upgrades)).
- Keep `.env` private (mode `0600`). It is already ignored by Git; never commit it.

#### Single-Domain Automatic HTTPS (Caddy)

Requirements: Docker Compose **2.24.4+** (supports `!override`), a DNS `A`/`AAAA` record for `nndesk.example.com` pointing at this host, and public inbound TCP `80`/`443`, UDP `443` (HTTP/3), UDP `7842`, `3478`, and `3479`. Caddy can also issue certificates with only TCP `80`/`443`; UDP `443` is used for HTTP/3. TLS certificates are persisted in the `caddy_data` volume.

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

What the overlay does:

- `compose.caddy.yaml` uses `ports: !override` to **withdraw the direct host exposure of `21116/tcp` and `3340/tcp`** from `nndesk-server`; only UDP `7842`/`3478`/`3479` stay published. Caddy is the only public TCP entry point (`80`/`443`).
- Caddy proxies `https://nndesk.example.com` to `nndesk-server:21116`, sets `NNDESK_SERVER_PUBLIC_RELAY_URL=https://nndesk.example.com`, and trusts Caddy's fixed proxy IP via `NNDESK_SERVER_TRUSTED_PROXIES` so real client IPs and `X-Forwarded-Proto` are handled safely.
- The `Caddyfile` forwards HTTP `/generate_204` directly to `nndesk-server:21116` so Iroh 1.5's captive-portal probe receives the genuine `204` and `X-Iroh-Response` challenge header; all other HTTP requests redirect to HTTPS with `308`.
- Clients only need one address: **`https://nndesk.example.com`**. Use the same `-f compose.yaml -f compose.caddy.yaml` flags for `ps`, `logs`, `pull`, `up -d --wait`, and `down`.

#### Supported Architectures and GHCR Tags

- **Architectures**: `linux/amd64` and `linux/arm64`, published as one multi-architecture image index.
- **Tags**:
  - `vX.Y.Z` and `X.Y.Z`: published for every release, including prereleases such as `v0.1.7-rc.1` and `0.1.7-rc.1`.
  - `X.Y`: only moved by the highest stable patch release on that `major.minor` line.
  - `latest`: only moved by the highest stable release across all stable `v*` tags.
  - Prereleases never update `X.Y` or `latest`, and re-running an older tag never rolls either tag back.
- **Production pinning**: set `NNDESK_VERSION=v0.1.12` (replace with the desired release) and pull `ghcr.io/kongweiguang/nndesk-server:v0.1.12`.

### Option 2: Download Prebuilt Binary

Download prebuilt release archives for **Linux (`x86_64`)**, **Linux (`aarch64`)**, **macOS (`aarch64`)**, and **Windows (`x86_64`)** from [**GitHub Releases**](https://github.com/kongweiguang/nndesk-server/releases). Every archive includes `nndesk-server`, `README.md`, `docs/api.md`, and `LICENSE`; verify downloads with `SHA256SUMS.txt`. Docker users can also pull the multi-arch image directly:

```bash
docker pull ghcr.io/kongweiguang/nndesk-server:v0.1.12
```

### Option 3: Build and Run from Source

Install the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (Edition `2024` / MSRV `1.98`):

```bash
git clone https://github.com/kongweiguang/nndesk-server.git
cd nndesk-server
cargo build --release
```

The binary is built at `target/release/nndesk-server` (`target\release\nndesk-server.exe` on Windows). Run it with your own strong invite code and public relay URL:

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

Built-in dual-port STUN binds `0.0.0.0:3478/udp` and `0.0.0.0:3479/udp` by default. Open all required TCP/UDP ports listed below.

## Ports and Firewall

| Port | Protocol | Purpose | Exposure |
| --- | --- | --- | --- |
| `21116` | TCP | HTTP API (`/api/v1/*`), `/web/`, same-origin `/relay`, `/ping`, `/generate_204` | Direct mode: publish (Compose defaults to loopback `127.0.0.1:21116`; set `NNDESK_HTTP_BIND=0.0.0.0:21116` for LAN). Caddy mode: internal only, not published to the host. |
| `3340` | TCP | Standalone embedded Iroh Relay HTTP/WebSocket endpoint (backward-compatible direct relay) | Direct mode: optional public access. Caddy mode: internal only, not published to the host. |
| `80` | TCP | Caddy HTTP-01/redirect endpoint | Caddy mode only, public. |
| `443` | TCP | Caddy automatic HTTPS | Caddy mode only, public. |
| `443` | UDP | Caddy HTTP/3 (QUIC) | Caddy mode only, public (recommended). |
| `7842` | UDP | Built-in Iroh QAD (QUIC address discovery) | Public in both modes; required for hole-punching probes. |
| `3478` | UDP | Built-in STUN primary observation port | Public in both modes; required for NAT discovery. |
| `3479` | UDP | Built-in STUN alternate observation port | Public in both modes; paired with `3478` for mapping comparison. |

- **UDP cannot go through an ordinary HTTP CDN or TCP-only HTTPS reverse proxy.** Caddy/Nginx/Cloudflare-style HTTPS proxying can terminate TLS for `443/tcp`, but `7842/udp`, `3478/udp`, and `3479/udp` must reach the server host directly (or be port-forwarded) with UDP allowed end to end.
- If external NAT maps UDP ports differently, configure `NNDESK_SERVER_PUBLIC_RELAY_QUIC_PORT` and `NNDESK_SERVER_PUBLIC_STUN_PORTS` (and the corresponding public host settings) so `/api/v1/health` advertises the externally reachable endpoints.
- In Caddy mode, `21116/tcp` and `3340/tcp` are reachable only on the internal Docker `proxy` network; do not open them in the host firewall.
- Docker port publishing can interact with host firewalls (e.g. `ufw`); always verify both the cloud security group and host firewall rules, and test reachability from an external client.

## Configuration

Load a TOML config file with `--config ./nndesk-server.toml`. Precedence order: **CLI flags > `NNDESK_SERVER_*` environment variables > TOML file > defaults**.

```toml
bind = "0.0.0.0:21116"
data_dir = "./data"
relay_bind = "0.0.0.0:3340"
relay_quic_bind = "0.0.0.0:7842"
public_relay_url = "https://nndesk.example.com"
disable_embedded_relay = false
disable_relay_quic = false
# Optional: custom QAD TLS cert chain & private key (auto-generated & persisted in data_dir if omitted)
# relay_tls_cert = "/etc/certs/fullchain.pem"
# relay_tls_key = "/etc/certs/privkey.pem"
registration_mode = "invite"
# Generate with `openssl rand -hex 16`; leaving it empty makes invite mode fail closed at startup.
invite_code = ""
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

## Registration Modes and Security Boundary

### Account Sync and Embedded Relay (Same Instance)

A self-hosted `nndesk-server` provides **both** services in one instance: **multi-device account/device-book sync** (username + password sign-in; Desktop / Web / Mobile share the same account and device directory) and an **embedded Iroh 1.5 encrypted relay** (P2P hole-punching assistance with end-to-end encrypted relay fallback). Clients only enter the server URL and `GET /api/v1/health` advertises the relay endpoints and registration policy.

- `REGISTRATION_MODE` (`NNDESK_SERVER_REGISTRATION_MODE` / TOML `registration_mode` / `--registration-mode`): controls **new account registration only**; existing accounts can still sign in and relay forwarding is unaffected.
- `INVITE_CODE` (`NNDESK_SERVER_INVITE_CODE` / TOML `invite_code` / `--invite-code`): required only in `invite` mode. On the server, view it with `grep '^INVITE_CODE=' .env`; enter that code in the Desktop / Web / Mobile registration dialog to create an account (already signed-in devices do not need to re-enter it).
- Rotating the invite code: edit `INVITE_CODE` in `.env` on the server (with `umask 077`), then recreate **only** `nndesk-server` using the exact Compose files from your deployment: `docker compose up -d --force-recreate --wait nndesk-server` (standalone) or `docker compose -f compose.yaml -f compose.caddy.yaml up -d --force-recreate --wait nndesk-server` (Caddy). Never omit `compose.caddy.yaml` on Caddy deployments, or the server is recreated without the `proxy` network and goes offline. Existing accounts and sessions stay in `/data`. Rejected registration returns HTTP `403` with `error.code` set to `registration_closed` (new registrations disabled) or `invite_code_invalid` (missing or wrong invite code).

| Mode | Behavior | Default |
| --- | --- | --- |
| `closed` | Existing accounts can sign in; `POST /api/v1/auth/register` returns `403`. | **Docker Compose default** (`REGISTRATION_MODE=closed`). Bare binary default is `open`. |
| `invite` | Registration requires a non-empty `invite_code` matching the server; wrong or missing codes are rate-limited. Startup fails closed if `invite` mode has an empty code. | Recommended for private deployments. |
| `open` | Anyone can register; registration is rate-limited per client IP. | Bare binary default. |

> [!NOTE]
> A fresh Docker deployment starts in `closed` mode with no accounts, so set `REGISTRATION_MODE=invite` with a generated `INVITE_CODE` (recommended) or temporarily `open` before the first start. Use `docker compose up -d --wait` after editing `.env` to apply the change.

> [!WARNING]
> **Security Boundary**: `registration_mode` and `invite_code` only control **account registration**. They do **not** restrict access to the Iroh Relay forwarding service (`/relay`): anyone who knows the relay URL can forward traffic through the relay (the server only sees end-to-end encrypted payloads but still carries the bandwidth). If you need to limit relay usage, place the server behind firewall rules, a VPN, or a network allowlist; do not treat the invite code as relay access control.

## Optional: Mount nnDesk Web

The server can host the static [nnDesk Web](https://github.com/kongweiguang/nndesk-web) bundle at `/web/`. Put its built `dist` files in `./web` next to `compose.yaml`, then add the read-only bind mount:

```yaml
    volumes:
      - nndesk_data:/data
      - ./web:/app/web:ro
```

Then recreate the service:

```bash
docker compose up -d --force-recreate --wait
```

The server automatically detects `./web` relative to its `/app` working directory (`--web-dir` / `NNDESK_SERVER_WEB_DIR=/app/web` also works explicitly). Visit `https://<domain>/web/` in Caddy mode or `http://<server>:21116/web/` in direct mode.

## Data, Backup, Recovery, and Upgrades

The named volume `nndesk_data` is mounted at `/data` and contains the SQLite database (`nndesk-server.db`, plus WAL/SHM files while running) and the auto-generated QAD certificate set (`relay-qad-cert.pem`, `relay-qad-key.pem` with mode `0600`, `relay-qad-sans.txt`, `relay-qad-meta.json`). Back up and restore the **whole `/data` directory**, not just the database, and secure backups because they contain the QAD private key.

Use the same `-f compose.yaml -f compose.caddy.yaml` flags in the commands below if you deployed with Caddy.

```bash
# Recommended: stop the server for a consistent SQLite WAL snapshot.
docker compose stop nndesk-server
docker run --rm \
  --volumes-from "$(docker compose ps -aq nndesk-server)" \
  -v "$PWD":/backup alpine \
  tar -czf /backup/nndesk-data-backup.tar.gz -C /data .
docker compose start nndesk-server
```

```bash
# Restore the snapshot (stop the server first; keep ownership and 0600 key permissions).
docker compose stop nndesk-server
docker run --rm \
  --volumes-from "$(docker compose ps -aq nndesk-server)" \
  -v "$PWD":/backup alpine \
  sh -c 'rm -rf /data/* && tar -xzf /backup/nndesk-data-backup.tar.gz -C /data'
docker compose start nndesk-server
```

- If downtime is impossible, copy the entire `/data` directory including `nndesk-server.db`, `-wal`, and `-shm`; copying only `nndesk-server.db` while WAL is active can lose recent writes or produce an inconsistent snapshot. Back up `.env` separately and keep it private (`0600`).
- **Upgrade**: back up first, pin `NNDESK_VERSION=vX.Y.Z` in `.env` (replace with the target release), then run `docker compose pull && docker compose up -d --wait`. Named volumes survive image replacement; avoid `down -v` unless you intend to delete data.
- **Rollback**: set `NNDESK_VERSION` back to the previous pinned version and run `docker compose up -d --wait`. If the newer release changed the database schema incompatibly, restore the pre-upgrade `/data` backup before starting the old image.

## Advanced Deployment and Troubleshooting

### Linux `network_mode: host`

On Linux, host networking makes the server bind directly to host ports `21116/tcp`, `3340/tcp`, `7842/udp`, `3478/udp`, and `3479/udp` without Docker port mapping. Use `network_mode: host` only if you understand these caveats:

- `ports:` is ignored under host networking, and `network_mode: host` is incompatible with the `proxy` network used by `compose.caddy.yaml`; `Caddyfile` upstream `nndesk-server:21116` will not resolve because there is no Docker DNS. Run Caddy/Nginx on the host instead and point it at `127.0.0.1:21116`.
- In host mode, control the server bind with `NNDESK_SERVER_BIND` (for example `127.0.0.1:21116` behind a local reverse proxy, or `0.0.0.0:21116` for LAN). `NNDESK_HTTP_BIND` is only a Compose port-mapping variable and has no effect with host networking. Relay/QAD/STUN still bind wildcard addresses unless configured separately.
- Minimal override example (Compose 2.24.4+):

  ```yaml
  services:
    nndesk-server:
      network_mode: host
      ports: !reset []
      environment:
        NNDESK_SERVER_BIND: 127.0.0.1:21116
  ```

  Apply it with `docker compose -f compose.yaml -f docker-compose.host.yaml up -d --wait` (keep the default bridge mode when using `compose.caddy.yaml`).

### Existing Dual-Domain Caddy/Nginx Reverse Proxy

The server listens over plain HTTP for the API (`:21116`) and embedded relay (`:3340`), and also mounts same-origin `/relay` on `:21116`. If you already run a reverse proxy for two hostnames, keep it and forward to those ports:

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

Start the server with `--public-relay-url https://relay.example.com` (or `NNDESK_SERVER_PUBLIC_RELAY_URL`), configure `trusted_proxies` for your proxy's source CIDR, and enter `https://api.example.com` in [**nnDesk**](https://github.com/kongweiguang/nndesk) or [**nnDesk Mobile**](https://github.com/kongweiguang/nndesk-mobile). Both hostnames pointing to `:21116` also work through the same-origin `/relay` gateway. TLS reverse proxies cannot carry UDP: keep `7842/udp`, `3478/udp`, and `3479/udp` exposed on the server host and make sure the relay hostname resolves to it; the auto-generated QAD certificate includes the `PUBLIC_RELAY_URL` hostname in its SANs.

### Subnet Conflicts

`compose.caddy.yaml` creates the `proxy` network using `${NNDESK_PROXY_SUBNET:-172.30.250.0/24}` and assigns Caddy `${NNDESK_CADDY_IP:-172.30.250.2}`. If that subnet overlaps your LAN, VPC, or another Docker network, override both values in `.env` (the Caddy IP must be inside the chosen subnet and unused):

```dotenv
NNDESK_PROXY_SUBNET=172.31.250.0/24
NNDESK_CADDY_IP=172.31.250.2
```

The trusted proxy CIDR is derived automatically as `${NNDESK_CADDY_IP}/32`. Recreate the network with `docker compose -f compose.yaml -f compose.caddy.yaml down` (do not add `-v`) followed by `up -d --wait`.

### Troubleshooting

- **`请先在 .env 中设置 NNDESK_DOMAIN`**: `NNDESK_DOMAIN` is empty. Set it in `.env` before using `compose.caddy.yaml`.
- **Caddy cannot obtain a certificate**: verify DNS `A`/`AAAA` for `NNDESK_DOMAIN` points to this host, TCP `80`/`443` are reachable and not occupied by another web server, and check `docker compose -f compose.yaml -f compose.caddy.yaml logs caddy`.
- **Registration returns `403`**: check the response `error.code`: `registration_closed` means new registrations are disabled (Compose defaults to `REGISTRATION_MODE=closed`) — set `REGISTRATION_MODE=invite` with a non-empty `INVITE_CODE` (recommended) or `open` in `.env` and recreate the service; `invite_code_invalid` means the invite code is missing or wrong — run `grep '^INVITE_CODE=' .env` on the server to read the current code. Existing accounts can still sign in.
- **Clients fall back to relayed traffic / no QAD or STUN**: check UDP `7842`/`3478`/`3479` in both the cloud security group and host firewall; confirm `curl https://<domain>/api/v1/health` returns `relay_url`, `relay_quic_port`, and `nat_discovery`. Set `PUBLIC_RELAY_URL` to the public host so the auto-generated QAD certificate SAN covers it; for translated UDP ports set `NNDESK_SERVER_PUBLIC_RELAY_QUIC_PORT` and `NNDESK_SERVER_PUBLIC_STUN_PORTS`, and inspect server logs for SAN warnings.
- **Container stuck at `unhealthy`**: run `docker compose logs nndesk-server`; the healthcheck invokes `/usr/local/bin/nndesk-server --healthcheck` against the configured bind/port. Check for port conflicts and configuration validation failures.
- **Permission errors on `/data`**: the container runs as `10001:10001` with `/data` mode `0700`. For a bind mount, run `sudo chown -R 10001:10001 ./data && sudo chmod 0700 ./data`; named volumes are initialized automatically.
- **`/web/` returns `404`**: mount the nnDesk Web bundle at `/app/web:ro` (see [Optional: Mount nnDesk Web](#optional-mount-nndesk-web)) and confirm `index.html` exists in `./web`.
- **Invite code rotation**: edit `INVITE_CODE` in `.env` (with `umask 077`), then recreate only `nndesk-server` with the exact deployment commands in [Account Sync and Embedded Relay](#account-sync-and-embedded-relay-same-instance); on Caddy deployments, do not omit `compose.caddy.yaml`. Existing accounts and sessions remain in `/data`.
- **Need a different HTTP/HTTPS port**: keep an existing reverse proxy in front (see above) or override Caddy's published ports and serve TLS elsewhere; in direct mode change `NNDESK_HTTP_BIND` (host side) rather than the container port.
- **Windows/macOS Docker Desktop**: UDP port publishing and host firewall behavior differ from Linux; if STUN/QAD fails on Docker Desktop, run the binary directly or use a Linux host/VM for production.

## Development and Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
python3 scripts/test-generate-release-notes.py
```

CI also builds the Docker image and runs real container end-to-end checks (non-root UID/GID, Docker healthcheck, HTTP probes including `/generate_204`, SQLite WAL persistence across container recreation, `/data/relay-qad-key.pem` permissions, and graceful `SIGTERM` exit).

## Ecosystem

| Repository | Description |
| --- | --- |
| [**kongweiguang/nndesk**](https://github.com/kongweiguang/nndesk) | Desktop client (controller + host) and headless service `nndesk-host` (Windows / macOS / Linux) |
| [**kongweiguang/nndesk-web**](https://github.com/kongweiguang/nndesk-web) | Official zero-install browser controller (pure Rust/WASM + WebRTC P2P + WebCodecs hardware decode) |
| [**kongweiguang/nndesk-mobile**](https://github.com/kongweiguang/nndesk-mobile) | Official native mobile controller client for Android (Jetpack Compose) &amp; iOS / iPadOS (SwiftUI) |
| [**kongweiguang/nndesk-server**](https://github.com/kongweiguang/nndesk-server) | Single-binary self-hosted server with SQLite account/device sync, embedded Iroh 1.5 relay, UDP QAD &amp; `/web` hosting |

## License

nnDesk Server is licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE), [nnDesk](https://github.com/kongweiguang/nndesk), [nnDesk Web](https://github.com/kongweiguang/nndesk-web), and [nnDesk Mobile](https://github.com/kongweiguang/nndesk-mobile).
