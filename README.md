# Tailnet Control Bridge (`tailnet-mcp`)

A lightweight, single-user [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server built with **FastMCP** that bridges remote AI clients to local **Android Termux** shell execution and **Tailscale mesh SSH** hosts over Streamable HTTP. It implements an **OAuth 2.1 + Dynamic Client Registration (DCR) + PKCE** flow gated by a browser-based PIN consent form, with registered clients and issued tokens persisted in SQLite.

## Table of Contents

- [Key Features](#key-features)
- [Tech Stack](#tech-stack)
- [Prerequisites](#prerequisites)
- [Getting Started](#getting-started)
- [Architecture](#architecture)
- [MCP Tools Reference](#mcp-tools-reference)
- [Environment Variables](#environment-variables)
- [Deployment & Tailscale Funnel](#deployment--tailscale-funnel)
- [Security Considerations](#security-considerations)
- [Testing & Verification](#testing--verification)
- [Troubleshooting](#troubleshooting)

---

## Key Features

- **Remote Termux Shell Execution**: Exposes `run_termux_command` to run local shell commands inside Android Termux with configurable timeouts and bounded output.
- **Tailscale Mesh SSH Execution**: Exposes `run_tailnet_ssh` to run non-interactive SSH commands (`BatchMode=yes`) against any Tailnet MagicDNS hostname or IP, with input validation and `--` separator protection against argument injection.
- **Host & Peer Discovery**: Exposes `list_tailnet_hosts` to list configured `~/.ssh/config` host aliases and Tailscale peers (optionally filtered to `online_only=True`).
- **OAuth 2.1 + DCR + PKCE Authentication**: Compatible with remote MCP clients (such as Gemini or Claude web/mobile connectors) that require OAuth 2.1 discovery and dynamic client registration.
- **Hardened Interactive PIN Consent Gate**: Intercepts `/authorize` requests and routes to `/consent?txn=<id>` showing client details, protected by constant-time PIN comparison, fail-closed startup validation, pending-transaction TTL/caps, security headers, and brute-force rate limiting.
- **SQLite State Persistence**: Stores dynamically registered OAuth clients, access tokens, refresh tokens, and token-pair associations in a `chmod 600` WAL-mode SQLite database (`oauth_state.db`), preserving refresh tokens when access tokens expire naturally.
- **Health Endpoint & Streamable HTTP Transport**: Runs locally on `127.0.0.1:8765` (`/mcp`, plus unauthenticated `/healthz`) designed to sit behind Tailscale Funnel for HTTPS termination.

---

## Tech Stack

| Layer | Technology | Notes |
| :--- | :--- | :--- |
| **Language** | Python `>=3.11` | Verified on Python 3.14 in Termux |
| **MCP Framework** | `fastmcp>=2.0.0` (tested on `4.2.10`) | Streamable HTTP server + `InMemoryOAuthProvider` base |
| **MCP Protocol SDK** | `mcp>=1.0.0` (tested on `2.4.0`) | OAuth 2.1 data models & DCR options |
| **HTTP / Routing** | `starlette>=0.37.0` (tested on `1.11.1`) | Custom `/consent` HTML form endpoint |
| **Persistence** | SQLite 3 (`sqlite3` stdlib) | WAL mode, owner-only permissions (`0600`) |
| **Packaging** | Hatchling (`pyproject.toml`) | Package name: `tailnet-control-bridge` |
| **Networking / Tunnel** | Tailscale Funnel + OpenSSH (`ssh`) | Public HTTPS ingress & Tailnet SSH lateral access |

---

## Prerequisites

- **Python 3.11+** with `venv` support
- **OpenSSH client** (`ssh`) configured with key-based auth for target Tailnet hosts (required because `run_tailnet_ssh` enforces `BatchMode=yes`)
- **Tailscale** installed and joined to your Tailnet, with **Tailscale Funnel** enabled for the host if exposing the server to cloud-hosted MCP clients
- *(Optional)* Android **Termux** environment (the server runs on standard Linux too, though `run_termux_command` is intended for local Termux automation)

---

## Getting Started

### 1. Clone the Repository

```bash
git clone <your-repo-url> tailnet-mcp
cd tailnet-mcp
```

### 2. Create a Virtual Environment and Install Dependencies

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

> **Note:** `pyproject.toml` declares `readme = "README.md"` and builds a wheel including `server.py` via Hatchling.

### 3. Configure Environment Secrets

Create a `.env.local` file in the project root (already ignored by `.gitignore`) with a strong admin PIN:

```bash
cp .env.example .env.local
chmod 600 .env.local
# Edit .env.local and replace MCP_ADMIN_PIN with a strong secret
```

Update `MCP_PUBLIC_URL` and `FASTMCP_HTTP_ALLOWED_HOSTS` in `start.sh` to match your own Tailscale Funnel hostname (or export them in your shell / `.env.local`).

### 4. Verify SSH Connectivity (for Tailnet SSH Tool)

Ensure non-interactive key-based SSH works to your target Tailnet hosts before using `run_tailnet_ssh`:

```bash
ssh -o BatchMode=yes -o ConnectTimeout=10 <target-host> "hostname && uptime"
```

### 5. Start the Server

Using the provided launcher script:

```bash
./start.sh
```

Or manually:

```bash
source .venv/bin/activate
export FASTMCP_HTTP_ALLOWED_HOSTS='["your-device.your-tailnet.ts.net", "127.0.0.1", "localhost"]'
export MCP_PUBLIC_URL="https://your-device.your-tailnet.ts.net"
export MCP_ADMIN_PIN="your-strong-pin"
python server.py
```

The server binds to `http://127.0.0.1:8765` and exposes the Streamable HTTP MCP endpoint at `http://127.0.0.1:8765/mcp`.

---

## Architecture

### Directory Structure

```text
tailnet-mcp/
├── server.py          # FastMCP server, SQLitePinOAuthProvider, /healthz & /consent routes, MCP tools
├── start.sh           # Hardened Bash launcher (set -euo pipefail, .env.local loader, fail-closed PIN check)
├── pyproject.toml     # Hatchling package metadata and Python dependencies (v0.2.0)
├── .env.example       # Template for local .env.local configuration
├── tests/
│   └── test_server.py # Stdlib unittest suite (OAuth persistence/expiry, routes, tools, discovery)
├── .gitignore         # Ignores .venv/, .env.local, oauth_state.db*, .jref/, repo*
├── .env.local         # (Untracked, local only) Stores MCP_ADMIN_PIN secret
├── oauth_state.db     # (Untracked, runtime-generated) SQLite OAuth client & token store (0600)
├── README.md          # Project documentation
├── AGENTS.md          # Universal AI agent context and engineering guardrails
└── GEMINI.md          # Gemini CLI context loader
```

### Request & Authentication Lifecycle

```text
Remote MCP Client (e.g., Gemini / Claude)
        │
        │  HTTPS (OAuth 2.1 Discovery, DCR, /authorize, /token, /mcp)
        ▼
Tailscale Funnel (https://<host>.ts.net)
        │
        │  Local reverse proxy → http://127.0.0.1:8765
        ▼
FastMCP Streamable HTTP Server (server.py)
        ├── /healthz               → GET liveness check ({"status": "ok"})
        ├── OAuth Endpoints (FastMCP + SQLitePinOAuthProvider)
        │     ├── /register      → Persists DCR client in SQLite (`clients`)
        │     ├── /authorize     → Stores TTL-bounded pending txn in memory, redirects to /consent?txn=<id>
        │     ├── /consent       → GET renders escaped client info + PIN form; POST rate-limits & validates MCP_ADMIN_PIN
        │     └── /token         → Exchanges code/refresh token, syncs tokens & pairings to SQLite
        │
        └── /mcp (Bearer token verified by SQLitePinOAuthProvider)
              ├── run_termux_command → subprocess.run(..., shell=True, cwd=...)
              ├── run_tailnet_ssh    → subprocess.run(["ssh", ..., "--", target, command])
              └── list_tailnet_hosts → ~/.ssh/config + `tailscale status --json`
```

### SQLite Persistence Schema (`oauth_state.db`)

Initialized automatically by `SQLitePinOAuthProvider._init_db()` in WAL mode with `chmod 0600`:

| Table | Primary Key | Columns | Purpose |
| :--- | :--- | :--- | :--- |
| `clients` | `client_id` | `client_id`, `data` (JSON) | Serialized `OAuthClientInformationFull` records from DCR |
| `access_tokens` | `token` | `token`, `client_id`, `scopes` (JSON), `expires_at`, `resource`, `refresh_token` | Active Bearer access tokens & paired refresh token (auto-migrated from pre-v0.2 DBs) |
| `refresh_tokens` | `token` | `token`, `client_id`, `scopes` (JSON), `expires_at` | Active refresh tokens (restored if unexpired on boot) |

### Key Implementation Details

- **Worker Thread Execution**: In FastMCP 4.x, synchronous `@mcp.tool()` functions execute in a worker thread by default (`run_in_thread=True`), avoiding event-loop blocking during `subprocess.run`.
- **Output Truncation**: Both tools slice output to the **tail** of the stream (`stdout[-8000:]`, `stderr[-4000:]`) to stay within LLM context budgets while preserving the most recent error/result lines.
- **Pending Consent Transactions**: Pending OAuth authorization transactions (`self._pending_txns`) are held in memory only and cleared upon successful PIN submission (or lost on server restart).

---

## MCP Tools Reference

### `run_termux_command`

Execute a shell command locally inside Android Termux (or the local host shell).

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `command` | `str` | *(required)* | Shell command string passed to `subprocess.run(..., shell=True)` |
| `timeout` | `int` | `30` | Maximum execution time in seconds (`1`–`300`) |
| `cwd` | `str \| None` | `None` | Optional working directory (`~` expanded and validated) |

**Returns:**

```json
{
  "exit_code": 0,
  "stdout": "...last 8000 chars...",
  "stderr": "...last 4000 chars...",
  "timed_out": false,
  "truncated": false
}
```

On validation error, `OSError`, or `TimeoutExpired`, returns structured fields (`exit_code: null`, `timed_out`, `truncated`, and `error`).

### `run_tailnet_ssh`

Execute a non-interactive SSH command on another machine in the Tailscale network.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `host` | `str` | *(required)* | Tailscale MagicDNS hostname, alias, or IP (validated; cannot start with `-`) |
| `command` | `str` | *(required)* | Shell command to execute on the remote host |
| `user` | `str` | `""` | Optional SSH username; falls back to `~/.ssh/config` / local user if empty |
| `timeout` | `int` | `45` | Maximum execution time in seconds (`1`–`300`) |
| `cwd` | `str \| None` | `None` | Optional remote working directory (supports leading `~/`) |

**SSH Flags Applied:** `-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ControlMaster=auto -o ControlPersist=120 -o ControlPath=%d/.ssh/cm-%C --` *(multiplexing enabled by default for fast back-to-back SSH calls; uses `%C` to stay within Termux's 108-byte Unix socket path limit)*

**Returns:**

```json
{
  "target": "raspi1.dab-ilish.ts.net",
  "exit_code": 0,
  "stdout": "...last 8000 chars...",
  "stderr": "...last 4000 chars...",
  "timed_out": false,
  "truncated": false
}
```

### `list_tailnet_hosts`

List configured SSH host aliases from `~/.ssh/config` (ignoring wildcards/negations) and peers from `tailscale status --json`. Degrades gracefully with a `warnings` entry if the `tailscale` CLI is unavailable.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `online_only` | `bool` | `false` | When `true`, return only Tailscale peers currently marked online |
| `refresh` | `bool` | `false` | When `true`, bypass the 15-second Tailscale status cache |

**Returns:**

```json
{
  "ssh_config_hosts": ["raspi1"],
  "tailscale_peers": [
    {
      "hostname": "raspi1",
      "dns_name": "raspi1.example.ts.net",
      "tailscale_ips": ["100.64.0.1"],
      "os": "linux",
      "online": true,
      "active": false
    }
  ],
  "warnings": []
}
```

### `read_file`

Safely read a local or remote file slice using byte-range paging (`utf-8` or `base64`, max `65536` bytes per call).

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `path` | `str` | *(required)* | Local or remote file path (supports leading `~/`) |
| `host` | `str` | `""` | Optional SSH host (empty reads locally in Termux) |
| `user` | `str` | `""` | Optional SSH username |
| `offset` | `int` | `0` | Byte offset (`>= 0`) |
| `limit` | `int` | `8000` | Max bytes to read (`1`–`65536`) |
| `encoding` | `str` | `"utf-8"` | `"utf-8"` or `"base64"` |

### `write_file`

Atomically write a local or remote file (max `1 MiB`) via temp file + rename, preserving existing file modes and optionally verifying SHA-256 before replacing. Remote writes stream raw bytes over SSH stdin.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `path` | `str` | *(required)* | Destination path (supports leading `~/`) |
| `content` | `str` | *(required)* | UTF-8 text or base64-encoded bytes |
| `host` | `str` | `""` | Optional SSH host (empty writes locally in Termux) |
| `user` | `str` | `""` | Optional SSH username |
| `encoding` | `str` | `"utf-8"` | `"utf-8"` or `"base64"` |
| `create_dirs` | `bool` | `false` | Create missing parent directories when `true` |
| `verify_sha256` | `bool` | `true` | Verify SHA-256 digest before atomic replace |

### `tailnet_copy`

Copy files between Termux and a Tailnet host—or relay directly between two Tailnet hosts (`scp -3`)—with SSH multiplexing and `--` separator protection.

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `src` | `str` | *(required)* | Local path or `host:path` / `user@host:path` |
| `dst` | `str` | *(required)* | Local path or `host:path` / `user@host:path` |
| `timeout` | `int` | `120` | Max copy duration in seconds (`1`–`300`) |

### `run_tailnet_batch`

Run one shell command concurrently across up to `32` unique Tailnet SSH hosts (`max_concurrency` default `5`, cap `10`), reusing multiplexed SSH sockets and capping per-host output (`2000` stdout / `1000` stderr chars) with a `{total, ok, failed, timed_out, blocked}` summary.

### Background Jobs (`start_job`, `poll_job`, `cancel_job`, `list_jobs`)

Run detached long-lived commands locally or over SSH without hitting the 300s tool timeout or Funnel request timeouts. Job metadata is stored in an additive SQLite `jobs` table (`oauth_state.db`) with `0600` stdout/stderr spool files under `MCP_JOBS_DIR` (`0700`). Dead `"running"` jobs are reconciled as `"orphaned"` on server restart.

- `start_job(command, host="", user="", cwd=None, confirm=False)` — launch detached job (max `16` active)
- `poll_job(job_id, stdout_offset=0, stderr_offset=0, max_bytes=8000)` — incremental byte-offset log reading
- `cancel_job(job_id)` — kill the full process group and mark `"cancelled"`
- `list_jobs(status="", limit=25)` — list recent jobs (optional filter: `running`, `completed`, `failed`, `cancelled`, `orphaned`)

### Admin Control Plane (`GET`/`POST /admin`)

PIN-gated Starlette dashboard (same `MCP_ADMIN_PIN`, rate limiter, and security headers as `/consent`) using short-lived in-memory CSRF session tokens (`5m` TTL) to view registered OAuth clients, revoke active access/refresh tokens by SHA-256 prefix (raw tokens are never rendered in HTML), revoke clients, and inspect the latest 50 rows of the SQLite `audit_log` table.

---

## Environment Variables

### Required

| Variable | Description | Default / Fallback |
| :--- | :--- | :--- |
| `MCP_PUBLIC_URL` | External HTTPS origin exposed via Tailscale Funnel (no trailing slash). Used as OAuth `base_url` and `/consent` redirect base. | `https://YOUR_FUNNEL_URL.ts.net` *(overridden in `start.sh`)* |
| `MCP_ADMIN_PIN` | Secret PIN/passphrase checked on `POST /consent` before issuing OAuth authorization codes. **Required — startup fails closed if unset or placeholder.** | `""` *(fail-closed)* |

### Optional

| Variable | Description | Default |
| :--- | :--- | :--- |
| `MCP_OAUTH_DB` | Path to the SQLite OAuth state database file | `~/tailnet-mcp/oauth_state.db` |
| `MCP_LOG_LEVEL` | Logging level for audit and auth events | `INFO` |
| `MCP_SSH_MULTIPLEX` | Enable OpenSSH `ControlMaster` connection reuse for `run_tailnet_ssh` (`0`/`false` to disable) | `1` |
| `MCP_SSH_CONTROL_PERSIST` | Seconds to keep idle SSH master sockets alive | `120` |
| `MCP_SSH_CONTROL_PATH` | OpenSSH `ControlPath` template (defaults to `%d/.ssh/cm-%C` for Termux path-length safety) | `%d/.ssh/cm-%C` |
| `MCP_STATELESS_HTTP` | Run FastMCP Streamable HTTP in stateless mode (`1`/`true` to enable; resilient to mid-sequence restarts) | `0` |
| `MCP_BLOCK_DESTRUCTIVE` | Enable destructive-command policy guard on shell/SSH tools (override per-call with `confirm=True`) | `0` |
| `MCP_JOBS_DIR` | Directory for `0600` background job stdout/stderr spool files (`0700` dir) | `<db-parent>/jobs` |
| `FASTMCP_HTTP_ALLOWED_HOSTS` | JSON array of allowed `Host` headers for FastMCP DNS-rebinding protection | Set in `start.sh` (`["termux.dab-ilish.ts.net", "127.0.0.1", "localhost"]`) |

---

## Deployment & Tailscale Funnel

This server is designed to run locally on `127.0.0.1:8765` and be published via **Tailscale Funnel** (which provides automatic Let's Encrypt TLS certificates for `*.ts.net` domains).

### 1. Expose Local Port via Tailscale Funnel

```bash
# Forward HTTPS traffic on port 443 to the local FastMCP server
tailscale funnel --bg 8765
```

Check active Funnel status:

```bash
tailscale funnel status
```

### 2. Run the Server Persistently (Termux / Linux)

On Android Termux, keep the session alive inside `tmux` and acquire a wake lock to prevent Android from suspending the process:

```bash
termux-wake-lock
tmux new -s tailnet-mcp './start.sh'
```

### 3. Connect Your MCP Client

Point your OAuth-capable MCP client to:

```text
https://<your-device>.<your-tailnet>.ts.net/mcp
```

When prompted by the client to authorize:
1. The client registers via OAuth DCR and opens `https://<your-device>.<your-tailnet>.ts.net/consent?txn=...`.
2. Enter your `MCP_ADMIN_PIN` and click **Approve & Connect**.
3. The server redirects back to the client's callback URI with the authorization code, exchanges it for access + refresh tokens, and persists both to `oauth_state.db`.

---

## Security Considerations

> **High-Privilege Bridge:** Any authenticated OAuth bearer token grants **unrestricted shell execution** on the local Termux host and **non-interactive SSH access** to reachable Tailnet peers. Treat `MCP_ADMIN_PIN` and `oauth_state.db` as root-equivalent credentials.

Current security posture (v0.2):
- **Never commit `.env.local` or `oauth_state.db*`** — both are excluded via `.gitignore`.
- **Fail-closed PIN & constant-time checks** — server refuses to start without a non-placeholder `MCP_ADMIN_PIN`, uses `secrets.compare_digest`, and enforces sliding-window rate limiting (per-IP, per-session, and global) on `POST /consent`.
- **Pending consent protections** — `/consent` escapes client metadata to prevent XSS, sets `Cache-Control: no-store` and `X-Frame-Options: DENY`, and bounds `_pending_txns` with a 5-minute TTL and max cap of 64 entries.
- **Argument-injection protection** — `run_tailnet_ssh` validates `host`/`user` characters and inserts `"--"` before the SSH target.
- **Audit logging** — tool executions log timestamp, target/`cwd`, exit code, timeout flag, duration, and single-line command preview to stderr.
- **Restrict SSH blast radius** — configure dedicated SSH keys or restricted `~/.ssh/config` entries for hosts you want accessible via `run_tailnet_ssh`.
- **Avoid exposing Funnel when unused** — run `tailscale funnel --https=443 off` if you do not need continuous remote access.

---

## Testing & Verification

```bash
# 1. Verify syntax
.venv/bin/python -m py_compile server.py tests/test_server.py
bash -n start.sh

# 2. Run automated unit tests (stdlib unittest, zero extra dependencies)
.venv/bin/python -m unittest discover -s tests -v

# 3. Verify health and OAuth discovery endpoints while server is running
curl -s http://127.0.0.1:8765/healthz | python -m json.tool
curl -s http://127.0.0.1:8765/.well-known/oauth-authorization-server | python -m json.tool

# 4. Verify unauthenticated /mcp rejects access (expects 401)
curl -i http://127.0.0.1:8765/mcp
```

---

## Troubleshooting

### `400 Bad Request` / `Invalid Host header` via Tailscale Funnel

**Cause:** FastMCP's Host header validation rejected the incoming Funnel hostname.

**Solution:** Ensure `FASTMCP_HTTP_ALLOWED_HOSTS` includes your exact `*.ts.net` hostname as a valid JSON array:

```bash
export FASTMCP_HTTP_ALLOWED_HOSTS='["your-device.your-tailnet.ts.net", "127.0.0.1", "localhost"]'
```

### `Invalid or expired OAuth session.` on `/consent`

**Cause:** Pending OAuth consent transactions (`_pending_txns`) are stored in memory with a 5-minute TTL and invalidated after 5 failed PIN attempts or a server restart.

**Solution:** Re-initiate the OAuth connection from your MCP client.

### `MCP_ADMIN_PIN is missing or uses an insecure placeholder`

**Cause:** Fail-closed startup validation blocked the server because `.env.local` is missing, empty, or still contains the placeholder value.

**Solution:** Copy `.env.example` to `.env.local`, set a strong `MCP_ADMIN_PIN`, and run `chmod 600 .env.local`.

### `run_tailnet_ssh` Fails with `Permission denied` or Hangs

**Cause:** `run_tailnet_ssh` passes `-o BatchMode=yes`, which disables interactive password prompts and requires SSH keys (or Tailscale SSH).

**Solution:** Test `ssh -v -o BatchMode=yes <host> true` directly from Termux to verify key resolution and `~/.ssh/config`.
