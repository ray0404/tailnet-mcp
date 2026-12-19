# AGENTS.md — Tailnet Control Bridge (`tailnet-mcp`)

Guidance for AI coding agents working in this repository.

## Project Overview

`tailnet-mcp` (`tailnet-control-bridge` v0.2) is a single-user Python **FastMCP** server that exposes local Android Termux shell commands (`run_termux_command`), Tailscale SSH execution (`run_tailnet_ssh`), and read-only host discovery (`list_tailnet_hosts`) over Streamable HTTP (`127.0.0.1:8765/mcp`, plus `/healthz`), fronted externally by Tailscale Funnel. Authentication is handled via OAuth 2.1 + Dynamic Client Registration (DCR) + PKCE gated by a rate-limited browser PIN form (`/consent`) with SQLite persistence (`oauth_state.db`).

## Repository Layout

- `server.py` — Entire application: env config & fail-closed validation, `ConsentRateLimiter`, `SQLitePinOAuthProvider`, `/healthz` and `/consent` Starlette routes, `@mcp.tool()` definitions, and `mcp.run(...)` entrypoint.
- `start.sh` — Hardened Bash launcher (`set -euo pipefail`, sources `.env.local`, sets defaults for `FASTMCP_HTTP_ALLOWED_HOSTS` & `MCP_PUBLIC_URL`, enforces `MCP_ADMIN_PIN`, runs `.venv/bin/python server.py`).
- `pyproject.toml` — Hatchling build configuration (`requires-python = ">=3.11"`, `fastmcp>=2.0.0`, `mcp>=1.0.0`, `starlette>=0.37.0`).
- `.env.example` — Non-secret configuration template.
- `tests/test_server.py` — Stdlib `unittest` suite covering config validation, SQLite OAuth migration/persistence/refresh-after-expiry, `/healthz` & `/consent` routes, and all MCP tools.
- `.gitignore` — Excludes `.venv/`, `.env.local`, `oauth_state.db*`, `.jref/`, `repo*`.
- Untracked local runtime artifacts (DO NOT commit or read secret values into docs/logs): `.env.local`, `oauth_state.db`.

## Runtime & Framework Invariants

- **Installed stack in `.venv`**: Python `3.14.10`, `fastmcp 4.2.10`, `mcp 2.4.0`, `starlette 1.11.1`. Keep code compatible with Python `>=3.11` and FastMCP 4.x APIs.
- **FastMCP Host Protection**: `FASTMCP_HTTP_ALLOWED_HOSTS` is required when serving behind Tailscale Funnel; preserve compatibility with `fastmcp.settings.http_allowed_hosts`.
- **Streamable HTTP Endpoint**: Server binds `127.0.0.1:8765` with default FastMCP path `/mcp`. Do **not** bind `0.0.0.0` unless explicitly requested; TLS and external exposure are delegated to Tailscale Funnel.
- **Sync Tool Execution**: FastMCP 4.x runs synchronous `@mcp.tool()` functions in a worker thread by default (`run_in_thread=True`).
- **Known Base-Class Footgun (`InMemoryOAuthProvider`)**: `SQLitePinOAuthProvider` subclasses `fastmcp.server.auth.providers.in_memory.InMemoryOAuthProvider` (designed for testing). In that base class, `load_access_token()` revokes the paired refresh token on access-token expiry and `_load_state()` does not restore token-pair maps. `SQLitePinOAuthProvider` overrides `load_access_token()`, `load_refresh_token()`, and persists `access_tokens.refresh_token` to fix both behaviors—preserve these overrides when refactoring auth.

## Security Boundaries (Critical)

This server grants **arbitrary shell execution** locally and across SSH peers. Every change must respect these rules:

1. **Never expose or hardcode secrets**: Never print `.env.local` contents, `MCP_ADMIN_PIN`, or tokens from `oauth_state.db`. Never weaken `.gitignore`.
2. **Constant-time comparisons & fail-closed startup**: Compare secrets with `secrets.compare_digest` and avoid accepting empty or placeholder default PINs when refactoring auth.
3. **Prevent argument injection**: When building `ssh` (or any CLI) argv lists, place `"--"` before user-supplied target/host arguments and validate inputs.
4. **Preserve least-privilege file permissions**: Keep `oauth_state.db` restricted to owner-only (`0o600`).
5. **Structured error returns for tools**: Catch expected execution errors (such as `subprocess.TimeoutExpired` and `OSError`) and return structured dicts instead of leaking raw tracebacks to MCP clients.

## Coding Conventions

- Keep the architecture lean and readable—prefer stdlib (`sqlite3`, `subprocess`, `secrets`, `logging`, `pathlib`) over adding heavy dependencies unless clearly justified.
- Use explicit type annotations (`dict`, `Path`, `str | None`) consistent with Python 3.11+ syntax.
- Bound tool outputs (`stdout`/`stderr`) so large command outputs never blow out client LLM context windows.
- Keep `start.sh` POSIX/Bash-safe and avoid hardcoding secrets or machine-specific paths where environment overrides can be used.

## Verification Commands

Always use the project virtual environment (`.venv/bin/python`):

```bash
# Syntax check
.venv/bin/python -m py_compile server.py tests/test_server.py
bash -n start.sh

# Run unit tests (stdlib unittest)
.venv/bin/python -m unittest discover -s tests -v

# Check git diff with 4 lines of context
git diff -U4
```
