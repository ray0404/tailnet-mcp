import html
import json
import logging
import os
import re
import secrets
import shlex
import signal
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastmcp import FastMCP
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
)
from mcp.server.auth.settings import ClientRegistrationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

PUBLIC_URL = os.environ.get("MCP_PUBLIC_URL", "https://YOUR_FUNNEL_URL.ts.net").rstrip("/")
ADMIN_PIN = os.environ.get("MCP_ADMIN_PIN", "")
DB_PATH = Path(os.environ.get("MCP_OAUTH_DB", Path.home() / "tailnet-mcp" / "oauth_state.db"))

INSECURE_DEFAULT_PINS = frozenset({"", "change-me-to-a-strong-pin"})
MAX_STDOUT_CHARS = 8000
MAX_STDERR_CHARS = 4000
MAX_TIMEOUT_SECONDS = 300
PENDING_TXN_TTL_SECONDS = 300
MAX_PENDING_TXNS = 64
CONSENT_RATE_WINDOW_SECONDS = 300
CONSENT_MAX_FAILURES_PER_IP = 5
CONSENT_MAX_FAILURES_PER_TXN = 5
CONSENT_MAX_FAILURES_GLOBAL = 10

SQLITE_TIMEOUT_SECONDS = 10.0
SQLITE_BUSY_TIMEOUT_MS = 10000
TAILSCALE_CACHE_TTL_SECONDS = 15.0
SSH_MULTIPLEX_ENABLED = os.environ.get("MCP_SSH_MULTIPLEX", "1").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
SSH_CONTROL_PERSIST_SECONDS = max(
    0, int(os.environ.get("MCP_SSH_CONTROL_PERSIST", "120"))
)
SSH_CONTROL_PATH = os.environ.get("MCP_SSH_CONTROL_PATH", "%d/.ssh/cm-%C")
STATELESS_HTTP = os.environ.get("MCP_STATELESS_HTTP", "0").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}

_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9:][A-Za-z0-9._:%\[\]-]*$")
_SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
_tailscale_cache_lock = threading.Lock()
_tailscale_cache: tuple[float, list[dict]] | None = None

logger = logging.getLogger("tailnet_mcp")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(os.environ.get("MCP_LOG_LEVEL", "INFO").upper())
    logger.propagate = False


def is_pin_configured(pin: str) -> bool:
    """Return True only when a non-empty, non-placeholder admin PIN is set."""
    stripped = pin.strip()
    return bool(stripped) and stripped not in INSECURE_DEFAULT_PINS


def verify_pin(submitted: str, expected: str) -> bool:
    """Constant-time PIN comparison that fails closed when unconfigured."""
    if not is_pin_configured(expected) or not submitted:
        return False
    return secrets.compare_digest(submitted.encode("utf-8"), expected.encode("utf-8"))


def validate_runtime_config() -> None:
    """Fail closed at server startup if required security configuration is missing."""
    if not is_pin_configured(ADMIN_PIN):
        raise RuntimeError(
            "MCP_ADMIN_PIN is missing or uses an insecure placeholder value. "
            "Set a strong secret in .env.local or the environment before starting."
        )
    if "YOUR_FUNNEL_URL.ts.net" in PUBLIC_URL:
        logger.warning(
            "MCP_PUBLIC_URL is still set to the placeholder value (%s).", PUBLIC_URL
        )


def _decode_output(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _bound_output(
    stdout: str | bytes | None, stderr: str | bytes | None
) -> tuple[str, str, bool]:
    out = _decode_output(stdout)
    err = _decode_output(stderr)
    truncated = len(out) > MAX_STDOUT_CHARS or len(err) > MAX_STDERR_CHARS
    return out[-MAX_STDOUT_CHARS:], err[-MAX_STDERR_CHARS:], truncated


def _preview_command(command: str, limit: int = 120) -> str:
    single_line = command.replace("\r", " ").replace("\n", " ").strip()
    if len(single_line) > limit:
        return single_line[:limit] + "..."
    return single_line


def _validate_timeout(timeout: int) -> str | None:
    if isinstance(timeout, bool) or not isinstance(timeout, int):
        return "timeout must be an integer."
    if timeout < 1 or timeout > MAX_TIMEOUT_SECONDS:
        return f"timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds."
    return None


def _validate_ssh_inputs(host: str, user: str) -> str | None:
    if not host or not _SSH_HOST_RE.fullmatch(host):
        return (
            "Invalid SSH host: must be non-empty, must not start with '-', "
            "and must contain only hostname/IP characters."
        )
    if user and not _SSH_USER_RE.fullmatch(user):
        return (
            "Invalid SSH user: must not start with '-' and must contain only "
            "valid username characters."
        )
    return None


def _build_remote_command(command: str, cwd: str | None) -> tuple[str | None, str | None]:
    if not cwd:
        return command, None
    if any(ch in cwd for ch in ("\x00", "\r", "\n")):
        return None, "Invalid cwd: must not contain newlines or null bytes."
    if cwd == "~":
        cd_target = "~"
    elif cwd.startswith("~/"):
        cd_target = f"~/{shlex.quote(cwd[2:])}"
    else:
        cd_target = shlex.quote(cwd)
    return f"cd -- {cd_target} && {{\n{command}\n}}", None


def _build_ssh_cmd(target: str, remote_command: str) -> list[str]:
    ssh_cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
    ]
    if SSH_MULTIPLEX_ENABLED:
        ssh_cmd.extend(
            [
                "-o", "ControlMaster=auto",
                "-o", f"ControlPersist={SSH_CONTROL_PERSIST_SECONDS}",
                "-o", f"ControlPath={SSH_CONTROL_PATH}",
            ]
        )
    ssh_cmd.extend(["--", target, remote_command])
    return ssh_cmd


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _run_with_process_group(
    cmd: str | list[str],
    *,
    shell: bool,
    cwd: str | None = None,
    timeout: int,
) -> tuple[int | None, str, str, bool, bool]:
    """Run a command in its own session and kill the full process group on timeout."""
    proc = subprocess.Popen(
        cmd,
        shell=shell,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        raw_out, raw_err = proc.communicate(timeout=timeout)
        stdout, stderr, truncated = _bound_output(raw_out, raw_err)
        return proc.returncode, stdout, stderr, False, truncated
    except subprocess.TimeoutExpired as exc:
        _kill_process_group(proc.pid)
        try:
            raw_out, raw_err = proc.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            raw_out, raw_err = exc.stdout, exc.stderr
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        stdout, stderr, truncated = _bound_output(raw_out, raw_err)
        return None, stdout, stderr, True, truncated


def _parse_ssh_config_hosts(config_path: Path | None = None) -> list[str]:
    path = config_path if config_path is not None else Path.home() / ".ssh" / "config"
    if not path.is_file():
        return []
    hosts: list[str] = []
    seen: set[str] = set()
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "host":
            continue
        for alias in parts[1].split():
            if any(ch in alias for ch in ("*", "?", "!")) or alias.startswith("-"):
                continue
            if alias not in seen:
                seen.add(alias)
                hosts.append(alias)
    return hosts


def _clear_tailscale_cache() -> None:
    global _tailscale_cache
    with _tailscale_cache_lock:
        _tailscale_cache = None


def _filter_tailscale_peers(peers: list[dict], online_only: bool) -> list[dict]:
    if not online_only:
        return [dict(item) for item in peers]
    return [dict(item) for item in peers if item["online"]]


def _query_tailscale_peers(
    online_only: bool = False, refresh: bool = False
) -> tuple[list[dict], str | None]:
    global _tailscale_cache
    now = time.monotonic()
    if not refresh:
        with _tailscale_cache_lock:
            if _tailscale_cache is not None:
                cached_at, cached_peers = _tailscale_cache
                if now - cached_at < TAILSCALE_CACHE_TTL_SECONDS:
                    return _filter_tailscale_peers(cached_peers, online_only), None

    try:
        proc = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        return [], "tailscale CLI not found in PATH."
    except subprocess.TimeoutExpired:
        return [], "tailscale status timed out after 10s."
    except OSError as exc:
        return [], f"Failed to execute tailscale status: {exc}"

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()[:200]
        return [], f"tailscale status failed (exit {proc.returncode}): {err}"

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], f"Failed to parse tailscale status JSON: {exc}"

    peer_map = payload.get("Peer") or {}
    peers: list[dict] = []
    for info in peer_map.values():
        dns_name = str(info.get("DNSName") or "").rstrip(".")
        peers.append(
            {
                "hostname": str(info.get("HostName") or ""),
                "dns_name": dns_name,
                "tailscale_ips": list(info.get("TailscaleIPs") or []),
                "os": str(info.get("OS") or ""),
                "online": bool(info.get("Online", False)),
                "active": bool(info.get("Active", False)),
            }
        )
    peers.sort(key=lambda item: (item["dns_name"] or item["hostname"]).lower())
    with _tailscale_cache_lock:
        _tailscale_cache = (time.monotonic(), peers)
    return _filter_tailscale_peers(peers, online_only), None


def _restrict_file_permissions(path: Path) -> None:
    if path.exists():
        os.chmod(path, 0o600)


class ConsentRateLimiter:
    """In-memory sliding-window rate limiter for failed /consent PIN attempts."""

    def __init__(
        self,
        window_seconds: int = CONSENT_RATE_WINDOW_SECONDS,
        max_per_ip: int = CONSENT_MAX_FAILURES_PER_IP,
        max_per_txn: int = CONSENT_MAX_FAILURES_PER_TXN,
        max_global: int = CONSENT_MAX_FAILURES_GLOBAL,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_per_ip = max_per_ip
        self.max_per_txn = max_per_txn
        self.max_global = max_global
        self._ip_failures: dict[str, list[float]] = {}
        self._txn_failures: dict[str, int] = {}
        self._global_failures: list[float] = []

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        self._global_failures = [ts for ts in self._global_failures if ts > cutoff]
        stale_ips: list[str] = []
        for ip, timestamps in self._ip_failures.items():
            recent = [ts for ts in timestamps if ts > cutoff]
            if recent:
                self._ip_failures[ip] = recent
            else:
                stale_ips.append(ip)
        for ip in stale_ips:
            del self._ip_failures[ip]

    def is_blocked(self, client_ip: str, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        self._prune(ts)
        if len(self._global_failures) >= self.max_global:
            return True
        return len(self._ip_failures.get(client_ip, ())) >= self.max_per_ip

    def record_failure(self, client_ip: str, txn_id: str, now: float | None = None) -> bool:
        """Record a failed attempt. Returns True if the txn exceeded its failure limit."""
        ts = time.time() if now is None else now
        self._prune(ts)
        self._global_failures.append(ts)
        self._ip_failures.setdefault(client_ip, []).append(ts)
        count = self._txn_failures.get(txn_id, 0) + 1
        self._txn_failures[txn_id] = count
        if count >= self.max_per_txn:
            self._txn_failures.pop(txn_id, None)
            return True
        return False

    def clear_txn(self, txn_id: str) -> None:
        self._txn_failures.pop(txn_id, None)


class SQLitePinOAuthProvider(InMemoryOAuthProvider):
    """
    OAuth 2.1 + DCR + PKCE provider gated by a single-user PIN form,
    persisting clients, access tokens, and refresh tokens in SQLite.
    """

    def __init__(self, db_path: Path, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # txn_id -> (client, params, expires_at)
        self._pending_txns: dict[
            str, tuple[OAuthClientInformationFull, AuthorizationParams, float]
        ] = {}
        self.rate_limiter = ConsentRateLimiter()
        self._init_db()
        self._load_state()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=SQLITE_TIMEOUT_SECONDS)
        conn.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS};")
        return conn

    def _chmod_db(self) -> None:
        _restrict_file_permissions(self.db_path)
        for suffix in ("-wal", "-shm"):
            _restrict_file_permissions(Path(f"{self.db_path}{suffix}"))

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS access_tokens (
                    token TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    expires_at INTEGER,
                    resource TEXT,
                    refresh_token TEXT
                );
                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    expires_at INTEGER
                );
                """
            )
            # Lightweight migration for pre-v0.2 DBs without access_tokens.refresh_token
            cols = {
                row[1] for row in conn.execute("PRAGMA table_info(access_tokens)")
            }
            if "refresh_token" not in cols:
                conn.execute("ALTER TABLE access_tokens ADD COLUMN refresh_token TEXT")
        self._chmod_db()

    def _load_state(self) -> None:
        now = int(time.time())
        with self._connect() as conn:
            # Prune expired tokens on load so stale credentials do not accumulate
            conn.execute(
                "DELETE FROM access_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            )
            conn.execute(
                "DELETE FROM refresh_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            )

            # 1. Restore registered DCR clients
            for (raw_json,) in conn.execute("SELECT data FROM clients"):
                client = OAuthClientInformationFull.model_validate_json(raw_json)
                self.clients[client.client_id] = client

            # 2. Restore non-expired refresh tokens
            for token, client_id, scopes_json, expires_at in conn.execute(
                "SELECT token, client_id, scopes, expires_at FROM refresh_tokens"
            ):
                self.refresh_tokens[token] = RefreshToken(
                    token=token,
                    client_id=client_id,
                    scopes=json.loads(scopes_json),
                    expires_at=expires_at,
                )

            # 3. Restore non-expired access tokens and rebuild token-pair maps
            for token, client_id, scopes_json, expires_at, resource, refresh_token in conn.execute(
                "SELECT token, client_id, scopes, expires_at, resource, refresh_token FROM access_tokens"
            ):
                self.access_tokens[token] = AccessToken(
                    token=token,
                    client_id=client_id,
                    scopes=json.loads(scopes_json),
                    expires_at=expires_at,
                    resource=resource,
                )
                if refresh_token and refresh_token in self.refresh_tokens:
                    self._access_to_refresh_map[token] = refresh_token
                    self._refresh_to_access_map[refresh_token] = token

    def _sync_tokens_to_db(self) -> None:
        """Persist current access and refresh token maps atomically."""
        with self._connect() as conn:
            conn.execute("DELETE FROM access_tokens")
            conn.executemany(
                "INSERT INTO access_tokens "
                "(token, client_id, scopes, expires_at, resource, refresh_token) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        t.token,
                        t.client_id,
                        json.dumps(t.scopes),
                        t.expires_at,
                        getattr(t, "resource", None),
                        self._access_to_refresh_map.get(t.token),
                    )
                    for t in self.access_tokens.values()
                ],
            )
            conn.execute("DELETE FROM refresh_tokens")
            conn.executemany(
                "INSERT INTO refresh_tokens (token, client_id, scopes, expires_at) "
                "VALUES (?, ?, ?, ?)",
                [
                    (t.token, t.client_id, json.dumps(t.scopes), t.expires_at)
                    for t in self.refresh_tokens.values()
                ],
            )
        self._chmod_db()

    def _prune_pending_txns(self, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        expired = [
            txn_id
            for txn_id, (_, _, expires_at) in self._pending_txns.items()
            if expires_at <= ts
        ]
        for txn_id in expired:
            self._pending_txns.pop(txn_id, None)
            self.rate_limiter.clear_txn(txn_id)

    def get_pending_txn(
        self, txn_id: str, now: float | None = None
    ) -> tuple[OAuthClientInformationFull, AuthorizationParams] | None:
        self._prune_pending_txns(now)
        entry = self._pending_txns.get(txn_id)
        if entry is None:
            return None
        client, params, _ = entry
        return client, params

    def pop_pending_txn(self, txn_id: str) -> tuple[OAuthClientInformationFull, AuthorizationParams] | None:
        entry = self._pending_txns.pop(txn_id, None)
        self.rate_limiter.clear_txn(txn_id)
        if entry is None:
            return None
        client, params, _ = entry
        return client, params

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        await super().register_client(client_info)
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO clients (client_id, data) VALUES (?, ?)",
                (client_info.client_id, client_info.model_dump_json()),
            )
        self._chmod_db()

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        now = time.time()
        self._prune_pending_txns(now)
        if len(self._pending_txns) >= MAX_PENDING_TXNS:
            logger.warning("Rejected /authorize: pending transaction limit (%d) reached.", MAX_PENDING_TXNS)
            raise AuthorizeError(
                error="temporarily_unavailable",
                error_description="Too many pending authorization requests. Try again shortly.",
            )
        txn_id = secrets.token_urlsafe(16)
        self._pending_txns[txn_id] = (client, params, now + PENDING_TXN_TTL_SECONDS)
        return f"{PUBLIC_URL}/consent?txn={txn_id}"

    async def complete_authorization(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        return await super().authorize(client, params)

    async def load_access_token(self, token: str) -> AccessToken | None:  # type: ignore[override]
        """Validate access token without revoking its paired refresh token on expiry."""
        token_obj = self.access_tokens.get(token)
        if token_obj is None:
            return None
        if token_obj.expires_at is not None and token_obj.expires_at <= time.time():
            del self.access_tokens[token_obj.token]
            paired_refresh = self._access_to_refresh_map.pop(token_obj.token, None)
            if paired_refresh and self._refresh_to_access_map.get(paired_refresh) == token_obj.token:
                del self._refresh_to_access_map[paired_refresh]
            with self._connect() as conn:
                conn.execute("DELETE FROM access_tokens WHERE token = ?", (token_obj.token,))
            return None
        return token_obj

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        had_token = refresh_token in self.refresh_tokens
        result = await super().load_refresh_token(client, refresh_token)
        if had_token and refresh_token not in self.refresh_tokens:
            # Base class evicted an expired refresh token; persist removal.
            self._sync_tokens_to_db()
        return result

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        oauth_token = await super().exchange_authorization_code(client, authorization_code)
        self._sync_tokens_to_db()
        return oauth_token

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        oauth_token = await super().exchange_refresh_token(client, refresh_token, scopes)
        self._sync_tokens_to_db()
        return oauth_token

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        await super().revoke_token(token)
        self._sync_tokens_to_db()


auth = SQLitePinOAuthProvider(
    db_path=DB_PATH,
    base_url=PUBLIC_URL,
    client_registration_options=ClientRegistrationOptions(enabled=True),
)
mcp = FastMCP("Tailnet Control Bridge", auth=auth)

_CONSENT_HEADERS = {
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


@mcp.custom_route("/consent", methods=["GET", "POST"])
async def consent_page(request: Request):
    txn_id = request.query_params.get("txn", "")
    pending = auth.get_pending_txn(txn_id)
    if pending is None:
        return HTMLResponse(
            "<h3>Invalid or expired OAuth session.</h3>",
            status_code=400,
            headers=_CONSENT_HEADERS,
        )

    client, params = pending
    client_ip = request.client.host if request.client else "unknown"

    if request.method == "POST":
        if not is_pin_configured(ADMIN_PIN):
            logger.error("Consent POST rejected: MCP_ADMIN_PIN is not securely configured.")
            return HTMLResponse(
                "<h3>Server PIN is not configured.</h3>",
                status_code=503,
                headers=_CONSENT_HEADERS,
            )

        if auth.rate_limiter.is_blocked(client_ip):
            logger.warning("Consent POST rate-limited for ip=%s", client_ip)
            return HTMLResponse(
                "<h3>Too many failed attempts. Please wait and try again.</h3>",
                status_code=429,
                headers=_CONSENT_HEADERS,
            )

        form = await request.form()
        submitted_pin = str(form.get("pin") or "")
        if verify_pin(submitted_pin, ADMIN_PIN):
            popped = auth.pop_pending_txn(txn_id)
            if popped is None:
                return HTMLResponse(
                    "<h3>Invalid or expired OAuth session.</h3>",
                    status_code=400,
                    headers=_CONSENT_HEADERS,
                )
            approved_client, approved_params = popped
            callback_url = await auth.complete_authorization(approved_client, approved_params)
            logger.info(
                "OAuth consent approved client_id=%s redirect_uri=%s ip=%s",
                approved_client.client_id,
                approved_params.redirect_uri,
                client_ip,
            )
            return RedirectResponse(url=callback_url, status_code=302, headers=_CONSENT_HEADERS)

        txn_exhausted = auth.rate_limiter.record_failure(client_ip, txn_id)
        logger.warning(
            "Invalid PIN attempt client_id=%s ip=%s txn_exhausted=%s",
            client.client_id,
            client_ip,
            txn_exhausted,
        )
        if txn_exhausted:
            auth.pop_pending_txn(txn_id)
            return HTMLResponse(
                "<h3>Too many invalid PIN attempts. This OAuth session has been invalidated.</h3>",
                status_code=403,
                headers=_CONSENT_HEADERS,
            )
        return HTMLResponse(
            "<h3>Invalid PIN. Go back and try again.</h3>",
            status_code=403,
            headers=_CONSENT_HEADERS,
        )

    safe_name = html.escape(client.client_name or "Unnamed OAuth client", quote=True)
    safe_client_id = html.escape(client.client_id or "unknown", quote=True)
    safe_redirect = html.escape(str(params.redirect_uri or ""), quote=True)
    scopes_text = " ".join(params.scopes) if params.scopes else "(default)"
    safe_scopes = html.escape(scopes_text, quote=True)

    return HTMLResponse(
        f"""
        <html><body style="font-family:sans-serif;max-width:440px;margin:4rem auto;line-height:1.45;">
          <h2>Authorize Tailnet Control Bridge</h2>
          <div style="background:#f4f4f5;padding:12px;border-radius:6px;margin-bottom:16px;font-size:14px;">
            <div><strong>Client:</strong> {safe_name}</div>
            <div><strong>Client ID:</strong> <code>{safe_client_id}</code></div>
            <div><strong>Redirect URI:</strong> <code>{safe_redirect}</code></div>
            <div><strong>Scopes:</strong> <code>{safe_scopes}</code></div>
          </div>
          <form method="post">
            <label>Enter Termux MCP PIN:</label><br><br>
            <input type="password" name="pin" autofocus required style="padding:8px;width:100%;"><br><br>
            <button type="submit" style="padding:10px 16px;">Approve &amp; Connect</button>
          </form>
        </body></html>
        """,
        headers=_CONSENT_HEADERS,
    )


@mcp.tool()
def run_termux_command(command: str, timeout: int = 30, cwd: str | None = None) -> dict:
    """Execute a shell command locally inside Android Termux."""
    timeout_err = _validate_timeout(timeout)
    if timeout_err:
        return {
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "truncated": False,
            "error": timeout_err,
        }

    resolved_cwd: str | None = None
    if cwd:
        candidate = Path(cwd).expanduser()
        if not candidate.exists() or not candidate.is_dir():
            return {
                "exit_code": None,
                "stdout": "",
                "stderr": "",
                "timed_out": False,
                "truncated": False,
                "error": f"Invalid cwd: directory does not exist ({cwd}).",
            }
        resolved_cwd = str(candidate)

    started = time.monotonic()
    try:
        exit_code, stdout, stderr, timed_out, truncated = _run_with_process_group(
            command,
            shell=True,
            cwd=resolved_cwd,
            timeout=timeout,
        )
        result = {
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": timed_out,
            "truncated": truncated,
        }
        if timed_out:
            result["error"] = f"Command timed out after {timeout}s."
    except OSError as exc:
        result = {
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "truncated": False,
            "error": f"Execution failed: {exc}",
        }

    duration_ms = int((time.monotonic() - started) * 1000)
    logger.info(
        "tool=run_termux_command cwd=%s exit_code=%s timed_out=%s duration_ms=%d cmd=%r",
        resolved_cwd or ".",
        result["exit_code"],
        result["timed_out"],
        duration_ms,
        _preview_command(command),
    )
    return result


@mcp.tool()
def run_tailnet_ssh(
    host: str,
    command: str,
    user: str = "",
    timeout: int = 45,
    cwd: str | None = None,
) -> dict:
    """
    Execute a command on another machine on the Tailscale network via SSH.
    Args:
        host: Tailscale MagicDNS hostname or Tailscale IP (e.g. 'raspi1.dab-ilish.ts.net')
        command: Shell command to execute on the remote host
        user: Optional SSH username (defaults to local SSH config if empty)
        timeout: Maximum execution time in seconds (1-300)
        cwd: Optional remote working directory (supports leading '~/' expansion)
    """
    timeout_err = _validate_timeout(timeout)
    if timeout_err:
        return {
            "target": host,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "truncated": False,
            "error": timeout_err,
        }

    ssh_err = _validate_ssh_inputs(host, user)
    if ssh_err:
        return {
            "target": host,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "truncated": False,
            "error": ssh_err,
        }

    remote_command, cwd_err = _build_remote_command(command, cwd)
    if cwd_err or remote_command is None:
        return {
            "target": f"{user}@{host}" if user else host,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "truncated": False,
            "error": cwd_err or "Invalid cwd.",
        }

    target = f"{user}@{host}" if user else host
    if SSH_MULTIPLEX_ENABLED:
        try:
            (Path.home() / ".ssh").mkdir(mode=0o700, exist_ok=True)
        except OSError:
            pass
    ssh_cmd = _build_ssh_cmd(target, remote_command)
    started = time.monotonic()
    try:
        exit_code, stdout, stderr, timed_out, truncated = _run_with_process_group(
            ssh_cmd,
            shell=False,
            timeout=timeout,
        )
        result = {
            "target": target,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": timed_out,
            "truncated": truncated,
        }
        if timed_out:
            result["error"] = f"SSH command timed out after {timeout}s."
    except OSError as exc:
        result = {
            "target": target,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "truncated": False,
            "error": f"SSH execution failed: {exc}",
        }

    duration_ms = int((time.monotonic() - started) * 1000)
    logger.info(
        "tool=run_tailnet_ssh target=%s cwd=%s exit_code=%s timed_out=%s duration_ms=%d cmd=%r",
        target,
        cwd or ".",
        result["exit_code"],
        result["timed_out"],
        duration_ms,
        _preview_command(command),
    )
    return result


@mcp.tool()
def list_tailnet_hosts(online_only: bool = False, refresh: bool = False) -> dict:
    """
    List known SSH host aliases from ~/.ssh/config and peers from Tailscale status.
    Args:
        online_only: When True, return only Tailscale peers currently marked online
        refresh: When True, bypass the short-lived Tailscale status cache
    """
    ssh_hosts = _parse_ssh_config_hosts()
    peers, ts_warning = _query_tailscale_peers(online_only=online_only, refresh=refresh)
    warnings = [ts_warning] if ts_warning else []
    logger.info(
        "tool=list_tailnet_hosts online_only=%s refresh=%s ssh_hosts=%d tailscale_peers=%d warnings=%d",
        online_only,
        refresh,
        len(ssh_hosts),
        len(peers),
        len(warnings),
    )
    return {
        "ssh_config_hosts": ssh_hosts,
        "tailscale_peers": peers,
        "warnings": warnings,
    }


if __name__ == "__main__":
    validate_runtime_config()
    mcp.run(
        transport="streamable-http",
        host="127.0.0.1",
        port=8765,
        stateless_http=STATELESS_HTTP,
    )
