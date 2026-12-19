import base64
import concurrent.futures
import contextlib
import hashlib
import html
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Iterator, NotRequired, TypedDict
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastmcp import FastMCP
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from fastmcp.server.dependencies import get_access_token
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
BLOCK_DESTRUCTIVE = os.environ.get("MCP_BLOCK_DESTRUCTIVE", "0").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
AUDIT_LOG_MAX_ROWS = 1000
ADMIN_SESSION_TTL_SECONDS = 300
MAX_ADMIN_SESSIONS = 16
MAX_FILE_READ_BYTES = 65536
MAX_FILE_WRITE_BYTES = 1_048_576
MAX_BATCH_HOSTS = 32
MAX_BATCH_CONCURRENCY = 10
BATCH_STDOUT_CHARS = 2000
BATCH_STDERR_CHARS = 1000
JOBS_DIR = Path(os.environ.get("MCP_JOBS_DIR", str(DB_PATH.parent / "jobs")))
MAX_ACTIVE_JOBS = 16
JOB_POLL_MAX_BYTES = 65536
JOB_RETENTION_ROWS = 100

_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9:][A-Za-z0-9._:%\[\]-]*$")
_SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
_DESTRUCTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "recursive force delete targeting root or home",
        re.compile(
            r"\brm\s+(?:-[A-Za-z]*[rR][A-Za-z]*f|-[A-Za-z]*f[A-Za-z]*[rR]|"
            r"--recursive\s+--force|--force\s+--recursive|-r\s+-f|-f\s+-r)\s+"
            r"(?:--no-preserve-root\s+)?(?:/\*?|~/?|\$HOME/?)(?:\s|$)"
        ),
    ),
    (
        "filesystem formatting or partition wipe",
        re.compile(r"\b(?:mkfs(?:\.[A-Za-z0-9_-]+)?|wipefs|fdisk|parted)\b"),
    ),
    (
        "raw block-device write via dd",
        re.compile(r"\bdd\b[^\n;|&]*\bof=/dev/"),
    ),
    (
        "system shutdown or reboot",
        re.compile(r"\b(?:shutdown|reboot|poweroff|halt)\b"),
    ),
    (
        "fork bomb",
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    ),
    (
        "recursive chmod/chown on root",
        re.compile(r"\b(?:chmod|chown)\s+-[A-Za-z]*R[A-Za-z]*\s+\S+\s+/(?:\*|\s|$)"),
    ),
)
_tailscale_cache_lock = threading.Lock()
_tailscale_cache: tuple[float, list[dict]] | None = None


class CommandResult(TypedDict):
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    blocked: NotRequired[bool]
    error: NotRequired[str]


class SSHCommandResult(CommandResult):
    target: str


class TailnetPeer(TypedDict):
    hostname: str
    dns_name: str
    tailscale_ips: list[str]
    os: str
    online: bool
    active: bool


class TailnetHostsResult(TypedDict):
    ssh_config_hosts: list[str]
    tailscale_peers: list[TailnetPeer]
    warnings: list[str]


class FileReadResult(TypedDict):
    path: str
    host: str
    offset: int
    bytes_read: int
    total_size: int | None
    eof: bool
    truncated: bool
    encoding: str
    content: str
    error: NotRequired[str]


class FileWriteResult(TypedDict):
    path: str
    host: str
    bytes_written: int
    sha256: str
    verified: bool
    error: NotRequired[str]


class CopyResult(TypedDict):
    src: str
    dst: str
    relay: bool
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    error: NotRequired[str]


class BatchSummary(TypedDict):
    total: int
    ok: int
    failed: int
    timed_out: int
    blocked: int


class BatchResult(TypedDict):
    summary: BatchSummary
    results: list[SSHCommandResult]
    error: NotRequired[str]


class JobStartResult(TypedDict):
    job_id: str
    status: str
    host: str
    pid: int | None
    started_at: int
    blocked: NotRequired[bool]
    error: NotRequired[str]


class JobPollResult(TypedDict):
    job_id: str
    status: str
    host: str
    command: str
    pid: int | None
    exit_code: int | None
    started_at: int
    finished_at: int | None
    stdout: str
    stderr: str
    next_stdout_offset: int
    next_stderr_offset: int
    stdout_total_bytes: int
    stderr_total_bytes: int
    done: bool
    error: NotRequired[str]


class JobCancelResult(TypedDict):
    job_id: str
    status: str
    signal_sent: bool
    error: NotRequired[str]


class JobSummary(TypedDict):
    job_id: str
    status: str
    host: str
    command: str
    pid: int | None
    exit_code: int | None
    started_at: int
    finished_at: int | None


class JobListResult(TypedDict):
    jobs: list[JobSummary]
    error: NotRequired[str]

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


def _token_ref(raw_token: str) -> str:
    """Return a non-secret display/lookup reference for an OAuth token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()[:16]


def _current_client_id() -> str | None:
    try:
        tok = get_access_token()
    except Exception:
        return None
    if tok is None:
        return None
    return getattr(tok, "client_id", None)


def _check_destructive_command(command: str) -> str | None:
    """Return a reason string if command matches a high-risk destructive pattern."""
    for reason, pattern in _DESTRUCTIVE_PATTERNS:
        if pattern.search(command):
            return reason
    return None


def _validate_file_path(path: str) -> str | None:
    if not path or not path.strip():
        return "Invalid path: must be non-empty."
    if any(ch in path for ch in ("\x00", "\r", "\n")):
        return "Invalid path: must not contain newlines or null bytes."
    return None


def _remote_path_expr(path: str) -> str:
    """Build a POSIX-safe path expression supporting leading '~/' expansion."""
    if path == "~":
        return "~"
    if path.startswith("~/"):
        return f"~/{shlex.quote(path[2:])}"
    return shlex.quote(path)


def _parse_copy_endpoint(spec: str) -> tuple[bool, str, str, str | None]:
    """
    Parse a local path or scp remote spec (host:path / user@host:path).
    Returns (is_remote, host, user, error).
    """
    if not spec or not spec.strip():
        return False, "", "", "Endpoint must be non-empty."
    if any(ch in spec for ch in ("\x00", "\r", "\n")):
        return False, "", "", "Endpoint must not contain newlines or null bytes."
    if spec.startswith("-"):
        return False, "", "", "Endpoint must not start with '-'."
    # Treat leading /, ./, ../, ~ as local paths even if they contain ':'.
    if spec.startswith(("/", "./", "../", "~")):
        return False, "", "", None
    if ":" not in spec:
        return False, "", "", None
    target_part, remote_path = spec.split(":", 1)
    if not remote_path:
        return False, "", "", "Remote endpoint must include a path after ':'."
    if "@" in target_part:
        user, host = target_part.split("@", 1)
        if not user:
            return False, "", "", "Invalid SSH user in endpoint."
    else:
        user, host = "", target_part
    err = _validate_ssh_inputs(host, user)
    if err:
        return False, "", "", err
    return True, host, user, None


def _build_scp_cmd(src: str, dst: str, relay: bool = False) -> list[str]:
    cmd = [
        "scp",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
    ]
    if SSH_MULTIPLEX_ENABLED:
        cmd.extend(
            [
                "-o", "ControlMaster=auto",
                "-o", f"ControlPersist={SSH_CONTROL_PERSIST_SECONDS}",
                "-o", f"ControlPath={SSH_CONTROL_PATH}",
            ]
        )
    if relay:
        cmd.append("-3")
    cmd.extend(["--", src, dst])
    return cmd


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
    input_data: bytes | None = None,
    binary: bool = False,
) -> tuple[int | None, str | bytes, str | bytes, bool, bool]:
    """Run a command in its own session and kill the full process group on timeout."""
    use_binary = binary or input_data is not None
    proc = subprocess.Popen(
        cmd,
        shell=shell,
        cwd=cwd,
        stdin=subprocess.PIPE if input_data is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=not use_binary,
        start_new_session=True,
    )
    try:
        raw_out, raw_err = proc.communicate(input=input_data, timeout=timeout)
        if use_binary:
            return proc.returncode, raw_out or b"", raw_err or b"", False, False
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
        if use_binary:
            return None, raw_out or b"", raw_err or b"", True, False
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
        self._admin_sessions: dict[str, float] = {}
        self.rate_limiter = ConsentRateLimiter()
        self._init_db()
        self._load_state()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=SQLITE_TIMEOUT_SECONDS)
        conn.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS};")
        return conn

    @contextlib.contextmanager
    def _open_db(self) -> Iterator[sqlite3.Connection]:
        """Open a SQLite connection, manage transaction commit/rollback, and always close."""
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _chmod_db(self) -> None:
        _restrict_file_permissions(self.db_path)
        for suffix in ("-wal", "-shm"):
            _restrict_file_permissions(Path(f"{self.db_path}{suffix}"))

    def _init_db(self) -> None:
        with self._open_db() as conn:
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
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    client_id TEXT,
                    tool TEXT NOT NULL,
                    target TEXT,
                    command TEXT,
                    exit_code INTEGER,
                    timed_out INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    blocked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    client_id TEXT,
                    host TEXT NOT NULL,
                    command TEXT NOT NULL,
                    cwd TEXT,
                    pid INTEGER,
                    status TEXT NOT NULL,
                    exit_code INTEGER,
                    started_at INTEGER NOT NULL,
                    finished_at INTEGER,
                    stdout_path TEXT NOT NULL,
                    stderr_path TEXT NOT NULL,
                    error TEXT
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
        with self._open_db() as conn:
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
        with self._open_db() as conn:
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
        with self._open_db() as conn:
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
            with self._open_db() as conn:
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

    def record_audit(
        self,
        *,
        tool: str,
        target: str,
        command: str,
        exit_code: int | None,
        timed_out: bool = False,
        duration_ms: int = 0,
        blocked: bool = False,
        client_id: str | None = None,
    ) -> None:
        resolved_client = client_id if client_id is not None else _current_client_id()
        try:
            with self._open_db() as conn:
                conn.execute(
                    "INSERT INTO audit_log "
                    "(ts, client_id, tool, target, command, exit_code, timed_out, duration_ms, blocked) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        int(time.time()),
                        resolved_client,
                        tool,
                        target,
                        _preview_command(command, limit=240),
                        exit_code,
                        1 if timed_out else 0,
                        max(0, int(duration_ms)),
                        1 if blocked else 0,
                    ),
                )
                conn.execute(
                    "DELETE FROM audit_log WHERE id NOT IN "
                    "(SELECT id FROM audit_log ORDER BY id DESC LIMIT ?)",
                    (AUDIT_LOG_MAX_ROWS,),
                )
        except sqlite3.Error as exc:
            logger.warning("Failed to persist audit entry for %s: %s", tool, exc)

    def list_audit_logs(self, limit: int = 50) -> list[dict]:
        bounded = max(1, min(int(limit), AUDIT_LOG_MAX_ROWS))
        with self._open_db() as conn:
            rows = conn.execute(
                "SELECT id, ts, client_id, tool, target, command, exit_code, timed_out, duration_ms, blocked "
                "FROM audit_log ORDER BY id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [
            {
                "id": row[0],
                "ts": row[1],
                "client_id": row[2],
                "tool": row[3],
                "target": row[4],
                "command": row[5],
                "exit_code": row[6],
                "timed_out": bool(row[7]),
                "duration_ms": row[8],
                "blocked": bool(row[9]),
            }
            for row in rows
        ]

    def _prune_admin_sessions(self, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        expired = [tok for tok, exp in self._admin_sessions.items() if exp <= ts]
        for tok in expired:
            self._admin_sessions.pop(tok, None)

    def create_admin_session(self, now: float | None = None) -> str:
        ts = time.time() if now is None else now
        self._prune_admin_sessions(ts)
        while len(self._admin_sessions) >= MAX_ADMIN_SESSIONS:
            oldest = next(iter(self._admin_sessions))
            self._admin_sessions.pop(oldest, None)
        tok = secrets.token_urlsafe(24)
        self._admin_sessions[tok] = ts + ADMIN_SESSION_TTL_SECONDS
        return tok

    def validate_admin_session(self, tok: str, now: float | None = None) -> bool:
        if not tok:
            return False
        ts = time.time() if now is None else now
        self._prune_admin_sessions(ts)
        for existing, exp in self._admin_sessions.items():
            if secrets.compare_digest(existing, tok) and exp > ts:
                self._admin_sessions[existing] = ts + ADMIN_SESSION_TTL_SECONDS
                return True
        return False

    def revoke_admin_session(self, tok: str) -> None:
        if not tok:
            return
        for existing in list(self._admin_sessions):
            if secrets.compare_digest(existing, tok):
                self._admin_sessions.pop(existing, None)

    async def revoke_access_by_ref(self, token_ref: str) -> bool:
        for raw, tok in list(self.access_tokens.items()):
            if secrets.compare_digest(_token_ref(raw), token_ref):
                await self.revoke_token(tok)
                return True
        return False

    async def revoke_refresh_by_ref(self, token_ref: str) -> bool:
        for raw, tok in list(self.refresh_tokens.items()):
            if secrets.compare_digest(_token_ref(raw), token_ref):
                await self.revoke_token(tok)
                return True
        return False

    async def revoke_client(self, client_id: str) -> bool:
        removed = False
        for raw, tok in list(self.access_tokens.items()):
            if tok.client_id == client_id:
                await super().revoke_token(tok)
                removed = True
        for raw, tok in list(self.refresh_tokens.items()):
            if tok.client_id == client_id:
                await super().revoke_token(tok)
                removed = True
        if client_id in self.clients:
            del self.clients[client_id]
            removed = True
        if removed:
            self._sync_tokens_to_db()
            with self._open_db() as conn:
                conn.execute("DELETE FROM clients WHERE client_id = ?", (client_id,))
            self._chmod_db()
        return removed


_JOB_FINAL_STATES = frozenset({"completed", "failed", "cancelled", "orphaned"})
_VALID_JOB_STATUS_FILTERS = frozenset({"", "running", "completed", "failed", "cancelled", "orphaned"})


def _read_spool_slice(path_str: str, offset: int, max_bytes: int) -> tuple[str, int, int]:
    """Read an incremental UTF-8 chunk from a job spool file."""
    path = Path(path_str)
    if not path.is_file():
        return "", offset, 0
    try:
        total = path.stat().st_size
        safe_offset = min(offset, total)
        with path.open("rb") as fh:
            fh.seek(safe_offset)
            data = fh.read(max_bytes)
        return data.decode("utf-8", errors="replace"), safe_offset + len(data), total
    except OSError:
        return "", offset, 0


class JobManager:
    """Detached background job runner backed by SQLite metadata and 0600 spool files."""

    def __init__(self, provider: SQLitePinOAuthProvider, jobs_dir: Path | None = None) -> None:
        self.provider = provider
        self.jobs_dir = jobs_dir if jobs_dir is not None else provider.db_path.parent / "jobs"
        self._lock = threading.Lock()
        self._procs: dict[str, subprocess.Popen] = {}
        self._reconcile_on_startup()

    def _ensure_jobs_dir(self) -> None:
        self.jobs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.jobs_dir, 0o700)

    def _reconcile_on_startup(self) -> None:
        try:
            with self.provider._open_db() as conn:
                rows = conn.execute(
                    "SELECT job_id, pid FROM jobs WHERE status = 'running'"
                ).fetchall()
                now = int(time.time())
                for job_id, pid in rows:
                    alive = False
                    if pid is not None:
                        try:
                            os.kill(pid, 0)
                            alive = True
                        except ProcessLookupError:
                            alive = False
                        except PermissionError:
                            alive = True
                    if not alive:
                        conn.execute(
                            "UPDATE jobs SET status = 'orphaned', finished_at = ?, error = ? "
                            "WHERE job_id = ?",
                            (now, "Server restarted and process is no longer running.", job_id),
                        )
        except sqlite3.Error as exc:
            logger.warning("Failed to reconcile background jobs on startup: %s", exc)

    def _prune_old_jobs(self) -> None:
        with self.provider._open_db() as conn:
            rows = conn.execute(
                "SELECT job_id, stdout_path, stderr_path FROM jobs "
                "WHERE status != 'running' ORDER BY started_at DESC"
            ).fetchall()
            to_remove = rows[JOB_RETENTION_ROWS:]
            for job_id, out_path, err_path in to_remove:
                conn.execute("DELETE FROM jobs WHERE job_id = ?", (job_id,))
                for p in (out_path, err_path):
                    with contextlib.suppress(OSError):
                        Path(p).unlink()

    def _count_running(self) -> int:
        with self.provider._open_db() as conn:
            return int(
                conn.execute("SELECT COUNT(*) FROM jobs WHERE status = 'running'").fetchone()[0]
            )

    def _watch_job(self, job_id: str, proc: subprocess.Popen) -> None:
        rc = proc.wait()
        finished_at = int(time.time())
        with self._lock:
            self._procs.pop(job_id, None)
        final_status = "completed" if rc == 0 else "failed"
        try:
            with self.provider._open_db() as conn:
                conn.execute(
                    "UPDATE jobs SET status = ?, exit_code = ?, finished_at = ? "
                    "WHERE job_id = ? AND status = 'running'",
                    (final_status, rc, finished_at, job_id),
                )
            self._prune_old_jobs()
        except sqlite3.Error as exc:
            logger.warning("Failed to finalize job %s: %s", job_id, exc)

    def start(
        self,
        command: str,
        *,
        host: str = "",
        user: str = "",
        cwd: str | None = None,
        confirm: bool = False,
    ) -> JobStartResult:
        now = int(time.time())
        if not command or not command.strip():
            return {
                "job_id": "", "status": "error", "host": host or "local",
                "pid": None, "started_at": now, "error": "command must be non-empty.",
            }
        if BLOCK_DESTRUCTIVE and not confirm:
            reason = _check_destructive_command(command)
            if reason:
                self.provider.record_audit(
                    tool="start_job", target=host or "local", command=command,
                    exit_code=None, blocked=True,
                )
                return {
                    "job_id": "", "status": "blocked", "host": host or "local",
                    "pid": None, "started_at": now, "blocked": True,
                    "error": f"Blocked by destructive-command policy ({reason}). Re-run with confirm=True if intentional.",
                }

        target_label = "local"
        local_cwd: str | None = None
        if host:
            ssh_err = _validate_ssh_inputs(host, user)
            if ssh_err:
                return {
                    "job_id": "", "status": "error", "host": host,
                    "pid": None, "started_at": now, "error": ssh_err,
                }
            remote_cmd, cwd_err = _build_remote_command(command, cwd)
            if cwd_err or remote_cmd is None:
                return {
                    "job_id": "", "status": "error", "host": host,
                    "pid": None, "started_at": now, "error": cwd_err or "Invalid cwd.",
                }
            target_label = f"{user}@{host}" if user else host
            if SSH_MULTIPLEX_ENABLED:
                with contextlib.suppress(OSError):
                    (Path.home() / ".ssh").mkdir(mode=0o700, exist_ok=True)
            spawn_cmd: str | list[str] = _build_ssh_cmd(target_label, remote_cmd)
            use_shell = False
        else:
            if cwd:
                candidate = Path(cwd).expanduser()
                if not candidate.exists() or not candidate.is_dir():
                    return {
                        "job_id": "", "status": "error", "host": "local",
                        "pid": None, "started_at": now,
                        "error": f"Invalid cwd: directory does not exist ({cwd}).",
                    }
                local_cwd = str(candidate)
            spawn_cmd = command
            use_shell = True

        with self._lock:
            if self._count_running() >= MAX_ACTIVE_JOBS:
                return {
                    "job_id": "", "status": "error", "host": target_label,
                    "pid": None, "started_at": now,
                    "error": f"Active job limit ({MAX_ACTIVE_JOBS}) reached. Poll or cancel existing jobs first.",
                }
            self._ensure_jobs_dir()
            job_id = secrets.token_hex(8)
            stdout_path = self.jobs_dir / f"{job_id}.out"
            stderr_path = self.jobs_dir / f"{job_id}.err"
            out_fd = os.open(stdout_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            err_fd = os.open(stderr_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            try:
                proc = subprocess.Popen(
                    spawn_cmd,
                    shell=use_shell,
                    cwd=local_cwd,
                    stdin=subprocess.DEVNULL,
                    stdout=out_fd,
                    stderr=err_fd,
                    start_new_session=True,
                )
            except OSError as exc:
                os.close(out_fd)
                os.close(err_fd)
                with contextlib.suppress(OSError):
                    stdout_path.unlink()
                    stderr_path.unlink()
                return {
                    "job_id": "", "status": "error", "host": target_label,
                    "pid": None, "started_at": now, "error": f"Failed to start job: {exc}",
                }
            os.close(out_fd)
            os.close(err_fd)

            client_id = _current_client_id()
            with self.provider._open_db() as conn:
                conn.execute(
                    "INSERT INTO jobs "
                    "(job_id, client_id, host, command, cwd, pid, status, exit_code, started_at, finished_at, stdout_path, stderr_path, error) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'running', NULL, ?, NULL, ?, ?, NULL)",
                    (
                        job_id, client_id, target_label, _preview_command(command, limit=240),
                        cwd, proc.pid, now, str(stdout_path), str(stderr_path),
                    ),
                )
            self._procs[job_id] = proc

        watcher = threading.Thread(target=self._watch_job, args=(job_id, proc), daemon=True)
        watcher.start()
        self.provider.record_audit(
            tool="start_job", target=target_label, command=command, exit_code=None,
        )
        return {
            "job_id": job_id,
            "status": "running",
            "host": target_label,
            "pid": proc.pid,
            "started_at": now,
        }

    def poll(
        self,
        job_id: str,
        *,
        stdout_offset: int = 0,
        stderr_offset: int = 0,
        max_bytes: int = 8000,
    ) -> JobPollResult:
        if isinstance(stdout_offset, bool) or not isinstance(stdout_offset, int) or stdout_offset < 0:
            return {
                "job_id": job_id, "status": "error", "host": "", "command": "",
                "pid": None, "exit_code": None, "started_at": 0, "finished_at": None,
                "stdout": "", "stderr": "", "next_stdout_offset": 0, "next_stderr_offset": 0,
                "stdout_total_bytes": 0, "stderr_total_bytes": 0, "done": False,
                "error": "stdout_offset must be >= 0.",
            }
        if isinstance(stderr_offset, bool) or not isinstance(stderr_offset, int) or stderr_offset < 0:
            return {
                "job_id": job_id, "status": "error", "host": "", "command": "",
                "pid": None, "exit_code": None, "started_at": 0, "finished_at": None,
                "stdout": "", "stderr": "", "next_stdout_offset": 0, "next_stderr_offset": 0,
                "stdout_total_bytes": 0, "stderr_total_bytes": 0, "done": False,
                "error": "stderr_offset must be >= 0.",
            }
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1 or max_bytes > JOB_POLL_MAX_BYTES:
            return {
                "job_id": job_id, "status": "error", "host": "", "command": "",
                "pid": None, "exit_code": None, "started_at": 0, "finished_at": None,
                "stdout": "", "stderr": "", "next_stdout_offset": stdout_offset,
                "next_stderr_offset": stderr_offset, "stdout_total_bytes": 0,
                "stderr_total_bytes": 0, "done": False,
                "error": f"max_bytes must be between 1 and {JOB_POLL_MAX_BYTES}.",
            }
        with self.provider._open_db() as conn:
            row = conn.execute(
                "SELECT job_id, host, command, pid, status, exit_code, started_at, finished_at, "
                "stdout_path, stderr_path, error FROM jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        if row is None:
            return {
                "job_id": job_id, "status": "not_found", "host": "", "command": "",
                "pid": None, "exit_code": None, "started_at": 0, "finished_at": None,
                "stdout": "", "stderr": "", "next_stdout_offset": stdout_offset,
                "next_stderr_offset": stderr_offset, "stdout_total_bytes": 0,
                "stderr_total_bytes": 0, "done": False, "error": f"Job not found: {job_id}",
            }
        jid, host, cmd, pid, status, rc, started_at, finished_at, out_path, err_path, err = row
        out_chunk, next_out, total_out = _read_spool_slice(out_path, stdout_offset, max_bytes)
        err_chunk, next_err, total_err = _read_spool_slice(err_path, stderr_offset, max_bytes)
        res: JobPollResult = {
            "job_id": jid,
            "status": status,
            "host": host,
            "command": cmd,
            "pid": pid,
            "exit_code": rc,
            "started_at": started_at,
            "finished_at": finished_at,
            "stdout": out_chunk,
            "stderr": err_chunk,
            "next_stdout_offset": next_out,
            "next_stderr_offset": next_err,
            "stdout_total_bytes": total_out,
            "stderr_total_bytes": total_err,
            "done": status in _JOB_FINAL_STATES,
        }
        if err:
            res["error"] = err
        return res

    def cancel(self, job_id: str) -> JobCancelResult:
        with self.provider._open_db() as conn:
            row = conn.execute(
                "SELECT pid, status, host, command FROM jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        if row is None:
            return {"job_id": job_id, "status": "not_found", "signal_sent": False, "error": f"Job not found: {job_id}"}
        pid, status, host, cmd = row
        if status != "running":
            return {"job_id": job_id, "status": status, "signal_sent": False}

        signal_sent = False
        if pid is not None:
            try:
                os.killpg(pid, signal.SIGKILL)
                signal_sent = True
            except (ProcessLookupError, PermissionError):
                signal_sent = False

        with self.provider._open_db() as conn:
            conn.execute(
                "UPDATE jobs SET status = 'cancelled', finished_at = ? "
                "WHERE job_id = ? AND status = 'running'",
                (int(time.time()), job_id),
            )
        self.provider.record_audit(
            tool="cancel_job", target=host, command=f"job_id={job_id} ({cmd})", exit_code=None,
        )
        return {"job_id": job_id, "status": "cancelled", "signal_sent": signal_sent}

    def list(self, *, status: str = "", limit: int = 25) -> JobListResult:
        if status not in _VALID_JOB_STATUS_FILTERS:
            return {
                "jobs": [],
                "error": f"Invalid status filter: {status}. Use one of running, completed, failed, cancelled, orphaned.",
            }
        bounded = max(1, min(int(limit), JOB_RETENTION_ROWS))
        with self.provider._open_db() as conn:
            if status:
                rows = conn.execute(
                    "SELECT job_id, status, host, command, pid, exit_code, started_at, finished_at "
                    "FROM jobs WHERE status = ? ORDER BY started_at DESC LIMIT ?",
                    (status, bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT job_id, status, host, command, pid, exit_code, started_at, finished_at "
                    "FROM jobs ORDER BY started_at DESC LIMIT ?",
                    (bounded,),
                ).fetchall()
        return {
            "jobs": [
                {
                    "job_id": r[0], "status": r[1], "host": r[2], "command": r[3],
                    "pid": r[4], "exit_code": r[5], "started_at": r[6], "finished_at": r[7],
                }
                for r in rows
            ]
        }


auth = SQLitePinOAuthProvider(
    db_path=DB_PATH,
    base_url=PUBLIC_URL,
    client_registration_options=ClientRegistrationOptions(enabled=True),
)
jobs = JobManager(provider=auth, jobs_dir=JOBS_DIR)
mcp = FastMCP("Tailnet Control Bridge", auth=auth)

_CONSENT_HEADERS = {
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


def _render_admin_dashboard(session_token: str, message: str = "") -> str:
    msg_html = (
        f'<div style="background:#dcfce7;border:1px solid #86efac;padding:10px;border-radius:6px;margin-bottom:16px;">'
        f"{html.escape(message, quote=True)}</div>"
        if message
        else ""
    )
    tok_field = html.escape(session_token, quote=True)

    client_rows = []
    for cid, client in sorted(auth.clients.items()):
        name = html.escape(client.client_name or "Unnamed", quote=True)
        esc_cid = html.escape(cid, quote=True)
        uris = html.escape(", ".join(str(u) for u in (client.redirect_uris or [])), quote=True)
        client_rows.append(
            f"<tr><td>{name}</td><td><code>{esc_cid}</code></td><td><code>{uris}</code></td>"
            f'<td><form method="post" style="margin:0;">'
            f'<input type="hidden" name="session" value="{tok_field}">'
            f'<input type="hidden" name="action" value="revoke_client">'
            f'<input type="hidden" name="client_id" value="{esc_cid}">'
            f'<button type="submit">Revoke Client</button></form></td></tr>'
        )
    clients_html = "".join(client_rows) or '<tr><td colspan="4"><em>No registered clients</em></td></tr>'

    def _fmt_exp(exp: int | None) -> str:
        if exp is None:
            return "never"
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(exp))

    access_rows = []
    for raw, tok in sorted(auth.access_tokens.items(), key=lambda kv: kv[1].client_id):
        ref = _token_ref(raw)
        scopes = html.escape(" ".join(tok.scopes) or "(none)", quote=True)
        access_rows.append(
            f"<tr><td><code>{ref}</code></td><td><code>{html.escape(tok.client_id, quote=True)}</code></td>"
            f"<td><code>{scopes}</code></td><td>{html.escape(_fmt_exp(tok.expires_at), quote=True)}</td>"
            f'<td><form method="post" style="margin:0;">'
            f'<input type="hidden" name="session" value="{tok_field}">'
            f'<input type="hidden" name="action" value="revoke_access">'
            f'<input type="hidden" name="token_ref" value="{ref}">'
            f'<button type="submit">Revoke</button></form></td></tr>'
        )
    access_html = "".join(access_rows) or '<tr><td colspan="5"><em>No active access tokens</em></td></tr>'

    refresh_rows = []
    for raw, tok in sorted(auth.refresh_tokens.items(), key=lambda kv: kv[1].client_id):
        ref = _token_ref(raw)
        scopes = html.escape(" ".join(tok.scopes) or "(none)", quote=True)
        refresh_rows.append(
            f"<tr><td><code>{ref}</code></td><td><code>{html.escape(tok.client_id, quote=True)}</code></td>"
            f"<td><code>{scopes}</code></td><td>{html.escape(_fmt_exp(tok.expires_at), quote=True)}</td>"
            f'<td><form method="post" style="margin:0;">'
            f'<input type="hidden" name="session" value="{tok_field}">'
            f'<input type="hidden" name="action" value="revoke_refresh">'
            f'<input type="hidden" name="token_ref" value="{ref}">'
            f'<button type="submit">Revoke</button></form></td></tr>'
        )
    refresh_html = "".join(refresh_rows) or '<tr><td colspan="5"><em>No active refresh tokens</em></td></tr>'

    audit_rows = []
    for entry in auth.list_audit_logs(limit=50):
        ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(entry["ts"]))
        status = "BLOCKED" if entry["blocked"] else ("TIMEOUT" if entry["timed_out"] else str(entry["exit_code"]))
        audit_rows.append(
            f"<tr><td><code>{html.escape(ts_str, quote=True)}</code></td>"
            f"<td><code>{html.escape(entry['tool'], quote=True)}</code></td>"
            f"<td><code>{html.escape(entry['target'] or '', quote=True)}</code></td>"
            f"<td><code>{html.escape(status, quote=True)}</code></td>"
            f"<td>{entry['duration_ms']}ms</td>"
            f"<td><code>{html.escape(entry['command'] or '', quote=True)}</code></td></tr>"
        )
    audit_html = "".join(audit_rows) or '<tr><td colspan="6"><em>No audit entries yet</em></td></tr>'

    return f"""
    <html><head><style>
      body {{ font-family: sans-serif; max-width: 1000px; margin: 2rem auto; padding: 0 1rem; }}
      table {{ border-collapse: collapse; width: 100%; margin-bottom: 1.5rem; font-size: 13px; }}
      th, td {{ border: 1px solid #d4d4d8; padding: 6px 8px; text-align: left; vertical-align: top; }}
      th {{ background: #f4f4f5; }}
      code {{ word-break: break-all; }}
    </style></head><body>
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h2>Tailnet Control Bridge — Admin</h2>
        <form method="post" style="margin:0;">
          <input type="hidden" name="session" value="{tok_field}">
          <input type="hidden" name="action" value="logout">
          <button type="submit">Log out</button>
        </form>
      </div>
      {msg_html}
      <h3>Registered OAuth Clients</h3>
      <table><thead><tr><th>Name</th><th>Client ID</th><th>Redirect URIs</th><th>Action</th></tr></thead>
      <tbody>{clients_html}</tbody></table>
      <h3>Active Access Tokens</h3>
      <table><thead><tr><th>Token Ref</th><th>Client ID</th><th>Scopes</th><th>Expires</th><th>Action</th></tr></thead>
      <tbody>{access_html}</tbody></table>
      <h3>Active Refresh Tokens</h3>
      <table><thead><tr><th>Token Ref</th><th>Client ID</th><th>Scopes</th><th>Expires</th><th>Action</th></tr></thead>
      <tbody>{refresh_html}</tbody></table>
      <h3>Recent Audit Log (last 50)</h3>
      <table><thead><tr><th>Time (UTC)</th><th>Tool</th><th>Target</th><th>Status</th><th>Dur</th><th>Command / Details</th></tr></thead>
      <tbody>{audit_html}</tbody></table>
    </body></html>
    """


@mcp.custom_route("/admin", methods=["GET", "POST"])
async def admin_page(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    if request.method == "POST":
        if not is_pin_configured(ADMIN_PIN):
            return HTMLResponse(
                "<h3>Server PIN is not configured.</h3>",
                status_code=503,
                headers=_CONSENT_HEADERS,
            )

        form = await request.form()
        session_tok = str(form.get("session") or "")
        action = str(form.get("action") or "view")

        if session_tok and auth.validate_admin_session(session_tok):
            if action == "logout":
                auth.revoke_admin_session(session_tok)
                return HTMLResponse(
                    "<h3>Logged out.</h3><p><a href='/admin'>Sign in again</a></p>",
                    headers=_CONSENT_HEADERS,
                )
            message = ""
            if action == "revoke_access":
                ref = str(form.get("token_ref") or "")
                ok = await auth.revoke_access_by_ref(ref)
                message = f"Revoked access token {ref}." if ok else f"Token {ref} not found."
            elif action == "revoke_refresh":
                ref = str(form.get("token_ref") or "")
                ok = await auth.revoke_refresh_by_ref(ref)
                message = f"Revoked refresh token {ref}." if ok else f"Token {ref} not found."
            elif action == "revoke_client":
                cid = str(form.get("client_id") or "")
                ok = await auth.revoke_client(cid)
                message = f"Revoked client {cid}." if ok else f"Client {cid} not found."
            logger.info("Admin action=%s ip=%s", action, client_ip)
            return HTMLResponse(
                _render_admin_dashboard(session_tok, message=message),
                headers=_CONSENT_HEADERS,
            )

        if auth.rate_limiter.is_blocked(client_ip):
            logger.warning("Admin POST rate-limited for ip=%s", client_ip)
            return HTMLResponse(
                "<h3>Too many failed attempts. Please wait and try again.</h3>",
                status_code=429,
                headers=_CONSENT_HEADERS,
            )

        submitted_pin = str(form.get("pin") or "")
        if verify_pin(submitted_pin, ADMIN_PIN):
            new_session = auth.create_admin_session()
            logger.info("Admin login succeeded ip=%s", client_ip)
            return HTMLResponse(
                _render_admin_dashboard(new_session),
                headers=_CONSENT_HEADERS,
            )

        auth.rate_limiter.record_failure(client_ip, f"admin:{client_ip}")
        logger.warning("Invalid admin PIN attempt ip=%s", client_ip)
        return HTMLResponse(
            "<h3>Invalid PIN.</h3><p><a href='/admin'>Try again</a></p>",
            status_code=403,
            headers=_CONSENT_HEADERS,
        )

    return HTMLResponse(
        """
        <html><body style="font-family:sans-serif;max-width:400px;margin:4rem auto;line-height:1.45;">
          <h2>Tailnet Bridge Admin</h2>
          <form method="post">
            <label>Enter Termux MCP PIN:</label><br><br>
            <input type="password" name="pin" autofocus required style="padding:8px;width:100%;"><br><br>
            <button type="submit" style="padding:10px 16px;">Sign In</button>
          </form>
        </body></html>
        """,
        headers=_CONSENT_HEADERS,
    )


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
def run_termux_command(
    command: str,
    timeout: int = 30,
    cwd: str | None = None,
    confirm: bool = False,
) -> CommandResult:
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

    if BLOCK_DESTRUCTIVE and not confirm:
        reason = _check_destructive_command(command)
        if reason:
            auth.record_audit(
                tool="run_termux_command",
                target=cwd or ".",
                command=command,
                exit_code=None,
                blocked=True,
            )
            logger.warning("Blocked destructive local command (%s): %r", reason, _preview_command(command))
            return {
                "exit_code": None,
                "stdout": "",
                "stderr": "",
                "timed_out": False,
                "truncated": False,
                "blocked": True,
                "error": f"Blocked by destructive-command policy ({reason}). Re-run with confirm=True if intentional.",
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
        result: CommandResult = {
            "exit_code": exit_code,
            "stdout": str(stdout),
            "stderr": str(stderr),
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
    auth.record_audit(
        tool="run_termux_command",
        target=resolved_cwd or ".",
        command=command,
        exit_code=result["exit_code"],
        timed_out=result["timed_out"],
        duration_ms=duration_ms,
    )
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
    confirm: bool = False,
) -> SSHCommandResult:
    """
    Execute a command on another machine on the Tailscale network via SSH.
    Args:
        host: Tailscale MagicDNS hostname or Tailscale IP (e.g. 'raspi1.dab-ilish.ts.net')
        command: Shell command to execute on the remote host
        user: Optional SSH username (defaults to local SSH config if empty)
        timeout: Maximum execution time in seconds (1-300)
        cwd: Optional remote working directory (supports leading '~/' expansion)
        confirm: Set True to override MCP_BLOCK_DESTRUCTIVE guard when enabled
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

    target = f"{user}@{host}" if user else host
    if BLOCK_DESTRUCTIVE and not confirm:
        reason = _check_destructive_command(command)
        if reason:
            auth.record_audit(
                tool="run_tailnet_ssh",
                target=target,
                command=command,
                exit_code=None,
                blocked=True,
            )
            logger.warning(
                "Blocked destructive SSH command target=%s (%s): %r",
                target,
                reason,
                _preview_command(command),
            )
            return {
                "target": target,
                "exit_code": None,
                "stdout": "",
                "stderr": "",
                "timed_out": False,
                "truncated": False,
                "blocked": True,
                "error": f"Blocked by destructive-command policy ({reason}). Re-run with confirm=True if intentional.",
            }

    remote_command, cwd_err = _build_remote_command(command, cwd)
    if cwd_err or remote_command is None:
        return {
            "target": target,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "truncated": False,
            "error": cwd_err or "Invalid cwd.",
        }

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
        result: SSHCommandResult = {
            "target": target,
            "exit_code": exit_code,
            "stdout": str(stdout),
            "stderr": str(stderr),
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
    auth.record_audit(
        tool="run_tailnet_ssh",
        target=target,
        command=command,
        exit_code=result["exit_code"],
        timed_out=result["timed_out"],
        duration_ms=duration_ms,
    )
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
def read_file(
    path: str,
    host: str = "",
    user: str = "",
    offset: int = 0,
    limit: int = 8000,
    encoding: str = "utf-8",
    timeout: int = 30,
) -> FileReadResult:
    """
    Read a local or remote file slice safely with byte-range paging.
    Args:
        path: Local or remote file path (supports leading '~/')
        host: Optional Tailscale/SSH host (empty means local Termux)
        user: Optional SSH username when host is set
        offset: Starting byte offset (>= 0)
        limit: Maximum bytes to read (1-65536)
        encoding: 'utf-8' (default) or 'base64' for binary files
        timeout: Timeout in seconds for remote reads (1-300)
    """
    path_err = _validate_file_path(path)
    if path_err:
        return {
            "path": path, "host": host, "offset": offset, "bytes_read": 0,
            "total_size": None, "eof": False, "truncated": False,
            "encoding": encoding, "content": "", "error": path_err,
        }
    if encoding not in ("utf-8", "base64"):
        return {
            "path": path, "host": host, "offset": offset, "bytes_read": 0,
            "total_size": None, "eof": False, "truncated": False,
            "encoding": encoding, "content": "", "error": "encoding must be 'utf-8' or 'base64'.",
        }
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        return {
            "path": path, "host": host, "offset": 0, "bytes_read": 0,
            "total_size": None, "eof": False, "truncated": False,
            "encoding": encoding, "content": "", "error": "offset must be an integer >= 0.",
        }
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > MAX_FILE_READ_BYTES:
        return {
            "path": path, "host": host, "offset": offset, "bytes_read": 0,
            "total_size": None, "eof": False, "truncated": False,
            "encoding": encoding, "content": "", "error": f"limit must be between 1 and {MAX_FILE_READ_BYTES}.",
        }

    started = time.monotonic()
    if not host:
        target_path = Path(path).expanduser()
        try:
            st = target_path.stat()
            if not target_path.is_file():
                raise OSError(f"Not a regular file: {path}")
            with target_path.open("rb") as fh:
                fh.seek(offset)
                data = fh.read(limit)
            total_size = st.st_size
            bytes_read = len(data)
            eof = (offset + bytes_read) >= total_size
            content = (
                base64.b64encode(data).decode("ascii")
                if encoding == "base64"
                else data.decode("utf-8", errors="replace")
            )
            result: FileReadResult = {
                "path": str(target_path), "host": "", "offset": offset,
                "bytes_read": bytes_read, "total_size": total_size,
                "eof": eof, "truncated": not eof, "encoding": encoding,
                "content": content,
            }
            exit_code: int | None = 0
        except OSError as exc:
            result = {
                "path": path, "host": "", "offset": offset, "bytes_read": 0,
                "total_size": None, "eof": False, "truncated": False,
                "encoding": encoding, "content": "", "error": f"Failed to read file: {exc}",
            }
            exit_code = None
        duration_ms = int((time.monotonic() - started) * 1000)
        auth.record_audit(
            tool="read_file", target="local",
            command=f"{path} offset={offset} limit={limit} enc={encoding}",
            exit_code=exit_code, duration_ms=duration_ms,
        )
        return result

    timeout_err = _validate_timeout(timeout)
    if timeout_err:
        return {
            "path": path, "host": host, "offset": offset, "bytes_read": 0,
            "total_size": None, "eof": False, "truncated": False,
            "encoding": encoding, "content": "", "error": timeout_err,
        }
    ssh_err = _validate_ssh_inputs(host, user)
    if ssh_err:
        return {
            "path": path, "host": host, "offset": offset, "bytes_read": 0,
            "total_size": None, "eof": False, "truncated": False,
            "encoding": encoding, "content": "", "error": ssh_err,
        }

    target = f"{user}@{host}" if user else host
    pexpr = _remote_path_expr(path)
    # Emit total size on stderr line after checking file existence, raw bytes on stdout.
    remote_cmd = (
        f"test -f {pexpr} || {{ echo 'Not a regular file' >&2; exit 2; }}; "
        f"wc -c < {pexpr} >&2; "
        f"tail -c +{offset + 1} -- {pexpr} | head -c {limit}"
    )
    if SSH_MULTIPLEX_ENABLED:
        try:
            (Path.home() / ".ssh").mkdir(mode=0o700, exist_ok=True)
        except OSError:
            pass
    try:
        rc, raw_out, raw_err, timed_out, _ = _run_with_process_group(
            _build_ssh_cmd(target, remote_cmd),
            shell=False,
            timeout=timeout,
            binary=True,
        )
        data = raw_out if isinstance(raw_out, bytes) else raw_out.encode("utf-8")
        err_text = _decode_output(raw_err).strip()
        if timed_out:
            result = {
                "path": path, "host": target, "offset": offset, "bytes_read": 0,
                "total_size": None, "eof": False, "truncated": False,
                "encoding": encoding, "content": "", "error": f"Remote read timed out after {timeout}s.",
            }
        elif rc != 0:
            result = {
                "path": path, "host": target, "offset": offset, "bytes_read": 0,
                "total_size": None, "eof": False, "truncated": False,
                "encoding": encoding, "content": "", "error": err_text or f"Remote read failed (exit {rc}).",
            }
        else:
            total_size: int | None = None
            first_line = err_text.splitlines()[0].strip() if err_text else ""
            if first_line.isdigit():
                total_size = int(first_line)
            bytes_read = len(data)
            eof = (total_size is not None and (offset + bytes_read) >= total_size) or (
                total_size is None and bytes_read < limit
            )
            content = (
                base64.b64encode(data).decode("ascii")
                if encoding == "base64"
                else data.decode("utf-8", errors="replace")
            )
            result = {
                "path": path, "host": target, "offset": offset,
                "bytes_read": bytes_read, "total_size": total_size,
                "eof": eof, "truncated": not eof, "encoding": encoding,
                "content": content,
            }
    except OSError as exc:
        rc = None
        timed_out = False
        result = {
            "path": path, "host": target, "offset": offset, "bytes_read": 0,
            "total_size": None, "eof": False, "truncated": False,
            "encoding": encoding, "content": "", "error": f"SSH execution failed: {exc}",
        }

    duration_ms = int((time.monotonic() - started) * 1000)
    auth.record_audit(
        tool="read_file", target=target,
        command=f"{path} offset={offset} limit={limit} enc={encoding}",
        exit_code=rc, timed_out=timed_out, duration_ms=duration_ms,
    )
    return result


@mcp.tool()
def write_file(
    path: str,
    content: str,
    host: str = "",
    user: str = "",
    encoding: str = "utf-8",
    create_dirs: bool = False,
    verify_sha256: bool = True,
    timeout: int = 45,
) -> FileWriteResult:
    """
    Atomically write a local or remote file via temp file + rename (max 1 MiB).
    Args:
        path: Destination file path (supports leading '~/')
        content: Text content (utf-8) or base64-encoded bytes
        host: Optional Tailscale/SSH host (empty means local Termux)
        user: Optional SSH username when host is set
        encoding: 'utf-8' (default) or 'base64'
        create_dirs: Create missing parent directories when True
        verify_sha256: Verify written SHA-256 digest before atomic replace
        timeout: Timeout in seconds for remote writes (1-300)
    """
    path_err = _validate_file_path(path)
    if path_err:
        return {"path": path, "host": host, "bytes_written": 0, "sha256": "", "verified": False, "error": path_err}
    if encoding not in ("utf-8", "base64"):
        return {
            "path": path, "host": host, "bytes_written": 0, "sha256": "", "verified": False,
            "error": "encoding must be 'utf-8' or 'base64'.",
        }
    try:
        raw_bytes = (
            base64.b64decode(content, validate=True)
            if encoding == "base64"
            else content.encode("utf-8")
        )
    except (ValueError, UnicodeEncodeError) as exc:
        return {
            "path": path, "host": host, "bytes_written": 0, "sha256": "", "verified": False,
            "error": f"Invalid {encoding} content: {exc}",
        }
    if len(raw_bytes) > MAX_FILE_WRITE_BYTES:
        return {
            "path": path, "host": host, "bytes_written": 0, "sha256": "", "verified": False,
            "error": f"Payload exceeds max write size ({MAX_FILE_WRITE_BYTES} bytes).",
        }

    expected_sha = hashlib.sha256(raw_bytes).hexdigest()
    started = time.monotonic()

    if not host:
        target_path = Path(path).expanduser()
        tmp_path: Path | None = None
        try:
            if create_dirs:
                target_path.parent.mkdir(parents=True, exist_ok=True)
            elif not target_path.parent.is_dir():
                raise OSError(f"Parent directory does not exist: {target_path.parent}")
            existed = target_path.exists()
            fd, tmp_name = tempfile.mkstemp(prefix=".tailnet_mcp_tmp.", dir=str(target_path.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            if existed:
                shutil.copymode(target_path, tmp_path)
            verified = False
            if verify_sha256:
                actual_sha = hashlib.sha256(tmp_path.read_bytes()).hexdigest()
                if actual_sha != expected_sha:
                    raise OSError("SHA-256 verification failed on staged temp file.")
                verified = True
            os.replace(tmp_path, target_path)
            tmp_path = None
            result: FileWriteResult = {
                "path": str(target_path), "host": "",
                "bytes_written": len(raw_bytes), "sha256": expected_sha,
                "verified": verified,
            }
            exit_code: int | None = 0
        except OSError as exc:
            if tmp_path is not None and tmp_path.exists():
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
            result = {
                "path": path, "host": "", "bytes_written": 0,
                "sha256": expected_sha, "verified": False,
                "error": f"Failed to write file: {exc}",
            }
            exit_code = None
        duration_ms = int((time.monotonic() - started) * 1000)
        auth.record_audit(
            tool="write_file", target="local",
            command=f"{path} bytes={len(raw_bytes)} sha256={expected_sha[:12]}",
            exit_code=exit_code, duration_ms=duration_ms,
        )
        return result

    timeout_err = _validate_timeout(timeout)
    if timeout_err:
        return {"path": path, "host": host, "bytes_written": 0, "sha256": "", "verified": False, "error": timeout_err}
    ssh_err = _validate_ssh_inputs(host, user)
    if ssh_err:
        return {"path": path, "host": host, "bytes_written": 0, "sha256": "", "verified": False, "error": ssh_err}

    target = f"{user}@{host}" if user else host
    pexpr = _remote_path_expr(path)
    mkdir_stmt = 'mkdir -p -- "$dir" || exit 2;' if create_dirs else 'test -d "$dir" || { echo "Parent directory does not exist" >&2; exit 2; };'
    verify_stmt = (
        f'if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum -- "$tmp" | awk \'{{print $1}}\'); '
        f'elif command -v shasum >/dev/null 2>&1; then got=$(shasum -a 256 -- "$tmp" | awk \'{{print $1}}\'); '
        f'else echo "NO_SHA256" >&2; exit 4; fi; '
        f'test "$got" = "{expected_sha}" || {{ echo "SHA256 mismatch" >&2; exit 3; }};'
        if verify_sha256
        else ""
    )
    remote_cmd = (
        f'target={pexpr}; dir=$(dirname -- "$target"); '
        f"{mkdir_stmt} "
        f'tmp=$(mktemp "$dir/.tailnet_mcp_tmp.XXXXXX") || exit 2; '
        f'trap \'rm -f -- "$tmp"\' EXIT INT TERM; '
        f'cat > "$tmp" || exit 2; '
        f'if [ -e "$target" ]; then chmod --reference="$target" "$tmp" 2>/dev/null || true; fi; '
        f"{verify_stmt} "
        f'mv -f -- "$tmp" "$target" || exit 2; '
        f'trap - EXIT INT TERM'
    )
    if SSH_MULTIPLEX_ENABLED:
        try:
            (Path.home() / ".ssh").mkdir(mode=0o700, exist_ok=True)
        except OSError:
            pass
    try:
        rc, _, raw_err, timed_out, _ = _run_with_process_group(
            _build_ssh_cmd(target, remote_cmd),
            shell=False,
            timeout=timeout,
            input_data=raw_bytes,
            binary=True,
        )
        err_text = _decode_output(raw_err).strip()
        if timed_out:
            result = {
                "path": path, "host": target, "bytes_written": 0,
                "sha256": expected_sha, "verified": False,
                "error": f"Remote write timed out after {timeout}s.",
            }
        elif rc != 0:
            result = {
                "path": path, "host": target, "bytes_written": 0,
                "sha256": expected_sha, "verified": False,
                "error": err_text or f"Remote write failed (exit {rc}).",
            }
        else:
            result = {
                "path": path, "host": target,
                "bytes_written": len(raw_bytes), "sha256": expected_sha,
                "verified": verify_sha256,
            }
    except OSError as exc:
        rc = None
        timed_out = False
        result = {
            "path": path, "host": target, "bytes_written": 0,
            "sha256": expected_sha, "verified": False,
            "error": f"SSH execution failed: {exc}",
        }

    duration_ms = int((time.monotonic() - started) * 1000)
    auth.record_audit(
        tool="write_file", target=target,
        command=f"{path} bytes={len(raw_bytes)} sha256={expected_sha[:12]}",
        exit_code=rc, timed_out=timed_out, duration_ms=duration_ms,
    )
    return result


@mcp.tool()
def tailnet_copy(src: str, dst: str, timeout: int = 120) -> CopyResult:
    """
    Copy a file between Termux and a Tailnet host (or relay between two Tailnet hosts via scp -3).
    Endpoints use local paths or 'host:path' / 'user@host:path'.
    """
    timeout_err = _validate_timeout(timeout)
    if timeout_err:
        return {
            "src": src, "dst": dst, "relay": False, "exit_code": None,
            "stdout": "", "stderr": "", "timed_out": False, "truncated": False, "error": timeout_err,
        }
    src_remote, _, _, src_err = _parse_copy_endpoint(src)
    if src_err:
        return {
            "src": src, "dst": dst, "relay": False, "exit_code": None,
            "stdout": "", "stderr": "", "timed_out": False, "truncated": False, "error": f"Invalid src: {src_err}",
        }
    dst_remote, _, _, dst_err = _parse_copy_endpoint(dst)
    if dst_err:
        return {
            "src": src, "dst": dst, "relay": False, "exit_code": None,
            "stdout": "", "stderr": "", "timed_out": False, "truncated": False, "error": f"Invalid dst: {dst_err}",
        }
    relay = src_remote and dst_remote
    if SSH_MULTIPLEX_ENABLED and (src_remote or dst_remote):
        try:
            (Path.home() / ".ssh").mkdir(mode=0o700, exist_ok=True)
        except OSError:
            pass
    started = time.monotonic()
    try:
        exit_code, stdout, stderr, timed_out, truncated = _run_with_process_group(
            _build_scp_cmd(src, dst, relay=relay),
            shell=False,
            timeout=timeout,
        )
        result: CopyResult = {
            "src": src, "dst": dst, "relay": relay,
            "exit_code": exit_code, "stdout": str(stdout), "stderr": str(stderr),
            "timed_out": timed_out, "truncated": truncated,
        }
        if timed_out:
            result["error"] = f"Copy timed out after {timeout}s."
    except OSError as exc:
        result = {
            "src": src, "dst": dst, "relay": relay, "exit_code": None,
            "stdout": "", "stderr": "", "timed_out": False, "truncated": False,
            "error": f"scp execution failed: {exc}",
        }
    duration_ms = int((time.monotonic() - started) * 1000)
    auth.record_audit(
        tool="tailnet_copy", target=dst, command=f"{src} -> {dst} relay={relay}",
        exit_code=result["exit_code"], timed_out=result["timed_out"], duration_ms=duration_ms,
    )
    return result


@mcp.tool()
def list_tailnet_hosts(online_only: bool = False, refresh: bool = False) -> TailnetHostsResult:
    """
    List known SSH host aliases from ~/.ssh/config and peers from Tailscale status.
    Args:
        online_only: When True, return only Tailscale peers currently marked online
        refresh: When True, bypass the short-lived Tailscale status cache
    """
    ssh_hosts = _parse_ssh_config_hosts()
    peers, ts_warning = _query_tailscale_peers(online_only=online_only, refresh=refresh)
    warnings = [ts_warning] if ts_warning else []
    auth.record_audit(
        tool="list_tailnet_hosts",
        target="tailnet",
        command=f"online_only={online_only} refresh={refresh}",
        exit_code=0 if not warnings else 1,
    )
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


@mcp.tool()
def run_tailnet_batch(
    hosts: list[str],
    command: str,
    user: str = "",
    cwd: str | None = None,
    timeout: int = 30,
    max_concurrency: int = 5,
    confirm: bool = False,
) -> BatchResult:
    """
    Execute a shell command concurrently across multiple Tailnet SSH hosts.
    Reuses multiplexed SSH sockets and caps per-host output to keep context lean.
    """
    unique_hosts: list[str] = []
    seen: set[str] = set()
    for h in hosts:
        if h not in seen:
            seen.add(h)
            unique_hosts.append(h)

    if not unique_hosts:
        return {
            "summary": {"total": 0, "ok": 0, "failed": 0, "timed_out": 0, "blocked": 0},
            "results": [],
            "error": "hosts must contain at least one hostname.",
        }
    if len(unique_hosts) > MAX_BATCH_HOSTS:
        return {
            "summary": {"total": len(unique_hosts), "ok": 0, "failed": 0, "timed_out": 0, "blocked": 0},
            "results": [],
            "error": f"hosts exceeds maximum batch size ({MAX_BATCH_HOSTS}).",
        }
    if isinstance(max_concurrency, bool) or not isinstance(max_concurrency, int) or max_concurrency < 1:
        return {
            "summary": {"total": len(unique_hosts), "ok": 0, "failed": 0, "timed_out": 0, "blocked": 0},
            "results": [],
            "error": "max_concurrency must be an integer >= 1.",
        }

    workers = min(max_concurrency, MAX_BATCH_CONCURRENCY, len(unique_hosts))
    started = time.monotonic()

    def _run_one(h: str) -> SSHCommandResult:
        res = run_tailnet_ssh(h, command, user=user, timeout=timeout, cwd=cwd, confirm=confirm)
        if len(res["stdout"]) > BATCH_STDOUT_CHARS or len(res["stderr"]) > BATCH_STDERR_CHARS:
            res = dict(res)  # type: ignore[assignment]
            res["stdout"] = res["stdout"][-BATCH_STDOUT_CHARS:]
            res["stderr"] = res["stderr"][-BATCH_STDERR_CHARS:]
            res["truncated"] = True
        return res

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        ordered_results = list(pool.map(_run_one, unique_hosts))

    summary: BatchSummary = {
        "total": len(ordered_results),
        "ok": sum(1 for r in ordered_results if r["exit_code"] == 0),
        "failed": sum(
            1 for r in ordered_results
            if r["exit_code"] != 0 and not r["timed_out"] and not r.get("blocked")
        ),
        "timed_out": sum(1 for r in ordered_results if r["timed_out"]),
        "blocked": sum(1 for r in ordered_results if r.get("blocked")),
    }
    duration_ms = int((time.monotonic() - started) * 1000)
    auth.record_audit(
        tool="run_tailnet_batch",
        target=f"{len(unique_hosts)} hosts",
        command=command,
        exit_code=0 if summary["ok"] == summary["total"] else 1,
        timed_out=summary["timed_out"] > 0,
        blocked=summary["blocked"] > 0,
        duration_ms=duration_ms,
    )
    logger.info(
        "tool=run_tailnet_batch hosts=%d ok=%d failed=%d timed_out=%d blocked=%d duration_ms=%d",
        summary["total"], summary["ok"], summary["failed"], summary["timed_out"], summary["blocked"], duration_ms,
    )
    return {"summary": summary, "results": ordered_results}


@mcp.tool()
def start_job(
    command: str,
    host: str = "",
    user: str = "",
    cwd: str | None = None,
    confirm: bool = False,
) -> JobStartResult:
    """
    Launch a detached background command locally or on a Tailnet host via SSH.
    Use poll_job() to stream output incrementally and cancel_job() to terminate it.
    """
    return jobs.start(command, host=host, user=user, cwd=cwd, confirm=confirm)


@mcp.tool()
def poll_job(
    job_id: str,
    stdout_offset: int = 0,
    stderr_offset: int = 0,
    max_bytes: int = 8000,
) -> JobPollResult:
    """Read incremental stdout/stderr output and status for a background job."""
    return jobs.poll(
        job_id,
        stdout_offset=stdout_offset,
        stderr_offset=stderr_offset,
        max_bytes=max_bytes,
    )


@mcp.tool()
def cancel_job(job_id: str) -> JobCancelResult:
    """Cancel a running background job by terminating its process group."""
    return jobs.cancel(job_id)


@mcp.tool()
def list_jobs(status: str = "", limit: int = 25) -> JobListResult:
    """List recent background jobs, optionally filtered by status."""
    return jobs.list(status=status, limit=limit)


if __name__ == "__main__":
    validate_runtime_config()
    mcp.run(
        transport="streamable-http",
        host="127.0.0.1",
        port=8765,
        stateless_http=STATELESS_HTTP,
    )
