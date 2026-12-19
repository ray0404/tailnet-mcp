import json
import os
import secrets
import sqlite3
import subprocess
import time
from pathlib import Path
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse
from fastmcp import FastMCP
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
)
from mcp.server.auth.settings import ClientRegistrationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

PUBLIC_URL = os.environ.get("MCP_PUBLIC_URL", "https://YOUR_FUNNEL_URL.ts.net").rstrip("/")
ADMIN_PIN = os.environ.get("MCP_ADMIN_PIN", "change-me-to-a-strong-pin")
DB_PATH = Path(os.environ.get("MCP_OAUTH_DB", Path.home() / "tailnet-mcp" / "oauth_state.db"))


class SQLitePinOAuthProvider(InMemoryOAuthProvider):
    """
    OAuth 2.1 + DCR + PKCE provider gated by a single-user PIN form,
    persisting clients, access tokens, and refresh tokens in SQLite.
    """

    def __init__(self, db_path: Path, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._pending_txns: dict[str, tuple[OAuthClientInformationFull, AuthorizationParams]] = {}
        self._init_db()
        self._load_state()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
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
                    resource TEXT
                );
                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    expires_at INTEGER
                );
                """
            )
        # Restrict DB permissions to owner only (chmod 600)
        os.chmod(self.db_path, 0o600)

    def _load_state(self) -> None:
        now = int(time.time())
        with self._connect() as conn:
            # 1. Restore registered DCR clients
            for (raw_json,) in conn.execute("SELECT data FROM clients"):
                client = OAuthClientInformationFull.model_validate_json(raw_json)
                self.clients[client.client_id] = client

            # 2. Restore non-expired access tokens
            for token, client_id, scopes_json, expires_at, resource in conn.execute(
                "SELECT token, client_id, scopes, expires_at, resource FROM access_tokens"
            ):
                if expires_at is not None and expires_at <= now:
                    continue
                self.access_tokens[token] = AccessToken(
                    token=token,
                    client_id=client_id,
                    scopes=json.loads(scopes_json),
                    expires_at=expires_at,
                    resource=resource,
                )

            # 3. Restore non-expired refresh tokens
            for token, client_id, scopes_json, expires_at in conn.execute(
                "SELECT token, client_id, scopes, expires_at FROM refresh_tokens"
            ):
                if expires_at is not None and expires_at <= now:
                    continue
                self.refresh_tokens[token] = RefreshToken(
                    token=token,
                    client_id=client_id,
                    scopes=json.loads(scopes_json),
                    expires_at=expires_at,
                )

    def _sync_tokens_to_db(self) -> None:
        """Persist current access and refresh token maps atomically."""
        with self._connect() as conn:
            conn.execute("DELETE FROM access_tokens")
            conn.executemany(
                "INSERT INTO access_tokens (token, client_id, scopes, expires_at, resource) VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        t.token,
                        t.client_id,
                        json.dumps(t.scopes),
                        t.expires_at,
                        getattr(t, "resource", None),
                    )
                    for t in self.access_tokens.values()
                ],
            )
            conn.execute("DELETE FROM refresh_tokens")
            conn.executemany(
                "INSERT INTO refresh_tokens (token, client_id, scopes, expires_at) VALUES (?, ?, ?, ?)",
                [
                    (t.token, t.client_id, json.dumps(t.scopes), t.expires_at)
                    for t in self.refresh_tokens.values()
                ],
            )

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        await super().register_client(client_info)
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO clients (client_id, data) VALUES (?, ?)",
                (client_info.client_id, client_info.model_dump_json()),
            )

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        txn_id = secrets.token_urlsafe(16)
        self._pending_txns[txn_id] = (client, params)
        return f"{PUBLIC_URL}/consent?txn={txn_id}"

    async def complete_authorization(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        return await super().authorize(client, params)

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


@mcp.custom_route("/consent", methods=["GET", "POST"])
async def consent_page(request: Request):
    txn_id = request.query_params.get("txn", "")
    if txn_id not in auth._pending_txns:
        return HTMLResponse("<h3>Invalid or expired OAuth session.</h3>", status_code=400)

    if request.method == "POST":
        form = await request.form()
        if form.get("pin") == ADMIN_PIN:
            client, params = auth._pending_txns.pop(txn_id)
            callback_url = await auth.complete_authorization(client, params)
            return RedirectResponse(url=callback_url, status_code=302)
        return HTMLResponse("<h3>Invalid PIN. Go back and try again.</h3>", status_code=403)

    return HTMLResponse(
        """
        <html><body style="font-family:sans-serif;max-width:400px;margin:4rem auto;">
          <h2>Authorize Gemini Tailnet Bridge</h2>
          <form method="post">
            <label>Enter Termux MCP PIN:</label><br><br>
            <input type="password" name="pin" autofocus required style="padding:8px;width:100%;"><br><br>
            <button type="submit" style="padding:10px 16px;">Approve &amp; Connect</button>
          </form>
        </body></html>
        """
    )


@mcp.tool()
def run_termux_command(command: str, timeout: int = 30) -> dict:
    """Execute a shell command locally inside Android Termux."""
    proc = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return {
        "exit_code": proc.returncode,
        "stdout": proc.stdout[-8000:],
        "stderr": proc.stderr[-4000:],
    }


@mcp.tool()
def run_tailnet_ssh(host: str, command: str, user: str = "", timeout: int = 45) -> dict:
    """
    Execute a command on another machine on the Tailscale network via SSH.
    Args:
        host: Tailscale MagicDNS hostname or Tailscale IP (e.g. 'raspi1.dab-ilish.ts.net')
        command: Shell command to execute on the remote host
        user: Optional SSH username (defaults to local SSH config if empty)
    """
    target = f"{user}@{host}" if user else host
    ssh_cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=accept-new",
        target,
        command,
    ]
    proc = subprocess.run(
        ssh_cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return {
        "target": target,
        "exit_code": proc.returncode,
        "stdout": proc.stdout[-8000:],
        "stderr": proc.stderr[-4000:],
    }


if __name__ == "__main__":
    mcp.run(transport="streamable-http", host="127.0.0.1", port=8765)

