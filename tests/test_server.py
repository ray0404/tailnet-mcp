import asyncio
import json
import os
import sqlite3
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

# Ensure tests never touch the operator's real oauth_state.db on import.
_TMP_IMPORT_DIR = tempfile.TemporaryDirectory()
os.environ["MCP_OAUTH_DB"] = str(Path(_TMP_IMPORT_DIR.name) / "import_test.db")
os.environ["MCP_ADMIN_PIN"] = "test-suite-pin-value-1234"
os.environ["MCP_PUBLIC_URL"] = "https://example.ts.net"

from mcp.server.auth.provider import AuthorizationParams, AuthorizeError  # noqa: E402
from mcp.server.auth.settings import ClientRegistrationOptions  # noqa: E402
from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402
from starlette.requests import Request  # noqa: E402

import server  # noqa: E402


def _make_request(
    method: str,
    path: str,
    query: str = "",
    form_body: str = "",
    client_ip: str = "203.0.113.10",
) -> Request:
    headers = []
    body = form_body.encode("utf-8")
    if method == "POST":
        headers.append((b"content-type", b"application/x-www-form-urlencoded"))
        headers.append((b"content-length", str(len(body)).encode("ascii")))

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": headers,
        "client": (client_ip, 54321),
        "server": ("example.ts.net", 443),
    }

    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(scope, receive=receive)


def _sample_client(client_id: str = "client-1", name: str = "Demo Client") -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id=client_id,
        client_name=name,
        redirect_uris=["https://client.example.com/cb"],
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        token_endpoint_auth_method="none",
    )


def _sample_params(state: str = "xyz") -> AuthorizationParams:
    return AuthorizationParams(
        state=state,
        scopes=["mcp"],
        code_challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        redirect_uri="https://client.example.com/cb",
        redirect_uri_provided_explicitly=True,
    )


class ConfigAndPinTests(unittest.TestCase):
    def test_pin_validation_fails_closed(self) -> None:
        self.assertFalse(server.is_pin_configured(""))
        self.assertFalse(server.is_pin_configured("   "))
        self.assertFalse(server.is_pin_configured("change-me-to-a-strong-pin"))
        self.assertTrue(server.is_pin_configured("super-secret-pin-99"))

    def test_verify_pin_constant_time_and_fail_closed(self) -> None:
        self.assertFalse(server.verify_pin("", ""))
        self.assertFalse(server.verify_pin("change-me-to-a-strong-pin", "change-me-to-a-strong-pin"))
        self.assertFalse(server.verify_pin("wrong", "super-secret-pin-99"))
        self.assertTrue(server.verify_pin("super-secret-pin-99", "super-secret-pin-99"))

    def test_validate_runtime_config_raises_on_bad_pin(self) -> None:
        with mock.patch.object(server, "ADMIN_PIN", ""):
            with self.assertRaises(RuntimeError):
                server.validate_runtime_config()
        with mock.patch.object(server, "ADMIN_PIN", "change-me-to-a-strong-pin"):
            with self.assertRaises(RuntimeError):
                server.validate_runtime_config()
        with mock.patch.object(server, "ADMIN_PIN", "valid-strong-pin"):
            server.validate_runtime_config()


class SQLiteOAuthProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "oauth.db"
        self.provider = server.SQLitePinOAuthProvider(
            db_path=self.db_path,
            base_url="https://example.ts.net",
            client_registration_options=ClientRegistrationOptions(enabled=True),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_db_permissions_are_0600(self) -> None:
        mode = stat.S_IMODE(self.db_path.stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_sqlite_busy_timeout_configured(self) -> None:
        with self.provider._connect() as conn:
            busy_timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        self.assertEqual(busy_timeout, server.SQLITE_BUSY_TIMEOUT_MS)

    def test_migrates_legacy_access_tokens_table(self) -> None:
        legacy_db = Path(self.tmp.name) / "legacy.db"
        with sqlite3.connect(legacy_db) as conn:
            conn.executescript(
                """
                CREATE TABLE clients (client_id TEXT PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE access_tokens (
                    token TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    expires_at INTEGER,
                    resource TEXT
                );
                CREATE TABLE refresh_tokens (
                    token TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    expires_at INTEGER
                );
                """
            )
        migrated = server.SQLitePinOAuthProvider(
            db_path=legacy_db,
            base_url="https://example.ts.net",
            client_registration_options=ClientRegistrationOptions(enabled=True),
        )
        with migrated._connect() as conn:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(access_tokens)")}
        self.assertIn("refresh_token", cols)

    def test_persistence_and_refresh_survives_access_token_expiry(self) -> None:
        async def scenario() -> None:
            client = _sample_client()
            await self.provider.register_client(client)
            params = _sample_params()
            redirect_url = await self.provider.complete_authorization(client, params)
            code_val = parse_qs(urlparse(redirect_url).query)["code"][0]
            auth_code = await self.provider.load_authorization_code(client, code_val)
            self.assertIsNotNone(auth_code)
            tokens = await self.provider.exchange_authorization_code(client, auth_code)

            # Force access token expiry in memory & DB, reload provider
            access_obj = self.provider.access_tokens[tokens.access_token]
            access_obj.expires_at = int(time.time()) - 10
            self.provider._sync_tokens_to_db()

            # Expired access token must NOT revoke paired refresh token
            loaded = await self.provider.load_access_token(tokens.access_token)
            self.assertIsNone(loaded)
            self.assertIn(tokens.refresh_token, self.provider.refresh_tokens)

            # Refresh token exchange succeeds and rotates tokens
            refresh_obj = await self.provider.load_refresh_token(client, tokens.refresh_token)
            self.assertIsNotNone(refresh_obj)
            new_tokens = await self.provider.exchange_refresh_token(client, refresh_obj, ["mcp"])
            self.assertNotEqual(new_tokens.access_token, tokens.access_token)
            self.assertNotEqual(new_tokens.refresh_token, tokens.refresh_token)

            # Reload from SQLite and verify token pair maps are rebuilt
            reloaded = server.SQLitePinOAuthProvider(
                db_path=self.db_path,
                base_url="https://example.ts.net",
                client_registration_options=ClientRegistrationOptions(enabled=True),
            )
            self.assertIn(client.client_id, reloaded.clients)
            self.assertIn(new_tokens.access_token, reloaded.access_tokens)
            self.assertIn(new_tokens.refresh_token, reloaded.refresh_tokens)
            self.assertEqual(
                reloaded._access_to_refresh_map.get(new_tokens.access_token),
                new_tokens.refresh_token,
            )

            # Revoking refresh token after reload removes paired access token too
            await reloaded.revoke_token(reloaded.refresh_tokens[new_tokens.refresh_token])
            self.assertNotIn(new_tokens.access_token, reloaded.access_tokens)
            self.assertNotIn(new_tokens.refresh_token, reloaded.refresh_tokens)

        asyncio.run(scenario())

    def test_expired_tokens_pruned_on_load_state(self) -> None:
        past = int(time.time()) - 60
        with self.provider._connect() as conn:
            conn.execute(
                "INSERT INTO access_tokens (token, client_id, scopes, expires_at, resource, refresh_token) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("exp-at", "c1", '["mcp"]', past, None, "exp-rt"),
            )
            conn.execute(
                "INSERT INTO refresh_tokens (token, client_id, scopes, expires_at) VALUES (?, ?, ?, ?)",
                ("exp-rt", "c1", '["mcp"]', past),
            )
        reloaded = server.SQLitePinOAuthProvider(
            db_path=self.db_path,
            base_url="https://example.ts.net",
            client_registration_options=ClientRegistrationOptions(enabled=True),
        )
        self.assertEqual(reloaded.access_tokens, {})
        self.assertEqual(reloaded.refresh_tokens, {})
        with reloaded._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM access_tokens").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM refresh_tokens").fetchone()[0], 0)

    def test_pending_txn_ttl_and_cap(self) -> None:
        async def scenario() -> None:
            client = _sample_client()
            await self.provider.register_client(client)
            params = _sample_params()
            url = await self.provider.authorize(client, params)
            txn_id = parse_qs(urlparse(url).query)["txn"][0]
            self.assertIsNotNone(self.provider.get_pending_txn(txn_id))

            # Advance time past TTL
            future = time.time() + server.PENDING_TXN_TTL_SECONDS + 1
            self.assertIsNone(self.provider.get_pending_txn(txn_id, now=future))

            # Fill to MAX_PENDING_TXNS and ensure next authorize fails
            for _ in range(server.MAX_PENDING_TXNS):
                await self.provider.authorize(client, params)
            with self.assertRaises(AuthorizeError):
                await self.provider.authorize(client, params)

        asyncio.run(scenario())


class RouteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.test_auth = server.SQLitePinOAuthProvider(
            db_path=Path(self.tmp.name) / "routes.db",
            base_url="https://example.ts.net",
            client_registration_options=ClientRegistrationOptions(enabled=True),
        )
        self.auth_patch = mock.patch.object(server, "auth", self.test_auth)
        self.pin_patch = mock.patch.object(server, "ADMIN_PIN", "correct-horse-battery-staple")
        self.auth_patch.start()
        self.pin_patch.start()

    def tearDown(self) -> None:
        self.auth_patch.stop()
        self.pin_patch.stop()
        self.tmp.cleanup()

    def test_healthz_endpoint(self) -> None:
        resp = asyncio.run(server.healthz(_make_request("GET", "/healthz")))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.body), {"status": "ok"})

    def test_consent_get_escapes_html_and_sets_headers(self) -> None:
        async def scenario() -> None:
            client = _sample_client(name="<script>alert(1)</script>")
            await self.test_auth.register_client(client)
            url = await self.test_auth.authorize(client, _sample_params())
            txn = parse_qs(urlparse(url).query)["txn"][0]
            resp = await server.consent_page(_make_request("GET", "/consent", f"txn={txn}"))
            body = resp.body.decode("utf-8")
            self.assertEqual(resp.status_code, 200)
            self.assertNotIn("<script>alert(1)</script>", body)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
            self.assertIn("https://client.example.com/cb", body)
            self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
            self.assertEqual(resp.headers.get("cache-control"), "no-store")

        asyncio.run(scenario())

    def test_consent_post_fail_closed_when_pin_unconfigured(self) -> None:
        async def scenario() -> None:
            client = _sample_client()
            await self.test_auth.register_client(client)
            url = await self.test_auth.authorize(client, _sample_params())
            txn = parse_qs(urlparse(url).query)["txn"][0]
            with mock.patch.object(server, "ADMIN_PIN", ""):
                resp = await server.consent_page(
                    _make_request("POST", "/consent", f"txn={txn}", "pin=anything")
                )
            self.assertEqual(resp.status_code, 503)

        asyncio.run(scenario())

    def test_consent_post_rate_limits_and_approves(self) -> None:
        async def scenario() -> None:
            client = _sample_client()
            await self.test_auth.register_client(client)
            url = await self.test_auth.authorize(client, _sample_params())
            txn = parse_qs(urlparse(url).query)["txn"][0]

            # Valid approval succeeds with 302 and code=
            resp = await server.consent_page(
                _make_request(
                    "POST",
                    "/consent",
                    f"txn={txn}",
                    "pin=correct-horse-battery-staple",
                )
            )
            self.assertEqual(resp.status_code, 302)
            self.assertIn("code=", resp.headers["location"])

            # Bad PIN attempts hit per-txn / per-IP limit
            url2 = await self.test_auth.authorize(client, _sample_params())
            txn2 = parse_qs(urlparse(url2).query)["txn"][0]
            for _ in range(server.CONSENT_MAX_FAILURES_PER_IP):
                bad = await server.consent_page(
                    _make_request("POST", "/consent", f"txn={txn2}", "pin=wrong", client_ip="198.51.100.7")
                )
                self.assertEqual(bad.status_code, 403)
            # Exhausted txn is invalidated (400), and another txn from same IP gets 429
            self.assertIsNone(self.test_auth.get_pending_txn(txn2))
            url3 = await self.test_auth.authorize(client, _sample_params())
            txn3 = parse_qs(urlparse(url3).query)["txn"][0]
            blocked = await server.consent_page(
                _make_request("POST", "/consent", f"txn={txn3}", "pin=wrong", client_ip="198.51.100.7")
            )
            self.assertEqual(blocked.status_code, 429)

        asyncio.run(scenario())


class ToolTests(unittest.TestCase):
    def test_run_termux_command_basic_and_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = server.run_termux_command("pwd", cwd=tmp)
            self.assertEqual(res["exit_code"], 0)
            self.assertEqual(res["stdout"].strip(), str(Path(tmp).resolve()))
            self.assertFalse(res["timed_out"])
            self.assertFalse(res["truncated"])

    def test_run_termux_command_invalid_cwd_and_timeout(self) -> None:
        res_cwd = server.run_termux_command("echo hi", cwd="/definitely-nonexistent-xyz-999")
        self.assertIsNone(res_cwd["exit_code"])
        self.assertIn("Invalid cwd", res_cwd["error"])

        res_timeout = server.run_termux_command("echo hi", timeout=0)
        self.assertIsNone(res_timeout["exit_code"])
        self.assertIn("timeout", res_timeout["error"])

    def test_run_termux_command_truncates_tail(self) -> None:
        res = server.run_termux_command("python3 -c \"print('A'*9000 + 'ENDMARK')\"")
        self.assertEqual(res["exit_code"], 0)
        self.assertTrue(res["truncated"])
        self.assertEqual(len(res["stdout"]), server.MAX_STDOUT_CHARS)
        self.assertTrue(res["stdout"].rstrip().endswith("ENDMARK"))

    def test_run_termux_command_handles_timeout_expired_bytes(self) -> None:
        fake_proc = mock.MagicMock()
        fake_proc.pid = 424242
        fake_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="sleep 5", timeout=1),
            (b"partial-out", b"partial-err"),
        ]
        with mock.patch("server.subprocess.Popen", return_value=fake_proc) as mocked_popen:
            with mock.patch("server.os.killpg") as mocked_killpg:
                res = server.run_termux_command("sleep 5", timeout=1)
        self.assertTrue(mocked_popen.call_args.kwargs["start_new_session"])
        mocked_killpg.assert_called_once_with(424242, server.signal.SIGKILL)
        self.assertIsNone(res["exit_code"])
        self.assertTrue(res["timed_out"])
        self.assertEqual(res["stdout"], "partial-out")
        self.assertEqual(res["stderr"], "partial-err")
        self.assertIn("timed out", res["error"])

    def test_run_termux_command_kills_grandchild_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "child.pid"
            cmd = f"sleep 30 & echo $! > {pid_file}; wait"
            res = server.run_termux_command(cmd, timeout=1)
            self.assertTrue(res["timed_out"])
            self.assertIsNone(res["exit_code"])
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            # Give the kernel a moment to finish tearing down the killed process group
            time.sleep(0.1)
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)

    def test_run_tailnet_ssh_rejects_injection_and_uses_separator(self) -> None:
        bad_host = server.run_tailnet_ssh("-oProxyCommand=id", "whoami")
        self.assertIsNone(bad_host["exit_code"])
        self.assertIn("Invalid SSH host", bad_host["error"])

        bad_user = server.run_tailnet_ssh("raspi1.ts.net", "whoami", user="-bad")
        self.assertIsNone(bad_user["exit_code"])
        self.assertIn("Invalid SSH user", bad_user["error"])

        bad_cwd = server.run_tailnet_ssh("raspi1.ts.net", "ls", cwd="/tmp\nbad")
        self.assertIsNone(bad_cwd["exit_code"])
        self.assertIn("Invalid cwd", bad_cwd["error"])

        fake_proc = mock.MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate.return_value = ("ok\n", "")
        with mock.patch("server.subprocess.Popen", return_value=fake_proc) as mocked:
            res = server.run_tailnet_ssh("raspi1.ts.net", "uptime", user="pi")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["target"], "pi@raspi1.ts.net")
        self.assertTrue(mocked.call_args.kwargs["start_new_session"])
        argv = mocked.call_args[0][0]
        self.assertIn("ControlMaster=auto", argv)
        self.assertIn(f"ControlPersist={server.SSH_CONTROL_PERSIST_SECONDS}", argv)
        self.assertIn(f"ControlPath={server.SSH_CONTROL_PATH}", argv)
        self.assertIn("ServerAliveInterval=15", argv)
        sep_idx = argv.index("--")
        self.assertEqual(argv[sep_idx + 1], "pi@raspi1.ts.net")
        self.assertEqual(argv[sep_idx + 2], "uptime")

    def test_ssh_multiplex_toggle_and_remote_cwd(self) -> None:
        with mock.patch.object(server, "SSH_MULTIPLEX_ENABLED", False):
            argv = server._build_ssh_cmd("raspi1.ts.net", "id")
        self.assertNotIn("ControlMaster=auto", argv)

        cmd_literal, err = server._build_remote_command("ls # comment", "/opt/my app")
        self.assertIsNone(err)
        self.assertEqual(cmd_literal, "cd -- '/opt/my app' && {\nls # comment\n}")

        cmd_home, err = server._build_remote_command("pwd", "~")
        self.assertIsNone(err)
        self.assertEqual(cmd_home, "cd -- ~ && {\npwd\n}")

        cmd_sub, err = server._build_remote_command("pwd", "~/my dir")
        self.assertIsNone(err)
        self.assertEqual(cmd_sub, "cd -- ~/'my dir' && {\npwd\n}")

    def test_run_tailnet_ssh_handles_oserror(self) -> None:
        with mock.patch("server.subprocess.Popen", side_effect=OSError("ssh missing")):
            res = server.run_tailnet_ssh("raspi1.ts.net", "uptime")
        self.assertIsNone(res["exit_code"])
        self.assertFalse(res["timed_out"])
        self.assertIn("ssh missing", res["error"])

    def test_list_tailnet_hosts_parses_ssh_and_tailscale_with_cache(self) -> None:
        server._clear_tailscale_cache()
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config"
            cfg.write_text(
                "\n".join(
                    [
                        "# comment",
                        "Host raspi1 raspi1-lan",
                        "  HostName 100.64.0.10",
                        "Host *",
                        "  ServerAliveInterval 60",
                        "Host !ignored wild* ?single raspi1",
                    ]
                ),
                encoding="utf-8",
            )
            hosts = server._parse_ssh_config_hosts(cfg)
            self.assertEqual(hosts, ["raspi1", "raspi1-lan"])

        ts_payload = {
            "Peer": {
                "a": {
                    "HostName": "box-offline",
                    "DNSName": "box-offline.example.ts.net.",
                    "TailscaleIPs": ["100.64.0.2"],
                    "OS": "linux",
                    "Online": False,
                    "Active": False,
                },
                "b": {
                    "HostName": "raspi1",
                    "DNSName": "raspi1.example.ts.net.",
                    "TailscaleIPs": ["100.64.0.1"],
                    "OS": "linux",
                    "Online": True,
                    "Active": True,
                },
            }
        }
        fake_ts = subprocess.CompletedProcess(
            args=["tailscale", "status", "--json"],
            returncode=0,
            stdout=json.dumps(ts_payload),
            stderr="",
        )
        with mock.patch("server._parse_ssh_config_hosts", return_value=["raspi1"]):
            with mock.patch("server.subprocess.run", return_value=fake_ts) as mocked_run:
                all_res = server.list_tailnet_hosts(online_only=False)
                online_res = server.list_tailnet_hosts(online_only=True)
                self.assertEqual(mocked_run.call_count, 1)
                server.list_tailnet_hosts(online_only=True, refresh=True)
                self.assertEqual(mocked_run.call_count, 2)
        self.assertEqual(all_res["ssh_config_hosts"], ["raspi1"])
        self.assertEqual(len(all_res["tailscale_peers"]), 2)
        self.assertEqual(all_res["tailscale_peers"][0]["dns_name"], "box-offline.example.ts.net")
        self.assertEqual(len(online_res["tailscale_peers"]), 1)
        self.assertEqual(online_res["tailscale_peers"][0]["hostname"], "raspi1")
        self.assertEqual(online_res["warnings"], [])

    def test_list_tailnet_hosts_graceful_without_tailscale_cli(self) -> None:
        server._clear_tailscale_cache()
        with mock.patch("server._parse_ssh_config_hosts", return_value=[]):
            with mock.patch("server.subprocess.run", side_effect=FileNotFoundError("not found")):
                res = server.list_tailnet_hosts()
        self.assertEqual(res["tailscale_peers"], [])
        self.assertEqual(len(res["warnings"]), 1)


if __name__ == "__main__":
    unittest.main()
