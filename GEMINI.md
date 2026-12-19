***

# Context: tailnet-mcp

@./AGENTS.md

## Gemini-Specific Workspace Notes
- Primary runtime environment is **Android Termux** (`~/tailnet-mcp`) with a local `.venv` (Python 3.14, FastMCP 4.2.10, MCP 2.4.0).
- Use `.venv/bin/python` for all validation, inspection, and test commands—do not rely on system Python having `fastmcp` installed.
- Never inspect or echo secret values inside `.env.local` or `oauth_state.db`.
- When making changes to `server.py` or `start.sh`, consider both **local Termux operation** (wake locks, `tmux`, SSH config) and **Tailscale Funnel ingress** (`MCP_PUBLIC_URL`, `FASTMCP_HTTP_ALLOWED_HOSTS`).

***
