source .venv/bin/activate
export FASTMCP_HTTP_ALLOWED_HOSTS='["termux.dab-ilish.ts.net", "127.0.0.1", "localhost"]'
export MCP_PUBLIC_URL="https://termux.dab-ilish.ts.net"

if [ -f .env.local ]; then
    set -a
    . ./.env.local
    set +a
fi

export MCP_ADMIN_PIN="${MCP_ADMIN_PIN}"
python server.py

