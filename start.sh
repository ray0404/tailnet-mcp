source .venv/bin/activate
export FASTMCP_HTTP_ALLOWED_HOSTS='["termux.dab-ilish.ts.net", "127.0.0.1", "localhost"]'
export MCP_PUBLIC_URL="https://termux.dab-ilish.ts.net"
export MCP_ADMIN_PIN="347010"
python server.py
