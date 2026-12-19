#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

if [ -f "${SCRIPT_DIR}/.env.local" ]; then
    set -a
    # shellcheck disable=SC1091
    . "${SCRIPT_DIR}/.env.local"
    set +a
fi

export FASTMCP_HTTP_ALLOWED_HOSTS="${FASTMCP_HTTP_ALLOWED_HOSTS:-[\"termux.dab-ilish.ts.net\", \"127.0.0.1\", \"localhost\"]}"
export MCP_PUBLIC_URL="${MCP_PUBLIC_URL:-https://termux.dab-ilish.ts.net}"

if [ -z "${MCP_ADMIN_PIN:-}" ] || [ "${MCP_ADMIN_PIN}" = "change-me-to-a-strong-pin" ]; then
    echo "Error: MCP_ADMIN_PIN is missing or uses an insecure placeholder." >&2
    echo "Set a strong MCP_ADMIN_PIN in ${SCRIPT_DIR}/.env.local before starting." >&2
    exit 1
fi

VENV_PYTHON="${SCRIPT_DIR}/.venv/bin/python"
if [ ! -x "${VENV_PYTHON}" ]; then
    echo "Error: virtual environment python not found at ${VENV_PYTHON}" >&2
    exit 1
fi

exec "${VENV_PYTHON}" "${SCRIPT_DIR}/server.py"
