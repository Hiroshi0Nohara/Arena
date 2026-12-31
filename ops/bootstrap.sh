#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="${ARENA_ROOT:-/home/user}"
OPS_DIR="${ROOT_DIR}/ops"
STATE_DIR="${OPS_DIR}/state"
mkdir -p "${STATE_DIR}"

echo "[BOOTSTRAP] Starting Arena Agent Mode idempotent environment restore in ${ROOT_DIR}"

# 1. Detect runtimes & record env_caps.json
NODE_V="$(command -v node >/dev/null 2>&1 && node -v || echo 'missing')"
NPM_V="$(command -v npm >/dev/null 2>&1 && npm -v || echo 'missing')"
PNPM_V="$(command -v pnpm >/dev/null 2>&1 && pnpm -v || echo 'missing')"
BUN_V="$(command -v bun >/dev/null 2>&1 && bun -v || echo 'missing')"
PY_V="$(command -v python3 >/dev/null 2>&1 && python3 --version 2>&1 || echo 'missing')"
UV_V="$(command -v uv >/dev/null 2>&1 && uv --version 2>&1 || echo 'missing')"
GO_V="$(command -v go >/dev/null 2>&1 && go version 2>&1 || echo 'missing')"
CARGO_V="$(command -v cargo >/dev/null 2>&1 && cargo --version 2>&1 || echo 'missing')"
GIT_V="$(command -v git >/dev/null 2>&1 && git --version 2>&1 || echo 'missing')"
CHROME_BIN="$(command -v chromium || command -v chromium-browser || command -v google-chrome || echo 'missing')"

# Non-fatal quick egress check (3s timeout)
NPM_EGRESS="blocked"
if command -v curl >/dev/null 2>&1; then
  if curl -fsS --max-time 3 https://registry.npmjs.org/-/ping >/dev/null 2>&1; then
    NPM_EGRESS="open"
  fi
fi

PYPI_EGRESS="blocked"
if command -v curl >/dev/null 2>&1; then
  if curl -fsS --max-time 3 https://pypi.org/simple/ >/dev/null 2>&1; then
    PYPI_EGRESS="open"
  fi
fi

cat > "${STATE_DIR}/env_caps.json" <<EOF
{
  "timestamp_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "root_dir": "${ROOT_DIR}",
  "node": "${NODE_V}",
  "npm": "${NPM_V}",
  "pnpm": "${PNPM_V}",
  "bun": "${BUN_V}",
  "python3": "${PY_V}",
  "uv": "${UV_V}",
  "go": "${GO_V}",
  "cargo": "${CARGO_V}",
  "git": "${GIT_V}",
  "chromium": "${CHROME_BIN}",
  "egress_npm": "${NPM_EGRESS}",
  "egress_pypi": "${PYPI_EGRESS}"
}
EOF

echo "[BOOTSTRAP] Recorded ${STATE_DIR}/env_caps.json (node=${NODE_V}, python=${PY_V}, npm_egress=${NPM_EGRESS}, pypi_egress=${PYPI_EGRESS})"

# 2. Reinstall wiped dependencies deterministically if manifests exist
if [ -f "${ROOT_DIR}/package.json" ] && [ ! -d "${ROOT_DIR}/node_modules" ]; then
  echo "[BOOTSTRAP] node_modules missing (snapshot wipe). Restoring JS/TS dependencies..."
  if [ -f "${ROOT_DIR}/pnpm-lock.yaml" ] && [ "${PNPM_V}" != "missing" ]; then
    (cd "${ROOT_DIR}" && pnpm install --frozen-lockfile)
  elif [ -f "${ROOT_DIR}/package-lock.json" ] && [ "${NPM_V}" != "missing" ]; then
    (cd "${ROOT_DIR}" && npm ci)
  elif [ -f "${ROOT_DIR}/bun.lock" ] && [ "${BUN_V}" != "missing" ]; then
    (cd "${ROOT_DIR}" && bun install --frozen-lockfile)
  elif [ "${NPM_V}" != "missing" ]; then
    (cd "${ROOT_DIR}" && npm install)
  fi
fi

if { [ -f "${ROOT_DIR}/pyproject.toml" ] || [ -f "${ROOT_DIR}/requirements.txt" ]; } && [ ! -d "${ROOT_DIR}/.venv" ]; then
  echo "[BOOTSTRAP] .venv missing (snapshot wipe). Restoring Python environment..."
  if [ "${UV_V}" != "missing" ] && [ -f "${ROOT_DIR}/pyproject.toml" ]; then
    (cd "${ROOT_DIR}" && uv sync)
  elif [ "${PY_V}" != "missing" ]; then
    python3 -m venv "${ROOT_DIR}/.venv"
    if [ -f "${ROOT_DIR}/requirements.txt" ]; then
      "${ROOT_DIR}/.venv/bin/pip" install -q -r "${ROOT_DIR}/requirements.txt"
    elif [ -f "${ROOT_DIR}/pyproject.toml" ]; then
      "${ROOT_DIR}/.venv/bin/pip" install -q -e "${ROOT_DIR}"
    fi
  fi
fi

# 3. Print current DAG status & persisted footprint
if [ -f "${OPS_DIR}/dag_cli.py" ]; then
  ARENA_ROOT="${ROOT_DIR}" python3 "${OPS_DIR}/dag_cli.py" status || true
fi
