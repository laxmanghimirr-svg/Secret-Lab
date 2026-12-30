#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Secret Lab Local-First Startup Script (Kali Linux / Ubuntu / Debian / macOS)
# Serves the production frontend build and FastAPI API from one localhost origin
# (default: http://127.0.0.1:8000).
# =============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

NO_BROWSER=false
BACKGROUND=false
CLI_HOST=""
CLI_PORT=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --no-browser) NO_BROWSER=true ;;
    --background|-d) BACKGROUND=true ;;
    --host) shift; CLI_HOST="${1:-}" ;;
    --port) shift; CLI_PORT="${1:-}" ;;
    -h|--help)
      echo "Usage: ./start.sh [--no-browser] [--background] [--host 127.0.0.1] [--port 8000]"
      exit 0
      ;;
    *)
      echo "[Error] Unknown option: $1"
      echo "Usage: ./start.sh [--no-browser] [--background] [--host 127.0.0.1] [--port 8000]"
      exit 1
      ;;
  esac
  shift
done

# Safely read a key="value" entry from .env without executing shell code
read_env_value() {
  local key="$1"
  local file="$ROOT_DIR/.env"
  [ -f "$file" ] || return 0
  local line
  line="$(grep -E "^[[:space:]]*${key}=" "$file" | tail -n 1 || true)"
  [ -n "$line" ] || return 0
  local val="${line#*=}"
  val="${val#"${val%%[![:space:]]*}"}"
  val="${val%"${val##*[![:space:]]}"}"
  val="${val#\"}"
  val="${val%\"}"
  val="${val#\'}"
  val="${val%\'}"
  printf '%s' "$val"
}

HOST="${CLI_HOST:-${PROMPTLAB_HOST:-$(read_env_value PROMPTLAB_HOST)}}"
HOST="${HOST:-127.0.0.1}"
PORT="${CLI_PORT:-${PROMPTLAB_PORT:-$(read_env_value PROMPTLAB_PORT)}}"
PORT="${PORT:-8000}"
OLLAMA_URL="${OLLAMA_BASE_URL:-$(read_env_value OLLAMA_BASE_URL)}"
OLLAMA_URL="${OLLAMA_URL:-http://127.0.0.1:11434}"

DATA_DIR="$ROOT_DIR/data"
mkdir -p "$DATA_DIR"
PID_FILE="$DATA_DIR/.promptlab.pid"
LOG_FILE="$DATA_DIR/promptlab.log"
APP_URL="http://${HOST}:${PORT}"
HEALTH_URL="${APP_URL}/api/v1/health"

PYTHON_CHECK="$ROOT_DIR/.venv/bin/python"
if [ ! -x "$PYTHON_CHECK" ]; then
  PYTHON_CHECK="$(command -v python3 || command -v python || true)"
fi

is_promptlab_api_up() {
  local url="$1"
  [ -n "$PYTHON_CHECK" ] || return 1
  "$PYTHON_CHECK" - "$url" <<'PY' >/dev/null 2>&1
import json, sys, urllib.request
data = json.loads(urllib.request.urlopen(sys.argv[1], timeout=2).read().decode())
assert isinstance(data, dict) and data.get("localFirst") is True and "cloudAiRequired" in data
PY
}

is_promptlab_health() {
  local url="$1"
  [ -n "$PYTHON_CHECK" ] || return 1
  "$PYTHON_CHECK" - "$url" <<'PY' >/dev/null 2>&1
import json, sys, urllib.request
data = json.loads(urllib.request.urlopen(sys.argv[1], timeout=2).read().decode())
assert (
    isinstance(data, dict)
    and data.get("localFirst") is True
    and "cloudAiRequired" in data
    and data.get("uiBuilt") is True
)
PY
}

is_ollama_version_ok() {
  local url="$1"
  [ -n "$PYTHON_CHECK" ] || return 1
  "$PYTHON_CHECK" - "$url" <<'PY' >/dev/null 2>&1
import json, sys, urllib.request
data = json.loads(urllib.request.urlopen(sys.argv[1], timeout=2).read().decode())
assert isinstance(data, dict) and isinstance(data.get("version"), str) and data["version"].strip()
PY
}

is_port_in_use() {
  local host="$1"
  local port="$2"
  [ -n "$PYTHON_CHECK" ] || return 1
  "$PYTHON_CHECK" - "$host" "$port" <<'PY' >/dev/null 2>&1
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
probe_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(1.0)
    sys.exit(0 if s.connect_ex((probe_host, port)) == 0 else 1)
PY
}

open_browser() {
  [ "$NO_BROWSER" = true ] && return 0
  local url="$1"
  if [ "$(uname -s 2>/dev/null || true)" = "Darwin" ] && command -v open >/dev/null 2>&1; then
    open "$url" >/dev/null 2>&1 || echo "[Notice] Open $url manually in your browser."
    return 0
  fi
  if command -v xdg-open >/dev/null 2>&1 && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
    xdg-open "$url" >/dev/null 2>&1 &
    return 0
  fi
  echo "[Notice] No graphical display detected. Open $url in your browser."
}

echo "=================================================================="
echo "  Secret Lab — Starting Local Security Assessment Console"
echo "=================================================================="

# 1. Check whether Secret Lab is already running or if port is occupied
if [ -f "$PID_FILE" ]; then
  EXISTING_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "$EXISTING_PID" ] && kill -0 "$EXISTING_PID" 2>/dev/null; then
    if is_promptlab_health "$HEALTH_URL"; then
      echo "[Secret Lab] Already running (PID $EXISTING_PID) at ${APP_URL}"
      open_browser "$APP_URL"
      echo "[Secret Lab] Run './stop.sh' to stop the running server."
      exit 0
    fi
  else
    rm -f "$PID_FILE"
  fi
fi

if is_promptlab_health "$HEALTH_URL"; then
  echo "[Secret Lab] An instance of Secret Lab is already responding at ${APP_URL} (uiBuilt=true)"
  open_browser "$APP_URL"
  exit 0
fi

if is_promptlab_api_up "$HEALTH_URL"; then
  echo "[Error] Secret Lab backend is already responding at ${APP_URL}, but uiBuilt is false (dist/index.html missing)."
  echo "[Hint] Run './stop.sh', build the frontend with Bun ('bun install --frozen-lockfile && bun run build'), then run './start.sh'."
  exit 1
fi

if is_port_in_use "$HOST" "$PORT"; then
  echo "[Error] Port ${PORT} on ${HOST} is already in use by another process."
  if command -v lsof >/dev/null 2>&1; then
    lsof -iTCP:"$PORT" -sTCP:LISTEN -n -P 2>/dev/null || true
  fi
  echo "[Hint] Stop the conflicting process or start Secret Lab on another port:"
  echo "       ./start.sh --port $((PORT + 1))"
  exit 1
fi

# 2. Ensure .env and .venv exist
if [ ! -f "$ROOT_DIR/.env" ] && [ -f "$ROOT_DIR/.env.example" ]; then
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  chmod 600 "$ROOT_DIR/.env" 2>/dev/null || true
  echo "[Secret Lab] Created .env from .env.example"
fi

if [ ! -x "$ROOT_DIR/.venv/bin/uvicorn" ]; then
  echo "[Secret Lab] Virtual environment not set up yet. Running ./install.sh..."
  if [ -x "$ROOT_DIR/install.sh" ]; then
    "$ROOT_DIR/install.sh"
  else
    bash "$ROOT_DIR/install.sh"
  fi
fi
PYTHON_CHECK="$ROOT_DIR/.venv/bin/python"

# 3. Require production frontend build (canonical package manager: Bun + bun.lock)
if [ ! -f "$ROOT_DIR/dist/index.html" ]; then
  if command -v bun >/dev/null 2>&1; then
    echo "[Secret Lab] Production build missing — running bun install --frozen-lockfile && bun run build..."
    if [ ! -d "$ROOT_DIR/node_modules" ]; then
      bun install --frozen-lockfile
    fi
    bun run build
  else
    echo "[Error] Cannot start Secret Lab: dist/index.html is missing and Bun is not installed."
    echo "        Secret Lab uses Bun (with bun.lock) to build the React production interface."
    if [ "$(uname -s 2>/dev/null || true)" = "Darwin" ]; then
      echo "        Install Bun safely on macOS: brew install oven-sh/bun/bun"
    else
      echo "        Official guide: https://bun.sh/docs/installation"
      echo "        Quick installer: curl -fsSL https://bun.sh/install | bash"
    fi
    echo "        After installing Bun, run: ./install.sh --rebuild-ui"
    exit 1
  fi
fi

if [ ! -f "$ROOT_DIR/dist/index.html" ]; then
  echo "[Error] Cannot start Secret Lab: dist/index.html was not produced by 'bun run build'."
  exit 1
fi

# 4. Check Ollama availability independently via /api/version (optional for website scanner)
if is_ollama_version_ok "${OLLAMA_URL}/api/version"; then
  echo "[Ollama]    RUNNING & API READY at ${OLLAMA_URL}"
elif command -v ollama >/dev/null 2>&1; then
  echo "[Ollama]    INSTALLED, but service is STOPPED at ${OLLAMA_URL} (Website Scanner works without Ollama)."
  echo "            Start Ollama later with: ollama serve"
else
  echo "[Ollama]    NOT INSTALLED (Website Scanner works without Ollama)."
  echo "            Official install docs: https://docs.ollama.com/"
fi

# 5. Start FastAPI backend bound to localhost by default
: > "$LOG_FILE"
echo "[Secret Lab] Starting FastAPI on ${APP_URL}..."
echo "[Secret Lab] Logs: ${LOG_FILE}"

"$ROOT_DIR/.venv/bin/uvicorn" backend.main:app --host "$HOST" --port "$PORT" >>"$LOG_FILE" 2>&1 &
SERVER_PID=$!
echo "$SERVER_PID" > "$PID_FILE"

cleanup() {
  if [ -f "$PID_FILE" ]; then
    local pid
    pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      echo ""
      echo "[Secret Lab] Stopping server (PID $pid)..."
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 16); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.25
      done
      kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
  fi
  echo "[Secret Lab] Stopped."
}

# 6. Wait for Secret Lab backend health check before opening browser
READY=false
for _ in $(seq 1 40); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "[Error] Secret Lab exited unexpectedly during startup. Recent logs:"
    tail -n 30 "$LOG_FILE" || true
    rm -f "$PID_FILE"
    exit 1
  fi
  if is_promptlab_health "$HEALTH_URL"; then
    READY=true
    break
  fi
  sleep 0.5
done

if [ "$READY" != true ]; then
  echo "[Error] Secret Lab did not pass health check at ${HEALTH_URL} within 20 seconds. Recent logs:"
  tail -n 30 "$LOG_FILE" || true
  cleanup
  exit 1
fi

echo ""
echo "=================================================================="
echo "  Secret Lab is READY"
echo "  URL:      ${APP_URL}"
echo "  Health:   ${HEALTH_URL}"
echo "  PID:      ${SERVER_PID}"
echo "  Data dir: ${DATA_DIR}"
echo "  Logs:     ${LOG_FILE}"
echo "  Stop:     ./stop.sh (or press Ctrl+C if running in foreground)"
echo "=================================================================="
echo ""

# 7. Open browser only after backend health verification succeeds
open_browser "$APP_URL"

if [ "$BACKGROUND" = true ]; then
  echo "[Secret Lab] Running in background. Recent startup logs:"
  tail -n 15 "$LOG_FILE" || true
  exit 0
fi

trap 'cleanup; exit 0' INT TERM

tail -n 20 -f "$LOG_FILE" &
TAIL_PID=$!
wait "$SERVER_PID" || true
kill "$TAIL_PID" 2>/dev/null || true
rm -f "$PID_FILE"
