#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Secret Lab Stop Script (Kali Linux / Ubuntu / macOS)
# Gracefully stops the running Secret Lab FastAPI process tracked by PID file.
# =============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$ROOT_DIR/data/.promptlab.pid"

if [ ! -f "$PID_FILE" ]; then
  echo "[Secret Lab] No PID file found ($PID_FILE). Secret Lab does not appear to be running."
  if command -v lsof >/dev/null 2>&1; then
    LISTEN="$(lsof -iTCP:8000 -sTCP:LISTEN -n -P 2>/dev/null || true)"
    if [ -n "$LISTEN" ]; then
      echo "[Notice] Another process is listening on port 8000:"
      echo "$LISTEN"
    fi
  fi
  exit 0
fi

PID="$(cat "$PID_FILE" 2>/dev/null || true)"
if [ -z "$PID" ]; then
  rm -f "$PID_FILE"
  echo "[Secret Lab] Removed empty PID file."
  exit 0
fi

if ! kill -0 "$PID" 2>/dev/null; then
  rm -f "$PID_FILE"
  echo "[Secret Lab] Process $PID is already stopped. Cleaned up stale PID file."
  exit 0
fi

CMDLINE="$(ps -p "$PID" -o args= 2>/dev/null || true)"
if ! echo "$CMDLINE" | grep -Eqi "uvicorn|backend\.main|promptlab"; then
  echo "[Warning] PID $PID does not look like Secret Lab ($CMDLINE)."
  echo "[Warning] Refusing to kill an unrelated process. Remove $PID_FILE manually if stale."
  exit 1
fi

echo "[Secret Lab] Stopping server (PID $PID)..."
kill "$PID" 2>/dev/null || true

for _ in $(seq 1 20); do
  if ! kill -0 "$PID" 2>/dev/null; then
    rm -f "$PID_FILE"
    echo "[Secret Lab] Stopped cleanly."
    exit 0
  fi
  sleep 0.25
done

echo "[Secret Lab] Server did not exit gracefully; sending SIGKILL..."
kill -9 "$PID" 2>/dev/null || true
rm -f "$PID_FILE"
echo "[Secret Lab] Stopped."
