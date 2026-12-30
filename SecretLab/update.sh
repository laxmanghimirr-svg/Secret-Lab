#!/usr/bin/env bash
set -euo pipefail

# Secret Lab Safe Updater (Kali Linux / Ubuntu / Debian / macOS)
# Backs up SQLite and preserves .env/user data before updating dependencies or rebuilding.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "=================================================================="
echo "  Secret Lab Update (Preserves .env and SQLite User Data)"
echo "=================================================================="

if [ -f "data/.promptlab.pid" ]; then
  RUNNING_PID="$(cat data/.promptlab.pid 2>/dev/null || true)"
  if [ -n "$RUNNING_PID" ] && kill -0 "$RUNNING_PID" 2>/dev/null; then
    echo "[WARN] Secret Lab is currently running (PID $RUNNING_PID). Restart it after the update finishes."
  fi
fi

if [ -f "data/promptlab.sqlite" ]; then
  echo "[1/4] Backing up existing SQLite database..."
  "$ROOT_DIR/backup.sh"
else
  echo "[1/4] No existing database to back up."
fi

if [ -d ".git" ] && command -v git >/dev/null 2>&1; then
  echo "[2/4] Checking Git updates (fast-forward only)..."
  git pull --ff-only || echo "  [WARN] git pull skipped (local changes or no remote configured)."
else
  echo "[2/4] Not a Git clone; skipping git pull."
fi


if [ -x ".venv/bin/pip" ]; then
  echo "[3/4] Refreshing Python backend dependencies inside .venv..."
  .venv/bin/pip install -r backend/requirements.lock
else
  echo "[3/4] Virtual environment not found; run ./install.sh first."
  exit 1
fi

if [ -f "package.json" ] && [ -f "bun.lock" ] && command -v bun >/dev/null 2>&1; then
  echo "[4/4] Rebuilding production frontend bundle with Bun (frozen lockfile)..."
  bun install --frozen-lockfile
  bun run build
  if [ ! -f "dist/index.html" ]; then
    echo "[ERROR] Frontend build finished, but dist/index.html is missing."
    exit 1
  fi
elif [ -f "dist/index.html" ]; then
  echo "[4/4] Keeping existing prebuilt dist/ frontend (install Bun to rebuild from source)."
else
  echo "[WARN] dist/index.html is missing and Bun is not installed. Install Bun and run ./install.sh --rebuild-ui."
fi

chmod +x "$ROOT_DIR/install.sh" "$ROOT_DIR/start.sh" "$ROOT_DIR/stop.sh" "$ROOT_DIR/update.sh" "$ROOT_DIR/backup.sh" "$ROOT_DIR/restore.sh" "$ROOT_DIR/scripts/install-linux.sh" 2>/dev/null || true

echo "[OK] Secret Lab update complete. Existing .env, data/, and backups/ were preserved."
echo "     Restart with: ./stop.sh && ./start.sh"
