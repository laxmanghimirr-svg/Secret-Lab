#!/usr/bin/env bash
set -euo pipefail

# Secret Lab SQLite Restore Helper (Linux / macOS)
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

BACKUP_FILE="${1:-}"
if [ -z "$BACKUP_FILE" ] || [ ! -f "$BACKUP_FILE" ]; then
  echo "Usage: ./restore.sh data/backups/promptlab-backup-YYYYMMDDTHHMMSSZ.sqlite"
  exit 1
fi

if [ -f "data/.promptlab.pid" ]; then
  EXISTING_PID="$(cat data/.promptlab.pid 2>/dev/null || true)"
  if [ -n "$EXISTING_PID" ] && kill -0 "$EXISTING_PID" 2>/dev/null; then
    echo "[ERROR] Stop Secret Lab first with ./stop.sh before restoring (PID $EXISTING_PID is running)."
    exit 1
  fi
  echo "[INFO] Cleaning stale PID file (process ${EXISTING_PID:-unknown} is not running)."
  rm -f data/.promptlab.pid
fi

PYTHON_BIN=".venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3 || command -v python || true)"
fi
if [ -n "$PYTHON_BIN" ]; then
  if ! "$PYTHON_BIN" - "$BACKUP_FILE" <<'PY'
import sqlite3, sys
path = sys.argv[1]
try:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        row = conn.execute("PRAGMA integrity_check;").fetchone()
        if not row or str(row[0]).lower() != "ok":
            print(f"[ERROR] Backup integrity check failed: {row[0] if row else 'unknown'}", file=sys.stderr)
            sys.exit(1)
    finally:
        conn.close()
except sqlite3.Error as exc:
    print(f"[ERROR] Backup SQLite check failed: {exc}", file=sys.stderr)
    sys.exit(1)
PY
  then
    echo "[ERROR] Aborting restore — backup file is not a valid SQLite database."
    exit 1
  fi
  echo "[OK] Backup SQLite integrity check passed."
fi

mkdir -p data
if [ -f "data/promptlab.sqlite" ]; then
  SAFETY="data/backups/pre-restore-$(date -u +%Y%m%dT%H%M%SZ).sqlite"
  mkdir -p data/backups
  cp "data/promptlab.sqlite" "$SAFETY"
  echo "[INFO] Saved current DB safety copy to $SAFETY"
fi

rm -f data/promptlab.sqlite-wal data/promptlab.sqlite-shm
cp "$BACKUP_FILE" data/promptlab.sqlite
echo "[OK] Restored data/promptlab.sqlite from $BACKUP_FILE"
