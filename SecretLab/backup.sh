#!/usr/bin/env bash
set -euo pipefail

# Secret Lab Online SQLite Backup Helper (Linux / macOS)
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN=".venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="python3"
fi

"$PYTHON_BIN" - <<'PY'
from backend.db import create_db_backup
res = create_db_backup()
print(f"[OK] Backup created: {res['relativePath']} ({res['sizeBytes']} bytes)")
PY
