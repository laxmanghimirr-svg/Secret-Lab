#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Secret Lab Installer (Kali Linux / Ubuntu / Debian / macOS)
# Sets up Python virtual environment (.venv), installs backend dependencies,
# builds the production frontend using Bun + bun.lock (canonical package manager),
# verifies required files, checks/optionally installs Ollama with explicit user
# consent, requires explicit confirmation before any model download, and
# prepares .env + data/.
# =============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

REBUILD_UI=false
NON_INTERACTIVE=false
SKIP_OLLAMA=false

for arg in "$@"; do
  case "$arg" in
    --rebuild-ui|--rebuild) REBUILD_UI=true ;;
    --non-interactive|-y) NON_INTERACTIVE=true ;;
    --skip-ollama) SKIP_OLLAMA=true ;;
    -h|--help)
      echo "Usage: ./install.sh [--rebuild-ui] [--non-interactive] [--skip-ollama]"
      exit 0
      ;;
    *)
      echo "[Error] Unknown option: $arg"
      echo "Usage: ./install.sh [--rebuild-ui] [--non-interactive] [--skip-ollama]"
      exit 1
      ;;
  esac
done

if [ ! -t 0 ]; then
  NON_INTERACTIVE=true
fi

OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
ARCH_NAME="$(uname -m 2>/dev/null || echo unknown)"
DISTRO_LABEL="$OS_NAME ($ARCH_NAME)"
if [ "$OS_NAME" = "Linux" ] && [ -f /etc/os-release ]; then
  # shellcheck disable=SC1091
  DISTRO_NAME="$(. /etc/os-release && echo "${PRETTY_NAME:-Linux}")"
  DISTRO_LABEL="${DISTRO_NAME} (${ARCH_NAME})"
fi

echo "=================================================================="
echo "  Secret Lab Installer (Local-First AI & Web Security Console)"
echo "  Detected OS: ${DISTRO_LABEL}"
echo "=================================================================="
echo "[1/7] Checking required application files..."

REQUIRED_FILES=(
  "backend/main.py"
  "backend/config.py"
  "backend/db.py"
  "backend/evaluator.py"
  "backend/hardware.py"
  "backend/ollama_client.py"
  "backend/plugins.py"
  "backend/providers.py"
  "backend/scanner.py"
  "backend/storage.py"
  "backend/web_checks/__init__.py"
  "backend/web_checks/common.py"
  "backend/web_checks/runner.py"
  "backend/requirements.txt"
  "data/ai_security_suite.json"
  "package.json"
  "bun.lock"
  ".env.example"
  "index.html"
  "src/main.tsx"
)

MISSING=0
for f in "${REQUIRED_FILES[@]}"; do
  if [ ! -f "$f" ]; then
    echo "  [ERROR] Missing required file: $f"
    MISSING=1
  fi
done
if [ "$MISSING" -ne 0 ]; then
  echo "[ERROR] Repository appears incomplete. Re-clone or extract the full Secret Lab archive."
  exit 1
fi
echo "  [OK] All core application files are present."

echo "[2/7] Checking Python availability..."
PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

if [ -z "$PYTHON_BIN" ]; then
  echo "  [ERROR] Python 3 is not installed."
  if [ "$OS_NAME" = "Darwin" ]; then
    echo "  Install on macOS: brew install python@3.11"
  else
    echo "  Install on Kali Linux / Ubuntu / Debian: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
  fi
  exit 1
fi

PY_VERSION="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
PY_OK="$("$PYTHON_BIN" -c 'import sys; print(1 if sys.version_info >= (3, 10) else 0)')"
echo "  [OK] Found $PYTHON_BIN ($PY_VERSION)"
if [ "$PY_OK" != "1" ]; then
  echo "  [ERROR] Python 3.10+ (3.11+ recommended) is required."
  exit 1
fi

if ! "$PYTHON_BIN" -m venv --help >/dev/null 2>&1; then
  echo "  [ERROR] Python 'venv' module is missing."
  if [ "$OS_NAME" != "Darwin" ]; then
    echo "  Install on Kali Linux / Ubuntu / Debian: sudo apt update && sudo apt install -y python3-venv python3-pip"
  fi
  exit 1
fi

echo "[3/7] Preparing Python virtual environment (.venv)..."
if [ ! -d ".venv" ]; then
  "$PYTHON_BIN" -m venv .venv
  echo "  [OK] Created .venv"
else
  echo "  [OK] Existing .venv found"
fi

# shellcheck disable=SC1091
source ".venv/bin/activate"

echo "[4/7] Installing Python backend dependencies inside .venv..."
python -m pip install --upgrade pip --quiet || true
python -m pip install -r backend/requirements.lock
echo "  [OK] Python dependencies installed inside .venv."

echo "[5/7] Preparing local data directory and configuration..."
mkdir -p "$ROOT_DIR/data"
chmod 700 "$ROOT_DIR/data" 2>/dev/null || true

if [ ! -f "$ROOT_DIR/.env" ]; then
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  chmod 600 "$ROOT_DIR/.env" 2>/dev/null || true
  echo "  [OK] Created .env from .env.example (localhost-only defaults)."
else
  echo "  [OK] Existing .env preserved (not overwritten)."
fi

echo "[6/7] Checking production frontend build (dist/) using Bun + bun.lock..."
UI_READY=false
if [ ! -f "$ROOT_DIR/dist/index.html" ] || [ "$REBUILD_UI" = true ]; then
  if ! command -v bun >/dev/null 2>&1; then
    echo "  [INFO] Bun is required for a source build and is not installed."
    if [ "$OS_NAME" = "Darwin" ]; then
      if command -v brew >/dev/null 2>&1; then
        brew install oven-sh/bun/bun
      else
        echo "  [ERROR] Homebrew is required for automatic Bun installation on macOS."
        echo "  Install Bun from https://bun.sh/docs/installation, then rerun ./install.sh --rebuild-ui."
        exit 1
      fi
    else
      if ! command -v curl >/dev/null 2>&1; then
        echo "  [ERROR] curl is required to install Bun automatically."
        exit 1
      fi
      curl -fsSL https://bun.sh/install | bash
      export PATH="$HOME/.bun/bin:$PATH"
    fi
  fi
  if command -v bun >/dev/null 2>&1; then
    echo "  Installing frontend dependencies reproducibly (bun install --frozen-lockfile)..."
    bun install --frozen-lockfile
    echo "  Building React production bundle into dist/ (bun run build)..."
    bun run build
    if [ ! -f "$ROOT_DIR/dist/index.html" ]; then
      echo "  [ERROR] Frontend build finished, but dist/index.html is still missing."
      exit 1
    fi
    UI_READY=true
    echo "  [OK] Production frontend built in dist/."
  else
    echo "  [ERROR] Bun is not installed and the production frontend cannot be built."
    echo "  Secret Lab uses Bun (with bun.lock) as its single reproducible frontend package manager."
    if [ "$OS_NAME" = "Darwin" ]; then
      echo "    Install Bun safely on macOS: brew install oven-sh/bun/bun"
    else
      echo "    Install Bun safely on Linux (review the script before running, or use an official release):"
      echo "      Official guide: https://bun.sh/docs/installation"
      echo "      Quick installer: curl -fsSL https://bun.sh/install | bash"
    fi
    echo "  After installing Bun, re-run: ./install.sh --rebuild-ui"
    UI_READY=false
  fi
else
  UI_READY=true
  echo "  [OK] Existing production frontend found at dist/index.html."
fi

check_ollama_running() {
  python - <<'PY' >/dev/null 2>&1
import json, urllib.request
data = json.loads(urllib.request.urlopen("http://127.0.0.1:11434/api/version", timeout=2).read().decode())
assert isinstance(data, dict) and isinstance(data.get("version"), str) and data["version"].strip()
PY
}

echo "[7/7] Checking Ollama (optional for Website Scanner; required for AI tests)..."
if [ "$SKIP_OLLAMA" = true ]; then
  echo "  [INFO] Skipped Ollama check (--skip-ollama)."
else
  if ! command -v ollama >/dev/null 2>&1; then
    echo "  [NOTICE] Ollama is not installed. Secret Lab can guide you through installing it."
    echo "  Official documentation: https://docs.ollama.com/"
    echo "  The Website Scanner works immediately without Ollama."
    echo ""
    if [ "$OS_NAME" = "Darwin" ]; then
      echo "  Official macOS install options:"
      echo "    - Homebrew: brew install ollama"
      echo "    - Desktop app: https://ollama.com/download/mac"
    else
      echo "  Official Kali Linux / Ubuntu / Debian install command:"
      echo "    curl -fsSL https://ollama.com/install.sh | sh"
      echo "    (official docs: https://docs.ollama.com/)"
    fi

    if [ "$NON_INTERACTIVE" = false ]; then
      echo ""
      read -r -p "  Would you like to install Ollama now using the official installer? [y/N]: " INSTALL_OLLAMA_CHOICE
      if [[ "$INSTALL_OLLAMA_CHOICE" =~ ^[Yy]$ ]]; then
        if [ "$OS_NAME" = "Darwin" ]; then
          if command -v brew >/dev/null 2>&1; then
            brew install ollama
          else
            echo "  [INFO] Homebrew not found. Download Ollama from https://ollama.com/download/mac"
          fi
        else
          if command -v curl >/dev/null 2>&1; then
            curl -fsSL https://ollama.com/install.sh | sh
          else
            echo "  [ERROR] 'curl' is required to run the official installer. Install curl or download Ollama manually."
          fi
        fi
      else
        echo "  [INFO] Skipped Ollama installation. You can install it later at any time."
      fi
    fi
  fi

  if command -v ollama >/dev/null 2>&1; then
    OLLAMA_VER="$(ollama --version 2>&1 | head -n 1 || true)"
    echo "  [OK] Ollama installed: $OLLAMA_VER"

    if check_ollama_running; then
      echo "  [OK] Ollama API verified via /api/version on http://127.0.0.1:11434"
    else
      echo "  [INFO] Ollama is installed, but the service is not running yet."
      if [ "$NON_INTERACTIVE" = false ]; then
        read -r -p "  Start 'ollama serve' in the background now? [y/N]: " START_OLLAMA_CHOICE
        if [[ "$START_OLLAMA_CHOICE" =~ ^[Yy]$ ]]; then
          nohup ollama serve >>"$ROOT_DIR/data/ollama.log" 2>&1 &
          for _ in $(seq 1 12); do
            if check_ollama_running; then
              break
            fi
            sleep 0.5
          done
        fi
      fi

      if check_ollama_running; then
        echo "  [OK] Ollama API verified via /api/version on http://127.0.0.1:11434"
      else
        echo "  [NOTICE] OLLAMA NOT RUNNING — start it later with: ollama serve"
      fi
    fi

    if check_ollama_running && [ "$NON_INTERACTIVE" = false ]; then
      echo ""
      echo "  NOTE: Local AI model downloads can be several gigabytes (1 GB - 5 GB+)"
      echo "  and require adequate RAM/disk space. Secret Lab never downloads models silently."
      echo "  Optional starter models:"
      echo "    1) qwen2.5:1.5b (~1.0 GB — best for 4 GB VMs & low-memory systems)"
      echo "    2) llama3.2:1b  (~1.3 GB — lightweight starter for 4 GB+ RAM)"
      echo "    3) llama3.2:3b  (~2.0 GB — fast, great for 8 GB+ RAM laptops)"
      echo "    4) gemma3:4b    (~3.3 GB — lightweight safety evaluation)"
      echo "    5) mistral:7b   (~4.1 GB — balanced baseline, 12–16 GB+ RAM)"
      echo "    6) Skip model download for now"
      read -r -p "  Choose an option [1-6, default 6]: " MODEL_CHOICE
      SELECTED_MODEL=""
      MODEL_SIZE=""
      case "${MODEL_CHOICE:-6}" in
        1) SELECTED_MODEL="qwen2.5:1.5b"; MODEL_SIZE="~1.0 GB" ;;
        2) SELECTED_MODEL="llama3.2:1b"; MODEL_SIZE="~1.3 GB" ;;
        3) SELECTED_MODEL="llama3.2:3b"; MODEL_SIZE="~2.0 GB" ;;
        4) SELECTED_MODEL="gemma3:4b"; MODEL_SIZE="~3.3 GB" ;;
        5) SELECTED_MODEL="mistral:7b"; MODEL_SIZE="~4.1 GB" ;;
        *) SELECTED_MODEL="" ;;
      esac

      if [ -n "$SELECTED_MODEL" ]; then
        read -r -p "  Confirm download of ${SELECTED_MODEL} (${MODEL_SIZE})? [y/N]: " PULL_CONFIRM
        if [[ "$PULL_CONFIRM" =~ ^[Yy]$ ]]; then
          echo "  Downloading ${SELECTED_MODEL} via Ollama..."
          ollama pull "$SELECTED_MODEL"
          if ollama list 2>/dev/null | grep -q "${SELECTED_MODEL}"; then
            echo "  [OK] Verified model '${SELECTED_MODEL}' is installed and available."
          else
            echo "  [WARNING] Could not confirm '${SELECTED_MODEL}' in 'ollama list'."
          fi
        else
          echo "  [INFO] Cancelled download of ${SELECTED_MODEL}."
        fi
      else
        echo "  [INFO] Skipped model download. Run 'ollama pull llama3.2:3b' later when ready."
      fi
    fi
  fi
fi

chmod +x "$ROOT_DIR/start.sh" "$ROOT_DIR/stop.sh" "$ROOT_DIR/update.sh" "$ROOT_DIR/backup.sh" "$ROOT_DIR/restore.sh" "$ROOT_DIR/scripts/install-linux.sh" 2>/dev/null || true

if [ "$UI_READY" != true ] || [ ! -f "$ROOT_DIR/dist/index.html" ]; then
  echo ""
  echo "=================================================================="
  echo "  Installation INCOMPLETE — frontend build missing (dist/index.html)"
  echo "  Python backend (.venv) and config are prepared, but Secret Lab"
  echo "  cannot start in production mode until the React UI is built."
  echo "  Install Bun (https://bun.sh/docs/installation), then run:"
  echo "    ./install.sh --rebuild-ui"
  echo "=================================================================="
  exit 1
fi

echo ""
echo "=================================================================="
echo "  Installation complete!"
echo "  Frontend build:   dist/index.html (verified)"
echo "  Start Secret Lab:  ./start.sh"
echo "  Stop Secret Lab:   ./stop.sh"
echo "  Default URL:      http://127.0.0.1:8000"
echo "  Local data dir:   $ROOT_DIR/data"
echo "=================================================================="
