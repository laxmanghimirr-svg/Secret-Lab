#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Secret Lab One-Command Installer / Updater
# Targets: Kali Linux, Ubuntu, Debian, macOS (x86_64 / arm64)
#
# What this script downloads and changes:
#   - Downloads Secret Lab ONLY from YOUR explicitly supplied GitHub repo
#     (--repo / SECRET_LAB_REPO) or release archive (--archive-url + --sha256).
#   - Never hardcodes or invents a GitHub repository URL or domain.
#   - Verifies SHA-256 checksums before extracting when --sha256 is provided
#     (required for --archive-url).
#   - Delegates setup to ./install.sh (.venv, backend deps, .env, data/, dist/).
#   - On --update: backs up SQLite first and restores the snapshot if update fails.
#   - Optional --create-launcher writes ~/.local/bin/secret-lab (no sudo needed).
# =============================================================================

ACTION="install"
REPO="${SECRET_LAB_REPO:-}"
REF="${SECRET_LAB_REF:-main}"
ARCHIVE_URL="${SECRET_LAB_ARCHIVE_URL:-}"
EXPECTED_SHA256="${SECRET_LAB_SHA256:-}"
INSTALL_DIR="${SECRET_LAB_DIR:-$HOME/SecretLab}"
APP_SUBDIR="SecretLab"
APP_DIR=""
SKIP_OLLAMA=false
NON_INTERACTIVE=false
CREATE_LAUNCHER=false

usage() {
  cat <<'EOF'
Secret Lab Installer (Linux / Kali / Ubuntu / Debian / macOS)

Usage:
  install-linux.sh --repo <owner/repo | https://github.com/owner/repo> [options]
  install-linux.sh --archive-url <https-url> --sha256 <64-hex> [options]
  install-linux.sh --update [--dir <path>]

Options:
  --repo <value>        GitHub repository ("owner/repo" or "https://github.com/owner/repo").
                        Can also be set via SECRET_LAB_REPO.
  --ref <branch|tag>    Git branch or release tag (default: main).
  --archive-url <url>   HTTPS URL to an official release archive (.zip or .tar.gz).
                        Requires --sha256 for integrity verification.
  --sha256 <hex>        Expected 64-character SHA-256 digest of the downloaded archive.
  --dir <path>          Target installation directory (default: ./secret-lab).
  --update              Update existing install (backs up DB and rolls back DB on failure).
  --skip-ollama         Skip optional Ollama checks/installation.
  --create-launcher     Create ~/.local/bin/secret-lab launcher script.
  --non-interactive     Run without interactive prompts.
  -h, --help            Show this help message and exit.

Note:
  Secret Lab never invents a GitHub URL or deployed domain. Supply your real
  repository or verified release archive URL explicitly.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo) shift; [ "$#" -gt 0 ] || { echo "[Error] --repo requires a value." >&2; exit 1; }; REPO="$1" ;;
    --repo=*) REPO="${1#--repo=}" ;;
    --ref) shift; [ "$#" -gt 0 ] || { echo "[Error] --ref requires a value." >&2; exit 1; }; REF="$1" ;;
    --ref=*) REF="${1#--ref=}" ;;
    --archive-url) shift; [ "$#" -gt 0 ] || { echo "[Error] --archive-url requires a value." >&2; exit 1; }; ARCHIVE_URL="$1" ;;
    --archive-url=*) ARCHIVE_URL="${1#--archive-url=}" ;;
    --sha256) shift; [ "$#" -gt 0 ] || { echo "[Error] --sha256 requires a 64-hex digest." >&2; exit 1; }; EXPECTED_SHA256="$1" ;;
    --sha256=*) EXPECTED_SHA256="${1#--sha256=}" ;;
    --dir) shift; [ "$#" -gt 0 ] || { echo "[Error] --dir requires a path." >&2; exit 1; }; INSTALL_DIR="$1" ;;
    --dir=*) INSTALL_DIR="${1#--dir=}" ;;
    --update) ACTION="update" ;;
    --skip-ollama) SKIP_OLLAMA=true ;;
    --create-launcher) CREATE_LAUNCHER=true ;;
    --non-interactive|-y) NON_INTERACTIVE=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[Error] Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
  shift
done

OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
ARCH_NAME="$(uname -m 2>/dev/null || echo unknown)"

check_supported_platform() {
  case "$OS_NAME" in
    Linux|Darwin) ;;
    *)
      echo "[Error] Unsupported operating system: ${OS_NAME}. Use scripts/install-windows.ps1 on Windows." >&2
      exit 1
      ;;
  esac
  case "$ARCH_NAME" in
    x86_64|amd64|aarch64|arm64) ;;
    *)
      echo "[Warning] Uncommon CPU architecture '${ARCH_NAME}' — Python/Bun binaries may require manual installation." >&2
      ;;
  esac
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$file"
  else
    echo "[Error] No SHA-256 tool found (need sha256sum, shasum, or python3)." >&2
    return 1
  fi
}

validate_sha256() {
  local digest
  digest="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]]; then
    echo "[Error] Invalid --sha256 value: expected 64 hexadecimal characters." >&2
    return 1
  fi
  printf '%s' "$digest"
}

verify_file_sha256() {
  local file="$1"
  local expected
  expected="$(validate_sha256 "$2")"
  local actual
  actual="$(compute_sha256 "$file")"
  if [ "$actual" != "$expected" ]; then
    echo "[Error] SHA-256 verification FAILED for $(basename "$file")!" >&2
    echo "        Expected: $expected" >&2
    echo "        Actual:   $actual" >&2
    echo "        Refusing to extract or execute an unverified download." >&2
    return 1
  fi
  echo "  [OK] SHA-256 checksum verified: $actual"
}

normalize_and_validate_repo() {
  local raw="$1"
  local slug=""

  if [ -z "$raw" ]; then
    echo "[Error] Missing GitHub repository. Pass --repo <owner/repo> or set SECRET_LAB_REPO." >&2
    return 1
  fi

  raw="${raw%/}"
  raw="${raw%.git}"

  if [[ "$raw" =~ ^https://github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$ ]]; then
    slug="${BASH_REMATCH[1]}/${BASH_REMATCH[2]}"
  elif [[ "$raw" =~ ^([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$ ]]; then
    slug="${BASH_REMATCH[1]}/${BASH_REMATCH[2]}"
  else
    echo "[Error] Invalid GitHub repository format: '$raw'." >&2
    echo "        Use 'owner/repo' or 'https://github.com/owner/repo'." >&2
    return 1
  fi

  local lower_slug
  lower_slug="$(printf '%s' "$slug" | tr '[:upper:]' '[:lower:]')"
  case "$lower_slug" in
    your-org/*|your-username/*|example/*|placeholder/*|*/your-repo|*/example-repo)
      echo "[Error] Placeholder repository detected ('$slug'). Provide your real GitHub repository." >&2
      return 1
      ;;
  esac

  printf '%s' "$slug"
}

validate_ref() {
  local ref="$1"
  if [[ ! "$ref" =~ ^[A-Za-z0-9._/-]+$ ]] || [[ "$ref" == *".."* ]]; then
    echo "[Error] Invalid --ref value: '$ref'." >&2
    return 1
  fi
}

validate_archive_url() {
  local url="$1"
  if [[ ! "$url" =~ ^https:// ]]; then
    echo "[Error] --archive-url must use https:// (refusing plaintext HTTP)." >&2
    return 1
  fi
  if [[ "$url" == *"YOUR-ACTUAL-HOST"* ]] || [[ "$url" == *"example.com"* ]]; then
    echo "[Error] Placeholder URL detected in --archive-url. Provide your real release URL." >&2
    return 1
  fi
}

create_local_launcher() {
  local abs_dir
  abs_dir="$(cd "$1" && pwd)"
  local bin_dir="${HOME}/.local/bin"
  mkdir -p "$bin_dir"
  local launcher="${bin_dir}/secret-lab"
  cat >"$launcher" <<EOF
#!/usr/bin/env bash
exec "${abs_dir}/start.sh" "\$@"
EOF
  chmod +x "$launcher"
  echo "  [OK] Launcher created: ${launcher}"
  echo "       Ensure ${bin_dir} is on your PATH, then run: secret-lab"
}

check_supported_platform

case "$ACTION" in
  update)
    if [ -f "$INSTALL_DIR/update.sh" ]; then
      APP_DIR="$INSTALL_DIR"
    elif [ -f "$INSTALL_DIR/$APP_SUBDIR/update.sh" ]; then
      APP_DIR="$INSTALL_DIR/$APP_SUBDIR"
    else
      echo "[Error] Valid Secret Lab installation not found at: $INSTALL_DIR" >&2
      exit 1
    fi
    ABS_DIR="$(cd "$APP_DIR" && pwd)"
    DB_FILE="${ABS_DIR}/data/promptlab.sqlite"
    ROLLBACK_DB=""
    if [ -f "$DB_FILE" ]; then
      TMP_RB="$(mktemp -t secret-lab-rollback-XXXXXX.sqlite)"
      if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import sqlite3,sys; s=sqlite3.connect(sys.argv[1]); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()' "$DB_FILE" "$TMP_RB"
      else
        cp "$DB_FILE" "$TMP_RB"
      fi
      ROLLBACK_DB="$TMP_RB"
    fi
    echo "[Secret Lab] Updating ${ABS_DIR} (${OS_NAME} ${ARCH_NAME})..."
    if ! bash "${ABS_DIR}/update.sh"; then
      echo "[Error] Update failed!" >&2
      if [ -n "$ROLLBACK_DB" ] && [ -f "$ROLLBACK_DB" ]; then
        cp "$ROLLBACK_DB" "$DB_FILE"
        rm -f "${DB_FILE}-wal" "${DB_FILE}-shm" "$ROLLBACK_DB"
        echo "[Rollback] Restored pre-update SQLite database snapshot cleanly." >&2
      fi
      exit 1
    fi
    [ -n "$ROLLBACK_DB" ] && rm -f "$ROLLBACK_DB" || true
    ;;

  install)
    if [ -n "$ARCHIVE_URL" ]; then
      validate_archive_url "$ARCHIVE_URL"
      if [ -z "$EXPECTED_SHA256" ]; then
        echo "[Error] --archive-url requires --sha256 <64-hex> to verify integrity before extraction." >&2
        exit 1
      fi
      validate_sha256 "$EXPECTED_SHA256" >/dev/null
      echo "=================================================================="
      echo "  Secret Lab Verified Archive Installer (${OS_NAME} ${ARCH_NAME})"
      echo "  Archive:    ${ARCHIVE_URL}"
      echo "  Target dir: ${INSTALL_DIR}"
      echo "=================================================================="
      TMP_DIR="$(mktemp -d)"
      trap 'rm -rf "$TMP_DIR"' EXIT
      command -v curl >/dev/null 2>&1 || { echo "[Error] 'curl' is required." >&2; exit 1; }
      DL_PATH="$TMP_DIR/release-archive"
      echo "[1/3] Downloading release archive..."
      curl -fsSL "$ARCHIVE_URL" -o "$DL_PATH"
      echo "[2/3] Verifying SHA-256 checksum..."
      verify_file_sha256 "$DL_PATH" "$EXPECTED_SHA256"
      mkdir -p "$INSTALL_DIR"
      case "$ARCHIVE_URL" in
        *.zip|*.ZIP)
          command -v unzip >/dev/null 2>&1 || { echo "[Error] 'unzip' is required for .zip archives." >&2; exit 1; }
          unzip -q -o "$DL_PATH" -d "$INSTALL_DIR"
          ;;
        *.tar.gz|*.tgz)
          command -v tar >/dev/null 2>&1 || { echo "[Error] 'tar' is required for .tar.gz archives." >&2; exit 1; }
          tar -xzf "$DL_PATH" -C "$INSTALL_DIR"
          ;;
        *)
          echo "[Error] Unsupported archive extension (use .zip or .tar.gz)." >&2
          exit 1
          ;;
      esac
    else
      REPO_SLUG="$(normalize_and_validate_repo "$REPO")"
      validate_ref "$REF"
      REPO_URL="https://github.com/${REPO_SLUG}.git"

      echo "=================================================================="
      echo "  Secret Lab One-Command Installer (${OS_NAME} ${ARCH_NAME})"
      echo "  Repository: https://github.com/${REPO_SLUG}"
      echo "  Ref:        ${REF}"
      echo "  Target dir: ${INSTALL_DIR}"
      echo "=================================================================="

      if [ -d "$INSTALL_DIR/.git" ]; then
        echo "[Secret Lab] Existing Git clone detected at $INSTALL_DIR. Reusing it without deleting files."
      elif [ -d "$INSTALL_DIR" ] && { [ -f "$INSTALL_DIR/install.sh" ] || [ -f "$INSTALL_DIR/$APP_SUBDIR/install.sh" ]; }; then
        echo "[Secret Lab] Existing installation detected at $INSTALL_DIR (preserving user data)."
      else
        if command -v git >/dev/null 2>&1; then
          echo "[1/2] Cloning repository from https://github.com/${REPO_SLUG} (${REF})..."
          git clone --depth 1 --branch "$REF" "$REPO_URL" "$INSTALL_DIR"
        elif command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
          ARCHIVE_DL="https://codeload.github.com/${REPO_SLUG}/tar.gz/${REF}"
          TMP_DIR="$(mktemp -d)"
          trap 'rm -rf "$TMP_DIR"' EXIT
          echo "[1/2] Downloading archive from ${ARCHIVE_DL}..."
          curl -fsSL "$ARCHIVE_DL" -o "$TMP_DIR/secret-lab.tar.gz"
          if [ -n "$EXPECTED_SHA256" ]; then
            verify_file_sha256 "$TMP_DIR/secret-lab.tar.gz" "$EXPECTED_SHA256"
          fi
          mkdir -p "$INSTALL_DIR"
          tar -xzf "$TMP_DIR/secret-lab.tar.gz" --strip-components=1 -C "$INSTALL_DIR"
        else
          echo "[Error] Either 'git' or 'curl' + 'tar' is required to download Secret Lab." >&2
          exit 1
        fi
      fi
    fi


    if [ -f "$INSTALL_DIR/install.sh" ]; then
      APP_DIR="$INSTALL_DIR"
    elif [ -f "$INSTALL_DIR/$APP_SUBDIR/install.sh" ]; then
      APP_DIR="$INSTALL_DIR/$APP_SUBDIR"
    else
      echo "[Error] Could not locate install.sh after download. Expected project at $INSTALL_DIR/$APP_SUBDIR" >&2
      exit 1
    fi

    chmod +x "$APP_DIR"/*.sh "$APP_DIR"/scripts/*.py "$APP_DIR"/scripts/install-linux.sh 2>/dev/null || true

    INSTALL_ARGS=()
    if [ "$SKIP_OLLAMA" = true ]; then
      INSTALL_ARGS+=("--skip-ollama")
    fi
    if [ "$NON_INTERACTIVE" = true ]; then
      INSTALL_ARGS+=("--non-interactive")
    fi

    echo "[3/3] Running Secret Lab setup (install.sh)..."
    bash "$INSTALL_DIR/install.sh" "${INSTALL_ARGS[@]}"

    if [ "$CREATE_LAUNCHER" = true ]; then
      create_local_launcher "$INSTALL_DIR"
    fi

    echo ""
    echo "  Browser URL: http://127.0.0.1:8000"
    echo "  Start now:   cd \"$INSTALL_DIR\" && ./start.sh"
    ;;
esac
