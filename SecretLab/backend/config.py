"""Environment and path safety configuration for Secret Lab FastAPI backend."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from urllib.parse import urlsplit
try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv() -> bool:  # type: ignore[misc]
        return False

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
FORBIDDEN_DATA_DIRS = ("dist", "src", "public")


def get_ollama_default_url() -> str:
    return os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL).strip() or DEFAULT_OLLAMA_URL


def allow_remote_ollama() -> bool:
    return os.getenv("ALLOW_REMOTE_OLLAMA", "false").strip().lower() == "true"


def allow_local_lab_scans() -> bool:
    return os.getenv("ALLOW_LOCAL_LAB_SCANS", "false").strip().lower() == "true"


def get_app_version() -> str:
    try:
        return (PROJECT_ROOT / "VERSION").read_text(encoding="utf-8").strip() or "unknown"
    except OSError:
        return "unknown"


def api_docs_enabled() -> bool:
    return os.getenv("ENABLE_API_DOCS", "false").strip().lower() == "true"


def get_max_import_bytes() -> int:
    return _get_bounded_int("PROMPTLAB_MAX_IMPORT_MB", 64, 1, 512) * 1024 * 1024


def is_host_allowed(host_header: str) -> bool:
    """Reject unknown DNS names in Host to block DNS-rebinding attacks.

    IP literals and localhost names cannot be rebound by a remote site. Any other
    name must be listed in ALLOWED_HOSTS, ALLOWED_ORIGINS or APP_URL.
    """
    if not host_header:
        return True
    try:
        name = (urlsplit(f"//{host_header.strip()}").hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    allowed = {h.strip().lower() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()}
    for url in [*get_allowed_origins(), os.getenv("APP_URL", "")]:
        parsed_name = urlsplit(url.strip()).hostname
        if parsed_name:
            allowed.add(parsed_name.lower())
    return name in allowed


def get_allowed_origins() -> list[str]:
    raw = os.getenv("ALLOWED_ORIGINS", "").strip()
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip() and item.strip() != "*"]


def _ensure_not_public_dir(resolved: Path, label: str) -> None:
    for dirname in FORBIDDEN_DATA_DIRS:
        forbidden = (PROJECT_ROOT / dirname).resolve()
        if resolved == forbidden or forbidden in resolved.parents:
            raise ValueError(f"{label} must not be stored inside the public frontend directory ({dirname}/).")


def get_data_dir() -> Path:
    requested = os.getenv("PROMPTLAB_DATA_DIR", "data").strip() or "data"
    resolved = (PROJECT_ROOT / requested).resolve()
    if PROJECT_ROOT != resolved and PROJECT_ROOT not in resolved.parents:
        raise ValueError("PROMPTLAB_DATA_DIR must resolve inside the Secret Lab project directory.")
    _ensure_not_public_dir(resolved, "PROMPTLAB_DATA_DIR")
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def resolve_safe_db_path() -> Path:
    requested = os.getenv("SQLITE_DB_PATH", "").strip()
    if requested:
        resolved = (PROJECT_ROOT / requested).resolve()
    else:
        resolved = (get_data_dir() / "promptlab.sqlite").resolve()
    if PROJECT_ROOT != resolved and PROJECT_ROOT not in resolved.parents:
        raise ValueError("SQLITE_DB_PATH must resolve inside the Secret Lab project directory.")
    _ensure_not_public_dir(resolved, "SQLITE_DB_PATH")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


def get_host() -> str:
    raw = os.getenv("PROMPTLAB_HOST", DEFAULT_HOST).strip()
    return raw or DEFAULT_HOST


def get_port() -> int:
    raw = (os.getenv("PROMPTLAB_PORT") or os.getenv("BACKEND_PORT") or "").strip()
    if not raw:
        return DEFAULT_PORT
    try:
        port = int(raw)
        if 1 <= port <= 65535:
            return port
    except ValueError:
        pass
    return DEFAULT_PORT


def _get_bounded_int(env_name: str, default: int, min_val: int, max_val: int) -> int:
    raw = os.getenv(env_name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return max(min_val, min(max_val, val))
    except ValueError:
        return default


def get_max_query_limit() -> int:
    return _get_bounded_int("PROMPTLAB_MAX_QUERY_LIMIT", 1000, 50, 10000)


def get_max_compare_models() -> int:
    return _get_bounded_int("PROMPTLAB_MAX_COMPARE_MODELS", 8, 2, 24)


def get_max_scan_pages() -> int:
    return _get_bounded_int("PROMPTLAB_MAX_SCAN_PAGES", 15, 1, 100)


def get_max_scan_requests() -> int:
    return _get_bounded_int("PROMPTLAB_MAX_SCAN_REQUESTS", 60, 2, 300)


def get_rate_limit(env_name: str, default: str) -> str:
    val = os.getenv(env_name, "").strip()
    return val or default


def get_admin_username_env() -> str:
    raw = os.getenv("SECRET_LAB_ADMIN_USERNAME", "admin").strip()
    return raw or "admin"


def get_admin_password_env() -> str:
    return os.getenv("SECRET_LAB_ADMIN_PASSWORD", "")


def get_session_ttl_hours() -> int:
    return _get_bounded_int("SESSION_TTL_HOURS", 24, 1, 720)
