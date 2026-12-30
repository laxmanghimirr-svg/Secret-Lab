"""Backend-only secret storage, masking, log redaction, and API diagnostics for Secret Lab.

Security model:
- Private credentials are NEVER sent to the browser, frontend JS, HTML, localStorage,
  SQLite exports, logs, error messages, Git, or release archives.
- Credential resolution order (highest precedence first):
    1. OS environment variable (e.g., OLLAMA_API_KEY, OPENAI_COMPATIBLE_API_KEY)
    2. Optional OS keyring (only if the 'keyring' package is installed locally)
    3. Local backend-only file: data/.secrets.json (written atomically with mode 0600)
- Core Secret Lab features (HTTP/HTTPS, TLS, headers, SQLi/XSS assessment, reports,
  history, and SQLite backups) operate with zero external API keys.
"""
from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import ipaddress
import socket
import traceback

from .config import PROJECT_ROOT, _ensure_not_public_dir, allow_remote_ollama, get_data_dir

SECRETS_FILENAME = ".secrets.json"
KEYRING_SERVICE = "secret-lab"

# Known configurable external/optional provider credentials.
# Never invent fake providers, endpoints, or keys here.
CREDENTIAL_SPECS: dict[str, dict[str, Any]] = {
    "ollama": {
        "id": "ollama",
        "name": "Ollama (Local / Private AI Runtime)",
        "env_var": "OLLAMA_API_KEY",
        "endpoint_env": "OLLAMA_BASE_URL",
        "required": False,
        "requires_credentials": False,
        "local_only": True,
        "enabled_by_default": True,
        "credential_note": (
            "No API key is required for local Ollama (127.0.0.1:11434). "
            "Optionally set OLLAMA_API_KEY only if you connect to a private reverse-proxied Ollama instance."
        ),
    },
    "openai_compatible": {
        "id": "openai_compatible",
        "name": "OpenAI-Compatible Endpoint (Optional)",
        "env_var": "OPENAI_COMPATIBLE_API_KEY",
        "endpoint_env": "OPENAI_COMPATIBLE_BASE_URL",
        "required": False,
        "requires_credentials": False,
        "local_only": False,
        "enabled_by_default": False,
        "credential_note": (
            "Optional adapter for local LM Studio / vLLM / llama.cpp servers or an explicitly "
            "configured external OpenAI-compatible API. Disabled by default; never contacted silently."
        ),
    },
}

_SENSITIVE_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", re.DOTALL), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9\-._~+/=]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/=]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|password|access[_-]?token)\s*[:=]\s*['\"]?)[A-Za-z0-9\-._~+/=]{6,}"), r"\1[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"), "[REDACTED_API_KEY]"),
)

_BLOCKED_METADATA_HOSTS = (
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "metadata",
    "metadata.google.internal",
)


class SecretStoreError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "SECRET_STORE_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def _try_keyring() -> Any | None:
    try:
        import keyring  # type: ignore[import-not-found]
        return keyring
    except Exception:
        return None


def get_secrets_file_path() -> Path:
    data_dir = get_data_dir()
    path = (data_dir / SECRETS_FILENAME).resolve()
    if PROJECT_ROOT != path and PROJECT_ROOT not in path.parents:
        raise SecretStoreError("Secrets store path must resolve inside the project directory.", 500, "INVALID_STORE_PATH")
    _ensure_not_public_dir(path, "Secrets store")
    return path


def _validate_provider_id(provider_id: str) -> dict[str, Any]:
    pid = (provider_id or "").strip().lower()
    spec = CREDENTIAL_SPECS.get(pid)
    if not spec:
        raise SecretStoreError(
            f"Provider '{provider_id}' does not accept managed credentials.",
            404,
            "UNKNOWN_PROVIDER",
        )
    return spec


def _validate_secret_value(raw_value: str) -> str:
    if not isinstance(raw_value, str):
        raise SecretStoreError("API key must be a string.", 400, "INVALID_SECRET_VALUE")
    cleaned = raw_value.strip()
    if not cleaned:
        raise SecretStoreError("API key cannot be empty.", 400, "INVALID_SECRET_VALUE")
    if len(cleaned) > 512:
        raise SecretStoreError("API key exceeds maximum supported length (512 characters).", 400, "INVALID_SECRET_VALUE")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SecretStoreError("API key contains invalid control characters.", 400, "INVALID_SECRET_VALUE")
    return cleaned


def validate_integration_endpoint(raw_url: str, *, allow_public_remote: bool = False) -> str:
    """Validate an optional provider endpoint URL with unconditional SSRF metadata blocking."""
    candidate = (raw_url or "").strip()
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SecretStoreError(
            "Invalid endpoint URL. Must start with http:// or https:// (for example http://127.0.0.1:1234/v1).",
            400,
            "INVALID_ENDPOINT_URL",
        )
    if parsed.username or parsed.password:
        raise SecretStoreError(
            "Embedded credentials in endpoint URLs are not allowed. Store keys separately.",
            400,
            "INVALID_ENDPOINT_URL",
        )
    host = (parsed.hostname or "").lower().rstrip(".")
    if host in _BLOCKED_METADATA_HOSTS or host.endswith(".internal"):
        raise SecretStoreError(
            "Access to cloud metadata or internal control-plane endpoints is blocked.",
            403,
            "PERMISSION_DENIED",
        )

    is_local = host in ("localhost", "127.0.0.1", "::1", "host.docker.internal", "ollama")
    ip_obj_resolved: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host.split("%", 1)[0])
        if ip_obj.version == 6 and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            raise SecretStoreError(
                "Access to link-local, unspecified, or multicast endpoints is blocked.",
                403,
                "PERMISSION_DENIED",
            )
        ip_obj_resolved = ip_obj
        if ip_obj.is_loopback or ip_obj.is_private:
            is_local = True
    except ValueError:
        pass

    if not is_local and not allow_public_remote and not allow_remote_ollama():
        raise SecretStoreError(
            "Remote endpoint blocked by local-first policy. Use a localhost/LAN address or explicitly configure ALLOW_REMOTE_OLLAMA=true.",
            403,
            "PERMISSION_DENIED",
        )

    # Resolve non-literal hostnames to block DNS aliases pointing at metadata/link-local/unspecified space
    if ip_obj_resolved is None:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            for info in infos:
                addr_str = str(info[4][0]).split("%", 1)[0]
                resolved_ip = ipaddress.ip_address(addr_str)
                if resolved_ip.version == 6 and resolved_ip.ipv4_mapped:
                    resolved_ip = resolved_ip.ipv4_mapped
                if resolved_ip.is_link_local or resolved_ip.is_unspecified or resolved_ip.is_multicast:
                    raise SecretStoreError(
                        "Hostname resolves to a blocked link-local, metadata, unspecified, or multicast address.",
                        403,
                        "PERMISSION_DENIED",
                    )
        except socket.gaierror:
            pass

    path_part = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}{path_part}"


def _read_local_store() -> dict[str, dict[str, str]]:
    path = get_secrets_file_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {}
        out: dict[str, dict[str, str]] = {}
        for k, v in raw.items():
            if isinstance(k, str) and isinstance(v, dict):
                out[k] = {
                    str(sk): str(sv)
                    for sk, sv in v.items()
                    if isinstance(sk, str) and isinstance(sv, str)
                }
        return out
    except Exception:
        return {}


def _write_local_store(data: dict[str, dict[str, str]]) -> None:
    path = get_secrets_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(data, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".secrets-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception as exc:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise SecretStoreError(f"Failed to write local secret store safely: {type(exc).__name__}", 500, "STORE_WRITE_ERROR") from exc


def mask_secret(value: str | None) -> str:
    """Return a non-reversible masked hint revealing at most the final 4 characters."""
    if not value:
        return ""
    cleaned = value.strip()
    if len(cleaned) <= 7:
        return "••••"
    return f"••••{cleaned[-4:]}"


def get_secret_value(provider_id: str) -> tuple[str | None, str]:
    """Internal backend-only helper returning (secret_or_none, source).

    NEVER expose the returned secret string in HTTP responses or logs.
    """
    spec = _validate_provider_id(provider_id)
    env_var = spec["env_var"]
    env_val = os.getenv(env_var, "").strip()
    if env_val:
        return env_val, "env"

    kr = _try_keyring()
    if kr is not None:
        try:
            kr_val = kr.get_password(KEYRING_SERVICE, env_var)
            if kr_val and str(kr_val).strip():
                return str(kr_val).strip(), "keyring"
        except Exception:
            pass

    store = _read_local_store()
    entry = store.get(spec["id"]) or {}
    stored = (entry.get("api_key") or "").strip()
    if stored:
        return stored, "local_store"
    return None, "none"


def get_auth_headers(provider_id: str) -> dict[str, str]:
    """Return optional Authorization header dict strictly inside backend HTTP calls."""
    secret, _source = get_secret_value(provider_id)
    if not secret:
        return {}
    return {"Authorization": f"Bearer {secret}"}


def get_configured_endpoint(provider_id: str) -> tuple[str | None, str]:
    spec = _validate_provider_id(provider_id)
    env_name = spec.get("endpoint_env")
    if env_name:
        env_val = os.getenv(env_name, "").strip()
        if env_val:
            return env_val, "env"
    store = _read_local_store()
    stored = ((store.get(spec["id"]) or {}).get("endpoint") or "").strip()
    if stored:
        return stored, "local_store"
    return None, "none"


def get_secret_status(provider_id: str) -> dict[str, Any]:
    """Return safe, non-secret status metadata suitable for API responses and UI."""
    spec = _validate_provider_id(provider_id)
    value, source = get_secret_value(provider_id)
    endpoint, endpoint_source = get_configured_endpoint(provider_id)
    storage_note = (
        f"Loaded from OS environment variable {spec['env_var']} (highest precedence)."
        if source == "env"
        else (
            "Stored in OS keyring (backend-only)."
            if source == "keyring"
            else (
                "Stored locally in backend-only data/.secrets.json (mode 0600, gitignored, excluded from backups/exports/ZIP)."
                if source == "local_store"
                else "No API key configured."
            )
        )
    )
    return {
        "providerId": spec["id"],
        "envVar": spec["env_var"],
        "endpointEnvVar": spec.get("endpoint_env"),
        "configured": bool(value),
        "source": source,
        "maskedHint": mask_secret(value) if value else "",
        "endpoint": endpoint or "",
        "endpointSource": endpoint_source,
        "storageNote": storage_note,
    }


def set_secret(
    provider_id: str,
    api_key: str | None = None,
    endpoint: str | None = None,
    *,
    allow_public_remote: bool = False,
) -> dict[str, Any]:
    """Save/replace optional provider credential or endpoint on the backend only."""
    spec = _validate_provider_id(provider_id)
    pid = spec["id"]
    env_var = spec["env_var"]

    # Validate endpoint BEFORE persisting api_key so rejected updates are atomic
    validated_endpoint: str | None = None
    clear_ep = False
    if endpoint is not None:
        cleaned_ep = endpoint.strip()
        if cleaned_ep:
            validated_endpoint = validate_integration_endpoint(
                cleaned_ep, allow_public_remote=allow_public_remote
            )
        else:
            clear_ep = True

    if api_key is not None and api_key != "":
        if os.getenv(env_var, "").strip():
            raise SecretStoreError(
                f"{env_var} is already set via an OS environment variable, which takes precedence. "
                "Update or unset that environment variable directly instead of storing a duplicate key.",
                409,
                "ENV_VAR_OVERRIDE",
            )
        validated_key = _validate_secret_value(api_key)
        saved_to_keyring = False
        kr = _try_keyring()
        if kr is not None:
            try:
                kr.set_password(KEYRING_SERVICE, env_var, validated_key)
                saved_to_keyring = True
            except Exception:
                saved_to_keyring = False
        store = _read_local_store()
        entry = dict(store.get(pid) or {})
        if saved_to_keyring:
            entry.pop("api_key", None)
        else:
            entry["api_key"] = validated_key
        store[pid] = entry
        _write_local_store(store)

    if endpoint is not None:
        store = _read_local_store()
        entry = dict(store.get(pid) or {})
        if validated_endpoint:
            entry["endpoint"] = validated_endpoint
            store[pid] = entry
        elif clear_ep:
            entry.pop("endpoint", None)
            if entry:
                store[pid] = entry
            else:
                store.pop(pid, None)
        _write_local_store(store)

    return get_secret_status(pid)


def delete_secret(provider_id: str, *, clear_endpoint: bool = False) -> dict[str, Any]:
    """Remove stored credential for a provider from backend storage/keyring."""
    spec = _validate_provider_id(provider_id)
    pid = spec["id"]
    env_var = spec["env_var"]

    kr = _try_keyring()
    if kr is not None:
        try:
            kr.delete_password(KEYRING_SERVICE, env_var)
        except Exception:
            pass

    store = _read_local_store()
    entry = dict(store.get(pid) or {})
    entry.pop("api_key", None)
    if clear_endpoint:
        entry.pop("endpoint", None)
    if entry:
        store[pid] = entry
    else:
        store.pop(pid, None)
    _write_local_store(store)

    status = get_secret_status(pid)
    if status["source"] == "env":
        status["warning"] = (
            f"Removed any locally stored key, but {env_var} is still set in your OS environment."
        )
    return status


def _collect_known_secrets() -> list[str]:
    found: set[str] = set()
    for spec in CREDENTIAL_SPECS.values():
        env_val = os.getenv(spec["env_var"], "").strip()
        if len(env_val) >= 6:
            found.add(env_val)
    store = _read_local_store()
    for entry in store.values():
        val = (entry.get("api_key") or "").strip()
        if len(val) >= 6:
            found.add(val)
    # Longest first prevents partial overlap leftovers
    return sorted(found, key=len, reverse=True)


def redact_secrets(text: str | None) -> str:
    """Scrub exact configured secrets and common credential patterns from any text."""
    if not text:
        return ""
    sanitized = str(text)
    for secret in _collect_known_secrets():
        if secret in sanitized:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    for pattern, repl in _SENSITIVE_VALUE_PATTERNS:
        sanitized = pattern.sub(repl, sanitized)
    return sanitized


class SecretRedactingFilter(logging.Filter):
    """Logging filter that guarantees private API keys never appear in Secret Lab logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = redact_secrets(record.msg)
            if record.args:
                if isinstance(record.args, tuple):
                    record.args = tuple(
                        redact_secrets(arg) if isinstance(arg, str) else arg
                        for arg in record.args
                    )
                elif isinstance(record.args, dict):
                    record.args = {
                        k: (redact_secrets(v) if isinstance(v, str) else v)
                        for k, v in record.args.items()
                    }
            if record.exc_info:
                formatted = "".join(traceback.format_exception(*record.exc_info))
                record.exc_text = redact_secrets(formatted)
                record.exc_info = None
        except Exception:
            pass
        return True


def classify_api_error(
    *,
    status_code: int | None = None,
    exc: Exception | None = None,
    raw_message: str = "",
    provider_name: str = "service",
    has_key: bool | None = None,
) -> dict[str, Any]:
    """Map HTTP statuses or exceptions to safe, actionable diagnostic codes without leaking secrets."""
    safe_raw = redact_secrets(raw_message or (str(exc) if exc else ""))
    lower = safe_raw.lower()
    exc_name = type(exc).__name__.lower() if exc is not None else ""

    if has_key is False and status_code in (None, 401, 403):
        return {
            "diagnosticCode": "API_KEY_MISSING",
            "httpStatus": status_code or 401,
            "message": f"API key is missing for {provider_name}. Add a valid credential in Settings or set the environment variable.",
        }

    if status_code == 401 or "unauthorized" in lower or "invalid api key" in lower or "authentication" in lower:
        return {
            "diagnosticCode": "INVALID_CREDENTIALS",
            "httpStatus": 401,
            "message": f"Authentication failed for {provider_name} (HTTP 401). Verify or replace the configured API key.",
        }

    if status_code == 403 or "forbidden" in lower or "permission denied" in lower or "blocked" in lower:
        return {
            "diagnosticCode": "PERMISSION_DENIED",
            "httpStatus": 403,
            "message": f"Access denied for {provider_name} (HTTP 403). Check permissions, network policy, or endpoint allowlist.",
        }

    if status_code == 404 or ("not found" in lower and "model" not in lower):
        return {
            "diagnosticCode": "ENDPOINT_NOT_FOUND",
            "httpStatus": 404,
            "message": f"Endpoint not found for {provider_name} (HTTP 404). Confirm the base URL and API version path.",
        }

    if status_code == 429 or "rate limit" in lower or "too many requests" in lower or "quota" in lower:
        return {
            "diagnosticCode": "RATE_LIMITED",
            "httpStatus": 429,
            "message": f"Rate limit reached for {provider_name} (HTTP 429). Wait briefly and retry.",
        }

    if status_code == 504 or "timeout" in exc_name or "timed out" in lower or "timeout" in lower:
        return {
            "diagnosticCode": "TIMEOUT",
            "httpStatus": 504,
            "message": f"Connection to {provider_name} timed out. Verify the service is responsive and reachable.",
        }

    if (
        isinstance(exc, (ValueError, json.JSONDecodeError))
        or "malformed" in lower
        or "invalid json" in lower
        or "unexpected response" in lower
    ):
        return {
            "diagnosticCode": "INVALID_RESPONSE",
            "httpStatus": status_code or 502,
            "message": f"{provider_name} returned an invalid or unexpected response format.",
        }

    if (
        status_code in (502, 503)
        or "connect" in exc_name
        or "refused" in lower
        or "unreachable" in lower
        or "name or service not known" in lower
        or "getaddrinfo" in lower
    ):
        return {
            "diagnosticCode": "SERVICE_UNAVAILABLE",
            "httpStatus": status_code or 503,
            "message": f"{provider_name} is currently unavailable or unreachable. Confirm the service is running and the URL is correct.",
        }

    if status_code is not None and status_code >= 400:
        return {
            "diagnosticCode": "SERVICE_UNAVAILABLE" if status_code >= 500 else "INVALID_RESPONSE",
            "httpStatus": status_code,
            "message": f"{provider_name} returned HTTP {status_code}. Check the service configuration and logs.",
        }

    return {
        "diagnosticCode": "SERVICE_UNAVAILABLE",
        "httpStatus": 503,
        "message": f"Unable to complete connection check for {provider_name}.",
    }
