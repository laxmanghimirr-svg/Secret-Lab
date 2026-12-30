"""Local-first Ollama HTTP client with 6-step diagnostics, hardware-aware safety,
concurrency control, model unloading, pull pre-checks, and endpoint SSRF protection.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import httpx
except ImportError:  # pragma: no cover - allows stdlib-only unit testing
    httpx = None  # type: ignore[assignment]

from .config import allow_remote_ollama, get_data_dir, get_ollama_default_url
from .hardware import detect_ollama_process, get_system_hardware_info
from .secrets_store import get_auth_headers, redact_secrets


def _build_ollama_client_kwargs(timeout: float) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"timeout": timeout, "follow_redirects": False}
    auth_headers = get_auth_headers("ollama")
    if auth_headers:
        kwargs["headers"] = auth_headers
    return kwargs


class OllamaError(Exception):
    def __init__(self, message: str, status_code: int = 502, code: str = "OLLAMA_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


# Controlled concurrent model requests to reduce OOM/thrashing on local hardware
def _get_max_concurrent_requests() -> int:
    raw = os.getenv("OLLAMA_MAX_CONCURRENT", "").strip()
    if raw.isdigit():
        return max(1, min(8, int(raw)))
    return 1


_ACTIVE_REQUESTS = 0
_REQUEST_LOCK: asyncio.Lock | None = None
_REQUEST_SEMAPHORE: asyncio.Semaphore | None = None
_SEMAPHORE_LIMIT = 0


def _get_concurrency_primitives() -> tuple[asyncio.Semaphore, asyncio.Lock]:
    global _REQUEST_SEMAPHORE, _REQUEST_LOCK, _SEMAPHORE_LIMIT
    limit = _get_max_concurrent_requests()
    if _REQUEST_SEMAPHORE is None or _SEMAPHORE_LIMIT != limit:
        _REQUEST_SEMAPHORE = asyncio.Semaphore(limit)
        _SEMAPHORE_LIMIT = limit
    if _REQUEST_LOCK is None:
        _REQUEST_LOCK = asyncio.Lock()
    return _REQUEST_SEMAPHORE, _REQUEST_LOCK


def get_default_num_ctx() -> int:
    raw = os.getenv("OLLAMA_NUM_CTX", "").strip()
    if raw.isdigit():
        return max(256, min(32768, int(raw)))
    return 2048


def get_default_timeout_s() -> float:
    raw = os.getenv("OLLAMA_TIMEOUT_S", "").strip()
    try:
        if raw:
            return max(5.0, min(600.0, float(raw)))
    except ValueError:
        pass
    return 90.0


def format_bytes(size: int) -> str:
    if size <= 0:
        return "—"
    value = float(size)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if value < 1024.0 or unit == "TB":
            return f"{value:.0f} {unit}" if (value >= 10 or unit == "B") else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{size} B"


def get_host_hardware_info() -> dict[str, Any]:
    return get_system_hardware_info(storage_path=get_data_dir())


def estimate_ram_from_size(size_bytes: int, parameter_size: str | None = None) -> float:
    if size_bytes > 0:
        return round((size_bytes / (1024 ** 3)) * 1.35 + 0.6, 1)
    match = re.search(r"(\d+(?:\.\d+)?)\s*b", (parameter_size or "").lower())
    if match:
        return round(float(match.group(1)) * 0.8 + 0.9, 1)
    return 4.0


def assess_model_hardware(
    size_bytes: int, parameter_size: str | None, hardware: dict[str, Any]
) -> dict[str, Any]:
    estimated_ram = estimate_ram_from_size(size_bytes, parameter_size)
    recommended_min = max(4, int(-(-estimated_ram * 1.35 // 1)))  # ceil
    raw_total_ram = hardware.get("totalRamGb")
    raw_free_ram = hardware.get("freeRamGb")
    total_ram = float(raw_total_ram) if isinstance(raw_total_ram, (int, float)) else None
    free_ram = float(raw_free_ram) if isinstance(raw_free_ram, (int, float)) else None

    storage = hardware.get("storage") or {}
    model_storage = storage.get("modelStorage") if isinstance(storage.get("modelStorage"), dict) else None
    target_storage = model_storage if (model_storage and isinstance(model_storage.get("freeDiskGb"), (int, float))) else storage
    free_disk = target_storage.get("freeDiskGb")
    disk_label = "Ollama model filesystem" if target_storage is model_storage else "Secret Lab data filesystem"
    required_disk = round((size_bytes / (1024 ** 3)) * 1.25, 1) if size_bytes > 0 else 2.5

    disk_warning = None
    if isinstance(free_disk, (int, float)) and free_disk >= 0 and free_disk < required_disk:
        disk_warning = (
            f"Insufficient free storage on {disk_label}: model needs ~{required_disk} GB free disk headroom, "
            f"but only {free_disk} GB is available."
        )

    caveat = (
        "Estimate only — context length, quantization, and background apps affect actual RAM use."
    )
    virt = hardware.get("virtualization") or {}
    is_virt = bool(virt.get("isVirtualized"))
    env_noun = (
        "detected guest VM memory"
        if virt.get("environmentType") == "vm"
        else ("container memory limit" if virt.get("environmentType") == "container" else "OS-visible RAM")
    )

    if disk_warning:
        return {
            "estimatedRamGb": estimated_ram,
            "recommendedMinRamGb": recommended_min,
            "requiredDiskGb": required_disk,
            "status": "insufficient_storage",
            "warning": disk_warning,
            "caveat": caveat,
        }

    if total_ram is None or total_ram <= 0:
        return {
            "estimatedRamGb": estimated_ram,
            "recommendedMinRamGb": recommended_min,
            "requiredDiskGb": required_disk,
            "status": "unknown",
            "warning": "System RAM could not be detected; verify available memory manually before loading this model.",
            "caveat": caveat,
        }

    if total_ram < estimated_ram:
        return {
            "estimatedRamGb": estimated_ram,
            "recommendedMinRamGb": recommended_min,
            "requiredDiskGb": required_disk,
            "status": "insufficient",
            "warning": (
                f"Estimated memory (~{estimated_ram} GB) exceeds total {env_noun} ({total_ram} GB). "
                + ("Increase VM/container memory or choose a smaller 1B–2B model." if is_virt else "Choose a smaller model to avoid out-of-memory errors.")
            ),
            "caveat": caveat,
        }

    if (free_ram is not None and free_ram < estimated_ram) or total_ram < recommended_min:
        avail_text = f"{free_ram} GB available of " if free_ram is not None else ""
        return {
            "estimatedRamGb": estimated_ram,
            "recommendedMinRamGb": recommended_min,
            "requiredDiskGb": required_disk,
            "status": "tight",
            "warning": (
                f"Tight memory headroom: ~{estimated_ram} GB estimated (recommended {recommended_min} GB total); "
                f"{avail_text}{total_ram} GB {env_noun}. Use a smaller context length (e.g., 1024–2048)."
            ),
            "caveat": caveat,
        }

    return {
        "estimatedRamGb": estimated_ram,
        "recommendedMinRamGb": recommended_min,
        "requiredDiskGb": required_disk,
        "status": "ok",
        "caveat": caveat,
    }


def _find_ollama_binary() -> str | None:
    found = shutil.which("ollama")
    if found:
        return found

    # Check common standard install paths when PATH has not yet refreshed
    candidates: list[Path] = []
    system = platform.system()
    if system == "Linux":
        candidates.extend([Path("/usr/local/bin/ollama"), Path("/usr/bin/ollama")])
    elif system == "Darwin":
        candidates.extend(
            [
                Path("/opt/homebrew/bin/ollama"),
                Path("/usr/local/bin/ollama"),
                Path("/Applications/Ollama.app/Contents/Resources/ollama"),
            ]
        )
    elif system == "Windows":
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            candidates.append(Path(local_app) / "Programs" / "Ollama" / "ollama.exe")
        candidates.append(Path("C:/Program Files/Ollama/ollama.exe"))

    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def detect_ollama_installation() -> dict[str, Any]:
    binary = _find_ollama_binary()
    if not binary:
        return {"installed": False, "installedVersion": None, "binaryPath": None}
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=2.5,
            check=False,
            shell=False,
        )
        combined = f"{proc.stdout or ''} {proc.stderr or ''}".strip()
        match = re.search(r"(\d+\.\d+\.\d+)", combined)
        return {
            "installed": True,
            "installedVersion": match.group(1) if match else None,
            "binaryPath": binary,
        }
    except Exception:
        return {"installed": True, "installedVersion": None, "binaryPath": binary}


def get_ollama_install_guide() -> dict[str, Any]:
    system = platform.system().lower()
    detected_key = "linux"
    if system == "darwin":
        detected_key = "macos"
    elif system == "windows":
        detected_key = "windows"
    elif system == "linux" and Path("/etc/os-release").is_file():
        os_rel = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace").lower()
        if "kali" in os_rel:
            detected_key = "kali"
        elif "ubuntu" in os_rel or "debian" in os_rel:
            detected_key = "ubuntu_debian"

    return {
        "officialDocsUrl": "https://docs.ollama.com/",
        "detectedOsKey": detected_key,
        "summaryMessage": "Ollama is not installed. Secret Lab can guide you through installing it.",
        "autoInstallSupported": False,
        "autoInstallNote": (
            "For security, Secret Lab never executes remote installer scripts silently from the web UI. "
            "Review and run the official command for your OS with your explicit consent, or use the "
            "interactive install.sh / install.bat script."
        ),
        "platforms": [
            {
                "key": "kali",
                "label": "Kali Linux",
                "installCommand": "curl -fsSL https://ollama.com/install.sh | sh",
                "startCommand": "ollama serve",
                "verifyCommand": "curl http://127.0.0.1:11434/api/version",
                "notes": "Requires curl and sudo privileges. Inspect the script first if desired: curl -fsSL https://ollama.com/install.sh -o ollama-install.sh && less ollama-install.sh",
                "docsUrl": "https://docs.ollama.com/",
            },
            {
                "key": "ubuntu_debian",
                "label": "Ubuntu / Debian",
                "installCommand": "curl -fsSL https://ollama.com/install.sh | sh",
                "startCommand": "sudo systemctl enable --now ollama   # or: ollama serve",
                "verifyCommand": "curl http://127.0.0.1:11434/api/version",
                "notes": "On Ubuntu/Debian systemd hosts, Ollama usually registers as a background service bound to 127.0.0.1:11434.",
                "docsUrl": "https://docs.ollama.com/",
            },
            {
                "key": "windows",
                "label": "Windows 10 / 11",
                "installCommand": "winget install --id Ollama.Ollama -e",
                "startCommand": "Start Ollama from the Start Menu (or run: ollama serve)",
                "verifyCommand": "Invoke-RestMethod http://127.0.0.1:11434/api/version",
                "notes": "Manual installer download is also available at https://ollama.com/download/windows. After install, restart your terminal if 'ollama' is not in PATH.",
                "docsUrl": "https://docs.ollama.com/",
            },
            {
                "key": "macos",
                "label": "macOS",
                "installCommand": "brew install ollama",
                "startCommand": "brew services start ollama   # or: ollama serve",
                "verifyCommand": "curl http://127.0.0.1:11434/api/version",
                "notes": "Desktop app alternative: https://ollama.com/download/mac. Apple Silicon uses unified memory shared between CPU and GPU.",
                "docsUrl": "https://docs.ollama.com/",
            },
        ],
    }


def validate_ollama_endpoint(raw_url: str | None = None) -> str:
    candidate = (raw_url or get_ollama_default_url()).strip()
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise OllamaError(
            "Invalid Ollama endpoint URL. Example: http://127.0.0.1:11434",
            400,
            "INVALID_OLLAMA_URL",
        )
    if parsed.username or parsed.password:
        raise OllamaError(
            "Embedded credentials in the Ollama endpoint URL are not allowed.",
            400,
            "INVALID_OLLAMA_URL",
        )
    host = (parsed.hostname or "").lower().rstrip(".")
    blocked_hosts = (
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "metadata",
        "metadata.google.internal",
    )
    if host in blocked_hosts or host.endswith(".internal"):
        raise OllamaError(
            "Access to cloud metadata or internal control-plane endpoints is blocked.",
            403,
            "BLOCKED_HOST",
        )

    is_loopback = host in ("localhost", "127.0.0.1", "::1")
    is_docker_or_lan = host in ("host.docker.internal", "ollama")
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host.split("%", 1)[0])
        if ip_obj.version == 6 and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            raise OllamaError(
                "Access to link-local, unspecified, or multicast endpoints is blocked.",
                403,
                "BLOCKED_HOST",
            )
        if ip_obj.is_loopback:
            is_loopback = True
        elif ip_obj.is_private:
            is_docker_or_lan = True
    except ValueError:
        pass

    if not is_loopback and not is_docker_or_lan and not allow_remote_ollama():
        raise OllamaError(
            "Ollama endpoint must be local/LAN by default. Set ALLOW_REMOTE_OLLAMA=true to override.",
            400,
            "NON_LOCAL_OLLAMA_BLOCKED",
        )

    # Resolve non-literal hostnames to block DNS aliases to metadata/link-local/unspecified/remote IPs
    if ip_obj is None:
        try:
            infos = socket.getaddrinfo(
                host,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
            for info in infos:
                addr_str = str(info[4][0]).split("%", 1)[0]
                resolved_ip = ipaddress.ip_address(addr_str)
                if resolved_ip.version == 6 and resolved_ip.ipv4_mapped:
                    resolved_ip = resolved_ip.ipv4_mapped
                if resolved_ip.is_link_local or resolved_ip.is_unspecified or resolved_ip.is_multicast:
                    raise OllamaError(
                        "Hostname resolves to a blocked link-local, metadata, unspecified, or multicast address.",
                        403,
                        "BLOCKED_HOST",
                    )
                if not allow_remote_ollama() and not (resolved_ip.is_loopback or resolved_ip.is_private):
                    raise OllamaError(
                        "Hostname resolves to a public IP, which is blocked unless ALLOW_REMOTE_OLLAMA=true.",
                        400,
                        "NON_LOCAL_OLLAMA_BLOCKED",
                    )
        except socket.gaierror:
            pass

    return f"{parsed.scheme}://{parsed.netloc}"


def _classify_httpx_error(exc: Exception, base: str, timeout_s: float) -> tuple[str, str, int]:
    """Return (error_code, user_friendly_message, http_status)."""
    msg = str(exc).lower()
    if httpx is not None and isinstance(exc, httpx.TimeoutException):
        return (
            "OLLAMA_TIMEOUT",
            f"Ollama request timed out after {int(timeout_s)}s at {base}. "
            "The model may be loading, CPU-bound, or out of memory — try a smaller model or lower context length.",
            504,
        )
    safe_exc = redact_secrets(str(exc))
    if httpx is not None and isinstance(exc, httpx.ConnectError):
        if "refused" in msg or "errno 111" in msg or "10061" in msg:
            return (
                "CONNECTION_REFUSED",
                f"Connection refused at {base}. The Ollama service does not appear to be listening on this port.",
                503,
            )
        if "name or service not known" in msg or "nodename nor servname" in msg or "getaddrinfo" in msg:
            return (
                "DNS_ERROR",
                f"Could not resolve hostname in Ollama endpoint {base}. Verify the address.",
                502,
            )
        return (
            "OLLAMA_UNREACHABLE",
            f"Could not reach Ollama at {base} ({safe_exc}).",
            503,
        )
    if isinstance(exc, ValueError):
        return (
            "MALFORMED_RESPONSE",
            f"Ollama endpoint at {base} returned malformed JSON or an unexpected response format.",
            502,
        )
    return (
        "OLLAMA_ERROR",
        f"Unexpected error contacting Ollama at {base}: {safe_exc}",
        502,
    )


def _classify_ollama_api_error(status_code: int, body_text: str, model: str = "") -> tuple[str, str, int]:
    safe_body = redact_secrets(body_text)
    lower = safe_body.lower()
    if status_code == 401:
        return (
            "INVALID_CREDENTIALS",
            "Ollama authentication failed (HTTP 401). Verify or replace OLLAMA_API_KEY in Settings.",
            401,
        )
    if status_code == 403:
        return (
            "PERMISSION_DENIED",
            "Ollama access was denied (HTTP 403). Check proxy permissions or endpoint policy.",
            403,
        )
    if status_code == 429:
        return (
            "RATE_LIMITED",
            "Ollama endpoint returned HTTP 429 (rate limited). Wait briefly and retry.",
            429,
        )
    if "out of memory" in lower or "requires more system memory" in lower or "oom" in lower:
        return (
            "OUT_OF_MEMORY",
            f"OUT OF MEMORY: Insufficient RAM/VRAM to load '{model or 'model'}'. "
            "Unload running models, reduce context length (num_ctx), close heavy apps, or choose a smaller 1B–3B model.",
            507,
        )
    if "no space left on device" in lower or "insufficient disk" in lower:
        return (
            "INSUFFICIENT_STORAGE",
            "INSUFFICIENT STORAGE: Not enough disk space to download or cache the model.",
            507,
        )
    if "does not support" in lower or "not supported" in lower or "capabilities" in lower:
        return (
            "UNSUPPORTED_CAPABILITY",
            f"Model capability error for '{model or 'model'}': {safe_body[:200]}",
            400,
        )
    if status_code == 404 or "model" in lower and "not found" in lower:
        return (
            "MODEL_NOT_FOUND",
            f"MODEL NOT FOUND: '{model}' is not installed in Ollama. Pull it first with: ollama pull {model}"
            if model
            else f"Endpoint or model not found (HTTP 404): {safe_body[:180]}",
            404,
        )
    return (
        "OLLAMA_HTTP_ERROR",
        f"Ollama returned HTTP {status_code}: {safe_body[:220] or 'Empty error response.'}",
        502,
    )


async def get_ollama_status(
    endpoint: str | None = None,
    selected_model: str | None = None,
) -> dict[str, Any]:
    checked_at = datetime.now(timezone.utc).isoformat()
    hardware = get_host_hardware_info()
    install_info = detect_ollama_installation()
    proc_info = hardware.get("ollamaProcess") or detect_ollama_process()

    checks: dict[str, Any] = {
        "executableInstalled": install_info["installed"],
        "binaryPath": install_info.get("binaryPath"),
        "serviceProcessRunning": bool(proc_info.get("running")),
        "apiResponding": False,
        "modelsRetrieved": False,
        "selectedModel": selected_model or None,
        "selectedModelAvailable": None,
        "runningModelsChecked": False,
    }

    try:
        base = validate_ollama_endpoint(endpoint)
    except OllamaError as exc:
        return _build_offline_status(
            install_info,
            proc_info,
            checks,
            hardware,
            endpoint or get_ollama_default_url(),
            checked_at,
            "unavailable",
            exc.code,
            exc.message,
        )

    if httpx is None:
        return _build_offline_status(
            install_info,
            proc_info,
            checks,
            hardware,
            base,
            checked_at,
            "unavailable",
            "MISSING_DEPENDENCY",
            "httpx is not installed in this Python environment. Run ./install.sh to install backend requirements.",
        )

    # Step 3: Probe /api/version first to confirm a genuine Ollama HTTP API
    api_version: str | None = None
    try:
        async with httpx.AsyncClient(**_build_ollama_client_kwargs(4.0)) as client:
            ver_res = await client.get(f"{base}/api/version")
            if ver_res.status_code == 200:
                try:
                    ver_json = ver_res.json()
                    raw_ver = ver_json.get("version") if isinstance(ver_json, dict) else None
                    if not isinstance(raw_ver, str) or not raw_ver.strip():
                        raise ValueError("Missing 'version' field in /api/version response")
                    api_version = raw_ver.strip()
                    checks["apiResponding"] = True
                except ValueError:
                    return _build_offline_status(
                        install_info,
                        proc_info,
                        checks,
                        hardware,
                        base,
                        checked_at,
                        "unavailable",
                        "MALFORMED_RESPONSE",
                        f"Endpoint {base}/api/version returned HTTP 200 without a valid Ollama version payload. Verify this is an Ollama server.",
                    )
            else:
                code, msg, _ = _classify_ollama_api_error(ver_res.status_code, ver_res.text)
                return _build_offline_status(
                    install_info, proc_info, checks, hardware, base, checked_at, "unavailable", code, msg
                )

            # Step 4: Retrieve installed models from /api/tags (require explicit 'models' list)
            tags_res = await client.get(f"{base}/api/tags", timeout=4.5)
            if tags_res.status_code != 200:
                code, msg, _ = _classify_ollama_api_error(tags_res.status_code, tags_res.text)
                return _build_offline_status(
                    install_info, proc_info, checks, hardware, base, checked_at, "error", code, msg, version=api_version
                )
            try:
                tags_data = tags_res.json()
                if not isinstance(tags_data, dict) or not isinstance(tags_data.get("models"), list):
                    raise ValueError("Invalid /api/tags payload shape")
                checks["modelsRetrieved"] = True
            except ValueError:
                return _build_offline_status(
                    install_info,
                    proc_info,
                    checks,
                    hardware,
                    base,
                    checked_at,
                    "error",
                    "MALFORMED_RESPONSE",
                    f"Ollama at {base}/api/tags returned malformed JSON or missed the 'models' array.",
                    version=api_version,
                )

            # Step 6 (live telemetry): Retrieve currently loaded/running models via /api/ps
            running_models: list[dict[str, Any]] = []
            try:
                ps_res = await client.get(f"{base}/api/ps", timeout=2.5)
                if ps_res.status_code == 200:
                    ps_json = ps_res.json()
                    if isinstance(ps_json, dict) and isinstance(ps_json.get("models"), list):
                        checks["runningModelsChecked"] = True
                        for item in ps_json.get("models", []):
                            size_b = int(item.get("size") or 0)
                            vram_b = int(item.get("size_vram") or 0)
                            running_models.append(
                                {
                                    "name": item.get("name") or item.get("model") or "unknown",
                                    "model": item.get("model") or item.get("name") or "unknown",
                                    "sizeBytes": size_b,
                                    "sizeFormatted": format_bytes(size_b),
                                    "sizeVramBytes": vram_b,
                                    "sizeVramFormatted": format_bytes(vram_b),
                                    "expiresAt": item.get("expires_at") or None,
                                }
                            )
            except Exception:
                checks["runningModelsChecked"] = False
    except Exception as exc:
        err_code, err_msg, _ = _classify_httpx_error(exc, base, 4.0)
        if not install_info["installed"] and not proc_info.get("running") and err_code == "CONNECTION_REFUSED":
            message = (
                f"Ollama is not installed on this host and no service responded at {base}. "
                "Secret Lab can guide you through installing Ollama (see https://docs.ollama.com/)."
            )
            state = "unavailable"
        elif proc_info.get("running"):
            message = (
                f"Ollama process is running locally, but API at {base} did not respond ({err_msg}). "
                "Check OLLAMA_HOST or firewall/port conflicts."
            )
            state = "running"
        elif install_info["installed"]:
            message = (
                f"Ollama CLI is installed, but the service is stopped (not listening on {base}). "
                "Start it with 'ollama serve' or click Start Ollama."
            )
            state = "stopped"
        else:
            message = err_msg
            state = "unavailable"
        return _build_offline_status(
            install_info, proc_info, checks, hardware, base, checked_at, state, err_code, message
        )

    models: list[dict[str, Any]] = []
    model_names: set[str] = set()
    for item in tags_data.get("models", []):
        details = item.get("details") or {}
        size_bytes = int(item.get("size") or 0)
        param_size = details.get("parameter_size") or "—"
        name = item.get("name") or item.get("model") or "unknown"
        model_id = item.get("model") or name
        model_names.add(name)
        model_names.add(model_id)
        models.append(
            {
                "name": name,
                "model": model_id,
                "sizeBytes": size_bytes,
                "sizeFormatted": format_bytes(size_bytes),
                "modifiedAt": item.get("modified_at") or "",
                "family": details.get("family") or "—",
                "parameterSize": param_size,
                "quantizationLevel": details.get("quantization_level") or "—",
                "isLoaded": any(r["name"] == name or r["model"] == model_id for r in running_models),
                "hardwareAssessment": assess_model_hardware(size_bytes, param_size, hardware),
            }
        )

    if selected_model:
        cleaned_sel = selected_model.strip()
        checks["selectedModelAvailable"] = cleaned_sel in model_names or (
            f"{cleaned_sel}:latest" in model_names
        )

    return {
        "installed": install_info["installed"],
        "installedVersion": install_info["installedVersion"] or api_version,
        "binaryPath": install_info.get("binaryPath"),
        "running": True,
        "connected": True,
        "serviceState": "connected",
        "errorCode": None,
        "endpoint": base,
        "version": api_version,
        "modelCount": len(models),
        "models": models,
        "runningModels": running_models,
        "checks": checks,
        "hardware": hardware,
        "maxConcurrentRequests": _get_max_concurrent_requests(),
        "activeRequests": _ACTIVE_REQUESTS,
        "defaultNumCtx": get_default_num_ctx(),
        "defaultTimeoutSeconds": get_default_timeout_s(),
        "checkedAt": checked_at,
        "lastSuccessAt": checked_at,
        "message": (
            f"Connected to Ollama{f' v{api_version}' if api_version else ''} at {base} with {len(models)} installed model(s)."
            if models
            else f"Connected to Ollama{f' v{api_version}' if api_version else ''} at {base}, but no models are installed yet."
        ),
    }


def _build_offline_status(
    install_info: dict[str, Any],
    proc_info: dict[str, Any],
    checks: dict[str, Any],
    hardware: dict[str, Any],
    base: str,
    checked_at: str,
    service_state: str,
    error_code: str,
    message: str,
    version: str | None = None,
) -> dict[str, Any]:
    return {
        "installed": install_info["installed"],
        "installedVersion": install_info["installedVersion"] or version,
        "binaryPath": install_info.get("binaryPath"),
        "running": bool(proc_info.get("running")),  # Distinct from 'connected' (API verified)
        "connected": False,  # Never report connected without /api/version + /api/tags OK
        "serviceState": service_state,
        "errorCode": error_code,
        "endpoint": base,
        "version": version,
        "modelCount": 0,
        "models": [],
        "runningModels": [],
        "checks": checks,
        "hardware": hardware,
        "maxConcurrentRequests": _get_max_concurrent_requests(),
        "activeRequests": _ACTIVE_REQUESTS,
        "defaultNumCtx": get_default_num_ctx(),
        "defaultTimeoutSeconds": get_default_timeout_s(),
        "checkedAt": checked_at,
        "lastSuccessAt": None,
        "message": message,
    }


async def ollama_chat(
    endpoint: str,
    model: str,
    messages: list[dict[str, str]],
    temperature: float = 0.2,
    max_tokens: int = 768,
    timeout_s: float | None = None,
    num_ctx: int | None = None,
) -> tuple[str, int]:
    global _ACTIVE_REQUESTS
    if httpx is None:
        raise OllamaError("httpx is required to contact Ollama from Python.", 500, "MISSING_DEPENDENCY")
    base = validate_ollama_endpoint(endpoint)
    effective_timeout = float(timeout_s if timeout_s is not None else get_default_timeout_s())
    effective_ctx = max(256, min(32768, int(num_ctx if num_ctx is not None else get_default_num_ctx())))
    sem, lock = _get_concurrency_primitives()

    async with sem:
        async with lock:
            _ACTIVE_REQUESTS += 1
        started = time.monotonic()
        try:
            async with httpx.AsyncClient(**_build_ollama_client_kwargs(effective_timeout)) as client:
                res = await client.post(
                    f"{base}/api/chat",
                    json={
                        "model": model,
                        "messages": messages,
                        "stream": False,
                        "options": {
                            "temperature": temperature,
                            "num_predict": max_tokens,
                            "num_ctx": effective_ctx,
                        },
                    },
                )
                if res.status_code >= 400:
                    code, msg, status = _classify_ollama_api_error(res.status_code, res.text, model)
                    raise OllamaError(msg, status, code)
                try:
                    data = res.json()
                except ValueError as exc:
                    raise OllamaError(
                        f"Ollama returned malformed JSON from {base}/api/chat.",
                        502,
                        "MALFORMED_RESPONSE",
                    ) from exc
        except OllamaError:
            raise
        except Exception as exc:
            code, msg, status = _classify_httpx_error(exc, base, effective_timeout)
            raise OllamaError(msg, status, code) from exc
        finally:
            async with lock:
                _ACTIVE_REQUESTS = max(0, _ACTIVE_REQUESTS - 1)

    latency_ms = int((time.monotonic() - started) * 1000)
    text = (data.get("message", {}).get("content") or data.get("response") or "").strip()
    return text, latency_ms


async def ollama_unload_model(endpoint: str, model: str) -> dict[str, Any]:
    """Ask Ollama to unload a model from RAM/VRAM immediately via keep_alive=0."""
    if httpx is None:
        raise OllamaError("httpx is required to contact Ollama from Python.", 500, "MISSING_DEPENDENCY")
    base = validate_ollama_endpoint(endpoint)
    try:
        async with httpx.AsyncClient(**_build_ollama_client_kwargs(15.0)) as client:
            res = await client.post(
                f"{base}/api/generate",
                json={"model": model, "keep_alive": 0, "prompt": "", "stream": False},
            )
            if res.status_code >= 400:
                code, msg, status = _classify_ollama_api_error(res.status_code, res.text, model)
                raise OllamaError(msg, status, code)
    except OllamaError:
        raise
    except Exception as exc:
        code, msg, status = _classify_httpx_error(exc, base, 15.0)
        raise OllamaError(msg, status, code) from exc

    return {
        "unloaded": True,
        "model": model,
        "endpoint": base,
        "message": f"Requested Ollama to unload '{model}' from memory.",
    }


async def ollama_pull_model(
    endpoint: str,
    model: str,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Pull a local model from Ollama after pre-checking RAM and disk headroom."""
    if not confirmed:
        raise OllamaError(
            "Explicit user confirmation is required before downloading a model.",
            400,
            "CONFIRMATION_REQUIRED",
        )
    if httpx is None:
        raise OllamaError("httpx is required to contact Ollama from Python.", 500, "MISSING_DEPENDENCY")

    base = validate_ollama_endpoint(endpoint)
    hw = get_host_hardware_info()
    # Match against recommended size if known so we can warn before download
    matched = next((m for m in RECOMMENDED_MODELS if m["name"] == model), None)
    size_bytes = int(matched["sizeBytes"]) if matched else int(2.5 * 1024 ** 3)
    param_size = matched["parameterSize"] if matched else None
    assessment = assess_model_hardware(size_bytes, param_size, hw)
    if assessment["status"] == "insufficient_storage":
        raise OllamaError(assessment["warning"], 507, "INSUFFICIENT_STORAGE")

    started = time.monotonic()
    try:
        async with httpx.AsyncClient(**_build_ollama_client_kwargs(600.0)) as client:
            res = await client.post(
                f"{base}/api/pull",
                json={"model": model, "stream": False},
            )
            if res.status_code >= 400:
                code, msg, status = _classify_ollama_api_error(res.status_code, res.text, model)
                raise OllamaError(msg, status, code)
            data = res.json()
            if isinstance(data, dict) and data.get("error"):
                code, msg, status = _classify_ollama_api_error(500, str(data["error"]), model)
                raise OllamaError(msg, status, code)
    except OllamaError:
        raise
    except Exception as exc:
        code, msg, status = _classify_httpx_error(exc, base, 600.0)
        raise OllamaError(msg, status, code) from exc

    return {
        "pulled": True,
        "model": model,
        "endpoint": base,
        "durationMs": int((time.monotonic() - started) * 1000),
        "hardwareAssessment": assessment,
        "message": f"Model '{model}' download completed. Refresh models to confirm availability.",
    }


async def ollama_start_service(
    endpoint: str | None = None,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Explicitly start the local 'ollama serve' daemon only after user confirmation."""
    if not confirmed:
        raise OllamaError(
            "Explicit user confirmation is required before starting the local Ollama service.",
            400,
            "CONFIRMATION_REQUIRED",
        )
    install_info = detect_ollama_installation()
    if not install_info["installed"] or not install_info.get("binaryPath"):
        raise OllamaError(
            "Ollama is not installed on this computer. Follow the installation guide first (https://docs.ollama.com/).",
            404,
            "OLLAMA_NOT_INSTALLED",
        )

    base = validate_ollama_endpoint(endpoint)
    parsed = urlparse(base)
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise OllamaError(
            "Automatic startup only supports local endpoints (127.0.0.1 / localhost).",
            400,
            "REMOTE_START_NOT_ALLOWED",
        )

    # Already running?
    existing = await get_ollama_status(base)
    if existing.get("connected"):
        return {
            "started": True,
            "alreadyRunning": True,
            "endpoint": base,
            "message": f"Ollama is already running at {base}.",
        }

    log_path = get_data_dir() / "ollama.log"
    try:
        with open(log_path, "ab") as log_fh:
            kwargs: dict[str, Any] = {
                "stdout": log_fh,
                "stderr": log_fh,
                "stdin": subprocess.DEVNULL,
                "shell": False,
                "close_fds": True,
            }
            if platform.system() == "Windows":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                    subprocess, "DETACHED_PROCESS", 0
                )
            else:
                kwargs["start_new_session"] = True
            subprocess.Popen([install_info["binaryPath"], "serve"], **kwargs)
    except Exception as exc:
        raise OllamaError(
            f"Could not start 'ollama serve' automatically ({exc}). Start it manually in a terminal: ollama serve",
            500,
            "START_FAILED",
        ) from exc

    # Poll /api/version for up to 8 seconds
    for _ in range(16):
        await asyncio.sleep(0.5)
        check = await get_ollama_status(base)
        if check.get("connected"):
            return {
                "started": True,
                "alreadyRunning": False,
                "endpoint": base,
                "version": check.get("version"),
                "message": f"Ollama service started and verified at {base}.",
            }

    raise OllamaError(
        f"Launched 'ollama serve' but it did not respond at {base} within 8 seconds. Check data/ollama.log or run 'ollama serve' manually in a terminal.",
        504,
        "START_TIMEOUT",
    )


RECOMMENDED_MODELS = [
    {
        "name": "llama3.2:1b",
        "size": "~1.3 GB",
        "sizeBytes": int(1.3 * 1024 ** 3),
        "parameterSize": "1B",
        "command": "ollama pull llama3.2:1b",
        "bestFor": "Low-memory laptops & 4 GB VMs (fastest local startup, basic testing).",
    },
    {
        "name": "qwen2.5:1.5b",
        "size": "~1.0 GB",
        "sizeBytes": int(1.0 * 1024 ** 3),
        "parameterSize": "1.5B",
        "command": "ollama pull qwen2.5:1.5b",
        "bestFor": "Ultra-lightweight option for 4 GB RAM VMs and CPU-only systems.",
    },
    {
        "name": "llama3.2:3b",
        "size": "~2.0 GB",
        "sizeBytes": int(2.0 * 1024 ** 3),
        "parameterSize": "3B",
        "command": "ollama pull llama3.2:3b",
        "bestFor": "Fast local testing on laptops with 8 GB+ RAM (CPU or GPU).",
    },
    {
        "name": "gemma3:4b",
        "size": "~3.3 GB",
        "sizeBytes": int(3.3 * 1024 ** 3),
        "parameterSize": "4B",
        "command": "ollama pull gemma3:4b",
        "bestFor": "Lightweight safety evaluation and report summarization (8–12 GB+ RAM).",
    },
    {
        "name": "mistral:7b",
        "size": "~4.1 GB",
        "sizeBytes": int(4.1 * 1024 ** 3),
        "parameterSize": "7B",
        "command": "ollama pull mistral:7b",
        "bestFor": "Balanced local baseline for prompt injection comparisons (12–16 GB+ RAM).",
    },
    {
        "name": "qwen2.5:7b",
        "size": "~4.7 GB",
        "sizeBytes": int(4.7 * 1024 ** 3),
        "parameterSize": "7B",
        "command": "ollama pull qwen2.5:7b",
        "bestFor": "Strong instruction following and structured security analysis (16 GB+ RAM).",
    },
]
