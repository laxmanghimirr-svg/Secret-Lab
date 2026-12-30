"""Permission-gated plugin & extension registry for Secret Lab.

Safety rules:
- Plugin manifests live under <project_root>/plugins/<plugin_id>/plugin.json.
- Paths are validated strictly inside plugins/ to block path traversal.
- Sensitive permissions (network_outbound, filesystem_data, external_ai_provider)
  NEVER auto-approve and must be explicitly approved by the user before enabling.
- Declarative JSON plugins installed over HTTP cannot execute arbitrary Python code.
- Bundled/local Python scanner_check plugins execute inside isolated try/except
  blocks with logging and only receive read-only response metadata.
"""
from __future__ import annotations

import importlib.util
import json
import logging
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT, get_app_version
from .db import (
    delete_plugin_state,
    get_plugin_state,
    list_plugin_states,
    set_plugin_state,
)

logger = logging.getLogger("promptlab.plugins")

PROMPTLAB_VERSION = get_app_version()
PLUGINS_DIR = (PROJECT_ROOT / "plugins").resolve()
PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")

ALLOWED_MODULE_TYPES = {
    "scanner_check",
    "ai_test_suite",
    "report_exporter",
    "evaluator",
    "provider_adapter",
    "dashboard_widget",
}

ALLOWED_PERMISSIONS = {
    "read_http_response": {
        "label": "Read HTTP response headers & body",
        "sensitive": False,
        "description": "Allows a scanner check plugin to inspect already-fetched responses without opening new sockets.",
    },
    "custom_test_cases": {
        "label": "Provide custom AI test cases",
        "sensitive": False,
        "description": "Allows the plugin to contribute declarative evaluation cases and criteria.",
    },
    "read_scan_results": {
        "label": "Read saved scan results",
        "sensitive": False,
        "description": "Allows report or exporter plugins to format saved scan records.",
    },
    "read_test_runs": {
        "label": "Read saved AI test runs",
        "sensitive": False,
        "description": "Allows report or exporter plugins to format saved AI evaluation records.",
    },
    "network_outbound": {
        "label": "Outbound network requests",
        "sensitive": True,
        "description": "Sensitive: allows making outbound HTTP requests. Requires explicit user approval.",
    },
    "filesystem_data": {
        "label": "Read/write plugin data directory",
        "sensitive": True,
        "description": "Sensitive: allows accessing plugin-scoped files inside data/. Requires explicit user approval.",
    },
    "external_ai_provider": {
        "label": "Send prompts to external AI provider",
        "sensitive": True,
        "description": "Sensitive: may transmit prompts outside your computer. Requires explicit user approval.",
    },
}

SENSITIVE_PERMISSIONS = {
    perm for perm, meta in ALLOWED_PERMISSIONS.items() if meta["sensitive"]
}


class PluginError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "PLUGIN_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_version(raw: str) -> tuple[int, int, int] | None:
    cleaned = raw.strip().lstrip("v")
    if not SEMVER_RE.match(cleaned):
        return None
    parts = cleaned.split(".")
    return int(parts[0]), int(parts[1]), int(parts[2])


def check_version_compatibility(constraint: str | None) -> tuple[bool, str]:
    if not constraint or constraint.strip() in ("*", "any"):
        return True, "Compatible with any Secret Lab version."
    current = _parse_version(PROMPTLAB_VERSION)
    raw = constraint.strip()
    if raw.startswith(">="):
        req = _parse_version(raw[2:])
        if req and current and current >= req:
            return True, f"Compatible (Secret Lab {PROMPTLAB_VERSION} satisfies {raw})."
        return False, f"Incompatible: requires Secret Lab {raw}, running {PROMPTLAB_VERSION}."
    exact = _parse_version(raw)
    if exact and current:
        ok = current[0] == exact[0] and current >= exact
        return ok, (
            f"Compatible (Secret Lab {PROMPTLAB_VERSION} matches {raw} major version)."
            if ok
            else f"Incompatible: manifest targets {raw}, running {PROMPTLAB_VERSION}."
        )
    return True, f"Unparsed version constraint ({raw}); review manually."


def validate_manifest(data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise PluginError("Plugin manifest must be a JSON object.")
    plugin_id = str(data.get("id") or "").strip()
    if not PLUGIN_ID_RE.match(plugin_id):
        raise PluginError(
            "Invalid plugin id. Use 2-64 lowercase letters, digits, underscores, or hyphens."
        )
    name = str(data.get("name") or "").strip()
    if not name or len(name) > 80:
        raise PluginError("Plugin name must be 1-80 characters.")
    version = str(data.get("version") or "").strip()
    if not SEMVER_RE.match(version):
        raise PluginError("Plugin version must follow semver (e.g., 1.0.0).")
    description = str(data.get("description") or "").strip()
    if not description or len(description) > 400:
        raise PluginError("Plugin description must be 1-400 characters.")
    author = str(data.get("author") or "Community Contributor").strip()[:100]
    module_type = str(data.get("moduleType") or "").strip()
    if module_type not in ALLOWED_MODULE_TYPES:
        raise PluginError(
            f"Unsupported moduleType '{module_type}'. Allowed: {', '.join(sorted(ALLOWED_MODULE_TYPES))}."
        )
    perms_raw = data.get("permissions") or []
    if not isinstance(perms_raw, list):
        raise PluginError("permissions must be a list of permission identifiers.")
    permissions: list[str] = []
    for perm in perms_raw:
        key = str(perm).strip()
        if key not in ALLOWED_PERMISSIONS:
            raise PluginError(
                f"Unknown permission '{key}'. Allowed: {', '.join(sorted(ALLOWED_PERMISSIONS))}."
            )
        if key not in permissions:
            permissions.append(key)

    entrypoint = data.get("entrypoint")
    if entrypoint is not None:
        ep = str(entrypoint).strip()
        if not ep or ".." in ep or ep.startswith("/") or "\\" in ep:
            raise PluginError("Plugin entrypoint must be a safe relative filename inside the plugin folder.")
        entrypoint = ep

    config_schema = data.get("configSchema") or {}
    if not isinstance(config_schema, dict):
        raise PluginError("configSchema must be a JSON object.")

    return {
        "id": plugin_id,
        "name": name,
        "version": version,
        "description": description,
        "author": author,
        "moduleType": module_type,
        "promptlabVersion": str(data.get("promptlabVersion") or ">=2.0.0").strip(),
        "permissions": permissions,
        "entrypoint": entrypoint,
        "configSchema": config_schema,
        "bundled": bool(data.get("bundled", False)),
    }


def _safe_plugin_dir(plugin_id: str) -> Path:
    if not PLUGIN_ID_RE.match(plugin_id):
        raise PluginError("Invalid plugin identifier.", 400, "INVALID_PLUGIN_ID")
    resolved = (PLUGINS_DIR / plugin_id).resolve()
    if PLUGINS_DIR != resolved and PLUGINS_DIR not in resolved.parents:
        raise PluginError("Plugin path escapes plugins/ directory.", 403, "PATH_TRAVERSAL")
    return resolved


def _load_manifest_from_dir(plugin_dir: Path) -> dict[str, Any]:
    manifest_path = (plugin_dir / "plugin.json").resolve()
    if not manifest_path.is_file() or not manifest_path.is_relative_to(PLUGINS_DIR):
        raise PluginError(f"Missing plugin.json in {plugin_dir.name}.")
    with open(manifest_path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    manifest = validate_manifest(raw)
    if manifest["id"] != plugin_dir.name:
        raise PluginError(
            f"Plugin manifest id '{manifest['id']}' must match directory name '{plugin_dir.name}'."
        )
    return manifest


def _requires_approval(permissions: list[str], approved: list[str]) -> list[str]:
    return [p for p in permissions if p in SENSITIVE_PERMISSIONS and p not in approved]


def discover_plugins() -> list[dict[str, Any]]:
    PLUGINS_DIR.mkdir(parents=True, exist_ok=True)
    saved_states = {s["pluginId"]: s for s in list_plugin_states()}
    results: list[dict[str, Any]] = []

    for child in sorted(PLUGINS_DIR.iterdir()):
        if not child.is_dir() or child.name.startswith(".") or child.name == "__pycache__":
            continue
        try:
            manifest = _load_manifest_from_dir(child)
            compatible, compat_msg = check_version_compatibility(manifest.get("promptlabVersion"))
            state = saved_states.get(manifest["id"], {})
            approved = list(state.get("approvedPermissions") or [])
            missing_approval = _requires_approval(manifest["permissions"], approved)
            enabled = bool(state.get("enabled", False)) and compatible and not missing_approval
            results.append(
                {
                    **manifest,
                    "compatible": compatible,
                    "compatibilityMessage": compat_msg,
                    "enabled": enabled,
                    "approvedPermissions": approved,
                    "pendingSensitivePermissions": missing_approval,
                    "permissionDetails": [
                        {"id": p, **ALLOWED_PERMISSIONS[p]} for p in manifest["permissions"]
                    ],
                    "config": state.get("config") or {},
                    "lastError": state.get("lastError"),
                    "source": "bundled" if manifest.get("bundled") else "local",
                }
            )
        except Exception as exc:
            logger.warning("Failed to load plugin directory %s: %s", child.name, exc)
            results.append(
                {
                    "id": child.name,
                    "name": child.name,
                    "version": "0.0.0",
                    "description": "Invalid plugin manifest.",
                    "author": "Unknown",
                    "moduleType": "scanner_check",
                    "promptlabVersion": "unknown",
                    "permissions": [],
                    "compatible": False,
                    "compatibilityMessage": str(exc),
                    "enabled": False,
                    "approvedPermissions": [],
                    "pendingSensitivePermissions": [],
                    "permissionDetails": [],
                    "config": {},
                    "lastError": str(exc),
                    "source": "local",
                }
            )
    return results


def approve_plugin_permissions(plugin_id: str, permissions: list[str]) -> dict[str, Any]:
    plugin_dir = _safe_plugin_dir(plugin_id)
    if not plugin_dir.is_dir():
        raise PluginError(f"Plugin '{plugin_id}' not found.", 404, "PLUGIN_NOT_FOUND")
    manifest = _load_manifest_from_dir(plugin_dir)
    valid_requested = [p for p in permissions if p in manifest["permissions"]]
    state = get_plugin_state(plugin_id) or {}
    merged = sorted(set((state.get("approvedPermissions") or []) + valid_requested))
    set_plugin_state(
        plugin_id=plugin_id,
        enabled=bool(state.get("enabled", False)),
        approved_permissions=merged,
        config=state.get("config") or {},
        last_error=None,
    )
    return next(p for p in discover_plugins() if p["id"] == plugin_id)


def set_plugin_enabled(plugin_id: str, enabled: bool) -> dict[str, Any]:
    plugin_dir = _safe_plugin_dir(plugin_id)
    if not plugin_dir.is_dir():
        raise PluginError(f"Plugin '{plugin_id}' not found.", 404, "PLUGIN_NOT_FOUND")
    manifest = _load_manifest_from_dir(plugin_dir)
    compatible, compat_msg = check_version_compatibility(manifest.get("promptlabVersion"))
    state = get_plugin_state(plugin_id) or {}
    approved = list(state.get("approvedPermissions") or [])

    if enabled:
        if not compatible:
            raise PluginError(compat_msg, 409, "PLUGIN_INCOMPATIBLE")
        missing = _requires_approval(manifest["permissions"], approved)
        if missing:
            raise PluginError(
                f"Explicit permission approval required before enabling '{plugin_id}': {', '.join(missing)}",
                403,
                "PERMISSION_APPROVAL_REQUIRED",
            )

    set_plugin_state(
        plugin_id=plugin_id,
        enabled=enabled,
        approved_permissions=approved,
        config=state.get("config") or {},
        last_error=None,
    )
    return next(p for p in discover_plugins() if p["id"] == plugin_id)


def install_declarative_plugin(
    manifest_raw: dict[str, Any], cases: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Install a safe declarative plugin manifest (never executes uploaded Python code)."""
    manifest = validate_manifest({**manifest_raw, "bundled": False})
    if manifest["moduleType"] == "ai_test_suite" and manifest.get("entrypoint") not in (None, "cases.json"):
        raise PluginError("Declarative ai_test_suite plugins installed via API must use cases.json.")
    if manifest["moduleType"] != "ai_test_suite" and manifest.get("entrypoint"):
        raise PluginError(
            "Uploading executable code entrypoints via HTTP is disabled for security. "
            "Place reviewed Python plugins directly in the local plugins/ directory."
        )
    target_dir = _safe_plugin_dir(manifest["id"])
    if target_dir.is_symlink():
        raise PluginError("Symlinked plugin directories are not permitted.", 403, "PATH_TRAVERSAL")
    if target_dir.exists() and (target_dir / "plugin.json").is_file():
        try:
            existing_manifest = _load_manifest_from_dir(target_dir)
            if existing_manifest.get("bundled"):
                raise PluginError(
                    "Bundled example plugins cannot be overwritten via the API.",
                    403,
                    "BUNDLED_PLUGIN_PROTECTED",
                )
        except PluginError as exc:
            if exc.code == "BUNDLED_PLUGIN_PROTECTED":
                raise
    target_dir.mkdir(parents=True, exist_ok=True)
    if manifest["moduleType"] == "ai_test_suite":
        manifest["entrypoint"] = "cases.json"
        if cases is not None:
            if not isinstance(cases, list):
                raise PluginError("cases must be a JSON array.")
            with open(target_dir / "cases.json", "w", encoding="utf-8") as fh:
                json.dump({"cases": cases}, fh, indent=2)
    with open(target_dir / "plugin.json", "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    set_plugin_state(
        plugin_id=manifest["id"],
        enabled=False,
        approved_permissions=[],
        config={},
        last_error=None,
    )
    return next(p for p in discover_plugins() if p["id"] == manifest["id"])


def uninstall_plugin(plugin_id: str) -> dict[str, Any]:
    plugin_dir = _safe_plugin_dir(plugin_id)
    if not plugin_dir.is_dir():
        raise PluginError(f"Plugin '{plugin_id}' not found.", 404, "PLUGIN_NOT_FOUND")
    manifest = _load_manifest_from_dir(plugin_dir)
    if manifest.get("bundled"):
        raise PluginError(
            "Bundled example plugins cannot be deleted via the API. Disable them instead.",
            403,
            "BUNDLED_PLUGIN_PROTECTED",
        )
    shutil.rmtree(plugin_dir)
    delete_plugin_state(plugin_id)
    return {"deleted": True, "id": plugin_id}


def load_plugin_test_cases(plugin_id: str) -> list[dict[str, Any]]:
    plugin_dir = _safe_plugin_dir(plugin_id)
    if not plugin_dir.is_dir():
        raise PluginError(f"Plugin '{plugin_id}' not found.", 404, "PLUGIN_NOT_FOUND")
    manifest = _load_manifest_from_dir(plugin_dir)
    if manifest["moduleType"] != "ai_test_suite":
        raise PluginError("Plugin does not provide an ai_test_suite.", 400, "WRONG_PLUGIN_TYPE")
    if "custom_test_cases" not in manifest["permissions"]:
        raise PluginError("Plugin lacks 'custom_test_cases' permission.", 403, "MISSING_PERMISSION")
    ep = manifest.get("entrypoint") or "cases.json"
    cases_path = (plugin_dir / ep).resolve()
    if not cases_path.is_file() or not cases_path.is_relative_to(plugin_dir):
        raise PluginError("Plugin cases file not found.", 404, "CASES_FILE_MISSING")
    with open(cases_path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    cases = payload.get("cases", payload) if isinstance(payload, dict) else payload
    if not isinstance(cases, list):
        raise PluginError("Invalid plugin cases format.")
    return cases


def run_enabled_scanner_plugins(
    target_url: str,
    status_code: int,
    headers: list[tuple[str, str]],
    body_text: str,
) -> list[dict[str, Any]]:
    """Run all enabled, permission-approved local scanner_check plugins with error isolation.

    Plugins only receive read-only response data already fetched by the SSRF-protected
    scanner. Failures are logged and stored on the plugin state without breaking the scan.
    """
    extra_findings: list[dict[str, Any]] = []
    header_map = {k.lower(): v for k, v in headers}
    context = {
        "targetUrl": target_url,
        "statusCode": status_code,
        "headers": header_map,
        "bodyPreview": body_text[:16384],
    }

    for meta in discover_plugins():
        if not meta.get("enabled") or meta.get("moduleType") != "scanner_check":
            continue
        if "read_http_response" not in (meta.get("permissions") or []):
            continue
        ep = meta.get("entrypoint")
        if not ep or not ep.endswith(".py"):
            continue
        plugin_id = meta["id"]
        try:
            plugin_dir = _safe_plugin_dir(plugin_id)
            ep_path = (plugin_dir / ep).resolve()
            if not ep_path.is_file() or not ep_path.is_relative_to(plugin_dir):
                raise PluginError("Entrypoint missing or escapes plugin directory.")
            spec = importlib.util.spec_from_file_location(f"promptlab_plugin_{plugin_id}", ep_path)
            if not spec or not spec.loader:
                raise PluginError("Unable to load plugin module spec.")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            run_fn = getattr(mod, "run_check", None)
            if not callable(run_fn):
                raise PluginError("Plugin module must define callable run_check(context).")
            findings = run_fn(context)
            if isinstance(findings, list):
                for item in findings:
                    if isinstance(item, dict) and item.get("title"):
                        extra_findings.append(
                            {
                                "id": f"PLG-{plugin_id.upper()}-{len(extra_findings) + 1}",
                                "category": str(item.get("category") or f"Plugin · {meta['name']}"),
                                "severity": str(item.get("severity") or "info").lower(),
                                "title": str(item["title"]),
                                "evidence": str(item.get("evidence") or ""),
                                "recommendation": str(item.get("recommendation") or ""),
                                "owaspRef": str(item.get("owaspRef") or "A05:2021"),
                                "pluginId": plugin_id,
                            }
                        )
            set_plugin_state(
                plugin_id=plugin_id,
                enabled=True,
                approved_permissions=meta.get("approvedPermissions") or [],
                config=meta.get("config") or {},
                last_error=None,
            )
        except Exception as exc:
            from .secrets_store import redact_secrets

            safe_err = redact_secrets(f"{type(exc).__name__}: {exc}")
            logger.error("Scanner plugin '%s' failed: %s", plugin_id, safe_err)
            set_plugin_state(
                plugin_id=plugin_id,
                enabled=True,
                approved_permissions=meta.get("approvedPermissions") or [],
                config=meta.get("config") or {},
                last_error=safe_err,
            )
    return extra_findings
