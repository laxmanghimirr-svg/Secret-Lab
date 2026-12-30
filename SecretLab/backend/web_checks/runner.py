"""Modular authorized web assessment runner and background job manager.

Reuses Secret Lab's SSRF-protected, IP-pinned, allowlist-scoped fetcher from backend/scanner.py.
Defaults strictly to passive read-only mode; benign-marker checks require explicit opt-in.
"""
from __future__ import annotations

import asyncio
import secrets
import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse

from ..scanner import (
    DEFAULT_DELAY_MS,
    MAX_ACTIVE_JOBS,
    MAX_PRIMARY_BYTES,
    ScanCancelledError,
    ScannerError,
    fetch_with_safe_redirects,
    is_domain_approved,
    validate_and_resolve_url,
)
from . import (
    api_security,
    auth_access,
    csrf_protection,
    dns_security,
    dom_xss,
    reflected_xss,
    security_config,
    sql_injection,
    ssrf_assessment,
    stored_xss,
    upload_input,
)
from .common import (
    MAX_SCRIPT_BYTES,
    MAX_SCRIPT_FETCHES,
    AssessmentContext,
    now_iso,
    parse_html_structure,
)

MODULES = [
    reflected_xss,
    stored_xss,
    dom_xss,
    sql_injection,
    csrf_protection,
    ssrf_assessment,
    api_security,
    auth_access,
    upload_input,
    dns_security,
    security_config,
]

MODULE_REGISTRY: dict[str, Any] = {m.MODULE_ID: m for m in MODULES}


def list_web_assessment_modules() -> list[dict[str, Any]]:
    return [dict(m.MODULE_META) for m in MODULES]


def _compute_assessment_score(findings: list[dict[str, Any]]) -> tuple[int, str]:
    deductions = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
    score = 100
    for f in findings:
        if f.get("confidence") == "inconclusive":
            continue
        penalty = deductions.get(str(f.get("severity", "info")), 0)
        if f.get("confidence") == "potential":
            penalty = max(1, penalty // 2) if penalty > 0 else 0
        score -= penalty
    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def run_web_assessment_sync(
    *,
    target_url: str,
    approved_domains: list[str],
    authorized_confirmed: bool,
    selected_modules: list[str] | None = None,
    mode: str = "passive",
    active_opt_in: bool = False,
    max_requests: int = 12,
    timeout_ms: int = 8000,
    delay_ms: int = DEFAULT_DELAY_MS,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str, int, int], None] | None = None,
    allow_local_override: bool | None = None,
) -> dict[str, Any]:
    if not authorized_confirmed:
        raise ScannerError(
            "Explicit authorization confirmation is required before running web security assessments.",
            400,
            "AUTHORIZATION_REQUIRED",
        )
    if not approved_domains:
        raise ScannerError(
            "At least one approved domain must be defined in scope.",
            400,
            "SCOPE_REQUIRED",
        )
    if mode not in ("passive", "active_opt_in"):
        raise ScannerError("Assessment mode must be 'passive' or 'active_opt_in'.", 400, "INVALID_MODE")
    if mode == "active_opt_in" and not active_opt_in:
        raise ScannerError(
            "Active benign-marker testing requires explicit opt-in confirmation (active_opt_in=true).",
            400,
            "ACTIVE_OPT_IN_REQUIRED",
        )

    chosen_ids = list(dict.fromkeys(selected_modules or [m.MODULE_ID for m in MODULES]))
    unknown = [mid for mid in chosen_ids if mid not in MODULE_REGISTRY]
    if unknown:
        raise ScannerError(f"Unknown assessment module(s): {', '.join(unknown)}.", 400, "UNKNOWN_MODULE")

    cap_requests = max(2, min(40, int(max_requests)))
    timeout_s = max(2.0, min(20.0, timeout_ms / 1000.0))
    safe_delay_ms = max(0, min(2000, int(delay_ms)))

    started_at = now_iso()
    started_mono = time.monotonic()

    def notify(stage: str, pct: int, reqs: int) -> None:
        if progress_cb:
            progress_cb(stage, pct, reqs)

    initial_target = validate_and_resolve_url(
        target_url,
        approved_domains,
        resolve_dns=True,
        allow_local_override=allow_local_override,
    )

    notify("Fetching target response (SSRF-protected, IP-pinned)", 10, 0)
    req_box = {"count": 0}

    def count_primary() -> None:
        if cancel_event and cancel_event.is_set():
            raise ScanCancelledError("Assessment cancelled by user.")
        if req_box["count"] >= cap_requests:
            raise ScannerError("Request limit reached.", 429, "REQUEST_LIMIT_REACHED")
        req_box["count"] += 1

    primary_resp, _ = fetch_with_safe_redirects(
        initial_target.url,
        approved_domains,
        timeout_s=timeout_s,
        max_bytes=MAX_PRIMARY_BYTES,
        max_redirects=3,
        cancel_event=cancel_event,
        allow_local_override=allow_local_override,
        request_counter=count_primary,
    )

    parsed_html = parse_html_structure(
        primary_resp.text if "html" in primary_resp.get_header("content-type", "").lower() else "",
        primary_resp.url,
    )

    ctx = AssessmentContext(
        target_url=initial_target.url,
        final_url=primary_resp.url,
        approved_domains=approved_domains,
        primary_response=primary_resp,
        parsed_html=parsed_html,
        inline_scripts=list(parsed_html.inline_scripts),
        fetched_scripts=[],
        mode=mode,
        active_opt_in=bool(active_opt_in and mode == "active_opt_in"),
        timeout_s=timeout_s,
        max_requests=cap_requests,
        delay_ms=safe_delay_ms,
        cancel_event=cancel_event,
        allow_local_override=allow_local_override,
        requests_made=req_box["count"],
    )

    # Fetch bounded same-origin scripts for DOM XSS / stored XSS static analysis
    if any(mid in ("dom_xss", "stored_xss") for mid in chosen_ids):
        final_host = (urlparse(ctx.final_url).hostname or "").lower()
        fetched = 0
        for script_url in parsed_html.external_scripts:
            if fetched >= MAX_SCRIPT_FETCHES or ctx.requests_made >= ctx.max_requests:
                break
            shost = (urlparse(script_url).hostname or "").lower()
            if shost != final_host or not is_domain_approved(shost, approved_domains):
                continue
            resp = ctx.safe_get(script_url, max_bytes=MAX_SCRIPT_BYTES, max_redirects=1)
            if resp and resp.status_code == 200:
                ctx.fetched_scripts.append((script_url, resp.text))
                fetched += 1

    findings: list[dict[str, Any]] = []
    module_summaries: list[dict[str, Any]] = []
    stopped_early = False

    total_mods = max(1, len(chosen_ids))
    for idx, mid in enumerate(chosen_ids):
        if cancel_event and cancel_event.is_set():
            stopped_early = True
            break
        mod = MODULE_REGISTRY[mid]
        pct = 20 + int((idx / total_mods) * 75)
        notify(f"Running {mod.MODULE_META['name']}", pct, ctx.requests_made)
        try:
            mod_findings = mod.run_check(ctx)
            findings.extend(mod_findings)
            module_summaries.append(
                {
                    "id": mid,
                    "name": mod.MODULE_META["name"],
                    "status": "completed",
                    "findingCount": len(mod_findings),
                    "confirmedCount": sum(1 for f in mod_findings if f["confidence"] == "confirmed"),
                    "potentialCount": sum(1 for f in mod_findings if f["confidence"] == "potential"),
                    "inconclusiveCount": sum(1 for f in mod_findings if f["confidence"] == "inconclusive"),
                }
            )
        except ScanCancelledError:
            stopped_early = True
            module_summaries.append(
                {
                    "id": mid,
                    "name": mod.MODULE_META["name"],
                    "status": "stopped",
                    "findingCount": 0,
                    "confirmedCount": 0,
                    "potentialCount": 0,
                    "inconclusiveCount": 0,
                }
            )
            break
        except Exception as exc:
            from ..secrets_store import redact_secrets

            module_summaries.append(
                {
                    "id": mid,
                    "name": mod.MODULE_META["name"],
                    "status": "error",
                    "error": redact_secrets(str(exc)),
                    "findingCount": 0,
                    "confirmedCount": 0,
                    "potentialCount": 0,
                    "inconclusiveCount": 0,
                }
            )

    completed_at = now_iso()
    duration_ms = int((time.monotonic() - started_mono) * 1000)
    score, grade = _compute_assessment_score(findings)
    confirmed_count = sum(1 for f in findings if f["confidence"] == "confirmed")
    potential_count = sum(1 for f in findings if f["confidence"] == "potential")
    inconclusive_count = sum(1 for f in findings if f["confidence"] == "inconclusive")

    return {
        "id": f"WAPP-{secrets.randbelow(90000) + 10000}",
        "timestamp": completed_at,
        "startedAt": started_at,
        "completedAt": completed_at,
        "durationMs": duration_ms,
        "targetUrl": initial_target.url,
        "finalUrl": ctx.final_url,
        "hostname": ctx.hostname,
        "approvedDomains": approved_domains,
        "authorizedConfirmed": True,
        "mode": mode,
        "activeOptIn": bool(active_opt_in and mode == "active_opt_in"),
        "selectedModules": chosen_ids,
        "requestsMade": ctx.requests_made,
        "maxRequests": cap_requests,
        "stoppedEarly": stopped_early,
        "statusCode": primary_resp.status_code,
        "score": score,
        "grade": grade,
        "confirmedCount": confirmed_count,
        "potentialCount": potential_count,
        "inconclusiveCount": inconclusive_count,
        "moduleSummaries": module_summaries,
        "findings": findings,
        "summary": (
            f"{'Stopped early' if stopped_early else 'Completed'} ({mode}) on {ctx.hostname}: "
            f"{len(module_summaries)} module(s), {ctx.requests_made} request(s), Grade {grade} ({score}/100) — "
            f"{confirmed_count} confirmed, {potential_count} potential, {inconclusive_count} inconclusive."
        ),
    }


async def run_web_assessment(**kwargs: Any) -> dict[str, Any]:
    return await asyncio.to_thread(run_web_assessment_sync, **kwargs)


class WebAssessmentJobManager:
    """Thread-safe background job coordinator with emergency cancellation support."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._cancel_events: dict[str, threading.Event] = {}

    def _prune(self) -> None:
        if len(self._jobs) <= 25:
            return
        done = [
            (jid, j.get("completedAt") or j["startedAt"])
            for jid, j in self._jobs.items()
            if j["status"] in ("completed", "stopped", "failed")
        ]
        done.sort(key=lambda x: x[1])
        for jid, _ in done[: max(0, len(self._jobs) - 25)]:
            self._jobs.pop(jid, None)
            self._cancel_events.pop(jid, None)

    def start_job(
        self,
        *,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if not kwargs.get("authorized_confirmed"):
            raise ScannerError("Explicit authorization confirmation is required.", 400, "AUTHORIZATION_REQUIRED")
        if kwargs.get("mode", "passive") == "active_opt_in" and not kwargs.get("active_opt_in"):
            raise ScannerError(
                "Active benign-marker testing requires explicit opt-in confirmation.",
                400,
                "ACTIVE_OPT_IN_REQUIRED",
            )
        validate_and_resolve_url(
            kwargs["target_url"],
            kwargs["approved_domains"],
            resolve_dns=True,
            allow_local_override=kwargs.get("allow_local_override"),
        )

        with self._lock:
            active = sum(1 for j in self._jobs.values() if j["status"] == "running")
            if active >= MAX_ACTIVE_JOBS:
                raise ScannerError(
                    f"Maximum concurrent assessments ({MAX_ACTIVE_JOBS}) reached.",
                    429,
                    "TOO_MANY_SCANS",
                )
            self._prune()
            job_id = f"WJOB-{secrets.token_hex(4).upper()}"
            cancel_event = threading.Event()
            self._jobs[job_id] = {
                "jobId": job_id,
                "targetUrl": kwargs["target_url"],
                "mode": kwargs.get("mode", "passive"),
                "status": "running",
                "progress": 0,
                "stage": "Queued for authorized assessment",
                "requestsMade": 0,
                "startedAt": now_iso(),
                "completedAt": None,
                "error": None,
                "result": None,
            }
            self._cancel_events[job_id] = cancel_event

        def progress_cb(stage: str, pct: int, reqs: int) -> None:
            with self._lock:
                entry = self._jobs.get(job_id)
                if entry and entry["status"] == "running":
                    entry["stage"] = stage
                    entry["progress"] = pct
                    entry["requestsMade"] = reqs

        def worker() -> None:
            try:
                result = run_web_assessment_sync(
                    cancel_event=cancel_event,
                    progress_cb=progress_cb,
                    **kwargs,
                )
                if on_complete:
                    on_complete(result)
                with self._lock:
                    entry = self._jobs.get(job_id)
                    if entry:
                        entry["status"] = "stopped" if result.get("stoppedEarly") else "completed"
                        entry["progress"] = 100
                        entry["stage"] = "Stopped by user" if result.get("stoppedEarly") else "Completed"
                        entry["requestsMade"] = result.get("requestsMade", entry["requestsMade"])
                        entry["completedAt"] = result.get("completedAt") or now_iso()
                        entry["result"] = result
            except ScanCancelledError:
                with self._lock:
                    entry = self._jobs.get(job_id)
                    if entry:
                        entry["status"] = "stopped"
                        entry["stage"] = "Stopped by user"
                        entry["completedAt"] = now_iso()
                        entry["error"] = "Assessment stopped by user."
            except ScannerError as exc:
                with self._lock:
                    entry = self._jobs.get(job_id)
                    if entry:
                        entry["status"] = "failed"
                        entry["stage"] = "Failed"
                        entry["completedAt"] = now_iso()
                        entry["error"] = exc.message
            except Exception as exc:
                from ..secrets_store import redact_secrets

                with self._lock:
                    entry = self._jobs.get(job_id)
                    if entry:
                        entry["status"] = "failed"
                        entry["stage"] = "Failed"
                        entry["completedAt"] = now_iso()
                        entry["error"] = redact_secrets(str(exc)) or "Unexpected assessment error."
            finally:
                with self._lock:
                    self._cancel_events.pop(job_id, None)
                    self._prune()

        threading.Thread(target=worker, daemon=True, name=f"promptlab-wapp-{job_id}").start()
        return self.get_job(job_id)  # type: ignore[return-value]

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._jobs.get(job_id)
            return dict(entry) if entry else None

    def stop_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._jobs.get(job_id)
            if not entry:
                return None
            ev = self._cancel_events.get(job_id)
            if entry["status"] == "running" and ev:
                ev.set()
                entry["stage"] = "Stopping assessment..."
            return dict(entry)


web_assessment_job_manager = WebAssessmentJobManager()
