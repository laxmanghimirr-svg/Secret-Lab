"""Shared types, scope enforcement, and safe finding builders for Secret Lab web checks."""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from ..scanner import (
    HttpFetchResponse,
    ScanCancelledError,
    ScannerError,
    fetch_with_safe_redirects,
)

USER_AGENT = "SecretLab-WebAssessment/2.0 (+authorized-defensive-assessment)"
MAX_SCRIPT_FETCHES = 4
MAX_SCRIPT_BYTES = 100_000


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_finding(
    *,
    module: str,
    title: str,
    severity: str,
    confidence: str,
    owasp_ref: str,
    affected_url: str,
    evidence: str,
    explanation: str,
    recommendation: str,
    detection_method: str,
    mode: str = "passive",
) -> dict[str, Any]:
    """Build a structured, evidence-backed finding without fabricating results.

    confidence must be one of:
      - 'confirmed': direct verifiable evidence observed in response/headers/config
      - 'potential': indicator or heuristic requiring manual verification
      - 'inconclusive': could not be safely determined passively or without scope/inputs
    """
    if confidence not in ("confirmed", "potential", "inconclusive"):
        raise ValueError(f"Invalid confidence value: {confidence}")
    if severity not in ("info", "low", "medium", "high", "critical"):
        raise ValueError(f"Invalid severity value: {severity}")
    return {
        "id": f"WAF-{secrets.randbelow(900000) + 100000}",
        "module": module,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "owaspRef": owasp_ref,
        "affectedUrl": affected_url,
        "evidence": evidence[:800],
        "explanation": explanation,
        "recommendation": recommendation,
        "detectionMethod": detection_method,
        "mode": mode,
        "timestamp": now_iso(),
    }


class HtmlStructureParser(HTMLParser):
    """Lightweight read-only HTML parser collecting forms, inputs, scripts, links, and meta tags."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._current_script: list[str] = []
        self.external_scripts: list[str] = []
        self.links: list[str] = []
        self.meta_tags: list[dict[str, str]] = []
        self.mixed_content_urls: list[str] = []
        self._is_https = urlparse(base_url).scheme == "https"

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if self._is_https:
            for attr_name in ("src", "href", "action"):
                val = attr_map.get(attr_name, "").strip()
                if val.lower().startswith("http://") and tag_l in ("script", "img", "iframe", "link"):
                    self.mixed_content_urls.append(val)

        if tag_l == "form":
            self._current_form = {
                "action": urljoin(self.base_url, attr_map.get("action") or self.base_url),
                "method": (attr_map.get("method") or "get").lower(),
                "enctype": (attr_map.get("enctype") or "application/x-www-form-urlencoded").lower(),
                "inputs": [],
            }
        elif tag_l in ("input", "textarea", "select") and self._current_form is not None:
            self._current_form["inputs"].append(
                {
                    "tag": tag_l,
                    "type": (attr_map.get("type") or "text").lower(),
                    "name": attr_map.get("name", ""),
                    "id": attr_map.get("id", ""),
                    "autocomplete": attr_map.get("autocomplete", "").lower(),
                    "accept": attr_map.get("accept", ""),
                    "maxlength": attr_map.get("maxlength", ""),
                    "pattern": attr_map.get("pattern", ""),
                    "required": "required" in attr_map,
                }
            )
        elif tag_l == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.external_scripts.append(urljoin(self.base_url, src))
            else:
                self._in_script = True
                self._current_script = []
        elif tag_l == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.startswith(("javascript:", "mailto:", "tel:", "#")):
                self.links.append(urljoin(self.base_url, href))
        elif tag_l == "meta":
            self.meta_tags.append(attr_map)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None
        elif tag_l == "script" and self._in_script:
            code = "".join(self._current_script).strip()
            if code:
                self.inline_scripts.append(code)
            self._in_script = False
            self._current_script = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_script.append(data)


def parse_html_structure(html: str, base_url: str) -> HtmlStructureParser:
    parser = HtmlStructureParser(base_url)
    try:
        parser.feed(html)
    except Exception:
        pass
    return parser


def build_url_with_param(url: str, param_name: str, param_value: str) -> str:
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    replaced = False
    out: list[tuple[str, str]] = []
    for k, v in pairs:
        if k == param_name and not replaced:
            out.append((k, param_value))
            replaced = True
        else:
            out.append((k, v))
    if not replaced:
        out.append((param_name, param_value))
    return urlunparse(parsed._replace(query=urlencode(out)))


@dataclass
class AssessmentContext:
    target_url: str
    final_url: str
    approved_domains: list[str]
    primary_response: HttpFetchResponse
    parsed_html: HtmlStructureParser
    inline_scripts: list[str]
    fetched_scripts: list[tuple[str, str]]
    mode: str = "passive"
    active_opt_in: bool = False
    timeout_s: float = 8.0
    max_requests: int = 12
    delay_ms: int = 200
    cancel_event: threading.Event | None = None
    allow_local_override: bool | None = None
    requests_made: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def html(self) -> str:
        content_type = self.primary_response.get_header("content-type", "").lower()
        if "html" in content_type or not content_type:
            return self.primary_response.text
        return ""

    @property
    def hostname(self) -> str:
        return (urlparse(self.final_url).hostname or "").lower()

    @property
    def can_send_active_marker(self) -> bool:
        return self.mode == "active_opt_in" and self.active_opt_in and self.requests_made < self.max_requests

    def check_cancelled(self) -> None:
        if self.cancel_event and self.cancel_event.is_set():
            raise ScanCancelledError("Assessment cancelled by user.")

    def count_request(self) -> None:
        self.check_cancelled()
        with self._lock:
            if self.requests_made >= self.max_requests:
                raise ScannerError(
                    f"Request budget reached ({self.max_requests} requests).",
                    429,
                    "REQUEST_LIMIT_REACHED",
                )
            self.requests_made += 1

    def safe_get(self, url: str, max_bytes: int = MAX_SCRIPT_BYTES, max_redirects: int = 2) -> HttpFetchResponse | None:
        """Perform an SSRF-protected, IP-pinned, allowlist-scoped GET request."""
        self.check_cancelled()
        if self.requests_made >= self.max_requests:
            return None
        if self.delay_ms > 0:
            time.sleep(min(self.delay_ms, 2000) / 1000.0)
        try:
            resp, _ = fetch_with_safe_redirects(
                url,
                self.approved_domains,
                timeout_s=min(self.timeout_s, 6.0),
                max_bytes=max_bytes,
                max_redirects=max_redirects,
                cancel_event=self.cancel_event,
                allow_local_override=self.allow_local_override,
                request_counter=self.count_request,
            )
            return resp
        except ScanCancelledError:
            raise
        except ScannerError:
            return None


def parse_cookies_metadata(headers: list[tuple[str, str]]) -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for k, v in headers:
        if k.lower() != "set-cookie":
            continue
        parts = [p.strip() for p in v.split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags_l = {p.lower() for p in parts[1:]}
        same_site = ""
        for p in parts[1:]:
            if p.lower().startswith("samesite="):
                same_site = p.split("=", 1)[1].strip()
        cookies.append(
            {
                "name": name,
                "secure": "secure" in flags_l,
                "httpOnly": "httponly" in flags_l,
                "sameSite": same_site or "Not set",
            }
        )
    return cookies
