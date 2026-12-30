"""Passive Authentication & Access-Control Configuration Assessment module.

Inspects authentication forms, session cookie attributes, exposed administrative
links, and basic cache-control posture without attempting login, credential
guessing, or authentication bypass.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from .common import AssessmentContext, make_finding, parse_cookies_metadata

MODULE_ID = "auth_access"
MODULE_META: dict[str, Any] = {
    "id": MODULE_ID,
    "name": "Auth & Access Control",
    "category": "Authentication & Authorization",
    "owaspRef": "A01:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Passively reviews password/login forms, transport protection, session cookie flags, "
        "cache-control on auth views, and exposed admin/debug links. Never attempts login or bypass."
    ),
}

ADMIN_LINK_RE = re.compile(
    r"(/(?:admin|wp-admin|administrator|debug|internal|phpmyadmin|manage|console|metrics)(?:/|\?|$))",
    re.I,
)
SESSION_COOKIE_RE = re.compile(r"(sid|sess|session|auth|token|jwt|connect\.sid|phpsessid)", re.I)


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    parsed_url = urlparse(ctx.final_url)
    is_https = parsed_url.scheme == "https"

    # 1. Password inputs / login forms
    pw_forms = [
        f for f in ctx.parsed_html.forms
        if any(inp.get("type") == "password" for inp in f.get("inputs", []))
    ]
    if pw_forms:
        for form in pw_forms:
            action = str(form.get("action") or ctx.final_url)
            action_scheme = urlparse(action).scheme.lower()
            method = str(form.get("method") or "get").lower()
            if action_scheme == "http" or not is_https:
                findings.append(
                    make_finding(
                        module=MODULE_ID,
                        title="Login Form Served or Submitted Over Plaintext HTTP",
                        severity="high",
                        confidence="confirmed",
                        owasp_ref="A07:2021",
                        affected_url=action,
                        evidence=f"Password input found in form ({method.upper()} -> {action}).",
                        explanation="Credentials submitted or loaded over unencrypted HTTP can be intercepted or tampered with.",
                        recommendation="Serve authentication pages strictly over HTTPS with HSTS and use HTTPS form actions.",
                        detection_method="Passive HTML form & transport inspection",
                    )
                )
            if method == "get":
                findings.append(
                    make_finding(
                        module=MODULE_ID,
                        title="Password Form Uses HTTP GET Method",
                        severity="high",
                        confidence="confirmed",
                        owasp_ref="A07:2021",
                        affected_url=action,
                        evidence=f"Password form submits using method=GET to {action}.",
                        explanation="GET form submissions place passwords in URLs, browser history, server logs, and Referer headers.",
                        recommendation="Change the login form method to POST over HTTPS.",
                        detection_method="Passive HTML form inspection",
                    )
                )
        cache_ctrl = ctx.primary_response.get_header("cache-control", "").lower()
        if "no-store" not in cache_ctrl:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="Authentication Page Missing Cache-Control: no-store",
                    severity="low",
                    confidence="potential",
                    owasp_ref="A07:2021",
                    affected_url=ctx.final_url,
                    evidence=f"Cache-Control header: {cache_ctrl or '(missing)'}",
                    explanation="Shared or proxy caches may retain sensitive authentication page state without no-store.",
                    recommendation="Set Cache-Control: no-store on login, account, and authenticated pages.",
                    detection_method="Passive HTTP header inspection",
                )
            )

    # 2. Session-like cookie flags
    cookies = parse_cookies_metadata(ctx.primary_response.headers)
    for cookie in cookies:
        if not SESSION_COOKIE_RE.search(cookie["name"]):
            continue
        missing: list[str] = []
        if not cookie["httpOnly"]:
            missing.append("HttpOnly")
        if is_https and not cookie["secure"]:
            missing.append("Secure")
        elif not is_https and not cookie["secure"]:
            missing.append("Secure (once HTTPS enabled)")
        if cookie["sameSite"] == "Not set":
            missing.append("SameSite")
        if missing:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title=f"Session Cookie '{cookie['name']}' Missing Security Attributes",
                    severity="medium" if ("HttpOnly" in missing or (is_https and not cookie["secure"])) else "low",
                    confidence="confirmed",
                    owasp_ref="A07:2021",
                    affected_url=ctx.final_url,
                    evidence=f"Set-Cookie '{cookie['name']}' missing: {', '.join(missing)}.",
                    explanation="Session cookies lacking HttpOnly, Secure, or SameSite increase exposure to theft and CSRF.",
                    recommendation="Set HttpOnly, Secure, and SameSite=Lax or Strict on all session cookies.",
                    detection_method="Passive Set-Cookie header inspection",
                )
            )

    # 3. Exposed admin / debug / internal navigation links
    admin_links = sorted(
        {link for link in ctx.parsed_html.links if ADMIN_LINK_RE.search(urlparse(link).path or "")}
    )
    if admin_links:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Administrative or Internal Path Referenced in HTML",
                severity="low",
                confidence="potential",
                owasp_ref="A01:2021",
                affected_url=ctx.final_url,
                evidence=f"Referenced path(s): {', '.join(admin_links[:6])}",
                explanation="Public HTML references to admin/debug endpoints increase attack surface discovery. Verify access control manually.",
                recommendation="Require strong server-side authorization and MFA on administrative routes; remove debug endpoints in production.",
                detection_method="Passive HTML link inspection",
            )
        )

    if not findings:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="No Passive Auth or Access-Control Misconfigurations Observed",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A01:2021",
                affected_url=ctx.final_url,
                evidence="No plaintext login forms, weak session cookie flags, or public admin links found on this response.",
                explanation="Server-side authorization and role checks cannot be conclusively verified from unauthenticated passive responses alone.",
                recommendation="Verify server-side authentication, RBAC, and object-level access controls using authorized manual testing.",
                detection_method="Passive auth/access configuration inspection",
            )
        )

    return findings
