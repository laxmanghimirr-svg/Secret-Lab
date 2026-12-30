"""Module 1: Reflected XSS Assessment (passive + benign alphanumeric marker opt-in).

Never transmits executable script tags, event handlers, or weaponized payloads.
"""
from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import parse_qsl, urlparse

from .common import AssessmentContext, build_url_with_param, make_finding

MODULE_ID = "reflected_xss"
MODULE_META = {
    "id": MODULE_ID,
    "name": "Reflected XSS Assessment",
    "owaspRef": "A03:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": True,
    "description": (
        "Inspects query parameter reflection, CSP defenses, and (when active benign-marker "
        "opt-in is enabled) checks whether a harmless alphanumeric token is reflected unencoded."
    ),
    "safetyNote": "Uses only non-executable alphanumeric markers; never sends script or exploit payloads.",
}


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    csp = ctx.primary_response.get_header("content-security-policy", "")
    has_strict_csp = bool(csp) and "unsafe-inline" not in csp.lower() and "script-src" in csp.lower()
    html = ctx.html

    # 1. Passive check of existing query parameters reflected verbatim in HTML
    parsed = urlparse(ctx.final_url)
    params = parse_qsl(parsed.query, keep_blank_values=False)
    reflected_params: list[str] = []
    for key, val in params:
        if len(val) >= 4 and val.isalnum() and val in html:
            reflected_params.append(key)

    if reflected_params:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Query Parameter Reflected in HTML Response",
                severity="medium" if not has_strict_csp else "low",
                confidence="potential",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence=f"Existing query parameter(s) {', '.join(reflected_params)} appeared verbatim in the HTML response (strict CSP present: {has_strict_csp}).",
                explanation="Reflected user input in HTML may enable XSS if output encoding is missing in the rendering context.",
                recommendation="Apply context-aware HTML/attribute/JS escaping and deploy a strict Content-Security-Policy without 'unsafe-inline'.",
                detection_method="Passive HTML reflection inspection",
                mode="passive",
            )
        )

    # 2. Check CSP weakness contributing to reflected XSS impact
    if not csp:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Missing Content-Security-Policy (XSS Defense-in-Depth)",
                severity="medium",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence="HTTP response did not include a Content-Security-Policy header.",
                explanation="Without CSP, any unescaped reflection in HTML can execute arbitrary scripts in the victim's browser.",
                recommendation="Add a restrictive Content-Security-Policy (e.g., default-src 'self'; script-src 'self').",
                detection_method="HTTP header inspection",
                mode="passive",
            )
        )
    elif "unsafe-inline" in csp.lower():
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="CSP Allows 'unsafe-inline' Scripts",
                severity="low",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence=f"Content-Security-Policy contains 'unsafe-inline': {csp[:240]}",
                explanation="Allowing inline scripts significantly weakens CSP protection against reflected XSS.",
                recommendation="Replace 'unsafe-inline' with nonces or SHA-256 hashes.",
                detection_method="HTTP header inspection",
                mode="passive",
            )
        )

    # 3. Active opt-in check using a strictly benign alphanumeric marker only
    if ctx.can_send_active_marker:
        if not params:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="No Query Parameters Available for Benign Reflection Check",
                    severity="info",
                    confidence="inconclusive",
                    owasp_ref="A03:2021",
                    affected_url=ctx.final_url,
                    evidence="Target URL contains no query parameters to test with a benign marker.",
                    explanation="Reflected XSS marker verification requires at least one in-scope input parameter.",
                    recommendation="Manually review server-side routes accepting user input for context-aware output encoding.",
                    detection_method="Benign marker parameter check (opt-in)",
                    mode="benign_marker",
                )
            )
        else:
            for key, _ in params[:2]:
                if not ctx.can_send_active_marker:
                    break
                marker = f"plabref{secrets.token_hex(4)}"
                probe_url = build_url_with_param(ctx.final_url, key, marker)
                resp = ctx.safe_get(probe_url)
                if resp is None:
                    continue
                if "html" in resp.get_header("content-type", "").lower() and marker in resp.text:
                    findings.append(
                        make_finding(
                            module=MODULE_ID,
                            title=f"Benign Marker Reflected in HTML via Parameter '{key}'",
                            severity="medium" if not has_strict_csp else "low",
                            confidence="potential",
                            owasp_ref="A03:2021",
                            affected_url=probe_url,
                            evidence=f"Benign alphanumeric marker '{marker}' sent in '{key}' was reflected in the HTML body (HTTP {resp.status_code}). Executable script payloads were intentionally not sent.",
                            explanation="Confirmation that a parameter reflects directly into HTML indicates an XSS review target; manual verification of context-aware escaping is required.",
                            recommendation=f"Ensure server-side escaping is enforced whenever '{key}' is rendered into HTML, attributes, or scripts.",
                            detection_method="Benign alphanumeric marker reflection (opt-in)",
                            mode="benign_marker",
                        )
                    )
    elif not reflected_params:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Reflected XSS Check Remains Passive / Inconclusive",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence="Passive scan found no verbatim reflection of existing query parameters. Active benign-marker testing was not opted in.",
                explanation="Absence of passive reflection does not guarantee input parameters are safely encoded.",
                recommendation="Opt into benign-marker testing on an authorized staging target or inspect template auto-escaping rules.",
                detection_method="Passive HTML reflection inspection",
                mode="passive",
            )
        )

    return findings
