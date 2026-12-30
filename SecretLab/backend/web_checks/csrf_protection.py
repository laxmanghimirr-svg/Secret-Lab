"""Module 5: CSRF Protection Assessment (passive form, cookie, and CORS analysis)."""
from __future__ import annotations

import re
from typing import Any

from .common import AssessmentContext, make_finding, parse_cookies_metadata

MODULE_ID = "csrf_protection"
MODULE_META = {
    "id": MODULE_ID,
    "name": "CSRF Protection Assessment",
    "owaspRef": "A01:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Inspects state-changing HTML forms for anti-CSRF token inputs, evaluates Set-Cookie "
        "SameSite attributes, and flags credentialed wildcard CORS configurations."
    ),
    "safetyNote": "Strictly read-only; never submits forms or performs cross-origin requests.",
}

CSRF_TOKEN_NAME_RE = re.compile(
    r"(csrf|_token|authenticity_token|xsrf|requestverificationtoken|__requestverificationtoken|nonce)",
    re.I,
)


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    cookies = parse_cookies_metadata(ctx.primary_response.headers)
    state_forms = [f for f in ctx.parsed_html.forms if f["method"] in ("post", "put", "delete", "patch")]

    # 1. Inspect state-changing forms for hidden anti-CSRF tokens
    if not state_forms:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="No State-Changing HTML Forms Detected",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A01:2021",
                affected_url=ctx.final_url,
                evidence="The fetched HTML page did not contain POST/PUT/DELETE/PATCH <form> elements. JSON/SPA APIs may enforce CSRF controls differently.",
                explanation="Passive HTML inspection cannot verify anti-CSRF protections on JavaScript fetch/XHR endpoints.",
                recommendation="Verify API endpoints enforce SameSite cookies, Origin/Referer checks, or custom CSRF tokens/Bearer headers.",
                detection_method="Passive HTML form inspection",
                mode="passive",
            )
        )
    else:
        missing_token_forms = []
        for form in state_forms:
            has_token = any(
                inp.get("type") == "hidden" and CSRF_TOKEN_NAME_RE.search(f"{inp.get('name', '')} {inp.get('id', '')}")
                for inp in form["inputs"]
            )
            if not has_token:
                missing_token_forms.append(f"{form['method'].upper()} {form['action']}")

        if missing_token_forms:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="State-Changing Form Missing Anti-CSRF Token Field",
                    severity="high" if cookies else "medium",
                    confidence="confirmed",
                    owasp_ref="A01:2021",
                    affected_url=ctx.final_url,
                    evidence=f"{len(missing_token_forms)} of {len(state_forms)} state-changing form(s) lacked a hidden CSRF token input: {', '.join(missing_token_forms[:3])}.",
                    explanation="Forms without unpredictable anti-CSRF tokens can allow malicious cross-origin sites to forge actions on behalf of authenticated users.",
                    recommendation="Include a per-session or per-request anti-CSRF token validated server-side, paired with SameSite=Lax or Strict cookies.",
                    detection_method="Passive HTML form inspection",
                    mode="passive",
                )
            )
        else:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="Hidden CSRF Token Pattern Present on Forms",
                    severity="info",
                    confidence="potential",
                    owasp_ref="A01:2021",
                    affected_url=ctx.final_url,
                    evidence=f"All {len(state_forms)} state-changing form(s) include a hidden CSRF-named input. Server-side validation cannot be verified passively.",
                    explanation="Presence of a token field is a positive signal, though server-side enforcement must be confirmed.",
                    recommendation="Confirm tokens are cryptographically random, bound to the user session, and rejected when missing or invalid.",
                    detection_method="Passive HTML form inspection",
                    mode="passive",
                )
            )

    # 2. Check SameSite cookie attributes
    weak_samesite = [c for c in cookies if c["sameSite"].lower() not in ("strict", "lax")]
    for cookie in weak_samesite:
        ss_val = cookie["sameSite"]
        if ss_val.lower() == "none":
            sev = "medium" if not cookie["secure"] else "low"
            title = f"Cookie '{cookie['name']}' Uses SameSite=None"
        else:
            sev = "medium"
            title = f"Cookie '{cookie['name']}' Missing SameSite Attribute"
        findings.append(
            make_finding(
                module=MODULE_ID,
                title=title,
                severity=sev,
                confidence="confirmed",
                owasp_ref="A01:2021",
                affected_url=ctx.final_url,
                evidence=f"Set-Cookie '{cookie['name']}' has SameSite={ss_val}, Secure={cookie['secure']}, HttpOnly={cookie['httpOnly']}.",
                explanation="Cookies without SameSite=Lax or Strict may be sent on cross-site requests, increasing CSRF exposure.",
                recommendation="Set SameSite=Lax (or Strict for sensitive sessions) and Secure on all session cookies.",
                detection_method="Set-Cookie header inspection",
                mode="passive",
            )
        )

    # 3. Check CORS credentials + wildcard
    acao = ctx.primary_response.get_header("access-control-allow-origin", "").strip()
    acac = ctx.primary_response.get_header("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Credentialed Wildcard CORS Configuration",
                severity="high",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence="Response includes Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                explanation="Combining wildcard origins with credentials signals an unsafe CORS policy and risks cross-origin data access if origins are reflected dynamically.",
                recommendation="Allowlist explicit trusted origins instead of '*' when credentials are enabled.",
                detection_method="HTTP CORS header inspection",
                mode="passive",
            )
        )

    return findings
