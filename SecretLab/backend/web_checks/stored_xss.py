"""Module 2: Stored XSS Assessment (strictly non-destructive passive indicator analysis).

Never submits forms or writes data to target applications.
"""
from __future__ import annotations

import re
from typing import Any

from .common import AssessmentContext, make_finding

MODULE_ID = "stored_xss"
MODULE_META = {
    "id": MODULE_ID,
    "name": "Stored XSS Assessment",
    "owaspRef": "A03:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Non-destructively identifies persistent input surfaces (comment, profile, note, "
        "or rich-text forms) and unsafe HTML rendering hints without writing to production data."
    ),
    "safetyNote": "Strictly read-only; never submits forms or modifies target application state.",
}

PERSISTENT_FIELD_RE = re.compile(
    r"(comment|message|post|review|bio|profile|note|feedback|description|reply|body|content|title)",
    re.I,
)
UNSAFE_TEMPLATE_RE = re.compile(
    r"(dangerouslySetInnerHTML|v-html|\|\s*safe\b|mark_safe\(|html_safe|\{\{\{)",
    re.I,
)


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    html = ctx.html
    csp = ctx.primary_response.get_header("content-security-policy", "")

    state_changing_forms = [f for f in ctx.parsed_html.forms if f["method"] in ("post", "put", "patch")]
    matched_fields: list[str] = []
    for form in state_changing_forms:
        for inp in form["inputs"]:
            label = f"{inp.get('name', '')} {inp.get('id', '')}"
            if inp.get("tag") == "textarea" or PERSISTENT_FIELD_RE.search(label):
                matched_fields.append(inp.get("name") or inp.get("id") or inp.get("tag", "field"))

    if matched_fields:
        unique_fields = sorted(set(matched_fields))[:8]
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Persistent User-Input Surfaces Require Stored XSS Review",
                severity="low" if csp else "medium",
                confidence="potential",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence=f"Detected {len(state_changing_forms)} state-changing form(s) with persistent-style fields: {', '.join(unique_fields)}. Secret Lab did not submit data.",
                explanation="Fields that persist user text (comments, profiles, notes) are common stored XSS entry points if rendered without HTML escaping.",
                recommendation="Sanitize rich HTML server-side using a maintained allowlist library (e.g., DOMPurify/Bleach) and enforce contextual output encoding on render.",
                detection_method="Passive HTML form structure analysis",
                mode="passive",
            )
        )

    raw_render_hits = sorted({m.group(0) for m in UNSAFE_TEMPLATE_RE.finditer(html)})
    for _, script_code in ctx.fetched_scripts:
        raw_render_hits.extend(m.group(0) for m in UNSAFE_TEMPLATE_RE.finditer(script_code))
    raw_render_hits = sorted(set(raw_render_hits))

    if raw_render_hits:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Unsafe Raw HTML Rendering Pattern Indicator",
                severity="medium",
                confidence="potential",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence=f"Response/scripts referenced raw HTML rendering API(s): {', '.join(raw_render_hits[:5])}.",
                explanation="APIs that bypass framework auto-escaping can introduce stored XSS if fed persisted user content.",
                recommendation="Avoid raw HTML injection APIs or pass values through a strict HTML sanitizer immediately before rendering.",
                detection_method="Static pattern inspection of HTML and JS",
                mode="passive",
            )
        )

    # Always be transparent that stored XSS cannot be confirmed read-only
    findings.append(
        make_finding(
            module=MODULE_ID,
            title="Stored XSS Cannot Be Confirmed in Read-Only Mode",
            severity="info",
            confidence="inconclusive",
            owasp_ref="A03:2021",
            affected_url=ctx.final_url,
            evidence="Secret Lab intentionally does not submit POST/PUT payloads to avoid altering production data.",
            explanation="Confirming stored XSS requires a dedicated sandboxed write-and-render test outside passive scanning.",
            recommendation="Verify sanitization and escaping rules in source code and isolated staging integration tests.",
            detection_method="Read-only safety boundary",
            mode="passive",
        )
    )
    return findings
