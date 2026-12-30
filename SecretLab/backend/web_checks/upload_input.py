"""Passive File Upload, Input Validation & Error Disclosure Assessment module.

Inspects HTML upload forms, client-side validation hints, and verbose server/framework
error traces strictly passively — never uploads files, submits forms, or modifies data.
"""
from __future__ import annotations

import re
from typing import Any

from .common import AssessmentContext, make_finding

MODULE_ID = "upload_input"
MODULE_META: dict[str, Any] = {
    "id": MODULE_ID,
    "name": "Upload, Input & Error Checks",
    "category": "Input Validation & Uploads",
    "owaspRef": "A04:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Passively inspects file upload forms, missing input validation constraints, "
        "and verbose framework/stack-trace error disclosures. Never uploads files or submits forms."
    ),
}

ERROR_DISCLOSURE_RE = re.compile(
    r"(Traceback \(most recent call last\)|"
    r"SQLSTATE\[[0-9A-Z]+\]|"
    r"Fatal error:.*on line \d+|"
    r"Warning:.*in /[^\s]+ on line \d+|"
    r"Exception in thread|"
    r"NullPointerException|"
    r"System\.NullReferenceException|"
    r"at [A-Za-z0-9_.]+\([A-Za-z0-9_./-]+:\d+:\d+\)|"
    r"DJANGO_SETTINGS_MODULE|"
    r"SECRET_KEY\s*=)",
    re.I,
)


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    # 1. File upload form inspection (strictly passive — zero files uploaded)
    for form in ctx.parsed_html.forms:
        file_inputs = [inp for inp in form.get("inputs", []) if inp.get("type") == "file"]
        if not file_inputs:
            continue
        action = str(form.get("action") or ctx.final_url)
        enctype = str(form.get("enctype") or "")
        method = str(form.get("method") or "get").lower()
        missing_accept = [inp.get("name") or "(unnamed)" for inp in file_inputs if not inp.get("accept")]

        issues: list[str] = []
        if method != "post":
            issues.append(f"uses method={method.upper()} instead of POST")
        if enctype != "multipart/form-data":
            issues.append(f"enctype='{enctype or 'missing'}' instead of multipart/form-data")
        if missing_accept:
            issues.append(f"file input(s) missing 'accept' filter: {', '.join(missing_accept[:4])}")

        findings.append(
            make_finding(
                module=MODULE_ID,
                title="File Upload Surface Detected (Verify Server-Side Validation)",
                severity="medium" if issues else "low",
                confidence="potential",
                owasp_ref="A04:2021",
                affected_url=action,
                evidence=(
                    f"Detected {len(file_inputs)} file input(s) in form -> {action}. "
                    + (f"Observations: {'; '.join(issues)}." if issues else "Multipart POST and accept filter present.")
                    + " Secret Lab did not upload any file."
                ),
                explanation=(
                    "Client-side 'accept' attributes improve UX but are easily bypassed. "
                    "Server-side extension allowlists, MIME/magic-byte verification, size limits, "
                    "and isolated storage are essential."
                ),
                recommendation=(
                    "Enforce server-side allowlists, magic-byte inspection, strict size caps, "
                    "randomized filenames, and non-executable storage outside web root."
                ),
                detection_method="Passive HTML file-upload form inspection",
            )
        )

    # 2. Input validation hints on free-text forms
    unconstrained: list[str] = []
    for form in ctx.parsed_html.forms:
        for inp in form.get("inputs", []):
            if inp.get("tag") == "input" and inp.get("type") in ("text", "search", "email", "url", "tel"):
                if not inp.get("maxlength") and not inp.get("pattern"):
                    name = inp.get("name") or inp.get("id") or inp.get("type")
                    unconstrained.append(str(name))
    if unconstrained:
        unique_fields = list(dict.fromkeys(unconstrained))[:8]
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Text Inputs Missing Client-Side Length/Pattern Constraints",
                severity="info",
                confidence="potential",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence=f"Input(s) without maxlength or pattern: {', '.join(unique_fields)}.",
                explanation="While server-side validation is authoritative, missing length/format bounds can indicate unvalidated inputs.",
                recommendation="Apply strict server-side schema validation (type, format, length) alongside client-side constraints.",
                detection_method="Passive HTML form input inspection",
            )
        )

    # 3. Verbose error / stack-trace disclosure
    body_text = ctx.primary_response.text
    err_match = ERROR_DISCLOSURE_RE.search(body_text)
    if err_match:
        snippet = err_match.group(0)[:140]
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Verbose Error or Stack Trace Disclosed in Response",
                severity="medium",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence=f"Matched error disclosure pattern: {snippet!r}",
                explanation="Detailed stack traces or framework errors leak internal file paths, database dialects, and library details.",
                recommendation="Disable debug mode in production and return generic error responses while logging details server-side.",
                detection_method="Passive response error-signature inspection",
            )
        )

    if not findings:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="No Upload Risks or Verbose Error Disclosures Detected",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A04:2021",
                affected_url=ctx.final_url,
                evidence="No file upload forms, unconstrained text fields, or stack-trace signatures appeared on this page.",
                explanation="Server-side input validation and upload handling cannot be fully verified without authorized server-side review.",
                recommendation="Maintain strict server-side input validation and safe error handling across all endpoints.",
                detection_method="Passive upload/input/error inspection",
            )
        )

    return findings
