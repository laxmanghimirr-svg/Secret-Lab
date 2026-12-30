"""Module 6: SSRF Vulnerability Assessment (strictly passive indicator review).

Never probes cloud metadata (169.254.169.254), loopback, private IPs, or third-party hosts.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

from .common import AssessmentContext, make_finding

MODULE_ID = "ssrf_assessment"
MODULE_META = {
    "id": MODULE_ID,
    "name": "SSRF Vulnerability Assessment",
    "owaspRef": "A10:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Passively identifies URL-accepting query parameters, form fields, and meta-refresh "
        "redirects that may expose SSRF or open-redirect attack surfaces."
    ),
    "safetyNote": "Never contacts internal IPs, cloud metadata services, or out-of-scope hosts.",
}

URL_PARAM_RE = re.compile(
    r"^(url|uri|redirect|redirect_uri|redirect_url|next|return|return_url|callback|"
    r"webhook|fetch|proxy|dest|destination|target|src|source|image|image_url|avatar_url|feed)$",
    re.I,
)


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    parsed = urlparse(ctx.final_url)
    url_params: list[str] = []

    for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
        if URL_PARAM_RE.match(key):
            url_params.append(f"query:{key}")

    for form in ctx.parsed_html.forms:
        for inp in form["inputs"]:
            name = inp.get("name", "")
            if name and (URL_PARAM_RE.match(name) or inp.get("type") == "url"):
                url_params.append(f"form:{name}")

    for link in ctx.parsed_html.links:
        link_q = parse_qsl(urlparse(link).query, keep_blank_values=True)
        for key, _ in link_q:
            if URL_PARAM_RE.match(key):
                url_params.append(f"link:{key}")

    unique_params = sorted(set(url_params))
    if unique_params:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="URL-Accepting Input Parameter(s) Detected for SSRF Review",
                severity="medium",
                confidence="potential",
                owasp_ref="A10:2021",
                affected_url=ctx.final_url,
                evidence=f"Found URL/redirect-style parameter(s): {', '.join(unique_params[:8])}. No internal or external SSRF probes were sent.",
                explanation="Parameters that accept URLs may trigger server-side fetches (SSRF) or open redirects if destinations are not strictly validated against an allowlist.",
                recommendation="Enforce strict domain allowlists, resolve and pin IPs, block loopback/private/link-local (169.254.0.0/16) ranges, and re-validate every redirect hop.",
                detection_method="Passive parameter & form surface inspection",
                mode="passive",
            )
        )

    # Check meta refresh redirects
    for meta in ctx.parsed_html.meta_tags:
        if meta.get("http-equiv", "").lower() == "refresh" and "url=" in meta.get("content", "").lower():
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="Meta-Refresh Redirect Detected",
                    severity="low",
                    confidence="confirmed",
                    owasp_ref="A01:2021",
                    affected_url=ctx.final_url,
                    evidence=f"HTML <meta http-equiv='refresh'> content: {meta.get('content', '')[:160]}",
                    explanation="Client-side meta-refresh redirects constructed from user input can enable open redirects.",
                    recommendation="Validate redirect destinations against relative paths or an explicit domain allowlist.",
                    detection_method="Passive HTML meta tag inspection",
                    mode="passive",
                )
            )

    if not unique_params:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="No URL-Fetch Parameters Identified Passively",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A10:2021",
                affected_url=ctx.final_url,
                evidence="No URL/callback/webhook/redirect parameter names were observed in the fetched URL, forms, or links.",
                explanation="Passive inspection cannot cover backend API endpoints or webhooks not linked from the target page.",
                recommendation="Audit server-side HTTP clients in source code for SSRF guards, IP pinning, and metadata blocking.",
                detection_method="Passive parameter & form surface inspection",
                mode="passive",
            )
        )

    return findings
