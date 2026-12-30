"""Module 7: API Security Assessment (read-only header, CORS, method, and schema checks)."""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin, urlparse

from .common import AssessmentContext, make_finding

MODULE_ID = "api_security"
MODULE_META = {
    "id": MODULE_ID,
    "name": "API Security Assessment",
    "owaspRef": "API8:2023",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Assesses CORS configuration, content-type enforcement, advertised HTTP methods, "
        "rate-limit headers, transport encryption, and read-only OpenAPI/Swagger exposure."
    ),
    "safetyNote": "Strictly read-only GET checks within the approved domain and request budget.",
}


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    parsed = urlparse(ctx.final_url)
    origin_base = f"{parsed.scheme}://{parsed.netloc}"
    ct = ctx.primary_response.get_header("content-type", "").lower()
    is_json = "application/json" in ct or "application/problem+json" in ct

    # 1. Unencrypted HTTP transport
    if parsed.scheme == "http":
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Unencrypted HTTP Transport Detected",
                severity="high",
                confidence="confirmed",
                owasp_ref="A02:2021",
                affected_url=ctx.final_url,
                evidence=f"Target responded over plaintext HTTP ({ctx.final_url}).",
                explanation="Plaintext HTTP exposes API tokens, session cookies, and request/response data to interception.",
                recommendation="Serve all web and API traffic exclusively over HTTPS with HSTS enabled.",
                detection_method="Transport scheme inspection",
                mode="passive",
            )
        )

    # 2. CORS wildcard check
    acao = ctx.primary_response.get_header("access-control-allow-origin", "").strip()
    acac = ctx.primary_response.get_header("access-control-allow-credentials", "").strip().lower()
    if acao == "*":
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Permissive Wildcard CORS Header (Access-Control-Allow-Origin: *)",
                severity="high" if acac == "true" else "low",
                confidence="confirmed",
                owasp_ref="API8:2023",
                affected_url=ctx.final_url,
                evidence=f"Access-Control-Allow-Origin: * (Access-Control-Allow-Credentials: {acac or 'not set'}).",
                explanation="Wildcard CORS allows any origin to read non-credentialed responses; pairing with credentials is critically unsafe.",
                recommendation="Restrict Access-Control-Allow-Origin to explicit trusted origins on authenticated or sensitive APIs.",
                detection_method="HTTP CORS header inspection",
                mode="passive",
            )
        )

    # 3. Missing nosniff header
    xcto = ctx.primary_response.get_header("x-content-type-options", "").lower()
    if "nosniff" not in xcto:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Missing X-Content-Type-Options: nosniff",
                severity="medium" if is_json else "low",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence=f"X-Content-Type-Options header was '{xcto or 'not set'}'.",
                explanation="Without nosniff, browsers may misinterpret JSON or text responses as executable content.",
                recommendation="Add X-Content-Type-Options: nosniff to all HTTP and API responses.",
                detection_method="HTTP header inspection",
                mode="passive",
            )
        )

    # 4. Verbose/risky Allow methods
    allow_hdr = ctx.primary_response.get_header("allow", "")
    if allow_hdr:
        methods = {m.strip().upper() for m in allow_hdr.split(",") if m.strip()}
        risky = sorted(methods & {"TRACE", "TRACK", "DELETE", "PUT"})
        if risky:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="Broad HTTP Methods Advertised in Allow Header",
                    severity="medium" if "TRACE" in risky else "info",
                    confidence="confirmed",
                    owasp_ref="API8:2023",
                    affected_url=ctx.final_url,
                    evidence=f"Allow header advertised: {allow_hdr}.",
                    explanation="Advertising unnecessary HTTP methods (especially TRACE) increases attack surface.",
                    recommendation="Disable TRACE/TRACK and restrict endpoints strictly to required HTTP methods.",
                    detection_method="HTTP Allow header inspection",
                    mode="passive",
                )
            )

    # 5. Rate-limit header presence on JSON APIs
    has_rl = any(
        ctx.primary_response.get_header(h)
        for h in ("ratelimit-limit", "x-ratelimit-limit", "x-rate-limit-limit", "retry-after")
    )
    if is_json and not has_rl:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="No Standard Rate-Limit Headers Observed on API Response",
                severity="info",
                confidence="potential",
                owasp_ref="API4:2023",
                affected_url=ctx.final_url,
                evidence="JSON response did not expose RateLimit-Limit, X-RateLimit-Limit, or Retry-After headers.",
                explanation="Rate limiting may still be enforced silently server-side, so absence of headers is informational.",
                recommendation="Verify API rate limiting is configured and consider returning standard RateLimit-* headers.",
                detection_method="HTTP header inspection",
                mode="passive",
            )
        )

    # 6. Read-only check for publicly exposed OpenAPI/Swagger schema within request budget
    for spec_path in ("/openapi.json", "/swagger.json"):
        if ctx.requests_made >= ctx.max_requests:
            break
        spec_url = urljoin(origin_base + "/", spec_path.lstrip("/"))
        resp = ctx.safe_get(spec_url, max_bytes=80_000, max_redirects=1)
        if resp and resp.status_code == 200 and "json" in resp.get_header("content-type", "").lower():
            try:
                data = json.loads(resp.text)
            except json.JSONDecodeError:
                data = None
            if isinstance(data, dict) and ("openapi" in data or "swagger" in data or "paths" in data):
                path_count = len(data.get("paths", {})) if isinstance(data.get("paths"), dict) else 0
                findings.append(
                    make_finding(
                        module=MODULE_ID,
                        title=f"Public OpenAPI / Swagger Specification Exposed ({spec_path})",
                        severity="low",
                        confidence="confirmed",
                        owasp_ref="API9:2023",
                        affected_url=spec_url,
                        evidence=f"GET {spec_url} returned HTTP 200 with a valid OpenAPI/Swagger JSON document ({path_count} documented path(s)).",
                        explanation="Publicly exposing API schemas helps enumerate endpoints, parameters, and internal models.",
                        recommendation="Restrict API documentation endpoints to authenticated or internal networks in production.",
                        detection_method="Read-only metadata endpoint check",
                        mode="passive",
                    )
                )

    return findings
