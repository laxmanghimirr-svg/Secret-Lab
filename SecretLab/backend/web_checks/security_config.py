"""Module 9: Security Configuration Assessment (banners, debug flags, cookies, headers, mixed content)."""
from __future__ import annotations

import re
from typing import Any

from .common import AssessmentContext, make_finding, parse_cookies_metadata

MODULE_ID = "security_config"
MODULE_META = {
    "id": MODULE_ID,
    "name": "Security Configuration Assessment",
    "owaspRef": "A05:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Inspects server/framework version banners, directory listings, debug/stack trace output, "
        "mixed-content references, cookie Secure/HttpOnly flags, and core security headers."
    ),
    "safetyNote": "Strictly passive inspection of the fetched response and headers.",
}

DIR_LISTING_RE = re.compile(r"(<title>\s*Index of\s*/|<h1>\s*Index of\s*/|Parent Directory</a>)", re.I)
DEBUG_MARKER_RE = re.compile(
    r"(Werkzeug Debugger|DJANGO_SETTINGS_MODULE|Traceback \(most recent call last\)|"
    r"DEBUG\s*=\s*True|Fatal error:.*on line \d+|X-Debug-Token)",
    re.I,
)
VERSION_RE = re.compile(r"/\d+\.\d+")


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    html = ctx.html
    resp = ctx.primary_response

    # 1. Server / framework version banner exposure
    for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        val = resp.get_header(hdr, "").strip()
        if not val:
            continue
        if hdr == "server" and not VERSION_RE.search(val):
            continue
        findings.append(
            make_finding(
                module=MODULE_ID,
                title=f"Technology Banner Disclosed ({hdr})",
                severity="low",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence=f"Response header '{hdr}: {val[:120]}'.",
                explanation="Exposing exact server or runtime versions helps fingerprint known vulnerabilities.",
                recommendation=f"Remove or suppress the '{hdr}' version header in production server configuration.",
                detection_method="HTTP response header inspection",
                mode="passive",
            )
        )

    # 2. Directory listing
    if DIR_LISTING_RE.search(html):
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Directory Listing Enabled",
                severity="medium",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence="HTML body matched directory listing markers ('Index of /' or 'Parent Directory').",
                explanation="Directory indexing leaks internal filenames, backups, and application layout.",
                recommendation="Disable directory listing (autoindex off) on the web server.",
                detection_method="Passive HTML signature inspection",
                mode="passive",
            )
        )

    # 3. Debug mode / stack trace exposure
    debug_match = DEBUG_MARKER_RE.search(html) or DEBUG_MARKER_RE.search(str(resp.headers))
    if debug_match:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Debug Output or Stack Trace Exposed",
                severity="high",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence=f"Matched debug/stack trace indicator: '{debug_match.group(0)}'.",
                explanation="Debug pages and stack traces reveal internal paths, environment settings, and sometimes credentials.",
                recommendation="Disable debug mode in production and serve generic error responses.",
                detection_method="Passive response & header inspection",
                mode="passive",
            )
        )

    # 4. Mixed content on HTTPS pages
    if ctx.parsed_html.mixed_content_urls:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Mixed Content (HTTP Resources on HTTPS Page)",
                severity="medium",
                confidence="confirmed",
                owasp_ref="A02:2021",
                affected_url=ctx.final_url,
                evidence=f"Found {len(ctx.parsed_html.mixed_content_urls)} http:// resource reference(s): {', '.join(ctx.parsed_html.mixed_content_urls[:3])}.",
                explanation="Loading active/passive resources over plaintext HTTP from an HTTPS page weakens transport integrity.",
                recommendation="Serve all scripts, styles, images, and frames over HTTPS.",
                detection_method="Passive HTML attribute inspection",
                mode="passive",
            )
        )

    # 5. Missing Secure / HttpOnly cookie flags
    cookies = parse_cookies_metadata(resp.headers)
    is_https = ctx.final_url.lower().startswith("https://")
    for c in cookies:
        missing = []
        if is_https and not c["secure"]:
            missing.append("Secure")
        if not c["httpOnly"]:
            missing.append("HttpOnly")
        if missing:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title=f"Cookie '{c['name']}' Missing {' & '.join(missing)} Flag(s)",
                    severity="medium" if "HttpOnly" in missing else "low",
                    confidence="confirmed",
                    owasp_ref="A05:2021",
                    affected_url=ctx.final_url,
                    evidence=f"Set-Cookie '{c['name']}' flags: Secure={c['secure']}, HttpOnly={c['httpOnly']}, SameSite={c['sameSite']}.",
                    explanation="Missing HttpOnly exposes cookies to script access; missing Secure allows transmission over plaintext HTTP.",
                    recommendation="Set HttpOnly, Secure, and SameSite=Lax/Strict on session and authentication cookies.",
                    detection_method="Set-Cookie header inspection",
                    mode="passive",
                )
            )

    # 6. Missing core headers (HSTS on HTTPS, X-Frame-Options, Referrer-Policy)
    if is_https and not resp.get_header("strict-transport-security"):
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Missing Strict-Transport-Security (HSTS)",
                severity="medium",
                confidence="confirmed",
                owasp_ref="A02:2021",
                affected_url=ctx.final_url,
                evidence="HTTPS response omitted Strict-Transport-Security header.",
                explanation="Without HSTS, browsers may allow initial HTTP downgrade requests.",
                recommendation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                detection_method="HTTP response header inspection",
                mode="passive",
            )
        )
    if not resp.get_header("x-frame-options") and "frame-ancestors" not in resp.get_header("content-security-policy", "").lower():
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                severity="low",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence="Neither X-Frame-Options nor CSP frame-ancestors was present.",
                explanation="Pages without framing restrictions can be embedded in deceptive iframes.",
                recommendation="Add X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors 'self'.",
                detection_method="HTTP response header inspection",
                mode="passive",
            )
        )
    if not resp.get_header("referrer-policy"):
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Missing Referrer-Policy Header",
                severity="info",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence="Response did not include a Referrer-Policy header.",
                explanation="Without an explicit Referrer-Policy, sensitive URL query context may leak to third-party origins.",
                recommendation="Set Referrer-Policy: strict-origin-when-cross-origin.",
                detection_method="HTTP response header inspection",
                mode="passive",
            )
        )

    return findings
