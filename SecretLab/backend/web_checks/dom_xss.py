"""Module 3: DOM-Based XSS Indicators (passive static analysis of inline and same-origin JS)."""
from __future__ import annotations

import re
from typing import Any

from .common import AssessmentContext, make_finding

MODULE_ID = "dom_xss"
MODULE_META = {
    "id": MODULE_ID,
    "name": "DOM-Based XSS Indicators",
    "owaspRef": "A03:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Statically inspects inline scripts and fetched same-origin JavaScript for DOM XSS "
        "sources (location.hash, location.search, document.referrer, postMessage) and sinks "
        "(innerHTML, outerHTML, document.write, eval, new Function)."
    ),
    "safetyNote": "Purely passive static inspection; executes no JavaScript.",
}

DOM_SOURCES_RE = re.compile(
    r"\b(location\.hash|location\.search|location\.href|window\.location|document\.URL|"
    r"document\.documentURI|document\.referrer|document\.cookie|window\.name|event\.data)\b"
)
DOM_SINKS_RE = re.compile(
    r"\b(innerHTML|outerHTML|document\.write|document\.writeln|insertAdjacentHTML|"
    r"eval\s*\(|new\s+Function\s*\(|dangerouslySetInnerHTML)\b"
)


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    sources_scanned: list[tuple[str, str]] = [
        (f"{ctx.final_url}#inline-{i + 1}", code) for i, code in enumerate(ctx.inline_scripts)
    ] + list(ctx.fetched_scripts)

    csp = ctx.primary_response.get_header("content-security-policy", "")
    has_trusted_types = "require-trusted-types-for" in csp.lower()

    if not sources_scanned:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="No Inline or Same-Origin Scripts Available for DOM Analysis",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence="No inline <script> blocks or same-origin JS assets were available in the fetched response.",
                explanation="DOM XSS analysis requires inspecting client-side JavaScript sources.",
                recommendation="Run static analysis (SAST) against your frontend repository to verify DOM sink safety.",
                detection_method="Passive JS static analysis",
                mode="passive",
            )
        )
        return findings

    co_occurring: list[str] = []
    sink_only: list[str] = []
    for origin, code in sources_scanned:
        found_sources = sorted(set(DOM_SOURCES_RE.findall(code)))
        found_sinks = sorted(set(DOM_SINKS_RE.findall(code)))
        if found_sources and found_sinks:
            co_occurring.append(f"{origin} (sources: {', '.join(found_sources[:3])}; sinks: {', '.join(found_sinks[:3])})")
        elif found_sinks:
            sink_only.append(f"{origin} (sinks: {', '.join(found_sinks[:3])})")

    if co_occurring:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="DOM XSS Source & Sink Co-Occur in Client Script",
                severity="high" if not has_trusted_types else "medium",
                confidence="potential",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence=f"Detected attacker-controllable DOM source(s) alongside dangerous sink(s) in {len(co_occurring)} script(s): {'; '.join(co_occurring[:3])}.",
                explanation="If untrusted URL/referrer/message data flows unescaped into innerHTML, document.write, or eval, DOM-based XSS may be possible.",
                recommendation="Use textContent instead of innerHTML, avoid eval/new Function, sanitize unavoidable HTML with DOMPurify, and enable CSP Trusted Types.",
                detection_method="Static source/sink pattern analysis",
                mode="passive",
            )
        )
    elif sink_only:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Dangerous DOM Sink Pattern Detected",
                severity="low",
                confidence="potential",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence=f"Found DOM sink API(s) in {len(sink_only)} script(s) without an obvious source in the same file: {'; '.join(sink_only[:3])}.",
                explanation="Manual review is needed to confirm whether values passed to these sinks originate from untrusted input.",
                recommendation="Prefer safe DOM APIs (textContent, createElement) and enable Trusted Types where supported.",
                detection_method="Static sink pattern analysis",
                mode="passive",
            )
        )
    else:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="No Common DOM XSS Sinks Found in Scanned Scripts",
                severity="info",
                confidence="confirmed",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence=f"Scanned {len(sources_scanned)} inline/same-origin script(s); none matched innerHTML, outerHTML, document.write, insertAdjacentHTML, eval, or new Function.",
                explanation="Static scanning found no common dangerous DOM sink patterns in the fetched scripts.",
                recommendation="Continue monitoring bundled third-party scripts via SAST in CI.",
                detection_method="Static source/sink pattern analysis",
                mode="passive",
            )
        )

    if not has_trusted_types and (co_occurring or sink_only):
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="CSP Trusted Types Not Enforced",
                severity="info",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence="Content-Security-Policy does not include 'require-trusted-types-for'.",
                explanation="Trusted Types help prevent DOM-based XSS by blocking raw strings from reaching dangerous DOM sinks.",
                recommendation="Evaluate deploying Content-Security-Policy: require-trusted-types-for 'script' in report-only mode first.",
                detection_method="HTTP header inspection",
                mode="passive",
            )
        )

    return findings
