"""Example read-only Secret Lab scanner_check plugin.

Inspects headers from an already-fetched HTTP response (zero outbound network
calls, zero filesystem writes) and returns standard Secret Lab finding dicts.
"""
from __future__ import annotations

from typing import Any


def run_check(context: dict[str, Any]) -> list[dict[str, Any]]:
    headers = {str(k).lower(): str(v) for k, v in (context.get("headers") or {}).items()}
    findings: list[dict[str, Any]] = []

    corp = headers.get("cross-origin-resource-policy", "").strip()
    if not corp:
        findings.append(
            {
                "category": "Plugin · Cross-Origin Isolation",
                "severity": "info",
                "title": "Cross-Origin-Resource-Policy header not set",
                "evidence": f"No Cross-Origin-Resource-Policy header observed on {context.get('targetUrl', 'target')}.",
                "recommendation": "Consider setting Cross-Origin-Resource-Policy: same-origin (or same-site) for sensitive responses.",
                "owaspRef": "A05:2021",
            }
        )

    coep = headers.get("cross-origin-embedder-policy", "").strip()
    if not coep:
        findings.append(
            {
                "category": "Plugin · Cross-Origin Isolation",
                "severity": "info",
                "title": "Cross-Origin-Embedder-Policy header not set",
                "evidence": f"No Cross-Origin-Embedder-Policy header observed on {context.get('targetUrl', 'target')}.",
                "recommendation": "If strong cross-origin isolation is required, evaluate Cross-Origin-Embedder-Policy: require-corp.",
                "owaspRef": "A05:2021",
            }
        )

    return findings
