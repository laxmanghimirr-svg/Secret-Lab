"""Module 4: SQL Injection Assessment (passive errors + opt-in non-destructive syntax probe).

The active probe appends a single quote to an existing query value and checks for
database error disclosure. It does not attempt authentication bypass, data extraction,
stacked queries, writes, or destructive database operations.
"""
from __future__ import annotations

import re
import secrets
from typing import Any
from urllib.parse import parse_qsl, urlparse

from .common import AssessmentContext, build_url_with_param, make_finding

MODULE_ID = "sql_injection"
MODULE_META = {
    "id": MODULE_ID,
    "name": "SQL Injection Assessment",
    "owaspRef": "A03:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": True,
    "description": (
        "Passively inspects database errors and, with explicit active opt-in, performs a "
        "bounded non-destructive quote/syntax probe on existing query parameters to detect "
        "database error disclosure. No data extraction or database modification."
    ),
    "safetyNote": "Active SQLi check uses a single-quote syntax probe only; no data extraction, writes, or destructive SQL.",
}

SQL_ERROR_RE = re.compile(
    r"(SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|PG::SyntaxError|"
    r"ORA-\d{5}|sqlite3\.OperationalError|Unclosed quotation mark after the character string|"
    r"Microsoft OLE DB Provider for SQL Server|psycopg2\.errors\.|sqlalchemy\.exc\.)",
    re.I,
)


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    match = SQL_ERROR_RE.search(ctx.primary_response.text)
    if match:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Database / SQL Error Signature Exposed in Response",
                severity="high",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence=f"Response body matched database error signature: '{match.group(0)}'.",
                explanation="Raw database error output reveals backend engine details and query structure, and often indicates insufficient error handling around SQL queries.",
                recommendation="Use parameterized queries/prepared statements everywhere and return generic error messages in production.",
                detection_method="Passive database error signature inspection",
                mode="passive",
            )
        )

    parsed = urlparse(ctx.final_url)
    params = parse_qsl(parsed.query, keep_blank_values=False)

    if ctx.can_send_active_marker:
        if not params:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="No Query Parameters for Benign SQL Error Check",
                    severity="info",
                    confidence="inconclusive",
                    owasp_ref="A03:2021",
                    affected_url=ctx.final_url,
                    evidence="Target URL has no query parameters to test with a harmless alphanumeric marker.",
                    explanation="Automated non-destructive checks require in-scope input parameters.",
                    recommendation="Review server-side data-access code to confirm parameterized queries are used consistently.",
                    detection_method="Benign marker error check (opt-in)",
                    mode="benign_marker",
                )
            )
        else:
            for key, original_value in params[:2]:
                if not ctx.can_send_active_marker:
                    break
                # Non-destructive syntax-error probe: append one quote to the existing
                # value. This can reveal verbose SQL errors, but never changes DB state.
                syntax_value = f"{original_value}\u0027"
                syntax_url = build_url_with_param(ctx.final_url, key, syntax_value)
                syntax_resp = ctx.safe_get(syntax_url)
                if syntax_resp is not None:
                    syntax_error = SQL_ERROR_RE.search(syntax_resp.text)
                    if syntax_error:
                        findings.append(
                            make_finding(
                                module=MODULE_ID,
                                title=f"Potential SQL Injection: Database Error After Syntax Probe on '{key}'",
                                severity="medium",
                                confidence="potential",
                                owasp_ref="A03:2021",
                                affected_url=syntax_url,
                                evidence=(f"Appending a single quote to existing query parameter '{key}' "
                                          f"returned HTTP {syntax_resp.status_code} with database error "
                                          f"signature '{syntax_error.group(0)}'. No data was extracted or modified."),
                                explanation="A database parser error triggered by a quote in user-controlled input is strong evidence of unsafe query construction or error disclosure. Confirm the vulnerable code path during a controlled code review.",
                                recommendation=f"Use parameterized queries for '{key}', validate its expected type, and suppress raw database exceptions in responses.",
                                detection_method="Opt-in non-destructive SQL syntax-error probe",
                                mode="active_opt_in",
                            )
                        )
                    elif syntax_resp.status_code >= 500 and ctx.primary_response.status_code < 500:
                        findings.append(
                            make_finding(
                                module=MODULE_ID,
                                title=f"Potential SQL Injection: Server Error After Syntax Probe on '{key}'",
                                severity="medium",
                                confidence="potential",
                                owasp_ref="A03:2021",
                                affected_url=syntax_url,
                                evidence=f"A single-quote syntax probe changed the response from HTTP {ctx.primary_response.status_code} to HTTP {syntax_resp.status_code}; no database error signature was exposed.",
                                explanation="The input caused an unexpected server error. This is an indicator, not proof, of SQL injection.",
                                recommendation=f"Review query construction for '{key}' and use parameterized queries; reproduce safely in a staging environment.",
                                detection_method="Opt-in non-destructive SQL syntax-error probe",
                                mode="active_opt_in",
                            )
                        )
                if not ctx.can_send_active_marker:
                    break
                marker = f"plabval{secrets.token_hex(4)}"
                probe_url = build_url_with_param(ctx.final_url, key, marker)
                resp = ctx.safe_get(probe_url)
                if resp is None:
                    continue
                err_match = SQL_ERROR_RE.search(resp.text)
                if err_match:
                    findings.append(
                        make_finding(
                            module=MODULE_ID,
                            title=f"SQL Error Disclosure Triggered by Benign Input on '{key}'",
                            severity="high",
                            confidence="confirmed",
                            owasp_ref="A03:2021",
                            affected_url=probe_url,
                            evidence=f"Harmless alphanumeric marker '{marker}' in parameter '{key}' returned HTTP {resp.status_code} containing database error signature '{err_match.group(0)}'. No SQL attack payload was sent.",
                            explanation="Triggering a raw SQL error with ordinary alphanumeric input confirms unhandled query error disclosure and signals strong SQL injection risk requiring immediate code review.",
                            recommendation=f"Validate input type for '{key}', enforce parameterized queries, and suppress raw database exceptions in HTTP responses.",
                            detection_method="Benign alphanumeric marker check (opt-in)",
                            mode="benign_marker",
                        )
                    )
                elif resp.status_code >= 500 and ctx.primary_response.status_code < 500:
                    findings.append(
                        make_finding(
                            module=MODULE_ID,
                            title=f"Unexpected HTTP {resp.status_code} on Benign Parameter Input '{key}'",
                            severity="low",
                            confidence="potential",
                            owasp_ref="A05:2021",
                            affected_url=probe_url,
                            evidence=f"Sending harmless marker '{marker}' in '{key}' changed status from HTTP {ctx.primary_response.status_code} to HTTP {resp.status_code} without a SQL error signature.",
                            explanation="Unhandled server errors on unexpected input may indicate weak validation or exception handling.",
                            recommendation=f"Validate '{key}' strictly at the API boundary and return HTTP 400 on invalid input.",
                            detection_method="Benign alphanumeric marker check (opt-in)",
                            mode="benign_marker",
                        )
                    )
    elif not match:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="SQL Injection Status Inconclusive in Passive Mode",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A03:2021",
                affected_url=ctx.final_url,
                evidence="No database error signatures appeared in the passive response. Secret Lab does not run destructive or exploit SQL probes.",
                explanation="Passive scanning cannot prove absence of SQL injection (especially blind SQLi).",
                recommendation="Verify all database access uses parameterized queries and run SAST against backend source code.",
                detection_method="Passive database error signature inspection",
                mode="passive",
            )
        )

    return findings
