"""Module 8: DNS Security Assessment (passive DNS resolution & optional TXT/CAA inspection).

Never fabricates SPF, DMARC, CAA, or DNSSEC records when DNS lookup utilities are unavailable.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import subprocess
from typing import Any

from .common import AssessmentContext, make_finding

MODULE_ID = "dns_security"
MODULE_META = {
    "id": MODULE_ID,
    "name": "DNS Security Assessment",
    "owaspRef": "A05:2021",
    "defaultMode": "passive",
    "supportsActiveOptIn": False,
    "description": (
        "Inspects resolved IPv4/IPv6 addresses for the approved hostname and, when 'dig' is "
        "installed locally, checks TXT (SPF/DMARC) and CAA records."
    ),
    "safetyNote": "Queries only the approved target hostname; reports inconclusive when DNS TXT tools are unavailable.",
}


_ALLOWED_DIG_TYPES = frozenset({"TXT", "CAA", "A", "AAAA"})
_SAFE_DIG_NAME_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")


def _dig_records(name: str, rtype: str) -> list[str] | None:
    if not shutil.which("dig"):
        return None
    cleaned_name = (name or "").strip().rstrip(".")
    cleaned_type = (rtype or "").strip().upper()
    if cleaned_type not in _ALLOWED_DIG_TYPES or not _SAFE_DIG_NAME_RE.match(cleaned_name):
        return None
    try:
        res = subprocess.run(
            ["dig", "+short", "+time=2", "+tries=1", "--", cleaned_name, cleaned_type],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
            shell=False,
        )
        if res.returncode != 0:
            return None
        return [line.strip().strip('"') for line in res.stdout.splitlines() if line.strip()]
    except (OSError, subprocess.SubprocessError):
        return None


def run_check(ctx: AssessmentContext) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    host = ctx.hostname
    if not host:
        return [
            make_finding(
                module=MODULE_ID,
                title="No Hostname Available for DNS Assessment",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence="Target URL did not expose a valid hostname.",
                explanation="DNS checks require a resolved hostname.",
                recommendation="Provide a valid HTTP/HTTPS URL in the approved domain scope.",
                detection_method="DNS lookup validation",
                mode="passive",
            )
        ]

    # Literal IP target — skip TXT/CAA checks honestly
    try:
        ip_obj = ipaddress.ip_address(host)
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="Target Is a Literal IP Address (DNS Records Not Applicable)",
                severity="info",
                confidence="confirmed",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence=f"Target host '{host}' is a literal IPv{ip_obj.version} address ({'loopback' if ip_obj.is_loopback else 'non-loopback'}).",
                explanation="SPF, DMARC, CAA, and DNSSEC checks apply to domain names rather than literal IP addresses.",
                recommendation="Assess DNS security policies using the production domain name when applicable.",
                detection_method="IP literal inspection",
                mode="passive",
            )
        )
        return findings
    except ValueError:
        pass

    # 1. Standard library address resolution (IPv4/IPv6)
    addrs: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addrs = sorted({info[4][0] for info in infos})
    except socket.gaierror as exc:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="DNS Resolution Failed During Assessment",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence=f"socket.getaddrinfo('{host}') failed: {exc}",
                explanation="Unable to retrieve address records for the target hostname.",
                recommendation="Verify local DNS connectivity and domain configuration.",
                detection_method="Python socket.getaddrinfo",
                mode="passive",
            )
        )
        return findings

    has_v4 = any("." in a for a in addrs)
    has_v6 = any(":" in a for a in addrs)
    findings.append(
        make_finding(
            module=MODULE_ID,
            title="Resolved DNS Address Records Verified",
            severity="info",
            confidence="confirmed",
            owasp_ref="A05:2021",
            affected_url=ctx.final_url,
            evidence=f"Host '{host}' resolved to {len(addrs)} unique IP(s) (IPv4: {has_v4}, IPv6: {has_v6}): {', '.join(addrs[:6])}.",
            explanation="Confirms active A/AAAA DNS resolution for the approved target hostname.",
            recommendation="Ensure stale DNS records are removed to prevent subdomain takeover.",
            detection_method="Python socket.getaddrinfo",
            mode="passive",
        )
    )

    # 2. Optional TXT/CAA checks via dig (never fabricate if dig is unavailable)
    if not shutil.which("dig"):
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="SPF / DMARC / CAA Checks Unavailable ('dig' Not Installed)",
                severity="info",
                confidence="inconclusive",
                owasp_ref="A05:2021",
                affected_url=ctx.final_url,
                evidence="The 'dig' CLI utility is not installed in this environment, so TXT (SPF/DMARC) and CAA records were not queried.",
                explanation="Secret Lab reports DNS policy checks as inconclusive instead of fabricating results.",
                recommendation="Install dnsutils/bind-utils (e.g., 'sudo apt install dnsutils') to enable SPF, DMARC, and CAA checks.",
                detection_method="Local DNS utility availability check",
                mode="passive",
            )
        )
        return findings

    txt_records = _dig_records(host, "TXT")
    if txt_records is not None:
        spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
        if not spf:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="No SPF TXT Record Found",
                    severity="low",
                    confidence="confirmed",
                    owasp_ref="A05:2021",
                    affected_url=ctx.final_url,
                    evidence=f"TXT lookup for '{host}' returned {len(txt_records)} record(s), none starting with 'v=spf1'.",
                    explanation="Missing SPF records make it easier for attackers to spoof email from your domain.",
                    recommendation="Publish a restrictive SPF record (e.g., 'v=spf1 -all' if the domain sends no email).",
                    detection_method="dig TXT lookup",
                    mode="passive",
                )
            )
        elif any("+all" in r.lower() for r in spf):
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="Overly Permissive SPF Record (+all)",
                    severity="medium",
                    confidence="confirmed",
                    owasp_ref="A05:2021",
                    affected_url=ctx.final_url,
                    evidence=f"SPF record allows all senders: {spf[0][:200]}",
                    explanation="Using '+all' permits any server worldwide to send email claiming to originate from this domain.",
                    recommendation="Replace '+all' with '~all' or '-all'.",
                    detection_method="dig TXT lookup",
                    mode="passive",
                )
            )

    dmarc_records = _dig_records(f"_dmarc.{host}", "TXT")
    if dmarc_records is not None:
        dmarc = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]
        if not dmarc:
            findings.append(
                make_finding(
                    module=MODULE_ID,
                    title="No DMARC TXT Record Found",
                    severity="low",
                    confidence="confirmed",
                    owasp_ref="A05:2021",
                    affected_url=ctx.final_url,
                    evidence=f"TXT lookup for '_dmarc.{host}' returned no 'v=DMARC1' record.",
                    explanation="Without DMARC, receiving mail servers lack policy guidance for unauthenticated messages.",
                    recommendation="Publish '_dmarc' TXT record starting with 'v=DMARC1; p=quarantine;' or 'p=reject;'.",
                    detection_method="dig TXT lookup",
                    mode="passive",
                )
            )

    caa_records = _dig_records(host, "CAA")
    if caa_records is not None and not caa_records:
        findings.append(
            make_finding(
                module=MODULE_ID,
                title="No CAA Record Published",
                severity="info",
                confidence="confirmed",
                owasp_ref="A02:2021",
                affected_url=ctx.final_url,
                evidence=f"CAA lookup for '{host}' returned no records.",
                explanation="CAA records restrict which Certificate Authorities are authorized to issue TLS certificates for your domain.",
                recommendation="Add a DNS CAA record specifying your approved CA (e.g., letsencrypt.org).",
                detection_method="dig CAA lookup",
                mode="passive",
            )
        )

    return findings
