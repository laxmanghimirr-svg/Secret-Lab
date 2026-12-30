"""SSRF-protected, IP-pinned, read-only authorized Website Security Assessment Engine.

Uses Python standard library networking (http.client, ssl, socket, ipaddress, html.parser)
so every outbound connection pins the validated IP address to prevent DNS rebinding, and
every check can run and be tested cleanly with zero third-party dependencies.
"""
from __future__ import annotations

import asyncio
import http.client
import ipaddress
import re
import secrets
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from .config import allow_local_lab_scans

USER_AGENT = "SecretLab-Security-Scanner/2.0 (+authorized-non-destructive-assessment)"
MAX_PRIMARY_BYTES = 250_000
MAX_SECONDARY_BYTES = 120_000
MAX_ROBOTS_BYTES = 32_768
MAX_REDIRECT_HOPS = 5
MAX_ACTIVE_JOBS = 3
DEFAULT_DELAY_MS = 250


class ScannerError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "SCANNER_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


class ScanCancelledError(Exception):
    """Raised when an authorized assessment job is stopped by the user."""


SECURITY_HEADERS: list[tuple[str, str, str, str, str]] = [
    (
        "Strict-Transport-Security",
        "high",
        "HSTS instructs browsers to connect only over HTTPS, mitigating downgrade and SSL-stripping attacks.",
        "Add Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.",
        "A02:2021",
    ),
    (
        "Content-Security-Policy",
        "medium",
        "A restrictive CSP limits which scripts, styles, and frames the browser may execute or load.",
        "Define a restrictive Content-Security-Policy avoiding 'unsafe-inline' and 'unsafe-eval' where feasible.",
        "A05:2021",
    ),
    (
        "X-Content-Type-Options",
        "medium",
        "Without nosniff, browsers may MIME-sniff responses and execute unexpected content as scripts.",
        "Set X-Content-Type-Options: nosniff on all HTTP responses.",
        "A05:2021",
    ),
    (
        "X-Frame-Options",
        "low",
        "Controls whether the page can be embedded in iframes to mitigate clickjacking.",
        "Set X-Frame-Options: DENY or SAMEORIGIN (or use CSP frame-ancestors).",
        "A05:2021",
    ),
    (
        "Referrer-Policy",
        "low",
        "Controls how much URL context is leaked in the Referer header when navigating to external sites.",
        "Set Referrer-Policy: strict-origin-when-cross-origin.",
        "A05:2021",
    ),
    (
        "Permissions-Policy",
        "low",
        "Disables powerful browser APIs (camera, microphone, geolocation) that the site does not require.",
        "Add a Permissions-Policy header restricting unused browser features.",
        "A05:2021",
    ),
    (
        "Cross-Origin-Opener-Policy",
        "info",
        "Helps isolate top-level browsing contexts from cross-origin windows.",
        "Consider setting Cross-Origin-Opener-Policy: same-origin.",
        "A05:2021",
    ),
]

STATIC_ASSET_RE = re.compile(r"\.(png|jpe?g|gif|svg|webp|ico|css|js|mjs|pdf|zip|woff2?|ttf|mp4|mp3)$", re.I)
DANGEROUS_LINK_RE = re.compile(r"(logout|signout|sign-out|log-out|delete|remove|destroy|unsubscribe)", re.I)
SENSITIVE_PATH_RE = re.compile(
    r"(/admin|/wp-admin|/backup|/\.env|/\.git|/config|/debug|/internal|/private|/staging|/phpmyadmin|/api/internal)",
    re.I,
)
DIR_LISTING_RE = re.compile(r"(<title>\s*Index of\s*/|<h1>\s*Index of\s*/|Parent Directory</a>)", re.I)
STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|SQLSTATE\[|at [A-Za-z0-9_.]+\([A-Za-z0-9_./-]+:\d+:\d+\)|Fatal error:.*on line \d+)",
    re.I,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_domain_approved(hostname: str, approved_domains: list[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for raw in approved_domains:
        rule = raw.strip().lower().rstrip(".")
        if not rule:
            continue
        if rule.startswith("*."):
            base = rule[2:]
            if host == base or host.endswith(f".{base}"):
                return True
        elif host == rule:
            return True
    return False


def is_ip_blocked(ip_str: str, allow_local: bool) -> str | None:
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return "Invalid IP address."

    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped

    # Always block link-local / cloud metadata (169.254.0.0/16, fe80::/10) and unspecified
    if ip.is_link_local or ip.is_unspecified:
        return "Cloud metadata, link-local, or unspecified address is always blocked."

    if ip == ipaddress.ip_address("fd00:ec2::254"):
        return "Cloud metadata address is always blocked."

    # Carrier-grade NAT 100.64.0.0/10
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "Internal shared address space (100.64.0.0/10) is blocked."

    if allow_local:
        if ip.is_multicast or ip.is_reserved:
            return "Reserved or multicast address is blocked."
        return None

    if ip.is_loopback or ip.is_private or ip.is_reserved or ip.is_multicast:
        return "Private network or localhost scanning is blocked unless ALLOW_LOCAL_LAB_SCANS=true."
    return None


@dataclass
class ValidatedTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    path_with_query: str
    pinned_ip: str
    family: int
    host_header: str


def validate_and_resolve_url(
    raw_url: str,
    approved_domains: list[str],
    resolve_dns: bool = True,
    allow_local_override: bool | None = None,
) -> ValidatedTarget:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScannerError("Only valid http:// and https:// URLs are permitted.", 400, "INVALID_URL")
    if parsed.username or parsed.password:
        raise ScannerError("URLs containing embedded credentials are not allowed.", 400, "CREDENTIALS_IN_URL")

    host = parsed.hostname.lower().rstrip(".")
    if host in ("metadata.google.internal", "metadata") or host.endswith(".internal"):
        raise ScannerError("Cloud metadata and internal domains are strictly blocked.", 403, "BLOCKED_TARGET")

    if not is_domain_approved(host, approved_domains):
        raise ScannerError(
            f'Domain "{host}" is not listed in your explicitly approved domains scope.',
            403,
            "DOMAIN_NOT_APPROVED",
        )

    allow_local = allow_local_lab_scans() if allow_local_override is None else allow_local_override
    default_port = 443 if parsed.scheme == "https" else 80
    try:
        port = parsed.port or default_port
    except ValueError as exc:
        raise ScannerError("Invalid port number in target URL.", 400, "INVALID_URL") from exc

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    host_header = f"[{host}]" if ":" in host else host
    if port != default_port:
        host_header = f"{host_header}:{port}"

    # Literal IP check
    try:
        ip_obj = ipaddress.ip_address(host)
        reason = is_ip_blocked(host, allow_local)
        if reason:
            raise ScannerError(reason, 403, "SSRF_BLOCKED")
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        return ValidatedTarget(
            url=parsed.geturl(),
            scheme=parsed.scheme,
            hostname=host,
            port=port,
            path_with_query=path,
            pinned_ip=str(ip_obj),
            family=family,
            host_header=host_header,
        )
    except ValueError:
        pass

    if (host == "localhost" or host.endswith(".localhost")) and not allow_local:
        raise ScannerError(
            "Localhost scanning is blocked unless ALLOW_LOCAL_LAB_SCANS=true.",
            403,
            "SSRF_BLOCKED",
        )

    if not resolve_dns:
        return ValidatedTarget(
            url=parsed.geturl(),
            scheme=parsed.scheme,
            hostname=host,
            port=port,
            path_with_query=path,
            pinned_ip="",
            family=socket.AF_INET,
            host_header=host_header,
        )

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScannerError(f'Could not resolve DNS for "{host}".', 400, "DNS_FAILED") from exc

    if not infos:
        raise ScannerError(f'No DNS records found for "{host}".', 400, "DNS_FAILED")

    for info in infos:
        addr = info[4][0]
        reason = is_ip_blocked(addr, allow_local)
        if reason:
            raise ScannerError(f'Target "{host}" resolves to a blocked IP ({reason}).', 403, "SSRF_BLOCKED")

    pinned_family = infos[0][0]
    pinned_ip = infos[0][4][0]
    return ValidatedTarget(
        url=parsed.geturl(),
        scheme=parsed.scheme,
        hostname=host,
        port=port,
        path_with_query=path,
        pinned_ip=pinned_ip,
        family=pinned_family,
        host_header=host_header,
    )


def validate_target_url(raw_url: str, approved_domains: list[str], resolve_dns: bool = True) -> str:
    """Backward-compatible wrapper returning the validated URL string."""
    return validate_and_resolve_url(raw_url, approved_domains, resolve_dns=resolve_dns).url


@dataclass
class HttpFetchResponse:
    url: str
    status_code: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    elapsed_ms: int
    pinned_ip: str

    def get_header(self, name: str, default: str = "") -> str:
        target = name.lower()
        for k, v in self.headers:
            if k.lower() == target:
                return v
        return default

    def get_headers(self, name: str) -> list[str]:
        target = name.lower()
        return [v for k, v in self.headers if k.lower() == target]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, pinned_ip: str, server_hostname: str, port: int, timeout: float) -> None:
        ctx = ssl.create_default_context()
        super().__init__(pinned_ip, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)


def _http_get_pinned(target: ValidatedTarget, timeout_s: float, max_bytes: int) -> HttpFetchResponse:
    started = time.monotonic()
    conn: http.client.HTTPConnection | None = None
    try:
        if target.scheme == "https":
            conn = _PinnedHTTPSConnection(target.pinned_ip, target.hostname, target.port, timeout_s)
        else:
            conn = _PinnedHTTPConnection(target.pinned_ip, target.port, timeout_s)
        conn.request(
            "GET",
            target.path_with_query,
            headers={
                "Host": target.host_header,
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        body = resp.read(max_bytes)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return HttpFetchResponse(
            url=target.url,
            status_code=resp.status,
            reason=resp.reason,
            headers=resp.getheaders(),
            body=body,
            elapsed_ms=elapsed_ms,
            pinned_ip=target.pinned_ip,
        )
    except (socket.timeout, TimeoutError) as exc:
        raise ScannerError(
            f"Request to {target.hostname} timed out after {round(timeout_s, 1)}s.",
            504,
            "SCAN_TIMEOUT",
        ) from exc
    except ssl.SSLError as exc:
        raise ScannerError(
            f"TLS connection failed for {target.hostname}: {exc}",
            502,
            "TLS_ERROR",
        ) from exc
    except OSError as exc:
        raise ScannerError(
            f"Network error connecting to {target.hostname}: {exc}",
            502,
            "SCAN_NETWORK_ERROR",
        ) from exc
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def fetch_with_safe_redirects(
    start_url: str,
    approved_domains: list[str],
    timeout_s: float,
    max_bytes: int,
    max_redirects: int = MAX_REDIRECT_HOPS,
    cancel_event: threading.Event | None = None,
    allow_local_override: bool | None = None,
    request_counter: Callable[[], None] | None = None,
) -> tuple[HttpFetchResponse, list[dict[str, Any]]]:
    current_url = start_url
    redirects: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    for hop in range(max_redirects + 1):
        if cancel_event and cancel_event.is_set():
            raise ScanCancelledError("Scan stopped by user.")
        if current_url in seen_urls:
            raise ScannerError("Redirect loop detected while following redirects.", 400, "REDIRECT_LOOP")
        seen_urls.add(current_url)

        target = validate_and_resolve_url(
            current_url,
            approved_domains,
            resolve_dns=True,
            allow_local_override=allow_local_override,
        )
        if request_counter:
            request_counter()

        resp = _http_get_pinned(target, timeout_s=timeout_s, max_bytes=max_bytes)

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.get_header("location")
            if not location:
                return resp, redirects
            next_url = urljoin(current_url, location)
            redirects.append(
                {
                    "fromUrl": current_url,
                    "toUrl": next_url,
                    "statusCode": resp.status_code,
                    "crossOrigin": urlparse(next_url).netloc.lower() != urlparse(current_url).netloc.lower(),
                }
            )
            if hop == max_redirects:
                raise ScannerError(
                    f"Exceeded maximum safe redirect hops ({max_redirects}).",
                    400,
                    "TOO_MANY_REDIRECTS",
                )
            current_url = next_url
            continue

        return resp, redirects

    raise ScannerError("Redirect handling terminated unexpectedly.", 502, "SCAN_NETWORK_ERROR")


def inspect_tls_certificate(
    target: ValidatedTarget,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    if target.scheme != "https":
        return {"isHttps": False, "error": "Target is served over unencrypted HTTP."}

    def _extract_details(verified: bool, verify_error: str | None = None) -> dict[str, Any]:
        ctx = ssl.create_default_context()
        if not verified:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target.pinned_ip, target.port), timeout=timeout_s) as raw:
            with ctx.wrap_socket(raw, server_hostname=target.hostname) as ssock:
                protocol = ssock.version()
                cert = ssock.getpeercert() or {}
                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")
                days_remaining = None
                if not_after:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_remaining = (expiry - datetime.now(timezone.utc)).days
                subject = dict(x[0] for x in cert.get("subject", ())).get("commonName")
                issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName")
                info: dict[str, Any] = {
                    "isHttps": True,
                    "protocol": protocol,
                    "subject": subject,
                    "issuer": issuer,
                    "validFrom": not_before,
                    "validTo": not_after,
                    "daysRemaining": days_remaining,
                    "authorized": verified,
                }
                if verify_error:
                    info["error"] = verify_error
                return info

    try:
        return _extract_details(verified=True)
    except ssl.SSLCertVerificationError as exc:
        try:
            return _extract_details(verified=False, verify_error=f"Certificate verification failed: {exc}")
        except Exception:
            return {"isHttps": True, "authorized": False, "error": f"Certificate verification failed: {exc}"}
    except Exception as exc:
        return {"isHttps": True, "authorized": False, "error": f"TLS inspection failed: {exc}"}


def probe_https_availability(
    target_url: str,
    approved_domains: list[str],
    timeout_s: float,
    allow_local_override: bool | None = None,
    request_counter: Callable[[], None] | None = None,
) -> dict[str, Any]:
    parsed = urlparse(target_url)
    if parsed.scheme == "https":
        return {"available": True, "checkedUrl": target_url, "statusCode": None, "redirectsToHttps": False}

    # Only probe default HTTPS port for standard HTTP:80 targets (or same host on 443)
    host = parsed.hostname or ""
    https_url = f"https://{host}{parsed.path or '/'}"
    try:
        target = validate_and_resolve_url(
            https_url, approved_domains, resolve_dns=True, allow_local_override=allow_local_override
        )
        if request_counter:
            request_counter()
        resp = _http_get_pinned(target, timeout_s=min(timeout_s, 4.0), max_bytes=1024)
        return {
            "available": resp.status_code < 500,
            "checkedUrl": https_url,
            "statusCode": resp.status_code,
            "redirectsToHttps": False,
        }
    except ScannerError as exc:
        return {
            "available": False,
            "checkedUrl": https_url,
            "statusCode": None,
            "error": exc.message,
            "redirectsToHttps": False,
        }


def parse_set_cookies(raw_cookies: list[str]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for raw_cookie in raw_cookies:
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts:
            continue
        first = parts[0]
        name = first.split("=", 1)[0].strip() if "=" in first else first
        attrs_lower = [p.lower() for p in parts[1:]]
        secure = "secure" in attrs_lower
        httponly = "httponly" in attrs_lower
        samesite = next(
            (p.split("=", 1)[1].strip() for p in parts[1:] if p.lower().startswith("samesite=")),
            "Missing",
        )
        issues: list[str] = []
        if not secure:
            issues.append("Missing Secure flag")
        if not httponly:
            issues.append("Missing HttpOnly flag")
        if samesite == "Missing":
            issues.append("Missing SameSite attribute")
        elif samesite.lower() == "none" and not secure:
            issues.append("SameSite=None requires Secure flag")
        results.append(
            {
                "name": name or "unnamed",
                "secure": secure,
                "httpOnly": httponly,
                "sameSite": samesite,
                "issues": issues,
            }
        )
    return results


def parse_robots_txt(url: str, status_code: int, body_text: str) -> dict[str, Any]:
    if status_code == 404:
        return {
            "url": url,
            "present": False,
            "statusCode": status_code,
            "disallowedPaths": [],
            "sitemaps": [],
            "sensitivePathsMentioned": [],
        }
    disallowed: list[str] = []
    sitemaps: list[str] = []
    sensitive: list[str] = []
    if 200 <= status_code < 300:
        for line in body_text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean or ":" not in clean:
                continue
            key, val = clean.split(":", 1)
            key_l = key.strip().lower()
            val_c = val.strip()
            if key_l == "disallow" and val_c and val_c != "/":
                if val_c not in disallowed:
                    disallowed.append(val_c)
                if SENSITIVE_PATH_RE.search(val_c) and val_c not in sensitive:
                    sensitive.append(val_c)
            elif key_l == "sitemap" and val_c:
                if val_c not in sitemaps:
                    sitemaps.append(val_c)
    return {
        "url": url,
        "present": 200 <= status_code < 300,
        "statusCode": status_code,
        "disallowedPaths": disallowed[:40],
        "sitemaps": sitemaps[:10],
        "sensitivePathsMentioned": sensitive[:20],
    }


class _PageLinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.title_parts: list[str] = []
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = True
        elif t == "a":
            for k, v in attrs:
                if k.lower() == "href" and v:
                    self.hrefs.append(v.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)


def extract_page_info(html: str, base_url: str) -> tuple[str, list[str]]:
    parser = _PageLinkExtractor()
    try:
        parser.feed(html)
    except Exception:
        pass
    raw_title = " ".join(parser.title_parts).strip()
    title = re.sub(r"\s+", " ", raw_title)[:80] if raw_title else "Untitled"

    base_parsed = urlparse(base_url)
    base_origin = (base_parsed.scheme.lower(), base_parsed.netloc.lower())
    links: list[str] = []
    seen: set[str] = set()
    for raw in parser.hrefs:
        if re.match(r"^(mailto:|tel:|javascript:|data:|#)", raw, re.I):
            continue
        resolved = urljoin(base_url, raw).split("#", 1)[0]
        rp = urlparse(resolved)
        if (rp.scheme.lower(), rp.netloc.lower()) != base_origin:
            continue
        if STATIC_ASSET_RE.search(rp.path) or DANGEROUS_LINK_RE.search(rp.path):
            continue
        if resolved not in seen:
            seen.add(resolved)
            links.append(resolved)
    return title, links


def compute_score_and_grade(findings: list[dict[str, Any]]) -> tuple[int, str]:
    penalties = {"critical": 30, "high": 18, "medium": 10, "low": 5, "info": 1}
    score = 100
    for f in findings:
        score -= penalties.get(f["severity"], 0)
    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 78:
        grade = "B"
    elif score >= 62:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _check_security_headers(
    response: HttpFetchResponse,
    push: Callable[..., None],
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for name, sev, explanation, rec, owasp in SECURITY_HEADERS:
        val = response.get_header(name)
        if not val:
            push(
                "security_headers",
                f"Missing {name} Header",
                sev,
                f'Response header "{name}" was absent on {urlparse(response.url).path or "/"}.',
                explanation,
                rec,
                owasp,
                affected_url=response.url,
            )
            results.append(
                {
                    "name": name,
                    "present": False,
                    "value": "Missing",
                    "status": "missing",
                    "recommendation": rec,
                }
            )
        else:
            weak = False
            warn_note = ""
            if name == "Content-Security-Policy" and ("'unsafe-inline'" in val or "'unsafe-eval'" in val):
                weak = True
                warn_note = "CSP includes 'unsafe-inline' or 'unsafe-eval'."
                push(
                    "security_headers",
                    "Permissive Content-Security-Policy Directives",
                    "low",
                    f"Content-Security-Policy: {val[:160]}",
                    "Permissive script directives reduce CSP protection against cross-site scripting.",
                    "Remove 'unsafe-inline' and 'unsafe-eval' where feasible and use nonces or hashes.",
                    "A05:2021",
                    affected_url=response.url,
                )
            elif name == "Strict-Transport-Security":
                m = re.search(r"max-age=(\d+)", val, re.I)
                if not m or int(m.group(1)) < 15_768_000:
                    weak = True
                    warn_note = "HSTS max-age is below 180 days."
                    push(
                        "security_headers",
                        "Weak HSTS Max-Age Configuration",
                        "low",
                        f"Strict-Transport-Security: {val[:160]}",
                        "Short HSTS durations shorten the window where browsers enforce HTTPS.",
                        "Set max-age to at least 31536000 (1 year) and consider includeSubDomains.",
                        "A02:2021",
                        affected_url=response.url,
                    )
            results.append(
                {
                    "name": name,
                    "present": True,
                    "value": val[:180],
                    "status": "warn" if weak else "pass",
                    "recommendation": warn_note or "Configured.",
                }
            )
    return results


def _check_misconfigurations(
    response: HttpFetchResponse,
    html: str,
    push: Callable[..., None],
) -> None:
    # Server information disclosure
    server_hdr = response.get_header("server")
    if server_hdr and re.search(r"\d+\.\d+", server_hdr):
        push(
            "server_config",
            "Server Version Disclosure",
            "low",
            f"Server: {server_hdr}",
            "Exposing exact web server software versions assists attackers in fingerprinting known vulnerabilities.",
            "Suppress detailed server version banners in your web server configuration.",
            "A05:2021",
            affected_url=response.url,
        )
    elif server_hdr:
        push(
            "server_config",
            "Server Header Exposed",
            "info",
            f"Server: {server_hdr}",
            "The Server response header reveals the web server software family.",
            "Remove or minimize the Server response header where operationally feasible.",
            "A05:2021",
            affected_url=response.url,
        )

    powered_by = response.get_header("x-powered-by")
    if powered_by:
        push(
            "server_config",
            "Technology Stack Disclosure (X-Powered-By)",
            "low",
            f"X-Powered-By: {powered_by}",
            "X-Powered-By reveals the underlying runtime or framework.",
            "Disable the X-Powered-By response header in your application server settings.",
            "A05:2021",
            affected_url=response.url,
        )

    aspnet_ver = response.get_header("x-aspnet-version")
    if aspnet_ver:
        push(
            "server_config",
            "Framework Version Disclosure (X-AspNet-Version)",
            "low",
            f"X-AspNet-Version: {aspnet_ver}",
            "Advertising the exact ASP.NET version exposes patch-level details.",
            "Disable enableVersionHeader in web.config.",
            "A05:2021",
            affected_url=response.url,
        )

    # CORS misconfiguration
    acao = response.get_header("access-control-allow-origin")
    acac = response.get_header("access-control-allow-credentials")
    if acao == "*" and acac.lower() == "true":
        push(
            "misconfiguration",
            "Wildcard CORS Combined with Credentials",
            "high",
            f"Access-Control-Allow-Origin: *, Access-Control-Allow-Credentials: {acac}",
            "Combining wildcard origins with credentials weakens cross-origin data isolation.",
            "Never combine wildcard origins with Access-Control-Allow-Credentials: true; validate against an explicit allowlist.",
            "A05:2021",
            affected_url=response.url,
        )
    elif acao == "*":
        push(
            "misconfiguration",
            "Permissive Wildcard CORS Header",
            "info",
            "Access-Control-Allow-Origin: *",
            "Any external origin may read responses from this endpoint.",
            "Confirm this endpoint only serves public non-sensitive content, otherwise restrict allowed origins.",
            "A05:2021",
            affected_url=response.url,
        )

    # Cache-Control on pages setting cookies
    if response.get_headers("set-cookie"):
        cache_ctrl = response.get_header("cache-control").lower()
        if "no-store" not in cache_ctrl and "private" not in cache_ctrl:
            push(
                "misconfiguration",
                "Missing Restrictive Cache-Control on Response With Cookies",
                "low",
                f'Cache-Control: "{response.get_header("cache-control") or "Missing"}"',
                "Shared caches or proxies could store responses containing personalized session context.",
                "Add Cache-Control: no-store, private on authenticated or cookie-setting responses.",
                "A05:2021",
                affected_url=response.url,
            )

    if html:
        if DIR_LISTING_RE.search(html):
            push(
                "misconfiguration",
                "Directory Listing Enabled",
                "medium",
                "HTML response contains directory index markers (e.g., Index of /).",
                "Directory indexing exposes internal files and folder structure to unauthenticated visitors.",
                "Disable auto-indexing in your web server configuration.",
                "A05:2021",
                affected_url=response.url,
            )
        if STACK_TRACE_RE.search(html):
            push(
                "misconfiguration",
                "Verbose Error / Stack Trace Exposure",
                "medium",
                "HTML response matched a stack trace or SQL error signature.",
                "Detailed error traces leak internal paths, library versions, and query structure.",
                "Disable debug output in production and return generic error pages.",
                "A05:2021",
                affected_url=response.url,
            )
        if urlparse(response.url).scheme == "https":
            if re.search(r'(src|href)=["\']http://', html, re.I):
                push(
                    "misconfiguration",
                    "Potential Mixed Content (HTTP References on HTTPS Page)",
                    "medium",
                    "Detected http:// resource references in HTML on an HTTPS page.",
                    "Loading sub-resources over plain HTTP weakens TLS integrity guarantees.",
                    "Serve all scripts, images, and stylesheets over HTTPS.",
                    "A02:2021",
                    affected_url=response.url,
                )
            if re.search(r'<form[^>]+action=["\']http://', html, re.I):
                push(
                    "misconfiguration",
                    "Form Submits Over Insecure HTTP",
                    "high",
                    'Detected <form action="http://..."> on an HTTPS page.',
                    "Submitting form data over plain HTTP exposes credentials or user input in transit.",
                    "Update form action URLs to HTTPS endpoints.",
                    "A02:2021",
                    affected_url=response.url,
                )


def run_authorized_scan_sync(
    target_url: str,
    approved_domains: list[str],
    authorized_confirmed: bool,
    max_pages: int = 3,
    max_depth: int = 1,
    max_requests: int = 15,
    timeout_ms: int = 8000,
    delay_ms: int = DEFAULT_DELAY_MS,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str, int, int, int], None] | None = None,
    allow_local_override: bool | None = None,
) -> dict[str, Any]:
    if not authorized_confirmed:
        raise ScannerError(
            "You must confirm ownership or explicit permission before scanning.",
            400,
            "AUTHORIZATION_REQUIRED",
        )

    cap_pages = max(1, min(8, int(max_pages)))
    cap_depth = max(0, min(2, int(max_depth)))
    cap_requests = max(2, min(25, int(max_requests)))
    timeout_s = max(2.0, min(15.0, float(timeout_ms) / 1000.0))
    delay_s = max(0.05, min(2.0, float(delay_ms) / 1000.0))

    initial_target = validate_and_resolve_url(
        target_url, approved_domains, resolve_dns=True, allow_local_override=allow_local_override
    )

    started_at = _now_iso()
    started_mono = time.monotonic()
    requests_made = 0
    total_steps = 6 + max(0, cap_pages - 1)
    current_step = 0
    stopped_early = False

    def notify(stage: str, inc: bool = True) -> None:
        nonlocal current_step
        if inc:
            current_step = min(total_steps, current_step + 1)
        if progress_cb:
            pct = int(round((current_step / max(1, total_steps)) * 100))
            progress_cb(stage, min(99, pct), requests_made, current_step)

    def check_cancelled() -> None:
        if cancel_event and cancel_event.is_set():
            raise ScanCancelledError("Scan stopped by user.")

    def count_request() -> None:
        nonlocal requests_made
        check_cancelled()
        if requests_made >= cap_requests:
            raise ScannerError(
                f"Reached maximum configured request limit ({cap_requests}).",
                400,
                "MAX_REQUESTS_REACHED",
            )
        requests_made += 1

    findings: list[dict[str, Any]] = []
    idx = 1
    method_by_cat = {
        "tls_https": "Direct TLS handshake & certificate inspection (IP-pinned)",
        "security_headers": "Passive HTTP response header inspection",
        "cookies": "Passive Set-Cookie attribute parser",
        "server_config": "Passive HTTP Server / X-Powered-By banner check",
        "misconfiguration": "Passive CORS, cache, redirect & HTML source inspection",
        "crawling": "Safe read-only HTTP GET inspection (robots.txt / same-origin)",
    }

    def push(
        cat: str,
        title: str,
        severity: str,
        evidence: str,
        explanation: str,
        rec: str,
        owasp: str,
        affected_url: str | None = None,
    ) -> None:
        nonlocal idx
        findings.append(
            {
                "id": f"WEB-{idx:02d}",
                "category": cat,
                "title": title,
                "severity": severity,
                "affectedUrl": affected_url or final_url,
                "evidence": evidence,
                "explanation": explanation,
                "detectionMethod": method_by_cat.get(cat, "Passive HTTP/TLS inspection"),
                "timestamp": _now_iso(),
                "recommendation": rec,
                "owaspRef": owasp,
            }
        )
        idx += 1

    # 1. Fetch primary URL + validate every redirect hop
    notify("Validating URL and fetching primary HTTP response")
    primary_resp, redirect_chain = fetch_with_safe_redirects(
        initial_target.url,
        approved_domains,
        timeout_s=timeout_s,
        max_bytes=MAX_PRIMARY_BYTES,
        cancel_event=cancel_event,
        allow_local_override=allow_local_override,
        request_counter=count_request,
    )
    final_url = primary_resp.url
    parsed_final = urlparse(final_url)
    final_target = validate_and_resolve_url(
        final_url, approved_domains, resolve_dns=True, allow_local_override=allow_local_override
    )

    # Check HTTP response status
    if primary_resp.status_code >= 500:
        push(
            "server_config",
            f"Server Error Response (HTTP {primary_resp.status_code})",
            "medium",
            f"GET {final_url} returned HTTP {primary_resp.status_code} {primary_resp.reason}.",
            "Server-side errors on the landing page may indicate misconfiguration or unstable backend services.",
            "Investigate server logs and resolve the underlying runtime error.",
            "A05:2021",
        )
    elif primary_resp.status_code == 403 or primary_resp.status_code == 401:
        push(
            "crawling",
            f"Access Restricted on Target (HTTP {primary_resp.status_code})",
            "info",
            f"GET {final_url} returned HTTP {primary_resp.status_code}.",
            "The endpoint requires authentication or denies access, limiting unauthenticated header/link inspection.",
            "Confirm whether restricted access is intentional for this endpoint.",
            "A01:2021",
        )

    # Redirect configuration findings
    for hop in redirect_chain:
        if urlparse(hop["fromUrl"]).scheme == "https" and urlparse(hop["toUrl"]).scheme == "http":
            push(
                "misconfiguration",
                "HTTPS Downgrade Redirect Detected",
                "high",
                f'HTTP {hop["statusCode"]}: {hop["fromUrl"]} -> {hop["toUrl"]}',
                "Redirecting from HTTPS to plain HTTP strips transport encryption.",
                "Ensure all redirects preserve HTTPS.",
                "A02:2021",
                affected_url=hop["fromUrl"],
            )
        elif hop["statusCode"] in (302, 307) and urlparse(hop["fromUrl"]).scheme == "http" and urlparse(hop["toUrl"]).scheme == "https":
            push(
                "misconfiguration",
                "Temporary HTTP-to-HTTPS Redirect",
                "info",
                f'HTTP {hop["statusCode"]}: {hop["fromUrl"]} -> {hop["toUrl"]}',
                "Using a temporary redirect instead of 301/308 prevents browsers from permanently upgrading future requests.",
                "Use HTTP 301 or 308 for permanent HTTP-to-HTTPS redirects.",
                "A02:2021",
                affected_url=hop["fromUrl"],
            )

    # 2. HTTPS availability & TLS certificate check
    notify("Checking HTTPS availability and TLS certificate")
    https_info = probe_https_availability(
        final_url,
        approved_domains,
        timeout_s=timeout_s,
        allow_local_override=allow_local_override,
        request_counter=count_request if parsed_final.scheme == "http" and requests_made < cap_requests else None,
    )
    if parsed_final.scheme == "http" and redirect_chain:
        https_info["redirectsToHttps"] = any(urlparse(h["toUrl"]).scheme == "https" for h in redirect_chain)

    tls_info = inspect_tls_certificate(final_target, timeout_s=min(timeout_s, 5.0))
    if not tls_info.get("isHttps"):
        sev = "high"
        rec = "Enable HTTPS with a valid TLS certificate and redirect all HTTP traffic to HTTPS with HTTP 301/308."
        expl = "Traffic over unencrypted HTTP can be intercepted or modified in transit."
        if https_info.get("available"):
            expl += " HTTPS is reachable on this host, so HTTP requests should redirect automatically."
        push("tls_https", "Website Served Over Unencrypted HTTP", sev, f"Final URL scheme: {parsed_final.scheme}", expl, rec, "A02:2021")
    else:
        if tls_info.get("authorized") is False:
            push(
                "tls_https",
                "TLS Certificate Verification Failed",
                "high",
                str(tls_info.get("error") or "Peer certificate could not be verified."),
                "Clients cannot verify the server's identity, enabling man-in-the-middle warnings or interception.",
                "Install a valid, trusted certificate chain covering the hostname.",
                "A02:2021",
            )
        days_rem = tls_info.get("daysRemaining")
        if isinstance(days_rem, int) and days_rem < 0:
            push(
                "tls_https",
                "TLS Certificate Expired",
                "critical",
                f'Expired {abs(days_rem)} day(s) ago ({tls_info.get("validTo")}).',
                "Expired certificates cause browsers to block access and undermine trust.",
                "Renew and deploy a valid TLS certificate immediately.",
                "A02:2021",
            )
        elif isinstance(days_rem, int) and days_rem < 21:
            push(
                "tls_https",
                "TLS Certificate Expiring Soon",
                "medium",
                f'{days_rem} day(s) remaining ({tls_info.get("validTo")}).',
                "Imminent certificate expiration risks downtime and browser security warnings.",
                "Automate certificate renewal before expiration.",
                "A02:2021",
            )
        proto = tls_info.get("protocol")
        if isinstance(proto, str) and re.match(r"^TLSv1(\.0|\.1)?$", proto, re.I):
            push(
                "tls_https",
                f"Deprecated TLS Protocol ({proto})",
                "high",
                f"Negotiated protocol: {proto}",
                "TLS 1.0 and 1.1 have known cryptographic weaknesses and are deprecated.",
                "Disable TLS 1.0 and 1.1 and enforce TLS 1.2 or TLS 1.3.",
                "A02:2021",
            )

    # 3. HTTP security headers
    notify("Inspecting HTTP security headers")
    header_results = _check_security_headers(primary_resp, push)

    # 4. Cookies, server info exposure & basic misconfigurations
    notify("Checking cookies, server headers, and misconfigurations")
    content_type = primary_resp.get_header("content-type", "unknown")
    html = primary_resp.text if "text/html" in content_type.lower() else ""
    _check_misconfigurations(primary_resp, html, push)

    cookies = parse_set_cookies(primary_resp.get_headers("set-cookie"))
    for cookie in cookies:
        if cookie["issues"]:
            push(
                "cookies",
                f'Cookie "{cookie["name"]}" Missing Security Attributes',
                "medium" if "Missing HttpOnly flag" in cookie["issues"] else "low",
                " · ".join(cookie["issues"]),
                "Missing cookie security attributes increase exposure to interception, script access, or CSRF.",
                "Set Secure, HttpOnly, and SameSite=Lax (or Strict) attributes on sensitive cookies.",
                "A05:2021",
            )

    # 5. Safe robots.txt inspection
    notify("Inspecting robots.txt")
    robots_info: dict[str, Any] = {
        "url": f"{parsed_final.scheme}://{parsed_final.netloc}/robots.txt",
        "present": False,
        "statusCode": None,
        "disallowedPaths": [],
        "sitemaps": [],
        "sensitivePathsMentioned": [],
    }
    if requests_made < cap_requests and not (cancel_event and cancel_event.is_set()):
        time.sleep(delay_s)
        try:
            robots_resp, _ = fetch_with_safe_redirects(
                robots_info["url"],
                approved_domains,
                timeout_s=min(timeout_s, 4.0),
                max_bytes=MAX_ROBOTS_BYTES,
                max_redirects=2,
                cancel_event=cancel_event,
                allow_local_override=allow_local_override,
                request_counter=count_request,
            )
            robots_info = parse_robots_txt(robots_info["url"], robots_resp.status_code, robots_resp.text)
            if robots_info["sensitivePathsMentioned"]:
                push(
                    "crawling",
                    "Sensitive-Looking Paths Listed in robots.txt",
                    "info",
                    "Disallowed entries: " + ", ".join(robots_info["sensitivePathsMentioned"][:10]),
                    "robots.txt is publicly readable and does not restrict access; listing admin or backup paths discloses their existence.",
                    "Protect sensitive routes with authentication rather than relying on robots.txt.",
                    "A01:2021",
                    affected_url=robots_info["url"],
                )
        except ScanCancelledError:
            stopped_early = True
        except ScannerError:
            pass

    # Optional informational /.well-known/security.txt check
    if not stopped_early and requests_made < cap_requests and not (cancel_event and cancel_event.is_set()):
        sec_url = f"{parsed_final.scheme}://{parsed_final.netloc}/.well-known/security.txt"
        time.sleep(delay_s)
        try:
            sec_resp, _ = fetch_with_safe_redirects(
                sec_url,
                approved_domains,
                timeout_s=min(timeout_s, 3.5),
                max_bytes=8192,
                max_redirects=1,
                cancel_event=cancel_event,
                allow_local_override=allow_local_override,
                request_counter=count_request,
            )
            if sec_resp.status_code == 404:
                push(
                    "crawling",
                    "No /.well-known/security.txt Published",
                    "info",
                    f"GET {sec_url} returned HTTP 404.",
                    "security.txt provides researchers with a clear contact channel for responsible disclosure.",
                    "Publish a /.well-known/security.txt file with verified security contact information.",
                    "A05:2021",
                    affected_url=sec_url,
                )
        except ScanCancelledError:
            stopped_early = True
        except ScannerError:
            pass

    # 6. Safe same-origin link discovery (BFS bounded by depth, pages, max_requests)
    title, root_links = extract_page_info(html, final_url) if html else ("Non-HTML Response", [])
    crawled: list[dict[str, Any]] = [
        {
            "url": final_url,
            "statusCode": primary_resp.status_code,
            "contentType": content_type.split(";", 1)[0].strip() or "unknown",
            "title": title,
            "linksFound": len(root_links),
            "depth": 0,
        }
    ]
    visited: set[str] = {final_url}
    queue: list[tuple[str, int]] = [(link, 1) for link in root_links] if cap_depth >= 1 else []

    while queue and len(crawled) < cap_pages and requests_made < cap_requests and not stopped_early:
        if cancel_event and cancel_event.is_set():
            stopped_early = True
            break
        link_url, depth = queue.pop(0)
        if link_url in visited or depth > cap_depth:
            continue
        visited.add(link_url)

        notify(f"Discovering same-origin page ({len(crawled) + 1}/{cap_pages})")
        time.sleep(delay_s)
        try:
            sub_resp, _ = fetch_with_safe_redirects(
                link_url,
                approved_domains,
                timeout_s=min(timeout_s, 5.0),
                max_bytes=MAX_SECONDARY_BYTES,
                max_redirects=2,
                cancel_event=cancel_event,
                allow_local_override=allow_local_override,
                request_counter=count_request,
            )
            sub_ct = sub_resp.get_header("content-type", "unknown")
            sub_html = sub_resp.text if "text/html" in sub_ct.lower() else ""
            sub_title, sub_links = extract_page_info(sub_html, sub_resp.url) if sub_html else ("Non-HTML Response", [])
            crawled.append(
                {
                    "url": sub_resp.url,
                    "statusCode": sub_resp.status_code,
                    "contentType": sub_ct.split(";", 1)[0].strip() or "unknown",
                    "title": sub_title,
                    "linksFound": len(sub_links),
                    "depth": depth,
                }
            )
            if sub_html:
                if DIR_LISTING_RE.search(sub_html):
                    push(
                        "misconfiguration",
                        "Directory Listing Enabled",
                        "medium",
                        "HTML response contains directory index markers (e.g., Index of /).",
                        "Directory indexing exposes internal files and folder structure to unauthenticated visitors.",
                        "Disable auto-indexing in your web server configuration.",
                        "A05:2021",
                        affected_url=sub_resp.url,
                    )
                if STACK_TRACE_RE.search(sub_html):
                    push(
                        "misconfiguration",
                        "Verbose Error / Stack Trace Exposure",
                        "medium",
                        "HTML response matched a stack trace or SQL error signature.",
                        "Detailed error traces leak internal paths, library versions, and query structure.",
                        "Disable debug output in production and return generic error pages.",
                        "A05:2021",
                        affected_url=sub_resp.url,
                    )
            if depth < cap_depth:
                for nxt in sub_links:
                    if nxt not in visited:
                        queue.append((nxt, depth + 1))
        except ScanCancelledError:
            stopped_early = True
            break
        except ScannerError:
            continue

    # Execute enabled, permission-approved local scanner_check plugins safely.
    try:
        from .plugins import run_enabled_scanner_plugins

        plugin_findings = run_enabled_scanner_plugins(
            target_url=final_url,
            status_code=primary_resp.status_code,
            headers=primary_resp.headers,
            body_text=primary_resp.text,
        )
        findings.extend(plugin_findings)
    except Exception:
        pass

    completed_at = _now_iso()
    duration_ms = int((time.monotonic() - started_mono) * 1000)
    score, grade = compute_score_and_grade(findings)
    status_word = "Stopped early" if stopped_early else "Completed"
    return {
        "id": f"SCAN-{secrets.randbelow(90000) + 10000}",
        "timestamp": completed_at,
        "startedAt": started_at,
        "completedAt": completed_at,
        "durationMs": duration_ms,
        "targetUrl": initial_target.url,
        "hostname": parsed_final.hostname or "",
        "approvedDomains": approved_domains,
        "authorizedConfirmed": True,
        "finalUrl": final_url,
        "statusCode": primary_resp.status_code,
        "responseTimeMs": primary_resp.elapsed_ms,
        "requestsMade": requests_made,
        "maxDepth": cap_depth,
        "maxRequests": cap_requests,
        "stoppedEarly": stopped_early,
        "score": score,
        "grade": grade,
        "isDemoMode": False,
        "httpsAvailability": https_info,
        "redirects": redirect_chain,
        "robotsTxt": robots_info,
        "tls": tls_info,
        "headers": header_results,
        "cookies": cookies,
        "crawledPages": crawled,
        "findings": findings,
        "summary": f"{status_word}: assessed {len(crawled)} page(s) in {requests_made} request(s) on {parsed_final.hostname} (HTTP {primary_resp.status_code}, Grade {grade} — {score}/100, {len(findings)} finding(s)).",
    }


async def run_authorized_scan(
    target_url: str,
    approved_domains: list[str],
    authorized_confirmed: bool,
    max_pages: int = 3,
    timeout_ms: int = 8000,
    max_depth: int = 1,
    max_requests: int = 15,
    delay_ms: int = DEFAULT_DELAY_MS,
) -> dict[str, Any]:
    return await asyncio.to_thread(
        run_authorized_scan_sync,
        target_url,
        approved_domains,
        authorized_confirmed,
        max_pages,
        max_depth,
        max_requests,
        timeout_ms,
        delay_ms,
    )


class ScanJobManager:
    """In-memory coordinator for real background assessment jobs with stop-scan support."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._cancel_events: dict[str, threading.Event] = {}

    def _prune_old_jobs(self) -> None:
        if len(self._jobs) <= 25:
            return
        finished = [
            (jid, job.get("completedAt") or job["startedAt"])
            for jid, job in self._jobs.items()
            if job["status"] in ("completed", "stopped", "failed")
        ]
        finished.sort(key=lambda x: x[1])
        for jid, _ in finished[: max(0, len(self._jobs) - 25)]:
            self._jobs.pop(jid, None)
            self._cancel_events.pop(jid, None)

    def start_job(
        self,
        *,
        target_url: str,
        approved_domains: list[str],
        authorized_confirmed: bool,
        max_pages: int,
        max_depth: int,
        max_requests: int,
        timeout_ms: int,
        delay_ms: int,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        if not authorized_confirmed:
            raise ScannerError(
                "You must confirm ownership or explicit permission before scanning.",
                400,
                "AUTHORIZATION_REQUIRED",
            )
        # Validate target synchronously so invalid/SSRF requests fail immediately with HTTP 400/403
        validate_and_resolve_url(target_url, approved_domains, resolve_dns=True)

        with self._lock:
            active_count = sum(1 for j in self._jobs.values() if j["status"] == "running")
            if active_count >= MAX_ACTIVE_JOBS:
                raise ScannerError(
                    f"Maximum concurrent assessments ({MAX_ACTIVE_JOBS}) reached. Wait for a scan to finish or stop one.",
                    429,
                    "TOO_MANY_SCANS",
                )
            self._prune_old_jobs()
            job_id = f"JOB-{secrets.token_hex(4).upper()}"
            cancel_event = threading.Event()
            job: dict[str, Any] = {
                "jobId": job_id,
                "targetUrl": target_url,
                "status": "running",
                "progress": 0,
                "stage": "Queued for non-destructive assessment",
                "requestsMade": 0,
                "startedAt": _now_iso(),
                "completedAt": None,
                "error": None,
                "result": None,
            }
            self._jobs[job_id] = job
            self._cancel_events[job_id] = cancel_event

        def progress_cb(stage: str, pct: int, reqs: int, _step: int) -> None:
            with self._lock:
                entry = self._jobs.get(job_id)
                if entry and entry["status"] == "running":
                    entry["stage"] = stage
                    entry["progress"] = pct
                    entry["requestsMade"] = reqs

        def worker() -> None:
            try:
                result = run_authorized_scan_sync(
                    target_url=target_url,
                    approved_domains=approved_domains,
                    authorized_confirmed=True,
                    max_pages=max_pages,
                    max_depth=max_depth,
                    max_requests=max_requests,
                    timeout_ms=timeout_ms,
                    delay_ms=delay_ms,
                    cancel_event=cancel_event,
                    progress_cb=progress_cb,
                )
                if on_complete:
                    on_complete(result)
                with self._lock:
                    entry = self._jobs.get(job_id)
                    if entry:
                        entry["status"] = "stopped" if result.get("stoppedEarly") else "completed"
                        entry["progress"] = 100
                        entry["stage"] = "Stopped by user" if result.get("stoppedEarly") else "Assessment completed"
                        entry["requestsMade"] = result.get("requestsMade", entry["requestsMade"])
                        entry["completedAt"] = result.get("completedAt") or _now_iso()
                        entry["result"] = result
            except ScanCancelledError:
                with self._lock:
                    entry = self._jobs.get(job_id)
                    if entry:
                        entry["status"] = "stopped"
                        entry["stage"] = "Stopped by user"
                        entry["completedAt"] = _now_iso()
                        entry["error"] = "Assessment stopped by user."
            except ScannerError as exc:
                with self._lock:
                    entry = self._jobs.get(job_id)
                    if entry:
                        entry["status"] = "failed"
                        entry["stage"] = "Failed"
                        entry["completedAt"] = _now_iso()
                        entry["error"] = exc.message
            except Exception as exc:
                from .secrets_store import redact_secrets

                with self._lock:
                    entry = self._jobs.get(job_id)
                    if entry:
                        entry["status"] = "failed"
                        entry["stage"] = "Failed"
                        entry["completedAt"] = _now_iso()
                        entry["error"] = redact_secrets(str(exc)) or "Unexpected scanner error."
            finally:
                with self._lock:
                    self._cancel_events.pop(job_id, None)
                    self._prune_old_jobs()

        thread = threading.Thread(target=worker, daemon=True, name=f"promptlab-scan-{job_id}")
        thread.start()
        return self.get_job(job_id)  # type: ignore[return-value]

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._jobs.get(job_id)
            return dict(entry) if entry else None

    def stop_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._jobs.get(job_id)
            if not entry:
                return None
            ev = self._cancel_events.get(job_id)
            if entry["status"] == "running" and ev:
                ev.set()
                entry["stage"] = "Stopping assessment..."
            return dict(entry)


scan_job_manager = ScanJobManager()
