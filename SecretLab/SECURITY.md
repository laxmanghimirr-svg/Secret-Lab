# Security Policy

## Supported Versions

Secret Lab is distributed as a local-first open-source security assessment console. Security fixes are applied to the latest release on the default branch.

## Reporting a Vulnerability

If you discover a security vulnerability in Secret Lab (for example, an SSRF bypass, path traversal, command injection, or unintended external network access), please report it responsibly:

1. **Do not open a public GitHub issue** containing exploit payloads or private target details.
2. Report the issue privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on the repository where you obtained Secret Lab.
3. Include:
   - Affected file(s) and Secret Lab version/commit.
   - Minimal steps to reproduce against a local test target.
   - Expected vs. actual behavior and potential impact.

## Intended & Authorized Use Only

Secret Lab is strictly a **defensive, authorized assessment tool**.

- Only run the Website Security Scanner against hosts you **own** or have **explicit written authorization** to assess.
- Only evaluate AI models and system prompts you control or are permitted to test.
- Do not use Secret Lab for unauthorized scanning, exploitation, credential attacks, or denial-of-service testing.

## Built-In Safety Controls

| Control | Behavior |
| --- | --- |
| **Localhost-only bind** | FastAPI defaults to `127.0.0.1:8000`, never `0.0.0.0`, unless explicitly overridden. |
| **Zero cloud AI keys** | Connects only to local **Ollama** (`127.0.0.1:11434`). No Gemini, OpenAI, or external LLM calls. |
| **Domain allowlist** | Every website scan requires explicit `authorized_confirmed: true` and an exact/wildcard approved domain match. |
| **SSRF & DNS rebinding protection** | Resolves DNS before connecting, pins the validated IP address, re-validates every redirect hop, and blocks non-HTTP(S) schemes and embedded credentials. |
| **Cloud metadata always blocked** | `169.254.169.254`, `metadata.google.internal`, and `*.internal` are blocked unconditionally, even when `ALLOW_LOCAL_LAB_SCANS=true`. |
| **Private/loopback guard** | `localhost`, `127.0.0.1`, `::1`, and RFC1918 private IPs are blocked by default unless `ALLOW_LOCAL_LAB_SCANS=true` is explicitly set for an isolated local lab. |
| **Read-only scanning** | Uses bounded HTTP `GET` requests with configurable delays, page/depth limits, and rate limits. |
| **Database isolation** | SQLite databases live in `./data/` outside `dist/`, `src/`, and `public/`, and are excluded via `.gitignore`. |
| **Path traversal prevention** | `SQLITE_DB_PATH` and `PROMPTLAB_DATA_DIR` must resolve inside the project root; static SPA serving verifies `is_relative_to(DIST_DIR)`. |
| **HTTP security headers** | Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Permissions-Policy`. |
| **No secret commits** | `.env`, keys, certificates, backups, logs, PID files, and `data/*.sqlite*` are excluded by `.gitignore`. |

## Manual Verification Requirement

Automated criteria evaluations and optional local Ollama remediation summaries are **assistive suggestions only**. Always verify findings manually before reporting or remediating production systems.
