# Changelog

All notable changes to Secret Lab are documented in this file.

## [2.2.0] — Audit fixes (2026-12-29)

### Security
- Unknown `Host` names are rejected (DNS-rebinding protection). Set `ALLOWED_HOSTS` for custom hostnames.
- `/docs` and `/openapi.json` are off unless `ENABLE_API_DOCS=true`. A `*` entry in `ALLOWED_ORIGINS` is ignored.
- Authentication runs before request bodies are read. The AWS IPv6 metadata address is always blocked.

### Fixed
- JSON export is no longer truncated (previously 1,000 runs/scans, 500 targets).
- Imports up to 64 MB (`PROMPTLAB_MAX_IMPORT_MB`), previously 2 MB.
- Backups made in the same second no longer share a filename. Version strings follow `VERSION`.
- Two Ollama tests no longer depend on port 11434 being free.

### Changed
- Hashed `backend/requirements.lock`; release build keeps the tested `bun.lock` versions; fonts are self-hosted.
- **Docker:** data now lives in a named volume. See docs/INSTALLATION.md to migrate `./data`.

## [2.1.0] — Safer Windows Updates, Scan Diffing, Remediation Checklists & Offline HTML Reports (2026-12-27)

### Added
- **In-place Windows updater (`SecretLab.bat --update [zip_path]`):** Validates the supplied production release ZIP (`SecretLab.bat`, `backend/main.py`, `dist/index.html`) before stopping the server, creates a timestamped backup of `data\` (excluding `backups\`) and `.env`, extracts to a temp folder, updates code/assets, refreshes `dist\` cleanly, and strictly preserves `data\promptlab.sqlite*`, `data\backups\`, `data\.secrets.json`, `.env`, passwords, and custom `plugins\`.
- **Saved target profiles (`scan_targets` table, `/api/v1/scanner/targets`):** Save, reload, and delete reusable website scanner target configurations in one click from `WebsiteScannerPage.tsx`.
- **Scan diffing & regression tracking (`POST /api/v1/scanner/diff`):** Compare any two completed scans to inspect score delta, grade transition, new findings, resolved findings, and persisting findings.
- **Remediation checklists with fix status (`remediation_status` table, `GET /api/v1/remediation`, `PUT /api/v1/remediation/{finding_key}`):** Track `open`, `in_progress`, `fixed`, and `accepted_risk` statuses inline across both `WebsiteScannerPage.tsx` and `SecurityReportsPage.tsx`.
- **Standalone offline HTML report export (`SecurityReportsPage.tsx`):** Download a self-contained, XSS-escaped, print-ready single-file HTML security report with zero external CDN or font requests.

### Changed
- **Schema `2.3.0` (`backend/db.py`):** Purely additive `CREATE TABLE IF NOT EXISTS` migration adding `scan_targets` and `remediation_status` without modifying existing tables or user records.
- **Production bundle splitting (`vite.config.ts`):** Split `react`/`react-dom`, `recharts`, and `lucide-react` into separate cacheable vendor chunks (`vendor-react`, `vendor-recharts`, `vendor-icons`).

## [2.0.0] — Maintenance Workflow, Local Auth & Dual Archives (2026-12-27)

### Added
- **Root `VERSION` file (`2.0.0`):** Single release version identifier checked against `package.json` and `CHANGELOG.md`.
- **Release validator (`scripts/validate_release.py`):** Verifies required files, version & changelog consistency, backend/frontend dependencies, ZIP CRC, `SecretLab.bat` FastAPI target, CRLF endings and block parenthesis safety on Windows scripts, executable bits on `.sh` scripts, `dist/index.html` asset references, and security exclusions.
- **Editable source packager (`scripts/build_source_archive.py`):** Produces `SecretLab-Source.zip` containing the full editable development project while excluding `.env`, secrets, SQLite DBs, logs, PID files, backups, `.venv/`, `node_modules/`, `dist/`, caches, and nested ZIPs.
- **Unified portable Windows launcher (`SecretLab.bat`):** Single user-facing Windows launcher verifying Python/venv/deps (including `slowapi`), optional 5-state Ollama detection, and FastAPI startup (`uvicorn backend.main:app`).
- **Local administrator authentication & sessions (`backend/auth.py`, `src/components/AuthGate.tsx`):** One-time first-launch setup, `scrypt` password hashing, SHA-256 hashed session tokens in SQLite (`schema 2.2.0`), brute-force lockout, and logout/password change.
- **Dual-archive preview routes (`server.ts`):** Added `/api/preview/source-zip` (`SecretLab-Source.zip`) and `/api/preview/production-zip` (`SecretLab-Release.zip`) while keeping `/api/preview/release-zip`.

### Fixed
- Escaped parentheses inside `if (...)` `echo` blocks in `SecretLab.bat` (lines 220, 232, 281).
- Normalized all `.bat`/`.ps1` scripts to CRLF to match `.gitattributes` and enforced CRLF normalization inside `scripts/build_release.py`.
- Switched `express-rate-limit` to named import `{ rateLimit }` in `server.ts` and added preview-only `GET /api/v1/auth/me`.
- Removed obsolete duplicate directory (`secret-lab-one-click/`), uninstall scripts (`uninstall.sh`, `uninstall.bat`), and outdated audit drafts.

## [2.0.1] — Secret Lab Upgrade, Web Checks, Privacy Docs & Verified Installers (draft notes retained)

### Added
- **Passive web security modules (`backend/web_checks/`):** Added `auth_access.py` (login form transport/method, session cookie flags, exposed admin links) and `upload_input.py` (file upload form review, input constraints, verbose error/stack-trace disclosure) — bringing total modular checks to 11.
- **Pre-migration SQLite backup (`backend/db.py`):** Automatically creates a recoverable `data/backups/promptlab-pre-migration-*.sqlite` snapshot before recreating a legacy `test_runs` schema.
- **Cloudflare Pages static download page & docs:** Added `public/download.html`, `wrangler.toml`, `public/_headers`, `public/_redirects`, and `docs/CLOUDFLARE_PAGES.md` (proposed `secret-lab` project name; not registered or deployed).
- **One-command verified installers (`scripts/install-linux.sh`, `scripts/install-windows.ps1`):** OS/arch detection, explicit GitHub repo validation (no invented URLs), HTTPS + SHA-256 verification for `--archive-url`/`-ArchiveUrl`, pre-update SQLite rollback snapshot on failure, and optional local launcher creation.
- **Documentation & developer lab:** Added `SECURITY_REVIEW.md`, `docs/PRIVACY.md`, `docs/SUPPORTED_PLATFORMS.md`, and a standalone `127.0.0.1:8765` CLI runner in `backend/tests/local_vuln_fixture.py`.
- **Automated tests:** Added `backend/tests/test_lifecycle_and_branding.py` and expanded `backend/tests/test_web_checks.py` and `backend/tests/test_release_zip.py`.

### Changed
- Renamed public product branding from PromptLab to **Secret Lab** while preserving internal backward-compatibility identifiers (`PROMPTLAB_*` env vars, `data/promptlab.sqlite`, `data/.promptlab.pid`, and `PromptLab-v2.0.0-release.zip`).

### Fixed
- Removed unused `beautifulsoup4` dependency from `backend/requirements.txt` (code uses Python stdlib `html.parser`).
- Corrected CORS env var reference in `docs/CLOUDFLARE_PAGES.md` (`PROMPTLAB_ALLOWED_ORIGINS` → `ALLOWED_ORIGINS`).

## [2.0.0] — Architecture Expansion, Plugin System & Release Hardening

### Added
- **Permission-gated plugin & extension registry (`backend/plugins.py`)**:
  - Manifest validation under `plugins/<id>/plugin.json` with semver compatibility checks and path-traversal protection.
  - Explicit user approval gate required before enabling any plugin declaring sensitive permissions (`network_outbound`, `filesystem_data`, `external_ai_provider`).
  - Declarative-only HTTP plugin installation (`POST /api/v1/plugins/install`) that rejects executable Python code uploads.
  - Isolated execution error handling with persisted `lastError` state in SQLite.
  - Two bundled example plugins (disabled by default):
    - `plugins/example_cookie_header_check/` (`scanner_check` checking `Cross-Origin-Resource-Policy` and `Cross-Origin-Embedder-Policy`).
    - `plugins/example_custom_ai_suite/` (declarative `ai_test_suite` with `EXT-PI-01`, `EXT-AG-01`, `EXT-CTL-01`).
- **Extensible AI provider adapter layer (`backend/providers.py`)**:
  - `AIProviderAdapter` interface with `OllamaProviderAdapter` as the local-first default (`localOnly: true`, no API key required).
  - `OpenAICompatibleAdapterSlot` reference slot (`enabledByDefault: false`, returns `501 PROVIDER_NOT_ENABLED` unless explicitly extended and approved).
  - Endpoint `GET /api/v1/providers`.
- **Storage backend abstraction (`backend/storage.py`)**:
  - `StorageBackend` Protocol defining the persistence contract while keeping SQLite (`backend/db.py`) as the default local store.
- **Custom SQLite AI test cases**:
  - New `custom_test_cases` table and routes (`GET/POST /api/v1/suite/custom`, `DELETE /api/v1/suite/custom/{case_id}`), merged automatically into `GET /api/v1/suite` and `POST /api/v1/suite/run`.
- **Database diagnostics, online backup, JSON export & transactional import**:
  - Schema version tracking (`schema_meta`, schema `2.1.0`) and `plugin_state` table.
  - `PRAGMA integrity_check` diagnostics (`GET /api/v1/database/status`).
  - Safe online SQLite backup (`POST /api/v1/database/backup`) writing to `data/backups/`.
  - JSON export (`GET /api/v1/database/export`) and transactional import (`POST /api/v1/database/import`).
- **Plugins & Extensions page (`src/pages/PluginsPage.tsx`)** and **Database maintenance controls (`src/pages/SettingsPage.tsx`)**.
- **Lifecycle scripts**: `update.sh`, `update.bat`, `backup.sh`, `restore.sh`, `uninstall.sh`, `uninstall.bat`.
- **Open-source documentation**: `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `RELEASE_NOTES.md`, `docs/INSTALLATION.md`, `docs/PLUGIN_DEVELOPMENT.md`, `docs/API.md`, `docs/SECURITY_MODEL.md`.
- **New backend unit tests**: `backend/tests/test_plugins_and_db.py` (8 tests covering plugin manifest validation, permission gating, blocked `.py` uploads, error isolation, bundled plugins, provider local-first guarantees, custom test cases, DB diagnostics/backup/export/import, and safe regex evaluation).

### Changed
- **Configurable resource limits (`backend/config.py` & `backend/main.py`)**: Replaced tight hardcoded caps with environment-configurable bounded limits (`PROMPTLAB_MAX_QUERY_LIMIT`, `PROMPTLAB_MAX_COMPARE_MODELS`, `PROMPTLAB_MAX_SCAN_PAGES`, `PROMPTLAB_MAX_SCAN_REQUESTS`, and relaxed Pydantic bounds).
- **Scanner hook (`backend/scanner.py`)**: Wired enabled `scanner_check` plugins into `run_authorized_scan_sync()` with error isolation prior to score/grade calculation.
- **API explorer reference (`src/data/sampleData.ts`)**: Added plugin, provider, custom suite, and database maintenance endpoints.

### Fixed
- **Unsafe custom regex handling (`backend/evaluator.py`)**: Caught `re.error` and enforced a 300-character length guard on custom `must_not_match` and `must_match` regex patterns, returning `inconclusive` instead of raising an unhandled exception.
- **Ollama SSRF hardening (`backend/ollama_client.py`)**: Unwraps IPv4-mapped IPv6 addresses and unconditionally blocks `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `metadata`, `metadata.google.internal`, `*.internal`, link-local, unspecified (`0.0.0.0`), and multicast addresses even when `ALLOW_REMOTE_OLLAMA=true`.
- **Model tag validation (`backend/main.py`)**: Tightened `MODEL_PATTERN` and rejected `..` and whitespace via `_validate_model_tag()`.
- **CSV formula neutralization (`src/components/StatusText.tsx`)**: Escaped leading formula characters across CSV exports.
- **Container & release hygiene**: Added `.dockerignore`, multi-stage non-root `Dockerfile`, localhost-only `docker-compose.yml`, clean `bun.lock` (`"name": "promptlab"`), and Vite `/api` dev proxy (`vite.config.ts`).

### Security
- Sensitive plugin permissions never auto-approve.
- HTTP plugin installation strictly forbids executable `.py` code uploads.
- Bundled plugins cannot be deleted over HTTP.
- Database backups and restores stay confined to `data/backups/` inside the project directory.


## Updated GitHub-ready bundle (2026-12-30)

- Restored the complete hardware module and handled `OSError` when checking protected Ollama model directories.
- Added automatic Bun installation on supported Linux/macOS paths when a frontend rebuild is required.
- Included the supplied SecretLab blood-splash logo as `assets/secretlab-blood-splash-logo.png` while retaining the existing banner.
- Updated installation and capability documentation, including the web assessment runner and Ollama consent behavior.
- Kept the application source version at 2.2.0; this bundle does not claim a new application release version.
