# Secret Lab v2.0.0 — Release Notes

Secret Lab v2.0.0 is a **local-first, single-origin** open-source AI security evaluation and authorized website assessment console served at `http://127.0.0.1:8000` by Python FastAPI and a pre-built React production bundle.

## Highlights

- **Single authoritative backend in the standalone release**: `PromptLab-v2.0.0-release.zip` ships exclusively with Python FastAPI (`backend/`), pre-built `dist/`, static `data/ai_security_suite.json`, `plugins/`, and zero cloud AI keys or duplicate Node backend files.
- **Permission-gated plugin system**: Extend Secret Lab with declarative AI test suites or read-only local scanner checks. Sensitive permissions (`network_outbound`, `filesystem_data`, `external_ai_provider`) always require explicit user approval before enabling.
- **Bundled example plugins (disabled by default)**:
  - `example_cookie_header_check` (`Cross-Origin-Resource-Policy` & `Cross-Origin-Embedder-Policy` check)
  - `example_custom_ai_suite` (`EXT-PI-01`, `EXT-AG-01`, `EXT-CTL-01`)
- **Custom SQLite test cases**: Create, list, run, and delete custom evaluation cases directly from the **Plugins & Extensions** page.
- **Database diagnostics & backups**: Run `PRAGMA integrity_check`, create online SQLite backups in `data/backups/`, export all records to JSON, or import JSON transactionally from **Settings**.
- **Lifecycle scripts**: Added `update.sh`/`update.bat`, `backup.sh`, `restore.sh`, and `uninstall.sh`/`uninstall.bat` alongside `install.*` and `start.*`/`stop.*`.
- **Configurable limits & safer evaluation**: Removed overly tight hardcoded caps and fixed unhandled regex exceptions in `backend/evaluator.py`.

## Verification Summary (Honest Status)

- **PASS**: Isolated Python venv install of `backend/requirements.txt` (`pip check`: no broken requirements), Python syntax compilation (`compileall`), **`122` passed / `3` skipped / `0` failed** across **`125`** backend unit, integration, and live HTTP tests (including `test_stage10_acceptance.py` and `test_stage6_security_regression.py`), live `uvicorn backend.main:app --host 127.0.0.1 --port 8000` HTTP health and static-block checks, `bash -n` on all 8 `.sh` scripts, TypeScript check (`bun run lint`), Vite production build (`bun run build`), `bun audit` (`0` vulnerabilities across 265 packages), `61` FastAPI `/api/v1/*` routes, and reproducible release ZIP packaging (`scripts/build_release.py` + `test_release_zip.py`).
- **NOT TESTED** (unavailable in this Linux build container): stock `python3 -m venv` with `ensurepip`/`python3-venv` on a clean Debian/Ubuntu host, live Ollama daemon inference (3 skipped tests), live third-party OpenAI-compatible cloud APIs, Docker image build/run, `dig` DNS TXT/CAA lookups, `pip-audit`, Windows execution, macOS execution, and graphical browser screenshots.

## Upgrade Notes

- SQLite schema auto-migrates to `2.1.0` on startup (adds `schema_meta`, `plugin_state`, and `custom_test_cases` without dropping existing records).
- Run `./backup.sh` before upgrading an existing local database.
