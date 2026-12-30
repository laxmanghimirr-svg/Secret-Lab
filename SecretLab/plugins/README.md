# Secret Lab Plugins Directory

Each subdirectory represents a self-contained Secret Lab plugin with a `plugin.json` manifest:

- `example_cookie_header_check/` — Bundled read-only `scanner_check` example checking `Cross-Origin-Resource-Policy` and `Cross-Origin-Embedder-Policy` headers on already-fetched responses.
- `example_custom_ai_suite/` — Bundled declarative `ai_test_suite` example contributing reproducible indirect prompt injection, excessive agency, and benign control test cases.

Plugins are disabled by default until explicitly enabled in **Plugins & Extensions** (`GET /api/v1/plugins`). Sensitive permissions (`network_outbound`, `filesystem_data`, `external_ai_provider`) always require explicit user approval before enabling.

See `docs/PLUGIN_DEVELOPMENT.md` for full manifest schemas and contributor instructions.
