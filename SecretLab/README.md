# SecretLab — Local-First Web & AI Security Testing

<p align="center"><img src="assets/secretlab-banner.png" width="100%" alt="SecretLab banner"></p>
<p align="center"><img src="assets/secretlab-blood-splash-logo.png" width="78%" alt="SecretLab blood-splash logo"></p>

SecretLab is a local-first React + FastAPI application for authorized website security assessment and AI application evaluation. It stores records locally in SQLite and can optionally use Ollama for local model inference.

## Main capabilities

- Website scanning, HTTP security-header review, and TLS assessment.
- Web assessment runner with modules for API security, authentication/access, CSRF, DNS, XSS, SQL injection error disclosure, SSRF surface, and upload/input checks.
- AI prompt-injection and jailbreak-resistance testing when a supported model/provider is configured.
- Local Ollama integration, model comparison, history, reports, plugins, and settings.

Use only on systems you own or are authorized to test. Findings require human verification.

## Install and run

Linux/macOS: `./install.sh` then `./start.sh`. Stop with `./stop.sh`.
Windows: use the included `SecretLab.bat` launcher; Windows execution has not been verified in the current Linux test environment.

Default URL: `http://127.0.0.1:8000`. Python dependencies are isolated in `.venv`; Bun is bootstrapped by the installer when a frontend build is needed. Ollama is optional for web checks and required for local AI inference.

See the repository-root `README.md` for the complete one-command install guide, data safety, optimization notes, and platform verification caveats.
