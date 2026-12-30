# 🔴 SecretLab

<p align="center">
  <img src="SecretLab/assets/secretlab-blood-splash-logo.png" width="100%" alt="SecretLab Banner">
</p>

<p align="center">
  **A Local-First Web & AI Security Testing Platform**  
  Scan • Test • Analyze • Secure
</p>

---

## 🚀 About SecretLab

SecretLab is a local-first web and AI security testing platform designed to help users assess website security, analyze HTTP and TLS configurations, and evaluate AI systems against prompt-based attacks.

It brings multiple security assessment tools together in one application, with a focus on local operation, privacy, and user-controlled testing.

## ✨ Features

- **Website Security Scanner** — assess website security.
- **HTTP Security Headers Analysis** — inspect important HTTP security headers.
- **TLS Configuration Assessment** — evaluate website TLS configuration.
- **Web Security Testing** — perform supported web security checks.
- **SQL Injection Error Disclosure Checks** — identify potential database error disclosures.
- **AI Prompt Injection Testing** — evaluate AI systems against prompt injection attempts.
- **Jailbreak Resistance Evaluation** — test AI response resistance to jailbreak attempts.
- **Local AI Integration** — connect locally running Ollama models.
- **Model Comparison** — compare supported AI model responses.
- **Test History** — review previous testing activity.
- **Security Reports** — view and manage assessment reports.
- **API Management and Settings** — configure supported application connections.
- **Local SQLite Database** — store application data locally.

## 💻 System Requirements

- Linux, Windows 10/11, or macOS.
- Python 3.10 or newer.
- Git.
- Internet connection for initial installation and dependency downloads.
- Bun 1.x for frontend building. The Linux installer can install Bun if it is missing.
- Ollama is optional and is used for local AI features.

## 📦 Installation

### Linux / Ubuntu / Debian / Kali Linux

Open a terminal and run:

```bash
git clone https://github.com/laxmanghimirr-svg/SecretLab.git ~/SecretLab
```

Enter the actual application folder:

```bash
cd ~/SecretLab/SecretLab-v2.2.0-GitHub-Ready/SecretLab-GitHub-Ready
```

Run the installer:

```bash
./install.sh
```

If you do not want to configure Ollama during installation, use:

```bash
./install.sh --skip-ollama
```

After installation, start SecretLab:

```bash
./start.sh
```

Open SecretLab in your browser:

**http://127.0.0.1:8000**

### Windows 10 / Windows 11

1. Install Python 3.10 or newer and Git.
2. Clone the SecretLab repository.
3. Open the `SecretLab-v2.2.0-GitHub-Ready/SecretLab-GitHub-Ready` application folder.
4. Follow the Windows installation instructions provided with the project, if available.

Windows installation and execution should be verified before being advertised as fully supported.

## 🤖 Ollama — Local AI Integration

Ollama is optional. It allows SecretLab to connect to locally running AI models.

**Step 1 — Install Ollama**

Official website:

https://ollama.com/

**Step 2 — Start Ollama**

```bash
ollama serve
```

**Step 3 — Download a model**

For example:

```bash
ollama pull qwen2.5:1.5b
```

**Step 4 — Connect SecretLab**

Default Ollama address:

```text
http://127.0.0.1:11434
```

Configure the connection in SecretLab's API or model settings.

Model downloads require an internet connection. After downloading, supported models can run locally.

## ▶️ Start and Stop

Run these commands from the application folder:

**Start SecretLab**

```bash
./start.sh
```

**Stop SecretLab**

```bash
./stop.sh
```

Application address:

http://127.0.0.1:8000

## 🗑️ Uninstallation

First, stop SecretLab:

```bash
cd ~/SecretLab/SecretLab-v2.2.0-GitHub-Ready/SecretLab-GitHub-Ready
./stop.sh
```

To remove the entire cloned repository and application:

```bash
rm -rf ~/SecretLab
```

**Important:** Back up your `data/` directory and `.env` file before removing the project if you want to preserve your local database, settings, and reports.

Ollama is installed separately. Removing SecretLab does not uninstall Ollama.

## 🔒 Privacy and Security

- Designed for local-first operation.
- Uses a local SQLite database.
- Supports local AI integration through Ollama.
- Local Ollama usage does not require a cloud AI API key.
- Keep your application and its local data protected.
- Only test systems you own or have permission to assess.

## ⚠️ Responsible Use

SecretLab is intended for authorized security testing, research, and educational purposes.

Use it only on websites, systems, and AI services that you own or have explicit permission to test.

The user is responsible for ensuring that all testing complies with applicable laws and policies.

## 📋 Project Information

| Information | Details |
|---|---|
| Project | SecretLab |
| Version | 2.2.0 |
| Platform | Local-first Web & AI Security |
| Backend | Python FastAPI |
| Frontend | React |
| Database | SQLite |
| Local AI Integration | Ollama |

## 📄 License

See the repository's `LICENSE` file for licensing terms.

---

<p align="center">

**SecretLab — Explore. Test. Secure.**

</p>
