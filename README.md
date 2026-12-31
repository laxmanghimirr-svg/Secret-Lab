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

It combines multiple security assessment tools into one application, focusing on local operation, privacy, and user-controlled testing.

## ✨ Features

- **Website Security Scanner** — Assess website security.
- **HTTP Security Headers Analysis** — Inspect important HTTP security headers.
- **TLS Configuration Assessment** — Evaluate website TLS configurations.
- **Web Security Testing** — Perform supported web security checks.
- **SQL Injection Error Disclosure Checks** — Identify potential database error disclosures.
- **AI Prompt Injection Testing** — Evaluate AI systems against prompt injection attempts.
- **Jailbreak Resistance Evaluation** — Test AI response resistance to jailbreak attempts.
- **Local AI Integration** — Optionally connect locally running Ollama models.
- **Model Comparison** — Compare supported AI model responses.
- **Test History** — Review previous testing activity.
- **Security Reports** — View and manage assessment reports.
- **API Management and Settings** — Configure supported application connections.
- **Local SQLite Database** — Store application data locally.

## 💻 System Requirements

- Windows 11, Windows 10, or Linux.
- Python 3.10 or newer.
- Git.
- Internet connection for initial installation and dependency downloads.
- Bun 1.x (automatically installed by the installer if supported and missing).

**Ollama is optional and is NOT installed automatically.**

## 📦 Installation

SecretLab provides separate one-command installation entry points for Linux and Windows.

### 🐧 Linux Installation

Supported targets: Kali Linux, Ubuntu, Debian, and other Linux distributions, subject to package-manager compatibility.

Open Terminal and run:

```bash
git clone https://github.com/laxmanghimirr-svg/Secret-Lab.git ~/Secret-Lab && cd ~/Secret-Lab/SecretLab && bash install.sh --skip-ollama
```

After installation, start SecretLab:

```bash
./start.sh
```

Open your browser:

**http://127.0.0.1:8000**

To start in the background:

```bash
./start.sh --background --no-browser
```

To stop the application:

```bash
./stop.sh
```

### 🪟 Windows 11 Installation

Open PowerShell and run:

```powershell
git clone https://github.com/laxmanghimirr-svg/Secret-Lab.git "$HOME\Secret-Lab"; cd "$HOME\Secret-Lab\SecretLab"; powershell -ExecutionPolicy Bypass -File .\install.ps1 -SkipOllama
```

After installation, start SecretLab:

```powershell
.\start.ps1
```

Open:

**http://127.0.0.1:8000**

To stop the application, use the project's Windows stop script if provided, or close the terminal running the server.

**Note:** The Windows commands require `install.ps1` and `start.ps1` to be implemented in the `SecretLab` directory before they are available.

### 🔧 Manual Installation

Clone the repository:

```bash
git clone https://github.com/laxmanghimirr-svg/Secret-Lab.git
```

Enter the application directory:

```bash
cd Secret-Lab/SecretLab
```

Linux:

```bash
bash install.sh --skip-ollama
```

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -SkipOllama
```

Start the application using the appropriate operating-system startup script.

## 🤖 Optional Ollama Integration

Ollama is completely optional. It is not required to install or launch the core SecretLab application.

If you want to use local AI models, you can install Ollama separately.

Official website:

https://ollama.com/

Start Ollama:

```bash
ollama serve
```

Download an example model:

```bash
ollama pull qwen2.5:1.5b
```

Default Ollama API address:

```text
http://127.0.0.1:11434
```

Configure the connection through SecretLab's supported API or model settings.

**Important:** SecretLab's core installation does not automatically download or install Ollama or AI models.

## ▶️ Start and Stop

Run commands from the `SecretLab` application directory.

Linux:

Start:

```bash
./start.sh
```

Background:

```bash
./start.sh --background --no-browser
```

Stop:

```bash
./stop.sh
```

Windows PowerShell:

Start:

```powershell
.\start.ps1
```

Stop using the provided Windows stop script, if available.

Application address:

http://127.0.0.1:8000

### Check API Health

```bash
curl -i http://127.0.0.1:8000/api/v1/health
```

A successful response should return HTTP 200 and a JSON response containing:

```json
{
  "status": "ok"
}
```

The exact additional health fields depend on the application implementation.

## 🗑️ Uninstallation

First, stop the application.

Linux:

```bash
cd ~/Secret-Lab/SecretLab
./stop.sh
```

Remove the cloned project:

```bash
rm -rf ~/Secret-Lab
```

Windows PowerShell:

```powershell
Remove-Item -Recurse -Force "$HOME\Secret-Lab"
```

**Important:** Back up your `data/` directory and `.env` file before deleting the project if you want to preserve your database, settings, and reports.

Removing SecretLab does not uninstall separately installed software such as Python, Git, Bun, or Ollama.

## 🔒 Privacy and Security

- Designed for local-first operation.
- Uses a local SQLite database.
- Supports optional local AI integration through Ollama.
- Local Ollama usage does not require a cloud AI API key.
- Keep application files, configuration, and local data protected.
- Only test systems you own or have permission to assess.

## ⚠️ Responsible Use

SecretLab is intended for authorized security testing, research, and educational purposes.

Use it only on websites, systems, and AI services that you own or have explicit permission to test.

Users are responsible for ensuring that all testing complies with applicable laws and policies.

## 📋 Project Information

| Information | Details |
|---|---|
| Project | SecretLab |
| Version | 2.2.0 |
| Platform | Local-first Web & AI Security |
| Backend | Python FastAPI |
| Frontend | React |
| Database | SQLite |
| Local AI Integration | Optional Ollama |
| Operating Systems | Linux and Windows |

## 📄 License

See the repository's `LICENSE` file for licensing terms.

---

<p align="center">

**SecretLab — Explore. Test. Secure.**

</p>
