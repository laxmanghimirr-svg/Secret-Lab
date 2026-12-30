@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ===========================================================================
REM Secret Lab Installer (Windows 10 / Windows 11)
REM Sets up Python venv (.venv), installs backend dependencies, checks required
REM files, builds frontend reproducibly using Bun + bun.lock (canonical package
REM manager), prepares .env + data\, and offers interactive Ollama installation
REM and model download ONLY with explicit user confirmation.
REM ===========================================================================

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
cd /d "%ROOT_DIR%"

set "REBUILD_UI=0"
set "NON_INTERACTIVE=0"
set "SKIP_OLLAMA=0"

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--rebuild-ui" ( set "REBUILD_UI=1" & shift & goto parse_args )
if /I "%~1"=="--rebuild" ( set "REBUILD_UI=1" & shift & goto parse_args )
if /I "%~1"=="--non-interactive" ( set "NON_INTERACTIVE=1" & shift & goto parse_args )
if /I "%~1"=="-y" ( set "NON_INTERACTIVE=1" & shift & goto parse_args )
if /I "%~1"=="--skip-ollama" ( set "SKIP_OLLAMA=1" & shift & goto parse_args )
if /I "%~1"=="-h" ( echo Usage: install.bat [--rebuild-ui] [--non-interactive] [--skip-ollama] & exit /b 0 )
if /I "%~1"=="--help" ( echo Usage: install.bat [--rebuild-ui] [--non-interactive] [--skip-ollama] & exit /b 0 )
echo [Error] Unknown option: %~1
echo Usage: install.bat [--rebuild-ui] [--non-interactive] [--skip-ollama]
exit /b 1
:args_done

echo ==================================================================
echo   Secret Lab Installer (Windows 10 / Windows 11)
echo ==================================================================

echo [1/7] Checking required application files...
set "MISSING=0"
for %%F in (
  "backend\main.py"
  "backend\config.py"
  "backend\db.py"
  "backend\evaluator.py"
  "backend\hardware.py"
  "backend\ollama_client.py"
  "backend\plugins.py"
  "backend\providers.py"
  "backend\scanner.py"
  "backend\storage.py"
  "backend\web_checks\__init__.py"
  "backend\web_checks\common.py"
  "backend\web_checks\runner.py"
  "backend\requirements.txt"
  "data\ai_security_suite.json"
  "package.json"
  "bun.lock"
  ".env.example"
  "index.html"
  "src\main.tsx"
) do (
  if not exist "%%~F" (
    echo   [ERROR] Missing required file: %%~F
    set "MISSING=1"
  )
)
if "!MISSING!"=="1" (
  echo [ERROR] Repository appears incomplete. Re-clone or extract the full archive.
  exit /b 1
)
echo   [OK] All core application files are present.

echo [2/7] Checking Python availability...
set "PYTHON_CMD="
where py >nul 2>nul && py -3 -c "import sys" >nul 2>nul && set "PYTHON_CMD=py -3"
if not defined PYTHON_CMD (
  where python >nul 2>nul && python -c "import sys" >nul 2>nul && set "PYTHON_CMD=python"
)
if not defined PYTHON_CMD (
  echo   [ERROR] Python 3.10+ ^(3.11+ recommended^) is not installed.
  echo   Install from https://www.python.org/downloads/ or run:
  echo     winget install Python.Python.3.11
  exit /b 1
)

for /f "delims=" %%V in ('%PYTHON_CMD% -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"') do set "PY_VER=%%V"
for /f "delims=" %%O in ('%PYTHON_CMD% -c "import sys; print(1 if sys.version_info >= (3, 10) else 0)"') do set "PY_OK=%%O"
echo   [OK] Found %PYTHON_CMD% ^(!PY_VER!^)
if not "!PY_OK!"=="1" (
  echo   [ERROR] Python 3.10+ ^(3.11+ recommended^) is required.
  exit /b 1
)


echo [3/7] Preparing Python virtual environment ^(.venv^)...
if not exist ".venv\Scripts\python.exe" (
  %PYTHON_CMD% -m venv .venv
  if errorlevel 1 (
    echo   [ERROR] Failed to create .venv virtual environment.
    exit /b 1
  )
  echo   [OK] Created .venv
) else (
  echo   [OK] Existing .venv found
)

echo [4/7] Installing Python backend dependencies inside .venv...
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul 2>nul
".venv\Scripts\python.exe" -m pip install -r backend\requirements.lock
if errorlevel 1 (
  echo   [ERROR] Failed to install Python dependencies from backend\requirements.txt.
  exit /b 1
)
echo   [OK] Python dependencies installed inside .venv.

echo [5/7] Preparing local data directory and configuration...
if not exist "data" mkdir "data"
if not exist ".env" (
  copy /Y ".env.example" ".env" >nul
  echo   [OK] Created .env from .env.example ^(localhost-only defaults^).
) else (
  echo   [OK] Existing .env preserved ^(not overwritten^).
)

echo [6/7] Checking production frontend build ^(dist\^) using Bun + bun.lock...
set "UI_READY=0"
set "NEED_UI_BUILD=0"
if not exist "dist\index.html" set "NEED_UI_BUILD=1"
if "!REBUILD_UI!"=="1" set "NEED_UI_BUILD=1"
if "!NEED_UI_BUILD!"=="1" (
  where bun >nul 2>nul
  if errorlevel 1 (
    echo   [ERROR] Bun is not installed and dist\index.html is missing.
    echo   Secret Lab uses Bun ^(with bun.lock^) as its single reproducible frontend package manager.
    echo   Install Bun safely via PowerShell: powershell -c "irm bun.sh/install.ps1 | iex"
    echo   Official docs: https://bun.sh/docs/installation
    echo   After installing Bun, re-run install.bat to build the web interface.
    set "UI_READY=0"
  ) else (
    echo   Installing frontend dependencies reproducibly ^(bun install --frozen-lockfile^)...
    call bun install --frozen-lockfile
    if errorlevel 1 (
      echo   [ERROR] bun install --frozen-lockfile failed.
      exit /b 1
    )
    echo   Building React production bundle into dist\ ^(bun run build^)...
    call bun run build
    if errorlevel 1 (
      echo   [ERROR] Frontend build ^(bun run build^) failed.
      exit /b 1
    )
    if not exist "dist\index.html" (
      echo   [ERROR] Frontend build finished, but dist\index.html is still missing.
      exit /b 1
    )
    set "UI_READY=1"
    echo   [OK] Production frontend built in dist\.
  )
) else (
  set "UI_READY=1"
  echo   [OK] Existing production frontend found at dist\index.html.
)

echo [7/7] Checking Ollama ^(optional for Website Scanner; required for AI tests^)...
if "!SKIP_OLLAMA!"=="1" (
  echo   [INFO] Skipped Ollama check ^(--skip-ollama^).
  goto after_ollama
)
where ollama >nul 2>nul
if errorlevel 1 (
  echo   [NOTICE] Ollama is not installed. Secret Lab can guide you through installing it.
  echo   Official docs: https://docs.ollama.com/
  echo   The Website Scanner works immediately without Ollama.
  echo   Official Windows install options:
  echo     winget install --id Ollama.Ollama -e
  echo     ^(or download from https://ollama.com/download/windows^)
  if "!NON_INTERACTIVE!"=="0" (
    set "INSTALL_OLLAMA="
    set /p "INSTALL_OLLAMA=  Install Ollama now via winget? [y/N]: "
    if /I "!INSTALL_OLLAMA!"=="Y" (
      where winget >nul 2>nul
      if errorlevel 1 (
        echo   [INFO] winget not available. Download Ollama from https://ollama.com/download/windows
      ) else (
        winget install --id Ollama.Ollama -e
      )
    ) else (
      echo   [INFO] Skipped Ollama installation. You can install it later at any time.
    )
  )
)

where ollama >nul 2>nul
if not errorlevel 1 (
  echo   [OK] Ollama CLI detected.
  powershell -NoProfile -Command "try { $r = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/version' -TimeoutSec 2; if ($r.version) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
  if errorlevel 1 (
    echo   [NOTICE] OLLAMA NOT RUNNING — start Ollama from the Start Menu or run: ollama serve
  ) else (
    echo   [OK] Ollama API verified via /api/version on http://127.0.0.1:11434
    if "!NON_INTERACTIVE!"=="0" (
      echo.
      echo   NOTE: Local AI model downloads can be several gigabytes ^(1 GB - 5 GB+^).
      echo   Secret Lab never downloads large models silently.
      echo     1^) qwen2.5:1.5b ^(~1.0 GB — best for 4 GB VMs / low memory^)
      echo     2^) llama3.2:1b  ^(~1.3 GB — lightweight starter^)
      echo     3^) llama3.2:3b  ^(~2.0 GB — fast, 8 GB+ RAM laptops^)
      echo     4^) gemma3:4b    ^(~3.3 GB — lightweight safety evaluation^)
      echo     5^) mistral:7b   ^(~4.1 GB — balanced baseline, 12-16 GB+ RAM^)
      echo     6^) Skip model download for now
      set "MODEL_CHOICE=6"
      set /p "MODEL_CHOICE=  Choose an option [1-6, default 6]: "
      set "SELECTED_MODEL="
      set "MODEL_SIZE="
      if "!MODEL_CHOICE!"=="1" ( set "SELECTED_MODEL=qwen2.5:1.5b" & set "MODEL_SIZE=~1.0 GB" )
      if "!MODEL_CHOICE!"=="2" ( set "SELECTED_MODEL=llama3.2:1b" & set "MODEL_SIZE=~1.3 GB" )
      if "!MODEL_CHOICE!"=="3" ( set "SELECTED_MODEL=llama3.2:3b" & set "MODEL_SIZE=~2.0 GB" )
      if "!MODEL_CHOICE!"=="4" ( set "SELECTED_MODEL=gemma3:4b" & set "MODEL_SIZE=~3.3 GB" )
      if "!MODEL_CHOICE!"=="5" ( set "SELECTED_MODEL=mistral:7b" & set "MODEL_SIZE=~4.1 GB" )
      if defined SELECTED_MODEL (
        set "PULL_CONFIRM="
        set /p "PULL_CONFIRM=  Confirm download of !SELECTED_MODEL! (!MODEL_SIZE!)? [y/N]: "
        if /I "!PULL_CONFIRM!"=="Y" (
          echo   Downloading !SELECTED_MODEL! via Ollama...
          ollama pull !SELECTED_MODEL!
          ollama list | findstr /I "!SELECTED_MODEL!" >nul 2>nul
          if errorlevel 1 (
            echo   [WARNING] Could not confirm !SELECTED_MODEL! in ollama list.
          ) else (
            echo   [OK] Verified model !SELECTED_MODEL! is installed and available.
          )
        ) else (
          echo   [INFO] Cancelled download of !SELECTED_MODEL!.
        )
      ) else (
        echo   [INFO] Skipped model download.
      )
    )
  )
)

:after_ollama
if "!UI_READY!"=="0" (
  echo.
  echo ==================================================================
  echo   Installation INCOMPLETE — frontend build missing ^(dist\index.html^)
  echo   Python backend ^(.venv^) and config are prepared, but Secret Lab
  echo   cannot start in production mode until the React UI is built.
  echo   Install Bun ^(https://bun.sh/docs/installation^), then re-run install.bat
  echo ==================================================================
  endlocal
  exit /b 1
)

if not exist "dist\index.html" (
  echo [ERROR] Installation INCOMPLETE — dist\index.html is missing.
  endlocal
  exit /b 1
)

echo.
echo ==================================================================
echo   Installation complete!
echo   Frontend build:   dist\index.html ^(verified^)
echo   Start Secret Lab:  start.bat
echo   Stop Secret Lab:   stop.bat
echo   Default URL:      http://127.0.0.1:8000
echo   Local data dir:   %ROOT_DIR%\data
echo ==================================================================
endlocal
