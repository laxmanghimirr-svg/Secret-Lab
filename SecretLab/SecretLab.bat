@echo off
setlocal EnableExtensions EnableDelayedExpansion

rem ===========================================================================
rem Secret Lab — Unified Portable Windows Launcher (Windows 10/11)
rem Single entry point for setup, dependency verification, frontend build,
rem 5-state Ollama detection, FastAPI startup, health checks, and management.
rem ===========================================================================

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
cd /d "%SCRIPT_DIR%"

set "APP_HOST=127.0.0.1"
set "APP_PORT=8000"
set "OLLAMA_URL=http://127.0.0.1:11434"
set "DATA_DIR=%SCRIPT_DIR%\data"
set "BACKUP_DIR=%DATA_DIR%\backups"
set "VENV_DIR=%SCRIPT_DIR%\.venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
set "PID_FILE=%DATA_DIR%\.promptlab.pid"
set "SERVER_LOG=%DATA_DIR%\promptlab.log"
set "LAUNCHER_LOG=%DATA_DIR%\secretlab-launcher.log"
set "ENV_FILE=%SCRIPT_DIR%\.env"
set "ENV_EXAMPLE=%SCRIPT_DIR%\.env.example"

set "ACTION=auto"
set "SKIP_OLLAMA=0"
set "NO_BROWSER=0"
set "NON_INTERACTIVE=0"
set "FORCE_REBUILD_UI=0"
set "UPDATE_ZIP="
set "EXIT_CODE=0"

if not exist "%DATA_DIR%" mkdir "%DATA_DIR%" >nul 2>&1
if not exist "%BACKUP_DIR%" mkdir "%BACKUP_DIR%" >nul 2>&1

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--install" (set "ACTION=install" & shift & goto parse_args)
if /I "%~1"=="--start" (set "ACTION=start" & shift & goto parse_args)
if /I "%~1"=="--stop" (set "ACTION=stop" & shift & goto parse_args)
if /I "%~1"=="--restart" (set "ACTION=restart" & shift & goto parse_args)
if /I "%~1"=="--status" (set "ACTION=status" & shift & goto parse_args)
if /I "%~1"=="--rebuild-ui" (set "FORCE_REBUILD_UI=1" & shift & goto parse_args)
if /I "%~1"=="--skip-ollama" (set "SKIP_OLLAMA=1" & shift & goto parse_args)
if /I "%~1"=="--no-browser" (set "NO_BROWSER=1" & shift & goto parse_args)
if /I "%~1"=="--non-interactive" (set "NON_INTERACTIVE=1" & shift & goto parse_args)
if /I "%~1"=="--update" (
    set "ACTION=update"
    if not "%~2"=="" (
        set "NEXT_ARG=%~2"
        if not "!NEXT_ARG:~0,1!"=="-" (
            set "UPDATE_ZIP=%~2"
            shift
        )
    )
    shift
    goto parse_args
)
if /I "%~1"=="--help" goto show_help
if /I "%~1"=="-h" goto show_help
echo [WARN] Unknown option: %~1
shift
goto parse_args

:args_done
call :log "=== SecretLab.bat invoked (action=%ACTION%) ==="

rem Load safe host/port/ollama overrides from existing .env if present
call :load_env_defaults
set "APP_URL=http://%APP_HOST%:%APP_PORT%"

if /I "%ACTION%"=="stop" (
    call :stop_server
    goto end
)
if /I "%ACTION%"=="status" (
    call :show_status
    goto end
)
if /I "%ACTION%"=="restart" (
    call :stop_server
    call :run_setup_and_start
    goto end
)
if /I "%ACTION%"=="install" (
    call :run_install_only
    goto end
)
if /I "%ACTION%"=="start" (
    call :run_setup_and_start
    goto end
)
if /I "%ACTION%"=="update" (
    call :run_update
    goto end
)

rem Default auto mode: if already healthy, offer management menu (or print status)
call :check_health_json
if "!HEALTH_OK!"=="1" (
    echo.
    echo [INFO] Secret Lab is already running at %APP_URL%
    call :log "Secret Lab already healthy at %APP_URL%"
    if "%NON_INTERACTIVE%"=="1" goto end
    call :interactive_menu
    goto end
)

call :run_setup_and_start
goto end

:show_help
echo.
echo Secret Lab — Unified Portable Windows Launcher
echo.
echo Usage: SecretLab.bat [options]
echo.
echo Options:
echo   --install          Prepare .env, Python .venv, dependencies, and frontend build only
echo   --start            Verify environment, start FastAPI backend, check health, open browser
echo   --stop             Stop running Secret Lab backend process
echo   --restart          Stop and restart Secret Lab backend
echo   --status           Show backend, database, and Ollama status
echo   --rebuild-ui       Force frontend production rebuild (bun run build)
echo   --skip-ollama      Skip interactive Ollama detection/start prompt
echo   --no-browser       Do not automatically open the web browser
echo   --non-interactive  Run without interactive prompts or menus
echo   --update [zip]     Safely update from a SecretLab-Release.zip (keeps data and .env)
echo   --help, -h         Show this help message
echo.
goto end

:log
set "LOG_MSG=%~1"
>> "%LAUNCHER_LOG%" echo [%DATE% %TIME%] !LOG_MSG!
exit /b 0

:load_env_defaults
if not exist "%ENV_FILE%" exit /b 0
for /f "usebackq tokens=1,* delims==" %%A in ("%ENV_FILE%") do (
    set "K=%%A"
    set "V=%%B"
    if not "!K!"=="" if not "!K:~0,1!"=="#" (
        set "V=!V:"=!"
        if /I "!K!"=="PROMPTLAB_HOST" if not "!V!"=="" set "APP_HOST=!V!"
        if /I "!K!"=="PROMPTLAB_PORT" if not "!V!"=="" set "APP_PORT=!V!"
        if /I "!K!"=="OLLAMA_BASE_URL" if not "!V!"=="" set "OLLAMA_URL=!V!"
    )
)
exit /b 0

:detect_system
echo.
echo ===========================================================================
echo   Secret Lab — Portable Local-First Security Console
echo ===========================================================================
set "OS_ARCH=%PROCESSOR_ARCHITECTURE%"
if defined PROCESSOR_ARCHITEW6432 set "OS_ARCH=%PROCESSOR_ARCHITEW6432%"
echo [INFO] Folder : %SCRIPT_DIR%
echo [INFO] Arch   : %OS_ARCH%
echo [INFO] Target : %APP_URL%
call :log "Detected arch=%OS_ARCH% host=%APP_HOST% port=%APP_PORT%"
exit /b 0

:ensure_env_and_dirs
if not exist "%DATA_DIR%" mkdir "%DATA_DIR%" >nul 2>&1
if not exist "%BACKUP_DIR%" mkdir "%BACKUP_DIR%" >nul 2>&1
if not exist "%ENV_FILE%" (
    if exist "%ENV_EXAMPLE%" (
        copy /Y "%ENV_EXAMPLE%" "%ENV_FILE%" >nul
        echo [OK] Created .env from .env.example ^(no existing settings overwritten^).
        call :log "Created .env from .env.example"
    ) else (
        echo [ERROR] Missing .env.example template. Cannot initialize .env.
        call :log "ERROR: Missing .env.example"
        exit /b 1
    )
) else (
    echo [OK] Existing .env preserved.
)
call :load_env_defaults
set "APP_URL=http://%APP_HOST%:%APP_PORT%"
exit /b 0

:find_system_python
set "SYS_PY="
where py >nul 2>&1
if not errorlevel 1 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        set "SYS_PY=py -3"
        exit /b 0
    )
)
where python >nul 2>&1
if not errorlevel 1 (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        set "SYS_PY=python"
        exit /b 0
    )
)
echo [ERROR] Python 3.10 or newer is required but was not found in PATH.
echo         Install Python 3.11+ from https://www.python.org/downloads/windows/
echo         Check "Add python.exe to PATH" during installation, then re-run SecretLab.bat.
call :log "ERROR: Python 3.10+ not found"
exit /b 1

:ensure_venv_and_deps
if not exist "%VENV_PY%" (
    call :find_system_python
    if errorlevel 1 exit /b 1
    echo [INFO] Creating isolated Python virtual environment in .venv ...
    call :log "Creating .venv with !SYS_PY!"
    !SYS_PY! -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [ERROR] Failed to create Python virtual environment at .venv.
        call :log "ERROR: venv creation failed"
        exit /b 1
    )
)
echo [INFO] Checking Python backend dependencies ...
"%VENV_PY%" -c "import fastapi, uvicorn, pydantic, httpx, dotenv, psutil, slowapi" >nul 2>&1
if errorlevel 1 (
    echo [INFO] Installing backend dependencies from backend\requirements.txt ...
    call :log "Installing backend/requirements.txt"
    "%VENV_PY%" -m pip install --upgrade pip >> "%LAUNCHER_LOG%" 2>&1
    "%VENV_PY%" -m pip install -r "%SCRIPT_DIR%\backend\requirements.lock"
    if errorlevel 1 (
        echo [ERROR] Failed to install backend dependencies. Review %LAUNCHER_LOG%.
        call :log "ERROR: pip install failed"
        exit /b 1
    )
    "%VENV_PY%" -c "import fastapi, uvicorn, pydantic, httpx, dotenv, psutil, slowapi" >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Required backend modules ^(fastapi, uvicorn, slowapi^) failed import verification.
        call :log "ERROR: backend module import check failed"
        exit /b 1
    )
)
echo [OK] Python environment and backend dependencies are ready.
exit /b 0

:ensure_frontend_build
set "NEED_BUILD=%FORCE_REBUILD_UI%"
if not exist "%SCRIPT_DIR%\dist\index.html" set "NEED_BUILD=1"
if "%NEED_BUILD%"=="0" (
    echo [OK] Frontend production build found ^(dist\index.html^).
    exit /b 0
)

where bun >nul 2>&1
if errorlevel 1 (
    if exist "%SCRIPT_DIR%\dist\index.html" (
        echo [WARN] Bun is not installed; reusing existing dist\index.html build.
        call :log "WARN: Bun missing, reusing existing dist/index.html"
        exit /b 0
    )
    echo [ERROR] Bun is required to build the frontend UI because dist\index.html is missing.
    echo         Install Bun from https://bun.sh/ or use a pre-built Secret Lab release package.
    call :log "ERROR: Bun missing and dist/index.html missing"
    exit /b 1
)

echo [INFO] Building frontend production bundle with Bun ...
call :log "Running bun install and bun run build"
if exist "%SCRIPT_DIR%\bun.lock" (
    bun install --frozen-lockfile
) else (
    bun install
)
if errorlevel 1 (
    echo [WARN] Frozen install failed; retrying bun install ...
    bun install
    if errorlevel 1 (
        echo [ERROR] Frontend dependency installation failed.
        call :log "ERROR: bun install failed"
        exit /b 1
    )
)
bun run build
if errorlevel 1 (
    echo [ERROR] Frontend production build failed.
    call :log "ERROR: bun run build failed"
    exit /b 1
)
if not exist "%SCRIPT_DIR%\dist\index.html" (
    echo [ERROR] Build completed but dist\index.html was not generated.
    call :log "ERROR: dist/index.html missing after build"
    exit /b 1
)
echo [OK] Frontend production build completed (dist\index.html).
exit /b 0

:check_ollama_5state
if "%SKIP_OLLAMA%"=="1" (
    echo [INFO] Skipping Ollama check ^(--skip-ollama^).
    exit /b 0
)
echo [INFO] Checking local Ollama AI engine (optional — no cloud API key required) ...
set "OLLAMA_BIN="
where ollama >nul 2>&1
if not errorlevel 1 (
    for /f "delims=" %%P in ('where ollama') do (
        if not defined OLLAMA_BIN set "OLLAMA_BIN=%%P"
    )
)

set "OLLAMA_STATE=unknown"
set "OLLAMA_MODELS=0"
for /f "usebackq tokens=1,2 delims=|" %%A in (`powershell -NoProfile -Command "$u='%OLLAMA_URL%'; try { $r=Invoke-RestMethod -Uri ($u.TrimEnd('/') + '/api/tags') -TimeoutSec 2; $c=0; if ($r.models) { $c=$r.models.Count }; Write-Output ('reachable|' + $c) } catch { Write-Output 'unreachable|0' }" 2^>nul`) do (
    set "OLLAMA_STATE=%%A"
    set "OLLAMA_MODELS=%%B"
)

if /I "!OLLAMA_STATE!"=="reachable" (
    if "!OLLAMA_MODELS!"=="0" (
        echo [INFO] Ollama state: CONNECTED ^(NO MODELS INSTALLED^).
        echo        Secret Lab works without models, or install one manually when ready:
        echo          ollama pull llama3.2:3b
        call :log "Ollama connected with 0 models"
    ) else (
        echo [OK] Ollama state: CONNECTED ^(!OLLAMA_MODELS! model^(s^) available^).
        call :log "Ollama connected with !OLLAMA_MODELS! models"
    )
    exit /b 0
)

if not defined OLLAMA_BIN (
    echo [INFO] Ollama state: NOT INSTALLED ^(optional^).
    echo        Web security checks, reports, and history work immediately.
    echo        For local AI testing, install Ollama from https://ollama.com/download
    call :log "Ollama not installed"
    exit /b 0
)

echo [INFO] Ollama state: INSTALLED BUT NOT RUNNING ^(or unreachable at %OLLAMA_URL%^).
if "%NON_INTERACTIVE%"=="1" (
    echo        Continuing without starting Ollama ^(--non-interactive^).
    call :log "Ollama stopped; skipped start in non-interactive mode"
    exit /b 0
)
set /p "START_OLLAMA=Start Ollama service now? (Y/N): "
if /I "!START_OLLAMA!"=="Y" (
    echo [INFO] Starting Ollama serve in the background ...
    call :log "User confirmed starting Ollama serve"
    start "" /B ollama serve >> "%DATA_DIR%\ollama.log" 2>&1
    timeout /t 3 /nobreak >nul
    for /f "usebackq tokens=1,2 delims=|" %%A in (`powershell -NoProfile -Command "$u='%OLLAMA_URL%'; try { $r=Invoke-RestMethod -Uri ($u.TrimEnd('/') + '/api/tags') -TimeoutSec 2; $c=0; if ($r.models) { $c=$r.models.Count }; Write-Output ('reachable|' + $c) } catch { Write-Output 'unreachable|0' }" 2^>nul`) do (
        set "OLLAMA_STATE=%%A"
        set "OLLAMA_MODELS=%%B"
    )
    if /I "!OLLAMA_STATE!"=="reachable" (
        echo [OK] Ollama is now running ^(!OLLAMA_MODELS! model^(s^)^).
        if "!OLLAMA_MODELS!"=="0" (
            echo      No models are downloaded automatically. Run 'ollama pull llama3.2:3b' if desired.
        )
    ) else (
        echo [WARN] Ollama was started but is not yet reachable at %OLLAMA_URL%.
        echo        Continuing to launch Secret Lab without waiting further.
    )
) else (
    echo [INFO] Continuing without starting Ollama.
)
exit /b 0

:check_port_available
set "PORT_BUSY=0"
for /f "tokens=*" %%P in ('powershell -NoProfile -Command "$c=Get-NetTCPConnection -LocalPort %APP_PORT% -State Listen -ErrorAction SilentlyContinue; if ($c) { 'BUSY' } else { 'FREE' }" 2^>nul') do (
    if /I "%%P"=="BUSY" set "PORT_BUSY=1"
)
if "!PORT_BUSY!"=="1" (
    call :check_health_json
    if "!HEALTH_OK!"=="1" (
        echo [INFO] Secret Lab is already listening on port %APP_PORT%.
        exit /b 2
    )
    echo [ERROR] Port %APP_PORT% is already in use by another application.
    echo         Close that application or set PROMPTLAB_PORT in .env to a free port.
    call :log "ERROR: Port %APP_PORT% busy (not Secret Lab)"
    exit /b 1
)
exit /b 0

:check_health_json
set "HEALTH_OK=0"
set "HEALTH_UI=0"
for /f "usebackq tokens=1,2 delims=|" %%A in (`powershell -NoProfile -Command "try { $r=Invoke-RestMethod -Uri '%APP_URL%/api/v1/health' -TimeoutSec 2; if ($r.status -eq 'ok') { Write-Output ('1|' + $(if ($r.uiBuilt) {'1'} else {'0'})) } else { Write-Output '0|0' } } catch { Write-Output '0|0' }" 2^>nul`) do (
    set "HEALTH_OK=%%A"
    set "HEALTH_UI=%%B"
)
exit /b 0

:start_backend
echo [INFO] Starting Secret Lab FastAPI backend on %APP_URL% ...
call :log "Starting uvicorn backend.main:app on %APP_HOST%:%APP_PORT%"
powershell -NoProfile -Command "$p = Start-Process -FilePath '%VENV_PY%' -ArgumentList '-m','uvicorn','backend.main:app','--host','%APP_HOST%','--port','%APP_PORT%' -WorkingDirectory '%SCRIPT_DIR%' -RedirectStandardOutput '%SERVER_LOG%' -RedirectStandardError '%SERVER_LOG%.err' -WindowStyle Hidden -PassThru; Set-Content -Path '%PID_FILE%' -Value $p.Id -NoNewline"
if errorlevel 1 (
    echo [ERROR] Failed to launch FastAPI backend process.
    call :log "ERROR: Start-Process uvicorn failed"
    exit /b 1
)

set /a ATTEMPTS=0
:wait_health
set /a ATTEMPTS+=1
call :check_health_json
if "!HEALTH_OK!"=="1" (
    if "!HEALTH_UI!"=="1" (
        echo [OK] Secret Lab is online and ready at %APP_URL% ^(UI built: true^).
        call :log "Health check passed (uiBuilt=true)"
        exit /b 0
    ) else (
        echo [WARN] Backend is online at %APP_URL%, but dist\index.html was not detected.
        call :log "WARN: Health check ok but uiBuilt=false"
        exit /b 0
    )
)
if !ATTEMPTS! GEQ 25 (
    echo [ERROR] Backend did not pass /api/v1/health within 25 seconds.
    echo         Check logs: %SERVER_LOG% and %SERVER_LOG%.err
    call :log "ERROR: Health check timeout"
    exit /b 1
)
timeout /t 1 /nobreak >nul
goto wait_health

:stop_server
echo [INFO] Stopping Secret Lab backend ...
call :log "Stopping Secret Lab backend"
if exist "%PID_FILE%" (
    set /p "SAVED_PID="<"%PID_FILE%"
    if defined SAVED_PID (
        taskkill /PID !SAVED_PID! /T /F >nul 2>&1
    )
    del /F /Q "%PID_FILE%" >nul 2>&1
)
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort %APP_PORT% -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $p = Get-CimInstance Win32_Process -Filter ('ProcessId = ' + $_.OwningProcess) -ErrorAction SilentlyContinue; if ($p -and $p.CommandLine -match 'backend\.main:app') { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue } }" >nul 2>&1
echo [OK] Stop command completed.
exit /b 0

:show_status
echo.
call :check_health_json
if "!HEALTH_OK!"=="1" (
    echo [OK] Backend : ONLINE at %APP_URL% ^(uiBuilt=!HEALTH_UI!^)
) else (
    echo [INFO] Backend : OFFLINE ^(%APP_URL%^)
)
if exist "%VENV_PY%" (
    echo [OK] .venv   : Present
) else (
    echo [INFO] .venv   : Missing
)
if exist "%SCRIPT_DIR%\dist\index.html" (
    echo [OK] UI Build: Present ^(dist\index.html^)
) else (
    echo [INFO] UI Build: Missing
)
if exist "%ENV_FILE%" (
    echo [OK] .env    : Present
) else (
    echo [INFO] .env    : Missing
)
echo [INFO] Logs    : %LAUNCHER_LOG%
echo.
exit /b 0

:open_browser
if "%NO_BROWSER%"=="1" exit /b 0
echo [INFO] Opening %APP_URL% in your default browser ...
start "" "%APP_URL%"
exit /b 0

:run_install_only
call :detect_system
call :ensure_env_and_dirs
if errorlevel 1 (set "EXIT_CODE=1" & exit /b 1)
call :ensure_venv_and_deps
if errorlevel 1 (set "EXIT_CODE=1" & exit /b 1)
call :ensure_frontend_build
if errorlevel 1 (set "EXIT_CODE=1" & exit /b 1)
call :check_ollama_5state
echo.
echo [OK] Secret Lab installation check complete. Run SecretLab.bat to launch.
exit /b 0

:run_setup_and_start
call :detect_system
call :ensure_env_and_dirs
if errorlevel 1 (set "EXIT_CODE=1" & exit /b 1)
call :ensure_venv_and_deps
if errorlevel 1 (set "EXIT_CODE=1" & exit /b 1)
call :ensure_frontend_build
if errorlevel 1 (set "EXIT_CODE=1" & exit /b 1)
call :check_ollama_5state
call :check_port_available
set "PORT_RES=!errorlevel!"
if "!PORT_RES!"=="1" (set "EXIT_CODE=1" & exit /b 1)
if "!PORT_RES!"=="0" (
    call :start_backend
    if errorlevel 1 (set "EXIT_CODE=1" & exit /b 1)
)
echo.
echo   Secret Lab URL : %APP_URL%
echo   First Launch   : Create your local admin account in the browser UI.
echo   Logs           : %SERVER_LOG%
echo.
call :open_browser
if "%NON_INTERACTIVE%"=="1" exit /b 0
call :interactive_menu
exit /b 0

:interactive_menu
echo ---------------------------------------------------------------------------
echo   [1] Open Secret Lab in browser
echo   [2] Check status ^(Backend / UI / Ollama^)
echo   [3] Rebuild frontend UI and restart
echo   [4] Restart Secret Lab backend
echo   [5] Stop Secret Lab backend
echo   [6] Exit launcher ^(leave server running^)
echo ---------------------------------------------------------------------------
set /p "CHOICE=Select option [1-6]: "
if "%CHOICE%"=="1" (call :open_browser & goto interactive_menu)
if "%CHOICE%"=="2" (call :show_status & call :check_ollama_5state & goto interactive_menu)
if "%CHOICE%"=="3" (
    call :stop_server
    set "FORCE_REBUILD_UI=1"
    call :ensure_frontend_build
    call :start_backend
    goto interactive_menu
)
if "%CHOICE%"=="4" (
    call :stop_server
    call :start_backend
    goto interactive_menu
)
if "%CHOICE%"=="5" (
    call :stop_server
    goto end
)
if "%CHOICE%"=="6" goto end
echo [INFO] Please enter a number from 1 to 6.
goto interactive_menu

:run_update
call :detect_system
if not defined UPDATE_ZIP (
    if "%NON_INTERACTIVE%"=="1" (
        echo [ERROR] Missing release ZIP path for --update in non-interactive mode.
        call :log "ERROR: --update missing zip path"
        set "EXIT_CODE=1"
        exit /b 1
    )
    set /p "UPDATE_ZIP=Enter path to SecretLab-Release.zip: "
)
if not defined UPDATE_ZIP (
    echo [ERROR] No update ZIP path provided. Update cancelled.
    set "EXIT_CODE=1"
    exit /b 1
)
for %%I in ("!UPDATE_ZIP!") do set "UPDATE_ZIP=%%~fI"
if not exist "!UPDATE_ZIP!" (
    echo [ERROR] Release ZIP not found: !UPDATE_ZIP!
    call :log "ERROR: Update ZIP not found: !UPDATE_ZIP!"
    set "EXIT_CODE=1"
    exit /b 1
)
echo [INFO] Validating release archive before modifying anything ...
powershell -NoProfile -Command "Add-Type -AssemblyName System.IO.Compression.FileSystem; $z=[System.IO.Compression.ZipFile]::OpenRead($env:UPDATE_ZIP); try { $names=@($z.Entries | ForEach-Object { $_.FullName }); foreach ($req in @('SecretLab.bat','backend/main.py','dist/index.html')) { if ($names -notcontains $req) { Write-Error ('Missing ' + $req); exit 1 } } } finally { $z.Dispose() }"
if errorlevel 1 (
    echo [ERROR] Selected archive is not a valid Secret Lab production release ZIP.
    echo         Make sure you use SecretLab-Release.zip ^(not SecretLab-Source.zip^).
    call :log "ERROR: Invalid update archive: !UPDATE_ZIP!"
    set "EXIT_CODE=1"
    exit /b 1
)
call :stop_server
for /f "tokens=*" %%T in ('powershell -NoProfile -Command "Get-Date -Format 'yyyyMMdd-HHmmss'"') do set "UPDATE_TS=%%T"
set "SNAP_DIR=%BACKUP_DIR%\update-!UPDATE_TS!"
mkdir "!SNAP_DIR!" >nul 2>&1
echo [INFO] Backing up existing data and .env to !SNAP_DIR! ...
call :log "Creating pre-update backup at !SNAP_DIR!"
if exist "%DATA_DIR%" (
    robocopy "%DATA_DIR%" "!SNAP_DIR!\data" /E /XD "%BACKUP_DIR%" /NFL /NDL /NJH /NJS /NC /NS >nul
)
if exist "%ENV_FILE%" (
    copy /Y "%ENV_FILE%" "!SNAP_DIR!\.env" >nul
)
set "EXTRACT_DIR=%TEMP%\secretlab_update_!UPDATE_TS!_%RANDOM%"
echo [INFO] Extracting update archive to temporary folder ...
powershell -NoProfile -Command "Expand-Archive -Path $env:UPDATE_ZIP -DestinationPath $env:EXTRACT_DIR -Force"
if errorlevel 1 (
    echo [ERROR] Failed to extract release ZIP. Existing installation was not modified.
    echo         Backup saved at: !SNAP_DIR!
    call :log "ERROR: Expand-Archive failed"
    if exist "!EXTRACT_DIR!" rmdir /S /Q "!EXTRACT_DIR!" >nul 2>&1
    set "EXIT_CODE=1"
    exit /b 1
)
echo [INFO] Updating application code and frontend assets ^(preserving data, .env, and custom plugins^) ...
call :log "Applying update from !UPDATE_ZIP!"
for %%D in (backend scripts docs public .github) do (
    if exist "!EXTRACT_DIR!\%%D" (
        robocopy "!EXTRACT_DIR!\%%D" "%SCRIPT_DIR%\%%D" /E /NFL /NDL /NJH /NJS /NC /NS >nul
    )
)
if exist "!EXTRACT_DIR!\dist" (
    robocopy "!EXTRACT_DIR!\dist" "%SCRIPT_DIR%\dist" /E /PURGE /NFL /NDL /NJH /NJS /NC /NS >nul
)
if exist "!EXTRACT_DIR!\plugins" (
    for /d %%P in ("!EXTRACT_DIR!\plugins\*") do (
        if not exist "%SCRIPT_DIR%\plugins\%%~nxP" (
            robocopy "%%P" "%SCRIPT_DIR%\plugins\%%~nxP" /E /NFL /NDL /NJH /NJS /NC /NS >nul
        )
    )
)
for %%F in (VERSION CHANGELOG.md README.md MAINTAINING.md LICENSE SECURITY.md SECURITY_REVIEW.md RELEASE_NOTES.md KNOWN_ISSUES.md CODE_OF_CONDUCT.md CONTRIBUTING.md INSTALLATION_REPORT.md TEST_RESULTS.md package.json bun.lock index.html tsconfig.json vite.config.ts Dockerfile docker-compose.yml .dockerignore .env.example .gitignore .gitattributes wrangler.toml install.bat start.bat stop.bat update.bat start.ps1 install.sh start.sh stop.sh update.sh backup.sh restore.sh) do (
    if exist "!EXTRACT_DIR!\%%F" copy /Y "!EXTRACT_DIR!\%%F" "%SCRIPT_DIR%\%%F" >nul
)
if exist "!EXTRACT_DIR!\data\ai_security_suite.json" (
    if not exist "%DATA_DIR%" mkdir "%DATA_DIR%" >nul 2>&1
    copy /Y "!EXTRACT_DIR!\data\ai_security_suite.json" "%DATA_DIR%\ai_security_suite.json" >nul
)
set "SWAP_LAUNCHER=0"
if exist "!EXTRACT_DIR!\SecretLab.bat" (
    copy /Y "!EXTRACT_DIR!\SecretLab.bat" "%SCRIPT_DIR%\SecretLab.bat.new" >nul
    set "SWAP_LAUNCHER=1"
    echo [INFO] Staged updated launcher as SecretLab.bat.new ^(will replace when launcher exits^).
)
if exist "!EXTRACT_DIR!" rmdir /S /Q "!EXTRACT_DIR!" >nul 2>&1
echo [OK] Update complete. Existing database, backups, .env, passwords, and custom plugins were preserved.
echo      Pre-update backup: !SNAP_DIR!
call :log "Update succeeded from !UPDATE_ZIP!; backup=!SNAP_DIR!"
call :run_setup_and_start
exit /b 0

:end
if "!SWAP_LAUNCHER!"=="1" if exist "%SCRIPT_DIR%\SecretLab.bat.new" (
    start "" /B cmd /c ""timeout /t 2 /nobreak >nul & move /Y "%SCRIPT_DIR%\SecretLab.bat.new" "%SCRIPT_DIR%\SecretLab.bat" >nul""
)
endlocal & exit /b %EXIT_CODE%
