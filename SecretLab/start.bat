@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ===========================================================================
REM Secret Lab Local-First Startup Script (Windows 10 / Windows 11)
REM Serves production frontend build and FastAPI API on http://127.0.0.1:8000
REM ===========================================================================

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
cd /d "%ROOT_DIR%"

set "NO_BROWSER=0"
:parse_start_args
if "%~1"=="" goto start_args_done
if /I "%~1"=="--no-browser" ( set "NO_BROWSER=1" & shift & goto parse_start_args )
if /I "%~1"=="-h" ( echo Usage: start.bat [--no-browser] & exit /b 0 )
if /I "%~1"=="--help" ( echo Usage: start.bat [--no-browser] & exit /b 0 )
echo [Error] Unknown option: %~1
echo Usage: start.bat [--no-browser]
exit /b 1
:start_args_done

set "HOST=127.0.0.1"
set "PORT=8000"
set "OLLAMA_URL=http://127.0.0.1:11434"

if exist ".env" (
  for /f "usebackq tokens=1,* delims==" %%A in (".env") do (
    set "K=%%~A"
    set "V=%%~B"
    if defined V (
      set "V=!V:"=!"
      if /I "!K!"=="PROMPTLAB_HOST" if not "!V!"=="" set "HOST=!V!"
      if /I "!K!"=="PROMPTLAB_PORT" if not "!V!"=="" set "PORT=!V!"
      if /I "!K!"=="OLLAMA_BASE_URL" if not "!V!"=="" set "OLLAMA_URL=!V!"
    )
  )
)

set "DATA_DIR=%ROOT_DIR%\data"
if not exist "%DATA_DIR%" mkdir "%DATA_DIR%"
set "PID_FILE=%DATA_DIR%\.promptlab.pid"
set "LOG_FILE=%DATA_DIR%\promptlab.log"
set "APP_URL=http://!HOST!:!PORT!"
set "HEALTH_URL=!APP_URL!/api/v1/health"

echo ==================================================================
echo   Secret Lab — Starting Local Security Assessment Console
echo ==================================================================

REM 1. Check whether Secret Lab itself is already responding with uiBuilt=true
powershell -NoProfile -Command "try { $r = Invoke-RestMethod -Uri '!HEALTH_URL!' -TimeoutSec 2; if ($r.localFirst -eq $true -and $null -ne $r.PSObject.Properties['cloudAiRequired'] -and $r.uiBuilt -eq $true) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
if not errorlevel 1 (
  echo [Secret Lab] Already running at !APP_URL! ^(uiBuilt=true^)
  if "!NO_BROWSER!"=="0" start "" "!APP_URL!"
  echo [Secret Lab] Run stop.bat to stop the running server.
  exit /b 0
)

powershell -NoProfile -Command "try { $r = Invoke-RestMethod -Uri '!HEALTH_URL!' -TimeoutSec 2; if ($r.localFirst -eq $true -and $null -ne $r.PSObject.Properties['cloudAiRequired']) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
if not errorlevel 1 (
  echo [Error] Secret Lab backend is already running at !APP_URL!, but uiBuilt is false ^(dist\index.html missing^).
  echo [Hint] Run stop.bat, build the frontend with Bun ^(bun install --frozen-lockfile ^&^& bun run build^), then re-run start.bat.
  exit /b 1
)

REM 2. Check for port conflicts before launching FastAPI
powershell -NoProfile -Command "$h = if ('!HOST!' -in @('0.0.0.0','::')) { '127.0.0.1' } else { '!HOST!' }; $c = New-Object System.Net.Sockets.TcpClient; try { $c.Connect($h, [int]'!PORT!'); $c.Close(); exit 0 } catch { exit 1 }" >nul 2>nul
if not errorlevel 1 (
  echo [Error] Port !PORT! on !HOST! is already in use by another process.
  echo [Hint] Stop the conflicting process or change PROMPTLAB_PORT in .env ^(e.g. 8001^).
  exit /b 1
)

REM 3. Run install.bat if .venv is missing
if not exist ".venv\Scripts\uvicorn.exe" (
  echo [Secret Lab] Virtual environment not ready. Running install.bat...
  call "%ROOT_DIR%\install.bat"
  if errorlevel 1 exit /b 1
)

REM 4. Require production frontend build (canonical package manager: Bun + bun.lock)
if not exist "dist\index.html" (
  where bun >nul 2>nul
  if errorlevel 1 (
    echo [Error] Cannot start Secret Lab: dist\index.html is missing and Bun is not installed.
    echo         Secret Lab uses Bun ^(with bun.lock^) to build the React production interface.
    echo         Install Bun safely via PowerShell: powershell -c "irm bun.sh/install.ps1 | iex"
    echo         Official docs: https://bun.sh/docs/installation
    echo         After installing Bun, run install.bat.
    exit /b 1
  ) else (
    echo [Secret Lab] Production build missing — running bun install --frozen-lockfile and bun run build...
    if not exist "node_modules" (
      call bun install --frozen-lockfile
      if errorlevel 1 (
        echo [Error] bun install --frozen-lockfile failed.
        exit /b 1
      )
    )
    call bun run build
    if errorlevel 1 (
      echo [Error] Frontend build ^(bun run build^) failed.
      exit /b 1
    )
  )
)

if not exist "dist\index.html" (
  echo [Error] Cannot start Secret Lab: dist\index.html is still missing after build.
  exit /b 1
)

REM 5. Check Ollama availability independently via /api/version
powershell -NoProfile -Command "try { $r = Invoke-RestMethod -Uri '!OLLAMA_URL!/api/version' -TimeoutSec 2; if ($r.version) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
if not errorlevel 1 (
  echo [Ollama]    RUNNING and API ready at !OLLAMA_URL!
) else (
  where ollama >nul 2>nul
  if not errorlevel 1 (
    echo [Ollama]    INSTALLED, but service is STOPPED at !OLLAMA_URL! ^(Website Scanner works without Ollama^).
    echo             Start Ollama later from the Start Menu or run: ollama serve
  ) else (
    echo [Ollama]    NOT INSTALLED ^(Website Scanner works without Ollama^).
    echo             Official install docs: https://docs.ollama.com/
  )
)

REM 6. Start FastAPI backend bound to localhost and capture PID
echo [Secret Lab] Starting FastAPI on !APP_URL!...
echo [Secret Lab] Logs: !LOG_FILE!
type nul > "!LOG_FILE!"
type nul > "!LOG_FILE!.err"

powershell -NoProfile -Command ^
  "$p = Start-Process -FilePath '%ROOT_DIR%\.venv\Scripts\uvicorn.exe' -ArgumentList 'backend.main:app','--host','!HOST!','--port','!PORT!' -WorkingDirectory '%ROOT_DIR%' -RedirectStandardOutput '!LOG_FILE!' -RedirectStandardError '!LOG_FILE!.err' -WindowStyle Hidden -PassThru; Set-Content -Path '!PID_FILE!' -Value $p.Id -Encoding Ascii"

if errorlevel 1 (
  echo [Error] Failed to launch FastAPI server.
  exit /b 1
)

set /p SERVER_PID=<"!PID_FILE!"

REM 7. Wait for real Secret Lab health response (including uiBuilt=true) before opening browser
set "READY=0"
for /L %%I in (1,1,40) do (
  if "!READY!"=="0" (
    powershell -NoProfile -Command "try { $r = Invoke-RestMethod -Uri '!HEALTH_URL!' -TimeoutSec 1; if ($r.localFirst -eq $true -and $null -ne $r.PSObject.Properties['cloudAiRequired'] -and $r.uiBuilt -eq $true) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
    if not errorlevel 1 (
      set "READY=1"
    ) else (
      timeout /t 1 /nobreak >nul
    )
  )
)

if "!READY!"=="0" (
  echo [Error] Secret Lab did not pass health check at !HEALTH_URL!. Recent logs:
  if exist "!LOG_FILE!.err" type "!LOG_FILE!.err"
  if exist "!LOG_FILE!" type "!LOG_FILE!"
  call "%ROOT_DIR%\stop.bat" >nul 2>nul
  exit /b 1
)

echo.
echo ==================================================================
echo   Secret Lab is READY
echo   URL:      !APP_URL!
echo   Health:   !HEALTH_URL!
echo   PID:      !SERVER_PID!
echo   Data dir: !DATA_DIR!
echo   Logs:     !LOG_FILE!
echo   Stop:     stop.bat
echo ==================================================================
echo.

if "!NO_BROWSER!"=="0" start "" "!APP_URL!"

echo [Secret Lab] Recent startup logs:
if exist "!LOG_FILE!.err" type "!LOG_FILE!.err"
if exist "!LOG_FILE!" type "!LOG_FILE!"
endlocal
