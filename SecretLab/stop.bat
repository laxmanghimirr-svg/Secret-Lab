@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ===========================================================================
REM Secret Lab Safe Stop Script (Windows 10 / Windows 11)
REM Verifies the tracked PID actually belongs to Secret Lab before stopping.
REM ===========================================================================

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
set "PID_FILE=%ROOT_DIR%\data\.promptlab.pid"

if not exist "%PID_FILE%" (
  echo [Secret Lab] No PID file found ^(%PID_FILE%^). Secret Lab does not appear to be running.
  exit /b 0
)

set /p PID=<"%PID_FILE%"
if not defined PID (
  del /f /q "%PID_FILE%" >nul 2>nul
  echo [Secret Lab] Removed empty PID file.
  exit /b 0
)

tasklist /FI "PID eq %PID%" 2>nul | findstr /R "\<%PID%\>" >nul
if errorlevel 1 (
  del /f /q "%PID_FILE%" >nul 2>nul
  echo [Secret Lab] Process %PID% is already stopped. Cleaned up stale PID file.
  exit /b 0
)

powershell -NoProfile -Command "$p = Get-CimInstance Win32_Process -Filter 'ProcessId = %PID%'; if ($p -and ($p.CommandLine -match 'uvicorn|backend\.main|promptlab')) { exit 0 } else { exit 1 }" >nul 2>nul
if errorlevel 1 (
  echo [Warning] PID %PID% does not look like a Secret Lab process. Refusing to kill an unrelated process.
  echo [Warning] Remove %PID_FILE% manually if it is stale.
  exit /b 1
)

echo [Secret Lab] Stopping server ^(PID %PID%^)...
taskkill /PID %PID% /T /F >nul 2>nul
del /f /q "%PID_FILE%" >nul 2>nul
echo [Secret Lab] Stopped cleanly.
endlocal
