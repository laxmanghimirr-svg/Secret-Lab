@echo off
setlocal
cd /d "%~dp0"

echo ==================================================================
echo   Secret Lab Update (Windows — Preserves .env and SQLite Data)
echo ==================================================================

if exist "data\.promptlab.pid" (
  echo [WARN] Secret Lab appears to be running ^(data\.promptlab.pid exists^). Stop it first with stop.bat to avoid locked files on Windows.
)

if exist "data\promptlab.sqlite" (
  echo [1/4] Creating online backup copy of SQLite database...
  if not exist "data\backups" mkdir "data\backups"
  ".venv\Scripts\python.exe" -c "from backend.db import create_db_backup; r=create_db_backup(); print('[OK] Backup:', r['relativePath'])"
  if errorlevel 1 (
    echo [ERROR] Backup failed. Aborting update to protect your data.
    exit /b 1
  )
) else (
  echo [1/4] No existing database to back up.
)

if exist ".git" (
  where git >nul 2>nul
  if not errorlevel 1 (
    echo [2/4] Checking Git updates ^(fast-forward only^)...
    git pull --ff-only
    if errorlevel 1 echo   [WARN] git pull skipped ^(local changes or no remote configured^).
  ) else (
    echo [2/4] git not found; skipping git pull.
  )
) else (
  echo [2/4] Not a Git clone; skipping git pull.
)


if exist ".venv\Scripts\pip.exe" (
  echo [3/4] Refreshing Python backend dependencies inside .venv...
  ".venv\Scripts\pip.exe" install -r backend\requirements.lock
  if errorlevel 1 exit /b 1
) else (
  echo [ERROR] Virtual environment not found. Run install.bat first.
  exit /b 1
)

if exist "package.json" if exist "bun.lock" (
  where bun >nul 2>nul
  if not errorlevel 1 (
    echo [4/4] Rebuilding production frontend bundle with Bun ^(frozen lockfile^)...
    call bun install --frozen-lockfile
    if errorlevel 1 (
      echo [ERROR] bun install --frozen-lockfile failed.
      exit /b 1
    )
    call bun run build
    if errorlevel 1 (
      echo [ERROR] Frontend build ^(bun run build^) failed.
      exit /b 1
    )
    if not exist "dist\index.html" (
      echo [ERROR] Frontend build finished, but dist\index.html is missing.
      exit /b 1
    )
  ) else (
    if exist "dist\index.html" (
      echo [4/4] Keeping prebuilt dist\ frontend ^(install Bun to rebuild from source^).
    ) else (
      echo [WARN] dist\index.html is missing and Bun is not installed. Install Bun and run install.bat --rebuild-ui.
    )
  )
) else (
  echo [4/4] Keeping prebuilt dist\ frontend.
)

echo [OK] Update complete. Existing .env, data\, and backups\ were preserved.
echo      Restart with: stop.bat ^&^& start.bat
endlocal
