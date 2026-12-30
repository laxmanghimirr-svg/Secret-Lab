# Secret Lab Local-First Startup Script (Windows 10 / Windows 11 PowerShell)
param(
    [switch]$NoBrowser,
    [string]$BindHost = "",
    [int]$Port = 0
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

function Read-DotEnvValue([string]$Key) {
    $envPath = Join-Path $RootDir ".env"
    if (-not (Test-Path $envPath)) { return "" }
    $line = Get-Content $envPath | Where-Object { $_ -match "^\s*$Key=" } | Select-Object -Last 1
    if (-not $line) { return "" }
    $val = ($line -split "=", 2)[1].Trim().Trim('"').Trim("'")
    return $val
}

if (-not $BindHost) {
    $BindHost = if ($env:PROMPTLAB_HOST) { $env:PROMPTLAB_HOST } else { Read-DotEnvValue "PROMPTLAB_HOST" }
}
if (-not $BindHost) { $BindHost = "127.0.0.1" }

if ($Port -le 0) {
    $rawPort = if ($env:PROMPTLAB_PORT) { $env:PROMPTLAB_PORT } else { Read-DotEnvValue "PROMPTLAB_PORT" }
    $Port = if ($rawPort -match '^\d+$') { [int]$rawPort } else { 8000 }
}

$DataDir = Join-Path $RootDir "data"
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$PidFile = Join-Path $DataDir ".promptlab.pid"
$AppUrl = "http://${BindHost}:${Port}"
$HealthUrl = "${AppUrl}/api/v1/health"

function Test-SecretLabApiOnly([string]$Url) {
    try {
        $r = Invoke-RestMethod -Uri $Url -TimeoutSec 2
        return ($r.localFirst -eq $true -and $null -ne $r.PSObject.Properties["cloudAiRequired"])
    } catch {
        return $false
    }
}

function Test-SecretLabHealth([string]$Url) {
    try {
        $r = Invoke-RestMethod -Uri $Url -TimeoutSec 2
        return (
            $r.localFirst -eq $true -and
            $null -ne $r.PSObject.Properties["cloudAiRequired"] -and
            $r.uiBuilt -eq $true
        )
    } catch {
        return $false
    }
}

function Test-PortInUse([string]$TargetHost, [int]$TargetPort) {
    $probeHost = if ($TargetHost -in @("0.0.0.0", "::")) { "127.0.0.1" } else { $TargetHost }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect($probeHost, $TargetPort)
        $client.Close()
        return $true
    } catch {
        return $false
    }
}

Write-Host "[Secret Lab] Starting local-first setup..." -ForegroundColor Cyan

# Check if Secret Lab is already running
if (Test-SecretLabHealth $HealthUrl) {
    Write-Host "[Secret Lab] Already running at $AppUrl (uiBuilt=true)" -ForegroundColor Green
    if (-not $NoBrowser) { Start-Process $AppUrl }
    exit 0
}
if (Test-SecretLabApiOnly $HealthUrl) {
    Write-Host "[Error] Secret Lab backend is already running at $AppUrl, but uiBuilt is false (dist\index.html missing)." -ForegroundColor Red
    Write-Host "[Hint] Run stop.bat, build the frontend with Bun ('bun install --frozen-lockfile && bun run build'), then re-run start.ps1." -ForegroundColor Yellow
    exit 1
}

# Check for port conflicts before launching FastAPI
if (Test-PortInUse $BindHost $Port) {
    Write-Host "[Error] Port $Port on $BindHost is already in use by another process." -ForegroundColor Red
    Write-Host "[Hint] Stop the conflicting process or pass -Port $($Port + 1)." -ForegroundColor Yellow
    exit 1
}

if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[Secret Lab] Created .env from .env.example" -ForegroundColor Green
}

if (-not (Test-Path ".venv\Scripts\uvicorn.exe")) {
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
        Write-Host "[Error] Python 3.10+ (3.11+ recommended) is required. Run: winget install Python.Python.3.11" -ForegroundColor Red
        exit 1
    }
    Write-Host "[Secret Lab] Creating Python virtual environment (.venv)..." -ForegroundColor Cyan
    python -m venv .venv
    & ".\.venv\Scripts\python.exe" -m pip install --upgrade pip | Out-Null
    & ".\.venv\Scripts\python.exe" -m pip install -r backend\requirements.lock
}

if (-not (Test-Path "dist\index.html")) {
    if (Get-Command bun -ErrorAction SilentlyContinue) {
        Write-Host "[Secret Lab] Building frontend bundle with Bun (frozen lockfile)..." -ForegroundColor Cyan
        if (-not (Test-Path "node_modules")) {
            bun install --frozen-lockfile
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[Error] bun install --frozen-lockfile failed." -ForegroundColor Red
                exit 1
            }
        }
        bun run build
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[Error] Frontend build (bun run build) failed." -ForegroundColor Red
            exit 1
        }
    } else {
        Write-Host "[Error] Cannot start Secret Lab: dist\index.html is missing and Bun is not installed." -ForegroundColor Red
        Write-Host "        Install Bun safely via PowerShell: powershell -c `"irm bun.sh/install.ps1 | iex`"" -ForegroundColor Yellow
        Write-Host "        Official docs: https://bun.sh/docs/installation" -ForegroundColor Yellow
        exit 1
    }
}

if (-not (Test-Path "dist\index.html")) {
    Write-Host "[Error] Cannot start Secret Lab: dist\index.html is still missing after build." -ForegroundColor Red
    exit 1
}

$OllamaUrl = if ($env:OLLAMA_BASE_URL) { $env:OLLAMA_BASE_URL } else { Read-DotEnvValue "OLLAMA_BASE_URL" }
if (-not $OllamaUrl) { $OllamaUrl = "http://127.0.0.1:11434" }
try {
    $ov = Invoke-RestMethod -Uri "$OllamaUrl/api/version" -TimeoutSec 2
    if ($ov.version) {
        Write-Host "[Ollama]    RUNNING and API ready at $OllamaUrl (v$($ov.version))" -ForegroundColor Green
    } else {
        throw "Invalid version payload"
    }
} catch {
    if (Get-Command ollama -ErrorAction SilentlyContinue) {
        Write-Host "[Ollama]    INSTALLED, but service is STOPPED at $OllamaUrl (Website Scanner works without Ollama)." -ForegroundColor Yellow
    } else {
        Write-Host "[Ollama]    NOT INSTALLED (Website Scanner works without Ollama). Docs: https://docs.ollama.com/" -ForegroundColor Yellow
    }
}

Write-Host "[Secret Lab] Launching FastAPI on $AppUrl (localhost default)" -ForegroundColor Green
$proc = Start-Process -FilePath ".\.venv\Scripts\uvicorn.exe" -ArgumentList "backend.main:app","--host",$BindHost,"--port",$Port -WorkingDirectory $RootDir -NoNewWindow -PassThru
Set-Content -Path $PidFile -Value $proc.Id -Encoding Ascii

$Ready = $false
for ($i = 0; $i -lt 40; $i++) {
    if ($proc.HasExited) {
        Write-Host "[Error] Secret Lab exited unexpectedly during startup." -ForegroundColor Red
        Remove-Item $PidFile -ErrorAction SilentlyContinue
        exit 1
    }
    if (Test-SecretLabHealth $HealthUrl) {
        $Ready = $true
        break
    }
    Start-Sleep -Milliseconds 500
}

if (-not $Ready) {
    Write-Host "[Error] Secret Lab did not pass health check at $HealthUrl within 20 seconds." -ForegroundColor Red
    try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
    Remove-Item $PidFile -ErrorAction SilentlyContinue
    exit 1
}

Write-Host "[Secret Lab] Ready at $AppUrl (PID $($proc.Id))" -ForegroundColor Green
if (-not $NoBrowser) { Start-Process $AppUrl }

try {
    Wait-Process -Id $proc.Id
} finally {
    Remove-Item $PidFile -ErrorAction SilentlyContinue
}
