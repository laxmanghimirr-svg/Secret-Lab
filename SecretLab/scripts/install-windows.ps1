[CmdletBinding()]
param(
    [switch]$SkipOllama, # Invoke with -SkipOllama to omit optional local AI setup.
    [switch]$Update, # Invoke with -Update to back up and update an existing install.
    [string]$Repo = $env:SECRET_LAB_REPO,
    [string]$InstallDir = (Join-Path (Get-Location) 'secret-lab')
)
$ErrorActionPreference = 'Stop'

function Resolve-ValidatedRepoSlug([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { throw 'Missing GitHub repository. Set SECRET_LAB_REPO or pass -Repo owner/name.' }
    $candidate = $Value.Trim()
    if ($candidate -match '^https://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$') { $candidate = "$($Matches[1])/$($Matches[2])" }
    if ($candidate -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' -or $candidate -match '^(your-org|example)/') {
        throw "Placeholder repository detected or invalid repository slug: $Value"
    }
    return $candidate
}

try {
    $slug = Resolve-ValidatedRepoSlug $Repo
    if ($Update) {
        if (-not (Test-Path (Join-Path $InstallDir 'update.bat'))) { throw "No existing Secret Lab installation at $InstallDir" }
        Push-Location $InstallDir
        try { & .\update.bat; if ($LASTEXITCODE -ne 0) { throw 'Update failed.' } }
        finally { Pop-Location }
        exit 0
    }

    if (Test-Path $InstallDir) { throw "Install directory already exists: $InstallDir" }
    $archive = Join-Path $env:TEMP ("secret-lab-" + [guid]::NewGuid().ToString('N') + '.zip')
    $uri = "https://github.com/$slug/archive/refs/heads/main.zip"
    Invoke-WebRequest -Uri $uri -OutFile $archive
    New-Item -ItemType Directory -Path $InstallDir | Out-Null
    Expand-Archive -LiteralPath $archive -DestinationPath $InstallDir -Force
    Remove-Item $archive -Force
    $nested = Get-ChildItem -Directory $InstallDir | Select-Object -First 1
    if ($null -eq $nested) { throw 'Downloaded archive was empty.' }
    Get-ChildItem -Force $nested.FullName | Move-Item -Destination $InstallDir
    Remove-Item $nested.FullName -Force
    Push-Location $InstallDir
    try {
        $args = @('--non-interactive')
        if ($SkipOllama) { $args += '--skip-ollama' }
        & .\install.bat @args
        if ($LASTEXITCODE -ne 0) { throw 'Secret Lab installation failed.' }
        & .\start.bat
        if ($LASTEXITCODE -ne 0) { throw 'Secret Lab startup failed.' }
    } finally { Pop-Location }
} catch {
    Write-Error $_
    exit 1
}
