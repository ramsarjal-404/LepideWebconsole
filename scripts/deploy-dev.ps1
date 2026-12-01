<#
.SYNOPSIS
  Deploys the server (with the built web application) to this development machine and smoke-tests it:
  publish to artifacts\dev\server, start it on a loopback port, check the health endpoint and the web page, stop it.
  Leaves the published copy in place; run artifacts\dev\server\Lepide.Server.exe to use it.
#>
[CmdletBinding()]
param([int]$Port = 5180)

$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent
$Out = Join-Path $Root 'artifacts\dev\server'

# No restore here: the pipeline's restore stage already restored in locked mode.
dotnet publish (Join-Path $Root 'src\server\Lepide.Server\Lepide.Server.csproj') -c Release -o $Out --nologo -warnaserror --no-restore
if ($LASTEXITCODE -ne 0) { exit 1 }

if (-not (Test-Path (Join-Path $Out 'wwwroot\index.html'))) {
    Write-Host 'The published server has no web application (wwwroot\index.html). Run build.ps1 build first.' -ForegroundColor Red
    exit 1
}

$url = "http://127.0.0.1:$Port"
# A server left running on the port would answer the smoke test in place of the new one.
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    Write-Host "Port $Port is already in use; stop whatever is listening there and run again." -ForegroundColor Red
    exit 1
}
$log = Join-Path $Root 'artifacts\dev\server-smoke.log'
$proc = Start-Process -FilePath (Join-Path $Out 'Lepide.Server.exe') -ArgumentList "--urls=$url" -WorkingDirectory $Out `
    -RedirectStandardOutput $log -RedirectStandardError "$log.err" -PassThru -WindowStyle Hidden
try {
    $deadline = (Get-Date).AddSeconds(45)
    $healthy = $false
    while ((Get-Date) -lt $deadline -and -not $proc.HasExited) {
        try {
            $health = Invoke-RestMethod -Uri "$url/api/v1/health" -TimeoutSec 3
            if ($health.status -eq 'ok') { $healthy = $true; break }
        }
        catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $healthy) {
        Write-Host "Smoke test failed: $url/api/v1/health did not answer ok. Log: $log" -ForegroundColor Red
        exit 1
    }
    $page = Invoke-WebRequest -Uri "$url/" -UseBasicParsing -TimeoutSec 5
    if ($page.StatusCode -ne 200 -or $page.Content -notmatch '<div id="root">') {
        Write-Host 'Smoke test failed: the web application is not served at /.' -ForegroundColor Red
        exit 1
    }
    Write-Host "Deployed to $Out; smoke test passed (health ok, web page served)." -ForegroundColor Green
    $global:LASTEXITCODE = 0
}
finally {
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
