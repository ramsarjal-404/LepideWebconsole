<#
.SYNOPSIS
  Deploys the server (with the built web application) to this development machine and smoke-tests it:
  publish to artifacts\dev\server, start it on a loopback port over HTTPS (its own self-signed certificate, kept in artifacts\dev\keys),
  check the health endpoint and the web page, check that plain HTTP gets no answer, stop it.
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

$url = "https://127.0.0.1:$Port"
# The development server's certificate is self-signed: this smoke test accepts it. Windows PowerShell 5.1 has no -SkipCertificateCheck.
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
# A compiled callback: a script-block callback cannot run on the thread the request uses.
if (-not ('LepideSmoke.AcceptSelfSigned' -as [type])) {
    Add-Type -TypeDefinition @'
namespace LepideSmoke {
    public static class AcceptSelfSigned {
        public static bool Accept(object sender, System.Security.Cryptography.X509Certificates.X509Certificate certificate,
            System.Security.Cryptography.X509Certificates.X509Chain chain, System.Net.Security.SslPolicyErrors errors) { return true; }

        public static System.Net.Security.RemoteCertificateValidationCallback Callback { get { return Accept; } }
    }
}
'@
}
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = [LepideSmoke.AcceptSelfSigned]::Callback
# A server left running on the port would answer the smoke test in place of the new one.
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    Write-Host "Port $Port is already in use; stop whatever is listening there and run again." -ForegroundColor Red
    exit 1
}
$log = Join-Path $Root 'artifacts\dev\server-smoke.log'
$env:LEPIDE_HTTPS_PORT = "$Port"
$env:LEPIDE_KEYS_DIR = Join-Path $Root 'artifacts\dev\keys'
$env:LEPIDE_PACKAGES_DIR = Join-Path $Root 'artifacts\dev\packages'
$proc = Start-Process -FilePath (Join-Path $Out 'Lepide.Server.exe') -WorkingDirectory $Out `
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
    # HTTPS only: a plain HTTP request to the same port gets no HTTP answer (stack §3).
    $plain = $null
    try { $plain = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/api/v1/health" -UseBasicParsing -TimeoutSec 5 } catch { $plain = $null }
    if ($plain -and $plain.StatusCode -eq 200) {
        Write-Host 'Smoke test failed: the server answered plain HTTP.' -ForegroundColor Red
        exit 1
    }
    $openapi = $null
    try { $openapi = Invoke-WebRequest -Uri "$url/openapi/v1.json" -UseBasicParsing -TimeoutSec 5 } catch { $openapi = $null }
    if ($openapi -and $openapi.StatusCode -eq 200 -and $openapi.Content -match '"openapi"') {
        Write-Host 'Smoke test failed: an installed server publishes the API description.' -ForegroundColor Red
        exit 1
    }
    Write-Host "Deployed to $Out; smoke test passed (HTTPS only, health ok, web page served, no API description)." -ForegroundColor Green
    $global:LASTEXITCODE = 0
}
finally {
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
