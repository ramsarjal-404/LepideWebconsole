<#
.SYNOPSIS
  The pipeline (stack §1). One script, run on the build machine and by .gitlab-ci.yml.

.EXAMPLE
  ./build.ps1 ci          # every stage, in order; stops at the first failure
  ./build.ps1 unit        # one stage
  ./build.ps1 openapi     # accept a reviewed OpenAPI change (rewrites src/server/openapi/v1.json)

Stages: restore, lint, build, unit, architecture, integration, contract, installer, e2e, deploy, ci; lab-exit (M4 exit tests against the lab, not in ci);
performance (budgets on a made-up tenant of 100,000 identities, about 8 minutes and 5 GB of disk, not in ci).
Exit code 0 when every requested stage passed; 1 otherwise. Skipped suites are printed as SKIPPED, never as passed.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('restore', 'lint', 'build', 'unit', 'architecture', 'integration', 'contract', 'installer', 'e2e', 'deploy', 'ci', 'openapi', 'lab-exit', 'performance')]
    [string]$Stage = 'ci'
)

# Native tools write warnings and test failures to stderr; Windows PowerShell turns redirected stderr into
# terminating errors under 'Stop'. Every stage is judged by its exit code instead.
$ErrorActionPreference = 'Continue'
$Root = $PSScriptRoot
$Web = Join-Path $Root 'src\web'
$Solution = Join-Path $Root 'Lepide.slnx'
$Results = Join-Path $Root 'artifacts\test-results'
$script:Summary = New-Object System.Collections.Generic.List[object]

function Invoke-Step([string]$Name, [scriptblock]$Body) {
    Write-Host ""
    Write-Host "=== $Name ===" -ForegroundColor Cyan
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $global:LASTEXITCODE = 0
    # A stage fails on a non-zero exit code, and also on any error thrown inside it (a script error leaves the exit code at 0).
    try {
        & $Body
        $code = $LASTEXITCODE
    }
    catch {
        Write-Host $_ -ForegroundColor Red
        $code = 1
    }
    $watch.Stop()
    if ($code -ne 0) {
        $script:Summary.Add([pscustomobject]@{ Stage = $Name; Result = 'FAILED'; Seconds = [int]$watch.Elapsed.TotalSeconds })
        Write-Summary
        Write-Host "Stage '$Name' FAILED (exit $code)." -ForegroundColor Red
        exit 1
    }
    $script:Summary.Add([pscustomobject]@{ Stage = $Name; Result = 'passed'; Seconds = [int]$watch.Elapsed.TotalSeconds })
}

function Skip-Step([string]$Name, [string]$Reason) {
    Write-Host ""
    Write-Host "=== $Name === SKIPPED: $Reason" -ForegroundColor Yellow
    $script:Summary.Add([pscustomobject]@{ Stage = $Name; Result = "SKIPPED ($Reason)"; Seconds = 0 })
}

function Write-Summary {
    Write-Host ""
    Write-Host "Pipeline summary" -ForegroundColor Cyan
    $script:Summary | Format-Table -AutoSize | Out-String | Write-Host
}

function Invoke-DotnetTest([string]$Project, [string]$Name, [string]$Filter = '') {
    $trx = "$Name.trx"
    $extra = if ($Filter) { @('--filter', $Filter) } else { @() }
    dotnet test (Join-Path $Root $Project) --no-build --nologo --logger "trx;LogFileName=$trx" --results-directory $Results @extra
}

$stages = @{
    restore      = {
        Invoke-Step 'restore' {
            & (Join-Path $Root 'scripts\verify-vendor.ps1')
            if ($LASTEXITCODE -ne 0) { return }
            dotnet restore $Solution --locked-mode --nologo
            if ($LASTEXITCODE -ne 0) { return }
            Push-Location $Web; try { npm ci --no-audit --no-fund } finally { Pop-Location }
            if ($LASTEXITCODE -ne 0) { return }
            # The end-to-end suite has its own packages and Chromium (downloaded into the user's cache; allowed by the build command).
            Push-Location (Join-Path $Root 'tests\e2e'); try { npm ci --no-audit --no-fund; if ($LASTEXITCODE -eq 0) { npx playwright install chromium } } finally { Pop-Location }
        }
    }
    lint         = {
        Invoke-Step 'lint' {
            Push-Location $Web; try { npm run --silent lint } finally { Pop-Location }
        }
    }
    build        = {
        Invoke-Step 'build' {
            dotnet build $Solution --no-restore --nologo -warnaserror
            if ($LASTEXITCODE -ne 0) { return }
            # The release configuration compiles different code (no development licence key): it must build too.
            dotnet build $Solution --no-restore --nologo -warnaserror -c Release
            if ($LASTEXITCODE -ne 0) { return }
            Push-Location $Web; try { npm run --silent build } finally { Pop-Location }
        }
    }
    unit         = {
        Invoke-Step 'unit' {
            Invoke-DotnetTest 'tests\unit\Lepide.Tests.Unit.csproj' 'unit'
            if ($LASTEXITCODE -ne 0) { return }
            Push-Location $Web; try { npx vitest run } finally { Pop-Location }
        }
    }
    architecture = { Invoke-Step 'architecture' { Invoke-DotnetTest 'tests\architecture\Lepide.Tests.Architecture.csproj' 'architecture' } }
    # The lab exit tests (Category=Lab) need the Hyper-V lab and its manifests; they run only in lab-exit, never in ci.
    integration  = { Invoke-Step 'integration' { Invoke-DotnetTest 'tests\integration\Lepide.Tests.Integration.csproj' 'integration' 'Category!=Lab' } }
    'lab-exit'   = {
        Invoke-Step 'lab-exit' {
            dotnet build (Join-Path $Root 'tests\integration\Lepide.Tests.Integration.csproj') --nologo -v q
            if ($LASTEXITCODE -ne 0) { return }
            Invoke-DotnetTest 'tests\integration\Lepide.Tests.Integration.csproj' 'lab-exit' 'Category=Lab'
        }
    }
    # Times depend on the machine and on nothing else running, so the budgets are measured on request, never in ci.
    performance  = {
        Invoke-Step 'performance' {
            dotnet build (Join-Path $Root 'tests\performance\Lepide.Tests.Performance.csproj') --nologo -v q
            if ($LASTEXITCODE -ne 0) { return }
            dotnet test (Join-Path $Root 'tests\performance\Lepide.Tests.Performance.csproj') --no-build --nologo --logger 'trx;LogFileName=performance.trx' --logger 'console;verbosity=detailed' --results-directory $Results
        }
    }
    contract     = {
        Invoke-Step 'contract' {
            Invoke-DotnetTest 'tests\contract\Lepide.Tests.Contract.csproj' 'contract'
            if ($LASTEXITCODE -ne 0) { return }
            # The web client's types are generated from the same document (stack §2): regenerate them in openapi, check them otherwise.
            $script = if ($env:LEPIDE_UPDATE_OPENAPI -eq '1') { 'api:generate' } else { 'api:check' }
            Push-Location $Web; try { npm run --silent $script } finally { Pop-Location }
        }
    }
    # Builds and signs the collector's MSI and reads it back; nothing is installed on this machine.
    installer    = {
        Invoke-Step 'installer' {
            & (Join-Path $Root 'scripts\build-collector-installer.ps1')
            if ($LASTEXITCODE -ne 0) { return }
            Invoke-DotnetTest 'tests\installer\Lepide.Tests.Installer.csproj' 'installer'
        }
    }
    e2e          = {
        if (Test-Path (Join-Path $Root 'tests\e2e\playwright.config.ts')) {
            Invoke-Step 'e2e' {
                Push-Location (Join-Path $Root 'tests\e2e'); try { npx playwright test } finally { Pop-Location }
            }
        }
        else {
            Skip-Step 'e2e' 'no end-to-end suite yet; Playwright is added at M1'
        }
    }
    deploy       = {
        Invoke-Step 'deploy' { & (Join-Path $Root 'scripts\deploy-dev.ps1') }
    }
}

$order = 'restore', 'lint', 'build', 'unit', 'architecture', 'integration', 'contract', 'installer', 'e2e', 'deploy'

if ($Stage -eq 'openapi') {
    $env:LEPIDE_UPDATE_OPENAPI = '1'
    try { & $stages['contract'] } finally { Remove-Item Env:\LEPIDE_UPDATE_OPENAPI }
}
elseif ($Stage -eq 'ci') {
    foreach ($s in $order) { & $stages[$s] }
}
else {
    & $stages[$Stage]
}

Write-Summary
exit 0
