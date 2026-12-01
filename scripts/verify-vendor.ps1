<#
.SYNOPSIS
  Checks the design-system packages in vendor\ against vendor\SHA256SUMS. Exit 1 on any mismatch or missing file.
  When the website's latest build is taken on purpose, update SHA256SUMS in the same change and record it.
#>
$Root = Split-Path $PSScriptRoot -Parent
$Vendor = Join-Path $Root 'vendor'
$failed = $false
foreach ($line in Get-Content (Join-Path $Vendor 'SHA256SUMS')) {
    if ($line -notmatch '^([0-9a-f]{64}) \*?(.+)$') { continue }
    $expected = $Matches[1]; $file = Join-Path $Vendor $Matches[2].Trim()
    if (-not (Test-Path $file)) { Write-Host "vendor: missing $($Matches[2])" -ForegroundColor Red; $failed = $true; continue }
    $actual = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { Write-Host "vendor: checksum mismatch for $($Matches[2]) ($actual)" -ForegroundColor Red; $failed = $true }
    else { Write-Host "vendor: $($Matches[2]) ok" }
}
if ($failed) { exit 1 }
$global:LASTEXITCODE = 0
