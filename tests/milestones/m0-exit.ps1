<#
.SYNOPSIS
  M0 exit test (build order, M0): build.ps1 ci is green on the skeleton, and turns red when the style lint rule
  and the module-boundary rule are each broken on purpose. Every deliberate break is undone in a finally block.
  Writes a result line per check and exits 1 if any check did not behave as required.
#>
$ErrorActionPreference = 'Continue'  # native tools write warnings to stderr; results are judged by exit codes
$Root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$BuildScript = Join-Path $Root 'build.ps1'
$Log = Join-Path $Root 'artifacts\m0-exit-detail.log'
New-Item -ItemType Directory -Force (Split-Path $Log) | Out-Null
Set-Content -Path $Log -Value "M0 exit test $(Get-Date -Format o)"
$results = New-Object System.Collections.Generic.List[object]

function Invoke-Build([string]$Stage) {
    # Start-Process with files, not a pipe: Windows PowerShell mangles nested stderr streams and exit codes.
    $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
    try {
        $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$BuildScript`"", $Stage) `
            -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -Wait -PassThru
        $text = ([IO.File]::ReadAllText($out)) + ([IO.File]::ReadAllText($err))
        Add-Content -Path $Log -Value "----- build.ps1 $Stage (exit $($p.ExitCode)) -----`n$text"
        return [pscustomobject]@{ Code = $p.ExitCode; Output = $text }
    }
    finally { Remove-Item $out, $err -ErrorAction SilentlyContinue }
}

function Add-Result([string]$Check, [bool]$Ok, [string]$Evidence) {
    $results.Add([pscustomobject]@{ Check = $Check; Result = $(if ($Ok) { 'passed' } else { 'FAILED' }); Evidence = $Evidence })
}

$statusBefore = (& git -C $Root status --porcelain) -join "`n"

# 1. Green on the skeleton.
$ci = Invoke-Build 'ci'
Add-Result 'build.ps1 ci is green on the skeleton' ($ci.Code -eq 0) "exit $($ci.Code)"
if ($ci.Code -ne 0) { Write-Host $ci.Output }

# 2. Style lint rule broken on purpose: a hex colour, a pixel font size and a stylesheet in the web source.
$badTsx = Join-Path $Root 'src\web\src\app\DeliberateBreak.tsx'
$badCss = Join-Path $Root 'src\web\src\app\deliberate-break.css'
try {
    Set-Content -Path $badTsx -Encoding utf8 -Value "export const deliberateBreak = { color: '#c0ffee', fontSize: 13 };"
    Set-Content -Path $badCss -Encoding utf8 -Value '.deliberate { color: red; }'
    $lint = Invoke-Build 'ci'
    $found = @([regex]::Matches($lint.Output, 'no-hex-colour|no-px-font-size|no-stylesheet') | ForEach-Object { $_.Value } | Sort-Object -Unique)
    $ok = $lint.Code -ne 0 -and $found.Count -eq 3 -and $lint.Output -match "Stage 'lint' FAILED"
    Add-Result 'build.ps1 ci turns red at the lint stage when the style rule is broken' $ok "exit $($lint.Code); findings: $($found -join ', ')"
}
finally {
    Remove-Item $badTsx, $badCss -ErrorAction SilentlyContinue
}
$lintAfter = Invoke-Build 'lint'
Add-Result 'lint stage is green again after the break is removed' ($lintAfter.Code -eq 0) "exit $($lintAfter.Code)"

# 3. Module-boundary rule broken on purpose: Auditor references Trust (compiles, so only the rule can catch it).
$auditorProj = Join-Path $Root 'src\server\Lepide.Auditor\Lepide.Auditor.csproj'
$badCs = Join-Path $Root 'src\server\Lepide.Auditor\DeliberateBreak.cs'
$projBackup = Get-Content $auditorProj -Raw
# Adding a project reference rewrites the lock file of every project that depends on Auditor; keep them all.
$lockBackups = @{}
Get-ChildItem -Path $Root -Recurse -Filter packages.lock.json -File | Where-Object { $_.FullName -notmatch '\\(bin|obj|node_modules)\\' } |
    ForEach-Object { $lockBackups[$_.FullName] = [IO.File]::ReadAllText($_.FullName) }
try {
    $broken = $projBackup.Replace('<ProjectReference Include="../Lepide.Infrastructure/Lepide.Infrastructure.csproj" />',
        "<ProjectReference Include=`"../Lepide.Infrastructure/Lepide.Infrastructure.csproj`" />`n    <ProjectReference Include=`"../Lepide.Trust/Lepide.Trust.csproj`" />")
    [IO.File]::WriteAllText($auditorProj, $broken)
    Set-Content -Path $badCs -Encoding utf8 -Value 'namespace Lepide.Auditor; internal static class DeliberateBreak { internal static string Name => new Lepide.Trust.TrustModule().Name; }'
    & dotnet restore (Join-Path $Root 'Lepide.slnx') --nologo --force-evaluate *>&1 | Out-Null
    # Restore in locked mode would refuse the deliberately changed references, so this run starts at the build stage.
    $build = Invoke-Build 'build'
    $arch = Invoke-Build 'architecture'
    $ok = $build.Code -eq 0 -and $arch.Code -ne 0 -and $arch.Output -match 'Lepide.Auditor depends on another module|Lepide.Auditor references Lepide.Trust' -and $arch.Output -match "Stage 'architecture' FAILED"
    Add-Result 'architecture stage turns red when a module references another module (build still green)' $ok "build exit $($build.Code); architecture exit $($arch.Code)"
}
finally {
    [IO.File]::WriteAllText($auditorProj, $projBackup)
    foreach ($entry in $lockBackups.GetEnumerator()) { [IO.File]::WriteAllText($entry.Key, $entry.Value) }
    Remove-Item $badCs -ErrorAction SilentlyContinue
    & dotnet restore (Join-Path $Root 'Lepide.slnx') --nologo --locked-mode *>&1 | Out-Null
}

# 4. Green again after both breaks are removed.
$ciAfter = Invoke-Build 'ci'
Add-Result 'build.ps1 ci is green again after both breaks are removed' ($ciAfter.Code -eq 0) "exit $($ciAfter.Code)"

$results | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
$statusAfter = (& git -C $Root status --porcelain) -join "`n"
Add-Result 'the working tree is as it was before the exit test' ($statusAfter -eq $statusBefore) "before: [$statusBefore] after: [$statusAfter]"
$results | Select-Object -Last 1 | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
if ($results.Result -contains 'FAILED') { exit 1 }
exit 0
