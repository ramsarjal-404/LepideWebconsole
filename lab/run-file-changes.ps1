<#
.SYNOPSIS
    GT-02 (core-collection.md §10.2, A-COLL-06): scripted file changes on fs01 over SMB from dc01, with the manifest the lab exit test checks.

.DESCRIPTION
    Run on dc01 inside the lab, elevated, as a lab domain administrator, after build-shares.ps1 (which made the GT02 share, gt-writer and
    gt-excluded) and after fs01 was added to the product with file auditing on. In the product, on the file server's Rules tab, a rule must
    exclude the user group GT02-Excluded (this script creates it), and the default rule must exclude the temporary names ~$* and *.tmp.

    Each identity reaches fs01 under its own server name, because Windows keeps one SMB credential per server name in a logon session:
    the administrator (setup only) as \\fs01, gt-writer as \\fs01.lab.lepide.test, gt-excluded as \\192.0.2.20. Every event therefore comes
    from dc01's address. The two test users get new random passwords for this run; they are held only in memory.

    Actions, one file each and 5 seconds apart so no two fall on the same file in one minute: create a file; modify a file; rename a
    file; move a file to a subfolder; delete a file; a Word save of a document (Word itself costs money and is not installed in the lab, so
    the script makes Word's own sequence of operations: write ~WRD0000.tmp, rename the document to ~WRL0001.tmp, rename ~WRD0000.tmp to the
    document, delete ~WRL0001.tmp: one modify of the document); and, as gt-excluded, add an allow entry on the folder Locked (its event is
    dropped by the rule, and the graph must show the entry).

    Writes lab/out/file-changes-<run>.json. Then: build.ps1 lab-exit with LEPIDE_LAB_CHANGES_MANIFEST set to it.
#>
[CmdletBinding()]
param([string] $OutFolder = (Join-Path $PSScriptRoot 'out'))

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabSafety.psm1') -Force
if ($env:COMPUTERNAME -ne 'DC01') { throw 'run-file-changes.ps1 runs on dc01 only.' }
Assert-InsideLab
Import-Module ActiveDirectory

$lab = Get-LabConstants
$nb = $lab.NetBios
$fqdn = "fs01.$($lab.Domain)"
$client = $lab.Dc01
$run = Get-Date -Format 'yyyyMMddHHmmss'
$folder = "run-$run"

function New-RandomPassword {
    $bytes = [byte[]]::new(24)
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    'Gt-' + [Convert]::ToBase64String($bytes).Replace('+', 'x').Replace('/', 'y').TrimEnd('=') + '-7b'
}

function Get-RunCredential([string] $Sam) {
    $plain = New-RandomPassword
    $secure = ConvertTo-SecureString $plain -AsPlainText -Force
    Set-ADAccountPassword -Identity $Sam -Reset -NewPassword $secure
    Enable-ADAccount -Identity $Sam
    [pscredential]::new("$nb\$Sam", $secure)
}

# The excluded user group of the product's rule.
if (-not (Get-ADGroup -Filter "SamAccountName -eq 'GT02-Excluded'")) {
    New-ADGroup -Name 'GT02-Excluded' -SamAccountName 'GT02-Excluded' -GroupScope Global -GroupCategory Security -Path "OU=Lab,$((Get-ADDomain).DistinguishedName)"
}
Add-ADGroupMember -Identity 'GT02-Excluded' -Members 'gt-excluded'

$writer = Get-ADUser 'gt-writer'
$excluded = Get-ADUser 'gt-excluded'
$reader = Get-ADUser 'gt-u8'

# Setup, as the administrator through \\fs01: the files the actions change, made well before the run's window.
$admin = "\\fs01\GT02\$folder"
New-Item -ItemType Directory -Path $admin, "$admin\Sub", "$admin\Locked" | Out-Null
foreach ($name in 'modify-me.txt', 'rename-me.txt', 'move-me.txt', 'delete-me.txt') { Set-Content -LiteralPath "$admin\$name" -Value "GT-02 $name" }
[IO.File]::WriteAllBytes("$admin\Report.docx", [Text.Encoding]::UTF8.GetBytes('GT-02 report, version 1'))
Write-Host 'Setup done; waiting past the minute so setup and run do not share a minute.'
Start-Sleep -Seconds 70
$now = Get-Date
Start-Sleep -Milliseconds ((60 - $now.Second) * 1000 - $now.Millisecond + 5000)

$writerDrive = New-PSDrive -Name GTW -PSProvider FileSystem -Root "\\$fqdn\GT02" -Credential (Get-RunCredential 'gt-writer')
$excludedDrive = New-PSDrive -Name GTX -PSProvider FileSystem -Root "\\$($lab.Fs01)\GT02" -Credential (Get-RunCredential 'gt-excluded')
$w = "GTW:\$folder"
$unc = "\\$fqdn\GT02\$folder"
$actions = New-Object System.Collections.Generic.List[object]
$started = (Get-Date).ToUniversalTime()

function Act {
    param([string] $Step, [string] $Operation, [string] $Path, $Actor, [scriptblock] $Do, [switch] $Dropped, $ExpectedGrant)
    & $Do
    $at = (Get-Date).ToUniversalTime()
    $action = [ordered]@{ step = $Step; at = $at.ToString('o'); operation = $Operation; path = $Path; actorSid = $Actor.SID.Value; actorName = "$nb\$($Actor.SamAccountName)"
        clientAddress = $client; dropped = [bool] $Dropped }
    if ($ExpectedGrant) { $action.expectedGrant = $ExpectedGrant }
    $actions.Add($action)
    Write-Host ("{0:HH:mm:ss} {1}" -f $at, $Step)
    Start-Sleep -Seconds 5
}

Act 'create' 'create' "$unc\created.txt" $writer { Set-Content -LiteralPath "$w\created.txt" -Value 'GT-02 created' }
Act 'modify' 'modify' "$unc\modify-me.txt" $writer { Add-Content -LiteralPath "$w\modify-me.txt" -Value 'GT-02 modified' }
Act 'rename' 'rename' "$unc\rename-me.txt" $writer { Rename-Item -LiteralPath "$w\rename-me.txt" -NewName 'renamed.txt' }
Act 'move' 'move' "$unc\move-me.txt" $writer { Move-Item -LiteralPath "$w\move-me.txt" -Destination "$w\Sub\move-me.txt" }
Act 'delete' 'delete' "$unc\delete-me.txt" $writer { Remove-Item -LiteralPath "$w\delete-me.txt" }
Act 'word save' 'modify' "$unc\Report.docx" $writer {
    [IO.File]::WriteAllBytes((Join-Path (Get-PSDrive GTW).Root "$folder\~WRD0000.tmp"), [Text.Encoding]::UTF8.GetBytes('GT-02 report, version 2'))
    Rename-Item -LiteralPath "$w\Report.docx" -NewName '~WRL0001.tmp'
    Rename-Item -LiteralPath "$w\~WRD0000.tmp" -NewName 'Report.docx'
    Remove-Item -LiteralPath "$w\~WRL0001.tmp"
}

$x = "GTX:\$folder\Locked"
Act 'permission change by an excluded user' 'permission_change' "$unc\Locked" $excluded -Dropped -ExpectedGrant ([ordered]@{
        sid = $reader.SID.Value; allow = $true; mask = 0x1200A9; inheritanceFlags = 3; propagationFlags = 0; inherited = $false }) {
    $acl = Get-Acl -LiteralPath $x
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($reader.SID, [Security.AccessControl.FileSystemRights] 0x1200A9, 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $x -AclObject $acl
}

$finished = (Get-Date).ToUniversalTime()
Remove-PSDrive $writerDrive, $excludedDrive -ErrorAction SilentlyContinue
foreach ($sam in 'gt-writer', 'gt-excluded') { Set-ADAccountPassword -Identity $sam -Reset -NewPassword (ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force) }

Write-LabManifest -Path (Join-Path $OutFolder "file-changes-$run.json") -Content ([ordered]@{
        run = $run; host = $fqdn; startedAt = $started.ToString('o'); finishedAt = $finished.ToString('o'); actions = $actions })
Write-Host 'Next: build.ps1 lab-exit with LEPIDE_LAB_CHANGES_MANIFEST set to this file. The test waits up to 5 minutes after the last action.'
