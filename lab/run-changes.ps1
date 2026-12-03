<#
.SYNOPSIS
    The M2 change script (QA strategy, Lab): a scripted sequence of directory and logon changes on lab.lepide.test, with an expected-results
    manifest the nightly comparison (GT-11, M2 exit) checks the product against.

.DESCRIPTION
    Run on dc01 inside the lab, elevated, after build-domain.ps1. Each step records what the product must show: operation, actor, target,
    the changed values, and the time window. File steps join at M4 with build-shares.ps1.

    Steps: create a user and a group; modify three attributes of the user at once; add and remove a member; disable and enable; reset a
    password; move the user to another unit; rename the group; edit a Group Policy; five failed logons to a lockout, then an unlock;
    delete the user and the group.
#>
[CmdletBinding()]
param([string] $OutFolder = (Join-Path $PSScriptRoot 'out'))

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabSafety.psm1') -Force
if ($env:COMPUTERNAME -ne 'DC01') { throw 'run-changes.ps1 runs on dc01 only.' }
Assert-InsideLab
Import-Module ActiveDirectory
Import-Module GroupPolicy

$lab = Get-LabConstants
$domainDn = (Get-ADDomain).DistinguishedName
$actor = "$($lab.NetBios)\$env:USERNAME"
$run = Get-Date -Format 'yyyyMMddHHmmss'
$sam = "chg$run".Substring(0, 15)
$group = "grp-chg-$run"
$units = @(Get-ADOrganizationalUnit -SearchBase "OU=Lab,$domainDn" -SearchScope OneLevel -Filter * | Sort-Object Name)
if ($units.Count -lt 2) { throw 'Run build-domain.ps1 first.' }

$expected = New-Object System.Collections.Generic.List[object]
function Step {
    param([string] $Category, [string] $Operation, [string] $Target, [hashtable] $Values = @{}, [scriptblock] $Do)
    $from = (Get-Date).ToUniversalTime()
    & $Do
    $to = (Get-Date).ToUniversalTime().AddSeconds(2)
    $expected.Add([ordered]@{ category = $Category; operation = $Operation; actor = $actor; target = $Target; values = $Values; from = $from.ToString('o'); to = $to.ToString('o') })
    Start-Sleep -Seconds 2
}

function New-Password {
    $bytes = New-Object byte[] 18
    [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    ConvertTo-SecureString ('Ch-' + [Convert]::ToBase64String($bytes) + '5q') -AsPlainText -Force
}

$password = New-Password
Step 'directory_change' 'create' $sam @{} { New-ADUser -Name $sam -SamAccountName $sam -UserPrincipalName "$sam@$($lab.Domain)" -Path $units[0].DistinguishedName -AccountPassword $password -Enabled $true }
Step 'directory_change' 'create' $group @{} { New-ADGroup -Name $group -SamAccountName $group -GroupScope Global -GroupCategory Security -Path $units[0].DistinguishedName }
Step 'directory_change' 'modify' $sam @{ title = 'Analyst'; department = 'Finance'; telephoneNumber = '+1 555 0100' } {
    Set-ADUser $sam -Title 'Analyst' -Department 'Finance' -OfficePhone '+1 555 0100'
}
Step 'directory_change' 'add_member' $group @{ member = $sam } { Add-ADGroupMember $group -Members $sam }
Step 'directory_change' 'remove_member' $group @{ member = $sam } { Remove-ADGroupMember $group -Members $sam -Confirm:$false }
Step 'directory_change' 'disable' $sam @{} { Disable-ADAccount $sam }
Step 'directory_change' 'enable' $sam @{} { Enable-ADAccount $sam }
$password = New-Password
Step 'directory_change' 'password_reset' $sam @{} { Set-ADAccountPassword $sam -Reset -NewPassword $password }
Step 'directory_change' 'move' $sam @{ from = $units[0].DistinguishedName; to = $units[1].DistinguishedName } {
    Get-ADUser $sam | Move-ADObject -TargetPath $units[1].DistinguishedName
}
Step 'directory_change' 'rename' $group @{ new = "$group-r" } { Get-ADGroup $group | Rename-ADObject -NewName "$group-r" }
Step 'policy_change' 'modify' 'Lab Policy 01' @{ setting = 'HKLM\Software\Policies\LepideLab\Marker' } {
    Set-GPRegistryValue -Name 'Lab Policy 01' -Key 'HKLM\Software\Policies\LepideLab' -ValueName 'Marker' -Type String -Value $run | Out-Null
}

# Five wrong passwords lock the account (threshold 5 from build-domain.ps1): five logon_failed and one lockout, stored once.
$wrong = New-Password
$credential = New-Object Management.Automation.PSCredential ("$($lab.NetBios)\$sam", $wrong)
Step 'logon' 'lockout' $sam @{ failedAttempts = 5 } {
    for ($i = 0; $i -lt 5; $i++) {
        try { Get-ADUser $sam -Credential $credential -Server $env:COMPUTERNAME | Out-Null } catch { }
    }
}
Step 'directory_change' 'modify' $sam @{ lockoutTime = '0' } { Unlock-ADAccount $sam }

Step 'directory_change' 'delete' $sam @{} { Remove-ADUser $sam -Confirm:$false }
Step 'directory_change' 'delete' "$group-r" @{} { Remove-ADGroup "$group-r" -Confirm:$false }

Write-LabManifest -Path (Join-Path $OutFolder "changes-$run.json") -Content ([ordered]@{ run = $run; domain = $lab.Domain; actor = $actor; expected = $expected })
Write-Host "Expected events: $($expected.Count). Compare with the product after the collector's next batches."
