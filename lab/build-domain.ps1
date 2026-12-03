<#
.SYNOPSIS
    Builds the lab domain lab.lepide.test on dc01 (QA strategy, Lab): promotes the domain, then creates users, groups, organisational units
    and Group Policy objects, and turns on the native auditing the Active Directory connector reads.

.DESCRIPTION
    Run on dc01 inside the lab, elevated. First run (dc01 still a workgroup server): installs the AD DS role and promotes the forest; the
    machine restarts. Second run: creates the objects for -Scale small (500 users, 50 groups, 10 units, 5 GPOs) or full (5,000 users, 500
    groups, 50 units, 20 GPOs), sets the audit policy and the directory SACL, and writes out\domain-manifest.json. Every name is synthetic;
    user passwords are random and not kept (the change script resets the ones it needs).

    The script stops unless it runs on a machine called dc01 whose only network is 192.0.2.0/24 (LabSafety.psm1).
#>
[CmdletBinding()]
param(
    [ValidateSet('small', 'full')] [string] $Scale = 'small',
    [string] $OutFolder = (Join-Path $PSScriptRoot 'out')
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabSafety.psm1') -Force
$lab = Get-LabConstants
if ($env:COMPUTERNAME -ne 'DC01') { throw 'build-domain.ps1 runs on dc01 only.' }
Assert-InsideLab -AllowWorkgroup

$system = Get-CimInstance Win32_ComputerSystem
if (-not $system.PartOfDomain -or $system.DomainRole -lt 4) {
    Write-Host "Phase 1: installing AD DS and creating the forest $($lab.Domain). The machine restarts; run this script again afterwards."
    Install-WindowsFeature AD-Domain-Services, GPMC -IncludeManagementTools | Out-Null
    Import-Module ADDSDeployment
    Install-ADDSForest -DomainName $lab.Domain -DomainNetbiosName $lab.NetBios -SafeModeAdministratorPassword (Get-LabSecret) `
        -InstallDns -ForestMode WinThreshold -DomainMode WinThreshold -Force
    return
}

Import-Module ActiveDirectory
Import-Module GroupPolicy
$sizes = @{ small = @{ Users = 500; Groups = 50; Units = 10; Gpos = 5 }; full = @{ Users = 5000; Groups = 500; Units = 50; Gpos = 20 } }[$Scale]
$domainDn = (Get-ADDomain).DistinguishedName
$root = "OU=Lab,$domainDn"
$manifest = [ordered]@{ domain = $lab.Domain; scale = $Scale; createdAt = (Get-Date).ToUniversalTime().ToString('o'); units = @(); groups = @(); users = @(); gpos = @(); nesting = @() }

function New-Password {
    $bytes = New-Object byte[] 18
    [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    ConvertTo-SecureString ('Lu-' + [Convert]::ToBase64String($bytes) + '7z') -AsPlainText -Force
}

Write-Host "Phase 2: creating $($sizes.Users) users, $($sizes.Groups) groups, $($sizes.Units) units and $($sizes.Gpos) GPOs."
if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$root'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name 'Lab' -Path $domainDn -ProtectedFromAccidentalDeletion $false
}

$departments = 'Finance', 'Sales', 'Engineering', 'Legal', 'HR', 'Operations', 'Marketing', 'Support', 'Research', 'Facilities'
$units = @()
for ($u = 1; $u -le $sizes.Units; $u++) {
    $name = '{0}-{1:D2}' -f $departments[($u - 1) % $departments.Count], $u
    $dn = "OU=$name,$root"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $name -Path $root -ProtectedFromAccidentalDeletion $false
    }
    $units += $dn
    $manifest.units += $dn
}

$groupDns = @()
for ($g = 1; $g -le $sizes.Groups; $g++) {
    $name = 'grp-{0:D3}' -f $g
    $path = $units[($g - 1) % $units.Count]
    if (-not (Get-ADGroup -Filter "SamAccountName -eq '$name'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $name -SamAccountName $name -GroupScope Global -GroupCategory Security -Path $path
    }
    $groupDns += "CN=$name,$path"
    $manifest.groups += $name
}

for ($i = 1; $i -le $sizes.Users; $i++) {
    $sam = 'user{0:D4}' -f $i
    $path = $units[($i - 1) % $units.Count]
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name $sam -SamAccountName $sam -UserPrincipalName "$sam@$($lab.Domain)" -GivenName 'Lab' -Surname ('User {0:D4}' -f $i) `
            -DisplayName ('Lab User {0:D4}' -f $i) -EmailAddress "$sam@$($lab.Domain)" -Path $path -AccountPassword (New-Password) -Enabled $true
    }
    # Each user is in one group by number, so the manifest can say who is where.
    $group = 'grp-{0:D3}' -f ((($i - 1) % $sizes.Groups) + 1)
    Add-ADGroupMember -Identity $group -Members $sam
    $manifest.users += [ordered]@{ sam = $sam; unit = $path; group = $group }
}

# A chain six deep (grp-001 holds grp-002 ... holds grp-007) and one circular pair, for the closure.
for ($g = 1; $g -le 6; $g++) {
    $parent = 'grp-{0:D3}' -f $g; $child = 'grp-{0:D3}' -f ($g + 1)
    Add-ADGroupMember -Identity $parent -Members $child
    $manifest.nesting += "$child in $parent"
}
Add-ADGroupMember -Identity 'grp-010' -Members 'grp-011'
Add-ADGroupMember -Identity 'grp-011' -Members 'grp-010'
$manifest.nesting += 'grp-011 in grp-010', 'grp-010 in grp-011'

for ($p = 1; $p -le $sizes.Gpos; $p++) {
    $name = 'Lab Policy {0:D2}' -f $p
    if (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) {
        New-GPO -Name $name | New-GPLink -Target $units[($p - 1) % $units.Count] | Out-Null
    }
    $manifest.gpos += $name
}

# Lockout after 5 failures for 15 minutes, so the change script can produce lockouts (4740).
Set-ADDefaultDomainPasswordPolicy -Identity $lab.Domain -LockoutThreshold 5 -LockoutDuration '00:15:00' -LockoutObservationWindow '00:15:00'

# Native auditing (A-12): the subcategories the connector reads, forced over legacy categories, a larger Security log, and a SACL on the
# domain root for every write, create and delete by anyone.
$subcategories = 'Directory Service Changes', 'Directory Service Access', 'User Account Management', 'Security Group Management',
    'Computer Account Management', 'Logon', 'Logoff', 'Account Lockout', 'Kerberos Authentication Service', 'Credential Validation',
    'Audit Policy Change', 'Authentication Policy Change', 'Other Account Management Events'
foreach ($sub in $subcategories) { auditpol /set /subcategory:"$sub" /success:enable /failure:enable | Out-Null }
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
wevtutil sl Security /ms:1073741824

$everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
$acl = Get-Acl "AD:\$domainDn" -Audit
$rights = [DirectoryServices.ActiveDirectoryRights]'WriteProperty, CreateChild, DeleteChild, Delete, DeleteTree, WriteDacl, WriteOwner, ExtendedRight'
$rule = New-Object DirectoryServices.ActiveDirectoryAuditRule $everyone, $rights, 'Success, Failure', ([DirectoryServices.ActiveDirectorySecurityInheritance]::All)
$acl.AddAuditRule($rule)
Set-Acl "AD:\$domainDn" -AclObject $acl

$manifest.auditing = [ordered]@{ subcategories = $subcategories; securityLogBytes = 1073741824; sacl = 'Everyone: write, create, delete, permissions, owner, extended rights; all descendants' }
Write-LabManifest -Path (Join-Path $OutFolder 'domain-manifest.json') -Content $manifest
Write-Host 'Done. Create the source account the product will use (see the Add data source screen for its rights) and record it in the lab notes.'
