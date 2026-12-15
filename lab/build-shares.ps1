<#
.SYNOPSIS
    GT-03 (core-collection.md §10.2): builds the permission patterns on fs01, then writes the manifest from Windows' own access check.

.DESCRIPTION
    Run on fs01 inside the lab, elevated, as a lab domain administrator, after build-domain.ps1 and after fs01 joined lab.lepide.test.

    1. Directory objects for the patterns, in OU=Lab: users gt-u1 to gt-u8, gt-writer and gt-excluded (GT-02), computer gt-pc1, a chain of
       six nested groups (gt-n1 holds gt-n2 ... gt-n6 holds gt-u1), gt-g-local (held by the fs01 local group GT03-Local). Passwords are
       random, synthetic and not kept.
    2. Shares: GT03 (C:\GT03\Data, share Everyone full control), GT03RO (C:\GT03\ReadOnly, share Domain Users read: narrower than the
       folder) and GT02 (C:\GT02, for run-file-changes.ps1).
    3. The patterns, one folder each under GT03 (§10.2's list): direct; nested six deep; inherited; inheritance off; explicit deny on a
       folder open to Domain Users; share narrower than folder; local group holding a domain group; Domain Users; a folder moved within the
       volume that kept its old inherited entries; no-propagate (one level: the grandchild differs); inherit-only; Creator Owner tree with
       folders owned by different users; deny on Everyone with allow on Domain Users; deny on Domain Users with allow on Authenticated
       Users; this folder only (the child differs); an owner with no entry; an Owner Rights entry that removes the owner's implicit rights.
    4. The manifest, lab/out/shares-<run>.json: for every identity (all domain users and computers, and fs01's local users) and every
       folder, the mask from AuthzAccessCheck on the folder intersected with AuthzAccessCheck on the share (LabAccessCheck.psm1). Grants
       are the folder's DACL as Get-Acl reads it. No rule of the product is used.

    -Rebuild removes C:\GT03, C:\GT02 and the three shares first. The directory objects are kept and reused.
#>
[CmdletBinding()]
param([string] $OutFolder = (Join-Path $PSScriptRoot 'out'), [switch] $Rebuild)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabSafety.psm1') -Force
if ($env:COMPUTERNAME -ne 'FS01') { throw 'build-shares.ps1 runs on fs01 only.' }
Assert-InsideLab
Import-Module (Join-Path $PSScriptRoot 'LabAccessCheck.psm1') -Force
Add-Type -AssemblyName System.DirectoryServices.AccountManagement

$lab = Get-LabConstants
$host_ = "fs01.$($lab.Domain)"
$nb = $lab.NetBios
$domainDn = ($lab.Domain.Split('.') | ForEach-Object { "DC=$_" }) -join ','
$run = Get-Date -Format 'yyyyMMddHHmmss'
$context = [DirectoryServices.AccountManagement.PrincipalContext]::new('Domain', $lab.Domain, "OU=Lab,$domainDn")
$domainContext = [DirectoryServices.AccountManagement.PrincipalContext]::new('Domain', $lab.Domain)

function New-RandomPassword {
    $bytes = [byte[]]::new(24)
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    'Gt-' + [Convert]::ToBase64String($bytes).Replace('+', 'x').Replace('/', 'y').TrimEnd('=') + '-7b'
}

function Get-OrNewUser([string] $Sam) {
    $user = [DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($context, $Sam)
    if (-not $user) {
        $user = [DirectoryServices.AccountManagement.UserPrincipal]::new($context, $Sam, (New-RandomPassword), $true)
        $user.UserPrincipalName = "$Sam@$($lab.Domain)"
        $user.Save()
    }
    $user
}

function Get-OrNewGroup([string] $Sam) {
    $group = [DirectoryServices.AccountManagement.GroupPrincipal]::FindByIdentity($context, $Sam)
    if (-not $group) {
        $group = [DirectoryServices.AccountManagement.GroupPrincipal]::new($context, $Sam)
        $group.IsSecurityGroup = $true
        $group.GroupScope = 'Global'
        $group.Save()
    }
    $group
}

function Add-GroupMember($Group, $Member) {
    if (-not $Group.Members.Contains($Member)) {
        $Group.Members.Add($Member)
        $Group.Save()
    }
}

# 1. Directory objects.
$users = @{}
foreach ($sam in 'gt-u1', 'gt-u2', 'gt-u3', 'gt-u4', 'gt-u5', 'gt-u6', 'gt-u7', 'gt-u8', 'gt-writer', 'gt-excluded') { $users[$sam] = Get-OrNewUser $sam }
if (-not [DirectoryServices.AccountManagement.ComputerPrincipal]::FindByIdentity($context, 'gt-pc1')) {
    $pc = [DirectoryServices.AccountManagement.ComputerPrincipal]::new($context, 'gt-pc1', (New-RandomPassword), $true)
    $pc.Save()
}

$chain = 1..6 | ForEach-Object { Get-OrNewGroup "gt-n$_" }
for ($i = 0; $i -lt 5; $i++) { Add-GroupMember $chain[$i] $chain[$i + 1] }
Add-GroupMember $chain[5] $users['gt-u1']
$localDomainGroup = Get-OrNewGroup 'gt-g-local'
Add-GroupMember $localDomainGroup $users['gt-u3']

$machine = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
$localGroup = $machine.Children | Where-Object { $_.SchemaClassName -eq 'Group' -and $_.Name -eq 'GT03-Local' }
if (-not $localGroup) {
    $localGroup = $machine.Create('group', 'GT03-Local')
    $localGroup.SetInfo()
}
$localGroupAdsi = [ADSI]"WinNT://$env:COMPUTERNAME/GT03-Local,group"
if (-not $localGroupAdsi.IsMember("WinNT://$nb/gt-g-local")) { $localGroupAdsi.Add("WinNT://$nb/gt-g-local") }

# 2. Shares and roots.
if ($Rebuild) {
    foreach ($share in 'GT03', 'GT03RO', 'GT02') { if (Get-SmbShare -Name $share -ErrorAction SilentlyContinue) { Remove-SmbShare -Name $share -Force } }
    foreach ($path in 'C:\GT03', 'C:\GT02') { if (Test-Path $path) { Remove-Item -LiteralPath $path -Recurse -Force } }
}
if (Test-Path 'C:\GT03') { throw 'C:\GT03 exists. Run with -Rebuild to start again from nothing.' }

$data = 'C:\GT03\Data'
$readOnly = 'C:\GT03\ReadOnly'
New-Item -ItemType Directory -Force -Path $data, $readOnly, 'C:\GT02\Locked' | Out-Null

function Rule([string] $Who, [int64] $Mask, [string] $Type = 'Allow', [string] $Inherit = 'ContainerInherit,ObjectInherit', [string] $Propagate = 'None') {
    $identity = if ($Who -like 'S-1-*') { [Security.Principal.SecurityIdentifier]::new($Who) } else { [Security.Principal.NTAccount]::new($Who) }
    [Security.AccessControl.FileSystemAccessRule]::new($identity, [Security.AccessControl.FileSystemRights] [int] $Mask, $Inherit, $Propagate, $Type)
}

$Full = 0x1F01FF; $Modify = 0x1301BF; $Read = 0x1200A9; $Write = 0x116
$admins = 'S-1-5-32-544'; $system = 'S-1-5-18'; $everyone = 'S-1-1-0'; $authUsers = 'S-1-5-11'; $creatorOwner = 'S-1-3-0'; $ownerRights = 'S-1-3-4'
$domainUsers = "$nb\Domain Users"

function Set-Folder([string] $Path, [object[]] $Rules, [switch] $Inherit, [string] $Owner) {
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    $acl = Get-Acl -LiteralPath $Path
    if (-not $Inherit) {
        # Inheritance off: only the entries given, with the administrators and SYSTEM so the lab can manage the folder.
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($existing in @($acl.Access)) { [void] $acl.RemoveAccessRuleSpecific($existing) }
        $acl.AddAccessRule((Rule $admins $Full)); $acl.AddAccessRule((Rule $system $Full))
    }
    foreach ($r in $Rules) { $acl.AddAccessRule($r) }
    Set-Acl -LiteralPath $Path -AclObject $acl
    if ($Owner) { & icacls $Path /setowner $Owner /q | Out-Null; if ($LASTEXITCODE -ne 0) { throw "icacls /setowner $Owner failed on $Path" } }
}

Set-Folder $data @((Rule $domainUsers $Read))
Set-Folder $readOnly @((Rule $domainUsers $Modify))
Set-Folder 'C:\GT02' @((Rule "$nb\gt-writer" $Full), (Rule "$nb\gt-excluded" $Full))
New-SmbShare -Name 'GT03' -Path $data -FullAccess 'Everyone' | Out-Null
New-SmbShare -Name 'GT03RO' -Path $readOnly -ReadAccess $domainUsers | Out-Null
New-SmbShare -Name 'GT02' -Path 'C:\GT02' -FullAccess 'Everyone' | Out-Null

# 3. The patterns.
Set-Folder "$data\Direct" @((Rule "$nb\gt-u4" $Modify))
Set-Folder "$data\Nested" @((Rule "$nb\gt-n1" $Read))
Set-Folder "$data\Inherited" @((Rule "$nb\gt-u5" $Modify))
New-Item -ItemType Directory -Path "$data\Inherited\Child" | Out-Null
Set-Folder "$data\Protected" @((Rule "$nb\gt-u6" $Read))
Set-Folder "$data\DenyUser" @((Rule "$nb\gt-u7" $Write 'Deny'), (Rule $domainUsers $Modify))
Set-Folder "$data\LocalGroup" @((Rule "$env:COMPUTERNAME\GT03-Local" $Modify))
Set-Folder "$data\DomainUsers" @((Rule $domainUsers $Read))
Set-Folder "$data\Plain" @((Rule "$nb\gt-u8" $Read))
New-Item -ItemType Directory -Path "$data\Inherited\Moving\Moved" | Out-Null
Move-Item -LiteralPath "$data\Inherited\Moving\Moved" -Destination "$data\Plain\Moved"
Set-Folder "$data\NoPropagate" @((Rule "$nb\gt-u4" $Read 'Allow' 'ContainerInherit,ObjectInherit' 'NoPropagateInherit'))
New-Item -ItemType Directory -Path "$data\NoPropagate\A\B" | Out-Null
Set-Folder "$data\InheritOnly" @((Rule "$nb\gt-u6" $Modify 'Allow' 'ContainerInherit,ObjectInherit' 'InheritOnly'))
New-Item -ItemType Directory -Path "$data\InheritOnly\Child" | Out-Null
Set-Folder "$data\CreatorOwner" @((Rule $creatorOwner $Full 'Allow' 'ContainerInherit,ObjectInherit' 'InheritOnly'), (Rule $domainUsers $Modify))
New-Item -ItemType Directory -Path "$data\CreatorOwner\OwnedByU1", "$data\CreatorOwner\OwnedByU2" | Out-Null
& icacls "$data\CreatorOwner\OwnedByU1" /setowner "$nb\gt-u1" /q | Out-Null
& icacls "$data\CreatorOwner\OwnedByU2" /setowner "$nb\gt-u2" /q | Out-Null
Set-Folder "$data\DenyEveryone" @((Rule $everyone $Write 'Deny'), (Rule $domainUsers $Modify))
Set-Folder "$data\DenyDomainUsers" @((Rule $domainUsers $Write 'Deny'), (Rule $authUsers $Modify))
Set-Folder "$data\ThisFolderOnly" @((Rule "$nb\gt-u7" $Modify 'Allow' 'None'))
New-Item -ItemType Directory -Path "$data\ThisFolderOnly\Child" | Out-Null
Set-Folder "$data\OwnerNoEntry" @() -Owner "$nb\gt-u2"
Set-Folder "$data\OwnerRights" @((Rule $ownerRights $Read)) -Owner "$nb\gt-u3"

# 4. The manifest from Windows' own access check.
$identities = New-Object System.Collections.Generic.List[object]
$searcher = [DirectoryServices.AccountManagement.PrincipalSearcher]::new([DirectoryServices.AccountManagement.UserPrincipal]::new($domainContext))
foreach ($u in $searcher.FindAll()) { $identities.Add([ordered]@{ sid = $u.Sid.Value; name = "$nb\$($u.SamAccountName)"; kind = 'user' }) }
$searcher = [DirectoryServices.AccountManagement.PrincipalSearcher]::new([DirectoryServices.AccountManagement.ComputerPrincipal]::new($domainContext))
foreach ($c in $searcher.FindAll()) { $identities.Add([ordered]@{ sid = $c.Sid.Value; name = "$nb\$($c.SamAccountName)"; kind = 'computer' }) }
foreach ($l in Get-LocalUser) { $identities.Add([ordered]@{ sid = $l.SID.Value; name = "$env:COMPUTERNAME\$($l.Name)"; kind = 'user' }) }

$folders = New-Object System.Collections.Generic.List[object]
$check = [LepideLab.AccessCheck]::new()
try {
    foreach ($share in @(@{ Name = 'GT03'; Path = $data }, @{ Name = 'GT03RO'; Path = $readOnly })) {
        $paths = @($share.Path) + @(Get-ChildItem -LiteralPath $share.Path -Directory -Recurse | ForEach-Object FullName)
        foreach ($local in $paths) {
            $unc = "\\$host_\$($share.Name)" + $local.Substring($share.Path.Length)
            $access = foreach ($identity in $identities) {
                $mask = Get-EffectiveMask -Check $check -Sid $identity.sid -FolderPath $local -ShareName $share.Name
                if ($mask -ne 0) { [ordered]@{ sid = $identity.sid; mask = $mask } }
            }
            $owner = (Get-Acl -LiteralPath $local).GetOwner([Security.Principal.SecurityIdentifier]).Value
            $folders.Add([ordered]@{ path = $unc; owner = $owner; grants = @(Get-ManifestGrants $local); access = @($access) })
            Write-Host ("{0}: {1} identities with access" -f $unc, @($access).Count)
        }
    }
}
finally {
    $check.Dispose()
}

Write-LabManifest -Path (Join-Path $OutFolder "shares-$run.json") -Content ([ordered]@{ run = $run; host = $host_; identities = $identities; folders = $folders })
Write-Host 'Next: wait for the collector to scan fs01 (or Scan now on the File servers tab), then run build.ps1 lab-exit with LEPIDE_LAB_SHARES_MANIFEST set to this file.'
