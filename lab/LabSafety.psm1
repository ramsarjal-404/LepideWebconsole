# Guards shared by every lab script. The build machine is joined to a real company domain and is never a test target: the lab lives
# on its own Hyper-V switch with no external adapter, and every script that changes a machine checks that it runs inside the lab.

Set-StrictMode -Version Latest

$script:LabDomain = 'lab.lepide.test'
$script:LabNetBios = 'LAB'
$script:LabPrefix = '192.0.2'          # TEST-NET-1 (RFC 5737): never routed on the internet or the company network
$script:AllowedHosts = @('dc01', 'dc02', 'fs01', 'fs02', 'fs03', 'fs04', 'app01', 'wg01', 'client01')

function Get-LabConstants {
    [pscustomobject]@{
        Domain       = $script:LabDomain
        NetBios      = $script:LabNetBios
        Prefix       = $script:LabPrefix
        Gateway      = "$($script:LabPrefix).1"
        Dc01         = "$($script:LabPrefix).10"
        Fs01         = "$($script:LabPrefix).20"
        SwitchName   = 'LepideLab'
    }
}

function Assert-InsideLab {
    <#
    .SYNOPSIS Stops unless this machine is a lab machine: a lab host name, and either in no domain or in lab.lepide.test only.
    #>
    param([switch] $AllowWorkgroup)

    $name = $env:COMPUTERNAME.ToLowerInvariant()
    if ($script:AllowedHosts -notcontains $name) {
        throw "This script runs only on a lab machine ($($script:AllowedHosts -join ', ')); this is '$name'. Nothing was changed."
    }

    $system = Get-CimInstance Win32_ComputerSystem
    if ($system.PartOfDomain -and $system.Domain -ne $script:LabDomain) {
        throw "This machine is joined to '$($system.Domain)', not $($script:LabDomain). Nothing was changed."
    }

    if (-not $system.PartOfDomain -and -not $AllowWorkgroup) {
        throw "This machine is not in $($script:LabDomain) yet. Run build-domain.ps1 on dc01 first, or join it to the lab domain."
    }

    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })
    $outside = @($addresses | Where-Object { $_.IPAddress -notlike "$($script:LabPrefix).*" })
    if ($outside.Count -gt 0) {
        throw "This machine has addresses outside the lab network $($script:LabPrefix).0/24 ($($outside.IPAddress -join ', ')). The lab must not touch another network. Nothing was changed."
    }
}

function Assert-LabHost {
    <#
    .SYNOPSIS Checks the Hyper-V host before it creates lab machines: Hyper-V present, run elevated. Changes nothing on the host's own network.
    #>
    $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this from an elevated PowerShell (Hyper-V needs it).'
    }

    if (-not (Get-Command New-VM -ErrorAction SilentlyContinue)) {
        throw 'Hyper-V is not enabled on this machine. Enabling it is an installation step for IT to approve (BUILD-COMMAND.md, hard stops); this script does not do it.'
    }
}

function Get-LabSecret {
    <#
    .SYNOPSIS The lab administrator password: read from the lab secrets file outside the repository, or generated once and stored there
    (protected for the current user with DPAPI). It is a lab-only value, never a real credential, and is never committed.
    #>
    $folder = Join-Path $env:LOCALAPPDATA 'LepideLab'
    $file = Join-Path $folder 'lab-admin.secret'
    if (Test-Path $file) {
        return (Get-Content $file -Raw | ConvertTo-SecureString)
    }

    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $plain = 'Lab-' + [Convert]::ToBase64String($bytes).Replace('+', 'x').Replace('/', 'y').TrimEnd('=') + '-9a'
    $secure = ConvertTo-SecureString $plain -AsPlainText -Force
    $secure | ConvertFrom-SecureString | Set-Content -Path $file -Encoding ascii
    return $secure
}

function Write-LabManifest {
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [object] $Content)
    $folder = Split-Path $Path -Parent
    if ($folder) { New-Item -ItemType Directory -Force -Path $folder | Out-Null }
    $Content | ConvertTo-Json -Depth 8 | Set-Content -Path $Path -Encoding utf8
    Write-Host "Manifest written: $Path"
}

Export-ModuleMember -Function Get-LabConstants, Assert-InsideLab, Assert-LabHost, Get-LabSecret, Write-LabManifest
