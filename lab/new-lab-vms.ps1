<#
.SYNOPSIS
    Creates the small lab (QA strategy, Lab): dc01 and fs01, Windows Server 2022 evaluation, 2 GB each, on a Hyper-V switch of their own.

.DESCRIPTION
    Run on the Hyper-V host, elevated, after IT has approved enabling Hyper-V. The script never downloads anything: pass the path of a Windows
    Server 2022 evaluation ISO you obtained yourself. The machines get an Internal switch, "LepideLab", with the host at 192.0.2.1 and no
    NAT and no external adapter, so nothing in the lab can reach the company network or the internet, and the company domain cannot see
    the lab. The host's other adapters are not touched.

    After the machines exist, install Windows on each from the console (Hyper-V Manager), set the computer name (dc01, fs01) and the
    address (192.0.2.10, 192.0.2.20; mask 255.255.255.0; DNS 192.0.2.10), then copy the lab folder into each and run build-domain.ps1 on
    dc01 and build-shares.ps1 on fs01.

.EXAMPLE
    .\new-lab-vms.ps1 -IsoPath D:\iso\WindowsServer2022Eval.iso -VmRoot D:\LepideLab
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string] $IsoPath,
    [Parameter(Mandatory)] [string] $VmRoot,
    [int] $MemoryGB = 2,
    [int] $DiskGB = 60
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabSafety.psm1') -Force
Assert-LabHost
$lab = Get-LabConstants

if (-not (Test-Path $IsoPath)) { throw "No ISO at $IsoPath. This script does not download one." }
New-Item -ItemType Directory -Force -Path $VmRoot | Out-Null

if (-not (Get-VMSwitch -Name $lab.SwitchName -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess($lab.SwitchName, 'Create internal Hyper-V switch')) {
        New-VMSwitch -Name $lab.SwitchName -SwitchType Internal | Out-Null
        $adapter = Get-NetAdapter | Where-Object { $_.Name -eq "vEthernet ($($lab.SwitchName))" }
        New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $lab.Gateway -PrefixLength 24 | Out-Null
    }
}

foreach ($name in 'dc01', 'fs01') {
    if (Get-VM -Name $name -ErrorAction SilentlyContinue) {
        Write-Host "$name exists; left as it is."
        continue
    }

    if ($PSCmdlet.ShouldProcess($name, "Create VM ($MemoryGB GB, $DiskGB GB disk)")) {
        $disk = Join-Path $VmRoot "$name.vhdx"
        New-VM -Name $name -Generation 2 -MemoryStartupBytes ($MemoryGB * 1GB) -NewVHDPath $disk -NewVHDSizeBytes ($DiskGB * 1GB) -SwitchName $lab.SwitchName -Path $VmRoot | Out-Null
        Set-VMMemory -VMName $name -DynamicMemoryEnabled $false
        Set-VMProcessor -VMName $name -Count 2
        Add-VMDvdDrive -VMName $name -Path $IsoPath
        Set-VMFirmware -VMName $name -FirstBootDevice (Get-VMDvdDrive -VMName $name)
        Checkpoint-VM -Name $name -SnapshotName 'empty' | Out-Null
        Write-Host "$name created. Start it and install Windows Server 2022 (Desktop Experience) from the console."
    }
}

Write-Host ''
Write-Host "Next: on each machine set the name and address (dc01 $($lab.Dc01), fs01 $($lab.Fs01), DNS $($lab.Dc01)), copy this lab folder,"
Write-Host 'then run build-domain.ps1 on dc01 and, after fs01 joins lab.lepide.test, build-shares.ps1 on fs01.'
