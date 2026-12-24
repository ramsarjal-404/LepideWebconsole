<#
.SYNOPSIS
  Builds LepideCollector-<version>-x64.msi (core-collection.md 9.1), signs it, and puts it in artifacts\dev\packages\collector.

.PARAMETER CertificateThumbprint
  The code-signing certificate in Cert:\CurrentUser\My to sign with. Without it the build signs with its own self-signed test certificate,
  kept in artifacts\dev\signing and in no certificate store: good for development and the lab, never for a release (assumption A-04).
#>
[CmdletBinding()]
param([string]$CertificateThumbprint)

$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent
$Work = Join-Path $Root 'artifacts\installer'
$Packages = Join-Path $Root 'artifacts\dev\packages\collector'
$version = ([xml](Get-Content (Join-Path $Root 'Version.props'))).Project.PropertyGroup.Version

function Invoke-Dotnet { & dotnet @args; if ($LASTEXITCODE -ne 0) { throw "dotnet $($args[0]) failed (exit $LASTEXITCODE)." } }

function Get-SigningCertificate {
    if ($CertificateThumbprint) { return Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint" }
    $folder = Join-Path $Root 'artifacts\dev\signing'
    $pfx = Join-Path $folder 'test-signing.pfx'
    $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
    if (Test-Path $pfx) {
        $existing = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $pfx, '', $flags
        if ($existing.NotAfter -gt (Get-Date).AddDays(7)) { return New-Object Security.Cryptography.X509Certificates.X509Certificate2 $pfx, '' }
    }
    New-Item -ItemType Directory -Force $folder | Out-Null
    $rsa = New-Object Security.Cryptography.RSACng 3072
    $request = New-Object Security.Cryptography.X509Certificates.CertificateRequest 'CN=Lepide Test Signing (not for release)', $rsa, 'SHA256', ([Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $usage = New-Object Security.Cryptography.OidCollection
    [void]$usage.Add((New-Object Security.Cryptography.Oid '1.3.6.1.5.5.7.3.3'))
    $request.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension $usage, $true))
    $request.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509KeyUsageExtension 'DigitalSignature', $true))
    $certificate = $request.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddYears(1))
    [IO.File]::WriteAllBytes($pfx, $certificate.Export('Pfx', ''))
    return New-Object Security.Cryptography.X509Certificates.X509Certificate2 $pfx, ''
}

function Set-Signature([string[]]$Files) {
    foreach ($file in $Files) {
        [void](Set-AuthenticodeSignature -FilePath $file -Certificate $certificate -HashAlgorithm SHA256)
        # A self-signed certificate is not trusted, so the status is never 'Valid' for it; the signature must be ours and match the file.
        $signature = Get-AuthenticodeSignature $file
        if ($signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint -or $signature.Status -in 'HashMismatch', 'NotSigned') {
            throw "$file could not be signed ($($signature.Status))."
        }
    }
}

try {
    $certificate = Get-SigningCertificate
    if (Test-Path $Work) { Remove-Item $Work -Recurse -Force }
    $collector = Join-Path $Work 'collector'
    $actions = Join-Path $Work 'actions'
    Invoke-Dotnet publish (Join-Path $Root 'src\collector\Lepide.Collector\Lepide.Collector.csproj') -c Release -r win-x64 --self-contained true -p:RestoreLockedMode=true -o $collector --nologo -v q -warnaserror
    Invoke-Dotnet build (Join-Path $Root 'installer\Lepide.Collector.Installer.Actions\Lepide.Collector.Installer.Actions.csproj') -c Release -p:RestoreLockedMode=true -o $actions --nologo -v q
    Set-Signature (Get-ChildItem $collector -File | Where-Object { $_.Name -like 'Lepide.*' -and $_.Extension -in '.dll', '.exe' }).FullName
    Set-Signature (Join-Path $actions 'Lepide.Collector.Installer.Actions.CA.dll')
    Invoke-Dotnet build (Join-Path $Root 'installer\Lepide.Collector.Installer\Lepide.Collector.Installer.wixproj') -c Release -o (Join-Path $Work 'msi') -p:RestoreLockedMode=true --nologo -v q "-p:CollectorDir=$collector" "-p:ActionsDir=$actions"

    $name = "LepideCollector-$version-x64.msi"
    $built = Join-Path $Work "msi\$name"
    Set-Signature $built
    New-Item -ItemType Directory -Force $Packages | Out-Null
    Copy-Item $built $Packages -Force
    Write-Host "$name ($([math]::Round((Get-Item $built).Length / 1MB)) MB), signed by $($certificate.Subject), is in $Packages" -ForegroundColor Green
    exit 0
}
catch {
    Write-Host $_ -ForegroundColor Red
    exit 1
}
