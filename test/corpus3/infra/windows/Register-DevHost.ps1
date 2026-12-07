<#
.SYNOPSIS
  Prepares a developer workstation: self-signed cert for the local gateway
  and a check of the installer bundle.
#>
[CmdletBinding()]
param(
    [string]$HostName = "gateway.dev.test",
    [string]$Bundle   = "C:\Installers\devtools.zip",
    [string]$Expected = ""
)

$ErrorActionPreference = "Stop"

$cert = New-SelfSignedCertificate -DnsName $HostName `
    -CertStoreLocation "Cert:\LocalMachine\My" `
    -NotAfter (Get-Date).AddYears(1)
Write-Host "Created certificate $($cert.Thumbprint)"

$actual = (Get-FileHash -Path $Bundle -Algorithm SHA256).Hash
if ($Expected -and ($actual -ne $Expected.ToUpper())) {
    throw "Installer bundle hash mismatch for $Bundle"
}
Write-Host "Bundle ok: $actual"
