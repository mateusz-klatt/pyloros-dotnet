#Requires -Version 7.3
#Requires -RunAsAdministrator
# Install the signed tray package, check every installed PE file, then uninstall.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Installer,
    [ValidatePattern('\A[0-9A-F]{40}\z')][string]$SignerThumbprint = '9C837C68415187A72D88612BDF14FCB0D6623D67'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'tray_signature.ps1')

function Test-PortableExecutable([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try { $stream.ReadByte() -eq 0x4D -and $stream.ReadByte() -eq 0x5A }
    finally { $stream.Dispose() }
}

$setup = (Get-Item -LiteralPath $Installer).FullName
$target = Join-Path $env:ProgramFiles 'Pyloros Tray'
if (Test-Path -LiteralPath $target) {
    throw "Pyloros Tray is already installed in $target."
}
Assert-TraySignature $setup $SignerThumbprint

$silent = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
$process = Start-Process -FilePath $setup -ArgumentList ($silent + '/SP-') -PassThru -Wait
if ($process.ExitCode -ne 0) { throw "The installer failed: $($process.ExitCode)" }

$binaries = @(Get-ChildItem -LiteralPath $target -File -Recurse | Where-Object { Test-PortableExecutable $_.FullName })
$expected = @('Pyloros.Tray.Core.dll', 'Pyloros.Tray.dll', 'Pyloros.Tray.exe', 'pylorosctl.exe', 'unins000.exe')
$difference = Compare-Object $expected @($binaries.Name)
if ($difference) { throw "Unexpected installed PE files: $($binaries.Name -join ', ')" }
foreach ($binary in $binaries) {
    Assert-TraySignature $binary.FullName $SignerThumbprint
    Write-Output "Signed: $($binary.Name)"
}

$process = Start-Process -FilePath (Join-Path $target 'unins000.exe') -ArgumentList $silent -PassThru -Wait
if ($process.ExitCode -ne 0) { throw "The uninstaller failed: $($process.ExitCode)" }
# The uninstaller deletes itself from a temporary copy shortly after it exits.
for ($i = 0; $i -lt 50 -and (Test-Path -LiteralPath $target); $i++) { Start-Sleep -Milliseconds 200 }
if (Test-Path -LiteralPath $target) { throw "The uninstaller left files in $target." }
Write-Output 'Uninstalled cleanly.'
