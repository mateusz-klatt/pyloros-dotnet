#Requires -Version 7.3
#Requires -RunAsAdministrator
# Build, install and remove an installer signed with a throwaway certificate.
# The release signs with Certum; this covers every other step of it. The script
# trusts the certificate machine-wide, so run it only on a disposable CI runner.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TrayPackage,
    [Parameter(Mandatory)][string]$Revision,
    [Parameter(Mandatory)][string]$Iscc,
    [Parameter(Mandatory)][string]$WorkDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Run this script only on a GitHub Actions runner.' }

[void][IO.Directory]::CreateDirectory($WorkDirectory)
$certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Pyloros CI rehearsal' `
    -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(1)
$certificateFile = Join-Path $WorkDirectory 'rehearsal.cer'
Export-Certificate -Cert $certificate -FilePath $certificateFile | Out-Null
Import-Certificate -FilePath $certificateFile -CertStoreLocation Cert:\LocalMachine\Root | Out-Null

function Add-Signature([string]$Path) {
    # Windows selects the signature format by extension and does not know .e32.
    $executable = "$Path.exe"
    Move-Item -LiteralPath $Path -Destination $executable
    $result = Set-AuthenticodeSignature -LiteralPath $executable -Certificate $certificate `
        -HashAlgorithm SHA256 -TimestampServer 'http://timestamp.digicert.com'
    if ($result.Status -ne 'Valid') { throw "Rehearsal signing failed: $($result.StatusMessage)" }
    Move-Item -LiteralPath $executable -Destination $Path
}

$digest, $fileName = (Get-Content -LiteralPath (Join-Path $TrayPackage 'SHA256SUMS.txt') -Raw).Trim() -split '\s+', 2
$common = @{
    Version = '0.1.0-preview.1'
    TrayArchive = Join-Path $TrayPackage $fileName
    TraySha256 = $digest
    TrayRevision = $Revision
    Iscc = $Iscc
}
$build = Join-Path $PSScriptRoot 'build_tray_installer.ps1'
$signed = Join-Path $WorkDirectory 'signed'
& $build @common -PrepareSigning -OutputDirectory $signed

# The release exports and compiles in different jobs, so the export must be repeatable.
$repeated = Join-Path $WorkDirectory 'repeated'
& $build @common -PrepareSigning -OutputDirectory $repeated
$first, $second = foreach ($directory in $signed, $repeated) {
    (Get-ChildItem -LiteralPath $directory -File | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash) $($_.Name)"
    }) -join "`n"
}
if ($first -cne $second) { throw 'Two exports of the files to sign differ.' }

# Any signed program can stand in for pylorosctl.exe here.
$proxy = Join-Path $WorkDirectory 'pylorosctl.exe'
Copy-Item -LiteralPath (Join-Path $signed 'Pyloros.Tray.exe') -Destination $proxy
Add-Signature $proxy
$notices = Join-Path $WorkDirectory 'notices.md'
Set-Content -LiteralPath $notices -Value 'Rehearsal notices'
$release = @{
    SignedDirectory = $signed
    SignerThumbprint = $certificate.Thumbprint
    ProxyExe = $proxy
    ProxySha256 = (Get-FileHash -LiteralPath $proxy -Algorithm SHA256).Hash.ToLowerInvariant()
    ProxyNotices = $notices
    OutputDirectory = Join-Path $WorkDirectory 'installer'
}

$refused = $false
try {
    & $build @common @release
}
catch {
    if ("$_" -notlike 'Pyloros.Tray.exe requires valid Authenticode*') { throw }
    $refused = $true
}
if (-not $refused) { throw 'The packaging script accepted unsigned files.' }

Get-ChildItem -LiteralPath $signed -File | ForEach-Object { Add-Signature $_.FullName }
& $build @common @release
$installer = (Get-Item (Join-Path $release.OutputDirectory '*-setup.exe')).FullName
Add-Signature $installer
& (Join-Path $PSScriptRoot 'test_tray_installer.ps1') -Installer $installer -SignerThumbprint $certificate.Thumbprint
