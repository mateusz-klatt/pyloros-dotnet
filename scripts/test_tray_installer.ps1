#Requires -Version 7.3
#Requires -RunAsAdministrator
# Install the signed tray package, check every installed PE file, then uninstall.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Installer,
    # Only for the CI rehearsal. The default is the Pyloros certificate.
    [ValidatePattern('\A[0-9A-F]{40}\z')][string]$SignerThumbprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'tray_signature.ps1')
if (-not $PSBoundParameters.ContainsKey('SignerThumbprint')) { $SignerThumbprint = $PylorosSignerThumbprint }

$signtool = Get-ChildItem "${env:ProgramFiles(x86)}/Windows Kits/10/bin/*/x64/signtool.exe" |
    Sort-Object { [version]$_.Directory.Parent.Name } -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) { throw 'The Windows SDK signtool.exe was not found.' }

function Assert-InstalledSignature([string]$Path) {
    Assert-TraySignature $Path $SignerThumbprint
    # /all checks every signature in the file, /tw warns about a missing timestamp.
    $output = & $signtool verify /pa /all /tw $Path 2>&1
    if ($LASTEXITCODE -ne 0) { throw "signtool rejected $([IO.Path]::GetFileName($Path)): $output" }
}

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
Assert-InstalledSignature $setup

$silent = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
$process = Start-Process -FilePath $setup -ArgumentList ($silent + '/SP-') -PassThru -Wait
if ($process.ExitCode -ne 0) { throw "The installer failed: $($process.ExitCode)" }

$binaries = @(Get-ChildItem -LiteralPath $target -File -Recurse | Where-Object { Test-PortableExecutable $_.FullName })
$expected = @('Pyloros.Tray.AddClient.exe', 'Pyloros.Tray.Core.dll', 'Pyloros.Tray.dll', 'Pyloros.Tray.exe', 'pylorosctl.exe', 'unins000.exe')
$difference = Compare-Object $expected @($binaries.Name)
if ($difference) { throw "Unexpected installed PE files: $($binaries.Name -join ', ')" }
foreach ($binary in $binaries) {
    Assert-InstalledSignature $binary.FullName
    Write-Output "Signed: $($binary.Name)"
}

foreach ($name in 'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.md', 'DOTNET-LICENSE.txt', 'DOTNET-THIRD-PARTY-NOTICES.txt') {
    $file = Get-Item -LiteralPath (Join-Path $target $name)
    if ($file.Length -eq 0) { throw "The installed $name is empty." }
}

$assertIcon = Join-Path $PSScriptRoot 'assert_tray_icon.ps1'
$trayExe = Join-Path $target 'Pyloros.Tray.exe'
& $assertIcon -Executable $setup
& $assertIcon -Executable $trayExe
& $assertIcon -Executable (Join-Path $target 'unins000.exe')

$shortcutPath = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Pyloros Tray.lnk'
if (-not (Test-Path -LiteralPath $shortcutPath -PathType Leaf)) {
    throw "Start menu shortcut not found: $shortcutPath"
}
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
if ($shortcut.TargetPath -ine $trayExe) {
    throw "Start menu shortcut points to '$($shortcut.TargetPath)', expected '$trayExe'."
}
if ($shortcut.IconLocation -ne ',0' -and $shortcut.IconLocation -ine "$trayExe,0") {
    throw "Unexpected Start menu shortcut icon location: '$($shortcut.IconLocation)'."
}

$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{9AC52A95-DA33-476D-8F8F-976E9D05508B}_is1'
$displayIcon = (Get-ItemProperty -LiteralPath $uninstallKey -Name DisplayIcon).DisplayIcon
if ($displayIcon -ine $trayExe) {
    throw "Installed apps DisplayIcon is '$displayIcon', expected '$trayExe'."
}
Write-Output 'Verified Pyloros icon on installer, tray executable, uninstaller, Start menu shortcut, and Installed apps entry.'

$process = Start-Process -FilePath (Join-Path $target 'unins000.exe') -ArgumentList $silent -PassThru -Wait
if ($process.ExitCode -ne 0) { throw "The uninstaller failed: $($process.ExitCode)" }
# The uninstaller deletes itself from a temporary copy shortly after it exits.
for ($i = 0; $i -lt 50 -and (Test-Path -LiteralPath $target); $i++) { Start-Sleep -Milliseconds 200 }
if (Test-Path -LiteralPath $target) { throw "The uninstaller left files in $target." }
Write-Output 'Uninstalled cleanly.'
