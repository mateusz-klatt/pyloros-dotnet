#Requires -Version 7.3
# Download the pinned Inno Setup compiler, verify it and return the path of ISCC.exe.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Directory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$url = 'https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x64.exe'
$expected = '8a5a6711c3766a6e5fb74f280ba0e3551e719ce94538d901fdbd1f8f9920b3f0'

[void][IO.Directory]::CreateDirectory($Directory)
$download = Join-Path $Directory 'innosetup-7.1.1-x64.exe'
$target = Join-Path $Directory 'inno-setup'
Invoke-WebRequest -Uri $url -OutFile $download
if ((Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ne $expected) {
    throw 'The downloaded Inno Setup installer has the wrong SHA-256.'
}
$arguments = @('/PORTABLE=1', '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', '/CURRENTUSER', "/DIR=`"$target`"")
$setup = Start-Process -FilePath $download -ArgumentList $arguments -PassThru -Wait
if ($setup.ExitCode -ne 0) { throw "Inno Setup installation failed: $($setup.ExitCode)" }
$compiler = Join-Path $target 'ISCC.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'ISCC.exe is missing.' }
$compiler
