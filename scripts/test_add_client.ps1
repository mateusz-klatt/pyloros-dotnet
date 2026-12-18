#Requires -Version 7.3
# Add a client with the packaged tray and a published pylorosctl.exe, on a disposable elevated runner.
# The folder permissions are set with the commands from tools/Pyloros.Tray/README.md.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TrayArchive,
    [Parameter(Mandatory)][string]$PylorosCtl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$install = Join-Path $env:ProgramFiles 'Pyloros Tray Add Client Test'
$data = Join-Path $env:ProgramData 'Pyloros'
foreach ($path in $install, $data) {
    if (Test-Path -LiteralPath $path) { throw "$path already exists. This test needs a clean machine." }
}

Expand-Archive -LiteralPath $TrayArchive -DestinationPath $install
Copy-Item -LiteralPath $PylorosCtl -Destination (Join-Path $install 'pylorosctl.exe')
$ctl = Join-Path $install 'pylorosctl.exe'

$ca = Join-Path $data 'ca'
& $ctl pki init-ca --out-dir $ca
& $ctl pki issue-server --ca-cert "$ca\ca.pem" --ca-key "$ca\ca.key" --dns reader.example.internal `
    --out-cert "$data\server.pem" --out-key "$data\server.key"
Copy-Item -LiteralPath "$ca\ca.pem" -Destination "$data\ca.pem"
Set-Content -LiteralPath "$data\proxy.conf" -Encoding ascii -Value @(
    'listen_host = 127.0.0.1'
    'listen_port = 18944'
    'expected_host_header = reader.example.internal:18944'
    "ca_cert = $data\ca.pem"
    "server_cert = $data\server.pem"
    "server_key = $data\server.key"
    "allow_client = $('a' * 64) host-a"
)

$account = "$env:USERDOMAIN\$env:USERNAME"
icacls $data /setowner '*S-1-5-32-544' /T /Q
icacls "$data\*" /reset /T /Q
icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)RX" /Q
icacls $ca /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q

$env:PYLOROS_TEST_TRAY = Join-Path $install 'Pyloros.Tray.exe'
$env:PYLOROS_TEST_CTL = $ctl
dotnet test (Join-Path (Split-Path $PSScriptRoot) 'tools/Pyloros.Tray.Tests/Pyloros.Tray.Tests.csproj') `
    --configuration Release --filter 'FullyQualifiedName~AddClientTests'
