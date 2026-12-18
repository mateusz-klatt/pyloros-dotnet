#Requires -Version 7.3
# Add a client with the packaged helper and a published pylorosctl.exe, on a disposable elevated runner.
# The folders are prepared with the commands from tools/Pyloros.Tray/README.md.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TrayArchive,
    [Parameter(Mandatory)][string]$PylorosCtl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$tools = Join-Path (Split-Path $PSScriptRoot) 'tools'
$install = Join-Path $env:ProgramFiles 'Pyloros Tray Add Client Test'
$data = Join-Path $env:ProgramData 'Pyloros'
foreach ($path in $install, $data) {
    if (Test-Path -LiteralPath $path) { throw "$path already exists. This test needs a clean machine." }
}

$source = [IO.Directory]::CreateTempSubdirectory('pyloros-add-client-').FullName
Expand-Archive -LiteralPath $TrayArchive -DestinationPath "$source\tray"
# The helper only talks to Pyloros.Tray.exe next to it. The test driver takes that place.
dotnet publish (Join-Path $tools 'Pyloros.Tray.TestDriver/Pyloros.Tray.TestDriver.csproj') `
    --configuration Release --output $install
Copy-Item "$source\tray\Pyloros.Tray.AddClient.exe", $PylorosCtl $install
$ctl = Join-Path $install 'pylorosctl.exe'

$account = "$env:USERDOMAIN\$env:USERNAME"
New-Item -ItemType Directory $data | Out-Null
icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)RX"
icacls $data /setowner '*S-1-5-32-544'
New-Item -ItemType Directory "$data\ca" | Out-Null
icacls "$data\ca" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls "$data\ca" /setowner '*S-1-5-32-544'

& $ctl pki init-ca --out-dir "$source\ca"
& $ctl pki issue-server --ca-cert "$source\ca\ca.pem" --ca-key "$source\ca\ca.key" --dns reader.example.internal `
    --out-cert "$source\server.pem" --out-key "$source\server.key"
Copy-Item "$source\ca\ca.pem", "$source\ca\ca.key" "$data\ca"
Copy-Item "$source\ca\ca.pem", "$source\server.pem", "$source\server.key" $data
$original = @(
    'listen_host = 127.0.0.1'
    'listen_port = 18944'
    'expected_host_header = reader.example.internal:18944'
    "ca_cert = $data\ca.pem"
    "server_cert = $data\server.pem"
    "server_key = $data\server.key"
    "allow_client = $('a' * 64) host-a"
)
Set-Content -LiteralPath "$data\proxy.conf" -Encoding ascii -Value $original
$output = (New-Item -ItemType Directory "$source\out").FullName

function Assert-Unchanged([string]$Case) {
    if (Compare-Object $original (Get-Content -LiteralPath "$data\proxy.conf")) { throw "$Case changed proxy.conf." }
    if (Get-ChildItem -LiteralPath $output -Force) { throw "$Case saved client files." }
}

# A pipe of any other program is refused. The tests run in such a program.
$env:PYLOROS_TEST_HELPER = Join-Path $install 'Pyloros.Tray.AddClient.exe'
$env:PYLOROS_TEST_CTL = $ctl
dotnet test (Join-Path $tools 'Pyloros.Tray.Tests/Pyloros.Tray.Tests.csproj') `
    --configuration Release --filter 'FullyQualifiedName~AddClientTests'
Assert-Unchanged 'A pipe of another program'

$PSNativeCommandUseErrorActionPreference = $false
& "$install\Pyloros.Tray.exe" host-b $output no
if ($LASTEXITCODE -ne 10) { throw "Declining the question returned $LASTEXITCODE." }
Assert-Unchanged 'Declining the question'

# The user can set these variables. They must not move the paths that the helper uses.
$saved = $env:ProgramData, $env:ProgramFiles, $env:OPENSSL_CONF
$env:ProgramData = $env:ProgramFiles = $env:OPENSSL_CONF = "$source\planted"
& "$install\Pyloros.Tray.exe" host-b $output yes
$status = $LASTEXITCODE
$env:ProgramData, $env:ProgramFiles, $env:OPENSSL_CONF = $saved
if ($status -ne 0) { throw "Adding the client returned $status." }
$PSNativeCommandUseErrorActionPreference = $true

$added = @(Get-Content -LiteralPath "$data\proxy.conf")
$fingerprint = & $ctl pki fingerprint "$output\pyloros-host-b\client.pem"
if (Compare-Object ($original + "allow_client = $fingerprint host-b") $added) { throw 'proxy.conf is not as expected.' }
if (-not (Test-Path -LiteralPath "$output\pyloros-host-b\client.key")) { throw 'The client key was not saved.' }
$left = @(Get-ChildItem -LiteralPath "$data\ca" -Force -Name | Sort-Object)
if (($left -join ' ') -ne 'ca.key ca.pem') { throw "Unexpected files in the ca folder: $left" }
& $ctl serve-proxy --config "$data\proxy.conf" --check-config
