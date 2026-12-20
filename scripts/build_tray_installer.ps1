#Requires -Version 7.3
[CmdletBinding(DefaultParameterSetName = 'Public')]
param(
    [Parameter(Mandatory)][string]$TrayArchive,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$TraySha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$TrayRevision,
    [Parameter(Mandatory)][string]$Iscc,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?\z')][string]$Version,
    [Parameter(Mandatory, ParameterSetName = 'Public')][string]$ProxyExe,
    [Parameter(Mandatory, ParameterSetName = 'Public')][ValidatePattern('\A[0-9a-f]{64}\z')][string]$ProxySha256,
    # The third-party notices from the same Pyloros release as the proxy.
    [Parameter(Mandatory, ParameterSetName = 'Public')][string]$ProxyNotices,
    [Parameter(Mandatory, ParameterSetName = 'Public')][string]$SignedDirectory,
    # Only for the CI rehearsal. The default is the Pyloros certificate.
    [Parameter(ParameterSetName = 'Public')][ValidatePattern('\A[0-9A-F]{40}\z')][string]$SignerThumbprint,
    # Write the unsigned files that need a signature before the Public run.
    [Parameter(Mandatory, ParameterSetName = 'PrepareSigning')][switch]$PrepareSigning,
    [Parameter(Mandatory, ParameterSetName = 'Preview')][switch]$Preview
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Sha256([string]$Path, [string]$Expected) {
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($actual -ne $Expected) {
        throw "SHA-256 mismatch: $([IO.Path]::GetFileName($Path))"
    }
}

. (Join-Path $PSScriptRoot 'tray_signature.ps1')
if (-not $PSBoundParameters.ContainsKey('SignerThumbprint')) { $SignerThumbprint = $PylorosSignerThumbprint }

$trayBinaries = @('Pyloros.Tray.exe', 'Pyloros.Tray.dll', 'Pyloros.Tray.Core.dll', 'Pyloros.Tray.AddClient.exe')
$source = Join-Path $PSScriptRoot '../tools/Pyloros.Tray/installer/Pyloros.Tray.iss'
$iconSource = Join-Path $PSScriptRoot '../tools/Pyloros.Tray/pyloros.ico'
$compiler = (Get-Item -LiteralPath $Iscc).FullName
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$work = [IO.Directory]::CreateTempSubdirectory('pyloros-tray-installer-')
try {
    $payload = Join-Path $work.FullName 'payload'
    $archive = Join-Path $work.FullName 'tray.zip'
    [void][IO.Directory]::CreateDirectory($payload)
    Copy-Item -LiteralPath $TrayArchive -Destination $archive
    Assert-Sha256 $archive $TraySha256

    $requiredFiles = @(
        'Pyloros.Tray.exe', 'Pyloros.Tray.dll', 'Pyloros.Tray.Core.dll', 'Pyloros.Tray.AddClient.exe',
        'Pyloros.Tray.deps.json', 'Pyloros.Tray.runtimeconfig.json',
        'LICENSE', 'NOTICE', 'DOTNET-LICENSE.txt', 'DOTNET-THIRD-PARTY-NOTICES.txt', 'README.md', 'REVISION.txt'
    )
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        foreach ($name in $requiredFiles) {
            $entries = @($zip.Entries | Where-Object FullName -eq $name)
            if ($entries.Count -ne 1 -or $entries[0].FullName -cne $name) {
                throw "Expected one tray package entry: $name"
            }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], (Join-Path $payload $name))
        }
    }
    finally {
        $zip.Dispose()
    }

    $revision = [IO.File]::ReadAllText((Join-Path $payload 'REVISION.txt')).Trim()
    if ($revision -cne $TrayRevision) {
        throw 'Tray package revision does not match the requested release.'
    }

    $definitions = @("-dPackageVersion=$Version", '-dSetupIconPath=pyloros.ico')
    $nameSuffix = ''
    $uninstallerDirectory = Join-Path $work.FullName 'uninstaller'
    if ($Preview) {
        $definitions += '-dPreview'
        $nameSuffix = '-preview'
    }
    else {
        $definitions += '-dSignUninstaller'
        [void][IO.Directory]::CreateDirectory($uninstallerDirectory)
    }

    if ($PSCmdlet.ParameterSetName -eq 'Public') {
        foreach ($name in $trayBinaries) {
            Copy-Item -LiteralPath (Join-Path $SignedDirectory $name) -Destination $payload -Force
            Assert-TraySignature (Join-Path $payload $name) $SignerThumbprint
        }
        $proxy = Join-Path $payload 'pylorosctl.exe'
        Copy-Item -LiteralPath $ProxyExe -Destination $proxy
        Assert-Sha256 $proxy $ProxySha256
        Assert-TraySignature $proxy $SignerThumbprint
        Copy-Item -LiteralPath $ProxyNotices -Destination (Join-Path $payload 'THIRD_PARTY_NOTICES.md')

        $uninstaller = Get-TrayUninstaller $SignedDirectory
        Copy-Item -LiteralPath $uninstaller -Destination $uninstallerDirectory
        # Windows selects the signature format by extension and does not know .e32.
        $uninstallerCheck = Join-Path $work.FullName 'uninstaller-check.exe'
        Copy-Item -LiteralPath $uninstaller -Destination $uninstallerCheck
        Assert-TraySignature $uninstallerCheck $SignerThumbprint
    }

    $script = Join-Path $work.FullName 'Pyloros.Tray.iss'
    Copy-Item -LiteralPath $source -Destination $script
    Copy-Item -LiteralPath $iconSource -Destination (Join-Path $work.FullName 'pyloros.ico')
    if ($PrepareSigning) {
        $compilerOutput = & $compiler @definitions $script 2>&1
        # Inno Setup always stops here with exit code 2 and asks for the signature.
        if ($LASTEXITCODE -ne 2) {
            $compilerOutput | Write-Host
            throw "Inno Setup did not stop for the uninstaller signature (exit code $LASTEXITCODE)."
        }
        try {
            $uninstaller = Get-TrayUninstaller $uninstallerDirectory
        }
        catch {
            $compilerOutput | Write-Host
            throw
        }
        [void][IO.Directory]::CreateDirectory($destination)
        foreach ($file in @($trayBinaries | ForEach-Object { Join-Path $payload $_ }) + $uninstaller) {
            [IO.File]::Copy($file, (Join-Path $destination ([IO.Path]::GetFileName($file))))
        }
        return
    }
    & $compiler @definitions $script
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup exited with code $LASTEXITCODE."
    }

    $fileName = "Pyloros.Tray-$Version-win-x64$nameSuffix-setup.exe"
    $installer = Join-Path $work.FullName "out/$fileName"
    $digest = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
    [void][IO.Directory]::CreateDirectory($destination)
    [IO.File]::Copy($installer, (Join-Path $destination $fileName))
    [IO.File]::WriteAllText(
        (Join-Path $destination "$fileName.sha256"),
        "$digest  $fileName" + [Environment]::NewLine,
        [Text.Encoding]::ASCII
    )
}
finally {
    $work.Delete($true)
}
