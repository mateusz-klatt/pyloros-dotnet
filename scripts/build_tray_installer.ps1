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

$source = Join-Path $PSScriptRoot '../tools/Pyloros.Tray/installer/Pyloros.Tray.iss'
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
        'Pyloros.Tray.exe', 'Pyloros.Tray.dll', 'Pyloros.Tray.Core.dll',
        'Pyloros.Tray.deps.json', 'Pyloros.Tray.runtimeconfig.json',
        'LICENSE', 'NOTICE', 'README.md', 'REVISION.txt'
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

    $definitions = @("-dPackageVersion=$Version")
    $nameSuffix = ''
    if ($Preview) {
        $definitions += '-dPreview'
        $nameSuffix = '-preview'
    }
    else {
        $proxy = Join-Path $payload 'pylorosctl.exe'
        Copy-Item -LiteralPath $ProxyExe -Destination $proxy
        Assert-Sha256 $proxy $ProxySha256
        $signature = Get-AuthenticodeSignature -LiteralPath $proxy
        if ($signature.Status -ne 'Valid') {
            throw "pylorosctl.exe requires valid Authenticode: $($signature.Status)"
        }
    }

    $script = Join-Path $work.FullName 'Pyloros.Tray.iss'
    Copy-Item -LiteralPath $source -Destination $script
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
