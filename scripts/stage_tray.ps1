#Requires -Version 7.3
# Publish the tray application and pack it as a ZIP with a SHA-256 manifest.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$Revision,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?\z')][string]$Version = '0.1.0-preview.1'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repository = Split-Path $PSScriptRoot
$archiveName = "Pyloros.Tray-win-x64-$($Revision.Substring(0, 12)).zip"
$stage = [IO.Directory]::CreateTempSubdirectory('pyloros-tray-stage-')
$helper = [IO.Directory]::CreateTempSubdirectory('pyloros-tray-helper-')
try {
    dotnet publish (Join-Path $repository 'tools/Pyloros.Tray/Pyloros.Tray.csproj') --configuration Release `
        --runtime win-x64 --self-contained false "-p:Version=$Version" --output $stage.FullName
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed (exit code $LASTEXITCODE)." }
    if (-not (Test-Path -LiteralPath (Join-Path $stage.FullName 'Pyloros.Tray.exe') -PathType Leaf)) {
        throw 'The Windows tray executable is missing from the publish output.'
    }

    # The test driver for the Add Client helper has the same file names, but it is a console program.
    $runtime = Get-Content -Raw -LiteralPath (Join-Path $stage.FullName 'Pyloros.Tray.runtimeconfig.json')
    if ($runtime -notmatch 'Microsoft\.WindowsDesktop\.App') { throw 'Pyloros.Tray.exe is not the tray application.' }

    dotnet publish (Join-Path $repository 'tools/Pyloros.Tray.AddClient/Pyloros.Tray.AddClient.csproj') `
        --configuration Release "-p:Version=$Version" --output $helper.FullName
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed for the Add Client helper (exit code $LASTEXITCODE)." }
    foreach ($name in 'Pyloros.Tray.AddClient.exe', 'DOTNET-LICENSE.txt', 'DOTNET-THIRD-PARTY-NOTICES.txt') {
        Copy-Item -LiteralPath (Join-Path $helper.FullName $name) -Destination $stage.FullName
    }

    Copy-Item -LiteralPath (Join-Path $repository 'LICENSE'), (Join-Path $repository 'NOTICE'),
        (Join-Path $repository 'tools/Pyloros.Tray/README.md') -Destination $stage.FullName
    Set-Content -LiteralPath (Join-Path $stage.FullName 'REVISION.txt') -Value $Revision -Encoding ascii
    New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
    $archive = Join-Path $OutputDirectory $archiveName
    Compress-Archive -Path (Join-Path $stage.FullName '*') -DestinationPath $archive
    $digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath (Join-Path $OutputDirectory 'SHA256SUMS.txt') -Value "$digest  $archiveName" -Encoding ascii
}
finally {
    $stage.Delete($true)
    $helper.Delete($true)
}
