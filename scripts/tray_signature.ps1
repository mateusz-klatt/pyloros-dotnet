# Shared Authenticode checks for the tray packaging scripts.

# SHA-1 thumbprint of the Pyloros code-signing certificate. Update it here when
# the certificate is renewed.
$PylorosSignerThumbprint = '9C837C68415187A72D88612BDF14FCB0D6623D67'

function Assert-TraySignature([string]$Path, [string]$Thumbprint) {
    $name = [IO.Path]::GetFileName($Path)
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid') {
        throw "$name requires valid Authenticode: $($signature.Status)"
    }
    if ($signature.SignerCertificate.Thumbprint -ne $Thumbprint) {
        throw "$name is signed by an unexpected certificate: $($signature.SignerCertificate.Thumbprint)"
    }
    if ($null -eq $signature.TimeStamperCertificate) {
        throw "$name has no signature timestamp."
    }
}

function Get-TrayUninstaller([string]$Directory) {
    $files = @(Get-ChildItem -LiteralPath $Directory -File -Filter 'uninst-*.e32')
    if ($files.Count -ne 1) {
        throw "Expected one Inno Setup uninstaller in ${Directory}, found $($files.Count)."
    }
    $files[0].FullName
}

function Assert-TrayManifest([string]$Directory, [string]$Manifest) {
    $expected = @($Manifest.Trim() -split '\r?\n' | Sort-Object)
    $actual = @(Get-ChildItem -LiteralPath $Directory -Force | ForEach-Object {
        "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"
    } | Sort-Object)
    if (($expected -join "`n") -cne ($actual -join "`n")) {
        throw "The files in $Directory do not match their SHA-256 manifest."
    }
}
