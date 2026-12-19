#Requires -Version 7.3
# Verify that a Windows PE executable embeds the exact multi-size Pyloros icon
# in its primary RT_GROUP_ICON resource.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [string]$IconFile = (Join-Path $PSScriptRoot '../tools/Pyloros.Tray/pyloros.ico')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-BytesSha256([byte[]]$Data) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Data))
}

function Read-IcoFrames([string]$Path) {
    [byte[]]$ico = [IO.File]::ReadAllBytes($Path)
    if ($ico.Length -lt 6) { throw "Icon file is truncated: $Path" }
    $reserved = [BitConverter]::ToUInt16($ico, 0)
    $type = [BitConverter]::ToUInt16($ico, 2)
    $count = [int][BitConverter]::ToUInt16($ico, 4)
    if ($reserved -ne 0 -or $type -ne 1 -or $count -le 0) {
        throw "Invalid ICO header in $Path"
    }
    if (6 + $count * 16 -gt $ico.Length) { throw "Truncated ICO directory in $Path" }

    $frames = @()
    for ($i = 0; $i -lt $count; $i++) {
        $off = 6 + $i * 16
        $w = if ($ico[$off] -eq 0) { 256 } else { [int]$ico[$off] }
        $h = if ($ico[$off + 1] -eq 0) { 256 } else { [int]$ico[$off + 1] }
        $size = [int][BitConverter]::ToUInt32($ico, $off + 8)
        $imgOff = [int][BitConverter]::ToUInt32($ico, $off + 12)
        if ($imgOff + $size -gt $ico.Length) { throw "Truncated ICO image #$i in $Path" }
        $slice = [byte[]]::new($size)
        [Array]::Copy($ico, $imgOff, $slice, 0, $size)
        $frames += [PSCustomObject]@{
            Width  = $w
            Height = $h
            Sha256 = Get-BytesSha256 $slice
        }
    }
    return $frames
}

$exePath = (Get-Item -LiteralPath $Executable).FullName
$icoPath = (Get-Item -LiteralPath $IconFile).FullName
$expectedFrames = @(Read-IcoFrames $icoPath | Sort-Object Width, Height, Sha256)

[byte[]]$bytes = [IO.File]::ReadAllBytes($exePath)
function Read-U16([int]$off) { [BitConverter]::ToUInt16($bytes, $off) }
function Read-U32([int]$off) { [BitConverter]::ToUInt32($bytes, $off) }

if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    throw "Missing MZ signature in $exePath"
}
$peOff = [int](Read-U32 0x3C)
if ($peOff + 24 -gt $bytes.Length -or
    $bytes[$peOff] -ne 0x50 -or $bytes[$peOff + 1] -ne 0x45 -or
    $bytes[$peOff + 2] -ne 0 -or $bytes[$peOff + 3] -ne 0) {
    throw "Missing PE signature in $exePath"
}

$coffOff = $peOff + 4
$numSections = [int](Read-U16 ($coffOff + 2))
$optSize = [int](Read-U16 ($coffOff + 16))
$optOff = $coffOff + 20
$magic = Read-U16 $optOff
if ($magic -eq 0x20B) {
    $ddCountOff = $optOff + 108
    $ddOff = $optOff + 112
}
elseif ($magic -eq 0x10B) {
    $ddCountOff = $optOff + 92
    $ddOff = $optOff + 96
}
else {
    throw ("Unsupported PE optional header magic: 0x{0:X}" -f $magic)
}

if ((Read-U32 $ddCountOff) -lt 3) { throw "PE binary has no resource directory: $exePath" }
$rsrcRva = Read-U32 ($ddOff + 16)
$rsrcSize = Read-U32 ($ddOff + 20)
if ($rsrcRva -eq 0 -or $rsrcSize -eq 0) { throw "PE resource directory is empty: $exePath" }

$sections = @()
$secTableOff = $optOff + $optSize
for ($i = 0; $i -lt $numSections; $i++) {
    $sOff = $secTableOff + $i * 40
    $sections += [PSCustomObject]@{
        VirtualSize    = Read-U32 ($sOff + 8)
        VirtualAddress = Read-U32 ($sOff + 12)
        SizeOfRawData  = Read-U32 ($sOff + 16)
        PointerToRaw   = Read-U32 ($sOff + 20)
    }
}

function Convert-RvaToOffset([uint32]$rva) {
    foreach ($sec in $sections) {
        $span = [Math]::Max($sec.VirtualSize, $sec.SizeOfRawData)
        if ($rva -ge $sec.VirtualAddress -and $rva -lt ($sec.VirtualAddress + $span)) {
            $delta = [int]($rva - $sec.VirtualAddress)
            if ($delta -lt $sec.SizeOfRawData) {
                return [int]$sec.PointerToRaw + $delta
            }
        }
    }
    throw ("Unmapped PE RVA: 0x{0:X}" -f $rva)
}

$rsrcBase = Convert-RvaToOffset $rsrcRva

function Get-ResEntries([int]$dirOff) {
    $total = [int](Read-U16 ($dirOff + 12)) + [int](Read-U16 ($dirOff + 14))
    $entries = @()
    for ($i = 0; $i -lt $total; $i++) {
        $eOff = $dirOff + 16 + $i * 8
        $nameOrId = Read-U32 $eOff
        $dataOff = Read-U32 ($eOff + 4)
        $entries += [PSCustomObject]@{
            IsNamed = (($nameOrId -band 0x80000000) -ne 0)
            Id      = [uint32]($nameOrId -band 0x7FFFFFFF)
            IsDir   = (($dataOff -band 0x80000000) -ne 0)
            Offset  = [int]($dataOff -band 0x7FFFFFFF)
        }
    }
    return $entries
}

function Get-ResLeaf([int]$langDirOff) {
    $langs = @(Get-ResEntries $langDirOff)
    if ($langs.Count -eq 0 -or $langs[0].IsDir) {
        throw "Expected resource data leaf in $exePath"
    }
    $entryOff = $rsrcBase + $langs[0].Offset
    $fileOff = Convert-RvaToOffset (Read-U32 $entryOff)
    $dataSize = [int](Read-U32 ($entryOff + 4))
    if ($fileOff + $dataSize -gt $bytes.Length) { throw "Resource data exceeds file bounds in $exePath" }
    $slice = [byte[]]::new($dataSize)
    [Array]::Copy($bytes, $fileOff, $slice, 0, $dataSize)
    return $slice
}

$types = @(Get-ResEntries $rsrcBase)
$rtIcon = $types | Where-Object { -not $_.IsNamed -and $_.Id -eq 3 } | Select-Object -First 1
$rtGroup = $types | Where-Object { -not $_.IsNamed -and $_.Id -eq 14 } | Select-Object -First 1
if ($null -eq $rtGroup -or -not $rtGroup.IsDir -or $null -eq $rtIcon -or -not $rtIcon.IsDir) {
    throw "Missing RT_GROUP_ICON or RT_ICON resources in $exePath"
}

$groups = @(Get-ResEntries ($rsrcBase + $rtGroup.Offset))
if ($groups.Count -eq 0 -or -not $groups[0].IsDir) {
    throw "No primary RT_GROUP_ICON entry found in $exePath"
}
$groupBytes = Get-ResLeaf ($rsrcBase + $groups[0].Offset)
if ($groupBytes.Length -lt 6) { throw "Truncated GRPICONDIR in $exePath" }
if ([BitConverter]::ToUInt16($groupBytes, 0) -ne 0 -or [BitConverter]::ToUInt16($groupBytes, 2) -ne 1) {
    throw "Invalid GRPICONDIR header in $exePath"
}
$count = [int][BitConverter]::ToUInt16($groupBytes, 4)
if (6 + $count * 14 -gt $groupBytes.Length) { throw "Truncated GRPICONDIR entries in $exePath" }

$iconsById = @{}
foreach ($entry in @(Get-ResEntries ($rsrcBase + $rtIcon.Offset))) {
    if (-not $entry.IsNamed -and $entry.IsDir) {
        $iconsById[[int]$entry.Id] = Get-ResLeaf ($rsrcBase + $entry.Offset)
    }
}

$actualFrames = @()
for ($i = 0; $i -lt $count; $i++) {
    $eOff = 6 + $i * 14
    $w = if ($groupBytes[$eOff] -eq 0) { 256 } else { [int]$groupBytes[$eOff] }
    $h = if ($groupBytes[$eOff + 1] -eq 0) { 256 } else { [int]$groupBytes[$eOff + 1] }
    $declaredSize = [int][BitConverter]::ToUInt32($groupBytes, $eOff + 8)
    $iconId = [int][BitConverter]::ToUInt16($groupBytes, $eOff + 12)
    if (-not $iconsById.ContainsKey($iconId)) {
        throw "Primary RT_GROUP_ICON references missing RT_ICON #$iconId in $exePath"
    }
    $iconData = $iconsById[$iconId]
    if ($iconData.Length -ne $declaredSize) {
        throw "RT_ICON #$iconId size mismatch in $exePath (expected $declaredSize, got $($iconData.Length))"
    }
    $actualFrames += [PSCustomObject]@{
        Width  = $w
        Height = $h
        Sha256 = Get-BytesSha256 $iconData
    }
}

$actualSorted = @($actualFrames | Sort-Object Width, Height, Sha256)
if ($actualSorted.Count -ne $expectedFrames.Count) {
    throw "Icon frame count mismatch in $exePath (expected $($expectedFrames.Count), got $($actualSorted.Count))"
}
for ($i = 0; $i -lt $expectedFrames.Count; $i++) {
    $e = $expectedFrames[$i]
    $a = $actualSorted[$i]
    if ($a.Width -ne $e.Width -or $a.Height -ne $e.Height -or $a.Sha256 -cne $e.Sha256) {
        throw "Icon frame #$i mismatch in $exePath (expected $($e.Width)x$($e.Height) $($e.Sha256), got $($a.Width)x$($a.Height) $($a.Sha256))"
    }
}

$sizes = ($actualSorted | ForEach-Object Width) -join ','
Write-Output "Icon OK ($sizes px): $([IO.Path]::GetFileName($exePath))"
