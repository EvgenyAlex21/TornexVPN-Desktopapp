[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$Version = '1.14.6' # Pinned to the release whose SHA-256 is verified below.
$packageName = "sing-box-$Version-windows-amd64.zip"
$downloadUrl = "https://github.com/SagerNet/sing-box/releases/download/v$Version/$packageName"
$expectedSha256 = 'c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b'
$projectRoot = Split-Path -Parent $PSScriptRoot
$runtimeDirectory = Join-Path $projectRoot 'src/TornexVPN.Desktop/runtime'
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
$archivePath = Join-Path $tempRoot $packageName
$extractPath = Join-Path $tempRoot 'unpacked'

try {
    New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
    Write-Host "Загрузка sing-box $Version (Windows x64)..."
    Invoke-WebRequest -Uri $downloadUrl -OutFile $archivePath

    $actualSha256 = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha256 -ne $expectedSha256) {
        throw "SHA-256 не совпадает. Ожидался $expectedSha256, получен $actualSha256. Архив не будет установлен."
    }

    Expand-Archive -Path $archivePath -DestinationPath $extractPath -Force
    $binary = Get-ChildItem -Path $extractPath -Filter 'sing-box.exe' -File -Recurse | Select-Object -First 1
    if ($null -eq $binary) { throw 'В проверенном архиве не найден sing-box.exe.' }

    New-Item -ItemType Directory -Force -Path $runtimeDirectory | Out-Null
    Copy-Item -Path $binary.FullName -Destination (Join-Path $runtimeDirectory 'sing-box.exe') -Force

    $license = Get-ChildItem -Path $extractPath -Filter 'LICENSE*' -File -Recurse | Select-Object -First 1
    if ($null -ne $license) { Copy-Item $license.FullName (Join-Path $runtimeDirectory 'sing-box-LICENSE.txt') -Force }
    Write-Host "Готово: $(Join-Path $runtimeDirectory 'sing-box.exe')"
    Write-Host "Версия: $Version; SHA-256 архива проверен."
}
finally {
    if (Test-Path $tempRoot) { Remove-Item -Path $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
}
