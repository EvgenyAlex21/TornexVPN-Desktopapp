[CmdletBinding()]
param(
    [ValidateSet('win-x64')]
    [string]$RuntimeIdentifier = 'win-x64',
    [string]$Configuration = 'Release',
    [switch]$SkipCoreDownload
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$project = Join-Path $root 'src\TornexVPN.Desktop.csproj'
$buildScript = Join-Path $root 'build-release.ps1'
$publish = Join-Path $root "artifacts\$RuntimeIdentifier"
$dist = Join-Path $root 'dist'

if (-not (Get-Command 'dotnet' -ErrorAction SilentlyContinue)) {
    throw 'Не найден .NET SDK. Установите .NET 10 SDK и повторите запуск.'
}
if (-not (Test-Path -LiteralPath $project -PathType Leaf)) {
    throw "Не найден проект: $project"
}
if (-not (Test-Path -LiteralPath $buildScript -PathType Leaf)) {
    throw "Не найден скрипт рабочей сборки: $buildScript"
}

# Use the same verified release process as .\build-release.ps1:
# download/check sing-box, restore NuGet packages and publish the self-contained app.
Write-Host 'Этап 1/2: сборка приложения и проверка sing-box...' -ForegroundColor Cyan
& $buildScript -RuntimeIdentifier $RuntimeIdentifier -Configuration $Configuration -SkipCoreDownload:$SkipCoreDownload
if ($LASTEXITCODE -ne 0) {
    throw "build-release.ps1 завершился с кодом $LASTEXITCODE. Установщик не создан."
}

$exe = Join-Path $publish 'TornexVPN.exe'
$core = Join-Path $publish 'runtime\sing-box.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "Не найден опубликованный файл приложения: $exe"
}
if (-not (Test-Path -LiteralPath $core -PathType Leaf)) {
    throw "В публикации отсутствует runtime\sing-box.exe: $core"
}

# Keep the installer version aligned with the Version property of the project.
[xml]$projectXml = Get-Content -LiteralPath $project -Raw
$appVersion = $projectXml.Project.PropertyGroup |
    ForEach-Object { [string]$_.Version } |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
    Select-Object -First 1
if ([string]::IsNullOrWhiteSpace($appVersion) -or $appVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$') {
    throw "Не удалось получить корректную Version из $project (получено: '$appVersion')."
}

# Locate Inno Setup 6/7 compiler. It is a build-time dependency; end users only need Setup.exe.
$iscc = $null
$isccCommand = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
if ($isccCommand) { $iscc = $isccCommand.Source }
if (-not $iscc) {
    $programRoots = @()
    if (${env:ProgramFiles(x86)}) { $programRoots += ${env:ProgramFiles(x86)} }
    if ($env:ProgramFiles) { $programRoots += $env:ProgramFiles }
    foreach ($programRoot in ($programRoots | Select-Object -Unique)) {
        foreach ($folder in @('Inno Setup 6', 'Inno Setup 7')) {
            $candidate = Join-Path $programRoot "$folder\ISCC.exe"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $iscc = $candidate
                break
            }
        }
        if ($iscc) { break }
    }
}
if (-not $iscc) {
    throw 'Не найден компилятор Inno Setup (ISCC.exe). Установите Inno Setup 6 или 7, затем повторите .\BUILD_INSTALLER.ps1.'
}

New-Item -ItemType Directory -Path $dist -Force | Out-Null
$setup = Join-Path $dist "TornexVPN-Setup-$appVersion.exe"
if (Test-Path -LiteralPath $setup) { Remove-Item -LiteralPath $setup -Force }

# Optional Authenticode signing. No certificate is bundled in the source archive.
$thumbprint = ($env:TORNEX_SIGNING_THUMBPRINT -replace '[^A-Fa-f0-9]', '').ToUpperInvariant()
$shouldSign = -not [string]::IsNullOrWhiteSpace($thumbprint)
$signtool = $null
if ($shouldSign) {
    $signtoolCommand = Get-Command 'signtool.exe' -ErrorAction SilentlyContinue
    if ($signtoolCommand) { $signtool = $signtoolCommand.Source }
    if (-not $signtool) {
        $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
        if (Test-Path -LiteralPath $kitsRoot) {
            $tool = Get-ChildItem -LiteralPath $kitsRoot -Filter 'signtool.exe' -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                Sort-Object FullName -Descending |
                Select-Object -First 1
            if ($tool) { $signtool = $tool.FullName }
        }
    }
    if ($thumbprint.Length -lt 40) {
        throw 'TORNEX_SIGNING_THUMBPRINT должен содержать thumbprint сертификата Code Signing.'
    }
    if (-not $signtool) { throw 'signtool.exe не найден. Установите Windows SDK.' }
    $cert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $thumbprint -and $_.HasPrivateKey } |
        Select-Object -First 1
    if (-not $cert) {
        throw "Сертификат $thumbprint с закрытым ключом не найден в CurrentUser\My."
    }
    & $signtool sign /sha1 $thumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $exe
    if ($LASTEXITCODE -ne 0) { throw "Не удалось подписать TornexVPN.exe (код $LASTEXITCODE)." }
}

Write-Host 'Этап 2/2: создание установщика Inno Setup...' -ForegroundColor Cyan
Push-Location $root
try {
    & $iscc "/DMyAppVersion=$appVersion" 'TornexVPN.iss'
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup завершился с кодом $LASTEXITCODE." }
}
finally {
    Pop-Location
}
if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) {
    throw "Компилятор завершился без ошибки, но установщик не найден: $setup"
}

if ($shouldSign) {
    & $signtool sign /sha1 $thumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $setup
    if ($LASTEXITCODE -ne 0) { throw "Не удалось подписать установщик (код $LASTEXITCODE)." }
    foreach ($file in @($exe, $setup)) {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $thumbprint) {
            throw "Подпись не прошла проверку для ${file}: $($signature.Status) $($signature.StatusMessage)"
        }
        Write-Host "Authenticode OK: $file" -ForegroundColor Green
    }
    Write-Host "Подписанный установщик создан: $setup" -ForegroundColor Green
}
else {
    Write-Host "Установщик создан без цифровой подписи: $setup" -ForegroundColor Yellow
    Write-Host 'Для снятия предупреждений SmartScreen нужен доверенный сертификат Code Signing.' -ForegroundColor Yellow
}

Write-Host ''
Write-Host "ГОТОВО: $setup" -ForegroundColor Green
Write-Host 'Установщик устанавливает программу в Program Files, создаёт запись в списке установленных приложений и ярлык в меню Пуск.' -ForegroundColor Green
