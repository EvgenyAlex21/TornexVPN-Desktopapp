$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot 'src\TornexVPN.Desktop\TornexVPN.Desktop.csproj'
$publish = Join-Path $PSScriptRoot 'publish\win-x64'

$sdk = dotnet --list-sdks | Select-String '^10\.'
if (-not $sdk) {
    throw 'Для сборки требуется .NET 10 SDK. Установите .NET 10 SDK и повторите запуск.'
}

if (Test-Path $publish) { Remove-Item $publish -Recurse -Force }
New-Item -ItemType Directory -Path $publish -Force | Out-Null

dotnet publish $project -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true -o $publish

if ($LASTEXITCODE -ne 0) {
    throw "Сборка не удалась: dotnet publish завершился с кодом $LASTEXITCODE. Исправьте ошибки выше и повторите запуск."
}

$exe = Join-Path $publish 'TornexVPN.exe'
if (-not (Test-Path $exe)) {
    throw "Сборка завершилась без ошибки, но файл приложения не найден: $exe"
}

Write-Host "Готово: $exe" -ForegroundColor Green
Write-Host 'Первый запуск запросит права администратора и предложит установить sing-box.'
Write-Host 'Если окно не появилось, запустите .\DIAGNOSE_STARTUP.ps1 для сбора startup.log и событий Windows.' -ForegroundColor Cyan
