$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot 'src\TornexVPN.Desktop\TornexVPN.Desktop.csproj'
$publish = Join-Path $PSScriptRoot 'publish\win-x64'

$sdk = dotnet --list-sdks | Select-String '^10\.'
if (-not $sdk) {
    throw 'Для сборки требуется .NET 10 SDK. Установите .NET 10 SDK и повторите запуск.'
}

if (Test-Path $publish) { Remove-Item $publish -Recurse -Force }
dotnet publish $project -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true -o $publish

Write-Host "Готово: $publish\TornexVPN.exe" -ForegroundColor Green
Write-Host 'Первый запуск запросит права администратора и предложит установить sing-box.'
