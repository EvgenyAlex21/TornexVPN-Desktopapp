[CmdletBinding()]
param(
    [ValidateSet('win-x64')]
    [string]$RuntimeIdentifier = 'win-x64',
    [string]$Configuration = 'Release',
    [switch]$SkipCoreDownload
)

$ErrorActionPreference = 'Stop'
$windowsRoot = $PSScriptRoot
$project = Join-Path $windowsRoot 'src/TornexVPN.Desktop/TornexVPN.Desktop.csproj'
$output = Join-Path $windowsRoot "artifacts/$RuntimeIdentifier"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw 'Не найден .NET SDK. Установите .NET 10 SDK и повторите запуск.'
}
$sdks = dotnet --list-sdks
if (-not ($sdks | Where-Object { $_ -match '^10\.0\.' })) {
    throw 'Для этого проекта требуется .NET 10 SDK.'
}

if (-not $SkipCoreDownload) {
    & (Join-Path $windowsRoot 'tools/Get-SingBox.ps1')
}

if (-not (Test-Path (Join-Path $windowsRoot 'src/TornexVPN.Desktop/runtime/sing-box.exe'))) {
    throw 'Не найден runtime/sing-box.exe. Уберите -SkipCoreDownload или установите ядро вручную.'
}

New-Item -ItemType Directory -Force -Path $output | Out-Null
dotnet publish $project `
    --configuration $Configuration `
    --runtime $RuntimeIdentifier `
    --self-contained true `
    --output $output `
    -p:PublishSingleFile=false `
    -p:IncludeNativeLibrariesForSelfExtract=true

if ($LASTEXITCODE -ne 0) { throw "dotnet publish завершился с кодом $LASTEXITCODE." }
Write-Host "Сборка опубликована: $output"
Write-Host 'Запускайте TornexVPN.exe. Windows запросит права администратора для TUN-маршрутизации.'
