[CmdletBinding()]
param(
    [ValidateSet('win-x64')]
    [string]$RuntimeIdentifier = 'win-x64',
    [string]$Configuration = 'Release',
    [switch]$SkipCoreDownload
)

$ErrorActionPreference = 'Stop'
$windowsRoot = $PSScriptRoot
$project = Join-Path $windowsRoot 'src/TornexVPN.Desktop.csproj'
$output = Join-Path $windowsRoot "artifacts/$RuntimeIdentifier"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw 'Не найден .NET SDK. Установите .NET 10 SDK и повторите запуск.'
}
$sdks = dotnet --list-sdks
if (-not ($sdks | Where-Object { $_ -match '^10\.0\.' })) {
    throw 'Для этого проекта требуется .NET 10 SDK.'
}

# Do not publish over assemblies that are still loaded by the running app.
# Detect only the TornexVPN.exe located in this project's output directory.
$expectedExe = [System.IO.Path]::GetFullPath((Join-Path $output 'TornexVPN.exe'))
$runningTornex = @()
try {
    $runningTornex = @(
        Get-CimInstance -ClassName Win32_Process -Filter "Name = 'TornexVPN.exe'" -ErrorAction Stop |
            Where-Object {
                $_.ExecutablePath -and
                [string]::Equals(
                    [System.IO.Path]::GetFullPath($_.ExecutablePath),
                    $expectedExe,
                    [System.StringComparison]::OrdinalIgnoreCase
                )
            }
    )
} catch {
    # Fallback for environments where the CIM process query is unavailable.
    $runningTornex = @(
        Get-Process -Name 'TornexVPN' -ErrorAction SilentlyContinue |
            Where-Object {
                try {
                    $_.Path -and [string]::Equals(
                        [System.IO.Path]::GetFullPath($_.Path),
                        $expectedExe,
                        [System.StringComparison]::OrdinalIgnoreCase
                    )
                } catch { $false }
            } |
            ForEach-Object { [pscustomobject]@{ ProcessId = $_.Id } }
    )
}

if ($runningTornex.Count -gt 0) {
    $processIds = ($runningTornex | ForEach-Object { $_.ProcessId }) -join ', '
    Write-Host ''
    Write-Warning "Нельзя обновить файлы: запущена эта копия TornexVPN (PID: $processIds)."
    Write-Host 'Сначала отключите VPN (если он подключен), затем выберите в меню системного трея «Выход из TornexVPN».'
    Write-Host 'После полного завершения приложения повторно запустите .\build-release.ps1.'
    throw 'Публикация отменена: TornexVPN ещё работает и блокирует DLL в папке artifacts.'
}

if (-not $SkipCoreDownload) {
    & (Join-Path $windowsRoot 'tools/Get-SingBox.ps1')
}

if (-not (Test-Path (Join-Path $windowsRoot 'src/runtime/sing-box.exe'))) {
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
