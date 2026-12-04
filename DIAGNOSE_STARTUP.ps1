$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'publish\win-x64\TornexVPN.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    throw "Не найден EXE: $exe. Сначала выполните .\BUILD_WINDOWS.ps1"
}

$report = Join-Path $env:TEMP 'TornexVPN-startup-report.txt'
$started = Get-Date
"Tornex VPN startup diagnostic" | Set-Content -LiteralPath $report -Encoding UTF8
"Time: $($started.ToString('o'))" | Add-Content -LiteralPath $report -Encoding UTF8
"Executable: $exe" | Add-Content -LiteralPath $report -Encoding UTF8

$p = Start-Process -FilePath $exe -PassThru
Start-Sleep -Seconds 10
try { $p.Refresh() } catch { }
if ($p.HasExited) {
    "Process exited within 10 seconds. ExitCode: $($p.ExitCode)" | Add-Content -LiteralPath $report -Encoding UTF8
} else {
    "Process is still running after 10 seconds. It may have opened a window or minimized to tray." | Add-Content -LiteralPath $report -Encoding UTF8
    "ProcessId: $($p.Id)" | Add-Content -LiteralPath $report -Encoding UTF8
}

$startupLog = Join-Path $env:LOCALAPPDATA 'TornexVPN\logs\startup.log'
if (Test-Path -LiteralPath $startupLog) {
    "`r`n===== Tornex startup.log =====" | Add-Content -LiteralPath $report -Encoding UTF8
    Get-Content -LiteralPath $startupLog -Tail 250 | Add-Content -LiteralPath $report -Encoding UTF8
} else {
    $tempLog = Join-Path $env:TEMP 'TornexVPN-startup.log'
    if (Test-Path -LiteralPath $tempLog) {
        "`r`n===== TEMP startup log =====" | Add-Content -LiteralPath $report -Encoding UTF8
        Get-Content -LiteralPath $tempLog -Tail 250 | Add-Content -LiteralPath $report -Encoding UTF8
    }
}

"`r`n===== Recent .NET / Application Error events =====" | Add-Content -LiteralPath $report -Encoding UTF8
try {
    Get-WinEvent -FilterHashtable @{ LogName='Application'; StartTime=$started.AddMinutes(-2) } -ErrorAction Stop |
        Where-Object { $_.ProviderName -in @('.NET Runtime','Application Error','Windows Error Reporting') } |
        Select-Object -First 12 TimeCreated, ProviderName, Id, LevelDisplayName, Message |
        Format-List | Out-String -Width 240 | Add-Content -LiteralPath $report -Encoding UTF8
} catch {
    "Could not read Application event log: $($_.Exception.Message)" | Add-Content -LiteralPath $report -Encoding UTF8
}

Write-Host "Диагностический отчёт сохранён: $report" -ForegroundColor Green
Write-Host "Также проверь журнал: $startupLog" -ForegroundColor Cyan
notepad.exe $report
