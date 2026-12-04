param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SetupUrl,

    [string]$OutputPath = (Join-Path $PSScriptRoot 'dist\update.json'),
    [string]$Version = '2.1.0',
    [string]$ReleaseNotes = 'Tornex VPN Windows 2.1.0 — Android-style Windows UI'
)

$ErrorActionPreference = 'Stop'
$parsedSetupUri = $null
if (-not [Uri]::TryCreate($SetupUrl, [UriKind]::Absolute, [ref]$parsedSetupUri) -or $parsedSetupUri.Scheme -ne [Uri]::UriSchemeHttps) {
    throw 'SetupUrl должен быть абсолютным HTTPS URL.'
}

$setupPath = Join-Path $PSScriptRoot 'dist\TornexVPN-Setup-2.1.0.exe'
if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) {
    throw "Не найден установщик: $setupPath. Сначала выполните BUILD_INSTALLER.ps1."
}

$signature = Get-AuthenticodeSignature -LiteralPath $setupPath
if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate) {
    throw "Установщик не имеет действительной Authenticode-подписи: $($signature.Status) $($signature.StatusMessage). Создание production update manifest отменено."
}

$expectedThumbprint = ($env:TORNEX_SIGNING_THUMBPRINT -replace '[^A-Fa-f0-9]', '').ToUpperInvariant()
if ($expectedThumbprint -and $signature.SignerCertificate.Thumbprint -ne $expectedThumbprint) {
    throw 'Thumbprint установщика не совпадает с TORNEX_SIGNING_THUMBPRINT.'
}

$sha = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
    version = $Version
    setupUrl = $SetupUrl
    sha256 = $sha
    releaseNotes = $ReleaseNotes
}

$directory = Split-Path -Parent $OutputPath
if ($directory -and -not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
$json = $manifest | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($OutputPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
Write-Host "Update manifest создан: $OutputPath" -ForegroundColor Green
Write-Host "Version: $Version"
Write-Host "SHA-256: $sha"
Write-Host "Publisher thumbprint: $($signature.SignerCertificate.Thumbprint)"
Write-Host 'Загрузите этот JSON и подписанный Setup на HTTPS-хостинг, затем укажите URL и thumbprint в настройках Tornex.' -ForegroundColor Cyan
