param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SetupUrl,

    [string]$OutputPath = (Join-Path $PSScriptRoot 'dist\update.json'),
    [string]$Version,
    [string]$ReleaseNotes
)

$ErrorActionPreference = 'Stop'
$parsedSetupUri = $null
if (-not [Uri]::TryCreate($SetupUrl, [UriKind]::Absolute, [ref]$parsedSetupUri) -or $parsedSetupUri.Scheme -ne [Uri]::UriSchemeHttps) {
    throw 'SetupUrl должен быть абсолютным HTTPS URL.'
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $project = Join-Path $PSScriptRoot 'src\TornexVPN.Desktop.csproj'
    [xml]$projectXml = Get-Content -LiteralPath $project -Raw
    $Version = $projectXml.Project.PropertyGroup |
        ForEach-Object { [string]$_.Version } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Select-Object -First 1
}
if ([string]::IsNullOrWhiteSpace($Version) -or $Version -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$') {
    throw "Не удалось определить корректную версию проекта: '$Version'."
}
if ([string]::IsNullOrWhiteSpace($ReleaseNotes)) { $ReleaseNotes = "Tornex VPN Windows $Version" }

$setupPath = Join-Path $PSScriptRoot "dist\TornexVPN-Setup-$Version.exe"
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
Write-Host 'Загрузите подписанный Setup и этот JSON на HTTPS-хостинг.' -ForegroundColor Cyan
