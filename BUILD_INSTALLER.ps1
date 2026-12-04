$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$project = Join-Path $root 'src\TornexVPN.Desktop\TornexVPN.Desktop.csproj'
$publish = Join-Path $root 'publish\win-x64'
$dist = Join-Path $root 'dist'

$sdk = dotnet --list-sdks | Select-String '^10\.'
if (-not $sdk) { throw 'Для сборки требуется .NET 10 SDK.' }
if (Test-Path $publish) { Remove-Item $publish -Recurse -Force }
New-Item -ItemType Directory -Path $publish -Force | Out-Null
New-Item -ItemType Directory -Path $dist -Force | Out-Null

dotnet publish $project -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o $publish
if ($LASTEXITCODE -ne 0) { throw "dotnet publish завершился с кодом $LASTEXITCODE" }
$exe = Join-Path $publish 'TornexVPN.exe'
if (-not (Test-Path $exe)) { throw 'TornexVPN.exe не найден после publish.' }

$thumbprint = ($env:TORNEX_SIGNING_THUMBPRINT -replace '[^A-Fa-f0-9]', '').ToUpperInvariant()
$signtoolCommand = Get-Command 'signtool.exe' -ErrorAction SilentlyContinue
$signtool = $null
if ($signtoolCommand) { $signtool = $signtoolCommand.Source }
if (-not $signtool) {
    $sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (Test-Path $sdkRoot) {
        $tool = Get-ChildItem $sdkRoot -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\x64\\signtool.exe$' } | Sort-Object FullName -Descending | Select-Object -First 1
        if ($tool) { $signtool = $tool.FullName }
    }
}
$shouldSign = -not [string]::IsNullOrWhiteSpace($thumbprint)
if ($shouldSign) {
    if ($thumbprint.Length -lt 40) { throw 'TORNEX_SIGNING_THUMBPRINT должен содержать thumbprint сертификата Code Signing.' }
    if (-not $signtool) { throw 'signtool.exe не найден. Установите Windows SDK.' }
    $cert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $thumbprint -and $_.HasPrivateKey } | Select-Object -First 1
    if (-not $cert) { throw "Сертификат $thumbprint с закрытым ключом не найден в CurrentUser\My. Импортируйте сертификат издателя в хранилище текущего пользователя." }
    & $signtool sign /sha1 $thumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $exe
    if ($LASTEXITCODE -ne 0) { throw "Не удалось подписать TornexVPN.exe (код $LASTEXITCODE)." }
}

$isccCommand = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
$iscc = $null
if ($isccCommand) { $iscc = $isccCommand.Source }
if (-not $iscc) {
    $candidate = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
    if (Test-Path $candidate) { $iscc = $candidate }
}
if (-not $iscc) { throw 'Не найден Inno Setup 6 (ISCC.exe). Установите Inno Setup 6 и повторите BUILD_INSTALLER.ps1.' }

Push-Location $root
try { & $iscc 'TornexVPN.iss' } finally { Pop-Location }
if ($LASTEXITCODE -ne 0) { throw "Inno Setup завершился с кодом $LASTEXITCODE" }
$setup = Join-Path $dist 'TornexVPN-Setup-2.0.0.exe'
if (-not (Test-Path $setup)) { throw "Установщик не найден: $setup" }

if ($shouldSign) {
    & $signtool sign /sha1 $thumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $setup
    if ($LASTEXITCODE -ne 0) { throw "Не удалось подписать установщик (код $LASTEXITCODE)." }
    foreach ($file in @($exe, $setup)) {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $thumbprint) {
            throw "Подпись не прошла проверку для $file: $($signature.Status) $($signature.StatusMessage)"
        }
        Write-Host "Authenticode OK: $file · $($signature.SignerCertificate.Thumbprint)" -ForegroundColor Green
    }
    Write-Host "Подписанный установщик создан: $setup" -ForegroundColor Green
}
else {
    Write-Host "Установщик создан без цифровой подписи: $setup" -ForegroundColor Yellow
    Write-Host 'Для подписанного релиза импортируйте Code Signing сертификат с закрытым ключом в CurrentUser\My или CurrentUser\My, задайте TORNEX_SIGNING_THUMBPRINT и повторите сборку.' -ForegroundColor Yellow
}
