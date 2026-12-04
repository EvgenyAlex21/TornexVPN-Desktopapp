$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($env:TORNEX_SIGNING_THUMBPRINT)) {
    throw 'Задайте TORNEX_SIGNING_THUMBPRINT (сертификат Code Signing должен быть импортирован с private key в CurrentUser\My). Пароли и PFX не кладите в проект.'
}
& (Join-Path $PSScriptRoot 'BUILD_INSTALLER.ps1')
if ($LASTEXITCODE -ne 0) { throw "BUILD_INSTALLER.ps1 завершился с кодом $LASTEXITCODE" }
