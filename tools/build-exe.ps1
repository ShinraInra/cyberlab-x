# Собирает CYBERLAB.exe из launcher.ps1 (модуль ps2exe, нужен интернет один раз).
#   powershell -ExecutionPolicy Bypass -File .\tools\build-exe.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not (Get-Module -ListAvailable ps2exe)) {
  Write-Host "Ставлю модуль ps2exe (только для текущего пользователя)..." -ForegroundColor Cyan
  Install-Module ps2exe -Scope CurrentUser -Force
}
Import-Module ps2exe
Invoke-ps2exe -inputFile (Join-Path $root "launcher.ps1") -outputFile (Join-Path $root "CYBERLAB.exe") `
  -title "CYBERLAB X" -description "CYBERLAB X launcher" -version "1.0.0"
Write-Host "Готово: $root\CYBERLAB.exe — положите рядом с проектом и запускайте двойным кликом." -ForegroundColor Green
